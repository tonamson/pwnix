package policy_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/store"
)

func newCapsStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "caps.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedCapsEngagement(t *testing.T, st *store.Store) string {
	t.Helper()
	now := time.Now().UTC()
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "caps-eng", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func setCapsPolicy(t *testing.T, st *store.Store, engID, capsJSON string) {
	t.Helper()
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: capsJSON, UpdatedAt: time.Now().UTC(),
	}))
}

func fixedNow() time.Time {
	return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
}

func TestCapTrackerExceededAndMetrics(t *testing.T) {
	ctx := context.Background()

	t.Run("actions limit exceeded", func(t *testing.T) {
		st := newCapsStore(t)
		eng := seedCapsEngagement(t, st)
		setCapsPolicy(t, st, eng, `{"max_actions":2}`)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-1", "actions", 1))
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-1", "actions", 1))
		err := tracker.IncrementAndCheck(ctx, eng, "run-1", "actions", 1)
		require.Error(t, err)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		var exceeded *policy.CapExceededError
		require.ErrorAs(t, err, &exceeded)
		require.Equal(t, "actions", exceeded.Metric)
		require.Equal(t, 2, exceeded.Limit)
		require.Equal(t, 3, exceeded.Value)
		// The rejected increment must not be persisted.
		value, getErr := st.GetCapCounter(ctx, eng, "run-1", "actions")
		require.NoError(t, getErr)
		require.Equal(t, 2, value)
		require.NoError(t, tracker.Check(ctx, eng, "run-1"))

		// A raw Increment can push past the cap; Check then fails closed.
		require.NoError(t, tracker.Increment(ctx, eng, "run-1", "actions", 1))
		err = tracker.Check(ctx, eng, "run-1")
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		require.ErrorAs(t, err, &exceeded)
		require.Equal(t, "actions", exceeded.Metric)
		require.Equal(t, 2, exceeded.Limit)
		require.Equal(t, 3, exceeded.Value)

		// Negative/unknown deltas and metrics are rejected.
		require.Error(t, tracker.IncrementAndCheck(ctx, eng, "run-1", "actions", -1))
		require.Error(t, tracker.Increment(ctx, eng, "run-1", "actions", -1))
		require.Error(t, tracker.IncrementAndCheck(ctx, eng, "run-1", "bogus", 1))
		require.Error(t, tracker.Increment(ctx, eng, "run-1", "bogus", 1))
	})

	t.Run("all metrics finite caps", func(t *testing.T) {
		st := newCapsStore(t)
		eng := seedCapsEngagement(t, st)
		setCapsPolicy(t, st, eng, `{"max_hosts":1,"max_accounts":2,"max_sessions":1,"max_vms":1,"max_cloud_resources":1,"max_actions":2,"time_box_minutes":1,"max_tokens":5}`)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		limits := map[string]int{
			"actions":          2,
			"hosts":            1,
			"accounts":         2,
			"sessions":         1,
			"vms":              1,
			"cloud_resources":  1,
			"time_box_minutes": 1,
			"max_tokens":       5,
		}
		for metric, limit := range limits {
			require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-metrics", metric, limit), metric)
			value, err := st.GetCapCounter(ctx, eng, "run-metrics", metric)
			require.NoError(t, err, metric)
			require.Equal(t, limit, value, metric)
			err = tracker.IncrementAndCheck(ctx, eng, "run-metrics", metric, 1)
			require.ErrorIs(t, err, policy.ErrCapExceeded, metric)
			var exceeded *policy.CapExceededError
			require.ErrorAs(t, err, &exceeded, metric)
			require.Equal(t, metric, exceeded.Metric)
			require.Equal(t, limit, exceeded.Limit)
			require.Equal(t, limit+1, exceeded.Value)
		}
		require.NoError(t, tracker.Check(ctx, eng, "run-metrics"))
	})

	t.Run("zero means unlimited only for time box and tokens", func(t *testing.T) {
		caps, err := policy.EffectiveCaps(domain.EngagementPolicy{CapsJSON: `{"max_actions":0,"max_hosts":0,"time_box_minutes":0,"max_tokens":0}`})
		require.NoError(t, err)
		require.Equal(t, domain.DefaultCaps().MaxActions, caps.MaxActions)
		require.Equal(t, domain.DefaultCaps().MaxHosts, caps.MaxHosts)
		require.Equal(t, 0, caps.TimeBoxMinutes)
		require.Equal(t, 0, caps.MaxTokens)
		defaults, err := policy.EffectiveCaps(domain.EngagementPolicy{})
		require.NoError(t, err)
		require.Equal(t, domain.DefaultCaps(), defaults)

		st := newCapsStore(t)
		eng := seedCapsEngagement(t, st)
		setCapsPolicy(t, st, eng, `{"time_box_minutes":0,"max_tokens":0}`)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-unlimited", "time_box_minutes", 1000000))
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-unlimited", "max_tokens", 1000000))
		require.NoError(t, tracker.Check(ctx, eng, "run-unlimited"))
	})

	t.Run("negative and malformed caps fail closed", func(t *testing.T) {
		for _, raw := range []string{`{"max_actions":-1}`, `{"time_box_minutes":-1}`, `{"max_tokens":-1}`, `{`, `[]`, `{"unknown":1}`, `{"max_actions":1} trailing`} {
			_, err := policy.EffectiveCaps(domain.EngagementPolicy{CapsJSON: raw})
			require.Error(t, err, raw)
		}
		st := newCapsStore(t)
		eng := seedCapsEngagement(t, st)
		setCapsPolicy(t, st, eng, `{`)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		err := tracker.IncrementAndCheck(ctx, eng, "run-bad", "actions", 1)
		require.Error(t, err)
		require.False(t, errors.Is(err, policy.ErrCapExceeded))
		require.Error(t, tracker.Check(ctx, eng, "run-bad"))
	})

	t.Run("run isolation", func(t *testing.T) {
		st := newCapsStore(t)
		eng := seedCapsEngagement(t, st)
		setCapsPolicy(t, st, eng, `{"max_actions":1}`)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-a", "actions", 1))
		require.ErrorIs(t, tracker.IncrementAndCheck(ctx, eng, "run-a", "actions", 1), policy.ErrCapExceeded)
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-b", "actions", 1))
		require.ErrorIs(t, tracker.IncrementAndCheck(ctx, eng, "run-b", "actions", 1), policy.ErrCapExceeded)
		require.NoError(t, tracker.Check(ctx, eng, "run-a"))
		require.NoError(t, tracker.Check(ctx, eng, "run-b"))
	})

	t.Run("missing engagement fails closed while policy-less engagement uses defaults", func(t *testing.T) {
		st := newCapsStore(t)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		require.Error(t, tracker.Check(ctx, "missing-engagement", "run"))
		require.Error(t, tracker.IncrementAndCheck(ctx, "missing-engagement", "run", "actions", 1))
		require.Error(t, tracker.Check(ctx, "", "run"))
		var count int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cap_counters`).Scan(&count))
		require.Equal(t, 0, count)

		// An existing engagement without a policy row uses binding defaults.
		eng := seedCapsEngagement(t, st)
		require.NoError(t, tracker.Check(ctx, eng, "run-default"))
		require.NoError(t, tracker.IncrementAndCheck(ctx, eng, "run-default", "actions", 1))
		value, err := st.GetCapCounter(ctx, eng, "run-default", "actions")
		require.NoError(t, err)
		require.Equal(t, 1, value)
	})

	t.Run("store errors fail closed", func(t *testing.T) {
		var nilTracker *policy.CapTracker
		require.Error(t, nilTracker.IncrementAndCheck(ctx, "eng", "run", "actions", 1))
		require.Error(t, (&policy.CapTracker{}).IncrementAndCheck(ctx, "eng", "run", "actions", 1))
		require.Error(t, (&policy.CapTracker{}).Check(ctx, "eng", "run"))

		st, err := store.Open(ctx, filepath.Join(t.TempDir(), "closed.db"))
		require.NoError(t, err)
		eng := seedCapsEngagement(t, st)
		require.NoError(t, st.Close())
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		err = tracker.IncrementAndCheck(ctx, eng, "run", "actions", 1)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap tracker")
		require.Error(t, tracker.Increment(ctx, eng, "run", "actions", 1))
		require.Error(t, tracker.Check(ctx, eng, "run"))
	})

	t.Run("concurrent increments enforce cap", func(t *testing.T) {
		st := newCapsStore(t)
		eng := seedCapsEngagement(t, st)
		setCapsPolicy(t, st, eng, `{"max_actions":2}`)
		tracker := &policy.CapTracker{Store: st, Now: fixedNow}
		const workers = 8
		start := make(chan struct{})
		var wg sync.WaitGroup
		var succeeded, exceededCount int32
		var otherMu sync.Mutex
		var otherErrs []error
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				err := tracker.IncrementAndCheck(ctx, eng, "run-conc", "actions", 1)
				switch {
				case err == nil:
					atomic.AddInt32(&succeeded, 1)
				case errors.Is(err, policy.ErrCapExceeded):
					var ce *policy.CapExceededError
					if errors.As(err, &ce) && ce.Metric == "actions" && ce.Limit == 2 {
						atomic.AddInt32(&exceededCount, 1)
					} else {
						otherMu.Lock()
						otherErrs = append(otherErrs, fmt.Errorf("unexpected cap error: %w", err))
						otherMu.Unlock()
					}
				default:
					otherMu.Lock()
					otherErrs = append(otherErrs, err)
					otherMu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		require.Empty(t, otherErrs)
		require.EqualValues(t, 2, succeeded)
		require.EqualValues(t, workers-2, exceededCount)
		value, err := st.GetCapCounter(ctx, eng, "run-conc", "actions")
		require.NoError(t, err)
		require.Equal(t, 2, value)
	})
}

func TestCapTrackerStoreHelpers(t *testing.T) {
	ctx := context.Background()
	st := newCapsStore(t)
	eng := seedCapsEngagement(t, st)
	now := fixedNow()

	value, err := st.GetCapCounter(ctx, eng, "run-h", "hosts")
	require.NoError(t, err)
	require.Equal(t, 0, value)
	_, err = st.GetCapCounter(ctx, eng, "run-h", "bogus")
	require.Error(t, err)

	value, err = st.IncrementCapCounter(ctx, eng, "run-h", "hosts", 2, 0, now)
	require.NoError(t, err)
	require.Equal(t, 2, value)
	value, err = st.IncrementCapCounter(ctx, eng, "run-h", "hosts", 1, 5, now)
	require.NoError(t, err)
	require.Equal(t, 3, value)
	value, err = st.IncrementCapCounter(ctx, eng, "run-h", "hosts", 5, 5, now)
	require.ErrorIs(t, err, store.ErrCapCounterExceeded)
	require.Equal(t, 8, value) // attempted value, not persisted
	stored, err := st.GetCapCounter(ctx, eng, "run-h", "hosts")
	require.NoError(t, err)
	require.Equal(t, 3, stored)

	// Huge deltas must never wrap into a negative persisted value.
	value, err = st.IncrementCapCounter(ctx, eng, "run-h", "hosts", math.MaxInt, 5, now)
	require.ErrorIs(t, err, store.ErrCapCounterExceeded)
	require.Positive(t, value)
	stored, err = st.GetCapCounter(ctx, eng, "run-h", "hosts")
	require.NoError(t, err)
	require.Equal(t, 3, stored)
	value, err = st.IncrementCapCounter(ctx, eng, "run-h", "hosts", math.MaxInt, 0, now)
	require.Error(t, err)
	require.NotErrorIs(t, err, store.ErrCapCounterExceeded)
	require.Equal(t, 0, value)
	stored, err = st.GetCapCounter(ctx, eng, "run-h", "hosts")
	require.NoError(t, err)
	require.Equal(t, 3, stored)

	// CapTracker enforces the overflow as exceeded for finite caps too.
	setCapsPolicy(t, st, eng, `{"max_hosts":5}`)
	tracker := &policy.CapTracker{Store: st, Now: fixedNow}
	err = tracker.IncrementAndCheck(ctx, eng, "run-h", "hosts", math.MaxInt)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	stored, err = st.GetCapCounter(ctx, eng, "run-h", "hosts")
	require.NoError(t, err)
	require.Equal(t, 3, stored)

	_, err = st.IncrementCapCounter(ctx, eng, "run-h", "hosts", -1, 0, now)
	require.Error(t, err)
	_, err = st.IncrementCapCounter(ctx, eng, "run-h", "bogus", 1, 0, now)
	require.Error(t, err)
	_, err = st.IncrementCapCounter(ctx, "missing-engagement", "run-h", "hosts", 1, 0, now)
	require.Error(t, err)
}
