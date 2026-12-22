package research

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type capsTestEventPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	NodeID       string `json:"node_id"`
	Metric       string `json:"metric"`
	Limit        int    `json:"limit"`
	Value        int    `json:"value"`
}

type capsTestEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	engID string
	now   time.Time
	caps  *Caps
}

func newCapsTestEnv(t *testing.T, capsJSON string) *capsTestEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "caps.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	engID := "eng-u5-caps"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research caps", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON:     capsJSON,
		UpdatedAt:    now,
	}))
	clock := func() time.Time { return now }
	caps := &Caps{
		Tracker: &policy.CapTracker{Store: st, Now: clock},
		Store:   st,
		Now:     clock,
	}
	return &capsTestEnv{t: t, ctx: ctx, st: st, engID: engID, now: now, caps: caps}
}

func (e *capsTestEnv) events(kind string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsByKindAndActor(e.ctx, kind, e.engID)
	require.NoError(e.t, err)
	return evs
}

func (e *capsTestEnv) capReachedPayloads() []capsTestEventPayload {
	e.t.Helper()
	evs := e.events("cap_reached")
	out := make([]capsTestEventPayload, 0, len(evs))
	for _, ev := range evs {
		var raw map[string]any
		require.NoError(e.t, json.Unmarshal([]byte(ev.PayloadJSON), &raw))
		require.Len(e.t, raw, 6, "cap_reached payload must contain only engagement_id/run_id/node_id/metric/limit/value")
		var p capsTestEventPayload
		require.NoError(e.t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
		out = append(out, p)
	}
	return out
}

func TestResearchCapsAllMetricsEventsAndFailClosed(t *testing.T) {
	metrics := []string{
		domain.CapMetricActions,
		domain.CapMetricHosts,
		domain.CapMetricAccounts,
		domain.CapMetricSessions,
		domain.CapMetricVMs,
		domain.CapMetricCloudResource,
		domain.CapMetricTimeBox,
		domain.CapMetricTokens,
	}
	limits := map[string]int{
		domain.CapMetricActions:       2,
		domain.CapMetricHosts:         1,
		domain.CapMetricAccounts:      1,
		domain.CapMetricSessions:      1,
		domain.CapMetricVMs:           1,
		domain.CapMetricCloudResource: 1,
		domain.CapMetricTimeBox:       2,
		domain.CapMetricTokens:        5,
	}

	t.Run("consume all metrics emits cap_reached at limit", func(t *testing.T) {
		env := newCapsTestEnv(t, `{"max_actions":2,"max_hosts":1,"max_accounts":1,"max_sessions":1,"max_vms":1,"max_cloud_resources":1,"time_box_minutes":2,"max_tokens":5}`)
		for _, metric := range metrics {
			limit := limits[metric]
			runID := "run-" + metric
			require.NoError(t, env.caps.Consume(env.ctx, env.engID, runID, "node-"+metric, metric, limit), metric)
			got, err := env.st.GetCapCounter(env.ctx, env.engID, runID, metric)
			require.NoError(t, err)
			require.Equal(t, limit, got, metric)

			err = env.caps.Consume(env.ctx, env.engID, runID, "node-"+metric, metric, 1)
			require.Error(t, err, metric)
			require.ErrorIs(t, err, ErrCapReached, metric)
			require.ErrorIs(t, err, policy.ErrCapExceeded, metric)
			var capErr *policy.CapExceededError
			require.ErrorAs(t, err, &capErr, metric)
			require.Equal(t, metric, capErr.Metric, metric)
			require.Equal(t, limit, capErr.Limit, metric)
			require.Equal(t, limit+1, capErr.Value, metric)
			got, err = env.st.GetCapCounter(env.ctx, env.engID, runID, metric)
			require.NoError(t, err)
			require.Equal(t, limit, got, "rejected increment must not persist")
			require.NoError(t, env.caps.Check(env.ctx, env.engID, runID), metric)
		}
		payloads := env.capReachedPayloads()
		require.Len(t, payloads, len(metrics))
		seen := map[string]capsTestEventPayload{}
		for _, p := range payloads {
			seen[p.Metric] = p
			require.Equal(t, env.engID, p.EngagementID)
			require.Equal(t, "run-"+p.Metric, p.RunID)
			require.Equal(t, "node-"+p.Metric, p.NodeID)
			require.Equal(t, limits[p.Metric], p.Limit)
			require.Equal(t, limits[p.Metric]+1, p.Value)
		}
		require.Len(t, seen, len(metrics))
	})

	t.Run("zero unlimited only for time_box_minutes and max_tokens", func(t *testing.T) {
		env := newCapsTestEnv(t, `{"time_box_minutes":0,"max_tokens":0}`)
		require.NoError(t, env.caps.Consume(env.ctx, env.engID, "run-unlimited", "node-u", domain.CapMetricTimeBox, 1_000_000))
		require.NoError(t, env.caps.Consume(env.ctx, env.engID, "run-unlimited", "node-u", domain.CapMetricTokens, 1_000_000))
		require.NoError(t, env.caps.Check(env.ctx, env.engID, "run-unlimited"))
		require.Empty(t, env.capReachedPayloads())
		timeVal, err := env.st.GetCapCounter(env.ctx, env.engID, "run-unlimited", domain.CapMetricTimeBox)
		require.NoError(t, err)
		require.Equal(t, 1_000_000, timeVal)
		tokenVal, err := env.st.GetCapCounter(env.ctx, env.engID, "run-unlimited", domain.CapMetricTokens)
		require.NoError(t, err)
		require.Equal(t, 1_000_000, tokenVal)
	})

	t.Run("validation rejects unknown metrics and non-positive deltas without side effects", func(t *testing.T) {
		env := newCapsTestEnv(t, `{}`)
		for _, tc := range []struct {
			metric string
			delta  int
		}{
			{"bogus", 1},
			{"", 1},
			{domain.CapMetricActions, 0},
			{domain.CapMetricActions, -1},
		} {
			err := env.caps.Consume(env.ctx, env.engID, "run-invalid", "node-i", tc.metric, tc.delta)
			require.Error(t, err, tc.metric)
			require.False(t, errors.Is(err, ErrCapReached), tc.metric)
		}
		var n int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM cap_counters WHERE run_id='run-invalid'`).Scan(&n))
		require.Zero(t, n)
		require.Empty(t, env.capReachedPayloads())
	})

	t.Run("check detects exceeded persisted counter", func(t *testing.T) {
		env := newCapsTestEnv(t, `{"max_actions":2}`)
		require.NoError(t, env.caps.Consume(env.ctx, env.engID, "run-check", "node-c", domain.CapMetricActions, 2))
		require.NoError(t, env.caps.Check(env.ctx, env.engID, "run-check"))
		require.NoError(t, env.caps.Tracker.Increment(env.ctx, env.engID, "run-check", domain.CapMetricActions, 1))
		err := env.caps.Check(env.ctx, env.engID, "run-check")
		require.ErrorIs(t, err, ErrCapReached)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		payloads := env.capReachedPayloads()
		require.Len(t, payloads, 1)
		require.Equal(t, capsTestEventPayload{
			EngagementID: env.engID,
			RunID:        "run-check",
			NodeID:       "",
			Metric:       domain.CapMetricActions,
			Limit:        2,
			Value:        3,
		}, payloads[0])
	})

	t.Run("counter and policy errors fail closed with cap_counter_error", func(t *testing.T) {
		// Malformed caps JSON makes policy loading fail after validation.
		env := newCapsTestEnv(t, `{`)
		err := env.caps.Consume(env.ctx, env.engID, "run-badpolicy", "node-b", domain.CapMetricActions, 1)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrCapReached))
		require.Len(t, env.events("cap_counter_error"), 1)
		var n int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM cap_counters WHERE run_id='run-badpolicy'`).Scan(&n))
		require.Zero(t, n)
		err = env.caps.Check(env.ctx, env.engID, "run-badpolicy")
		require.Error(t, err)
		require.Len(t, env.events("cap_counter_error"), 2)

		// A counter update failure (missing backing table) also fails closed
		// while the audit event still lands.
		env2 := newCapsTestEnv(t, `{}`)
		_, err = env2.st.DB().ExecContext(env2.ctx, `ALTER TABLE cap_counters RENAME TO cap_counters_renamed`)
		require.NoError(t, err)
		err = env2.caps.Consume(env2.ctx, env2.engID, "run-notable", "node-n", domain.CapMetricHosts, 1)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrCapReached))
		require.Len(t, env2.events("cap_counter_error"), 1)
		err = env2.caps.Check(env2.ctx, env2.engID, "run-notable")
		require.Error(t, err)
		require.Len(t, env2.events("cap_counter_error"), 2)

		// Nil tracker/store configuration fails closed with no panic.
		noCaps := &Caps{Store: env2.st}
		require.Error(t, noCaps.Consume(env2.ctx, env2.engID, "run-nil", "node-x", domain.CapMetricActions, 1))
		require.Error(t, noCaps.Check(env2.ctx, env2.engID, "run-nil"))
		require.Error(t, (*Caps)(nil).Consume(env2.ctx, env2.engID, "run-nil", "node-x", domain.CapMetricActions, 1))
		require.Error(t, (*Caps)(nil).Check(env2.ctx, env2.engID, "run-nil"))
	})

	t.Run("deadline enforces remaining time box and expired context", func(t *testing.T) {
		env := newCapsTestEnv(t, `{"time_box_minutes":10}`)
		// Non-positive budget is a no-op.
		noopCtx, noopCancel, err := env.caps.Deadline(env.ctx, env.engID, "run-deadline", 0)
		require.NoError(t, err)
		require.NotNil(t, noopCancel)
		_, hasDeadline := noopCtx.Deadline()
		require.False(t, hasDeadline)
		noopCancel()

		// Used 1 of 5 allowed minutes -> derived timeout ~4 minutes.
		require.NoError(t, env.caps.Consume(env.ctx, env.engID, "run-deadline", "node-d", domain.CapMetricTimeBox, 1))
		derived, cancel, err := env.caps.Deadline(env.ctx, env.engID, "run-deadline", 5)
		require.NoError(t, err)
		deadline, ok := derived.Deadline()
		require.True(t, ok)
		remaining := time.Until(deadline)
		require.Greater(t, remaining, 3*time.Minute)
		require.LessOrEqual(t, remaining, 4*time.Minute+time.Second)
		cancel()
		require.ErrorIs(t, derived.Err(), context.Canceled)
		require.Empty(t, env.capReachedPayloads())

		// Exhausted remaining returns ErrCapReached and appends cap_reached.
		_, _, err = env.caps.Deadline(env.ctx, env.engID, "run-deadline", 1)
		require.ErrorIs(t, err, ErrCapReached)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		payloads := env.capReachedPayloads()
		require.Len(t, payloads, 1)
		require.Equal(t, capsTestEventPayload{
			EngagementID: env.engID,
			RunID:        "run-deadline",
			NodeID:       "",
			Metric:       domain.CapMetricTimeBox,
			Limit:        1,
			Value:        1,
		}, payloads[0])

		// A deadline shorter than the remaining time box still expires; callers
		// map the deadline to ErrCapReached.
		parent, cancelParent := context.WithTimeout(env.ctx, 150*time.Millisecond)
		defer cancelParent()
		derived2, cancel2, err := env.caps.Deadline(parent, env.engID, "run-deadline-expiry", 5)
		require.NoError(t, err)
		<-derived2.Done()
		require.ErrorIs(t, derived2.Err(), context.DeadlineExceeded)
		cancel2()
	})

	t.Run("deadline read error fails closed with cap_counter_error", func(t *testing.T) {
		env := newCapsTestEnv(t, `{"time_box_minutes":10}`)
		_, err := env.st.DB().ExecContext(env.ctx, `ALTER TABLE cap_counters RENAME TO cap_counters_renamed`)
		require.NoError(t, err)
		ctx, cancel, err := env.caps.Deadline(env.ctx, env.engID, "run-deadline-err", 5)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrCapReached))
		require.NotNil(t, cancel)
		require.NotNil(t, ctx)
		cancel()
		require.Len(t, env.events("cap_counter_error"), 1)
		require.Empty(t, env.capReachedPayloads())

		// Nil store fails closed too.
		_, _, err = (&Caps{}).Deadline(env.ctx, env.engID, "run-deadline-err", 5)
		require.Error(t, err)
	})
}
