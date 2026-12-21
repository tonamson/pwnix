package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func seedRTNetEngagement(t *testing.T, st *Store, id string) {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "Engagement " + id, Status: domain.EngagementActive,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func TestRTNetAuditCursorDefaultsToZero(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedRTNetEngagement(t, st, "eng-a")
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(0), cursor)

	// Absent row (even unknown engagement) returns 0 without error.
	cursor, err = st.GetRTNetAuditCursor(ctx, "no-such-engagement")
	require.NoError(t, err)
	require.Equal(t, int64(0), cursor)
}

func TestAppendEventsAndAdvanceRTNetCursorTransactional(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedRTNetEngagement(t, st, "eng-a")

	base := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	events := []domain.Event{
		{Ts: base, Kind: "network_flow_allowed", ActorType: domain.EventActorSystem, ActorID: "eng-a", PayloadJSON: `{"dst_ip":"203.0.113.5"}`},
		{Ts: base.Add(time.Second), Kind: "network_flow_denied", ActorType: domain.EventActorSystem, ActorID: "eng-a", PayloadJSON: `{"dst_ip":"203.0.113.6"}`},
	}
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", events, 9))

	all, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, 2)
	require.Equal(t, "network_flow_allowed", all[0].Kind)
	require.Equal(t, "network_flow_denied", all[1].Kind)
	require.Equal(t, all[0].Hash, all[1].PrevHash)
	require.NoError(t, st.VerifyEventChain(ctx))

	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(9), cursor)

	// Empty event list still advances the cursor.
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", nil, 12))
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(12), cursor)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Subsequent normal AppendEvent continues the same hash chain.
	appended, err := st.AppendEvent(ctx, domain.Event{
		Ts: base.Add(2 * time.Second), Kind: "other", ActorType: domain.EventActorSystem, PayloadJSON: `{}`,
	})
	require.NoError(t, err)
	require.Equal(t, all[1].Hash, appended.PrevHash)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestAppendEventsAndAdvanceRTNetCursorRollbackOnFailure(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedRTNetEngagement(t, st, "eng-a")
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", []domain.Event{
		{Kind: "seed", ActorType: domain.EventActorSystem, PayloadJSON: `{}`},
	}, 4))

	// Non-existent engagement causes the cursor FK upsert to fail; the events
	// appended in the same transaction must roll back.
	err := st.AppendEventsAndAdvanceRTNetCursor(ctx, "missing-eng", []domain.Event{
		{Kind: "should_rollback", ActorType: domain.EventActorSystem, PayloadJSON: `{}`},
	}, 10)
	require.Error(t, err)

	all, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Equal(t, "seed", all[0].Kind)
	require.NoError(t, st.VerifyEventChain(ctx))

	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(4), cursor)
	missingCursor, err := st.GetRTNetAuditCursor(ctx, "missing-eng")
	require.NoError(t, err)
	require.Equal(t, int64(0), missingCursor)

	// Cancelled context rolls back both events and cursor.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	err = st.AppendEventsAndAdvanceRTNetCursor(cancelCtx, "eng-a", []domain.Event{
		{Kind: "cancelled", ActorType: domain.EventActorSystem, PayloadJSON: `{}`},
	}, 99)
	require.Error(t, err)
	all, err = st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, 1)
	cursor, err = st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(4), cursor)
}

func TestRTNetAuditCursorSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rt.db")
	st, err := Open(ctx, dbPath)
	require.NoError(t, err)
	seedRTNetEngagement(t, st, "eng-a")
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", []domain.Event{
		{Kind: "network_flow_allowed", ActorType: domain.EventActorSystem, PayloadJSON: `{}`},
	}, 21))
	require.NoError(t, st.Close())

	st2, err := Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st2.Close() })
	cursor, err := st2.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(21), cursor)
	require.NoError(t, st2.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", []domain.Event{
		{Kind: "network_flow_denied", ActorType: domain.EventActorSystem, PayloadJSON: `{}`},
	}, 22))
	cursor, err = st2.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(22), cursor)
	all, err := st2.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, 2)
	require.NoError(t, st2.VerifyEventChain(ctx))
}

func TestAppendEventsAndAdvanceRTNetCursorConcurrentSerialized(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedRTNetEngagement(t, st, "eng-a")
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(seq int) {
			defer wg.Done()
			errs <- st.AppendEventsAndAdvanceRTNetCursor(ctx, "eng-a", []domain.Event{{
				Kind:        "network_flow_allowed",
				ActorType:   domain.EventActorSystem,
				ActorID:     "eng-a",
				PayloadJSON: `{"seq":` + time.Duration(seq).String() + `}`,
			}}, int64(seq))
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	all, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, n)
	require.NoError(t, st.VerifyEventChain(ctx))
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(n), cursor)

}

func TestAppendEventsAndAdvanceRTNetCursorCASRejectsStaleDrain(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedRTNetEngagement(t, st, "eng-a")
	ev := func(seq int) domain.Event {
		return domain.Event{Kind: "network_flow", ActorType: domain.EventActorSystem, ActorID: "rtnet",
			PayloadJSON: `{"seq":` + time.Duration(seq).String() + `}`}
	}
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursorCAS(ctx, "eng-a", 0, []domain.Event{ev(1)}, 1))
	// A concurrent drain that read the stale cursor before the first commit
	// must conflict and append nothing (no duplicate seq/events).
	err := st.AppendEventsAndAdvanceRTNetCursorCAS(ctx, "eng-a", 0, []domain.Event{ev(1)}, 1)
	require.ErrorIs(t, err, ErrConflict)
	all, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, 1)
	cursor, err := st.GetRTNetAuditCursor(ctx, "eng-a")
	require.NoError(t, err)
	require.Equal(t, int64(1), cursor)
	require.NoError(t, st.AppendEventsAndAdvanceRTNetCursorCAS(ctx, "eng-a", 1, []domain.Event{ev(2)}, 2))
	all, err = st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Len(t, all, 2)
	require.NoError(t, st.VerifyEventChain(ctx))
	require.Error(t, st.AppendEventsAndAdvanceRTNetCursorCAS(ctx, "eng-a", -1, nil, 3))
}
