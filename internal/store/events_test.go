package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func seedFilterEvents(t *testing.T, st *Store) (base time.Time, events []domain.Event) {
	t.Helper()
	ctx := context.Background()
	base = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	runA, runB := "run-a", "run-b"
	seeds := []domain.Event{
		{RunID: &runA, Ts: base, Kind: "run.created", ActorType: domain.EventActorSystem, NodeID: "n1", PayloadJSON: `{"step":1}`},
		{RunID: &runA, Ts: base.Add(time.Hour), Kind: "tool.call", ActorType: domain.EventActorTool, ActorID: "tool-1", PayloadJSON: `{"step":2}`},
		{RunID: &runB, Ts: base.Add(2 * time.Hour), Kind: "tool.call", ActorType: domain.EventActorTool, ActorID: "tool-2", PayloadJSON: `{"step":3}`},
		{Ts: base.Add(3 * time.Hour), Kind: "approval", ActorType: domain.EventActorOperator, ActorID: "op-1", PayloadJSON: `{"step":4}`},
	}
	for _, ev := range seeds {
		appended, err := st.AppendEvent(ctx, ev)
		require.NoError(t, err)
		events = append(events, appended)
	}
	return base, events
}

func seqs(events []domain.Event) []int64 {
	out := make([]int64, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.Seq)
	}
	return out
}

func TestListEventsFilteredEmptyAndValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	empty, err := st.ListEventsFiltered(ctx, EventFilter{})
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)

	_, err = st.ListEventsFiltered(ctx, EventFilter{Limit: -1})
	require.ErrorIs(t, err, ErrInvalidEventQuery)
	_, err = st.ListEventsFiltered(ctx, EventFilter{AfterSeq: -1})
	require.ErrorIs(t, err, ErrInvalidEventQuery)

	since := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	until := since.Add(-time.Second)
	_, err = st.ListEventsFiltered(ctx, EventFilter{Since: &since, Until: &until})
	require.ErrorIs(t, err, ErrInvalidEventQuery)

	// Equal since/until is valid (inclusive boundary).
	equal, err := st.ListEventsFiltered(ctx, EventFilter{Since: &since, Until: &since})
	require.NoError(t, err)
	require.Empty(t, equal)
}

func TestListEventsFilteredFiltersAndBoundaries(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base, events := seedFilterEvents(t, st)

	// All events, ascending seq, non-nil slice.
	all, err := st.ListEventsFiltered(ctx, EventFilter{})
	require.NoError(t, err)
	require.Equal(t, seqs(events), seqs(all))

	// Run filter.
	byRun, err := st.ListEventsFiltered(ctx, EventFilter{RunID: "run-a"})
	require.NoError(t, err)
	require.Equal(t, []int64{events[0].Seq, events[1].Seq}, seqs(byRun))

	// Kind filter.
	byKind, err := st.ListEventsFiltered(ctx, EventFilter{Kind: "tool.call"})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq, events[2].Seq}, seqs(byKind))

	// Actor filters.
	byActorType, err := st.ListEventsFiltered(ctx, EventFilter{ActorType: domain.EventActorTool})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq, events[2].Seq}, seqs(byActorType))

	byActorID, err := st.ListEventsFiltered(ctx, EventFilter{ActorID: "tool-2"})
	require.NoError(t, err)
	require.Equal(t, []int64{events[2].Seq}, seqs(byActorID))

	// Inclusive time boundaries.
	since := base.Add(time.Hour)
	until := base.Add(2 * time.Hour)
	bySince, err := st.ListEventsFiltered(ctx, EventFilter{Since: &since})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq, events[2].Seq, events[3].Seq}, seqs(bySince))

	byUntil, err := st.ListEventsFiltered(ctx, EventFilter{Until: &until})
	require.NoError(t, err)
	require.Equal(t, []int64{events[0].Seq, events[1].Seq, events[2].Seq}, seqs(byUntil))

	byRange, err := st.ListEventsFiltered(ctx, EventFilter{Since: &since, Until: &until})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq, events[2].Seq}, seqs(byRange))

	// Equal since/until matches exactly that timestamp.
	exact, err := st.ListEventsFiltered(ctx, EventFilter{Since: &since, Until: &since})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq}, seqs(exact))

	// Non-UTC bounds are normalized.
	loc := time.FixedZone("UTC+7", 7*3600)
	local := base.Add(time.Hour).In(loc)
	normalized, err := st.ListEventsFiltered(ctx, EventFilter{Since: &local, Until: &local})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq}, seqs(normalized))

	// Combined filters.
	combined, err := st.ListEventsFiltered(ctx, EventFilter{
		RunID:     "run-a",
		Kind:      "tool.call",
		ActorType: domain.EventActorTool,
		ActorID:   "tool-1",
		Since:     &since,
		Until:     &until,
		AfterSeq:  events[0].Seq,
		Limit:     1,
	})
	require.NoError(t, err)
	require.Equal(t, []int64{events[1].Seq}, seqs(combined))

	// No matches returns non-nil empty slice.
	none, err := st.ListEventsFiltered(ctx, EventFilter{Kind: "missing"})
	require.NoError(t, err)
	require.NotNil(t, none)
	require.Empty(t, none)

	// AfterSeq and limit.
	after, err := st.ListEventsFiltered(ctx, EventFilter{AfterSeq: events[1].Seq})
	require.NoError(t, err)
	require.Equal(t, []int64{events[2].Seq, events[3].Seq}, seqs(after))

	limited, err := st.ListEventsFiltered(ctx, EventFilter{Limit: 2})
	require.NoError(t, err)
	require.Equal(t, []int64{events[0].Seq, events[1].Seq}, seqs(limited))

	// Limit above the cap is accepted (and clamped to 10000).
	capped, err := st.ListEventsFiltered(ctx, EventFilter{Limit: 10001})
	require.NoError(t, err)
	require.Len(t, capped, 4)
}

func TestListEventsFilteredDefaultLimit(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for i := 0; i < 105; i++ {
		_, err := st.AppendEvent(ctx, domain.Event{
			Kind: "bulk", ActorType: domain.EventActorSystem,
			Ts: time.Date(2026, 12, 17, 0, 0, i, 0, time.UTC),
		})
		require.NoError(t, err)
	}
	got, err := st.ListEventsFiltered(ctx, EventFilter{})
	require.NoError(t, err)
	require.Len(t, got, 100)
	require.Equal(t, int64(1), got[0].Seq)
	require.Equal(t, int64(100), got[99].Seq)

	// Negative limit remains invalid, zero means default.
	_, err = st.ListEventsFiltered(ctx, EventFilter{Limit: -1})
	require.True(t, errors.Is(err, ErrInvalidEventQuery))
}
