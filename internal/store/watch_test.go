package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func TestSettingsRoundTripAndDelete(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	_, err := st.GetSetting(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, st.PutSetting(ctx, "watch:eng-1", "v1", now))
	got, err := st.GetSetting(ctx, "watch:eng-1")
	require.NoError(t, err)
	require.Equal(t, "v1", got)

	require.NoError(t, st.PutSetting(ctx, "watch:eng-1", "v2", now.Add(time.Minute)))
	got, err = st.GetSetting(ctx, "watch:eng-1")
	require.NoError(t, err)
	require.Equal(t, "v2", got)

	require.NoError(t, st.DeleteSetting(ctx, "watch:eng-1"))
	_, err = st.GetSetting(ctx, "watch:eng-1")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteSetting(ctx, "watch:eng-1"), ErrNotFound)
}

func TestListActiveJobsByKind(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	insert := func(id, kind, status string, payload string) {
		_, err := st.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`,
			id, kind, []byte(payload), status, formatTime(now), formatTime(now), formatTime(now))
		require.NoError(t, err)
	}
	insert("j1", "cve_watch", "queued", `{"engagement_id":"eng-1"}`)
	insert("j2", "cve_watch", "leased", `{"engagement_id":"eng-2"}`)
	insert("j3", "cve_watch", "done", `{"engagement_id":"eng-3"}`)
	insert("j4", "cve_watch", "failed", `{"engagement_id":"eng-4"}`)
	insert("j5", "run", "queued", `{"run_id":"run-1"}`)

	jobs, err := st.ListActiveJobsByKind(ctx, "cve_watch")
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	require.Equal(t, "j1", jobs[0].ID)
	require.Equal(t, "cve_watch", jobs[0].Kind)
	require.Equal(t, "queued", jobs[0].Status)
	require.JSONEq(t, `{"engagement_id":"eng-1"}`, string(jobs[0].Payload))
	require.Equal(t, "j2", jobs[1].ID)
	require.Equal(t, "leased", jobs[1].Status)

	none, err := st.ListActiveJobsByKind(ctx, "missing")
	require.NoError(t, err)
	require.Empty(t, none)
}

func TestListCaseItemsByEngagementAndEventsByKindActor(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "E1", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-2", Name: "E2", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: "run-1", EngagementID: "eng-1", Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{ID: "run-2", EngagementID: "eng-2", Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now}))
	mkItem := func(id, runID, title string, created time.Time) {
		require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
			ID: id, RunID: runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: title, ContentJSON: `{}`,
			ArtifactRefsJSON: "[]", CreatedAt: created, UpdatedAt: created,
		}))
	}
	mkItem("c1", "run-1", "one", now)
	mkItem("c2", "run-2", "other", now)
	mkItem("c3", "run-1", "two", now.Add(time.Second))
	mkItem("c4", "", "orphan", now)

	items, err := st.ListCaseItemsByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.Equal(t, "c1", items[0].ID)
	require.Equal(t, "c3", items[1].ID)

	_, err = st.AppendEvent(ctx, domain.Event{Kind: "cve_watch_match", ActorType: domain.EventActorSystem, ActorID: "eng-1", PayloadJSON: `{"cve_id":"CVE-1"}`, Ts: now})
	require.NoError(t, err)
	_, err = st.AppendEvent(ctx, domain.Event{Kind: "cve_watch_match", ActorType: domain.EventActorSystem, ActorID: "eng-2", PayloadJSON: `{"cve_id":"CVE-2"}`, Ts: now})
	require.NoError(t, err)
	_, err = st.AppendEvent(ctx, domain.Event{Kind: "cve_watch_run", ActorType: domain.EventActorSystem, ActorID: "eng-1", PayloadJSON: `{}`, Ts: now})
	require.NoError(t, err)

	events, err := st.ListEventsByKindAndActor(ctx, "cve_watch_match", "eng-1")
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.JSONEq(t, `{"cve_id":"CVE-1"}`, events[0].PayloadJSON)
	require.Equal(t, int64(1), events[0].Seq)

	other, err := st.ListEventsByKindAndActor(ctx, "cve_watch_match", "eng-2")
	require.NoError(t, err)
	require.Len(t, other, 1)
	require.Equal(t, int64(2), other[0].Seq)
}

func TestListRecentEventsReturnsNewestInSequenceOrder(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	runID := "run-recent"
	for i := 0; i < 250; i++ {
		_, err := st.AppendEvent(ctx, domain.Event{
			RunID: &runID, Ts: now, Kind: "tool_result",
			ActorType: domain.EventActorTool, ActorID: "http_fetch",
			PayloadJSON: `{"seq_marker":` + itoa(i) + `}`,
		})
		require.NoError(t, err)
	}
	recent, err := st.ListRecentEvents(ctx, &runID, 200)
	require.NoError(t, err)
	require.Len(t, recent, 200)
	require.Equal(t, int64(51), recent[0].Seq)
	require.Equal(t, int64(250), recent[len(recent)-1].Seq)
	for i := 1; i < len(recent); i++ {
		require.Greater(t, recent[i].Seq, recent[i-1].Seq)
	}
	otherRun := "run-other"
	_, err = st.AppendEvent(ctx, domain.Event{
		RunID: &otherRun, Ts: now, Kind: "tool_result",
		ActorType: domain.EventActorTool, ActorID: "other-run",
		PayloadJSON: `{}`,
	})
	require.NoError(t, err)
	recent, err = st.ListRecentEvents(ctx, &runID, 3)
	require.NoError(t, err)
	require.Len(t, recent, 3)
	require.Equal(t, int64(248), recent[0].Seq)
	require.Equal(t, int64(250), recent[2].Seq)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
