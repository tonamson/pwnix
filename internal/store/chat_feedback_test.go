package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func chatRewardsByID(t *testing.T, st *Store, trajectoryID string) map[string]domain.TrajectoryReward {
	t.Helper()
	rewards, err := st.ListTrajectoryRewards(context.Background(), trajectoryID)
	require.NoError(t, err)
	out := map[string]domain.TrajectoryReward{}
	for _, r := range rewards {
		out[r.ID] = r
	}
	return out
}

func seedChatTrajectory(t *testing.T, st *Store, id, engagementID, threadID string, at time.Time) {
	t.Helper()
	require.NoError(t, st.CreateTrajectory(context.Background(), domain.Trajectory{
		ID: id, EngagementID: engagementID, ThreadID: threadID, Status: "active", CreatedAt: at, UpdatedAt: at,
	}))
}

func TestChatFeedbackUpsertClearAndRatings(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

	fb, err := st.SetChatFeedback(ctx, ChatFeedback{MessageID: "m1", Source: ChatSourceAssistant, ThreadID: "th", Rating: 1, UpdatedAt: at})
	require.NoError(t, err)
	require.Equal(t, 1, fb.Rating)
	require.True(t, fb.CreatedAt.Equal(at))

	later := at.Add(time.Minute)
	fb, err = st.SetChatFeedback(ctx, ChatFeedback{MessageID: "m1", Source: ChatSourceAssistant, ThreadID: "th", Rating: -1, Reason: " wrong ", UpdatedAt: later})
	require.NoError(t, err)
	require.Equal(t, -1, fb.Rating)
	require.Equal(t, "wrong", fb.Reason)
	require.True(t, fb.CreatedAt.Equal(at), "created_at is kept on update")
	require.True(t, fb.UpdatedAt.Equal(later))

	ratings, err := st.ChatFeedbackRatings(ctx, ChatSourceAssistant, "th")
	require.NoError(t, err)
	require.Equal(t, map[string]int{"m1": -1}, ratings)

	for _, bad := range []ChatFeedback{
		{MessageID: "m2", Source: "other", ThreadID: "th", Rating: 1},
		{MessageID: "m2", Source: ChatSourceAssistant, ThreadID: "th", Rating: 0},
		{MessageID: "", Source: ChatSourceAssistant, ThreadID: "th", Rating: 1},
	} {
		_, err := st.SetChatFeedback(ctx, bad)
		require.Error(t, err)
	}

	require.NoError(t, st.DeleteChatFeedback(ctx, "m1"))
	require.NoError(t, st.DeleteChatFeedback(ctx, "m1"), "clearing twice is a no-op")
	_, err = st.GetChatFeedback(ctx, "m1")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestSyncChatRewardsAssistantThumbsAndActions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	newAssistantTestThread(t, st, "ath", at)

	// No trajectory yet: sync is a no-op.
	require.NoError(t, st.SyncChatRewards(ctx, "ath"))

	seedChatTrajectory(t, st, "tr-ath", engID, "ath", at)
	// A non-chat reward on the same trajectory must survive syncs.
	require.NoError(t, st.CreateTrajectoryReward(ctx, domain.TrajectoryReward{
		ID: "keep", TrajectoryID: "tr-ath", Source: domain.RewardSourceRoute, Metric: "token_efficiency", Value: 1, Weight: 0.25, CreatedAt: at,
	}))

	_, err := st.SetChatFeedback(ctx, ChatFeedback{MessageID: "up", Source: ChatSourceAssistant, ThreadID: "ath", Rating: 1, UpdatedAt: at})
	require.NoError(t, err)
	_, err = st.SetChatFeedback(ctx, ChatFeedback{MessageID: "down", Source: ChatSourceAssistant, ThreadID: "ath", Rating: -1, UpdatedAt: at})
	require.NoError(t, err)

	ts := formatTime(at)
	for _, a := range []struct{ id, status, confirmedAt string }{
		{"act-ok", domain.AssistantActionSucceeded, ts},
		{"act-fail", domain.AssistantActionFailed, ts},
		{"act-rej", domain.AssistantActionRejected, ""},
		{"act-exp", domain.AssistantActionExpired, ""},
		{"act-pending", domain.AssistantActionPending, ""},
		{"act-sup", domain.AssistantActionSuperseded, ""},
	} {
		_, err := st.DB().ExecContext(ctx, `INSERT INTO assistant_actions (id, thread_id, request_message_id, action_type, target_key, status, payload_json, payload_hash, summary_json, created_at, updated_at, expires_at, confirmed_at)
			VALUES (?, 'ath', 'req', 'engagement_create', ?, ?, '{}', 'h-'||?, '{}', ?, ?, ?, ?)`, a.id, a.id, a.status, a.id, ts, ts, ts, a.confirmedAt)
		require.NoError(t, err)
	}

	require.NoError(t, st.SyncChatRewards(ctx, "ath"))
	require.NoError(t, st.SyncChatRewards(ctx, "ath"), "sync is idempotent")
	got := chatRewardsByID(t, st, "tr-ath")
	require.Len(t, got, 7)
	require.Contains(t, got, "keep")
	require.Equal(t, "operator_thumbs_up", got["chat:fb:up"].Metric)
	require.Equal(t, domain.RewardSourceOperator, got["chat:fb:up"].Source)
	require.Equal(t, 1.0, got["chat:fb:up"].Value*got["chat:fb:up"].Weight)
	require.Equal(t, -1.0, got["chat:fb:down"].Value*got["chat:fb:down"].Weight)
	require.Equal(t, "action_confirmed", got["chat:action:act-ok"].Metric)
	require.Greater(t, got["chat:action:act-ok"].Weight, 0.0)
	require.Equal(t, "action_confirmed", got["chat:action:act-fail"].Metric, "operator confirmed; execution failure is not the model's preference signal")
	require.Equal(t, "action_rejected", got["chat:action:act-rej"].Metric)
	require.Less(t, got["chat:action:act-rej"].Weight, 0.0)
	require.Equal(t, "action_expired", got["chat:action:act-exp"].Metric)
	require.Less(t, got["chat:action:act-exp"].Weight, 0.0)
	require.Contains(t, got["chat:fb:up"].DetailsJSON, `"chat_source":"assistant"`)

	// Clearing a rating removes its reward on the next sync.
	require.NoError(t, st.DeleteChatFeedback(ctx, "down"))
	require.NoError(t, st.SyncChatRewards(ctx, "ath"))
	got = chatRewardsByID(t, st, "tr-ath")
	require.NotContains(t, got, "chat:fb:down")
	require.Len(t, got, 6)

	// SyncAllChatRewards covers chat threads with trajectories.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM trajectory_rewards WHERE id LIKE 'chat:%'`)
	require.NoError(t, err)
	require.NoError(t, st.SyncAllChatRewards(ctx))
	require.Len(t, chatRewardsByID(t, st, "tr-ath"), 6)
}

func TestSyncChatRewardsSupervisorCampaignAttribution(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	for _, th := range []struct {
		id string
		at time.Time
	}{{"sup-a", t0}, {"sup-b", t0.Add(time.Second)}} {
		require.NoError(t, st.CreateSupervisorThread(ctx, domain.SupervisorThread{ID: th.id, EngagementID: engID, CreatedAt: th.at, UpdatedAt: th.at}))
	}
	seedChatTrajectory(t, st, "tr-a", engID, "sup-a", t0)
	seedChatTrajectory(t, st, "tr-b", engID, "sup-b", t0)
	// sup-b talks at t0+10m, so proposals after that belong to sup-b; the
	// earlier one (no prior messages) falls back to the earliest thread sup-a.
	require.NoError(t, st.AppendSupervisorMessage(ctx, domain.SupervisorMessage{ID: "msg-b", ThreadID: "sup-b", Role: domain.SupervisorRoleOperator, ContentJSON: "{}", CreatedAt: t0.Add(10 * time.Minute)}))
	require.NoError(t, st.AppendSupervisorMessage(ctx, domain.SupervisorMessage{ID: "rep-b", ThreadID: "sup-b", Role: domain.SupervisorRoleSupervisor, ContentJSON: "{}", CreatedAt: t0.Add(11 * time.Minute)}))

	ts := func(d time.Duration) string { return formatTime(t0.Add(d)) }
	exec := func(q string, args ...any) {
		_, err := st.DB().ExecContext(ctx, q, args...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO campaign_briefs (id, engagement_id, version, status, brief_json, target_snapshot_hash, content_hash, created_by, approved_at, created_at) VALUES
		('brief-1', ?, 1, 'superseded', '{}', 'h', 'h', 'supervisor', '', ?),
		('brief-2', ?, 2, 'approved', '{}', 'h', 'h', 'supervisor', ?, ?)`, engID, ts(time.Minute), engID, ts(13*time.Minute), ts(12*time.Minute))
	exec(`INSERT INTO campaign_plans (id, engagement_id, iteration, kind, status, plan_json, content_hash, approved_at, created_at) VALUES
		('plan-1', ?, 1, 'initial', 'running', '{}', 'h', ?, ?),
		('plan-2', ?, 2, 'update', 'proposed', '{}', 'h', '', ?)`, engID, ts(15*time.Minute), ts(14*time.Minute), engID, ts(16*time.Minute))
	exec(`INSERT INTO campaign_scope_proposals (id, engagement_id, status, delta_json, created_at, approved_at) VALUES
		('scope-1', ?, 'rejected', '{}', ?, '')`, engID, ts(12*time.Minute))

	require.NoError(t, st.SyncEngagementChatRewards(ctx, engID))
	a := chatRewardsByID(t, st, "tr-a")
	require.Len(t, a, 1)
	require.Equal(t, "campaign_brief_superseded", a["chat:campaign:brief:brief-1"].Metric)
	require.Less(t, a["chat:campaign:brief:brief-1"].Weight, 0.0)

	b := chatRewardsByID(t, st, "tr-b")
	require.Len(t, b, 3, "proposed plan-2 is undecided and yields no reward")
	require.Equal(t, "campaign_brief_approved", b["chat:campaign:brief:brief-2"].Metric)
	require.Greater(t, b["chat:campaign:brief:brief-2"].Weight, 0.0)
	require.Equal(t, "campaign_plan_approved", b["chat:campaign:plan:plan-1"].Metric)
	require.Equal(t, "campaign_scope_rejected", b["chat:campaign:scope:scope-1"].Metric)
	require.Less(t, b["chat:campaign:scope:scope-1"].Weight, 0.0)
	require.Equal(t, domain.RewardSourceApproval, b["chat:campaign:plan:plan-1"].Source)

	// Thumbs on a supervisor reply land on the supervisor trajectory.
	_, err := st.SetChatFeedback(ctx, ChatFeedback{MessageID: "rep-b", Source: ChatSourceSupervisor, ThreadID: "sup-b", Rating: 1})
	require.NoError(t, err)
	require.NoError(t, st.SyncChatRewards(ctx, "sup-b"))
	require.Contains(t, chatRewardsByID(t, st, "tr-b"), "chat:fb:rep-b")
	got, err := st.GetSupervisorMessage(ctx, "rep-b")
	require.NoError(t, err)
	require.Equal(t, "sup-b", got.ThreadID)
	_, err = st.GetSupervisorMessage(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
}
