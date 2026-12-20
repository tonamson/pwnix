package campaign

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func campaignChatRewards(t *testing.T, st *store.Store, trajectoryID string) map[string]float64 {
	t.Helper()
	rewards, err := st.ListTrajectoryRewards(context.Background(), trajectoryID)
	require.NoError(t, err)
	out := map[string]float64{}
	for _, r := range rewards {
		out[r.Metric] += r.Value * r.Weight
	}
	return out
}

func seedCampaignChatTrajectory(t *testing.T, st *store.Store, engID, threadID string) string {
	t.Helper()
	id := "tr-" + threadID
	require.NoError(t, st.CreateTrajectory(context.Background(), domain.Trajectory{
		ID: id, EngagementID: engID, ThreadID: threadID, Status: "active", CreatedAt: campaignTestNow, UpdatedAt: campaignTestNow,
	}))
	return id
}

func TestCampaignConfirmationsRecordSupervisorChatRewards(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, thread, err := svc.CreateDraft(ctx, "reward audit", "")
	require.NoError(t, err)
	trID := seedCampaignChatTrajectory(t, st, eng.ID, thread.ID)

	brief, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
	require.NoError(t, err)
	_, err = svc.ConfirmBrief(ctx, eng.ID, brief.Version, "I confirm I am authorized", brief.TargetSnapshotHash, nil)
	require.NoError(t, err)
	require.Equal(t, map[string]float64{"campaign_brief_approved": 1}, campaignChatRewards(t, st, trID))

	plan, err := svc.ProposePlan(ctx, eng.ID, PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial",
		PlanJSON: json.RawMessage(`{"steps":["recon"]}`), ReasonJSON: json.RawMessage(`{"why":"start"}`),
	})
	require.NoError(t, err)
	_, err = svc.ConfirmPlan(ctx, eng.ID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	require.Equal(t, 1.0, campaignChatRewards(t, st, trID)["campaign_plan_approved"])

	// An operator-rejected scope proposal is a negative signal for the thread.
	proposal, err := svc.ProposeScopeUpdate(ctx, eng.ID, ScopeDeltaInput{Add: []ScopeRuleSpec{{
		Type: string(domain.ScopeURL), Value: "http://172.33.10.21:8080", Note: "second host",
	}}, Attestation: "operator confirmed testing rights"})
	require.NoError(t, err)
	require.NoError(t, st.UpdateCampaignScopeProposalStatus(ctx, proposal.ID, domain.ScopeProposalRejected, "", campaignTestNow))
	require.NoError(t, st.SyncEngagementChatRewards(ctx, eng.ID))
	require.Equal(t, -1.0, campaignChatRewards(t, st, trID)["campaign_scope_rejected"])
}

func TestCampaignConfirmSucceedsWhenChatRewardWriteFails(t *testing.T) {
	ctx := context.Background()
	svc, st := newCampaignService(t)
	eng, thread, err := svc.CreateDraft(ctx, "reward failure", "")
	require.NoError(t, err)
	trID := seedCampaignChatTrajectory(t, st, eng.ID, thread.ID)
	_, err = st.DB().ExecContext(ctx, `CREATE TRIGGER fail_rewards BEFORE INSERT ON trajectory_rewards BEGIN SELECT RAISE(ABORT, 'reward write failed'); END`)
	require.NoError(t, err)

	brief, err := svc.ProposeBrief(ctx, eng.ID, validBriefInput())
	require.NoError(t, err)
	confirmed, err := svc.ConfirmBrief(ctx, eng.ID, brief.Version, "I confirm I am authorized", brief.TargetSnapshotHash, nil)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignBriefApproved, confirmed.Status)
	require.Empty(t, campaignChatRewards(t, st, trID))
}
