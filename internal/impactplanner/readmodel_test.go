package impactplanner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestImpactReadModelConfirmedGoalsCampaignStateAndWithConfig(t *testing.T) {
	env := newPlannerEnv(t, []string{"rce_code_execution", "info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	base := env.newPlanner(PlannerConfig{MaxIterations: 5, MaxActions: 5, MaxNoProgress: 5}, nil)

	goals, err := base.ConfirmedGoals(env.ctx, env.engID)
	require.NoError(t, err)
	require.Equal(t, []string{"info_exposure", "rce_code_execution"}, goals)

	// Unknown/empty engagement fails closed without leaking IDs.
	_, err = base.ConfirmedGoals(env.ctx, "missing-engagement")
	require.Error(t, err)
	_, err = base.CampaignState(env.ctx, "missing-campaign")
	require.ErrorIs(t, err, ErrCampaignNotFound)

	// NormalizePlannerConfig and WithConfig expose the exact same normalized
	// defaults and per-campaign bounded config; clones share the process-wide
	// planner runtime so same-run claims/locks/cancellation are coordinated.
	norm, err := NormalizePlannerConfig(PlannerConfig{})
	require.NoError(t, err)
	require.Equal(t, defaultMaxIterations, norm.MaxIterations)
	require.Equal(t, defaultMaxNoProgress, norm.MaxNoProgress)
	_, err = NormalizePlannerConfig(PlannerConfig{MaxIterations: -1})
	require.ErrorIs(t, err, ErrInvalidPlannerConfig)

	perCampaign, err := base.WithConfig(PlannerConfig{MaxIterations: 1, MaxActions: 1, MaxNoProgress: 5})
	require.NoError(t, err)
	require.NotSame(t, base, perCampaign)

	summary, err := perCampaign.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonBudgetExhausted, summary.StopReason)
	require.Equal(t, 1, summary.Iterations)

	state, err := base.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, env.engID, state.EngagementID)
	require.Equal(t, env.runID, state.RunID)
	require.Equal(t, env.nodeID, state.NodeID)
	require.Equal(t, []string{"info_exposure", "rce_code_execution"}, state.Goals)
	require.Equal(t, CampaignStatusBudgetExhausted, state.Status)
	require.Equal(t, StopReasonBudgetExhausted, state.StopReason)
	require.Equal(t, 1, state.Iterations)
	require.Equal(t, 1, state.Actions)
	require.Equal(t, 1, state.BudgetAfter.IterationsUsed)
	require.Equal(t, 0, state.BudgetAfter.IterationsRemaining)
	require.True(t, state.CleanupComplete)
	require.NotEmpty(t, state.CleanupAttestationRef)
	require.Equal(t, CampaignStatusBudgetExhausted, CampaignStatusForStopReason(StopReasonBudgetExhausted))
	require.Equal(t, CampaignStatusStalled, CampaignStatusForStopReason(StopReasonStalled))
	require.Equal(t, CampaignStatusCompleted, CampaignStatusForStopReason(StopReasonGoalsComplete))
}

func TestImpactReadModelApprovalWaitStatusAndStop(t *testing.T) {
	action := testAction("test_gated", func(entry *ActionEntry) { entry.RequiresApproval = true })
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{action})
	p := env.newPlanner(PlannerConfig{MaxIterations: 2, MaxActions: 2, MaxNoProgress: 5}, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonApprovalWait, summary.StopReason)

	state, err := p.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, CampaignStatusApprovalWait, state.Status)
	require.Equal(t, StopReasonApprovalWait, state.StopReason)
	require.False(t, state.CleanupComplete)
	require.Equal(t, 0, state.Iterations)

	require.NoError(t, p.Stop(env.ctx, env.runID, "operator stop"))
	state, err = p.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, CampaignStatusStopped, state.Status)
	require.True(t, state.CleanupComplete)
	require.Equal(t, 0, state.Iterations)
}
