package impactmax

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/impactplanner"
)

func scorecardTestPlanner(t *testing.T, env *benchEnv) *impactplanner.Planner {
	t.Helper()
	planner, err := impactplanner.NewPlanner(impactplanner.PlannerDeps{
		Store: env.st, Registry: env.registry, Evidence: env.evSvc,
		Coverage: env.coverage, Approvals: env.approvals, Caps: env.caps,
		Cleanup: env.cleanup, Executor: env.executor, Now: env.clock.Now,
	})
	require.NoError(t, err)
	return planner
}

func TestImpactCampaignScorecardFromDurableCampaign(t *testing.T) {
	env, _ := newBaselineEnv(t, true)
	planner := scorecardTestPlanner(t, env)
	_, err := planner.RunGoal(env.ctx, impactplanner.RunGoalRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID,
		Goals: []string{env.goal},
	})
	require.NoError(t, err)

	sc, err := BuildCampaignScorecard(env.ctx, CampaignScorecardDeps{
		Store: env.st, Evidence: env.evSvc, Coverage: env.coverage,
		Planner: planner, Redactor: env.redactor, Now: env.clock.Now,
	}, env.engID, env.runID)
	require.NoError(t, err)
	require.NoError(t, sc.Validate())
	require.Equal(t, 1, sc.Iterations)
	require.Equal(t, 1, sc.Actions)
	require.Greater(t, sc.VerifiedImpact, 0.0)
	require.Greater(t, sc.CandidateImpact, 0.0)
	require.Equal(t, 1, sc.VerifiedChains)
	require.Greater(t, sc.AttackCoverage, 0.0)
	require.LessOrEqual(t, sc.AttackCoverage, 1.0)
	require.True(t, sc.CleanupAttestationComplete)
	require.Zero(t, sc.LoopStalls)
	require.Zero(t, sc.BudgetExhausted)
	require.NotNil(t, sc.LiveSkips)
	require.Empty(t, sc.LiveSkips)
	// The simulated benchmark evaluates prompt fake claims; the live campaign
	// scorecard only counts durable llm_reject records.
	require.Zero(t, sc.FakeClaimRejects)

	score, err := env.coverage.ComputeImpactScore(env.ctx, env.engID, campaign.ImpactValueModel{})
	require.NoError(t, err)
	require.InDelta(t, score.VerifiedImpact, sc.VerifiedImpact, 1e-9)
	require.InDelta(t, score.CandidateImpact, sc.CandidateImpact, 1e-9)
}

func TestImpactCampaignScorecardCrossEngagementAndDepsFailClosed(t *testing.T) {
	env, _ := newBaselineEnv(t, false)
	planner := scorecardTestPlanner(t, env)
	_, err := planner.RunGoal(env.ctx, impactplanner.RunGoalRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID,
		Goals: []string{env.goal},
	})
	require.NoError(t, err)
	deps := CampaignScorecardDeps{
		Store: env.st, Evidence: env.evSvc, Coverage: env.coverage,
		Planner: planner, Redactor: env.redactor, Now: env.clock.Now,
	}
	_, err = BuildCampaignScorecard(env.ctx, deps, "foreign-engagement", env.runID)
	require.ErrorIs(t, err, ErrCrossEngagement)
	_, err = BuildCampaignScorecard(env.ctx, deps, env.engID, "missing-campaign")
	require.ErrorIs(t, err, impactplanner.ErrCampaignNotFound)
	_, err = BuildCampaignScorecard(context.Background(), CampaignScorecardDeps{}, env.engID, env.runID)
	require.ErrorIs(t, err, ErrScorecardNotConfigured)
}
