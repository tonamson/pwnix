package campaign

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func createCoverageTestFinding(t *testing.T, st *store.Store, engagementID, id, status string) {
	t.Helper()
	f := domain.Finding{
		ID: id, EngagementID: engagementID, RunID: "run-1", NodeID: "node-1",
		Title: "finding " + id, Severity: domain.SeverityHigh, VulnClass: "xss",
		Status: domain.FindingStatus(status), Summary: "summary", Impact: "impact",
		Remediation: "fix", Confidence: 0.9, ProvenanceAgent: "analyst",
		ProvenanceNode: "node-1", CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateFinding(context.Background(), f))
}

func TestReviewCountsOpenIDsFindingsAndCaps(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedCampaignEngagement(t, st)

	verified, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageEndpoint, DedupeKey: "endpoint:GET:/verified",
		Title: "verified endpoint", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, verified.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	leadA, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageReconLead, DedupeKey: "lead:a",
		Title: "lead a", Source: "recon",
	})
	require.NoError(t, err)
	leadB, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageReconLead, DedupeKey: "lead:b",
		Title: "lead b", Source: "recon",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, leadB.ID, domain.CoverageSkipped, string(domain.SkipOutOfScope), "", "owner", nil, nil))

	chain, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageChainCandidate, DedupeKey: "chain:1",
		Title: "chain", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, chain.ID, domain.CoverageInProgress, "", "", "supervisor", nil, nil))

	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin",
		Title: "admin ATO", Source: "supervisor",
	})
	require.NoError(t, err)

	hypothesis, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageHypothesis, DedupeKey: "hyp:1",
		Title: "hypothesis", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, hypothesis.ID, domain.CoverageBlocked, "", "needs lab", "supervisor", nil, nil))

	createCoverageTestFinding(t, st, eng.ID, "finding-verified", string(domain.FindingStatusVerified))
	createCoverageTestFinding(t, st, eng.ID, "finding-candidate", string(domain.FindingStatusCandidate))
	createCoverageTestFinding(t, st, eng.ID, "finding-rejected", string(domain.FindingStatusRejected))

	review, err := cs.Review(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, eng.ID, review.EngagementID)
	require.Equal(t, domain.CampaignDraft, review.State.State)
	require.Equal(t, eng.ID, review.State.EngagementID)
	require.Equal(t, 1, review.FindingsVerified)
	require.Equal(t, 2, review.FindingsUnverified)
	require.Equal(t, map[string]int{
		string(domain.CoverageVerified):   1,
		string(domain.CoverageUntested):   2,
		string(domain.CoverageSkipped):    1,
		string(domain.CoverageInProgress): 1,
		string(domain.CoverageBlocked):    1,
	}, review.CoverageByStatus)
	require.Equal(t, []string{leadA.ID}, review.OpenLeadIDs)
	require.Equal(t, []string{chain.ID}, review.OpenChainIDs)
	require.Equal(t, []string{goal.ID}, review.OpenImpactGoalIDs)
	require.True(t, coverageTestNow.Equal(review.GeneratedAt))

	require.NotEmpty(t, review.CapsStatus)
	var caps map[string]any
	require.NoError(t, json.Unmarshal(review.CapsStatus, &caps))
	require.Equal(t, float64(6), caps["coverage_items"])
	require.Equal(t, float64(MaxCoverageItemsPerCampaign), caps["campaign_item_limit"])
	require.Equal(t, float64(MaxCoverageItemsPerRun), caps["per_run_item_limit"])
	require.NotNil(t, caps["caps"])
	require.Contains(t, caps, "counters")
	require.Contains(t, caps, "active_runs")

	// Deterministic output for fixed Now.
	review2, err := cs.Review(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, review, review2)
}

func TestReviewRequiresCampaignState(t *testing.T) {
	cs, _ := newCoverageService(t)
	ctx := context.Background()
	_, err := cs.Review(ctx, "missing")
	require.ErrorIs(t, err, store.ErrNotFound)
}
