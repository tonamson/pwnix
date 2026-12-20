package campaign

import (
	"context"
	"encoding/json"
	"strings"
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

func validTestWaiverMap() map[string]any {
	return map[string]any{
		"reason":     "owner accepts partial coverage gap",
		"waived_at":  "2026-12-20T12:00:00.000000000Z",
		"waived_by":  "operator",
		"incomplete": true,
		"state":      "iterating",
	}
}

func marshalTestWaiver(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	doc := validTestWaiverMap()
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return string(raw)
}

func invalidWaiverCases(t *testing.T) []struct {
	name string
	raw  string
} {
	t.Helper()
	valid, err := json.Marshal(validTestWaiverMap())
	require.NoError(t, err)
	return []struct {
		name string
		raw  string
	}{
		{"malformed json", "{"},
		{"json array", "[]"},
		{"json null", "null"},
		{"empty object", "{}"},
		{"bogus object", `{"bogus":true}`},
		{"non operator", marshalTestWaiver(t, func(m map[string]any) { m["waived_by"] = "supervisor" })},
		{"incomplete false", marshalTestWaiver(t, func(m map[string]any) { m["incomplete"] = false })},
		{"short reason", marshalTestWaiver(t, func(m map[string]any) { m["reason"] = "short" })},
		{"nine rune reason", marshalTestWaiver(t, func(m map[string]any) { m["reason"] = "123456789" })},
		{"padded short reason", marshalTestWaiver(t, func(m map[string]any) { m["reason"] = "   123456789   " })},
		{"missing reason", marshalTestWaiver(t, func(m map[string]any) { delete(m, "reason") })},
		{"missing waived_by", marshalTestWaiver(t, func(m map[string]any) { delete(m, "waived_by") })},
		{"missing incomplete", marshalTestWaiver(t, func(m map[string]any) { delete(m, "incomplete") })},
		{"missing waived_at", marshalTestWaiver(t, func(m map[string]any) { delete(m, "waived_at") })},
		{"empty waived_at", marshalTestWaiver(t, func(m map[string]any) { m["waived_at"] = "" })},
		{"invalid waived_at", marshalTestWaiver(t, func(m map[string]any) { m["waived_at"] = "not-a-timestamp" })},
		{"date only waived_at", marshalTestWaiver(t, func(m map[string]any) { m["waived_at"] = "2026-12-20" })},
		{"missing state", marshalTestWaiver(t, func(m map[string]any) { delete(m, "state") })},
		{"invalid state", marshalTestWaiver(t, func(m map[string]any) { m["state"] = "draft" })},
		{"unknown extra field", marshalTestWaiver(t, func(m map[string]any) { m["bogus"] = true })},
		{"invalid optional hash", marshalTestWaiver(t, func(m map[string]any) { m["convergence_audit_hash"] = 123 })},
		{"invalid optional gaps", marshalTestWaiver(t, func(m map[string]any) { m["gaps"] = "not-an-array" })},
		{"trailing json", string(valid) + ` {}`},
	}
}

func TestReviewWaiverRecordedRequiresValidOperatorSchema(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedCampaignEngagement(t, st)

	validWithOptional := marshalTestWaiver(t, func(m map[string]any) {
		m["convergence_audit_hash"] = "sha256:" + strings.Repeat("a", 64)
		m["gaps"] = []any{map[string]any{"kind": "coverage_open", "reason": "status is untested"}}
	})
	cases := []struct {
		name string
		raw  string
	}{
		{"valid minimal schema", marshalTestWaiver(t, nil)},
		{"valid with optional convergence fields", validWithOptional},
	}
	cases = append(cases, invalidWaiverCases(t)...)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.name == "valid minimal schema" || tc.name == "valid with optional convergence fields"
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_states SET waiver_json=? WHERE engagement_id=?`, tc.raw, eng.ID)
			require.NoError(t, err)
			require.Equal(t, want, hasRecordedWaiver(tc.raw), "direct schema validator")
			review, err := cs.Review(ctx, eng.ID)
			require.NoError(t, err)
			var caps map[string]any
			require.NoError(t, json.Unmarshal(review.CapsStatus, &caps))
			require.Equal(t, want, caps["waiver_recorded"], "Review waiver_recorded")
		})
	}
}

func TestReviewRealOperatorWaiverRecorded(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	state.State = domain.CampaignIterating
	state.UpdatedAt = coverageTestNow
	require.NoError(t, st.UpdateCampaignState(ctx, *state))

	svc := NewService(st)
	require.NoError(t, svc.WaiveReport(ctx, eng.ID, "owner accepts partial report because caps were reached"))
	state, err = st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, hasRecordedWaiver(state.WaiverJSON))
	review, err := cs.Review(ctx, eng.ID)
	require.NoError(t, err)
	var caps map[string]any
	require.NoError(t, json.Unmarshal(review.CapsStatus, &caps))
	require.Equal(t, true, caps["waiver_recorded"])
}
