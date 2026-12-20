package campaign

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/verify"
)

func convergenceGapKinds(audit ConvergenceAudit) []string {
	out := make([]string, 0, len(audit.Gaps))
	for _, gap := range audit.Gaps {
		out = append(out, gap.Kind)
	}
	return out
}

func convergenceEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestConvergenceAuditBlocksOpenItemsAndProducesStableHash(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	before, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)

	in, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
		DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.NotEmpty(t, audit.Gaps)
	require.NotEmpty(t, audit.AuditHash)
	require.NotEmpty(t, audit.Inputs)

	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, in.ID, domain.CoverageVerified, "", "verified by verifier evidence", "verifier", nil, nil))
	audit2, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit2.Passed)
	require.Empty(t, audit2.Gaps)
	require.NotEmpty(t, audit2.AuditHash)
	require.NotEqual(t, audit.AuditHash, audit2.AuditHash)

	audit3, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, audit2.AuditHash, audit3.AuditHash)
	require.Equal(t, string(audit2.Inputs), string(audit3.Inputs))

	after, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, *before, *after, "convergence audit must not mutate campaign state")

	evs := coverageEventsByKind(t, st, "campaign_convergence_audit")
	require.Len(t, evs, 3)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "admin ATO")
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret")
	}
	last := convergenceEventPayload(t, evs[len(evs)-1])
	require.Equal(t, audit2.AuditHash, last["audit_hash"])
	require.Equal(t, true, last["passed"])
	require.Equal(t, eng.ID, last["engagement_id"])
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestConvergenceAuditBlocksUnresolvedItemsFindingsAndInvalidReasons(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})

	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	lead, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageReconLead, DedupeKey: "lead:open", Title: "open lead",
	})
	require.NoError(t, err)
	hyp, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageHypothesis, DedupeKey: "hyp:open", Title: "open hypothesis",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, hyp.ID, domain.CoverageInProgress, "", "", "supervisor", nil, nil))
	chain, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageChainCandidate, DedupeKey: "chain:open", Title: "open chain",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, chain.ID, domain.CoverageBlocked, "", "cap reached", "supervisor", nil, nil))
	endpoint, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageEndpoint, DedupeKey: "endpoint:untested", Title: "untested endpoint",
	})
	require.NoError(t, err)

	createCoverageTestFinding(t, st, eng.ID, "finding-candidate", string(domain.FindingStatusCandidate))
	createCoverageTestFinding(t, st, eng.ID, "finding-rejected-no-reason", string(domain.FindingStatusRejected))

	// Corrupt legacy row with an invalid skip reason must also fail closed.
	_, err = st.DB().ExecContext(ctx, `INSERT INTO campaign_coverage_items
		(id, engagement_id, run_id, node_id, kind, dedupe_key, title, status, source,
		 evidence_refs_json, finding_ids_json, reason, metadata_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"raw-bad-skip", eng.ID, "", "", string(domain.CoverageEndpoint), "endpoint:bad-skip",
		"bad skip", string(domain.CoverageSkipped), "owner", "[]", "[]", "bogus", "{}",
		"2026-12-20T12:00:00.000000000Z", "2026-12-20T12:00:00.000000000Z")
	require.NoError(t, err)

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "recon_lead_open")
	require.Contains(t, convergenceGapKinds(audit), "hypothesis_open")
	require.Contains(t, convergenceGapKinds(audit), "chain_candidate_open")
	require.Contains(t, convergenceGapKinds(audit), "coverage_open")
	require.Contains(t, convergenceGapKinds(audit), "coverage_invalid_skip_reason")
	require.Contains(t, convergenceGapKinds(audit), "finding_unverified")
	require.Contains(t, convergenceGapKinds(audit), "finding_rejected_without_reason")

	byItem := map[string]ConvergenceGap{}
	for _, gap := range audit.Gaps {
		byItem[gap.ItemID] = gap
	}
	require.Equal(t, "recon_lead_open", byItem[lead.ID].Kind)
	require.Equal(t, "hypothesis_open", byItem[hyp.ID].Kind)
	require.Equal(t, "chain_candidate_open", byItem[chain.ID].Kind)
	require.Equal(t, "coverage_open", byItem[endpoint.ID].Kind)

	// Valid non-impact skips resolve coverage items; rejected findings with a
	// recorded reason resolve findings.
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, lead.ID, domain.CoverageSkipped, string(domain.SkipOutOfScope), "", "owner", nil, nil))
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, hyp.ID, domain.CoverageSkipped, string(domain.SkipPolicyDenied), "", "owner", nil, nil))
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, chain.ID, domain.CoverageSkipped, string(domain.SkipCapBlocked), "", "owner", nil, nil))
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, endpoint.ID, domain.CoverageNotVulnerable, "", "", "verifier", nil, nil))
	verifySvc := &verify.Service{Store: st, Now: func() time.Time { return coverageTestNow }}
	require.NoError(t, verifySvc.OverrideFinding(ctx, "finding-candidate", domain.FindingStatusRejected, "duplicate"))
	// Repair the corrupt legacy row with a valid skip reason; the direct
	// rejected finding still has no recorded reason and remains a gap.
	_, err = st.DB().ExecContext(ctx, `UPDATE campaign_coverage_items SET status=?, reason=? WHERE id=?`,
		string(domain.CoverageSkipped), string(domain.SkipOutOfScope), "raw-bad-skip")
	require.NoError(t, err)
	// The direct rejected finding has no recorded reason and remains a gap.
	maybe, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, maybe.Passed)
	require.Equal(t, []ConvergenceGap{{
		Kind: "finding_rejected_without_reason", ItemID: "finding-rejected-no-reason",
		Reason: "rejected finding has no recorded reason",
	}}, maybe.Gaps)
}

func TestConvergenceAuditPassesAfterResolvingAllRequiredItems(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})

	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	skipped, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageReconLead, DedupeKey: "lead:skip", Title: "skipped lead",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, skipped.ID, domain.CoverageSkipped, string(domain.SkipOutOfScope), "", "owner", nil, nil))

	createCoverageTestFinding(t, st, eng.ID, "finding-verified", string(domain.FindingStatusVerified))
	createCoverageTestFinding(t, st, eng.ID, "finding-to-reject", string(domain.FindingStatusCandidate))
	verifySvc := &verify.Service{Store: st, Now: func() time.Time { return coverageTestNow }}
	require.NoError(t, verifySvc.OverrideFinding(ctx, "finding-to-reject", domain.FindingStatusRejected, "duplicate"))

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit.Passed)
	require.Empty(t, audit.Gaps)
}

func TestConvergenceAuditWithdrawnBriefItemsNotRequired(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	// Latest approved brief selects only rce_code_execution; an older goal no
	// longer present is withdrawn and not required.
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"rce_code_execution"})

	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "rce_code_execution", Title: "RCE",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	withdrawn, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "old ATO",
	})
	require.NoError(t, err)
	require.Equal(t, domain.CoverageUntested, withdrawn.Status)

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit.Passed)
	require.Empty(t, audit.Gaps)

	var inputs map[string]any
	require.NoError(t, json.Unmarshal(audit.Inputs, &inputs))
	items := inputs["items"].([]any)
	require.NotEmpty(t, items)
}

func TestConvergenceAuditCapabilitySkipAndWaiver(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageSkipped, string(domain.SkipCapabilityUnavailable), "", "engine", nil, nil))

	// A capability skip on a non-D goal requires a recorded owner waiver.
	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "impact_goal_capability_skip_unwaived")

	state, err := st.GetCampaignState(ctx, eng.ID)
	require.NoError(t, err)
	state.State = domain.CampaignIterating
	state.UpdatedAt = coverageTestNow
	require.NoError(t, st.UpdateCampaignState(ctx, *state))
	svc := NewService(st)
	require.NoError(t, svc.WaiveReport(ctx, eng.ID, "owner accepts partial capability coverage"))

	audit2, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit2.Passed)
	require.Empty(t, audit2.Gaps)
}

func TestConvergenceAuditDGoalCapabilitySkipAllowed(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"crypto_wallet_compromise_sweep"})
	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal,
		DedupeKey: "crypto_wallet_compromise_sweep", Title: "crypto sweep",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageSkipped, string(domain.SkipCapabilityUnavailable), "", "engine", nil, nil))

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit.Passed)
	require.Empty(t, audit.Gaps)
}

func TestConvergenceAuditBlocksPendingApprovalsReplaysAndActiveRuns(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-active", EngagementID: eng.ID, Goal: "active run",
		Origin: domain.OriginSupervisor, Status: domain.RunRunning, CreatedAt: coverageTestNow,
	}))
	require.NoError(t, st.RequestApproval(ctx, domain.Approval{
		ID: "apr-pending", EngagementID: eng.ID, Description: "pending approval", Risk: "high",
		ProposedActionJSON: "{}", Status: domain.ApprovalPending,
		RequestedAt: coverageTestNow, ExpiresAt: coverageTestNow.Add(time.Hour),
	}))
	require.NoError(t, st.RequestApproval(ctx, domain.Approval{
		ID: "apr-replay", EngagementID: eng.ID, ApprovalKind: domain.ApprovalKindPocReplay,
		Description: "pending replay", Risk: "medium", ProposedActionJSON: "{}",
		Status: domain.ApprovalPending, RequestedAt: coverageTestNow, ExpiresAt: coverageTestNow.Add(time.Hour),
	}))

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "active_run")
	require.Contains(t, convergenceGapKinds(audit), "pending_approval")
	require.Contains(t, convergenceGapKinds(audit), "pending_replay")

	require.NoError(t, st.UpdateRunStatus(ctx, "run-active", domain.RunCompleted, ""))
	require.NoError(t, st.DecideApproval(ctx, "apr-pending", domain.ApprovalDenied, "not needed", coverageTestNow))
	require.NoError(t, st.DecideApproval(ctx, "apr-replay", domain.ApprovalDenied, "not needed", coverageTestNow))

	audit2, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit2.Passed)
	require.Empty(t, audit2.Gaps)
}

func TestConvergenceAuditDeterministicInputsAndNoSecretEvent(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})

	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin",
		Title: "admin ATO Sup3rSecret", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageVerified, "", "proof Sup3rSecret", "verifier", []string{"ev-cov"}, []string{"finding-verified"}))

	createCoverageTestFinding(t, st, eng.ID, "finding-verified", string(domain.FindingStatusVerified))
	require.NoError(t, st.CreateEvidence(ctx, domain.Evidence{
		ID: "ev-finding-1", EngagementID: eng.ID, FindingID: "finding-verified", RunID: "run-1",
		Kind: domain.EvidenceKindHTTPResponse, Title: "response", Trust: domain.EvidenceTrustVerified,
		Citation: "proof", CreatedAt: coverageTestNow,
	}))
	createCoverageTestFinding(t, st, eng.ID, "finding-rejected", string(domain.FindingStatusCandidate))
	verifySvc := &verify.Service{Store: st, Now: func() time.Time { return coverageTestNow }}
	require.NoError(t, verifySvc.OverrideFinding(ctx, "finding-rejected", domain.FindingStatusRejected, "duplicate"))

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit.Passed)

	var inputs map[string]any
	require.NoError(t, json.Unmarshal(audit.Inputs, &inputs))
	require.NotEmpty(t, inputs["brief_id"])
	require.Contains(t, inputs, "plan_id")
	require.Equal(t, eng.ID, inputs["engagement_id"])
	items := inputs["items"].([]any)
	require.Len(t, items, 1)
	item := items[0].(map[string]any)
	require.Equal(t, goal.ID, item["id"])
	require.Equal(t, string(domain.CoverageVerified), item["status"])
	require.NotContains(t, string(audit.Inputs), "Sup3rSecret")
	findings := inputs["findings"].([]any)
	require.Len(t, findings, 2)
	evidenceRefs := inputs["evidence_refs"].([]any)
	require.Contains(t, evidenceRefs, "ev-finding-1")
	require.Contains(t, evidenceRefs, "ev-cov")

	audit2, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, audit.AuditHash, audit2.AuditHash)
	require.Equal(t, string(audit.Inputs), string(audit2.Inputs))

	evs := coverageEventsByKind(t, st, "campaign_convergence_audit")
	require.Len(t, evs, 2)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "Sup3rSecret")
		require.NotContains(t, ev.PayloadJSON, "admin ATO")
		payload := convergenceEventPayload(t, ev)
		require.Equal(t, eng.ID, payload["engagement_id"])
		require.Equal(t, audit.AuditHash, payload["audit_hash"])
		require.NotContains(t, strings.Join(convergenceGapKinds(audit), ","), "Sup3rSecret")
	}
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestConvergenceAuditMissingApprovedBriefFailsClosed(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedCampaignEngagement(t, st)
	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "brief_not_approved")
	require.NotEmpty(t, audit.AuditHash)
	_, err = cs.ConvergenceAudit(ctx, "missing")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestConvergenceAuditRejectsMalformedWaiverFailClosed(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageSkipped, string(domain.SkipCapabilityUnavailable), "", "engine", nil, nil))

	for _, tc := range invalidWaiverCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			_, err := st.DB().ExecContext(ctx, `UPDATE campaign_states SET waiver_json=? WHERE engagement_id=?`, tc.raw, eng.ID)
			require.NoError(t, err)
			require.False(t, hasRecordedWaiver(tc.raw))
			audit, err := cs.ConvergenceAudit(ctx, eng.ID)
			require.NoError(t, err)
			require.False(t, audit.Passed)
			require.Contains(t, convergenceGapKinds(audit), "impact_goal_capability_skip_unwaived")
		})
	}
}

func TestConvergenceAuditBlocksInProgressLabReplay(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)
	require.NoError(t, cs.UpdateStatus(ctx, eng.ID, goal.ID, domain.CoverageVerified, "", "", "verifier", nil, nil))

	lab := domain.CampaignLab{
		ID: "lab-replay-1", EngagementID: eng.ID, Status: domain.LabBuilding,
		SpecJSON: `{"source":"lab.zip"}`, CreatedAt: coverageTestNow, UpdatedAt: coverageTestNow,
	}
	require.NoError(t, st.CreateCampaignLab(ctx, lab))
	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "pending_replay")

	storedLab, err := st.GetCampaignLab(ctx, lab.ID)
	require.NoError(t, err)
	storedLab.Status = domain.LabRunning
	storedLab.UpdatedAt = coverageTestNow.Add(time.Minute)
	require.NoError(t, st.UpdateCampaignLab(ctx, *storedLab))
	audit, err = cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed)
	require.Contains(t, convergenceGapKinds(audit), "pending_replay")

	storedLab.Status = domain.LabStopped
	storedLab.UpdatedAt = coverageTestNow.Add(2 * time.Minute)
	require.NoError(t, st.UpdateCampaignLab(ctx, *storedLab))
	audit, err = cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.True(t, audit.Passed)
	require.Empty(t, audit.Gaps)
}

func TestConvergenceAuditProposedBriefDoesNotWithdrawRequiredGoal(t *testing.T) {
	cs, st := newCoverageService(t)
	ctx := context.Background()
	eng := seedActiveCampaignWithApprovedBrief(t, st, []string{"account_takeover_admin"})
	goal, err := cs.AddCandidate(ctx, CoverageCandidate{
		EngagementID: eng.ID, Kind: domain.CoverageImpactGoal, DedupeKey: "account_takeover_admin", Title: "admin ATO",
	})
	require.NoError(t, err)

	svc := NewService(st)
	svc.Now = func() time.Time { return coverageTestNow.Add(time.Hour) }
	seq := 0
	svc.NewID = func() string {
		seq++
		return fmt.Sprintf("proposed-brief-%d", seq)
	}
	proposed, err := svc.ProposeBrief(ctx, eng.ID, coverageBriefInput([]string{"rce_code_execution"}))
	require.NoError(t, err)
	require.Equal(t, 2, proposed.Version)
	require.Equal(t, domain.CampaignBriefProposed, proposed.Status)

	audit, err := cs.ConvergenceAudit(ctx, eng.ID)
	require.NoError(t, err)
	require.False(t, audit.Passed, "a proposed (unapproved) brief must not withdraw required approved-brief items")
	require.Contains(t, convergenceGapKinds(audit), "impact_goal_open")
	byItem := map[string]ConvergenceGap{}
	for _, gap := range audit.Gaps {
		byItem[gap.ItemID] = gap
	}
	require.Equal(t, "impact_goal_open", byItem[goal.ID].Kind)
}
