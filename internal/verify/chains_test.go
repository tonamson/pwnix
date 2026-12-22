package verify_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

type chainCallbackCall struct {
	chain     domain.FindingChain
	eventKind string
}

func makeChainFinding(t *testing.T, svc *verify.Service, st *store.Store, engagementID, runID, title string, sev domain.Severity, policy string, verified bool) domain.Finding {
	t.Helper()
	ctx := context.Background()
	f, err := svc.CreateFinding(ctx, domain.Finding{
		EngagementID: engagementID, RunID: runID, NodeID: "node-1",
		Title: title, Severity: sev, Status: domain.FindingStatusCandidate,
		Summary: "summary", Impact: "impact", Remediation: "fix",
		VerificationPolicy: policy,
	})
	require.NoError(t, err)
	if verified {
		require.NoError(t, st.UpdateFindingStatus(ctx, f.ID, domain.FindingStatusVerified))
		updated, getErr := st.GetFinding(ctx, f.ID)
		require.NoError(t, getErr)
		f = *updated
	}
	return f
}

func chainProposal(members []domain.Finding, proposedSeverity string) agents.ChainProposal {
	ids := make([]string, 0, len(members))
	titles := make([]string, 0, len(members))
	steps := make([]agents.ChainStep, 0, len(members))
	for i, member := range members {
		ids = append(ids, member.ID)
		titles = append(titles, member.Title)
		steps = append(steps, agents.ChainStep{
			Order: i + 1, FindingID: member.ID, FindingTitle: member.Title,
			Action: "step action", Evidence: "step evidence",
		})
	}
	return agents.ChainProposal{
		Title:               "Gadget chain",
		MemberFindingIDs:    ids,
		MemberFindingTitles: titles,
		Steps:               steps,
		Prerequisites:       []string{"prerequisite one"},
		ProposedSeverity:    proposedSeverity,
		Impact:              "chain impact",
		Summary:             "chain summary",
		Remediation:         "chain remediation",
	}
}

func requestChainApproval(t *testing.T, appr *approval.Service, engagementID, runID string, kind domain.ApprovalKind, hash string) domain.Approval {
	t.Helper()
	ctx := context.Background()
	a, err := appr.Request(ctx, approval.RequestInput{
		EngagementID: engagementID, RunID: runID, ApprovalKind: kind,
		Description: "verify finding chain", Risk: "high",
		ProposedActionJSON: `{"chain_id":"test-chain"}`, InvocationHash: hash,
	})
	require.NoError(t, err)
	approved, err := appr.Decide(ctx, a.ID, domain.ApprovalApproved, "approved for test")
	require.NoError(t, err)
	return *approved
}

func chainEventsByKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	out := []domain.Event{}
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func eventPayloadMap(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestChainVerifyRequiresVerifiedMembersReplayAndApproval(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-verify")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	var callbacks []chainCallbackCall
	chains := &verify.ChainService{
		Store: st, Now: clock, Approvals: appr, Findings: verifier,
		OnChainEvent: func(_ context.Context, chain domain.FindingChain, eventKind string) {
			callbacks = append(callbacks, chainCallbackCall{chain: chain, eventKind: eventKind})
		},
	}

	f1 := makeChainFinding(t, verifier, st, engID, "run-1", "Low entry finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := makeChainFinding(t, verifier, st, engID, "run-1", "Medium impact finding", domain.SeverityMedium, domain.VerificationPolicyStandard, true)

	proposal := chainProposal([]domain.Finding{f1, f2}, "critical")
	chain, err := chains.ProposeChain(ctx, "run-1", engID, "node-1", proposal, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity, "candidate chain severity must not be inflated by proposal")
	steps, err := st.ListFindingChainSteps(ctx, chain.ID)
	require.NoError(t, err)
	require.Len(t, steps, 2)
	require.Equal(t, 1, steps[0].Seq)
	require.Equal(t, 2, steps[1].Seq)
	require.Equal(t, f1.ID, steps[0].FindingID)
	require.Equal(t, f2.ID, steps[1].FindingID)
	require.Len(t, chainEventsByKind(t, st, "finding_chain_created"), 1)
	require.Len(t, callbacks, 1)
	require.Equal(t, domain.NotificationEventChainCreated, callbacks[0].eventKind)
	require.Equal(t, domain.FindingChainStatusCandidate, callbacks[0].chain.Status)

	approvalHashA := strings.Repeat("a", 64)
	approvalA := requestChainApproval(t, appr, engID, "run-1", domain.ApprovalKindPocReplay, approvalHashA)

	// Failed replay pass fails closed and leaves the chain candidate without
	// consuming the approval.
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-fail-1", ArtifactID: "art-fail-1", FindingID: f1.ID, Passed: false, Mode: domain.POCRunModeLabReplica},
			{POCRunID: "pr-fail-2", ArtifactID: "art-fail-2", FindingID: f2.ID, Passed: false, Mode: domain.POCRunModeLabReplica},
		},
		Mode:                 domain.POCRunModeLabReplica,
		DemonstratedImpact:   "chain impact demonstrated",
		DemonstratedSeverity: "critical",
		VerifiedBy:           "verifier",
		ApprovalID:           approvalA.ID,
		ApprovalHash:         approvalHashA,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayFailed)
	got, err := st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)
	apr, err := st.GetApproval(ctx, approvalA.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, apr.Status)
	require.True(t, apr.ConsumedAt.IsZero())

	// A non-verified member fails verification and does not consume approval.
	require.NoError(t, st.UpdateFindingStatus(ctx, f2.ID, domain.FindingStatusCandidate))
	validPasses := []verify.ChainReplayPass{
		{POCRunID: "pr-1", ArtifactID: "art-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		{POCRunID: "pr-2", ArtifactID: "art-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID}, ReplayPasses: validPasses,
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "chain impact demonstrated",
		DemonstratedSeverity: "critical", VerifiedBy: "verifier",
		ApprovalID: approvalA.ID, ApprovalHash: approvalHashA,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainMemberNotVerified)
	got, err = st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)
	apr, err = st.GetApproval(ctx, approvalA.ID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())
	require.NoError(t, st.UpdateFindingStatus(ctx, f2.ID, domain.FindingStatusVerified))

	// in_scope_target passes are ignored and never verify a chain.
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-target-1", ArtifactID: "art-target-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
			{POCRunID: "pr-target-2", ArtifactID: "art-target-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
		},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "chain impact demonstrated",
		DemonstratedSeverity: "critical", VerifiedBy: "verifier",
		ApprovalID: approvalA.ID, ApprovalHash: approvalHashA,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	got, err = st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)
	apr, err = st.GetApproval(ctx, approvalA.ID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())

	// in_scope_target mode at the top level never verifies even with lab passes.
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID}, ReplayPasses: validPasses,
		Mode: domain.POCRunModeInScopeTarget, DemonstratedImpact: "chain impact demonstrated",
		DemonstratedSeverity: "critical", VerifiedBy: "verifier",
		ApprovalID: approvalA.ID, ApprovalHash: approvalHashA,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	got, err = st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)

	// Valid lab_replica passes for every member + demonstrated critical
	// severity + approved shared approval verifies the chain.
	verifiedChain, err := chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f2.ID, f1.ID}, ReplayPasses: validPasses,
		Mode:                    domain.POCRunModeLabReplica,
		EvidenceIDs:             []string{"ev-1", "ev-2"},
		ReproductionArtifactIDs: []string{"repro-bundle-1"},
		DemonstratedImpact:      "end to end chain demonstrated admin takeover",
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier",
		ApprovalID:              approvalA.ID,
		ApprovalHash:            approvalHashA,
	})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verifiedChain.Status)
	require.Equal(t, domain.SeverityCritical, verifiedChain.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, verifiedChain.ProposedSeverity)
	require.Equal(t, "repro-bundle-1", verifiedChain.VerificationArtifactID)
	require.Equal(t, approvalA.ID, verifiedChain.ApprovalID)
	require.NotEmpty(t, verifiedChain.VerificationRecordJSON)
	require.NotEqual(t, "{}", verifiedChain.VerificationRecordJSON)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(verifiedChain.VerificationRecordJSON), &record))
	require.Equal(t, "lab_replica", record["mode"])
	require.Equal(t, "critical", record["demonstrated_severity"])
	require.Equal(t, "end to end chain demonstrated admin takeover", record["demonstrated_impact"])
	require.Equal(t, "verifier", record["verified_by"])
	require.Equal(t, approvalA.ID, record["approval_id"])
	require.Equal(t, approvalHashA, record["approval_hash"])
	require.Equal(t, "chain:"+chain.ID, record["consumed_ref"])
	require.ElementsMatch(t, []any{f1.ID, f2.ID}, record["member_finding_ids"])
	require.ElementsMatch(t, []any{"pr-1", "pr-2"}, record["replay_poc_run_ids"])
	require.ElementsMatch(t, []any{"art-1", "art-2"}, record["replay_artifact_ids"])
	require.ElementsMatch(t, []any{"ev-1", "ev-2"}, record["evidence_ids"])
	require.ElementsMatch(t, []any{"repro-bundle-1"}, record["reproduction_artifact_ids"])

	apr, err = st.GetApproval(ctx, approvalA.ID)
	require.NoError(t, err)
	require.False(t, apr.ConsumedAt.IsZero())
	require.Equal(t, "chain:"+chain.ID, apr.ConsumedRef)
	require.Len(t, chainEventsByKind(t, st, "finding_chain_verified"), 1)
	require.Len(t, callbacks, 2)
	require.Equal(t, domain.NotificationEventChainUpgraded, callbacks[1].eventKind)
	require.Equal(t, domain.FindingChainStatusVerified, callbacks[1].chain.Status)
	require.Equal(t, domain.SeverityCritical, callbacks[1].chain.ChainSeverity)

	// Replaying the consumed approval on another candidate chain fails closed.
	f3 := makeChainFinding(t, verifier, st, engID, "run-1", "Another low finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	otherProposal := chainProposal([]domain.Finding{f1, f3}, "high")
	otherProposal.Title = "Second gadget chain"
	otherChain, err := chains.ProposeChain(ctx, "run-1", engID, "node-1", otherProposal, []string{f1.ID, f3.ID})
	require.NoError(t, err)
	_, err = chains.VerifyChain(ctx, otherChain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f3.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-3", ArtifactID: "art-3", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: "pr-4", ArtifactID: "art-4", FindingID: f3.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
		ApprovalID: approvalA.ID, ApprovalHash: approvalHashA,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
	got, err = st.GetFindingChain(ctx, otherChain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)

	// Re-verifying an already verified chain fails with ErrChainAlreadyVerified.
	approvalHashB := strings.Repeat("b", 64)
	approvalB := requestChainApproval(t, appr, engID, "run-1", domain.ApprovalKindPocReplay, approvalHashB)
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID}, ReplayPasses: validPasses,
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "critical", VerifiedBy: "verifier",
		ApprovalID: approvalB.ID, ApprovalHash: approvalHashB,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainAlreadyVerified)

	// Rejecting a verified chain is forbidden.
	require.ErrorIs(t, chains.RejectChain(ctx, chain.ID, "downgrade attempt"), verify.ErrChainAlreadyVerified)

	// Rejecting a candidate requires a reason and records the rejected event.
	require.Error(t, chains.RejectChain(ctx, otherChain.ID, "   "))
	require.NoError(t, chains.RejectChain(ctx, otherChain.ID, "no end-to-end replay evidence"))
	got, err = st.GetFindingChain(ctx, otherChain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusRejected, got.Status)
	rejected := chainEventsByKind(t, st, "finding_chain_rejected")
	require.NotEmpty(t, rejected)
	last := eventPayloadMap(t, rejected[len(rejected)-1])
	require.Equal(t, otherChain.ID, last["chain_id"])
	require.Contains(t, last["reason"], "no end-to-end replay evidence")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestChainVerifyResearchReproRequiresTwoLabReplays(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-research")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	var callbacks []chainCallbackCall
	chains := &verify.ChainService{
		Store: st, Now: clock, Approvals: appr, Findings: verifier,
		OnChainEvent: func(_ context.Context, chain domain.FindingChain, eventKind string) {
			callbacks = append(callbacks, chainCallbackCall{chain: chain, eventKind: eventKind})
		},
	}
	f := makeChainFinding(t, verifier, st, engID, "run-research", "Research origin finding", domain.SeverityLow, domain.VerificationPolicyResearchRepro, true)
	proposal := chainProposal([]domain.Finding{f}, "high")
	proposal.Title = "Research chain"
	chain, err := chains.ProposeChain(ctx, "run-research", engID, "node-r", proposal, []string{f.ID})
	require.NoError(t, err)
	require.Equal(t, domain.SeverityLow, chain.ChainSeverity)

	// Standard poc_replay approval is not accepted for a research-origin chain.
	pocHash := strings.Repeat("c", 64)
	pocApproval := requestChainApproval(t, appr, engID, "run-research", domain.ApprovalKindPocReplay, pocHash)
	pass1 := verify.ChainReplayPass{POCRunID: "pr-r1", ArtifactID: "art-r1", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	pass2 := verify.ChainReplayPass{POCRunID: "pr-r2", ArtifactID: "art-r2", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: []verify.ChainReplayPass{pass1, pass2},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "research chain demonstrated",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
		ApprovalID: pocApproval.ID, ApprovalHash: pocHash,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)

	researchHash := strings.Repeat("d", 64)
	researchApproval := requestChainApproval(t, appr, engID, "run-research", domain.ApprovalKindResearchAction, researchHash)
	// One lab_replica pass is insufficient for research_repro.
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: []verify.ChainReplayPass{pass1},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "research chain demonstrated",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
		ApprovalID: researchApproval.ID, ApprovalHash: researchHash,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	got, err := st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)
	apr, err := st.GetApproval(ctx, researchApproval.ID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())

	// Two matching lab_replica passes verify the research-origin chain.
	verified, err := chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: []verify.ChainReplayPass{pass1, pass2},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "research chain demonstrated",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
		ApprovalID: researchApproval.ID, ApprovalHash: researchHash,
		ReproductionArtifactIDs: []string{"repro-research-1"},
	})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityHigh, verified.ChainSeverity)
	apr, err = st.GetApproval(ctx, researchApproval.ID)
	require.NoError(t, err)
	require.Equal(t, "chain:"+chain.ID, apr.ConsumedRef)
	require.NotEmpty(t, callbacks)
	require.Equal(t, domain.NotificationEventChainUpgraded, callbacks[len(callbacks)-1].eventKind)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestChainVerifyCannotExceedDemonstratedEvidence(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-evidence")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	var callbacks []chainCallbackCall
	chains := &verify.ChainService{
		Store: st, Now: clock, Approvals: appr, Findings: verifier,
		OnChainEvent: func(_ context.Context, chain domain.FindingChain, eventKind string) {
			callbacks = append(callbacks, chainCallbackCall{chain: chain, eventKind: eventKind})
		},
	}
	f1 := makeChainFinding(t, verifier, st, engID, "run-ev", "Low one", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := makeChainFinding(t, verifier, st, engID, "run-ev", "Low two", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	proposal := chainProposal([]domain.Finding{f1, f2}, "critical")
	chain, err := chains.ProposeChain(ctx, "run-ev", engID, "node-ev", proposal, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, domain.SeverityLow, chain.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity)

	hash := strings.Repeat("e", 64)
	approvalRow := requestChainApproval(t, appr, engID, "run-ev", domain.ApprovalKindPocReplay, hash)
	passes := []verify.ChainReplayPass{
		{POCRunID: "pr-e1", ArtifactID: "art-e1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		{POCRunID: "pr-e2", ArtifactID: "art-e2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	// Invalid demonstrated severity / empty impact fail closed without consuming.
	for _, tc := range []struct {
		name, impact, severity string
	}{
		{"empty impact", "   ", "medium"},
		{"invalid severity", "impact", "urgent"},
		{"info severity", "impact", "info"},
	} {
		_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
			FindingIDs: []string{f1.ID, f2.ID}, ReplayPasses: passes,
			Mode: domain.POCRunModeLabReplica, DemonstratedImpact: tc.impact,
			DemonstratedSeverity: tc.severity, VerifiedBy: "verifier",
			ApprovalID: approvalRow.ID, ApprovalHash: hash,
		})
		require.Error(t, err, tc.name)
		require.ErrorIs(t, err, verify.ErrChainNotVerified, tc.name)
	}
	apr, err := st.GetApproval(ctx, approvalRow.ID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())

	// Demonstrated medium wins even though the proposal claimed critical.
	verified, err := chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID}, ReplayPasses: passes,
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "combined medium impact demonstrated",
		DemonstratedSeverity: "medium", VerifiedBy: "verifier",
		ApprovalID: approvalRow.ID, ApprovalHash: hash,
		ReproductionArtifactIDs: []string{"repro-ev-1"},
	})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityMedium, verified.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, verified.ProposedSeverity, "proposal remains advisory and cannot override demonstrated severity")
	require.Len(t, callbacks, 2)
	require.Equal(t, domain.NotificationEventChainUpgraded, callbacks[1].eventKind)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestProposeChainDedupesMemberSet(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-dedupe")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	chains := &verify.ChainService{Store: st, Now: clock, Findings: verifier}
	f1 := makeChainFinding(t, verifier, st, engID, "run-dedupe", "First", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := makeChainFinding(t, verifier, st, engID, "run-dedupe", "Second", domain.SeverityMedium, domain.VerificationPolicyStandard, true)

	proposal := chainProposal([]domain.Finding{f1, f2}, "high")
	first, err := chains.ProposeChain(ctx, "run-dedupe", engID, "node-1", proposal, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, first.Status)

	second, err := chains.ProposeChain(ctx, "run-dedupe", engID, "node-1", proposal, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, first.ID, second.ID)
	require.Equal(t, domain.FindingChainStatusCandidate, second.Status)

	reversed := chainProposal([]domain.Finding{f2, f1}, "high")
	reversed.MemberFindingIDs = []string{f2.ID, f1.ID}
	reversed.MemberFindingTitles = []string{f2.Title, f1.Title}
	reversed.Steps = []agents.ChainStep{
		{Order: 1, FindingID: f2.ID, FindingTitle: f2.Title, Action: "second first", Evidence: "ev"},
		{Order: 2, FindingID: f1.ID, FindingTitle: f1.Title, Action: "first second", Evidence: "ev"},
	}
	third, err := chains.ProposeChain(ctx, "run-dedupe", engID, "node-1", reversed, []string{f2.ID, f1.ID})
	require.NoError(t, err)
	require.Equal(t, first.ID, third.ID)

	all, err := st.ListFindingChainsByRun(ctx, "run-dedupe")
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Equal(t, domain.FindingChainStatusCandidate, all[0].Status)
	require.Len(t, chainEventsByKind(t, st, "finding_chain_created"), 1)
	require.Len(t, chainEventsByKind(t, st, "finding_chain_deduped"), 2)
	steps, err := st.ListFindingChainSteps(ctx, first.ID)
	require.NoError(t, err)
	require.Len(t, steps, 2)

	// Unresolved / cross-engagement members fail closed and create no row.
	bad := chainProposal([]domain.Finding{f1}, "high")
	bad.Title = "Bad chain"
	_, err = chains.ProposeChain(ctx, "run-dedupe", engID, "node-1", bad, []string{f1.ID, "missing-finding"})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainMemberNotFound)

	otherEng := seedVerifyEngagement(t, st, "chain-other")
	foreign := makeChainFinding(t, verifier, st, otherEng, "run-dedupe", "Foreign", domain.SeverityHigh, domain.VerificationPolicyStandard, true)
	cross := chainProposal([]domain.Finding{f1, foreign}, "high")
	cross.Title = "Cross engagement chain"
	_, err = chains.ProposeChain(ctx, "run-dedupe", engID, "node-1", cross, []string{f1.ID, foreign.ID})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainMemberNotFound)
	all, err = st.ListFindingChainsByRun(ctx, "run-dedupe")
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.NoError(t, st.VerifyEventChain(ctx))
}
