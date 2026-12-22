package verify_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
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

func requestChainApproval(t *testing.T, chains *verify.ChainService, appr *approval.Service, chain domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, input verify.ChainVerificationInput) (domain.Approval, string) {
	t.Helper()
	ctx := context.Background()
	input.ApprovalID = ""
	input.ApprovalHash = ""
	binding := verify.NewChainApprovalBinding(&chain, memberIDs, kind, input, chains.Redactor)
	raw, err := binding.CanonicalJSON()
	require.NoError(t, err)
	hash, err := binding.Hash()
	require.NoError(t, err)
	a, err := appr.Request(ctx, approval.RequestInput{
		EngagementID: chain.EngagementID, RunID: chain.RunID, ApprovalKind: kind,
		Description: "verify finding chain", Risk: "high",
		ProposedActionJSON: raw, InvocationHash: hash,
	})
	require.NoError(t, err)
	approved, err := appr.Decide(ctx, a.ID, domain.ApprovalApproved, "approved for test")
	require.NoError(t, err)
	return *approved, hash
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

	validPasses := []verify.ChainReplayPass{
		{POCRunID: "pr-1", ArtifactID: "art-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		{POCRunID: "pr-2", ArtifactID: "art-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	successInput := verify.ChainVerificationInput{
		FindingIDs: []string{f2.ID, f1.ID}, ReplayPasses: validPasses,
		Mode:                    domain.POCRunModeLabReplica,
		EvidenceIDs:             []string{"ev-1", "ev-2"},
		ReproductionArtifactIDs: []string{"repro-bundle-1"},
		DemonstratedImpact:      "end to end chain demonstrated admin takeover",
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier",
	}
	approvalA, approvalHashA := requestChainApproval(t, chains, appr, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, successInput)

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
	successInput.ApprovalID = approvalA.ID
	successInput.ApprovalHash = approvalHashA
	verifiedChain, err := chains.VerifyChain(ctx, chain.ID, successInput)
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
	approvalB, approvalHashB := requestChainApproval(t, chains, appr, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, successInput)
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
	pass1 := verify.ChainReplayPass{POCRunID: "pr-r1", ArtifactID: "art-r1", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	pass2 := verify.ChainReplayPass{POCRunID: "pr-r2", ArtifactID: "art-r2", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	researchInput := verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: []verify.ChainReplayPass{pass1, pass2},
		Mode:                    domain.POCRunModeLabReplica,
		DemonstratedImpact:      "research chain demonstrated",
		DemonstratedSeverity:    "high",
		VerifiedBy:              "verifier",
		ReproductionArtifactIDs: []string{"repro-research-1"},
	}
	pocApproval, pocHash := requestChainApproval(t, chains, appr, *chain, []string{f.ID}, domain.ApprovalKindPocReplay, researchInput)
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: []verify.ChainReplayPass{pass1, pass2},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "research chain demonstrated",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
		ApprovalID: pocApproval.ID, ApprovalHash: pocHash,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)

	researchApproval, researchHash := requestChainApproval(t, chains, appr, *chain, []string{f.ID}, domain.ApprovalKindResearchAction, researchInput)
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
	researchInput.ApprovalID = researchApproval.ID
	researchInput.ApprovalHash = researchHash
	verified, err := chains.VerifyChain(ctx, chain.ID, researchInput)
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

	passes := []verify.ChainReplayPass{
		{POCRunID: "pr-e1", ArtifactID: "art-e1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		{POCRunID: "pr-e2", ArtifactID: "art-e2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	validInput := verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID}, ReplayPasses: passes,
		Mode:                    domain.POCRunModeLabReplica,
		DemonstratedImpact:      "combined medium impact demonstrated",
		DemonstratedSeverity:    "medium",
		VerifiedBy:              "verifier",
		ReproductionArtifactIDs: []string{"repro-ev-1"},
	}
	approvalRow, hash := requestChainApproval(t, chains, appr, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, validInput)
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
	validInput.ApprovalID = approvalRow.ID
	validInput.ApprovalHash = hash
	verified, err := chains.VerifyChain(ctx, chain.ID, validInput)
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

func TestProposeChainRejectsUncoveredMemberSteps(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-uncovered")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	chains := &verify.ChainService{Store: st, Now: clock, Approvals: appr, Findings: verifier}
	f1 := makeChainFinding(t, verifier, st, engID, "run-uncovered", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := makeChainFinding(t, verifier, st, engID, "run-uncovered", "High impact", domain.SeverityHigh, domain.VerificationPolicyStandard, true)

	// Multi-member proposal whose steps omit f2 must fail closed and persist
	// nothing: otherwise f2 would be silently dropped from the verified member
	// set and its verification/replay/policy requirements bypassed.
	uncovered := agents.ChainProposal{
		Title:            "Uncovered member chain",
		MemberFindingIDs: []string{f1.ID, f2.ID},
		Steps:            []agents.ChainStep{{Order: 1, FindingID: f1.ID, Action: "entry", Evidence: "ev1"}},
		Prerequisites:    []string{"prereq"},
		ProposedSeverity: "critical",
		Impact:           "impact",
		Summary:          "summary",
		Remediation:      "fix",
	}
	_, err := chains.ProposeChain(ctx, "run-uncovered", engID, "node-uncovered", uncovered, []string{f1.ID, f2.ID})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainInvalid)
	require.ErrorIs(t, err, verify.ErrChainMemberNotFound)
	all, err := st.ListFindingChainsByRun(ctx, "run-uncovered")
	require.NoError(t, err)
	require.Empty(t, all)
	require.Empty(t, chainEventsByKind(t, st, "finding_chain_created"))

	// A covered proposal succeeds with the canonical member set and still
	// requires every member's replay/approval policy during verification.
	covered := chainProposal([]domain.Finding{f1, f2}, "critical")
	covered.Title = "Covered member chain"
	chain, err := chains.ProposeChain(ctx, "run-uncovered", engID, "node-uncovered", covered, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	steps, err := st.ListFindingChainSteps(ctx, chain.ID)
	require.NoError(t, err)
	require.Len(t, steps, 2)
	require.ElementsMatch(t, []string{f1.ID, f2.ID}, []string{steps[0].FindingID, steps[1].FindingID})

	onePassInput := verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-cov-1", ArtifactID: "art-cov-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
	}
	approvalRow, hash := requestChainApproval(t, chains, appr, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, onePassInput)
	onePassInput.ApprovalID = approvalRow.ID
	onePassInput.ApprovalHash = hash
	_, err = chains.VerifyChain(ctx, chain.ID, onePassInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	apr, err := st.GetApproval(ctx, approvalRow.ID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())

	// Defensive: a legacy/forged candidate chain whose steps omit a
	// higher-severity member cannot verify even if only the covered member is
	// replayed and verified.
	legacy, err := chains.ProposeChain(ctx, "run-uncovered", engID, "node-legacy", agents.ChainProposal{
		Title: "Legacy subset chain", MemberFindingIDs: []string{f1.ID},
		Steps:            []agents.ChainStep{{Order: 1, FindingID: f1.ID, Action: "entry", Evidence: "ev"}},
		ProposedSeverity: "high", Impact: "impact", Summary: "summary", Remediation: "fix",
	}, []string{f1.ID})
	require.NoError(t, err)
	// Rewrite the candidate severity directly (simulating a pre-fix chain
	// row whose omitted high member inflated chain_severity) and verify the
	// defensive candidate-severity invariant rejects it.
	legacy.ChainSeverity = domain.SeverityHigh
	require.NoError(t, st.UpdateFindingChainStatus(ctx, *legacy))
	legacyInput := verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-legacy-1", ArtifactID: "art-legacy-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
	}
	approval2, hash2 := requestChainApproval(t, chains, appr, *legacy, []string{f1.ID}, domain.ApprovalKindPocReplay, legacyInput)
	legacyInput.ApprovalID = approval2.ID
	legacyInput.ApprovalHash = hash2
	_, err = chains.VerifyChain(ctx, legacy.ID, legacyInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	apr2, err := st.GetApproval(ctx, approval2.ID)
	require.NoError(t, err)
	require.True(t, apr2.ConsumedAt.IsZero())
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestChainVerifyMalformedArtifactDoesNotConsumeApproval(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-prevalidate")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	chains := &verify.ChainService{Store: st, Now: clock, Approvals: appr, Findings: verifier}
	f := makeChainFinding(t, verifier, st, engID, "run-prevalidate", "Low finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	chain, err := chains.ProposeChain(ctx, "run-prevalidate", engID, "node-prevalidate", chainProposal([]domain.Finding{f}, "critical"), []string{f.ID})
	require.NoError(t, err)
	passes := []verify.ChainReplayPass{{POCRunID: "pr-prev-1", ArtifactID: "art-prev-1", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica}}
	validInput := verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: passes,
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "critical", VerifiedBy: "verifier",
		ReproductionArtifactIDs: []string{"repro-prev-ok"},
	}
	approvalRow, hash := requestChainApproval(t, chains, appr, *chain, []string{f.ID}, domain.ApprovalKindPocReplay, validInput)

	// Oversized artifact ID fails store-format prevalidation before Consume.
	_, err = chains.VerifyChain(ctx, chain.ID, verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: passes,
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "critical", VerifiedBy: "verifier",
		ReproductionArtifactIDs: []string{strings.Repeat("x", 129)},
		ApprovalID:              approvalRow.ID, ApprovalHash: hash,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainInvalid)
	apr, err := st.GetApproval(ctx, approvalRow.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, apr.Status)
	require.True(t, apr.ConsumedAt.IsZero())
	got, err := st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got.Status)

	// The same approved approval still succeeds once evidence is valid.
	validInput.ApprovalID = approvalRow.ID
	validInput.ApprovalHash = hash
	verified, err := chains.VerifyChain(ctx, chain.ID, validInput)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestChainVerifyConcurrentSingleConsumer(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-concurrent")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	var callbacks []chainCallbackCall
	chains := &verify.ChainService{
		Store: st, Now: clock, Approvals: appr, Findings: verifier,
		OnChainEvent: func(_ context.Context, chain domain.FindingChain, eventKind string) {
			callbacks = append(callbacks, chainCallbackCall{chain: chain, eventKind: eventKind})
		},
	}
	f := makeChainFinding(t, verifier, st, engID, "run-concurrent", "Low finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	chain, err := chains.ProposeChain(ctx, "run-concurrent", engID, "node-concurrent", chainProposal([]domain.Finding{f}, "high"), []string{f.ID})
	require.NoError(t, err)
	passes := []verify.ChainReplayPass{{POCRunID: "pr-conc-1", ArtifactID: "art-conc-1", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica}}
	verifyInput := verify.ChainVerificationInput{
		FindingIDs: []string{f.ID}, ReplayPasses: passes,
		Mode: domain.POCRunModeLabReplica, DemonstratedImpact: "impact",
		DemonstratedSeverity: "high", VerifiedBy: "verifier",
		ReproductionArtifactIDs: []string{"repro-conc-1"},
	}
	approval1, hash1 := requestChainApproval(t, chains, appr, *chain, []string{f.ID}, domain.ApprovalKindPocReplay, verifyInput)
	approval2, hash2 := requestChainApproval(t, chains, appr, *chain, []string{f.ID}, domain.ApprovalKindPocReplay, verifyInput)

	type verifyResult struct {
		chain *domain.FindingChain
		err   error
	}
	results := make([]verifyResult, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	run := func(idx int, approvalID, hash string) {
		defer wg.Done()
		<-start
		input := verifyInput
		input.ApprovalID = approvalID
		input.ApprovalHash = hash
		results[idx].chain, results[idx].err = chains.VerifyChain(ctx, chain.ID, input)
	}
	wg.Add(2)
	go run(0, approval1.ID, hash1)
	go run(1, approval2.ID, hash2)
	close(start)
	wg.Wait()

	successes := 0
	var failedErr error
	for _, res := range results {
		if res.err == nil {
			successes++
			require.NotNil(t, res.chain)
			require.Equal(t, domain.FindingChainStatusVerified, res.chain.Status)
		} else {
			failedErr = res.err
		}
	}
	require.Equal(t, 1, successes, "exactly one concurrent VerifyChain must succeed")
	require.Error(t, failedErr)
	require.ErrorIs(t, failedErr, verify.ErrChainAlreadyVerified)

	apr1, err := st.GetApproval(ctx, approval1.ID)
	require.NoError(t, err)
	apr2, err := st.GetApproval(ctx, approval2.ID)
	require.NoError(t, err)
	consumed := 0
	if !apr1.ConsumedAt.IsZero() {
		consumed++
		require.Equal(t, "chain:"+chain.ID, apr1.ConsumedRef)
	}
	if !apr2.ConsumedAt.IsZero() {
		consumed++
		require.Equal(t, "chain:"+chain.ID, apr2.ConsumedRef)
	}
	require.Equal(t, 1, consumed, "only the winning VerifyChain may consume an approval")
	require.Len(t, chainEventsByKind(t, st, "finding_chain_verified"), 1)
	upgrades := 0
	for _, cb := range callbacks {
		if cb.eventKind == domain.NotificationEventChainUpgraded {
			upgrades++
		}
	}
	require.Equal(t, 1, upgrades)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestChainVerifySecretRedactionProposalEventAndRecord(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-redaction")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	const secret = "SuperSecretChainValue"
	red := vault.NewRedactor()
	red.AddSecret(secret)
	chains := &verify.ChainService{Store: st, Now: clock, Approvals: appr, Findings: verifier, Redactor: red}
	f1 := makeChainFinding(t, verifier, st, engID, "run-redaction", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := makeChainFinding(t, verifier, st, engID, "run-redaction", "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	proposal := chainProposal([]domain.Finding{f1, f2}, "critical")
	proposal.Title = "Chain " + secret
	proposal.Summary = "summary " + secret
	proposal.Impact = "impact " + secret
	proposal.Remediation = "remediation " + secret
	proposal.Prerequisites = []string{"prereq " + secret}
	proposal.Steps[0].Action = "action " + secret
	proposal.Steps[0].Evidence = "evidence " + secret
	chain, err := chains.ProposeChain(ctx, "run-redaction", engID, "node-redaction", proposal, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.NotContains(t, chain.Title, secret)
	require.NotContains(t, chain.Summary, secret)
	require.NotContains(t, chain.Impact, secret)
	require.NotContains(t, chain.Remediation, secret)
	require.NotContains(t, chain.PrerequisitesJSON, secret)
	require.NotContains(t, chain.StepsJSON, secret)
	steps, err := st.ListFindingChainSteps(ctx, chain.ID)
	require.NoError(t, err)
	for _, step := range steps {
		require.NotContains(t, step.Description, secret)
		require.NotContains(t, step.EvidenceRefJSON, secret)
	}
	for _, ev := range chainEventsByKind(t, st, "finding_chain_created") {
		require.NotContains(t, ev.PayloadJSON, secret)
	}

	verifyInput := verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID, f2.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-red-1", ArtifactID: "art-red-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: "pr-red-2", ArtifactID: "art-red-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode:                    domain.POCRunModeLabReplica,
		ReproductionArtifactIDs: []string{"repro-red-1"},
		DemonstratedImpact:      "demonstrated " + secret,
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier " + secret,
	}
	approvalRow, hash := requestChainApproval(t, chains, appr, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, verifyInput)
	verifyInput.ApprovalID = approvalRow.ID
	verifyInput.ApprovalHash = hash
	verified, err := chains.VerifyChain(ctx, chain.ID, verifyInput)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.NotContains(t, verified.VerificationRecordJSON, secret)
	require.NotContains(t, verified.VerificationArtifactID, secret)
	for _, ev := range chainEventsByKind(t, st, "finding_chain_verified") {
		require.NotContains(t, ev.PayloadJSON, secret)
	}
	allEvents, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, secret, "event %s leaked chain secret", ev.Kind)
	}
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestReviewerChainVerifyApprovalBindingCrossChainRunAndTamper(t *testing.T) {
	ctx := context.Background()
	st := newVerifyStore(t)
	now := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	engID := seedVerifyEngagement(t, st, "chain-binding")
	verifier := &verify.Service{Store: st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: st, Now: clock}
	chains := &verify.ChainService{Store: st, Now: clock, Approvals: appr, Findings: verifier}

	f1 := makeChainFinding(t, verifier, st, engID, "run-1", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := makeChainFinding(t, verifier, st, engID, "run-1", "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	chainA, err := chains.ProposeChain(ctx, "run-1", engID, "node-a", chainProposal([]domain.Finding{f1}, "critical"), []string{f1.ID})
	require.NoError(t, err)
	chainBProposal := chainProposal([]domain.Finding{f2}, "critical")
	chainBProposal.Title = "Second chain"
	chainB, err := chains.ProposeChain(ctx, "run-1", engID, "node-b", chainBProposal, []string{f2.ID})
	require.NoError(t, err)

	baseInput := verify.ChainVerificationInput{
		FindingIDs: []string{f1.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-a", ArtifactID: "art-a", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode:                    domain.POCRunModeLabReplica,
		EvidenceIDs:             []string{"ev-a"},
		ReproductionArtifactIDs: []string{"repro-a"},
		DemonstratedImpact:      "moderate impact",
		DemonstratedSeverity:    "medium",
		VerifiedBy:              "verifier",
	}
	approvalA, hashA := requestChainApproval(t, chains, appr, *chainA, []string{f1.ID}, domain.ApprovalKindPocReplay, baseInput)
	unconsumedCandidate := func(t *testing.T, chainID, approvalID string) {
		t.Helper()
		gotChain, getErr := st.GetFindingChain(ctx, chainID)
		require.NoError(t, getErr)
		require.Equal(t, domain.FindingChainStatusCandidate, gotChain.Status)
		apr, getErr := st.GetApproval(ctx, approvalID)
		require.NoError(t, getErr)
		require.True(t, apr.ConsumedAt.IsZero())
		require.Empty(t, apr.ConsumedRef)
	}

	// Cross-chain reuse: approval bound to chain A must not verify chain B.
	inputB := verify.ChainVerificationInput{
		FindingIDs: []string{f2.ID},
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-b", ArtifactID: "art-b", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		Mode:                    domain.POCRunModeLabReplica,
		ReproductionArtifactIDs: []string{"repro-b"},
		DemonstratedImpact:      "critical impact",
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier",
		ApprovalID:              approvalA.ID,
		ApprovalHash:            hashA,
	}
	_, err = chains.VerifyChain(ctx, chainB.ID, inputB)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	unconsumedCandidate(t, chainB.ID, approvalA.ID)

	// Wrong-run approval row is rejected before consume.
	rawA, err := verify.NewChainApprovalBinding(chainA, []string{f1.ID}, domain.ApprovalKindPocReplay, baseInput, chains.Redactor).CanonicalJSON()
	require.NoError(t, err)
	wrongRunBinding := verify.NewChainApprovalBinding(chainA, []string{f1.ID}, domain.ApprovalKindPocReplay, baseInput, chains.Redactor)
	wrongRunHash, err := wrongRunBinding.Hash()
	require.NoError(t, err)
	wrongRunApproval, err := appr.Request(ctx, approval.RequestInput{
		EngagementID: engID, RunID: "run-2", ApprovalKind: domain.ApprovalKindPocReplay,
		Description: "wrong run", Risk: "high", ProposedActionJSON: rawA, InvocationHash: wrongRunHash,
	})
	require.NoError(t, err)
	_, err = appr.Decide(ctx, wrongRunApproval.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	wrongRunInput := baseInput
	wrongRunInput.ApprovalID = wrongRunApproval.ID
	wrongRunInput.ApprovalHash = wrongRunHash
	_, err = chains.VerifyChain(ctx, chainA.ID, wrongRunInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)
	unconsumedCandidate(t, chainA.ID, wrongRunApproval.ID)

	// Binding built for a different run with a matching row hash is rejected.
	wrongBindingChain := *chainA
	wrongBindingChain.RunID = "run-2"
	wrongBinding := verify.NewChainApprovalBinding(&wrongBindingChain, []string{f1.ID}, domain.ApprovalKindPocReplay, baseInput, chains.Redactor)
	rawWrongBinding, err := wrongBinding.CanonicalJSON()
	require.NoError(t, err)
	hashWrongBinding, err := wrongBinding.Hash()
	require.NoError(t, err)
	wrongBindingApproval, err := appr.Request(ctx, approval.RequestInput{
		EngagementID: engID, RunID: chainA.RunID, ApprovalKind: domain.ApprovalKindPocReplay,
		Description: "wrong binding run", Risk: "high", ProposedActionJSON: rawWrongBinding, InvocationHash: hashWrongBinding,
	})
	require.NoError(t, err)
	_, err = appr.Decide(ctx, wrongBindingApproval.ID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	wrongBindingInput := baseInput
	wrongBindingInput.ApprovalID = wrongBindingApproval.ID
	wrongBindingInput.ApprovalHash = hashWrongBinding
	_, err = chains.VerifyChain(ctx, chainA.ID, wrongBindingInput)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	unconsumedCandidate(t, chainA.ID, wrongBindingApproval.ID)

	// Tampered retry bodies are rejected before consuming the approval.
	tamperCases := []struct {
		name         string
		hashMismatch bool
		build        func() verify.ChainVerificationInput
	}{
		{"replay id changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.ReplayPasses = []verify.ChainReplayPass{{POCRunID: "pr-b", ArtifactID: "art-a", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica}}
			return input
		}},
		{"artifact changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.ReplayPasses = []verify.ChainReplayPass{{POCRunID: "pr-a", ArtifactID: "art-b", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica}}
			return input
		}},
		{"finding changed", false, func() verify.ChainVerificationInput {
			input := baseInput
			input.ReplayPasses = []verify.ChainReplayPass{{POCRunID: "pr-a", ArtifactID: "art-a", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica}}
			return input
		}},
		{"passed changed", false, func() verify.ChainVerificationInput {
			input := baseInput
			input.ReplayPasses = []verify.ChainReplayPass{{POCRunID: "pr-a", ArtifactID: "art-a", FindingID: f1.ID, Passed: false, Mode: domain.POCRunModeLabReplica}}
			return input
		}},
		{"pass mode changed", false, func() verify.ChainVerificationInput {
			input := baseInput
			input.ReplayPasses = []verify.ChainReplayPass{{POCRunID: "pr-a", ArtifactID: "art-a", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget}}
			return input
		}},
		{"verified_by changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.VerifiedBy = "attacker"
			return input
		}},
		{"evidence changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.EvidenceIDs = []string{"ev-b"}
			return input
		}},
		{"reproduction changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.ReproductionArtifactIDs = []string{"repro-b"}
			return input
		}},
		{"impact changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.DemonstratedImpact = "TAMPERED"
			return input
		}},
		{"severity changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.DemonstratedSeverity = "critical"
			return input
		}},
		{"mode changed", false, func() verify.ChainVerificationInput {
			input := baseInput
			input.Mode = domain.POCRunModeInScopeTarget
			return input
		}},
		{"approval hash changed", true, func() verify.ChainVerificationInput {
			input := baseInput
			input.ApprovalHash = strings.Repeat("0", 64)
			return input
		}},
	}
	for _, tc := range tamperCases {
		input := tc.build()
		input.ApprovalID = approvalA.ID
		if input.ApprovalHash == "" {
			input.ApprovalHash = hashA
		}
		_, err = chains.VerifyChain(ctx, chainA.ID, input)
		require.Error(t, err, tc.name)
		require.ErrorIs(t, err, verify.ErrChainNotVerified, tc.name)
		if tc.hashMismatch {
			require.ErrorIs(t, err, approval.ErrApprovalHashMismatch, tc.name)
		}
		unconsumedCandidate(t, chainA.ID, approvalA.ID)
	}

	// The untampered request still verifies with the original approval.
	baseInput.ApprovalID = approvalA.ID
	baseInput.ApprovalHash = hashA
	verified, err := chains.VerifyChain(ctx, chainA.ID, baseInput)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityMedium, verified.ChainSeverity)
	apr, err := st.GetApproval(ctx, approvalA.ID)
	require.NoError(t, err)
	require.Equal(t, "chain:"+chainA.ID, apr.ConsumedRef)
	require.NoError(t, st.VerifyEventChain(ctx))
}
