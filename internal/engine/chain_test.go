package engine

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

func seedEngineChainFinding(t *testing.T, h *harness, runID, title string, sev domain.Severity, policy string, verified bool) domain.Finding {
	t.Helper()
	svc := &verify.Service{Store: h.st, Now: func() time.Time { return *h.now }, MinLabReplays: 1}
	f, err := svc.CreateFinding(h.ctx, domain.Finding{
		EngagementID: testEngagementID, RunID: runID, NodeID: "node-seed",
		Title: title, Severity: sev, Status: domain.FindingStatusCandidate,
		Summary: "summary", Impact: "impact", Remediation: "fix",
		VerificationPolicy: policy,
	})
	require.NoError(t, err)
	if verified {
		require.NoError(t, h.st.UpdateFindingStatus(h.ctx, f.ID, domain.FindingStatusVerified))
		updated, getErr := h.st.GetFinding(h.ctx, f.ID)
		require.NoError(t, getErr)
		f = *updated
	}
	return f
}

func engineChainProposal(title string, members []domain.Finding, proposed string) agents.ChainProposal {
	ids := make([]string, 0, len(members))
	titles := make([]string, 0, len(members))
	steps := make([]agents.ChainStep, 0, len(members))
	for i, member := range members {
		ids = append(ids, member.ID)
		titles = append(titles, member.Title)
		steps = append(steps, agents.ChainStep{
			Order: i + 1, FindingID: member.ID, FindingTitle: member.Title,
			Action: "perform chain step", Evidence: "evidence from finding",
		})
	}
	return agents.ChainProposal{
		Title: title, MemberFindingIDs: ids, MemberFindingTitles: titles,
		Steps: steps, Prerequisites: []string{"prerequisite"},
		ProposedSeverity: proposed, Impact: "chain impact", Summary: "chain summary",
		Remediation: "fix the chain",
	}
}

func engineChainEvents(t *testing.T, st *store.Store, kind string) []domain.Event {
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

func TestEngineWorkerPersistsReportChainsAndRejectsUnresolved(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, node := newInternalRunNode(h, agents.RoleRecon)
	f1 := seedEngineChainFinding(t, h, run.ID, "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedEngineChainFinding(t, h, run.ID, "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)

	valid := engineChainProposal("Worker gadget chain", []domain.Finding{f1, f2}, "critical")
	// Title-only proposal resolving to the same members must dedupe against
	// the ID-based chain instead of creating a duplicate row.
	titleOnly := agents.ChainProposal{
		Title:               "Title-only duplicate",
		MemberFindingTitles: []string{f1.Title, f2.Title},
		Steps: []agents.ChainStep{
			{Order: 1, FindingTitle: f1.Title, Action: "step one", Evidence: "ev one"},
			{Order: 2, FindingTitle: f2.Title, Action: "step two", Evidence: "ev two"},
		},
		Prerequisites:    []string{"prereq"},
		ProposedSeverity: "high",
		Impact:           "impact",
		Summary:          "summary",
		Remediation:      "remediation",
	}
	unresolved := agents.ChainProposal{
		Title:            "Unresolved chain",
		MemberFindingIDs: []string{"missing-finding-id"},
		Steps: []agents.ChainStep{
			{Order: 1, FindingID: "missing-finding-id", Action: "step", Evidence: "ev"},
		},
		Prerequisites:    []string{"prereq"},
		ProposedSeverity: "high",
		Impact:           "impact",
		Summary:          "summary",
		Remediation:      "remediation",
	}
	report := agents.AgentReport{
		Status:       agents.ReportStatusDone,
		Summary:      "worker finished",
		Observations: []string{},
		Hypotheses:   []string{},
		Findings: []agents.AgentFinding{
			{Title: f1.Title, Severity: "low", Evidence: "ev", Impact: "imp", Remediation: "fix", Confidence: "high"},
			{Title: f2.Title, Severity: "medium", Evidence: "ev", Impact: "imp", Remediation: "fix", Confidence: "high"},
		},
		Artifacts:    []string{},
		ProposedNext: []string{},
		Chains:       []agents.ChainProposal{valid, titleOnly, unresolved},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RoleRecon, req.AgentRole)
		return gateway.CallResult{Text: string(reportBytes)}, nil
	}

	require.NoError(t, h.eng.executeWorkerNode(h.ctx, run, node))
	storedNode, err := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, storedNode.Status)

	chains, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, chains, 1)
	chain := chains[0]
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity)
	require.Equal(t, node.ID, chain.ProvenanceNode)
	steps, err := h.st.ListFindingChainSteps(h.ctx, chain.ID)
	require.NoError(t, err)
	require.Len(t, steps, 2)

	require.Len(t, engineChainEvents(t, h.st, "finding_chain_created"), 1)
	require.Len(t, engineChainEvents(t, h.st, "finding_chain_deduped"), 1)
	rejected := engineChainEvents(t, h.st, "finding_chain_rejected")
	require.Len(t, rejected, 1)
	require.Contains(t, rejected[0].PayloadJSON, "Unresolved chain")
	require.Contains(t, rejected[0].PayloadJSON, "unresolved_member")
	require.Equal(t, node.ID, rejected[0].NodeID)

	job := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, job.Kind)
	var payload NotifyFindingPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, chain.ID, payload.ChainID)
	require.Equal(t, domain.NotificationEventChainCreated, payload.EventKind)
	require.Equal(t, "medium", payload.Severity)
	require.Equal(t, "chain:"+chain.ID+":chain_created:medium", payload.DedupeKey)
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "test-worker"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestEngineChainVerificationStepUpApprovalAndNotification(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := func() time.Time { return *h.now }
	run, _ := newInternalRunNode(h, agents.RoleRecon)
	verifier := &verify.Service{Store: h.st, Now: now, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: now}
	h.eng.Verify = verifier
	h.eng.Approvals = appr

	f1 := seedEngineChainFinding(t, h, run.ID, "Entry low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedEngineChainFinding(t, h, run.ID, "Impact medium", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	chain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-chain", engineChainProposal("Engine gadget chain", []domain.Finding{f1, f2}, "critical"), []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity)

	createdJob := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, createdJob.Kind)
	require.NoError(t, h.q.Complete(h.ctx, createdJob.ID, "test-worker"))

	req := ChainVerificationRequest{
		ChainID: chain.ID,
		Mode:    domain.POCRunModeLabReplica,
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-engine-1", ArtifactID: "art-engine-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: "pr-engine-2", ArtifactID: "art-engine-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		EvidenceIDs:             []string{"ev-engine-1"},
		ReproductionArtifactIDs: []string{"repro-engine-1"},
		DemonstratedImpact:      "engine end-to-end chain demonstrated",
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier",
		NodeID:                  "node-chain",
	}
	_, err = h.eng.RequestChainVerification(h.ctx, req)
	require.Error(t, err)
	var stepUp *ChainStepUpRequiredError
	require.True(t, errors.As(err, &stepUp))
	require.Contains(t, stepUp.Error(), "step_up_required")
	require.NotEmpty(t, stepUp.ApprovalID)
	require.NotEmpty(t, stepUp.ApprovalHash)
	require.Equal(t, []string{"poc_replay"}, stepUp.RequiredClasses)
	pending, err := h.st.GetApproval(h.ctx, stepUp.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, pending.Status)
	require.Equal(t, domain.ApprovalKindPocReplay, pending.ApprovalKind)
	require.Equal(t, testEngagementID, pending.EngagementID)
	require.Equal(t, run.ID, pending.RunID)
	gotChain, err := h.st.GetFindingChain(h.ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, gotChain.Status)

	// Requesting again before approval reuses the same pending approval.
	_, err = h.eng.RequestChainVerification(h.ctx, req)
	require.Error(t, err)
	var stepUpAgain *ChainStepUpRequiredError
	require.True(t, errors.As(err, &stepUpAgain))
	require.Equal(t, stepUp.ApprovalID, stepUpAgain.ApprovalID)
	require.Equal(t, stepUp.ApprovalHash, stepUpAgain.ApprovalHash)

	_, err = appr.Decide(h.ctx, stepUp.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	req.ApprovalID = stepUp.ApprovalID
	req.ApprovalHash = stepUp.ApprovalHash
	verified, err := h.eng.RequestChainVerification(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityCritical, verified.ChainSeverity)
	require.Equal(t, "repro-engine-1", verified.VerificationArtifactID)
	consumed, err := h.st.GetApproval(h.ctx, stepUp.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, "chain:"+chain.ID, consumed.ConsumedRef)

	upgradeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, upgradeJob.Kind)
	var upgradePayload NotifyFindingPayload
	require.NoError(t, json.Unmarshal(upgradeJob.Payload, &upgradePayload))
	require.Equal(t, chain.ID, upgradePayload.ChainID)
	require.Equal(t, domain.NotificationEventChainUpgraded, upgradePayload.EventKind)
	require.Equal(t, "critical", upgradePayload.Severity)
	require.Equal(t, "chain:"+chain.ID+":chain_upgraded:critical", upgradePayload.DedupeKey)
	require.NoError(t, h.q.Complete(h.ctx, upgradeJob.ID, "test-worker"))

	// Reusing the consumed approval on another candidate chain fails closed.
	f3 := seedEngineChainFinding(t, h, run.ID, "Another low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	secondProposal := engineChainProposal("Second engine chain", []domain.Finding{f1, f3}, "high")
	secondChain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-chain", secondProposal, []string{f1.ID, f3.ID})
	require.NoError(t, err)
	secondReq := ChainVerificationRequest{
		ChainID: secondChain.ID,
		Mode:    domain.POCRunModeLabReplica,
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-engine-3", ArtifactID: "art-engine-3", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: "pr-engine-4", ArtifactID: "art-engine-4", FindingID: f3.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		DemonstratedImpact:   "impact",
		DemonstratedSeverity: "high",
		VerifiedBy:           "verifier",
		ApprovalID:           stepUp.ApprovalID,
		ApprovalHash:         stepUp.ApprovalHash,
	}
	_, err = h.eng.RequestChainVerification(h.ctx, secondReq)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
	gotSecond, err := h.st.GetFindingChain(h.ctx, secondChain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, gotSecond.Status)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestEngineChainResearchApprovalKindAndReplayDerivation(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := func() time.Time { return *h.now }
	run, _ := newInternalRunNode(h, agents.RoleRecon)
	verifier := &verify.Service{Store: h.st, Now: now, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: now}
	h.eng.Verify = verifier
	h.eng.Approvals = appr

	f := seedEngineChainFinding(t, h, run.ID, "Research finding", domain.SeverityLow, domain.VerificationPolicyResearchRepro, true)
	chain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-research", engineChainProposal("Research engine chain", []domain.Finding{f}, "high"), []string{f.ID})
	require.NoError(t, err)
	createdJob := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, createdJob.Kind)
	require.NoError(t, h.q.Complete(h.ctx, createdJob.ID, "test-worker"))

	// Seed existing U4/U5 POC replay evidence: two lab_replica pass runs with
	// evidence artifacts. The engine derives ChainReplayPass records from them.
	poc, err := verifier.SubmitPOC(h.ctx, domain.POC{
		FindingID: f.ID, Title: "Research POC", Language: domain.POCLanguagePython,
		ScriptArtifactID: "script-research-1", Entrypoint: "poc.py",
		ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`,
	})
	require.NoError(t, err)
	evidenceIDs := []string{"ev-research-poc-1", "ev-research-poc-2"}
	for i, evidenceID := range evidenceIDs {
		require.NoError(t, h.st.CreateEvidence(h.ctx, domain.Evidence{
			ID: evidenceID, EngagementID: testEngagementID, RunID: run.ID, FindingID: f.ID,
			Kind: domain.EvidenceKindPOCRun, Title: "PoC replay result",
			ArtifactID: "art-research-poc-" + string(rune('1'+i)),
			Trust:      domain.EvidenceTrustDerived, ProvenanceJSON: "{}", CreatedAt: *h.now,
		}))
		_, err = verifier.RecordPOCRun(h.ctx, domain.POCRun{
			POCID: poc.ID, FindingID: f.ID, RunID: run.ID,
			Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
			EvidenceID: evidenceID,
		})
		require.NoError(t, err)
	}

	req := ChainVerificationRequest{
		ChainID:                 chain.ID,
		Mode:                    domain.POCRunModeLabReplica,
		DemonstratedImpact:      "research chain demonstrated end to end",
		DemonstratedSeverity:    "high",
		VerifiedBy:              "verifier",
		ReproductionArtifactIDs: []string{"repro-research-engine-1"},
	}
	_, err = h.eng.RequestChainVerification(h.ctx, req)
	require.Error(t, err)
	var stepUp *ChainStepUpRequiredError
	require.True(t, errors.As(err, &stepUp))
	require.Equal(t, []string{"research_action"}, stepUp.RequiredClasses)
	pending, err := h.st.GetApproval(h.ctx, stepUp.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindResearchAction, pending.ApprovalKind)

	_, err = appr.Decide(h.ctx, stepUp.ApprovalID, domain.ApprovalApproved, "approved research chain")
	require.NoError(t, err)
	req.ApprovalID = stepUp.ApprovalID
	req.ApprovalHash = stepUp.ApprovalHash
	verified, err := h.eng.RequestChainVerification(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityHigh, verified.ChainSeverity)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(verified.VerificationRecordJSON), &record))
	require.Len(t, record["replay_poc_run_ids"], 2)
	require.ElementsMatch(t, []any{"art-research-poc-1", "art-research-poc-2"}, record["replay_artifact_ids"])
	require.Equal(t, "chain:"+chain.ID, record["consumed_ref"])
	upgradeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, upgradeJob.Kind)
	var payload NotifyFindingPayload
	require.NoError(t, json.Unmarshal(upgradeJob.Payload, &payload))
	require.Equal(t, domain.NotificationEventChainUpgraded, payload.EventKind)
	require.Equal(t, "chain:"+chain.ID+":chain_upgraded:high", payload.DedupeKey)
	require.NoError(t, h.q.Complete(h.ctx, upgradeJob.ID, "test-worker"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestEngineChainWorkerRejectsUncoveredChainSteps(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, node := newInternalRunNode(h, agents.RoleRecon)
	f1 := seedEngineChainFinding(t, h, run.ID, "Covered low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedEngineChainFinding(t, h, run.ID, "Omitted high", domain.SeverityHigh, domain.VerificationPolicyStandard, true)

	uncovered := agents.ChainProposal{
		Title:            "Worker uncovered chain",
		MemberFindingIDs: []string{f1.ID, f2.ID},
		Steps: []agents.ChainStep{
			{Order: 1, FindingID: f1.ID, Action: "only covered step", Evidence: "ev"},
		},
		Prerequisites:    []string{"prereq"},
		ProposedSeverity: "critical",
		Impact:           "impact",
		Summary:          "summary",
		Remediation:      "fix",
	}
	report := agents.AgentReport{
		Status: agents.ReportStatusDone, Summary: "worker finished",
		Observations: []string{}, Hypotheses: []string{}, Findings: []agents.AgentFinding{},
		Artifacts: []string{}, ProposedNext: []string{}, Chains: []agents.ChainProposal{uncovered},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RoleRecon, req.AgentRole)
		return gateway.CallResult{Text: string(reportBytes)}, nil
	}
	require.NoError(t, h.eng.executeWorkerNode(h.ctx, run, node))
	storedNode, err := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, storedNode.Status)

	chains, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, chains, "uncovered-step proposal must not persist a chain")
	rejected := engineChainEvents(t, h.st, "finding_chain_rejected")
	require.Len(t, rejected, 1)
	require.Contains(t, rejected[0].PayloadJSON, "Worker uncovered chain")
	require.Contains(t, rejected[0].PayloadJSON, "member_not_found")
	require.Empty(t, engineChainEvents(t, h.st, "finding_chain_created"))

	job, err := h.q.Claim(h.ctx, "test-worker", time.Minute)
	require.NoError(t, err)
	require.Nil(t, job, "rejected chain must not enqueue chain_created notification")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestEngineChainDeriveReplayPassesIgnoresFailedAttempts(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := func() time.Time { return *h.now }
	run, _ := newInternalRunNode(h, agents.RoleRecon)
	verifier := &verify.Service{Store: h.st, Now: now, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: now}
	h.eng.Verify = verifier
	h.eng.Approvals = appr

	f := seedEngineChainFinding(t, h, run.ID, "Retry finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	chain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-retry", engineChainProposal("Retry chain", []domain.Finding{f}, "high"), []string{f.ID})
	require.NoError(t, err)
	createdJob := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, createdJob.Kind)
	require.NoError(t, h.q.Complete(h.ctx, createdJob.ID, "test-worker"))

	poc, err := verifier.SubmitPOC(h.ctx, domain.POC{
		FindingID: f.ID, Title: "Retry POC", Language: domain.POCLanguagePython,
		ScriptArtifactID: "script-retry-1", Entrypoint: "poc.py",
		ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`,
	})
	require.NoError(t, err)
	evidenceID := "ev-retry-pass"
	require.NoError(t, h.st.CreateEvidence(h.ctx, domain.Evidence{
		ID: evidenceID, EngagementID: testEngagementID, RunID: run.ID, FindingID: f.ID,
		Kind: domain.EvidenceKindPOCRun, Title: "PoC replay result", ArtifactID: "art-retry-pass",
		Trust: domain.EvidenceTrustDerived, ProvenanceJSON: "{}", CreatedAt: *h.now,
	}))
	failedRun, err := verifier.RecordPOCRun(h.ctx, domain.POCRun{
		POCID: poc.ID, FindingID: f.ID, RunID: run.ID,
		Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultFail,
	})
	require.NoError(t, err)
	passRun, err := verifier.RecordPOCRun(h.ctx, domain.POCRun{
		POCID: poc.ID, FindingID: f.ID, RunID: run.ID,
		Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
		EvidenceID: evidenceID,
	})
	require.NoError(t, err)

	req := ChainVerificationRequest{
		ChainID:                 chain.ID,
		Mode:                    domain.POCRunModeLabReplica,
		DemonstratedImpact:      "chain demonstrated after retry",
		DemonstratedSeverity:    "high",
		VerifiedBy:              "verifier",
		ReproductionArtifactIDs: []string{"repro-retry-1"},
	}
	_, err = h.eng.RequestChainVerification(h.ctx, req)
	require.Error(t, err)
	var stepUp *ChainStepUpRequiredError
	require.True(t, errors.As(err, &stepUp))
	require.Equal(t, []string{"poc_replay"}, stepUp.RequiredClasses)
	_, err = appr.Decide(h.ctx, stepUp.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	req.ApprovalID = stepUp.ApprovalID
	req.ApprovalHash = stepUp.ApprovalHash
	verified, err := h.eng.RequestChainVerification(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(verified.VerificationRecordJSON), &record))
	require.Equal(t, []any{passRun.ID}, record["replay_poc_run_ids"])
	require.NotContains(t, verified.VerificationRecordJSON, failedRun.ID)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestEngineChainVerifiedNonEscalationSkipsNotification(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := func() time.Time { return *h.now }
	run, _ := newInternalRunNode(h, agents.RoleRecon)
	verifier := &verify.Service{Store: h.st, Now: now, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: now}
	h.eng.Verify = verifier
	h.eng.Approvals = appr

	f := seedEngineChainFinding(t, h, run.ID, "Medium member", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	chain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-no-upgrade", engineChainProposal("Non-escalation chain", []domain.Finding{f}, "critical"), []string{f.ID})
	require.NoError(t, err)
	createdJob := h.claimJob("test-worker")
	require.Equal(t, JobKindNotifyFinding, createdJob.Kind)
	require.NoError(t, h.q.Complete(h.ctx, createdJob.ID, "test-worker"))

	stepUpChain, err := h.eng.RequestChainVerification(h.ctx, ChainVerificationRequest{
		ChainID: chain.ID,
		Mode:    domain.POCRunModeLabReplica,
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-no-up-1", ArtifactID: "art-no-up-1", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		DemonstratedImpact:      "same severity demonstrated",
		DemonstratedSeverity:    "medium",
		VerifiedBy:              "verifier",
		ReproductionArtifactIDs: []string{"repro-no-up-1"},
	})
	require.Nil(t, stepUpChain)
	var stepUp *ChainStepUpRequiredError
	require.True(t, errors.As(err, &stepUp))
	_, err = appr.Decide(h.ctx, stepUp.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	verified, err := h.eng.RequestChainVerification(h.ctx, ChainVerificationRequest{
		ChainID: chain.ID,
		Mode:    domain.POCRunModeLabReplica,
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-no-up-1", ArtifactID: "art-no-up-1", FindingID: f.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		DemonstratedImpact:      "same severity demonstrated",
		DemonstratedSeverity:    "medium",
		VerifiedBy:              "verifier",
		ReproductionArtifactIDs: []string{"repro-no-up-1"},
		ApprovalID:              stepUp.ApprovalID,
		ApprovalHash:            stepUp.ApprovalHash,
	})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityMedium, verified.ChainSeverity)
	require.Len(t, engineChainEvents(t, h.st, "finding_chain_verified"), 1)
	job, err := h.q.Claim(h.ctx, "test-worker", time.Minute)
	require.NoError(t, err)
	require.Nil(t, job, "chain_verified non-escalation is audit-only and must not enqueue notify_finding")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
