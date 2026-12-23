package impactplanner

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/campaign"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/impactverify"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

// A6 chain/severity/impact integration tests. All fixtures use a real temp
// SQLite store, real shared approvals, real verify.ChainService and the
// existing A4 planner loop; no fake verification state machine is introduced.

func a6ChainService(env *plannerEnv) *verify.ChainService {
	return &verify.ChainService{
		Store: env.st, Now: env.clock.Now, Approvals: env.approvals, Findings: env.verifySvc,
	}
}

func a6SeedFinding(t *testing.T, env *plannerEnv, id, title string, sev domain.Severity, policy domain.VerificationPolicy, verified bool) (domain.Finding, domain.EvidenceCapture) {
	t.Helper()
	now := env.clock.Now()
	assetJSON, err := json.Marshal([]string{"asset-a6-chain"})
	require.NoError(t, err)
	cweJSON, err := json.Marshal([]string{"CWE-79"})
	require.NoError(t, err)
	f, err := env.verifySvc.CreateFinding(env.ctx, domain.Finding{
		ID: id, EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID,
		Title: title, Severity: sev, VulnClass: "auth_bypass",
		Status:     domain.FindingStatusCandidate,
		CWEIDsJSON: string(cweJSON), CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: string(assetJSON),
		Summary:              "a6 chain integration summary", Impact: "a6 chain integration impact",
		Remediation: "a6 chain integration fix", Confidence: 0.9,
		ProvenanceAgent: "verifier", ProvenanceNode: env.nodeID,
		VerificationPolicy:     policy,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	capRow, err := env.evidence.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID, FindingID: f.ID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Format: "json", Source: "a6-test", SourceRef: "a6/fixture",
		Data:                   []byte(fmt.Sprintf(`{"ok":true,"finding":%q,"raw":"RAW_EVIDENCE_A6_SENTINEL"}`, id)),
		ProvenanceJSON:         json.RawMessage(`{"test":"a6-chain"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
		CapturedBy:             "operator",
	})
	require.NoError(t, err)
	if verified {
		require.NoError(t, env.st.UpdateFindingStatus(env.ctx, f.ID, domain.FindingStatusVerified))
		loaded, gerr := env.st.GetFinding(env.ctx, f.ID)
		require.NoError(t, gerr)
		f = *loaded
	}
	return f, capRow
}

func a6ChainProposal(members []domain.Finding, title, proposed string) agents.ChainProposal {
	ids := make([]string, 0, len(members))
	titles := make([]string, 0, len(members))
	steps := make([]agents.ChainStep, 0, len(members))
	for i, member := range members {
		ids = append(ids, member.ID)
		titles = append(titles, member.Title)
		steps = append(steps, agents.ChainStep{
			Order: i + 1, FindingID: member.ID, FindingTitle: member.Title,
			Action: "a6 chain step action", Evidence: "a6 chain step evidence",
		})
	}
	return agents.ChainProposal{
		Title:               title,
		MemberFindingIDs:    ids,
		MemberFindingTitles: titles,
		Steps:               steps,
		Prerequisites:       []string{"a6 prerequisite"},
		ProposedSeverity:    proposed,
		Impact:              "a6 candidate chain impact",
		Summary:             "a6 candidate chain summary",
		Remediation:         "a6 chain remediation",
	}
}

func a6RequestChainApproval(t *testing.T, env *plannerEnv, chains *verify.ChainService, chain domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, input verify.ChainVerificationInput) (domain.Approval, string) {
	t.Helper()
	input.ApprovalID = ""
	input.ApprovalHash = ""
	binding := verify.NewChainApprovalBinding(&chain, memberIDs, kind, input, chains.Redactor)
	raw, err := binding.CanonicalJSON()
	require.NoError(t, err)
	hash, err := binding.Hash()
	require.NoError(t, err)
	apr, err := env.approvals.Request(env.ctx, approval.RequestInput{
		EngagementID: chain.EngagementID, RunID: chain.RunID, ApprovalKind: kind,
		Description: "A6 chain verification approval", Risk: "high",
		ProposedActionJSON: raw, InvocationHash: hash,
	})
	require.NoError(t, err)
	approved, err := env.approvals.Decide(env.ctx, apr.ID, domain.ApprovalApproved, "operator approved A6 chain verification")
	require.NoError(t, err)
	return *approved, hash
}

func a6SuccessChainInput(members []domain.Finding, caps []domain.EvidenceCapture) verify.ChainVerificationInput {
	passes := make([]verify.ChainReplayPass, 0, len(members))
	evidenceIDs := make([]string, 0, len(caps))
	for i, member := range members {
		passes = append(passes, verify.ChainReplayPass{
			POCRunID: fmt.Sprintf("a6-poc-run-%d", i+1), ArtifactID: fmt.Sprintf("a6-replay-art-%d", i+1),
			FindingID: member.ID, Passed: true, Mode: domain.POCRunModeLabReplica,
		})
	}
	for _, capRow := range caps {
		evidenceIDs = append(evidenceIDs, capRow.ID)
	}
	return verify.ChainVerificationInput{
		FindingIDs:              []string{members[0].ID, members[1].ID},
		ReplayPasses:            passes,
		Mode:                    domain.POCRunModeLabReplica,
		EvidenceIDs:             evidenceIDs,
		ReproductionArtifactIDs: []string{"a6-repro-bundle"},
		DemonstratedImpact:      "low and medium findings combined into demonstrated admin takeover",
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier",
	}
}

func a6ChainComponent(t *testing.T, score campaign.ImpactScore, chainID string) campaign.ImpactComponent {
	t.Helper()
	for _, comp := range score.Components {
		if comp.Kind == "chain" && comp.RefID == chainID {
			return comp
		}
	}
	t.Fatalf("chain component %q not found in score components", chainID)
	return campaign.ImpactComponent{}
}

func a6NewPlanner(t *testing.T, env *plannerEnv, cfg PlannerConfig, llm LLMClient, chainRunner ChainAnalysisRunner) *Planner {
	t.Helper()
	p, err := NewPlanner(PlannerDeps{
		Store: env.st, Registry: env.registry, Evidence: env.evidence,
		Coverage: env.coverage, Approvals: env.approvals, Caps: env.caps,
		Cleanup: env.cleanup, Executor: env.executor, LLM: llm,
		Now: env.clock.Now, Config: cfg, ChainAnalysis: chainRunner,
	})
	require.NoError(t, err)
	return p
}

type a6FuncRunner struct {
	fn func(context.Context, ChainAnalysisRequest) (ChainAnalysisOutcome, error)
}

func (r a6FuncRunner) RunChainAnalysis(ctx context.Context, req ChainAnalysisRequest) (ChainAnalysisOutcome, error) {
	if r.fn == nil {
		return ChainAnalysisOutcome{}, nil
	}
	return r.fn(ctx, req)
}

func TestChainAnalysisActionCandidateOnlyBoundedRunner(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	env.updatePolicyAllowed([]string{"chain_analysis"})

	f1, _ := a6SeedFinding(t, env, "a6-run-f1", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2, _ := a6SeedFinding(t, env, "a6-run-f2", "Medium pivot", domain.SeverityMedium, domain.VerificationPolicyStandard, true)

	entry, err := env.registry.Get(env.ctx, env.engID, "chain_analysis")
	require.NoError(t, err)
	require.Equal(t, "u8", entry.Source)
	require.True(t, entry.PlannerSelectable)
	require.False(t, entry.OperatorOnly)
	require.Equal(t, []Effect{{
		Kind: "propose_candidate_chain", NodeKind: chaingraph.NodeKindChain,
		TargetRef: "", VerifiedOnly: false,
	}}, entry.Effects)

	chains := a6ChainService(env)
	baselineHash, baselineImpact := env.stateSnapshot()
	p := a6NewPlanner(t, env, PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil,
		CandidateChainAnalysisRunner{Store: env.st, Proposer: chains})
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonBudgetExhausted, summary.StopReason)
	require.Equal(t, 1, summary.Iterations)
	require.Empty(t, env.executor.Calls(), "chain_analysis runner path must stay candidate-only and not call the generic executor")

	approvals, err := env.st.ListApprovals(env.ctx, "", env.engID)
	require.NoError(t, err)
	require.Empty(t, approvals, "chain_analysis must never create or consume approvals")

	created, err := env.st.ListFindingChainsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.NotEmpty(t, created)
	memberSeen := map[string]bool{}
	for _, chain := range created {
		require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
		require.Equal(t, domain.SeverityMedium, chain.ChainSeverity, "candidate chain severity must equal max member severity")
		require.LessOrEqual(t, chain.ProposedSeverity, domain.SeverityMedium, "chain_analysis cannot propose more than max member severity")
		require.Empty(t, chain.VerificationArtifactID)
		require.Empty(t, chain.ApprovalID)
		require.Equal(t, "{}", chain.VerificationRecordJSON)
		steps, serr := env.st.ListFindingChainSteps(env.ctx, chain.ID)
		require.NoError(t, serr)
		require.GreaterOrEqual(t, len(steps), 2)
		for _, step := range steps {
			memberSeen[step.FindingID] = true
		}
	}
	require.True(t, memberSeen[f1.ID])
	require.True(t, memberSeen[f2.ID])
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 1)
	require.Equal(t, "chain_analysis", iterations[0].ActionID)
	require.Equal(t, "0", iterations[0].ProgressDelta)
	require.Equal(t, baselineHash, iterations[0].StateHashBefore)
	require.Equal(t, baselineHash, iterations[0].StateHashAfter)
	require.Equal(t, baselineImpact, summary.VerifiedImpact)
	require.Empty(t, summary.VerifiedChains)
	require.NotEmpty(t, summary.CandidateChains)
	require.NotEmpty(t, summary.CleanupAttestationRef)

	allEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	summaryRaw, err := json.Marshal(summary)
	require.NoError(t, err)
	for _, ev := range allEvents {
		require.NotContains(t, ev.PayloadJSON, "RAW_EVIDENCE_A6_SENTINEL")
		require.NotContains(t, ev.PayloadJSON, testPlannerSecret)
	}
	require.NotContains(t, string(summaryRaw), "RAW_EVIDENCE_A6_SENTINEL")
	require.NotContains(t, string(summaryRaw), testPlannerSecret)
	for _, it := range iterations {
		rawIt, merr := json.Marshal(it)
		require.NoError(t, merr)
		require.NotContains(t, string(rawIt), "RAW_EVIDENCE_A6_SENTINEL")
		require.NotContains(t, string(rawIt), testPlannerSecret)
	}
}

func TestChainAnalysisParamsStrictAndBounded(t *testing.T) {
	for _, params := range []map[string]string{
		{},
		{"max_depth": "2", "max_members": "2", "max_candidates": "1"},
		{"max_depth": "5", "max_members": "10", "max_candidates": "20"},
	} {
		require.NoError(t, validateChainAnalysisParams(params))
	}
	for _, params := range []map[string]string{
		{"max_depth": "1"}, {"max_depth": "6"},
		{"max_members": "1"}, {"max_members": "11"},
		{"max_candidates": "0"}, {"max_candidates": "21"},
		{"max_depth": "3", "target": "foreign-target"},
		{"max_depth": "3", "finding_id": "foreign-finding"},
	} {
		require.ErrorIs(t, validateChainAnalysisParams(params), ErrPlanRejected, "%v", params)
	}

	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_scan", func(e *ActionEntry) {
			e.Effects = []Effect{{Kind: "a", NodeKind: chaingraph.NodeKindFinding}, {Kind: "b", NodeKind: chaingraph.NodeKindChain}}
		}),
	})
	env.updatePolicyAllowed([]string{"test_scan", "chain_analysis"})
	runnerCalls := 0
	runner := a6FuncRunner{fn: func(context.Context, ChainAnalysisRequest) (ChainAnalysisOutcome, error) {
		runnerCalls++
		return ChainAnalysisOutcome{}, nil
	}}
	llm := &funcLLM{fn: func(_ context.Context, req LLMRequest) (LLMResponse, error) {
		return LLMResponse{Content: llmPlanContent(req.Goal, "chain_analysis", []string{"impact_goal:info_exposure"}, nil,
			"out-of-bounds chain search", map[string]string{"max_depth": "6"})}, nil
	}}
	p := a6NewPlanner(t, env, PlannerConfig{
		MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5, MaxTokens: 1000,
		MaxLLMCallsPerIteration: 1, MaxLLMCallsPerGoal: 1, MaxLLMCallsPerCampaign: 1,
	}, llm, runner)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, 1, summary.Iterations)
	require.Zero(t, runnerCalls, "out-of-bounds chain_analysis must be rejected before runner side effects")
	calls := env.executor.Calls()
	require.Len(t, calls, 1)
	require.Equal(t, "test_scan", calls[0].ActionID)
	require.Contains(t, ledgerRejectReasons(t, env.plannerEvents()), "llm_proposal_rejected")
}

func TestChainCandidateNeverCountsInPlannerProgress(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	env.updatePolicyAllowed([]string{"chain_analysis"})
	f1, cap1 := a6SeedFinding(t, env, "a6-prog-f1", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2, cap2 := a6SeedFinding(t, env, "a6-prog-f2", "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	members := []domain.Finding{f1, f2}

	chains := a6ChainService(env)
	chain, err := chains.ProposeChain(env.ctx, env.runID, env.engID, env.nodeID,
		a6ChainProposal(members, "Candidate chain with critical proposal", "critical"), []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity)

	baselineHash, baselineImpact := env.stateSnapshot()
	scoreBefore, err := env.coverage.ComputeImpactScore(env.ctx, env.engID, campaign.ImpactValueModel{})
	require.NoError(t, err)
	require.Equal(t, baselineImpact, scoreBefore.VerifiedImpact)
	require.False(t, a6ChainComponent(t, scoreBefore, chain.ID).Verified)
	require.Greater(t, a6ChainComponent(t, scoreBefore, chain.ID).Weight, 0.0)

	// Candidate-only executor attempts the same proposal on every iteration.
	// It never verifies the chain and must not reset no-progress.
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		require.Equal(t, "chain_analysis", req.ActionID)
		again, perr := chains.ProposeChain(ctx, env.runID, env.engID, env.nodeID,
			a6ChainProposal(members, "Candidate chain with critical proposal", "critical"), []string{f1.ID, f2.ID})
		require.NoError(t, perr)
		require.Equal(t, chain.ID, again.ID)
		require.Equal(t, domain.FindingChainStatusCandidate, again.Status)
		return ActionResult{}, nil
	}
	p := a6NewPlanner(t, env, PlannerConfig{MaxIterations: 5, MaxActions: 10, MaxNoProgress: 2}, nil, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)
	require.Equal(t, 2, summary.Iterations, "candidate chain spam must count no-progress")
	require.Equal(t, baselineImpact, summary.VerifiedImpact)
	require.Empty(t, summary.VerifiedChains)
	require.Contains(t, summary.CandidateChains, chain.ID)
	require.NotEmpty(t, summary.CleanupAttestationRef)
	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 2)
	for _, it := range iterations {
		require.Equal(t, "0", it.ProgressDelta)
		require.Equal(t, baselineHash, it.StateHashBefore)
		require.Equal(t, baselineHash, it.StateHashAfter)
	}
	afterCandidateHash, _ := env.stateSnapshot()
	require.Equal(t, baselineHash, afterCandidateHash, "candidate-only graph changes must not change canonical verified state hash")

	// Only the real U8 VerifyChain gate with all approved inputs can verify
	// the chain and escalate its stored severity to the demonstrated critical.
	input := a6SuccessChainInput(members, []domain.EvidenceCapture{cap1, cap2})
	apr, hash := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, input)
	input.ApprovalID = apr.ID
	input.ApprovalHash = hash
	verified, err := chains.VerifyChain(env.ctx, chain.ID, input)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityCritical, verified.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, verified.ProposedSeverity)
	consumed, err := env.st.GetApproval(env.ctx, apr.ID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "chain:"+chain.ID, consumed.ConsumedRef)

	progress, err := p.ChainProgress(env.ctx, env.engID)
	require.NoError(t, err)
	require.Contains(t, progress.VerifiedChains, chain.ID)
	require.NotContains(t, progress.CandidateChains, chain.ID)
	require.Contains(t, progress.VerifiedImpactRefs, chain.ID)
	require.Greater(t, progress.VerifiedImpact, baselineImpact)
	scoreAfter, err := env.coverage.ComputeImpactScore(env.ctx, env.engID, campaign.ImpactValueModel{})
	require.NoError(t, err)
	chainComp := a6ChainComponent(t, scoreAfter, chain.ID)
	require.True(t, chainComp.Verified)
	require.ElementsMatch(t, []string{cap1.ID, cap2.ID}, chainComp.EvidenceRefs)
	afterHash, afterImpact := env.stateSnapshot()
	require.NotEqual(t, baselineHash, afterHash, "verified chain must change canonical verified state hash")
	require.Greater(t, afterImpact, baselineImpact)

	// A fresh campaign/run observes the verified chain and impact refs.
	env.seedRun("run-a6-after-verify", "")
	env.executor.fn = nil
	p2 := a6NewPlanner(t, env, PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil, nil)
	summary2, err := p2.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, afterImpact, summary2.VerifiedImpact)
	require.Contains(t, summary2.VerifiedChains, chain.ID)
	require.Contains(t, summary2.VerifiedImpactRefs, chain.ID)
	require.NotEmpty(t, summary2.CleanupAttestationRef)
}

func TestChainVerificationGateRejectsIncompleteInputs(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, nil)
	f1, cap1 := a6SeedFinding(t, env, "a6-gate-f1", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2, cap2 := a6SeedFinding(t, env, "a6-gate-f2", "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	members := []domain.Finding{f1, f2}
	chains := a6ChainService(env)
	chain, err := chains.ProposeChain(env.ctx, env.runID, env.engID, env.nodeID,
		a6ChainProposal(members, "Gate negative test chain", "critical"), []string{f1.ID, f2.ID})
	require.NoError(t, err)

	successInput := a6SuccessChainInput(members, []domain.EvidenceCapture{cap1, cap2})
	assertStillCandidate := func(t *testing.T, approvalID string) {
		t.Helper()
		got, gerr := env.st.GetFindingChain(env.ctx, chain.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.FindingChainStatusCandidate, got.Status)
		if approvalID != "" {
			apr, aerr := env.st.GetApproval(env.ctx, approvalID)
			require.NoError(t, aerr)
			require.True(t, apr.ConsumedAt.IsZero())
			require.Empty(t, apr.ConsumedRef)
		}
		score, serr := env.coverage.ComputeImpactScore(env.ctx, env.engID, campaign.ImpactValueModel{})
		require.NoError(t, serr)
		require.False(t, a6ChainComponent(t, score, chain.ID).Verified)
	}

	// Missing approval id/hash.
	input := successInput
	_, err = chains.VerifyChain(env.ctx, chain.ID, input)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainApprovalRequired)
	assertStillCandidate(t, "")

	// Wrong approval kind (research_action for standard chain).
	aprWrongKind, hashWrongKind := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindResearchAction, successInput)
	input = successInput
	input.ApprovalID, input.ApprovalHash = aprWrongKind.ID, hashWrongKind
	_, err = chains.VerifyChain(env.ctx, chain.ID, input)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)
	assertStillCandidate(t, aprWrongKind.ID)

	// Missing replay passes.
	noPassInput := successInput
	noPassInput.ReplayPasses = nil
	aprNoPass, hashNoPass := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, noPassInput)
	noPassInput.ApprovalID, noPassInput.ApprovalHash = aprNoPass.ID, hashNoPass
	_, err = chains.VerifyChain(env.ctx, chain.ID, noPassInput)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	assertStillCandidate(t, aprNoPass.ID)

	// Missing one member replay pass.
	onePass := successInput
	onePass.ReplayPasses = successInput.ReplayPasses[:1]
	aprOnePass, hashOnePass := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, onePass)
	onePass.ApprovalID, onePass.ApprovalHash = aprOnePass.ID, hashOnePass
	_, err = chains.VerifyChain(env.ctx, chain.ID, onePass)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	assertStillCandidate(t, aprOnePass.ID)

	// Failed replay pass.
	failedPass := successInput
	failedPass.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: "a6-fail-1", ArtifactID: "a6-fail-art-1", FindingID: f1.ID, Passed: false, Mode: domain.POCRunModeLabReplica},
		{POCRunID: "a6-fail-2", ArtifactID: "a6-fail-art-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
	}
	aprFailed, hashFailed := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, failedPass)
	failedPass.ApprovalID, failedPass.ApprovalHash = aprFailed.ID, hashFailed
	_, err = chains.VerifyChain(env.ctx, chain.ID, failedPass)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayFailed)
	assertStillCandidate(t, aprFailed.ID)

	// in_scope_target passes are ignored and never verify.
	targetPasses := successInput
	targetPasses.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: "a6-target-1", ArtifactID: "a6-target-art-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
		{POCRunID: "a6-target-2", ArtifactID: "a6-target-art-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
	}
	aprTarget, hashTarget := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, targetPasses)
	targetPasses.ApprovalID, targetPasses.ApprovalHash = aprTarget.ID, hashTarget
	_, err = chains.VerifyChain(env.ctx, chain.ID, targetPasses)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	assertStillCandidate(t, aprTarget.ID)

	// Top-level in_scope_target mode never verifies even with lab passes.
	targetMode := successInput
	targetMode.Mode = domain.POCRunModeInScopeTarget
	aprTargetMode, hashTargetMode := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, targetMode)
	targetMode.ApprovalID, targetMode.ApprovalHash = aprTargetMode.ID, hashTargetMode
	_, err = chains.VerifyChain(env.ctx, chain.ID, targetMode)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	assertStillCandidate(t, aprTargetMode.ID)

	// Missing demonstrated impact.
	noImpact := successInput
	noImpact.DemonstratedImpact = "  "
	aprNoImpact, hashNoImpact := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, noImpact)
	noImpact.ApprovalID, noImpact.ApprovalHash = aprNoImpact.ID, hashNoImpact
	_, err = chains.VerifyChain(env.ctx, chain.ID, noImpact)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	assertStillCandidate(t, aprNoImpact.ID)

	// Member must be verified at verification time.
	require.NoError(t, env.st.UpdateFindingStatus(env.ctx, f2.ID, domain.FindingStatusCandidate))
	aprMember, hashMember := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, successInput)
	memberInput := successInput
	memberInput.ApprovalID, memberInput.ApprovalHash = aprMember.ID, hashMember
	_, err = chains.VerifyChain(env.ctx, chain.ID, memberInput)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainMemberNotVerified)
	assertStillCandidate(t, aprMember.ID)
	require.NoError(t, env.st.UpdateFindingStatus(env.ctx, f2.ID, domain.FindingStatusVerified))

	// The untouched success request still verifies with a fresh approval.
	aprOK, hashOK := a6RequestChainApproval(t, env, chains, *chain, []string{f1.ID, f2.ID}, domain.ApprovalKindPocReplay, successInput)
	input = successInput
	input.ApprovalID, input.ApprovalHash = aprOK.ID, hashOK
	verified, err := chains.VerifyChain(env.ctx, chain.ID, input)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityCritical, verified.ChainSeverity)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestChainVerificationResearchReproInScopeTarget(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, nil)
	research, researchCap := a6SeedFinding(t, env, "a6-research-f", "Research finding", domain.SeverityMedium, domain.VerificationPolicyResearchRepro, true)
	members := []domain.Finding{research}
	chains := a6ChainService(env)
	chain, err := chains.ProposeChain(env.ctx, env.runID, env.engID, env.nodeID,
		a6ChainProposal(members, "Research chain", "critical"), []string{research.ID})
	require.NoError(t, err)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity)

	pass1 := verify.ChainReplayPass{POCRunID: "a6-res-1", ArtifactID: "a6-res-art-1", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	pass2 := verify.ChainReplayPass{POCRunID: "a6-res-2", ArtifactID: "a6-res-art-2", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeLabReplica}
	base := verify.ChainVerificationInput{
		FindingIDs: []string{research.ID}, Mode: domain.POCRunModeLabReplica,
		EvidenceIDs: []string{researchCap.ID}, ReproductionArtifactIDs: []string{"a6-research-repro"},
		DemonstratedImpact: "research chain demonstrated impact", DemonstratedSeverity: "high",
		VerifiedBy: "verifier", ResearchOrigin: true,
	}
	assertStillCandidate := func(t *testing.T, approvalID string) {
		t.Helper()
		got, gerr := env.st.GetFindingChain(env.ctx, chain.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.FindingChainStatusCandidate, got.Status)
		if approvalID != "" {
			apr, aerr := env.st.GetApproval(env.ctx, approvalID)
			require.NoError(t, aerr)
			require.True(t, apr.ConsumedAt.IsZero())
		}
	}

	// Standard poc_replay approval is rejected for research_repro chains.
	twoPassInput := base
	twoPassInput.ReplayPasses = []verify.ChainReplayPass{pass1, pass2}
	aprPOC, hashPOC := a6RequestChainApproval(t, env, chains, *chain, []string{research.ID}, domain.ApprovalKindPocReplay, twoPassInput)
	pocInput := twoPassInput
	pocInput.ApprovalID, pocInput.ApprovalHash = aprPOC.ID, hashPOC
	_, err = chains.VerifyChain(env.ctx, chain.ID, pocInput)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, approval.ErrApprovalInvalid)
	assertStillCandidate(t, aprPOC.ID)

	// One lab_replica pass is insufficient for research_repro.
	onePassInput := base
	onePassInput.ReplayPasses = []verify.ChainReplayPass{pass1}
	aprOne, hashOne := a6RequestChainApproval(t, env, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, onePassInput)
	onePassInput.ApprovalID, onePassInput.ApprovalHash = aprOne.ID, hashOne
	_, err = chains.VerifyChain(env.ctx, chain.ID, onePassInput)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	assertStillCandidate(t, aprOne.ID)

	// Two in_scope_target passes never verify research.
	targetPasses := base
	targetPasses.ReplayPasses = []verify.ChainReplayPass{
		{POCRunID: "a6-res-target-1", ArtifactID: "a6-res-target-art-1", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
		{POCRunID: "a6-res-target-2", ArtifactID: "a6-res-target-art-2", FindingID: research.ID, Passed: true, Mode: domain.POCRunModeInScopeTarget},
	}
	aprTargetPasses, hashTargetPasses := a6RequestChainApproval(t, env, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, targetPasses)
	targetPasses.ApprovalID, targetPasses.ApprovalHash = aprTargetPasses.ID, hashTargetPasses
	_, err = chains.VerifyChain(env.ctx, chain.ID, targetPasses)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	require.ErrorIs(t, err, verify.ErrChainReplayInsufficient)
	assertStillCandidate(t, aprTargetPasses.ID)

	// Top-level in_scope_target mode never verifies research even with two lab passes.
	targetMode := base
	targetMode.ReplayPasses = []verify.ChainReplayPass{pass1, pass2}
	targetMode.Mode = domain.POCRunModeInScopeTarget
	aprTargetMode, hashTargetMode := a6RequestChainApproval(t, env, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, targetMode)
	targetMode.ApprovalID, targetMode.ApprovalHash = aprTargetMode.ID, hashTargetMode
	_, err = chains.VerifyChain(env.ctx, chain.ID, targetMode)
	require.ErrorIs(t, err, verify.ErrChainNotVerified)
	assertStillCandidate(t, aprTargetMode.ID)

	// Two matching lab_replica passes with the research_action approval verify.
	aprOK, hashOK := a6RequestChainApproval(t, env, chains, *chain, []string{research.ID}, domain.ApprovalKindResearchAction, twoPassInput)
	twoPassInput.ApprovalID, twoPassInput.ApprovalHash = aprOK.ID, hashOK
	verified, err := chains.VerifyChain(env.ctx, chain.ID, twoPassInput)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityHigh, verified.ChainSeverity)
	score, err := env.coverage.ComputeImpactScore(env.ctx, env.engID, campaign.ImpactValueModel{})
	require.NoError(t, err)
	require.True(t, a6ChainComponent(t, score, chain.ID).Verified)

	// Finding-level research policy: in_scope_target replay never verifies a
	// candidate research finding; one lab pass alone is still insufficient.
	cand, _ := a6SeedFinding(t, env, "a6-research-candidate", "Research candidate", domain.SeverityHigh, domain.VerificationPolicyResearchRepro, false)
	poc, err := env.verifySvc.SubmitPOC(env.ctx, domain.POC{
		FindingID: cand.ID, Title: "a6 research poc", Language: domain.POCLanguagePython,
		ScriptArtifactID: "a6-research-script", Entrypoint: "poc.py",
		ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`,
	})
	require.NoError(t, err)
	targetRun, err := env.verifySvc.RecordPOCRun(env.ctx, domain.POCRun{
		POCID: poc.ID, FindingID: cand.ID, RunID: env.runID,
		Mode: domain.POCRunModeInScopeTarget, Result: domain.POCRunResultPass,
	})
	require.NoError(t, err)
	got, err := env.st.GetFinding(env.ctx, cand.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	require.ErrorIs(t, env.verifySvc.MarkVerifiedFromResearch(env.ctx, cand.ID, []string{targetRun.ID}, "in-scope target must not verify research"), verify.ErrVerificationIncomplete)
	labRun, err := env.verifySvc.RecordPOCRun(env.ctx, domain.POCRun{
		POCID: poc.ID, FindingID: cand.ID, RunID: env.runID,
		Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
	})
	require.NoError(t, err)
	require.ErrorIs(t, env.verifySvc.MarkVerifiedFromResearch(env.ctx, cand.ID, []string{labRun.ID, targetRun.ID}, "one lab pass must not verify research"), verify.ErrVerificationIncomplete)
	got, err = env.st.GetFinding(env.ctx, cand.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
}

func TestChainActionCleanupAttestationRequired(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	env.updatePolicyAllowed([]string{"chain_analysis"})
	f1, _ := a6SeedFinding(t, env, "a6-clean-f1", "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2, _ := a6SeedFinding(t, env, "a6-clean-f2", "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	chains := a6ChainService(env)
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		_, perr := chains.ProposeChain(ctx, env.runID, env.engID, env.nodeID,
			a6ChainProposal([]domain.Finding{f1, f2}, "Chain before pending cleanup", "critical"), []string{f1.ID, f2.ID})
		return ActionResult{}, perr
	}
	env.cleanup.fn = func(context.Context, string, string) (CleanupAttestation, error) {
		return CleanupAttestation{AttestationRef: "cleanup-attestation:a6-pending", Complete: false, Pending: 1}, nil
	}
	p := a6NewPlanner(t, env, PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.ErrorIs(t, err, ErrCleanupPending)
	require.Equal(t, "cleanup-attestation:a6-pending", summary.CleanupAttestationRef)
	require.Equal(t, 1, summary.Iterations)
	require.NotEmpty(t, env.cleanup.Calls(), "executed chain action must invoke the cleanup orchestrator")
	events := env.plannerEvents()
	require.NotEmpty(t, events)
	last := decodeEventPayload(t, events[len(events)-1])
	require.Equal(t, "stop", last["record_type"])
	require.Equal(t, false, last["cleanup_complete"])
	require.Equal(t, "cleanup-attestation:a6-pending", last["cleanup_attestation_ref"])
	// Candidate chain remains candidate and is persisted for later verification.
	created, err := env.st.ListFindingChainsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, created, 1)
	require.Equal(t, domain.FindingChainStatusCandidate, created[0].Status)
	for _, ev := range env.plannerEvents() {
		require.NotContains(t, ev.PayloadJSON, testPlannerSecret)
	}
}

func TestChainIntegrationCrossEngagementFailClosedGeneric(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_scan", nil),
		testAction("test_alt", nil),
	})
	now := env.clock.Now()
	const foreignEngID = "eng-a6-foreign"
	const foreignFindingID = "finding-a6-foreign"
	const foreignEvidenceID = "ev-a6-foreign"
	const foreignChainID = "chain-a6-foreign"
	const foreignSecret = "FOREIGN_A6_CHAIN_SECRET_TITLE"

	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: foreignEngID, Name: "A6 Foreign", Client: "owner", ContractRef: "C-a6-f",
		AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	foreignFinding, err := env.verifySvc.CreateFinding(env.ctx, domain.Finding{
		ID: foreignFindingID, EngagementID: foreignEngID, RunID: env.runID, NodeID: "node-foreign",
		Title: foreignSecret, Severity: domain.SeverityCritical, VulnClass: "rce",
		Status: domain.FindingStatusVerified, CWEIDsJSON: "[]", CVEIDsJSON: "[]",
		AttackTechniqueIDsJSON: "[]", AffectedAssetIDsJSON: "[]",
		Summary: "foreign summary", Impact: "foreign impact", Remediation: "foreign fix",
		VerificationPolicy: domain.VerificationPolicyStandard, VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: foreignEvidenceID, EngagementID: foreignEngID, RunID: env.runID, FindingID: foreignFinding.ID,
		Kind: domain.EvidenceKindLog, Title: foreignSecret, ArtifactID: "artifact-foreign",
		SHA256: strings.Repeat("f", 64), Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, env.st.CreateFindingChain(env.ctx, domain.FindingChain{
		ID: foreignChainID, EngagementID: foreignEngID, RunID: env.runID, Title: foreignSecret,
		Status: domain.FindingChainStatusCandidate, ChainSeverity: domain.SeverityCritical,
		Summary: foreignSecret, PrerequisitesJSON: "[]", StepsJSON: "[]", Impact: foreignSecret,
		Remediation: "fix", VerificationRecordJSON: "{}", ProvenanceAgent: "worker",
		ProvenanceNode: "node-foreign", CreatedAt: now, UpdatedAt: now,
	}))

	// Planner plan citing a foreign chain node/evidence fails closed with a
	// generic cross-engagement error that never echoes foreign IDs or secrets.
	local, _ := a6SeedFinding(t, env, "a6-local-f", "Local finding", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	_ = local
	p := a6NewPlanner(t, env, PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil, nil)
	snap, err := p.buildSnapshot(env.ctx, env.engID)
	require.NoError(t, err)
	badPlan := Plan{
		Goal: "info_exposure", Source: planSourceLLM,
		Steps: []PlanStep{{
			ID: "step-1", ActionID: "test_scan",
			Rationale:    "cite foreign chain",
			CitedNodeIDs: []string{"chain:" + foreignChainID},
		}},
	}
	err = p.validatePlan(env.ctx, env.engID, "info_exposure", &badPlan, snap, map[string]bool{"info_exposure": true}, "")
	require.ErrorIs(t, err, ErrCrossEngagement)
	require.NotContains(t, err.Error(), foreignChainID)
	require.NotContains(t, err.Error(), foreignFindingID)
	require.NotContains(t, err.Error(), foreignEngID)
	require.NotContains(t, err.Error(), foreignSecret)

	// Cross-engagement chain proposal fails closed and persists no chain.
	chains := a6ChainService(env)
	badProposal := a6ChainProposal([]domain.Finding{local, foreignFinding}, "cross engagement chain", "critical")
	_, err = chains.ProposeChain(env.ctx, env.runID, env.engID, env.nodeID, badProposal, []string{local.ID, foreignFinding.ID})
	require.ErrorIs(t, err, verify.ErrChainMemberNotFound)
	require.NotContains(t, err.Error(), foreignFindingID)
	require.NotContains(t, err.Error(), foreignEngID)
	require.NotContains(t, err.Error(), foreignSecret)
	localChains, err := env.st.ListFindingChainsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Empty(t, localChains)

	// Cross-engagement chain_analysis action run fails closed with a generic
	// cross-engagement error and never echoes foreign run/engagement IDs.
	foreignRun, err := env.st.GetRun(env.ctx, env.runID)
	require.NoError(t, err)
	foreignRunCopy := *foreignRun
	foreignRunCopy.ID = "run-a6-foreign"
	foreignRunCopy.EngagementID = foreignEngID
	foreignRunCopy.Goal = "foreign run"
	require.NoError(t, env.st.CreateRun(env.ctx, foreignRunCopy))
	runner := CandidateChainAnalysisRunner{Store: env.st, Proposer: chains}
	_, err = runner.RunChainAnalysis(env.ctx, ChainAnalysisRequest{
		EngagementID: env.engID, RunID: foreignRunCopy.ID, NodeID: env.nodeID,
	})
	require.ErrorIs(t, err, ErrCrossEngagement)
	require.ErrorIs(t, err, chaingraph.ErrCrossEngagement)
	require.NotContains(t, err.Error(), foreignRunCopy.ID)
	require.NotContains(t, err.Error(), foreignEngID)
	require.NotContains(t, err.Error(), foreignSecret)

	// Cross-engagement evidence referenced by a local verified coverage goal
	// fails closed in A2 scoring and planner ChainProgress with generic errors.
	item, err := env.coverage.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: env.engID, Kind: domain.CoverageImpactGoal, DedupeKey: "info_exposure",
		Title: "local goal with foreign evidence", Source: "supervisor",
	})
	require.NoError(t, err)
	require.NoError(t, env.coverage.UpdateStatus(env.ctx, env.engID, item.ID, domain.CoverageVerified, "", "", "verifier", []string{foreignEvidenceID}, nil))
	_, err = p.ChainProgress(env.ctx, env.engID)
	require.ErrorIs(t, err, ErrCrossEngagement)
	require.NotContains(t, err.Error(), foreignEvidenceID)
	require.NotContains(t, err.Error(), foreignEngID)
	require.NotContains(t, err.Error(), foreignSecret)
	require.NotContains(t, err.Error(), foreignFindingID)
}

func TestChainIntegrationV5OperatorOnlyNeverPlannerSelectable(t *testing.T) {
	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, entry := range listed {
		ids[entry.ID] = true
		require.True(t, entry.PlannerSelectable, entry.ID)
		require.False(t, entry.OperatorOnly, entry.ID)
	}
	for _, operatorOnly := range []string{
		"approve_crypto_proof", "execute_crypto_proof", "request_crypto_proof_approvals",
		"waive_crypto_proof", "register_crypto_destination", "update_crypto_config",
		"get_crypto_config", "enable_mainnet", "execute_crypto_sweep", "verify_crypto_proof",
	} {
		require.False(t, ids[operatorOnly], "operator-only V5 action/alias %s must not be listed", operatorOnly)
		_, gerr := reg.Get(env.ctx, env.engID, operatorOnly)
		require.ErrorIs(t, gerr, ErrActionOperatorOnly, operatorOnly)
	}
	for _, nonSelectable := range []string{"crypto_sweep_execute", "crypto_sweep_plan"} {
		require.False(t, ids[nonSelectable], "%s must not be planner-selectable", nonSelectable)
		_, gerr := reg.Get(env.ctx, env.engID, nonSelectable)
		require.ErrorIs(t, gerr, ErrActionNotPlannerSelectable, nonSelectable)
	}
	require.True(t, ids["chain_analysis"])
	require.True(t, ids["crypto_sweep_verify"])
	require.True(t, ids["crypto_key_scan"])
	require.True(t, ids["crypto_wallet_inspect"])
}

func TestChainIntegrationImpactVerifyEvaluationOnlyNotPromoted(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	candidate, capRow := a6SeedFinding(t, env, "a6-eval-candidate", "Candidate for A5 evaluation", domain.SeverityCritical, domain.VerificationPolicyStandard, false)
	chains := a6ChainService(env)
	verifiedMember, _ := a6SeedFinding(t, env, "a6-eval-member", "Verified member", domain.SeverityHigh, domain.VerificationPolicyStandard, true)
	candChain, err := chains.ProposeChain(env.ctx, env.runID, env.engID, env.nodeID,
		a6ChainProposal([]domain.Finding{verifiedMember}, "Candidate chain for A5 evaluation", "critical"), []string{verifiedMember.ID})
	require.NoError(t, err)

	v5Proof := &impactproof.Service{Store: env.st, Now: env.clock.Now}
	deps := impactverify.Deps{
		Store: env.st, Evidence: env.evidence, Verify: env.verifySvc, Chains: chains,
		Proof: v5Proof, Artifacts: env.artifacts, Redactor: env.redactor, Now: env.clock.Now,
	}
	claim := impactverify.Claim{
		ID: "claim-a6-eval", EngagementID: env.engID, Kind: impactverify.ClaimKindFinding,
		TargetRef: "asset-a6-chain", FindingRef: candidate.ID, EvidenceRef: capRow.ID,
		ArtifactSHA256: capRow.PlaintextSHA256, Status: impactverify.ClaimStatusCandidate,
	}
	verdict, err := impactverify.Evaluate(env.ctx, deps, claim)
	require.NoError(t, err)
	require.True(t, verdict.Accepted)
	require.False(t, verdict.Verified)
	require.Equal(t, impactverify.DelegateVerifyService, verdict.DelegatedTo)
	got, err := env.st.GetFinding(env.ctx, candidate.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status, "A5 evaluation must never promote a finding to verified")
	require.Equal(t, "{}", got.VerificationRecordJSON)

	chainClaim := impactverify.Claim{
		ID: "claim-a6-eval-chain", EngagementID: env.engID, Kind: impactverify.ClaimKindChain,
		TargetRef: "asset-a6-chain", ChainRef: candChain.ID, EvidenceRef: capRow.ID,
		ArtifactSHA256: capRow.PlaintextSHA256, Status: impactverify.ClaimStatusCandidate,
	}
	verdict, err = impactverify.Evaluate(env.ctx, deps, chainClaim)
	require.NoError(t, err)
	require.True(t, verdict.Accepted)
	require.False(t, verdict.Verified)
	require.Equal(t, impactverify.DelegateChainService, verdict.DelegatedTo)
	chainAfter, err := env.st.GetFindingChain(env.ctx, candChain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chainAfter.Status, "A5 evaluation must never promote a chain to verified")

	score, err := env.coverage.ComputeImpactScore(env.ctx, env.engID, campaign.ImpactValueModel{})
	require.NoError(t, err)
	require.False(t, a6ChainComponent(t, score, candChain.ID).Verified)
	for _, comp := range score.Components {
		if comp.RefID == candidate.ID && comp.Kind == "finding" {
			require.False(t, comp.Verified)
		}
	}
	// Only read-only evidence access audit rows were appended; no verification
	// or finding_verified events were produced by evaluation.
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	for _, ev := range events {
		require.NotEqual(t, "finding_verified", ev.Kind, "A5 evaluation must not append verification events")
		require.NotEqual(t, verify.EventFindingChainVerified, ev.Kind)
	}
}

// Compile-time guard: the real U8 ChainService satisfies the candidate-only
// proposer port used by the planner chain_analysis runner; verification stays
// outside the planner interface.
var _ ChainProposer = (*verify.ChainService)(nil)
