package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/policy"
	"pwnix/internal/toolexec"
	"pwnix/internal/verify"
)

func seedAnalysisFinding(t *testing.T, h *harness, engagementID, runID, id, title string, sev domain.Severity, status domain.FindingStatus, assets, techniques, cwes []string) domain.Finding {
	t.Helper()
	list := func(v []string) string {
		if v == nil {
			v = []string{}
		}
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return string(raw)
	}
	f := domain.Finding{
		ID: id, EngagementID: engagementID, RunID: runID, NodeID: "node-analysis-seed",
		Title: title, Severity: sev, Status: status,
		AffectedAssetIDsJSON: list(assets), AttackTechniqueIDsJSON: list(techniques),
		CWEIDsJSON: list(cwes), CVEIDsJSON: "[]",
		Summary: "summary", Impact: "impact", Remediation: "fix",
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateFinding(h.ctx, f))
	return f
}

func seedAnalysisEvidence(t *testing.T, h *harness, id, engagementID, runID, findingID string) {
	t.Helper()
	require.NoError(t, h.st.CreateEvidence(h.ctx, domain.Evidence{
		ID: id, EngagementID: engagementID, RunID: runID, FindingID: findingID,
		Kind: domain.EvidenceKindArtifact, Title: "evidence " + id,
		ArtifactID: "artifact-" + id, Trust: domain.EvidenceTrustDerived,
		ProvenanceJSON: "{}", CreatedAt: *h.now,
	}))
}

func newAnalysisChainService(h *harness) *verify.ChainService {
	clock := func() time.Time { return *h.now }
	verifier := &verify.Service{Store: h.st, Now: clock, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: clock}
	return &verify.ChainService{Store: h.st, Now: clock, Approvals: appr, Findings: verifier}
}

func analysisInput(run *domain.Run, extra string) string {
	base := fmt.Sprintf(`{"kind":"chain_analysis","run_id":%q,"engagement_id":%q`, run.ID, run.EngagementID)
	if extra != "" {
		base += "," + extra
	}
	return base + "}"
}

func analysisEvents(t *testing.T, h *harness, runID, kind string) []domain.Event {
	t.Helper()
	evs, err := h.st.ListEvents(h.ctx, &runID, 0, 1000)
	require.NoError(t, err)
	out := []domain.Event{}
	for _, ev := range evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func analysisEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestChainAnalysisExperimentPersistsCandidatesOnly(t *testing.T) {
	t.Run("dispatcher proposes candidate chains and rerun dedupes", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		node.Type = domain.NodeExperiment
		chains := newAnalysisChainService(h)
		clock := func() time.Time { return *h.now }
		tracker := &policy.CapTracker{Store: h.st, Now: clock}
		handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock, Caps: tracker}

		f1 := seedAnalysisFinding(t, h, testEngagementID, run.ID, "ca-f1", "Low entry", domain.SeverityLow, domain.FindingStatusVerified, []string{"asset-shared"}, []string{"T1046"}, []string{"CWE-601"})
		f2 := seedAnalysisFinding(t, h, testEngagementID, run.ID, "ca-f2", "Medium pivot", domain.SeverityMedium, domain.FindingStatusVerified, []string{"asset-shared"}, []string{"T1059.001"}, []string{"CWE-79"})
		f3 := seedAnalysisFinding(t, h, testEngagementID, run.ID, "ca-f3", "High impact", domain.SeverityHigh, domain.FindingStatusCandidate, []string{"asset-shared"}, []string{"T1530"}, []string{"CWE-79"})
		seedAnalysisEvidence(t, h, "ev-ca-1", testEngagementID, run.ID, f1.ID)

		// Other engagement data must never appear in proposals, steps or events.
		otherEng := "eng-other-chain-analysis"
		require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
			ID: otherEng, Name: "Other", Status: domain.EngagementActive,
			ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(24 * time.Hour),
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
		seedAnalysisFinding(t, h, otherEng, "run-other", "other-f", "OTHER ENG SECRET TITLE", domain.SeverityCritical, domain.FindingStatusVerified, []string{"asset-shared"}, nil, nil)
		seedAnalysisEvidence(t, h, "ev-other-secret", otherEng, "run-other", "other-f")

		llmCalls := 0
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			llmCalls++
			return gateway.CallResult{}, errors.New("LLM must not be called by chain_analysis")
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			t.Fatalf("sandbox/tool must not be invoked by chain_analysis")
			return toolexec.ExecuteResult{}, nil
		}

		dispatcher := NewExperimentNodeDispatcher()
		require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
		require.NoError(t, dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, analysisInput(run, "")))
		require.Zero(t, llmCalls)

		// Cap is consumed exactly once per analysis, not once per candidate.
		count, err := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, count)

		existing, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.NotEmpty(t, existing)
		membersByID := map[string]domain.Finding{f1.ID: f1, f2.ID: f2, f3.ID: f3}
		for _, chain := range existing {
			require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
			require.Empty(t, chain.VerificationArtifactID)
			require.Empty(t, chain.ApprovalID)
			require.Equal(t, "{}", chain.VerificationRecordJSON)
			steps, serr := h.st.ListFindingChainSteps(h.ctx, chain.ID)
			require.NoError(t, serr)
			require.GreaterOrEqual(t, len(steps), 2)
			maxMemberRank := -1
			maxMemberSev := domain.Severity("")
			stepFindingIDs := map[string]bool{}
			for _, step := range steps {
				f, ok := membersByID[step.FindingID]
				require.True(t, ok, "step member must belong to same engagement/run: %s", step.FindingID)
				stepFindingIDs[step.FindingID] = true
				rank := analysisSeverityRank(f.Severity)
				if rank > maxMemberRank {
					maxMemberRank = rank
					maxMemberSev = f.Severity
				}
			}
			require.GreaterOrEqual(t, len(stepFindingIDs), 2)
			require.Equal(t, maxMemberSev, chain.ChainSeverity, "chain_severity must equal max member severity")
			require.LessOrEqual(t, analysisSeverityRank(chain.ProposedSeverity), maxMemberRank, "proposed severity never above max member severity")
			require.Equal(t, maxMemberSev, chain.ProposedSeverity)
			require.Equal(t, node.ID, chain.ProvenanceNode)
			rawChain, merr := json.Marshal(chain)
			require.NoError(t, merr)
			require.NotContains(t, string(rawChain), "OTHER ENG SECRET TITLE")
			require.NotContains(t, string(rawChain), "ev-other-secret")
			require.NotContains(t, string(rawChain), "other-f")
			for _, step := range steps {
				require.NotContains(t, step.EvidenceRefJSON, "ev-other-secret")
				require.NotContains(t, step.Description, "OTHER ENG SECRET TITLE")
			}
		}
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals, "chain_analysis must never create or consume approvals")
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, invocations)

		completed := analysisEvents(t, h, run.ID, "chain_analysis_completed")
		require.Len(t, completed, 1)
		payload := analysisEventPayload(t, completed[0])
		keys := make([]string, 0, len(payload))
		for k := range payload {
			keys = append(keys, k)
		}
		require.ElementsMatch(t, []string{"candidates", "proposed", "skipped", "duplicate"}, keys)
		require.GreaterOrEqual(t, payload["candidates"].(float64), float64(2))
		require.GreaterOrEqual(t, payload["proposed"].(float64), float64(1))
		require.Zero(t, payload["skipped"].(float64))
		require.Zero(t, payload["duplicate"].(float64))
		require.NotContains(t, completed[0].PayloadJSON, "OTHER ENG SECRET TITLE")
		require.NotContains(t, completed[0].PayloadJSON, "ev-other-secret")

		for _, ev := range h.events(run.ID) {
			require.NotContains(t, ev.PayloadJSON, "OTHER ENG SECRET TITLE")
			require.NotContains(t, ev.PayloadJSON, "ev-other-secret")
		}
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		// Rerun against the same graph dedupes existing member sets and leaves
		// candidate chains untouched.
		require.NoError(t, dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, analysisInput(run, "")))
		after, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, after, len(existing))
		completed = analysisEvents(t, h, run.ID, "chain_analysis_completed")
		require.Len(t, completed, 2)
		rerunPayload := analysisEventPayload(t, completed[1])
		require.Equal(t, float64(len(existing)), rerunPayload["candidates"])
		require.Zero(t, rerunPayload["proposed"])
		require.Zero(t, rerunPayload["skipped"])
		require.GreaterOrEqual(t, rerunPayload["duplicate"].(float64), float64(len(existing)))
		for _, chain := range after {
			require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
		}
		count, err = h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 2, count, "one actions cap increment per analysis run")
	})

	t.Run("malformed and mismatched input fails closed before cap or search", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		node.Type = domain.NodeExperiment
		chains := newAnalysisChainService(h)
		clock := func() time.Time { return *h.now }
		tracker := &policy.CapTracker{Store: h.st, Now: clock}
		handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock, Caps: tracker}
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "bad-f1", "One", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-1"}, nil, nil)
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "bad-f2", "Two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-1"}, nil, nil)

		badInputs := []string{
			`not-json`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","unknown":true}`,
			`{"run_id":"` + run.ID + `","engagement_id":"wrong-engagement"}`,
			`{"run_id":"wrong-run","engagement_id":"` + run.EngagementID + `"}`,
			`{"run_id":"` + run.ID + `"}`,
			`{"engagement_id":"` + run.EngagementID + `"}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_depth":6}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_depth":1}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_depth":0}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_depth":-1}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_depth":null}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_members":11}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_members":0}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_members":-2}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_members":null}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_candidates":21}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_candidates":0}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_candidates":-1}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `","max_candidates":null}`,
			`{"run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `"} trailing`,
			`{"kind":"atomic","run_id":"` + run.ID + `","engagement_id":"` + run.EngagementID + `"}`,
		}
		dispatcher := NewExperimentNodeDispatcher()
		require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
		for _, input := range badInputs {
			err := dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, input)
			require.Error(t, err, "input %s must fail closed", input)
		}
		chainsAfter, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, chainsAfter)
		require.Empty(t, analysisEvents(t, h, run.ID, "chain_analysis_completed"))
		require.Empty(t, analysisEvents(t, h, run.ID, "finding_chain_created"))
		count, err := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Zero(t, count, "invalid input must not consume the actions cap")

		// Explicit valid bounds are accepted after rejected zero/null/invalid input.
		validBounds := analysisInput(run, `"max_depth":2,"max_members":2,"max_candidates":1`)
		require.NoError(t, dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, validBounds))
		chainsAfter, err = h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, chainsAfter, 1)
		completed := analysisEvents(t, h, run.ID, "chain_analysis_completed")
		require.Len(t, completed, 1)
		payload := analysisEventPayload(t, completed[0])
		require.Equal(t, float64(1), payload["candidates"])
		require.Equal(t, float64(1), payload["proposed"])
		count, err = h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, count)
	})

	t.Run("cap exceeded emits cap_reached and persists nothing", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		seedCapsPolicy(t, h, `{"max_actions":1}`)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		node.Type = domain.NodeExperiment
		chains := newAnalysisChainService(h)
		clock := func() time.Time { return *h.now }
		tracker := &policy.CapTracker{Store: h.st, Now: clock}
		require.NoError(t, tracker.IncrementAndCheck(h.ctx, testEngagementID, run.ID, domain.CapMetricActions, 1))
		handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock, Caps: tracker}
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "cap-f1", "One", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-cap"}, nil, nil)
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "cap-f2", "Two", domain.SeverityHigh, domain.FindingStatusCandidate, []string{"asset-cap"}, nil, nil)

		dispatcher := NewExperimentNodeDispatcher()
		require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
		err := dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, analysisInput(run, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		chainsAfter, lerr := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, lerr)
		require.Empty(t, chainsAfter)
		require.Empty(t, analysisEvents(t, h, run.ID, "chain_analysis_completed"))
		require.Empty(t, analysisEvents(t, h, run.ID, "finding_chain_created"))
		capEvents := analysisEvents(t, h, run.ID, "cap_reached")
		require.Len(t, capEvents, 1)
		payload := analysisEventPayload(t, capEvents[0])
		require.Equal(t, domain.CapMetricActions, payload["metric"])
		require.Equal(t, float64(1), payload["limit"])
		require.Equal(t, float64(2), payload["value"])
		count, cerr := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, cerr)
		require.Equal(t, 1, count, "failed cap increment must not persist a counter change")
	})

	t.Run("member not found emits finding_chain_rejected and continues", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		node.Type = domain.NodeExperiment
		chains := newAnalysisChainService(h)
		clock := func() time.Time { return *h.now }
		handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock}
		handler.proposeChainFn = func(ctx context.Context, runID, engagementID, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error) {
			return nil, fmt.Errorf("%w: missing member", verify.ErrChainMemberNotFound)
		}
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "rej-f1", "One", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-rej"}, nil, nil)
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "rej-f2", "Two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-rej"}, nil, nil)

		dispatcher := NewExperimentNodeDispatcher()
		require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
		require.NoError(t, dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, analysisInput(run, "")))
		rejected := analysisEvents(t, h, run.ID, "finding_chain_rejected")
		require.NotEmpty(t, rejected)
		completed := analysisEvents(t, h, run.ID, "chain_analysis_completed")
		require.Len(t, completed, 1)
		payload := analysisEventPayload(t, completed[0])
		require.Equal(t, float64(len(rejected)), payload["skipped"])
		require.Zero(t, payload["proposed"])
		require.Zero(t, payload["duplicate"])
		chainsAfter, lerr := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, lerr)
		require.Empty(t, chainsAfter)
	})

	t.Run("cross-engagement graph fails closed without persistence or leakage", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		node.Type = domain.NodeExperiment
		chains := newAnalysisChainService(h)
		clock := func() time.Time { return *h.now }
		handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock}
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "cross-a", "A", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-cross"}, nil, nil)
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "cross-b", "B", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-cross"}, nil, nil)
		otherEng := "eng-cross-isolation"
		require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
			ID: otherEng, Name: "Other", Status: domain.EngagementActive,
			ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(24 * time.Hour),
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
		seedAnalysisFinding(t, h, otherEng, run.ID, "cross-forged", "OTHER ENG SECRET TITLE", domain.SeverityCritical, domain.FindingStatusCandidate, []string{"asset-cross"}, nil, nil)
		seedAnalysisEvidence(t, h, "ev-other-secret", otherEng, run.ID, "cross-forged")

		dispatcher := NewExperimentNodeDispatcher()
		require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
		err := dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, analysisInput(run, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, chaingraph.ErrCrossEngagement)
		require.NotContains(t, err.Error(), "OTHER ENG SECRET TITLE")
		require.NotContains(t, err.Error(), "ev-other-secret")
		chainsAfter, lerr := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, lerr)
		require.Empty(t, chainsAfter)
		require.Empty(t, analysisEvents(t, h, run.ID, "chain_analysis_completed"))
		for _, ev := range h.events(run.ID) {
			require.NotContains(t, ev.PayloadJSON, "OTHER ENG SECRET TITLE")
			require.NotContains(t, ev.PayloadJSON, "ev-other-secret")
		}
	})

	t.Run("forged cross-engagement chain step evidence fails closed without persistence or leakage", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		run, node := newInternalRunNode(h, agents.RoleRecon)
		node.Type = domain.NodeExperiment
		chains := newAnalysisChainService(h)
		clock := func() time.Time { return *h.now }
		handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock}
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "ev-a1", "A one", domain.SeverityLow, domain.FindingStatusCandidate, []string{"asset-ev"}, nil, nil)
		seedAnalysisFinding(t, h, testEngagementID, run.ID, "ev-a2", "A two", domain.SeverityMedium, domain.FindingStatusCandidate, []string{"asset-ev"}, nil, nil)
		otherEng := "eng-evidence-isolation"
		require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
			ID: otherEng, Name: "Other", Status: domain.EngagementActive,
			ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(24 * time.Hour),
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
		seedAnalysisFinding(t, h, otherEng, "run-evidence-other", "ev-b1", "OTHER EVIDENCE SECRET TITLE", domain.SeverityCritical, domain.FindingStatusCandidate, []string{"asset-ev"}, nil, nil)
		seedAnalysisEvidence(t, h, "ev-other-secret", otherEng, "run-evidence-other", "ev-b1")
		now := *h.now
		require.NoError(t, h.st.CreateFindingChain(h.ctx, domain.FindingChain{
			ID: "chain-forged-evidence", EngagementID: testEngagementID, RunID: run.ID,
			Title: "Existing forged evidence chain", Status: domain.FindingChainStatusCandidate,
			ChainSeverity: domain.SeverityLow, PrerequisitesJSON: "[]", StepsJSON: "[]",
			VerificationRecordJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, h.st.AddFindingChainStep(h.ctx, domain.FindingChainStep{
			ID: "step-forged-evidence", ChainID: "chain-forged-evidence", Seq: 1,
			FindingID: "ev-a1", StepRole: "step", Description: "existing step",
			EvidenceRefJSON: `[{"evidence_id":"ev-other-secret"}]`,
		}))

		dispatcher := NewExperimentNodeDispatcher()
		require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
		err := dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, analysisInput(run, ""))
		require.Error(t, err)
		require.ErrorIs(t, err, chaingraph.ErrCrossEngagement)
		require.NotContains(t, err.Error(), "OTHER EVIDENCE SECRET TITLE")
		require.NotContains(t, err.Error(), "ev-other-secret")
		chainsAfter, lerr := h.st.ListFindingChainsByRun(h.ctx, run.ID)
		require.NoError(t, lerr)
		require.Len(t, chainsAfter, 1, "forged graph must not persist new candidate chains")
		require.Equal(t, "chain-forged-evidence", chainsAfter[0].ID)
		require.Empty(t, analysisEvents(t, h, run.ID, "chain_analysis_completed"))
		require.Empty(t, analysisEvents(t, h, run.ID, "finding_chain_created"))
		for _, ev := range h.events(run.ID) {
			require.NotContains(t, ev.PayloadJSON, "OTHER EVIDENCE SECRET TITLE")
			require.NotContains(t, ev.PayloadJSON, "ev-other-secret")
		}
	})
}

func analysisSeverityRank(sev domain.Severity) int {
	switch sev {
	case domain.SeverityInfo:
		return 0
	case domain.SeverityLow:
		return 1
	case domain.SeverityMedium:
		return 2
	case domain.SeverityHigh:
		return 3
	case domain.SeverityCritical:
		return 4
	}
	return -1
}
