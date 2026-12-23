package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func h4ChainReadRoleList() []string {
	return []string{
		agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier,
		agents.RoleReporter, agents.RoleCurator,
		agents.RoleCodeAnalyst, agents.RoleVulnResearcher, agents.RoleExploitDev, agents.RolePOCVerifier,
	}
}

func h4CallChainRead(t *testing.T, h *harness, role, tool, args string) agents.ToolCallOutcome {
	t.Helper()
	run, node := newInternalRunNode(h, role)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tool, args), "nonce-chain-read", "")
	require.NoError(t, err)
	return outcome
}

func h4SeedChainReadEvidence(t *testing.T, h *harness, id, engagementID, runID, findingID, title string) {
	t.Helper()
	require.NoError(t, h.st.CreateEvidence(h.ctx, domain.Evidence{
		ID: id, EngagementID: engagementID, RunID: runID, FindingID: findingID,
		Kind: domain.EvidenceKindArtifact, Title: title, ArtifactID: "artifact-" + id,
		Trust:          domain.EvidenceTrustDerived,
		ProvenanceJSON: `{"raw":"raw-evidence-bytes-SENTINEL"}`,
		Citation:       "raw-citation-SENTINEL",
		CreatedAt:      *h.now,
	}))
}

func h4DecodeChainList(t *testing.T, output string) map[string]any {
	t.Helper()
	require.True(t, json.Valid([]byte(output)), "output must be valid JSON: %s", output)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(output), &payload))
	require.Equal(t, "untrusted", payload["trust"])
	return payload
}

func TestChainReadToolsNoDuplicateProposalOrAnalysisTools(t *testing.T) {
	// U8 Task 4 forbids chain_propose; Task 6 chain_analysis is an experiment
	// kind only (no planner/internal tool), and verify/reject stay operator API.
	for _, forbidden := range []string{
		"chain_propose", "chain_analysis_run", "chain_verify", "chain_reject", "chain_analysis",
	} {
		if _, ok := LookupInternalTool(forbidden); ok {
			t.Fatalf("forbidden chain tool %q must not be registered", forbidden)
		}
		for _, role := range h4ChainReadRoleList() {
			for _, spec := range toolSpecsForRole(role) {
				require.NotEqual(t, forbidden, spec.Name, "role %s must not see forbidden chain tool %s", role, forbidden)
			}
		}
		for _, spec := range agents.SupervisorToolSpecs() {
			require.NotEqual(t, forbidden, spec.Name)
		}
		for _, spec := range agents.AssistantToolSpecs() {
			require.NotEqual(t, forbidden, spec.Name)
		}
	}

	// Exactly the two read tools are exposed through the shared internal
	// registry, with no duplicate registration/collision.
	counts := map[string]int{}
	for _, spec := range ListInternalTools("") {
		counts[spec.Name]++
	}
	require.Equal(t, 1, counts[ToolChainList])
	require.Equal(t, 1, counts[ToolChainGet])

	// chain_analysis remains the shared experiment-node kind with exact U8
	// bounds and offline deterministic execution.
	require.Equal(t, "chain_analysis", ExperimentKindChainAnalysis)
	require.Equal(t, 2, chaingraph.MinDepth)
	require.Equal(t, 5, chaingraph.MaxDepthLimit)
	require.Equal(t, 2, chaingraph.MinMembers)
	require.Equal(t, 10, chaingraph.MaxMembersLimit)
	require.Equal(t, 1, chaingraph.MinCandidates)
	require.Equal(t, 20, chaingraph.MaxCandidatesCap)

	h := newHarness(t)
	h.seedAll(0)
	run, node := newInternalRunNode(h, agents.RoleRecon)
	node.Type = domain.NodeExperiment
	chains := newAnalysisChainService(h)
	clock := func() time.Time { return *h.now }
	tracker := &policy.CapTracker{Store: h.st, Now: clock}
	handler := &ChainAnalysisHandler{Store: h.st, Chains: chains, Now: clock, Caps: tracker}
	f1 := seedAnalysisFinding(t, h, testEngagementID, run.ID, "h4-ca-f1", "Entry", domain.SeverityLow, domain.FindingStatusVerified, []string{"asset-h4"}, nil, nil)
	f2 := seedAnalysisFinding(t, h, testEngagementID, run.ID, "h4-ca-f2", "Impact", domain.SeverityHigh, domain.FindingStatusVerified, []string{"asset-h4"}, nil, nil)
	seedAnalysisEvidence(t, h, "h4-ca-ev1", testEngagementID, run.ID, f1.ID)
	h.gw.script = func(gateway.CallRequest, int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("LLM must not run chain_analysis")
	}
	h.tools.fn = func(context.Context, toolexec.ExecuteRequest, int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not run chain_analysis")
	}
	dispatcher := NewExperimentNodeDispatcher()
	require.NoError(t, dispatcher.Register(ExperimentKindChainAnalysis, handler))
	require.Error(t, dispatcher.Register(ExperimentKindChainAnalysis, handler), "single dispatcher registration must fail closed on duplicate")
	maxBounds := fmt.Sprintf(`{"kind":"chain_analysis","run_id":%q,"engagement_id":%q,"max_depth":5,"max_members":10,"max_candidates":20}`, run.ID, run.EngagementID)
	require.NoError(t, dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, maxBounds))
	for _, bad := range []string{
		fmt.Sprintf(`{"run_id":%q,"engagement_id":%q,"max_depth":6}`, run.ID, run.EngagementID),
		fmt.Sprintf(`{"run_id":%q,"engagement_id":%q,"max_depth":1}`, run.ID, run.EngagementID),
		fmt.Sprintf(`{"run_id":%q,"engagement_id":%q,"max_members":11}`, run.ID, run.EngagementID),
		fmt.Sprintf(`{"run_id":%q,"engagement_id":%q,"max_candidates":21}`, run.ID, run.EngagementID),
		fmt.Sprintf(`{"run_id":%q,"engagement_id":"other-engagement"}`, run.ID),
	} {
		require.Error(t, dispatcher.Dispatch(h.ctx, ExperimentKindChainAnalysis, run, node, bad))
	}
	require.NotEmpty(t, f2.ID)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestChainReadToolsMetadataGateAndMatrix(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := *h.now
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)

	for _, name := range []string{ToolChainList, ToolChainGet} {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, name)
		require.Equal(t, name, spec.Name)
		require.NotEmpty(t, spec.Description)
		require.ElementsMatch(t, h4ChainReadRoleList(), spec.Roles, name)
		require.ElementsMatch(t, h4ChainReadRoleList(), spec.AllowedRoles, name)
		require.Equal(t, GateModeReadonlyLocal, spec.GateMode, name)
		require.Equal(t, domain.ApprovalKindToolInvocation, spec.ApprovalKind, name)
		require.Equal(t, "local", spec.NetworkMode, name)
		require.Empty(t, spec.CapMetric, name)
		require.False(t, spec.OperatorOnly, name)
		require.True(t, spec.PlannerSelectable, name)
		require.Nil(t, spec.TargetExtractor, name)
		require.NoError(t, ValidateInternalToolGateMetadata(spec), name)
		rationale, ok := ReadonlyLocalToolRationale(name)
		require.True(t, ok, name)
		require.NotEmpty(t, rationale)
		require.NotContains(t, strings.ToLower(rationale), "secret")

		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.Schema, &schema))
		require.Equal(t, "object", schema["type"], name)
		require.Equal(t, false, schema["additionalProperties"], name)
		props, ok := schema["properties"].(map[string]any)
		require.True(t, ok, name)
		require.Contains(t, props, "engagement_id", name)
		require.NotContains(t, props, "approval_id", name)
		require.NotContains(t, props, "approval_hash", name)
		require.NotContains(t, props, "role", name)
		require.False(t, hasApprovalArgsSchema(spec.Schema), name)

		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err, name)
		require.Equal(t, name, meta.Name)
		require.Equal(t, policy.ClassInternal, meta.Class)
		require.Equal(t, "low", meta.Risk)
		require.False(t, meta.RequiresApproval)
		require.Equal(t, "local", meta.NetworkMode)
		require.Equal(t, "recon", meta.ApprovalClass)

		require.Error(t, RegisterInternalTool(spec), "duplicate %s registration must fail closed", name)
		persisted, ok := LookupInternalTool(name)
		require.True(t, ok)
		require.Equal(t, spec.Schema, persisted.Schema)

		// H6 readonly_local gate permits local reads after engagement/credential
		// checks with no cap counter increment.
		auditCalls := 0
		gate := &InternalToolGate{
			Store: h.st, Now: func() time.Time { return now },
			Audit: func(context.Context, InternalToolGateRequest, GateResult) error {
				auditCalls++
				return nil
			},
		}
		args := `{"engagement_id":"` + testEngagementID + `"}`
		if name == ToolChainGet {
			args = `{"engagement_id":"eng-1","chain_id":"chain-missing"}`
		}
		gateRes, err := gate.Authorize(h.ctx, InternalToolGateRequest{
			Engagement: *eng, Policy: *pol, RunID: "run-h4-gate", NodeID: "node-h4-gate",
			Role: agents.RoleRecon, Args: json.RawMessage(args), Spec: persisted,
		})
		require.NoError(t, err, name)
		require.True(t, gateRes.Allowed, name)
		require.Equal(t, GateDecisionAllow, gateRes.Decision, name)
		require.Contains(t, gateRes.ScopeCheckJSON, "readonly_local", name)
		require.Equal(t, 1, auditCalls, name)
		count, err := h.st.GetCapCounter(h.ctx, testEngagementID, "run-h4-gate", domain.CapMetricActions)
		require.NoError(t, err)
		require.Zero(t, count, "%s readonly_local must not consume caps", name)
	}

	entries, err := BuildToolMatrix(h.st, eng, *pol, "", now, nil)
	require.NoError(t, err)
	for _, name := range []string{ToolChainList, ToolChainGet} {
		matches := h5MatrixEntriesByName(entries, name)
		require.Len(t, matches, 1, "%s must have exactly one matrix entry", name)
		entry := matches[0]
		require.Equal(t, string(ToolSourceU8), entry.Source)
		require.ElementsMatch(t, h4ChainReadRoleList(), entry.Roles)
		require.Equal(t, "low", entry.Risk)
		require.Equal(t, "recon", entry.ApprovalClass)
		require.False(t, entry.RequiresApproval)
		require.False(t, entry.OperatorOnly)
		require.True(t, entry.PlannerSelectable)
		require.True(t, entry.Available)
		require.Empty(t, entry.UnavailableReason)
		require.Equal(t, domain.CapMetricActions, entry.CapMetric)
		h5StrictSchema(t, entry.InputSchema, "u8/"+name)
	}
	for _, forbidden := range []string{"chain_propose", "chain_analysis_run", "chain_verify", "chain_reject"} {
		require.Empty(t, h5MatrixEntriesByName(entries, forbidden))
	}

	roleEntries, err := BuildToolMatrix(h.st, eng, *pol, agents.RoleRecon, now, nil)
	require.NoError(t, err)
	summary := FormatToolMatrixSummary(roleEntries)
	require.Contains(t, summary, ToolChainList)
	require.Contains(t, summary, ToolChainGet)

	// Planner does not get an agent tool surface for chains; planner's U8
	// chain_analysis action is a registry entry, not one of these worker tools.
	plannerEntries, err := BuildToolMatrix(h.st, eng, *pol, agents.RolePlanner, now, nil)
	require.NoError(t, err)
	require.Empty(t, h5MatrixEntriesByName(plannerEntries, ToolChainList))
	require.Empty(t, h5MatrixEntriesByName(plannerEntries, ToolChainGet))

	// Inactive engagement is denied by the readonly_local gate.
	inactiveEng := *eng
	inactiveEng.Status = domain.EngagementDraft
	spec, _ := LookupInternalTool(ToolChainList)
	gateRes, err := (&InternalToolGate{Store: h.st, Now: func() time.Time { return now }}).Authorize(h.ctx, InternalToolGateRequest{
		Engagement: inactiveEng, Policy: *pol, RunID: "run-h4-inactive-gate", NodeID: "node-h4-inactive-gate",
		Role: agents.RoleRecon, Args: json.RawMessage(`{"engagement_id":"eng-1"}`), Spec: spec,
	})
	require.NoError(t, err)
	require.False(t, gateRes.Allowed)
	require.Equal(t, GateDecisionDeny, gateRes.Decision)
	require.Equal(t, "engagement_not_authorized", gateRes.ErrorCode)
}

func TestChainReadToolsStrictSchemaRolesSameEngagementAndNoLeak(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasLabContext: true, HasREAProvider: true}}
	for _, role := range h4ChainReadRoleList() {
		require.True(t, h.eng.ToolAllowed(role, ToolChainList), "role %s must be allowed %s", role, ToolChainList)
		require.True(t, h.eng.ToolAllowed(role, ToolChainGet), "role %s must be allowed %s", role, ToolChainGet)
	}
	now := func() time.Time { return *h.now }
	run, _ := newInternalRunNode(h, agents.RoleAnalyst)
	f1 := seedEngineChainFinding(t, h, run.ID, "Entry low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedEngineChainFinding(t, h, run.ID, "Impact medium", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	h4SeedChainReadEvidence(t, h, "ev-h4-1", testEngagementID, run.ID, f1.ID, "evidence one token=raw-evidence-secret")
	proposal := engineChainProposal("A engagement chain", []domain.Finding{f1, f2}, "critical")
	proposal.Steps[0].Evidence = "ev-h4-1"
	chain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-h4", proposal, []string{f1.ID, f2.ID})
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)

	// Read-only list returns bounded untrusted metadata with candidate status
	// and advisory proposed severity preserved.
	outcome := h4CallChainRead(t, h, agents.RoleRecon, ToolChainList, `{"engagement_id":"eng-1"}`)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, "untrusted", outcome.Trust)
	require.LessOrEqual(t, len(outcome.Output), maxInternalToolOutputBytes)
	payload := h4DecodeChainList(t, outcome.Output)
	require.Equal(t, testEngagementID, payload["engagement_id"])
	require.Equal(t, float64(1), payload["count"])
	chainsAny, ok := payload["chains"].([]any)
	require.True(t, ok)
	require.Len(t, chainsAny, 1)
	view := chainsAny[0].(map[string]any)
	require.Equal(t, chain.ID, view["chain_id"])
	require.Equal(t, domain.FindingChainStatusCandidate, view["status"])
	require.Equal(t, "medium", view["chain_severity"])
	require.Equal(t, "critical", view["proposed_severity"])
	require.Equal(t, false, view["verification_record_present"])
	require.NotContains(t, outcome.Output, "raw-evidence-bytes-SENTINEL")
	require.NotContains(t, outcome.Output, "raw-evidence-secret")
	require.NotContains(t, outcome.Output, "raw-citation-SENTINEL")
	require.NotContains(t, outcome.Output, "artifact-ev-h4-1")

	// Filters: run_id/status/finding_id are bounded and ownership-checked.
	for _, args := range []string{
		fmt.Sprintf(`{"engagement_id":"eng-1","run_id":%q}`, run.ID),
		`{"engagement_id":"eng-1","status":"candidate"}`,
		fmt.Sprintf(`{"engagement_id":"eng-1","finding_id":%q,"limit":1}`, f1.ID),
	} {
		out := h4CallChainRead(t, h, agents.RoleRecon, ToolChainList, args)
		require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
		p := h4DecodeChainList(t, out.Output)
		require.Equal(t, float64(1), p["count"], args)
	}
	out := h4CallChainRead(t, h, agents.RoleRecon, ToolChainList, `{"engagement_id":"eng-1","status":"verified"}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	require.Equal(t, float64(0), h4DecodeChainList(t, out.Output)["count"])

	// chain_get returns steps/member/evidence IDs and no raw evidence bytes.
	outcome = h4CallChainRead(t, h, agents.RoleRecon, ToolChainGet,
		fmt.Sprintf(`{"engagement_id":"eng-1","chain_id":%q}`, chain.ID))
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, "untrusted", outcome.Trust)
	require.LessOrEqual(t, len(outcome.Output), maxInternalToolOutputBytes)
	var getPayload struct {
		Trust        string `json:"trust"`
		EngagementID string `json:"engagement_id"`
		Chain        struct {
			ChainID                   string   `json:"chain_id"`
			Status                    string   `json:"status"`
			ChainSeverity             string   `json:"chain_severity"`
			ProposedSeverity          string   `json:"proposed_severity"`
			MemberFindingIDs          []string `json:"member_finding_ids"`
			VerificationRecordPresent bool     `json:"verification_record_present"`
			Steps                     []struct {
				StepID      string   `json:"step_id"`
				Seq         int      `json:"seq"`
				FindingID   string   `json:"finding_id"`
				EvidenceIDs []string `json:"evidence_ids"`
			} `json:"steps"`
			Members []struct {
				FindingID   string   `json:"finding_id"`
				Status      string   `json:"status"`
				Severity    string   `json:"severity"`
				EvidenceIDs []string `json:"evidence_ids"`
			} `json:"members"`
		} `json:"chain"`
	}
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &getPayload))
	require.Equal(t, "untrusted", getPayload.Trust)
	require.Equal(t, testEngagementID, getPayload.EngagementID)
	require.Equal(t, chain.ID, getPayload.Chain.ChainID)
	require.Equal(t, domain.FindingChainStatusCandidate, getPayload.Chain.Status)
	require.Equal(t, "medium", getPayload.Chain.ChainSeverity)
	require.Equal(t, "critical", getPayload.Chain.ProposedSeverity)
	require.ElementsMatch(t, []string{f1.ID, f2.ID}, getPayload.Chain.MemberFindingIDs)
	require.False(t, getPayload.Chain.VerificationRecordPresent)
	require.Len(t, getPayload.Chain.Steps, 2)
	require.Len(t, getPayload.Chain.Members, 2)
	require.Contains(t, outcome.Output, "ev-h4-1")
	require.NotContains(t, outcome.Output, "raw-evidence-bytes-SENTINEL")
	require.NotContains(t, outcome.Output, "raw-evidence-secret")
	require.NotContains(t, outcome.Output, "raw-citation-SENTINEL")
	require.NotContains(t, outcome.Output, "artifact-ev-h4-1")

	// Strict schema and unknown-field rejection (including model-supplied
	// approval fields and role injection).
	for _, tc := range []struct {
		tool string
		args string
	}{
		{ToolChainList, `{}`},
		{ToolChainList, `{"engagement_id":"bad id"}`},
		{ToolChainList, `{"engagement_id":"eng-1","role":"supervisor"}`},
		{ToolChainList, `{"engagement_id":"eng-1","approval_id":"apr-1"}`},
		{ToolChainList, `{"engagement_id":"eng-1","status":"bogus"}`},
		{ToolChainList, `{"engagement_id":"eng-1","limit":0}`},
		{ToolChainList, `{"engagement_id":"eng-1","limit":51}`},
		{ToolChainList, `{"engagement_id":"eng-1","limit":null}`},
		{ToolChainList, `{"engagement_id":"eng-1","run_id":null}`},
		{ToolChainList, `{"engagement_id":"eng-1"} trailing`},
		{ToolChainGet, `{"engagement_id":"eng-1"}`},
		{ToolChainGet, `{"engagement_id":"eng-1","chain_id":"x","extra":true}`},
		{ToolChainGet, `{"engagement_id":"eng-1","chain_id":"bad id"}`},
	} {
		out := h4CallChainRead(t, h, agents.RoleRecon, tc.tool, tc.args)
		require.Equal(t, agents.ToolStatusFailed, out.Status, "%s %s: %s", tc.tool, tc.args, out.Error)
		require.NotContains(t, out.Output, chain.ID)
	}

	// Role allowlist denials happen before tool invocation/side effects.
	for _, role := range []string{
		agents.RoleLabReplay, agents.RoleREAAnalyst, agents.RoleSupervisor,
		agents.RolePlanner, agents.RoleAssistant, "unknown_role",
	} {
		for _, tool := range []string{ToolChainList, ToolChainGet} {
			args := `{"engagement_id":"eng-1"}`
			if tool == ToolChainGet {
				args = fmt.Sprintf(`{"engagement_id":"eng-1","chain_id":%q}`, chain.ID)
			}
			deniedRun, deniedNode := newInternalRunNode(h, role)
			denied, err := h.eng.executeToolCall(h.ctx, deniedRun, deniedNode, internalToolCall(tool, args), "nonce-chain-role", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDenied, denied.Status, "%s %s", role, tool)
			require.Contains(t, denied.Error, "not allowed")
			invocations, ierr := h.st.ListToolInvocationsByRun(h.ctx, deniedRun.ID)
			require.NoError(t, ierr)
			require.Empty(t, invocations, "%s %s denied before invocation", role, tool)
		}
	}
	spec, _ := LookupInternalTool(ToolChainList)
	ctx := withInternalToolExecutors(h.ctx, h.eng)
	_, err = spec.Execute(ctx, InternalToolRequest{
		EngagementID: testEngagementID, Role: agents.RoleSupervisor,
		ToolName: ToolChainList, CanonicalArgs: `{"engagement_id":"eng-1"}`,
	})
	require.Error(t, err, "direct execute with disallowed role must fail closed")

	// Unknown/inactive engagement and request mismatch are denied without
	// revealing chain data or engagement identity.
	_, err = spec.Execute(ctx, InternalToolRequest{
		EngagementID: "missing-engagement", Role: agents.RoleRecon,
		ToolName: ToolChainList, CanonicalArgs: `{"engagement_id":"missing-engagement"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "access denied")
	require.NotContains(t, err.Error(), chain.ID)
	_, err = spec.Execute(ctx, InternalToolRequest{
		EngagementID: testEngagementID, Role: agents.RoleRecon,
		ToolName: ToolChainList, CanonicalArgs: `{"engagement_id":"other-engagement"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "access denied")
	require.NotContains(t, err.Error(), chain.ID)

	inactive := newHarness(t)
	inactive.seedAll(0)
	inactiveRun, _ := newInternalRunNode(inactive, agents.RoleRecon)
	fInactive := seedEngineChainFinding(t, inactive, inactiveRun.ID, "Inactive finding", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	_, err = inactive.eng.ProposeChain(inactive.ctx, inactiveRun.ID, testEngagementID, "node-inactive", engineChainProposal("Inactive chain", []domain.Finding{fInactive}, "high"), []string{fInactive.ID})
	require.NoError(t, err)
	inactiveEng, err := inactive.st.GetEngagement(inactive.ctx, testEngagementID)
	require.NoError(t, err)
	inactiveEng.Status = domain.EngagementDraft
	require.NoError(t, inactive.st.UpdateEngagement(inactive.ctx, *inactiveEng))
	inactiveOut := h4CallChainRead(t, inactive, agents.RoleRecon, ToolChainList, `{"engagement_id":"eng-1"}`)
	require.Equal(t, agents.ToolStatusDenied, inactiveOut.Status)
	require.Contains(t, inactiveOut.Error, "not active")
	require.NotContains(t, inactiveOut.Output, "Inactive chain")

	// Cross-engagement chain/run/finding IDs are denied with a generic error and
	// no title/evidence/ID leakage.
	otherEng := "eng-h4-other"
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: otherEng, Name: "Other", Status: domain.EngagementActive,
		ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(24 * time.Hour),
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
	otherRun := domain.Run{
		ID: "run-h4-other", EngagementID: otherEng, Goal: "other",
		Origin: domain.OriginAPI, Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: *h.now, StartedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, otherRun))
	otherFinding := domain.Finding{
		ID: "finding-h4-other", EngagementID: otherEng, RunID: otherRun.ID, NodeID: "node-other",
		Title: "OTHER ENG SECRET TITLE", Severity: domain.SeverityCritical, Status: domain.FindingStatusVerified,
		Summary: "summary", Impact: "impact", Remediation: "fix",
		VerificationPolicy: domain.VerificationPolicyStandard, VerificationRecordJSON: "{}",
		MetadataJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateFinding(h.ctx, otherFinding))
	h4SeedChainReadEvidence(t, h, "ev-h4-other", otherEng, otherRun.ID, otherFinding.ID, "OTHER ENG EVIDENCE TITLE")
	otherChain, err := (&verify.ChainService{Store: h.st, Now: now}).ProposeChain(h.ctx, otherRun.ID, otherEng, "node-other",
		engineChainProposal("OTHER ENG CHAIN TITLE", []domain.Finding{otherFinding}, "critical"), []string{otherFinding.ID})
	require.NoError(t, err)

	foreignCases := []struct {
		tool string
		args string
	}{
		{ToolChainList, fmt.Sprintf(`{"engagement_id":"eng-1","run_id":%q}`, otherRun.ID)},
		{ToolChainList, fmt.Sprintf(`{"engagement_id":"eng-1","finding_id":%q}`, otherFinding.ID)},
		{ToolChainGet, fmt.Sprintf(`{"engagement_id":"eng-1","chain_id":%q}`, otherChain.ID)},
	}
	for _, tc := range foreignCases {
		out := h4CallChainRead(t, h, agents.RoleRecon, tc.tool, tc.args)
		require.Equal(t, agents.ToolStatusFailed, out.Status, "%s %s", tc.tool, tc.args)
		require.Contains(t, out.Error, "not found")
		for _, secret := range []string{otherChain.ID, otherChain.Title, otherFinding.ID, "OTHER ENG", "ev-h4-other"} {
			require.NotContains(t, out.Error, secret)
			require.NotContains(t, out.Output, secret)
		}
	}
	// Foreign chain scoped to its own engagement remains readable only there.
	otherNode := domain.Node{
		ID: "node-h4-other-read", RunID: otherRun.ID, Type: domain.NodeAgent,
		AgentRole: agents.RoleRecon, Status: domain.NodeRunning, Title: "other read node",
		InputJSON: "{}", OutputJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, otherNode))
	out, err = h.eng.executeToolCall(h.ctx, &otherRun, &otherNode,
		internalToolCall(ToolChainList, fmt.Sprintf(`{"engagement_id":%q}`, otherEng)), "nonce-chain-other", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	require.Contains(t, out.Output, otherChain.ID)
	require.NotContains(t, out.Output, chain.ID)

	// Rejected chain handling preserves terminal status and never mutates.
	// Dedupe would return the existing chain for the same member set; use a
	// third finding for a distinct chain.
	f3 := seedEngineChainFinding(t, h, run.ID, "Third low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	rejectedChain, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, "node-h4-reject", engineChainProposal("Rejected h4 chain", []domain.Finding{f1, f3}, "high"), []string{f1.ID, f3.ID})
	require.NoError(t, err)
	require.NoError(t, h.eng.RejectChain(h.ctx, rejectedChain.ID, "not demonstrated"))
	out = h4CallChainRead(t, h, agents.RoleRecon, ToolChainGet,
		fmt.Sprintf(`{"engagement_id":"eng-1","chain_id":%q}`, rejectedChain.ID))
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	require.Contains(t, out.Output, `"status":"rejected"`)
	require.Contains(t, out.Output, rejectedChain.ID)
	storedRejected, err := h.st.GetFindingChain(h.ctx, rejectedChain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusRejected, storedRejected.Status)

	// One allowed non-specialist worker role reaches the executor through the
	// engine boundary policy and sees the chain.
	reporterOut := h4CallChainRead(t, h, agents.RoleReporter, ToolChainList, `{"engagement_id":"eng-1"}`)
	require.Equal(t, agents.ToolStatusDone, reporterOut.Status, reporterOut.Error)
	require.Contains(t, reporterOut.Output, chain.ID)

	// Direct Execute has no side effects: no chain/approval/event mutation.
	chainBefore, err := h.st.GetFindingChain(h.ctx, chain.ID)
	require.NoError(t, err)
	evCountBefore := len(h.events(run.ID))
	approvalsBefore, err := h.st.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	res, err := spec.Execute(withInternalToolExecutors(h.ctx, h.eng), InternalToolRequest{
		EngagementID: testEngagementID, Role: agents.RoleRecon,
		ToolName: ToolChainList, CanonicalArgs: `{"engagement_id":"eng-1"}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.Output)
	chainAfter, err := h.st.GetFindingChain(h.ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, *chainBefore, *chainAfter)
	require.Len(t, h.events(run.ID), evCountBefore)
	approvalsAfter, err := h.st.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Len(t, approvalsAfter, len(approvalsBefore))
	require.Empty(t, h.tools.snapshot())
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestChainReadToolsRedactedBoundedUntrustedEnvelopeAndNoRawEvidence(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	red := vault.NewRedactor()
	red.AddSecret("chain-secret-SENTINEL")
	h.eng.Redactor = red
	run, _ := newInternalRunNode(h, agents.RoleRecon)
	f1 := seedEngineChainFinding(t, h, run.ID, "Redacted low", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedEngineChainFinding(t, h, run.ID, "Redacted medium", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	h4SeedChainReadEvidence(t, h, "ev-red-1", testEngagementID, run.ID, f1.ID, "oast-token-EVIDENCESECRET")
	h4SeedChainReadEvidence(t, h, "ev-red-2", testEngagementID, run.ID, f2.ID, "another raw evidence title")
	longText := strings.Repeat("A", 1900) + " chain-secret-SENTINEL token=supersecret123"
	recordJSON := `{"member_finding_ids":["` + f1.ID + `","` + f2.ID + `"],"replay_poc_run_ids":["rp-red-1"],"replay_artifact_ids":["art-red-1"],"replay_passes":[{"finding_id":"` + f1.ID + `","poc_run_id":"rp-red-1","artifact_id":"art-red-1","mode":"lab_replica"}],"evidence_ids":["ev-red-1","ev-other-secret"],"reproduction_artifact_ids":["repro-red-1"],"mode":"lab_replica","demonstrated_impact":"raw-impact-SENTINEL","demonstrated_severity":"high","verified_by":"verifier","approval_id":"apr-red-1","approval_hash":"hash-secret-SENTINEL","consumed_ref":"chain:red-1","verified_at":"2026-01-01T00:00:00Z"}`
	chain := domain.FindingChain{
		ID: "chain-h4-redacted", EngagementID: testEngagementID, RunID: run.ID,
		Title: "chain-secret-SENTINEL title sk-abcdefgh12345678", Status: domain.FindingChainStatusCandidate,
		ChainSeverity: domain.SeverityMedium, ProposedSeverity: domain.SeverityHigh,
		Summary: longText, PrerequisitesJSON: `["prereq chain-secret-SENTINEL"]`, StepsJSON: "[]",
		Impact: "impact chain-secret-SENTINEL", Remediation: "fix token=supersecret123",
		VerificationRecordJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateFindingChain(h.ctx, chain))
	require.NoError(t, h.st.AddFindingChainStep(h.ctx, domain.FindingChainStep{
		ID: "step-h4-red-1", ChainID: chain.ID, Seq: 1, FindingID: f1.ID, StepRole: "step",
		Description:     "Bearer abcdefghijklmnop chain-secret-SENTINEL",
		EvidenceRefJSON: `[{"finding_id":"` + f1.ID + `","evidence":"ev-red-1 ev-other-secret chain-secret-SENTINEL"}]`,
	}))
	require.NoError(t, h.st.AddFindingChainStep(h.ctx, domain.FindingChainStep{
		ID: "step-h4-red-2", ChainID: chain.ID, Seq: 2, FindingID: f2.ID, StepRole: "step",
		Description: "second step", EvidenceRefJSON: `[{"finding_id":"` + f2.ID + `","evidence":"ev-red-2"}]`,
	}))
	require.NoError(t, h.st.UpdateFindingChainStatus(h.ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh,
		VerificationArtifactID: "art-red-verify", ApprovalID: "apr-red-1",
		VerificationRecordJSON: recordJSON, UpdatedAt: *h.now,
	}))

	out := h4CallChainRead(t, h, agents.RoleRecon, ToolChainGet, `{"engagement_id":"eng-1","chain_id":"chain-h4-redacted"}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	require.Equal(t, "untrusted", out.Trust)
	require.LessOrEqual(t, len(out.Output), maxInternalToolOutputBytes)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(out.Output), &payload))
	require.Equal(t, "untrusted", payload["trust"])
	require.NotContains(t, out.Output, "chain-secret-SENTINEL")
	require.NotContains(t, out.Output, "supersecret123")
	require.NotContains(t, out.Output, "sk-abcdefgh12345678")
	require.NotContains(t, out.Output, "abcdefghijklmnop")
	require.NotContains(t, out.Output, "raw-impact-SENTINEL")
	require.NotContains(t, out.Output, "hash-secret-SENTINEL")
	require.NotContains(t, out.Output, "ev-other-secret")
	require.NotContains(t, out.Output, "EVIDENCESECRET")
	require.NotContains(t, out.Output, "raw-evidence-bytes-SENTINEL")
	require.NotContains(t, out.Output, "raw-citation-SENTINEL")
	require.NotContains(t, out.Output, "artifact-ev-red-1")
	require.NotContains(t, out.Output, "replay_passes")
	require.Contains(t, out.Output, "ev-red-1")

	var view struct {
		Chain struct {
			Status                    string `json:"status"`
			ChainSeverity             string `json:"chain_severity"`
			VerificationRecordPresent bool   `json:"verification_record_present"`
			VerificationArtifactID    string `json:"verification_artifact_id"`
			ApprovalID                string `json:"approval_id"`
			Steps                     []struct {
				EvidenceIDs []string `json:"evidence_ids"`
			} `json:"steps"`
			Members []struct {
				FindingID   string   `json:"finding_id"`
				EvidenceIDs []string `json:"evidence_ids"`
			} `json:"members"`
			VerificationRecord map[string]any `json:"verification_record"`
		} `json:"chain"`
	}
	require.NoError(t, json.Unmarshal([]byte(out.Output), &view))
	require.Equal(t, domain.FindingChainStatusVerified, view.Chain.Status)
	require.Equal(t, "high", view.Chain.ChainSeverity)
	require.True(t, view.Chain.VerificationRecordPresent)
	require.Equal(t, "art-red-verify", view.Chain.VerificationArtifactID)
	require.Equal(t, "apr-red-1", view.Chain.ApprovalID)
	require.NotEmpty(t, view.Chain.VerificationRecord)
	require.Len(t, view.Chain.Steps, 2)
	require.ElementsMatch(t, []string{"ev-red-1"}, view.Chain.Steps[0].EvidenceIDs)
	require.ElementsMatch(t, []string{"ev-red-2"}, view.Chain.Steps[1].EvidenceIDs)
	for _, member := range view.Chain.Members {
		require.NotEmpty(t, member.EvidenceIDs)
		for _, id := range member.EvidenceIDs {
			require.NotEqual(t, "ev-other-secret", id)
		}
	}
	require.NotContains(t, out.Output, "raw evidence")
	require.NotContains(t, out.Output, "oast-token")

	// The list summary also stays bounded/redacted and does not include raw
	// evidence/artifact/provenance content.
	listOut := h4CallChainRead(t, h, agents.RoleRecon, ToolChainList, `{"engagement_id":"eng-1"}`)
	require.Equal(t, agents.ToolStatusDone, listOut.Status, listOut.Error)
	require.LessOrEqual(t, len(listOut.Output), maxInternalToolOutputBytes)
	require.NotContains(t, listOut.Output, "chain-secret-SENTINEL")
	require.NotContains(t, listOut.Output, "supersecret123")
	require.NotContains(t, listOut.Output, "raw-evidence-bytes-SENTINEL")
	require.NotContains(t, listOut.Output, "oast-token")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestChainReadToolsCandidateNeverEscalatesWithoutSharedApproval(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := func() time.Time { return *h.now }
	verifier := &verify.Service{Store: h.st, Now: now, MinLabReplays: 1}
	appr := &approval.Service{Store: h.st, Now: now}
	h.eng.Verify = verifier
	h.eng.Approvals = appr

	// Existing U8 Task 4/5 AgentReport.chains persistence path still persists
	// candidates only; no duplicate proposal/persistence path is added.
	workerRun, workerNode := newInternalRunNode(h, agents.RoleRecon)
	f1 := seedEngineChainFinding(t, h, workerRun.ID, "Low entry", domain.SeverityLow, domain.VerificationPolicyStandard, true)
	f2 := seedEngineChainFinding(t, h, workerRun.ID, "Medium impact", domain.SeverityMedium, domain.VerificationPolicyStandard, true)
	h4SeedChainReadEvidence(t, h, "ev-h4-worker-1", testEngagementID, workerRun.ID, f1.ID, "worker evidence one")
	proposal := engineChainProposal("Worker proposed chain", []domain.Finding{f1, f2}, "critical")
	report := agents.AgentReport{
		Status: agents.ReportStatusDone, Summary: "worker finished",
		Observations: []string{}, Hypotheses: []string{},
		Findings: []agents.AgentFinding{
			{Title: f1.Title, Severity: "low", Evidence: "ev-h4-worker-1", Impact: "imp", Remediation: "fix", Confidence: "high"},
			{Title: f2.Title, Severity: "medium", Evidence: "ev", Impact: "imp", Remediation: "fix", Confidence: "high"},
		},
		Artifacts: []string{}, ProposedNext: []string{},
		Chains: []agents.ChainProposal{proposal},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RoleRecon, req.AgentRole)
		return gateway.CallResult{Text: string(reportBytes)}, nil
	}
	require.NoError(t, h.eng.executeWorkerNode(h.ctx, workerRun, workerNode))
	chains, err := h.st.ListFindingChainsByRun(h.ctx, workerRun.ID)
	require.NoError(t, err)
	require.Len(t, chains, 1)
	chain := chains[0]
	require.Equal(t, domain.FindingChainStatusCandidate, chain.Status)
	require.Equal(t, domain.SeverityMedium, chain.ChainSeverity, "candidate severity is bounded by max member severity")
	require.Equal(t, domain.SeverityCritical, chain.ProposedSeverity, "LLM proposed severity is advisory only")
	require.Equal(t, "{}", chain.VerificationRecordJSON)
	require.Empty(t, chain.VerificationArtifactID)
	require.Empty(t, chain.ApprovalID)

	// Read tools reflect candidate state and never mutate/escalate it.
	getOut := h4CallChainRead(t, h, agents.RoleRecon, ToolChainGet,
		fmt.Sprintf(`{"engagement_id":"eng-1","chain_id":%q}`, chain.ID))
	require.Equal(t, agents.ToolStatusDone, getOut.Status, getOut.Error)
	require.Contains(t, getOut.Output, `"status":"candidate"`)
	require.Contains(t, getOut.Output, `"chain_severity":"medium"`)
	require.Contains(t, getOut.Output, `"proposed_severity":"critical"`)
	require.Contains(t, getOut.Output, `"verification_record_present":false`)
	stored, err := h.st.GetFindingChain(h.ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, stored.Status)
	require.Equal(t, domain.SeverityMedium, stored.ChainSeverity)
	require.Empty(t, stored.ApprovalID)
	require.Empty(t, stored.VerificationArtifactID)

	// No chain_verify/chain_propose tool exists, and no approval is created by
	// persistence or read-only tools.
	require.False(t, domain.ApprovalKind("chain_verify").Valid())
	require.False(t, domain.ApprovalKind("chain_read").Valid())
	approvals, err := h.st.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	// Engine-triggered verification requires the existing shared approval kind
	// and leaves the chain candidate until approval + replay evidence exist.
	req := ChainVerificationRequest{
		ChainID: chain.ID,
		Mode:    domain.POCRunModeLabReplica,
		ReplayPasses: []verify.ChainReplayPass{
			{POCRunID: "pr-h4-1", ArtifactID: "art-h4-1", FindingID: f1.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
			{POCRunID: "pr-h4-2", ArtifactID: "art-h4-2", FindingID: f2.ID, Passed: true, Mode: domain.POCRunModeLabReplica},
		},
		EvidenceIDs:             []string{"ev-h4-worker-1"},
		ReproductionArtifactIDs: []string{"repro-h4-1"},
		DemonstratedImpact:      "demonstrated end-to-end chain impact",
		DemonstratedSeverity:    "critical",
		VerifiedBy:              "verifier",
		NodeID:                  "node-h4-verify",
	}
	_, err = h.eng.RequestChainVerification(h.ctx, req)
	require.Error(t, err)
	var stepUp *ChainStepUpRequiredError
	require.True(t, errors.As(err, &stepUp))
	require.Equal(t, []string{"poc_replay"}, stepUp.RequiredClasses)
	pending, err := h.st.GetApproval(h.ctx, stepUp.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindPocReplay, pending.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, pending.Status)
	stillCandidate, err := h.st.GetFindingChain(h.ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, stillCandidate.Status)
	require.Equal(t, domain.SeverityMedium, stillCandidate.ChainSeverity)

	// Approval alone without matching replay/lab evidence cannot verify.
	_, err = appr.Decide(h.ctx, stepUp.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	badReq := req
	badReq.ReplayPasses = nil
	badReq.Mode = domain.POCRunModeInScopeTarget
	badReq.ApprovalID = stepUp.ApprovalID
	badReq.ApprovalHash = stepUp.ApprovalHash
	_, err = h.eng.RequestChainVerification(h.ctx, badReq)
	require.Error(t, err)
	consumedCheck, err := h.st.GetApproval(h.ctx, stepUp.ApprovalID)
	require.NoError(t, err)
	require.True(t, consumedCheck.ConsumedAt.IsZero(), "failed verification must not consume approval")

	req.ApprovalID = stepUp.ApprovalID
	req.ApprovalHash = stepUp.ApprovalHash
	verified, err := h.eng.RequestChainVerification(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, verified.Status)
	require.Equal(t, domain.SeverityCritical, verified.ChainSeverity)
	consumed, err := h.st.GetApproval(h.ctx, stepUp.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "chain:"+chain.ID, consumed.ConsumedRef)
	// Replay is rejected by the shared single-consume contract.
	_, err = h.eng.RequestChainVerification(h.ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, verify.ErrChainAlreadyVerified)

	// One shared approval only, existing kind only (no new approval kind).
	allApprovals, err := h.st.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Len(t, allApprovals, 1)
	require.Equal(t, domain.ApprovalKindPocReplay, allApprovals[0].ApprovalKind)

	// Verified read view exposes only bounded verification refs (no raw
	// evidence/impact hash content) and preserves verified status/severity.
	verifiedOut := h4CallChainRead(t, h, agents.RoleRecon, ToolChainGet,
		fmt.Sprintf(`{"engagement_id":"eng-1","chain_id":%q}`, chain.ID))
	require.Equal(t, agents.ToolStatusDone, verifiedOut.Status, verifiedOut.Error)
	require.Contains(t, verifiedOut.Output, `"status":"verified"`)
	require.Contains(t, verifiedOut.Output, `"chain_severity":"critical"`)
	require.Contains(t, verifiedOut.Output, `"verification_record_present":true`)
	require.Contains(t, verifiedOut.Output, `"verification_artifact_id":"repro-h4-1"`)
	require.Contains(t, verifiedOut.Output, `"approval_id":"`+stepUp.ApprovalID+`"`)
	require.NotContains(t, verifiedOut.Output, `"demonstrated_impact"`)
	require.NotContains(t, verifiedOut.Output, `"approval_hash"`)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// Read-only tools cannot verify/reject/downgrade an existing chain.
	spec, _ := LookupInternalTool(ToolChainList)
	require.NotContains(t, spec.Description, "verify chain")
	require.NotContains(t, spec.Description, "reject chain")
	for _, forbidden := range []string{"chain_verify", "chain_reject", "chain_propose", "chain_analysis_run"} {
		_, ok := LookupInternalTool(forbidden)
		require.False(t, ok, forbidden)
	}
}

func TestChainReadToolsListLimitAndBoundedOutput(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run, _ := newInternalRunNode(h, agents.RoleRecon)
	findings := make([]domain.Finding, 0, 3)
	for i := 0; i < 3; i++ {
		f := seedEngineChainFinding(t, h, run.ID, fmt.Sprintf("Chain member %d", i), domain.SeverityLow, domain.VerificationPolicyStandard, true)
		findings = append(findings, f)
	}
	for i := 0; i < 3; i++ {
		p := engineChainProposal(fmt.Sprintf("List chain %d", i), []domain.Finding{findings[i]}, "high")
		_, err := h.eng.ProposeChain(h.ctx, run.ID, testEngagementID, fmt.Sprintf("node-list-%d", i), p, []string{findings[i].ID})
		require.NoError(t, err)
	}
	out := h4CallChainRead(t, h, agents.RoleRecon, ToolChainList, `{"engagement_id":"eng-1","limit":2}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	payload := h4DecodeChainList(t, out.Output)
	require.Equal(t, float64(2), payload["count"])
	require.Equal(t, true, payload["truncated"])
	require.Len(t, payload["chains"].([]any), 2)
	require.LessOrEqual(t, len(out.Output), maxInternalToolOutputBytes)

	// Unknown/foreign chain_get returns generic not found, no ID leak.
	missing := h4CallChainRead(t, h, agents.RoleRecon, ToolChainGet, `{"engagement_id":"eng-1","chain_id":"chain-does-not-exist"}`)
	require.Equal(t, agents.ToolStatusFailed, missing.Status)
	require.Contains(t, missing.Error, "not found")
	require.NotContains(t, missing.Error, "chain-does-not-exist")
	require.NotContains(t, missing.Output, "chain-does-not-exist")

	// Store remains unchanged by list/get reads.
	chains, err := h.st.ListFindingChainsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, chains, 3)
	for _, c := range chains {
		require.Equal(t, domain.FindingChainStatusCandidate, c.Status)
		require.Empty(t, c.ApprovalID)
		require.Empty(t, c.VerificationArtifactID)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
