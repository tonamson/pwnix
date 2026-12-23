package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/researchtools"
)

func additionalResearchToolNames() []string {
	return []string{
		researchtools.ToolResearchSourceBuild, researchtools.ToolResearchStaticScan,
		researchtools.ToolResearchPatchSearch, researchtools.ToolResearchVariantAnalyze,
		researchtools.ToolResearchFuzzRun, researchtools.ToolResearchCrashTriage,
		researchtools.ToolResearchExperimentRun, researchtools.ToolResearchOASTSession,
		researchtools.ToolResearchOASTInteractions, researchtools.ToolResearchVerifySubmit,
		researchtools.ToolResearchCandidateReport,
	}
}

func TestAdditionalResearchToolRegistrationGateMetadataAndRoles(t *testing.T) {
	registeredNames := map[string]int{}
	for _, spec := range ListInternalTools("") {
		registeredNames[spec.Name]++
	}
	for _, spec := range researchtools.AllSpecs() {
		require.Equal(t, 1, registeredNames[spec.Name], "research tool %s must be registered once", spec.Name)
		registered, ok := LookupInternalTool(spec.Name)
		require.True(t, ok, spec.Name)
		require.ElementsMatch(t, spec.AllowedRoles, registered.Roles, spec.Name)
		require.ElementsMatch(t, registered.Roles, registered.AllowedRoles, spec.Name)
		require.NoError(t, ValidateInternalToolGateMetadata(registered), spec.Name)
		require.False(t, registered.OperatorOnly, spec.Name)
		require.False(t, IsOperatorOnlyAction(spec.Name), spec.Name)
		require.Equal(t, domain.ApprovalKindToolInvocation, registered.ApprovalKind, spec.Name)
		require.False(t, schemaDeclaresApprovalArgs(registered.Schema), spec.Name)
		require.False(t, hasApprovalArgsSchema(registered.Schema), spec.Name)
	}
	wantGated := map[string]bool{
		researchtools.ToolResearchSourceBuild: true, researchtools.ToolResearchStaticScan: true,
		researchtools.ToolResearchVariantAnalyze: true, researchtools.ToolResearchFuzzRun: true,
		researchtools.ToolResearchCrashTriage: true, researchtools.ToolResearchExperimentRun: true,
		researchtools.ToolResearchOASTSession: true, researchtools.ToolResearchVerifySubmit: true,
	}
	wantReadOnly := map[string]bool{
		researchtools.ToolResearchPatchSearch: true, researchtools.ToolResearchOASTInteractions: true,
		researchtools.ToolResearchCandidateReport: true,
	}
	for _, name := range additionalResearchToolNames() {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, name)
		if wantGated[name] {
			require.Equal(t, GateModeGated, spec.GateMode, name)
			require.NotNil(t, spec.TargetExtractor, name)
			require.Equal(t, domain.CapMetricActions, spec.CapMetric, name)
			require.Equal(t, "local", spec.NetworkMode, name)
		}
		if wantReadOnly[name] {
			require.Equal(t, GateModeReadonlyLocal, spec.GateMode, name)
			require.Nil(t, spec.TargetExtractor, name)
			require.Empty(t, spec.CapMetric, name)
			rationale, ok := ReadonlyLocalToolRationale(name)
			require.True(t, ok, name)
			require.NotEmpty(t, rationale, name)
		}
		// Duplicate registration is rejected fail-closed.
		require.Error(t, RegisterInternalTool(spec), "duplicate %s must be rejected", name)
	}
	// Source_* registration and role matrix remain unchanged.
	source, ok := LookupInternalTool(researchtools.ToolSourceSearch)
	require.True(t, ok)
	require.ElementsMatch(t, []string{researchtools.RoleCodeAnalyst, researchtools.RoleVulnResearcher, researchtools.RoleExploitDev}, source.Roles)
	require.False(t, internalToolAllowsRole(source.Roles, researchtools.RolePOCVerifier))
	require.False(t, internalToolAllowsRole(source.Roles, researchtools.RoleSupervisor))
	require.Equal(t, GateModeReadonlyLocal, source.GateMode)
}

func seedAdditionalResearchSourceAsset(t *testing.T, env *researchEngineEnv) string {
	t.Helper()
	assetID := "sa-" + uuid.NewString()
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
		ID: assetID, EngagementID: testEngagementID, Kind: domain.SourceKindArchive,
		URI: "archive:additional-fixture", Status: domain.SourceStatusUploaded,
		MetadataJSON: "{}", CreatedAt: *env.h.now, UpdatedAt: *env.h.now,
	}))
	data := []byte("package main\n\nfunc main() {}\n")
	art, err := env.arts.Put(env.ctx, "", "source:"+assetID+":main.go", domain.ArtifactUntrusted, "text/plain", data)
	require.NoError(t, err)
	require.NoError(t, env.st.ReplaceSourceIndex(env.ctx, assetID, []domain.SourceFile{{
		ID: "file-" + uuid.NewString(), SourceAssetID: assetID, Path: "main.go", Language: "go",
		SHA256: art.SHA256, ArtifactID: art.ID, Size: art.Size, IndexedAt: *env.h.now,
		Content: "package main\n\nfunc main() {}\n",
	}}, nil, nil, nil, nil, nil))
	require.NoError(t, env.st.UpdateSourceAssetStatus(env.ctx, assetID, domain.SourceStatusIndexed))
	return assetID
}

func wireAdditionalResearchTools(env *researchEngineEnv) {
	env.h.eng.ResearchTools = &researchtools.Default{
		Store: env.st, Artifacts: env.arts, Query: env.services.Query,
		Patches: env.services.Patches, Variant: env.services.Variant,
		Build: env.services.Build, Static: env.services.Static, Fuzz: env.services.Fuzz,
		Crash: env.services.Crash, Hypothesis: env.services.Hypothesis,
		Differential: env.services.Differential, OAST: env.services.OAST,
		Replica: env.services.Replica, Verify: env.services.Verify,
		VerifyService: env.services.Verify.Verify, Caps: env.caps,
		Services: env.services, Redactor: env.redactor, Now: func() time.Time { return *env.h.now },
	}
	env.h.eng.Approvals = env.approvalSvc
}

func TestAdditionalResearchToolEngineRoleDenialSchemaRejectionAndDispatch(t *testing.T) {
	h := newHarness(t)
	seedResearchEnginePolicy(t, h)
	fake := &fakeResearchToolsExecutor{}
	h.eng.ResearchTools = fake
	run, node := newInternalRunNode(h, agents.RoleCodeAnalyst)
	// Allowed code_analyst patch_search dispatches with run/node/role.
	outcome, err := h.eng.executeToolCall(h.ctx, run, node,
		internalToolCall(researchtools.ToolResearchPatchSearch, `{"engagement_id":"`+testEngagementID+`","query":"overflow"}`),
		"nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	calls := fake.snapshot()
	require.Len(t, calls, 1)
	require.Equal(t, researchtools.ToolResearchPatchSearch, calls[0].ToolName)
	require.Equal(t, run.ID, calls[0].RunID)
	require.Equal(t, node.ID, calls[0].NodeID)
	require.Equal(t, agents.RoleCodeAnalyst, calls[0].Role)
	require.Empty(t, h.tools.snapshot())

	// Unknown/extra field and model-supplied approval args are rejected before executor.
	for _, raw := range []string{
		`{"engagement_id":"` + testEngagementID + `","query":"overflow","extra":true}`,
		`{"engagement_id":"` + testEngagementID + `","query":"overflow","approval_id":"apr-1"}`,
		`{"engagement_id":"` + testEngagementID + `","query":"overflow","approval_hash":"deadbeef"}`,
		`{"engagement_id":"` + testEngagementID + `","query":"overflow","limit":21}`,
	} {
		out, err := h.eng.executeToolCall(h.ctx, run, node,
			internalToolCall(researchtools.ToolResearchPatchSearch, raw), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, out.Status, raw)
		require.Contains(t, out.Error, "invalid arguments", raw)
	}
	require.Len(t, fake.snapshot(), 1, "invalid schema calls must never reach executor")

	// Cross-role denials happen before executor (including source_* unchanged).
	denied := []struct {
		role string
		tool string
		args string
	}{
		{agents.RoleReporter, researchtools.ToolResearchSourceBuild, `{"engagement_id":"` + testEngagementID + `","source_asset_id":"a"}`},
		{agents.RolePOCVerifier, researchtools.ToolResearchPatchSearch, `{"engagement_id":"` + testEngagementID + `","query":"x"}`},
		{agents.RolePOCVerifier, researchtools.ToolResearchOASTInteractions, `{"engagement_id":"` + testEngagementID + `","session_id":"s"}`},
		{agents.RoleCodeAnalyst, researchtools.ToolResearchVerifySubmit, `{"engagement_id":"` + testEngagementID + `","finding_id":"f","poc_artifact_id":"p"}`},
		{agents.RoleSupervisor, researchtools.ToolResearchSourceBuild, `{"engagement_id":"` + testEngagementID + `","source_asset_id":"a"}`},
		{agents.RolePOCVerifier, researchtools.ToolSourceSearch, `{"asset_id":"a","query":"x"}`},
	}
	for _, tc := range denied {
		runX, nodeX := newInternalRunNode(h, tc.role)
		out, err := h.eng.executeToolCall(h.ctx, runX, nodeX, internalToolCall(tc.tool, tc.args), "nonce", "")
		require.NoError(t, err, "%s %s", tc.role, tc.tool)
		require.Equal(t, agents.ToolStatusDenied, out.Status, "%s %s", tc.role, tc.tool)
		require.Contains(t, out.Error, "not allowed for role")
	}
	require.Len(t, fake.snapshot(), 1, "denied role calls must not reach executor")
}

func TestAdditionalResearchToolEngineApprovalResumeSingleConsumeReplayExpiredTamper(t *testing.T) {
	env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":100,"time_box_minutes":30,"max_tokens":10000}`, "")
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research", policy.PackCVEResearch},
		CapsJSON:          `{"max_actions":100,"time_box_minutes":30,"max_tokens":10000}`,
		UpdatedAt:         *env.h.now,
	}))
	wireAdditionalResearchTools(env)
	assetID := seedAdditionalResearchSourceAsset(t, env)
	args := `{"engagement_id":"` + testEngagementID + `","source_asset_id":"` + assetID + `","profile":"go_build","timeout_s":60}`
	run, node := newInternalRunNode(env.h, agents.RoleCodeAnalyst)
	call := internalToolCall(researchtools.ToolResearchSourceBuild, args)

	outcome, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.True(t, outcome.ApprovalRequired)
	require.Equal(t, string(domain.ApprovalKindToolInvocation), outcome.ApprovalKind)
	require.NotEmpty(t, outcome.ApprovalID)
	require.NotEmpty(t, outcome.ApprovalHash)
	require.Empty(t, env.runner.requests(), "no sandbox side effect before approval")
	apr, err := env.st.GetApproval(env.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, domain.ApprovalKindToolInvocation, apr.ApprovalKind)
	require.Equal(t, run.ID, apr.RunID)
	require.Equal(t, node.ID, apr.NodeID)
	require.NotEmpty(t, apr.ToolInvocationID)
	inv, err := env.st.GetToolInvocation(env.ctx, apr.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
	require.Equal(t, researchtools.ToolResearchSourceBuild, inv.ToolName)

	// Pending approval cannot resume.
	denied, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, denied.Status)
	require.Contains(t, denied.Error, "pending")
	require.Empty(t, env.runner.requests())

	// Approve; tampered arguments/hash still do not burn the approval.
	_, err = env.approvalSvc.Decide(env.ctx, outcome.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	tampered := internalToolCall(researchtools.ToolResearchSourceBuild, strings.Replace(args, `"timeout_s":60`, `"timeout_s":61`, 1))
	denied, err = env.h.eng.executeApprovedToolCall(env.ctx, run, node, tampered, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, denied.Status)
	require.Contains(t, denied.Error, "does not match")
	apr, err = env.st.GetApproval(env.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())
	require.Empty(t, env.runner.requests())

	// Resume with the exact approved call consumes once and executes once.
	resumed, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
	require.Equal(t, "untrusted", resumed.Trust)
	require.Contains(t, resumed.Output, `"status":"build_ok"`)
	require.Len(t, env.runner.requests(), 1)
	apr, err = env.st.GetApproval(env.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.False(t, apr.ConsumedAt.IsZero())
	require.NotEmpty(t, apr.ConsumedRef)
	require.Equal(t, "invocation:"+apr.ToolInvocationID, apr.ConsumedRef)
	inv, err = env.st.GetToolInvocation(env.ctx, apr.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, inv.Status)

	// Replay of the same consumed approval is denied without another side effect.
	replay, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, replay.Status)
	require.Contains(t, replay.Error, "already used or consumed")
	require.Len(t, env.runner.requests(), 1)

	// Expired approval denied without consuming or executing.
	require.NoError(t, env.st.UpdateSourceAssetStatus(env.ctx, assetID, domain.SourceStatusIndexed))
	pending, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, pending.Status)
	_, err = env.approvalSvc.Decide(env.ctx, pending.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	*env.h.now = env.h.now.Add(16 * time.Minute)
	expired, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, pending.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, expired.Status)
	require.Contains(t, expired.Error, "expired")
	require.Equal(t, "approval_expired", expired.ErrorCode)
	apr, err = env.st.GetApproval(env.ctx, pending.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())
	require.Len(t, env.runner.requests(), 1)
}

func TestAdditionalResearchToolEngineUnavailableImageTypedFailure(t *testing.T) {
	env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":100}`, "")
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":100}`,
		UpdatedAt: *env.h.now,
	}))
	wireAdditionalResearchTools(env)
	env.runner.mu.Lock()
	env.runner.probeErr = context.DeadlineExceeded
	env.runner.mu.Unlock()
	assetID := seedAdditionalResearchSourceAsset(t, env)
	run, node := newInternalRunNode(env.h, agents.RoleCodeAnalyst)
	call := internalToolCall(researchtools.ToolResearchSourceBuild,
		`{"engagement_id":"`+testEngagementID+`","source_asset_id":"`+assetID+`"}`)
	out, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, out.Status)
	_, err = env.approvalSvc.Decide(env.ctx, out.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	resumed, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, out.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, resumed.Status)
	require.Contains(t, strings.ToLower(resumed.Error), "unavailable")
	require.Contains(t, resumed.Error, "image_unavailable")
	require.Equal(t, "unavailable", resumed.ErrorCode)
	require.Empty(t, env.runner.requests(), "unavailable image must not run sandbox")
}

func TestAdditionalResearchToolEngineCapExhaustionNoSideEffect(t *testing.T) {
	h := newHarness(t)
	seedResearchEnginePolicy(t, h)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":1}`,
		UpdatedAt: *h.now,
	}))
	tracker := &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
	h.eng.Caps = tracker
	require.NoError(t, tracker.Increment(h.ctx, testEngagementID, "run-cap", domain.CapMetricActions, 1))
	fake := &fakeResearchToolsExecutor{}
	h.eng.ResearchTools = fake
	run := &domain.Run{
		ID: "run-cap", EngagementID: testEngagementID, Goal: "cap test", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *h.now, StartedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, *run))
	node := &domain.Node{
		ID: "node-cap", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleCodeAnalyst,
		Status: domain.NodeRunning, Title: "cap node", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, *node))
	call := providers.ToolCall{ID: "call-cap", Name: researchtools.ToolResearchPatchSearch,
		Arguments: `{"engagement_id":"` + testEngagementID + `","query":"overflow"}`}
	_, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.Error(t, err)
	require.Empty(t, fake.snapshot(), "cap exhaustion must deny before executor side effect")
	evs := h.events(run.ID)
	require.Greater(t, eventCount(evs, "cap_reached"), 0)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestAdditionalResearchToolEnginePolicyDeniesSourceOutsideAllowedPacks(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"unrelated-pack"}, UpdatedAt: *h.now,
	}))
	fake := &fakeResearchToolsExecutor{}
	h.eng.ResearchTools = fake
	run, node := newInternalRunNode(h, agents.RoleCodeAnalyst)
	out, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(
		researchtools.ToolResearchPatchSearch,
		`{"engagement_id":"`+testEngagementID+`","query":"x"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, out.Status)
	require.Contains(t, out.Error, "not in allowed packs")
	require.Empty(t, fake.snapshot())
}

func TestAdditionalResearchToolEngineVerifySubmitApprovalKind(t *testing.T) {
	// Sanity: the verify submit tool resolves through the shared registry and
	// is denied for non-poc_verifier roles even before approval handling.
	spec, ok := LookupInternalTool(researchtools.ToolResearchVerifySubmit)
	require.True(t, ok)
	require.ElementsMatch(t, []string{agents.RolePOCVerifier}, spec.Roles)
	require.Equal(t, domain.ApprovalKindToolInvocation, spec.ApprovalKind)
	require.Equal(t, GateModeGated, spec.GateMode)
	raw, err := json.Marshal(map[string]any{
		"engagement_id": "eng", "finding_id": "f", "poc_artifact_id": "p",
	})
	require.NoError(t, err)
	_, err = spec.Validate(raw)
	require.NoError(t, err)
}
