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
	"pwnix/internal/poc"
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
		wantKind := domain.ApprovalKindToolInvocation
		wantConsumer := ApprovalConsumerEngine
		if spec.Name == researchtools.ToolResearchVerifySubmit {
			wantKind = domain.ApprovalKindPocReplay
			wantConsumer = ApprovalConsumerService
		}
		require.Equal(t, wantKind, mustInternalToolApprovalKind(registered), spec.Name)
		resolved, rerr := resolveInternalToolApprovalBinding(registered)
		require.NoError(t, rerr, spec.Name)
		require.Equal(t, wantKind, resolved.Kind, spec.Name)
		require.Equal(t, wantConsumer, resolved.Consumer, spec.Name)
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

type additionalEnginePOCExecutor struct {
	calls int
	res   poc.SandboxResult
	err   error
}

func (f *additionalEnginePOCExecutor) RunPOC(context.Context, poc.SandboxRequest) (poc.SandboxResult, error) {
	f.calls++
	return f.res, f.err
}

func wireAdditionalResearchToolsWithPOC(env *researchEngineEnv) (*poc.Service, *additionalEnginePOCExecutor) {
	exec := &additionalEnginePOCExecutor{res: poc.SandboxResult{
		ExitCode: 0, Stdout: []byte("PWNED\n"), Stderr: []byte(""), ResponseStatus: 200,
		ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true,
	}}
	clock := func() time.Time { return *env.h.now }
	pocSvc, err := poc.NewService(poc.ServiceDeps{
		Store: env.st, Artifacts: env.arts, Verify: env.services.Verify.Verify,
		Redactor: env.redactor, Approvals: env.approvalSvc, Executor: exec,
		Scope: &poc.StoreScopeValidator{Store: env.st, Now: clock}, Now: clock,
		DefaultTimeout: 120 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local",
	})
	if err != nil {
		panic(err)
	}
	env.services.Verify.POC = pocSvc
	env.h.eng.POCs = pocSvc
	if env.h.eng.Caps == nil {
		env.h.eng.Caps = env.caps.Tracker
	}
	env.h.eng.ResearchTools = &researchtools.Default{
		Store: env.st, Artifacts: env.arts, Query: env.services.Query,
		Patches: env.services.Patches, Variant: env.services.Variant,
		Build: env.services.Build, Static: env.services.Static, Fuzz: env.services.Fuzz,
		Crash: env.services.Crash, Hypothesis: env.services.Hypothesis,
		Differential: env.services.Differential, OAST: env.services.OAST,
		Replica: env.services.Replica, Verify: env.services.Verify,
		VerifyService: env.services.Verify.Verify, POCs: pocSvc, Caps: env.caps,
		Services: env.services, Redactor: env.redactor, Now: clock,
	}
	env.h.eng.Approvals = env.approvalSvc
	return pocSvc, exec
}

func wireAdditionalResearchTools(env *researchEngineEnv) {
	wireAdditionalResearchToolsWithPOC(env)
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
	spec, ok := LookupInternalTool(researchtools.ToolResearchVerifySubmit)
	require.True(t, ok)
	require.ElementsMatch(t, []string{agents.RolePOCVerifier}, spec.Roles)
	require.Equal(t, domain.ApprovalKindPocReplay, mustInternalToolApprovalKind(spec))
	require.Equal(t, GateModeGated, spec.GateMode)
	require.False(t, spec.PlannerSelectable, "verify_submit must not be planner-selectable")
	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, "poc_replay", meta.ActionKey)
	require.True(t, spec.RequiresApproval || meta.RequiresApproval)
	raw, err := json.Marshal(map[string]any{
		"engagement_id": "eng", "finding_id": "f", "poc_artifact_id": "p",
	})
	require.NoError(t, err)
	_, err = spec.Validate(raw)
	require.NoError(t, err)
	for _, bad := range []string{
		`{"engagement_id":"eng","finding_id":"f","poc_artifact_id":"p","approval_id":"apr"}`,
		`{"engagement_id":"eng","finding_id":"f","poc_artifact_id":"p","approval_hash":"abc"}`,
	} {
		_, err = spec.Validate(json.RawMessage(bad))
		require.Error(t, err, bad)
	}

	env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":100,"max_tokens":1000,"time_box_minutes":30}`, "")
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":100,"max_tokens":1000,"time_box_minutes":30}`,
		UpdatedAt: *env.h.now,
	}))
	pocSvc, replayExec := wireAdditionalResearchToolsWithPOC(env)
	run, node := newInternalRunNode(env.h, agents.RolePOCVerifier)
	findingID := "finding-" + uuid.NewString()
	finding := domain.Finding{
		ID: findingID, EngagementID: testEngagementID, RunID: run.ID, NodeID: node.ID,
		Title: "Engine verify finding", Severity: domain.SeverityHigh,
		Status: domain.FindingStatusCandidate, VerificationPolicy: domain.VerificationPolicyStandard,
		Summary: "summary", Impact: "impact", Remediation: "fix", MetadataJSON: "{}",
		CreatedAt: *env.h.now, UpdatedAt: *env.h.now,
	}
	require.NoError(t, env.st.CreateFinding(env.ctx, finding))
	scriptArt, err := env.arts.Put(env.ctx, run.ID, "poc-script-engine", domain.ArtifactUntrusted, "text/plain", []byte("print('PWNED')\n"))
	require.NoError(t, err)
	pocRow := domain.POC{
		ID: "poc-" + uuid.NewString(), FindingID: findingID, Title: "engine PoC",
		Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID,
		Entrypoint: "poc.py", ExpectedCheckJSON: `{"kind":"marker","value":"PWNED"}`,
		Status: domain.POCStatusDraft, CreatedAt: *env.h.now, UpdatedAt: *env.h.now,
	}
	require.NoError(t, env.st.CreatePOC(env.ctx, pocRow))
	_, row, _, err := pocSvc.BuildStorePackage(env.ctx, poc.BuildInput{
		EngagementID: testEngagementID, RunID: run.ID, FindingID: findingID, POCID: pocRow.ID, RedactPII: true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, row.ID)
	call := internalToolCall(researchtools.ToolResearchVerifySubmit,
		`{"engagement_id":"`+testEngagementID+`","finding_id":"`+findingID+`","poc_artifact_id":"`+scriptArt.ID+`","lab_replay":true}`)

	outcome, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.Equal(t, string(domain.ApprovalKindPocReplay), outcome.ApprovalKind)
	require.NotEmpty(t, outcome.ApprovalID)
	require.Zero(t, replayExec.calls)
	apr, err := env.st.GetApproval(env.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindPocReplay, apr.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, run.ID, apr.RunID)
	require.Equal(t, node.ID, apr.NodeID)
	require.NotEmpty(t, apr.ToolInvocationID)
	// Pending approval cannot execute.
	denied, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, denied.Status)
	require.Zero(t, replayExec.calls)
	// Approve; resume uses server-held poc_replay grant, executes real runner
	// and consumes the same approval once in poc.Service.Replay.
	_, err = env.approvalSvc.Decide(env.ctx, outcome.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	resumed, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
	require.Equal(t, "untrusted", resumed.Trust)
	require.Contains(t, resumed.Output, `"verified":true`)
	require.Equal(t, 1, replayExec.calls)
	consumed, err := env.st.GetApproval(env.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.True(t, strings.HasPrefix(consumed.ConsumedRef, "poc_replay:"), consumed.ConsumedRef)
	got, err := env.st.GetFinding(env.ctx, findingID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, got.Status)
	// Engine replay and direct Service.Consume replay both fail closed without
	// another runner call.
	replay, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, replay.Status)
	require.Equal(t, 1, replayExec.calls)
	_, err = env.approvalSvc.Consume(env.ctx, consumed.ID, consumed.InvocationHash, "test", "replay")
	require.Error(t, err)
}

func TestAdditionalResearchToolEngineSingleActionCapAndMiddleware(t *testing.T) {
	t.Run("source_build max_actions=1 full approval flow succeeds with one action", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":1,"time_box_minutes":30,"max_tokens":1000}`, "")
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":1,"time_box_minutes":30,"max_tokens":1000}`,
			UpdatedAt: *env.h.now,
		}))
		wireAdditionalResearchTools(env)
		assetID := seedAdditionalResearchSourceAsset(t, env)
		run, node := newInternalRunNode(env.h, agents.RoleCodeAnalyst)
		call := internalToolCall(researchtools.ToolResearchSourceBuild,
			`{"engagement_id":"`+testEngagementID+`","source_asset_id":"`+assetID+`","profile":"go_build","timeout_s":60}`)
		out, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, out.Status, out.Error)
		require.Equal(t, string(domain.ApprovalKindToolInvocation), out.ApprovalKind)
		actions, err := env.st.GetCapCounter(env.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Zero(t, actions, "pending pre-approval request must not consume the action cap")
		_, err = env.approvalSvc.Decide(env.ctx, out.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		resumed, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, out.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
		require.Contains(t, resumed.Output, `"status":"build_ok"`)
		actions, err = env.st.GetCapCounter(env.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, actions, "engine reserves exactly one action per gated H3 tool invocation")
		require.Len(t, env.runner.requests(), 1)
	})

	t.Run("strict approved hypothesis experiment skips internal research_action without double burn", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":5,"time_box_minutes":30,"max_tokens":1000}`, "")
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeStrict,
			AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":5,"time_box_minutes":30,"max_tokens":1000}`,
			UpdatedAt: *env.h.now,
		}))
		wireAdditionalResearchTools(env)
		run, node := newInternalRunNode(env.h, agents.RoleVulnResearcher)
		call := internalToolCall(researchtools.ToolResearchExperimentRun,
			`{"engagement_id":"`+testEngagementID+`","kind":"hypothesis","budget_json":"{}"}`)
		out, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, out.Status, out.Error)
		require.Equal(t, string(domain.ApprovalKindToolInvocation), out.ApprovalKind)
		_, err = env.approvalSvc.Decide(env.ctx, out.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		resumed, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, out.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
		require.Contains(t, resumed.Output, `"experiment_id"`)
		approvals, err := env.st.ListApprovalsByRun(env.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, approvals, 1, "no second internal research_action approval for the same approved tool call")
		require.Equal(t, domain.ApprovalKindToolInvocation, approvals[0].ApprovalKind)
		require.False(t, approvals[0].ConsumedAt.IsZero())
		actions, err := env.st.GetCapCounter(env.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, actions)
	})

	t.Run("engine max_actions=1 differential approved flow succeeds once without partial rows", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":1,"max_hosts":5,"max_accounts":5,"time_box_minutes":30}`, "")
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":1,"max_hosts":5,"max_accounts":5,"time_box_minutes":30}`,
			UpdatedAt: *env.h.now,
		}))
		wireAdditionalResearchTools(env)
		run, node := newInternalRunNode(env.h, agents.RoleVulnResearcher)
		call := internalToolCall(researchtools.ToolResearchExperimentRun,
			`{"engagement_id":"`+testEngagementID+`","kind":"differential","budget_json":"{\"baseline\":{\"method\":\"GET\",\"url\":\"http://example.com/base\"},\"test\":{\"method\":\"GET\",\"url\":\"http://example.com/test\"},\"compare\":{\"status\":true},\"non_destructive\":true}"}`)
		out, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, out.Status, out.Error)
		_, err = env.approvalSvc.Decide(env.ctx, out.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		resumed, err := env.h.eng.executeApprovedToolCall(env.ctx, run, node, call, out.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, resumed.Status, resumed.Error)
		require.Contains(t, resumed.Output, `"experiment_id"`)
		actions, err := env.st.GetCapCounter(env.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, actions)
		hosts, err := env.st.GetCapCounter(env.ctx, testEngagementID, run.ID, domain.CapMetricHosts)
		require.NoError(t, err)
		require.Equal(t, 1, hosts)
		exps, err := env.st.ListExperimentsByRun(env.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, exps, 1)
		hyps, err := env.st.ListCaseItemsByRun(env.ctx, run.ID)
		require.NoError(t, err)
		require.NotEmpty(t, hyps)
	})

	t.Run("engine cap exhaustion gated service tool has no side effects", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":1,"time_box_minutes":30,"max_tokens":1000}`, "")
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":1,"time_box_minutes":30,"max_tokens":1000}`,
			UpdatedAt: *env.h.now,
		}))
		wireAdditionalResearchTools(env)
		assetID := seedAdditionalResearchSourceAsset(t, env)
		run, node := newInternalRunNode(env.h, agents.RoleCodeAnalyst)
		// Pre-consume the only action so the worker cap boundary denies before
		// the gated service tool/handler can create any side effect.
		tracker := &policy.CapTracker{Store: env.st, Now: func() time.Time { return *env.h.now }}
		require.NoError(t, tracker.Increment(env.ctx, testEngagementID, run.ID, domain.CapMetricActions, 1))
		call := internalToolCall(researchtools.ToolResearchSourceBuild,
			`{"engagement_id":"`+testEngagementID+`","source_asset_id":"`+assetID+`","profile":"go_build"}`)
		_, err := env.h.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
		require.Error(t, err)
		require.Empty(t, env.runner.requests(), "cap exhaustion must not execute the build runner")
		asset, gerr := env.st.GetSourceAsset(env.ctx, assetID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SourceStatusIndexed, asset.Status)
		evs := env.h.events(run.ID)
		require.Greater(t, eventCount(evs, "cap_reached"), 0)
	})
}

func TestAdditionalResearchToolMatrixMetadataRiskApprovalPlanner(t *testing.T) {
	entries, _, _ := h5MatrixAuditEntries(t)
	expect := map[string]struct {
		risk     string
		requires bool
		planner  bool
	}{
		researchtools.ToolResearchOASTSession:  {risk: "high", requires: true, planner: false},
		researchtools.ToolResearchVerifySubmit: {risk: "high", requires: true, planner: false},
		researchtools.ToolResearchSourceBuild:  {risk: "medium", requires: false, planner: true},
		researchtools.ToolResearchStaticScan:   {risk: "low", requires: false, planner: true},
	}
	for name, want := range expect {
		entry, ok := findMatrixEntry(entries, ToolSourceU5, name)
		require.True(t, ok, name)
		require.Equal(t, want.risk, entry.Risk, name)
		require.Equal(t, want.requires, entry.RequiresApproval, name)
		require.Equal(t, want.planner, entry.PlannerSelectable, name)
		require.False(t, entry.OperatorOnly, name)
	}
	verifyEntry, ok := findMatrixEntry(entries, ToolSourceU5, researchtools.ToolResearchVerifySubmit)
	require.True(t, ok)
	require.Equal(t, "research", verifyEntry.ApprovalClass)
}
