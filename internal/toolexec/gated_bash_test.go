package toolexec

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/argvgate"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

func gatedBashTestManifest(networkMode string) toolcatalog.Manifest {
	schema := json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"command":{"type":"string","minLength":1,"maxLength":2048},
			"timeout_s":{"type":"integer","minimum":1,"maximum":30},
			"input_artifact_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9_-]+$"},
			"input_name":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}
		},
		"required":["command"]
	}`)
	var protocols []string
	if networkMode == "gateway" {
		protocols = []string{"tcp"}
	}
	return toolcatalog.Manifest{
		Name:             argvgate.ToolName,
		Description:      "gated bash test manifest",
		Pack:             "web-mvp",
		Class:            "active",
		Image:            "pwnix-sandbox-web:local",
		Binary:           "/usr/local/bin/pwnix-argv-runner",
		ArgvPrefix:       []string{"/usr/local/bin/pwnix-argv-runner"},
		InputSchema:      schema,
		Risk:             "high",
		NetworkMode:      networkMode,
		GatewayProtocols: protocols,
		OutputParser:     "text",
		AllowedRoles:     []string{"recon", "analyst", "exploit", "verifier"},
		TimeoutMaxS:      30,
		MaxOutputBytes:   262144,
		RequiresApproval: true,
		ApprovalClass:    "recon",
		Version:          "1",
	}
}

func injectGatedBashManifest(h *harness, m toolcatalog.Manifest) {
	h.ex.ManifestLookup = func(name string) (toolcatalog.Manifest, bool) {
		if name == m.Name {
			return m, true
		}
		return toolcatalog.Get(name)
	}
}

func gatedBashRequest(h *harness, approvalID, command string, timeoutS int) ExecuteRequest {
	return gatedBashRequestWithInput(h, approvalID, command, timeoutS, "", "")
}

func gatedBashRequestWithInput(h *harness, approvalID, command string, timeoutS int, artifactID, inputName string) ExecuteRequest {
	args := map[string]any{"command": command}
	if timeoutS > 0 {
		args["timeout_s"] = timeoutS
	}
	if artifactID != "" {
		args["input_artifact_id"] = artifactID
	}
	if inputName != "" {
		args["input_name"] = inputName
	}
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     argvgate.ToolName,
		Args:         raw,
		ApprovalID:   approvalID,
	}
}

func TestGatedBashDefaultDenyAndAbsentManifest(t *testing.T) {
	t.Run("real manifest default deny without explicit policy", func(t *testing.T) {
		h := newHarness(t)
		h.policy.AllowedPacksTools = nil
		_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://example.com", 10))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.guard.getSnapshots())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
		approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
		require.NoError(t, err)
		require.Empty(t, approvals)
	})

	t.Run("policy allowlist empty denies", func(t *testing.T) {
		h := newHarness(t)
		injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
		h.policy.AllowedPacksTools = nil
		_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://example.com", 10))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getNetworkCalls())
		require.Empty(t, h.guard.getSnapshots())
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs)
		approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
		require.NoError(t, err)
		require.Empty(t, approvals)
	})

	t.Run("pack entry without exact tool denies", func(t *testing.T) {
		h := newHarness(t)
		injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
		h.policy.AllowedPacksTools = []string{"web-mvp"}
		_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://example.com", 10))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
	})
}

func TestGatedBashScopeDenyBeforeApprovalOrContainer(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://evil.test/", 10))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrScopeDenied)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)
	approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, approvals)
}

func TestGatedBashCurlApprovalStagingCapsRateAndRedaction(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	caps := &fakeCapChecker{}
	h.ex.Caps = caps

	command := "curl -s https://example.com/path > /work/out/body.txt"
	req := gatedBashRequest(h, "", command, 10)
	are := h.requireApproval(req)
	require.NotNil(t, are)
	require.Equal(t, "medium", are.Approval.Risk)
	require.Contains(t, are.Approval.Description, "gated_bash")
	require.NotEmpty(t, are.Approval.InvocationHash)
	require.Contains(t, are.Approval.ProposedActionJSON, `"argv_gate_plan_sha256"`)
	require.Contains(t, are.Approval.ProposedActionJSON, `"argv_gate_plan"`)
	require.NotContains(t, are.Approval.ProposedActionJSON, "proxy-secret")
	require.NotContains(t, are.Approval.ProposedActionJSON, "OPERATOR_SECRET_SENTINEL")

	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	planHash, ok := proposed["argv_gate_plan_sha256"].(string)
	require.True(t, ok)
	require.Len(t, planHash, 64)
	planJSON, ok := proposed["argv_gate_plan"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(argvgate.PlanSchemaVersion), planJSON["schema_version"])
	require.Equal(t, argvgate.ToolName, planJSON["tool"])

	inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
	var storedArgs map[string]any
	require.NoError(t, json.Unmarshal([]byte(inv.ArgsJSON), &storedArgs))
	require.Equal(t, command, storedArgs["command"])
	require.Equal(t, float64(10), storedArgs["timeout_s"])
	require.Contains(t, inv.NormalizedArgvJSON, `"/usr/local/bin/pwnix-argv-runner"`)
	require.Contains(t, inv.NormalizedArgvJSON, `"/work/plan.json"`)
	require.Contains(t, inv.NormalizedArgvJSON, `"sha256:`+planHash+`"`)
	require.Contains(t, inv.ScopeCheckJSON, `"allowed":true`)
	require.NotContains(t, inv.ArgsJSON, "proxy-secret")
	require.NotContains(t, inv.NormalizedArgvJSON, "proxy-secret")
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	require.GreaterOrEqual(t, caps.getCheckCalls(), 1)
	require.Empty(t, caps.getIncrements())

	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-gated", ExitCode: 0,
		Stdout: []byte("ok\n"), Duration: 12 * time.Millisecond,
	})
	res, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, "cid-gated", res.Invocation.ContainerID)

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, "pwnix-sandbox-web:local", spec.Image)
	require.Equal(t, "rt-eng-eng-1", spec.NetworkName)
	require.Equal(t, []string{"/usr/local/bin/pwnix-argv-runner", "/work/plan.json", "sha256:" + planHash}, spec.Cmd)
	require.Equal(t, 12*time.Second, spec.Timeout)
	require.Equal(t, int64(262144), spec.MaxOutputBytes)
	require.False(t, spec.Gateway)
	require.False(t, spec.Offline)
	require.Contains(t, spec.OptionalCollectFiles, "/work/out/body.txt")
	require.NotContains(t, spec.CollectFiles, "/work/out/body.txt")
	stagedPlan, ok := spec.ReadOnlyFiles["/work/plan.json"]
	require.True(t, ok)
	require.Equal(t, planHash, argvgate.SHA256Hex(stagedPlan))
	var staged argvgate.Plan
	require.NoError(t, json.Unmarshal(stagedPlan, &staged))
	require.Equal(t, argvgate.NetworkProxy, staged.NetworkMode)
	require.Equal(t, 10, staged.TimeoutSeconds)
	require.Equal(t, []string{"https://example.com/path"}, staged.Targets)
	require.NotContains(t, string(stagedPlan), "proxy-secret")
	require.NotContains(t, string(stagedPlan), "OPERATOR_SECRET_SENTINEL")

	netCalls := h.sb.getNetworkCalls()
	require.Len(t, netCalls, 1)
	require.Equal(t, testEngagementID, netCalls[0].EngagementID)
	snapshots := h.guard.getSnapshots()
	require.Len(t, snapshots, 1)
	guard := snapshots[0].Engagements[testEngagementID]
	require.Equal(t, "proxy-secret-eng-1", guard.ProxySecret)
	require.Len(t, guard.RateRules, len(h.rateRules))
	require.Equal(t, h.rateSettings.DefaultRequestsPerMinute, guard.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, "example.com", guard.ScopeRules[0].Value)

	increments := caps.getIncrements()
	byMetric := map[string]int{}
	for _, inc := range increments {
		byMetric[inc.metric] += inc.delta
	}
	require.Equal(t, 1, byMetric[domain.CapMetricActions])
	require.Equal(t, 1, byMetric[domain.CapMetricHosts])

	runID := testRunID
	events, err := h.records.ListEvents(h.ctx, &runID, 0, 100)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "proxy-secret-eng-1")
		require.NotContains(t, ev.PayloadJSON, "OPERATOR_SECRET_SENTINEL")
	}

	// Single-use approval: replay fails closed before any new container.
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Len(t, h.sb.getRunSpecs(), 1)
}

func TestGatedBashMutationAfterApprovalFails(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	base := gatedBashRequest(h, "", "curl -s https://example.com/a", 10)
	are := h.requireApproval(base)
	h.approve(are.ApprovalID)

	mutations := []ExecuteRequest{
		gatedBashRequest(h, are.ApprovalID, "curl -s https://example.com/b", 10),
		gatedBashRequest(h, are.ApprovalID, "curl -s https://example.com/a", 11),
		gatedBashRequest(h, are.ApprovalID, "curl -s https://example.com/a > /work/out/x", 10),
		// Mutations that also fail Gate (scope/parse) on the approved resume
		// path must still report ErrApprovalInvalid, not a generic denial.
		gatedBashRequest(h, are.ApprovalID, "curl -s https://evil.test/", 10),
		gatedBashRequest(h, are.ApprovalID, "bash -c id", 10),
	}
	scopeChanged := gatedBashRequest(h, are.ApprovalID, "curl -s https://example.com/a", 10)
	scopeChanged.ScopeRules = append(scopeChanged.ScopeRules, domain.ScopeRule{
		ID: "rule-extra", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", CreatedAt: h.clock.Now(),
	})
	mutations = append(mutations, scopeChanged)
	for i, req := range mutations {
		_, err := h.ex.Execute(h.ctx, req)
		require.Errorf(t, err, "mutation %d must fail", i)
		require.ErrorIs(t, err, ErrApprovalInvalid, "mutation %d", i)
	}
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
}

func TestGatedBashSecretRejectionNoLeak(t *testing.T) {
	const sentinel = "OPERATOR_SECRET_SENTINEL"
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	for _, cmd := range []string{
		"curl -H 'Authorization: Bearer " + sentinel + "' https://example.com",
		"curl 'https://example.com/?token=" + sentinel + "'",
		"LC_ALL=" + sentinel + " curl https://example.com",
	} {
		_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", cmd, 10))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.NotContains(t, err.Error(), sentinel)
	}
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)
	approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	runID := testRunID
	events, err := h.records.ListEvents(h.ctx, &runID, 0, 100)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, sentinel)
	}
}

func TestGatedBashOfflineX509UsesOfflineNetwork(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	art := seedGatedBashRunAndArtifact(t, h, []byte("cert-data"))
	cmd := "openssl x509 -in /work/input/cert.pem -noout -subject"
	req := gatedBashRequestWithInput(h, "", cmd, 10, art.ID, "cert.pem")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-x509", ExitCode: 0})
	_, err := h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, are.ApprovalID, cmd, 10, art.ID, "cert.pem"))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Offline)
	require.False(t, specs[0].Gateway)
	require.Equal(t, "rt-offline-eng-1", specs[0].NetworkName)
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	require.Contains(t, specs[0].ReadOnlyFiles, "/work/plan.json")
	require.Equal(t, []byte("cert-data"), specs[0].ReadOnlyFiles["/work/input/cert.pem"])
	var plan argvgate.Plan
	require.NoError(t, json.Unmarshal(specs[0].ReadOnlyFiles["/work/plan.json"], &plan))
	require.NotNil(t, plan.InputArtifact)
	require.Equal(t, art.ID, plan.InputArtifact.ID)
	require.Equal(t, "cert.pem", plan.InputArtifact.Name)
	require.Equal(t, art.SHA256, plan.InputArtifact.SHA256)
	require.Equal(t, art.Size, plan.InputArtifact.Size)
}

func TestGatedBashGatewayPlanWired(t *testing.T) {
	h, guard, audit, _ := setupGatewayHarness(t)
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	injectGatedBashManifest(h, gatedBashTestManifest("gateway"))
	cmd := "openssl s_client -connect 10.20.30.40:8080 -brief"
	req := gatedBashRequest(h, "", cmd, 10)
	are := h.requireApproval(req)
	require.Contains(t, are.Approval.ProposedActionJSON, `"l3_policy"`)
	require.Contains(t, are.Approval.ProposedActionJSON, `"argv_gate_plan_sha256"`)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw", ExitCode: 0, Stdout: []byte("handshake")})
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, cmd, 10))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.True(t, spec.Gateway)
	require.False(t, spec.Offline)
	require.Equal(t, "rt-l3-eng-1", spec.NetworkName)
	require.Equal(t, argvgate.RunnerPath, spec.Cmd[0])
	require.Equal(t, argvgate.PlanPath, spec.Cmd[1])
	require.True(t, strings.HasPrefix(spec.Cmd[2], "sha256:"))
	require.Contains(t, spec.ReadOnlyFiles, "/work/plan.json")
	require.NotEmpty(t, guard.getSnapshots())
	snapshot := guard.getSnapshots()[0]
	netPolicy, ok := snapshot.Engagements[testEngagementID]
	require.True(t, ok)
	require.NotEmpty(t, netPolicy.Allow)
	require.Equal(t, "10.20.30.40", netPolicy.Allow[0].IP)
	require.Equal(t, "8080", netPolicy.Allow[0].Port)
	require.Equal(t, "tcp", netPolicy.Allow[0].Protocol)
	require.NotEmpty(t, audit.getSinceCalls())
}

func TestGatedBashCriticalRuleRequiresApproval(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	reg, err := argvgate.NewRegistry(argvgate.Rule{
		Name:        "probe",
		Paths:       []string{"/usr/bin/probe"},
		NetworkMode: argvgate.NetworkNone,
		MaxArgs:     8,
		Validate: func(argv []string, env []argvgate.EnvAssignment) (argvgate.ValidatedCommand, error) {
			if err := argvgate.ValidateEnv(env); err != nil {
				return argvgate.ValidatedCommand{}, err
			}
			return argvgate.ValidatedCommand{Name: "probe", Argv: argv, Targets: []string{}, NetworkMode: argvgate.NetworkOffline}, nil
		},
		ExtractTargets:   func(argv []string) ([]string, error) { return []string{}, nil },
		Risk:             string(argvgate.RiskCritical),
		ApprovalClass:    "recon",
		RequiresApproval: true,
		OutputParser:     "text",
		RedirectAllowed: func(r argvgate.Redirect) (argvgate.SafeRedirect, error) {
			return argvgate.SafeRedirectFor(r)
		},
	})
	require.NoError(t, err)
	h.ex.ArgvGateRegistry = reg
	are := h.requireApproval(gatedBashRequest(h, "", "probe x", 10))
	require.Equal(t, "critical", are.Approval.Risk)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-crit", ExitCode: 0})
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, "probe x", 10))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Offline)
}

func TestGatedBashMultiTargetV2PolicyDenied(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	h.policy.CampaignRulesJSON = `[{"id":"deny-b","action_class":"recon","scope_constraint":"b.example","decision":"deny"}]`
	h.ex.PolicyV2Enabled = func(domain.Engagement, toolcatalog.Manifest) bool { return true }
	h.scopeRules = append(h.scopeRules,
		domain.ScopeRule{ID: "rule-a", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "a.example", CreatedAt: h.clock.Now()},
		domain.ScopeRule{ID: "rule-b", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "b.example", CreatedAt: h.clock.Now()},
	)
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://a.example; curl -s https://b.example", 10))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "deny-b")
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)
	approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, approvals)
}

func TestGatedBashSequenceCapsActionsOnce(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	caps := &fakeCapChecker{}
	h.ex.Caps = caps
	h.scopeRules = append(h.scopeRules,
		domain.ScopeRule{ID: "rule-a", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "a.example", CreatedAt: h.clock.Now()},
		domain.ScopeRule{ID: "rule-b", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "b.example", CreatedAt: h.clock.Now()},
	)
	command := "curl -s https://a.example; curl -s https://b.example"
	are := h.requireApproval(gatedBashRequest(h, "", command, 10))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-seq", ExitCode: 0})
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.NoError(t, err)
	byMetric := map[string]int{}
	for _, inc := range caps.getIncrements() {
		byMetric[inc.metric] += inc.delta
	}
	require.Equal(t, 1, byMetric[domain.CapMetricActions])
	require.Equal(t, 2, byMetric[domain.CapMetricHosts])
	require.Equal(t, 0, byMetric[domain.CapMetricAccounts])
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Contains(t, specs[0].ReadOnlyFiles, "/work/plan.json")
}

func TestDeriveTargetHostSupportsStringSlices(t *testing.T) {
	require.Equal(t, "a.example", deriveTargetHost(map[string]any{"targets": []string{"a.example", "b.example"}}))
	require.Equal(t, "c.example", deriveTargetHost(map[string]any{"targets": []any{"c.example", "d.example"}}))
	require.Equal(t, "first.example", deriveTargetHost(map[string]any{
		"target": "first.example", "targets": []string{"second.example"},
	}))
}

func TestGatedBashCredentialRuleFailsClosed(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	reg, err := argvgate.NewRegistry(argvgate.Rule{
		Name:               "probe",
		Paths:              []string{"/usr/bin/probe"},
		NetworkMode:        argvgate.NetworkNone,
		RequiresCredential: true,
		MaxArgs:            8,
		Validate: func(argv []string, env []argvgate.EnvAssignment) (argvgate.ValidatedCommand, error) {
			return argvgate.ValidatedCommand{Name: "probe", Argv: argv, Targets: []string{}, NetworkMode: argvgate.NetworkOffline}, nil
		},
		ExtractTargets:   func(argv []string) ([]string, error) { return []string{}, nil },
		Risk:             string(argvgate.RiskMedium),
		ApprovalClass:    "recon",
		RequiresApproval: true,
		OutputParser:     "text",
		RedirectAllowed: func(r argvgate.Redirect) (argvgate.SafeRedirect, error) {
			return argvgate.SafeRedirectFor(r)
		},
	})
	require.NoError(t, err)
	h.ex.ArgvGateRegistry = reg
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, "", "probe {{PWNIX_CRED_USER}}", 10))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "credential-requiring rules are not supported")
	require.Empty(t, h.sb.getRunSpecs())
	approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, approvals)
}

func TestGatedBashNilDependenciesFailClosed(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, gatedBashTestManifest("proxy"))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	h.ex.Sandbox = nil
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://example.com", 10))
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrApprovalInvalid))
	require.Empty(t, h.sb.getRunSpecs())
}

func TestGatedBashRealManifestApprovalAndStaging(t *testing.T) {
	h := newHarness(t)
	m, ok := toolcatalog.Get(argvgate.ToolName)
	require.True(t, ok, "embedded gated_bash manifest must exist")
	require.NoError(t, toolcatalog.Validate(m))

	// Policy excludes gated_bash (pack-only and empty) -> default deny.
	for _, allowed := range [][]string{nil, {"web-mvp"}} {
		h.policy.AllowedPacksTools = allowed
		_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://example.com", 10))
		require.ErrorIs(t, err, ErrDenied)
		require.Empty(t, h.sb.getRunSpecs())
	}
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)

	// Explicitly allowing gated_bash requires approval and stages the plan.
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	command := "curl -s https://example.com/path > /work/out/body.txt"
	are := h.requireApproval(gatedBashRequest(h, "", command, 10))
	require.Equal(t, "medium", are.Approval.Risk)
	require.Contains(t, are.Approval.ProposedActionJSON, `"argv_gate_plan_sha256"`)
	require.Empty(t, h.sb.getRunSpecs())

	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-real", ExitCode: 0, Stdout: []byte("ok\n")})
	res, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, "pwnix-sandbox-web:local", spec.Image)
	require.Equal(t, argvgate.RunnerPath, spec.Cmd[0])
	require.Equal(t, argvgate.PlanPath, spec.Cmd[1])
	require.True(t, strings.HasPrefix(spec.Cmd[2], "sha256:"))
	require.Contains(t, spec.ReadOnlyFiles, argvgate.PlanPath)
	require.Contains(t, spec.OptionalCollectFiles, "/work/out/body.txt")
	require.NotContains(t, spec.CollectFiles, "/work/out/body.txt")
	planBytes := spec.ReadOnlyFiles[argvgate.PlanPath]
	require.Equal(t, strings.TrimPrefix(spec.Cmd[2], "sha256:"), argvgate.SHA256Hex(planBytes))
	var plan argvgate.Plan
	require.NoError(t, json.Unmarshal(planBytes, &plan))
	require.Equal(t, argvgate.PlanSchemaVersion, plan.SchemaVersion)
	require.Equal(t, argvgate.NetworkProxy, plan.NetworkMode)
	require.Equal(t, 10, plan.TimeoutSeconds)
	require.NotContains(t, string(planBytes), "proxy-secret")
	require.NotContains(t, string(planBytes), "OPERATOR_SECRET_SENTINEL")

	// Replay of the consumed approval fails closed.
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Len(t, h.sb.getRunSpecs(), 1)

	// Default timeout uses the real manifest's timeout_max_s (120s).
	curlOnly := "curl -s https://example.com"
	are2 := h.requireApproval(gatedBashRequest(h, "", curlOnly, 0))
	h.approve(are2.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-real-2", ExitCode: 0})
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, are2.ApprovalID, curlOnly, 0))
	require.NoError(t, err)
	specs = h.sb.getRunSpecs()
	require.Len(t, specs, 2)
	require.Equal(t, 122*time.Second, specs[1].Timeout)
}
