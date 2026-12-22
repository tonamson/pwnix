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

func integrationRealManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	m, ok := toolcatalog.Get(argvgate.ToolName)
	require.True(t, ok, "embedded gated_bash manifest must exist")
	require.NoError(t, toolcatalog.Validate(m))
	return m
}

func ensureGatedBashRun(t *testing.T, h *harness) {
	t.Helper()
	if _, err := h.records.GetRun(h.ctx, testRunID); err == nil {
		return
	}
	require.NoError(t, h.records.CreateRun(h.ctx, domain.Run{
		ID:               testRunID,
		EngagementID:     testEngagementID,
		Goal:             "gated_bash test run",
		Origin:           "test",
		Status:           domain.RunRunning,
		ModelRoutingJSON: "{}",
		CreatedAt:        h.clock.Now(),
	}))
}

func seedGatedBashRunAndArtifact(t *testing.T, h *harness, data []byte) *domain.Artifact {
	t.Helper()
	ensureGatedBashRun(t, h)
	art, err := h.art.Put(h.ctx, testRunID, "agent:gated_bash_test", domain.ArtifactGenerated, "application/x-pem-file", data)
	require.NoError(t, err)
	return art
}

func TestGatedBashIntegrationEndToEndRealManifest(t *testing.T) {
	const sentinel = "OPERATOR_SECRET_SENTINEL"
	h := newHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	caps := &fakeCapChecker{}
	h.ex.Caps = caps

	command := "curl -s https://example.com/path > /work/out/body.txt"
	req := gatedBashRequest(h, "", command, 10)
	are := h.requireApproval(req)
	require.NotNil(t, are)
	require.Equal(t, "medium", are.Approval.Risk)
	require.Contains(t, are.Approval.Description, argvgate.ToolName)
	require.NotEmpty(t, are.Approval.InvocationHash)
	require.NotContains(t, are.Approval.ProposedActionJSON, "proxy-secret")
	require.NotContains(t, are.Approval.ProposedActionJSON, sentinel)

	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(are.Approval.ProposedActionJSON), &proposed))
	planHash, ok := proposed["argv_gate_plan_sha256"].(string)
	require.True(t, ok)
	require.Len(t, planHash, 64)
	planObj, ok := proposed["argv_gate_plan"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(argvgate.PlanSchemaVersion), planObj["schema_version"])
	require.Equal(t, argvgate.ToolName, planObj["tool"])

	inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, inv.Status)
	var storedArgs map[string]any
	require.NoError(t, json.Unmarshal([]byte(inv.ArgsJSON), &storedArgs))
	require.Equal(t, command, storedArgs["command"])
	require.Equal(t, float64(10), storedArgs["timeout_s"])
	require.Equal(t, []string{argvgate.RunnerPath, argvgate.PlanPath, "sha256:" + planHash}, mustDecodeStrings(t, inv.NormalizedArgvJSON))
	require.Contains(t, inv.ScopeCheckJSON, `"allowed":true`)
	require.NotContains(t, inv.ArgsJSON, "proxy-secret")
	require.NotContains(t, inv.NormalizedArgvJSON, "proxy-secret")
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	require.GreaterOrEqual(t, caps.getCheckCalls(), 1)
	require.Empty(t, caps.getIncrements())

	h.approve(are.ApprovalID)
	// The fake sandbox echoes the proxy secret in stdout; the executor must
	// redact it from result output, artifacts, events, and stored records.
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-int-1",
		ExitCode:    0,
		Stdout:      []byte("body-ok proxy-secret-eng-1\n"),
		Stderr:      []byte("warn proxy-secret-eng-1\n"),
		Duration:    15 * time.Millisecond,
	})
	res, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, "cid-int-1", res.Invocation.ContainerID)
	require.NotContains(t, res.Output, "proxy-secret-eng-1")

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, "pwnix-sandbox-web:local", spec.Image)
	require.Equal(t, "rt-eng-eng-1", spec.NetworkName)
	require.Equal(t, []string{argvgate.RunnerPath, argvgate.PlanPath, "sha256:" + planHash}, spec.Cmd)
	require.Equal(t, 12*time.Second, spec.Timeout)
	require.Equal(t, int64(262144), spec.MaxOutputBytes)
	require.False(t, spec.Gateway)
	require.False(t, spec.Offline)
	require.Contains(t, spec.OptionalCollectFiles, "/work/out/body.txt")
	require.NotContains(t, spec.CollectFiles, "/work/out/body.txt")
	stagedPlan, ok := spec.ReadOnlyFiles[argvgate.PlanPath]
	require.True(t, ok)
	require.Equal(t, planHash, argvgate.SHA256Hex(stagedPlan))
	var staged argvgate.Plan
	require.NoError(t, json.Unmarshal(stagedPlan, &staged))
	require.Equal(t, argvgate.PlanSchemaVersion, staged.SchemaVersion)
	require.Equal(t, argvgate.NetworkProxy, staged.NetworkMode)
	require.Equal(t, 10, staged.TimeoutSeconds)
	require.Equal(t, []string{"https://example.com/path"}, staged.Targets)
	require.NotContains(t, string(stagedPlan), "proxy-secret")
	require.NotContains(t, string(stagedPlan), sentinel)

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

	byMetric := map[string]int{}
	for _, inc := range caps.getIncrements() {
		byMetric[inc.metric] += inc.delta
	}
	require.Equal(t, 1, byMetric[domain.CapMetricActions])
	require.Equal(t, 1, byMetric[domain.CapMetricHosts])

	// Persisted invocation/approval/artifact/event records must be redacted.
	storedInv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
	require.NoError(t, err)
	require.NotContains(t, storedInv.ArgsJSON, "proxy-secret")
	require.NotContains(t, storedInv.NormalizedArgvJSON, "proxy-secret")
	require.NotContains(t, storedInv.ScopeCheckJSON, "proxy-secret")
	require.NotContains(t, storedInv.ContainerID, "proxy-secret")
	storedApproval, err := h.records.GetApproval(h.ctx, are.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, storedApproval.ProposedActionJSON, "proxy-secret")
	require.NotContains(t, storedApproval.Description, "proxy-secret")
	if storedInv.StdoutArtifactID != "" {
		data, _, err := h.art.Read(h.ctx, storedInv.StdoutArtifactID, 0)
		require.NoError(t, err)
		require.NotContains(t, string(data), "proxy-secret-eng-1")
	}
	if storedInv.StderrArtifactID != "" {
		data, _, err := h.art.Read(h.ctx, storedInv.StderrArtifactID, 0)
		require.NoError(t, err)
		require.NotContains(t, string(data), "proxy-secret-eng-1")
	}
	runID := testRunID
	events, err := h.records.ListEvents(h.ctx, &runID, 0, 200)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "proxy-secret-eng-1")
	}

	// Single-use approval: replay fails closed before any new sandbox call.
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Len(t, h.sb.getRunSpecs(), 1)
}

func mustDecodeStrings(t *testing.T, raw string) []string {
	t.Helper()
	var out []string
	require.NoError(t, json.Unmarshal([]byte(raw), &out))
	return out
}

func TestGatedBashIntegrationDenyPathsAndSentinel(t *testing.T) {
	const sentinel = "OPERATOR_SECRET_SENTINEL"
	denyCases := []struct {
		name       string
		policy     []string
		command    string
		wantScope  bool
		wantSecret bool
	}{
		{"default deny empty policy", nil, "curl -s https://example.com", false, false},
		{"pack only policy", []string{"web-mvp"}, "curl -s https://example.com", false, false},
		{"out of scope target", []string{argvgate.ToolName}, "curl -s https://evil.test/", true, false},
		{"secret header", []string{argvgate.ToolName}, "curl -H 'Authorization: Bearer " + sentinel + "' https://example.com", false, true},
		{"secret env", []string{argvgate.ToolName}, "LC_ALL=" + sentinel + " curl https://example.com", false, true},
		{"shell injection", []string{argvgate.ToolName}, "curl -s https://example.com; id", false, false},
		{"command substitution", []string{argvgate.ToolName}, "curl https://example.com/$(id)", false, false},
		{"destructive", []string{argvgate.ToolName}, "curl -s https://example.com; rm -rf /", false, false},
		{"unsafe redirect", []string{argvgate.ToolName}, "curl -s https://example.com > /etc/passwd", false, false},
		{"pipeline denied", []string{argvgate.ToolName}, "curl -s https://example.com | openssl x509 -noout", false, false},
	}
	for _, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			injectGatedBashManifest(h, integrationRealManifest(t))
			h.policy.AllowedPacksTools = tc.policy
			_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", tc.command, 10))
			require.Error(t, err)
			if tc.wantScope {
				require.ErrorIs(t, err, ErrScopeDenied)
			} else {
				require.ErrorIs(t, err, ErrDenied)
			}
			if tc.wantSecret {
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
			events, err := h.records.ListEvents(h.ctx, &runID, 0, 200)
			require.NoError(t, err)
			for _, ev := range events {
				require.NotContains(t, ev.PayloadJSON, sentinel)
			}
		})
	}
}

func TestGatedBashIntegrationApprovalExpiryAndMutation(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	command := "curl -s https://example.com/a"
	are := h.requireApproval(gatedBashRequest(h, "", command, 10))
	h.approve(are.ApprovalID)

	// Mutations after approval fail closed before any sandbox call.
	for i, req := range []ExecuteRequest{
		gatedBashRequest(h, are.ApprovalID, "curl -s https://example.com/b", 10),
		gatedBashRequest(h, are.ApprovalID, command, 11),
		gatedBashRequest(h, are.ApprovalID, "curl -s https://example.com/a > /work/out/x", 10),
		gatedBashRequest(h, are.ApprovalID, "curl -s https://evil.test/", 10),
		gatedBashRequest(h, are.ApprovalID, "bash -c id", 10),
	} {
		_, err := h.ex.Execute(h.ctx, req)
		require.Errorf(t, err, "mutation %d must fail", i)
		require.ErrorIs(t, err, ErrApprovalInvalid, "mutation %d", i)
	}
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())

	// Expired approval fails closed as ErrApprovalInvalid.
	h.clock.Advance(ApprovalTTL + time.Second)
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, command, 10))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Empty(t, h.sb.getRunSpecs())
}

func TestGatedBashIntegrationRealManifestGatewayAndOffline(t *testing.T) {
	h, guard, audit, _ := setupGatewayHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}

	cmd := "openssl s_client -connect 10.20.30.40:8080 -brief"
	are := h.requireApproval(gatedBashRequest(h, "", cmd, 10))
	require.Contains(t, are.Approval.ProposedActionJSON, `"l3_policy"`)
	require.Contains(t, are.Approval.ProposedActionJSON, `"argv_gate_plan_sha256"`)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-int-gw", ExitCode: 0, Stdout: []byte("handshake")})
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
	require.Contains(t, spec.ReadOnlyFiles, argvgate.PlanPath)
	var plan argvgate.Plan
	require.NoError(t, json.Unmarshal(spec.ReadOnlyFiles[argvgate.PlanPath], &plan))
	require.Equal(t, argvgate.NetworkGateway, plan.NetworkMode)
	require.NotNil(t, plan.Gateway)
	require.Equal(t, "10.20.30.40", plan.Gateway.Target)
	require.Equal(t, []int{8080}, plan.Gateway.Ports)
	require.Equal(t, []string{"tcp"}, plan.Gateway.Protocols)
	require.NotEmpty(t, guard.getSnapshots())
	snapshot := guard.getSnapshots()[0]
	netPolicy, ok := snapshot.Engagements[testEngagementID]
	require.True(t, ok)
	require.NotEmpty(t, netPolicy.Allow)
	require.Equal(t, "10.20.30.40", netPolicy.Allow[0].IP)
	require.Equal(t, "8080", netPolicy.Allow[0].Port)
	require.Equal(t, "tcp", netPolicy.Allow[0].Protocol)
	require.NotEmpty(t, audit.getSinceCalls())

	// Offline openssl x509 under the same gateway-compatible manifest with a
	// run-owned input artifact staged read-only at /work/input/<name>.
	h2 := newHarness(t)
	injectGatedBashManifest(h2, integrationRealManifest(t))
	h2.policy.AllowedPacksTools = []string{argvgate.ToolName}
	certData := []byte("cert-data-x509")
	art2 := seedGatedBashRunAndArtifact(t, h2, certData)
	x509 := "openssl x509 -in /work/input/cert.pem -noout -subject"
	req2 := gatedBashRequestWithInput(h2, "", x509, 10, art2.ID, "cert.pem")
	are2 := h2.requireApproval(req2)
	h2.approve(are2.ApprovalID)
	h2.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-int-x509", ExitCode: 0, Stdout: []byte("subject=CN=test")})
	_, err = h2.ex.Execute(h2.ctx, gatedBashRequestWithInput(h2, are2.ApprovalID, x509, 10, art2.ID, "cert.pem"))
	require.NoError(t, err)
	specs2 := h2.sb.getRunSpecs()
	require.Len(t, specs2, 1)
	require.True(t, specs2[0].Offline)
	require.False(t, specs2[0].Gateway)
	require.Equal(t, "rt-offline-eng-1", specs2[0].NetworkName)
	require.Empty(t, h2.sb.getNetworkCalls())
	require.Empty(t, h2.guard.getSnapshots())
	require.Contains(t, specs2[0].ReadOnlyFiles, argvgate.PlanPath)
	require.Equal(t, certData, specs2[0].ReadOnlyFiles["/work/input/cert.pem"])
	var plan2 argvgate.Plan
	require.NoError(t, json.Unmarshal(specs2[0].ReadOnlyFiles[argvgate.PlanPath], &plan2))
	require.Equal(t, argvgate.NetworkOffline, plan2.NetworkMode)
	require.NotNil(t, plan2.InputArtifact)
	require.Equal(t, art2.ID, plan2.InputArtifact.ID)
	require.Equal(t, "cert.pem", plan2.InputArtifact.Name)
	require.Equal(t, art2.SHA256, plan2.InputArtifact.SHA256)
	require.Equal(t, art2.Size, plan2.InputArtifact.Size)
}

func TestGatedBashIntegrationMixedProxyGatewayRejected(t *testing.T) {
	h, guard, _, _ := setupGatewayHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	h.scopeRules = append(h.scopeRules, domain.ScopeRule{
		ID: "rule-domain", EngagementID: testEngagementID, Type: domain.ScopeDomain, Value: "example.com", CreatedAt: h.clock.Now(),
	})
	for _, cmd := range []string{
		"curl -s https://example.com; openssl s_client -connect 10.20.30.40:8080 -brief",
		"openssl s_client -connect 10.20.30.40:8080 -brief; curl -s https://example.com",
	} {
		_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", cmd, 10))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrDenied)
		require.Contains(t, err.Error(), "mixed proxy and gateway")
	}
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, guard.getSnapshots())
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs)
	approvals, err := h.records.ListApprovals(h.ctx, "", testEngagementID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	// Valid single-mode sequences remain supported (gateway s_client pair).
	sclientSeq := "openssl s_client -connect 10.20.30.40:8080 -brief; openssl s_client -connect 10.20.30.40:8080 -brief"
	are := h.requireApproval(gatedBashRequest(h, "", sclientSeq, 10))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-gw-seq", ExitCode: 0})
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, sclientSeq, 10))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.True(t, specs[0].Gateway)

	// Valid single-mode proxy sequence remains supported.
	h2 := newHarness(t)
	injectGatedBashManifest(h2, integrationRealManifest(t))
	h2.policy.AllowedPacksTools = []string{argvgate.ToolName}
	curlSeq := "curl -s https://example.com; curl -s https://example.com"
	are2 := h2.requireApproval(gatedBashRequest(h2, "", curlSeq, 10))
	h2.approve(are2.ApprovalID)
	h2.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-proxy-seq", ExitCode: 0})
	_, err = h2.ex.Execute(h2.ctx, gatedBashRequest(h2, are2.ApprovalID, curlSeq, 10))
	require.NoError(t, err)
	specs2 := h2.sb.getRunSpecs()
	require.Len(t, specs2, 1)
	require.False(t, specs2[0].Gateway)
	require.False(t, specs2[0].Offline)
}

func TestGatedBashIntegrationShortCircuitOptionalCollect(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	cmd := "curl -s https://example.com || curl -s https://example.com > /work/out/body.txt"

	// First command succeeds, second redirect target is never created: absent
	// optional collect must not fail the invocation.
	are := h.requireApproval(gatedBashRequest(h, "", cmd, 10))
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-short", ExitCode: 0})
	res, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are.ApprovalID, cmd, 10))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Contains(t, specs[0].OptionalCollectFiles, "/work/out/body.txt")
	require.NotContains(t, specs[0].CollectFiles, "/work/out/body.txt")

	// When the redirect file is created, optional collect still returns it and
	// it is attached as an artifact.
	are2 := h.requireApproval(gatedBashRequest(h, "", cmd, 10))
	h.approve(are2.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-present",
		ExitCode:    0,
		CollectedFiles: []sandbox.CollectedFile{
			{Path: "/work/out/body.txt", Data: []byte("body-data")},
		},
	})
	res2, err := h.ex.Execute(h.ctx, gatedBashRequest(h, are2.ApprovalID, cmd, 10))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res2.Invocation.Status)
	specs = h.sb.getRunSpecs()
	require.Len(t, specs, 2)
	require.Contains(t, specs[1].OptionalCollectFiles, "/work/out/body.txt")
	require.NotContains(t, specs[1].CollectFiles, "/work/out/body.txt")
	var found bool
	for _, art := range res2.Artifacts {
		if strings.Contains(art.Provenance, "body.txt") {
			found = true
			data, _, readErr := h.art.Read(h.ctx, art.ID, 0)
			require.NoError(t, readErr)
			require.Equal(t, []byte("body-data"), data)
		}
	}
	require.True(t, found, "collected redirect artifact missing")
}

func TestGatedBashIntegrationInputArtifactStagingAndOwnership(t *testing.T) {
	const certSentinel = "CERT_BYTES_SENTINEL_ABC"
	h := newHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	certData := []byte("-----BEGIN CERTIFICATE-----\n" + certSentinel + "\n-----END CERTIFICATE-----\n")
	art := seedGatedBashRunAndArtifact(t, h, certData)
	cmd := "openssl x509 -in /work/input/cert.pem -noout -subject"
	req := gatedBashRequestWithInput(h, "", cmd, 10, art.ID, "cert.pem")
	are := h.requireApproval(req)
	require.Contains(t, are.Approval.ProposedActionJSON, art.ID)
	require.Contains(t, are.Approval.ProposedActionJSON, art.SHA256)
	require.NotContains(t, are.Approval.ProposedActionJSON, certSentinel)
	require.NotContains(t, are.Approval.ProposedActionJSON, "BEGIN CERTIFICATE")
	require.Empty(t, h.sb.getRunSpecs())
	h.approve(are.ApprovalID)

	// Changing the artifact (new id/hash) after approval fails closed as
	// ErrApprovalInvalid before any sandbox call.
	art2 := seedGatedBashRunAndArtifact(t, h, []byte("different-certificate"))
	_, err := h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, are.ApprovalID, cmd, 10, art2.ID, "cert.pem"))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Empty(t, h.sb.getRunSpecs())

	// Original approved artifact stages read-only at /work/input/<safe-name>.
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-cert", ExitCode: 0, Stdout: []byte("subject=CN=test")})
	res, err := h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, are.ApprovalID, cmd, 10, art.ID, "cert.pem"))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, certData, spec.ReadOnlyFiles["/work/input/cert.pem"])
	planBytes := spec.ReadOnlyFiles[argvgate.PlanPath]
	var plan argvgate.Plan
	require.NoError(t, json.Unmarshal(planBytes, &plan))
	require.NotNil(t, plan.InputArtifact)
	require.Equal(t, art.ID, plan.InputArtifact.ID)
	require.Equal(t, "cert.pem", plan.InputArtifact.Name)
	require.Equal(t, art.SHA256, plan.InputArtifact.SHA256)
	require.Equal(t, art.Size, plan.InputArtifact.Size)
	require.NotContains(t, string(planBytes), certSentinel)
	require.Contains(t, res.Invocation.ArgsJSON, art.ID)
	require.Contains(t, res.Invocation.ArgsJSON, `"input_name":"cert.pem"`)
	runID := testRunID
	events, err := h.records.ListEvents(h.ctx, &runID, 0, 200)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, certSentinel)
	}
	storedApproval, err := h.records.GetApproval(h.ctx, are.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, storedApproval.ProposedActionJSON, certSentinel)

	// x509 path/name mismatch and missing staging args fail before approval.
	mismatchCmd := "openssl x509 -in /work/input/other.pem -noout -subject"
	_, err = h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, "", mismatchCmd, 10, art.ID, "cert.pem"))
	require.ErrorIs(t, err, ErrDenied)
	_, err = h.ex.Execute(h.ctx, gatedBashRequest(h, "", cmd, 10))
	require.ErrorIs(t, err, ErrDenied)
	_, err = h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, "", cmd, 10, art.ID, "../cert.pem"))
	require.Error(t, err)
	require.Len(t, h.sb.getRunSpecs(), 1, "rejected input staging must not start another sandbox run")

	// Ownership: artifact must belong to the current run and the run must
	// belong to the current engagement.
	require.NoError(t, h.records.CreateRun(h.ctx, domain.Run{
		ID: "other-run", EngagementID: testEngagementID, Goal: "other", Origin: "test",
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: h.clock.Now(),
	}))
	otherRunArt, err := h.art.Put(h.ctx, "other-run", "agent:test", domain.ArtifactGenerated, "application/x-pem-file", certData)
	require.NoError(t, err)
	_, err = h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, "", cmd, 10, otherRunArt.ID, "cert.pem"))
	require.ErrorIs(t, err, ErrDenied)

	otherEng := h.engagement
	otherEng.ID = "eng-other"
	require.NoError(t, h.records.CreateEngagement(h.ctx, otherEng))
	require.NoError(t, h.records.CreateRun(h.ctx, domain.Run{
		ID: "other-eng-run", EngagementID: "eng-other", Goal: "other", Origin: "test",
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: h.clock.Now(),
	}))
	otherEngArt, err := h.art.Put(h.ctx, "other-eng-run", "agent:test", domain.ArtifactGenerated, "application/x-pem-file", certData)
	require.NoError(t, err)
	_, err = h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, "", cmd, 10, otherEngArt.ID, "cert.pem"))
	require.ErrorIs(t, err, ErrDenied)

	// Oversized artifacts fail closed (> 1 MiB).
	bigArt := seedGatedBashRunAndArtifact(t, h, make([]byte, maxGatedBashInputArtifactBytes+1))
	_, err = h.ex.Execute(h.ctx, gatedBashRequestWithInput(h, "", cmd, 10, bigArt.ID, "cert.pem"))
	require.ErrorIs(t, err, ErrDenied)
	require.Len(t, h.sb.getRunSpecs(), 1)
}

func TestGatedBashIntegrationErrorsStayClassified(t *testing.T) {
	h := newHarness(t)
	injectGatedBashManifest(h, integrationRealManifest(t))
	h.policy.AllowedPacksTools = []string{argvgate.ToolName}
	_, err := h.ex.Execute(h.ctx, gatedBashRequest(h, "", "curl -s https://evil.test/", 10))
	require.True(t, errors.Is(err, ErrScopeDenied))
	require.False(t, errors.Is(err, ErrApprovalInvalid))
}
