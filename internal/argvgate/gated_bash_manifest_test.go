package argvgate

import (
	"errors"
	"strings"
	"testing"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

func realGatedBashManifest(t *testing.T) toolcatalog.Manifest {
	t.Helper()
	m, ok := toolcatalog.Get(ToolName)
	if !ok {
		t.Fatalf("embedded gated_bash manifest missing")
	}
	return m
}

func realManifestContext(t *testing.T, allowed []string) GateContext {
	t.Helper()
	ctx := gateTestContext("gateway")
	ctx.Manifest = realGatedBashManifest(t)
	ctx.Policy.AllowedPacksTools = allowed
	return ctx
}

func TestGateRealManifestDefaultDenyByPolicy(t *testing.T) {
	command := "curl -s https://example.com/path"
	for _, allowed := range [][]string{nil, {}, {"web-mvp"}, {"http_fetch", "nmap_scan"}} {
		ctx := realManifestContext(t, allowed)
		_, err := Gate(ctx, command, map[string]any{"command": command})
		if err == nil {
			t.Fatalf("allowed=%v: Gate succeeded, want default-deny", allowed)
		}
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("allowed=%v: error %v is not ErrDenied", allowed, err)
		}
	}
}

func TestGateRealManifestAllowedApprovalAndNetworkModes(t *testing.T) {
	ctx := realManifestContext(t, []string{ToolName})

	// curl uses the proxy rule under the gateway-compatible manifest.
	curlCmd := "curl -s https://example.com/path"
	res := gateOK(t, ctx, curlCmd, map[string]any{"command": curlCmd, "timeout_s": 10})
	if res.EffectiveNetworkMode != NetworkProxy || !res.RequiresApproval || res.Risk != string(RiskMedium) {
		t.Fatalf("curl gate result = mode %q approval %v risk %q", res.EffectiveNetworkMode, res.RequiresApproval, res.Risk)
	}
	if res.EffectiveImage != "pwnix-sandbox-web:local" || res.Plan.TimeoutSeconds != 10 {
		t.Fatalf("curl image/timeout = %q/%d", res.EffectiveImage, res.Plan.TimeoutSeconds)
	}
	if len(res.RunnerArgv()) != 3 || res.RunnerArgv()[0] != RunnerPath || res.RunnerArgv()[1] != PlanPath {
		t.Fatalf("runner argv = %v", res.RunnerArgv())
	}

	// Default timeout comes from the real manifest (120s max).
	res = gateOK(t, ctx, curlCmd, map[string]any{"command": curlCmd})
	if res.Plan.TimeoutSeconds != 120 {
		t.Fatalf("default timeout = %d, want 120", res.Plan.TimeoutSeconds)
	}

	// openssl x509 is offline and does not require the L3 gateway.
	x509Cmd := "openssl x509 -in /work/input/cert.pem -noout -subject"
	x509Ctx := gateWithInputArtifact(ctx)
	res = gateOK(t, x509Ctx, x509Cmd, gateInputArgs(x509Cmd))
	if res.EffectiveNetworkMode != NetworkOffline {
		t.Fatalf("x509 network mode = %q, want offline", res.EffectiveNetworkMode)
	}
	if res.Plan.InputArtifact == nil || res.Plan.InputArtifact.ID != "art_cert1" || res.Plan.InputArtifact.Name != "cert.pem" {
		t.Fatalf("x509 plan input artifact = %#v", res.Plan.InputArtifact)
	}
	// x509 without a matching staged input artifact fails closed.
	if _, gerr := Gate(ctx, x509Cmd, map[string]any{"command": x509Cmd}); gerr == nil || !errors.Is(gerr, ErrDenied) {
		t.Fatalf("x509 without input artifact error = %v, want denied", gerr)
	}

	// openssl s_client requires the gateway policy switch.
	sclientCmd := "openssl s_client -connect 10.20.30.40:8080 -brief"
	ctx.ScopeRules = append(ctx.ScopeRules, domain.ScopeRule{
		ID: "rule-ip-2", EngagementID: "eng-1", Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080", CreatedAt: ctx.Now,
	})
	_, err := Gate(ctx, sclientCmd, map[string]any{"command": sclientCmd})
	if err == nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("gateway s_client without L3 switch error = %v, want denied", err)
	}
	ctx.Policy.L3GatewayEnabled = true
	res = gateOK(t, ctx, sclientCmd, map[string]any{"command": sclientCmd})
	if res.EffectiveNetworkMode != NetworkGateway || res.GatewayTarget != "10.20.30.40" {
		t.Fatalf("s_client gate result mode=%q target=%q", res.EffectiveNetworkMode, res.GatewayTarget)
	}

	// Mixed proxy+gateway sequences are rejected before approval/container:
	// a proxy segment would otherwise run on the gateway network without the
	// validated egress proxy environment.
	for _, mixed := range []string{
		"curl -s https://example.com; openssl s_client -connect 10.20.30.40:8080 -brief",
		"openssl s_client -connect 10.20.30.40:8080 -brief; curl -s https://example.com",
	} {
		_, gerr := Gate(ctx, mixed, map[string]any{"command": mixed})
		if gerr == nil || !errors.Is(gerr, ErrDenied) {
			t.Fatalf("mixed proxy+gateway %q error = %v, want denied", mixed, gerr)
		}
		if !strings.Contains(gerr.Error(), "mixed proxy and gateway") {
			t.Fatalf("mixed proxy+gateway error = %v, want mixed-mode reason", gerr)
		}
	}
	// Single-mode sequences remain valid.
	sclientSeq := "openssl s_client -connect 10.20.30.40:8080 -brief; openssl s_client -connect 10.20.30.40:8080 -brief"
	res = gateOK(t, ctx, sclientSeq, map[string]any{"command": sclientSeq})
	if res.EffectiveNetworkMode != NetworkGateway {
		t.Fatalf("s_client sequence mode = %q, want gateway", res.EffectiveNetworkMode)
	}
	curlSeq := "curl -s https://example.com; curl -s https://example.com"
	res = gateOK(t, ctx, curlSeq, map[string]any{"command": curlSeq})
	if res.EffectiveNetworkMode != NetworkProxy {
		t.Fatalf("curl sequence mode = %q, want proxy", res.EffectiveNetworkMode)
	}

	// timeout_s above the manifest maximum is rejected.
	_, err = Gate(ctx, curlCmd, map[string]any{"command": curlCmd, "timeout_s": 121})
	if err == nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("timeout_s 121 error = %v, want denied", err)
	}
}
