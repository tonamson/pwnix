package argvgate

import (
	"errors"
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
	res = gateOK(t, ctx, x509Cmd, map[string]any{"command": x509Cmd})
	if res.EffectiveNetworkMode != NetworkOffline {
		t.Fatalf("x509 network mode = %q, want offline", res.EffectiveNetworkMode)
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

	// timeout_s above the manifest maximum is rejected.
	_, err = Gate(ctx, curlCmd, map[string]any{"command": curlCmd, "timeout_s": 121})
	if err == nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("timeout_s 121 error = %v, want denied", err)
	}
}
