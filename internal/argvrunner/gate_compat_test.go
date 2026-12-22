package argvrunner

import (
	"testing"
	"time"

	"pwnix/internal/argvgate"
	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

// TestRunnerAcceptsCanonicalArgvgatePlan guards the wire-format contract
// between internal/argvgate canonical plan JSON and the runner's strict plan
// schema/validation.
func TestRunnerAcceptsCanonicalArgvgatePlan(t *testing.T) {
	manifest, ok := toolcatalog.Get(argvgate.ToolName)
	if !ok {
		t.Fatalf("embedded gated_bash manifest missing")
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	baseCtx := argvgate.GateContext{
		Engagement: domain.Engagement{
			ID: "eng-runner-compat", Name: "compat", Client: "test",
			Status:    domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour),
			ValidTo:   now.Add(time.Hour),
		},
		Policy: domain.EngagementPolicy{
			EngagementID:      "eng-runner-compat",
			ApprovalMode:      domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{argvgate.ToolName},
			L3GatewayEnabled:  true,
			UpdatedAt:         now,
		},
		ScopeRules: []domain.ScopeRule{
			{ID: "r-domain", EngagementID: "eng-runner-compat", Type: domain.ScopeDomain, Value: "example.com", CreatedAt: now},
			{ID: "r-ip", EngagementID: "eng-runner-compat", Type: domain.ScopeIP, Value: "10.20.30.40", Ports: "8080", CreatedAt: now},
		},
		Manifest: manifest,
		Now:      now,
	}
	cases := []struct {
		name    string
		command string
		input   bool
	}{
		{"simple proxy curl redirect", "curl -s https://example.com/path > /work/out/body.txt", false},
		{"sequence curl env", "LC_ALL=C curl -s https://example.com; curl -s https://example.com", false},
		{"offline x509", "openssl x509 -in /work/input/cert.pem -noout -subject", true},
		{"gateway s_client", "openssl s_client -connect 10.20.30.40:8080 -brief", false},
	}
	certData := []byte("test-certificate")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := baseCtx
			args := map[string]any{"command": tc.command, "timeout_s": 10}
			if tc.input {
				ctx.InputArtifact = &argvgate.InputArtifact{
					ID:     "art_cert1",
					Name:   "cert.pem",
					SHA256: argvgate.SHA256Hex(certData),
					Size:   int64(len(certData)),
				}
				args["input_artifact_id"] = "art_cert1"
				args["input_name"] = "cert.pem"
			}
			res, err := argvgate.Gate(ctx, tc.command, args)
			if err != nil {
				t.Fatalf("Gate(%q): %v", tc.command, err)
			}
			p, err := parsePlan(res.CanonicalJSON)
			if err != nil {
				t.Fatalf("runner parsePlan rejected canonical argvgate plan: %v", err)
			}
			if err := validatePlan(p, fixedPathDirs, defaultAllowedCommands); err != nil {
				t.Fatalf("runner validatePlan rejected canonical argvgate plan: %v", err)
			}
		})
	}
}
