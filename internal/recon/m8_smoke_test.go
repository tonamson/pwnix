package recon_test

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

// TestM8LabSmoke is the guarded real-lab smoke for the M8 recon pack. It is
// skipped unless PWNIX_M8_LAB_SMOKE=1. When enabled it refuses any target
// outside the private lab segment (default 172.31.240.10:3000), verifies the
// lazy recon images are registered, checks lab reachability, and runs a bounded
// policy/approval/scope preflight for httpx, nuclei, ffuf and sqlmap against the
// lab target only. It never contacts an external host and never creates tool
// containers. If the target/environment is unreachable it fails clearly with
// m8_lab_target_unreachable so the wrapper script reports BLOCKED, never PASS.
func TestM8LabSmoke(t *testing.T) {
	if os.Getenv("PWNIX_M8_LAB_SMOKE") != "1" {
		t.Skip("SKIP: PWNIX_M8_LAB_SMOKE=1 not set; guarded M8 lab smoke requires dind + private lab Juice Shop at 172.31.240.10:3000")
	}
	target := strings.TrimSpace(os.Getenv("PWNIX_M8_LAB_TARGET"))
	if target == "" {
		target = "172.31.240.10:3000"
	}
	host, _, err := net.SplitHostPort(target)
	require.NoError(t, err, "PWNIX_M8_LAB_TARGET must be host:port")
	if host != "172.31.240.10" && !strings.HasPrefix(host, "172.31.240.") {
		t.Fatalf("m8_lab_target_out_of_lab: refusing non-private-lab target %q (only private lab 172.31.240.0/24 is allowed)", target)
	}

	// Lazy recon images must be registered (built lazily or documented skip).
	for _, img := range []string{
		"pwnix-tools-web:local", "pwnix-tools-web-gpl:local", "pwnix-tools-pcap:local",
	} {
		if _, ok := sandbox.LookupToolImage(img); !ok {
			t.Fatalf("m8_lab_image_unregistered: %s", img)
		}
	}

	conn, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		t.Fatalf("m8_lab_target_unreachable: %v (lab target %s)", err, target)
	}
	_ = conn.Close()

	rules := []domain.ScopeRule{{
		ID: "m8-lab-target", EngagementID: "m8-lab",
		Type: domain.ScopeIP, Value: host, Ports: "3000", Note: "private lab Juice Shop",
	}}
	matcher, err := scope.Compile(rules)
	require.NoError(t, err)
	labURL := "http://" + target + "/"
	require.True(t, matcher.CheckURL(labURL).Allowed, "lab target must be in scope")
	require.False(t, matcher.CheckURL("https://example.com/").Allowed, "external host must be denied by lab scope")

	now := time.Now().UTC()
	eng := domain.Engagement{
		ID: "m8-lab", Name: "M8 lab smoke", Client: "Lab", ContractRef: "LAB",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	pol := domain.EngagementPolicy{
		EngagementID: "m8-lab", ApprovalMode: domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"subfinder"}, AllowedPacksTools: []string{"web-mvp", "recon-ext"},
		MaxRatePerMin: 30, UpdatedAt: now,
	}

	probes := []struct {
		tool string
		args map[string]any
	}{
		{"httpx", map[string]any{"targets": []any{"http://" + target + "/"}}},
		{"ffuf", map[string]any{"url_template": "http://" + target + "/FUZZ", "wordlist_id": "dir-small"}},
		{"nuclei", map[string]any{"targets": []any{"http://" + target + "/"}, "template_group_ids": []any{"takeover"}}},
		{"sqlmap", map[string]any{"url": "http://" + target + "/rest/products/search?q=1"}},
	}
	for _, probe := range probes {
		manifest, ok := toolcatalog.Get(probe.tool)
		require.True(t, ok, "missing manifest %s", probe.tool)
		raw, err := json.Marshal(probe.args)
		require.NoError(t, err)
		argv, err := manifest.BuildArgs(raw)
		require.NoError(t, err)
		for _, token := range argv {
			require.NotContains(t, token, "example.com", "%s argv must only reference the lab target", probe.tool)
		}
		argsObj, err := manifest.ValidateArgs(raw)
		require.NoError(t, err)
		effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
		require.NoError(t, err)
		meta := policy.ToolMeta{
			Name: manifest.Name, Risk: effective.Risk, Pack: manifest.Pack,
			RequiresApproval: effective.RequiresApproval, Class: policy.ToolClass(effective.Class),
			NetworkMode: effective.NetworkMode, ApprovalClass: effective.ApprovalClass,
			ActionKey: effective.ActionKey,
		}
		decision := policy.Evaluate(eng, pol, meta, now)
		require.Equal(t, policy.DecisionRequireApproval, decision.Kind,
			"%s against the lab target must still require approval under risk_based policy", probe.tool)
	}
	t.Logf("m8 lab smoke preflight passed: lab target %s reachable; httpx/nuclei/ffuf/sqlmap require approval; external hosts denied; no tool containers created", target)
}

// TestM8LabSmokeScriptContract pins the guarded smoke wrapper: Docker-only,
// non-destructive, explicit SKIP when PWNIX_M8_LAB_SMOKE is unset, live run via
// gotool + TestM8LabSmoke, and no host toolchain commands.
func TestM8LabSmokeScriptContract(t *testing.T) {
	root := repoRoot(t)
	rel := filepath.Join("scripts", "m8-lab-smoke.sh")
	info, err := os.Stat(filepath.Join(root, rel))
	require.NoError(t, err, "missing scripts/m8-lab-smoke.sh")
	require.NotZero(t, info.Mode()&0o111, "scripts/m8-lab-smoke.sh must be executable")
	script := mustRead(t, filepath.Join(root, rel))

	for _, needle := range []string{
		"set -euo pipefail",
		"COMPOSE_PROJECT_NAME",
		"PWNIX_M8_LAB_SMOKE",
		"TestM8LabSmoke",
		"docker compose",
		"gotool",
		"172.31.240.10:3000",
		"SKIP: PWNIX_M8_LAB_SMOKE not set",
		"pwnix-tools-web:local",
		"pwnix-tools-web-gpl:local",
		"pwnix-tools-pcap:local",
	} {
		if !strings.Contains(script, needle) {
			t.Errorf("scripts/m8-lab-smoke.sh missing %q", needle)
		}
	}
	if strings.Contains(script, "docker compose down") {
		t.Error("scripts/m8-lab-smoke.sh must never tear down compose stacks")
	}
	// The script must not invoke host go/node/npm; the only go test line must
	// be a continuation of the docker compose gotool invocation.
	hostTool := regexp.MustCompile(`^\s*(go|node|npm)\s+`)
	lines := strings.Split(script, "\n")
	for i, line := range lines {
		if !hostTool.MatchString(line) {
			continue
		}
		prev := ""
		if i > 0 {
			prev = strings.TrimRight(lines[i-1], " \t")
		}
		if !strings.HasSuffix(lines[i-1], "\\") || !strings.Contains(prev, "gotool") {
			t.Errorf("scripts/m8-lab-smoke.sh must not run host toolchain commands: %q", strings.TrimSpace(line))
		}
	}
	// Docs must reference the smoke script and acceptance report.
	doc := mustRead(t, filepath.Join(root, "docs", "guides", "recon-pack.md"))
	if !strings.Contains(doc, "scripts/m8-lab-smoke.sh") {
		t.Error("docs/guides/recon-pack.md must document scripts/m8-lab-smoke.sh")
	}
}
