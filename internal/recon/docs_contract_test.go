package recon_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestReconDocsContract pins the recon pack documentation: docs/guides/recon-pack.md
// must exist and cover the required subjects, the cross-link docs must reference
// it, and no doc may leak a secret.
func TestReconDocsContract(t *testing.T) {
	root := repoRoot(t)
	doc := mustRead(t, filepath.Join(root, "docs", "guides", "recon-pack.md"))

	// Section headings.
	for _, h := range []string{
		"## 1. Tool matrix",
		"## 2. Pinned images",
		"## 3. Argv",
		"## 4. Gateway",
		"## 5. OSINT providers",
		"## 6. Planner",
		"## 7. Harness runbooks",
		"## 8. Non-goals",
		"## 9. Troubleshooting",
	} {
		if !strings.Contains(doc, h) {
			t.Errorf("recon-pack.md missing heading %q", h)
		}
	}

	// Tool names.
	for _, tool := range []string{
		"subfinder", "dnsx", "httpx", "katana", "gau", "ffuf", "nuclei",
		"sqlmap", "dns_axfr", "pcap_analyze", "osint_lookup",
	} {
		if !strings.Contains(doc, tool) {
			t.Errorf("recon-pack.md missing tool %q", tool)
		}
	}

	// Documented skip + license notes.
	for _, needle := range []string{
		"cve_bin_scan",
		"sqlmapproject/sqlmap GPL-2.0",
		"bind-tools", "MPL-2.0",
		"wireshark/tshark GPL-2.0-or-later",
	} {
		if !strings.Contains(doc, needle) {
			t.Errorf("recon-pack.md missing license/skip note %q", needle)
		}
	}

	// OSINT kinds + cache/BaseURL + both policy paths.
	for _, needle := range []string{
		"crtsh", "urlscan", "shodan", "censys", "securitytrails",
		"Cached", "Stale", "BaseURL",
		"policy.Evaluate", "policy.EvaluateToolV2",
		"api_id:api_secret",
	} {
		if !strings.Contains(doc, needle) {
			t.Errorf("recon-pack.md missing OSINT detail %q", needle)
		}
	}

	// Forbidden sqlmap flags.
	for _, needle := range []string{"--os-", "--dump", "--tamper", "--eval"} {
		if !strings.Contains(doc, needle) {
			t.Errorf("recon-pack.md missing forbidden sqlmap flag %q", needle)
		}
	}

	// Gateway segment / multi-target fail-closed reasons.
	for _, needle := range []string{"gateway_segment_required", "multi_target_gateway_unsupported", "PrepareGatewayTargets"} {
		if !strings.Contains(doc, needle) {
			t.Errorf("recon-pack.md missing gateway note %q", needle)
		}
	}

	// All post-U6 worker roles incl. U5 roles + inventory init.
	for _, role := range []string{
		"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst",
		"code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier",
	} {
		if !strings.Contains(doc, role) {
			t.Errorf("recon-pack.md missing worker role %q", role)
		}
	}
	for _, needle := range []string{"EnsureInternalToolsRegistered", "toolInventoryForPlanner", "ValidatePlanTools", "run_playbook"} {
		if !strings.Contains(doc, needle) {
			t.Errorf("recon-pack.md missing planner-sync note %q", needle)
		}
	}

	// Non-goals terms.
	for _, needle := range []string{"K8s", "Entra", "mobile", "embeddings", "vision", "live packet capture", "raw SYN"} {
		if !strings.Contains(doc, needle) {
			t.Errorf("recon-pack.md missing non-goal %q", needle)
		}
	}

	// Harness commands.
	for _, cmd := range []string{"scripts/race-tests.sh", "scripts/ci-docker.sh", "scripts/recon-pack-eval.sh"} {
		if !strings.Contains(doc, cmd) {
			t.Errorf("recon-pack.md missing command %q", cmd)
		}
	}

	// Cross-link docs reference recon-pack.
	for _, rel := range []string{
		"docs/guides/cve-research.md",
		"docs/guides/operator-runbook.md",
		"docs/guides/digest-pinning.md",
		"docs/guides/tool-packs.md",
		"README.md",
		"docs/research/tool-library-approval-matrix.md",
		"docs/research/redteam-tool-inventory.md",
	} {
		data := mustRead(t, filepath.Join(root, filepath.FromSlash(rel)))
		if !strings.Contains(data, "recon-pack") {
			t.Errorf("%s does not cross-link recon-pack", rel)
		}
	}

	// No secret sentinels in the recon doc.
	secret := regexp.MustCompile(`(?i)(sentinel-secret|api_key=|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)`)
	if m := secret.FindString(doc); m != "" {
		t.Errorf("recon-pack.md contains secret-like pattern %q", m)
	}
}
