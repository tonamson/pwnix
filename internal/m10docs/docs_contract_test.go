package m10docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	noLabLine = "M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target."
	icsLine   = "ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented."
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	return root
}

func TestM10DocsContracts(t *testing.T) {
	root := repoRoot(t)
	guides := []string{
		"docs/guides/platform-expansion.md", "docs/guides/identity-platform.md",
		"docs/guides/k8s-platform.md", "docs/guides/endpoint-platform.md",
	}
	for _, rel := range guides {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err, rel)
		text := string(raw)
		require.Contains(t, text, noLabLine, rel)
		require.Contains(t, text, icsLine, rel)
	}
	// Identity and Kubernetes guides document assigned_sandbox and target fields.
	for _, rel := range []string{"docs/guides/identity-platform.md", "docs/guides/k8s-platform.md"} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err)
		text := string(raw)
		require.Contains(t, text, "assigned_sandbox")
		require.Contains(t, text, "credential_ref")
		require.Contains(t, text, "assigned_by")
		require.Contains(t, text, "authorization_note")
	}
	k8s, err := os.ReadFile(filepath.Join(root, "docs/guides/k8s-platform.md"))
	require.NoError(t, err)
	for _, field := range []string{"endpoint", "allowed_hosts", "cluster_fingerprint", "namespace_allowlist", "label_allowlist"} {
		require.Contains(t, string(k8s), field)
	}
	id, err := os.ReadFile(filepath.Join(root, "docs/guides/identity-platform.md"))
	require.NoError(t, err)
	for _, field := range []string{"provider_kind", "tenant_id", "allowed_hosts"} {
		require.Contains(t, string(id), field)
	}

	// M9 attack-coverage guide must link M10 cross-link, keep M9 skip line and
	// no longer list platform packs as future candidates.
	ac, err := os.ReadFile(filepath.Join(root, "docs/guides/attack-coverage.md"))
	require.NoError(t, err)
	acText := string(ac)
	require.Contains(t, acText, "attack-coverage-platforms.md")
	require.Contains(t, acText, "m365_collection")
	require.Contains(t, acText, noLabLine)
	require.Contains(t, acText, icsLine)
	require.NotContains(t, acText, "Future candidates: M365/Entra, Kubernetes, Linux/macOS packs.")
}

func TestM10NoICSOrIoT(t *testing.T) {
	root := repoRoot(t)
	forbidden := []string{"openplc", "conpot", "modbus", "bacnet", "iot_scan", "att&ck for ics"}
	files := []string{
		filepath.Join(root, "docs/guides/platform-expansion.md"),
		filepath.Join(root, "docs/guides/identity-platform.md"),
		filepath.Join(root, "docs/guides/k8s-platform.md"),
		filepath.Join(root, "docs/guides/endpoint-platform.md"),
		filepath.Join(root, "docs/guides/mobile-platform.md"),
		filepath.Join(root, "docs/guides/attack-coverage-platforms.md"),
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			lower := strings.ToLower(line)
			for _, tok := range forbidden {
				if strings.Contains(lower, tok) {
					require.Contains(t, line, icsLine, "forbidden ICS/IoT token %q in %s line: %s", tok, file, line)
				}
			}
		}
	}
}

func TestM10NoLabMode(t *testing.T) {
	root := repoRoot(t)
	forbidden := []string{"lab profile", "mock tenant", "local cluster", "emulator lab", "script reference", "lab-isolated", "lab-cloud"}
	files := []string{
		filepath.Join(root, "docs/guides/platform-expansion.md"),
		filepath.Join(root, "docs/guides/identity-platform.md"),
		filepath.Join(root, "docs/guides/k8s-platform.md"),
		filepath.Join(root, "docs/guides/endpoint-platform.md"),
		filepath.Join(root, "docs/guides/mobile-platform.md"),
		filepath.Join(root, "docs/guides/attack-coverage-platforms.md"),
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		require.Contains(t, string(raw), noLabLine, file)
		for _, line := range strings.Split(string(raw), "\n") {
			lower := strings.ToLower(line)
			for _, tok := range forbidden {
				if strings.Contains(lower, tok) {
					require.Contains(t, line, noLabLine, "forbidden lab token %q in %s line: %s", tok, file, line)
				}
			}
		}
	}
}

func TestM10AcceptanceReportSections(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "docs/superpowers/reports/2026-12-26-pwnix-m10-platform-acceptance.md"))
	require.NoError(t, err)
	report := string(raw)
	for _, section := range []string{"## Commands", "## Results", "## Skips", "## Assigned sandbox", "## Permanent non-goals", "## Limitations"} {
		require.Contains(t, report, section)
	}
	require.NotContains(t, strings.ToUpper(report), "TBD")
	require.Contains(t, report, "runner")
	require.Contains(t, report, "SKIP")
}
