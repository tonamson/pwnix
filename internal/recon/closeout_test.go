package recon_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestM8AcceptanceReportExistsAndHonest pins the M8 acceptance report: exactly
// one dated report exists, it carries every required section with truthful
// evidence, contains no placeholder markers or secrets, records the
// deterministic and guarded live evaluation status/skip reasons, and is linked
// from docs/guides/recon-pack.md.
func TestM8AcceptanceReportExistsAndHonest(t *testing.T) {
	root := repoRoot(t)
	matches, err := filepath.Glob(filepath.Join(root, "docs", "superpowers", "reports", "*-pwnix-m8-recon-acceptance.md"))
	if err != nil {
		t.Fatalf("glob acceptance reports: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly one *-pwnix-m8-recon-acceptance.md report, found %d: %v", len(matches), matches)
	}
	reportPath := matches[0]
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	report := string(raw)

	// Required sections.
	for _, section := range []string{
		"Environment",
		"Commands & Results",
		"Image Pins & Skips",
		"Recon Pack Tool/Skip Summary",
		"OSINT",
		"Planner Sync",
		"Race Results",
		"CI Script Result",
		"Evaluation Metrics",
		"Non-Goals/Limitations",
		"Sign-off",
	} {
		if !strings.Contains(report, section) {
			t.Errorf("acceptance report missing required section %q", section)
		}
	}

	// Evaluation metrics evidence lines.
	for _, needle := range []string{
		"endpoints", "info", "tech", "false positives", "approval", "scope",
		"rate", "cleanup", "tokens", "cost_note", "status", "skip_reason",
		"deterministic", "PWNIX_LAB_WEB", "SKIP",
	} {
		if !strings.Contains(strings.ToLower(report), strings.ToLower(needle)) {
			t.Errorf("acceptance report missing evaluation/status evidence %q", needle)
		}
	}

	// No unresolved placeholder markers or prose question marks.
	placeholder := regexp.MustCompile(`(?i)\b(TODO|TBD|FIXME|PLACEHOLDER|UNIMPLEMENTED|XXX)\b|\?`)
	if m := placeholder.FindString(report); m != "" {
		t.Errorf("acceptance report contains unresolved placeholder/question mark %q", m)
	}

	// No secret-like sentinels.
	secret := regexp.MustCompile(`(?i)(sentinel-secret|sk-live-|api_key=|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY|AKIA[0-9A-Z]{16})`)
	if m := secret.FindString(report); m != "" {
		t.Errorf("acceptance report contains secret-like pattern %q", m)
	}

	// docs/guides/recon-pack.md must link the report.
	doc := mustRead(t, filepath.Join(root, "docs", "guides", "recon-pack.md"))
	base := filepath.Base(reportPath)
	if !strings.Contains(doc, base) {
		t.Errorf("docs/guides/recon-pack.md must link acceptance report %s", base)
	}
}
