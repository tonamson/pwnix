package ops

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// resolveBaselineReportPath resolves a relative PWNIX_BASELINE_REPORT against
// the repository root. go test executes each package test binary with its
// working directory set to the package source directory, so a repo-relative
// path from the documented command would otherwise be resolved under
// internal/ops.
func resolveBaselineReportPath(t *testing.T, path string) string {
	t.Helper()
	if filepath.IsAbs(path) {
		return path
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, path)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return path
		}
		dir = parent
	}
}

func TestBaselineReportCoversContracts(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("PWNIX_BASELINE_REPORT"))
	if path == "" {
		t.Fatal("PWNIX_BASELINE_REPORT is required (docs/superpowers/reports/<date>-production-hardening-baseline.md)")
	}
	path = resolveBaselineReportPath(t, path)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read baseline report %q: %v", path, err)
	}
	text := string(b)
	for _, section := range []string{
		"Planning HEAD", "U6 contracts", "Actual interfaces", "Migration list",
		"ATEC baseline", "Evidence classification", "Gap register", "Deviations",
	} {
		if !strings.Contains(text, section) {
			t.Errorf("baseline report missing section %q", section)
		}
		heading := regexp.MustCompile(`(?m)^#{2,3} .*` + regexp.QuoteMeta(section) + `.*$`)
		if !heading.MatchString(text) {
			t.Errorf("baseline report has no markdown heading for section %q", section)
		}
	}
}
