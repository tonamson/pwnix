package ops

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// moduleRoot walks up from the test's working directory (the package source
// directory under go test) to the Go module root.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %q", dir)
		}
		dir = parent
	}
}

// resolveBaselineReportPath selects the baseline report file. A non-empty
// PWNIX_BASELINE_REPORT overrides the default; a relative override resolves
// against the module root. When the env var is empty it locates the
// deterministic latest docs/superpowers/reports/*-production-hardening-baseline.md
// match (failing if none exist).
func resolveBaselineReportPath(raw string) (string, error) {
	root, err := moduleRoot()
	if err != nil {
		return "", err
	}
	if path := strings.TrimSpace(raw); path != "" {
		if filepath.IsAbs(path) {
			return path, nil
		}
		return filepath.Join(root, path), nil
	}
	matches, err := filepath.Glob(filepath.Join(root, "docs", "superpowers", "reports", "*-production-hardening-baseline.md"))
	if err != nil {
		return "", fmt.Errorf("glob baseline reports: %w", err)
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no baseline report found matching docs/superpowers/reports/*-production-hardening-baseline.md; set PWNIX_BASELINE_REPORT")
	}
	sort.Strings(matches)
	return matches[len(matches)-1], nil
}

func loadBaselineReport(raw string) (string, error) {
	path, err := resolveBaselineReportPath(raw)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read baseline report %q: %w", path, err)
	}
	return string(b), nil
}

func TestBaselineReportCoversContracts(t *testing.T) {
	text, err := loadBaselineReport(os.Getenv("PWNIX_BASELINE_REPORT"))
	if err != nil {
		t.Fatal(err)
	}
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

func TestBaselineReportPathResolution(t *testing.T) {
	t.Run("default when env unset", func(t *testing.T) {
		path, err := resolveBaselineReportPath("")
		if err != nil {
			t.Fatalf("resolve default baseline report: %v", err)
		}
		if !strings.HasSuffix(filepath.ToSlash(path), "docs/superpowers/reports/2026-12-24-production-hardening-baseline.md") {
			t.Fatalf("unexpected default baseline report path %q", path)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("default baseline report not readable: %v", err)
		}
	})

	t.Run("env override works", func(t *testing.T) {
		t.Setenv("PWNIX_BASELINE_REPORT", "docs/superpowers/reports/2026-12-24-production-hardening-baseline.md")
		path, err := resolveBaselineReportPath(os.Getenv("PWNIX_BASELINE_REPORT"))
		if err != nil {
			t.Fatalf("resolve env baseline report: %v", err)
		}
		if !strings.HasSuffix(filepath.ToSlash(path), "docs/superpowers/reports/2026-12-24-production-hardening-baseline.md") {
			t.Fatalf("unexpected env baseline report path %q", path)
		}
		text, err := loadBaselineReport(os.Getenv("PWNIX_BASELINE_REPORT"))
		if err != nil {
			t.Fatalf("load env baseline report: %v", err)
		}
		if !strings.Contains(text, "U6 contracts") {
			t.Fatal("env baseline report missing expected contract section")
		}
	})

	t.Run("explicit nonexistent env fails", func(t *testing.T) {
		t.Setenv("PWNIX_BASELINE_REPORT", "docs/superpowers/reports/does-not-exist-production-hardening-baseline.md")
		if _, err := loadBaselineReport(os.Getenv("PWNIX_BASELINE_REPORT")); err == nil {
			t.Fatal("expected explicit nonexistent env baseline report path to fail")
		}
	})
}
