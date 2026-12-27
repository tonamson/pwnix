package owasplab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase2BaselineAndMap(t *testing.T) {
	path := os.Getenv("PWNIX_OWASP_BASELINE")
	if path == "" {
		path = filepath.Join("..", "..", "docs", "superpowers", "reports", "2026-12-27-owasp-phase2-baseline.md")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read baseline %s: %v", path, err)
	}
	for _, section := range []string{"Lab assets", "Map status deltas", "Tool catalog", "U4 report/PoC", "V3 campaign gates", "U7 capture/export", "ATEC contract", "Gap register", "Deviations"} {
		if !strings.Contains(string(b), section) {
			t.Errorf("baseline missing %q", section)
		}
	}
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	// Canonical map and docs copy must remain byte-identical.
	docsCopy, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "owasp-top10-lab.map.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(docsCopy) != string(Data()) {
		t.Fatal("docs/guides/owasp-top10-lab.map.json differs from canonical internal/owasplab/labmap.json")
	}
	// No tool proven present in the actual manifest catalog may remain planned.
	manifests, err := filepath.Glob(filepath.Join("..", "toolcatalog", "manifests", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, p := range manifests {
		present[strings.TrimSuffix(filepath.Base(p), ".json")] = true
	}
	for _, c := range Categories() {
		for _, tr := range c.PlannedTools {
			if present[tr.Name] {
				t.Errorf("%s planned tool %q is present in toolcatalog/manifests and must be marked existing", c.ID, tr.Name)
			}
		}
		for _, tr := range c.ExistingTools {
			if strings.HasPrefix(tr.Source, "internal/") {
				if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(tr.Source))); err != nil {
					t.Errorf("%s existing tool %q source %q missing: %v", c.ID, tr.Name, tr.Source, err)
				}
			}
		}
	}
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "owasp-top10-lab.md"))
	if err != nil {
		t.Fatal(err)
	}
	gs := string(guide)
	for _, want := range []string{"SecretClassOperator", "SecretClassTargetEvidence", "SecretClassLabSeed", "WrongSecrets", "Juice Shop", "WebGoat"} {
		if !strings.Contains(gs, want) {
			t.Errorf("guide missing required ATEC/lab proof language %q", want)
		}
	}
	lower := strings.ToLower(gs)
	if strings.Contains(lower, "scrub target secrets") || strings.Contains(lower, "blanket redaction") {
		t.Error("guide must not contain blanket target-secret scrub wording")
	}
}
