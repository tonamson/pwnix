package owasplab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcceptanceScriptNoGlobalDown(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRootForOWASPTest(t), "scripts", "owasp-lab-acceptance.sh"))
	if err != nil {
		t.Fatalf("read acceptance script: %v", err)
	}
	s := string(raw)
	for _, unsafe := range []string{"compose down -v", "set -x"} {
		if strings.Contains(s, unsafe) {
			t.Fatalf("acceptance script must not contain %q", unsafe)
		}
	}
	for _, want := range []string{
		"--quick", "--full", "--app", "--category", "--require-live",
		"--include-target-evidence", "--screenshots", "--json",
		"-timeout", "PWNIX_OWASP_PHASE_TIMEOUT",
		"trap cleanup EXIT", "owasp-lab.sh down", "COMPOSE_PROJECT_NAME", "owasp-lab-verify.sh",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("acceptance script missing %q", want)
		}
	}
}

func repoRootForOWASPTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := wd
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("repo root not found")
	return ""
}
