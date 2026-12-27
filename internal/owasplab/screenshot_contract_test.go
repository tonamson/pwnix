package owasplab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScreenshotScriptAndSpecAreRealStackOnly(t *testing.T) {
	root := repoRootForOWASPTest(t)
	script, err := os.ReadFile(filepath.Join(root, "scripts", "owasp-lab-screenshots.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(script)
	for _, bad := range []string{"set -x", "echo \"$TOKEN", "PWNIX_TOKEN="} {
		if strings.Contains(s, bad) {
			t.Fatalf("screenshot script must not contain %q", bad)
		}
	}
	for _, want := range []string{"PWNIX_OWASP_ACCEPTANCE=1", "PWNIX_API_URL=http://rtd:8787", "PWNIX_TOKEN_FILE=/data/auth.token", "web-e2e"} {
		if !strings.Contains(s, want) {
			t.Errorf("screenshot script missing %q", want)
		}
	}
	spec, err := os.ReadFile(filepath.Join(root, "web", "tests", "browser", "owasp-phase2.spec.ts"))
	if err != nil {
		t.Fatal(err)
	}
	sp := string(spec)
	if !strings.Contains(sp, "PWNIX_OWASP_ACCEPTANCE") || !strings.Contains(sp, "addInitScript") || !strings.Contains(sp, "localStorage.setItem('rt_token'") {
		t.Fatal("spec must be gated and use localStorage rt_token init script")
	}
	if strings.Contains(sp, "page.route(") {
		t.Fatal("live acceptance spec must not mock API routes")
	}
}
