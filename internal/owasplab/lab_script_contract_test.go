package owasplab

import (
	"os"
	"strings"
	"testing"
)

func TestOWASPLabVerifyContract(t *testing.T) {
	b, err := os.ReadFile("../../scripts/owasp-lab-verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"set -euo pipefail", "COMPOSE_PROJECT_NAME", "lab-owasp10", "owasp-lab.sh up", "smoke", "down"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(s, "docker compose down -v") || strings.Contains(s, "set -x") {
		t.Fatal("unsafe global cleanup/trace")
	}
}
