package engine

import (
	"testing"

	"pwnix/internal/agents"
)

func TestWorkerMaxIterationsForRole(t *testing.T) {
	cases := []struct {
		role       string
		trustedLab bool
		want       int
	}{
		{agents.RoleExploit, false, 22},
		{agents.RoleExploit, true, 34},
		{agents.RoleVerifier, true, 34},
		{agents.RoleRecon, false, 28},
		{agents.RoleRecon, true, 34},
		{agents.RoleAnalyst, false, 10},
		{agents.RoleAnalyst, true, 14},
	}
	for _, c := range cases {
		if got := workerMaxIterationsForRole(c.role, c.trustedLab); got != c.want {
			t.Errorf("role=%s lab=%v: want %d, got %d", c.role, c.trustedLab, c.want, got)
		}
		// Must stay under the cross-resume ceiling so the total budget governs.
		if got := workerMaxIterationsForRole(c.role, c.trustedLab); got >= 40 {
			t.Errorf("role=%s lab=%v: cap %d must be < maxWorkerTotalIterations 40", c.role, c.trustedLab, got)
		}
	}
}
