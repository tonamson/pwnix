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
		// Production: bounded per-role caps.
		{agents.RoleExploit, false, 22},
		{agents.RoleVerifier, false, 22},
		{agents.RoleRecon, false, 28},
		{agents.RoleAnalyst, false, 10},
		// Trusted lab: effectively uncapped per node (clamped to the lab ceiling
		// at the worker; loop guards still stop a stuck node).
		{agents.RoleExploit, true, workerLabNodeIterations},
		{agents.RoleRecon, true, workerLabNodeIterations},
		{agents.RoleAnalyst, true, workerLabNodeIterations},
	}
	for _, c := range cases {
		if got := workerMaxIterationsForRole(c.role, c.trustedLab); got != c.want {
			t.Errorf("role=%s lab=%v: want %d, got %d", c.role, c.trustedLab, c.want, got)
		}
	}
	// Production caps must stay under the production cross-resume ceiling (40).
	for _, role := range []string{agents.RoleExploit, agents.RoleVerifier, agents.RoleRecon, agents.RoleAnalyst} {
		if got := workerMaxIterationsForRole(role, false); got >= 40 {
			t.Errorf("prod role=%s cap %d must be < 40", role, got)
		}
	}
}
