package engine

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM9AttackCoverageRegistryE2E(t *testing.T) {
	require.NoError(t, EnsureInternalToolsRegistered())
	require.NoError(t, EnsureInternalToolsRegistered())
	names := []string{
		"session_collect", "stage_data", "exfil_stage", "exfil_c2_send",
		"defense_impairment", "impact_simulate", "coverage_validate",
		"phishing_simulate", "remote_access_check", "supply_chain_simulate",
	}
	seen := map[string]int{}
	for _, spec := range ListInternalTools("") {
		seen[spec.Name]++
	}
	for _, name := range names {
		require.Equal(t, 1, seen[name], "M9 tool %s must appear exactly once", name)
	}
	for _, role := range []string{"exploit", "verifier"} {
		listed := ListInternalTools(role)
		require.NotEmpty(t, listed)
	}
}

func TestM9TargetSmoke(t *testing.T) {
	if os.Getenv("PWNIX_M9_TARGET_SMOKE") != "1" {
		t.Skip("SKIP: PWNIX_M9_TARGET_SMOKE not set; operator-assigned target not configured")
	}
	t.Skip("SKIP: live assigned-target M9 smoke requires an operator-configured assigned target fixture")
}

func TestM9PurpleTargetSmoke(t *testing.T) {
	if os.Getenv("PWNIX_M9_TARGET_PURPLE") != "1" {
		t.Skip("SKIP: PWNIX_M9_TARGET_PURPLE not set; purple assigned target not configured")
	}
	t.Skip("SKIP: live purple detection smoke requires an operator-configured assigned target fixture")
}
