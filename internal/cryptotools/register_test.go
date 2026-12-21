package cryptotools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/engine"
)

func TestToolRoleRipple(t *testing.T) {
	require.NoError(t, EnsureRegistered())

	allCrypto := map[string]bool{
		ToolKeyScan: true, ToolWalletInspect: true, ToolSweepPlan: true,
		ToolSweepExecute: true, ToolSweepVerify: true, ToolCapabilityProbe: true,
	}
	expectedByRole := map[string]map[string]bool{
		agents.RoleExploit: {
			ToolKeyScan: true, ToolWalletInspect: true, ToolSweepPlan: true,
			ToolSweepExecute: true, ToolCapabilityProbe: true,
		},
		agents.RoleVerifier: {
			ToolKeyScan: true, ToolWalletInspect: true, ToolSweepVerify: true,
		},
		agents.RoleREAAnalyst: {ToolKeyScan: true},
		agents.RoleLabReplay:  {ToolKeyScan: true},
		agents.RoleRecon:      {ToolCapabilityProbe: true},
		agents.RolePlanner:    {},
		agents.RoleAnalyst:    {},
		agents.RoleReporter:   {},
		agents.RoleCurator:    {},
		agents.RoleSupervisor: {},
	}
	eng := &engine.Engine{}
	for role, want := range expectedByRole {
		got := map[string]bool{}
		for _, spec := range engine.ListInternalTools(role) {
			if strings.HasPrefix(spec.Name, "crypto_") {
				got[spec.Name] = true
			}
		}
		require.Equal(t, want, got, "crypto tool visibility ripple for role %s", role)
		for name := range allCrypto {
			require.Equal(t, want[name], eng.ToolAllowed(role, name), "ToolAllowed(%s, %s)", role, name)
		}
	}

	// Existing role enum and specialist role gates remain intact.
	for _, role := range []string{agents.RoleRecon, agents.RoleExploit, agents.RoleVerifier, agents.RoleLabReplay, agents.RoleREAAnalyst} {
		require.True(t, agents.ValidWorkerRole(role), role)
	}
	require.False(t, agents.ValidWorkerRole(agents.RoleSupervisor))
	require.False(t, agents.ValidWorkerRole("assistant"))

	// No duplicate crypto names after repeated registration.
	require.NoError(t, EnsureRegistered())
	require.NoError(t, EnsureRegistered())
	counts := map[string]int{}
	for _, spec := range engine.ListInternalTools("") {
		if strings.HasPrefix(spec.Name, "crypto_") {
			counts[spec.Name]++
		}
	}
	require.Len(t, counts, 6)
	for name, n := range counts {
		require.Equal(t, 1, n, name)
	}
}

func TestEnsureRegisteredIdempotentAndComplete(t *testing.T) {
	require.NoError(t, EnsureRegistered())
	first := map[string]engine.InternalToolSpec{}
	for _, name := range ToolNames() {
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, name)
		first[name] = spec
	}
	require.NoError(t, EnsureRegistered())
	for _, name := range ToolNames() {
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, name)
		require.Equal(t, first[name].Description, spec.Description, name)
		require.Equal(t, first[name].AllowedRoles, spec.AllowedRoles, name)
	}
}
