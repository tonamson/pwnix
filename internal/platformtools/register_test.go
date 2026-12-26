package platformtools_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/platformtools"
)

func TestPlatformToolsRegisterIdempotent(t *testing.T) {
	require.NoError(t, platformtools.RegisterAll())
	require.NoError(t, platformtools.RegisterAll(), "second call is a no-op")
	for _, name := range []string{
		"mobile_frida_catalog", "identity_target_validate",
		"k8s_kubeconfig_fingerprint", "k8s_scenario_list",
		"endpoint_command_catalog", "attack_coverage_report",
	} {
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, name)
		require.NotEmpty(t, spec.Roles, name)
		require.NotEmpty(t, spec.Schema, name)
		require.NotNil(t, spec.PolicyMeta, name)
		require.NotNil(t, spec.Validate, name)
		require.NotNil(t, spec.Sanitize, name)
		require.NotNil(t, spec.Execute, name)
	}
}
