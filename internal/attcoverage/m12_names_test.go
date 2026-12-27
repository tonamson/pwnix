package attcoverage_test

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
	"pwnix/internal/policy"
)

func TestM12NamesAndSkips(t *testing.T) {
	require.Equal(t, "implant_deploy", attcoverage.ToolImplantDeploy)
	require.Equal(t, "autonomous_campaign", attcoverage.ToolAutonomousCampaign)
	names := attcoverage.M12InternalToolNames()
	require.NotEmpty(t, names)
	require.True(t, sort.StringsAreSorted(names))
	seen := map[string]bool{}
	for _, name := range names {
		require.NotEmpty(t, name)
		require.False(t, seen[name], "duplicate M12 name %s", name)
		seen[name] = true
	}
	// No M12 manifest exists until later tasks verify images.
	require.Empty(t, attcoverage.M12ManifestNames())
	// Any documented M12 skip must be truthful and unique.
	skipSeen := map[string]bool{}
	for _, skip := range attcoverage.M12DocumentedSkips() {
		require.NotEmpty(t, skip.Name)
		require.NotEmpty(t, skip.Reason)
		require.NotEmpty(t, skip.PlanOrigin)
		require.False(t, skipSeen[skip.Name])
		skipSeen[skip.Name] = true
	}
	require.True(t, policy.ValidM12Pack(policy.PackAutonomousAPT))
}
