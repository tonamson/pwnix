package attcoverage_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func TestIdentityRegistry(t *testing.T) {
	rows := attcoverage.TechniquesForPlatform(attcoverage.PlatformEnterprise)
	identity := map[string]int{}
	ids := map[string]bool{}
	for _, row := range rows {
		if row.Workstream != "identity" {
			continue
		}
		identity[row.ID+"|"+row.TacticID]++
		ids[row.ID] = true
	}
	// 23 rows, 14 unique IDs in the identity registry.
	require.Len(t, identity, 23)
	require.Len(t, ids, 14)
	require.True(t, ids["T1078.004"])
	require.True(t, ids["T1528"])
	require.True(t, ids["T1566.002"])
	require.True(t, ids["T1556.009"])
	// Cross-check tactic IDs/names against the platform tactic table.
	tactics := map[string]string{}
	for _, tc := range attcoverage.Tactics(attcoverage.PlatformEnterprise) {
		tactics[tc.ID] = tc.Name
	}
	for _, row := range rows {
		if row.Workstream != "identity" {
			continue
		}
		require.Equal(t, tactics[row.TacticID], row.TacticName, row.ID)
		if row.ID == "T1566.002" {
			require.Equal(t, attcoverage.TechniqueSkipped, row.Status)
		} else {
			require.NotEqual(t, attcoverage.TechniqueSkipped, row.Status, row.ID+" should not be skipped")
		}
	}
}
