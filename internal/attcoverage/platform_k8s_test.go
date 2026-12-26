package attcoverage_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func TestK8sRegistry(t *testing.T) {
	rows := attcoverage.TechniquesForPlatform(attcoverage.PlatformEnterprise)
	k8s := map[string]int{}
	ids := map[string]bool{}
	tactics := map[string]string{}
	for _, tc := range attcoverage.Tactics(attcoverage.PlatformEnterprise) {
		tactics[tc.ID] = tc.Name
	}
	for _, row := range rows {
		if row.Workstream != "kubernetes" {
			continue
		}
		k8s[row.ID+"|"+row.TacticID]++
		ids[row.ID] = true
		require.Equal(t, tactics[row.TacticID], row.TacticName, row.ID)
	}
	require.Len(t, k8s, 8)
	require.Len(t, ids, 8)
	for _, want := range []string{"T1613", "T1526", "T1552.007", "T1609", "T1610", "T1611", "T1068", "T1612"} {
		require.True(t, ids[want], want)
	}
}
