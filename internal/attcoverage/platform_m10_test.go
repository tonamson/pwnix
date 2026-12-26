package attcoverage_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func TestM10AttackTactics(t *testing.T) {
	require.Len(t, attcoverage.Tactics(attcoverage.PlatformEnterprise), 15)
	require.Len(t, attcoverage.Tactics(attcoverage.PlatformMobile), 12)
	require.Nil(t, attcoverage.Tactics("ics"))
	row := attcoverage.PlatformTechnique{
		ID: "T1409", Name: "Access Stored Application Data", TacticID: "TA0009", TacticName: "Collection",
		Platform: attcoverage.PlatformMobile, Workstream: "mobile", Status: attcoverage.TechniqueExecutable,
		Mechanism: "mobile",
	}
	require.NoError(t, attcoverage.ValidatePlatformTechnique(row))
	require.Error(t, attcoverage.ValidatePlatformTechnique(attcoverage.PlatformTechnique{ID: "bad", Platform: attcoverage.PlatformMobile}))
	require.Error(t, attcoverage.RegisterPlatformSkip(attcoverage.PlatformSkip{Name: "x"}))
	skips := attcoverage.AllDocumentedSkips()
	require.NotEmpty(t, skips)
	found := false
	for _, s := range skips {
		if s.Name == "clipboard_capture" {
			found = true
		}
	}
	require.True(t, found, "M9 skips must be included in AllDocumentedSkips")
}
