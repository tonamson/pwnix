package attcoverage_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func TestCoverageNavigator(t *testing.T) {
	rep, err := attcoverage.BuildCoverage(fixtureInput(t))
	require.NoError(t, err)
	doc, err := rep.NavigatorDocument()
	require.NoError(t, err)
	require.NotNil(t, doc)
	require.NotEmpty(t, doc.AttackMatrix.Techniques)

	layerBytes, err := rep.NavigatorLayer()
	require.NoError(t, err)
	var layer struct {
		Techniques []struct {
			TechniqueID string `json:"techniqueID"`
			Score       int    `json:"score"`
			Color       string `json:"color"`
			Comment     string `json:"comment"`
			Enabled     bool   `json:"enabled"`
		} `json:"techniques"`
	}
	require.NoError(t, json.Unmarshal(layerBytes, &layer))
	got := map[string]struct {
		Score   int
		Color   string
		Comment string
		Enabled bool
	}{}
	for _, tech := range layer.Techniques {
		got[tech.TechniqueID] = struct {
			Score   int
			Color   string
			Comment string
			Enabled bool
		}{tech.Score, tech.Color, tech.Comment, tech.Enabled}
	}
	require.Equal(t, 100, got["T1082"].Score)
	require.Equal(t, "#2e7d32", got["T1082"].Color)
	require.Contains(t, got["T1082"].Comment, "status=executable")
	require.Contains(t, got["T1082"].Comment, "source=linux_enum")
	require.Equal(t, 50, got["T1059"].Score)
	require.Equal(t, "#f9a825", got["T1059"].Color)
	require.Equal(t, 10, got["T1566.002"].Score)
	require.Equal(t, "#9e9e9e", got["T1566.002"].Color)
	require.Equal(t, 0, got["T1068"].Score)
	require.Equal(t, "#c62828", got["T1068"].Color)
	_, hasUnmapped := got["T1057"]
	require.False(t, hasUnmapped, "unmapped technique must be omitted from navigator layer")
}
