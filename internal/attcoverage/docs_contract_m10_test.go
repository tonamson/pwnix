package attcoverage_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func TestM10CoverageDocsContract(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(root, "docs", "guides", "attack-coverage-platforms.md"))
	require.NoError(t, err)
	guide := string(raw)

	rows := attcoverage.PlatformTechniques()
	require.NotEmpty(t, rows)
	regPairs := map[string]bool{}
	regIDs := map[string]bool{}
	for _, row := range rows {
		plat := "PlatformEnterprise"
		if row.Platform == attcoverage.PlatformMobile {
			plat = "PlatformMobile"
		}
		key := row.ID + "|" + row.TacticID + "|" + plat + "|" + row.Workstream
		regPairs[key] = true
		regIDs[row.ID] = true
	}
	require.Contains(t, guide, "PlatformEnterprise")
	seen := map[string]bool{}
	idRe := regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	for _, line := range strings.Split(guide, "\n") {
		if !strings.HasPrefix(line, "| T") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 8 {
			continue
		}
		id := strings.TrimSpace(cells[0])
		if !idRe.MatchString(id) {
			continue
		}
		tid := strings.TrimSpace(cells[2])
		plat := strings.TrimSpace(cells[4])
		ws := strings.TrimSpace(cells[5])
		key := id + "|" + tid + "|" + plat + "|" + ws
		require.True(t, regPairs[key], "guide row not in registry: %s", key)
		require.False(t, seen[key], "duplicate registry row in guide: %s", key)
		seen[key] = true
	}
	require.Len(t, seen, len(regPairs), "guide matrix must contain every registry row")
	require.NotEmpty(t, regIDs)

	for _, tc := range append(attcoverage.Tactics(attcoverage.PlatformEnterprise), attcoverage.Tactics(attcoverage.PlatformMobile)...) {
		require.Contains(t, guide, tc.ID, "tactic %s", tc.ID)
	}
	for _, skip := range attcoverage.AllDocumentedSkips() {
		require.Contains(t, guide, "`"+skip.Name+"`", "skip name %s", skip.Name)
		require.Contains(t, guide, skip.Reason, "skip reason %s", skip.Name)
	}
	for _, want := range []string{
		"**No lab target mode**",
		"Irreversible real-system destruction is excluded even in destructive mode.",
		"ICS/OT/IoT is a permanent non-goal",
		"No real third-party exfiltration is allowed.",
	} {
		require.Contains(t, guide, want)
	}
}
