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

func TestMobileDocsContract(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(root, "docs", "guides", "mobile-platform.md"))
	require.NoError(t, err)
	guide := string(raw)

	// Set equality of technique IDs from the matrix rows.
	rows := attcoverage.TechniquesForPlatform(attcoverage.PlatformMobile)
	require.Len(t, rows, 145)
	regIDs := map[string]bool{}
	regPairs := map[string]bool{}
	for _, row := range rows {
		regIDs[row.ID] = true
		regPairs[row.ID+"|"+row.TacticID] = true
		require.Contains(t, guide, row.ID, "missing ID %s", row.ID)
		require.Contains(t, guide, row.TacticID, "missing tactic %s", row.TacticID)
	}
	for _, tactic := range attcoverage.Tactics(attcoverage.PlatformMobile) {
		require.Contains(t, guide, tactic.ID, "missing mobile tactic %s", tactic.ID)
		require.Contains(t, guide, tactic.Name, "missing mobile tactic name %s", tactic.Name)
	}
	// No duplicate (ID,TacticID) matrix rows and every ID token is registered.
	seen := map[string]bool{}
	idRe := regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	for _, line := range strings.Split(guide, "\n") {
		if !strings.HasPrefix(line, "| T") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 6 {
			continue
		}
		id := strings.TrimSpace(cells[0])
		tid := strings.TrimSpace(cells[2])
		if !idRe.MatchString(id) {
			continue
		}
		require.True(t, regIDs[id], "unknown ID %s in guide matrix", id)
		pair := id + "|" + tid
		require.True(t, regPairs[pair], "unknown pair %s in guide matrix", pair)
		require.False(t, seen[pair], "duplicate matrix row %s", pair)
		seen[pair] = true
	}
	require.Len(t, seen, len(regPairs), "guide matrix must contain every (ID,TacticID) row")

	for _, skip := range attcoverage.PlatformSkips() {
		if skip.Platform != attcoverage.PlatformMobile {
			continue
		}
		require.Contains(t, guide, "`"+skip.Name+"`", "skip name %s", skip.Name)
		require.Contains(t, guide, skip.Reason, "skip reason %s", skip.Name)
	}
	for _, want := range []string{"No lab target mode", "iOS dynamic instrumentation is excluded", "embedded and license-audited"} {
		require.Contains(t, guide, want)
	}
}
