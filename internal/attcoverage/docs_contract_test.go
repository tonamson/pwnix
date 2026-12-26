package attcoverage_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attcoverage"
)

func TestAttackCoverageDocsContract(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(root, "docs", "guides", "attack-coverage.md"))
	require.NoError(t, err)
	guide := string(raw)

	// Every registry technique appears exactly once as a matrix row with its
	// status and mechanism.
	for _, tech := range attcoverage.Techniques() {
		rowPrefix := "| " + tech.ID + " |"
		require.Equal(t, 1, strings.Count(guide, rowPrefix), "technique %s must have exactly one matrix row", tech.ID)
		require.Contains(t, guide, rowPrefix, tech.ID)
		line := ""
		for _, l := range strings.Split(guide, "\n") {
			if strings.HasPrefix(l, rowPrefix) {
				line = l
				break
			}
		}
		require.Contains(t, line, tech.Status, tech.ID)
		require.Contains(t, line, tech.Mechanism, tech.ID)
	}

	// Every documented skip name and reason appears.
	for _, skip := range attcoverage.DocumentedSkips() {
		require.Contains(t, guide, "`"+skip.Name+"`", "skip name %s", skip.Name)
		require.Contains(t, guide, skip.Reason, "skip reason %s", skip.Name)
	}

	// Permanent non-goals and boundary language.
	for _, want := range []string{
		"No lab target mode",
		"irreversible real-system destruction",
		"ICS/OT/IoT",
		"real third-party exfiltration",
		"production AV/EDR tampering",
		"Real infrastructure/phishing/supply-chain publication",
		"docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md",
	} {
		require.Contains(t, guide, want, want)
	}

	// Required guide sections.
	for _, heading := range []string{
		"## Goal and safety model", "## Assigned-target model", "## ATT&CK coverage matrix",
		"## Collection", "## Exfiltration", "## Defense impairment", "## Impact simulation",
		"## Initial Access", "## APT playbooks", "## Purple team detection validation",
		"## Environment variables", "## Troubleshooting", "## Skips and exact reasons",
		"## Licenses", "## Non-goals",
	} {
		require.Contains(t, guide, heading, heading)
	}
}
