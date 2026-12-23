package impactmax

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/impactplanner"
)

func TestImpactHandoffRegistryIsCompleteAndDocumented(t *testing.T) {
	refs := AddendumDurableRefs()
	require.NotEmpty(t, refs)
	seenRefs := map[string]bool{}
	for _, spec := range refs {
		require.NotEmpty(t, spec.Kind)
		require.False(t, seenRefs[spec.Kind], "duplicate durable ref kind %q", spec.Kind)
		seenRefs[spec.Kind] = true
		require.NotEmpty(t, spec.CanonicalOwner)
		require.NotEmpty(t, spec.Persistence)
		require.NotEmpty(t, spec.U6RegistryKey)
		require.NotEmpty(t, spec.Description)
	}
	backup := AddendumBackupRestoreRefs()
	require.NotEmpty(t, backup)
	for _, kind := range backup {
		require.True(t, seenRefs[kind], "backup ref %q must be a durable ref kind", kind)
	}

	events := AddendumEventKinds()
	require.NotEmpty(t, events)
	seenEvents := map[string]bool{}
	foundPlannerLedger := false
	for _, spec := range events {
		require.NotEmpty(t, spec.Kind)
		require.False(t, seenEvents[spec.Kind], "duplicate event kind %q", spec.Kind)
		seenEvents[spec.Kind] = true
		require.NotEmpty(t, spec.CanonicalOwner)
		require.NotEmpty(t, spec.Description)
		if spec.Kind == impactplanner.EventKindImpactPlannerIteration {
			foundPlannerLedger = true
		}
	}
	require.True(t, foundPlannerLedger, "impact_planner_iteration event kind must be registered")

	metrics := AddendumMetricSpecs()
	require.NotEmpty(t, metrics)
	seenMetrics := map[string]bool{}
	for _, spec := range metrics {
		require.NotEmpty(t, spec.Name)
		require.False(t, seenMetrics[spec.Name], "duplicate metric %q", spec.Name)
		seenMetrics[spec.Name] = true
		require.NotEmpty(t, spec.Type)
		require.NotEmpty(t, spec.SLO)
		require.NotEmpty(t, spec.Description)
	}

	guideBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "autonomous-impact-planner.md"))
	require.NoError(t, err)
	runbookBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "impact-campaign.md"))
	require.NoError(t, err)
	reportPaths, err := filepath.Glob(filepath.Join("..", "..", "docs", "superpowers", "reports", "*-pwnix-impact-max-acceptance.md"))
	require.NoError(t, err)
	require.NotEmpty(t, reportPaths, "dated impact-max acceptance report must exist")
	reportBytes, err := os.ReadFile(reportPaths[len(reportPaths)-1])
	require.NoError(t, err)

	documents := map[string]string{
		"guide":             string(guideBytes),
		"runbook":           string(runbookBytes),
		"acceptance_report": string(reportBytes),
	}
	for name, text := range documents {
		for _, spec := range refs {
			require.Containsf(t, text, spec.Kind, "%s must document durable ref %q", name, spec.Kind)
			require.Containsf(t, text, spec.U6RegistryKey, "%s must document U6 registry key %q", name, spec.U6RegistryKey)
		}
		for _, spec := range events {
			require.Containsf(t, text, spec.Kind, "%s must document event kind %q", name, spec.Kind)
		}
		for _, spec := range metrics {
			require.Containsf(t, text, spec.Name, "%s must document metric %q", name, spec.Name)
		}
		for _, phrase := range []string{
			"U6/Production Hardening handoff", "ATEC", "scoped evidence",
			"operator secrets", "backup/restore", "restore drill",
		} {
			require.Containsf(t, strings.ToLower(text), strings.ToLower(phrase), "%s must document handoff phrase %q", name, phrase)
		}
	}
}
