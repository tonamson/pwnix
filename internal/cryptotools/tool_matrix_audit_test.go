package cryptotools

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
)

func TestToolMatrixV5RegisteredSpecsParity(t *testing.T) {
	require.NoError(t, EnsureRegistered())

	entries, err := engine.BuildToolMatrix(nil, nil, policyConfigAllPacks(), "", time.Now().UTC(), nil)
	require.NoError(t, err)

	want := map[string]struct {
		roles            []string
		risk             string
		requiresApproval bool
		plannerSelect    bool
	}{
		ToolKeyScan:         {[]string{"exploit", "rea_analyst", "lab_replay", "verifier"}, "medium", false, true},
		ToolWalletInspect:   {[]string{"exploit", "verifier"}, "low", false, true},
		ToolSweepPlan:       {[]string{"exploit"}, "high", true, false},
		ToolSweepExecute:    {[]string{"exploit"}, "critical", true, false},
		ToolSweepVerify:     {[]string{"verifier"}, "low", false, true},
		ToolCapabilityProbe: {[]string{"recon", "exploit"}, "low", false, true},
	}

	for _, name := range ToolNames() {
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, "registered crypto spec %s missing", name)
		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err, name)

		var entry *engine.ToolMatrixEntry
		count := 0
		for i := range entries {
			if entries[i].Name == name {
				count++
				entry = &entries[i]
			}
		}
		require.Equal(t, 1, count, "crypto tool %s must appear exactly once in ToolMatrix", name)
		require.Equal(t, string(engine.ToolSourceV5), entry.Source, name)
		require.Equal(t, spec.Description, entry.Description, name)
		require.ElementsMatch(t, spec.Roles, entry.Roles, name)
		require.JSONEq(t, string(spec.Schema), string(entry.InputSchema), name)
		require.Equal(t, meta.Risk, entry.Risk, name)
		require.Equal(t, meta.ApprovalClass, entry.ApprovalClass, name)
		w := want[name]
		require.ElementsMatch(t, w.roles, entry.Roles, name)
		require.Equal(t, w.risk, entry.Risk, name)
		require.Equal(t, w.requiresApproval, entry.RequiresApproval, name)
		require.False(t, entry.OperatorOnly, "%s is agent-callable per V5 contract", name)
		require.Equal(t, w.plannerSelect, entry.PlannerSelectable, name)
		require.True(t, entry.Available, name)
	}

	sweepExecute := findCryptoMatrixEntry(t, entries, ToolSweepExecute)
	require.False(t, sweepExecute.OperatorOnly)
	require.False(t, sweepExecute.PlannerSelectable)
	require.True(t, sweepExecute.RequiresApproval)
	require.Equal(t, "critical", sweepExecute.Risk)
	require.ElementsMatch(t, []string{"exploit"}, sweepExecute.Roles)

	// No operator-only action may be exposed through the V5 surface.
	for _, surface := range engine.OperatorOnlyMatrix() {
		for _, entry := range entries {
			require.NotEqual(t, surface.Action, entry.Name, "operator-only action %q exposed in matrix", surface.Action)
			for _, alias := range surface.Aliases {
				require.NotEqual(t, alias, entry.Name, "operator-only alias %q exposed in matrix", alias)
			}
		}
	}
}

func findCryptoMatrixEntry(t *testing.T, entries []engine.ToolMatrixEntry, name string) engine.ToolMatrixEntry {
	t.Helper()
	for _, entry := range entries {
		if entry.Name == name {
			return entry
		}
	}
	t.Fatalf("missing matrix entry %s", name)
	return engine.ToolMatrixEntry{}
}

func policyConfigAllPacks() domain.EngagementPolicy {
	return domain.EngagementPolicy{
		ApprovalMode: "risk_based",
		AllowedPacksTools: []string{
			policy.PackCrypto, "web-mvp", "web-phase2", "apt-internal", "mobile",
			"desktop", policy.PackV4Platform, "game_iap", "phase3", policy.PackCloud,
			policy.PackCVEResearch, policy.PackCVEKnowledgeBase, policy.PackCuratedData,
		},
		AutoWebResearch: true,
		CloudEnabled:    true,
		Phase3Enabled:   true,
		LabProfiles:     []string{"lab-isolated", "lab-cloud", "lab-windows", "lab-game-iap"},
	}
}
