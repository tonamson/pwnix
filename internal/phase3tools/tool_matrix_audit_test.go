package phase3tools

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/policy"
)

func TestToolCoveragePhase3InternalToolsRegisteredInMatrix(t *testing.T) {
	env := newTestEnv(t)
	require.NoError(t, RegisterInternalTools(env.exec))

	pol, err := env.store.GetEngagementPolicy(env.ctx, env.eng.ID)
	require.NoError(t, err)
	entries, err := engine.BuildToolMatrix(env.store, &env.eng, *pol, "", env.clockNow, nil)
	require.NoError(t, err)

	expected := map[string][]string{
		ToolLabServiceStart:     {"exploit"},
		ToolLabServiceStop:      {"exploit"},
		ToolLabServiceStatus:    {"exploit", "verifier"},
		ToolLabServiceAction:    {"exploit"},
		ToolLabServiceReconcile: {"exploit"},
	}
	for name, roles := range expected {
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, "phase3 tool %s not registered", name)
		var found *engine.ToolMatrixEntry
		count := 0
		for i := range entries {
			if entries[i].Name == name {
				count++
				found = &entries[i]
			}
		}
		require.Equal(t, 1, count, "phase3 tool %s must appear once in ToolMatrix", name)
		require.Equal(t, string(engine.ToolSourceU3), found.Source, name)
		require.ElementsMatch(t, roles, found.Roles, name)
		require.ElementsMatch(t, roles, spec.Roles, name)
		require.JSONEq(t, string(spec.Schema), string(found.InputSchema), name)
		require.False(t, found.OperatorOnly, name)
		require.False(t, found.PlannerSelectable, name)
		require.False(t, found.Available, name)
		require.NotEmpty(t, found.UnavailableReason, name)
		require.Contains(t, []string{"low", "medium", "high", "critical"}, found.Risk, name)
		require.True(t, found.RequiresApproval, name)
		if found.ApprovalClass != "" {
			require.True(t, policy.ValidApprovalClass(found.ApprovalClass), name)
		}
		var schema map[string]any
		require.NoError(t, json.Unmarshal(found.InputSchema, &schema), name)
		require.Equal(t, "object", schema["type"], name)
		require.Equal(t, false, schema["additionalProperties"], name)
	}
}
