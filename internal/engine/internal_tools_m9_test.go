package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestM9InternalToolsRegistered(t *testing.T) {
	require.NoError(t, EnsureInternalToolsRegistered())
	require.NoError(t, EnsureInternalToolsRegistered(), "registration must be idempotent")

	expected := map[string]struct {
		pack  string
		roles []string
		class policy.ToolClass
	}{
		"session_collect":       {policy.PackCollection, []string{"exploit", "verifier"}, policy.ClassCollection},
		"stage_data":            {policy.PackCollection, []string{"exploit", "verifier"}, policy.ClassCollection},
		"exfil_stage":           {policy.PackExfiltration, []string{"exploit", "verifier"}, policy.ClassInternal},
		"exfil_c2_send":         {policy.PackExfiltration, []string{"exploit"}, policy.ClassExfiltration},
		"coverage_validate":     {policy.PackAttackValidation, []string{"exploit", "vuln_researcher", "verifier"}, policy.ClassActive},
		"defense_impairment":    {policy.PackDefenseImpairment, []string{"exploit"}, policy.ClassDefenseImpairment},
		"impact_simulate":       {policy.PackImpact, []string{"exploit", "verifier"}, policy.ClassImpact},
		"phishing_simulate":     {policy.PackInitialAccess, []string{"exploit"}, policy.ClassInitialAccess},
		"remote_access_check":   {policy.PackInitialAccess, []string{"exploit"}, policy.ClassInitialAccess},
		"supply_chain_simulate": {policy.PackInitialAccess, []string{"exploit"}, policy.ClassInitialAccess},
	}
	for name, want := range expected {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, "M9 internal tool %s must be registered", name)
		require.Equal(t, want.roles, spec.Roles, name)
		require.Equal(t, GateModeGated, spec.GateMode, name)
		require.Equal(t, domain.ApprovalKindToolInvocation, spec.ApprovalKind, name)
		require.NotNil(t, spec.TargetExtractor, name)
		require.Equal(t, "local", spec.NetworkMode, name)
		require.Equal(t, domain.CapMetricActions, spec.CapMetric, name)
		require.False(t, spec.PlannerSelectable, name)
		require.True(t, json.Valid(spec.Schema), name)
		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err, name)
		require.Equal(t, name, meta.Name)
		require.Equal(t, want.pack, meta.Pack, name)
		require.Equal(t, want.class, meta.Class, name)
		require.False(t, meta.LabOnly, name)
		require.Empty(t, meta.LabProfile, name)
		// Invalid args fail closed at validation.
		_, err = spec.Validate(json.RawMessage(`{}`))
		require.Error(t, err, name)
		// Execution without an engine context fails closed.
		_, err = spec.Execute(context.Background(), InternalToolRequest{EngagementID: "eng-1", CanonicalArgs: `{}`})
		require.Error(t, err, name)
	}
}
