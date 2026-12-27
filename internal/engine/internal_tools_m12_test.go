package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/stealthtools"
)

func TestM12InternalToolsRegisteredAndFailClosed(t *testing.T) {
	require.NoError(t, EnsureInternalToolsRegistered())
	require.NoError(t, EnsureInternalToolsRegistered(), "registration must be idempotent")

	spec, ok := LookupInternalTool(stealthtools.StealthActionToolName)
	require.True(t, ok, "stealth_action must be registered")
	require.Equal(t, stealthtools.StealthActionRoles, spec.Roles)
	require.Equal(t, GateModeGated, spec.GateMode)
	require.Equal(t, domain.ApprovalKindToolInvocation, spec.ApprovalKind)
	require.NotNil(t, spec.TargetExtractor)
	require.Equal(t, "local", spec.NetworkMode)
	require.Equal(t, domain.CapMetricActions, spec.CapMetric)
	require.False(t, spec.PlannerSelectable)
	require.True(t, spec.RequiresApproval)
	require.Equal(t, policy.PackAutonomousAPT, spec.Pack)
	require.Equal(t, string(policy.ClassStealthEvasion), spec.Class)
	require.True(t, json.Valid(spec.Schema))
	for _, role := range []string{"analyst", "verifier", "apt_operator", "exploit_researcher"} {
		require.Contains(t, spec.Roles, role)
	}
	require.NotContains(t, spec.Roles, "supervisor")
	require.NotContains(t, spec.Roles, "assistant")

	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, stealthtools.StealthActionToolName, meta.Name)
	require.Equal(t, policy.PackAutonomousAPT, meta.Pack)
	require.Equal(t, policy.ClassStealthEvasion, meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, policy.ApprovalClassStealthEvasion, meta.ApprovalClass)
	require.True(t, meta.RequiresApproval)

	raw, err := spec.Validate(json.RawMessage(`{"target_id":"t1","session_id":"s1","platform":"windows","action":"amsi_patch"}`))
	require.NoError(t, err)
	require.True(t, json.Valid(raw))
	for _, bad := range []string{`{}`, `{"target_id":"t1","session_id":"s1","platform":"windows","action":"process_kill"}`, `{"target_id":"t1","session_id":"s1","platform":"linux","action":"amsi_patch"}`, `{"target_id":"t1","session_id":"s1","platform":"windows","action":"amsi_patch","command":"id"}`} {
		_, err := spec.Validate(json.RawMessage(bad))
		require.Error(t, err, bad)
	}

	// Execution without an engine context fails closed before touching any service.
	_, err = spec.Execute(context.Background(), InternalToolRequest{
		EngagementID: "eng-1", CanonicalArgs: `{"target_id":"t1","session_id":"s1","platform":"windows","action":"amsi_patch"}`,
	})
	require.Error(t, err)

	// With an engine but no configured M12 stealth service/profile resolver the
	// tool fails closed with an explicit configuration error.
	h := newHarness(t)
	_, err = spec.Execute(withInternalToolExecutors(h.ctx, h.eng), InternalToolRequest{
		EngagementID: "eng-1", CanonicalArgs: `{"target_id":"t1","session_id":"s1","platform":"windows","action":"amsi_patch"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not configured")
}
