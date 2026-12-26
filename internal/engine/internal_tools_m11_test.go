package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestPartnerOperationTool(t *testing.T) {
	require.NoError(t, EnsureInternalToolsRegistered())
	spec, ok := LookupInternalTool("partner_operation_start")
	require.True(t, ok)
	require.Equal(t, []string{"exploit", "verifier"}, spec.Roles)
	require.Equal(t, []string{"exploit", "verifier"}, spec.AllowedRoles)
	require.Contains(t, string(spec.Schema), `"target_id"`)
	require.Contains(t, string(spec.Schema), `"collection"`)
	require.True(t, spec.RequiresApproval)
	require.Equal(t, GateModeGated, spec.GateMode)
	require.Equal(t, domain.ApprovalKindPartnerOperation, spec.ApprovalKind)
	require.Equal(t, "local", spec.NetworkMode)
	meta, err := spec.PolicyMeta(spec.Schema)
	require.NoError(t, err)
	require.Equal(t, "partner-ops", meta.Pack)
	require.Equal(t, "active", string(meta.Class))
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, "partner_action", meta.ApprovalClass)
	_, err = spec.Validate([]byte(`{"target_id":"t1","kind":"recon"}`))
	require.NoError(t, err)
	_, err = spec.Validate([]byte(`{"target_id":"t1","kind":"bogus"}`))
	require.Error(t, err)
}
