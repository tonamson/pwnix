package partnertools

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
)

func TestPartnerSourceManifestTool(t *testing.T) {
	require.NoError(t, RegisterInternalTools(&Services{}))
	spec, ok := engine.LookupInternalTool(SourceManifestToolName)
	require.True(t, ok)
	require.Equal(t, []string{"analyst", "verifier"}, spec.Roles)
	require.False(t, spec.RequiresApproval)
	meta, err := spec.PolicyMeta(spec.Schema)
	require.NoError(t, err)
	require.Equal(t, "partner-ops", meta.Pack)
	require.Equal(t, "internal", string(meta.Class))
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "partner_operation", meta.ApprovalClass)
	validated, err := spec.Validate([]byte(`{"operation_id":"op-1"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"operation_id":"op-1"}`, string(validated))
	_, err = spec.Validate([]byte(`{"operation_id":""}`))
	require.Error(t, err)
	_, err = spec.Validate([]byte(`{"operation_id":"op-1","extra":1}`))
	require.Error(t, err)
	// Nil source fails closed rather than fabricating output.
	_, err = spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: `{"operation_id":"op-1"}`})
	require.Error(t, err)
	// Schema itself carries only operation_id and rejects extra properties.
	var schema map[string]any
	require.NoError(t, json.Unmarshal(spec.Schema, &schema))
	require.Equal(t, false, schema["additionalProperties"])
}
