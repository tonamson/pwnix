package identitytools_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/identitytools"
)

func TestIdentityToolsRegister(t *testing.T) {
	require.NoError(t, identitytools.Register())
	require.Error(t, identitytools.Register())
	spec, ok := engine.LookupInternalTool(identitytools.ToolName)
	require.True(t, ok)
	require.Equal(t, engine.GateModeReadonlyLocal, spec.GateMode)
	canonical, err := spec.Validate(json.RawMessage(`{"provider_kind":"entra","tenant_id":"tenant-1","endpoint":"https://login.assigned.example","allowed_hosts":["login.assigned.example"]}`))
	require.NoError(t, err)
	_, err = spec.Validate(json.RawMessage(`{"provider_kind":"entra","tenant_id":"tenant-1","endpoint":"http://login.assigned.example","allowed_hosts":["login.assigned.example"]}`))
	require.Error(t, err)
	_, err = spec.Validate(json.RawMessage(`{"provider_kind":"entra","tenant_id":"tenant-1","endpoint":"https://evil.example","allowed_hosts":["login.assigned.example"]}`))
	require.Error(t, err)

	res, err := spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: string(canonical)})
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, true, out["valid"])
	require.Equal(t, "login.assigned.example", out["host"])
}
