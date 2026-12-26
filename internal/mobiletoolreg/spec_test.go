package mobiletoolreg_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/mobiletoolreg"
	"pwnix/internal/mobiletools"
)

func TestMobileToolsRegister(t *testing.T) {
	require.NoError(t, mobiletoolreg.Register())
	require.Error(t, mobiletoolreg.Register(), "duplicate registration must fail closed")
	spec, ok := engine.LookupInternalTool(mobiletoolreg.ToolName)
	require.True(t, ok)
	require.Equal(t, engine.GateModeReadonlyLocal, spec.GateMode)
	require.False(t, spec.RequiresApproval)
	for _, role := range []string{"analyst", "verifier"} {
		require.Contains(t, spec.Roles, role)
	}

	canonical, err := spec.Validate(json.RawMessage(`{"engagement_id":"eng-1"}`))
	require.NoError(t, err)
	_, err = spec.Validate(json.RawMessage(`{"engagement_id":"eng-1","script_id":"unknown"}`))
	require.Error(t, err)
	_, err = spec.Validate(json.RawMessage(`{"engagement_id":""}`))
	require.Error(t, err)
	_, err = spec.Validate(json.RawMessage(`{"engagement_id":"eng-1","script_body":"x"}`))
	require.Error(t, err)

	res, err := spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: string(canonical)})
	require.NoError(t, err)
	var payload struct {
		Scripts []mobiletools.FridaScriptProfile `json:"scripts"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.Output), &payload))
	require.Len(t, payload.Scripts, len(mobiletools.FridaScripts()))
	require.NotContains(t, res.Output, "function", "script bodies must never be returned")

	res, err = spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: `{"engagement_id":"eng-1","script_id":"ssl-pinning-bypass"}`})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &payload))
	require.Len(t, payload.Scripts, 1)
	require.Equal(t, mobiletools.FridaSSLPinning, payload.Scripts[0].ID)
}
