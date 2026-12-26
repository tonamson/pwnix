package k8stools_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/k8starget"
	"pwnix/internal/k8stools"
)

func TestK8sToolsRegister(t *testing.T) {
	require.NoError(t, k8stools.Register())
	require.Error(t, k8stools.Register())
	fpSpec, ok := engine.LookupInternalTool(k8stools.ToolFingerprint)
	require.True(t, ok)
	require.Equal(t, engine.GateModeReadonlyLocal, fpSpec.GateMode)
	caB64 := base64.StdEncoding.EncodeToString([]byte("assigned-ca"))
	canonical, err := fpSpec.Validate(json.RawMessage(`{"server":"https://k8s.assigned.example:6443","ca_data_b64":"` + caB64 + `","context_name":"assigned"}`))
	require.NoError(t, err)
	res, err := fpSpec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: string(canonical)})
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, k8starget.ClusterFingerprint("https://k8s.assigned.example:6443", []byte("assigned-ca"), "assigned"), out["fingerprint"])
	_, err = fpSpec.Validate(json.RawMessage(`{"server":"https://k8s.assigned.example:6443","ca_data_b64":"not-base64","context_name":"assigned"}`))
	require.Error(t, err)

	listSpec, ok := engine.LookupInternalTool(k8stools.ToolScenarioList)
	require.True(t, ok)
	res, err = listSpec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: `{}`})
	require.NoError(t, err)
	var listed struct {
		Scenarios []k8starget.Scenario `json:"scenarios"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.Output), &listed))
	require.Len(t, listed.Scenarios, 7)
}
