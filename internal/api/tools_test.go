package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToolsRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))
}

func TestListTools(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	require.Len(t, body.Data, 2)

	byName := map[string]map[string]any{}
	for _, tool := range body.Data {
		require.ElementsMatch(t, []string{
			"name", "description", "pack", "class", "image", "risk", "network_mode",
			"input_schema", "requires_approval", "allowed_roles",
			"timeout_max_s", "max_output_bytes", "version",
		}, mapKeys(tool))
		name, _ := tool["name"].(string)
		byName[name] = tool
	}

	fetch, ok := byName["http_fetch"]
	require.True(t, ok)
	require.Equal(t, "web-mvp", fetch["pack"])
	require.Equal(t, "rt-sandbox-web:local", fetch["image"])
	require.Equal(t, "active", fetch["class"])
	require.Equal(t, "medium", fetch["risk"])
	require.Equal(t, "proxy", fetch["network_mode"])
	require.Equal(t, true, fetch["requires_approval"])
	require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier"}, fetch["allowed_roles"])
	require.Equal(t, float64(30), fetch["timeout_max_s"])
	require.Equal(t, float64(262144), fetch["max_output_bytes"])
	require.Equal(t, "1", fetch["version"])
	schema, ok := fetch["input_schema"].(map[string]any)
	require.True(t, ok, "input_schema must be an embedded JSON object")
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])
	props, ok := schema["properties"].(map[string]any)
	require.True(t, ok)
	require.Contains(t, props, "url")
	require.NotEmpty(t, fetch["description"])

	poc, ok := byName["poc_runner"]
	require.True(t, ok)
	require.Equal(t, "high", poc["risk"])
	require.Equal(t, "rt-sandbox-web:local", poc["image"])
	require.Equal(t, "proxy", poc["network_mode"])
	require.Equal(t, true, poc["requires_approval"])
	require.ElementsMatch(t, []any{"exploit", "verifier"}, poc["allowed_roles"])
	require.Equal(t, float64(120), poc["timeout_max_s"])
	require.Equal(t, float64(262144), poc["max_output_bytes"])
	require.Equal(t, "1", poc["version"])
}
