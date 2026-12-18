package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestListToolsIncludesPayloadLookupInternalTool(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	var tool map[string]any
	for _, entry := range body.Data {
		if entry["name"] == "payload_lookup" {
			tool = entry
			break
		}
	}
	require.NotNil(t, tool, "payload_lookup must be listed by /api/v1/tools from the shared registry")
	require.Equal(t, true, tool["internal"])
	require.Equal(t, "curated-data", tool["pack"])
	require.Equal(t, "kb", tool["class"])
	require.Equal(t, "low", tool["risk"])
	require.Equal(t, "local", tool["network_mode"])
	require.Equal(t, "kb", tool["approval_class"])
	require.Equal(t, map[string]any{"_default": "kb"}, tool["action_classes"])
	require.Equal(t, false, tool["requires_approval"])
	require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier"}, tool["allowed_roles"])
	require.NotEmpty(t, tool["description"])
	require.NotEmpty(t, tool["input_schema"])
	for _, omitted := range []string{"license", "license_note", "uses_credentials", "data_inputs", "gateway_protocols", "lab_profile", "lab_limits", "sandbox_limits", "attack_technique_ids"} {
		_, present := tool[omitted]
		require.False(t, present, "internal tool must omit empty metadata field %s", omitted)
	}
	schema := tool["input_schema"].(map[string]any)
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])
	props := schema["properties"].(map[string]any)
	require.Contains(t, props, "query")
	require.Contains(t, props, "category")
	require.Contains(t, props, "limit")
	require.ElementsMatch(t, []any{
		"xss", "sqli", "ssrf", "command-injection",
		"file-inclusion", "directory-traversal", "ssti", "graphql-api",
	}, props["category"].(map[string]any)["enum"].([]any))
}
