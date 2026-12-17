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
	require.Len(t, body.Data, 19)

	byName := map[string]map[string]any{}
	for _, tool := range body.Data {
		keys := mapKeys(tool)
		internal, _ := tool["internal"].(bool)
		if internal {
			require.ElementsMatch(t, []string{
				"name", "description", "pack", "class", "image", "risk", "network_mode",
				"input_schema", "requires_approval", "allowed_roles",
				"timeout_max_s", "max_output_bytes", "version", "internal",
			}, keys)
		} else {
			require.ElementsMatch(t, []string{
				"name", "description", "pack", "class", "image", "risk", "network_mode",
				"input_schema", "requires_approval", "allowed_roles",
				"timeout_max_s", "max_output_bytes", "version",
			}, keys)
		}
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

	internalNames := map[string]string{
		"tech_to_cve":     "low",
		"cve_search":      "low",
		"cve_fresh":       "low",
		"cve_enrich":      "low",
		"advisory_search": "low",
		"web_search":      "medium",
		"web_fetch":       "medium",
	}
	for name, risk := range internalNames {
		tool, ok := byName[name]
		require.True(t, ok, "missing internal tool %s", name)
		require.Equal(t, true, tool["internal"])
		require.Equal(t, "cve-research", tool["pack"])
		require.Equal(t, risk, tool["risk"])
		require.Equal(t, "research", tool["network_mode"])
		require.Equal(t, "", tool["image"])
		require.Equal(t, float64(30), tool["timeout_max_s"])
		require.Equal(t, float64(65536), tool["max_output_bytes"])
		require.NotEmpty(t, tool["description"])
		require.NotEmpty(t, tool["allowed_roles"])
		require.Equal(t, risk == "medium", tool["requires_approval"], name)
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}
	require.ElementsMatch(t, []any{"analyst", "exploit", "recon"}, byName["web_search"]["allowed_roles"])
	require.ElementsMatch(t, []any{"analyst", "recon", "exploit", "verifier"}, byName["web_fetch"]["allowed_roles"])
	require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier"}, byName["tech_to_cve"]["allowed_roles"])

	kbNames := []string{"kb_search", "kb_get", "kb_poc_get", "kb_tech_lookup", "kb_recent", "kb_related"}
	for _, name := range kbNames {
		tool, ok := byName[name]
		require.True(t, ok, "missing KB tool %s", name)
		require.Equal(t, true, tool["internal"])
		require.Equal(t, "cve-kb", tool["pack"])
		require.Equal(t, "kb", tool["class"])
		require.Equal(t, "low", tool["risk"])
		require.Equal(t, "local", tool["network_mode"])
		require.Equal(t, "", tool["image"])
		require.Equal(t, false, tool["requires_approval"])
		require.Equal(t, float64(30), tool["timeout_max_s"])
		require.Equal(t, float64(65536), tool["max_output_bytes"])
		require.NotEmpty(t, tool["description"])
		require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier"}, tool["allowed_roles"])
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}

	for _, name := range []string{"osv_scanner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		tool, ok := byName[name]
		require.True(t, ok, "missing CLI intel tool %s", name)
		require.Nil(t, tool["internal"])
		require.Equal(t, "cve-research", tool["pack"])
		require.Equal(t, "intel", tool["class"])
		require.Equal(t, "medium", tool["risk"])
		require.Equal(t, "research", tool["network_mode"])
		require.Equal(t, "rt-intel-tools:local", tool["image"])
		require.Equal(t, true, tool["requires_approval"])
		require.NotEmpty(t, tool["description"])
		require.NotEmpty(t, tool["allowed_roles"])
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}
}
