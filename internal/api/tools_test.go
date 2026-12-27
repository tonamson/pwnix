package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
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
	require.GreaterOrEqual(t, len(body.Data), 19)

	baseKeys := []string{
		"name", "description", "pack", "class", "image", "risk", "network_mode",
		"input_schema", "requires_approval", "allowed_roles",
		"timeout_max_s", "max_output_bytes", "version",
	}
	newMetadataKeys := map[string]bool{
		"license": true, "license_note": true, "uses_credentials": true,
		"data_inputs": true, "gateway_protocols": true, "approval_class": true,
		"action_classes": true, "lab_profile": true, "lab_limits": true,
		"sandbox_limits": true, "attack_technique_ids": true,
		"requires_policy_allow": true,
	}
	matrixMetadataKeys := map[string]bool{
		"source": true, "operator_only": true, "planner_selectable": true,
		"capabilities": true, "cap_metric": true, "available": true,
		"unavailable_reason": true,
	}
	allowedManifestKeys := map[string]bool{"internal": true}
	for _, k := range baseKeys {
		allowedManifestKeys[k] = true
	}
	for k := range newMetadataKeys {
		allowedManifestKeys[k] = true
	}
	for k := range matrixMetadataKeys {
		allowedManifestKeys[k] = true
	}

	byName := map[string]map[string]any{}
	seen := map[string]bool{}
	for _, tool := range body.Data {
		keys := mapKeys(tool)
		for _, k := range baseKeys {
			require.Contains(t, tool, k, "tool missing %q: %v", k, tool["name"])
		}
		for _, k := range keys {
			require.True(t, allowedManifestKeys[k], "unexpected tool field %q on %v", k, tool["name"])
		}
		name, _ := tool["name"].(string)
		require.NotEmpty(t, name)
		require.False(t, seen[name], "duplicate tool %q", name)
		seen[name] = true
		if internal, _ := tool["internal"].(bool); internal {
			require.Contains(t, keys, "internal")
		}
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok, "%s input_schema must be an embedded JSON object", name)
		require.Equal(t, "object", schema["type"], name)
		require.Equal(t, false, schema["additionalProperties"], name)
		require.NotEmpty(t, tool["description"], name)
		require.NotEmpty(t, tool["allowed_roles"], name)
		require.NotNil(t, tool["timeout_max_s"], name)
		byName[name] = tool
	}

	// Core manifests remain present; later pack tasks may add more.
	for _, name := range []string{"http_fetch", "osv_scanner", "poc_runner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		_, ok := byName[name]
		require.True(t, ok, "missing core manifest tool %s", name)
	}
	gatedBash, ok := byName["gated_bash"]
	require.True(t, ok, "missing gated_bash manifest")
	require.Equal(t, true, gatedBash["requires_policy_allow"], "gated_bash must be annotated default-deny/requires policy allow")
	require.Equal(t, true, gatedBash["requires_approval"])
	require.Equal(t, "gateway", gatedBash["network_mode"])
	require.Equal(t, "high", gatedBash["risk"])

	fetch, ok := byName["http_fetch"]
	require.True(t, ok)
	require.Equal(t, "web-mvp", fetch["pack"])
	require.Equal(t, "pwnix-sandbox-web:local", fetch["image"])
	require.Equal(t, "active", fetch["class"])
	require.Equal(t, "medium", fetch["risk"])
	require.Equal(t, "proxy", fetch["network_mode"])
	require.Equal(t, true, fetch["requires_approval"])
	require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier"}, fetch["allowed_roles"])
	require.Equal(t, float64(30), fetch["timeout_max_s"])
	require.Equal(t, float64(262144), fetch["max_output_bytes"])
	require.Equal(t, "1", fetch["version"])
	require.NotContains(t, mapKeys(fetch), "internal")
	// Old manifests must not emit new optional metadata keys.
	for k := range newMetadataKeys {
		_, present := fetch[k]
		require.False(t, present, "old manifest must omit %s", k)
	}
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
	require.Equal(t, "pwnix-sandbox-web:local", poc["image"])
	require.Equal(t, "proxy", poc["network_mode"])
	require.Equal(t, true, poc["requires_approval"])
	require.ElementsMatch(t, []any{"exploit", "verifier", "exploit_dev", "poc_verifier"}, poc["allowed_roles"])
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
		for _, k := range []string{"license", "license_note", "uses_credentials", "data_inputs", "gateway_protocols"} {
			_, present := tool[k]
			require.False(t, present, "internal tool must omit empty %s", k)
		}
	}
	require.ElementsMatch(t, []any{"analyst", "exploit", "recon", "vuln_researcher"}, byName["web_search"]["allowed_roles"])
	require.ElementsMatch(t, []any{"analyst", "recon", "exploit", "verifier", "vuln_researcher"}, byName["web_fetch"]["allowed_roles"])
	require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}, byName["tech_to_cve"]["allowed_roles"])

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
		require.ElementsMatch(t, []any{"recon", "analyst", "exploit", "verifier", "code_analyst"}, tool["allowed_roles"])
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}

	oastTool, ok := byName["interactsh_poll"]
	require.True(t, ok, "missing internal OAST tool interactsh_poll")
	require.Equal(t, true, oastTool["internal"])
	require.Equal(t, "web-phase2", oastTool["pack"])
	require.Equal(t, "web_research", oastTool["class"])
	require.Equal(t, "high", oastTool["risk"])
	require.Equal(t, "local", oastTool["network_mode"])
	require.Equal(t, "web_scan", oastTool["approval_class"])
	require.Equal(t, map[string]any{"_default": "web_scan"}, oastTool["action_classes"])
	require.Equal(t, true, oastTool["requires_approval"])
	require.ElementsMatch(t, []any{"analyst", "exploit", "verifier"}, oastTool["allowed_roles"])
	require.ElementsMatch(t, []any{"T1190"}, oastTool["attack_technique_ids"])
	require.NotEmpty(t, oastTool["license"])
	require.NotEmpty(t, oastTool["license_note"])
	oastSchema, ok := oastTool["input_schema"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "object", oastSchema["type"])
	require.Equal(t, false, oastSchema["additionalProperties"])

	for _, name := range []string{"osv_scanner", "trivy_scan", "vulnx_query", "vulnx_scan"} {
		tool, ok := byName[name]
		require.True(t, ok, "missing CLI intel tool %s", name)
		require.Nil(t, tool["internal"])
		require.Equal(t, "cve-research", tool["pack"])
		require.Equal(t, "intel", tool["class"])
		require.Equal(t, "medium", tool["risk"])
		require.Equal(t, "research", tool["network_mode"])
		require.Equal(t, "pwnix-intel-tools:local", tool["image"])
		require.Equal(t, true, tool["requires_approval"])
		require.NotEmpty(t, tool["description"])
		require.NotEmpty(t, tool["allowed_roles"])
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}
}

var apiToolSeq atomic.Int64

type apiTestRedactor struct{}

func (apiTestRedactor) RedactString(s string) string { return s }
func (apiTestRedactor) RedactBytes(b []byte) []byte  { return b }

var _ intel.Redactor = apiTestRedactor{}

func TestListToolsIncludesRunPlaybookSupervisorTool(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	var tool map[string]any
	for _, entry := range body.Data {
		if entry["name"] == "run_playbook" {
			tool = entry
		}
	}
	require.NotNil(t, tool, "run_playbook must be listed")
	require.Equal(t, true, tool["internal"])
	require.Equal(t, []any{"supervisor"}, tool["allowed_roles"])
	require.Equal(t, "low", tool["risk"])
	require.Equal(t, "recon", tool["approval_class"])
	schema, _ := json.Marshal(tool["input_schema"])
	require.Contains(t, string(schema), `"additionalProperties":false`)
}

func TestListToolsIncludesRegistryInternalToolsAndOmitsEmptyMetadata(t *testing.T) {
	name := fmt.Sprintf("api_registry_internal_%d", apiToolSeq.Add(1))
	err := engine.RegisterInternalTool(engine.InternalToolSpec{
		Name:              name,
		Description:       "registry listed internal tool",
		Roles:             []string{"recon"},
		Schema:            json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"value":{"type":"string"}}}`),
		GateMode:          engine.GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   engine.NoTargetExtractor(),
		NetworkMode:       "gateway",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{
				Name: name, Pack: policy.PackWebPhase2, Class: policy.ClassActive,
				Risk: "high", RequiresApproval: true, NetworkMode: "gateway",
				ApprovalClass: "scan", ActionKey: "scan", LabProfile: "lab-cloud", LabOnly: true,
			}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			return raw, nil
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			return canonical, nil
		},
		Execute: func(context.Context, engine.InternalToolRequest) (engine.InternalToolResult, error) {
			return engine.InternalToolResult{Output: `{}`}, nil
		},
	})
	require.NoError(t, err)

	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	var tool map[string]any
	for _, entry := range body.Data {
		if entry["name"] == name {
			tool = entry
		}
	}
	require.NotNil(t, tool, "custom registry internal tool not listed")
	require.Equal(t, true, tool["internal"])
	require.Equal(t, "web-phase2", tool["pack"])
	require.Equal(t, "active", tool["class"])
	require.Equal(t, "high", tool["risk"])
	require.Equal(t, "gateway", tool["network_mode"])
	require.Equal(t, true, tool["requires_approval"])
	require.Equal(t, "scan", tool["approval_class"])
	require.Equal(t, "lab-cloud", tool["lab_profile"])
	for _, omitted := range []string{"license", "license_note", "uses_credentials", "data_inputs", "gateway_protocols", "action_classes", "lab_limits", "sandbox_limits", "attack_technique_ids"} {
		_, present := tool[omitted]
		require.False(t, present, "empty metadata field %s must be omitted", omitted)
	}

	// Omitempty behavior of the response struct directly.
	minimal, err := json.Marshal(toolManifestResponse{Name: "minimal"})
	require.NoError(t, err)
	var minimalMap map[string]any
	require.NoError(t, json.Unmarshal(minimal, &minimalMap))
	for _, k := range []string{"license", "license_note", "uses_credentials", "data_inputs", "gateway_protocols", "approval_class", "action_classes", "lab_profile", "lab_limits", "sandbox_limits", "attack_technique_ids"} {
		_, present := minimalMap[k]
		require.False(t, present, "zero field %s must be omitted", k)
	}
}

func TestListToolsIncludesAttackCorpusTools(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	byName := map[string]map[string]any{}
	for _, tool := range body.Data {
		name, _ := tool["name"].(string)
		byName[name] = tool
	}
	for _, name := range []string{"knowledge_attack_search", "knowledge_attack_get"} {
		tool, ok := byName[name]
		require.True(t, ok, "missing attack corpus tool %s", name)
		require.Equal(t, true, tool["internal"])
		require.Equal(t, policy.PackCVEKnowledgeBase, tool["pack"])
		require.Equal(t, "kb", tool["class"])
		require.Equal(t, "low", tool["risk"])
		require.Equal(t, "local", tool["network_mode"])
		require.Equal(t, false, tool["requires_approval"])
		roles, ok := tool["allowed_roles"].([]any)
		require.True(t, ok, "roles for %s", name)
		roleSet := map[string]bool{}
		for _, role := range roles {
			roleSet[role.(string)] = true
		}
		require.True(t, roleSet["supervisor"])
		require.True(t, roleSet["planner"])
		require.True(t, roleSet["analyst"])
		require.False(t, roleSet["reporter"])
		require.False(t, roleSet["curator"])
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok, "schema for %s", name)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
	}

	// kb_search remains a worker-only internal tool.
	kb, ok := byName["kb_search"]
	require.True(t, ok)
	kbRoles, ok := kb["allowed_roles"].([]any)
	require.True(t, ok)
	for _, role := range kbRoles {
		require.NotEqual(t, "supervisor", role)
		require.NotEqual(t, "planner", role)
	}
}

func TestToolMatrixAPIToolsMetadata(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	byName := map[string]map[string]any{}
	for _, entry := range body.Data {
		name, _ := entry["name"].(string)
		require.NotEmpty(t, name)
		require.NotContains(t, byName, name, "duplicate tool %q", name)
		byName[name] = entry
		require.Contains(t, entry, "source", name)
		require.Contains(t, entry, "operator_only", name)
		require.Contains(t, entry, "planner_selectable", name)
		require.Contains(t, entry, "available", name)
	}

	httpFetch, ok := byName["http_fetch"]
	require.True(t, ok)
	require.Equal(t, "manifest", httpFetch["source"])
	require.Equal(t, false, httpFetch["operator_only"])
	require.Equal(t, true, httpFetch["planner_selectable"])
	require.Equal(t, true, httpFetch["available"])
	require.Equal(t, "actions", httpFetch["cap_metric"])

	gated, ok := byName["gated_bash"]
	require.True(t, ok)
	require.Equal(t, "gated_bash", gated["source"])
	require.Equal(t, false, gated["operator_only"])
	require.Equal(t, false, gated["planner_selectable"])
	require.Equal(t, false, gated["available"])
	require.Contains(t, gated["unavailable_reason"], "allowed_packs_tools")
	require.Equal(t, true, gated["requires_policy_allow"])

	listAvailable, ok := byName["list_available_tools"]
	require.True(t, ok)
	require.Equal(t, true, listAvailable["internal"])
	require.Equal(t, "internal", listAvailable["source"])
	require.Equal(t, false, listAvailable["operator_only"])
	require.Equal(t, true, listAvailable["planner_selectable"])
	require.Equal(t, true, listAvailable["available"])
	require.ElementsMatch(t, []any{
		"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst",
		"reporter", "curator", "code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier",
		"apt_operator", "exploit_researcher",
	}, listAvailable["allowed_roles"])
	schema, ok := listAvailable["input_schema"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])

	// H4 U8 read-only chain tools reuse the H1 matrix metadata/API listing with
	// the dedicated u8 source and no operator-only/planner-hidden flags.
	for _, name := range []string{"chain_list", "chain_get"} {
		entry, ok := byName[name]
		require.True(t, ok, "U8 chain read tool %s missing from /api/v1/tools", name)
		require.Equal(t, "u8", entry["source"], name)
		require.Equal(t, true, entry["internal"], name)
		require.Equal(t, false, entry["operator_only"], name)
		require.Equal(t, true, entry["planner_selectable"], name)
		require.Equal(t, true, entry["available"], name)
		require.Equal(t, "low", entry["risk"], name)
		require.Equal(t, "recon", entry["approval_class"], name)
		require.Equal(t, false, entry["requires_approval"], name)
		entrySchema, ok := entry["input_schema"].(map[string]any)
		require.True(t, ok, name)
		require.Equal(t, "object", entrySchema["type"], name)
		require.Equal(t, false, entrySchema["additionalProperties"], name)
	}

	rubeus, ok := byName["rubeus_action"]
	require.True(t, ok)
	require.Equal(t, "manifest", rubeus["source"])
	require.ElementsMatch(t, []any{"winrm", "qemu_windows"}, rubeus["capabilities"])

	for _, hidden := range []string{
		"request_report", "propose_scope_update", "list_tools", "confirm_action",
		"approve_crypto_proof", "update_crypto_settings", "waive_crypto_proof",
	} {
		_, present := byName[hidden]
		require.False(t, present, "existing /api/v1/tools listing must not add supervisor/assistant/operator-only entries (%s)", hidden)
	}
}

func TestToolsAPIListsOSINT(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	byName := map[string]map[string]any{}
	for _, tool := range body.Data {
		name, _ := tool["name"].(string)
		byName[name] = tool
	}
	osintTool, ok := byName["osint_lookup"]
	require.True(t, ok, "osint_lookup must be listed by /api/v1/tools")
	require.Equal(t, true, osintTool["internal"])
	require.Equal(t, "recon-ext", osintTool["pack"])
	require.Equal(t, "passive", osintTool["class"])
	require.Equal(t, "medium", osintTool["risk"])
	require.Equal(t, "research", osintTool["network_mode"])
	require.Equal(t, "recon", osintTool["approval_class"])
	require.Equal(t, true, osintTool["requires_approval"])
	require.ElementsMatch(t, []any{"recon", "analyst"}, osintTool["allowed_roles"])
	require.NotEmpty(t, osintTool["description"])
	schema, ok := osintTool["input_schema"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])
	require.NotEmpty(t, schema["properties"])
	require.Equal(t, "internal", osintTool["source"])
	require.Equal(t, false, osintTool["operator_only"])
	require.Equal(t, true, osintTool["planner_selectable"])

	// Post-U6 registry internal tools remain listed too.
	for _, name := range []string{"payload_lookup", "interactsh_poll", "run_playbook", "source_search"} {
		tool, ok := byName[name]
		require.True(t, ok, "post-U6 internal tool %s must be listed", name)
		require.Equal(t, true, tool["internal"], name)
		require.NotEmpty(t, tool["pack"], name)
		require.NotEmpty(t, tool["class"], name)
		require.NotEmpty(t, tool["risk"], name)
		require.NotEmpty(t, tool["network_mode"], name)
		require.NotEmpty(t, tool["approval_class"], name)
		require.NotEmpty(t, tool["input_schema"], name)
	}
}
