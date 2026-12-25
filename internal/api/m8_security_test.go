package api

// M8 Task 9 API security tests: /api/v1/tools lists the M8 recon manifests,
// osint_lookup and the post-U6 registered internal tools with complete
// metadata; auth is required; OSINT provider keys are never returned; and
// responses/errors are secret-free and raw-HTML-free.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/phase3tools"
)

func TestM8SecurityToolsAPIInventoryAndMetadata(t *testing.T) {
	// Register the M7 Phase 3 lab-service internal tools in the shared registry
	// (idempotent) exactly like the pwnixw runtime wiring does.
	require.NoError(t, phase3tools.RegisterInternalTools(&phase3tools.Executor{}))

	ts, _, token, _ := newM2Env(t)
	// Auth required.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "<script")
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	byName := map[string]map[string]any{}
	for _, tool := range body.Data {
		name, _ := tool["name"].(string)
		byName[name] = tool
	}

	for _, name := range []string{
		"subfinder", "dnsx", "httpx", "katana", "gau",
		"ffuf", "nuclei", "sqlmap", "dns_axfr", "pcap_analyze",
	} {
		tool, ok := byName[name]
		require.True(t, ok, "missing M8 manifest %s", name)
		for _, key := range []string{"pack", "class", "risk", "network_mode", "approval_class", "license", "license_note"} {
			require.NotEmpty(t, tool[key], "%s missing %s", name, key)
		}
		require.NotEmpty(t, tool["action_classes"], name)
		require.NotEmpty(t, tool["attack_technique_ids"], name)
		require.NotEmpty(t, tool["sandbox_limits"], name)
		require.NotEmpty(t, tool["allowed_roles"], name)
		schema, ok := tool["input_schema"].(map[string]any)
		require.True(t, ok, "%s input_schema", name)
		require.Equal(t, false, schema["additionalProperties"], name)
	}
	require.Equal(t, "pwnix-tools-web:local", byName["subfinder"]["image"])
	require.Equal(t, "pwnix-tools-web-gpl:local", byName["sqlmap"]["image"])
	require.Equal(t, "pwnix-tools-pcap:local", byName["pcap_analyze"]["image"])
	require.Equal(t, "offline", byName["pcap_analyze"]["network_mode"])
	require.Equal(t, "gateway", byName["dnsx"]["network_mode"])
	require.Equal(t, "gateway", byName["dns_axfr"]["network_mode"])

	// osint_lookup and post-U6 internal tools are listed with non-empty
	// metadata.
	for _, name := range []string{
		"osint_lookup", "payload_lookup", "interactsh_poll", "run_playbook",
		"source_search", "lab_service_start", "lab_service_stop", "lab_service_status",
	} {
		tool, ok := byName[name]
		require.True(t, ok, "missing registered internal tool %s", name)
		require.Equal(t, true, tool["internal"], name)
		for _, key := range []string{"description", "pack", "class", "risk", "network_mode", "approval_class", "input_schema"} {
			require.NotEmpty(t, tool[key], "%s missing %s", name, key)
		}
	}
	// Knowledge-corpus internal tools are also listed (metadata present).
	for _, name := range []string{"kb_search", "knowledge_attack_search"} {
		tool, ok := byName[name]
		require.True(t, ok, "missing registered internal tool %s", name)
		require.Equal(t, true, tool["internal"], name)
		for _, key := range []string{"description", "pack", "class", "risk", "network_mode", "input_schema"} {
			require.NotEmpty(t, tool[key], "%s missing %s", name, key)
		}
	}
	require.ElementsMatch(t, []any{"recon", "analyst"}, byName["osint_lookup"]["allowed_roles"])
	require.Equal(t, "recon-ext", byName["osint_lookup"]["pack"])

	// No cve_bin_scan manifest.
	_, exists := byName["cve_bin_scan"]
	require.False(t, exists, "cve_bin_scan must not be listed")

	// cmd/pwnixd buildAPIDeps and cmd/pwnixw wire the idempotent shared registry
	// init (rtd API context + rtw engine context).
	mainSrc, err := os.ReadFile(filepath.Join("..", "..", "cmd", "pwnixd", "main.go"))
	require.NoError(t, err)
	require.Contains(t, string(mainSrc), "engine.EnsureInternalToolsRegistered()")
	rtwSrc, err := os.ReadFile(filepath.Join("..", "..", "cmd", "pwnixw", "main.go"))
	require.NoError(t, err)
	require.Contains(t, string(rtwSrc), "registerPhase3InternalTools")
	require.Contains(t, string(rtwSrc), "phase3tools.RegisterInternalTools")
}

func TestM8SecurityOSINTProviderKeysNeverReturned(t *testing.T) {
	tester := &fakeIntelConnectionTester{}
	ts, st, sealer, token := newIntelEnv(t, nil, tester)
	const sentinelKey = "m8-osint-sentinel-7f2c9a1b4d"
	ctx := context.Background()

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, map[string]any{
		"kind": "shodan", "name": "Shodan prod", "base_url": "https://api.shodan.io",
		"api_key": sentinelKey, "enabled": true,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), sentinelKey)
	created := decodeObject(t, data)
	providerID, _ := created["id"].(string)
	require.NotEmpty(t, providerID)
	require.Equal(t, true, created["api_key_set"])
	require.Equal(t, "****", created["api_key_masked"])

	stored, err := st.GetIntelProvider(ctx, providerID)
	require.NoError(t, err)
	require.NotEmpty(t, stored.APIKeyEncrypted)
	require.NotContains(t, string(stored.APIKeyEncrypted), sentinelKey)
	plain, err := sealer.Open(stored.APIKeyEncrypted)
	require.NoError(t, err)
	require.Equal(t, sentinelKey, string(plain))

	// Every API response that can mention the provider stays masked.
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/api/v1/settings/cve-research"},
		{http.MethodGet, "/api/v1/settings/cve-research/providers"},
		{http.MethodPost, "/api/v1/settings/cve-research/providers/" + providerID + "/test"},
		{http.MethodGet, "/api/v1/tools"},
		{http.MethodGet, "/api/v1/approvals"},
	} {
		resp, data = doJSON(t, tc.method, ts.URL+tc.path, token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.NotContains(t, string(data), sentinelKey, "%s leaked the provider key", tc.path)
		require.NotContains(t, string(data), "api_key_encrypted", tc.path)
		require.NotContains(t, string(data), "<script", tc.path)
	}
	// The connection tester received the decrypted key server-side only.
	tester.mu.Lock()
	require.Equal(t, sentinelKey, tester.gotKey)
	tester.mu.Unlock()

	// Audit events never contain the key.
	for _, ev := range allEvents(t, st) {
		require.NotContains(t, ev.PayloadJSON, sentinelKey, "audit event %s leaked the provider key", ev.Kind)
	}

	// Invalid OSINT provider input errors are structured and sanitized.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, map[string]any{
		"kind": "shodan", "name": "bad", "base_url": "https://user:pass@api.shodan.io",
		"api_key": sentinelKey,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), sentinelKey)
	require.NotContains(t, string(data), "goroutine")
	require.NotEmpty(t, errorCode(t, data))
}

func TestM8SecurityApprovalJSONNoSecretsOrRawHTML(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	const sentinel = "m8-approval-sentinel-proxy-secret-9e1"
	const htmlSentinel = "<script>alert(1)</script>"
	approval := seedTestApproval(t, st, func(a *domain.Approval) {
		a.Risk = "high"
		a.ProposedActionJSON = `{"tool":"httpx","args":{"targets":["app.example.com"]},` +
			`"normalized_argv":["/usr/local/bin/httpx","-l","/work/input/targets.txt","-json"],` +
			`"image":"pwnix-tools-web:local","network_mode":"proxy","risk":"medium","approval_class":"web_scan",` +
			`"token":"` + sentinel + `","html":"` + htmlSentinel + `"}`
	})
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token)
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	var found bool
	for _, item := range list.Data {
		if item["id"] == approval.ID {
			found = true
			proposed, _ := item["proposed_action_json"].(string)
			require.Contains(t, proposed, `"tool":"httpx"`)
			require.Contains(t, proposed, `"approval_class":"web_scan"`)
		}
	}
	require.True(t, found, "seeded approval must be listed")
	// The persisted JSON field is JSON-encoded (HTML escaped), so no raw HTML
	// element ever appears in the response.
	require.NotContains(t, string(data), htmlSentinel)
	require.NotContains(t, strings.ToLower(string(data)), "<html")
	require.Contains(t, string(data), `\u003cscript\u003e`)

	// Errors are sanitized JSON, never HTML or stack traces.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing-engagement", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "<html")
	require.NotContains(t, string(data), "goroutine")
	require.NotEmpty(t, errorCode(t, data))
}
