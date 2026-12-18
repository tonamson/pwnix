package api

// M6 Task 11 API security tests: every M6 route requires bearer auth, tool
// metadata is complete and secret-free, OAST tokens are write-only/sealed, and
// approval/L3 effective-cap responses never echo credentials or tokens.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestM6SecurityRoutesRequireAuth(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	engagementID := createTestEngagement(t, ts, token, map[string]any{
		"name": "M6 security", "client": "Acme", "contract_ref": "C-1", "authorized_by": "op",
	})
	routes := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/tools", nil},
		{http.MethodGet, "/api/v1/settings/rate-limits", nil},
		{http.MethodPut, "/api/v1/settings/rate-limits", map[string]any{}},
		{http.MethodGet, "/api/v1/settings/rate-limits/effective-l3?engagement_id=" + engagementID, nil},
		{http.MethodGet, "/api/v1/engagements/" + engagementID + "/policy", nil},
		{http.MethodPut, "/api/v1/engagements/" + engagementID + "/policy", map[string]any{}},
		{http.MethodGet, "/api/v1/settings/oast", nil},
		{http.MethodPut, "/api/v1/settings/oast", map[string]any{}},
		{http.MethodGet, "/api/v1/approvals", nil},
	}
	for _, tc := range routes {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", tc.body)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestM6SecurityToolsMetadataNoSecrets(t *testing.T) {
	ts, _, token, _ := newM2Env(t)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/tools", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	require.NotEmpty(t, body.Data)

	forbiddenKeys := map[string]bool{
		"token": true, "token_encrypted": true, "password": true, "secret": true,
		"api_key": true, "apikey": true, "authorization": true, "cookie": true,
		"proxy_secret": true, "credential_secret": true,
	}
	byName := map[string]map[string]any{}
	for _, tool := range body.Data {
		name, _ := tool["name"].(string)
		require.NotEmpty(t, name)
		byName[name] = tool
		for key := range tool {
			require.False(t, forbiddenKeys[strings.ToLower(key)], "tool %s exposes field %q", name, key)
		}
		encoded, err := json.Marshal(tool)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), token, "tool %s echoed the API token", name)
	}

	// M6 APT/Web2 manifests expose license, gateway and ATT&CK metadata.
	for _, name := range []string{"nmap_scan", "impacket_action", "bloodhound_collect", "certipy_action", "kerbrute_enum", "naabu_scan", "nikto_scan", "gitleaks_scan", "trufflehog_scan"} {
		tool, ok := byName[name]
		require.True(t, ok, "missing M6 manifest %s", name)
		require.NotEmpty(t, tool["license"], name)
		require.NotEmpty(t, tool["license_note"], name)
		require.NotEmpty(t, tool["attack_technique_ids"], name)
		require.NotEmpty(t, tool["approval_class"], name)
		require.NotEmpty(t, tool["action_classes"], name)
	}
	for _, name := range []string{"nmap_scan", "naabu_scan"} {
		require.Equal(t, "gateway", byName[name]["network_mode"], name)
		require.NotEmpty(t, byName[name]["gateway_protocols"], name)
	}

	// Internal tools are listed with metadata and never sandbox images.
	for _, name := range []string{"payload_lookup", "interactsh_poll"} {
		tool, ok := byName[name]
		require.True(t, ok, "missing internal tool %s", name)
		require.Equal(t, true, tool["internal"], name)
		require.NotEmpty(t, tool["description"], name)
	}
	require.NotEmpty(t, byName["interactsh_poll"]["license"])
}

func TestM6SecurityOASTTokenWriteOnlyAndNotAudited(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedOASTAllowlist(t, st, "oast.example.test")
	const sentinel = "m6-oast-sentinel-token-3c9f"

	resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled":    true,
		"server_url": "https://oast.example.test",
		"token":      sentinel,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), sentinel)
	require.Contains(t, string(data), `"token_set":true`)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/oast", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), sentinel)
	obj := decodeObject(t, data)
	require.Equal(t, true, obj["token_set"])
	require.NotContains(t, obj, "token")
	require.NotContains(t, obj, "token_encrypted")

	// DB setting stores only sealed ciphertext.
	raw, err := st.GetSetting(t.Context(), "oast.config")
	require.NoError(t, err)
	require.NotContains(t, raw, sentinel)

	// Operator audit event records token_set only.
	events, err := st.ListRecentEvents(context.Background(), nil, 100)
	require.NoError(t, err)
	sawAudit := false
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, sentinel)
		if ev.Kind == "oast_settings_updated" {
			sawAudit = true
			require.Contains(t, ev.PayloadJSON, `"token_set":true`)
		}
	}
	require.True(t, sawAudit, "missing oast_settings_updated audit event")
}

func TestM6SecurityEffectiveL3AndApprovalsNoSecrets(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	engagementID := createTestEngagement(t, ts, token, map[string]any{
		"name": "M6 effective", "client": "Acme", "contract_ref": "C-2", "authorized_by": "op",
	})

	// Configure global caps and an engagement override, then read the
	// effective preview.
	resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/rate-limits", token, validL3RateLimitBody())
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/engagements/"+engagementID+"/policy", token, validL3PolicyBody())
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/rate-limits/effective-l3?engagement_id="+engagementID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	eff := decodeObject(t, data)
	require.Equal(t, engagementID, eff["engagement_id"])
	require.Equal(t, true, eff["l3_gateway_enabled"])
	require.NotContains(t, eff, "token")
	require.NotContains(t, string(data), token)
	effective, ok := eff["effective"].(map[string]any)
	require.True(t, ok)
	require.ElementsMatch(t, l3CapsKeys, mapKeys(effective))
	// Engagement override 50 pps is below global 250, so it wins.
	require.Equal(t, float64(50), effective["packets_per_second"])

	// Approval with a gateway L3 proposed action is returned verbatim (no
	// secrets are introduced by the API) and does not echo the bearer token.
	l3Proposal := `{"tool":"nmap_scan","normalized_argv":["/usr/bin/nmap","-sT","172.31.240.10"],` +
		`"image":"rt-tools-apt:local","image_id":"sha256:abc","network_mode":"gateway","risk":"high",` +
		`"approval_class":"recon","l3_policy":{"gateway":true,"allow":[{"ip":"172.31.240.10","port":"3000","protocol":"tcp"}],` +
		`"rate":{"packets_per_second":100,"packet_burst":200,"connections_per_minute":60,"connection_burst":10,"max_concurrent":2,"dns_queries_per_minute":60,"dns_burst":10}},` +
		`"effective_l3_caps":{"packets_per_second":100,"packet_burst":200,"connections_per_minute":60,"connection_burst":10,"max_concurrent":2,"dns_queries_per_minute":60,"dns_burst":10}}`
	approval := seedTestApproval(t, st, func(a *domain.Approval) {
		a.Risk = "high"
		a.ProposedActionJSON = l3Proposal
	})
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/approvals", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token)
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	var found map[string]any
	for _, item := range list.Data {
		if item["id"] == approval.ID {
			found = item
		}
	}
	require.NotNil(t, found)
	var proposal map[string]any
	require.NoError(t, json.Unmarshal([]byte(found["proposed_action_json"].(string)), &proposal))
	require.Equal(t, "nmap_scan", proposal["tool"])
	require.Equal(t, "gateway", proposal["network_mode"])
	require.Equal(t, "high", proposal["risk"])
	require.Equal(t, "recon", proposal["approval_class"])
	require.Contains(t, proposal, "l3_policy")
	require.Contains(t, proposal, "effective_l3_caps")
	require.NotContains(t, found["proposed_action_json"], token)
}
