package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/oast"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func seedOASTAllowlist(t *testing.T, st *store.Store, hosts ...string) {
	t.Helper()
	raw, err := json.Marshal(hosts)
	require.NoError(t, err)
	require.NoError(t, st.UpsertIntelSettings(context.Background(), domain.IntelSettings{
		EnabledSourcesJSON:    "[]",
		CacheTTLSec:           3600,
		FreshSinceDays:        7,
		WatchIntervalHours:    24,
		ResearchAllowlistJSON: string(raw),
		DefaultQuotaPerMinute: 30,
		UpdatedAt:             time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}))
}

func getOASTSettingsMap(t *testing.T, tsURL, token string) map[string]any {
	t.Helper()
	resp, data := doJSON(t, http.MethodGet, tsURL+"/api/v1/settings/oast", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var out map[string]any
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}

func decryptStoredOASTToken(t *testing.T, rawSetting string) string {
	t.Helper()
	var stored oast.Config
	require.NoError(t, json.Unmarshal([]byte(rawSetting), &stored))
	require.NotEmpty(t, stored.TokenEncrypted)
	sealed, err := base64.StdEncoding.DecodeString(stored.TokenEncrypted)
	require.NoError(t, err)
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	plain, err := sealer.Open(sealed)
	require.NoError(t, err)
	return string(plain)
}

func TestOASTSettingsRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newM2Env(t)
	for _, tc := range []struct {
		method string
		body   any
	}{
		{http.MethodGet, nil},
		{http.MethodPut, map[string]any{"enabled": false}},
	} {
		resp, data := doJSON(t, tc.method, ts.URL+"/api/v1/settings/oast", "", tc.body)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestOASTSettingsGetDefaultsAndValidation(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedOASTAllowlist(t, st, "oast.example.test", "127.0.0.1")

	// Defaults return exactly the safe fields.
	defaults := getOASTSettingsMap(t, ts.URL, token)
	require.Len(t, defaults, 4)
	require.Equal(t, false, defaults["enabled"])
	require.Equal(t, "", defaults["server_url"])
	require.Equal(t, false, defaults["allow_private"])
	require.Equal(t, false, defaults["token_set"])
	require.NotContains(t, defaults, "token")
	require.NotContains(t, defaults, "token_encrypted")

	badRequests := []struct {
		name string
		body map[string]any
	}{
		{"unknown field", map[string]any{"enabled": true, "extra": true}},
		{"enabled without url", map[string]any{"enabled": true, "server_url": ""}},
		{"unlisted host", map[string]any{"enabled": true, "server_url": "https://unlisted.example.test"}},
		{"http public", map[string]any{"enabled": true, "server_url": "http://oast.example.test"}},
		{"metadata ip", map[string]any{"enabled": true, "server_url": "https://169.254.169.254", "allow_private": true}},
		{"metadata ipv6", map[string]any{"enabled": true, "server_url": "https://[fd00:ec2::254]", "allow_private": true}},
		{"link-local", map[string]any{"enabled": true, "server_url": "https://[fe80::1]", "allow_private": true}},
		{"userinfo", map[string]any{"enabled": true, "server_url": "https://user:pass@oast.example.test"}},
		{"query", map[string]any{"enabled": true, "server_url": "https://oast.example.test?x=1"}},
		{"http private without allow_private", map[string]any{"enabled": true, "server_url": "http://127.0.0.1:8080", "allow_private": false}},
		{"token newline", map[string]any{"enabled": true, "server_url": "https://oast.example.test", "token": "bad\ntoken"}},
		{"token space", map[string]any{"enabled": true, "server_url": "https://oast.example.test", "token": "bad token"}},
	}
	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, tc.body)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
			require.Equal(t, "bad_request", errorCode(t, data))
		})
	}
	// Failed requests did not change settings.
	defaults = getOASTSettingsMap(t, ts.URL, token)
	require.Equal(t, false, defaults["enabled"])
	require.Equal(t, "", defaults["server_url"])
}

func TestOASTSettingsUpdateTokenWriteOnlyAuditAndPreserve(t *testing.T) {
	ts, st, token, _ := newM2Env(t)
	seedOASTAllowlist(t, st, "oast.example.test", "127.0.0.1")

	token1 := "oast-token-one-super-secret"
	resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled":       true,
		"server_url":    "https://oast.example.test/",
		"allow_private": false,
		"token":         token1,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token1)
	var updated map[string]any
	require.NoError(t, json.Unmarshal(data, &updated))
	require.Equal(t, true, updated["enabled"])
	require.Equal(t, "https://oast.example.test", updated["server_url"])
	require.Equal(t, false, updated["allow_private"])
	require.Equal(t, true, updated["token_set"])
	require.NotContains(t, updated, "token")
	require.NotContains(t, updated, "token_encrypted")

	// Stored config is exact JSON with sealed token only.
	raw1, err := st.GetSetting(context.Background(), oast.ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, raw1, token1)
	var stored1 map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw1), &stored1))
	require.Len(t, stored1, 4)
	require.Contains(t, stored1, "enabled")
	require.Contains(t, stored1, "server_url")
	require.Contains(t, stored1, "token_encrypted")
	require.Contains(t, stored1, "allow_private")
	sealed1, _ := stored1["token_encrypted"].(string)
	require.NotEmpty(t, sealed1)
	require.Equal(t, token1, decryptStoredOASTToken(t, raw1))

	// GET never exposes the token or ciphertext.
	getResp, getData := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/oast", token, nil)
	require.Equal(t, http.StatusOK, getResp.StatusCode)
	require.NotContains(t, string(getData), token1)
	require.NotContains(t, string(getData), sealed1)
	require.NotContains(t, string(getData), "token_encrypted")
	require.Contains(t, string(getData), `"token_set":true`)

	// Omitting token (and empty token) preserves the sealed token.
	for _, body := range []map[string]any{
		{"enabled": true, "server_url": "https://oast.example.test", "allow_private": false},
		{"enabled": true, "server_url": "https://oast.example.test", "allow_private": false, "token": ""},
	} {
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, body)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, string(data), `"token_set":true`)
		require.NotContains(t, string(data), token1)
		raw, err := st.GetSetting(context.Background(), oast.ConfigKey)
		require.NoError(t, err)
		var stored map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &stored))
		require.Equal(t, sealed1, stored["token_encrypted"])
	}

	// New token replaces ciphertext; invalid token update leaves it unchanged.
	token2 := "oast-token-two-replacement"
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled": true, "server_url": "https://oast.example.test", "allow_private": false, "token": token2,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), token2)
	raw2, err := st.GetSetting(context.Background(), oast.ConfigKey)
	require.NoError(t, err)
	require.NotContains(t, raw2, token2)
	require.NotContains(t, raw2, token1)
	require.Equal(t, token2, decryptStoredOASTToken(t, raw2))

	resp, _ = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled": true, "server_url": "https://oast.example.test", "allow_private": false, "token": "bad\ntoken",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	rawAfterBad, err := st.GetSetting(context.Background(), oast.ConfigKey)
	require.NoError(t, err)
	require.Equal(t, raw2, rawAfterBad)

	// Private/lab http URLs require allow_private=true and allowlisted host.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled": true, "server_url": "http://127.0.0.1:8080", "allow_private": true, "token": token2,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"server_url":"http://127.0.0.1:8080"`)
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled": true, "server_url": "http://127.0.0.1:8080", "allow_private": false,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Disabling clears server_url while preserving sealed token.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/oast", token, map[string]any{
		"enabled": false, "server_url": "", "allow_private": false,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"token_set":true`)
	require.Contains(t, string(data), `"server_url":""`)

	// Audit events include settings updates but never token plaintext/ciphertext.
	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	found := false
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, token1)
		require.NotContains(t, ev.PayloadJSON, token2)
		require.NotContains(t, ev.PayloadJSON, sealed1)
		if ev.Kind == "oast_settings_updated" {
			found = true
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Contains(t, payload, "token_set")
			require.NotContains(t, payload, "token")
			require.NotContains(t, payload, "token_encrypted")
		}
	}
	require.True(t, found, "expected oast_settings_updated audit event")
}
