package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func decodeProviderResponse(t *testing.T, data []byte) providerResponse {
	t.Helper()
	var resp providerResponse
	require.NoError(t, json.Unmarshal(data, &resp))
	return resp
}

func TestUpdateProviderPreservesStoredSecretsAndPriceTable(t *testing.T) {
	tester := &fakeTester{}
	ts, st, token := newTestEnv(t, tester)
	priceTable := `{"claude-sonnet-4":{"input":3,"output":15}}`

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, map[string]any{
		"name":             "claude-main",
		"protocol":         "anthropic_messages",
		"base_url":         "https://api.anthropic.com/v1",
		"api_key":          "sk-ant-secret-123456",
		"default_model":    "claude-sonnet-4",
		"models":           []string{"claude-sonnet-4"},
		"extra_headers":    map[string]string{"X-Team": "team-secret-value"},
		"price_table_json": priceTable,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeProviderResponse(t, data)
	require.True(t, created.APIKeySet)
	require.Equal(t, []string{"X-Team"}, created.ExtraHeaderNames)

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, map[string]any{
		"name":          "claude-renamed",
		"protocol":      "anthropic_messages",
		"base_url":      "https://api.anthropic.com/v1",
		"default_model": "claude-sonnet-4",
		"models":        []string{"claude-sonnet-4"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeProviderResponse(t, data)
	require.Equal(t, "claude-renamed", updated.Name)
	require.True(t, updated.APIKeySet)
	require.Equal(t, []string{"X-Team"}, updated.ExtraHeaderNames)
	require.NotContains(t, string(data), "sk-ant-secret-123456")
	require.NotContains(t, string(data), "team-secret-value")

	stored, err := st.GetProviderProfile(context.Background(), created.ID)
	require.NoError(t, err)
	require.Equal(t, priceTable, stored.PriceTableJSON)

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+created.ID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "sk-ant-secret-123456", tester.gotCreds.APIKey)
	require.Equal(t, map[string]string{"X-Team": "team-secret-value"}, tester.gotCreds.ExtraHeaders)

	// An explicit empty price table also leaves the stored table untouched.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, map[string]any{
		"name":             "claude-renamed",
		"protocol":         "anthropic_messages",
		"base_url":         "https://api.anthropic.com/v1",
		"default_model":    "claude-sonnet-4",
		"models":           []string{"claude-sonnet-4"},
		"price_table_json": "",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stored, err = st.GetProviderProfile(context.Background(), created.ID)
	require.NoError(t, err)
	require.Equal(t, priceTable, stored.PriceTableJSON)
}

func TestUpdateProviderMergesExtraHeadersAndAllowsClear(t *testing.T) {
	tester := &fakeTester{}
	ts, st, token := newTestEnv(t, tester)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, map[string]any{
		"name":          "openai-main",
		"protocol":      "openai_chat",
		"base_url":      "https://api.openai.com/v1",
		"api_key":       "sk-openai-secret-value",
		"default_model": "gpt-test",
		"extra_headers": map[string]string{
			"X-Team":  "team-secret-value",
			"X-Trace": "trace-secret-value",
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeProviderResponse(t, data)

	// Adding a header preserves existing names and values while overriding
	// same-name headers (case-insensitively).
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, map[string]any{
		"name":          "openai-main",
		"protocol":      "openai_chat",
		"base_url":      "https://api.openai.com/v1",
		"default_model": "gpt-test",
		"extra_headers": map[string]string{
			"X-New":  "new-secret-value",
			"x-team": "updated-team-secret",
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeProviderResponse(t, data)
	require.Equal(t, []string{"X-New", "X-Trace", "x-team"}, updated.ExtraHeaderNames)
	require.NotContains(t, string(data), "updated-team-secret")
	require.NotContains(t, string(data), "new-secret-value")
	require.NotContains(t, string(data), "trace-secret-value")

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+created.ID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]string{
		"X-New":   "new-secret-value",
		"X-Trace": "trace-secret-value",
		"x-team":  "updated-team-secret",
	}, tester.gotCreds.ExtraHeaders)

	// Clear all headers with no replacement map.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, map[string]any{
		"name":                "openai-main",
		"protocol":            "openai_chat",
		"base_url":            "https://api.openai.com/v1",
		"default_model":       "gpt-test",
		"clear_extra_headers": true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cleared := decodeProviderResponse(t, data)
	require.Empty(t, cleared.ExtraHeaderNames)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+created.ID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Empty(t, tester.gotCreds.ExtraHeaders)
	require.Equal(t, "sk-openai-secret-value", tester.gotCreds.APIKey)
	stored, err := st.GetProviderProfile(context.Background(), created.ID)
	require.NoError(t, err)
	require.Empty(t, stored.ExtraHeadersEncrypted)

	// Re-add headers, then clear and replace them in a single update.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, map[string]any{
		"name":          "openai-main",
		"protocol":      "openai_chat",
		"base_url":      "https://api.openai.com/v1",
		"default_model": "gpt-test",
		"extra_headers": map[string]string{"X-Old": "old-secret-value"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, map[string]any{
		"name":                "openai-main",
		"protocol":            "openai_chat",
		"base_url":            "https://api.openai.com/v1",
		"default_model":       "gpt-test",
		"clear_extra_headers": true,
		"extra_headers":       map[string]string{"X-Only": "only-secret-value"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	replaced := decodeProviderResponse(t, data)
	require.Equal(t, []string{"X-Only"}, replaced.ExtraHeaderNames)
	require.False(t, strings.Contains(string(data), "old-secret-value"))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+created.ID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]string{"X-Only": "only-secret-value"}, tester.gotCreds.ExtraHeaders)

	// The request with only a valid clear_extra_headers field still decodes.
	require.NoError(t, json.Unmarshal([]byte(`{"clear_extra_headers":true}`), &providerRequest{}))
}
