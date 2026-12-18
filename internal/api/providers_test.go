package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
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

type probeFakeAdapter struct {
	protocol domain.Protocol
	stream   func(ctx context.Context, profile domain.ProviderProfile, creds providers.Credentials, req providers.Request) (<-chan providers.StreamEvent, error)
}

func (a *probeFakeAdapter) Protocol() domain.Protocol { return a.protocol }

func (a *probeFakeAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds providers.Credentials, req providers.Request) (<-chan providers.StreamEvent, error) {
	return a.stream(ctx, profile, creds, req)
}

func probeEvents(events ...providers.StreamEvent) <-chan providers.StreamEvent {
	ch := make(chan providers.StreamEvent, len(events)+1)
	for _, ev := range events {
		ch <- ev
	}
	close(ch)
	return ch
}

func newProbeTestEnv(t *testing.T, adapter providers.Adapter) (*httptest.Server, *store.Store, string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(context.Background(), dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x33}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	registry := providers.NewRegistryWith(map[domain.Protocol]providers.Adapter{
		domain.ProtocolOpenAIChat: adapter,
	})
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Tester: registry})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	const apiKey = "sk-probe-secret-key-1234567890"
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, map[string]any{
		"name":          "probe-provider",
		"protocol":      "openai_chat",
		"base_url":      "https://api.deepseek.example/v1",
		"api_key":       apiKey,
		"default_model": "cmd/deepseek/deepseek-v4.1-flash",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	created := decodeProviderResponse(t, data)
	return ts, st, token, created.ID, apiKey, dbPath
}

func assertProbeNoSecretOnDisk(t *testing.T, dbPath, secret string) {
	t.Helper()
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		require.NotContains(t, string(data), secret, "secret leaked in %s", path)
	}
}

func TestProviderProbeCapableAndRecordsProbeCall(t *testing.T) {
	adapter := &probeFakeAdapter{protocol: domain.ProtocolOpenAIChat}
	adapter.stream = func(_ context.Context, _ domain.ProviderProfile, _ providers.Credentials, req providers.Request) (<-chan providers.StreamEvent, error) {
		if len(req.Tools) > 0 {
			return probeEvents(
				providers.StreamEvent{Type: providers.EventReasoningDelta, Text: "plan the probe"},
				providers.StreamEvent{Type: providers.EventToolCall, ToolCall: &providers.ToolCall{ID: "call-1", Name: "probe_echo", Arguments: `{"value":"ok"}`}},
				providers.StreamEvent{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 10, OutputTokens: 20, ReasoningTokens: 4, TotalTokens: 30}},
				providers.StreamEvent{Type: providers.EventDone, StopReason: "tool_calls"},
			), nil
		}
		return probeEvents(
			providers.StreamEvent{Type: providers.EventTextDelta, Text: `{"ok":true}`},
			providers.StreamEvent{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 3, OutputTokens: 4, TotalTokens: 7}},
			providers.StreamEvent{Type: providers.EventDone, StopReason: "stop"},
		), nil
	}
	ts, st, token, id, apiKey, dbPath := newProbeTestEnv(t, adapter)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+id+"/probe", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	var report providerProbeReport
	require.NoError(t, json.Unmarshal(data, &report))
	require.True(t, report.StreamingOK)
	require.True(t, report.ReasoningContent)
	require.True(t, report.ToolCalls)
	require.True(t, report.ToolArgumentsJSON)
	require.True(t, report.UsageReported)
	require.Equal(t, "tool_calls", report.FinishReason)
	require.True(t, report.StrictJSONOK)
	require.GreaterOrEqual(t, report.LatencyMS, 0)
	require.Equal(t, 20, report.OutputTokens)
	require.Equal(t, 4, report.ReasoningTokens)
	require.Empty(t, report.Warnings)
	require.NotNil(t, report.Warnings)

	// The probe call is recorded as llm_calls.kind='probe' with no trajectory
	// or steps, and no plaintext secret is stored.
	var kind, trajectoryID, profileID, model, stopReason string
	var reasoning int
	require.NoError(t, st.DB().QueryRowContext(context.Background(),
		`SELECT kind, trajectory_id, provider_profile_id, model, stop_reason, reasoning_available FROM llm_calls`).
		Scan(&kind, &trajectoryID, &profileID, &model, &stopReason, &reasoning))
	require.Equal(t, string(domain.LLMCallKindProbe), kind)
	require.Empty(t, trajectoryID)
	require.Equal(t, id, profileID)
	require.Equal(t, "cmd/deepseek/deepseek-v4.1-flash", model)
	require.Equal(t, "tool_calls", stopReason)
	require.Equal(t, 1, reasoning)
	var trajectories, steps int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM trajectories`).Scan(&trajectories))
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM trajectory_steps`).Scan(&steps))
	require.Zero(t, trajectories)
	require.Zero(t, steps)
	assertProbeNoSecretOnDisk(t, dbPath, apiKey)
}

func TestProviderProbeMissingToolCallsAndReasoningBudgetWarnings(t *testing.T) {
	t.Run("missing tool calls", func(t *testing.T) {
		adapter := &probeFakeAdapter{protocol: domain.ProtocolOpenAIChat}
		adapter.stream = func(_ context.Context, _ domain.ProviderProfile, _ providers.Credentials, req providers.Request) (<-chan providers.StreamEvent, error) {
			if len(req.Tools) > 0 {
				return probeEvents(
					providers.StreamEvent{Type: providers.EventReasoningDelta, Text: "thinking"},
					providers.StreamEvent{Type: providers.EventTextDelta, Text: "I cannot call tools"},
					providers.StreamEvent{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 5, OutputTokens: 9, ReasoningTokens: 3, TotalTokens: 14}},
					providers.StreamEvent{Type: providers.EventDone, StopReason: "stop"},
				), nil
			}
			return probeEvents(
				providers.StreamEvent{Type: providers.EventTextDelta, Text: `{"ok":true}`},
				providers.StreamEvent{Type: providers.EventDone, StopReason: "stop"},
			), nil
		}
		ts, st, token, id, key, dbPath := newProbeTestEnv(t, adapter)
		resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+id+"/probe", token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.NotContains(t, string(data), key)
		var report providerProbeReport
		require.NoError(t, json.Unmarshal(data, &report))
		require.True(t, report.StreamingOK)
		require.True(t, report.ReasoningContent)
		require.False(t, report.ToolCalls)
		require.False(t, report.ToolArgumentsJSON)
		require.True(t, report.UsageReported)
		require.Equal(t, "stop", report.FinishReason)
		require.True(t, report.StrictJSONOK)
		require.Contains(t, report.Warnings, probeWarningToolCallsMissing)
		require.NotContains(t, report.Warnings, probeWarningUsageNotReported)
		var count int
		require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM llm_calls WHERE kind='probe'`).Scan(&count))
		require.Equal(t, 1, count)
		assertProbeNoSecretOnDisk(t, dbPath, key)
	})

	t.Run("reasoning uses all output budget", func(t *testing.T) {
		adapter := &probeFakeAdapter{protocol: domain.ProtocolOpenAIChat}
		adapter.stream = func(_ context.Context, _ domain.ProviderProfile, _ providers.Credentials, req providers.Request) (<-chan providers.StreamEvent, error) {
			if len(req.Tools) > 0 {
				return probeEvents(
					providers.StreamEvent{Type: providers.EventReasoningDelta, Text: "deep reasoning consumes the whole budget"},
					providers.StreamEvent{Type: providers.EventUsage, Usage: &providers.Usage{InputTokens: 10, OutputTokens: 256, ReasoningTokens: 256, TotalTokens: 266}},
					providers.StreamEvent{Type: providers.EventDone, StopReason: "length"},
				), nil
			}
			return probeEvents(
				providers.StreamEvent{Type: providers.EventTextDelta, Text: `{"ok":true}`},
				providers.StreamEvent{Type: providers.EventDone, StopReason: "stop"},
			), nil
		}
		ts, _, token, id, key, dbPath := newProbeTestEnv(t, adapter)
		resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+id+"/probe", token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.NotContains(t, string(data), key)
		var report providerProbeReport
		require.NoError(t, json.Unmarshal(data, &report))
		require.True(t, report.ReasoningContent)
		require.False(t, report.ToolCalls)
		require.Equal(t, "length", report.FinishReason)
		require.Equal(t, 256, report.OutputTokens)
		require.Equal(t, 256, report.ReasoningTokens)
		require.Contains(t, report.Warnings, probeWarningReasoningUsesAllBudget)
		require.Contains(t, report.Warnings, probeWarningToolCallsMissing)
		assertProbeNoSecretOnDisk(t, dbPath, key)
	})
}

func TestProviderProbeErrorsRedactSecretsAuthAnd404(t *testing.T) {
	const apiKey = "sk-probe-secret-key-1234567890"
	adapter := &probeFakeAdapter{protocol: domain.ProtocolOpenAIChat}
	adapter.stream = func(_ context.Context, _ domain.ProviderProfile, creds providers.Credentials, _ providers.Request) (<-chan providers.StreamEvent, error) {
		return nil, fmt.Errorf("upstream rejected key %s", creds.APIKey)
	}
	ts, st, token, id, _, dbPath := newProbeTestEnv(t, adapter)

	// Auth required.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+id+"/probe", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))

	// Missing provider -> 404.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/missing/probe", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Provider errors never echo the provider key.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+id+"/probe", token, nil)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode, string(data))
	require.Equal(t, "provider_error", errorCode(t, data))
	require.NotContains(t, string(data), apiKey)
	require.Contains(t, string(data), "upstream rejected key")

	var count int
	var errText string
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM llm_calls WHERE kind='probe'`).Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, st.DB().QueryRow(`SELECT error FROM llm_calls WHERE kind='probe'`).Scan(&errText))
	require.NotContains(t, errText, apiKey)
	assertProbeNoSecretOnDisk(t, dbPath, apiKey)
	require.True(t, strings.Contains(errText, "upstream rejected key"))
}
