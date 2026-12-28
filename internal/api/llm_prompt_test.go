package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func newLLMPromptTestEnv(t *testing.T, defaultSuffix string) (*httptest.Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	cleanDefault, err := config.NormalizeLLMSystemPromptSuffix(defaultSuffix)
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(context.Background(), config.LLMSystemPromptSuffixDefaultSettingKey, cleanDefault, now))
	require.NoError(t, st.PutSetting(context.Background(), config.LLMSystemPromptSuffixSettingKey, cleanDefault, now))
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	srv := New(Deps{
		Store:  st,
		Sealer: sealer,
		Auth:   NewAuth(token),
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token
}

func decodeLLMPromptResponse(t *testing.T, data []byte) llmPromptResponse {
	t.Helper()
	var resp llmPromptResponse
	require.NoError(t, json.Unmarshal(data, &resp))
	return resp
}

func TestMigrationSeedsDefaultGlobalSystemPromptInDatabase(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	defaultRaw, err := st.GetSetting(ctx, config.LLMSystemPromptSuffixDefaultSettingKey)
	require.NoError(t, err)
	require.Contains(t, defaultRaw, "Content Guidelines + Sandbox Execution Contract")
	require.Greater(t, len(defaultRaw), 30000)

	currentRaw, err := st.GetSetting(ctx, config.LLMSystemPromptSuffixSettingKey)
	require.NoError(t, err)
	require.Equal(t, defaultRaw, currentRaw)
}

func TestLLMPromptSettingsDefaultCustomAndReset(t *testing.T) {
	ts, st, token := newLLMPromptTestEnv(t, "  default global suffix  ")

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/llm-prompt", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeLLMPromptResponse(t, data)
	require.Equal(t, "default global suffix", got.Suffix)
	require.Equal(t, "default global suffix", got.DefaultSuffix)
	require.False(t, got.IsCustom)
	require.Equal(t, config.MaxLLMSystemPromptSuffixBytes, got.MaxBytes)

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/llm-prompt", token, map[string]any{
		"suffix": "  operator override\nline two  ",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got = decodeLLMPromptResponse(t, data)
	require.Equal(t, "operator override\nline two", got.Suffix)
	require.Equal(t, "default global suffix", got.DefaultSuffix)
	require.True(t, got.IsCustom)

	stored, err := st.GetSetting(context.Background(), config.LLMSystemPromptSuffixSettingKey)
	require.NoError(t, err)
	require.Equal(t, "operator override\nline two", stored)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/llm-prompt", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got = decodeLLMPromptResponse(t, data)
	require.Equal(t, "operator override\nline two", got.Suffix)
	require.True(t, got.IsCustom)

	// An explicitly saved empty suffix stays custom so the operator can disable
	// the global suffix without falling back to the database default.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/llm-prompt", token, map[string]any{
		"suffix": "   ",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got = decodeLLMPromptResponse(t, data)
	require.Empty(t, got.Suffix)
	require.Equal(t, "default global suffix", got.DefaultSuffix)
	require.True(t, got.IsCustom)

	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/llm-prompt", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got = decodeLLMPromptResponse(t, data)
	require.Equal(t, "default global suffix", got.Suffix)
	require.Equal(t, "default global suffix", got.DefaultSuffix)
	require.False(t, got.IsCustom)

	stored, err = st.GetSetting(context.Background(), config.LLMSystemPromptSuffixSettingKey)
	require.NoError(t, err)
	require.Equal(t, "default global suffix", stored)
	defaultStored, err := st.GetSetting(context.Background(), config.LLMSystemPromptSuffixDefaultSettingKey)
	require.NoError(t, err)
	require.Equal(t, "default global suffix", defaultStored)
}

func TestLLMPromptSettingsRejectsInvalidSuffix(t *testing.T) {
	ts, _, token := newLLMPromptTestEnv(t, "default")

	resp, data := doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/llm-prompt", token, map[string]any{
		"suffix": "bad\x00suffix",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/llm-prompt", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeLLMPromptResponse(t, data)
	require.Equal(t, "default", got.Suffix)
	require.False(t, got.IsCustom)
}

func TestLLMPromptSettingsEmptyDefaultAndNoOverride(t *testing.T) {
	ts, st, token := newLLMPromptTestEnv(t, "")
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/llm-prompt", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeLLMPromptResponse(t, data)
	require.Empty(t, got.Suffix)
	require.Empty(t, got.DefaultSuffix)
	require.False(t, got.IsCustom)

	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/llm-prompt", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	stored, err := st.GetSetting(context.Background(), config.LLMSystemPromptSuffixSettingKey)
	require.NoError(t, err)
	require.Empty(t, stored)
}
