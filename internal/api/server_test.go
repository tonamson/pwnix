package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

type fakeTester struct {
	gotProfile domain.ProviderProfile
	gotCreds   providers.Credentials
	gotModel   string
	usage      providers.Usage
	err        error
}

func (f *fakeTester) TestConnection(_ context.Context, p domain.ProviderProfile, c providers.Credentials, model string) (providers.Usage, error) {
	f.gotProfile = p
	f.gotCreds = c
	f.gotModel = model
	return f.usage, f.err
}

func newTestEnv(t *testing.T, tester Tester) (*httptest.Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Tester: tester})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token
}

func doJSON(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, data
}

func TestAuthAndProviderCRUD(t *testing.T) {
	ts, st, token := newTestEnv(t, nil)

	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/health", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/providers", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	// Same-origin browser bootstrap returns the local token without manual setup.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/bootstrap", nil)
	require.NoError(t, err)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	bootResp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	bootData, err := io.ReadAll(bootResp.Body)
	bootResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, bootResp.StatusCode)
	require.Equal(t, "no-store", bootResp.Header.Get("Cache-Control"))
	var bootstrap struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(bootData, &bootstrap))
	require.Equal(t, token, bootstrap.Token)
	// Cross-site browser requests cannot read the token.
	crossReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/bootstrap", nil)
	require.NoError(t, err)
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossResp, err := http.DefaultClient.Do(crossReq)
	require.NoError(t, err)
	crossResp.Body.Close()
	require.Equal(t, http.StatusForbidden, crossResp.StatusCode)
	originReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/bootstrap", nil)
	require.NoError(t, err)
	originReq.Header.Set("Origin", "https://evil.example")
	originResp, err := http.DefaultClient.Do(originReq)
	require.NoError(t, err)
	originResp.Body.Close()
	require.Equal(t, http.StatusForbidden, originResp.StatusCode)
	// Non-browser local calls without cross-origin headers are allowed.
	plainReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/bootstrap", nil)
	require.NoError(t, err)
	plainResp, err := http.DefaultClient.Do(plainReq)
	require.NoError(t, err)
	plainResp.Body.Close()
	require.Equal(t, http.StatusOK, plainResp.StatusCode)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"token": "wrong"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"token": token})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.NotEmpty(t, resp.Cookies())

	create := providerRequest{
		Name:         "claude-main",
		Protocol:     domain.ProtocolAnthropicMessages,
		BaseURL:      "https://api.anthropic.com/v1",
		APIKey:       "sk-ant-secret-123456",
		DefaultModel: "claude-sonnet-4",
		Models:       []string{"claude-sonnet-4"},
		ExtraHeaders: map[string]string{"X-Team": "rt"},
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, create)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	var created providerResponse
	require.NoError(t, json.Unmarshal(data, &created))
	require.NotEmpty(t, created.ID)
	require.True(t, created.APIKeySet)
	require.NotContains(t, string(data), "sk-ant-secret-123456")
	require.Equal(t, []string{"X-Team"}, created.ExtraHeaderNames)

	stored, err := st.GetProviderProfile(context.Background(), created.ID)
	require.NoError(t, err)
	require.NotContains(t, string(stored.APIKeyEncrypted), "sk-ant-secret-123456")

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, providerRequest{
		Name:         "claude-renamed",
		Protocol:     domain.ProtocolAnthropicMessages,
		BaseURL:      "https://api.anthropic.com/v1",
		DefaultModel: "claude-sonnet-4",
		Models:       []string{"claude-sonnet-4"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var updated providerResponse
	require.NoError(t, json.Unmarshal(data, &updated))
	require.Equal(t, "claude-renamed", updated.Name)
	require.True(t, updated.APIKeySet)

	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/providers/"+created.ID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/providers/"+created.ID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestProviderTestConnectionAndUsageStats(t *testing.T) {
	tester := &fakeTester{usage: providers.Usage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15}}
	ts, st, token := newTestEnv(t, tester)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, map[string]any{
		"name": "openai-main", "protocol": "openai_chat", "base_url": "https://api.openai.com/v1",
		"api_key": "sk-openai-secret", "default_model": "gpt-test",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	var created providerResponse
	require.NoError(t, json.Unmarshal(data, &created))

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+created.ID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "sk-openai-secret", tester.gotCreds.APIKey)
	require.Equal(t, "gpt-test", tester.gotModel)

	now := time.Now().UTC()
	_, err := st.InsertUsage(context.Background(), domain.UsageRecord{AgentRole: "analyst", ProviderProfileID: created.ID, Protocol: domain.ProtocolOpenAIChat, Model: "gpt-test", InputTokens: 100, OutputTokens: 20, TotalTokens: 120, CreatedAt: now})
	require.NoError(t, err)
	_, err = st.InsertUsage(context.Background(), domain.UsageRecord{AgentRole: "supervisor", ProviderProfileID: created.ID, Protocol: domain.ProtocolOpenAIChat, Model: "gpt-test", InputTokens: 30, OutputTokens: 10, TotalTokens: 40, CreatedAt: now})
	require.NoError(t, err)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?model=gpt-test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var stats struct {
		Data []domain.UsageAggregate `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &stats))
	require.Len(t, stats.Data, 2)
	total := 0
	for _, a := range stats.Data {
		total += a.TotalTokens
	}
	require.Equal(t, 160, total)
}
