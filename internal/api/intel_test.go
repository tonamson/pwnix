package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type fakeIntelConnectionTester struct {
	mu          sync.Mutex
	calls       int
	gotProvider domain.IntelProvider
	gotKey      string
	result      IntelTestResult
	err         error
}

func (f *fakeIntelConnectionTester) TestConnection(_ context.Context, p domain.IntelProvider, apiKey string) (IntelTestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.gotProvider = p
	f.gotKey = apiKey
	if f.err != nil {
		return IntelTestResult{}, f.err
	}
	if f.result == (IntelTestResult{}) {
		return IntelTestResult{OK: true, Detail: "connection ok"}, nil
	}
	return f.result, nil
}

type fakeIntelWatchEngine struct {
	fakeRunController
	mu    sync.Mutex
	jobID string
	err   error
	calls []string
}

func (f *fakeIntelWatchEngine) EnqueueCVEWatch(_ context.Context, engagementID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, engagementID)
	if f.err != nil {
		return "", f.err
	}
	if f.jobID == "" {
		return "job-watch-1", nil
	}
	return f.jobID, nil
}

func (f *fakeIntelWatchEngine) callsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func newIntelEnv(t *testing.T, eng RunController, tester IntelConnectivityTester) (*httptest.Server, *store.Store, *secrets.Sealer, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), IntelTester: tester, Engine: eng})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, sealer, token
}

func allEvents(t *testing.T, st *store.Store) []domain.Event {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	return events
}

func eventsByKind(events []domain.Event, kind string) []domain.Event {
	out := []domain.Event{}
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func TestIntelRoutesRequireAuth(t *testing.T) {
	ts, _, _, _ := newIntelEnv(t, nil, nil)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/cve-research"},
		{http.MethodPut, "/api/v1/settings/cve-research"},
		{http.MethodGet, "/api/v1/settings/cve-research/providers"},
		{http.MethodPost, "/api/v1/settings/cve-research/providers"},
		{http.MethodPut, "/api/v1/settings/cve-research/providers/some-id"},
		{http.MethodDelete, "/api/v1/settings/cve-research/providers/some-id"},
		{http.MethodPost, "/api/v1/settings/cve-research/providers/some-id/test"},
		{http.MethodPost, "/api/v1/engagements/some-id/cve-watch/run"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestIntelSettingsGetDefaultsAndUpdate(t *testing.T) {
	ts, st, _, token := newIntelEnv(t, nil, nil)

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"enabled_sources", "cache_ttl_sec", "fresh_since_days", "auto_web_research",
		"watch_interval_hours", "research_allowlist", "default_quota_per_minute",
		"updated_at", "providers",
	}, mapKeys(settings))
	require.ElementsMatch(t, []string{"nvd", "cvelistv5", "osv", "github_advisory", "kev", "epss", "exploitdb"}, settings["enabled_sources"])
	require.Equal(t, float64(3600), settings["cache_ttl_sec"])
	require.Equal(t, float64(7), settings["fresh_since_days"])
	require.Equal(t, false, settings["auto_web_research"])
	require.Equal(t, float64(24), settings["watch_interval_hours"])
	require.Equal(t, float64(30), settings["default_quota_per_minute"])
	require.Empty(t, settings["research_allowlist"])
	require.Empty(t, settings["providers"])
	_, err := time.Parse(time.RFC3339, settings["updated_at"].(string))
	require.NoError(t, err)

	badCases := []map[string]any{
		{"enabled_sources": []string{"nvd", "unknown"}},
		{"cache_ttl_sec": -1},
		{"cache_ttl_sec": 86401},
		{"fresh_since_days": 0},
		{"fresh_since_days": 31},
		{"watch_interval_hours": 0},
		{"watch_interval_hours": 169},
		{"default_quota_per_minute": 0},
		{"default_quota_per_minute": 601},
		{"research_allowlist": []string{"https://nvd.nist.gov"}},
		{"research_allowlist": []string{"nvd.nist.gov/path"}},
		{"research_allowlist": []string{"bad host"}},
		{"research_allowlist": []string{"user@github.com"}},
		{"research_allowlist": []string{""}},
		{"unknown_field": true},
	}
	for _, body := range badCases {
		resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body %v: %s", body, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}

	update := map[string]any{
		"enabled_sources":          []string{"nvd", "github", "osv", "nvd"},
		"cache_ttl_sec":            600,
		"fresh_since_days":         14,
		"auto_web_research":        true,
		"watch_interval_hours":     12,
		"research_allowlist":       []string{"NVD.NIST.GOV", "*.Example.com", "nvd.nist.gov"},
		"default_quota_per_minute": 60,
	}
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research", token, update)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	require.Equal(t, []any{"nvd", "github_advisory", "osv"}, updated["enabled_sources"])
	require.Equal(t, float64(600), updated["cache_ttl_sec"])
	require.Equal(t, float64(14), updated["fresh_since_days"])
	require.Equal(t, true, updated["auto_web_research"])
	require.Equal(t, float64(12), updated["watch_interval_hours"])
	require.Equal(t, float64(60), updated["default_quota_per_minute"])
	require.Equal(t, []any{"nvd.nist.gov", "example.com"}, updated["research_allowlist"])

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	persisted := decodeObject(t, data)
	require.Equal(t, []any{"nvd", "github_advisory", "osv"}, persisted["enabled_sources"])
	require.Equal(t, float64(600), persisted["cache_ttl_sec"])
	require.Equal(t, true, persisted["auto_web_research"])
	require.Equal(t, []any{"nvd.nist.gov", "example.com"}, persisted["research_allowlist"])

	// Partial update leaves other fields untouched.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research", token, map[string]any{
		"fresh_since_days": 3,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	partial := decodeObject(t, data)
	require.Equal(t, float64(3), partial["fresh_since_days"])
	require.Equal(t, float64(600), partial["cache_ttl_sec"])
	require.Equal(t, true, partial["auto_web_research"])

	// Zero cache TTL is allowed (cache disabled).
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research", token, map[string]any{
		"cache_ttl_sec": 0,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, float64(0), decodeObject(t, data)["cache_ttl_sec"])

	events := eventsByKind(allEvents(t, st), intelAuditSettingsUpdated)
	require.Len(t, events, 3)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, float64(600), payload["cache_ttl_sec"])
	require.Equal(t, float64(2), payload["research_allowlist_count"])
	require.Equal(t, domain.EventActorOperator, events[0].ActorType)
}

func TestIntelProvidersCRUDMaskingAndKeyPreservation(t *testing.T) {
	tester := &fakeIntelConnectionTester{}
	ts, st, sealer, token := newIntelEnv(t, nil, tester)
	apiKey := "nvd-secret-key-123456"
	headerSecret := "header-secret-value"
	secondKey := "nvd-replacement-key-987654"

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, map[string]any{
		"kind":          "nvd",
		"name":          "Primary NVD",
		"base_url":      "https://services.nvd.nist.gov/rest/json/cves/2.0/",
		"api_key":       apiKey,
		"enabled":       true,
		"extra_headers": map[string]string{"X-Auth": headerSecret},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	require.NotContains(t, string(data), headerSecret)
	require.NotContains(t, string(data), "encrypted")
	created := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"id", "kind", "name", "base_url", "enabled", "api_key_set", "api_key_masked",
		"extra_headers", "extra_header_names", "created_at", "updated_at",
	}, mapKeys(created))
	require.Equal(t, "nvd", created["kind"])
	require.Equal(t, "Primary NVD", created["name"])
	require.Equal(t, "https://services.nvd.nist.gov/rest/json/cves/2.0", created["base_url"])
	require.Equal(t, true, created["enabled"])
	require.Equal(t, true, created["api_key_set"])
	require.Equal(t, "****", created["api_key_masked"])
	require.Equal(t, []any{"X-Auth"}, created["extra_header_names"])
	require.Equal(t, map[string]any{"X-Auth": "****"}, created["extra_headers"])
	_, hasAPIKey := created["api_key"]
	require.False(t, hasAPIKey)
	providerID := created["id"].(string)

	stored, err := st.GetIntelProvider(context.Background(), providerID)
	require.NoError(t, err)
	require.NotEmpty(t, stored.APIKeyEncrypted)
	require.NotContains(t, string(stored.APIKeyEncrypted), apiKey)
	require.NotContains(t, stored.ConfigJSON, headerSecret)
	require.NotContains(t, stored.ConfigJSON, apiKey)
	plain, err := sealer.Open(stored.APIKeyEncrypted)
	require.NoError(t, err)
	require.Equal(t, apiKey, string(plain))
	cfg := parseIntelProviderConfig(stored.ConfigJSON)
	require.NotEmpty(t, cfg.headersEncrypted)
	headers, err := (&Server{deps: Deps{Sealer: sealer}}).openIntelExtraHeaders(cfg.headersEncrypted)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"X-Auth": headerSecret}, headers)
	originalCiphertext := append([]byte(nil), stored.APIKeyEncrypted...)

	// GET settings and providers list return masked views only.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	require.NotContains(t, string(data), headerSecret)
	settings := decodeObject(t, data)
	providers := settings["providers"].([]any)
	require.Len(t, providers, 1)
	require.Equal(t, "****", providers[0].(map[string]any)["api_key_masked"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research/providers", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.Equal(t, providerID, list.Data[0]["id"])

	// Update without api_key preserves the stored ciphertext and key.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
		"name":    "Renamed NVD",
		"enabled": false,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	updated := decodeObject(t, data)
	require.Equal(t, "Renamed NVD", updated["name"])
	require.Equal(t, false, updated["enabled"])
	require.Equal(t, true, updated["api_key_set"])
	require.Equal(t, []any{"X-Auth"}, updated["extra_header_names"])
	stored, err = st.GetIntelProvider(context.Background(), providerID)
	require.NoError(t, err)
	require.Equal(t, originalCiphertext, stored.APIKeyEncrypted)

	// Update with a new api_key replaces the ciphertext.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
		"api_key":       secondKey,
		"extra_headers": map[string]string{"X-New": "new-header-value"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secondKey)
	require.NotContains(t, string(data), "new-header-value")
	require.NotContains(t, string(data), headerSecret)
	replaced := decodeObject(t, data)
	require.Equal(t, []any{"X-Auth", "X-New"}, replaced["extra_header_names"])
	require.Equal(t, map[string]any{"X-Auth": "****", "X-New": "****"}, replaced["extra_headers"])
	stored, err = st.GetIntelProvider(context.Background(), providerID)
	require.NoError(t, err)
	require.NotEqual(t, originalCiphertext, stored.APIKeyEncrypted)
	plain, err = sealer.Open(stored.APIKeyEncrypted)
	require.NoError(t, err)
	require.Equal(t, secondKey, string(plain))
	cfg = parseIntelProviderConfig(stored.ConfigJSON)
	headers, err = (&Server{deps: Deps{Sealer: sealer}}).openIntelExtraHeaders(cfg.headersEncrypted)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"X-Auth": headerSecret, "X-New": "new-header-value"}, headers)

	// Clear extra headers.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
		"clear_extra_headers": true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cleared := decodeObject(t, data)
	require.Empty(t, cleared["extra_header_names"])
	require.Equal(t, map[string]any{}, cleared["extra_headers"])

	// Clear API key.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
		"clear_api_key": true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	keyCleared := decodeObject(t, data)
	require.Equal(t, false, keyCleared["api_key_set"])
	require.Equal(t, "", keyCleared["api_key_masked"])
	stored, err = st.GetIntelProvider(context.Background(), providerID)
	require.NoError(t, err)
	require.Empty(t, stored.APIKeyEncrypted)

	// Validation errors.
	badCreate := []map[string]any{
		{"kind": "bogus"},
		{"kind": "nvd", "base_url": "http://nvd.example.com"},
		{"kind": "nvd", "base_url": "https://user:pass@nvd.example.com"},
		{"kind": "search:searxng"},
		{"kind": "nvd", "api_key": "k", "extra_headers": map[string]string{"Bad Header": "v"}},
		{"kind": "nvd", "api_key": "k", "extra_headers": map[string]string{"Host": "evil.example"}},
		{"kind": "nvd", "api_key": "k", "extra_headers": map[string]string{"X-Test": "a\r\nInjected: 1"}},
		{"kind": "nvd", "unknown": true},
	}
	for _, body := range badCreate {
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body %v: %s", body, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
		"api_key":       "k",
		"clear_api_key": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
		"kind": "bogus",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Unknown provider routes return 404.
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/missing", token, map[string]any{"name": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/cve-research/providers/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers/missing/test", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Delete provider and verify it is gone.
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, data = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research/providers", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Empty(t, list.Data)

	// Audit events exist and contain no secrets.
	events := allEvents(t, st)
	require.Len(t, eventsByKind(events, intelAuditProviderCreated), 1)
	require.Len(t, eventsByKind(events, intelAuditProviderUpdated), 4)
	require.Len(t, eventsByKind(events, intelAuditProviderDeleted), 1)
	for _, ev := range events {
		payload := ev.PayloadJSON
		for _, secret := range []string{apiKey, secondKey, headerSecret, "new-header-value"} {
			require.NotContains(t, payload, secret, "audit event %s leaked secret", ev.Kind)
		}
	}
}

func TestIntelProviderTestEndpointSanitized(t *testing.T) {
	tester := &fakeIntelConnectionTester{}
	ts, st, _, token := newIntelEnv(t, nil, tester)
	apiKey := "super-secret-intel-key"

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, map[string]any{
		"kind":    "github",
		"name":    "GitHub Advisory",
		"api_key": apiKey,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	providerID := decodeObject(t, data)["id"].(string)

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	result := decodeObject(t, data)
	require.Equal(t, true, result["ok"])
	require.NotEmpty(t, result["detail"])
	require.Equal(t, apiKey, tester.gotKey)
	require.Equal(t, domain.IntelProviderGitHub, tester.gotProvider.Kind)

	// Upstream error containing the key is redacted.
	tester.err = fmt.Errorf("upstream rejected Authorization: Bearer %s", apiKey)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID+"/test", token, nil)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode, string(data))
	require.Equal(t, "intel_provider_error", errorCode(t, data))
	require.NotContains(t, string(data), apiKey)
	require.Contains(t, string(data), "[REDACTED]")

	// A result with ok=false and a key-bearing detail is also sanitized.
	tester.err = nil
	tester.result = IntelTestResult{OK: false, Detail: "bad key " + apiKey}
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID+"/test", token, nil)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)

	// HTTPError bodies are never echoed.
	tester.result = IntelTestResult{}
	tester.err = &intel.HTTPError{StatusCode: 503, Body: "<html>upstream secret " + apiKey + "</html>"}
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID+"/test", token, nil)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode, string(data))
	require.NotContains(t, string(data), apiKey)
	require.NotContains(t, string(data), "<html>")
	require.Contains(t, string(data), "HTTP 503")

	events := allEvents(t, st)
	tested := eventsByKind(events, intelAuditProviderTested)
	require.Len(t, tested, 4)
	for _, ev := range tested {
		require.NotContains(t, ev.PayloadJSON, apiKey)
	}
	require.Equal(t, 4, tester.calls)

	// Missing tester returns a clear configuration error.
	ts2, _, _, token2 := newIntelEnv(t, nil, nil)
	resp, data = doJSON(t, http.MethodPost, ts2.URL+"/api/v1/settings/cve-research/providers", token2, map[string]any{
		"kind": "nvd",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	id2 := decodeObject(t, data)["id"].(string)
	resp, data = doJSON(t, http.MethodPost, ts2.URL+"/api/v1/settings/cve-research/providers/"+id2+"/test", token2, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
}

func TestDefaultIntelConnectivityTesterProbeSanitized(t *testing.T) {
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("apiKey")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulnerabilities":[],"totalResults":0}`))
	}))
	defer srv.Close()
	client := &intel.Client{AllowHTTP: true, AllowPrivateHosts: []string{"127.0.0.1"}}
	tester := NewIntelConnectivityTester(client)
	p := domain.IntelProvider{ID: uuid.NewString(), Kind: domain.IntelProviderNVD, BaseURL: srv.URL, Enabled: true}
	res, err := tester.TestConnection(context.Background(), p, "probe-secret-key")
	require.NoError(t, err)
	require.True(t, res.OK)
	require.Equal(t, "probe-secret-key", gotKey)

	badKey := "probe-secret-key"
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<html>leak ` + badKey + `</html>`))
	}))
	defer failSrv.Close()
	p.BaseURL = failSrv.URL
	_, err = tester.TestConnection(context.Background(), p, badKey)
	require.Error(t, err)
	require.NotContains(t, err.Error(), badKey)
	require.NotContains(t, err.Error(), "<html>")
	require.Contains(t, err.Error(), "HTTP 500")
}

func TestManualCVEWatchTrigger(t *testing.T) {
	eng := &fakeIntelWatchEngine{jobID: "job-watch-42"}
	ts, st, _, token := newIntelEnv(t, eng, nil)
	active := seedActiveEngagement(t, st)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+active.ID+"/cve-watch/run", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	body := decodeObject(t, data)
	require.Equal(t, "job-watch-42", body["job_id"])
	require.Equal(t, "queued", body["status"])
	require.Equal(t, []string{active.ID}, eng.callsSnapshot())

	events := eventsByKind(allEvents(t, st), intelAuditWatchRequested)
	require.Len(t, events, 1)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &payload))
	require.Equal(t, active.ID, payload["engagement_id"])
	require.Equal(t, "job-watch-42", payload["job_id"])

	// Unknown engagement -> 404, no enqueue.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/missing/cve-watch/run", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Len(t, eng.callsSnapshot(), 1)

	// Unauthorized (draft) engagement -> 409, no enqueue.
	now := time.Now().UTC()
	draft := domain.Engagement{
		ID: uuid.NewString(), Name: "draft", Status: domain.EngagementDraft,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), draft))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+draft.ID+"/cve-watch/run", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "engagement_not_authorized", errorCode(t, data))
	require.Len(t, eng.callsSnapshot(), 1)

	// Engine errors are mapped without leaking internal details.
	eng.err = fmt.Errorf("queue exploded with secret-internal-detail")
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+active.ID+"/cve-watch/run", token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.NotContains(t, string(data), "secret-internal-detail")
	eng.err = store.ErrNotFound
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+active.ID+"/cve-watch/run", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	eng.err = engine.ErrEngagementNotAuthorized
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+active.ID+"/cve-watch/run", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "engagement_not_authorized", errorCode(t, data))

	// No engine wired -> 503.
	ts2, st2, _, token2 := newIntelEnv(t, nil, nil)
	active2 := seedActiveEngagement(t, st2)
	resp, data = doJSON(t, http.MethodPost, ts2.URL+"/api/v1/engagements/"+active2.ID+"/cve-watch/run", token2, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
}

func TestIntelSettingsUpdateFallbackDefaults(t *testing.T) {
	ts, st, _, token := newIntelEnv(t, nil, nil)
	_, err := st.DB().Exec(`DELETE FROM intel_settings`)
	require.NoError(t, err)
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := decodeObject(t, data)
	require.Equal(t, float64(3600), settings["cache_ttl_sec"])
	require.Equal(t, float64(30), settings["default_quota_per_minute"])
	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research", token, map[string]any{
		"enabled_sources": []string{"osv"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []any{"osv"}, decodeObject(t, data)["enabled_sources"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []any{"osv"}, decodeObject(t, data)["enabled_sources"])
}

func TestIntelProvidersOSINTKindsEncryptedAndTested(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		kind    domain.IntelProviderKind
		baseURL string
		key     string
	}{
		{"crtsh", "https://crt.sh", ""},
		{"urlscan", "https://urlscan.io", "urlscan-secret-key-1"},
		{"shodan", "https://api.shodan.io", "shodan-secret-key-2"},
		{"censys", "https://search.censys.io", "censys-id:censys-secret-3"},
		{"securitytrails", "https://api.securitytrails.com", "st-secret-key-4"},
	}
	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			tester := &fakeIntelConnectionTester{}
			ts, st, sealer, token := newIntelEnv(t, nil, tester)
			body := map[string]any{
				"kind":     string(tc.kind),
				"name":     "OSINT " + string(tc.kind),
				"base_url": tc.baseURL,
				"enabled":  true,
			}
			if tc.key != "" {
				body["api_key"] = tc.key
			}
			resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, body)
			require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
			if tc.key != "" {
				require.NotContains(t, string(data), tc.key)
			}
			require.NotContains(t, string(data), "encrypted")
			created := decodeObject(t, data)
			require.Equal(t, string(tc.kind), created["kind"])
			require.Equal(t, tc.baseURL, created["base_url"])
			if tc.key != "" {
				require.Equal(t, true, created["api_key_set"])
				require.Equal(t, "****", created["api_key_masked"])
			} else {
				require.Equal(t, false, created["api_key_set"])
				require.Equal(t, "", created["api_key_masked"])
			}
			providerID := created["id"].(string)

			stored, err := st.GetIntelProvider(ctx, providerID)
			require.NoError(t, err)
			if tc.key != "" {
				require.NotEmpty(t, stored.APIKeyEncrypted)
				require.NotContains(t, string(stored.APIKeyEncrypted), tc.key)
				plain, err := sealer.Open(stored.APIKeyEncrypted)
				require.NoError(t, err)
				require.Equal(t, tc.key, string(plain))
			}

			// List and settings include the OSINT kind, masked only.
			resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings/cve-research/providers", token, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
			if tc.key != "" {
				require.NotContains(t, string(data), tc.key)
			}
			var list struct {
				Data []map[string]any `json:"data"`
			}
			require.NoError(t, json.Unmarshal(data, &list))
			require.Len(t, list.Data, 1)
			require.Equal(t, string(tc.kind), list.Data[0]["kind"])

			// Update via PUT keeps the kind and preserves masked key.
			resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, map[string]any{
				"name": "Renamed " + string(tc.kind),
			})
			require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
			updated := decodeObject(t, data)
			require.Equal(t, "Renamed "+string(tc.kind), updated["name"])
			require.Equal(t, string(tc.kind), updated["kind"])

			// Test connection endpoint decrypts key for the tester and never
			// records the key in audit.
			resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID+"/test", token, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
			tester.mu.Lock()
			gotKind := tester.gotProvider.Kind
			gotKey := tester.gotKey
			tester.mu.Unlock()
			require.Equal(t, tc.kind, gotKind)
			require.Equal(t, tc.key, gotKey)
			if tc.key != "" {
				require.NotContains(t, string(data), tc.key)
			}
			events := allEvents(t, st)
			for _, ev := range events {
				if tc.key != "" && strings.Contains(ev.PayloadJSON, tc.key) {
					t.Fatalf("audit event %s leaked provider key", ev.Kind)
				}
			}
			// Delete works for OSINT kinds.
			resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/settings/cve-research/providers/"+providerID, token, nil)
			require.Equal(t, http.StatusNoContent, resp.StatusCode)
		})
	}

	// Invalid kind remains rejected.
	ts, _, _, token := newIntelEnv(t, nil, nil)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cve-research/providers", token, map[string]any{
		"kind": "not-a-kind", "name": "bad",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
}
