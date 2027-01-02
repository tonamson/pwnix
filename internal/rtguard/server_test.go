package rtguard_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/ratelimit"
	"pwnix/internal/rtguard"
)

const testAdminToken = "admin-token-test"

type testResolver struct {
	mu    sync.Mutex
	ips   map[string][]net.IP
	errs  map[string]error
	calls []string
}

func (r *testResolver) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	if err, ok := r.errs[host]; ok && err != nil {
		return nil, err
	}
	ips := r.ips[host]
	out := make([]net.IP, len(ips))
	copy(out, ips)
	return out, nil
}

func (r *testResolver) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func permissiveSettings() ratelimit.Settings {
	return ratelimit.Settings{
		DefaultRequestsPerMinute:   600,
		DefaultBurst:               100,
		DefaultMaxConcurrent:       10,
		DefaultDNSQueriesPerMinute: 600,
	}
}

func startServers(t *testing.T, cfg rtguard.Config) (*rtguard.Server, *httptest.Server, *httptest.Server) {
	t.Helper()
	if cfg.AdminToken == "" {
		cfg.AdminToken = testAdminToken
	}
	srv := rtguard.New(cfg)
	proxy := httptest.NewServer(srv.ProxyHandler())
	admin := httptest.NewServer(srv.AdminHandler())
	t.Cleanup(func() {
		proxy.Close()
		admin.Close()
	})
	return srv, proxy, admin
}

func adminHTTPClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
}

func adminJSON(t *testing.T, method, target, token string, body []byte) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := adminHTTPClient().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, data
}

func pushPolicy(t *testing.T, adminURL, token string, snapshot rtguard.PolicySnapshot) (int, int64, string) {
	t.Helper()
	body, err := json.Marshal(snapshot)
	require.NoError(t, err)
	status, data := adminJSON(t, http.MethodPost, adminURL+"/admin/policy", token, body)
	var out struct {
		Version int64  `json:"version"`
		Error   string `json:"error"`
	}
	if len(data) > 0 {
		require.NoError(t, json.Unmarshal(data, &out))
	}
	return status, out.Version, string(data)
}

type auditResponse struct {
	Entries []rtguard.AuditEntry `json:"entries"`
	NextSeq int64                `json:"next_seq"`
}

func getAudit(t *testing.T, adminURL, token string, since int64) auditResponse {
	t.Helper()
	status, data := adminJSON(t, http.MethodGet, fmt.Sprintf("%s/admin/audit?since=%d", adminURL, since), token, nil)
	require.Equal(t, http.StatusOK, status, "body=%s", data)
	var out auditResponse
	require.NoError(t, json.Unmarshal(data, &out), "body=%s", data)
	return out
}

func lastAudit(t *testing.T, adminURL, token string) rtguard.AuditEntry {
	t.Helper()
	resp := getAudit(t, adminURL, token, 0)
	require.NotEmpty(t, resp.Entries, "expected audit entries")
	return resp.Entries[len(resp.Entries)-1]
}

func mustProxyURL(t *testing.T, proxyServerURL, user, pass string) *url.URL {
	t.Helper()
	u, err := url.Parse(proxyServerURL)
	require.NoError(t, err)
	if user != "" || pass != "" {
		u.User = url.UserPassword(user, pass)
	}
	return u
}

func proxyClient(t *testing.T, proxyServerURL, user, pass string) *http.Client {
	t.Helper()
	pu := mustProxyURL(t, proxyServerURL, user, pass)
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func closeResp(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(data)
}

func splitHostPort(t *testing.T, addr string) (string, int, string) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port, portStr
}

func TestAdminHealthRequiresToken(t *testing.T) {
	_, _, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin"})

	status, _ := adminJSON(t, http.MethodGet, admin.URL+"/admin/health", "", nil)
	require.Equal(t, http.StatusUnauthorized, status)

	status, _ = adminJSON(t, http.MethodGet, admin.URL+"/admin/health", "wrong", nil)
	require.Equal(t, http.StatusUnauthorized, status)

	status, data := adminJSON(t, http.MethodGet, admin.URL+"/admin/health", "secret-admin", nil)
	require.Equal(t, http.StatusOK, status, "body=%s", data)
	var out map[string]string
	require.NoError(t, json.Unmarshal(data, &out))
	require.Equal(t, "ok", out["status"])
}

func TestAdminPolicyValidationAndVersion(t *testing.T) {
	resolver := &testResolver{}
	_, _, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})

	validGuard := func() rtguard.EngagementGuard {
		return rtguard.EngagementGuard{
			ProxySecret:  "proxy-secret",
			ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1"}},
			RateSettings: permissiveSettings(),
		}
	}

	// Auth required.
	body, err := json.Marshal(rtguard.PolicySnapshot{Version: 1})
	require.NoError(t, err)
	status, _ := adminJSON(t, http.MethodPost, admin.URL+"/admin/policy", "", body)
	require.Equal(t, http.StatusUnauthorized, status)

	// Malformed JSON.
	status, _ = adminJSON(t, http.MethodPost, admin.URL+"/admin/policy", "secret-admin", []byte(`{"version":`))
	require.Equal(t, http.StatusBadRequest, status)

	// Unknown fields are rejected by strict decoding.
	status, _ = adminJSON(t, http.MethodPost, admin.URL+"/admin/policy", "secret-admin",
		[]byte(`{"version":1,"engagements":{"eng":{"proxy_secret":"s","scope_rules":[],"bogus":true}}}`))
	require.Equal(t, http.StatusBadRequest, status)

	// Trailing data rejected.
	status, _ = adminJSON(t, http.MethodPost, admin.URL+"/admin/policy", "secret-admin",
		[]byte(`{"version":1,"engagements":{}} {"version":2}`))
	require.Equal(t, http.StatusBadRequest, status)

	// Missing ProxySecret.
	badSecret := rtguard.PolicySnapshot{Version: 1, Engagements: map[string]rtguard.EngagementGuard{
		"eng": {ScopeRules: []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1"}}},
	}}
	status, _, _ = pushPolicy(t, admin.URL, "secret-admin", badSecret)
	require.Equal(t, http.StatusBadRequest, status)

	// Invalid rule type.
	badType := rtguard.PolicySnapshot{Version: 1, Engagements: map[string]rtguard.EngagementGuard{
		"eng": {ProxySecret: "s", ScopeRules: []rtguard.ScopeRule{{Type: "bogus", Value: "x"}}},
	}}
	status, _, _ = pushPolicy(t, admin.URL, "secret-admin", badType)
	require.Equal(t, http.StatusBadRequest, status)

	// Uncompilable rule value.
	badValue := rtguard.PolicySnapshot{Version: 1, Engagements: map[string]rtguard.EngagementGuard{
		"eng": {ProxySecret: "s", ScopeRules: []rtguard.ScopeRule{{Type: "ip", Value: "not-an-ip"}}},
	}}
	status, _, _ = pushPolicy(t, admin.URL, "secret-admin", badValue)
	require.Equal(t, http.StatusBadRequest, status)

	// Version taken from snapshot when non-zero.
	status, version, _ := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 5,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": validGuard(),
		},
	})
	require.Equal(t, http.StatusOK, status)
	require.EqualValues(t, 5, version)

	// Version zero increments the previous version.
	status, version, _ = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": validGuard(),
		},
	})
	require.Equal(t, http.StatusOK, status)
	require.EqualValues(t, 6, version)

	// Invalid snapshot after a valid one is rejected and leaves the old snapshot.
	status, _, _ = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 99,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {ProxySecret: "", ScopeRules: nil},
		},
	})
	require.Equal(t, http.StatusBadRequest, status)

	// Negative version rejected.
	status, _, _ = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: -1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": validGuard(),
		},
	})
	require.Equal(t, http.StatusBadRequest, status)
}

func TestAdminRoutesAndMethods(t *testing.T) {
	_, _, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin"})

	status, _ := adminJSON(t, http.MethodGet, admin.URL+"/admin/policy", "secret-admin", nil)
	require.Equal(t, http.StatusMethodNotAllowed, status)

	status, _ = adminJSON(t, http.MethodPost, admin.URL+"/admin/health", "secret-admin", []byte(`{}`))
	require.Equal(t, http.StatusMethodNotAllowed, status)

	status, _ = adminJSON(t, http.MethodPost, admin.URL+"/admin/audit", "secret-admin", []byte(`{}`))
	require.Equal(t, http.StatusMethodNotAllowed, status)

	status, _ = adminJSON(t, http.MethodGet, admin.URL+"/admin/unknown", "secret-admin", nil)
	require.Equal(t, http.StatusNotFound, status)

	status, _ = adminJSON(t, http.MethodGet, admin.URL+"/admin/unknown", "", nil)
	require.Equal(t, http.StatusUnauthorized, status)

	status, _ = adminJSON(t, http.MethodGet, admin.URL+"/admin/audit?since=nope", "secret-admin", nil)
	require.Equal(t, http.StatusBadRequest, status)

	status, _ = adminJSON(t, http.MethodGet, admin.URL+"/admin/audit?since=-1", "secret-admin", nil)
	require.Equal(t, http.StatusBadRequest, status)
}

func TestAdminAuditRingAndPaging(t *testing.T) {
	fixed := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin",
		Resolver:   &testResolver{},
		Now:        func() time.Time { return fixed },
		AuditLimit: 3,
	})

	// Generate four denied requests (no credentials, no snapshot).
	noAuth := proxyClient(t, proxy.URL, "", "")
	for i := 0; i < 4; i++ {
		resp, err := noAuth.Get("http://127.0.0.1:1/event")
		require.NoError(t, err)
		require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
		_ = closeResp(t, resp)
	}

	status, _ := adminJSON(t, http.MethodGet, admin.URL+"/admin/audit", "", nil)
	require.Equal(t, http.StatusUnauthorized, status)

	page := getAudit(t, admin.URL, "secret-admin", 0)
	require.Len(t, page.Entries, 3)
	require.EqualValues(t, 4, page.NextSeq)
	require.EqualValues(t, 2, page.Entries[0].Seq)
	require.EqualValues(t, 3, page.Entries[1].Seq)
	require.EqualValues(t, 4, page.Entries[2].Seq)

	entry := page.Entries[0]
	require.Equal(t, "2026-12-17T10:30:00.000000000Z", entry.TsUTC)
	require.Equal(t, http.MethodGet, entry.Method)
	require.Equal(t, "deny", entry.Action)
	require.NotEmpty(t, entry.Reason)
	require.Equal(t, "127.0.0.1", entry.Host)
	require.Equal(t, 1, entry.Port)
	require.Equal(t, http.StatusProxyAuthRequired, entry.Status)
	require.Empty(t, entry.EngagementID)
	require.Empty(t, entry.Rule)
	require.GreaterOrEqual(t, entry.WaitMS, int64(0))

	page = getAudit(t, admin.URL, "secret-admin", 2)
	require.Len(t, page.Entries, 2)
	require.EqualValues(t, 3, page.Entries[0].Seq)
	require.EqualValues(t, 4, page.Entries[1].Seq)
	require.EqualValues(t, 4, page.NextSeq)

	page = getAudit(t, admin.URL, "secret-admin", 4)
	require.Empty(t, page.Entries)
	require.EqualValues(t, 4, page.NextSeq)

	page = getAudit(t, admin.URL, "secret-admin", 1)
	require.Len(t, page.Entries, 3)
	require.EqualValues(t, 2, page.Entries[0].Seq)
	require.EqualValues(t, 4, page.NextSeq)
}

func TestProxyHTTPAllowWithExplicitIPRule(t *testing.T) {
	var hits atomic.Int32
	var mu sync.Mutex
	var got struct {
		method     string
		path       string
		rawQuery   string
		host       string
		body       string
		header     http.Header
		authHeader string
		proxyAuth  string
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got.method = r.Method
		got.path = r.URL.Path
		got.rawQuery = r.URL.RawQuery
		got.host = r.Host
		got.body = string(body)
		got.header = r.Header.Clone()
		got.authHeader = r.Header.Get("Authorization")
		got.proxyAuth = r.Header.Get("Proxy-Authorization")
		mu.Unlock()
		w.Header().Set("X-Upstream", "yes")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "hello-through-guard")
	}))
	defer upstream.Close()

	host, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())
	resolver := &testResolver{}
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})

	snapshot := rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng-1": {
				ProxySecret: "proxy-secret-1",
				ScopeRules: []rtguard.ScopeRule{
					{Type: "ip", Value: "127.0.0.1", Ports: portStr},
				},
				RateSettings: permissiveSettings(),
			},
		},
	}
	status, version, raw := pushPolicy(t, admin.URL, "secret-admin", snapshot)
	require.Equal(t, http.StatusOK, status, raw)
	require.EqualValues(t, 1, version)

	client := proxyClient(t, proxy.URL, "eng-1", "proxy-secret-1")
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/hello?x=1", strings.NewReader("body-data"))
	require.NoError(t, err)
	req.Header.Set("X-Custom", "value")
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "drop-me")
	resp, err := client.Do(req)
	require.NoError(t, err)
	body := closeResp(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Equal(t, "hello-through-guard", body)
	require.Equal(t, "yes", resp.Header.Get("X-Upstream"))
	require.Equal(t, "text/plain", resp.Header.Get("Content-Type"))

	require.EqualValues(t, 1, hits.Load())
	mu.Lock()
	require.Equal(t, http.MethodPost, got.method)
	require.Equal(t, "/hello", got.path)
	require.Equal(t, "x=1", got.rawQuery)
	require.Equal(t, net.JoinHostPort(host, portStr), got.host)
	require.Equal(t, "body-data", got.body)
	require.Equal(t, "value", got.header.Get("X-Custom"))
	require.Empty(t, got.header.Get("X-Hop"))
	require.Empty(t, got.proxyAuth)
	require.Empty(t, got.authHeader)
	mu.Unlock()
	require.Empty(t, resolver.Calls(), "IP literal must not be resolved")

	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "eng-1", entry.EngagementID)
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, "127.0.0.1", entry.Host)
	require.Equal(t, http.MethodPost, entry.Method)
	require.Equal(t, http.StatusCreated, entry.Status)
	require.Equal(t, portStr, strconv.Itoa(entry.Port))
	require.Equal(t, "ip", entry.Rule)
	require.GreaterOrEqual(t, entry.WaitMS, int64(0))

	// Audit output must never contain the proxy secret.
	_, auditRaw := adminJSON(t, http.MethodGet, admin.URL+"/admin/audit?since=0", "secret-admin", nil)
	require.NotContains(t, string(auditRaw), "proxy-secret-1")
}

func TestProxyScopeDenialsAndAudit(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	client := proxyClient(t, proxy.URL, "eng", "secret")

	push := func(version int64, rules []rtguard.ScopeRule) {
		snapshot := rtguard.PolicySnapshot{
			Version: version,
			Engagements: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "secret", ScopeRules: rules, RateSettings: permissiveSettings()},
			},
		}
		status, ver, raw := pushPolicy(t, admin.URL, "secret-admin", snapshot)
		require.Equal(t, http.StatusOK, status, raw)
		require.EqualValues(t, version, ver)
	}

	// Out-of-scope host.
	push(1, []rtguard.ScopeRule{{Type: "domain", Value: "example.com", Ports: portStr}})
	resp, err := client.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)
	require.Contains(t, entry.Reason, "no matching allow rule")
	require.Equal(t, "127.0.0.1", entry.Host)
	require.Equal(t, portStr, strconv.Itoa(entry.Port))
	require.Empty(t, entry.Rule)

	// Exclude wins over allow.
	push(2, []rtguard.ScopeRule{
		{Type: "ip", Value: "127.0.0.1", Ports: portStr},
		{Type: "exclude", Value: "127.0.0.1", Ports: portStr},
	})
	resp, err = client.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Contains(t, entry.Reason, "excluded by scope rule")
	require.Equal(t, "ip", entry.Rule)

	// Port not allowed.
	otherPort := "1"
	if portStr == "1" {
		otherPort = "2"
	}
	push(3, []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: otherPort}})
	resp, err = client.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)
	require.Contains(t, entry.Reason, "no matching allow rule")

	require.EqualValues(t, 0, hits.Load(), "denied requests must never reach upstream")
}

func TestProxyAuthFailuresAndFailClosed(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})

	// Missing snapshot and missing credentials.
	noAuth := proxyClient(t, proxy.URL, "", "")
	resp, err := noAuth.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
	require.NotEmpty(t, resp.Header.Get("Proxy-Authenticate"))
	_ = closeResp(t, resp)
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusProxyAuthRequired, entry.Status)

	// Credentials provided but no snapshot: fail closed.
	withAuth := proxyClient(t, proxy.URL, "eng", "secret")
	resp, err = withAuth.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)
	require.Contains(t, strings.ToLower(entry.Reason), "snapshot")

	// Push a policy, then test credential failures.
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1"}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	// Missing credentials.
	resp, err = noAuth.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
	_ = closeResp(t, resp)

	// Wrong secret.
	wrong := proxyClient(t, proxy.URL, "eng", "wrong-secret")
	resp, err = wrong.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
	_ = closeResp(t, resp)
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusProxyAuthRequired, entry.Status)
	require.Equal(t, "eng", entry.EngagementID)
	require.NotContains(t, entry.Reason, "wrong-secret")

	// Unknown engagement.
	unknown := proxyClient(t, proxy.URL, "nobody", "secret")
	resp, err = unknown.Get(upstream.URL + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
	_ = closeResp(t, resp)
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "nobody", entry.EngagementID)
	require.Equal(t, http.StatusProxyAuthRequired, entry.Status)

	require.EqualValues(t, 0, hits.Load())
}

func TestProxyAcceptsURLUserinfoCredentials(t *testing.T) {
	var hits atomic.Int32
	var mu sync.Mutex
	var upstreamAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		upstreamAuth = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	srv, _, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/userinfo", nil)
	req.URL.User = url.UserPassword("eng", "secret")
	req.Header.Del("Proxy-Authorization")
	rec := httptest.NewRecorder()
	srv.ProxyHandler().ServeHTTP(rec, req)
	resp := rec.Result()
	body := closeResp(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", body)
	require.Equal(t, "ok", body)
	require.EqualValues(t, 1, hits.Load())
	mu.Lock()
	require.Empty(t, upstreamAuth, "proxy URL userinfo must not become target Authorization")
	mu.Unlock()
}

func TestProxyPrivateIPRequiresExplicitAllow(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	resolver := &testResolver{ips: map[string][]net.IP{
		"localhost": {net.ParseIP("127.0.0.1")},
	}}
	var dialMu sync.Mutex
	var dialAddrs []string
	baseDialer := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialAddrs = append(dialAddrs, addr)
		dialMu.Unlock()
		return baseDialer(ctx, network, addr)
	}

	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin",
		Resolver:   resolver,
		Dialer:     dialer,
	})
	client := proxyClient(t, proxy.URL, "eng", "secret")
	targetURL := "http://localhost:" + portStr + "/x"

	push := func(version int64, rules []rtguard.ScopeRule) {
		status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
			Version: version,
			Engagements: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "secret", ScopeRules: rules, RateSettings: permissiveSettings()},
			},
		})
		require.Equal(t, http.StatusOK, status, raw)
	}

	// Domain rule alone must not allow a private resolved address.
	push(1, []rtguard.ScopeRule{{Type: "domain", Value: "localhost", Ports: portStr}})
	resp, err := client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 0, hits.Load())
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, "localhost", entry.Host)
	require.Contains(t, entry.Reason, "127.0.0.1")
	require.Contains(t, entry.Reason, "private")
	require.Contains(t, resolver.Calls(), "localhost")

	// Explicit IP/CIDR allow rule allows the private address.
	push(2, []rtguard.ScopeRule{
		{Type: "domain", Value: "localhost", Ports: portStr},
		{Type: "ip", Value: "127.0.0.1", Ports: portStr},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", closeResp(t, resp))
	require.EqualValues(t, 1, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, http.StatusOK, entry.Status)
	require.Equal(t, "domain", entry.Rule)

	// Dialing must be pinned to the validated IP, not the hostname.
	dialMu.Lock()
	require.Len(t, dialAddrs, 1)
	require.Equal(t, net.JoinHostPort("127.0.0.1", portStr), dialAddrs[0])
	dialMu.Unlock()

	// An explicit exclude IP rule still wins over the resolved address.
	push(3, []rtguard.ScopeRule{
		{Type: "domain", Value: "localhost", Ports: portStr},
		{Type: "ip", Value: "127.0.0.1", Ports: portStr},
		{Type: "exclude", Value: "127.0.0.1", Ports: portStr},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 1, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, "ip", entry.Rule)
}

func TestProxyResolverErrorsDeny(t *testing.T) {
	resolver := &testResolver{
		errs: map[string]error{"example.test": errors.New("lookup exploded")},
		ips:  map[string][]net.IP{"empty.test": {}},
	}
	var dials atomic.Int32
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dial should not be called")
	}
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin",
		Resolver:   resolver,
		Dialer:     dialer,
	})
	client := proxyClient(t, proxy.URL, "eng", "secret")
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret: "secret",
				ScopeRules: []rtguard.ScopeRule{
					{Type: "domain", Value: "example.test", Ports: "80"},
					{Type: "domain", Value: "empty.test", Ports: "80"},
				},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	resp, err := client.Get("http://example.test:80/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)
	require.Contains(t, strings.ToLower(entry.Reason), "resolution failed")

	resp, err = client.Get("http://empty.test:80/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Contains(t, strings.ToLower(entry.Reason), "no address")

	require.EqualValues(t, 0, dials.Load(), "resolver failures must not dial")
}

func TestProxyRateLimitQuotaAndRateLimited(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})

	quotaSettings := permissiveSettings()
	quotaSettings.DefaultRequestsPerMinute = 5
	quotaSettings.DefaultBurst = 2
	quotaSettings.DefaultMaxConcurrent = 1
	quotaSettings.DefaultMaxRequestsPerRunPerDomain = 1

	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: quotaSettings,
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	client := proxyClient(t, proxy.URL, "eng", "secret")
	resp, err := client.Get(upstream.URL + "/one")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = closeResp(t, resp)

	resp, err = client.Get(upstream.URL + "/two")
	require.NoError(t, err)
	retryAfter := resp.Header.Get("Retry-After")
	body := closeResp(t, resp)
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "body=%s", body)
	require.NotEmpty(t, retryAfter)
	seconds, err := strconv.Atoi(retryAfter)
	require.NoError(t, err)
	require.Greater(t, seconds, 0)
	require.EqualValues(t, 1, hits.Load())

	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "quota_exceeded", entry.Action)
	require.Equal(t, http.StatusTooManyRequests, entry.Status)
	require.Equal(t, "127.0.0.1", entry.Host)
	require.Equal(t, http.MethodGet, entry.Method)
	require.GreaterOrEqual(t, entry.WaitMS, int64(0))

	// Immediate rate_limited rejection (degenerate burst) must return 429
	// with Retry-After and audit rate_limited.
	limitedSettings := ratelimit.Settings{
		DefaultRequestsPerMinute: 1,
		DefaultBurst:             0,
		DefaultMaxConcurrent:     1,
	}
	status, _, raw = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 2,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng2": {
				ProxySecret:  "secret2",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: limitedSettings,
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	client2 := proxyClient(t, proxy.URL, "eng2", "secret2")
	resp, err = client2.Get(upstream.URL + "/limited")
	require.NoError(t, err)
	retryAfter = resp.Header.Get("Retry-After")
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.NotEmpty(t, retryAfter)
	seconds, err = strconv.Atoi(retryAfter)
	require.NoError(t, err)
	require.Greater(t, seconds, 0)
	require.EqualValues(t, 1, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "rate_limited", entry.Action)
	require.Equal(t, http.StatusTooManyRequests, entry.Status)
}

func TestProxyCONNECTAllowAndDeny(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	host, _, portStr := splitHostPort(t, echoLn.Addr().String())

	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	proxyAddr := strings.TrimPrefix(proxy.URL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	require.NoError(t, err)
	auth := base64.StdEncoding.EncodeToString([]byte("eng:secret"))
	_, err = fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		host, portStr, host, portStr, auth)
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, statusLine, " 200 ")
	for {
		line, err := br.ReadString('\n')
		require.NoError(t, err)
		if line == "\r\n" {
			break
		}
	}
	payload := "connect-echo-payload"
	_, err = conn.Write([]byte(payload))
	require.NoError(t, err)
	buf := make([]byte, len(payload))
	_, err = io.ReadFull(br, buf)
	require.NoError(t, err)
	require.Equal(t, payload, string(buf))
	_ = conn.Close()

	// Allow audit is recorded once the tunnel is established.
	require.Eventually(t, func() bool {
		resp := getAudit(t, admin.URL, "secret-admin", 0)
		if len(resp.Entries) == 0 {
			return false
		}
		e := resp.Entries[len(resp.Entries)-1]
		return e.Action == "allow" && e.Method == http.MethodConnect
	}, 2*time.Second, 10*time.Millisecond)
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, http.StatusOK, entry.Status)
	require.Equal(t, host, entry.Host)
	require.Equal(t, portStr, strconv.Itoa(entry.Port))
	require.Equal(t, "ip", entry.Rule)

	// Denied CONNECT gets 403.
	otherPort := "1"
	if portStr == "1" {
		otherPort = "2"
	}
	status, _, raw = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 2,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: otherPort}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)
	conn2, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	require.NoError(t, err)
	_, err = fmt.Fprintf(conn2, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		host, portStr, host, portStr, auth)
	require.NoError(t, err)
	line, err := bufio.NewReader(conn2).ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, " 403 ")
	_ = conn2.Close()
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)
	require.Equal(t, http.MethodConnect, entry.Method)
}

func TestProxyDoesNotFollowRedirects(t *testing.T) {
	var firstHits, secondHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			firstHits.Add(1)
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		secondHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	client := proxyClient(t, proxy.URL, "eng", "secret")
	resp, err := client.Get(upstream.URL + "/redirect")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "/target", resp.Header.Get("Location"))
	require.EqualValues(t, 1, firstHits.Load())
	require.EqualValues(t, 0, secondHits.Load())
}

func TestProxyRejectsNonProxyRequests(t *testing.T) {
	srv, _, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/not-a-proxy-request", nil)
	srv.ProxyHandler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusBadRequest, entry.Status)
}

func TestScopeRulesFromDomain(t *testing.T) {
	in := []domain.ScopeRule{
		{ID: "r1", EngagementID: "eng", Type: domain.ScopeDomain, Value: "example.com", Ports: "80,443", Note: "n"},
		{ID: "r2", Type: domain.ScopeExclude, Value: "*.bad.example"},
		{ID: "r3", Type: domain.ScopeIP, Value: "127.0.0.1"},
	}
	out := rtguard.ScopeRulesFromDomain(in)
	require.Equal(t, []rtguard.ScopeRule{
		{Type: "domain", Value: "example.com", Ports: "80,443"},
		{Type: "exclude", Value: "*.bad.example"},
		{Type: "ip", Value: "127.0.0.1"},
	}, out)
	require.Nil(t, rtguard.ScopeRulesFromDomain(nil))
}

func TestProxyZeroRateSettingsDefaults(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret: "secret",
				ScopeRules:  []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				// RateSettings omitted: spec defaults (5 rpm, burst 2, concurrency 1).
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	client := proxyClient(t, proxy.URL, "eng", "secret")
	resp, err := client.Get(upstream.URL + "/zero-settings")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", closeResp(t, resp))
	require.EqualValues(t, 1, hits.Load())
	require.Equal(t, "allow", lastAudit(t, admin.URL, "secret-admin").Action)

	// Quota-only settings must inherit working defaults for the base limits.
	status, _, raw = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 2,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng-quota": {
				ProxySecret: "secret",
				ScopeRules:  []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: ratelimit.Settings{
					DefaultMaxRequestsPerRunPerDomain: 1,
				},
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)
	client2 := proxyClient(t, proxy.URL, "eng-quota", "secret")
	resp, err = client2.Get(upstream.URL + "/quota-only-1")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = closeResp(t, resp)
	resp, err = client2.Get(upstream.URL + "/quota-only-2")
	require.NoError(t, err)
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	_ = closeResp(t, resp)
	require.Equal(t, "quota_exceeded", lastAudit(t, admin.URL, "secret-admin").Action)
}

func TestProxyPrivateCIDRAllowsPrivateAddress(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	resolver := &testResolver{ips: map[string][]net.IP{"localhost": {net.ParseIP("127.0.0.1")}}}
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret: "secret",
				ScopeRules: []rtguard.ScopeRule{
					{Type: "domain", Value: "localhost", Ports: portStr},
					{Type: "cidr", Value: "127.0.0.0/8", Ports: portStr},
				},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	client := proxyClient(t, proxy.URL, "eng", "secret")
	resp, err := client.Get("http://localhost:" + portStr + "/cidr")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 1, hits.Load())
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, "domain", entry.Rule)
}

func TestProxyHostnameAuthorizedByExplicitIPRule(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())
	otherPort := "1"
	if portStr == "1" {
		otherPort = "2"
	}

	resolver := &testResolver{ips: map[string][]net.IP{
		"allowed.local": {net.ParseIP("127.0.0.1")},
	}}
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})
	client := proxyClient(t, proxy.URL, "eng", "secret")
	targetURL := "http://allowed.local:" + portStr + "/x"

	push := func(version int64, rules []rtguard.ScopeRule) {
		status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
			Version: version,
			Engagements: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "secret", ScopeRules: rules, RateSettings: permissiveSettings()},
			},
		})
		require.Equal(t, http.StatusOK, status, raw)
	}

	// An IP-only scope rule authorizes a hostname resolving to that IP.
	push(1, []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1"}})
	resp, err := client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", closeResp(t, resp))
	require.EqualValues(t, 1, hits.Load())
	entry := lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, "allowed.local", entry.Host)
	require.Equal(t, portStr, strconv.Itoa(entry.Port))
	require.Equal(t, "ip", entry.Rule)
	require.Contains(t, resolver.Calls(), "allowed.local")

	// A CIDR-only scope rule authorizes the same resolved address.
	push(2, []rtguard.ScopeRule{{Type: "cidr", Value: "127.0.0.0/8"}})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", closeResp(t, resp))
	require.EqualValues(t, 2, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, "cidr", entry.Rule)

	// Existing host-level allow behavior is preserved when both rule types
	// are present; the host rule provides the audit label.
	push(3, []rtguard.ScopeRule{
		{Type: "domain", Value: "allowed.local", Ports: portStr},
		{Type: "ip", Value: "127.0.0.1", Ports: portStr},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", closeResp(t, resp))
	require.EqualValues(t, 3, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, "domain", entry.Rule)

	// A hostname exclude wins over the resolved IP allow rule.
	push(4, []rtguard.ScopeRule{
		{Type: "ip", Value: "127.0.0.1"},
		{Type: "exclude", Value: "allowed.local"},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 3, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)

	// An exclude for the resolved IP also wins.
	push(5, []rtguard.ScopeRule{
		{Type: "ip", Value: "127.0.0.1"},
		{Type: "exclude", Value: "127.0.0.1"},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 3, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, "ip", entry.Rule)
	require.Contains(t, entry.Reason, "excluded by scope rule")

	// A Ports field mismatch still denies.
	push(6, []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: otherPort}})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 3, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Equal(t, http.StatusForbidden, entry.Status)

	// A mismatched global port rule still denies.
	push(7, []rtguard.ScopeRule{
		{Type: "ip", Value: "127.0.0.1"},
		{Type: "port", Value: otherPort},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 3, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "deny", entry.Action)
	require.Contains(t, entry.Reason, "port")

	// A matching global port rule allows through the resolved IP.
	push(8, []rtguard.ScopeRule{
		{Type: "ip", Value: "127.0.0.1"},
		{Type: "port", Value: portStr},
	})
	resp, err = client.Get(targetURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "ok", closeResp(t, resp))
	require.EqualValues(t, 4, hits.Load())
	entry = lastAudit(t, admin.URL, "secret-admin")
	require.Equal(t, "allow", entry.Action)
	require.Equal(t, "ip", entry.Rule)
}

func TestPolicyLegacyRulesAliasAccepted(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	resolver := &testResolver{}
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "secret",
				Rules:        []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	client := proxyClient(t, proxy.URL, "eng", "secret")
	resp, err := client.Get(upstream.URL + "/legacy-rules")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = closeResp(t, resp)
	require.EqualValues(t, 1, hits.Load())
}

// Compile-time check that test settings type stays compatible with the public
// snapshot field type.
var _ ratelimit.Settings = rtguard.EngagementGuard{}.RateSettings

func TestProxyResearchProfileIsolation(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	// Resolve all test hostnames to a public IP; the test dialer redirects the
	// actual TCP connection to the local upstream.
	resolver := &testResolver{ips: map[string][]net.IP{
		"osv.dev":     {net.ParseIP("93.184.216.34")},
		"api.osv.dev": {net.ParseIP("93.184.216.34")},
		"target.test": {net.ParseIP("93.184.216.34")},
		"evil.test":   {net.ParseIP("93.184.216.34")},
	}}
	upstreamAddr := upstream.Listener.Addr().String()
	baseDialer := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return baseDialer(ctx, network, upstreamAddr)
	}
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin", Resolver: resolver, Dialer: dialer,
	})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret: "target-secret",
				ScopeRules:  []rtguard.ScopeRule{{Type: "domain", Value: "target.test"}},
				RateSettings: ratelimit.Settings{
					DefaultRequestsPerMinute:   1,
					DefaultBurst:               2,
					DefaultMaxConcurrent:       2,
					DefaultDNSQueriesPerMinute: 1,
				},
			},
		},
		Research: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "research-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "osv.dev"}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	research := proxyClient(t, proxy.URL, "research_eng", "research-secret")
	target := proxyClient(t, proxy.URL, "eng", "target-secret")

	// Research principal can reach its allowlisted host (including subdomain
	// suffix matching by scope rules) and nothing else.
	resp, err := research.Get("http://osv.dev:" + portStr + "/allow")
	require.NoError(t, err)
	body := closeResp(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	require.Equal(t, "upstream-ok", body)

	resp, err = research.Get("http://api.osv.dev:" + portStr + "/subdomain")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp, err = research.Get("http://target.test:" + portStr + "/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	resp, err = research.Get("http://evil.test:" + portStr + "/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	// Target principal reaches target scope only; research allowance is not
	// available to it.
	resp, err = target.Get("http://target.test:" + portStr + "/target")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp, err = target.Get("http://osv.dev:" + portStr + "/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	// Credentials are not interchangeable between principals.
	wrong := proxyClient(t, proxy.URL, "research_eng", "target-secret")
	resp, err = wrong.Get("http://osv.dev:" + portStr + "/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)

	wrong = proxyClient(t, proxy.URL, "eng", "research-secret")
	resp, err = wrong.Get("http://target.test:" + portStr + "/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)

	// Research traffic must not consume target rate-limit buckets. The target
	// bucket has burst=2/rpm=1 and one target request already consumed a token;
	// several research requests (permissive research profile) still leave the
	// target token available for one more target request.
	for i := 0; i < 3; i++ {
		reqCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://osv.dev:"+portStr+"/again", nil)
		require.NoError(t, reqErr)
		resp, err = research.Do(req)
		cancel()
		require.NoError(t, err)
		_ = closeResp(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://target.test:"+portStr+"/still-allowed", nil)
	require.NoError(t, reqErr)
	resp, err = target.Do(req)
	cancel()
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Audit must not leak either secret.
	respAudit := getAudit(t, admin.URL, "secret-admin", 0)
	for _, entry := range respAudit.Entries {
		require.NotContains(t, entry.Reason, "research-secret")
		require.NotContains(t, entry.Reason, "target-secret")
	}
}

func TestProxyResearchProfileValidation(t *testing.T) {
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Research: map[string]rtguard.EngagementGuard{
			"eng": {ProxySecret: "", ScopeRules: []rtguard.ScopeRule{{Type: "domain", Value: "osv.dev"}}},
		},
	})
	require.Equal(t, http.StatusBadRequest, status, raw)
	require.Contains(t, raw, "research_eng")

	status, _, raw = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Research: map[string]rtguard.EngagementGuard{
			"eng": {ProxySecret: "sec", ScopeRules: []rtguard.ScopeRule{{Type: "bogus", Value: "osv.dev"}}},
		},
	})
	require.Equal(t, http.StatusBadRequest, status, raw)

	// A target engagement id that looks like a research username cannot grant
	// research access; research profiles use the dedicated map + prefix.
	status, _, raw = pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 2,
		Engagements: map[string]rtguard.EngagementGuard{
			"research_eng": {ProxySecret: "sec", ScopeRules: []rtguard.ScopeRule{{Type: "domain", Value: "osv.dev"}}, RateSettings: permissiveSettings()},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)
	client := proxyClient(t, proxy.URL, "research_eng", "sec")
	resp, err := client.Get("http://osv.dev:80/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode,
		"principal lookup must use the research map, not Engagements")
}

func TestProxyCloudPrincipalsIsolationAndAllowlists(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	resolver := &testResolver{ips: map[string][]net.IP{
		"sts.amazonaws.com":          {net.ParseIP("93.184.216.34")},
		"s3.amazonaws.com":           {net.ParseIP("93.184.216.34")},
		"bucket.s3.amazonaws.com":    {net.ParseIP("93.184.216.34")},
		"evil.test":                  {net.ParseIP("93.184.216.34")},
		"target.test":                {net.ParseIP("93.184.216.34")},
		"osv.dev":                    {net.ParseIP("93.184.216.34")},
		"blob.core.windows.net":      {net.ParseIP("93.184.216.34")},
		"acct.blob.core.windows.net": {net.ParseIP("93.184.216.34")},
	}}
	upstreamAddr := upstream.Listener.Addr().String()
	baseDialer := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return baseDialer(ctx, network, upstreamAddr)
	}
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin", Resolver: resolver, Dialer: dialer,
	})
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "target-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "target.test"}},
				RateSettings: permissiveSettings(),
			},
		},
		Research: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "research-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "osv.dev"}},
				RateSettings: permissiveSettings(),
			},
		},
		Cloud: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "cloud-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "sts.amazonaws.com"}},
				RateSettings: permissiveSettings(),
			},
		},
		CloudOSINT: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "cloud-osint-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "s3.amazonaws.com"}, {Type: "domain", Value: "blob.core.windows.net"}},
				RateSettings: permissiveSettings(),
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	cloud := proxyClient(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-secret")
	osint := proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "cloud-osint-secret")
	target := proxyClient(t, proxy.URL, "eng", "target-secret")
	research := proxyClient(t, proxy.URL, rtguard.ResearchPrincipal("eng"), "research-secret")

	get := func(c *http.Client, host string) int {
		resp, err := c.Get("http://" + host + ":" + portStr + "/check")
		require.NoError(t, err)
		_ = closeResp(t, resp)
		return resp.StatusCode
	}

	// Cloud principal reaches only its provider endpoint allowlist.
	require.Equal(t, http.StatusOK, get(cloud, "sts.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(cloud, "s3.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(cloud, "target.test"))
	require.Equal(t, http.StatusForbidden, get(cloud, "osv.dev"))
	require.Equal(t, http.StatusForbidden, get(cloud, "evil.test"))

	// CloudOSINT principal reaches only its declared allowlist hosts.
	require.Equal(t, http.StatusOK, get(osint, "s3.amazonaws.com"))
	require.Equal(t, http.StatusOK, get(osint, "bucket.s3.amazonaws.com"))
	require.Equal(t, http.StatusOK, get(osint, "acct.blob.core.windows.net"))
	require.Equal(t, http.StatusForbidden, get(osint, "evil.test"))
	require.Equal(t, http.StatusForbidden, get(osint, "sts.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(osint, "target.test"))

	// Target and research principals cannot use cloud rules and vice versa.
	require.Equal(t, http.StatusForbidden, get(target, "sts.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(target, "s3.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(research, "s3.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(research, "sts.amazonaws.com"))

	// Secrets are not interchangeable across principal maps.
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudPrincipal("eng"), "target-secret"), "sts.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "cloud-secret"), "s3.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, "eng", "cloud-secret"), "target.test"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.ResearchPrincipal("eng"), "cloud-osint-secret"), "osv.dev"))
	// Unknown cloud engagement/missing profile fails closed.
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudPrincipal("other"), "cloud-secret"), "sts.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("other"), "cloud-osint-secret"), "s3.amazonaws.com"))

	// Audit never leaks any secret.
	audit := getAudit(t, admin.URL, "secret-admin", 0)
	for _, entry := range audit.Entries {
		for _, secret := range []string{"target-secret", "research-secret", "cloud-secret", "cloud-osint-secret"} {
			require.NotContains(t, entry.Reason, secret)
		}
	}
}

func TestProxyCloudRateBucketIsolation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	resolver := &testResolver{}
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})
	limited := ratelimit.Settings{
		DefaultRequestsPerMinute:   1,
		DefaultBurst:               1,
		DefaultMaxConcurrent:       1,
		DefaultDNSQueriesPerMinute: 1,
	}
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "target-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: limited,
			},
		},
		Research: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "research-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: limited,
			},
		},
		Cloud: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "cloud-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: limited,
			},
		},
		CloudOSINT: map[string]rtguard.EngagementGuard{
			"eng": {
				ProxySecret:  "cloud-osint-secret",
				ScopeRules:   []rtguard.ScopeRule{{Type: "ip", Value: "127.0.0.1", Ports: portStr}},
				RateSettings: limited,
			},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)

	cloud := proxyClient(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-secret")
	osint := proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "cloud-osint-secret")
	target := proxyClient(t, proxy.URL, "eng", "target-secret")
	research := proxyClient(t, proxy.URL, rtguard.ResearchPrincipal("eng"), "research-secret")

	do := func(c *http.Client, path string) int {
		resp, err := c.Get(upstream.URL + path)
		require.NoError(t, err)
		_ = closeResp(t, resp)
		return resp.StatusCode
	}
	// Exhaust only the Cloud bucket; target, research, and CloudOSINT remain usable.
	require.Equal(t, http.StatusOK, do(cloud, "/cloud-1"))
	// A short request after exhausting the bucket must not succeed.
	require.False(t, func() bool {
		reqCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, upstream.URL+"/cloud-2", nil)
		require.NoError(t, err)
		resp, err := cloud.Do(req)
		if err != nil {
			return false
		}
		_ = closeResp(t, resp)
		return resp.StatusCode == http.StatusOK
	}())
	// The other principals must have independent buckets: a shared limiter
	// would block them for the ~60s refill window.
	for _, tc := range []struct {
		name   string
		client *http.Client
		path   string
	}{
		{"target", target, "/target-1"},
		{"research", research, "/research-1"},
		{"cloud_osint", osint, "/osint-1"},
	} {
		start := time.Now()
		require.Equal(t, http.StatusOK, do(tc.client, tc.path), tc.name)
		require.Less(t, time.Since(start), time.Second, "%s must not share the exhausted Cloud bucket", tc.name)
	}
	require.False(t, func() bool {
		reqCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, upstream.URL+"/osint-2", nil)
		require.NoError(t, err)
		resp, err := osint.Do(req)
		if err != nil {
			return false
		}
		_ = closeResp(t, resp)
		return resp.StatusCode == http.StatusOK
	}())
}

func TestProxyCloudPrincipalValidation(t *testing.T) {
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	validRules := []rtguard.ScopeRule{{Type: "domain", Value: "sts.amazonaws.com"}}
	validSettings := permissiveSettings()

	cases := []struct {
		name string
		snap rtguard.PolicySnapshot
		want string
	}{
		{
			name: "cloud missing secret",
			snap: rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
				"eng": {ScopeRules: validRules, RateSettings: validSettings},
			}},
			want: "cloud_eng",
		},
		{
			name: "cloud empty scope rules",
			snap: rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "s", RateSettings: validSettings},
			}},
			want: "scope rule",
		},
		{
			name: "cloud invalid rule type",
			snap: rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "s", ScopeRules: []rtguard.ScopeRule{{Type: "bogus", Value: "x"}}},
			}},
			want: "",
		},
		{
			name: "cloud invalid engagement key",
			snap: rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
				"bad id!": {ProxySecret: "s", ScopeRules: validRules},
			}},
			want: "invalid engagement id",
		},
		{
			name: "cloud negative rate setting",
			snap: rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "s", ScopeRules: validRules, RateSettings: ratelimit.Settings{DefaultRequestsPerMinute: -1}},
			}},
			want: "negative",
		},
		{
			name: "cloud negative rate rule",
			snap: rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "s", ScopeRules: validRules, RateSettings: validSettings, RateRules: []ratelimit.Rule{{Pattern: "sts.amazonaws.com", RequestsPerMinute: -1}}},
			}},
			want: "negative",
		},
		{
			name: "cloud osint empty scope rules",
			snap: rtguard.PolicySnapshot{Version: 1, CloudOSINT: map[string]rtguard.EngagementGuard{
				"eng": {ProxySecret: "s", RateSettings: validSettings},
			}},
			want: "cloud_osint_eng",
		},
		{
			name: "cloud osint missing secret",
			snap: rtguard.PolicySnapshot{Version: 1, CloudOSINT: map[string]rtguard.EngagementGuard{
				"eng": {ScopeRules: validRules, RateSettings: validSettings},
			}},
			want: "cloud_osint_eng",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, _, body := pushPolicy(t, admin.URL, "secret-admin", tc.snap)
			require.Equal(t, http.StatusBadRequest, status, body)
			if tc.want != "" {
				require.Contains(t, body, tc.want)
			}
			require.Error(t, tc.snap.Validate())
		})
	}

	// Duplicate JSON keys are rejected fail-closed.
	status, _ := adminJSON(t, http.MethodPost, admin.URL+"/admin/policy", "secret-admin",
		[]byte(`{"version":1,"cloud":{"eng":{"proxy_secret":"a","scope_rules":[{"type":"domain","value":"sts.amazonaws.com"}]}},"cloud":{"other":{"proxy_secret":"b","scope_rules":[{"type":"domain","value":"sts.amazonaws.com"}]}}}`))
	require.Equal(t, http.StatusBadRequest, status)

	// Valid snapshot with all four maps is accepted and the cloud profile is
	// usable; a principal from one map never resolves against another.
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 2,
		Engagements: map[string]rtguard.EngagementGuard{
			"cloud_eng": {ProxySecret: "target", ScopeRules: validRules, RateSettings: validSettings},
		},
		Cloud: map[string]rtguard.EngagementGuard{
			"eng": {ProxySecret: "s", ScopeRules: validRules, RateSettings: validSettings},
		},
		CloudOSINT: map[string]rtguard.EngagementGuard{
			"eng": {ProxySecret: "o", ScopeRules: validRules, RateSettings: validSettings},
		},
	})
	require.Equal(t, http.StatusOK, status, raw)
	// cloud_eng principal resolves from Cloud map, not target Engagements map.
	client := proxyClient(t, proxy.URL, rtguard.CloudPrincipal("eng"), "target")
	resp, err := client.Get("http://sts.amazonaws.com:80/deny")
	require.NoError(t, err)
	_ = closeResp(t, resp)
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
}

// TestProxyAllowsIPLiteralURLScope reproduces the lab blocker seen in the Juice
// Shop run 70976731: the engagement scope is a single URL rule on an IP-literal
// host (http://172.31.240.10:3000), CheckURL allows the request, but the IP
// check (selectValidatedIP on the IP-only matcher) finds no matching rule and
// the proxy answers 403 {"error":"target IP is not allowed"} — so no request
// ever reaches the target.
func TestProxyAllowsIPLiteralURLScope(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "juice-shop-body")
	}))
	defer upstream.Close()

	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())
	targetURL := "http://127.0.0.1:" + portStr
	resolver := &testResolver{}
	_, proxy, admin := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: resolver})

	snapshot := rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng-url-ip": {
				ProxySecret:  "proxy-secret-1",
				ScopeRules:   []rtguard.ScopeRule{{Type: "url", Value: targetURL}},
				RateSettings: permissiveSettings(),
			},
		},
	}
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", snapshot)
	require.Equal(t, http.StatusOK, status, raw)

	client := proxyClient(t, proxy.URL, "eng-url-ip", "proxy-secret-1")
	resp, err := client.Get(targetURL + "/rest/products/search?q=apple")
	require.NoError(t, err)
	body := closeResp(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"a url scope rule on an IP-literal host must authorize the egress IP check: body=%s", body)
	require.Equal(t, "juice-shop-body", body)
	require.EqualValues(t, 1, hits.Load())
}
