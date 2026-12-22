package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/ratelimit"
	"pwnix/internal/rtnet"
	"pwnix/internal/scope"
)

type fakeProxyRecord struct {
	Method  string
	URL     string
	Host    string
	Headers http.Header
	Body    string
}

type fakeProxyServer struct {
	server *httptest.Server
	mu     sync.Mutex
	recs   []fakeProxyRecord
	status int
	header http.Header
	body   string
	delay  time.Duration
	calls  atomic.Int64
}

func newFakeProxyServer(t *testing.T) *fakeProxyServer {
	t.Helper()
	fp := &fakeProxyServer{status: http.StatusOK, header: make(http.Header), body: "ok"}
	fp.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp.calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		fp.mu.Lock()
		fp.recs = append(fp.recs, fakeProxyRecord{
			Method: r.Method, URL: r.URL.String(), Host: r.Host,
			Headers: r.Header.Clone(), Body: string(body),
		})
		status, header, respBody, delay := fp.status, fp.header.Clone(), fp.body, fp.delay
		fp.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		for k, vals := range header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, respBody)
	}))
	t.Cleanup(fp.server.Close)
	return fp
}

func (f *fakeProxyServer) setResponse(status int, header http.Header, body string, delay time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
	if header == nil {
		header = make(http.Header)
	}
	f.header = header.Clone()
	f.body = body
	f.delay = delay
}

func (f *fakeProxyServer) records() []fakeProxyRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeProxyRecord(nil), f.recs...)
}

type fakeEgress struct {
	mu      sync.Mutex
	calls   int
	lastEng string
	ep      ProxyEndpoint
	err     error
}

func (f *fakeEgress) EnsureEgress(ctx context.Context, engagementID string) (ProxyEndpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastEng = engagementID
	if f.err != nil {
		return ProxyEndpoint{}, f.err
	}
	return f.ep, nil
}

func (f *fakeEgress) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeCredentialResolver struct {
	mu     sync.Mutex
	calls  int
	lastID string
	name   string
	value  string
	err    error
}

func (f *fakeCredentialResolver) ResolveAuthHeader(ctx context.Context, engagementID, credentialRef string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastID = credentialRef
	if f.err != nil {
		return "", "", f.err
	}
	return f.name, f.value, nil
}

func compileTestMatcher(t *testing.T, rules []domain.ScopeRule) *scope.Matcher {
	t.Helper()
	m, err := scope.Compile(rules)
	require.NoError(t, err)
	return m
}

func testLimiter(quota int) *ratelimit.Limiter {
	settings := ratelimit.Settings{
		DefaultRequestsPerMinute: 600, DefaultBurst: 100, DefaultMaxConcurrent: 8,
		DefaultMaxRequestsPerRunPerDomain: quota,
	}
	return ratelimit.New(settings, nil, time.Now)
}

func TestGuardedDifferentialClientScopeAuthRateAndGateway(t *testing.T) {
	base := newTask9Base(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
		`{"max_actions":100}`, "", "", `[]`)

	matcher := compileTestMatcher(t, []domain.ScopeRule{
		{ID: "allow-domain", EngagementID: base.engID, Type: domain.ScopeDomain, Value: "allowed.example", Ports: "8080"},
		{ID: "allow-loopback", EngagementID: base.engID, Type: domain.ScopeIP, Value: "127.0.0.1", Ports: "8080"},
		{ID: "allow-gateway-target", EngagementID: base.engID, Type: domain.ScopeIP, Value: "10.10.0.5", Ports: "8080"},
		{ID: "exclude-blocked", EngagementID: base.engID, Type: domain.ScopeExclude, Value: "blocked.allowed.example"},
	})

	t.Run("constructor_and_compile_assertion", func(t *testing.T) {
		var _ DifferentialClient = (*GuardedDifferentialClient)(nil)
		_, err := NewGuardedDifferentialClient(GuardedDifferentialClient{Store: base.st})
		require.Error(t, err)
		_, err = NewGuardedDifferentialClient(GuardedDifferentialClient{Matcher: matcher})
		require.Error(t, err)
		proxy := newFakeProxyServer(t)
		egress := &fakeEgress{ep: ProxyEndpoint{ProxyURL: proxy.server.URL, NetworkMode: "proxy"}}
		_, err = NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Egress: egress,
			Store: base.st, Now: base.clock.Now,
		})
		require.Error(t, err, "nil limiter must be rejected")
		literal := &GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Egress: egress,
			Store: base.st, Timeout: time.Second, Now: base.clock.Now,
		}
		_, err = literal.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/x", RunID: base.runID})
		require.Error(t, err)
		require.Zero(t, proxy.calls.Load(), "nil limiter must fail closed before egress/dial")
		require.Zero(t, egress.count())
	})

	t.Run("scope_denial_before_dial_and_destructive_and_headers", func(t *testing.T) {
		proxy := newFakeProxyServer(t)
		egress := &fakeEgress{ep: ProxyEndpoint{ProxyURL: proxy.server.URL, NetworkMode: "proxy"}}
		creds := &fakeCredentialResolver{name: "Authorization", value: "Bearer SUPERSECRET123"}
		client, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Credentials: creds, Redactor: base.redactor,
			Store: base.st, MaxRequestBytes: 1 << 20, MaxResponseBytes: 1 << 20,
			Timeout: 2 * time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)

		denied := []HTTPRequest{
			{Method: "GET", URL: "http://evil.example:8080/x", RunID: base.runID},
			{Method: "GET", URL: "http://blocked.allowed.example:8080/x", RunID: base.runID},
			{Method: "GET", URL: "http://allowed.example:9090/x", RunID: base.runID},
			{Method: "GET", URL: "http://169.254.169.254/latest/meta-data", RunID: base.runID},
			{Method: "GET", URL: "http://10.0.0.1:8080/x", RunID: base.runID},
			{Method: "GET", URL: "http://localhost:8080/x", RunID: base.runID},
			{Method: "GET", URL: "ftp://allowed.example:8080/x", RunID: base.runID},
			{Method: "GET", URL: "http://allowed.example:8080/x\r\nX: y", RunID: base.runID},
		}
		for _, req := range denied {
			_, err := client.Do(base.ctx, req)
			require.ErrorIs(t, err, ErrScopeDenied, req.URL)
		}
		require.Zero(t, proxy.calls.Load(), "scope denial must not dial proxy")
		require.Zero(t, egress.count(), "scope denial must not resolve egress")

		// TRACE/CONNECT always denied; destructive requires flag.
		for _, method := range []string{"TRACE", "CONNECT", "OPTIONS"} {
			_, err := client.Do(base.ctx, HTTPRequest{Method: method, URL: "http://allowed.example:8080/x", RunID: base.runID, DestructiveApproved: true})
			require.Error(t, err, method)
		}
		for _, method := range []string{"PUT", "PATCH", "DELETE"} {
			_, err := client.Do(base.ctx, HTTPRequest{Method: method, URL: "http://allowed.example:8080/x", RunID: base.runID})
			require.Error(t, err, method)
			require.Zero(t, proxy.calls.Load(), method)
		}
		// Header validation: injection, forbidden names, oversize value, too many headers, oversize body.
		badHeaders := []map[string]string{
			{"X-Test": "ok\r\nInjected: yes"},
			{"Host": "evil.example"},
			{"Cookie": "a=b"},
			{"Proxy-Authorization": "Basic abc"},
			{"Connection": "keep-alive"},
			{"Transfer-Encoding": "chunked"},
			{"Content-Length": "10"},
			{"Bad Name": "x"},
			{"X-Long": strings.Repeat("a", 4097)},
		}
		for _, h := range badHeaders {
			_, err := client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/x", Headers: h, RunID: base.runID})
			require.Error(t, err, fmt.Sprintf("%v", h))
		}
		many := map[string]string{}
		for i := 0; i < 21; i++ {
			many[fmt.Sprintf("X-H-%d", i)] = "v"
		}
		_, err = client.Do(base.ctx, HTTPRequest{Method: "POST", URL: "http://allowed.example:8080/x", Headers: many, RunID: base.runID})
		require.Error(t, err)
		_, err = client.Do(base.ctx, HTTPRequest{Method: "POST", URL: "http://allowed.example:8080/x", Body: make([]byte, (1<<20)+1), RunID: base.runID})
		require.Error(t, err)
		require.Zero(t, proxy.calls.Load(), "invalid requests must not reach proxy")
		require.Zero(t, creds.calls)

		// Allowed GET/POST through the proxy with headers, body, and transient auth.
		proxy.setResponse(200, http.Header{"Content-Type": {"application/json"}, "Set-Cookie": {"session=abc"}}, `{"ok":true}`, 0)
		resp, err := client.Do(base.ctx, HTTPRequest{
			Method: "POST", URL: "http://allowed.example:8080/echo?q=1",
			Headers: map[string]string{"X-Test": "hello", "Content-Type": "application/json"},
			Body:    []byte(`{"a":1}`), CredentialRef: "cred-ref-1", RunID: base.runID,
		})
		require.NoError(t, err)
		require.Equal(t, 200, resp.Status)
		require.Equal(t, `{"ok":true}`, string(resp.Body))
		require.False(t, resp.Truncated)
		_, hasCookie := resp.Headers["Set-Cookie"]
		require.False(t, hasCookie, "sensitive response headers must be filtered")
		recs := proxy.records()
		require.Len(t, recs, 1)
		require.Equal(t, "POST", recs[0].Method)
		require.Equal(t, "allowed.example:8080", recs[0].Host)
		require.Contains(t, recs[0].URL, "/echo?q=1")
		require.Equal(t, `{"a":1}`, recs[0].Body)
		require.Equal(t, "hello", recs[0].Headers.Get("X-Test"))
		require.Equal(t, "Bearer SUPERSECRET123", recs[0].Headers.Get("Authorization"))
		require.Equal(t, 1, creds.calls)
		require.Equal(t, "cred-ref-1", creds.lastID)

		// Explicit loopback scope rule allows loopback target.
		proxy.setResponse(200, nil, "loop", 0)
		resp, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://127.0.0.1:8080/loop", RunID: base.runID})
		require.NoError(t, err)
		require.Equal(t, "loop", string(resp.Body))

		// Destructive PUT allowed only with DestructiveApproved.
		proxy.setResponse(200, nil, "put-ok", 0)
		resp, err = client.Do(base.ctx, HTTPRequest{Method: "PUT", URL: "http://allowed.example:8080/x", Body: []byte("x"), DestructiveApproved: true, RunID: base.runID})
		require.NoError(t, err)
		require.Equal(t, "put-ok", string(resp.Body))

		// Credential secret never appears in events or errors.
		for _, kind := range []string{"research_differential_request", "research_rate_limited"} {
			for _, p := range base.eventPayloadsAnyActor(kind) {
				raw, _ := json.Marshal(p)
				require.NotContains(t, string(raw), "SUPERSECRET123")
				require.NotContains(t, string(raw), "cred-ref-1")
			}
		}
		audit := base.eventPayloadsAnyActor("research_differential_request")
		require.NotEmpty(t, audit)
		last := audit[len(audit)-1]
		require.Equal(t, base.engID, last["engagement_id"])
		require.Equal(t, base.runID, last["run_id"])
		require.Equal(t, "PUT", last["method"])
		require.Equal(t, "allowed.example", last["host"])
		require.Equal(t, float64(8080), last["port"])
		require.Equal(t, float64(200), last["status"])
		require.Equal(t, float64(len("put-ok")), last["bytes"])
		_, hasBlocked := last["blocked_reason"]
		require.True(t, hasBlocked)
		require.Len(t, last, 8, "audit event must contain only the documented fields")

		// Response secret redaction (auth secret echoed in header/body).
		proxy.setResponse(200, http.Header{"X-Echo": {"Bearer SUPERSECRET123"}}, "echo Bearer SUPERSECRET123", 0)
		resp, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/echo", CredentialRef: "cred-ref-1", RunID: base.runID})
		require.NoError(t, err)
		require.NotContains(t, string(resp.Body), "SUPERSECRET123")
		require.NotContains(t, resp.Headers["X-Echo"], "SUPERSECRET123")

		// Redirects are rejected and not followed.
		proxy.setResponse(302, http.Header{"Location": {"http://allowed.example:8080/next"}}, "", 0)
		before := proxy.calls.Load()
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/redirect", RunID: base.runID})
		require.Error(t, err)
		require.Equal(t, before+1, proxy.calls.Load(), "redirect must not be followed")

		// Response cap and timeout.
		proxy.setResponse(200, nil, strings.Repeat("A", 100), 0)
		capped, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Redactor: base.redactor, Store: base.st,
			MaxResponseBytes: 16, Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)
		resp, err = capped.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/big", RunID: base.runID})
		require.NoError(t, err)
		require.Len(t, resp.Body, 16)
		require.True(t, resp.Truncated)

		proxy.setResponse(200, nil, "slow", 200*time.Millisecond)
		timed, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Redactor: base.redactor, Store: base.st,
			Timeout: 30 * time.Millisecond, Now: base.clock.Now,
		})
		require.NoError(t, err)
		start := time.Now()
		_, err = timed.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/slow", RunID: base.runID})
		require.Error(t, err)
		require.Less(t, time.Since(start), time.Second)
		require.NotContains(t, err.Error(), "SUPERSECRET123")
	})

	t.Run("rate_limiter_quota_and_event", func(t *testing.T) {
		proxy := newFakeProxyServer(t)
		egress := &fakeEgress{ep: ProxyEndpoint{ProxyURL: proxy.server.URL, NetworkMode: "proxy"}}
		client, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(1),
			Egress: egress, Redactor: base.redactor, Store: base.st,
			Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/one", RunID: "run-rate-quota"})
		require.NoError(t, err)
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/two", RunID: "run-rate-quota"})
		require.Error(t, err)
		var limitErr *ratelimit.LimitError
		require.ErrorAs(t, err, &limitErr)
		require.Equal(t, ratelimit.ReasonQuotaExceeded, limitErr.Reason)
		events := base.eventPayloadsAnyActor("research_rate_limited")
		require.NotEmpty(t, events)
		found := false
		for _, p := range events {
			if p["run_id"] == "run-rate-quota" && p["reason"] == ratelimit.ReasonQuotaExceeded {
				found = true
			}
		}
		require.True(t, found)
	})

	t.Run("gateway_mode_pushes_policy_calls_gateway_and_reads_audit", func(t *testing.T) {
		var mu sync.Mutex
		var pushed rtnet.PolicySnapshot
		current := rtnet.PolicySnapshot{Version: 0, Engagements: map[string]rtnet.EngagementNetPolicy{}}
		var auditEntries []rtnet.AuditEntry
		var auditSeq int64
		pushCalls, auditCalls, policyGets := 0, 0, 0
		admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer admin-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/admin/policy":
				policyGets++
				_ = json.NewEncoder(w).Encode(current)
			case r.Method == http.MethodPost && r.URL.Path == "/admin/policy":
				var snap rtnet.PolicySnapshot
				require.NoError(t, json.NewDecoder(r.Body).Decode(&snap))
				require.NoError(t, rtnet.ValidateSnapshot(snap))
				pushed = snap
				current = snap
				pushCalls++
				_ = json.NewEncoder(w).Encode(map[string]int64{"version": snap.Version})
			case r.Method == http.MethodGet && r.URL.Path == "/admin/audit":
				auditCalls++
				since := int64(0)
				if raw := r.URL.Query().Get("since"); raw != "" {
					_, _ = fmt.Sscanf(raw, "%d", &since)
				}
				entries := []rtnet.AuditEntry{}
				for _, e := range auditEntries {
					if e.Seq > since {
						entries = append(entries, e)
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"entries": entries, "next_seq": auditSeq,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer admin.Close()

		egress := &fakeEgress{ep: ProxyEndpoint{
			ProxyURL: "http://gateway.internal:8080", NetworkMode: "gateway", L3SegmentCIDR: "10.10.0.0/24",
		}}
		creds := &fakeCredentialResolver{name: "Authorization", value: "Bearer GATEWAYSECRET"}
		var gwCalls int
		var gwReq HTTPRequest
		var gwProxyURL string
		gatewayDo := func(ctx context.Context, engagementID, proxyURL string, req HTTPRequest) (HTTPResponse, error) {
			gwCalls++
			gwProxyURL = proxyURL
			gwReq = req
			require.Equal(t, base.engID, engagementID)
			mu.Lock()
			auditSeq++
			auditEntries = append(auditEntries, rtnet.AuditEntry{Seq: auditSeq, EngagementID: base.engID, Action: "allow", Reason: "allowed", DstIP: "10.10.0.5", DstPort: "8080", Protocol: "tcp"})
			auditSeq++
			auditEntries = append(auditEntries, rtnet.AuditEntry{Seq: auditSeq, EngagementID: base.engID, Action: "deny", Reason: "denied", DstIP: "10.10.0.6", DstPort: "22", Protocol: "tcp"})
			mu.Unlock()
			return HTTPResponse{Status: 201, Headers: map[string]string{"X-Gw": "ok", "Set-Cookie": "x=y"}, Body: []byte(`{"gw":true}`)}, nil
		}
		client, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Credentials: creds, Redactor: base.redactor, Store: base.st,
			RTNet:     rtnet.NewAdminClient(admin.URL, "admin-token", admin.Client()),
			GatewayDo: gatewayDo, Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)
		resp, err := client.Do(base.ctx, HTTPRequest{
			Method: "POST", URL: "http://10.10.0.5:8080/x", Headers: map[string]string{"X-Test": "v"},
			Body: []byte("hello"), CredentialRef: "cred-gw", RunID: base.runID,
		})
		require.NoError(t, err)
		require.Equal(t, 201, resp.Status)
		require.Equal(t, `{"gw":true}`, string(resp.Body))
		_, hasCookie := resp.Headers["Set-Cookie"]
		require.False(t, hasCookie)
		require.Equal(t, 1, gwCalls)
		require.Equal(t, "http://gateway.internal:8080", gwProxyURL)
		require.Equal(t, "Bearer GATEWAYSECRET", gwReq.Headers["Authorization"])
		require.Equal(t, "v", gwReq.Headers["X-Test"])
		require.Equal(t, "hello", string(gwReq.Body))

		mu.Lock()
		require.Equal(t, 1, pushCalls)
		require.Equal(t, 1, policyGets)
		require.Equal(t, 2, auditCalls, "pre/post audit cursor reads")
		snap := pushed
		mu.Unlock()
		engPolicy, ok := snap.Engagements[base.engID]
		require.True(t, ok)
		require.NotEmpty(t, engPolicy.Allow)
		require.Equal(t, "10.10.0.5", engPolicy.Allow[0].IP)
		require.Equal(t, "8080", engPolicy.Allow[0].Port)
		require.Equal(t, "tcp", engPolicy.Allow[0].Protocol)

		// Gateway events contain no auth secret and record allow/deny audit counts.
		for _, kind := range []string{"research_differential_request", "research_gateway_audit"} {
			for _, p := range base.eventPayloadsAnyActor(kind) {
				raw, _ := json.Marshal(p)
				require.NotContains(t, string(raw), "GATEWAYSECRET")
			}
		}
		gwEvents := base.eventPayloadsAnyActor("research_gateway_audit")
		require.NotEmpty(t, gwEvents)
		lastAudit := gwEvents[len(gwEvents)-1]
		require.Equal(t, float64(1), lastAudit["allow"])
		require.Equal(t, float64(1), lastAudit["deny"])

		// Second request: request-local audit delta excludes earlier entries.
		client.GatewayDo = func(ctx context.Context, engagementID, proxyURL string, req HTTPRequest) (HTTPResponse, error) {
			mu.Lock()
			auditSeq++
			auditEntries = append(auditEntries, rtnet.AuditEntry{Seq: auditSeq, EngagementID: base.engID, Action: "allow", Reason: "allowed", DstIP: "10.10.0.5", DstPort: "8080", Protocol: "tcp"})
			mu.Unlock()
			return HTTPResponse{Status: 200, Body: []byte("second")}, nil
		}
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://10.10.0.5:8080/y", RunID: base.runID})
		require.NoError(t, err)
		auditEvents := base.eventPayloadsAnyActor("research_gateway_audit")
		require.GreaterOrEqual(t, len(auditEvents), 2)
		lastDelta := auditEvents[len(auditEvents)-1]
		require.Equal(t, float64(1), lastDelta["allow"])
		require.Equal(t, float64(0), lastDelta["deny"])
		require.Equal(t, float64(1), lastDelta["total"])

		// Gateway mode without GatewayDo/RTNet fails closed before any call.
		noGW, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Store: base.st, Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)
		_, err = noGW.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://10.10.0.5:8080/x", RunID: base.runID})
		require.Error(t, err)
	})

	t.Run("gateway_merge_multi_engagement_unique_segment_and_rule_replacement", func(t *testing.T) {
		rate := rtnet.RatePolicy{
			PacketsPerSecond: 1000, PacketBurst: 1000,
			ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 4,
			DNSQueriesPerMinute: 60, DNSBurst: 10,
		}
		otherA := rtnet.EngagementNetPolicy{
			SegmentID: "research-diff", SegmentName: "research-diff", SegmentCIDR: "10.0.0.0/24",
			Allow: []rtnet.AllowRule{{IP: "10.99.0.1", Port: "443", Protocol: "tcp"}}, Rate: rate,
		}
		otherB := rtnet.EngagementNetPolicy{
			SegmentID: "other-seg", SegmentName: "other-seg", SegmentCIDR: "10.1.0.0/24",
			Allow: []rtnet.AllowRule{{IP: "10.99.0.2", Port: "443", Protocol: "tcp"}}, Rate: rate,
		}
		baseApp := rtnet.EngagementNetPolicy{
			SegmentID: "app-seg", SegmentName: "app-seg", SegmentCIDR: "10.2.0.0/24",
			Allow: []rtnet.AllowRule{{IP: "10.20.0.5", Port: "8080", Protocol: "tcp"}}, Rate: rate,
		}
		seeded := rtnet.PolicySnapshot{
			Version: 5,
			Engagements: map[string]rtnet.EngagementNetPolicy{
				"eng-other-a": otherA,
				"eng-other-b": otherB,
				base.engID:    baseApp,
			},
		}
		require.NoError(t, rtnet.ValidateSnapshot(seeded))

		var mu sync.Mutex
		current := seeded
		var pushed []rtnet.PolicySnapshot
		admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer admin-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/admin/policy":
				_ = json.NewEncoder(w).Encode(current)
			case r.Method == http.MethodPost && r.URL.Path == "/admin/policy":
				var snap rtnet.PolicySnapshot
				require.NoError(t, json.NewDecoder(r.Body).Decode(&snap))
				require.NoError(t, rtnet.ValidateSnapshot(snap))
				current = snap
				pushed = append(pushed, snap)
				_ = json.NewEncoder(w).Encode(map[string]int64{"version": snap.Version})
			case r.Method == http.MethodGet && r.URL.Path == "/admin/audit":
				_ = json.NewEncoder(w).Encode(map[string]any{"entries": []rtnet.AuditEntry{}, "next_seq": 0})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer admin.Close()

		mergeMatcher := compileTestMatcher(t, []domain.ScopeRule{
			{ID: "allow-10-10-5", EngagementID: base.engID, Type: domain.ScopeIP, Value: "10.10.0.5", Ports: "8080"},
			{ID: "allow-10-10-6", EngagementID: base.engID, Type: domain.ScopeIP, Value: "10.10.0.6", Ports: "8080"},
			{ID: "allow-10-10-7", EngagementID: base.engID, Type: domain.ScopeIP, Value: "10.10.0.7", Ports: "8080"},
		})
		egress := &fakeEgress{ep: ProxyEndpoint{
			ProxyURL: "http://gateway.internal:8080", NetworkMode: "gateway",
			// Deliberately overlaps eng-other-a's seeded 10.0.0.0/24.
			L3SegmentCIDR: "10.0.0.0/24",
		}}
		gatewayDo := func(ctx context.Context, engagementID, proxyURL string, req HTTPRequest) (HTTPResponse, error) {
			return HTTPResponse{Status: 200, Body: []byte("ok")}, nil
		}
		client, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: mergeMatcher, Limiter: testLimiter(0),
			Egress: egress, Redactor: base.redactor, Store: base.st,
			RTNet:     rtnet.NewAdminClient(admin.URL, "admin-token", admin.Client()),
			GatewayDo: gatewayDo, Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)

		// First request adds a derived engagement-scoped segment preserving the
		// seeded app-seg and other engagements despite overlapping configured CIDR.
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://10.10.0.5:8080/a", RunID: base.runID})
		require.NoError(t, err)
		mu.Lock()
		require.Len(t, pushed, 1)
		snap1 := pushed[0]
		mu.Unlock()
		require.NoError(t, rtnet.ValidateSnapshot(snap1))
		require.Equal(t, otherA.SegmentID, snap1.Engagements["eng-other-a"].SegmentID)
		require.Equal(t, otherA.SegmentName, snap1.Engagements["eng-other-a"].SegmentName)
		require.Equal(t, otherA.SegmentCIDR, snap1.Engagements["eng-other-a"].SegmentCIDR)
		require.Equal(t, otherA.Allow, snap1.Engagements["eng-other-a"].Allow)
		require.Equal(t, otherB.Allow, snap1.Engagements["eng-other-b"].Allow)
		basePol1 := snap1.Engagements[base.engID]
		require.Equal(t, "app-seg", basePol1.SegmentID)
		require.Equal(t, "app-seg", basePol1.SegmentName)
		require.Equal(t, "10.2.0.0/24", basePol1.SegmentCIDR)
		require.Equal(t, baseApp.Allow, basePol1.Allow)
		require.Len(t, basePol1.Segments, 1)
		var diffID1, diffName1, diffCIDR1 string
		var diffSeg1 rtnet.SegmentPolicy
		for id, seg := range basePol1.Segments {
			diffID1 = id
			diffSeg1 = seg
			diffName1 = seg.SegmentName
			diffCIDR1 = seg.SegmentCIDR
		}
		require.True(t, strings.HasPrefix(diffID1, "research-diff-"), diffID1)
		require.NotEqual(t, "research-diff", diffID1)
		require.True(t, strings.HasPrefix(diffName1, "rdiff-"), diffName1)
		require.NotEqual(t, "10.0.0.0/24", diffCIDR1)
		require.NotEqual(t, "10.1.0.0/24", diffCIDR1)
		require.NotEqual(t, "10.2.0.0/24", diffCIDR1)
		require.Equal(t, []rtnet.AllowRule{{IP: "10.10.0.5", Port: "8080", Protocol: "tcp"}}, diffSeg1.Allow)

		// Second request for the same engagement replaces the differential-owned
		// allow rule (old target pruned) while preserving app-seg and others.
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://10.10.0.6:8080/b", RunID: base.runID})
		require.NoError(t, err)
		mu.Lock()
		require.Len(t, pushed, 2)
		snap2 := pushed[1]
		mu.Unlock()
		require.NoError(t, rtnet.ValidateSnapshot(snap2))
		require.Equal(t, otherA.Allow, snap2.Engagements["eng-other-a"].Allow)
		require.Equal(t, otherB.Allow, snap2.Engagements["eng-other-b"].Allow)
		basePol2 := snap2.Engagements[base.engID]
		require.Equal(t, baseApp.Allow, basePol2.Allow)
		require.Len(t, basePol2.Segments, 1)
		diffSeg2 := basePol2.Segments[diffID1]
		require.Equal(t, diffID1, diffSeg2.SegmentID)
		require.Equal(t, diffName1, diffSeg2.SegmentName)
		require.Equal(t, diffCIDR1, diffSeg2.SegmentCIDR)
		require.Equal(t, []rtnet.AllowRule{{IP: "10.10.0.6", Port: "8080", Protocol: "tcp"}}, diffSeg2.Allow)
		require.NotContains(t, diffSeg2.Allow, rtnet.AllowRule{IP: "10.10.0.5", Port: "8080", Protocol: "tcp"})

		// A brand-new engagement also merges cleanly into the multi-engagement
		// snapshot with its own unique segment name and non-overlapping CIDR.
		clientD, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: "eng-new-d", Matcher: mergeMatcher, Limiter: testLimiter(0),
			Egress: egress, Redactor: base.redactor, Store: base.st,
			RTNet:     rtnet.NewAdminClient(admin.URL, "admin-token", admin.Client()),
			GatewayDo: gatewayDo, Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)
		_, err = clientD.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://10.10.0.7:8080/c", RunID: base.runID})
		require.NoError(t, err)
		mu.Lock()
		require.Len(t, pushed, 3)
		snap3 := pushed[2]
		mu.Unlock()
		require.NoError(t, rtnet.ValidateSnapshot(snap3))
		require.Equal(t, otherA.Allow, snap3.Engagements["eng-other-a"].Allow)
		require.Equal(t, otherB.Allow, snap3.Engagements["eng-other-b"].Allow)
		require.Equal(t, baseApp.Allow, snap3.Engagements[base.engID].Allow)
		newPol, ok := snap3.Engagements["eng-new-d"]
		require.True(t, ok)
		require.NotEqual(t, "research-diff", newPol.SegmentID)
		require.True(t, strings.HasPrefix(newPol.SegmentName, "rdiff-"))
		require.NotEqual(t, diffID1, newPol.SegmentID)
		require.NotEqual(t, diffCIDR1, newPol.SegmentCIDR)
		require.Equal(t, []rtnet.AllowRule{{IP: "10.10.0.7", Port: "8080", Protocol: "tcp"}}, newPol.Allow)
	})

	t.Run("egress_error_fails_closed_sanitized", func(t *testing.T) {
		egress := &fakeEgress{err: errors.New("egress down password=SUPERSECRET123")}
		client, err := NewGuardedDifferentialClient(GuardedDifferentialClient{
			EngagementID: base.engID, Matcher: matcher, Limiter: testLimiter(0),
			Egress: egress, Redactor: base.redactor, Store: base.st,
			Timeout: time.Second, Now: base.clock.Now,
		})
		require.NoError(t, err)
		_, err = client.Do(base.ctx, HTTPRequest{Method: "GET", URL: "http://allowed.example:8080/x", RunID: base.runID})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "SUPERSECRET123")
	})
}
