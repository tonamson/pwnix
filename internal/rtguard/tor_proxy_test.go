package rtguard_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/rtguard"
	"pwnix/internal/tor"
)

type fakeTorDialer struct {
	mu         sync.Mutex
	ips        map[string][]net.IP
	resolveErr map[string]error
	dialErr    error
	baseDial   func(network, addr string) (net.Conn, error)
	dials      []string
	resolves   []string
	creds      []string
}

func (f *fakeTorDialer) ResolveViaTor(_ context.Context, host string) ([]net.IP, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolves = append(f.resolves, host)
	if err, ok := f.resolveErr[host]; ok {
		return nil, err
	}
	return append([]net.IP(nil), f.ips[host]...), nil
}

func (f *fakeTorDialer) DialViaTor(_ context.Context, username, password, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, addr)
	f.creds = append(f.creds, username+":"+password)
	f.mu.Unlock()
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	if f.baseDial != nil {
		return f.baseDial(network, addr)
	}
	return (&net.Dialer{Timeout: 2 * time.Second}).Dial(network, addr)
}

func (f *fakeTorDialer) snapshot() (dials, resolves, creds []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dials...), append([]string(nil), f.resolves...), append([]string(nil), f.creds...)
}

func torProfile() rtguard.AnonymityProfile {
	return rtguard.AnonymityProfile{
		Required:      true,
		Enabled:       true,
		SocksAddr:     "172.28.0.2:9050",
		DNSAddr:       "172.28.0.2:5353",
		SocksUsername: "tor-user",
		SocksPassword: "tor-pass",
	}
}

func pushTorPolicy(t *testing.T, adminURL string, version int64, rules []rtguard.ScopeRule, guard rtguard.EngagementGuard) {
	t.Helper()
	guard.ProxySecret = "secret"
	guard.ScopeRules = rules
	guard.RateSettings = permissiveSettings()
	status, _, raw := pushPolicy(t, adminURL, "secret-admin", rtguard.PolicySnapshot{
		Version: version,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": guard,
		},
	})
	require.Equal(t, http.StatusOK, status, raw)
}

func TestTorProxyUsesTorOnlyAndStripsHeaders(t *testing.T) {
	var hits atomic.Int32
	var gotHeader http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotHeader = r.Header.Clone()
		_, _ = io.WriteString(w, "tor-ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())

	fake := &fakeTorDialer{
		ips: map[string][]net.IP{"example.test": {net.ParseIP("93.184.216.34")}},
		baseDial: func(network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).Dial(network, upstream.Listener.Addr().String())
		},
	}
	var directDials atomic.Int32
	direct := func(ctx context.Context, network, addr string) (net.Conn, error) {
		directDials.Add(1)
		return nil, errors.New("direct dial forbidden")
	}
	resolver := &testResolver{ips: map[string][]net.IP{
		"example.test": {net.ParseIP("93.184.216.34")},
	}}
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin",
		Resolver:   resolver,
		Dialer:     direct,
		Tor:        fake,
	})
	client := proxyClient(t, proxy.URL, "eng", "secret")
	pushTorPolicy(t, admin.URL, 1,
		[]rtguard.ScopeRule{{Type: "domain", Value: "example.test", Ports: portStr}},
		rtguard.EngagementGuard{Anonymity: ptrAnon(torProfile())},
	)
	req, err := http.NewRequest(http.MethodGet, "http://example.test:"+portStr+"/x", nil)
	require.NoError(t, err)
	req.Header.Set("User-Agent", "custom-agent/1.0")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("Forwarded", "for=203.0.113.9")
	req.Header.Set("X-Real-IP", "203.0.113.9")
	req.Header.Set("Via", "1.1 proxy")
	req.Header.Set("From", "user@example.test")
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "tor-ok", closeResp(t, resp))
	require.EqualValues(t, 1, hits.Load())
	require.EqualValues(t, 0, directDials.Load(), "anonymous path must never use the direct dialer")
	require.Empty(t, resolver.Calls(), "anonymous hostname resolution must go through Tor")

	_, resolves, creds := fake.snapshot()
	require.Equal(t, []string{"example.test"}, resolves)
	require.Equal(t, []string{"tor-user:tor-pass"}, creds)

	wantUA, wantLang := tor.UserAgentFor("eng")
	require.Equal(t, wantUA, gotHeader.Get("User-Agent"))
	require.Equal(t, wantLang, gotHeader.Get("Accept-Language"))
	for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "Via", "From"} {
		require.Empty(t, gotHeader.Values(h), "identity header %s must be stripped", h)
	}
}

func ptrAnon(p rtguard.AnonymityProfile) *rtguard.AnonymityProfile { return &p }

func TestTorProxyDeniesPrivateMixedForbidden(t *testing.T) {
	_, _, portStr := splitHostPort(t, "127.0.0.1:443")
	cases := []struct {
		name string
		ips  []net.IP
		want string
	}{
		{"private", []net.IP{net.ParseIP("10.0.0.5")}, "tor_private_target_denied"},
		{"mixed", []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.5")}, "tor_mixed_target_denied"},
		{"metadata", []net.IP{net.ParseIP("169.254.169.254")}, "tor_target_forbidden"},
		{"ipv6", []net.IP{net.ParseIP("2001:db8::1")}, "tor_target_forbidden"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeTorDialer{ips: map[string][]net.IP{"example.test": tc.ips}}
			var directDials atomic.Int32
			_, proxy, admin := startServers(t, rtguard.Config{
				AdminToken: "secret-admin",
				Resolver:   &testResolver{},
				Dialer: func(context.Context, string, string) (net.Conn, error) {
					directDials.Add(1)
					return nil, errors.New("direct dial forbidden")
				},
				Tor: fake,
			})
			client := proxyClient(t, proxy.URL, "eng", "secret")
			pushTorPolicy(t, admin.URL, int64(i+1),
				[]rtguard.ScopeRule{
					{Type: "domain", Value: "example.test", Ports: portStr},
					{Type: "ip", Value: "10.0.0.5", Ports: portStr},
				},
				rtguard.EngagementGuard{Anonymity: ptrAnon(torProfile())},
			)
			resp, err := client.Get("http://example.test:" + portStr + "/x")
			require.NoError(t, err)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			_ = closeResp(t, resp)
			entry := lastAudit(t, admin.URL, "secret-admin")
			require.Equal(t, "deny", entry.Action)
			require.Equal(t, tc.want, entry.Reason)
			dials, _, _ := fake.snapshot()
			require.Empty(t, dials)
			require.EqualValues(t, 0, directDials.Load())
		})
	}
}

func TestTorProxyFailClosedAndSnapshotValidation(t *testing.T) {
	_, _, portStr := splitHostPort(t, "127.0.0.1:80")

	// Snapshot validation rejects a public SOCKS proxy address.
	_, _, adminBad := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	bad := torProfile()
	bad.SocksAddr = "8.8.8.8:9050"
	status, _, raw := pushPolicy(t, adminBad.URL, "secret-admin", rtguard.PolicySnapshot{
		Version: 1,
		Engagements: map[string]rtguard.EngagementGuard{
			"eng": {ProxySecret: "secret", Anonymity: ptrAnon(bad)},
		},
	})
	require.Equal(t, http.StatusBadRequest, status, raw)

	// Required but disabled profile fails closed with tor_profile_required.
	fake := &fakeTorDialer{ips: map[string][]net.IP{"example.test": {net.ParseIP("93.184.216.34")}}}
	var directDials atomic.Int32
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin", Resolver: &testResolver{},
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			directDials.Add(1)
			return nil, errors.New("direct dial forbidden")
		},
		Tor: fake,
	})
	client := proxyClient(t, proxy.URL, "eng", "secret")
	pushTorPolicy(t, admin.URL, 1,
		[]rtguard.ScopeRule{{Type: "domain", Value: "example.test", Ports: portStr}},
		rtguard.EngagementGuard{RequireAnonymity: true},
	)
	resp, err := client.Get("http://example.test:" + portStr + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.Equal(t, "tor_profile_required", lastAudit(t, admin.URL, "secret-admin").Reason)

	// Enabled profile but nil Tor dialer fails closed with tor_unavailable.
	_, proxyNil, adminNil := startServers(t, rtguard.Config{AdminToken: "secret-admin", Resolver: &testResolver{}})
	clientNil := proxyClient(t, proxyNil.URL, "eng", "secret")
	pushTorPolicy(t, adminNil.URL, 1,
		[]rtguard.ScopeRule{{Type: "domain", Value: "example.test", Ports: portStr}},
		rtguard.EngagementGuard{Anonymity: ptrAnon(torProfile())},
	)
	resp, err = clientNil.Get("http://example.test:" + portStr + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.Equal(t, "tor_unavailable", lastAudit(t, adminNil.URL, "secret-admin").Reason)

	// Tor resolution failure returns 502 without falling back to direct dial.
	failFake := &fakeTorDialer{resolveErr: map[string]error{"example.test": errors.New("tor down")}}
	_, proxyFail, adminFail := startServers(t, rtguard.Config{
		AdminToken: "secret-admin", Resolver: &testResolver{},
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			directDials.Add(1)
			return nil, errors.New("direct dial forbidden")
		},
		Tor: failFake,
	})
	clientFail := proxyClient(t, proxyFail.URL, "eng", "secret")
	pushTorPolicy(t, adminFail.URL, 1,
		[]rtguard.ScopeRule{{Type: "domain", Value: "example.test", Ports: portStr}},
		rtguard.EngagementGuard{Anonymity: ptrAnon(torProfile())},
	)
	resp, err = clientFail.Get("http://example.test:" + portStr + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode)
	_ = closeResp(t, resp)
	require.Equal(t, "tor_unavailable", lastAudit(t, adminFail.URL, "secret-admin").Reason)
	require.EqualValues(t, 0, directDials.Load())

	// IPv6 literal target denied before any resolution/dial.
	pushTorPolicy(t, admin.URL, 2,
		[]rtguard.ScopeRule{{Type: "domain", Value: "example.test", Ports: portStr}},
		rtguard.EngagementGuard{Anonymity: ptrAnon(torProfile())},
	)
	resp, err = client.Get("http://[2001:db8::1]:" + portStr + "/x")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = closeResp(t, resp)
	require.Equal(t, "ipv6_denied", lastAudit(t, admin.URL, "secret-admin").Reason)
	require.EqualValues(t, 0, directDials.Load())
}
