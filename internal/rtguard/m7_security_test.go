package rtguard_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/rtguard"
)

func connectStatus(t *testing.T, proxyURL, user, pass, host, port string) int {
	t.Helper()
	proxyAddr := strings.TrimPrefix(proxyURL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	_, err = fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		host, port, host, port, auth)
	require.NoError(t, err)
	line, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	fields := strings.Fields(line)
	require.GreaterOrEqual(t, len(fields), 2, line)
	var code int
	_, err = fmt.Sscanf(fields[1], "%d", &code)
	require.NoError(t, err)
	return code
}

func TestSecurityM7GuardCloudProfilesIsolationAndFailClosed(t *testing.T) {
	// Echo listener for CONNECT tunneling and HTTP upstream for GET requests.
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
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, portStr := splitHostPort(t, upstream.Listener.Addr().String())
	upstreamAddr := upstream.Listener.Addr().String()

	resolver := &testResolver{ips: map[string][]net.IP{
		"sts.amazonaws.com":        {net.ParseIP("93.184.216.34")},
		"s3.amazonaws.com":         {net.ParseIP("93.184.216.34")},
		"bucket.s3.amazonaws.com":  {net.ParseIP("93.184.216.34")},
		"target.test":              {net.ParseIP("93.184.216.34")},
		"research.test":            {net.ParseIP("93.184.216.34")},
		"evil.test":                {net.ParseIP("93.184.216.34")},
		"metadata.google.internal": {net.ParseIP("93.184.216.34")},
	}}
	baseDialer := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Route CONNECT tunnels (port 443) to the echo listener and HTTP proxy
		// GET dials to the upstream HTTP test server.
		if strings.HasSuffix(addr, ":443") {
			return baseDialer(ctx, network, echoLn.Addr().String())
		}
		return baseDialer(ctx, network, upstreamAddr)
	}
	_, proxy, admin := startServers(t, rtguard.Config{
		AdminToken: "secret-admin", Resolver: resolver, Dialer: dialer,
	})

	snapshot := rtguard.PolicySnapshot{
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
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "research.test"}},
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
				ScopeRules:   []rtguard.ScopeRule{{Type: "domain", Value: "s3.amazonaws.com"}},
				RateSettings: permissiveSettings(),
			},
		},
	}
	require.NoError(t, snapshot.Validate())
	status, _, raw := pushPolicy(t, admin.URL, "secret-admin", snapshot)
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

	// Cloud provider principal reaches only its scoped provider endpoint.
	require.Equal(t, http.StatusOK, get(cloud, "sts.amazonaws.com"))
	for _, denied := range []string{"s3.amazonaws.com", "bucket.s3.amazonaws.com", "target.test", "research.test", "evil.test", "metadata.google.internal"} {
		require.Equal(t, http.StatusForbidden, get(cloud, denied), "cloud principal must be denied %s", denied)
	}
	// CloudOSINT principal reaches only its declared public-storage allowlist.
	require.Equal(t, http.StatusOK, get(osint, "s3.amazonaws.com"))
	require.Equal(t, http.StatusOK, get(osint, "bucket.s3.amazonaws.com"))
	for _, denied := range []string{"sts.amazonaws.com", "target.test", "research.test", "evil.test", "metadata.google.internal"} {
		require.Equal(t, http.StatusForbidden, get(osint, denied), "cloud_osint principal must be denied %s", denied)
	}
	// Target and research principals cannot borrow cloud rules.
	require.Equal(t, http.StatusForbidden, get(target, "sts.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(target, "s3.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(research, "sts.amazonaws.com"))
	require.Equal(t, http.StatusForbidden, get(research, "s3.amazonaws.com"))

	// Secrets are scoped per principal map and never interchangeable.
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudPrincipal("eng"), "target-secret"), "sts.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-osint-secret"), "sts.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "cloud-secret"), "s3.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "target-secret"), "s3.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudPrincipal("other"), "cloud-secret"), "sts.amazonaws.com"))
	require.Equal(t, http.StatusProxyAuthRequired, get(proxyClient(t, proxy.URL, rtguard.CloudOSINTPrincipal("other"), "cloud-osint-secret"), "s3.amazonaws.com"))

	// CONNECT tunnel isolation follows the same profile maps.
	require.Equal(t, http.StatusOK, connectStatus(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-secret", "sts.amazonaws.com", "443"))
	require.Equal(t, http.StatusForbidden, connectStatus(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-secret", "s3.amazonaws.com", "443"))
	require.Equal(t, http.StatusForbidden, connectStatus(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-secret", "target.test", "443"))
	require.Equal(t, http.StatusForbidden, connectStatus(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-secret", "evil.test", "443"))
	require.Equal(t, http.StatusForbidden, connectStatus(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "cloud-osint-secret", "sts.amazonaws.com", "443"))
	require.Equal(t, http.StatusOK, connectStatus(t, proxy.URL, rtguard.CloudOSINTPrincipal("eng"), "cloud-osint-secret", "s3.amazonaws.com", "443"))
	require.Equal(t, http.StatusForbidden, connectStatus(t, proxy.URL, "eng", "target-secret", "sts.amazonaws.com", "443"))
	require.Equal(t, http.StatusForbidden, connectStatus(t, proxy.URL, rtguard.ResearchPrincipal("eng"), "research-secret", "s3.amazonaws.com", "443"))
	require.Equal(t, http.StatusProxyAuthRequired, connectStatus(t, proxy.URL, rtguard.CloudPrincipal("eng"), "cloud-osint-secret", "sts.amazonaws.com", "443"))

	// Validation fail-closed matrix for cloud profile snapshots.
	validRules := []rtguard.ScopeRule{{Type: "domain", Value: "sts.amazonaws.com"}}
	validSettings := permissiveSettings()
	require.Error(t, rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
		"eng": {ScopeRules: validRules, RateSettings: validSettings},
	}}.Validate())
	require.Error(t, rtguard.PolicySnapshot{Version: 1, CloudOSINT: map[string]rtguard.EngagementGuard{
		"eng": {ProxySecret: "osint", RateSettings: validSettings},
	}}.Validate())
	require.Error(t, rtguard.PolicySnapshot{Version: 1, Cloud: map[string]rtguard.EngagementGuard{
		"bad id!": {ProxySecret: "cloud", ScopeRules: validRules, RateSettings: validSettings},
	}}.Validate())
	require.Error(t, rtguard.PolicySnapshot{Version: 1, CloudOSINT: map[string]rtguard.EngagementGuard{
		"eng": {ProxySecret: "  ", ScopeRules: validRules, RateSettings: validSettings},
	}}.Validate())

	// Audit entries never echo any proxy secret or URL userinfo.
	audit := getAudit(t, admin.URL, "secret-admin", 0)
	require.NotEmpty(t, audit.Entries)
	for _, entry := range audit.Entries {
		for _, secret := range []string{"target-secret", "research-secret", "cloud-secret", "cloud-osint-secret"} {
			require.NotContains(t, entry.Reason, secret)
			require.NotContains(t, entry.Host, secret)
		}
	}
}
