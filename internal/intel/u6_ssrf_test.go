package intel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestU6SSRFRedirectToMetadataAndLinkLocalRejected covers the missing
// redirect-hop SSRF cases: a redirect to cloud metadata, IPv6 link-local or
// IPv6 metadata is blocked before any socket is opened, even when the
// redirect host is explicitly allowlisted. All servers are loopback fakes.
func TestU6SSRFRedirectToMetadataAndLinkLocalRejected(t *testing.T) {
	targets := []struct {
		name      string
		location  string
		allowlist []string
	}{
		{
			name:      "ipv4 cloud metadata",
			location:  "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
			allowlist: []string{"127.0.0.1", "169.254.169.254"},
		},
		{
			name:      "ipv6 link local",
			location:  "http://[fe80::1]/latest/meta-data/",
			allowlist: []string{"127.0.0.1", "fe80::1"},
		},
		{
			name:      "ipv6 ec2 metadata",
			location:  "http://[fd00:ec2::254]/latest/meta-data/",
			allowlist: []string{"127.0.0.1", "fd00:ec2::254"},
		},
		{
			name:      "cgnat metadata alias",
			location:  "http://100.100.100.200/latest/meta-data/",
			allowlist: []string{"127.0.0.1", "100.100.100.200"},
		},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			var hits int32
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&hits, 1)
				http.Redirect(w, r, tc.location, http.StatusFound)
			}))
			defer front.Close()

			cl := localTestClient()
			var out map[string]any
			err := cl.GetJSON(context.Background(), front.URL+"/start", tc.allowlist, &out)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrBlocked)
			require.Contains(t, err.Error(), "private/loopback/link-local")
			require.Equal(t, int32(1), atomic.LoadInt32(&hits), "only the loopback front server may be contacted")
		})
	}
}

// TestU6SSRFRedirectToMetadataViaWebFetch exercises the same metadata redirect
// through WebResearchService.WebFetch with an injected loopback front server.
func TestU6SSRFRedirectToMetadataViaWebFetch(t *testing.T) {
	now := testWebNow()
	var hits int32
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam/", http.StatusTemporaryRedirect)
	}))
	defer front.Close()

	env := newWebTestEnv(t, now)
	env.svc.Allowlist = []string{"127.0.0.1", "169.254.169.254"}
	_, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: front.URL + "/redirect"})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrBlocked)
	require.Contains(t, err.Error(), "private/loopback/link-local")
	require.Equal(t, int32(1), atomic.LoadInt32(&hits))
	events := env.events()
	require.NotEmpty(t, events)
	require.NotContains(t, events[len(events)-1].PayloadJSON, "169.254.169.254/latest")
}

// TestU6SSRFValidateTargetEdges covers redirect-hop target validation:
// non-HTTPS downgrades, userinfo, allowlist suffix confusion, and port
// restrictions are rejected before the injected resolver is consulted.
func TestU6SSRFValidateTargetEdges(t *testing.T) {
	ctx := context.Background()

	mustParse := func(t *testing.T, raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return u
	}
	newClient := func(res *fakeResolver) *Client {
		return &Client{Resolver: res, AllowedPorts: []int{443}}
	}

	t.Run("https redirect downgrade rejected", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"allowed.example": {{IP: net.ParseIP("93.184.216.34")}}}}
		cl := newClient(res)
		_, err := cl.resolveTarget(ctx, mustParse(t, "http://allowed.example/final"), []string{"allowed.example"})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "scheme")
		require.Zero(t, res.callCount("allowed.example"))
	})

	t.Run("userinfo rejected without leaking credentials", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"allowed.example": {{IP: net.ParseIP("93.184.216.34")}}}}
		cl := newClient(res)
		_, err := cl.resolveTarget(ctx, mustParse(t, "https://user:super-secret-password@allowed.example/x"), []string{"allowed.example"})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "userinfo")
		require.NotContains(t, err.Error(), "super-secret-password")
		require.NotContains(t, err.Error(), "user:")
		require.Zero(t, res.callCount("allowed.example"))
	})

	t.Run("allowlist suffix confusion rejected before resolve", func(t *testing.T) {
		for _, host := range []string{
			"badexample.com",
			"evil-example.com",
			"example.com.evil.test",
			"example.com.attacker",
			"notexample.com",
			"example.org",
		} {
			res := &fakeResolver{ips: map[string][]net.IPAddr{host: {{IP: net.ParseIP("93.184.216.34")}}}}
			cl := newClient(res)
			_, err := cl.resolveTarget(ctx, mustParse(t, "https://"+host+"/x"), []string{"example.com"})
			require.ErrorIs(t, err, ErrBlocked, host)
			require.Contains(t, err.Error(), "not in allowlist", host)
			require.Zero(t, res.callCount(host), host)
		}
	})

	t.Run("wildcard allowlist entry is not a suffix wildcard", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"a.example.com": {{IP: net.ParseIP("93.184.216.34")}}}}
		cl := newClient(res)
		_, err := cl.resolveTarget(ctx, mustParse(t, "https://a.example.com/x"), []string{"*.example.com"})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "not in allowlist")
		require.Zero(t, res.callCount("a.example.com"))
	})

	t.Run("normalized allowlisted host and subdomain still work", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"api.example.com.": {{IP: net.ParseIP("93.184.216.34")}}}}
		cl := newClient(res)
		ips, err := cl.resolveTarget(ctx, mustParse(t, "https://api.example.com./x"), []string{"example.com."})
		require.NoError(t, err)
		require.Len(t, ips, 1)
		require.Equal(t, 1, res.callCount("api.example.com."))
	})

	t.Run("non-allowed port rejected before resolve", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"allowed.example": {{IP: net.ParseIP("93.184.216.34")}}}}
		cl := newClient(res)
		_, err := cl.resolveTarget(ctx, mustParse(t, "https://allowed.example:8443/x"), []string{"allowed.example"})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "port")
		require.Zero(t, res.callCount("allowed.example"))
	})

	t.Run("resolver private result rejected", func(t *testing.T) {
		res := &fakeResolver{ips: map[string][]net.IPAddr{"allowed.example": {{IP: net.ParseIP("169.254.169.254")}}}}
		cl := newClient(res)
		_, err := cl.resolveTarget(ctx, mustParse(t, "https://allowed.example/x"), []string{"allowed.example"})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "private/loopback/link-local")
		require.Equal(t, 1, res.callCount("allowed.example"))
	})

	t.Run("opaque url rejected", func(t *testing.T) {
		cl := &Client{}
		_, err := cl.resolveTarget(ctx, mustParse(t, "https:allowed.example/x"), []string{"allowed.example"})
		require.ErrorIs(t, err, ErrBlocked)
	})
}

func testWebNow() time.Time {
	return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
}
