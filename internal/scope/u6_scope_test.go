package scope_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
)

// TestU6ScopeUserinfoAndOpaqueTargetsRejected verifies userinfo/opaque target
// URLs fail closed and credentials in a malformed URL never appear in the
// denial reason.
func TestU6ScopeUserinfoAndOpaqueTargetsRejected(t *testing.T) {
	const secret = "SCOPE-USERINFO-SECRET-7f2c"
	badURLs := []string{
		"http://user:" + secret + "@example.com/",
		"https://user@" + "example.com/",
		"http://example.com@" + secret + "/",
		"http://user:" + secret + "@example.com:8443/path",
		"https:example.com/path",
	}
	for _, raw := range badURLs {
		_, err := scope.ParseTarget(raw)
		require.Error(t, err, raw)
		require.NotContains(t, err.Error(), secret, raw)
		require.NotContains(t, err.Error(), "user:", raw)
	}
	m := mustCompile(t,
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"},
		domain.ScopeRule{ID: "d2", Type: domain.ScopeDomain, Value: secret + ".example.com"},
	)
	for _, raw := range badURLs {
		res := m.CheckURL(raw)
		require.False(t, res.Allowed, raw)
		require.Empty(t, res.MatchedRuleID, raw)
		require.NotContains(t, res.Reason, secret, raw)
	}
	// Host-only checks with userinfo-like characters are rejected too.
	for _, host := range []string{"user@" + secret + ".example.com", "user:pass@example.com", "example.com/path"} {
		res := m.CheckHost(host, 80)
		require.False(t, res.Allowed, host)
		require.NotContains(t, res.Reason, secret, host)
	}
}

// TestU6ScopeWildcardSuffixConfusionAndNormalization covers bounded wildcard
// suffix matching, case/trailing-dot normalization and suffix-confusion inputs
// that must never be treated as in scope.
func TestU6ScopeWildcardSuffixConfusionAndNormalization(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "w1", Type: domain.ScopeWildcard, Value: "*.Example.COM."},
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "service.test."},
	)

	allowedWildcard := []string{
		"http://x.example.com/",
		"https://a.b.example.com:8443/path",
		"https://X.EXAMPLE.COM./",
		"http://deep.api.example.com./x",
	}
	for _, raw := range allowedWildcard {
		res := m.CheckURL(raw)
		require.True(t, res.Allowed, raw)
		require.Equal(t, "w1", res.MatchedRuleID, raw)
	}
	denied := []string{
		"http://example.com/",
		"http://EXAMPLE.COM./",
		"http://badexample.com/",
		"http://evil-example.com/",
		"http://xexample.com/",
		"http://example.com.evil.test/",
		"http://x.example.com.evil.test/",
		"http://evil.test/x.example.com/",
		"http://example.com./",
		"http://notexample.com/",
		"http://x.example.com..evil/",
	}
	for _, raw := range denied {
		res := m.CheckURL(raw)
		require.False(t, res.Allowed, raw)
		require.Empty(t, res.MatchedRuleID, raw)
	}
	require.True(t, m.CheckHost("X.EXAMPLE.COM.", 443).Allowed)
	require.False(t, m.CheckHost("badexample.com", 443).Allowed)
	require.False(t, m.CheckHost("example.com.evil.test", 443).Allowed)

	// Exact domain rule normalizes case/trailing dot, rejects prefix/suffix
	// confusion and embedded dots.
	for _, raw := range []string{"https://service.test/", "https://SERVICE.TEST./x"} {
		res := m.CheckURL(raw)
		require.True(t, res.Allowed, raw)
		require.Equal(t, "d1", res.MatchedRuleID, raw)
	}
	for _, raw := range []string{
		"https://evilservice.test/",
		"https://service.test.evil.test/",
		"https://service-test.test/",
	} {
		res := m.CheckURL(raw)
		require.False(t, res.Allowed, raw)
		require.Empty(t, res.MatchedRuleID, raw)
	}
}

// TestU6ScopeURLRuleHostSchemePort covers URL rule matching edges: scheme,
// explicit/default ports, path boundary, normalized hostnames and port rules.
func TestU6ScopeURLRuleHostSchemePort(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "https://API.Example.COM.:8443/v1"},
		domain.ScopeRule{ID: "u2", Type: domain.ScopeURL, Value: "https://default.example.com/v2"},
		domain.ScopeRule{ID: "i1", Type: domain.ScopeIP, Value: "2001:db8::1"},
	)
	for _, raw := range []string{
		"https://api.example.com:8443/v1",
		"https://API.EXAMPLE.COM.:8443/v1/items",
		"https://api.example.com:8443/v1?x=1",
	} {
		res := m.CheckURL(raw)
		require.True(t, res.Allowed, raw)
		require.Equal(t, "u1", res.MatchedRuleID, raw)
	}
	for _, raw := range []string{
		"http://api.example.com:8443/v1",
		"https://api.example.com:443/v1",
		"https://api.example.com:9443/v1",
		"https://api.example.com:8443/v1x",
		"https://api.example.com:8443/v2",
		"https://other.example.com:8443/v1",
	} {
		res := m.CheckURL(raw)
		require.False(t, res.Allowed, raw)
		require.Empty(t, res.MatchedRuleID, raw)
	}
	for _, raw := range []string{"https://default.example.com/v2", "https://DEFAULT.EXAMPLE.COM.:443/v2/x"} {
		res := m.CheckURL(raw)
		require.True(t, res.Allowed, raw)
		require.Equal(t, "u2", res.MatchedRuleID, raw)
	}
	require.False(t, m.CheckURL("http://default.example.com/v2").Allowed)
	require.False(t, m.CheckURL("https://default.example.com:8443/v2").Allowed)
	// Bracketed IPv6 literal with port and case normalization.
	res := m.CheckURL("https://[2001:DB8::1]:443/")
	require.True(t, res.Allowed)
	require.Equal(t, "i1", res.MatchedRuleID)
}

// TestU6ScopeIPv6CIDRAndMappedAddresses covers IPv6 CIDR boundaries, zone-ID
// rejection and IPv4-mapped IPv6 normalization.
func TestU6ScopeIPv6CIDRAndMappedAddresses(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "c6", Type: domain.ScopeCIDR, Value: "2001:db8::/32"},
		domain.ScopeRule{ID: "c4", Type: domain.ScopeCIDR, Value: "10.0.0.0/8"},
		domain.ScopeRule{ID: "ex6", Type: domain.ScopeExclude, Value: "2001:db8:dead::/48"},
	)

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"https://[2001:db8::1]/", true},
		{"https://[2001:DB8:0:0:0:0:0:1]:8443/x", true},
		{"https://[2001:db9::1]/", false},
		{"https://[2001:db8:dead::1]/", false},
		{"https://[::1]/", false},
	} {
		res := m.CheckURL(tc.raw)
		require.Equal(t, tc.want, res.Allowed, tc.raw)
	}
	require.True(t, m.CheckHost("2001:db8::2", 443).Allowed)
	require.False(t, m.CheckHost("2001:db8:dead::2", 443).Allowed)
	require.False(t, m.CheckHost("2001:db9::2", 443).Allowed)
	// IPv4-mapped IPv6 is canonicalized to the IPv4 literal before CIDR check.
	for _, raw := range []string{"https://[::ffff:10.0.0.5]/", "http://10.0.0.5/"} {
		res := m.CheckURL(raw)
		require.True(t, res.Allowed, raw)
		require.Equal(t, "c4", res.MatchedRuleID, raw)
	}
	require.True(t, m.CheckHost("::ffff:10.0.0.5", 80).Allowed)
	require.False(t, m.CheckHost("::ffff:192.168.1.1", 80).Allowed)
	// IPv6 zone identifiers are not valid scope targets.
	for _, raw := range []string{
		"https://[fe80::1%25eth0]/",
		"https://[2001:db8::1%25eth0]/",
	} {
		_, err := scope.ParseTarget(raw)
		require.Error(t, err, raw)
		require.False(t, m.CheckURL(raw).Allowed, raw)
	}
}
