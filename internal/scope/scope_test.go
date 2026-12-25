package scope_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
)

func mustCompile(t *testing.T, rules ...domain.ScopeRule) *scope.Matcher {
	t.Helper()
	m, err := scope.Compile(rules)
	require.NoError(t, err)
	require.NotNil(t, m)
	return m
}

func assertURL(t *testing.T, m *scope.Matcher, raw string, wantAllowed bool, wantRuleID string) scope.MatchResult {
	t.Helper()
	res := m.CheckURL(raw)
	require.Equal(t, wantAllowed, res.Allowed, "CheckURL(%q).Allowed", raw)
	require.Equal(t, wantRuleID, res.MatchedRuleID, "CheckURL(%q).MatchedRuleID", raw)
	require.NotEmpty(t, res.Reason, "CheckURL(%q).Reason", raw)
	return res
}

func assertHost(t *testing.T, m *scope.Matcher, host string, port int, wantAllowed bool, wantRuleID string) scope.MatchResult {
	t.Helper()
	res := m.CheckHost(host, port)
	require.Equal(t, wantAllowed, res.Allowed, "CheckHost(%q, %d).Allowed", host, port)
	require.Equal(t, wantRuleID, res.MatchedRuleID, "CheckHost(%q, %d).MatchedRuleID", host, port)
	require.NotEmpty(t, res.Reason, "CheckHost(%q, %d).Reason", host, port)
	return res
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    scope.Target
		wantErr bool
	}{
		{
			name: "http default port normalizes host",
			raw:  "http://Example.COM./Path?q=1#frag",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/Path", Port: 80, Raw: "http://Example.COM./Path?q=1#frag"},
		},
		{
			name: "https default port keeps empty path",
			raw:  "https://example.com",
			want: scope.Target{Scheme: "https", Host: "example.com", Path: "", Port: 443, Raw: "https://example.com"},
		},
		{
			name: "explicit port",
			raw:  "https://example.com:8443/a/b",
			want: scope.Target{Scheme: "https", Host: "example.com", Path: "/a/b", Port: 8443, Raw: "https://example.com:8443/a/b"},
		},
		{
			name: "ipv4 literal",
			raw:  "http://127.0.0.1:8080/x",
			want: scope.Target{Scheme: "http", Host: "127.0.0.1", IP: "127.0.0.1", Path: "/x", Port: 8080, Raw: "http://127.0.0.1:8080/x"},
		},
		{
			name: "ipv6 literal",
			raw:  "https://[2001:DB8::1]:9443/scan",
			want: scope.Target{Scheme: "https", Host: "2001:db8::1", IP: "2001:db8::1", Path: "/scan", Port: 9443, Raw: "https://[2001:DB8::1]:9443/scan"},
		},
		{
			name: "subdomain trailing dot root path",
			raw:  "http://Sub.Example.com./",
			want: scope.Target{Scheme: "http", Host: "sub.example.com", Path: "/", Port: 80, Raw: "http://Sub.Example.com./"},
		},
		{
			name: "uppercase scheme normalizes",
			raw:  "HTTPS://Example.COM/A",
			want: scope.Target{Scheme: "https", Host: "example.com", Path: "/A", Port: 443, Raw: "HTTPS://Example.COM/A"},
		},
		{
			name: "literal dot segments normalized",
			raw:  "http://example.com/api/../admin",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin", Port: 80, Raw: "http://example.com/api/../admin"},
		},
		{
			name: "percent encoded dot segments normalized",
			raw:  "http://example.com/api/%2e%2e%2fadmin",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin", Port: 80, Raw: "http://example.com/api/%2e%2e%2fadmin"},
		},
		{
			name: "uppercase percent encoded dot segments normalized",
			raw:  "http://example.com/api/%2E%2E/admin",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin", Port: 80, Raw: "http://example.com/api/%2E%2E/admin"},
		},
		{
			name: "trailing slash preserved after normalization",
			raw:  "http://example.com/api/../admin/",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin/", Port: 80, Raw: "http://example.com/api/../admin/"},
		},
		{
			name: "dot segment to root",
			raw:  "http://example.com/api/..",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/", Port: 80, Raw: "http://example.com/api/.."},
		},
		{
			name: "terminal parent dot segment resolves to directory slash",
			raw:  "http://example.com/admin/x/..",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin/", Port: 80, Raw: "http://example.com/admin/x/.."},
		},
		{
			name: "percent encoded terminal parent dot segment resolves to directory slash",
			raw:  "http://example.com/admin/x/%2e%2e",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin/", Port: 80, Raw: "http://example.com/admin/x/%2e%2e"},
		},
		{
			name: "uppercase percent encoded terminal parent dot segment resolves to directory slash",
			raw:  "http://example.com/admin/x/%2E%2E",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/admin/", Port: 80, Raw: "http://example.com/admin/x/%2E%2E"},
		},
		{
			name: "terminal current dot segment resolves to directory slash",
			raw:  "http://example.com/anthro/.",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/anthro/", Port: 80, Raw: "http://example.com/anthro/."},
		},
		{
			name: "percent encoded terminal current dot segment resolves to directory slash",
			raw:  "http://example.com/anthro/%2e",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/anthro/", Port: 80, Raw: "http://example.com/anthro/%2e"},
		},
		{
			name: "terminal dot segments at root stay root",
			raw:  "http://example.com/..",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/", Port: 80, Raw: "http://example.com/.."},
		},
		{
			name: "trailing dot in filename does not add slash",
			raw:  "http://example.com/files/report.",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/files/report.", Port: 80, Raw: "http://example.com/files/report."},
		},
		{
			name: "repeated slashes collapsed",
			raw:  "http://example.com//api///v1",
			want: scope.Target{Scheme: "http", Host: "example.com", Path: "/api/v1", Port: 80, Raw: "http://example.com//api///v1"},
		},
		{name: "ftp scheme rejected", raw: "ftp://example.com/", wantErr: true},
		{name: "missing scheme rejected", raw: "example.com/path", wantErr: true},
		{name: "missing host rejected", raw: "http:///path", wantErr: true},
		{name: "empty rejected", raw: "", wantErr: true},
		{name: "surrounding whitespace rejected", raw: " http://example.com", wantErr: true},
		{name: "port out of range rejected", raw: "http://example.com:70000/", wantErr: true},
		{name: "port zero rejected", raw: "http://example.com:0/", wantErr: true},
		{name: "non numeric port rejected", raw: "http://example.com:abc/", wantErr: true},
		{name: "whitespace in host rejected", raw: "http://exa mple.com/", wantErr: true},
		{name: "scheme relative rejected", raw: "//example.com/path", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := scope.ParseTarget(tc.raw)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestCompileValidRules(t *testing.T) {
	cases := [][]domain.ScopeRule{
		nil,
		{},
		{
			{ID: "d", Type: domain.ScopeDomain, Value: "Example.COM.", Ports: "80, 443"},
			{ID: "w", Type: domain.ScopeWildcard, Value: "*.Example.com."},
			{ID: "u", Type: domain.ScopeURL, Value: "https://api.example.com/v1"},
			{ID: "i", Type: domain.ScopeIP, Value: "2001:db8::1"},
			{ID: "i4", Type: domain.ScopeIP, Value: "192.0.2.10", Ports: " 443 "},
			{ID: "c", Type: domain.ScopeCIDR, Value: "10.0.0.0/8"},
			{ID: "p", Type: domain.ScopePort, Value: "443"},
			{ID: "e1", Type: domain.ScopeExclude, Value: "example.com"},
			{ID: "e2", Type: domain.ScopeExclude, Value: "*.internal.example.com"},
			{ID: "e3", Type: domain.ScopeExclude, Value: "10.0.0.0/8"},
			{ID: "e4", Type: domain.ScopeExclude, Value: "http://example.com/admin"},
			{ID: "e5", Type: domain.ScopeExclude, Value: "192.168.1.1", Ports: "80"},
		},
	}
	for i, rules := range cases {
		m, err := scope.Compile(rules)
		require.NoError(t, err, "case %d", i)
		require.NotNil(t, m, "case %d", i)
	}
}

func TestCompileRejectsInvalidRules(t *testing.T) {
	cases := []struct {
		name string
		rule domain.ScopeRule
	}{
		{"unknown type", domain.ScopeRule{Type: "bogus", Value: "example.com"}},
		{"domain empty", domain.ScopeRule{Type: domain.ScopeDomain, Value: ""}},
		{"domain with scheme", domain.ScopeRule{Type: domain.ScopeDomain, Value: "http://example.com"}},
		{"domain with wildcard", domain.ScopeRule{Type: domain.ScopeDomain, Value: "*.example.com"}},
		{"domain with space", domain.ScopeRule{Type: domain.ScopeDomain, Value: "exa mple.com"}},
		{"domain with slash", domain.ScopeRule{Type: domain.ScopeDomain, Value: "example.com/path"}},
		{"domain ip literal", domain.ScopeRule{Type: domain.ScopeDomain, Value: "127.0.0.1"}},
		{"domain empty label", domain.ScopeRule{Type: domain.ScopeDomain, Value: "a..example.com"}},
		{"wildcard missing star", domain.ScopeRule{Type: domain.ScopeWildcard, Value: "example.com"}},
		{"wildcard empty suffix", domain.ScopeRule{Type: domain.ScopeWildcard, Value: "*."}},
		{"wildcard embedded star", domain.ScopeRule{Type: domain.ScopeWildcard, Value: "*.*.example.com"}},
		{"wildcard bad prefix", domain.ScopeRule{Type: domain.ScopeWildcard, Value: "*example.com"}},
		{"wildcard double prefix", domain.ScopeRule{Type: domain.ScopeWildcard, Value: "*.*example.com"}},
		{"url relative", domain.ScopeRule{Type: domain.ScopeURL, Value: "example.com/api"}},
		{"url unsupported scheme", domain.ScopeRule{Type: domain.ScopeURL, Value: "ftp://example.com/"}},
		{"url bad port", domain.ScopeRule{Type: domain.ScopeURL, Value: "http://example.com:70000/"}},
		{"url missing host", domain.ScopeRule{Type: domain.ScopeURL, Value: "http:///path"}},
		{"ip invalid", domain.ScopeRule{Type: domain.ScopeIP, Value: "999.1.1.1"}},
		{"ip hostname", domain.ScopeRule{Type: domain.ScopeIP, Value: "example.com"}},
		{"cidr bad mask", domain.ScopeRule{Type: domain.ScopeCIDR, Value: "10.0.0.0/33"}},
		{"cidr plain ip", domain.ScopeRule{Type: domain.ScopeCIDR, Value: "10.80.0.1"}},
		{"cidr garbage", domain.ScopeRule{Type: domain.ScopeCIDR, Value: "not-a-cidr"}},
		{"port zero", domain.ScopeRule{Type: domain.ScopePort, Value: "0"}},
		{"port too high", domain.ScopeRule{Type: domain.ScopePort, Value: "65536"}},
		{"port non numeric", domain.ScopeRule{Type: domain.ScopePort, Value: "https"}},
		{"port range", domain.ScopeRule{Type: domain.ScopePort, Value: "80-90"}},
		{"port rule with ports", domain.ScopeRule{Type: domain.ScopePort, Value: "443", Ports: "80"}},
		{"ports non numeric", domain.ScopeRule{Type: domain.ScopeDomain, Value: "example.com", Ports: "abc"}},
		{"ports zero", domain.ScopeRule{Type: domain.ScopeDomain, Value: "example.com", Ports: "0"}},
		{"ports out of range", domain.ScopeRule{Type: domain.ScopeDomain, Value: "example.com", Ports: "80,70000"}},
		{"ports trailing comma", domain.ScopeRule{Type: domain.ScopeDomain, Value: "example.com", Ports: "80,"}},
		{"ports negative", domain.ScopeRule{Type: domain.ScopeDomain, Value: "example.com", Ports: "-1"}},
		{"exclude empty", domain.ScopeRule{Type: domain.ScopeExclude, Value: ""}},
		{"exclude bad cidr", domain.ScopeRule{Type: domain.ScopeExclude, Value: "10.0.0.0/33"}},
		{"exclude bad wildcard", domain.ScopeRule{Type: domain.ScopeExclude, Value: "*example.com"}},
		{"exclude bad url", domain.ScopeRule{Type: domain.ScopeExclude, Value: "http://example.com:99999/"}},
		{"exclude bad ports", domain.ScopeRule{Type: domain.ScopeExclude, Value: "example.com", Ports: "abc"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := scope.Compile([]domain.ScopeRule{tc.rule})
			require.Error(t, err)
			require.Nil(t, m)
		})
	}
}

func TestMatcherEmptyRulesFailClosed(t *testing.T) {
	m := mustCompile(t)
	assertURL(t, m, "http://example.com/", false, "")
	assertURL(t, m, "https://127.0.0.1/", false, "")
	assertHost(t, m, "example.com", 80, false, "")
	assertHost(t, m, "127.0.0.1", 443, false, "")

	// Excludes alone never authorize anything.
	m2 := mustCompile(t, domain.ScopeRule{ID: "e", Type: domain.ScopeExclude, Value: "example.com"})
	assertURL(t, m2, "http://example.com/", false, "e")
	assertURL(t, m2, "http://other.com/", false, "")
	assertHost(t, m2, "example.com", 80, false, "e")
	assertHost(t, m2, "other.com", 80, false, "")
}

func TestMatcherDomainAndWildcardRules(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "Example.COM.", Ports: "80,443"},
		domain.ScopeRule{ID: "w1", Type: domain.ScopeWildcard, Value: "*.wild.test"},
	)

	// Domain rules: exact host, subdomains, bounded suffix, Ports field.
	assertURL(t, m, "http://example.com/", true, "d1")
	assertURL(t, m, "http://example.com:80/x", true, "d1")
	assertURL(t, m, "https://a.example.com/", true, "d1")
	assertURL(t, m, "https://deep.a.example.com/", true, "d1")
	assertURL(t, m, "http://example.com:8080/", false, "")
	assertURL(t, m, "http://badexample.com/", false, "")
	assertURL(t, m, "http://example.com.evil.com/", false, "")
	assertURL(t, m, "https://sub.example.com:8443/", false, "")

	assertHost(t, m, "example.com", 80, true, "d1")
	assertHost(t, m, "example.com", 443, true, "d1")
	assertHost(t, m, "API.Example.COM.", 443, true, "d1")
	assertHost(t, m, "example.com", 8080, false, "")
	assertHost(t, m, "badexample.com", 80, false, "")

	// Wildcard rules: subdomains only, any port.
	assertURL(t, m, "http://a.wild.test/", true, "w1")
	assertURL(t, m, "https://a.b.wild.test:8443/", true, "w1")
	assertURL(t, m, "http://wild.test/", false, "")
	assertURL(t, m, "http://badwild.test/", false, "")
	assertHost(t, m, "x.wild.test", 1234, true, "w1")
	assertHost(t, m, "wild.test", 80, false, "")
}

func TestMatcherURLRule(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "http://api.example.com/v1"},
		domain.ScopeRule{ID: "u2", Type: domain.ScopeURL, Value: "https://example.com"},
		domain.ScopeRule{ID: "u3", Type: domain.ScopeURL, Value: "http://files.example.com:8080/data", Ports: "8080"},
		domain.ScopeRule{ID: "u4", Type: domain.ScopeURL, Value: "http://portlim.example.com/api", Ports: "8080"},
	)

	assertURL(t, m, "http://api.example.com/v1", true, "u1")
	assertURL(t, m, "http://api.example.com/v1/items?x=1", true, "u1")
	assertURL(t, m, "http://api.example.com:80/v1", true, "u1")
	assertURL(t, m, "http://API.Example.com/v1", true, "u1")
	assertURL(t, m, "http://api.example.com/v1x", false, "")
	assertURL(t, m, "http://api.example.com/v2", false, "")
	assertURL(t, m, "http://api.example.com/", false, "")
	assertURL(t, m, "https://api.example.com/v1", false, "")
	assertURL(t, m, "http://other.example.com/v1", false, "")

	// Empty rule path matches any path; scheme and port must match.
	assertURL(t, m, "https://example.com", true, "u2")
	assertURL(t, m, "https://example.com:443/anything/deep", true, "u2")
	assertURL(t, m, "http://example.com/anything", false, "")
	assertURL(t, m, "https://example.com:8443/x", false, "")

	assertURL(t, m, "http://files.example.com:8080/data", true, "u3")
	assertURL(t, m, "http://files.example.com:8080/data/x", true, "u3")
	assertURL(t, m, "http://files.example.com:8080/datax", false, "")
	assertURL(t, m, "http://files.example.com:8080/", false, "")

	// Ports field further constrains the URL rule port.
	assertURL(t, m, "http://portlim.example.com/api", false, "")

	// URL rules require scheme and path; they never match host-only checks.
	assertHost(t, m, "api.example.com", 80, false, "")
	assertHost(t, m, "example.com", 443, false, "")
}

func TestMatcherURLRuleRootPath(t *testing.T) {
	m := mustCompile(t, domain.ScopeRule{ID: "u", Type: domain.ScopeURL, Value: "https://root.example.com/"})
	assertURL(t, m, "https://root.example.com/", true, "u")
	assertURL(t, m, "https://root.example.com/anything", true, "u")
	assertURL(t, m, "https://root.example.com", true, "u")

	m2 := mustCompile(t, domain.ScopeRule{ID: "u", Type: domain.ScopeURL, Value: "https://root.example.com:443"})
	assertURL(t, m2, "https://root.example.com/x", true, "u")
	assertURL(t, m2, "https://root.example.com:8443/x", false, "")
}

func TestMatcherIPAndCIDRRules(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "i1", Type: domain.ScopeIP, Value: "10.1.2.3", Ports: "443"},
		domain.ScopeRule{ID: "c1", Type: domain.ScopeCIDR, Value: "10.1.0.0/16", Ports: "8080"},
		domain.ScopeRule{ID: "c2", Type: domain.ScopeCIDR, Value: "2001:db8::/32"},
	)

	assertURL(t, m, "https://10.1.2.3/", true, "i1")
	assertURL(t, m, "http://10.1.2.3:8080/", true, "c1")
	assertURL(t, m, "http://10.1.2.3/", false, "")
	assertURL(t, m, "http://10.1.4.4:8080/", true, "c1")
	assertURL(t, m, "http://10.1.4.4:80/", false, "")
	assertURL(t, m, "http://10.2.0.1:8080/", false, "")
	assertURL(t, m, "https://[2001:db8::1]:443/", true, "c2")
	assertURL(t, m, "https://[2001:db9::1]:443/", false, "")

	assertHost(t, m, "10.1.2.3", 443, true, "i1")
	assertHost(t, m, "10.1.2.3", 80, false, "")
	assertHost(t, m, "10.1.4.4", 8080, true, "c1")
	assertHost(t, m, "2001:db8::1", 443, true, "c2")
	assertHost(t, m, "[2001:db8::1]", 443, true, "c2")
}

func TestMatcherPortRuleIsGlobalConstraint(t *testing.T) {
	// Port rules do not authorize a host on their own; they constrain the
	// port of any target that is authorized by another allow rule.
	m := mustCompile(t,
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"},
		domain.ScopeRule{ID: "p1", Type: domain.ScopePort, Value: "443"},
		domain.ScopeRule{ID: "p2", Type: domain.ScopePort, Value: "8443"},
	)

	assertURL(t, m, "https://example.com/", true, "d1")
	assertURL(t, m, "https://example.com:8443/", true, "d1")
	assertURL(t, m, "http://example.com/", false, "")
	assertURL(t, m, "https://example.com:9443/", false, "")
	assertHost(t, m, "example.com", 443, true, "d1")
	assertHost(t, m, "example.com", 8443, true, "d1")
	assertHost(t, m, "example.com", 80, false, "")

	// A port rule alone allows no host.
	onlyPort := mustCompile(t, domain.ScopeRule{ID: "p1", Type: domain.ScopePort, Value: "4435"})
	assertURL(t, onlyPort, "https://example.com/", false, "")
	assertURL(t, onlyPort, "https://example.com:4435/", false, "")
	assertHost(t, onlyPort, "example.com", 4435, false, "")

	// A host rule's own Ports constraint must also be satisfied.
	mismatch := mustCompile(t,
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com", Ports: "80"},
		domain.ScopeRule{ID: "p1", Type: domain.ScopePort, Value: "443"},
	)
	assertURL(t, mismatch, "http://example.com/", false, "")
	assertURL(t, mismatch, "https://example.com/", false, "")
}

func TestMatcherExcludeRules(t *testing.T) {
	t.Run("domain exclude matches exact and subdomains", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "a1", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "secret.example.com"},
		)
		assertURL(t, m, "http://example.com/", true, "a1")
		assertURL(t, m, "http://secret.example.com/", false, "e1")
		assertURL(t, m, "http://a.secret.example.com/", false, "e1")
		assertURL(t, m, "http://secret.example.com.evil.com/", false, "")
		assertHost(t, m, "secret.example.com", 80, false, "e1")
		assertHost(t, m, "example.com", 80, true, "a1")
	})

	t.Run("wildcard exclude matches subdomains only", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "a1", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "*.internal.example.com"},
		)
		assertURL(t, m, "http://a.internal.example.com/", false, "e1")
		assertURL(t, m, "http://a.b.internal.example.com/", false, "e1")
		assertURL(t, m, "http://internal.example.com/", true, "a1")
	})

	t.Run("ip and cidr excludes", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "a1", Type: domain.ScopeCIDR, Value: "10.0.0.0/8"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "10.1.2.3"},
			domain.ScopeRule{ID: "e2", Type: domain.ScopeExclude, Value: "10.9.0.0/16"},
		)
		assertURL(t, m, "http://10.1.2.3/", false, "e1")
		assertURL(t, m, "http://10.9.1.1/", false, "e2")
		assertURL(t, m, "http://10.2.2.2/", true, "a1")
		assertHost(t, m, "10.1.2.3", 80, false, "e1")
		assertHost(t, m, "10.9.1.1", 80, false, "e2")
		assertHost(t, m, "10.2.2.2", 80, true, "a1")
	})

	t.Run("url exclude matches scheme host port and path prefix", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "http://example.com/admin"},
		)
		assertURL(t, m, "http://example.com/", true, "d1")
		assertURL(t, m, "http://example.com/public", true, "d1")
		assertURL(t, m, "http://example.com/admin", false, "e1")
		assertURL(t, m, "http://example.com/admin/users", false, "e1")
		assertURL(t, m, "http://example.com/administrator", true, "d1")
		assertURL(t, m, "https://example.com/admin", true, "d1")
		// URL excludes deny host checks when host and port match (scheme and
		// path are ignored in the exclusion's favor).
		assertHost(t, m, "example.com", 80, false, "e1")
		assertHost(t, m, "example.com", 443, true, "d1")
	})

	t.Run("url exclude host checks with empty path", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "https://admin.example.com"},
		)
		assertURL(t, m, "https://admin.example.com/", false, "e1")
		assertURL(t, m, "http://admin.example.com/", true, "d1")
		assertHost(t, m, "admin.example.com", 443, false, "e1")
		assertHost(t, m, "admin.example.com", 80, true, "d1")
		assertHost(t, m, "example.com", 443, true, "d1")
	})

	t.Run("url exclude host checks with path scope", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "https://admin.example.com/admin"},
		)
		assertURL(t, m, "https://admin.example.com/admin", false, "e1")
		assertURL(t, m, "https://admin.example.com/public", true, "d1")
		// Host checks conservatively deny on host+port even when the URL
		// exclude only scopes a path.
		assertHost(t, m, "admin.example.com", 443, false, "e1")
		assertHost(t, m, "admin.example.com", 80, true, "d1")
		assertHost(t, m, "other.example.com", 443, true, "d1")
	})

	t.Run("exclude with Ports only blocks those ports", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "a1", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "example.com", Ports: "443"},
		)
		assertURL(t, m, "http://example.com/", true, "a1")
		assertURL(t, m, "https://example.com/", false, "e1")
		assertHost(t, m, "example.com", 80, true, "a1")
		assertHost(t, m, "example.com", 443, false, "e1")
	})

	t.Run("exclude wins over a specific allow rule", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "a1", Type: domain.ScopeURL, Value: "http://example.com/admin"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "example.com"},
		)
		assertURL(t, m, "http://example.com/admin", false, "e1")
		assertURL(t, m, "http://example.com/", false, "e1")
	})
}

func TestMatcherURLPathTraversal(t *testing.T) {
	t.Run("dot segments cannot bypass exclude boundary", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "http://target.test/api"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "http://target.test/admin"},
		)
		assertURL(t, m, "http://target.test/api", true, "u1")
		assertURL(t, m, "http://target.test/api/v1", true, "u1")
		assertURL(t, m, "http://target.test/apix", false, "")
		assertURL(t, m, "http://target.test/api/../admin", false, "e1")
		assertURL(t, m, "http://target.test/api/%2e%2e%2fadmin", false, "e1")
		assertURL(t, m, "http://target.test/api/%2E%2E/admin", false, "e1")
		assertURL(t, m, "http://target.test/api/../admin/users", false, "e1")
		assertURL(t, m, "http://target.test/api/./sub", true, "u1")
		// Dot segments that normalize back under the allowed prefix still match.
		assertURL(t, m, "http://target.test/admin/../api", true, "u1")
	})

	t.Run("dot segments cannot escape url allow prefix", func(t *testing.T) {
		m := mustCompile(t, domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "http://target.test/api"})
		assertURL(t, m, "http://target.test/api", true, "u1")
		assertURL(t, m, "http://target.test/api/sub/../v1", true, "u1")
		assertURL(t, m, "http://target.test/api/../admin", false, "")
		assertURL(t, m, "http://target.test/api/%2e%2e%2fadmin", false, "")
		assertURL(t, m, "http://target.test/api/%2E%2E/admin", false, "")
		assertURL(t, m, "http://target.test/api/../admin/users", false, "")
		assertURL(t, m, "http://target.test/api/..", false, "")
	})

	t.Run("url rule and exclude values are normalized", func(t *testing.T) {
		m := mustCompile(t, domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "http://target.test/api/../admin"})
		assertURL(t, m, "http://target.test/admin", true, "u1")
		assertURL(t, m, "http://target.test/api", false, "")

		m2 := mustCompile(t,
			domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "target.test"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "http://target.test/public/../admin"},
		)
		assertURL(t, m2, "http://target.test/public", true, "d1")
		assertURL(t, m2, "http://target.test/admin", false, "e1")
		assertURL(t, m2, "http://target.test/admin/x", false, "e1")
		assertURL(t, m2, "http://target.test/admin/%2e%2e/public", true, "d1")
	})

	t.Run("trailing slash boundary preserved after normalization", func(t *testing.T) {
		m := mustCompile(t, domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "https://target.test/api/"})
		assertURL(t, m, "https://target.test/api/", true, "u1")
		assertURL(t, m, "https://target.test/api/x", true, "u1")
		assertURL(t, m, "https://target.test/api", false, "")
		assertURL(t, m, "https://target.test/api/../other", false, "")
		assertURL(t, m, "https://target.test/api/./", true, "u1")
	})

	t.Run("terminal parent dot segment cannot bypass trailing slash exclude", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "target.test"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "http://target.test/admin/"},
		)
		assertURL(t, m, "http://target.test/admin/", false, "e1")
		assertURL(t, m, "http://target.test/admin/x", false, "e1")
		assertURL(t, m, "http://target.test/admin/x/..", false, "e1")
		assertURL(t, m, "http://target.test/admin/x/%2e%2e", false, "e1")
		assertURL(t, m, "http://target.test/admin/x/%2E%2E", false, "e1")
		assertURL(t, m, "http://target.test/admin/y/../admin/x/..", false, "e1")
		// Paths that are not under the /admin/ prefix remain allowed.
		assertURL(t, m, "http://target.test/admin", true, "d1")
		assertURL(t, m, "http://target.test/adminish", true, "d1")
		assertURL(t, m, "http://target.test/public", true, "d1")
	})

	t.Run("trailing slash exclude wins over broader path allow after dot resolution", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "http://target.test/admin"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "http://target.test/admin/"},
		)
		assertURL(t, m, "http://target.test/admin", true, "u1")
		assertURL(t, m, "http://target.test/admin/", false, "e1")
		assertURL(t, m, "http://target.test/admin/x", false, "e1")
		assertURL(t, m, "http://target.test/admin/x/..", false, "e1")
		assertURL(t, m, "http://target.test/admin/x/%2e%2e", false, "e1")
		assertURL(t, m, "http://target.test/admin/.", false, "e1")
		assertURL(t, m, "http://target.test/other", false, "")
	})

	t.Run("terminal current dot segment cannot bypass trailing slash exclude", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "target.test"},
			domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "http://target.test/anthro/"},
		)
		assertURL(t, m, "http://target.test/anthro/", false, "e1")
		assertURL(t, m, "http://target.test/anthro/.", false, "e1")
		assertURL(t, m, "http://target.test/anthro/%2e", false, "e1")
		assertURL(t, m, "http://target.test/anthro/%2E", false, "e1")
		assertURL(t, m, "http://target.test/anthro", true, "d1")
		assertURL(t, m, "http://target.test/anthrox", true, "d1")
		assertURL(t, m, "http://target.test/other", true, "d1")
	})

	t.Run("terminal dot segment matches narrower trailing slash allow", func(t *testing.T) {
		m := mustCompile(t, domain.ScopeRule{ID: "u1", Type: domain.ScopeURL, Value: "http://target.test/admin/"})
		assertURL(t, m, "http://target.test/admin/", true, "u1")
		assertURL(t, m, "http://target.test/admin/x", true, "u1")
		assertURL(t, m, "http://target.test/admin/x/..", true, "u1")
		assertURL(t, m, "http://target.test/admin/x/%2e%2e", true, "u1")
		assertURL(t, m, "http://target.test/admin/.", true, "u1")
		assertURL(t, m, "http://target.test/admin/%2e", true, "u1")
		// A path without the trailing slash is not under the /admin/ allow.
		assertURL(t, m, "http://target.test/admin", false, "")
		assertURL(t, m, "http://target.test/public/x/..", false, "")
		assertURL(t, m, "http://target.test/public", false, "")
	})
}

func TestMatcherResultClassificationAndIPAllowRules(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "i1", Type: domain.ScopeIP, Value: "127.0.0.1"},
		domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "excluded.test"},
		domain.ScopeRule{ID: "p1", Type: domain.ScopePort, Value: "443"},
	)
	require.True(t, m.HasIPAllowRules())

	allowed := m.CheckHost("127.0.0.1", 443)
	require.True(t, allowed.Allowed)
	require.Equal(t, "ip", allowed.MatchedRuleKind)
	require.False(t, allowed.Excluded)
	require.False(t, allowed.PortDenied)

	excluded := m.CheckHost("excluded.test", 443)
	require.False(t, excluded.Allowed)
	require.True(t, excluded.Excluded)
	require.Equal(t, "domain", excluded.MatchedRuleKind)

	portDenied := m.CheckHost("127.0.0.1", 80)
	require.False(t, portDenied.Allowed)
	require.True(t, portDenied.PortDenied)
	require.Equal(t, "port", portDenied.MatchedRuleKind)

	noMatch := m.CheckHost("other.test", 443)
	require.False(t, noMatch.Allowed)
	require.False(t, noMatch.Excluded)
	require.False(t, noMatch.PortDenied)
	require.Empty(t, noMatch.MatchedRuleKind)

	hostOnly := mustCompile(t, domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"})
	require.False(t, hostOnly.HasIPAllowRules())
	cidrOnly := mustCompile(t, domain.ScopeRule{ID: "c1", Type: domain.ScopeCIDR, Value: "127.0.0.0/8"})
	require.True(t, cidrOnly.HasIPAllowRules())
}

func TestMatcherInvalidTargetsDenied(t *testing.T) {
	m := mustCompile(t, domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"})

	for _, raw := range []string{"", "not-a-url", "ftp://example.com/", "http://example.com:99999/"} {
		res := m.CheckURL(raw)
		require.False(t, res.Allowed, raw)
		require.Empty(t, res.MatchedRuleID, raw)
		require.NotEmpty(t, res.Reason, raw)
	}

	for _, tc := range []struct {
		host string
		port int
	}{
		{"", 80},
		{"example.com", 0},
		{"example.com", 70000},
		{"bad host", 80},
		{"example.com/path", 80},
	} {
		res := m.CheckHost(tc.host, tc.port)
		require.False(t, res.Allowed, "%q:%d", tc.host, tc.port)
		require.Empty(t, res.MatchedRuleID, "%q:%d", tc.host, tc.port)
		require.NotEmpty(t, res.Reason, "%q:%d", tc.host, tc.port)
	}
}

func TestMatcherResultReasons(t *testing.T) {
	m := mustCompile(t,
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com", Ports: "443"},
		domain.ScopeRule{ID: "p1", Type: domain.ScopePort, Value: "443"},
	)
	allowed := assertURL(t, m, "https://example.com:443/", true, "d1")
	require.Contains(t, allowed.Reason, "d1")

	noMatch := assertURL(t, m, "https://other.com/", false, "")
	require.Contains(t, noMatch.Reason, "no matching allow rule")

	portDenied := assertURL(t, m, "http://example.com/", false, "")
	require.Contains(t, portDenied.Reason, "port")

	m2 := mustCompile(t,
		domain.ScopeRule{ID: "d1", Type: domain.ScopeDomain, Value: "example.com"},
		domain.ScopeRule{ID: "e1", Type: domain.ScopeExclude, Value: "secret.example.com"},
	)
	excluded := assertURL(t, m2, "http://secret.example.com/", false, "e1")
	require.Contains(t, excluded.Reason, "e1")
}

func TestCheckHostAnyPort(t *testing.T) {
	t.Run("empty matcher fails closed", func(t *testing.T) {
		m := mustCompile(t)
		res := m.CheckHostAnyPort("example.com")
		require.False(t, res.Allowed)
		require.NotEmpty(t, res.Reason)
	})
	t.Run("nil matcher fails closed", func(t *testing.T) {
		var m *scope.Matcher
		res := m.CheckHostAnyPort("example.com")
		require.False(t, res.Allowed)
	})
	t.Run("domain and wildcard allow ignore ports", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "r-domain", Type: domain.ScopeDomain, Value: "example.com", Ports: "80"},
			domain.ScopeRule{ID: "r-wild", Type: domain.ScopeWildcard, Value: "*.example.com"},
		)
		for _, host := range []string{"example.com", "a.example.com"} {
			res := m.CheckHostAnyPort(host)
			require.True(t, res.Allowed, "host %q should be allowed any port", host)
		}
		require.False(t, m.CheckHostAnyPort("other.org").Allowed)
	})
	t.Run("ip and cidr allow match any port", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "r-ip", Type: domain.ScopeIP, Value: "203.0.113.10", Ports: "443"},
			domain.ScopeRule{ID: "r-cidr", Type: domain.ScopeCIDR, Value: "198.51.100.0/24"},
		)
		require.True(t, m.CheckHostAnyPort("203.0.113.10").Allowed)
		require.True(t, m.CheckHostAnyPort("198.51.100.77").Allowed)
		require.False(t, m.CheckHostAnyPort("192.0.2.1").Allowed)
	})
	t.Run("url allow rules never match", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "r-url", Type: domain.ScopeURL, Value: "https://example.com/app"},
		)
		require.False(t, m.CheckHostAnyPort("example.com").Allowed)
	})
	t.Run("exclude wins regardless of ports", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "r-allow", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "r-ex", Type: domain.ScopeExclude, Value: "secret.example.com"},
		)
		res := m.CheckHostAnyPort("secret.example.com")
		require.False(t, res.Allowed)
		require.True(t, res.Excluded)
		require.Equal(t, "r-ex", res.MatchedRuleID)
	})
	t.Run("url exclude matches by host regardless of port or path", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "r-allow", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "r-url-ex", Type: domain.ScopeExclude, Value: "http://blocked.example.com:8080/admin"},
		)
		res := m.CheckHostAnyPort("blocked.example.com")
		require.False(t, res.Allowed)
		require.True(t, res.Excluded)
		require.Equal(t, "r-url-ex", res.MatchedRuleID)
		// Same host under the allowed domain is otherwise allowed; use a
		// separate exclude to confirm other hosts remain allowed.
		m2 := mustCompile(t,
			domain.ScopeRule{ID: "r-allow", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "r-url-ex", Type: domain.ScopeExclude, Value: "http://blocked.example.com:8080/admin"},
		)
		require.True(t, m2.CheckHostAnyPort("ok.example.com").Allowed)
	})
	t.Run("exclude domain with ports still excludes any port", func(t *testing.T) {
		m := mustCompile(t,
			domain.ScopeRule{ID: "r-allow", Type: domain.ScopeDomain, Value: "example.com"},
			domain.ScopeRule{ID: "r-ex", Type: domain.ScopeExclude, Value: "nope.example.com", Ports: "80"},
		)
		require.False(t, m.CheckHostAnyPort("nope.example.com").Allowed)
	})
	t.Run("invalid host denied", func(t *testing.T) {
		m := mustCompile(t, domain.ScopeRule{ID: "r", Type: domain.ScopeDomain, Value: "example.com"})
		require.False(t, m.CheckHostAnyPort("bad host/x").Allowed)
	})
}
