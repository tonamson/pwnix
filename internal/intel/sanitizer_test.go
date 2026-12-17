package intel

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func scopeRule(typ domain.ScopeRuleType, value string) domain.ScopeRule {
	return domain.ScopeRule{Type: typ, Value: value}
}

func TestSanitizeQueryStripsTargetEmailsURLsCredentials(t *testing.T) {
	eng := domain.Engagement{Name: "Acme Engagement", Client: "Acme Corp", AuthorizedBy: "Tester"}
	rules := []domain.ScopeRule{
		scopeRule(domain.ScopeDomain, "example.com"),
		scopeRule(domain.ScopeCIDR, "10.10.0.0/24"),
	}
	query := "CVE-2024-1234 apache 2.4.49 exploit https://target.example.com foo@example.com password=abc"

	sanitized, kinds, err := SanitizeQuery(query, eng, rules, nil)
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-1234 apache 2.4.49 exploit", sanitized)
	require.NotContains(t, sanitized, "target")
	require.NotContains(t, sanitized, "example")
	require.NotContains(t, sanitized, "foo@")
	require.NotContains(t, sanitized, "http")
	require.NotContains(t, sanitized, "password")
	require.NotContains(t, sanitized, "abc")
	require.Contains(t, sanitized, "CVE-2024-1234")
	require.Contains(t, sanitized, "apache")
	require.Contains(t, sanitized, "2.4.49")
	require.Equal(t, []string{"credential", "email", "target", "url"}, kinds)

	// Deterministic across repeated calls.
	sanitized2, kinds2, err := SanitizeQuery(query, eng, rules, nil)
	require.NoError(t, err)
	require.Equal(t, sanitized, sanitized2)
	require.Equal(t, kinds, kinds2)
}

func TestSanitizeQueryWildcardIPCIDRAndURLScope(t *testing.T) {
	eng := domain.Engagement{ID: "eng-1"}
	rules := []domain.ScopeRule{
		scopeRule(domain.ScopeWildcard, "*.example.com"),
		scopeRule(domain.ScopeIP, "10.10.0.5"),
		scopeRule(domain.ScopeCIDR, "192.168.1.0/24"),
		scopeRule(domain.ScopeURL, "https://app.target.test/login"),
		scopeRule(domain.ScopeDomain, "internal.local"),
	}
	query := "CVE-2025-9999 api.example.com example.com 10.10.0.5 192.168.1.7 10.10.0.0/24 app.target.test internal.local nginx 1.24.0"

	sanitized, kinds, err := SanitizeQuery(query, eng, rules, nil)
	require.NoError(t, err)
	require.Equal(t, "CVE-2025-9999 nginx 1.24.0", sanitized)
	require.Contains(t, kinds, "hostname")
	require.Contains(t, kinds, "ip")
	require.Contains(t, kinds, "target")
	require.NotContains(t, sanitized, "example.com")
	require.NotContains(t, sanitized, "10.10.0")
	require.NotContains(t, sanitized, "192.168.1")
	require.NotContains(t, sanitized, "internal.local")
	require.NotContains(t, sanitized, "app.target.test")
}

func TestSanitizeQueryExtraSecretsTokensAndTargetPhrases(t *testing.T) {
	eng := domain.Engagement{Name: "Acme Rocket", Client: "Acme Client", AuthorizedBy: "Jane Doe"}
	rules := []domain.ScopeRule{scopeRule(domain.ScopeDomain, "example.com")}
	query := "Acme Rocket Acme Client Jane Doe CVE-2024-0001 2.4.49 my-secret-phrase " +
		"sk-abc123456789 ghp_abcdefghijklmnopqrstuvwxyz github_pat_abcdefghijklmnop AKIAABCDEFGHIJKLMNOP " +
		"password=hunter2 Authorization: Bearer tok.abc.def Cookie: session=xyz; other=1"

	sanitized, kinds, err := SanitizeQuery(query, eng, rules, []string{"my-secret-phrase"})
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-0001 2.4.49", sanitized)
	require.Contains(t, kinds, "secret")
	require.Contains(t, kinds, "credential")
	require.Contains(t, kinds, "target")
	require.NotContains(t, sanitized, "Acme")
	require.NotContains(t, sanitized, "Jane")
	require.NotContains(t, sanitized, "hunter2")
	require.NotContains(t, sanitized, "sk-")
	require.NotContains(t, sanitized, "ghp_")
	require.NotContains(t, sanitized, "github_pat_")
	require.NotContains(t, sanitized, "AKIA")
	require.NotContains(t, sanitized, "Authorization")
	require.NotContains(t, sanitized, "Bearer")
}

func TestSanitizeQueryGenericEmailsURLsDomainsIPs(t *testing.T) {
	eng := domain.Engagement{ID: "eng-generic"}
	query := "apache 2.4.49 CVE-2024-1234 exploit https://evil.test/a?token=x user@example.com admin.example.org 203.0.113.9"

	sanitized, kinds, err := SanitizeQuery(query, eng, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "apache 2.4.49 CVE-2024-1234 exploit", sanitized)
	require.Equal(t, []string{"email", "hostname", "ip", "url"}, kinds)
}

func TestSanitizeQueryPreservesCVEsProductsVersions(t *testing.T) {
	eng := domain.Engagement{}
	query := "CVE-2024-1234 CVE-2023-12345 cve-2021-44228 nginx 1.24.0 OpenSSL 3.0.7 log4j 2.17.1 apache-2.4.49"
	sanitized, kinds, err := SanitizeQuery(query, eng, nil, nil)
	require.NoError(t, err)
	require.Equal(t, query, sanitized)
	require.Empty(t, kinds)
}

func TestSanitizeQueryEmptyResultErrors(t *testing.T) {
	eng := domain.Engagement{Name: "Acme Engagement"}
	rules := []domain.ScopeRule{scopeRule(domain.ScopeDomain, "example.com")}

	for _, q := range []string{"", "   ", "https://target.example.com", "foo@example.com password=abc", "target.example.com"} {
		sanitized, _, err := SanitizeQuery(q, eng, rules, nil)
		require.Error(t, err, "query %q", q)
		require.True(t, errors.Is(err, ErrEmptyQuery), "query %q: %v", q, err)
		require.Empty(t, sanitized)
	}

	sanitized, kinds, err := SanitizeQuery("https://target.example.com foo@example.com", eng, rules, nil)
	require.ErrorIs(t, err, ErrEmptyQuery)
	require.Empty(t, sanitized)
	require.Contains(t, kinds, "url")
	require.Contains(t, kinds, "email")
	require.Contains(t, kinds, "target")
}

func TestRedactSecretsBuiltInPatterns(t *testing.T) {
	known := "known-secret-xyz"
	input := "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456 sk-live-abcdef123456 " +
		"ghp_abcdefghijklmnopqrstuvwxyz github_pat_abcdefghijklmnop AKIAABCDEFGHIJKLMNOP " +
		"password=hunter2 password: \"two words\" token=abc123 secret=s3cr3t " +
		"Authorization: Basic dXNlcjpwYXNz Cookie: session=abcdef; other=1 " +
		"email admin@example.com known-secret-xyz CVE-2024-1234 2.4.49"

	out := RedactSecrets(input, []string{known})
	for _, secret := range []string{
		"eyJhbGciOiJIUzI1NiJ9", "sk-live-abcdef123456", "ghp_abcdefghijklmnopqrstuvwxyz",
		"github_pat_abcdefghijklmnop", "AKIAABCDEFGHIJKLMNOP", "hunter2", "two words",
		"abc123", "s3cr3t", "dXNlcjpwYXNz", "session=abcdef", "admin@example.com", known,
	} {
		require.NotContains(t, out, secret)
	}
	require.Contains(t, out, "[REDACTED]")
	require.Contains(t, out, "CVE-2024-1234")
	require.Contains(t, out, "2.4.49")

	quoted := `{"password":"json-one"} "api_key":"json-two" ` +
		`"Authorization":"Basic dXNlcjpwYXNz" cookie=sessionid cookies=choc`
	outQuoted := RedactSecrets(quoted, nil)
	for _, secret := range []string{"json-one", "json-two", "dXNlcjpwYXNz", "sessionid", "choc"} {
		require.NotContains(t, outQuoted, secret)
	}
	require.Contains(t, outQuoted, "[REDACTED]")
}

func TestSanitizeQueryEmbeddedAndEncodedTargetIdentifiers(t *testing.T) {
	eng := domain.Engagement{ID: "eng-embedded"}
	rules := []domain.ScopeRule{
		scopeRule(domain.ScopeDomain, "example.com"),
		scopeRule(domain.ScopeWildcard, "*.wild.example"),
		scopeRule(domain.ScopeIP, "2001:db8::1"),
		scopeRule(domain.ScopeCIDR, "10.10.0.0/24"),
	}
	wantQuery := "CVE-2024-1234 apache 2.4.49"
	targetVariants := []string{
		"site:target.example.com",
		"host=target.example.com",
		"domain=target.example.com",
		"url=target.example.com",
		"url=https://target.example.com/x",
		"//target.example.com",
		"/target.example.com",
		"target.example.com:",
		"target.example.com:8443",
		"target.example.com/path",
		"target%2Eexample%2Ecom",
		"target%252Eexample%252Ecom",
		"https%3A%2F%2Ftarget.example.com%2Fpath",
		"foo%40target.example.com",
		"api.wild.example",
		"*.wild.example",
		"[2001:db8::1]:8080",
		"2001:db8::1",
		"10.10.0.5",
		"0x0a.0x0a.0x0.0x5",
		"012.012.0.5",
		"10.10.5",
		"host=10.10.0.5",
		"site:target.example.com,",
	}
	for _, variant := range targetVariants {
		query := variant + " " + wantQuery
		sanitized, kinds, err := SanitizeQuery(query, eng, rules, nil)
		require.NoError(t, err, "variant %q", variant)
		require.Equal(t, wantQuery, sanitized, "variant %q", variant)
		require.Contains(t, kinds, "target", "variant %q kinds %v", variant, kinds)
	}
	ipVariants := []string{
		"0x7f.0.0.1",
		"0177.0.0.1",
		"127.1",
		"2130706433",
		"0x7f000001",
		"169.254.169.254",
		"2852039166",
		"127.0.0.1:8080",
		"[::1]:8080",
	}
	for _, variant := range ipVariants {
		query := variant + " " + wantQuery
		sanitized, kinds, err := SanitizeQuery(query, eng, rules, nil)
		require.NoError(t, err, "variant %q", variant)
		require.Equal(t, wantQuery, sanitized, "variant %q", variant)
		require.Contains(t, kinds, "ip", "variant %q kinds %v", variant, kinds)
	}
}

func TestSanitizeQueryQuotedJSONAndCookieKV(t *testing.T) {
	eng := domain.Engagement{}
	query := `CVE-2024-1234 apache 2.4.49 {"password":"x-one"} "api_key":"x-two" ` +
		`"Authorization":"Basic dXNlcjpwYXNz" cookie=sessionid cookies=choc apikey: "quoted two"`
	sanitized, kinds, err := SanitizeQuery(query, eng, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-1234 apache 2.4.49", sanitized)
	require.Contains(t, kinds, "credential")
	for _, leaked := range []string{"x-one", "x-two", "dXNlcjpwYXNz", "sessionid", "choc", "quoted two"} {
		require.NotContains(t, sanitized, leaked)
	}
}

func TestSanitizeQueryPreservesDottedProductsAndVersions(t *testing.T) {
	eng := domain.Engagement{}
	query := "CVE-2024-1234 node.js vue.js next.js asp.net 1.2.rc 1.2.43 apache 2.4.49"
	sanitized, kinds, err := SanitizeQuery(query, eng, nil, nil)
	require.NoError(t, err)
	require.Equal(t, query, sanitized)
	require.Empty(t, kinds)

	// Unknown-TLD target scope domains are still stripped explicitly.
	rules := []domain.ScopeRule{scopeRule(domain.ScopeDomain, "target.corp-internal")}
	sanitized, kinds, err = SanitizeQuery("target.corp-internal CVE-2024-1234", eng, rules, nil)
	require.NoError(t, err)
	require.Equal(t, "CVE-2024-1234", sanitized)
	require.Contains(t, kinds, "target")
	require.Contains(t, kinds, "hostname")

	// Generic URLs and emails are stripped regardless of TLD.
	sanitized, kinds, err = SanitizeQuery(
		"apache 2.4.49 https://foo.unknowntld/x user@foo.unknowntld", eng, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "apache 2.4.49", sanitized)
	require.Contains(t, kinds, "url")
	require.Contains(t, kinds, "email")
}

func TestRedactSecretsIdempotent(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"unquoted kv", "apache password=supersecret token=abc123 secret=s3cr3t"},
		{"quoted kv", `password: "two words" token: 'abc123'`},
		{"json quoted", `{"password":"json-one","api_key":"json-two"}`},
		{"json auth", `{"Authorization":"Basic dXNlcjpwYXNz"}`},
		{"json cookie", `{"cookie":"sessionid","cookies":"choc"}`},
		{"cookie header", "Cookie: session=abcdef; other=1"},
		{"set cookie", "Set-Cookie: sid=abc; Path=/; HttpOnly"},
		{"authorization basic", "Authorization: Basic dXNlcjpwYXNz"},
		{"authorization bearer", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"},
		{"tokens", "sk-live-abcdef123456 ghp_abcdefghijklmnopqrstuvwxyz AKIAABCDEFGHIJKLMNOP"},
		{"email", "admin@example.com CVE-2024-1234 2.4.49"},
		{"plain marker", "password=[REDACTED] token=[REDACTED]"},
		{"quoted marker", `password="[REDACTED]" {'token': '[REDACTED]'}`},
		{"encoded marker", "https://x/p?password=%5BREDACTED%5D&token=%5bREDACTED%5d"},
		{"encoded upper marker", "url=https%3A%2F%2Fx%2Fp%3Fpassword%3D%5BREDACTED%5D"},
		{"marker cookie auth", "Cookie: [REDACTED] Authorization: [REDACTED]"},
		{"double marker legacy", "password=[REDACTED]]"},
		{"json marker", `{"password":"[REDACTED]","token":"[REDACTED]"}`},
		{"mixed", `{"password":"json-one"} password=supersecret Cookie: a=b; c=d Authorization: Bearer abc.def.ghi CVE-2024-1234`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := RedactSecrets(tc.input, nil)
			second := RedactSecrets(first, nil)
			require.Equal(t, first, second, "first=%q second=%q", first, second)
			require.NotContains(t, first, "supersecret")
			if json.Valid([]byte(tc.input)) {
				require.True(t, json.Valid([]byte(first)), "JSON redaction must stay valid: %q", first)
			}
		})
	}

	require.Equal(t, `{"password":"[REDACTED]","api_key":"[REDACTED]"}`, RedactSecrets(`{"password":"json-one","api_key":"json-two"}`, nil))
	// Known secrets replace with the same marker and stay stable.
	knownFirst := RedactSecrets("token=known-secret-xyz and known-secret-xyz", []string{"known-secret-xyz"})
	require.NotContains(t, knownFirst, "known-secret-xyz")
	require.Equal(t, knownFirst, RedactSecrets(knownFirst, []string{"known-secret-xyz"}))
}

func TestSanitizeQueryIdempotent(t *testing.T) {
	eng := domain.Engagement{ID: "eng-1", Name: "Acme Engagement", Client: "Acme Corp"}
	rules := []domain.ScopeRule{
		scopeRule(domain.ScopeDomain, "example.com"),
		scopeRule(domain.ScopeCIDR, "10.10.0.0/24"),
	}
	queries := []string{
		"CVE-2024-1234 apache 2.4.49 exploit https://target.example.com foo@example.com password=abc",
		"apache 2.4.49 password=supersecret token=abc123 sk-live-abcdef123456",
		`{"password":"json-one"} apache 2.4.49`,
		"apache 2.4.49 password=[REDACTED] token=%5BREDACTED%5D",
		"apache 2.4.49 Cookie: session=abcdef; other=1 Authorization: Basic dXNlcjpwYXNz",
	}
	for _, q := range queries {
		first, _, err := SanitizeQuery(q, eng, rules, nil)
		require.NoError(t, err, q)
		second, _, err := SanitizeQuery(first, eng, rules, nil)
		require.NoError(t, err, first)
		require.Equal(t, first, second, "query %q", q)
	}
}

func TestSanitizeQueryDeterministicKindsOrderAndCase(t *testing.T) {
	eng := domain.Engagement{}
	query := "nginx https://A.Example.COM/Path Foo@Example.COM password=Secret 10.0.0.1"
	a, kindsA, err := SanitizeQuery(query, eng, []domain.ScopeRule{scopeRule(domain.ScopeDomain, "a.example.com")}, nil)
	require.NoError(t, err)
	require.Equal(t, "nginx", a)
	for i := 1; i < len(kindsA); i++ {
		require.Less(t, kindsA[i-1], kindsA[i], "kinds must be sorted unique")
	}
	b, kindsB, err := SanitizeQuery(query, eng, []domain.ScopeRule{scopeRule(domain.ScopeDomain, "a.example.com")}, nil)
	require.NoError(t, err)
	require.Equal(t, a, b)
	require.Equal(t, kindsA, kindsB)
	require.True(t, strings.Contains(strings.Join(kindsA, ","), "credential"))
}
