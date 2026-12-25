package toolexec

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
)

func TestParseReconPassiveFixtures(t *testing.T) {
	t.Run("subfinder", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserSubfinder, readTestFixture(t, "recon/subfinder.jsonl"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		require.True(t, json.Valid([]byte(out)))
		var parsed subfinderParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserSubfinder, parsed.Parser)
		require.False(t, parsed.Truncated)
		require.Equal(t, []subfinderHostResult{
			{Host: "api.example.com", Source: "crtsh"},
			{Host: "www.example.com", Source: "hackertarget"},
			{Host: "sub.example.com", Source: "crtsh"},
		}, parsed.Hosts)
		// The malformed line and the unsafe host were dropped.
		require.NotContains(t, out, "evil")
	})

	t.Run("dnsx", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserDNSX, readTestFixture(t, "recon/dnsx.jsonl"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed dnsxParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserDNSX, parsed.Parser)
		require.False(t, parsed.Truncated)
		require.Len(t, parsed.Records, 7)
		byKey := map[string]dnsxRecordResult{}
		for _, r := range parsed.Records {
			byKey[r.Domain+"|"+r.Type+"|"+r.Value] = r
		}
		require.Contains(t, byKey, "api.example.com|A|203.0.113.10")
		require.Contains(t, byKey, "api.example.com|AAAA|2001:db8::10")
		require.Contains(t, byKey, "api.example.com|CNAME|api.example.com.cdn.net")
		require.Contains(t, byKey, "api.example.com|MX|mail.example.com")
		require.Contains(t, byKey, "www.example.com|A|203.0.113.11")
		require.Contains(t, byKey, "www.example.com|TXT|v=spf1 -all")
		require.Contains(t, byKey, "www.example.com|NS|ns1.example.com")
	})

	t.Run("httpx", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserHTTPX, readTestFixture(t, "recon/httpx.jsonl"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed httpxParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserHTTPX, parsed.Parser)
		require.Len(t, parsed.Results, 2)
		require.Equal(t, httpxResult{
			URL: "https://app.example.com/", Status: 200, Title: "Example App",
			Tech: []string{"nginx", "React"}, TLS: true, Redirect: "",
		}, parsed.Results[0])
		require.Equal(t, httpxResult{
			URL: "http://www.example.com/", Status: 301, Title: "",
			Tech: []string{"Apache"}, TLS: false, Redirect: "https://www.example.com/",
		}, parsed.Results[1])
	})

	t.Run("katana", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserKatana, readTestFixture(t, "recon/katana.jsonl"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed katanaParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserKatana, parsed.Parser)
		require.Equal(t, []string{
			"https://app.example.com/",
			"https://app.example.com/admin",
			"https://out.example.net/x",
			"http://127.0.0.1:1/",
		}, parsed.Endpoints)
		require.False(t, parsed.Truncated)
	})

	t.Run("gau", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserGAU, readTestFixture(t, "recon/gau.jsonl"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed gauParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserGAU, parsed.Parser)
		require.Equal(t, []gauURLResult{
			{URL: "https://app.example.com/api/v1/users", Source: "wayback"},
			{URL: "https://out.example.net/secret", Source: "wayback"},
		}, parsed.URLs)
	})
}

func TestParseReconPassiveMalformedOversizeAndRedaction(t *testing.T) {
	parsers := []string{reconParserSubfinder, reconParserDNSX, reconParserHTTPX, reconParserKatana, reconParserGAU}
	for _, name := range parsers {
		out, ok := ParseToolOutput(name, []byte("not json at all\n{broken\n\n"), parsedOutputDefaultMaxBytes)
		require.False(t, ok, "%s must fall back on malformed input", name)
		require.Empty(t, out)
		_, ok = ParseToolOutput(name, nil, parsedOutputDefaultMaxBytes)
		require.False(t, ok, "%s empty input", name)
	}

	// Bounds: 2001 distinct subfinder hosts truncate at 2000.
	var b strings.Builder
	for i := 0; i < 2001; i++ {
		fmt.Fprintf(&b, "{\"host\":\"h%d.example.com\",\"source\":\"crtsh\"}\n", i)
	}
	out, ok := ParseToolOutput(reconParserSubfinder, []byte(b.String()), 1<<20)
	require.True(t, ok)
	var sub subfinderParserOutput
	require.NoError(t, json.Unmarshal([]byte(out), &sub))
	require.True(t, sub.Truncated)
	require.Len(t, sub.Hosts, reconMaxSubfinderHosts)

	// Bounds: 501 httpx results truncate at 500.
	b.Reset()
	for i := 0; i < 501; i++ {
		fmt.Fprintf(&b, "{\"url\":\"https://h%d.example.com/\",\"status_code\":200}\n", i)
	}
	out, ok = ParseToolOutput(reconParserHTTPX, []byte(b.String()), 1<<20)
	require.True(t, ok)
	var hx httpxParserOutput
	require.NoError(t, json.Unmarshal([]byte(out), &hx))
	require.True(t, hx.Truncated)
	require.Len(t, hx.Results, reconMaxHTTPXResults)

	// Control chars and HTML-ish text are sanitized; secret-like values are
	// redacted from parsed output.
	input := "{\"url\":\"https://app.example.com/\",\"status_code\":200,\"title\":\"<script>alert(1)</script>\\u0000token=sk-live-abcdef123456 AKIAABCDEFGHIJKLMNOP\"}\n"
	out, ok = ParseToolOutput(reconParserHTTPX, []byte(input), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.NotContains(t, out, "sk-live-abcdef123456")
	require.NotContains(t, out, "AKIAABCDEFGHIJKLMNOP")
	require.NotContains(t, out, "\x00")
	require.NotContains(t, out, "<script>")
}

func TestParseReconPassiveFuzzSeedsNoPanic(t *testing.T) {
	seeds := [][]byte{
		[]byte(""),
		[]byte("{}\n"),
		[]byte("null\n"),
		[]byte("[]\n"),
		[]byte("{\"host\":{\"nested\":1}}\n"),
		[]byte("{\"url\":123,\"tech\":\"not-array\"}\n"),
		[]byte("{\"host\":\"example.com\",\"a\":[1,2,3]}\n"),
		[]byte(strings.Repeat("x", 4096)),
		[]byte("{\"endpoint\":\"\"}\n{\"request\":null}\n"),
		{0xff, 0xfe, 0x00, 0x7b, 0x7d},
	}
	parsers := []string{reconParserSubfinder, reconParserDNSX, reconParserHTTPX, reconParserKatana, reconParserGAU}
	for _, name := range parsers {
		for i, seed := range seeds {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("parser %s panicked on seed %d: %v", name, i, r)
					}
				}()
				out, ok := ParseToolOutput(name, seed, parsedOutputDefaultMaxBytes)
				if ok {
					require.True(t, json.Valid([]byte(out)), "parser %s seed %d produced invalid JSON: %s", name, i, out)
				}
			}()
		}
	}
}

func TestReconFilterScopeURLs(t *testing.T) {
	matcher, err := scope.Compile([]domain.ScopeRule{
		{ID: "allow-domain", Type: domain.ScopeDomain, Value: "app.example.com"},
	})
	require.NoError(t, err)

	katanaOutput := `{"parser":"katana-jsonl","endpoints":["https://app.example.com/","https://out.example.net/x","https://app.example.com/admin"],"truncated":false}`
	filtered := filterScopeURLs("katana", matcher, katanaOutput)
	var k map[string]any
	require.NoError(t, json.Unmarshal([]byte(filtered), &k))
	require.Equal(t, []any{"https://app.example.com/", "https://app.example.com/admin"}, k["endpoints"])
	require.Equal(t, float64(1), k["filtered_out"])

	gauOutput := `{"parser":"gau-jsonl","urls":[{"url":"https://app.example.com/a","source":"wayback"},{"url":"https://out.example.net/b","source":"wayback"}],"truncated":false}`
	filtered = filterScopeURLs("gau", matcher, gauOutput)
	var g map[string]any
	require.NoError(t, json.Unmarshal([]byte(filtered), &g))
	require.Len(t, g["urls"].([]any), 1)
	require.Equal(t, float64(1), g["filtered_out"])

	// Nil matcher and non-JSON passthrough.
	require.Equal(t, katanaOutput, filterScopeURLs("katana", nil, katanaOutput))
	require.Equal(t, "plain text", filterScopeURLs("katana", matcher, "plain text"))
}
