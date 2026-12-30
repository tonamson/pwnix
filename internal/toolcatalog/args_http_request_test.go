package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func buildHTTPReq(t *testing.T, args map[string]any) ([]string, error) {
	t.Helper()
	m, ok := Get("http_request")
	require.True(t, ok, "missing http_request manifest")
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	return m.BuildArgs(raw)
}

func TestHTTPRequestBuildArgs(t *testing.T) {
	argv, err := buildHTTPReq(t, map[string]any{
		"method": "POST",
		"url":    "https://lab.test/graphql",
		"headers": []any{
			"Authorization: Bearer tok",
			"Content-Type: application/json",
		},
		"body": `{"query":"{__typename}"}`,
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/pwnix-request",
		"-X", "POST", "-url", "https://lab.test/graphql",
		"-H", "Authorization: Bearer tok",
		"-H", "Content-Type: application/json",
		"-data", `{"query":"{__typename}"}`,
		"-max-bytes", "1048576",
	}, argv)
}

func TestGraphQLProbeBuildArgs(t *testing.T) {
	m, ok := Get("graphql_probe")
	require.True(t, ok, "missing graphql_probe manifest")
	raw, _ := json.Marshal(map[string]any{
		"url":     "https://lab.test/graphql",
		"headers": []any{"Authorization: Bearer tok"},
	})
	argv, err := m.BuildArgs(raw)
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/pwnix-request", argv[0])
	require.Contains(t, argv, "POST")
	require.Contains(t, argv, "https://lab.test/graphql")
	require.Contains(t, argv, "Authorization: Bearer tok")
	require.Contains(t, argv, "Content-Type: application/json")
	// the introspection body must be present as a single -data argument
	foundIntrospect := false
	for _, a := range argv {
		if strings.Contains(a, "IntrospectionQuery") && strings.Contains(a, "__schema") {
			foundIntrospect = true
		}
	}
	require.True(t, foundIntrospect, "introspection query not in argv")

	if _, err := m.BuildArgs([]byte(`{}`)); err == nil {
		t.Fatal("url required")
	}
}

func TestJWTTamperBuildArgs(t *testing.T) {
	m, ok := Get("jwt_tamper")
	require.True(t, ok, "missing jwt_tamper manifest")
	raw, _ := json.Marshal(map[string]any{
		"op": "forge", "alg": "HS256", "secret": "k3y",
		"set": []any{"role=admin"}, "kid": "x",
	})
	argv, err := m.BuildArgs(raw)
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/pwnix-jwt", argv[0])
	for _, want := range []string{"-op", "forge", "-alg", "HS256", "-secret", "k3y", "-set", "role=admin", "-kid", "x"} {
		require.Contains(t, argv, want)
	}
	// bad enum rejected by schema
	bad, _ := json.Marshal(map[string]any{"op": "destroy"})
	if _, err := m.BuildArgs(bad); err == nil {
		t.Fatal("invalid op must fail")
	}
}

func TestRaceSendBuildArgs(t *testing.T) {
	m, ok := Get("race_send")
	require.True(t, ok, "missing race_send manifest")
	raw, _ := json.Marshal(map[string]any{
		"url": "https://lab.test/redeem", "method": "POST",
		"headers": []any{"Cookie: s=1"}, "body": "code=X", "count": 30,
	})
	argv, err := m.BuildArgs(raw)
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/pwnix-race", argv[0])
	for _, want := range []string{"-X", "POST", "-url", "https://lab.test/redeem", "-H", "Cookie: s=1", "-data", "code=X", "-n", "30"} {
		require.Contains(t, argv, want)
	}
	// count over cap rejected by schema
	over, _ := json.Marshal(map[string]any{"url": "https://x.test", "count": 999})
	if _, err := m.BuildArgs(over); err == nil {
		t.Fatal("count over 50 must fail")
	}
}

func TestHTTPRequestRejects(t *testing.T) {
	cases := []map[string]any{
		{"url": "https://x.test"},                                               // ok base handled below; placeholder
		{"method": "CONNECT", "url": "https://x.test"},                          // enum reject
		{"method": "GET", "url": "ftp://x.test"},                                // scheme reject
		{"method": "GET", "url": "https://x.test", "headers": []any{"nocolon"}}, // pattern reject
		{"method": "GET"}, // url required
	}
	// first case is valid: must pass
	if _, err := buildHTTPReq(t, cases[0]); err != nil {
		t.Fatalf("valid case failed: %v", err)
	}
	for i, c := range cases[1:] {
		if _, err := buildHTTPReq(t, c); err == nil {
			t.Fatalf("case %d should fail: %v", i+1, c)
		}
	}
}
