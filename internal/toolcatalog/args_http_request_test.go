package toolcatalog

import (
	"encoding/json"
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

func TestHTTPRequestRejects(t *testing.T) {
	cases := []map[string]any{
		{"url": "https://x.test"},                                      // ok base handled below; placeholder
		{"method": "CONNECT", "url": "https://x.test"},                 // enum reject
		{"method": "GET", "url": "ftp://x.test"},                       // scheme reject
		{"method": "GET", "url": "https://x.test", "headers": []any{"nocolon"}}, // pattern reject
		{"method": "GET"},                                              // url required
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
