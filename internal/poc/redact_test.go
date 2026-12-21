package poc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/vault"
)

func TestSanitizeScrubsAllAuthorizationSchemesAPIKeysAndPII(t *testing.T) {
	red := vault.NewRedactor()
	red.AddSecret("VaultSecret!42")
	input := strings.Join([]string{
		"Authorization: Basic dXNlcjpwYXNz",
		`Proxy-Authorization: Digest username="alice", response=abcdef123456`,
		"Authorization: Token tok_abcdefghijk",
		"Cookie: session=abc123; theme=dark",
		"Set-Cookie: sid=deadbeef; HttpOnly",
		"x-api-key: keyvalue123456",
		`{"password":"Hunter2!","api_key":"jsonapikey","client_secret":"clientsecretvalue"}`,
		"password=Hunter2!",
		"api_key=keyvalue123456",
		"AKIAIOSFODNN7EXAMPLE",
		"sk-SECRETVALUE123456",
		"ghp_1234567890abcdefghijklmnop",
		"eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop.qrstuvwxyz123456",
		"contact user@example.com +1-555-123-4567 VaultSecret!42",
	}, "\n")
	san, err := Sanitize([]byte(input), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	out := string(san.Data)
	for _, leak := range []string{
		"Basic", "dXNlcjpwYXNz", "Digest", "tok_abcdefghijk", "abc123", "deadbeef",
		"keyvalue123456", "Hunter2!", "jsonapikey", "clientsecretvalue",
		"AKIAIOSFODNN7EXAMPLE", "sk-SECRETVALUE123456", "ghp_1234567890abcdefghijklmnop",
		"eyJhbGciOiJIUzI1NiJ9", "user@example.com", "+1-555-123-4567", "VaultSecret!42",
	} {
		require.NotContains(t, out, leak, leak)
	}
	require.Contains(t, out, "[REDACTED_SECRET]")
	require.Contains(t, out, "[USER_EMAIL]")
	require.Contains(t, out, "[PHONE]")
	require.NotContains(t, out, "<USER_EMAIL>")
	require.NotContains(t, out, "<PHONE>")
	require.NotContains(t, out, "<REDACTED_SECRET>")
	// JSON structure remains valid after quoted key/password redaction.
	var parsed map[string]string
	require.NoError(t, json.Unmarshal([]byte(strings.Split(out, "\n")[6]), &parsed))
	require.Contains(t, parsed["password"], "REDACTED")
	require.Equal(t, "[REDACTED_SECRET]", parsed["api_key"])
	require.Equal(t, "[REDACTED_SECRET]", parsed["client_secret"])
	// Re-running the sanitizer is idempotent and detects nothing new.
	san2, err := Sanitize(san.Data, red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, string(san.Data), string(san2.Data))
	require.Zero(t, san2.RedactionCount)
}
