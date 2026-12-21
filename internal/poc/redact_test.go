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

func TestSanitizeQuotedAndJSONHeaders(t *testing.T) {
	red := vault.NewRedactor()
	jsonInput := `{"Authorization":"Basic dXNlcjpwYXNz","Proxy-Authorization":"Digest username=\"alice\", response=abcdef123456","Cookie":"session=abc123; theme=dark"}`
	require.True(t, hasPOCSecretPattern(jsonInput))
	san, err := Sanitize([]byte(jsonInput), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	out := string(san.Data)
	for _, leak := range []string{"dXNlcjpwYXNz", "Digest username", "abcdef123456", "session=abc123", "theme=dark"} {
		require.NotContains(t, out, leak)
	}
	require.True(t, json.Valid(san.Data), out)
	var parsed map[string]string
	require.NoError(t, json.Unmarshal(san.Data, &parsed))
	require.Equal(t, "[REDACTED_SECRET]", parsed["Authorization"])
	require.Equal(t, "[REDACTED_SECRET]", parsed["Proxy-Authorization"])
	require.Equal(t, "[REDACTED_SECRET]", parsed["Cookie"])
	require.False(t, hasPOCSecretPattern(out))
	san2, err := Sanitize(san.Data, red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, out, string(san2.Data))
	require.Zero(t, san2.RedactionCount)

	singleQuoted := `{ 'Authorization': 'Basic dXNlcjpwYXNz', 'Proxy-Authorization': 'Digest username=alice', 'Cookie': 'session=abc123' }`
	san, err = Sanitize([]byte(singleQuoted), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	out = string(san.Data)
	for _, leak := range []string{"dXNlcjpwYXNz", "Digest username", "session=abc123"} {
		require.NotContains(t, out, leak)
	}
	require.Contains(t, out, `'Authorization': '[REDACTED_SECRET]'`)
	require.Contains(t, out, `'Proxy-Authorization': '[REDACTED_SECRET]'`)
	require.Contains(t, out, `'Cookie': '[REDACTED_SECRET]'`)
	san2, err = Sanitize(san.Data, red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, out, string(san2.Data))

	quotedValues := "Authorization: Basic \"quoted-secret\"\nProxy-Authorization: Digest \"digest-secret\"\nCookie: session=\"cookie-secret\"; path=/\nAuthorization = Basic \"equals-secret\""
	require.True(t, hasPOCSecretPattern(quotedValues))
	san, err = Sanitize([]byte(quotedValues), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	out = string(san.Data)
	for _, leak := range []string{"quoted-secret", "digest-secret", "cookie-secret", "equals-secret"} {
		require.NotContains(t, out, leak)
	}
	require.Contains(t, out, "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(out))
	san2, err = Sanitize(san.Data, red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, out, string(san2.Data))
	require.Zero(t, san2.RedactionCount)

	// JSON string field containing an unquoted header does not corrupt the
	// surrounding JSON quote structure.
	jsonNote := `{"note":"Authorization: Basic abc123secret","x":1}`
	san, err = Sanitize([]byte(jsonNote), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	require.NotContains(t, string(san.Data), "abc123secret")
}

func TestSanitizeRecursiveJSONAndEscapedHeaderForms(t *testing.T) {
	red := vault.NewRedactor()
	requireNo := func(out string, leaks ...string) {
		t.Helper()
		for _, leak := range leaks {
			require.NotContains(t, out, leak, leak)
		}
	}
	idempotent := func(t *testing.T, data []byte) {
		t.Helper()
		san2, err := Sanitize(data, red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.Equal(t, string(data), string(san2.Data))
		require.Zero(t, san2.RedactionCount)
	}

	pretty := "{\n  \"Authorization\":\n    \"Basic dXNlcjpwYXNz\",\n  \"Proxy-Authorization\" : [\"Digest username=alice\", \"response=abcdef123456\"],\n  \"Cookie\": [\n    \"session=abc123\"\n  ],\n  \"Set-Cookie\": \"sid=deadbeef; HttpOnly\"\n}"
	require.True(t, hasPOCSecretPattern(pretty))
	san, err := Sanitize([]byte(pretty), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	requireNo(string(san.Data), "dXNlcjpwYXNz", "Digest username", "abcdef123456", "session=abc123", "deadbeef")
	var prettyObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &prettyObj))
	require.Equal(t, "[REDACTED_SECRET]", prettyObj["Authorization"])
	require.Equal(t, "[REDACTED_SECRET]", prettyObj["Set-Cookie"])
	for _, key := range []string{"Proxy-Authorization", "Cookie"} {
		arr, ok := prettyObj[key].([]any)
		require.True(t, ok, key)
		require.NotEmpty(t, arr, key)
		for _, item := range arr {
			require.Equal(t, "[REDACTED_SECRET]", item)
		}
	}
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	arrayCookie := `{"Cookie": ["session=abc123"]}`
	san, err = Sanitize([]byte(arrayCookie), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	var arrayObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &arrayObj))
	require.Equal(t, []any{"[REDACTED_SECRET]"}, arrayObj["Cookie"])
	requireNo(string(san.Data), "session=abc123")
	idempotent(t, san.Data)

	// Valid JSON string containing escaped nested JSON object (single escape).
	nestedSingle := `{"note":"{\"Authorization\": \"Basic dXNlcjpwYXNz\"}"}`
	san, err = Sanitize([]byte(nestedSingle), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	var nestedObj map[string]string
	require.NoError(t, json.Unmarshal(san.Data, &nestedObj))
	require.NotContains(t, nestedObj["note"], "dXNlcjpwYXNz")
	require.Contains(t, nestedObj["note"], "[REDACTED_SECRET]")
	require.True(t, json.Valid([]byte(nestedObj["note"])), nestedObj["note"])
	idempotent(t, san.Data)

	// Doubly-escaped nested JSON string value (value contains \" escapes).
	nestedDouble := `{"note":"{\\\"Authorization\\\": \\\"Basic dXNlcjpwYXNz\\\"}"}`
	san, err = Sanitize([]byte(nestedDouble), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	requireNo(string(san.Data), "dXNlcjpwYXNz")
	var doubleObj map[string]string
	require.NoError(t, json.Unmarshal(san.Data, &doubleObj))
	require.Contains(t, doubleObj["note"], "[REDACTED_SECRET]")
	idempotent(t, san.Data)

	// Single-escaped whole JSON document (not valid JSON before Sanitize).
	escapedDoc := `{\"Authorization\": \"Basic dXNlcjpwYXNz\", \"Cookie\": [\"session=abc123\"]}`
	require.True(t, hasPOCSecretPattern(escapedDoc))
	san, err = Sanitize([]byte(escapedDoc), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	requireNo(string(san.Data), "dXNlcjpwYXNz", "session=abc123")
	var escapedObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &escapedObj))
	require.Equal(t, "[REDACTED_SECRET]", escapedObj["Authorization"])
	require.Equal(t, []any{"[REDACTED_SECRET]"}, escapedObj["Cookie"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	// Single-escaped JSON string literal remains valid JSON and scrubbed.
	escapedString := `"{\"Authorization\": \"Basic dXNlcjpwYXNz\"}"`
	san, err = Sanitize([]byte(escapedString), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	requireNo(string(san.Data), "dXNlcjpwYXNz")
	idempotent(t, san.Data)

	// Non-JSON fallback: newline between key/separator/value and arrays.
	multiline := "Authorization:\n  Basic dXNlcjpwYXNz\nCookie:\n  [\"session=abc123\"]\nProxy-Authorization:\n  Basic \"quoted-secret\""
	san, err = Sanitize([]byte(multiline), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	requireNo(string(san.Data), "dXNlcjpwYXNz", "session=abc123", "quoted-secret")
	require.Contains(t, string(san.Data), "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	// Escaped JSON header fragment embedded in non-JSON text.
	escapedFragment := `log: {\"Authorization\": \"Basic dXNlcjpwYXNz\", \"Cookie\": [\"session=abc123\"]}`
	require.True(t, hasPOCSecretPattern(escapedFragment))
	san, err = Sanitize([]byte(escapedFragment), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	requireNo(string(san.Data), "dXNlcjpwYXNz", "session=abc123")
	require.Contains(t, string(san.Data), "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)
}
