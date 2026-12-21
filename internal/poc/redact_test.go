package poc

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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

func TestSanitizeJSONCredentialsPIIKeysFoldingAndObfuscation(t *testing.T) {
	red := vault.NewRedactor()
	idempotent := func(t *testing.T, data []byte) {
		t.Helper()
		san2, err := Sanitize(data, red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.Equal(t, string(data), string(san2.Data))
		require.Zero(t, san2.RedactionCount)
	}

	// JSON credential fields and safe metadata allowlist.
	credJSON := `{"password":"Hunter2!","api_key":"jsonapikey","client_secret":"clientsecretvalue","secret":"mysecret","token":"tok_abcdefghijk","refresh_token":"refreshtok123","access_token":"accesstok456","id_token":"idtok789","auth_token":"authtok012","mnemonic":"abandon ability","seed":"seedvalue","wif":"wifvalue","xprv":"xprvvalue","private_key":"privkeyvalue","token_scope_hash":"scopehashsafe","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe"}`
	require.True(t, hasPOCSecretPattern(credJSON))
	san, err := Sanitize([]byte(credJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	for _, leak := range []string{"Hunter2!", "jsonapikey", "clientsecretvalue", "mysecret", "tok_abcdefghijk", "refreshtok123", "accesstok456", "idtok789", "authtok012", "abandon ability", "seedvalue", "wifvalue", "xprvvalue", "privkeyvalue"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var credObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &credObj))
	for _, key := range []string{"password", "api_key", "client_secret", "secret", "token", "refresh_token", "access_token", "id_token", "auth_token", "mnemonic", "seed", "wif", "xprv", "private_key"} {
		require.Equal(t, "[REDACTED_SECRET]", credObj[key], key)
	}
	require.Equal(t, "scopehashsafe", credObj["token_scope_hash"])
	require.Equal(t, "fpsafe", credObj["key_fingerprint"])
	require.Equal(t, "pubkeysafe", credObj["public_key"])
	require.Equal(t, "kidsafe", credObj["key_id"])
	require.Equal(t, "bearsafe", credObj["token_type"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	// Sensitive key with array/nested values preserves JSON structure.
	nestedCred := `{"token":["tok_one","tok_two"],"password":{"nested":"Hunter2!"},"client_secret":["cs1","cs2"]}`
	san, err = Sanitize([]byte(nestedCred), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	for _, leak := range []string{"tok_one", "tok_two", "Hunter2!", "cs1", "cs2"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var nestedCredObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &nestedCredObj))
	require.Equal(t, []any{"[REDACTED_SECRET]", "[REDACTED_SECRET]"}, nestedCredObj["token"])
	require.Equal(t, []any{"[REDACTED_SECRET]", "[REDACTED_SECRET]"}, nestedCredObj["client_secret"])
	nestedPassword, ok := nestedCredObj["password"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "[REDACTED_SECRET]", nestedPassword["nested"])
	idempotent(t, san.Data)

	// JSON map keys containing PII/header text and credential names.
	keyJSON := `{"user@example.com":"value1","+1-555-123-4567":"value2","Authorization: Basic dXNlcjpwYXNz":"value3","api_key":"value4"}`
	san, err = Sanitize([]byte(keyJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	for _, leak := range []string{"user@example.com", "+1-555-123-4567", "dXNlcjpwYXNz", "value3", "value4"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var keyObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &keyObj))
	require.Equal(t, "value1", keyObj["[USER_EMAIL]"])
	require.Equal(t, "value2", keyObj["[PHONE]"])
	require.Equal(t, "[REDACTED_SECRET]", keyObj["Authorization: [REDACTED_SECRET]"])
	require.Equal(t, "[REDACTED_SECRET]", keyObj["api_key"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	// Folded/multiline HTTP header continuation leaks are fully scrubbed.
	folded := "Authorization: Basic\n  dXNlcjpwYXNz\nCookie: session=abc123\n  ; theme=dark"
	require.True(t, hasPOCSecretPattern(folded))
	san, err = Sanitize([]byte(folded), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	for _, leak := range []string{"dXNlcjpwYXNz", "session=abc123", "theme=dark"} {
		require.NotContains(t, string(san.Data), leak)
	}
	require.Contains(t, string(san.Data), "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	// Zero-width format characters in JSON keys and plain headers.
	zeroJSON := "{\"Authorization\u200b\":\"Basic dXNlcjpwYXNz\",\"pass\u200bword\":\"Hunter2!\",\"token\u200b_scope_hash\":\"semantic-safe\",\"key_fingerprint\u200b\":\"fpsafe\"}"
	require.True(t, hasPOCSecretPattern(zeroJSON))
	san, err = Sanitize([]byte(zeroJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	require.NotContains(t, string(san.Data), "dXNlcjpwYXNz")
	require.NotContains(t, string(san.Data), "Hunter2!")
	var zeroObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &zeroObj))
	require.Equal(t, "[REDACTED_SECRET]", zeroObj["Authorization"])
	require.Equal(t, "[REDACTED_SECRET]", zeroObj["password"])
	require.Equal(t, "semantic-safe", zeroObj["token_scope_hash"])
	require.Equal(t, "fpsafe", zeroObj["key_fingerprint"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	zeroPlain := "Auth\u200borization: Basic dXNlcjpwYXNz\nCookie\u200b: session=abc123"
	require.True(t, hasPOCSecretPattern(zeroPlain))
	san, err = Sanitize([]byte(zeroPlain), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.NotContains(t, string(san.Data), "dXNlcjpwYXNz")
	require.NotContains(t, string(san.Data), "session=abc123")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	// 6- and 7-backslash layers around header quotes.
	for _, count := range []int{6, 7} {
		bs := strings.Repeat("\\", count)
		escaped := "{" + bs + "\"Authorization" + bs + "\": " + bs + "\"Basic dXNlcjpwYXNz" + bs + "\"}"
		require.True(t, hasPOCSecretPattern(escaped), "count=%d", count)
		san, err = Sanitize([]byte(escaped), red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.NotContains(t, string(san.Data), "dXNlcjpwYXNz", "count=%d", count)
		require.Contains(t, string(san.Data), "[REDACTED_SECRET]", "count=%d", count)
		require.False(t, hasPOCSecretPattern(string(san.Data)), "count=%d", count)
		if count == 7 {
			require.True(t, json.Valid(san.Data), string(san.Data))
		}
		san2, err := Sanitize(san.Data, red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.Equal(t, string(san.Data), string(san2.Data), "count=%d", count)
		require.Zero(t, san2.RedactionCount, "count=%d", count)
	}
}

func TestSanitizeAdditionalCredentialKeysEscapedAssignmentsAndDeepBackslashes(t *testing.T) {
	red := vault.NewRedactor()
	idempotent := func(t *testing.T, data []byte) {
		t.Helper()
		san2, err := Sanitize(data, red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.Equal(t, string(data), string(san2.Data))
		require.Zero(t, san2.RedactionCount)
	}

	keysJSON := `{"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","secret_access_key":"plainawssecretvalue","my_aws_access_key_id":"plainkeyidvalue","bearer":"opaque","jwt":"opaque","auth":"opaque","credential":"opaque","pass":"Hunter2!","pin":"123456","Author\u00a0ization":"Basic dXNlcjpwYXNz","token_scope_hash":"scopehashsafe","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe","password_policy":"policysafe"}`
	require.True(t, hasPOCSecretPattern(keysJSON))
	san, err := Sanitize([]byte(keysJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	for _, leak := range []string{"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "plainawssecretvalue", "plainkeyidvalue", "opaque", "Hunter2!", "123456", "dXNlcjpwYXNz"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var keyObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &keyObj))
	for _, key := range []string{"SecretAccessKey", "secret_access_key", "my_aws_access_key_id", "bearer", "jwt", "auth", "credential", "pass", "pin", "Authorization"} {
		require.Equal(t, "[REDACTED_SECRET]", keyObj[key], key)
	}
	require.Equal(t, "scopehashsafe", keyObj["token_scope_hash"])
	require.Equal(t, "fpsafe", keyObj["key_fingerprint"])
	require.Equal(t, "pubkeysafe", keyObj["public_key"])
	require.Equal(t, "kidsafe", keyObj["key_id"])
	require.Equal(t, "bearsafe", keyObj["token_type"])
	require.Equal(t, "policysafe", keyObj["password_policy"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	nestedJSON := `{"SecretAccessKey":["a","b"],"credential":{"nested":"c"},"pin":123456}`
	san, err = Sanitize([]byte(nestedJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	for _, leak := range []string{`"a"`, `"b"`, `"c"`, "123456"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var nestedObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &nestedObj))
	require.Equal(t, []any{"[REDACTED_SECRET]", "[REDACTED_SECRET]"}, nestedObj["SecretAccessKey"])
	credMap, ok := nestedObj["credential"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "[REDACTED_SECRET]", credMap["nested"])
	require.Equal(t, "[REDACTED_SECRET]", nestedObj["pin"])
	idempotent(t, san.Data)

	// Escaped non-JSON credential fragments (with backslash-escaped quotes).
	for _, tc := range []struct {
		raw       string
		validJSON bool
	}{
		{`log: {\"password\":\"Hunter2!\"}`, false},
		{`{\"api_key\":\"jsonapikey\"}`, true},
		{`log: {\"SecretAccessKey\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"}`, false},
	} {
		require.True(t, hasPOCSecretPattern(tc.raw), tc.raw)
		san, err := Sanitize([]byte(tc.raw), red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		for _, leak := range []string{"Hunter2!", "jsonapikey", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"} {
			require.NotContains(t, string(san.Data), leak, tc.raw)
		}
		require.Contains(t, string(san.Data), "[REDACTED_SECRET]", tc.raw)
		if tc.validJSON {
			require.True(t, json.Valid(san.Data), string(san.Data))
		}
		require.False(t, hasPOCSecretPattern(string(san.Data)), string(san.Data))
		idempotent(t, san.Data)
	}

	// 65-backslash layers exceed the JSON peel bound and must still scrub.
	for _, key := range []string{"password", "api_key"} {
		bs := strings.Repeat("\\", 65)
		escaped := "{" + bs + "\"" + key + bs + "\": " + bs + "\"Hunter2!secret\"" + bs + "}"
		require.True(t, hasPOCSecretPattern(escaped), key)
		san, err := Sanitize([]byte(escaped), red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.NotContains(t, string(san.Data), "Hunter2!secret", key)
		require.Contains(t, string(san.Data), "[REDACTED_SECRET]", key)
		require.False(t, hasPOCSecretPattern(string(san.Data)), key)
		idempotent(t, san.Data)
	}
}

func TestSanitizePlaceholderKeyMarkersMultilineAssignmentsAndKeyPrecision(t *testing.T) {
	red := vault.NewRedactor()
	idempotent := func(t *testing.T, data []byte) {
		t.Helper()
		san2, err := Sanitize(data, red, SanitizeOptions{RedactPII: true})
		require.NoError(t, err)
		require.Equal(t, string(data), string(san2.Data))
		require.Zero(t, san2.RedactionCount)
	}

	markerJSON := `{"password[REDACTED]evil":"Hunter2!","token[REDACTED_SECRET]":"opaque","Authorization[REDACTED]":"Basic dXNlcjpwYXNz","Authorization: [REDACTED_SECRET]":"value3"}`
	require.True(t, hasPOCSecretPattern(markerJSON))
	san, err := Sanitize([]byte(markerJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	for _, leak := range []string{"Hunter2!", "opaque", "dXNlcjpwYXNz", "value3"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var markerObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &markerObj))
	require.Equal(t, "[REDACTED_SECRET]", markerObj["password[REDACTED]evil"])
	require.Equal(t, "[REDACTED_SECRET]", markerObj["token[REDACTED_SECRET]"])
	require.Equal(t, "[REDACTED_SECRET]", markerObj["Authorization[REDACTED]"])
	require.Equal(t, "[REDACTED_SECRET]", markerObj["Authorization: [REDACTED_SECRET]"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	alreadySanitizedComposed := `{"Authorization: [REDACTED_SECRET]":"[REDACTED_SECRET]","password: [REDACTED]":"[REDACTED]"}`
	san, err = Sanitize([]byte(alreadySanitizedComposed), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, alreadySanitizedComposed, string(san.Data))
	require.Zero(t, san.RedactionCount)

	markerPlain := "Authorization[REDACTED]: Basic dXNlcjpwYXNz\npassword[REDACTED]=Hunter2!"
	require.True(t, hasPOCSecretPattern(markerPlain))
	san, err = Sanitize([]byte(markerPlain), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.NotContains(t, string(san.Data), "dXNlcjpwYXNz")
	require.NotContains(t, string(san.Data), "Hunter2!")
	require.Contains(t, string(san.Data), "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	multilineClosed := "SecretAccessKey: \"abcdef\nghijkl\"\napi_key: \"mnopqr\nstuvwx\""
	require.True(t, hasPOCSecretPattern(multilineClosed))
	san, err = Sanitize([]byte(multilineClosed), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	for _, leak := range []string{"abcdef", "ghijkl", "mnopqr", "stuvwx"} {
		require.NotContains(t, string(san.Data), leak)
	}
	require.Contains(t, string(san.Data), "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	unclosedQuoted := "api_key: \"abcdef\nghijkl"
	require.True(t, hasPOCSecretPattern(unclosedQuoted))
	san, err = Sanitize([]byte(unclosedQuoted), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.NotContains(t, string(san.Data), "abcdef")
	require.NotContains(t, string(san.Data), "ghijkl")
	require.Contains(t, string(san.Data), "[REDACTED_SECRET]")
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	gapJSON := `{"authorization_code":"codevalue","certificate":"certvalue","ssh_key":"sshkeyvalue"}`
	require.True(t, hasPOCSecretPattern(gapJSON))
	san, err = Sanitize([]byte(gapJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	var gapObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &gapObj))
	for _, leak := range []string{"codevalue", "certvalue", "sshkeyvalue"} {
		require.NotContains(t, string(san.Data), leak)
	}
	require.Equal(t, "[REDACTED_SECRET]", gapObj["authorization_code"])
	require.Equal(t, "[REDACTED_SECRET]", gapObj["certificate"])
	require.Equal(t, "[REDACTED_SECRET]", gapObj["ssh_key"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

	safeJSON := `{"secretary":"secretaryvalue","credential_id":"credentialidvalue","secret_name":"secretnamevalue","oauth":"oauthvalue","token_scope_hash":"scopehash","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe","password_policy":"policysafe"}`
	require.False(t, hasPOCSecretPattern(safeJSON))
	san, err = Sanitize([]byte(safeJSON), red, SanitizeOptions{RedactPII: true})
	require.NoError(t, err)
	require.Equal(t, safeJSON, string(san.Data))
	require.Zero(t, san.RedactionCount)
}

func TestSanitizeStructuralAdversarialAndFinalGuard(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	jsonCases := map[string][]string{
		`{"Authorization: [REDACTED_SECRET]":"Basic dXNlcjpwYXNz"}`: {"dXNlcjpwYXNz"},
		`{"password: [REDACTED]":"Hunter2!"}`:                       {"Hunter2!"},
		`{"password[REDACTED]evil":"Hunter2!","token[REDACTED_SECRET]":"opaque","pass[REDACTED]word":"othersecret","Authorization[REDACTED]":"Basic dXNlcjpwYXNz"}`: {"Hunter2!", "opaque", "othersecret", "dXNlcjpwYXNz"},
		`{"outer":{"inner":[{"secret":"nestedsecret","token":"nestedtoken"}]}}`:                                                                                     {"nestedsecret", "nestedtoken"},
		`{"note":"{\"password\":\"Hunter2!\"}"}`:        {"Hunter2!"},
		`{"note":"{\\\"token\\\":\\\"deepsecret\\\"}"}`: {"deepsecret"},
		"{\"Author\u00a0ization\":\"Basic dXNlcjpwYXNz\",\"pass\u200bword\":\"Hunter2!\",\"secret\u200bary\":\"secretaryvalue\",\"credential\u200b_id\":\"credentialidvalue\",\"oauth\u200b\":\"oauthvalue\"}": {"dXNlcjpwYXNz", "Hunter2!"},
		`{"authorization_code":"codevalue","certificate":"certvalue","ssh_key":"sshkeyvalue"}`:                                                                                                                 {"codevalue", "certvalue", "sshkeyvalue"},
	}
	for raw, leaks := range jsonCases {
		san, err := Sanitize([]byte(raw), red, opts)
		require.NoError(t, err, raw)
		require.True(t, json.Valid(san.Data), raw+" => "+string(san.Data))
		for _, leak := range leaks {
			require.NotContains(t, string(san.Data), leak, raw)
		}
		require.False(t, hasPOCSecretPattern(string(san.Data)), string(san.Data))
		require.False(t, hasResidualCredentialPattern(san.Data, red, opts), string(san.Data))
		san2, err := Sanitize(san.Data, red, opts)
		require.NoError(t, err, raw)
		require.Equal(t, string(san.Data), string(san2.Data), raw)
		require.Zero(t, san2.RedactionCount, raw)
	}

	// False-positive keys remain readable, including under Unicode format chars.
	safeJSON := `{"secretary":"secretaryvalue","credential_id":"credentialidvalue","secret_name":"secretnamevalue","oauth":"oauthvalue","token_scope_hash":"scopehash","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe","password_policy":"policysafe"}`
	san, err := Sanitize([]byte(safeJSON), red, opts)
	require.NoError(t, err)
	require.Equal(t, safeJSON, string(san.Data))
	require.Zero(t, san.RedactionCount)
	require.False(t, hasPOCSecretPattern(safeJSON))
	safeUnicode := "{\"secret\u200bary\":\"secretaryvalue\",\"credential\u200b_id\":\"credentialidvalue\",\"oauth\u200b\":\"oauthvalue\"}"
	san, err = Sanitize([]byte(safeUnicode), red, opts)
	require.NoError(t, err)
	require.True(t, json.Valid(san.Data), string(san.Data))
	var safeUnicodeObj map[string]string
	require.NoError(t, json.Unmarshal(san.Data, &safeUnicodeObj))
	require.Equal(t, "secretaryvalue", safeUnicodeObj["secretary"])
	require.Equal(t, "credentialidvalue", safeUnicodeObj["credential_id"])
	require.Equal(t, "oauthvalue", safeUnicodeObj["oauth"])
	require.NotContains(t, string(san.Data), "[REDACTED_SECRET]")
	san2, err := Sanitize(san.Data, red, opts)
	require.NoError(t, err)
	require.Equal(t, string(san.Data), string(san2.Data))
	require.Zero(t, san2.RedactionCount)
	for _, safePlain := range []string{
		"oauth: oauthvalue", "OAuth = oauthvalue", "secretary: secretaryvalue",
		"credential_id: credentialidvalue", "secret_name: secretnamevalue", "passing=1",
		"token_scope_hash: scopehashsafe", "key_fingerprint: fpsafe", "public_key: pubkeysafe",
		"key_id: kidsafe", "token_type: bearsafe", "password_policy: policysafe",
	} {
		san, err = Sanitize([]byte(safePlain), red, opts)
		require.NoError(t, err, safePlain)
		require.Equal(t, safePlain, string(san.Data), safePlain)
		require.Zero(t, san.RedactionCount, safePlain)
		require.False(t, hasPOCSecretPattern(safePlain), safePlain)
	}

	plainCases := map[string][]string{
		"password: 'abcdef\nghijkl'":                          {"abcdef", "ghijkl"},
		"secret: 'abcdef\nghijkl'":                            {"abcdef", "ghijkl"},
		"token: 'abcdef\nghijkl'":                             {"abcdef", "ghijkl"},
		"password: 'abcdef\nghijkl":                           {"abcdef", "ghijkl"},
		"secret: 'abcdef\nghijkl":                             {"abcdef", "ghijkl"},
		"token: 'abcdef\nghijkl":                              {"abcdef", "ghijkl"},
		"password: abcdef\nghijkl":                            {"abcdef", "ghijkl"},
		"secret: abcdef\nghijkl":                              {"abcdef", "ghijkl"},
		"token: abcdef\nghijkl":                               {"abcdef", "ghijkl"},
		"password: abcdef\n  ghijkl\n  mnopqr":                {"abcdef", "ghijkl", "mnopqr"},
		"secret=abcdef\nghijkl\nmnopqr":                       {"abcdef", "ghijkl", "mnopqr"},
		"authorization_code: abcdef\nghijkl":                  {"abcdef", "ghijkl"},
		"certificate: 'abcdef\nghijkl'":                       {"abcdef", "ghijkl"},
		"ssh_key: abcdef\nghijkl":                             {"abcdef", "ghijkl"},
		"password: abcdef\nYWJjZA==":                          {"abcdef", "YWJjZA=="},
		"Authorization: [REDACTED_SECRET] Basic dXNlcjpwYXNz": {"dXNlcjpwYXNz"},
		"password: [REDACTED]Hunter2!":                        {"Hunter2!"},
		"password=[REDACTED_SECRET]Hunter2!":                  {"Hunter2!"},
		"password: [REDACTED]\nHunter2!":                      {"Hunter2!"},
		`password: \\[REDACTED]Hunter2!`:                      {"Hunter2!"},
		`password: \\[REDACTED_SECRET]Hunter2!`:               {"Hunter2!"},
		`password: \\[REDACTED] Hunter2!`:                     {"Hunter2!"},
		`password: \[REDACTED]Hunter2!`:                       {"Hunter2!"},
		"password:\nHunter2!":                                 {"Hunter2!"},
		"password\n: Hunter2!":                                {"Hunter2!"},
		"secret\n=\nHunter2!":                                 {"Hunter2!"},
		"password: \\\nHunter2!":                              {"Hunter2!"}, "foo: Authorization\n: Basic dXNlcjpwYXNz": {"dXNlcjpwYXNz"},
		"2026-12-21T12:00:00Z: api_key\n: abcdef123456": {"abcdef123456"},
		"log: api_key\n: abcdef123456":                  {"abcdef123456"},
		"foo: authorization_code\n: codevalue":          {"codevalue"},
		"log: certificate\n: certvalue":                 {"certvalue"},
		"foo: password\n: Hunter2!":                     {"Hunter2!"},
	}
	for raw, leaks := range plainCases {
		require.True(t, hasPOCSecretPattern(raw), raw)
		san, err := Sanitize([]byte(raw), red, opts)
		require.NoError(t, err, raw)
		for _, leak := range leaks {
			require.NotContains(t, string(san.Data), leak, raw)
		}
		require.False(t, hasPOCSecretPattern(string(san.Data)), string(san.Data))
		require.False(t, hasResidualCredentialPattern(san.Data, red, opts), string(san.Data))
		san2, err := Sanitize(san.Data, red, opts)
		require.NoError(t, err, raw)
		require.Equal(t, string(san.Data), string(san2.Data), raw)
		require.Zero(t, san2.RedactionCount, raw)
	}

	// Arbitrary escaped quote/backslash layers.
	for _, depth := range []int{0, 1, 2, 3, 4, 5, 6, 7, 15, 31, 63, 64, 65} {
		bs := strings.Repeat("\\", depth)
		raw := "{" + bs + "\"password" + bs + "\": " + bs + "\"Hunter2!secret" + bs + "\"}"
		san, err := Sanitize([]byte(raw), red, opts)
		require.NoError(t, err, "depth=%d", depth)
		require.NotContains(t, string(san.Data), "Hunter2!secret", "depth=%d data=%s", depth, san.Data)
		require.False(t, hasPOCSecretPattern(string(san.Data)), "depth=%d data=%s", depth, san.Data)
		require.False(t, hasResidualCredentialPattern(san.Data, red, opts), "depth=%d data=%s", depth, san.Data)
		san2, err := Sanitize(san.Data, red, opts)
		require.NoError(t, err, "depth=%d", depth)
		require.Equal(t, string(san.Data), string(san2.Data), "depth=%d", depth)
		require.Zero(t, san2.RedactionCount, "depth=%d", depth)
	}

	// Huge repetitions stay bounded and fully scrubbed.
	var repeated strings.Builder
	for i := 0; i < 400; i++ {
		repeated.WriteString("password: Hunter2!\n")
		repeated.WriteString("token: 'abcdef\nghijkl'\n")
	}
	san, err = Sanitize([]byte(repeated.String()), red, opts)
	require.NoError(t, err)
	require.NotContains(t, string(san.Data), "Hunter2!")
	require.NotContains(t, string(san.Data), "abcdef")
	require.NotContains(t, string(san.Data), "ghijkl")
	require.False(t, hasResidualCredentialPattern(san.Data, red, opts))
	san2, err = Sanitize(san.Data, red, opts)
	require.NoError(t, err)
	require.Equal(t, string(san.Data), string(san2.Data))
	require.Zero(t, san2.RedactionCount)

	// Independent final detector catches raw/residual patterns and accepts
	// exact placeholder output.
	for _, raw := range []string{
		`{"Authorization: [REDACTED_SECRET]":"Basic dXNlcjpwYXNz"}`,
		`{"password: [REDACTED]":"Hunter2!"}`,
		"password: 'abcdef\nghijkl'",
		"password: [REDACTED]Hunter2!",
	} {
		require.True(t, hasResidualCredentialPattern([]byte(raw), red, opts), raw)
	}
	require.False(t, hasResidualCredentialPattern([]byte(`{"Authorization: [REDACTED_SECRET]":"[REDACTED_SECRET]"}`), red, opts))
	require.False(t, hasResidualCredentialPattern([]byte("password: [REDACTED_SECRET]\n[REDACTED_SECRET]"), red, opts))

	// Direct structural invariants used by the final guard.
	require.True(t, residualJSONValue(map[string]any{"Authorization: [REDACTED_SECRET]": "Basic dXNlcjpwYXNz"}, red, opts, 0, 16))
	require.False(t, residualJSONValue(map[string]any{"Authorization: [REDACTED_SECRET]": "[REDACTED_SECRET]"}, red, opts, 0, 16))
	require.True(t, residualPlainCredential("Authorization: Basic dXNlcjpwYXNz"))
	require.False(t, residualPlainCredential("Authorization: [REDACTED_SECRET]"))
	require.False(t, residualPlainCredential("oauth: oauthvalue"))
	require.True(t, residualPlainCredential(`password: \\[REDACTED]Hunter2!`))
	require.True(t, residualPlainCredential(`password: \\[REDACTED_SECRET]Hunter2!`))
	require.True(t, residualPlainCredential("password: [REDACTED]Hunter2!"))
	require.True(t, hasResidualCredentialPattern([]byte(`password: \\[REDACTED]Hunter2!`), red, opts))
	require.False(t, residualPlainCredential("password: [REDACTED_SECRET]"))
	require.False(t, residualPlainCredential(`password: \\[REDACTED]`))
	require.True(t, residualPlainCredential("foo: Authorization\n: Basic dXNlcjpwYXNz"))
	require.True(t, residualPlainCredential("log: api_key\n: abcdef123456"))
	require.False(t, residualPlainCredential("foo: Authorization\n: [REDACTED_SECRET]"))
	require.False(t, residualPlainCredential("log: api_key\n: [REDACTED_SECRET]"))
}

func TestSanitizeEscapedSeparatorMarkerNewlineAndIndentedContinuations(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	cases := []struct {
		name  string
		raw   string
		leaks []string
	}{
		{"escaped separator split line", "foo: Authorization\n\\: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"double escaped separator split line", "foo: Authorization\n\\\\: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped separator same line", "foo: Authorization \\: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped marker before split separator", "foo: Authorization \\[REDACTED]\n: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"double escaped marker before split separator", "foo: Authorization \\\\[REDACTED]\n: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped secret marker before split separator", "foo: Authorization \\[REDACTED_SECRET]\n: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped marker and escaped separator same line", "foo: Authorization \\[REDACTED] \\: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"marker noise line before split separator", "foo: Authorization\n\\[REDACTED]\n: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped newline header keyword separator", "foo: Authorization \\\n: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped newline password keyword separator", "password \\\n: Hunter2!", []string{"Hunter2!"}},
		{"escaped newline api key keyword equals", "api_key \\\n= abcdef123456", []string{"abcdef123456"}},
		{"escaped crlf newline password keyword separator", "password \\\r\n: Hunter2!", []string{"Hunter2!"}},
		{"escaped newline after split equals", "secret \\\n=\nHunter2!", []string{"Hunter2!"}},
		{"indented continuation after paired split header", "foo: Authorization\n: Basic\n  dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"tab indented continuation after paired split header", "foo: Authorization\n: Basic\n\tdXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"multiple indented continuations after paired split header", "foo: Authorization\n: Basic\n  dXNlcjpwYXNz\n  moresecret", []string{"dXNlcjpwYXNz", "moresecret"}},
		{"standalone separator continuation after paired split header", "foo: Authorization\n: Basic\n: dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"quoted paired split header with indented continuation", "foo: Authorization\n: \"Basic\"\n  dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"escaped marker indented continuation after paired split header", "foo: Authorization\n: Basic\n  \\[REDACTED] dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"unicode whitespace keyword", "Author\u00a0ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}},
		{"unicode zero width keyword", "pass\u200bword: Hunter2!", []string{"Hunter2!"}},
		{"space separated api key phrase", "api key: keyvalue123456", []string{"keyvalue123456"}},
		{"space separated authorization code phrase", "authorization code: codevalue", []string{"codevalue"}},
		{"compound suffix aws access key id", "my_aws_access_key_id: plainkeyidvalue", []string{"plainkeyidvalue"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, hasPOCSecretPattern(tc.raw), tc.raw)
			require.True(t, residualPlainCredential(tc.raw), tc.raw)
			san, err := Sanitize([]byte(tc.raw), red, opts)
			for _, leak := range tc.leaks {
				require.NotContains(t, string(san.Data), leak, tc.raw+" => "+string(san.Data))
			}
			if err != nil {
				require.Contains(t, string(san.Data), "[REDACTED]", tc.raw)
				return
			}
			require.Contains(t, string(san.Data), "[REDACTED_SECRET]", tc.raw)
			require.False(t, hasPOCSecretPattern(string(san.Data)), string(san.Data))
			require.False(t, residualPlainCredential(string(san.Data)), string(san.Data))
			require.False(t, hasResidualCredentialPattern(san.Data, red, opts), string(san.Data))
			san2, err := Sanitize(san.Data, red, opts)
			require.NoError(t, err)
			require.Equal(t, string(san.Data), string(san2.Data))
			require.Zero(t, san2.RedactionCount)
		})
	}
}

var adversarialCredentialReproCases = []struct {
	name      string
	raw       string
	leaks     []string
	validJSON bool
}{
	// Issue 1: ASCII/Unicode whitespace and control runes between keyword and separator.
	{"CR between keyword and separator", "Authorization\r: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"formfeed between keyword and separator", "Authorization\f: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"vertical tab between keyword and separator", "password\v: Hunter2!", []string{"Hunter2!"}, false},
	{"paired split separator after CRLF formfeed", "foo: Authorization\r\n\f: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"paired split separator after bare CR", "foo: Authorization\r: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"paired split separator after vertical tab", "foo: Authorization\n\v: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"vertical tab equals password", "password\v=Hunter2!", []string{"Hunter2!"}, false},
	{"formfeed equals api key", "api_key\f=abcdef123456", []string{"abcdef123456"}, false},
	{"control noise marker CR split", "foo: Authorization\v\\[REDACTED]\r: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"CRLF controls before separator", "foo: Authorization\r\n\f\v: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},

	// Issue 2: credential keywords split across lines/escaped newlines.
	{"split authorization newline", "Author\nization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization escaped newline", "Author\\\nization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split password escaped newline", "pass\\\nword: Hunter2!", []string{"Hunter2!"}, false},
	{"split authorization CRLF", "Author\r\nization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization escaped CRLF", "Author\\\r\nization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization formfeed", "Author\fization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization space backslash newline", "Author \\\nization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization indented next line", "Author\n  ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization followed CR separator", "Author\\\nization\r: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split api key newline", "api\nkey: keyvalue123456", []string{"keyvalue123456"}, false},
	{"split api key escaped newline", "api\\\nkey: keyvalue123456", []string{"keyvalue123456"}, false},
	{"split authorization code escaped newline with space", "authorization\\\\\n code: codevalue", []string{"codevalue"}, false},
	{"split password escaped newline equals", "pass\\\nword=Hunter2!", []string{"Hunter2!"}, false},
	{"split indexed password escaped newline", "user[pass\\\nword]=Hunter2!", []string{"Hunter2!"}, false},
	{"split secretkey escaped newline", "secret\\\nkey: secval123", []string{"secval123"}, false},
	{"split compound auth escaped newline", "my_Auth\\\norization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization space", "Author ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization tab", "Author\tization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split password space", "pass word: Hunter2!", []string{"Hunter2!"}, false},
	{"split rollback preserves later keyword", "Author token: Hunter2!", []string{"Hunter2!"}, false},
	{"split rollback preserves matched later keyword", "pass token: Hunter2!", []string{"Hunter2!"}, false},

	// Issue 3: quoted value followed by delimiter + live suffix.
	{"quoted placeholder colon suffix", "password: \"[REDACTED_SECRET]\": Hunter2!", []string{"Hunter2!"}, false},
	{"quoted placeholder semicolon suffix", "password: \"[REDACTED_SECRET]\"; Hunter2!", []string{"Hunter2!"}, false},
	{"quoted secret colon suffix", "password: \"abc\": Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted redacted marker colon suffix", "password: \"[REDACTED]\": Hunter2!", []string{"Hunter2!"}, false},
	{"quoted secret semicolon suffix", "password: \"abc\"; Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"single quoted secret colon suffix", "password: 'abc': Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted secret spaced colon suffix", "password: \"abc\" : Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted header placeholder colon suffix", "Authorization: \"[REDACTED_SECRET]\": Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"quoted token colon suffix", "token: \"abc\": suffixsecret42", []string{"abc", "suffixsecret42"}, false},
	{"quoted secret comma suffix", "password: \"abc\", Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted secret pipe suffix", "password: \"abc\"|Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted secret next line separator", "password: \"abc\"\n: Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted placeholder colon suffix indented continuation", "password: \"[REDACTED_SECRET]\": Hunter2!\n  moresecret", []string{"Hunter2!", "moresecret"}, false},

	// Issue 4: camelCase composed keys and bracketed/indexed wrappers.
	{"camelCase apiKey equals", "myApiKey=keyvalue123456", []string{"keyvalue123456"}, false},
	{"camelCase someAuthorization header", "someAuthorization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"bracketed Authorization header", "[Authorization]: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"indexed password assignment", "user[password]=Hunter2!", []string{"Hunter2!"}, false},
	{"camelCase apiKey colon", "myApiKey: keyvalue123456", []string{"keyvalue123456"}, false},
	{"camelCase acronym APIKey equals", "myAPIKey=keyvalue123456", []string{"keyvalue123456"}, false},
	{"camelCase authorizationCode", "someAuthorizationCode: codevalue", []string{"codevalue"}, false},
	{"camelCase clientSecret", "clientSecret: clientsecretvalue", []string{"clientsecretvalue"}, false},
	{"camelCase accessToken", "accessToken: accesstok456", []string{"accesstok456"}, false},
	{"camelCase someAuth", "someAuth: authvalue123", []string{"authvalue123"}, false},
	{"camelCase somePass", "somePass: passvalue123", []string{"passvalue123"}, false},
	{"paren password wrapper", "(password): Hunter2!", []string{"Hunter2!"}, false},
	{"bracketed api key assignment", "[api_key]=keyvalue123456", []string{"keyvalue123456"}, false},
	{"indexed pin paren", "user(pin): 123456", []string{"123456"}, false},
	{"indexed camelCase key", "user[myApiKey]=keyvalue123456", []string{"keyvalue123456"}, false},
	{"json someAuthorization key", `{"someAuthorization":"Basic dXNlcjpwYXNz"}`, []string{"dXNlcjpwYXNz"}, true},
	{"json camelCase apiKey key", `{"myApiKey":"keyvalue123456"}`, []string{"keyvalue123456"}, true},
	{"json indexed password key", `{"user[password]":"Hunter2!"}`, []string{"Hunter2!"}, true},
	{"json bracketed Authorization key", `{"[Authorization]":"Basic dXNlcjpwYXNz"}`, []string{"dXNlcjpwYXNz"}, true},
	{"json camelCase someApiKey key", `{"someApiKey":"keyvalue123456"}`, []string{"keyvalue123456"}, true},
	{"json camelCase someAuthorizationCode key", `{"someAuthorizationCode":"codevalue"}`, []string{"codevalue"}, true},
	{"json camelCase someAuth key", `{"someAuth":"authvalue123"}`, []string{"authvalue123"}, true},
	{"json camelCase somePass key", `{"somePass":"passvalue123"}`, []string{"passvalue123"}, true},
	{"quoted secret comma quoted suffix", "password: \"abc\", \"Hunter2!\"", []string{"abc", "Hunter2!"}, false},
	{"quoted secret close brace live suffix", "password: \"abc\"} Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"quoted secret close brace colon suffix", "password: \"abc\"}: Hunter2!", []string{"abc", "Hunter2!"}, false},
	{"curly password wrapper", "{password}: Hunter2!", []string{"Hunter2!"}, false},
	{"snake authorization key", "some_authorization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"json AuthorizationHeader key", `{"AuthorizationHeader":"Basic dXNlcjpwYXNz"}`, []string{"dXNlcjpwYXNz"}, true},
	{"json paren indexed password key", `{"user(password)":"Hunter2!"}`, []string{"Hunter2!"}, true},

	// Issue 1: plain composed keys with credential component not only suffix.
	{"plain AuthorizationHeader", "AuthorizationHeader: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"plain authorization_header", "authorization_header: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"plain passwordHash", "passwordHash: Hunter2!", []string{"Hunter2!"}, false},
	{"plain x-api-key-header", "x-api-key-header: keyvalue123456", []string{"keyvalue123456"}, false},
	{"plain AuthorizationHeader equals", "AuthorizationHeader=Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"plain password_hash", "password_hash=Hunter2!", []string{"Hunter2!"}, false},
	{"plain secretValue", "secretValue: secval123", []string{"secval123"}, false},
	{"plain credentialBlob", "credentialBlob: credval123", []string{"credval123"}, false},
	{"plain proxyAuthorizationHeader", "proxyAuthorizationHeader: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"plain authorizationCodeHeader", "authorizationCodeHeader: codevalue", []string{"codevalue"}, false},
	{"plain my-api-key-header", "my-api-key-header: keyvalue123456", []string{"keyvalue123456"}, false},
	{"json AuthorizationHeader hash key", `{"AuthorizationHeader":"Basic dXNlcjpwYXNz","passwordHash":"Hunter2!"}`, []string{"dXNlcjpwYXNz", "Hunter2!"}, true},
	{"json x-api-key-header key", `{"x-api-key-header":"keyvalue123456"}`, []string{"keyvalue123456"}, true},

	// Issue 2: lowercase/uppercase concatenated composed keys.
	{"concat myapikey equals", "myapikey=keyvalue123456", []string{"keyvalue123456"}, false},
	{"concat MYAPIKEY equals", "MYAPIKEY=keyvalue123456", []string{"keyvalue123456"}, false},
	{"concat someauthorization", "someauthorization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"concat myauthorization", "myauthorization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"concat myapikey colon", "myapikey: keyvalue123456", []string{"keyvalue123456"}, false},
	{"concat MYAUTHORIZATION", "MYAUTHORIZATION: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"concat somepassword", "somepassword=Hunter2!", []string{"Hunter2!"}, false},
	{"concat xapikey", "xapikey=keyvalue123456", []string{"keyvalue123456"}, false},
	{"concat awssecretaccesskey", "awssecretaccesskey: awssecretvalue123", []string{"awssecretvalue123"}, false},
	{"json concat myapikey", `{"myapikey":"keyvalue123456"}`, []string{"keyvalue123456"}, true},
	{"json concat MYAPIKEY", `{"MYAPIKEY":"keyvalue123456"}`, []string{"keyvalue123456"}, true},
	{"json concat someauthorization", `{"someauthorization":"Basic dXNlcjpwYXNz"}`, []string{"dXNlcjpwYXNz"}, true},
	{"json concat myauthorization", `{"myauthorization":"Basic dXNlcjpwYXNz"}`, []string{"dXNlcjpwYXNz"}, true},

	// Issue 3: C1 controls, U+FFFD and invalid UTF-8.
	{"C1 U+0080 between keyword and separator", "Authorization\u0080: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"C1 U+009F between keyword and separator", "password\u009f: Hunter2!", []string{"Hunter2!"}, false},
	{"C1 U+0081 inside keyword", "Author\u0081ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"invalid UTF-8 between keyword and separator", "Authorization\x80: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"U+FFFD between keyword and separator", "Authorization\uFFFD: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"invalid UTF-8 inside keyword", "Author\x80ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"U+FFFD inside keyword", "Author\uFFFDization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"C1 equals password", "password\u009f=Hunter2!", []string{"Hunter2!"}, false},
	{"C1 after split keyword and separator", "foo: Authorization\u0080\\[REDACTED]\n: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"invalid UTF-8 with escaped split keyword", "Author\x80\\\nization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"json C1 key", "{\"Authorization\u0080\":\"Basic dXNlcjpwYXNz\"}", []string{"dXNlcjpwYXNz"}, true},
	{"json C1 passwordHash key", "{\"passwordHash\u009f\":\"Hunter2!\"}", []string{"Hunter2!"}, true},
	{"json U+FFFD key", "{\"Authorization\uFFFD\":\"Basic dXNlcjpwYXNz\"}", []string{"dXNlcjpwYXNz"}, true},
	{"json invalid UTF-8 key", "{\"Authorization\x80\":\"Basic dXNlcjpwYXNz\"}", []string{"dXNlcjpwYXNz"}, true},

	// Issue 4: keyword split continuation beyond 64 noise bytes and wrappers.
	{"split authorization 65 spaces", "Author" + strings.Repeat(" ", 65) + "ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization 65 newlines", "Author" + strings.Repeat("\n", 65) + "ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization 65 backslashes", "Author" + strings.Repeat("\\", 65) + "ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization 65 escaped newlines", "Author" + strings.Repeat("\\\n", 65) + "ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization 512 spaces", "Author" + strings.Repeat(" ", 512) + "ization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization bracket wrapper", "Author[ization]: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization bracket wrapper newline", "Author\n[ization]: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization paren wrapper", "Author(ization): Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization brace wrapper", "Author{ization}: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization nested wrappers", "Author[({ization})]: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization space bracket wrapper", "Author [ization]: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split authorization long gap bracket wrapper", "Author" + strings.Repeat(" ", 65) + "[ization]: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
	{"split password bracket wrapper", "pass[word]: Hunter2!", []string{"Hunter2!"}, false},
	{"split password paren wrapper", "pass(word)=Hunter2!", []string{"Hunter2!"}, false},
	{"wrapper around authorization before separator", "Authorization[: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, false},
}

func TestSanitizeAdversarialControlSplitQuotedComposedRepros(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	for _, tc := range adversarialCredentialReproCases {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, hasPOCSecretPattern(tc.raw), tc.raw)
			if !tc.validJSON {
				require.True(t, residualPlainCredential(tc.raw), tc.raw)
			}
			require.True(t, hasResidualCredentialPattern([]byte(tc.raw), red, opts), tc.raw)
			san, err := Sanitize([]byte(tc.raw), red, opts)
			require.NoError(t, err, tc.raw)
			require.True(t, utf8.Valid(san.Data), "sanitized output must be valid UTF-8: %q", san.Data)
			for _, leak := range tc.leaks {
				require.NotContains(t, string(san.Data), leak, tc.raw+" => "+string(san.Data))
			}
			if tc.validJSON {
				require.True(t, json.Valid(san.Data), tc.raw+" => "+string(san.Data))
			}
			require.Contains(t, string(san.Data), "[REDACTED_SECRET]", tc.raw+" => "+string(san.Data))
			require.False(t, hasPOCSecretPattern(string(san.Data)), string(san.Data))
			require.False(t, residualPlainCredential(string(san.Data)), string(san.Data))
			require.False(t, hasResidualCredentialPattern(san.Data, red, opts), string(san.Data))
			san2, err := Sanitize(san.Data, red, opts)
			require.NoError(t, err, tc.name)
			require.Equal(t, string(san.Data), string(san2.Data), tc.name)
			require.Zero(t, san2.RedactionCount, tc.name)
		})
	}
}

func TestSanitizeRepeatedSplitPatternsPerformanceBounds(t *testing.T) {
	const bound = 3 * time.Second
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	cases := []struct {
		name  string
		input string
		bad   string
	}{
		{"repeated split token", strings.Repeat("token\n: ", 100000), ": token"},
		{"repeated split authorization", strings.Repeat("Authorization\n: x\n", 100000), ": x"},
		{"long gap split authorization", "Author" + strings.Repeat(" ", 200000) + "ization: dXNlcjpwYXNz", "dXNlcjpwYXNz"},
	}
	for _, tc := range cases {
		start := time.Now()
		san, err := Sanitize([]byte(tc.input), red, opts)
		elapsed := time.Since(start)
		require.NoError(t, err, tc.name)
		require.Less(t, elapsed, bound, "%s sanitize took %s for %d bytes", tc.name, elapsed, len(tc.input))
		require.NotContains(t, string(san.Data), tc.bad, tc.name)
		require.Contains(t, string(san.Data), "[REDACTED_SECRET]", tc.name)
		require.False(t, hasResidualCredentialPattern(san.Data, red, opts), tc.name)
		startSecond := time.Now()
		san2, err2 := Sanitize(san.Data, red, opts)
		second := time.Since(startSecond)
		require.NoError(t, err2, tc.name)
		require.Less(t, second, bound, "%s second pass took %s", tc.name, second)
		require.Equal(t, string(san.Data), string(san2.Data), tc.name)
		require.Zero(t, san2.RedactionCount, tc.name)
		t.Logf("%s len=%d sanitize=%s idempotent=%s", tc.name, len(tc.input), elapsed, second)
	}
}

func TestSanitizeLargeEvidenceAndJSONPerformanceBounds(t *testing.T) {
	const bound = 3 * time.Second
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}

	repeated := strings.Repeat("password: Hunter2!\ntoken: 'abcdef\nghijkl'\n", 25000)
	benign := strings.Repeat("This is benign evidence text with some words and 12345 numbers. No credentials here today.\n", 12000)
	var jsonBuilder strings.Builder
	jsonBuilder.WriteByte('[')
	for i := 0; i < 9000; i++ {
		if i > 0 {
			jsonBuilder.WriteByte(',')
		}
		num := strconv.Itoa(i)
		jsonBuilder.WriteString(`{"id":"item-`)
		jsonBuilder.WriteString(num)
		jsonBuilder.WriteString(`","description":"ordinary evidence narrative with no credential values","count":`)
		jsonBuilder.WriteString(num)
		jsonBuilder.WriteString(`,"nested":{"alpha":"value alpha","beta":"value beta"}}`)
	}
	jsonBuilder.WriteByte(']')
	cases := []struct {
		name  string
		input string
	}{
		{"repeated-credentials", repeated},
		{"benign-text", benign},
		{"large-json", jsonBuilder.String()},
	}
	for _, tc := range cases {
		start := time.Now()
		san, err := Sanitize([]byte(tc.input), red, opts)
		elapsed := time.Since(start)
		require.NoError(t, err, tc.name)
		require.Less(t, elapsed, bound, "%s sanitize took %s for %d bytes", tc.name, elapsed, len(tc.input))
		require.False(t, hasResidualCredentialPattern(san.Data, red, opts), tc.name)
		startSecond := time.Now()
		san2, err2 := Sanitize(san.Data, red, opts)
		second := time.Since(startSecond)
		require.NoError(t, err2, tc.name)
		require.Less(t, second, bound, "%s second pass took %s", tc.name, second)
		require.Equal(t, string(san.Data), string(san2.Data), tc.name)
		require.Zero(t, san2.RedactionCount, tc.name)
		t.Logf("%s len=%d sanitize=%s idempotent=%s", tc.name, len(tc.input), elapsed, second)
	}
	repeatedClean := mustSanitize(t, repeated, red, opts)
	require.NotContains(t, string(repeatedClean), "Hunter2!")
	require.NotContains(t, string(repeatedClean), "abcdef")
	require.NotContains(t, string(repeatedClean), "ghijkl")
}

func mustSanitize(t *testing.T, input string, red *vault.Redactor, opts SanitizeOptions) []byte {
	t.Helper()
	san, err := Sanitize([]byte(input), red, opts)
	require.NoError(t, err)
	return san.Data
}

func TestSanitizeInputSizeAndDeadlineLimitsFailClosed(t *testing.T) {
	red := vault.NewRedactor()
	oversized := strings.Repeat("a", MaxSanitizeInputBytes+1)
	san, err := Sanitize([]byte(oversized), red, SanitizeOptions{RedactPII: true})
	require.ErrorIs(t, err, ErrSanitizeInputTooLarge)
	require.Equal(t, "[REDACTED]", string(san.Data))
	require.Greater(t, san.RedactionCount, 0)
	require.Contains(t, san.Warnings, "sanitize input exceeds size limit")

	expired := &sanitizeRuntime{deadline: time.Now().Add(-time.Second), nextCheck: 1}
	require.True(t, expired.expired())
	require.True(t, expired.charge(1))
	live := newSanitizeRuntime()
	require.False(t, live.expired())
}
