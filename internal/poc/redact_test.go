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
	for _, leak := range []string{"user@example.com", "+1-555-123-4567", "dXNlcjpwYXNz", "value4"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var keyObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &keyObj))
	require.Equal(t, "value1", keyObj["[USER_EMAIL]"])
	require.Equal(t, "value2", keyObj["[PHONE]"])
	require.Equal(t, "value3", keyObj["Authorization: [REDACTED_SECRET]"])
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
	for _, leak := range []string{"Hunter2!", "opaque", "dXNlcjpwYXNz"} {
		require.NotContains(t, string(san.Data), leak)
	}
	var markerObj map[string]any
	require.NoError(t, json.Unmarshal(san.Data, &markerObj))
	require.Equal(t, "[REDACTED_SECRET]", markerObj["password[REDACTED]evil"])
	require.Equal(t, "[REDACTED_SECRET]", markerObj["token[REDACTED_SECRET]"])
	require.Equal(t, "[REDACTED_SECRET]", markerObj["Authorization[REDACTED]"])
	require.Equal(t, "value3", markerObj["Authorization: [REDACTED_SECRET]"])
	require.False(t, hasPOCSecretPattern(string(san.Data)))
	idempotent(t, san.Data)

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
