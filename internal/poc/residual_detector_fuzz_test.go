package poc

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/vault"
)

func residualDetectorSeeds() []string {
	seeds := []string{
		"",
		"plain benign evidence text with no credential assignment",
		"password: [REDACTED_SECRET]",
		"Authorization: [REDACTED_SECRET]",
		"foo: Authorization\n: [REDACTED_SECRET]",
		"password: \"[REDACTED_SECRET]\"",
		"password: [REDACTED_SECRET]\n[REDACTED_SECRET]",
		`{"Authorization":"[REDACTED_SECRET]"}`,
		`{"password":"[REDACTED_SECRET]","api_key":"[REDACTED_SECRET]"}`,
		`{"secretary":"secretaryvalue","credential_id":"credentialidvalue","secret_name":"secretnamevalue","oauth":"oauthvalue","token_scope_hash":"scopehash","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe","password_policy":"policysafe"}`,
		"oauth: oauthvalue",
		"secretary: secretaryvalue",
		"credential_id: credentialidvalue",
		"secret_name: secretnamevalue",
		"passing=1",
		"token_scope_hash: scopehashsafe",
		"password_policy: policysafe",
		"password: " + strings.Repeat("\\", 65) + "\"[REDACTED_SECRET]\"]",
		"{\"note\":\"{\\\"Authorization\\\": \\\"Basic dXNlcjpwYXNz\\\"}\"}",
		"{\"Cookie\": [\"session=abc123\"]}",
		"{\n  \"Authorization\":\n    \"Basic dXNlcjpwYXNz\"\n}",
		"SecretAccessKey: \"abcdef\nghijkl\"\napi_key: \"mnopqr\nstuvwx\"",
		"api_key: \"abcdef\nghijkl",
		"password: \"[REDACTED_SECRET]\": Hunter2!",
		"password: \"[REDACTED_SECRET]\"; Hunter2!",
		"password: \"abc\": Hunter2!",
		"password: [REDACTED]Hunter2!",
		"password: \\[REDACTED_SECRET]Hunter2!",
		"{\"Authorization\u0080\":\"Basic dXNlcjpwYXNz\"}",
		"{\"Authorization\x80\":\"Basic dXNlcjpwYXNz\"}",
		"Authorization\u0080: Basic dXNlcjpwYXNz",
		"Authorization\x80: Basic dXNlcjpwYXNz",
		"Authorization\uFFFD: Basic dXNlcjpwYXNz",
		"{\x9d\"00 pass!0000\":\"0\"}",
		"Author\u0081ization: Basic dXNlcjpwYXNz",
		"Author" + strings.Repeat(" ", 65) + "ization: Basic dXNlcjpwYXNz",
		"Author" + strings.Repeat("\\\n", 65) + "ization: Basic dXNlcjpwYXNz",
		"Author[({ization})]: Basic dXNlcjpwYXNz",
		"\x00\x01\xff\xfe Authorization: Basic dXNlcjpwYXNz",
		"foo\r\nbar\r\npassword: Hunter2!",
		"<p>Authorization: [REDACTED_SECRET]</p>",
		"<ol><li>f-profile: artifact HTTP response with Authorization Basic</li><li>f-profile: artifact Verified evidence</li></ol>",
	}
	for _, tc := range adversarialCredentialReproCases {
		seeds = append(seeds, tc.raw)
	}
	return seeds
}

func TestResidualDetectorSeedCorpus(t *testing.T) {
	red := vault.NewRedactor()
	red.AddSecret("Sup3rSecret!")
	opts := SanitizeOptions{RedactPII: true}
	for _, tc := range adversarialCredentialReproCases {
		require.True(t, DetectResidualCredentialLeak([]byte(tc.raw), red, opts), tc.name)
		require.NotEmpty(t, ScanCredentialResidual([]byte(tc.raw), red, opts), tc.name)
	}
	// Vault exact secret and unescaped/nested representations.
	for _, raw := range []string{
		"prefix Sup3rSecret! suffix",
		`{"note":"{\"Authorization\": \"Basic dXNlcjpwYXNz\"}"}`,
		`{\"Authorization\": \"Basic dXNlcjpwYXNz\", \"Cookie\": [\"session=abc123\"]}`,
		"password: " + strings.Repeat("\\", 65) + "Hunter2!secret",
		"<div title=\"Authorization: Basic dXNlcjpwYXNz\">ok</div>",
		"&lt;Authorization: Basic dXNlcjpwYXNz&gt;",
	} {
		require.True(t, DetectResidualCredentialLeak([]byte(raw), red, opts), raw)
	}
	// Explicit safe metadata and placeholder-only outputs stay clean.
	for _, raw := range []string{
		"[REDACTED_SECRET]", "[REDACTED]",
		"password: [REDACTED_SECRET]",
		"Authorization: [REDACTED]",
		"oauth: oauthvalue", "OAuth = oauthvalue",
		"secretary: secretaryvalue", "credential_id: credentialidvalue",
		"secret_name: secretnamevalue", "passing=1",
		"token_scope_hash: scopehashsafe", "key_fingerprint: fpsafe",
		"public_key: pubkeysafe", "key_id: kidsafe", "token_type: bearsafe",
		"password_policy: policysafe",
		`{"Authorization":"[REDACTED_SECRET]","Cookie":["[REDACTED_SECRET]"]}`,
		`{"secretary":"secretaryvalue","credential_id":"credentialidvalue","secret_name":"secretnamevalue","oauth":"oauthvalue","token_scope_hash":"scopehash","key_fingerprint":"fpsafe","public_key":"pubkeysafe","key_id":"kidsafe","token_type":"bearsafe","password_policy":"policysafe"}`,
	} {
		require.False(t, DetectResidualCredentialLeak([]byte(raw), red, opts), raw)
	}
}

func assertSanitizeFailClosedProperty(t *testing.T, input []byte, red *vault.Redactor, opts SanitizeOptions) {
	t.Helper()
	san, err := Sanitize(input, red, opts)
	if err != nil {
		if !errors.Is(err, ErrResidualSecret) && !errors.Is(err, ErrSanitizeInputTooLarge) && !errors.Is(err, ErrSanitizeDeadlineExceeded) {
			t.Fatalf("unexpected sanitize error: %v (input=%q)", err, input)
		}
		if !utf8.Valid(san.Data) {
			t.Fatalf("fail-closed output is not valid UTF-8: %q", san.Data)
		}
		if string(san.Data) != "[REDACTED]" && DetectResidualCredentialLeak(san.Data, red, opts) {
			t.Fatalf("fail-closed output still suspicious: %q", san.Data)
		}
		if red.RedactString(string(san.Data)) != string(san.Data) {
			t.Fatalf("fail-closed output contains vault secret: %q", san.Data)
		}
		return
	}
	if !utf8.Valid(san.Data) {
		t.Fatalf("sanitize returned invalid UTF-8: %q", san.Data)
	}
	if red.RedactString(string(san.Data)) != string(san.Data) {
		t.Fatalf("sanitize returned vault secret: %q", san.Data)
	}
	if DetectResidualCredentialLeak(san.Data, red, opts) {
		t.Fatalf("sanitize returned detector-suspicious output: findings=%v input=%q output=%q",
			ScanCredentialResidual(san.Data, red, opts), input, san.Data)
	}
	if json.Valid(input) && !json.Valid(san.Data) {
		t.Fatalf("valid JSON input produced invalid JSON output: input=%q output=%q", input, san.Data)
	}
	san2, err2 := Sanitize(san.Data, red, opts)
	if err2 != nil {
		t.Fatalf("second sanitize pass failed: %v input=%q output=%q", err2, input, san.Data)
	}
	if !bytes.Equal(san.Data, san2.Data) || san2.RedactionCount != 0 {
		t.Fatalf("sanitizer not idempotent: input=%q first=%q second=%q count=%d", input, san.Data, san2.Data, san2.RedactionCount)
	}
}

func FuzzSanitizeFailClosedInvariant(f *testing.F) {
	for _, seed := range residualDetectorSeeds() {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 64<<10 {
			t.Skip()
		}
		red := vault.NewRedactor()
		red.AddSecret("FuzzVaultSecret!42")
		assertSanitizeFailClosedProperty(t, input, red, SanitizeOptions{RedactPII: true})
	})
}

func FuzzResidualDetector(f *testing.F) {
	for _, seed := range residualDetectorSeeds() {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 64<<10 {
			t.Skip()
		}
		red := vault.NewRedactor()
		red.AddSecret("FuzzVaultSecret!42")
		opts := SanitizeOptions{RedactPII: true}
		hit := DetectResidualCredentialLeak(input, red, opts)
		findings := ScanCredentialResidual(input, red, opts)
		if hit != (len(findings) > 0) {
			t.Fatalf("detector boolean/scanner disagree: hit=%v findings=%v input=%q", hit, findings, input)
		}
		assertSanitizeFailClosedProperty(t, input, red, opts)
		if !hit {
			// Independent detector clean implies the sanitizer must not fail
			// closed for residual credential content.
			san, err := Sanitize(input, red, opts)
			if errors.Is(err, ErrResidualSecret) {
				t.Fatalf("sanitizer failed closed on detector-clean input=%q output=%q", input, san.Data)
			}
		}
	})
}
