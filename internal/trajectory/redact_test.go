package trajectory_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/trajectory"
	"rtresearch/internal/vault"
)

func TestSanitizeForCaptureRedactsSecrets(t *testing.T) {
	r := vault.NewRedactor()
	r.AddSecret("Sup3rSecret!")
	out, err := trajectory.SanitizeForCapture(r, []byte("Authorization: Bearer sk-1234567890abcdef\npw=Sup3rSecret!\nmail a@b.com\nSet-Cookie: sid=abc"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "sk-1234567890abcdef")
	require.NotContains(t, string(out), "Sup3rSecret!")
	require.NotContains(t, string(out), "a@b.com")
	require.NotContains(t, string(out), "sid=abc")
	require.Contains(t, string(out), "[REDACTED]")

	out, err = trajectory.SanitizeForCapture(nil, []byte("x"))
	require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
	require.Nil(t, out)
}

func TestSanitizeForCaptureRedactsInlineCookieHeadersAndKeepsJSON(t *testing.T) {
	r := vault.NewRedactor()
	cases := []struct {
		name  string
		input string
		bad   []string
	}{
		{
			name:  "secret second pair",
			input: `{"note":"Cookie: theme=dark; session=inline-cookie-secret; Path=/"}`,
			bad:   []string{"theme=dark", "inline-cookie-secret", "Path=/"},
		},
		{
			name:  "secret third pair",
			input: `{"note":"Cookie: a=1; b=2; session=inline-third-secret"}`,
			bad:   []string{"a=1", "b=2", "inline-third-secret"},
		},
		{
			name:  "set-cookie attributes",
			input: `{"header":"Set-Cookie: theme=dark; session=inline-set-cookie-secret; HttpOnly; Path=/"}`,
			bad:   []string{"theme=dark", "inline-set-cookie-secret", "HttpOnly"},
		},
		{
			name:  "escaped quote and backslash",
			input: `{"note":"Cookie: session=abc\"def\\tail"}`,
			bad:   []string{"abc", "def", "tail"},
		},
		{
			name:  "escaped backslash before closing quote",
			input: `{"note":"Cookie: session=abc\\"}`,
			bad:   []string{"abc"},
		},
		{
			name:  "json cookie key",
			input: `{"cookie":"session=json-key-secret","other":"keep"}`,
			bad:   []string{"json-key-secret"},
		},
		{
			name:  "apostrophe inside json string",
			input: `{"note":"Cookie: session=abc'def-apostrophe-secret"}`,
			bad:   []string{"abc", "def-apostrophe-secret"},
		},
		{
			name:  "apostrophe value inside json string",
			input: `{"note":"Cookie: 'tis-json-apostrophe-secret"}`,
			bad:   []string{"tis-json-apostrophe-secret"},
		},
		{
			name:  "nested escaped json header name",
			input: `{"note":"request headers: {\"Cookie\":\"session=NESTEDLEAK9009\"}"}`,
			bad:   []string{"NESTEDLEAK9009"},
		},
		{
			name:  "empty json cookie value",
			input: `{"note":"Cookie: ","other":"keep"}`,
			bad:   []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := trajectory.SanitizeForCapture(r, []byte(tc.input))
			require.NoError(t, err)
			require.True(t, json.Valid(out), "inline cookie redaction must keep JSON parseable: %s", out)
			var decoded map[string]string
			require.NoError(t, json.Unmarshal(out, &decoded))
			for _, value := range decoded {
				for _, bad := range tc.bad {
					require.NotContains(t, value, bad, "leaked %q in %s", bad, out)
				}
			}
		})
	}

	// An empty JSON value keeps the outer closing quote and still marks the
	// header value as redacted without corrupting the document.
	empty, err := trajectory.SanitizeForCapture(r, []byte(`{"note":"Cookie: ","other":"keep"}`))
	require.NoError(t, err)
	var emptyDoc map[string]string
	require.NoError(t, json.Unmarshal(empty, &emptyDoc))
	require.Equal(t, "keep", emptyDoc["other"])
	require.Contains(t, emptyDoc["note"], "[REDACTED]")

	// Plain-text headers redact every pair through the end of the line. These
	// cases use a prefix, so they exercise the inline scanner rather than the
	// line-start header regex.
	plainCases := []struct {
		name  string
		input string
		bad   []string
	}{
		{"line start", "Cookie: theme=dark; session=plain-second-secret\nnext line", []string{"theme=dark", "plain-second-secret"}},
		{"quoted value and attributes", `prefix Cookie: "a=1"; b=2; session=plain-quoted-secret`, []string{"a=1", "b=2", "plain-quoted-secret"}},
		{"folded name", "prefix Cookie\n: session=FOLDEDNAME", []string{"FOLDEDNAME"}},
		{"folded value", "prefix Cookie :\nsession=FOLDEDVALUE", []string{"FOLDEDVALUE"}},
		{"prose quote cookie", `He said "Cookie: "LEAKPLAIN"`, []string{"LEAKPLAIN"}},
		{"prose quote set-cookie", `notes "Set-Cookie: "ABC123"`, []string{"ABC123"}},
	}
	for _, tc := range plainCases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := trajectory.SanitizeForCapture(r, []byte(tc.input))
			require.NoError(t, err)
			for _, bad := range tc.bad {
				require.NotContains(t, string(out), bad, "leaked %q in %s", bad, out)
			}
		})
	}
}

func TestSanitizeForCapturePatternsPreserveIPsAndMarkers(t *testing.T) {
	r := vault.NewRedactor()
	// A short exact secret must never corrupt already-present markers.
	r.AddSecret("RED")

	input := strings.Join([]string{
		"target 10.10.14.7 and 192.168.1.20:8080 https://10.0.0.5/login",
		"Authorization: Basic dXNlcjpwYXNz",
		"cookie: session=abc123; theme=dark",
		"Set-Cookie: sid=xyz789; HttpOnly",
		"PASSWORD=hunter2&keep=1",
		"password: short",
		"pw = \"quoted secret value\"",
		"contact alice.smith+test@example.co.uk or bob@sub.example.io",
		"keep marker [REDACTED] and word RED",
	}, "\n")

	out, err := trajectory.SanitizeForCapture(r, []byte(input))
	require.NoError(t, err)
	s := string(out)

	// Credentials, cookies and emails are removed.
	for _, secret := range []string{
		"dXNlcjpwYXNz",
		"session=abc123",
		"theme=dark",
		"sid=xyz789",
		"HttpOnly",
		"hunter2",
		"keep=1",
		"password: short",
		"short",
		"quoted secret value",
		"alice.smith+test@example.co.uk",
		"bob@sub.example.io",
	} {
		require.NotContains(t, s, secret)
	}
	require.Contains(t, s, "[REDACTED]")
	// The pre-existing marker survives even with an exact secret named RED.
	require.Contains(t, s, "keep marker [REDACTED]")
	require.Contains(t, s, "word [REDACTED]")
	// IPv4 addresses and URLs must remain available for training.
	require.Contains(t, s, "10.10.14.7")
	require.Contains(t, s, "192.168.1.20:8080")
	require.Contains(t, s, "https://10.0.0.5/login")
}

func TestSanitizeForCaptureEmptyInputAndInputNotMutated(t *testing.T) {
	r := vault.NewRedactor()

	nilOut, err := trajectory.SanitizeForCapture(nil, []byte{})
	require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
	require.Nil(t, nilOut)

	out, err := trajectory.SanitizeForCapture(r, []byte{})
	require.NoError(t, err)
	require.Empty(t, out)

	input := []byte("Authorization: Bearer sk-abcdefgh12345678\nsecret password=topsecret")
	original := append([]byte(nil), input...)
	out, err = trajectory.SanitizeForCapture(r, input)
	require.NoError(t, err)
	require.Equal(t, original, input, "sanitize must not mutate its input")
	require.NotContains(t, string(out), "sk-abcdefgh12345678")
	require.NotContains(t, string(out), "topsecret")
}

func TestSanitizeForCaptureCapsOutput(t *testing.T) {
	r := vault.NewRedactor()

	// Exactly at the cap: no truncation marker.
	exact := bytes.Repeat([]byte("a"), trajectory.MaxCaptureBytes)
	out, err := trajectory.SanitizeForCapture(r, exact)
	require.NoError(t, err)
	require.Len(t, out, trajectory.MaxCaptureBytes)
	require.False(t, bytes.HasSuffix(out, []byte(trajectory.TruncationMarker)))

	// Over the cap: truncated to MaxCaptureBytes then marker appended.
	over := bytes.Repeat([]byte("a"), trajectory.MaxCaptureBytes+100)
	out, err = trajectory.SanitizeForCapture(r, over)
	require.NoError(t, err)
	require.Len(t, out, trajectory.MaxCaptureBytes+len(trajectory.TruncationMarker))
	require.True(t, bytes.HasSuffix(out, []byte("\n[TRUNCATED]")))
	require.Equal(t, over[:trajectory.MaxCaptureBytes], out[:trajectory.MaxCaptureBytes])
}
