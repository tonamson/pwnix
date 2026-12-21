package poc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/vault"
)

var decodedJSONSecretRepros = []struct {
	name   string
	raw    string
	leaks  []string
	isJSON bool
}{
	{
		name:   "json unicode escaped vault secret",
		raw:    `{"note":"Sup3r\u0053ecret!"}`,
		leaks:  []string{"Sup3rSecret!"},
		isJSON: true,
	},
	{
		name:   "json unicode escaped sk token",
		raw:    `{"note":"sk-abcdefg\u0068"}`,
		leaks:  []string{"sk-abcdefgh"},
		isJSON: true,
	},
	{
		name:   "json unicode escaped email",
		raw:    `{"note":"alice\u0040example.com"}`,
		leaks:  []string{"alice@example.com"},
		isJSON: true,
	},
	{
		name:   "json unicode escaped aws access key",
		raw:    `{"note":"AKIAABCDEFGHIJKLMN\u004fP"}`,
		leaks:  []string{"AKIAABCDEFGHIJKLMNOP"},
		isJSON: true,
	},
	{
		name:   "allowlisted key decoded vault secret value",
		raw:    `{"secret_name":"Sup3r\u0053ecret!"}`,
		leaks:  []string{"Sup3rSecret!"},
		isJSON: true,
	},
	{
		name:   "json array unicode escaped vault secret",
		raw:    `{"items":["Sup3r\u0053ecret!"]}`,
		leaks:  []string{"Sup3rSecret!"},
		isJSON: true,
	},
	{
		name:   "embedded json unicode escaped vault secret plain prefix",
		raw:    `prefix {"note":"Sup3r\u0053ecret!"} suffix`,
		leaks:  []string{"Sup3rSecret!"},
		isJSON: false,
	},
	{
		name:   "embedded json unicode escaped sk token plain prefix",
		raw:    `prefix {"note":"sk-abcdefg\u0068"} suffix`,
		leaks:  []string{"sk-abcdefgh"},
		isJSON: false,
	},
	{
		name:   "escaped json layer unicode secret",
		raw:    `{\"note\":\"Sup3r\\u0053ecret!\"}`,
		leaks:  []string{"Sup3rSecret!"},
		isJSON: false,
	},
}

func TestResidualDetectorDecodedJSONSecretsAndEmbeddedFragments(t *testing.T) {
	red := vault.NewRedactor()
	red.AddSecret("Sup3rSecret!")
	opts := SanitizeOptions{RedactPII: true}
	for _, tc := range decodedJSONSecretRepros {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, DetectResidualCredentialLeak([]byte(tc.raw), red, opts), tc.raw)
			require.NotEmpty(t, ScanCredentialResidual([]byte(tc.raw), red, opts), tc.raw)
			require.True(t, hasResidualCredentialPattern([]byte(tc.raw), red, opts), tc.raw)
			san, err := Sanitize([]byte(tc.raw), red, opts)
			require.True(t, utf8.Valid(san.Data), "output must be valid UTF-8: %q", san.Data)
			if err != nil {
				require.ErrorIs(t, err, ErrResidualSecret, tc.name)
				require.Equal(t, "[REDACTED]", string(san.Data), tc.name)
				return
			}
			for _, leak := range tc.leaks {
				require.NotContains(t, string(san.Data), leak, tc.raw+" => "+string(san.Data))
			}
			require.False(t, DetectResidualCredentialLeak(san.Data, red, opts), string(san.Data))
			if tc.isJSON {
				require.True(t, json.Valid(san.Data), string(san.Data))
			}
			san2, err2 := Sanitize(san.Data, red, opts)
			require.NoError(t, err2)
			require.Equal(t, string(san.Data), string(san2.Data))
			require.Zero(t, san2.RedactionCount)
		})
	}
}

func TestSanitizePathologicalPrefixTokensLinearAndDeadlineFailClosed(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	for _, size := range []int{64 << 10, 256 << 10, 1 << 20} {
		input := strings.Repeat("a: a ", size/5)
		start := time.Now()
		san, err := Sanitize([]byte(input), red, opts)
		elapsed := time.Since(start)
		require.NoError(t, err, "size=%d", size)
		require.Equal(t, input, string(san.Data), "size=%d", size)
		require.Less(t, elapsed, 3*time.Second, "pathological input size=%d took %s", size, elapsed)
		t.Logf("pathological size=%d len=%d elapsed=%s", size, len(input), elapsed)
	}

	rt := &sanitizeRuntime{deadline: time.Now().Add(5 * time.Millisecond), nextCheck: 64 << 10}
	input := strings.Repeat("a: a ", (1<<20)/5)
	start := time.Now()
	_, _ = sanitizeTextOnceWithRuntime([]byte(input), red, opts, rt)
	elapsed := time.Since(start)
	require.True(t, rt.expired(), "deadline should trip during pathological scan")
	require.Less(t, elapsed, time.Second, "deadline tripped after %s", elapsed)
	t.Logf("pathological deadline len=%d elapsed=%s", len(input), elapsed)
}

func TestDecodedJSONSecretSanitizeErrorIsFailClosedOnly(t *testing.T) {
	red := vault.NewRedactor()
	red.AddSecret("Sup3rSecret!")
	opts := SanitizeOptions{RedactPII: true}
	for _, tc := range decodedJSONSecretRepros {
		san, err := Sanitize([]byte(tc.raw), red, opts)
		if err != nil {
			require.True(t, errors.Is(err, ErrResidualSecret), tc.name)
			require.Equal(t, "[REDACTED]", string(san.Data), tc.name)
			require.False(t, DetectResidualCredentialLeak(san.Data, red, opts), tc.name)
		} else {
			require.False(t, DetectResidualCredentialLeak(san.Data, red, opts), tc.name)
		}
	}
}

func TestResidualDetectorClauseAndLineBoundaries(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	// A path token like /etc/passwd in an earlier field must not be joined
	// across ';' or ',' to a later unrelated key's assignment.
	for _, raw := range []string{
		"- Artifact ID: `../../etc/passwd`; kind: artifact; provenance: ../../etc/passwd",
		"- Detection Guidance: Alert on 200 to /admin without session\n- CVE References: CVE-2021-41773",
		"- Default Budget Tokens: 50000",
	} {
		require.Nil(t, ScanCredentialResidual([]byte(raw), red, opts), raw)
	}
	// Split keywords and real assignments remain detected.
	for _, raw := range []string{
		"pass\nword: Hunter2!",
		"Author\\\nization: Basic dXNlcjpwYXNz",
		"foo: password\n: Hunter2!",
		"id: foo; password: Hunter2!",
	} {
		require.NotEmpty(t, ScanCredentialResidual([]byte(raw), red, opts), raw)
	}
}

func TestResidualDetectorCompoundSplitKeywordBoundaries(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	cases := []struct {
		name string
		raw  string
		leak string
	}{
		{"newline password plural", "pass\nwords: Hunter2!", "Hunter2!"},
		{"newline password underscore suffix", "pass\nword_hash: Hunter2!", "Hunter2!"},
		{"newline authorization underscore suffix", "Author\nization_header: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"comma split password", "pass,word: Hunter2!", "Hunter2!"},
		{"semicolon split password", "pass;word: Hunter2!", "Hunter2!"},
		{"comma split password compound suffix", "pass,word_hash: Hunter2!", "Hunter2!"},
		{"semicolon split password compound suffix", "pass;word_hash: Hunter2!", "Hunter2!"},
		{"comma split authorization compound suffix", "Author,ization_header: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"semicolon split authorization compound suffix", "Author;ization_header: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			labels := ScanCredentialResidual([]byte(tc.raw), red, opts)
			require.Equal(t, []string{"credential_assignment"}, labels, tc.raw)
			san, err := Sanitize([]byte(tc.raw), red, opts)
			if err != nil {
				require.ErrorIs(t, err, ErrResidualSecret, tc.raw)
				return
			}
			require.NotContains(t, string(san.Data), tc.leak, tc.raw)
			require.False(t, DetectResidualCredentialLeak(san.Data, red, opts), string(san.Data))
			san2, err2 := Sanitize(san.Data, red, opts)
			require.NoError(t, err2)
			require.Equal(t, string(san.Data), string(san2.Data))
			require.Zero(t, san2.RedactionCount)
		})
	}

	for _, raw := range []string{
		"- Detection Guidance: Alert on 200 to /admin without session\n- CVE References: CVE-2021-41773",
		"session\nCVE References: CVE-2021-41773",
		"- Artifact ID: `../../etc/passwd`; kind: artifact; provenance: ../../etc/passwd",
		"- Default Budget Tokens: 50000",
	} {
		require.Nil(t, ScanCredentialResidual([]byte(raw), red, opts), raw)
	}
}

func TestSanitizeInvalidUTF8QuotedKeyIdempotent(t *testing.T) {
	red := vault.NewRedactor()
	opts := SanitizeOptions{RedactPII: true}
	cases := []struct {
		name string
		raw  string
	}{
		{"leading C1 before sensitive key", "{\x9d\"00 pass!0000\":\"0\"}"},
		{"leading C1 before authorization key", "{\x80\"00 pass!0000\":\"0\"}"},
		{"C1 inside sensitive key", "{\"\x9d00 pass!0000\":\"0\"}"},
		{"leading C1 before authorization header", "{\x9d\"Authorization\":\"Basic dXNlcjpwYXNz\"}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			san, err := Sanitize([]byte(tc.raw), red, opts)
			require.NoError(t, err, tc.raw)
			require.True(t, utf8.Valid(san.Data), "%q => %q", tc.raw, san.Data)
			require.False(t, DetectResidualCredentialLeak(san.Data, red, opts), "%q => %q", tc.raw, san.Data)
			require.Contains(t, string(san.Data), redactedSecretPlaceholder, "%q => %q", tc.raw, san.Data)
			require.NotContains(t, string(san.Data), `:"0"`, "%q => %q", tc.raw, san.Data)
			require.NotContains(t, string(san.Data), "dXNlcjpwYXNz", "%q => %q", tc.raw, san.Data)
			san2, err2 := Sanitize(san.Data, red, opts)
			require.NoError(t, err2, "%q", tc.raw)
			require.Equal(t, string(san.Data), string(san2.Data), "%q", tc.raw)
			require.Zero(t, san2.RedactionCount, "%q", tc.raw)
		})
	}
}
