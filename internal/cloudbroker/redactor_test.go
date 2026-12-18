package cloudbroker

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactorExactTokens(t *testing.T) {
	r := NewRedactor([]string{
		"short",
		"super.secret+token[1]",
		"longer-secret-value-that-overlaps",
		"secret",
		"",
	})
	in := "a short b super.secret+token[1] c longer-secret-value-that-overlaps d secret e"
	out := r.RedactString(in)
	require.NotContains(t, out, "super.secret+token[1]")
	require.NotContains(t, out, "longer-secret-value-that-overlaps")
	require.NotContains(t, out, "short")
	require.NotContains(t, out, "secret")
	require.Contains(t, out, RedactedMarker)
	require.Equal(t,
		"a [REDACTED] b [REDACTED] c [REDACTED] d [REDACTED] e",
		out,
	)

	// Empty input and nil redactor still apply built-in patterns.
	require.Equal(t, "", r.RedactString(""))
	require.Equal(t, "", (*Redactor)(nil).RedactString(""))
	builtin := (*Redactor)(nil).RedactString("AKIAABCDEFGHIJKLMNOP")
	require.NotContains(t, builtin, "AKIAABCDEFGHIJKLMNOP")
	require.Contains(t, builtin, RedactedMarker)
}

func TestRedactorPatterns(t *testing.T) {
	r := NewRedactor(nil)

	// AWS access key: AKIA + 16 uppercase alphanumerics.
	out := r.RedactString("key=AKIAABCDEFGHIJKLMNOP trailing")
	require.NotContains(t, out, "AKIAABCDEFGHIJKLMNOP")
	require.Contains(t, out, RedactedMarker)
	// Non-matching variants are not touched by the access-key pattern.
	require.Contains(t, r.RedactString("AKIAabcdefghijklmnop"), "AKIAabcdefghijklmnop")
	require.Contains(t, r.RedactString("AKIAABCDEFGHIJKLMNO"), "AKIAABCDEFGHIJKLMNO")
	require.Contains(t, r.RedactString("XAKIAABCDEFGHIJKLMNOP"), "AKIAABCDEFGHIJKLMNOP")

	// AWS secret access key assignments, case-insensitive, quoted or not.
	awsSamples := []string{
		`aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
		`AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
		`{"aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		`aws_secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'`,
	}
	for _, sample := range awsSamples {
		redacted := r.RedactString(sample)
		require.NotContains(t, redacted, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", sample)
		require.Contains(t, redacted, RedactedMarker, sample)
	}

	// Case-insensitive password/secret/token/client_secret/private_key
	// assignments.
	assignmentSamples := []string{
		`password=hunter2`,
		`PASSWORD: hunter2`,
		`{"password": "hunter2"}`,
		`secret = hunter2`,
		`"secret":"hunter2"`,
		`token: hunter2`,
		`access_token="hunter2"`,
		`client_secret = hunter2`,
		`"client_secret": "hunter2"`,
		`private_key = hunter2`,
	}
	for _, sample := range assignmentSamples {
		redacted := r.RedactString(sample)
		require.NotContains(t, redacted, "hunter2", sample)
		require.Contains(t, redacted, RedactedMarker, sample)
	}

	// Bearer tokens.
	out = r.RedactString("Authorization: Bearer abcDEF123._-+/= tail")
	require.NotContains(t, out, "abcDEF123._-+/=")
	require.Contains(t, out, RedactedMarker)

	// Private key PEM block.
	pem := "before -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n after"
	out = r.RedactString(pem)
	require.NotContains(t, out, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")
	require.NotContains(t, out, "BEGIN PRIVATE KEY")
	require.Contains(t, out, RedactedMarker)
	require.Contains(t, out, "before ")
	require.Contains(t, out, " after")

	// JSON-escaped PEM inside a private_key assignment.
	escapedPEM := `{"private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"}`
	out = r.RedactString(escapedPEM)
	require.NotContains(t, out, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")
	require.NotContains(t, out, "BEGIN PRIVATE KEY")
	require.Contains(t, out, RedactedMarker)

	// JSON nested/trailing content does not leak.
	out = r.RedactString(`{"nested":{"client_secret":"s3cr3t-value"},"ok":"visible"}`)
	require.NotContains(t, out, "s3cr3t-value")
	require.Contains(t, out, "visible")
	require.Contains(t, out, RedactedMarker)
}

func TestRedactorBytesAndIdempotence(t *testing.T) {
	r := NewRedactor([]string{"exact-secret-token"})

	input := []byte("exact-secret-token password=hunter2 AKIAABCDEFGHIJKLMNOP")
	original := append([]byte(nil), input...)
	out := r.RedactBytes(input)
	require.Equal(t, original, input, "RedactBytes must not mutate its input")
	require.NotContains(t, string(out), "exact-secret-token")
	require.NotContains(t, string(out), "hunter2")
	require.NotContains(t, string(out), "AKIAABCDEFGHIJKLMNOP")
	require.Contains(t, string(out), RedactedMarker)

	// Re-redacting is stable (fixed marker does not grow).
	again := r.RedactString(string(out))
	require.Equal(t, string(out), again)

	require.Equal(t, []byte(nil), r.RedactBytes(nil))
	require.Empty(t, r.RedactBytes([]byte{}))
}
