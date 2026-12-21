package report

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/poc"
	"pwnix/internal/vault"
)

func TestReportSanitizerFailClosedNeverReintroducesRawInput(t *testing.T) {
	orig := sanitizeReportText
	defer func() { sanitizeReportText = orig }()
	sanitizeReportText = func(data []byte, redactor *vault.Redactor, opts poc.SanitizeOptions) (poc.SanitizeResult, error) {
		return poc.SanitizeResult{Data: []byte("[REDACTED]"), RedactionCount: 1, Warnings: []string{"residual credential pattern blocked"}}, poc.ErrResidualSecret
	}
	s := newReportSanitizer(vault.NewRedactor(), true)
	raw := "Authorization: Basic dXNlcjpwYXNz password: Hunter2!"
	out := s.sanitize(raw)
	require.Equal(t, "[REDACTED]", out)
	require.NotContains(t, out, "dXNlcjpwYXNz")
	require.NotContains(t, out, "Hunter2!")
	require.NotContains(t, out, raw)
}

func TestReportSanitizerFailClosedEmptyErrorDataUsesMarker(t *testing.T) {
	orig := sanitizeReportText
	defer func() { sanitizeReportText = orig }()
	sanitizeReportText = func(data []byte, redactor *vault.Redactor, opts poc.SanitizeOptions) (poc.SanitizeResult, error) {
		return poc.SanitizeResult{}, poc.ErrResidualSecret
	}
	s := newReportSanitizer(vault.NewRedactor(), true)
	out := s.sanitize("password: Hunter2!")
	require.Equal(t, "[REDACTED]", out)
	require.NotContains(t, out, "Hunter2!")
}
