package report

import (
	"pwnix/internal/poc"
	"pwnix/internal/vault"
)

// reportSanitizer applies the shared U4 redaction floor (vault exact secrets,
// Authorization/Cookie/API-key/private-key/JWT patterns) and, unless
// explicitly disabled, PII placeholders before text enters the canonical
// document. Placeholders use plain-text square brackets so rendered Markdown,
// JSON and standalone HTML can never be turned into raw tags by post-render
// sanitization.
type reportSanitizer struct {
	redactor  *vault.Redactor
	redactPII bool
}

func newReportSanitizer(redactor *vault.Redactor, redactPII bool) reportSanitizer {
	return reportSanitizer{redactor: redactor, redactPII: redactPII}
}

var sanitizeReportText = poc.Sanitize

func (s reportSanitizer) sanitize(input string) string {
	if s.redactor == nil {
		return input
	}
	san, err := sanitizeReportText([]byte(input), s.redactor, poc.SanitizeOptions{RedactPII: s.redactPII})
	if err != nil {
		// Fail closed: never fall back to raw input or a weaker redactor.
		if len(san.Data) > 0 {
			return string(san.Data)
		}
		return "[REDACTED]"
	}
	return string(san.Data)
}

func (s reportSanitizer) inline(input string, max int) string {
	return neutralizeUntrustedText(sanitizeInline(s.sanitize(input), max))
}

func (s reportSanitizer) multiline(input string, max int) string {
	return neutralizeUntrustedText(sanitizeMultiline(s.sanitize(input), max))
}
