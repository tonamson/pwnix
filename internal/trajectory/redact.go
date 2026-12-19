package trajectory

import (
	"errors"
	"regexp"

	"rtresearch/internal/vault"
)

// ErrRedactorRequired is returned by SanitizeForCapture when no redactor is
// supplied. Capture fails closed: nil redactor never yields raw bytes.
var ErrRedactorRequired = errors.New("trajectory: redactor is required for capture sanitization")

// MaxCaptureBytes is the default output cap for SanitizeForCapture (2 MiB,
// matching DefaultMaxBlobBytes). Oversized output is truncated to this many
// bytes and TruncationMarker is appended.
const MaxCaptureBytes = 2 << 20

// captureExtraPatterns are applied after the vault redactor to catch PII and
// credential shapes beyond its default pattern set. IPv4 addresses and target
// hostnames are intentionally preserved for training data. Existing
// vault.RedactionMarker occurrences are left intact.
var captureExtraPatterns = []*regexp.Regexp{
	// Cookie headers: redact the whole header line (session IDs, tracking).
	regexp.MustCompile(`(?im)^[ \t]*(?:set-cookie|cookie)[ \t]*:[^\r\n]*`),
	// Inline cookie headers outside header position (JSON strings, curl -H,
	// model output fields). Quotes are excluded so JSON stays parseable.
	regexp.MustCompile(`(?i)\b(?:set-cookie|cookie)\s*:\s*[^\s"']+(?:\s*;\s*[^\s"']+)*`),
	// Authorization header lines: redact the whole line.
	regexp.MustCompile(`(?im)^[ \t]*(?:proxy-)?authorization[ \t]*:[^\r\n]*`),
	// Inline Authorization values outside header position (e.g. curl -H).
	regexp.MustCompile(`(?i)\bauthorization\s*:\s*(?:bearer|basic|digest|token)\s+[^\s"']+`),
	// Supplemental password assignments (both = and :, quoted or bare).
	regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|pw)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;]+)`),
	// Email addresses.
	regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
}

// SanitizeForCapture redacts secrets and PII from captured content before it
// is persisted or emitted. It requires a non-nil redactor and returns
// ErrRedactorRequired otherwise; callers must drop/skip the capture on error
// rather than falling back to raw data. It runs vault.Redactor.RedactBytes,
// then explicit cookie/Authorization/password/email patterns, preserves
// [REDACTED] markers, does not scrub IPv4 addresses, and caps output at
// MaxCaptureBytes plus TruncationMarker.
func SanitizeForCapture(redactor *vault.Redactor, data []byte) ([]byte, error) {
	if redactor == nil {
		return nil, ErrRedactorRequired
	}
	out := redactor.RedactBytes(data)
	s := string(out)
	for _, re := range captureExtraPatterns {
		s = re.ReplaceAllString(s, vault.RedactionMarker)
	}
	out = []byte(s)
	if len(out) > MaxCaptureBytes {
		capped := make([]byte, 0, MaxCaptureBytes+len(TruncationMarker))
		capped = append(capped, out[:MaxCaptureBytes]...)
		capped = append(capped, TruncationMarker...)
		out = capped
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}
