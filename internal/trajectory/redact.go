package trajectory

import (
	"errors"
	"regexp"
	"strings"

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
	// Authorization header lines: redact the whole line.
	regexp.MustCompile(`(?im)^[ \t]*(?:proxy-)?authorization[ \t]*:[^\r\n]*`),
	// Inline Authorization values outside header position (e.g. curl -H).
	regexp.MustCompile(`(?i)\bauthorization\s*:\s*(?:bearer|basic|digest|token)\s+[^\s"']+`),
	// Supplemental password assignments (both = and :, quoted or bare).
	regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|pw)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;]+)`),
	// Email addresses.
	regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
}

// redactInlineCookieHeaders replaces the full value of inline Cookie and
// Set-Cookie headers, including every semicolon-separated attribute pair. It
// is deliberately a scanner rather than a regexp:
//   - JSON-escaped header keys (`\"Cookie\":`) and escaped values/quotes are
//     recognized; JSON-context values stop only at the outer unescaped quote.
//   - Plain-text values stop at an unescaped matching quote or a line break.
//   - A folded header name/value may cross one newline before the colon or
//     value, matching the old flexible whitespace behavior.
//   - Quote delimiters are preserved so sanitized JSON remains parseable.
func redactInlineCookieHeaders(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		start, colon, ok := findInlineCookieHeader(s, i)
		if !ok {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i:start])
		// Keep the header name, optional key quote and folded whitespace.
		b.WriteString(s[start : colon+1])
		i = colon + 1
		prefixStart := i
		i = skipCookieSpaces(s, i)
		if i < len(s) && (s[i] == '\n' || s[i] == '\r') {
			i = skipOneCookieNewline(s, i)
			i = skipCookieSpaces(s, i)
		}
		b.WriteString(s[prefixStart:i])
		if i >= len(s) {
			b.WriteString(vault.RedactionMarker)
			continue
		}
		if s[i] == '\n' || s[i] == '\r' {
			b.WriteString(vault.RedactionMarker)
			i++
			continue
		}
		jsonContext := oddUnescapedQuotesBefore(s, i)
		if s[i] == '"' && jsonContext && jsonQuoteTerminatesValue(s, i) {
			// This is the outer JSON string's closing quote, so the header has
			// an empty value. Keep the quote so JSON stays parseable.
			b.WriteString(vault.RedactionMarker)
			b.WriteByte(s[i])
			i++
			continue
		}
		if s[i] == '"' && jsonContext {
			// An odd quote count alone does not prove this quote closes a JSON
			// string: prose can contain an earlier unmatched quote. Unless the
			// quote is followed by JSON punctuation/end-of-line, scan it using
			// plain-text quoted-value rules so the suffix cannot leak.
			jsonContext = false
		}
		end, quoted, closed := scanInlineCookieValue(s, i, jsonContext)
		if end <= i {
			b.WriteString(vault.RedactionMarker)
			i++
			continue
		}
		if quoted && closed {
			// Preserve the surrounding quote characters so JSON stays valid.
			b.WriteByte(s[i])
			b.WriteString(vault.RedactionMarker)
			b.WriteByte(s[end-1])
			i = end
			// In plain text a quoted value can be followed by more attributes;
			// redact the rest of that header line as well.
			j := i
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < len(s) && s[j] == ';' {
				for j < len(s) && s[j] != '\n' && s[j] != '\r' {
					j++
				}
				b.WriteString("; ")
				b.WriteString(vault.RedactionMarker)
				i = j
			}
			continue
		}
		b.WriteString(vault.RedactionMarker)
		i = end
	}
	return b.String()
}

func findInlineCookieHeader(s string, from int) (start, colon int, ok bool) {
	for i := from; i < len(s); i++ {
		tokenLen := 0
		switch {
		case len(s)-i >= len("set-cookie") && strings.EqualFold(s[i:i+len("set-cookie")], "set-cookie"):
			tokenLen = len("set-cookie")
		case len(s)-i >= len("cookie") && strings.EqualFold(s[i:i+len("cookie")], "cookie"):
			tokenLen = len("cookie")
		default:
			continue
		}
		if i > 0 && isCookieWordByte(s[i-1]) {
			continue
		}
		j := i + tokenLen
		// JSON object keys serialize the key quote as \" (and occasionally
		// the whole key is single-quoted in plain curl/header text).
		if j+1 < len(s) && s[j] == '\\' && (s[j+1] == '"' || s[j+1] == '\'') {
			j += 2
		} else if j < len(s) && (s[j] == '"' || s[j] == '\'') {
			j++
		}
		j = skipCookieSpaces(s, j)
		if j < len(s) && (s[j] == '\n' || s[j] == '\r') {
			j = skipOneCookieNewline(s, j)
			j = skipCookieSpaces(s, j)
		}
		if j < len(s) && s[j] == ':' {
			return i, j, true
		}
	}
	return 0, 0, false
}

func skipCookieSpaces(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func skipOneCookieNewline(s string, i int) int {
	if i < len(s) && s[i] == '\r' {
		i++
	}
	if i < len(s) && s[i] == '\n' {
		i++
	}
	return i
}

// jsonQuoteTerminatesValue reports whether the quote at quoteIndex is followed
// only by spaces/tabs and then a JSON value delimiter or end-of-input. This
// distinguishes a real empty JSON string value from a prose quote that merely
// happens after an unmatched quote earlier on the line.
func jsonQuoteTerminatesValue(s string, quoteIndex int) bool {
	j := skipCookieSpaces(s, quoteIndex+1)
	if j >= len(s) {
		return true
	}
	switch s[j] {
	case ',', '}', ']', '\n', '\r':
		return true
	default:
		return false
	}
}

// oddUnescapedQuotesBefore reports whether pos sits inside a double-quoted
// JSON string on its line. It ignores escaped (\") and escaped-backslash
// sequences so nested serialized JSON is classified correctly.
func oddUnescapedQuotesBefore(s string, pos int) bool {
	if pos > len(s) {
		pos = len(s)
	}
	start := strings.LastIndexAny(s[:pos], "\r\n") + 1
	count := 0
	for i := start; i < pos; {
		if s[i] == '\\' {
			if i+1 < pos {
				i += 2
				continue
			}
			i++
			continue
		}
		if s[i] == '"' {
			count++
		}
		i++
	}
	return count%2 == 1
}

func isCookieWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

func scanInlineCookieValue(s string, start int, jsonContext bool) (end int, quoted, closed bool) {
	if start >= len(s) {
		return start, false, false
	}
	if jsonContext {
		// Only the outer JSON double quote terminates the value. Apostrophes
		// are ordinary value bytes inside a JSON string.
		for i := start; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == '"' || s[i] == '\n' || s[i] == '\r' {
				return i, false, false
			}
		}
		return len(s), false, false
	}
	if s[start] == '"' || s[start] == '\'' {
		quote := s[start]
		for i := start + 1; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == quote {
				return i + 1, true, true
			}
			if s[i] == '\n' || s[i] == '\r' {
				return i, true, false
			}
		}
		return len(s), true, false
	}
	for i := start; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '"' || s[i] == '\n' || s[i] == '\r' {
			return i, false, false
		}
	}
	return len(s), false, false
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
	s = redactInlineCookieHeaders(s)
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
