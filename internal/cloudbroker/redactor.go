package cloudbroker

import (
	"regexp"
	"sort"
	"strings"
)

var (
	pemPrivateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// Open/truncated PEM blocks have no END marker (for example a truncated
	// tool output or log tail). Redact from the BEGIN marker to the end of the
	// string rather than leaving private-key material exposed.
	pemPrivateKeyOpenRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`)
	awsAccessKeyRe      = regexp.MustCompile(`\bAKIA[A-Z0-9]{16}\b`)
	bearerTokenRe       = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+`)
	awsSecretAssignRe   = regexp.MustCompile(
		`(?i)((?:^|[^a-z0-9])["']?aws_secret_access_key["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}]+)`,
	)
	secretAssignRe = regexp.MustCompile(
		`(?i)((?:^|[^a-z0-9])["']?(?:client_secret|private_key|password|passwd|secret|token)["']?\s*[:=]\s*)("(?:\\.|[^"])*"|'(?:\\.|[^'])*'|[^\s,;}]+)`,
	)
)

// Redactor replaces known exact secret tokens and built-in cloud/credential
// secret patterns with the fixed [REDACTED] marker. It is immutable and safe
// for concurrent use.
type Redactor struct {
	tokens []string
}

// NewRedactor builds a redactor from exact secret tokens. Empty tokens are
// ignored; longest tokens are replaced first so overlapping tokens are fully
// redacted.
func NewRedactor(tokens []string) *Redactor {
	seen := make(map[string]bool, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if token == "" || seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, token)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return &Redactor{tokens: out}
}

// RedactString returns s with known tokens and built-in secret patterns
// replaced by [REDACTED]. A nil receiver still applies built-in patterns.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	out := s
	if r != nil {
		for _, token := range r.tokens {
			if strings.Contains(out, token) {
				out = strings.ReplaceAll(out, token, RedactedMarker)
			}
		}
	}
	out = pemPrivateKeyRe.ReplaceAllString(out, RedactedMarker)
	out = pemPrivateKeyOpenRe.ReplaceAllString(out, RedactedMarker)
	out = awsAccessKeyRe.ReplaceAllString(out, RedactedMarker)
	out = bearerTokenRe.ReplaceAllString(out, "${1}"+RedactedMarker)
	out = awsSecretAssignRe.ReplaceAllString(out, "${1}"+RedactedMarker)
	out = secretAssignRe.ReplaceAllString(out, "${1}"+RedactedMarker)
	return out
}

// RedactBytes returns a new slice with the same redaction as RedactString.
func (r *Redactor) RedactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(r.RedactString(string(b)))
}
