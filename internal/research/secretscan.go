package research

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"pwnix/internal/vault"
)

// SecretFinding is a masked description of a secret detected in source text.
// Raw secret values are never stored in any field.
type SecretFinding struct {
	Type          string `json:"type"`
	Path          string `json:"path"`
	Line          int    `json:"line"`
	SnippetHash   string `json:"snippet_hash"`
	MaskedPreview string `json:"masked_preview"`
	Confidence    string `json:"confidence"`
}

type secretPattern struct {
	typ         string
	re          *regexp.Regexp
	valueGroup  int
	valueGroups []int
	keyGroup    int
	confidence  string
	typeFromKey bool
}

var secretPatterns = []secretPattern{
	{
		typ:        "private_key",
		re:         regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----([\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*$)`),
		confidence: "high",
	},
	{
		// Header fallback catches a bare header and is merged into the full
		// block span when both match.
		typ:        "private_key",
		re:         regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		confidence: "high",
	},
	{
		typ:        "aws_access_key",
		re:         regexp.MustCompile(`\b(AKIA|ASIA|AIDA|AROA|AIPA|ANPA|AGPA)[0-9A-Z]{16}\b`),
		confidence: "high",
	},
	{
		typ:        "aws_secret_key",
		re:         regexp.MustCompile(`(?i)["']?\baws_secret_access_key\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9/+=]{30,})["']?`),
		valueGroup: 1,
		confidence: "high",
	},
	{
		typ:        "github_token",
		re:         regexp.MustCompile(`\b((ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		confidence: "high",
	},
	{
		typ:        "jwt",
		re:         regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b`),
		confidence: "high",
	},
	{
		typ:        "bearer",
		re:         regexp.MustCompile(`(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{12,})`),
		valueGroup: 1,
		confidence: "medium",
	},
	{
		typ:        "google_api_key",
		re:         regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		confidence: "high",
	},
	{
		typ:        "azure_storage_key",
		re:         regexp.MustCompile(`(?i)["']?\bAccountKey\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=]{30,})["']?`),
		valueGroup: 1,
		confidence: "high",
	},
	{
		typ:        "api_key",
		re:         regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{8,}\b`),
		confidence: "high",
	},
	{
		typ:         "secret",
		re:          regexp.MustCompile(`(?i)["']?\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|refresh[_-]?token|token)\b["']?[ \t]*[:=][ \t]*("([^"\r\n]{3,})"|'([^'\r\n]{3,})'|([^\s,;'"#)\]}]{3,}))`),
		valueGroups: []int{3, 4, 5},
		keyGroup:    1,
		confidence:  "medium",
		typeFromKey: true,
	},
}

type secretSpan struct {
	start       int
	end         int
	typ         string
	line        int
	snippetHash string
	preview     string
	confidence  string
	pattern     int
}

// ScanSecrets scans untrusted source text and returns deterministic, masked
// secret findings. It never returns plaintext secret values.
func ScanSecrets(content string, path string) []SecretFinding {
	_, findings := scanSecretSpans(content, path)
	if findings == nil {
		return []SecretFinding{}
	}
	return findings
}

func scanSecretSpans(content string, path string) ([]secretSpan, []SecretFinding) {
	if content == "" {
		return nil, []SecretFinding{}
	}
	spans := make([]secretSpan, 0)
	for pi, p := range secretPatterns {
		matches := p.re.FindAllStringSubmatchIndex(content, -1)
		for _, m := range matches {
			start, end := -1, -1
			switch {
			case p.valueGroup > 0:
				if 2*p.valueGroup+1 < len(m) && m[2*p.valueGroup] >= 0 && m[2*p.valueGroup+1] > m[2*p.valueGroup] {
					start, end = m[2*p.valueGroup], m[2*p.valueGroup+1]
				}
			case len(p.valueGroups) > 0:
				for _, g := range p.valueGroups {
					if 2*g+1 < len(m) && m[2*g] >= 0 && m[2*g+1] > m[2*g] {
						start, end = m[2*g], m[2*g+1]
						break
					}
				}
			default:
				start, end = m[0], m[1]
			}
			if start < 0 || end <= start || end > len(content) {
				continue
			}
			value := content[start:end]
			upper := strings.ToUpper(value)
			if strings.HasPrefix(upper, "[REDACTED") || strings.Trim(value, "*") == "" {
				continue
			}
			typ := p.typ
			if p.typeFromKey {
				if p.keyGroup <= 0 || 2*p.keyGroup+1 >= len(m) || m[2*p.keyGroup] < 0 {
					continue
				}
				key := content[m[2*p.keyGroup]:m[2*p.keyGroup+1]]
				typ = genericSecretType(key)
			}
			line := lineNumberAt(content, start)
			snippetLine := normalizeSnippetLine(enclosingLine(content, start))
			spans = append(spans, secretSpan{
				start:       start,
				end:         end,
				typ:         typ,
				line:        line,
				snippetHash: sha256String(snippetLine),
				preview:     maskSecret(value),
				confidence:  p.confidence,
				pattern:     pi,
			})
		}
	}
	if len(spans) == 0 {
		return nil, []SecretFinding{}
	}
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		if spans[i].end != spans[j].end {
			return spans[i].end > spans[j].end
		}
		if spans[i].pattern != spans[j].pattern {
			return spans[i].pattern < spans[j].pattern
		}
		return spans[i].typ < spans[j].typ
	})
	merged := make([]secretSpan, 0, len(spans))
	for _, sp := range spans {
		if len(merged) == 0 {
			merged = append(merged, sp)
			continue
		}
		cur := &merged[len(merged)-1]
		if sp.start < cur.end {
			if sp.end > cur.end {
				cur.end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}
	findings := make([]SecretFinding, 0, len(merged))
	for _, sp := range merged {
		findings = append(findings, SecretFinding{
			Type:          sp.typ,
			Path:          path,
			Line:          sp.line,
			SnippetHash:   sp.snippetHash,
			MaskedPreview: sp.preview,
			Confidence:    sp.confidence,
		})
	}
	return merged, findings
}

// scanAndRedact scans content and replaces every matched secret span with
// [REDACTED_SECRET:<type>:<line>] while applying the vault redactor pattern
// pass to all remaining text. Redaction markers are never fed back through the
// redactor, so they cannot be mangled by generic secret-assignment patterns.
func scanAndRedact(content, path string, redactor *vault.Redactor) (string, []SecretFinding) {
	spans, findings := scanSecretSpans(content, path)
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	if len(spans) == 0 {
		return redactor.RedactString(content), findings
	}
	var b strings.Builder
	b.Grow(len(content))
	cursor := 0
	for _, sp := range spans {
		if sp.start > cursor {
			b.WriteString(redactor.RedactString(content[cursor:sp.start]))
		}
		b.WriteString("[REDACTED_SECRET:")
		b.WriteString(sp.typ)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(sp.line))
		b.WriteByte(']')
		cursor = sp.end
	}
	if cursor < len(content) {
		b.WriteString(redactor.RedactString(content[cursor:]))
	}
	return b.String(), findings
}

func genericSecretType(key string) string {
	switch strings.ToLower(key) {
	case "password", "passwd", "pwd":
		return "password"
	case "api_key", "api-key", "apikey":
		return "api_key"
	case "secret", "client_secret", "client-secret":
		return "secret"
	default:
		return "token"
	}
}

// maskSecret exposes at most six characters of a secret (two leading and four
// trailing runes) and masks short secrets completely.
func maskSecret(secret string) string {
	runes := []rune(secret)
	if len(runes) <= 6 {
		return "****"
	}
	prefix := 2
	suffix := 4
	if prefix+suffix > len(runes) {
		suffix = len(runes) - prefix
	}
	return string(runes[:prefix]) + "****" + string(runes[len(runes)-suffix:])
}

func sha256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func normalizeSnippetLine(line string) string {
	line = strings.TrimRight(line, "\r\n")
	return strings.TrimSpace(line)
}

func lineNumberAt(content string, offset int) int {
	if offset > len(content) {
		offset = len(content)
	}
	line := 1
	for i := 0; i < offset && i < len(content); {
		switch content[i] {
		case '\r':
			if i+1 < len(content) && content[i+1] == '\n' {
				i += 2
			} else {
				i++
			}
			line++
		case '\n':
			i++
			line++
		default:
			i++
		}
	}
	return line
}

func enclosingLine(content string, offset int) string {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	start := offset
	for start > 0 {
		c := content[start-1]
		if c == '\n' || c == '\r' {
			break
		}
		start--
	}
	end := offset
	for end < len(content) {
		c := content[end]
		if c == '\n' || c == '\r' {
			break
		}
		end++
	}
	return content[start:end]
}
