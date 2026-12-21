package vault

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// RedactionMarker replaces every redacted value.
const RedactionMarker = "[REDACTED]"

// secretPlaceholderMarker is the U4 structured-secret placeholder. Existing
// occurrences are protected from pattern re-redaction just like
// RedactionMarker so sanitized JSON floats remain idempotent.
const secretPlaceholderMarker = "[REDACTED_SECRET]"

// Redactor removes known exact secrets and secret-shaped substrings from text
// before it is persisted, logged or returned by an API. It is safe for
// concurrent use; Clone gives a session/run its own copy so adding secrets
// never mutates a shared redactor.
//
// Existing RedactionMarker and [REDACTED_SECRET] placeholder occurrences are
// protected: the input is split on those markers, each chunk is redacted
// independently, and the markers are reassembled, so a short secret such as
// "RED" can never corrupt an already-redacted value.
type Redactor struct {
	mu       sync.RWMutex
	secrets  map[string]struct{}
	ordered  []string // longest first, then lexicographic for determinism
	patterns []redactionPattern
}

// redactionPattern is a compiled pattern plus the submatch that is actually
// redacted (group 0 means the whole match). Quoted-key assignments use a group
// so only the value contents are replaced and the surrounding JSON stays valid.
type redactionPattern struct {
	re    *regexp.Regexp
	group int
}

// defaultRedactionPatterns are the documented secret shapes: bearer tokens,
// OpenAI-style sk- keys, AWS access key IDs, and key/value assignments
// (unquoted and quoted keys).
var defaultRedactionPatterns = []redactionPattern{
	{re: regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)},
	{re: regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`)},
	{re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	// Unquoted assignments keep redacting the whole key/value pair.
	{re: regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token)\s*[:=]\s*("[^"]{3,}"|[^\s,;]{4,})`)},
	// Quoted keys (JSON and similar): redact only the value contents so the
	// quotes stay balanced and the surrounding document remains parseable.
	{re: regexp.MustCompile(`(?i)["'](password|passwd|pwd|secret|token)["']\s*[:=]\s*"([^"]{3,})"`), group: 2},
	{re: regexp.MustCompile(`(?i)["'](password|passwd|pwd|secret|token)["']\s*[:=]\s*'([^']{3,})'`), group: 2},
}

// NewRedactor returns a redactor with the default pattern set and no exact
// secrets.
func NewRedactor() *Redactor {
	return &Redactor{
		secrets:  map[string]struct{}{},
		patterns: append([]redactionPattern(nil), defaultRedactionPatterns...),
	}
}

// AddSecret registers an exact secret. Empty values are ignored.
func (r *Redactor) AddSecret(secret string) {
	if r == nil || secret == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.secrets[secret]; ok {
		return
	}
	r.secrets[secret] = struct{}{}
	r.ordered = append(r.ordered, secret)
	sort.SliceStable(r.ordered, func(i, j int) bool {
		if len(r.ordered[i]) != len(r.ordered[j]) {
			return len(r.ordered[i]) > len(r.ordered[j])
		}
		return r.ordered[i] < r.ordered[j]
	})
}

// AddSecretBytes registers an exact secret from raw bytes.
func (r *Redactor) AddSecretBytes(secret []byte) {
	if len(secret) == 0 {
		return
	}
	r.AddSecret(string(secret))
}

// Clone returns an independent copy of the redactor: the exact-secret set and
// the compiled pattern list are copied, so later AddSecret calls on either
// side do not affect the other.
func (r *Redactor) Clone() *Redactor {
	if r == nil {
		return NewRedactor()
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	clone := &Redactor{
		secrets:  make(map[string]struct{}, len(r.secrets)),
		ordered:  append([]string(nil), r.ordered...),
		patterns: append([]redactionPattern(nil), r.patterns...),
	}
	for k := range r.secrets {
		clone.secrets[k] = struct{}{}
	}
	return clone
}

// HasExactSecret is an additive alias for ContainsExactSecret retained for
// callers that adopted the earlier method name. Both delegate to the same
// exact-secret matcher (pattern-only matches are excluded).
func (r *Redactor) HasExactSecret(s string) bool {
	return r.ContainsExactSecret(s)
}

// CloneMergedExact returns an independent copy of r with all exact secrets
// from other added. Patterns and existing exact secrets are preserved.
func (r *Redactor) CloneMergedExact(other *Redactor) *Redactor {
	clone := r.Clone()
	if other == nil {
		return clone
	}
	for _, secret := range other.exactSecrets() {
		clone.AddSecret(secret)
	}
	return clone
}

// RedactString replaces exact secrets and pattern matches with
// RedactionMarker. It is deterministic and never re-scans inserted markers.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	secrets, patterns := r.snapshot()
	const markerPrefix = "[REDACTED"
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		idx := strings.Index(s, markerPrefix)
		if idx < 0 {
			b.WriteString(redactChunkWith(s, secrets, patterns))
			break
		}
		if idx > 0 {
			b.WriteString(redactChunkWith(s[:idx], secrets, patterns))
		}
		rest := s[idx:]
		switch {
		case strings.HasPrefix(rest, secretPlaceholderMarker):
			b.WriteString(secretPlaceholderMarker)
			s = rest[len(secretPlaceholderMarker):]
		case strings.HasPrefix(rest, RedactionMarker):
			b.WriteString(RedactionMarker)
			s = rest[len(RedactionMarker):]
		default:
			b.WriteString(redactChunkWith(rest[:len(markerPrefix)], secrets, patterns))
			s = rest[len(markerPrefix):]
		}
	}
	return b.String()
}
func (r *Redactor) snapshot() ([]string, []redactionPattern) {
	if r == nil {
		return nil, defaultRedactionPatterns
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.ordered) == 0 {
		return nil, r.patterns
	}
	return append([]string(nil), r.ordered...), r.patterns
}

func couldMatchDefaultRedactionPatterns(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	return strings.Contains(lower, "bearer") || strings.Contains(lower, "sk-") ||
		strings.Contains(lower, "akia") || strings.Contains(lower, "password") ||
		strings.Contains(lower, "passwd") || strings.Contains(lower, "pwd") ||
		strings.Contains(lower, "secret") || strings.Contains(lower, "token")
}

// RedactBytes is RedactString for raw bytes; the input slice is not mutated.
func (r *Redactor) RedactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(r.RedactString(string(b)))
}

// MaskSecret returns the fixed mask used in API responses. It never reveals
// any part of the input.
func (r *Redactor) MaskSecret(secret string) string {
	return "****"
}

// exactSecrets returns a snapshot of the exact secrets registered via
// AddSecret. Pattern shapes are not included.
func (r *Redactor) exactSecrets() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.ordered...)
}

// ContainsExactSecret reports whether s contains any exact secret registered
// via AddSecret. Default/secret-shaped patterns alone do not count as exact
// operator secrets; callers use this to distinguish known operator values from
// authorized target-shaped keys.
func (r *Redactor) ContainsExactSecret(s string) bool {
	if s == "" {
		return false
	}
	for _, secret := range r.exactSecrets() {
		if secret != "" && strings.Contains(s, secret) {
			return true
		}
	}
	return false
}

// ExactSecretSpans returns merged, sorted byte intervals of exact secrets
// registered via AddSecret that occur in s. It does not mutate the redactor
// and never returns pattern-only matches.
func (r *Redactor) ExactSecretSpans(s string) [][2]int {
	if s == "" {
		return nil
	}
	secrets := r.exactSecrets()
	if len(secrets) == 0 {
		return nil
	}
	type span struct{ start, end int }
	spans := make([]span, 0, 8)
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for offset := 0; offset < len(s); {
			i := strings.Index(s[offset:], secret)
			if i < 0 {
				break
			}
			start := offset + i
			spans = append(spans, span{start: start, end: start + len(secret)})
			offset = start + 1
		}
	}
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := make([][2]int, 0, len(spans))
	cur := spans[0]
	for _, next := range spans[1:] {
		if next.start <= cur.end {
			if next.end > cur.end {
				cur.end = next.end
			}
			continue
		}
		merged = append(merged, [2]int{cur.start, cur.end})
		cur = next
	}
	merged = append(merged, [2]int{cur.start, cur.end})
	return merged
}

// redactChunkWith finds every exact-secret and pattern span, merges overlaps
// (longest wins) and rewrites the chunk in one pass. Callers pass a snapshot
// so marker-delimited bulk text does not copy the redactor state per chunk.
func (r *Redactor) redactChunk(s string) string {
	secrets, patterns := r.snapshot()
	return redactChunkWith(s, secrets, patterns)
}

func redactChunkWith(s string, secrets []string, patterns []redactionPattern) string {
	if s == "" {
		return s
	}

	type span struct{ start, end int }
	spans := make([]span, 0, 8)
	for _, secret := range secrets {
		for offset := 0; offset < len(s); {
			i := strings.Index(s[offset:], secret)
			if i < 0 {
				break
			}
			start := offset + i
			spans = append(spans, span{start, start + len(secret)})
			offset = start + 1
		}
	}
	if len(spans) == 0 && !couldMatchDefaultRedactionPatterns(s) {
		return s
	}
	for _, pattern := range patterns {
		for _, m := range pattern.re.FindAllStringSubmatchIndex(s, -1) {
			start, end := m[0], m[1]
			if pattern.group > 0 && 2*pattern.group+1 < len(m) {
				if gs, ge := m[2*pattern.group], m[2*pattern.group+1]; gs >= 0 && ge > gs {
					start, end = gs, ge
				}
			}
			spans = append(spans, span{start, end})
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})

	var b strings.Builder
	b.Grow(len(s))
	cursor := 0
	cur := spans[0]
	flush := func() {
		b.WriteString(s[cursor:cur.start])
		b.WriteString(RedactionMarker)
		cursor = cur.end
	}
	for _, next := range spans[1:] {
		if next.start < cur.end {
			if next.end > cur.end {
				cur.end = next.end
			}
			continue
		}
		flush()
		cur = next
	}
	flush()
	b.WriteString(s[cursor:])
	return b.String()
}

// BuildRedactor loads all active stored credential and loot secrets into a new
// in-memory redactor. Values are decrypted transiently and never logged or
// persisted; store/sealer/decrypt errors fail closed.
func BuildRedactor(ctx context.Context, st *store.Store, sealer *secrets.Sealer) (*Redactor, error) {
	if st == nil {
		return nil, errors.New("vault: store is required to build redactor")
	}
	if sealer == nil {
		return nil, errors.New("vault: sealer is required to build redactor")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := NewRedactor()
	engagements, err := st.ListEngagements(ctx)
	if err != nil {
		return nil, errors.New("vault: list engagements for redactor failed")
	}
	for _, eng := range engagements {
		creds, err := st.ListCredentialsByEngagement(ctx, eng.ID)
		if err != nil {
			return nil, errors.New("vault: list credentials for redactor failed")
		}
		for _, c := range creds {
			if c.Status != domain.CredentialStatusActive || len(c.SecretEncrypted) == 0 {
				continue
			}
			plain, err := sealer.Open(c.SecretEncrypted)
			if err != nil {
				return nil, errors.New("vault: open credential secret for redactor failed")
			}
			r.AddSecretBytes(plain)
		}
		loot, err := st.ListLootItemsByEngagement(ctx, eng.ID)
		if err != nil {
			return nil, errors.New("vault: list loot for redactor failed")
		}
		for _, item := range loot {
			if len(item.SecretEncrypted) == 0 {
				continue
			}
			plain, err := sealer.Open(item.SecretEncrypted)
			if err != nil {
				return nil, errors.New("vault: open loot secret for redactor failed")
			}
			r.AddSecretBytes(plain)
		}
	}
	return r, nil
}
