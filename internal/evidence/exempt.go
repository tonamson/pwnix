package evidence

import (
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"pwnix/internal/platform"
	"pwnix/internal/vault"
)

// Exemptor is the scoped raw-evidence exemption contract used by report and
// non-evidence surfaces. Exemptions are keyed by exact engagement + evidence
// ID; there is no wildcard or global bypass and the base redactor is never
// mutated.
type Exemptor interface {
	AddScoped(engagementID, evidenceID string, raw []byte) error
	Remove(evidenceID string)
	RedactExcept(engagementID, text string) string
	Has(engagementID, evidenceID string) bool
}

type scopedExemption struct {
	engagementID string
	evidenceID   string
	raw          string
}

// ScopedExemptor is the concurrency-safe default Exemptor implementation.
// Base redaction runs on all non-exempt text first; exact raw values captured
// for the requested engagement are then preserved while values belonging to
// other engagements and removed exemptions are actively redacted.
type ScopedExemptor struct {
	base *vault.Redactor
	mu   sync.RWMutex
	// entries holds active exemptions keyed by evidence ID; each entry also
	// carries the engagement scope it was registered for.
	entries map[string]scopedExemption
	// retired keeps values whose exemption was removed so they fail closed to
	// redaction instead of becoming unredacted again.
	retired []scopedExemption
}

// NewExemptor constructs a ScopedExemptor. When a base redactor is supplied
// it is used unchanged (never mutated); otherwise a default redactor with the
// standard secret patterns is created.
func NewExemptor(bases ...*vault.Redactor) *ScopedExemptor {
	base := vault.NewRedactor()
	if len(bases) > 0 && bases[0] != nil {
		base = bases[0]
	}
	return &ScopedExemptor{base: base, entries: map[string]scopedExemption{}}
}

// NewScopedExemptor is an alias for NewExemptor.
func NewScopedExemptor(bases ...*vault.Redactor) *ScopedExemptor {
	return NewExemptor(bases...)
}

func validateScopeID(name, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "%s is required", name)
	}
	if trimmed != value || len(value) > maxBindingIDBytes || !utf8.ValidString(value) || strings.Contains(value, "*") {
		return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "%s is invalid; wildcards are not allowed", name)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "%s contains a control character", name)
		}
	}
	return nil
}

// AddScoped registers an exact raw target evidence value for one engagement
// and evidence ID. Empty or wildcard scopes and empty raw values are rejected.
func (e *ScopedExemptor) AddScoped(engagementID, evidenceID string, raw []byte) error {
	if e == nil {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence exemptor is not configured")
	}
	if err := validateScopeID("engagement_id", engagementID); err != nil {
		return err
	}
	if err := validateScopeID("evidence_id", evidenceID); err != nil {
		return err
	}
	if len(raw) == 0 {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "scoped exemption requires a non-empty raw value")
	}
	entry := scopedExemption{
		engagementID: engagementID,
		evidenceID:   evidenceID,
		raw:          string(append([]byte(nil), raw...)),
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.entries == nil {
		e.entries = map[string]scopedExemption{}
	}
	if existing, ok := e.entries[evidenceID]; ok {
		if existing.engagementID != engagementID {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "evidence %q is already scoped to another engagement", evidenceID)
		}
		if existing.raw != entry.raw {
			e.retired = append(e.retired, existing)
		}
	}
	e.entries[evidenceID] = entry
	return nil
}

// Remove clears an existing exemption. The removed value is retained in the
// redaction-only set so it fails closed on future report passes.
func (e *ScopedExemptor) Remove(evidenceID string) {
	if e == nil || evidenceID == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if existing, ok := e.entries[evidenceID]; ok {
		e.retired = append(e.retired, existing)
		delete(e.entries, evidenceID)
	}
}

// Has reports whether evidenceID is actively exempt for engagementID. Wildcard
// or empty scopes never match.
func (e *ScopedExemptor) Has(engagementID, evidenceID string) bool {
	if e == nil || engagementID == "" || evidenceID == "" ||
		strings.Contains(engagementID, "*") || strings.Contains(evidenceID, "*") {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	entry, ok := e.entries[evidenceID]
	return ok && entry.engagementID == engagementID
}

type byteSpan struct {
	start int
	end   int
}

func copySortedLongestFirst(set map[string]struct{}) []string {
	values := make([]string, 0, len(set))
	for v := range set {
		if v != "" {
			values = append(values, v)
		}
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	return values
}

func findMergedSpans(text string, values []string) []byteSpan {
	if text == "" || len(values) == 0 {
		return nil
	}
	var spans []byteSpan
	for _, value := range values {
		if value == "" {
			continue
		}
		for offset := 0; offset < len(text); {
			i := strings.Index(text[offset:], value)
			if i < 0 {
				break
			}
			start := offset + i
			spans = append(spans, byteSpan{start: start, end: start + len(value)})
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
	merged := make([]byteSpan, 0, len(spans))
	cur := spans[0]
	for _, next := range spans[1:] {
		if next.start <= cur.end {
			if next.end > cur.end {
				cur.end = next.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	merged = append(merged, cur)
	return merged
}

func forceRedactChunk(chunk string, forbidden []string) string {
	if chunk == "" || len(forbidden) == 0 {
		return chunk
	}
	spans := findMergedSpans(chunk, forbidden)
	if len(spans) == 0 {
		return chunk
	}
	var b strings.Builder
	b.Grow(len(chunk))
	cursor := 0
	for _, sp := range spans {
		if sp.start > cursor {
			b.WriteString(chunk[cursor:sp.start])
		}
		b.WriteString(vault.RedactionMarker)
		cursor = sp.end
	}
	if cursor < len(chunk) {
		b.WriteString(chunk[cursor:])
	}
	return b.String()
}

func forceRedactWithMarkers(text string, forbidden []string) string {
	if text == "" || len(forbidden) == 0 {
		return text
	}
	// Existing redaction markers are protected so a short forbidden value can
	// never corrupt an already-redacted marker.
	chunks := strings.Split(text, vault.RedactionMarker)
	for i, chunk := range chunks {
		chunks[i] = forceRedactChunk(chunk, forbidden)
	}
	return strings.Join(chunks, vault.RedactionMarker)
}

func redactNonExemptSegment(segment string, base *vault.Redactor, forbidden []string) string {
	if segment == "" {
		return ""
	}
	// Base redaction for operator sentinels and secret-shaped assignments runs
	// first; forced redaction of foreign/removed values then runs while
	// protecting any markers base emitted.
	redacted := base.RedactString(segment)
	if len(forbidden) == 0 {
		return redacted
	}
	return forceRedactWithMarkers(redacted, forbidden)
}

// RedactExcept redacts text using the base redactor, preserves exact raw
// target evidence values captured for engagementID, and actively redacts
// values belonging to other engagements or whose exemption was removed.
func (e *ScopedExemptor) RedactExcept(engagementID, text string) string {
	if text == "" {
		return ""
	}
	var base *vault.Redactor
	if e != nil && e.base != nil {
		base = e.base
	} else {
		base = vault.NewRedactor()
	}
	if e == nil {
		return base.RedactString(text)
	}
	var active []scopedExemption
	e.mu.RLock()
	for _, entry := range e.entries {
		active = append(active, entry)
	}
	retired := append([]scopedExemption(nil), e.retired...)
	e.mu.RUnlock()

	scopeValid := validateScopeID("engagement_id", engagementID) == nil
	exemptSet := map[string]struct{}{}
	if scopeValid {
		for _, entry := range active {
			if entry.engagementID == engagementID && entry.raw != "" {
				exemptSet[entry.raw] = struct{}{}
			}
		}
	}
	forbiddenSet := map[string]struct{}{}
	for _, entry := range active {
		if entry.engagementID != engagementID && entry.raw != "" {
			if _, exempt := exemptSet[entry.raw]; !exempt {
				forbiddenSet[entry.raw] = struct{}{}
			}
		}
	}
	for _, entry := range retired {
		if entry.raw == "" {
			continue
		}
		if _, exempt := exemptSet[entry.raw]; exempt {
			continue
		}
		forbiddenSet[entry.raw] = struct{}{}
	}

	exemptValues := copySortedLongestFirst(exemptSet)
	forbiddenValues := copySortedLongestFirst(forbiddenSet)
	exemptSpans := findMergedSpans(text, exemptValues)
	if len(exemptSpans) == 0 {
		return redactNonExemptSegment(text, base, forbiddenValues)
	}
	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, sp := range exemptSpans {
		if sp.start > cursor {
			b.WriteString(redactNonExemptSegment(text[cursor:sp.start], base, forbiddenValues))
		}
		b.WriteString(text[sp.start:sp.end])
		cursor = sp.end
	}
	if cursor < len(text) {
		b.WriteString(redactNonExemptSegment(text[cursor:], base, forbiddenValues))
	}
	return b.String()
}
