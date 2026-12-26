package anon

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// BaseRedactor is the explicit base text-redaction function type shared by
// engine/toolexec/report. Nil means identity.
type BaseRedactor func(string) string

// ExemptionRegistry protects explicitly captured raw flag values from base
// redaction. Entries live only in memory and are never persisted.
type ExemptionRegistry struct {
	mu      sync.RWMutex
	entries map[string]string // flagID -> rawValue
}

func NewExemptionRegistry() *ExemptionRegistry {
	return &ExemptionRegistry{entries: map[string]string{}}
}

func (r *ExemptionRegistry) Add(flagID, rawValue string) error {
	if r == nil {
		return errors.New("anon: exemption registry is nil")
	}
	flagID = strings.TrimSpace(flagID)
	if flagID == "" || len(flagID) > 128 || strings.ContainsAny(flagID, " \t\r\n\x00") {
		return errors.New("anon: invalid exemption flag_id")
	}
	if strings.TrimSpace(rawValue) == "" || len(rawValue) > 8<<20 {
		return errors.New("anon: invalid exemption raw value")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = map[string]string{}
	}
	r.entries[flagID] = rawValue
	return nil
}

// RedactExcept protects registered raw values, runs base on everything else,
// and restores the protected values.
func (r *ExemptionRegistry) RedactExcept(s string, base func(string) string) string {
	if r == nil {
		if base != nil {
			return base(s)
		}
		return s
	}
	r.mu.RLock()
	values := make([]string, 0, len(r.entries))
	for _, v := range r.entries {
		if v != "" {
			values = append(values, v)
		}
	}
	r.mu.RUnlock()
	if len(values) == 0 {
		if base != nil {
			return base(s)
		}
		return s
	}
	sort.SliceStable(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	type saved struct{ placeholder, value string }
	var restores []saved
	work := s
	for i, v := range values {
		if !strings.Contains(work, v) {
			continue
		}
		placeholder := "__RT_EXEMPT_" + strings.Repeat("X", i+1) + "__"
		for strings.Contains(work, placeholder) || strings.Contains(s, placeholder) {
			placeholder += "X"
		}
		work = strings.ReplaceAll(work, v, placeholder)
		restores = append(restores, saved{placeholder, v})
	}
	if base != nil {
		work = base(work)
	}
	for i := len(restores) - 1; i >= 0; i-- {
		work = strings.ReplaceAll(work, restores[i].placeholder, restores[i].value)
	}
	return work
}

func truncateUTF8BytesExempt(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func capOutputExempt(out string, maxBytes int) string {
	if maxBytes <= 0 || len(out) <= maxBytes {
		return out
	}
	if json.Valid([]byte(out)) {
		const emptyWrapper = `{"truncated":true,"partial":""}`
		if len(emptyWrapper) <= maxBytes {
			best := emptyWrapper
			lo, hi := 0, maxBytes
			for lo <= hi {
				mid := (lo + hi) / 2
				partial := truncateUTF8BytesExempt(out, mid)
				b, err := json.Marshal(map[string]any{"truncated": true, "partial": partial})
				if err == nil && len(b) <= maxBytes {
					best = string(b)
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
			return best
		}
		return truncateUTF8BytesExempt(out, maxBytes)
	}
	const marker = "...[truncated]"
	if maxBytes <= len(marker) {
		return truncateUTF8BytesExempt(out, maxBytes)
	}
	return truncateUTF8BytesExempt(out, maxBytes-len(marker)) + marker
}

// RedactAndCapExempt applies exemption-aware base redaction then UTF-8/valid-
// JSON-safe capping. It matches inteltools.RedactAndCap capping semantics
// without importing inteltools.
func RedactAndCapExempt(output string, maxBytes int, exempt *ExemptionRegistry, base func(string) string) string {
	var out string
	if exempt != nil {
		out = exempt.RedactExcept(output, base)
	} else if base != nil {
		out = base(output)
	} else {
		out = output
	}
	return capOutputExempt(out, maxBytes)
}

var _ = bytes.MinRead
