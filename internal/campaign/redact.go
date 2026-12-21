package campaign

import (
	"bytes"
	"encoding/json"
	"strings"

	"pwnix/internal/vault"
)

// Service-side redaction helpers. User/operator-supplied campaign text and
// JSON are redacted before validation, canonicalization and hashing so stored
// rows, content hashes and audit events all agree on the redacted value.

func (s *Service) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *Service) redactText(raw string) string {
	return redactText(raw, s.redactor())
}

func (s *Service) redactJSONRaw(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	red := s.redactor()
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return raw
	}
	redacted, changed := redactServiceJSONValue(red, value)
	if !changed {
		return raw
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redacted); err != nil {
		return raw
	}
	return json.RawMessage(strings.TrimSuffix(buf.String(), "\n"))
}

func redactServiceJSONValue(red *vault.Redactor, value any) (any, bool) {
	switch v := value.(type) {
	case string:
		out := redactText(v, red)
		return out, out != v
	case []any:
		changed := false
		for i := range v {
			item, ch := redactServiceJSONValue(red, v[i])
			if ch {
				v[i] = item
				changed = true
			}
		}
		return v, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(v))
		for key, item := range v {
			safeKey := redactText(key, red)
			if safeKey != key {
				changed = true
				if strings.TrimSpace(safeKey) == "" {
					safeKey = "_"
				}
			}
			var safeItem any
			if isSensitiveKey(key) {
				if s, ok := item.(string); !ok || s != vault.RedactionMarker {
					safeItem = vault.RedactionMarker
					changed = true
				} else {
					safeItem = s
				}
			} else {
				var ch bool
				safeItem, ch = redactServiceJSONValue(red, item)
				if ch {
					changed = true
				}
			}
			out[safeKey] = safeItem
		}
		return out, changed
	default:
		return value, false
	}
}

func (s *Service) redactTargets(specs []TargetSpec) []TargetSpec {
	if len(specs) == 0 {
		return specs
	}
	out := make([]TargetSpec, len(specs))
	for i, spec := range specs {
		spec.Kind = s.redactText(spec.Kind)
		spec.Value = s.redactText(spec.Value)
		spec.Ports = s.redactText(spec.Ports)
		spec.Notes = s.redactText(spec.Notes)
		out[i] = spec
	}
	return out
}

func (s *Service) redactScopeRules(specs []ScopeRuleSpec) []ScopeRuleSpec {
	if len(specs) == 0 {
		return specs
	}
	out := make([]ScopeRuleSpec, len(specs))
	for i, spec := range specs {
		spec.Type = s.redactText(spec.Type)
		spec.Value = s.redactText(spec.Value)
		spec.Ports = s.redactText(spec.Ports)
		spec.Note = s.redactText(spec.Note)
		out[i] = spec
	}
	return out
}
