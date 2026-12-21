package poc

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"pwnix/internal/vault"
)

const maxJSONSanitizeLayers = 5

type sanitizeState struct {
	redactor    *vault.Redactor
	opts        SanitizeOptions
	count       int
	warnings    []string
	warningSeen map[string]bool
}

func newSanitizeState(redactor *vault.Redactor, opts SanitizeOptions) *sanitizeState {
	return &sanitizeState{redactor: redactor, opts: opts, warningSeen: map[string]bool{}}
}

func (s *sanitizeState) warn(w string) {
	if w == "" || s.warningSeen[w] {
		return
	}
	s.warningSeen[w] = true
	s.warnings = append(s.warnings, w)
}

func (s *sanitizeState) mergePlain(out string, count int, warnings []string) string {
	s.count += count
	for _, w := range warnings {
		s.warn(w)
	}
	return out
}

func (s *sanitizeState) plainString(in string) string {
	out, count, warnings := sanitizePlainRules(in, s.redactor, s.opts)
	return s.mergePlain(out, count, warnings)
}

func decodeJSONStrict(data []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

// decodeEscapedStringLayer treats data as the body of a JSON string literal
// (without the surrounding quotes) and decodes one escape layer. It only
// succeeds when all quotes/control characters are correctly escaped, which is
// the shape produced by escaped JSON embedded in text or nested strings.
func decodeEscapedStringLayer(data []byte) ([]byte, bool) {
	if len(data) == 0 {
		return nil, false
	}
	wrapped := make([]byte, 0, len(data)+2)
	wrapped = append(wrapped, '"')
	wrapped = append(wrapped, data...)
	wrapped = append(wrapped, '"')
	var s string
	if err := json.Unmarshal(wrapped, &s); err != nil {
		return nil, false
	}
	if s == string(data) || len(s) == 0 {
		return nil, false
	}
	return []byte(s), true
}

// decodeJSONDocumentLayers parses a JSON document accepting all JSON
// whitespace, then retries after decoding up to maxLayers string-escape layers
// so escaped JSON documents are handled too.
func decodeJSONDocumentLayers(data []byte, maxLayers int) (any, int, bool) {
	current := bytes.TrimSpace(data)
	if len(current) == 0 {
		return nil, 0, false
	}
	for layer := 0; layer <= maxLayers; layer++ {
		if v, ok := decodeJSONStrict(current); ok {
			return v, layer, true
		}
		decoded, ok := decodeEscapedStringLayer(current)
		if !ok {
			return nil, 0, false
		}
		current = bytes.TrimSpace(decoded)
	}
	return nil, 0, false
}

func encodeJSONDocument(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func isJSONHeaderKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	default:
		return false
	}
}

func scrubHeaderJSONValue(v any, st *sanitizeState) any {
	switch t := v.(type) {
	case string:
		if t != redactedSecretPlaceholder {
			st.count++
		}
		return redactedSecretPlaceholder
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = scrubHeaderJSONValue(item, st)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, item := range t {
			out[k] = scrubHeaderJSONValue(item, st)
		}
		return out
	default:
		st.count++
		return redactedSecretPlaceholder
	}
}

func sanitizeJSONValue(v any, st *sanitizeState, depth int) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for key, item := range t {
			newKey := key
			if redacted := st.redactor.RedactString(key); redacted != key {
				newKey = redacted
				st.count++
				st.warn("redacted operator vault secret")
			}
			if isJSONHeaderKey(key) {
				out[newKey] = scrubHeaderJSONValue(item, st)
			} else {
				out[newKey] = sanitizeJSONValue(item, st, depth)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = sanitizeJSONValue(item, st, depth)
		}
		return out
	case string:
		return sanitizeNestedJSONString(t, st, depth)
	default:
		return v
	}
}

func sanitizeNestedJSONString(s string, st *sanitizeState, depth int) string {
	if depth >= maxJSONSanitizeLayers {
		return st.plainString(s)
	}
	trimmed := strings.TrimSpace(s)
	if trimmed != "" && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) {
		if v, ok := decodeJSONStrict([]byte(trimmed)); ok {
			before := st.count
			sanitized := sanitizeJSONValue(v, st, depth+1)
			if st.count > before {
				if encoded, err := encodeJSONDocument(sanitized); err == nil {
					return string(encoded)
				}
			}
			return s
		}
	}
	if trimmed != "" && strings.HasPrefix(trimmed, `"`) {
		if v, ok := decodeJSONStrict([]byte(trimmed)); ok {
			if inner, ok := v.(string); ok {
				before := st.count
				sanInner := sanitizeNestedJSONString(inner, st, depth+1)
				if st.count > before {
					if encoded, err := encodeJSONDocument(sanInner); err == nil {
						return string(encoded)
					}
					return sanInner
				}
				return s
			}
		}
	}
	if decoded, ok := decodeEscapedStringLayer([]byte(s)); ok {
		before := st.count
		sanInner := sanitizeNestedJSONString(string(decoded), st, depth+1)
		if st.count > before {
			return sanInner
		}
		return s
	}
	return st.plainString(s)
}
