package poc

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/vault"
)

const maxJSONSanitizeLayers = 64

// stripFormatChars removes Unicode format/zero-width characters, C1 controls,
// U+FFFD and invalid UTF-8 bytes so invisible key/header obfuscation cannot
// bypass credential detection and output remains valid UTF-8.
func stripFormatChars(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			changed = true
			i++
			continue
		}
		i += size
		if r == utf8.RuneError ||
			(r >= 0x80 && r <= 0x9f) ||
			unicode.Is(unicode.Cf, r) ||
			(r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x206F) ||
			r == 0xFEFF || r == 0x00AD || r == 0x180E {
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

// safeJSONMetadataKeys documents keys that look credential-adjacent but are
// safe metadata identifiers/fingerprints and must stay readable. Keys are
// compared after Unicode-whitespace/format stripping and separator removal.
var safeJSONMetadataKeys = map[string]bool{
	"tokenscopehash": true,
	"keyfingerprint": true,
	"publickey":      true,
	"keyid":          true,
	"tokentype":      true,
	"passwordpolicy": true,
	"credentialid":   true,
	"secretname":     true,
}

var keyRedactionMarkerPattern = regexp.MustCompile(`(?i)\[REDACTED(?:_SECRET)?\]`)

var markerSensitiveKeyTokens = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "pwd": true, "pass": true, "pin": true,
	"secret": true, "token": true, "auth": true, "credential": true, "credentials": true,
	"bearer": true, "jwt": true, "apikey": true, "accesskey": true, "privatekey": true,
	"mnemonic": true, "seed": true, "seedphrase": true, "authorization": true,
	"certificate": true, "sshkey": true, "session": true, "cookie": true, "wif": true,
	"xprv": true, "xpriv": true,
}

func stripRedactionMarkers(key string) string {
	return keyRedactionMarkerPattern.ReplaceAllString(key, "")
}

func sensitiveKeyTokensMatch(separated string) bool {
	tokens := strings.Split(separated, "_")
	for i, tok := range tokens {
		if tok == "" {
			continue
		}
		if markerSensitiveKeyTokens[tok] {
			return true
		}
		if i+1 < len(tokens) && markerSensitiveKeyTokens[tok+tokens[i+1]] {
			return true
		}
	}
	return false
}

func markerKeyIsSensitive(key string) bool {
	replaced := keyRedactionMarkerPattern.ReplaceAllString(key, "_")
	_, separated := normalizeSensitiveKeyForms(replaced)
	return sensitiveKeyTokensMatch(separated)
}

func normalizeSensitiveKeyForms(key string) (compact, separated string) {
	clean := stripFormatChars(stripRedactionMarkers(key))
	var cb, sb strings.Builder
	lastSep := true
	appendSep := func() {
		if sb.Len() > 0 && !lastSep {
			sb.WriteByte('_')
			lastSep = true
		}
	}
	prevLowerOrDigit := false
	for _, r := range clean {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			appendSep()
			prevLowerOrDigit = false
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if unicode.IsUpper(r) && prevLowerOrDigit {
				appendSep()
			}
			lower := unicode.ToLower(r)
			cb.WriteRune(lower)
			sb.WriteRune(lower)
			lastSep = false
			prevLowerOrDigit = unicode.IsLower(r) || unicode.IsDigit(r)
			continue
		}
		appendSep()
		prevLowerOrDigit = false
	}
	compact = cb.String()
	separated = strings.Trim(sb.String(), "_")
	for strings.Contains(separated, "__") {
		separated = strings.ReplaceAll(separated, "__", "_")
	}
	return compact, separated
}

func normalizeSensitiveKey(key string) string {
	compact, _ := normalizeSensitiveKeyForms(key)
	return compact
}

func stripKeyInvisibles(s string) string {
	clean := stripFormatChars(s)
	if clean == "" {
		return clean
	}
	var b strings.Builder
	changed := false
	for _, r := range clean {
		if unicode.IsControl(r) || r == utf8.RuneError ||
			(r > 0x7F && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r))) {
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return clean
	}
	return b.String()
}

func isJSONHeaderKey(key string) bool {
	compact, _ := normalizeSensitiveKeyForms(stripRedactionMarkers(key))
	switch compact {
	case "authorization", "proxyauthorization", "cookie", "setcookie":
		return true
	default:
		return false
	}
}

func isJSONSensitiveKey(key string) bool {
	trimmed := strings.TrimSpace(stripFormatChars(key))
	markerPresent := keyRedactionMarkerPattern.MatchString(trimmed)
	compact, separated := normalizeSensitiveKeyForms(trimmed)
	if compact == "" {
		return false
	}
	if safeJSONMetadataKeys[compact] {
		return false
	}
	if isJSONHeaderKey(trimmed) {
		return true
	}
	if markerPresent && markerKeyIsSensitive(trimmed) {
		// Attacker-inserted redaction markers must never disable credential
		// detection, but must not turn benign keys such as secretary/oauth into
		// false positives either.
		return true
	}
	if sensitiveKeyTokensMatch(separated) {
		// Composed/camelCase/separated keys carrying a credential token (for
		// example someAuthorization, my_api_key, user[password]) are sensitive
		// even when the token is not a compact suffix.
		return true
	}
	switch compact {
	case "password", "passwd", "passphrase", "pwd", "pass",
		"secret", "clientsecret", "secretkey", "apisecret", "secretaccesskey", "awssecretaccesskey",
		"apikey", "xapikey", "accesskey", "accesskeyid", "awsaccesskeyid",
		"token", "accesstoken", "refreshtoken", "idtoken", "authtoken",
		"session", "sessionid", "sessiontoken", "cookie", "setcookie",
		"privatekey", "mnemonic", "mnemonicphrase", "seed", "seedphrase", "wif", "xprv", "xpriv",
		"bearer", "jwt", "auth", "credential", "credentials", "pin",
		"authorizationcode", "certificate", "sshkey":
		return true
	}
	if strings.HasPrefix(compact, "xprv") || strings.HasPrefix(compact, "xpriv") {
		return true
	}
	if strings.Contains(compact, "accesskey") {
		return true
	}
	for _, suffix := range []string{
		"password", "passwd", "passphrase", "secret", "clientsecret", "secretkey", "apisecret",
		"secretaccesskey", "awssecretaccesskey", "apikey", "xapikey",
		"token", "accesstoken", "refreshtoken", "idtoken", "authtoken",
		"session", "sessionid", "sessiontoken", "cookie", "setcookie",
		"privatekey", "mnemonic", "mnemonicphrase", "seed", "seedphrase", "wif", "xprv", "xpriv",
		"authorization", "credential", "credentials", "authorizationcode", "certificate", "sshkey",
	} {
		if strings.HasSuffix(compact, suffix) {
			return true
		}
	}
	for _, suffix := range []string{"_pass", "_pin", "_auth", "_bearer", "_jwt", "_credential", "_credentials"} {
		if strings.HasSuffix(separated, suffix) {
			return true
		}
	}
	return false
}

type sanitizeState struct {
	redactor    *vault.Redactor
	opts        SanitizeOptions
	runtime     *sanitizeRuntime
	ticks       int
	count       int
	warnings    []string
	warningSeen map[string]bool
}

func newSanitizeState(redactor *vault.Redactor, opts SanitizeOptions) *sanitizeState {
	return &sanitizeState{redactor: redactor, opts: opts, warningSeen: map[string]bool{}}
}

func (s *sanitizeState) expired() bool {
	if s.runtime == nil {
		return false
	}
	s.ticks++
	if s.ticks&0xFF != 0 {
		return s.runtime.exceeded
	}
	return s.runtime.expired()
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
	out, count, warnings := sanitizePlainRulesWithRuntime(in, s.redactor, s.opts, s.runtime)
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
	if len(data) == 0 || bytes.IndexByte(data, '\\') < 0 {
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

func scrubHeaderJSONValue(v any, st *sanitizeState) any {
	switch t := v.(type) {
	case string:
		if t == redactedSecretPlaceholder || t == "[REDACTED]" {
			return t
		}
		st.count++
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
	if st.expired() {
		return v
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for key, item := range t {
			if st.expired() {
				return v
			}
			newKey := stripKeyInvisibles(key)
			if newKey != key {
				st.count++
			}
			cleanKey, keyCount, keyWarnings := sanitizePlainRulesWithRuntime(newKey, st.redactor, st.opts, st.runtime)
			if cleanKey != newKey {
				newKey = st.mergePlain(cleanKey, keyCount, keyWarnings)
			} else {
				for _, w := range keyWarnings {
					st.warn(w)
				}
			}
			sensitive := isJSONSensitiveKey(key) || isJSONSensitiveKey(newKey)
			if sensitive {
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
	maxLayers := len(s) + 1
	if maxLayers > maxJSONSanitizeLayers {
		maxLayers = maxJSONSanitizeLayers
	}
	current := s
	for layer := 0; layer < maxLayers; layer++ {
		if st.expired() {
			return s
		}
		trimmed := strings.TrimSpace(current)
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
		decoded, ok := decodeEscapedStringLayer([]byte(current))
		if !ok {
			break
		}
		next := strings.TrimSpace(string(decoded))
		if next == "" || next == current {
			break
		}
		current = next
	}
	before := st.count
	san := st.plainString(current)
	if st.count > before {
		return san
	}
	return s
}
