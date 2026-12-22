package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"unicode"
)

// SensitiveJSONKey reports whether a JSON object key names a credential or
// secret-shaped field. Known safe metadata identifiers (fingerprints, public
// keys, rotation policy names, references, token counts) are preserved.
func SensitiveJSONKey(key string) bool {
	compact, separated := normalizeJSONKey(key)
	if compact == "" {
		return false
	}
	if safeJSONKeys[compact] {
		return false
	}
	switch compact {
	case "authorization", "proxyauthorization", "cookie", "setcookie":
		return true
	case "password", "passwd", "passphrase", "pwd", "pass",
		"secret", "clientsecret", "secretkey", "apisecret", "secretaccesskey", "awssecretaccesskey",
		"apikey", "xapikey", "accesskey", "accesskeyid", "awsaccesskeyid",
		"token", "accesstoken", "refreshtoken", "idtoken", "authtoken", "tokenvalue",
		"credential", "credentials", "credentialsecret",
		"privatekey", "sshkey", "authorizationcode", "bearer", "jwt", "auth",
		"sessiontoken", "refresh_token":
		return true
	}
	for _, tok := range separated {
		switch tok {
		case "password", "passwd", "passphrase", "pwd", "secret", "clientsecret",
			"token", "bearer", "jwt", "authorization", "apikey", "accesskey",
			"privatekey", "credential", "credentials", "cookie":
			return true
		case "auth":
			// auth is sensitive as a standalone key or suffix, but avoid
			// matching benign word fragments.
			return true
		}
	}
	for _, suffix := range []string{
		"password", "passwd", "passphrase", "secret", "clientsecret", "secretkey",
		"apisecret", "secretaccesskey", "awssecretaccesskey", "apikey", "xapikey",
		"accesskey", "privatekey", "token", "accesstoken", "refreshtoken", "idtoken",
		"authtoken", "authorization", "credential", "credentials", "cookie", "bearer", "jwt",
	} {
		if strings.HasSuffix(compact, suffix) {
			return true
		}
	}
	for _, suffix := range []string{"_pass", "_auth", "_bearer", "_jwt", "_credential", "_credentials"} {
		joined := strings.Join(separated, "_")
		if strings.HasSuffix(joined, suffix) {
			return true
		}
	}
	return false
}

var safeJSONKeys = map[string]bool{
	"tokenscopehash":    true,
	"keyfingerprint":    true,
	"publickey":         true,
	"keyid":             true,
	"tokentype":         true,
	"tokencount":        true,
	"tokenusage":        true,
	"tokensused":        true,
	"maxtokens":         true,
	"tokens":            true,
	"passwordpolicy":    true,
	"credentialref":     true,
	"credentialid":      true,
	"credentialids":     true,
	"secretname":        true,
	"secretref":         true,
	"tokenref":          true,
	"apikeyset":         true,
	"apikeymasked":      true,
	"authorizationnote": true,
}

func normalizeJSONKey(key string) (string, []string) {
	var cleaned strings.Builder
	for _, r := range key {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) || r == 0xFEFF || r == 0x00AD {
			continue
		}
		cleaned.WriteRune(r)
	}
	raw := strings.TrimSpace(cleaned.String())
	if raw == "" {
		return "", nil
	}
	var compact, separated strings.Builder
	lastSep := true
	prevLowerOrDigit := false
	appendSep := func() {
		if separated.Len() > 0 && !lastSep {
			separated.WriteByte('_')
			lastSep = true
		}
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || r == '-' || r == '.' || r == '/' || r == ':' {
			appendSep()
			prevLowerOrDigit = false
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if unicode.IsUpper(r) && prevLowerOrDigit {
				appendSep()
			}
			lower := unicode.ToLower(r)
			compact.WriteRune(lower)
			separated.WriteRune(lower)
			lastSep = false
			prevLowerOrDigit = unicode.IsLower(r) || unicode.IsDigit(r)
			continue
		}
		appendSep()
		prevLowerOrDigit = false
	}
	sep := strings.Trim(separated.String(), "_")
	for strings.Contains(sep, "__") {
		sep = strings.ReplaceAll(sep, "__", "_")
	}
	if sep == "" {
		return compact.String(), nil
	}
	return compact.String(), strings.Split(sep, "_")
}

func parseJSONValue(raw string) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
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

func isRedactionPlaceholder(s string) bool {
	switch strings.TrimSpace(s) {
	case RedactionMarker, secretPlaceholderMarker:
		return true
	}
	return false
}

func redactSensitiveValue(v any) (any, bool) {
	switch value := v.(type) {
	case string:
		if isRedactionPlaceholder(value) {
			return value, false
		}
		return RedactionMarker, true
	case []any:
		changed := false
		out := make([]any, len(value))
		for i := range value {
			out[i], _ = redactSensitiveValue(value[i])
			changed = true
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[k], _ = redactSensitiveValue(item)
			changed = true
		}
		return out, changed
	case nil:
		return RedactionMarker, true
	default:
		return RedactionMarker, true
	}
}

func redactJSONNode(value any, r *Redactor, strictKeys bool, depth int) (any, bool, error) {
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(v))
		used := make(map[string]bool, len(v))
		changed := false
		for _, key := range keys {
			item := v[key]
			sensitive := SensitiveJSONKey(key)
			newKey := key
			keyChanged := false
			if strictKeys && sensitive {
				newKey = RedactionMarker
				keyChanged = true
			} else if r != nil {
				redactedKey := r.RedactString(key)
				if redactedKey != key {
					newKey = redactedKey
					keyChanged = true
				}
			}
			if newKey == "" {
				newKey = RedactionMarker
				keyChanged = true
			}
			candidate := newKey
			for i := 2; used[candidate]; i++ {
				candidate = newKey + "_" + string(rune('0'+i))
				keyChanged = true
			}
			used[candidate] = true
			if keyChanged {
				changed = true
			}
			var newVal any
			if sensitive {
				var c bool
				newVal, c = redactSensitiveValue(item)
				if c {
					changed = true
				}
			} else {
				var c bool
				var err error
				newVal, c, err = redactJSONNode(item, r, strictKeys, depth)
				if err != nil {
					return nil, false, err
				}
				if c {
					changed = true
				}
			}
			out[candidate] = newVal
		}
		return out, changed, nil
	case []any:
		out := make([]any, len(v))
		changed := false
		for i := range v {
			item, c, err := redactJSONNode(v[i], r, strictKeys, depth)
			if err != nil {
				return nil, false, err
			}
			out[i] = item
			if c {
				changed = true
			}
		}
		return out, changed, nil
	case string:
		out, changed := redactJSONString(v, r, strictKeys, depth)
		return out, changed, nil
	default:
		return v, false, nil
	}
}

func redactJSONString(s string, r *Redactor, strictKeys bool, depth int) (string, bool) {
	out := s
	changed := false
	if r != nil {
		redacted := r.RedactString(s)
		if redacted != s {
			out = redacted
			changed = true
		}
	}
	if depth >= 8 {
		return out, changed
	}
	trimmed := strings.TrimSpace(out)
	if len(trimmed) < 2 {
		return out, changed
	}
	if trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '"' {
		return out, changed
	}
	parsed, ok := parseJSONValue(trimmed)
	if !ok {
		return out, changed
	}
	safe, c, err := redactJSONNode(parsed, r, strictKeys, depth+1)
	if err != nil || !c {
		return out, changed
	}
	encoded, err := json.Marshal(safe)
	if err != nil {
		return out, changed
	}
	return string(encoded), true
}

// RedactJSON recursively redacts JSON strings and values under sensitive keys
// while preserving key names and non-secret structure. Secret-shaped keys are
// replaced collision-safely. Exact secrets registered on r are always removed.
func RedactJSON(raw string, r *Redactor) (string, error) {
	return redactJSONDocument(raw, r, false)
}

// RedactJSONStrict is RedactJSON and additionally replaces sensitive key names
// themselves with the redaction marker (collision-safe). It is used for
// untrusted provenance documents where even credential key names must not be
// persisted or echoed.
func RedactJSONStrict(raw string, r *Redactor) (string, error) {
	return redactJSONDocument(raw, r, true)
}

func redactJSONDocument(raw string, r *Redactor, strictKeys bool) (string, error) {
	parsed, ok := parseJSONValue(raw)
	if !ok {
		if r == nil {
			return raw, nil
		}
		return r.RedactString(raw), nil
	}
	safe, _, err := redactJSONNode(parsed, r, strictKeys, 0)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(safe)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// JSONContainsSensitive reports whether raw contains an exact/pattern secret,
// a sensitive-key value, or a secret-shaped key (including nested JSON string
// values). Non-JSON input is checked with the redactor patterns only.
func JSONContainsSensitive(raw string, r *Redactor) bool {
	if r == nil {
		r = NewRedactor()
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if parsed, ok := parseJSONValue(trimmed); ok {
		return jsonNodeContainsSensitive(parsed, r, 0)
	}
	return r.RedactString(raw) != raw
}

func jsonNodeContainsSensitive(value any, r *Redactor, depth int) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if r.RedactString(key) != key || SensitiveJSONKey(key) {
				return true
			}
			if jsonNodeContainsSensitive(item, r, depth) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if jsonNodeContainsSensitive(item, r, depth) {
				return true
			}
		}
	case string:
		if r.RedactString(v) != v {
			return true
		}
		if depth < 8 {
			trimmed := strings.TrimSpace(v)
			if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"') {
				if parsed, ok := parseJSONValue(trimmed); ok {
					return jsonNodeContainsSensitive(parsed, r, depth+1)
				}
			}
		}
	}
	return false
}

// ErrInvalidJSON is intentionally unused by callers that fall back to text
// redaction, but retained so strict future callers can distinguish parse
// failures if needed.
var ErrInvalidJSON = errors.New("vault: invalid JSON document")
