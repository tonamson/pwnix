package poc

import (
	"bytes"
	"errors"
	"regexp"
	"strings"

	"pwnix/internal/vault"
)

var (
	ErrRedactorRequired    = errors.New("poc: redactor is required")
	ErrStoreRequired       = errors.New("poc: store is required")
	ErrArtifactsRequired   = errors.New("poc: artifacts store is required")
	ErrVerifyRequired      = errors.New("poc: verify service is required")
	ErrApprovalsRequired   = errors.New("poc: approval service is required")
	ErrFindingNotVerified  = errors.New("poc: finding is not verified")
	ErrUnsupportedLanguage = errors.New("poc: unsupported language")
	ErrPackageNotFound     = errors.New("poc: package not found")
	ErrInvalidPackage      = errors.New("poc: invalid package")
	ErrPackageTooLarge     = errors.New("poc: package file exceeds size cap")
	ErrPackageBinary       = errors.New("poc: package text contains binary/NUL bytes")
	ErrExecutorUnavailable = errors.New("poc: executor unavailable")
	ErrScopeUnavailable    = errors.New("poc: scope validator unavailable")
)

type SanitizeOptions struct {
	RedactPII    bool
	Placeholders map[string]string
}

type SanitizeResult struct {
	Data           []byte
	RedactionCount int
	Warnings       []string
}

type sanitizePattern struct {
	re   *regexp.Regexp
	repl string
	kind string
}

const (
	redactedSecretPlaceholder = "[REDACTED_SECRET]"
	redactedEmailPlaceholder  = "[USER_EMAIL]"
	redactedPhonePlaceholder  = "[PHONE]"
)

var (
	quoteOptional                 = `(?:[\\]*["'])?`
	keyMarkerOptional             = `(?:\s*\[REDACTED(?:_SECRET)?\])*`
	assignmentSep                 = `\s*[\\]*[:=][\\]*\s*`
	apiKeyAssignmentPrefix        = quoteOptional + `(?:x[-_ ]?api[-_ ]?key|api[-_ ]?key|apikey|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?access[-_ ]?key|aws[-_ ]?access[-_ ]?key(?:[-_ ]?id)?|access[-_ ]?key(?:[-_ ]?id)?|secret[-_ ]?key|client[-_ ]?secret|api[-_ ]?secret|private[-_ ]?key|access[-_ ]?token|auth[-_ ]?token|refresh[-_ ]?token|id[-_ ]?token|authorization[-_ ]?code|certificate|ssh[-_ ]?key)` + keyMarkerOptional + quoteOptional + keyMarkerOptional + assignmentSep
	passwordAssignmentPrefix      = quoteOptional + `(?:password|passwd|passphrase|pwd|pass|pin)` + keyMarkerOptional + quoteOptional + keyMarkerOptional + assignmentSep
	genericSecretAssignmentPrefix = quoteOptional + `(?:bearer|jwt|auth|credential|credentials|secret|token)` + keyMarkerOptional + quoteOptional + keyMarkerOptional + assignmentSep
	authorizationHeaderPrefix     = `(?:[\\]*["'])?(?:proxy-)?authorization` + keyMarkerOptional + `(?:[\\]*["'])?` + keyMarkerOptional + `\s*[:=]\s*`
	cookieHeaderPrefix            = `(?:[\\]*["'])?(?:set-)?cookie` + keyMarkerOptional + `(?:[\\]*["'])?` + keyMarkerOptional + `\s*[:=]\s*`
)

var foldedHeaderLinePattern = regexp.MustCompile(`(?i)^[ \t]*(?:(?:[\\]*["'])?(?:proxy-)?authorization` + keyMarkerOptional + `(?:[\\]*["'])?|(?:[\\]*["'])?(?:set-)?cookie` + keyMarkerOptional + `(?:[\\]*["'])?)[ \t]*[:=]`)

// foldHeaderContinuations joins HTTP header continuation lines (lines starting
// with SP/HTAB after a header line) into the header line so the secret on the
// continuation line is scrubbed with the header value.
func foldHeaderContinuations(in string) string {
	if !strings.ContainsAny(in, "\r\n") {
		return in
	}
	parts := strings.Split(in, "\n")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		line := strings.TrimSuffix(part, "\r")
		if len(out) > 0 && len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			prevRaw := out[len(out)-1]
			prev := strings.TrimSuffix(prevRaw, "\r")
			if foldedHeaderLinePattern.MatchString(prev) {
				out[len(out)-1] = strings.TrimRight(prev, " \t") + " " + strings.TrimSpace(line)
				continue
			}
		}
		out = append(out, part)
	}
	return strings.Join(out, "\n")
}

var credentialLineStartPattern = regexp.MustCompile(`(?i)^[ \t]*(?:` + authorizationHeaderPrefix + `|` + cookieHeaderPrefix + `|` + passwordAssignmentPrefix + `|` + apiKeyAssignmentPrefix + `|` + genericSecretAssignmentPrefix + `)`)
var unquotedAssignmentLinePattern = regexp.MustCompile(`(?i)^[ \t]*(?:` + authorizationHeaderPrefix + `|` + cookieHeaderPrefix + `|` + passwordAssignmentPrefix + `|` + apiKeyAssignmentPrefix + `|` + genericSecretAssignmentPrefix + `)(?:[^\s"'\[\r\n\\]|\[REDACTED(?:_SECRET)?\])`)

func isBareContinuationToken(s string) bool {
	if len(s) < 2 {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '"', '\'', '[', ']', '{', '}', '(', ')', '<', '>', ':', ',', ';', '\\':
			return false
		}
	}
	return true
}

func looksLikeKeyValueLine(trimmed string) bool {
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return true
	}
	if strings.Contains(trimmed, ":") {
		return true
	}
	unpadded := strings.TrimRight(trimmed, "=")
	return strings.Contains(unpadded, "=")
}

func isUnquotedContinuationLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || credentialLineStartPattern.MatchString(line) {
		return false
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "\"") || strings.HasPrefix(trimmed, "'") ||
		strings.HasPrefix(trimmed, "}") || strings.HasPrefix(trimmed, "]") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return false
	}
	if looksLikeKeyValueLine(trimmed) {
		return false
	}
	if line[0] == ' ' || line[0] == '\t' {
		return true
	}
	return isBareContinuationToken(trimmed)
}

// scrubUnquotedAssignmentContinuations fails closed on unquoted credential
// assignment values continued on following lines (indented or bare-token
// continuation lines) before vault default patterns can strip the key.
func scrubUnquotedAssignmentContinuations(in string) (string, int) {
	if !strings.Contains(in, "\n") {
		return in, 0
	}
	parts := strings.Split(in, "\n")
	count := 0
	active := false
	for i, part := range parts {
		line := strings.TrimSuffix(part, "\r")
		cr := strings.HasSuffix(part, "\r")
		if active && isUnquotedContinuationLine(line) {
			trimmed := strings.TrimLeft(line, " \t")
			prefix := line[:len(line)-len(trimmed)]
			repl := prefix + redactedSecretPlaceholder
			if cr {
				repl += "\r"
			}
			if repl != part {
				parts[i] = repl
				count++
			}
			continue
		}
		active = false
		if unquotedAssignmentLinePattern.MatchString(line) {
			active = true
		}
	}
	return strings.Join(parts, "\n"), count
}

func headerSanitizePatterns(prefix, kind string) []sanitizePattern {
	arrayValue := regexp.MustCompile(`(?i)(` + prefix + `)\[\s*(?:[\\]*["'][^\[\]]*)\]`)
	quotedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\\r\n])*)([\\]*")`)
	quotedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\\r\n])*)([\\]*')`)
	quotedSegment := regexp.MustCompile(`(?i)(` + prefix + `)([^\s"'\[\\](?:\\.|[^"'\[\r\n\\])*?(?:[ \t]+|[ \t]*[=:][ \t]*))(?:[\\]*"(?:\\.|[^"\\\r\n])*[\\]*"|[\\]*'(?:\\.|[^'\\\r\n])*[\\]*')[^\r\n]*`)
	unquoted := regexp.MustCompile(`(?i)(` + prefix + `)([^\s"'\[\\](?:\\.|[^"'\[\r\n\\])*)`)
	placeholderPrefix := regexp.MustCompile(`(?i)(` + prefix + `)(?:[ \t]*\[REDACTED(?:_SECRET)?\][ \t]*)+([^\r\n]+)`)
	return []sanitizePattern{
		{arrayValue, `${1}["` + redactedSecretPlaceholder + `"]`, kind},
		{quotedDouble, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{quotedSingle, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{quotedSegment, `${1}` + redactedSecretPlaceholder, kind},
		{unquoted, `${1}` + redactedSecretPlaceholder, kind},
		{placeholderPrefix, `${1}` + redactedSecretPlaceholder, kind},
	}
}

func assignmentSanitizePatterns(prefix, kind string) []sanitizePattern {
	arrayValue := regexp.MustCompile(`(?i)(` + prefix + `)\[\s*(?:[\\]*["'][^\[\]]*)\]`)
	quotedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\])*)([\\]*")`)
	quotedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\])*)([\\]*')`)
	unclosedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\])*)\z`)
	unclosedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\])*)\z`)
	unquoted := regexp.MustCompile(`(?i)(` + prefix + `)([^\s,;"'<>\[\]\\]+)`)
	placeholderPrefix := regexp.MustCompile(`(?i)(` + prefix + `)(?:[ \t]*\[REDACTED(?:_SECRET)?\][ \t]*)+([^\r\n]+)`)
	return []sanitizePattern{
		{arrayValue, `${1}["` + redactedSecretPlaceholder + `"]`, kind},
		{quotedDouble, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{quotedSingle, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{unclosedDouble, `${1}${2}` + redactedSecretPlaceholder, kind},
		{unclosedSingle, `${1}${2}` + redactedSecretPlaceholder, kind},
		{unquoted, `${1}` + redactedSecretPlaceholder, kind},
		{placeholderPrefix, `${1}` + redactedSecretPlaceholder, kind},
	}
}

var sanitizePatterns = func() []sanitizePattern {
	patterns := []sanitizePattern{}
	// Authorization/Proxy-Authorization/Cookie headers cover all schemes and
	// quoted/JSON forms: {"Authorization": "Basic ..."}, 'Cookie': '...',
	// Authorization: Basic "quoted-secret", Cookie: session="...".
	patterns = append(patterns, headerSanitizePatterns(authorizationHeaderPrefix, "authorization")...)
	patterns = append(patterns, headerSanitizePatterns(cookieHeaderPrefix, "cookie")...)
	// Quoted and unquoted password/API-key/credential assignments preserve
	// surrounding JSON/HTML quote structure while replacing only the secret
	// value; arbitrary backslash-escaped quote/key/separator layers are allowed.
	patterns = append(patterns, assignmentSanitizePatterns(passwordAssignmentPrefix, "password")...)
	patterns = append(patterns, assignmentSanitizePatterns(apiKeyAssignmentPrefix, "api_key_assignment")...)
	patterns = append(patterns, assignmentSanitizePatterns(genericSecretAssignmentPrefix, "credential_assignment")...)
	patterns = append(patterns, []sanitizePattern{
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), `[REDACTED]`, "private_key"},
		{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), `[REDACTED]`, "private_key"},
		{regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`), redactedSecretPlaceholder, "api_key"},
		{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), redactedSecretPlaceholder, "aws_key"},
		{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`), redactedSecretPlaceholder, "github_token"},
		{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), redactedSecretPlaceholder, "github_token"},
		{regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), redactedSecretPlaceholder, "slack_token"},
		{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redactedSecretPlaceholder, "jwt"},
	}...)
	return patterns
}()
var (
	piiEmailPattern = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	piiPhonePattern = regexp.MustCompile(`(?:\+?\d{1,3}[ .-])?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}`)
)

func appendPlaceholderWarnings(res *SanitizeResult, out string, opts SanitizeOptions) {
	for key := range opts.Placeholders {
		if key != "" && !strings.Contains(out, key) {
			res.Warnings = append(res.Warnings, "missing required placeholder: "+key)
		}
	}
}

var safePlainCredentialKeys = map[string]bool{
	"oauth": true, "secretary": true, "credential_id": true, "secret_name": true,
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func plainCredentialMatchIsSafeFalsePositive(out string, matchStart int) bool {
	if matchStart < 0 || matchStart >= len(out) {
		return false
	}
	start := matchStart
	for start > 0 && isWordByte(out[start-1]) {
		start--
	}
	end := start
	for end < len(out) && isWordByte(out[end]) {
		end++
	}
	return safePlainCredentialKeys[strings.ToLower(out[start:end])]
}

func applySanitizePattern(p sanitizePattern, out string) (string, int) {
	matches := p.re.FindAllStringSubmatchIndex(out, -1)
	if len(matches) == 0 {
		return out, 0
	}
	var b strings.Builder
	last := 0
	count := 0
	for _, m := range matches {
		if m[0] < last {
			continue
		}
		if plainCredentialMatchIsSafeFalsePositive(out, m[0]) {
			continue
		}
		repl := p.re.ExpandString(nil, p.repl, out, m)
		if string(repl) == out[m[0]:m[1]] {
			continue
		}
		b.WriteString(out[last:m[0]])
		b.Write(repl)
		last = m[1]
		count++
	}
	if count == 0 {
		return out, 0
	}
	b.WriteString(out[last:])
	return b.String(), count
}

// sanitizePlainRules applies the non-JSON text redaction floor: vault exact
// secrets plus regex header/credential/PII scrubbing.
func sanitizePlainRules(in string, redactor *vault.Redactor, opts SanitizeOptions) (string, int, []string) {
	count := 0
	warnings := []string{}
	out := stripFormatChars(in)
	if out != in {
		count++
	}
	if folded := foldHeaderContinuations(out); folded != out {
		out = folded
		count++
	}
	if scrubbed, n := scrubUnquotedAssignmentContinuations(out); n > 0 {
		out = scrubbed
		count += n
	}
	// Apply our structural header/credential/multiline patterns BEFORE the
	// vault redactor's default assignment patterns can strip a key and orphan
	// continuation lines.
	for _, p := range sanitizePatterns {
		next, n := applySanitizePattern(p, out)
		if n > 0 {
			count += n
			out = next
		}
	}
	redacted := redactor.RedactString(out)
	if redacted != out {
		count++
		warnings = append(warnings, "redacted operator vault secret")
	}
	out = redacted
	// Re-scan after the vault redactor: its default assignment patterns may
	// have rewritten a line or exposed a nested variant.
	for _, p := range sanitizePatterns {
		next, n := applySanitizePattern(p, out)
		if n > 0 {
			count += n
			out = next
		}
	}
	if opts.RedactPII {
		if n := len(piiEmailPattern.FindAllStringIndex(out, -1)); n > 0 {
			count += n
			out = piiEmailPattern.ReplaceAllString(out, redactedEmailPlaceholder)
			warnings = append(warnings, "redacted PII email placeholder")
		}
		if n := len(piiPhonePattern.FindAllStringIndex(out, -1)); n > 0 {
			count += n
			out = piiPhonePattern.ReplaceAllString(out, redactedPhonePlaceholder)
			warnings = append(warnings, "redacted PII phone placeholder")
		}
	}
	return out, count, warnings
}

func sanitizeTextOnce(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
	if redactor == nil {
		return SanitizeResult{}, ErrRedactorRequired
	}
	res := SanitizeResult{Warnings: []string{}}
	// JSON-aware structural sanitization comes first: parse valid JSON
	// documents (any whitespace), recurse through objects/arrays/nested JSON
	// strings/escaped layers, scrub header values and keep output valid JSON.
	if root, _, ok := decodeJSONDocumentLayers(data, maxJSONSanitizeLayers); ok {
		st := newSanitizeState(redactor, opts)
		sanitized := sanitizeJSONValue(root, st, 0)
		out := string(data)
		if st.count > 0 {
			if encoded, err := encodeJSONDocument(sanitized); err == nil {
				out = string(encoded)
				res.RedactionCount = st.count
				res.Warnings = append(res.Warnings, st.warnings...)
			} else {
				plainOut, count, warnings := sanitizePlainRules(string(data), redactor, opts)
				out = plainOut
				res.RedactionCount = count
				res.Warnings = append(res.Warnings, warnings...)
			}
		}
		res.Data = []byte(out)
		appendPlaceholderWarnings(&res, out, opts)
		return res, nil
	}
	out, count, warnings := sanitizePlainRules(string(data), redactor, opts)
	res.RedactionCount = count
	res.Warnings = append(res.Warnings, warnings...)
	res.Data = []byte(out)
	appendPlaceholderWarnings(&res, out, opts)
	return res, nil
}

var credentialPrefixPattern = regexp.MustCompile(`(?i)(?:` + authorizationHeaderPrefix + `|` + cookieHeaderPrefix + `|` + passwordAssignmentPrefix + `|` + apiKeyAssignmentPrefix + `|` + genericSecretAssignmentPrefix + `)`)

var residualPlaceholderValuePattern = regexp.MustCompile(`(?i)^[\s\\]*(?:\[\s*[\\"']*|["']?[\\]*)?\[REDACTED(?:_SECRET)?\]`)

func residualPlainCredential(s string) bool {
	matches := credentialPrefixPattern.FindAllStringIndex(s, -1)
	for _, m := range matches {
		if plainCredentialMatchIsSafeFalsePositive(s, m[0]) {
			continue
		}
		rest := s[m[1]:]
		if strings.TrimSpace(rest) == "" || residualPlaceholderValuePattern.MatchString(rest) {
			continue
		}
		return true
	}
	return false
}

func isPlaceholderJSONValue(v any) bool {
	switch t := v.(type) {
	case string:
		return t == redactedSecretPlaceholder || t == "[REDACTED]"
	case []any:
		for _, item := range t {
			if !isPlaceholderJSONValue(item) {
				return false
			}
		}
		return true
	case map[string]any:
		for _, item := range t {
			if !isPlaceholderJSONValue(item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func residualJSONValue(v any, redactor *vault.Redactor, opts SanitizeOptions, depth, maxDepth int) bool {
	if depth > maxDepth {
		return true
	}
	switch t := v.(type) {
	case map[string]any:
		for key, item := range t {
			if clean, _, _ := sanitizePlainRules(key, redactor, opts); clean != key {
				return true
			}
			if isJSONSensitiveKey(key) || isJSONSensitiveKey(stripKeyInvisibles(key)) {
				if !isPlaceholderJSONValue(item) {
					return true
				}
				continue
			}
			if residualJSONValue(item, redactor, opts, depth+1, maxDepth) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if residualJSONValue(item, redactor, opts, depth+1, maxDepth) {
				return true
			}
		}
	case string:
		if residualJSONString(t, redactor, opts, depth+1, maxDepth) {
			return true
		}
	}
	return false
}

func residualJSONString(s string, redactor *vault.Redactor, opts SanitizeOptions, depth, maxDepth int) bool {
	if depth > maxDepth {
		return true
	}
	maxLayers := maxDepth - depth
	if maxLayers < 8 {
		maxLayers = 8
	}
	current := s
	for layer := 0; layer < maxLayers; layer++ {
		if current == "" {
			return false
		}
		trimmed := strings.TrimSpace(current)
		if trimmed != "" && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, `"`)) {
			if v, ok := decodeJSONStrict([]byte(trimmed)); ok {
				switch inner := v.(type) {
				case map[string]any, []any:
					return residualJSONValue(inner, redactor, opts, depth+1, maxDepth)
				case string:
					if inner != current {
						current = inner
						continue
					}
				}
			}
		}
		if clean, _, _ := sanitizePlainRules(current, redactor, opts); clean != current {
			return true
		}
		if residualPlainCredential(current) {
			return true
		}
		decoded, ok := decodeEscapedStringLayer([]byte(current))
		if !ok || string(decoded) == current {
			return false
		}
		current = string(decoded)
	}
	return true
}

func detectResidualView(view string, redactor *vault.Redactor, opts SanitizeOptions, depth, maxDepth int) bool {
	san, err := sanitizeTextOnce([]byte(view), redactor, opts)
	if err != nil || string(san.Data) != view {
		return true
	}
	if redactor.RedactString(view) != view {
		return true
	}
	trimmed := strings.TrimSpace(view)
	if trimmed == "" {
		return false
	}
	if v, ok := decodeJSONStrict([]byte(trimmed)); ok {
		return residualJSONValue(v, redactor, opts, depth, maxDepth)
	}
	return residualPlainCredential(view)
}

type residualGuardView struct {
	data  string
	depth int
}

func hasResidualCredentialPattern(data []byte, redactor *vault.Redactor, opts SanitizeOptions) bool {
	if len(data) == 0 {
		return false
	}
	root := string(data)
	maxDepth := len(data) + 1
	if maxDepth < 8 {
		maxDepth = 8
	}
	budget := int64(len(data))*8 + (1 << 20)
	if budget > 64<<20 {
		budget = 64 << 20
	}
	seen := map[string]bool{root: true}
	queue := []residualGuardView{{data: root}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if int64(len(cur.data)) > budget {
			return true
		}
		budget -= int64(len(cur.data))
		if detectResidualView(cur.data, redactor, opts, cur.depth, maxDepth) {
			return true
		}
		if cur.depth >= maxDepth || len(seen) > maxDepth*2 {
			continue
		}
		if stripped := stripFormatChars(cur.data); stripped != cur.data && !seen[stripped] {
			seen[stripped] = true
			queue = append(queue, residualGuardView{data: stripped, depth: cur.depth + 1})
		}
		if decoded, ok := decodeEscapedStringLayer([]byte(cur.data)); ok {
			next := string(decoded)
			if next != "" && !seen[next] {
				seen[next] = true
				queue = append(queue, residualGuardView{data: next, depth: cur.depth + 1})
			}
		}
	}
	return false
}

func sanitizeText(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
	if redactor == nil {
		return SanitizeResult{}, ErrRedactorRequired
	}
	res, err := sanitizeTextOnce(data, redactor, opts)
	if err != nil {
		return SanitizeResult{}, err
	}
	for pass := 0; pass < 4; pass++ {
		if !hasResidualCredentialPattern(res.Data, redactor, opts) {
			return res, nil
		}
		next, nerr := sanitizeTextOnce(res.Data, redactor, opts)
		if nerr != nil {
			return SanitizeResult{}, nerr
		}
		res.RedactionCount += next.RedactionCount
		seen := map[string]bool{}
		for _, w := range res.Warnings {
			seen[w] = true
		}
		for _, w := range next.Warnings {
			if !seen[w] {
				res.Warnings = append(res.Warnings, w)
				seen[w] = true
			}
		}
		if bytes.Equal(next.Data, res.Data) {
			break
		}
		res.Data = next.Data
	}
	if hasResidualCredentialPattern(res.Data, redactor, opts) {
		return SanitizeResult{
			Data:           []byte("[REDACTED]"),
			RedactionCount: res.RedactionCount + 1,
			Warnings:       append(res.Warnings, "residual credential pattern blocked"),
		}, ErrResidualSecret
	}
	return res, nil
}

// Sanitize applies vault exact-secret redaction plus credential/PII pattern
// removers to data and returns the redacted bytes, count and warnings.
func Sanitize(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
	return sanitizeText(data, redactor, opts)
}

// Service/approval/replay sentinel errors.
var (
	ErrApprovalRequired       = errors.New("poc: approval required")
	ErrApprovalHashMismatch   = errors.New("poc: approval hash mismatch")
	ErrApprovalExpired        = errors.New("poc: approval expired")
	ErrApprovalConsumed       = errors.New("poc: approval already consumed")
	ErrApprovalInvalid        = errors.New("poc: approval invalid")
	ErrArgsContainSecret      = errors.New("poc: arguments contain a secret or invalid value")
	ErrInvalidMode            = errors.New("poc: invalid replay mode")
	ErrInvalidInterpreter     = errors.New("poc: interpreter does not match package language")
	ErrTargetRequired         = errors.New("poc: in_scope_target requires an absolute http/https target")
	ErrScopeDenied            = errors.New("poc: target is outside engagement scope")
	ErrEngagementUnauthorized = errors.New("poc: engagement is not active or authorization window is invalid")
	ErrUnsupportedTargetMode  = errors.New("poc: unsupported target mode for interpreter")
	ErrInterpreterUnavailable = errors.New("poc: interpreter unavailable in sandbox image")
	ErrProxySecretUnavailable = errors.New("poc: engagement proxy secret unavailable")
	ErrReplayRequestRequired  = errors.New("poc: replay_request_id is required")
	ErrResidualSecret         = errors.New("poc: residual credential pattern remains after sanitization")
)
