package poc

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"time"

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

// MaxSanitizeInputBytes bounds one sanitizer call so oversized input fails
// closed instead of stalling report/evidence pipelines.
const MaxSanitizeInputBytes = 16 << 20

const maxSanitizeDuration = 10 * time.Second

type sanitizeRuntime struct {
	deadline  time.Time
	exceeded  bool
	nextCheck int64
}

func newSanitizeRuntime() *sanitizeRuntime {
	return &sanitizeRuntime{deadline: time.Now().Add(maxSanitizeDuration), nextCheck: 64 << 10}
}

func (rt *sanitizeRuntime) expired() bool {
	if rt == nil || rt.exceeded {
		return rt != nil && rt.exceeded
	}
	if time.Now().After(rt.deadline) {
		rt.exceeded = true
	}
	return rt.exceeded
}

func (rt *sanitizeRuntime) charge(bytes int) bool {
	if rt == nil || rt.exceeded {
		return rt != nil && rt.exceeded
	}
	rt.nextCheck -= int64(bytes)
	if rt.nextCheck <= 0 {
		rt.nextCheck = 64 << 10
		if time.Now().After(rt.deadline) {
			rt.exceeded = true
		}
	}
	return rt.exceeded
}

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
	re          *regexp.Regexp
	repl        string
	kind        string
	requiresAny string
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
	combinedHeaderPrefix          = `(?:` + authorizationHeaderPrefix + `|` + cookieHeaderPrefix + `)`
	combinedAssignmentPrefix      = `(?:` + passwordAssignmentPrefix + `|` + apiKeyAssignmentPrefix + `|` + genericSecretAssignmentPrefix + `)`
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
var unquotedAssignmentLinePattern = regexp.MustCompile(`(?i)^[ \t]*(?:` + authorizationHeaderPrefix + `|` + cookieHeaderPrefix + `|` + passwordAssignmentPrefix + `|` + apiKeyAssignmentPrefix + `|` + genericSecretAssignmentPrefix + `)(?:[^\s"'\[\r\n\\]|\[REDACTED(?:_SECRET)?\]|\\)`)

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
	return scrubUnquotedAssignmentContinuationsRuntime(in, nil)
}

func scrubUnquotedAssignmentContinuationsRuntime(in string, rt *sanitizeRuntime) (string, int) {
	if !strings.Contains(in, "\n") {
		return in, 0
	}
	if _, ok := credentialTriggerLower(in); !ok {
		return in, 0
	}
	if rt != nil && rt.charge(len(in)) {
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
	placeholderPrefix := regexp.MustCompile(`(?i)(` + prefix + `)[ \t\\"']*(?:\[[ \t\\"']*)?\[REDACTED(?:_SECRET)?\](?:[ \t\\"'\]]*)(?:[^\s,;}\]\\"'][^\r\n]*)`)
	return []sanitizePattern{
		{arrayValue, `${1}["` + redactedSecretPlaceholder + `"]`, kind, "["},
		{quotedDouble, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind, `"`},
		{quotedSingle, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind, "'"},
		{quotedSegment, `${1}` + redactedSecretPlaceholder, kind, `"'`},
		{unquoted, `${1}` + redactedSecretPlaceholder, kind, ""},
		{placeholderPrefix, `${1}` + redactedSecretPlaceholder, kind, "["},
	}
}

func assignmentSanitizePatterns(prefix, kind string) []sanitizePattern {
	arrayValue := regexp.MustCompile(`(?i)(` + prefix + `)\[\s*(?:[\\]*["'][^\[\]]*)\]`)
	quotedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\])*)([\\]*")`)
	quotedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\])*)([\\]*')`)
	unclosedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\])*)\z`)
	unclosedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\])*)\z`)
	unquoted := regexp.MustCompile(`(?i)(` + prefix + `)([^\s,;"'<>\[\]\\]+)`)
	placeholderPrefix := regexp.MustCompile(`(?i)(` + prefix + `)[ \t\\"']*(?:\[[ \t\\"']*)?\[REDACTED(?:_SECRET)?\](?:[ \t\\"'\]]*)(?:[^\s,;}\]\\"'][^\r\n]*)`)
	return []sanitizePattern{
		{arrayValue, `${1}["` + redactedSecretPlaceholder + `"]`, kind, "["},
		{quotedDouble, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind, `"`},
		{quotedSingle, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind, "'"},
		{unclosedDouble, `${1}${2}` + redactedSecretPlaceholder, kind, `"`},
		{unclosedSingle, `${1}${2}` + redactedSecretPlaceholder, kind, "'"},
		{unquoted, `${1}` + redactedSecretPlaceholder, kind, ""},
		{placeholderPrefix, `${1}` + redactedSecretPlaceholder, kind, "["},
	}
}

var (
	headerSanitizePatternList     = headerSanitizePatterns(combinedHeaderPrefix, "header")
	assignmentSanitizePatternList = assignmentSanitizePatterns(combinedAssignmentPrefix, "credential_assignment")
	tokenSanitizePatternList      = []sanitizePattern{
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), `[REDACTED]`, "private_key", ""},
		{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), `[REDACTED]`, "private_key", ""},
		{regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`), redactedSecretPlaceholder, "api_key", ""},
		{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), redactedSecretPlaceholder, "aws_key", ""},
		{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`), redactedSecretPlaceholder, "github_token", ""},
		{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), redactedSecretPlaceholder, "github_token", ""},
		{regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), redactedSecretPlaceholder, "slack_token", ""},
		{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redactedSecretPlaceholder, "jwt", ""},
	}
)

type sanitizePatternGroup struct {
	patterns       []sanitizePattern
	matches        func(lower string) bool
	needsSeparator bool
}

func lowerHasAny(lower string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

var sanitizePatternGroups = []sanitizePatternGroup{
	{
		patterns:       headerSanitizePatternList,
		needsSeparator: true,
		matches: func(lower string) bool {
			return lowerHasAny(lower, "authorization", "cookie")
		},
	},
	{
		patterns:       assignmentSanitizePatternList,
		needsSeparator: true,
		matches: func(lower string) bool {
			return lowerHasAny(lower, "pass", "pwd", "pin", "key", "secret", "token", "certificate", "bearer", "jwt", "auth", "credential",
				"authorization_", "authorization-", "authorizationcode", "authorization code")
		},
	},
	{
		patterns: tokenSanitizePatternList,
		matches: func(lower string) bool {
			return lowerHasAny(lower, "-----begin", "sk-", "akia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox", "eyj")
		},
	},
}
var sanitizePatterns = func() []sanitizePattern {
	out := []sanitizePattern{}
	for _, group := range sanitizePatternGroups {
		out = append(out, group.patterns...)
	}
	return out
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

var credentialKeywordPattern = regexp.MustCompile(`(?i)(?:authorization[-_ ]?code|proxy[-_ ]?authorization|set[-_ ]?cookie|x[-_ ]?api[-_ ]?key|api[-_ ]?key|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?access[-_ ]?key|aws[-_ ]?access[-_ ]?key(?:[-_ ]?id)?|access[-_ ]?key(?:[-_ ]?id)?|secret[-_ ]?key|client[-_ ]?secret|api[-_ ]?secret|private[-_ ]?key|access[-_ ]?token|auth[-_ ]?token|refresh[-_ ]?token|id[-_ ]?token|certificate|ssh[-_ ]?key|passphrase|password|passwd|pwd|pass|pin|bearer|jwt|auth|credential|credentials|secret|token|authorization|cookie|apikey|key)`)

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
	if p.requiresAny != "" && !strings.ContainsAny(out, p.requiresAny) {
		return out, 0
	}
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

func simpleAssignmentKeyByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func isSimplePlaceholderExact(s string) bool {
	s = strings.TrimSpace(s)
	return s == redactedSecretPlaceholder || s == "[REDACTED]"
}

// fastScrubSimpleCredentialLine handles the common one-assignment-per-line
// case (including multiline simple quoted values) without invoking the heavy
// structural regex groups. Anything with escapes, prefixes, markers, arrays,
// trailing clauses or multiple assignments falls back to the regex path.
func fastScrubSimpleCredentialLine(in string, start, lineEnd int) (string, int, int, bool) {
	line := in[start:lineEnd]
	contentLen := len(line)
	for contentLen > 0 && (line[contentLen-1] == '\n' || line[contentLen-1] == '\r') {
		contentLen--
	}
	content := line[:contentLen]
	lineEnding := line[contentLen:]
	pos := 0
	for pos < len(content) && (content[pos] == ' ' || content[pos] == '\t') {
		pos++
	}
	keyStart := pos
	if pos >= len(content) || !((content[pos] >= 'a' && content[pos] <= 'z') || (content[pos] >= 'A' && content[pos] <= 'Z')) {
		return "", 0, 0, false
	}
	for pos < len(content) && simpleAssignmentKeyByte(content[pos]) {
		pos++
	}
	key := content[keyStart:pos]
	for pos < len(content) && (content[pos] == ' ' || content[pos] == '\t') {
		pos++
	}
	if pos >= len(content) || (content[pos] != ':' && content[pos] != '=') {
		return "", 0, 0, false
	}
	if !isJSONSensitiveKey(key) {
		return "", 0, 0, false
	}
	pos++
	for pos < len(content) && (content[pos] == ' ' || content[pos] == '\t') {
		pos++
	}
	if pos >= len(content) {
		return "", 0, 0, false
	}
	valueStart := pos
	if isSimplePlaceholderExact(content[valueStart:]) {
		return line, 0, lineEnd, true
	}
	quote := content[valueStart]
	if quote == '\'' || quote == '"' {
		absQuote := start + valueStart
		i := absQuote + 1
		for i < len(in) {
			if in[i] == '\\' {
				return "", 0, 0, false
			}
			if in[i] == quote {
				break
			}
			i++
		}
		if i >= len(in) {
			return "", 0, 0, false
		}
		closeAbs := i
		closeLineEnd := len(in)
		if j := strings.IndexByte(in[closeAbs+1:], '\n'); j >= 0 {
			closeLineEnd = closeAbs + 1 + j + 1
		}
		trailing := in[closeAbs+1 : closeLineEnd]
		if strings.TrimRight(trailing, " \t\r\n") != "" {
			return "", 0, 0, false
		}
		inner := in[absQuote+1 : closeAbs]
		if isSimplePlaceholderExact(inner) {
			return in[start:closeLineEnd], 0, closeLineEnd, true
		}
		out := content[:valueStart] + string(quote) + redactedSecretPlaceholder + string(quote) + in[closeAbs+1:closeLineEnd]
		return out, 1, closeLineEnd, true
	}
	// Unquoted simple token to end of line (only trailing spaces).
	tokenEnd := valueStart
	for tokenEnd < contentLen && content[tokenEnd] != ' ' && content[tokenEnd] != '\t' {
		ch := content[tokenEnd]
		if ch == '"' || ch == '\'' || ch == '[' || ch == ']' || ch == '\\' || ch == ',' || ch == ';' || ch == '<' || ch == '>' {
			return "", 0, 0, false
		}
		tokenEnd++
	}
	if strings.TrimSpace(content[tokenEnd:]) != "" {
		return "", 0, 0, false
	}
	if tokenEnd == valueStart {
		return "", 0, 0, false
	}
	out := content[:valueStart] + redactedSecretPlaceholder + content[tokenEnd:] + lineEnding
	return out, 1, lineEnd, true
}

func credentialTriggerLower(s string) (string, bool) {
	if len(s) < 3 {
		return "", false
	}
	lower := strings.ToLower(s)
	hasSeparator := strings.ContainsAny(s, ":=")
	for _, group := range sanitizePatternGroups {
		if group.needsSeparator && !hasSeparator {
			continue
		}
		if group.matches(lower) {
			return lower, true
		}
	}
	return lower, false
}

func applyPatternGroupsToSegment(segment, lower string) (string, int) {
	count := 0
	hasSeparator := strings.ContainsAny(segment, ":=")
	for _, group := range sanitizePatternGroups {
		if group.needsSeparator && !hasSeparator {
			continue
		}
		if !group.matches(lower) {
			continue
		}
		for _, p := range group.patterns {
			next, n := applySanitizePattern(p, segment)
			if n > 0 {
				count += n
				segment = next
			}
		}
	}
	return segment, count
}

func quoteClosedAfter(s string, quote byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == quote {
			return true
		}
	}
	return false
}

func hasUnclosedQuotedAssignment(segment string) bool {
	if !strings.ContainsAny(segment, `"'`) {
		return false
	}
	matches := credentialPrefixPattern.FindAllStringIndex(segment, -1)
	for _, m := range matches {
		if plainCredentialMatchIsSafeFalsePositive(segment, m[0]) {
			continue
		}
		rest := segment[m[1]:]
		pos := 0
		for pos < len(rest) && (rest[pos] == ' ' || rest[pos] == '\t' || rest[pos] == '\r' || rest[pos] == '\n' || rest[pos] == '\\' || rest[pos] == '[') {
			pos++
		}
		if pos >= len(rest) {
			continue
		}
		quote := rest[pos]
		if quote != '\'' && quote != '"' {
			continue
		}
		if !quoteClosedAfter(rest[pos+1:], quote) {
			return true
		}
	}
	return false
}

func hasIncompleteAssignmentPrefix(segment string) bool {
	matches := credentialPrefixPattern.FindAllStringIndex(segment, -1)
	for _, m := range matches {
		if plainCredentialMatchIsSafeFalsePositive(segment, m[0]) {
			continue
		}
		rest := strings.Trim(segment[m[1]:], " \t\r\n\\")
		if rest == "" {
			return true
		}
	}
	return false
}

func segmentNeedsMoreLines(segment string) bool {
	return hasUnclosedQuotedAssignment(segment) || hasIncompleteAssignmentPrefix(segment)
}

func extendCredentialSegment(in string, start, end int) int {
	for end < len(in) {
		if !segmentNeedsMoreLines(in[start:end]) {
			return end
		}
		j := strings.IndexByte(in[end:], '\n')
		if j < 0 {
			return len(in)
		}
		end += j + 1
	}
	return end
}

// scrubSanitizePatterns applies the structural header/assignment/token regex
// groups only to lines (and multiline quoted assignment spans) carrying a
// cheap credential trigger. Benign bulk text pays one case-folded trigger scan
// instead of dozens of full-document regex passes.
func scrubSanitizePatterns(in string) (string, int) {
	return scrubSanitizePatternsRuntime(in, nil)
}

func scrubSanitizePatternsRuntime(in string, rt *sanitizeRuntime) (string, int) {
	if in == "" {
		return in, 0
	}
	if rt != nil && rt.charge(len(in)) {
		return in, 0
	}
	if !strings.Contains(in, "\n") {
		lower, ok := credentialTriggerLower(in)
		if !ok {
			return in, 0
		}
		return applyPatternGroupsToSegment(in, lower)
	}
	if _, ok := credentialTriggerLower(in); !ok {
		return in, 0
	}
	var b strings.Builder
	b.Grow(len(in))
	total := 0
	for i := 0; i < len(in); {
		lineEnd := len(in)
		if j := strings.IndexByte(in[i:], '\n'); j >= 0 {
			lineEnd = i + j + 1
		}
		if rt != nil && rt.charge(lineEnd-i) {
			return in, 0
		}
		if outLine, n, nextEnd, ok := fastScrubSimpleCredentialLine(in, i, lineEnd); ok {
			if n > 0 {
				total += n
			}
			b.WriteString(outLine)
			i = nextEnd
			continue
		}
		line := in[i:lineEnd]
		lineLower, ok := credentialTriggerLower(line)
		if !ok {
			if lineHasKeywordWithoutSeparator(line) {
				if nextStart, nextEnd, found := nextNonBlankLine(in, lineEnd); found && lineStartsAssignmentSeparator(in[nextStart:nextEnd]) {
					segEnd := extendCredentialSegment(in, i, nextEnd)
					segment := in[i:segEnd]
					if scrubbed, n := applyPatternGroupsToSegment(segment, strings.ToLower(segment)); n > 0 {
						total += n
						b.WriteString(scrubbed)
					} else {
						b.WriteString(segment)
					}
					i = segEnd
					continue
				}
			}
			b.WriteString(line)
			i = lineEnd
			continue
		}
		segEnd := lineEnd
		if lineHasKeywordWithoutSeparator(line) {
			if nextStart, nextEnd, found := nextNonBlankLine(in, lineEnd); found && lineStartsAssignmentSeparator(in[nextStart:nextEnd]) {
				segEnd = extendCredentialSegment(in, i, nextEnd)
			}
		}
		if segEnd == lineEnd && segmentNeedsMoreLines(line) {
			segEnd = extendCredentialSegment(in, i, lineEnd)
		}
		segment := in[i:segEnd]
		lower := lineLower
		if segEnd != lineEnd {
			lower = strings.ToLower(segment)
		}
		if scrubbed, n := applyPatternGroupsToSegment(segment, lower); n > 0 {
			total += n
			b.WriteString(scrubbed)
		} else {
			b.WriteString(segment)
		}
		i = segEnd
	}
	if total == 0 {
		return in, 0
	}
	return b.String(), total
}

func digitCountAtLeast(s string, want int) bool {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n++
			if n >= want {
				return true
			}
		}
	}
	return false
}

// sanitizePlainRules applies the non-JSON text redaction floor: vault exact
// secrets plus regex header/credential/PII scrubbing.
func sanitizePlainRules(in string, redactor *vault.Redactor, opts SanitizeOptions) (string, int, []string) {
	return sanitizePlainRulesWithRuntime(in, redactor, opts, nil)
}

func sanitizePlainRulesWithRuntime(in string, redactor *vault.Redactor, opts SanitizeOptions, rt *sanitizeRuntime) (string, int, []string) {
	count := 0
	warnings := []string{}
	out := stripFormatChars(in)
	if out != in {
		count++
	}
	if strings.ContainsAny(out, "\r\n") {
		if folded := foldHeaderContinuations(out); folded != out {
			out = folded
			count++
		}
		if scrubbed, n := scrubUnquotedAssignmentContinuationsRuntime(out, rt); n > 0 {
			out = scrubbed
			count += n
		}
	}
	if rt != nil && rt.expired() {
		return out, count, warnings
	}
	// Apply our structural header/credential/multiline patterns BEFORE the
	// vault redactor's default assignment patterns can strip a key and orphan
	// continuation lines.
	if scrubbed, n := scrubSanitizePatternsRuntime(out, rt); n > 0 {
		out = scrubbed
		count += n
	}
	if rt != nil && rt.expired() {
		return out, count, warnings
	}
	redacted := redactor.RedactString(out)
	if redacted != out {
		count++
		warnings = append(warnings, "redacted operator vault secret")
		out = redacted
		// Re-scan after the vault redactor only when it actually rewrote text:
		// its default assignment patterns may have exposed a nested variant.
		if scrubbed, n := scrubSanitizePatternsRuntime(out, rt); n > 0 {
			out = scrubbed
			count += n
		}
	}
	if rt != nil && rt.expired() {
		return out, count, warnings
	}
	if opts.RedactPII {
		if strings.IndexByte(out, '@') >= 0 {
			if n := len(piiEmailPattern.FindAllStringIndex(out, -1)); n > 0 {
				count += n
				out = piiEmailPattern.ReplaceAllString(out, redactedEmailPlaceholder)
				warnings = append(warnings, "redacted PII email placeholder")
			}
		}
		if digitCountAtLeast(out, 7) {
			if n := len(piiPhonePattern.FindAllStringIndex(out, -1)); n > 0 {
				count += n
				out = piiPhonePattern.ReplaceAllString(out, redactedPhonePlaceholder)
				warnings = append(warnings, "redacted PII phone placeholder")
			}
		}
	}
	return out, count, warnings
}

func sanitizeTextOnce(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
	return sanitizeTextOnceWithRuntime(data, redactor, opts, nil)
}

func sanitizeTextOnceWithRuntime(data []byte, redactor *vault.Redactor, opts SanitizeOptions, rt *sanitizeRuntime) (SanitizeResult, error) {
	if redactor == nil {
		return SanitizeResult{}, ErrRedactorRequired
	}
	res := SanitizeResult{Warnings: []string{}}
	// JSON-aware structural sanitization comes first: parse valid JSON
	// documents (any whitespace), recurse through objects/arrays/nested JSON
	// strings/escaped layers, scrub header values and keep output valid JSON.
	if root, _, ok := decodeJSONDocumentLayers(data, maxJSONSanitizeLayers); ok {
		st := newSanitizeState(redactor, opts)
		st.runtime = rt
		sanitized := sanitizeJSONValue(root, st, 0)
		out := string(data)
		if st.count > 0 {
			if encoded, err := encodeJSONDocument(sanitized); err == nil {
				out = string(encoded)
				res.RedactionCount = st.count
				res.Warnings = append(res.Warnings, st.warnings...)
			} else {
				plainOut, count, warnings := sanitizePlainRulesWithRuntime(string(data), redactor, opts, rt)
				out = plainOut
				res.RedactionCount = count
				res.Warnings = append(res.Warnings, warnings...)
			}
		}
		res.Data = []byte(out)
		appendPlaceholderWarnings(&res, out, opts)
		return res, nil
	}
	out, count, warnings := sanitizePlainRulesWithRuntime(string(data), redactor, opts, rt)
	res.RedactionCount = count
	res.Warnings = append(res.Warnings, warnings...)
	res.Data = []byte(out)
	appendPlaceholderWarnings(&res, out, opts)
	return res, nil
}

var credentialPrefixPattern = regexp.MustCompile(`(?i)(?:` + authorizationHeaderPrefix + `|` + cookieHeaderPrefix + `|` + passwordAssignmentPrefix + `|` + apiKeyAssignmentPrefix + `|` + genericSecretAssignmentPrefix + `)`)

var residualPlaceholderOnlyPattern = regexp.MustCompile(`(?i)^[\s\\"'\[\]]*$`)

func isOnlyPlaceholderValue(s string) bool {
	if !keyRedactionMarkerPattern.MatchString(s) {
		return false
	}
	cleaned := keyRedactionMarkerPattern.ReplaceAllString(s, "")
	return residualPlaceholderOnlyPattern.MatchString(cleaned)
}

func findArrayValueEnd(line string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

func residualAssignmentValueOK(rest string) bool {
	if idx := strings.IndexAny(rest, "\r\n"); idx >= 0 {
		rest = rest[:idx]
	}
	line := strings.TrimLeft(rest, " \t")
	if line == "" || strings.Trim(line, " \t\\") == "" {
		return true
	}
	// Quoted value: inspect only the value span so sibling JSON/object
	// fields after a comma are checked independently.
	probe := 0
	for probe < len(line) && line[probe] == '\\' {
		probe++
	}
	if probe < len(line) && (line[probe] == '"' || line[probe] == '\'') {
		quote := line[probe]
		if closeRel := strings.IndexByte(line[probe+1:], quote); closeRel >= 0 {
			end := probe + 1 + closeRel + 1
			for end < len(line) && line[end] == '\\' {
				end++
			}
			if !isOnlyPlaceholderValue(line[:end]) {
				return false
			}
			tail := strings.TrimSpace(line[end:])
			return tail == "" || tail[0] == ',' || tail[0] == ';' || tail[0] == '}' || tail[0] == ']'
		}
		return isOnlyPlaceholderValue(line)
	}
	if line[0] == '[' {
		if end := findArrayValueEnd(line); end > 0 {
			for end < len(line) && line[end] == '\\' {
				end++
			}
			if !isOnlyPlaceholderValue(line[:end]) {
				return false
			}
			tail := strings.TrimSpace(line[end:])
			return tail == "" || tail[0] == ',' || tail[0] == ';' || tail[0] == '}' || tail[0] == ']'
		}
	}
	return isOnlyPlaceholderValue(line)
}
func residualPlainCredentialRegex(s string) bool {
	matches := credentialPrefixPattern.FindAllStringIndex(s, -1)
	for _, m := range matches {
		if plainCredentialMatchIsSafeFalsePositive(s, m[0]) {
			continue
		}
		if residualAssignmentValueOK(s[m[1]:]) {
			continue
		}
		return true
	}
	return false
}

func residualSimpleLine(line string) (residual bool, handled bool) {
	content := strings.TrimRight(line, "\r\n")
	pos := 0
	for pos < len(content) && (content[pos] == ' ' || content[pos] == '\t') {
		pos++
	}
	keyStart := pos
	if pos >= len(content) || !((content[pos] >= 'a' && content[pos] <= 'z') || (content[pos] >= 'A' && content[pos] <= 'Z')) {
		return false, false
	}
	for pos < len(content) && simpleAssignmentKeyByte(content[pos]) {
		pos++
	}
	key := content[keyStart:pos]
	for pos < len(content) && (content[pos] == ' ' || content[pos] == '\t') {
		pos++
	}
	if pos >= len(content) || (content[pos] != ':' && content[pos] != '=') {
		return false, false
	}
	if !isJSONSensitiveKey(key) {
		return false, false
	}
	pos++
	for pos < len(content) && (content[pos] == ' ' || content[pos] == '\t') {
		pos++
	}
	if pos >= len(content) {
		return false, false
	}
	valueStart := pos
	rest := content[valueStart:]
	if isSimplePlaceholderExact(rest) {
		return false, true
	}
	if rest[0] == '\'' || rest[0] == '"' {
		quote := rest[0]
		closeRel := strings.IndexByte(rest[1:], quote)
		if closeRel < 0 {
			return false, false
		}
		end := 1 + closeRel + 1
		inner := rest[1 : end-1]
		if strings.ContainsAny(inner, "\\") {
			return false, false
		}
		if isSimplePlaceholderExact(inner) {
			tail := strings.TrimSpace(rest[end:])
			if tail == "" || tail[0] == ',' || tail[0] == ';' || tail[0] == '}' || tail[0] == ']' {
				return false, true
			}
		}
		return true, true
	}
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if ch == ' ' || ch == '\t' {
			continue
		}
		if ch == '[' || ch == ']' || ch == '\\' || ch == ',' || ch == ';' || ch == '<' || ch == '>' {
			return false, false
		}
		break
	}
	if isSimplePlaceholderExact(rest) {
		return false, true
	}
	return true, true
}

func lineStartsAssignmentSeparator(line string) bool {
	trimmed := strings.TrimSpace(line)
	trimmed = strings.TrimLeft(trimmed, "\\")
	return len(trimmed) > 0 && (trimmed[0] == ':' || trimmed[0] == '=')
}

func nextNonBlankLine(in string, start int) (int, int, bool) {
	for start < len(in) {
		lineEnd := len(in)
		if j := strings.IndexByte(in[start:], '\n'); j >= 0 {
			lineEnd = start + j + 1
		}
		if strings.TrimSpace(in[start:lineEnd]) != "" {
			return start, lineEnd, true
		}
		start = lineEnd
	}
	return 0, 0, false
}

func keywordHasOwnSeparator(line string, keywordEnd int) bool {
	rest := line[keywordEnd:]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	pos := 0
	for pos < len(rest) {
		advanced := false
		for pos < len(rest) && (rest[pos] == ' ' || rest[pos] == '\t' || rest[pos] == '\\') {
			pos++
			advanced = true
		}
		if strings.HasPrefix(rest[pos:], redactedSecretPlaceholder) {
			pos += len(redactedSecretPlaceholder)
			advanced = true
			continue
		}
		if strings.HasPrefix(rest[pos:], "[REDACTED]") {
			pos += len("[REDACTED]")
			advanced = true
			continue
		}
		if pos < len(rest) && (rest[pos] == '"' || rest[pos] == '\'') {
			pos++
			advanced = true
			continue
		}
		if !advanced {
			break
		}
	}
	return pos < len(rest) && (rest[pos] == ':' || rest[pos] == '=')
}

func lineHasKeywordWithoutSeparator(line string) bool {
	if !strings.ContainsAny(line, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return false
	}
	matches := credentialKeywordPattern.FindAllStringIndex(line, -1)
	for _, m := range matches {
		if plainCredentialMatchIsSafeFalsePositive(line, m[0]) {
			continue
		}
		if !keywordHasOwnSeparator(line, m[1]) {
			return true
		}
	}
	return false
}
func residualPlainCredential(s string) bool {
	if s == "" {
		return false
	}
	if !strings.Contains(s, "\n") {
		if _, ok := credentialTriggerLower(s); !ok {
			return false
		}
		if res, ok := residualSimpleLine(s); ok {
			return res
		}
		return residualPlainCredentialRegex(s)
	}
	if _, ok := credentialTriggerLower(s); !ok && !strings.Contains(s, ":") && !strings.Contains(s, "=") {
		return false
	}
	for i := 0; i < len(s); {
		lineEnd := len(s)
		if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
			lineEnd = i + j + 1
		}
		line := s[i:lineEnd]
		if res, ok := residualSimpleLine(line); ok {
			if res {
				return true
			}
			i = lineEnd
			continue
		}
		if lineHasKeywordWithoutSeparator(line) {
			// A key and its own following separator can be split across lines;
			// unrelated separators on this line (timestamps/log prefixes) must
			// not suppress pairing.
			if nextStart, nextEnd, found := nextNonBlankLine(s, lineEnd); found && lineStartsAssignmentSeparator(s[nextStart:nextEnd]) {
				if residualPlainCredentialRegex(line + s[nextStart:nextEnd]) {
					return true
				}
			}
		}
		if _, ok := credentialTriggerLower(line); ok {
			if residualPlainCredentialRegex(line) {
				return true
			}
		}
		i = lineEnd
	}
	return false
}
func residualPII(s string, opts SanitizeOptions) bool {
	if !opts.RedactPII || s == "" {
		return false
	}
	if strings.IndexByte(s, '@') >= 0 && piiEmailPattern.MatchString(s) {
		return true
	}
	return digitCountAtLeast(s, 7) && piiPhonePattern.MatchString(s)
}

func residualTokenPattern(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if !sanitizePatternGroups[2].matches(lower) {
		return false
	}
	for _, p := range tokenSanitizePatternList {
		if p.re.MatchString(s) {
			return true
		}
	}
	return false
}

func residualPlainText(s string, opts SanitizeOptions) bool {
	if s == "" {
		return false
	}
	if stripFormatChars(s) != s {
		return true
	}
	if folded := foldHeaderContinuations(s); folded != s {
		return true
	}
	if strings.Contains(s, "\n") {
		if _, n := scrubUnquotedAssignmentContinuations(s); n > 0 {
			return true
		}
	}
	if residualPII(s, opts) || residualTokenPattern(s) {
		return true
	}
	return residualPlainCredential(s)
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
			if residualPlainText(key, opts) {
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
		if residualPlainText(current, opts) {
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
	if stripFormatChars(view) != view {
		return true
	}
	if redactor.RedactString(view) != view {
		return true
	}
	trimmed := strings.TrimSpace(view)
	if trimmed == "" || trimmed == "[REDACTED]" || trimmed == redactedSecretPlaceholder {
		return false
	}
	if v, ok := decodeJSONStrict([]byte(trimmed)); ok {
		return residualJSONValue(v, redactor, opts, depth, maxDepth)
	}
	return residualPlainText(view, opts)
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

func failClosedSanitizeResult(res SanitizeResult, warning string) SanitizeResult {
	res.Data = []byte("[REDACTED]")
	res.RedactionCount++
	if warning != "" {
		res.Warnings = append(res.Warnings, warning)
	}
	return res
}

func mergeSanitizeWarnings(dst *SanitizeResult, next SanitizeResult) {
	seen := map[string]bool{}
	for _, w := range dst.Warnings {
		seen[w] = true
	}
	for _, w := range next.Warnings {
		if !seen[w] {
			dst.Warnings = append(dst.Warnings, w)
			seen[w] = true
		}
	}
}

func sanitizeText(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
	if redactor == nil {
		return SanitizeResult{}, ErrRedactorRequired
	}
	if len(data) > MaxSanitizeInputBytes {
		return failClosedSanitizeResult(SanitizeResult{Warnings: []string{}}, "sanitize input exceeds size limit"), ErrSanitizeInputTooLarge
	}
	rt := newSanitizeRuntime()
	res, err := sanitizeTextOnceWithRuntime(data, redactor, opts, rt)
	if err != nil {
		if len(res.Data) == 0 {
			res.Data = []byte("[REDACTED]")
		}
		return res, err
	}
	if rt.expired() {
		return failClosedSanitizeResult(res, "sanitize deadline exceeded"), ErrSanitizeDeadlineExceeded
	}
	for pass := 0; pass < 4; pass++ {
		if !hasResidualCredentialPattern(res.Data, redactor, opts) {
			if rt.expired() {
				return failClosedSanitizeResult(res, "sanitize deadline exceeded"), ErrSanitizeDeadlineExceeded
			}
			return res, nil
		}
		if rt.expired() {
			return failClosedSanitizeResult(res, "sanitize deadline exceeded"), ErrSanitizeDeadlineExceeded
		}
		next, nerr := sanitizeTextOnceWithRuntime(res.Data, redactor, opts, rt)
		if nerr != nil {
			if len(next.Data) == 0 {
				next = failClosedSanitizeResult(next, "sanitize pass failed")
			}
			return next, nerr
		}
		res.RedactionCount += next.RedactionCount
		mergeSanitizeWarnings(&res, next)
		if rt.expired() {
			return failClosedSanitizeResult(res, "sanitize deadline exceeded"), ErrSanitizeDeadlineExceeded
		}
		if bytes.Equal(next.Data, res.Data) {
			break
		}
		res.Data = next.Data
	}
	if hasResidualCredentialPattern(res.Data, redactor, opts) {
		return failClosedSanitizeResult(res, "residual credential pattern blocked"), ErrResidualSecret
	}
	if rt.expired() {
		return failClosedSanitizeResult(res, "sanitize deadline exceeded"), ErrSanitizeDeadlineExceeded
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
	ErrApprovalRequired         = errors.New("poc: approval required")
	ErrApprovalHashMismatch     = errors.New("poc: approval hash mismatch")
	ErrApprovalExpired          = errors.New("poc: approval expired")
	ErrApprovalConsumed         = errors.New("poc: approval already consumed")
	ErrApprovalInvalid          = errors.New("poc: approval invalid")
	ErrArgsContainSecret        = errors.New("poc: arguments contain a secret or invalid value")
	ErrInvalidMode              = errors.New("poc: invalid replay mode")
	ErrInvalidInterpreter       = errors.New("poc: interpreter does not match package language")
	ErrTargetRequired           = errors.New("poc: in_scope_target requires an absolute http/https target")
	ErrScopeDenied              = errors.New("poc: target is outside engagement scope")
	ErrEngagementUnauthorized   = errors.New("poc: engagement is not active or authorization window is invalid")
	ErrUnsupportedTargetMode    = errors.New("poc: unsupported target mode for interpreter")
	ErrInterpreterUnavailable   = errors.New("poc: interpreter unavailable in sandbox image")
	ErrProxySecretUnavailable   = errors.New("poc: engagement proxy secret unavailable")
	ErrReplayRequestRequired    = errors.New("poc: replay_request_id is required")
	ErrResidualSecret           = errors.New("poc: residual credential pattern remains after sanitization")
	ErrSanitizeInputTooLarge    = errors.New("poc: sanitize input exceeds size limit")
	ErrSanitizeDeadlineExceeded = errors.New("poc: sanitize deadline exceeded")
)
