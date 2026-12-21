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

var (
	tokenSanitizePatternList = []sanitizePattern{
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

func lowerHasAny(lower string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

var tokenPatternLowerNeedles = []string{
	"-----begin", "sk-", "akia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox", "eyj",
}

func tokenPatternsMatchLower(lower string) bool {
	return lowerHasAny(lower, tokenPatternLowerNeedles...)
}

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
	"oauth": true, "secretary": true, "credential_id": true, "secret_name": true, "passing": true,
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

func scrubTokenPatternsRuntime(in string, rt *sanitizeRuntime) (string, int) {
	if in == "" {
		return in, 0
	}
	if rt != nil && rt.charge(len(in)) {
		return in, 0
	}
	lower := strings.ToLower(in)
	if !tokenPatternsMatchLower(lower) {
		return in, 0
	}
	count := 0
	for _, p := range tokenSanitizePatternList {
		next, n := applySanitizePattern(p, in)
		if n > 0 {
			in = next
			count += n
		}
	}
	return in, count
}

func scrubSanitizePatterns(in string) (string, int) {
	scrubbed, count := scrubCredentialTextRuntime(in, nil)
	if next, n := scrubTokenPatternsRuntime(scrubbed, nil); n > 0 {
		scrubbed = next
		count += n
	}
	return scrubbed, count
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
// secrets plus the structural credential scanner and PII scrubbing.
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
	// Apply the shared structural credential scanner BEFORE the vault
	// redactor's default assignment patterns can strip a key and orphan
	// continuation lines.
	if scrubbed, n := scrubCredentialTextRuntime(out, rt); n > 0 {
		out = scrubbed
		count += n
	}
	if rt != nil && rt.expired() {
		return out, count, warnings
	}
	if scrubbed, n := scrubTokenPatternsRuntime(out, rt); n > 0 {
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
		if scrubbed, n := scrubCredentialTextRuntime(out, rt); n > 0 {
			out = scrubbed
			count += n
		}
		if scrubbed, n := scrubTokenPatternsRuntime(out, rt); n > 0 {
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

var residualPlaceholderOnlyPattern = regexp.MustCompile(`(?i)^[\s\\"'\[\]]*$`)

func isOnlyPlaceholderValue(s string) bool {
	if !keyRedactionMarkerPattern.MatchString(s) {
		return false
	}
	cleaned := keyRedactionMarkerPattern.ReplaceAllString(s, "")
	return residualPlaceholderOnlyPattern.MatchString(cleaned)
}

func residualPlainCredential(s string) bool {
	return credentialTextHasResidual(s)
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
	if !tokenPatternsMatchLower(lower) {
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
