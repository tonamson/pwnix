package poc

import (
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
	apiKeyAssignmentPrefix        = quoteOptional + `(?:x[-_ ]?api[-_ ]?key|api[-_ ]?key|apikey|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?access[-_ ]?key|aws[-_ ]?access[-_ ]?key(?:[-_ ]?id)?|access[-_ ]?key(?:[-_ ]?id)?|secret[-_ ]?key|client[-_ ]?secret|api[-_ ]?secret|private[-_ ]?key|access[-_ ]?token|auth[-_ ]?token|refresh[-_ ]?token|id[-_ ]?token)` + keyMarkerOptional + quoteOptional + keyMarkerOptional + assignmentSep
	passwordAssignmentPrefix      = quoteOptional + `(?:password|passwd|passphrase|pwd|pass|pin)` + keyMarkerOptional + quoteOptional + keyMarkerOptional + assignmentSep
	genericSecretAssignmentPrefix = quoteOptional + `(?:bearer|jwt|auth|credential|credentials)` + keyMarkerOptional + quoteOptional + keyMarkerOptional + assignmentSep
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

func headerSanitizePatterns(prefix, kind string) []sanitizePattern {
	arrayValue := regexp.MustCompile(`(?i)(` + prefix + `)\[\s*(?:[\\]*["'][^\[\]]*)\]`)
	quotedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\\r\n])*)([\\]*")`)
	quotedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\\r\n])*)([\\]*')`)
	quotedSegment := regexp.MustCompile(`(?i)(` + prefix + `)([^\s"'\[\\](?:\\.|[^"'\[\r\n\\])*?(?:[ \t]+|[ \t]*[=:][ \t]*))(?:[\\]*"(?:\\.|[^"\\\r\n])*[\\]*"|[\\]*'(?:\\.|[^'\\\r\n])*[\\]*')[^\r\n]*`)
	unquoted := regexp.MustCompile(`(?i)(` + prefix + `)([^\s"'\[\\](?:\\.|[^"'\[\r\n\\])*)`)
	return []sanitizePattern{
		{arrayValue, `${1}["` + redactedSecretPlaceholder + `"]`, kind},
		{quotedDouble, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{quotedSingle, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{quotedSegment, `${1}` + redactedSecretPlaceholder, kind},
		{unquoted, `${1}` + redactedSecretPlaceholder, kind},
	}
}

func assignmentSanitizePatterns(prefix, kind string) []sanitizePattern {
	arrayValue := regexp.MustCompile(`(?i)(` + prefix + `)\[\s*(?:[\\]*["'][^\[\]]*)\]`)
	quotedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\])*)([\\]*")`)
	quotedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\])*)([\\]*')`)
	unclosedDouble := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*")((?:\\.|[^"\\])*)\z`)
	unclosedSingle := regexp.MustCompile(`(?i)(` + prefix + `)([\\]*')((?:\\.|[^'\\])*)\z`)
	unquoted := regexp.MustCompile(`(?i)(` + prefix + `)([^\s,;"'<>\[\]\\]+)`)
	return []sanitizePattern{
		{arrayValue, `${1}["` + redactedSecretPlaceholder + `"]`, kind},
		{quotedDouble, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{quotedSingle, `${1}${2}` + redactedSecretPlaceholder + `${4}`, kind},
		{unclosedDouble, `${1}${2}` + redactedSecretPlaceholder, kind},
		{unclosedSingle, `${1}${2}` + redactedSecretPlaceholder, kind},
		{unquoted, `${1}` + redactedSecretPlaceholder, kind},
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
	redacted := redactor.RedactString(out)
	if redacted != out {
		count++
		warnings = append(warnings, "redacted operator vault secret")
	}
	out = redacted
	for _, p := range sanitizePatterns {
		next := p.re.ReplaceAllString(out, p.repl)
		if next != out {
			matches := p.re.FindAllStringIndex(out, -1)
			count += len(matches)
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

func sanitizeText(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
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
)
