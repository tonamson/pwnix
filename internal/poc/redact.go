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
	apiKeyAssignmentPrefix    = `["']?(?:x-api-key|api[-_ ]?key|access[-_ ]?token|auth[-_ ]?token|refresh[-_ ]?token|client[-_ ]?secret|secret[-_ ]?key|api[-_ ]?secret|private[-_ ]?key|aws[-_ ]?secret[-_ ]?access[-_ ]?key)["']?\s*[:=]\s*`
	passwordAssignmentPrefix  = `["']?(?:password|passwd|pwd)["']?\s*[:=]\s*`
	authorizationHeaderPrefix = `["']?(?:proxy-)?authorization["']?[ \t]*[:=][ \t]*`
	cookieHeaderPrefix        = `["']?(?:set-)?cookie["']?[ \t]*[:=][ \t]*`
)

func headerSanitizePatterns(prefix, kind string) []sanitizePattern {
	quotedDouble := regexp.MustCompile(`(?i)(` + prefix + `)"((?:\\.|[^"\\])*)"`)
	quotedSingle := regexp.MustCompile(`(?i)(` + prefix + `)'((?:\\.|[^'\\])*)'`)
	quotedSegment := regexp.MustCompile(`(?i)(` + prefix + `)([^\s"'\r\n](?:\\.|[^"'\r\n])*?(?:[ \t]+|[ \t]*=[ \t]*|[ \t]*:[ \t]*))(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')[^\r\n]*`)
	unquoted := regexp.MustCompile(`(?i)(` + prefix + `)([^\s"'\r\n](?:\\.|[^"'\r\n])*)`)
	return []sanitizePattern{
		{quotedDouble, `${1}"` + redactedSecretPlaceholder + `"`, kind},
		{quotedSingle, `${1}'` + redactedSecretPlaceholder + `'`, kind},
		{quotedSegment, `${1}` + redactedSecretPlaceholder, kind},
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
	patterns = append(patterns, []sanitizePattern{
		// Quoted and unquoted password/API-key assignments preserve surrounding
		// JSON/HTML quote structure while replacing only the secret value.
		{regexp.MustCompile(`(?i)(` + passwordAssignmentPrefix + `)(["'])([^"'\[\]]*)(["'])`), `${1}${2}` + redactedSecretPlaceholder + `${4}`, "password"},
		{regexp.MustCompile(`(?i)(` + passwordAssignmentPrefix + `)([^\s,;"'<>\[\]]+)`), `${1}` + redactedSecretPlaceholder, "password"},
		{regexp.MustCompile(`(?i)(` + apiKeyAssignmentPrefix + `)(["'])([^"'\[\]]*)(["'])`), `${1}${2}` + redactedSecretPlaceholder + `${4}`, "api_key_assignment"},
		{regexp.MustCompile(`(?i)(` + apiKeyAssignmentPrefix + `)([^\s,;"'<>\[\]]+)`), `${1}` + redactedSecretPlaceholder, "api_key_assignment"},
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

func sanitizeText(data []byte, redactor *vault.Redactor, opts SanitizeOptions) (SanitizeResult, error) {
	if redactor == nil {
		return SanitizeResult{}, ErrRedactorRequired
	}
	out := string(data)
	res := SanitizeResult{Warnings: []string{}}
	redacted := redactor.RedactString(out)
	if redacted != out {
		res.RedactionCount++
		res.Warnings = append(res.Warnings, "redacted operator vault secret")
	}
	out = redacted
	for _, p := range sanitizePatterns {
		next := p.re.ReplaceAllString(out, p.repl)
		if next != out {
			matches := p.re.FindAllStringIndex(out, -1)
			res.RedactionCount += len(matches)
			out = next
		}
	}
	if opts.RedactPII {
		if n := len(piiEmailPattern.FindAllStringIndex(out, -1)); n > 0 {
			res.RedactionCount += n
			out = piiEmailPattern.ReplaceAllString(out, redactedEmailPlaceholder)
			res.Warnings = append(res.Warnings, "redacted PII email placeholder")
		}
		if n := len(piiPhonePattern.FindAllStringIndex(out, -1)); n > 0 {
			res.RedactionCount += n
			out = piiPhonePattern.ReplaceAllString(out, redactedPhonePlaceholder)
			res.Warnings = append(res.Warnings, "redacted PII phone placeholder")
		}
	}
	for key := range opts.Placeholders {
		if key != "" && !strings.Contains(out, key) {
			res.Warnings = append(res.Warnings, "missing required placeholder: "+key)
		}
	}
	res.Data = []byte(out)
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
