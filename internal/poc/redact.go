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

var sanitizePatterns = []sanitizePattern{
	{regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[^\s"']+`), `$1<REDACTED_SECRET>`, "bearer"},
	{regexp.MustCompile(`(?i)((?:set-)?cookie\s*:\s*)[^\r\n]+`), `${1}<REDACTED_SECRET>`, "cookie"},
	{regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`), `${1}=<REDACTED_SECRET>`, "password"},
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), `[REDACTED]`, "private_key"},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), `[REDACTED]`, "private_key"},
	{regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`), `<REDACTED_SECRET>`, "api_key"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), `<REDACTED_SECRET>`, "aws_key"},
	{regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`), `<REDACTED_SECRET>`, "github_token"},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), `<REDACTED_SECRET>`, "jwt"},
}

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
		matches := p.re.FindAllStringIndex(out, -1)
		if len(matches) > 0 {
			res.RedactionCount += len(matches)
			out = p.re.ReplaceAllString(out, p.repl)
		}
	}
	if opts.RedactPII {
		if n := len(piiEmailPattern.FindAllStringIndex(out, -1)); n > 0 {
			res.RedactionCount += n
			out = piiEmailPattern.ReplaceAllString(out, "<USER_EMAIL>")
			res.Warnings = append(res.Warnings, "redacted PII email placeholder")
		}
		if n := len(piiPhonePattern.FindAllStringIndex(out, -1)); n > 0 {
			res.RedactionCount += n
			out = piiPhonePattern.ReplaceAllString(out, "<PHONE>")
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
