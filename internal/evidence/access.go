package evidence

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// Sentinel errors of the V5 authorized evidence service. All are wrapped with
// errors.Is-compatible detail and never include raw evidence bytes.
var (
	ErrOperatorClassNotCapturable = errors.New("evidence: operator-class secrets are never capturable")
	ErrEvidenceScopeRequired      = errors.New("evidence: an active scoped exemption is required")
	ErrEvidenceHashMismatch       = errors.New("evidence: evidence hash or content binding mismatch")
	ErrEvidencePurged             = errors.New("evidence: evidence has been purged")
	ErrOperatorSecretInTarget     = errors.New("evidence: operator secret detected in target evidence")
	ErrLabSeedNotPromoted         = errors.New("evidence: lab seed evidence is not promoted to target evidence")
	ErrEvidenceVerificationFailed = errors.New("evidence: evidence verification failed")
)

// Actor identifies the caller of a raw evidence access operation for audit.
type Actor struct {
	Kind string
	ID   string
}

// String renders a stable, log-safe actor identifier (never contains raw
// evidence).
func (a Actor) String() string {
	kind := strings.TrimSpace(a.Kind)
	id := strings.TrimSpace(a.ID)
	switch {
	case kind != "" && id != "":
		return kind + ":" + id
	case id != "":
		return id
	case kind != "":
		return kind
	default:
		return ""
	}
}

// Purpose is the declared purpose of a raw evidence read (spec section 5.3).
type Purpose string

const (
	PurposeUIReveal Purpose = "ui_reveal"
	PurposeVerifier Purpose = "verifier"
	PurposeReport   Purpose = "report"
	PurposeExport   Purpose = "export"
)

// ScopeForPurpose maps a raw evidence purpose onto the matching exemption
// scope. Unknown purposes fail closed.
func ScopeForPurpose(p Purpose) (string, bool) {
	switch p {
	case PurposeUIReveal:
		return domain.EvidenceScopeUI, true
	case PurposeVerifier:
		return domain.EvidenceScopeVerifier, true
	case PurposeReport:
		return domain.EvidenceScopeReport, true
	case PurposeExport:
		return domain.EvidenceScopeExport, true
	default:
		return "", false
	}
}

func isAllowedExemptionScope(scope string) bool {
	switch scope {
	case domain.EvidenceScopeUI, domain.EvidenceScopeVerifier,
		domain.EvidenceScopeReport, domain.EvidenceScopeExport:
		return true
	default:
		return false
	}
}

// normalizeRequestedScopes validates scopes requested by a capture action.
// prompt is never auto-granted; unknown scopes fail closed.
func normalizeRequestedScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		switch scope {
		case domain.EvidenceScopeUI, domain.EvidenceScopeVerifier,
			domain.EvidenceScopeReport, domain.EvidenceScopeExport:
			if _, ok := seen[scope]; !ok {
				seen[scope] = struct{}{}
				out = append(out, scope)
			}
		case domain.EvidenceScopePrompt:
			return nil, fmt.Errorf("%w: scope %q is never auto-granted at capture", ErrEvidenceScopeRequired, scope)
		default:
			return nil, fmt.Errorf("%w: unknown evidence exemption scope %q", ErrEvidenceScopeRequired, scope)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeRegistryScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if !isAllowedExemptionScope(scope) {
			return nil, fmt.Errorf("%w: invalid exemption scope %q", ErrEvidenceScopeRequired, scope)
		}
		if _, ok := seen[scope]; !ok {
			seen[scope] = struct{}{}
			out = append(out, scope)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Service) actorName(actor Actor) (string, error) {
	// Raw target evidence is readable only by authenticated operator,
	// verifier and report-builder actors. LLM/worker/assistant and other
	// automation kinds are never allowed raw access, even with an exemption.
	kind := strings.ToLower(strings.TrimSpace(actor.Kind))
	switch kind {
	case "operator", "verifier", "report":
	default:
		return "", fmt.Errorf("%w: raw evidence requires an operator, verifier or report actor", ErrEvidenceScopeRequired)
	}
	name := actor.String()
	if err := validateActor(name); err != nil {
		return "", err
	}
	return name, nil
}

// safeReason redacts and bounds an operator-supplied audit reason so no
// operator secret or control characters reach logs/events/audit rows.
func (s *Service) safeReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if s != nil && s.Redactor != nil {
		reason = s.Redactor.RedactString(reason)
	}
	reason = strings.ToValidUTF8(reason, "")
	reason = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' {
			return ' '
		}
		if r == 0x7f {
			return ' '
		}
		return r
	}, reason)
	if utf8.RuneCountInString(reason) > 400 {
		runes := []rune(reason)
		reason = string(runes[:400])
	}
	return reason
}

// recordEvidenceAccess appends one V5 purpose/allowed audit row to the
// canonical V4 evidence_access_log table. Raw evidence bytes never enter the
// request hash or reason.
func (s *Service) recordEvidenceAccess(ctx context.Context, captureID, actorName string, action domain.EvidenceAccessAction, v5Action string, purpose Purpose, allowed bool, reason, contentHash string) error {
	if s == nil || s.Store == nil {
		return errors.New("evidence: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(captureID) == "" {
		return errors.New("evidence: capture id is required for access audit")
	}
	if strings.TrimSpace(actorName) == "" {
		return errors.New("evidence: actor is required for access audit")
	}
	auditPurpose := ""
	if _, ok := ScopeForPurpose(purpose); ok {
		auditPurpose = string(purpose)
	}
	allowedStr := "denied"
	if allowed {
		allowedStr = "allowed"
	}
	entry := domain.EvidenceAccessLog{
		EvidenceID:  captureID,
		CaptureID:   captureID,
		Actor:       actorName,
		Action:      action,
		V5Action:    v5Action,
		Purpose:     auditPurpose,
		Allowed:     allowed,
		Reason:      s.safeReason(reason),
		RequestHash: auditRequestHash(v5Action, captureID, actorName, auditPurpose, allowedStr, contentHash),
		CreatedAt:   s.nowUTC(),
	}
	return s.Store.AppendEvidenceAccessLog(ctx, entry)
}
