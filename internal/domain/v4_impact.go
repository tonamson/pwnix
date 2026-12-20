package domain

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/platform"
)

// V4 platform impact goals extend (never renumber) the V3 ten-tier ladder.
// Business goals anchor to "business_impact" for escalation ordering but
// require server-side persisted proof and a verifier pass like every goal.

type ImpactGoalV4 string

const (
	GoalPaymentOrEntitlementAbuse ImpactGoalV4 = "payment_or_entitlement_abuse"
	GoalCurrencyOrItemMinting     ImpactGoalV4 = "currency_or_item_minting"
	GoalPlayerDataBreach          ImpactGoalV4 = "player_data_breach"
	GoalAdminBackofficeTakeover   ImpactGoalV4 = "admin_backoffice_takeover"
	GoalServerRCE                 ImpactGoalV4 = "server_rce"
	GoalSourceDBEnvExfil          ImpactGoalV4 = "source_db_env_exfil"
	GoalATOUser                   ImpactGoalV4 = "ato_user"
	GoalATOAdmin                  ImpactGoalV4 = "ato_admin"
	GoalPrivilegeEscalation       ImpactGoalV4 = "privilege_escalation"
)

// ImpactGoalsV4 returns the exact nine V4 platform impact goal IDs in
// canonical order. A fresh slice is returned.
func ImpactGoalsV4() []ImpactGoalV4 {
	return []ImpactGoalV4{
		GoalPaymentOrEntitlementAbuse,
		GoalCurrencyOrItemMinting,
		GoalPlayerDataBreach,
		GoalAdminBackofficeTakeover,
		GoalServerRCE,
		GoalSourceDBEnvExfil,
		GoalATOUser,
		GoalATOAdmin,
		GoalPrivilegeEscalation,
	}
}

const (
	ImpactDimensionSecurity = "security"
	ImpactDimensionBusiness = "business"
)

func (g ImpactGoalV4) Valid() bool {
	switch g {
	case GoalPaymentOrEntitlementAbuse, GoalCurrencyOrItemMinting, GoalPlayerDataBreach,
		GoalAdminBackofficeTakeover, GoalServerRCE, GoalSourceDBEnvExfil,
		GoalATOUser, GoalATOAdmin, GoalPrivilegeEscalation:
		return true
	}
	return false
}

// Anchor returns the V3 canonical tier or "business_impact" anchor.
func (g ImpactGoalV4) Anchor() string {
	switch g {
	case GoalPaymentOrEntitlementAbuse, GoalCurrencyOrItemMinting:
		return "business_impact"
	case GoalPlayerDataBreach, GoalSourceDBEnvExfil:
		return "data_exfil_db_source_env"
	case GoalAdminBackofficeTakeover, GoalATOAdmin:
		return "account_takeover_admin"
	case GoalServerRCE:
		return "rce_code_execution"
	case GoalATOUser:
		return "account_takeover_user"
	case GoalPrivilegeEscalation:
		return "privilege_escalation"
	default:
		return ""
	}
}

// Dimension returns "security" or "business".
func (g ImpactGoalV4) Dimension() string {
	switch g {
	case GoalPaymentOrEntitlementAbuse, GoalCurrencyOrItemMinting:
		return ImpactDimensionBusiness
	case GoalPlayerDataBreach, GoalAdminBackofficeTakeover, GoalServerRCE,
		GoalSourceDBEnvExfil, GoalATOUser, GoalATOAdmin, GoalPrivilegeEscalation:
		return ImpactDimensionSecurity
	default:
		return ""
	}
}

// RequiredEvidence returns the target evidence kinds that can prove the goal.
func (g ImpactGoalV4) RequiredEvidence() []EvidenceKind {
	switch g {
	case GoalPaymentOrEntitlementAbuse:
		return []EvidenceKind{EvidenceKindReceipt, EvidenceKindLedgerState, EvidenceKindUserData}
	case GoalCurrencyOrItemMinting:
		return []EvidenceKind{EvidenceKindLedgerState, EvidenceKindReceipt}
	case GoalPlayerDataBreach:
		return []EvidenceKind{EvidenceKindUserData, EvidenceKindPrivateMessage, EvidenceKindDBDump}
	case GoalAdminBackofficeTakeover, GoalATOAdmin:
		return []EvidenceKind{EvidenceKindSessionToken, EvidenceKindAuthToken, EvidenceKindUserData}
	case GoalServerRCE:
		return []EvidenceKind{EvidenceKindFlag, EvidenceKindPrivateKey, EvidenceKindOther}
	case GoalSourceDBEnvExfil:
		return []EvidenceKind{EvidenceKindSourceDump, EvidenceKindDBDump, EvidenceKindEnvDump}
	case GoalATOUser:
		return []EvidenceKind{EvidenceKindSessionToken, EvidenceKindAuthToken, EvidenceKindUserData}
	case GoalPrivilegeEscalation:
		return []EvidenceKind{EvidenceKindSessionToken, EvidenceKindAuthToken, EvidenceKindUserData}
	default:
		return nil
	}
}

type ImpactProofStatus string

const (
	ImpactProofDraft    ImpactProofStatus = "draft"
	ImpactProofVerified ImpactProofStatus = "verified"
	ImpactProofRejected ImpactProofStatus = "rejected"
)

func (s ImpactProofStatus) Valid() bool {
	switch s {
	case ImpactProofDraft, ImpactProofVerified, ImpactProofRejected:
		return true
	}
	return false
}

// CanTransitionTo enforces draft -> verified|rejected with immutable terminal
// states.
func (s ImpactProofStatus) CanTransitionTo(next ImpactProofStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	return s == ImpactProofDraft && (next == ImpactProofVerified || next == ImpactProofRejected)
}

type ImpactProof struct {
	ID           string            `json:"id"`
	EngagementID string            `json:"engagement_id"`
	Goal         ImpactGoalV4      `json:"goal"`
	Kind         string            `json:"kind"`
	TargetRef    string            `json:"target_ref"`
	BeforeJSON   string            `json:"before_json"`
	AfterJSON    string            `json:"after_json"`
	ProofSHA256  string            `json:"proof_sha256"`
	EvidenceIDs  []string          `json:"evidence_ids"`
	ExploitActor string            `json:"exploit_actor"`
	VerifiedBy   string            `json:"verified_by"`
	Status       ImpactProofStatus `json:"status"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

func (p ImpactProof) Validate() error {
	if err := v4ValidateRequiredID("impact proof id", p.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("impact proof engagement_id", p.EngagementID); err != nil {
		return err
	}
	if !p.Goal.Valid() {
		return fmt.Errorf("unknown impact proof goal %q", p.Goal)
	}
	if err := v4ValidateRequiredText("impact proof kind", p.Kind, 128, false); err != nil {
		return err
	}
	if isNonProofImpactKind(p.Kind) {
		return platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof kind %q is not server-side evidence", p.Kind)
	}
	if err := v4ValidateText("impact proof target_ref", p.TargetRef, v4MaxPathLen, false); err != nil {
		return err
	}
	beforeCanonical, err := v4ValidateImpactStateJSON("impact proof before_json", p.BeforeJSON)
	if err != nil {
		return err
	}
	afterCanonical, err := v4ValidateImpactStateJSON("impact proof after_json", p.AfterJSON)
	if err != nil {
		return err
	}
	if err := v4ValidateSHA256Ref("impact proof proof_sha256", p.ProofSHA256); err != nil {
		return err
	}
	if err := v4ValidateStringList("impact proof evidence_ids", p.EvidenceIDs, 256); err != nil {
		return err
	}
	if len(p.EvidenceIDs) == 0 {
		return platform.Errorf(platform.CodeEvidenceProofRequired, "impact proof requires at least one target evidence id")
	}
	if err := v4ValidateText("impact proof exploit_actor", p.ExploitActor, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("impact proof verified_by", p.VerifiedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown impact proof status %q", p.Status)
	}
	if err := v4ValidateUTC("impact proof created_at", p.CreatedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("impact proof updated_at", p.UpdatedAt); err != nil {
		return err
	}
	if p.Status == ImpactProofVerified {
		if strings.TrimSpace(p.TargetRef) == "" {
			return platform.Errorf(platform.CodeEvidenceProofRequired, "verified impact proof requires target_ref")
		}
		if strings.TrimSpace(p.ExploitActor) == "" {
			return platform.Errorf(platform.CodeEvidenceProofRequired, "verified impact proof requires exploit_actor")
		}
		if strings.TrimSpace(p.VerifiedBy) == "" {
			return platform.Errorf(platform.CodeEvidenceProofRequired, "verified impact proof requires verified_by")
		}
		if beforeCanonical == afterCanonical {
			return platform.Errorf(platform.CodeEvidenceProofRequired, "verified impact proof before_json and after_json must differ")
		}
		if strings.EqualFold(strings.TrimSpace(p.VerifiedBy), strings.TrimSpace(p.ExploitActor)) {
			return fmt.Errorf("verifier %q cannot verify its own exploit output", p.VerifiedBy)
		}
	}
	return nil
}

func v4ValidateImpactStateJSON(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > v4MaxJSONLen {
		return "", fmt.Errorf("%s exceeds %d bytes", field, v4MaxJSONLen)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return "", platform.Errorf(platform.CodeEvidenceProofRequired, "%s must be a JSON object", field)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return "", fmt.Errorf("%s has trailing JSON data", field)
	}
	if obj == nil || len(obj) == 0 {
		return "", platform.Errorf(platform.CodeEvidenceProofRequired, "%s must be a non-empty JSON state object", field)
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("%s canonical JSON: %w", field, err)
	}
	return string(canonical), nil
}

func normalizeProofValue(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func isNonProofImpactKind(kind string) bool {
	normalized := normalizeProofValue(kind)
	if normalized == "" {
		return false
	}
	for _, marker := range []string{
		"screenshot", "screen_shot", "screen_capture",
		"client_claim", "client_log", "client_only", "client_side",
		"self_reported", "self_report",
	} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}
