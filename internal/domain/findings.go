package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Canonical finding/evidence/PoC domain types (V2 U1 Task 9).
//
// Severity is defined once in trajectory.go (V2 U7) and reused here so the
// canonical finding model and trajectory rewards share the exact severity
// enum. All other enums reject zero values unless a documented Effective
// normalization exists (FindingStatus defaults to candidate in the store and
// VerificationPolicy defaults to standard).

const (
	maxFindingIDLen     = 128
	maxFindingNameLen   = 255
	maxFindingTextLen   = 8192
	maxFindingJSON      = 64 * 1024
	maxFindingReasonLen = 1024
)

// FindingStatus is the verification lifecycle state of a canonical finding.
type FindingStatus string

const (
	FindingStatusCandidate  FindingStatus = "candidate"
	FindingStatusUnverified FindingStatus = "unverified"
	FindingStatusVerified   FindingStatus = "verified"
	FindingStatusRejected   FindingStatus = "rejected"
)

func (s FindingStatus) Valid() bool {
	switch s {
	case FindingStatusCandidate, FindingStatusUnverified, FindingStatusVerified, FindingStatusRejected:
		return true
	}
	return false
}

// CanTransitionTo reports whether a finding may move from s to next. A
// rejected finding is terminal: no transition (including to another rejected
// state) is allowed from rejected. Other transitions between valid states are
// permitted so an operator can override or re-open an unverified finding.
func (s FindingStatus) CanTransitionTo(next FindingStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == FindingStatusRejected {
		return false
	}
	return true
}

// VerificationPolicy selects how many matching lab_replica passes are needed
// before a finding can be marked verified. It is a string alias so callers can
// freely compare/assign plain string values; use ValidVerificationPolicy and
// EffectiveVerificationPolicy for validation/defaulting.
type VerificationPolicy = string

const (
	VerificationPolicyStandard      = "standard"
	VerificationPolicyResearchRepro = "research_repro"
)

// ValidVerificationPolicy reports whether p is a supported policy value.
func ValidVerificationPolicy(p string) bool {
	switch p {
	case VerificationPolicyStandard, VerificationPolicyResearchRepro:
		return true
	}
	return false
}

// EffectiveVerificationPolicy normalizes the zero value to standard. Non-zero
// values are returned unchanged for ValidVerificationPolicy to check.
func EffectiveVerificationPolicy(p string) string {
	if p == "" {
		return VerificationPolicyStandard
	}
	return p
}

// Finding is one canonical security finding for an engagement/run.
type Finding struct {
	ID                     string             `json:"id"`
	EngagementID           string             `json:"engagement_id"`
	RunID                  string             `json:"run_id"`
	NodeID                 string             `json:"node_id"`
	Title                  string             `json:"title"`
	Severity               Severity           `json:"severity"`
	VulnClass              string             `json:"vuln_class"`
	Status                 FindingStatus      `json:"status"`
	CWEIDsJSON             string             `json:"cwe_ids_json"`
	CVEIDsJSON             string             `json:"cve_ids_json"`
	AttackTechniqueIDsJSON string             `json:"attack_technique_ids_json"`
	AffectedAssetIDsJSON   string             `json:"affected_asset_ids_json"`
	Summary                string             `json:"summary"`
	Impact                 string             `json:"impact"`
	Remediation            string             `json:"remediation"`
	Confidence             float64            `json:"confidence"`
	ProvenanceAgent        string             `json:"provenance_agent"`
	ProvenanceNode         string             `json:"provenance_node"`
	VerificationPolicy     VerificationPolicy `json:"verification_policy"`
	VerificationRecordJSON string             `json:"verification_record_json"`
	MetadataJSON           string             `json:"metadata_json"`
	CreatedAt              time.Time          `json:"created_at"`
	UpdatedAt              time.Time          `json:"updated_at"`
}

func (f Finding) Validate() error {
	if err := validateTopologyID("finding id", f.ID); err != nil {
		return err
	}
	if err := validateTopologyID("finding engagement_id", f.EngagementID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"finding run_id":  f.RunID,
		"finding node_id": f.NodeID,
	} {
		if v == "" {
			continue
		}
		if err := validateTopologyID(field, v); err != nil {
			return err
		}
	}
	if err := validateFindingName("finding title", f.Title); err != nil {
		return err
	}
	if !f.Severity.Valid() {
		return fmt.Errorf("unknown finding severity %q", f.Severity)
	}
	if !f.Status.Valid() {
		return fmt.Errorf("unknown finding status %q", f.Status)
	}
	if p := EffectiveVerificationPolicy(f.VerificationPolicy); !ValidVerificationPolicy(p) {
		return fmt.Errorf("unknown finding verification_policy %q", f.VerificationPolicy)
	}
	if err := validateFindingText("finding vuln_class", f.VulnClass); err != nil {
		return err
	}
	for field, raw := range map[string]string{
		"finding cwe_ids_json":              f.CWEIDsJSON,
		"finding cve_ids_json":              f.CVEIDsJSON,
		"finding attack_technique_ids_json": f.AttackTechniqueIDsJSON,
		"finding affected_asset_ids_json":   f.AffectedAssetIDsJSON,
	} {
		if err := validateTopologyJSON(field, raw, "array"); err != nil {
			return err
		}
	}
	for field, v := range map[string]string{
		"finding summary":          f.Summary,
		"finding impact":           f.Impact,
		"finding remediation":      f.Remediation,
		"finding provenance_agent": f.ProvenanceAgent,
		"finding provenance_node":  f.ProvenanceNode,
	} {
		if err := validateFindingText(field, v); err != nil {
			return err
		}
	}
	if f.Confidence < 0 || f.Confidence > 1 {
		return fmt.Errorf("finding confidence %v is outside 0-1", f.Confidence)
	}
	if err := validateTopologyJSON("finding verification_record_json", f.VerificationRecordJSON, "object"); err != nil {
		return err
	}
	return validateTopologyJSON("finding metadata_json", f.MetadataJSON, "object")
}

// EvidenceKind is the canonical evidence category.
type EvidenceKind string

const (
	EvidenceKindHTTPRequest    EvidenceKind = "http_request"
	EvidenceKindHTTPResponse   EvidenceKind = "http_response"
	EvidenceKindToolInvocation EvidenceKind = "tool_invocation"
	EvidenceKindArtifact       EvidenceKind = "artifact"
	EvidenceKindTranscript     EvidenceKind = "transcript"
	EvidenceKindScreenshot     EvidenceKind = "screenshot"
	EvidenceKindCrash          EvidenceKind = "crash"
	EvidenceKindPOCRun         EvidenceKind = "poc_run"
	EvidenceKindLog            EvidenceKind = "log"
)

func (k EvidenceKind) Valid() bool {
	switch k {
	case EvidenceKindHTTPRequest, EvidenceKindHTTPResponse, EvidenceKindToolInvocation,
		EvidenceKindArtifact, EvidenceKindTranscript, EvidenceKindScreenshot,
		EvidenceKindCrash, EvidenceKindPOCRun, EvidenceKindLog:
		return true
	}
	return false
}

// EvidenceTrust aliases the existing case trust levels so evidence and case
// items share the same untrusted|derived|verified vocabulary.
type EvidenceTrust = CaseTrust

const (
	EvidenceTrustUntrusted = CaseTrustUntrusted
	EvidenceTrustDerived   = CaseTrustDerived
	EvidenceTrustVerified  = CaseTrustVerified
)

// Evidence is one concrete supporting record for a finding or run.
// FindingID is empty when the evidence is not linked to a finding (the FK is
// nullable and ON DELETE SET NULL).
type Evidence struct {
	ID             string        `json:"id"`
	EngagementID   string        `json:"engagement_id"`
	RunID          string        `json:"run_id"`
	FindingID      string        `json:"finding_id"`
	Kind           EvidenceKind  `json:"kind"`
	Title          string        `json:"title"`
	ArtifactID     string        `json:"artifact_id"`
	SHA256         string        `json:"sha256"`
	ProvenanceJSON string        `json:"provenance_json"`
	Trust          EvidenceTrust `json:"trust"`
	Citation       string        `json:"citation"`
	CreatedAt      time.Time     `json:"created_at"`
}

// EffectiveTrust normalizes the zero value to untrusted.
func (e Evidence) EffectiveTrust() EvidenceTrust {
	if e.Trust == "" {
		return EvidenceTrustUntrusted
	}
	return e.Trust
}

func (e Evidence) Validate() error {
	if err := validateTopologyID("evidence id", e.ID); err != nil {
		return err
	}
	if err := validateTopologyID("evidence engagement_id", e.EngagementID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"evidence run_id":      e.RunID,
		"evidence finding_id":  e.FindingID,
		"evidence artifact_id": e.ArtifactID,
	} {
		if v == "" {
			continue
		}
		if err := validateTopologyID(field, v); err != nil {
			return err
		}
	}
	if !e.Kind.Valid() {
		return fmt.Errorf("unknown evidence kind %q", e.Kind)
	}
	if !e.EffectiveTrust().Valid() {
		return fmt.Errorf("unknown evidence trust %q", e.Trust)
	}
	for field, v := range map[string]string{
		"evidence title":    e.Title,
		"evidence sha256":   e.SHA256,
		"evidence citation": e.Citation,
	} {
		if err := validateFindingText(field, v); err != nil {
			return err
		}
	}
	return validateTopologyJSON("evidence provenance_json", e.ProvenanceJSON, "object")
}

// POCLanguage is the language/runtime of a proof-of-concept.
type POCLanguage string

const (
	POCLanguagePython POCLanguage = "python"
	POCLanguageBash   POCLanguage = "bash"
	POCLanguageHTTP   POCLanguage = "http"
	POCLanguageOther  POCLanguage = "other"
)

func (l POCLanguage) Valid() bool {
	switch l {
	case POCLanguagePython, POCLanguageBash, POCLanguageHTTP, POCLanguageOther:
		return true
	}
	return false
}

// POCStatus is the verification lifecycle of a PoC.
type POCStatus string

const (
	POCStatusDraft    POCStatus = "draft"
	POCStatusVerified POCStatus = "verified"
	POCStatusFailed   POCStatus = "failed"
)

func (s POCStatus) Valid() bool {
	switch s {
	case POCStatusDraft, POCStatusVerified, POCStatusFailed:
		return true
	}
	return false
}

// POC is a reproducible proof-of-concept attached to a finding.
type POC struct {
	ID                string      `json:"id"`
	FindingID         string      `json:"finding_id"`
	Title             string      `json:"title"`
	Language          POCLanguage `json:"language"`
	ScriptArtifactID  string      `json:"script_artifact_id"`
	ReadmeArtifactID  string      `json:"readme_artifact_id"`
	Entrypoint        string      `json:"entrypoint"`
	ArgsJSON          string      `json:"args_json"`
	ExpectedCheckJSON string      `json:"expected_check_json"`
	Status            POCStatus   `json:"status"`
	VerificationHash  string      `json:"verification_hash"`
	LastRunJSON       string      `json:"last_run_json"`
	LicenseNote       string      `json:"license_note"`
	CreatedAt         time.Time   `json:"created_at"`
	UpdatedAt         time.Time   `json:"updated_at"`
}

func (p POC) Validate() error {
	if err := validateTopologyID("poc id", p.ID); err != nil {
		return err
	}
	if err := validateTopologyID("poc finding_id", p.FindingID); err != nil {
		return err
	}
	if err := validateFindingName("poc title", p.Title); err != nil {
		return err
	}
	if !p.Language.Valid() {
		return fmt.Errorf("unknown poc language %q", p.Language)
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown poc status %q", p.Status)
	}
	for field, v := range map[string]string{
		"poc script_artifact_id": p.ScriptArtifactID,
		"poc readme_artifact_id": p.ReadmeArtifactID,
	} {
		if v == "" {
			continue
		}
		if err := validateTopologyID(field, v); err != nil {
			return err
		}
	}
	for field, v := range map[string]string{
		"poc entrypoint":        p.Entrypoint,
		"poc verification_hash": p.VerificationHash,
		"poc license_note":      p.LicenseNote,
	} {
		if err := validateFindingText(field, v); err != nil {
			return err
		}
	}
	if err := validateTopologyJSON("poc args_json", p.ArgsJSON, "array"); err != nil {
		return err
	}
	if err := validateTopologyJSON("poc expected_check_json", p.ExpectedCheckJSON, "object"); err != nil {
		return err
	}
	return validateTopologyJSON("poc last_run_json", p.LastRunJSON, "object")
}

// POCRunMode is where a PoC was replayed. Only lab_replica passes count
// toward verification; in_scope_target passes are recorded but never verify.
type POCRunMode string

const (
	POCRunModeLabReplica    POCRunMode = "lab_replica"
	POCRunModeInScopeTarget POCRunMode = "in_scope_target"
)

func (m POCRunMode) Valid() bool {
	switch m {
	case POCRunModeLabReplica, POCRunModeInScopeTarget:
		return true
	}
	return false
}

// POCRunResult is the outcome of one PoC replay.
type POCRunResult string

const (
	POCRunResultPass  POCRunResult = "pass"
	POCRunResultFail  POCRunResult = "fail"
	POCRunResultError POCRunResult = "error"
)

func (r POCRunResult) Valid() bool {
	switch r {
	case POCRunResultPass, POCRunResultFail, POCRunResultError:
		return true
	}
	return false
}

// POCRun is one replay attempt of a PoC. VerificationHash snapshots the
// canonical replay identity (poc id + script artifact id + expected check
// JSON) at run time so later POC edits cannot reuse stale passes.
type POCRun struct {
	ID               string       `json:"id"`
	POCID            string       `json:"poc_id"`
	FindingID        string       `json:"finding_id"`
	RunID            string       `json:"run_id"`
	InvocationID     string       `json:"invocation_id"`
	Mode             POCRunMode   `json:"mode"`
	Result           POCRunResult `json:"result"`
	EvidenceID       string       `json:"evidence_id"`
	VerificationHash string       `json:"verification_hash,omitempty"`
	StartedAt        time.Time    `json:"started_at"`
	EndedAt          time.Time    `json:"ended_at"`
}

func (r POCRun) Validate() error {
	if err := validateTopologyID("poc run id", r.ID); err != nil {
		return err
	}
	if err := validateTopologyID("poc run poc_id", r.POCID); err != nil {
		return err
	}
	if err := validateTopologyID("poc run finding_id", r.FindingID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"poc run run_id":        r.RunID,
		"poc run invocation_id": r.InvocationID,
		"poc run evidence_id":   r.EvidenceID,
	} {
		if v == "" {
			continue
		}
		if err := validateTopologyID(field, v); err != nil {
			return err
		}
	}
	if !r.Mode.Valid() {
		return fmt.Errorf("unknown poc run mode %q", r.Mode)
	}
	if !r.Result.Valid() {
		return fmt.Errorf("unknown poc run result %q", r.Result)
	}
	if err := validateFindingText("poc run verification_hash", r.VerificationHash); err != nil {
		return err
	}
	if !r.StartedAt.IsZero() && !r.EndedAt.IsZero() && r.EndedAt.Before(r.StartedAt) {
		return fmt.Errorf("poc run ended_at is before started_at")
	}
	return nil
}

// RetestOutcome is the result of retesting a verified finding on a later run.
// Lát 2 derivation reads an append-only log of these to decide when a verified
// finding becomes fixed.
type RetestOutcome string

const (
	RetestOutcomePass        RetestOutcome = "pass"
	RetestOutcomeFail        RetestOutcome = "fail"
	RetestOutcomeUnreachable RetestOutcome = "unreachable"
)

func (o RetestOutcome) Valid() bool {
	switch o {
	case RetestOutcomePass, RetestOutcomeFail, RetestOutcomeUnreachable:
		return true
	}
	return false
}

// FindingRetestOutcome is one append-only retest result for a finding.
type FindingRetestOutcome struct {
	ID           string        `json:"id"`
	FindingID    string        `json:"finding_id"`
	RunID        string        `json:"run_id"`
	EngagementID string        `json:"engagement_id"`
	Outcome      RetestOutcome `json:"outcome"`
	At           time.Time     `json:"at"`
}

// ValidateFindingReason validates the operator override reason.
func ValidateFindingReason(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("finding override reason is required")
	}
	if len(reason) > maxFindingReasonLen {
		return fmt.Errorf("finding override reason exceeds %d bytes", maxFindingReasonLen)
	}
	if !utf8.ValidString(reason) {
		return fmt.Errorf("finding override reason is not valid UTF-8")
	}
	for _, r := range reason {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("finding override reason contains a control character")
		}
	}
	return nil
}

// CanonicalReplayIdentityJSON is a helper for tests/callers that want a
// stable JSON representation of the replay identity inputs.
func CanonicalReplayIdentityJSON(pocID, scriptArtifactID, expectedCheckJSON string) (string, error) {
	raw, err := json.Marshal(struct {
		POCID             string `json:"poc_id"`
		ScriptArtifactID  string `json:"script_artifact_id"`
		ExpectedCheckJSON string `json:"expected_check_json"`
	}{POCID: pocID, ScriptArtifactID: scriptArtifactID, ExpectedCheckJSON: expectedCheckJSON})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// --- Validation helpers ---

func validateFindingName(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(v) > maxFindingNameLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxFindingNameLen)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateFindingText(field, v)
}

func validateFindingText(field, v string) error {
	if len(v) > maxFindingTextLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxFindingTextLen)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range v {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}
