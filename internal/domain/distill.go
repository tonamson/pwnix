package domain

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// CVE knowledge distiller domain model (V2 D1). Derived artifacts are
// model-generated reference data: they default to derived trust, start as
// provisional knowledge items and only become published/verified through an
// explicit operator action.

const (
	DistillSchemaVersion     = "1"
	DistillPromptVersionV1   = "distill_v1"
	DistillDefaultMaxOutput  = 16384
	DistillDefaultMaxBacklog = 50
	DistillDefaultBatchSize  = 10
	DistillDefaultAttempts   = 3

	DistillMaxOutputTokens = 32768
	DistillMinOutputTokens = 1024

	distillMaxIDLen       = 128
	distillMaxTitleLen    = 300
	distillMaxVulnClass   = 128
	distillMaxModelLen    = 200
	distillMaxErrorLen    = 2048
	distillMaxLicenseLen  = 1024
	distillMaxRootCause   = 8000
	distillMaxComponent   = 2000
	distillMaxPrimitive   = 4000
	distillMaxDataFlow    = 6000
	distillMaxDetection   = 4000
	distillMaxMethodology = 20 * 1024
	distillMaxJSON        = 64 * 1024
	distillMaxDocJSON     = 512 * 1024
)

var (
	distillCVERe      = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	distillCWERe      = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	distillCAPECRe    = regexp.MustCompile(`^CAPEC-[0-9]{1,4}$`)
	distillAttackRe   = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	distillPatternRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	distillSHA256Re   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	distillToolNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// DistillStatus is the lifecycle state of one CVE document.
type DistillStatus string

const (
	DistillStatusPending     DistillStatus = "pending"
	DistillStatusRunning     DistillStatus = "running"
	DistillStatusReady       DistillStatus = "ready"
	DistillStatusNeedsReview DistillStatus = "needs_review"
	DistillStatusFailed      DistillStatus = "failed"
	DistillStatusStale       DistillStatus = "stale"
)

func (s DistillStatus) Valid() bool {
	switch s {
	case DistillStatusPending, DistillStatusRunning, DistillStatusReady,
		DistillStatusNeedsReview, DistillStatusFailed, DistillStatusStale:
		return true
	}
	return false
}

// Visible reports whether the document is eligible for corpus retrieval.
func (s DistillStatus) Visible() bool {
	return s == DistillStatusReady || s == DistillStatusStale
}

// DistillTrigger identifies why a distiller run was started.
type DistillTrigger string

const (
	DistillTriggerAuto    DistillTrigger = "auto"
	DistillTriggerManual  DistillTrigger = "manual"
	DistillTriggerBatch   DistillTrigger = "batch"
	DistillTriggerRecheck DistillTrigger = "recheck"
)

func (t DistillTrigger) Valid() bool {
	switch t {
	case DistillTriggerAuto, DistillTriggerManual, DistillTriggerBatch, DistillTriggerRecheck:
		return true
	}
	return false
}

// DistillRunStatus is the lifecycle state of a distiller run.
type DistillRunStatus string

const (
	DistillRunQueued    DistillRunStatus = "queued"
	DistillRunRunning   DistillRunStatus = "running"
	DistillRunCompleted DistillRunStatus = "completed"
	DistillRunFailed    DistillRunStatus = "failed"
	DistillRunPartial   DistillRunStatus = "partial"
)

func (s DistillRunStatus) Valid() bool {
	switch s {
	case DistillRunQueued, DistillRunRunning, DistillRunCompleted, DistillRunFailed, DistillRunPartial:
		return true
	}
	return false
}

// DistillSettings is the singleton cve_distill_settings row.
type DistillSettings struct {
	ID                int       `json:"id"`
	Enabled           bool      `json:"enabled"`
	ProviderProfileID string    `json:"provider_profile_id"`
	Model             string    `json:"model"`
	PromptVersion     string    `json:"prompt_version"`
	MaxOutputTokens   int       `json:"max_output_tokens"`
	TokenBudgetPerRun int       `json:"token_budget_per_run"`
	MaxBacklog        int       `json:"max_backlog"`
	BatchSize         int       `json:"batch_size"`
	MaxAttempts       int       `json:"max_attempts"`
	Paused            bool      `json:"paused"`
	LastRunAt         time.Time `json:"last_run_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	UpdatedBy         string    `json:"updated_by"`
}

// DefaultDistillSettings returns the documented simple defaults.
func DefaultDistillSettings() DistillSettings {
	return DistillSettings{
		ID:              1,
		PromptVersion:   DistillPromptVersionV1,
		MaxOutputTokens: DistillDefaultMaxOutput,
		MaxBacklog:      DistillDefaultMaxBacklog,
		BatchSize:       DistillDefaultBatchSize,
		MaxAttempts:     DistillDefaultAttempts,
	}
}

// NormalizeDistillSettings fills documented defaults. It does not validate.
func NormalizeDistillSettings(s DistillSettings) DistillSettings {
	def := DefaultDistillSettings()
	if s.ID == 0 {
		s.ID = 1
	}
	if strings.TrimSpace(s.PromptVersion) == "" {
		s.PromptVersion = def.PromptVersion
	}
	if s.MaxOutputTokens == 0 {
		s.MaxOutputTokens = def.MaxOutputTokens
	}
	if s.MaxBacklog == 0 {
		s.MaxBacklog = def.MaxBacklog
	}
	if s.BatchSize == 0 {
		s.BatchSize = def.BatchSize
	}
	if s.MaxAttempts == 0 {
		s.MaxAttempts = def.MaxAttempts
	}
	return s
}

func (s DistillSettings) Validate() error {
	if s.ID != 0 && s.ID != 1 {
		return fmt.Errorf("distill settings id must be 0 or 1")
	}
	if err := validateDistillString("distill settings provider_profile_id", s.ProviderProfileID, distillMaxModelLen); err != nil {
		return err
	}
	if err := validateDistillString("distill settings model", s.Model, distillMaxModelLen); err != nil {
		return err
	}
	if s.PromptVersion != DistillPromptVersionV1 {
		return fmt.Errorf("distill settings prompt_version %q is not supported", s.PromptVersion)
	}
	if s.MaxOutputTokens < DistillMinOutputTokens || s.MaxOutputTokens > DistillMaxOutputTokens {
		return fmt.Errorf("distill settings max_output_tokens must be between %d and %d", DistillMinOutputTokens, DistillMaxOutputTokens)
	}
	if s.TokenBudgetPerRun < 0 {
		return fmt.Errorf("distill settings token_budget_per_run must be non-negative")
	}
	if s.MaxBacklog < 1 || s.MaxBacklog > 500 {
		return fmt.Errorf("distill settings max_backlog must be between 1 and 500")
	}
	if s.BatchSize < 1 || s.BatchSize > 50 {
		return fmt.Errorf("distill settings batch_size must be between 1 and 50")
	}
	if s.MaxAttempts < 1 || s.MaxAttempts > 5 {
		return fmt.Errorf("distill settings max_attempts must be between 1 and 5")
	}
	if s.Enabled {
		if strings.TrimSpace(s.ProviderProfileID) == "" {
			return fmt.Errorf("distill settings provider_profile_id is required when enabled")
		}
		if strings.TrimSpace(s.Model) == "" {
			return fmt.Errorf("distill settings model is required when enabled")
		}
	}
	return validateDistillString("distill settings updated_by", s.UpdatedBy, distillMaxModelLen)
}

// DistillDoc is one derived knowledge document for a CVE. It is the durable
// source of truth for the corpus; doc_json stores the exact accepted output.
type DistillDoc struct {
	ID                          string         `json:"id"`
	CVEID                       string         `json:"cve_id"`
	Status                      DistillStatus  `json:"status"`
	Version                     int            `json:"version"`
	SourceHash                  string         `json:"source_hash"`
	Model                       string         `json:"model"`
	PromptVersion               string         `json:"prompt_version"`
	SchemaVersion               string         `json:"schema_version"`
	ProviderProfileID           string         `json:"provider_profile_id"`
	Trust                       KnowledgeTrust `json:"trust"`
	VerifiedBy                  string         `json:"verified_by"`
	VerifiedAt                  time.Time      `json:"verified_at"`
	LicenseNote                 string         `json:"license_note"`
	ContentHash                 string         `json:"content_hash"`
	KnowledgeItemID             string         `json:"knowledge_item_id"`
	Title                       string         `json:"title"`
	VulnClass                   string         `json:"vuln_class"`
	CWEJSON                     string         `json:"cwe_json"`
	CAPECJSON                   string         `json:"capec_json"`
	RootCause                   string         `json:"root_cause"`
	AffectedComponent           string         `json:"affected_component"`
	PreconditionsJSON           string         `json:"preconditions_json"`
	AttackPrimitive             string         `json:"attack_primitive"`
	DataFlow                    string         `json:"data_flow"`
	ExploitationMethodologyJSON string         `json:"exploitation_methodology_json"`
	MethodologyText             string         `json:"methodology_text"`
	ConstraintsJSON             string         `json:"constraints_json"`
	FailureModesJSON            string         `json:"failure_modes_json"`
	Detection                   string         `json:"detection"`
	Remediation                 string         `json:"remediation"`
	ReferencesJSON              string         `json:"references_json"`
	FutureTargetHypothesesJSON  string         `json:"future_target_hypotheses_json"`
	UnresolvedGapsJSON          string         `json:"unresolved_gaps_json"`
	SourcesJSON                 string         `json:"sources_json"`
	ProvenanceJSON              string         `json:"provenance_json"`
	DocJSON                     string         `json:"doc_json"`
	Confidence                  float64        `json:"confidence"`
	Attempts                    int            `json:"attempts"`
	LastError                   string         `json:"last_error"`
	LastRunID                   string         `json:"last_run_id"`
	CreatedAt                   time.Time      `json:"created_at"`
	UpdatedAt                   time.Time      `json:"updated_at"`
	CompletedAt                 time.Time      `json:"completed_at"`
	Ideas                       []AttackIdea   `json:"ideas,omitempty"`
}

// EffectiveTrust returns derived for an unset trust value.
func (d DistillDoc) EffectiveTrust() KnowledgeTrust {
	if d.Trust == "" {
		return KnowledgeTrustDerived
	}
	return d.Trust.Effective()
}

func (d DistillDoc) Validate() error {
	if err := validateDistillPrefixedID("distill doc id", "kdoc_", d.ID); err != nil {
		return err
	}
	if !distillCVERe.MatchString(d.CVEID) {
		return fmt.Errorf("distill doc cve_id %q must match CVE-YYYY-NNNN", d.CVEID)
	}
	if !d.Status.Valid() {
		return fmt.Errorf("distill doc status %q is invalid", d.Status)
	}
	if d.Version < 1 {
		return fmt.Errorf("distill doc version must be >= 1")
	}
	if err := validateOptionalSHA256("distill doc source_hash", d.SourceHash); err != nil {
		return err
	}
	if err := validateOptionalSHA256("distill doc content_hash", d.ContentHash); err != nil {
		return err
	}
	if err := validateDistillString("distill doc model", d.Model, distillMaxModelLen); err != nil {
		return err
	}
	if err := validateDistillString("distill doc prompt_version", d.PromptVersion, distillMaxModelLen); err != nil {
		return err
	}
	if err := validateDistillString("distill doc schema_version", d.SchemaVersion, distillMaxModelLen); err != nil {
		return err
	}
	if d.SchemaVersion != "" && d.SchemaVersion != DistillSchemaVersion {
		return fmt.Errorf("distill doc schema_version %q is not supported", d.SchemaVersion)
	}
	if err := validateDistillString("distill doc provider_profile_id", d.ProviderProfileID, distillMaxModelLen); err != nil {
		return err
	}
	if !d.EffectiveTrust().Valid() {
		return fmt.Errorf("distill doc trust %q is invalid", d.Trust)
	}
	if err := validateVerifiedProvenance("distill doc", d.Trust, d.VerifiedBy, d.VerifiedAt); err != nil {
		return err
	}
	if err := validateDistillString("distill doc license_note", d.LicenseNote, distillMaxLicenseLen); err != nil {
		return err
	}
	if strings.TrimSpace(d.KnowledgeItemID) != "" {
		if err := validateDistillIDText("distill doc knowledge_item_id", d.KnowledgeItemID); err != nil {
			return err
		}
	}
	for _, f := range []struct {
		name string
		val  string
		max  int
	}{
		{"title", d.Title, distillMaxTitleLen},
		{"vuln_class", d.VulnClass, distillMaxVulnClass},
		{"root_cause", d.RootCause, distillMaxRootCause},
		{"affected_component", d.AffectedComponent, distillMaxComponent},
		{"attack_primitive", d.AttackPrimitive, distillMaxPrimitive},
		{"data_flow", d.DataFlow, distillMaxDataFlow},
		{"methodology_text", d.MethodologyText, distillMaxMethodology},
		{"detection", d.Detection, distillMaxDetection},
		{"remediation", d.Remediation, distillMaxDetection},
		{"last_error", d.LastError, distillMaxErrorLen},
	} {
		if err := validateDistillString("distill doc "+f.name, f.val, f.max); err != nil {
			return err
		}
	}
	if err := validateStringArrayJSON("distill doc cwe_json", d.CWEJSON, 5, 16, distillCWERe); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc capec_json", d.CAPECJSON, 5, 16, distillCAPECRe); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc preconditions_json", d.PreconditionsJSON, 20, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc exploitation_methodology_json", d.ExploitationMethodologyJSON, 20, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc constraints_json", d.ConstraintsJSON, 20, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc failure_modes_json", d.FailureModesJSON, 20, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc future_target_hypotheses_json", d.FutureTargetHypothesesJSON, 10, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill doc unresolved_gaps_json", d.UnresolvedGapsJSON, 20, 1000, nil); err != nil {
		return err
	}
	if err := validateDistillJSON("distill doc references_json", d.ReferencesJSON, "array", distillMaxJSON); err != nil {
		return err
	}
	if strings.TrimSpace(d.ReferencesJSON) != "" && strings.TrimSpace(d.ReferencesJSON) != "[]" {
		if err := validateReferenceArray("distill doc references_json", d.ReferencesJSON, 50); err != nil {
			return err
		}
	}
	if err := validateDistillJSON("distill doc sources_json", d.SourcesJSON, "array", distillMaxJSON); err != nil {
		return err
	}
	if err := validateDistillJSON("distill doc provenance_json", d.ProvenanceJSON, "object", distillMaxJSON); err != nil {
		return err
	}
	if err := validateDistillJSON("distill doc doc_json", d.DocJSON, "object", distillMaxDocJSON); err != nil {
		return err
	}
	if d.Confidence < 0 || d.Confidence > 1 {
		return fmt.Errorf("distill doc confidence must be between 0 and 1")
	}
	if d.Attempts < 0 {
		return fmt.Errorf("distill doc attempts must be non-negative")
	}
	if strings.TrimSpace(d.LastRunID) != "" {
		if err := validateDistillPrefixedID("distill doc last_run_id", "drun_", d.LastRunID); err != nil {
			return err
		}
	}
	if d.Status == DistillStatusReady {
		if d.ContentHash == "" {
			return fmt.Errorf("distill doc status ready requires content_hash")
		}
		if strings.TrimSpace(d.KnowledgeItemID) == "" {
			return fmt.Errorf("distill doc status ready requires knowledge_item_id")
		}
	}
	if !d.CreatedAt.IsZero() && !d.UpdatedAt.IsZero() && d.UpdatedAt.Before(d.CreatedAt) {
		return fmt.Errorf("distill doc updated_at must not precede created_at")
	}
	if !d.CreatedAt.IsZero() && !d.CompletedAt.IsZero() && d.CompletedAt.Before(d.CreatedAt) {
		return fmt.Errorf("distill doc completed_at must not precede created_at")
	}
	return nil
}

// AttackIdea is one transferable pattern extracted from a document.
type AttackIdea struct {
	ID                     string         `json:"id"`
	DocID                  string         `json:"doc_id"`
	CVEID                  string         `json:"cve_id"`
	VulnClass              string         `json:"vuln_class"`
	Title                  string         `json:"title"`
	PatternType            string         `json:"pattern_type"`
	AppliesWhenJSON        string         `json:"applies_when_json"`
	AppliesWhenText        string         `json:"applies_when_text"`
	TargetCluesJSON        string         `json:"target_clues_json"`
	TargetCluesText        string         `json:"target_clues_text"`
	SourceCodeSignalsJSON  string         `json:"source_code_signals_json"`
	SourceCodeSignalsText  string         `json:"source_code_signals_text"`
	GrepHeuristicsJSON     string         `json:"grep_heuristics_json"`
	GrepHeuristicsText     string         `json:"grep_heuristics_text"`
	AttackHypothesis       string         `json:"attack_hypothesis"`
	SuggestedProbesJSON    string         `json:"suggested_probes_json"`
	CitationsJSON          string         `json:"citations_json"`
	ToolsJSON              string         `json:"tools_json"`
	ToolsCSV               string         `json:"tools_csv"`
	ToolsText              string         `json:"tools_text"`
	CWEJSON                string         `json:"cwe_json"`
	CWECSV                 string         `json:"cwe_csv"`
	CWEText                string         `json:"cwe_text"`
	CAPECJSON              string         `json:"capec_json"`
	CAPECCSV               string         `json:"capec_csv"`
	CAPECText              string         `json:"capec_text"`
	AttackTechniqueIDsJSON string         `json:"attack_technique_ids_json"`
	AttackTechniqueIDsCSV  string         `json:"attack_technique_ids_csv"`
	AttackTechniquesText   string         `json:"attack_techniques_text"`
	Confidence             float64        `json:"confidence"`
	Trust                  KnowledgeTrust `json:"trust"`
	VerifiedBy             string         `json:"verified_by"`
	VerifiedAt             time.Time      `json:"verified_at"`
	ContentHash            string         `json:"content_hash"`
	KnowledgeItemID        string         `json:"knowledge_item_id"`
	ProvenanceJSON         string         `json:"provenance_json"`
	CreatedAt              time.Time      `json:"created_at"`
	UpdatedAt              time.Time      `json:"updated_at"`
}

// EffectiveTrust returns derived for an unset trust value.
func (i AttackIdea) EffectiveTrust() KnowledgeTrust {
	if i.Trust == "" {
		return KnowledgeTrustDerived
	}
	return i.Trust.Effective()
}

func (i AttackIdea) Validate() error {
	if err := validateDistillPrefixedID("attack idea id", "idea_", i.ID); err != nil {
		return err
	}
	if err := validateDistillPrefixedID("attack idea doc_id", "kdoc_", i.DocID); err != nil {
		return err
	}
	if !distillCVERe.MatchString(i.CVEID) {
		return fmt.Errorf("attack idea cve_id %q must match CVE-YYYY-NNNN", i.CVEID)
	}
	if err := validateDistillString("attack idea vuln_class", i.VulnClass, distillMaxVulnClass); err != nil {
		return err
	}
	if strings.TrimSpace(i.Title) == "" {
		return fmt.Errorf("attack idea title is required")
	}
	if err := validateDistillString("attack idea title", i.Title, distillMaxTitleLen); err != nil {
		return err
	}
	if !distillPatternRe.MatchString(i.PatternType) {
		return fmt.Errorf("attack idea pattern_type %q is invalid", i.PatternType)
	}
	if strings.TrimSpace(i.AttackHypothesis) == "" {
		return fmt.Errorf("attack idea attack_hypothesis is required")
	}
	if err := validateDistillString("attack idea attack_hypothesis", i.AttackHypothesis, 3000); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		val  string
		max  int
	}{
		{"applies_when_text", i.AppliesWhenText, 10 * 1024},
		{"target_clues_text", i.TargetCluesText, 10 * 1024},
		{"source_code_signals_text", i.SourceCodeSignalsText, 10 * 1024},
		{"grep_heuristics_text", i.GrepHeuristicsText, 5 * 1024},
		{"tools_text", i.ToolsText, 700},
		{"cwe_text", i.CWEText, 80},
		{"capec_text", i.CAPECText, 80},
		{"attack_techniques_text", i.AttackTechniquesText, 80},
	} {
		if err := validateDistillString("attack idea "+f.name, f.val, f.max); err != nil {
			return err
		}
	}
	if err := validateStringArrayJSON("attack idea applies_when_json", i.AppliesWhenJSON, 10, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea target_clues_json", i.TargetCluesJSON, 10, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea source_code_signals_json", i.SourceCodeSignalsJSON, 10, 1000, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea grep_heuristics_json", i.GrepHeuristicsJSON, 10, 500, nil); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea tools_json", i.ToolsJSON, 10, 64, distillToolNameRe); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea cwe_json", i.CWEJSON, 5, 16, distillCWERe); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea capec_json", i.CAPECJSON, 5, 16, distillCAPECRe); err != nil {
		return err
	}
	if err := validateStringArrayJSON("attack idea attack_technique_ids_json", i.AttackTechniqueIDsJSON, 5, 16, distillAttackRe); err != nil {
		return err
	}
	if err := validateDistillJSON("attack idea suggested_probes_json", i.SuggestedProbesJSON, "array", distillMaxJSON); err != nil {
		return err
	}
	if err := validateDistillJSON("attack idea citations_json", i.CitationsJSON, "array", distillMaxJSON); err != nil {
		return err
	}
	if d := strings.TrimSpace(i.CitationsJSON); d != "" && d != "[]" {
		if err := validateReferenceArray("attack idea citations_json", d, 10); err != nil {
			return err
		}
	}
	if err := validateDistillJSON("attack idea provenance_json", i.ProvenanceJSON, "object", distillMaxJSON); err != nil {
		return err
	}
	if d := strings.TrimSpace(i.SuggestedProbesJSON); d != "" && d != "[]" {
		if err := validateSuggestedProbes(d); err != nil {
			return err
		}
	}
	if err := validateCSV("attack idea cwe_csv", i.CWECSV, distillCWERe); err != nil {
		return err
	}
	if err := validateCSV("attack idea capec_csv", i.CAPECCSV, distillCAPECRe); err != nil {
		return err
	}
	if err := validateCSV("attack idea attack_technique_ids_csv", i.AttackTechniqueIDsCSV, distillAttackRe); err != nil {
		return err
	}
	if err := validateCSV("attack idea tools_csv", i.ToolsCSV, distillToolNameRe); err != nil {
		return err
	}
	if err := validateCSVConsistency("attack idea cwe", i.CWEJSON, i.CWECSV, true); err != nil {
		return err
	}
	if err := validateCSVConsistency("attack idea capec", i.CAPECJSON, i.CAPECCSV, true); err != nil {
		return err
	}
	if err := validateCSVConsistency("attack idea attack_technique_ids", i.AttackTechniqueIDsJSON, i.AttackTechniqueIDsCSV, true); err != nil {
		return err
	}
	if err := validateCSVConsistency("attack idea tools", i.ToolsJSON, i.ToolsCSV, false); err != nil {
		return err
	}
	if i.Confidence < 0 || i.Confidence > 1 {
		return fmt.Errorf("attack idea confidence must be between 0 and 1")
	}
	if !i.EffectiveTrust().Valid() {
		return fmt.Errorf("attack idea trust %q is invalid", i.Trust)
	}
	if err := validateVerifiedProvenance("attack idea", i.Trust, i.VerifiedBy, i.VerifiedAt); err != nil {
		return err
	}
	if err := validateOptionalSHA256("attack idea content_hash", i.ContentHash); err != nil {
		return err
	}
	if strings.TrimSpace(i.KnowledgeItemID) != "" {
		if err := validateDistillIDText("attack idea knowledge_item_id", i.KnowledgeItemID); err != nil {
			return err
		}
	}
	if !i.CreatedAt.IsZero() && !i.UpdatedAt.IsZero() && i.UpdatedAt.Before(i.CreatedAt) {
		return fmt.Errorf("attack idea updated_at must not precede created_at")
	}
	return nil
}

// DistillRun records one compile invocation and its token accounting.
type DistillRun struct {
	ID            string           `json:"id"`
	Trigger       DistillTrigger   `json:"trigger"`
	Status        DistillRunStatus `json:"status"`
	RequestedBy   string           `json:"requested_by"`
	Model         string           `json:"model"`
	PromptVersion string           `json:"prompt_version"`
	CVEIDsJSON    string           `json:"cve_ids_json"`
	DocsCompiled  int              `json:"docs_compiled"`
	DocsSkipped   int              `json:"docs_skipped"`
	DocsFailed    int              `json:"docs_failed"`
	TokensInput   int64            `json:"tokens_input"`
	TokensOutput  int64            `json:"tokens_output"`
	Error         string           `json:"error"`
	StartedAt     time.Time        `json:"started_at"`
	CompletedAt   time.Time        `json:"completed_at"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
}

func (r DistillRun) Validate() error {
	if err := validateDistillPrefixedID("distill run id", "drun_", r.ID); err != nil {
		return err
	}
	if !r.Trigger.Valid() {
		return fmt.Errorf("distill run trigger %q is invalid", r.Trigger)
	}
	if !r.Status.Valid() {
		return fmt.Errorf("distill run status %q is invalid", r.Status)
	}
	if err := validateDistillString("distill run requested_by", r.RequestedBy, distillMaxModelLen); err != nil {
		return err
	}
	if err := validateDistillString("distill run prompt_version", r.PromptVersion, distillMaxModelLen); err != nil {
		return err
	}
	if err := validateDistillString("distill run model", r.Model, distillMaxModelLen); err != nil {
		return err
	}
	if err := validateStringArrayJSON("distill run cve_ids_json", r.CVEIDsJSON, 100, 32, distillCVERe); err != nil {
		return err
	}
	if err := validateDistillString("distill run error", r.Error, distillMaxErrorLen); err != nil {
		return err
	}
	if r.DocsCompiled < 0 || r.DocsSkipped < 0 || r.DocsFailed < 0 {
		return fmt.Errorf("distill run document counters must be non-negative")
	}
	if r.TokensInput < 0 || r.TokensOutput < 0 {
		return fmt.Errorf("distill run token counters must be non-negative")
	}
	if !r.CreatedAt.IsZero() && !r.StartedAt.IsZero() && r.StartedAt.Before(r.CreatedAt) {
		return fmt.Errorf("distill run started_at must not precede created_at")
	}
	if !r.CreatedAt.IsZero() && !r.CompletedAt.IsZero() && r.CompletedAt.Before(r.CreatedAt) {
		return fmt.Errorf("distill run completed_at must not precede created_at")
	}
	return nil
}

// DistillDocFilter bounds the admin document listing.
type DistillDocFilter struct {
	Status DistillStatus
	Trust  KnowledgeTrust
	CVEID  string
	Limit  int
	Offset int
}

// DistillCorpusStats is the small admin/scheduler status summary.
type DistillCorpusStats struct {
	Ready       int         `json:"ready"`
	Pending     int         `json:"pending"`
	Running     int         `json:"running"`
	NeedsReview int         `json:"needs_review"`
	Failed      int         `json:"failed"`
	Stale       int         `json:"stale"`
	QueueActive int         `json:"queue_active"`
	LastRun     *DistillRun `json:"last_run,omitempty"`
}

// AttackIdeaQuery is the bounded corpus search request used by the read-only
// knowledge attack tools.
type AttackIdeaQuery struct {
	Query         string
	TargetContext string
	VulnClass     string
	PatternType   string
	CVEID         string
	CWE           string
	Tool          string
	Tactic        string
	Stack         []string
	Limit         int
	Offset        int
}

// AttackIdeaHit is one ranked corpus result with its parent doc metadata.
type AttackIdeaHit struct {
	Idea              AttackIdea `json:"idea"`
	DocVersion        int        `json:"doc_version"`
	DocContentHash    string     `json:"doc_content_hash"`
	DocProvenanceJSON string     `json:"doc_provenance_json"`
	Score             float64    `json:"score"`
	Applicability     string     `json:"applicability"`
}

// DistillApplicability labels a hit high/medium/low deterministically from
// idea confidence plus the strength of the active filters.
func DistillApplicability(confidence float64, exactMatches int, queryMatch bool) string {
	_ = queryMatch
	if confidence >= 0.70 && exactMatches > 0 {
		return "high"
	}
	if confidence >= 0.40 || exactMatches > 0 {
		return "medium"
	}
	return "low"
}

func validateDistillString(field, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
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

func validateDistillIDText(field, v string) error {
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	if len(v) > distillMaxIDLen {
		return fmt.Errorf("%s exceeds %d bytes", field, distillMaxIDLen)
	}
	return validateDistillString(field, v, distillMaxIDLen)
}

func validateDistillPrefixedID(field, prefix, id string) error {
	if err := validateDistillIDText(field, id); err != nil {
		return err
	}
	if !strings.HasPrefix(id, prefix) || len(id) == len(prefix) {
		return fmt.Errorf("%s must have prefix %s", field, prefix)
	}
	for _, r := range id[len(prefix):] {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return fmt.Errorf("%s contains an invalid character", field)
		}
	}
	return nil
}

func validateOptionalSHA256(field, v string) error {
	if v == "" {
		return nil
	}
	if !distillSHA256Re.MatchString(v) {
		return fmt.Errorf("%s must be 64 lowercase hex characters", field)
	}
	return nil
}

func validateDistillJSON(field, raw, want string, max int) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if !json.Valid([]byte(trimmed)) {
		return fmt.Errorf("%s is not valid JSON", field)
	}
	switch want {
	case "object":
		if trimmed[0] != '{' {
			return fmt.Errorf("%s must be a JSON object", field)
		}
	case "array":
		if trimmed[0] != '[' {
			return fmt.Errorf("%s must be a JSON array", field)
		}
	}
	return nil
}

func validateStringArrayJSON(field, raw string, maxItems, maxItemLen int, pattern *regexp.Regexp) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if err := validateDistillJSON(field, trimmed, "array", distillMaxJSON); err != nil {
		return err
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return fmt.Errorf("%s must be an array of strings", field)
	}
	if len(values) > maxItems {
		return fmt.Errorf("%s exceeds %d items", field, maxItems)
	}
	for idx, v := range values {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s item %d is empty", field, idx)
		}
		if err := validateDistillString(field, v, maxItemLen); err != nil {
			return err
		}
		if pattern != nil && !pattern.MatchString(v) {
			return fmt.Errorf("%s item %d %q is invalid", field, idx, v)
		}
	}
	return nil
}

func validateSuggestedProbes(raw string) error {
	var probes []struct {
		Tool           string `json:"tool"`
		Intent         string `json:"intent"`
		ExpectedSignal string `json:"expected_signal"`
		Risk           string `json:"risk"`
	}
	if err := json.Unmarshal([]byte(raw), &probes); err != nil {
		return fmt.Errorf("attack idea suggested_probes_json must be an array of probe objects")
	}
	if len(probes) > 10 {
		return fmt.Errorf("attack idea suggested_probes_json exceeds 10 items")
	}
	for idx, p := range probes {
		if strings.TrimSpace(p.Tool) == "" || strings.TrimSpace(p.Intent) == "" || strings.TrimSpace(p.ExpectedSignal) == "" {
			return fmt.Errorf("attack idea suggested_probes_json item %d is missing a field", idx)
		}
		if err := validateDistillString("attack idea probe tool", p.Tool, 64); err != nil {
			return err
		}
		if !distillToolNameRe.MatchString(p.Tool) {
			return fmt.Errorf("attack idea probe tool %q is invalid", p.Tool)
		}
		if err := validateDistillString("attack idea probe intent", p.Intent, 1000); err != nil {
			return err
		}
		if err := validateDistillString("attack idea probe expected_signal", p.ExpectedSignal, 1000); err != nil {
			return err
		}
		switch p.Risk {
		case "low", "medium", "high":
		default:
			return fmt.Errorf("attack idea probe risk %q is invalid", p.Risk)
		}
	}
	return nil
}

func validateReferenceArray(field, raw string, maxItems int) error {
	var refs []struct {
		URL        string `json:"url"`
		Title      string `json:"title"`
		ArtifactID string `json:"artifact_id"`
		SHA256     string `json:"sha256"`
	}
	if err := json.Unmarshal([]byte(raw), &refs); err != nil {
		return fmt.Errorf("%s must be an array of reference objects", field)
	}
	if len(refs) > maxItems {
		return fmt.Errorf("%s exceeds %d items", field, maxItems)
	}
	for idx, ref := range refs {
		if strings.TrimSpace(ref.URL) == "" || strings.TrimSpace(ref.Title) == "" {
			return fmt.Errorf("%s item %d is missing url or title", field, idx)
		}
		if len(ref.URL) > 2000 {
			return fmt.Errorf("%s item %d url is too long", field, idx)
		}
		u, err := url.Parse(ref.URL)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("%s item %d url is invalid", field, idx)
		}
		if err := validateDistillString(field+" title", ref.Title, 500); err != nil {
			return err
		}
		if ref.ArtifactID != "" {
			if err := validateDistillIDText(field+" artifact_id", ref.ArtifactID); err != nil {
				return err
			}
		}
		if err := validateOptionalSHA256(field+" sha256", ref.SHA256); err != nil {
			return err
		}
	}
	return nil
}

func validateCSV(field, csv string, pattern *regexp.Regexp) error {
	if csv == "" {
		return nil
	}
	if len(csv) > 16*1024 {
		return fmt.Errorf("%s exceeds %d bytes", field, 16*1024)
	}
	if !strings.HasPrefix(csv, ",") || !strings.HasSuffix(csv, ",") {
		return fmt.Errorf("%s must start and end with a comma", field)
	}
	for _, item := range strings.Split(strings.Trim(csv, ","), ",") {
		if item == "" {
			return fmt.Errorf("%s contains an empty item", field)
		}
		if err := validateDistillString(field, item, 64); err != nil {
			return err
		}
		if pattern != nil && !pattern.MatchString(item) {
			return fmt.Errorf("%s item %q is invalid", field, item)
		}
	}
	return nil
}

func validateCSVConsistency(field, rawJSON, csv string, upper bool) error {
	var values []string
	trimmedJSON := strings.TrimSpace(rawJSON)
	if trimmedJSON != "" && trimmedJSON != "[]" {
		if err := json.Unmarshal([]byte(trimmedJSON), &values); err != nil {
			return fmt.Errorf("%s must be an array of strings", field+"_json")
		}
	}
	trimmedCSV := strings.TrimSpace(csv)
	if len(values) == 0 {
		if trimmedCSV != "" {
			return fmt.Errorf("%s must be empty when its JSON source is empty", field+"_csv")
		}
		return nil
	}
	if trimmedCSV == "" {
		return fmt.Errorf("%s is required when its JSON source is non-empty", field+"_csv")
	}
	want := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if upper {
			v = strings.ToUpper(v)
		}
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		want = append(want, v)
	}
	got := strings.Split(strings.Trim(csv, ","), ",")
	if len(want) != len(got) || strings.Join(want, ",") != strings.Join(got, ",") {
		return fmt.Errorf("%s does not match its JSON source", field+"_csv")
	}
	return nil
}
