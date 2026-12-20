package domain

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Automated CVE research and verification domain model (V2 D1b).
// Settings, fetched evidence metadata, research runs, immutable verifications
// and fair-scheduling states are strictly validated before persistence.

const (
	AutoVerifyResearchPromptVersion = "cve_research_v1"
	AutoVerifyVerifyPromptVersion   = "cve_verify_v1"

	AutoVerifyDefaultMaxOutputTokens   = 16384
	AutoVerifyDefaultTokenBudget       = 0
	AutoVerifyDefaultMaxBacklog        = 50
	AutoVerifyDefaultBatchSize         = 10
	AutoVerifyDefaultMaxAttempts       = 3
	AutoVerifyDefaultMinConfidence     = 0.85
	AutoVerifyDefaultMinScore          = 0.85
	AutoVerifyDefaultMaxUnsupported    = 0
	AutoVerifyDefaultMaxContradictions = 0
	AutoVerifyDefaultEvidenceTTLHours  = 168

	autoWarningMaxDetailLen = 2048
	autoEvidenceMaxURLLen   = 2000
	autoMediaTypeMaxLen     = 128
	autoEvidenceMaxItems    = 20
	autoRunMaxEvidenceIDs   = 20
	autoRunMaxClaims        = 60
	autoWarningsMaxBytes    = 64 * 1024
	autoUsageIDsMax         = 100
	autoSkillHashesMax      = 32
	autoGateReasonsMax      = 64
	autoMaxPromptVersionLen = 128
	autoMaxSourceKeyLen     = 64
)

var (
	autoSourceKeyRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	autoGateReasonRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
	verifiedByValidSet = map[VerifiedBy]bool{
		VerifiedByNone:       true,
		VerifiedByOperator:   true,
		VerifiedByAIVerifier: true,
	}
)

// VerifiedBy distinguishes AI verification from manual operator promotion.
type VerifiedBy string

const (
	VerifiedByNone       VerifiedBy = ""
	VerifiedByOperator   VerifiedBy = "operator"
	VerifiedByAIVerifier VerifiedBy = "ai_verifier"
)

func (v VerifiedBy) Valid() bool {
	return verifiedByValidSet[v]
}

// EffectiveVerifiedBy returns operator for legacy verified rows whose column is
// empty; otherwise it returns the stored value.
func (d DistillDoc) EffectiveVerifiedBy() VerifiedBy {
	if d.EffectiveTrust() == KnowledgeTrustVerified && d.VerifiedBy == "" {
		return VerifiedByOperator
	}
	return VerifiedBy(d.VerifiedBy)
}

// EffectiveVerifiedBy returns operator for legacy verified rows whose column is
// empty; otherwise it returns the stored value.
func (i AttackIdea) EffectiveVerifiedBy() VerifiedBy {
	if i.EffectiveTrust() == KnowledgeTrustVerified && i.VerifiedBy == "" {
		return VerifiedByOperator
	}
	return VerifiedBy(i.VerifiedBy)
}

func validateVerifiedProvenance(field string, trust KnowledgeTrust, by string, at time.Time) error {
	if by != "" && by != string(VerifiedByOperator) && by != string(VerifiedByAIVerifier) {
		return fmt.Errorf("%s verified_by %q is invalid", field, by)
	}
	if trust.Effective() != KnowledgeTrustVerified && by != "" {
		return fmt.Errorf("%s verified_by must be empty when trust is not verified", field)
	}
	if !at.IsZero() {
		if _, offset := at.Zone(); offset != 0 {
			return fmt.Errorf("%s verified_at must be UTC", field)
		}
	}
	return nil
}

// VerifierIndependence records how the verifier model was separated from the
// research model.
type VerifierIndependence string

const (
	VerifierIndependenceDistinctProvider      VerifierIndependence = "distinct_provider"
	VerifierIndependenceDistinctModel         VerifierIndependence = "distinct_model"
	VerifierIndependenceSameModelSeparateCall VerifierIndependence = "same_model_separate_call"
)

func (v VerifierIndependence) Valid() bool {
	switch v {
	case VerifierIndependenceDistinctProvider, VerifierIndependenceDistinctModel,
		VerifierIndependenceSameModelSeparateCall:
		return true
	}
	return false
}

// VerifierIndependencePolicy is the operator-required separation policy.
type VerifierIndependencePolicy string

const (
	VerifierIndependencePolicyAny              VerifierIndependencePolicy = "any"
	VerifierIndependencePolicyDistinctModel    VerifierIndependencePolicy = "distinct_model"
	VerifierIndependencePolicyDistinctProvider VerifierIndependencePolicy = "distinct_provider"
)

func (p VerifierIndependencePolicy) Valid() bool {
	switch p {
	case VerifierIndependencePolicyAny, VerifierIndependencePolicyDistinctModel,
		VerifierIndependencePolicyDistinctProvider:
		return true
	}
	return false
}

// ComputeVerifierIndependence classifies effective verifier configuration.
// Empty verifier profile/model fields inherit the research values.
func ComputeVerifierIndependence(researchProfileID, researchModel, verifierProfileID, verifierModel string) VerifierIndependence {
	rp := strings.TrimSpace(researchProfileID)
	rm := strings.TrimSpace(researchModel)
	vp := strings.TrimSpace(verifierProfileID)
	vm := strings.TrimSpace(verifierModel)
	if vp == "" {
		vp = rp
	}
	if vm == "" {
		vm = rm
	}
	if vp != rp {
		return VerifierIndependenceDistinctProvider
	}
	if vm != rm {
		return VerifierIndependenceDistinctModel
	}
	return VerifierIndependenceSameModelSeparateCall
}

// Satisfies reports whether the computed independence satisfies policy.
func (v VerifierIndependence) Satisfies(policy VerifierIndependencePolicy) bool {
	if !v.Valid() || !policy.Valid() {
		return false
	}
	switch policy {
	case VerifierIndependencePolicyAny:
		return true
	case VerifierIndependencePolicyDistinctModel:
		return v == VerifierIndependenceDistinctModel || v == VerifierIndependenceDistinctProvider
	case VerifierIndependencePolicyDistinctProvider:
		return v == VerifierIndependenceDistinctProvider
	}
	return false
}

// AutoWarningCode is the closed enum of structured warning codes.
type AutoWarningCode string

const (
	AutoWarningSkippedUnallowlisted        AutoWarningCode = "skipped_unallowlisted"
	AutoWarningSkippedUnsupportedMediaType AutoWarningCode = "skipped_unsupported_media_type"
	AutoWarningSkippedExploitReference     AutoWarningCode = "skipped_exploit_reference"
	AutoWarningBlocked                     AutoWarningCode = "blocked"
	AutoWarningTooLarge                    AutoWarningCode = "too_large"
	AutoWarningTooManyRedirects            AutoWarningCode = "too_many_redirects"
	AutoWarningTimeout                     AutoWarningCode = "timeout"
	AutoWarningRateLimited                 AutoWarningCode = "rate_limited"
	AutoWarningHTTPStatus                  AutoWarningCode = "http_status"
	AutoWarningSourceDisabled              AutoWarningCode = "source_disabled"
	AutoWarningSourceUnavailable           AutoWarningCode = "source_unavailable"
	AutoWarningSourceQuotaDeferred         AutoWarningCode = "source_quota_deferred"
	AutoWarningStaleCacheFallback          AutoWarningCode = "stale_cache_fallback"
	AutoWarningTruncated                   AutoWarningCode = "truncated"
	AutoWarningPaginationTruncated         AutoWarningCode = "pagination_truncated"
)

var autoWarningCodes = map[AutoWarningCode]bool{
	AutoWarningSkippedUnallowlisted:        true,
	AutoWarningSkippedUnsupportedMediaType: true,
	AutoWarningSkippedExploitReference:     true,
	AutoWarningBlocked:                     true,
	AutoWarningTooLarge:                    true,
	AutoWarningTooManyRedirects:            true,
	AutoWarningTimeout:                     true,
	AutoWarningRateLimited:                 true,
	AutoWarningHTTPStatus:                  true,
	AutoWarningSourceDisabled:              true,
	AutoWarningSourceUnavailable:           true,
	AutoWarningSourceQuotaDeferred:         true,
	AutoWarningStaleCacheFallback:          true,
	AutoWarningTruncated:                   true,
	AutoWarningPaginationTruncated:         true,
}

func (c AutoWarningCode) Valid() bool { return autoWarningCodes[c] }

// AutoWarning is a bounded structured warning. Detail is free-form bounded
// text and must only be persisted in evidence/research/verification rows.
type AutoWarning struct {
	Code      AutoWarningCode `json:"code"`
	SourceKey string          `json:"source_key,omitempty"`
	Detail    string          `json:"detail,omitempty"`
}

func (w AutoWarning) Validate() error {
	if !w.Code.Valid() {
		return fmt.Errorf("auto warning code %q is invalid", w.Code)
	}
	if w.SourceKey != "" {
		if len(w.SourceKey) > autoMaxSourceKeyLen || !autoSourceKeyRe.MatchString(w.SourceKey) {
			return fmt.Errorf("auto warning source_key %q is invalid", w.SourceKey)
		}
	}
	if err := validateDistillString("auto warning detail", w.Detail, autoWarningMaxDetailLen); err != nil {
		return err
	}
	return nil
}

// WarningCodes returns sorted unique closed-set warning codes for provenance,
// state and audit use; free-form warning details never leave row storage.
func WarningCodes(ws []AutoWarning) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, w := range ws {
		if !w.Code.Valid() {
			continue
		}
		code := string(w.Code)
		if seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// VerifiedPromotion is the shared promotion contract between cveauto and D1
// promotion implementations.
type VerifiedPromotion struct {
	CVEID                string     `json:"cve_id"`
	DocID                string     `json:"doc_id"`
	DocVersion           int        `json:"doc_version"`
	DocContentHash       string     `json:"doc_content_hash"`
	EvidenceManifestHash string     `json:"evidence_manifest_hash"`
	VerificationID       string     `json:"verification_id"`
	VerifiedBy           VerifiedBy `json:"verified_by"`
	ProvenanceJSON       string     `json:"provenance_json"`
	Note                 string     `json:"-"`
	Now                  time.Time  `json:"now"`
}

// AutoVerifyStage is the fair-scheduler state machine stage.
type AutoVerifyStage string

const (
	AutoVerifyStageIdle               AutoVerifyStage = "idle"
	AutoVerifyStageResearchQueued     AutoVerifyStage = "research_queued"
	AutoVerifyStageResearchRunning    AutoVerifyStage = "research_running"
	AutoVerifyStageResearchFailed     AutoVerifyStage = "research_failed"
	AutoVerifyStageResearchReady      AutoVerifyStage = "research_ready"
	AutoVerifyStageVerifyQueued       AutoVerifyStage = "verify_queued"
	AutoVerifyStageVerifyRunning      AutoVerifyStage = "verify_running"
	AutoVerifyStagePromotionPending   AutoVerifyStage = "promotion_pending"
	AutoVerifyStageVerificationPassed AutoVerifyStage = "verification_passed"
	AutoVerifyStageVerifiedAI         AutoVerifyStage = "verified_ai"
	AutoVerifyStageRejected           AutoVerifyStage = "rejected"
	AutoVerifyStageInconclusive       AutoVerifyStage = "inconclusive"
	AutoVerifyStageNeedsReview        AutoVerifyStage = "needs_review"
	AutoVerifyStageBlocked            AutoVerifyStage = "blocked"
	AutoVerifyStageStale              AutoVerifyStage = "stale"
)

var autoVerifyStages = map[AutoVerifyStage]bool{
	AutoVerifyStageIdle:               true,
	AutoVerifyStageResearchQueued:     true,
	AutoVerifyStageResearchRunning:    true,
	AutoVerifyStageResearchFailed:     true,
	AutoVerifyStageResearchReady:      true,
	AutoVerifyStageVerifyQueued:       true,
	AutoVerifyStageVerifyRunning:      true,
	AutoVerifyStagePromotionPending:   true,
	AutoVerifyStageVerificationPassed: true,
	AutoVerifyStageVerifiedAI:         true,
	AutoVerifyStageRejected:           true,
	AutoVerifyStageInconclusive:       true,
	AutoVerifyStageNeedsReview:        true,
	AutoVerifyStageBlocked:            true,
	AutoVerifyStageStale:              true,
}

func (s AutoVerifyStage) Valid() bool { return autoVerifyStages[s] }

// VerificationVerdict is the verifier model verdict after server validation.
type VerificationVerdict string

const (
	VerificationVerdictVerified     VerificationVerdict = "verified"
	VerificationVerdictRejected     VerificationVerdict = "rejected"
	VerificationVerdictInconclusive VerificationVerdict = "inconclusive"
	VerificationVerdictError        VerificationVerdict = "error"
)

func (v VerificationVerdict) Valid() bool {
	switch v {
	case VerificationVerdictVerified, VerificationVerdictRejected,
		VerificationVerdictInconclusive, VerificationVerdictError:
		return true
	}
	return false
}

// ResearchRunStatus is the research run lifecycle status.
type ResearchRunStatus string

const (
	ResearchRunQueued      ResearchRunStatus = "queued"
	ResearchRunRunning     ResearchRunStatus = "running"
	ResearchRunCompleted   ResearchRunStatus = "completed"
	ResearchRunFailed      ResearchRunStatus = "failed"
	ResearchRunNeedsReview ResearchRunStatus = "needs_review"
)

func (s ResearchRunStatus) Valid() bool {
	switch s {
	case ResearchRunQueued, ResearchRunRunning, ResearchRunCompleted,
		ResearchRunFailed, ResearchRunNeedsReview:
		return true
	}
	return false
}

// AutoVerifySettings is the singleton cve_auto_verify_settings row.
type AutoVerifySettings struct {
	ID                           int                        `json:"id"`
	Enabled                      bool                       `json:"enabled"`
	AutoPromote                  bool                       `json:"auto_promote"`
	ResearchProviderProfileID    string                     `json:"research_provider_profile_id"`
	ResearchModel                string                     `json:"research_model"`
	VerifierProviderProfileID    string                     `json:"verifier_provider_profile_id"`
	VerifierModel                string                     `json:"verifier_model"`
	ResearchPromptVersion        string                     `json:"research_prompt_version"`
	VerifyPromptVersion          string                     `json:"verify_prompt_version"`
	MaxOutputTokens              int                        `json:"max_output_tokens"`
	TokenBudgetPerRun            int                        `json:"token_budget_per_run"`
	MaxBacklog                   int                        `json:"max_backlog"`
	BatchSize                    int                        `json:"batch_size"`
	MaxAttempts                  int                        `json:"max_attempts"`
	MinVerifierConfidence        float64                    `json:"min_verifier_confidence"`
	MinVerifierScore             float64                    `json:"min_verifier_score"`
	MaxUnsupportedClaims         int                        `json:"max_unsupported_claims"`
	MaxContradictions            int                        `json:"max_contradictions"`
	VerifierIndependenceRequired VerifierIndependencePolicy `json:"verifier_independence_required"`
	EvidenceTTLHours             int                        `json:"evidence_ttl_hours"`
	Paused                       bool                       `json:"paused"`
	LastRunAt                    time.Time                  `json:"last_run_at"`
	UpdatedAt                    time.Time                  `json:"updated_at"`
	UpdatedBy                    string                     `json:"updated_by"`
}

// DefaultAutoVerifySettings returns the documented decided defaults:
// enabled=0, auto_promote=1, verifier_independence_required=any.
func DefaultAutoVerifySettings() AutoVerifySettings {
	return AutoVerifySettings{
		ID:                           1,
		Enabled:                      false,
		AutoPromote:                  true,
		ResearchPromptVersion:        AutoVerifyResearchPromptVersion,
		VerifyPromptVersion:          AutoVerifyVerifyPromptVersion,
		MaxOutputTokens:              AutoVerifyDefaultMaxOutputTokens,
		TokenBudgetPerRun:            AutoVerifyDefaultTokenBudget,
		MaxBacklog:                   AutoVerifyDefaultMaxBacklog,
		BatchSize:                    AutoVerifyDefaultBatchSize,
		MaxAttempts:                  AutoVerifyDefaultMaxAttempts,
		MinVerifierConfidence:        AutoVerifyDefaultMinConfidence,
		MinVerifierScore:             AutoVerifyDefaultMinScore,
		MaxUnsupportedClaims:         AutoVerifyDefaultMaxUnsupported,
		MaxContradictions:            AutoVerifyDefaultMaxContradictions,
		VerifierIndependenceRequired: VerifierIndependencePolicyAny,
		EvidenceTTLHours:             AutoVerifyDefaultEvidenceTTLHours,
	}
}

// NormalizeAutoVerifySettings fills documented defaults for fields whose zero
// value is not a valid setting. Explicit zero thresholds, zero token budget
// and false booleans are preserved.
func NormalizeAutoVerifySettings(s AutoVerifySettings) AutoVerifySettings {
	def := DefaultAutoVerifySettings()
	if s.ID == 0 {
		s.ID = 1
	}
	if strings.TrimSpace(s.ResearchPromptVersion) == "" {
		s.ResearchPromptVersion = def.ResearchPromptVersion
	}
	if strings.TrimSpace(s.VerifyPromptVersion) == "" {
		s.VerifyPromptVersion = def.VerifyPromptVersion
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
	if strings.TrimSpace(string(s.VerifierIndependenceRequired)) == "" {
		s.VerifierIndependenceRequired = def.VerifierIndependenceRequired
	}
	if s.EvidenceTTLHours == 0 {
		s.EvidenceTTLHours = def.EvidenceTTLHours
	}
	return s
}

func (s AutoVerifySettings) Validate() error {
	if s.ID != 0 && s.ID != 1 {
		return fmt.Errorf("auto verify settings id must be 0 or 1")
	}
	for _, f := range []struct {
		name string
		val  string
		max  int
	}{
		{"auto verify settings research_provider_profile_id", s.ResearchProviderProfileID, distillMaxModelLen},
		{"auto verify settings research_model", s.ResearchModel, distillMaxModelLen},
		{"auto verify settings verifier_provider_profile_id", s.VerifierProviderProfileID, distillMaxModelLen},
		{"auto verify settings verifier_model", s.VerifierModel, distillMaxModelLen},
		{"auto verify settings research_prompt_version", s.ResearchPromptVersion, autoMaxPromptVersionLen},
		{"auto verify settings verify_prompt_version", s.VerifyPromptVersion, autoMaxPromptVersionLen},
		{"auto verify settings updated_by", s.UpdatedBy, distillMaxModelLen},
	} {
		if err := validateDistillString(f.name, f.val, f.max); err != nil {
			return err
		}
	}
	if s.ResearchPromptVersion != AutoVerifyResearchPromptVersion {
		return fmt.Errorf("auto verify settings research_prompt_version %q is not supported", s.ResearchPromptVersion)
	}
	if s.VerifyPromptVersion != AutoVerifyVerifyPromptVersion {
		return fmt.Errorf("auto verify settings verify_prompt_version %q is not supported", s.VerifyPromptVersion)
	}
	if s.MaxOutputTokens < DistillMinOutputTokens || s.MaxOutputTokens > DistillMaxOutputTokens {
		return fmt.Errorf("auto verify settings max_output_tokens must be between %d and %d", DistillMinOutputTokens, DistillMaxOutputTokens)
	}
	if s.TokenBudgetPerRun < 0 {
		return fmt.Errorf("auto verify settings token_budget_per_run must be non-negative")
	}
	if s.MaxBacklog < 1 || s.MaxBacklog > 500 {
		return fmt.Errorf("auto verify settings max_backlog must be between 1 and 500")
	}
	if s.BatchSize < 1 || s.BatchSize > 50 {
		return fmt.Errorf("auto verify settings batch_size must be between 1 and 50")
	}
	if s.MaxAttempts < 1 || s.MaxAttempts > 5 {
		return fmt.Errorf("auto verify settings max_attempts must be between 1 and 5")
	}
	if math.IsNaN(s.MinVerifierConfidence) || math.IsInf(s.MinVerifierConfidence, 0) ||
		s.MinVerifierConfidence < 0 || s.MinVerifierConfidence > 1 {
		return fmt.Errorf("auto verify settings min_verifier_confidence must be between 0 and 1")
	}
	if math.IsNaN(s.MinVerifierScore) || math.IsInf(s.MinVerifierScore, 0) ||
		s.MinVerifierScore < 0 || s.MinVerifierScore > 1 {
		return fmt.Errorf("auto verify settings min_verifier_score must be between 0 and 1")
	}
	if s.MaxUnsupportedClaims < 0 || s.MaxUnsupportedClaims > 20 {
		return fmt.Errorf("auto verify settings max_unsupported_claims must be between 0 and 20")
	}
	if s.MaxContradictions < 0 || s.MaxContradictions > 20 {
		return fmt.Errorf("auto verify settings max_contradictions must be between 0 and 20")
	}
	if !s.VerifierIndependenceRequired.Valid() {
		return fmt.Errorf("auto verify settings verifier_independence_required %q is invalid", s.VerifierIndependenceRequired)
	}
	if s.EvidenceTTLHours < 1 || s.EvidenceTTLHours > 720 {
		return fmt.Errorf("auto verify settings evidence_ttl_hours must be between 1 and 720")
	}
	if s.Enabled {
		if strings.TrimSpace(s.ResearchProviderProfileID) == "" {
			return fmt.Errorf("auto verify settings research_provider_profile_id is required when enabled")
		}
		if strings.TrimSpace(s.ResearchModel) == "" {
			return fmt.Errorf("auto verify settings research_model is required when enabled")
		}
		ind := ComputeVerifierIndependence(s.ResearchProviderProfileID, s.ResearchModel,
			s.VerifierProviderProfileID, s.VerifierModel)
		if !ind.Satisfies(s.VerifierIndependenceRequired) {
			return fmt.Errorf("auto verify settings verifier independence policy %q is not satisfied (computed %q)", s.VerifierIndependenceRequired, ind)
		}
	}
	return nil
}

// AutoEvidence is metadata for one sanitized fetched evidence artifact.
type AutoEvidence struct {
	ID             string    `json:"id"`
	CVEID          string    `json:"cve_id"`
	SourceKey      string    `json:"source_key"`
	URL            string    `json:"url"`
	URLHash        string    `json:"url_hash"`
	Title          string    `json:"title"`
	MediaType      string    `json:"media_type"`
	ArtifactID     string    `json:"artifact_id"`
	RawSHA256      string    `json:"raw_sha256"`
	TextSHA256     string    `json:"text_sha256"`
	TextBytes      int       `json:"text_bytes"`
	Truncated      bool      `json:"truncated"`
	Stale          bool      `json:"stale"`
	HTTPStatus     int       `json:"http_status"`
	LicenseNote    string    `json:"license_note"`
	WarningsJSON   string    `json:"warnings_json"`
	ProvenanceJSON string    `json:"provenance_json"`
	FetchedAt      time.Time `json:"fetched_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func validateAutoID(field, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if err := validateDistillIDText(field, id); err != nil {
		return err
	}
	return nil
}

func validateRequiredAutoSHA256(field, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !distillSHA256Re.MatchString(v) {
		return fmt.Errorf("%s must be 64 lowercase hex characters", field)
	}
	return nil
}

func validateAutoUTC(field string, t time.Time) error {
	if t.IsZero() {
		return nil
	}
	if _, offset := t.Zone(); offset != 0 {
		return fmt.Errorf("%s must be UTC", field)
	}
	return nil
}

func validateAutoURL(field, raw string) error {
	if err := validateDistillString(field, raw, autoEvidenceMaxURLLen); err != nil {
		return err
	}
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%s is invalid", field)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return fmt.Errorf("%s is invalid", field)
	}
	return nil
}

func (e AutoEvidence) Validate() error {
	if err := validateAutoID("auto evidence id", e.ID); err != nil {
		return err
	}
	if !distillCVERe.MatchString(e.CVEID) {
		return fmt.Errorf("auto evidence cve_id %q must match CVE-YYYY-NNNN", e.CVEID)
	}
	if e.SourceKey == "" || len(e.SourceKey) > autoMaxSourceKeyLen || !autoSourceKeyRe.MatchString(e.SourceKey) {
		return fmt.Errorf("auto evidence source_key %q is invalid", e.SourceKey)
	}
	if err := validateAutoURL("auto evidence url", e.URL); err != nil {
		return err
	}
	if err := validateRequiredAutoSHA256("auto evidence url_hash", e.URLHash); err != nil {
		return err
	}
	if err := validateDistillString("auto evidence title", e.Title, distillMaxTitleLen); err != nil {
		return err
	}
	if err := validateDistillString("auto evidence media_type", e.MediaType, autoMediaTypeMaxLen); err != nil {
		return err
	}
	if err := validateAutoID("auto evidence artifact_id", e.ArtifactID); err != nil {
		return err
	}
	if err := validateRequiredAutoSHA256("auto evidence raw_sha256", e.RawSHA256); err != nil {
		return err
	}
	if err := validateRequiredAutoSHA256("auto evidence text_sha256", e.TextSHA256); err != nil {
		return err
	}
	if e.TextBytes < 0 {
		return fmt.Errorf("auto evidence text_bytes must be non-negative")
	}
	if e.HTTPStatus < 0 || e.HTTPStatus > 999 {
		return fmt.Errorf("auto evidence http_status must be between 0 and 999")
	}
	if err := validateDistillString("auto evidence license_note", e.LicenseNote, distillMaxLicenseLen); err != nil {
		return err
	}
	if err := validateAutoWarningsJSON("auto evidence warnings_json", e.WarningsJSON); err != nil {
		return err
	}
	if err := validateAutoJSONObject("auto evidence provenance_json", e.ProvenanceJSON, distillMaxJSON); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		val  time.Time
	}{
		{"auto evidence fetched_at", e.FetchedAt},
		{"auto evidence expires_at", e.ExpiresAt},
		{"auto evidence created_at", e.CreatedAt},
		{"auto evidence updated_at", e.UpdatedAt},
	} {
		if err := validateAutoUTC(f.name, f.val); err != nil {
			return err
		}
	}
	if !e.FetchedAt.IsZero() && !e.ExpiresAt.IsZero() && e.ExpiresAt.Before(e.FetchedAt) {
		return fmt.Errorf("auto evidence expires_at must not precede fetched_at")
	}
	if !e.CreatedAt.IsZero() && !e.UpdatedAt.IsZero() && e.UpdatedAt.Before(e.CreatedAt) {
		return fmt.Errorf("auto evidence updated_at must not precede created_at")
	}
	return nil
}

// ResearchRun records one research invocation and its claim/evidence ledger.
type ResearchRun struct {
	ID                        string            `json:"id"`
	BatchID                   string            `json:"batch_id"`
	CVEID                     string            `json:"cve_id"`
	Trigger                   DistillTrigger    `json:"trigger"`
	Status                    ResearchRunStatus `json:"status"`
	RequestedBy               string            `json:"requested_by"`
	ResearchProviderProfileID string            `json:"research_provider_profile_id"`
	ResearchModel             string            `json:"research_model"`
	ResearchPromptVersion     string            `json:"research_prompt_version"`
	ResearchSchemaVersion     string            `json:"research_schema_version"`
	PromptSHA256              string            `json:"prompt_sha256"`
	SkillHashesJSON           string            `json:"skill_hashes_json"`
	EvidenceManifestHash      string            `json:"evidence_manifest_hash"`
	EvidenceIDsJSON           string            `json:"evidence_ids_json"`
	DocID                     string            `json:"doc_id"`
	DocVersion                int               `json:"doc_version"`
	DocContentHash            string            `json:"doc_content_hash"`
	ClaimsJSON                string            `json:"claims_json"`
	WarningsJSON              string            `json:"warnings_json"`
	UsageRecordIDsJSON        string            `json:"usage_record_ids_json"`
	TokensInput               int64             `json:"tokens_input"`
	TokensOutput              int64             `json:"tokens_output"`
	Attempts                  int               `json:"attempts"`
	Error                     string            `json:"error"`
	StartedAt                 time.Time         `json:"started_at"`
	CompletedAt               time.Time         `json:"completed_at"`
	CreatedAt                 time.Time         `json:"created_at"`
	UpdatedAt                 time.Time         `json:"updated_at"`
}

func (r ResearchRun) Validate() error {
	if err := validateDistillPrefixedID("research run id", "cres_", r.ID); err != nil {
		return err
	}
	if r.BatchID != "" {
		if err := validateDistillIDText("research run batch_id", r.BatchID); err != nil {
			return err
		}
	}
	if !distillCVERe.MatchString(r.CVEID) {
		return fmt.Errorf("research run cve_id %q must match CVE-YYYY-NNNN", r.CVEID)
	}
	if !r.Trigger.Valid() {
		return fmt.Errorf("research run trigger %q is invalid", r.Trigger)
	}
	if !r.Status.Valid() {
		return fmt.Errorf("research run status %q is invalid", r.Status)
	}
	for _, f := range []struct {
		name string
		val  string
		max  int
	}{
		{"research run requested_by", r.RequestedBy, distillMaxModelLen},
		{"research run research_provider_profile_id", r.ResearchProviderProfileID, distillMaxModelLen},
		{"research run research_model", r.ResearchModel, distillMaxModelLen},
		{"research run research_prompt_version", r.ResearchPromptVersion, autoMaxPromptVersionLen},
		{"research run research_schema_version", r.ResearchSchemaVersion, autoMaxPromptVersionLen},
		{"research run error", r.Error, distillMaxErrorLen},
	} {
		if err := validateDistillString(f.name, f.val, f.max); err != nil {
			return err
		}
	}
	if err := validateOptionalSHA256("research run prompt_sha256", r.PromptSHA256); err != nil {
		return err
	}
	if err := validateAutoSkillHashesJSON("research run skill_hashes_json", r.SkillHashesJSON); err != nil {
		return err
	}
	if err := validateOptionalSHA256("research run evidence_manifest_hash", r.EvidenceManifestHash); err != nil {
		return err
	}
	if err := validateAutoStringArrayJSON("research run evidence_ids_json", r.EvidenceIDsJSON, autoRunMaxEvidenceIDs, 128); err != nil {
		return err
	}
	if r.DocID != "" {
		if err := validateDistillPrefixedID("research run doc_id", "kdoc_", r.DocID); err != nil {
			return err
		}
	}
	if r.DocVersion < 0 {
		return fmt.Errorf("research run doc_version must be non-negative")
	}
	if err := validateOptionalSHA256("research run doc_content_hash", r.DocContentHash); err != nil {
		return err
	}
	if err := validateAutoClaimsJSON("research run claims_json", r.ClaimsJSON); err != nil {
		return err
	}
	if err := validateAutoWarningsJSON("research run warnings_json", r.WarningsJSON); err != nil {
		return err
	}
	if err := validateAutoUsageIDsJSON("research run usage_record_ids_json", r.UsageRecordIDsJSON); err != nil {
		return err
	}
	if r.TokensInput < 0 {
		return fmt.Errorf("research run tokens_input must be non-negative")
	}
	if r.TokensOutput < 0 {
		return fmt.Errorf("research run tokens_output must be non-negative")
	}
	if r.Attempts < 0 {
		return fmt.Errorf("research run attempts must be non-negative")
	}
	if err := validateAutoTimeOrder(r.CreatedAt, r.StartedAt, "research run started_at"); err != nil {
		return err
	}
	if err := validateAutoTimeOrder(r.CreatedAt, r.CompletedAt, "research run completed_at"); err != nil {
		return err
	}
	if err := validateAutoTimeOrder(r.CreatedAt, r.UpdatedAt, "research run updated_at"); err != nil {
		return err
	}
	return nil
}

// Verification is an immutable verifier/gate record; its ID is also the verify
// job correlation ID.
type Verification struct {
	ID                        string               `json:"id"`
	CVEID                     string               `json:"cve_id"`
	ResearchRunID             string               `json:"research_run_id"`
	DocID                     string               `json:"doc_id"`
	DocVersion                int                  `json:"doc_version"`
	DocContentHash            string               `json:"doc_content_hash"`
	EvidenceManifestHash      string               `json:"evidence_manifest_hash"`
	VerifierProviderProfileID string               `json:"verifier_provider_profile_id"`
	VerifierModel             string               `json:"verifier_model"`
	VerifierPromptVersion     string               `json:"verifier_prompt_version"`
	VerifierSchemaVersion     string               `json:"verifier_schema_version"`
	PromptSHA256              string               `json:"prompt_sha256"`
	SkillHashesJSON           string               `json:"skill_hashes_json"`
	Independence              VerifierIndependence `json:"independence"`
	Verdict                   VerificationVerdict  `json:"verdict"`
	GatePassed                bool                 `json:"gate_passed"`
	GatePolicyVersion         string               `json:"gate_policy_version"`
	GateConfigHash            string               `json:"gate_config_hash"`
	GateReasonsJSON           string               `json:"gate_reasons_json"`
	VerifierConfidence        float64              `json:"verifier_confidence"`
	VerifierScore             float64              `json:"verifier_score"`
	ClaimsTotal               int                  `json:"claims_total"`
	ClaimsSupported           int                  `json:"claims_supported"`
	ClaimsUnsupported         int                  `json:"claims_unsupported"`
	ClaimsContradicted        int                  `json:"claims_contradicted"`
	ClaimsUnclear             int                  `json:"claims_unclear"`
	VerdictJSON               string               `json:"verdict_json"`
	Promoted                  bool                 `json:"promoted"`
	PromotionError            string               `json:"promotion_error"`
	PromotedAt                time.Time            `json:"promoted_at"`
	UsageRecordIDsJSON        string               `json:"usage_record_ids_json"`
	TokensInput               int64                `json:"tokens_input"`
	TokensOutput              int64                `json:"tokens_output"`
	Attempts                  int                  `json:"attempts"`
	WarningsJSON              string               `json:"warnings_json"`
	Error                     string               `json:"error"`
	CreatedAt                 time.Time            `json:"created_at"`
	UpdatedAt                 time.Time            `json:"updated_at"`
	CompletedAt               time.Time            `json:"completed_at"`
}

func (v Verification) Validate() error {
	if err := validateDistillPrefixedID("verification id", "ver_", v.ID); err != nil {
		return err
	}
	if !distillCVERe.MatchString(v.CVEID) {
		return fmt.Errorf("verification cve_id %q must match CVE-YYYY-NNNN", v.CVEID)
	}
	if v.ResearchRunID != "" {
		if err := validateDistillPrefixedID("verification research_run_id", "cres_", v.ResearchRunID); err != nil {
			return err
		}
	}
	if strings.TrimSpace(v.DocID) == "" {
		return fmt.Errorf("verification doc_id is required")
	}
	if err := validateDistillPrefixedID("verification doc_id", "kdoc_", v.DocID); err != nil {
		return err
	}
	if v.DocVersion < 1 {
		return fmt.Errorf("verification doc_version must be >= 1")
	}
	if err := validateRequiredAutoSHA256("verification doc_content_hash", v.DocContentHash); err != nil {
		return err
	}
	if err := validateRequiredAutoSHA256("verification evidence_manifest_hash", v.EvidenceManifestHash); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		val  string
		max  int
	}{
		{"verification verifier_provider_profile_id", v.VerifierProviderProfileID, distillMaxModelLen},
		{"verification verifier_model", v.VerifierModel, distillMaxModelLen},
		{"verification verifier_prompt_version", v.VerifierPromptVersion, autoMaxPromptVersionLen},
		{"verification verifier_schema_version", v.VerifierSchemaVersion, autoMaxPromptVersionLen},
		{"verification gate_policy_version", v.GatePolicyVersion, autoMaxPromptVersionLen},
		{"verification promotion_error", v.PromotionError, distillMaxErrorLen},
		{"verification error", v.Error, distillMaxErrorLen},
	} {
		if err := validateDistillString(f.name, f.val, f.max); err != nil {
			return err
		}
	}
	if err := validateOptionalSHA256("verification prompt_sha256", v.PromptSHA256); err != nil {
		return err
	}
	if err := validateAutoSkillHashesJSON("verification skill_hashes_json", v.SkillHashesJSON); err != nil {
		return err
	}
	if v.Independence != "" && !v.Independence.Valid() {
		return fmt.Errorf("verification independence %q is invalid", v.Independence)
	}
	if !v.Verdict.Valid() {
		return fmt.Errorf("verification verdict %q is invalid", v.Verdict)
	}
	if err := validateOptionalSHA256("verification gate_config_hash", v.GateConfigHash); err != nil {
		return err
	}
	if err := validateAutoGateReasonsJSON("verification gate_reasons_json", v.GateReasonsJSON); err != nil {
		return err
	}
	if err := validateAutoJSONObject("verification verdict_json", v.VerdictJSON, distillMaxJSON); err != nil {
		return err
	}
	if math.IsNaN(v.VerifierConfidence) || math.IsInf(v.VerifierConfidence, 0) ||
		v.VerifierConfidence < 0 || v.VerifierConfidence > 1 {
		return fmt.Errorf("verification verifier_confidence must be between 0 and 1")
	}
	if math.IsNaN(v.VerifierScore) || math.IsInf(v.VerifierScore, 0) ||
		v.VerifierScore < 0 || v.VerifierScore > 1 {
		return fmt.Errorf("verification verifier_score must be between 0 and 1")
	}
	if v.ClaimsTotal < 0 {
		return fmt.Errorf("verification claims_total must be non-negative")
	}
	if v.ClaimsSupported < 0 {
		return fmt.Errorf("verification claims_supported must be non-negative")
	}
	if v.ClaimsUnsupported < 0 {
		return fmt.Errorf("verification claims_unsupported must be non-negative")
	}
	if v.ClaimsContradicted < 0 {
		return fmt.Errorf("verification claims_contradicted must be non-negative")
	}
	if v.ClaimsUnclear < 0 {
		return fmt.Errorf("verification claims_unclear must be non-negative")
	}
	if v.ClaimsSupported+v.ClaimsUnsupported+v.ClaimsContradicted+v.ClaimsUnclear != v.ClaimsTotal {
		return fmt.Errorf("verification claims counts must sum to claims_total")
	}
	if err := validateAutoUsageIDsJSON("verification usage_record_ids_json", v.UsageRecordIDsJSON); err != nil {
		return err
	}
	if v.TokensInput < 0 {
		return fmt.Errorf("verification tokens_input must be non-negative")
	}
	if v.TokensOutput < 0 {
		return fmt.Errorf("verification tokens_output must be non-negative")
	}
	if v.Attempts < 0 {
		return fmt.Errorf("verification attempts must be non-negative")
	}
	if err := validateAutoWarningsJSON("verification warnings_json", v.WarningsJSON); err != nil {
		return err
	}
	if err := validateAutoTimeOrder(v.CreatedAt, v.PromotedAt, "verification promoted_at"); err != nil {
		return err
	}
	if err := validateAutoTimeOrder(v.CreatedAt, v.CompletedAt, "verification completed_at"); err != nil {
		return err
	}
	if err := validateAutoTimeOrder(v.CreatedAt, v.UpdatedAt, "verification updated_at"); err != nil {
		return err
	}
	return nil
}

// AutoVerifyState is the per-CVE fair-scheduler state. WarningCodesJSON holds
// only sorted unique closed-set codes and WarningCount a warning item count;
// no free-form warning details are stored here.
type AutoVerifyState struct {
	CVEID                string          `json:"cve_id"`
	Stage                AutoVerifyStage `json:"stage"`
	Attempts             int             `json:"attempts"`
	NextRetryAt          time.Time       `json:"next_retry_at"`
	LastError            string          `json:"last_error"`
	LastResearchRunID    string          `json:"last_research_run_id"`
	LastVerificationID   string          `json:"last_verification_id"`
	DocID                string          `json:"doc_id"`
	DocVersion           int             `json:"doc_version"`
	DocContentHash       string          `json:"doc_content_hash"`
	EvidenceManifestHash string          `json:"evidence_manifest_hash"`
	WarningCodesJSON     string          `json:"warning_codes_json"`
	WarningCount         int             `json:"warning_count"`
	LastAttemptedAt      time.Time       `json:"last_attempted_at"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

func (s AutoVerifyState) Validate() error {
	if !distillCVERe.MatchString(s.CVEID) {
		return fmt.Errorf("auto verify state cve_id %q must match CVE-YYYY-NNNN", s.CVEID)
	}
	if !s.Stage.Valid() {
		return fmt.Errorf("auto verify state stage %q is invalid", s.Stage)
	}
	if s.Attempts < 0 {
		return fmt.Errorf("auto verify state attempts must be non-negative")
	}
	if err := validateDistillString("auto verify state last_error", s.LastError, distillMaxErrorLen); err != nil {
		return err
	}
	if s.LastResearchRunID != "" {
		if err := validateDistillPrefixedID("auto verify state last_research_run_id", "cres_", s.LastResearchRunID); err != nil {
			return err
		}
	}
	if s.LastVerificationID != "" {
		if err := validateDistillPrefixedID("auto verify state last_verification_id", "ver_", s.LastVerificationID); err != nil {
			return err
		}
	}
	if s.DocID != "" {
		if err := validateDistillPrefixedID("auto verify state doc_id", "kdoc_", s.DocID); err != nil {
			return err
		}
	}
	if s.DocVersion < 0 {
		return fmt.Errorf("auto verify state doc_version must be non-negative")
	}
	if err := validateOptionalSHA256("auto verify state doc_content_hash", s.DocContentHash); err != nil {
		return err
	}
	if err := validateOptionalSHA256("auto verify state evidence_manifest_hash", s.EvidenceManifestHash); err != nil {
		return err
	}
	codes, err := decodeAutoWarningCodes(s.WarningCodesJSON)
	if err != nil {
		return fmt.Errorf("auto verify state warning_codes_json: %w", err)
	}
	if s.WarningCount < 0 {
		return fmt.Errorf("auto verify state warning_count must be non-negative")
	}
	if len(codes) == 0 {
		if s.WarningCount != 0 {
			return fmt.Errorf("auto verify state warning_count must be 0 when warning_codes_json is empty")
		}
	} else if s.WarningCount < len(codes) {
		return fmt.Errorf("auto verify state warning_count must be >= %d for warning_codes_json", len(codes))
	}
	for _, f := range []struct {
		name string
		val  time.Time
	}{
		{"auto verify state next_retry_at", s.NextRetryAt},
		{"auto verify state last_attempted_at", s.LastAttemptedAt},
		{"auto verify state created_at", s.CreatedAt},
		{"auto verify state updated_at", s.UpdatedAt},
	} {
		if err := validateAutoUTC(f.name, f.val); err != nil {
			return err
		}
	}
	if err := validateAutoTimeOrder(s.CreatedAt, s.UpdatedAt, "auto verify state updated_at"); err != nil {
		return err
	}
	return nil
}

// AutoResearchCandidate is one fair-scheduled candidate action.
type AutoResearchCandidate struct {
	CVEID           string          `json:"cve_id"`
	Action          string          `json:"action"`
	Stage           AutoVerifyStage `json:"stage"`
	LastAttemptedAt time.Time       `json:"last_attempted_at"`
}

// AutoResearchCursor is the keyset cursor over (last_attempted_at, cve_id).
type AutoResearchCursor struct {
	LastAttemptedAt time.Time `json:"last_attempted_at"`
	CVEID           string    `json:"cve_id"`
	Valid           bool      `json:"valid"`
}

// AutoVerifyStatusCounts is the status summary exposed to API/tools.
type AutoVerifyStatusCounts struct {
	VerifiedAI       int           `json:"verified_ai"`
	VerifiedOperator int           `json:"verified_operator"`
	Derived          int           `json:"derived"`
	Rejected         int           `json:"rejected"`
	Inconclusive     int           `json:"inconclusive"`
	NeedsReview      int           `json:"needs_review"`
	Pending          int           `json:"pending"`
	PromotionPending int           `json:"promotion_pending"`
	Stale            int           `json:"stale"`
	QueueActive      int           `json:"queue_active"`
	LastResearchRun  *ResearchRun  `json:"last_research_run,omitempty"`
	LastVerification *Verification `json:"last_verification,omitempty"`
}

func validateAutoTimeOrder(created, other time.Time, field string) error {
	if !created.IsZero() && !other.IsZero() && other.Before(created) {
		return fmt.Errorf("%s must not precede created_at", field)
	}
	return nil
}

func validateAutoJSONObject(field, raw string, max int) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if !json.Valid([]byte(trimmed)) || trimmed[0] != '{' {
		return fmt.Errorf("%s must be a JSON object", field)
	}
	return nil
}

func validateAutoStringArrayJSON(field, raw string, maxItems, maxItemLen int) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > distillMaxJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, distillMaxJSON)
	}
	if trimmed[0] != '[' {
		return fmt.Errorf("%s must be a JSON array", field)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var values []string
	if err := dec.Decode(&values); err != nil {
		return fmt.Errorf("%s must be an array of strings", field)
	}
	if !jsonDecoderEOF(dec) {
		return fmt.Errorf("%s has trailing data", field)
	}
	if len(values) > maxItems {
		return fmt.Errorf("%s exceeds %d items", field, maxItems)
	}
	for i, v := range values {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s item %d is empty", field, i)
		}
		if err := validateDistillString(field+" item", v, maxItemLen); err != nil {
			return err
		}
	}
	return nil
}

func validateAutoSkillHashesJSON(field, raw string) error {
	return validateAutoStringArrayJSON(field, raw, autoSkillHashesMax, 128)
}

func validateAutoClaimsJSON(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > distillMaxJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, distillMaxJSON)
	}
	if trimmed[0] != '[' {
		return fmt.Errorf("%s must be a JSON array", field)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var items []json.RawMessage
	if err := dec.Decode(&items); err != nil {
		return fmt.Errorf("%s must be a JSON array", field)
	}
	if !jsonDecoderEOF(dec) {
		return fmt.Errorf("%s has trailing data", field)
	}
	if len(items) > autoRunMaxClaims {
		return fmt.Errorf("%s exceeds %d items", field, autoRunMaxClaims)
	}
	for i, item := range items {
		t := strings.TrimSpace(string(item))
		if t == "" || t[0] != '{' || !json.Valid([]byte(t)) {
			return fmt.Errorf("%s item %d must be a JSON object", field, i)
		}
	}
	return nil
}

func validateAutoGateReasonsJSON(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > distillMaxJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, distillMaxJSON)
	}
	if trimmed[0] != '[' {
		return fmt.Errorf("%s must be a JSON array", field)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var values []string
	if err := dec.Decode(&values); err != nil {
		return fmt.Errorf("%s must be an array of strings", field)
	}
	if !jsonDecoderEOF(dec) {
		return fmt.Errorf("%s has trailing data", field)
	}
	if len(values) > autoGateReasonsMax {
		return fmt.Errorf("%s exceeds %d items", field, autoGateReasonsMax)
	}
	for i, v := range values {
		if !autoGateReasonRe.MatchString(v) {
			return fmt.Errorf("%s item %d %q is invalid", field, i, v)
		}
	}
	return nil
}

func validateAutoUsageIDsJSON(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > distillMaxJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, distillMaxJSON)
	}
	if trimmed[0] != '[' {
		return fmt.Errorf("%s must be a JSON array", field)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var values []int64
	if err := dec.Decode(&values); err != nil {
		return fmt.Errorf("%s must be an array of integers", field)
	}
	if !jsonDecoderEOF(dec) {
		return fmt.Errorf("%s has trailing data", field)
	}
	if len(values) > autoUsageIDsMax {
		return fmt.Errorf("%s exceeds %d items", field, autoUsageIDsMax)
	}
	for i, v := range values {
		if v < 0 {
			return fmt.Errorf("%s item %d must be non-negative", field, i)
		}
	}
	return nil
}

func validateAutoWarningsJSON(field, raw string) error {
	ws, err := decodeAutoWarnings(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	for i, w := range ws {
		if err := w.Validate(); err != nil {
			return fmt.Errorf("%s item %d: %w", field, i, err)
		}
	}
	return nil
}

func decodeAutoWarnings(raw string) ([]AutoWarning, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []AutoWarning{}, nil
	}
	if len(trimmed) > autoWarningsMaxBytes {
		return nil, fmt.Errorf("exceeds %d bytes", autoWarningsMaxBytes)
	}
	if trimmed[0] != '[' {
		return nil, fmt.Errorf("must be a JSON array")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var out []AutoWarning
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("must be an array of structured warnings")
	}
	if !jsonDecoderEOF(dec) {
		return nil, fmt.Errorf("has trailing data")
	}
	if len(out) > 64 {
		return nil, fmt.Errorf("exceeds 64 items")
	}
	return out, nil
}

func decodeAutoWarningCodes(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}, nil
	}
	if len(trimmed) > 4096 {
		return nil, fmt.Errorf("exceeds 4096 bytes")
	}
	if trimmed[0] != '[' {
		return nil, fmt.Errorf("must be a JSON array")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var codes []string
	if err := dec.Decode(&codes); err != nil {
		return nil, fmt.Errorf("must be an array of warning code strings")
	}
	if !jsonDecoderEOF(dec) {
		return nil, fmt.Errorf("has trailing data")
	}
	prev := ""
	for i, code := range codes {
		if !AutoWarningCode(code).Valid() {
			return nil, fmt.Errorf("item %d code %q is invalid", i, code)
		}
		if i > 0 && code <= prev {
			return nil, fmt.Errorf("must be sorted and unique")
		}
		prev = code
	}
	if codes == nil {
		return []string{}, nil
	}
	return codes, nil
}

func jsonDecoderEOF(dec *json.Decoder) bool {
	var extra any
	err := dec.Decode(&extra)
	return err == io.EOF
}
