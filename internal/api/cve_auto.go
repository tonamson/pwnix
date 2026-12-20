package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/cveauto"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	autoVerifyAuditSettingsUpdated   = "cve_auto_verify_settings_updated"
	autoVerifyAuditResearchRequested = "cve_research_requested"
	autoVerifyAuditBatchRequested    = "cve_research_batch_requested"
	autoVerifyAuditPaused            = "cve_auto_verify_paused"
	autoVerifyAuditResumed           = "cve_auto_verify_resumed"

	autoVerifyActor          = "operator"
	autoVerifyPageDefault    = 20
	autoVerifyPageMax        = 50
	autoVerifyPageOffsetMax  = 10000
	autoVerifyBatchCap       = 50
	autoVerifyMaxIDLen       = 128
	autoVerifyMaxWarningList = 64
)

// AutoVerifyEnqueuer is the queue-facing subset of the engine used by the
// authenticated CVE auto-verification API. It never runs research or
// verification inline.
type AutoVerifyEnqueuer interface {
	EnqueueCVEResearch(ctx context.Context, cveID, trigger, runID string, force bool) (jobID string, created bool, err error)
	EnqueueCVEResearchBatch(ctx context.Context, cveIDs []string, trigger string, limit int, force bool) (batchID string, enqueued, skipped int, err error)
	EnqueueCVEVerify(ctx context.Context, cveID, trigger, verificationID string, binding *cveauto.VerificationBinding, force bool) (jobID string, created bool, err error)
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type autoVerifyStatusCounts struct {
	VerifiedAI       int `json:"verified_ai"`
	VerifiedOperator int `json:"verified_operator"`
	Derived          int `json:"derived"`
	Rejected         int `json:"rejected"`
	Inconclusive     int `json:"inconclusive"`
	NeedsReview      int `json:"needs_review"`
	Pending          int `json:"pending"`
	PromotionPending int `json:"promotion_pending"`
	Stale            int `json:"stale"`
	QueueActive      int `json:"queue_active"`
}

type autoResearchRunCounts struct {
	Queued      int `json:"queued"`
	Running     int `json:"running"`
	Completed   int `json:"completed"`
	Failed      int `json:"failed"`
	NeedsReview int `json:"needs_review"`
	Total       int `json:"total"`
}

type autoVerificationRunCounts struct {
	Total        int `json:"total"`
	Verified     int `json:"verified"`
	Rejected     int `json:"rejected"`
	Inconclusive int `json:"inconclusive"`
	Error        int `json:"error"`
	GatePassed   int `json:"gate_passed"`
	Promoted     int `json:"promoted"`
}

type autoVerifyRunCounts struct {
	Research    autoResearchRunCounts     `json:"research"`
	Verify      autoVerificationRunCounts `json:"verify"`
	Queued      int                       `json:"queued"`
	Running     int                       `json:"running"`
	Completed   int                       `json:"completed"`
	Failed      int                       `json:"failed"`
	NeedsReview int                       `json:"needs_review"`
	Total       int                       `json:"total"`
}

type autoWarningResponse struct {
	Code      string `json:"code"`
	SourceKey string `json:"source_key,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type verificationSummary struct {
	Kind                      string                `json:"kind"`
	ID                        string                `json:"id"`
	CVEID                     string                `json:"cve_id"`
	ResearchRunID             string                `json:"research_run_id,omitempty"`
	DocID                     string                `json:"doc_id"`
	DocVersion                int                   `json:"doc_version"`
	DocContentHash            string                `json:"doc_content_hash"`
	EvidenceManifestHash      string                `json:"evidence_manifest_hash"`
	VerifierProviderProfileID string                `json:"verifier_provider_profile_id"`
	VerifierModel             string                `json:"verifier_model"`
	VerifierPromptVersion     string                `json:"verifier_prompt_version"`
	VerifierSchemaVersion     string                `json:"verifier_schema_version"`
	PromptSHA256              string                `json:"prompt_sha256"`
	PromptHash                string                `json:"prompt_hash"`
	SkillHashes               []string              `json:"skill_hashes"`
	Independence              string                `json:"independence"`
	Verdict                   string                `json:"verdict"`
	GatePassed                bool                  `json:"gate_passed"`
	Promoted                  bool                  `json:"promoted"`
	GatePolicyVersion         string                `json:"gate_policy_version"`
	GateConfigHash            string                `json:"gate_config_hash"`
	ReasonCodes               []string              `json:"reason_codes"`
	VerifierConfidence        float64               `json:"verifier_confidence"`
	VerifierScore             float64               `json:"verifier_score"`
	Confidence                float64               `json:"confidence"`
	Score                     float64               `json:"score"`
	ClaimsTotal               int                   `json:"claims_total"`
	ClaimsSupported           int                   `json:"claims_supported"`
	ClaimsUnsupported         int                   `json:"claims_unsupported"`
	ClaimsContradicted        int                   `json:"claims_contradicted"`
	ClaimsUnclear             int                   `json:"claims_unclear"`
	UsageRecordIDs            []int64               `json:"usage_record_ids"`
	TokensInput               int64                 `json:"tokens_input"`
	TokensOutput              int64                 `json:"tokens_output"`
	Attempts                  int                   `json:"attempts"`
	Warnings                  []autoWarningResponse `json:"warnings"`
	WarningCodes              []string              `json:"warning_codes"`
	WarningCount              int                   `json:"warning_count"`
	Error                     string                `json:"error"`
	PromotionError            string                `json:"promotion_error,omitempty"`
	CreatedAt                 *time.Time            `json:"created_at"`
	UpdatedAt                 *time.Time            `json:"updated_at"`
	CompletedAt               *time.Time            `json:"completed_at"`
	PromotedAt                *time.Time            `json:"promoted_at,omitempty"`
}

type researchRunSummary struct {
	Kind                      string                `json:"kind"`
	ID                        string                `json:"id"`
	BatchID                   string                `json:"batch_id,omitempty"`
	CVEID                     string                `json:"cve_id"`
	Trigger                   string                `json:"trigger"`
	Status                    string                `json:"status"`
	RequestedBy               string                `json:"requested_by"`
	ResearchProviderProfileID string                `json:"research_provider_profile_id"`
	ResearchModel             string                `json:"research_model"`
	ResearchPromptVersion     string                `json:"research_prompt_version"`
	ResearchSchemaVersion     string                `json:"research_schema_version"`
	PromptSHA256              string                `json:"prompt_sha256"`
	SkillHashes               []string              `json:"skill_hashes"`
	EvidenceManifestHash      string                `json:"evidence_manifest_hash"`
	DocID                     string                `json:"doc_id"`
	DocVersion                int                   `json:"doc_version"`
	DocContentHash            string                `json:"doc_content_hash"`
	ClaimCount                int                   `json:"claim_count"`
	EvidenceCount             int                   `json:"evidence_count"`
	Warnings                  []autoWarningResponse `json:"warnings"`
	WarningCodes              []string              `json:"warning_codes"`
	WarningCount              int                   `json:"warning_count"`
	UsageRecordIDs            []int64               `json:"usage_record_ids"`
	TokensInput               int64                 `json:"tokens_input"`
	TokensOutput              int64                 `json:"tokens_output"`
	Attempts                  int                   `json:"attempts"`
	Error                     string                `json:"error"`
	StartedAt                 *time.Time            `json:"started_at,omitempty"`
	CompletedAt               *time.Time            `json:"completed_at,omitempty"`
	CreatedAt                 *time.Time            `json:"created_at"`
	UpdatedAt                 *time.Time            `json:"updated_at"`
}

type autoVerifySettingsResponse struct {
	Enabled                            bool                   `json:"enabled"`
	AutoPromote                        bool                   `json:"auto_promote"`
	ResearchProviderProfileID          string                 `json:"research_provider_profile_id"`
	ResearchProviderName               string                 `json:"research_provider_name"`
	ResearchModel                      string                 `json:"research_model"`
	ResearchModels                     []string               `json:"research_models"`
	VerifierProviderProfileID          string                 `json:"verifier_provider_profile_id"`
	VerifierProviderName               string                 `json:"verifier_provider_name"`
	VerifierModel                      string                 `json:"verifier_model"`
	VerifierModels                     []string               `json:"verifier_models"`
	ResearchPromptVersion              string                 `json:"research_prompt_version"`
	VerifyPromptVersion                string                 `json:"verify_prompt_version"`
	MaxOutputTokens                    int                    `json:"max_output_tokens"`
	TokenBudgetPerRun                  int                    `json:"token_budget_per_run"`
	MaxBacklog                         int                    `json:"max_backlog"`
	BatchSize                          int                    `json:"batch_size"`
	MaxAttempts                        int                    `json:"max_attempts"`
	MinVerifierConfidence              float64                `json:"min_verifier_confidence"`
	MinVerifierScore                   float64                `json:"min_verifier_score"`
	MaxUnsupportedClaims               int                    `json:"max_unsupported_claims"`
	MaxContradictions                  int                    `json:"max_contradictions"`
	VerifierIndependenceRequired       string                 `json:"verifier_independence_required"`
	EffectiveVerifierProviderProfileID string                 `json:"effective_verifier_provider_profile_id"`
	EffectiveVerifierModel             string                 `json:"effective_verifier_model"`
	EffectiveIndependence              string                 `json:"effective_independence"`
	EvidenceTTLHours                   int                    `json:"evidence_ttl_hours"`
	Paused                             bool                   `json:"paused"`
	LastRunAt                          *time.Time             `json:"last_run_at"`
	Status                             autoVerifyStatusCounts `json:"status"`
	VerifiedAI                         int                    `json:"verified_ai"`
	VerifiedOperator                   int                    `json:"verified_operator"`
	Derived                            int                    `json:"derived"`
	Rejected                           int                    `json:"rejected"`
	Inconclusive                       int                    `json:"inconclusive"`
	NeedsReview                        int                    `json:"needs_review"`
	Pending                            int                    `json:"pending"`
	PromotionPending                   int                    `json:"promotion_pending"`
	Stale                              int                    `json:"stale"`
	QueueActive                        int                    `json:"queue_active"`
	UpdatedAt                          time.Time              `json:"updated_at"`
	UpdatedBy                          string                 `json:"updated_by"`
}

type autoVerifyStatusResponse struct {
	Enabled          bool                   `json:"enabled"`
	Paused           bool                   `json:"paused"`
	Status           autoVerifyStatusCounts `json:"status"`
	VerifiedAI       int                    `json:"verified_ai"`
	VerifiedOperator int                    `json:"verified_operator"`
	Derived          int                    `json:"derived"`
	Rejected         int                    `json:"rejected"`
	Inconclusive     int                    `json:"inconclusive"`
	NeedsReview      int                    `json:"needs_review"`
	Pending          int                    `json:"pending"`
	PromotionPending int                    `json:"promotion_pending"`
	Stale            int                    `json:"stale"`
	QueueActive      int                    `json:"queue_active"`
	Runs             autoVerifyRunCounts    `json:"runs"`
	LastResearch     *researchRunSummary    `json:"last_research"`
	LastVerification *verificationSummary   `json:"last_verification"`
	LastRunAt        *time.Time             `json:"last_run_at"`
	UpdatedAt        time.Time              `json:"updated_at"`
	UpdatedBy        string                 `json:"updated_by"`
}

type autoVerifySettingsUpdateRequest struct {
	Enabled                      *bool    `json:"enabled"`
	AutoPromote                  *bool    `json:"auto_promote"`
	ResearchProviderProfileID    *string  `json:"research_provider_profile_id"`
	ResearchModel                *string  `json:"research_model"`
	VerifierProviderProfileID    *string  `json:"verifier_provider_profile_id"`
	VerifierModel                *string  `json:"verifier_model"`
	ResearchPromptVersion        *string  `json:"research_prompt_version"`
	VerifyPromptVersion          *string  `json:"verify_prompt_version"`
	MaxOutputTokens              *int     `json:"max_output_tokens"`
	TokenBudgetPerRun            *int     `json:"token_budget_per_run"`
	MaxBacklog                   *int     `json:"max_backlog"`
	BatchSize                    *int     `json:"batch_size"`
	MaxAttempts                  *int     `json:"max_attempts"`
	MinVerifierConfidence        *float64 `json:"min_verifier_confidence"`
	MinVerifierScore             *float64 `json:"min_verifier_score"`
	MaxUnsupportedClaims         *int     `json:"max_unsupported_claims"`
	MaxContradictions            *int     `json:"max_contradictions"`
	VerifierIndependenceRequired *string  `json:"verifier_independence_required"`
	EvidenceTTLHours             *int     `json:"evidence_ttl_hours"`
}

type autoVerifyResearchRequest struct {
	CVEID string `json:"cve_id"`
	Force bool   `json:"force"`
}

type autoVerifyResearchResponse struct {
	RunID  string `json:"run_id"`
	JobID  string `json:"job_id"`
	CVEID  string `json:"cve_id"`
	Status string `json:"status"`
}

type autoVerifyBatchRequest struct {
	CVEIDs []string `json:"cve_ids"`
	Limit  *int     `json:"limit"`
	Force  bool     `json:"force"`
}

type autoVerifyBatchResponse struct {
	BatchID  string   `json:"batch_id"`
	RunID    string   `json:"run_id,omitempty"`
	Enqueued int      `json:"enqueued"`
	Skipped  int      `json:"skipped"`
	CVEIDs   []string `json:"cve_ids"`
}

type autoVerifyControlResponse struct {
	Paused bool   `json:"paused"`
	Status string `json:"status"`
}

type autoVerifyRunsResponse struct {
	Kind   string `json:"kind"`
	Data   []any  `json:"data"`
	Total  int    `json:"total"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

type autoVerifyCVEStateResponse struct {
	CVEID                string     `json:"cve_id"`
	Stage                string     `json:"stage"`
	Attempts             int        `json:"attempts"`
	NextRetryAt          *time.Time `json:"next_retry_at,omitempty"`
	LastError            string     `json:"last_error,omitempty"`
	LastResearchRunID    string     `json:"last_research_run_id,omitempty"`
	LastVerificationID   string     `json:"last_verification_id,omitempty"`
	DocID                string     `json:"doc_id,omitempty"`
	DocVersion           int        `json:"doc_version"`
	DocContentHash       string     `json:"doc_content_hash,omitempty"`
	EvidenceManifestHash string     `json:"evidence_manifest_hash,omitempty"`
	WarningCodes         []string   `json:"warning_codes"`
	WarningCount         int        `json:"warning_count"`
	LastAttemptedAt      *time.Time `json:"last_attempted_at,omitempty"`
	CreatedAt            *time.Time `json:"created_at,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
}

type autoEvidenceResponse struct {
	ID           string                `json:"id"`
	CVEID        string                `json:"cve_id"`
	SourceKey    string                `json:"source_key"`
	URL          string                `json:"url"`
	Title        string                `json:"title"`
	MediaType    string                `json:"media_type,omitempty"`
	ArtifactID   string                `json:"artifact_id"`
	RawSHA256    string                `json:"raw_sha256"`
	TextSHA256   string                `json:"text_sha256"`
	TextBytes    int                   `json:"text_bytes"`
	Truncated    bool                  `json:"truncated"`
	Stale        bool                  `json:"stale"`
	HTTPStatus   int                   `json:"http_status,omitempty"`
	Warnings     []autoWarningResponse `json:"warnings"`
	WarningCodes []string              `json:"warning_codes"`
	FetchedAt    *time.Time            `json:"fetched_at,omitempty"`
	ExpiresAt    *time.Time            `json:"expires_at,omitempty"`
	UpdatedAt    *time.Time            `json:"updated_at,omitempty"`
}

type autoVerifyCVEResponse struct {
	CVEID              string                     `json:"cve_id"`
	State              autoVerifyCVEStateResponse `json:"state"`
	LatestResearch     *researchRunSummary        `json:"latest_research"`
	LatestVerification *verificationSummary       `json:"latest_verification"`
	Evidence           []autoEvidenceResponse     `json:"evidence"`
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func (s *Server) autoVerifyStore() *store.Store {
	if s == nil {
		return nil
	}
	if s.deps.Store != nil {
		return s.deps.Store
	}
	if s.deps.AutoVerify != nil {
		return s.deps.AutoVerify.Store
	}
	return nil
}

func (s *Server) requireAutoVerify(w http.ResponseWriter) bool {
	if s.deps.AutoVerify == nil || s.autoVerifyStore() == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
		return false
	}
	return true
}

func sanitizeAutoVerifyMessage(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeDistillMessage(err.Error())
}

func (s *Server) writeAutoVerifySettingsValidationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cveauto.ErrAutoVerifyUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
	case errors.Is(err, cveauto.ErrInvalidSettings), errors.Is(err, distill.ErrProviderNotFound), errors.Is(err, distill.ErrProviderInvalid):
		writeError(w, http.StatusBadRequest, "validation_failed", sanitizeAutoVerifyMessage(err))
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) writeAutoVerifyPreflightError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cveauto.ErrAutoVerifyUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
	case errors.Is(err, distill.ErrProviderNotFound), errors.Is(err, distill.ErrProviderInvalid):
		writeError(w, http.StatusConflict, "provider_invalid", "auto-verify provider profile or model is invalid")
	case errors.Is(err, cveauto.ErrInvalidSettings):
		writeError(w, http.StatusBadRequest, "validation_failed", sanitizeAutoVerifyMessage(err))
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) writeAutoVerifyEnqueueError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cveauto.ErrAutoVerifyUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
	case errors.Is(err, distill.ErrProviderNotFound), errors.Is(err, distill.ErrProviderInvalid):
		writeError(w, http.StatusConflict, "provider_invalid", "auto-verify provider profile or model is invalid")
	case errors.Is(err, cveauto.ErrInvalidSettings):
		writeError(w, http.StatusBadRequest, "validation_failed", sanitizeAutoVerifyMessage(err))
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) loadAutoVerifySettings(ctx context.Context) (domain.AutoVerifySettings, error) {
	st, err := s.autoVerifyStore().GetAutoVerifySettings(ctx)
	if err != nil {
		return domain.AutoVerifySettings{}, err
	}
	if st == nil {
		def := domain.DefaultAutoVerifySettings()
		def.UpdatedBy = autoVerifyActor
		return def, nil
	}
	normalized := domain.NormalizeAutoVerifySettings(*st)
	normalized.ResearchProviderProfileID = strings.TrimSpace(normalized.ResearchProviderProfileID)
	normalized.ResearchModel = strings.TrimSpace(normalized.ResearchModel)
	normalized.VerifierProviderProfileID = strings.TrimSpace(normalized.VerifierProviderProfileID)
	normalized.VerifierModel = strings.TrimSpace(normalized.VerifierModel)
	if strings.TrimSpace(normalized.UpdatedBy) == "" {
		normalized.UpdatedBy = autoVerifyActor
	}
	return normalized, nil
}

func (s *Server) autoVerifyProviderInfo(ctx context.Context, profileID string) (string, []string, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		return "", []string{}, nil
	}
	profile, err := s.autoVerifyStore().GetProviderProfile(ctx, profileID)
	if errors.Is(err, store.ErrNotFound) {
		return "", []string{}, nil
	}
	if err != nil {
		return "", nil, err
	}
	if profile == nil {
		return "", []string{}, nil
	}
	models := make([]string, 0, len(profile.Models))
	models = append(models, profile.Models...)
	return profile.Name, models, nil
}

func autoVerifyStatusCountsFrom(c domain.AutoVerifyStatusCounts) autoVerifyStatusCounts {
	return autoVerifyStatusCounts{
		VerifiedAI:       c.VerifiedAI,
		VerifiedOperator: c.VerifiedOperator,
		Derived:          c.Derived,
		Rejected:         c.Rejected,
		Inconclusive:     c.Inconclusive,
		NeedsReview:      c.NeedsReview,
		Pending:          c.Pending,
		PromotionPending: c.PromotionPending,
		Stale:            c.Stale,
		QueueActive:      c.QueueActive,
	}
}

func (s *Server) autoVerifySettingsResponseFor(ctx context.Context, st domain.AutoVerifySettings) (autoVerifySettingsResponse, error) {
	counts, err := s.deps.AutoVerify.Status(ctx)
	if err != nil {
		return autoVerifySettingsResponse{}, err
	}
	researchName, researchModels, err := s.autoVerifyProviderInfo(ctx, st.ResearchProviderProfileID)
	if err != nil {
		return autoVerifySettingsResponse{}, err
	}
	effectiveVerifierProfileID := strings.TrimSpace(st.VerifierProviderProfileID)
	if effectiveVerifierProfileID == "" {
		effectiveVerifierProfileID = strings.TrimSpace(st.ResearchProviderProfileID)
	}
	verifierName, verifierModels, err := s.autoVerifyProviderInfo(ctx, effectiveVerifierProfileID)
	if err != nil {
		return autoVerifySettingsResponse{}, err
	}
	effectiveVerifierModel := strings.TrimSpace(st.VerifierModel)
	if effectiveVerifierModel == "" {
		effectiveVerifierModel = strings.TrimSpace(st.ResearchModel)
	}
	independence := domain.ComputeVerifierIndependence(
		st.ResearchProviderProfileID, st.ResearchModel,
		st.VerifierProviderProfileID, st.VerifierModel)
	statusCounts := autoVerifyStatusCountsFrom(counts)
	return autoVerifySettingsResponse{
		Enabled:                            st.Enabled,
		AutoPromote:                        st.AutoPromote,
		ResearchProviderProfileID:          st.ResearchProviderProfileID,
		ResearchProviderName:               researchName,
		ResearchModel:                      st.ResearchModel,
		ResearchModels:                     researchModels,
		VerifierProviderProfileID:          st.VerifierProviderProfileID,
		VerifierProviderName:               verifierName,
		VerifierModel:                      st.VerifierModel,
		VerifierModels:                     verifierModels,
		ResearchPromptVersion:              st.ResearchPromptVersion,
		VerifyPromptVersion:                st.VerifyPromptVersion,
		MaxOutputTokens:                    st.MaxOutputTokens,
		TokenBudgetPerRun:                  st.TokenBudgetPerRun,
		MaxBacklog:                         st.MaxBacklog,
		BatchSize:                          st.BatchSize,
		MaxAttempts:                        st.MaxAttempts,
		MinVerifierConfidence:              st.MinVerifierConfidence,
		MinVerifierScore:                   st.MinVerifierScore,
		MaxUnsupportedClaims:               st.MaxUnsupportedClaims,
		MaxContradictions:                  st.MaxContradictions,
		VerifierIndependenceRequired:       string(st.VerifierIndependenceRequired),
		EffectiveVerifierProviderProfileID: effectiveVerifierProfileID,
		EffectiveVerifierModel:             effectiveVerifierModel,
		EffectiveIndependence:              string(independence),
		EvidenceTTLHours:                   st.EvidenceTTLHours,
		Paused:                             st.Paused,
		LastRunAt:                          timePtr(st.LastRunAt),
		Status:                             statusCounts,
		VerifiedAI:                         statusCounts.VerifiedAI,
		VerifiedOperator:                   statusCounts.VerifiedOperator,
		Derived:                            statusCounts.Derived,
		Rejected:                           statusCounts.Rejected,
		Inconclusive:                       statusCounts.Inconclusive,
		NeedsReview:                        statusCounts.NeedsReview,
		Pending:                            statusCounts.Pending,
		PromotionPending:                   statusCounts.PromotionPending,
		Stale:                              statusCounts.Stale,
		QueueActive:                        statusCounts.QueueActive,
		UpdatedAt:                          st.UpdatedAt,
		UpdatedBy:                          st.UpdatedBy,
	}, nil
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

func (s *Server) getAutoVerifySettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	st, err := s.loadAutoVerifySettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp, err := s.autoVerifySettingsResponseFor(r.Context(), st)
	if err != nil {
		if errors.Is(err, cveauto.ErrAutoVerifyUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateAutoVerifySettingsRequestRanges(req autoVerifySettingsUpdateRequest) error {
	if req.ResearchPromptVersion != nil && strings.TrimSpace(*req.ResearchPromptVersion) != domain.AutoVerifyResearchPromptVersion {
		return fmt.Errorf("research_prompt_version %q is not supported", strings.TrimSpace(*req.ResearchPromptVersion))
	}
	if req.VerifyPromptVersion != nil && strings.TrimSpace(*req.VerifyPromptVersion) != domain.AutoVerifyVerifyPromptVersion {
		return fmt.Errorf("verify_prompt_version %q is not supported", strings.TrimSpace(*req.VerifyPromptVersion))
	}
	if req.MaxOutputTokens != nil && (*req.MaxOutputTokens < domain.DistillMinOutputTokens || *req.MaxOutputTokens > domain.DistillMaxOutputTokens) {
		return fmt.Errorf("max_output_tokens must be between %d and %d", domain.DistillMinOutputTokens, domain.DistillMaxOutputTokens)
	}
	if req.TokenBudgetPerRun != nil && *req.TokenBudgetPerRun < 0 {
		return errors.New("token_budget_per_run must be non-negative")
	}
	if req.MaxBacklog != nil && (*req.MaxBacklog < 1 || *req.MaxBacklog > 500) {
		return errors.New("max_backlog must be between 1 and 500")
	}
	if req.BatchSize != nil && (*req.BatchSize < 1 || *req.BatchSize > 50) {
		return errors.New("batch_size must be between 1 and 50")
	}
	if req.MaxAttempts != nil && (*req.MaxAttempts < 1 || *req.MaxAttempts > 5) {
		return errors.New("max_attempts must be between 1 and 5")
	}
	if req.MinVerifierConfidence != nil {
		v := *req.MinVerifierConfidence
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
			return errors.New("min_verifier_confidence must be between 0 and 1")
		}
	}
	if req.MinVerifierScore != nil {
		v := *req.MinVerifierScore
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
			return errors.New("min_verifier_score must be between 0 and 1")
		}
	}
	if req.MaxUnsupportedClaims != nil && (*req.MaxUnsupportedClaims < 0 || *req.MaxUnsupportedClaims > 20) {
		return errors.New("max_unsupported_claims must be between 0 and 20")
	}
	if req.MaxContradictions != nil && (*req.MaxContradictions < 0 || *req.MaxContradictions > 20) {
		return errors.New("max_contradictions must be between 0 and 20")
	}
	if req.VerifierIndependenceRequired != nil {
		policy := domain.VerifierIndependencePolicy(strings.ToLower(strings.TrimSpace(*req.VerifierIndependenceRequired)))
		if !policy.Valid() {
			return errors.New("verifier_independence_required must be any, distinct_model, or distinct_provider")
		}
	}
	if req.EvidenceTTLHours != nil && (*req.EvidenceTTLHours < 1 || *req.EvidenceTTLHours > 720) {
		return errors.New("evidence_ttl_hours must be between 1 and 720")
	}
	return nil
}

func autoVerifyChangedSettings(previous, next domain.AutoVerifySettings) map[string]any {
	changed := map[string]any{}
	if next.Enabled != previous.Enabled {
		changed["enabled"] = next.Enabled
	}
	if next.AutoPromote != previous.AutoPromote {
		changed["auto_promote"] = next.AutoPromote
	}
	if next.ResearchProviderProfileID != previous.ResearchProviderProfileID {
		changed["research_provider_profile_id"] = next.ResearchProviderProfileID
	}
	if next.ResearchModel != previous.ResearchModel {
		changed["research_model"] = next.ResearchModel
	}
	if next.VerifierProviderProfileID != previous.VerifierProviderProfileID {
		changed["verifier_provider_profile_id"] = next.VerifierProviderProfileID
	}
	if next.VerifierModel != previous.VerifierModel {
		changed["verifier_model"] = next.VerifierModel
	}
	if next.ResearchPromptVersion != previous.ResearchPromptVersion {
		changed["research_prompt_version"] = next.ResearchPromptVersion
	}
	if next.VerifyPromptVersion != previous.VerifyPromptVersion {
		changed["verify_prompt_version"] = next.VerifyPromptVersion
	}
	if next.MaxOutputTokens != previous.MaxOutputTokens {
		changed["max_output_tokens"] = next.MaxOutputTokens
	}
	if next.TokenBudgetPerRun != previous.TokenBudgetPerRun {
		changed["token_budget_per_run"] = next.TokenBudgetPerRun
	}
	if next.MaxBacklog != previous.MaxBacklog {
		changed["max_backlog"] = next.MaxBacklog
	}
	if next.BatchSize != previous.BatchSize {
		changed["batch_size"] = next.BatchSize
	}
	if next.MaxAttempts != previous.MaxAttempts {
		changed["max_attempts"] = next.MaxAttempts
	}
	if next.MinVerifierConfidence != previous.MinVerifierConfidence {
		changed["min_verifier_confidence"] = next.MinVerifierConfidence
	}
	if next.MinVerifierScore != previous.MinVerifierScore {
		changed["min_verifier_score"] = next.MinVerifierScore
	}
	if next.MaxUnsupportedClaims != previous.MaxUnsupportedClaims {
		changed["max_unsupported_claims"] = next.MaxUnsupportedClaims
	}
	if next.MaxContradictions != previous.MaxContradictions {
		changed["max_contradictions"] = next.MaxContradictions
	}
	if next.VerifierIndependenceRequired != previous.VerifierIndependenceRequired {
		changed["verifier_independence_required"] = string(next.VerifierIndependenceRequired)
	}
	if next.EvidenceTTLHours != previous.EvidenceTTLHours {
		changed["evidence_ttl_hours"] = next.EvidenceTTLHours
	}
	return changed
}

func (s *Server) updateAutoVerifySettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	var req autoVerifySettingsUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", sanitizeAutoVerifyMessage(err))
		return
	}
	if err := validateAutoVerifySettingsRequestRanges(req); err != nil {
		writeError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	st, err := s.loadAutoVerifySettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	previous := st
	if req.Enabled != nil {
		st.Enabled = *req.Enabled
	}
	if req.AutoPromote != nil {
		st.AutoPromote = *req.AutoPromote
	}
	if req.ResearchProviderProfileID != nil {
		st.ResearchProviderProfileID = strings.TrimSpace(*req.ResearchProviderProfileID)
	}
	if req.ResearchModel != nil {
		st.ResearchModel = strings.TrimSpace(*req.ResearchModel)
	}
	if req.VerifierProviderProfileID != nil {
		st.VerifierProviderProfileID = strings.TrimSpace(*req.VerifierProviderProfileID)
	}
	if req.VerifierModel != nil {
		st.VerifierModel = strings.TrimSpace(*req.VerifierModel)
	}
	if req.ResearchPromptVersion != nil {
		st.ResearchPromptVersion = strings.TrimSpace(*req.ResearchPromptVersion)
	}
	if req.VerifyPromptVersion != nil {
		st.VerifyPromptVersion = strings.TrimSpace(*req.VerifyPromptVersion)
	}
	if req.MaxOutputTokens != nil {
		st.MaxOutputTokens = *req.MaxOutputTokens
	}
	if req.TokenBudgetPerRun != nil {
		st.TokenBudgetPerRun = *req.TokenBudgetPerRun
	}
	if req.MaxBacklog != nil {
		st.MaxBacklog = *req.MaxBacklog
	}
	if req.BatchSize != nil {
		st.BatchSize = *req.BatchSize
	}
	if req.MaxAttempts != nil {
		st.MaxAttempts = *req.MaxAttempts
	}
	if req.MinVerifierConfidence != nil {
		st.MinVerifierConfidence = *req.MinVerifierConfidence
	}
	if req.MinVerifierScore != nil {
		st.MinVerifierScore = *req.MinVerifierScore
	}
	if req.MaxUnsupportedClaims != nil {
		st.MaxUnsupportedClaims = *req.MaxUnsupportedClaims
	}
	if req.MaxContradictions != nil {
		st.MaxContradictions = *req.MaxContradictions
	}
	if req.VerifierIndependenceRequired != nil {
		st.VerifierIndependenceRequired = domain.VerifierIndependencePolicy(strings.ToLower(strings.TrimSpace(*req.VerifierIndependenceRequired)))
	}
	if req.EvidenceTTLHours != nil {
		st.EvidenceTTLHours = *req.EvidenceTTLHours
	}
	changed := autoVerifyChangedSettings(previous, st)
	if err := s.deps.AutoVerify.ValidateSettings(r.Context(), st); err != nil {
		s.writeAutoVerifySettingsValidationError(w, err)
		return
	}
	now := s.deps.Now().UTC()
	st.UpdatedAt = now
	st.UpdatedBy = autoVerifyActor
	if err := s.autoVerifyStore().UpsertAutoVerifySettings(r.Context(), st); err != nil {
		if errors.Is(err, cveauto.ErrInvalidSettings) {
			writeError(w, http.StatusBadRequest, "validation_failed", sanitizeAutoVerifyMessage(err))
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	reloaded, err := s.loadAutoVerifySettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp, err := s.autoVerifySettingsResponseFor(r.Context(), reloaded)
	if err != nil {
		if errors.Is(err, cveauto.ErrAutoVerifyUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordOperatorAuditEvent(r, autoVerifyAuditSettingsUpdated, map[string]any{
		"changed": changed,
	}, now)
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// Research, batch, pause/resume
// ---------------------------------------------------------------------------

func (s *Server) activeAutoVerifyJobStatus(ctx context.Context, kind, jobID string) string {
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return "queued"
	}
	jobs, err := s.autoVerifyStore().ListActiveJobsByKind(ctx, kind)
	if err != nil {
		return "queued"
	}
	for _, job := range jobs {
		if job.ID == jobID {
			if job.Status == "leased" {
				return "running"
			}
			return "queued"
		}
	}
	return "queued"
}

func (s *Server) autoVerifyPreflight(ctx context.Context) (domain.AutoVerifySettings, error) {
	st, err := s.loadAutoVerifySettings(ctx)
	if err != nil {
		return domain.AutoVerifySettings{}, err
	}
	if err := s.deps.AutoVerify.ValidateSettings(ctx, st); err != nil {
		return domain.AutoVerifySettings{}, err
	}
	return st, nil
}

func (s *Server) requestAutoVerifyResearch(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	if s.deps.AutoVerifyEnqueuer == nil {
		writeError(w, http.StatusConflict, "unavailable", "CVE auto-verification queue is not configured")
		return
	}
	var req autoVerifyResearchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", sanitizeAutoVerifyMessage(err))
		return
	}
	cveID, err := normalizeDistillCVE(req.CVEID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_cve_id", err.Error())
		return
	}
	if _, err := s.autoVerifyStore().GetKBCVE(r.Context(), cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cve_not_found", "CVE not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	st, err := s.autoVerifyPreflight(r.Context())
	if err != nil {
		s.writeAutoVerifyPreflightError(w, err)
		return
	}
	runID := "cres_" + uuid.NewString()
	now := s.deps.Now().UTC()
	run := domain.ResearchRun{
		ID:                        runID,
		CVEID:                     cveID,
		Trigger:                   domain.DistillTriggerManual,
		Status:                    domain.ResearchRunQueued,
		RequestedBy:               autoVerifyActor,
		ResearchProviderProfileID: st.ResearchProviderProfileID,
		ResearchModel:             st.ResearchModel,
		ResearchPromptVersion:     st.ResearchPromptVersion,
		ResearchSchemaVersion:     domain.AutoVerifyResearchPromptVersion,
		CreatedAt:                 now,
		UpdatedAt:                 now,
	}
	if err := s.autoVerifyStore().CreateResearchRun(r.Context(), run); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	jobID, created, err := s.deps.AutoVerifyEnqueuer.EnqueueCVEResearch(r.Context(), cveID, string(domain.DistillTriggerManual), runID, req.Force)
	if err != nil {
		run.Status = domain.ResearchRunFailed
		run.Error = sanitizeAutoVerifyMessage(err)
		run.CompletedAt = s.deps.Now().UTC()
		run.UpdatedAt = run.CompletedAt
		_ = s.autoVerifyStore().UpdateResearchRun(r.Context(), run)
		s.writeAutoVerifyEnqueueError(w, err)
		return
	}
	status := "queued"
	if !created {
		status = s.activeAutoVerifyJobStatus(r.Context(), "cve_research", jobID)
	}
	s.recordOperatorAuditEvent(r, autoVerifyAuditResearchRequested, map[string]any{
		"run_id": runID,
		"job_id": jobID,
		"cve_id": cveID,
		"force":  req.Force,
	}, now)
	writeJSON(w, http.StatusAccepted, autoVerifyResearchResponse{
		RunID:  runID,
		JobID:  jobID,
		CVEID:  cveID,
		Status: status,
	})
}

func (s *Server) batchAutoVerifyResearch(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	if s.deps.AutoVerifyEnqueuer == nil {
		writeError(w, http.StatusConflict, "unavailable", "CVE auto-verification queue is not configured")
		return
	}
	var req autoVerifyBatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", sanitizeAutoVerifyMessage(err))
		return
	}
	st, err := s.loadAutoVerifySettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	limit := st.BatchSize
	if limit <= 0 {
		limit = domain.AutoVerifyDefaultBatchSize
	}
	if req.Limit != nil {
		if *req.Limit < 1 || *req.Limit > autoVerifyBatchCap {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("limit must be between 1 and %d", autoVerifyBatchCap))
			return
		}
		limit = *req.Limit
	}
	if limit > autoVerifyBatchCap {
		limit = autoVerifyBatchCap
	}
	seen := map[string]bool{}
	cveIDs := make([]string, 0, len(req.CVEIDs))
	duplicates := 0
	for _, raw := range req.CVEIDs {
		cveID, cerr := normalizeDistillCVE(raw)
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "invalid_cve_id", cerr.Error())
			return
		}
		if seen[cveID] {
			duplicates++
			continue
		}
		seen[cveID] = true
		cveIDs = append(cveIDs, cveID)
	}
	if len(req.CVEIDs) > 0 {
		for _, cveID := range cveIDs {
			if _, kerr := s.autoVerifyStore().GetKBCVE(r.Context(), cveID); kerr != nil {
				if errors.Is(kerr, store.ErrNotFound) {
					writeError(w, http.StatusNotFound, "cve_not_found", "CVE not found")
					return
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
		}
	}
	if err := s.deps.AutoVerify.ValidateSettings(r.Context(), st); err != nil {
		s.writeAutoVerifyPreflightError(w, err)
		return
	}
	if len(req.CVEIDs) == 0 {
		candidates, _, _, cerr := s.autoVerifyStore().ListAutoResearchCandidateCVEs(r.Context(), s.deps.Now().UTC(), domain.AutoResearchCursor{}, limit)
		if cerr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		for _, cand := range candidates {
			// promotion_pending is retried by the scheduler's RetryPromotion
			// path, never by a no-ID research batch (the verified-skip path
			// would otherwise clear promotion_pending without marking the
			// verification promoted).
			if cand.Action == "retry_promotion" {
				continue
			}
			if seen[cand.CVEID] {
				continue
			}
			seen[cand.CVEID] = true
			cveIDs = append(cveIDs, cand.CVEID)
			if len(cveIDs) >= limit {
				break
			}
		}
	}
	if len(cveIDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "no CVE candidates to enqueue")
		return
	}
	overflow := 0
	if len(cveIDs) > limit {
		overflow = len(cveIDs) - limit
		cveIDs = cveIDs[:limit]
	}
	limitArg := 0
	if req.Limit != nil {
		limitArg = *req.Limit
	}
	batchID, enqueued, skipped, err := s.deps.AutoVerifyEnqueuer.EnqueueCVEResearchBatch(
		r.Context(), cveIDs, string(domain.DistillTriggerBatch), limitArg, req.Force)
	if err != nil {
		s.writeAutoVerifyEnqueueError(w, err)
		return
	}
	skipped += duplicates + overflow
	now := s.deps.Now().UTC()
	s.recordOperatorAuditEvent(r, autoVerifyAuditBatchRequested, map[string]any{
		"batch_id":  batchID,
		"enqueued":  enqueued,
		"skipped":   skipped,
		"requested": len(cveIDs),
		"force":     req.Force,
	}, now)
	writeJSON(w, http.StatusAccepted, autoVerifyBatchResponse{
		BatchID:  batchID,
		Enqueued: enqueued,
		Skipped:  skipped,
		CVEIDs:   cveIDs,
	})
}

func (s *Server) setAutoVerifyPaused(w http.ResponseWriter, r *http.Request, paused bool) {
	if !s.requireAutoVerify(w) {
		return
	}
	now := s.deps.Now().UTC()
	if err := s.autoVerifyStore().SetAutoVerifyPaused(r.Context(), paused, now, autoVerifyActor); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	kind := autoVerifyAuditResumed
	status := "resumed"
	if paused {
		kind = autoVerifyAuditPaused
		status = "paused"
	}
	s.recordOperatorAuditEvent(r, kind, map[string]any{"paused": paused}, now)
	writeJSON(w, http.StatusOK, autoVerifyControlResponse{Paused: paused, Status: status})
}

func (s *Server) pauseAutoVerify(w http.ResponseWriter, r *http.Request) {
	s.setAutoVerifyPaused(w, r, true)
}

func (s *Server) resumeAutoVerify(w http.ResponseWriter, r *http.Request) {
	s.setAutoVerifyPaused(w, r, false)
}

// ---------------------------------------------------------------------------
// Status, runs, CVE detail
// ---------------------------------------------------------------------------

func (s *Server) autoVerifyRunCounts(ctx context.Context) (autoVerifyRunCounts, error) {
	var out autoVerifyRunCounts
	storeDB := s.autoVerifyStore().DB()
	rows, err := storeDB.QueryContext(ctx, `SELECT status, COUNT(*) FROM cve_research_runs GROUP BY status`)
	if err != nil {
		return out, err
	}
	researchByStatus := map[string]int{}
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			rows.Close()
			return out, err
		}
		researchByStatus[status] = count
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	out.Research = autoResearchRunCounts{
		Queued:      researchByStatus[string(domain.ResearchRunQueued)],
		Running:     researchByStatus[string(domain.ResearchRunRunning)],
		Completed:   researchByStatus[string(domain.ResearchRunCompleted)],
		Failed:      researchByStatus[string(domain.ResearchRunFailed)],
		NeedsReview: researchByStatus[string(domain.ResearchRunNeedsReview)],
	}
	for _, count := range researchByStatus {
		out.Research.Total += count
	}

	vrows, err := storeDB.QueryContext(ctx, `SELECT verdict, COUNT(*), COALESCE(SUM(gate_passed),0), COALESCE(SUM(promoted),0)
		FROM cve_verifications GROUP BY verdict`)
	if err != nil {
		return out, err
	}
	for vrows.Next() {
		var verdict string
		var count, gatePassed, promoted int
		if err := vrows.Scan(&verdict, &count, &gatePassed, &promoted); err != nil {
			vrows.Close()
			return out, err
		}
		out.Verify.Total += count
		out.Verify.GatePassed += gatePassed
		out.Verify.Promoted += promoted
		switch verdict {
		case string(domain.VerificationVerdictVerified):
			out.Verify.Verified += count
		case string(domain.VerificationVerdictRejected):
			out.Verify.Rejected += count
		case string(domain.VerificationVerdictInconclusive):
			out.Verify.Inconclusive += count
		case string(domain.VerificationVerdictError):
			out.Verify.Error += count
		}
	}
	if err := vrows.Close(); err != nil {
		return out, err
	}
	if err := vrows.Err(); err != nil {
		return out, err
	}
	out.Queued = out.Research.Queued
	out.Running = out.Research.Running
	out.Completed = out.Research.Completed
	out.Failed = out.Research.Failed
	out.NeedsReview = out.Research.NeedsReview
	out.Total = out.Research.Total
	return out, nil
}

func (s *Server) getAutoVerifyStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	st, err := s.loadAutoVerifySettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	counts, err := s.deps.AutoVerify.Status(r.Context())
	if err != nil {
		if errors.Is(err, cveauto.ErrAutoVerifyUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "CVE auto-verification is not configured")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	runs, err := s.autoVerifyRunCounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	statusCounts := autoVerifyStatusCountsFrom(counts)
	resp := autoVerifyStatusResponse{
		Enabled:          st.Enabled,
		Paused:           st.Paused,
		Status:           statusCounts,
		VerifiedAI:       statusCounts.VerifiedAI,
		VerifiedOperator: statusCounts.VerifiedOperator,
		Derived:          statusCounts.Derived,
		Rejected:         statusCounts.Rejected,
		Inconclusive:     statusCounts.Inconclusive,
		NeedsReview:      statusCounts.NeedsReview,
		Pending:          statusCounts.Pending,
		PromotionPending: statusCounts.PromotionPending,
		Stale:            statusCounts.Stale,
		QueueActive:      statusCounts.QueueActive,
		Runs:             runs,
		LastRunAt:        timePtr(st.LastRunAt),
		UpdatedAt:        st.UpdatedAt,
		UpdatedBy:        st.UpdatedBy,
	}
	if counts.LastResearchRun != nil {
		summary := autoResearchRunSummaryFrom(*counts.LastResearchRun)
		resp.LastResearch = &summary
	}
	if counts.LastVerification != nil {
		summary := autoVerificationSummaryFrom(*counts.LastVerification)
		resp.LastVerification = &summary
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) listAutoVerifyRuns(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	q := r.URL.Query()
	limit, err := parseDistillPage(q.Get("limit"), autoVerifyPageDefault, 1, autoVerifyPageMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "limit "+err.Error())
		return
	}
	offset, err := parseDistillPage(q.Get("offset"), 0, 0, autoVerifyPageOffsetMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "offset "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(q.Get("kind")))
	if kind == "" {
		kind = "research"
	}
	if kind != "research" && kind != "verify" {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be research or verify")
		return
	}
	cveID := ""
	if raw := strings.TrimSpace(q.Get("cve_id")); raw != "" {
		normalized, cerr := normalizeDistillCVE(raw)
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", cerr.Error())
			return
		}
		cveID = normalized
	}
	batchID := strings.TrimSpace(q.Get("batch_id"))
	if len(batchID) > autoVerifyMaxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "batch_id is invalid")
		return
	}
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if kind == "research" {
		if status != "" && !domain.ResearchRunStatus(status).Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "status is invalid")
			return
		}
		runs, total, err := s.autoVerifyStore().ListResearchRuns(r.Context(), batchID, cveID, status, limit, offset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		out := make([]any, 0, len(runs))
		for _, run := range runs {
			out = append(out, autoResearchRunSummaryFrom(run))
		}
		writeJSON(w, http.StatusOK, autoVerifyRunsResponse{Kind: kind, Data: out, Total: total, Limit: limit, Offset: offset})
		return
	}
	if status != "" && !domain.VerificationVerdict(status).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "status is invalid")
		return
	}
	var verifications []domain.Verification
	var total int
	if batchID == "" {
		verifications, total, err = s.autoVerifyStore().ListVerifications(r.Context(), cveID, status, limit, offset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	} else {
		verifications, total, err = s.listAutoVerifyVerificationsForBatch(r.Context(), batchID, cveID, status, limit, offset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	out := make([]any, 0, len(verifications))
	for _, v := range verifications {
		out = append(out, autoVerificationSummaryFrom(v))
	}
	writeJSON(w, http.StatusOK, autoVerifyRunsResponse{Kind: kind, Data: out, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) listAutoVerifyVerificationsForBatch(ctx context.Context, batchID, cveID, verdict string, limit, offset int) ([]domain.Verification, int, error) {
	runIDs := map[string]bool{}
	runOffset := 0
	for {
		runs, total, err := s.autoVerifyStore().ListResearchRuns(ctx, batchID, "", "", autoVerifyPageMax, runOffset)
		if err != nil {
			return nil, 0, err
		}
		for _, run := range runs {
			runIDs[run.ID] = true
		}
		runOffset += len(runs)
		if len(runs) == 0 || runOffset >= total || runOffset > autoVerifyPageOffsetMax {
			break
		}
	}
	if len(runIDs) == 0 {
		return []domain.Verification{}, 0, nil
	}
	matched := []domain.Verification{}
	verOffset := 0
	for {
		page, total, err := s.autoVerifyStore().ListVerifications(ctx, cveID, verdict, autoVerifyPageMax, verOffset)
		if err != nil {
			return nil, 0, err
		}
		for _, v := range page {
			if runIDs[v.ResearchRunID] {
				matched = append(matched, v)
			}
		}
		verOffset += len(page)
		if len(page) == 0 || verOffset >= total || verOffset > autoVerifyPageOffsetMax {
			break
		}
	}
	total := len(matched)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	return matched[start:end], total, nil
}

func (s *Server) getAutoVerifyRun(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" || len(id) > autoVerifyMaxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "id is invalid")
		return
	}
	switch {
	case strings.HasPrefix(id, "cres_"):
		run, err := s.autoVerifyStore().GetResearchRun(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "run not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, autoResearchRunSummaryFrom(*run))
	case strings.HasPrefix(id, "ver_"):
		verification, err := s.autoVerifyStore().GetVerification(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "run not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, autoVerificationSummaryFrom(*verification))
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "id must be cres_* or ver_*")
	}
}

func (s *Server) getAutoVerifyCVE(w http.ResponseWriter, r *http.Request) {
	if !s.requireAutoVerify(w) {
		return
	}
	cveID, err := normalizeDistillCVE(chi.URLParam(r, "cve_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if _, err := s.autoVerifyStore().GetKBCVE(r.Context(), cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cve_not_found", "CVE not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	stateResp := autoVerifyCVEStateResponse{
		CVEID: cveID, Stage: string(domain.AutoVerifyStageIdle), WarningCodes: []string{},
	}
	if statePtr, err := s.autoVerifyStore().GetAutoVerifyState(r.Context(), cveID); err == nil && statePtr != nil {
		stateResp = autoVerifyCVEStateResponseFrom(*statePtr)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	var latestResearch *researchRunSummary
	runs, _, err := s.autoVerifyStore().ListResearchRuns(r.Context(), "", cveID, "", 1, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(runs) > 0 {
		summary := autoResearchRunSummaryFrom(runs[0])
		latestResearch = &summary
	}
	var latestVerification *verificationSummary
	verPtr, err := s.autoVerifyStore().GetLatestVerificationByCVE(r.Context(), cveID)
	if err == nil && verPtr != nil {
		summary := autoVerificationSummaryFrom(*verPtr)
		latestVerification = &summary
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	evRows, err := s.autoVerifyStore().ListAutoEvidenceByCVE(r.Context(), cveID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	evidence := make([]autoEvidenceResponse, 0, len(evRows))
	for _, ev := range evRows {
		evidence = append(evidence, autoEvidenceResponseFrom(ev))
	}
	writeJSON(w, http.StatusOK, autoVerifyCVEResponse{
		CVEID:              cveID,
		State:              stateResp,
		LatestResearch:     latestResearch,
		LatestVerification: latestVerification,
		Evidence:           evidence,
	})
}

// ---------------------------------------------------------------------------
// Summary conversion
// ---------------------------------------------------------------------------

func autoVerifyWarningsFromJSON(raw string) []autoWarningResponse {
	out := []autoWarningResponse{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '[' {
		return out
	}
	var warnings []domain.AutoWarning
	if err := json.Unmarshal([]byte(trimmed), &warnings); err != nil {
		return out
	}
	for _, w := range warnings {
		if !w.Code.Valid() {
			continue
		}
		detail := sanitizeAutoVerifyWarningDetail(w.Detail)
		sourceKey := strings.TrimSpace(w.SourceKey)
		out = append(out, autoWarningResponse{
			Code:      string(w.Code),
			SourceKey: sourceKey,
			Detail:    detail,
		})
		if len(out) >= autoVerifyMaxWarningList {
			break
		}
	}
	return out
}

func sanitizeAutoVerifyWarningDetail(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	return sanitizeDistillMessage(raw)
}

func autoVerifyWarningCodesFromWarnings(warnings []autoWarningResponse) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, w := range warnings {
		if w.Code == "" || seen[w.Code] {
			continue
		}
		seen[w.Code] = true
		out = append(out, w.Code)
	}
	sort.Strings(out)
	return out
}

func autoVerifyStringArrayJSON(raw string, max int) []string {
	out := []string{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '[' {
		return out
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return out
	}
	if max > 0 && len(values) > max {
		values = values[:max]
	}
	for _, v := range values {
		out = append(out, sanitizeDistillMessage(v))
	}
	return out
}

func autoVerifyRawArrayLen(raw string, max int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '[' {
		return 0
	}
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return 0
	}
	if max > 0 && len(items) > max {
		return max
	}
	return len(items)
}

func autoVerifyInt64ArrayJSON(raw string, max int) []int64 {
	out := []int64{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '[' {
		return out
	}
	var values []int64
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return out
	}
	if max > 0 && len(values) > max {
		values = values[:max]
	}
	for _, v := range values {
		if v < 0 {
			continue
		}
		out = append(out, v)
	}
	return out
}

func autoResearchRunSummaryFrom(run domain.ResearchRun) researchRunSummary {
	warnings := autoVerifyWarningsFromJSON(run.WarningsJSON)
	reasonCodes := autoVerifyWarningCodesFromWarnings(warnings)
	return researchRunSummary{
		Kind:                      "research",
		ID:                        run.ID,
		BatchID:                   run.BatchID,
		CVEID:                     run.CVEID,
		Trigger:                   string(run.Trigger),
		Status:                    string(run.Status),
		RequestedBy:               run.RequestedBy,
		ResearchProviderProfileID: run.ResearchProviderProfileID,
		ResearchModel:             run.ResearchModel,
		ResearchPromptVersion:     run.ResearchPromptVersion,
		ResearchSchemaVersion:     run.ResearchSchemaVersion,
		PromptSHA256:              run.PromptSHA256,
		SkillHashes:               autoVerifyStringArrayJSON(run.SkillHashesJSON, 32),
		EvidenceManifestHash:      run.EvidenceManifestHash,
		DocID:                     run.DocID,
		DocVersion:                run.DocVersion,
		DocContentHash:            run.DocContentHash,
		ClaimCount:                autoVerifyRawArrayLen(run.ClaimsJSON, 60),
		EvidenceCount:             autoVerifyRawArrayLen(run.EvidenceIDsJSON, 20),
		Warnings:                  warnings,
		WarningCodes:              reasonCodes,
		WarningCount:              len(warnings),
		UsageRecordIDs:            autoVerifyInt64ArrayJSON(run.UsageRecordIDsJSON, 100),
		TokensInput:               run.TokensInput,
		TokensOutput:              run.TokensOutput,
		Attempts:                  run.Attempts,
		Error:                     sanitizeDistillMessage(run.Error),
		StartedAt:                 timePtr(run.StartedAt),
		CompletedAt:               timePtr(run.CompletedAt),
		CreatedAt:                 timePtr(run.CreatedAt),
		UpdatedAt:                 timePtr(run.UpdatedAt),
	}
}

func autoVerificationSummaryFrom(v domain.Verification) verificationSummary {
	warnings := autoVerifyWarningsFromJSON(v.WarningsJSON)
	return verificationSummary{
		Kind:                      "verify",
		ID:                        v.ID,
		CVEID:                     v.CVEID,
		ResearchRunID:             v.ResearchRunID,
		DocID:                     v.DocID,
		DocVersion:                v.DocVersion,
		DocContentHash:            v.DocContentHash,
		EvidenceManifestHash:      v.EvidenceManifestHash,
		VerifierProviderProfileID: v.VerifierProviderProfileID,
		VerifierModel:             v.VerifierModel,
		VerifierPromptVersion:     v.VerifierPromptVersion,
		VerifierSchemaVersion:     v.VerifierSchemaVersion,
		PromptSHA256:              v.PromptSHA256,
		PromptHash:                v.PromptSHA256,
		SkillHashes:               autoVerifyStringArrayJSON(v.SkillHashesJSON, 32),
		Independence:              string(v.Independence),
		Verdict:                   string(v.Verdict),
		GatePassed:                v.GatePassed,
		Promoted:                  v.Promoted,
		GatePolicyVersion:         v.GatePolicyVersion,
		GateConfigHash:            v.GateConfigHash,
		ReasonCodes:               autoVerifyStringArrayJSON(v.GateReasonsJSON, 64),
		VerifierConfidence:        v.VerifierConfidence,
		VerifierScore:             v.VerifierScore,
		Confidence:                v.VerifierConfidence,
		Score:                     v.VerifierScore,
		ClaimsTotal:               v.ClaimsTotal,
		ClaimsSupported:           v.ClaimsSupported,
		ClaimsUnsupported:         v.ClaimsUnsupported,
		ClaimsContradicted:        v.ClaimsContradicted,
		ClaimsUnclear:             v.ClaimsUnclear,
		UsageRecordIDs:            autoVerifyInt64ArrayJSON(v.UsageRecordIDsJSON, 100),
		TokensInput:               v.TokensInput,
		TokensOutput:              v.TokensOutput,
		Attempts:                  v.Attempts,
		Warnings:                  warnings,
		WarningCodes:              autoVerifyWarningCodesFromWarnings(warnings),
		WarningCount:              len(warnings),
		Error:                     sanitizeDistillMessage(v.Error),
		PromotionError:            sanitizeDistillMessage(v.PromotionError),
		CreatedAt:                 timePtr(v.CreatedAt),
		UpdatedAt:                 timePtr(v.UpdatedAt),
		CompletedAt:               timePtr(v.CompletedAt),
		PromotedAt:                timePtr(v.PromotedAt),
	}
}

func autoVerifyCVEStateResponseFrom(st domain.AutoVerifyState) autoVerifyCVEStateResponse {
	codes := []string{}
	if trimmed := strings.TrimSpace(st.WarningCodesJSON); strings.HasPrefix(trimmed, "[") {
		var raw []string
		if err := json.Unmarshal([]byte(trimmed), &raw); err == nil {
			for _, code := range raw {
				if domain.AutoWarningCode(code).Valid() {
					codes = append(codes, code)
				}
			}
		}
	}
	sort.Strings(codes)
	return autoVerifyCVEStateResponse{
		CVEID:                st.CVEID,
		Stage:                string(st.Stage),
		Attempts:             st.Attempts,
		NextRetryAt:          timePtr(st.NextRetryAt),
		LastError:            sanitizeDistillMessage(st.LastError),
		LastResearchRunID:    st.LastResearchRunID,
		LastVerificationID:   st.LastVerificationID,
		DocID:                st.DocID,
		DocVersion:           st.DocVersion,
		DocContentHash:       st.DocContentHash,
		EvidenceManifestHash: st.EvidenceManifestHash,
		WarningCodes:         codes,
		WarningCount:         st.WarningCount,
		LastAttemptedAt:      timePtr(st.LastAttemptedAt),
		CreatedAt:            timePtr(st.CreatedAt),
		UpdatedAt:            timePtr(st.UpdatedAt),
	}
}

func autoEvidenceResponseFrom(ev domain.AutoEvidence) autoEvidenceResponse {
	warnings := autoVerifyWarningsFromJSON(ev.WarningsJSON)
	return autoEvidenceResponse{
		ID:           ev.ID,
		CVEID:        ev.CVEID,
		SourceKey:    ev.SourceKey,
		URL:          sanitizeDistillMessage(ev.URL),
		Title:        sanitizeDistillMessage(ev.Title),
		MediaType:    ev.MediaType,
		ArtifactID:   ev.ArtifactID,
		RawSHA256:    ev.RawSHA256,
		TextSHA256:   ev.TextSHA256,
		TextBytes:    ev.TextBytes,
		Truncated:    ev.Truncated,
		Stale:        ev.Stale,
		HTTPStatus:   ev.HTTPStatus,
		Warnings:     warnings,
		WarningCodes: autoVerifyWarningCodesFromWarnings(warnings),
		FetchedAt:    timePtr(ev.FetchedAt),
		ExpiresAt:    timePtr(ev.ExpiresAt),
		UpdatedAt:    timePtr(ev.UpdatedAt),
	}
}

func (s *Server) latestVerificationSummaryForCVE(ctx context.Context, cveID string) (*verificationSummary, error) {
	storeRef := s.autoVerifyStore()
	if storeRef == nil {
		return nil, nil
	}
	v, err := storeRef.GetLatestVerificationByCVE(ctx, cveID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, nil
	}
	summary := autoVerificationSummaryFrom(*v)
	return &summary, nil
}
