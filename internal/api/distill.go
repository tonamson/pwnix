package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/attackkb"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/store"
)

const (
	distillAuditSettingsUpdated  = "cve_distill_settings_updated"
	distillAuditCompileRequested = "cve_distill_compile_requested"
	distillAuditBatchRequested   = "cve_distill_batch_requested"
	distillAuditPaused           = "cve_distill_paused"
	distillAuditResumed          = "cve_distill_resumed"
	distillAuditDocDeleted       = "cve_distill_doc_deleted"

	distillActor            = "operator"
	distillPageDefault      = 20
	distillPageMax          = 50
	distillPageOffsetMax    = 10000
	distillBatchCap         = 50
	distillPromoteNoteMin   = 10
	distillPromoteNoteMax   = 500
	distillStatusErrorRunes = 500
)

// DistillEnqueuer is the queue-facing subset of the engine used by the
// authenticated distiller API. It never compiles inline.
type DistillEnqueuer interface {
	EnqueueDistill(ctx context.Context, cveID, trigger, runID string, force bool) (string, bool, error)
	EnqueueDistillBatch(ctx context.Context, cveIDs []string, trigger string, limit int, force bool) (runID string, enqueued, skipped int, err error)
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type distillStatusCounts struct {
	Ready       int `json:"ready"`
	Pending     int `json:"pending"`
	Running     int `json:"running"`
	NeedsReview int `json:"needs_review"`
	Failed      int `json:"failed"`
	Stale       int `json:"stale"`
	QueueActive int `json:"queue_active"`
}

type distillSettingsResponse struct {
	Enabled           bool                `json:"enabled"`
	ProviderProfileID string              `json:"provider_profile_id"`
	ProviderName      string              `json:"provider_name"`
	Model             string              `json:"model"`
	Models            []string            `json:"models"`
	PromptVersion     string              `json:"prompt_version"`
	MaxOutputTokens   int                 `json:"max_output_tokens"`
	TokenBudgetPerRun int                 `json:"token_budget_per_run"`
	MaxBacklog        int                 `json:"max_backlog"`
	BatchSize         int                 `json:"batch_size"`
	MaxAttempts       int                 `json:"max_attempts"`
	Paused            bool                `json:"paused"`
	LastRunAt         *time.Time          `json:"last_run_at"`
	Status            distillStatusCounts `json:"status"`
	UpdatedAt         time.Time           `json:"updated_at"`
	UpdatedBy         string              `json:"updated_by"`
}

type distillRunCounts struct {
	Queued    int `json:"queued"`
	Running   int `json:"running"`
	Completed int `json:"completed"`
	Failed    int `json:"failed"`
	Partial   int `json:"partial"`
}

type distillRunResponse struct {
	ID            string              `json:"id"`
	Trigger       string              `json:"trigger"`
	Status        string              `json:"status"`
	RequestedBy   string              `json:"requested_by"`
	Model         string              `json:"model"`
	PromptVersion string              `json:"prompt_version"`
	CVEIDs        []string            `json:"cve_ids"`
	DocsCompiled  int                 `json:"docs_compiled"`
	DocsSkipped   int                 `json:"docs_skipped"`
	DocsFailed    int                 `json:"docs_failed"`
	TokensInput   int64               `json:"tokens_input"`
	TokensOutput  int64               `json:"tokens_output"`
	Error         string              `json:"error"`
	StartedAt     time.Time           `json:"started_at"`
	CompletedAt   time.Time           `json:"completed_at"`
	CreatedAt     time.Time           `json:"created_at"`
	UpdatedAt     time.Time           `json:"updated_at"`
	Docs          []distillDocSummary `json:"docs,omitempty"`
}

type distillRunsResponse struct {
	Data   []distillRunResponse `json:"data"`
	Total  int                  `json:"total"`
	Limit  int                  `json:"limit"`
	Offset int                  `json:"offset"`
}

type distillStatusResponse struct {
	Enabled bool                `json:"enabled"`
	Paused  bool                `json:"paused"`
	Status  distillStatusCounts `json:"status"`
	Runs    distillRunCounts    `json:"runs"`
	LastRun *distillRunResponse `json:"last_run"`
}

type distillDocSummary struct {
	ID                 string               `json:"id"`
	CVEID              string               `json:"cve_id"`
	Status             string               `json:"status"`
	Version            int                  `json:"version"`
	Title              string               `json:"title"`
	VulnClass          string               `json:"vuln_class"`
	Stale              bool                 `json:"stale"`
	IdeaCount          int                  `json:"idea_count"`
	ProviderName       string               `json:"provider_name"`
	Model              string               `json:"model"`
	PromptVersion      string               `json:"prompt_version"`
	Trust              string               `json:"trust"`
	VerifiedBy         string               `json:"verified_by"`
	VerifiedAt         *time.Time           `json:"verified_at"`
	LatestVerification *verificationSummary `json:"latest_verification"`
	Confidence         float64              `json:"confidence"`
	SourceHash         string               `json:"source_hash"`
	ContentHash        string               `json:"content_hash"`
	UpdatedAt          *time.Time           `json:"updated_at,omitempty"`
	CompletedAt        *time.Time           `json:"completed_at,omitempty"`
	LastError          string               `json:"last_error,omitempty"`
}

type distillDocsResponse struct {
	Data   []distillDocSummary `json:"data"`
	Total  int                 `json:"total"`
	Limit  int                 `json:"limit"`
	Offset int                 `json:"offset"`
}

type distillDocResponse struct {
	ID                          string               `json:"id"`
	CVEID                       string               `json:"cve_id"`
	Status                      string               `json:"status"`
	Version                     int                  `json:"version"`
	SourceHash                  string               `json:"source_hash"`
	Model                       string               `json:"model"`
	PromptVersion               string               `json:"prompt_version"`
	SchemaVersion               string               `json:"schema_version"`
	ProviderProfileID           string               `json:"provider_profile_id"`
	ProviderName                string               `json:"provider_name"`
	Trust                       string               `json:"trust"`
	VerifiedBy                  string               `json:"verified_by"`
	VerifiedAt                  *time.Time           `json:"verified_at"`
	LatestVerification          *verificationSummary `json:"latest_verification"`
	LicenseNote                 string               `json:"license_note"`
	ContentHash                 string               `json:"content_hash"`
	KnowledgeItemID             string               `json:"knowledge_item_id"`
	Title                       string               `json:"title"`
	VulnClass                   string               `json:"vuln_class"`
	CWE                         []string             `json:"cwe"`
	CAPEC                       []string             `json:"capec"`
	RootCause                   string               `json:"root_cause"`
	AffectedComponent           string               `json:"affected_component"`
	Preconditions               []string             `json:"preconditions"`
	AttackPrimitive             string               `json:"attack_primitive"`
	DataFlow                    string               `json:"data_flow"`
	ExploitationMethodology     []string             `json:"exploitation_methodology"`
	MethodologyText             string               `json:"methodology_text"`
	Constraints                 []string             `json:"constraints"`
	FailureModes                []string             `json:"failure_modes"`
	Detection                   string               `json:"detection"`
	Remediation                 string               `json:"remediation"`
	References                  json.RawMessage      `json:"references"`
	FutureTargetHypotheses      []string             `json:"future_target_hypotheses"`
	UnresolvedGaps              []string             `json:"unresolved_gaps"`
	Sources                     json.RawMessage      `json:"sources"`
	Provenance                  json.RawMessage      `json:"provenance"`
	DocJSON                     string               `json:"doc_json"`
	Confidence                  float64              `json:"confidence"`
	Attempts                    int                  `json:"attempts"`
	LastError                   string               `json:"last_error"`
	LastRunID                   string               `json:"last_run_id"`
	CreatedAt                   time.Time            `json:"created_at"`
	UpdatedAt                   time.Time            `json:"updated_at"`
	CompletedAt                 time.Time            `json:"completed_at"`
	CWEJSON                     string               `json:"cwe_json"`
	CAPECJSON                   string               `json:"capec_json"`
	PreconditionsJSON           string               `json:"preconditions_json"`
	ExploitationMethodologyJSON string               `json:"exploitation_methodology_json"`
	ConstraintsJSON             string               `json:"constraints_json"`
	FailureModesJSON            string               `json:"failure_modes_json"`
	ReferencesJSON              string               `json:"references_json"`
	FutureTargetHypothesesJSON  string               `json:"future_target_hypotheses_json"`
	UnresolvedGapsJSON          string               `json:"unresolved_gaps_json"`
	SourcesJSON                 string               `json:"sources_json"`
	ProvenanceJSON              string               `json:"provenance_json"`
	Ideas                       []distillDocIdea     `json:"ideas"`
}

type distillDocIdea struct {
	ID                 string               `json:"id"`
	DocID              string               `json:"doc_id"`
	CVEID              string               `json:"cve_id"`
	VulnClass          string               `json:"vuln_class"`
	Title              string               `json:"title"`
	PatternType        string               `json:"pattern_type"`
	AppliesWhen        []string             `json:"applies_when"`
	TargetClues        []string             `json:"target_clues"`
	SourceCodeSignals  []string             `json:"source_code_signals"`
	GrepHeuristics     []string             `json:"grep_heuristics"`
	AttackHypothesis   string               `json:"attack_hypothesis"`
	SuggestedProbes    []attackkb.Probe     `json:"suggested_probes"`
	Citations          []attackkb.Citation  `json:"citations"`
	Tools              []string             `json:"tools"`
	CWE                []string             `json:"cwe"`
	CAPEC              []string             `json:"capec"`
	AttackTechniqueIDs []string             `json:"attack_technique_ids"`
	Confidence         float64              `json:"confidence"`
	Trust              string               `json:"trust"`
	VerifiedBy         string               `json:"verified_by"`
	VerifiedAt         *time.Time           `json:"verified_at"`
	LatestVerification *verificationSummary `json:"latest_verification"`
	ContentHash        string               `json:"content_hash"`
	KnowledgeItemID    string               `json:"knowledge_item_id"`
	Provenance         json.RawMessage      `json:"provenance"`
	CreatedAt          time.Time            `json:"created_at"`
	UpdatedAt          time.Time            `json:"updated_at"`
}

type distillDocDetailResponse struct {
	Doc                distillDocResponse   `json:"doc"`
	Ideas              []distillDocIdea     `json:"ideas"`
	Citations          json.RawMessage      `json:"citations"`
	Provenance         json.RawMessage      `json:"provenance"`
	KnowledgeItemID    string               `json:"knowledge_item_id"`
	Status             string               `json:"status"`
	Stale              bool                 `json:"stale"`
	Untrusted          bool                 `json:"untrusted"`
	Trust              string               `json:"trust"`
	VerifiedBy         string               `json:"verified_by"`
	VerifiedAt         *time.Time           `json:"verified_at"`
	LatestVerification *verificationSummary `json:"latest_verification"`
}

type distillIdeaListItem struct {
	attackkb.Item
	VerifiedBy         string               `json:"verified_by"`
	VerifiedAt         *time.Time           `json:"verified_at"`
	LatestVerification *verificationSummary `json:"latest_verification"`
}

type distillIdeaDetailResponse struct {
	attackkb.GetResult
	VerifiedBy         string               `json:"verified_by"`
	VerifiedAt         *time.Time           `json:"verified_at"`
	LatestVerification *verificationSummary `json:"latest_verification"`
}

type distillIdeasResponse struct {
	SchemaVersion string                `json:"schema_version"`
	Items         []distillIdeaListItem `json:"items"`
	Total         int                   `json:"total"`
	Limit         int                   `json:"limit"`
	Offset        int                   `json:"offset"`
	Truncated     bool                  `json:"truncated"`
	Untrusted     bool                  `json:"untrusted"`
	Trust         string                `json:"trust"`
	NoSecrets     bool                  `json:"no_secrets"`
	FreshnessNote string                `json:"freshness_note"`
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

type distillSettingsUpdateRequest struct {
	Enabled           *bool   `json:"enabled"`
	ProviderProfileID *string `json:"provider_profile_id"`
	Model             *string `json:"model"`
	PromptVersion     *string `json:"prompt_version"`
	MaxOutputTokens   *int    `json:"max_output_tokens"`
	TokenBudgetPerRun *int    `json:"token_budget_per_run"`
	MaxBacklog        *int    `json:"max_backlog"`
	BatchSize         *int    `json:"batch_size"`
	MaxAttempts       *int    `json:"max_attempts"`
}

func (s *Server) requireDistiller(w http.ResponseWriter) bool {
	if s.deps.Store == nil || s.deps.Distiller == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "distiller is not configured")
		return false
	}
	return true
}

func (s *Server) loadDistillSettings(ctx context.Context) (domain.DistillSettings, error) {
	st, err := s.deps.Store.GetDistillSettings(ctx)
	if err != nil {
		return domain.DistillSettings{}, err
	}
	if st == nil {
		def := domain.DefaultDistillSettings()
		return def, nil
	}
	normalized := domain.NormalizeDistillSettings(*st)
	normalized.ProviderProfileID = strings.TrimSpace(normalized.ProviderProfileID)
	normalized.Model = strings.TrimSpace(normalized.Model)
	if strings.TrimSpace(normalized.UpdatedBy) == "" {
		normalized.UpdatedBy = distillActor
	}
	return normalized, nil
}

func (s *Server) distillProfile(ctx context.Context, providerID string) (*domain.ProviderProfile, error) {
	providerID = strings.TrimSpace(providerID)
	if providerID == "" {
		return nil, nil
	}
	profile, err := s.deps.Store.GetProviderProfile(ctx, providerID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return profile, nil
}

func distillStatusCountsFrom(stats domain.DistillCorpusStats) distillStatusCounts {
	return distillStatusCounts{
		Ready:       stats.Ready,
		Pending:     stats.Pending,
		Running:     stats.Running,
		NeedsReview: stats.NeedsReview,
		Failed:      stats.Failed,
		Stale:       stats.Stale,
		QueueActive: stats.QueueActive,
	}
}

func timePtr(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	utc := value.UTC()
	return &utc
}

func (s *Server) distillSettingsResponseFor(ctx context.Context, st domain.DistillSettings) (distillSettingsResponse, error) {
	stats, err := s.deps.Distiller.Status(ctx)
	if err != nil {
		return distillSettingsResponse{}, err
	}
	profile, err := s.distillProfile(ctx, st.ProviderProfileID)
	if err != nil {
		return distillSettingsResponse{}, err
	}
	providerName := ""
	models := []string{}
	if profile != nil {
		providerName = profile.Name
		models = append(models, profile.Models...)
		if models == nil {
			models = []string{}
		}
	}
	return distillSettingsResponse{
		Enabled:           st.Enabled,
		ProviderProfileID: st.ProviderProfileID,
		ProviderName:      providerName,
		Model:             st.Model,
		Models:            models,
		PromptVersion:     st.PromptVersion,
		MaxOutputTokens:   st.MaxOutputTokens,
		TokenBudgetPerRun: st.TokenBudgetPerRun,
		MaxBacklog:        st.MaxBacklog,
		BatchSize:         st.BatchSize,
		MaxAttempts:       st.MaxAttempts,
		Paused:            st.Paused,
		LastRunAt:         timePtr(st.LastRunAt),
		Status:            distillStatusCountsFrom(stats),
		UpdatedAt:         st.UpdatedAt,
		UpdatedBy:         st.UpdatedBy,
	}, nil
}

// validateDistillSettingsUpdate applies the spec rules. A disabled profile may
// be saved with a provider selected but no model yet; enabled settings and any
// concrete model selection still go through the service's provider/model checks.
func (s *Server) validateDistillSettingsUpdate(ctx context.Context, st domain.DistillSettings) error {
	providerID := strings.TrimSpace(st.ProviderProfileID)
	if !st.Enabled && providerID != "" && strings.TrimSpace(st.Model) == "" {
		if err := domain.NormalizeDistillSettings(st).Validate(); err != nil {
			return err
		}
		profile, err := s.deps.Store.GetProviderProfile(ctx, providerID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: provider profile not found", distill.ErrProviderNotFound)
			}
			return fmt.Errorf("%w: load provider profile", distill.ErrDistillerUnavailable)
		}
		if !strings.EqualFold(strings.TrimSpace(profile.Status), "active") {
			return fmt.Errorf("%w: provider profile is not active", distill.ErrProviderInvalid)
		}
		if !profile.Protocol.Valid() {
			return fmt.Errorf("%w: provider profile has an unsupported protocol", distill.ErrProviderInvalid)
		}
		return nil
	}
	return s.deps.Distiller.ValidateSettings(ctx, st)
}

func (s *Server) getDistillSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	st, err := s.loadDistillSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp, err := s.distillSettingsResponseFor(r.Context(), st)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateDistillSettingsRequestRanges(req distillSettingsUpdateRequest) error {
	if req.PromptVersion != nil && strings.TrimSpace(*req.PromptVersion) != domain.DistillPromptVersionV1 {
		return fmt.Errorf("prompt_version %q is not supported", strings.TrimSpace(*req.PromptVersion))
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
	return nil
}

func (s *Server) updateDistillSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	var req distillSettingsUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateDistillSettingsRequestRanges(req); err != nil {
		writeError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	st, err := s.loadDistillSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	previous := st
	changed := map[string]any{}
	if req.Enabled != nil {
		st.Enabled = *req.Enabled
	}
	if req.ProviderProfileID != nil {
		st.ProviderProfileID = strings.TrimSpace(*req.ProviderProfileID)
	}
	if req.Model != nil {
		st.Model = strings.TrimSpace(*req.Model)
	}
	if req.PromptVersion != nil {
		st.PromptVersion = strings.TrimSpace(*req.PromptVersion)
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
	if st.Enabled != previous.Enabled {
		changed["enabled"] = st.Enabled
	}
	if st.ProviderProfileID != previous.ProviderProfileID {
		changed["provider_profile_id"] = st.ProviderProfileID
	}
	if st.Model != previous.Model {
		changed["model"] = st.Model
	}
	if st.PromptVersion != previous.PromptVersion {
		changed["prompt_version"] = st.PromptVersion
	}
	if st.MaxOutputTokens != previous.MaxOutputTokens {
		changed["max_output_tokens"] = st.MaxOutputTokens
	}
	if st.TokenBudgetPerRun != previous.TokenBudgetPerRun {
		changed["token_budget_per_run"] = st.TokenBudgetPerRun
	}
	if st.MaxBacklog != previous.MaxBacklog {
		changed["max_backlog"] = st.MaxBacklog
	}
	if st.BatchSize != previous.BatchSize {
		changed["batch_size"] = st.BatchSize
	}
	if st.MaxAttempts != previous.MaxAttempts {
		changed["max_attempts"] = st.MaxAttempts
	}
	if err := s.validateDistillSettingsUpdate(r.Context(), st); err != nil {
		if errors.Is(err, distill.ErrDistillerUnavailable) {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeError(w, http.StatusBadRequest, "validation_failed", sanitizeDistillMessage(err.Error()))
		return
	}
	now := s.deps.Now().UTC()
	st.UpdatedAt = now
	st.UpdatedBy = distillActor
	if err := s.deps.Store.UpsertDistillSettings(r.Context(), st); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	reloaded, err := s.loadDistillSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp, err := s.distillSettingsResponseFor(r.Context(), reloaded)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordOperatorAuditEvent(r, distillAuditSettingsUpdated, map[string]any{
		"changed": changed,
	}, now)
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// Status and runs
// ---------------------------------------------------------------------------

func (s *Server) listAllDistillRuns(ctx context.Context) ([]domain.DistillRun, error) {
	limit := distillPageMax
	offset := 0
	out := []domain.DistillRun{}
	for {
		page, total, err := s.deps.Store.ListDistillRuns(ctx, limit, offset)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) == 0 || offset+len(page) >= total {
			return out, nil
		}
		offset += len(page)
		if offset > distillPageOffsetMax {
			return out, nil
		}
	}
}

func distillRunCountsFrom(runs []domain.DistillRun) distillRunCounts {
	var counts distillRunCounts
	for _, run := range runs {
		switch run.Status {
		case domain.DistillRunQueued:
			counts.Queued++
		case domain.DistillRunRunning:
			counts.Running++
		case domain.DistillRunCompleted:
			counts.Completed++
		case domain.DistillRunFailed:
			counts.Failed++
		case domain.DistillRunPartial:
			counts.Partial++
		}
	}
	return counts
}

func distillCVEIDs(raw string) []string {
	out := []string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func distillRunResponseFrom(run domain.DistillRun) distillRunResponse {
	return distillRunResponse{
		ID:            run.ID,
		Trigger:       string(run.Trigger),
		Status:        string(run.Status),
		RequestedBy:   run.RequestedBy,
		Model:         run.Model,
		PromptVersion: run.PromptVersion,
		CVEIDs:        distillCVEIDs(run.CVEIDsJSON),
		DocsCompiled:  run.DocsCompiled,
		DocsSkipped:   run.DocsSkipped,
		DocsFailed:    run.DocsFailed,
		TokensInput:   run.TokensInput,
		TokensOutput:  run.TokensOutput,
		Error:         sanitizeDistillMessage(run.Error),
		StartedAt:     run.StartedAt,
		CompletedAt:   run.CompletedAt,
		CreatedAt:     run.CreatedAt,
		UpdatedAt:     run.UpdatedAt,
	}
}

func (s *Server) getDistillStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	st, err := s.loadDistillSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	stats, err := s.deps.Distiller.Status(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	runs, err := s.listAllDistillRuns(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	var lastRun *distillRunResponse
	if stats.LastRun != nil {
		resp := distillRunResponseFrom(*stats.LastRun)
		lastRun = &resp
	}
	writeJSON(w, http.StatusOK, distillStatusResponse{
		Enabled: st.Enabled,
		Paused:  st.Paused,
		Status:  distillStatusCountsFrom(stats),
		Runs:    distillRunCountsFrom(runs),
		LastRun: lastRun,
	})
}

func parseDistillPage(raw string, def, min, max int) (int, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return def, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, errors.New("must be an integer")
	}
	if parsed < min || parsed > max {
		return 0, fmt.Errorf("must be between %d and %d", min, max)
	}
	return parsed, nil
}

func (s *Server) listDistillRuns(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	q := r.URL.Query()
	limit, err := parseDistillPage(q.Get("limit"), distillPageDefault, 1, distillPageMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "limit "+err.Error())
		return
	}
	offset, err := parseDistillPage(q.Get("offset"), 0, 0, distillPageOffsetMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "offset "+err.Error())
		return
	}
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status != "" && !domain.DistillRunStatus(status).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "status is invalid")
		return
	}
	if status == "" {
		runs, total, err := s.deps.Store.ListDistillRuns(r.Context(), limit, offset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		out := make([]distillRunResponse, 0, len(runs))
		for _, run := range runs {
			out = append(out, distillRunResponseFrom(run))
		}
		writeJSON(w, http.StatusOK, distillRunsResponse{Data: out, Total: total, Limit: limit, Offset: offset})
		return
	}
	all, err := s.listAllDistillRuns(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	filtered := make([]domain.DistillRun, 0, len(all))
	for _, run := range all {
		if string(run.Status) == status {
			filtered = append(filtered, run)
		}
	}
	total := len(filtered)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	out := make([]distillRunResponse, 0, end-start)
	for _, run := range filtered[start:end] {
		out = append(out, distillRunResponseFrom(run))
	}
	writeJSON(w, http.StatusOK, distillRunsResponse{Data: out, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) getDistillRun(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" || len(id) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "id is invalid")
		return
	}
	run, err := s.deps.Store.GetDistillRun(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "run not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	resp := distillRunResponseFrom(*run)
	resp.Docs = []distillDocSummary{}
	for _, cveID := range resp.CVEIDs {
		doc, derr := s.deps.Store.GetDistillDocByCVE(r.Context(), cveID)
		if derr != nil {
			if errors.Is(derr, store.ErrNotFound) {
				continue
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		summary, serr := s.distillDocSummaryFor(r.Context(), *doc, map[string]string{})
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		resp.Docs = append(resp.Docs, summary)
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// Docs
// ---------------------------------------------------------------------------

func (s *Server) distillDocSummaryFor(ctx context.Context, doc domain.DistillDoc, providerNames map[string]string) (distillDocSummary, error) {
	ideas, err := s.deps.Store.DistillDocIdeas(ctx, doc.ID)
	if err != nil {
		return distillDocSummary{}, err
	}
	providerName := ""
	if doc.ProviderProfileID != "" {
		if cached, ok := providerNames[doc.ProviderProfileID]; ok {
			providerName = cached
		} else {
			profile, perr := s.distillProfile(ctx, doc.ProviderProfileID)
			if perr != nil {
				return distillDocSummary{}, perr
			}
			if profile != nil {
				providerName = profile.Name
			}
			providerNames[doc.ProviderProfileID] = providerName
		}
	}
	latestVerification, err := s.latestVerificationSummaryForCVE(ctx, doc.CVEID)
	if err != nil {
		return distillDocSummary{}, err
	}
	return distillDocSummary{
		ID:                 doc.ID,
		CVEID:              doc.CVEID,
		Status:             string(doc.Status),
		Version:            doc.Version,
		Title:              doc.Title,
		VulnClass:          doc.VulnClass,
		Stale:              doc.Status == domain.DistillStatusStale,
		IdeaCount:          len(ideas),
		ProviderName:       providerName,
		Model:              doc.Model,
		PromptVersion:      doc.PromptVersion,
		Trust:              string(doc.EffectiveTrust()),
		VerifiedBy:         string(doc.EffectiveVerifiedBy()),
		VerifiedAt:         timePtr(doc.VerifiedAt),
		LatestVerification: latestVerification,
		Confidence:         doc.Confidence,
		SourceHash:         doc.SourceHash,
		ContentHash:        doc.ContentHash,
		UpdatedAt:          timePtr(doc.UpdatedAt),
		CompletedAt:        timePtr(doc.CompletedAt),
		LastError:          sanitizeDistillMessage(doc.LastError),
	}, nil
}

func (s *Server) listDistillDocs(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	q := r.URL.Query()
	limit, err := parseDistillPage(q.Get("limit"), distillPageDefault, 1, distillPageMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "limit "+err.Error())
		return
	}
	offset, err := parseDistillPage(q.Get("offset"), 0, 0, distillPageOffsetMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "offset "+err.Error())
		return
	}
	filter := domain.DistillDocFilter{Limit: limit, Offset: offset}
	if raw := strings.ToLower(strings.TrimSpace(q.Get("status"))); raw != "" {
		status := domain.DistillStatus(raw)
		if !status.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "status is invalid")
			return
		}
		filter.Status = status
	}
	if raw := strings.ToLower(strings.TrimSpace(q.Get("trust"))); raw != "" {
		trust := domain.KnowledgeTrust(raw)
		if !trust.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "trust is invalid")
			return
		}
		filter.Trust = trust
	}
	if raw := strings.TrimSpace(q.Get("cve_id")); raw != "" {
		cveID, cerr := normalizeDistillCVE(raw)
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", cerr.Error())
			return
		}
		filter.CVEID = cveID
	}
	docs, total, err := s.deps.Store.ListDistillDocs(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	providerNames := map[string]string{}
	out := make([]distillDocSummary, 0, len(docs))
	for _, doc := range docs {
		summary, serr := s.distillDocSummaryFor(r.Context(), doc, providerNames)
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		out = append(out, summary)
	}
	writeJSON(w, http.StatusOK, distillDocsResponse{Data: out, Total: total, Limit: limit, Offset: offset})
}

func distillStringList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil || values == nil {
		return []string{}
	}
	return values
}

func distillRawArray(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !json.Valid([]byte(trimmed)) || trimmed[0] != '[' {
		return json.RawMessage("[]")
	}
	return json.RawMessage(trimmed)
}

func distillRawObject(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !json.Valid([]byte(trimmed)) || trimmed[0] != '{' {
		return json.RawMessage("{}")
	}
	return json.RawMessage(trimmed)
}

func distillProvenanceWithProvider(raw, providerName string) json.RawMessage {
	prov := map[string]any{}
	if trimmed := strings.TrimSpace(raw); trimmed != "" && json.Valid([]byte(trimmed)) {
		_ = json.Unmarshal([]byte(trimmed), &prov)
	}
	if prov == nil {
		prov = map[string]any{}
	}
	if strings.TrimSpace(providerName) != "" {
		if existing, _ := prov["provider_name"].(string); strings.TrimSpace(existing) == "" {
			prov["provider_name"] = providerName
		}
	}
	encoded, err := json.Marshal(prov)
	if err != nil {
		return json.RawMessage("{}")
	}
	return encoded
}

func distillProbes(raw string) []attackkb.Probe {
	if strings.TrimSpace(raw) == "" {
		return []attackkb.Probe{}
	}
	var values []attackkb.Probe
	if err := json.Unmarshal([]byte(raw), &values); err != nil || values == nil {
		return []attackkb.Probe{}
	}
	return values
}

func distillCitations(raw string) []attackkb.Citation {
	if strings.TrimSpace(raw) == "" {
		return []attackkb.Citation{}
	}
	var values []attackkb.Citation
	if err := json.Unmarshal([]byte(raw), &values); err != nil || values == nil {
		return []attackkb.Citation{}
	}
	return values
}

func distillIdeaResponseFrom(idea domain.AttackIdea, latest *verificationSummary) distillDocIdea {
	return distillDocIdea{
		ID:                 idea.ID,
		DocID:              idea.DocID,
		CVEID:              idea.CVEID,
		VulnClass:          idea.VulnClass,
		Title:              idea.Title,
		PatternType:        idea.PatternType,
		AppliesWhen:        distillStringList(idea.AppliesWhenJSON),
		TargetClues:        distillStringList(idea.TargetCluesJSON),
		SourceCodeSignals:  distillStringList(idea.SourceCodeSignalsJSON),
		GrepHeuristics:     distillStringList(idea.GrepHeuristicsJSON),
		AttackHypothesis:   idea.AttackHypothesis,
		SuggestedProbes:    distillProbes(idea.SuggestedProbesJSON),
		Citations:          distillCitations(idea.CitationsJSON),
		Tools:              distillStringList(idea.ToolsJSON),
		CWE:                distillStringList(idea.CWEJSON),
		CAPEC:              distillStringList(idea.CAPECJSON),
		AttackTechniqueIDs: distillStringList(idea.AttackTechniqueIDsJSON),
		Confidence:         idea.Confidence,
		Trust:              string(idea.EffectiveTrust()),
		VerifiedBy:         string(idea.EffectiveVerifiedBy()),
		VerifiedAt:         timePtr(idea.VerifiedAt),
		LatestVerification: latest,
		ContentHash:        idea.ContentHash,
		KnowledgeItemID:    idea.KnowledgeItemID,
		Provenance:         distillRawObject(idea.ProvenanceJSON),
		CreatedAt:          idea.CreatedAt,
		UpdatedAt:          idea.UpdatedAt,
	}
}

func parseDistillTimePtr(raw string) *time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func (s *Server) distillDocResponseFor(ctx context.Context, doc domain.DistillDoc) (distillDocResponse, error) {
	profileName := ""
	profile, err := s.distillProfile(ctx, doc.ProviderProfileID)
	if err != nil {
		return distillDocResponse{}, err
	}
	if profile != nil {
		profileName = profile.Name
	}
	latestVerification, err := s.latestVerificationSummaryForCVE(ctx, doc.CVEID)
	if err != nil {
		return distillDocResponse{}, err
	}
	ideas := make([]distillDocIdea, 0, len(doc.Ideas))
	for _, idea := range doc.Ideas {
		ideas = append(ideas, distillIdeaResponseFrom(idea, latestVerification))
	}
	return distillDocResponse{
		ID:                          doc.ID,
		CVEID:                       doc.CVEID,
		Status:                      string(doc.Status),
		Version:                     doc.Version,
		SourceHash:                  doc.SourceHash,
		Model:                       doc.Model,
		PromptVersion:               doc.PromptVersion,
		SchemaVersion:               doc.SchemaVersion,
		ProviderProfileID:           doc.ProviderProfileID,
		ProviderName:                profileName,
		Trust:                       string(doc.EffectiveTrust()),
		VerifiedBy:                  string(doc.EffectiveVerifiedBy()),
		VerifiedAt:                  timePtr(doc.VerifiedAt),
		LatestVerification:          latestVerification,
		LicenseNote:                 doc.LicenseNote,
		ContentHash:                 doc.ContentHash,
		KnowledgeItemID:             doc.KnowledgeItemID,
		Title:                       doc.Title,
		VulnClass:                   doc.VulnClass,
		CWE:                         distillStringList(doc.CWEJSON),
		CAPEC:                       distillStringList(doc.CAPECJSON),
		RootCause:                   doc.RootCause,
		AffectedComponent:           doc.AffectedComponent,
		Preconditions:               distillStringList(doc.PreconditionsJSON),
		AttackPrimitive:             doc.AttackPrimitive,
		DataFlow:                    doc.DataFlow,
		ExploitationMethodology:     distillStringList(doc.ExploitationMethodologyJSON),
		MethodologyText:             doc.MethodologyText,
		Constraints:                 distillStringList(doc.ConstraintsJSON),
		FailureModes:                distillStringList(doc.FailureModesJSON),
		Detection:                   doc.Detection,
		Remediation:                 doc.Remediation,
		References:                  distillRawArray(doc.ReferencesJSON),
		FutureTargetHypotheses:      distillStringList(doc.FutureTargetHypothesesJSON),
		UnresolvedGaps:              distillStringList(doc.UnresolvedGapsJSON),
		Sources:                     distillRawArray(doc.SourcesJSON),
		Provenance:                  distillProvenanceWithProvider(doc.ProvenanceJSON, profileName),
		DocJSON:                     doc.DocJSON,
		Confidence:                  doc.Confidence,
		Attempts:                    doc.Attempts,
		LastError:                   sanitizeDistillMessage(doc.LastError),
		LastRunID:                   doc.LastRunID,
		CreatedAt:                   doc.CreatedAt,
		UpdatedAt:                   doc.UpdatedAt,
		CompletedAt:                 doc.CompletedAt,
		CWEJSON:                     doc.CWEJSON,
		CAPECJSON:                   doc.CAPECJSON,
		PreconditionsJSON:           doc.PreconditionsJSON,
		ExploitationMethodologyJSON: doc.ExploitationMethodologyJSON,
		ConstraintsJSON:             doc.ConstraintsJSON,
		FailureModesJSON:            doc.FailureModesJSON,
		ReferencesJSON:              doc.ReferencesJSON,
		FutureTargetHypothesesJSON:  doc.FutureTargetHypothesesJSON,
		UnresolvedGapsJSON:          doc.UnresolvedGapsJSON,
		SourcesJSON:                 doc.SourcesJSON,
		ProvenanceJSON:              doc.ProvenanceJSON,
		Ideas:                       ideas,
	}, nil
}

func (s *Server) getDistillDoc(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	cveID, err := normalizeDistillCVE(chi.URLParam(r, "cve_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	doc, err := s.deps.Store.GetDistillDocByCVE(r.Context(), cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "distiller document not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	docResp, err := s.distillDocResponseFor(r.Context(), *doc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, distillDocDetailResponse{
		Doc:                docResp,
		Ideas:              docResp.Ideas,
		Citations:          distillRawArray(doc.ReferencesJSON),
		Provenance:         docResp.Provenance,
		KnowledgeItemID:    doc.KnowledgeItemID,
		Status:             string(doc.Status),
		Stale:              doc.Status == domain.DistillStatusStale,
		Untrusted:          true,
		Trust:              string(doc.EffectiveTrust()),
		VerifiedBy:         docResp.VerifiedBy,
		VerifiedAt:         docResp.VerifiedAt,
		LatestVerification: docResp.LatestVerification,
	})
}

func (s *Server) deleteDistillDoc(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	cveID, err := normalizeDistillCVE(chi.URLParam(r, "cve_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	doc, err := s.deps.Store.GetDistillDocByCVE(r.Context(), cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cve_not_found", "distiller document not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.deps.Distiller.DeleteDoc(r.Context(), cveID); err != nil {
		switch {
		case errors.Is(err, distill.ErrDistillCVENotFound), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "cve_not_found", "distiller document not found")
		case errors.Is(err, distill.ErrDistillerUnavailable):
			writeError(w, http.StatusServiceUnavailable, "distiller_unavailable", "distiller is not configured")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	now := s.deps.Now().UTC()
	s.recordOperatorAuditEvent(r, distillAuditDocDeleted, map[string]any{
		"cve_id":             cveID,
		"doc_id":             doc.ID,
		"version":            doc.Version,
		"content_hash":       doc.ContentHash,
		"idea_count":         len(doc.Ideas),
		"knowledge_item_ids": len(docKnowledgeItemIDsForAudit(*doc)),
	}, now)
	w.WriteHeader(http.StatusNoContent)
}

func docKnowledgeItemIDsForAudit(doc domain.DistillDoc) []string {
	ids := []string{}
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	add(doc.KnowledgeItemID)
	for _, idea := range doc.Ideas {
		add(idea.KnowledgeItemID)
	}
	return ids
}

// ---------------------------------------------------------------------------
// Compile and batch
// ---------------------------------------------------------------------------

type distillCompileRequest struct {
	CVEID string `json:"cve_id"`
	Force bool   `json:"force"`
}

type distillCompileResponse struct {
	RunID  string `json:"run_id"`
	JobID  string `json:"job_id"`
	CVEID  string `json:"cve_id"`
	Status string `json:"status"`
}

type distillBatchRequest struct {
	CVEIDs []string `json:"cve_ids"`
	Limit  *int     `json:"limit"`
	Force  bool     `json:"force"`
}

type distillBatchResponse struct {
	RunID    string   `json:"run_id"`
	Enqueued int      `json:"enqueued"`
	Skipped  int      `json:"skipped"`
	CVEIDs   []string `json:"cve_ids"`
}

func normalizeDistillCVE(raw string) (string, error) {
	id := strings.ToUpper(strings.TrimSpace(raw))
	if !kbCVEIDRe.MatchString(id) {
		return "", errors.New("cve_id must match CVE-YYYY-NNNN")
	}
	return id, nil
}

func sanitizeDistillMessage(raw string) string {
	raw = intel.RedactSecrets(raw, nil)
	raw = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(raw)
	raw = strings.Join(strings.Fields(raw), " ")
	if !utf8.ValidString(raw) {
		return ""
	}
	runes := []rune(raw)
	if len(runes) > distillStatusErrorRunes {
		raw = string(runes[:distillStatusErrorRunes])
	}
	return strings.TrimSpace(raw)
}

func (s *Server) writeDistillCompileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, distill.ErrDistillCVENotFound), errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "cve_not_found", "CVE not found")
	case errors.Is(err, distill.ErrProviderNotFound), errors.Is(err, distill.ErrProviderInvalid):
		writeError(w, http.StatusConflict, "provider_invalid", "distiller provider profile or model is invalid")
	case errors.Is(err, distill.ErrDistillerUnavailable):
		writeError(w, http.StatusConflict, "distiller_unavailable", "distiller is not configured")
	case errors.Is(err, distill.ErrDistillInputTooLarge):
		writeError(w, http.StatusBadRequest, "input_too_large", "CVE source bundle exceeds distiller limits")
	case errors.Is(err, distill.ErrDistillPublishConflict):
		writeError(w, http.StatusConflict, "publish_conflict", "distiller publish state changed")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) distillCompileSettings(ctx context.Context) (domain.DistillSettings, error) {
	st, err := s.loadDistillSettings(ctx)
	if err != nil {
		return domain.DistillSettings{}, err
	}
	if strings.TrimSpace(st.ProviderProfileID) == "" || strings.TrimSpace(st.Model) == "" {
		return domain.DistillSettings{}, fmt.Errorf("%w: provider and model are required", distill.ErrProviderInvalid)
	}
	if err := s.deps.Distiller.ValidateSettings(ctx, st); err != nil {
		return domain.DistillSettings{}, err
	}
	return st, nil
}

func (s *Server) compileDistill(w http.ResponseWriter, r *http.Request) {
	var req distillCompileRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	cveID, err := normalizeDistillCVE(req.CVEID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_cve_id", err.Error())
		return
	}
	if s.deps.Store == nil || s.deps.Distiller == nil || s.deps.DistillEnqueuer == nil {
		writeError(w, http.StatusConflict, "distiller_unavailable", "distiller is not configured")
		return
	}
	if _, err := s.deps.Store.GetKBCVE(r.Context(), cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cve_not_found", "CVE not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	st, err := s.distillCompileSettings(r.Context())
	if err != nil {
		s.writeDistillCompileError(w, err)
		return
	}
	runID := "drun_" + uuid.NewString()
	now := s.deps.Now().UTC()
	run := domain.DistillRun{
		ID:            runID,
		Trigger:       domain.DistillTriggerManual,
		Status:        domain.DistillRunQueued,
		RequestedBy:   distillActor,
		Model:         st.Model,
		PromptVersion: st.PromptVersion,
		CVEIDsJSON:    `["` + cveID + `"]`,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.deps.Store.CreateDistillRun(r.Context(), run); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	jobID, created, err := s.deps.DistillEnqueuer.EnqueueDistill(r.Context(), cveID, string(domain.DistillTriggerManual), runID, req.Force)
	if err != nil {
		run.Status = domain.DistillRunFailed
		run.Error = sanitizeDistillMessage(err.Error())
		run.CompletedAt = s.deps.Now().UTC()
		run.UpdatedAt = run.CompletedAt
		_ = s.deps.Store.UpdateDistillRun(r.Context(), run)
		s.writeDistillCompileError(w, err)
		return
	}
	status := "queued"
	if !created {
		status = s.activeDistillJobStatus(r, jobID)
	}
	s.recordOperatorAuditEvent(r, distillAuditCompileRequested, map[string]any{
		"run_id": runID,
		"job_id": jobID,
		"cve_id": cveID,
		"force":  req.Force,
	}, now)
	writeJSON(w, http.StatusAccepted, distillCompileResponse{
		RunID:  runID,
		JobID:  jobID,
		CVEID:  cveID,
		Status: status,
	})
}

func (s *Server) activeDistillJobStatus(r *http.Request, jobID string) string {
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return "queued"
	}
	jobs, err := s.deps.Store.ListActiveJobsByKind(r.Context(), "cve_distill")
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

func (s *Server) batchDistill(w http.ResponseWriter, r *http.Request) {
	var req distillBatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if s.deps.Store == nil || s.deps.Distiller == nil || s.deps.DistillEnqueuer == nil {
		writeError(w, http.StatusConflict, "distiller_unavailable", "distiller is not configured")
		return
	}
	st, err := s.loadDistillSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	limit := st.BatchSize
	if limit <= 0 {
		limit = domain.DistillDefaultBatchSize
	}
	if req.Limit != nil {
		limit = *req.Limit
		if limit < 1 || limit > distillBatchCap {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("limit must be between 1 and %d", distillBatchCap))
			return
		}
	}
	if limit > distillBatchCap {
		limit = distillBatchCap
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
	if len(req.CVEIDs) == 0 {
		candidates, cerr := s.deps.Store.ListDistillCandidateCVEs(r.Context(), limit)
		if cerr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		cveIDs = candidates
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
	runID, enqueued, skipped, err := s.deps.DistillEnqueuer.EnqueueDistillBatch(
		r.Context(), cveIDs, string(domain.DistillTriggerBatch), limitArg, req.Force)
	if err != nil {
		if errors.Is(err, distill.ErrDistillerUnavailable) {
			writeError(w, http.StatusConflict, "distiller_unavailable", "distiller is not configured")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := s.deps.Now().UTC()
	skipped += duplicates + overflow
	s.recordOperatorAuditEvent(r, distillAuditBatchRequested, map[string]any{
		"run_id":    runID,
		"enqueued":  enqueued,
		"skipped":   skipped,
		"requested": len(cveIDs),
		"force":     req.Force,
	}, now)
	writeJSON(w, http.StatusAccepted, distillBatchResponse{
		RunID:    runID,
		Enqueued: enqueued,
		Skipped:  skipped,
		CVEIDs:   cveIDs,
	})
}

// ---------------------------------------------------------------------------
// Pause, resume, promote and ideas
// ---------------------------------------------------------------------------

type distillControlResponse struct {
	Paused bool   `json:"paused"`
	Status string `json:"status"`
}

func (s *Server) setDistillPaused(w http.ResponseWriter, r *http.Request, paused bool) {
	if !s.requireDistiller(w) {
		return
	}
	now := s.deps.Now().UTC()
	if err := s.deps.Store.SetDistillSettingsPaused(r.Context(), paused, now, distillActor); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	kind := distillAuditResumed
	status := "resumed"
	if paused {
		kind = distillAuditPaused
		status = "paused"
	}
	s.recordOperatorAuditEvent(r, kind, map[string]any{"paused": paused}, now)
	writeJSON(w, http.StatusOK, distillControlResponse{Paused: paused, Status: status})
}

func (s *Server) pauseDistill(w http.ResponseWriter, r *http.Request) {
	s.setDistillPaused(w, r, true)
}

func (s *Server) resumeDistill(w http.ResponseWriter, r *http.Request) {
	s.setDistillPaused(w, r, false)
}

type distillPromoteRequest struct {
	Trust string `json:"trust"`
	Note  string `json:"note"`
}

type distillPromoteResponse struct {
	Trust              string               `json:"trust"`
	VerifiedBy         string               `json:"verified_by"`
	VerifiedAt         *time.Time           `json:"verified_at"`
	LatestVerification *verificationSummary `json:"latest_verification"`
	Doc                distillDocResponse   `json:"doc"`
}

func (s *Server) promoteDistillDoc(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	cveID, err := normalizeDistillCVE(chi.URLParam(r, "cve_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var req distillPromoteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.ToLower(strings.TrimSpace(req.Trust)) != string(domain.KnowledgeTrustVerified) {
		writeError(w, http.StatusBadRequest, "validation_failed", "trust must be verified")
		return
	}
	note := strings.TrimSpace(req.Note)
	noteLen := utf8.RuneCountInString(note)
	if noteLen < distillPromoteNoteMin || noteLen > distillPromoteNoteMax {
		writeError(w, http.StatusBadRequest, "validation_failed",
			fmt.Sprintf("note must be between %d and %d characters", distillPromoteNoteMin, distillPromoteNoteMax))
		return
	}
	existing, err := s.deps.Store.GetDistillDocByCVE(r.Context(), cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "cve_not_found", "distiller document not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if existing.Status != domain.DistillStatusReady ||
		existing.EffectiveTrust() != domain.KnowledgeTrustDerived {
		writeError(w, http.StatusConflict, "invalid_transition", "only a ready derived document can be promoted")
		return
	}
	doc, err := s.deps.Distiller.PromoteTrust(r.Context(), cveID, note)
	if err != nil {
		switch {
		case errors.Is(err, distill.ErrDistillCVENotFound), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "cve_not_found", "distiller document not found")
		case errors.Is(err, distill.ErrDistillPublishConflict):
			writeError(w, http.StatusConflict, "publish_conflict", "distiller document changed before promotion")
		case errors.Is(err, distill.ErrDistillerUnavailable):
			writeError(w, http.StatusServiceUnavailable, "distiller_unavailable", "distiller is not configured")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	docResp, err := s.distillDocResponseFor(r.Context(), doc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, distillPromoteResponse{
		Trust:              string(domain.KnowledgeTrustVerified),
		VerifiedBy:         docResp.VerifiedBy,
		VerifiedAt:         docResp.VerifiedAt,
		LatestVerification: docResp.LatestVerification,
		Doc:                docResp,
	})
}

func (s *Server) listDistillIdeas(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	q := r.URL.Query()
	limit, err := parseDistillPage(q.Get("limit"), distillPageDefault, 1, distillPageMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "limit "+err.Error())
		return
	}
	offset, err := parseDistillPage(q.Get("offset"), 0, 0, distillPageOffsetMax)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "offset "+err.Error())
		return
	}
	query := attackkb.SearchQuery{
		Query:         strings.TrimSpace(q.Get("query")),
		TargetContext: strings.TrimSpace(q.Get("target_context")),
		VulnClass:     strings.TrimSpace(q.Get("vuln_class")),
		CVEID:         strings.TrimSpace(q.Get("cve_id")),
		CWE:           strings.ToUpper(strings.TrimSpace(q.Get("cwe"))),
		Tool:          strings.TrimSpace(q.Get("tool")),
		Tactic:        strings.TrimSpace(q.Get("tactic")),
		Limit:         limit,
		Offset:        offset,
	}
	for _, stack := range q["stack"] {
		if trimmed := strings.TrimSpace(stack); trimmed != "" {
			query.Stack = append(query.Stack, trimmed)
		}
	}
	if query.CVEID != "" {
		cveID, cerr := normalizeDistillCVE(query.CVEID)
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", cerr.Error())
			return
		}
		query.CVEID = cveID
	}
	if query.Query == "" && query.TargetContext == "" && query.VulnClass == "" &&
		query.CVEID == "" && query.CWE == "" && query.Tool == "" && query.Tactic == "" &&
		len(query.Stack) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "a search term or filter is required")
		return
	}
	kb := attackkb.New(s.deps.Store)
	res, err := kb.Search(r.Context(), query)
	if err != nil {
		switch {
		case errors.Is(err, attackkb.ErrUnavailable):
			writeError(w, http.StatusServiceUnavailable, "unavailable", "attack corpus is not configured")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	items := res.Items
	if items == nil {
		items = []attackkb.Item{}
	}
	ideaItems, err := s.distillIdeaListItemsFor(r.Context(), items)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, distillIdeasResponse{
		SchemaVersion: attackkb.SchemaVersion,
		Items:         ideaItems,
		Total:         res.Total,
		Limit:         res.Limit,
		Offset:        res.Offset,
		Truncated:     res.Truncated,
		Untrusted:     true,
		Trust:         distillAggregateTrust(items),
		NoSecrets:     true,
		FreshnessNote: "Derived from the local CVE knowledge corpus; hypotheses are untrusted reference data. Verify on the authorized target.",
	})
}

func (s *Server) distillIdeaListItemsFor(ctx context.Context, items []attackkb.Item) ([]distillIdeaListItem, error) {
	out := make([]distillIdeaListItem, 0, len(items))
	verificationCache := map[string]*verificationSummary{}
	for _, item := range items {
		cveID := ""
		if len(item.CVEIDs) > 0 {
			cveID = strings.TrimSpace(item.CVEIDs[0])
		}
		var latest *verificationSummary
		if cveID != "" {
			if cached, ok := verificationCache[cveID]; ok {
				latest = cached
			} else {
				found, err := s.latestVerificationSummaryForCVE(ctx, cveID)
				if err != nil {
					return nil, err
				}
				verificationCache[cveID] = found
				latest = found
			}
		}
		out = append(out, distillIdeaListItem{
			Item:               item,
			VerifiedBy:         item.VerifiedBy,
			VerifiedAt:         parseDistillTimePtr(item.VerifiedAt),
			LatestVerification: latest,
		})
	}
	return out, nil
}

func distillAggregateTrust(items []attackkb.Item) string {
	rank := 0
	for _, item := range items {
		switch domain.KnowledgeTrust(item.Trust).Rank() {
		case 2:
			return string(domain.KnowledgeTrustVerified)
		case 1:
			rank = 1
		}
	}
	if rank == 1 {
		return string(domain.KnowledgeTrustDerived)
	}
	return string(domain.KnowledgeTrustUntrusted)
}

func (s *Server) getDistillIdea(w http.ResponseWriter, r *http.Request) {
	if !s.requireDistiller(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if !strings.HasPrefix(id, "idea_") && !strings.HasPrefix(id, "kdoc_") {
		writeError(w, http.StatusBadRequest, "bad_request", "id must be idea_* or kdoc_*")
		return
	}
	if len(id) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "id is invalid")
		return
	}
	kb := attackkb.New(s.deps.Store)
	res, err := kb.Get(r.Context(), id, true)
	if err != nil {
		switch {
		case errors.Is(err, attackkb.ErrNotFound), errors.Is(err, attackkb.ErrInvalid):
			writeError(w, http.StatusNotFound, "not_found", "attack corpus item not found")
		case errors.Is(err, attackkb.ErrUnavailable):
			writeError(w, http.StatusServiceUnavailable, "unavailable", "attack corpus is not configured")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	verifiedBy := strings.TrimSpace(res.Provenance.VerifiedBy)
	if verifiedBy == "" && res.Idea != nil {
		verifiedBy = strings.TrimSpace(res.Idea.VerifiedBy)
	}
	if verifiedBy == "" && res.Doc != nil {
		verifiedBy = strings.TrimSpace(res.Doc.VerifiedBy)
	}
	var verifiedAt *time.Time
	if res.Idea != nil {
		verifiedAt = parseDistillTimePtr(res.Idea.VerifiedAt)
	}
	if verifiedAt == nil {
		verifiedAt = parseDistillTimePtr(res.Provenance.VerifiedAt)
	}
	if verifiedAt == nil && res.Doc != nil {
		verifiedAt = parseDistillTimePtr(res.Doc.VerifiedAt)
	}
	cveID := strings.TrimSpace(res.Provenance.CVEID)
	if cveID == "" && res.Idea != nil && len(res.Idea.CVEIDs) > 0 {
		cveID = strings.TrimSpace(res.Idea.CVEIDs[0])
	}
	if cveID == "" && res.Doc != nil {
		cveID = strings.TrimSpace(res.Doc.CVEID)
	}
	var latest *verificationSummary
	if cveID != "" {
		found, verr := s.latestVerificationSummaryForCVE(r.Context(), cveID)
		if verr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		latest = found
	}
	writeJSON(w, http.StatusOK, distillIdeaDetailResponse{
		GetResult:          res,
		VerifiedBy:         verifiedBy,
		VerifiedAt:         verifiedAt,
		LatestVerification: latest,
	})
}
