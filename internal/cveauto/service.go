package cveauto

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/kb"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// CVE auto-research/verification service sentinels. API handlers map these
// with errors.Is; provider credentials never appear in any error.
var (
	ErrAutoVerifyUnavailable = errors.New("cveauto: service unavailable")
	ErrCVEKnowledgeNotFound  = errors.New("cveauto: CVE knowledge entry not found")
	ErrInvalidSettings       = errors.New("cveauto: invalid settings")
	ErrVerificationNotReady  = errors.New("cveauto: verification not ready")
)

const (
	researchReasonVerified                 = "verified"
	researchReasonResearchCache            = "research_cache"
	researchReasonPrimarySourceUnavailable = "primary_source_unavailable"
	researchReasonFailed                   = "research_failed"
	researchReasonRejected                 = "research_rejected"
	researchReasonCanceled                 = "context_canceled"
)

// ResearchOptions controls one research orchestration attempt.
type ResearchOptions struct {
	Trigger domain.DistillTrigger
	RunID   string
	Force   bool
	BatchID string
}

// ResearchResult is the bounded outcome of one research attempt. When Skipped
// is true (verified or research_cache), the doc binding fields identify the
// existing ready document so callers can enqueue a bound verify job.
type ResearchResult struct {
	CVEID                string               `json:"cve_id"`
	RunID                string               `json:"run_id"`
	DocID                string               `json:"doc_id"`
	DocVersion           int                  `json:"doc_version"`
	DocContentHash       string               `json:"doc_content_hash"`
	EvidenceManifestHash string               `json:"evidence_manifest_hash"`
	Status               domain.DistillStatus `json:"status"`
	Skipped              bool                 `json:"skipped"`
	Reason               string               `json:"reason,omitempty"`
	Warnings             []domain.AutoWarning `json:"warnings,omitempty"`
	UsageRecordIDs       []int64              `json:"usage_record_ids,omitempty"`
}

// EffectiveAutoVerifyConfig is the validated, resolved settings view for
// callers/wiring. Blank verifier profile/model settings inherit the research
// profile/model.
type EffectiveAutoVerifyConfig struct {
	ResearchProviderProfileID    string
	ResearchModel                string
	VerifierProviderProfileID    string
	VerifierModel                string
	ResearchPromptVersion        string
	VerifyPromptVersion          string
	Independence                 domain.VerifierIndependence
	VerifierIndependenceRequired domain.VerifierIndependencePolicy
	MaxOutputTokens              int
	MaxAttempts                  int
	EvidenceTTLHours             int
	AutoPromote                  bool
	MinVerifierConfidence        float64
	MinVerifierScore             float64
	MaxUnsupportedClaims         int
	MaxContradictions            int
}

// Service orchestrates evidence-grounded CVE research and publication. The
// Distiller owns the shared per-CVE lock registry and D1 publish path;
// cveauto falls back to a local lock registry only in unit tests with a nil
// Distiller.
type Service struct {
	Store      *store.Store
	KB         *kb.Service
	Artifacts  *artifacts.Store
	Lake       *distill.LakeIngestor
	Distiller  *distill.Service
	Agents     *agents.Set
	Sealer     *secrets.Sealer
	Redactor   *vault.Redactor
	Fetcher    *Fetcher
	Techniques func(ctx context.Context) ([]agents.DistillerTechnique, error)
	ProbeTools func() []string
	Promoter   AIPromoter
	Now        func() time.Time
	locks      *cveLockRegistry
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ValidateSettings applies documented settings ranges, prompt versions,
// provider profile/model validation (including verifier inheritance) and the
// independence policy. Errors are wrapped with ErrInvalidSettings and never
// include provider credentials.
func (s *Service) ValidateSettings(ctx context.Context, st domain.AutoVerifySettings) error {
	_, err := s.ResolveSettings(ctx, st)
	return err
}

// ResolveSettings validates settings and returns the effective research and
// verifier configuration. Blank verifier profile/model fields inherit the
// research values. Independence policy is validated against the configured
// models here for settings/validation callers; Verify recomputes it from the
// bound research run before applying the gate policy.
func (s *Service) ResolveSettings(ctx context.Context, st domain.AutoVerifySettings) (EffectiveAutoVerifyConfig, error) {
	return s.resolveSettings(ctx, st, true)
}

func (s *Service) resolveSettingsForVerify(ctx context.Context, st domain.AutoVerifySettings) (EffectiveAutoVerifyConfig, error) {
	return s.resolveSettings(ctx, st, false)
}

func (s *Service) resolveSettings(ctx context.Context, st domain.AutoVerifySettings, enforceIndependence bool) (EffectiveAutoVerifyConfig, error) {
	var cfg EffectiveAutoVerifyConfig
	if s == nil || s.Store == nil {
		return cfg, ErrAutoVerifyUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return cfg, err
	}
	st = domain.NormalizeAutoVerifySettings(st)
	if err := st.Validate(); err != nil {
		return cfg, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	}
	researchProfileID := strings.TrimSpace(st.ResearchProviderProfileID)
	researchModel := strings.TrimSpace(st.ResearchModel)
	if researchProfileID == "" {
		return cfg, fmt.Errorf("%w: research_provider_profile_id is required: %w", ErrInvalidSettings, distill.ErrProviderNotFound)
	}
	if researchModel == "" {
		return cfg, fmt.Errorf("%w: research_model is required: %w", ErrInvalidSettings, distill.ErrProviderInvalid)
	}
	researchProfile, err := s.validateProviderModel(ctx, researchProfileID, researchModel, "research")
	if err != nil {
		return cfg, err
	}
	verifierProfileID := strings.TrimSpace(st.VerifierProviderProfileID)
	if verifierProfileID == "" {
		verifierProfileID = researchProfileID
	}
	verifierModel := strings.TrimSpace(st.VerifierModel)
	if verifierModel == "" {
		verifierModel = researchModel
	}
	if verifierProfileID == researchProfileID {
		if err := validateProfileModel(researchProfile, verifierModel, "verifier"); err != nil {
			return cfg, err
		}
	} else {
		if _, err := s.validateProviderModel(ctx, verifierProfileID, verifierModel, "verifier"); err != nil {
			return cfg, err
		}
	}
	independence := domain.ComputeVerifierIndependence(researchProfileID, researchModel, verifierProfileID, verifierModel)
	policy := st.VerifierIndependenceRequired
	if !policy.Valid() {
		return cfg, fmt.Errorf("%w: verifier_independence_required %q is invalid", ErrInvalidSettings, policy)
	}
	if enforceIndependence && !independence.Satisfies(policy) {
		return cfg, fmt.Errorf("%w: verifier_independence_required %q is not satisfied (computed %q)", ErrInvalidSettings, policy, independence)
	}
	cfg = EffectiveAutoVerifyConfig{
		ResearchProviderProfileID:    researchProfileID,
		ResearchModel:                researchModel,
		VerifierProviderProfileID:    verifierProfileID,
		VerifierModel:                verifierModel,
		ResearchPromptVersion:        st.ResearchPromptVersion,
		VerifyPromptVersion:          st.VerifyPromptVersion,
		Independence:                 independence,
		VerifierIndependenceRequired: policy,
		MaxOutputTokens:              st.MaxOutputTokens,
		MaxAttempts:                  st.MaxAttempts,
		EvidenceTTLHours:             st.EvidenceTTLHours,
		AutoPromote:                  st.AutoPromote,
		MinVerifierConfidence:        st.MinVerifierConfidence,
		MinVerifierScore:             st.MinVerifierScore,
		MaxUnsupportedClaims:         st.MaxUnsupportedClaims,
		MaxContradictions:            st.MaxContradictions,
	}
	return cfg, nil
}

func (s *Service) validateProviderModel(ctx context.Context, profileID, model, role string) (*domain.ProviderProfile, error) {
	profile, err := s.Store.GetProviderProfile(ctx, strings.TrimSpace(profileID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s provider profile %s not found: %w", ErrInvalidSettings, role, profileID, distill.ErrProviderNotFound)
		}
		return nil, fmt.Errorf("%w: load %s provider profile", ErrAutoVerifyUnavailable, role)
	}
	if profile == nil {
		return nil, fmt.Errorf("%w: %s provider profile %s not found: %w", ErrInvalidSettings, role, profileID, distill.ErrProviderNotFound)
	}
	if err := validateProfileModel(profile, model, role); err != nil {
		return nil, err
	}
	return profile, nil
}

func validateProfileModel(profile *domain.ProviderProfile, model, role string) error {
	if profile == nil {
		return fmt.Errorf("%w: %s provider profile is missing: %w", ErrInvalidSettings, role, distill.ErrProviderNotFound)
	}
	if !strings.EqualFold(strings.TrimSpace(profile.Status), "active") {
		return fmt.Errorf("%w: %s provider profile %s is not active: %w", ErrInvalidSettings, role, profile.ID, distill.ErrProviderInvalid)
	}
	if !profile.Protocol.Valid() {
		return fmt.Errorf("%w: %s provider profile %s has an unsupported protocol: %w", ErrInvalidSettings, role, profile.ID, distill.ErrProviderInvalid)
	}
	model = strings.TrimSpace(model)
	if model == "" {
		return fmt.Errorf("%w: %s_model is required: %w", ErrInvalidSettings, role, distill.ErrProviderInvalid)
	}
	if len(profile.Models) == 0 {
		return nil
	}
	for _, candidate := range profile.Models {
		if strings.TrimSpace(candidate) == model {
			return nil
		}
	}
	return fmt.Errorf("%w: model %q is not in provider profile %s models: %w", ErrInvalidSettings, model, profile.ID, distill.ErrProviderInvalid)
}

// PrefetchEvidence runs deterministic batch evidence collection through the
// configured Fetcher. It never calls a model and never creates research runs
// or scheduler state rows.
func (s *Service) PrefetchEvidence(ctx context.Context, cveIDs []string, opts FetchOptions) (BatchFetchResult, error) {
	if s == nil || s.Fetcher == nil {
		return BatchFetchResult{}, ErrAutoVerifyUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.Fetcher.CollectBatch(ctx, cveIDs, opts)
}

// Status returns the bounded auto-verify status summary used by the admin
// surface.
func (s *Service) Status(ctx context.Context) (domain.AutoVerifyStatusCounts, error) {
	var counts domain.AutoVerifyStatusCounts
	if s == nil || s.Store == nil {
		return counts, ErrAutoVerifyUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return counts, err
	}
	err := s.Store.DB().QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN trust='verified' AND verified_by='ai_verifier' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN trust='verified' AND verified_by IN ('','operator') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN trust='derived' AND status IN ('ready','stale') THEN 1 ELSE 0 END),0)
		FROM cve_distill_docs`).Scan(&counts.VerifiedAI, &counts.VerifiedOperator, &counts.Derived)
	if err != nil {
		return counts, fmt.Errorf("cveauto: status document counts: %w", err)
	}
	stages, err := s.Store.CountAutoVerifyStages(ctx)
	if err != nil {
		return counts, fmt.Errorf("cveauto: status stage counts: %w", err)
	}
	counts.Rejected = stages[domain.AutoVerifyStageRejected]
	counts.Inconclusive = stages[domain.AutoVerifyStageInconclusive]
	counts.NeedsReview = stages[domain.AutoVerifyStageNeedsReview]
	counts.PromotionPending = stages[domain.AutoVerifyStagePromotionPending]
	counts.Stale = stages[domain.AutoVerifyStageStale]
	counts.Pending = stages[domain.AutoVerifyStageIdle] +
		stages[domain.AutoVerifyStageResearchQueued] +
		stages[domain.AutoVerifyStageResearchRunning] +
		stages[domain.AutoVerifyStageVerifyQueued] +
		stages[domain.AutoVerifyStageVerifyRunning]
	if err := s.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs
		WHERE kind IN ('cve_research','cve_verify') AND status IN ('queued','leased')`).Scan(&counts.QueueActive); err != nil {
		return counts, fmt.Errorf("cveauto: status queue count: %w", err)
	}
	runs, total, err := s.Store.ListResearchRuns(ctx, "", "", "", 1, 0)
	if err != nil {
		return counts, fmt.Errorf("cveauto: status latest research run: %w", err)
	}
	if total > 0 && len(runs) > 0 {
		run := runs[0]
		counts.LastResearchRun = &run
	}
	verifications, total, err := s.Store.ListVerifications(ctx, "", "", 1, 0)
	if err != nil {
		return counts, fmt.Errorf("cveauto: status latest verification: %w", err)
	}
	if total > 0 && len(verifications) > 0 {
		v := verifications[0]
		counts.LastVerification = &v
	}
	return counts, nil
}
