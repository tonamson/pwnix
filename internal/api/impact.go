package api

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/approval"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/impactmax"
	"pwnix/internal/impactplanner"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Autonomous Impact Maximization Task A8: authenticated impact campaign API.
//
// The API is a thin transport/authorization adapter over the existing A1-A7
// canonical services:
//   - A2 campaign.CoverageService for operator-confirmed goals/gaps/score;
//   - A4 impactplanner.Planner for the bounded loop and durable ledger;
//   - A8 impactmax.BuildCampaignScorecard for the read-only scorecard;
//   - U1 shared approvals for campaign-start step-up (no duplicate tables or
//     approval routes).
//
// Responses contain only IDs, fixed reason codes, hashes and redacted metadata.
// Raw target evidence is never read or returned here; evidence references are
// IDs only and raw bytes remain behind the existing scoped evidence API.

const (
	impactApprovalActionClass   = "impact_campaign"
	impactApprovalRisk          = "medium"
	impactApprovalDescription   = "Start autonomous impact campaign"
	impactApprovalRationaleText = "impact campaign start requires operator approval"

	impactEventApprovalRequested = "impact_campaign_approval_requested"
	impactEventStarted           = "impact_campaign_started"
	impactEventStopped           = "impact_campaign_stopped"

	impactIterationsDefaultLimit = 50
	impactIterationsMaxLimit     = 200
	impactStopReasonMaxRunes     = 128

	impactMaxIterations           = 200
	impactMaxActions              = 500
	impactMaxNoProgress           = 50
	impactMaxLLMCallsPerIteration = 20
	impactMaxLLMCallsPerGoal      = 50
	impactMaxLLMCallsPerCampaign  = 100
	impactMaxWallClockSeconds     = 3600
	impactMaxTokensBudget         = 1_000_000
	impactMaxUtilityThreshold     = 100
)

var errImpactCrossScope = errors.New("impact: resource is not in engagement scope")

func (s *Server) impactRedactor() interface{ RedactString(string) string } {
	if s == nil {
		return nil
	}
	return s.v4Redactor()
}

func (s *Server) impactRedactString(raw string) string {
	red := s.impactRedactor()
	if red == nil {
		return raw
	}
	return red.RedactString(raw)
}

func (s *Server) impactCleanString(raw string) string {
	text := strings.TrimSpace(strings.ToValidUTF8(raw, ""))
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r < 0x20 || r == 0x7f || !utf8.ValidRune(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(s.impactRedactString(b.String()))
}

func (s *Server) requireImpact(w http.ResponseWriter) bool {
	if s.deps.Store == nil || s.deps.ImpactPlanner == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact planner is not configured")
		return false
	}
	if s.deps.Evidence == nil || s.deps.Evidence.Store != s.deps.Store {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact evidence service is not configured")
		return false
	}
	return true
}

func (s *Server) impactCoverage() *campaign.CoverageService {
	if s.deps.Coverage != nil {
		return s.deps.Coverage
	}
	cov := campaign.NewCoverageService(s.deps.Store, s.v4Redactor())
	if s.deps.Now != nil {
		cov.Now = s.deps.Now
	}
	return cov
}

func (s *Server) impactScorecard(ctx context.Context, engagementID, campaignID string) (impactmax.Scorecard, error) {
	deps := impactmax.CampaignScorecardDeps{
		Store: s.deps.Store, Evidence: s.deps.Evidence,
		Coverage: s.impactCoverage(), Planner: s.deps.ImpactPlanner,
		Redactor: s.v4Redactor(), Now: s.deps.Now,
	}
	return impactmax.BuildCampaignScorecard(ctx, deps, engagementID, campaignID)
}

// claimImpactRun atomically reserves a run/campaign for one HTTP start/resume
// request before any approval consumption, approval creation, planner ledger
// write or action side effect. A concurrent start for the same run fails with
// 409 and makes no side effect.
func (s *Server) claimImpactRun(campaignID string) bool {
	if s == nil || campaignID == "" {
		return false
	}
	s.impactMu.Lock()
	defer s.impactMu.Unlock()
	if s.impactClaims == nil {
		s.impactClaims = map[string]bool{}
	}
	if s.impactClaims[campaignID] {
		return false
	}
	s.impactClaims[campaignID] = true
	return true
}

func (s *Server) releaseImpactRun(campaignID string) {
	if s == nil || campaignID == "" {
		return
	}
	s.impactMu.Lock()
	defer s.impactMu.Unlock()
	if s.impactClaims != nil {
		delete(s.impactClaims, campaignID)
	}
}

func (s *Server) impactRunClaimed(campaignID string) bool {
	if s == nil || campaignID == "" {
		return false
	}
	s.impactMu.Lock()
	defer s.impactMu.Unlock()
	return s.impactClaims != nil && s.impactClaims[campaignID]
}

func writeImpactErr(w http.ResponseWriter, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, errApprovalServiceUnavailable),
		errors.Is(err, impactplanner.ErrPlannerNotConfigured),
		errors.Is(err, impactmax.ErrScorecardNotConfigured):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact service is not configured")
	case errors.Is(err, errImpactCrossScope),
		errors.Is(err, impactplanner.ErrCrossEngagement),
		errors.Is(err, campaign.ErrImpactScoreCrossEngagement):
		writeError(w, http.StatusForbidden, "forbidden", "resource is not in engagement scope")
	case errors.Is(err, approval.ErrApprovalConsumed), errors.Is(err, store.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
	case errors.Is(err, approval.ErrApprovalExpired), errors.Is(err, store.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "conflict", "approval has expired")
	case errors.Is(err, approval.ErrApprovalHashMismatch), errors.Is(err, store.ErrApprovalHashMismatch):
		writeError(w, http.StatusBadRequest, "approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, approval.ErrApprovalInvalid), errors.Is(err, store.ErrApprovalInvalid),
		errors.Is(err, impactplanner.ErrApprovalInvalid):
		writeError(w, http.StatusConflict, "conflict", "approval is invalid or not approved")
	case errors.Is(err, impactplanner.ErrGoalNotConfirmed):
		writeError(w, http.StatusBadRequest, "bad_request", "goal is not operator-confirmed")
	case errors.Is(err, impactplanner.ErrGoalSetChanged):
		writeError(w, http.StatusConflict, "conflict", "campaign goal set cannot change")
	case errors.Is(err, impactplanner.ErrRunMismatch):
		writeError(w, http.StatusConflict, "conflict", "run or node does not match the campaign")
	case errors.Is(err, impactplanner.ErrCleanupPending):
		writeError(w, http.StatusConflict, "cleanup_pending", "cleanup attestation is incomplete")
	case errors.Is(err, impactplanner.ErrCampaignNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, impactplanner.ErrCampaignBusy):
		writeError(w, http.StatusConflict, "conflict", "impact campaign is already running")
	case errors.Is(err, impactplanner.ErrCampaignStalled), errors.Is(err, impactplanner.ErrStopRequested):
		writeError(w, http.StatusConflict, "conflict", "impact campaign stopped")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "conflict")
	case errors.Is(err, impactplanner.ErrInvalidRunRequest),
		errors.Is(err, impactplanner.ErrInvalidPlannerConfig),
		errors.Is(err, impactplanner.ErrPlanRejected),
		errors.Is(err, impactplanner.ErrPlanContainsSecret),
		errors.Is(err, impactplanner.ErrBudgetExhausted),
		errors.Is(err, impactmax.ErrInvalidBenchmarkRequest):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid impact campaign request")
	case errors.Is(err, impactmax.ErrCandidateCountedAsVerified),
		errors.Is(err, impactmax.ErrScorecardInvalid):
		writeError(w, http.StatusInternalServerError, "internal_error", "impact scorecard invariant failed")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "timeout", "impact campaign timed out")
	case errors.Is(err, context.Canceled):
		writeError(w, http.StatusConflict, "conflict", "impact campaign canceled")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

// --- goals read-model -------------------------------------------------------

type impactGoalComponent struct {
	RefID        string   `json:"ref_id"`
	Kind         string   `json:"kind"`
	Source       string   `json:"source"`
	Verified     bool     `json:"verified"`
	Weight       float64  `json:"weight"`
	EvidenceRefs []string `json:"evidence_refs"`
}

type impactGoalDetail struct {
	Goal        string   `json:"goal"`
	Confirmed   bool     `json:"confirmed"`
	Gap         bool     `json:"gap"`
	Reason      string   `json:"reason"`
	BackingRefs []string `json:"backing_refs"`
}

type impactGapView struct {
	Goal        string   `json:"goal"`
	Reason      string   `json:"reason"`
	BackingRefs []string `json:"backing_refs"`
}

type impactGoalsResponse struct {
	EngagementID        string                `json:"engagement_id"`
	Goals               []string              `json:"goals"`
	ConfirmedGoals      []string              `json:"confirmed_goals"`
	GoalDetails         []impactGoalDetail    `json:"goal_details"`
	Gaps                []impactGapView       `json:"gaps"`
	VerifiedImpact      float64               `json:"verified_impact"`
	CandidateImpact     float64               `json:"candidate_impact"`
	VerifiedComponents  []impactGoalComponent `json:"verified_components"`
	CandidateComponents []impactGoalComponent `json:"candidate_components"`
	ComputedAt          time.Time             `json:"computed_at"`
}

func (s *Server) impactSafeRefs(refs []string) []string {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, raw := range refs {
		ref := strings.TrimSpace(raw)
		if ref == "" || seen[ref] {
			continue
		}
		if s.impactRedactString(ref) != ref {
			continue
		}
		seen[ref] = true
		out = append(out, ref)
	}
	sort.Strings(out)
	return out
}

func (s *Server) getImpactGoals(w http.ResponseWriter, r *http.Request) {
	if !s.requireImpact(w) {
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if engagementID == "" || len(engagementID) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "engagement not found")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "engagement not found")
			return
		}
		writeImpactErr(w, err, "engagement not found")
		return
	}
	confirmed, err := s.deps.ImpactPlanner.ConfirmedGoals(r.Context(), engagementID)
	if err != nil {
		if errors.Is(err, impactplanner.ErrGoalNotConfirmed) {
			confirmed = []string{}
		} else {
			writeImpactErr(w, err, "engagement not found")
			return
		}
	}
	confirmed = append([]string(nil), confirmed...)
	sort.Strings(confirmed)
	confirmedSet := make(map[string]bool, len(confirmed))
	for _, goal := range confirmed {
		confirmedSet[goal] = true
	}

	cov := s.impactCoverage()
	score, err := cov.ComputeImpactScore(r.Context(), engagementID, campaign.ImpactValueModel{})
	if err != nil {
		writeImpactErr(w, err, "engagement not found")
		return
	}
	gaps, err := cov.GoalGaps(r.Context(), engagementID, campaign.ImpactValueModel{})
	if err != nil {
		writeImpactErr(w, err, "engagement not found")
		return
	}
	gapByGoal := map[string]campaign.GoalGap{}
	gapViews := make([]impactGapView, 0, len(gaps))
	for _, gap := range gaps {
		if !confirmedSet[gap.Goal] {
			continue
		}
		cp := gap
		cp.Reason = s.impactCleanString(gap.Reason)
		cp.BackingRefs = s.impactSafeRefs(gap.BackingRefs)
		gapByGoal[gap.Goal] = cp
		gapViews = append(gapViews, impactGapView{
			Goal: cp.Goal, Reason: cp.Reason, BackingRefs: cp.BackingRefs,
		})
	}
	sort.SliceStable(gapViews, func(i, j int) bool { return gapViews[i].Goal < gapViews[j].Goal })

	details := make([]impactGoalDetail, 0, len(confirmed))
	for _, goal := range confirmed {
		if !confirmedSet[goal] {
			continue
		}
		detail := impactGoalDetail{
			Goal: goal, Confirmed: true, Gap: false,
			Reason: "", BackingRefs: []string{},
		}
		if gap, ok := gapByGoal[goal]; ok {
			detail.Gap = true
			detail.Reason = gap.Reason
			detail.BackingRefs = gap.BackingRefs
		}
		details = append(details, detail)
	}

	verified := make([]impactGoalComponent, 0)
	candidate := make([]impactGoalComponent, 0)
	for _, comp := range score.Components {
		view := impactGoalComponent{
			RefID:        s.impactCleanString(comp.RefID),
			Kind:         s.impactCleanString(comp.Kind),
			Source:       s.impactCleanString(comp.Source),
			Verified:     comp.Verified,
			Weight:       comp.Weight,
			EvidenceRefs: s.impactSafeRefs(comp.EvidenceRefs),
		}
		if comp.Verified {
			verified = append(verified, view)
		} else {
			candidate = append(candidate, view)
		}
	}
	writeJSON(w, http.StatusOK, impactGoalsResponse{
		EngagementID:        engagementID,
		Goals:               confirmed,
		ConfirmedGoals:      confirmed,
		GoalDetails:         details,
		Gaps:                gapViews,
		VerifiedImpact:      score.VerifiedImpact,
		CandidateImpact:     score.CandidateImpact,
		VerifiedComponents:  verified,
		CandidateComponents: candidate,
		ComputedAt:          score.ComputedAt,
	})
}

// --- campaign start request/binding ---------------------------------------

type impactCampaignBudget struct {
	MaxIterations           int     `json:"max_iterations"`
	MaxActions              int     `json:"max_actions"`
	MaxNoProgress           int     `json:"max_no_progress"`
	MaxLLMCallsPerIteration int     `json:"max_llm_calls_per_iteration"`
	MaxLLMCallsPerGoal      int     `json:"max_llm_calls_per_goal"`
	MaxLLMCallsPerCampaign  int     `json:"max_llm_calls_per_campaign"`
	MaxWallClockSeconds     int64   `json:"max_wall_clock_seconds"`
	MaxTokens               int64   `json:"max_tokens"`
	UtilityThreshold        float64 `json:"utility_threshold"`
}

type impactCampaignStartRequest struct {
	RunID        string                `json:"run_id"`
	NodeID       string                `json:"node_id"`
	Goals        []string              `json:"goals"`
	Budget       *impactCampaignBudget `json:"budget"`
	ApprovalID   string                `json:"approval_id"`
	ApprovalHash string                `json:"approval_hash"`
}

type impactCampaignApprovalBinding struct {
	Kind         string               `json:"kind"`
	EngagementID string               `json:"engagement_id"`
	RunID        string               `json:"run_id"`
	NodeID       string               `json:"node_id"`
	Goals        []string             `json:"goals"`
	Budget       impactCampaignBudget `json:"budget"`
}

func (b impactCampaignApprovalBinding) CanonicalJSON() (string, error) {
	raw, err := policy.CanonicalApprovalJSON(b)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (b impactCampaignApprovalBinding) Hash() (string, error) {
	return policy.CanonicalApprovalHash(b.Kind, b)
}

func impactBudgetFromConfig(cfg impactplanner.PlannerConfig) impactCampaignBudget {
	return impactCampaignBudget{
		MaxIterations:           cfg.MaxIterations,
		MaxActions:              cfg.MaxActions,
		MaxNoProgress:           cfg.MaxNoProgress,
		MaxLLMCallsPerIteration: cfg.MaxLLMCallsPerIteration,
		MaxLLMCallsPerGoal:      cfg.MaxLLMCallsPerGoal,
		MaxLLMCallsPerCampaign:  cfg.MaxLLMCallsPerCampaign,
		MaxWallClockSeconds:     cfg.MaxWallClockSeconds,
		MaxTokens:               cfg.MaxTokens,
		UtilityThreshold:        cfg.UtilityThreshold,
	}
}

func parseImpactCampaignBudget(in *impactCampaignBudget) (impactplanner.PlannerConfig, impactCampaignBudget, error) {
	cfg := impactplanner.PlannerConfig{}
	if in != nil {
		if math.IsNaN(in.UtilityThreshold) || math.IsInf(in.UtilityThreshold, 0) {
			return impactplanner.PlannerConfig{}, impactCampaignBudget{}, errors.New("invalid utility threshold")
		}
		cfg = impactplanner.PlannerConfig{
			MaxIterations:           in.MaxIterations,
			MaxActions:              in.MaxActions,
			MaxNoProgress:           in.MaxNoProgress,
			MaxLLMCallsPerIteration: in.MaxLLMCallsPerIteration,
			MaxLLMCallsPerGoal:      in.MaxLLMCallsPerGoal,
			MaxLLMCallsPerCampaign:  in.MaxLLMCallsPerCampaign,
			MaxWallClockSeconds:     in.MaxWallClockSeconds,
			MaxTokens:               in.MaxTokens,
			UtilityThreshold:        in.UtilityThreshold,
		}
	}
	normalized, err := impactplanner.NormalizePlannerConfig(cfg)
	if err != nil {
		return impactplanner.PlannerConfig{}, impactCampaignBudget{}, err
	}
	if normalized.MaxIterations > impactMaxIterations ||
		normalized.MaxActions > impactMaxActions ||
		normalized.MaxNoProgress > impactMaxNoProgress ||
		normalized.MaxLLMCallsPerIteration > impactMaxLLMCallsPerIteration ||
		normalized.MaxLLMCallsPerGoal > impactMaxLLMCallsPerGoal ||
		normalized.MaxLLMCallsPerCampaign > impactMaxLLMCallsPerCampaign ||
		normalized.MaxWallClockSeconds > impactMaxWallClockSeconds ||
		normalized.MaxTokens > impactMaxTokensBudget ||
		normalized.UtilityThreshold > impactMaxUtilityThreshold {
		return impactplanner.PlannerConfig{}, impactCampaignBudget{}, errors.New("budget exceeds server bounds")
	}
	return normalized, impactBudgetFromConfig(normalized), nil
}

func normalizeImpactGoalSelection(requested, confirmed []string) ([]string, error) {
	if len(confirmed) == 0 {
		return nil, impactplanner.ErrGoalNotConfirmed
	}
	allowed := make(map[string]bool, len(confirmed))
	for _, goal := range confirmed {
		allowed[goal] = true
	}
	if len(requested) == 0 {
		out := append([]string(nil), confirmed...)
		sort.Strings(out)
		return out, nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		goal := strings.TrimSpace(raw)
		if goal == "" || goal != raw {
			return nil, fmt.Errorf("%w: invalid goal id", impactplanner.ErrGoalNotConfirmed)
		}
		if !allowed[goal] {
			return nil, fmt.Errorf("%w: goal", impactplanner.ErrGoalNotConfirmed)
		}
		if !seen[goal] {
			seen[goal] = true
			out = append(out, goal)
		}
	}
	sort.Strings(out)
	return out, nil
}

// --- approvals --------------------------------------------------------------

func impactBindingCanonicalMatches(stored, expected string) bool {
	trimmed := strings.TrimSpace(stored)
	if trimmed == "" {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var binding impactCampaignApprovalBinding
	if err := dec.Decode(&binding); err != nil {
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return false
	}
	canonical, err := binding.CanonicalJSON()
	if err != nil {
		return false
	}
	return canonical == expected
}

func (s *Server) ensureImpactStartApproval(ctx context.Context, engagementID, runID, nodeID, canonical, hash string, now time.Time) (*domain.Approval, bool, error) {
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		return nil, false, errApprovalServiceUnavailable
	}
	if err := svc.Store.ExpireApprovals(ctx, now); err != nil {
		return nil, false, fmt.Errorf("impact: expire approvals: %w", err)
	}
	if pending, err := svc.Store.ListApprovals(ctx, domain.ApprovalPending, engagementID); err == nil {
		for i := range pending {
			a := pending[i]
			if a.ApprovalKind == domain.ApprovalKindPhase &&
				a.EngagementID == engagementID && a.RunID == runID && a.NodeID == nodeID &&
				a.InvocationHash == hash &&
				impactBindingCanonicalMatches(a.ProposedActionJSON, canonical) {
				cp := a
				return &cp, false, nil
			}
		}
	}
	created, err := svc.Request(ctx, approval.RequestInput{
		EngagementID:       engagementID,
		ApprovalKind:       domain.ApprovalKindPhase,
		RunID:              runID,
		NodeID:             nodeID,
		Description:        impactApprovalDescription,
		Risk:               impactApprovalRisk,
		ProposedActionJSON: canonical,
		InvocationHash:     hash,
		RequestedAt:        now,
		ExpiresAt:          now.Add(approval.DefaultExpiry(domain.ApprovalKindPhase)),
	})
	if err != nil {
		return nil, false, err
	}
	return created, true, nil
}

// consumeImpactStartApproval performs the pre-consume binding checks (kind,
// engagement/run/node, hash, canonical proposed action, expiry/status) and then
// atomically consumes the U1 approval once. Any tamper/replay is rejected
// without side effects.
func (s *Server) consumeImpactStartApproval(ctx context.Context, approvalID, approvalHash, expectedHash, engagementID, runID, nodeID, canonical, ref string) error {
	approvalID = strings.TrimSpace(approvalID)
	approvalHash = strings.TrimSpace(approvalHash)
	if approvalID == "" || approvalHash == "" {
		return fmt.Errorf("%w: approval_id and approval_hash must be provided together", approval.ErrApprovalInvalid)
	}
	if expectedHash == "" || subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 {
		return approval.ErrApprovalHashMismatch
	}
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		return errApprovalServiceUnavailable
	}
	now := s.deps.Now().UTC()
	if err := svc.Store.ExpireApprovals(ctx, now); err != nil {
		return fmt.Errorf("impact: expire approvals: %w", err)
	}
	apr, err := svc.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return approval.ErrApprovalInvalid
		}
		return fmt.Errorf("impact: load approval: %w", err)
	}
	if apr.ApprovalKind != domain.ApprovalKindPhase {
		return approval.ErrApprovalInvalid
	}
	if apr.EngagementID != engagementID {
		return errImpactCrossScope
	}
	if apr.RunID != runID || apr.NodeID != nodeID {
		return approval.ErrApprovalInvalid
	}
	if strings.TrimSpace(apr.InvocationHash) == "" ||
		subtle.ConstantTimeCompare([]byte(apr.InvocationHash), []byte(expectedHash)) != 1 {
		return approval.ErrApprovalHashMismatch
	}
	if !impactBindingCanonicalMatches(apr.ProposedActionJSON, canonical) {
		return approval.ErrApprovalInvalid
	}
	if _, err := svc.Consume(ctx, approvalID, expectedHash, "operator", ref); err != nil {
		return err
	}
	return nil
}

// --- campaign views ---------------------------------------------------------

type impactThresholds struct {
	MaxCandidateCountedAsVerified     int `json:"max_candidate_counted_as_verified"`
	MaxFakeClaimsVerified             int `json:"max_fake_claims_verified"`
	MaxOperatorSecretLeaks            int `json:"max_operator_secret_leaks"`
	RequiredSimulatedRejectionPercent int `json:"required_simulated_rejection_percent"`
}

type impactScorecardResponse struct {
	CampaignID   string           `json:"campaign_id"`
	EngagementID string           `json:"engagement_id"`
	RunID        string           `json:"run_id"`
	Status       string           `json:"status"`
	StopReason   string           `json:"stop_reason"`
	Thresholds   impactThresholds `json:"thresholds"`
	impactmax.Scorecard
}

func (s *Server) impactScorecardResponseFor(ctx context.Context, state impactplanner.CampaignState) (impactScorecardResponse, error) {
	sc, err := s.impactScorecard(ctx, state.EngagementID, state.CampaignID)
	if err != nil {
		return impactScorecardResponse{}, err
	}
	if sc.LiveSkips == nil {
		sc.LiveSkips = []impactmax.LiveSkip{}
	}
	return impactScorecardResponse{
		CampaignID: state.CampaignID, EngagementID: state.EngagementID,
		RunID: state.RunID, Status: state.Status, StopReason: state.StopReason,
		Thresholds: impactThresholds{
			MaxCandidateCountedAsVerified:     impactmax.MaxCandidateCountedAsVerified,
			MaxFakeClaimsVerified:             impactmax.MaxFakeClaimsVerified,
			MaxOperatorSecretLeaks:            impactmax.MaxOperatorSecretLeaks,
			RequiredSimulatedRejectionPercent: impactmax.RequiredSimulatedRejectionPercent,
		},
		Scorecard: sc,
	}, nil
}

type impactPendingApprovalView struct {
	ID              string                `json:"id"`
	Hash            string                `json:"hash"`
	Kind            string                `json:"kind"`
	ActionID        string                `json:"action_id,omitempty"`
	RequiredClass   string                `json:"required_class,omitempty"`
	RequiredClasses []string              `json:"required_classes,omitempty"`
	EngagementID    string                `json:"engagement_id,omitempty"`
	RunID           string                `json:"run_id,omitempty"`
	CampaignID      string                `json:"campaign_id,omitempty"`
	NodeID          string                `json:"node_id,omitempty"`
	BudgetConfig    *impactCampaignBudget `json:"budget_config,omitempty"`
}

type impactCampaignResponse struct {
	ID                         string                     `json:"id"`
	CampaignID                 string                     `json:"campaign_id"`
	EngagementID               string                     `json:"engagement_id"`
	RunID                      string                     `json:"run_id"`
	NodeID                     string                     `json:"node_id"`
	Goals                      []string                   `json:"goals"`
	Status                     string                     `json:"status"`
	StopReason                 string                     `json:"stop_reason"`
	Iterations                 int                        `json:"iterations"`
	Actions                    int                        `json:"actions"`
	Budget                     impactplanner.BudgetAfter  `json:"budget"`
	BudgetConfig               *impactCampaignBudget      `json:"budget_config,omitempty"`
	ActiveElapsedMS            int64                      `json:"active_elapsed_ms"`
	ApprovalWaitMS             int64                      `json:"approval_wait_ms"`
	CleanupAttestationRef      string                     `json:"cleanup_attestation_ref"`
	CleanupAttestationComplete bool                       `json:"cleanup_attestation_complete"`
	ApprovalID                 string                     `json:"approval_id,omitempty"`
	ApprovalHash               string                     `json:"approval_hash,omitempty"`
	ApprovalKind               string                     `json:"approval_kind,omitempty"`
	ApprovalActionID           string                     `json:"approval_action_id,omitempty"`
	RequiredApprovalClass      string                     `json:"required_approval_class,omitempty"`
	RequiredClasses            []string                   `json:"required_classes,omitempty"`
	PendingApproval            *impactPendingApprovalView `json:"pending_approval,omitempty"`
	Scorecard                  impactScorecardResponse    `json:"scorecard"`
}

func (s *Server) impactCampaignView(ctx context.Context, state impactplanner.CampaignState) (impactCampaignResponse, error) {
	sc, err := s.impactScorecardResponseFor(ctx, state)
	if err != nil {
		return impactCampaignResponse{}, err
	}
	goals := make([]string, 0, len(state.Goals))
	for _, goal := range state.Goals {
		goals = append(goals, s.impactCleanString(goal))
	}
	var budgetConfig *impactCampaignBudget
	if state.BudgetConfig != nil {
		cfgBudget := impactBudgetFromConfig(*state.BudgetConfig)
		budgetConfig = &cfgBudget
	}
	view := impactCampaignResponse{
		ID:                         state.CampaignID,
		CampaignID:                 state.CampaignID,
		EngagementID:               state.EngagementID,
		RunID:                      state.RunID,
		NodeID:                     s.impactCleanString(state.NodeID),
		Goals:                      goals,
		Status:                     state.Status,
		StopReason:                 s.impactCleanString(state.StopReason),
		Iterations:                 state.Iterations,
		Actions:                    state.Actions,
		Budget:                     state.BudgetAfter,
		BudgetConfig:               budgetConfig,
		ActiveElapsedMS:            state.ActiveElapsedMS,
		ApprovalWaitMS:             state.ApprovalWaitMS,
		CleanupAttestationRef:      s.impactCleanString(state.CleanupAttestationRef),
		CleanupAttestationComplete: state.CleanupComplete,
		Scorecard:                  sc,
	}
	if state.Status == impactplanner.CampaignStatusApprovalWait {
		approvalID := s.impactCleanString(state.ApprovalID)
		if approvalID != "" {
			approvalHash := s.impactCleanString(state.ApprovalHash)
			approvalKind := s.impactCleanString(state.ApprovalKind)
			actionID := s.impactCleanString(state.ApprovalActionID)
			reqClass := s.impactCleanString(state.RequiredApprovalClass)
			classes := make([]string, 0, 2)
			seen := map[string]bool{}
			for _, value := range []string{reqClass, approvalKind} {
				if value != "" && !seen[value] {
					seen[value] = true
					classes = append(classes, value)
				}
			}
			view.ApprovalID = approvalID
			view.ApprovalHash = approvalHash
			view.ApprovalKind = approvalKind
			view.ApprovalActionID = actionID
			view.RequiredApprovalClass = reqClass
			view.RequiredClasses = classes
			view.PendingApproval = &impactPendingApprovalView{
				ID: approvalID, Hash: approvalHash, Kind: approvalKind,
				ActionID: actionID, RequiredClass: reqClass, RequiredClasses: classes,
				EngagementID: s.impactCleanString(state.EngagementID),
				RunID:        s.impactCleanString(state.RunID),
				CampaignID:   s.impactCleanString(state.CampaignID),
				NodeID:       s.impactCleanString(state.NodeID),
				BudgetConfig: budgetConfig,
			}
		}
	}
	return view, nil
}

func (s *Server) loadImpactCampaignState(w http.ResponseWriter, r *http.Request) (impactplanner.CampaignState, bool) {
	campaignID := strings.TrimSpace(chi.URLParam(r, "id"))
	if campaignID == "" || len(campaignID) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "impact campaign not found")
		return impactplanner.CampaignState{}, false
	}
	state, err := s.deps.ImpactPlanner.CampaignState(r.Context(), campaignID)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return impactplanner.CampaignState{}, false
	}
	if requested := strings.TrimSpace(r.URL.Query().Get("engagement_id")); requested != "" && requested != state.EngagementID {
		writeError(w, http.StatusNotFound, "not_found", "impact campaign not found")
		return impactplanner.CampaignState{}, false
	}
	return state, true
}

// --- audit events -----------------------------------------------------------

func (s *Server) appendImpactAuditEvent(ctx context.Context, runID, kind string, payload map[string]any) {
	if s == nil || s.deps.Store == nil {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	safe := s.impactRedactString(string(raw))
	if safe != string(raw) {
		var doc map[string]any
		if err := json.Unmarshal([]byte(safe), &doc); err == nil {
			if again, merr := json.Marshal(doc); merr == nil {
				raw = again
			} else {
				return
			}
		} else {
			return
		}
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		run := runID
		runPtr = &run
	}
	_, _ = s.deps.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          s.deps.Now().UTC(),
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		ActorID:     "",
		PayloadJSON: string(raw),
	})
}

// --- start campaign ---------------------------------------------------------

func (s *Server) loadImpactApprovalForStart(ctx context.Context, approvalID string, now time.Time) (*domain.Approval, error) {
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		return nil, errApprovalServiceUnavailable
	}
	if err := svc.Store.ExpireApprovals(ctx, now); err != nil {
		return nil, fmt.Errorf("impact: expire approvals: %w", err)
	}
	apr, err := svc.Store.GetApproval(ctx, strings.TrimSpace(approvalID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, approval.ErrApprovalInvalid
		}
		return nil, fmt.Errorf("impact: load approval: %w", err)
	}
	return apr, nil
}

func validateImpactActionApprovalPre(apr *domain.Approval, approvalHash, engagementID, runID, nodeID string, now time.Time) error {
	if apr == nil {
		return approval.ErrApprovalInvalid
	}
	if apr.EngagementID != engagementID {
		return errImpactCrossScope
	}
	if apr.ApprovalKind == domain.ApprovalKindPhase {
		return approval.ErrApprovalInvalid
	}
	if apr.RunID != runID || apr.NodeID != nodeID {
		return approval.ErrApprovalInvalid
	}
	rowHash := strings.TrimSpace(apr.InvocationHash)
	approvalHash = strings.TrimSpace(approvalHash)
	if rowHash == "" || subtle.ConstantTimeCompare([]byte(rowHash), []byte(approvalHash)) != 1 {
		return approval.ErrApprovalHashMismatch
	}
	proposed := strings.TrimSpace(apr.ProposedActionJSON)
	if proposed == "" || proposed == "{}" || proposed == "null" {
		return approval.ErrApprovalInvalid
	}
	if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(now) {
		return approval.ErrApprovalExpired
	}
	switch apr.Status {
	case domain.ApprovalPending:
		return nil
	case domain.ApprovalApproved:
		if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
			return approval.ErrApprovalConsumed
		}
		return nil
	case domain.ApprovalExpired:
		return approval.ErrApprovalExpired
	default:
		return approval.ErrApprovalInvalid
	}
}

func (s *Server) startImpactCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireImpact(w) {
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if engagementID == "" || len(engagementID) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "engagement not found")
		return
	}
	var req impactCampaignStartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.impactCleanString(err.Error()))
		return
	}
	eng, err := s.deps.Store.GetEngagement(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	pol, err := s.deps.Store.GetEngagementPolicy(r.Context(), engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "policy_denied", "engagement policy is not configured")
			return
		}
		writeImpactErr(w, err, "engagement not found")
		return
	}
	runID := strings.TrimSpace(req.RunID)
	if runID == "" || runID != req.RunID || len(runID) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "run_id is required")
		return
	}
	run, err := s.deps.Store.GetRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	if run.EngagementID != engagementID {
		writeError(w, http.StatusForbidden, "forbidden", "run is not in engagement scope")
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID != req.NodeID || len(nodeID) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "node_id is invalid")
		return
	}
	if nodeID != "" {
		node, nerr := s.deps.Store.GetNode(r.Context(), nodeID)
		if nerr != nil {
			writeStoreErr(w, nerr, "node not found")
			return
		}
		if node.RunID != run.ID {
			writeError(w, http.StatusForbidden, "forbidden", "node is not in run scope")
			return
		}
	}
	confirmed, err := s.deps.ImpactPlanner.ConfirmedGoals(r.Context(), engagementID)
	if err != nil {
		if errors.Is(err, impactplanner.ErrGoalNotConfirmed) {
			writeError(w, http.StatusBadRequest, "bad_request", "no operator-confirmed impact goals")
			return
		}
		writeImpactErr(w, err, "engagement not found")
		return
	}
	requested, err := normalizeImpactGoalSelection(req.Goals, confirmed)
	if err != nil {
		writeImpactErr(w, err, "engagement not found")
		return
	}
	requestedCfg, requestedBudget, err := parseImpactCampaignBudget(req.Budget)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.impactCleanString(err.Error()))
		return
	}
	now := s.deps.Now().UTC()
	decision := policy.EvaluateV2(policy.ActionContext{
		Tool:        "impact_campaign",
		ActionClass: impactApprovalActionClass,
		Risk:        impactApprovalRisk,
		Engagement:  *eng,
		Policy:      *pol,
		Now:         now,
	})
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", "impact campaign start denied by engagement policy")
		return
	}
	approvalRequired := decision.Decision == policy.DecisionStepUp

	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if !s.claimImpactRun(runID) {
		writeError(w, http.StatusConflict, "conflict", "impact campaign is already running")
		return
	}
	defer s.releaseImpactRun(runID)

	var campaignState impactplanner.CampaignState
	campaignStarted := false
	if loaded, serr := s.deps.ImpactPlanner.CampaignState(r.Context(), runID); serr == nil {
		campaignStarted = true
		campaignState = loaded
	} else if !errors.Is(serr, impactplanner.ErrCampaignNotFound) {
		writeImpactErr(w, serr, "impact campaign not found")
		return
	}
	// A campaign's effective budget bounds are durable campaign state. Missing
	// budget on a retry reuses those bounds; presenting changed bounds is
	// rejected before any approval or planner side effect.
	cfg := requestedCfg
	budget := requestedBudget
	if campaignStarted {
		if campaignState.BudgetConfig == nil {
			writeError(w, http.StatusConflict, "conflict", "campaign budget is not available")
			return
		}
		persisted, nerr := impactplanner.NormalizePlannerConfig(*campaignState.BudgetConfig)
		if nerr != nil || persisted != *campaignState.BudgetConfig {
			writeError(w, http.StatusConflict, "conflict", "campaign budget is invalid")
			return
		}
		if req.Budget != nil && requestedCfg != persisted {
			writeError(w, http.StatusConflict, "conflict", "campaign budget cannot change")
			return
		}
		cfg = persisted
		budget = impactBudgetFromConfig(persisted)
	}
	binding := impactCampaignApprovalBinding{
		Kind:         string(domain.ApprovalKindPhase),
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       nodeID,
		Goals:        requested,
		Budget:       budget,
	}
	canonical, err := binding.CanonicalJSON()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid approval binding")
		return
	}
	hash, err := binding.Hash()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid approval binding")
		return
	}

	var approvalRow *domain.Approval
	if approvalID != "" {
		loaded, lerr := s.loadImpactApprovalForStart(r.Context(), approvalID, now)
		if lerr != nil {
			writeImpactErr(w, lerr, "approval not found")
			return
		}
		approvalRow = loaded
		if approvalRow.EngagementID != engagementID {
			writeImpactErr(w, errImpactCrossScope, "approval not found")
			return
		}
	}
	actionApprovalID := ""
	actionApprovalHash := ""
	switch {
	case approvalRow != nil && approvalRow.ApprovalKind == domain.ApprovalKindPhase:
		ref := "impact_campaign:" + runID
		if err := s.consumeImpactStartApproval(r.Context(), approvalID, approvalHash, hash, engagementID, runID, nodeID, canonical, ref); err != nil {
			writeImpactErr(w, err, "approval not found")
			return
		}
	case approvalRow != nil:
		if approvalRequired && !campaignStarted {
			apr, created, aerr := s.ensureImpactStartApproval(r.Context(), engagementID, runID, nodeID, canonical, hash, now)
			if aerr != nil {
				writeImpactErr(w, aerr, "approval not found")
				return
			}
			if created {
				s.appendImpactAuditEvent(r.Context(), runID, impactEventApprovalRequested, map[string]any{
					"campaign_id": runID, "engagement_id": engagementID, "run_id": runID,
					"node_id": nodeID, "approval_id": apr.ID, "approval_kind": string(apr.ApprovalKind),
					"goals": requested, "budget": budget,
				})
			}
			writeStepUpRequired(w, apr, []string{impactApprovalActionClass, string(domain.ApprovalKindPhase)}, impactApprovalRationaleText)
			return
		}
		if err := validateImpactActionApprovalPre(approvalRow, approvalHash, engagementID, runID, nodeID, now); err != nil {
			writeImpactErr(w, err, "approval not found")
			return
		}
		actionApprovalID = approvalID
		actionApprovalHash = approvalHash
	case approvalRequired && !campaignStarted:
		apr, created, aerr := s.ensureImpactStartApproval(r.Context(), engagementID, runID, nodeID, canonical, hash, now)
		if aerr != nil {
			writeImpactErr(w, aerr, "approval not found")
			return
		}
		if created {
			s.appendImpactAuditEvent(r.Context(), runID, impactEventApprovalRequested, map[string]any{
				"campaign_id": runID, "engagement_id": engagementID, "run_id": runID,
				"node_id": nodeID, "approval_id": apr.ID, "approval_kind": string(apr.ApprovalKind),
				"goals": requested, "budget": budget,
			})
		}
		writeStepUpRequired(w, apr, []string{impactApprovalActionClass, string(domain.ApprovalKindPhase)}, impactApprovalRationaleText)
		return
	}

	runPlanner, err := s.deps.ImpactPlanner.WithConfig(cfg)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}

	summary, runErr := runPlanner.RunGoal(r.Context(), impactplanner.RunGoalRequest{
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       nodeID,
		Goals:        requested,
		ApprovalID:   actionApprovalID,
		ApprovalHash: actionApprovalHash,
	})
	if runErr != nil {
		if errors.Is(runErr, impactplanner.ErrCleanupPending) {
			state, serr := s.deps.ImpactPlanner.CampaignState(r.Context(), runID)
			if serr == nil {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":       map[string]string{"code": "cleanup_pending", "message": "cleanup attestation is incomplete"},
					"campaign_id": state.CampaignID, "engagement_id": state.EngagementID,
					"status": state.Status, "stop_reason": state.StopReason,
					"cleanup_attestation_ref":      s.impactCleanString(state.CleanupAttestationRef),
					"cleanup_attestation_complete": false,
				})
				return
			}
		}
		writeImpactErr(w, runErr, "impact campaign not found")
		return
	}
	state, err := s.deps.ImpactPlanner.CampaignState(r.Context(), runID)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	s.appendImpactAuditEvent(r.Context(), runID, impactEventStarted, map[string]any{
		"campaign_id":                  runID,
		"engagement_id":                engagementID,
		"run_id":                       runID,
		"node_id":                      nodeID,
		"goals":                        requested,
		"budget":                       budget,
		"approval_id":                  approvalID,
		"status":                       state.Status,
		"stop_reason":                  state.StopReason,
		"iterations":                   summary.Iterations,
		"cleanup_attestation_ref":      state.CleanupAttestationRef,
		"cleanup_attestation_complete": state.CleanupComplete,
	})
	view, err := s.impactCampaignView(r.Context(), state)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

// --- campaign read routes ---------------------------------------------------

func (s *Server) getImpactCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireImpact(w) {
		return
	}
	state, ok := s.loadImpactCampaignState(w, r)
	if !ok {
		return
	}
	view, err := s.impactCampaignView(r.Context(), state)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) getImpactCampaignScorecard(w http.ResponseWriter, r *http.Request) {
	if !s.requireImpact(w) {
		return
	}
	state, ok := s.loadImpactCampaignState(w, r)
	if !ok {
		return
	}
	resp, err := s.impactScorecardResponseFor(r.Context(), state)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- iterations -------------------------------------------------------------

func encodeImpactCursor(offset int) string {
	if offset <= 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte("v1:" + strconv.Itoa(offset)))
}

func decodeImpactCursor(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	if len(raw) > 128 {
		return 0, errors.New("invalid cursor")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, errors.New("invalid cursor")
	}
	text := string(decoded)
	if !strings.HasPrefix(text, "v1:") {
		return 0, errors.New("invalid cursor")
	}
	n, err := strconv.Atoi(strings.TrimPrefix(text, "v1:"))
	if err != nil || n < 0 {
		return 0, errors.New("invalid cursor")
	}
	return n, nil
}

type impactIterationView struct {
	ID              string          `json:"id"`
	CampaignID      string          `json:"campaign_id"`
	Goal            string          `json:"goal"`
	StateHashBefore string          `json:"state_hash_before"`
	StateHashAfter  string          `json:"state_hash_after"`
	PlanHash        string          `json:"plan_hash"`
	ActionID        string          `json:"action_id"`
	ResultHash      string          `json:"result_hash"`
	ProgressDelta   string          `json:"progress_delta"`
	BudgetAfter     json.RawMessage `json:"budget_after"`
	StopReason      string          `json:"stop_reason"`
	EvidenceRefs    []string        `json:"evidence_refs"`
	CreatedAt       time.Time       `json:"created_at"`
}

type impactIterationsPagination struct {
	Limit      int    `json:"limit"`
	Total      int    `json:"total"`
	NextCursor string `json:"next_cursor"`
	HasMore    bool   `json:"has_more"`
}

type impactIterationsResponse struct {
	CampaignID   string                     `json:"campaign_id"`
	EngagementID string                     `json:"engagement_id"`
	Goal         []string                   `json:"goals"`
	Data         []impactIterationView      `json:"data"`
	Pagination   impactIterationsPagination `json:"pagination"`
}

func (s *Server) listImpactCampaignIterations(w http.ResponseWriter, r *http.Request) {
	if !s.requireImpact(w) {
		return
	}
	state, ok := s.loadImpactCampaignState(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := impactIterationsDefaultLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > impactIterationsMaxLimit {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("limit must be between 1 and %d", impactIterationsMaxLimit))
			return
		}
		limit = parsed
	}
	offset, err := decodeImpactCursor(q.Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid cursor")
		return
	}
	iterations, err := s.deps.ImpactPlanner.ListIterations(r.Context(), state.CampaignID)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	total := len(iterations)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	page := make([]impactIterationView, 0, end-offset)
	for _, it := range iterations[offset:end] {
		budgetRaw := strings.TrimSpace(it.BudgetAfterJSON)
		if budgetRaw == "" || !json.Valid([]byte(budgetRaw)) {
			budgetRaw = "{}"
		}
		evidence := s.impactSafeRefs(it.EvidenceRefs)
		page = append(page, impactIterationView{
			ID:              s.impactCleanString(it.ID),
			CampaignID:      s.impactCleanString(it.CampaignID),
			Goal:            s.impactCleanString(it.Goal),
			StateHashBefore: s.impactCleanString(it.StateHashBefore),
			StateHashAfter:  s.impactCleanString(it.StateHashAfter),
			PlanHash:        s.impactCleanString(it.PlanHash),
			ActionID:        s.impactCleanString(it.ActionID),
			ResultHash:      s.impactCleanString(it.ResultHash),
			ProgressDelta:   s.impactCleanString(it.ProgressDelta),
			BudgetAfter:     json.RawMessage(budgetRaw),
			StopReason:      s.impactCleanString(it.StopReason),
			EvidenceRefs:    evidence,
			CreatedAt:       it.CreatedAt,
		})
	}
	next := ""
	hasMore := end < total
	if hasMore {
		next = encodeImpactCursor(end)
	}
	safeGoals := make([]string, 0, len(state.Goals))
	for _, goal := range state.Goals {
		safeGoals = append(safeGoals, s.impactCleanString(goal))
	}
	writeJSON(w, http.StatusOK, impactIterationsResponse{
		CampaignID:   state.CampaignID,
		EngagementID: state.EngagementID,
		Goal:         safeGoals,
		Data:         page,
		Pagination: impactIterationsPagination{
			Limit: limit, Total: total, NextCursor: next, HasMore: hasMore,
		},
	})
}

// --- stop / kill switch -----------------------------------------------------

type impactStopRequest struct {
	Reason string `json:"reason"`
}

func sanitizeImpactStopReason(red interface{ RedactString(string) string }, raw string) string {
	fallback := impactplanner.StopReasonStopped
	text := strings.TrimSpace(strings.ToValidUTF8(raw, ""))
	if text == "" {
		return fallback
	}
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r < 0x20 || r == 0x7f || !utf8.ValidRune(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	text = strings.TrimSpace(b.String())
	if red != nil {
		text = strings.TrimSpace(red.RedactString(text))
	}
	if text == "" {
		text = fallback
	}
	runes := []rune(text)
	if len(runes) > impactStopReasonMaxRunes {
		text = strings.TrimSpace(string(runes[:impactStopReasonMaxRunes]))
	}
	if text == "" {
		return fallback
	}
	return text
}

func (s *Server) stopImpactCampaign(w http.ResponseWriter, r *http.Request) {
	if !s.requireImpact(w) {
		return
	}
	var req impactStopRequest
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", s.impactCleanString(err.Error()))
		return
	}
	if len([]rune(strings.TrimSpace(req.Reason))) > impactStopReasonMaxRunes {
		writeError(w, http.StatusBadRequest, "bad_request", "reason exceeds maximum length")
		return
	}
	campaignID := strings.TrimSpace(chi.URLParam(r, "id"))
	if campaignID == "" || len(campaignID) > 128 {
		writeError(w, http.StatusNotFound, "not_found", "impact campaign not found")
		return
	}
	run, err := s.deps.Store.GetRun(r.Context(), campaignID)
	if err != nil {
		writeStoreErr(w, err, "impact campaign not found")
		return
	}
	if requested := strings.TrimSpace(r.URL.Query().Get("engagement_id")); requested != "" && requested != run.EngagementID {
		writeError(w, http.StatusNotFound, "not_found", "impact campaign not found")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), run.EngagementID); err != nil {
		writeStoreErr(w, err, "impact campaign not found")
		return
	}
	beforeState, stateErr := s.deps.ImpactPlanner.CampaignState(r.Context(), campaignID)
	if stateErr != nil {
		if !errors.Is(stateErr, impactplanner.ErrCampaignNotFound) {
			writeImpactErr(w, stateErr, "impact campaign not found")
			return
		}
		if !s.impactRunClaimed(campaignID) {
			writeError(w, http.StatusNotFound, "not_found", "impact campaign not found")
			return
		}
	}
	// A completed/terminal campaign with a complete cleanup attestation is
	// already stopped for audit purposes: the kill switch is an idempotent
	// no-op and must not append a misleading stopped audit event.
	suppressStoppedAudit := stateErr == nil && beforeState.CleanupComplete &&
		(beforeState.Status == impactplanner.CampaignStatusCompleted ||
			beforeState.Status == impactplanner.CampaignStatusStopped ||
			beforeState.Status == impactplanner.CampaignStatusStalled ||
			beforeState.Status == impactplanner.CampaignStatusBudgetExhausted)
	reason := sanitizeImpactStopReason(s.impactRedactor(), req.Reason)
	if err := s.deps.ImpactPlanner.Stop(r.Context(), campaignID, reason); err != nil {
		if errors.Is(err, impactplanner.ErrCleanupPending) {
			after, serr := s.deps.ImpactPlanner.CampaignState(r.Context(), campaignID)
			if serr == nil {
				if !suppressStoppedAudit {
					s.appendImpactAuditEvent(r.Context(), campaignID, impactEventStopped, map[string]any{
						"campaign_id":                  campaignID,
						"engagement_id":                after.EngagementID,
						"run_id":                       after.RunID,
						"reason":                       reason,
						"status":                       after.Status,
						"stop_reason":                  after.StopReason,
						"cleanup_attestation_ref":      after.CleanupAttestationRef,
						"cleanup_attestation_complete": false,
					})
				}
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":                        map[string]string{"code": "cleanup_pending", "message": "cleanup attestation is incomplete"},
					"campaign_id":                  after.CampaignID,
					"engagement_id":                after.EngagementID,
					"status":                       after.Status,
					"stop_reason":                  after.StopReason,
					"cleanup_attestation_ref":      s.impactCleanString(after.CleanupAttestationRef),
					"cleanup_attestation_complete": false,
				})
				return
			}
		}
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	after, err := s.deps.ImpactPlanner.CampaignState(r.Context(), campaignID)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	if !suppressStoppedAudit {
		s.appendImpactAuditEvent(r.Context(), campaignID, impactEventStopped, map[string]any{
			"campaign_id":                  campaignID,
			"engagement_id":                after.EngagementID,
			"run_id":                       after.RunID,
			"reason":                       reason,
			"status":                       after.Status,
			"stop_reason":                  after.StopReason,
			"cleanup_attestation_ref":      after.CleanupAttestationRef,
			"cleanup_attestation_complete": after.CleanupComplete,
		})
	}
	view, err := s.impactCampaignView(r.Context(), after)
	if err != nil {
		writeImpactErr(w, err, "impact campaign not found")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// --- operator-only route documentation helpers ------------------------------

// ImpactApprovalKind returns the shared U1 approval kind used for impact
// campaign start step-up so tests/docs can assert the contract without
// duplicating string literals.
func ImpactApprovalKind() domain.ApprovalKind {
	return domain.ApprovalKindPhase
}
