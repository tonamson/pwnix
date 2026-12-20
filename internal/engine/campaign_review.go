package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Campaign Review job and convergence transition (V3 Task 9).
//
// The job runs after terminal node/run status changes (best-effort enqueue) or
// on demand. It emits a deterministic, redacted campaign_review event, persists
// the latest convergence audit inputs/gaps in campaign_states.convergence_json
// (consumed later by operator waivers/report gates), and transitions
// iterating -> converged only when the deterministic convergence audit passes.
// It never auto-enqueues a final report.

const (
	// EventCampaignReview is the hash-chained audit event emitted by each review.
	EventCampaignReview = "campaign_review"

	eventCampaignReviewEnqueueFailed = "campaign_review_enqueue_failed"
)

// CampaignReviewPayload is the queue payload of a campaign_review job.
type CampaignReviewPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
}

func decodeCampaignReviewJobPayload(raw []byte) (CampaignReviewPayload, error) {
	var p CampaignReviewPayload
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return CampaignReviewPayload{}, fmt.Errorf("engine: decode campaign_review job payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return CampaignReviewPayload{}, errors.New("engine: decode campaign_review job payload: unexpected trailing JSON")
	}
	return p, nil
}

func sameCampaignReviewPayload(want CampaignReviewPayload) func([]byte) bool {
	return func(raw []byte) bool {
		var p CampaignReviewPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.TrimSpace(p.EngagementID) == want.EngagementID &&
			strings.TrimSpace(p.RunID) == want.RunID
	}
}

func (e *Engine) validateCampaignReviewTarget(ctx context.Context, engagementID, runID string) (*domain.CampaignState, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	runID = strings.TrimSpace(runID)
	if engagementID == "" {
		return nil, errors.New("engine: campaign review requires engagement_id")
	}
	if len(engagementID) > 128 || len(runID) > 128 {
		return nil, errors.New("engine: campaign review identifier exceeds 128 bytes")
	}
	state, err := e.Store.GetCampaignState(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	if runID != "" {
		run, err := e.Store.GetRun(ctx, runID)
		if err != nil {
			return nil, err
		}
		if run.EngagementID != engagementID {
			return nil, fmt.Errorf("%w: run %s does not belong to engagement %s", store.ErrConflict, runID, engagementID)
		}
	}
	return state, nil
}

// EnqueueCampaignReview enqueues one campaign_review job. While an identical
// active (queued/leased) review job exists its ID is returned instead of
// enqueueing a duplicate; once the earlier job finishes a later call enqueues a
// fresh review (for example after new coverage verification).
func (e *Engine) EnqueueCampaignReview(ctx context.Context, engagementID, runID string) (string, error) {
	return e.enqueueCampaignReview(ctx, engagementID, runID, true)
}

func (e *Engine) enqueueCampaignReview(ctx context.Context, engagementID, runID string, dedupeActive bool) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	payload := CampaignReviewPayload{
		EngagementID: strings.TrimSpace(engagementID),
		RunID:        strings.TrimSpace(runID),
	}
	if _, err := e.validateCampaignReviewTarget(ctx, payload.EngagementID, payload.RunID); err != nil {
		return "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("engine: encode campaign_review job payload: %w", err)
	}
	if dedupeActive {
		type atomicEnqueuer interface {
			EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
		}
		if q, ok := e.Queue.(atomicEnqueuer); ok {
			id, _, qerr := q.EnqueueIfAbsent(ctx, JobKindCampaignReview, raw, e.now(), sameCampaignReviewPayload(payload))
			if qerr != nil {
				return "", fmt.Errorf("engine: enqueue campaign_review job: %w", qerr)
			}
			return id, nil
		}
	}
	id, err := e.Queue.Enqueue(ctx, JobKindCampaignReview, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue campaign_review job: %w", err)
	}
	return id, nil
}

// enqueueTerminalCampaignReview is the post-terminal hook. Legacy engagements
// without campaign_states are a no-op; repeated terminal notifications dedupe
// against an active review job. Errors are returned for tests/schedulers.
func (e *Engine) enqueueTerminalCampaignReview(ctx context.Context, engagementID, runID string) error {
	if e == nil || e.Store == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil
	}
	if _, err := e.Store.GetCampaignState(ctx, engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	_, err := e.enqueueCampaignReview(ctx, engagementID, runID, true)
	return err
}

func (e *Engine) notifyCampaignReviewAfterTerminal(parent context.Context, engagementID, runID string) {
	if e == nil || e.Store == nil {
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	dctx, cancel := detachedContext(parent)
	defer cancel()
	if err := e.enqueueTerminalCampaignReview(dctx, engagementID, runID); err != nil {
		payload := map[string]any{
			"engagement_id": strings.TrimSpace(engagementID),
			"run_id":        strings.TrimSpace(runID),
			"error":         truncateRunes(redactEngineError(e.effectiveRedactor(), err).Error(), maxEventTextRunes),
		}
		var runPtr *string
		if rid := strings.TrimSpace(runID); rid != "" {
			runPtr = &rid
		}
		_ = e.appendEvent(dctx, runPtr, "", eventCampaignReviewEnqueueFailed, domain.EventActorSystem, "campaign", payload)
	}
}

type campaignConvergenceRecord struct {
	AuditHash string                    `json:"audit_hash"`
	Passed    bool                      `json:"passed"`
	Gaps      []campaign.ConvergenceGap `json:"gaps"`
}

func canonicalConvergenceRecord(audit campaign.ConvergenceAudit) (string, error) {
	gaps := audit.Gaps
	if gaps == nil {
		gaps = []campaign.ConvergenceGap{}
	}
	raw, err := policy.CanonicalApprovalJSON(campaignConvergenceRecord{
		AuditHash: audit.AuditHash,
		Passed:    audit.Passed,
		Gaps:      gaps,
	})
	if err != nil {
		return "", fmt.Errorf("engine: encode campaign convergence record: %w", err)
	}
	return string(raw), nil
}

func campaignGapKinds(gaps []campaign.ConvergenceGap) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, gap := range gaps {
		if gap.Kind == "" || seen[gap.Kind] {
			continue
		}
		seen[gap.Kind] = true
		out = append(out, gap.Kind)
	}
	sort.Strings(out)
	return out
}

// executeCampaignReview runs Campaign Review + deterministic convergence audit
// and persists the convergence snapshot. It only transitions iterating ->
// converged when the audit passes; it never starts a report.
func (e *Engine) executeCampaignReview(ctx context.Context, payload CampaignReviewPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID := strings.TrimSpace(payload.EngagementID)
	runID := strings.TrimSpace(payload.RunID)
	state, err := e.validateCampaignReviewTarget(ctx, engagementID, runID)
	if err != nil {
		return err
	}
	cov := e.effectiveCoverageService()
	if cov == nil {
		return fmt.Errorf("%w: coverage service is not configured", ErrCampaignServiceUnavailable)
	}
	review, err := cov.Review(ctx, engagementID)
	if err != nil {
		return err
	}
	audit, err := cov.ConvergenceAudit(ctx, engagementID)
	if err != nil {
		return err
	}
	recordJSON, err := canonicalConvergenceRecord(audit)
	if err != nil {
		return err
	}
	previous := state.State
	transitionedTo := ""
	if len(recordJSON) > 64*1024 {
		return errors.New("engine: campaign convergence snapshot exceeds size limit")
	}
	state.ConvergenceJSON = recordJSON
	if state.State == domain.CampaignIterating && audit.Passed {
		state.State = domain.CampaignConverged
		transitionedTo = string(domain.CampaignConverged)
	} else if state.State == domain.CampaignConverged && !audit.Passed {
		// A new unresolved coverage/impact gap reopens the campaign loop until
		// it is resolved or an audited operator waiver/report decision is made.
		state.State = domain.CampaignIterating
		transitionedTo = string(domain.CampaignIterating)
	}
	state.UpdatedAt = e.now()
	if err := state.Validate(); err != nil {
		return err
	}
	if err := e.Store.UpdateCampaignState(ctx, *state); err != nil {
		return err
	}

	gaps := audit.Gaps
	if gaps == nil {
		gaps = []campaign.ConvergenceGap{}
	}
	payloadOut := map[string]any{
		"engagement_id":          engagementID,
		"state":                  string(state.State),
		"findings_verified":      review.FindingsVerified,
		"findings_unverified":    review.FindingsUnverified,
		"coverage_by_status":     review.CoverageByStatus,
		"open_lead_count":        len(review.OpenLeadIDs),
		"open_chain_count":       len(review.OpenChainIDs),
		"open_impact_goal_count": len(review.OpenImpactGoalIDs),
		"audit_hash":             audit.AuditHash,
		"audit_passed":           audit.Passed,
		"gap_count":              len(gaps),
		"gap_kinds":              campaignGapKinds(gaps),
	}
	if runID != "" {
		payloadOut["run_id"] = runID
	}
	if transitionedTo != "" {
		payloadOut["transitioned_to"] = transitionedTo
		payloadOut["previous_state"] = string(previous)
	}
	var runPtr *string
	if runID != "" {
		rid := runID
		runPtr = &rid
	}
	return e.appendEvent(ctx, runPtr, "", EventCampaignReview, domain.EventActorSystem, "campaign", payloadOut)
}

// --- follow-up plan linkage helpers ---

func campaignPlanReasonString(raw string, keys ...string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return ""
	}
	for _, key := range keys {
		if value, ok := obj[key].(string); ok {
			if v := strings.TrimSpace(value); v != "" {
				return v
			}
		}
	}
	return ""
}

func (e *Engine) campaignFollowupParentRunID(ctx context.Context, plan domain.CampaignPlan) string {
	if e == nil || e.Store == nil || plan.Kind != domain.CampaignPlanFollowup {
		return ""
	}
	if parent := campaignPlanReasonString(plan.ReasonJSON, "parent_run_id"); parent != "" {
		return parent
	}
	if state, err := e.Store.GetCampaignState(ctx, plan.EngagementID); err == nil && state.CurrentPlanID != "" && state.CurrentPlanID != plan.ID {
		if prev, err := e.Store.GetCampaignPlan(ctx, state.CurrentPlanID); err == nil && strings.TrimSpace(prev.RunID) != "" {
			return strings.TrimSpace(prev.RunID)
		}
	}
	plans, err := e.Store.ListCampaignPlansByEngagement(ctx, plan.EngagementID)
	if err != nil {
		return ""
	}
	for i := len(plans) - 1; i >= 0; i-- {
		p := plans[i]
		if p.ID == plan.ID {
			continue
		}
		if rid := strings.TrimSpace(p.RunID); rid != "" {
			return rid
		}
	}
	return ""
}
