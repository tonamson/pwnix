package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Campaign orchestration tool/gate limits (V3 Task 8).
const (
	maxCampaignToolIDBytes          = 128
	maxCampaignToolJSONBytes        = 64 * 1024
	maxCampaignToolAttestationBytes = 8192
)

// Campaign lifecycle event kinds emitted by supervisor tools/gates.
const (
	eventCampaignPlanStarted       = "campaign_plan_started"
	eventCampaignPlanUpdateApplied = "campaign_plan_update_applied"
	eventCampaignReportAuthorized  = "campaign_report_authorized"
)

// Structured campaign gate errors. Error() messages always start with the
// stable code and include only safe IDs/hashes/gap codes (never secrets or
// raw untrusted brief/plan content).
var (
	ErrCampaignPlanRequired       = errors.New("campaign_plan_required")
	ErrCampaignPlanAlreadyStarted = errors.New("campaign_plan_already_started")
	ErrCampaignReportBlocked      = errors.New("campaign_report_blocked")
	ErrCampaignStateRequired      = errors.New("campaign_state_required")
	ErrCampaignServiceUnavailable = errors.New("campaign_service_unavailable")
	ErrCampaignPlanIntegrity      = errors.New("campaign_plan_integrity_failed")
)

var _ campaign.PlanExecutor = (*Engine)(nil)

// campaignToolError preserves errors.Is/As while returning a redacted,
// bounded message to the model/tool layer.
type campaignToolError struct {
	msg string
	err error
}

func (e *campaignToolError) Error() string { return e.msg }
func (e *campaignToolError) Unwrap() error { return e.err }

func truncateCampaignError(msg string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	msg = strings.ToValidUTF8(msg, "\uFFFD")
	runes := []rune(msg)
	if len(runes) <= maxRunes {
		return msg
	}
	return string(runes[:maxRunes-3]) + "..."
}

func (e *Engine) sanitizeCampaignError(err error) error {
	if err == nil {
		return nil
	}
	var existing *campaignToolError
	if errors.As(err, &existing) {
		return err
	}
	msg := err.Error()
	if e != nil {
		if red := e.effectiveRedactor(); red != nil {
			msg = red.RedactString(msg)
		}
	}
	msg = truncateCampaignError(msg, 1024)
	return &campaignToolError{msg: msg, err: err}
}

func (t *supervisorTools) sanitizeCampaignError(err error) error {
	if t == nil || t.engine == nil {
		if err == nil {
			return nil
		}
		return &campaignToolError{msg: truncateCampaignError(err.Error(), 1024), err: err}
	}
	return t.engine.sanitizeCampaignError(err)
}

func campaignGateError(sentinel error, detail map[string]any) error {
	if detail == nil {
		return sentinel
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return sentinel
	}
	return fmt.Errorf("%w: %s", sentinel, string(b))
}

func (e *Engine) effectiveCampaignService() *campaign.Service {
	if e == nil || e.CampaignService == nil {
		return nil
	}
	cp := *e.CampaignService
	if cp.Store == nil {
		cp.Store = e.Store
	}
	if cp.Now == nil {
		cp.Now = e.Now
	}
	if cp.NewID == nil {
		cp.NewID = uuid.NewString
	}
	if cp.Store == nil {
		return nil
	}
	return &cp
}

func (e *Engine) effectiveCoverageService() *campaign.CoverageService {
	if e == nil {
		return nil
	}
	if e.CoverageService != nil {
		cp := *e.CoverageService
		if cp.Store == nil {
			cp.Store = e.Store
		}
		if cp.Now == nil {
			cp.Now = e.Now
		}
		if cp.NewID == nil {
			cp.NewID = uuid.NewString
		}
		if cp.Redactor == nil {
			cp.Redactor = e.effectiveRedactor()
		}
		if cp.Store == nil {
			return nil
		}
		return &cp
	}
	if e.Store == nil {
		return nil
	}
	return &campaign.CoverageService{
		Store: e.Store, Now: e.Now, NewID: uuid.NewString,
		Redactor: e.effectiveRedactor(),
	}
}

func validateCampaignToolID(field, raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(value) > maxCampaignToolIDBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxCampaignToolIDBytes)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s contains a control character", field)
		}
	}
	return value, nil
}

func validateCampaignToolJSONString(field, raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%s is not valid UTF-8", field)
	}
	if len(raw) > maxCampaignToolJSONBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxCampaignToolJSONBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	return trimmed, nil
}

func decodeStrictCampaignJSON(raw string, out any) error {
	if err := validateCampaignObjectText(raw); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(raw)
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON content")
		}
		return err
	}
	return nil
}

func validateCampaignObjectText(raw string) error {
	if !utf8.ValidString(raw) {
		return errors.New("not valid UTF-8")
	}
	if len(raw) > maxCampaignToolJSONBytes {
		return fmt.Errorf("exceeds %d bytes", maxCampaignToolJSONBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("is required")
	}
	if trimmed[0] != '{' {
		return errors.New("must be a JSON object")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON content")
		}
		return err
	}
	if obj == nil {
		return errors.New("must be a JSON object")
	}
	if len(obj) == 0 {
		return errors.New("must not be empty")
	}
	return nil
}

func validateCampaignToolObjectField(field, raw string) (string, error) {
	trimmed, err := validateCampaignToolJSONString(field, raw)
	if err != nil {
		return "", err
	}
	if err := validateCampaignObjectText(trimmed); err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	return trimmed, nil
}

// requireCampaignProposalAccess validates engagement ownership, campaign
// state presence and draft-vs-active authorization for proposal tools. Draft
// campaigns intentionally allow proposal/brainstorm tools without an active
// authorization; non-draft campaigns require a currently authorized
// engagement.
func (t *supervisorTools) requireCampaignProposalAccess(ctx context.Context, tool, engagementID string) (*domain.Engagement, *domain.CampaignState, *campaign.Service, error) {
	if t == nil || t.engine == nil || t.engine.Store == nil {
		return nil, nil, nil, errors.New("engine: store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, nil, nil, fmt.Errorf("engine: supervisor tool %q: engagement_id is required", tool)
	}
	if engagementID != t.engagementID {
		return nil, nil, nil, t.deny(ctx, nil, tool, "engagement_id does not match this thread's engagement")
	}
	eng, err := t.engine.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, nil, nil, err
	}
	state, err := t.engine.Store.GetCampaignState(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil, fmt.Errorf("%w: engagement %q has no campaign state", ErrCampaignStateRequired, engagementID)
		}
		return nil, nil, nil, err
	}
	switch state.State {
	case domain.CampaignDraft:
		if eng.Status != domain.EngagementDraft && !eng.Authorized(t.engine.now()) {
			reason := fmt.Sprintf("draft campaign engagement %q is not in draft status or authorized", engagementID)
			return nil, nil, nil, t.deny(ctx, nil, tool, reason)
		}
	default:
		if !eng.Authorized(t.engine.now()) {
			reason := fmt.Sprintf("engagement %q is not active or authorization is invalid", engagementID)
			return nil, nil, nil, t.deny(ctx, nil, tool, reason)
		}
	}
	svc := t.engine.effectiveCampaignService()
	if svc == nil {
		return nil, nil, nil, fmt.Errorf("%w: campaign service is not configured", ErrCampaignServiceUnavailable)
	}
	return eng, state, svc, nil
}

func (t *supervisorTools) requireCampaignReadAccess(ctx context.Context, tool, engagementID string) (*domain.Engagement, *domain.CampaignState, error) {
	if t == nil || t.engine == nil || t.engine.Store == nil {
		return nil, nil, errors.New("engine: store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, nil, fmt.Errorf("engine: supervisor tool %q: engagement_id is required", tool)
	}
	if engagementID != t.engagementID {
		return nil, nil, t.deny(ctx, nil, tool, "engagement_id does not match this thread's engagement")
	}
	eng, err := t.engine.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, nil, err
	}
	state, err := t.engine.Store.GetCampaignState(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: engagement %q has no campaign state", ErrCampaignStateRequired, engagementID)
		}
		return nil, nil, err
	}
	if state.State == domain.CampaignDraft {
		if eng.Status != domain.EngagementDraft && !eng.Authorized(t.engine.now()) {
			reason := fmt.Sprintf("draft campaign engagement %q is not in draft status or authorized", engagementID)
			return nil, nil, t.deny(ctx, nil, tool, reason)
		}
	} else if !eng.Authorized(t.engine.now()) {
		reason := fmt.Sprintf("engagement %q is not active or authorization is invalid", engagementID)
		return nil, nil, t.deny(ctx, nil, tool, reason)
	}
	return eng, state, nil
}

func marshalCampaignSummary(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// --- Proposal summaries (safe: IDs/versions/hashes/status only) ---

type campaignBriefToolSummary struct {
	EngagementID                 string `json:"engagement_id"`
	BriefID                      string `json:"brief_id"`
	Version                      int    `json:"version"`
	Status                       string `json:"status"`
	ContentHash                  string `json:"content_hash"`
	TargetSnapshotHash           string `json:"target_snapshot_hash"`
	ProposalOnly                 bool   `json:"proposal_only"`
	RequiresOperatorConfirmation bool   `json:"requires_operator_confirmation"`
}

type campaignScopeToolSummary struct {
	EngagementID                 string `json:"engagement_id"`
	ProposalID                   string `json:"proposal_id"`
	Status                       string `json:"status"`
	DeltaHash                    string `json:"delta_hash"`
	ProposalOnly                 bool   `json:"proposal_only"`
	RequiresOperatorConfirmation bool   `json:"requires_operator_confirmation"`
}

type campaignPlanToolSummary struct {
	EngagementID                 string `json:"engagement_id"`
	PlanID                       string `json:"plan_id"`
	BriefID                      string `json:"brief_id,omitempty"`
	Iteration                    int    `json:"iteration"`
	Kind                         string `json:"kind"`
	Status                       string `json:"status"`
	RunID                        string `json:"run_id,omitempty"`
	ContentHash                  string `json:"content_hash"`
	ProposalOnly                 bool   `json:"proposal_only"`
	RequiresOperatorConfirmation bool   `json:"requires_operator_confirmation"`
}

// UpdateCampaignBrief persists a proposed brief version only. It never
// activates the engagement, applies scope or confirms anything.
func (t *supervisorTools) UpdateCampaignBrief(ctx context.Context, engagementID, briefJSON string) (string, error) {
	_, _, svc, err := t.requireCampaignProposalAccess(ctx, agents.ToolUpdateCampaignBrief, engagementID)
	if err != nil {
		return "", err
	}
	var in campaign.BriefInput
	if err := decodeStrictCampaignJSON(briefJSON, &in); err != nil {
		return "", fmt.Errorf("invalid campaign brief_json: %w", err)
	}
	brief, err := svc.ProposeBrief(ctx, strings.TrimSpace(engagementID), in)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	// Seed untested impact_goal coverage ledger candidates for the proposed
	// brief goals. AddCandidate enforces the trust boundary (untested only,
	// bounded/redacted metadata, dedupe) and preserves existing status/evidence.
	if goalsRaw := strings.TrimSpace(brief.ImpactGoalsJSON); goalsRaw != "" {
		var goals []string
		if err := json.Unmarshal([]byte(goalsRaw), &goals); err != nil {
			return "", t.sanitizeCampaignError(err)
		}
		if len(goals) > 0 {
			cov := t.engine.effectiveCoverageService()
			if cov == nil {
				return "", fmt.Errorf("%w: coverage service is not configured", ErrCampaignServiceUnavailable)
			}
			for _, goal := range goals {
				if !campaign.ValidImpactGoal(goal) {
					return "", fmt.Errorf("campaign brief has unknown impact goal %q", goal)
				}
				if _, err := cov.AddCandidate(ctx, campaign.CoverageCandidate{
					EngagementID: brief.EngagementID,
					Kind:         domain.CoverageImpactGoal,
					DedupeKey:    goal,
					Title:        goal,
					Source:       "supervisor",
					Metadata: map[string]any{
						"origin":        "brief_proposal",
						"brief_id":      brief.ID,
						"brief_version": brief.Version,
						"proposal_only": true,
						"engagement_id": brief.EngagementID,
					},
				}); err != nil {
					return "", t.sanitizeCampaignError(err)
				}
			}
		}
	}
	out, err := marshalCampaignSummary(campaignBriefToolSummary{
		EngagementID: brief.EngagementID, BriefID: brief.ID, Version: brief.Version,
		Status: string(brief.Status), ContentHash: brief.ContentHash,
		TargetSnapshotHash: brief.TargetSnapshotHash,
		ProposalOnly:       true, RequiresOperatorConfirmation: true,
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return out, nil
}

type campaignScopeDeltaArg struct {
	Add           []campaign.ScopeRuleSpec `json:"add"`
	RemoveRuleIDs []string                 `json:"remove_rule_ids"`
}

// ProposeScopeUpdate persists a proposed scope delta plus attestation only.
func (t *supervisorTools) ProposeScopeUpdate(ctx context.Context, engagementID, deltaJSON, attestation string) (string, error) {
	_, _, svc, err := t.requireCampaignProposalAccess(ctx, agents.ToolProposeScopeUpdate, engagementID)
	if err != nil {
		return "", err
	}
	if !utf8.ValidString(attestation) {
		return "", errors.New("campaign scope attestation is not valid UTF-8")
	}
	attestation = strings.TrimSpace(attestation)
	if attestation == "" {
		return "", errors.New("campaign scope attestation is required")
	}
	if len(attestation) > maxCampaignToolAttestationBytes {
		return "", fmt.Errorf("campaign scope attestation exceeds %d bytes", maxCampaignToolAttestationBytes)
	}
	var delta campaignScopeDeltaArg
	if err := decodeStrictCampaignJSON(deltaJSON, &delta); err != nil {
		return "", fmt.Errorf("invalid campaign delta_json: %w", err)
	}
	proposal, err := svc.ProposeScopeUpdate(ctx, strings.TrimSpace(engagementID), campaign.ScopeDeltaInput{
		Add: delta.Add, RemoveRuleIDs: delta.RemoveRuleIDs, Attestation: attestation,
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	deltaHash, err := campaign.CanonicalCampaignHash("scope_delta", json.RawMessage(proposal.DeltaJSON))
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	out, err := marshalCampaignSummary(campaignScopeToolSummary{
		EngagementID: proposal.EngagementID, ProposalID: proposal.ID,
		Status: string(proposal.Status), DeltaHash: deltaHash,
		ProposalOnly: true, RequiresOperatorConfirmation: true,
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return out, nil
}

func (t *supervisorTools) campaignPlanProposalTarget(ctx context.Context, engagementID string, state *domain.CampaignState) (domain.CampaignPlanKind, string, error) {
	briefs, err := t.engine.Store.ListCampaignBriefs(ctx, engagementID)
	if err != nil {
		return "", "", err
	}
	var latest *domain.CampaignBrief
	if len(briefs) > 0 {
		cp := briefs[len(briefs)-1]
		latest = &cp
	}
	approved, err := t.engine.Store.GetLatestApprovedCampaignBrief(ctx, engagementID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", "", err
	}
	if errors.Is(err, store.ErrNotFound) {
		approved = nil
	}
	var kind domain.CampaignPlanKind
	switch state.State {
	case domain.CampaignDraft, domain.CampaignPlanned:
		kind = domain.CampaignPlanInitial
	default:
		kind = domain.CampaignPlanFollowup
	}
	if kind == domain.CampaignPlanFollowup {
		if approved == nil {
			return "", "", fmt.Errorf("%w: approved campaign brief is required for a follow-up plan", store.ErrConflict)
		}
		return kind, approved.ID, nil
	}
	if latest != nil && (latest.Status == domain.CampaignBriefProposed || latest.Status == domain.CampaignBriefApproved) {
		return kind, latest.ID, nil
	}
	if approved != nil {
		return kind, approved.ID, nil
	}
	return "", "", fmt.Errorf("%w: campaign brief is required before proposing a plan", store.ErrConflict)
}

// ProposeCampaignPlan persists a proposed initial or follow-up plan only.
func (t *supervisorTools) ProposeCampaignPlan(ctx context.Context, engagementID, planJSON, reasonJSON string) (string, error) {
	_, state, svc, err := t.requireCampaignProposalAccess(ctx, agents.ToolProposeCampaignPlan, engagementID)
	if err != nil {
		return "", err
	}
	engagementID = strings.TrimSpace(engagementID)
	planJSON, err = validateCampaignToolObjectField("plan_json", planJSON)
	if err != nil {
		return "", fmt.Errorf("invalid campaign plan_json: %w", err)
	}
	reasonJSON, err = validateCampaignToolObjectField("reason_json", reasonJSON)
	if err != nil {
		return "", fmt.Errorf("invalid campaign reason_json: %w", err)
	}
	kind, briefID, err := t.campaignPlanProposalTarget(ctx, engagementID, state)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	plan, err := svc.ProposePlan(ctx, engagementID, campaign.PlanInput{
		Kind: kind, BriefID: briefID, PlanJSON: json.RawMessage(planJSON),
		ReasonJSON: json.RawMessage(reasonJSON),
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	out, err := marshalCampaignSummary(campaignPlanToolSummary{
		EngagementID: plan.EngagementID, PlanID: plan.ID, BriefID: plan.BriefID,
		Iteration: plan.Iteration, Kind: string(plan.Kind), Status: string(plan.Status),
		RunID: plan.RunID, ContentHash: plan.ContentHash,
		ProposalOnly: true, RequiresOperatorConfirmation: true,
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return out, nil
}

func (t *supervisorTools) activeCampaignPlan(ctx context.Context, engagementID string, state *domain.CampaignState) (*domain.CampaignPlan, error) {
	if state.CurrentPlanID != "" {
		plan, err := t.engine.Store.GetCampaignPlan(ctx, state.CurrentPlanID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: active campaign plan is unavailable", store.ErrConflict)
			}
			return nil, err
		}
		if plan.EngagementID != engagementID {
			return nil, fmt.Errorf("%w: active campaign plan belongs to another engagement", store.ErrConflict)
		}
		if plan.Status != domain.CampaignPlanApproved && plan.Status != domain.CampaignPlanRunning {
			return nil, fmt.Errorf("%w: active campaign plan is not active (got %s)", store.ErrConflict, plan.Status)
		}
		return plan, nil
	}
	plans, err := t.engine.Store.ListCampaignPlansByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	for i := len(plans) - 1; i >= 0; i-- {
		p := plans[i]
		if (p.Status == domain.CampaignPlanApproved || p.Status == domain.CampaignPlanRunning) && p.RunID != "" {
			cp := p
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("%w: active campaign plan is unavailable", store.ErrConflict)
}

// ProposePlanUpdate persists a pending-only update proposal for the active
// iterating campaign run. Running/completed/unknown nodes are rejected and
// only add_nodes/cancel_node_ids mutations are accepted; no DAG mutation
// happens until operator confirmation and Task 9 engine application.
func (t *supervisorTools) ProposePlanUpdate(ctx context.Context, engagementID, runID, updateJSON, reasonJSON string) (string, error) {
	_, state, svc, err := t.requireCampaignProposalAccess(ctx, agents.ToolProposePlanUpdate, engagementID)
	if err != nil {
		return "", err
	}
	engagementID = strings.TrimSpace(engagementID)
	runID, err = validateCampaignToolID("run_id", runID)
	if err != nil {
		return "", err
	}
	if state.State != domain.CampaignIterating {
		return "", fmt.Errorf("%w: campaign plan update requires iterating state (got %s)", store.ErrConflict, state.State)
	}
	run, err := t.engine.Store.GetRun(ctx, runID)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	if run.EngagementID != engagementID {
		return "", t.deny(ctx, nil, agents.ToolProposePlanUpdate, "run_id does not belong to this engagement")
	}
	if isTerminalRun(run.Status) {
		return "", fmt.Errorf("%w: campaign plan update requires a non-terminal active run (got %s)", store.ErrConflict, run.Status)
	}
	activePlan, err := t.activeCampaignPlan(ctx, engagementID, state)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	if strings.TrimSpace(activePlan.RunID) == "" || activePlan.RunID != runID {
		return "", fmt.Errorf("%w: run_id does not match the active campaign plan run", store.ErrConflict)
	}
	updateJSON, err = validateCampaignToolObjectField("update_json", updateJSON)
	if err != nil {
		return "", fmt.Errorf("invalid campaign update_json: %w", err)
	}
	nodes, err := t.engine.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	if err := store.ValidateCampaignPlanUpdateJSON(updateJSON, nodes); err != nil {
		return "", t.sanitizeCampaignError(fmt.Errorf("invalid campaign update_json: %w", err))
	}
	reasonJSON, err = validateCampaignToolObjectField("reason_json", reasonJSON)
	if err != nil {
		return "", fmt.Errorf("invalid campaign reason_json: %w", err)
	}
	brief, err := t.engine.Store.GetLatestApprovedCampaignBrief(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: approved campaign brief is required", store.ErrConflict)
		}
		return "", t.sanitizeCampaignError(err)
	}
	plan, err := svc.ProposePlan(ctx, engagementID, campaign.PlanInput{
		Kind: domain.CampaignPlanUpdate, BriefID: brief.ID,
		PlanJSON: json.RawMessage(updateJSON), ReasonJSON: json.RawMessage(reasonJSON),
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	out, err := marshalCampaignSummary(campaignPlanToolSummary{
		EngagementID: plan.EngagementID, PlanID: plan.ID, BriefID: plan.BriefID,
		Iteration: plan.Iteration, Kind: string(plan.Kind), Status: string(plan.Status),
		RunID: plan.RunID, ContentHash: plan.ContentHash,
		ProposalOnly: true, RequiresOperatorConfirmation: true,
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return out, nil
}

// ReviewCampaignProgress returns the deterministic Campaign Review summary.
// The projection is explicit and safe: it never exposes the raw
// CampaignState convergence_json/waiver_json (which can contain operator
// waiver text/secrets) and only includes IDs, counts, sanitized caps status
// and the state enum string.
func (t *supervisorTools) ReviewCampaignProgress(ctx context.Context, engagementID string) (string, error) {
	_, _, err := t.requireCampaignReadAccess(ctx, agents.ToolReviewCampaignProgress, engagementID)
	if err != nil {
		return "", err
	}
	cov := t.engine.effectiveCoverageService()
	if cov == nil {
		return "", fmt.Errorf("%w: coverage service is not configured", ErrCampaignServiceUnavailable)
	}
	review, err := cov.Review(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	caps := review.CapsStatus
	if len(strings.TrimSpace(string(caps))) == 0 {
		caps = json.RawMessage(`{}`)
	}
	if red := t.engine.effectiveRedactor(); red != nil {
		if sanitized := red.RedactString(string(caps)); json.Valid([]byte(sanitized)) {
			caps = json.RawMessage(sanitized)
		} else {
			caps = json.RawMessage(`{}`)
		}
	}
	coverage := make(map[string]int, len(review.CoverageByStatus))
	for status, count := range review.CoverageByStatus {
		coverage[status] = count
	}
	summary := campaignReviewToolSummary{
		EngagementID:       review.EngagementID,
		State:              string(review.State.State),
		FindingsVerified:   review.FindingsVerified,
		FindingsUnverified: review.FindingsUnverified,
		CoverageByStatus:   coverage,
		OpenLeadIDs:        sortedCampaignIDs(review.OpenLeadIDs),
		OpenChainIDs:       sortedCampaignIDs(review.OpenChainIDs),
		OpenImpactGoalIDs:  sortedCampaignIDs(review.OpenImpactGoalIDs),
		CapsStatus:         caps,
		GeneratedAt:        review.GeneratedAt,
	}
	out, err := marshalCampaignSummary(summary)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return out, nil
}

type campaignReviewToolSummary struct {
	EngagementID       string          `json:"engagement_id"`
	State              string          `json:"state"`
	FindingsVerified   int             `json:"findings_verified"`
	FindingsUnverified int             `json:"findings_unverified"`
	CoverageByStatus   map[string]int  `json:"coverage_by_status"`
	OpenLeadIDs        []string        `json:"open_lead_ids"`
	OpenChainIDs       []string        `json:"open_chain_ids"`
	OpenImpactGoalIDs  []string        `json:"open_impact_goal_ids"`
	CapsStatus         json.RawMessage `json:"caps_status"`
	GeneratedAt        time.Time       `json:"generated_at"`
}

func sortedCampaignIDs(in []string) []string {
	out := append([]string(nil), in...)
	if out == nil {
		out = []string{}
	}
	sort.Strings(out)
	return out
}

type campaignConvergenceToolSummary struct {
	EngagementID   string                    `json:"engagement_id"`
	State          string                    `json:"state"`
	Passed         bool                      `json:"passed"`
	Gaps           []campaign.ConvergenceGap `json:"gaps"`
	GapCount       int                       `json:"gap_count"`
	AuditHash      string                    `json:"audit_hash"`
	WaiverRecorded bool                      `json:"waiver_recorded"`
}

// CampaignConvergenceAudit runs the deterministic convergence audit and
// returns a safe summary (passed, gap codes/IDs, audit_hash).
func (t *supervisorTools) CampaignConvergenceAudit(ctx context.Context, engagementID string) (string, error) {
	_, state, err := t.requireCampaignReadAccess(ctx, agents.ToolCampaignConvergenceAudit, engagementID)
	if err != nil {
		return "", err
	}
	cov := t.engine.effectiveCoverageService()
	if cov == nil {
		return "", fmt.Errorf("%w: coverage service is not configured", ErrCampaignServiceUnavailable)
	}
	engagementID = strings.TrimSpace(engagementID)
	audit, err := cov.ConvergenceAudit(ctx, engagementID)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	gaps := audit.Gaps
	if gaps == nil {
		gaps = []campaign.ConvergenceGap{}
	}
	_, waiverOK := parseRecordedWaiver(state.WaiverJSON)
	out, err := marshalCampaignSummary(campaignConvergenceToolSummary{
		EngagementID: engagementID, State: string(state.State),
		Passed: audit.Passed, Gaps: gaps, GapCount: len(gaps),
		AuditHash: audit.AuditHash, WaiverRecorded: waiverOK,
	})
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return out, nil
}

// --- Campaign context summary for Supervisor chat ---

type campaignContextBrief struct {
	ID                 string   `json:"id"`
	Version            int      `json:"version"`
	Status             string   `json:"status"`
	ContentHash        string   `json:"content_hash"`
	TargetSnapshotHash string   `json:"target_snapshot_hash,omitempty"`
	ImpactGoals        []string `json:"impact_goals,omitempty"`
}

type campaignContextPlan struct {
	ID          string `json:"id"`
	Iteration   int    `json:"iteration"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	RunID       string `json:"run_id,omitempty"`
	ContentHash string `json:"content_hash"`
}

type campaignContextSummary struct {
	EngagementID     string                `json:"engagement_id"`
	State            string                `json:"state"`
	CurrentBriefID   string                `json:"current_brief_id,omitempty"`
	CurrentPlanID    string                `json:"current_plan_id,omitempty"`
	ApprovedBrief    *campaignContextBrief `json:"approved_brief,omitempty"`
	LatestBrief      *campaignContextBrief `json:"latest_brief,omitempty"`
	LatestPlan       *campaignContextPlan  `json:"latest_plan,omitempty"`
	CoverageByStatus map[string]int        `json:"coverage_by_status,omitempty"`
	WaiverRecorded   bool                  `json:"waiver_recorded"`
}

func parseBriefImpactGoalsSummary(raw string) []string {
	var goals []string
	if err := json.Unmarshal([]byte(raw), &goals); err != nil {
		return nil
	}
	out := make([]string, 0, len(goals))
	for _, goal := range goals {
		goal = strings.TrimSpace(goal)
		if campaign.ValidImpactGoal(goal) && len(out) < 10 {
			out = append(out, goal)
		}
	}
	return out
}

func contextBriefFrom(b *domain.CampaignBrief) *campaignContextBrief {
	if b == nil {
		return nil
	}
	return &campaignContextBrief{
		ID: b.ID, Version: b.Version, Status: string(b.Status),
		ContentHash: b.ContentHash, TargetSnapshotHash: b.TargetSnapshotHash,
		ImpactGoals: parseBriefImpactGoalsSummary(b.ImpactGoalsJSON),
	}
}

// supervisorCampaignSummary returns a safe JSON summary for chat context:
// only state/IDs/versions/statuses/hashes/coverage counts and validated impact
// goal enums; never raw brief/plan JSON, titles, notes or target text.
func (e *Engine) supervisorCampaignSummary(ctx context.Context, engagementID string) (string, error) {
	if e == nil || e.Store == nil {
		return "", nil
	}
	state, err := e.Store.GetCampaignState(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	summary := campaignContextSummary{
		EngagementID: engagementID, State: string(state.State),
		CurrentBriefID: state.CurrentBriefID, CurrentPlanID: state.CurrentPlanID,
	}
	if approved, err := e.Store.GetLatestApprovedCampaignBrief(ctx, engagementID); err == nil {
		summary.ApprovedBrief = contextBriefFrom(approved)
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if latest, err := e.Store.GetLatestCampaignBrief(ctx, engagementID); err == nil {
		summary.LatestBrief = contextBriefFrom(latest)
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if latestPlan, err := e.Store.GetLatestCampaignPlan(ctx, engagementID); err == nil {
		summary.LatestPlan = &campaignContextPlan{
			ID: latestPlan.ID, Iteration: latestPlan.Iteration,
			Kind: string(latestPlan.Kind), Status: string(latestPlan.Status),
			RunID: latestPlan.RunID, ContentHash: latestPlan.ContentHash,
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	items, err := e.Store.ListCampaignCoverageItems(ctx, engagementID)
	if err != nil {
		return "", err
	}
	if len(items) > 0 {
		counts := map[string]int{}
		for _, item := range items {
			counts[string(item.Status)]++
		}
		summary.CoverageByStatus = counts
	}
	_, waiverOK := parseRecordedWaiver(state.WaiverJSON)
	summary.WaiverRecorded = waiverOK
	out, err := json.Marshal(summary)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// --- Integrity verification helpers for gates ---

type storedBriefTarget struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Ports string `json:"ports"`
	Notes string `json:"notes"`
}

type storedBriefScopeRule struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports"`
	Note  string `json:"note"`
}

type storedBriefDocument struct {
	Name        string                 `json:"name"`
	Objective   string                 `json:"objective"`
	Targets     []storedBriefTarget    `json:"targets"`
	Scope       []storedBriefScopeRule `json:"scope"`
	ImpactGoals []string               `json:"impact_goals"`
	LabSpec     json.RawMessage        `json:"lab_spec"`
	Constraints json.RawMessage        `json:"constraints"`
}

func verifyStoredCampaignBriefIntegrity(brief *domain.CampaignBrief) error {
	if brief == nil {
		return errors.New("brief is nil")
	}
	if brief.Status != domain.CampaignBriefApproved {
		return errors.New("brief is not approved")
	}
	if err := brief.Validate(); err != nil {
		return err
	}
	hash, err := campaign.BriefContentHash(json.RawMessage(brief.BriefJSON))
	if err != nil {
		return err
	}
	if hash != brief.ContentHash {
		return errors.New("brief content hash mismatch")
	}
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(brief.BriefJSON)))
	dec.DisallowUnknownFields()
	var doc storedBriefDocument
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("brief JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return fmt.Errorf("brief JSON: %w", err)
	}
	if strings.TrimSpace(doc.Name) == "" || strings.TrimSpace(doc.Objective) == "" {
		return errors.New("brief required content is missing")
	}
	targets := make([]campaign.TargetSpec, 0, len(doc.Targets))
	for _, target := range doc.Targets {
		targets = append(targets, campaign.TargetSpec{
			Kind: target.Kind, Value: target.Value, Ports: target.Ports, Notes: target.Notes,
		})
	}
	scope := make([]campaign.ScopeRuleSpec, 0, len(doc.Scope))
	for _, rule := range doc.Scope {
		scope = append(scope, campaign.ScopeRuleSpec{
			Type: rule.Type, Value: rule.Value, Ports: rule.Ports, Note: rule.Note,
		})
	}
	snapshot, err := campaign.TargetSnapshotHash(targets, scope)
	if err != nil {
		return fmt.Errorf("brief target snapshot: %w", err)
	}
	if snapshot != brief.TargetSnapshotHash {
		return errors.New("brief target snapshot hash mismatch")
	}
	scopeCanonical, err := policy.CanonicalApprovalJSON(doc.Scope)
	if err != nil || strings.TrimSpace(string(scopeCanonical)) != strings.TrimSpace(brief.ScopeJSON) {
		return errors.New("brief scope_json mismatch")
	}
	goalsCanonical, err := policy.CanonicalApprovalJSON(doc.ImpactGoals)
	if err != nil || strings.TrimSpace(string(goalsCanonical)) != strings.TrimSpace(brief.ImpactGoalsJSON) {
		return errors.New("brief impact_goals_json mismatch")
	}
	for _, goal := range doc.ImpactGoals {
		if !campaign.ValidImpactGoal(goal) {
			return errors.New("brief impact goal is invalid")
		}
	}
	return nil
}

func verifyStoredCampaignPlanIntegrity(plan *domain.CampaignPlan) error {
	if plan == nil {
		return errors.New("plan is nil")
	}
	if plan.Status != domain.CampaignPlanApproved {
		return errors.New("plan is not approved")
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	hash, err := campaign.PlanContentHash(json.RawMessage(plan.PlanJSON))
	if err != nil {
		return err
	}
	if hash != plan.ContentHash {
		return errors.New("plan content hash mismatch")
	}
	if err := validateCampaignObjectText(plan.PlanJSON); err != nil {
		return fmt.Errorf("plan JSON: %w", err)
	}
	return nil
}

// --- Waiver validation and hash ---

type recordedWaiver struct {
	reason    string
	waivedAt  time.Time
	state     domain.CampaignStatus
	auditHash string
	gaps      []campaign.ConvergenceGap
}

func parseRecordedWaiver(raw string) (recordedWaiver, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || len(trimmed) > maxCampaignToolJSONBytes || !utf8.ValidString(trimmed) {
		return recordedWaiver{}, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return recordedWaiver{}, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return recordedWaiver{}, false
	}
	allowed := map[string]bool{
		"reason": true, "waived_at": true, "waived_by": true,
		"incomplete": true, "state": true,
		"convergence_audit_hash": true, "gaps": true,
	}
	for key := range fields {
		if !allowed[key] {
			return recordedWaiver{}, false
		}
	}
	for _, key := range []string{"reason", "waived_at", "waived_by", "incomplete", "state"} {
		if _, ok := fields[key]; !ok {
			return recordedWaiver{}, false
		}
	}
	var reason string
	if err := json.Unmarshal(fields["reason"], &reason); err != nil {
		return recordedWaiver{}, false
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) < 10 || len(reason) > 8192 {
		return recordedWaiver{}, false
	}
	var waivedBy string
	if err := json.Unmarshal(fields["waived_by"], &waivedBy); err != nil || waivedBy != "operator" {
		return recordedWaiver{}, false
	}
	var incomplete bool
	if err := json.Unmarshal(fields["incomplete"], &incomplete); err != nil || !incomplete {
		return recordedWaiver{}, false
	}
	var waivedAtRaw string
	if err := json.Unmarshal(fields["waived_at"], &waivedAtRaw); err != nil {
		return recordedWaiver{}, false
	}
	if waivedAtRaw == "" || waivedAtRaw != strings.TrimSpace(waivedAtRaw) {
		return recordedWaiver{}, false
	}
	waivedAt, err := time.Parse(time.RFC3339Nano, waivedAtRaw)
	if err != nil || waivedAt.IsZero() {
		return recordedWaiver{}, false
	}
	var stateRaw string
	if err := json.Unmarshal(fields["state"], &stateRaw); err != nil {
		return recordedWaiver{}, false
	}
	state := domain.CampaignStatus(stateRaw)
	switch state {
	case domain.CampaignIterating, domain.CampaignBlocked, domain.CampaignConverged:
	default:
		return recordedWaiver{}, false
	}
	auditHash := ""
	if rawHash, ok := fields["convergence_audit_hash"]; ok {
		if err := json.Unmarshal(rawHash, &auditHash); err != nil || strings.TrimSpace(auditHash) == "" {
			return recordedWaiver{}, false
		}
	}
	var gaps []campaign.ConvergenceGap
	if rawGaps, ok := fields["gaps"]; ok {
		var anyGaps []any
		if err := json.Unmarshal(rawGaps, &anyGaps); err != nil {
			return recordedWaiver{}, false
		}
		_ = json.Unmarshal(rawGaps, &gaps)
	}
	return recordedWaiver{
		reason: reason, waivedAt: waivedAt, state: state,
		auditHash: auditHash, gaps: gaps,
	}, true
}

func campaignWaiverHash(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	canonical, err := policy.CanonicalApprovalJSON(json.RawMessage(trimmed))
	if err != nil {
		return ""
	}
	hash, err := campaign.CanonicalCampaignHash("waiver", json.RawMessage(canonical))
	if err != nil {
		return ""
	}
	return hash
}

// --- PlanExecutor implementation ---

func campaignPlanGoal(plan domain.CampaignPlan) string {
	extract := func(raw string, keys ...string) string {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] != '{' {
			return ""
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return ""
		}
		for _, key := range keys {
			if value, ok := obj[key].(string); ok {
				if value = strings.TrimSpace(value); value != "" {
					return value
				}
			}
		}
		return ""
	}
	goal := extract(plan.ReasonJSON, "goal_summary", "goal", "objective")
	if goal == "" {
		goal = extract(plan.PlanJSON, "goal", "objective", "goal_summary", "summary", "title")
	}
	if goal == "" {
		goal = "Execute approved campaign plan " + plan.ID
	}
	return truncateRunes(goal, 2000)
}

func campaignJSONObjectsEqual(a, b string) bool {
	ca, errA := policy.CanonicalApprovalJSON(json.RawMessage(strings.TrimSpace(a)))
	if errA != nil {
		return false
	}
	cb, errB := policy.CanonicalApprovalJSON(json.RawMessage(strings.TrimSpace(b)))
	if errB != nil {
		return false
	}
	return string(ca) == string(cb)
}

func (e *Engine) findCampaignPlanStartedRun(ctx context.Context, planID string) (string, bool, error) {
	if e == nil || e.Store == nil || planID == "" {
		return "", false, nil
	}
	events, err := e.Store.ListEventsFiltered(ctx, store.EventFilter{
		Kind: eventCampaignPlanStarted, Limit: 10000,
	})
	if err != nil {
		return "", false, err
	}
	for i := len(events) - 1; i >= 0; i-- {
		var payload struct {
			PlanID string `json:"plan_id"`
			RunID  string `json:"run_id"`
		}
		if err := json.Unmarshal([]byte(events[i].PayloadJSON), &payload); err != nil {
			continue
		}
		if payload.PlanID == planID && strings.TrimSpace(payload.RunID) != "" {
			return strings.TrimSpace(payload.RunID), true, nil
		}
	}
	return "", false, nil
}

// StartCampaignPlan implements campaign.PlanExecutor. It creates and enqueues
// a normal engine run for an approved initial/follow-up campaign plan using
// the plan's derived goal, links the stored plan/runs and records a safe
// campaign_plan_started event. It is idempotent per plan ID: repeated calls
// return the already created run without enqueuing another run job. When a
// stored plan row exists, the stored row is authoritative: caller-supplied
// plan JSON/hash/brief/reason/kind/status mismatches fail closed and all goal,
// brief integrity and linkage checks use the stored row.
func (e *Engine) StartCampaignPlan(ctx context.Context, plan domain.CampaignPlan) (string, error) {
	if e == nil || e.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	plan.ID = strings.TrimSpace(plan.ID)
	plan.EngagementID = strings.TrimSpace(plan.EngagementID)
	plan.BriefID = strings.TrimSpace(plan.BriefID)
	plan.RunID = strings.TrimSpace(plan.RunID)
	if plan.ID == "" {
		return "", errors.New("engine: campaign plan id is required")
	}
	if plan.EngagementID == "" {
		return "", errors.New("engine: campaign plan engagement_id is required")
	}

	stored, storedErr := e.Store.GetCampaignPlan(ctx, plan.ID)
	if storedErr != nil && !errors.Is(storedErr, store.ErrNotFound) {
		return "", storedErr
	}
	var computedHash string
	if storedErr == nil {
		if stored.EngagementID != plan.EngagementID {
			return "", fmt.Errorf("%w: campaign plan belongs to another engagement", ErrCampaignPlanIntegrity)
		}
		if err := verifyStoredCampaignPlanIntegrity(stored); err != nil {
			return "", fmt.Errorf("%w: stored campaign plan invalid: %v", ErrCampaignPlanIntegrity, err)
		}
		// Caller-supplied fields must be absent or match the stored row; the
		// stored row is then used exclusively for goal/brief/run decisions.
		if callerPlanJSON := strings.TrimSpace(plan.PlanJSON); callerPlanJSON != "" {
			callerHash, err := campaign.PlanContentHash(json.RawMessage(callerPlanJSON))
			if err != nil {
				return "", fmt.Errorf("%w: invalid campaign plan JSON: %v", ErrCampaignPlanIntegrity, err)
			}
			if callerHash != stored.ContentHash {
				return "", fmt.Errorf("%w: caller campaign plan JSON does not match stored plan content hash", ErrCampaignPlanIntegrity)
			}
		}
		if callerHash := strings.TrimSpace(plan.ContentHash); callerHash != "" && callerHash != stored.ContentHash {
			return "", fmt.Errorf("%w: caller campaign plan content hash does not match stored plan", ErrCampaignPlanIntegrity)
		}
		if plan.BriefID != "" && plan.BriefID != stored.BriefID {
			return "", fmt.Errorf("%w: caller campaign plan brief_id does not match stored plan", ErrCampaignPlanIntegrity)
		}
		if plan.Kind != "" && plan.Kind != stored.Kind {
			return "", fmt.Errorf("%w: caller campaign plan kind does not match stored plan", ErrCampaignPlanIntegrity)
		}
		if plan.Status != "" && plan.Status != stored.Status {
			return "", fmt.Errorf("%w: caller campaign plan status does not match stored plan", ErrCampaignPlanIntegrity)
		}
		if callerReason := strings.TrimSpace(plan.ReasonJSON); callerReason != "" && !campaignJSONObjectsEqual(callerReason, stored.ReasonJSON) {
			return "", fmt.Errorf("%w: caller campaign plan reason_json does not match stored plan", ErrCampaignPlanIntegrity)
		}
		plan = *stored
		computedHash = stored.ContentHash
	} else {
		if plan.Kind != domain.CampaignPlanInitial && plan.Kind != domain.CampaignPlanFollowup {
			return "", fmt.Errorf("%w: campaign plan kind %q cannot start a run", ErrCampaignPlanIntegrity, plan.Kind)
		}
		if plan.Status != "" && plan.Status != domain.CampaignPlanApproved {
			return "", fmt.Errorf("%w: campaign plan status must be approved (got %q)", ErrCampaignPlanIntegrity, plan.Status)
		}
		planHash, err := campaign.PlanContentHash(json.RawMessage(plan.PlanJSON))
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrCampaignPlanIntegrity, err)
		}
		if supplied := strings.TrimSpace(plan.ContentHash); supplied != "" && supplied != planHash {
			return "", fmt.Errorf("%w: campaign plan content hash mismatch", ErrCampaignPlanIntegrity)
		}
		computedHash = planHash
	}
	if plan.Kind != domain.CampaignPlanInitial && plan.Kind != domain.CampaignPlanFollowup {
		return "", fmt.Errorf("%w: campaign plan kind %q cannot start a run", ErrCampaignPlanIntegrity, plan.Kind)
	}
	if plan.Status != "" && plan.Status != domain.CampaignPlanApproved {
		return "", fmt.Errorf("%w: campaign plan status must be approved (got %q)", ErrCampaignPlanIntegrity, plan.Status)
	}

	// Verify the authoritative plan's brief integrity before any idempotent
	// linked-run return or new run start.
	if plan.BriefID == "" {
		return "", fmt.Errorf("%w: campaign plan brief_id is required", ErrCampaignPlanIntegrity)
	}
	brief, err := e.Store.GetCampaignBrief(ctx, plan.BriefID)
	if err != nil {
		return "", fmt.Errorf("%w: campaign brief is unavailable", ErrCampaignPlanIntegrity)
	}
	if brief.EngagementID != plan.EngagementID {
		return "", fmt.Errorf("%w: campaign brief belongs to another engagement", ErrCampaignPlanIntegrity)
	}
	if err := verifyStoredCampaignBriefIntegrity(brief); err != nil {
		return "", fmt.Errorf("%w: campaign brief invalid: %v", ErrCampaignPlanIntegrity, err)
	}
	latestBrief, err := e.Store.GetLatestApprovedCampaignBrief(ctx, plan.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: approved campaign brief is required", ErrCampaignPlanIntegrity)
		}
		return "", err
	}
	if latestBrief.ID != brief.ID {
		return "", fmt.Errorf("%w: campaign plan does not reference the latest approved brief", ErrCampaignPlanIntegrity)
	}

	if plan.RunID != "" {
		run, err := e.Store.GetRun(ctx, plan.RunID)
		if err != nil {
			return "", fmt.Errorf("%w: linked run %s is unavailable", ErrCampaignPlanAlreadyStarted, plan.RunID)
		}
		if run.EngagementID != plan.EngagementID {
			return "", fmt.Errorf("%w: linked run %s belongs to another engagement", ErrCampaignPlanIntegrity, plan.RunID)
		}
		return run.ID, nil
	}

	if existingRunID, ok, err := e.findCampaignPlanStartedRun(ctx, plan.ID); err != nil {
		return "", err
	} else if ok {
		run, rerr := e.Store.GetRun(ctx, existingRunID)
		if rerr != nil || run.EngagementID != plan.EngagementID {
			return "", fmt.Errorf("%w: recorded run %s is unavailable", ErrCampaignPlanAlreadyStarted, existingRunID)
		}
		// Repair a missing stored plan link if the plan row exists.
		if storedNow, serr := e.Store.GetCampaignPlan(ctx, plan.ID); serr == nil && strings.TrimSpace(storedNow.RunID) == "" {
			if storedNow.EngagementID != plan.EngagementID {
				return "", fmt.Errorf("%w: campaign plan belongs to another engagement", ErrCampaignPlanIntegrity)
			}
			storedNow.RunID = run.ID
			if uerr := e.Store.UpdateCampaignPlan(ctx, *storedNow); uerr != nil {
				return "", e.sanitizeCampaignError(uerr)
			}
		}
		return run.ID, nil
	}

	eng, err := e.Store.GetEngagement(ctx, plan.EngagementID)
	if err != nil {
		return "", err
	}
	if !eng.Authorized(e.now()) {
		return "", fmt.Errorf("%w: engagement %q", ErrEngagementNotAuthorized, plan.EngagementID)
	}

	goal := campaignPlanGoal(plan)
	run, err := e.StartRun(ctx, plan.EngagementID, goal, domain.OriginSupervisor, "{}")
	if err != nil {
		return "", err
	}
	if stored, err := e.Store.GetCampaignPlan(ctx, plan.ID); err == nil {
		if stored.RunID != "" && stored.RunID != run.ID {
			_ = e.failStartRun(ctx, run, fmt.Errorf("campaign plan %s already linked to run %s", plan.ID, stored.RunID))
			return "", fmt.Errorf("%w: campaign plan %s already linked to run %s", ErrCampaignPlanAlreadyStarted, plan.ID, stored.RunID)
		}
		stored.RunID = run.ID
		if err := e.Store.UpdateCampaignPlan(ctx, *stored); err != nil {
			_ = e.failStartRun(ctx, run, err)
			return "", e.sanitizeCampaignError(err)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		_ = e.failStartRun(ctx, run, err)
		return "", e.sanitizeCampaignError(err)
	}
	payload := map[string]any{
		"engagement_id": plan.EngagementID,
		"plan_id":       plan.ID,
		"run_id":        run.ID,
		"content_hash":  computedHash,
		"iteration":     plan.Iteration,
		"kind":          string(plan.Kind),
	}
	if parentRunID := e.campaignFollowupParentRunID(ctx, plan); parentRunID != "" {
		payload["parent_run_id"] = parentRunID
	}
	if err := e.appendEvent(ctx, &run.ID, "", eventCampaignPlanStarted, domain.EventActorSystem, "campaign", payload); err != nil {
		return "", e.sanitizeCampaignError(err)
	}
	return run.ID, nil
}

type campaignPlanUpdateDoc struct {
	Rationale     string            `json:"rationale"`
	Summary       string            `json:"summary"`
	AddNodes      []agents.PlanNode `json:"add_nodes"`
	CancelNodeIDs []string          `json:"cancel_node_ids"`
	Edges         []agents.PlanEdge `json:"edges"`
}

func decodeCampaignPlanUpdate(plan domain.CampaignPlan, nodes []domain.Node) (agents.PlanResult, error) {
	var result agents.PlanResult
	trimmed := strings.TrimSpace(plan.PlanJSON)
	if err := validateCampaignObjectText(trimmed); err != nil {
		return result, fmt.Errorf("plan_json: %w", err)
	}
	if err := store.ValidateCampaignPlanUpdateJSON(trimmed, nodes); err != nil {
		return result, err
	}
	var doc campaignPlanUpdateDoc
	if err := decodeStrictCampaignJSON(trimmed, &doc); err != nil {
		return result, fmt.Errorf("plan_json: %w", err)
	}
	result.Rationale = strings.TrimSpace(doc.Rationale)
	if result.Rationale == "" {
		result.Rationale = strings.TrimSpace(doc.Summary)
	}
	result.AddNodes = make([]agents.PlanNode, 0, len(doc.AddNodes))
	for _, node := range doc.AddNodes {
		n := node
		n.Title = strings.TrimSpace(n.Title)
		n.AgentRole = strings.TrimSpace(n.AgentRole)
		n.Instructions = strings.TrimSpace(n.Instructions)
		if n.Instructions == "" {
			n.Instructions = "Execute the approved campaign plan update step: " + n.Title
		}
		n.ExpectedOutput = strings.TrimSpace(n.ExpectedOutput)
		n.SuccessCriteria = strings.TrimSpace(n.SuccessCriteria)
		for i := range n.ToolIntent {
			n.ToolIntent[i] = strings.TrimSpace(n.ToolIntent[i])
		}
		for i := range n.DependsOnNodeIDs {
			n.DependsOnNodeIDs[i] = strings.TrimSpace(n.DependsOnNodeIDs[i])
		}
		result.AddNodes = append(result.AddNodes, n)
	}
	result.CancelNodeIDs = make([]string, 0, len(doc.CancelNodeIDs))
	for _, ref := range doc.CancelNodeIDs {
		result.CancelNodeIDs = append(result.CancelNodeIDs, strings.TrimSpace(ref))
	}
	result.Edges = make([]agents.PlanEdge, 0, len(doc.Edges))
	for _, edge := range doc.Edges {
		result.Edges = append(result.Edges, agents.PlanEdge{
			From: strings.TrimSpace(edge.From),
			To:   strings.TrimSpace(edge.To),
			Kind: strings.TrimSpace(edge.Kind),
		})
	}
	return result, nil
}

func (e *Engine) campaignPlanUpdateAlreadyApplied(ctx context.Context, runID, planKey string) (bool, error) {
	events, err := e.Store.ListEventsFiltered(ctx, store.EventFilter{
		RunID: runID, Kind: eventCampaignPlanUpdateApplied, Limit: 1000,
	})
	if err != nil {
		return false, err
	}
	for _, ev := range events {
		var payload struct {
			PlanKey string `json:"plan_key"`
		}
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
			continue
		}
		if payload.PlanKey == planKey {
			return true, nil
		}
	}
	return false, nil
}

// ApplyCampaignPlanUpdate implements campaign.PlanExecutor. It validates the
// pending-only update JSON against the run's current nodes and applies
// add_nodes/cancel_node_ids through the existing planner replan path
// (ReplanPending). Running/completed/unknown nodes are rejected before any
// write. Repeated application of the same plan/update to the same run is
// idempotent and does not duplicate nodes or events.
func (e *Engine) ApplyCampaignPlanUpdate(ctx context.Context, plan domain.CampaignPlan) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runID := strings.TrimSpace(plan.RunID)
	if runID == "" {
		return fmt.Errorf("%w: campaign plan update requires run_id", store.ErrConflict)
	}
	if plan.Kind != "" && plan.Kind != domain.CampaignPlanUpdate {
		return fmt.Errorf("%w: apply plan update requires kind update (got %s)", store.ErrConflict, plan.Kind)
	}
	engagementID := strings.TrimSpace(plan.EngagementID)
	if engagementID == "" {
		return fmt.Errorf("%w: campaign plan update requires engagement_id", store.ErrConflict)
	}
	if plan.ContentHash != "" && len(plan.ContentHash) > 128 {
		return fmt.Errorf("%w: campaign plan content_hash is invalid", store.ErrConflict)
	}
	if err := validateCampaignObjectText(plan.PlanJSON); err != nil {
		return fmt.Errorf("%w: campaign plan_json: %v", store.ErrConflict, err)
	}
	computedHash, err := campaign.PlanContentHash(json.RawMessage(plan.PlanJSON))
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrConflict, err)
	}
	if plan.ContentHash != "" && strings.TrimSpace(plan.ContentHash) != computedHash {
		return fmt.Errorf("%w: campaign plan content hash mismatch", store.ErrConflict)
	}
	planKey := computedHash
	if id := strings.TrimSpace(plan.ID); id != "" {
		planKey = id + "\x00" + computedHash
	}

	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if run.EngagementID != engagementID {
		return fmt.Errorf("%w: run %s does not belong to engagement %s", store.ErrConflict, runID, engagementID)
	}
	if state, err := e.Store.GetCampaignState(ctx, engagementID); err == nil {
		if state.State != domain.CampaignIterating {
			return fmt.Errorf("%w: campaign plan update requires iterating state (got %s)", store.ErrConflict, state.State)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if isTerminalRun(run.Status) {
		return fmt.Errorf("%w: run %s is %s and cannot be updated", store.ErrConflict, runID, run.Status)
	}
	if applied, err := e.campaignPlanUpdateAlreadyApplied(ctx, runID, planKey); err != nil {
		return err
	} else if applied {
		return nil
	}
	nodes, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return err
	}
	updatePlan := plan
	updatePlan.PlanJSON = string(json.RawMessage(strings.TrimSpace(plan.PlanJSON)))
	replan, err := decodeCampaignPlanUpdate(updatePlan, nodes)
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrConflict, err)
	}
	if err := e.ReplanPending(ctx, runID, replan); err != nil {
		return err
	}
	payload := map[string]any{
		"engagement_id": engagementID,
		"run_id":        runID,
		"plan_key":      planKey,
		"content_hash":  computedHash,
		"plan_id":       strings.TrimSpace(plan.ID),
		"added_nodes":   len(replan.AddNodes),
		"cancelled":     len(replan.CancelNodeIDs),
	}
	if err := e.appendEvent(ctx, &runID, "", eventCampaignPlanUpdateApplied, domain.EventActorSystem, "campaign", payload); err != nil {
		return e.sanitizeCampaignError(err)
	}
	return nil
}

// --- start_run_plan / request_report campaign gates ---

func (t *supervisorTools) startCampaignRunPlan(ctx context.Context, engagementID string, state *domain.CampaignState) (string, error) {
	now := t.engine.now()
	eng, err := t.engine.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return "", err
	}
	if !eng.Authorized(now) {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"state":         string(state.State),
			"reason":        "engagement_not_active",
		})
	}
	if state.State == domain.CampaignDraft {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"state":         string(state.State),
			"reason":        "draft_campaign",
		})
	}
	if state.State != domain.CampaignIterating && !state.State.CanTransitionTo(domain.CampaignIterating) {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"state":         string(state.State),
			"reason":        "invalid_state_transition",
		})
	}
	brief, err := t.engine.Store.GetLatestApprovedCampaignBrief(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
				"engagement_id": engagementID,
				"state":         string(state.State),
				"reason":        "approved_brief_required",
			})
		}
		return "", t.sanitizeCampaignError(err)
	}
	if brief.EngagementID != engagementID || brief.Status != domain.CampaignBriefApproved {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"reason":        "approved_brief_invalid",
		})
	}
	if state.CurrentBriefID != "" && state.CurrentBriefID != brief.ID {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"reason":        "approved_brief_mismatch",
		})
	}
	if err := verifyStoredCampaignBriefIntegrity(brief); err != nil {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"brief_id":      brief.ID,
			"reason":        "approved_brief_integrity_failed",
		})
	}
	plan, err := t.engine.Store.GetLatestCampaignPlan(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
				"engagement_id": engagementID,
				"brief_id":      brief.ID,
				"reason":        "approved_plan_required",
			})
		}
		return "", t.sanitizeCampaignError(err)
	}
	if plan.EngagementID != engagementID {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"reason":        "approved_plan_invalid",
		})
	}
	if plan.Status != domain.CampaignPlanApproved {
		runs, runsErr := t.engine.Store.ListRunsByEngagement(ctx, engagementID)
		if runsErr != nil {
			return "", t.sanitizeCampaignError(runsErr)
		}
		if plan.RunID != "" || plan.Status == domain.CampaignPlanRunning || plan.Status == domain.CampaignPlanCompleted ||
			(plan.Status == domain.CampaignPlanProposed && len(runs) > 0) {
			return "", campaignGateError(ErrCampaignPlanAlreadyStarted, map[string]any{
				"engagement_id": engagementID,
				"plan_id":       plan.ID,
				"status":        string(plan.Status),
				"reason":        "run_already_started",
			})
		}
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"plan_id":       plan.ID,
			"status":        string(plan.Status),
			"reason":        "approved_plan_required",
		})
	}
	if plan.Kind == domain.CampaignPlanUpdate || (plan.Kind != domain.CampaignPlanInitial && plan.Kind != domain.CampaignPlanFollowup) {
		if strings.TrimSpace(plan.RunID) != "" {
			return "", campaignGateError(ErrCampaignPlanAlreadyStarted, map[string]any{
				"engagement_id": engagementID,
				"plan_id":       plan.ID,
				"kind":          string(plan.Kind),
				"reason":        "plan_already_attached_to_run",
			})
		}
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"plan_id":       plan.ID,
			"reason":        "approved_plan_invalid",
		})
	}
	if plan.BriefID == "" || plan.BriefID != brief.ID {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"plan_id":       plan.ID,
			"reason":        "approved_plan_brief_mismatch",
		})
	}
	if err := verifyStoredCampaignPlanIntegrity(plan); err != nil {
		return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
			"engagement_id": engagementID,
			"plan_id":       plan.ID,
			"reason":        "approved_plan_integrity_failed",
		})
	}
	if strings.TrimSpace(plan.RunID) != "" {
		return "", campaignGateError(ErrCampaignPlanAlreadyStarted, map[string]any{
			"engagement_id": engagementID,
			"plan_id":       plan.ID,
			"run_id":        plan.RunID,
			"reason":        "plan_already_has_run",
		})
	}
	runID, err := t.engine.StartCampaignPlan(ctx, *plan)
	if err != nil {
		if errors.Is(err, ErrCampaignPlanAlreadyStarted) || errors.Is(err, ErrCampaignPlanIntegrity) {
			return "", t.sanitizeCampaignError(err)
		}
		return "", t.sanitizeCampaignError(err)
	}
	// StartCampaignPlan links the stored plan row when present; verify and
	// repair the link defensively if needed, then advance campaign state.
	storedPlan, err := t.engine.Store.GetCampaignPlan(ctx, plan.ID)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	if storedPlan.EngagementID != engagementID {
		return "", fmt.Errorf("%w: campaign plan belongs to another engagement", store.ErrConflict)
	}
	if storedPlan.RunID == "" {
		storedPlan.RunID = runID
		if err := t.engine.Store.UpdateCampaignPlan(ctx, *storedPlan); err != nil {
			return "", t.sanitizeCampaignError(err)
		}
	} else if storedPlan.RunID != runID {
		return "", campaignGateError(ErrCampaignPlanAlreadyStarted, map[string]any{
			"engagement_id": engagementID,
			"plan_id":       plan.ID,
			"run_id":        storedPlan.RunID,
			"reason":        "plan_already_has_run",
		})
	}
	latestState, err := t.engine.Store.GetCampaignState(ctx, engagementID)
	if err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	if latestState.State != domain.CampaignIterating {
		if !latestState.State.CanTransitionTo(domain.CampaignIterating) {
			return "", campaignGateError(ErrCampaignPlanRequired, map[string]any{
				"engagement_id": engagementID,
				"state":         string(latestState.State),
				"reason":        "invalid_state_transition",
			})
		}
		latestState.State = domain.CampaignIterating
	}
	latestState.CurrentPlanID = plan.ID
	latestState.UpdatedAt = t.engine.now()
	if err := latestState.Validate(); err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	if err := t.engine.Store.UpdateCampaignState(ctx, *latestState); err != nil {
		return "", t.sanitizeCampaignError(err)
	}
	return runID, nil
}

// requestCampaignReport enforces the report-last guard: allowed only when the
// deterministic convergence audit passes in converged state or an audited
// operator report waiver is recorded and valid. It records the safe
// campaign_report_authorized metadata event before enqueuing the existing
// report job (no fake U4 report generation here).
func (t *supervisorTools) requestCampaignReport(ctx context.Context, run *domain.Run, state *domain.CampaignState) error {
	cov := t.engine.effectiveCoverageService()
	if cov == nil {
		return fmt.Errorf("%w: coverage service is not configured", ErrCampaignServiceUnavailable)
	}
	audit, err := cov.ConvergenceAudit(ctx, run.EngagementID)
	if err != nil {
		return t.sanitizeCampaignError(err)
	}
	auditGaps := audit.Gaps
	if auditGaps == nil {
		auditGaps = []campaign.ConvergenceGap{}
	}
	waiver, waiverOK := parseRecordedWaiver(state.WaiverJSON)
	waiverHash := ""
	if waiverOK {
		waiverHash = campaignWaiverHash(state.WaiverJSON)
		if waiverHash == "" {
			waiverOK = false
		}
	}
	convergedClean := state.State == domain.CampaignConverged && audit.Passed
	if !convergedClean && !waiverOK {
		reason := "not_converged"
		if state.State == domain.CampaignConverged && !audit.Passed {
			reason = "convergence_audit_failed"
		} else if strings.TrimSpace(state.WaiverJSON) != "" && strings.TrimSpace(state.WaiverJSON) != "{}" && !waiverOK {
			reason = "waiver_invalid"
		}
		detail := map[string]any{
			"engagement_id":          run.EngagementID,
			"run_id":                 run.ID,
			"state":                  string(state.State),
			"reason":                 reason,
			"convergence_audit_hash": audit.AuditHash,
			"waiver_hash":            "",
			"incomplete":             false,
			"gaps":                   auditGaps,
		}
		return campaignGateError(ErrCampaignReportBlocked, detail)
	}
	incomplete := waiverOK
	gaps := auditGaps
	if waiverOK && len(waiver.gaps) > 0 {
		gaps = waiver.gaps
	}
	if gaps == nil {
		gaps = []campaign.ConvergenceGap{}
	}
	payload := map[string]any{
		"run_id":                 run.ID,
		"engagement_id":          run.EngagementID,
		"convergence_audit_hash": audit.AuditHash,
		"waiver_hash":            waiverHash,
		"incomplete":             incomplete,
		"gaps":                   gaps,
	}
	if _, err := t.engine.EnqueueReport(ctx, run.ID); err != nil {
		return t.sanitizeCampaignError(err)
	}
	if err := t.engine.appendEvent(ctx, &run.ID, "", eventCampaignReportAuthorized, domain.EventActorSystem, "campaign", payload); err != nil {
		return t.sanitizeCampaignError(err)
	}
	return nil
}
