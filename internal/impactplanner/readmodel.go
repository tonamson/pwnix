package impactplanner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/store"
)

// Autonomous Impact Maximization Task A8: additive read-model helpers over the
// existing A4 planner ledger/checkpoint state. No new table, event kind or
// scheduler is introduced: every method derives its result from the durable
// impact_planner_iteration event ledger and the existing runs table.

const (
	// CampaignStatusRunning is the non-terminal state before any pause/stop.
	CampaignStatusRunning = "running"
	// CampaignStatusApprovalWait is the non-terminal pause awaiting U1 approval.
	CampaignStatusApprovalWait = "approval_wait"
	// CampaignStatusCompleted means the planner reached goals-complete or
	// no-available-actions with a complete cleanup attestation.
	CampaignStatusCompleted = "completed"
	// CampaignStatusStalled means anti-loop guards stopped the campaign.
	CampaignStatusStalled = "stalled"
	// CampaignStatusBudgetExhausted means the aggregate budget/cap stopped it.
	CampaignStatusBudgetExhausted = "budget_exhausted"
	// CampaignStatusStopped covers explicit operator stop/kill and other
	// terminal reasons.
	CampaignStatusStopped = "stopped"
)

// ErrCampaignNotFound reports a run without a durable impact planner campaign
// (or a missing run). It never embeds foreign IDs or secrets.
var ErrCampaignNotFound = errors.New("impactplanner: campaign not found")

// CampaignState is the A8/API read-model of one durable planner campaign.
// It exposes only IDs, fixed stop/status codes, budget counters and cleanup
// attestation metadata; no prompts, raw evidence, secrets or plan text.
type CampaignState struct {
	CampaignID            string
	EngagementID          string
	RunID                 string
	NodeID                string
	Goals                 []string
	Status                string
	StopReason            string
	Iterations            int
	Actions               int
	BudgetAfter           BudgetAfter
	BudgetConfig          *PlannerConfig
	CleanupAttestationRef string
	CleanupComplete       bool
	ApprovalID            string
	ApprovalHash          string
	ApprovalKind          string
	ApprovalActionID      string
	RequiredApprovalClass string
	ActiveElapsedMS       int64
	ApprovalWaitMS        int64
	LLMCallsCampaign      int
	TokensUsed            int64
}

// NormalizePlannerConfig exposes the canonical default/bounds normalization
// used by the planner so API approval bindings and runs hash the exact same
// effective budget. Negative/NaN/Inf values fail closed.
func NormalizePlannerConfig(cfg PlannerConfig) (PlannerConfig, error) {
	return normalizePlannerConfig(cfg)
}

// WithConfig returns a new Planner over the same dependencies with a
// normalized per-campaign budget config. The clone shares the process-wide
// planner runtime (per-campaign locks, active-campaign cancellation and
// atomic start claims) with its parent so concurrent API requests for the
// same run are serialized/rejected atomically and Stop cancels the actual
// active planner instance; durable state remains shared via Store.
func (p *Planner) WithConfig(cfg PlannerConfig) (*Planner, error) {
	if p == nil || p.store == nil || p.registry == nil || p.evidence == nil ||
		p.coverage == nil || p.approvals == nil || p.caps == nil ||
		p.cleanup == nil || p.executor == nil || p.redactor == nil {
		return nil, ErrPlannerNotConfigured
	}
	normalized, err := normalizePlannerConfig(cfg)
	if err != nil {
		return nil, err
	}
	now := p.now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Planner{
		store:         p.store,
		registry:      p.registry,
		evidence:      p.evidence,
		coverage:      p.coverage,
		approvals:     p.approvals,
		caps:          p.caps,
		cleanup:       p.cleanup,
		executor:      p.executor,
		chainAnalysis: p.chainAnalysis,
		llm:           p.llm,
		now:           now,
		cfg:           normalized,
		redactor:      p.redactor,
		runtime:       p.planRuntime(),
	}, nil
}

// ConfirmedGoals returns the sorted operator-confirmed impact goal set derived
// from the canonical V3/V4 brief/coverage read-model using the same validation
// as planner runs. An engagement with no confirmed goals returns
// ErrGoalNotConfirmed; cross-engagement data fails closed with ErrCrossEngagement.
func (p *Planner) ConfirmedGoals(ctx context.Context, engagementID string) ([]string, error) {
	if p == nil || p.store == nil || p.coverage == nil || p.redactor == nil {
		return nil, ErrPlannerNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" || !validSafeID(p.redactor, engagementID) {
		return nil, fmt.Errorf("%w: engagement_id is required", ErrInvalidRunRequest)
	}
	_, list, err := p.confirmedGoals(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), list...), nil
}

// CampaignStatusForStopReason maps a fixed planner stop reason to the public
// campaign status vocabulary.
func CampaignStatusForStopReason(reason string) string {
	switch strings.TrimSpace(reason) {
	case StopReasonGoalsComplete, StopReasonNoAvailableActions:
		return CampaignStatusCompleted
	case StopReasonStalled:
		return CampaignStatusStalled
	case StopReasonBudgetExhausted:
		return CampaignStatusBudgetExhausted
	case StopReasonApprovalWait:
		return CampaignStatusApprovalWait
	case "":
		return CampaignStatusRunning
	default:
		return CampaignStatusStopped
	}
}

// CampaignState returns the durable state of campaignID (campaign ID == run
// ID per the A4 contract). It reads only durable ledger events and run state;
// it never creates or mutates rows. Missing campaigns return
// ErrCampaignNotFound with no IDs in the error.
func (p *Planner) CampaignState(ctx context.Context, campaignID string) (CampaignState, error) {
	if p == nil || p.store == nil || p.redactor == nil {
		return CampaignState{}, ErrPlannerNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	campaignID = strings.TrimSpace(campaignID)
	if campaignID == "" || !validSafeID(p.redactor, campaignID) {
		return CampaignState{}, fmt.Errorf("%w: campaign_id is required", ErrInvalidRunRequest)
	}
	run, err := p.store.GetRun(ctx, campaignID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return CampaignState{}, ErrCampaignNotFound
		}
		return CampaignState{}, fmt.Errorf("impactplanner: load run for campaign: %w", err)
	}
	if strings.TrimSpace(run.EngagementID) == "" {
		return CampaignState{}, ErrCampaignNotFound
	}
	if _, gerr := p.store.GetEngagement(ctx, run.EngagementID); gerr != nil {
		if errors.Is(gerr, store.ErrNotFound) {
			return CampaignState{}, ErrCampaignNotFound
		}
		return CampaignState{}, fmt.Errorf("impactplanner: load engagement for campaign: %w", gerr)
	}
	state, iterations, err := p.deriveLedger(ctx, run.EngagementID, campaignID, campaignID)
	if err != nil {
		return CampaignState{}, err
	}
	if state.lastRecord == nil && len(state.goalSet) == 0 && state.iterationsUsed == 0 {
		return CampaignState{}, ErrCampaignNotFound
	}
	out := CampaignState{
		CampaignID:       campaignID,
		EngagementID:     run.EngagementID,
		RunID:            campaignID,
		NodeID:           state.nodeID,
		Goals:            append([]string(nil), state.goalSet...),
		Iterations:       state.iterationsUsed,
		Actions:          state.actionsUsed,
		ActiveElapsedMS:  state.activeElapsedMS,
		ApprovalWaitMS:   state.approvalWaitMS,
		LLMCallsCampaign: state.llmCallsCampaign,
		TokensUsed:       state.tokensUsed,
	}
	if out.Goals == nil {
		out.Goals = []string{}
	}
	_ = iterations
	if state.lastRecord != nil {
		out.BudgetAfter = state.lastRecord.BudgetAfter
		if out.NodeID == "" {
			out.NodeID = state.lastRecord.NodeID
		}
	}
	if state.budgetConfig != nil {
		cfg := *state.budgetConfig
		out.BudgetConfig = &cfg
	}
	if state.terminalStop != nil {
		out.StopReason = state.terminalStop.StopReason
		out.CleanupAttestationRef = state.terminalStop.CleanupAttestationRef
		out.CleanupComplete = state.terminalStop.CleanupComplete && strings.TrimSpace(state.terminalStop.CleanupAttestationRef) != ""
		out.Status = CampaignStatusForStopReason(state.terminalStop.StopReason)
		if out.Status == CampaignStatusRunning || out.Status == CampaignStatusApprovalWait {
			out.Status = CampaignStatusStopped
		}
		return out, nil
	}
	if state.lastRecord != nil && state.lastRecord.RecordType == recordTypePause &&
		state.lastRecord.StopReason == StopReasonApprovalWait {
		out.Status = CampaignStatusApprovalWait
		out.StopReason = StopReasonApprovalWait
		out.ApprovalID = state.lastRecord.ApprovalID
		out.ApprovalHash = state.lastRecord.ApprovalHash
		out.ApprovalKind = state.lastRecord.ApprovalKind
		out.ApprovalActionID = state.lastRecord.ActionID
		out.RequiredApprovalClass = state.lastRecord.RequiredApprovalClass
		if out.RequiredApprovalClass == "" && out.ApprovalKind != "" {
			out.RequiredApprovalClass = out.ApprovalKind
		}
		return out, nil
	}
	out.Status = CampaignStatusRunning
	return out, nil
}
