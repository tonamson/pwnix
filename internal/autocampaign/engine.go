package autocampaign

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

var (
	ErrActionFailed       = errors.New("autocampaign: action execution failed")
	ErrVerificationFailed = errors.New("autocampaign: action verification failed")
)

type ActionRequest struct {
	CampaignID   string
	EngagementID string
	RunID        string
	StepIndex    int
	Candidate    Candidate
	ApprovalMode string
}

type ActionResult struct {
	Status       string // completed|failed
	OutputHash   string
	Output       string
	EvidenceRef  string
	ProgressMade bool
	TokensUsed   int64
	BytesUsed    int64
}

type VerifyRequest struct {
	CampaignID   string
	EngagementID string
	RunID        string
	Round        int
	Candidate    Candidate
	Result       ActionResult
}

type VerifyResult struct {
	Verified     bool
	GoalComplete bool
	ProgressMade bool
	OutputHash   string
	Reason       string
}

type ToolExecutor interface {
	ExecuteAction(ctx context.Context, req ActionRequest) (ActionResult, error)
}

type Verifier interface {
	VerifyAction(ctx context.Context, req VerifyRequest) (VerifyResult, error)
}

// TwoKeyApprover approves a destructive candidate only after explicit two-key
// confirmation; nil fails closed.
type TwoKeyApprover interface {
	ApproveDestructive(ctx context.Context, campaignID string, candidate Candidate) error
}

type ReportRequest struct {
	CampaignID   string
	EngagementID string
	RunID        string
	Status       string
	Reason       string
}

type ReportTrigger interface {
	TriggerCampaignReport(ctx context.Context, req ReportRequest) error
}

type Engine struct {
	Store         *store.Store
	Planner       *Planner
	Executor      ToolExecutor
	Verifier      Verifier
	TwoKey        TwoKeyApprover
	Reports       ReportTrigger
	Redactor      *vault.Redactor
	Now           func() time.Time
	MaxRounds     int
	MaxNoProgress int
}

func NewEngine(st *store.Store, planner *Planner, exec ToolExecutor, verifier Verifier, now func() time.Time) (*Engine, error) {
	if st == nil || planner == nil || exec == nil {
		return nil, errors.New("autocampaign: store, planner and executor are required")
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{Store: st, Planner: planner, Executor: exec, Verifier: verifier, Now: now, MaxRounds: 8, MaxNoProgress: 3}, nil
}

func (e *Engine) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) sanitizeReason(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	red := vault.NewRedactor()
	if e != nil && e.Redactor != nil {
		red = e.Redactor.Clone()
	}
	out := red.RedactString(s)
	out = strings.ReplaceAll(out, "\x00", "")
	if len(out) > 512 {
		out = out[:512]
	}
	return out
}

func newCampaignID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "camp_" + hex.EncodeToString(buf), nil
}

type CampaignRequest struct {
	CampaignID   string
	EngagementID string
	RunID        string
	Confirmed    ConfirmedProfile
}

func validateCampaignIDs(campaignID, engagementID, runID string) error {
	for _, id := range []string{campaignID, engagementID, runID} {
		if !validIDRE.MatchString(id) {
			return fmt.Errorf("%w: required id invalid", ErrInvalidState)
		}
	}
	return nil
}

var validIDRE = candidateIDRE

// Create persists a new durable campaign from an operator-confirmed profile.
func (e *Engine) Create(ctx context.Context, req CampaignRequest) (State, error) {
	if e == nil || e.Store == nil {
		return State{}, ErrInvalidState
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := req.Confirmed.Validate(); err != nil {
		return State{}, err
	}
	if req.CampaignID == "" {
		id, err := newCampaignID()
		if err != nil {
			return State{}, err
		}
		req.CampaignID = id
	}
	if err := validateCampaignIDs(req.CampaignID, req.EngagementID, req.RunID); err != nil {
		return State{}, err
	}
	if _, err := e.Store.GetEngagement(ctx, req.EngagementID); err != nil {
		return State{}, err
	}
	now := e.now()
	profileJSON, err := json.Marshal(req.Confirmed.Profile)
	if err != nil {
		return State{}, err
	}
	meta := persistedMeta{
		RunID: req.RunID, ConfirmedBy: req.Confirmed.ConfirmedBy, ConfirmedAt: req.Confirmed.ConfirmedAt,
		Budget: BudgetState{StartedAt: now, Hosts: map[string]bool{}},
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return State{}, err
	}
	row := domain.APTCampaign{
		ID: req.CampaignID, EngagementID: req.EngagementID, Goal: req.Confirmed.Profile.Goal,
		ProfileJSON: string(profileJSON), Status: StatusPlanned, BudgetJSON: string(metaJSON),
		CreatedAt: now, UpdatedAt: now,
	}
	if err := e.Store.CreateAPTCampaign(ctx, row); err != nil {
		return State{}, err
	}
	state, err := LoadState(ctx, e.Store, req.CampaignID)
	if err != nil {
		return State{}, err
	}
	e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_created", map[string]any{
		"campaign_id": state.CampaignID, "engagement_id": state.EngagementID,
		"run_id": state.RunID, "status": StatusPlanned, "goal": state.Goal,
	})
	return state, nil
}

func policyClassFor(class string) (policy.ToolClass, bool) {
	switch class {
	case domain.APTActionClassPersistence:
		return policy.ClassPersistence, true
	case domain.APTActionClassStealthEvasion:
		return policy.ClassStealthEvasion, true
	case domain.APTActionClassRealExfiltration:
		return policy.ClassRealExfiltration, true
	case domain.APTActionClassImplantC2:
		return policy.ClassImplantC2, true
	case domain.APTActionClassAutonomousCampaign:
		return policy.ClassAutonomousCampaign, true
	case domain.APTActionClassExploitResearch:
		return policy.ClassExploitResearch, true
	default:
		return "", false
	}
}

func (e *Engine) authorizeCandidate(ctx context.Context, state *State, c Candidate) (approvalMode, approvalID string, err error) {
	profile := state.Profile
	if err := profile.Validate(); err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrProfileDenied, err)
	}
	allowedClass := false
	for _, class := range profile.AllowedActionClasses {
		if class == c.ActionClass {
			allowedClass = true
			break
		}
	}
	if !allowedClass {
		return "", "", fmt.Errorf("%w: action class %q not in profile", ErrProfileDenied, c.ActionClass)
	}
	allowedTarget := false
	for _, target := range profile.TargetIDs {
		if target == c.TargetID {
			allowedTarget = true
			break
		}
	}
	if !allowedTarget {
		return "", "", fmt.Errorf("%w: target %q not in profile", ErrProfileDenied, c.TargetID)
	}
	if c.Destructive {
		if !profile.Destructive || !profile.TwoKeyRequired {
			return "", "", fmt.Errorf("%w: destructive candidate requires destructive two-key profile", ErrProfileDenied)
		}
		if e.TwoKey == nil {
			return "", "", ErrTwoKeyRequired
		}
		if err := e.TwoKey.ApproveDestructive(ctx, state.CampaignID, c); err != nil {
			return "", "", fmt.Errorf("%w: %v", ErrTwoKeyRequired, err)
		}
		return "two_key", "two_key", nil
	}
	toolClass, ok := policyClassFor(c.ActionClass)
	if !ok {
		return "", "", fmt.Errorf("%w: unknown action class", ErrProfileDenied)
	}
	allowed, reason := policy.AutonomousAPTAutoApproval(profile, toolClass, false)
	if !allowed {
		return "", "", fmt.Errorf("%w: %s", ErrProfileDenied, reason)
	}
	return "auto_profile", "auto_profile", nil
}

func (e *Engine) finish(ctx context.Context, state *State, status, reason string) error {
	if err := e.setStatus(ctx, state, status); err != nil {
		return err
	}
	evKind := "m12_campaign_completed"
	if status == StatusStopped {
		evKind = "m12_campaign_stopped"
	} else if status == StatusFailed {
		evKind = "m12_campaign_failed"
	}
	e.appendEvent(ctx, state.CampaignID, state.RunID, evKind, map[string]any{
		"campaign_id": state.CampaignID, "status": status, "reason": e.sanitizeReason(reason),
		"steps": len(state.Steps), "actions_used": state.Budget.Actions,
	})
	if e.Reports != nil && (status == StatusCompleted || status == StatusStopped || status == StatusFailed) {
		rerr := e.Reports.TriggerCampaignReport(ctx, ReportRequest{
			CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID,
			Status: status, Reason: e.sanitizeReason(reason),
		})
		if rerr != nil {
			e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_report_failed", map[string]any{
				"campaign_id": state.CampaignID, "reason": e.sanitizeReason(rerr.Error()),
			})
		}
	}
	return nil
}

// Run claims a planned campaign atomically (concurrency-safe) and executes the
// durable plan→act→verify→update/replan loop until the goal completes, the
// kill switch/pause stops it, or budgets/no-progress halt it.
func (e *Engine) Run(ctx context.Context, campaignID string) (State, error) {
	if e == nil || e.Store == nil || e.Planner == nil || e.Executor == nil {
		return State{}, errors.New("autocampaign: engine is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state, err := LoadState(ctx, e.Store, campaignID)
	if err != nil {
		return State{}, err
	}
	switch state.Status {
	case StatusRunning:
		return state, ErrCampaignBusy
	case StatusPaused:
		return state, ErrPaused
	case StatusStopped:
		return state, ErrKillSwitch
	case StatusCompleted:
		return state, nil
	case StatusFailed:
		return state, fmt.Errorf("%w: campaign failed", ErrInvalidState)
	}
	now := e.now()
	claimed, err := e.Store.ClaimAPTCampaign(ctx, campaignID, state.UpdatedAt, now)
	if err != nil {
		return state, err
	}
	if !claimed {
		fresh, lerr := LoadState(ctx, e.Store, campaignID)
		if lerr == nil {
			state = fresh
		}
		return state, ErrCampaignBusy
	}
	state.Status = StatusRunning
	state.UpdatedAt = now
	if state.StartedAt.IsZero() {
		state.StartedAt = now
	}
	state.Budget.normalize(now)
	return e.runClaimed(ctx, &state)
}

func (e *Engine) runClaimed(ctx context.Context, statePtr *State) (State, error) {
	state := *statePtr
	maxRounds := e.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 8
	}
	maxNoProgress := e.MaxNoProgress
	if maxNoProgress <= 0 {
		maxNoProgress = 3
	}
	for {
		if err := ctx.Err(); err != nil {
			return state, err
		}
		if err := e.checkKill(ctx, &state); err != nil {
			return state, err
		}
		if state.GoalComplete {
			if err := e.finish(ctx, &state, StatusCompleted, ""); err != nil {
				return state, err
			}
			return state, nil
		}
		planCtx := PlanContext{
			CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID,
			Goal: state.Goal, Round: state.Round, Completed: state.CompletedCandidates(),
		}
		candidates, err := e.Planner.Plan(ctx, planCtx)
		if err != nil {
			_ = e.setStatus(ctx, &state, StatusFailed)
			planReason := e.sanitizeReason(err.Error())
			e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_plan_failed", map[string]any{
				"campaign_id": state.CampaignID, "round": state.Round, "reason": planReason,
			})
			return state, fmt.Errorf("autocampaign: plan failed: %s", planReason)
		}
		completed := state.CompletedCandidates()
		var toRun []Candidate
		for _, c := range candidates {
			if completed[c.ID] {
				continue
			}
			toRun = append(toRun, c)
		}
		if len(toRun) == 0 {
			if e.Verifier == nil && len(state.Steps) > 0 {
				state.GoalComplete = true
				continue
			}
			if state.Round+1 < maxRounds {
				state.Round++
				if err := e.saveMeta(ctx, &state); err != nil {
					return state, err
				}
				continue
			}
			if err := e.setStatus(ctx, &state, StatusStopped); err != nil {
				return state, err
			}
			e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_stalled", map[string]any{
				"campaign_id": state.CampaignID, "status": StatusStopped, "reason": "no-progress: no new candidates or goal completion",
			})
			return state, ErrNoProgress
		}
		for _, candidate := range toRun {
			if err := ctx.Err(); err != nil {
				return state, err
			}
			if err := e.checkKill(ctx, &state); err != nil {
				return state, err
			}
			if state.CompletedCandidates()[candidate.ID] {
				continue
			}
			approvalMode, approvalID, authErr := e.authorizeCandidate(ctx, &state, candidate)
			if authErr != nil {
				step, _ := e.ensureStep(ctx, &state, candidate, "skipped")
				_ = step
				_ = e.saveMeta(ctx, &state)
				e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_denied", map[string]any{
					"campaign_id": state.CampaignID, "candidate_id": candidate.ID,
					"action_class": candidate.ActionClass, "target_id": candidate.TargetID,
					"tool": candidate.Tool, "reason": e.sanitizeReason(authErr.Error()),
				})
				_ = e.setStatus(ctx, &state, StatusFailed)
				return state, authErr
			}
			_, resumedStep := state.StepForCandidate(candidate.ID)
			if !resumedStep {
				consumeNow := e.now()
				if err := state.Budget.Consume(candidate, state.Profile.Budgets, consumeNow); err != nil {
					_ = e.saveMeta(ctx, &state)
					_ = e.setStatus(ctx, &state, StatusStopped)
					e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_budget_exhausted", map[string]any{
						"campaign_id": state.CampaignID, "candidate_id": candidate.ID,
						"reason": e.sanitizeReason(err.Error()), "actions_used": state.Budget.Actions,
						"tokens_used": state.Budget.Tokens, "bytes_used": state.Budget.Bytes,
					})
					if e.Reports != nil {
						_ = e.Reports.TriggerCampaignReport(ctx, ReportRequest{CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID, Status: StatusStopped, Reason: "budget_exhausted"})
					}
					return state, err
				}
			}
			step, err := e.ensureStep(ctx, &state, candidate, "running")
			if err != nil {
				return state, err
			}
			if err := e.saveMeta(ctx, &state); err != nil {
				return state, err
			}
			actionReq := ActionRequest{
				CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID,
				StepIndex: step.Index, Candidate: candidate, ApprovalMode: approvalMode,
			}
			result, execErr := e.Executor.ExecuteAction(ctx, actionReq)
			if execErr != nil && (ctx.Err() != nil || errors.Is(execErr, context.Canceled) || errors.Is(execErr, context.DeadlineExceeded)) {
				// Crash/cancellation leaves the durable campaign running so Resume
				// can continue from persisted completed steps without re-running them.
				persistCtx := context.WithoutCancel(ctx)
				_ = e.saveMeta(persistCtx, &state)
				return state, execErr
			}
			if execErr != nil || (result.Status != "" && result.Status != "completed") {
				reason := "action_failed"
				if execErr != nil {
					reason = e.sanitizeReason(execErr.Error())
				}
				_ = e.updateStep(ctx, &state, step, "failed", result.OutputHash, approvalID)
				_ = e.saveMeta(ctx, &state)
				e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_step", map[string]any{
					"campaign_id": state.CampaignID, "candidate_id": candidate.ID,
					"action_class": candidate.ActionClass, "tool": candidate.Tool, "target_id": candidate.TargetID,
					"step_index": step.Index, "status": "failed", "approval_mode": approvalMode,
					"reason": reason,
				})
				_ = e.setStatus(ctx, &state, StatusFailed)
				if execErr != nil {
					return state, fmt.Errorf("%w: %s", ErrActionFailed, e.sanitizeReason(execErr.Error()))
				}
				return state, ErrActionFailed
			}
			outputHash := result.OutputHash
			progress := result.ProgressMade
			goalComplete := false
			if e.Verifier != nil {
				vres, verr := e.Verifier.VerifyAction(ctx, VerifyRequest{
					CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID,
					Round: state.Round, Candidate: candidate, Result: result,
				})
				if verr != nil || !vres.Verified {
					reason := "verification_failed"
					if verr != nil {
						reason = e.sanitizeReason(verr.Error())
					} else {
						reason = e.sanitizeReason(vres.Reason)
					}
					_ = e.updateStep(ctx, &state, step, "failed", outputHash, approvalID)
					_ = e.saveMeta(ctx, &state)
					e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_verify_failed", map[string]any{
						"campaign_id": state.CampaignID, "candidate_id": candidate.ID,
						"step_index": step.Index, "reason": reason,
					})
					_ = e.setStatus(ctx, &state, StatusFailed)
					if verr != nil {
						return state, fmt.Errorf("%w: %s", ErrVerificationFailed, e.sanitizeReason(verr.Error()))
					}
					return state, ErrVerificationFailed
				}
				if vres.OutputHash != "" {
					outputHash = vres.OutputHash
				}
				progress = vres.ProgressMade
				goalComplete = vres.GoalComplete
			} else if outputHash == "" {
				progress = true
			}
			if err := e.updateStep(ctx, &state, step, "completed", outputHash, approvalID); err != nil {
				return state, err
			}
			if progress || (outputHash != "" && outputHash != state.LastProgressHash) {
				state.NoProgress = 0
				if outputHash != "" {
					state.LastProgressHash = outputHash
				}
			} else {
				state.NoProgress++
			}
			if err := e.saveMeta(ctx, &state); err != nil {
				return state, err
			}
			e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_step", map[string]any{
				"campaign_id": state.CampaignID, "candidate_id": candidate.ID,
				"action_class": candidate.ActionClass, "tool": candidate.Tool, "target_id": candidate.TargetID,
				"step_index": step.Index, "status": "completed", "approval_mode": approvalMode,
				"output_hash": outputHash, "progress": progress,
				"actions_used": state.Budget.Actions, "tokens_used": state.Budget.Tokens,
				"bytes_used": state.Budget.Bytes, "hosts_used": len(state.Budget.Hosts),
			})
			if goalComplete {
				state.GoalComplete = true
				break
			}
			if state.NoProgress >= maxNoProgress {
				_ = e.setStatus(ctx, &state, StatusStopped)
				e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_stalled", map[string]any{
					"campaign_id": state.CampaignID, "status": StatusStopped, "no_progress": state.NoProgress,
					"reason": "no-progress stall detected",
				})
				if e.Reports != nil {
					_ = e.Reports.TriggerCampaignReport(ctx, ReportRequest{CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID, Status: StatusStopped, Reason: "no_progress"})
				}
				return state, ErrNoProgress
			}
		}
		if state.GoalComplete {
			if err := e.finish(ctx, &state, StatusCompleted, ""); err != nil {
				return state, err
			}
			return state, nil
		}
		if e.Verifier == nil && len(state.CompletedCandidates()) == len(candidates) {
			state.GoalComplete = true
		}
	}
}
