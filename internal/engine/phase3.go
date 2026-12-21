package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/labservice"
)

// LabServiceStartToolName is the registered internal tool that owns
// lab_service_start approvals; queue handlers bind approved starts to it.
const LabServiceStartToolName = "lab_service_start"

type labServiceStartArgs struct {
	Service string `json:"service"`
	RunID   string `json:"run_id"`
}

// Phase3ToolRuntime is implemented by the Phase 3 service tool runtime. Its
// CleanupRun hook is called on run terminal paths (stop, fail, complete) with
// a detached bounded context; service managers also emit their own cleanup
// attestation events.
type Phase3ToolRuntime interface {
	CleanupRun(ctx context.Context, runID string) error
}

const phase3RunCleanupTimeout = 30 * time.Second

// CleanupRun scrubs any Phase 3 lab resources tied to runID. It is safe to
// call when no Phase 3 runtime or services are configured.
func (e *Engine) CleanupRun(ctx context.Context, runID string) error {
	if e == nil {
		return errors.New("engine: engine is not configured")
	}
	return e.cleanupPhase3Run(ctx, runID, "operator_cleanup")
}

func (e *Engine) cleanupPhase3Run(parent context.Context, runID, trigger string) error {
	if e == nil {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), phase3RunCleanupTimeout)
	defer cancel()
	var errs []error
	if e.Store != nil && (trigger == "run_completed" || trigger == "run_failed" || trigger == "run_stopped") {
		if run, err := e.Store.GetRun(cleanupCtx, runID); err == nil && isTerminalRun(run.Status) {
			e.notifyCampaignReviewAfterTerminal(cleanupCtx, run.EngagementID, run.ID)
		}
	}
	if e.Phase3Tools == nil && e.LabServices == nil && e.Cleanup == nil && e.Playbooks == nil {
		return nil
	}
	if e.Phase3Tools != nil || e.LabServices != nil {
		var cleanupErr error
		switch {
		case e.Phase3Tools != nil:
			cleanupErr = e.Phase3Tools.CleanupRun(cleanupCtx, runID)
		case e.LabServices != nil:
			cleanupErr = e.LabServices.CleanupForRun(cleanupCtx, runID)
		}
		payload := map[string]any{
			"run_id":  runID,
			"trigger": trigger,
			"ok":      cleanupErr == nil,
			"scope":   "run",
		}
		if cleanupErr != nil {
			payload["error"] = truncateRunes(inteltools.RedactText(cleanupErr.Error()), maxEventTextRunes)
			errs = append(errs, cleanupErr)
		}
		var eventErr error
		if e.Store != nil {
			eventErr = e.appendEvent(cleanupCtx, &runID, "", "lab_service_cleanup", domain.EventActorSystem, "engine", payload)
		}
		if eventErr != nil {
			errs = append(errs, eventErr)
		}
	}
	// Cleanup orchestrator runs on every terminal path (stop/fail/complete)
	// outside stateMu with the detached bounded context. Its own events
	// (cleanup_action/cleanup_failed/cleanup_attestation) are idempotent.
	if e.Cleanup != nil {
		if err := e.cleanupOrchestratorTerminal(cleanupCtx, runID, trigger); err != nil {
			errs = append(errs, err)
		}
	}
	// Playbook runs follow the terminal run status only after cleanup had a
	// chance to drain and attest persistence actions.
	if e.Playbooks != nil {
		if err := e.finishPlaybookRuns(cleanupCtx, runID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) recordLabServiceJobFailure(ctx context.Context, kind string, p LabServiceJobPayload, cause error) {
	if e == nil || e.Store == nil || cause == nil {
		return
	}
	payload := map[string]any{
		"job_kind":      kind,
		"engagement_id": p.EngagementID,
		"service_id":    p.ServiceID,
		"service_name":  p.ServiceName,
		"run_id":        p.RunID,
		"actor_id":      p.ActorID,
		"error":         truncateRunes(inteltools.RedactText(cause.Error()), maxEventTextRunes),
	}
	_ = e.appendEvent(ctx, nil, "", "lab_service_job_failed", domain.EventActorSystem, "engine", payload)
}

func (e *Engine) requireLabServices() (*labservice.Manager, error) {
	if e == nil || e.LabServices == nil {
		return nil, errors.New("engine: lab service manager is not configured")
	}
	return e.LabServices, nil
}

func (e *Engine) handleLabServiceStart(ctx context.Context, p LabServiceJobPayload) error {
	mgr, err := e.requireLabServices()
	if err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
		return err
	}
	engagementID := strings.TrimSpace(p.EngagementID)
	serviceName := strings.TrimSpace(p.ServiceName)
	runID := strings.TrimSpace(p.RunID)
	approvalID := strings.TrimSpace(p.ApprovalID)
	if engagementID == "" || serviceName == "" || runID == "" || approvalID == "" {
		err := fmt.Errorf("engine: lab_service_start job requires engagement_id, service_name, run_id and approval_id")
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
		return err
	}
	fail := func(err error) error {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
		return err
	}
	// Approval-gated start boundary against forged/replayed queue rows. The
	// approval must be approved, unexpired, bound to a linked lab_service_start
	// tool invocation (matching run/approval/canonical service+run args and an
	// actually consumed invocation state) whose run belongs to the engagement.
	// One approval can bind at most one service row (Manager.StartService is
	// idempotent on approval_id).
	if e == nil || e.Store == nil {
		return fail(errors.New("engine: store is not configured for lab_service_start approval checks"))
	}
	approval, aerr := e.Store.GetApproval(ctx, approvalID)
	if aerr != nil {
		return fail(fmt.Errorf("engine: lab_service_start approval %q is unavailable: %w", approvalID, aerr))
	}
	if approval.Status != domain.ApprovalApproved {
		return fail(fmt.Errorf("engine: lab_service_start approval %q is %s", approvalID, approval.Status))
	}
	if approval.RunID != runID {
		return fail(fmt.Errorf("engine: lab_service_start approval %q belongs to run %q", approvalID, approval.RunID))
	}
	if !approval.ExpiresAt.IsZero() && !e.now().Before(approval.ExpiresAt) {
		return fail(fmt.Errorf("engine: lab_service_start approval %q expired", approvalID))
	}
	invocationID := strings.TrimSpace(approval.ToolInvocationID)
	if invocationID == "" {
		return fail(fmt.Errorf("engine: lab_service_start approval %q has no linked tool invocation", approvalID))
	}
	invocation, ierr := e.Store.GetToolInvocation(ctx, invocationID)
	if ierr != nil {
		return fail(fmt.Errorf("engine: lab_service_start approval %q linked invocation %q is unavailable: %w", approvalID, invocationID, ierr))
	}
	if invocation.ToolName != LabServiceStartToolName {
		return fail(fmt.Errorf("engine: lab_service_start approval %q invocation tool %q does not match %q", approvalID, invocation.ToolName, LabServiceStartToolName))
	}
	if invocation.RunID != runID {
		return fail(fmt.Errorf("engine: lab_service_start approval %q linked invocation belongs to run %q", approvalID, invocation.RunID))
	}
	if invocation.ApprovalID != approvalID {
		return fail(fmt.Errorf("engine: lab_service_start approval %q linked invocation is bound to approval %q", approvalID, invocation.ApprovalID))
	}
	switch invocation.Status {
	case domain.InvocationRunning, domain.InvocationDone:
	default:
		return fail(fmt.Errorf("engine: lab_service_start approval %q linked invocation is %s (not consumed by an approved tool call)", approvalID, invocation.Status))
	}
	var invArgs labServiceStartArgs
	if err := json.Unmarshal([]byte(invocation.ArgsJSON), &invArgs); err != nil ||
		invArgs.Service != serviceName || invArgs.RunID != runID {
		return fail(fmt.Errorf("engine: lab_service_start approval %q linked invocation args do not match service %q run %q", approvalID, serviceName, runID))
	}
	run, rerr := e.Store.GetRun(ctx, runID)
	if rerr != nil {
		return fail(fmt.Errorf("engine: lab_service_start run %q is unavailable: %w", runID, rerr))
	}
	if run.EngagementID != engagementID {
		return fail(fmt.Errorf("engine: lab_service_start run %q does not belong to engagement %q", runID, engagementID))
	}
	row, err := mgr.StartService(ctx, labservice.StartInput{
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       strings.TrimSpace(p.NodeID),
		ServiceName:  serviceName,
		ApprovalID:   approvalID,
		ActorID:      strings.TrimSpace(p.ActorID),
	})
	if err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
		if row != nil {
			return fmt.Errorf("engine: start lab service %q: %w (service_id=%s)", serviceName, err, row.ID)
		}
		return fmt.Errorf("engine: start lab service %q: %w", serviceName, err)
	}
	return nil
}

func (e *Engine) handleLabServiceStop(ctx context.Context, p LabServiceJobPayload) error {
	mgr, err := e.requireLabServices()
	if err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStop, p, err)
		return err
	}
	engagementID := strings.TrimSpace(p.EngagementID)
	serviceID := strings.TrimSpace(p.ServiceID)
	if engagementID == "" || serviceID == "" {
		err := fmt.Errorf("engine: lab_service_stop job requires engagement_id and service_id")
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStop, p, err)
		return err
	}
	if _, err := mgr.Status(ctx, engagementID, serviceID); err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStop, p, err)
		return err
	}
	reason := "stop_job"
	if actor := strings.TrimSpace(p.ActorID); actor != "" {
		reason = "stop_job:" + actor
	}
	if err := mgr.StopService(ctx, engagementID, serviceID, reason); err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceStop, p, err)
		return err
	}
	return nil
}

func (e *Engine) handleLabServiceReconcile(ctx context.Context, p LabServiceJobPayload) error {
	mgr, err := e.requireLabServices()
	if err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceReconcile, p, err)
		return err
	}
	engagementID := strings.TrimSpace(p.EngagementID)
	if engagementID == "" {
		err := fmt.Errorf("engine: lab_service_reconcile job requires engagement_id")
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceReconcile, p, err)
		return err
	}
	fail := func(err error) error {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceReconcile, p, err)
		return err
	}
	if e == nil || e.Store == nil {
		return fail(errors.New("engine: store is not configured for lab_service_reconcile policy checks"))
	}
	if _, err := e.Store.GetEngagement(ctx, engagementID); err != nil {
		return fail(fmt.Errorf("engine: lab_service_reconcile engagement %q is unavailable: %w", engagementID, err))
	}
	settings, err := e.Store.GetLabSettings(ctx)
	if err != nil || settings == nil {
		return fail(errors.New("engine: lab_service_reconcile global lab settings are unavailable"))
	}
	pol, err := e.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil || pol == nil {
		return fail(errors.New("engine: lab_service_reconcile engagement policy is unavailable"))
	}
	if _, err := labservice.ResolveEnabledLabProfile(settings, pol); err != nil {
		return fail(fmt.Errorf("engine: lab_service_reconcile denied: %w", err))
	}
	if err := mgr.Reconcile(ctx, engagementID); err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceReconcile, p, err)
		return err
	}
	return nil
}
