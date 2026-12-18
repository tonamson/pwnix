package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/labservice"
)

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
	if e == nil || (e.Phase3Tools == nil && e.LabServices == nil) {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), phase3RunCleanupTimeout)
	defer cancel()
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
	}
	var eventErr error
	if e.Store != nil {
		eventErr = e.appendEvent(cleanupCtx, &runID, "", "lab_service_cleanup", domain.EventActorSystem, "engine", payload)
	}
	if cleanupErr != nil && eventErr != nil {
		return errors.Join(cleanupErr, eventErr)
	}
	if cleanupErr != nil {
		return cleanupErr
	}
	return eventErr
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
	// Approval-gated start: an approval ID must exist, be approved, belong to
	// the requested run and not be expired. The internal tool flow already
	// consumed the linked single-use invocation before enqueueing; this second
	// boundary prevents forged queue rows from starting without approval.
	if e.Store != nil {
		approval, aerr := e.Store.GetApproval(ctx, approvalID)
		if aerr != nil {
			err := fmt.Errorf("engine: lab_service_start approval %q is unavailable: %w", approvalID, aerr)
			e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
			return err
		}
		if approval.Status != domain.ApprovalApproved {
			err := fmt.Errorf("engine: lab_service_start approval %q is %s", approvalID, approval.Status)
			e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
			return err
		}
		if approval.RunID != runID {
			err := fmt.Errorf("engine: lab_service_start approval %q belongs to run %q", approvalID, approval.RunID)
			e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
			return err
		}
		if !approval.ExpiresAt.IsZero() && !e.now().Before(approval.ExpiresAt) {
			err := fmt.Errorf("engine: lab_service_start approval %q expired", approvalID)
			e.recordLabServiceJobFailure(ctx, JobKindLabServiceStart, p, err)
			return err
		}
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
	if err := mgr.Reconcile(ctx, engagementID); err != nil {
		e.recordLabServiceJobFailure(ctx, JobKindLabServiceReconcile, p, err)
		return err
	}
	return nil
}
