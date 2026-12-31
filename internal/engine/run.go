package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// ErrEngagementNotAuthorized is returned by StartRun when the engagement
// exists but is not active or falls outside its authorization window.
var ErrEngagementNotAuthorized = errors.New("engine: engagement is not active or authorization is invalid")

// validateModelRoutingObject verifies modelRouting is a JSON object (it may be
// decoded strictly later by the router, but obviously malformed input is
// rejected before creating a run).
func validateModelRoutingObject(raw string) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("engine: model routing must be a valid JSON object: %w", err)
	}
	if obj == nil {
		return errors.New("engine: model routing must be a JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("engine: model routing has unexpected trailing JSON")
		}
		return fmt.Errorf("engine: model routing has unexpected trailing data: %w", err)
	}
	return nil
}

// StartRun validates the engagement authorization, creates a queued run with
// an initial ready plan node, appends the run_created event and enqueues the
// run job. On enqueue failure the run is marked failed with an event.
// budgetTokens is an optional per-run token-budget override: the first value,
// when > 0, replaces the policy default; omitted or 0 keeps the policy default.
func (e *Engine) StartRun(ctx context.Context, engagementID, goal, origin, modelRouting string, budgetTokens ...int) (*domain.Run, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return nil, errors.New("engine: goal is required")
	}
	origin = strings.TrimSpace(origin)
	if origin == "" {
		origin = domain.OriginAPI
	}
	if origin != domain.OriginAPI && origin != domain.OriginSupervisor {
		return nil, fmt.Errorf("engine: invalid origin %q; must be %q or %q", origin, domain.OriginAPI, domain.OriginSupervisor)
	}
	modelRouting = strings.TrimSpace(modelRouting)
	if modelRouting == "" {
		modelRouting = "{}"
	}
	if err := validateModelRoutingObject(modelRouting); err != nil {
		return nil, err
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	now := e.now()
	if !eng.Authorized(now) {
		return nil, fmt.Errorf("%w: %q", ErrEngagementNotAuthorized, engagementID)
	}

	policy, err := e.loadPolicy(ctx, engagementID)
	if err != nil {
		return nil, err
	}

	budget := policy.DefaultBudgetTokens
	if len(budgetTokens) > 0 && budgetTokens[0] > 0 {
		budget = budgetTokens[0]
	}
	run := &domain.Run{
		ID:               uuid.NewString(),
		EngagementID:     engagementID,
		Goal:             goal,
		Origin:           origin,
		Status:           domain.RunQueued,
		BudgetTokens:     budget,
		ModelRoutingJSON: modelRouting,
		CreatedAt:        now,
	}
	if err := e.Store.CreateRun(ctx, *run); err != nil {
		return nil, fmt.Errorf("engine: create run: %w", err)
	}

	planInput, err := json.Marshal(map[string]any{"goal": goal})
	if err != nil {
		return nil, fmt.Errorf("engine: encode plan input: %w", err)
	}
	planNode := domain.Node{
		ID:         uuid.NewString(),
		RunID:      run.ID,
		Type:       domain.NodePlan,
		AgentRole:  agents.RolePlanner,
		Status:     domain.NodeReady,
		Title:      "Plan",
		InputJSON:  string(planInput),
		OutputJSON: "{}",
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := e.Store.CreateNode(ctx, planNode); err != nil {
		return nil, fmt.Errorf("engine: create plan node: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, planNode.ID, "run_created", domain.EventActorSystem, "", map[string]any{
		"run_id":        run.ID,
		"engagement_id": run.EngagementID,
		"goal":          run.Goal,
		"origin":        run.Origin,
		"plan_node_id":  planNode.ID,
	}); err != nil {
		return nil, err
	}

	if e.Queue == nil {
		enqueueErr := errors.New("engine: queue is not configured")
		if err := e.failStartRun(ctx, run, enqueueErr); err != nil {
			return nil, errors.Join(enqueueErr, err)
		}
		return nil, enqueueErr
	}
	payload, err := json.Marshal(RunJobPayload{RunID: run.ID, EngagementID: run.EngagementID})
	if err != nil {
		return nil, fmt.Errorf("engine: encode run job payload: %w", err)
	}
	if _, err := e.Queue.Enqueue(ctx, JobKindRun, payload, now); err != nil {
		enqueueErr := fmt.Errorf("engine: enqueue run job: %w", err)
		if failErr := e.failStartRun(ctx, run, enqueueErr); failErr != nil {
			return nil, errors.Join(enqueueErr, failErr)
		}
		return nil, enqueueErr
	}
	return run, nil
}

func (e *Engine) failStartRun(ctx context.Context, run *domain.Run, cause error) error {
	now := e.now()
	run.Status = domain.RunFailed
	run.Error = cause.Error()
	run.EndedAt = now
	if err := e.Store.UpdateRun(ctx, *run); err != nil {
		return err
	}
	if err := e.appendEvent(ctx, &run.ID, "", "run_failed", domain.EventActorSystem, "", map[string]any{
		"run_id": run.ID,
		"error":  cause.Error(),
	}); err != nil {
		return err
	}
	return e.cleanupPhase3Run(ctx, run.ID, "run_failed")
}

// markStopped transitions run to stopped, cancels stale running nodes and
// emits run_stopped. Idempotent when already stopped. Phase3 cleanup runs
// outside stateMu after the durable transition commits.
func (e *Engine) markStopped(ctx context.Context, run *domain.Run) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dctx, cancel := detachedContext(ctx)
	defer cancel()
	var stoppedNow bool
	var err error
	func() {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		stoppedNow, err = e.markStoppedLocked(dctx, run)
	}()
	if err != nil {
		return err
	}
	if stoppedNow {
		return e.cleanupPhase3Run(dctx, run.ID, "run_stopped")
	}
	return nil
}

// markStoppedLocked is markStopped with the caller holding stateMu. It reports
// whether this call performed the stopped transition (false when already
// terminal/stopped) so the caller can run cleanupPhase3Run after releasing
// stateMu.
func (e *Engine) markStoppedLocked(ctx context.Context, run *domain.Run) (bool, error) {
	if run == nil {
		return false, errors.New("engine: run is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Stop transitions must stay durable even when racing context
	// cancellation from the control watcher or an in-flight worker.
	dctx, cancel := detachedContext(ctx)
	defer cancel()
	ctx = dctx
	fresh, err := e.reloadRun(ctx, run)
	if err != nil {
		return false, err
	}
	run = fresh
	if run.Status == domain.RunStopped {
		return false, nil
	}
	if run.Status == domain.RunCompleted || run.Status == domain.RunFailed {
		return false, nil
	}
	if err := e.resetRunningNodes(ctx, run.ID, domain.NodeCancelled); err != nil {
		return false, err
	}
	run.Status = domain.RunStopped
	run.EndedAt = e.now()
	if err := e.Store.UpdateRun(ctx, *run); err != nil {
		return false, fmt.Errorf("engine: update run stopped: %w", err)
	}
	if err := e.saveCheckpointLocked(ctx, run, "stopped", map[string]any{
		"reason": "stop_requested",
	}); err != nil {
		return false, err
	}
	if err := e.appendEvent(ctx, &run.ID, "", "run_stopped", domain.EventActorSystem, "", map[string]any{
		"run_id": run.ID,
		"status": string(domain.RunStopped),
	}); err != nil {
		return false, err
	}
	return true, nil
}

// markPaused transitions run to paused, resets stale running nodes to ready,
// saves a checkpoint and emits run_paused. Idempotent when already paused or
// terminal (a concurrent stop/failure must never be overwritten by a stale
// pause transition).
func (e *Engine) markPaused(ctx context.Context, run *domain.Run, reason string) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	return e.markPausedLocked(ctx, run, reason)
}

// markPausedLocked is markPaused with the caller holding stateMu.
func (e *Engine) markPausedLocked(ctx context.Context, run *domain.Run, reason string) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	fresh, err := e.reloadRun(ctx, run)
	if err != nil {
		return err
	}
	run = fresh
	if run.Status == domain.RunPaused || isTerminalRun(run.Status) {
		return nil
	}
	if err := e.resetRunningNodes(ctx, run.ID, domain.NodeReady); err != nil {
		return err
	}
	run.Status = domain.RunPaused
	if err := e.Store.UpdateRun(ctx, *run); err != nil {
		return fmt.Errorf("engine: update run paused: %w", err)
	}
	if err := e.saveCheckpointLocked(ctx, run, "paused", map[string]any{"reason": reason}); err != nil {
		return err
	}
	return e.appendEvent(ctx, &run.ID, "", "run_paused", domain.EventActorSystem, "", map[string]any{
		"run_id": run.ID,
		"reason": reason,
	})
}

// markBudgetExceeded pauses the run with a budget_exceeded event and checkpoint.
func (e *Engine) markBudgetExceeded(ctx context.Context, run *domain.Run, used int64) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	return e.markBudgetExceededLocked(ctx, run, used)
}

// markBudgetExceededLocked is markBudgetExceeded with the caller holding
// stateMu. Terminal runs are never overwritten.
func (e *Engine) markBudgetExceededLocked(ctx context.Context, run *domain.Run, used int64) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	fresh, err := e.reloadRun(ctx, run)
	if err != nil {
		return err
	}
	run = fresh
	if run.Status == domain.RunPaused || isTerminalRun(run.Status) {
		return nil
	}
	if err := e.resetRunningNodes(ctx, run.ID, domain.NodeReady); err != nil {
		return err
	}
	run.Status = domain.RunPaused
	if err := e.Store.UpdateRun(ctx, *run); err != nil {
		return fmt.Errorf("engine: update run budget paused: %w", err)
	}
	payload := map[string]any{
		"run_id":        run.ID,
		"budget_tokens": effectiveRunBudget(run),
		"used_tokens":   used,
	}
	if run.BudgetTokens <= 0 {
		payload["safety_cap"] = true
		payload["configured_budget_tokens"] = run.BudgetTokens
	}
	if err := e.saveCheckpointLocked(ctx, run, "budget_exceeded", payload); err != nil {
		return err
	}
	return e.appendEvent(ctx, &run.ID, "", "budget_exceeded", domain.EventActorSystem, "", payload)
}

// failRun marks a node (when nodeID non-empty) and the run failed, records
// node_failed/run_failed events and a failed checkpoint, and returns cause.
// Phase3 cleanup runs outside stateMu after the durable transition commits.
func (e *Engine) failRun(ctx context.Context, run *domain.Run, nodeID string, cause error) error {
	if cause == nil {
		cause = errors.New("engine: run failed")
	}
	if run == nil {
		return cause
	}
	var errs []error
	func() {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		if fresh, err := e.reloadRun(ctx, run); err != nil {
			errs = append(errs, err)
		} else {
			run = fresh
		}
		now := e.now()
		if nodeID != "" {
			if n, err := e.Store.GetNode(ctx, nodeID); err == nil {
				n.Status = domain.NodeFailed
				n.UpdatedAt = now
				if err := e.Store.UpdateNode(ctx, *n); err != nil {
					errs = append(errs, err)
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				errs = append(errs, err)
			}
			if err := e.appendEvent(ctx, &run.ID, nodeID, "node_failed", domain.EventActorSystem, "", map[string]any{
				"node_id": nodeID,
				"error":   cause.Error(),
			}); err != nil {
				errs = append(errs, err)
			}
		}
		if err := e.ensureFinalGraphSnapshot(ctx, run.ID); err != nil {
			errs = append(errs, err)
		}
		run.Status = domain.RunFailed
		run.Error = cause.Error()
		run.EndedAt = now
		if err := e.Store.UpdateRun(ctx, *run); err != nil {
			errs = append(errs, err)
		}
		if err := e.saveCheckpointLocked(ctx, run, "failed", map[string]any{
			"node_id": nodeID,
			"error":   cause.Error(),
		}); err != nil {
			errs = append(errs, err)
		}
		if err := e.appendEvent(ctx, &run.ID, nodeID, "run_failed", domain.EventActorSystem, "", map[string]any{
			"error": cause.Error(),
		}); err != nil {
			errs = append(errs, err)
		}
	}()
	if cleanupErr := e.cleanupPhase3Run(ctx, run.ID, "run_failed"); cleanupErr != nil {
		errs = append(errs, cleanupErr)
	}
	if len(errs) > 0 {
		return errors.Join(append([]error{cause}, errs...)...)
	}
	return cause
}

// failNode finalizes a node failure immediately in serial execution. In a
// parallel node goroutine it records the failing node/error and returns a
// deferred failure error so the scheduler can cancel/drain sibling nodes before
// failRun creates the final snapshot, run_failed event and cleanup.
func (e *Engine) failNode(ctx context.Context, run *domain.Run, nodeID string, cause error) error {
	if isParallelNodeContext(ctx) {
		if cause == nil {
			cause = errors.New("engine: run failed")
		}
		return &parallelNodeFailure{nodeID: nodeID, cause: cause}
	}
	return e.failRun(ctx, run, nodeID, cause)
}

// exhaustNode marks a worker node terminal because it hit a turn/budget valve
// (agents.ErrWorkerBudgetExhausted) rather than genuinely failing. The run is
// NOT failed and no parallelNodeFailure is raised, so the scheduler converges —
// re-planning (maybeAutoReplanForDepth) or writing a report — instead of
// killing the run. Returning nil works in both the serial and parallel paths.
func (e *Engine) exhaustNode(ctx context.Context, run *domain.Run, node *domain.Node, cause error) error {
	if node == nil || run == nil {
		return nil
	}
	now := e.now()
	node.Status = domain.NodeFailed
	node.UpdatedAt = now
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return err
	}
	reason := ""
	if cause != nil {
		reason = cause.Error()
	}
	_ = e.appendEvent(ctx, &run.ID, node.ID, "node_cap_exhausted", domain.EventActorSystem, "", map[string]any{
		"node_id": node.ID,
		"role":    node.AgentRole,
		"reason":  reason,
	})
	return nil
}

// PauseRun requests a pause. Running runs observe the flag at the next step
// boundary; queued runs pause immediately. The flag update and queued pause
// transition happen under the same stateMu critical section so concurrent
// StopRun calls cannot be overwritten by a stale pause reload.
func (e *Engine) PauseRun(ctx context.Context, runID string) error {
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	switch run.Status {
	case domain.RunCompleted, domain.RunStopped, domain.RunFailed:
		return fmt.Errorf("%w: run %s is %s and cannot be paused", store.ErrConflict, runID, run.Status)
	case domain.RunPaused:
		return fmt.Errorf("%w: run %s is already paused", store.ErrConflict, runID)
	}
	if run.PauseRequested {
		return nil
	}
	run.PauseRequested = true
	if err := e.Store.UpdateRun(ctx, *run); err != nil {
		return fmt.Errorf("engine: update run pause request: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, "", "pause_requested", domain.EventActorOperator, "", map[string]any{
		"run_id": run.ID,
	}); err != nil {
		return err
	}
	if run.Status == domain.RunQueued {
		return e.markPausedLocked(ctx, run, "pause_requested")
	}
	return nil
}

// ResumeRun clears the pause flag, re-queues paused runs, and enqueues a
// resume job for a running run that still has waiting_approval nodes so an
// operator approval decision triggers progress. Terminal runs and runs with a
// pending stop request conflict. Queued runs only clear a pending pause
// request without enqueueing (their run job is already queued).
func (e *Engine) ResumeRun(ctx context.Context, runID string) error {
	enqueue := false
	err := func() error {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		run, err := e.Store.GetRun(ctx, runID)
		if err != nil {
			return err
		}
		switch run.Status {
		case domain.RunCompleted, domain.RunStopped, domain.RunFailed:
			return fmt.Errorf("%w: run %s is %s and cannot be resumed", store.ErrConflict, runID, run.Status)
		}
		if run.StopRequested {
			return fmt.Errorf("%w: run %s has a pending stop request and cannot be resumed", store.ErrConflict, runID)
		}
		switch run.Status {
		case domain.RunPaused:
			run.PauseRequested = false
			run.Status = domain.RunQueued
			run.EndedAt = time.Time{}
			if err := e.Store.UpdateRun(ctx, *run); err != nil {
				return fmt.Errorf("engine: update run resume: %w", err)
			}
			if err := e.appendEvent(ctx, &run.ID, "", "run_resume_requested", domain.EventActorOperator, "", map[string]any{
				"run_id": run.ID,
			}); err != nil {
				return err
			}
			enqueue = true
			return nil
		case domain.RunQueued:
			// queued (or transient pausing/stopping): only clear a pending
			// pause request; the run job is already schedulable.
			if run.PauseRequested {
				run.PauseRequested = false
				if err := e.Store.UpdateRun(ctx, *run); err != nil {
					return fmt.Errorf("engine: update run resume: %w", err)
				}
			}
			return nil
		default:
			// running (or transient state): clear any pending pause flag and
			// enqueue a resume job when approval-gated nodes are waiting so
			// their decision can progress the DAG.
			if run.PauseRequested {
				run.PauseRequested = false
				if err := e.Store.UpdateRun(ctx, *run); err != nil {
					return fmt.Errorf("engine: update run resume: %w", err)
				}
			}
			nodes, nerr := e.Store.ListNodesByRun(ctx, run.ID)
			if nerr != nil {
				return fmt.Errorf("engine: list nodes for resume: %w", nerr)
			}
			for _, n := range nodes {
				if n.Status != domain.NodeWaitingApproval {
					continue
				}
				if err := e.appendEvent(ctx, &run.ID, "", "run_resume_requested", domain.EventActorOperator, "", map[string]any{
					"run_id": run.ID,
					"reason": "waiting_approval",
				}); err != nil {
					return err
				}
				enqueue = true
				break
			}
			return nil
		}
	}()
	if err != nil {
		return err
	}
	if enqueue {
		_, err = e.EnqueueResume(ctx, runID)
		return err
	}
	return nil
}

// StopRun requests a stop. Running runs observe the flag at the next step
// boundary; queued/paused runs stop immediately. The flag update and immediate
// stop transition happen under one stateMu critical section; phase3 cleanup is
// invoked outside the lock after the durable transition commits.
func (e *Engine) StopRun(ctx context.Context, runID string) error {
	var stoppedNow bool
	var stopRunErr error
	func() {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		run, err := e.Store.GetRun(ctx, runID)
		if err != nil {
			stopRunErr = err
			return
		}
		switch run.Status {
		case domain.RunStopped:
			return
		case domain.RunCompleted, domain.RunFailed:
			stopRunErr = fmt.Errorf("%w: run %s is %s and cannot be stopped", store.ErrConflict, runID, run.Status)
			return
		}
		if !run.StopRequested {
			run.StopRequested = true
			if err := e.Store.UpdateRun(ctx, *run); err != nil {
				stopRunErr = fmt.Errorf("engine: update run stop request: %w", err)
				return
			}
			if err := e.appendEvent(ctx, &run.ID, "", "stop_requested", domain.EventActorOperator, "", map[string]any{
				"run_id": run.ID,
			}); err != nil {
				stopRunErr = err
				return
			}
		}
		if run.Status == domain.RunQueued || run.Status == domain.RunPaused {
			var err error
			stoppedNow, err = e.markStoppedLocked(ctx, run)
			if err != nil {
				stopRunErr = err
				return
			}
		}
	}()
	if stopRunErr != nil {
		return stopRunErr
	}
	if stoppedNow {
		return e.cleanupPhase3Run(ctx, runID, "run_stopped")
	}
	return nil
}
