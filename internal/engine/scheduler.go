package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

const replanTimeLayout = "2006-01-02T15:04:05.000000000Z"

// maxRunNodesTotal caps how many nodes (plan/report included) a single run may
// materialize. Combined with planner plan-size ceilings this prevents a
// target-influenced plan or repeated replan from inflating the DAG and burning
// tokens/actions indefinitely.
const maxRunNodesTotal = 64

// ExecuteRun drives a run from its durable state until it completes, fails,
// pauses (pause request, budget, approval) or stops. Pausing/stopping is
// treated as a successful job return so the queue lease is released.
func (e *Engine) ExecuteRun(ctx context.Context, runID string) error {
	if e == nil {
		return errors.New("engine: store is not configured")
	}
	return e.executeRun(ctx, runID, e.WorkerID)
}

// leaseWatchState records whether the run execution lease was lost and why.
type leaseWatchState struct {
	lost atomic.Bool
	mu   sync.Mutex
	err  error
}

func (s *leaseWatchState) markLost(err error) {
	if err == nil {
		err = ErrLeaseLost
	}
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
	s.lost.Store(true)
}

func (s *leaseWatchState) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// startControlWatcher polls the run row and cancels run execution when a stop
// request is observed. The returned stop function is idempotent and waits for
// the watcher goroutine to exit.
func (e *Engine) startControlWatcher(runCtx context.Context, runID string, cancelRun context.CancelFunc, stopSeen *atomic.Bool) func() {
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	interval := e.controlPollInterval()
	queryTimeout := interval
	if queryTimeout < 100*time.Millisecond {
		queryTimeout = 100 * time.Millisecond
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				callCtx, callCancel := context.WithTimeout(runCtx, queryTimeout)
				run, err := e.Store.GetRun(callCtx, runID)
				callCancel()
				if err != nil {
					continue
				}
				if run.StopRequested {
					stopSeen.Store(true)
					cancelRun()
					return
				}
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(stopCh)
			<-done
		})
	}
}

// startLeaseRenewer extends the run execution lease periodically. If renewal
// fails (including lease loss), it records the failure and cancels runCtx so
// execution unwinds promptly with ErrLeaseLost.
func (e *Engine) startLeaseRenewer(runCtx context.Context, runID, owner string, cancelRun context.CancelFunc) (func(), *leaseWatchState) {
	state := &leaseWatchState{}
	if e == nil || e.Store == nil {
		return func() {}, state
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	interval := e.heartbeatInterval()
	ttl := e.leaseTTL()
	queryTimeout := interval
	if queryTimeout < 100*time.Millisecond {
		queryTimeout = 100 * time.Millisecond
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				if runCtx.Err() != nil {
					return
				}
				callCtx, callCancel := context.WithTimeout(runCtx, queryTimeout)
				ok, err := e.Store.RenewRunLease(callCtx, runID, owner, ttl, e.now())
				callCancel()
				if runCtx.Err() != nil {
					return
				}
				if err != nil {
					state.markLost(fmt.Errorf("renew run lease: %w", err))
					cancelRun()
					return
				}
				if !ok {
					state.markLost(ErrLeaseLost)
					cancelRun()
					return
				}
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(stopCh)
			<-done
		})
	}, state
}

func (e *Engine) releaseRunLease(parentCtx context.Context, runID, owner string) {
	dctx, cancel := detachedContext(parentCtx)
	defer cancel()
	_ = e.Store.ReleaseRunLease(dctx, runID, owner)
}

func (e *Engine) acquireActiveRun(runID string) bool {
	e.activeMu.Lock()
	defer e.activeMu.Unlock()
	if e.activeRuns == nil {
		e.activeRuns = map[string]struct{}{}
	}
	if _, ok := e.activeRuns[runID]; ok {
		return false
	}
	e.activeRuns[runID] = struct{}{}
	return true
}

func (e *Engine) releaseActiveRun(runID string) {
	e.activeMu.Lock()
	defer e.activeMu.Unlock()
	delete(e.activeRuns, runID)
}

// handleRunError classifies an error returned while executing a run. Lease
// loss is returned as ErrLeaseLost; a stop request is finalized as stopped and
// reported as success; parent context cancellation (shutdown) returns the
// context error without marking the run stopped.
func (e *Engine) handleRunError(parentCtx, runCtx context.Context, runID string, lease *leaseWatchState, cause error) error {
	if lease != nil && lease.lost.Load() {
		if ferr := lease.failure(); ferr != nil && ferr != ErrLeaseLost {
			return fmt.Errorf("%w: %w", ErrLeaseLost, ferr)
		}
		return ErrLeaseLost
	}
	if cause == nil {
		cause = runCtx.Err()
	}
	dctx, cancel := detachedContext(parentCtx)
	defer cancel()
	fresh, err := e.Store.GetRun(dctx, runID)
	if err == nil {
		if fresh.Status == domain.RunStopped {
			return nil
		}
		if fresh.StopRequested && fresh.Status != domain.RunCompleted && fresh.Status != domain.RunFailed {
			if err := e.markStopped(dctx, fresh); err != nil {
				return err
			}
			return nil
		}
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if cause != nil {
		return cause
	}
	return runCtx.Err()
}

// executeRun runs the scheduler under an execution lease owned by owner.
func (e *Engine) executeRun(parentCtx context.Context, runID, owner string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	runID = strings.TrimSpace(runID)
	owner = strings.TrimSpace(owner)
	if owner == "" {
		owner = e.WorkerID
	}
	if owner == "" {
		owner = "worker"
	}
	run, err := e.Store.GetRun(parentCtx, runID)
	if err != nil {
		return err
	}
	if isTerminalRun(run.Status) {
		return nil
	}
	if !e.acquireActiveRun(runID) {
		return ErrRunBusy
	}
	defer e.releaseActiveRun(runID)
	claimed, err := e.Store.ClaimRunLease(parentCtx, runID, owner, e.leaseTTL(), e.now())
	if err != nil {
		return fmt.Errorf("engine: claim run lease: %w", err)
	}
	if !claimed {
		return ErrRunBusy
	}
	defer e.releaseRunLease(parentCtx, runID, owner)

	run, err = e.Store.GetRun(parentCtx, runID)
	if err != nil {
		return err
	}
	if isTerminalRun(run.Status) {
		return nil
	}

	runCtx, cancelRun := context.WithCancel(parentCtx)
	defer cancelRun()
	var stopSeen atomic.Bool
	stopWatcher := e.startControlWatcher(runCtx, runID, cancelRun, &stopSeen)
	defer stopWatcher()
	stopRenewer, leaseState := e.startLeaseRenewer(runCtx, runID, owner, cancelRun)
	defer stopRenewer()
	finish := func(err error) error {
		return e.handleRunError(parentCtx, runCtx, runID, leaseState, err)
	}

	var firstStart bool
	var stopNow, stopCleanup, pausedNow, noOp bool
	err = func() error {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		fresh, ferr := e.Store.GetRun(runCtx, runID)
		if ferr != nil {
			return ferr
		}
		run = fresh
		if isTerminalRun(run.Status) {
			noOp = true
			return nil
		}
		if run.StopRequested {
			stopNow = true
			stoppedNow, serr := e.markStoppedLocked(runCtx, run)
			if serr != nil {
				return serr
			}
			stopCleanup = stoppedNow
			return nil
		}
		if run.PauseRequested {
			pausedNow = true
			if run.Status != domain.RunPaused {
				if perr := e.markPausedLocked(runCtx, run, "pause_requested"); perr != nil {
					return perr
				}
			}
			return nil
		}
		// A paused run must stay paused without emitting duplicate events when:
		//  - its token budget is still exceeded, or
		//  - a waiting_approval node's approval is still pending.
		// ResumeRun re-queues the run (clearing paused) before a resume job runs.
		if run.Status == domain.RunPaused {
			if xerr := e.Store.ExpireApprovals(runCtx, e.now()); xerr != nil {
				return fmt.Errorf("engine: expire approvals: %w", xerr)
			}
			if budget := effectiveRunBudget(run); budget > 0 {
				used, uerr := e.Store.SumUsageTokensByRun(runCtx, runID)
				if uerr != nil {
					return fmt.Errorf("engine: sum usage: %w", uerr)
				}
				if used >= int64(budget) {
					noOp = true
					return nil
				}
			}
			nodes, nerr := e.Store.ListNodesByRun(runCtx, runID)
			if nerr != nil {
				return fmt.Errorf("engine: list nodes: %w", nerr)
			}
			for i := range nodes {
				n := nodes[i]
				if n.Status != domain.NodeWaitingApproval {
					continue
				}
				var state workerNodeState
				if uerr := json.Unmarshal([]byte(n.OutputJSON), &state); uerr != nil || state.Phase != "awaiting_approval" || state.ApprovalID == "" {
					continue
				}
				approval, aerr := e.Store.GetApproval(runCtx, state.ApprovalID)
				if aerr == nil && approval.Status == domain.ApprovalPending {
					noOp = true
					return nil
				}
				if aerr != nil && !errors.Is(aerr, store.ErrNotFound) {
					return fmt.Errorf("engine: load approval: %w", aerr)
				}
			}
		}
		if cp, cerr := e.Store.GetLatestCheckpoint(runCtx, runID); cerr == nil {
			if run.CheckpointID != cp.ID {
				run.CheckpointID = cp.ID
			}
		} else if !errors.Is(cerr, store.ErrNotFound) {
			return fmt.Errorf("engine: load latest checkpoint: %w", cerr)
		}
		firstStart = run.StartedAt.IsZero()
		run.Status = domain.RunRunning
		run.EndedAt = time.Time{}
		if firstStart {
			run.StartedAt = e.now()
		}
		if uerr := e.Store.UpdateRun(runCtx, *run); uerr != nil {
			return fmt.Errorf("engine: mark run running: %w", uerr)
		}
		return nil
	}()
	if err != nil {
		return finish(err)
	}
	if stopNow {
		if stopCleanup {
			if cerr := e.cleanupPhase3Run(runCtx, runID, "run_stopped"); cerr != nil {
				return finish(cerr)
			}
		}
		return nil
	}
	if pausedNow || noOp {
		return nil
	}
	if firstStart {
		if err := e.appendEvent(runCtx, &run.ID, "", "run_started", domain.EventActorSystem, "", map[string]any{
			"run_id": run.ID,
			"status": string(domain.RunRunning),
		}); err != nil {
			return finish(err)
		}
	}
	if err := e.recoverStaleNodes(runCtx, runID); err != nil {
		return finish(err)
	}

	if e.maxConcurrentNodes() > 1 {
		err := e.executeParallelNodes(runCtx, run, cancelRun)
		if err == nil || errors.Is(err, errPaused) || errors.Is(err, errStopped) {
			return nil
		}
		return finish(err)
	}

	for {
		if err := runCtx.Err(); err != nil {
			return finish(err)
		}
		if err := e.checkRunControl(runCtx, runID); err != nil {
			if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
				return nil
			}
			return finish(err)
		}
		nodes, err := e.Store.ListNodesByRun(runCtx, runID)
		if err != nil {
			return finish(fmt.Errorf("engine: list nodes: %w", err))
		}
		edges, err := e.Store.ListNodeEdgesByRun(runCtx, runID)
		if err != nil {
			return finish(fmt.Errorf("engine: list node edges: %w", err))
		}
		if err := e.promoteReadyNodes(runCtx, runID, nodes, edges); err != nil {
			return finish(err)
		}

		// Planner nodes run before any agent nodes.
		var planNode *domain.Node
		for i := range nodes {
			n := &nodes[i]
			if n.Type == domain.NodePlan && !isTerminalNode(n.Status) {
				planNode = n
				break
			}
		}
		if planNode != nil {
			if err := e.executeNode(runCtx, run, planNode); err != nil {
				if errors.Is(err, errWaitingApproval) {
					continue
				}
				if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
					return nil
				}
				return finish(err)
			}
			continue
		}

		candidate, waitingPending, perr := e.pickSerialNode(runCtx, runID, nodes, edges)
		if perr != nil {
			return finish(perr)
		}
		if candidate == nil && waitingPending {
			if err := e.pauseForApprovals(runCtx, run); err != nil {
				if errors.Is(err, errStopped) {
					return nil
				}
				return finish(err)
			}
			return nil
		}
		if candidate == nil {
			allNonReportTerminal := true
			reportExists := false
			reportTerminal := false
			for i := range nodes {
				n := nodes[i]
				if n.Type == domain.NodeReport {
					reportExists = true
					if n.Status == domain.NodeDone || n.Status == domain.NodeSkipped || n.Status == domain.NodeCancelled {
						reportTerminal = true
					}
					continue
				}
				if !isTerminalNode(n.Status) {
					allNonReportTerminal = false
				}
			}
			if allNonReportTerminal && !reportExists {
				// Before converging to a report, escalate depth: if candidate/
				// unverified findings remain and the replan budget is not spent,
				// inject a planner node so exploit/verify nodes get dispatched
				// instead of completing the run at recon depth.
				replanned, rerr := e.maybeAutoReplanForDepth(runCtx, run, nodes)
				if rerr != nil {
					return finish(rerr)
				}
				if replanned {
					continue
				}
				if err := e.createReportNode(runCtx, run); err != nil {
					return finish(err)
				}
				continue
			}
			if allNonReportTerminal && reportTerminal {
				if err := e.finalizeCompleted(runCtx, run); err != nil {
					return finish(err)
				}
				return nil
			}
			if err := e.failUnschedulable(runCtx, run); err != nil {
				return finish(err)
			}
			return finish(errors.New("engine: run has no schedulable nodes"))
		}
		if err := e.executeNode(runCtx, run, candidate); err != nil {
			if errors.Is(err, errWaitingApproval) {
				continue
			}
			if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
				return nil
			}
			return finish(err)
		}
	}
}

func (e *Engine) recoverStaleNodes(ctx context.Context, runID string) error {
	nodes, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("engine: list nodes for recovery: %w", err)
	}
	now := e.now()
	for _, n := range nodes {
		if n.Status != domain.NodeRunning {
			continue
		}
		n.Status = domain.NodeReady
		n.UpdatedAt = now
		if err := e.Store.UpdateNode(ctx, n); err != nil {
			return fmt.Errorf("engine: reset stale node %s: %w", n.ID, err)
		}
	}
	if _, err := e.Store.InterruptRunningInvocations(ctx, runID, now); err != nil {
		return fmt.Errorf("engine: interrupt stale tool invocations: %w", err)
	}
	return nil
}

// peekRunControl reports a pending stop/pause control request without mutating
// run state. Parallel callers use it to cancel/drain active node goroutines
// before any run-level transition is applied.
func (e *Engine) peekRunControl(ctx context.Context, runID string) error {
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if run.StopRequested || run.Status == domain.RunStopped {
		return errStopped
	}
	if run.PauseRequested || run.Status == domain.RunPaused {
		return errPaused
	}
	return nil
}

// checkRunControl observes a stop/pause request and applies the transition
// under stateMu via the locked helpers. Stop takes priority over pause.
func (e *Engine) checkRunControl(ctx context.Context, runID string) error {
	var stoppedNow bool
	var result error
	func() {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		run, err := e.Store.GetRun(ctx, runID)
		if err != nil {
			result = err
			return
		}
		if run.StopRequested {
			if run.Status != domain.RunStopped && !isTerminalRun(run.Status) {
				stoppedNow, err = e.markStoppedLocked(ctx, run)
				if err != nil {
					result = err
					return
				}
			}
			result = errStopped
			return
		}
		if run.PauseRequested {
			if run.Status != domain.RunPaused && !isTerminalRun(run.Status) {
				if err := e.markPausedLocked(ctx, run, "pause_requested"); err != nil {
					result = err
					return
				}
			}
			result = errPaused
			return
		}
	}()
	if stoppedNow {
		if cleanupErr := e.cleanupPhase3Run(ctx, runID, "run_stopped"); cleanupErr != nil {
			return cleanupErr
		}
	}
	return result
}

func dependsOnPrereqs(edges []domain.NodeEdge) map[string][]string {
	prereqs := map[string][]string{}
	for _, edge := range edges {
		if edge.Kind == "" || edge.Kind == domain.EdgeDependsOn {
			prereqs[edge.ToNode] = append(prereqs[edge.ToNode], edge.FromNode)
		}
	}
	return prereqs
}

// promoteReadyNodes promotes pending nodes whose depends_on prerequisites are
// all done/skipped to ready and cancels pending nodes with a cancelled
// prerequisite. nodes is mutated in place.
func (e *Engine) promoteReadyNodes(ctx context.Context, runID string, nodes []domain.Node, edges []domain.NodeEdge) error {
	prereqs := dependsOnPrereqs(edges)
	byID := make(map[string]domain.Node, len(nodes))
	for _, other := range nodes {
		byID[other.ID] = other
	}
	now := e.now()
	for i := range nodes {
		n := &nodes[i]
		if n.Status != domain.NodePending {
			continue
		}
		allSatisfied := true
		cancelledDep := false
		for _, depID := range prereqs[n.ID] {
			dep, ok := byID[depID]
			if !ok {
				allSatisfied = false
				continue
			}
			switch dep.Status {
			case domain.NodeDone, domain.NodeSkipped:
			case domain.NodeCancelled:
				cancelledDep = true
				allSatisfied = false
			default:
				allSatisfied = false
			}
		}
		if cancelledDep {
			n.Status = domain.NodeCancelled
			n.UpdatedAt = now
			if err := e.Store.UpdateNode(ctx, *n); err != nil {
				return fmt.Errorf("engine: cancel node %s: %w", n.ID, err)
			}
			continue
		}
		if allSatisfied {
			n.Status = domain.NodeReady
			n.UpdatedAt = now
			if err := e.Store.UpdateNode(ctx, *n); err != nil {
				return fmt.Errorf("engine: promote node %s: %w", n.ID, err)
			}
		}
	}
	return nil
}

func pickReadyNode(nodes []domain.Node, edges []domain.NodeEdge) *domain.Node {
	prereqs := dependsOnPrereqs(edges)
	byID := make(map[string]domain.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Type == domain.NodePlan {
			continue
		}
		eligible := n.Status == domain.NodeReady || (n.Status == domain.NodeWaitingApproval && (n.Type == domain.NodeAgent || n.Type == domain.NodeExperiment))
		if !eligible {
			continue
		}
		ok := true
		for _, depID := range prereqs[n.ID] {
			dep, exists := byID[depID]
			if !exists || (dep.Status != domain.NodeDone && dep.Status != domain.NodeSkipped) {
				ok = false
				break
			}
		}
		if ok {
			return n
		}
	}
	return nil
}

// pickSerialNode returns the next ready node (priority) or an actionable
// waiting_approval agent node (approval approved/denied/expired). Waiting nodes
// whose approval is still pending are skipped and reported via waitingPending
// so the serial scheduler can continue independent ready nodes and pause only
// when no ready/running work remains.
func (e *Engine) pickSerialNode(ctx context.Context, runID string, nodes []domain.Node, edges []domain.NodeEdge) (*domain.Node, bool, error) {
	_ = runID
	prereqs := dependsOnPrereqs(edges)
	byID := make(map[string]domain.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	depsSatisfied := func(id string) bool {
		for _, depID := range prereqs[id] {
			dep, exists := byID[depID]
			if !exists || (dep.Status != domain.NodeDone && dep.Status != domain.NodeSkipped) {
				return false
			}
		}
		return true
	}
	for i := range nodes {
		n := &nodes[i]
		if n.Type == domain.NodePlan || n.Status != domain.NodeReady || !depsSatisfied(n.ID) {
			continue
		}
		return n, false, nil
	}
	waitingPending := false
	for i := range nodes {
		n := &nodes[i]
		if n.Status != domain.NodeWaitingApproval || (n.Type != domain.NodeAgent && n.Type != domain.NodeExperiment) || !depsSatisfied(n.ID) {
			continue
		}
		var st workerNodeState
		if strings.TrimSpace(n.OutputJSON) != "" {
			if err := json.Unmarshal([]byte(n.OutputJSON), &st); err != nil {
				return n, false, nil
			}
		}
		if strings.TrimSpace(st.ApprovalID) == "" {
			return n, false, nil
		}
		apr, err := e.Store.GetApproval(ctx, st.ApprovalID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return n, false, nil
			}
			return nil, false, fmt.Errorf("engine: load approval for waiting node %s: %w", n.ID, err)
		}
		if apr.Status == domain.ApprovalPending && (apr.ExpiresAt.IsZero() || e.now().Before(apr.ExpiresAt)) {
			waitingPending = true
			continue
		}
		return n, false, nil
	}
	return nil, waitingPending, nil
}

func (e *Engine) executeNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	var err error
	switch node.Type {
	case domain.NodePlan:
		err = e.executePlannerNode(ctx, run, node)
	case domain.NodeAgent:
		err = e.executeWorkerNode(ctx, run, node)
	case domain.NodeReport:
		err = e.executeReportNode(ctx, run, node)
	case domain.NodeVerification:
		err = e.executeVerificationNode(ctx, run, node)
	case domain.NodeCleanup:
		err = e.executeCleanupNode(ctx, run, node)
	case domain.NodeSession, domain.NodeVM, domain.NodeExperiment, domain.NodeReportRender:
		err = e.executeHandlerNode(ctx, run, node)
	case domain.NodeTool, domain.NodeApprovalGate:
		err = e.failNode(ctx, run, node.ID, fmt.Errorf("engine: node type %q is not supported by the M3 scheduler", node.Type))
	default:
		err = e.failNode(ctx, run, node.ID, fmt.Errorf("engine: unknown node type %q", node.Type))
	}
	if err == nil && e != nil && run != nil && node != nil && e.Store != nil {
		e.notifyCampaignReviewAfterTerminal(ctx, run.EngagementID, run.ID)
	}
	return err
}

func (e *Engine) createReportNode(ctx context.Context, run *domain.Run) error {
	nodes, err := e.Store.ListNodesByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: list nodes: %w", err)
	}
	var lastNodeTime time.Time
	for _, n := range nodes {
		if n.CreatedAt.After(lastNodeTime) {
			lastNodeTime = n.CreatedAt
		}
	}
	createdAt := e.now()
	if !lastNodeTime.IsZero() && !createdAt.After(lastNodeTime) {
		createdAt = lastNodeTime.Add(time.Nanosecond)
	}
	node := domain.Node{
		ID:         uuid.NewString(),
		RunID:      run.ID,
		Type:       domain.NodeReport,
		AgentRole:  agents.RoleReporter,
		Status:     domain.NodeReady,
		Title:      "Report",
		InputJSON:  "{}",
		OutputJSON: "{}",
		CreatedAt:  createdAt,
		UpdatedAt:  createdAt,
	}
	if err := e.Store.CreateNode(ctx, node); err != nil {
		return fmt.Errorf("engine: create report node: %w", err)
	}
	return nil
}

func (e *Engine) failUnschedulable(ctx context.Context, run *domain.Run) error {
	err := errors.New("engine: run has no schedulable nodes (unmet dependencies or dependency cycle)")
	if failErr := e.failRun(ctx, run, "", err); failErr != nil {
		return failErr
	}
	return err
}

func (e *Engine) finalizeCompleted(ctx context.Context, run *domain.Run) error {
	err := func() error {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		if fresh, err := e.reloadRun(ctx, run); err != nil {
			return err
		} else {
			run = fresh
		}
		if err := e.ensureFinalGraphSnapshot(ctx, run.ID); err != nil {
			return err
		}
		run.Status = domain.RunCompleted
		run.EndedAt = e.now()
		run.Error = ""
		run.PauseRequested = false
		if err := e.Store.UpdateRun(ctx, *run); err != nil {
			return fmt.Errorf("engine: mark run completed: %w", err)
		}
		if err := e.saveCheckpointLocked(ctx, run, "completed", nil); err != nil {
			return err
		}
		if err := e.appendEvent(ctx, &run.ID, "", "run_completed", domain.EventActorSystem, "", map[string]any{
			"run_id": run.ID,
			"status": string(domain.RunCompleted),
		}); err != nil {
			return err
		}
		return nil
	}()
	if err != nil {
		return err
	}
	return e.cleanupPhase3Run(ctx, run.ID, "run_completed")
}

// nextGraphSnapshot builds the next final graph snapshot if none exists yet.
// override, when non-nil, replaces the stored node with that ID (used to
// include a just-completed report node before the transaction commits).
func (e *Engine) nextGraphSnapshot(ctx context.Context, runID string, override *domain.Node) (*domain.GraphSnapshot, bool, error) {
	snapshots, err := e.Store.ListGraphSnapshotsByRun(ctx, runID)
	if err != nil {
		return nil, false, fmt.Errorf("engine: list graph snapshots: %w", err)
	}
	nextSeq := 1
	for _, snap := range snapshots {
		if snap.Label == "final" {
			return nil, false, nil
		}
		if snap.Seq >= nextSeq {
			nextSeq = snap.Seq + 1
		}
	}
	nodes, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return nil, false, fmt.Errorf("engine: list nodes for snapshot: %w", err)
	}
	if override != nil {
		for i := range nodes {
			if nodes[i].ID == override.ID {
				nodes[i] = *override
				break
			}
		}
	}
	edges, err := e.Store.ListNodeEdgesByRun(ctx, runID)
	if err != nil {
		return nil, false, fmt.Errorf("engine: list edges for snapshot: %w", err)
	}
	nodesJSON, err := json.Marshal(nodes)
	if err != nil {
		return nil, false, fmt.Errorf("engine: encode snapshot nodes: %w", err)
	}
	edgesJSON, err := json.Marshal(edges)
	if err != nil {
		return nil, false, fmt.Errorf("engine: encode snapshot edges: %w", err)
	}
	snap := &domain.GraphSnapshot{
		ID:        uuid.NewString(),
		RunID:     runID,
		Seq:       nextSeq,
		Label:     "final",
		NodesJSON: string(nodesJSON),
		EdgesJSON: string(edgesJSON),
		CreatedAt: e.now(),
	}
	return snap, true, nil
}

func (e *Engine) appendGraphSnapshotEvent(ctx context.Context, runID string, snap domain.GraphSnapshot) error {
	return e.appendEvent(ctx, &runID, "", "graph_snapshot", domain.EventActorSystem, "", map[string]any{
		"snapshot_id": snap.ID,
		"label":       snap.Label,
		"seq":         snap.Seq,
	})
}

func (e *Engine) ensureFinalGraphSnapshot(ctx context.Context, runID string) error {
	snap, created, err := e.nextGraphSnapshot(ctx, runID, nil)
	if err != nil {
		return err
	}
	if !created {
		return nil
	}
	if err := e.Store.CreateGraphSnapshot(ctx, *snap); err != nil {
		return fmt.Errorf("engine: create final graph snapshot: %w", err)
	}
	return e.appendGraphSnapshotEvent(ctx, runID, *snap)
}

// ExecuteReport handles a "report" job. It continues the run scheduler: when
// all agent nodes are done a report node is created/executed and the run is
// finalized; when a report already exists the call is a no-op.
func (e *Engine) ExecuteReport(ctx context.Context, runID string) error {
	return e.ExecuteRun(ctx, runID)
}

// executePlannerNode runs the Planner for the plan node, validates the plan
// and materializes agent nodes/edges/cancellations.
func (e *Engine) executePlannerNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	if input, compiled, err := decodeCompiledPlanInput(node); err != nil {
		return e.failNode(ctx, run, node.ID, err)
	} else if compiled {
		return e.executeCompiledPlanNode(ctx, run, node, input)
	}
	if e.Router == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: router is not configured"))
	}
	if e.Agents == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: agents are not configured"))
	}
	route, err := e.Router.Route(ctx, *run, agents.RolePlanner)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	engSummary, err := marshalEngagementSummary(*eng)
	if err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	supCtx, err := e.supervisorContextDigest(ctx, run.EngagementID)
	if err != nil {
		return err
	}
	// Bounded, non-fatal corpus pre-fetch. An empty/unavailable corpus simply
	// yields no digest and planning continues.
	attackDigest := e.attackIdeasDigest(ctx, run.Goal, engSummary, attackDigestScope{
		RunID: run.ID, NodeID: node.ID, EngagementID: run.EngagementID,
	})

	node.Status = domain.NodeRunning
	node.Attempts++
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: update plan node running: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_started", domain.EventActorSystem, "", map[string]any{
		"node_id":    node.ID,
		"type":       string(node.Type),
		"agent_role": node.AgentRole,
		"title":      node.Title,
	}); err != nil {
		return err
	}

	set := e.agentSet(run, node.ID)
	availableTools := toolInventoryForPlanner()
	plan, err := set.Plan(ctx, agents.PlannerRequest{
		Call: agents.CallContext{
			Profile:   route.Profile,
			Creds:     route.Creds,
			RunID:     run.ID,
			NodeID:    node.ID,
			AgentRole: agents.RolePlanner,
			Model:     route.Model,
		},
		Goal:              run.Goal,
		EngagementSummary: engSummary,
		SupervisorContext: supCtx,
		CaseDigest:        e.findingsCaseDigest(ctx, run.ID),
		Frontier:          e.honeypotEndpointHints(ctx, run.ID),
		AttackIdeasDigest: attackDigest,
		ToolMatrixSummary: e.plannerToolMatrixSummaryFor(ctx, run.EngagementID),
		AvailableTools:    availableTools,
		Nonce:             e.newNonce(),
	})
	if err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}

	// Drop any tool_intent that references an unavailable tool or a tool not
	// permitted for the node's role before any DAG mutation. The worker
	// re-authorizes each call (role↔tool is enforced at execution), so a single
	// mis-assigned intent from the planner LLM is dropped here instead of
	// failing the whole plan and killing the run. Record what was dropped.
	if dropped := agents.SanitizePlanTools(&plan, availableTools); len(dropped) > 0 {
		if err := e.appendEvent(ctx, &run.ID, node.ID, "plan_tools_sanitized", domain.EventActorSystem, "", map[string]any{
			"dropped": dropped,
		}); err != nil {
			return e.failNode(ctx, run, node.ID, err)
		}
	}

	planJSON, err := json.Marshal(plan)
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("encode plan output: %w", err))
	}
	now := e.now()
	created, cancelled, err := e.applyPlan(ctx, run, node, plan, string(planJSON), now, nil)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	node.Status = domain.NodeDone
	node.OutputJSON = string(planJSON)
	node.UpdatedAt = now
	nodeIDs := make([]string, 0, len(created))
	titles := make([]string, 0, len(created))
	for _, c := range created {
		nodeIDs = append(nodeIDs, c.NodeID)
		titles = append(titles, c.Title)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "plan_created", domain.EventActorSystem, "", map[string]any{
		"plan_node_id":       node.ID,
		"node_ids":           nodeIDs,
		"titles":             titles,
		"rationale":          truncateRunes(plan.Rationale, maxEventTextRunes),
		"cancelled_node_ids": cancelled,
	}); err != nil {
		return err
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_done", domain.EventActorSystem, "", map[string]any{
		"node_id": node.ID,
		"role":    agents.RolePlanner,
		"title":   node.Title,
	}); err != nil {
		return err
	}
	return e.saveCheckpoint(ctx, run, "planned", map[string]any{
		"plan_node_id": node.ID,
		"added_nodes":  len(created),
	})
}

func (e *Engine) supervisorContextDigest(ctx context.Context, engagementID string) (string, error) {
	threads, err := e.Store.ListSupervisorThreadsByEngagement(ctx, engagementID)
	if err != nil {
		return "", fmt.Errorf("engine: list supervisor threads: %w", err)
	}
	if len(threads) == 0 {
		return "", nil
	}
	msgs, err := e.Store.ListSupervisorMessages(ctx, threads[0].ID, 50)
	if err != nil {
		return "", fmt.Errorf("engine: list supervisor messages: %w", err)
	}
	var b strings.Builder
	for _, m := range msgs {
		text := supervisorMessageText(m.ContentJSON)
		if text == "" {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", m.Role, truncateRunes(text, 500))
		if b.Len() >= 4000 {
			break
		}
	}
	return strings.TrimSpace(b.String()), nil
}

type createdPlanNode struct {
	Title  string
	NodeID string
	Role   string
}

// applyPlan validates and materializes a Planner result in a single store
// transaction: resolves titles and existing node IDs, inserts agent nodes and
// edges, updates cancelled pending nodes and marks the plan node done.
func (e *Engine) applyPlan(ctx context.Context, run *domain.Run, planNode *domain.Node, plan agents.PlanResult, planOutputJSON string, updatedAt time.Time, compiled *compiledPlanApply) ([]createdPlanNode, []string, error) {
	if err := agents.ValidatePlan(plan); err != nil {
		return nil, nil, fmt.Errorf("engine: invalid plan: %w", err)
	}
	if err := validatePlanToolIntents(plan); err != nil {
		return nil, nil, fmt.Errorf("engine: invalid plan: %w", err)
	}
	existing, err := e.Store.ListNodesByRun(ctx, run.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("engine: list nodes: %w", err)
	}
	if len(existing)+len(plan.AddNodes) > maxRunNodesTotal {
		return nil, nil, fmt.Errorf("engine: plan would exceed maximum run nodes (%d > %d)", len(existing)+len(plan.AddNodes), maxRunNodesTotal)
	}
	existingByID := make(map[string]domain.Node, len(existing))
	for _, n := range existing {
		existingByID[n.ID] = n
	}
	newIDs := make(map[string]string, len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		newIDs[title] = uuid.NewString()
	}
	resolve := func(ref string) (string, bool) {
		ref = strings.TrimSpace(ref)
		if compiled != nil {
			if title, ok := compiled.Aliases[ref]; ok {
				if id, ok := newIDs[title]; ok {
					return id, true
				}
			}
		}
		if id, ok := newIDs[ref]; ok {
			return id, true
		}
		if _, ok := existingByID[ref]; ok {
			return ref, true
		}
		return "", false
	}
	resolvedDeps := make(map[string][]string, len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		for _, dep := range n.DependsOnNodeIDs {
			id, ok := resolve(dep)
			if !ok {
				return nil, nil, fmt.Errorf("engine: plan node %q depends on unknown node %q", title, dep)
			}
			if id == newIDs[title] {
				return nil, nil, fmt.Errorf("engine: plan node %q depends on itself", title)
			}
			resolvedDeps[title] = append(resolvedDeps[title], id)
		}
	}
	type resolvedEdge struct {
		from string
		to   string
		kind string
	}
	resolvedEdges := make([]resolvedEdge, 0, len(plan.Edges))
	for _, pe := range plan.Edges {
		from, ok := resolve(pe.From)
		if !ok {
			return nil, nil, fmt.Errorf("engine: plan edge references unknown node %q", pe.From)
		}
		to, ok := resolve(pe.To)
		if !ok {
			return nil, nil, fmt.Errorf("engine: plan edge references unknown node %q", pe.To)
		}
		if from == to {
			return nil, nil, fmt.Errorf("engine: plan edge self-reference %q", pe.From)
		}
		kind := strings.TrimSpace(pe.Kind)
		if kind == "" {
			kind = domain.EdgeDependsOn
		}
		switch kind {
		case domain.EdgeDependsOn, domain.EdgeHandoff, domain.EdgeEvidence:
		default:
			return nil, nil, fmt.Errorf("engine: plan edge has invalid kind %q", pe.Kind)
		}
		resolvedEdges = append(resolvedEdges, resolvedEdge{from: from, to: to, kind: kind})
	}

	var lastNodeTime time.Time
	for _, existingNode := range existing {
		if existingNode.CreatedAt.After(lastNodeTime) {
			lastNodeTime = existingNode.CreatedAt
		}
	}
	nextNodeTime := func() time.Time {
		ts := e.now()
		if !lastNodeTime.IsZero() && !ts.After(lastNodeTime) {
			ts = lastNodeTime.Add(time.Nanosecond)
		}
		lastNodeTime = ts
		return ts
	}
	created := make([]createdPlanNode, 0, len(plan.AddNodes))
	newNodes := make([]domain.Node, 0, len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		id := newIDs[title]
		input := workerNodeInput{
			Instructions:    n.Instructions,
			SuccessCriteria: n.SuccessCriteria,
			ToolIntent:      n.ToolIntent,
			ExpectedOutput:  n.ExpectedOutput,
		}
		idx := len(newNodes)
		if compiled != nil {
			input.PlaybookNode = true
			input.AllowedTools = append([]string{}, n.ToolIntent...)
			if idx < len(compiled.TechniqueContext) {
				input.PlaybookContext = compiled.TechniqueContext[idx]
			}
			input.PlaybookID = compiled.Meta.PlaybookID
			input.PlaybookRunID = compiled.Meta.PlaybookRunID
			input.PlaybookName = compiled.Meta.PlaybookName
			input.PlaybookVersion = compiled.Meta.PlaybookVersion
			input.PlaybookLicense = compiled.Meta.License
			input.PlaybookLicenseNote = compiled.Meta.LicenseNote
		}
		inputJSON, err := json.Marshal(input)
		if err != nil {
			return nil, nil, fmt.Errorf("engine: encode node input for %q: %w", title, err)
		}
		status := domain.NodeReady
		if len(resolvedDeps[title]) > 0 {
			status = domain.NodePending
		}
		createdAt := nextNodeTime()
		node := domain.Node{
			ID:         id,
			RunID:      run.ID,
			Type:       domain.NodeAgent,
			AgentRole:  n.AgentRole,
			Status:     status,
			Title:      title,
			InputJSON:  string(inputJSON),
			OutputJSON: "{}",
			CreatedAt:  createdAt,
			UpdatedAt:  createdAt,
		}
		newNodes = append(newNodes, node)
		created = append(created, createdPlanNode{Title: title, NodeID: id, Role: n.AgentRole})
	}

	edges := make([]domain.NodeEdge, 0, len(plan.Edges)+len(plan.AddNodes))
	seenEdges := map[string]bool{}
	addEdge := func(from, to, kind string) {
		key := from + "|" + to + "|" + kind
		if seenEdges[key] {
			return
		}
		seenEdges[key] = true
		edges = append(edges, domain.NodeEdge{FromNode: from, ToNode: to, Kind: kind})
	}
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		toID := newIDs[title]
		for _, depID := range resolvedDeps[title] {
			addEdge(depID, toID, domain.EdgeDependsOn)
		}
	}
	for _, pe := range resolvedEdges {
		addEdge(pe.from, pe.to, pe.kind)
	}

	cancelled := []string{}
	updates := []domain.Node{}
	for _, ref := range plan.CancelNodeIDs {
		ref = strings.TrimSpace(ref)
		for i := range existing {
			existingNode := existing[i]
			if existingNode.Type == domain.NodePlan {
				continue
			}
			if (existingNode.ID == ref || existingNode.Title == ref) && existingNode.Status == domain.NodePending {
				existingNode.Status = domain.NodeCancelled
				existingNode.UpdatedAt = updatedAt
				existing[i] = existingNode
				updates = append(updates, existingNode)
				cancelled = append(cancelled, existingNode.ID)
			}
		}
	}
	if err := e.Store.MaterializePlanWithNodeUpdates(ctx, planNode.ID, planOutputJSON, newNodes, edges, updates, updatedAt); err != nil {
		return nil, nil, fmt.Errorf("engine: materialize plan: %w", err)
	}
	return created, cancelled, nil
}

// ReplanPending atomically applies plan.AddNodes, plan.CancelNodeIDs and
// plan.Edges to runID's DAG. Only existing pending nodes may be cancelled;
// done/running/waiting/ready/failed/cancelled/skipped (terminal) nodes are
// rejected. New edges are validated against the combined graph (unknown
// references, self-edges, duplicate cancel refs/titles, dependency cycles);
// edges referencing terminal nodes are rejected unless they are depends_on
// edges from a satisfied (done/skipped) prerequisite to a non-terminal node.
// All node/edge writes and the plan_replanned audit event (counts and IDs only,
// no instructions/secrets) commit in one immediate transaction, so any
// validation or write failure leaves the DAG and event log untouched.
func (e *Engine) ReplanPending(ctx context.Context, runID string, plan agents.PlanResult) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return errors.New("engine: run_id is required")
	}
	if err := agents.ValidatePlan(plan); err != nil {
		return fmt.Errorf("engine: invalid replan: %w", err)
	}
	if err := validatePlanToolIntents(plan); err != nil {
		return fmt.Errorf("engine: invalid replan: %w", err)
	}
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if isTerminalRun(run.Status) {
		return fmt.Errorf("%w: run %s is %s and cannot be replanned", store.ErrConflict, runID, run.Status)
	}
	existing, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("engine: list nodes for replan: %w", err)
	}
	if len(existing)+len(plan.AddNodes) > maxRunNodesTotal {
		return fmt.Errorf("engine: replan would exceed maximum run nodes (%d > %d)", len(existing)+len(plan.AddNodes), maxRunNodesTotal)
	}
	existingEdges, err := e.Store.ListNodeEdgesByRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("engine: list node edges for replan: %w", err)
	}

	existingByID := make(map[string]domain.Node, len(existing))
	existingByTitle := make(map[string][]domain.Node, len(existing))
	var lastNodeTime time.Time
	for _, n := range existing {
		existingByID[n.ID] = n
		existingByTitle[n.Title] = append(existingByTitle[n.Title], n)
		if n.CreatedAt.After(lastNodeTime) {
			lastNodeTime = n.CreatedAt
		}
	}
	newIDs := make(map[string]string, len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		if _, exists := existingByID[title]; exists {
			return fmt.Errorf("engine: replan node title %q duplicates an existing node id", title)
		}
		if len(existingByTitle[title]) > 0 {
			return fmt.Errorf("engine: replan node title %q duplicates an existing node title", title)
		}
		newIDs[title] = uuid.NewString()
	}
	resolve := func(ref string) (string, bool) {
		ref = strings.TrimSpace(ref)
		if id, ok := newIDs[ref]; ok {
			return id, true
		}
		if _, ok := existingByID[ref]; ok {
			return ref, true
		}
		return "", false
	}

	cancelTargets := make([]domain.Node, 0, len(plan.CancelNodeIDs))
	cancelledIDs := make(map[string]bool, len(plan.CancelNodeIDs))
	for _, rawRef := range plan.CancelNodeIDs {
		ref := strings.TrimSpace(rawRef)
		var target domain.Node
		if n, ok := existingByID[ref]; ok {
			target = n
		} else {
			matches := existingByTitle[ref]
			switch len(matches) {
			case 0:
				return fmt.Errorf("engine: replan cancel reference %q does not match any existing node", ref)
			case 1:
				target = matches[0]
			default:
				return fmt.Errorf("engine: replan cancel reference %q is ambiguous (%d matching nodes)", ref, len(matches))
			}
		}
		if target.Type == domain.NodePlan {
			return fmt.Errorf("engine: replan cannot cancel plan node %s", target.ID)
		}
		if target.Status != domain.NodePending {
			return fmt.Errorf("%w: replan cannot cancel node %s with status %s; only pending nodes may be cancelled", store.ErrConflict, target.ID, target.Status)
		}
		if cancelledIDs[target.ID] {
			return fmt.Errorf("engine: replan duplicate cancel reference for node %s", target.ID)
		}
		cancelledIDs[target.ID] = true
		cancelTargets = append(cancelTargets, target)
	}

	effectiveStatus := func(id string) domain.NodeStatus {
		if cancelledIDs[id] {
			return domain.NodeCancelled
		}
		return existingByID[id].Status
	}
	validateEdge := func(from, to, kind string) error {
		_, fromExists := existingByID[from]
		_, toExists := existingByID[to]
		var fromStatus, toStatus domain.NodeStatus
		fromTerminal, toTerminal := false, false
		if fromExists {
			fromStatus = effectiveStatus(from)
			fromTerminal = isTerminalNode(fromStatus)
		}
		if toExists {
			toStatus = effectiveStatus(to)
			toTerminal = isTerminalNode(toStatus)
		}
		if !fromTerminal && !toTerminal {
			return nil
		}
		if kind != domain.EdgeDependsOn {
			return fmt.Errorf("engine: replan edge %s->%s (%s) may not reference terminal nodes", from, to, kind)
		}
		if toTerminal {
			return fmt.Errorf("engine: replan depends_on edge %s->%s may not target terminal node %s (%s)", from, to, to, toStatus)
		}
		if fromTerminal && fromStatus != domain.NodeDone && fromStatus != domain.NodeSkipped {
			return fmt.Errorf("engine: replan depends_on edge %s->%s references unsatisfied terminal prerequisite %s (%s)", from, to, from, fromStatus)
		}
		return nil
	}

	resolvedDeps := make(map[string][]string, len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		seenDep := map[string]bool{}
		for _, dep := range n.DependsOnNodeIDs {
			depID, ok := resolve(dep)
			if !ok {
				return fmt.Errorf("engine: replan node %q depends on unknown node %q", title, dep)
			}
			if depID == newIDs[title] {
				return fmt.Errorf("engine: replan node %q depends on itself", title)
			}
			if seenDep[depID] {
				continue
			}
			seenDep[depID] = true
			resolvedDeps[title] = append(resolvedDeps[title], depID)
		}
	}

	type replanEdge struct {
		from string
		to   string
		kind string
	}
	candidateEdges := make([]replanEdge, 0, len(plan.Edges)+len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		for _, depID := range resolvedDeps[title] {
			if err := validateEdge(depID, newIDs[title], domain.EdgeDependsOn); err != nil {
				return err
			}
			candidateEdges = append(candidateEdges, replanEdge{from: depID, to: newIDs[title], kind: domain.EdgeDependsOn})
		}
	}
	for _, pe := range plan.Edges {
		from, ok := resolve(pe.From)
		if !ok {
			return fmt.Errorf("engine: replan edge references unknown node %q", pe.From)
		}
		to, ok := resolve(pe.To)
		if !ok {
			return fmt.Errorf("engine: replan edge references unknown node %q", pe.To)
		}
		if from == to {
			return fmt.Errorf("engine: replan edge self-reference %q", pe.From)
		}
		kind := strings.TrimSpace(pe.Kind)
		if kind == "" {
			kind = domain.EdgeDependsOn
		}
		switch kind {
		case domain.EdgeDependsOn, domain.EdgeHandoff, domain.EdgeEvidence:
		default:
			return fmt.Errorf("engine: replan edge has invalid kind %q", pe.Kind)
		}
		if err := validateEdge(from, to, kind); err != nil {
			return err
		}
		candidateEdges = append(candidateEdges, replanEdge{from: from, to: to, kind: kind})
	}

	edgeKey := func(from, to, kind string) string {
		return from + "\x00" + to + "\x00" + kind
	}
	existingEdgeKeys := make(map[string]bool, len(existingEdges))
	allEdges := make([]domain.NodeEdge, 0, len(existingEdges)+len(candidateEdges))
	for _, edge := range existingEdges {
		existingEdgeKeys[edgeKey(edge.FromNode, edge.ToNode, edge.Kind)] = true
		allEdges = append(allEdges, edge)
	}
	seenNewEdges := make(map[string]bool, len(candidateEdges))
	newEdges := make([]domain.NodeEdge, 0, len(candidateEdges))
	for _, ce := range candidateEdges {
		key := edgeKey(ce.from, ce.to, ce.kind)
		if existingEdgeKeys[key] || seenNewEdges[key] {
			continue
		}
		seenNewEdges[key] = true
		edge := domain.NodeEdge{FromNode: ce.from, ToNode: ce.to, Kind: ce.kind}
		newEdges = append(newEdges, edge)
		allEdges = append(allEdges, edge)
	}

	// Reject dependency cycles across the combined graph before any write.
	adj := make(map[string][]string)
	for _, edge := range allEdges {
		if edge.Kind == "" || edge.Kind == domain.EdgeDependsOn {
			adj[edge.FromNode] = append(adj[edge.FromNode], edge.ToNode)
		}
	}
	nodeIDs := make([]string, 0, len(existing)+len(newIDs))
	for _, n := range existing {
		nodeIDs = append(nodeIDs, n.ID)
	}
	for _, id := range newIDs {
		nodeIDs = append(nodeIDs, id)
	}
	visitState := make(map[string]uint8, len(nodeIDs))
	var visit func(string) error
	visit = func(id string) error {
		switch visitState[id] {
		case 1:
			return fmt.Errorf("engine: replan introduces dependency cycle involving node %s", id)
		case 2:
			return nil
		}
		visitState[id] = 1
		for _, next := range adj[id] {
			if err := visit(next); err != nil {
				return err
			}
		}
		visitState[id] = 2
		return nil
	}
	for _, id := range nodeIDs {
		if err := visit(id); err != nil {
			return err
		}
	}

	now := e.now()
	nextNodeTime := func() time.Time {
		ts := now
		if !lastNodeTime.IsZero() && !ts.After(lastNodeTime) {
			ts = lastNodeTime.Add(time.Nanosecond)
		}
		lastNodeTime = ts
		return ts
	}
	newNodes := make([]domain.Node, 0, len(plan.AddNodes))
	addedNodeIDs := make([]string, 0, len(plan.AddNodes))
	for _, n := range plan.AddNodes {
		title := strings.TrimSpace(n.Title)
		id := newIDs[title]
		input := workerNodeInput{
			Instructions:    n.Instructions,
			SuccessCriteria: n.SuccessCriteria,
			ToolIntent:      n.ToolIntent,
			ExpectedOutput:  n.ExpectedOutput,
		}
		inputJSON, merr := json.Marshal(input)
		if merr != nil {
			return fmt.Errorf("engine: encode replan node input for %q: %w", title, merr)
		}
		status := domain.NodeReady
		if len(resolvedDeps[title]) > 0 {
			status = domain.NodePending
		}
		createdAt := nextNodeTime()
		newNodes = append(newNodes, domain.Node{
			ID:         id,
			RunID:      run.ID,
			Type:       domain.NodeAgent,
			AgentRole:  n.AgentRole,
			Status:     status,
			Title:      title,
			InputJSON:  string(inputJSON),
			OutputJSON: "{}",
			CreatedAt:  createdAt,
			UpdatedAt:  createdAt,
		})
		addedNodeIDs = append(addedNodeIDs, id)
	}
	updateNodes := make([]domain.Node, 0, len(cancelTargets))
	cancelledNodeIDs := make([]string, 0, len(cancelTargets))
	for _, target := range cancelTargets {
		updated := target
		updated.Status = domain.NodeCancelled
		updated.UpdatedAt = now
		updateNodes = append(updateNodes, updated)
		cancelledNodeIDs = append(cancelledNodeIDs, updated.ID)
	}
	eventPayload, err := json.Marshal(map[string]any{
		"run_id":             runID,
		"added_nodes":        len(newNodes),
		"cancelled_nodes":    len(cancelledNodeIDs),
		"added_edges":        len(newEdges),
		"edges":              len(newEdges),
		"added_node_ids":     addedNodeIDs,
		"cancelled_node_ids": cancelledNodeIDs,
	})
	if err != nil {
		return fmt.Errorf("engine: encode plan_replanned event: %w", err)
	}

	return e.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		for _, n := range newNodes {
			if _, err := conn.ExecContext(ctx, `INSERT INTO nodes (id, run_id, type, agent_role, status, title, input_json, output_json, attempts, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
				n.ID, n.RunID, string(n.Type), n.AgentRole, string(n.Status), n.Title, n.InputJSON, n.OutputJSON, n.Attempts,
				n.CreatedAt.UTC().Format(replanTimeLayout), n.UpdatedAt.UTC().Format(replanTimeLayout)); err != nil {
				return fmt.Errorf("engine: insert replan node %s: %w", n.ID, err)
			}
		}
		for _, edge := range newEdges {
			if _, err := conn.ExecContext(ctx, `INSERT INTO node_edges (from_node, to_node, kind) VALUES (?,?,?)`,
				edge.FromNode, edge.ToNode, edge.Kind); err != nil {
				return fmt.Errorf("engine: insert replan edge %s->%s: %w", edge.FromNode, edge.ToNode, err)
			}
		}
		for _, n := range updateNodes {
			res, err := conn.ExecContext(ctx, `UPDATE nodes SET status=?, updated_at=? WHERE id=? AND status=?`,
				string(domain.NodeCancelled), n.UpdatedAt.UTC().Format(replanTimeLayout), n.ID, string(domain.NodePending))
			if err != nil {
				return fmt.Errorf("engine: cancel replan node %s: %w", n.ID, err)
			}
			rows, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if rows == 0 {
				return fmt.Errorf("%w: node %s is no longer pending", store.ErrConflict, n.ID)
			}
		}
		if _, err := e.Store.AppendEventTx(ctx, conn, domain.Event{
			RunID:       &runID,
			Ts:          now,
			Kind:        "plan_replanned",
			ActorType:   domain.EventActorSystem,
			ActorID:     "engine",
			PayloadJSON: string(eventPayload),
		}); err != nil {
			return fmt.Errorf("engine: append plan_replanned event: %w", err)
		}
		return nil
	})
}

const reportNarrativeDiscardWarning = "reporter narrative discarded: failed grounding validation"

// executeReportNode builds a grounded report model, asks the Reporter for an
// optional plain-text narrative (discarded if it fails grounding validation),
// renders authoritative EN/VI Markdown, stores the report as a case note and
// marks the report node done. The scheduler finalizes the run afterwards.
func (e *Engine) executeReportNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	if e.Router == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: router is not configured"))
	}
	if e.Agents == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: agents are not configured"))
	}
	route, err := e.Router.Route(ctx, *run, agents.RoleReporter)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	engSummary, err := marshalEngagementSummary(*eng)
	if err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	caseItems, err := e.Store.ListCaseItemsByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	caseJSON, err := json.Marshal(caseItems)
	if err != nil {
		return fmt.Errorf("engine: encode case digest: %w", err)
	}
	events, err := e.Store.ListEvents(ctx, &run.ID, 0, 1000)
	if err != nil {
		return err
	}
	if len(events) > 100 {
		events = events[len(events)-100:]
	}
	eventJSON, err := json.Marshal(events)
	if err != nil {
		return fmt.Errorf("engine: encode event digest: %w", err)
	}

	node.Status = domain.NodeRunning
	node.Attempts++
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: update report node running: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_started", domain.EventActorSystem, "", map[string]any{
		"node_id":    node.ID,
		"type":       string(node.Type),
		"agent_role": node.AgentRole,
		"title":      node.Title,
	}); err != nil {
		return err
	}

	// Build and validate the deterministic grounded report model before the
	// Reporter call so the narrative prompt is derived from authoritative
	// stored facts and never from ungrounded model output.
	model, err := report.BuildRunReport(ctx, report.Deps{Store: e.Store, Artifacts: e.Artifacts, Now: e.Now}, run.ID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, errors.New("engine: build grounded report failed"))
	}
	ledger, err := report.BuildLedger(ctx, e.Store, run.ID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, errors.New("engine: build report grounding ledger failed"))
	}
	if errs := report.ValidateModel(model, *ledger); len(errs) > 0 {
		return e.failNode(ctx, run, node.ID, errors.New("engine: report grounding validation failed"))
	}
	digest, err := marshalReporterDigest(model)
	if err != nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: encode reporter structured digest failed"))
	}

	set := e.agentSet(run, node.ID)
	res, err := set.Report(ctx, agents.ReporterRequest{
		Call: agents.CallContext{
			Profile:   route.Profile,
			Creds:     route.Creds,
			RunID:     run.ID,
			NodeID:    node.ID,
			AgentRole: agents.RoleReporter,
			Model:     route.Model,
		},
		RunID:             run.ID,
		Goal:              run.Goal,
		EngagementSummary: engSummary,
		StructuredDigest:  digest,
		Language:          "en",
		CaseDigest:        string(caseJSON),
		EventDigest:       string(eventJSON),
		Nonce:             e.newNonce(),
	})
	if err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}

	// Narrative is optional and only inserted after passing grounding
	// validation. Invalid narratives are discarded with a deterministic
	// warning/event; the deterministic report still succeeds.
	narrativeDiscarded := false
	narrative := strings.TrimSpace(res.Narrative)
	if narrative == "" {
		narrative = strings.TrimSpace(res.Markdown)
	}
	if narrative != "" {
		if len(report.ValidateNarrative(narrative)) > 0 {
			narrativeDiscarded = true
		} else {
			model.Narrative = narrative
			if errs := report.ValidateModel(model, *ledger); len(errs) > 0 {
				model.Narrative = ""
				narrativeDiscarded = true
			}
		}
	}
	if narrativeDiscarded {
		model.Narrative = ""
		addReportWarning(model, reportNarrativeDiscardWarning)
		if errs := report.ValidateModel(model, *ledger); len(errs) > 0 {
			return e.failNode(ctx, run, node.ID, errors.New("engine: report grounding validation failed"))
		}
	}

	enMD, viMD, renderErr := renderValidatedReport(model, ledger)
	if renderErr != nil && model.Narrative != "" {
		// A narrative that passed narrative validation can still produce
		// invalid Markdown (for example by mimicking structured labels).
		// Strip it and retry the deterministic report before failing.
		model.Narrative = ""
		if !narrativeDiscarded {
			narrativeDiscarded = true
			addReportWarning(model, reportNarrativeDiscardWarning)
		}
		if errs := report.ValidateModel(model, *ledger); len(errs) > 0 {
			return e.failNode(ctx, run, node.ID, errors.New("engine: report grounding validation failed"))
		}
		enMD, viMD, renderErr = renderValidatedReport(model, ledger)
	}
	if renderErr != nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: report validation failed"))
	}

	summary := report.DeriveSummary(model)
	persistence := "not_performed"
	if !model.PersistenceNotPerformed {
		persistence = "present"
	}
	now := e.now()
	itemID := uuid.NewString()
	reportContent, err := json.Marshal(map[string]any{
		"report_kind":         "report",
		"schema_version":      report.ModelVersion,
		"language":            "en",
		"markdown":            enMD,
		"markdown_en":         enMD,
		"markdown_vi":         viMD,
		"summary":             summary,
		"verified_findings":   len(model.VerifiedFindings),
		"unverified_findings": len(model.UnverifiedFindings),
		"rejected_findings":   len(model.RejectedFindings),
		"persistence":         persistence,
		"graph_mmd":           model.Graph.Mermaid,
		"model":               model,
	})
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("encode report case item: %w", err))
	}
	itemTime := now
	for _, it := range caseItems {
		if !it.CreatedAt.IsZero() && !itemTime.After(it.CreatedAt) {
			itemTime = it.CreatedAt.Add(time.Nanosecond)
		}
	}
	item := domain.CaseItem{
		ID:               itemID,
		RunID:            run.ID,
		Kind:             domain.CaseNote,
		Trust:            domain.CaseTrustDerived,
		Status:           domain.CaseStatusOpen,
		Title:            "Report",
		ContentJSON:      string(reportContent),
		ProvenanceAgent:  agents.RoleReporter,
		ProvenanceNode:   node.ID,
		ProvenanceSource: "reporter",
		ArtifactRefsJSON: "[]",
		CreatedAt:        itemTime,
		UpdatedAt:        itemTime,
	}
	output, err := json.Marshal(map[string]any{
		"markdown":            enMD,
		"markdown_en":         enMD,
		"markdown_vi":         viMD,
		"summary":             summary,
		"schema_version":      report.ModelVersion,
		"verified_findings":   len(model.VerifiedFindings),
		"unverified_findings": len(model.UnverifiedFindings),
		"rejected_findings":   len(model.RejectedFindings),
		"persistence":         persistence,
		"graph_mmd":           model.Graph.Mermaid,
		"report_case_item_id": itemID,
	})
	if err != nil {
		return fmt.Errorf("engine: encode report output: %w", err)
	}
	node.Status = domain.NodeDone
	node.OutputJSON = string(output)
	node.UpdatedAt = now
	snap, created, err := e.nextGraphSnapshot(ctx, run.ID, node)
	if err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	if !created {
		return e.failNode(ctx, run, node.ID, errors.New("final graph snapshot already exists before report completion"))
	}
	if err := e.Store.CompleteReportNode(ctx, node.ID, string(output), item, *snap, now); err != nil {
		return fmt.Errorf("engine: complete report node transactionally: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "report_created", domain.EventActorSystem, "", map[string]any{
		"node_id":             node.ID,
		"report_case_item_id": item.ID,
		"summary":             truncateRunes(summary, maxEventTextRunes),
		"schema_version":      report.ModelVersion,
		"verified_findings":   len(model.VerifiedFindings),
		"unverified_findings": len(model.UnverifiedFindings),
		"rejected_findings":   len(model.RejectedFindings),
		"persistence":         persistence,
		"narrative_discarded": narrativeDiscarded,
	}); err != nil {
		return err
	}
	if narrativeDiscarded {
		if err := e.appendEvent(ctx, &run.ID, node.ID, "report_narrative_discarded", domain.EventActorSystem, "", map[string]any{
			"node_id":             node.ID,
			"report_case_item_id": item.ID,
			"reason":              "grounding_validation_failed",
		}); err != nil {
			return err
		}
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_done", domain.EventActorSystem, "", map[string]any{
		"node_id": node.ID,
		"role":    agents.RoleReporter,
		"title":   node.Title,
	}); err != nil {
		return err
	}
	if err := e.appendGraphSnapshotEvent(ctx, run.ID, *snap); err != nil {
		return err
	}
	return e.saveCheckpoint(ctx, run, "report_created", map[string]any{"node_id": node.ID})
}

func addReportWarning(m *report.Model, msg string) {
	if m == nil || msg == "" || len(m.Warnings) >= report.MaxWarnings {
		return
	}
	for _, w := range m.Warnings {
		if w == msg {
			return
		}
	}
	m.Warnings = append(m.Warnings, msg)
}

func renderValidatedReport(m *report.Model, ledger *report.Ledger) (enMD, viMD string, err error) {
	enMD, err = report.RenderMarkdown(m, "en")
	if err != nil {
		return "", "", err
	}
	viMD, err = report.RenderMarkdown(m, "vi")
	if err != nil {
		return "", "", err
	}
	if errs := report.ValidateMarkdown(enMD, m, "en"); len(errs) > 0 {
		return "", "", errors.New("report: markdown validation failed")
	}
	if errs := report.ValidateMarkdown(viMD, m, "vi"); len(errs) > 0 {
		return "", "", errors.New("report: markdown validation failed")
	}
	if ledger != nil {
		if errs := report.ValidateModel(m, *ledger); len(errs) > 0 {
			return "", "", errors.New("report: model validation failed")
		}
	}
	return enMD, viMD, nil
}

type reporterDigestScope struct {
	EngagementName string `json:"engagement_name"`
	Client         string `json:"client"`
	ContractRef    string `json:"contract_ref"`
	AuthorizedBy   string `json:"authorized_by"`
	PolicyPresent  bool   `json:"policy_present"`
	ApprovalMode   string `json:"approval_mode,omitempty"`
	ScopeRuleCount int    `json:"scope_rule_count"`
}

type reporterDigestFinding struct {
	Title              string `json:"title"`
	Severity           string `json:"severity,omitempty"`
	AffectedAsset      string `json:"affected_asset,omitempty"`
	Summary            string `json:"summary,omitempty"`
	Impact             string `json:"impact,omitempty"`
	Remediation        string `json:"remediation,omitempty"`
	Confidence         string `json:"confidence,omitempty"`
	VerificationStatus string `json:"verification_status"`
}

type reporterDigestRecon struct {
	Asset        string `json:"asset,omitempty"`
	Product      string `json:"product,omitempty"`
	Version      string `json:"version,omitempty"`
	CVECandidate bool   `json:"cve_candidate"`
	Confidence   string `json:"confidence,omitempty"`
	Source       string `json:"source,omitempty"`
	Verified     bool   `json:"verified"`
	Summary      string `json:"summary,omitempty"`
}

type reporterDigestAction struct {
	Kind              string `json:"kind,omitempty"`
	ToolName          string `json:"tool_name,omitempty"`
	Status            string `json:"status,omitempty"`
	Summary           string `json:"summary,omitempty"`
	Cleanup           string `json:"cleanup,omitempty"`
	DetectionGuidance string `json:"detection_guidance,omitempty"`
}

type reporterDigestCounts struct {
	VerifiedFindings   int `json:"verified_findings"`
	UnverifiedFindings int `json:"unverified_findings"`
	RejectedFindings   int `json:"rejected_findings"`
	ReconItems         int `json:"recon_items"`
	Exploits           int `json:"exploits"`
	PersistenceEvents  int `json:"persistence_events"`
	Artifacts          int `json:"artifacts"`
	PoCs               int `json:"pocs"`
	Citations          int `json:"citations"`
}

type reporterDigest struct {
	Goal                    string                  `json:"goal"`
	Status                  string                  `json:"status"`
	Scope                   reporterDigestScope     `json:"scope"`
	Counts                  reporterDigestCounts    `json:"counts"`
	VerifiedFindings        []reporterDigestFinding `json:"verified_findings"`
	UnverifiedFindings      []reporterDigestFinding `json:"unverified_findings"`
	RejectedFindings        []reporterDigestFinding `json:"rejected_findings"`
	Recon                   []reporterDigestRecon   `json:"recon"`
	Exploits                []reporterDigestAction  `json:"exploits"`
	PersistenceNotPerformed bool                    `json:"persistence_not_performed"`
	PersistenceTimeline     []reporterDigestAction  `json:"persistence_timeline"`
	DigestTruncated         bool                    `json:"digest_truncated"`
	Warnings                []string                `json:"warnings,omitempty"`
}

const maxReporterDigestItems = 10

func digestText(s string, max int) string {
	return truncateRunes(s, max)
}

func digestFindings(list []report.Finding, capN int, withImpact bool) ([]reporterDigestFinding, bool) {
	out := make([]reporterDigestFinding, 0, len(list))
	truncated := false
	for i, f := range list {
		if i >= capN {
			truncated = true
			break
		}
		item := reporterDigestFinding{
			Title:              digestText(f.Title, 200),
			Severity:           digestText(f.Severity, 60),
			AffectedAsset:      digestText(f.AffectedAsset, 200),
			Summary:            digestText(f.Summary, 400),
			Confidence:         digestText(f.Confidence, 60),
			VerificationStatus: digestText(f.VerificationStatus, 40),
		}
		if withImpact {
			item.Impact = digestText(f.Impact, 300)
			item.Remediation = digestText(f.Remediation, 300)
		}
		out = append(out, item)
	}
	return out, truncated
}

func digestActions(list []report.ActionRecord, capN int) ([]reporterDigestAction, bool) {
	out := make([]reporterDigestAction, 0, len(list))
	truncated := false
	for i, a := range list {
		if i >= capN {
			truncated = true
			break
		}
		out = append(out, reporterDigestAction{
			Kind:              digestText(a.Kind, 120),
			ToolName:          digestText(a.ToolName, 120),
			Status:            digestText(a.Status, 60),
			Summary:           digestText(a.Summary, 300),
			Cleanup:           digestText(a.Cleanup, 300),
			DetectionGuidance: digestText(a.DetectionGuidance, 300),
		})
	}
	return out, truncated
}

func marshalReporterDigest(m *report.Model) (string, error) {
	if m == nil {
		return "", errors.New("engine: report model is nil")
	}
	d := reporterDigest{
		Goal:   digestText(m.Goal, 400),
		Status: digestText(m.Status, 60),
		Scope: reporterDigestScope{
			EngagementName: digestText(m.Scope.EngagementName, 200),
			Client:         digestText(m.Scope.Client, 200),
			ContractRef:    digestText(m.Scope.ContractRef, 200),
			AuthorizedBy:   digestText(m.Scope.AuthorizedBy, 200),
			PolicyPresent:  m.Scope.PolicySummary.Present,
			ApprovalMode:   digestText(m.Scope.PolicySummary.ApprovalMode, 60),
			ScopeRuleCount: len(m.Scope.ScopeRules),
		},
		Counts: reporterDigestCounts{
			VerifiedFindings:   len(m.VerifiedFindings),
			UnverifiedFindings: len(m.UnverifiedFindings),
			RejectedFindings:   len(m.RejectedFindings),
			ReconItems:         len(m.Recon),
			Exploits:           len(m.Exploits),
			PersistenceEvents:  len(m.PersistenceTimeline),
			Artifacts:          len(m.Appendix.Artifacts),
			PoCs:               len(m.Appendix.PoCs),
			Citations:          len(m.Appendix.References),
		},
		PersistenceNotPerformed: m.PersistenceNotPerformed,
		Warnings:                append([]string(nil), m.Warnings...),
	}
	truncated := false
	var t bool
	d.VerifiedFindings, t = digestFindings(m.VerifiedFindings, maxReporterDigestItems, true)
	truncated = truncated || t
	d.UnverifiedFindings, t = digestFindings(m.UnverifiedFindings, maxReporterDigestItems, false)
	truncated = truncated || t
	d.RejectedFindings, t = digestFindings(m.RejectedFindings, maxReporterDigestItems, false)
	truncated = truncated || t
	d.Exploits, t = digestActions(m.Exploits, maxReporterDigestItems)
	truncated = truncated || t
	d.PersistenceTimeline, t = digestActions(m.PersistenceTimeline, maxReporterDigestItems)
	truncated = truncated || t
	d.Recon = make([]reporterDigestRecon, 0, maxReporterDigestItems)
	for i, r := range m.Recon {
		if i >= maxReporterDigestItems {
			truncated = true
			break
		}
		d.Recon = append(d.Recon, reporterDigestRecon{
			Asset:        digestText(r.Asset, 200),
			Product:      digestText(r.Product, 200),
			Version:      digestText(r.Version, 120),
			CVECandidate: r.CVEID != "",
			Confidence:   digestText(r.Confidence, 60),
			Source:       digestText(r.Source, 120),
			Verified:     r.Verified,
			Summary:      digestText(r.Summary, 300),
		})
	}
	d.DigestTruncated = truncated
	b, err := json.Marshal(d)
	if err != nil {
		return "", fmt.Errorf("engine: encode reporter structured digest: %w", err)
	}
	return string(b), nil
}
