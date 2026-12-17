package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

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

	if run.StopRequested {
		if err := e.markStopped(runCtx, run); err != nil {
			return finish(err)
		}
		return nil
	}
	if run.PauseRequested {
		if run.Status == domain.RunPaused {
			return nil
		}
		if err := e.markPaused(runCtx, run, "pause_requested"); err != nil {
			return finish(err)
		}
		return nil
	}
	// A paused run must stay paused without emitting duplicate events when:
	//  - its token budget is still exceeded, or
	//  - a waiting_approval node's approval is still pending.
	// ResumeRun re-queues the run (clearing paused) before a resume job runs.
	if run.Status == domain.RunPaused {
		if run.BudgetTokens > 0 {
			used, err := e.Store.SumUsageTokensByRun(runCtx, runID)
			if err != nil {
				return finish(fmt.Errorf("engine: sum usage: %w", err))
			}
			if used >= int64(run.BudgetTokens) {
				return nil
			}
		}
		nodes, err := e.Store.ListNodesByRun(runCtx, runID)
		if err != nil {
			return finish(fmt.Errorf("engine: list nodes: %w", err))
		}
		for i := range nodes {
			n := nodes[i]
			if n.Status != domain.NodeWaitingApproval {
				continue
			}
			var state workerNodeState
			if err := json.Unmarshal([]byte(n.OutputJSON), &state); err != nil || state.Phase != "awaiting_approval" || state.ApprovalID == "" {
				continue
			}
			approval, err := e.Store.GetApproval(runCtx, state.ApprovalID)
			if err == nil && approval.Status == domain.ApprovalPending {
				return nil
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return finish(fmt.Errorf("engine: load approval: %w", err))
			}
		}
	}
	if cp, err := e.Store.GetLatestCheckpoint(runCtx, runID); err == nil {
		if run.CheckpointID != cp.ID {
			run.CheckpointID = cp.ID
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return finish(fmt.Errorf("engine: load latest checkpoint: %w", err))
	}

	firstStart := run.StartedAt.IsZero()
	run.Status = domain.RunRunning
	run.EndedAt = time.Time{}
	if firstStart {
		run.StartedAt = e.now()
	}
	if err := e.Store.UpdateRun(runCtx, *run); err != nil {
		return finish(fmt.Errorf("engine: mark run running: %w", err))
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
				if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
					return nil
				}
				return finish(err)
			}
			continue
		}

		candidate := pickReadyNode(nodes, edges)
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

func (e *Engine) checkRunControl(ctx context.Context, runID string) error {
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if run.StopRequested {
		if run.Status != domain.RunStopped {
			if err := e.markStopped(ctx, run); err != nil {
				return err
			}
		}
		return errStopped
	}
	if run.PauseRequested {
		if run.Status != domain.RunPaused {
			if err := e.markPaused(ctx, run, "pause_requested"); err != nil {
				return err
			}
		}
		return errPaused
	}
	return nil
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
		eligible := n.Status == domain.NodeReady || (n.Status == domain.NodeWaitingApproval && n.Type == domain.NodeAgent)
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

func (e *Engine) executeNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	switch node.Type {
	case domain.NodePlan:
		return e.executePlannerNode(ctx, run, node)
	case domain.NodeAgent:
		return e.executeWorkerNode(ctx, run, node)
	case domain.NodeReport:
		return e.executeReportNode(ctx, run, node)
	case domain.NodeTool, domain.NodeApprovalGate:
		return e.failRun(ctx, run, node.ID, fmt.Errorf("engine: node type %q is not supported by the M3 scheduler", node.Type))
	default:
		return e.failRun(ctx, run, node.ID, fmt.Errorf("engine: unknown node type %q", node.Type))
	}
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
	if err := e.saveCheckpoint(ctx, run, "completed", nil); err != nil {
		return err
	}
	if err := e.appendEvent(ctx, &run.ID, "", "run_completed", domain.EventActorSystem, "", map[string]any{
		"run_id": run.ID,
		"status": string(domain.RunCompleted),
	}); err != nil {
		return err
	}
	return nil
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
	if err := e.guardBoundary(ctx, run.ID); err != nil {
		return err
	}
	if e.Router == nil {
		return e.failRun(ctx, run, node.ID, errors.New("engine: router is not configured"))
	}
	if e.Agents == nil {
		return e.failRun(ctx, run, node.ID, errors.New("engine: agents are not configured"))
	}
	route, err := e.Router.Route(ctx, *run, agents.RolePlanner)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failRun(ctx, run, node.ID, err)
	}
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failRun(ctx, run, node.ID, err)
	}
	engSummary, err := marshalEngagementSummary(*eng)
	if err != nil {
		return e.failRun(ctx, run, node.ID, err)
	}
	supCtx, err := e.supervisorContextDigest(ctx, run.EngagementID)
	if err != nil {
		return err
	}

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

	set := e.agentSet(run)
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
		CaseDigest:        "",
		Frontier:          "",
		Nonce:             e.newNonce(),
	})
	if err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failRun(ctx, run, node.ID, err)
	}

	planJSON, err := json.Marshal(plan)
	if err != nil {
		return e.failRun(ctx, run, node.ID, fmt.Errorf("encode plan output: %w", err))
	}
	now := e.now()
	created, cancelled, err := e.applyPlan(ctx, run, node, plan, string(planJSON), now)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failRun(ctx, run, node.ID, err)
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
func (e *Engine) applyPlan(ctx context.Context, run *domain.Run, planNode *domain.Node, plan agents.PlanResult, planOutputJSON string, updatedAt time.Time) ([]createdPlanNode, []string, error) {
	if err := agents.ValidatePlan(plan); err != nil {
		return nil, nil, fmt.Errorf("engine: invalid plan: %w", err)
	}
	existing, err := e.Store.ListNodesByRun(ctx, run.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("engine: list nodes: %w", err)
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

// executeReportNode runs the Reporter, stores the report as a case note and
// marks the report node done. The scheduler finalizes the run afterwards.
func (e *Engine) executeReportNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := e.guardBoundary(ctx, run.ID); err != nil {
		return err
	}
	if e.Router == nil {
		return e.failRun(ctx, run, node.ID, errors.New("engine: router is not configured"))
	}
	if e.Agents == nil {
		return e.failRun(ctx, run, node.ID, errors.New("engine: agents are not configured"))
	}
	route, err := e.Router.Route(ctx, *run, agents.RoleReporter)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failRun(ctx, run, node.ID, err)
	}
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failRun(ctx, run, node.ID, err)
	}
	engSummary, err := marshalEngagementSummary(*eng)
	if err != nil {
		return e.failRun(ctx, run, node.ID, err)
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

	set := e.agentSet(run)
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
		return e.failRun(ctx, run, node.ID, err)
	}

	now := e.now()
	reportContent, err := json.Marshal(map[string]any{
		"report_kind": "report",
		"markdown":    res.Markdown,
		"summary":     res.Summary,
	})
	if err != nil {
		return e.failRun(ctx, run, node.ID, fmt.Errorf("encode report case item: %w", err))
	}
	itemTime := now
	for _, it := range caseItems {
		if !it.CreatedAt.IsZero() && !itemTime.After(it.CreatedAt) {
			itemTime = it.CreatedAt.Add(time.Nanosecond)
		}
	}
	item := domain.CaseItem{
		ID:               uuid.NewString(),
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
		"markdown": res.Markdown,
		"summary":  res.Summary,
	})
	if err != nil {
		return fmt.Errorf("engine: encode report output: %w", err)
	}
	node.Status = domain.NodeDone
	node.OutputJSON = string(output)
	node.UpdatedAt = now
	snap, created, err := e.nextGraphSnapshot(ctx, run.ID, node)
	if err != nil {
		return e.failRun(ctx, run, node.ID, err)
	}
	if !created {
		return e.failRun(ctx, run, node.ID, errors.New("final graph snapshot already exists before report completion"))
	}
	if err := e.Store.CompleteReportNode(ctx, node.ID, string(output), item, *snap, now); err != nil {
		return fmt.Errorf("engine: complete report node transactionally: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "report_created", domain.EventActorSystem, "", map[string]any{
		"node_id":             node.ID,
		"report_case_item_id": item.ID,
		"summary":             truncateRunes(res.Summary, maxEventTextRunes),
	}); err != nil {
		return err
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
