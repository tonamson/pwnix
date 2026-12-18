package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"rtresearch/internal/domain"
)

const (
	// defaultResourceLockTTL is the lease duration for resource locks held by
	// a running node. Active nodes renew their locks while executing; expired
	// leases from crashed workers are reclaimed by AcquireResourceLocks.
	defaultResourceLockTTL = 60 * time.Second
	// parallelWaitInterval bounds how long the scheduler waits without
	// re-checking run control and retrying contended resource locks.
	parallelWaitInterval = 25 * time.Millisecond
)

func (e *Engine) maxConcurrentNodes() int {
	if e == nil || e.MaxConcurrentNodes <= 1 {
		return 1
	}
	return e.MaxConcurrentNodes
}

func (e *Engine) resourceLockTTL() time.Duration {
	ttl := defaultResourceLockTTL
	if e != nil {
		if lease := e.leaseTTL(); lease > ttl {
			ttl = lease
		}
	}
	return ttl
}

type parallelNodeResult struct {
	nodeID string
	err    error
}

type resourceLockRenewState struct {
	mu  sync.Mutex
	err error
}

func (s *resourceLockRenewState) set(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

func (s *resourceLockRenewState) errValue() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// startResourceLockRenewer periodically extends keys while the node executes.
// A renewal failure cancels the node context and is reported by the returned
// idempotent stop function. The stop function waits for the goroutine to exit
// so no renewal can race lock release or leak after node completion.
func (e *Engine) startResourceLockRenewer(ctx context.Context, keys []string, nodeID string, cancel context.CancelFunc) (func() error, *resourceLockRenewState) {
	state := &resourceLockRenewState{}
	if e == nil || e.Store == nil || len(keys) == 0 {
		return func() error { return nil }, state
	}
	ttl := e.resourceLockTTL()
	interval := e.heartbeatInterval()
	if interval > ttl/2 {
		interval = ttl / 2
	}
	if interval <= 0 {
		interval = time.Second
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				if ctx.Err() != nil {
					return
				}
				callTimeout := interval
				if callTimeout < 100*time.Millisecond {
					callTimeout = 100 * time.Millisecond
				}
				callCtx, cancelCall := context.WithTimeout(ctx, callTimeout)
				err := e.Store.RenewResourceLocks(callCtx, keys, nodeID, ttl, e.now())
				cancelCall()
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					state.set(err)
					if cancel != nil {
						cancel()
					}
					return
				}
			}
		}
	}()
	stop := func() error {
		once.Do(func() {
			close(stopCh)
			<-done
		})
		return state.errValue()
	}
	return stop, state
}

// readyParallelCandidates returns all non-plan, non-report nodes whose status
// and depends_on prerequisites allow execution, excluding nodes already
// active in this scheduler pass. Order follows the durable node ordering.
func readyParallelCandidates(nodes []domain.Node, edges []domain.NodeEdge, active map[string]bool) []*domain.Node {
	prereqs := dependsOnPrereqs(edges)
	byID := make(map[string]domain.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	out := make([]*domain.Node, 0, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if n.Type == domain.NodePlan || n.Type == domain.NodeReport {
			continue
		}
		if active[n.ID] {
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
			out = append(out, n)
		}
	}
	return out
}

// runParallelNode executes one node with resource locks held, renewing them
// while running and always releasing before reporting the result.
func (e *Engine) runParallelNode(groupCtx context.Context, run domain.Run, node domain.Node, keys []string, results chan<- parallelNodeResult) {
	execCtx, cancelExec := context.WithCancel(groupCtx)
	defer cancelExec()
	err := func() (err error) {
		var renewStop func() error
		var renewState *resourceLockRenewState
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("engine: node %s panicked: %v", node.ID, r)
			}
			if renewStop != nil {
				if rerr := renewStop(); rerr != nil && (err == nil || errors.Is(err, context.Canceled)) {
					err = fmt.Errorf("engine: renew resource locks for node %s: %w", node.ID, rerr)
				}
			}
			if len(keys) > 0 {
				relCtx, cancelRel := detachedContext(context.Background())
				if rerr := e.Store.ReleaseResourceLocks(relCtx, keys, node.ID); rerr != nil && err == nil {
					err = fmt.Errorf("engine: release resource locks for node %s: %w", node.ID, rerr)
				}
				cancelRel()
			}
		}()
		if len(keys) > 0 {
			renewStop, renewState = e.startResourceLockRenewer(execCtx, keys, node.ID, cancelExec)
		}
		err = e.executeNode(execCtx, &run, &node)
		if renewState != nil {
			if rerr := renewState.errValue(); rerr != nil && (err == nil || errors.Is(err, context.Canceled)) {
				err = fmt.Errorf("engine: renew resource locks for node %s: %w", node.ID, rerr)
			}
		}
		return err
	}()
	results <- parallelNodeResult{nodeID: node.ID, err: err}
}

// executeParallelNodes runs the DAG scheduler with up to MaxConcurrentNodes
// concurrently executing nodes, enforcing resource locks. It preserves the
// serial scheduler's plan-before-agents ordering, report creation only after
// all non-report nodes are terminal, pause/stop handling and error surfacing.
func (e *Engine) executeParallelNodes(ctx context.Context, run *domain.Run, cancelRun context.CancelFunc) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	limit := e.maxConcurrentNodes()
	results := make(chan parallelNodeResult, limit)
	sem := make(chan struct{}, limit)
	active := make(map[string]bool, limit)
	groupCtx, cancelGroup := context.WithCancel(ctx)
	defer cancelGroup()

	drain := func() {
		for len(active) > 0 {
			res := <-results
			delete(active, res.nodeID)
			<-sem
		}
	}
	handleResult := func(res parallelNodeResult) error {
		if active[res.nodeID] {
			delete(active, res.nodeID)
			<-sem
		}
		if res.err == nil {
			return nil
		}
		if errors.Is(res.err, errPaused) || errors.Is(res.err, errStopped) {
			if cancelRun != nil {
				cancelRun()
			}
		}
		cancelGroup()
		drain()
		return res.err
	}
	abort := func(err error) error {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
			if cancelRun != nil {
				cancelRun()
			}
		}
		cancelGroup()
		drain()
		return err
	}

	waitInterval := parallelWaitInterval
	if cpi := e.controlPollInterval(); cpi < waitInterval {
		waitInterval = cpi
	}
	if waitInterval <= 0 {
		waitInterval = parallelWaitInterval
	}

	for {
		if err := ctx.Err(); err != nil {
			cancelGroup()
			drain()
			return err
		}
		if err := e.checkRunControl(ctx, run.ID); err != nil {
			return abort(err)
		}
		nodes, err := e.Store.ListNodesByRun(ctx, run.ID)
		if err != nil {
			return abort(fmt.Errorf("engine: list nodes: %w", err))
		}
		edges, err := e.Store.ListNodeEdgesByRun(ctx, run.ID)
		if err != nil {
			return abort(fmt.Errorf("engine: list node edges: %w", err))
		}
		if err := e.promoteReadyNodes(ctx, run.ID, nodes, edges); err != nil {
			return abort(err)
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
			if len(active) > 0 {
				select {
				case res := <-results:
					if err := handleResult(res); err != nil {
						return err
					}
				case <-ctx.Done():
					cancelGroup()
					drain()
					return ctx.Err()
				}
				continue
			}
			if err := e.executeNode(ctx, run, planNode); err != nil {
				if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
					if cancelRun != nil {
						cancelRun()
					}
					return err
				}
				return err
			}
			continue
		}

		allNonReportTerminal := true
		reportExists := false
		reportTerminal := false
		var readyReportNode *domain.Node
		for i := range nodes {
			n := &nodes[i]
			if n.Type == domain.NodeReport {
				reportExists = true
				if n.Status == domain.NodeDone || n.Status == domain.NodeSkipped || n.Status == domain.NodeCancelled {
					reportTerminal = true
				}
				if n.Status == domain.NodeReady && readyReportNode == nil {
					readyReportNode = n
				}
				continue
			}
			if !isTerminalNode(n.Status) {
				allNonReportTerminal = false
			}
		}

		if allNonReportTerminal && len(active) == 0 {
			if !reportExists {
				if err := e.createReportNode(ctx, run); err != nil {
					return abort(err)
				}
				continue
			}
			if reportTerminal {
				if err := e.finalizeCompleted(ctx, run); err != nil {
					return abort(err)
				}
				return nil
			}
			if readyReportNode != nil {
				if err := e.executeNode(ctx, run, readyReportNode); err != nil {
					if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
						if cancelRun != nil {
							cancelRun()
						}
						return err
					}
					return err
				}
				continue
			}
			if err := e.failUnschedulable(ctx, run); err != nil {
				return abort(err)
			}
			return errors.New("engine: run has no schedulable nodes")
		}

		candidates := readyParallelCandidates(nodes, edges, active)
		if len(active) == 0 && len(candidates) == 0 {
			if err := e.failUnschedulable(ctx, run); err != nil {
				return abort(err)
			}
			return errors.New("engine: run has no schedulable nodes")
		}

		blocked := false
		var fatalErr error
		for i := range candidates {
			if len(active) >= limit {
				break
			}
			if err := ctx.Err(); err != nil {
				fatalErr = err
				break
			}
			cand := candidates[i]
			keys, perr := domain.ParseNodeResources(*cand)
			if perr != nil {
				fatalErr = fmt.Errorf("engine: parse node resources for node %s: %w", cand.ID, perr)
				_ = e.failRun(ctx, run, cand.ID, fatalErr)
				break
			}
			acquired := false
			if len(keys) > 0 {
				ok, _, aerr := e.Store.AcquireResourceLocks(ctx, keys, run.ID, cand.ID, e.resourceLockTTL(), e.now())
				if aerr != nil {
					fatalErr = fmt.Errorf("engine: acquire resource locks for node %s: %w", cand.ID, aerr)
					_ = e.failRun(ctx, run, cand.ID, fatalErr)
					break
				}
				if !ok {
					blocked = true
					continue
				}
				acquired = true
			}
			select {
			case sem <- struct{}{}:
			default:
				if acquired {
					relCtx, cancelRel := detachedContext(ctx)
					_ = e.Store.ReleaseResourceLocks(relCtx, keys, cand.ID)
					cancelRel()
				}
				fatalErr = errors.New("engine: parallel scheduler semaphore out of sync")
				break
			}
			if fatalErr != nil {
				break
			}
			active[cand.ID] = true
			nodeCopy := *cand
			runCopy := *run
			keysCopy := append([]string(nil), keys...)
			go e.runParallelNode(groupCtx, runCopy, nodeCopy, keysCopy, results)
		}
		if fatalErr != nil {
			return abort(fatalErr)
		}

		if len(active) > 0 {
			timer := time.NewTimer(waitInterval)
			select {
			case res := <-results:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if err := handleResult(res); err != nil {
					return err
				}
			case <-ctx.Done():
				timer.Stop()
				cancelGroup()
				drain()
				return ctx.Err()
			case <-timer.C:
				// Re-check control and lock contention on the next loop pass.
			}
			continue
		}
		if blocked {
			timer := time.NewTimer(waitInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
				// Retry contended locks / observe pause or stop requests.
			}
			continue
		}
		// No active nodes, no dispatchable candidates and all non-report nodes
		// were not terminal: fail closed rather than spin forever.
		if err := e.failUnschedulable(ctx, run); err != nil {
			return abort(err)
		}
		return errors.New("engine: run has no schedulable nodes")
	}
}
