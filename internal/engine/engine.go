// Package engine implements the durable run engine: DAG scheduling, run
// lifecycle (pause/resume/stop), budget enforcement, approval-gated tool
// execution, queue job dispatch and supervisor chat turns.
//
// All run state lives in the store; the engine itself is stateless apart from
// its dependencies and can be recreated after a crash. Every transition is
// written to the append-only, hash-chained event log.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/datatools"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/kbtools"
	"rtresearch/internal/labservice"
	"rtresearch/internal/oast"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/queue"
	"rtresearch/internal/runtime"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

const (
	defaultHeartbeatInterval = 5 * time.Second
	defaultLeaseTTL          = 30 * time.Second
	defaultControlPoll       = 250 * time.Millisecond
)

// Sentinel errors used internally to unwind the scheduler when a run pauses
// or stops. ExecuteRun turns them into a nil return so the leased job finishes
// cleanly.
var (
	errPaused  = errors.New("engine: run paused")
	errStopped = errors.New("engine: run stopped")
)

// ErrLeaseLost is returned when a run execution lease cannot be claimed,
// renewed or is lost mid-execution.
var ErrLeaseLost = errors.New("engine: run lease lost")

// ErrRunBusy is returned when another worker already holds the run execution
// lease. It wraps ErrLeaseLost so callers can match either sentinel.
var ErrRunBusy = fmt.Errorf("%w: run is busy", ErrLeaseLost)

// ErrCVEWatchBusy is returned when a CVE watch pass for the same engagement is
// already running in this Engine process. Callers should treat it as
// duplicate work already in flight, not as a watch failure.
var ErrCVEWatchBusy = errors.New("engine: cve watch is busy")

// Limit for untrusted/audit text embedded in events and prompts.
const maxEventTextRunes = 500

// ToolRunner executes one tool call through the policy/scope/approval/sandbox
// pipeline. *toolexec.Executor implements it; tests provide fakes.
type ToolRunner interface {
	Execute(ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error)
}

var _ ToolRunner = (*toolexec.Executor)(nil)

// RouteResult is the resolved provider profile, decrypted credentials and
// model for one agent role.
type RouteResult struct {
	Profile domain.ProviderProfile
	Creds   providers.Credentials
	Model   string
}

// Router resolves which provider profile, credentials and model an agent role
// should use for a run.
type Router interface {
	Route(ctx context.Context, run domain.Run, role string) (RouteResult, error)
}

// Config holds the engine dependencies.
type Config struct {
	Store    *store.Store
	Queue    queue.Queue
	Agents   *agents.Set
	Tools    ToolRunner
	Router   Router
	Now      func() time.Time
	WorkerID string
	// Artifacts is the artifact store passed to grounded report generation.
	// Report generation only reads artifact metadata, never artifact bytes.
	Artifacts *artifacts.Store
	// InternalTools executes built-in intel/web-research tools inside the
	// control plane before any sandbox dispatch. Nil disables internal tool
	// execution (calls fail without touching the sandbox).
	InternalTools inteltools.Executor
	// KBTools executes built-in local kb_* tools inside the control plane
	// before any sandbox dispatch. Nil disables KB tool execution (calls fail
	// as a structured tool failure without touching the sandbox/network).
	KBTools kbtools.Executor
	// PayloadLookup executes the local payload_lookup internal tool over the
	// curated data image (read-only, no network/exec). Nil fails closed.
	PayloadLookup *datatools.Service
	// OAST executes the control-plane interactsh_poll internal tool. Nil
	// returns structured oast_unavailable without touching any sandbox.
	OAST *oast.Service
	// WatchIntel supplies the CVE freshness query used by ExecuteCVEWatch.
	// Production wires the shared *intel.Service; nil causes cve_watch jobs
	// to fail with a clear configuration error.
	WatchIntel WatchIntel
	// NotifyCVEWatch is an optional best-effort notification hook invoked
	// only when a watch run creates at least one new match. Hook errors are
	// recorded as warnings/events and do not fail the watch.
	NotifyCVEWatch func(ctx context.Context, engagementID string, matches []WatchMatch) error
	// Curator runs one CVE curation pass for a cve_curate job. Production
	// wires *curator.Pipeline; nil causes cve_curate jobs to fail with a clear
	// configuration error.
	Curator Curator
	// Phase3Tools is the Phase 3 service runtime cleanup hook called on run
	// terminal paths. Nil disables run-scoped lab cleanup/events.
	Phase3Tools Phase3ToolRuntime
	// LabServices is the Phase 3 lab service manager used by lab_service_*
	// queue job handlers. Nil causes those jobs to fail closed.
	LabServices *labservice.Manager
	// MaxConcurrentNodes bounds concurrently executing DAG nodes. Zero or
	// negative is treated as 1 and preserves the M3 serial scheduler; values
	// >= 2 enable resource-lock-aware parallel dispatch.
	MaxConcurrentNodes int
	// Cleanup drains run cleanup actions on terminal run paths and cleanup
	// nodes. Nil disables cleanup orchestration.
	Cleanup *CleanupOrchestrator
	// VerificationRunner executes verification nodes. Nil fails verification
	// nodes closed.
	VerificationRunner VerificationRunner
	// Runtimes maps runtime provider names (dind/qemu/cloud) to providers.
	Runtimes map[string]runtime.RuntimeProvider
	// NodeHandlers executes session/vm/experiment/report_render nodes. Missing
	// handlers fail the node closed.
	NodeHandlers map[domain.NodeType]NodeHandler
	// Caps enforces engagement caps (sessions/vms) before session/vm node
	// handler side effects. Nil fails those nodes closed.
	Caps *policy.CapTracker
	// CapTracker is a compatibility alias for Caps. New prefers Caps and falls
	// back to CapTracker when Caps is nil.
	CapTracker *policy.CapTracker
}

// Engine is the durable run engine.
type Engine struct {
	Store          *store.Store
	Queue          queue.Queue
	Agents         *agents.Set
	Tools          ToolRunner
	Router         Router
	Now            func() time.Time
	WorkerID       string
	Artifacts      *artifacts.Store
	InternalTools  inteltools.Executor
	KBTools        kbtools.Executor
	PayloadLookup  *datatools.Service
	OAST           *oast.Service
	WatchIntel     WatchIntel
	NotifyCVEWatch func(ctx context.Context, engagementID string, matches []WatchMatch) error
	Curator        Curator
	Phase3Tools    Phase3ToolRuntime
	LabServices    *labservice.Manager

	// MaxConcurrentNodes bounds concurrent ready-node execution. 0 or 1 uses
	// the serial M3 scheduler.
	MaxConcurrentNodes int
	// Cleanup drains cleanup actions on terminal run paths and cleanup nodes.
	Cleanup *CleanupOrchestrator
	// VerificationRunner executes verification nodes.
	VerificationRunner VerificationRunner
	// Runtimes maps runtime provider names to providers.
	Runtimes map[string]runtime.RuntimeProvider
	// NodeHandlers executes session/vm/experiment/report_render nodes.
	NodeHandlers map[domain.NodeType]NodeHandler
	// Caps enforces sessions/vms caps before session/vm node handler side effects.
	Caps *policy.CapTracker
	// CapTracker is a compatibility alias for Caps.
	CapTracker *policy.CapTracker

	// stateMu serializes run/node durable state transitions (checkpoints,
	// pause/stop/fail/finalize and control mutations) while parallel node
	// goroutines execute. Node execution itself runs outside this lock.
	stateMu sync.Mutex

	// HeartbeatInterval and LeaseTTL are optional overrides used by HandleJob
	// when it heartbeats a leased job and by ExecuteRun when it holds a run
	// execution lease. Zero means the 5s/30s defaults.
	HeartbeatInterval time.Duration
	LeaseTTL          time.Duration
	// ControlPollInterval controls how often a running ExecuteRun polls the
	// run row for StopRequested. Zero means the 250ms default.
	ControlPollInterval time.Duration

	// activeMu/activeRuns guard against two goroutines in the same Engine
	// executing the same run concurrently (in addition to the durable store
	// lease which guards across workers/processes).
	activeMu   sync.Mutex
	activeRuns map[string]struct{}

	// activeWatchMu/activeWatches guard against two goroutines in the same
	// Engine executing a CVE watch pass for the same engagement concurrently.
	// watchEnqueueMu serializes the fallback non-atomic enqueue check+insert
	// (the SQLite queue additionally provides an atomic transaction).
	activeWatchMu  sync.Mutex
	activeWatches  map[string]struct{}
	watchEnqueueMu sync.Mutex

	// activeCurateMu/activeCurate guard against two curator executions in the
	// same Engine process; curateEnqueueMu serializes the fallback non-atomic
	// enqueue check+insert (the SQLite queue provides an atomic transaction).
	activeCurateMu  sync.Mutex
	activeCurate    bool
	curateEnqueueMu sync.Mutex
}

// New constructs an Engine with production clock/worker defaults.
func New(cfg Config) *Engine {
	e := &Engine{
		Store:              cfg.Store,
		Queue:              cfg.Queue,
		Agents:             cfg.Agents,
		Tools:              cfg.Tools,
		Router:             cfg.Router,
		Now:                cfg.Now,
		WorkerID:           cfg.WorkerID,
		Artifacts:          cfg.Artifacts,
		InternalTools:      cfg.InternalTools,
		KBTools:            cfg.KBTools,
		PayloadLookup:      cfg.PayloadLookup,
		OAST:               cfg.OAST,
		WatchIntel:         cfg.WatchIntel,
		NotifyCVEWatch:     cfg.NotifyCVEWatch,
		Curator:            cfg.Curator,
		Phase3Tools:        cfg.Phase3Tools,
		LabServices:        cfg.LabServices,
		MaxConcurrentNodes: cfg.MaxConcurrentNodes,
		Cleanup:            cfg.Cleanup,
		VerificationRunner: cfg.VerificationRunner,
		Runtimes:           cfg.Runtimes,
		NodeHandlers:       cfg.NodeHandlers,
		Caps:               cfg.Caps,
	}
	if e.Caps == nil {
		e.Caps = cfg.CapTracker
	}
	if e.CapTracker == nil {
		e.CapTracker = e.Caps
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.WorkerID == "" {
		e.WorkerID = "worker"
	}
	return e
}

func (e *Engine) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) heartbeatInterval() time.Duration {
	if e != nil && e.HeartbeatInterval > 0 {
		return e.HeartbeatInterval
	}
	return defaultHeartbeatInterval
}

func (e *Engine) leaseTTL() time.Duration {
	if e != nil && e.LeaseTTL > 0 {
		return e.LeaseTTL
	}
	return defaultLeaseTTL
}

func (e *Engine) controlPollInterval() time.Duration {
	if e != nil && e.ControlPollInterval > 0 {
		return e.ControlPollInterval
	}
	return defaultControlPoll
}

// detachedContext returns a context that ignores parent cancellation so
// durable state transitions (stop/failure finalization, lease release) can
// still be persisted during shutdown.
func detachedContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), 10*time.Second)
}

func (e *Engine) newNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(fmt.Sprintf("engine: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(buf[:])
}

// appendEvent JSON-encodes payload (never secrets) and appends a hash-chained
// event at the current engine time.
func (e *Engine) appendEvent(ctx context.Context, runID *string, nodeID, kind, actorType, actorID string, payload any) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	payloadJSON := "{}"
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("engine: encode %s event payload: %w", kind, err)
		}
		payloadJSON = string(b)
	}
	_, err := e.Store.AppendEvent(ctx, domain.Event{
		RunID:       runID,
		Ts:          e.now(),
		Kind:        kind,
		ActorType:   actorType,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: payloadJSON,
	})
	if err != nil {
		return fmt.Errorf("engine: append %s event: %w", kind, err)
	}
	return nil
}

// saveCheckpoint persists a small durable checkpoint capturing the run phase,
// node status counts and usage totals, then updates the run's CheckpointID.
// Durable run-state mutations are serialized by stateMu for parallel workers.
func (e *Engine) saveCheckpoint(ctx context.Context, run *domain.Run, phase string, extra map[string]any) error {
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	return e.saveCheckpointLocked(ctx, run, phase, extra)
}

// saveCheckpointLocked is saveCheckpoint with the caller holding stateMu.
func (e *Engine) saveCheckpointLocked(ctx context.Context, run *domain.Run, phase string, extra map[string]any) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	checkpoints, err := e.Store.ListCheckpointsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: list checkpoints: %w", err)
	}
	nextSeq := 1
	for _, cp := range checkpoints {
		if cp.Seq >= nextSeq {
			nextSeq = cp.Seq + 1
		}
	}
	counts := map[string]int{}
	nodeTotal := 0
	if nodes, err := e.Store.ListNodesByRun(ctx, run.ID); err != nil {
		return fmt.Errorf("engine: list nodes for checkpoint: %w", err)
	} else {
		nodeTotal = len(nodes)
		for _, n := range nodes {
			counts[string(n.Status)]++
		}
	}
	usedTokens, err := e.Store.SumUsageTokensByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: sum usage for checkpoint: %w", err)
	}
	state := map[string]any{
		"phase":        phase,
		"run_id":       run.ID,
		"status":       string(run.Status),
		"node_count":   nodeTotal,
		"node_counts":  counts,
		"nodes":        counts,
		"usage_tokens": usedTokens,
		"used_tokens":  usedTokens,
		"total_tokens": usedTokens,
	}
	for k, v := range extra {
		state[k] = v
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("engine: encode checkpoint state: %w", err)
	}
	cp := domain.Checkpoint{
		ID:        uuid.NewString(),
		RunID:     run.ID,
		Seq:       nextSeq,
		StateJSON: string(stateJSON),
		CreatedAt: e.now(),
	}
	if err := e.Store.SaveCheckpoint(ctx, cp); err != nil {
		return fmt.Errorf("engine: save checkpoint: %w", err)
	}
	run.CheckpointID = cp.ID
	fresh, rerr := e.reloadRun(ctx, run)
	if rerr != nil {
		return fmt.Errorf("engine: reload run: %w", rerr)
	}
	fresh.CheckpointID = cp.ID
	if err := e.Store.UpdateRun(ctx, *fresh); err != nil {
		return fmt.Errorf("engine: update run checkpoint id: %w", err)
	}
	return nil
}

// reloadRun returns the latest stored run row so callers updating the run do
// not clobber concurrent control changes (pause/stop flags, budget updates)
// with a stale in-memory copy.
func (e *Engine) reloadRun(ctx context.Context, run *domain.Run) (*domain.Run, error) {
	if run == nil {
		return nil, errors.New("engine: run is nil")
	}
	if e == nil || e.Store == nil {
		return run, nil
	}
	fresh, err := e.Store.GetRun(ctx, run.ID)
	if errors.Is(err, store.ErrNotFound) {
		return run, nil
	}
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

// resetRunningNodes rewrites any node left in the running status to target
// (used when a run pauses/stops/crashes so stale running nodes are recovered
// from durable state).
func (e *Engine) resetRunningNodes(ctx context.Context, runID string, target domain.NodeStatus) error {
	nodes, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("engine: list nodes: %w", err)
	}
	now := e.now()
	for _, n := range nodes {
		if n.Status != domain.NodeRunning {
			continue
		}
		n.Status = target
		n.UpdatedAt = now
		if err := e.Store.UpdateNode(ctx, n); err != nil {
			return fmt.Errorf("engine: reset node %s: %w", n.ID, err)
		}
	}
	if _, err := e.Store.InterruptRunningInvocations(ctx, runID, now); err != nil {
		return fmt.Errorf("engine: interrupt running tool invocations: %w", err)
	}
	return nil
}

// defaultPolicy returns the default risk-based engagement policy used when an
// engagement has no persisted policy row.
func defaultPolicy(engagementID string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:          engagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
	}
}

func (e *Engine) loadPolicy(ctx context.Context, engagementID string) (domain.EngagementPolicy, error) {
	p, err := e.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		return defaultPolicy(engagementID), nil
	}
	if err != nil {
		return domain.EngagementPolicy{}, fmt.Errorf("engine: load engagement policy: %w", err)
	}
	return *p, nil
}

// engagementSummary is the safe engagement description embedded in prompts.
type engagementSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Client       string `json:"client"`
	ContractRef  string `json:"contract_ref"`
	AuthorizedBy string `json:"authorized_by"`
	Status       string `json:"status"`
	ValidFrom    string `json:"valid_from"`
	ValidTo      string `json:"valid_to"`
	Notes        string `json:"notes,omitempty"`
}

func summarizeEngagement(eng domain.Engagement) engagementSummary {
	from := ""
	to := ""
	if !eng.ValidFrom.IsZero() {
		from = eng.ValidFrom.UTC().Format(time.RFC3339)
	}
	if !eng.ValidTo.IsZero() {
		to = eng.ValidTo.UTC().Format(time.RFC3339)
	}
	return engagementSummary{
		ID:           eng.ID,
		Name:         eng.Name,
		Client:       eng.Client,
		ContractRef:  eng.ContractRef,
		AuthorizedBy: eng.AuthorizedBy,
		Status:       string(eng.Status),
		ValidFrom:    from,
		ValidTo:      to,
		Notes:        eng.Notes,
	}
}

func marshalEngagementSummary(eng domain.Engagement) (string, error) {
	b, err := json.Marshal(summarizeEngagement(eng))
	if err != nil {
		return "", fmt.Errorf("engine: encode engagement summary: %w", err)
	}
	return string(b), nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func isTerminalRun(status domain.RunStatus) bool {
	switch status {
	case domain.RunCompleted, domain.RunStopped, domain.RunFailed:
		return true
	}
	return false
}

func isTerminalNode(status domain.NodeStatus) bool {
	switch status {
	case domain.NodeDone, domain.NodeSkipped, domain.NodeCancelled, domain.NodeFailed:
		return true
	}
	return false
}

// guardedGateway wraps an agents.Gateway and checks run control (stop/pause)
// and token budget before every model call. This provides the "before LLM
// call" boundary without the agents package needing engine awareness.
type guardedGateway struct {
	engine *Engine
	runID  string
	base   agents.Gateway
}

func (g *guardedGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	if g == nil || g.base == nil {
		return gateway.CallResult{}, errors.New("engine: agent gateway is not configured")
	}
	if g.engine != nil && g.runID != "" {
		if err := g.engine.guardBoundary(ctx, g.runID); err != nil {
			return gateway.CallResult{}, err
		}
	}
	return g.base.Call(ctx, req)
}

// agentSet returns a shallow copy of the configured agents.Set whose gateway
// is wrapped with the run boundary guard. The copy shares Store/Now/Nonce.
func (e *Engine) agentSet(run *domain.Run) *agents.Set {
	if e.Agents == nil {
		return nil
	}
	cp := *e.Agents
	if e.Now != nil {
		cp.Now = e.Now
	}
	if e.Agents.Gateway == nil {
		return &cp
	}
	runID := ""
	if run != nil {
		runID = run.ID
	}
	cp.Gateway = &guardedGateway{engine: e, runID: runID, base: e.Agents.Gateway}
	return &cp
}

// guardBoundary checks stop/pause requests and the token budget for runID.
// It returns nil when execution may continue, or a sentinel (errStopped,
// errPaused, possibly wrapping budget context) after persisting the state
// transition. Inside a parallel node goroutine the run-level transition is
// deferred to the scheduler (after sibling cancellation/drain) and returned as
// a typed pause/stop signal instead of being applied here.
func (e *Engine) guardBoundary(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	switch run.Status {
	case domain.RunStopped:
		return errStopped
	case domain.RunCompleted:
		return fmt.Errorf("%w: run is already completed", errStopped)
	case domain.RunFailed:
		return fmt.Errorf("engine: run %s has failed", runID)
	}
	parallel := isParallelNodeContext(ctx)
	if run.StopRequested {
		if parallel {
			return errStopped
		}
		if run.Status != domain.RunStopped {
			if err := e.markStopped(ctx, run); err != nil {
				return err
			}
		}
		return errStopped
	}
	if run.PauseRequested {
		if parallel {
			return &parallelPauseSignal{reason: "pause_requested"}
		}
		if run.Status != domain.RunPaused {
			if err := e.markPaused(ctx, run, "pause_requested"); err != nil {
				return err
			}
		}
		return errPaused
	}
	if run.Status == domain.RunPaused {
		return errPaused
	}
	used, err := e.Store.SumUsageTokensByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	if run.BudgetTokens > 0 && used >= int64(run.BudgetTokens) {
		if parallel {
			return &parallelPauseSignal{budget: true, usedTokens: used}
		}
		if err := e.markBudgetExceeded(ctx, run, used); err != nil {
			return err
		}
		return fmt.Errorf("%w: budget exceeded", errPaused)
	}
	return nil
}
