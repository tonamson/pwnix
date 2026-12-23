package impactplanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"pwnix/internal/approval"
	"pwnix/internal/campaign"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Autonomous Impact Maximization Task A4: bounded planner loop, durable
// iteration ledger and anti-loop guards.
//
// The planner is advisory and side-effect free at the planning boundary: it
// only selects planner-selectable actions from the A3 Action Registry, never
// creates goals/subgoals, never verifies findings/chains/proofs, never approves
// its own actions and never accepts model-supplied approval arguments. All
// durable planner state is derived from existing events (kind
// impact_planner_iteration) plus existing run checkpoints; no new schema or
// migration is introduced.

const (
	// EventKindImpactPlannerIteration is the existing events kind used for the
	// durable iteration ledger (iteration, pause, llm_call/llm_reject and stop
	// records all share this kind and carry record_type in the payload).
	EventKindImpactPlannerIteration = "impact_planner_iteration"
	// LedgerSchemaVersion is the strict schema version of ledger payloads.
	LedgerSchemaVersion = "impact-planner-iteration-v1"

	planSourceDeterministic = "deterministic"
	planSourceLLM           = "llm"

	// StopReasonBudgetExhausted pauses the campaign when any aggregate planner
	// or engagement cap/budget is exhausted.
	StopReasonBudgetExhausted = "campaign_budget_exhausted"
	// StopReasonStalled stops the campaign when no-progress/cycle/repeated
	// action/utility pruning leaves no safe action.
	StopReasonStalled = "campaign_stalled"
	// StopReasonStopped is the default operator stop/kill reason.
	StopReasonStopped = "campaign_stopped"
	// StopReasonApprovalWait is a non-terminal pause waiting for operator
	// approval via U1.
	StopReasonApprovalWait = "approval_wait"
	// StopReasonGoalsComplete stops when every requested goal has verified
	// proof-backed impact.
	StopReasonGoalsComplete = "goals_complete"
	// StopReasonNoAvailableActions stops when the policy-filtered registry has
	// no planner-selectable actions.
	StopReasonNoAvailableActions = "no_available_actions"

	maxPlanSteps        = 8
	maxPlanTextBytes    = 1024
	maxParamKeyBytes    = 128
	maxParamValueBytes  = 512
	maxEvidenceRefBytes = 512
)

var (
	// ErrPlannerNotConfigured rejects missing required planner dependencies.
	ErrPlannerNotConfigured = errors.New("impactplanner: planner is not configured")
	// ErrInvalidPlannerConfig rejects invalid/negative planner config values.
	ErrInvalidPlannerConfig = errors.New("impactplanner: invalid planner config")
	// ErrInvalidRunRequest rejects malformed RunGoal requests.
	ErrInvalidRunRequest = errors.New("impactplanner: invalid run request")
	// ErrGoalNotConfirmed rejects goals outside the operator-confirmed fixed
	// set (new goals, subgoals, unknown goals).
	ErrGoalNotConfirmed = errors.New("impactplanner: goal is not operator-confirmed")
	// ErrGoalSetChanged rejects resuming a campaign with a different goal set.
	ErrGoalSetChanged = errors.New("impactplanner: campaign goal set cannot change")
	// ErrRunMismatch rejects a run/node that does not belong to the request.
	ErrRunMismatch = errors.New("impactplanner: run or node does not match request")
	// ErrCrossEngagement rejects cross-engagement IDs or rows.
	ErrCrossEngagement = errors.New("impactplanner: cross-engagement data rejected")
	// ErrApprovalInvalid rejects missing/pending-denied/expired/consumed or
	// mismatched approvals before side effects.
	ErrApprovalInvalid = errors.New("impactplanner: approval invalid")
	// ErrPlanRejected rejects malformed/ungrounded/policy-denied plans before
	// side effects.
	ErrPlanRejected = errors.New("impactplanner: plan rejected")
	// ErrPlanContainsSecret rejects plan text/params containing secrets.
	ErrPlanContainsSecret = errors.New("impactplanner: plan contains secret material")
	// ErrRepeatedAction rejects an unchanged-state repeated action beyond one
	// retry or a cycle-forming transition.
	ErrRepeatedAction = errors.New("impactplanner: repeated or cycle-forming action rejected")
	// ErrCleanupPending refuses completion while cleanup is pending/failed.
	ErrCleanupPending = errors.New("impactplanner: cleanup attestation incomplete")
	// ErrCampaignStalled reports anti-loop stall termination.
	ErrCampaignStalled = errors.New("impactplanner: campaign stalled")
	// ErrBudgetExhausted reports aggregate budget/cap exhaustion.
	ErrBudgetExhausted = errors.New("impactplanner: campaign budget exhausted")
	// ErrLedgerCorrupt rejects malformed/foreign/inconsistent ledger events.
	ErrLedgerCorrupt = errors.New("impactplanner: iteration ledger is corrupt")
	// ErrStopRequested reports an explicit stop/kill request.
	ErrStopRequested = errors.New("impactplanner: stop requested")
	// ErrCampaignBusy rejects a concurrent start/resume for a campaign/run that
	// is already executing in this process before any ledger/action side effect.
	ErrCampaignBusy = errors.New("impactplanner: campaign is already running")
)

// PlanStep is one candidate action step proposed by the deterministic or
// advisory LLM planner. Params contain no secrets/raw evidence and approval
// arguments are rejected at validation time.
type PlanStep struct {
	ID               string            `json:"id"`
	ActionID         string            `json:"action_id"`
	Params           map[string]string `json:"params,omitempty"`
	ExpectedEffects  []string          `json:"expected_effects,omitempty"`
	Rationale        string            `json:"rationale,omitempty"`
	CitedNodeIDs     []string          `json:"cited_node_ids,omitempty"`
	CitedEvidenceIDs []string          `json:"cited_evidence_ids,omitempty"`
}

// Plan is a bounded, grounded action plan for one operator-confirmed goal.
// Source is deterministic or llm; Hash is the canonical sha256 plan digest.
type Plan struct {
	Goal   string     `json:"goal"`
	Steps  []PlanStep `json:"steps"`
	Hash   string     `json:"hash,omitempty"`
	Source string     `json:"source,omitempty"`
}

// Iteration is one durable iteration ledger row derived from events. It stores
// only IDs, hashes, fixed reason codes and budget counters; raw evidence,
// secrets, prompts and tool content are never present.
type Iteration struct {
	ID              string    `json:"id"`
	CampaignID      string    `json:"campaign_id"`
	Goal            string    `json:"goal"`
	StateHashBefore string    `json:"state_hash_before"`
	StateHashAfter  string    `json:"state_hash_after"`
	PlanHash        string    `json:"plan_hash"`
	ActionID        string    `json:"action_id"`
	ResultHash      string    `json:"result_hash"`
	ProgressDelta   string    `json:"progress_delta"`
	BudgetAfterJSON string    `json:"budget_after_json"`
	StopReason      string    `json:"stop_reason"`
	EvidenceRefs    []string  `json:"evidence_refs"`
	CreatedAt       time.Time `json:"created_at"`
}

// PlannerConfig bounds one campaign aggregate across all goals. Zero values
// select conservative finite defaults; negative values fail closed.
type PlannerConfig struct {
	MaxIterations           int     `json:"max_iterations"`
	MaxActions              int     `json:"max_actions"`
	MaxNoProgress           int     `json:"max_no_progress"`
	MaxLLMCallsPerIteration int     `json:"max_llm_calls_per_iteration"`
	MaxLLMCallsPerGoal      int     `json:"max_llm_calls_per_goal"`
	MaxLLMCallsPerCampaign  int     `json:"max_llm_calls_per_campaign"`
	MaxWallClockSeconds     int64   `json:"max_wall_clock_seconds"`
	MaxTokens               int64   `json:"max_tokens"`
	UtilityThreshold        float64 `json:"utility_threshold"`
}

// RunGoalRequest starts or resumes one bounded planner campaign on a run. Goals
// must be a subset of the operator-confirmed goal set.
type RunGoalRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Goals        []string
	ApprovalID   string
	// ApprovalHash is the operator-presented canonical approval digest for
	// bound U1 action approvals. Legacy direct callers may leave it empty when
	// supplying an unbound approval fixture; the API always sets both.
	ApprovalHash string
}

// RunSummary is the durable outcome/handoff view for one planner campaign.
type RunSummary struct {
	CampaignID              string
	Iterations              int
	VerifiedImpact          float64
	VerifiedImpactRefs      []string
	VerifiedChains          []string
	CandidateChains         []string
	CandidateImpact         float64
	StopReason              string
	CleanupAttestationRef   string
	PendingApprovalID       string
	PendingApprovalHash     string
	PendingApprovalKind     string
	PendingApprovalActionID string
	RequiredApprovalClass   string
}

// CleanupAttestation is the planner-facing cleanup outcome returned by an
// adapter over the existing cleanup orchestrator.
type CleanupAttestation struct {
	AttestationRef string
	Complete       bool
	Pending        int
}

// CleanupRunner invokes the existing cleanup orchestrator (wired in engine)
// for a run. It must be idempotent and safe to call after cancellation.
type CleanupRunner interface {
	RunCleanup(ctx context.Context, engagementID, runID string) (CleanupAttestation, error)
}

// ActionRequest is the server-held request passed to the action executor. The
// executor adapter reuses the existing tool protocol/approval bridge; approval
// IDs/hashes are populated from server-side validation, never plan params.
type ActionRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	CampaignID   string
	Goal         string
	ActionID     string
	StepID       string
	PlanHash     string
	StateHash    string
	Params       map[string]string
	ApprovalID   string
	ApprovalHash string
	ApprovalKind string
}

// ActionResult is the redacted execution outcome. Only hashes/refs are
// returned; raw tool output/evidence never crosses the planner boundary.
type ActionResult struct {
	ResultHash   string
	EvidenceRefs []string
	TokensUsed   int64
	Status       string
}

// ActionExecutor executes one planner-selected action. Implementations must
// apply existing policy/approval/tool protocol gates and must never let the
// planner mark findings verified.
type ActionExecutor interface {
	Execute(ctx context.Context, req ActionRequest) (ActionResult, error)
}

// LLMRequest is the bounded advisory prompt request. SystemPrompt is fixed and
// never contains untrusted/model/target text; UserPrompt wraps all untrusted
// context in per-run nonce delimiters.
type LLMRequest struct {
	EngagementID     string
	CampaignID       string
	RunID            string
	NodeID           string
	Goal             string
	StateHash        string
	Nonce            string
	SystemPrompt     string
	UserPrompt       string
	AllowedActionIDs []string
	CitedNodeIDs     []string
	CitedEvidenceIDs []string
	MaxTokens        int64
}

// LLMResponse is raw advisory model output plus token accounting. Content is
// parsed with a strict schema and validated fail-closed.
type LLMResponse struct {
	Content    string
	TokensUsed int64
}

// LLMClient is the bounded advisory planner model boundary. Implementations
// must honor context cancellation/deadlines and never perform side effects.
type LLMClient interface {
	Complete(ctx context.Context, req LLMRequest) (LLMResponse, error)
}

// PlannerDeps are the planner's injected dependencies. Store, Registry,
// Evidence, Executor and Cleanup are required; Coverage/Approvals/Caps are
// derived from Store when nil. LLM is optional (deterministic fallback).
type PlannerDeps struct {
	Store         *store.Store
	Registry      *Registry
	Evidence      *evidence.Service
	Coverage      *campaign.CoverageService
	Approvals     *approval.Service
	Caps          *policy.CapTracker
	Cleanup       CleanupRunner
	Executor      ActionExecutor
	ChainAnalysis ChainAnalysisRunner
	LLM           LLMClient
	Now           func() time.Time
	Config        PlannerConfig
	InternalTools InternalToolProvider
}

type activeCampaign struct {
	cancel context.CancelFunc
	done   chan struct{}

	mu         sync.Mutex
	stopReason string
	summary    RunSummary
	err        error
}

func (a *activeCampaign) requestStop(reason string) {
	a.mu.Lock()
	if a.stopReason == "" {
		a.stopReason = reason
	}
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (a *activeCampaign) reason() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stopReason
}

func (a *activeCampaign) result() (RunSummary, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.summary, a.err
}

// plannerRuntime is the process-wide coordination state shared by a Planner
// and all clones returned from WithConfig.
type plannerRuntime struct {
	mu            sync.Mutex
	campaignLocks map[string]*sync.Mutex
	active        map[string]*activeCampaign
	claims        map[string]bool
}

func newPlannerRuntime() *plannerRuntime {
	return &plannerRuntime{
		campaignLocks: map[string]*sync.Mutex{},
		active:        map[string]*activeCampaign{},
		claims:        map[string]bool{},
	}
}

// Planner is the bounded planner loop and durable ledger coordinator. It is
// safe for concurrent use across campaigns; a single campaign is serialized by
// a per-campaign lock and claim, and can be canceled by Stop from another
// goroutine or WithConfig clone.
type Planner struct {
	store         *store.Store
	registry      *Registry
	evidence      *evidence.Service
	coverage      *campaign.CoverageService
	approvals     *approval.Service
	caps          *policy.CapTracker
	cleanup       CleanupRunner
	executor      ActionExecutor
	chainAnalysis ChainAnalysisRunner
	llm           LLMClient
	now           func() time.Time
	cfg           PlannerConfig
	redactor      *vault.Redactor

	// runtime is shared by clones returned from WithConfig so per-campaign
	// locks, active-campaign cancellation and start claims are process-wide
	// across API requests and planner splits.
	runtime  *plannerRuntime
	appendMu sync.Mutex
}

// NewPlanner validates dependencies/config and constructs a Planner.
func NewPlanner(deps PlannerDeps) (*Planner, error) {
	if deps.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrPlannerNotConfigured)
	}
	if deps.Evidence == nil || deps.Evidence.Store == nil || deps.Evidence.Store != deps.Store {
		return nil, fmt.Errorf("%w: evidence service bound to the same store is required", ErrPlannerNotConfigured)
	}
	redactor := deps.Evidence.Redactor
	if redactor == nil && deps.Evidence.Registry != nil {
		redactor = deps.Evidence.Registry.BaseRedactor
	}
	if redactor == nil {
		return nil, fmt.Errorf("%w: evidence operator redactor is required", ErrPlannerNotConfigured)
	}
	if deps.Executor == nil {
		return nil, fmt.Errorf("%w: action executor is required", ErrPlannerNotConfigured)
	}
	if deps.Cleanup == nil {
		return nil, fmt.Errorf("%w: cleanup runner is required", ErrPlannerNotConfigured)
	}
	now := deps.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	cfg, err := normalizePlannerConfig(deps.Config)
	if err != nil {
		return nil, err
	}
	registry := deps.Registry
	if registry == nil {
		registry, err = NewRegistry(RegistryDeps{Store: deps.Store, Now: now, InternalTools: deps.InternalTools})
		if err != nil {
			return nil, err
		}
	}
	coverage := deps.Coverage
	if coverage == nil {
		coverage = campaign.NewCoverageService(deps.Store, redactor)
		coverage.Now = now
	}
	approvals := deps.Approvals
	if approvals == nil {
		approvals = &approval.Service{Store: deps.Store, Now: now}
	}
	caps := deps.Caps
	if caps == nil {
		caps = &policy.CapTracker{Store: deps.Store, Now: now}
	}
	return &Planner{
		store: deps.Store, registry: registry, evidence: deps.Evidence,
		coverage: coverage, approvals: approvals, caps: caps,
		cleanup: deps.Cleanup, executor: deps.Executor, chainAnalysis: deps.ChainAnalysis,
		llm: deps.LLM, now: now, cfg: cfg, redactor: redactor,
		runtime: newPlannerRuntime(),
	}, nil
}

func (p *Planner) nowUTC() time.Time {
	if p != nil && p.now != nil {
		return p.now().UTC()
	}
	return time.Now().UTC()
}

func (p *Planner) planRuntime() *plannerRuntime {
	if p == nil {
		return nil
	}
	if p.runtime == nil {
		p.runtime = newPlannerRuntime()
	}
	return p.runtime
}

func (p *Planner) campaignLock(campaignID string) *sync.Mutex {
	rt := p.planRuntime()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	lock := rt.campaignLocks[campaignID]
	if lock == nil {
		lock = &sync.Mutex{}
		rt.campaignLocks[campaignID] = lock
	}
	return lock
}

func (p *Planner) claimCampaign(campaignID string) bool {
	rt := p.planRuntime()
	if rt == nil {
		return false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.claims[campaignID] {
		return false
	}
	rt.claims[campaignID] = true
	return true
}

func (p *Planner) releaseCampaignClaim(campaignID string) {
	rt := p.planRuntime()
	if rt == nil {
		return
	}
	rt.mu.Lock()
	delete(rt.claims, campaignID)
	rt.mu.Unlock()
}

func (p *Planner) setActiveCampaign(campaignID string, active *activeCampaign) {
	rt := p.planRuntime()
	if rt == nil {
		return
	}
	rt.mu.Lock()
	rt.active[campaignID] = active
	rt.mu.Unlock()
}

func (p *Planner) clearActiveCampaign(campaignID string, active *activeCampaign) {
	rt := p.planRuntime()
	if rt == nil {
		return
	}
	rt.mu.Lock()
	if rt.active[campaignID] == active {
		delete(rt.active, campaignID)
	}
	rt.mu.Unlock()
}

func (p *Planner) activeCampaign(campaignID string) *activeCampaign {
	rt := p.planRuntime()
	if rt == nil {
		return nil
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.active[campaignID]
}

type stateSnapshot struct {
	StateHash     string
	Graph         chaingraph.GraphView
	Score         campaign.ImpactScore
	ChainProgress ChainProgress
	Available     []ActionEntry
	LocalEvidence map[string]bool
	LocalNodes    map[string]bool
	GoalNodes     map[string]string
	Gaps          map[string]bool
}

func (p *Planner) buildSnapshot(ctx context.Context, engagementID string) (*stateSnapshot, error) {
	graph, err := chaingraph.BuildImpactGraph(ctx, chaingraph.GraphDeps{
		Store: p.store, Evidence: p.evidence, Now: p.nowUTC,
	}, engagementID)
	if err != nil {
		if errors.Is(err, chaingraph.ErrCrossEngagement) {
			return nil, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return nil, fmt.Errorf("impactplanner: build impact graph: %w", err)
	}
	score, err := p.coverage.ComputeImpactScore(ctx, engagementID, campaign.ImpactValueModel{})
	if err != nil {
		if errors.Is(err, campaign.ErrImpactScoreCrossEngagement) {
			return nil, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return nil, fmt.Errorf("impactplanner: compute impact score: %w", err)
	}
	progress := chainProgressFromScore(score)
	stateHash, err := chaingraph.CanonicalStateHash(chaingraph.StateHashInput{
		EngagementID: engagementID, Nodes: graph.Nodes, Edges: graph.Edges,
		VerifiedImpactRefs: progress.VerifiedImpactRefs,
	})
	if err != nil {
		if errors.Is(err, chaingraph.ErrCrossEngagement) {
			return nil, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return nil, fmt.Errorf("impactplanner: canonical state hash: %w", err)
	}
	available, err := p.registry.ListForEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, ErrActionOutOfScope) {
			return nil, err
		}
		return nil, fmt.Errorf("impactplanner: list available actions: %w", err)
	}

	localEvidence := map[string]bool{}
	evs, err := p.store.ListEvidenceByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("impactplanner: list evidence: %w", err)
	}
	for _, ev := range evs {
		if ev.EngagementID != engagementID {
			return nil, fmt.Errorf("%w: evidence engagement mismatch", ErrCrossEngagement)
		}
		if validSafeID(p.redactor, ev.ID) {
			localEvidence[ev.ID] = true
		}
	}
	caps, err := p.store.ListEvidenceCaptures(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("impactplanner: list evidence captures: %w", err)
	}
	for _, c := range caps {
		if c.EngagementID != engagementID {
			return nil, fmt.Errorf("%w: capture engagement mismatch", ErrCrossEngagement)
		}
		if validSafeID(p.redactor, c.ID) {
			localEvidence[c.ID] = true
		}
	}
	targetEv, err := p.store.ListTargetEvidence(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("impactplanner: list target evidence: %w", err)
	}
	for _, ev := range targetEv {
		if ev.EngagementID != engagementID {
			return nil, fmt.Errorf("%w: target evidence engagement mismatch", ErrCrossEngagement)
		}
		if validSafeID(p.redactor, ev.ID) {
			localEvidence[ev.ID] = true
		}
	}

	localNodes := map[string]bool{}
	goalNodes := map[string]string{}
	for _, node := range graph.Nodes {
		localNodes[node.ID] = true
		if node.RefID != "" {
			localNodes[node.RefID] = true
		}
		if node.Kind == chaingraph.NodeKindImpactGoal {
			goalNodes[node.RefID] = node.ID
			goalNodes[node.ID] = node.ID
		}
	}
	gaps := map[string]bool{}
	for _, gap := range score.Missing {
		gaps[gap.Goal] = true
	}
	return &stateSnapshot{
		StateHash: stateHash, Graph: graph, Score: score, ChainProgress: progress,
		Available: available, LocalEvidence: localEvidence, LocalNodes: localNodes,
		GoalNodes: goalNodes, Gaps: gaps,
	}, nil
}

func (p *Planner) confirmedGoals(ctx context.Context, engagementID string) (map[string]bool, []string, error) {
	// Reuse the canonical A2 scoring read-model goal set so withdrawn coverage
	// goals (brief withdrawn_item_ids/withdrawn_keys) and trusted platform-goal
	// rules are applied identically to impact scoring.
	score, err := p.coverage.ComputeImpactScore(ctx, engagementID, campaign.ImpactValueModel{})
	if err != nil {
		if errors.Is(err, campaign.ErrImpactScoreCrossEngagement) || errors.Is(err, chaingraph.ErrCrossEngagement) {
			return nil, nil, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: engagement not found", ErrInvalidRunRequest)
		}
		return nil, nil, fmt.Errorf("impactplanner: derive operator-confirmed goals: %w", err)
	}
	confirmed := map[string]bool{}
	for _, goal := range score.Goals {
		goal = strings.TrimSpace(goal)
		if goal == "" {
			continue
		}
		if !campaign.ValidImpactGoal(goal) && !domain.ImpactGoalV4(goal).Valid() {
			return nil, nil, fmt.Errorf("%w: unknown confirmed goal", ErrGoalNotConfirmed)
		}
		confirmed[goal] = true
	}
	if len(confirmed) == 0 {
		return nil, nil, fmt.Errorf("%w: no operator-confirmed impact goals", ErrGoalNotConfirmed)
	}
	list := make([]string, 0, len(confirmed))
	for goal := range confirmed {
		list = append(list, goal)
	}
	sort.Strings(list)
	return confirmed, list, nil
}

func normalizeRequestedGoals(requested []string, confirmed map[string]bool, confirmedList []string) ([]string, error) {
	if len(requested) == 0 {
		return append([]string(nil), confirmedList...), nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		goal := strings.TrimSpace(raw)
		if goal == "" || goal != raw {
			return nil, fmt.Errorf("%w: invalid goal id", ErrGoalNotConfirmed)
		}
		if !confirmed[goal] {
			return nil, fmt.Errorf("%w: %s", ErrGoalNotConfirmed, goal)
		}
		if !seen[goal] {
			seen[goal] = true
			out = append(out, goal)
		}
	}
	sort.Strings(out)
	return out, nil
}

func sameStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validSafeID(red *vault.Redactor, value string) bool {
	if value == "" || len(value) > maxEvidenceRefBytes || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	if red != nil && red.RedactString(value) != value {
		return false
	}
	return true
}

func validSafeHash(red *vault.Redactor, value string) bool {
	if !validSafeID(red, value) {
		return false
	}
	raw := strings.TrimPrefix(value, "sha256:")
	if len(raw) != 64 {
		return false
	}
	for _, r := range raw {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func sha256Ref(domain string, parts ...string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	for _, part := range parts {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func canonicalJSON(v any) ([]byte, error) {
	return policy.CanonicalApprovalJSON(v)
}

func planParamsHash(params map[string]string) string {
	if len(params) == 0 {
		return sha256Ref("rt-impact-params-v1")
	}
	raw, err := canonicalJSON(params)
	if err != nil {
		return sha256Ref("rt-impact-params-v1")
	}
	return sha256Ref("rt-impact-params-v1", string(raw))
}

func actionTargetFor(entry ActionEntry, params map[string]string) string {
	if target := strings.TrimSpace(params["target"]); target != "" {
		return target
	}
	refs := make([]string, 0, len(entry.Effects))
	for _, eff := range entry.Effects {
		if ref := strings.TrimSpace(eff.TargetRef); ref != "" {
			refs = append(refs, ref)
		}
	}
	return strings.Join(normalizeStringSetSorted(refs), ",")
}

type actionPolicyContextDoc struct {
	Source            string   `json:"source,omitempty"`
	ToolName          string   `json:"tool_name,omitempty"`
	ActionClass       string   `json:"action_class,omitempty"`
	Risk              string   `json:"risk,omitempty"`
	ApprovalClass     string   `json:"approval_class,omitempty"`
	RequiresApproval  bool     `json:"requires_approval"`
	ApprovalKind      string   `json:"approval_kind,omitempty"`
	LabOnly           bool     `json:"lab_only"`
	NetworkMode       string   `json:"network_mode,omitempty"`
	Caps              []string `json:"caps,omitempty"`
	PlannerSelectable bool     `json:"planner_selectable"`
	OperatorOnly      bool     `json:"operator_only"`
}

func actionPolicyContext(entry ActionEntry) string {
	doc := actionPolicyContextDoc{
		Source: entry.Source, ToolName: entry.ToolName, ActionClass: entry.ActionClass,
		Risk: entry.Risk, ApprovalClass: entry.ApprovalClass,
		RequiresApproval: entry.RequiresApproval, ApprovalKind: entry.ApprovalKind,
		LabOnly: entry.LabOnly, NetworkMode: entry.NetworkMode,
		Caps:              normalizeStringSetSorted(entry.Caps),
		PlannerSelectable: entry.PlannerSelectable, OperatorOnly: entry.OperatorOnly,
	}
	raw, err := canonicalJSON(doc)
	if err != nil {
		return entry.ID
	}
	return string(raw)
}

// actionKeyFor computes the canonical state-hash dedupe key over the §5 tuple
// (action, canonical args, target, state hash, policy/approval context).
func actionKeyFor(stateHash string, entry ActionEntry, params map[string]string) string {
	return sha256Ref("rt-impact-action-v2",
		stateHash, entry.ID, entry.ToolName,
		actionTargetFor(entry, params), planParamsHash(params), actionPolicyContext(entry))
}

func computePlanHash(plan Plan) (string, error) {
	clone := plan
	clone.Hash = ""
	raw, err := canonicalJSON(clone)
	if err != nil {
		return "", err
	}
	return sha256Ref("rt-impact-plan-v1", string(raw)), nil
}

func formatProgressDelta(delta float64) string {
	if math.IsNaN(delta) || math.IsInf(delta, 0) || delta == 0 {
		return "0"
	}
	return strconv.FormatFloat(delta, 'f', -1, 64)
}

func actionUtility(entry ActionEntry) float64 {
	gain := 0.5 + 0.5*float64(len(entry.Effects))
	riskCost := 0.1
	switch strings.ToLower(strings.TrimSpace(entry.Risk)) {
	case "medium":
		riskCost = 0.2
	case "high":
		riskCost = 0.5
	case "critical":
		riskCost = 1.0
	}
	approvalCost := 0.0
	if entry.RequiresApproval {
		approvalCost = 0.1
	}
	capCost := 0.01 * float64(len(entry.Caps))
	return gain - riskCost - approvalCost - capCost
}

func normalizePlanParams(red *vault.Redactor, params map[string]string) (map[string]string, error) {
	if len(params) == 0 {
		return map[string]string{}, nil
	}
	out := make(map[string]string, len(params))
	for rawKey, rawValue := range params {
		key := strings.TrimSpace(rawKey)
		if key == "" || key != rawKey || len(key) > maxParamKeyBytes || !utf8.ValidString(key) {
			return nil, fmt.Errorf("%w: invalid parameter key", ErrPlanRejected)
		}
		if forbiddenPlanParamKey(key) {
			return nil, fmt.Errorf("%w: model/plan approval arguments are not accepted", ErrPlanRejected)
		}
		value := strings.TrimSpace(rawValue)
		if len(value) > maxParamValueBytes || !utf8.ValidString(value) {
			return nil, fmt.Errorf("%w: invalid parameter value", ErrPlanRejected)
		}
		for _, r := range value {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("%w: control character in parameter value", ErrPlanRejected)
			}
		}
		if red != nil && (red.RedactString(key) != key || red.RedactString(value) != value) {
			return nil, fmt.Errorf("%w: parameter contains secret material", ErrPlanContainsSecret)
		}
		out[key] = value
	}
	return out, nil
}

func forbiddenPlanParamKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "approval_id", "approval_hash", "approval_grant", "approval_kind",
		"operator_only", "self_approve", "self_approval", "approved_by",
		"verify", "verified", "mark_verified", "force_verify":
		return true
	}
	return false
}

func validatePlanText(red *vault.Redactor, field, value string, max int, nonce string) error {
	if len(value) > max || !utf8.ValidString(value) {
		return fmt.Errorf("%w: invalid %s", ErrPlanRejected, field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: control character in %s", ErrPlanRejected, field)
		}
	}
	if red != nil && red.RedactString(value) != value {
		return fmt.Errorf("%w: %s contains secret material", ErrPlanContainsSecret, field)
	}
	if nonce != "" && strings.Contains(value, nonce) {
		return fmt.Errorf("%w: %s contains nonce delimiter", ErrPlanRejected, field)
	}
	if strings.Contains(value, "<<<") || strings.Contains(value, ">>>") {
		return fmt.Errorf("%w: %s contains reserved delimiter", ErrPlanRejected, field)
	}
	return nil
}

func normalizeStringSetSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		value := strings.TrimSpace(raw)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func (p *Planner) validatePlan(ctx context.Context, engagementID, selectedGoal string, plan *Plan, snap *stateSnapshot, allowed map[string]bool, nonce string) error {
	if plan == nil {
		return fmt.Errorf("%w: nil plan", ErrPlanRejected)
	}
	if plan.Goal != selectedGoal || !allowed[plan.Goal] {
		return fmt.Errorf("%w: plan goal is not the selected operator-confirmed goal", ErrGoalNotConfirmed)
	}
	if plan.Source != planSourceDeterministic && plan.Source != planSourceLLM {
		return fmt.Errorf("%w: invalid plan source", ErrPlanRejected)
	}
	if len(plan.Steps) == 0 || len(plan.Steps) > maxPlanSteps {
		return fmt.Errorf("%w: plan must have 1..%d steps", ErrPlanRejected, maxPlanSteps)
	}
	seenStepIDs := map[string]bool{}
	for i := range plan.Steps {
		step := &plan.Steps[i]
		if step.ID == "" || strings.TrimSpace(step.ID) != step.ID || len(step.ID) > 128 || !validSafeID(p.redactor, step.ID) {
			return fmt.Errorf("%w: invalid step id", ErrPlanRejected)
		}
		if seenStepIDs[step.ID] {
			return fmt.Errorf("%w: duplicate step id", ErrPlanRejected)
		}
		seenStepIDs[step.ID] = true
		if step.ActionID == "" || strings.TrimSpace(step.ActionID) != step.ActionID {
			return fmt.Errorf("%w: action id is required", ErrPlanRejected)
		}
		params, err := normalizePlanParams(p.redactor, step.Params)
		if err != nil {
			return err
		}
		step.Params = params
		if err := validatePlanText(p.redactor, "rationale", step.Rationale, maxPlanTextBytes, nonce); err != nil {
			return err
		}
		for _, effect := range step.ExpectedEffects {
			if err := validatePlanText(p.redactor, "expected effect", effect, 128, nonce); err != nil {
				return err
			}
		}
		step.ExpectedEffects = normalizeStringSetSorted(step.ExpectedEffects)
		step.CitedNodeIDs = normalizeStringSetSorted(step.CitedNodeIDs)
		step.CitedEvidenceIDs = normalizeStringSetSorted(step.CitedEvidenceIDs)
		for _, id := range step.CitedNodeIDs {
			if !validSafeID(p.redactor, id) {
				return fmt.Errorf("%w: invalid cited node id", ErrPlanRejected)
			}
			if !snap.LocalNodes[id] {
				foreign, err := p.isForeignID(ctx, engagementID, id, false)
				if err != nil {
					return err
				}
				if foreign {
					return fmt.Errorf("%w: cited node id belongs to another engagement", ErrCrossEngagement)
				}
				return fmt.Errorf("%w: cited node id does not exist in engagement graph", ErrPlanRejected)
			}
		}
		for _, id := range step.CitedEvidenceIDs {
			if !validSafeID(p.redactor, id) {
				return fmt.Errorf("%w: invalid cited evidence id", ErrPlanRejected)
			}
			if !snap.LocalEvidence[id] {
				foreign, err := p.isForeignID(ctx, engagementID, id, true)
				if err != nil {
					return err
				}
				if foreign {
					return fmt.Errorf("%w: cited evidence id belongs to another engagement", ErrCrossEngagement)
				}
				return fmt.Errorf("%w: cited evidence id does not exist in engagement evidence scope", ErrPlanRejected)
			}
		}
		if plan.Source == planSourceLLM && len(step.CitedNodeIDs) == 0 && len(step.CitedEvidenceIDs) == 0 {
			return fmt.Errorf("%w: LLM step must cite an existing graph node or evidence id", ErrPlanRejected)
		}
		entry, err := p.registry.Get(ctx, engagementID, step.ActionID)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrPlanRejected, err)
		}
		if entry.OperatorOnly {
			return fmt.Errorf("%w: %w: %s", ErrPlanRejected, ErrActionOperatorOnly, step.ActionID)
		}
		if !entry.PlannerSelectable {
			return fmt.Errorf("%w: %w: %s", ErrPlanRejected, ErrActionNotPlannerSelectable, step.ActionID)
		}
		if entry.ID == "chain_analysis" || entry.ActionClass == "chain_analysis" {
			if err := validateChainAnalysisParams(step.Params); err != nil {
				return err
			}
		}
	}
	hash, err := computePlanHash(*plan)
	if err != nil {
		return fmt.Errorf("impactplanner: hash plan: %w", err)
	}
	plan.Hash = hash
	return nil
}

func validateChainAnalysisParams(params map[string]string) error {
	for key := range params {
		switch key {
		case "max_depth", "max_members", "max_candidates":
		default:
			return fmt.Errorf("%w: chain_analysis parameter is not allowed", ErrPlanRejected)
		}
	}
	parseBounded := func(key string, min, max int) error {
		raw, ok := params[key]
		if !ok {
			return nil
		}
		value, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || value < min || value > max {
			return fmt.Errorf("%w: %s must be between %d and %d", ErrPlanRejected, key, min, max)
		}
		return nil
	}
	if err := parseBounded("max_depth", chaingraph.MinDepth, chaingraph.MaxDepthLimit); err != nil {
		return err
	}
	if err := parseBounded("max_members", chaingraph.MinMembers, chaingraph.MaxMembersLimit); err != nil {
		return err
	}
	if err := parseBounded("max_candidates", chaingraph.MinCandidates, chaingraph.MaxCandidatesCap); err != nil {
		return err
	}
	return nil
}

// isForeignID checks whether id belongs to another engagement. It is only
// called for IDs absent from the local engagement snapshot, so normal planning
// stays engagement-scoped and bounded.
func (p *Planner) isForeignID(ctx context.Context, engagementID, id string, evidenceOnly bool) (bool, error) {
	engagements, err := p.store.ListEngagements(ctx)
	if err != nil {
		return false, fmt.Errorf("impactplanner: list engagements: %w", err)
	}
	ref := id
	for _, prefix := range []string{
		"finding:", "chain:", "asset:", "asset:source:", "host:", "identity:",
		"credential:", "credential:cloud:", "credential:wallet:", "session:",
		"service:", "route:", "segment:", "impact_goal:", "crypto_asset:",
		"data_store:", "cloud_resource:",
	} {
		if strings.HasPrefix(ref, prefix) {
			ref = strings.TrimPrefix(ref, prefix)
			break
		}
	}
	for _, eng := range engagements {
		if eng.ID == engagementID {
			continue
		}
		evs, err := p.store.ListEvidenceByEngagement(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign evidence check: %w", err)
		}
		for _, ev := range evs {
			if ev.ID == id || ev.ID == ref {
				return true, nil
			}
		}
		caps, err := p.store.ListEvidenceCaptures(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign capture check: %w", err)
		}
		for _, c := range caps {
			if c.ID == id || c.ID == ref {
				return true, nil
			}
		}
		targetEv, err := p.store.ListTargetEvidence(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign target evidence check: %w", err)
		}
		for _, ev := range targetEv {
			if ev.ID == id || ev.ID == ref {
				return true, nil
			}
		}
		if evidenceOnly {
			continue
		}
		findings, err := p.store.ListFindingsByEngagement(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign finding check: %w", err)
		}
		for _, f := range findings {
			if f.ID == id || f.ID == ref {
				return true, nil
			}
		}
		chains, err := p.store.ListFindingChainsByEngagement(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign chain check: %w", err)
		}
		for _, c := range chains {
			if c.ID == id || c.ID == ref {
				return true, nil
			}
		}
		assets, err := p.store.ListAssetsByEngagement(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign asset check: %w", err)
		}
		for _, a := range assets {
			if a.ID == id || a.ID == ref {
				return true, nil
			}
		}
		creds, err := p.store.ListCredentialsByEngagement(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign credential check: %w", err)
		}
		for _, c := range creds {
			if c.ID == id || c.ID == ref {
				return true, nil
			}
		}
		proofs, err := p.store.ListImpactProofs(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign proof check: %w", err)
		}
		for _, pr := range proofs {
			if pr.ID == id || pr.ID == ref {
				return true, nil
			}
		}
		runs, err := p.store.ListCryptoProofRuns(ctx, eng.ID)
		if err != nil {
			return false, fmt.Errorf("impactplanner: foreign crypto run check: %w", err)
		}
		for _, r := range runs {
			if r.ID == id || r.ID == ref {
				return true, nil
			}
		}
	}
	return false, nil
}
