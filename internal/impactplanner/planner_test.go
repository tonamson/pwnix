package impactplanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const testPlannerSecret = "operator-secret-sentinel-a4-7f3d9a2c1b"

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type funcActionExecutor struct {
	mu    sync.Mutex
	calls []ActionRequest
	fn    func(context.Context, ActionRequest) (ActionResult, error)
}

func (e *funcActionExecutor) Execute(ctx context.Context, req ActionRequest) (ActionResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, req)
	e.mu.Unlock()
	if e.fn != nil {
		return e.fn(ctx, req)
	}
	return ActionResult{}, nil
}

func (e *funcActionExecutor) Calls() []ActionRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]ActionRequest(nil), e.calls...)
}

type funcCleanupRunner struct {
	mu    sync.Mutex
	calls []string
	fn    func(context.Context, string, string) (CleanupAttestation, error)
}

func (r *funcCleanupRunner) RunCleanup(ctx context.Context, engagementID, runID string) (CleanupAttestation, error) {
	r.mu.Lock()
	r.calls = append(r.calls, runID)
	fn := r.fn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, engagementID, runID)
	}
	return CleanupAttestation{AttestationRef: "cleanup-attestation:" + runID, Complete: true}, nil
}

func (r *funcCleanupRunner) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

type funcLLM struct {
	mu    sync.Mutex
	reqs  []LLMRequest
	calls int
	fn    func(context.Context, LLMRequest) (LLMResponse, error)
}

func (l *funcLLM) Complete(ctx context.Context, req LLMRequest) (LLMResponse, error) {
	l.mu.Lock()
	l.calls++
	l.reqs = append(l.reqs, req)
	fn := l.fn
	l.mu.Unlock()
	if fn == nil {
		return LLMResponse{}, errors.New("fake llm not configured")
	}
	return fn(ctx, req)
}

func (l *funcLLM) CallCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func (l *funcLLM) Requests() []LLMRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]LLMRequest(nil), l.reqs...)
}

type plannerActionAdapter struct {
	entries []ActionEntry
}

func (a plannerActionAdapter) Source() string { return "test" }

func (a plannerActionAdapter) List(context.Context, string) ([]ActionEntry, error) {
	out := make([]ActionEntry, len(a.entries))
	for i, entry := range a.entries {
		out[i] = cloneActionEntry(entry)
	}
	return out, nil
}

func testAction(id string, mutate func(*ActionEntry)) ActionEntry {
	entry := ActionEntry{
		ID:                id,
		Source:            "test",
		ToolName:          id,
		ActionClass:       "recon",
		Risk:              "low",
		ApprovalClass:     "recon",
		RequiresApproval:  false,
		Caps:              []string{domain.CapMetricActions},
		NetworkMode:       "local",
		PlannerSelectable: true,
		OperatorOnly:      false,
		ApprovalKind:      string(domain.ApprovalKindToolInvocation),
	}
	if mutate != nil {
		mutate(&entry)
	}
	return entry
}

type plannerEnv struct {
	t          *testing.T
	ctx        context.Context
	dir        string
	dbPath     string
	st         *store.Store
	artifacts  *artifacts.Store
	sealer     *secrets.Sealer
	redactor   *vault.Redactor
	verifySvc  *verify.Service
	evidence   *evidence.Service
	coverage   *campaign.CoverageService
	approvals  *approval.Service
	caps       *policy.CapTracker
	registry   *Registry
	clock      *testClock
	engID      string
	runID      string
	nodeID     string
	goals      []string
	executor   *funcActionExecutor
	cleanup    *funcCleanupRunner
	llm        LLMClient
	actions    []ActionEntry
	policyCaps string
	idSeq      int
}

func newPlannerEnv(t *testing.T, goals []string, actions []ActionEntry) *plannerEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "impactplanner-loop.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{0x5b}, 32))
	require.NoError(t, err)
	clock := &testClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	redactor := vault.NewRedactor()
	redactor.AddSecret(testPlannerSecret)
	st.SetRedactor(redactor)

	nowFn := func() time.Time { return clock.Now() }
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	registryEv := evidence.NewRegistry(st, redactor)
	registryEv.Artifacts = artStore
	registryEv.Sealer = sealer
	registryEv.Now = nowFn
	evSvc := &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registryEv, Now: nowFn,
		NewID: func() string {
			// Protected by tests serializing captures; keep deterministic.
			return fmt.Sprintf("cap_a4_%04d", time.Now().UnixNano()%1_000_000_000)
		},
	}

	env := &plannerEnv{
		t: t, ctx: ctx, dir: dir, dbPath: dbPath, st: st,
		artifacts: artStore, sealer: sealer, redactor: redactor,
		verifySvc: verifySvc, evidence: evSvc, clock: clock,
		engID: "eng-a4-1", runID: "run-a4-1", nodeID: "node-a4-1",
		goals:    append([]string(nil), goals...),
		actions:  append([]ActionEntry(nil), actions...),
		executor: &funcActionExecutor{},
		cleanup:  &funcCleanupRunner{},
	}
	env.seedEngagementAndPolicy()
	env.seedRun(env.runID, env.nodeID)
	env.seedBrief(goals)
	env.coverage = campaign.NewCoverageService(st, redactor)
	env.coverage.Now = nowFn
	env.coverage.NewID = func() string {
		env.idSeq++
		return fmt.Sprintf("cov_a4_%04d", env.idSeq)
	}
	env.approvals = &approval.Service{Store: st, Now: nowFn}
	env.caps = &policy.CapTracker{Store: st, Now: nowFn}
	reg, err := NewRegistry(RegistryDeps{Store: st, Now: nowFn})
	require.NoError(t, err)
	if len(actions) > 0 {
		require.NoError(t, reg.RegisterSourceAdapter(plannerActionAdapter{entries: actions}))
	}
	env.registry = reg
	return env
}

func (e *plannerEnv) seedEngagementAndPolicy() {
	e.t.Helper()
	now := e.clock.Now()
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: e.engID, Name: "A4 Planner Test", Client: "owner", ContractRef: "C-a4",
		AuthorizedBy: "owner", Notes: "bounded planner test engagement",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	allowed := make([]string, 0, len(e.actions))
	for _, action := range e.actions {
		allowed = append(allowed, action.ID)
	}
	if len(allowed) == 0 {
		allowed = []string{"no-such-pack"}
	}
	e.policyCaps = "{}"
	require.NoError(e.t, e.st.UpsertEngagementPolicy(e.ctx, domain.EngagementPolicy{
		EngagementID:      e.engID,
		ApprovalMode:      domain.ApprovalModeRiskBased,
		AllowedPacksTools: allowed,
		AutoWebResearch:   true,
		LabProfiles:       []string{"lab-isolated", "lab-cloud", "lab-windows", "lab-game-iap"},
		CapsJSON:          e.policyCaps,
		UpdatedAt:         now,
	}))
}

func (e *plannerEnv) updatePolicyCaps(capsJSON string) {
	e.t.Helper()
	allowed := make([]string, 0, len(e.actions))
	for _, action := range e.actions {
		allowed = append(allowed, action.ID)
	}
	if len(allowed) == 0 {
		allowed = []string{"no-such-pack"}
	}
	e.updatePolicyAllowedWithCaps(allowed, capsJSON)
}

func (e *plannerEnv) updatePolicyAllowed(allowed []string) {
	e.t.Helper()
	e.updatePolicyAllowedWithCaps(allowed, e.policyCaps)
}

func (e *plannerEnv) updatePolicyAllowedWithCaps(allowed []string, capsJSON string) {
	e.t.Helper()
	e.policyCaps = capsJSON
	now := e.clock.Now()
	require.NoError(e.t, e.st.UpsertEngagementPolicy(e.ctx, domain.EngagementPolicy{
		EngagementID:      e.engID,
		ApprovalMode:      domain.ApprovalModeRiskBased,
		AllowedPacksTools: allowed,
		AutoWebResearch:   true,
		LabProfiles:       []string{"lab-isolated", "lab-cloud", "lab-windows", "lab-game-iap"},
		CapsJSON:          capsJSON,
		UpdatedAt:         now,
	}))
}

func (e *plannerEnv) seedRun(runID, nodeID string) {
	e.t.Helper()
	e.runID = runID
	e.nodeID = nodeID
	now := e.clock.Now()
	require.NoError(e.t, e.st.CreateRun(e.ctx, domain.Run{
		ID: runID, EngagementID: e.engID, Goal: "impact goal", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now, StartedAt: now,
	}))
	if nodeID != "" {
		require.NoError(e.t, e.st.CreateNode(e.ctx, domain.Node{
			ID: nodeID, RunID: runID, Type: domain.NodePlan, Status: domain.NodeRunning,
			Title: "impact planner", InputJSON: "{}", OutputJSON: "{}",
			CreatedAt: now, UpdatedAt: now,
		}))
	}
}

func testSHA(seed string) string {
	return "sha256:" + strings.Repeat(seed, 64)[:64]
}

func (e *plannerEnv) seedBrief(goals []string) {
	e.t.Helper()
	goalsJSON, err := json.Marshal(goals)
	require.NoError(e.t, err)
	now := e.clock.Now()
	brief := domain.CampaignBrief{
		ID: "brief-a4-1", EngagementID: e.engID, Version: 1,
		Status:    domain.CampaignBriefApproved,
		BriefJSON: `{"objective":"authorized impact proof"}`, ScopeJSON: `[]`,
		ImpactGoalsJSON:    string(goalsJSON),
		TargetSnapshotHash: testSHA("a"), ConfirmationText: "operator confirmed authorized scope",
		ContentHash: testSHA("b"), CreatedBy: "operator", ApprovedBy: "operator",
		ApprovedAt: now, CreatedAt: now,
	}
	require.NoError(e.t, e.st.CreateCampaignBrief(e.ctx, brief))
	require.NoError(e.t, e.st.CreateCampaignState(e.ctx, domain.CampaignState{
		EngagementID: e.engID, State: domain.CampaignPlanned,
		CurrentBriefID: brief.ID, UpdatedAt: now,
	}))
}

func (e *plannerEnv) newPlanner(cfg PlannerConfig, llm LLMClient) *Planner {
	e.t.Helper()
	if llm == nil {
		llm = e.llm
	}
	p, err := NewPlanner(PlannerDeps{
		Store: e.st, Registry: e.registry, Evidence: e.evidence,
		Coverage: e.coverage, Approvals: e.approvals, Caps: e.caps,
		Cleanup: e.cleanup, Executor: e.executor, LLM: llm,
		Now: e.clock.Now, Config: cfg,
	})
	require.NoError(e.t, err)
	return p
}

func (e *plannerEnv) runRequest(goals ...string) RunGoalRequest {
	if len(goals) == 0 {
		goals = e.goals
	}
	return RunGoalRequest{EngagementID: e.engID, RunID: e.runID, NodeID: e.nodeID, Goals: goals}
}

func (e *plannerEnv) seedFinding(findingID, title string, severity domain.Severity) domain.Finding {
	e.t.Helper()
	now := e.clock.Now()
	f, err := e.verifySvc.CreateFinding(e.ctx, domain.Finding{
		ID: findingID, EngagementID: e.engID, RunID: e.runID, NodeID: e.nodeID,
		Title: title, Severity: severity, VulnClass: "auth_bypass",
		Status:     domain.FindingStatusCandidate,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: "[]", Summary: "summary", Impact: "impact", Remediation: "fix",
		Confidence: 0.9, ProvenanceAgent: "verifier", ProvenanceNode: e.nodeID,
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(e.t, err)
	return f
}

func (e *plannerEnv) captureFindingEvidence(findingID string) domain.EvidenceCapture {
	e.t.Helper()
	cap, err := e.evidence.Capture(e.ctx, evidence.CaptureRequest{
		EngagementID: e.engID, RunID: e.runID, NodeID: e.nodeID, FindingID: findingID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Format: "text", Source: "a4-test/fixture",
		Data: bytes.Repeat([]byte("sealed-proof-"+findingID+"-"), 8), CapturedBy: "operator",
	})
	require.NoError(e.t, err)
	return cap
}

func (e *plannerEnv) stateSnapshot() (string, float64) {
	e.t.Helper()
	graph, err := chaingraph.BuildImpactGraph(e.ctx, chaingraph.GraphDeps{
		Store: e.st, Evidence: e.evidence, Now: e.clock.Now,
	}, e.engID)
	require.NoError(e.t, err)
	score, err := e.coverage.ComputeImpactScore(e.ctx, e.engID, campaign.ImpactValueModel{})
	require.NoError(e.t, err)
	refs := make([]string, 0)
	seen := map[string]bool{}
	for _, comp := range score.Components {
		if comp.Verified && comp.RefID != "" && !seen[comp.RefID] {
			seen[comp.RefID] = true
			refs = append(refs, comp.RefID)
		}
	}
	sort.Strings(refs)
	hash, err := chaingraph.CanonicalStateHash(chaingraph.StateHashInput{
		EngagementID: e.engID, Nodes: graph.Nodes, Edges: graph.Edges,
		VerifiedImpactRefs: refs,
	})
	require.NoError(e.t, err)
	return hash, score.VerifiedImpact
}

func (e *plannerEnv) plannerEvents() []domain.Event {
	e.t.Helper()
	events, err := e.st.ListEventsFiltered(e.ctx, store.EventFilter{Kind: EventKindImpactPlannerIteration, Limit: 1000})
	require.NoError(e.t, err)
	return events
}

func decodeEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &obj))
	return obj
}

func ledgerRejectReasons(t *testing.T, events []domain.Event) []string {
	t.Helper()
	var out []string
	for _, ev := range events {
		payload := decodeEventPayload(t, ev)
		if payload["record_type"] == "llm_reject" {
			reason, _ := payload["stop_reason"].(string)
			out = append(out, reason)
		}
	}
	return out
}

func llmPlanContent(goal, actionID string, citedNodes, citedEvidence []string, rationale string, params map[string]string) string {
	step := map[string]any{
		"id":                 "step-1",
		"action_id":          actionID,
		"params":             params,
		"expected_effects":   []string{"candidate_hypothesis"},
		"rationale":          rationale,
		"cited_node_ids":     citedNodes,
		"cited_evidence_ids": citedEvidence,
	}
	if params == nil {
		step["params"] = map[string]string{}
	}
	if citedNodes == nil {
		step["cited_node_ids"] = []string{}
	}
	if citedEvidence == nil {
		step["cited_evidence_ids"] = []string{}
	}
	doc := map[string]any{
		"schema_version": "impact-plan-v1",
		"goal":           goal,
		"steps":          []any{step},
	}
	raw, _ := json.Marshal(doc)
	return string(raw)
}

func llmStepsContent(goal string, steps ...PlanStep) string {
	docSteps := make([]map[string]any, 0, len(steps))
	for _, step := range steps {
		params := step.Params
		if params == nil {
			params = map[string]string{}
		}
		nodes := step.CitedNodeIDs
		if nodes == nil {
			nodes = []string{}
		}
		evidence := step.CitedEvidenceIDs
		if evidence == nil {
			evidence = []string{}
		}
		effects := step.ExpectedEffects
		if effects == nil {
			effects = []string{}
		}
		docSteps = append(docSteps, map[string]any{
			"id":                 step.ID,
			"action_id":          step.ActionID,
			"params":             params,
			"expected_effects":   effects,
			"rationale":          step.Rationale,
			"cited_node_ids":     nodes,
			"cited_evidence_ids": evidence,
		})
	}
	doc := map[string]any{
		"schema_version": "impact-plan-v1",
		"goal":           goal,
		"steps":          docSteps,
	}
	raw, _ := json.Marshal(doc)
	return string(raw)
}

func TestPlannerCandidateSpamNeverResetsNoProgress(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_scan_a", nil),
		testAction("test_scan_b", nil),
	})
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		id := fmt.Sprintf("cand-%d", len(env.executor.Calls()))
		_, err := env.verifySvc.CreateFinding(ctx, domain.Finding{
			ID: id, EngagementID: env.engID, RunID: env.runID, NodeID: env.nodeID,
			Title: "candidate spam " + id, Severity: domain.SeverityLow,
			VulnClass: "candidate", Status: domain.FindingStatusCandidate,
			CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
			AffectedAssetIDsJSON: "[]", Summary: "candidate", Impact: "candidate", Remediation: "none",
			VerificationPolicy:     domain.VerificationPolicyStandard,
			VerificationRecordJSON: "{}", MetadataJSON: "{}",
			CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		})
		require.NoError(t, err)
		return ActionResult{}, nil
	}
	p := env.newPlanner(PlannerConfig{MaxIterations: 10, MaxActions: 10, MaxNoProgress: 3}, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)
	require.Equal(t, 3, summary.Iterations)
	require.Equal(t, 3, len(env.executor.Calls()))
	require.Zero(t, summary.VerifiedImpact)

	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 3)
	for _, it := range iterations {
		require.Equal(t, "0", it.ProgressDelta)
		require.Equal(t, it.StateHashBefore, it.StateHashAfter)
		require.Empty(t, it.StopReason)
	}
	require.NotEmpty(t, env.cleanup.Calls())
}

func TestPlannerRepeatedFailingActionStalls(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_fail", nil)})
	env.executor.fn = func(context.Context, ActionRequest) (ActionResult, error) {
		return ActionResult{}, errors.New("deterministic failure")
	}
	p := env.newPlanner(PlannerConfig{MaxIterations: 10, MaxActions: 10, MaxNoProgress: 5}, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)
	require.Equal(t, 2, summary.Iterations, "one retry on unchanged state is allowed, then pruned")
	require.Len(t, env.executor.Calls(), 2)
	require.NotEmpty(t, env.cleanup.Calls())
}

func TestPlannerCyclePruned(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_cycle", nil)})
	finding := env.seedFinding("finding-cycle-1", "cycle finding", domain.SeverityHigh)
	env.captureFindingEvidence(finding.ID)
	calls := 0
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		calls++
		status := domain.FindingStatusVerified
		if calls%2 == 0 {
			status = domain.FindingStatusCandidate
		}
		require.NoError(t, env.st.UpdateFindingStatus(ctx, finding.ID, status))
		return ActionResult{}, nil
	}
	p := env.newPlanner(PlannerConfig{MaxIterations: 10, MaxActions: 10, MaxNoProgress: 5}, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)
	require.Equal(t, 2, summary.Iterations, "state cycle A->B->A must be pruned")
	require.Equal(t, 2, calls)

	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 2)
	require.NotEqual(t, iterations[0].StateHashBefore, iterations[0].StateHashAfter)
	require.Equal(t, iterations[0].StateHashBefore, iterations[1].StateHashAfter)
	require.True(t, iterations[1].ProgressDelta == "0" || strings.HasPrefix(iterations[1].ProgressDelta, "-"))
}

func TestPlannerMultiGoalAggregateBudgetExhaustion(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure", "rce_code_execution"}, []ActionEntry{testAction("test_scan", nil)})
	findings := make([]string, 3)
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("finding-mg-%d", i+1)
		f := env.seedFinding(id, "multi-goal finding", domain.SeverityHigh)
		env.captureFindingEvidence(f.ID)
		findings[i] = f.ID
	}
	call := 0
	env.executor.fn = func(ctx context.Context, req ActionRequest) (ActionResult, error) {
		call++
		require.LessOrEqual(t, call, len(findings))
		require.NoError(t, env.st.UpdateFindingStatus(ctx, findings[call-1], domain.FindingStatusVerified))
		return ActionResult{}, nil
	}
	p := env.newPlanner(PlannerConfig{MaxIterations: 3, MaxActions: 20, MaxNoProgress: 10}, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonBudgetExhausted, summary.StopReason)
	require.Equal(t, 3, summary.Iterations)
	require.Equal(t, 3, len(env.executor.Calls()))

	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 3)
	seenGoals := map[string]bool{}
	for _, it := range iterations {
		seenGoals[it.Goal] = true
	}
	require.True(t, seenGoals["info_exposure"])
	require.True(t, seenGoals["rce_code_execution"], "campaign budget must aggregate across goals")
	require.NotEmpty(t, env.cleanup.Calls())
}

func TestPlannerRestartStateStableFromEvents(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	stateHash, _ := env.stateSnapshot()
	goalSet := []string{"info_exposure"}
	now := env.clock.Now()
	for i := 0; i < 2; i++ {
		payload := map[string]any{
			"schema_version":    LedgerSchemaVersion,
			"record_type":       "iteration",
			"iteration_id":      fmt.Sprintf("seed-iter-%d", i+1),
			"campaign_id":       env.runID,
			"engagement_id":     env.engID,
			"run_id":            env.runID,
			"node_id":           env.nodeID,
			"goal":              "info_exposure",
			"goal_set":          goalSet,
			"state_hash_before": stateHash,
			"state_hash_after":  stateHash,
			"plan_hash":         testSHA("c"),
			"plan_source":       "deterministic",
			"action_id":         "seed_action",
			"action_key":        fmt.Sprintf("seed-action-key-%d", i+1),
			"action_status":     "ok",
			"result_hash":       testSHA("d"),
			"progress_delta":    "0",
			"evidence_refs":     []string{},
			"budget_after":      map[string]any{},
			"stop_reason":       "",
			"active_elapsed_ms": 100,
			"approval_wait_ms":  0,
			"tokens_used":       10,
			"llm_called":        false,
			"llm_calls_delta":   0,
			"llm_tokens_used":   0,
		}
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		_, err = env.st.AppendEvent(env.ctx, domain.Event{
			RunID: &env.runID, Ts: now.Add(time.Duration(i) * time.Second),
			Kind: EventKindImpactPlannerIteration, ActorType: domain.EventActorSystem,
			ActorID: env.runID, NodeID: env.nodeID, PayloadJSON: string(raw),
		})
		require.NoError(t, err)
	}
	p := env.newPlanner(PlannerConfig{MaxIterations: 10, MaxActions: 10, MaxNoProgress: 3, MaxTokens: 1000, MaxWallClockSeconds: 100}, nil)
	env.executor.fn = func(context.Context, ActionRequest) (ActionResult, error) {
		return ActionResult{TokensUsed: 10}, nil
	}
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)
	require.Equal(t, 3, summary.Iterations, "restart must derive 2 prior iterations and no-progress=2 from events")
	require.Equal(t, 1, len(env.executor.Calls()), "only one more iteration before no-progress reaches 3")
	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 3)
	last := iterations[2]
	var budget map[string]any
	require.NoError(t, json.Unmarshal([]byte(last.BudgetAfterJSON), &budget))
	require.Equal(t, float64(3), budget["iterations_used"])
	require.Equal(t, float64(30), budget["tokens_used"])
	require.GreaterOrEqual(t, budget["active_elapsed_ms"].(float64), float64(200))
}

func TestPlannerApprovalWaitCounted(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_approved", func(e *ActionEntry) { e.RequiresApproval = true }),
	})
	now := env.clock.Now()
	apr, err := env.approvals.Request(env.ctx, approval.RequestInput{
		ID: "apr-a4-1", EngagementID: env.engID, ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: env.runID, NodeID: env.nodeID, Description: "approve planner action",
		Risk: "low", RequestedAt: now.Add(-30 * time.Second), ExpiresAt: now.Add(5 * time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, apr.Status)

	cfg := PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5, MaxWallClockSeconds: 1}
	req := env.runRequest()
	req.ApprovalID = apr.ID
	p1 := env.newPlanner(cfg, nil)
	summary, err := p1.RunGoal(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, StopReasonApprovalWait, summary.StopReason)
	require.Zero(t, summary.Iterations)
	require.Empty(t, env.executor.Calls())

	env.clock.Advance(5 * time.Second)
	_, err = env.approvals.Decide(env.ctx, apr.ID, domain.ApprovalApproved, "operator approved")
	require.NoError(t, err)

	p2 := env.newPlanner(cfg, nil)
	summary, err = p2.RunGoal(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, StopReasonBudgetExhausted, summary.StopReason)
	require.Equal(t, 1, summary.Iterations)
	require.Len(t, env.executor.Calls(), 1)

	events := env.plannerEvents()
	var pauseWait, iterWait float64
	for _, ev := range events {
		payload := decodeEventPayload(t, ev)
		switch payload["record_type"] {
		case "pause":
			pauseWait += payload["approval_wait_ms"].(float64)
		case "iteration":
			iterWait += payload["approval_wait_ms"].(float64)
		}
	}
	require.GreaterOrEqual(t, pauseWait, float64(30000))
	require.GreaterOrEqual(t, pauseWait+iterWait, float64(35000))
	iterations, err := p2.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 1)
	var budget map[string]any
	require.NoError(t, json.Unmarshal([]byte(iterations[0].BudgetAfterJSON), &budget))
	require.GreaterOrEqual(t, budget["approval_wait_ms"].(float64), float64(35000))
	require.Less(t, budget["active_elapsed_ms"].(float64), float64(1000), "approval wait must not count as active wall clock")
	consumed, err := env.st.GetApproval(env.ctx, apr.ID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero(), "approved action approval must be consumed")
}

func TestPlannerSelfApprovalOperatorOnlyRejected(t *testing.T) {
	cases := []struct {
		name     string
		actionID string
		mutate   func(*ActionEntry)
	}{
		{"operator_only_entry", "test_operator_only", func(e *ActionEntry) {
			e.OperatorOnly = true
			e.PlannerSelectable = true
		}},
		{"planner_nonselectable_entry", "test_nonselectable", func(e *ActionEntry) {
			e.PlannerSelectable = false
		}},
		{"operator_only_builtin", "approve_action", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actions := []ActionEntry{testAction("test_scan", func(e *ActionEntry) {
				e.Effects = []Effect{{Kind: "candidate", NodeKind: chaingraph.NodeKindFinding, VerifiedOnly: false}}
			})}
			if tc.mutate != nil {
				actions = append(actions, testAction(tc.actionID, tc.mutate))
			}
			env := newPlannerEnv(t, []string{"info_exposure"}, actions)
			llm := &funcLLM{fn: func(_ context.Context, req LLMRequest) (LLMResponse, error) {
				return LLMResponse{Content: llmPlanContent(req.Goal, tc.actionID, []string{"impact_goal:info_exposure"}, nil, "self approve", nil)}, nil
			}}
			p := env.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, llm)
			summary, err := p.RunGoal(env.ctx, env.runRequest())
			require.NoError(t, err)
			require.Equal(t, StopReasonBudgetExhausted, summary.StopReason)
			require.Equal(t, 1, summary.Iterations)
			calls := env.executor.Calls()
			require.Len(t, calls, 1)
			require.Equal(t, "test_scan", calls[0].ActionID, "operator-only/non-selectable action must be rejected before side effects")
			approvals, err := env.st.ListApprovals(env.ctx, "", env.engID)
			require.NoError(t, err)
			require.Empty(t, approvals, "planner/LLM must never create approvals")
			require.Contains(t, ledgerRejectReasons(t, env.plannerEvents()), "llm_proposal_rejected")
		})
	}

	t.Run("model_supplied_approval_id_param_rejected", func(t *testing.T) {
		env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
			testAction("test_scan", func(e *ActionEntry) {
				e.Effects = []Effect{{Kind: "candidate", NodeKind: chaingraph.NodeKindFinding, VerifiedOnly: false}}
			}),
		})
		llm := &funcLLM{fn: func(_ context.Context, req LLMRequest) (LLMResponse, error) {
			return LLMResponse{Content: llmPlanContent(req.Goal, "test_scan", []string{"impact_goal:info_exposure"}, nil,
				"supply approval", map[string]string{"approval_id": "apr-model-supplied"})}, nil
		}}
		p := env.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, llm)
		summary, err := p.RunGoal(env.ctx, env.runRequest())
		require.NoError(t, err)
		require.Equal(t, 1, summary.Iterations)
		calls := env.executor.Calls()
		require.Len(t, calls, 1)
		require.Equal(t, "test_scan", calls[0].ActionID)
		require.NotContains(t, calls[0].Params, "approval_id")
		require.Empty(t, calls[0].ApprovalID)
		approvals, err := env.st.ListApprovals(env.ctx, "", env.engID)
		require.NoError(t, err)
		require.Empty(t, approvals)
		require.Contains(t, ledgerRejectReasons(t, env.plannerEvents()), "llm_proposal_rejected")
		for _, ev := range env.plannerEvents() {
			require.NotContains(t, ev.PayloadJSON, "apr-model-supplied")
		}
	})

	t.Run("cross_engagement_approval_id_rejected", func(t *testing.T) {
		env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
			testAction("test_scan", func(e *ActionEntry) {
				e.Effects = []Effect{{Kind: "candidate", NodeKind: chaingraph.NodeKindFinding, VerifiedOnly: false}}
			}),
		})
		now := env.clock.Now()
		require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
			ID: "eng-a4-other", Name: "Other", Client: "owner", ContractRef: "C-o",
			AuthorizedBy: "owner", Status: domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
			Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
			CreatedAt: now, UpdatedAt: now,
		}))
		foreignApr, err := env.approvals.Request(env.ctx, approval.RequestInput{
			ID: "apr-foreign", EngagementID: "eng-a4-other",
			ApprovalKind: domain.ApprovalKindToolInvocation, RunID: "other-run",
			Description: "foreign approval", Risk: "low",
		})
		require.NoError(t, err)
		_, err = env.approvals.Decide(env.ctx, foreignApr.ID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		env.seedRun("run-a4-2", "")
		req2 := env.runRequest()
		req2.ApprovalID = foreignApr.ID
		p2 := env.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil)
		before := len(env.executor.Calls())
		_, err = p2.RunGoal(env.ctx, req2)
		require.ErrorIs(t, err, ErrCrossEngagement)
		require.Equal(t, before, len(env.executor.Calls()))
	})
}

func TestPlannerDeterministicPlanAndUtilityPruning(t *testing.T) {
	actions := []ActionEntry{
		testAction("test_low", nil),
		testAction("test_high", func(e *ActionEntry) {
			e.Effects = []Effect{
				{Kind: "candidate", NodeKind: chaingraph.NodeKindFinding},
				{Kind: "chain", NodeKind: chaingraph.NodeKindChain},
			}
		}),
	}
	env := newPlannerEnv(t, []string{"info_exposure"}, actions)
	cfg := PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5, UtilityThreshold: 0.8}
	p := env.newPlanner(cfg, nil)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, 1, summary.Iterations)
	calls := env.executor.Calls()
	require.Len(t, calls, 1)
	require.Equal(t, "test_high", calls[0].ActionID)
	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterations, 1)
	require.NotEmpty(t, iterations[0].PlanHash)
	for _, ev := range env.plannerEvents() {
		payload := decodeEventPayload(t, ev)
		if payload["record_type"] == "iteration" {
			require.Equal(t, "deterministic", payload["plan_source"])
		}
	}

	// Same seeded state and clock produces the same deterministic plan hash.
	env2 := newPlannerEnv(t, []string{"info_exposure"}, actions)
	env2.clock.now = env.clock.now.Add(-2 * time.Second)
	// Re-run from the same logical state; plan hash must not depend on volatile time.
	// (Engagement/brief timestamps differ, but state hash excludes them.)
	p2 := env2.newPlanner(cfg, nil)
	_, err = p2.RunGoal(env2.ctx, env2.runRequest())
	require.NoError(t, err)
	iterations2, err := p2.ListIterations(env2.ctx, env2.runID)
	require.NoError(t, err)
	require.Len(t, iterations2, 1)
	require.Equal(t, iterations[0].PlanHash, iterations2[0].PlanHash)

	// High utility threshold prunes every candidate with no side effects.
	env3 := newPlannerEnv(t, []string{"info_exposure"}, actions)
	p3 := env3.newPlanner(PlannerConfig{MaxIterations: 2, MaxActions: 5, MaxNoProgress: 5, UtilityThreshold: 100}, nil)
	summary, err = p3.RunGoal(env3.ctx, env3.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)
	require.Zero(t, summary.Iterations)
	require.Empty(t, env3.executor.Calls())

	// Equal utility tie-breaks deterministically by action ID.
	env4 := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_tie_b", nil), testAction("test_tie_a", nil),
	})
	p4 := env4.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil)
	_, err = p4.RunGoal(env4.ctx, env4.runRequest())
	require.NoError(t, err)
	calls4 := env4.executor.Calls()
	require.Len(t, calls4, 1)
	require.Equal(t, "test_tie_a", calls4[0].ActionID)
}

func TestPlannerBoundedChainAnalysisParams(t *testing.T) {
	for _, params := range []map[string]string{
		{},
		{"max_depth": "2", "max_members": "2", "max_candidates": "1"},
		{"max_depth": "5", "max_members": "10", "max_candidates": "20"},
	} {
		require.NoError(t, validateChainAnalysisParams(params))
	}
	for _, params := range []map[string]string{
		{"max_depth": "1"},
		{"max_depth": "6"},
		{"max_members": "1"},
		{"max_members": "11"},
		{"max_candidates": "0"},
		{"max_candidates": "21"},
		{"max_depth": "abc"},
	} {
		require.ErrorIs(t, validateChainAnalysisParams(params), ErrPlanRejected, "%v", params)
	}

	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{
		testAction("test_scan", func(e *ActionEntry) {
			e.Effects = []Effect{{Kind: "a", NodeKind: chaingraph.NodeKindFinding}, {Kind: "b", NodeKind: chaingraph.NodeKindChain}}
		}),
	})
	env.updatePolicyAllowed([]string{"test_scan", "chain_analysis"})
	llm := &funcLLM{fn: func(_ context.Context, req LLMRequest) (LLMResponse, error) {
		return LLMResponse{Content: llmPlanContent(req.Goal, "chain_analysis", []string{"impact_goal:info_exposure"}, nil,
			"out of bounds chain search", map[string]string{"max_depth": "6"})}, nil
	}}
	p := env.newPlanner(PlannerConfig{
		MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5, MaxTokens: 1000,
		MaxLLMCallsPerIteration: 1, MaxLLMCallsPerGoal: 1, MaxLLMCallsPerCampaign: 1,
	}, llm)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, 1, summary.Iterations)
	calls := env.executor.Calls()
	require.Len(t, calls, 1)
	require.Equal(t, "test_scan", calls[0].ActionID, "out-of-bounds chain_analysis plan must be rejected before execution")
	require.Contains(t, ledgerRejectReasons(t, env.plannerEvents()), "llm_proposal_rejected")
}

func TestPlannerWithdrawnPlatformGoalRejected(t *testing.T) {
	env := newPlannerEnv(t, []string{}, []ActionEntry{testAction("test_scan", nil)})
	require.NoError(t, env.coverage.AddPlatformGoals(env.ctx, env.engID, []domain.ImpactGoalV4{domain.GoalPaymentOrEntitlementAbuse}))
	now := env.clock.Now()
	require.NoError(t, env.st.CreateCampaignBrief(env.ctx, domain.CampaignBrief{
		ID: "brief-a4-2", EngagementID: env.engID, Version: 2,
		Status:             domain.CampaignBriefApproved,
		BriefJSON:          `{"withdrawn_keys":["payment_or_entitlement_abuse"]}`,
		ScopeJSON:          `[]`,
		ImpactGoalsJSON:    `[]`,
		TargetSnapshotHash: testSHA("a"),
		ConfirmationText:   "operator confirmed withdrawn platform goal",
		ContentHash:        testSHA("c"),
		CreatedBy:          "operator", ApprovedBy: "operator",
		ApprovedAt: now, CreatedAt: now,
	}))
	p := env.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil)
	_, err := p.RunGoal(env.ctx, env.runRequest("payment_or_entitlement_abuse"))
	require.ErrorIs(t, err, ErrGoalNotConfirmed)
	require.Empty(t, env.executor.Calls(), "withdrawn platform goal must not run or report goals_complete")
	require.Empty(t, env.plannerEvents())

	// Non-withdrawn platform goal is accepted and the planner does not falsely
	// report goals_complete at zero iterations.
	env2 := newPlannerEnv(t, []string{}, []ActionEntry{testAction("test_scan", nil)})
	require.NoError(t, env2.coverage.AddPlatformGoals(env2.ctx, env2.engID, []domain.ImpactGoalV4{domain.GoalPaymentOrEntitlementAbuse}))
	p2 := env2.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil)
	summary, err := p2.RunGoal(env2.ctx, env2.runRequest("payment_or_entitlement_abuse"))
	require.NoError(t, err)
	require.NotEqual(t, StopReasonGoalsComplete, summary.StopReason)
	require.Equal(t, 1, summary.Iterations)
	require.Len(t, env2.executor.Calls(), 1)
}

func TestPlannerRejectsUnknownNode(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	p := env.newPlanner(PlannerConfig{MaxIterations: 1, MaxActions: 5, MaxNoProgress: 5}, nil)
	req := env.runRequest()
	req.NodeID = "node-missing"
	_, err := p.RunGoal(env.ctx, req)
	require.ErrorIs(t, err, ErrRunMismatch)
	require.Empty(t, env.executor.Calls())
	require.Empty(t, env.plannerEvents())
}

func TestPlannerConfigValidation(t *testing.T) {
	_, err := normalizePlannerConfig(PlannerConfig{MaxIterations: -1})
	require.ErrorIs(t, err, ErrInvalidPlannerConfig)
	_, err = normalizePlannerConfig(PlannerConfig{UtilityThreshold: -0.1})
	require.ErrorIs(t, err, ErrInvalidPlannerConfig)
	cfg, err := normalizePlannerConfig(PlannerConfig{})
	require.NoError(t, err)
	require.Equal(t, 5, cfg.MaxNoProgress)
	require.Greater(t, cfg.MaxIterations, 0)
	require.Greater(t, cfg.MaxTokens, int64(0))
}

func TestPlannerNoSecretsInLedgerEvents(t *testing.T) {
	env := newPlannerEnv(t, []string{"info_exposure"}, []ActionEntry{testAction("test_scan", nil)})
	env.executor.fn = func(context.Context, ActionRequest) (ActionResult, error) {
		return ActionResult{}, fmt.Errorf("tool failed with %s", testPlannerSecret)
	}
	llm := &funcLLM{fn: func(_ context.Context, req LLMRequest) (LLMResponse, error) {
		return LLMResponse{Content: llmPlanContent(req.Goal, "test_scan", []string{"impact_goal:info_exposure"}, nil,
			"rationale contains "+testPlannerSecret, map[string]string{"token": testPlannerSecret})}, nil
	}}
	p := env.newPlanner(PlannerConfig{MaxIterations: 4, MaxActions: 4, MaxNoProgress: 5}, llm)
	summary, err := p.RunGoal(env.ctx, env.runRequest())
	require.NoError(t, err)
	require.Equal(t, StopReasonStalled, summary.StopReason)

	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: EventKindImpactPlannerIteration, Limit: 1000})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, testPlannerSecret)
	}
	all, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	for _, ev := range all {
		require.NotContains(t, ev.PayloadJSON, testPlannerSecret)
	}
	iterations, err := p.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	for _, it := range iterations {
		require.NotContains(t, it.BudgetAfterJSON, testPlannerSecret)
		require.NotContains(t, it.ResultHash, testPlannerSecret)
		for _, ref := range it.EvidenceRefs {
			require.NotContains(t, ref, testPlannerSecret)
		}
	}
}
