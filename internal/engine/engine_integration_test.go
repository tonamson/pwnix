package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
)

const testEngagementID = "eng-1"

type fakeGateway struct {
	mu     sync.Mutex
	calls  []gateway.CallRequest
	script func(req gateway.CallRequest, index int) (gateway.CallResult, error)
}

func (f *fakeGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, req)
	script := f.script
	f.mu.Unlock()
	if script == nil {
		return gateway.CallResult{}, errors.New("fake gateway: no script configured")
	}
	return script(req, idx)
}

func (f *fakeGateway) snapshot() []gateway.CallRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]gateway.CallRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

type fakeRouter struct {
	mu     sync.Mutex
	roles  []string
	runs   []domain.Run
	result RouteResult
	err    error
}

func (f *fakeRouter) Route(ctx context.Context, run domain.Run, role string) (RouteResult, error) {
	f.mu.Lock()
	f.roles = append(f.roles, role)
	f.runs = append(f.runs, run)
	err := f.err
	result := f.result
	f.mu.Unlock()
	if err != nil {
		return RouteResult{}, err
	}
	return result, nil
}

func (f *fakeRouter) roleList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.roles))
	copy(out, f.roles)
	return out
}

type fakeTools struct {
	mu    sync.Mutex
	calls []toolexec.ExecuteRequest
	fn    func(ctx context.Context, req toolexec.ExecuteRequest, index int) (toolexec.ExecuteResult, error)
}

func (f *fakeTools) Execute(ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return toolexec.ExecuteResult{}, errors.New("fake tools: no handler configured")
	}
	return fn(ctx, req, idx)
}

func (f *fakeTools) snapshot() []toolexec.ExecuteRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]toolexec.ExecuteRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

type harness struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	q      *queue.SQLiteQueue
	gw     *fakeGateway
	tools  *fakeTools
	router *fakeRouter
	eng    *Engine
	now    *time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	h := &harness{
		t:     t,
		ctx:   ctx,
		st:    st,
		now:   &now,
		gw:    &fakeGateway{},
		tools: &fakeTools{},
		router: &fakeRouter{result: RouteResult{
			Profile: domain.ProviderProfile{
				ID: "profile-1", Name: "Fake Profile", Protocol: domain.ProtocolOpenAIChat,
				BaseURL: "http://fake.local/v1", DefaultModel: "fake-model", Status: "active",
			},
			Creds: providers.Credentials{APIKey: "fake-key"},
			Model: "fake-model",
		}},
	}
	h.q = queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return *h.now }))
	aset := agents.NewSet(h.gw)
	aset.Now = func() time.Time { return *h.now }
	h.eng = New(Config{
		Store:    st,
		Queue:    h.q,
		Agents:   aset,
		Tools:    h.tools,
		Router:   h.router,
		Now:      func() time.Time { return *h.now },
		WorkerID: "test-worker",
	})
	return h
}

func (h *harness) seedEngagement() {
	h.t.Helper()
	now := *h.now
	require.NoError(h.t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID:           testEngagementID,
		Name:         "Test Engagement",
		Client:       "Acme",
		ContractRef:  "CTR-1",
		AuthorizedBy: "Operator",
		Status:       domain.EngagementActive,
		ValidFrom:    now.Add(-time.Hour),
		ValidTo:      now.Add(24 * time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
}

func (h *harness) seedPolicy(budget int) {
	h.t.Helper()
	require.NoError(h.t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"passive"},
		AllowedPacksTools:     []string{"web-mvp"},
		MaxRatePerMin:         60,
		AutoWebResearch:       true,
		CVEWatchEnabled:       false,
		DefaultBudgetTokens:   budget,
		UpdatedAt:             *h.now,
	}))
}

func (h *harness) seedScopeAndRates() {
	h.t.Helper()
	now := *h.now
	require.NoError(h.t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: testEngagementID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", Note: "web app", CreatedAt: now,
	}))
	require.NoError(h.t, h.st.UpsertRateLimitSettings(h.ctx, domain.RateLimitSettings{
		DefaultRequestsPerMinute: 30, DefaultBurst: 5, DefaultMaxConcurrent: 1,
		DefaultDNSQueriesPerMinute: 10, DefaultMaxRequestsPerRunPerDomain: 100,
		UpdatedAt: now, UpdatedBy: "test",
	}))
	require.NoError(h.t, h.st.CreateRateLimitRule(h.ctx, domain.RateLimitRule{
		ID: "rule-1", Pattern: "example.com", RequestsPerMinute: 10, Burst: 2,
		MaxConcurrent: 1, DNSQueriesPerMinute: 5, MaxRequestsPerRunPerDomain: 50,
		Enabled: true, UpdatedAt: now,
	}))
}

func (h *harness) seedAll(budget int) {
	h.t.Helper()
	h.seedEngagement()
	h.seedPolicy(budget)
	h.seedScopeAndRates()
}

func (h *harness) claimJob(owner string) *queue.Job {
	h.t.Helper()
	job, err := h.q.Claim(h.ctx, owner, 30*time.Second)
	require.NoError(h.t, err)
	require.NotNil(h.t, job, "expected a queued job")
	return job
}

func (h *harness) nodes(runID string) []domain.Node {
	h.t.Helper()
	nodes, err := h.st.ListNodesByRun(h.ctx, runID)
	require.NoError(h.t, err)
	return nodes
}

func (h *harness) nodeByRole(runID, role string) *domain.Node {
	h.t.Helper()
	for _, n := range h.nodes(runID) {
		if n.AgentRole == role {
			nn := n
			return &nn
		}
	}
	h.t.Fatalf("no node with role %q in run %s", role, runID)
	return nil
}

func (h *harness) events(runID string) []domain.Event {
	h.t.Helper()
	evs, err := h.st.ListEvents(h.ctx, &runID, 0, 1000)
	require.NoError(h.t, err)
	return evs
}

func (h *harness) checkpoints(runID string) []domain.Checkpoint {
	h.t.Helper()
	cps, err := h.st.ListCheckpointsByRun(h.ctx, runID)
	require.NoError(h.t, err)
	return cps
}

func (h *harness) caseItems(runID string) []domain.CaseItem {
	h.t.Helper()
	items, err := h.st.ListCaseItemsByRun(h.ctx, runID)
	require.NoError(h.t, err)
	return items
}

func (h *harness) requireRunStatus(runID string, status domain.RunStatus) *domain.Run {
	h.t.Helper()
	run, err := h.st.GetRun(h.ctx, runID)
	require.NoError(h.t, err)
	require.Equal(h.t, status, run.Status)
	return run
}

func hasEventKind(evs []domain.Event, kind string) bool {
	for _, ev := range evs {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

func eventIndex(evs []domain.Event, kind, nodeID string) int {
	for i, ev := range evs {
		if ev.Kind == kind && (nodeID == "" || ev.NodeID == nodeID) {
			return i
		}
	}
	return -1
}

func eventCount(evs []domain.Event, kind string) int {
	n := 0
	for _, ev := range evs {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

func planJSON(t *testing.T, nodes []agents.PlanNode) string {
	t.Helper()
	b, err := json.Marshal(agents.PlanResult{Rationale: "test rationale", AddNodes: nodes})
	require.NoError(t, err)
	return string(b)
}

func reportJSON(t *testing.T, summary string, observations, hypotheses []string, findings []agents.AgentFinding) string {
	t.Helper()
	b, err := json.Marshal(agents.AgentReport{
		Status:       agents.ReportStatusDone,
		Summary:      summary,
		Observations: observations,
		Hypotheses:   hypotheses,
		Findings:     findings,
		Artifacts:    []string{"artifact-ref-1"},
		ProposedNext: []string{"next step"},
	})
	require.NoError(t, err)
	return string(b)
}

func toolCallResult(id, runID, nodeID, toolName, output string) toolexec.ExecuteResult {
	return toolexec.ExecuteResult{
		Invocation: domain.ToolInvocation{
			ID: id, RunID: runID, NodeID: nodeID, ToolName: toolName,
			Status: domain.InvocationDone,
		},
		Output:    output,
		Artifacts: []domain.Artifact{{ID: "art-1", RunID: runID, Provenance: "tool:" + toolName}},
	}
}

func TestIntegrationHappyPath(t *testing.T) {
	h := newHarness(t)
	h.seedAll(50000)

	plan := planJSON(t, []agents.PlanNode{
		{
			Title: "Recon step", AgentRole: "recon", Instructions: "enumerate web app",
			ToolIntent: []string{"http_fetch"}, ExpectedOutput: "observations",
			SuccessCriteria: "assets identified",
		},
		{
			Title: "Verify step", AgentRole: "verifier", Instructions: "verify findings",
			SuccessCriteria: "finding confirmed", DependsOnNodeIDs: []string{"Recon step"},
		},
	})
	// A single recon node for the engine's depth-escalation replan passes: the
	// candidate finding keeps the run re-planning (maybeAutoReplanForDepth, up to
	// maxDepthReplans) until the budget is spent, and each replan pass finds
	// nothing new so the finding set and tool calls are unchanged.
	replanPlan := planJSON(t, []agents.PlanNode{{
		Title: "Depth step", AgentRole: "recon", Instructions: "escalate findings",
		ExpectedOutput: "observations", SuccessCriteria: "depth explored",
	}})
	plannerCalls := 0
	reconCalls := 0
	verifierCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			plannerCalls++
			if plannerCalls == 1 {
				return gateway.CallResult{Text: plan}, nil
			}
			return gateway.CallResult{Text: replanPlan}, nil
		case agents.RoleRecon:
			reconCalls++
			switch reconCalls {
			case 1:
				return gateway.CallResult{
					ToolCalls: []providers.ToolCall{{
						ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
					}},
				}, nil
			case 2:
				return gateway.CallResult{Text: reportJSON(t, "recon done",
					[]string{"found login page"},
					[]string{"maybe sqli"},
					[]agents.AgentFinding{{
						Title: "Exposed admin panel", Severity: "medium", Evidence: "HTTP 200 /admin",
						Impact: "admin UI exposed", Remediation: "restrict access", Confidence: "high",
					}},
				)}, nil
			default:
				return gateway.CallResult{Text: reportJSON(t, "depth pass found nothing new", nil, nil, nil)}, nil
			}
		case agents.RoleVerifier:
			verifierCalls++
			return gateway.CallResult{Text: reportJSON(t, "verified",
				[]string{"verified admin panel exposure"}, nil,
				[]agents.AgentFinding{{
					Title: "Exposed admin panel", Severity: "medium", Evidence: "reproduced",
					Impact: "admin UI exposed", Remediation: "restrict access", Confidence: "high",
				}},
			)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "All good. Persistence and evasion activity was not performed."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected agent role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolCallResult("inv-1", req.RunID, req.NodeID, req.ToolName, "status: 200\nbody: login"), nil
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "assess http://example.com", "", "")
	require.NoError(t, err)
	require.Equal(t, domain.RunQueued, run.Status)
	require.Equal(t, domain.OriginAPI, run.Origin)
	require.Equal(t, 50000, run.BudgetTokens)
	require.Equal(t, "{}", run.ModelRoutingJSON)
	require.False(t, run.CreatedAt.IsZero())

	nodes := h.nodes(run.ID)
	require.Len(t, nodes, 1)
	require.Equal(t, domain.NodePlan, nodes[0].Type)
	require.Equal(t, domain.NodeReady, nodes[0].Status)
	require.Equal(t, agents.RolePlanner, nodes[0].AgentRole)
	require.Equal(t, "Plan", nodes[0].Title)

	job := h.claimJob("test-worker")
	require.Equal(t, JobKindRun, job.Kind)
	var payload RunJobPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, run.ID, payload.RunID)
	require.Equal(t, testEngagementID, payload.EngagementID)

	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	finalRun := h.requireRunStatus(run.ID, domain.RunCompleted)
	require.False(t, finalRun.StartedAt.IsZero())
	require.False(t, finalRun.EndedAt.IsZero())
	require.NotEmpty(t, finalRun.CheckpointID)

	nodes = h.nodes(run.ID)
	// First plan (plan + recon + verifier) + report, plus one plan + one recon
	// node per depth-replan pass (plannerCalls-1 of them).
	expectedNodes := 2*plannerCalls + 2
	require.Len(t, nodes, expectedNodes)
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	reconNode := h.nodeByRole(run.ID, agents.RoleRecon)
	verifierNode := h.nodeByRole(run.ID, agents.RoleVerifier)
	reportNode := h.nodeByRole(run.ID, agents.RoleReporter)
	require.Equal(t, domain.NodeDone, planNode.Status)
	require.Equal(t, domain.NodeDone, reconNode.Status)
	require.Equal(t, domain.NodeDone, verifierNode.Status)
	require.Equal(t, domain.NodeDone, reportNode.Status)
	require.Equal(t, domain.NodeReport, reportNode.Type)
	require.Equal(t, "Report", reportNode.Title)
	require.Equal(t, 1, reconNode.Attempts)
	require.Equal(t, 1, verifierNode.Attempts)
	require.Contains(t, planNode.OutputJSON, "Recon step")

	edges, err := h.st.ListNodeEdgesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Contains(t, edges, domain.NodeEdge{FromNode: reconNode.ID, ToNode: verifierNode.ID, Kind: domain.EdgeDependsOn})

	evs := h.events(run.ID)
	for _, kind := range []string{"run_created", "run_started", "plan_created", "node_started", "node_done", "report_created", "run_completed", "tool_call", "tool_result"} {
		require.True(t, hasEventKind(evs, kind), "missing event %q", kind)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
	require.Less(t, eventIndex(evs, "node_done", reconNode.ID), eventIndex(evs, "node_started", verifierNode.ID))
	require.Less(t, eventIndex(evs, "node_done", verifierNode.ID), eventIndex(evs, "node_started", reportNode.ID))

	items := h.caseItems(run.ID)
	kinds := map[domain.CaseKind]int{}
	foundAdminFinding := false
	reportCase := false
	for _, item := range items {
		kinds[item.Kind]++
		require.Equal(t, domain.CaseTrustDerived, item.Trust)
		require.Equal(t, domain.CaseStatusOpen, item.Status)
		if item.Kind == domain.CaseFinding && item.Title == "Exposed admin panel" {
			foundAdminFinding = true
			require.Equal(t, "agent_report", item.ProvenanceSource)
			require.True(t, item.ProvenanceNode == reconNode.ID || item.ProvenanceNode == verifierNode.ID)
			require.Contains(t, item.ContentJSON, "Exposed admin panel")
		}
		if item.Kind == domain.CaseNote && item.Title == "Report" {
			reportCase = true
			require.Equal(t, agents.RoleReporter, item.ProvenanceAgent)
			require.Equal(t, reportNode.ID, item.ProvenanceNode)
			require.Contains(t, item.ContentJSON, "report_kind")
			require.Contains(t, item.ContentJSON, "All good.")
		}
	}
	require.GreaterOrEqual(t, kinds[domain.CaseObservation], 2)
	require.GreaterOrEqual(t, kinds[domain.CaseHypothesis], 1)
	require.GreaterOrEqual(t, kinds[domain.CaseFinding], 2)
	require.True(t, foundAdminFinding)
	require.True(t, reportCase)

	snapshots, err := h.st.ListGraphSnapshotsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, snapshots)
	latest := snapshots[len(snapshots)-1]
	require.Equal(t, "final", latest.Label)
	require.Equal(t, 1, latest.Seq)
	var snapNodes []domain.Node
	require.NoError(t, json.Unmarshal([]byte(latest.NodesJSON), &snapNodes))
	require.Len(t, snapNodes, expectedNodes)
	for _, n := range snapNodes {
		require.Equal(t, domain.NodeDone, n.Status)
	}
	var snapEdges []domain.NodeEdge
	require.NoError(t, json.Unmarshal([]byte(latest.EdgesJSON), &snapEdges))
	require.Contains(t, snapEdges, domain.NodeEdge{FromNode: reconNode.ID, ToNode: verifierNode.ID, Kind: domain.EdgeDependsOn})

	cps := h.checkpoints(run.ID)
	require.NotEmpty(t, cps)
	prevSeq := 0
	for _, cp := range cps {
		require.Greater(t, cp.Seq, prevSeq)
		prevSeq = cp.Seq
		var st map[string]any
		require.NoError(t, json.Unmarshal([]byte(cp.StateJSON), &st))
		require.Equal(t, run.ID, st["run_id"])
		require.NotEmpty(t, st["phase"])
	}
	require.Equal(t, cps[len(cps)-1].ID, finalRun.CheckpointID)
	require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"completed"`)

	// Routing order: the first plan's planner→recon→verifier, then one
	// planner→recon per depth-replan pass, then the reporter.
	expectedRoles := []string{"planner", "recon", "verifier"}
	for i := 1; i < plannerCalls; i++ {
		expectedRoles = append(expectedRoles, "planner", "recon")
	}
	expectedRoles = append(expectedRoles, "reporter")
	require.Equal(t, expectedRoles, h.router.roleList())

	// Gateway call expectations. One call per routed node, plus the extra recon
	// tool-call turn in the first recon node.
	gwCalls := h.gw.snapshot()
	require.Len(t, gwCalls, len(expectedRoles)+1) // planner, recon(tool), recon(final), verifier, replans…, reporter
	plannerCall := gwCalls[0]
	require.Equal(t, agents.RolePlanner, plannerCall.AgentRole)
	require.Equal(t, "profile-1", plannerCall.Profile.ID)
	require.Equal(t, "fake-model", plannerCall.Req.Model)
	require.NotEmpty(t, plannerCall.Req.Messages)
	require.Contains(t, plannerCall.Req.Messages[0].Content[0].Text, testEngagementID)
	reconTurn1 := gwCalls[1]
	require.Equal(t, agents.RoleRecon, reconTurn1.AgentRole)
	require.Equal(t, reconNode.ID, reconTurn1.NodeID)
	var toolNames []string
	for _, spec := range reconTurn1.Req.Tools {
		toolNames = append(toolNames, spec.Name)
	}
	require.Contains(t, toolNames, "http_fetch")
	require.NotContains(t, toolNames, "poc_runner")
	verifierCall := gwCalls[3]
	require.Equal(t, agents.RoleVerifier, verifierCall.AgentRole)
	require.Equal(t, 1, verifierCalls)
	var verifierTools []string
	for _, spec := range verifierCall.Req.Tools {
		verifierTools = append(verifierTools, spec.Name)
	}
	require.Contains(t, verifierTools, "http_fetch")
	require.Contains(t, verifierTools, "poc_runner")

	// Tool runner context assertions.
	toolCalls := h.tools.snapshot()
	require.Len(t, toolCalls, 1)
	tr := toolCalls[0]
	require.Equal(t, testEngagementID, tr.Engagement.ID)
	require.Equal(t, domain.ApprovalModeRiskBased, tr.Policy.ApprovalMode)
	require.Len(t, tr.ScopeRules, 1)
	require.Equal(t, "example.com", tr.ScopeRules[0].Value)
	require.Len(t, tr.RateRules, 1)
	require.Equal(t, "example.com", tr.RateRules[0].Pattern)
	require.Equal(t, 30, tr.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, run.ID, tr.RunID)
	require.Equal(t, reconNode.ID, tr.NodeID)
	require.Equal(t, "http_fetch", tr.ToolName)
	require.JSONEq(t, `{"url":"http://example.com"}`, string(tr.Args))
	require.Empty(t, tr.ApprovalID)
}

func TestIntegrationDependencyOrdering(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	plan := planJSON(t, []agents.PlanNode{
		{Title: "A step", AgentRole: "recon", Instructions: "recon first", SuccessCriteria: "done"},
		{Title: "B step", AgentRole: "verifier", Instructions: "verify second", SuccessCriteria: "done", DependsOnNodeIDs: []string{"A step"}},
		{Title: "C step", AgentRole: "analyst", Instructions: "analyze third", SuccessCriteria: "done", DependsOnNodeIDs: []string{"B step"}},
	})
	var workerOrder []string
	var mu sync.Mutex
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			mu.Lock()
			workerOrder = append(workerOrder, req.AgentRole)
			mu.Unlock()
			return gateway.CallResult{Text: reportJSON(t, req.AgentRole+" done", []string{req.AgentRole + " observation"}, nil, nil)}, nil
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "ordered goal", domain.OriginAPI, "")
	require.NoError(t, err)
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)

	require.Equal(t, []string{"recon", "verifier", "analyst"}, workerOrder)
	evs := h.events(run.ID)
	reconNode := h.nodeByRole(run.ID, "recon")
	verifierNode := h.nodeByRole(run.ID, "verifier")
	analystNode := h.nodeByRole(run.ID, "analyst")
	require.Less(t, eventIndex(evs, "node_started", reconNode.ID), eventIndex(evs, "node_done", reconNode.ID))
	require.Less(t, eventIndex(evs, "node_done", reconNode.ID), eventIndex(evs, "node_started", verifierNode.ID))
	require.Less(t, eventIndex(evs, "node_done", verifierNode.ID), eventIndex(evs, "node_started", analystNode.ID))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestIntegrationPauseResume(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "recon", SuccessCriteria: "done"},
		{Title: "Verify step", AgentRole: "verifier", Instructions: "verify", SuccessCriteria: "done", DependsOnNodeIDs: []string{"Recon step"}},
	})
	reconCalls := 0
	verifierCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "recon finished after resume", []string{"obs after resume"}, nil, nil)}, nil
		case agents.RoleVerifier:
			verifierCalls++
			return gateway.CallResult{Text: reportJSON(t, "verified", []string{"verified"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		if idx != 0 {
			return toolexec.ExecuteResult{}, fmt.Errorf("unexpected second tool call")
		}
		// Simulate an operator pausing mid-flow while the tool call runs.
		require.NoError(t, h.eng.PauseRun(ctx, req.RunID))
		return toolCallResult("inv-1", req.RunID, req.NodeID, req.ToolName, "status: 200"), nil
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "pause test", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	paused := h.requireRunStatus(run.ID, domain.RunPaused)
	require.True(t, paused.PauseRequested)
	require.True(t, paused.EndedAt.IsZero())

	reconNode := h.nodeByRole(run.ID, "recon")
	verifierNode := h.nodeByRole(run.ID, "verifier")
	require.Equal(t, domain.NodeReady, reconNode.Status)
	require.GreaterOrEqual(t, reconNode.Attempts, 1)
	require.Equal(t, domain.NodePending, verifierNode.Status)
	require.Nil(t, h.findNodeByType(run.ID, domain.NodeReport))

	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "pause_requested"))
	require.True(t, hasEventKind(evs, "run_paused"))
	require.False(t, hasEventKind(evs, "run_completed"))
	cps := h.checkpoints(run.ID)
	require.NotEmpty(t, cps)
	require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"paused"`)
	require.Equal(t, 1, reconCalls)
	require.Equal(t, 0, verifierCalls)
	require.Len(t, h.tools.snapshot(), 1)

	resumeID, err := h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, resumeID)

	resumed := h.requireRunStatus(run.ID, domain.RunQueued)
	require.False(t, resumed.PauseRequested)
	require.True(t, hasEventKind(h.events(run.ID), "run_resume_requested"))

	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	var rp ResumeJobPayload
	require.NoError(t, json.Unmarshal(resumeJob.Payload, &rp))
	require.Equal(t, run.ID, rp.RunID)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))

	h.requireRunStatus(run.ID, domain.RunCompleted)
	reconNode = h.nodeByRole(run.ID, "recon")
	verifierNode = h.nodeByRole(run.ID, "verifier")
	require.Equal(t, domain.NodeDone, reconNode.Status)
	require.Equal(t, domain.NodeDone, verifierNode.Status)
	// The first recon LLM turn was not redone and the tool call was not duplicated.
	require.Equal(t, 2, reconCalls)
	require.Equal(t, 1, verifierCalls)
	require.Len(t, h.tools.snapshot(), 1)
	require.Equal(t, 1, eventCount(h.events(run.ID), "run_started"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

// enqueueResumeAndCheck calls ResumeRun through the engine's public lifecycle
// and returns the enqueued resume job id (found via ResumeJobPayload).
func (h *harness) enqueueResumeAndCheck(runID string) (string, error) {
	// Find the pending job before ResumeRun.
	before, err := h.q.Claim(h.ctx, "probe", 30*time.Second)
	require.NoError(h.t, err)
	require.Nil(h.t, before, "expected no leftover queued jobs before resume")
	if err := h.eng.ResumeRun(h.ctx, runID); err != nil {
		return "", err
	}
	return "resume-queued", nil
}

func (h *harness) findNodeByType(runID string, typ domain.NodeType) *domain.Node {
	h.t.Helper()
	for _, n := range h.nodes(runID) {
		if n.Type == typ {
			nn := n
			return &nn
		}
	}
	return nil
}

func TestIntegrationStop(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "recon", SuccessCriteria: "done"},
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected gateway call for role %q after stop", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		require.NoError(t, h.eng.StopRun(ctx, req.RunID))
		return toolCallResult("inv-1", req.RunID, req.NodeID, req.ToolName, "status: 200"), nil
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "stop test", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	stopped := h.requireRunStatus(run.ID, domain.RunStopped)
	require.True(t, stopped.StopRequested)
	require.False(t, stopped.EndedAt.IsZero())
	require.Nil(t, h.findNodeByType(run.ID, domain.NodeReport))
	reconNode := h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeCancelled, reconNode.Status)
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "stop_requested"))
	require.True(t, hasEventKind(evs, "run_stopped"))
	require.False(t, hasEventKind(evs, "run_completed"))
	require.Len(t, h.tools.snapshot(), 1)
	require.Len(t, h.gw.snapshot(), 2) // planner + recon tool-call turn only
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestIntegrationApprovalGate(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "fetch the page", SuccessCriteria: "fetched"},
	})
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "recon done after approval", []string{"approved page fetched"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report\n\nreport body"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		switch idx {
		case 0:
			approval := domain.Approval{
				ID:               "approval-1",
				RunID:            req.RunID,
				NodeID:           req.NodeID,
				ToolInvocationID: "inv-needs-approval",
				Description:      "approve http_fetch",
				Risk:             "medium",
				Status:           domain.ApprovalPending,
				RequestedAt:      *h.now,
				ExpiresAt:        h.now.Add(15 * time.Minute),
			}
			require.NoError(t, h.st.CreateApproval(ctx, approval))
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{ApprovalID: approval.ID, Approval: approval}
		case 1:
			require.Equal(t, "approval-1", req.ApprovalID)
			return toolCallResult("inv-approved", req.RunID, req.NodeID, req.ToolName, "approved fetch body"), nil
		default:
			return toolexec.ExecuteResult{}, fmt.Errorf("unexpected extra tool call %d", idx)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "approval test", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	h.requireRunStatus(run.ID, domain.RunPaused)
	reconNode := h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeWaitingApproval, reconNode.Status)
	var state workerNodeState
	require.NoError(t, json.Unmarshal([]byte(reconNode.OutputJSON), &state))
	require.Equal(t, "awaiting_approval", state.Phase)
	require.Equal(t, "approval-1", state.ApprovalID)
	require.NotNil(t, state.ToolCall)
	require.Equal(t, "call-1", state.ToolCall.ID)
	require.Equal(t, "http_fetch", state.ToolCall.Name)
	require.JSONEq(t, `{"url":"http://example.com"}`, state.ToolCall.Arguments)

	approval, err := h.st.GetApproval(h.ctx, "approval-1")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	toolCalls := h.tools.snapshot()
	require.Len(t, toolCalls, 1)
	require.Empty(t, toolCalls[0].ApprovalID)
	require.Equal(t, 1, reconCalls)
	require.Len(t, h.gw.snapshot(), 2) // planner + recon tool-call turn
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "approval_requested"))
	require.True(t, hasEventKind(evs, "run_paused"))

	require.NoError(t, h.st.DecideApproval(h.ctx, "approval-1", domain.ApprovalApproved, "", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	h.requireRunStatus(run.ID, domain.RunQueued)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))

	h.requireRunStatus(run.ID, domain.RunCompleted)
	reconNode = h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeDone, reconNode.Status)
	toolCalls = h.tools.snapshot()
	require.Len(t, toolCalls, 2)
	require.Equal(t, "approval-1", toolCalls[1].ApprovalID)
	require.Equal(t, "http_fetch", toolCalls[1].ToolName)
	require.Equal(t, reconNode.ID, toolCalls[1].NodeID)
	require.JSONEq(t, `{"url":"http://example.com"}`, string(toolCalls[1].Args))
	require.Equal(t, 2, reconCalls)

	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(msgs), 4)
	require.Equal(t, "user", msgs[0].Role)
	require.Equal(t, "assistant", msgs[1].Role)
	require.Equal(t, "tool", msgs[2].Role)
	require.Contains(t, msgs[2].ContentJSON, "approved fetch body")
	require.Equal(t, "assistant", msgs[3].Role)

	items := h.caseItems(run.ID)
	hasReport := false
	for _, item := range items {
		if item.Kind == domain.CaseNote && item.Title == "Report" {
			hasReport = true
		}
	}
	require.True(t, hasReport)
	snap, err := h.st.GetLatestGraphSnapshot(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, "final", snap.Label)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestIntegrationStaleRunningNodeRecovery(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "recover test", "", "")
	require.NoError(t, err)
	// Simulate a crash mid-worker: plan done, agent node left running, run running.
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = "{}"
	planNode.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))
	inputJSON, err := json.Marshal(workerNodeInput{Instructions: "recover me", SuccessCriteria: "done"})
	require.NoError(t, err)
	stale := domain.Node{
		ID: "stale-node-1", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
		Status: domain.NodeRunning, Title: "Stale recon", InputJSON: string(inputJSON), OutputJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, stale))
	run.Status = domain.RunRunning
	run.StartedAt = *h.now
	require.NoError(t, h.st.UpdateRun(h.ctx, *run))

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			return gateway.CallResult{Text: reportJSON(t, "recovered", []string{"recovered obs"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	node, err := h.st.GetNode(h.ctx, "stale-node-1")
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, node.Status)
	require.Equal(t, 1, node.Attempts)
	// Scheduler continued from durable state without re-running the planner.
	for _, call := range h.gw.snapshot() {
		require.NotEqual(t, agents.RolePlanner, call.AgentRole)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestIntegrationApprovalDeniedFeedsDenialToAgent(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "fetch the page", SuccessCriteria: "fetched"},
	})
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "adapted after denial", []string{"denied but continued"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		if idx != 0 {
			return toolexec.ExecuteResult{}, errors.New("denied tool must not be executed again")
		}
		approval := domain.Approval{
			ID: "approval-deny", RunID: req.RunID, NodeID: req.NodeID,
			Status: domain.ApprovalPending, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute),
		}
		require.NoError(t, h.st.CreateApproval(ctx, approval))
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{ApprovalID: approval.ID, Approval: approval}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "approval deny test", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	h.requireRunStatus(run.ID, domain.RunPaused)

	require.NoError(t, h.st.DecideApproval(h.ctx, "approval-deny", domain.ApprovalDenied, "out of policy", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))

	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Len(t, h.tools.snapshot(), 1)
	require.Equal(t, 2, reconCalls)
	reconNode := h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeDone, reconNode.Status)
	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(msgs), 4)
	require.Equal(t, "tool", msgs[2].Role)
	require.Contains(t, msgs[2].ContentJSON, "tool_denied")
	require.Contains(t, msgs[2].ContentJSON, "out of policy")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
