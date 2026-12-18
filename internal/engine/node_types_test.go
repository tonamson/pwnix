package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/verify"
)

func TestNodeTypeValidNewAndExisting(t *testing.T) {
	cases := map[domain.NodeType]string{
		domain.NodePlan:         "plan",
		domain.NodeAgent:        "agent",
		domain.NodeTool:         "tool",
		domain.NodeApprovalGate: "approval_gate",
		domain.NodeReport:       "report",
		domain.NodeSession:      "session",
		domain.NodeVM:           "vm",
		domain.NodeExperiment:   "experiment",
		domain.NodeVerification: "verification",
		domain.NodeCleanup:      "cleanup",
		domain.NodeReportRender: "report_render",
	}
	for typ, want := range cases {
		require.True(t, typ.Valid(), "expected %q to be valid", typ)
		require.Equal(t, want, string(typ))
	}
	require.False(t, domain.NodeType("").Valid())
	require.False(t, domain.NodeType("bogus").Valid())

	// Persistence accepts the new node types unchanged (store round-trip).
	h := newHarness(t)
	h.seedEngagement()
	run := domain.Run{
		ID: "run-node-types", EngagementID: testEngagementID, Goal: "types",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	for i, typ := range []domain.NodeType{
		domain.NodeSession, domain.NodeVM, domain.NodeExperiment,
		domain.NodeVerification, domain.NodeCleanup, domain.NodeReportRender,
	} {
		ts := h.now.Add(time.Duration(i+1) * time.Second)
		require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
			ID: "node-" + string(typ), RunID: run.ID, Type: typ, Status: domain.NodePending,
			Title: string(typ), InputJSON: "{}", OutputJSON: "{}", CreatedAt: ts, UpdatedAt: ts,
		}))
	}
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, nodes, 6)
	for _, n := range nodes {
		require.True(t, n.Type.Valid(), "store round-trip type %q must stay valid", n.Type)
	}
}

// seedEngineNodeRun creates a queued run whose plan and report nodes are
// already done, so the scheduler executes only the supplied ready nodes and
// finalizes the run afterwards.
func seedEngineNodeRun(t *testing.T, h *harness, runID string, nodes []domain.Node) *domain.Run {
	t.Helper()
	now := *h.now
	run := domain.Run{
		ID: runID, EngagementID: testEngagementID, Goal: "engine node test",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
		ID: runID + "-plan", RunID: runID, Type: domain.NodePlan, AgentRole: agents.RolePlanner,
		Status: domain.NodeDone, Title: "Plan", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
		ID: runID + "-report", RunID: runID, Type: domain.NodeReport, AgentRole: agents.RoleReporter,
		Status: domain.NodeDone, Title: "Report", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
	}))
	for i := range nodes {
		n := nodes[i]
		n.RunID = runID
		if n.CreatedAt.IsZero() {
			n.CreatedAt = now.Add(time.Duration(i+2) * time.Second)
		}
		if n.UpdatedAt.IsZero() {
			n.UpdatedAt = n.CreatedAt
		}
		if n.Title == "" {
			n.Title = string(n.Type)
		}
		if n.InputJSON == "" {
			n.InputJSON = "{}"
		}
		if n.OutputJSON == "" {
			n.OutputJSON = "{}"
		}
		require.NoError(t, h.st.CreateNode(h.ctx, n))
	}
	return &run
}

type verificationRunnerCall struct {
	runID     string
	nodeID    string
	inputJSON string
}

type fakeVerificationRunner struct {
	mu    sync.Mutex
	calls []verificationRunnerCall
	fn    func(ctx context.Context, runID, nodeID, inputJSON string) (verify.POCRun, error)
}

func (f *fakeVerificationRunner) Replay(ctx context.Context, runID, nodeID, inputJSON string) (verify.POCRun, error) {
	f.mu.Lock()
	f.calls = append(f.calls, verificationRunnerCall{runID: runID, nodeID: nodeID, inputJSON: inputJSON})
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return verify.POCRun{}, errors.New("fake verification runner: no function configured")
	}
	return fn(ctx, runID, nodeID, inputJSON)
}

func (f *fakeVerificationRunner) snapshot() []verificationRunnerCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]verificationRunnerCall(nil), f.calls...)
}

func TestVerificationNodeUsesRunner(t *testing.T) {
	t.Run("runner result persisted and written as node output JSON", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		const nodeID = "verify-node"
		const inputJSON = `{"poc_id":"poc-1","finding_id":"finding-1","mode":"lab_replica"}`
		run := seedEngineNodeRun(t, h, "run-verify-1", []domain.Node{{
			ID: nodeID, Type: domain.NodeVerification, Status: domain.NodeReady, Title: "Verify finding",
			InputJSON: inputJSON,
		}})
		svc := &verify.Service{Store: h.st, Now: func() time.Time { return *h.now }, MinLabReplays: 1}
		finding, err := svc.CreateFinding(h.ctx, domain.Finding{
			EngagementID: testEngagementID, RunID: run.ID, NodeID: nodeID,
			Title: "Verified issue", Severity: domain.SeverityHigh, Status: domain.FindingStatusCandidate,
			Summary: "summary", Impact: "impact", Remediation: "fix",
		})
		require.NoError(t, err)
		const expectedCheck = `{"kind":"marker","value":"PWNED"}`
		poc, err := svc.SubmitPOC(h.ctx, domain.POC{
			FindingID: finding.ID, Title: "PoC", Language: domain.POCLanguagePython,
			ScriptArtifactID: "art-script-1", Entrypoint: "poc.py", ExpectedCheckJSON: expectedCheck,
		})
		require.NoError(t, err)

		runner := &fakeVerificationRunner{fn: func(ctx context.Context, runID, nodeID, gotInput string) (verify.POCRun, error) {
			return svc.RecordPOCRun(ctx, domain.POCRun{
				POCID: poc.ID, FindingID: finding.ID, RunID: runID,
				Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
			})
		}}
		h.eng.VerificationRunner = runner

		require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
		calls := runner.snapshot()
		require.Len(t, calls, 1)
		require.Equal(t, run.ID, calls[0].runID)
		require.Equal(t, nodeID, calls[0].nodeID)
		require.Equal(t, inputJSON, calls[0].inputJSON)

		node, err := h.st.GetNode(h.ctx, nodeID)
		require.NoError(t, err)
		require.Equal(t, domain.NodeDone, node.Status)
		var out verify.POCRun
		require.NoError(t, json.Unmarshal([]byte(node.OutputJSON), &out))
		require.Equal(t, domain.POCRunResultPass, out.Result)
		require.Equal(t, domain.POCRunModeLabReplica, out.Mode)
		require.Equal(t, poc.ID, out.POCID)
		require.Equal(t, finding.ID, out.FindingID)
		require.NotEmpty(t, out.ID)
		require.Equal(t, verify.VerificationHash(poc.ID, "art-script-1", expectedCheck), out.VerificationHash)

		stored, err := h.st.GetPOCRun(h.ctx, out.ID)
		require.NoError(t, err)
		require.Equal(t, out.Result, stored.Result)
		gotFinding, err := h.st.GetFinding(h.ctx, finding.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusVerified, gotFinding.Status)

		evs := h.events(run.ID)
		require.GreaterOrEqual(t, eventCount(evs, "node_started"), 1)
		require.GreaterOrEqual(t, eventCount(evs, "node_done"), 1)
		require.GreaterOrEqual(t, eventIndex(evs, "node_started", nodeID), 0)
		require.GreaterOrEqual(t, eventIndex(evs, "node_done", nodeID), 0)
		for _, ev := range evs {
			if ev.Kind == "node_done" && ev.NodeID == nodeID {
				payload := cleanupEventPayload(t, ev)
				require.Equal(t, "pass", payload["result"])
				require.Equal(t, out.ID, payload["poc_run_id"])
			}
		}
		require.True(t, hasEventKind(evs, "poc_replayed"))
		require.True(t, hasEventKind(evs, "finding_verified"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("nil runner fails node closed", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-verify-nil", []domain.Node{{
			ID: "verify-nil-node", Type: domain.NodeVerification, Status: domain.NodeReady, InputJSON: "{}",
		}})
		h.eng.VerificationRunner = nil
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "verification runner is not configured")
		node, gerr := h.st.GetNode(h.ctx, "verify-nil-node")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		got, gerr := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.RunFailed, got.Status)
		require.True(t, hasEventKind(h.events(run.ID), "node_failed"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("runner error fails node and redacts secret text", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-verify-err", []domain.Node{{
			ID: "verify-err-node", Type: domain.NodeVerification, Status: domain.NodeReady, InputJSON: "{}",
		}})
		runner := &fakeVerificationRunner{fn: func(ctx context.Context, runID, nodeID, inputJSON string) (verify.POCRun, error) {
			return verify.POCRun{}, errors.New("replay exploded password=" + cleanupTestSecret)
		}}
		h.eng.VerificationRunner = runner
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "replay exploded")
		require.NotContains(t, err.Error(), cleanupTestSecret)
		node, gerr := h.st.GetNode(h.ctx, "verify-err-node")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		evs := h.events(run.ID)
		require.True(t, hasEventKind(evs, "node_failed"))
		for _, ev := range evs {
			require.NotContains(t, ev.PayloadJSON, cleanupTestSecret)
		}
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("invalid input JSON fails node without invoking runner", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-verify-bad-input", []domain.Node{{
			ID: "verify-bad-input", Type: domain.NodeVerification, Status: domain.NodeReady, InputJSON: "{not-json",
		}})
		runner := &fakeVerificationRunner{}
		h.eng.VerificationRunner = runner
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid input JSON")
		require.Empty(t, runner.snapshot())
		node, gerr := h.st.GetNode(h.ctx, "verify-bad-input")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func TestUnknownNodeHandlerFailsNode(t *testing.T) {
	t.Run("session node without handler fails clearly", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-session-missing", []domain.Node{{
			ID: "session-missing-node", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}",
		}})
		h.eng.NodeHandlers = nil
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "no node handler registered")
		require.Contains(t, err.Error(), "session")
		node, gerr := h.st.GetNode(h.ctx, "session-missing-node")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		got, gerr := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.RunFailed, got.Status)
		require.True(t, hasEventKind(h.events(run.ID), "node_failed"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("registered handlers dispatch session vm experiment and report_render", func(t *testing.T) {
		for _, typ := range []domain.NodeType{
			domain.NodeSession, domain.NodeVM, domain.NodeExperiment, domain.NodeReportRender,
		} {
			t.Run(string(typ), func(t *testing.T) {
				h := newHarness(t)
				h.seedEngagement()
				h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
				runID := "run-handler-" + string(typ) + "-" + uuid.NewString()
				nodeID := "handler-node-" + string(typ)
				run := seedEngineNodeRun(t, h, runID, []domain.Node{{
					ID: nodeID, Type: typ, Status: domain.NodeReady, Title: "Handler node",
					InputJSON: `{"step":"go"}`,
				}})
				var mu sync.Mutex
				var handled []domain.Node
				h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
					typ: NodeHandlerFunc(func(ctx context.Context, gotRun domain.Run, gotNode domain.Node) error {
						mu.Lock()
						handled = append(handled, gotNode)
						mu.Unlock()
						require.Equal(t, run.ID, gotRun.ID)
						return nil
					}),
				}
				require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
				mu.Lock()
				require.Len(t, handled, 1)
				require.Equal(t, nodeID, handled[0].ID)
				require.Equal(t, typ, handled[0].Type)
				mu.Unlock()

				node, err := h.st.GetNode(h.ctx, nodeID)
				require.NoError(t, err)
				require.Equal(t, domain.NodeDone, node.Status)
				var out map[string]any
				require.NoError(t, json.Unmarshal([]byte(node.OutputJSON), &out))
				require.Equal(t, "done", out["status"])
				require.Equal(t, string(typ), out["node_type"])
				evs := h.events(run.ID)
				require.Equal(t, 1, eventCount(evs, "node_started"))
				require.True(t, eventIndex(evs, "node_done", nodeID) >= 0)
				require.NoError(t, h.st.VerifyEventChain(h.ctx))

				var metric string
				switch typ {
				case domain.NodeSession:
					metric = domain.CapMetricSessions
				case domain.NodeVM:
					metric = domain.CapMetricVMs
				}
				if metric != "" {
					count, cerr := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, metric)
					require.NoError(t, cerr)
					require.Equal(t, 1, count)
				}
			})
		}
	})

	t.Run("cleanup node drains cleanup actions and writes report output", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-cleanup-node", []domain.Node{{
			ID: "cleanup-node", Type: domain.NodeCleanup, Status: domain.NodeReady, InputJSON: "{}",
		}})
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-node-action", RunID: run.ID, Kind: domain.CleanupKindPersistence,
		})
		exec := &fakeCleanupExecutor{fn: func(ctx context.Context, action domain.CleanupAction) (string, string, error) {
			return "art-cleanup-node", `{"verified":true}`, nil
		}}
		h.eng.Cleanup = &CleanupOrchestrator{
			Store: h.st,
			Executors: map[domain.CleanupKind]CleanupExecutor{
				domain.CleanupKindPersistence: exec,
			},
			Now: func() time.Time { return *h.now },
		}
		require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
		node, err := h.st.GetNode(h.ctx, "cleanup-node")
		require.NoError(t, err)
		require.Equal(t, domain.NodeDone, node.Status)
		var report CleanupReport
		require.NoError(t, json.Unmarshal([]byte(node.OutputJSON), &report))
		require.Equal(t, run.ID, report.RunID)
		require.Len(t, report.Actions, 1)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.Contains(t, report.AttestationJSON, `"all_done":true`)
		action, err := h.st.GetCleanupAction(h.ctx, "clean-node-action")
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, action.Status)
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_action"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("cleanup node fails closed without orchestrator or on failed action", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-cleanup-node-missing", []domain.Node{{
			ID: "cleanup-node-missing", Type: domain.NodeCleanup, Status: domain.NodeReady, InputJSON: "{}",
		}})
		h.eng.Cleanup = nil
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cleanup orchestrator is not configured")
		node, gerr := h.st.GetNode(h.ctx, "cleanup-node-missing")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		h2 := newHarness(t)
		h2.seedEngagement()
		run2 := seedEngineNodeRun(t, h2, "run-cleanup-node-fail", []domain.Node{{
			ID: "cleanup-node-fail", Type: domain.NodeCleanup, Status: domain.NodeReady, InputJSON: "{}",
		}})
		seedCleanupAction(t, h2, domain.CleanupAction{
			ID: "clean-node-fail-action", RunID: run2.ID, Kind: domain.CleanupKindPersistence,
		})
		exec := &fakeCleanupExecutor{fn: func(ctx context.Context, action domain.CleanupAction) (string, string, error) {
			return "", "", errors.New("cleanup node action failed")
		}}
		h2.eng.Cleanup = &CleanupOrchestrator{
			Store: h2.st,
			Executors: map[domain.CleanupKind]CleanupExecutor{
				domain.CleanupKindPersistence: exec,
			},
			Now: func() time.Time { return *h2.now },
		}
		err = h2.eng.ExecuteRun(h2.ctx, run2.ID)
		require.Error(t, err)
		node2, gerr := h2.st.GetNode(h2.ctx, "cleanup-node-fail")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node2.Status)
		var failedReport CleanupReport
		require.NoError(t, json.Unmarshal([]byte(node2.OutputJSON), &failedReport))
		require.Contains(t, failedReport.AttestationJSON, `"all_done":false`)
		require.True(t, hasEventKind(h2.events(run2.ID), "cleanup_failed"))
		require.NoError(t, h2.st.VerifyEventChain(h2.ctx))
	})

	t.Run("invalid handler input JSON fails without side effect", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-handler-bad-input", []domain.Node{{
			ID: "handler-bad-input", Type: domain.NodeExperiment, Status: domain.NodeReady, InputJSON: "{bad",
		}})
		called := false
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeExperiment: NodeHandlerFunc(func(ctx context.Context, run domain.Run, node domain.Node) error {
				called = true
				return nil
			}),
		}
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid input JSON")
		require.False(t, called)
		node, gerr := h.st.GetNode(h.ctx, "handler-bad-input")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func seedCapsPolicy(t *testing.T, h *harness, capsJSON string) {
	t.Helper()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
		CapsJSON:              capsJSON,
		UpdatedAt:             *h.now,
	}))
}

func TestSessionVMNodeCapsIncrementAndFailClosed(t *testing.T) {
	handler := func(calls *int) NodeHandler {
		return NodeHandlerFunc(func(ctx context.Context, run domain.Run, node domain.Node) error {
			*calls = *calls + 1
			return nil
		})
	}

	t.Run("sessions and vms caps increment once then cap_reached pauses run", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		seedCapsPolicy(t, h, `{"max_sessions":1,"max_vms":1}`)
		h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
		calls := 0
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeSession: handler(&calls),
			domain.NodeVM:      handler(&calls),
		}

		run1 := seedEngineNodeRun(t, h, "run-cap-sess-1", []domain.Node{
			{ID: "sess-node-1", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}"},
			{ID: "sess-node-2", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}"},
		})
		require.NoError(t, h.eng.ExecuteRun(h.ctx, run1.ID))
		require.Equal(t, 1, calls, "cap exceeded must not invoke handler for second session")
		node1, err := h.st.GetNode(h.ctx, "sess-node-1")
		require.NoError(t, err)
		require.Equal(t, domain.NodeDone, node1.Status)
		node2, err := h.st.GetNode(h.ctx, "sess-node-2")
		require.NoError(t, err)
		require.Equal(t, domain.NodeReady, node2.Status)
		count, err := h.st.GetCapCounter(h.ctx, testEngagementID, run1.ID, domain.CapMetricSessions)
		require.NoError(t, err)
		require.Equal(t, 1, count)
		gotRun1, err := h.st.GetRun(h.ctx, run1.ID)
		require.NoError(t, err)
		require.Equal(t, domain.RunPaused, gotRun1.Status)
		evs1 := h.events(run1.ID)
		require.Equal(t, 1, eventCount(evs1, "cap_reached"))
		require.True(t, hasEventKind(evs1, "run_paused"))
		var capPayload map[string]any
		for _, ev := range evs1 {
			if ev.Kind == "cap_reached" {
				capPayload = cleanupEventPayload(t, ev)
			}
		}
		require.Equal(t, run1.ID, capPayload["run_id"])
		require.Equal(t, "sess-node-2", capPayload["node_id"])
		require.Equal(t, domain.CapMetricSessions, capPayload["metric"])
		require.Equal(t, float64(1), capPayload["limit"])
		require.Equal(t, float64(2), capPayload["value"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		run2 := seedEngineNodeRun(t, h, "run-cap-vm-1", []domain.Node{
			{ID: "vm-node-1", Type: domain.NodeVM, Status: domain.NodeReady, InputJSON: "{}"},
			{ID: "vm-node-2", Type: domain.NodeVM, Status: domain.NodeReady, InputJSON: "{}"},
		})
		require.NoError(t, h.eng.ExecuteRun(h.ctx, run2.ID))
		require.Equal(t, 2, calls, "cap exceeded must not invoke handler for second VM")
		count, err = h.st.GetCapCounter(h.ctx, testEngagementID, run2.ID, domain.CapMetricVMs)
		require.NoError(t, err)
		require.Equal(t, 1, count)
		gotRun2, err := h.st.GetRun(h.ctx, run2.ID)
		require.NoError(t, err)
		require.Equal(t, domain.RunPaused, gotRun2.Status)
		var vmMetric any
		for _, ev := range h.events(run2.ID) {
			if ev.Kind == "cap_reached" {
				vmMetric = cleanupEventPayload(t, ev)["metric"]
			}
		}
		require.Equal(t, domain.CapMetricVMs, vmMetric)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("counter error fails closed without invoking handler", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-cap-error", []domain.Node{{
			ID: "sess-cap-error", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}",
		}})
		called := false
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeSession: NodeHandlerFunc(func(ctx context.Context, run domain.Run, node domain.Node) error {
				called = true
				return nil
			}),
		}
		h.eng.Caps = &policy.CapTracker{} // nil Store fails closed
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap check failed")
		require.False(t, called)
		node, gerr := h.st.GetNode(h.ctx, "sess-cap-error")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		got, gerr := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.RunFailed, got.Status)
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_counter_error"))
		require.False(t, hasEventKind(evs, "cap_reached"))
		var payload map[string]any
		for _, ev := range evs {
			if ev.Kind == "cap_counter_error" {
				payload = cleanupEventPayload(t, ev)
			}
		}
		require.Equal(t, domain.CapMetricSessions, payload["metric"])
		require.Contains(t, payload["error"], "store is not configured")
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("missing cap tracker fails closed without invoking handler", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		run := seedEngineNodeRun(t, h, "run-cap-missing-tracker", []domain.Node{{
			ID: "vm-cap-missing", Type: domain.NodeVM, Status: domain.NodeReady, InputJSON: "{}",
		}})
		called := false
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeVM: NodeHandlerFunc(func(ctx context.Context, run domain.Run, node domain.Node) error {
				called = true
				return nil
			}),
		}
		h.eng.Caps = nil
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap tracker is not configured")
		require.False(t, called)
		evs := h.events(run.ID)
		require.True(t, hasEventKind(evs, "cap_counter_error"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("resumed node with persisted cap reservation is not double incremented", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		seedCapsPolicy(t, h, `{"max_sessions":1}`)
		run := seedEngineNodeRun(t, h, "run-cap-resume", []domain.Node{{
			ID: "sess-resume", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}",
			OutputJSON: `{"cap_reserved":"sessions"}`,
		}})
		// Simulate a crash after the original reservation was counted.
		_, err := h.st.IncrementCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricSessions, 1, 1, *h.now)
		require.NoError(t, err)
		h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
		calls := 0
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeSession: handler(&calls),
		}
		require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
		require.Equal(t, 1, calls)
		node, gerr := h.st.GetNode(h.ctx, "sess-resume")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeDone, node.Status)
		count, gerr := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricSessions)
		require.NoError(t, gerr)
		require.Equal(t, 1, count)
		evs := h.events(run.ID)
		require.False(t, hasEventKind(evs, "cap_reached"))
		require.False(t, hasEventKind(evs, "cap_counter_error"))
	})
}
