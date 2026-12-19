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

	"rtresearch/internal/agents"
	"rtresearch/internal/approval"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

func newCapsHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.seedAll(0)
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
	return h
}

func findEventPayload(t *testing.T, evs []domain.Event, kind string) map[string]any {
	t.Helper()
	for _, ev := range evs {
		if ev.Kind == kind {
			return cleanupEventPayload(t, ev)
		}
	}
	t.Fatalf("event kind %q not found", kind)
	return nil
}

func TestCapsPauseRunWithCapReachedEvent(t *testing.T) {
	t.Run("actions cap pauses before second tool side effect", func(t *testing.T) {
		h := newCapsHarness(t)
		seedCapsPolicy(t, h, `{"max_actions":1}`)
		plan := planJSON(t, []agents.PlanNode{
			{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "call twice", SuccessCriteria: "done"},
		})
		reconTurns := 0
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RolePlanner:
				return gateway.CallResult{Text: plan}, nil
			case agents.RoleRecon:
				reconTurns++
				if reconTurns == 1 {
					return gateway.CallResult{ToolCalls: []providers.ToolCall{{
						ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com/1"}`,
					}}}, nil
				}
				if reconTurns == 2 {
					return gateway.CallResult{ToolCalls: []providers.ToolCall{{
						ID: "call-2", Name: "http_fetch", Arguments: `{"url":"http://example.com/2"}`,
					}}}, nil
				}
				return gateway.CallResult{}, fmt.Errorf("unexpected extra model turn %d", reconTurns)
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{
				Invocation: domain.ToolInvocation{
					ID: fmt.Sprintf("inv-%d", idx), RunID: req.RunID, NodeID: req.NodeID,
					ToolName: req.ToolName, Status: domain.InvocationDone,
				},
				Output: "ok",
			}, nil
		}
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "actions cap", domain.OriginAPI, "")
		require.NoError(t, err)
		require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))

		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Len(t, h.tools.snapshot(), 1, "second tool must not execute after cap exceeded")
		count, err := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, count)
		reconNode := h.nodeByRole(run.ID, agents.RoleRecon)
		require.Equal(t, domain.NodeReady, reconNode.Status, "paused running node is reset ready without failing")
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_reached"))
		require.Equal(t, 1, eventCount(evs, "run_paused"))
		payload := findEventPayload(t, evs, "cap_reached")
		require.Equal(t, run.ID, payload["run_id"])
		require.Equal(t, reconNode.ID, payload["node_id"])
		require.Equal(t, domain.CapMetricActions, payload["metric"])
		require.Equal(t, float64(1), payload["limit"])
		require.Equal(t, float64(2), payload["value"])
		require.Equal(t, "cap_reached", findEventPayload(t, evs, "run_paused")["reason"])
		require.False(t, hasEventKind(evs, "cap_counter_error"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("time box cap pauses at tool boundary", func(t *testing.T) {
		h := newCapsHarness(t)
		seedCapsPolicy(t, h, `{"time_box_minutes":1}`)
		plan := planJSON(t, []agents.PlanNode{
			{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "call once", SuccessCriteria: "done"},
		})
		reconTurns := 0
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RolePlanner:
				return gateway.CallResult{Text: plan}, nil
			case agents.RoleRecon:
				reconTurns++
				*h.now = h.now.Add(2 * time.Minute)
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-timebox", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			t.Fatalf("tool must not execute when time box cap is exceeded")
			return toolexec.ExecuteResult{}, nil
		}
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "timebox cap", domain.OriginAPI, "")
		require.NoError(t, err)
		require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Equal(t, 1, reconTurns)
		require.Empty(t, h.tools.snapshot())
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_reached"))
		payload := findEventPayload(t, evs, "cap_reached")
		require.Equal(t, run.ID, payload["run_id"])
		require.Equal(t, domain.CapMetricTimeBox, payload["metric"])
		require.Equal(t, float64(1), payload["limit"])
		require.Equal(t, float64(2), payload["value"])
		require.NotEmpty(t, payload["node_id"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("max tokens cap pauses after model usage response", func(t *testing.T) {
		h := newCapsHarness(t)
		seedCapsPolicy(t, h, `{"max_tokens":5}`)
		plan := planJSON(t, []agents.PlanNode{
			{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "call once", SuccessCriteria: "done"},
		})
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			if req.AgentRole == agents.RolePlanner {
				return gateway.CallResult{Text: plan, Usage: providers.Usage{TotalTokens: 10}}, nil
			}
			return gateway.CallResult{}, fmt.Errorf("gateway must not be called after max_tokens cap")
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			t.Fatalf("tool must not execute after max_tokens cap")
			return toolexec.ExecuteResult{}, nil
		}
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "max tokens cap", domain.OriginAPI, "")
		require.NoError(t, err)
		require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Empty(t, h.tools.snapshot())
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_reached"))
		payload := findEventPayload(t, evs, "cap_reached")
		require.Equal(t, run.ID, payload["run_id"])
		require.Equal(t, domain.CapMetricTokens, payload["metric"])
		require.Equal(t, float64(5), payload["limit"])
		require.Equal(t, float64(10), payload["value"])
		require.NotEmpty(t, payload["node_id"])
		require.Equal(t, "cap_reached", findEventPayload(t, evs, "run_paused")["reason"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("max tokens boundary pauses before next step using recorded usage", func(t *testing.T) {
		h := newCapsHarness(t)
		seedCapsPolicy(t, h, `{"max_tokens":5}`)
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "max tokens boundary", domain.OriginAPI, "")
		require.NoError(t, err)
		_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
			RunID: run.ID, AgentRole: agents.RolePlanner, ProviderProfileID: "profile-1",
			Protocol: domain.ProtocolOpenAIChat, Model: "fake-model", TotalTokens: 7, CreatedAt: *h.now,
		})
		require.NoError(t, err)
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			t.Fatalf("gateway must not be called when max_tokens already reached")
			return gateway.CallResult{}, errors.New("no call")
		}
		require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Empty(t, h.gw.snapshot())
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_reached"))
		payload := findEventPayload(t, evs, "cap_reached")
		require.Equal(t, domain.CapMetricTokens, payload["metric"])
		require.Equal(t, float64(5), payload["limit"])
		require.Equal(t, float64(7), payload["value"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("forced counter store error fails closed without tool execution", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		seedCapsPolicy(t, h, `{"max_actions":10}`)
		h.eng.Caps = &policy.CapTracker{} // nil Store fails closed
		plan := planJSON(t, []agents.PlanNode{
			{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "call once", SuccessCriteria: "done"},
		})
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RolePlanner:
				return gateway.CallResult{Text: plan}, nil
			case agents.RoleRecon:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-error", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			t.Fatalf("tool must not execute when cap counter store fails")
			return toolexec.ExecuteResult{}, nil
		}
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "counter error", domain.OriginAPI, "")
		require.NoError(t, err)
		job := h.claimJob("test-worker")
		err = h.eng.HandleJob(h.ctx, *job)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap check failed")
		final := h.requireRunStatus(run.ID, domain.RunFailed)
		require.Contains(t, final.Error, "cap check failed")
		reconNode := h.nodeByRole(run.ID, agents.RoleRecon)
		require.Equal(t, domain.NodeFailed, reconNode.Status)
		require.Empty(t, h.tools.snapshot())
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_counter_error"))
		require.False(t, hasEventKind(evs, "cap_reached"))
		payload := findEventPayload(t, evs, "cap_counter_error")
		require.Equal(t, domain.CapMetricActions, payload["metric"])
		require.Contains(t, payload["error"], "store is not configured")
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("closed tracker store fails closed", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		seedCapsPolicy(t, h, `{"max_actions":10}`)
		bad, err := store.Open(h.ctx, filepath.Join(t.TempDir(), "closed-caps.db"))
		require.NoError(t, err)
		require.NoError(t, bad.Close())
		h.eng.Caps = &policy.CapTracker{Store: bad, Now: func() time.Time { return *h.now }}
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			t.Fatalf("gateway must not be called with broken tracker store")
			return gateway.CallResult{}, errors.New("no call")
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			t.Fatalf("tool must not execute with broken tracker store")
			return toolexec.ExecuteResult{}, nil
		}
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "closed store", domain.OriginAPI, "")
		require.NoError(t, err)
		err = h.eng.HandleJob(h.ctx, *h.claimJob("test-worker"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap check failed")
		final := h.requireRunStatus(run.ID, domain.RunFailed)
		require.NotEmpty(t, final.Error)
		require.Empty(t, h.tools.snapshot())
		evs := h.events(run.ID)
		require.True(t, hasEventKind(evs, "cap_counter_error"))
		require.False(t, hasEventKind(evs, "cap_reached"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func TestCapsSessionVMHandlerPaths(t *testing.T) {
	handler := func(calls *int) NodeHandler {
		return NodeHandlerFunc(func(ctx context.Context, run domain.Run, node domain.Node) error {
			*calls = *calls + 1
			return nil
		})
	}
	t.Run("sessions and vms caps pause without handler side effect", func(t *testing.T) {
		h := newCapsHarness(t)
		seedCapsPolicy(t, h, `{"max_sessions":1,"max_vms":1}`)
		calls := 0
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeSession: handler(&calls),
			domain.NodeVM:      handler(&calls),
		}
		sessRun := seedEngineNodeRun(t, h, "run-cap-sess-v2", []domain.Node{
			{ID: "sess-cap-1", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}"},
			{ID: "sess-cap-2", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}"},
		})
		require.NoError(t, h.eng.ExecuteRun(h.ctx, sessRun.ID))
		require.Equal(t, 1, calls)
		node2, err := h.st.GetNode(h.ctx, "sess-cap-2")
		require.NoError(t, err)
		require.Equal(t, domain.NodeReady, node2.Status)
		sessEvents := h.events(sessRun.ID)
		require.Equal(t, 1, eventCount(sessEvents, "cap_reached"))
		require.Equal(t, domain.CapMetricSessions, findEventPayload(t, sessEvents, "cap_reached")["metric"])
		require.Equal(t, "sess-cap-2", findEventPayload(t, sessEvents, "cap_reached")["node_id"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		vmRun := seedEngineNodeRun(t, h, "run-cap-vm-v2", []domain.Node{
			{ID: "vm-cap-1", Type: domain.NodeVM, Status: domain.NodeReady, InputJSON: "{}"},
			{ID: "vm-cap-2", Type: domain.NodeVM, Status: domain.NodeReady, InputJSON: "{}"},
		})
		require.NoError(t, h.eng.ExecuteRun(h.ctx, vmRun.ID))
		require.Equal(t, 2, calls)
		vmEvents := h.events(vmRun.ID)
		require.Equal(t, 1, eventCount(vmEvents, "cap_reached"))
		require.Equal(t, domain.CapMetricVMs, findEventPayload(t, vmEvents, "cap_reached")["metric"])
		require.Equal(t, "vm-cap-2", findEventPayload(t, vmEvents, "cap_reached")["node_id"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
	t.Run("handler counter error fails closed", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		h.eng.Caps = &policy.CapTracker{}
		calls := 0
		h.eng.NodeHandlers = map[domain.NodeType]NodeHandler{
			domain.NodeSession: handler(&calls),
		}
		run := seedEngineNodeRun(t, h, "run-cap-handler-error", []domain.Node{
			{ID: "sess-error-node", Type: domain.NodeSession, Status: domain.NodeReady, InputJSON: "{}"},
		})
		err := h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap check failed")
		require.Equal(t, 0, calls)
		node, gerr := h.st.GetNode(h.ctx, "sess-error-node")
		require.NoError(t, gerr)
		require.Equal(t, domain.NodeFailed, node.Status)
		failed := h.requireRunStatus(run.ID, domain.RunFailed)
		require.Contains(t, failed.Error, "cap check failed")
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cap_counter_error"))
		require.Equal(t, domain.CapMetricSessions, findEventPayload(t, evs, "cap_counter_error")["metric"])
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func TestCapsApprovedToolCallsIncrementActions(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedCapsPolicy(t, h, `{"max_actions":2}`)
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "fetch with approval", SuccessCriteria: "done"},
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
					ID: "call-appr-cap", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "done after approval", []string{"obs"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if req.ApprovalID == "" {
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-act-cap",
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-act-cap",
					Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com"}}`,
				},
			}
		}
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: "inv-act-cap", RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "approved actions", domain.OriginAPI, "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)
	count, err := h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, count, "unapproved tool attempt increments actions before Tools.Execute")
	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-act-cap", domain.ApprovalApproved, "ok", *h.now))
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	count, err = h.st.GetCapCounter(h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 2, count, "approved retry also increments actions before Tools.Execute")
	require.Len(t, h.tools.snapshot(), 2)
}

func TestCapsApprovedCallRejectedAtActionLimit(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedCapsPolicy(t, h, `{"max_actions":1}`)
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "fetch with approval", SuccessCriteria: "done"},
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-appr-limit", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: "appr-limit-hit",
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-limit-hit",
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com"}}`,
			},
		}
	}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "approved limit", domain.OriginAPI, "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)
	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-limit-hit", domain.ApprovalApproved, "ok", *h.now))
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)
	require.Len(t, h.tools.snapshot(), 1, "approved tool retry must not execute past actions cap")
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "cap_reached"))
	payload := findEventPayload(t, evs, "cap_reached")
	require.Equal(t, domain.CapMetricActions, payload["metric"])
	require.Equal(t, float64(1), payload["limit"])
	apr, err := h.st.GetApproval(h.ctx, "appr-limit-hit")
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero(), "cap rejection must happen before consuming approval")
}

func TestCapsParallelSchedulerCapPause(t *testing.T) {
	h := newCapsHarness(t)
	seedCapsPolicy(t, h, `{"max_actions":1}`)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "cap-par-a", Title: "A"},
		{ID: "cap-par-b", Title: "B", DependsOn: []string{"cap-par-a"}},
	})
	reportsA := reportJSON(t, "A done", []string{"a"}, nil, nil)
	reportsB := reportJSON(t, "B done", []string{"b"}, nil, nil)
	turns := map[string]int{}
	var mu sync.Mutex
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		if req.AgentRole != agents.RoleRecon {
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
		mu.Lock()
		turns[req.NodeID]++
		turn := turns[req.NodeID]
		mu.Unlock()
		switch req.NodeID {
		case "cap-par-a":
			if turn == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-par-a", Name: "http_fetch", Arguments: `{"url":"http://example.com/a"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportsA}, nil
		case "cap-par-b":
			if turn == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-par-b", Name: "http_fetch", Arguments: `{"url":"http://example.com/b"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportsB}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: fmt.Sprintf("inv-par-%d", idx), RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunPaused)
	require.Len(t, h.tools.snapshot(), 1, "second parallel node tool must not execute past cap")
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "cap_reached"))
	payload := findEventPayload(t, evs, "cap_reached")
	require.Equal(t, domain.CapMetricActions, payload["metric"])
	require.Equal(t, "cap-par-b", payload["node_id"])
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCapsNilTrackerPreservesLegacyBehavior(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	require.Nil(t, h.eng.Caps)
	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon", AgentRole: agents.RoleRecon, Instructions: "call once", SuccessCriteria: "done"},
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			if len(h.tools.snapshot()) == 0 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-nil-caps", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "done", []string{"obs"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: "inv-nil-caps", RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "nil caps", domain.OriginAPI, "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Len(t, h.tools.snapshot(), 1)
	evs := h.events(run.ID)
	require.False(t, hasEventKind(evs, "cap_reached"))
	require.False(t, hasEventKind(evs, "cap_counter_error"))
}

func TestCapsReachedToolCallDenied(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedCapsPolicy(t, h, `{"max_actions":10}`)
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: func() time.Time { return *h.now }}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	var got toolexec.ExecuteRequest
	h.tools.fn = func(_ context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		got = req
		return toolexec.ExecuteResult{}, fmt.Errorf("%w: actions", toolexec.ErrCapReached)
	}
	call := providers.ToolCall{ID: "call-cap-reached", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`}
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "cap")
	require.Len(t, h.tools.snapshot(), 1, "executor was called once; no container/sandbox path in engine")
	require.True(t, got.CapsActionsReserved, "engine already charged actions before dispatch")
}

func TestCapsReachedApprovedToolCallDenied(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := providers.ToolCall{ID: "call-cap-approved", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`}
	h.tools.fn = func(_ context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: "appr-cap-approved",
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-cap-approved",
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com"}}`,
			},
		}
	}
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-cap-approved", domain.ApprovalApproved, "ok", *h.now))

	h.tools.fn = func(context.Context, toolexec.ExecuteRequest, int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, fmt.Errorf("%w: actions", toolexec.ErrCapReached)
	}
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, "appr-cap-approved")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "cap")
	require.Len(t, h.tools.snapshot(), 2, "approval request + approved retry only; no sandbox path")
}

var _ = json.Valid
