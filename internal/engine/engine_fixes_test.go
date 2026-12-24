package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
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

// waitForSignal/waitForError allow enough headroom for goroutine startup when
// the test binary runs under the race detector (the assertions are unchanged).
func waitForSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitForError(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

// installBlockingTool configures h.tools to block until its context is
// cancelled, then report ctx.Err() and record that cancellation was observed.
func installBlockingTool(h *harness) (<-chan struct{}, *atomic.Bool) {
	started := make(chan struct{})
	var once sync.Once
	canceled := &atomic.Bool{}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		canceled.Store(true)
		return toolexec.ExecuteResult{}, ctx.Err()
	}
	return started, canceled
}

func TestExecuteRunStopCancelsInFlightTool(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.ControlPollInterval = 5 * time.Millisecond

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "recon", SuccessCriteria: "done"},
	})
	var reconCalls atomic.Int32
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls.Add(1)
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected gateway call for role %q after stop", req.AgentRole)
		}
	}
	started, toolCanceled := installBlockingTool(h)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "stop cancels in-flight tool", "", "")
	require.NoError(t, err)
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, started, "tool call to start")

	require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
	require.NoError(t, waitForError(t, errCh, "ExecuteRun to return after stop"))

	require.True(t, toolCanceled.Load(), "tool must observe context cancellation")
	stopped := h.requireRunStatus(run.ID, domain.RunStopped)
	require.True(t, stopped.StopRequested)
	require.False(t, stopped.EndedAt.IsZero())
	require.Empty(t, stopped.ExecutionOwner)
	require.True(t, stopped.ExecutionLeaseExpiresAt.IsZero())

	reconNode := h.nodeByRole(run.ID, "recon")
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "stop_requested"))
	require.Equal(t, 1, eventCount(evs, "run_stopped"))
	require.False(t, hasEventKind(evs, "run_completed"))
	require.Equal(t, -1, eventIndex(evs, "node_done", reconNode.ID))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	require.Equal(t, domain.NodeCancelled, reconNode.Status)
	require.Nil(t, h.findNodeByType(run.ID, domain.NodeReport))
	require.Equal(t, int32(1), reconCalls.Load())
	require.Len(t, h.tools.snapshot(), 1)
	require.Len(t, h.gw.snapshot(), 2) // planner + recon tool-call turn only

	cps := h.checkpoints(run.ID)
	require.NotEmpty(t, cps)
	require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"stopped"`)

	// Messages were persisted incrementally before the tool call blocked, so
	// the user prompt and assistant tool-call turn survive the stop.
	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(msgs), 2)
	require.Equal(t, "user", msgs[0].Role)
	require.Equal(t, "assistant", msgs[1].Role)
	require.Contains(t, msgs[1].ContentJSON, "tool_call")
}

func TestExecuteRunParentCancelDoesNotMarkStopped(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.ControlPollInterval = 5 * time.Millisecond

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
			return gateway.CallResult{}, fmt.Errorf("unexpected gateway call for role %q", req.AgentRole)
		}
	}
	started, toolCanceled := installBlockingTool(h)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "parent cancel", "", "")
	require.NoError(t, err)
	parentCtx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(parentCtx, run.ID) }()
	waitForSignal(t, started, "tool call to start")
	cancel()

	err = waitForError(t, errCh, "ExecuteRun to return after parent cancellation")
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, toolCanceled.Load())

	cur, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, cur.Status)
	require.False(t, cur.StopRequested)
	require.True(t, cur.EndedAt.IsZero())
	require.Empty(t, cur.ExecutionOwner)
	require.Equal(t, 0, eventCount(h.events(run.ID), "run_stopped"))
	reconNode := h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeRunning, reconNode.Status)
}

func TestExecuteRunLeaseBusy(t *testing.T) {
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
			return gateway.CallResult{}, fmt.Errorf("unexpected gateway call for role %q", req.AgentRole)
		}
	}
	started, _ := installBlockingTool(h)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "lease busy", "", "")
	require.NoError(t, err)
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, started, "first worker tool call")

	// Another worker must not be able to claim or mutate the run while the
	// first worker holds the execution lease.
	err = h.eng.executeRun(h.ctx, run.ID, "other-worker")
	require.ErrorIs(t, err, ErrRunBusy)
	require.ErrorIs(t, err, ErrLeaseLost)
	require.Contains(t, err.Error(), "busy")
	require.Len(t, h.gw.snapshot(), 2)
	require.Len(t, h.tools.snapshot(), 1)
	mid, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, "test-worker", mid.ExecutionOwner)
	require.Equal(t, domain.RunRunning, mid.Status)
	reconMid := h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeRunning, reconMid.Status)

	require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
	require.NoError(t, waitForError(t, errCh, "first worker to finish"))
	after := h.requireRunStatus(run.ID, domain.RunStopped)
	require.Empty(t, after.ExecutionOwner)
	require.Len(t, h.gw.snapshot(), 2)
}

func TestExecuteRunTakesOverExpiredLease(t *testing.T) {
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
			return gateway.CallResult{Text: reportJSON(t, "recon done", []string{"obs"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "expired lease", "", "")
	require.NoError(t, err)
	ok, err := h.st.ClaimRunLease(h.ctx, run.ID, "stale-worker", 10*time.Second, *h.now)
	require.NoError(t, err)
	require.True(t, ok)
	*h.now = h.now.Add(11 * time.Second)

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	final := h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Empty(t, final.ExecutionOwner)
	require.True(t, final.ExecutionLeaseExpiresAt.IsZero())
}

func TestExecuteRunLeaseLostDuringRenewal(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.HeartbeatInterval = 5 * time.Millisecond
	h.eng.LeaseTTL = 30 * time.Second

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
			return gateway.CallResult{}, fmt.Errorf("unexpected gateway call for role %q", req.AgentRole)
		}
	}
	started, toolCanceled := installBlockingTool(h)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "lease renewal lost", "", "")
	require.NoError(t, err)
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, started, "tool call to start")

	// Simulate another worker taking over the run lease.
	require.NoError(t, h.st.ReleaseRunLease(h.ctx, run.ID, h.eng.WorkerID))
	ok, err := h.st.ClaimRunLease(h.ctx, run.ID, "thief", 30*time.Second, *h.now)
	require.NoError(t, err)
	require.True(t, ok)

	err = waitForError(t, errCh, "ExecuteRun to notice lease loss")
	require.ErrorIs(t, err, ErrLeaseLost)
	require.True(t, toolCanceled.Load())

	cur, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, cur.Status)
	require.Equal(t, "thief", cur.ExecutionOwner)
	require.False(t, cur.StopRequested)
	require.Equal(t, 0, eventCount(h.events(run.ID), "run_stopped"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestResumeRunDuplicateAndRunningClearsPauseOnly(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "resume once", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.PauseRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunPaused)

	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	cur := h.requireRunStatus(run.ID, domain.RunQueued)
	require.False(t, cur.PauseRequested)
	require.Equal(t, 1, eventCount(h.events(run.ID), "run_resume_requested"))
	counts := jobKindCounts(t, h)
	require.Equal(t, 1, counts[JobKindRun])
	require.Equal(t, 1, counts[JobKindResume])

	// A running run only clears a pending pause flag; no job is enqueued.
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-running-pause", EngagementID: testEngagementID, Goal: "running pause",
		Origin: domain.OriginAPI, Status: domain.RunRunning, PauseRequested: true,
		ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}))
	require.NoError(t, h.eng.ResumeRun(h.ctx, "run-running-pause"))
	running, err := h.st.GetRun(h.ctx, "run-running-pause")
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, running.Status)
	require.False(t, running.PauseRequested)
	counts = jobKindCounts(t, h)
	require.Equal(t, 1, counts[JobKindResume])

	// Pending stop request conflicts with resume.
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-stop-requested", EngagementID: testEngagementID, Goal: "stopping",
		Origin: domain.OriginAPI, Status: domain.RunPaused, PauseRequested: true, StopRequested: true,
		ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}))
	require.ErrorIs(t, h.eng.ResumeRun(h.ctx, "run-stop-requested"), store.ErrConflict)
	stillPaused, err := h.st.GetRun(h.ctx, "run-stop-requested")
	require.NoError(t, err)
	require.Equal(t, domain.RunPaused, stillPaused.Status)
	require.True(t, stillPaused.StopRequested)
	require.Equal(t, 1, jobKindCounts(t, h)[JobKindResume])
}

func TestStartRunOriginAndRoutingValidation(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()

	cases := []struct {
		name       string
		origin     string
		routing    string
		wantSubstr string
	}{
		{"invalid origin", "bogus", "{}", "origin"},
		{"invalid json", "", "{", "model routing"},
		{"not an object array", "", "[]", "model routing"},
		{"not an object string", "", `"x"`, "model routing"},
		{"null not object", "", "null", "JSON object"},
		{"trailing data", "", `{} trailing`, "trailing"},
		{"trailing object", "", `{"planner":{"model":"m"}} {"x":1}`, "trailing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run, err := h.eng.StartRun(h.ctx, testEngagementID, "goal", tc.origin, tc.routing)
			require.Error(t, err)
			require.Nil(t, run)
			require.Contains(t, err.Error(), tc.wantSubstr)
		})
	}
	runs, err := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, runs)
	require.Empty(t, jobKindCounts(t, h))
	job, err := h.q.Claim(h.ctx, "probe", 30*time.Second)
	require.NoError(t, err)
	require.Nil(t, job)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "valid", domain.OriginSupervisor, `{"default":{"model":"m"}}`)
	require.NoError(t, err)
	require.Equal(t, domain.OriginSupervisor, run.Origin)
	require.Equal(t, `{"default":{"model":"m"}}`, run.ModelRoutingJSON)
}

func TestRouterExplicitProfileRequiresActiveStatus(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/router-active.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID: "p-disabled", Name: "Disabled", Protocol: domain.ProtocolOpenAIChat,
		BaseURL: "http://provider.local/v1", DefaultModel: "m", Status: "disabled",
		CreatedAt: now, UpdatedAt: now,
	}))
	sealer := newTestSealer(t)
	router := &StoreRouter{Store: st, Sealer: sealer}
	_, err = router.Route(ctx, domain.Run{ID: "run-x", ModelRoutingJSON: `{"planner":{"provider_profile_id":"p-disabled"}}`}, "planner")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not active")
}

// gatedHeartbeatQueue blocks Heartbeat until gate is closed, then returns err.
type gatedHeartbeatQueue struct {
	err     error
	gate    chan struct{}
	mu      sync.Mutex
	hbCalls int
}

func (q *gatedHeartbeatQueue) Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error) {
	return "", errors.New("not used")
}
func (q *gatedHeartbeatQueue) Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*queue.Job, error) {
	return nil, nil
}
func (q *gatedHeartbeatQueue) Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error {
	q.mu.Lock()
	q.hbCalls++
	q.mu.Unlock()
	<-q.gate
	return q.err
}
func (q *gatedHeartbeatQueue) Complete(ctx context.Context, id, owner string) error { return nil }
func (q *gatedHeartbeatQueue) Fail(ctx context.Context, id, owner, reason string) error {
	return nil
}
func (q *gatedHeartbeatQueue) Release(ctx context.Context, id, owner string) error { return nil }
func (q *gatedHeartbeatQueue) ReclaimExpired(ctx context.Context) (int64, error)   { return 0, nil }

func TestHandleJobHeartbeatErrorCancelsRun(t *testing.T) {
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
			return gateway.CallResult{}, fmt.Errorf("unexpected gateway call for role %q", req.AgentRole)
		}
	}
	started, toolCanceled := installBlockingTool(h)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "heartbeat failure", "", "")
	require.NoError(t, err)
	payload, err := json.Marshal(RunJobPayload{RunID: run.ID, EngagementID: testEngagementID})
	require.NoError(t, err)

	q := &gatedHeartbeatQueue{err: queue.ErrLeaseLost, gate: make(chan struct{})}
	h.eng.Queue = q
	h.eng.HeartbeatInterval = 5 * time.Millisecond
	h.eng.LeaseTTL = 50 * time.Millisecond
	job := queue.Job{ID: "job-hb", Kind: JobKindRun, Payload: payload, LeaseOwner: "job-owner"}
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.HandleJob(h.ctx, job) }()
	waitForSignal(t, started, "tool call to start")

	mid, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, "job-owner", mid.ExecutionOwner)
	require.Equal(t, domain.RunRunning, mid.Status)

	close(q.gate)
	err = waitForError(t, errCh, "HandleJob to return heartbeat error")
	require.Error(t, err)
	require.ErrorIs(t, err, queue.ErrLeaseLost)
	require.True(t, toolCanceled.Load())

	q.mu.Lock()
	require.GreaterOrEqual(t, q.hbCalls, 1)
	q.mu.Unlock()

	after, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, after.Status)
	require.Empty(t, after.ExecutionOwner)
	require.False(t, after.StopRequested)
	require.Equal(t, 0, eventCount(h.events(run.ID), "run_stopped"))
}

func TestSupervisorToolsEngagementScopedAuthorization(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	now := *h.now

	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-2", Name: "Other Engagement", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-eng2", EngagementID: "eng-2", Goal: "SECRET_CROSS_GOAL",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "case-cross", RunID: "run-eng2", Kind: domain.CaseObservation, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, Title: "SECRET_CROSS_TITLE", ContentJSON: `{"text":"SECRET_CROSS_CONTENT"}`,
		ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}))

	tools := &supervisorTools{engine: h.eng, threadID: "thread-1", engagementID: testEngagementID}
	ctx := h.ctx

	checkDenied := func(name string, err error) {
		t.Helper()
		require.Error(t, err, name)
		require.Contains(t, err.Error(), "denied")
		require.NotContains(t, err.Error(), "SECRET_CROSS")
	}

	_, err := tools.GetRunStatus(ctx, "run-eng2")
	checkDenied("get_run_status", err)
	_, err = tools.GetGraphSummary(ctx, "run-eng2")
	checkDenied("get_graph_summary", err)
	_, err = tools.ListCaseItems(ctx, "run-eng2")
	checkDenied("list_case_items", err)
	_, reqReportErr := tools.RequestReport(ctx, "run-eng2", "bug_bounty", "en")
	checkDenied("request_report", reqReportErr)
	checkDenied("propose_run_control", tools.ProposeRunControl(ctx, "run-eng2", "pause"))
	_, err = tools.StartRunPlan(ctx, "eng-2", "cross engagement goal", "")
	checkDenied("start_run_plan", err)

	require.Empty(t, jobKindCounts(t, h), "denied supervisor tools must not enqueue jobs")
	runsEng2, err := h.st.ListRunsByEngagement(ctx, "eng-2")
	require.NoError(t, err)
	require.Len(t, runsEng2, 1)

	allEvents, err := h.st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	deniedEvents := 0
	for _, ev := range allEvents {
		if ev.Kind != "supervisor_tool_denied" {
			continue
		}
		deniedEvents++
		require.Equal(t, domain.EventActorSupervisor, ev.ActorType)
		require.Equal(t, "thread-1", ev.ActorID)
		require.Nil(t, ev.RunID, "cross-engagement denials must not attach to foreign run")
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, "thread-1", payload["thread_id"])
		require.NotEmpty(t, payload["tool"])
		require.NotEmpty(t, payload["reason"])
		require.NotContains(t, ev.PayloadJSON, "SECRET_CROSS")
	}
	require.Equal(t, 6, deniedEvents)
	var proposalForForeign bool
	for _, ev := range allEvents {
		if ev.Kind == "run_control_proposed" && ev.RunID != nil && *ev.RunID == "run-eng2" {
			proposalForForeign = true
		}
	}
	require.False(t, proposalForForeign)

	// Same-engagement access works.
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-eng1", EngagementID: testEngagementID, Goal: "same engagement goal",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	status, err := tools.GetRunStatus(ctx, "run-eng1")
	require.NoError(t, err)
	require.Contains(t, status, "run-eng1")
	require.Contains(t, status, "same engagement goal")
	graph, err := tools.GetGraphSummary(ctx, "run-eng1")
	require.NoError(t, err)
	require.Equal(t, "[]", graph)
	items, err := tools.ListCaseItems(ctx, "run-eng1")
	require.NoError(t, err)
	require.Empty(t, items)
	require.NoError(t, tools.ProposeRunControl(ctx, "run-eng1", "pause"))
	startedRunID, err := tools.StartRunPlan(ctx, testEngagementID, "supervisor goal", "")
	require.NoError(t, err)
	require.NotEmpty(t, startedRunID)
	startedRun, err := h.st.GetRun(ctx, startedRunID)
	require.NoError(t, err)
	require.Equal(t, domain.OriginSupervisor, startedRun.Origin)
	_, reqErr := tools.RequestReport(ctx, "run-eng1", "bug_bounty", "en")
	require.Error(t, reqErr, "nil Reports service must fail request_report closed")
	counts := jobKindCounts(t, h)
	require.Equal(t, 1, counts[JobKindRun])
	require.Equal(t, 0, counts[JobKindReport])

	// Terminal runs reject request_report.
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-eng1-done", EngagementID: testEngagementID, Goal: "completed",
		Origin: domain.OriginAPI, Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	_, doneErr := tools.RequestReport(ctx, "run-eng1-done", "bug_bounty", "en")
	require.ErrorIs(t, doneErr, store.ErrConflict)
	require.Equal(t, 0, jobKindCounts(t, h)[JobKindReport])

	// Unauthorized engagement is denied even for same-engagement runs.
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-unauth", Name: "Inactive", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: "run-unauth", EngagementID: "eng-unauth", Goal: "SECRET_UNAUTH_GOAL",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	unauthTools := &supervisorTools{engine: h.eng, threadID: "thread-u", engagementID: "eng-unauth"}
	_, err = unauthTools.GetRunStatus(ctx, "run-unauth")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not active")
	require.NotContains(t, err.Error(), "SECRET_UNAUTH")
	_, err = unauthTools.StartRunPlan(ctx, "eng-unauth", "goal", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not active")
	unauthRuns, err := h.st.ListRunsByEngagement(ctx, "eng-unauth")
	require.NoError(t, err)
	require.Len(t, unauthRuns, 1)
	allEvents, err = h.st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	unauthDenied := false
	for _, ev := range allEvents {
		if ev.Kind == "supervisor_tool_denied" && ev.ActorID == "thread-u" {
			unauthDenied = true
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			if payload["tool"] == agents.ToolGetRunStatus {
				require.NotNil(t, ev.RunID)
				require.Equal(t, "run-unauth", *ev.RunID)
			}
			require.Contains(t, ev.PayloadJSON, "not active")
		}
	}
	require.True(t, unauthDenied)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCrashRecoveryResumesMessagesAndInterruptsInvocation(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "crash recovery messages", "", "")
	require.NoError(t, err)
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = "{}"
	planNode.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))

	inputJSON, err := json.Marshal(workerNodeInput{Instructions: "recover mid-loop", SuccessCriteria: "done"})
	require.NoError(t, err)
	stale := domain.Node{
		ID: "recon-recovered", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
		Status: domain.NodeRunning, Title: "Recon", InputJSON: string(inputJSON), OutputJSON: "{}",
		Attempts: 1, CreatedAt: h.now.Add(time.Second), UpdatedAt: h.now.Add(time.Second),
	}
	require.NoError(t, h.st.CreateNode(h.ctx, stale))

	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, stale.ID)
	require.NoError(t, err)
	userMsg := providers.Message{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "preexisting persisted prompt"}}}
	content, err := json.Marshal(userMsg)
	require.NoError(t, err)
	require.NoError(t, h.st.AppendAgentMessage(h.ctx, domain.AgentMessage{
		ID: "am-user", ThreadID: thread.ID, Role: "user", ContentJSON: string(content), CreatedAt: h.now.Add(2 * time.Second),
	}))

	require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
		ID: "inv-stale", RunID: run.ID, NodeID: stale.ID, ToolName: "http_fetch",
		ArgsJSON: "{}", NormalizedArgvJSON: "[]", Status: domain.InvocationRunning,
		CreatedAt: h.now.Add(2 * time.Second), UpdatedAt: h.now.Add(2 * time.Second),
	}))

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{}, errors.New("planner must not be called after crash recovery with done plan")
		case agents.RoleRecon:
			return gateway.CallResult{Text: reportJSON(t, "recovered summary", []string{"recovered observation"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("unexpected tool call during recovery")
	}

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)

	reconNode, err := h.st.GetNode(h.ctx, stale.ID)
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, reconNode.Status)
	require.Contains(t, reconNode.OutputJSON, "recovered summary")

	// Stored user message was loaded without duplication; only the new
	// assistant report message was appended via the OnMessage callback.
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	require.Equal(t, "user", msgs[0].Role)
	require.Contains(t, msgs[0].ContentJSON, "preexisting persisted prompt")
	require.Equal(t, "assistant", msgs[1].Role)
	require.Contains(t, msgs[1].ContentJSON, "recovered summary")

	items := h.caseItems(run.ID)
	obs, notes := 0, 0
	for _, item := range items {
		switch item.Kind {
		case domain.CaseObservation:
			obs++
			require.Contains(t, item.ContentJSON, "recovered observation")
		case domain.CaseNote:
			notes++
		}
	}
	require.Equal(t, 1, obs)
	require.Equal(t, 1, notes)
	require.Len(t, items, 2)

	inv, err := h.st.GetToolInvocation(h.ctx, "inv-stale")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationInterrupted, inv.Status)

	roles := h.router.roleList()
	require.NotContains(t, roles, agents.RolePlanner)
	for _, call := range h.gw.snapshot() {
		require.NotEqual(t, agents.RolePlanner, call.AgentRole)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCrashRecoveryDonePlanNotRematerialized(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "plan crash recovery", "", "")
	require.NoError(t, err)
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = planJSON(t, []agents.PlanNode{
		{Title: "Existing recon", AgentRole: "recon", Instructions: "existing", SuccessCriteria: "done"},
	})
	planNode.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))

	inputJSON, err := json.Marshal(workerNodeInput{Instructions: "existing recon", SuccessCriteria: "done"})
	require.NoError(t, err)
	require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
		ID: "existing-recon", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
		Status: domain.NodeReady, Title: "Existing recon", InputJSON: string(inputJSON), OutputJSON: "{}",
		CreatedAt: h.now.Add(time.Second), UpdatedAt: h.now.Add(time.Second),
	}))

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{}, errors.New("planner must not rerun after already materialized")
		case agents.RoleRecon:
			return gateway.CallResult{Text: reportJSON(t, "existing done", []string{"existing observation"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	nodes := h.nodes(run.ID)
	require.Len(t, nodes, 3)
	require.Equal(t, "existing-recon", h.nodeByRole(run.ID, agents.RoleRecon).ID)
	require.Equal(t, 0, eventCount(h.events(run.ID), "plan_created"))
	for _, call := range h.gw.snapshot() {
		require.NotEqual(t, agents.RolePlanner, call.AgentRole)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCrashRecoveryDoneNodeNotDuplicated(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "done node recovery", "", "")
	require.NoError(t, err)
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = "{}"
	planNode.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))

	reportOut := reportJSON(t, "already done", []string{"existing observation"}, nil, nil)
	doneNode := domain.Node{
		ID: "done-recon", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
		Status: domain.NodeDone, Title: "Done recon", InputJSON: "{}", OutputJSON: reportOut,
		Attempts: 1, CreatedAt: h.now.Add(time.Second), UpdatedAt: h.now.Add(time.Second),
	}
	require.NoError(t, h.st.CreateNode(h.ctx, doneNode))
	require.NoError(t, h.st.CreateCaseItem(h.ctx, domain.CaseItem{
		ID: "existing-case", RunID: run.ID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "existing", ContentJSON: `{"text":"existing evidence"}`,
		ProvenanceAgent: agents.RoleRecon, ProvenanceNode: doneNode.ID, ProvenanceSource: "agent_report",
		ArtifactRefsJSON: "[]", CreatedAt: h.now.Add(2 * time.Second), UpdatedAt: h.now.Add(2 * time.Second),
	}))
	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, doneNode.ID)
	require.NoError(t, err)
	content, err := json.Marshal(providers.Message{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "old"}}})
	require.NoError(t, err)
	require.NoError(t, h.st.AppendAgentMessage(h.ctx, domain.AgentMessage{
		ID: "am-old", ThreadID: thread.ID, Role: "user", ContentJSON: string(content), CreatedAt: h.now.Add(2 * time.Second),
	}))

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			return gateway.CallResult{}, errors.New("done agent node must not be re-executed")
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	for _, call := range h.gw.snapshot() {
		require.NotEqual(t, agents.RoleRecon, call.AgentRole)
	}
	items := h.caseItems(run.ID)
	require.Len(t, items, 2)
	obs, notes := 0, 0
	for _, item := range items {
		switch item.Kind {
		case domain.CaseObservation:
			obs++
		case domain.CaseNote:
			notes++
		}
	}
	require.Equal(t, 1, obs)
	require.Equal(t, 1, notes)

	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	nodeAfter, err := h.st.GetNode(h.ctx, doneNode.ID)
	require.NoError(t, err)
	require.Equal(t, 1, nodeAfter.Attempts)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestJobLeaseReclaimFlow(t *testing.T) {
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
			return gateway.CallResult{Text: reportJSON(t, "reclaimed run", []string{"reclaimed obs"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "reclaim job", "", "")
	require.NoError(t, err)
	first := h.claimJob("worker-1")
	require.Equal(t, JobKindRun, first.Kind)
	require.Equal(t, 1, first.Attempts)

	// Worker-1 disappears; lease expires and the job is reclaimed.
	*h.now = h.now.Add(31 * time.Second)
	n, err := h.q.ReclaimExpired(h.ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	second := h.claimJob("worker-2")
	require.Equal(t, first.ID, second.ID)
	require.Equal(t, 2, second.Attempts)
	require.Equal(t, "worker-2", second.LeaseOwner)

	require.NoError(t, h.eng.HandleJob(h.ctx, *second))
	final := h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Empty(t, final.ExecutionOwner)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
