package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/curator"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
)

func soakEngineIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
	t.Helper()
	full := strings.TrimSpace(os.Getenv("PWNIX_SOAK_FULL")) == "1"
	def, max := defQuick, maxQuick
	if full {
		def, max = defFull, maxFull
	}
	if raw := strings.TrimSpace(os.Getenv("PWNIX_SOAK_ITER")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > max {
				n = max
			}
			return n
		}
	}
	return def
}

func newSoakHarnessAt(t *testing.T, dbPath string, now time.Time, workerID string) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	nowPtr := &now
	nowFn := func() time.Time { return *nowPtr }
	q := queue.NewSQLite(st.DB(), queue.WithClock(nowFn))
	gw := &fakeGateway{}
	tools := &fakeTools{}
	router := &fakeRouter{result: RouteResult{
		Profile: domain.ProviderProfile{
			ID: "profile-soak", Name: "Soak Profile", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://fake.local/v1", DefaultModel: "fake-model", Status: "active",
		},
		Creds: providers.Credentials{APIKey: "fake-key"},
		Model: "fake-model",
	}}
	aset := agents.NewSet(gw)
	aset.Now = nowFn
	eng := New(Config{
		Store: st, Queue: q, Agents: aset, Tools: tools, Router: router, Now: nowFn, WorkerID: workerID,
	})
	return &harness{t: t, ctx: ctx, st: st, q: q, gw: gw, tools: tools, router: router, eng: eng, now: nowPtr}
}

func TestSoakWorkerLoopManyJobsReclaimAndBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	iter := soakEngineIterations(t, 5, 20, 20, 60)
	h := newHarness(t)
	h.seedEngagement()
	seedTerminalRun(t, h, "run-soak-done")

	jobCount := iter * 2
	for i := 0; i < jobCount; i++ {
		payload, err := json.Marshal(ReportJobPayload{RunID: "run-soak-done"})
		require.NoError(t, err)
		_, err = h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
		require.NoError(t, err)
	}
	badID, err := h.q.Enqueue(h.ctx, JobKindRun, []byte("{not-json"), *h.now)
	require.NoError(t, err)
	cancelledID, err := h.q.Enqueue(h.ctx, "soak_cancel_kind", []byte(`{}`), *h.now)
	require.NoError(t, err)
	n, err := h.st.CancelQueuedJobsByKind(h.ctx, "soak_cancel_kind", "soak_cancel_reason", *h.now)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 2 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	loopCtx, stopLoop := context.WithCancel(ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(loopCtx) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var done, failed int
		require.NoError(t, h.st.DB().QueryRowContext(ctx,
			`SELECT COALESCE(SUM(CASE WHEN status='done' THEN 1 ELSE 0 END),0),
			        COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) FROM jobs`).Scan(&done, &failed))
		if done >= jobCount && failed >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for worker loop jobs: done=%d/%d failed=%d", done, jobCount, failed)
		}
		time.Sleep(2 * time.Millisecond)
	}
	badRow := getJobRow(t, h, badID)
	require.Equal(t, "failed", badRow.status)
	require.Equal(t, 1, badRow.attempts)
	require.Contains(t, badRow.lastError, "decode run job payload")
	require.NotContains(t, badRow.lastError, "\n")
	cancelledRow := getJobRow(t, h, cancelledID)
	require.Equal(t, "failed", cancelledRow.status)
	require.Equal(t, "soak_cancel_reason", cancelledRow.lastError)
	require.Equal(t, 0, cancelledRow.attempts)

	stopLoop()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop"))

	// Simulated dead worker claim + lease expiry reclaim by the next loop.
	payload, err := json.Marshal(ReportJobPayload{RunID: "run-soak-done"})
	require.NoError(t, err)
	reclaimID, err := h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
	require.NoError(t, err)
	deadClaim, err := h.q.Claim(h.ctx, "dead-worker", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, deadClaim)
	require.Equal(t, reclaimID, deadClaim.ID)
	*h.now = h.now.Add(2 * time.Minute)

	h.eng.WorkerID = "soak-reclaimer"
	loop2 := NewWorkerLoop(h.eng, discardLogger())
	loop2.PollInterval = 2 * time.Millisecond
	loop2.ReclaimInterval = 5 * time.Millisecond
	ctx2, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- loop2.Run(ctx2) }()
	row := waitForJobStatus(t, h, reclaimID, "done")
	require.Equal(t, 2, row.attempts)
	require.Empty(t, row.leaseOwner)
	require.Empty(t, row.lastError)
	cancel2()
	require.NoError(t, waitForError(t, errCh2, "reclaimer loop to stop"))

	// Queue failure reason and claim backoff are strictly bounded.
	longReason := jobFailureReason(errors.New(strings.Repeat("line one\n", 1000)))
	require.NotEmpty(t, longReason)
	require.NotContains(t, longReason, "\n")
	require.LessOrEqual(t, len([]rune(longReason)), maxJobFailureReasonRunes)
	require.Equal(t, "job failed", jobFailureReason(nil))
	backoff := time.Duration(0)
	for i := 0; i < 20; i++ {
		backoff = nextClaimBackoff(backoff)
		require.LessOrEqual(t, backoff, maxWorkerClaimBackoff)
		require.Greater(t, backoff, time.Duration(0))
	}
	require.Equal(t, maxWorkerClaimBackoff, backoff)

	var activeJobs int
	require.NoError(t, h.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status IN ('queued','leased')`).Scan(&activeJobs))
	require.Zero(t, activeJobs, "no queued/leased jobs may remain after clean shutdown")
}

func TestSoakEngineCrashRecoveryNoAutoRetryPersistenceAction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	now0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	h1 := newSoakHarnessAt(t, dbPath, now0, "soak-original")
	h1.seedAll(0)

	run, err := h1.eng.StartRun(h1.ctx, testEngagementID, "crash recovery write action", "", "")
	require.NoError(t, err)
	planNode := h1.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = "{}"
	planNode.UpdatedAt = now0
	require.NoError(t, h1.st.UpdateNode(h1.ctx, *planNode))

	nodeID := "soak-write-node"
	inputJSON, err := json.Marshal(workerNodeInput{Instructions: "persist action", SuccessCriteria: "done"})
	require.NoError(t, err)
	require.NoError(t, h1.st.CreateNode(h1.ctx, domain.Node{
		ID: nodeID, RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleExploit,
		Status: domain.NodeRunning, Title: "Persist action", InputJSON: string(inputJSON), OutputJSON: "{}",
		Attempts: 1, CreatedAt: now0.Add(time.Second), UpdatedAt: now0.Add(time.Second),
	}))
	require.NoError(t, h1.st.CreateAsset(h1.ctx, domain.Asset{
		ID: "soak-asset", EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "wetarget", IP: "10.0.0.5", SegmentID: "seg-soak", Status: "active",
		CreatedAt: now0, UpdatedAt: now0,
	}))

	thread, err := h1.st.GetOrCreateAgentThread(h1.ctx, run.ID, nodeID)
	require.NoError(t, err)
	userMsg := providers.Message{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "recover me"}}}
	userJSON, err := json.Marshal(userMsg)
	require.NoError(t, err)
	require.NoError(t, h1.st.AppendAgentMessage(h1.ctx, domain.AgentMessage{
		ID: "soak-msg-user", ThreadID: thread.ID, Role: "user", ContentJSON: string(userJSON), CreatedAt: now0.Add(2 * time.Second),
	}))
	writeArgs := `{"action":"iam_backdoor_users_keys","cloud_account_id":"acct-soak","credential_ref":"cred-soak"}`
	assistantMsg := providers.Message{Role: providers.RoleAssistant, Content: []providers.ContentPart{{
		Type: "tool_call", ToolCallID: "call-soak-write", ToolName: "pacu_action", Arguments: writeArgs,
	}}}
	assistantJSON, err := json.Marshal(assistantMsg)
	require.NoError(t, err)
	require.NoError(t, h1.st.AppendAgentMessage(h1.ctx, domain.AgentMessage{
		ID: "soak-msg-assistant", ThreadID: thread.ID, Role: "assistant", ContentJSON: string(assistantJSON), CreatedAt: now0.Add(3 * time.Second),
	}))
	require.NoError(t, h1.st.CreateToolInvocation(h1.ctx, domain.ToolInvocation{
		ID: "inv-soak-interrupted", RunID: run.ID, NodeID: nodeID, ToolName: "pacu_action",
		ArgsJSON: writeArgs, NormalizedArgvJSON: "[]", Status: domain.InvocationRunning,
		CreatedAt: now0.Add(4 * time.Second), UpdatedAt: now0.Add(4 * time.Second),
	}))
	run.Status = domain.RunRunning
	run.StartedAt = now0
	run.CheckpointID = "soak-pre-crash-cp"
	require.NoError(t, h1.st.UpdateRun(h1.ctx, *run))
	require.NoError(t, h1.st.SaveCheckpoint(h1.ctx, domain.Checkpoint{
		ID: "soak-pre-crash-cp", RunID: run.ID, Seq: 1,
		StateJSON: `{"phase":"running","soak":"pre-crash"}`, CreatedAt: now0,
	}))
	deadJob, err := h1.q.Claim(h1.ctx, "dead-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, deadJob)
	require.Equal(t, JobKindRun, deadJob.Kind)
	require.NoError(t, h1.st.Close())

	now1 := now0.Add(31 * time.Second)
	h2 := newSoakHarnessAt(t, dbPath, now1, "soak-reclaimer")
	h2.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{}, errors.New("planner must not run after crash recovery with done plan")
		case agents.RoleExploit:
			return gateway.CallResult{Text: reportJSON(t, "recovered after crash", []string{"recovered observation"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	var duplicateToolExecutions atomic.Int32
	h2.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		duplicateToolExecutions.Add(1)
		return toolCallResult("inv-duplicate", req.RunID, req.NodeID, req.ToolName, "DUPLICATE WRITE EXECUTED"), nil
	}

	loop := NewWorkerLoop(h2.eng, discardLogger())
	loop.PollInterval = 2 * time.Millisecond
	loop.ReclaimInterval = 5 * time.Millisecond
	loop.LeaseTTL = 30 * time.Second
	ctx2, cancel2 := context.WithTimeout(ctx, 8*time.Second)
	defer cancel2()
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx2) }()
	_ = waitForRunStatus(t, ctx, h2.st, run.ID, domain.RunCompleted)
	row := waitForJobStatus(t, h2, deadJob.ID, "done")
	require.Equal(t, 2, row.attempts)
	require.Empty(t, row.leaseOwner)
	cancel2()
	require.NoError(t, waitForError(t, errCh, "recovery worker loop to stop"))

	require.Zero(t, duplicateToolExecutions.Load(), "interrupted write/persistence action must not be auto-retried")
	require.Empty(t, h2.tools.snapshot())
	inv, err := h2.st.GetToolInvocation(h2.ctx, "inv-soak-interrupted")
	require.NoError(t, err)
	require.Equal(t, domain.InvocationInterrupted, inv.Status)
	reconNode, err := h2.st.GetNode(h2.ctx, nodeID)
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, reconNode.Status)
	require.Equal(t, 2, reconNode.Attempts)
	finalRun, err := h2.st.GetRun(h2.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunCompleted, finalRun.Status)
	require.Empty(t, finalRun.ExecutionOwner)
	require.True(t, finalRun.ExecutionLeaseExpiresAt.IsZero())
	require.NotEmpty(t, finalRun.CheckpointID)
	cps, err := h2.st.ListCheckpointsByRun(h2.ctx, run.ID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(cps), 2, "pre-crash and post-recovery checkpoints must persist")
	require.Equal(t, "soak-pre-crash-cp", cps[0].ID)
	require.Contains(t, cps[0].StateJSON, "pre-crash")
	require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"completed"`)

	msgs, err := h2.st.ListAgentMessages(h2.ctx, thread.ID)
	require.NoError(t, err)
	joined := ""
	for _, m := range msgs {
		joined += m.ContentJSON + "\n"
	}
	require.Contains(t, joined, "call-soak-write")
	require.Contains(t, joined, "interrupted_not_retried")
	require.NotContains(t, joined, "DUPLICATE WRITE EXECUTED")
	items, err := h2.st.ListCaseItemsByRun(h2.ctx, run.ID)
	require.NoError(t, err)
	seenItems := map[string]bool{}
	for _, item := range items {
		require.False(t, seenItems[item.ID], "duplicate case item %s after recovery", item.ID)
		seenItems[item.ID] = true
	}
	require.NoError(t, h2.st.VerifyEventChain(h2.ctx))
}

func TestSoakEngineCrashRecoveryPocRunnerAndReadRetryPolicy(t *testing.T) {
	classifier := &Engine{}
	require.True(t, classifier.toolCallWriteOrPersistence(context.Background(), providers.ToolCall{
		Name: "poc_runner", Arguments: `{"script_artifact_id":"art-1","interpreter":"python3"}`,
	}), "poc_runner arbitrary script execution must be non-retryable")
	require.False(t, classifier.toolCallWriteOrPersistence(context.Background(), providers.ToolCall{
		Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
	}), "read-only http_fetch retry must remain allowed")

	cases := []struct {
		name        string
		toolName    string
		args        string
		role        string
		invStatus   domain.ToolInvocationStatus
		wantBlocked bool
	}{
		{
			name: "poc_runner_running_blocked", toolName: "poc_runner",
			args: `{"script_artifact_id":"art-1","interpreter":"python3"}`, role: agents.RoleExploit,
			invStatus: domain.InvocationRunning, wantBlocked: true,
		},
		{
			name: "poc_runner_already_interrupted_blocked", toolName: "poc_runner",
			args: `{"script_artifact_id":"art-1","interpreter":"bash"}`, role: agents.RoleExploit,
			invStatus: domain.InvocationInterrupted, wantBlocked: true,
		},
		{
			name: "poc_runner_approved_blocked", toolName: "poc_runner",
			args: `{"script_artifact_id":"art-1","interpreter":"python3"}`, role: agents.RoleExploit,
			invStatus: domain.InvocationApproved, wantBlocked: true,
		},
		{
			name: "pacu_cloud_write_running_blocked", toolName: "pacu_action",
			args: `{"action":"iam_backdoor_users_keys","cloud_account_id":"acct-soak","credential_ref":"cred-soak"}`,
			role: agents.RoleExploit, invStatus: domain.InvocationRunning, wantBlocked: true,
		},
		{
			name: "http_fetch_interrupted_retries", toolName: "http_fetch",
			args: `{"url":"http://example.com"}`, role: agents.RoleRecon,
			invStatus: domain.InvocationInterrupted, wantBlocked: false,
		},
		{
			name: "http_fetch_approved_retries", toolName: "http_fetch",
			args: `{"url":"http://example.com"}`, role: agents.RoleRecon,
			invStatus: domain.InvocationApproved, wantBlocked: false,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			dbPath := filepath.Join(t.TempDir(), "rt.db")
			now0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
			h1 := newSoakHarnessAt(t, dbPath, now0, "soak-original")
			h1.seedAll(0)

			run, err := h1.eng.StartRun(ctx, testEngagementID, "crash policy "+tc.name, "", "")
			require.NoError(t, err)
			planNode := h1.nodeByRole(run.ID, agents.RolePlanner)
			planNode.Status = domain.NodeDone
			planNode.OutputJSON = "{}"
			planNode.UpdatedAt = now0
			require.NoError(t, h1.st.UpdateNode(h1.ctx, *planNode))

			nodeID := "soak-node-" + strings.ReplaceAll(tc.name, "_", "-")
			inputJSON, err := json.Marshal(workerNodeInput{Instructions: "recover " + tc.toolName, SuccessCriteria: "done"})
			require.NoError(t, err)
			require.NoError(t, h1.st.CreateNode(h1.ctx, domain.Node{
				ID: nodeID, RunID: run.ID, Type: domain.NodeAgent, AgentRole: tc.role,
				Status: domain.NodeRunning, Title: "Recovery " + tc.toolName, InputJSON: string(inputJSON), OutputJSON: "{}",
				Attempts: 1, CreatedAt: now0.Add(time.Second), UpdatedAt: now0.Add(time.Second),
			}))
			thread, err := h1.st.GetOrCreateAgentThread(h1.ctx, run.ID, nodeID)
			require.NoError(t, err)
			userMsg := providers.Message{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: "recover"}}}
			userJSON, err := json.Marshal(userMsg)
			require.NoError(t, err)
			require.NoError(t, h1.st.AppendAgentMessage(h1.ctx, domain.AgentMessage{
				ID: "soak-msg-user", ThreadID: thread.ID, Role: "user", ContentJSON: string(userJSON), CreatedAt: now0.Add(2 * time.Second),
			}))
			callID := "call-soak-" + tc.toolName
			assistantMsg := providers.Message{Role: providers.RoleAssistant, Content: []providers.ContentPart{{
				Type: "tool_call", ToolCallID: callID, ToolName: tc.toolName, Arguments: tc.args,
			}}}
			assistantJSON, err := json.Marshal(assistantMsg)
			require.NoError(t, err)
			require.NoError(t, h1.st.AppendAgentMessage(h1.ctx, domain.AgentMessage{
				ID: "soak-msg-assistant", ThreadID: thread.ID, Role: "assistant", ContentJSON: string(assistantJSON), CreatedAt: now0.Add(3 * time.Second),
			}))
			require.NoError(t, h1.st.CreateToolInvocation(h1.ctx, domain.ToolInvocation{
				ID: "inv-soak-stale", RunID: run.ID, NodeID: nodeID, ToolName: tc.toolName,
				ArgsJSON: tc.args, NormalizedArgvJSON: "[]", Status: tc.invStatus,
				CreatedAt: now0.Add(4 * time.Second), UpdatedAt: now0.Add(4 * time.Second),
			}))
			run.Status = domain.RunRunning
			run.StartedAt = now0
			require.NoError(t, h1.st.UpdateRun(h1.ctx, *run))
			deadJob, err := h1.q.Claim(h1.ctx, "dead-worker", 30*time.Second)
			require.NoError(t, err)
			require.NotNil(t, deadJob)
			require.Equal(t, JobKindRun, deadJob.Kind)
			require.NoError(t, h1.st.Close())

			h2 := newSoakHarnessAt(t, dbPath, now0.Add(31*time.Second), "soak-reclaimer")
			h2.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
				switch req.AgentRole {
				case agents.RolePlanner:
					return gateway.CallResult{}, errors.New("planner must not run after crash recovery with done plan")
				case tc.role:
					return gateway.CallResult{Text: reportJSON(t, "recovered "+tc.name, []string{"recovered observation"}, nil, nil)}, nil
				case agents.RoleReporter:
					return gateway.CallResult{Text: "# Report"}, nil
				default:
					return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
				}
			}
			var toolCalls atomic.Int32
			h2.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
				toolCalls.Add(1)
				return toolCallResult("inv-rerun-"+tc.toolName, req.RunID, req.NodeID, req.ToolName, "SOAK_TOOL_OUTPUT"), nil
			}
			loop := NewWorkerLoop(h2.eng, discardLogger())
			loop.PollInterval = 2 * time.Millisecond
			loop.ReclaimInterval = 5 * time.Millisecond
			loop.LeaseTTL = 30 * time.Second
			loopCtx, stopLoop := context.WithCancel(ctx)
			errCh := make(chan error, 1)
			go func() { errCh <- loop.Run(loopCtx) }()
			_ = waitForRunStatus(t, ctx, h2.st, run.ID, domain.RunCompleted)
			row := waitForJobStatus(t, h2, deadJob.ID, "done")
			require.Equal(t, 2, row.attempts)
			stopLoop()
			require.NoError(t, waitForError(t, errCh, "recovery worker loop to stop"))

			if tc.wantBlocked {
				require.Zero(t, toolCalls.Load(), "blocked recovery action must not execute the tool")
			} else {
				require.EqualValues(t, 1, toolCalls.Load(), "read-only action should retry once")
			}
			msgs, err := h2.st.ListAgentMessages(h2.ctx, thread.ID)
			require.NoError(t, err)
			joined := ""
			for _, m := range msgs {
				joined += m.ContentJSON + "\n"
			}
			require.Contains(t, joined, callID)
			if tc.wantBlocked {
				require.Contains(t, joined, "interrupted_not_retried")
				require.NotContains(t, joined, "SOAK_TOOL_OUTPUT")
			} else {
				require.Contains(t, joined, "SOAK_TOOL_OUTPUT")
				require.NotContains(t, joined, "interrupted_not_retried")
			}
			evs, err := h2.st.ListEvents(h2.ctx, &run.ID, 0, 1000)
			require.NoError(t, err)
			sawExpectedResult := false
			for _, ev := range evs {
				if ev.Kind != "tool_result" || ev.NodeID != nodeID {
					continue
				}
				var payload map[string]any
				require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
				if tc.wantBlocked {
					if payload["error_code"] == "interrupted_not_retried" && payload["status"] == agents.ToolStatusFailed {
						sawExpectedResult = true
					}
				} else if payload["status"] == agents.ToolStatusDone && payload["error_code"] == nil {
					sawExpectedResult = true
				}
			}
			require.True(t, sawExpectedResult, "expected tool_result event for %s", tc.name)
			inv, err := h2.st.GetToolInvocation(h2.ctx, "inv-soak-stale")
			require.NoError(t, err)
			if tc.invStatus == domain.InvocationRunning {
				require.Equal(t, domain.InvocationInterrupted, inv.Status)
			} else {
				require.Equal(t, tc.invStatus, inv.Status)
			}
			node, err := h2.st.GetNode(h2.ctx, nodeID)
			require.NoError(t, err)
			require.Equal(t, domain.NodeDone, node.Status)
			require.NoError(t, h2.st.VerifyEventChain(h2.ctx))
		})
	}
}

func TestSoakEnginePauseResumeStopCyclesAndLeaseRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cycles := soakEngineIterations(t, 2, 6, 4, 10)
	h := newHarness(t)
	h.seedAll(0)
	h.eng.ControlPollInterval = 5 * time.Millisecond
	// Keep heartbeat call timeout (equal to this interval) comfortably above
	// SQLite latency under the race detector while still exercising renewal.
	h.eng.HeartbeatInterval = 500 * time.Millisecond
	h.eng.LeaseTTL = 30 * time.Second

	soakGw := &soakCallGateway{}
	h.eng.Agents = agents.NewSet(soakGw)
	soakGw.setFn(func(ctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("unexpected gateway call")
	})
	baselineGoroutines := runtime.NumGoroutine()

	for cycle := 0; cycle < cycles; cycle++ {
		// --- Pause/resume during a fake LLM stream ---
		plan := planJSON(t, []agents.PlanNode{{
			Title: "Pause stream step", AgentRole: agents.RoleRecon,
			Instructions: "stream step", SuccessCriteria: "done",
		}})
		streamStarted := make(chan struct{})
		streamRelease := make(chan struct{})
		var startedOnce sync.Once
		var gwMu sync.Mutex
		gwCounts := map[string]int{}
		soakGw.setFn(func(gctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			gwMu.Lock()
			key := req.RunID + ":" + req.AgentRole
			gwCounts[key]++
			count := gwCounts[key]
			gwMu.Unlock()
			switch req.AgentRole {
			case agents.RolePlanner:
				return gateway.CallResult{Text: plan}, nil
			case agents.RoleRecon:
				if count == 1 {
					startedOnce.Do(func() { close(streamStarted) })
					select {
					case <-streamRelease:
						return gateway.CallResult{Text: reportJSON(t, "paused stream done", []string{"stream observation"}, nil, nil)}, nil
					case <-gctx.Done():
						return gateway.CallResult{}, gctx.Err()
					}
				}
				return gateway.CallResult{Text: reportJSON(t, "resumed stream done", []string{"resumed observation"}, nil, nil)}, nil
			case agents.RoleReporter:
				return gateway.CallResult{Text: "# Report"}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		})
		run, err := h.eng.StartRun(ctx, testEngagementID, fmt.Sprintf("pause cycle %d", cycle), "", "")
		require.NoError(t, err)
		runJob := h.claimJob("test-worker")
		require.Equal(t, JobKindRun, runJob.Kind)
		errCh := make(chan error, 1)
		go func() { errCh <- h.eng.HandleJob(ctx, *runJob) }()
		select {
		case <-streamStarted:
		case err := <-errCh:
			t.Fatalf("run job exited before fake LLM stream started: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for fake LLM stream to start")
		}
		require.NoError(t, h.eng.PauseRun(ctx, run.ID))
		require.NoError(t, h.eng.PauseRun(ctx, run.ID), "repeated pause request while running must be idempotent")
		close(streamRelease)
		require.NoError(t, waitForError(t, errCh, "paused run to return"))
		require.NoError(t, h.q.Complete(ctx, runJob.ID, "test-worker"))

		paused := h.requireRunStatus(run.ID, domain.RunPaused)
		require.True(t, paused.PauseRequested)
		require.Empty(t, paused.ExecutionOwner)
		require.True(t, paused.ExecutionLeaseExpiresAt.IsZero())
		require.Equal(t, 1, eventCount(h.events(run.ID), "pause_requested"))
		cps := h.checkpoints(run.ID)
		require.NotEmpty(t, cps)
		require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"paused"`)
		recon := h.nodeByRole(run.ID, agents.RoleRecon)
		require.Equal(t, domain.NodeDone, recon.Status)

		resumeBefore := jobKindCounts(t, h)[JobKindResume]
		require.NoError(t, h.eng.ResumeRun(ctx, run.ID))
		require.NoError(t, h.eng.ResumeRun(ctx, run.ID), "repeated resume must be idempotent")
		require.Equal(t, 1, eventCount(h.events(run.ID), "run_resume_requested"))
		require.Equal(t, resumeBefore+1, jobKindCounts(t, h)[JobKindResume])
		resumeJob := h.claimJob("test-worker")
		require.Equal(t, JobKindResume, resumeJob.Kind)
		require.NoError(t, h.eng.HandleJob(ctx, *resumeJob))
		require.NoError(t, h.q.Complete(ctx, resumeJob.ID, "test-worker"))
		h.requireRunStatus(run.ID, domain.RunCompleted)
		cps = h.checkpoints(run.ID)
		require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"completed"`)
		gwMu.Lock()
		reconCount := gwCounts[run.ID+":"+agents.RoleRecon]
		gwMu.Unlock()
		require.Equal(t, 1, reconCount, "completed recon node must not redo its LLM turn on resume")
		finalRun, err := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, finalRun.ExecutionOwner)
		require.True(t, finalRun.ExecutionLeaseExpiresAt.IsZero())

		// --- Stop during a fake LLM stream ---
		stopStarted := make(chan struct{})
		var stopStartedOnce sync.Once
		var streamCanceled atomic.Bool
		soakGw.setFn(func(gctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RolePlanner:
				return gateway.CallResult{Text: plan}, nil
			case agents.RoleRecon:
				stopStartedOnce.Do(func() { close(stopStarted) })
				<-gctx.Done()
				streamCanceled.Store(true)
				return gateway.CallResult{}, gctx.Err()
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q after stop", req.AgentRole)
			}
		})
		stopRun, err := h.eng.StartRun(ctx, testEngagementID, fmt.Sprintf("stop stream cycle %d", cycle), "", "")
		require.NoError(t, err)
		stopJob := h.claimJob("test-worker")
		stopErrCh := make(chan error, 1)
		go func() { stopErrCh <- h.eng.HandleJob(ctx, *stopJob) }()
		waitForSignal(t, stopStarted, "fake LLM stream to start before stop")
		require.NoError(t, h.eng.StopRun(ctx, stopRun.ID))
		require.NoError(t, waitForError(t, stopErrCh, "stopped run to return"))
		require.NoError(t, h.q.Complete(ctx, stopJob.ID, "test-worker"))
		require.True(t, streamCanceled.Load(), "in-flight fake LLM stream must observe cancellation")
		stopped := h.requireRunStatus(stopRun.ID, domain.RunStopped)
		require.True(t, stopped.StopRequested)
		require.Empty(t, stopped.ExecutionOwner)
		require.True(t, stopped.ExecutionLeaseExpiresAt.IsZero())
		require.NoError(t, h.eng.StopRun(ctx, stopRun.ID), "repeated stop must be idempotent")
		require.Equal(t, 1, eventCount(h.events(stopRun.ID), "run_stopped"))
		require.Equal(t, 1, eventCount(h.events(stopRun.ID), "stop_requested"))
		stopRecon := h.nodeByRole(stopRun.ID, agents.RoleRecon)
		require.Equal(t, domain.NodeCancelled, stopRecon.Status)
		require.Nil(t, h.findNodeByType(stopRun.ID, domain.NodeReport))
		cps = h.checkpoints(stopRun.ID)
		require.NotEmpty(t, cps)
		require.Contains(t, cps[len(cps)-1].StateJSON, `"phase":"stopped"`)
		require.NoError(t, h.st.VerifyEventChain(ctx))
	}

	// --- Stop during an in-flight tool call ---
	plan := planJSON(t, []agents.PlanNode{{
		Title: "Tool step", AgentRole: agents.RoleRecon, Instructions: "tool step", SuccessCriteria: "done",
	}})
	soakGw.setFn(func(gctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-stop-tool", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q after tool stop", req.AgentRole)
		}
	})
	started, toolCanceled := installBlockingTool(h)
	toolStopRun, err := h.eng.StartRun(ctx, testEngagementID, "stop in-flight tool", "", "")
	require.NoError(t, err)
	toolStopJob := h.claimJob("test-worker")
	toolErrCh := make(chan error, 1)
	go func() { toolErrCh <- h.eng.HandleJob(ctx, *toolStopJob) }()
	waitForSignal(t, started, "in-flight tool to start")
	require.NoError(t, h.eng.StopRun(ctx, toolStopRun.ID))
	require.NoError(t, waitForError(t, toolErrCh, "tool stop run to return"))
	require.NoError(t, h.q.Complete(ctx, toolStopJob.ID, "test-worker"))
	require.True(t, toolCanceled.Load())
	toolStopped := h.requireRunStatus(toolStopRun.ID, domain.RunStopped)
	require.Empty(t, toolStopped.ExecutionOwner)
	require.True(t, toolStopped.ExecutionLeaseExpiresAt.IsZero())
	require.Equal(t, domain.NodeCancelled, h.nodeByRole(toolStopRun.ID, agents.RoleRecon).Status)
	require.Nil(t, h.findNodeByType(toolStopRun.ID, domain.NodeReport))
	require.NoError(t, h.st.VerifyEventChain(ctx))

	var activeJobs int
	require.NoError(t, h.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status IN ('queued','leased')`).Scan(&activeJobs))
	require.Zero(t, activeJobs)
	var leasedRuns int
	require.NoError(t, h.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE execution_owner<>''`).Scan(&leasedRuns))
	require.Zero(t, leasedRuns)
	h.eng.activeMu.Lock()
	activeRuns := len(h.eng.activeRuns)
	h.eng.activeMu.Unlock()
	require.Zero(t, activeRuns)
	soakAssertNoGoroutineLeak(t, baselineGoroutines, 8)
}

type soakCallGateway struct {
	mu sync.Mutex
	fn func(ctx context.Context, req gateway.CallRequest, count int) (gateway.CallResult, error)
	n  int
}

func (g *soakCallGateway) setFn(fn func(ctx context.Context, req gateway.CallRequest, count int) (gateway.CallResult, error)) {
	g.mu.Lock()
	g.fn = fn
	g.n = 0
	g.mu.Unlock()
}

func (g *soakCallGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.mu.Lock()
	fn := g.fn
	count := g.n
	g.n++
	g.mu.Unlock()
	if fn == nil {
		return gateway.CallResult{}, errors.New("soak gateway: no script")
	}
	return fn(ctx, req, count)
}

func soakAssertNoGoroutineLeak(t *testing.T, baseline, slack int) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		if runtime.NumGoroutine() <= baseline+slack {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: baseline=%d now=%d slack=%d", baseline, runtime.NumGoroutine(), slack)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestChaosConcurrentApprovalsCuratorAndResumeCoalescing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	workers := soakEngineIterations(t, 5, 20, 20, 60)
	if workers < 4 {
		workers = 4
	}
	h := newHarness(t)
	h.seedEngagement()

	// Concurrent decisions on the same approval: exactly one wins; all others
	// receive ErrConflict. Concurrent single-use consume similarly has one winner.
	svc := &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	hash := strings.Repeat("a", 64)
	apr, err := svc.Request(ctx, approval.RequestInput{
		ID: "soak-approval-decision", EngagementID: testEngagementID,
		ApprovalKind: domain.ApprovalKindToolInvocation, RunID: "soak-apr-run", NodeID: "soak-apr-node",
		Description: "soak approval", Risk: "high", ProposedActionJSON: `{"tool":"http_fetch"}`,
		InvocationHash: hash, ExpiresAt: h.now.Add(time.Hour),
	})
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	decisionResults := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, decisionResults[i] = svc.Decide(ctx, apr.ID, domain.ApprovalApproved, fmt.Sprintf("approve-%d", i))
		}()
	}
	close(start)
	wg.Wait()
	wins := 0
	for i := 0; i < workers; i++ {
		if decisionResults[i] == nil {
			wins++
		} else {
			require.ErrorIs(t, decisionResults[i], store.ErrConflict, "worker %d decision error", i)
		}
	}
	require.Equal(t, 1, wins, "exactly one concurrent approval decision must win")
	decided, err := h.st.GetApproval(ctx, apr.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, decided.Status)

	consumeResults := make([]error, workers)
	consumeRefs := make([]string, workers)
	start2 := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start2
			ref := fmt.Sprintf("soak-consume-%d", i)
			consumeRefs[i] = ref
			_, consumeResults[i] = svc.Consume(ctx, apr.ID, hash, "operator", ref)
		}()
	}
	close(start2)
	wg.Wait()
	consumeWins := 0
	var winningRef string
	for i := 0; i < workers; i++ {
		if consumeResults[i] == nil {
			consumeWins++
			winningRef = consumeRefs[i]
		} else {
			require.ErrorIs(t, consumeResults[i], approval.ErrApprovalConsumed, "worker %d consume error", i)
		}
	}
	require.Equal(t, 1, consumeWins, "exactly one concurrent consume must win")
	consumed, err := h.st.GetApproval(ctx, apr.ID)
	require.NoError(t, err)
	require.Equal(t, winningRef, consumed.ConsumedRef)

	// Concurrent resume calls on the same paused run coalesce to one resume job
	// and one audit transition event.
	run, err := h.eng.StartRun(ctx, testEngagementID, "soak concurrent resume", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.PauseRun(ctx, run.ID))
	require.Equal(t, domain.RunPaused, func() domain.RunStatus {
		r, rerr := h.st.GetRun(ctx, run.ID)
		require.NoError(t, rerr)
		return r.Status
	}())
	resumeErrs := make([]error, workers)
	start3 := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start3
			resumeErrs[i] = h.eng.ResumeRun(ctx, run.ID)
		}()
	}
	close(start3)
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, resumeErrs[i], "worker %d resume", i)
	}
	cur, err := h.st.GetRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunQueued, cur.Status)
	require.False(t, cur.PauseRequested)
	require.Equal(t, 1, eventCount(h.events(run.ID), "run_resume_requested"))
	require.Equal(t, 1, jobKindCounts(t, h)[JobKindResume])

	// Concurrent curator enqueue calls coalesce via EnqueueIfAbsent; scheduler
	// ticks coalesce too.
	seedCuratorSettings(t, h, nil)
	curateIDs := make([]string, workers)
	curateErrs := make([]error, workers)
	start4 := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start4
			curateIDs[i], curateErrs[i] = h.eng.EnqueueCVECurate(ctx, CVECurateJobPayload{Trigger: "manual"})
		}()
	}
	close(start4)
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, curateErrs[i], "worker %d curate enqueue", i)
		require.Equal(t, curateIDs[0], curateIDs[i])
	}
	require.Equal(t, 1, h.st.JobCountByKind(ctx, JobKindCVECurate))
	_, err = h.st.DB().ExecContext(ctx, `UPDATE jobs SET status='done' WHERE kind=?`, JobKindCVECurate)
	require.NoError(t, err)
	schedCounts := make([]int, workers)
	schedErrs := make([]error, workers)
	start5 := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start5
			schedCounts[i], schedErrs[i] = h.eng.ScheduleCurator(ctx)
		}()
	}
	close(start5)
	wg.Wait()
	totalScheduled := 0
	for i := 0; i < workers; i++ {
		require.NoError(t, schedErrs[i], "worker %d curator schedule", i)
		totalScheduled += schedCounts[i]
	}
	require.LessOrEqual(t, totalScheduled, 1)
	activeCurate, err := h.st.ListActiveJobsByKind(ctx, JobKindCVECurate)
	require.NoError(t, err)
	require.Len(t, activeCurate, 1)
	require.Equal(t, 2, h.st.JobCountByKind(ctx, JobKindCVECurate))

	// Disabled curator (settings disabled or handler ErrCuratorDisabled) is
	// respected: no enqueue and graceful job success with disabled audit event.
	h2 := newHarness(t)
	seedCuratorSettings(t, h2, func(s *domain.CuratorSettings) {
		s.Enabled = false
	})
	count, err := h2.eng.ScheduleCurator(h2.ctx)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Zero(t, h2.st.JobCountByKind(h2.ctx, JobKindCVECurate))
	seedCuratorSettings(t, h2, func(s *domain.CuratorSettings) {
		s.Enabled = true
		s.Paused = true
	})
	count, err = h2.eng.ScheduleCurator(h2.ctx)
	require.NoError(t, err)
	require.Zero(t, count, "paused curator settings must suppress scheduled enqueue")
	require.Zero(t, h2.st.JobCountByKind(h2.ctx, JobKindCVECurate))
	seedCuratorSettings(t, h2, nil)
	h2.eng.Curator = &fakeCurateRunner{
		run: domain.KBCurationRun{
			ID: "soak-disabled-run", Trigger: domain.KBCurationTriggerManual,
			Status: domain.KBCurationStatusStopped, Error: "curator disabled",
		},
		err: curator.ErrCuratorDisabled,
	}
	require.NoError(t, h2.eng.ExecuteCVECurate(h2.ctx, "", "manual"))
	curatorSettings, err := h2.st.GetCuratorSettings(h2.ctx)
	require.NoError(t, err)
	require.True(t, curatorSettings.LastRunAt.IsZero(), "disabled curator must not advance last_run_at")
	events := curateEvents(t, h2)
	require.NotEmpty(t, events)
	var disabledPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[len(events)-1].PayloadJSON), &disabledPayload))
	require.Equal(t, true, disabledPayload["disabled"])
	require.Equal(t, "stopped", disabledPayload["status"])
	require.NoError(t, h2.st.VerifyEventChain(h2.ctx))

	// Concurrent retention enqueues coalesce per dry_run value.
	rf := newRetentionJobFixture(t)
	retIDs := make([]string, workers)
	retErrs := make([]error, workers)
	start6 := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start6
			retIDs[i], retErrs[i] = rf.eng.EnqueueRetention(rf.ctx, true)
		}()
	}
	close(start6)
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, retErrs[i], "worker %d retention enqueue", i)
		require.Equal(t, retIDs[0], retIDs[i])
	}
	require.Equal(t, 1, rf.st.JobCountByKind(rf.ctx, JobKindRetention))
	_, err = rf.st.DB().ExecContext(rf.ctx, `UPDATE jobs SET status='done' WHERE id=?`, retIDs[0])
	require.NoError(t, err)
	retFalseIDs := make([]string, workers)
	retFalseErrs := make([]error, workers)
	start7 := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start7
			retFalseIDs[i], retFalseErrs[i] = rf.eng.EnqueueRetention(rf.ctx, false)
		}()
	}
	close(start7)
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, retFalseErrs[i])
		require.Equal(t, retFalseIDs[0], retFalseIDs[i])
		require.NotEqual(t, retIDs[0], retFalseIDs[i])
	}
	require.Equal(t, 2, rf.st.JobCountByKind(rf.ctx, JobKindRetention))
	require.NoError(t, h.st.VerifyEventChain(ctx))
}

func TestSoakParallelSchedulerResourceLocksBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cycles := soakEngineIterations(t, 2, 5, 2, 8)
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 3
	h.eng.ControlPollInterval = 5 * time.Millisecond

	for cycle := 0; cycle < cycles; cycle++ {
		prefix := fmt.Sprintf("c%d-", cycle)
		idA1, idA2 := prefix+"a1", prefix+"a2"
		idB1, idB2 := prefix+"b1", prefix+"b2"
		idC1 := prefix + "c1"
		var startedMu sync.Mutex
		started := map[string]chan struct{}{}
		releases := map[string]chan struct{}{}
		for _, id := range []string{idA1, idA2, idB1, idB2, idC1} {
			started[id] = make(chan struct{}, 1)
			releases[id] = make(chan struct{})
		}
		run := seedParallelRun(t, h, []parallelNodeSpec{
			{ID: idA1, Title: "A1", Resources: []string{"asset:A"}},
			{ID: idA2, Title: "A2", Resources: []string{"asset:A"}},
			{ID: idB1, Title: "B1", Resources: []string{"asset:B"}},
			{ID: idB2, Title: "B2", Resources: []string{"asset:B"}},
			{ID: idC1, Title: "C1", Resources: []string{"asset:C"}},
		})
		resourceFor := map[string]string{
			idA1: "asset:A", idA2: "asset:A",
			idB1: "asset:B", idB2: "asset:B",
			idC1: "asset:C",
		}
		var active, maxActive atomic.Int32
		var resourceMu sync.Mutex
		activeByResource := map[string]int{}
		maxByResource := map[string]int{}
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RoleRecon:
				id := req.NodeID
				resource, ok := resourceFor[id]
				if !ok {
					return gateway.CallResult{}, fmt.Errorf("unexpected node %q", id)
				}
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				resourceMu.Lock()
				activeByResource[resource]++
				if activeByResource[resource] > maxByResource[resource] {
					maxByResource[resource] = activeByResource[resource]
				}
				resourceMu.Unlock()
				startedMu.Lock()
				ch := started[id]
				startedMu.Unlock()
				select {
				case ch <- struct{}{}:
				default:
				}
				select {
				case <-releases[id]:
				case <-ctx.Done():
					active.Add(-1)
					resourceMu.Lock()
					activeByResource[resource]--
					resourceMu.Unlock()
					return gateway.CallResult{}, ctx.Err()
				}
				resourceMu.Lock()
				activeByResource[resource]--
				resourceMu.Unlock()
				active.Add(-1)
				return gateway.CallResult{Text: reportJSON(t, id+" done", []string{id + " observation"}, nil, nil)}, nil
			case agents.RoleReporter:
				return gateway.CallResult{Text: "# Report"}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		errCh := make(chan error, 1)
		go func() { errCh <- h.eng.ExecuteRun(ctx, run.ID) }()

		readStarted := func() string {
			t.Helper()
			deadline := time.Now().Add(3 * time.Second)
			for {
				startedMu.Lock()
				for id, ch := range started {
					select {
					case <-ch:
						startedMu.Unlock()
						return id
					default:
					}
				}
				startedMu.Unlock()
				if time.Now().After(deadline) {
					t.Fatal("timed out waiting for parallel node to start")
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
		firstStart := readStarted()
		secondStart := readStarted()
		thirdStart := readStarted()
		require.ElementsMatch(t, []string{idA1, idB1, idC1}, []string{firstStart, secondStart, thirdStart},
			"first wave must take one node per distinct resource")
		require.EqualValues(t, 3, maxActive.Load())
		require.Equal(t, idA1, lockOwner(t, h, "asset:A"))
		require.Equal(t, idB1, lockOwner(t, h, "asset:B"))
		require.Equal(t, idC1, lockOwner(t, h, "asset:C"))
		close(releases[idA1])
		fourthStart := readStarted()
		require.Equal(t, idA2, fourthStart, "waiting node on released resource must start next")
		require.Equal(t, idA2, lockOwner(t, h, "asset:A"))
		require.LessOrEqual(t, maxActive.Load(), int32(3), "MaxConcurrentNodes bound violated")
		for _, id := range []string{idA2, idB1, idB2, idC1} {
			close(releases[id])
		}
		require.NoError(t, waitForError(t, errCh, "parallel run completion"))
		h.requireRunStatus(run.ID, domain.RunCompleted)
		require.Zero(t, lockRowCount(t, h), "all resource locks must be released")
		require.LessOrEqual(t, maxActive.Load(), int32(3))
		resourceMu.Lock()
		for resource, peak := range maxByResource {
			require.LessOrEqual(t, peak, 1, "resource %s had %d concurrent nodes", resource, peak)
		}
		resourceMu.Unlock()
		for _, id := range []string{idA1, idA2, idB1, idB2, idC1} {
			node, err := h.st.GetNode(h.ctx, id)
			require.NoError(t, err)
			require.Equal(t, domain.NodeDone, node.Status, "node %s", id)
		}
		require.NoError(t, h.st.VerifyEventChain(ctx))
	}
}
