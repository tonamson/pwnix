package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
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
	"pwnix/internal/toolexec"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

type loopJobRow struct {
	status     string
	leaseOwner string
	lastError  string
	attempts   int
}

func getJobRow(t *testing.T, h *harness, id string) loopJobRow {
	t.Helper()
	var row loopJobRow
	err := h.st.DB().QueryRowContext(h.ctx,
		`SELECT status, lease_owner, last_error, attempts FROM jobs WHERE id=?`, id).
		Scan(&row.status, &row.leaseOwner, &row.lastError, &row.attempts)
	require.NoError(t, err)
	return row
}

func waitForJobStatus(t *testing.T, h *harness, id, want string) loopJobRow {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		row := getJobRow(t, h, id)
		if row.status == want {
			return row
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for job %s status %q (got %q, last_error=%q)", id, want, row.status, row.lastError)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func seedTerminalRun(t *testing.T, h *harness, id string) {
	t.Helper()
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: id, EngagementID: testEngagementID, Goal: "already done",
		Origin: domain.OriginAPI, Status: domain.RunCompleted,
		ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}))
}

func TestWorkerLoopClaimsAndCompletesJobs(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	seedTerminalRun(t, h, "run-done")

	payload, err := json.Marshal(ReportJobPayload{RunID: "run-done"})
	require.NoError(t, err)
	jobID, err := h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
	require.NoError(t, err)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()

	row := waitForJobStatus(t, h, jobID, "done")
	require.Equal(t, 1, row.attempts)
	require.Empty(t, row.leaseOwner)
	require.Empty(t, row.lastError)

	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop"))
}

func TestWorkerLoopFailureMarksJobFailedAndContinues(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	seedTerminalRun(t, h, "run-done")

	badJobID, err := h.q.Enqueue(h.ctx, JobKindRun, []byte("{not-json"), *h.now)
	require.NoError(t, err)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()

	failed := waitForJobStatus(t, h, badJobID, "failed")
	require.Equal(t, 1, failed.attempts)
	require.Empty(t, failed.leaseOwner)
	require.Contains(t, failed.lastError, "decode run job payload")
	require.NotContains(t, failed.lastError, "\n")

	// The loop must keep processing after a failed job.
	payload, err := json.Marshal(ReportJobPayload{RunID: "run-done"})
	require.NoError(t, err)
	goodJobID, err := h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
	require.NoError(t, err)
	done := waitForJobStatus(t, h, goodJobID, "done")
	require.Equal(t, 1, done.attempts)

	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop"))
}

func TestWorkerLoopReclaimsExpiredJobAndProcessesIt(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	seedTerminalRun(t, h, "run-done")

	payload, err := json.Marshal(ReportJobPayload{RunID: "run-done"})
	require.NoError(t, err)
	jobID, err := h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
	require.NoError(t, err)

	// A dead worker claims the job and disappears; its lease expires.
	claimed, err := h.q.Claim(h.ctx, "dead-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, claimed)
	require.Equal(t, jobID, claimed.ID)
	require.Equal(t, 1, claimed.Attempts)
	*h.now = h.now.Add(31 * time.Second)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()

	row := waitForJobStatus(t, h, jobID, "done")
	require.Equal(t, 2, row.attempts)
	require.Empty(t, row.leaseOwner)
	require.Empty(t, row.lastError)

	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop"))
}

// TestWorkerLoopShutdownDrainsInFlightJobRunState checks the run-side contract
// of graceful drain (the queue-row contract is covered by drain_test.go): when
// shutdown cancels a cooperative in-flight job, the lease is released back to
// queued promptly (no lease-expiry wait) and the run itself is left Running —
// not failed or stopped — so a peer resumes it.
func TestWorkerLoopShutdownDrainsInFlightJobRunState(t *testing.T) {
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
			return gateway.CallResult{}, nil
		}
	}
	started, toolCanceled := installBlockingTool(h)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "shutdown test", "", "")
	require.NoError(t, err)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	loop.ShutdownTimeout = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()

	waitForSignal(t, started, "tool call to start")
	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop after cancellation"))
	require.True(t, toolCanceled.Load())

	// The cooperative job was released straight back to queued (no reclaim
	// clock advance needed) with no failure recorded.
	var jobID, status, leaseOwner, lastError string
	err = h.st.DB().QueryRowContext(h.ctx,
		`SELECT id, status, lease_owner, last_error FROM jobs`).Scan(&jobID, &status, &leaseOwner, &lastError)
	require.NoError(t, err)
	require.Equal(t, "queued", status)
	require.Empty(t, leaseOwner)
	require.Empty(t, lastError)
	require.Equal(t, 1, getJobRow(t, h, jobID).attempts)

	// The run itself was not failed/stopped by shutdown.
	stored, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, stored.Status)
	require.False(t, stored.StopRequested)
	require.Equal(t, 0, eventCount(h.events(run.ID), "run_failed"))
}

func TestWorkerLoopRunsJobsConcurrently(t *testing.T) {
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
			return gateway.CallResult{}, nil
		}
	}

	// Blocking tool that signals once two calls are in flight at the same time:
	// proof the worker runs two run-driver jobs concurrently. With a serial
	// loop (MaxConcurrentJobs<=1) the second run never starts and bothInFlight
	// never closes, so the test would time out.
	var inflight atomic.Int32
	bothInFlight := make(chan struct{})
	var once sync.Once
	h.tools.fn = func(ctx context.Context, _ toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if inflight.Add(1) >= 2 {
			once.Do(func() { close(bothInFlight) })
		}
		<-ctx.Done()
		return toolexec.ExecuteResult{}, ctx.Err()
	}

	_, err := h.eng.StartRun(h.ctx, testEngagementID, "run A", "", "")
	require.NoError(t, err)
	_, err = h.eng.StartRun(h.ctx, testEngagementID, "run B", "", "")
	require.NoError(t, err)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	loop.ShutdownTimeout = 100 * time.Millisecond
	loop.MaxConcurrentJobs = 2
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()

	waitForSignal(t, bothInFlight, "two run jobs to be in flight at once")
	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop after cancellation"))
}

type leaseLostCompleteQueue struct {
	queue.Queue
	mu        sync.Mutex
	completes int
}

func (q *leaseLostCompleteQueue) Complete(ctx context.Context, id, owner string) error {
	q.mu.Lock()
	q.completes++
	q.mu.Unlock()
	return queue.ErrLeaseLost
}

func (q *leaseLostCompleteQueue) completeCount() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.completes
}

func TestWorkerLoopLeaseLostOnCompleteKeepsRunning(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	seedTerminalRun(t, h, "run-a")
	seedTerminalRun(t, h, "run-b")

	wrapped := &leaseLostCompleteQueue{Queue: h.q}
	h.eng.Queue = wrapped

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	ctx, cancel := context.WithCancel(h.ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- loop.Run(ctx) }()

	for _, runID := range []string{"run-a", "run-b"} {
		payload, err := json.Marshal(ReportJobPayload{RunID: runID})
		require.NoError(t, err)
		_, err = h.q.Enqueue(h.ctx, JobKindReport, payload, *h.now)
		require.NoError(t, err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for wrapped.completeCount() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for lease-lost completions (got %d)", wrapped.completeCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-errCh:
		t.Fatalf("worker loop exited after lease loss: %v", err)
	default:
	}

	cancel()
	require.NoError(t, waitForError(t, errCh, "worker loop to stop"))
}
