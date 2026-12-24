package engine

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/toolexec"
)

// TestWorkerDrainReleasesInFlightJob proves graceful shutdown: when the run
// context is cancelled while a job is executing, the loop waits ShutdownTimeout,
// cancels the job, and once the handler honors cancellation releases the lease
// back to queued (attempts/payload preserved) instead of marking it failed or
// leaving it leased until expiry. The loop returns nil.
func TestWorkerDrainReleasesInFlightJob(t *testing.T) {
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

	// StartRun enqueues the run job; the loop below claims and runs it.
	_, err := h.eng.StartRun(h.ctx, testEngagementID, "drain releases in-flight job", "", "")
	require.NoError(t, err)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour // never reclaim; the release path must requeue it.
	loop.ShutdownTimeout = 150 * time.Millisecond

	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx) }()

	// Wait until the job is genuinely in flight (blocking tool entered).
	waitForSignal(t, started, "in-flight tool to start")

	cancel()
	require.NoError(t, waitForError(t, done, "worker loop to drain and stop"))
	require.True(t, toolCanceled.Load(), "drain must cancel the in-flight job context")

	// The run job is back to queued, with no lease owner, and attempts are
	// preserved (a single claim, no extra failure attempt).
	jobID := runJobID(t, h)
	row := getJobRow(t, h, jobID)
	require.Equal(t, "queued", row.status)
	require.Empty(t, row.leaseOwner)
	require.Empty(t, row.lastError)
	require.Equal(t, 1, row.attempts)
}

// TestWorkerDrainLeavesLeaseWhenJobIgnoresCancellation proves the bounded fail
// path: a handler that ignores context cancellation must not block shutdown or
// run a second handler — its lease is left for expiry/reclaim and the loop
// still returns nil. The job stays leased (reclaimed later, not here).
func TestWorkerDrainLeavesLeaseWhenJobIgnoresCancellation(t *testing.T) {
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

	// A tool that ignores cancellation until released via unblock.
	started := make(chan struct{})
	unblock := make(chan struct{})
	var once bool
	h.tools.fn = func(_ context.Context, _ toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if !once {
			once = true
			close(started)
		}
		<-unblock // ignores ctx entirely
		return toolexec.ExecuteResult{}, nil
	}

	_, err := h.eng.StartRun(h.ctx, testEngagementID, "drain leaves stubborn lease", "", "")
	require.NoError(t, err)

	loop := NewWorkerLoop(h.eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = time.Hour
	loop.ShutdownTimeout = 50 * time.Millisecond

	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx) }()
	waitForSignal(t, started, "stubborn tool to start")

	cancel()
	// Loop must return nil even though the handler is still blocked: the lease
	// is left for reclaim after the bounded cancel grace.
	require.NoError(t, waitForError(t, done, "worker loop to stop despite stubborn job"))

	jobID := runJobID(t, h)
	row := getJobRow(t, h, jobID)
	require.Equal(t, "leased", row.status, "stubborn job lease is left for expiry/reclaim")

	close(unblock) // let the orphaned handler exit cleanly before teardown.
}

// runJobID returns the queue job id of the single run-kind job in the harness
// DB (StartRun enqueues exactly one). It polls briefly because the run job is
// enqueued inside StartRun's transaction, which may not be visible on the read
// connection the instant Claim races it.
func runJobID(t *testing.T, h *harness) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var id string
		err := h.st.DB().QueryRowContext(h.ctx,
			`SELECT id FROM jobs WHERE kind=? ORDER BY created_at LIMIT 1`, JobKindRun).Scan(&id)
		if err == nil {
			return id
		}
		if time.Now().After(deadline) {
			require.NoError(t, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
