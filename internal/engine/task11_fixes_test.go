package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func lastCheckpointPhase(t *testing.T, h *harness, runID string) string {
	t.Helper()
	cps := h.checkpoints(runID)
	require.NotEmpty(t, cps)
	var state map[string]any
	require.NoError(t, json.Unmarshal([]byte(cps[len(cps)-1].StateJSON), &state))
	phase, _ := state["phase"].(string)
	return phase
}

func TestPauseForApprovalStopRequestedDoesNotDeadlock(t *testing.T) {
	makePlan := func() string {
		return planJSON(t, []agents.PlanNode{
			{Title: "Approval step", AgentRole: agents.RoleRecon, Instructions: "fetch", SuccessCriteria: "done"},
		})
	}

	t.Run("serial", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		h.eng.ControlPollInterval = time.Hour
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RolePlanner:
				return gateway.CallResult{Text: makePlan()}, nil
			case agents.RoleRecon:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-1", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		var toolCalls atomic.Int32
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			toolCalls.Add(1)
			approval := domain.Approval{
				ID: "approval-stop-serial", RunID: req.RunID, NodeID: req.NodeID,
				ToolInvocationID: "inv-stop-serial", Description: "approve fetch", Risk: "medium",
				Status: domain.ApprovalPending, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute),
			}
			if err := h.st.CreateApproval(ctx, approval); err != nil {
				return toolexec.ExecuteResult{}, err
			}
			if err := h.eng.StopRun(ctx, req.RunID); err != nil {
				return toolexec.ExecuteResult{}, err
			}
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{ApprovalID: approval.ID, Approval: approval}
		}

		run, err := h.eng.StartRun(h.ctx, testEngagementID, "stop during approval", "", "")
		require.NoError(t, err)
		errCh := make(chan error, 1)
		go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
		require.NoError(t, waitForError(t, errCh, "serial stop-during-approval run"))

		h.requireRunStatus(run.ID, domain.RunStopped)
		require.Equal(t, int32(1), toolCalls.Load())
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "run_stopped"))
		require.False(t, hasEventKind(evs, "run_paused"))
		require.Equal(t, 0, eventCount(evs, "approval_requested"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("parallel drains sibling", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		h.eng.MaxConcurrentNodes = 2
		h.eng.ControlPollInterval = time.Hour
		run := seedParallelRun(t, h, []parallelNodeSpec{
			{ID: "appr-node", Title: "Approval", Role: agents.RoleRecon},
			{ID: "sib-node", Title: "Sibling", Role: agents.RoleRecon},
		})
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RoleRecon:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-" + req.NodeID, Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		sibStarted := make(chan struct{})
		closeSibStarted := onceCloser(sibStarted)
		sibCanceled := make(chan struct{})
		closeSibCanceled := onceCloser(sibCanceled)
		var toolCalls atomic.Int32
		abort := make(chan struct{})
		closeAbort := onceCloser(abort)
		t.Cleanup(func() {
			closeAbort()
			closeSibStarted()
			closeSibCanceled()
		})
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			toolCalls.Add(1)
			switch req.NodeID {
			case "sib-node":
				closeSibStarted()
				select {
				case <-ctx.Done():
					closeSibCanceled()
					return toolexec.ExecuteResult{}, ctx.Err()
				case <-abort:
					return toolexec.ExecuteResult{}, errors.New("test abort")
				}
			case "appr-node":
				select {
				case <-sibStarted:
				case <-abort:
					return toolexec.ExecuteResult{}, errors.New("test abort")
				}
				approval := domain.Approval{
					ID: "approval-stop-par", RunID: req.RunID, NodeID: req.NodeID,
					ToolInvocationID: "inv-stop-par", Description: "approve fetch", Risk: "medium",
					Status: domain.ApprovalPending, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute),
				}
				if err := h.st.CreateApproval(ctx, approval); err != nil {
					return toolexec.ExecuteResult{}, err
				}
				if err := h.eng.StopRun(ctx, req.RunID); err != nil {
					return toolexec.ExecuteResult{}, err
				}
				return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{ApprovalID: approval.ID, Approval: approval}
			default:
				return toolexec.ExecuteResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
			}
		}

		errCh := make(chan error, 1)
		go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
		require.NoError(t, waitForError(t, errCh, "parallel stop-during-approval run"))
		waitForSignal(t, sibCanceled, "sibling cancellation")
		h.requireRunStatus(run.ID, domain.RunStopped)
		require.Equal(t, int32(2), toolCalls.Load())
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "run_stopped"))
		require.False(t, hasEventKind(evs, "run_paused"))
		require.Equal(t, 0, eventCount(evs, "approval_requested"))
		require.Equal(t, 0, lockRowCount(t, h))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func TestParallelPauseStopDrainsBeforeTransition(t *testing.T) {
	for _, tc := range []struct {
		name       string
		control    string
		wantStatus domain.RunStatus
		wantEvent  string
		wantPhase  string
	}{
		{name: "pause", control: "pause", wantStatus: domain.RunPaused, wantEvent: "run_paused", wantPhase: "paused"},
		{name: "stop", control: "stop", wantStatus: domain.RunStopped, wantEvent: "run_stopped", wantPhase: "stopped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.seedAll(0)
			h.eng.MaxConcurrentNodes = 2
			h.eng.ControlPollInterval = 5 * time.Millisecond
			run := seedParallelRun(t, h, []parallelNodeSpec{
				{ID: "hold-a", Title: "Hold A", Resources: []string{"asset:a"}},
				{ID: "hold-b", Title: "Hold B", Resources: []string{"asset:b"}},
			})
			h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
				switch req.AgentRole {
				case agents.RoleRecon:
					return gateway.CallResult{ToolCalls: []providers.ToolCall{{
						ID: "call-" + req.NodeID, Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
					}}}, nil
				default:
					return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
				}
			}
			started := make(chan string, 2)
			releaseA := make(chan struct{})
			closeReleaseA := onceCloser(releaseA)
			abort := make(chan struct{})
			closeAbort := onceCloser(abort)
			t.Cleanup(func() {
				closeAbort()
				closeReleaseA()
			})
			h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
				started <- req.NodeID
				if req.NodeID == "hold-a" {
					// Deliberately ignores context cancellation until released so
					// the scheduler must wait in drain before transitioning.
					select {
					case <-releaseA:
					case <-abort:
					}
					return toolexec.ExecuteResult{}, errors.New("released after control request")
				}
				select {
				case <-ctx.Done():
					return toolexec.ExecuteResult{}, ctx.Err()
				case <-abort:
					return toolexec.ExecuteResult{}, errors.New("test abort")
				}
			}

			errCh := make(chan error, 1)
			go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
			for i := 0; i < 2; i++ {
				select {
				case <-started:
				case <-time.After(3 * time.Second):
					t.Fatalf("timed out waiting for node start %d", i+1)
				}
			}
			require.Equal(t, 2, lockRowCount(t, h))

			switch tc.control {
			case "pause":
				require.NoError(t, h.eng.PauseRun(h.ctx, run.ID))
			case "stop":
				require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
			}
			// Give the scheduler time to observe the request and enter drain.
			time.Sleep(100 * time.Millisecond)

			mid, err := h.st.GetRun(h.ctx, run.ID)
			require.NoError(t, err)
			require.Equal(t, domain.RunRunning, mid.Status, "run transition must wait for active nodes to drain")
			evsMid := h.events(run.ID)
			require.False(t, hasEventKind(evsMid, tc.wantEvent), "transition event emitted before drain completed")
			require.GreaterOrEqual(t, lockRowCount(t, h), 1, "blocked node must still hold its lock during drain")
			for _, cp := range h.checkpoints(run.ID) {
				require.NotContains(t, cp.StateJSON, `"phase":"`+tc.wantPhase+`"`)
			}

			closeReleaseA()
			require.NoError(t, waitForError(t, errCh, "parallel "+tc.name+" run"))
			final := h.requireRunStatus(run.ID, tc.wantStatus)
			if tc.control == "stop" {
				require.True(t, final.StopRequested)
			} else {
				require.True(t, final.PauseRequested)
			}
			evs := h.events(run.ID)
			require.Equal(t, 1, eventCount(evs, tc.wantEvent))
			require.Equal(t, tc.wantPhase, lastCheckpointPhase(t, h, run.ID))
			require.Equal(t, 0, lockRowCount(t, h))
			transitionIdx := eventIndex(evs, tc.wantEvent, "")
			require.GreaterOrEqual(t, transitionIdx, 0)
			for i := transitionIdx + 1; i < len(evs); i++ {
				require.NotEqual(t, "node_done", evs[i].Kind, "node completion persisted after transition")
			}

			// No goroutine may write node/checkpoint events after the run returns.
			eventCountAfter := len(h.events(run.ID))
			checkpointCountAfter := len(h.checkpoints(run.ID))
			time.Sleep(30 * time.Millisecond)
			require.Equal(t, eventCountAfter, len(h.events(run.ID)))
			require.Equal(t, checkpointCountAfter, len(h.checkpoints(run.ID)))
			require.NoError(t, h.st.VerifyEventChain(h.ctx))
		})
	}
}

func TestParallelPauseStopFastSiblingNoPostTransitionWrites(t *testing.T) {
	for _, control := range []string{"pause", "stop"} {
		t.Run(control, func(t *testing.T) {
			for i := 0; i < 6; i++ {
				h := newHarness(t)
				h.seedAll(0)
				h.eng.MaxConcurrentNodes = 2
				h.eng.ControlPollInterval = 5 * time.Millisecond
				run := seedParallelRun(t, h, []parallelNodeSpec{
					{ID: "fast-node", Title: "Fast"},
					{ID: "slow-node", Title: "Slow"},
				})
				slowStarted := make(chan struct{})
				closeSlowStarted := onceCloser(slowStarted)
				fastGo := make(chan struct{})
				closeFastGo := onceCloser(fastGo)
				releaseSlow := make(chan struct{})
				closeReleaseSlow := onceCloser(releaseSlow)
				abort := make(chan struct{})
				closeAbort := onceCloser(abort)
				t.Cleanup(func() {
					closeAbort()
					closeSlowStarted()
					closeFastGo()
					closeReleaseSlow()
				})
				fastReport := reportJSON(t, "fast done", []string{"fast obs"}, nil, nil)
				h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
					switch req.AgentRole {
					case agents.RoleRecon:
						switch req.NodeID {
						case "fast-node":
							select {
							case <-fastGo:
								return gateway.CallResult{Text: fastReport}, nil
							case <-abort:
								return gateway.CallResult{}, errors.New("test abort")
							}
						case "slow-node":
							return gateway.CallResult{ToolCalls: []providers.ToolCall{{
								ID: "call-slow", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
							}}}, nil
						}
						return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
					case agents.RoleReporter:
						return gateway.CallResult{Text: parallelNarrative}, nil
					default:
						return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
					}
				}
				h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
					closeSlowStarted()
					select {
					case <-releaseSlow:
						return toolexec.ExecuteResult{}, ctx.Err()
					case <-ctx.Done():
						return toolexec.ExecuteResult{}, ctx.Err()
					case <-abort:
						return toolexec.ExecuteResult{}, errors.New("test abort")
					}
				}

				errCh := make(chan error, 1)
				go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
				waitForSignal(t, slowStarted, "slow node start")
				switch control {
				case "pause":
					require.NoError(t, h.eng.PauseRun(h.ctx, run.ID))
				case "stop":
					require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
				}
				// Let the fast sibling complete (or be cancelled) while the
				// pause/stop request is pending and the slow sibling drains.
				closeFastGo()
				time.Sleep(30 * time.Millisecond)
				closeReleaseSlow()
				require.NoError(t, waitForError(t, errCh, "fast sibling "+control+" run"))

				wantStatus := domain.RunPaused
				wantEvent := "run_paused"
				wantPhase := "paused"
				if control == "stop" {
					wantStatus = domain.RunStopped
					wantEvent = "run_stopped"
					wantPhase = "stopped"
				}
				h.requireRunStatus(run.ID, wantStatus)
				require.Equal(t, wantPhase, lastCheckpointPhase(t, h, run.ID))
				evs := h.events(run.ID)
				transIdx := -1
				fastDoneIdx := -1
				for idx, ev := range evs {
					if ev.Kind == wantEvent {
						transIdx = idx
					}
					if ev.Kind == "node_done" && ev.NodeID == "fast-node" {
						fastDoneIdx = idx
					}
				}
				require.GreaterOrEqual(t, transIdx, 0)
				if fastDoneIdx >= 0 {
					require.Less(t, fastDoneIdx, transIdx, "fast sibling node_done persisted after transition")
				}
				for i := transIdx + 1; i < len(evs); i++ {
					require.NotEqual(t, "node_done", evs[i].Kind, "node_done after transition")
					require.NotEqual(t, "node_started", evs[i].Kind, "node_started after transition")
				}
				eventCountAfter := len(evs)
				checkpointCountAfter := len(h.checkpoints(run.ID))
				time.Sleep(15 * time.Millisecond)
				require.Equal(t, eventCountAfter, len(h.events(run.ID)))
				require.Equal(t, checkpointCountAfter, len(h.checkpoints(run.ID)))
				require.Equal(t, 0, lockRowCount(t, h))
				require.NoError(t, h.st.VerifyEventChain(h.ctx))
			}
		})
	}
}

func TestParallelNodeFailureWaitsForDrainBeforeFinalize(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "fail-a", Title: "Fail A"},
		{ID: "slow-b", Title: "Slow B", Resources: []string{"asset:slow"}},
	})
	slowStarted := make(chan struct{})
	closeSlowStarted := onceCloser(slowStarted)
	failTriggered := make(chan struct{})
	closeFailTriggered := onceCloser(failTriggered)
	releaseSlow := make(chan struct{})
	closeReleaseSlow := onceCloser(releaseSlow)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	t.Cleanup(func() {
		closeAbort()
		closeSlowStarted()
		closeReleaseSlow()
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			if req.NodeID == "fail-a" {
				select {
				case <-slowStarted:
				case <-abort:
					return gateway.CallResult{}, errors.New("test abort")
				}
				closeFailTriggered()
				return gateway.CallResult{}, errors.New("boom node failure")
			}
			if req.NodeID == "slow-b" {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-slow", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		closeSlowStarted()
		select {
		case <-releaseSlow:
			return toolexec.ExecuteResult{}, ctx.Err()
		case <-abort:
			return toolexec.ExecuteResult{}, errors.New("test abort")
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, slowStarted, "slow sibling tool start")
	waitForSignal(t, failTriggered, "failing node to fail")
	time.Sleep(100 * time.Millisecond)

	mid, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, mid.Status, "failure finalization must wait for sibling drain")
	require.Empty(t, mid.Error)
	require.False(t, hasEventKind(h.events(run.ID), "run_failed"))
	snaps, err := h.st.ListGraphSnapshotsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, snaps, "final snapshot must not be created before sibling drain")
	require.Equal(t, 1, lockRowCount(t, h))

	closeReleaseSlow()
	err = waitForError(t, errCh, "parallel failed run")
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom node failure")
	failed := h.requireRunStatus(run.ID, domain.RunFailed)
	require.Contains(t, failed.Error, "boom node failure")
	require.Equal(t, 0, lockRowCount(t, h))
	snaps, err = h.st.ListGraphSnapshotsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, snaps, 1)
	require.Equal(t, "final", snaps[0].Label)
	require.Equal(t, "failed", lastCheckpointPhase(t, h, run.ID))
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "run_failed"))
	require.Equal(t, 1, eventCount(evs, "node_failed"))
	failedIdx := eventIndex(evs, "run_failed", "")
	require.GreaterOrEqual(t, failedIdx, 0)
	for i := failedIdx + 1; i < len(evs); i++ {
		require.NotEqual(t, "node_done", evs[i].Kind, "sibling completion persisted after run_failed")
	}
	eventCountAfter := len(evs)
	checkpointCountAfter := len(h.checkpoints(run.ID))
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, eventCountAfter, len(h.events(run.ID)))
	require.Equal(t, checkpointCountAfter, len(h.checkpoints(run.ID)))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestParallelDispatchFailureWaitsForDrainBeforeFinalize(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "slow-ok", Title: "Slow OK", Resources: []string{"asset:slow"}},
		{ID: "bad-res", Title: "Bad Resources"},
	})
	// Keep bad-res out of the first dispatch pass; it becomes ready while
	// slow-ok is already executing so the dispatch parse error races an active
	// sibling and must drain it before finalizing the failed run.
	badNode, err := h.st.GetNode(h.ctx, "bad-res")
	require.NoError(t, err)
	badNode.Status = domain.NodeDone
	require.NoError(t, h.st.UpdateNode(h.ctx, *badNode))
	slowStarted := make(chan struct{})
	closeSlowStarted := onceCloser(slowStarted)
	releaseSlow := make(chan struct{})
	closeReleaseSlow := onceCloser(releaseSlow)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	t.Cleanup(func() {
		closeAbort()
		closeSlowStarted()
		closeReleaseSlow()
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			if req.NodeID != "slow-ok" {
				return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
			}
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-slow", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		closeSlowStarted()
		select {
		case <-releaseSlow:
			return toolexec.ExecuteResult{}, ctx.Err()
		case <-abort:
			return toolexec.ExecuteResult{}, errors.New("test abort")
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, slowStarted, "slow node tool start")
	curBad, err := h.st.GetNode(h.ctx, "bad-res")
	require.NoError(t, err)
	curBad.Status = domain.NodeReady
	curBad.InputJSON = `{"instructions":"bad","resources":[""]}`
	require.NoError(t, h.st.UpdateNode(h.ctx, *curBad))
	time.Sleep(100 * time.Millisecond)

	mid, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, mid.Status, "dispatch failure must wait for active node drain")
	require.False(t, hasEventKind(h.events(run.ID), "run_failed"))
	snaps, err := h.st.ListGraphSnapshotsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, snaps)
	require.Equal(t, 1, lockRowCount(t, h))

	closeReleaseSlow()
	err = waitForError(t, errCh, "dispatch failure run")
	require.Error(t, err)
	require.Contains(t, err.Error(), "parse node resources")
	h.requireRunStatus(run.ID, domain.RunFailed)
	require.Equal(t, 0, lockRowCount(t, h))
	snaps, err = h.st.ListGraphSnapshotsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, snaps, 1)
	require.Equal(t, "failed", lastCheckpointPhase(t, h, run.ID))
	require.Equal(t, 1, eventCount(h.events(run.ID), "run_failed"))
	badNode, err = h.st.GetNode(h.ctx, "bad-res")
	require.NoError(t, err)
	require.Equal(t, domain.NodeFailed, badNode.Status)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestParallelApprovalPauseWaitsForSiblingDrain(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "appr", Title: "Approval", Resources: []string{"asset:appr"}},
		{ID: "sib", Title: "Sibling", Resources: []string{"asset:sib"}},
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-" + req.NodeID, Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	sibStarted := make(chan struct{})
	closeSibStarted := onceCloser(sibStarted)
	apprReturned := make(chan struct{})
	closeApprReturned := onceCloser(apprReturned)
	releaseSib := make(chan struct{})
	closeReleaseSib := onceCloser(releaseSib)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	t.Cleanup(func() {
		closeAbort()
		closeSibStarted()
		closeReleaseSib()
	})
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		switch req.NodeID {
		case "sib":
			closeSibStarted()
			select {
			case <-releaseSib:
				return toolexec.ExecuteResult{}, ctx.Err()
			case <-abort:
				return toolexec.ExecuteResult{}, errors.New("test abort")
			}
		case "appr":
			select {
			case <-sibStarted:
			case <-abort:
				return toolexec.ExecuteResult{}, errors.New("test abort")
			}
			approval := domain.Approval{
				ID: "approval-parallel", RunID: req.RunID, NodeID: req.NodeID,
				ToolInvocationID: "inv-parallel", Description: "approve fetch", Risk: "medium",
				Status: domain.ApprovalPending, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute),
			}
			if err := h.st.CreateApproval(ctx, approval); err != nil {
				return toolexec.ExecuteResult{}, err
			}
			closeApprReturned()
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{ApprovalID: approval.ID, Approval: approval}
		default:
			return toolexec.ExecuteResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, sibStarted, "sibling tool start")
	waitForSignal(t, apprReturned, "approval tool return")
	waitUntil(t, "approval node waiting", func() bool {
		n, err := h.st.GetNode(h.ctx, "appr")
		return err == nil && n.Status == domain.NodeWaitingApproval
	})
	time.Sleep(100 * time.Millisecond)

	mid, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, mid.Status, "approval pause transition must wait for sibling drain")
	evsMid := h.events(run.ID)
	require.False(t, hasEventKind(evsMid, "approval_requested"))
	require.False(t, hasEventKind(evsMid, "run_paused"))
	require.Equal(t, 1, lockRowCount(t, h), "draining sibling must still hold its lock")

	closeReleaseSib()
	require.NoError(t, waitForError(t, errCh, "parallel approval pause run"))
	paused := h.requireRunStatus(run.ID, domain.RunPaused)
	require.False(t, paused.PauseRequested)
	require.Equal(t, "awaiting_approval", lastCheckpointPhase(t, h, run.ID))
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "approval_requested"))
	require.Equal(t, 1, eventCount(evs, "run_paused"))
	require.Equal(t, 0, lockRowCount(t, h))
	apprNode, err := h.st.GetNode(h.ctx, "appr")
	require.NoError(t, err)
	require.Equal(t, domain.NodeWaitingApproval, apprNode.Status)
	sibNode, err := h.st.GetNode(h.ctx, "sib")
	require.NoError(t, err)
	require.Equal(t, domain.NodeReady, sibNode.Status, "drained sibling must be reset ready for resume")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestPauseStopRaceNeverLeavesPausedTerminal(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	const iterations = 50
	for i := 0; i < iterations; i++ {
		id := fmt.Sprintf("race-%02d", i)
		require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
			ID: id, EngagementID: testEngagementID, Goal: "pause stop race",
			Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
			CreatedAt: *h.now,
		}))
		start := make(chan struct{})
		pauseErrCh := make(chan error, 1)
		stopErrCh := make(chan error, 1)
		go func() {
			<-start
			pauseErrCh <- h.eng.PauseRun(h.ctx, id)
		}()
		go func() {
			<-start
			stopErrCh <- h.eng.StopRun(h.ctx, id)
		}()
		close(start)
		pauseErr := <-pauseErrCh
		stopErr := <-stopErrCh
		require.NoError(t, stopErr, "iteration %d", i)
		if pauseErr != nil {
			require.ErrorIs(t, pauseErr, store.ErrConflict, "iteration %d", i)
		}
		cur, err := h.st.GetRun(h.ctx, id)
		require.NoError(t, err)
		require.Equal(t, domain.RunStopped, cur.Status, "iteration %d: stop must win over pause", i)
		require.True(t, cur.StopRequested, "iteration %d", i)
		require.False(t, cur.EndedAt.IsZero(), "iteration %d", i)
		evs := h.events(id)
		if pi := eventIndex(evs, "run_paused", ""); pi >= 0 {
			si := eventIndex(evs, "run_stopped", "")
			require.Greater(t, si, pi, "iteration %d: run_stopped must follow any run_paused", i)
		}
		require.Equal(t, "stopped", lastCheckpointPhase(t, h, id), "iteration %d", i)
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestTerminalRunNotOverwrittenByPauseTransitions(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	for _, status := range []domain.RunStatus{domain.RunStopped, domain.RunCompleted, domain.RunFailed} {
		id := "terminal-" + string(status)
		require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
			ID: id, EngagementID: testEngagementID, Goal: "terminal",
			Origin: domain.OriginAPI, Status: status, StopRequested: status == domain.RunStopped,
			ModelRoutingJSON: "{}", CreatedAt: *h.now,
		}))
		run, err := h.st.GetRun(h.ctx, id)
		require.NoError(t, err)
		require.NoError(t, h.eng.markPaused(h.ctx, run, "pause_requested"))
		require.NoError(t, h.eng.markBudgetExceeded(h.ctx, run, 1))
		require.NoError(t, h.eng.markStopped(h.ctx, run))
		cur, err := h.st.GetRun(h.ctx, id)
		require.NoError(t, err)
		require.Equal(t, status, cur.Status, "terminal status %s must not be overwritten", status)
		require.Empty(t, h.checkpoints(id))
		require.Empty(t, h.events(id))
	}
}

func TestExecuteRunReloadsFreshStateBeforeMarkRunning(t *testing.T) {
	for _, tc := range []struct {
		name       string
		control    string
		wantStatus domain.RunStatus
		wantEvent  string
		wantPhase  string
	}{
		{name: "stop", control: "stop", wantStatus: domain.RunStopped, wantEvent: "run_stopped", wantPhase: "stopped"},
		{name: "pause", control: "pause", wantStatus: domain.RunPaused, wantEvent: "run_paused", wantPhase: "paused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.seedAll(0)
			h.eng.ControlPollInterval = time.Hour
			h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
				return gateway.CallResult{}, errors.New("gateway must not be called when control requested before mark-running")
			}
			run, err := h.eng.StartRun(h.ctx, testEngagementID, "control startup race", "", "")
			require.NoError(t, err)

			// Hold stateMu and mutate the stored run row while ExecuteRun is
			// between lease acquisition and its initial state transition. It must
			// reload fresh state under stateMu instead of copying the stale row.
			h.eng.stateMu.Lock()
			locked := true
			defer func() {
				if locked {
					h.eng.stateMu.Unlock()
				}
			}()
			errCh := make(chan error, 1)
			go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
			waitUntil(t, "run lease claimed", func() bool {
				cur, gerr := h.st.GetRun(h.ctx, run.ID)
				return gerr == nil && cur.ExecutionOwner == h.eng.WorkerID
			})
			cur, err := h.st.GetRun(h.ctx, run.ID)
			require.NoError(t, err)
			if tc.control == "stop" {
				cur.StopRequested = true
			} else {
				cur.PauseRequested = true
			}
			require.NoError(t, h.st.UpdateRun(h.ctx, *cur))
			h.eng.stateMu.Unlock()
			locked = false

			require.NoError(t, waitForError(t, errCh, "startup "+tc.control+" run"))
			h.requireRunStatus(run.ID, tc.wantStatus)
			require.Empty(t, h.gw.snapshot(), "plan node must not execute after control request")
			evs := h.events(run.ID)
			require.Equal(t, 1, eventCount(evs, tc.wantEvent))
			require.False(t, hasEventKind(evs, "run_started"))
			require.Equal(t, tc.wantPhase, lastCheckpointPhase(t, h, run.ID))
			require.NoError(t, h.st.VerifyEventChain(h.ctx))
		})
	}
}

func TestParallelResourceLockRenewalFailureFailsRun(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	h.eng.HeartbeatInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "renew-node", Title: "Renewing", Resources: []string{"asset:renew"}},
	})
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			return gateway.CallResult{ToolCalls: []providers.ToolCall{{
				ID: "call-renew", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
			}}}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	started := make(chan struct{})
	closeStarted := onceCloser(started)
	canceled := make(chan struct{})
	closeCanceled := onceCloser(canceled)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	t.Cleanup(func() {
		closeAbort()
		closeStarted()
		closeCanceled()
	})
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		closeStarted()
		select {
		case <-ctx.Done():
			closeCanceled()
			return toolexec.ExecuteResult{}, ctx.Err()
		case <-abort:
			return toolexec.ExecuteResult{}, errors.New("test abort")
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	waitForSignal(t, started, "tool start")
	require.Equal(t, 1, lockRowCount(t, h))

	// Simulate lease loss so the next renewal fails with ErrResourceLockLost.
	_, err := h.st.DB().ExecContext(h.ctx, `DELETE FROM node_resource_locks`)
	require.NoError(t, err)

	err = waitForError(t, errCh, "run to fail closed on lock renewal loss")
	require.Error(t, err)
	require.ErrorIs(t, err, store.ErrResourceLockLost)
	waitForSignal(t, canceled, "node cancellation on lock loss")
	h.requireRunStatus(run.ID, domain.RunFailed)
	node, gerr := h.st.GetNode(h.ctx, "renew-node")
	require.NoError(t, gerr)
	require.Equal(t, domain.NodeFailed, node.Status)
	require.Equal(t, 0, lockRowCount(t, h))
	require.Equal(t, "failed", lastCheckpointPhase(t, h, run.ID))
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "run_failed"))
	require.Equal(t, 1, eventCount(evs, "node_failed"))
	require.False(t, hasEventKind(evs, "run_completed"))
	eventCountAfter := len(evs)
	checkpointCountAfter := len(h.checkpoints(run.ID))
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, eventCountAfter, len(h.events(run.ID)))
	require.Equal(t, checkpointCountAfter, len(h.checkpoints(run.ID)))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
