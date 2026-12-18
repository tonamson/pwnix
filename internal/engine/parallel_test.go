package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/providers"
	"rtresearch/internal/toolexec"
)

const parallelNarrative = "All good. Persistence and evasion activity was not performed."

func onceCloser(ch chan struct{}) func() {
	var once sync.Once
	return func() {
		once.Do(func() { close(ch) })
	}
}

type parallelNodeSpec struct {
	ID        string
	Title     string
	Role      string
	Resources []string
	RawInput  string
	DependsOn []string
}

func seedParallelRun(t *testing.T, h *harness, specs []parallelNodeSpec) *domain.Run {
	t.Helper()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "parallel scheduler test", domain.OriginAPI, "")
	require.NoError(t, err)
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	planNode.Status = domain.NodeDone
	planNode.OutputJSON = "{}"
	planNode.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))
	base := h.now.Add(time.Second)
	for i, spec := range specs {
		role := spec.Role
		if role == "" {
			role = agents.RoleRecon
		}
		title := spec.Title
		if title == "" {
			title = spec.ID
		}
		input := spec.RawInput
		if input == "" {
			payload := map[string]any{
				"instructions":     title,
				"success_criteria": "done",
			}
			if len(spec.Resources) > 0 {
				payload["resources"] = spec.Resources
			}
			b, merr := json.Marshal(payload)
			require.NoError(t, merr)
			input = string(b)
		}
		ts := base.Add(time.Duration(i+1) * time.Second)
		require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
			ID: spec.ID, RunID: run.ID, Type: domain.NodeAgent, AgentRole: role,
			Status: domain.NodeReady, Title: title, InputJSON: input, OutputJSON: "{}",
			CreatedAt: ts, UpdatedAt: ts,
		}))
		for _, dep := range spec.DependsOn {
			require.NoError(t, h.st.CreateNodeEdge(h.ctx, domain.NodeEdge{
				FromNode: dep, ToNode: spec.ID, Kind: domain.EdgeDependsOn,
			}))
		}
	}
	return run
}

func lockOwner(t *testing.T, h *harness, key string) string {
	t.Helper()
	var owner string
	err := h.st.DB().QueryRowContext(context.Background(),
		`SELECT node_id FROM node_resource_locks WHERE resource_key=?`, key).Scan(&owner)
	if err != nil {
		return ""
	}
	return owner
}

func lockRowCount(t *testing.T, h *harness) int {
	t.Helper()
	var n int
	require.NoError(t, h.st.DB().QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM node_resource_locks`).Scan(&n))
	return n
}

func waitForNodeStatus(t *testing.T, h *harness, nodeID string, status domain.NodeStatus) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		n, err := h.st.GetNode(h.ctx, nodeID)
		if err == nil && n.Status == status {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for node %s status %s (got %v err=%v)", nodeID, status, n, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestParallelNodesRespectResourceLocks(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 3
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "node-a", Title: "A", Resources: []string{"asset:1"}},
		{ID: "node-b", Title: "B", Resources: []string{"asset:1"}},
		{ID: "node-c", Title: "C", Resources: []string{"asset:2"}},
	})

	reportA := reportJSON(t, "A done", []string{"obs A"}, nil, nil)
	reportB := reportJSON(t, "B done", []string{"obs B"}, nil, nil)
	reportC := reportJSON(t, "C done", []string{"obs C"}, nil, nil)

	aStarted := make(chan struct{})
	cStarted := make(chan struct{})
	bStarted := make(chan struct{})
	releaseA := make(chan struct{})
	releaseC := make(chan struct{})
	closeA := onceCloser(releaseA)
	closeC := onceCloser(releaseC)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	runCtx, cancelRun := context.WithCancel(h.ctx)
	t.Cleanup(func() {
		closeAbort()
		cancelRun()
	})

	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}
	eventIdx := func(ev string) int {
		mu.Lock()
		defer mu.Unlock()
		for i, e := range events {
			if e == ev {
				return i
			}
		}
		return -1
	}
	var ownerAtB atomic.Value
	ownerAtB.Store("")

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			switch req.NodeID {
			case "node-a":
				record("a_start")
				close(aStarted)
				select {
				case <-releaseA:
					record("a_end")
					return gateway.CallResult{Text: reportA}, nil
				case <-abort:
					return gateway.CallResult{}, errors.New("test aborted")
				}
			case "node-c":
				record("c_start")
				close(cStarted)
				select {
				case <-releaseC:
					record("c_end")
					return gateway.CallResult{Text: reportC}, nil
				case <-abort:
					return gateway.CallResult{}, errors.New("test aborted")
				}
			case "node-b":
				record("b_start")
				var owner string
				_ = h.st.DB().QueryRowContext(h.ctx, `SELECT node_id FROM node_resource_locks WHERE resource_key=?`, "asset:1").Scan(&owner)
				ownerAtB.Store(owner)
				close(bStarted)
				return gateway.CallResult{Text: reportB}, nil
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected recon node %q", req.NodeID)
			}
		case agents.RoleReporter:
			return gateway.CallResult{Text: parallelNarrative}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(runCtx, run.ID) }()

	waitForSignal(t, aStarted, "node A to start")
	waitForSignal(t, cStarted, "node C to start")
	// A and C are both in flight: neither has ended and B is still blocked.
	require.Equal(t, -1, eventIdx("a_end"), "A must still be running while C starts")
	require.Equal(t, -1, eventIdx("c_end"), "C must still be running while A is running")
	select {
	case <-bStarted:
		t.Fatal("B started while A held the shared resource lock")
	default:
	}
	require.Equal(t, "node-a", lockOwner(t, h, "asset:1"))
	require.Equal(t, "node-c", lockOwner(t, h, "asset:2"))

	// Releasing A lets it finish; only after A releases asset:1 may B start.
	closeA()
	waitForSignal(t, bStarted, "node B to start after A releases lock")
	require.Equal(t, "node-b", ownerAtB.Load().(string), "B must own asset:1 when it starts")
	require.GreaterOrEqual(t, eventIdx("a_end"), 0)
	require.Less(t, eventIdx("a_end"), eventIdx("b_start"), "B must not overlap A (start after A ended)")
	require.Less(t, eventIdx("c_start"), eventIdx("a_end"), "A and C must overlap")

	closeC()
	require.NoError(t, waitForError(t, errCh, "parallel run completion"))
	require.GreaterOrEqual(t, eventIdx("c_end"), 0)
	require.Less(t, eventIdx("a_start"), eventIdx("c_end"), "A and C must overlap")
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 0, lockRowCount(t, h), "all resource locks must be released")
	reportNode := h.findNodeByType(run.ID, domain.NodeReport)
	require.NotNil(t, reportNode)
	require.Equal(t, domain.NodeDone, reportNode.Status)
	for _, id := range []string{"node-a", "node-b", "node-c"} {
		n, err := h.st.GetNode(h.ctx, id)
		require.NoError(t, err)
		require.Equal(t, domain.NodeDone, n.Status)
	}
}

func TestDefaultEngineRemainsSerial(t *testing.T) {
	h := newHarness(t)
	require.Equal(t, 0, h.eng.MaxConcurrentNodes, "default engine config leaves MaxConcurrentNodes unset")
	h.seedAll(0)
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "serial-a", Title: "Serial A", Resources: []string{"asset:shared"}},
		{ID: "serial-b", Title: "Serial B", Resources: []string{"asset:shared"}},
	})

	reportA := reportJSON(t, "serial A done", []string{"obs A"}, nil, nil)
	reportB := reportJSON(t, "serial B done", []string{"obs B"}, nil, nil)
	aStarted := make(chan struct{})
	bStarted := make(chan struct{})
	releaseA := make(chan struct{})
	releaseB := make(chan struct{})
	closeA := onceCloser(releaseA)
	closeB := onceCloser(releaseB)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	runCtx, cancelRun := context.WithCancel(h.ctx)
	t.Cleanup(func() {
		closeAbort()
		cancelRun()
	})

	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}
	eventIdx := func(ev string) int {
		mu.Lock()
		defer mu.Unlock()
		for i, e := range events {
			if e == ev {
				return i
			}
		}
		return -1
	}
	var active, maxActive atomic.Int32

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer active.Add(-1)
			switch req.NodeID {
			case "serial-a":
				record("a_start")
				close(aStarted)
				select {
				case <-releaseA:
					record("a_end")
					return gateway.CallResult{Text: reportA}, nil
				case <-abort:
					return gateway.CallResult{}, errors.New("test aborted")
				}
			case "serial-b":
				record("b_start")
				close(bStarted)
				select {
				case <-releaseB:
					record("b_end")
					return gateway.CallResult{Text: reportB}, nil
				case <-abort:
					return gateway.CallResult{}, errors.New("test aborted")
				}
			}
			return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
		case agents.RoleReporter:
			return gateway.CallResult{Text: parallelNarrative}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(runCtx, run.ID) }()
	waitForSignal(t, aStarted, "serial A to start")
	select {
	case <-bStarted:
		t.Fatal("B started while A was still running in serial mode")
	default:
	}
	require.Equal(t, 0, lockRowCount(t, h), "serial scheduler must not create resource locks")
	closeA()
	waitForSignal(t, bStarted, "serial B to start after A finished")
	closeB()
	require.NoError(t, waitForError(t, errCh, "serial run completion"))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, int32(1), maxActive.Load(), "default engine must execute one node at a time")
	require.Less(t, eventIdx("a_end"), eventIdx("b_start"))
}

func TestParallelMaxConcurrentNodesLimit(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "n1", Resources: []string{"asset:1"}},
		{ID: "n2", Resources: []string{"asset:2"}},
		{ID: "n3", Resources: []string{"asset:3"}},
		{ID: "n4", Resources: []string{"asset:4"}},
	})

	reports := map[string]string{
		"n1": reportJSON(t, "n1 done", []string{"obs 1"}, nil, nil),
		"n2": reportJSON(t, "n2 done", []string{"obs 2"}, nil, nil),
		"n3": reportJSON(t, "n3 done", []string{"obs 3"}, nil, nil),
		"n4": reportJSON(t, "n4 done", []string{"obs 4"}, nil, nil),
	}
	started := make(chan string, 4)
	releases := map[string]chan struct{}{}
	closers := map[string]func(){}
	for _, id := range []string{"n1", "n2", "n3", "n4"} {
		ch := make(chan struct{})
		releases[id] = ch
		closers[id] = onceCloser(ch)
	}
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	runCtx, cancelRun := context.WithCancel(h.ctx)
	t.Cleanup(func() {
		closeAbort()
		cancelRun()
		for _, c := range closers {
			c()
		}
	})
	var active, maxActive atomic.Int32
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			started <- req.NodeID
			select {
			case <-releases[req.NodeID]:
				active.Add(-1)
				return gateway.CallResult{Text: reports[req.NodeID]}, nil
			case <-abort:
				active.Add(-1)
				return gateway.CallResult{}, errors.New("test aborted")
			}
		case agents.RoleReporter:
			return gateway.CallResult{Text: parallelNarrative}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(runCtx, run.ID) }()
	nextStarted := func(what string) string {
		t.Helper()
		select {
		case id := <-started:
			return id
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
			return ""
		}
	}
	first := nextStarted("first node")
	second := nextStarted("second node")
	select {
	case id := <-started:
		t.Fatalf("third node %s started with MaxConcurrentNodes=2", id)
	default:
	}
	require.Equal(t, int32(2), active.Load())
	require.Equal(t, int32(2), maxActive.Load())
	require.Equal(t, 2, lockRowCount(t, h))

	closers[first]()
	third := nextStarted("third node after releasing one slot")
	require.Equal(t, int32(2), maxActive.Load())
	select {
	case id := <-started:
		t.Fatalf("fourth node %s started while two nodes active", id)
	default:
	}
	closers[second]()
	fourth := nextStarted("fourth node after releasing second slot")
	require.Equal(t, int32(2), maxActive.Load())
	require.ElementsMatch(t, []string{"n1", "n2", "n3", "n4"}, []string{first, second, third, fourth})
	closers[third]()
	closers[fourth]()
	require.NoError(t, waitForError(t, errCh, "capped parallel run completion"))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, int32(2), maxActive.Load())
	require.Equal(t, int32(0), active.Load())
	require.Equal(t, 0, lockRowCount(t, h))
}

func TestParallelNodeErrorCancelsSiblingsAndReleasesLocks(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "err-a", Resources: []string{"asset:a"}},
		{ID: "err-b", Resources: []string{"asset:b"}},
	})

	bStarted := make(chan struct{})
	bCanceled := make(chan struct{})
	closeBStarted := onceCloser(bStarted)
	closeBCanceled := onceCloser(bCanceled)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	runCtx, cancelRun := context.WithCancel(h.ctx)
	t.Cleanup(func() {
		closeAbort()
		closeBStarted()
		closeBCanceled()
		cancelRun()
	})
	var bSawCancel atomic.Bool
	var aWaiting atomic.Bool

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			switch req.NodeID {
			case "err-a":
				if aWaiting.CompareAndSwap(false, true) {
					select {
					case <-bStarted:
					case <-abort:
						return gateway.CallResult{}, errors.New("test aborted")
					}
				}
				return gateway.CallResult{}, errors.New("boom node failure")
			case "err-b":
				return gateway.CallResult{
					ToolCalls: []providers.ToolCall{{
						ID: "call-b", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
					}},
				}, nil
			}
			return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
		case agents.RoleReporter:
			return gateway.CallResult{}, errors.New("reporter must not run on node failure")
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		closeBStarted()
		<-ctx.Done()
		bSawCancel.Store(true)
		closeBCanceled()
		return toolexec.ExecuteResult{}, ctx.Err()
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(runCtx, run.ID) }()
	err := waitForError(t, errCh, "failed parallel run")
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom node failure")
	select {
	case <-bCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for sibling cancellation")
	}
	require.True(t, bSawCancel.Load())
	h.requireRunStatus(run.ID, domain.RunFailed)
	require.Equal(t, 0, lockRowCount(t, h), "locks must be released on node error")
	aNode, gerr := h.st.GetNode(h.ctx, "err-a")
	require.NoError(t, gerr)
	require.Equal(t, domain.NodeFailed, aNode.Status)
	bNode, gerr := h.st.GetNode(h.ctx, "err-b")
	require.NoError(t, gerr)
	require.NotEqual(t, domain.NodeDone, bNode.Status)
	require.Nil(t, h.findNodeByType(run.ID, domain.NodeReport))
}

func TestParallelPauseStopContextCancelReleaseLocks(t *testing.T) {
	setupBlocked := func(t *testing.T) (*harness, *domain.Run, chan string, chan string, chan error, context.CancelFunc) {
		t.Helper()
		h := newHarness(t)
		h.seedAll(0)
		h.eng.MaxConcurrentNodes = 2
		h.eng.ControlPollInterval = 5 * time.Millisecond
		run := seedParallelRun(t, h, []parallelNodeSpec{
			{ID: "blk-a", Resources: []string{"asset:a"}},
			{ID: "blk-b", Resources: []string{"asset:b"}},
		})
		started := make(chan string, 2)
		canceled := make(chan string, 2)
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			switch req.AgentRole {
			case agents.RoleRecon:
				return gateway.CallResult{
					ToolCalls: []providers.ToolCall{{
						ID: "call-" + req.NodeID, Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
					}},
				}, nil
			case agents.RoleReporter:
				return gateway.CallResult{}, errors.New("reporter must not run for canceled/paused run")
			default:
				return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
			}
		}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			started <- req.NodeID
			<-ctx.Done()
			canceled <- req.NodeID
			return toolexec.ExecuteResult{}, ctx.Err()
		}
		parent, cancel := context.WithCancel(h.ctx)
		t.Cleanup(cancel)
		errCh := make(chan error, 1)
		go func() { errCh <- h.eng.ExecuteRun(parent, run.ID) }()
		return h, run, started, canceled, errCh, cancel
	}

	waitTwo := func(t *testing.T, started <-chan string, what string) {
		t.Helper()
		for i := 0; i < 2; i++ {
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for %s %d", what, i+1)
			}
		}
	}
	waitTwoCanceled := func(t *testing.T, canceled <-chan string, what string) {
		t.Helper()
		for i := 0; i < 2; i++ {
			select {
			case <-canceled:
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for %s %d", what, i+1)
			}
		}
	}

	t.Run("pause cancels in-flight nodes and releases locks", func(t *testing.T) {
		h, run, started, canceled, errCh, _ := setupBlocked(t)
		waitTwo(t, started, "node start")
		require.Equal(t, 2, lockRowCount(t, h))
		require.NoError(t, h.eng.PauseRun(h.ctx, run.ID))
		require.NoError(t, waitForError(t, errCh, "paused run return"))
		waitTwoCanceled(t, canceled, "node cancellation")
		h.requireRunStatus(run.ID, domain.RunPaused)
		require.Equal(t, 0, lockRowCount(t, h), "locks must be released on pause")
		// markPaused resets running nodes back to ready for resume.
		for _, id := range []string{"blk-a", "blk-b"} {
			n, err := h.st.GetNode(h.ctx, id)
			require.NoError(t, err)
			require.Equal(t, domain.NodeReady, n.Status)
		}
	})

	t.Run("stop cancels in-flight nodes and releases locks", func(t *testing.T) {
		h, run, started, canceled, errCh, _ := setupBlocked(t)
		waitTwo(t, started, "node start")
		require.Equal(t, 2, lockRowCount(t, h))
		require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
		require.NoError(t, waitForError(t, errCh, "stopped run return"))
		waitTwoCanceled(t, canceled, "node cancellation")
		h.requireRunStatus(run.ID, domain.RunStopped)
		require.Equal(t, 0, lockRowCount(t, h), "locks must be released on stop")
		for _, id := range []string{"blk-a", "blk-b"} {
			n, err := h.st.GetNode(h.ctx, id)
			require.NoError(t, err)
			require.Equal(t, domain.NodeCancelled, n.Status)
		}
		require.True(t, hasEventKind(h.events(run.ID), "run_stopped"))
	})

	t.Run("parent context cancel releases locks and does not mark stopped", func(t *testing.T) {
		h, run, started, canceled, errCh, cancel := setupBlocked(t)
		waitTwo(t, started, "node start")
		require.Equal(t, 2, lockRowCount(t, h))
		cancel()
		err := waitForError(t, errCh, "context canceled run return")
		require.ErrorIs(t, err, context.Canceled)
		waitTwoCanceled(t, canceled, "node cancellation")
		cur := h.requireRunStatus(run.ID, domain.RunRunning)
		require.False(t, cur.StopRequested)
		require.Equal(t, 0, lockRowCount(t, h), "locks must be released on context cancellation")
		require.False(t, hasEventKind(h.events(run.ID), "run_stopped"))
	})
}

func TestParallelContendedLockBlocksOnlyDependentResource(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "held-a", Resources: []string{"asset:held"}},
		{ID: "free-b", Resources: []string{"asset:free"}},
	})
	ok, conflicts, err := h.st.AcquireResourceLocks(h.ctx, []string{"asset:held"}, "other-run", "other-node", time.Minute, *h.now)
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, conflicts)

	reportA := reportJSON(t, "held A done", []string{"obs A"}, nil, nil)
	reportB := reportJSON(t, "free B done", []string{"obs B"}, nil, nil)
	aStarted := make(chan struct{})
	bStarted := make(chan struct{})
	closeA := onceCloser(aStarted)
	closeB := onceCloser(bStarted)
	runCtx, cancelRun := context.WithCancel(h.ctx)
	t.Cleanup(cancelRun)

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon:
			switch req.NodeID {
			case "held-a":
				closeA()
				return gateway.CallResult{Text: reportA}, nil
			case "free-b":
				closeB()
				return gateway.CallResult{Text: reportB}, nil
			}
			return gateway.CallResult{}, fmt.Errorf("unexpected node %q", req.NodeID)
		case agents.RoleReporter:
			return gateway.CallResult{Text: parallelNarrative}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(runCtx, run.ID) }()
	waitForSignal(t, bStarted, "independent node B to start")
	select {
	case <-aStarted:
		t.Fatal("node A started while another owner held its resource lock")
	default:
	}
	require.Equal(t, "other-node", lockOwner(t, h, "asset:held"))

	// The free node can complete while A remains blocked; releasing the external
	// lock lets A acquire it and the run finish.
	require.NoError(t, h.st.ReleaseResourceLocks(h.ctx, []string{"asset:held"}, "other-node"))
	waitForSignal(t, aStarted, "node A to start after external lock release")
	require.NoError(t, waitForError(t, errCh, "contended-lock run completion"))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 0, lockRowCount(t, h))
	bNode, err := h.st.GetNode(h.ctx, "free-b")
	require.NoError(t, err)
	require.Equal(t, domain.NodeDone, bNode.Status)
}

func TestParallelPlanBeforeAgentsAndReportAfterNonReportTerminal(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	h.eng.ControlPollInterval = 5 * time.Millisecond

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Parallel recon 1", AgentRole: agents.RoleRecon, Instructions: "one", SuccessCriteria: "done"},
		{Title: "Parallel recon 2", AgentRole: agents.RoleRecon, Instructions: "two", SuccessCriteria: "done"},
	})
	reportText := reportJSON(t, "agent done", []string{"obs"}, nil, nil)

	type agentGate struct {
		nodeID  string
		release chan struct{}
	}
	gates := make(chan *agentGate, 2)
	abort := make(chan struct{})
	closeAbort := onceCloser(abort)
	var plannerCalled atomic.Bool
	var plannerBeforeAgents atomic.Bool
	var agentsDoneBeforeReport atomic.Bool
	var reporterCalled atomic.Bool
	var mu sync.Mutex
	var order []string
	record := func(ev string) {
		mu.Lock()
		order = append(order, ev)
		mu.Unlock()
	}

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			plannerCalled.Store(true)
			record("planner")
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			if plannerCalled.Load() {
				plannerBeforeAgents.Store(true)
			}
			g := &agentGate{nodeID: req.NodeID, release: make(chan struct{})}
			gates <- g
			record("agent_start")
			select {
			case <-g.release:
				record("agent_release")
				return gateway.CallResult{Text: reportText}, nil
			case <-abort:
				return gateway.CallResult{}, errors.New("test aborted")
			}
		case agents.RoleReporter:
			reporterCalled.Store(true)
			nodes, err := h.st.ListNodesByRun(h.ctx, req.RunID)
			if err == nil {
				allAgentsDone := true
				reportExists := false
				for _, n := range nodes {
					if n.Type == domain.NodeReport {
						reportExists = true
					}
					if n.Type == domain.NodeAgent && n.Status != domain.NodeDone {
						allAgentsDone = false
					}
				}
				agentsDoneBeforeReport.Store(allAgentsDone && reportExists)
			}
			record("reporter")
			return gateway.CallResult{Text: parallelNarrative}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	runCtx, cancelRun := context.WithCancel(h.ctx)
	t.Cleanup(func() {
		closeAbort()
		cancelRun()
	})
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "plan/report ordering", domain.OriginAPI, "")
	require.NoError(t, err)
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(runCtx, run.ID) }()

	nextGate := func() *agentGate {
		t.Helper()
		select {
		case g := <-gates:
			return g
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for agent nodes after planner")
			return nil
		}
	}
	first := nextGate()
	second := nextGate()
	require.True(t, plannerBeforeAgents.Load(), "planner must run before agents")
	require.Nil(t, h.findNodeByType(run.ID, domain.NodeReport), "report node must not exist while agents are running")

	// Release one agent and wait for it to finish; the other is still running so
	// no report node may be created yet.
	close(first.release)
	waitForNodeStatus(t, h, first.nodeID, domain.NodeDone)
	require.Nil(t, h.findNodeByType(run.ID, domain.NodeReport), "report node created before all non-report nodes terminal")

	close(second.release)
	require.NoError(t, waitForError(t, errCh, "plan/report parallel run completion"))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.True(t, reporterCalled.Load())
	require.True(t, agentsDoneBeforeReport.Load(), "reporter must run after all agents done with report node present")
	reportNode := h.findNodeByType(run.ID, domain.NodeReport)
	require.NotNil(t, reportNode)
	require.Equal(t, domain.NodeDone, reportNode.Status)
	mu.Lock()
	seq := append([]string(nil), order...)
	mu.Unlock()
	require.Less(t, indexOfString(seq, "planner"), indexOfString(seq, "agent_start"))
	require.Less(t, indexOfString(seq, "agent_start"), indexOfString(seq, "reporter"))
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "plan_created"))
	require.True(t, hasEventKind(evs, "report_created"))
	require.Less(t, eventIndex(evs, "plan_created", ""), eventIndex(evs, "report_created", ""))
}

func indexOfString(list []string, want string) int {
	for i, s := range list {
		if s == want {
			return i
		}
	}
	return -1
}

func TestParallelInvalidResourcesFailsRun(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.MaxConcurrentNodes = 2
	run := seedParallelRun(t, h, []parallelNodeSpec{
		{ID: "bad-res", RawInput: `{"instructions":"bad","resources":[""]}`},
	})
	errCh := make(chan error, 1)
	go func() { errCh <- h.eng.ExecuteRun(h.ctx, run.ID) }()
	err := waitForError(t, errCh, "invalid resources run failure")
	require.Error(t, err)
	require.Contains(t, err.Error(), "parse node resources")
	h.requireRunStatus(run.ID, domain.RunFailed)
	require.Equal(t, 0, lockRowCount(t, h))
}

func TestParseNodeResources(t *testing.T) {
	// Absent/empty input yields a non-nil empty slice.
	for _, raw := range []string{"", "  ", "{}", `{"instructions":"x"}`, `{"resources":[]}`} {
		got, err := domain.ParseNodeResources(domain.Node{InputJSON: raw})
		require.NoError(t, err, "input %q", raw)
		require.NotNil(t, got)
		require.Empty(t, got)
	}

	// Valid list is trimmed, deduped and sorted.
	got, err := domain.ParseNodeResources(domain.Node{InputJSON: `{"instructions":"x","resources":["asset:2"," asset:1 ","asset:2","host:web"]}`})
	require.NoError(t, err)
	require.Equal(t, []string{"asset:1", "asset:2", "host:web"}, got)

	// Exactly 32 resources is accepted; 33 (even duplicates) is rejected.
	many := make([]string, 0, 32)
	for i := 32; i >= 1; i-- {
		many = append(many, fmt.Sprintf("r:%02d", i))
	}
	payload, err := json.Marshal(map[string]any{"resources": many})
	require.NoError(t, err)
	got, err = domain.ParseNodeResources(domain.Node{InputJSON: string(payload)})
	require.NoError(t, err)
	require.Len(t, got, 32)
	for i := 0; i < 31; i++ {
		require.Less(t, got[i], got[i+1], "resources must be sorted")
	}
	tooMany := append(append([]string(nil), many...), "r:extra")
	payload, err = json.Marshal(map[string]any{"resources": tooMany})
	require.NoError(t, err)
	_, err = domain.ParseNodeResources(domain.Node{InputJSON: string(payload)})
	require.Error(t, err)
	require.Contains(t, err.Error(), "maximum 32")
	dup33 := make([]string, 33)
	for i := range dup33 {
		dup33[i] = "same"
	}
	payload, err = json.Marshal(map[string]any{"resources": dup33})
	require.NoError(t, err)
	_, err = domain.ParseNodeResources(domain.Node{InputJSON: string(payload)})
	require.Error(t, err)

	// Malformed JSON, non-object inputs, trailing data and invalid types.
	for name, raw := range map[string]string{
		"malformed":        `{`,
		"not json":         `not-json`,
		"array input":      `[]`,
		"null input":       `null`,
		"trailing data":    `{"resources":["a"]} {}`,
		"string resources": `{"resources":"asset:1"}`,
		"number resources": `{"resources":123}`,
		"null resources":   `{"resources":null}`,
		"number element":   `{"resources":["a",1]}`,
		"object element":   `{"resources":[{"k":"v"}]}`,
		"null element":     `{"resources":["a",null]}`,
		"boolean element":  `{"resources":[true]}`,
		"empty key":        `{"resources":[""]}`,
		"whitespace key":   `{"resources":["   "]}`,
		"control key":      `{"resources":["bad\u0000key"]}`,
		"long key":         fmt.Sprintf(`{"resources":["%s"]}`, strings.Repeat("x", 513)),
	} {
		_, err := domain.ParseNodeResources(domain.Node{InputJSON: raw})
		require.Error(t, err, "case %s input %s", name, raw)
	}
}
