package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// The stall watchdog paused a live Juice Shop lab run at 68 tool calls with
// zero findings yet (run 08811264, 2027-01-02 09:46:32) because the lab
// threshold only applied when the auto-approve-http-fetch policy flag was set.
// A declared lab engagement with manual approvals therefore hit the 50-call
// production threshold mid-recon.
func TestStallWatchdogLabEngagementUsesLabThreshold(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "lab recon", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	nodeID := nodes[0].ID
	// Retire the starter so the scenario is a genuine probe-only tail with
	// no live work left; the watchdog's new live-work exemption would
	// otherwise exempt a ready starter (see
	// TestStallBoundaryDoesNotPauseWhileReadyNodeExists).
	require.NoError(t, h.st.UpdateNodeStatus(h.ctx, nodeID, domain.NodeDone, "{}", "{}", 1))

	mkInv := func(i int) {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: fmt.Sprintf("lab-inv-%d", i), RunID: run.ID, NodeID: nodeID,
			ToolName: "http_fetch", Status: domain.InvocationDone,
			ArgsJSON: "{}", NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: h.now.Add(time.Duration(i) * time.Second), UpdatedAt: *h.now,
		}))
	}

	// Past the production threshold, no findings yet: a lab engagement keeps
	// running (probe-heavy recon before the first finding is expected).
	for i := 0; i < stallNoProgressToolCalls+10; i++ {
		mkInv(i)
	}
	require.NoError(t, h.eng.checkStallBoundary(h.ctx, run, false),
		"lab engagement must use the lab threshold even without auto-approve")

	// The lab threshold still bounds the run.
	for i := stallNoProgressToolCalls + 10; i < stallNoProgressToolCallsLab+2; i++ {
		mkInv(i)
	}
	require.ErrorIs(t, h.eng.checkStallBoundary(h.ctx, run, false), errPaused)
}

// After the operator resumes a watchdog-paused run, the no-progress window must
// restart: otherwise the very next tool call re-fires the watchdog on the same
// history and the run can never get past the pause.
func TestStallWatchdogWindowResetsOnResume(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "resume window", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	nodeID := nodes[0].ID
	// Retire the starter for the same reason as
	// TestStallWatchdogLabEngagementUsesLabThreshold above.
	require.NoError(t, h.st.UpdateNodeStatus(h.ctx, nodeID, domain.NodeDone, "{}", "{}", 1))

	for i := 0; i < stallNoProgressToolCalls+5; i++ {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: fmt.Sprintf("res-inv-%d", i), RunID: run.ID, NodeID: nodeID,
			ToolName: "http_fetch", Status: domain.InvocationDone,
			ArgsJSON: "{}", NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: h.now.Add(time.Duration(i) * time.Second), UpdatedAt: *h.now,
		}))
	}
	require.ErrorIs(t, h.eng.checkStallBoundary(h.ctx, run, false), errPaused)

	// Operator resumes after the burst: the window starts again.
	runID := run.ID
	_, err = h.st.AppendEvent(h.ctx, domain.Event{
		Ts: h.now.Add(2 * time.Hour), Kind: "run_resume_requested",
		ActorType: domain.EventActorOperator, ActorID: "operator",
		RunID: &runID, PayloadJSON: fmt.Sprintf(`{"run_id":%q}`, runID),
	})
	require.NoError(t, err)
	require.NoError(t, h.eng.checkStallBoundary(h.ctx, run, false),
		"a resume must reset the no-progress window")

	// Calls after the resume still count: the bound is not removed.
	for i := 0; i < stallNoProgressToolCalls+5; i++ {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: fmt.Sprintf("res-inv2-%d", i), RunID: run.ID, NodeID: nodeID,
			ToolName: "http_fetch", Status: domain.InvocationDone,
			ArgsJSON: "{}", NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: h.now.Add(3*time.Hour + time.Duration(i)*time.Second), UpdatedAt: *h.now,
		}))
	}
	require.ErrorIs(t, h.eng.checkStallBoundary(h.ctx, run, false), errPaused)
}
