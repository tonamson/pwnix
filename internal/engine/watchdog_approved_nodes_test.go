package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// A watchdog pause at this exact moment strands live work: the ready node
// never runs and the operator loop has nothing to approve or resume on,
// because pending_approvals=0 and no node is awaiting input. The exploit
// phase of a lab run probes many times before landing its first finding,
// so lab_reset engagements legitimately cross the no-progress threshold
// while a node is still ready to go. Observed on run 836031b5… 2027-01-02:
// recon produced 8 findings, exploit phase then looped ready→probe→probe
// until checkStallBoundary paused the run and the resume job no-op'd it
// (plan: docs/superpowers/plans/2027-01-02-watchdog-pause-wedges-approved-nodes.md).
func TestStallBoundaryDoesNotPauseWhileReadyNodeExists(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "exploit burst", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	nodeID := nodes[0].ID

	// Seed a separate ready node — "live work" that the scheduler would
	// execute next if the watchdog stayed out of the way.
	readyNode := domain.Node{
		ID: "ready-node-1", RunID: run.ID, Type: "agent", AgentRole: "exploit",
		Status: domain.NodeReady, Title: "exploit A03 — queued work",
		InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, readyNode))

	for i := 0; i < stallNoProgressToolCallsLab+5; i++ {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: fmt.Sprintf("ready-inv-%d", i), RunID: run.ID, NodeID: nodeID,
			ToolName: "http_fetch", Status: domain.InvocationDone,
			ArgsJSON: "{}", NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: h.now.Add(time.Duration(i) * time.Second), UpdatedAt: *h.now,
		}))
	}

	require.NoError(t, h.eng.checkStallBoundary(h.ctx, run, false),
		"watchdog must not pause while a ready node is queued — pausing strands live work")
}

// Mirror of the lab case above but with the stall guard's classic shape — no
// ready node, no waiting approval with a decided approval, no live work the
// scheduler could run next — so the watchdog SHOULD still pause the run.
// Keeps the guard's honeypot-bound behaviour intact so the fix does not
// silently remove the bound for runs that truly are stuck on nothing.
func TestStallBoundaryStillPausesWhenNoLiveWork(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "honeypot", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	nodeID := nodes[0].ID

	// The starter node the scheduler seeded is `running`. For a honest
	// honeypot bound we want no live work, so retire it.
	require.NoError(t, h.st.UpdateNodeStatus(h.ctx, nodeID, domain.NodeDone, "{}", "{}", 1))

	for i := 0; i < stallNoProgressToolCallsLab+5; i++ {
		require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
			ID: fmt.Sprintf("honeypot-inv-%d", i), RunID: run.ID, NodeID: nodeID,
			ToolName: "http_fetch", Status: domain.InvocationDone,
			ArgsJSON: "{}", NormalizedArgvJSON: "[]", ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}",
			CreatedAt: h.now.Add(time.Duration(i) * time.Second), UpdatedAt: *h.now,
		}))
	}

	require.ErrorIs(t, h.eng.checkStallBoundary(h.ctx, run, false), errPaused,
		"watchdog must still pause a probe-only run with no live work left")
}
