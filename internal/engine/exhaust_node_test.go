package engine

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
)

// TestExhaustNodeMarksNodeTerminalNotRunFailed: when a worker node exhausts its
// turn/budget valve, the node becomes terminal but the run does NOT fail — the
// scheduler then re-plans or converges to a report instead of killing the run.
func TestExhaustNodeMarksNodeTerminalNotRunFailed(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "cap", "", "")
	require.NoError(t, err)

	node := domain.Node{
		ID: uuid.NewString(), RunID: run.ID, Type: domain.NodeAgent,
		AgentRole: agents.RoleExploit, Status: domain.NodeRunning,
		Title: "exploit", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, node))

	err = h.eng.exhaustNode(h.ctx, run, &node, agents.ErrWorkerBudgetExhausted)
	require.NoError(t, err)

	fresh, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.NotEqual(t, domain.RunFailed, fresh.Status, "cap exhaustion must not fail the run")

	n, err := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, err)
	require.True(t, isTerminalNode(n.Status), "exhausted node must be terminal")
}
