package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
)

// TestEffectiveRunBudgetUnmeteredByDefault documents the removed token ceiling:
// a run whose policy leaves BudgetTokens unset runs unmetered on tokens (0 = no
// ceiling). A prompt-injected or honeypot-led loop is bounded by the per-worker
// iteration caps, the run-node ceiling and the loop watchdog instead of tokens.
// An explicit positive budget still re-imposes a hard token cap (enforced
// end-to-end by TestBudgetExceededPausesBeforePlannerCall).
func TestEffectiveRunBudgetUnmeteredByDefault(t *testing.T) {
	require.Equal(t, 0, effectiveRunBudget(nil))
	require.Equal(t, 0, effectiveRunBudget(&domain.Run{BudgetTokens: 0}))
	require.Equal(t, 42, effectiveRunBudget(&domain.Run{BudgetTokens: 42}))
}

func TestApplyPlanRejectsRunNodeCeiling(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	h.seedPolicy(1_000_000)
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "node cap", "", "")
	require.NoError(t, err)
	nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	planNode := nodes[0]
	// Fill the run to the node ceiling with already-done agent nodes.
	for i := 0; i < maxRunNodesTotal-1; i++ {
		require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
			ID:    "filler-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)),
			RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
			Status: domain.NodeDone, Title: "filler", InputJSON: "{}", OutputJSON: "{}",
			CreatedAt: *h.now, UpdatedAt: *h.now,
		}))
	}
	plan := agents.PlanResult{AddNodes: []agents.PlanNode{{
		Title: "one more", AgentRole: agents.RoleRecon, Instructions: "i",
	}}}
	_, _, err = h.eng.applyPlan(h.ctx, run, &planNode, plan, "{}", *h.now, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "maximum run nodes")
}
