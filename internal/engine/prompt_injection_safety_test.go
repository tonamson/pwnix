package engine

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
)

func TestDefaultRunSafetyBudgetStopsUnboundedRun(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement() // no policy -> run.BudgetTokens remains 0
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "prompt injection loop", "", "")
	require.NoError(t, err)
	require.Equal(t, 0, run.BudgetTokens)

	_, err = h.st.InsertUsage(h.ctx, domain.UsageRecord{
		RunID: run.ID, AgentRole: agents.RoleRecon, ProviderProfileID: "profile-1",
		Protocol: domain.ProtocolOpenAIChat, Model: "fake-model",
		TotalTokens: defaultRunSafetyBudgetTokens + 1, CreatedAt: *h.now,
	})
	require.NoError(t, err)

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("gateway must not be called after safety budget exceeded")
	}
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunPaused)
	require.Empty(t, h.gw.snapshot(), "no model call may run after safety budget is exceeded")

	var payload map[string]any
	for _, ev := range h.events(run.ID) {
		if ev.Kind == "budget_exceeded" {
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		}
	}
	require.NotEmpty(t, payload, "budget_exceeded event must be recorded")
	require.EqualValues(t, defaultRunSafetyBudgetTokens, payload["budget_tokens"])
	require.Equal(t, true, payload["safety_cap"])
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// A second ExecuteRun while still over budget must remain paused without
	// emitting duplicate events.
	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	require.Equal(t, 1, eventCount(h.events(run.ID), "budget_exceeded"))
}

func TestApplyPlanRejectsRunNodeCeiling(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	h.seedPolicy(defaultRunSafetyBudgetTokens)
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
