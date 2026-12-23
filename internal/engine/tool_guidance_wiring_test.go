package engine

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
)

func h9AssertNoOperatorOnlyPromptNames(t *testing.T, label, text string) {
	t.Helper()
	for _, surface := range OperatorOnlyMatrix() {
		for _, name := range append([]string{surface.Action}, surface.Aliases...) {
			require.False(t, h9ContainsBareToolName(text, name), "%s exposes operator-only action %q", label, name)
		}
	}
}

func TestToolGuidanceWiringWorkerNodeInjectsMatrixGuidance(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, matrixTestPolicy(*h.now, matrixTestAllPacks()...)))
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RoleRecon, req.AgentRole)
		return gateway.CallResult{Text: reportJSON(t, "recon guidance", []string{"ok"}, nil, nil)}, nil
	}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	require.NoError(t, h.eng.executeWorkerNode(h.ctx, run, node))
	calls := h.gw.snapshot()
	require.Len(t, calls, 1)
	system := calls[0].Req.System
	require.Contains(t, system, "Role-visible ToolMatrix tools (role recon; operator-only omitted):")
	require.Contains(t, system, "list_available_tools risk=")
	require.Contains(t, system, "requires_approval=true")
	require.Contains(t, system, "available=false")
	require.Contains(t, strings.ToLower(system), "approval pause")
	require.NotContains(t, system, "TOOL_MATRIX_NOTES_SENTINEL")
	h9AssertNoOperatorOnlyPromptNames(t, "worker system prompt", system)
}

func TestToolGuidanceWiringPlannerNodeInjectsMatrixSummaryContext(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, matrixTestPolicy(*h.now, matrixTestAllPacks()...)))
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RolePlanner, req.AgentRole)
		return gateway.CallResult{Text: planJSON(t, []agents.PlanNode{{
			Title: "Recon step", AgentRole: agents.RoleRecon, Instructions: "enumerate",
			SuccessCriteria: "assets identified",
		}})}, nil
	}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "assess example.com", "", "")
	require.NoError(t, err)
	planNode := h.nodeByRole(run.ID, agents.RolePlanner)
	require.NoError(t, h.eng.executePlannerNode(h.ctx, run, planNode))
	calls := h.gw.snapshot()
	require.Len(t, calls, 1)
	require.Empty(t, calls[0].Req.Tools, "planner must never receive tool dispatch specs")
	user := calls[0].Req.Messages[0].Content[0].Text
	require.Contains(t, user, "Tool matrix summary (trusted harness metadata; planner-selectable tools only")
	require.Contains(t, user, "http_fetch")
	require.Contains(t, calls[0].Req.System, "Planner tool-choice guidance (role_tool_guidance_v1)")
	require.Contains(t, strings.ToLower(calls[0].Req.System), "never dispatch")
	h9AssertNoOperatorOnlyPromptNames(t, "planner system prompt", calls[0].Req.System)
	h9AssertNoOperatorOnlyPromptNames(t, "planner user prompt", user)
}

func TestToolGuidanceWiringSupervisorTurnInjectsMatrixGuidance(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	createThreadWithOperatorMessage(t, h, "thread-guidance", "msg-guidance", "please assess http://example.com")
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RoleSupervisor, req.AgentRole)
		return gateway.CallResult{Text: "noted"}, nil
	}
	require.NoError(t, h.eng.ExecuteSupervisorTurn(h.ctx, "thread-guidance", "msg-guidance"))
	calls := h.gw.snapshot()
	require.Len(t, calls, 1)
	system := calls[0].Req.System
	require.Contains(t, system, "Role-visible ToolMatrix tools (role supervisor; operator-only omitted):")
	require.Contains(t, system, "start_run_plan risk=")
	require.Contains(t, strings.ToLower(system), "approval pause")
	require.Len(t, calls[0].Req.Tools, len(agents.SupervisorToolSpecs()))
	h9AssertNoOperatorOnlyPromptNames(t, "supervisor system prompt", system)
}

func TestToolGuidanceWiringAssistantTurnInjectsMatrixGuidance(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-guidance", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-guidance", "msg-guidance", domain.AssistantRoleOperator, `{"text":"hello"}`, "")
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		require.Equal(t, agents.RoleAssistant, req.AgentRole)
		return gateway.CallResult{Text: `{"text":"done","citations":[]}`}, nil
	}
	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-guidance", "msg-guidance"))
	calls := h.gw.snapshot()
	require.Len(t, calls, 1)
	system := calls[0].Req.System
	require.Contains(t, system, "Role-visible ToolMatrix tools (role assistant; operator-only omitted):")
	require.Contains(t, system, "list_tools risk=")
	require.Contains(t, strings.ToLower(system), "approval pause")
	require.Len(t, calls[0].Req.Tools, len(agents.AssistantToolSpecs()))
	h9AssertNoOperatorOnlyPromptNames(t, "assistant system prompt", system)
}
