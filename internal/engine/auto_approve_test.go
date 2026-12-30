package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

// registerAutoApproveTool registers a low-risk internal tool that would normally
// require approval (RequiresApproval=true) and returns its name plus a call
// counter incremented each time the tool actually executes.
func registerAutoApproveTool(t *testing.T, risk, approvalClass string) (string, *atomic.Int64) {
	t.Helper()
	name := fmt.Sprintf("m6_auto_approve_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: risk, RequiresApproval: true, NetworkMode: "research",
		ApprovalClass: approvalClass, ActionKey: "_default",
	}
	var calls atomic.Int64
	spec := testInternalToolSpec(name, meta,
		func(string, json.RawMessage, policy.ToolMeta) (string, error) { return "v1", nil },
		func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			calls.Add(1)
			return InternalToolResult{Output: `{"ok":true}`}, nil
		})
	require.NoError(t, RegisterInternalTool(spec))
	return name, &calls
}

func TestExecuteInternalToolAutoApprove(t *testing.T) {
	t.Run("low-risk tool auto-executes with a full audit record when enabled", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) { p.AutoApproveLowRisk = true })
		name, calls := registerAutoApproveTool(t, "low", "research")

		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Equal(t, int64(1), calls.Load())

		// A single approval record exists, decided approved with an auto-approve
		// audit reason and consumed — identical trail to an owner approval.
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, approvals, 1)
		require.Equal(t, domain.ApprovalApproved, approvals[0].Status)
		require.Contains(t, approvals[0].Reason, "auto-approved")
		require.False(t, approvals[0].ConsumedAt.IsZero(), "auto-approved approval must be consumed")

		invs, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invs, 1)
		require.Equal(t, domain.InvocationDone, invs[0].Status)
	})

	t.Run("default (disabled) still pauses for owner approval", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil) // AutoApproveLowRisk defaults to false
		name, calls := registerAutoApproveTool(t, "low", "research")

		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.Equal(t, int64(0), calls.Load())
		require.NotEmpty(t, outcome.ApprovalID)
		apr, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalPending, apr.Status)
	})

	t.Run("medium-risk tool still requires owner approval even when enabled", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) { p.AutoApproveLowRisk = true })
		name, calls := registerAutoApproveTool(t, "medium", "research")

		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.Equal(t, int64(0), calls.Load())
	})

	t.Run("low-risk dangerous approval class still requires owner approval even when enabled", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) { p.AutoApproveLowRisk = true })
		name, calls := registerAutoApproveTool(t, "low", "credential_access")

		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
		require.Equal(t, int64(0), calls.Load())
		require.NotEmpty(t, outcome.ApprovalID)
		apr, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalPending, apr.Status)
		require.True(t, strings.Contains(apr.Description, name) || apr.ToolInvocationID != "")
	})
}
