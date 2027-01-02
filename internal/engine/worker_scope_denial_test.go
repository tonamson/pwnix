package engine

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/toolexec"
)

// TestOutOfScopeTargetSurfacesAsDenied verifies that when an external tool is
// called against a host that is not in the engagement's verified topology or
// authorized scope, executeToolCall returns a denied ToolCallOutcome instead
// of a hard error — so the worker loop can feed the denial back to the agent
// rather than failing the node/run after retries.
func TestOutOfScopeTargetSurfacesAsDenied(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	// Fail loud if the sandbox gets hit: a denied-on-scope call must not reach
	// the tool executor.
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		t.Fatalf("tool executor must not be called for out-of-scope target")
		return toolexec.ExecuteResult{}, nil
	}

	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := providers.ToolCall{
		ID:        "call-oos",
		Name:      "httpx",
		Arguments: `{"targets":["172.31.240.10"]}`,
	}

	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err, "out-of-scope target must not bubble a hard error")
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Equal(t, "target_not_in_scope", outcome.ErrorCode)
	require.False(t, outcome.Retryable)
	require.Contains(t, outcome.Error, "172.31.240.10")

	// Node must not be marked failed — it stays in whatever state it was in
	// when executeToolCall was invoked (NodeRunning from newInternalRunNode).
	stored, gerr := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, gerr)
	require.NotEqual(t, domain.NodeFailed, stored.Status)

	require.Empty(t, h.tools.snapshot())
}
