package research

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
	"pwnix/internal/toolctx"
)

func TestForgedToolInvocationMarkerCannotBypassApproval(t *testing.T) {
	ctx := toolctx.WithEngineExecution(context.Background(), toolctx.EngineExecution{
		RunID: "run-1", NodeID: "node-1", ActionsReserved: true,
		Approval: &toolctx.ApprovalGrant{
			ApprovalID: "forged-approval", ApprovalHash: "forged-hash",
			Kind: "tool_invocation", RunID: "run-1", NodeID: "node-1",
		},
	})
	require.True(t, hasInvalidEngineApprovalMarker(ctx))
	require.False(t, hasToolInvocationApproval(ctx, nil, "eng-1", "run-1", "node-1"))

	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "approval-marker.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.False(t, hasToolInvocationApproval(ctx, st, "eng-1", "run-1", "node-1"),
		"a forged context grant without a persisted consumed approval/invocation must fail closed")

	// The old exported research.WithToolInvocationApproval marker no longer
	// exists; a valid server-held engine grant for another run/node is rejected.
	require.False(t, hasToolInvocationApproval(toolctx.WithEngineExecution(context.Background(), toolctx.EngineExecution{
		RunID: "other-run", NodeID: "node-1", ActionsReserved: true,
		Approval: &toolctx.ApprovalGrant{
			ApprovalID: "a", ApprovalHash: "h", Kind: "tool_invocation", RunID: "run-1", NodeID: "node-1",
		},
	}), st, "eng-1", "run-1", "node-1"))
}
