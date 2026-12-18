package toolexec

import (
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/approval"
	"rtresearch/internal/domain"
)

func TestExecutorStoredApprovalHashConsumesWithSharedService(t *testing.T) {
	h := newHarness(t)
	are := h.requireApproval(h.httpRequest(""))
	stored, err := h.records.GetApproval(h.ctx, are.Approval.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, stored.Status)
	require.Equal(t, domain.ApprovalKindToolInvocation, stored.ApprovalKind)
	require.Len(t, stored.InvocationHash, 64)
	require.Equal(t, are.Approval.InvocationHash, stored.InvocationHash)

	require.NoError(t, h.records.DecideApproval(h.ctx, stored.ID, domain.ApprovalApproved, "ok", h.clock.Now()))

	svc := &approval.Service{Store: h.records, Now: h.clock.Now}
	consumed, err := svc.Consume(h.ctx, stored.ID, stored.InvocationHash, "engine", "invocation:"+stored.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, "invocation:"+stored.ToolInvocationID, consumed.ConsumedRef)
	_, err = svc.Consume(h.ctx, stored.ID, stored.InvocationHash, "engine", "invocation:replay")
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)
}
