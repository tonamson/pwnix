package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func seedApproval(t *testing.T, st *Store, id, engagementID string, status domain.ApprovalStatus) {
	t.Helper()
	at := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateApproval(context.Background(), domain.Approval{
		ID: id, RunID: "", NodeID: "node", ToolInvocationID: "ti-" + id,
		Description: "seed " + id, Risk: "medium", ProposedActionJSON: `{}`,
		InvocationHash: "hash-" + id, Status: status, EngagementID: engagementID,
		RequestedAt: at, ExpiresAt: at.Add(15 * time.Minute),
	}))
}

func TestDeleteApprovalsByStatusClearsDecidedKeepsPending(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	seedApproval(t, st, "p1", "eng-1", domain.ApprovalPending)
	seedApproval(t, st, "a1", "eng-1", domain.ApprovalApproved)
	seedApproval(t, st, "a2", "eng-1", domain.ApprovalApproved)
	seedApproval(t, st, "e1", "eng-1", domain.ApprovalExpired)

	// Pending is never clearable — it gates in-flight runs.
	n, err := st.DeleteApprovalsByStatus(ctx, domain.ApprovalPending, "")
	require.ErrorIs(t, err, ErrConflict)
	require.Zero(t, n)
	pending, err := st.ListApprovalsByStatus(ctx, domain.ApprovalPending)
	require.NoError(t, err)
	require.Len(t, pending, 1)

	// Empty status is invalid, never a silent wipe-all.
	_, err = st.DeleteApprovalsByStatus(ctx, "", "")
	require.ErrorIs(t, err, ErrApprovalInvalid)

	// Clearing approved removes only approved rows.
	n, err = st.DeleteApprovalsByStatus(ctx, domain.ApprovalApproved, "")
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
	approved, err := st.ListApprovalsByStatus(ctx, domain.ApprovalApproved)
	require.NoError(t, err)
	require.Empty(t, approved)

	// Expired and pending untouched by the approved clear.
	expired, err := st.ListApprovalsByStatus(ctx, domain.ApprovalExpired)
	require.NoError(t, err)
	require.Len(t, expired, 1)
	pending, err = st.ListApprovalsByStatus(ctx, domain.ApprovalPending)
	require.NoError(t, err)
	require.Len(t, pending, 1)
}

func TestDeleteApprovalsByStatusScopedToEngagement(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	seedApproval(t, st, "a-eng1", "eng-1", domain.ApprovalApproved)
	seedApproval(t, st, "a-eng2", "eng-2", domain.ApprovalApproved)

	n, err := st.DeleteApprovalsByStatus(ctx, domain.ApprovalApproved, "eng-1")
	require.NoError(t, err)
	require.EqualValues(t, 1, n)

	remaining, err := st.ListApprovals(ctx, domain.ApprovalApproved, "")
	require.NoError(t, err)
	require.Len(t, remaining, 1)
	require.Equal(t, "a-eng2", remaining[0].ID)
}
