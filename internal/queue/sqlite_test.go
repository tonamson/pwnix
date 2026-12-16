package queue

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/store"
)

func newTestQueue(t *testing.T, now *time.Time) *SQLiteQueue {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "q.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return NewSQLite(st.DB(), WithClock(func() time.Time { return *now }))
}

func TestClaimHeartbeatComplete(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	q := newTestQueue(t, &now)

	id, err := q.Enqueue(ctx, "run", []byte(`{"run_id":"r1"}`), now)
	require.NoError(t, err)
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, id, job.ID)
	require.Equal(t, "run", job.Kind)
	require.Equal(t, 1, job.Attempts)

	empty, err := q.Claim(ctx, "w2", 30*time.Second)
	require.NoError(t, err)
	require.Nil(t, empty)

	now = now.Add(10 * time.Second)
	require.NoError(t, q.Heartbeat(ctx, id, "w1", 30*time.Second))
	require.ErrorIs(t, q.Complete(ctx, id, "w2"), ErrLeaseLost)
	require.NoError(t, q.Complete(ctx, id, "w1"))
}

func TestReclaimExpiredLease(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	q := newTestQueue(t, &now)
	_, err := q.Enqueue(ctx, "run", []byte(`{}`), now)
	require.NoError(t, err)
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)

	now = now.Add(31 * time.Second)
	n, err := q.ReclaimExpired(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	job2, err := q.Claim(ctx, "w2", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job2)
	require.Equal(t, "w2", job2.LeaseOwner)
	require.Equal(t, 2, job2.Attempts)
}
