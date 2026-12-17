package queue

import (
	"context"
	"path/filepath"
	"sync"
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

func TestEnqueueIfAbsentAtomicAndActiveAware(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "q.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	q := NewSQLite(st.DB(), WithClock(func() time.Time { return now }))
	payload := []byte(`{"engagement_id":"eng-1"}`)
	same := func(raw []byte) bool { return string(raw) == string(payload) }

	const workers = 16
	ids := make([]string, workers)
	created := make([]bool, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ids[i], created[i], errs[i] = q.EnqueueIfAbsent(ctx, "cve_watch", payload, now, same)
		}(i)
	}
	close(start)
	wg.Wait()
	createdCount := 0
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.Equal(t, ids[0], ids[i])
		if created[i] {
			createdCount++
		}
	}
	require.Equal(t, 1, createdCount)
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE kind='cve_watch'`).Scan(&count))
	require.Equal(t, 1, count)

	// Leased jobs are still active and dedupe.
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	id, wasCreated, err := q.EnqueueIfAbsent(ctx, "cve_watch", payload, now, same)
	require.NoError(t, err)
	require.Equal(t, ids[0], id)
	require.False(t, wasCreated)

	// Completed jobs are no longer active, so a new job can be enqueued.
	require.NoError(t, q.Complete(ctx, job.ID, "w1"))
	id2, wasCreated, err := q.EnqueueIfAbsent(ctx, "cve_watch", payload, now, same)
	require.NoError(t, err)
	require.True(t, wasCreated)
	require.NotEqual(t, ids[0], id2)
}
