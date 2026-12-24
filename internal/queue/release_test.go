package queue

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestReleaseRequeuesLeasedJob verifies Release returns a leased job to queued,
// records no failure, and preserves attempts and payload so another worker can
// reclaim identical work (the graceful-drain path).
func TestReleaseRequeuesLeasedJob(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	q := newTestQueue(t, &now)

	payload := []byte(`{"run_id":"r1"}`)
	id, err := q.Enqueue(ctx, "run", payload, now)
	require.NoError(t, err)
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, 1, job.Attempts)

	now = now.Add(time.Second)
	require.NoError(t, q.Release(ctx, id, "w1"))

	// A second worker immediately reclaims it via a normal claim (not only via
	// ReclaimExpired), and attempts/payload are intact.
	reclaimed, err := q.Claim(ctx, "w2", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, reclaimed)
	require.Equal(t, id, reclaimed.ID)
	require.Equal(t, payload, reclaimed.Payload)
	require.Equal(t, 2, reclaimed.Attempts) // Claim increments; Release preserved the prior count.
}

// TestReleaseOwnershipMismatch confirms a non-owner or a job that is no longer
// leased cannot be released: Release yields ErrLeaseLost and never clobbers a
// peer that already took the job.
func TestReleaseOwnershipMismatch(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	q := newTestQueue(t, &now)

	id, err := q.Enqueue(ctx, "run", []byte(`{}`), now)
	require.NoError(t, err)
	_, err = q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)

	// Wrong owner.
	require.ErrorIs(t, q.Release(ctx, id, "w2"), ErrLeaseLost)

	// Right owner succeeds once; a second release (now queued, not leased) fails.
	require.NoError(t, q.Release(ctx, id, "w1"))
	require.ErrorIs(t, q.Release(ctx, id, "w1"), ErrLeaseLost)
}
