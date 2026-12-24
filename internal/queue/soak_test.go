package queue

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

func soakQueueIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
	t.Helper()
	full := strings.TrimSpace(os.Getenv("PWNIX_SOAK_FULL")) == "1"
	def, max := defQuick, maxQuick
	if full {
		def, max = defFull, maxFull
	}
	if raw := strings.TrimSpace(os.Getenv("PWNIX_SOAK_ITER")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > max {
				n = max
			}
			return n
		}
	}
	return def
}

type soakQueueClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *soakQueueClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *soakQueueClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestSoakLeaseLifecycleFakeClockConcurrentClaims(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	iter := soakQueueIterations(t, 5, 20, 20, 100)
	clk := &soakQueueClock{t: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "q.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	q := NewSQLite(st.DB(), WithClock(clk.Now))

	// Future run_at is not claimable until the fake clock reaches it.
	futureID, err := q.Enqueue(ctx, "future", []byte(`{"ok":true}`), clk.Now().Add(10*time.Second))
	require.NoError(t, err)
	claimed, err := q.Claim(ctx, "w0", 30*time.Second)
	require.NoError(t, err)
	require.Nil(t, claimed)
	clk.Advance(10 * time.Second)
	claimed, err = q.Claim(ctx, "w0", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, claimed)
	require.Equal(t, futureID, claimed.ID)
	require.NoError(t, q.Complete(ctx, futureID, "w0"))

	// Concurrent claimers across jobs: each job is delivered exactly once.
	jobCount := iter * 2
	jobIDs := make(map[string]bool, jobCount)
	for i := 0; i < jobCount; i++ {
		id, err := q.Enqueue(ctx, "work", []byte(fmt.Sprintf(`{"n":%d}`, i)), clk.Now())
		require.NoError(t, err)
		jobIDs[id] = true
	}
	claimers := iter
	if claimers < 4 {
		claimers = 4
	}
	if claimers > 12 {
		claimers = 12
	}
	claimedIDs := make(map[string]int, jobCount)
	var mu sync.Mutex
	var wg sync.WaitGroup
	errCh := make(chan error, claimers*4)
	start := make(chan struct{})
	for i := 0; i < claimers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			owner := fmt.Sprintf("worker-%d", i)
			for {
				job, err := q.Claim(ctx, owner, 30*time.Second)
				if err != nil {
					errCh <- err
					return
				}
				if job == nil {
					return
				}
				mu.Lock()
				claimedIDs[job.ID]++
				mu.Unlock()
				if err := q.Heartbeat(ctx, job.ID, owner, 30*time.Second); err != nil {
					errCh <- fmt.Errorf("heartbeat %s: %w", job.ID, err)
					return
				}
				if err := q.Complete(ctx, job.ID, owner); err != nil {
					errCh <- fmt.Errorf("complete %s: %w", job.ID, err)
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	require.Len(t, claimedIDs, jobCount)
	for id := range jobIDs {
		require.Equal(t, 1, claimedIDs[id], "job %s delivered %d times", id, claimedIDs[id])
	}
	for id := range jobIDs {
		var status, owner string
		var attempts int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT status, lease_owner, attempts FROM jobs WHERE id=?`, id).Scan(&status, &owner, &attempts))
		require.Equal(t, "done", status)
		require.Empty(t, owner)
		require.Equal(t, 1, attempts)
	}

	// Lease expiry, heartbeat extension, reclaim and lease loss.
	leaseID, err := q.Enqueue(ctx, "lease", []byte(`{}`), clk.Now())
	require.NoError(t, err)
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, leaseID, job.ID)
	require.Equal(t, 1, job.Attempts)

	clk.Advance(20 * time.Second)
	require.NoError(t, q.Heartbeat(ctx, leaseID, "w1", 30*time.Second))
	clk.Advance(20 * time.Second)
	n, err := q.ReclaimExpired(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 0, n, "heartbeat must extend the lease")
	clk.Advance(11 * time.Second)
	n, err = q.ReclaimExpired(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	require.ErrorIs(t, q.Heartbeat(ctx, leaseID, "w1", 30*time.Second), ErrLeaseLost)
	require.ErrorIs(t, q.Complete(ctx, leaseID, "w1"), ErrLeaseLost)
	require.ErrorIs(t, q.Fail(ctx, leaseID, "w1", "late"), ErrLeaseLost)

	job2, err := q.Claim(ctx, "w2", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job2)
	require.Equal(t, leaseID, job2.ID)
	require.Equal(t, "w2", job2.LeaseOwner)
	require.Equal(t, 2, job2.Attempts)
	require.NoError(t, q.Heartbeat(ctx, leaseID, "w2", 30*time.Second))
	require.NoError(t, q.Complete(ctx, leaseID, "w2"))
	var status string
	var attempts int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT status, attempts FROM jobs WHERE id=?`, leaseID).Scan(&status, &attempts))
	require.Equal(t, "done", status)
	require.Equal(t, 2, attempts)
}

func TestSoakEnqueueIfAbsentConcurrentAndReopenReclaim(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	iter := soakQueueIterations(t, 5, 20, 20, 100)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "q.db")
	st1, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	st2, err := store.Open(ctx, dbPath)
	require.NoError(t, err)

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	q1 := NewSQLite(st1.DB(), WithClock(func() time.Time { return now }))
	q2 := NewSQLite(st2.DB(), WithClock(func() time.Time { return now }))
	payload := []byte(`{"engagement_id":"eng-1"}`)
	same := func(raw []byte) bool { return string(raw) == string(payload) }
	workers := iter * 2
	ids := make([]string, workers)
	created := make([]bool, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			q := q1
			if i%2 == 1 {
				q = q2
			}
			ids[i], created[i], errs[i] = q.EnqueueIfAbsent(ctx, "coalesced", payload, now, same)
		}()
	}
	close(start)
	wg.Wait()
	createdCount := 0
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i], "worker %d", i)
		require.NotEmpty(t, ids[i])
		require.Equal(t, ids[0], ids[i])
		if created[i] {
			createdCount++
		}
	}
	require.Equal(t, 1, createdCount)
	require.Equal(t, 1, st1.JobCountByKind(ctx, "coalesced"))

	// Different payload classes coalesce independently.
	otherPayload := []byte(`{"engagement_id":"eng-2"}`)
	otherSame := func(raw []byte) bool { return string(raw) == string(otherPayload) }
	otherID, otherCreated, err := q2.EnqueueIfAbsent(ctx, "coalesced", otherPayload, now, otherSame)
	require.NoError(t, err)
	require.True(t, otherCreated)
	require.NotEqual(t, ids[0], otherID)
	require.Equal(t, 2, st1.JobCountByKind(ctx, "coalesced"))

	// Reopen the database: a leased job whose lease expired must be reclaimable
	// by a fresh queue instance. Retire the earlier coalesced jobs first so the
	// next claim targets only the reopen lease job.
	_, err = st1.DB().ExecContext(ctx, `UPDATE jobs SET status='done' WHERE kind='coalesced'`)
	require.NoError(t, err)
	leaseID, err := q1.Enqueue(ctx, "reopen_lease", []byte(`{"durable":true}`), now)
	require.NoError(t, err)
	leased, err := q2.Claim(ctx, "dead-worker", 10*time.Second)
	require.NoError(t, err)
	require.NotNil(t, leased)
	require.Equal(t, leaseID, leased.ID)
	require.NoError(t, st1.Close())
	require.NoError(t, st2.Close())

	reopened, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	clk := &soakQueueClock{t: now.Add(11 * time.Second)}
	q3 := NewSQLite(reopened.DB(), WithClock(clk.Now))
	n, err := q3.ReclaimExpired(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	job, err := q3.Claim(ctx, "new-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, leaseID, job.ID)
	require.Equal(t, 2, job.Attempts)
	require.Equal(t, "new-worker", job.LeaseOwner)
	require.NoError(t, q3.Complete(ctx, job.ID, "new-worker"))

	// Reopen once more and verify the durable terminal lease state.
	require.NoError(t, reopened.Close())
	again, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = again.Close() })
	var status, owner, lastError string
	var attempts int
	require.NoError(t, again.DB().QueryRowContext(ctx, `SELECT status, lease_owner, last_error, attempts FROM jobs WHERE id=?`, leaseID).Scan(&status, &owner, &lastError, &attempts))
	require.Equal(t, "done", status)
	require.Empty(t, owner)
	require.Empty(t, lastError)
	require.Equal(t, 2, attempts)

	// A failed claim/completion on a missing lease returns ErrLeaseLost.
	q4 := NewSQLite(again.DB(), WithClock(clk.Now))
	require.ErrorIs(t, q4.Complete(ctx, "missing-job", "x"), ErrLeaseLost)
	require.ErrorIs(t, q4.Fail(ctx, "missing-job", "x", "reason"), ErrLeaseLost)
	require.ErrorIs(t, q4.Heartbeat(ctx, "missing-job", "x", time.Second), ErrLeaseLost)
}
