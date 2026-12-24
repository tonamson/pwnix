package ratelimit

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func soakRateIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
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

type soakAdvancingClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *soakAdvancingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *soakAdvancingClock) Wait(ctx context.Context, d time.Duration, _ <-chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
	return nil
}

func TestSoakSharedBucketsRateConcurrencyAndQuota(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	iter := soakRateIterations(t, 5, 20, 20, 100)

	t.Run("shared_rule_concurrency_bounded", func(t *testing.T) {
		workers := iter + 4
		if workers > 32 {
			workers = 32
		}
		const maxConc = 3
		lim := New(Settings{DefaultRequestsPerMinute: 6000, DefaultBurst: 100, DefaultMaxConcurrent: 10}, []Rule{{
			Pattern: "example.com", RequestsPerMinute: 6000, Burst: 100, MaxConcurrent: maxConc, Enabled: true,
		}}, nil)
		waiting := make(chan struct{}, workers)
		lim.wait = func(wctx context.Context, _ time.Duration, wake <-chan struct{}) error {
			select {
			case waiting <- struct{}{}:
			default:
			}
			select {
			case <-wctx.Done():
				return wctx.Err()
			case <-wake:
				return nil
			}
		}

		var active, maxActive atomic.Int32
		acquired := make(chan struct{}, workers)
		attempting := make(chan struct{}, workers)
		hold := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for i := 0; i < workers; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				attempting <- struct{}{}
				host := "example.com"
				if i%2 == 1 {
					host = "sub.example.com"
				}
				rel, err := lim.Acquire(ctx, host, fmt.Sprintf("run-%d", i%3))
				if err != nil {
					errCh <- err
					return
				}
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				acquired <- struct{}{}
				<-hold
				active.Add(-1)
				rel()
				rel() // release must be idempotent
			}()
		}
		for i := 0; i < workers; i++ {
			select {
			case <-attempting:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for goroutines to attempt acquire")
			}
		}
		for i := 0; i < maxConc; i++ {
			select {
			case <-acquired:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for initial concurrency slots")
			}
		}
		waiters := workers - maxConc
		for i := 0; i < waiters; i++ {
			select {
			case <-waiting:
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for %d blocked waiters (got %d)", waiters, i)
			}
		}
		require.EqualValues(t, maxConc, active.Load())
		require.EqualValues(t, maxConc, maxActive.Load())
		close(hold)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			require.NoError(t, err)
		}
		require.LessOrEqual(t, maxActive.Load(), int32(maxConc), "shared rule bucket exceeded MaxConcurrent")
		require.EqualValues(t, maxConc, maxActive.Load())
	})

	t.Run("shared_bucket_refill_fake_clock", func(t *testing.T) {
		lim, fc := newFakeLimiter(Settings{DefaultRequestsPerMinute: 60, DefaultBurst: 2, DefaultMaxConcurrent: 10}, []Rule{{
			Pattern: "example.com", RequestsPerMinute: 30, Burst: 1, MaxConcurrent: 10, Enabled: true,
		}})
		start := fc.Now()
		for i := 0; i < 4; i++ {
			host := "example.com"
			if i%2 == 1 {
				host = "sub.example.com"
			}
			rel, err := lim.Acquire(ctx, host, fmt.Sprintf("run-%d-i%d", i%2, i))
			require.NoError(t, err)
			require.NotNil(t, rel)
			rel()
		}
		// Burst 1 then 2s/token at 30 rpm: 3 refills = 6s virtual elapsed.
		require.Equal(t, 6*time.Second, fc.Now().Sub(start))

		for cycle := 0; cycle < iter; cycle++ {
			lim2, fc2 := newFakeLimiter(Settings{DefaultRequestsPerMinute: 60, DefaultBurst: 2, DefaultMaxConcurrent: 10}, nil)
			start := fc2.Now()
			for i := 0; i < 5; i++ {
				rel, err := lim2.Acquire(ctx, fmt.Sprintf("host-%d.example", i), fmt.Sprintf("run-%d", i%2))
				require.NoError(t, err)
				rel()
			}
			require.Equal(t, 3*time.Second, fc2.Now().Sub(start))
		}
	})

	t.Run("concurrent_rate_never_exceeds_bucket", func(t *testing.T) {
		const (
			rpm     = 60
			burst   = 2
			workers = 6
		)
		clk := &soakAdvancingClock{t: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
		lim := New(Settings{DefaultRequestsPerMinute: rpm, DefaultBurst: burst, DefaultMaxConcurrent: 10}, []Rule{{
			Pattern: "example.com", RequestsPerMinute: rpm, Burst: burst, MaxConcurrent: 10, Enabled: true,
		}}, clk.Now)
		lim.wait = clk.Wait
		start := clk.Now()
		var admitted atomic.Int32
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		begin := make(chan struct{})
		for i := 0; i < workers; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-begin
				rel, err := lim.Acquire(ctx, "example.com", fmt.Sprintf("run-%d", i%2))
				if err != nil {
					errCh <- err
					return
				}
				admitted.Add(1)
				rel()
			}()
		}
		close(begin)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			require.NoError(t, err)
		}
		elapsed := clk.Now().Sub(start)
		require.EqualValues(t, workers, admitted.Load())
		capacity := float64(burst) + elapsed.Seconds()*float64(rpm)/60.0 + 0.01
		require.LessOrEqual(t, float64(admitted.Load()), capacity, "admitted %d tokens in virtual %s", admitted.Load(), elapsed)
	})

	t.Run("per_run_domain_quota_isolation", func(t *testing.T) {
		lim := New(Settings{DefaultRequestsPerMinute: 6000, DefaultBurst: 100, DefaultMaxConcurrent: 10}, []Rule{{
			Pattern: "quota.com", RequestsPerMinute: 6000, Burst: 100, MaxConcurrent: 10, MaxRequestsPerRunPerDomain: 3, Enabled: true,
		}}, nil)
		type result struct {
			runID string
			host  string
			err   error
		}
		const attempts = 8
		results := make([]result, 0, attempts*3)
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, spec := range []struct {
			runID string
			host  string
		}{
			{"run-a", "quota.com"}, {"run-b", "quota.com"}, {"run-a", "other.com"},
		} {
			for i := 0; i < attempts; i++ {
				spec := spec
				wg.Add(1)
				go func() {
					defer wg.Done()
					rel, err := lim.Acquire(ctx, spec.host, spec.runID)
					if err == nil {
						rel()
					}
					mu.Lock()
					results = append(results, result{runID: spec.runID, host: spec.host, err: err})
					mu.Unlock()
				}()
			}
		}
		wg.Wait()
		okCount := map[string]int{}
		quotaCount := map[string]int{}
		for _, r := range results {
			key := r.runID + "@" + r.host
			if r.err == nil {
				okCount[key]++
				continue
			}
			var le *LimitError
			require.ErrorAs(t, r.err, &le, key)
			require.Equal(t, ReasonQuotaExceeded, le.Reason, key)
			quotaCount[key]++
		}
		require.Equal(t, 3, okCount["run-a@quota.com"])
		require.Equal(t, attempts-3, quotaCount["run-a@quota.com"])
		require.Equal(t, 3, okCount["run-b@quota.com"])
		require.Equal(t, attempts-3, quotaCount["run-b@quota.com"])
		require.Equal(t, attempts, okCount["run-a@other.com"])
		require.Zero(t, quotaCount["run-a@other.com"])
		lim.ResetRun("run-a")
		rel, err := lim.Acquire(ctx, "quota.com", "run-a")
		require.NoError(t, err)
		rel()
	})

	t.Run("dns_bucket_separate_from_http", func(t *testing.T) {
		lim, fc := newFakeLimiter(Settings{
			DefaultRequestsPerMinute: 60, DefaultBurst: 1, DefaultMaxConcurrent: 1,
			DefaultDNSQueriesPerMinute: 30, DefaultMaxRequestsPerRunPerDomain: 1,
		}, nil)
		start := fc.Now()
		rel, err := lim.Acquire(ctx, "example.com", "run-a")
		require.NoError(t, err)
		require.NotNil(t, rel)
		// DNS is a separate bucket and is unaffected by the held HTTP concurrency slot.
		require.NoError(t, lim.AcquireDNS(ctx, "example.com", "run-a"))
		require.Equal(t, time.Duration(0), fc.Now().Sub(start))
		// DNS token refills at 30/min = 2s; HTTP bucket refills at 60/min = 1s.
		require.NoError(t, lim.AcquireDNS(ctx, "example.com", "run-a"))
		require.Equal(t, 2*time.Second, fc.Now().Sub(start))
		rel()
		rel2, err := lim.Acquire(ctx, "example.com", "run-a")
		require.Error(t, err)
		require.Nil(t, rel2)
		assertLimitError(t, err, ReasonQuotaExceeded)
		rel3, err := lim.Acquire(ctx, "example.com", "run-b")
		require.NoError(t, err)
		require.NotNil(t, rel3)
		rel3()
	})
}

func TestChaosRateLimiterContextCancelNoDeadlock(t *testing.T) {
	t.Run("waiters_cancel_and_release", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		lim := New(Settings{DefaultRequestsPerMinute: 6000, DefaultBurst: 10, DefaultMaxConcurrent: 1}, nil, nil)
		entered := make(chan struct{}, 16)
		lim.wait = func(wctx context.Context, _ time.Duration, wake <-chan struct{}) error {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-wctx.Done():
				return wctx.Err()
			case <-wake:
				return nil
			}
		}
		holder, err := lim.Acquire(ctx, "example.com", "holder")
		require.NoError(t, err)
		require.NotNil(t, holder)
		const waiters = 6
		ctxs := make([]context.CancelFunc, waiters)
		errCh := make(chan error, waiters)
		doneCh := make(chan struct{}, waiters)
		for i := 0; i < waiters; i++ {
			wctx, wcancel := context.WithCancel(ctx)
			ctxs[i] = wcancel
			go func() {
				defer func() { doneCh <- struct{}{} }()
				rel, err := lim.Acquire(wctx, "example.com", fmt.Sprintf("waiter-%d", i))
				if rel != nil {
					rel()
				}
				errCh <- err
			}()
		}
		for i := 0; i < waiters; i++ {
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatalf("waiter %d did not enter wait", i)
			}
		}
		for _, cancelWaiter := range ctxs {
			cancelWaiter()
		}
		for i := 0; i < waiters; i++ {
			select {
			case err := <-errCh:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(2 * time.Second):
				t.Fatal("context cancellation did not unblock waiter")
			}
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
				t.Fatal("waiter goroutine did not exit after cancellation")
			}
		}
		holder()
		rel, err := lim.Acquire(ctx, "example.com", "after")
		require.NoError(t, err)
		require.NotNil(t, rel)
		rel()

		canceledCtx, canceledCancel := context.WithCancel(ctx)
		canceledCancel()
		rel, err = lim.Acquire(canceledCtx, "example.com", "pre-canceled")
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, rel)
	})

	t.Run("dns_wait_cancel_no_deadlock", func(t *testing.T) {
		lim := New(Settings{DefaultRequestsPerMinute: 1, DefaultBurst: 1, DefaultMaxConcurrent: 1, DefaultDNSQueriesPerMinute: 1}, nil, nil)
		require.NoError(t, lim.AcquireDNS(context.Background(), "example.com", "run-dns"))
		wctx, cancel := context.WithCancel(context.Background())
		entered := make(chan struct{}, 1)
		lim.wait = func(ctx context.Context, _ time.Duration, wake <-chan struct{}) error {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-wake:
				return nil
			}
		}
		errCh := make(chan error, 1)
		go func() { errCh <- lim.AcquireDNS(wctx, "example.com", "run-dns") }()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("DNS waiter did not enter wait")
		}
		cancel()
		select {
		case err := <-errCh:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("DNS waiter did not unblock on cancel")
		}
	})
}
