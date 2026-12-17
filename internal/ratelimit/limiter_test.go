package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeClock is a deterministic clock. Its wait implementation advances the
// clock by the requested duration instead of sleeping, which makes token
// refill tests instant and deterministic.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Wait(ctx context.Context, d time.Duration, _ <-chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.Advance(d)
	return nil
}

func defaultSettings() Settings {
	return Settings{
		DefaultRequestsPerMinute:          5,
		DefaultBurst:                      2,
		DefaultMaxConcurrent:              1,
		DefaultDNSQueriesPerMinute:        5,
		DefaultMaxRequestsPerRunPerDomain: 0,
	}
}

func newFakeLimiter(settings Settings, rules []Rule) (*Limiter, *fakeClock) {
	fc := newFakeClock()
	lim := New(settings, rules, fc.Now)
	lim.wait = fc.Wait
	return lim, fc
}

func assertLimitError(t *testing.T, err error, reason string) *LimitError {
	t.Helper()
	require.Error(t, err)
	var le *LimitError
	require.ErrorAs(t, err, &le)
	require.Equal(t, reason, le.Reason)
	return le
}

// signalWait wraps the limiter's wait hook so a test can observe that a caller
// has entered the waiting phase before triggering a release, update, or cancel.
func signalWait(lim *Limiter) <-chan struct{} {
	entered := make(chan struct{}, 1)
	wait := lim.wait
	lim.wait = func(ctx context.Context, d time.Duration, wake <-chan struct{}) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		return wait(ctx, d, wake)
	}
	return entered
}

func receiveWithin[T any](t *testing.T, ch <-chan T, timeout time.Duration) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatal("timed out waiting for result")
		var zero T
		return zero
	}
}

func TestLimitErrorString(t *testing.T) {
	err := &LimitError{Reason: ReasonRateLimited, RetryAfter: 12 * time.Second}
	require.Contains(t, err.Error(), "rate_limited")
	require.Contains(t, err.Error(), "12s")

	var target *LimitError
	require.True(t, errors.As(err, &target))
	require.Equal(t, err, target)

	quotaErr := &LimitError{Reason: ReasonQuotaExceeded}
	require.Contains(t, quotaErr.Error(), "quota_exceeded")
}

func TestEffectiveRulePrecedence(t *testing.T) {
	lim := New(defaultSettings(), []Rule{
		{Pattern: "example.com", RequestsPerMinute: 10, Burst: 3, MaxConcurrent: 2, DNSQueriesPerMinute: 20, Enabled: true},
		{Pattern: "api.example.com", RequestsPerMinute: 20, Burst: 4, MaxConcurrent: 3, Enabled: true},
		{Pattern: "*.example.com", RequestsPerMinute: 30, Burst: 5, MaxConcurrent: 4, Enabled: true},
		{Pattern: "*.api.example.com", RequestsPerMinute: 40, Burst: 6, MaxConcurrent: 5, Enabled: true},
		{Pattern: "other.com", RequestsPerMinute: 50, Burst: 7, MaxConcurrent: 8, Enabled: true},
		{Pattern: "disabled.com", RequestsPerMinute: 60, Burst: 9, MaxConcurrent: 10, Enabled: false},
	}, nil)

	cases := []struct {
		name     string
		host     string
		wantKey  string
		wantRPM  int
		wantBurs int
		wantConc int
	}{
		{name: "exact host beats suffix and wildcard", host: "api.example.com", wantKey: "rule:api.example.com", wantRPM: 20, wantBurs: 4, wantConc: 3},
		{name: "exact host normalizes case and trailing dot", host: "API.Example.COM.", wantKey: "rule:api.example.com", wantRPM: 20, wantBurs: 4, wantConc: 3},
		{name: "exact apex host", host: "example.com", wantKey: "rule:example.com", wantRPM: 10, wantBurs: 3, wantConc: 2},
		{name: "apex host normalizes", host: "Example.COM.", wantKey: "rule:example.com", wantRPM: 10, wantBurs: 3, wantConc: 2},
		{name: "suffix beats wildcard", host: "sub.example.com", wantKey: "rule:example.com", wantRPM: 10, wantBurs: 3, wantConc: 2},
		{name: "longest suffix wins", host: "x.api.example.com", wantKey: "rule:api.example.com", wantRPM: 20, wantBurs: 4, wantConc: 3},
		{name: "suffix class beats wildcard class", host: "a.b.sub.example.com", wantKey: "rule:example.com", wantRPM: 10, wantBurs: 3, wantConc: 2},
		{name: "suffix on other domain", host: "sub.other.com", wantKey: "rule:other.com", wantRPM: 50, wantBurs: 7, wantConc: 8},
		{name: "disabled rule ignored", host: "disabled.com", wantKey: "default", wantRPM: 5, wantBurs: 2, wantConc: 1},
		{name: "unknown host uses default", host: "unknown.org", wantKey: "default", wantRPM: 5, wantBurs: 2, wantConc: 1},
		{name: "unrelated domain uses default", host: "example.org", wantKey: "default", wantRPM: 5, wantBurs: 2, wantConc: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, rpm, burst, maxConc := lim.EffectiveRule(tc.host)
			require.Equal(t, tc.wantKey, key)
			require.Equal(t, tc.wantRPM, rpm)
			require.Equal(t, tc.wantBurs, burst)
			require.Equal(t, tc.wantConc, maxConc)
		})
	}
}

func TestEffectiveRuleWildcardSemantics(t *testing.T) {
	lim := New(defaultSettings(), []Rule{
		{Pattern: "*.example.com", RequestsPerMinute: 30, Burst: 5, MaxConcurrent: 4, Enabled: true},
		{Pattern: "*.sub.example.com", RequestsPerMinute: 40, Burst: 6, MaxConcurrent: 5, Enabled: true},
		{Pattern: "*.other.com", RequestsPerMinute: 50, Burst: 7, MaxConcurrent: 8, Enabled: false},
	}, nil)

	cases := []struct {
		name      string
		host      string
		wantKey   string
		wantRPM   int
		wantBurst int
		wantConc  int
	}{
		{name: "wildcard does not match apex", host: "example.com", wantKey: "default", wantRPM: 5, wantBurst: 2, wantConc: 1},
		{name: "wildcard matches subdomain", host: "a.example.com", wantKey: "rule:*.example.com", wantRPM: 30, wantBurst: 5, wantConc: 4},
		{name: "wildcard matches deep subdomain", host: "a.b.example.com", wantKey: "rule:*.example.com", wantRPM: 30, wantBurst: 5, wantConc: 4},
		{name: "wildcard does not match its own suffix as apex", host: "sub.example.com", wantKey: "rule:*.example.com", wantRPM: 30, wantBurst: 5, wantConc: 4},
		{name: "longest wildcard suffix wins", host: "a.sub.example.com", wantKey: "rule:*.sub.example.com", wantRPM: 40, wantBurst: 6, wantConc: 5},
		{name: "wildcard host normalizes", host: "sub.example.com.", wantKey: "rule:*.example.com", wantRPM: 30, wantBurst: 5, wantConc: 4},
		{name: "bounded suffix only", host: "bad-example.com", wantKey: "default", wantRPM: 5, wantBurst: 2, wantConc: 1},
		{name: "disabled wildcard ignored", host: "x.other.com", wantKey: "default", wantRPM: 5, wantBurst: 2, wantConc: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, rpm, burst, maxConc := lim.EffectiveRule(tc.host)
			require.Equal(t, tc.wantKey, key)
			require.Equal(t, tc.wantRPM, rpm)
			require.Equal(t, tc.wantBurst, burst)
			require.Equal(t, tc.wantConc, maxConc)
		})
	}
}

func TestEffectiveRulePartialRuleInheritsDefaults(t *testing.T) {
	lim := New(defaultSettings(), []Rule{
		{Pattern: "partial.com", RequestsPerMinute: 12, Enabled: true},
		{Pattern: "all-zero.com", Enabled: true},
	}, nil)

	key, rpm, burst, maxConc := lim.EffectiveRule("partial.com")
	require.Equal(t, "rule:partial.com", key)
	require.Equal(t, 12, rpm)
	require.Equal(t, 2, burst)
	require.Equal(t, 1, maxConc)

	key, rpm, burst, maxConc = lim.EffectiveRule("all-zero.com")
	require.Equal(t, "rule:all-zero.com", key)
	require.Equal(t, 5, rpm)
	require.Equal(t, 2, burst)
	require.Equal(t, 1, maxConc)
}

func TestEffectiveRuleDisabledRulesIgnored(t *testing.T) {
	lim := New(defaultSettings(), []Rule{
		{Pattern: "example.com", RequestsPerMinute: 99, Burst: 9, MaxConcurrent: 9, Enabled: false},
		{Pattern: "*.example.com", RequestsPerMinute: 88, Burst: 8, MaxConcurrent: 8, Enabled: false},
	}, nil)

	for _, host := range []string{"example.com", "sub.example.com"} {
		key, rpm, burst, maxConc := lim.EffectiveRule(host)
		require.Equal(t, "default", key)
		require.Equal(t, 5, rpm)
		require.Equal(t, 2, burst)
		require.Equal(t, 1, maxConc)
	}
}

func TestAcquireBurstAndRefill(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             3,
		DefaultMaxConcurrent:     10,
	}, nil)
	ctx := context.Background()
	start := fc.Now()

	for i := 0; i < 3; i++ {
		rel, err := lim.Acquire(ctx, "example.com", "run-a")
		require.NoError(t, err)
		require.NotNil(t, rel)
		rel()
	}
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	// The burst is exhausted; the next request must wait for one refilled token.
	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Second, fc.Now().Sub(start))

	// Letting time pass refills up to the burst cap (not beyond).
	fc.Advance(10 * time.Second)
	afterAdvance := fc.Now()
	for i := 0; i < 3; i++ {
		rel, err := lim.Acquire(ctx, "example.com", "run-a")
		require.NoError(t, err)
		rel()
	}
	require.Equal(t, time.Duration(0), fc.Now().Sub(afterAdvance))

	rel, err = lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Second, fc.Now().Sub(afterAdvance))
}

func TestAcquireFractionalRefill(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 30,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     5,
	}, nil)
	ctx := context.Background()
	start := fc.Now()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	// 30 requests/minute = 0.5 tokens/second, so the next token needs 2s.
	rel, err = lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, 2*time.Second, fc.Now().Sub(start))
}

func TestSharedBucketAcrossRunsAndSubdomains(t *testing.T) {
	ctx := context.Background()

	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     10,
	}, []Rule{
		{Pattern: "example.com", RequestsPerMinute: 30, Burst: 1, MaxConcurrent: 10, Enabled: true},
	})
	start := fc.Now()
	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	// A different run and a subdomain under the same matched rule share the
	// rule bucket, so the token consumed by run-a delays run-b.
	rel, err = lim.Acquire(ctx, "sub.example.com", "run-b")
	require.NoError(t, err)
	require.NotNil(t, rel)
	rel()
	require.Equal(t, 2*time.Second, fc.Now().Sub(start))

	// The default bucket is also shared across hosts and runs.
	defaultLim, fc2 := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     10,
	}, nil)
	start2 := fc2.Now()
	rel, err = defaultLim.Acquire(ctx, "a.example", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Duration(0), fc2.Now().Sub(start2))
	rel, err = defaultLim.Acquire(ctx, "b.example", "run-b")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Second, fc2.Now().Sub(start2))

	// Wildcard rule buckets are shared across all matching subdomains.
	wildLim, fc3 := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     10,
	}, []Rule{
		{Pattern: "*.example.com", RequestsPerMinute: 30, Burst: 1, MaxConcurrent: 10, Enabled: true},
	})
	start3 := fc3.Now()
	rel, err = wildLim.Acquire(ctx, "a.example.com", "run-a")
	require.NoError(t, err)
	rel()
	require.Equal(t, time.Duration(0), fc3.Now().Sub(start3))
	rel, err = wildLim.Acquire(ctx, "b.example.com", "run-b")
	require.NoError(t, err)
	rel()
	require.Equal(t, 2*time.Second, fc3.Now().Sub(start3))
}

func TestPerRunQuota(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute:          6000,
		DefaultBurst:                      100,
		DefaultMaxConcurrent:              10,
		DefaultDNSQueriesPerMinute:        6000,
		DefaultMaxRequestsPerRunPerDomain: 0,
	}, []Rule{
		{Pattern: "quota.com", RequestsPerMinute: 6000, Burst: 100, MaxConcurrent: 10, MaxRequestsPerRunPerDomain: 2, Enabled: true},
	}, nil)
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		rel, err := lim.Acquire(ctx, "quota.com", "run-a")
		require.NoError(t, err)
		rel()
	}
	rel, err := lim.Acquire(ctx, "quota.com", "run-a")
	require.Nil(t, rel)
	le := assertLimitError(t, err, ReasonQuotaExceeded)
	require.Equal(t, time.Duration(0), le.RetryAfter)

	// Repeated attempts remain rejected.
	rel, err = lim.Acquire(ctx, "quota.com", "run-a")
	require.Nil(t, rel)
	assertLimitError(t, err, ReasonQuotaExceeded)

	// Another run gets its own quota.
	for i := 0; i < 2; i++ {
		rel, err := lim.Acquire(ctx, "quota.com", "run-b")
		require.NoError(t, err)
		rel()
	}
	rel, err = lim.Acquire(ctx, "quota.com", "run-b")
	require.Nil(t, rel)
	assertLimitError(t, err, ReasonQuotaExceeded)

	// Hosts not covered by the rule keep the default (unlimited) quota.
	for i := 0; i < 5; i++ {
		rel, err := lim.Acquire(ctx, "unlimited.com", "run-a")
		require.NoError(t, err)
		rel()
	}
}

func TestDefaultPerRunQuotaIsPerHost(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute:          6000,
		DefaultBurst:                      100,
		DefaultMaxConcurrent:              10,
		DefaultDNSQueriesPerMinute:        6000,
		DefaultMaxRequestsPerRunPerDomain: 1,
	}, nil, nil)
	ctx := context.Background()

	rel, err := lim.Acquire(ctx, "a.example", "run-a")
	require.NoError(t, err)
	rel()
	_, err = lim.Acquire(ctx, "a.example", "run-a")
	assertLimitError(t, err, ReasonQuotaExceeded)

	rel, err = lim.Acquire(ctx, "b.example", "run-a")
	require.NoError(t, err)
	rel()
	_, err = lim.Acquire(ctx, "b.example", "run-a")
	assertLimitError(t, err, ReasonQuotaExceeded)

	rel, err = lim.Acquire(ctx, "a.example", "run-b")
	require.NoError(t, err)
	rel()
}

func TestResetRun(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute:          6000,
		DefaultBurst:                      100,
		DefaultMaxConcurrent:              10,
		DefaultDNSQueriesPerMinute:        6000,
		DefaultMaxRequestsPerRunPerDomain: 1,
	}, nil, nil)
	ctx := context.Background()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	_, err = lim.Acquire(ctx, "example.com", "run-a")
	assertLimitError(t, err, ReasonQuotaExceeded)

	rel, err = lim.Acquire(ctx, "example.com", "run-b")
	require.NoError(t, err)
	rel()
	_, err = lim.Acquire(ctx, "example.com", "run-b")
	assertLimitError(t, err, ReasonQuotaExceeded)

	lim.ResetRun("run-a")
	rel, err = lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	_, err = lim.Acquire(ctx, "example.com", "run-a")
	assertLimitError(t, err, ReasonQuotaExceeded)

	// ResetRun for one run does not affect another run's counters.
	_, err = lim.Acquire(ctx, "example.com", "run-b")
	assertLimitError(t, err, ReasonQuotaExceeded)

	// Resetting an unknown run is a no-op.
	lim.ResetRun("missing-run")
	_, err = lim.Acquire(ctx, "example.com", "run-b")
	assertLimitError(t, err, ReasonQuotaExceeded)

	lim.ResetRun("run-b")
	rel, err = lim.Acquire(ctx, "example.com", "run-b")
	require.NoError(t, err)
	rel()
}

func TestConcurrencySemaphoreTimeoutAndRetry(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     1,
	}, nil)
	lim.waitLimit = 20 * time.Millisecond
	ctx := context.Background()
	start := fc.Now()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	require.NotNil(t, rel)
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	rel2, err := lim.Acquire(ctx, "example.com", "run-b")
	require.Nil(t, rel2)
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Greater(t, le.RetryAfter, time.Duration(0))
	require.Equal(t, 20*time.Millisecond, fc.Now().Sub(start))

	releasedAt := fc.Now()
	rel()
	rel3, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	require.NotNil(t, rel3)
	require.Equal(t, time.Duration(0), fc.Now().Sub(releasedAt))
	rel3()
}

func TestConcurrencyReleaseWakesWaiter(t *testing.T) {
	fc := newFakeClock()
	lim := New(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     1,
	}, nil, fc.Now)
	lim.waitLimit = 5 * time.Second

	relA, err := lim.Acquire(context.Background(), "example.com", "run-a")
	require.NoError(t, err)
	entered := signalWait(lim)

	type result struct {
		rel func()
		err error
	}
	results := make(chan result, 1)
	go func() {
		rel, err := lim.Acquire(context.Background(), "example.com", "run-b")
		if rel != nil {
			rel()
		}
		results <- result{rel: rel, err: err}
	}()

	receiveWithin(t, entered, time.Second)
	started := time.Now()
	relA()
	res := receiveWithin(t, results, time.Second)
	require.NoError(t, res.err)
	require.NotNil(t, res.rel)
	require.Less(t, time.Since(started), time.Second)
}

func TestTimeoutDefault30sCapAndRetryAfter(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 1,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     10,
	}, nil)
	require.Equal(t, 30*time.Second, lim.waitLimit)
	ctx := context.Background()
	start := fc.Now()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()

	_, err = lim.Acquire(ctx, "example.com", "run-a")
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, 30*time.Second, fc.Now().Sub(start))
	// 30s at 1 request/minute refills 0.5 tokens; another 30s is needed.
	require.Equal(t, 30*time.Second, le.RetryAfter)
}

func TestTimeoutRetryAfterPartialRefill(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 6,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     10,
	}, nil)
	lim.waitLimit = 4 * time.Second
	ctx := context.Background()
	start := fc.Now()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()

	_, err = lim.Acquire(ctx, "example.com", "run-a")
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, 4*time.Second, fc.Now().Sub(start))
	// 4s at 6 requests/minute refills 0.4 tokens; 6 more seconds are needed.
	require.Equal(t, 6*time.Second, le.RetryAfter)
}

func TestNoTokenConsumedUntilSlotAcquired(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     1,
	}, nil)
	ctx := context.Background()
	start := fc.Now()

	relA, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)

	// B cannot get a slot while A is in flight. Although a token refills during
	// the wait, B must not consume it before timing out.
	relB, err := lim.Acquire(ctx, "example.com", "run-b")
	require.Nil(t, relB)
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Greater(t, le.RetryAfter, time.Duration(0))
	require.Equal(t, 30*time.Second, fc.Now().Sub(start))

	relA()
	relBAt := fc.Now()
	relC, err := lim.Acquire(ctx, "example.com", "run-c")
	require.NoError(t, err)
	require.NotNil(t, relC)
	require.Equal(t, time.Duration(0), fc.Now().Sub(relBAt))
	relC()
}

func TestReleaseIdempotent(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     1,
	}, nil)
	lim.waitLimit = 10 * time.Millisecond
	ctx := context.Background()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	rel()
	rel() // second release must be a no-op

	relB, err := lim.Acquire(ctx, "example.com", "run-b")
	require.NoError(t, err)

	start := fc.Now()
	relC, err := lim.Acquire(ctx, "example.com", "run-c")
	require.Nil(t, relC)
	assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, 10*time.Millisecond, fc.Now().Sub(start))

	relB()
	relD, err := lim.Acquire(ctx, "example.com", "run-d")
	require.NoError(t, err)
	relD()
}

func TestContextCanceledBeforeAcquire(t *testing.T) {
	lim, _ := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     1,
	}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, rel)

	// The canceled call must not have consumed the initial token.
	rel2, err := lim.Acquire(context.Background(), "example.com", "run-a")
	require.NoError(t, err)
	require.NotNil(t, rel2)
	rel2()
}

func TestContextCanceledWhileWaiting(t *testing.T) {
	fc := newFakeClock()
	lim := New(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     1,
	}, nil, fc.Now)
	lim.waitLimit = 5 * time.Second

	relA, err := lim.Acquire(context.Background(), "example.com", "run-a")
	require.NoError(t, err)
	entered := signalWait(lim)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := lim.Acquire(ctx, "example.com", "run-b")
		errCh <- err
	}()

	receiveWithin(t, entered, time.Second)
	cancel()
	err = receiveWithin(t, errCh, time.Second)
	require.ErrorIs(t, err, context.Canceled)
	relA()
}

func TestContextDeadlineExceededBeforeAcquire(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     1,
	}, nil, nil)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, rel)
}

func TestAcquireDNS(t *testing.T) {
	lim, fc := newFakeLimiter(defaultSettings(), []Rule{
		{Pattern: "example.com", RequestsPerMinute: 10, Burst: 2, MaxConcurrent: 1, DNSQueriesPerMinute: 60, Enabled: true},
	})
	ctx := context.Background()
	start := fc.Now()

	// DNS has its own bucket (initial tokens = burst = 2).
	require.NoError(t, lim.AcquireDNS(ctx, "example.com", "run-a"))
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	// HTTP bucket is separate and still has its own initial tokens.
	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	require.NotNil(t, rel)
	rel()
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	// Second DNS token is available immediately.
	require.NoError(t, lim.AcquireDNS(ctx, "example.com", "run-a"))
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	// Third DNS query needs one token; 60 queries/minute = 1 token/second.
	require.NoError(t, lim.AcquireDNS(ctx, "example.com", "run-a"))
	require.Equal(t, time.Second, fc.Now().Sub(start))
}

func TestAcquireDNSFallbackRate(t *testing.T) {
	ctx := context.Background()

	// Rule-level fallback: DNSQueriesPerMinute=0 falls back to RequestsPerMinute.
	lim, fc := newFakeLimiter(defaultSettings(), []Rule{
		{Pattern: "fallback.com", RequestsPerMinute: 30, Burst: 1, MaxConcurrent: 5, Enabled: true},
	})
	start := fc.Now()
	require.NoError(t, lim.AcquireDNS(ctx, "fallback.com", "run-a"))
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))
	require.NoError(t, lim.AcquireDNS(ctx, "fallback.com", "run-a"))
	require.Equal(t, 2*time.Second, fc.Now().Sub(start))

	// Settings-level fallback: DefaultDNSQueriesPerMinute=0 uses DefaultRequestsPerMinute.
	lim2, fc2 := newFakeLimiter(Settings{
		DefaultRequestsPerMinute:   60,
		DefaultBurst:               1,
		DefaultMaxConcurrent:       5,
		DefaultDNSQueriesPerMinute: 0,
	}, nil)
	start2 := fc2.Now()
	require.NoError(t, lim2.AcquireDNS(ctx, "other.com", "run-a"))
	require.Equal(t, time.Duration(0), fc2.Now().Sub(start2))
	require.NoError(t, lim2.AcquireDNS(ctx, "other.com", "run-a"))
	require.Equal(t, time.Second, fc2.Now().Sub(start2))
}

func TestAcquireDNSTimeoutRetryAfter(t *testing.T) {
	lim, fc := newFakeLimiter(defaultSettings(), []Rule{
		{Pattern: "slow.com", RequestsPerMinute: 10, Burst: 1, MaxConcurrent: 5, DNSQueriesPerMinute: 1, Enabled: true},
	})
	ctx := context.Background()
	start := fc.Now()

	require.NoError(t, lim.AcquireDNS(ctx, "slow.com", "run-a"))
	err := lim.AcquireDNS(ctx, "slow.com", "run-a")
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, 30*time.Second, fc.Now().Sub(start))
	require.Equal(t, 30*time.Second, le.RetryAfter)
}

func TestAcquireDNSDoesNotUseConcurrencyOrQuota(t *testing.T) {
	lim, _ := newFakeLimiter(Settings{
		DefaultRequestsPerMinute:   6000,
		DefaultBurst:               100,
		DefaultMaxConcurrent:       10,
		DefaultDNSQueriesPerMinute: 6000,
	}, []Rule{
		{Pattern: "nog.com", RequestsPerMinute: 6000, Burst: 10, MaxConcurrent: 1, DNSQueriesPerMinute: 6000, MaxRequestsPerRunPerDomain: 1, Enabled: true},
	})
	ctx := context.Background()

	// DNS queries before any HTTP request.
	require.NoError(t, lim.AcquireDNS(ctx, "nog.com", "run-a"))
	require.NoError(t, lim.AcquireDNS(ctx, "nog.com", "run-a"))

	// Hold the only HTTP concurrency slot; DNS must still work.
	relA, err := lim.Acquire(ctx, "nog.com", "run-a")
	require.NoError(t, err)
	require.NotNil(t, relA)
	require.NoError(t, lim.AcquireDNS(ctx, "nog.com", "run-a"))
	relA()

	// DNS calls did not consume the per-run HTTP quota (quota = 1).
	relB, err := lim.Acquire(ctx, "nog.com", "run-a")
	require.Nil(t, relB)
	assertLimitError(t, err, ReasonQuotaExceeded)
}

func TestUpdateSwapsSnapshotAndPreservesBuckets(t *testing.T) {
	lim, fc := newFakeLimiter(defaultSettings(), []Rule{
		{Pattern: "example.com", RequestsPerMinute: 60, Burst: 2, MaxConcurrent: 5, Enabled: true},
	})
	ctx := context.Background()

	// Consume both initial tokens of the rule bucket.
	for i := 0; i < 2; i++ {
		rel, err := lim.Acquire(ctx, "example.com", "run-a")
		require.NoError(t, err)
		rel()
	}
	require.Equal(t, time.Duration(0), fc.Now().Sub(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))

	lim.Update(Settings{
		DefaultRequestsPerMinute:   5,
		DefaultBurst:               20,
		DefaultMaxConcurrent:       3,
		DefaultDNSQueriesPerMinute: 5,
	}, []Rule{
		{Pattern: "example.com", RequestsPerMinute: 120, Burst: 4, MaxConcurrent: 5, Enabled: true},
		{Pattern: "new.com", RequestsPerMinute: 90, Burst: 6, MaxConcurrent: 2, Enabled: true},
	})

	key, rpm, burst, maxConc := lim.EffectiveRule("example.com")
	require.Equal(t, "rule:example.com", key)
	require.Equal(t, 120, rpm)
	require.Equal(t, 4, burst)
	require.Equal(t, 5, maxConc)

	key, rpm, burst, maxConc = lim.EffectiveRule("new.com")
	require.Equal(t, "rule:new.com", key)
	require.Equal(t, 90, rpm)
	require.Equal(t, 6, burst)
	require.Equal(t, 2, maxConc)

	key, rpm, burst, maxConc = lim.EffectiveRule("other.net")
	require.Equal(t, "default", key)
	require.Equal(t, 5, rpm)
	require.Equal(t, 20, burst)
	require.Equal(t, 3, maxConc)

	// The existing bucket survived the Update with its empty token state; the
	// new rate is 120/min, so one token takes 0.5s. If the bucket had been
	// reset, the acquire would have been immediate.
	before := fc.Now()
	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)
	require.Equal(t, 500*time.Millisecond, fc.Now().Sub(before))
	rel()
}

func TestUpdatePrunesRemovedRuleBuckets(t *testing.T) {
	lim, fc := newFakeLimiter(defaultSettings(), []Rule{
		{Pattern: "old.com", RequestsPerMinute: 60, Burst: 1, MaxConcurrent: 5, Enabled: true},
	})
	ctx := context.Background()

	rel, err := lim.Acquire(ctx, "old.com", "run-a")
	require.NoError(t, err)
	rel()

	// Remove and then re-add the same rule. The old empty bucket must have been
	// pruned on removal, so a fresh bucket starts with a full burst.
	lim.Update(defaultSettings(), nil)
	lim.Update(defaultSettings(), []Rule{
		{Pattern: "old.com", RequestsPerMinute: 60, Burst: 1, MaxConcurrent: 5, Enabled: true},
	})

	before := fc.Now()
	rel, err = lim.Acquire(ctx, "old.com", "run-a")
	require.NoError(t, err)
	require.Equal(t, time.Duration(0), fc.Now().Sub(before))
	rel()
}

func TestUpdateWakesWaiters(t *testing.T) {
	fc := newFakeClock()
	lim := New(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     1,
	}, nil, fc.Now)
	lim.waitLimit = 5 * time.Second

	relA, err := lim.Acquire(context.Background(), "example.com", "run-a")
	require.NoError(t, err)
	defer relA()
	entered := signalWait(lim)

	errCh := make(chan error, 1)
	go func() {
		rel, err := lim.Acquire(context.Background(), "example.com", "run-b")
		if rel != nil {
			rel()
		}
		errCh <- err
	}()

	receiveWithin(t, entered, time.Second)

	// Raising maxConcurrent must wake the waiter so it can proceed immediately.
	lim.Update(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     2,
	}, nil)

	err = receiveWithin(t, errCh, time.Second)
	require.NoError(t, err)
}

func TestUpdatePreservesInFlightConcurrency(t *testing.T) {
	lim, fc := newFakeLimiter(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     10,
	}, []Rule{
		{Pattern: "example.com", RequestsPerMinute: 6000, Burst: 100, MaxConcurrent: 1, Enabled: true},
	})
	lim.waitLimit = 10 * time.Millisecond
	ctx := context.Background()

	relA, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)

	// The matched rule bucket key stays rule:example.com across the Update.
	lim.Update(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     10,
	}, []Rule{
		{Pattern: "example.com", RequestsPerMinute: 6000, Burst: 100, MaxConcurrent: 1, Enabled: true},
	})

	start := fc.Now()
	relB, err := lim.Acquire(ctx, "example.com", "run-b")
	require.Nil(t, relB)
	assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, 10*time.Millisecond, fc.Now().Sub(start))

	relA()
	relC, err := lim.Acquire(ctx, "example.com", "run-c")
	require.NoError(t, err)
	relC()
}

func TestNewDefaultsNowToTimeNow(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             1,
		DefaultMaxConcurrent:     5,
	}, nil, nil)
	rel, err := lim.Acquire(context.Background(), "example.com", "run-a")
	require.NoError(t, err)
	require.NotNil(t, rel)
	rel()
}

func TestDegenerateConfigFailsFast(t *testing.T) {
	fc := newFakeClock()
	ctx := context.Background()

	// Zero burst means no token can ever be granted; waiting the full 30s would
	// be pointless, so the limiter rejects immediately.
	lim := New(Settings{}, nil, fc.Now)
	lim.wait = fc.Wait
	start := fc.Now()
	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.Nil(t, rel)
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Greater(t, le.RetryAfter, time.Duration(0))
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	err = lim.AcquireDNS(ctx, "example.com", "run-a")
	assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))

	lim2 := New(Settings{
		DefaultRequestsPerMinute: 60,
		DefaultBurst:             2,
		DefaultMaxConcurrent:     0,
	}, nil, fc.Now)
	lim2.wait = fc.Wait
	start = fc.Now()
	rel, err = lim2.Acquire(ctx, "example.com", "run-a")
	require.Nil(t, rel)
	assertLimitError(t, err, ReasonRateLimited)
	require.Equal(t, time.Duration(0), fc.Now().Sub(start))
}

func TestAcquireTimeoutWithRealTimer(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute: 6000,
		DefaultBurst:             100,
		DefaultMaxConcurrent:     1,
	}, nil, nil)
	lim.waitLimit = 15 * time.Millisecond
	ctx := context.Background()

	rel, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)

	start := time.Now()
	rel2, err := lim.Acquire(ctx, "example.com", "run-b")
	require.Nil(t, rel2)
	le := assertLimitError(t, err, ReasonRateLimited)
	require.Greater(t, le.RetryAfter, time.Duration(0))
	require.GreaterOrEqual(t, time.Since(start), 15*time.Millisecond)
	require.Less(t, time.Since(start), 500*time.Millisecond)

	rel()
}

func TestUpdateRemovesRuleWhileRequestInFlight(t *testing.T) {
	lim, fc := newFakeLimiter(defaultSettings(), []Rule{
		{Pattern: "example.com", RequestsPerMinute: 60, Burst: 1, MaxConcurrent: 1, Enabled: true},
	})
	ctx := context.Background()

	relA, err := lim.Acquire(ctx, "example.com", "run-a")
	require.NoError(t, err)

	// Removing the rule leaves the in-flight bucket alive until release, but
	// new requests fall back to the default bucket.
	lim.Update(defaultSettings(), nil)
	key, rpm, burst, maxConc := lim.EffectiveRule("example.com")
	require.Equal(t, "default", key)
	require.Equal(t, 5, rpm)
	require.Equal(t, 2, burst)
	require.Equal(t, 1, maxConc)

	relB, err := lim.Acquire(ctx, "example.com", "run-b")
	require.NoError(t, err)
	relB()
	relA() // decrements the superseded bucket and prunes it once idle

	// Re-adding the rule creates a fresh bucket with a full burst.
	lim.Update(defaultSettings(), []Rule{
		{Pattern: "example.com", RequestsPerMinute: 60, Burst: 1, MaxConcurrent: 5, Enabled: true},
	})
	before := fc.Now()
	relC, err := lim.Acquire(ctx, "example.com", "run-c")
	require.NoError(t, err)
	require.Equal(t, time.Duration(0), fc.Now().Sub(before))
	relC()
}

func TestConcurrentUpdateAndAcquire(t *testing.T) {
	lim := New(Settings{
		DefaultRequestsPerMinute: 60000,
		DefaultBurst:             1000,
		DefaultMaxConcurrent:     1000,
	}, []Rule{
		{Pattern: "example.com", RequestsPerMinute: 60000, Burst: 1000, MaxConcurrent: 1000, Enabled: true},
	}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 64)
	var wg sync.WaitGroup

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				lim.Update(Settings{
					DefaultRequestsPerMinute: 60000 + j,
					DefaultBurst:             1000,
					DefaultMaxConcurrent:     1000,
				}, []Rule{
					{Pattern: "example.com", RequestsPerMinute: 60000, Burst: 1000, MaxConcurrent: 1000, Enabled: true},
					{Pattern: "*.example.org", RequestsPerMinute: 60, Burst: 2, MaxConcurrent: 1, Enabled: j%2 == 0},
				})
			}
		}(i)
	}

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				key, rpm, burst, maxConc := lim.EffectiveRule("sub.example.com")
				if key != "rule:example.com" || rpm <= 0 || burst <= 0 || maxConc <= 0 {
					errCh <- fmt.Errorf("unexpected effective rule %q %d %d %d", key, rpm, burst, maxConc)
					return
				}
				rel, err := lim.Acquire(ctx, "example.com", "run-x")
				if err != nil {
					errCh <- err
					return
				}
				if rel == nil {
					errCh <- fmt.Errorf("nil release func")
					return
				}
				rel()
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent operation failed: %v", err)
	}
}
