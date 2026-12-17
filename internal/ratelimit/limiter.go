// Package ratelimit implements a shared token-bucket rate limiter with
// host/rule matching, per-bucket concurrency semaphores, and per-run-per-domain
// request quotas.
//
// Buckets are keyed by the matched rule ("rule:<pattern>") or "default" so all
// hosts and runs that match the same rule share both the token bucket and the
// concurrency semaphore. DNS queries use a separate, per-key DNS bucket.
package ratelimit

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

const (
	// ReasonRateLimited is the LimitError.Reason used when a token or
	// concurrency slot cannot be acquired before the wait limit or context
	// deadline.
	ReasonRateLimited = "rate_limited"
	// ReasonQuotaExceeded is the LimitError.Reason used when the per-run,
	// per-domain request quota has been reached.
	ReasonQuotaExceeded = "quota_exceeded"

	// defaultWaitLimit is the maximum time Acquire and AcquireDNS wait for a
	// token or concurrency slot before returning a rate_limited LimitError.
	defaultWaitLimit = 30 * time.Second

	// tokenEpsilon absorbs float64 refill rounding at the 1-token boundary
	// (e.g. exactly 12s at 5 requests/minute).
	tokenEpsilon = 1e-9
)

// Rule configures rate limits for hosts matching Pattern.
//
// Pattern is either a literal host/domain ("example.com", matching the host
// and its subdomains) or a wildcard ("*.example.com", matching subdomains
// only). Non-positive RequestsPerMinute, Burst, or MaxConcurrent values inherit
// the corresponding default from Settings so a partially specified rule stays
// usable. DNSQueriesPerMinute falls back to the effective RequestsPerMinute
// when non-positive. MaxRequestsPerRunPerDomain is only enforced when > 0.
// Disabled rules are ignored.
type Rule struct {
	Pattern                    string
	RequestsPerMinute          int
	Burst                      int
	MaxConcurrent              int
	DNSQueriesPerMinute        int
	MaxRequestsPerRunPerDomain int
	Enabled                    bool
}

// Settings holds the fallback limits used when no enabled rule matches a host.
type Settings struct {
	DefaultRequestsPerMinute          int
	DefaultBurst                      int
	DefaultMaxConcurrent              int
	DefaultDNSQueriesPerMinute        int
	DefaultMaxRequestsPerRunPerDomain int
}

// LimitError reports a rate-limit rejection. Reason is either "rate_limited"
// (token/concurrency wait limit reached) or "quota_exceeded" (per-run quota
// exhausted). RetryAfter is a positive whole-second estimate for rate_limited
// rejections and zero for quota_exceeded.
type LimitError struct {
	Reason     string
	RetryAfter time.Duration
}

// Error implements the error interface. Both LimitError and *LimitError
// implement error.
func (e LimitError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("rate limit: %s (retry after %s)", e.Reason, e.RetryAfter)
	}
	return fmt.Sprintf("rate limit: %s", e.Reason)
}

var _ error = LimitError{}
var _ error = (*LimitError)(nil)

// effectiveConfig is the resolved set of limits for a matched host or bucket.
type effectiveConfig struct {
	rpm     int
	burst   int
	maxConc int
	dnsRPM  int
	quota   int
}

type compiledRule struct {
	key      string // bucket key: "rule:" + Rule.Pattern
	pattern  string // normalized pattern (lowercase, trailing dot trimmed)
	wildcard bool
	suffix   string // normalized domain suffix (without "*." for wildcards)
	cfg      effectiveConfig
}

// snapshot is an immutable view of settings and rules. Update builds a new
// snapshot and swaps it under the Limiter mutex; readers use a local reference.
type snapshot struct {
	defaults Settings
	rules    []compiledRule
	active   map[string]effectiveConfig // active bucket key -> config (HTTP; DNS derives from it)
}

type bucketID struct {
	dns bool
	key string
}

type bucket struct {
	tokens float64
	last   time.Time
	inUse  int
	wake   chan struct{}
}

// broadcast wakes all waiters on the bucket. The caller must hold Limiter.mu.
func (b *bucket) broadcast() {
	close(b.wake)
	b.wake = make(chan struct{})
}

// Limiter is a concurrency-safe shared token-bucket rate limiter.
type Limiter struct {
	mu        sync.RWMutex
	snap      *snapshot
	buckets   map[bucketID]*bucket
	runCounts map[string]map[string]int // runID -> normalized host -> accepted HTTP requests

	now       func() time.Time
	waitLimit time.Duration
	wait      func(ctx context.Context, d time.Duration, wake <-chan struct{}) error
}

// New creates a Limiter from settings and rules. now is the clock used for
// token refill; nil defaults to time.Now.
func New(settings Settings, rules []Rule, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		snap:      buildSnapshot(settings, rules),
		buckets:   make(map[bucketID]*bucket),
		runCounts: make(map[string]map[string]int),
		now:       now,
		waitLimit: defaultWaitLimit,
		wait:      defaultWait,
	}
}

// EffectiveRule resolves the bucket key and limits for host.
//
// Precedence: exact host > longest matching domain suffix > longest matching
// wildcard > default. Domain suffix rules match the domain itself and its
// subdomains; wildcard rules ("*.domain") match subdomains only. Host and
// pattern matching lowercases values and trims trailing dots. Disabled rules
// are ignored. The bucket key is "rule:<pattern>" using the rule's original
// Pattern string, or "default".
func (l *Limiter) EffectiveRule(host string) (key string, rpm, burst, maxConc int) {
	l.mu.RLock()
	s := l.snap
	l.mu.RUnlock()
	key, cfg := s.effective(host)
	return key, cfg.rpm, cfg.burst, cfg.maxConc
}

// Update atomically replaces the settings and rules snapshot.
//
// Existing buckets whose bucket key still exists in the new snapshot keep
// their token state and in-flight concurrency count; tokens are clamped to the
// new burst. Buckets for removed or disabled rules are woken and pruned once
// idle. All waiters on existing buckets are woken to re-evaluate against the
// new snapshot. Per-run quota counters are retained until ResetRun.
func (l *Limiter) Update(settings Settings, rules []Rule) {
	next := buildSnapshot(settings, rules)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.snap = next
	for id, b := range l.buckets {
		cfg, active := next.active[id.key]
		if active {
			capacity := float64(cfg.burst)
			if capacity < 0 {
				capacity = 0
			}
			if b.tokens > capacity {
				b.tokens = capacity
			}
			b.broadcast()
			continue
		}
		b.broadcast()
		if b.inUse == 0 {
			delete(l.buckets, id)
		}
	}
}

// ResetRun clears per-run-per-domain request quota counters for runID.
// Token buckets and in-flight concurrency counts are unaffected.
func (l *Limiter) ResetRun(runID string) {
	l.mu.Lock()
	delete(l.runCounts, runID)
	l.mu.Unlock()
}

// Acquire admits one request for host on behalf of runID and returns a
// release function that frees the concurrency slot. Callers must invoke
// release after the request completes (release is idempotent).
//
// The effective bucket is shared across hosts/runs matching the same rule (or
// the default bucket). Token refill is rpm/60 tokens per second with capacity
// burst; a new bucket starts full. A token is consumed only at the moment both
// a token and a concurrency slot are available, so queued requests that time
// out never waste tokens. If the per-run-per-domain quota (keyed by runID and
// normalized host) is reached, Acquire returns a quota_exceeded LimitError
// immediately.
//
// Acquire waits up to 30 seconds (or until ctx is done) for a token and a
// concurrency slot. Context cancellation returns ctx.Err(). Reaching the wait
// limit returns *LimitError with Reason "rate_limited" and a positive
// whole-second RetryAfter estimate.
func (l *Limiter) Acquire(ctx context.Context, host, runID string) (release func(), err error) {
	return l.acquire(ctx, host, runID, false)
}

// AcquireDNS consumes one token from the separate DNS bucket for host. The
// DNS refill rate is DNSQueriesPerMinute when > 0, otherwise the effective
// RequestsPerMinute, with the same burst capacity, rule precedence, and
// 30-second wait limit as Acquire. DNS queries do not occupy an HTTP
// concurrency slot and do not consume or enforce the per-run HTTP quota.
// On timeout it returns *LimitError with Reason "rate_limited".
func (l *Limiter) AcquireDNS(ctx context.Context, host, runID string) error {
	_, err := l.acquire(ctx, host, runID, true)
	return err
}

func (l *Limiter) acquire(ctx context.Context, host, runID string, dns bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normHost := normalizeHost(host)
	start := l.now()
	deadline := start.Add(l.waitLimit)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		l.mu.Lock()
		s := l.snap
		key, cfg := s.effective(normHost)
		if dns {
			cfg.rpm = cfg.dnsRPM
		}
		id := bucketID{dns: dns, key: key}
		now := l.now()

		b := l.buckets[id]
		if b == nil {
			tokens := float64(cfg.burst)
			if tokens < 0 {
				tokens = 0
			}
			b = &bucket{tokens: tokens, last: now, wake: make(chan struct{})}
			l.buckets[id] = b
		} else {
			refillBucket(b, cfg.rpm, cfg.burst, now)
		}

		if !dns && cfg.quota > 0 && l.runCountLocked(runID, normHost) >= cfg.quota {
			l.mu.Unlock()
			return nil, &LimitError{Reason: ReasonQuotaExceeded}
		}

		// Degenerate configuration can never grant a permit; fail fast rather
		// than waiting for the full wait limit.
		if cfg.burst <= 0 || (!dns && cfg.maxConc <= 0) {
			ra := retryAfterFor(cfg, b.tokens, l.waitLimit)
			l.mu.Unlock()
			return nil, &LimitError{Reason: ReasonRateLimited, RetryAfter: ra}
		}

		tokensOK := b.tokens >= 1-tokenEpsilon
		concOK := dns || b.inUse < cfg.maxConc
		if tokensOK && concOK {
			b.tokens -= 1
			if b.tokens < 0 {
				b.tokens = 0
			}
			if dns {
				l.mu.Unlock()
				return nil, nil
			}
			b.inUse++
			if cfg.quota > 0 {
				counts := l.runCounts[runID]
				if counts == nil {
					counts = make(map[string]int)
					l.runCounts[runID] = counts
				}
				counts[normHost]++
			}
			release := l.makeRelease(id, b)
			l.mu.Unlock()
			return release, nil
		}

		remaining := deadline.Sub(now)
		if remaining <= 0 {
			ra := retryAfterFor(cfg, b.tokens, l.waitLimit)
			l.mu.Unlock()
			return nil, &LimitError{Reason: ReasonRateLimited, RetryAfter: ra}
		}

		waitFor := remaining
		if !tokensOK {
			if untilToken, ok := timeUntilToken(b.tokens, cfg.rpm); ok && untilToken < waitFor {
				waitFor = untilToken
			}
		}
		if waitFor <= 0 {
			waitFor = time.Nanosecond
		}
		wake := b.wake
		l.mu.Unlock()

		if err := l.wait(ctx, waitFor, wake); err != nil {
			return nil, err
		}
	}
}

func (l *Limiter) makeRelease(id bucketID, b *bucket) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			if b.inUse > 0 {
				b.inUse--
			}
			b.broadcast()
			if b.inUse == 0 && l.buckets[id] == b {
				if _, active := l.snap.active[id.key]; !active {
					delete(l.buckets, id)
				}
			}
			l.mu.Unlock()
		})
	}
}

func (l *Limiter) runCountLocked(runID, host string) int {
	counts := l.runCounts[runID]
	if counts == nil {
		return 0
	}
	return counts[host]
}

func buildSnapshot(settings Settings, rules []Rule) *snapshot {
	s := &snapshot{
		defaults: settings,
		active:   make(map[string]effectiveConfig, len(rules)+1),
	}
	s.active["default"] = defaultConfig(settings)
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		normalized := normalizePattern(rule.Pattern)
		if normalized == "" {
			continue
		}
		wildcard := strings.HasPrefix(normalized, "*.")
		suffix := normalized
		if wildcard {
			suffix = strings.TrimPrefix(normalized, "*.")
			if suffix == "" || strings.Contains(suffix, "*") {
				continue
			}
		}
		key := "rule:" + rule.Pattern
		cfg := ruleConfig(settings, rule)
		if _, duplicate := s.active[key]; !duplicate {
			s.active[key] = cfg
		}
		s.rules = append(s.rules, compiledRule{
			key:      key,
			pattern:  normalized,
			wildcard: wildcard,
			suffix:   suffix,
			cfg:      cfg,
		})
	}
	return s
}

func defaultConfig(settings Settings) effectiveConfig {
	dnsRPM := settings.DefaultDNSQueriesPerMinute
	if dnsRPM <= 0 {
		dnsRPM = settings.DefaultRequestsPerMinute
	}
	return effectiveConfig{
		rpm:     settings.DefaultRequestsPerMinute,
		burst:   settings.DefaultBurst,
		maxConc: settings.DefaultMaxConcurrent,
		dnsRPM:  dnsRPM,
		quota:   settings.DefaultMaxRequestsPerRunPerDomain,
	}
}

func ruleConfig(settings Settings, rule Rule) effectiveConfig {
	rpm := rule.RequestsPerMinute
	if rpm <= 0 {
		rpm = settings.DefaultRequestsPerMinute
	}
	burst := rule.Burst
	if burst <= 0 {
		burst = settings.DefaultBurst
	}
	maxConc := rule.MaxConcurrent
	if maxConc <= 0 {
		maxConc = settings.DefaultMaxConcurrent
	}
	dnsRPM := rule.DNSQueriesPerMinute
	if dnsRPM <= 0 {
		dnsRPM = rpm
	}
	return effectiveConfig{
		rpm:     rpm,
		burst:   burst,
		maxConc: maxConc,
		dnsRPM:  dnsRPM,
		quota:   rule.MaxRequestsPerRunPerDomain,
	}
}

func (s *snapshot) effective(host string) (string, effectiveConfig) {
	h := normalizeHost(host)

	// Exact host match wins over every other class.
	for i := range s.rules {
		r := &s.rules[i]
		if !r.wildcard && r.pattern == h {
			return r.key, r.cfg
		}
	}

	// Longest matching domain suffix (domain rules match the domain itself
	// and all of its subdomains).
	best := -1
	bestLen := -1
	for i := range s.rules {
		r := &s.rules[i]
		if r.wildcard || r.pattern == "" {
			continue
		}
		if hostMatchesSuffix(h, r.pattern) && len(r.pattern) > bestLen {
			best = i
			bestLen = len(r.pattern)
		}
	}
	if best >= 0 {
		return s.rules[best].key, s.rules[best].cfg
	}

	// Longest matching wildcard suffix (subdomains only; apex excluded).
	best = -1
	bestLen = -1
	for i := range s.rules {
		r := &s.rules[i]
		if !r.wildcard || r.suffix == "" {
			continue
		}
		if h != r.suffix && hostMatchesSuffix(h, r.suffix) && len(r.suffix) > bestLen {
			best = i
			bestLen = len(r.suffix)
		}
	}
	if best >= 0 {
		return s.rules[best].key, s.rules[best].cfg
	}

	return "default", s.active["default"]
}

func hostMatchesSuffix(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func normalizeHost(host string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
}

func normalizePattern(pattern string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
}

func refillBucket(b *bucket, rpm, burst int, now time.Time) {
	if now.After(b.last) {
		elapsed := now.Sub(b.last).Seconds()
		if rpm > 0 && elapsed > 0 {
			b.tokens += elapsed * float64(rpm) / 60.0
		}
		b.last = now
	} else if now.Before(b.last) {
		b.last = now
	}
	capacity := float64(burst)
	if capacity < 0 {
		capacity = 0
	}
	if b.tokens > capacity {
		b.tokens = capacity
	}
	if b.tokens < 0 {
		b.tokens = 0
	}
}

// timeUntilToken returns how long until the bucket can hold one token. The
// second result is false when the rate is non-positive and no token can ever
// accrue.
func timeUntilToken(tokens float64, rpm int) (time.Duration, bool) {
	if tokens >= 1-tokenEpsilon {
		return 0, true
	}
	if rpm <= 0 {
		return 0, false
	}
	seconds := (1 - tokens) * 60 / float64(rpm)
	d := time.Duration(math.Ceil(seconds * float64(time.Second)))
	if d < time.Nanosecond {
		d = time.Nanosecond
	}
	return d, true
}

func retryAfterFor(cfg effectiveConfig, tokens float64, waitLimit time.Duration) time.Duration {
	if tokens < 1-tokenEpsilon {
		if cfg.rpm > 0 {
			seconds := (1 - tokens) * 60 / float64(cfg.rpm)
			return ceilSeconds(seconds)
		}
		return ceilSeconds(math.Max(waitLimit.Seconds(), 1))
	}
	return time.Second
}

func ceilSeconds(seconds float64) time.Duration {
	whole := math.Ceil(seconds)
	if whole < 1 {
		whole = 1
	}
	return time.Duration(whole) * time.Second
}

func defaultWait(ctx context.Context, d time.Duration, wake <-chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-wake:
		return nil
	case <-timer.C:
		return nil
	}
}
