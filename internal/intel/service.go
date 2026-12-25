package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const (
	defaultCacheTTLSec    = 3600
	defaultQuotaPerMinute = 30
	maxInlineRetryWait    = 10 * time.Second
	defaultRetryBackoff   = 250 * time.Millisecond
	maxCVEEnrichIDs       = 100
	// nvdDefaultPageSize is NVD API 2.0's maximum resultsPerPage.
	nvdDefaultPageSize = 2000
	// nvdDefaultMaxPages bounds NVD pagination (5 * 2000 = 10,000 records).
	nvdDefaultMaxPages = 5
	// flightLoadTimeout bounds detached single-flight loaders so a leader
	// cancellation cannot leave a loader running forever.
	flightLoadTimeout = 2 * time.Minute
)

// ErrSourceDisabled is wrapped by errors returned when a source is disabled
// through settings or a disabled provider row.
var ErrSourceDisabled = errors.New("intel: source disabled")

// Adapter is the per-source operation set used by Service. *Sources satisfies
// Adapter in production; tests inject fake adapters through Service.Providers.
// Entries for the synthetic source kind "cvelistv5" (CVE List V5, which has no
// provider kind) can also be supplied in the map.
type Adapter interface {
	SearchNVD(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error)
	GetNVDBatch(ctx context.Context, cveIDs []string, apiKey string) ([]CVERecord, error)
	GetCVEs(ctx context.Context, cveIDs []string) ([]CVERecord, error)
	QueryOSV(ctx context.Context, ecosystem, packageName, version string) ([]CVERecord, error)
	SearchGHSA(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error)
	FetchKEV(ctx context.Context) ([]KEVEntry, error)
	FetchEPSSBatch(ctx context.Context, cveIDs []string) ([]EPSSEntry, error)
	SearchExploitDB(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error)
}

var _ Adapter = (*Sources)(nil)

// GHSACursorAdapter is the optional cursor-pagination extension of Adapter.
// Adapters that implement it are used by Service.GHSAAdvisoriesPage; legacy
// adapters keep working through SearchGHSA for the first page only.
type GHSACursorAdapter interface {
	SearchGHSACursor(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, string, error)
}

var _ GHSACursorAdapter = (*Sources)(nil)

// QuotaError is returned when a source's per-window request quota is exhausted
// and no stale cache entry exists. RetryAfter reports when the window resets.
type QuotaError struct {
	Source      string
	Limit       int
	Window      time.Duration
	RetryAfter  time.Duration
	WindowStart time.Time
}

func (e *QuotaError) Error() string {
	if e == nil {
		return "intel: quota exceeded"
	}
	return fmt.Sprintf("intel: source %s quota exceeded (%d per %s); retry after %s",
		e.Source, e.Limit, e.Window, e.RetryAfter.Round(time.Millisecond))
}

// Service orchestrates cached intel source queries: cache-first reads, TTL and
// stale fallback, per-source quota/backoff, single-flight deduplication per
// (source, cache key), provider key decryption, and error sanitization.
//
// Now defaults to time.Now; Sleep defaults to a context-aware timer and can be
// overridden in tests to observe Retry-After/backoff waits.
type Service struct {
	Store     *store.Store
	Sealer    *secrets.Sealer
	Client    *Client
	Now       func() time.Time
	Providers map[domain.IntelProviderKind]Adapter
	Sleep     func(ctx context.Context, d time.Duration) error

	mu       sync.Mutex
	quotaMu  sync.Mutex
	inflight map[string]*flight

	// Test knobs (zero values use production defaults).
	nvdPageSize int
	nvdMaxPages int
	// flightJoinHook is called (without holding mu) whenever a caller joins an
	// existing in-flight load; tests use it to synchronize follower joins.
	flightJoinHook func(key string)
}

type flight struct {
	done chan struct{}
	res  cachedResult
	err  error
}

// NewService builds a production Service. Adapters and API keys are resolved
// per call from the store; Providers may be populated afterward to override
// adapters (used by tests and integration fixtures).
func NewService(st *store.Store, sealer *secrets.Sealer, client *Client, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{
		Store:     st,
		Sealer:    sealer,
		Client:    client,
		Now:       now,
		Providers: map[domain.IntelProviderKind]Adapter{},
	}
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if s.Sleep != nil {
		return s.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// providerKindForSource maps canonical source/cache names to provider kinds.
// CVE List V5 has no dedicated provider kind, so a synthetic kind is used for
// adapter overrides; it has no provider row in the store.
func providerKindForSource(source string) domain.IntelProviderKind {
	switch source {
	case sourceNVD:
		return domain.IntelProviderNVD
	case sourceOSV:
		return domain.IntelProviderOSV
	case sourceGitHub:
		return domain.IntelProviderGitHub
	case sourceKEV:
		return domain.IntelProviderKEV
	case sourceEPSS:
		return domain.IntelProviderEPSS
	case sourceExploitDB:
		return domain.IntelProviderExploitDB
	case sourceCVEList:
		return domain.IntelProviderKind(sourceCVEList)
	}
	return domain.IntelProviderKind(source)
}

func normalizeSourceToggle(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	switch s {
	case "github", "github_advisory", "github-advisory", "ghsa", "github_advisory_database":
		return sourceGitHub
	case "cvelist", "cvelistv5", "cve", "cve.org", "cveorg", "cve-list":
		return sourceCVEList
	case "exploitdb", "exploit-db", "exploit_db":
		return sourceExploitDB
	case "cisa_kev", "cisa-kev", "kev":
		return sourceKEV
	default:
		return s
	}
}

// sourceEnabledBySettings applies the enabled_sources_json toggle. An empty
// list means "use built-in defaults" (all structured sources enabled); a
// non-empty list restricts queries to the listed sources.
func sourceEnabledBySettings(st *domain.IntelSettings, source string) (bool, error) {
	if st == nil || strings.TrimSpace(st.EnabledSourcesJSON) == "" || strings.TrimSpace(st.EnabledSourcesJSON) == "[]" {
		return true, nil
	}
	var list []string
	if err := json.Unmarshal([]byte(st.EnabledSourcesJSON), &list); err != nil {
		return false, errors.New("intel: invalid enabled_sources_json setting")
	}
	if len(list) == 0 {
		return true, nil
	}
	want := normalizeSourceToggle(source)
	for _, item := range list {
		if normalizeSourceToggle(item) == want {
			return true, nil
		}
	}
	return false, nil
}

type preparedSource struct {
	source   string
	kind     domain.IntelProviderKind
	adapter  Adapter
	provider *domain.IntelProvider
}

// prepareSource enforces source enablement toggles and provider row state,
// resolves the adapter (injected or production *Sources), and returns the
// provider config for lazy key decryption inside the cache loader.
func (s *Service) prepareSource(ctx context.Context, source string) (*preparedSource, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("intel: service requires a store")
	}
	settings, err := s.Store.GetIntelSettings(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, errors.New("intel: load intel settings failed")
	}
	if err == nil {
		ok, perr := sourceEnabledBySettings(settings, source)
		if perr != nil {
			return nil, perr
		}
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrSourceDisabled, source)
		}
	}

	providers, err := s.Store.ListIntelProviders(ctx)
	if err != nil {
		return nil, errors.New("intel: load intel providers failed")
	}
	kind := providerKindForSource(source)
	// Duplicate provider rows of the same kind are not supported by the schema;
	// consistently use the first matching row for enablement, key material, and
	// base URL overrides.
	firstByKind := map[domain.IntelProviderKind]*domain.IntelProvider{}
	for i := range providers {
		p := providers[i]
		if _, exists := firstByKind[p.Kind]; !exists {
			cp := p
			firstByKind[p.Kind] = &cp
		}
	}
	prov := firstByKind[kind]
	if prov != nil && !prov.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrSourceDisabled, source)
	}

	var adapter Adapter
	if s.Providers != nil {
		adapter = s.Providers[kind]
	}
	if adapter == nil {
		if s.Client == nil {
			return nil, fmt.Errorf("intel: source %s requires an HTTP client", source)
		}
		src := NewSources(s.Client)
		for _, p := range firstByKind {
			if strings.TrimSpace(p.BaseURL) == "" {
				continue
			}
			applyProviderBaseURL(src, p.Kind, p.BaseURL)
		}
		adapter = src
	}
	return &preparedSource{source: source, kind: kind, adapter: adapter, provider: prov}, nil
}

func applyProviderBaseURL(src *Sources, kind domain.IntelProviderKind, baseURL string) {
	switch kind {
	case domain.IntelProviderNVD:
		src.NVDBaseURL = baseURL
	case domain.IntelProviderKind(sourceCVEList):
		src.CVEListBaseURL = baseURL
	case domain.IntelProviderOSV:
		src.OSVBaseURL = baseURL
	case domain.IntelProviderGitHub:
		src.GitHubBaseURL = baseURL
	case domain.IntelProviderKEV:
		src.KEVURL = baseURL
	case domain.IntelProviderEPSS:
		src.EPSSBaseURL = baseURL
	case domain.IntelProviderExploitDB:
		src.ExploitDBBaseURL = baseURL
	}
}

// apiKey decrypts the provider's encrypted key only when an adapter call is
// actually made. Error messages never include key material or ciphertext.
func (p *preparedSource) apiKey(sealer *secrets.Sealer) (string, error) {
	if p == nil || p.provider == nil || len(p.provider.APIKeyEncrypted) == 0 {
		return "", nil
	}
	if sealer == nil {
		return "", fmt.Errorf("intel: provider %s api key unavailable: sealer not configured", p.kind)
	}
	plain, err := sealer.Open(p.provider.APIKeyEncrypted)
	if err != nil {
		return "", fmt.Errorf("intel: provider %s api key decryption failed", p.kind)
	}
	return strings.TrimSpace(string(plain)), nil
}

// redactWithKey scrubs API keys and generic secret patterns from adapter
// errors before they can be returned to callers or logged.
func redactWithKey(err error, apiKey string) error {
	if err == nil {
		return nil
	}
	sec := &secretSet{}
	if apiKey != "" {
		sec.add(apiKey)
		sec.add("Bearer " + apiKey)
		sec.add("apiKey=" + apiKey)
		sec.add(`"apiKey":"` + apiKey + `"`)
		sec.addTokenParts(apiKey)
	}
	return sanitizeErr(err, sec)
}

func (s *Service) quotaFor(ctx context.Context, source string, hasKey bool) (int, time.Duration) {
	if source == sourceNVD {
		rl := NVDQuota(hasKey)
		return rl.Requests, rl.Window
	}
	perMinute := defaultQuotaPerMinute
	if s.Store != nil {
		if st, err := s.Store.GetIntelSettings(ctx); err == nil && st.DefaultQuotaPerMinute > 0 {
			perMinute = st.DefaultQuotaPerMinute
		}
	}
	return perMinute, time.Minute
}

func truncateWindow(t time.Time, window time.Duration) time.Time {
	secs := int64(window / time.Second)
	if secs <= 0 {
		return t.UTC()
	}
	u := t.UTC().Unix()
	if u < 0 {
		// Floor division for pre-epoch clocks.
		return time.Unix(((u-secs+1)/secs)*secs, 0).UTC()
	}
	return time.Unix((u/secs)*secs, 0).UTC()
}

// callSourceValue enforces the per-source quota window and calls fn with error
// sanitization. Each invocation increments the quota counter; retries through
// getCached increment it again.
func callSourceValue[T any](s *Service, ctx context.Context, ps *preparedSource, apiKey string, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if s.Store == nil {
		return zero, errors.New("intel: service requires a store")
	}
	limit, window := s.quotaFor(ctx, ps.source, apiKey != "")
	now := s.now()
	if limit > 0 {
		ws := truncateWindow(now, window)
		// Serialize check+increment in-process so rejected quota attempts do
		// not keep incrementing the counter past the limit while concurrent
		// callers still cannot both slip under the limit.
		s.quotaMu.Lock()
		count, err := s.Store.GetIntelQuota(ctx, ps.source, ws)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.quotaMu.Unlock()
			return zero, errors.New("intel: quota counter unavailable")
		}
		if count >= limit {
			s.quotaMu.Unlock()
			retryAfter := ws.Add(window).Sub(now)
			if retryAfter < 0 {
				retryAfter = 0
			}
			return zero, &QuotaError{
				Source:      ps.source,
				Limit:       limit,
				Window:      window,
				RetryAfter:  retryAfter,
				WindowStart: ws,
			}
		}
		count, err = s.Store.IncrementIntelQuota(ctx, ps.source, ws)
		s.quotaMu.Unlock()
		if err != nil {
			return zero, errors.New("intel: quota counter unavailable")
		}
		if count > limit {
			retryAfter := ws.Add(window).Sub(now)
			if retryAfter < 0 {
				retryAfter = 0
			}
			return zero, &QuotaError{
				Source:      ps.source,
				Limit:       limit,
				Window:      window,
				RetryAfter:  retryAfter,
				WindowStart: ws,
			}
		}
	}
	v, err := fn(ctx)
	if err != nil {
		return zero, redactWithKey(err, apiKey)
	}
	return v, nil
}

type cachedResult struct {
	Value []byte
	Stale bool
	// Cached reports whether the value came from the cache (fresh hit or stale
	// fallback) instead of a fresh loader run.
	Cached bool
}

func (s *Service) resolveTTL(ctx context.Context) time.Duration {
	if s != nil && s.Store != nil {
		if st, err := s.Store.GetIntelSettings(ctx); err == nil && st.CacheTTLSec > 0 {
			return time.Duration(st.CacheTTLSec) * time.Second
		}
	}
	return defaultCacheTTLSec * time.Second
}

// getCached returns a cache-first value for (source, key). On a loader error
// it returns any expired-but-decodable cached entry with Stale=true, otherwise
// the sanitized error. Concurrent calls for the same (source, key) share one
// loader invocation.
func (s *Service) getCached(ctx context.Context, source, key string, ttl time.Duration, loader func(context.Context) ([]byte, error)) (cachedResult, error) {
	return s.getCachedValidated(ctx, source, key, ttl, nil, loader)
}

func (s *Service) getCachedValidated(ctx context.Context, source, key string, ttl time.Duration, valid func([]byte) bool, loader func(context.Context) ([]byte, error)) (cachedResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return cachedResult{}, errors.New("intel: service requires a store")
	}
	if ttl <= 0 {
		ttl = s.resolveTTL(ctx)
	}
	flightKey := source + "\x00" + key

	s.mu.Lock()
	if s.inflight == nil {
		s.inflight = map[string]*flight{}
	}
	if f, ok := s.inflight[flightKey]; ok {
		s.mu.Unlock()
		if hook := s.flightJoinHook; hook != nil {
			hook(flightKey)
		}
		return waitFlight(ctx, f)
	}
	f := &flight{done: make(chan struct{})}
	s.inflight[flightKey] = f
	s.mu.Unlock()

	// Run the loader with a context decoupled from the leader's cancellation
	// (bounded by flightLoadTimeout). If the leader cancels, it returns its own
	// context error promptly while the loader finishes for live followers and
	// populates the cache.
	go func() {
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightLoadTimeout)
		defer cancel()
		res, err := s.getCachedLeader(loadCtx, source, key, ttl, valid, loader)
		f.res, f.err = res, err
		s.mu.Lock()
		delete(s.inflight, flightKey)
		s.mu.Unlock()
		close(f.done)
	}()
	return waitFlight(ctx, f)
}

func waitFlight(ctx context.Context, f *flight) (cachedResult, error) {
	select {
	case <-f.done:
		return f.res, f.err
	case <-ctx.Done():
		// Prefer a result that completed concurrently with cancellation.
		select {
		case <-f.done:
			return f.res, f.err
		default:
			return cachedResult{}, ctx.Err()
		}
	}
}

func (s *Service) getCachedLeader(ctx context.Context, source, key string, ttl time.Duration, valid func([]byte) bool, loader func(context.Context) ([]byte, error)) (cachedResult, error) {
	now := s.now()
	var staleEntry *domain.IntelCacheEntry
	if e, err := s.Store.GetIntelCache(ctx, source, key); err == nil {
		payload := []byte(e.PayloadJSON)
		if valid == nil || valid(payload) {
			if now.Before(e.ExpiresAt) {
				return cachedResult{Value: payload, Stale: false, Cached: true}, nil
			}
			staleEntry = e
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return cachedResult{}, errors.New("intel: read intel cache failed")
	}

	storeFresh := func(value []byte) cachedResult {
		ts := s.now()
		_ = s.Store.PutIntelCache(ctx, domain.IntelCacheEntry{
			Source:      source,
			CacheKey:    key,
			PayloadJSON: string(value),
			FetchedAt:   ts,
			ExpiresAt:   ts.Add(ttl),
		})
		return cachedResult{Value: value, Stale: false}
	}

	value, lerr := loader(ctx)
	if lerr == nil {
		return storeFresh(value), nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return cachedResult{}, ctxErr
	}
	// Never block on retries when a stale cache entry is available: stale
	// results are returned immediately. Without stale data, one bounded retry
	// honors HTTP Retry-After (or a short backoff) for 429/5xx responses.
	if staleEntry == nil {
		if wait, ok := retryDelay(lerr); ok && wait <= maxInlineRetryWait {
			if serr := s.sleep(ctx, wait); serr != nil {
				return cachedResult{}, serr
			}
			value, lerr = loader(ctx)
			if lerr == nil {
				return storeFresh(value), nil
			}
		}
	}
	if staleEntry != nil {
		return cachedResult{Value: []byte(staleEntry.PayloadJSON), Stale: true, Cached: true}, nil
	}
	return cachedResult{}, lerr
}

func retryDelay(err error) (time.Duration, bool) {
	var he *HTTPError
	if errors.As(err, &he) {
		if he.StatusCode == 429 || (he.StatusCode >= 500 && he.StatusCode <= 599) {
			if he.RetryAfter > 0 {
				return he.RetryAfter, true
			}
			return defaultRetryBackoff, true
		}
	}
	return 0, false
}

// cachedJSON wraps a typed loader with JSON cache encoding/decoding. A corrupt
// cached payload fails validation and is treated as a miss (and never used as
// stale fallback).
func cachedJSON[T any](s *Service, ctx context.Context, source, key string, ttl time.Duration, loader func(context.Context) (T, error)) (T, bool, error) {
	out, stale, _, err := cachedJSONWithFlags[T](s, ctx, source, key, ttl, loader)
	return out, stale, err
}

// cachedJSONWithFlags is the additive cache helper used by M8 OSINT lookups:
// it returns the value plus Stale and Cached flags so callers can report cache
// hits without changing existing cachedJSON callers.
func cachedJSONWithFlags[T any](s *Service, ctx context.Context, source, key string, ttl time.Duration, loader func(context.Context) (T, error)) (T, bool, bool, error) {
	var zero T
	res, err := s.getCachedValidated(ctx, source, key, ttl, func(b []byte) bool {
		var v T
		return json.Unmarshal(b, &v) == nil
	}, func(ctx context.Context) ([]byte, error) {
		v, err := loader(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(v)
	})
	if err != nil {
		return zero, false, false, err
	}
	var out T
	if err := json.Unmarshal(res.Value, &out); err != nil {
		return zero, false, false, fmt.Errorf("intel: decode cached %s data failed", source)
	}
	return out, res.Stale, res.Cached, nil
}

func (s *Service) nvdPageSizeValue() int {
	if s != nil && s.nvdPageSize > 0 {
		return s.nvdPageSize
	}
	return nvdDefaultPageSize
}

func (s *Service) nvdMaxPagesValue() int {
	if s != nil && s.nvdMaxPages > 0 {
		return s.nvdMaxPages
	}
	return nvdDefaultMaxPages
}

func hashKey(prefix string, value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		raw = []byte(fmt.Sprintf("%#v", value))
	}
	sum := sha256.Sum256(raw)
	return prefix + ":" + hex.EncodeToString(sum[:])
}
