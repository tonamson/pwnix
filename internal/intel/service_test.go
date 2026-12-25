package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

type osvCall struct {
	Ecosystem string
	Package   string
	Version   string
}

type fakeAdapter struct {
	mu       sync.Mutex
	calls    map[string]int
	nvdQs    []NVDQuery
	ghsaQs   []GHSAQuery
	nvdKeys  []string
	ghsaToks []string
	osvCalls []osvCall

	nvdSearchFn func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error)
	nvdBatchFn  func(ctx context.Context, ids []string, apiKey string) ([]CVERecord, error)
	cveListFn   func(ctx context.Context, ids []string) ([]CVERecord, error)
	osvFn       func(ctx context.Context, ecosystem, pkg, version string) ([]CVERecord, error)
	ghsaFn      func(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error)
	kevFn       func(ctx context.Context) ([]KEVEntry, error)
	epssFn      func(ctx context.Context, ids []string) ([]EPSSEntry, error)
	exploitDBFn func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error)
}

func newFakeAdapter() *fakeAdapter {
	return &fakeAdapter{calls: map[string]int{}}
}

func (f *fakeAdapter) bump(name string) {
	f.mu.Lock()
	f.calls[name]++
	f.mu.Unlock()
}

func (f *fakeAdapter) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func (f *fakeAdapter) SearchNVD(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
	f.bump("SearchNVD")
	f.mu.Lock()
	f.nvdQs = append(f.nvdQs, q)
	f.nvdKeys = append(f.nvdKeys, apiKey)
	fn := f.nvdSearchFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, apiKey)
	}
	return []CVERecord{}, 0, nil
}

func (f *fakeAdapter) GetNVDBatch(ctx context.Context, cveIDs []string, apiKey string) ([]CVERecord, error) {
	f.bump("GetNVDBatch")
	f.mu.Lock()
	f.nvdKeys = append(f.nvdKeys, apiKey)
	fn := f.nvdBatchFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs, apiKey)
	}
	return []CVERecord{}, nil
}

func (f *fakeAdapter) GetCVEs(ctx context.Context, cveIDs []string) ([]CVERecord, error) {
	f.bump("GetCVEs")
	f.mu.Lock()
	fn := f.cveListFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs)
	}
	return []CVERecord{}, nil
}

func (f *fakeAdapter) QueryOSV(ctx context.Context, ecosystem, packageName, version string) ([]CVERecord, error) {
	f.bump("QueryOSV")
	f.mu.Lock()
	f.osvCalls = append(f.osvCalls, osvCall{Ecosystem: ecosystem, Package: packageName, Version: version})
	fn := f.osvFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ecosystem, packageName, version)
	}
	return []CVERecord{}, nil
}

func (f *fakeAdapter) SearchGHSA(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
	f.bump("SearchGHSA")
	f.mu.Lock()
	f.ghsaQs = append(f.ghsaQs, q)
	f.ghsaToks = append(f.ghsaToks, token)
	fn := f.ghsaFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, token)
	}
	return []CVERecord{}, nil
}

func (f *fakeAdapter) FetchKEV(ctx context.Context) ([]KEVEntry, error) {
	f.bump("FetchKEV")
	f.mu.Lock()
	fn := f.kevFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return []KEVEntry{}, nil
}

func (f *fakeAdapter) FetchEPSSBatch(ctx context.Context, cveIDs []string) ([]EPSSEntry, error) {
	f.bump("FetchEPSSBatch")
	f.mu.Lock()
	fn := f.epssFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs)
	}
	return []EPSSEntry{}, nil
}

func (f *fakeAdapter) SearchExploitDB(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) {
	f.bump("SearchExploitDB")
	f.mu.Lock()
	fn := f.exploitDBFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q)
	}
	return []ExploitRef{}, nil
}

type testEnv struct {
	t       *testing.T
	st      *store.Store
	sealer  *secrets.Sealer
	clock   *fakeClock
	adapter *fakeAdapter
	svc     *Service

	sleepMu sync.Mutex
	sleeps  []time.Duration
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
}

func newTestEnvAt(t *testing.T, now time.Time) *testEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	clock := &fakeClock{t: now}
	ad := newFakeAdapter()
	svc := NewService(st, sealer, nil, clock.Now)
	svc.Providers = map[domain.IntelProviderKind]Adapter{
		domain.IntelProviderNVD:                 ad,
		domain.IntelProviderKind(sourceCVEList): ad,
		domain.IntelProviderOSV:                 ad,
		domain.IntelProviderGitHub:              ad,
		domain.IntelProviderKEV:                 ad,
		domain.IntelProviderEPSS:                ad,
		domain.IntelProviderExploitDB:           ad,
	}
	env := &testEnv{t: t, st: st, sealer: sealer, clock: clock, adapter: ad, svc: svc}
	svc.Sleep = func(ctx context.Context, d time.Duration) error {
		env.sleepMu.Lock()
		env.sleeps = append(env.sleeps, d)
		env.sleepMu.Unlock()
		return nil
	}
	return env
}

func (e *testEnv) sleepDurations() []time.Duration {
	e.sleepMu.Lock()
	defer e.sleepMu.Unlock()
	out := make([]time.Duration, len(e.sleeps))
	copy(out, e.sleeps)
	return out
}

func (e *testEnv) createProvider(id string, kind domain.IntelProviderKind, key string, enabled bool) {
	e.t.Helper()
	var sealed []byte
	if key != "" {
		var err error
		sealed, err = e.sealer.Seal([]byte(key))
		require.NoError(e.t, err)
	}
	now := e.clock.Now()
	err := e.st.CreateIntelProvider(context.Background(), domain.IntelProvider{
		ID: id, Kind: kind, APIKeyEncrypted: sealed, Enabled: enabled,
		ConfigJSON: "{}", CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(e.t, err)
}

func (e *testEnv) setEnabledSources(list string) {
	e.t.Helper()
	ctx := context.Background()
	st, err := e.st.GetIntelSettings(ctx)
	require.NoError(e.t, err)
	st.EnabledSourcesJSON = list
	require.NoError(e.t, e.st.UpsertIntelSettings(ctx, *st))
}

func nginxRecord(id string) CVERecord {
	return CVERecord{
		CVEID:       id,
		ID:          id,
		Description: "Nginx vulnerability",
		CVSSScore:   9.8,
		Severity:    "CRITICAL",
		Published:   time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		Updated:     time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
		Source:      sourceNVD,
		LicenseNote: licenseNVD,
		References:  []string{"https://nginx.org/security/" + id},
		AffectedProducts: []AffectedProduct{{
			Vendor:   "nginx",
			Product:  "nginx",
			Versions: []string{">=1.18.0 <1.18.2"},
		}},
	}
}

// ---------------------------------------------------------------------------
// Cache / stale / quota / single-flight / security tests
// ---------------------------------------------------------------------------

func TestServiceCacheHitTTLAndStaleFallback(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	rec1 := nginxRecord("CVE-2026-0001")
	rec2 := nginxRecord("CVE-2026-0002")

	var resp []CVERecord = []CVERecord{rec1}
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return resp, len(resp), nil
	}

	res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Len(t, res.CVEs, 1)
	require.Equal(t, "CVE-2026-0001", res.CVEs[0].CVEID)
	require.Equal(t, 1, env.adapter.count("SearchNVD"))

	// Cache hit: no new adapter call.
	res, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Equal(t, "CVE-2026-0001", res.CVEs[0].CVEID)
	require.Equal(t, 1, env.adapter.count("SearchNVD"))

	// TTL expiry (default 3600s) refetches.
	env.clock.Advance(2 * time.Hour)
	resp = []CVERecord{rec2}
	res, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Equal(t, "CVE-2026-0002", res.CVEs[0].CVEID)
	require.Equal(t, 2, env.adapter.count("SearchNVD"))

	// Source 500 with an expired cached value returns stale=true, no error.
	env.clock.Advance(2 * time.Hour)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return nil, 0, &HTTPError{StatusCode: 500, Body: "upstream down"}
	}
	res, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.True(t, res.Stale)
	require.Len(t, res.CVEs, 1)
	require.Equal(t, "CVE-2026-0002", res.CVEs[0].CVEID)
	require.Equal(t, 3, env.adapter.count("SearchNVD"))
}

func TestServiceTTLFromSettings(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	st, err := env.st.GetIntelSettings(ctx)
	require.NoError(t, err)
	st.CacheTTLSec = 60
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *st))

	call := 0
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		call++
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	env.clock.Advance(30 * time.Second)
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.Equal(t, 1, env.adapter.count("SearchNVD"))
	env.clock.Advance(31 * time.Second)
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.Equal(t, 2, env.adapter.count("SearchNVD"))
}

func TestServiceCacheCorruptAndNoCacheFailure(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	rec := nginxRecord("CVE-2026-0001")
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return []CVERecord{rec}, 1, nil
	}

	// Fresh but corrupt cache payload is treated as a cache miss and refetched.
	q := NVDQuery{Keyword: "nginx", ResultsPerPage: env.svc.nvdPageSizeValue()}
	key := nvdQueryCacheKey(q)
	require.NoError(t, env.st.PutIntelCache(ctx, domain.IntelCacheEntry{
		Source: sourceNVD, CacheKey: key, PayloadJSON: "{not-json",
		FetchedAt: env.clock.Now(), ExpiresAt: env.clock.Now().Add(time.Hour),
	}))
	res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Len(t, res.CVEs, 1)
	require.Equal(t, 1, env.adapter.count("SearchNVD"))

	// Expired corrupt cache is not used as stale fallback; source failure errors.
	q2 := NVDQuery{Keyword: "redis", ResultsPerPage: env.svc.nvdPageSizeValue()}
	require.NoError(t, env.st.PutIntelCache(ctx, domain.IntelCacheEntry{
		Source: sourceNVD, CacheKey: nvdQueryCacheKey(q2), PayloadJSON: "{bad",
		FetchedAt: env.clock.Now().Add(-2 * time.Hour), ExpiresAt: env.clock.Now().Add(-time.Hour),
	}))
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return nil, 0, &HTTPError{StatusCode: 500, Body: "boom"}
	}
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "redis"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "http 500")

	// No cache + source failure returns an error, not stale data.
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "mysql"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "http 500")
}

func TestServiceStaleOn429DoesNotSleep(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}
	_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)

	env.clock.Advance(2 * time.Hour)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return nil, 0, &HTTPError{StatusCode: 429, RetryAfter: 5 * time.Second}
	}
	res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.True(t, res.Stale)
	require.Equal(t, "CVE-2026-0001", res.CVEs[0].CVEID)
	require.Empty(t, env.sleepDurations(), "stale fallback must not block on Retry-After")
}

func TestServiceRetryAfterInjectedSleep(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	attempts := 0
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		attempts++
		if attempts == 1 {
			return nil, 0, &HTTPError{StatusCode: 429, RetryAfter: 2 * time.Second}
		}
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}
	res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Len(t, res.CVEs, 1)
	require.Equal(t, []time.Duration{2 * time.Second}, env.sleepDurations())
	require.Equal(t, 2, env.adapter.count("SearchNVD"))

	// 5xx without Retry-After uses the short default backoff.
	env2 := newTestEnv(t)
	attempts = 0
	env2.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		attempts++
		if attempts == 1 {
			return nil, 0, &HTTPError{StatusCode: 503}
		}
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}
	_, err = env2.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.Equal(t, []time.Duration{defaultRetryBackoff}, env2.sleepDurations())
}

func TestServiceSingleFlightDedupe(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}

	type outcome struct {
		res SearchResult
		err error
	}
	joined := make(chan string, 1)
	env.svc.flightJoinHook = func(key string) { joined <- key }
	results := make(chan outcome, 2)
	go func() {
		r, e := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		results <- outcome{r, e}
	}()
	<-entered
	go func() {
		r, e := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		results <- outcome{r, e}
	}()
	select {
	case <-joined:
	case <-time.After(2 * time.Second):
		t.Fatal("follower did not join in-flight load")
	}
	close(release)

	first, second := <-results, <-results
	require.NoError(t, first.err)
	require.NoError(t, second.err)
	require.Len(t, first.res.CVEs, 1)
	require.Len(t, second.res.CVEs, 1)
	require.Equal(t, "CVE-2026-0001", first.res.CVEs[0].CVEID)
	require.Equal(t, "CVE-2026-0001", second.res.CVEs[0].CVEID)
	require.Equal(t, 1, env.adapter.count("SearchNVD"), "concurrent identical requests share one loader call")
}

func TestServiceQuotaExhaustionStaleAndRetryAfter(t *testing.T) {
	ctx := context.Background()

	t.Run("keyless quota exceeded returns QuotaError with retry-after", func(t *testing.T) {
		env := newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC))
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
			t.Fatal("adapter must not be called when quota is exhausted")
			return nil, 0, nil
		}
		ws := truncateWindow(env.clock.Now(), 30*time.Second)
		for i := 0; i < 5; i++ {
			_, err := env.st.IncrementIntelQuota(ctx, sourceNVD, ws)
			require.NoError(t, err)
		}
		_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.Error(t, err)
		var qe *QuotaError
		require.ErrorAs(t, err, &qe)
		require.Equal(t, 5, qe.Limit)
		require.Equal(t, 25*time.Second, qe.RetryAfter)
		require.Contains(t, err.Error(), "quota")
		require.Contains(t, err.Error(), "retry after")
		require.Empty(t, env.sleepDurations())
		require.Equal(t, 0, env.adapter.count("SearchNVD"))
	})

	t.Run("quota exhausted with stale cache returns stale", func(t *testing.T) {
		env := newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC))
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
			t.Fatal("adapter must not be called when quota is exhausted")
			return nil, 0, nil
		}
		q := NVDQuery{Keyword: "nginx", ResultsPerPage: env.svc.nvdPageSizeValue()}
		payload, err := json.Marshal(nvdSearchPayload{
			Records: []CVERecord{nginxRecord("CVE-2026-0001")},
			Total:   1,
		})
		require.NoError(t, err)
		require.NoError(t, env.st.PutIntelCache(ctx, domain.IntelCacheEntry{
			Source: sourceNVD, CacheKey: nvdQueryCacheKey(q), PayloadJSON: string(payload),
			FetchedAt: env.clock.Now().Add(-2 * time.Hour), ExpiresAt: env.clock.Now().Add(-time.Hour),
		}))
		ws := truncateWindow(env.clock.Now(), 30*time.Second)
		for i := 0; i < 5; i++ {
			_, err := env.st.IncrementIntelQuota(ctx, sourceNVD, ws)
			require.NoError(t, err)
		}
		res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.NoError(t, err)
		require.True(t, res.Stale)
		require.Len(t, res.CVEs, 1)
		require.Equal(t, "CVE-2026-0001", res.CVEs[0].CVEID)
		require.Equal(t, 0, env.adapter.count("SearchNVD"))
	})

	t.Run("API key raises NVD quota limit and key is passed to adapter", func(t *testing.T) {
		env := newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC))
		const key = "nvd-key-raises-quota"
		env.createProvider("ip-nvd", domain.IntelProviderNVD, key, true)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
		}
		ws := truncateWindow(env.clock.Now(), 30*time.Second)
		for i := 0; i < 5; i++ {
			_, err := env.st.IncrementIntelQuota(ctx, sourceNVD, ws)
			require.NoError(t, err)
		}
		res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.NoError(t, err)
		require.Len(t, res.CVEs, 1)
		env.adapter.mu.Lock()
		require.Equal(t, []string{key}, env.adapter.nvdKeys)
		env.adapter.mu.Unlock()
	})
}

func TestServiceAPIKeyNeverLeaksAndDisabledSources(t *testing.T) {
	ctx := context.Background()
	const secretKey = "super-secret-nvd-key-999"

	t.Run("adapter error containing API key is redacted", func(t *testing.T) {
		env := newTestEnv(t)
		env.createProvider("ip-nvd", domain.IntelProviderNVD, secretKey, true)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			require.Equal(t, secretKey, apiKey)
			return nil, 0, errors.New("upstream rejected API key " + apiKey + " (Authorization: Bearer " + apiKey + ")")
		}
		_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.Error(t, err)
		require.NotContains(t, err.Error(), secretKey)
		require.Contains(t, err.Error(), "[REDACTED]")
	})

	t.Run("disabled provider returns clear error without key", func(t *testing.T) {
		env := newTestEnv(t)
		env.createProvider("ip-nvd", domain.IntelProviderNVD, secretKey, false)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			t.Fatal("adapter must not be called for disabled provider")
			return nil, 0, nil
		}
		_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSourceDisabled)
		require.Contains(t, err.Error(), "disabled")
		require.NotContains(t, err.Error(), secretKey)
		require.Equal(t, 0, env.adapter.count("SearchNVD"))
	})

	t.Run("enabled_sources_json excludes source", func(t *testing.T) {
		env := newTestEnv(t)
		env.setEnabledSources(`["osv"]`)
		_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSourceDisabled)
		require.Equal(t, 0, env.adapter.count("SearchNVD"))
	})

	t.Run("nil sealer with encrypted key errors without leaking ciphertext", func(t *testing.T) {
		env := newTestEnv(t)
		env.createProvider("ip-nvd", domain.IntelProviderNVD, secretKey, true)
		prov, err := env.st.GetIntelProvider(ctx, "ip-nvd")
		require.NoError(t, err)
		env.svc.Sealer = nil
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			t.Fatal("adapter must not be called when key cannot be decrypted")
			return nil, 0, nil
		}
		_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "sealer not configured")
		require.NotContains(t, err.Error(), secretKey)
		require.NotContains(t, err.Error(), string(prov.APIKeyEncrypted))
		require.Equal(t, 0, env.adapter.count("SearchNVD"))
	})
}

// ---------------------------------------------------------------------------
// TechToCVE tests
// ---------------------------------------------------------------------------

func TestServiceTechToCVE(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	nginxRecs := []CVERecord{
		func() CVERecord {
			r := nginxRecord("CVE-2024-0001")
			r.AffectedProducts = []AffectedProduct{{
				Vendor: "nginx", Product: "nginx", Versions: []string{">=1.18.0 <1.18.2"},
				CPEs: []string{"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"},
			}}
			return r
		}(),
		func() CVERecord {
			r := nginxRecord("CVE-2024-0002")
			r.AffectedProducts = []AffectedProduct{{
				Vendor: "nginx", Product: "nginx", Versions: []string{"1.24.0"},
			}}
			return r
		}(),
		func() CVERecord {
			r := nginxRecord("CVE-2024-0003")
			r.AffectedProducts = []AffectedProduct{{
				Vendor: "nginx", Product: "nginx", Versions: []string{"bogus-version-range"},
			}}
			return r
		}(),
		func() CVERecord {
			r := nginxRecord("CVE-2024-0004")
			r.AffectedProducts = []AffectedProduct{{
				Vendor: "nginx", Product: "nginx",
			}}
			return r
		}(),
	}
	redisRec := CVERecord{
		CVEID: "CVE-2024-0005", ID: "CVE-2024-0005", Description: "Redis issue",
		CVSSScore: 7.5, Severity: "HIGH", Source: sourceNVD,
		AffectedProducts: []AffectedProduct{{
			Vendor: "redis", Product: "redis", Versions: []string{">=6.0.0 <6.2.7"},
		}},
	}

	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		// Return the full fixture for every keyword query; MatchTech filters.
		all := append(append([]CVERecord{}, nginxRecs...), redisRec)
		return all, len(all), nil
	}
	env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
		return []EPSSEntry{{CVEID: "CVE-2024-0001", EPSS: 0.42, Percentile: 0.9}}, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return []KEVEntry{{CVEID: "CVE-2024-0001", Vendor: "nginx", Product: "nginx", DateAdded: "2026-12-01"}}, nil
	}

	res, err := env.svc.TechToCVE(ctx, TechRequest{
		Technologies: []TechSpec{
			{Name: "nginx", Vendor: "nginx", Version: "1.18.1"},
			{Name: "redis", Version: "6.2.6"},
		},
		Limit: 10,
	})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Contains(t, res.SourcesQueried, sourceNVD)
	require.Contains(t, res.SourcesQueried, sourceEPSS)
	require.Contains(t, res.SourcesQueried, sourceKEV)
	require.NotEmpty(t, res.Citations)

	byID := map[string]CVECandidate{}
	for _, c := range res.Candidates {
		byID[c.CVEID] = c
		require.Equal(t, CandidateStatus, c.Status)
		require.NotEqual(t, "verified", c.Status)
		require.NotEmpty(t, c.MatchReason)
		require.NotEmpty(t, c.Citations)
	}
	require.Contains(t, byID, "CVE-2024-0001")
	require.Equal(t, ConfidenceHigh, byID["CVE-2024-0001"].Confidence)
	require.Equal(t, []string{"nginx"}, byID["CVE-2024-0001"].MatchedTech)
	require.NotNil(t, byID["CVE-2024-0001"].EPSS)
	require.Equal(t, 0.42, byID["CVE-2024-0001"].EPSS.EPSS)
	require.NotNil(t, byID["CVE-2024-0001"].KEV)
	require.Contains(t, byID["CVE-2024-0001"].MatchReason, "version 1.18.1")

	require.Contains(t, byID, "CVE-2024-0003")
	require.Equal(t, ConfidenceLow, byID["CVE-2024-0003"].Confidence)
	require.Contains(t, byID["CVE-2024-0003"].MatchReason, "malformed")
	require.Contains(t, byID, "CVE-2024-0004")
	require.Equal(t, ConfidenceLow, byID["CVE-2024-0004"].Confidence)
	require.NotContains(t, byID, "CVE-2024-0002", "version outside range is excluded")
	require.Contains(t, byID, "CVE-2024-0005")
	require.Equal(t, ConfidenceHigh, byID["CVE-2024-0005"].Confidence)
	require.Equal(t, []string{"redis"}, byID["CVE-2024-0005"].MatchedTech)

	// High confidence candidates rank before low confidence ones.
	require.Equal(t, ConfidenceHigh, res.Candidates[0].Confidence)

	// Results are JSON-serializable and include source/license/citation data.
	raw, err := json.Marshal(res)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	for _, key := range []string{"candidates", "sources_queried", "stale", "citations", "queried_at"} {
		require.Contains(t, decoded, key)
	}

	// Limit truncates candidates while Total reflects full matched count.
	limited, err := env.svc.TechToCVE(ctx, TechRequest{
		Technologies: []TechSpec{{Name: "nginx", Vendor: "nginx", Version: "1.18.1"}},
		Limit:        1,
	})
	require.NoError(t, err)
	require.Len(t, limited.Candidates, 1)
	require.GreaterOrEqual(t, limited.Total, 3)

	// Validation.
	_, err = env.svc.TechToCVE(ctx, TechRequest{})
	require.Error(t, err)
	_, err = env.svc.TechToCVE(ctx, TechRequest{Technologies: []TechSpec{{Version: "1.0"}}})
	require.Error(t, err)
}

func TestServiceTechToCVERecentWindowAndBestEffortEnrichment(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return []CVERecord{nginxRecord("CVE-2024-0001")}, 1, nil
	}
	env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
		return nil, errors.New("epss down")
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return nil, errors.New("kev down")
	}

	res, err := env.svc.TechToCVE(ctx, TechRequest{
		Technologies:      []TechSpec{{Name: "nginx", Version: "1.18.1"}},
		IncludeRecentDays: 3,
	})
	require.NoError(t, err)
	require.Len(t, res.Candidates, 1)
	require.False(t, res.Stale)
	require.NotEmpty(t, res.Warnings)

	env.adapter.mu.Lock()
	defer env.adapter.mu.Unlock()
	require.Len(t, env.adapter.nvdQs, 2)
	require.Empty(t, env.adapter.nvdQs[0].PubStartDate)
	require.False(t, env.adapter.nvdQs[1].PubStartDate.IsZero())
	require.Equal(t, env.clock.Now().UTC(), env.adapter.nvdQs[1].PubEndDate.UTC())
}

// ---------------------------------------------------------------------------
// CVESearch tests
// ---------------------------------------------------------------------------

func TestServiceCVESearchFiltersMergeAndCPE(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	high := nginxRecord("CVE-2026-0001")
	medium := nginxRecord("CVE-2026-0002")
	medium.CVSSScore = 5.3
	medium.Severity = "MEDIUM"
	duplicate := nginxRecord("CVE-2026-0001")
	duplicate.References = []string{"https://example.com/extra-ref"}
	duplicate.CPEs = []string{"cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"}

	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		switch {
		case q.CPEName != "":
			return []CVERecord{high}, 1, nil
		case q.VirtualMatchString != "":
			return []CVERecord{high}, 1, nil
		case strings.Contains(strings.ToLower(q.Keyword), "cve-2026-1234"):
			rec := CVERecord{CVEID: "CVE-2026-1234", ID: "CVE-2026-1234", Description: "NVD record", CVSSScore: 8.0, Severity: "HIGH", Source: sourceNVD}
			return []CVERecord{rec}, 1, nil
		default:
			return []CVERecord{medium, high, duplicate}, 3, nil
		}
	}
	env.adapter.cveListFn = func(ctx context.Context, ids []string) ([]CVERecord, error) {
		return []CVERecord{{
			CVEID: "CVE-2026-1234", ID: "CVE-2026-1234", Source: sourceCVEList,
			References: []string{"https://cve.org/record/CVE-2026-1234"}, LicenseNote: licenseCVEList,
		}}, nil
	}

	// Partial CPE -> virtualMatchString.
	res, err := env.svc.CVESearch(ctx, SearchRequest{CPE: "cpe:2.3:a:nginx:nginx"})
	require.NoError(t, err)
	require.Len(t, res.CVEs, 1)
	env.adapter.mu.Lock()
	lastQ := env.adapter.nvdQs[len(env.adapter.nvdQs)-1]
	env.adapter.mu.Unlock()
	require.Equal(t, "cpe:2.3:a:nginx:nginx", lastQ.VirtualMatchString)
	require.Empty(t, lastQ.CPEName)

	// Full CPE with concrete version -> cpeName.
	_, err = env.svc.CVESearch(ctx, SearchRequest{CPE: "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"})
	require.NoError(t, err)
	env.adapter.mu.Lock()
	lastQ = env.adapter.nvdQs[len(env.adapter.nvdQs)-1]
	env.adapter.mu.Unlock()
	require.Equal(t, "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*", lastQ.CPEName)
	require.Empty(t, lastQ.VirtualMatchString)

	// Severity filter, dedupe/merge and ranking.
	filtered, err := env.svc.CVESearch(ctx, SearchRequest{Vendor: "nginx", Product: "http server", Query: "overflow", SeverityMin: "high"})
	require.NoError(t, err)
	require.Len(t, filtered.CVEs, 1)
	require.Equal(t, "CVE-2026-0001", filtered.CVEs[0].CVEID)
	require.Contains(t, filtered.CVEs[0].References, "https://example.com/extra-ref", "duplicate records are merged")
	require.NotContains(t, filtered.CVEs[0].References, "duplicate")
	require.NotEmpty(t, filtered.Citations)
	require.Contains(t, filtered.Sources, sourceNVD)
	env.adapter.mu.Lock()
	lastQ = env.adapter.nvdQs[len(env.adapter.nvdQs)-1]
	env.adapter.mu.Unlock()
	require.Contains(t, lastQ.Keyword, "nginx")
	require.Contains(t, lastQ.Keyword, "http server")
	require.Contains(t, lastQ.Keyword, "overflow")

	// Exact CVE query merges CVE List data and lists both sources.
	merged, err := env.svc.CVESearch(ctx, SearchRequest{Query: "CVE-2026-1234"})
	require.NoError(t, err)
	require.Len(t, merged.CVEs, 1)
	require.Equal(t, "NVD record", merged.CVEs[0].Description)
	require.Contains(t, merged.CVEs[0].References, "https://cve.org/record/CVE-2026-1234")
	require.Contains(t, merged.Sources, sourceNVD)
	require.Contains(t, merged.Sources, sourceCVEList)

	// Limit + validation errors.
	limited, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx", Limit: 1})
	require.NoError(t, err)
	require.Len(t, limited.CVEs, 1)
	require.Equal(t, 2, limited.Total)

	_, err = env.svc.CVESearch(ctx, SearchRequest{})
	require.Error(t, err)
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx", SeverityMin: "bogus"})
	require.Error(t, err)
	_, err = env.svc.CVESearch(ctx, SearchRequest{CPE: "not-a-cpe"})
	require.Error(t, err)
}

// ---------------------------------------------------------------------------
// CVEFresh tests
// ---------------------------------------------------------------------------

func TestServiceCVEFreshSinceDaysDefaultsAndClamp(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	env := newTestEnvAt(t, now)
	// Use an API key so the NVD quota is 50/30s; this test issues more than 5
	// distinct NVD window queries at a fixed clock.
	env.createProvider("ip-nvd", domain.IntelProviderNVD, "test-nvd-key", true)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		return nil, 0, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) { return nil, nil }

	// Default FreshSinceDays from settings (7).
	res, err := env.svc.CVEFresh(ctx, FreshRequest{})
	require.NoError(t, err)
	require.Equal(t, now.Add(-7*24*time.Hour).Format(time.RFC3339), res.Since)
	env.adapter.mu.Lock()
	qs := append([]NVDQuery{}, env.adapter.nvdQs...)
	env.adapter.mu.Unlock()
	require.Len(t, qs, 2)
	require.NotZero(t, qs[0].PubStartDate)
	require.True(t, qs[0].PubStartDate.Equal(now.Add(-7*24*time.Hour)))
	require.True(t, qs[0].PubEndDate.Equal(now))
	require.NotZero(t, qs[1].LastModStartDate)
	require.True(t, qs[1].LastModStartDate.Equal(now.Add(-7*24*time.Hour)))
	require.True(t, qs[1].LastModEndDate.Equal(now))

	// Settings FreshSinceDays=14 is used when SinceDays is 0.
	st, err := env.st.GetIntelSettings(ctx)
	require.NoError(t, err)
	st.FreshSinceDays = 14
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *st))
	res, err = env.svc.CVEFresh(ctx, FreshRequest{})
	require.NoError(t, err)
	require.Equal(t, now.Add(-14*24*time.Hour).Format(time.RFC3339), res.Since)

	// Clamp high and low.
	res, err = env.svc.CVEFresh(ctx, FreshRequest{SinceDays: 99})
	require.NoError(t, err)
	require.Equal(t, now.Add(-30*24*time.Hour).Format(time.RFC3339), res.Since)
	res, err = env.svc.CVEFresh(ctx, FreshRequest{SinceDays: -5})
	require.NoError(t, err)
	require.Equal(t, now.Add(-1*24*time.Hour).Format(time.RFC3339), res.Since)
}

func TestServiceCVEFreshObservedTechKEVAndDedupe(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	env := newTestEnvAt(t, now)

	makeNginx := func(id, desc string, score float64, sev string, versions []string) CVERecord {
		return CVERecord{
			CVEID: id, ID: id, Description: desc, CVSSScore: score, Severity: sev,
			Published: now.Add(-24 * time.Hour), Updated: now.Add(-2 * time.Hour),
			Source: sourceNVD, LicenseNote: licenseNVD,
			AffectedProducts: []AffectedProduct{{
				Vendor: "nginx", Product: "nginx", Versions: versions,
				CPEs: []string{"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"},
			}},
		}
	}
	rec1 := makeNginx("CVE-2026-0001", "Nginx buffer overflow", 9.8, "CRITICAL", []string{">=1.18.0 <1.18.2"})
	rec2 := CVERecord{
		CVEID: "CVE-2026-0002", ID: "CVE-2026-0002", Description: "Redis server issue",
		CVSSScore: 7.5, Severity: "HIGH", Published: now.Add(-12 * time.Hour),
		Source: sourceNVD,
		AffectedProducts: []AffectedProduct{{
			Vendor: "redis", Product: "redis", Versions: []string{">=6.0.0 <6.2.7"},
		}},
	}
	rec3 := makeNginx("CVE-2026-0003", "Nginx request smuggling", 7.5, "HIGH", []string{">=1.18.0 <1.20.0"})

	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		if !q.PubStartDate.IsZero() {
			return []CVERecord{rec1, rec2, rec3}, 3, nil
		}
		// Last-modified window repeats rec3 to exercise dedupe by cve_id.
		return []CVERecord{rec3}, 1, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return []KEVEntry{
			{CVEID: "CVE-2026-0003", Vendor: "nginx", Product: "nginx", DateAdded: "2026-12-15", Name: "Nginx flaw"},
			{CVEID: "CVE-2026-0004", Vendor: "other", Product: "otherapp", DateAdded: "2026-12-16", Name: "Other app flaw", Description: "Unrelated other app flaw"},
			{CVEID: "CVE-2026-0005", Vendor: "old", Product: "oldapp", DateAdded: "2020-01-01", Name: "Old flaw"},
		}, nil
	}

	// Observed tech matching keeps only tech matches with match reasons.
	res, err := env.svc.CVEFresh(ctx, FreshRequest{
		MatchObservedTech: true,
		ObservedTech:      []TechSpec{{Name: "nginx", Vendor: "nginx", Version: "1.18.1"}},
	})
	require.NoError(t, err)
	byID := map[string]FreshCandidate{}
	for _, c := range res.Candidates {
		byID[c.CVEID] = c
	}
	require.Contains(t, byID, "CVE-2026-0001")
	require.Equal(t, ConfidenceHigh, byID["CVE-2026-0001"].Confidence)
	require.Equal(t, []string{"nginx"}, byID["CVE-2026-0001"].MatchedTech)
	require.Contains(t, byID["CVE-2026-0001"].MatchReason, "version 1.18.1")
	require.Contains(t, byID, "CVE-2026-0003")
	require.NotNil(t, byID["CVE-2026-0003"].KEV)
	require.Contains(t, byID["CVE-2026-0003"].MatchReason, "CISA KEV added 2026-12-15")
	require.NotContains(t, byID, "CVE-2026-0002")
	require.NotContains(t, byID, "CVE-2026-0004")
	require.NotContains(t, byID, "CVE-2026-0005")

	// KEV-only: includes KEV additions plus NVD candidates listed in KEV,
	// deduped by cve_id.
	kevRes, err := env.svc.CVEFresh(ctx, FreshRequest{KEVOnly: true})
	require.NoError(t, err)
	kevByID := map[string]FreshCandidate{}
	for _, c := range kevRes.Candidates {
		kevByID[c.CVEID] = c
	}
	require.Len(t, kevRes.Candidates, 2)
	require.Contains(t, kevByID, "CVE-2026-0003")
	require.Contains(t, kevByID["CVE-2026-0003"].Sources, sourceNVD)
	require.Contains(t, kevByID["CVE-2026-0003"].Sources, sourceKEV)
	require.Contains(t, kevByID, "CVE-2026-0004")
	require.Equal(t, sourceKEV, kevByID["CVE-2026-0004"].CVE.Source)
	require.Contains(t, kevByID["CVE-2026-0004"].MatchReason, "CISA KEV added 2026-12-16")
	require.NotContains(t, kevByID, "CVE-2026-0001")
	require.NotContains(t, kevByID, "CVE-2026-0005")

	// Product + keyword filters and severity filter.
	prodRes, err := env.svc.CVEFresh(ctx, FreshRequest{Products: []string{"nginx"}, Keywords: []string{"buffer"}})
	require.NoError(t, err)
	require.Len(t, prodRes.Candidates, 1)
	require.Equal(t, "CVE-2026-0001", prodRes.Candidates[0].CVEID)
	require.Contains(t, prodRes.Candidates[0].MatchReason, `matched product "nginx"`)
	require.Contains(t, prodRes.Candidates[0].MatchReason, `matched keyword "buffer"`)

	sevRes, err := env.svc.CVEFresh(ctx, FreshRequest{SeverityMin: "critical"})
	require.NoError(t, err)
	require.Len(t, sevRes.Candidates, 1)
	require.Equal(t, "CVE-2026-0001", sevRes.Candidates[0].CVEID)

	// No explicit filters still provides a default reason.
	plain, err := env.svc.CVEFresh(ctx, FreshRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, plain.Candidates)
	for _, c := range plain.Candidates {
		if c.CVEID == "CVE-2026-0002" {
			require.Contains(t, c.MatchReason, "published or updated in last")
		}
	}

	// JSON-serializable output.
	raw, err := json.Marshal(res)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"since"`)
}

// ---------------------------------------------------------------------------
// CVEEnrich tests
// ---------------------------------------------------------------------------

func TestServiceCVEEnrichMergeAndBatch(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	rec1 := CVERecord{
		CVEID: "CVE-2026-0001", ID: "CVE-2026-0001", Description: "First issue",
		CVSSScore: 9.8, Severity: "CRITICAL", Source: sourceNVD,
		ExploitRefs: []string{"https://example.com/nvd-poc-1"},
	}
	rec2 := CVERecord{
		CVEID: "CVE-2026-0002", ID: "CVE-2026-0002", Description: "Second issue",
		CVSSScore: 6.1, Severity: "MEDIUM", Source: sourceNVD,
	}
	var nvdIDs []string
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		nvdIDs = append(nvdIDs, q.CVEID)
		switch q.CVEID {
		case "CVE-2026-0001":
			return []CVERecord{rec1}, 1, nil
		case "CVE-2026-0002":
			return []CVERecord{rec2}, 1, nil
		}
		return nil, 0, nil
	}
	var epssBatchIDs []string
	env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
		epssBatchIDs = append([]string{}, ids...)
		return []EPSSEntry{
			{CVEID: "CVE-2026-0001", EPSS: 0.91, Percentile: 0.99},
			{CVEID: "CVE-2026-0002", EPSS: 0.02, Percentile: 0.3},
		}, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return []KEVEntry{{CVEID: "CVE-2026-0001", Vendor: "acme", Product: "widget", DateAdded: "2026-12-10"}}, nil
	}
	env.adapter.exploitDBFn = func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) {
		if q.CVEID == "CVE-2026-0002" {
			return []ExploitRef{{ID: "50001", CVEID: "CVE-2026-0002", Title: "Second exploit", URL: "https://www.exploit-db.com/exploits/50001", Source: sourceExploitDB}}, nil
		}
		return nil, nil
	}

	res, err := env.svc.CVEEnrich(ctx, []string{"cve-2026-0001", "CVE-2026-0002", "CVE-2026-0001"})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Empty(t, res.Warnings)
	require.Len(t, res.Entries, 2)
	require.Equal(t, 0, env.adapter.count("GetNVDBatch"))
	require.Equal(t, 2, env.adapter.count("SearchNVD"), "one NVD request per CVE id")
	require.Equal(t, []string{"CVE-2026-0001", "CVE-2026-0002"}, nvdIDs)
	require.Equal(t, 1, env.adapter.count("FetchEPSSBatch"))
	require.Equal(t, []string{"CVE-2026-0001", "CVE-2026-0002"}, epssBatchIDs)

	e1 := res.Entries[0]
	require.Equal(t, "CVE-2026-0001", e1.CVEID)
	require.Equal(t, "First issue", e1.CVE.Description)
	require.NotNil(t, e1.EPSS)
	require.Equal(t, 0.91, e1.EPSS.EPSS)
	require.NotNil(t, e1.KEV)
	require.Len(t, e1.Exploits, 1)
	require.Equal(t, "https://example.com/nvd-poc-1", e1.Exploits[0].URL)
	require.Contains(t, e1.Sources, sourceNVD)
	require.Contains(t, e1.Sources, sourceEPSS)
	require.Contains(t, e1.Sources, sourceKEV)
	require.NotEmpty(t, e1.Citations)
	require.False(t, e1.Stale)

	e2 := res.Entries[1]
	require.Equal(t, "CVE-2026-0002", e2.CVEID)
	require.NotNil(t, e2.EPSS)
	require.Nil(t, e2.KEV)
	require.Len(t, e2.Exploits, 1)
	require.Equal(t, "Second exploit", e2.Exploits[0].Title)
	require.Contains(t, e2.Sources, sourceExploitDB)
	require.Contains(t, res.SourcesQueried, sourceExploitDB)
	require.Contains(t, res.SourcesQueried, sourceKEV)

	raw, err := json.Marshal(res)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"entries"`)
	require.Contains(t, string(raw), `"stale"`)
}

func TestServiceCVEEnrichValidationAndPartialFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("max ids and invalid ids", func(t *testing.T) {
		env := newTestEnv(t)
		many := make([]string, maxCVEEnrichIDs+1)
		for i := range many {
			many[i] = "CVE-2026-" + formNumber(1000+i)
		}
		_, err := env.svc.CVEEnrich(ctx, many)
		require.Error(t, err)
		_, err = env.svc.CVEEnrich(ctx, nil)
		require.Error(t, err)
		_, err = env.svc.CVEEnrich(ctx, []string{"not-a-cve"})
		require.Error(t, err)
	})

	t.Run("optional KEV and ExploitDB failures yield warnings and partial data", func(t *testing.T) {
		env := newTestEnv(t)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			require.Equal(t, "CVE-2026-0001", q.CVEID)
			return []CVERecord{{CVEID: "CVE-2026-0001", ID: "CVE-2026-0001", Description: "Issue", Source: sourceNVD}}, 1, nil
		}
		env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
			return []EPSSEntry{{CVEID: "CVE-2026-0001", EPSS: 0.5, Percentile: 0.8}}, nil
		}
		env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
			return nil, errors.New("kev service down")
		}
		env.adapter.exploitDBFn = func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) {
			return nil, errors.New("exploitdb service down")
		}
		res, err := env.svc.CVEEnrich(ctx, []string{"CVE-2026-0001"})
		require.NoError(t, err)
		require.False(t, res.Stale)
		require.Len(t, res.Entries, 1)
		require.NotNil(t, res.Entries[0].EPSS)
		require.Nil(t, res.Entries[0].KEV)
		require.NotEmpty(t, res.Warnings)
		joined := strings.Join(res.Warnings, " | ")
		require.Contains(t, joined, "kev unavailable")
		require.Contains(t, joined, "exploitdb for CVE-2026-0001 unavailable")
	})

	t.Run("required NVD and EPSS failures return errors", func(t *testing.T) {
		env := newTestEnv(t)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			return nil, 0, &HTTPError{StatusCode: 500}
		}
		_, err := env.svc.CVEEnrich(ctx, []string{"CVE-2026-0001"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "http 500")

		env2 := newTestEnv(t)
		env2.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			return []CVERecord{{CVEID: "CVE-2026-0001", ID: "CVE-2026-0001", Source: sourceNVD}}, 1, nil
		}
		env2.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
			return nil, &HTTPError{StatusCode: 503}
		}
		_, err = env2.svc.CVEEnrich(ctx, []string{"CVE-2026-0001"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "http 503")
	})

	t.Run("stale cached NVD batch marks result and entries stale", func(t *testing.T) {
		env := newTestEnv(t)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			return []CVERecord{{CVEID: "CVE-2026-0001", ID: "CVE-2026-0001", Description: "Issue", Source: sourceNVD}}, 1, nil
		}
		env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
			return []EPSSEntry{{CVEID: "CVE-2026-0001", EPSS: 0.4}}, nil
		}
		env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) { return nil, nil }
		env.adapter.exploitDBFn = func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) { return nil, nil }

		_, err := env.svc.CVEEnrich(ctx, []string{"CVE-2026-0001"})
		require.NoError(t, err)

		env.clock.Advance(2 * time.Hour)
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			return nil, 0, &HTTPError{StatusCode: 500}
		}
		res, err := env.svc.CVEEnrich(ctx, []string{"CVE-2026-0001"})
		require.NoError(t, err)
		require.True(t, res.Stale)
		require.True(t, res.Entries[0].Stale)
		require.Equal(t, "Issue", res.Entries[0].CVE.Description)
	})
}

func formNumber(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

// ---------------------------------------------------------------------------
// AdvisorySearch tests
// ---------------------------------------------------------------------------

func TestServiceAdvisorySearchMergeDedupe(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	osv1 := CVERecord{
		ID: "PYSEC-2026-1", CVEID: "CVE-2026-1000", Description: "OSV issue one",
		Severity: "HIGH", CVSSScore: 7.5, Source: sourceOSV, LicenseNote: licenseOSV,
		References: []string{"https://osv.dev/1"},
		AffectedProducts: []AffectedProduct{{
			Package: "lodash", Ecosystem: "npm", Versions: []string{">=4.0.0 <4.17.21"},
		}},
	}
	osv2 := CVERecord{
		ID: "PYSEC-2026-2", CVEID: "CVE-2026-1001", Description: "OSV issue two",
		Severity: "MEDIUM", Source: sourceOSV, LicenseNote: licenseOSV,
	}
	ghsa1 := CVERecord{
		ID: "GHSA-aaaa-bbbb-cccc", CVEID: "CVE-2026-1000", Description: "GHSA issue one",
		Severity: "HIGH", CVSSScore: 8.1, CVSSVersion: "3.1",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Source:     sourceGitHub, LicenseNote: licenseGitHub,
		References: []string{"https://github.com/advisories/GHSA-aaaa-bbbb-cccc"},
	}
	ghsa2 := CVERecord{
		ID: "GHSA-dddd-eeee-ffff", CVEID: "", Description: "GHSA-only advisory",
		Severity: "LOW", Source: sourceGitHub, LicenseNote: licenseGitHub,
	}

	env.adapter.osvFn = func(ctx context.Context, ecosystem, pkg, version string) ([]CVERecord, error) {
		return []CVERecord{osv1, osv2}, nil
	}
	env.adapter.ghsaFn = func(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
		return []CVERecord{ghsa1, ghsa2}, nil
	}

	res, err := env.svc.AdvisorySearch(ctx, AdvisoryRequest{
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
	})
	require.NoError(t, err)
	require.False(t, res.Stale)
	require.Equal(t, 3, res.Total)
	require.Len(t, res.Advisories, 3)
	require.Contains(t, res.Sources, sourceOSV)
	require.Contains(t, res.Sources, sourceGitHub)
	require.NotEmpty(t, res.Citations)

	env.adapter.mu.Lock()
	require.Len(t, env.adapter.osvCalls, 1)
	require.Equal(t, osvCall{Ecosystem: "npm", Package: "lodash", Version: "4.17.20"}, env.adapter.osvCalls[0])
	require.Len(t, env.adapter.ghsaQs, 1)
	require.Equal(t, "npm", env.adapter.ghsaQs[0].Ecosystem)
	require.Equal(t, "lodash", env.adapter.ghsaQs[0].Affects)
	env.adapter.mu.Unlock()

	byKey := map[string]CVERecord{}
	for _, a := range res.Advisories {
		byKey[cveRecordKey(a)] = a
	}
	require.Contains(t, byKey, "CVE-2026-1000")
	merged := byKey["CVE-2026-1000"]
	require.Equal(t, "PYSEC-2026-1", merged.ID)
	require.Equal(t, "OSV issue one", merged.Description)
	require.Contains(t, merged.Aliases, "GHSA-aaaa-bbbb-cccc")
	require.Contains(t, merged.References, "https://github.com/advisories/GHSA-aaaa-bbbb-cccc")
	require.Equal(t, 8.1, merged.CVSSScore, "higher CVSS from the merged advisory is kept")
	require.Equal(t, ghsa1.CVSSVector, merged.CVSSVector)
	require.Equal(t, "3.1", merged.CVSSVersion)
	require.Contains(t, byKey, "CVE-2026-1001")
	require.Contains(t, byKey, "GHSA-DDDD-EEEE-FFFF")

	raw, err := json.Marshal(res)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"advisories"`)
	require.Contains(t, string(raw), `"stale"`)

	// Limit truncates while Total stays full count.
	limited, err := env.svc.AdvisorySearch(ctx, AdvisoryRequest{
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", Limit: 1,
	})
	require.NoError(t, err)
	require.Len(t, limited.Advisories, 1)
	require.Equal(t, 3, limited.Total)
}

func TestServiceAdvisorySearchQueryOnlyAndValidation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	env.adapter.ghsaFn = func(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
		require.Equal(t, "CVE-2026-1001", q.CVEID)
		return []CVERecord{{ID: "GHSA-1111-2222-3333", CVEID: "CVE-2026-1001", Description: "Advisory", Source: sourceGitHub}}, nil
	}
	res, err := env.svc.AdvisorySearch(ctx, AdvisoryRequest{Query: "CVE-2026-1001"})
	require.NoError(t, err)
	require.Len(t, res.Advisories, 1)
	require.Equal(t, 0, env.adapter.count("QueryOSV"), "OSV is not queried without ecosystem+package")
	require.Equal(t, 1, env.adapter.count("SearchGHSA"))
	require.Contains(t, res.Sources, sourceGitHub)

	_, err = env.svc.AdvisorySearch(ctx, AdvisoryRequest{})
	require.Error(t, err)
	_, err = env.svc.AdvisorySearch(ctx, AdvisoryRequest{Version: "1.2.3"})
	require.Error(t, err)

	// Disabled applicable source returns a clear disabled error.
	env2 := newTestEnv(t)
	env2.setEnabledSources(`["github"]`)
	_, err = env2.svc.AdvisorySearch(ctx, AdvisoryRequest{Ecosystem: "npm", Package: "lodash"})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrSourceDisabled)
	require.Equal(t, 0, env2.adapter.count("QueryOSV"))
}

// ---------------------------------------------------------------------------
// Fix round 1 coverage
// ---------------------------------------------------------------------------

func freshFixtureRecord(id string) CVERecord {
	return CVERecord{
		CVEID: id, ID: id, Description: "fresh issue " + id,
		CVSSScore: 7.5, Severity: "HIGH", Published: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC),
		Source: sourceNVD, LicenseNote: licenseNVD,
	}
}

func TestServiceCVEFreshPaginationAndTruncationWarning(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("paginates NVD published window pages", func(t *testing.T) {
		env := newTestEnvAt(t, now)
		env.svc.nvdPageSize = 2
		env.svc.nvdMaxPages = 5
		all := []CVERecord{
			freshFixtureRecord("CVE-2026-0001"),
			freshFixtureRecord("CVE-2026-0002"),
			freshFixtureRecord("CVE-2026-0003"),
			freshFixtureRecord("CVE-2026-0004"),
			freshFixtureRecord("CVE-2026-0005"),
		}
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			require.Equal(t, 2, q.ResultsPerPage)
			if q.PubStartDate.IsZero() {
				return nil, 0, nil
			}
			start := q.StartIndex
			if start >= len(all) {
				return nil, len(all), nil
			}
			end := start + q.ResultsPerPage
			if end > len(all) {
				end = len(all)
			}
			return append([]CVERecord{}, all[start:end]...), len(all), nil
		}
		env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) { return nil, nil }

		res, err := env.svc.CVEFresh(ctx, FreshRequest{})
		require.NoError(t, err)
		require.Equal(t, 5, res.Total)
		require.Len(t, res.Candidates, 5)
		require.Empty(t, res.Warnings)

		env.adapter.mu.Lock()
		var starts []int
		for _, q := range env.adapter.nvdQs {
			if !q.PubStartDate.IsZero() {
				starts = append(starts, q.StartIndex)
			}
		}
		env.adapter.mu.Unlock()
		require.Equal(t, []int{0, 2, 4}, starts)
	})

	t.Run("caps pages and surfaces truncation warning", func(t *testing.T) {
		env := newTestEnvAt(t, now)
		env.svc.nvdPageSize = 2
		env.svc.nvdMaxPages = 2
		all := []CVERecord{
			freshFixtureRecord("CVE-2026-0011"),
			freshFixtureRecord("CVE-2026-0012"),
			freshFixtureRecord("CVE-2026-0013"),
			freshFixtureRecord("CVE-2026-0014"),
			freshFixtureRecord("CVE-2026-0015"),
		}
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			if q.PubStartDate.IsZero() {
				return nil, 0, nil
			}
			start := q.StartIndex
			end := start + q.ResultsPerPage
			if end > len(all) {
				end = len(all)
			}
			return append([]CVERecord{}, all[start:end]...), len(all), nil
		}
		env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) { return nil, nil }

		res, err := env.svc.CVEFresh(ctx, FreshRequest{})
		require.NoError(t, err)
		require.Len(t, res.Candidates, 4)
		joined := strings.Join(res.Warnings, " | ")
		require.Contains(t, joined, "nvd results truncated")
		require.Contains(t, joined, "4 of 5")
	})
}

func TestServiceCVESearchPaginationAndTruncationWarning(t *testing.T) {
	ctx := context.Background()

	t.Run("paginates keyword search", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.nvdPageSize = 2
		env.svc.nvdMaxPages = 4
		all := []CVERecord{
			nginxRecord("CVE-2026-0001"),
			nginxRecord("CVE-2026-0002"),
			nginxRecord("CVE-2026-0003"),
		}
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			start := q.StartIndex
			if start >= len(all) {
				return nil, len(all), nil
			}
			end := start + q.ResultsPerPage
			if end > len(all) {
				end = len(all)
			}
			return append([]CVERecord{}, all[start:end]...), len(all), nil
		}
		res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.NoError(t, err)
		require.Len(t, res.CVEs, 3)
		require.Equal(t, 3, res.Total)
		require.Empty(t, res.Warnings)
		env.adapter.mu.Lock()
		var starts []int
		for _, q := range env.adapter.nvdQs {
			starts = append(starts, q.StartIndex)
		}
		env.adapter.mu.Unlock()
		require.Equal(t, []int{0, 2}, starts)
	})

	t.Run("capped keyword search warns", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.nvdPageSize = 2
		env.svc.nvdMaxPages = 1
		env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
			return []CVERecord{nginxRecord("CVE-2026-0001"), nginxRecord("CVE-2026-0002")}, 3, nil
		}
		res, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.NoError(t, err)
		require.Len(t, res.CVEs, 2)
		joined := strings.Join(res.Warnings, " | ")
		require.Contains(t, joined, "nvd results truncated")
		require.Contains(t, joined, "2 of 3")
	})
}

func TestServiceCVEEnrichBatchQuotaAccounting(t *testing.T) {
	ctx := context.Background()

	makeIDs := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "CVE-2026-" + formNumber(1000+i)
		}
		return out
	}
	recordFn := func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		return []CVERecord{{CVEID: q.CVEID, ID: q.CVEID, Description: "record " + q.CVEID, Source: sourceNVD}}, 1, nil
	}

	t.Run("keyless 5 ids consume 5 quota units then next uncached id hits quota", func(t *testing.T) {
		env := newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
		env.adapter.nvdSearchFn = recordFn
		env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) { return nil, nil }
		env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) { return nil, nil }
		env.adapter.exploitDBFn = func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) { return nil, nil }

		ids5 := makeIDs(5)
		res, err := env.svc.CVEEnrich(ctx, ids5)
		require.NoError(t, err)
		require.Len(t, res.Entries, 5)
		require.Equal(t, 5, env.adapter.count("SearchNVD"))
		require.Equal(t, 0, env.adapter.count("GetNVDBatch"))
		ws := truncateWindow(env.clock.Now(), 30*time.Second)
		count, err := env.st.GetIntelQuota(ctx, sourceNVD, ws)
		require.NoError(t, err)
		require.Equal(t, 5, count)

		// Cached IDs do not consume quota; one new ID exceeds the 5/30s limit.
		ids6 := append(append([]string{}, ids5...), "CVE-2026-1099")
		_, err = env.svc.CVEEnrich(ctx, ids6)
		require.Error(t, err)
		var qe *QuotaError
		require.ErrorAs(t, err, &qe)
		require.Equal(t, 5, qe.Limit)
		require.Equal(t, 5, env.adapter.count("SearchNVD"), "adapter must not be called past quota")
		count, err = env.st.GetIntelQuota(ctx, sourceNVD, ws)
		require.NoError(t, err)
		require.Equal(t, 5, count, "rejected quota attempt must not increment the counter")
	})

	t.Run("keyed 100 ids hits the 50 request NVD quota", func(t *testing.T) {
		env := newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
		env.createProvider("ip-nvd", domain.IntelProviderNVD, "nvd-key-for-quota-test", true)
		env.adapter.nvdSearchFn = recordFn
		env.adapter.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) { return nil, nil }
		env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) { return nil, nil }
		env.adapter.exploitDBFn = func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) { return nil, nil }

		_, err := env.svc.CVEEnrich(ctx, makeIDs(100))
		require.Error(t, err)
		var qe *QuotaError
		require.ErrorAs(t, err, &qe)
		require.Equal(t, 50, qe.Limit)
		require.Equal(t, 50, env.adapter.count("SearchNVD"), "one quota unit/request per CVE id")
		ws := truncateWindow(env.clock.Now(), 30*time.Second)
		count, err := env.st.GetIntelQuota(ctx, sourceNVD, ws)
		require.NoError(t, err)
		require.Equal(t, 50, count)
	})
}

func TestServiceAdvisorySearchVersionFilter(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	ghsaRec := func(id, cve string, versions []string) CVERecord {
		rec := CVERecord{ID: id, CVEID: cve, Description: "advisory " + id, Source: sourceGitHub, LicenseNote: licenseGitHub}
		if versions != nil {
			rec.AffectedProducts = []AffectedProduct{{
				Package: "lodash", Ecosystem: "npm", Versions: versions,
			}}
		}
		return rec
	}
	env.adapter.osvFn = func(ctx context.Context, ecosystem, pkg, version string) ([]CVERecord, error) {
		return nil, nil
	}
	env.adapter.ghsaFn = func(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
		return []CVERecord{
			ghsaRec("GHSA-0001-0001-0001", "CVE-2026-2000", []string{">=4.0.0 <4.17.21"}),
			ghsaRec("GHSA-0002-0002-0002", "CVE-2026-2001", []string{"< 5.0.0"}),
			ghsaRec("GHSA-0003-0003-0003", "CVE-2026-2002", []string{">=5.0.0 <5.1.0"}),
			ghsaRec("GHSA-0004-0004-0004", "CVE-2026-2003", nil),
			ghsaRec("GHSA-0005-0005-0005", "CVE-2026-2004", []string{"not-a-range"}),
			ghsaRec("GHSA-0006-0006-0006", "CVE-2026-2005", []string{"4.17.20-4.17.21"}),
		}, nil
	}

	res, err := env.svc.AdvisorySearch(ctx, AdvisoryRequest{
		Ecosystem: "npm", Package: "lodash", Version: "4.17.20", Limit: 50,
	})
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, a := range res.Advisories {
		ids[cveRecordKey(a)] = true
	}
	require.True(t, ids["CVE-2026-2000"])
	require.True(t, ids["CVE-2026-2001"])
	require.True(t, ids["CVE-2026-2003"], "unversioned advisory kept with warning")
	require.True(t, ids["CVE-2026-2004"], "ambiguous range kept as candidate with warning")
	require.True(t, ids["CVE-2026-2005"])
	require.False(t, ids["CVE-2026-2002"], "GHSA advisory for non-matching version excluded")
	joined := strings.Join(res.Warnings, " | ")
	require.Contains(t, joined, "lacked affected version ranges")
	require.Contains(t, joined, "ambiguous version ranges")

	_, err = env.svc.AdvisorySearch(ctx, AdvisoryRequest{Ecosystem: "npm", Package: "lodash", Version: "not-a-version"})
	require.Error(t, err)
}

func TestServiceSingleFlightLeaderCancelKeepsFollower(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	loaderCtxCh := make(chan context.Context, 1)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, key string) ([]CVERecord, int, error) {
		select {
		case loaderCtxCh <- ctx:
		default:
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}
	joined := make(chan string, 1)
	env.svc.flightJoinHook = func(key string) { joined <- key }

	type outcome struct {
		res SearchResult
		err error
	}
	leaderCh := make(chan outcome, 1)
	leaderCtx, cancelLeader := context.WithCancel(ctx)
	defer cancelLeader()
	go func() {
		r, e := env.svc.CVESearch(leaderCtx, SearchRequest{Query: "nginx"})
		leaderCh <- outcome{r, e}
	}()
	<-entered
	loaderCtx := <-loaderCtxCh

	followerCh := make(chan outcome, 1)
	go func() {
		r, e := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		followerCh <- outcome{r, e}
	}()
	select {
	case <-joined:
	case <-time.After(2 * time.Second):
		t.Fatal("follower did not join in-flight load")
	}

	cancelLeader()
	select {
	case lo := <-leaderCh:
		require.Error(t, lo.err)
		require.ErrorIs(t, lo.err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("leader did not return promptly on cancellation")
	}
	require.NoError(t, loaderCtx.Err(), "loader context must not inherit leader cancellation")
	select {
	case fo := <-followerCh:
		t.Fatalf("follower returned before loader released: %+v", fo)
	default:
	}

	close(release)
	select {
	case fo := <-followerCh:
		require.NoError(t, fo.err)
		require.Len(t, fo.res.CVEs, 1)
		require.Equal(t, "CVE-2026-0001", fo.res.CVEs[0].CVEID)
	case <-time.After(2 * time.Second):
		t.Fatal("follower did not receive shared result")
	}
	require.Equal(t, 1, env.adapter.count("SearchNVD"))
}

func TestServiceCVEFreshKEVOnlyEntryObservedTechAndFutureBound(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	env := newTestEnvAt(t, now)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		return nil, 0, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return []KEVEntry{
			{
				CVEID: "CVE-2026-3001", Vendor: "acme", Product: "Widget Pro",
				DateAdded: "2026-12-16", Name: "Widget Pro flaw", Description: "Flaw in Widget Pro",
			},
			{
				CVEID: "CVE-2026-3002", Vendor: "acme", Product: "Widget Pro",
				DateAdded: "2026-12-25", Name: "Future dated KEV entry", Description: "Should be ignored as future",
			},
		}, nil
	}

	res, err := env.svc.CVEFresh(ctx, FreshRequest{
		MatchObservedTech: true,
		ObservedTech:      []TechSpec{{Name: "Widget Pro", Vendor: "acme"}},
	})
	require.NoError(t, err)
	require.Len(t, res.Candidates, 1)
	cand := res.Candidates[0]
	require.Equal(t, "CVE-2026-3001", cand.CVEID)
	require.Equal(t, ConfidenceMedium, cand.Confidence)
	require.Equal(t, []string{"Widget Pro"}, cand.MatchedTech)
	require.Contains(t, cand.MatchReason, "CISA KEV added 2026-12-16")
	require.Contains(t, cand.MatchReason, "product match")
	require.Equal(t, []string{sourceKEV}, cand.Sources)
	require.NotNil(t, cand.KEV)
	require.NotEmpty(t, cand.CVE.AffectedProducts)
	require.Equal(t, "acme", cand.CVE.AffectedProducts[0].Vendor)
	require.Equal(t, "Widget Pro", cand.CVE.AffectedProducts[0].Product)

	// With a version provided, KEV has no version range so the product match
	// remains a low-confidence candidate.
	withVersion, err := env.svc.CVEFresh(ctx, FreshRequest{
		MatchObservedTech: true,
		ObservedTech:      []TechSpec{{Name: "Widget Pro", Vendor: "acme", Version: "2.0.0"}},
	})
	require.NoError(t, err)
	require.Len(t, withVersion.Candidates, 1)
	require.Equal(t, "CVE-2026-3001", withVersion.Candidates[0].CVEID)
	require.Equal(t, ConfidenceMedium, withVersion.Candidates[0].Confidence)
	require.Contains(t, withVersion.Candidates[0].MatchReason, "no affected version range")
}

func TestServiceCVEFreshStaleFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	env := newTestEnvAt(t, now)
	st, err := env.st.GetIntelSettings(ctx)
	require.NoError(t, err)
	st.CacheTTLSec = 10
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *st))

	rec := freshFixtureRecord("CVE-2026-0100")
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		if !q.PubStartDate.IsZero() {
			return []CVERecord{rec}, 1, nil
		}
		return nil, 0, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return []KEVEntry{{CVEID: "CVE-2026-0100", Vendor: "nginx", Product: "nginx", DateAdded: "2026-12-17"}}, nil
	}
	first, err := env.svc.CVEFresh(ctx, FreshRequest{})
	require.NoError(t, err)
	require.False(t, first.Stale)
	require.Len(t, first.Candidates, 1)

	// Expire caches while staying in the same rounded NVD window hour.
	env.clock.Advance(30 * time.Second)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		return nil, 0, &HTTPError{StatusCode: 500}
	}
	env.adapter.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return nil, &HTTPError{StatusCode: 503}
	}
	second, err := env.svc.CVEFresh(ctx, FreshRequest{})
	require.NoError(t, err)
	require.True(t, second.Stale)
	require.Len(t, second.Candidates, 1)
	require.Equal(t, "CVE-2026-0100", second.Candidates[0].CVEID)
}

func TestServiceAdvisorySearchGitHubTokenRedacted(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	const token = "ghp_secretToken1234567890"
	env.createProvider("ip-github", domain.IntelProviderGitHub, token, true)
	var gotToken string
	env.adapter.ghsaFn = func(ctx context.Context, q GHSAQuery, tok string) ([]CVERecord, error) {
		gotToken = tok
		return nil, errors.New("github auth rejected token " + tok + " (Authorization: Bearer " + tok + ")")
	}
	_, err := env.svc.AdvisorySearch(ctx, AdvisoryRequest{Query: "CVE-2026-1001"})
	require.Error(t, err)
	require.Equal(t, token, gotToken)
	require.NotContains(t, err.Error(), token)
	require.Contains(t, err.Error(), "[REDACTED]")
}

func TestServiceRejectedQuotaDoesNotIncrementCounter(t *testing.T) {
	ctx := context.Background()
	env := newTestEnvAt(t, time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC))
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		t.Fatal("adapter must not be called when quota is exhausted")
		return nil, 0, nil
	}
	ws := truncateWindow(env.clock.Now(), 30*time.Second)
	for i := 0; i < 5; i++ {
		_, err := env.st.IncrementIntelQuota(ctx, sourceNVD, ws)
		require.NoError(t, err)
	}
	for i := 0; i < 3; i++ {
		_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
		require.Error(t, err)
	}
	count, err := env.st.GetIntelQuota(ctx, sourceNVD, ws)
	require.NoError(t, err)
	require.Equal(t, 5, count)
}

func TestServiceDuplicateProviderRowsUseFirstRowConsistently(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	env.svc.Providers = nil
	env.svc.Client = localTestClient()

	seal := func(key string) []byte {
		b, err := env.sealer.Seal([]byte(key))
		require.NoError(t, err)
		return b
	}
	now := env.clock.Now()
	require.NoError(t, env.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "a-first", Kind: domain.IntelProviderNVD, BaseURL: "https://first.example/rest/json/cves/2.0",
		APIKeyEncrypted: seal("key-first"), Enabled: true, ConfigJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, env.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "b-second", Kind: domain.IntelProviderNVD, BaseURL: "https://second.example/rest/json/cves/2.0",
		APIKeyEncrypted: seal("key-second"), Enabled: false, ConfigJSON: "{}", CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
	}))
	ps, err := env.svc.prepareSource(ctx, sourceNVD)
	require.NoError(t, err)
	require.Equal(t, "a-first", ps.provider.ID)
	key, err := ps.apiKey(env.sealer)
	require.NoError(t, err)
	require.Equal(t, "key-first", key)
	src, ok := ps.adapter.(*Sources)
	require.True(t, ok)
	require.Equal(t, "https://first.example/rest/json/cves/2.0", src.NVDBaseURL)

	// If the first row is disabled, the duplicate enabled row is not used.
	env2 := newTestEnv(t)
	env2.svc.Providers = nil
	env2.svc.Client = localTestClient()
	now2 := env2.clock.Now()
	sealed, err := env2.sealer.Seal([]byte("key-first"))
	require.NoError(t, err)
	require.NoError(t, env2.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "a-first", Kind: domain.IntelProviderNVD, APIKeyEncrypted: sealed, Enabled: false,
		ConfigJSON: "{}", CreatedAt: now2, UpdatedAt: now2,
	}))
	require.NoError(t, env2.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "b-second", Kind: domain.IntelProviderNVD, APIKeyEncrypted: sealed, Enabled: true,
		ConfigJSON: "{}", CreatedAt: now2.Add(time.Second), UpdatedAt: now2.Add(time.Second),
	}))
	_, err = env2.svc.prepareSource(ctx, sourceNVD)
	require.ErrorIs(t, err, ErrSourceDisabled)
}

func TestServiceCacheKeyKeywordCaseNormalized(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	env.adapter.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		return []CVERecord{nginxRecord("CVE-2026-0001")}, 1, nil
	}
	_, err := env.svc.CVESearch(ctx, SearchRequest{Query: "NGINX"})
	require.NoError(t, err)
	_, err = env.svc.CVESearch(ctx, SearchRequest{Query: "nginx"})
	require.NoError(t, err)
	require.Equal(t, 1, env.adapter.count("SearchNVD"), "keyword case differences share cache entry")
}

func TestIntelCacheHitFlags(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	loaderCalls := 0
	loader := func(context.Context) (map[string]string, error) {
		loaderCalls++
		return map[string]string{"value": "fresh"}, nil
	}
	// First call misses the cache and runs the loader.
	v, stale, cached, err := cachedJSONWithFlags(env.svc, ctx, "osint:crtsh", "key-1", time.Hour, loader)
	require.NoError(t, err)
	require.Equal(t, "fresh", v["value"])
	require.False(t, stale)
	require.False(t, cached)
	require.Equal(t, 1, loaderCalls)

	// Second call is a fresh cache hit with no loader invocation.
	v, stale, cached, err = cachedJSONWithFlags(env.svc, ctx, "osint:crtsh", "key-1", time.Hour, loader)
	require.NoError(t, err)
	require.Equal(t, "fresh", v["value"])
	require.False(t, stale)
	require.True(t, cached)
	require.Equal(t, 1, loaderCalls)

	// Existing cachedJSON callers keep the same (value, stale, error) shape.
	env.clock.Advance(2 * time.Hour)
	_, stale, err = cachedJSON(env.svc, ctx, "osint:crtsh", "key-1", time.Hour, func(context.Context) (map[string]string, error) {
		return nil, errors.New("upstream down")
	})
	require.NoError(t, err)
	require.True(t, stale)
}
