package intel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type osintRequestCapture struct {
	mu       sync.Mutex
	requests []*http.Request
	queries  []url.Values
	paths    []string
	headers  []http.Header
}

func (c *osintRequestCapture) record(r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, r.Clone(context.Background()))
	c.queries = append(c.queries, r.URL.Query())
	c.paths = append(c.paths, r.URL.Path)
	c.headers = append(c.headers, r.Header.Clone())
}

func (c *osintRequestCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

func createOSINTProvider(t *testing.T, env *testEnv, id string, kind domain.IntelProviderKind, baseURL, key string, enabled bool) {
	t.Helper()
	var sealed []byte
	if key != "" {
		var err error
		sealed, err = env.sealer.Seal([]byte(key))
		require.NoError(t, err)
	}
	now := env.clock.Now()
	require.NoError(t, env.st.CreateIntelProvider(context.Background(), domain.IntelProvider{
		ID: id, Kind: kind, BaseURL: baseURL, APIKeyEncrypted: sealed, Enabled: enabled,
		ConfigJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
}

func osintFixtures() map[domain.IntelProviderKind]string {
	return map[domain.IntelProviderKind]string{
		domain.IntelProviderCRTSh: `[
			{"name_value":"api.example.com\n*.example.com","common_name":"example.com"},
			{"name_value":"www.example.com","common_name":"www.example.com"}
		]`,
		domain.IntelProviderURLScan: `{"total":2,"results":[
			{"page":{"domain":"app.example.com","url":"https://app.example.com/"},"task":{"url":"https://urlscan.io/result/1","time":"2026-01-01T00:00:00Z"}},
			{"page":{"domain":"www.example.com","url":""},"task":{"url":"https://www.example.com/","time":"2026-01-02T00:00:00Z"}}
		]}`,
		domain.IntelProviderShodan: `{"total":2,"matches":[
			{"ip_str":"203.0.113.10","hostnames":["api.example.com"],"port":443,"product":"nginx","timestamp":"2026-01-01T00:00:00Z"},
			{"ip_str":"203.0.113.11","hostnames":[],"port":8080,"product":"Apache","timestamp":"2026-01-02T00:00:00Z"}
		]}`,
		domain.IntelProviderCensys: `{"result":{"total":2,"hits":[
			{"ip":"203.0.113.10","name":"api.example.com","services":[{"port":443,"service_name":"HTTPS"},{"port":80,"service_name":"HTTP"}]},
			{"ip":"203.0.113.11","name":"","services":[]}
		]}}`,
		domain.IntelProviderSecurityTrails: `{"subdomains":["api","www",""]}`,
	}
}

func osintProviderKey(kind domain.IntelProviderKind) string {
	switch kind {
	case domain.IntelProviderShodan:
		return "shodan-secret-key-123"
	case domain.IntelProviderCensys:
		return "censys-id:censys-secret-value"
	case domain.IntelProviderSecurityTrails:
		return "st-secret-key-456"
	case domain.IntelProviderURLScan:
		return "urlscan-optional-key-789"
	}
	return ""
}

func TestOSINTLookupFixturesCacheQuotaStale(t *testing.T) {
	fixtures := osintFixtures()
	for _, kind := range []domain.IntelProviderKind{
		domain.IntelProviderCRTSh, domain.IntelProviderURLScan, domain.IntelProviderShodan,
		domain.IntelProviderCensys, domain.IntelProviderSecurityTrails,
	} {
		t.Run(string(kind), func(t *testing.T) {
			env := newTestEnv(t)
			env.svc.Client = localTestClient()
			key := osintProviderKey(kind)
			var cap osintRequestCapture
			var fail atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cap.record(r)
				if fail.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"upstream failure"}`))
					return
				}
				_, _ = w.Write([]byte(fixtures[kind]))
			}))
			defer srv.Close()
			createOSINTProvider(t, env, "prov-"+string(kind), kind, srv.URL, key, true)

			// First call: fresh loader run.
			res, err := env.svc.OSINTLookup(context.Background(), OSINTRequest{Provider: string(kind), Domain: "example.com", Limit: 10})
			require.NoError(t, err)
			require.Equal(t, string(kind), res.Provider)
			require.Equal(t, "example.com", res.Domain)
			require.False(t, res.Cached)
			require.False(t, res.Stale)
			require.Equal(t, "osint:"+string(kind), res.Citation.Source)
			require.Equal(t, srv.URL, res.Citation.URL)
			require.Equal(t, "example.com", res.Citation.RefID)
			require.NotEmpty(t, res.Citation.LicenseNote)
			require.Equal(t, 1, cap.count())
			require.NotEmpty(t, res.Records)
			require.False(t, res.QueriedAt.IsZero())

			// Endpoint/header verification per provider.
			q := cap.queries[0]
			hdr := cap.headers[0]
			switch kind {
			case domain.IntelProviderCRTSh:
				require.Equal(t, "/", cap.paths[0])
				require.Equal(t, "%.example.com", q.Get("q"))
				require.Equal(t, "json", q.Get("output"))
				require.Len(t, res.Records, 4)
				hosts := []string{}
				for _, r := range res.Records {
					hosts = append(hosts, r.Host)
				}
				require.Equal(t, []string{"*.example.com", "api.example.com", "example.com", "www.example.com"}, hosts)
			case domain.IntelProviderURLScan:
				require.Equal(t, "/api/v1/search/", cap.paths[0])
				require.Equal(t, "domain:example.com", q.Get("q"))
				require.Equal(t, "10", q.Get("size"))
				require.Equal(t, key, hdr.Get("api-key"))
				require.Len(t, res.Records, 2)
				require.Equal(t, "https://www.example.com/", res.Records[1].URL)
				require.Equal(t, "2026-01-02T00:00:00Z", res.Records[1].LastSeen)
			case domain.IntelProviderShodan:
				require.Equal(t, "/shodan/host/search", cap.paths[0])
				require.Equal(t, "hostname:example.com", q.Get("query"))
				require.Equal(t, key, q.Get("key"))
				require.Len(t, res.Records, 2)
				require.Equal(t, "203.0.113.10", res.Records[0].IP)
				require.Equal(t, 443, res.Records[0].Port)
				require.Equal(t, "nginx", res.Records[0].Product)
				// Second match has no hostnames -> falls back to the queried domain.
				require.Equal(t, "example.com", res.Records[1].Host)
				require.Equal(t, "Apache", res.Records[1].Product)
			case domain.IntelProviderCensys:
				require.Equal(t, "/api/v2/hosts/search", cap.paths[0])
				require.Equal(t, "example.com", q.Get("q"))
				require.Equal(t, "10", q.Get("per_page"))
				require.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte(key)), hdr.Get("Authorization"))
				require.Len(t, res.Records, 3)
				require.Equal(t, 80, res.Records[0].Port)
				require.Equal(t, "HTTP", res.Records[0].Product)
				require.Equal(t, "example.com", res.Records[2].Host)
				require.Equal(t, "203.0.113.11", res.Records[2].IP)
			case domain.IntelProviderSecurityTrails:
				require.Equal(t, "/v1/domain/example.com/subdomains", cap.paths[0])
				require.Equal(t, "false", q.Get("children_only"))
				require.Equal(t, key, hdr.Get("APIKEY"))
				require.Len(t, res.Records, 2)
				require.Equal(t, "api.example.com", res.Records[0].Host)
				require.Equal(t, "www.example.com", res.Records[1].Host)
			}

			// Second call: cache hit (no new upstream request).
			second, err := env.svc.OSINTLookup(context.Background(), OSINTRequest{Provider: string(kind), Domain: "example.com", Limit: 10})
			require.NoError(t, err)
			require.True(t, second.Cached)
			require.False(t, second.Stale)
			require.Equal(t, 1, cap.count())
			require.Equal(t, res.Records, second.Records)

			// Stale-on-error: advance past TTL, upstream fails -> stale cache.
			env.clock.Advance(2 * time.Hour)
			fail.Store(true)
			stale, err := env.svc.OSINTLookup(context.Background(), OSINTRequest{Provider: string(kind), Domain: "example.com", Limit: 10})
			require.NoError(t, err)
			require.True(t, stale.Cached)
			require.True(t, stale.Stale)
			require.Equal(t, res.Records, stale.Records)
			require.Equal(t, 2, cap.count())
		})
	}
}

func TestOSINTLookupQuotaExhaustion(t *testing.T) {
	env := newTestEnv(t)
	env.svc.Client = localTestClient()
	ctx := context.Background()
	st, err := env.st.GetIntelSettings(ctx)
	require.NoError(t, err)
	st.DefaultQuotaPerMinute = 1
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *st))
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		_, _ = w.Write([]byte(`[{"name_value":"a.example.com"}]`))
	}))
	defer srv.Close()
	createOSINTProvider(t, env, "prov-crtsh", domain.IntelProviderCRTSh, srv.URL, "", true)

	_, err = env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "example.com"})
	require.NoError(t, err)
	require.Equal(t, int32(1), count.Load())
	// A different domain in the same quota window is a cache miss and hits the
	// per-minute quota limit.
	_, err = env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "other.example.com"})
	require.Error(t, err)
	var qe *QuotaError
	require.True(t, errors.As(err, &qe), "expected quota error, got %v", err)
	require.Equal(t, int32(1), count.Load())
}

func TestOSINTLookupFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("missing provider row", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.Client = localTestClient()
		_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "example.com"})
		require.ErrorIs(t, err, ErrSourceDisabled)
	})
	t.Run("disabled provider row", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.Client = localTestClient()
		createOSINTProvider(t, env, "prov-crtsh", domain.IntelProviderCRTSh, "https://crt.sh", "", false)
		_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "example.com"})
		require.ErrorIs(t, err, ErrSourceDisabled)
	})
	t.Run("missing required keys make no request", func(t *testing.T) {
		for _, kind := range []domain.IntelProviderKind{domain.IntelProviderShodan, domain.IntelProviderCensys, domain.IntelProviderSecurityTrails} {
			env := newTestEnv(t)
			env.svc.Client = localTestClient()
			var count atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count.Add(1)
				_, _ = w.Write([]byte(`{}`))
			}))
			createOSINTProvider(t, env, "prov-"+string(kind), kind, srv.URL, "", true)
			_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: string(kind), Domain: "example.com"})
			require.Error(t, err, string(kind))
			require.Contains(t, err.Error(), "requires an API key", string(kind))
			require.Equal(t, int32(0), count.Load())
			srv.Close()
		}
	})
	t.Run("malformed censys key sanitized", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.Client = localTestClient()
		secret := "malformed-censys-secret-without-colon"
		var count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()
		createOSINTProvider(t, env, "prov-censys", domain.IntelProviderCensys, srv.URL, secret, true)
		_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "censys", Domain: "example.com"})
		require.Error(t, err)
		require.NotContains(t, err.Error(), secret)
		require.Contains(t, err.Error(), "api_id:api_secret")
		require.Equal(t, int32(0), count.Load())
	})
	t.Run("invalid domains rejected before request", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.Client = localTestClient()
		var count atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			_, _ = w.Write([]byte(`[]`))
		}))
		defer srv.Close()
		createOSINTProvider(t, env, "prov-crtsh", domain.IntelProviderCRTSh, srv.URL, "", true)
		for _, raw := range []string{
			"", "127.0.0.1", "https://example.com", "example.com/path",
			"user@example.com", "example.com\x00", " example.com", "example.com ",
			"localhost", "*.example.com", "sk-live-abc.example.com", "singlelabel",
			"example.com.", "exa mple.com",
		} {
			_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: raw})
			require.Error(t, err, "domain %q must be rejected", raw)
		}
		require.Equal(t, int32(0), count.Load())
		// Valid domain normalize to lowercase.
		_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "Example.COM"})
		require.NoError(t, err)
		require.Equal(t, int32(1), count.Load())
	})
	t.Run("unsupported provider", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.Client = localTestClient()
		_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "nvd", Domain: "example.com"})
		require.Error(t, err)
	})
	t.Run("oversize, invalid JSON and SSRF redirect blocked", func(t *testing.T) {
		cases := []struct {
			name    string
			handler http.HandlerFunc
		}{
			{"oversize", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`[{"name_value":"` + strings.Repeat("a", 2<<20+100) + `"}]`))
			}},
			{"invalid json", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`not-json`))
			}},
			{"ssrf redirect", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newTestEnv(t)
				env.svc.Client = localTestClient()
				srv := httptest.NewServer(tc.handler)
				defer srv.Close()
				createOSINTProvider(t, env, "prov-crtsh", domain.IntelProviderCRTSh, srv.URL, "", true)
				_, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "example.com"})
				require.Error(t, err)
				if tc.name == "ssrf redirect" {
					require.Contains(t, err.Error(), "not in allowlist")
				}
			})
		}
	})
	t.Run("CVE enabled_sources_json has no effect on OSINT", func(t *testing.T) {
		env := newTestEnv(t)
		env.svc.Client = localTestClient()
		env.setEnabledSources(`["nvd"]`)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`[{"name_value":"api.example.com"}]`))
		}))
		defer srv.Close()
		createOSINTProvider(t, env, "prov-crtsh", domain.IntelProviderCRTSh, srv.URL, "", true)
		res, err := env.svc.OSINTLookup(ctx, OSINTRequest{Provider: "crtsh", Domain: "example.com"})
		require.NoError(t, err)
		require.Len(t, res.Records, 1)
	})
}

func TestOSINTKeyRedaction(t *testing.T) {
	ctx := context.Background()
	dbPath := t.TempDir() + "/osint-redact.db"
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer := newTestSealer(t)
	clock := &fakeClock{t: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}
	svc := NewService(st, sealer, localTestClient(), clock.Now)
	env := &testEnv{t: t, st: st, sealer: sealer, clock: clock, svc: svc}

	const sentinel = "sk-sentinel-shodan-key-987654"
	var sawKey atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") == sentinel {
			sawKey.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
		// Deliberately echo the key and an Authorization-like value in the body
		// to prove error sanitization scrubs it.
		_, _ = w.Write([]byte(`{"error":"invalid api key ` + sentinel + `"}`))
	}))
	defer srv.Close()
	createOSINTProvider(t, env, "prov-shodan", domain.IntelProviderShodan, srv.URL, sentinel, true)

	_, err = svc.OSINTLookup(ctx, OSINTRequest{Provider: "shodan", Domain: "example.com"})
	require.Error(t, err)
	require.Equal(t, int32(1), sawKey.Load())
	require.NotContains(t, err.Error(), sentinel)
	require.NotContains(t, err.Error(), url.QueryEscape(sentinel))
	require.Contains(t, err.Error(), "HTTP 401")

	// Provider row ciphertext and DB bytes never contain the plaintext key.
	stored, err := st.GetIntelProvider(ctx, "prov-shodan")
	require.NoError(t, err)
	require.NotContains(t, string(stored.APIKeyEncrypted), sentinel)
	rawDB, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	require.NotContains(t, string(rawDB), sentinel)

	// Cache payload/cache keys never contain the key (successful path).
	env2 := newTestEnv(t)
	env2.svc.Client = localTestClient()
	stSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"subdomains":["api","www"]}`))
	}))
	defer stSrv.Close()
	createOSINTProvider(t, env2, "prov-st", domain.IntelProviderSecurityTrails, stSrv.URL, sentinel, true)
	res, err := env2.svc.OSINTLookup(ctx, OSINTRequest{Provider: "securitytrails", Domain: "example.com"})
	require.NoError(t, err)
	payload, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(payload), sentinel)
	rows, err := env2.st.DB().QueryContext(ctx, `SELECT payload_json, cache_key FROM intel_cache WHERE source = ?`, "osint:securitytrails")
	require.NoError(t, err)
	defer rows.Close()
	cacheRows := 0
	for rows.Next() {
		var payloadJSON, cacheKey string
		require.NoError(t, rows.Scan(&payloadJSON, &cacheKey))
		cacheRows++
		require.NotContains(t, payloadJSON, sentinel)
		require.NotContains(t, cacheKey, sentinel)
	}
	require.Greater(t, cacheRows, 0)
}

func newTestSealer(t *testing.T) *secrets.Sealer {
	t.Helper()
	s, err := secrets.New([]byte("01234567890123456789012345678901"))
	require.NoError(t, err)
	return s
}

func TestOSINTProviderKindsAndProbe(t *testing.T) {
	fixtures := osintFixtures()
	ctx := context.Background()
	for _, kind := range []domain.IntelProviderKind{
		domain.IntelProviderCRTSh, domain.IntelProviderURLScan, domain.IntelProviderShodan,
		domain.IntelProviderCensys, domain.IntelProviderSecurityTrails,
	} {
		t.Run(string(kind), func(t *testing.T) {
			var cap osintRequestCapture
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cap.record(r)
				_, _ = w.Write([]byte(fixtures[kind]))
			}))
			defer srv.Close()
			p := domain.IntelProvider{ID: "p", Kind: kind, BaseURL: srv.URL, Enabled: true}
			key := osintProviderKey(kind)
			err := ProbeProvider(ctx, localTestClient(), p, key)
			require.NoError(t, err)
			require.Equal(t, 1, cap.count(), "probe must use the validated BaseURL override")
			q := cap.queries[0]
			switch kind {
			case domain.IntelProviderCRTSh:
				require.Equal(t, "%.example.com", q.Get("q"))
			case domain.IntelProviderURLScan:
				require.Equal(t, "domain:example.com", q.Get("q"))
				require.Equal(t, "1", q.Get("size"))
				require.Equal(t, key, cap.headers[0].Get("api-key"))
			case domain.IntelProviderShodan:
				require.Equal(t, "hostname:example.com", q.Get("query"))
				require.Equal(t, key, q.Get("key"))
			case domain.IntelProviderCensys:
				require.Equal(t, "example.com", q.Get("q"))
				require.Equal(t, "1", q.Get("per_page"))
				require.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte(key)), cap.headers[0].Get("Authorization"))
			case domain.IntelProviderSecurityTrails:
				require.Equal(t, "/v1/domain/example.com/subdomains", cap.paths[0])
				require.Equal(t, key, cap.headers[0].Get("APIKEY"))
			}
		})
	}
	// Censys malformed key probe is rejected sanitized without echoing the key.
	badKey := "malformed-censys-key-no-colon-999"
	err := ProbeProvider(ctx, localTestClient(), domain.IntelProvider{Kind: domain.IntelProviderCensys}, badKey)
	require.Error(t, err)
	require.NotContains(t, err.Error(), badKey)
	require.Contains(t, err.Error(), "api_id:api_secret")
	// Probe errors are sanitized (HTTP status only).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("rate limit secret-body-should-not-leak"))
	}))
	defer srv.Close()
	err = ProbeProvider(ctx, localTestClient(), domain.IntelProvider{Kind: domain.IntelProviderCRTSh, BaseURL: srv.URL}, "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "HTTP 429")
	require.NotContains(t, err.Error(), "secret-body-should-not-leak")
}

func TestOSINTNoMigrationRequired(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/osint-schema.db")
	require.NoError(t, err)
	defer st.Close()
	rows, err := st.DB().QueryContext(ctx, `PRAGMA table_info(intel_providers)`)
	require.NoError(t, err)
	defer rows.Close()
	cols := map[string]string{}
	for rows.Next() {
		var (
			cid, notNull, pk int
			name, ctype      string
			dflt             any
		)
		require.NoError(t, rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk))
		cols[name] = ctype
	}
	for _, want := range []string{"kind", "base_url", "api_key_encrypted", "enabled", "config_json"} {
		require.Contains(t, cols, want)
	}
	require.True(t, strings.Contains(strings.ToUpper(cols["kind"]), "TEXT"))
	// Existing cache/quota tables are reused; no OSINT-specific table exists.
	for _, table := range []string{"intel_cache", "intel_quota"} {
		var n int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n))
		require.Equal(t, 1, n, "expected table %s", table)
	}
	var osintTables int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE '%osint%'`).Scan(&osintTables))
	require.Equal(t, 0, osintTables)
	// Kind column accepts each OSINT kind value (free-form TEXT).
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, kind := range []domain.IntelProviderKind{
		domain.IntelProviderCRTSh, domain.IntelProviderURLScan, domain.IntelProviderShodan,
		domain.IntelProviderCensys, domain.IntelProviderSecurityTrails,
	} {
		require.NoError(t, st.CreateIntelProvider(ctx, domain.IntelProvider{
			ID: "id-" + string(kind), Kind: kind, BaseURL: "https://example.com", Enabled: true,
			ConfigJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
	}
}
