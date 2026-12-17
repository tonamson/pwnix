package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExportedDiscoveryHelpers(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	ad := env.adapter
	now := env.clock.Now().UTC()

	ad.nvdSearchFn = func(ctx context.Context, q NVDQuery, apiKey string) ([]CVERecord, int, error) {
		return []CVERecord{{CVEID: "CVE-2026-1111", ID: "CVE-2026-1111", Source: sourceNVD}}, 1, nil
	}
	ad.kevFn = func(ctx context.Context) ([]KEVEntry, error) {
		return []KEVEntry{{CVEID: "CVE-2026-1111", Vendor: "Acme", Product: "Thing"}}, nil
	}
	ad.epssFn = func(ctx context.Context, ids []string) ([]EPSSEntry, error) {
		return []EPSSEntry{{CVEID: "CVE-2026-1111", EPSS: 0.5}}, nil
	}
	ad.ghsaFn = func(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
		return []CVERecord{{CVEID: "CVE-2026-1111", ID: "GHSA-aaaa-bbbb-cccc"}}, nil
	}
	ad.osvFn = func(ctx context.Context, ecosystem, pkg, version string) ([]CVERecord, error) {
		return []CVERecord{{CVEID: "CVE-2026-1111", ID: "OSV-1"}}, nil
	}
	ad.cveListFn = func(ctx context.Context, ids []string) ([]CVERecord, error) {
		return []CVERecord{{CVEID: ids[0], ID: ids[0]}}, nil
	}
	ad.exploitDBFn = func(ctx context.Context, q ExploitDBQuery) ([]ExploitRef, error) {
		return []ExploitRef{{ID: "1", URL: "https://www.exploit-db.com/exploits/1", Source: sourceExploitDB}}, nil
	}

	win, err := env.svc.NVDWindow(ctx, NVDQuery{PubStartDate: now.Add(-24 * time.Hour), PubEndDate: now})
	require.NoError(t, err)
	require.Len(t, win.Records, 1)
	require.False(t, win.Stale)

	kev, stale, err := env.svc.KEVCatalog(ctx)
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, kev, 1)

	epss, stale, err := env.svc.EPSSBatch(ctx, []string{"CVE-2026-1111"})
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, epss, 1)

	ghsa, stale, err := env.svc.GHSAAdvisories(ctx, GHSAQuery{PerPage: 10, UpdatedSince: now.Add(-time.Hour)})
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, ghsa, 1)

	osv, stale, err := env.svc.QueryOSV(ctx, "npm", "pkg", "1.0.0")
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, osv, 1)

	cves, stale, err := env.svc.FetchCVEs(ctx, []string{"CVE-2026-1111"})
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, cves, 1)

	refs, stale, err := env.svc.ExploitDBSearch(ctx, ExploitDBQuery{CVEID: "CVE-2026-1111"})
	require.NoError(t, err)
	require.False(t, stale)
	require.Len(t, refs, 1)
}

func TestExtractReadableTextStripsActiveContent(t *testing.T) {
	raw := []byte(`<!doctype html><html><head><title>Advisory &amp; Notes</title><style>.x{color:red}</style><script>var secretScript = "bad";</script></head><body><!-- comment --><h1>Hello &amp; Welcome</h1><p>Readable   text</p><script>alert(1)</script></body></html>`)
	title, text := ExtractReadableText(raw)
	require.Equal(t, "Advisory & Notes", title)
	require.Contains(t, text, "Hello & Welcome")
	require.Contains(t, text, "Readable text")
	require.NotContains(t, text, "secretScript")
	require.NotContains(t, text, "alert(1)")
	require.NotContains(t, text, "color:red")
	require.NotContains(t, text, "comment")
}

func TestWindowSince(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	since, initial := WindowSince(now, time.Time{}, 7)
	require.True(t, initial)
	require.Equal(t, now.Add(-7*24*time.Hour), since)

	watermark := now.Add(-2 * time.Hour)
	since, initial = WindowSince(now, watermark, 30)
	require.False(t, initial)
	require.Equal(t, watermark, since)

	since, _ = WindowSince(now, now.Add(time.Hour), 30)
	require.Equal(t, now, since)
}

func TestGHSAQueryUpdatedSinceSendsQueryParam(t *testing.T) {
	updated := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("updated")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	src := &Sources{Client: localTestClient(), GitHubBaseURL: srv.URL}
	recs, err := src.SearchGHSA(context.Background(), GHSAQuery{PerPage: 10, UpdatedSince: updated}, "")
	require.NoError(t, err)
	require.Empty(t, recs)
	require.Equal(t, "2026-12-01T00:00:00Z", got)
}

func TestNVDQueryCacheKeyExactWindowBounds(t *testing.T) {
	start := time.Date(2026, 12, 18, 12, 5, 0, 0, time.UTC)
	end1 := time.Date(2026, 12, 18, 12, 10, 0, 0, time.UTC)
	end2 := time.Date(2026, 12, 18, 12, 35, 0, 0, time.UTC)
	q1 := NVDQuery{PubStartDate: start, PubEndDate: end1, ExactTimeBounds: true}
	q2 := NVDQuery{PubStartDate: start, PubEndDate: end2, ExactTimeBounds: true}
	require.NotEqual(t, nvdQueryCacheKey(q1), nvdQueryCacheKey(q2))
	q3 := NVDQuery{LastModStartDate: start, LastModEndDate: end1, ExactTimeBounds: true}
	q4 := NVDQuery{LastModStartDate: start, LastModEndDate: end2, ExactTimeBounds: true}
	require.NotEqual(t, nvdQueryCacheKey(q3), nvdQueryCacheKey(q4))
}

func TestGHSACacheKeyIncludesUpdatedSince(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	calls := 0
	env.adapter.ghsaFn = func(ctx context.Context, q GHSAQuery, token string) ([]CVERecord, error) {
		calls++
		return []CVERecord{{CVEID: "CVE-2026-1111", ID: "GHSA-aaaa-bbbb-cccc"}}, nil
	}
	t1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	_, _, err := env.svc.GHSAAdvisories(ctx, GHSAQuery{PerPage: 10, UpdatedSince: t1})
	require.NoError(t, err)
	_, _, err = env.svc.GHSAAdvisories(ctx, GHSAQuery{PerPage: 10, UpdatedSince: t2})
	require.NoError(t, err)
	require.Equal(t, 2, calls, "changed UpdatedSince must not reuse cached results")
	// Same window is still cached within TTL.
	_, _, err = env.svc.GHSAAdvisories(ctx, GHSAQuery{PerPage: 10, UpdatedSince: t2})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	// Sub-second differences normalize to the same RFC3339-second upstream
	// value and must share the cache entry.
	t3 := t2.Add(500 * time.Millisecond)
	_, _, err = env.svc.GHSAAdvisories(ctx, GHSAQuery{PerPage: 10, UpdatedSince: t3})
	require.NoError(t, err)
	require.Equal(t, 2, calls, "sub-second UpdatedSince differences must share the cache entry")
}
