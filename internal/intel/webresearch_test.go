package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
)

const webTestEngagementID = "eng-web-1"

type webTestEnv struct {
	t    *testing.T
	ctx  context.Context
	base *testEnv
	art  *artifacts.Store
	svc  *WebResearchService
}

func newWebTestEnv(t *testing.T, now time.Time) *webTestEnv {
	t.Helper()
	ctx := context.Background()
	base := newTestEnvAt(t, now)
	art := &artifacts.Store{
		Records: base.st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     base.clock.Now,
	}
	cl := localTestClient()
	base.svc.Client = cl
	svc := &WebResearchService{
		Intel:     base.svc,
		Store:     base.st,
		Artifacts: art,
		Client:    cl,
		Now:       base.clock.Now,
	}
	eng := domain.Engagement{
		ID:           webTestEngagementID,
		Name:         "Acme Engagement",
		Client:       "Acme Corp",
		AuthorizedBy: "Tester",
		Status:       domain.EngagementActive,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	require.NoError(t, base.st.CreateEngagement(ctx, eng))
	require.NoError(t, base.st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-web-1", EngagementID: webTestEngagementID,
		Type: domain.ScopeDomain, Value: "target.example.com", CreatedAt: now,
	}))
	return &webTestEnv{t: t, ctx: ctx, base: base, art: art, svc: svc}
}

func (e *webTestEnv) createProvider(id string, kind domain.IntelProviderKind, baseURL, key string, enabled bool) {
	e.t.Helper()
	var sealed []byte
	if key != "" {
		var err error
		sealed, err = e.base.sealer.Seal([]byte(key))
		require.NoError(e.t, err)
	}
	now := e.base.clock.Now()
	err := e.base.st.CreateIntelProvider(e.ctx, domain.IntelProvider{
		ID: id, Kind: kind, BaseURL: baseURL, APIKeyEncrypted: sealed,
		Enabled: enabled, ConfigJSON: "{}", CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(e.t, err)
}

func (e *webTestEnv) events() []domain.Event {
	e.t.Helper()
	evs, err := e.base.st.ListEvents(e.ctx, nil, 0, 200)
	require.NoError(e.t, err)
	return evs
}

func (e *webTestEnv) setResearchAllowlist(rawJSON string) {
	e.t.Helper()
	st, err := e.base.st.GetIntelSettings(e.ctx)
	require.NoError(e.t, err)
	st.ResearchAllowlistJSON = rawJSON
	require.NoError(e.t, e.base.st.UpsertIntelSettings(e.ctx, *st))
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func searchFixture(kind domain.IntelProviderKind, n int, key string) []byte {
	items := make([]map[string]any, 0, n)
	title := func(i int) string { return fmt.Sprintf("Advisory %d", i+1) }
	urlFor := func(i int) string { return fmt.Sprintf("https://github.com/advisories/GHSA-%04d", i+1) }
	snippet := func(i int) string {
		if i == 0 {
			s := "details admin@example.com password=leakme"
			if key != "" {
				s += " token=" + key
			}
			return s
		}
		return "details for CVE-2024-1234"
	}
	for i := 0; i < n; i++ {
		switch kind {
		case domain.IntelProviderSearchBrave:
			items = append(items, map[string]any{
				"title": title(i), "url": urlFor(i), "description": snippet(i), "age": "2 days ago",
			})
		case domain.IntelProviderSearchTavily:
			items = append(items, map[string]any{
				"title": title(i), "url": urlFor(i), "content": snippet(i),
				"published_date": "2026-12-17", "score": 0.9,
			})
		case domain.IntelProviderSearchSerper:
			items = append(items, map[string]any{
				"title": title(i), "link": urlFor(i), "snippet": snippet(i), "date": "Dec 17, 2026",
			})
		case domain.IntelProviderSearchSearx:
			items = append(items, map[string]any{
				"title": title(i), "url": urlFor(i), "content": snippet(i), "publishedDate": "2026-12-17",
			})
		}
	}
	var out map[string]any
	switch kind {
	case domain.IntelProviderSearchBrave:
		out = map[string]any{"web": map[string]any{"results": items}}
	case domain.IntelProviderSearchTavily:
		out = map[string]any{"results": items}
	case domain.IntelProviderSearchSerper:
		out = map[string]any{"organic": items}
	case domain.IntelProviderSearchSearx:
		out = map[string]any{"results": items}
	}
	b, _ := json.Marshal(out)
	return b
}

type capturedRequest struct {
	Method   string
	Path     string
	RawQuery string
	Query    url.Values
	Header   http.Header
	Body     []byte
}

func TestWebSearchProvidersSanitizeHeadersBodyCapAndAudit(t *testing.T) {
	const keyBrave = "brave-secret-key-123"
	const keyTavily = "tavily-secret-key-456"
	const keySerper = "serper-secret-key-789"
	wantQuery := "CVE-2024-1234 apache 2.4.49 exploit"
	inputQuery := "CVE-2024-1234 apache 2.4.49 exploit https://target.example.com password=hunter2"
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		kind       domain.IntelProviderKind
		key        string
		wantMethod string
		wantPath   string
		checkReq   func(t *testing.T, got capturedRequest, key string)
	}{
		{
			name: "brave", kind: domain.IntelProviderSearchBrave, key: keyBrave,
			wantMethod: http.MethodGet, wantPath: "/res/v1/web/search",
			checkReq: func(t *testing.T, got capturedRequest, key string) {
				require.Equal(t, wantQuery, got.Query.Get("q"))
				require.Equal(t, "10", got.Query.Get("count"))
				require.Equal(t, "pm", got.Query.Get("freshness"))
				require.Equal(t, key, got.Header.Get("X-Subscription-Token"))
				require.Empty(t, got.Header.Get("Authorization"))
				require.Empty(t, got.Body)
				require.NotContains(t, got.RawQuery, key)
				require.NotContains(t, got.RawQuery, "target.example.com")
				require.NotContains(t, got.RawQuery, "hunter2")
				require.NotContains(t, got.RawQuery, "password")
			},
		},
		{
			name: "tavily", kind: domain.IntelProviderSearchTavily, key: keyTavily,
			wantMethod: http.MethodPost, wantPath: "/search",
			checkReq: func(t *testing.T, got capturedRequest, key string) {
				require.Empty(t, got.RawQuery)
				require.Equal(t, "Bearer "+key, got.Header.Get("Authorization"))
				require.Empty(t, got.Header.Get("X-API-KEY"))
				require.NotContains(t, string(got.Body), key)
				require.NotContains(t, string(got.Body), "target.example.com")
				var body map[string]any
				require.NoError(t, json.Unmarshal(got.Body, &body))
				require.Equal(t, wantQuery, body["query"])
				require.Equal(t, float64(10), body["max_results"])
				require.Equal(t, float64(10), body["days"])
			},
		},
		{
			name: "serper", kind: domain.IntelProviderSearchSerper, key: keySerper,
			wantMethod: http.MethodPost, wantPath: "/search",
			checkReq: func(t *testing.T, got capturedRequest, key string) {
				require.Empty(t, got.RawQuery)
				require.Equal(t, key, got.Header.Get("X-API-KEY"))
				require.Empty(t, got.Header.Get("Authorization"))
				require.NotContains(t, string(got.Body), key)
				require.NotContains(t, string(got.Body), "target.example.com")
				var body map[string]any
				require.NoError(t, json.Unmarshal(got.Body, &body))
				require.Equal(t, wantQuery, body["q"])
				require.Equal(t, float64(10), body["num"])
				require.Equal(t, "qdr:m", body["tbs"])
			},
		},
		{
			name: "searxng", kind: domain.IntelProviderSearchSearx, key: "",
			wantMethod: http.MethodGet, wantPath: "/search",
			checkReq: func(t *testing.T, got capturedRequest, key string) {
				require.Equal(t, wantQuery, got.Query.Get("q"))
				require.Equal(t, "json", got.Query.Get("format"))
				require.Equal(t, "month", got.Query.Get("time_range"))
				require.Empty(t, got.Header.Get("X-Subscription-Token"))
				require.Empty(t, got.Header.Get("Authorization"))
				require.Empty(t, got.Header.Get("X-API-KEY"))
				require.Empty(t, got.Body)
				require.NotContains(t, got.RawQuery, "target.example.com")
				require.NotContains(t, got.RawQuery, "hunter2")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reqCh := make(chan capturedRequest, 8)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				reqCh <- capturedRequest{
					Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
					Query: r.URL.Query(), Header: r.Header.Clone(), Body: body,
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(searchFixture(tc.kind, 12, tc.key))
			}))
			defer srv.Close()

			env := newWebTestEnv(t, now)
			env.createProvider("prov-"+tc.name, tc.kind, srv.URL, tc.key, true)

			out, err := env.svc.WebSearch(env.ctx, SearchInput{
				EngagementID: webTestEngagementID,
				Query:        inputQuery,
				RecencyDays:  10,
				MaxResults:   50,
			})
			require.NoError(t, err)

			got := <-reqCh
			select {
			case extra := <-reqCh:
				t.Fatalf("unexpected extra provider request: %+v", extra)
			default:
			}
			require.Equal(t, tc.wantMethod, got.Method)
			require.Equal(t, tc.wantPath, got.Path)
			tc.checkReq(t, got, tc.key)

			require.Equal(t, wantQuery, out.SanitizedQuery)
			require.Equal(t, []string{"credential", "target", "url"}, out.RemovedKinds)
			require.False(t, out.Stale)
			require.Len(t, out.Results, 10)
			require.Len(t, out.Citations, 10)
			require.Equal(t, "Advisory 1", out.Results[0].Title)
			require.Equal(t, "https://github.com/advisories/GHSA-0001", out.Results[0].URL)
			require.NotContains(t, out.Results[0].Snippet, "admin@example.com")
			require.NotContains(t, out.Results[0].Snippet, "leakme")
			if tc.key != "" {
				require.NotContains(t, out.Results[0].Snippet, tc.key)
			}
			require.Contains(t, out.Results[0].Snippet, "[REDACTED]")
			require.NotEmpty(t, out.Results[0].Snippet)

			for i, item := range out.Results {
				cit := out.Citations[i]
				require.Equal(t, item.URL, cit.URL)
				require.Equal(t, string(tc.kind), cit.Source)
				require.True(t, cit.FetchedAt.Equal(now))
				require.Equal(t, sha256HexString(item.URL), cit.SHA256)
			}

			encoded, err := json.Marshal(out)
			require.NoError(t, err)
			if tc.key != "" {
				require.NotContains(t, string(encoded), tc.key)
			}
			require.NotContains(t, string(encoded), "target.example.com")
			require.NotContains(t, string(encoded), "hunter2")

			// Audit event appended with sanitized query/kinds/count/hashes and no secrets.
			events := env.events()
			var searchEvents []domain.Event
			for _, ev := range events {
				if ev.Kind == "web_search" {
					searchEvents = append(searchEvents, ev)
				}
			}
			require.Len(t, searchEvents, 1)
			ev := searchEvents[0]
			require.Equal(t, domain.EventActorTool, ev.ActorType)
			require.Equal(t, "web_research", ev.ActorID)
			require.NotContains(t, ev.PayloadJSON, "target.example.com")
			require.NotContains(t, ev.PayloadJSON, "hunter2")
			require.NotContains(t, ev.PayloadJSON, "password")
			require.NotContains(t, ev.PayloadJSON, "admin@example.com")
			if tc.key != "" {
				require.NotContains(t, ev.PayloadJSON, tc.key)
			}
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			require.Equal(t, webTestEngagementID, payload["engagement_id"])
			require.Equal(t, string(tc.kind), payload["provider"])
			require.Equal(t, wantQuery, payload["query"])
			require.Equal(t, float64(10), payload["result_count"])
			require.Equal(t, float64(10), payload["max_results"])
			kinds, ok := payload["removed_kinds"].([]any)
			require.True(t, ok)
			require.Len(t, kinds, 3)
			hashes, ok := payload["citation_sha256"].([]any)
			require.True(t, ok)
			require.Len(t, hashes, 10)
			require.Equal(t, out.Citations[0].SHA256, hashes[0])
		})
	}
}

func TestWebSearchDefaultMaxResultsAndRecencyMapping(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	env := newWebTestEnv(t, now)
	require.Equal(t, 5, env.svc.searchLimit(0))
	require.Equal(t, 5, env.svc.searchLimit(-4))
	require.Equal(t, 1, env.svc.searchLimit(1))
	require.Equal(t, 10, env.svc.searchLimit(25))
	env.svc.MaxResults = 3
	require.Equal(t, 3, env.svc.searchLimit(0))
	env.svc.MaxResults = 50
	require.Equal(t, 10, env.svc.searchLimit(0))
	env.svc.MaxResults = 0

	require.Equal(t, "", braveFreshness(0))
	require.Equal(t, "pd", braveFreshness(1))
	require.Equal(t, "pw", braveFreshness(7))
	require.Equal(t, "pm", braveFreshness(30))
	require.Equal(t, "py", braveFreshness(200))
	require.Equal(t, "qdr:d", serperTBS(1))
	require.Equal(t, "qdr:w", serperTBS(2))
	require.Equal(t, "qdr:m", serperTBS(10))
	require.Equal(t, "qdr:y", serperTBS(100))
	require.Equal(t, "day", recencyBucket(1))
	require.Equal(t, "week", recencyBucket(2))
	require.Equal(t, "month", recencyBucket(20))
	require.Equal(t, "year", recencyBucket(300))

	// Default MaxResults is 5 when omitted.
	reqCh := make(chan capturedRequest, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCh <- capturedRequest{Query: r.URL.Query(), Method: r.Method, Path: r.URL.Path}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(searchFixture(domain.IntelProviderSearchBrave, 12, ""))
	}))
	defer srv.Close()
	env.createProvider("prov-default", domain.IntelProviderSearchBrave, srv.URL, "key-default-123", true)
	out, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: "CVE-2024-1234 nginx 1.24.0"})
	require.NoError(t, err)
	got := <-reqCh
	require.Equal(t, "5", got.Query.Get("count"))
	require.Empty(t, got.Query.Get("freshness"))
	require.Len(t, out.Results, 5)
}

func TestWebSearchErrorsSanitizedAndNoProviderCall(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	validQuery := "CVE-2024-1234 apache 2.4.49"

	t.Run("no provider configured", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: validQuery})
		require.Error(t, err)
		require.Contains(t, err.Error(), "no web search provider configured")
	})

	t.Run("disabled provider", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		env.createProvider("prov-disabled", domain.IntelProviderSearchBrave, "https://api.search.brave.com", "disabled-key-123", false)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: validQuery})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrSourceDisabled)
		require.Contains(t, err.Error(), "disabled")
	})

	t.Run("missing api key", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.createProvider("prov-nokey", domain.IntelProviderSearchBrave, srv.URL, "", true)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: validQuery})
		require.Error(t, err)
		require.Contains(t, err.Error(), "requires an api key")
		require.Equal(t, int32(0), atomic.LoadInt32(&calls))
	})

	t.Run("empty sanitized query rejects before provider call", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.createProvider("prov-empty", domain.IntelProviderSearchBrave, srv.URL, "key-empty-123", true)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{
			EngagementID: webTestEngagementID,
			Query:        "https://target.example.com password=hunter2",
		})
		require.ErrorIs(t, err, ErrEmptyQuery)
		require.Equal(t, int32(0), atomic.LoadInt32(&calls))
	})

	t.Run("searxng missing base url", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		env.createProvider("prov-searx", domain.IntelProviderSearchSearx, "", "", true)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: validQuery})
		require.Error(t, err)
		require.Contains(t, err.Error(), "requires a base_url")
	})

	t.Run("malformed json error sanitized", func(t *testing.T) {
		const key = "tavily-secret-key-malformed"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"results": [` + key))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.createProvider("prov-badjson", domain.IntelProviderSearchTavily, srv.URL, key, true)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: validQuery})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrInvalidJSON)
		require.NotContains(t, err.Error(), key)
	})

	t.Run("http error redacts echoed api key", func(t *testing.T) {
		const key = "tavily-secret-key-http"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream failed for key " + key))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.createProvider("prov-http", domain.IntelProviderSearchTavily, srv.URL, key, true)
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: webTestEngagementID, Query: validQuery})
		require.Error(t, err)
		require.NotContains(t, err.Error(), key)
		var he *HTTPError
		require.True(t, errors.As(err, &he))
		require.Equal(t, http.StatusInternalServerError, he.StatusCode)
		require.Empty(t, he.Body)
		require.NotContains(t, err.Error(), "upstream failed")
	})
}

func TestWebFetchExtractsStoresUntrustedArtifactAndAudits(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	const rawHTML = `<!doctype html><html><head><title>Advisory &amp; Notes</title>` +
		`<style>body{color:red}</style><script>alert("script-secret")</script></head>` +
		`<body><!-- hidden-comment --><h1>CVE-2024-1234 &lt;details&gt;</h1>` +
		`<p>Quoted &quot;text&quot; &#39;single&#39;&nbsp;end. Contact admin@example.com password=supersecret123</p>` +
		`<noscript>noscript-secret</noscript></body></html>`
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		require.Contains(t, r.Header.Get("Accept"), "text/html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(rawHTML))
	}))
	defer srv.Close()

	env := newWebTestEnv(t, now)
	env.svc.Allowlist = []string{"127.0.0.1"}
	targetURL := srv.URL + "/advisory?id=1"
	out, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: targetURL})
	require.NoError(t, err)
	require.Equal(t, int32(1), atomic.LoadInt32(&calls))

	wantSHA := sha256HexString(rawHTML)
	require.Equal(t, targetURL, out.URL)
	require.Equal(t, "Advisory & Notes", out.Title)
	require.Contains(t, out.Snippet, "CVE-2024-1234 <details>")
	require.Contains(t, out.Snippet, `Quoted "text" 'single' end.`)
	require.Contains(t, out.Snippet, "[REDACTED]")
	for _, forbidden := range []string{
		"script-secret", "color:red", "hidden-comment", "noscript-secret",
		"<script", "<style", "admin@example.com", "supersecret123",
	} {
		require.NotContains(t, out.Snippet, forbidden)
	}
	require.Equal(t, []string{"credential", "email"}, out.RemovedKinds)
	require.True(t, out.FetchedAt.Equal(now))
	require.Equal(t, wantSHA, out.SHA256)
	require.Equal(t, "web_fetch", out.Citation.Source)
	require.Equal(t, targetURL, out.Citation.URL)
	require.True(t, out.Citation.FetchedAt.Equal(now))
	require.Equal(t, wantSHA, out.Citation.SHA256)
	require.NotEmpty(t, out.ArtifactID)

	data, rec, err := env.art.Read(env.ctx, out.ArtifactID, 0)
	require.NoError(t, err)
	require.Equal(t, []byte(rawHTML), data)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Equal(t, wantSHA, rec.SHA256)
	require.Equal(t, "web_fetch:127.0.0.1", rec.Provenance)
	require.Equal(t, "text/html; charset=utf-8", rec.MediaType)
	require.Equal(t, "", rec.RunID)

	events := env.events()
	var fetchEvents []domain.Event
	for _, ev := range events {
		if ev.Kind == "web_fetch" {
			fetchEvents = append(fetchEvents, ev)
		}
	}
	require.Len(t, fetchEvents, 1)
	ev := fetchEvents[0]
	for _, forbidden := range []string{"supersecret123", "admin@example.com", "script-secret", "<html"} {
		require.NotContains(t, ev.PayloadJSON, forbidden)
	}
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	require.Equal(t, webTestEngagementID, payload["engagement_id"])
	require.Equal(t, "ok", payload["status"])
	require.Equal(t, targetURL, payload["url"])
	require.Equal(t, out.ArtifactID, payload["artifact_id"])
	require.Equal(t, wantSHA, payload["sha256"])
	require.Equal(t, wantSHA, payload["citation_sha256"])
	kinds, ok := payload["removed_kinds"].([]any)
	require.True(t, ok)
	require.Len(t, kinds, 2)
}

func TestWebFetchSnippetCap(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	longText := strings.Repeat("abcdefghij", 60)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>Long</title></head><body><p>" + longText + "</p></body></html>"))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	env.svc.Allowlist = []string{"127.0.0.1"}
	env.svc.SnippetBytes = 64
	out, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/long"})
	require.NoError(t, err)
	require.NotEmpty(t, out.Snippet)
	require.LessOrEqual(t, len(out.Snippet), 64)
	require.True(t, utf8.ValidString(out.Snippet))
	require.Equal(t, longText[:64], out.Snippet)
}

func TestWebFetchAllowlistResolutionAndSettingsOverride(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	env := newWebTestEnv(t, now)

	// Default allowlist includes research sources and exact/subdomain matching.
	allow, err := env.svc.researchAllowlist(env.ctx)
	require.NoError(t, err)
	require.True(t, hostAllowed("github.com", allow))
	require.True(t, hostAllowed("api.github.com", allow))
	require.True(t, hostAllowed("raw.githubusercontent.com", allow))
	require.True(t, hostAllowed("services.nvd.nist.gov", allow))
	require.True(t, hostAllowed("cveawg.mitre.org", allow))
	require.False(t, hostAllowed("evil.example.com", allow))
	require.False(t, hostAllowed("127.0.0.1", allow))

	// With default allowlist, a non-allowlisted test host is denied before any HTTP.
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_, _ = w.Write([]byte("<html><body>should not be fetched</body></html>"))
	}))
	defer srv.Close()
	_, err = env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/default-deny"})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrBlocked)
	require.Contains(t, err.Error(), "research allowlist")
	require.Equal(t, int32(0), atomic.LoadInt32(&calls))

	// Settings JSON overrides the default allowlist (test host allowed).
	env.setResearchAllowlist(`["http://127.0.0.1:8080/ignored"]`)
	out, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/override"})
	require.NoError(t, err)
	require.Contains(t, out.Snippet, "should not be fetched")
	require.Equal(t, int32(1), atomic.LoadInt32(&calls))

	// Changing the settings allowlist removes the test host again.
	env.setResearchAllowlist(`["github.com"]`)
	_, err = env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/after-change"})
	require.ErrorIs(t, err, ErrBlocked)
	require.Equal(t, int32(1), atomic.LoadInt32(&calls))

	// Service Allowlist overrides settings.
	env.svc.Allowlist = []string{"127.0.0.1"}
	_, err = env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/svc-override"})
	require.NoError(t, err)
	require.Equal(t, int32(2), atomic.LoadInt32(&calls))

	// Denied fetch audit event records status/reason without URL credentials.
	events := env.events()
	var denied *domain.Event
	for i := range events {
		if events[i].Kind == "web_fetch" && strings.Contains(events[i].PayloadJSON, `"denied"`) {
			denied = &events[i]
			break
		}
	}
	require.NotNil(t, denied)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(denied.PayloadJSON), &payload))
	require.Equal(t, "denied", payload["status"])
	require.Equal(t, webTestEngagementID, payload["engagement_id"])
}

func TestWebFetchDeniesInvalidURLsMetadataAndScheme(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)

	t.Run("userinfo denied", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			_, _ = w.Write([]byte("<html>ok</html>"))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"127.0.0.1"}
		u, err := url.Parse(srv.URL)
		require.NoError(t, err)
		u.User = url.UserPassword("user", "pass")
		_, err = env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: u.String()})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "userinfo")
		require.NotContains(t, err.Error(), "user:pass")
		require.Equal(t, int32(0), atomic.LoadInt32(&calls))
		events := env.events()
		require.NotEmpty(t, events)
		require.NotContains(t, events[len(events)-1].PayloadJSON, "user:pass")
	})

	t.Run("metadata ip denied by ssrf guard", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"169.254.169.254"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{
			EngagementID: webTestEngagementID,
			URL:          "http://169.254.169.254/latest/meta-data",
		})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "private/loopback/link-local")
	})

	t.Run("non-test client rejects http scheme", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		prodClient := &Client{}
		env.svc.Client = prodClient
		env.base.svc.Client = prodClient
		env.svc.Allowlist = []string{"127.0.0.1"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{
			EngagementID: webTestEngagementID,
			URL:          "http://127.0.0.1:1/plain",
		})
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "https required")
	})

	t.Run("http upstream error does not leak body", func(t *testing.T) {
		const secretBody = "<html>secret-html-body-do-not-leak</html>"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(secretBody))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"127.0.0.1"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/boom"})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret-html-body")
		require.NotContains(t, err.Error(), "<html>")
		events := env.events()
		require.NotEmpty(t, events)
		ev := events[len(events)-1]
		require.NotContains(t, ev.PayloadJSON, "secret-html-body")
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, "denied", payload["status"])
		require.Equal(t, "http_500", payload["reason"])
	})
}

func TestWebFetchRedirectRechecks(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)

	t.Run("redirect to other host denied", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			http.Redirect(w, r, "http://evil.invalid/secret", http.StatusFound)
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"127.0.0.1"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/redir"})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "not in allowlist")
		require.Equal(t, int32(1), atomic.LoadInt32(&calls))
		events := env.events()
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, `"reason":"blocked"`)
	})

	t.Run("redirect to private ip denied", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://10.0.0.1/private", http.StatusFound)
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"127.0.0.1", "10.0.0.1"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/redir-private"})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrBlocked)
		require.Contains(t, err.Error(), "private/loopback/link-local")
	})

	t.Run("redirect within allowlist succeeds", func(t *testing.T) {
		var finalCalls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/final", http.StatusFound)
				return
			}
			if r.URL.Path == "/final" {
				atomic.AddInt32(&finalCalls, 1)
				_, _ = w.Write([]byte("<html><head><title>Final</title></head><body>redirect ok</body></html>"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"127.0.0.1"}
		out, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/start"})
		require.NoError(t, err)
		require.Equal(t, int32(1), atomic.LoadInt32(&finalCalls))
		require.Equal(t, "Final", out.Title)
		require.Contains(t, out.Snippet, "redirect ok")
	})
}

func TestWebFetchSizeCapEnforced(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", 1024)))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	env.svc.Allowlist = []string{"127.0.0.1"}
	env.svc.MaxFetchBytes = 64
	_, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/big"})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrBodyTooLarge)
	events := env.events()
	require.NotEmpty(t, events)
	require.Contains(t, events[len(events)-1].PayloadJSON, `"reason":"too_large"`)
}

func TestWebSearchHTTPErrorHTMLBodySanitizedAndAudited(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	const htmlBody = `<html><body><h1>secret-html-error-page</h1><script>evil()</script></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(htmlBody))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	const key = "tavily-secret-key-html"
	env.createProvider("prov-html-error", domain.IntelProviderSearchTavily, srv.URL, key, true)

	_, err := env.svc.WebSearch(env.ctx, SearchInput{
		EngagementID: webTestEngagementID,
		Query:        "CVE-2024-1234 https://target.example.com password=hunter2",
	})
	require.Error(t, err)
	for _, forbidden := range []string{"secret-html-error-page", "<html", "<script", htmlBody, "hunter2", "target.example.com", key} {
		require.NotContains(t, err.Error(), forbidden)
	}
	var he *HTTPError
	require.True(t, errors.As(err, &he))
	require.Equal(t, http.StatusServiceUnavailable, he.StatusCode)
	require.Empty(t, he.Body)

	// Denied search attempts are audited with sanitized query/reason only.
	events := env.events()
	var denied *domain.Event
	for i := range events {
		if events[i].Kind == "web_search" {
			var p map[string]any
			require.NoError(t, json.Unmarshal([]byte(events[i].PayloadJSON), &p))
			if p["status"] == "denied" {
				denied = &events[i]
				break
			}
		}
	}
	require.NotNil(t, denied)
	for _, forbidden := range []string{"secret-html-error-page", "<html", "hunter2", "target.example.com", key} {
		require.NotContains(t, denied.PayloadJSON, forbidden)
	}
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(denied.PayloadJSON), &payload))
	require.Equal(t, "denied", payload["status"])
	require.Equal(t, "CVE-2024-1234", payload["query"])
	require.Equal(t, "http_503", payload["reason"])
	require.Equal(t, "search:tavily", payload["provider"])
	kinds, ok := payload["removed_kinds"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, kinds)
}

func TestWebSearchDeniedAuditOnEmptySanitizedQuery(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	env.createProvider("prov-empty-audit", domain.IntelProviderSearchBrave, srv.URL, "key-empty-audit", true)
	_, err := env.svc.WebSearch(env.ctx, SearchInput{
		EngagementID: webTestEngagementID,
		Query:        "https://target.example.com password=hunter2",
	})
	require.ErrorIs(t, err, ErrEmptyQuery)
	require.Equal(t, int32(0), atomic.LoadInt32(&calls))
	events := env.events()
	var found bool
	for _, ev := range events {
		if ev.Kind != "web_search" {
			continue
		}
		found = true
		for _, forbidden := range []string{"target.example.com", "hunter2", "password", "key-empty-audit"} {
			require.NotContains(t, ev.PayloadJSON, forbidden)
		}
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		require.Equal(t, "denied", payload["status"])
		require.Equal(t, "empty_query", payload["reason"])
		require.Equal(t, "", payload["query"])
		require.NotEmpty(t, payload["removed_kinds"])
	}
	require.True(t, found)
}

func TestWebSearchRedactsResultURLsBeforeReturnAndHash(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	const key = "brave-url-redact-key"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"web":{"results":[{"title":"Advisory","url":"https://github.com/advisories/GHSA-9999?token=URLSECRET&api_key=APILEAK&k=` + key + `","description":"ok"}]}}`))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	env.svc.ExtraSecrets = []string{"URLSECRET"}
	env.createProvider("prov-url-redact", domain.IntelProviderSearchBrave, srv.URL, key, true)
	out, err := env.svc.WebSearch(env.ctx, SearchInput{
		EngagementID: webTestEngagementID,
		Query:        "CVE-2024-1234 apache 2.4.49",
	})
	require.NoError(t, err)
	require.Len(t, out.Results, 1)
	require.Len(t, out.Citations, 1)
	for _, secret := range []string{"URLSECRET", "APILEAK", key} {
		require.NotContains(t, out.Results[0].URL, secret)
		require.NotContains(t, out.Citations[0].URL, secret)
	}
	require.Equal(t, out.Results[0].URL, out.Citations[0].URL)
	require.Equal(t, sha256HexString(out.Results[0].URL), out.Citations[0].SHA256)
	require.Contains(t, out.Results[0].URL, "[REDACTED]")
	events := env.events()
	require.NotEmpty(t, events)
	for _, ev := range events {
		for _, secret := range []string{"URLSECRET", "APILEAK", key} {
			require.NotContains(t, ev.PayloadJSON, secret)
		}
	}
}

func TestWebResearchRejectsUnauthorizedAndExpiredEngagements(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(searchFixture(domain.IntelProviderSearchBrave, 1, ""))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	env.createProvider("prov-auth", domain.IntelProviderSearchBrave, srv.URL, "key-auth-check", true)
	env.svc.Allowlist = []string{"127.0.0.1"}

	engagements := []domain.Engagement{
		{ID: "eng-draft", Name: "Draft", Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now},
		{ID: "eng-expired", Name: "Expired", Status: domain.EngagementActive,
			ValidFrom: now.Add(-48 * time.Hour), ValidTo: now.Add(-time.Hour), CreatedAt: now, UpdatedAt: now},
		{ID: "eng-future", Name: "Future", Status: domain.EngagementActive,
			ValidFrom: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now},
	}
	for _, e := range engagements {
		require.NoError(t, env.base.st.CreateEngagement(env.ctx, e))
		_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: e.ID, Query: "CVE-2024-1234 nginx"})
		require.Error(t, err, e.ID)
		require.Contains(t, err.Error(), "not authorized", e.ID)
		_, err = env.svc.WebFetch(env.ctx, FetchInput{EngagementID: e.ID, URL: srv.URL + "/advisory"})
		require.Error(t, err, e.ID)
		require.Contains(t, err.Error(), "not authorized", e.ID)
	}
	_, err := env.svc.WebSearch(env.ctx, SearchInput{EngagementID: "eng-missing", Query: "CVE-2024-1234 nginx"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found")
	require.Equal(t, int32(0), atomic.LoadInt32(&calls))
}

type testRedactor struct {
	called bool
	from   string
	to     string
}

func (r *testRedactor) RedactString(s string) string {
	r.called = true
	return strings.ReplaceAll(s, r.from, r.to)
}

func (r *testRedactor) RedactBytes(b []byte) []byte {
	r.called = true
	return []byte(strings.ReplaceAll(string(b), r.from, r.to))
}

func TestWebResearchRedactorHook(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	t.Run("web_fetch", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html><head><title>CUSTOMTOKEN Title</title></head><body>CUSTOMTOKEN body</body></html>"))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"127.0.0.1"}
		red := &testRedactor{from: "CUSTOMTOKEN", to: "[CUSTOM-REDACTED]"}
		env.svc.Redactor = red
		out, err := env.svc.WebFetch(env.ctx, FetchInput{EngagementID: webTestEngagementID, URL: srv.URL + "/hook"})
		require.NoError(t, err)
		require.True(t, red.called)
		require.NotContains(t, out.Title, "CUSTOMTOKEN")
		require.Contains(t, out.Title, "[CUSTOM-REDACTED]")
		require.NotContains(t, out.Snippet, "CUSTOMTOKEN")
		require.Contains(t, out.Snippet, "[CUSTOM-REDACTED]")
	})

	t.Run("web_search", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"web":{"results":[{"title":"CUSTOMTOKEN title","url":"https://github.com/advisories/GHSA-1","description":"CUSTOMTOKEN snippet"}]}}`))
		}))
		defer srv.Close()
		env := newWebTestEnv(t, now)
		env.createProvider("prov-redactor", domain.IntelProviderSearchBrave, srv.URL, "key-redactor", true)
		red := &testRedactor{from: "CUSTOMTOKEN", to: "[CUSTOM-REDACTED]"}
		env.svc.Redactor = red
		out, err := env.svc.WebSearch(env.ctx, SearchInput{
			EngagementID: webTestEngagementID,
			Query:        "CVE-2024-1234 apache 2.4.49",
		})
		require.NoError(t, err)
		require.True(t, red.called)
		require.Len(t, out.Results, 1)
		require.NotContains(t, out.Results[0].Title, "CUSTOMTOKEN")
		require.Contains(t, out.Results[0].Title, "[CUSTOM-REDACTED]")
		require.NotContains(t, out.Results[0].Snippet, "CUSTOMTOKEN")
		require.Contains(t, out.Results[0].Snippet, "[CUSTOM-REDACTED]")
	})
}

func TestWebFetchExtraSecretsRedactionInErrorsAndAudit(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	t.Run("denied audit url", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"allowed.example.com"}
		env.svc.ExtraSecrets = []string{"customsecretvalue"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{
			EngagementID: webTestEngagementID,
			URL:          "http://127.0.0.1:1/page?x=customsecretvalue",
		})
		require.ErrorIs(t, err, ErrBlocked)
		require.NotContains(t, err.Error(), "customsecretvalue")
		events := env.events()
		require.NotEmpty(t, events)
		require.NotContains(t, events[len(events)-1].PayloadJSON, "customsecretvalue")
	})

	t.Run("client error message", func(t *testing.T) {
		env := newWebTestEnv(t, now)
		env.svc.Allowlist = []string{"169.254.169.254"}
		env.svc.ExtraSecrets = []string{"169.254.169.254"}
		_, err := env.svc.WebFetch(env.ctx, FetchInput{
			EngagementID: webTestEngagementID,
			URL:          "http://169.254.169.254/latest/meta-data",
		})
		require.ErrorIs(t, err, ErrBlocked)
		require.NotContains(t, err.Error(), "169.254.169.254")
	})
}

func TestWebFetchAuditRedactsSensitiveQueryParams(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	env := newWebTestEnv(t, now)
	env.svc.Allowlist = []string{"127.0.0.1"}
	_, err := env.svc.WebFetch(env.ctx, FetchInput{
		EngagementID: webTestEngagementID,
		URL:          srv.URL + "/page?token=supersecret&x=1",
	})
	require.NoError(t, err)
	events := env.events()
	require.NotEmpty(t, events)
	ev := events[len(events)-1]
	require.NotContains(t, ev.PayloadJSON, "supersecret")
	require.Contains(t, ev.PayloadJSON, "x=1")
}

func TestResearchAllowlistPassiveReconHosts(t *testing.T) {
	allow := DefaultResearchAllowlist()
	for _, host := range []string{
		"crt.sh",
		"api.hackertarget.com",
		"web.archive.org",
		"index.commoncrawl.org",
		"otx.alienvault.com",
	} {
		require.True(t, hostAllowed(host, allow), "passive recon host %q must be in the default research allowlist", host)
	}
	require.False(t, hostAllowed("evil.example.com", allow))
	require.False(t, hostAllowed("127.0.0.1", allow))
	// A subdomain of an allowlisted research host is allowed by suffix match.
	require.True(t, hostAllowed("sub.crt.sh", allow))

	// Custom settings override behavior is unchanged: once an override is
	// stored, the passive recon hosts are no longer allowed unless listed.
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	env := newWebTestEnv(t, now)
	env.setResearchAllowlist(`["github.com"]`)
	resolved, err := env.svc.researchAllowlist(env.ctx)
	require.NoError(t, err)
	require.True(t, hostAllowed("github.com", resolved))
	require.False(t, hostAllowed("crt.sh", resolved))
	require.False(t, hostAllowed("otx.alienvault.com", resolved))
}
