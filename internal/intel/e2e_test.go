package intel_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/gateway"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const (
	e2eEngagementID = "eng-intel-e2e"
	e2eTargetHost   = "target.example.com"
	e2eTargetIP     = "203.0.113.55"
	e2eTargetEmail  = "admin@target.example.com"
	e2ePassword     = "hunter2"
	e2eNVDKey       = "sk-nvd-e2e-api-key-1234567890"
	e2eBraveKey     = "sk-brave-e2e-api-key-1234567890"
	e2eLLMKey       = "sk-llm-e2e-provider-key-1234567890"
	e2eQueryToken   = "sk-query-secret-token-1234567890"
)

type e2eClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *e2eClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *e2eClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type e2eSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *e2eSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *e2eSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type e2eUpstreamRequest struct {
	Method   string
	Path     string
	RawQuery string
	Query    url.Values
	Header   http.Header
	Body     string
}

type e2eUpstream struct {
	t   *testing.T
	srv *httptest.Server
	now time.Time

	mu             sync.Mutex
	requests       []e2eUpstreamRequest
	nvdCalls       int
	nvdMode        string // "ok", "fail", "retry"
	retryRemaining int
	osvCalls       int
	ghsaCalls      int
	braveCalls     int
	fetchCalls     int
}

func newE2EUpstream(t *testing.T, now time.Time) *e2eUpstream {
	t.Helper()
	u := &e2eUpstream{t: t, now: now, nvdMode: "ok"}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(u.handle))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *e2eUpstream) setNVDMode(mode string, retry int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.nvdMode = mode
	u.retryRemaining = retry
}

func (u *e2eUpstream) record(r *http.Request, body []byte) {
	rec := e2eUpstreamRequest{
		Method:   r.Method,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Query:    r.URL.Query(),
		Header:   r.Header.Clone(),
		Body:     string(body),
	}
	u.mu.Lock()
	u.requests = append(u.requests, rec)
	u.mu.Unlock()
}

func (u *e2eUpstream) snapshotRequests() []e2eUpstreamRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]e2eUpstreamRequest, len(u.requests))
	copy(out, u.requests)
	return out
}

func (u *e2eUpstream) counts() map[string]int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return map[string]int{
		"nvd": u.nvdCalls, "osv": u.osvCalls, "ghsa": u.ghsaCalls,
		"brave": u.braveCalls, "fetch": u.fetchCalls,
	}
}

func (u *e2eUpstream) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	u.record(r, body)
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/nvd":
		u.mu.Lock()
		u.nvdCalls++
		mode := u.nvdMode
		retry := u.retryRemaining
		if mode == "retry" && retry > 0 {
			u.retryRemaining--
		}
		u.mu.Unlock()
		if mode == "fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"message":"upstream unavailable"}`)
			return
		}
		if mode == "retry" && retry > 0 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"message":"rate limited"}`)
			return
		}
		_, _ = io.WriteString(w, e2eNVDFixture())
	case "/kev.json":
		dateAdded := u.now.Add(-24 * time.Hour).UTC().Format("2006-01-02")
		_, _ = fmt.Fprintf(w, `{"title":"CISA KEV","catalogVersion":"2026.12.17","count":1,"vulnerabilities":[{"cveID":"CVE-2021-41773","vendorProject":"Apache","product":"HTTP Server","vulnerabilityName":"Apache HTTP Server Path Traversal","dateAdded":%q,"shortDescription":"Path traversal in Apache HTTP Server 2.4.49","requiredAction":"Apply updates","dueDate":"2026-12-31","knownRansomwareCampaignUse":"Unknown","notes":""}]}`, dateAdded)
	case "/epss":
		ids := strings.Split(r.URL.Query().Get("cve"), ",")
		data := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			if strings.TrimSpace(id) == "" {
				continue
			}
			data = append(data, map[string]any{
				"cve": strings.TrimSpace(id), "epss": "0.97465", "percentile": "0.99957", "date": "2026-12-18",
			})
		}
		b, _ := json.Marshal(map[string]any{"status": "OK", "status-code": 200, "data": data})
		_, _ = w.Write(b)
	case "/brave/res/v1/web/search":
		u.mu.Lock()
		u.braveCalls++
		u.mu.Unlock()
		result := map[string]any{
			"web": map[string]any{
				"results": []map[string]any{
					{
						"title":       "Apache HTTP Server 2.4.49 CVE-2021-41773 advisory",
						"url":         "https://github.com/advisories/GHSA-e2e-0001",
						"description": "Advisory details for CVE-2021-41773 token=" + e2eBraveKey + " contact " + e2eTargetEmail + " password=" + e2ePassword,
						"age":         "2 days ago",
					},
					{
						"title":       "CVE-2021-41773 NVD record",
						"url":         "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
						"description": "Apache HTTP Server path traversal fixed in 2.4.50",
						"age":         "1 week ago",
					},
				},
			},
		}
		b, _ := json.Marshal(result)
		_, _ = w.Write(b)
	case "/advisory":
		u.mu.Lock()
		u.fetchCalls++
		u.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>Apache HTTP Server 2.4.49 Advisory</title><script>alert('xss-script-token')</script></head><body><h1>CVE-2021-41773</h1><p>Path traversal in Apache HTTP Server 2.4.49 is fixed in 2.4.50.</p><style>.hidden{display:none}</style></body></html>`)
	case "/osv/v1/query":
		u.mu.Lock()
		u.osvCalls++
		u.mu.Unlock()
		_, _ = io.WriteString(w, `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2020-0001"],"summary":"demo OSV advisory","published":"2024-01-01T00:00:00Z","modified":"2024-01-01T00:00:00Z"}]}`)
	case "/ghsa/advisories":
		u.mu.Lock()
		u.ghsaCalls++
		u.mu.Unlock()
		_, _ = io.WriteString(w, `[]`)
	default:
		u.t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func e2eNVDFixture() string {
	return `{
  "resultsPerPage": 1,
  "startIndex": 0,
  "totalResults": 1,
  "vulnerabilities": [{
    "cve": {
      "id": "CVE-2021-41773",
      "published": "2021-10-05T16:15:07Z",
      "lastModified": "2026-12-17T10:00:00Z",
      "descriptions": [{"lang": "en", "value": "A path traversal attack in Apache HTTP Server 2.4.49 allows access to files outside document root."}],
      "metrics": {"cvssMetricV31": [{
        "source": "nvd@nist.gov",
        "type": "Primary",
        "cvssData": {
          "version": "3.1",
          "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
          "baseScore": 9.8,
          "baseSeverity": "CRITICAL"
        },
        "baseSeverity": "CRITICAL"
      }]},
      "configurations": [{"nodes": [{"cpeMatch": [{
        "vulnerable": true,
        "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "versionEndExcluding": "2.4.50"
      }]}]}],
      "references": [{"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]}]
    }
  }]
}`
}

// ---------------------------------------------------------------------------
// Fake OpenAI-chat LLM
// ---------------------------------------------------------------------------

type e2eChatToolCall struct {
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type e2eChatMessage struct {
	Role       string            `json:"role"`
	Content    string            `json:"content"`
	ToolCalls  []e2eChatToolCall `json:"tool_calls"`
	ToolCallID string            `json:"tool_call_id"`
}

type e2eChatRequest struct {
	Model    string           `json:"model"`
	Messages []e2eChatMessage `json:"messages"`
	Stream   bool             `json:"stream"`
}

type e2eRecordedLLMRequest struct {
	Path string
	Auth string
	Body []byte
}

type e2eFakeLLM struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	requests []e2eRecordedLLMRequest
	respond  func(w http.ResponseWriter, idx int)
}

func (f *e2eFakeLLM) serveHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Errorf("fake llm: read body: %v", err)
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	idx := len(f.requests)
	f.requests = append(f.requests, e2eRecordedLLMRequest{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: raw})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	f.respond(w, idx)
}

func (f *e2eFakeLLM) requestsSnapshotBody(idx int) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if idx < 0 || idx >= len(f.requests) {
		return nil
	}
	return f.requests[idx].Body
}

func (f *e2eFakeLLM) snapshot() []e2eRecordedLLMRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]e2eRecordedLLMRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func writeE2EChatSSE(w http.ResponseWriter, chunks ...any) {
	for _, chunk := range chunks {
		b, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

func e2eTextChunks(text string) []any {
	mid := len(text) / 2
	if mid == 0 {
		mid = len(text)
	}
	return []any{
		map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"content": text[:mid]}}}},
		map[string]any{"choices": []any{map[string]any{
			"delta":         map[string]any{"content": text[mid:]},
			"finish_reason": "stop",
		}}},
		map[string]any{"choices": []any{}, "usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20}},
	}
}

func e2eToolCallChunks(id, name, args string) []any {
	return []any{
		map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
			"tool_calls": []any{map[string]any{
				"index": 0,
				"id":    id,
				"function": map[string]any{
					"name":      name,
					"arguments": args,
				},
			}},
		}}}},
		map[string]any{"choices": []any{map[string]any{
			"delta":         map[string]any{},
			"finish_reason": "tool_calls",
		}}},
		map[string]any{"choices": []any{}, "usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 15}},
	}
}

type e2eRouter struct {
	profile domain.ProviderProfile
	creds   providers.Credentials
	model   string
}

func (r *e2eRouter) Route(context.Context, domain.Run, string) (engine.RouteResult, error) {
	return engine.RouteResult{Profile: r.profile, Creds: r.creds, Model: r.model}, nil
}

func waitForE2ERun(t *testing.T, ctx context.Context, st *store.Store, runID string, want domain.RunStatus) *domain.Run {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		run, err := st.GetRun(ctx, runID)
		require.NoError(t, err)
		if run.Status == want {
			return run
		}
		if run.Status == domain.RunFailed {
			t.Fatalf("run failed while waiting for %s: %s", want, run.Error)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for run status %s (got %s, error=%q)", want, run.Status, run.Error)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForE2EJobs(t *testing.T, ctx context.Context, st *store.Store) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var done, failed int
		err := st.DB().QueryRowContext(ctx,
			`SELECT COALESCE(SUM(CASE WHEN status='done' THEN 1 ELSE 0 END),0),
			        COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0)
			 FROM jobs`).Scan(&done, &failed)
		require.NoError(t, err)
		if failed > 0 {
			t.Fatalf("expected no failed jobs, got %d", failed)
		}
		if done >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for done jobs (got %d)", done)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func seedE2EStore(t *testing.T, ctx context.Context, now time.Time, upstream *e2eUpstream, sealer *secrets.Sealer) *store.Store {
	t.Helper()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "e2e.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID:           e2eEngagementID,
		Name:         "E2E CVE Research Engagement",
		Client:       "Acme",
		ContractRef:  "CTR-E2E",
		AuthorizedBy: "Operator",
		Status:       domain.EngagementActive,
		ValidFrom:    now.Add(-time.Hour),
		ValidTo:      now.Add(24 * time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-e2e-domain", EngagementID: e2eEngagementID, Type: domain.ScopeDomain,
		Value: e2eTargetHost, Ports: "80,443", Note: "e2e target", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-e2e-ip", EngagementID: e2eEngagementID, Type: domain.ScopeIP,
		Value: e2eTargetIP, Note: "e2e target ip", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID:          e2eEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"passive"},
		AllowedPacksTools:     []string{"cve-research"},
		AutoWebResearch:       true,
		CVEWatchEnabled:       true,
		DefaultBudgetTokens:   200000,
		UpdatedAt:             now,
	}))
	require.NoError(t, st.UpsertIntelSettings(ctx, domain.IntelSettings{
		EnabledSourcesJSON:    `[]`,
		CacheTTLSec:           3600,
		FreshSinceDays:        7,
		AutoWebResearch:       true,
		WatchIntervalHours:    24,
		ResearchAllowlistJSON: `["127.0.0.1"]`,
		DefaultQuotaPerMinute: 30,
		UpdatedAt:             now,
	}))

	sealed := func(key string) []byte {
		if key == "" {
			return nil
		}
		b, err := sealer.Seal([]byte(key))
		require.NoError(t, err)
		return b
	}
	providersToCreate := []domain.IntelProvider{
		{ID: "prov-nvd", Kind: domain.IntelProviderNVD, BaseURL: upstream.srv.URL + "/nvd", APIKeyEncrypted: sealed(e2eNVDKey), Enabled: true},
		{ID: "prov-kev", Kind: domain.IntelProviderKEV, BaseURL: upstream.srv.URL + "/kev.json", Enabled: true},
		{ID: "prov-epss", Kind: domain.IntelProviderEPSS, BaseURL: upstream.srv.URL + "/epss", Enabled: true},
		{ID: "prov-osv", Kind: domain.IntelProviderOSV, BaseURL: upstream.srv.URL + "/osv", Enabled: true},
		{ID: "prov-ghsa", Kind: domain.IntelProviderGitHub, BaseURL: upstream.srv.URL + "/ghsa", Enabled: true},
		{ID: "prov-brave", Kind: domain.IntelProviderSearchBrave, BaseURL: upstream.srv.URL + "/brave", APIKeyEncrypted: sealed(e2eBraveKey), Enabled: true},
	}
	for _, p := range providersToCreate {
		p.ConfigJSON = "{}"
		p.CreatedAt = now
		p.UpdatedAt = now
		require.NoError(t, st.CreateIntelProvider(ctx, p))
	}
	return st
}

func newE2EIntelClient(t *testing.T, upstream *e2eUpstream) *intel.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(upstream.srv.Certificate())
	return &intel.Client{
		HTTP: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			},
		},
		AllowPrivateHosts: []string{"127.0.0.1"},
	}
}

func e2ePlanJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.PlanResult{
		Rationale: "Research CVE intel for the observed technology",
		AddNodes: []agents.PlanNode{{
			Title:           "Recon CVE research",
			AgentRole:       agents.RoleRecon,
			Instructions:    "Map observed technology to CVEs and fetch a web advisory",
			ToolIntent:      []string{"tech_to_cve", "cve_fresh", "web_search", "web_fetch"},
			ExpectedOutput:  "CVE research summary with citations",
			SuccessCriteria: "intel tools executed and summary recorded",
		}},
	})
	require.NoError(t, err)
	return string(b)
}

func e2eReplanJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.PlanResult{
		Rationale: "Depth escalation for the remaining candidate finding",
		AddNodes: []agents.PlanNode{{
			Title:           "Depth check",
			AgentRole:       agents.RoleRecon,
			Instructions:    "Confirm whether the candidate finding needs further escalation",
			ToolIntent:      []string{},
			ExpectedOutput:  "Short depth verdict",
			SuccessCriteria: "verdict recorded",
		}},
	})
	require.NoError(t, err)
	return string(b)
}

func e2eReplanReportJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.AgentReport{
		Status:       agents.ReportStatusDone,
		Summary:      "Depth check complete; no additional escalation required",
		Observations: []string{"candidate finding already carries its evidence"},
	})
	require.NoError(t, err)
	return string(b)
}

func e2eReportJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(agents.AgentReport{
		Status:       agents.ReportStatusDone,
		Summary:      "Mapped Apache HTTP Server 2.4.49 to CVE-2021-41773 and fetched an advisory",
		Observations: []string{"Apache HTTP Server 2.4.49 matches CVE-2021-41773", "Web advisory fetched as untrusted artifact"},
		ObservedTech: []agents.AgentObservedTech{{Name: "Apache HTTP Server", Vendor: "Apache", Version: "2.4.49"}},
		Hypotheses:   []string{"Target may run an unpatched Apache HTTP Server 2.4.49"},
		Findings: []agents.AgentFinding{{
			Title:       "Apache HTTP Server 2.4.49 CVE-2021-41773 candidate",
			Severity:    "high",
			Evidence:    "tech_to_cve returned CVE-2021-41773 with CVSS 9.8",
			Impact:      "Path traversal may expose files outside document root",
			Remediation: "Upgrade Apache HTTP Server to 2.4.50 or later",
			Confidence:  "medium",
		}},
		Artifacts:    []string{"web-advisory-artifact"},
		ProposedNext: []string{"Verify affected files and version exposure"},
	})
	require.NoError(t, err)
	return string(b)
}

// TestCVEResearchE2ESecurityFlow drives the real engine/worker, SQLite store,
// intel service, web research service and fake upstream HTTP servers through
// tech_to_cve → cve_fresh → web_search → web_fetch → report/case item, then
// asserts cache/stale/quota/retry behavior and secret/target leak invariants.
func TestCVEResearchE2ESecurityFlow(t *testing.T) {
	ctx := context.Background()
	start := time.Now().UTC().Truncate(time.Second)
	clock := &e2eClock{t: start}
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	upstream := newE2EUpstream(t, start)
	client := newE2EIntelClient(t, upstream)
	st := seedE2EStore(t, ctx, start, upstream, sealer)

	artStore := &artifacts.Store{
		Records: st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     clock.Now,
	}
	intelSvc := intel.NewService(st, sealer, client, clock.Now)
	var sleepMu sync.Mutex
	var sleeps []time.Duration
	intelSvc.Sleep = func(_ context.Context, d time.Duration) error {
		sleepMu.Lock()
		sleeps = append(sleeps, d)
		sleepMu.Unlock()
		return nil
	}
	webSvc := &intel.WebResearchService{
		Intel:     intelSvc,
		Store:     st,
		Artifacts: artStore,
		Client:    client,
		Now:       clock.Now,
	}
	internalTools := inteltools.NewInternalTools(intelSvc, webSvc)

	// Fake LLM script: planner → 4 internal tool calls → worker report → reporter.
	plan := e2ePlanJSON(t)
	report := e2eReportJSON(t)
	webFetchURL := upstream.srv.URL + "/advisory"
	searchQuery := e2eTargetHost + " " + e2eTargetIP + " " + e2eTargetEmail + " Apache 2.4.49 CVE-2021-41773 password=" + e2ePassword + " " + e2eQueryToken
	llm := &e2eFakeLLM{t: t}
	llm.respond = func(w http.ResponseWriter, idx int) {
		if os.Getenv("E2E_DEBUG_LLM") != "" {
			var dbg struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.Unmarshal(llm.requestsSnapshotBody(idx), &dbg)
			head := ""
			if len(dbg.Messages) > 0 {
				head = dbg.Messages[0].Role + ":" + dbg.Messages[0].Content
			}
			tail := ""
			if len(dbg.Messages) > 1 {
				m := dbg.Messages[len(dbg.Messages)-1]
				tail = m.Role + ":" + m.Content
			}
			t.Logf("LLM request #%d msgs=%d first=%.90q last=%.90q", idx, len(dbg.Messages), head, tail)
		}
		switch idx {
		case 0:
			writeE2EChatSSE(w, e2eTextChunks(plan)...)
		case 1:
			writeE2EChatSSE(w, e2eToolCallChunks("call-tech", "tech_to_cve", `{"technologies":[{"name":"Apache HTTP Server","vendor":"Apache","version":"2.4.49"}]}`)...)
		case 2:
			writeE2EChatSSE(w, e2eToolCallChunks("call-fresh", "cve_fresh", `{"since_days":7,"match_observed_tech":true,"observed_tech":[{"name":"Apache HTTP Server","vendor":"Apache","version":"2.4.49"}],"limit":10}`)...)
		case 3:
			args, _ := json.Marshal(map[string]any{"query": searchQuery, "max_results": 3})
			writeE2EChatSSE(w, e2eToolCallChunks("call-websearch", "web_search", string(args))...)
		case 4:
			args, _ := json.Marshal(map[string]any{"url": webFetchURL})
			writeE2EChatSSE(w, e2eToolCallChunks("call-webfetch", "web_fetch", string(args))...)
		case 5:
			writeE2EChatSSE(w, e2eTextChunks(report)...)
		case 6, 8, 10:
			// Depth-escalation replan: the worker report leaves a candidate
			// finding, so the engine injects one planner node per round
			// (capped at maxDepthReplans=3). Add a single node with no tool
			// intent so the follow-up turn just reports.
			writeE2EChatSSE(w, e2eTextChunks(e2eReplanJSON(t))...)
		case 7, 9, 11:
			writeE2EChatSSE(w, e2eTextChunks(e2eReplanReportJSON(t))...)
		case 12:
			writeE2EChatSSE(w, e2eTextChunks("CVE research completed for Apache HTTP Server 2.4.49 with citations.")...)
		default:
			t.Errorf("unexpected fake LLM request #%d", idx)
			http.Error(w, "unexpected request", http.StatusInternalServerError)
		}
	}
	llm.srv = httptest.NewServer(http.HandlerFunc(llm.serveHTTP))
	t.Cleanup(llm.srv.Close)

	q := queue.NewSQLite(st.DB())
	gwClient := gateway.New(providers.NewRegistry(), st)
	agentSet := agents.NewSet(gwClient)
	router := &e2eRouter{
		profile: domain.ProviderProfile{
			ID:           "profile-e2e",
			Name:         "Fake LLM",
			Protocol:     domain.ProtocolOpenAIChat,
			BaseURL:      llm.srv.URL + "/v1",
			DefaultModel: "fake-model",
			Status:       "active",
		},
		creds: providers.Credentials{APIKey: e2eLLMKey},
		model: "fake-model",
	}
	eng := engine.New(engine.Config{
		Store:         st,
		Queue:         q,
		Agents:        agentSet,
		Tools:         nil,
		Router:        router,
		WorkerID:      "e2e-worker",
		InternalTools: internalTools,
		WatchIntel:    intelSvc,
	})
	eng.ControlPollInterval = 10 * time.Millisecond

	logBuf := &e2eSyncBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	loopCtx, cancelLoop := context.WithCancel(ctx)
	loop := engine.NewWorkerLoop(eng, logger)
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = 20 * time.Millisecond
	loopErr := make(chan error, 1)
	go func() { loopErr <- loop.Run(loopCtx) }()
	t.Cleanup(func() {
		cancelLoop()
		select {
		case err := <-loopErr:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("worker loop did not stop")
		}
	})

	run, err := eng.StartRun(ctx, e2eEngagementID, "Research CVEs for observed technology", domain.OriginAPI, "")
	require.NoError(t, err)
	waitForE2ERun(t, ctx, st, run.ID, domain.RunCompleted)
	waitForE2EJobs(t, ctx, st)

	// --- Engine flow assertions -------------------------------------------
	invocations, err := st.ListToolInvocationsByRun(ctx, run.ID)
	require.NoError(t, err)
	toolNames := make([]string, 0, len(invocations))
	invByName := map[string]domain.ToolInvocation{}
	wantRisk := map[string]string{
		"tech_to_cve": "low", "cve_fresh": "low",
		"web_search": "medium", "web_fetch": "medium",
	}
	for _, inv := range invocations {
		toolNames = append(toolNames, inv.ToolName)
		invByName[inv.ToolName] = inv
		require.Equal(t, domain.InvocationDone, inv.Status, inv.ToolName)
		require.Equal(t, wantRisk[inv.ToolName], inv.Risk, inv.ToolName)
	}
	require.ElementsMatch(t, []string{"tech_to_cve", "cve_fresh", "web_search", "web_fetch"}, toolNames)

	// Report/case items persisted (note + finding).
	items, err := st.ListCaseItemsByRun(ctx, run.ID)
	require.NoError(t, err)
	var hasReport, hasFinding bool
	for _, item := range items {
		switch item.Kind {
		case domain.CaseNote:
			if item.Title == "Report" {
				hasReport = true
			}
		case domain.CaseFinding:
			if strings.Contains(item.Title, "CVE-2021-41773") {
				hasFinding = true
			}
		}
	}
	require.True(t, hasReport, "expected reporter case item")
	require.True(t, hasFinding, "expected worker finding case item")

	// Events: hash chain valid, observed_tech emitted, audit events sanitized.
	require.NoError(t, st.VerifyEventChain(ctx))
	events, err := st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	var observedTechFound, webSearchAudit, webFetchAudit bool
	var webSearchPayload, webFetchPayload map[string]any
	for _, ev := range events {
		switch ev.Kind {
		case engine.EventObservedTech:
			var p struct {
				ObservedTech []intel.TechSpec `json:"observed_tech"`
			}
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
			require.NotEmpty(t, p.ObservedTech)
			observedTechFound = true
		case "web_search":
			webSearchAudit = true
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &webSearchPayload))
		case "web_fetch":
			webFetchAudit = true
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &webFetchPayload))
		}
	}
	require.True(t, observedTechFound, "expected observed_tech event")
	require.True(t, webSearchAudit, "expected web_search audit event")
	require.True(t, webFetchAudit, "expected web_fetch audit event")
	sanitizedQuery, _ := webSearchPayload["query"].(string)
	require.NotEmpty(t, sanitizedQuery)
	require.Contains(t, sanitizedQuery, "Apache")
	require.Contains(t, sanitizedQuery, "2.4.49")
	require.Contains(t, sanitizedQuery, "CVE-2021-41773")
	for _, forbidden := range []string{e2eTargetHost, e2eTargetIP, e2eTargetEmail, e2ePassword, e2eQueryToken, e2eBraveKey, e2eNVDKey} {
		require.NotContains(t, sanitizedQuery, forbidden)
	}

	// --- web_fetch untrusted artifact + citation ---------------------------
	fetchInv := invByName["web_fetch"]
	require.NotEmpty(t, fetchInv.StdoutArtifactID)
	art, err := st.GetArtifact(ctx, fetchInv.StdoutArtifactID)
	require.NoError(t, err)
	require.Equal(t, string(domain.ArtifactUntrusted), string(art.Trust))
	require.Equal(t, "text/html; charset=utf-8", art.MediaType)
	rawBody, _, err := artStore.Read(ctx, art.ID, 1<<20)
	require.NoError(t, err)
	sum := sha256.Sum256(rawBody)
	sha := hex.EncodeToString(sum[:])
	require.Equal(t, sha, art.SHA256)
	require.Equal(t, sha, webFetchPayload["sha256"])
	require.Equal(t, sha, webFetchPayload["citation_sha256"])
	require.Equal(t, fetchInv.StdoutArtifactID, webFetchPayload["artifact_id"])
	require.Contains(t, string(rawBody), "Apache HTTP Server 2.4.49")

	// Normalized tool output messages contain citation + sanitized snippet;
	// script content must not appear in extracted text.
	threads, err := st.DB().QueryContext(ctx, `SELECT content_json FROM agent_messages ORDER BY created_at`)
	require.NoError(t, err)
	var allMessages strings.Builder
	for threads.Next() {
		var content string
		require.NoError(t, threads.Scan(&content))
		allMessages.WriteString(content)
		allMessages.WriteString("\n")
	}
	require.NoError(t, threads.Err())
	require.NoError(t, threads.Close())
	msgText := allMessages.String()
	require.Contains(t, msgText, "UNTRUSTED")
	require.Contains(t, msgText, "fetched_at")
	// AgentMessage.ContentJSON JSON-escapes the embedded tool output JSON.
	require.Regexp(t, `fetched_at\\":\\"20[0-9]{2}-`, msgText)
	require.Contains(t, msgText, "citation")
	require.Contains(t, msgText, sha)
	require.NotContains(t, msgText, "xss-script-token")
	// Web search provider echo (api key, target email, password) must be
	// redacted from persisted tool output and messages.
	require.NotContains(t, msgText, e2eBraveKey)
	require.NotContains(t, msgText, e2eTargetEmail)
	require.NotContains(t, msgText, e2ePassword)
	require.NotContains(t, msgText, e2eQueryToken)

	// --- Cache hit: second tech_to_cve call does not hit upstream ----------
	before := upstream.counts()
	techReq := intel.TechRequest{Technologies: []intel.TechSpec{{Name: "Apache HTTP Server", Vendor: "Apache", Version: "2.4.49"}}}
	cached, err := intelSvc.TechToCVE(ctx, techReq)
	require.NoError(t, err)
	require.False(t, cached.Stale)
	require.NotEmpty(t, cached.Candidates)
	require.Equal(t, "CVE-2021-41773", cached.Candidates[0].CVEID)
	after := upstream.counts()
	require.Equal(t, before["nvd"], after["nvd"], "cache hit must not query NVD again")
	require.Equal(t, before["epss"], after["epss"], "cache hit must not query EPSS again")
	require.Equal(t, before["brave"], after["brave"], "cache hit must not query web search again")

	// --- Stale fallback on source failure after TTL expiry ------------------
	clock.Advance(2 * time.Hour)
	upstream.setNVDMode("fail", 0)
	staleRes, err := intelSvc.TechToCVE(ctx, techReq)
	require.NoError(t, err)
	require.True(t, staleRes.Stale, "expired cache should be returned stale on upstream failure")
	require.NotEmpty(t, staleRes.Candidates)
	require.Equal(t, "CVE-2021-41773", staleRes.Candidates[0].CVEID)

	// --- Retry-After behavior on 429 without cache --------------------------
	upstream.setNVDMode("retry", 1)
	sleepMu.Lock()
	sleeps = nil
	sleepMu.Unlock()
	retryRes, err := intelSvc.TechToCVE(ctx, intel.TechRequest{Technologies: []intel.TechSpec{{Name: "Retry Apache", Version: "1.0"}}})
	require.NoError(t, err)
	require.False(t, retryRes.Stale)
	sleepMu.Lock()
	gotSleeps := append([]time.Duration(nil), sleeps...)
	sleepMu.Unlock()
	require.Contains(t, gotSleeps, time.Second, "service must honor Retry-After: 1")
	upstream.setNVDMode("ok", 0)

	// --- Per-source quota enforcement (independent from target rate bucket) -
	settings, err := st.GetIntelSettings(ctx)
	require.NoError(t, err)
	settings.DefaultQuotaPerMinute = 1
	require.NoError(t, st.UpsertIntelSettings(ctx, *settings))
	before = upstream.counts()
	_, err = intelSvc.AdvisorySearch(ctx, intel.AdvisoryRequest{Ecosystem: "npm", Package: "package-one", Version: "1.0.0"})
	require.NoError(t, err)
	_, err = intelSvc.AdvisorySearch(ctx, intel.AdvisoryRequest{Ecosystem: "npm", Package: "package-two", Version: "1.0.0"})
	require.Error(t, err)
	var quotaErr *intel.QuotaError
	require.ErrorAs(t, err, &quotaErr)
	require.Equal(t, 1, quotaErr.Limit)
	require.GreaterOrEqual(t, quotaErr.RetryAfter, time.Duration(0))
	afterQuota := upstream.counts()
	require.Equal(t, before["osv"]+1, afterQuota["osv"], "quota rejection must not issue another OSV request")
	require.Equal(t, before["ghsa"]+1, afterQuota["ghsa"], "quota rejection must not issue another GitHub request")
	// --- Upstream request assertions: target identifiers/keys never sent ----
	reqs := upstream.snapshotRequests()
	require.NotEmpty(t, reqs)
	var sawBrave, sawNVD bool
	for _, req := range reqs {
		combined := req.Path + "?" + req.RawQuery + "\n" + req.Body
		for _, forbidden := range []string{e2eTargetHost, e2eTargetIP, e2eTargetEmail, e2ePassword, e2eQueryToken, e2eBraveKey, e2eNVDKey} {
			require.NotContains(t, combined, forbidden, "upstream request %s?%s leaked %q", req.Path, req.RawQuery, forbidden)
		}
		switch {
		case strings.HasPrefix(req.Path, "/nvd"):
			sawNVD = true
			require.Equal(t, e2eNVDKey, req.Header.Get("apiKey"), "NVD key must travel only in the apiKey header")
			require.Equal(t, "", req.Query.Get("apiKey"))
			require.NotContains(t, req.Query.Get("keywordSearch"), e2eTargetHost)
		case strings.HasPrefix(req.Path, "/brave/"):
			sawBrave = true
			require.Equal(t, e2eBraveKey, req.Header.Get("X-Subscription-Token"), "search key must travel only in the provider header")
			require.Empty(t, req.Header.Get("Authorization"))
			q := req.Query.Get("q")
			require.Contains(t, q, "Apache")
			require.Contains(t, q, "CVE-2021-41773")
			require.NotContains(t, q, e2eTargetHost)
			require.NotContains(t, q, e2eTargetIP)
			require.NotContains(t, q, e2eTargetEmail)
			require.NotContains(t, q, e2ePassword)
			require.NotContains(t, q, e2eBraveKey)
		}
	}
	require.True(t, sawBrave, "expected a sanitized web_search request")
	require.True(t, sawNVD, "expected NVD requests")

	// --- Secret leak checks: logs, prompts, events, artifacts, DB, providers
	dbText := dumpDBText(t, ctx, st)
	// Scope/target authorization config legitimately stores the target
	// hostname/IP, and the grounded operator report embeds its scope section;
	// all other runtime/audit/message/invocation tables must not.
	runtimeDBText := dumpRuntimeDBText(t, ctx, st, map[string]bool{
		"engagements":         true,
		"scope_rules":         true,
		"engagement_policies": true,
	})
	// Artifact content/files must not contain provider keys or target/query
	// identifiers.
	var allArtifacts []string
	require.NoError(t, filepath.WalkDir(artStore.Dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		allArtifacts = append(allArtifacts, string(data))
		return nil
	}))
	secretsAndTarget := []string{
		e2eNVDKey, e2eBraveKey, e2eLLMKey,
		e2eTargetHost, e2eTargetIP, e2eTargetEmail, e2ePassword, e2eQueryToken,
	}
	for _, forbidden := range secretsAndTarget {
		require.NotContains(t, logBuf.String(), forbidden, "log leaked %q", forbidden)
		require.NotContains(t, msgText, forbidden, "agent messages leaked %q", forbidden)
		require.NotContains(t, runtimeDBText, forbidden, "database runtime text leaked %q", forbidden)
		for _, req := range llm.snapshot() {
			require.NotContains(t, string(req.Body), forbidden, "LLM request body leaked %q", forbidden)
		}
		for _, ev := range events {
			require.NotContains(t, ev.PayloadJSON, forbidden, "event %s leaked %q", ev.Kind, forbidden)
		}
		for _, art := range allArtifacts {
			require.NotContains(t, art, forbidden, "artifact content leaked %q", forbidden)
		}
	}
	// Provider keys plus query credentials/email must not appear anywhere in
	// the DB, including config; target hostname/IP only appear in the
	// legitimate engagement scope configuration checked separately above.
	for _, key := range []string{e2eNVDKey, e2eBraveKey, e2eLLMKey, e2eTargetEmail, e2ePassword, e2eQueryToken} {
		require.NotContains(t, dbText, key, "database text leaked %q", key)
	}

	// Provider keys are encrypted at rest and decryptable with the sealer.
	for _, tc := range []struct {
		kind domain.IntelProviderKind
		key  string
	}{
		{domain.IntelProviderNVD, e2eNVDKey},
		{domain.IntelProviderSearchBrave, e2eBraveKey},
	} {
		var enc []byte
		err := st.DB().QueryRowContext(ctx, `SELECT api_key_encrypted FROM intel_providers WHERE kind=?`, string(tc.kind)).Scan(&enc)
		require.NoError(t, err)
		require.NotEmpty(t, enc)
		require.NotEqual(t, tc.key, string(enc))
		require.NotContains(t, string(enc), tc.key)
		plain, err := sealer.Open(enc)
		require.NoError(t, err)
		require.Equal(t, tc.key, string(plain))
	}
}

// dumpDBText concatenates all non-binary table values so tests can assert no
// plaintext secret landed in any persisted column.
func dumpDBText(t *testing.T, ctx context.Context, st *store.Store) string {
	t.Helper()
	return dumpDBTextExcluding(t, ctx, st, nil)
}

func dumpDBTextExcluding(t *testing.T, ctx context.Context, st *store.Store, skip map[string]bool) string {
	t.Helper()
	return dumpDBTextFiltered(t, ctx, st, skip, false)
}

// dumpRuntimeDBText additionally excludes report-kind case items, report node
// outputs and final graph snapshots from the runtime leak check because the
// grounded operator report intentionally embeds the engagement scope and
// authorization section.
func dumpRuntimeDBText(t *testing.T, ctx context.Context, st *store.Store, skip map[string]bool) string {
	t.Helper()
	return dumpDBTextFiltered(t, ctx, st, skip, true)
}

func stringValue(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case []byte:
		return string(x), true
	}
	return "", false
}

func dumpDBTextFiltered(t *testing.T, ctx context.Context, st *store.Store, skip map[string]bool, skipReportItems bool) string {
	t.Helper()
	rows, err := st.DB().QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'goose_%'`)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())

	var out strings.Builder
	for _, table := range tables {
		if skip[table] {
			continue
		}
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		data, err := st.DB().QueryContext(ctx, `SELECT * FROM `+quoted)
		require.NoError(t, err)
		cols, err := data.Columns()
		require.NoError(t, err)
		contentIdx, typeIdx := -1, -1
		if table == "case_items" {
			for i, c := range cols {
				if c == "content_json" {
					contentIdx = i
				}
			}
		}
		if table == "nodes" {
			for i, c := range cols {
				if c == "type" {
					typeIdx = i
				}
			}
		}
		if skipReportItems && table == "graph_snapshots" {
			// Final snapshots embed the report node output (including the
			// grounded scope section) by design.
			require.NoError(t, data.Close())
			continue
		}
		for data.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			require.NoError(t, data.Scan(ptrs...))
			if skipReportItems && contentIdx >= 0 {
				if content, ok := stringValue(vals[contentIdx]); ok {
					var header struct {
						ReportKind string `json:"report_kind"`
					}
					if json.Unmarshal([]byte(content), &header) == nil && header.ReportKind == "report" {
						continue
					}
				}
			}
			if skipReportItems && typeIdx >= 0 {
				if typ, ok := stringValue(vals[typeIdx]); ok && typ == "report" {
					continue
				}
			}
			for _, v := range vals {
				switch x := v.(type) {
				case nil:
				case []byte:
					out.Write(x)
				case string:
					out.WriteString(x)
				default:
					fmt.Fprint(&out, x)
				}
				out.WriteByte('\n')
			}
		}
		require.NoError(t, data.Err())
		require.NoError(t, data.Close())
	}
	return out.String()
}
