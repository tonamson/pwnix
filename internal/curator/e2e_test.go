package curator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/api"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/curator"
	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
	"rtresearch/internal/kb"
	"rtresearch/internal/kbtools"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/queue"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

// ---------------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------------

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

var e2eNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

type e2eIntelAdapter struct {
	mu    sync.Mutex
	calls map[string]int

	nvdQueries []intel.NVDQuery
	apiKeys    []string
	ghsaTokens []string

	nvdFn       func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error)
	nvdBatchFn  func(ctx context.Context, ids []string, apiKey string) ([]intel.CVERecord, error)
	ghsaFn      func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error)
	kevFn       func(ctx context.Context) ([]intel.KEVEntry, error)
	epssFn      func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error)
	exploitDBFn func(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error)
	cveListFn   func(ctx context.Context, ids []string) ([]intel.CVERecord, error)
	osvFn       func(ctx context.Context, ecosystem, pkg, version string) ([]intel.CVERecord, error)
}

func newE2EIntelAdapter() *e2eIntelAdapter {
	return &e2eIntelAdapter{calls: map[string]int{}}
}

func (f *e2eIntelAdapter) bump(name string) {
	f.mu.Lock()
	f.calls[name]++
	f.mu.Unlock()
}

func (f *e2eIntelAdapter) SearchNVD(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
	f.bump("SearchNVD")
	f.mu.Lock()
	f.nvdQueries = append(f.nvdQueries, q)
	if apiKey != "" {
		f.apiKeys = append(f.apiKeys, apiKey)
	}
	fn := f.nvdFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, apiKey)
	}
	return []intel.CVERecord{}, 0, nil
}

func (f *e2eIntelAdapter) GetNVDBatch(ctx context.Context, ids []string, apiKey string) ([]intel.CVERecord, error) {
	f.bump("GetNVDBatch")
	f.mu.Lock()
	fn := f.nvdBatchFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ids, apiKey)
	}
	return nil, nil
}

func (f *e2eIntelAdapter) GetCVEs(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
	f.bump("GetCVEs")
	f.mu.Lock()
	fn := f.cveListFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ids)
	}
	return nil, nil
}

func (f *e2eIntelAdapter) QueryOSV(ctx context.Context, ecosystem, pkg, version string) ([]intel.CVERecord, error) {
	f.bump("QueryOSV")
	f.mu.Lock()
	fn := f.osvFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ecosystem, pkg, version)
	}
	return nil, nil
}

func (f *e2eIntelAdapter) SearchGHSA(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
	f.bump("SearchGHSA")
	f.mu.Lock()
	if token != "" {
		f.ghsaTokens = append(f.ghsaTokens, token)
	}
	fn := f.ghsaFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, token)
	}
	return nil, nil
}

func (f *e2eIntelAdapter) FetchKEV(ctx context.Context) ([]intel.KEVEntry, error) {
	f.bump("FetchKEV")
	f.mu.Lock()
	fn := f.kevFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil, nil
}

func (f *e2eIntelAdapter) FetchEPSSBatch(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
	f.bump("FetchEPSSBatch")
	f.mu.Lock()
	fn := f.epssFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ids)
	}
	return nil, nil
}

func (f *e2eIntelAdapter) SearchExploitDB(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error) {
	f.bump("SearchExploitDB")
	f.mu.Lock()
	fn := f.exploitDBFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q)
	}
	return nil, nil
}

type e2eGateway struct {
	mu            sync.Mutex
	calls         []gateway.CallRequest
	handler       func(ctx context.Context, req gateway.CallRequest, idx int) (gateway.CallResult, error)
	recordUsage   bool
	tokensPerCall int
	store         *store.Store
	now           func() time.Time
}

func (g *e2eGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.mu.Lock()
	idx := len(g.calls)
	g.calls = append(g.calls, req)
	h := g.handler
	rec := g.recordUsage
	tokens := g.tokensPerCall
	st := g.store
	now := g.now
	g.mu.Unlock()

	var res gateway.CallResult
	var err error
	if h != nil {
		res, err = h(ctx, req, idx)
	} else {
		res = gateway.CallResult{Text: e2eExtractionText("CVE-2026-0000", "Acme Example Server RCE.")}
	}
	if err != nil {
		return res, err
	}
	if rec && st != nil {
		if now == nil {
			now = time.Now
		}
		in := tokens / 2
		out := tokens - in
		id, uerr := st.InsertUsage(ctx, domain.UsageRecord{
			RunID:             req.RunID,
			NodeID:            req.NodeID,
			AgentRole:         req.AgentRole,
			ProviderProfileID: "e2e-profile",
			Protocol:          domain.ProtocolOpenAIChat,
			Model:             req.Req.Model,
			InputTokens:       in,
			OutputTokens:      out,
			TotalTokens:       tokens,
			CreatedAt:         now(),
		})
		if uerr != nil {
			return res, uerr
		}
		res.UsageRecordID = id
	}
	return res, nil
}

func (g *e2eGateway) setHandler(h func(ctx context.Context, req gateway.CallRequest, idx int) (gateway.CallResult, error)) {
	g.mu.Lock()
	g.handler = h
	g.mu.Unlock()
}

func (g *e2eGateway) requests() []gateway.CallRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]gateway.CallRequest, len(g.calls))
	copy(out, g.calls)
	return out
}

func (g *e2eGateway) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.calls)
}

type e2eRouter struct {
	profile domain.ProviderProfile
	creds   providers.Credentials
	model   string
}

func (r *e2eRouter) Route(context.Context, domain.Run, string) (engine.RouteResult, error) {
	return engine.RouteResult{Profile: r.profile, Creds: r.creds, Model: r.model}, nil
}

type e2eFailToolRunner struct {
	t *testing.T
}

func (r *e2eFailToolRunner) Execute(context.Context, toolexec.ExecuteRequest) (toolexec.ExecuteResult, error) {
	r.t.Errorf("sandbox tool runner must never be called for KB tools")
	return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type e2eEnv struct {
	t         *testing.T
	ctx       context.Context
	dir       string
	clock     *e2eClock
	st        *store.Store
	sealer    *secrets.Sealer
	arts      *artifacts.Store
	kb        *kb.Service
	adapter   *e2eIntelAdapter
	intel     *intel.Service
	client    *intel.Client
	gw        *e2eGateway
	pipeline  *curator.Pipeline
	settings  domain.CuratorSettings
	logBuffer *bytes.Buffer
}

func newE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "e2e.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	clock := &e2eClock{t: e2eNow}
	arts := &artifacts.Store{
		Records: st,
		Dir:     filepath.Join(dir, "artifacts"),
		Now:     clock.Now,
	}
	kbSvc := kb.NewService(st, arts, clock.Now)
	client := &intel.Client{
		AllowHTTP:         true,
		AllowPrivateHosts: []string{"127.0.0.1", "localhost"},
		MaxBytes:          2 << 20,
		Now:               clock.Now,
	}
	adapter := newE2EIntelAdapter()
	isvc := intel.NewService(st, sealer, client, clock.Now)
	isvc.Providers = map[domain.IntelProviderKind]intel.Adapter{
		domain.IntelProviderNVD:               adapter,
		domain.IntelProviderKind("cvelistv5"): adapter,
		domain.IntelProviderOSV:               adapter,
		domain.IntelProviderGitHub:            adapter,
		domain.IntelProviderKEV:               adapter,
		domain.IntelProviderEPSS:              adapter,
		domain.IntelProviderExploitDB:         adapter,
	}
	isvc.Sleep = func(context.Context, time.Duration) error { return nil }

	settings := domain.CuratorSettings{
		Enabled:             true,
		IntervalMinutes:     360,
		InitialBackfillDays: 30,
		PendingRecheckDays:  30,
		MaxItemsPerRun:      100,
		TokenBudgetPerRun:   200000,
		ModelRoutingJSON:    "{}",
		EnabledSourcesJSON:  `["nvd_published"]`,
		UpdatedAt:           e2eNow,
	}
	require.NoError(t, st.UpsertCuratorSettings(ctx, settings))

	env := &e2eEnv{
		t: t, ctx: ctx, dir: dir, clock: clock, st: st, sealer: sealer, arts: arts,
		kb: kbSvc, adapter: adapter, intel: isvc, client: client, settings: settings,
	}
	env.gw = &e2eGateway{store: st, now: clock.Now}
	env.pipeline = &curator.Pipeline{
		Store:             st,
		Intel:             isvc,
		Artifacts:         arts,
		Agents:            agents.NewSet(env.gw),
		KB:                kbSvc,
		HTTP:              client,
		Sealer:            sealer,
		Now:               clock.Now,
		ResearchAllowlist: []string{"127.0.0.1", "localhost"},
	}
	return env
}

func (e *e2eEnv) updateSettings(fn func(*domain.CuratorSettings)) {
	e.t.Helper()
	st := e.settings
	if fn != nil {
		fn(&st)
	}
	st.UpdatedAt = e.clock.Now()
	require.NoError(e.t, e.st.UpsertCuratorSettings(e.ctx, st))
	e.settings = st
}

func e2eRecord(now time.Time, cveID string, refs []string) intel.CVERecord {
	return intel.CVERecord{
		CVEID:       cveID,
		ID:          cveID,
		Description: "Acme Example Server allows remote code execution via a crafted request in version 1.0.0 (" + cveID + ").",
		CVSSScore:   9.8,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Severity:    "CRITICAL",
		Published:   now.Add(-24 * time.Hour),
		Updated:     now.Add(-2 * time.Hour),
		CPEs:        []string{"cpe:2.3:a:acme:example_server:1.0.0:*:*:*:*:*:*:*"},
		AffectedProducts: []intel.AffectedProduct{{
			Vendor:   "Acme",
			Product:  "Example Server",
			Versions: []string{"1.0.0"},
			CPEs:     []string{"cpe:2.3:a:acme:example_server:1.0.0:*:*:*:*:*:*:*"},
		}},
		References:  append([]string(nil), refs...),
		Source:      "nvd",
		LicenseNote: "NVD CVE data is public domain (NIST NVD); attribution recommended",
	}
}

func e2eExtractionText(cveID, summary string) string {
	ext := agents.CuratorExtraction{
		Summary:   summary,
		VulnClass: "RCE",
		AffectedProducts: []agents.CuratorAffectedProduct{{
			Vendor: "Acme", Product: "Example Server", Versions: []string{"1.0.0"},
		}},
		Prerequisites:     []string{"Network access to the HTTP service"},
		ExploitationSteps: []string{"Send a crafted request", "Observe command execution"},
		POCSummary:        "Public proof-of-concept sends a crafted HTTP request (" + cveID + ").",
		Detection:         "Inspect logs for anomalous requests.",
		Remediation:       "Upgrade to version 1.0.2.",
		Tags:              []string{"rce", "acme"},
		References:        []string{},
		Confidence:        0.85,
	}
	raw, _ := json.Marshal(ext)
	return string(raw)
}

func startE2EWebServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func e2eRouteServer(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	return startE2EWebServer(t, func(w http.ResponseWriter, r *http.Request) {
		if h, ok := routes[r.URL.Path]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func htmlRoute(html string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, html)
	}
}

func textRoute(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, text)
	}
}

func decodeE2ECounters(t *testing.T, run domain.KBCurationRun) curator.RunCounters {
	t.Helper()
	var c curator.RunCounters
	require.NoError(t, json.Unmarshal([]byte(run.CountersJSON), &c))
	return c
}

func decodeE2EUsage(t *testing.T, run domain.KBCurationRun) curator.RunUsage {
	t.Helper()
	var u curator.RunUsage
	require.NoError(t, json.Unmarshal([]byte(run.UsageJSON), &u))
	return u
}

func e2eToolCall(t *testing.T, exec *kbtools.Default, name, args string) string {
	t.Helper()
	res, err := exec.Execute(context.Background(), kbtools.Request{ToolName: name, Args: json.RawMessage(args)})
	require.NoError(t, err, name)
	require.True(t, json.Valid([]byte(res.Output)), "%s output must be valid JSON", name)
	require.LessOrEqual(t, len(res.Output), kbtools.MaxOutputBytes, "%s output must be capped", name)
	return res.Output
}

func seedE2EAgentEngagement(t *testing.T, env *e2eEnv) string {
	t.Helper()
	const engagementID = "eng-curator-kb-e2e"
	now := env.clock.Now()
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID:           engagementID,
		Name:         "Curator KB E2E Engagement",
		Client:       "Acme",
		ContractRef:  "CTR-CURATOR-KB",
		AuthorizedBy: "Operator",
		Status:       domain.EngagementActive,
		ValidFrom:    now.Add(-time.Hour),
		ValidTo:      now.Add(24 * time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "scope-curator-e2e", EngagementID: engagementID, Type: domain.ScopeDomain,
		Value: "target.example.com", Ports: "80,443", Note: "e2e target", CreatedAt: now,
	}))
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID:          engagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{policy.PackCVEKnowledgeBase},
		AutoWebResearch:       false,
		DefaultBudgetTokens:   200000,
		UpdatedAt:             now,
	}))
	return engagementID
}

func waitForE2ERunStatus(t *testing.T, ctx context.Context, st *store.Store, runID string, want domain.RunStatus) *domain.Run {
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

func waitForE2EJobsDone(t *testing.T, ctx context.Context, st *store.Store) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var failed int
		err := st.DB().QueryRowContext(ctx,
			`SELECT COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) FROM jobs`).Scan(&failed)
		require.NoError(t, err)
		if failed > 0 {
			t.Fatalf("expected no failed jobs, got %d", failed)
		}
		var active int
		err = st.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM jobs WHERE status NOT IN ('done','failed','cancelled')`).Scan(&active)
		require.NoError(t, err)
		if active == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for jobs to drain (active=%d)", active)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func dumpE2EDatabaseText(t *testing.T, ctx context.Context, st *store.Store) string {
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
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		data, qerr := st.DB().QueryContext(ctx, `SELECT * FROM `+quoted)
		require.NoError(t, qerr)
		cols, cerr := data.Columns()
		require.NoError(t, cerr)
		for data.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			require.NoError(t, data.Scan(ptrs...))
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

func e2eArtifactFileContents(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		out = append(out, string(data))
		return nil
	}))
	return out
}

// ---------------------------------------------------------------------------
// End-to-end curation -> KB tools -> agent run -> retention
// ---------------------------------------------------------------------------

func TestCuratorE2ECurationSearchAgentAndRetention(t *testing.T) {
	env := newE2EEnv(t)
	ctx := env.ctx
	now := env.clock.Now()
	env.updateSettings(func(s *domain.CuratorSettings) {
		s.EnabledSourcesJSON = `["nvd_published","kev"]`
		s.MaxItemsPerRun = 50
		s.TokenBudgetPerRun = 100000
	})

	marker := filepath.Join(t.TempDir(), "curator-poc-executed.marker")
	writeupSharedHTML := `<!doctype html><html><head><title>Shared Acme Writeup</title><style>.evil{}</style><script>var xss="script-token"</script></head><body><!-- hidden --><p>Acme Example Server writeup SharedWriteupTerm.</p></body></html>`
	writeupReviewHTML := `<html><head><title>Review Writeup</title></head><body><p>Review writeup content.</p></body></html>`
	writeupIncrementalHTML := `<html><head><title>Incremental Writeup</title></head><body><p>Incremental writeup content.</p></body></html>`
	pocText := "#!/usr/bin/env python3\nprint('proof')\n# touch " + marker + "\n"
	srv := e2eRouteServer(t, map[string]http.HandlerFunc{
		"/writeup-shared":      htmlRoute(writeupSharedHTML),
		"/writeup-review":      htmlRoute(writeupReviewHTML),
		"/writeup-incremental": htmlRoute(writeupIncrementalHTML),
		"/poc.py":              textRoute(pocText),
	})

	recReady := e2eRecord(now, "CVE-2026-8801", []string{srv.URL + "/writeup-shared", srv.URL + "/poc.py"})
	recPending := e2eRecord(now, "CVE-2026-8802", nil)
	recReview := e2eRecord(now, "CVE-2026-8803", []string{srv.URL + "/writeup-review"})
	recIncremental := e2eRecord(now, "CVE-2026-8804", []string{srv.URL + "/writeup-shared"})
	recIncremental.Published = now.Add(30 * time.Minute)
	recIncremental.Updated = now.Add(75 * time.Minute)

	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		if !q.PubStartDate.IsZero() && !q.PubStartDate.Before(now) {
			return []intel.CVERecord{recIncremental}, 1, nil
		}
		return []intel.CVERecord{recReady, recPending, recReview}, 3, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]intel.KEVEntry, error) {
		return []intel.KEVEntry{{
			CVEID: "CVE-2026-8801", Vendor: "Acme", Product: "Example Server",
			DateAdded: now.Add(-24 * time.Hour).Format("2006-01-02"),
		}}, nil
	}
	env.adapter.epssFn = func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
		out := make([]intel.EPSSEntry, 0, len(ids))
		for _, id := range ids {
			out = append(out, intel.EPSSEntry{CVEID: id, EPSS: 0.7, Percentile: 0.9})
		}
		return out, nil
	}

	env.gw.recordUsage = true
	env.gw.tokensPerCall = 100
	env.gw.setHandler(func(ctx context.Context, req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		require.Empty(t, req.Req.Tools, "curator extraction must never be offered tools")
		require.NotContains(t, req.Req.System, "SharedWriteupTerm")
		require.NotContains(t, req.Req.System, "script-token")
		require.NotEmpty(t, req.Req.Messages)
		prompt := req.Req.Messages[0].Content[0].Text
		require.Contains(t, prompt, "<<<UNTRUSTED:")
		require.Contains(t, prompt, "<<<END:")
		if strings.Contains(prompt, "CVE-2026-8803") {
			return gateway.CallResult{Text: `{"summary":"missing required fields","unexpected":"data"}`}, nil
		}
		if strings.Contains(prompt, "CVE-2026-8804") {
			return gateway.CallResult{Text: e2eExtractionText("CVE-2026-8804", "Acme Example Server RCE IncrementalUniqueTerm.")}, nil
		}
		return gateway.CallResult{Text: e2eExtractionText("CVE-2026-8801", "Acme Example Server RCE ReadyUniqueTerm.")}, nil
	})

	// --- Run 1: scheduled curation produces ready / pending / needs_review ---
	run1, err := env.pipeline.Run(ctx, "", "scheduled")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	require.Equal(t, domain.KBCurationTriggerScheduled, run1.Trigger)
	require.False(t, run1.EndedAt.IsZero())
	counters1 := decodeE2ECounters(t, run1)
	assert.Equal(t, 3, counters1.Discovered)
	assert.Equal(t, 3, counters1.Processed)
	assert.Equal(t, 3, counters1.New)
	assert.Equal(t, 1, counters1.Ready)
	assert.Equal(t, 1, counters1.Pending)
	assert.Equal(t, 1, counters1.NeedsReview)
	assert.Equal(t, 3, counters1.Fetched)
	assert.Equal(t, 2, counters1.Sources)
	usage1 := decodeE2EUsage(t, run1)
	assert.Equal(t, int64(400), usage1.Tokens) // 1 ready attempt + 3 invalid review attempts
	assert.Equal(t, 4, usage1.ExtractionAttempts)
	assert.Equal(t, 3, usage1.ExtractionFailures)

	entryReady, err := env.st.GetKBEntry(ctx, "CVE-2026-8801")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, entryReady.CVE.Status)
	assert.True(t, entryReady.CVE.CISAKEV)
	assert.Equal(t, 0.7, entryReady.CVE.EPSSScore)
	assert.Contains(t, entryReady.CVE.Summary, "ReadyUniqueTerm")
	assert.NotEmpty(t, entryReady.CVE.ContentHash)
	assert.Equal(t, now, entryReady.CVE.LastCheckedAt)
	require.Len(t, entryReady.Sources, 2)
	require.Len(t, entryReady.Writeups, 1)
	require.Len(t, entryReady.POCs, 1)
	require.Len(t, entryReady.Products, 1)
	assert.Equal(t, "Acme", entryReady.Products[0].Vendor)
	assert.Equal(t, "Example Server", entryReady.Products[0].Product)
	for _, src := range entryReady.Sources {
		assert.Equal(t, domain.ArtifactUntrusted, src.Trust, src.Kind)
		assert.NotEmpty(t, src.LicenseNote, src.Kind)
		assert.Equal(t, now, src.FetchedAt, src.Kind)
		assert.Len(t, src.SHA256, 64, src.Kind)
		require.NotEmpty(t, src.ArtifactID, src.Kind)
		art, aerr := env.st.GetArtifact(ctx, src.ArtifactID)
		require.NoError(t, aerr)
		assert.Equal(t, domain.ArtifactUntrusted, art.Trust)
		assert.Equal(t, src.SHA256, art.SHA256)
		assert.True(t, strings.HasPrefix(art.Provenance, "curator_fetch:127.0.0.1"), art.Provenance)
	}
	writeupSrc := entryReady.Sources[0]
	for _, src := range entryReady.Sources {
		if src.Kind == "writeup" {
			writeupSrc = src
		}
	}
	pocSrc := entryReady.Sources[1]
	for _, src := range entryReady.Sources {
		if src.Kind == "poc" {
			pocSrc = src
		}
	}
	require.Equal(t, "writeup", writeupSrc.Kind)
	require.Equal(t, "poc", pocSrc.Kind)

	entryPending, err := env.st.GetKBEntry(ctx, "CVE-2026-8802")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusPending, entryPending.CVE.Status)
	assert.Empty(t, entryPending.Sources)
	assert.False(t, entryPending.CVE.HasPOC)
	assert.Equal(t, now, entryPending.CVE.LastCheckedAt)

	entryReview, err := env.st.GetKBEntry(ctx, "CVE-2026-8803")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusNeedsReview, entryReview.CVE.Status)
	assert.Contains(t, entryReview.CVE.Summary, "Curation needs review")
	assert.Len(t, entryReview.Sources, 1)

	// --- KB tools: compact output, citations, untrusted markers, no execution ---
	tools := kbtools.New(env.kb)
	searchOut := e2eToolCall(t, tools, kbtools.ToolKBSearch, `{"query":"Acme Example Server","limit":5}`)
	assert.Contains(t, searchOut, `"cve_id":"CVE-2026-8801"`)
	assert.Contains(t, searchOut, `"untrusted":true`)
	assert.Contains(t, searchOut, `"trust":"untrusted"`)
	assert.Contains(t, searchOut, `"citations"`)
	assert.Contains(t, searchOut, `"license_note"`)
	assert.Contains(t, searchOut, `"freshness_note"`)
	assert.NotContains(t, searchOut, `"exploitation_steps"`, "search output must stay compact")
	assert.NotContains(t, searchOut, "content_hash")
	techOut := e2eToolCall(t, tools, kbtools.ToolKBTechLookup, `{"technologies":[{"name":"Example Server","vendor":"Acme","version":"1.0.0"}]}`)
	assert.Contains(t, techOut, `"candidate_status":"candidate"`)
	assert.Contains(t, techOut, `"verified":false`)
	assert.Contains(t, techOut, `"candidates"`)
	assert.Contains(t, techOut, `"citations"`)
	assert.Contains(t, techOut, `"untrusted":true`)
	getOut := e2eToolCall(t, tools, kbtools.ToolKBGet, `{"cve_id":"CVE-2026-8801"}`)
	assert.Contains(t, getOut, `"license_note"`)
	assert.Contains(t, getOut, `"freshness_note"`)
	assert.Contains(t, getOut, `"untrusted":true`)
	assert.Contains(t, getOut, `"trust":"untrusted"`)
	assert.NotContains(t, getOut, `"content_hash"`)
	assert.NotContains(t, getOut, `"code_text"`)
	var getParsed struct {
		POCs []struct {
			ID string `json:"id"`
		} `json:"pocs"`
	}
	require.NoError(t, json.Unmarshal([]byte(getOut), &getParsed))
	require.Len(t, getParsed.POCs, 1)
	pocOut := e2eToolCall(t, tools, kbtools.ToolKBPOCGet, fmt.Sprintf(`{"poc_id":%q}`, getParsed.POCs[0].ID))
	assert.Contains(t, pocOut, `"executed":false`)
	assert.Contains(t, pocOut, `"text_only":true`)
	assert.Contains(t, pocOut, `"untrusted":true`)
	assert.Contains(t, pocOut, `"code_text"`)
	assert.Contains(t, pocOut, `"license_note"`)
	assert.NotContains(t, pocOut, "\x00")
	recentOut := e2eToolCall(t, tools, kbtools.ToolKBRecent, `{}`)
	assert.Contains(t, recentOut, `"cve_id":"CVE-2026-8801"`)
	assert.NotContains(t, recentOut, `"cve_id":"CVE-2026-8802"`, "recent defaults to ready status")
	relatedOut := e2eToolCall(t, tools, kbtools.ToolKBRelated, `{"cve_id":"CVE-2026-8801"}`)
	assert.Contains(t, relatedOut, `"reasons"`)
	assert.Contains(t, relatedOut, `"untrusted":true`)
	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "PoC code must never be executed")
	var toolInvCount int
	require.NoError(t, env.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_invocations`).Scan(&toolInvCount))
	assert.Zero(t, toolInvCount)

	// --- FTS rebuild restores search after index corruption ---
	_, err = env.st.DB().Exec(`DELETE FROM kb_fts`)
	require.NoError(t, err)
	broken, err := env.kb.Search(ctx, kb.SearchQuery{Query: "ReadyUniqueTerm", Limit: 10})
	require.NoError(t, err)
	assert.Zero(t, broken.Total)
	require.NoError(t, env.st.RebuildKBFTS(ctx))
	restored, err := env.kb.Search(ctx, kb.SearchQuery{Query: "ReadyUniqueTerm", Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 1, restored.Total)
	assert.Equal(t, "CVE-2026-8801", restored.Items[0].CVEID)

	// --- Run 2: manual incremental cursor run adds new entry, no reprocessing ---
	readyID := entryReady.CVE.ID
	readyHash := entryReady.CVE.ContentHash
	readyChecked := entryReady.CVE.LastCheckedAt
	pendingID := entryPending.CVE.ID
	reviewID := entryReview.CVE.ID
	env.clock.Advance(2 * time.Hour)
	run2Now := env.clock.Now()
	run2, err := env.pipeline.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	require.Equal(t, domain.KBCurationTriggerManual, run2.Trigger)
	counters2 := decodeE2ECounters(t, run2)
	assert.Equal(t, 1, counters2.Discovered)
	assert.Equal(t, 1, counters2.New)
	assert.Equal(t, 0, counters2.Updated)
	assert.Equal(t, 1, counters2.Processed)
	assert.Equal(t, 1, counters2.Ready)

	entryIncremental, err := env.st.GetKBEntry(ctx, "CVE-2026-8804")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, entryIncremental.CVE.Status)
	assert.Equal(t, run2Now, entryIncremental.CVE.LastCheckedAt)
	// Shared writeup URL reuses the same untrusted artifact row.
	require.Len(t, entryIncremental.Sources, 1)
	assert.Equal(t, writeupSrc.ArtifactID, entryIncremental.Sources[0].ArtifactID)
	assert.Equal(t, "Shared Acme Writeup", writeupSrc.Title)

	readyAfter, err := env.st.GetKBEntry(ctx, "CVE-2026-8801")
	require.NoError(t, err)
	assert.Equal(t, readyID, readyAfter.CVE.ID)
	assert.Equal(t, readyHash, readyAfter.CVE.ContentHash)
	assert.Equal(t, readyChecked, readyAfter.CVE.LastCheckedAt, "processed entries must not be reprocessed")
	assert.Equal(t, readyChecked, readyAfter.CVE.LastCheckedAt)
	for _, cveID := range []string{"CVE-2026-8802", "CVE-2026-8803"} {
		var id string
		require.NoError(t, env.st.DB().QueryRowContext(ctx, `SELECT id FROM kb_cves WHERE cve_id=?`, cveID).Scan(&id))
		if cveID == "CVE-2026-8802" {
			assert.Equal(t, pendingID, id)
		} else {
			assert.Equal(t, reviewID, id)
		}
	}
	cur, err := env.st.GetKBCursor(ctx, curator.SourceNVDPublished)
	require.NoError(t, err)
	var cursorState curator.SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &cursorState))
	assert.Equal(t, run2Now, cursorState.Watermark)

	// --- Agent run uses kb_tech_lookup and kb_search with untrusted wrapping ---
	engagementID := seedE2EAgentEngagement(t, env)
	agentGW := &e2eGateway{}
	var workerCalls int
	var workerMu sync.Mutex
	agentGW.setHandler(func(ctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			plan, perr := json.Marshal(agents.PlanResult{
				Rationale: "Query local KB first",
				AddNodes: []agents.PlanNode{{
					Title:            "Recon KB research",
					AgentRole:        agents.RoleRecon,
					Instructions:     "Use kb_tech_lookup and kb_search to assess Example Server",
					ToolIntent:       []string{"kb_tech_lookup", "kb_search"},
					ExpectedOutput:   "KB candidates with citations",
					SuccessCriteria:  "KB queried and report delivered",
					DependsOnNodeIDs: []string{},
				}},
				CancelNodeIDs: []string{},
				Edges:         []agents.PlanEdge{},
			})
			require.NoError(t, perr)
			return gateway.CallResult{Text: string(plan)}, nil
		case agents.RoleRecon:
			workerMu.Lock()
			workerCalls++
			n := workerCalls
			workerMu.Unlock()
			switch n {
			case 1:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-tech", Name: kbtools.ToolKBTechLookup,
					Arguments: `{"technologies":[{"name":"Example Server","vendor":"Acme","version":"1.0.0"}]}`,
				}}}, nil
			case 2:
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-search", Name: kbtools.ToolKBSearch,
					Arguments: `{"query":"Acme Example Server","filters":{"has_poc":true}}`,
				}}}, nil
			default:
				report, rerr := json.Marshal(agents.AgentReport{
					Status:       agents.ReportStatusDone,
					Summary:      "KB research completed for Example Server",
					Observations: []string{"CVE-2026-8801 is a ready KB entry with PoC and writeup"},
					Hypotheses:   []string{},
					Findings: []agents.AgentFinding{{
						Title:       "CVE-2026-8801 candidate",
						Severity:    "high",
						Evidence:    "kb_search returned CVE-2026-8801 with citations",
						Impact:      "Acme Example Server RCE",
						Remediation: "Upgrade to version 1.0.2",
						Confidence:  "medium",
					}},
					Artifacts:    []string{},
					ProposedNext: []string{},
				})
				require.NoError(t, rerr)
				return gateway.CallResult{Text: string(report)}, nil
			}
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report\n\n## Executive Summary\n\nKB research completed with citations."}, nil
		default:
			return gateway.CallResult{Text: "{}"}, nil
		}
	})
	q := queue.NewSQLite(env.st.DB(), queue.WithClock(env.clock.Now))
	eng := engine.New(engine.Config{
		Store:  env.st,
		Queue:  q,
		Agents: agents.NewSet(agentGW),
		Tools:  &e2eFailToolRunner{t: t},
		Router: &e2eRouter{
			profile: domain.ProviderProfile{
				ID: "e2e-profile", Name: "E2E Fake", Protocol: domain.ProtocolOpenAIChat,
				BaseURL: "http://fake.invalid/v1", DefaultModel: "fake-model", Status: "active",
			},
			model: "fake-model",
		},
		WorkerID: "e2e-worker",
		KBTools:  kbtools.New(env.kb),
		Now:      env.clock.Now,
	})
	eng.ControlPollInterval = 10 * time.Millisecond

	logBuf := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	prevLogger := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(prevLogger) })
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

	run, err := eng.StartRun(ctx, engagementID, "Assess Acme Example Server using the local KB", domain.OriginAPI, "")
	require.NoError(t, err)
	waitForE2ERunStatus(t, ctx, env.st, run.ID, domain.RunCompleted)
	waitForE2EJobsDone(t, ctx, env.st)

	invocations, err := env.st.ListToolInvocationsByRun(ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 2)
	names := map[string]bool{}
	for _, inv := range invocations {
		names[inv.ToolName] = true
		assert.Equal(t, domain.InvocationDone, inv.Status)
		assert.Equal(t, "low", inv.Risk)
		assert.Empty(t, inv.ApprovalID)
	}
	assert.True(t, names[kbtools.ToolKBTechLookup])
	assert.True(t, names[kbtools.ToolKBSearch])
	approvals, err := env.st.ListApprovalsByRun(ctx, run.ID)
	require.NoError(t, err)
	assert.Empty(t, approvals, "low-risk kb tools run without approval in risk_based mode")

	// Worker requests after tool results carry nonce-delimited untrusted wrapper
	// with citations, and the system prompt never contains KB content.
	agentReqs := agentGW.requests()
	require.GreaterOrEqual(t, len(agentReqs), 4)
	sawWrappedToolResult := false
	for _, req := range agentReqs {
		assert.NotContains(t, req.Req.System, "CVE-2026-8801", "KB content must never enter system prompts")
		assert.NotContains(t, req.Req.System, "SharedWriteupTerm")
		for _, msg := range req.Req.Messages {
			for _, part := range msg.Content {
				if part.Type == "tool_result" {
					require.Contains(t, part.Output, "<<<UNTRUSTED:")
					require.Contains(t, part.Output, ":tool_result>>>")
					require.Contains(t, part.Output, "<<<END:")
					if strings.Contains(part.Output, "CVE-2026-8801") {
						sawWrappedToolResult = true
					}
				}
			}
		}
	}
	assert.True(t, sawWrappedToolResult, "expected wrapped kb tool result in worker history")
	assert.NotContains(t, logBuf.String(), "SharedWriteupTerm")

	// --- Operator delete retention through the API ---
	token := "operator-token-curator-e2e-1234567890"
	apiSrv := api.New(api.Deps{
		Store: env.st, Sealer: env.sealer, Auth: api.NewAuth(token),
		Artifacts: env.arts, KB: env.kb, Now: env.clock.Now,
	})
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	sharedArt, err := env.st.GetArtifact(ctx, writeupSrc.ArtifactID)
	require.NoError(t, err)
	pocArt, err := env.st.GetArtifact(ctx, pocSrc.ArtifactID)
	require.NoError(t, err)
	require.NotEqual(t, sharedArt.ID, pocArt.ID)
	require.FileExists(t, sharedArt.Path)
	require.FileExists(t, pocArt.Path)

	delReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, ts.URL+"/api/v1/kb/CVE-2026-8801", nil)
	require.NoError(t, err)
	delReq.Header.Set("Authorization", "Bearer "+token)
	delResp, err := http.DefaultClient.Do(delReq)
	require.NoError(t, err)
	_ = delResp.Body.Close()
	require.Equal(t, http.StatusNoContent, delResp.StatusCode)

	_, err = env.st.GetKBEntry(ctx, "CVE-2026-8801")
	require.ErrorIs(t, err, store.ErrNotFound)
	products, err := env.st.ListKBProducts(ctx, "CVE-2026-8801")
	require.NoError(t, err)
	assert.Empty(t, products)
	searchAfterDelete, err := env.kb.Search(ctx, kb.SearchQuery{Query: "ReadyUniqueTerm", Limit: 10})
	require.NoError(t, err)
	assert.Zero(t, searchAfterDelete.Total)

	// Unique PoC artifact metadata + file removed; shared writeup retained.
	_, err = env.st.GetArtifact(ctx, pocArt.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr = os.Stat(pocArt.Path)
	assert.True(t, os.IsNotExist(statErr), "unshared artifact file must be removed")
	retainedShared, err := env.st.GetArtifact(ctx, sharedArt.ID)
	require.NoError(t, err)
	assert.Equal(t, sharedArt.Path, retainedShared.Path)
	require.FileExists(t, sharedArt.Path)

	// Remaining entry preserves provenance/license/trust fields.
	incAfter, err := env.st.GetKBEntry(ctx, "CVE-2026-8804")
	require.NoError(t, err)
	require.Len(t, incAfter.Sources, 1)
	src := incAfter.Sources[0]
	assert.Equal(t, sharedArt.ID, src.ArtifactID)
	assert.NotEmpty(t, src.LicenseNote)
	assert.NotEmpty(t, src.URL)
	assert.Equal(t, run2Now, src.FetchedAt)
	assert.Equal(t, sharedArt.SHA256, src.SHA256)
	assert.Equal(t, domain.ArtifactUntrusted, src.Trust)

	// External owner reference keeps the shared artifact when the last KB entry is deleted.
	require.NoError(t, env.st.CreateToolInvocation(ctx, domain.ToolInvocation{
		ID: "inv-external-shared", RunID: "external-run", NodeID: "external-node",
		ToolName: "http_fetch", Status: domain.InvocationDone,
		StdoutArtifactID: sharedArt.ID, CreatedAt: now, UpdatedAt: now,
	}))
	delReq2, err := http.NewRequestWithContext(ctx, http.MethodDelete, ts.URL+"/api/v1/kb/CVE-2026-8804", nil)
	require.NoError(t, err)
	delReq2.Header.Set("Authorization", "Bearer "+token)
	delResp2, err := http.DefaultClient.Do(delReq2)
	require.NoError(t, err)
	_ = delResp2.Body.Close()
	require.Equal(t, http.StatusNoContent, delResp2.StatusCode)
	_, err = env.st.GetArtifact(ctx, sharedArt.ID)
	require.NoError(t, err, "externally referenced artifact metadata must survive delete")
	require.FileExists(t, sharedArt.Path, "externally referenced artifact file must survive delete")
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-8804")
	require.ErrorIs(t, err, store.ErrNotFound)
}

// ---------------------------------------------------------------------------
// Pause / resume / budget / stop controls E2E
// ---------------------------------------------------------------------------

func TestCuratorE2EPauseResumeBudgetAndStopControls(t *testing.T) {
	t.Run("operator pause mid-run then resume completes", func(t *testing.T) {
		env := newE2EEnv(t)
		ctx := env.ctx
		now := env.clock.Now()
		srv := e2eRouteServer(t, map[string]http.HandlerFunc{
			"/writeup": htmlRoute("<html><head><title>Pause Writeup</title></head><body><p>Pause writeup content.</p></body></html>"),
		})
		records := []intel.CVERecord{
			e2eRecord(now, "CVE-2026-8601", []string{srv.URL + "/writeup"}),
			e2eRecord(now, "CVE-2026-8602", []string{srv.URL + "/writeup"}),
		}
		env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
			return records, len(records), nil
		}
		env.gw.recordUsage = true
		env.gw.tokensPerCall = 40
		var calls int
		var mu sync.Mutex
		env.gw.setHandler(func(ctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n == 1 {
				ok, err := env.st.PauseKBCurationRunIfRunning(ctx, req.RunID, "paused by operator")
				require.NoError(t, err)
				require.True(t, ok)
			}
			return gateway.CallResult{Text: e2eExtractionText("CVE-2026-8601", "Acme Example Server RCE paused test.")}, nil
		})

		run1, err := env.pipeline.Run(ctx, "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusPaused, run1.Status)
		require.True(t, run1.EndedAt.IsZero())
		require.Contains(t, run1.Error, "paused by operator")
		assert.Equal(t, 1, decodeE2ECounters(t, run1).Processed)
		_, err = env.st.GetKBEntry(ctx, "CVE-2026-8601")
		require.NoError(t, err)
		_, err = env.st.GetKBEntry(ctx, "CVE-2026-8602")
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = env.st.GetKBCursor(ctx, curator.SourceNVDPublished)
		require.ErrorIs(t, err, store.ErrNotFound, "cursor must not advance on paused run")

		env.gw.setHandler(func(ctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			return gateway.CallResult{Text: e2eExtractionText("CVE-2026-8602", "Acme Example Server RCE paused test two.")}, nil
		})
		resumed, err := env.pipeline.Run(ctx, run1.ID, "")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status)
		require.Empty(t, resumed.Error)
		counters := decodeE2ECounters(t, resumed)
		assert.Equal(t, 2, counters.Processed)
		assert.Equal(t, 2, counters.Ready)
		for _, cveID := range []string{"CVE-2026-8601", "CVE-2026-8602"} {
			entry, gerr := env.st.GetKBEntry(ctx, cveID)
			require.NoError(t, gerr)
			assert.Equal(t, domain.KBStatusReady, entry.CVE.Status)
		}
		cur, err := env.st.GetKBCursor(ctx, curator.SourceNVDPublished)
		require.NoError(t, err)
		var state curator.SourceCursorState
		require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &state))
		assert.Equal(t, now, state.Watermark)
	})

	t.Run("token budget pauses then resume with fresh window completes", func(t *testing.T) {
		env := newE2EEnv(t)
		ctx := env.ctx
		now := env.clock.Now()
		env.updateSettings(func(s *domain.CuratorSettings) {
			s.TokenBudgetPerRun = 50
		})
		srv := e2eRouteServer(t, map[string]http.HandlerFunc{
			"/writeup": htmlRoute("<html><head><title>Budget Writeup</title></head><body><p>Budget writeup content.</p></body></html>"),
		})
		records := []intel.CVERecord{
			e2eRecord(now, "CVE-2026-8701", []string{srv.URL + "/writeup"}),
			e2eRecord(now, "CVE-2026-8702", []string{srv.URL + "/writeup"}),
		}
		env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
			return records, len(records), nil
		}
		env.gw.recordUsage = true
		env.gw.tokensPerCall = 100
		env.gw.setHandler(func(ctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			return gateway.CallResult{Text: e2eExtractionText("CVE-2026-8701", "Acme Example Server RCE budget test.")}, nil
		})

		run1, err := env.pipeline.Run(ctx, "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusPaused, run1.Status)
		require.True(t, run1.EndedAt.IsZero())
		require.Contains(t, run1.Error, "token budget exceeded")
		assert.Equal(t, 1, decodeE2ECounters(t, run1).Processed)
		usage1 := decodeE2EUsage(t, run1)
		assert.Equal(t, int64(100), usage1.Tokens)
		assert.Less(t, int64(env.settings.TokenBudgetPerRun), usage1.Tokens)
		events, err := env.st.ListEventsByKindAndActor(ctx, "budget_exceeded", "curator")
		require.NoError(t, err)
		require.Len(t, events, 1)
		assert.Contains(t, events[0].PayloadJSON, run1.ID)

		resumed, err := env.pipeline.Run(ctx, run1.ID, "")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status)
		counters := decodeE2ECounters(t, resumed)
		assert.Equal(t, 2, counters.Processed)
		assert.Equal(t, 2, counters.Ready)
		usage2 := decodeE2EUsage(t, resumed)
		assert.Equal(t, int64(200), usage2.Tokens)
		assert.Equal(t, int64(100), usage2.BudgetBaseline)
		for _, cveID := range []string{"CVE-2026-8701", "CVE-2026-8702"} {
			entry, gerr := env.st.GetKBEntry(ctx, cveID)
			require.NoError(t, gerr)
			assert.Equal(t, domain.KBStatusReady, entry.CVE.Status)
		}
	})

	t.Run("operator stop preserves processed items and does not advance cursor", func(t *testing.T) {
		env := newE2EEnv(t)
		ctx := env.ctx
		now := env.clock.Now()
		srv := e2eRouteServer(t, map[string]http.HandlerFunc{
			"/writeup": htmlRoute("<html><head><title>Stop Writeup</title></head><body><p>Stop writeup content.</p></body></html>"),
		})
		records := []intel.CVERecord{
			e2eRecord(now, "CVE-2026-8751", []string{srv.URL + "/writeup"}),
			e2eRecord(now, "CVE-2026-8752", []string{srv.URL + "/writeup"}),
		}
		env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
			return records, len(records), nil
		}
		env.gw.setHandler(func(ctx context.Context, req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			ok, err := env.st.StopKBCurationRunIfActive(ctx, req.RunID, "stopped by operator", env.clock.Now())
			require.NoError(t, err)
			require.True(t, ok)
			return gateway.CallResult{Text: e2eExtractionText("CVE-2026-8751", "Acme Example Server RCE stop test.")}, nil
		})
		run, err := env.pipeline.Run(ctx, "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusStopped, run.Status)
		require.False(t, run.EndedAt.IsZero())
		assert.Equal(t, 1, decodeE2ECounters(t, run).Processed)
		_, err = env.st.GetKBEntry(ctx, "CVE-2026-8751")
		require.NoError(t, err)
		_, err = env.st.GetKBEntry(ctx, "CVE-2026-8752")
		require.ErrorIs(t, err, store.ErrNotFound)
		_, err = env.st.GetKBCursor(ctx, curator.SourceNVDPublished)
		require.ErrorIs(t, err, store.ErrNotFound)
	})
}
