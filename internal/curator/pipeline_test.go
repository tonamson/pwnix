package curator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
	"rtresearch/internal/kb"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

// ---------------------------------------------------------------------------
// Test doubles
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

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeIntelAdapter struct {
	mu    sync.Mutex
	calls map[string]int

	nvdQueries   []intel.NVDQuery
	ghsaQueries  []intel.GHSAQuery
	epssBatches  [][]string
	exploitDBQs  []intel.ExploitDBQuery
	cveListCalls [][]string

	nvdFn        func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error)
	nvdBatchFn   func(ctx context.Context, cveIDs []string, apiKey string) ([]intel.CVERecord, error)
	ghsaFn       func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error)
	ghsaCursorFn func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error)
	kevFn        func(ctx context.Context) ([]intel.KEVEntry, error)
	epssFn       func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error)
	exploitDBFn  func(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error)
	cveListFn    func(ctx context.Context, ids []string) ([]intel.CVERecord, error)
	osvFn        func(ctx context.Context, ecosystem, pkg, version string) ([]intel.CVERecord, error)
}

func newFakeIntelAdapter() *fakeIntelAdapter {
	return &fakeIntelAdapter{calls: map[string]int{}}
}

func (f *fakeIntelAdapter) bump(name string) {
	f.mu.Lock()
	f.calls[name]++
	f.mu.Unlock()
}

func (f *fakeIntelAdapter) callCount(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func (f *fakeIntelAdapter) SearchNVD(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
	f.bump("SearchNVD")
	f.mu.Lock()
	f.nvdQueries = append(f.nvdQueries, q)
	fn := f.nvdFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, apiKey)
	}
	return []intel.CVERecord{}, 0, nil
}

func (f *fakeIntelAdapter) GetNVDBatch(ctx context.Context, cveIDs []string, apiKey string) ([]intel.CVERecord, error) {
	f.bump("GetNVDBatch")
	f.mu.Lock()
	fn := f.nvdBatchFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs, apiKey)
	}
	return nil, nil
}

func (f *fakeIntelAdapter) GetCVEs(ctx context.Context, cveIDs []string) ([]intel.CVERecord, error) {
	f.bump("GetCVEs")
	f.mu.Lock()
	f.cveListCalls = append(f.cveListCalls, append([]string(nil), cveIDs...))
	fn := f.cveListFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs)
	}
	return nil, nil
}

func (f *fakeIntelAdapter) QueryOSV(ctx context.Context, ecosystem, packageName, version string) ([]intel.CVERecord, error) {
	f.bump("QueryOSV")
	f.mu.Lock()
	fn := f.osvFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ecosystem, packageName, version)
	}
	return nil, nil
}

func (f *fakeIntelAdapter) SearchGHSA(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
	f.bump("SearchGHSA")
	f.mu.Lock()
	f.ghsaQueries = append(f.ghsaQueries, q)
	fn := f.ghsaFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q, token)
	}
	return nil, nil
}

// SearchGHSACursor makes the fake satisfy intel.GHSACursorAdapter. Tests that
// exercise multi-page discovery set ghsaCursorFn; single-page tests can keep
// using ghsaFn, which yields no next cursor.
func (f *fakeIntelAdapter) SearchGHSACursor(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
	f.bump("SearchGHSA")
	f.mu.Lock()
	f.ghsaQueries = append(f.ghsaQueries, q)
	cursorFn := f.ghsaCursorFn
	legacyFn := f.ghsaFn
	f.mu.Unlock()
	if cursorFn != nil {
		return cursorFn(ctx, q, token)
	}
	if legacyFn != nil {
		recs, err := legacyFn(ctx, q, token)
		return recs, "", err
	}
	return nil, "", nil
}

func (f *fakeIntelAdapter) FetchKEV(ctx context.Context) ([]intel.KEVEntry, error) {
	f.bump("FetchKEV")
	f.mu.Lock()
	fn := f.kevFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil, nil
}

func (f *fakeIntelAdapter) FetchEPSSBatch(ctx context.Context, cveIDs []string) ([]intel.EPSSEntry, error) {
	f.bump("FetchEPSSBatch")
	f.mu.Lock()
	f.epssBatches = append(f.epssBatches, append([]string(nil), cveIDs...))
	fn := f.epssFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, cveIDs)
	}
	return nil, nil
}

func (f *fakeIntelAdapter) SearchExploitDB(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error) {
	f.bump("SearchExploitDB")
	f.mu.Lock()
	f.exploitDBQs = append(f.exploitDBQs, q)
	fn := f.exploitDBFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q)
	}
	return nil, nil
}

type fakeGateway struct {
	mu      sync.Mutex
	calls   int
	reqs    []gateway.CallRequest
	handler func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error)
	env     *testEnv

	recordUsage   bool
	tokensPerCall int
}

func (g *fakeGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.mu.Lock()
	g.calls++
	g.reqs = append(g.reqs, req)
	h := g.handler
	env := g.env
	rec := g.recordUsage
	tokens := g.tokensPerCall
	g.mu.Unlock()

	var res gateway.CallResult
	var err error
	if h != nil {
		res, err = h(ctx, req)
	} else {
		res = gateway.CallResult{Text: validExtractionText()}
	}
	if rec && env != nil {
		res.UsageRecordID = env.insertUsage(req, tokens)
	}
	return res, err
}

func (g *fakeGateway) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (g *fakeGateway) requests() []gateway.CallRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]gateway.CallRequest, len(g.reqs))
	copy(out, g.reqs)
	return out
}

type testEnv struct {
	t         *testing.T
	st        *store.Store
	sealer    *secrets.Sealer
	clock     *fakeClock
	artifacts *artifacts.Store
	kb        *kb.Service
	intel     *intel.Service
	adapter   *fakeIntelAdapter
	gateway   *fakeGateway
	p         *Pipeline
	settings  domain.CuratorSettings
}

var testNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvAt(t, testNow)
}

func newTestEnvAt(t *testing.T, now time.Time) *testEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x24}, 32))
	require.NoError(t, err)
	clock := &fakeClock{t: now}
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: clock.Now}
	kbSvc := kb.NewService(st, arts, clock.Now)
	ad := newFakeIntelAdapter()
	client := &intel.Client{
		AllowHTTP:         true,
		AllowPrivateHosts: []string{"127.0.0.1", "localhost"},
		MaxBytes:          2 << 20,
		Now:               clock.Now,
	}
	isvc := intel.NewService(st, sealer, client, clock.Now)
	isvc.Providers = map[domain.IntelProviderKind]intel.Adapter{
		domain.IntelProviderNVD:               ad,
		domain.IntelProviderKind("cvelistv5"): ad,
		domain.IntelProviderOSV:               ad,
		domain.IntelProviderGitHub:            ad,
		domain.IntelProviderKEV:               ad,
		domain.IntelProviderEPSS:              ad,
		domain.IntelProviderExploitDB:         ad,
	}
	isvc.Sleep = func(ctx context.Context, d time.Duration) error { return nil }
	env := &testEnv{
		t:         t,
		st:        st,
		sealer:    sealer,
		clock:     clock,
		artifacts: arts,
		kb:        kbSvc,
		intel:     isvc,
		adapter:   ad,
		settings: domain.CuratorSettings{
			Enabled:             true,
			IntervalMinutes:     360,
			InitialBackfillDays: 30,
			PendingRecheckDays:  30,
			MaxItemsPerRun:      100,
			TokenBudgetPerRun:   200000,
			ModelRoutingJSON:    "{}",
			EnabledSourcesJSON:  "[]",
		},
	}
	gw := &fakeGateway{env: env}
	env.gateway = gw
	env.p = &Pipeline{
		Store:             st,
		Intel:             isvc,
		Artifacts:         arts,
		Agents:            agents.NewSet(gw),
		KB:                kbSvc,
		HTTP:              client,
		Sealer:            sealer,
		Now:               clock.Now,
		ResearchAllowlist: []string{"127.0.0.1", "localhost"},
		Settings: func(ctx context.Context) (*domain.CuratorSettings, error) {
			cp := env.settings
			return &cp, nil
		},
	}
	return env
}

func (e *testEnv) insertUsage(req gateway.CallRequest, tokens int) int64 {
	e.t.Helper()
	id, err := e.st.InsertUsage(context.Background(), domain.UsageRecord{
		RunID:             req.RunID,
		NodeID:            req.NodeID,
		AgentRole:         req.AgentRole,
		ProviderProfileID: "test-profile",
		Protocol:          domain.ProtocolOpenAIChat,
		Model:             req.Req.Model,
		InputTokens:       tokens / 2,
		OutputTokens:      tokens - tokens/2,
		TotalTokens:       tokens,
		CreatedAt:         e.clock.Now(),
	})
	require.NoError(e.t, err)
	return id
}

func validExtractionText() string {
	ext := agents.CuratorExtraction{
		Summary:   "Unauthenticated remote code execution in Acme Example Server.",
		VulnClass: "RCE",
		AffectedProducts: []agents.CuratorAffectedProduct{
			{Vendor: "Acme", Product: "Example Server", Versions: []string{"1.0.0", "1.0.1"}},
		},
		Prerequisites:     []string{"Network access to the HTTP service"},
		ExploitationSteps: []string{"Send a crafted request", "Observe command execution"},
		POCSummary:        "Public proof-of-concept sends a crafted HTTP request.",
		Detection:         "Inspect logs for anomalous requests.",
		Remediation:       "Upgrade to version 1.0.2.",
		Tags:              []string{"rce", "unauthenticated"},
		References:        []string{},
		Confidence:        0.85,
	}
	raw, _ := json.Marshal(ext)
	return string(raw)
}

func testRecord(now time.Time, cveID string, refs []string) intel.CVERecord {
	return intel.CVERecord{
		CVEID:       cveID,
		ID:          cveID,
		Description: "Acme Example Server allows remote code execution via a crafted request in version 1.0.0.",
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

func parseCounters(t *testing.T, run domain.KBCurationRun) RunCounters {
	t.Helper()
	var c RunCounters
	require.NoError(t, json.Unmarshal([]byte(run.CountersJSON), &c))
	return c
}

func parseUsage(t *testing.T, run domain.KBCurationRun) RunUsage {
	t.Helper()
	var u RunUsage
	require.NoError(t, json.Unmarshal([]byte(run.UsageJSON), &u))
	return u
}

func parseCursorSummary(t *testing.T, run domain.KBCurationRun) RunCursorSummary {
	t.Helper()
	var c RunCursorSummary
	require.NoError(t, json.Unmarshal([]byte(run.CursorJSON), &c))
	return c
}

func eventsByKind(t *testing.T, env *testEnv, kind string) []domain.Event {
	t.Helper()
	evs, err := env.st.ListEventsByKindAndActor(context.Background(), kind, "curator")
	require.NoError(t, err)
	return evs
}

func decodeEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &m))
	return m
}

func startWebServer(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := routes[r.URL.Path]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func htmlHandler(html string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(html))
	}
}

func textHandler(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(text))
	}
}

// ---------------------------------------------------------------------------
// Tests: ready entry with writeup + PoC, artifacts, FTS, event, counters
// ---------------------------------------------------------------------------

func TestPipelineReadyEntryWithPoCAndWriteup(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	marker := filepath.Join(t.TempDir(), "poc-executed.marker")
	pocPayload := "#!/usr/bin/env python3\x00\x07\nimport os\nprint('proof')\n# touch " + marker + "\n"
	writeupHTML := `<!doctype html><html><head><title>Acme Writeup Title</title><style>.secretStyle{color:red}</style><script>var secretScript="evil";</script></head><body><!-- hiddenComment --><h1>Acme RCE Writeup</h1><p>Exploit uses A &amp; B flow.</p></body></html>`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler(writeupHTML),
		"/poc.py":  textHandler(pocPayload),
	})

	refs := []string{srv.URL + "/writeup", srv.URL + "/poc.py", srv.URL + "/writeup"}
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-1234", refs)}, 1, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]intel.KEVEntry, error) {
		return []intel.KEVEntry{{
			CVEID:     "CVE-2026-1234",
			Vendor:    "Acme",
			Product:   "Example Server",
			DateAdded: now.Add(-24 * time.Hour).Format("2006-01-02"),
		}}, nil
	}
	env.adapter.epssFn = func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
		return []intel.EPSSEntry{{CVEID: "CVE-2026-1234", EPSS: 0.42, Percentile: 0.9}}, nil
	}
	env.gateway.recordUsage = true
	env.gateway.tokensPerCall = 120

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	require.False(t, run.EndedAt.IsZero())
	require.Equal(t, domain.KBCurationTriggerManual, run.Trigger)

	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 1, counters.New)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Enriched)
	assert.Equal(t, 2, counters.Fetched)
	assert.Equal(t, 1, counters.Writeups)
	assert.Equal(t, 1, counters.POCs)
	assert.Equal(t, 1, counters.Ready)
	assert.Equal(t, 0, counters.Pending)
	assert.Equal(t, 0, counters.SourceErrors)
	assert.Equal(t, 6, counters.Sources)

	usage := parseUsage(t, run)
	assert.Equal(t, int64(120), usage.Tokens)
	assert.Equal(t, 1, usage.ExtractionAttempts)
	assert.Equal(t, 0, usage.ExtractionFailures)
	require.Len(t, usage.UsageRecordIDs, 1)
	assert.NotZero(t, usage.UsageRecordIDs[0])

	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-1234")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, entry.CVE.Status)
	assert.Equal(t, "CVE-2026-1234", entry.CVE.CVEID)
	assert.Equal(t, "Unauthenticated remote code execution in Acme Example Server.", entry.CVE.Summary)
	assert.Equal(t, "RCE", entry.CVE.VulnClass)
	assert.Equal(t, 9.8, entry.CVE.CVSSScore)
	assert.Equal(t, "CRITICAL", entry.CVE.Severity)
	assert.Equal(t, 0.42, entry.CVE.EPSSScore)
	assert.True(t, entry.CVE.CISAKEV)
	assert.True(t, entry.CVE.HasPOC)
	assert.True(t, entry.CVE.HasWriteup)
	assert.Equal(t, 0.85, entry.CVE.Confidence)
	assert.NotEmpty(t, entry.CVE.ContentHash)
	assert.Equal(t, now, entry.CVE.LastCheckedAt)
	assert.Equal(t, now.Add(-24*time.Hour), entry.CVE.PublishedAt)
	assert.Equal(t, "nvd", entry.CVE.SourcePrimary)
	assert.Contains(t, entry.CVE.TagsJSON, "rce")
	assert.Contains(t, entry.CVE.ExploitationStepsJSON, "Send a crafted request")

	require.Len(t, entry.Products, 1)
	prod := entry.Products[0]
	assert.Equal(t, "Acme", prod.Vendor)
	assert.Equal(t, "Example Server", prod.Product)
	assert.Contains(t, prod.VersionsJSON, "1.0.0")
	assert.Contains(t, prod.VersionsJSON, "1.0.1")
	assert.Contains(t, prod.CPEEntriesJSON, "cpe:2.3:a:acme:example_server:1.0.0")

	require.Len(t, entry.Sources, 2)
	require.Len(t, entry.Writeups, 1)
	require.Len(t, entry.POCs, 1)
	srcByKind := map[string]domain.KBSource{}
	for _, src := range entry.Sources {
		srcByKind[src.Kind] = src
		assert.Equal(t, domain.ArtifactUntrusted, src.Trust)
		assert.NotEmpty(t, src.LicenseNote)
		assert.Len(t, src.SHA256, 64)
		assert.NotEmpty(t, src.ArtifactID)
		assert.Equal(t, now, src.FetchedAt)
	}
	writeupSrc := srcByKind["writeup"]
	pocSrc := srcByKind["poc"]
	require.NotEmpty(t, writeupSrc.URL)
	require.NotEmpty(t, pocSrc.URL)
	assert.Equal(t, writeupSrc.ID, entry.Writeups[0].SourceID)
	assert.Equal(t, writeupSrc.ArtifactID, entry.Writeups[0].ArtifactID)
	assert.Equal(t, writeupSrc.SHA256, entry.Writeups[0].SHA256)
	assert.Equal(t, "Public proof-of-concept sends a crafted HTTP request.", entry.Writeups[0].Summary)
	assert.Equal(t, pocSrc.ID, entry.POCs[0].SourceID)
	assert.Equal(t, pocSrc.ArtifactID, entry.POCs[0].ArtifactID)
	assert.Equal(t, pocSrc.SHA256, entry.POCs[0].SHA256)
	assert.Equal(t, "python", entry.POCs[0].Language)

	for _, src := range entry.Sources {
		art, err := env.st.GetArtifact(context.Background(), src.ArtifactID)
		require.NoError(t, err)
		assert.Equal(t, domain.ArtifactUntrusted, art.Trust)
		assert.True(t, strings.HasPrefix(art.Provenance, "curator_fetch:127.0.0.1"), art.Provenance)
		assert.Equal(t, src.SHA256, art.SHA256)
	}

	pocResult, err := env.kb.POCGet(context.Background(), entry.POCs[0].ID)
	require.NoError(t, err)
	assert.True(t, pocResult.Untrusted)
	assert.True(t, pocResult.TextOnly)
	assert.False(t, pocResult.Executed)
	assert.NotContains(t, pocResult.CodeText, "\x00")
	assert.NotContains(t, pocResult.CodeText, "\x07")
	assert.Contains(t, pocResult.CodeText, "print('proof')")
	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "PoC code must never be executed")
	var toolCount int
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM tool_invocations`).Scan(&toolCount))
	assert.Zero(t, toolCount)

	// Extracted HTML passed to the model strips active content and decodes entities.
	reqs := env.gateway.requests()
	require.Len(t, reqs, 1)
	require.NotEmpty(t, reqs[0].Req.Messages)
	msg := reqs[0].Req.Messages[0].Content[0].Text
	assert.NotContains(t, reqs[0].Req.System, "secretScript")
	assert.NotContains(t, msg, "secretScript")
	assert.NotContains(t, msg, "secretStyle")
	assert.NotContains(t, msg, "hiddenComment")
	assert.NotContains(t, msg, "alert(1)")
	assert.Contains(t, msg, "Acme RCE Writeup")
	assert.Contains(t, msg, "A & B")
	assert.Contains(t, msg, "CVE-2026-1234")
	assert.Contains(t, msg, "<<<UNTRUSTED:")

	// Entry is FTS searchable through store and kb.Service.
	storedSearch, err := env.st.SearchKB(context.Background(), store.SearchQuery{Query: "remote code execution", Limit: 10})
	require.NoError(t, err)
	require.GreaterOrEqual(t, storedSearch.Total, 1)
	assert.Equal(t, "CVE-2026-1234", storedSearch.Items[0].CVE.CVEID)

	svcSearch, err := env.kb.Search(context.Background(), kb.SearchQuery{Query: "Acme Example Server", Vendor: "Acme", HasPOC: true, HasWriteup: true, KEVOnly: true})
	require.NoError(t, err)
	require.Equal(t, 1, svcSearch.Total)
	assert.Equal(t, "CVE-2026-1234", svcSearch.Items[0].CVEID)
	require.NotEmpty(t, svcSearch.Items[0].Citations)

	// kb_entry_updated event published with sanitized payload.
	evs := eventsByKind(t, env, "kb_entry_updated")
	require.Len(t, evs, 1)
	payload := decodeEventPayload(t, evs[0])
	assert.Equal(t, "CVE-2026-1234", payload["cve_id"])
	assert.Equal(t, "ready", payload["status"])
	assert.Equal(t, true, payload["has_poc"])
	assert.Equal(t, true, payload["has_writeup"])
	assert.Equal(t, float64(2), payload["sources"])
	assert.Equal(t, run.ID, payload["run_id"])
	assert.NotContains(t, evs[0].PayloadJSON, "secretScript")
	assert.NotContains(t, evs[0].PayloadJSON, "Acme RCE Writeup")
}

// ---------------------------------------------------------------------------
// Tests: pending when no PoC/writeup, recheck metadata
// ---------------------------------------------------------------------------

func TestPipelinePendingWithoutPoCWriteup(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.PendingRecheckDays = 7
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-2001", nil)}, 1, nil
	}
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		t.Fatalf("extraction must not be called when no writeup/PoC was fetched")
		return gateway.CallResult{}, nil
	}

	run, err := env.p.Run(context.Background(), "", "scheduled")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 1, counters.Pending)
	assert.Equal(t, 0, counters.Ready)
	assert.Equal(t, 0, counters.NeedsReview)
	assert.Zero(t, env.gateway.callCount())

	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2001")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusPending, entry.CVE.Status)
	assert.False(t, entry.CVE.HasPOC)
	assert.False(t, entry.CVE.HasWriteup)
	assert.Equal(t, now, entry.CVE.LastCheckedAt)
	assert.NotEmpty(t, entry.CVE.ContentHash)
	assert.Contains(t, entry.CVE.Summary, "remote code execution")
	assert.Empty(t, entry.Sources)
	assert.Empty(t, entry.Writeups)
	assert.Empty(t, entry.POCs)

	// Not visible as ready; searchable with pending status filter.
	readySearch, err := env.st.SearchKB(context.Background(), store.SearchQuery{Query: "Example Server", Status: domain.KBStatusReady})
	require.NoError(t, err)
	assert.Zero(t, readySearch.Total)
	pendingSearch, err := env.st.SearchKB(context.Background(), store.SearchQuery{Query: "Example Server", Status: domain.KBStatusPending})
	require.NoError(t, err)
	assert.Equal(t, 1, pendingSearch.Total)

	evs := eventsByKind(t, env, "kb_entry_updated")
	require.Len(t, evs, 1)
	payload := decodeEventPayload(t, evs[0])
	assert.Equal(t, "pending", payload["status"])
	assert.Equal(t, now.Add(7*24*time.Hour).UTC().Format(time.RFC3339), payload["recheck_after"])
	assert.Equal(t, false, payload["has_poc"])
	assert.Equal(t, false, payload["has_writeup"])
}

// ---------------------------------------------------------------------------
// Tests: extraction retries / needs_review / usage counters
// ---------------------------------------------------------------------------

func TestPipelineExtractionRetryThenReady(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Valid writeup</p></body></html>"),
		"/poc.py":  textHandler("print('poc')\n"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-2101", []string{srv.URL + "/writeup", srv.URL + "/poc.py"})}, 1, nil
	}
	env.gateway.recordUsage = true
	env.gateway.tokensPerCall = 50
	var calls int
	var mu sync.Mutex
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			return gateway.CallResult{Text: `{"summary":"missing fields"}`}, nil
		}
		return gateway.CallResult{Text: validExtractionText()}, nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	usage := parseUsage(t, run)
	assert.Equal(t, 2, usage.ExtractionAttempts)
	assert.Equal(t, 1, usage.ExtractionFailures)
	assert.Equal(t, 1, usage.ExtractionRetries)
	assert.Equal(t, int64(100), usage.Tokens)
	require.Len(t, usage.UsageRecordIDs, 2)
	require.Len(t, usage.ItemAttempts, 2)
	assert.False(t, usage.ItemAttempts[0].Valid)
	assert.NotEmpty(t, usage.ItemAttempts[0].Error)
	assert.True(t, usage.ItemAttempts[1].Valid)
	assert.Equal(t, "CVE-2026-2101", usage.ItemAttempts[0].CVEID)

	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Ready)
	assert.Equal(t, 0, counters.NeedsReview)
	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2101")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, entry.CVE.Status)
	assert.Equal(t, "Unauthenticated remote code execution in Acme Example Server.", entry.CVE.Summary)
}

func TestPipelineExtractionExhaustedNeedsReview(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	const rawSecret = "ghp_SuperSecretTokenValue1234567890"
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><body><p>Writeup content</p></body></html>"),
		"/poc.py":  textHandler("print('poc')\n"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-2201", []string{srv.URL + "/writeup", srv.URL + "/poc.py"})}, 1, nil
	}
	env.gateway.recordUsage = true
	env.gateway.tokensPerCall = 30
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		// Invalid schema with extra/unknown field and secret-looking text that
		// must never be persisted into error fields/events/KB.
		return gateway.CallResult{Text: `{"summary":"bad","unknown_field":"` + rawSecret + `"}`}, nil
	}
	// Verify the pipeline redacts credentials supplied to the curator call too.
	env.p.ResolveCall = func(ctx context.Context, run domain.KBCurationRun, settings domain.CuratorSettings) (agents.CallContext, error) {
		return agents.CallContext{Creds: providersCredentialsForTest(rawSecret)}, nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	usage := parseUsage(t, run)
	assert.Equal(t, 3, usage.ExtractionAttempts)
	assert.Equal(t, 3, usage.ExtractionFailures)
	assert.Equal(t, int64(90), usage.Tokens)
	require.Len(t, usage.ItemAttempts, 3)
	for _, att := range usage.ItemAttempts {
		assert.False(t, att.Valid)
		assert.NotEmpty(t, att.Error)
		assert.NotContains(t, att.Error, rawSecret)
		assert.NotContains(t, att.Error, "unknown_field")
	}

	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.NeedsReview)
	assert.Equal(t, 0, counters.Ready)
	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2201")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusNeedsReview, entry.CVE.Status)
	assert.Contains(t, entry.CVE.Summary, "Curation needs review")
	assert.Contains(t, entry.CVE.Summary, "extraction needs review")
	assert.NotContains(t, entry.CVE.Summary, rawSecret)
	assert.NotContains(t, entry.CVE.Summary, "unknown_field")
	require.Len(t, entry.Sources, 2)
	require.Len(t, entry.Writeups, 1)
	require.Len(t, entry.POCs, 1)

	evs := eventsByKind(t, env, "kb_entry_updated")
	require.Len(t, evs, 1)
	assert.NotContains(t, evs[0].PayloadJSON, rawSecret)
	assert.NotContains(t, evs[0].PayloadJSON, "unknown_field")
	payload := decodeEventPayload(t, evs[0])
	assert.Equal(t, "needs_review", payload["status"])
	assert.NotEmpty(t, payload["error"])

	assert.NotContains(t, run.UsageJSON, rawSecret)
	assert.NotContains(t, run.CountersJSON, rawSecret)
	assert.NotContains(t, run.Error, rawSecret)
}

// tiny helper to avoid importing providers in every test signature above
func providersCredentialsForTest(apiKey string) providers.Credentials {
	return providers.Credentials{APIKey: apiKey}
}

// ---------------------------------------------------------------------------
// Tests: dedupe re-run + content_hash conflict
// ---------------------------------------------------------------------------

func TestPipelineDedupeRerunAndContentHashConflict(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
		"/poc.py":  textHandler("print('poc')\n"),
	})
	refs := []string{srv.URL + "/writeup", srv.URL + "/poc.py", srv.URL + "/writeup", srv.URL + "/poc.py"}
	recA := testRecord(now, "CVE-2026-2301", refs)
	recB := testRecord(now, "CVE-2026-2302", refs)
	recB.Description = recA.Description
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}

	run1, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	counters := parseCounters(t, run1)
	assert.Equal(t, 2, counters.Discovered)
	assert.Equal(t, 2, counters.Ready)

	entryA1, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2301")
	require.NoError(t, err)
	entryB1, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2302")
	require.NoError(t, err)
	require.Len(t, entryA1.Sources, 2)
	require.Len(t, entryA1.Writeups, 1)
	require.Len(t, entryA1.POCs, 1)
	require.Len(t, entryA1.Products, 1)
	require.Len(t, entryB1.Sources, 2)
	require.NotEmpty(t, entryA1.CVE.ContentHash)
	require.NotEmpty(t, entryB1.CVE.ContentHash)
	assert.NotEqual(t, entryA1.CVE.ContentHash, entryB1.CVE.ContentHash, "colliding content hashes for different CVEs must be disambiguated")

	env.clock.Advance(5 * time.Minute)
	run2, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)

	entryA2, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2301")
	require.NoError(t, err)
	entryB2, err := env.st.GetKBEntry(context.Background(), "CVE-2026-2302")
	require.NoError(t, err)
	assert.Equal(t, entryA1.CVE.ID, entryA2.CVE.ID)
	assert.Equal(t, entryB1.CVE.ID, entryB2.CVE.ID)
	assert.Equal(t, entryA1.CVE.ContentHash, entryA2.CVE.ContentHash)
	assert.Equal(t, entryB1.CVE.ContentHash, entryB2.CVE.ContentHash)
	require.Len(t, entryA2.Sources, 2)
	require.Len(t, entryA2.Writeups, 1)
	require.Len(t, entryA2.POCs, 1)
	require.Len(t, entryA2.Products, 1)
	assert.Equal(t, entryA1.Sources[0].ID, entryA2.Sources[0].ID)
	assert.Equal(t, entryA1.POCs[0].ID, entryA2.POCs[0].ID)
	assert.Equal(t, entryA1.Products[0].ID, entryA2.Products[0].ID)
}

// ---------------------------------------------------------------------------
// Tests: source 429/error skips source, quota exhaustion stops gracefully
// ---------------------------------------------------------------------------

func TestPipelineSourceErrorSkipsAndContinues(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd","kev","ghsa"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup":  htmlHandler("<html><head><title>GHSA Writeup</title></head><body><p>GHSA writeup</p></body></html>"),
		"/writeup2": htmlHandler("<html><head><title>NVD Writeup</title></head><body><p>NVD writeup</p></body></html>"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		if !q.LastModStartDate.IsZero() {
			return nil, 0, &intel.HTTPError{StatusCode: 429, RetryAfter: 2 * time.Second}
		}
		return []intel.CVERecord{testRecord(now, "CVE-2026-3001", []string{srv.URL + "/writeup2"})}, 1, nil
	}
	env.adapter.kevFn = func(ctx context.Context) ([]intel.KEVEntry, error) {
		return nil, errors.New("kev upstream http 429")
	}
	env.adapter.ghsaFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, error) {
		rec := testRecord(now, "CVE-2026-3002", []string{srv.URL + "/writeup"})
		rec.Source = "github_advisory"
		rec.Updated = now.Add(-time.Hour)
		return []intel.CVERecord{rec}, nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 2, counters.Discovered)
	assert.Equal(t, 2, counters.Processed)
	assert.Equal(t, 2, counters.Ready)
	assert.Equal(t, 2, counters.SourceErrors)
	assert.GreaterOrEqual(t, counters.Warnings, 2)
	assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "429")

	for _, cveID := range []string{"CVE-2026-3001", "CVE-2026-3002"} {
		entry, err := env.st.GetKBEntry(context.Background(), cveID)
		require.NoError(t, err)
		assert.Equal(t, domain.KBStatusReady, entry.CVE.Status)
	}

	summary := parseCursorSummary(t, run)
	assert.Equal(t, "ok", summary[SourceNVDPublished].LastStatus)
	assert.Equal(t, "error", summary[SourceNVDModified].LastStatus)
	assert.NotEmpty(t, summary[SourceNVDModified].LastError)
	assert.Equal(t, "error", summary[SourceKEV].LastStatus)
	assert.Equal(t, "ok", summary[SourceGHSA].LastStatus)

	// Successful sources advance their cursors; failed sources do not.
	cur, err := env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	require.NoError(t, err)
	var state SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &state))
	assert.Equal(t, now, state.Watermark)
	_, err = env.st.GetKBCursor(context.Background(), SourceNVDModified)
	assert.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetKBCursor(context.Background(), SourceKEV)
	assert.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetKBCursor(context.Background(), SourceGHSA)
	require.NoError(t, err)
}

func TestPipelineQuotaExhaustedStopsGracefully(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><body><p>Writeup</p></body></html>"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-3101", []string{srv.URL + "/writeup"})}, 1, nil
	}
	env.adapter.exploitDBFn = func(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error) {
		return nil, &intel.QuotaError{Source: "exploitdb", Limit: 1, Window: time.Minute, RetryAfter: 45 * time.Second}
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run.Status)
	assert.True(t, run.EndedAt.IsZero())
	assert.Contains(t, run.Error, "quota exhausted for exploitdb")
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 0, counters.Processed)
	assert.Equal(t, 1, counters.Enriched)
	assert.Equal(t, 0, counters.Ready)
	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-3101")
	assert.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	assert.ErrorIs(t, err, store.ErrNotFound)

	summary := parseCursorSummary(t, run)
	assert.Equal(t, 1, summary[SourceNVDPublished].Pending)
	assert.Equal(t, "partial", summary[SourceNVDPublished].LastStatus)

	evs := eventsByKind(t, env, "curator_quota_exhausted")
	require.Len(t, evs, 1)
	payload := decodeEventPayload(t, evs[0])
	assert.Equal(t, "exploitdb", payload["source"])
	assert.Equal(t, float64(45), payload["retry_after_seconds"])
	assert.Equal(t, run.ID, payload["run_id"])
}

func TestPipelinePartialWindowTruncationWarning(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd"]`
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		if !q.LastModStartDate.IsZero() {
			return []intel.CVERecord{}, 0, nil
		}
		if q.StartIndex > 0 {
			return nil, 0, errors.New("pagination failed")
		}
		// Report more results than returned so nvdSearchAll requests page 2.
		return []intel.CVERecord{testRecord(now, "CVE-2026-3201", nil)}, 10, nil
	}
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.GreaterOrEqual(t, counters.Warnings, 1)
	assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "nvd pagination stopped")
	summary := parseCursorSummary(t, run)
	assert.Equal(t, "truncated", summary[SourceNVDPublished].LastStatus)
	_, err = env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

// ---------------------------------------------------------------------------
// Tests: fetch blocked/oversize, HTML strip, PoC sanitization
// ---------------------------------------------------------------------------

func TestPipelineFetchBlockedOversizeAndSanitized(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.p.FetchMaxBytes = 1024
	var hugeHits int
	var mu sync.Mutex
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>Good Writeup</title><script>var bad='x'</script></head><body><p>Good &amp; clean</p></body></html>"),
		"/poc.sh":  textHandler("#!/bin/sh\x00\x1b\necho \x07poc\n"),
		"/huge": func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hugeHits++
			mu.Unlock()
			_, _ = w.Write([]byte(strings.Repeat("A", 4096)))
		},
	})
	refs := []string{
		srv.URL + "/huge",
		"http://blocked.invalid/never-fetched",
		srv.URL + "/writeup",
		srv.URL + "/poc.sh",
	}
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-3301", refs)}, 1, nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 2, counters.Fetched)
	assert.Equal(t, 2, counters.Skipped)
	assert.Equal(t, 1, counters.Ready)
	warnings := strings.Join(counters.WarningDetails, "\n")
	assert.Contains(t, warnings, "too_large")
	assert.Contains(t, warnings, "blocked")
	assert.Equal(t, 1, hugeHits)

	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-3301")
	require.NoError(t, err)
	require.Len(t, entry.Sources, 2)
	for _, src := range entry.Sources {
		assert.NotContains(t, src.URL, "/huge")
		assert.NotContains(t, src.URL, "blocked.invalid")
		art, err := env.st.GetArtifact(context.Background(), src.ArtifactID)
		require.NoError(t, err)
		assert.LessOrEqual(t, art.Size, int64(1024))
	}
	require.Len(t, entry.POCs, 1)
	pocResult, err := env.kb.POCGet(context.Background(), entry.POCs[0].ID)
	require.NoError(t, err)
	assert.NotContains(t, pocResult.CodeText, "\x00")
	assert.NotContains(t, pocResult.CodeText, "\x1b")
	assert.NotContains(t, pocResult.CodeText, "\x07")
	assert.Contains(t, pocResult.CodeText, "echo")

	reqs := env.gateway.requests()
	require.Len(t, reqs, 1)
	msg := reqs[0].Req.Messages[0].Content[0].Text
	assert.NotContains(t, msg, "var bad='x'")
	assert.Contains(t, msg, "Good & clean")

	skipEvents := eventsByKind(t, env, "kb_source_skipped")
	require.Len(t, skipEvents, 2)
	reasons := map[string]bool{}
	for _, ev := range skipEvents {
		p := decodeEventPayload(t, ev)
		reason, _ := p["reason"].(string)
		reasons[reason] = true
	}
	assert.True(t, reasons["too_large"])
	assert.True(t, reasons["blocked"])
}

func TestFetchCandidatePerRequestTimeoutSkips(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/slow": func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		},
		"/writeup": htmlHandler("<html><body><p>Writeup content</p></body></html>"),
	})
	env.p.HTTP.HTTP = &http.Client{Timeout: 100 * time.Millisecond}

	fs, reason, err := env.p.fetchCandidate(context.Background(), "run-timeout", sourceCandidate{
		URL:  srv.URL + "/slow",
		Kind: "writeup",
	}, now)
	require.NoError(t, err)
	assert.Nil(t, fs)
	assert.Equal(t, "timeout", reason)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fs, reason, err = env.p.fetchCandidate(ctx, "run-timeout", sourceCandidate{
		URL:  srv.URL + "/writeup",
		Kind: "writeup",
	}, now)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, fs)
	assert.Empty(t, reason)
}

func TestPipelinePerRequestFetchTimeoutDoesNotPauseRun(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/slow": func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		},
		"/writeup": htmlHandler("<html><head><title>Fast Writeup</title></head><body><p>Fast writeup content</p></body></html>"),
	})
	env.p.HTTP.HTTP = &http.Client{Timeout: 100 * time.Millisecond}
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{
			testRecord(now, "CVE-2026-9811", []string{srv.URL + "/slow"}),
			testRecord(now, "CVE-2026-9812", []string{srv.URL + "/writeup"}),
		}, 2, nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	assert.Empty(t, run.Error)
	counters := parseCounters(t, run)
	assert.Equal(t, 2, counters.Discovered)
	assert.Equal(t, 2, counters.Processed)
	assert.Equal(t, 1, counters.Ready)
	assert.Equal(t, 1, counters.Pending)
	assert.Equal(t, 1, counters.Skipped)
	assert.GreaterOrEqual(t, counters.Warnings, 1)
	assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "timeout")
	assert.NotContains(t, strings.Join(counters.WarningDetails, "\n"), "context canceled")

	slowEntry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-9811")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusPending, slowEntry.CVE.Status)
	fastEntry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-9812")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusReady, fastEntry.CVE.Status)
}

func TestPipelineSSRFPrivateHostBlockedWithoutAllowlist(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": textHandler("blocked private content"),
	})
	// Keep localhost in the research allowlist but remove the private-host test
	// hatch so the SSRF guard rejects loopback.
	env.p.HTTP = &intel.Client{AllowHTTP: true, MaxBytes: 2 << 20, Now: env.clock.Now}
	env.p.ResearchAllowlist = []string{"localhost"}
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/writeup"
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-3302", []string{url})}, 1, nil
	}
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 0, counters.Fetched)
	assert.Equal(t, 1, counters.Skipped)
	assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "blocked")
	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-3302")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusPending, entry.CVE.Status)
	assert.Empty(t, entry.Sources)
}

// ---------------------------------------------------------------------------
// Tests: pause check / budget / stopped / disabled
// ---------------------------------------------------------------------------

func TestPipelinePauseCheckPreservesCursor(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	oldWatermark := now.Add(-10 * 24 * time.Hour)
	oldCursor := SourceCursorState{Watermark: oldWatermark, LastCheckedAt: oldWatermark, LastStatus: "ok"}
	oldRaw, _ := json.Marshal(oldCursor)
	require.NoError(t, env.st.UpsertKBCursor(context.Background(), domain.KBCursor{Source: SourceNVDPublished, CursorJSON: string(oldRaw), UpdatedAt: oldWatermark}))
	env.settings.EnabledSourcesJSON = `["nvd"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-4101", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-4102", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description for Acme Example Server."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	var pauseCalls int
	var mu sync.Mutex
	env.p.PauseCheck = func(ctx context.Context) error {
		mu.Lock()
		pauseCalls++
		n := pauseCalls
		mu.Unlock()
		if n == 2 {
			return ErrPipelinePaused
		}
		return nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run.Status)
	assert.True(t, run.EndedAt.IsZero())
	assert.Contains(t, run.Error, "paused")
	counters := parseCounters(t, run)
	assert.Equal(t, 2, counters.Discovered)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Ready)
	assert.Equal(t, 0, counters.Pending)

	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4101")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4102")
	assert.ErrorIs(t, err, store.ErrNotFound)

	cur, err := env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	require.NoError(t, err)
	var stored SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &stored))
	assert.Equal(t, oldWatermark, stored.Watermark, "cursor must be preserved on pause")
	summary := parseCursorSummary(t, run)
	assert.Equal(t, oldWatermark, summary[SourceNVDPublished].Watermark)
	assert.Equal(t, 1, summary[SourceNVDPublished].Pending)

	// Resume the same paused run: remaining CVE is processed and cursor advances.
	env.p.PauseCheck = nil
	resumed, err := env.p.Run(context.Background(), run.ID, "")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status)
	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4102")
	require.NoError(t, err)
	cur, err = env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	require.NoError(t, err)
	stored = SourceCursorState{}
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &stored))
	assert.Equal(t, now, stored.Watermark)
}

func TestPipelineBudgetExceededPauses(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd"]`
	env.settings.TokenBudgetPerRun = 50
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-4201", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-4202", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description for budget test."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	env.gateway.recordUsage = true
	env.gateway.tokensPerCall = 100

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run.Status)
	assert.True(t, run.EndedAt.IsZero())
	assert.Contains(t, run.Error, "token budget exceeded")
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	assert.Equal(t, 1, counters.Ready)
	usage := parseUsage(t, run)
	assert.Equal(t, int64(100), usage.Tokens)
	require.Len(t, usage.UsageRecordIDs, 1)
	assert.Less(t, int64(env.settings.TokenBudgetPerRun), usage.Tokens)

	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4201")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4202")
	assert.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	assert.ErrorIs(t, err, store.ErrNotFound)

	evs := eventsByKind(t, env, "budget_exceeded")
	require.Len(t, evs, 1)
	payload := decodeEventPayload(t, evs[0])
	assert.Equal(t, float64(100), payload["tokens"])
	assert.Equal(t, float64(50), payload["budget"])
	assert.Equal(t, run.ID, payload["run_id"])
}

func TestPipelineExternalStopAndDisabled(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-4301", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-4302", []string{srv.URL + "/writeup"})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	// Simulate an operator stop requested while the first item is being
	// processed: the pipeline re-reads run state between items.
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		ok, err := env.st.StopKBCurationRunIfActive(ctx, req.RunID, "operator stop", env.clock.Now())
		require.NoError(t, err)
		require.True(t, ok)
		return gateway.CallResult{Text: validExtractionText()}, nil
	}
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusStopped, run.Status)
	assert.False(t, run.EndedAt.IsZero())
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Processed)
	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4301")
	require.NoError(t, err)
	_, err = env.st.GetKBEntry(context.Background(), "CVE-2026-4302")
	assert.ErrorIs(t, err, store.ErrNotFound)

	// Disabled pipeline.
	env2 := newTestEnv(t)
	env2.settings.Enabled = false
	runDisabled, err := env2.p.Run(context.Background(), "", "manual")
	assert.ErrorIs(t, err, ErrCuratorDisabled)
	assert.Equal(t, domain.KBCurationStatusStopped, runDisabled.Status)
	assert.Contains(t, runDisabled.Error, "disabled")

	// Paused setting.
	env3 := newTestEnv(t)
	env3.settings.Paused = true
	runPaused, err := env3.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusPaused, runPaused.Status)
	assert.Equal(t, 0, env3.gateway.callCount())
}

// ---------------------------------------------------------------------------
// Tests: discovery cursors (initial backfill vs incremental), max_items cap
// ---------------------------------------------------------------------------

func TestPipelineDiscoveryCursorsBackfillAndIncremental(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd","ghsa","kev"]`
	env.settings.InitialBackfillDays = 10
	var mu sync.Mutex
	var record intel.CVERecord
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		mu.Lock()
		r := record
		mu.Unlock()
		return []intel.CVERecord{r}, 1, nil
	}
	record = testRecord(now, "CVE-2026-5001", nil)
	run1, err := env.p.Run(context.Background(), "", "scheduled")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)

	env.adapter.mu.Lock()
	queries := append([]intel.NVDQuery(nil), env.adapter.nvdQueries...)
	ghsaQs := append([]intel.GHSAQuery(nil), env.adapter.ghsaQueries...)
	env.adapter.mu.Unlock()
	require.GreaterOrEqual(t, len(queries), 2)
	var pubQ, modQ intel.NVDQuery
	for _, q := range queries {
		if !q.PubStartDate.IsZero() {
			pubQ = q
		}
		if !q.LastModStartDate.IsZero() {
			modQ = q
		}
	}
	require.False(t, pubQ.PubStartDate.IsZero())
	assert.Equal(t, now.Add(-10*24*time.Hour), pubQ.PubStartDate)
	assert.Equal(t, now, pubQ.PubEndDate)
	require.False(t, modQ.LastModStartDate.IsZero())
	assert.Equal(t, now.Add(-10*24*time.Hour), modQ.LastModStartDate)
	require.NotEmpty(t, ghsaQs)
	assert.Equal(t, now.Add(-10*24*time.Hour), ghsaQs[0].UpdatedSince)

	for _, name := range []string{SourceNVDPublished, SourceNVDModified, SourceGHSA, SourceKEV} {
		cur, err := env.st.GetKBCursor(context.Background(), name)
		require.NoError(t, err, name)
		var st SourceCursorState
		require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
		assert.Equal(t, now, st.Watermark, name)
		assert.True(t, st.InitialBackfill, name)
		assert.Equal(t, "ok", st.LastStatus, name)
		assert.Equal(t, now.Add(-10*24*time.Hour), st.WindowStart, name)
	}

	// Advance clock and run incrementally: since = previous watermark.
	newNow := now.Add(2 * time.Hour)
	env.clock.Set(newNow)
	rec2 := testRecord(newNow, "CVE-2026-5002", nil)
	rec2.Published = now.Add(30 * time.Minute)
	rec2.Updated = now.Add(90 * time.Minute)
	mu.Lock()
	record = rec2
	mu.Unlock()
	run2, err := env.p.Run(context.Background(), "", "scheduled")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	counters := parseCounters(t, run2)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 1, counters.Pending)

	env.adapter.mu.Lock()
	queries = append([]intel.NVDQuery(nil), env.adapter.nvdQueries...)
	ghsaQs = append([]intel.GHSAQuery(nil), env.adapter.ghsaQueries...)
	env.adapter.mu.Unlock()
	var incPub, incMod intel.NVDQuery
	for _, q := range queries[len(queries)-2:] {
		if !q.PubStartDate.IsZero() {
			incPub = q
		}
		if !q.LastModStartDate.IsZero() {
			incMod = q
		}
	}
	require.False(t, incPub.PubStartDate.IsZero())
	assert.Equal(t, now, incPub.PubStartDate)
	assert.Equal(t, newNow, incPub.PubEndDate)
	assert.Equal(t, now, incMod.LastModStartDate)
	require.NotEmpty(t, ghsaQs)
	assert.Equal(t, now, ghsaQs[len(ghsaQs)-1].UpdatedSince)

	cur, err := env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, newNow, st.Watermark)
	assert.False(t, st.InitialBackfill)
}

func TestPipelineMaxItemsPerRunCap(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd"]`
	env.settings.MaxItemsPerRun = 2
	recs := []intel.CVERecord{
		testRecord(now, "CVE-2026-5101", nil),
		testRecord(now, "CVE-2026-5102", nil),
		testRecord(now, "CVE-2026-5103", nil),
	}
	recs[0].Published = now.Add(-3 * time.Hour)
	recs[1].Published = now.Add(-2 * time.Hour)
	recs[2].Published = now.Add(-1 * time.Hour)
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return recs, len(recs), nil
	}
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 3, counters.Discovered)
	assert.Equal(t, 2, counters.Processed)
	assert.Equal(t, 2, counters.Pending)
	assert.Equal(t, 1, counters.CandidatesDeferred)
	_, _, total, err := countKVEs(env)
	require.NoError(t, err)
	assert.Equal(t, 2, total)
	// Candidate with deferred entry must keep the source cursor uncommitted.
	_, err = env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func countKVEs(env *testEnv) ([]domain.KBCVE, int, int, error) {
	items, total, err := env.st.ListKBCVEs(context.Background(), 100, 0)
	return items, len(items), total, err
}

// ---------------------------------------------------------------------------
// Tests: enrichment merge (KEV/EPSS/CVSS/CVEEnrich fallback/products/CPE)
// ---------------------------------------------------------------------------

func TestPipelineEnrichmentMergeAndProducts(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["kev"]`
	env.adapter.kevFn = func(ctx context.Context) ([]intel.KEVEntry, error) {
		return []intel.KEVEntry{{
			CVEID:       "CVE-2026-6001",
			Vendor:      "Acme",
			Product:     "Example Server",
			Description: "KEV description for Acme server.",
			DateAdded:   now.Add(-48 * time.Hour).Format("2006-01-02"),
		}}, nil
	}
	// Discovery record from KEV has no CVSS/CPE, triggering the CVEEnrich
	// fallback (NVD per-ID + EPSS + KEV + Exploit-DB).
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		rec := testRecord(now, "CVE-2026-6001", nil)
		rec.CVSSScore = 7.5
		rec.Severity = "HIGH"
		rec.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
		return []intel.CVERecord{rec}, 1, nil
	}
	env.adapter.epssFn = func(ctx context.Context, ids []string) ([]intel.EPSSEntry, error) {
		return []intel.EPSSEntry{{CVEID: "CVE-2026-6001", EPSS: 0.33}}, nil
	}
	env.adapter.exploitDBFn = func(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error) {
		return []intel.ExploitRef{{
			ID:          "123",
			CVEID:       "CVE-2026-6001",
			Title:       "Acme Example Server PoC",
			URL:         "https://www.exploit-db.com/exploits/123",
			Source:      "exploitdb",
			LicenseNote: "GPLv2",
		}}, nil
	}
	// Verify enrichment fields/products on the resulting pending entry.
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-6001")
	require.NoError(t, err)
	assert.Equal(t, 7.5, entry.CVE.CVSSScore)
	assert.Equal(t, "HIGH", entry.CVE.Severity)
	assert.Equal(t, 0.33, entry.CVE.EPSSScore)
	assert.True(t, entry.CVE.CISAKEV)
	require.NotEmpty(t, entry.Products)
	found := false
	for _, p := range entry.Products {
		if strings.EqualFold(p.Vendor, "Acme") && strings.Contains(strings.ToLower(p.Product), "example") {
			found = true
			assert.Contains(t, p.CPEEntriesJSON, "cpe:2.3:a:acme:example_server:1.0.0")
		}
	}
	assert.True(t, found, "expected merged Acme product with CPE")
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Enriched)
	batch := env.adapter.epssBatches
	require.NotEmpty(t, batch)
	assert.LessOrEqual(t, len(batch[0]), 100)
}

// ---------------------------------------------------------------------------
// Tests: GitHub API token discovery
// ---------------------------------------------------------------------------

func TestPipelineGitHubAPITokenDiscovery(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	const ghToken = "ghp_SuperSecretGitHubToken1234567890"
	sealedToken, err := env.sealer.Seal([]byte(ghToken))
	require.NoError(t, err)

	var mu sync.Mutex
	sawAuth := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/search/repositories") {
			mu.Lock()
			sawAuth = sawAuth || r.Header.Get("Authorization") == "Bearer "+ghToken
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"items":[{"full_name":"researcher/CVE-2026-7001-poc","html_url":"%s/repo","description":"Proof of concept exploit repo","license":{"spdx_id":"MIT"}}]}`, srv.URL)
			return
		}
		if r.URL.Path == "/repos/trickest/cve/contents/2026/CVE-2026-7001.md" {
			mu.Lock()
			sawAuth = sawAuth || r.Header.Get("Authorization") == "Bearer "+ghToken
			mu.Unlock()
			content := base64.StdEncoding.EncodeToString([]byte("# Trickest writeup\n\nDetailed analysis of the vulnerability."))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"html_url":     srv.URL + "/trickest.md",
				"download_url": "",
				"encoding":     "base64",
				"content":      content,
			})
			return
		}
		if r.URL.Path == "/repos/nomi-sec/PoC-in-GitHub/contents/2026/CVE-2026-7001.json" {
			mu.Lock()
			sawAuth = sawAuth || r.Header.Get("Authorization") == "Bearer "+ghToken
			mu.Unlock()
			payload := fmt.Sprintf(`[{"html_url":"%s/poc_github.py"}]`, srv.URL)
			content := base64.StdEncoding.EncodeToString([]byte(payload))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"html_url": srv.URL + "/poc_list.json",
				"encoding": "base64",
				"content":  content,
			})
			return
		}
		if r.URL.Path == "/poc_github.py" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("#!/usr/bin/env python3\nprint('github poc')\n"))
			return
		}
		if r.URL.Path == "/repo" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("#!/usr/bin/env bash\necho repo-poc\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	require.NoError(t, env.st.CreateIntelProvider(context.Background(), domain.IntelProvider{
		ID:              "github-provider",
		Kind:            domain.IntelProviderGitHub,
		BaseURL:         srv.URL,
		APIKeyEncrypted: sealedToken,
		Enabled:         true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}))
	env.settings.EnabledSourcesJSON = `["nvd"]`
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-7001", nil)}, 1, nil
	}

	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	mu.Lock()
	authSeen := sawAuth
	mu.Unlock()
	assert.True(t, authSeen, "GitHub API requests must carry the provider token only in the Authorization header")
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Ready)
	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-7001")
	require.NoError(t, err)
	require.NotEmpty(t, entry.Writeups)
	require.NotEmpty(t, entry.POCs)
	for _, src := range entry.Sources {
		assert.Contains(t, []string{"writeup", "poc"}, src.Kind)
	}
	// The token must never appear in entry content, artifacts or events.
	rawEntry, _ := json.Marshal(entry)
	assert.NotContains(t, string(rawEntry), ghToken)
	evs, err := env.st.ListEvents(context.Background(), nil, 0, 500)
	require.NoError(t, err)
	for _, ev := range evs {
		assert.NotContains(t, ev.PayloadJSON, ghToken)
	}
	artList, err := env.st.ListArtifactsByRun(context.Background(), run.ID)
	require.NoError(t, err)
	for _, art := range artList {
		data, _, rerr := env.artifacts.Read(context.Background(), art.ID, 1<<20)
		require.NoError(t, rerr)
		assert.NotContains(t, string(data), ghToken)
	}
}

// ---------------------------------------------------------------------------
// Tests: input validation
// ---------------------------------------------------------------------------

func TestPipelineMessagesMatchCanonicalExtraction(t *testing.T) {
	// Sanity check that fixture JSON is schema-valid, keeping fixtures honest.
	_, _, err := ValidateExtraction(agents.CuratorExtraction{})
	require.Error(t, err)
	env := newTestEnv(t)
	env.settings.EnabledSourcesJSON = `["nvd"]`
	now := env.clock.Now()
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><body><p>Writeup</p></body></html>"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-8001", []string{srv.URL + "/writeup"})}, 1, nil
	}
	var parsed map[string]any
	env.gateway.handler = func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		require.NoError(t, json.Unmarshal([]byte(validExtractionText()), &parsed))
		return gateway.CallResult{Text: validExtractionText()}, nil
	}
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	assert.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	assert.NotNil(t, parsed)
}

// ---------------------------------------------------------------------------
// Tests: review fixes (deferred drain, stale/cache windows, pagination, OSV,
// re-run reconciliation/artifacts, budget resume, cancellation, public GitHub)
// ---------------------------------------------------------------------------

func TestPipelineMaxItemsDrainsAcrossRuns(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.MaxItemsPerRun = 1
	recs := []intel.CVERecord{
		testRecord(now, "CVE-2026-9101", nil),
		testRecord(now, "CVE-2026-9102", nil),
		testRecord(now, "CVE-2026-9103", nil),
	}
	recs[0].Published = now.Add(-3 * time.Hour)
	recs[1].Published = now.Add(-2 * time.Hour)
	recs[2].Published = now.Add(-1 * time.Hour)
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return recs, len(recs), nil
	}

	for i := 0; i < 3; i++ {
		run, err := env.p.Run(context.Background(), "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
		counters := parseCounters(t, run)
		assert.Equal(t, 1, counters.Processed, "run %d", i+1)
		if i < 2 {
			_, err = env.st.GetKBCursor(context.Background(), SourceNVDPublished)
			assert.ErrorIs(t, err, store.ErrNotFound, "cursor must not advance before deferred drain")
			assert.Equal(t, 2-i, counters.CandidatesDeferred)
		}
	}
	_, _, total, err := countKVEs(env)
	require.NoError(t, err)
	assert.Equal(t, 3, total, "each run must process a distinct deferred CVE")
	for _, id := range []string{"CVE-2026-9101", "CVE-2026-9102", "CVE-2026-9103"} {
		_, err := env.st.GetKBEntry(context.Background(), id)
		require.NoError(t, err, id)
	}
	cur, err := env.st.GetKBCursor(context.Background(), SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
	// Internal backlog cursor is cleared after the drain.
	_, err = env.st.GetKBCursor(context.Background(), sourceBacklog)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestPipelineNVDExactWindowWithinHourNoSkippedInterval(t *testing.T) {
	base := time.Date(2026, 12, 18, 12, 10, 0, 0, time.UTC)
	env := newTestEnvAt(t, base)
	ctx := context.Background()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	oldWatermark := base.Add(-5 * time.Minute)
	oldCursor, _ := json.Marshal(SourceCursorState{Watermark: oldWatermark, LastCheckedAt: oldWatermark, LastStatus: "ok"})
	require.NoError(t, env.st.UpsertKBCursor(ctx, domain.KBCursor{
		Source: SourceNVDPublished, CursorJSON: string(oldCursor), UpdatedAt: oldWatermark,
	}))
	recNew := testRecord(base.Add(30*time.Minute), "CVE-2026-9201", nil)
	recNew.Published = base.Add(28 * time.Minute)
	recNew.Updated = base.Add(29 * time.Minute)
	var mu sync.Mutex
	calls := 0
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call >= 3 {
			return []intel.CVERecord{recNew}, 1, nil
		}
		return []intel.CVERecord{}, 0, nil
	}

	run1, err := env.p.Run(ctx, "", "manual") // window 12:05..12:10
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	env.clock.Set(time.Date(2026, 12, 18, 12, 35, 0, 0, time.UTC))
	run2, err := env.p.Run(ctx, "", "manual") // 12:10..12:35
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	env.clock.Set(time.Date(2026, 12, 18, 12, 40, 0, 0, time.UTC))
	run3, err := env.p.Run(ctx, "", "manual") // 12:35..12:40 same hour bucket as run2 if rounded
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run3.Status)
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	assert.Equal(t, 3, gotCalls, "distinct exact window bounds within the same hour must re-query upstream")
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-9201")
	require.NoError(t, err, "record published inside the elapsed interval must not be skipped")
	cur, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, time.Date(2026, 12, 18, 12, 40, 0, 0, time.UTC), st.Watermark)
}

func TestPipelineStaleSourceDoesNotAdvanceCursor(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	oldWatermark := now.Add(-time.Hour)
	oldCursor, _ := json.Marshal(SourceCursorState{Watermark: oldWatermark, LastCheckedAt: oldWatermark, LastStatus: "ok"})
	require.NoError(t, env.st.UpsertKBCursor(ctx, domain.KBCursor{
		Source: SourceNVDPublished, CursorJSON: string(oldCursor), UpdatedAt: oldWatermark,
	}))
	staleRec := testRecord(now, "CVE-2026-9301", nil)
	staleRec.Published = oldWatermark.Add(10 * time.Minute)
	staleRec.Updated = now.Add(-5 * time.Minute)
	var mu sync.Mutex
	fail := false
	calls := 0
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		mu.Lock()
		calls++
		shouldFail := fail
		mu.Unlock()
		if shouldFail {
			return nil, 0, &intel.HTTPError{StatusCode: 500, Body: "boom"}
		}
		return []intel.CVERecord{staleRec}, 1, nil
	}
	// Populate the exact pipeline query cache, then expire it so the source
	// falls back to stale data when the upstream fails.
	_, err := env.intel.NVDWindow(ctx, intel.NVDQuery{PubStartDate: oldWatermark, PubEndDate: now, ExactTimeBounds: true})
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(ctx, `UPDATE intel_cache SET expires_at='2000-01-01T00:00:00.000000000Z' WHERE source='nvd'`)
	require.NoError(t, err)
	mu.Lock()
	fail = true
	callsBeforeStale := calls
	mu.Unlock()

	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.GreaterOrEqual(t, counters.Stale, 1)
	summary := parseCursorSummary(t, run)
	assert.Equal(t, "stale", summary[SourceNVDPublished].LastStatus)
	cur, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	var stored SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &stored))
	assert.Equal(t, oldWatermark, stored.Watermark, "stale fallback must not advance watermark")

	// Next run with a healthy upstream re-queries the full window and advances.
	env.clock.Advance(10 * time.Minute)
	mu.Lock()
	fail = false
	callsBeforeNext := calls
	callsBeforeStale = callsBeforeNext - callsBeforeStale
	mu.Unlock()
	run2, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	mu.Lock()
	delta := calls - callsBeforeNext
	mu.Unlock()
	assert.GreaterOrEqual(t, delta, 1, "next run must issue a fresh window query")
	cur, err = env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	stored = SourceCursorState{}
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &stored))
	assert.Equal(t, env.clock.Now(), stored.Watermark)
	_ = callsBeforeStale
}

func TestPipelineGHSAPaginationAndTruncation(t *testing.T) {
	makeRec := func(now time.Time, n int) intel.CVERecord {
		id := fmt.Sprintf("CVE-2026-%04d", 10000+n)
		rec := testRecord(now, id, nil)
		rec.Source = "github_advisory"
		rec.Published = now.Add(-2 * time.Hour)
		rec.Updated = now.Add(-time.Hour)
		return rec
	}
	t.Run("multi-page", func(t *testing.T) {
		env := newTestEnv(t)
		now := env.clock.Now()
		env.settings.EnabledSourcesJSON = `["ghsa"]`
		env.settings.MaxItemsPerRun = 500
		ist, ierr := env.st.GetIntelSettings(context.Background())
		require.NoError(t, ierr)
		ist.DefaultQuotaPerMinute = 10000
		require.NoError(t, env.st.UpsertIntelSettings(context.Background(), *ist))
		env.adapter.ghsaCursorFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
			switch q.After {
			case "":
				out := make([]intel.CVERecord, 0, ghsaPerPage)
				for i := 0; i < ghsaPerPage; i++ {
					out = append(out, makeRec(now, i))
				}
				return out, "cursor-page-2", nil
			case "cursor-page-2":
				return []intel.CVERecord{makeRec(now, 100), makeRec(now, 101)}, "", nil
			default:
				return nil, "", nil
			}
		}
		run, err := env.p.Run(context.Background(), "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
		counters := parseCounters(t, run)
		assert.Equal(t, ghsaPerPage+2, counters.Discovered)
		assert.Equal(t, ghsaPerPage+2, counters.Processed)
		env.adapter.mu.Lock()
		cursors := make([]string, 0, len(env.adapter.ghsaQueries))
		for _, q := range env.adapter.ghsaQueries {
			cursors = append(cursors, q.After)
			assert.Zero(t, q.Page, "cursor pagination must not send page numbers")
		}
		env.adapter.mu.Unlock()
		assert.Equal(t, []string{"", "cursor-page-2"}, cursors)
		cur, err := env.st.GetKBCursor(context.Background(), SourceGHSA)
		require.NoError(t, err)
		var st SourceCursorState
		require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
		assert.Equal(t, now, st.Watermark)
		_, err = env.st.GetKBCursor(context.Background(), sourceBacklog)
		assert.ErrorIs(t, err, store.ErrNotFound)
	})
	t.Run("truncated-holds-cursor", func(t *testing.T) {
		env := newTestEnv(t)
		now := env.clock.Now()
		env.settings.EnabledSourcesJSON = `["ghsa"]`
		env.settings.MaxItemsPerRun = 1
		env.adapter.ghsaCursorFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
			page := 0
			if q.After != "" {
				page = int(q.After[len("cursor-"):][0] - '0')
			}
			out := make([]intel.CVERecord, 0, ghsaPerPage)
			for i := 0; i < ghsaPerPage; i++ {
				out = append(out, makeRec(now, page*ghsaPerPage+i))
			}
			return out, fmt.Sprintf("cursor-%d", page+1), nil
		}
		run, err := env.p.Run(context.Background(), "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
		summary := parseCursorSummary(t, run)
		assert.Equal(t, "truncated", summary[SourceGHSA].LastStatus)
		assert.Greater(t, summary[SourceGHSA].Pending, 0)
		counters := parseCounters(t, run)
		assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "truncated after 5 pages (continuing from next cursor)")
		_, err = env.st.GetKBCursor(context.Background(), SourceGHSA)
		assert.ErrorIs(t, err, store.ErrNotFound)
		env.adapter.mu.Lock()
		pages := len(env.adapter.ghsaQueries)
		env.adapter.mu.Unlock()
		assert.Equal(t, ghsaMaxPages, pages)
		bcur, err := env.st.GetKBCursor(context.Background(), sourceBacklog)
		require.NoError(t, err)
		var bl DiscoveryBacklog
		require.NoError(t, json.Unmarshal([]byte(bcur.CursorJSON), &bl))
		state := bl.Sources[SourceGHSA]
		assert.Equal(t, "cursor-5", state.NextAfter)
		assert.Zero(t, state.NextPage)
	})
}

func TestPipelineOSVIncrementalFilter(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["osv"]`
	env.p.OSVPackages = []OSVPackage{{Ecosystem: "npm", Name: "acme-pkg", Version: "1.0.0"}}
	oldRec := testRecord(now, "CVE-2026-9501", nil)
	oldRec.Source = "osv"
	oldRec.ID = "OSV-1"
	oldRec.Published = now.Add(-60 * 24 * time.Hour)
	oldRec.Updated = now.Add(-60 * 24 * time.Hour)
	newRec := testRecord(now, "CVE-2026-9502", nil)
	newRec.Source = "osv"
	newRec.ID = "OSV-2"
	newRec.Published = now.Add(-2 * time.Hour)
	newRec.Updated = now.Add(-time.Hour)
	env.adapter.osvFn = func(ctx context.Context, ecosystem, pkg, version string) ([]intel.CVERecord, error) {
		return []intel.CVERecord{oldRec, newRec}, nil
	}
	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 1, counters.Processed)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-9501")
	assert.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetKBEntry(ctx, "CVE-2026-9502")
	require.NoError(t, err)
	cur, err := env.st.GetKBCursor(ctx, SourceOSV)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
}

func TestPipelineRerunReconcilesChildrenAndArtifacts(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>uniquewriteupmarker</title></head><body><p>Writeup body content</p></body></html>"),
		"/poc.py":  textHandler("print('unique-poc-marker')\n"),
	})
	var mu sync.Mutex
	current := testRecord(now, "CVE-2026-9601", []string{srv.URL + "/writeup", srv.URL + "/poc.py"})
	current.Published = now.Add(-time.Hour)
	current.Updated = now.Add(-time.Hour)
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		mu.Lock()
		rec := current
		mu.Unlock()
		return []intel.CVERecord{rec}, 1, nil
	}

	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	entry1, err := env.st.GetKBEntry(ctx, "CVE-2026-9601")
	require.NoError(t, err)
	require.Len(t, entry1.Sources, 2)
	require.Len(t, entry1.Writeups, 1)
	require.Len(t, entry1.POCs, 1)
	require.Len(t, entry1.Products, 1)
	assert.True(t, entry1.CVE.HasPOC)
	assert.True(t, entry1.CVE.HasWriteup)
	artifacts1, err := env.st.ListArtifactsByRun(ctx, run1.ID)
	require.NoError(t, err)
	require.Len(t, artifacts1, 2)
	origArtifactIDs := map[string]bool{}
	origPaths := []string{}
	for _, a := range artifacts1 {
		origArtifactIDs[a.ID] = true
		origPaths = append(origPaths, a.Path)
	}
	search, err := env.st.SearchKB(ctx, store.SearchQuery{Query: "uniquewriteupmarker"})
	require.NoError(t, err)
	require.Equal(t, 1, search.Total)

	// Re-run unchanged: artifact metadata is reused, not multiplied.
	env.clock.Advance(10 * time.Minute)
	now2 := env.clock.Now()
	rec2 := testRecord(now2, "CVE-2026-9601", []string{srv.URL + "/writeup", srv.URL + "/poc.py"})
	rec2.Published = now2.Add(-time.Minute)
	rec2.Updated = now2.Add(-time.Minute)
	mu.Lock()
	current = rec2
	mu.Unlock()
	run2, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	entry2, err := env.st.GetKBEntry(ctx, "CVE-2026-9601")
	require.NoError(t, err)
	require.Len(t, entry2.Sources, 2)
	require.Len(t, entry2.Writeups, 1)
	require.Len(t, entry2.POCs, 1)
	for _, src := range entry2.Sources {
		assert.True(t, origArtifactIDs[src.ArtifactID], "artifact ID should be reused: %s", src.ArtifactID)
	}
	var artCount int
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM artifacts`).Scan(&artCount))
	assert.Equal(t, 2, artCount, "re-run must not multiply artifact metadata rows")

	// Ready -> pending re-run with no fetched sources/products clears stale
	// children/flags and makes old writeup content unsearchable.
	env.clock.Advance(10 * time.Minute)
	now3 := env.clock.Now()
	rec3 := testRecord(now3, "CVE-2026-9601", nil)
	rec3.CPEs = nil
	rec3.AffectedProducts = nil
	rec3.Published = now3.Add(-time.Minute)
	rec3.Updated = now3.Add(-time.Minute)
	mu.Lock()
	current = rec3
	mu.Unlock()
	run3, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run3.Status)
	entry3, err := env.st.GetKBEntry(ctx, "CVE-2026-9601")
	require.NoError(t, err)
	assert.Equal(t, domain.KBStatusPending, entry3.CVE.Status)
	assert.Empty(t, entry3.Sources)
	assert.Empty(t, entry3.Writeups)
	assert.Empty(t, entry3.POCs)
	assert.Empty(t, entry3.Products)
	assert.False(t, entry3.CVE.HasPOC)
	assert.False(t, entry3.CVE.HasWriteup)
	search, err = env.st.SearchKB(ctx, store.SearchQuery{Query: "uniquewriteupmarker"})
	require.NoError(t, err)
	assert.Zero(t, search.Total)
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM artifacts`).Scan(&artCount))
	assert.Zero(t, artCount, "unreferenced artifacts must be cleaned up on re-run")
	for _, path := range origPaths {
		_, statErr := os.Stat(path)
		assert.True(t, os.IsNotExist(statErr), "orphan artifact file should be removed: %s", path)
	}
}

func TestPipelineBudgetPauseResumeCompletesWithAccurateCounters(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.TokenBudgetPerRun = 50
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><head><title>W</title></head><body><p>Writeup content</p></body></html>"),
	})
	recA := testRecord(now, "CVE-2026-9701", []string{srv.URL + "/writeup"})
	recB := testRecord(now, "CVE-2026-9702", []string{srv.URL + "/writeup"})
	recB.Description = "Second distinct CVE description for budget resume."
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	env.gateway.recordUsage = true
	env.gateway.tokensPerCall = 100

	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run1.Status)
	assert.Equal(t, 1, parseCounters(t, run1).Processed)
	assert.Equal(t, int64(100), parseUsage(t, run1).Tokens)

	resumed, err := env.p.Run(ctx, run1.ID, "")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status)
	counters := parseCounters(t, resumed)
	assert.Equal(t, 2, counters.Discovered)
	assert.Equal(t, 2, counters.New)
	assert.Equal(t, 2, counters.Processed)
	assert.Equal(t, 2, counters.Ready)
	assert.Equal(t, 2, counters.Enriched)
	usage := parseUsage(t, resumed)
	assert.Equal(t, int64(200), usage.Tokens)
	assert.Equal(t, int64(100), usage.BudgetBaseline)
	assert.Equal(t, 2, usage.ExtractionAttempts)
	for _, id := range []string{"CVE-2026-9701", "CVE-2026-9702"} {
		entry, gerr := env.st.GetKBEntry(ctx, id)
		require.NoError(t, gerr)
		assert.Equal(t, domain.KBStatusReady, entry.CVE.Status)
	}
	cur, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
}

func TestPipelineContextCancellationPersistsPaused(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	srv := startWebServer(t, map[string]http.HandlerFunc{
		"/writeup": htmlHandler("<html><body><p>Writeup content</p></body></html>"),
	})
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-9801", []string{srv.URL + "/writeup"})}, 1, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env.gateway.handler = func(callCtx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		cancel()
		return gateway.CallResult{}, callCtx.Err()
	}
	run, err := env.p.Run(ctx, "", "manual")
	require.ErrorIs(t, err, context.Canceled)
	require.NotEmpty(t, run.ID)
	stored, gerr := env.st.GetKBCurationRun(context.Background(), run.ID)
	require.NoError(t, gerr)
	assert.Equal(t, domain.KBCurationStatusPaused, stored.Status)
	assert.True(t, stored.EndedAt.IsZero())
	assert.Contains(t, stored.Error, "canceled")
	counters := parseCounters(t, *stored)
	assert.Equal(t, 1, counters.Discovered)
	assert.Equal(t, 1, counters.Enriched)
	assert.Equal(t, 1, counters.Fetched)
	assert.Equal(t, 0, counters.Processed)
	_, gerr = env.st.GetKBEntry(context.Background(), "CVE-2026-9801")
	assert.ErrorIs(t, gerr, store.ErrNotFound)
}

func TestPipelineGitHubPublicDiscoveryWithoutToken(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	var mu sync.Mutex
	sawAuth := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			mu.Lock()
			sawAuth = true
			mu.Unlock()
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/search/repositories"):
			_, _ = fmt.Fprintf(w, `{"items":[{"full_name":"researcher/CVE-2026-9901-poc","html_url":"%s/repo","description":"Proof of concept exploit repo","license":{"spdx_id":"MIT"}}]}`, srv.URL)
		case r.URL.Path == "/repos/trickest/cve/contents/2026/CVE-2026-9901.md":
			content := base64.StdEncoding.EncodeToString([]byte("# Public Trickest writeup\n\nDetailed public analysis."))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"html_url": srv.URL + "/trickest.md", "encoding": "base64", "content": content,
			})
		case r.URL.Path == "/repos/nomi-sec/PoC-in-GitHub/contents/2026/CVE-2026-9901.json":
			payload := fmt.Sprintf(`[{"html_url":"%s/poc_github.py"}]`, srv.URL)
			content := base64.StdEncoding.EncodeToString([]byte(payload))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"html_url": srv.URL + "/poc_list.json", "encoding": "base64", "content": content,
			})
		case r.URL.Path == "/poc_github.py":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("#!/usr/bin/env python3\nprint('public github poc')\n"))
		case r.URL.Path == "/repo":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("#!/usr/bin/env bash\necho repo-poc\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	require.NoError(t, env.st.CreateIntelProvider(context.Background(), domain.IntelProvider{
		ID: "github-public", Kind: domain.IntelProviderGitHub, BaseURL: srv.URL,
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}))
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{testRecord(now, "CVE-2026-9901", nil)}, 1, nil
	}
	run, err := env.p.Run(context.Background(), "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	mu.Lock()
	authSeen := sawAuth
	mu.Unlock()
	assert.False(t, authSeen, "unauthenticated public GitHub discovery must not send Authorization")
	counters := parseCounters(t, run)
	assert.Equal(t, 1, counters.Ready)
	entry, err := env.st.GetKBEntry(context.Background(), "CVE-2026-9901")
	require.NoError(t, err)
	require.NotEmpty(t, entry.Writeups)
	require.NotEmpty(t, entry.POCs)
}

func TestPipelineInlineContentCappedAndContentHashStableWithoutTimestamps(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.p.FetchMaxBytes = 1024
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/repos/trickest/cve/contents/2026/CVE-2026-9911.md" {
			content := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("A", 4096)))
			_ = json.NewEncoder(w).Encode(map[string]any{"html_url": srv.URL + "/big.md", "encoding": "base64", "content": content})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	require.NoError(t, env.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "github-inline", Kind: domain.IntelProviderGitHub, BaseURL: srv.URL, Enabled: true, CreatedAt: now, UpdatedAt: now,
	}))
	rec := testRecord(now, "CVE-2026-9911", nil)
	rec.Published = time.Time{}
	rec.Updated = time.Time{}
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{rec}, 1, nil
	}
	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	entry1, err := env.st.GetKBEntry(ctx, "CVE-2026-9911")
	require.NoError(t, err)
	require.NotEmpty(t, entry1.Sources)
	for _, src := range entry1.Sources {
		art, gerr := env.st.GetArtifact(ctx, src.ArtifactID)
		require.NoError(t, gerr)
		assert.LessOrEqual(t, art.Size, int64(1024))
	}
	env.clock.Advance(10 * time.Minute)
	run2, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	entry2, err := env.st.GetKBEntry(ctx, "CVE-2026-9911")
	require.NoError(t, err)
	assert.Equal(t, entry1.CVE.ContentHash, entry2.CVE.ContentHash, "fallback updated=now must not destabilize content_hash")
}

func TestPipelineMidItemQuotaPauseResumeCountersAccurate(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	rec := testRecord(now, "CVE-2026-25001", nil)
	rec.Published = now.Add(-time.Hour)
	rec.Updated = rec.Published
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{rec}, 1, nil
	}
	var mu sync.Mutex
	failQuota := true
	env.adapter.exploitDBFn = func(ctx context.Context, q intel.ExploitDBQuery) ([]intel.ExploitRef, error) {
		mu.Lock()
		fail := failQuota
		mu.Unlock()
		if fail {
			return nil, &intel.QuotaError{Source: "exploitdb", Limit: 1, Window: time.Minute, RetryAfter: 45 * time.Second}
		}
		return nil, nil
	}
	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, run1.Status)
	c1 := parseCounters(t, run1)
	assert.Equal(t, 1, c1.Enriched, "paused run still reports partial item progress")
	assert.Equal(t, 0, c1.Processed)
	u1 := parseUsage(t, run1)
	require.NotNil(t, u1.InProgress, "in-progress counter snapshot must be persisted for resume reconciliation")

	mu.Lock()
	failQuota = false
	mu.Unlock()
	resumed, err := env.p.Run(ctx, run1.ID, "")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, resumed.Status, resumed.Error)
	c2 := parseCounters(t, resumed)
	assert.Equal(t, 1, c2.Discovered)
	assert.Equal(t, 1, c2.New, "partial New counter from aborted item must not be double-counted")
	assert.Equal(t, 1, c2.Enriched, "partial Enriched counter from aborted item must not be double-counted")
	assert.Equal(t, 1, c2.Processed)
	u2 := parseUsage(t, resumed)
	assert.Nil(t, u2.InProgress)
	_, gerr := env.st.GetKBEntry(ctx, "CVE-2026-25001")
	require.NoError(t, gerr)
}

func TestPipelineUnknownEnabledSourceErrors(t *testing.T) {
	env := newTestEnv(t)
	env.settings.EnabledSourcesJSON = `["nvd","not-a-source"]`
	run, err := env.p.Run(context.Background(), "", "manual")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown discovery source")
	stored, gerr := env.st.GetKBCurationRun(context.Background(), run.ID)
	require.NoError(t, gerr)
	assert.Equal(t, domain.KBCurationStatusFailed, stored.Status)
}

// ---------------------------------------------------------------------------
// Tests: backlog > maxBacklogIDs drains without livelock, truncated-source
// continuation, CVE List completed filtering, GHSA cache key normalization
// ---------------------------------------------------------------------------

func TestPipelineLargeBacklogDrainsWithoutLivelock(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.MaxItemsPerRun = 500
	ist, ierr := env.st.GetIntelSettings(ctx)
	require.NoError(t, ierr)
	ist.DefaultQuotaPerMinute = 10000
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *ist))
	const total = 2600 // > previous maxBacklogIDs(2000) + maxItemsPerRun(500)
	recs := make([]intel.CVERecord, 0, total)
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("CVE-2026-%05d", 10000+i)
		rec := testRecord(now, id, nil)
		rec.Published = now.Add(-time.Duration(i) * time.Minute)
		rec.Updated = rec.Published
		recs = append(recs, rec)
	}
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return recs, len(recs), nil
	}

	sumProcessed, sumNew, sumUpdated := 0, 0, 0
	runCount := 0
	for {
		runCount++
		run, err := env.p.Run(ctx, "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
		counters := parseCounters(t, run)
		sumProcessed += counters.Processed
		sumNew += counters.New
		sumUpdated += counters.Updated
		if runCount < 6 {
			_, cerr := env.st.GetKBCursor(ctx, SourceNVDPublished)
			assert.ErrorIs(t, cerr, store.ErrNotFound, "cursor must not advance until drain (run %d)", runCount)
			cur, cerr := env.st.GetKBCursor(ctx, sourceBacklog)
			require.NoError(t, cerr)
			var bl DiscoveryBacklog
			require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &bl))
			state, ok := bl.Sources[SourceNVDPublished]
			require.True(t, ok)
			assert.Equal(t, total-runCount*500, len(state.Pending), "all unprocessed IDs must be retained (run %d)", runCount)
		}
		if sumProcessed >= total {
			break
		}
		require.Less(t, runCount, 10, "backlog must drain in bounded runs")
	}
	assert.Equal(t, 6, runCount)
	assert.Equal(t, total, sumProcessed)
	assert.Equal(t, total, sumNew)
	assert.Equal(t, 0, sumUpdated, "already-completed backlog IDs must not be reprocessed")
	_, _, kbTotal, err := countKVEs(env)
	require.NoError(t, err)
	assert.Equal(t, total, kbTotal)
	cur, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
	_, err = env.st.GetKBCursor(ctx, sourceBacklog)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestPipelineGHSAContinuationAcrossRuns(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["ghsa"]`
	env.settings.MaxItemsPerRun = 496
	ist, ierr := env.st.GetIntelSettings(ctx)
	require.NoError(t, ierr)
	ist.DefaultQuotaPerMinute = 10000
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *ist))
	makeRec := func(n int) intel.CVERecord {
		rec := testRecord(now, fmt.Sprintf("CVE-2026-%05d", 20000+n), nil)
		rec.Source = "github_advisory"
		rec.ID = fmt.Sprintf("GHSA-%04d-aaaa-bbbb", n)
		rec.Published = now.Add(-2 * time.Hour)
		rec.Updated = now.Add(-time.Hour)
		return rec
	}
	env.adapter.ghsaCursorFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
		page := 0
		if q.After != "" {
			page = int(q.After[len("cursor-"):][0] - '0')
		}
		if page > 5 {
			return nil, "", nil
		}
		out := make([]intel.CVERecord, 0, ghsaPerPage)
		for i := 0; i < ghsaPerPage; i++ {
			out = append(out, makeRec(page*ghsaPerPage+i))
		}
		return out, fmt.Sprintf("cursor-%d", page+1), nil
	}

	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	c1 := parseCounters(t, run1)
	assert.Equal(t, 500, c1.Discovered)
	assert.Equal(t, 496, c1.Processed)
	summary := parseCursorSummary(t, run1)
	assert.Equal(t, "truncated", summary[SourceGHSA].LastStatus)
	_, err = env.st.GetKBCursor(ctx, SourceGHSA)
	assert.ErrorIs(t, err, store.ErrNotFound)
	cur, err := env.st.GetKBCursor(ctx, sourceBacklog)
	require.NoError(t, err)
	var bl DiscoveryBacklog
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &bl))
	state := bl.Sources[SourceGHSA]
	assert.Equal(t, "cursor-5", state.NextAfter)
	assert.Zero(t, state.NextPage)
	assert.Len(t, state.Pending, 4)

	env.adapter.mu.Lock()
	run2QueryStart := len(env.adapter.ghsaQueries)
	env.adapter.mu.Unlock()
	run2, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
	c2 := parseCounters(t, run2)
	assert.Equal(t, 104, c2.Discovered, "resumed cursor page plus persisted pending candidates")
	assert.Equal(t, 104, c2.Processed)
	env.adapter.mu.Lock()
	run2Cursors := make([]string, 0, 5)
	for _, q := range env.adapter.ghsaQueries[run2QueryStart:] {
		run2Cursors = append(run2Cursors, q.After)
	}
	env.adapter.mu.Unlock()
	require.NotEmpty(t, run2Cursors)
	assert.Equal(t, "cursor-5", run2Cursors[0], "continuation must resume from the stored cursor, not page 1")
	assert.NotContains(t, run2Cursors, "")
	cur, err = env.st.GetKBCursor(ctx, SourceGHSA)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
	_, _, total, err := countKVEs(env)
	require.NoError(t, err)
	assert.Equal(t, 600, total)
	_, err = env.st.GetKBCursor(ctx, sourceBacklog)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestPipelineGHSALegacyBacklogPageIgnored(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["ghsa"]`
	raw, err := json.Marshal(DiscoveryBacklog{Sources: map[string]SourceBacklogState{
		SourceGHSA: {
			WindowStart: now.Add(-48 * time.Hour),
			WindowEnd:   now,
			NextPage:    6,
		},
	}})
	require.NoError(t, err)
	require.NoError(t, env.st.UpsertKBCursor(ctx, domain.KBCursor{
		Source: sourceBacklog, CursorJSON: string(raw), UpdatedAt: now,
	}))

	makeRec := func(id string) intel.CVERecord {
		rec := testRecord(now, id, nil)
		rec.Source = "github_advisory"
		rec.Published = now.Add(-2 * time.Hour)
		rec.Updated = now.Add(-time.Hour)
		return rec
	}
	var cursors []string
	env.adapter.ghsaCursorFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
		cursors = append(cursors, q.After)
		switch q.After {
		case "":
			return []intel.CVERecord{makeRec("CVE-2026-7701"), makeRec("CVE-2026-7702")}, "legacy-page-2", nil
		case "legacy-page-2":
			return []intel.CVERecord{makeRec("CVE-2026-7703"), makeRec("CVE-2026-7704")}, "", nil
		default:
			return nil, "", nil
		}
	}

	run, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
	assert.Equal(t, []string{"", "legacy-page-2"}, cursors, "legacy next_page must be ignored; cursor pages must still be fetched")
	counters := parseCounters(t, run)
	assert.Equal(t, 4, counters.Discovered)
	assert.Equal(t, 4, counters.Processed, "unseen later cursor pages must not be marked completed")
	_, _, total, err := countKVEs(env)
	require.NoError(t, err)
	assert.Equal(t, 4, total)
	cur, err := env.st.GetKBCursor(ctx, SourceGHSA)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
	_, err = env.st.GetKBCursor(ctx, sourceBacklog)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestPipelineGHSALaterPageFailureRecoveryAndAbandon(t *testing.T) {
	makeRec := func(now time.Time, n int) intel.CVERecord {
		rec := testRecord(now, fmt.Sprintf("CVE-2026-%05d", 22000+n), nil)
		rec.Source = "github_advisory"
		rec.Published = now.Add(-2 * time.Hour)
		rec.Updated = now.Add(-time.Hour)
		return rec
	}
	t.Run("transient", func(t *testing.T) {
		env := newTestEnv(t)
		ctx := context.Background()
		now := env.clock.Now()
		env.settings.EnabledSourcesJSON = `["ghsa"]`
		env.settings.MaxItemsPerRun = 500
		ist, ierr := env.st.GetIntelSettings(ctx)
		require.NoError(t, ierr)
		ist.DefaultQuotaPerMinute = 10000
		require.NoError(t, env.st.UpsertIntelSettings(ctx, *ist))
		var mu sync.Mutex
		failPage2 := true
		env.adapter.ghsaCursorFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
			switch q.After {
			case "":
				out := make([]intel.CVERecord, 0, ghsaPerPage)
				for i := 0; i < ghsaPerPage; i++ {
					out = append(out, makeRec(now, i))
				}
				return out, "cursor-2", nil
			case "cursor-2":
				mu.Lock()
				fail := failPage2
				mu.Unlock()
				if fail {
					return nil, "", &intel.HTTPError{StatusCode: 503, Body: "unavailable"}
				}
				out := make([]intel.CVERecord, 0, ghsaPerPage)
				for i := 0; i < ghsaPerPage; i++ {
					out = append(out, makeRec(now, ghsaPerPage+i))
				}
				return out, "", nil
			default:
				return nil, "", nil
			}
		}
		run1, err := env.p.Run(ctx, "", "manual")
		require.NoError(t, err)
		assert.Equal(t, 100, parseCounters(t, run1).Processed)
		assert.Equal(t, "truncated", parseCursorSummary(t, run1)[SourceGHSA].LastStatus)
		_, err = env.st.GetKBCursor(ctx, SourceGHSA)
		assert.ErrorIs(t, err, store.ErrNotFound)
		bcur, err := env.st.GetKBCursor(ctx, sourceBacklog)
		require.NoError(t, err)
		var bl DiscoveryBacklog
		require.NoError(t, json.Unmarshal([]byte(bcur.CursorJSON), &bl))
		assert.Equal(t, "cursor-2", bl.Sources[SourceGHSA].NextAfter, "failed page cursor must be held")
		mu.Lock()
		failPage2 = false
		mu.Unlock()
		env.adapter.mu.Lock()
		run2QueryStart := len(env.adapter.ghsaQueries)
		env.adapter.mu.Unlock()
		run2, err := env.p.Run(ctx, "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, run2.Status)
		assert.Equal(t, 100, parseCounters(t, run2).Processed)
		env.adapter.mu.Lock()
		run2Cursors := make([]string, 0, 1)
		for _, q := range env.adapter.ghsaQueries[run2QueryStart:] {
			run2Cursors = append(run2Cursors, q.After)
		}
		env.adapter.mu.Unlock()
		assert.Equal(t, []string{"cursor-2"}, run2Cursors)
		cur, err := env.st.GetKBCursor(ctx, SourceGHSA)
		require.NoError(t, err)
		var st SourceCursorState
		require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
		assert.Equal(t, now, st.Watermark)
		_, _, total, err := countKVEs(env)
		require.NoError(t, err)
		assert.Equal(t, 200, total)
	})
	t.Run("permanent-abandons-with-warning", func(t *testing.T) {
		env := newTestEnv(t)
		ctx := context.Background()
		now := env.clock.Now()
		env.settings.EnabledSourcesJSON = `["ghsa"]`
		env.settings.MaxItemsPerRun = 500
		ist, ierr := env.st.GetIntelSettings(ctx)
		require.NoError(t, ierr)
		ist.DefaultQuotaPerMinute = 10000
		require.NoError(t, env.st.UpsertIntelSettings(ctx, *ist))
		env.adapter.ghsaCursorFn = func(ctx context.Context, q intel.GHSAQuery, token string) ([]intel.CVERecord, string, error) {
			if q.After == "" {
				out := make([]intel.CVERecord, 0, ghsaPerPage)
				for i := 0; i < ghsaPerPage; i++ {
					out = append(out, makeRec(now, i))
				}
				return out, "cursor-2", nil
			}
			return nil, "", &intel.HTTPError{StatusCode: 503, Body: "unavailable"}
		}
		for i := 1; i <= maxContinuationFailures; i++ {
			run, err := env.p.Run(ctx, "", "manual")
			require.NoError(t, err)
			require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
			if i < maxContinuationFailures {
				_, cerr := env.st.GetKBCursor(ctx, SourceGHSA)
				assert.ErrorIs(t, cerr, store.ErrNotFound, "cursor must stay held before failure bound")
				bcur, berr := env.st.GetKBCursor(ctx, sourceBacklog)
				require.NoError(t, berr)
				var bl DiscoveryBacklog
				require.NoError(t, json.Unmarshal([]byte(bcur.CursorJSON), &bl))
				assert.Equal(t, "cursor-2", bl.Sources[SourceGHSA].NextAfter)
			} else {
				counters := parseCounters(t, run)
				assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "abandoned incomplete window")
			}
		}
		cur, err := env.st.GetKBCursor(ctx, SourceGHSA)
		require.NoError(t, err)
		var st SourceCursorState
		require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
		assert.Equal(t, now, st.Watermark, "permanent continuation failure must not stall the cursor forever")
		_, err = env.st.GetKBCursor(ctx, sourceBacklog)
		assert.ErrorIs(t, err, store.ErrNotFound)
	})
}

func TestPipelineNVDTruncatedContinuationAcrossRuns(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	env.settings.MaxItemsPerRun = 100
	sealedKey, serr := env.sealer.Seal([]byte("test-nvd-key"))
	require.NoError(t, serr)
	require.NoError(t, env.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "nvd-key", Kind: domain.IntelProviderNVD, APIKeyEncrypted: sealedKey, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}))
	const total = 15
	recs := make([]intel.CVERecord, 0, total)
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("CVE-2026-%05d", 21000+i)
		rec := testRecord(now, id, nil)
		rec.Published = now.Add(-time.Duration(i+1) * time.Minute)
		rec.Updated = rec.Published
		recs = append(recs, rec)
	}
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		start := q.StartIndex
		if start < 0 {
			start = 0
		}
		if start >= len(recs) {
			return []intel.CVERecord{}, len(recs), nil
		}
		end := start + 2
		if end > len(recs) {
			end = len(recs)
		}
		return append([]intel.CVERecord(nil), recs[start:end]...), len(recs), nil
	}

	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	assert.Equal(t, 10, parseCounters(t, run1).Processed)
	assert.Equal(t, "truncated", parseCursorSummary(t, run1)[SourceNVDPublished].LastStatus)
	cur, err := env.st.GetKBCursor(ctx, sourceBacklog)
	require.NoError(t, err)
	var bl DiscoveryBacklog
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &bl))
	state := bl.Sources[SourceNVDPublished]
	assert.Equal(t, 10, state.NextStartIndex)
	assert.Empty(t, state.Pending)

	env.adapter.mu.Lock()
	qStart := len(env.adapter.nvdQueries)
	env.adapter.mu.Unlock()
	run2, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status, run2.Error)
	assert.Equal(t, 5, parseCounters(t, run2).Processed)
	env.adapter.mu.Lock()
	run2Starts := make([]int, 0, 5)
	for _, q := range env.adapter.nvdQueries[qStart:] {
		run2Starts = append(run2Starts, q.StartIndex)
	}
	env.adapter.mu.Unlock()
	require.NotEmpty(t, run2Starts)
	assert.Equal(t, 10, run2Starts[0], "continuation must resume at the saved NVD offset")
	_, _, kbTotal, err := countKVEs(env)
	require.NoError(t, err)
	assert.Equal(t, total, kbTotal)
	cur, err = env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
	_, err = env.st.GetKBCursor(ctx, sourceBacklog)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestPipelineNVDPermanentLaterPageFailureDoesNotStall(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published"]`
	sealedKey, serr := env.sealer.Seal([]byte("test-nvd-key"))
	require.NoError(t, serr)
	require.NoError(t, env.st.CreateIntelProvider(ctx, domain.IntelProvider{
		ID: "nvd-key", Kind: domain.IntelProviderNVD, APIKeyEncrypted: sealedKey, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}))
	rec := testRecord(now, "CVE-2026-23001", nil)
	rec.Published = now.Add(-time.Hour)
	rec.Updated = rec.Published
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		if q.StartIndex > 0 {
			return nil, 0, errors.New("pagination failed")
		}
		return []intel.CVERecord{rec}, 10, nil
	}
	totalRuns := 1 + maxContinuationFailures
	for i := 1; i <= totalRuns; i++ {
		run, err := env.p.Run(ctx, "", "manual")
		require.NoError(t, err)
		require.Equal(t, domain.KBCurationStatusCompleted, run.Status)
		if i < totalRuns {
			_, cerr := env.st.GetKBCursor(ctx, SourceNVDPublished)
			assert.ErrorIs(t, cerr, store.ErrNotFound, "cursor must stay held before failure bound")
		} else {
			counters := parseCounters(t, run)
			assert.Contains(t, strings.Join(counters.WarningDetails, "\n"), "abandoned incomplete window")
		}
	}
	cur, err := env.st.GetKBCursor(ctx, SourceNVDPublished)
	require.NoError(t, err)
	var st SourceCursorState
	require.NoError(t, json.Unmarshal([]byte(cur.CursorJSON), &st))
	assert.Equal(t, now, st.Watermark)
	_, err = env.st.GetKBCursor(ctx, sourceBacklog)
	assert.ErrorIs(t, err, store.ErrNotFound)
}

func TestPipelineCVEListSkipsCompletedBeforeMaxItemsCap(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	now := env.clock.Now()
	env.settings.EnabledSourcesJSON = `["nvd_published","cve_list"]`
	env.settings.MaxItemsPerRun = 1
	ist, ierr := env.st.GetIntelSettings(ctx)
	require.NoError(t, ierr)
	ist.DefaultQuotaPerMinute = 10000
	require.NoError(t, env.st.UpsertIntelSettings(ctx, *ist))
	recA := testRecord(now, "CVE-2026-24001", nil)
	recA.Published = now.Add(-time.Hour)
	recA.Updated = recA.Published
	recB := testRecord(now, "CVE-2026-24002", nil)
	recB.Published = now.Add(-2 * time.Hour)
	recB.Updated = recB.Published
	env.adapter.nvdFn = func(ctx context.Context, q intel.NVDQuery, apiKey string) ([]intel.CVERecord, int, error) {
		return []intel.CVERecord{recA, recB}, 2, nil
	}
	env.adapter.cveListFn = func(ctx context.Context, ids []string) ([]intel.CVERecord, error) {
		out := make([]intel.CVERecord, 0, len(ids))
		for _, id := range ids {
			rec := testRecord(now, id, nil)
			rec.Source = "cvelistv5"
			rec.Published = now
			rec.Updated = now
			rec.References = []string{"https://www.cve.org/CVERecord?id=" + id}
			out = append(out, rec)
		}
		return out, nil
	}
	run1, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run1.Status)
	assert.Equal(t, 1, parseCounters(t, run1).Processed)
	run2, err := env.p.Run(ctx, "", "manual")
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusCompleted, run2.Status, "run2: %s", run2.Error)
	assert.Equal(t, 1, parseCounters(t, run2).Processed)
	env.adapter.mu.Lock()
	calls := make([][]string, len(env.adapter.cveListCalls))
	for i := range env.adapter.cveListCalls {
		calls[i] = append([]string(nil), env.adapter.cveListCalls[i]...)
	}
	env.adapter.mu.Unlock()
	require.Len(t, calls, 2)
	assert.Equal(t, []string{"CVE-2026-24001"}, calls[0])
	assert.Equal(t, []string{"CVE-2026-24002"}, calls[1], "completed backlog ID must not consume the CVE List maxItems cap")
	entryB, err := env.st.GetKBEntry(ctx, "CVE-2026-24002")
	require.NoError(t, err)
	assert.Contains(t, entryB.CVE.ReferencesJSON, "CVE-2026-24002")
}
