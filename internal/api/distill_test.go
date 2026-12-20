package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/attackkb"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/knowledge"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type fakeDistillCompileCall struct {
	cveID   string
	trigger string
	runID   string
	force   bool
}

type fakeDistillBatchCall struct {
	cveIDs  []string
	trigger string
	limit   int
	force   bool
}

type fakeDistillEnqueuer struct {
	compileJobID   string
	compileCreated bool
	compileErr     error
	compileCalls   []fakeDistillCompileCall
	batchRunID     string
	batchEnqueued  int
	batchSkipped   int
	batchErr       error
	batchCalls     []fakeDistillBatchCall
}

func (f *fakeDistillEnqueuer) EnqueueDistill(_ context.Context, cveID, trigger, runID string, force bool) (string, bool, error) {
	f.compileCalls = append(f.compileCalls, fakeDistillCompileCall{cveID: cveID, trigger: trigger, runID: runID, force: force})
	if f.compileErr != nil {
		return "", false, f.compileErr
	}
	jobID := f.compileJobID
	if jobID == "" {
		jobID = "job_distill_1"
	}
	created := f.compileCreated
	if !created && f.compileJobID == "" {
		created = true
	}
	return jobID, created, nil
}

func (f *fakeDistillEnqueuer) EnqueueDistillBatch(_ context.Context, cveIDs []string, trigger string, limit int, force bool) (string, int, int, error) {
	f.batchCalls = append(f.batchCalls, fakeDistillBatchCall{cveIDs: append([]string(nil), cveIDs...), trigger: trigger, limit: limit, force: force})
	if f.batchErr != nil {
		return "", 0, 0, f.batchErr
	}
	runID := f.batchRunID
	if runID == "" {
		runID = "drun_batch_1"
	}
	return runID, f.batchEnqueued, f.batchSkipped, nil
}

type distillAPIEnv struct {
	ts        *httptest.Server
	store     *store.Store
	distiller *distill.Service
	enqueuer  *fakeDistillEnqueuer
	token     string
	now       time.Time
}

func newDistillAPIEnv(t *testing.T, now time.Time, mutate func(*Deps)) *distillAPIEnv {
	t.Helper()
	if now.IsZero() {
		now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	}
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New([]byte("01234567890123456789012345678901"))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := artifactsStoreForTest(t, st, dir, nowFn)
	enqueuer := &fakeDistillEnqueuer{}
	distiller := &distill.Service{
		Store: st,
		Lake: &distill.LakeIngestor{
			Knowledge: &knowledge.Service{Store: st, Now: nowFn},
			Now:       nowFn,
		},
		Now: nowFn,
	}
	deps := Deps{
		Store:           st,
		Sealer:          sealer,
		Auth:            NewAuth(token),
		Artifacts:       art,
		Now:             nowFn,
		Distiller:       distiller,
		DistillEnqueuer: enqueuer,
	}
	if mutate != nil {
		mutate(&deps)
	}
	srv := New(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &distillAPIEnv{ts: ts, store: st, distiller: deps.Distiller, enqueuer: enqueuer, token: token, now: now}
}

func artifactsStoreForTest(t *testing.T, st *store.Store, dir string, now func() time.Time) *artifacts.Store {
	t.Helper()
	return &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: now}
}

func seedDistillProvider(t *testing.T, st *store.Store, id, name, status string, models []string, now time.Time) {
	t.Helper()
	require.NoError(t, st.CreateProviderProfile(context.Background(), domain.ProviderProfile{
		ID:           id,
		Name:         name,
		Protocol:     domain.ProtocolAnthropicMessages,
		BaseURL:      "https://api.example.com",
		Status:       status,
		DefaultModel: firstString(models),
		Models:       models,
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
}

func firstString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func seedDistillSettings(t *testing.T, st *store.Store, now time.Time, mutate func(*domain.DistillSettings)) {
	t.Helper()
	stg := domain.DefaultDistillSettings()
	stg.UpdatedAt = now
	stg.UpdatedBy = "test"
	if mutate != nil {
		mutate(&stg)
	}
	require.NoError(t, st.UpsertDistillSettings(context.Background(), stg))
}

func seedDistillKBEntry(t *testing.T, st *store.Store, cveID string, status domain.KBStatus, now time.Time) {
	t.Helper()
	_, err := st.UpsertKBCVE(context.Background(), domain.KBCVE{
		CVEID: cveID, Title: "test " + cveID, Status: status,
		PublishedAt: now.Add(-24 * time.Hour), UpdatedAt: now, CreatedAt: now, LastCheckedAt: now,
		ContentHash: "hash-" + cveID, SourcePrimary: "nvd",
	})
	require.NoError(t, err)
}

func seedDistillKnowledgeItem(t *testing.T, st *store.Store, id string, now time.Time) {
	t.Helper()
	require.NoError(t, st.CreateKnowledgeItem(context.Background(), domain.KnowledgeItem{
		ID: id, Kind: domain.KnowledgeKindWriteup, Title: "item " + id,
		ProvenanceJSON: `{"source":"test"}`, Trust: domain.KnowledgeTrustDerived,
		Version: 1, Visibility: domain.KnowledgeVisibilityPublished,
		CreatedAt: now, UpdatedAt: now,
	}))
}

func seedDistillCorpus(t *testing.T, st *store.Store, cveID, providerID string, now time.Time) (*domain.DistillDoc, []domain.AttackIdea) {
	t.Helper()
	docID := "kdoc_" + cveID
	ideaID := "idea_" + cveID
	docKnowledgeID := "ki_doc_" + strings.ReplaceAll(cveID, "-", "_")
	ideaKnowledgeID := "ki_idea_" + strings.ReplaceAll(cveID, "-", "_")
	seedDistillKnowledgeItem(t, st, docKnowledgeID, now)
	seedDistillKnowledgeItem(t, st, ideaKnowledgeID, now)
	doc := domain.DistillDoc{
		ID: docID, CVEID: cveID, Status: domain.DistillStatusReady, Version: 1,
		SourceHash: strings.Repeat("a", 64), Model: "model-a",
		PromptVersion: domain.DistillPromptVersionV1, SchemaVersion: domain.DistillSchemaVersion,
		ProviderProfileID: providerID, Trust: domain.KnowledgeTrustDerived,
		LicenseNote: "test license", KnowledgeItemID: docKnowledgeID,
		Title: "Path traversal in file download", VulnClass: "path traversal",
		CWEJSON: `["CWE-22"]`, CAPECJSON: `["CAPEC-1"]`,
		RootCause:                   "user-controlled filename reaches filepath.Join",
		AffectedComponent:           "download handler",
		PreconditionsJSON:           `["authenticated user"]`,
		AttackPrimitive:             "encoded traversal",
		DataFlow:                    "request parameter to filesystem",
		ExploitationMethodologyJSON: `["parse the filename","reach the sink"]`,
		MethodologyText:             "parse the filename\nreach the sink",
		ConstraintsJSON:             `["download root exists"]`,
		FailureModesJSON:            `["sanitized basename"]`,
		Detection:                   "flag ../ in filename", Remediation: "canonicalize and confine paths",
		ReferencesJSON:             `[{"url":"https://example.com/advisory","title":"Advisory"}]`,
		FutureTargetHypothesesJSON: `["other upload endpoints"]`,
		UnresolvedGapsJSON:         `["auth bypass not tested"]`,
		SourcesJSON:                `[{"url":"https://example.com/advisory"}]`,
		ProvenanceJSON:             `{"provider_profile_id":"` + providerID + `","model":"model-a","prompt_version":"distill_v1","schema_version":"1"}`,
		DocJSON:                    `{}`,
		Confidence:                 0.8, CreatedAt: now, UpdatedAt: now,
	}
	idea := domain.AttackIdea{
		ID: ideaID, DocID: docID, CVEID: cveID, VulnClass: doc.VulnClass,
		Title: "Traversal via download filename", PatternType: "path_traversal",
		AppliesWhenJSON: `["file parameter"]`, TargetCluesJSON: `["download endpoint"]`,
		SourceCodeSignalsJSON: `["filepath.Join"]`, GrepHeuristicsJSON: `["filepath.Join("]`,
		AttackHypothesis:    "A traversal can escape the download root.",
		SuggestedProbesJSON: `[{"tool":"http_probe","intent":"send ../","expected_signal":"root file","risk":"medium"}]`,
		CitationsJSON:       `[{"url":"https://example.com/advisory","title":"Advisory"}]`,
		ToolsJSON:           `["http_probe","nmap"]`, CWEJSON: `["CWE-22"]`, CAPECJSON: `["CAPEC-1"]`,
		AttackTechniqueIDsJSON: `["T1190"]`, Confidence: 0.7,
		Trust: domain.KnowledgeTrustDerived, KnowledgeItemID: ideaKnowledgeID,
		ProvenanceJSON: `{"provider_profile_id":"` + providerID + `"}`,
		CreatedAt:      now, UpdatedAt: now,
	}
	doc.Ideas = []domain.AttackIdea{idea}
	doc.CompletedAt = now
	doc.ContentHash = attackkb.ContentHashForDoc(doc)
	idea.ContentHash = attackkb.ContentHashForIdeaWithDoc(idea, doc)
	require.NoError(t, st.PublishDistillDoc(context.Background(), doc, []domain.AttackIdea{idea}))
	loaded, err := st.GetDistillDocByCVE(context.Background(), cveID)
	require.NoError(t, err)
	return loaded, loaded.Ideas
}

func seedDistillRun(t *testing.T, st *store.Store, id, status string, cveIDs []string, now time.Time) {
	t.Helper()
	raw, err := json.Marshal(cveIDs)
	require.NoError(t, err)
	require.NoError(t, st.CreateDistillRun(context.Background(), domain.DistillRun{
		ID: id, Trigger: domain.DistillTriggerBatch, Status: domain.DistillRunStatus(status),
		RequestedBy: "operator", Model: "model-a", PromptVersion: domain.DistillPromptVersionV1,
		CVEIDsJSON: string(raw), Error: "internal failure with sk-live-secret-123456 and\nnewline",
		CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
	}))
}

func distillEventCount(t *testing.T, st *store.Store, kind string) int {
	t.Helper()
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: kind, Limit: 100})
	require.NoError(t, err)
	return len(events)
}

func TestDistillRoutesRequireAuth(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	cases := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/settings/cve-knowledge-distiller"},
		{http.MethodPut, "/api/v1/settings/cve-knowledge-distiller"},
		{http.MethodPost, "/api/v1/cve-distill/compile"},
		{http.MethodPost, "/api/v1/cve-distill/batch"},
		{http.MethodPost, "/api/v1/cve-distill/pause"},
		{http.MethodPost, "/api/v1/cve-distill/resume"},
		{http.MethodGet, "/api/v1/cve-distill/status"},
		{http.MethodGet, "/api/v1/cve-distill/runs"},
		{http.MethodGet, "/api/v1/cve-distill/runs/drun_x"},
		{http.MethodGet, "/api/v1/cve-distill/docs"},
		{http.MethodGet, "/api/v1/cve-distill/docs/CVE-2026-1001"},
		{http.MethodDelete, "/api/v1/cve-distill/docs/CVE-2026-1001"},
		{http.MethodPost, "/api/v1/cve-distill/docs/CVE-2026-1001/promote"},
		{http.MethodGet, "/api/v1/cve-distill/ideas"},
		{http.MethodGet, "/api/v1/cve-distill/ideas/idea_x"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestDistillSettingsGetAndUpdate(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, func(deps *Deps) {})
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a", "model-b"}, env.now)

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	initial := decodeObject(t, data)
	assert.Equal(t, false, initial["enabled"])
	assert.Equal(t, "distill_v1", initial["prompt_version"])
	assert.EqualValues(t, 16384, initial["max_output_tokens"])
	assert.Equal(t, "operator", initial["updated_by"])
	assert.Nil(t, initial["last_run_at"])
	assert.NotContains(t, string(data), "api_key")
	assert.NotContains(t, string(data), "sk-")

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"enabled": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "validation_failed", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"provider_profile_id": "missing", "enabled": false})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "validation_failed", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"enabled": true, "provider_profile_id": "p1", "model": "model-c"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "validation_failed", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"enabled": true, "provider_profile_id": "p1", "model": "model-a",
			"max_output_tokens": 2048, "batch_size": 7, "max_attempts": 2, "max_backlog": 60})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	assert.Equal(t, true, updated["enabled"])
	assert.Equal(t, "Primary", updated["provider_name"])
	assert.Equal(t, "model-a", updated["model"])
	assert.Equal(t, "operator", updated["updated_by"])
	assert.NotContains(t, string(data), "api_key")
	models, ok := updated["models"].([]any)
	require.True(t, ok)
	assert.Len(t, models, 2)
	assert.EqualValues(t, 2048, updated["max_output_tokens"])

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"paused": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"max_backlog": 0})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "validation_failed", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token,
		map[string]any{"enabled": false, "provider_profile_id": "p1", "model": ""})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.Equal(t, false, decodeObject(t, data)["enabled"])

	require.Equal(t, 2, distillEventCount(t, env.store, distillAuditSettingsUpdated))
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: distillAuditSettingsUpdated, Limit: 10})
	require.NoError(t, err)
	for _, ev := range events {
		assert.NotContains(t, ev.PayloadJSON, "sk-")
	}
	assert.Equal(t, "operator", events[0].ActorType)
}

func TestDistillSettingsUnavailable(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, func(deps *Deps) { deps.Distiller = nil })
	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/settings/cve-knowledge-distiller", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/status", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
}

func TestDistillCompileQueueingAndErrors(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-1002", domain.KBStatusReady, env.now)

	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "cve-2026-1001"})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	compile := decodeObject(t, data)
	assert.Equal(t, "CVE-2026-1001", compile["cve_id"])
	assert.Equal(t, "queued", compile["status"])
	assert.NotEmpty(t, compile["run_id"])
	assert.NotEmpty(t, compile["job_id"])
	require.Len(t, env.enqueuer.compileCalls, 1)
	assert.Equal(t, "CVE-2026-1001", env.enqueuer.compileCalls[0].cveID)
	assert.Equal(t, "manual", env.enqueuer.compileCalls[0].trigger)
	assert.Equal(t, compile["run_id"], env.enqueuer.compileCalls[0].runID)
	assert.False(t, env.enqueuer.compileCalls[0].force)
	require.Equal(t, 1, distillEventCount(t, env.store, distillAuditCompileRequested))

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/runs/"+fmt.Sprint(compile["run_id"]), env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	run := decodeObject(t, data)
	assert.Equal(t, "queued", run["status"])
	cveIDs, ok := run["cve_ids"].([]any)
	require.True(t, ok)
	assert.Equal(t, []any{"CVE-2026-1001"}, cveIDs)

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-9999"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "cve_not_found", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "bad"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "invalid_cve_id", errorCode(t, data))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1002", "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	env.enqueuer.compileErr = distill.ErrDistillInputTooLarge
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1002"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "input_too_large", errorCode(t, data))
	failedRuns, total, err := env.store.ListDistillRuns(context.Background(), 50, 0)
	require.NoError(t, err)
	require.GreaterOrEqual(t, total, 2)
	foundFailed := false
	for _, run := range failedRuns {
		if run.Status == domain.DistillRunFailed {
			foundFailed = true
			assert.NotContains(t, run.Error, "sk-")
		}
	}
	assert.True(t, foundFailed)

	env.enqueuer.compileErr = distill.ErrProviderInvalid
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1001", "force": true})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "provider_invalid", errorCode(t, data))

	env.enqueuer.compileErr = distill.ErrDistillPublishConflict
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "publish_conflict", errorCode(t, data))

	env.enqueuer.compileErr = distill.ErrDistillerUnavailable
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "distiller_unavailable", errorCode(t, data))

	env.enqueuer.compileErr = fmt.Errorf("queue exploded with sk-live-secret")
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	assert.NotContains(t, string(data), "sk-live-secret")
}

func TestDistillCompileUnavailableAndSettingsErrors(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, func(deps *Deps) { deps.DistillEnqueuer = nil })
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/compile", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "distiller_unavailable", errorCode(t, data))

	env2 := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillKBEntry(t, env2.store, "CVE-2026-1002", domain.KBStatusReady, env2.now)
	resp, data = doJSON(t, http.MethodPost, env2.ts.URL+"/api/v1/cve-distill/compile", env2.token,
		map[string]any{"cve_id": "CVE-2026-1002"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "provider_invalid", errorCode(t, data))
}

func TestDistillBatchQueueing(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	env.enqueuer.batchEnqueued = 2
	env.enqueuer.batchSkipped = 0

	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"cve_ids": []string{"CVE-2026-1001", "cve-2026-1001", "CVE-2026-1002"}, "limit": 2, "force": true})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	respObj := decodeObject(t, data)
	assert.Equal(t, "drun_batch_1", respObj["run_id"])
	assert.EqualValues(t, 2, respObj["enqueued"])
	assert.EqualValues(t, 1, respObj["skipped"])
	assert.Equal(t, []any{"CVE-2026-1001", "CVE-2026-1002"}, respObj["cve_ids"])
	require.Len(t, env.enqueuer.batchCalls, 1)
	assert.Equal(t, []string{"CVE-2026-1001", "CVE-2026-1002"}, env.enqueuer.batchCalls[0].cveIDs)
	assert.Equal(t, "batch", env.enqueuer.batchCalls[0].trigger)
	assert.Equal(t, 2, env.enqueuer.batchCalls[0].limit)
	assert.True(t, env.enqueuer.batchCalls[0].force)
	require.Equal(t, 1, distillEventCount(t, env.store, distillAuditBatchRequested))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"cve_ids": []string{"CVE-2026-1001"}, "limit": 51})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"cve_ids": []string{"bad"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "invalid_cve_id", errorCode(t, data))

	env.enqueuer.batchEnqueued = 1
	env.enqueuer.batchSkipped = 0
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"limit": 1})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.GreaterOrEqual(t, len(env.enqueuer.batchCalls), 2)
	assert.NotEmpty(t, env.enqueuer.batchCalls[len(env.enqueuer.batchCalls)-1].cveIDs)

	many := make([]string, 0, 60)
	for i := 0; i < 60; i++ {
		many = append(many, fmt.Sprintf("CVE-2026-%04d", 3000+i))
	}
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/batch", env.token,
		map[string]any{"cve_ids": many, "limit": 50})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	capped := decodeObject(t, data)
	assert.Len(t, env.enqueuer.batchCalls[len(env.enqueuer.batchCalls)-1].cveIDs, 50)
	require.Len(t, capped["cve_ids"].([]any), 50)
	assert.EqualValues(t, 10, capped["skipped"])
}

func TestDistillStatusRunsAndCounts(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillSettings(t, env.store, env.now, func(st *domain.DistillSettings) {
		st.Enabled = true
		st.ProviderProfileID = "p1"
		st.Model = "model-a"
	})
	require.NoError(t, env.store.SetDistillSettingsPaused(context.Background(), true, env.now, "test"))
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	seedDistillCorpus(t, env.store, "CVE-2026-1001", "p1", env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-1002", domain.KBStatusReady, env.now)
	seedDistillRun(t, env.store, "drun_q1", "queued", []string{"CVE-2026-1001"}, env.now)
	seedDistillRun(t, env.store, "drun_r1", "running", []string{"CVE-2026-1001"}, env.now.Add(-time.Second))
	seedDistillRun(t, env.store, "drun_c1", "completed", []string{"CVE-2026-1001"}, env.now.Add(-2*time.Second))
	seedDistillRun(t, env.store, "drun_f1", "failed", []string{"CVE-2026-1002"}, env.now.Add(-3*time.Second))
	seedDistillRun(t, env.store, "drun_p1", "partial", []string{"CVE-2026-1002"}, env.now.Add(-4*time.Second))

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/status", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	status := decodeObject(t, data)
	assert.Equal(t, true, status["enabled"])
	assert.Equal(t, true, status["paused"])
	counts := status["status"].(map[string]any)
	assert.EqualValues(t, 1, counts["ready"])
	assert.EqualValues(t, 0, counts["queue_active"])
	runsCounts := status["runs"].(map[string]any)
	assert.EqualValues(t, 1, runsCounts["queued"])
	assert.EqualValues(t, 1, runsCounts["running"])
	assert.EqualValues(t, 1, runsCounts["completed"])
	assert.EqualValues(t, 1, runsCounts["failed"])
	assert.EqualValues(t, 1, runsCounts["partial"])
	lastRun, ok := status["last_run"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "drun_q1", lastRun["id"])
	assert.NotContains(t, lastRun["error"], "sk-live-secret")
	assert.NotContains(t, lastRun["error"], "\n")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/runs?limit=2&offset=1", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	runs := decodeObject(t, data)
	assert.EqualValues(t, 5, runs["total"])
	require.Len(t, runs["data"].([]any), 2)

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/runs?status=completed", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	filtered := decodeObject(t, data)
	assert.EqualValues(t, 1, filtered["total"])
	require.Len(t, filtered["data"].([]any), 1)

	for _, path := range []string{
		"/api/v1/cve-distill/runs?limit=51",
		"/api/v1/cve-distill/runs?offset=10001",
		"/api/v1/cve-distill/runs?status=nope",
	} {
		resp, data = doJSON(t, http.MethodGet, env.ts.URL+path, env.token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path+": "+string(data))
	}

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/runs/drun_c1", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	run := decodeObject(t, data)
	require.Len(t, run["docs"].([]any), 1)
	assert.Equal(t, "CVE-2026-1001", run["docs"].([]any)[0].(map[string]any)["cve_id"])

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/runs/drun_missing", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/pause", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.Equal(t, "paused", decodeObject(t, data)["status"])
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/resume", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.Equal(t, "resumed", decodeObject(t, data)["status"])
	assert.False(t, decodeObject(t, data)["paused"].(bool))
	require.Equal(t, 1, distillEventCount(t, env.store, distillAuditPaused))
	require.Equal(t, 1, distillEventCount(t, env.store, distillAuditResumed))
}

func TestDistillDocsIdeasPromoteAndDelete(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	doc, ideas := seedDistillCorpus(t, env.store, "CVE-2026-1001", "p1", env.now)
	require.Len(t, ideas, 1)

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	docs := decodeObject(t, data)
	assert.EqualValues(t, 1, docs["total"])
	summary := docs["data"].([]any)[0].(map[string]any)
	assert.Equal(t, "CVE-2026-1001", summary["cve_id"])
	assert.Equal(t, "ready", summary["status"])
	assert.Equal(t, "Primary", summary["provider_name"])
	assert.Equal(t, "", summary["verified_by"])
	assert.Nil(t, summary["verified_at"])
	assert.Nil(t, summary["latest_verification"])
	assert.EqualValues(t, 1, summary["idea_count"])
	assert.NotContains(t, string(data), "root_cause")
	assert.NotContains(t, string(data), "doc_json")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs?status=ready&trust=derived&cve_id=cve-2026-1001", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.EqualValues(t, 1, decodeObject(t, data)["total"])
	for _, path := range []string{
		"/api/v1/cve-distill/docs?status=nope",
		"/api/v1/cve-distill/docs?trust=root",
		"/api/v1/cve-distill/docs?cve_id=bad",
		"/api/v1/cve-distill/docs?limit=51",
		"/api/v1/cve-distill/docs?offset=10001",
	} {
		resp, data = doJSON(t, http.MethodGet, env.ts.URL+path, env.token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path+": "+string(data))
	}

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detail := decodeObject(t, data)
	docObj := detail["doc"].(map[string]any)
	assert.Equal(t, "CVE-2026-1001", docObj["cve_id"])
	assert.Equal(t, "ready", docObj["status"])
	assert.Equal(t, []any{"CWE-22"}, docObj["cwe"])
	require.Len(t, docObj["preconditions"].([]any), 1)
	assert.Equal(t, true, detail["untrusted"])
	assert.Equal(t, "derived", detail["trust"])
	require.Len(t, detail["ideas"].([]any), 1)
	ideaObj := detail["ideas"].([]any)[0].(map[string]any)
	assert.Equal(t, "path_traversal", ideaObj["pattern_type"])
	assert.Equal(t, []any{"file parameter"}, ideaObj["applies_when"])
	assert.Equal(t, []any{"http_probe", "nmap"}, ideaObj["tools"])
	require.Len(t, ideaObj["suggested_probes"].([]any), 1)
	require.Len(t, detail["citations"].([]any), 1)
	assert.NotContains(t, string(data), "sk-")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-9999", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/bad", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas?cve_id=CVE-2026-1001", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.EqualValues(t, 1, decodeObject(t, data)["total"])
	assert.Equal(t, true, decodeObject(t, data)["untrusted"])

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas/"+ideas[0].ID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	ideaDetail := decodeObject(t, data)
	assert.Equal(t, "idea", ideaDetail["kind"])
	assert.Equal(t, "derived", ideaDetail["idea"].(map[string]any)["trust"])
	assert.Equal(t, true, ideaDetail["untrusted"])
	assert.NotNil(t, ideaDetail["doc"])
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas/idea_missing", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001/promote", env.token,
		map[string]any{"trust": "verified", "note": "short"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001/promote", env.token,
		map[string]any{"trust": "derived", "note": "verified by lab replay on the target"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-9999/promote", env.token,
		map[string]any{"trust": "verified", "note": "verified by lab replay on the target"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001/promote", env.token,
		map[string]any{"trust": "verified", "note": "verified by lab replay on the target"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	promoted := decodeObject(t, data)
	assert.Equal(t, "verified", promoted["trust"])
	assert.Equal(t, "verified", promoted["doc"].(map[string]any)["trust"])
	assert.Equal(t, "operator", promoted["verified_by"])
	assert.NotNil(t, promoted["verified_at"])
	assert.Equal(t, "operator", promoted["doc"].(map[string]any)["verified_by"])
	assert.NotNil(t, promoted["doc"].(map[string]any)["verified_at"])
	assert.Nil(t, promoted["latest_verification"])
	assert.Nil(t, promoted["doc"].(map[string]any)["latest_verification"])
	require.Equal(t, 1, distillEventCount(t, env.store, "cve_distill_trust_promoted"))

	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001/promote", env.token,
		map[string]any{"trust": "verified", "note": "verified by lab replay on the target"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001", env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err := env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-1001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetKnowledgeItem(context.Background(), doc.KnowledgeItemID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Equal(t, 1, distillEventCount(t, env.store, distillAuditDocDeleted))
	resp, data = doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-1001", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestDeleteKBCVECleansDistiller(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, nil)
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	doc, _ := seedDistillCorpus(t, env.store, "CVE-2026-1001", "p1", env.now)

	resp, data := doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/CVE-2026-1001", env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err := env.store.GetKBCVE(context.Background(), "CVE-2026-1001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-1001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetKnowledgeItem(context.Background(), doc.KnowledgeItemID)
	require.ErrorIs(t, err, store.ErrNotFound)

	legacyTS, legacyStore, _, legacyToken, _ := newCuratorAPIEnv(t, func() time.Time { return env.now })
	seedDistillKBEntry(t, legacyStore, "CVE-2026-1002", domain.KBStatusReady, env.now)
	resp, data = doJSON(t, http.MethodDelete, legacyTS.URL+"/api/v1/kb/CVE-2026-1002", legacyToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
}

func TestDeleteKBCVEAbortsWhenDistillerCleanupFails(t *testing.T) {
	env := newDistillAPIEnv(t, time.Time{}, func(deps *Deps) {
		deps.Distiller = &distill.Service{Store: deps.Store}
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	seedDistillProvider(t, env.store, "p1", "Primary", "active", []string{"model-a"}, env.now)
	seedDistillCorpus(t, env.store, "CVE-2026-1001", "p1", env.now)

	resp, data := doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/CVE-2026-1001", env.token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	_, err := env.store.GetKBCVE(context.Background(), "CVE-2026-1001")
	require.NoError(t, err)
	_, err = env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-1001")
	require.NoError(t, err)
}
