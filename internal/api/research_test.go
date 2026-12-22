package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type apiQueuedResearchJob struct {
	ID      string
	Kind    string
	Payload json.RawMessage
}

type apiFakeResearchEnqueuer struct {
	mu   sync.Mutex
	jobs []apiQueuedResearchJob
}

func (q *apiFakeResearchEnqueuer) EnqueueResearchJob(_ context.Context, kind string, payload json.RawMessage) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	id := "job-" + uuid.NewString()
	q.jobs = append(q.jobs, apiQueuedResearchJob{
		ID: id, Kind: kind, Payload: append(json.RawMessage(nil), payload...),
	})
	return id, nil
}

func (q *apiFakeResearchEnqueuer) snapshot() []apiQueuedResearchJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]apiQueuedResearchJob, len(q.jobs))
	copy(out, q.jobs)
	return out
}

func (q *apiFakeResearchEnqueuer) byKind(kind string) []apiQueuedResearchJob {
	all := q.snapshot()
	out := make([]apiQueuedResearchJob, 0, len(all))
	for _, j := range all {
		if j.Kind == kind {
			out = append(out, j)
		}
	}
	return out
}

func (q *apiFakeResearchEnqueuer) count() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.jobs)
}

type apiResearchRunner struct {
	mu       sync.Mutex
	probes   []string
	probeErr error
	reqs     []research.SandboxRunRequest
	result   research.SandboxRunResult
	runErr   error
}

func (r *apiResearchRunner) Run(_ context.Context, req research.SandboxRunRequest) (research.SandboxRunResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
	return r.result, r.runErr
}

func (r *apiResearchRunner) ProbeImage(_ context.Context, image string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probes = append(r.probes, image)
	return r.probeErr
}

func (r *apiResearchRunner) setResult(res research.SandboxRunResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.result = res
	r.runErr = nil
}

func (r *apiResearchRunner) requests() []research.SandboxRunRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]research.SandboxRunRequest(nil), r.reqs...)
}

type apiResearchOASTProvider struct {
	mu           sync.Mutex
	starts       int
	stops        int
	interactions []research.Interaction
}

func (p *apiResearchOASTProvider) Start(_ context.Context, _ research.StartRequest) (research.Endpoint, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts++
	return research.Endpoint{
		SessionID:         "oast-provider-session",
		CorrelationDomain: "https://corr-secret.oast.example.test",
		URL:               "http://oast-secret.internal:8080",
	}, nil
}

func (p *apiResearchOASTProvider) Poll(_ context.Context, _ string) ([]research.Interaction, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]research.Interaction(nil), p.interactions...), nil
}

func (p *apiResearchOASTProvider) Stop(_ context.Context, _ string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stops++
	return nil
}

type researchAPIEnvOptions struct {
	Environment     domain.Environment
	CapsJSON        string
	RulesJSON       string
	MaxArchiveBytes int64
}

type apiResearchEnv struct {
	t            *testing.T
	ctx          context.Context
	root         string
	st           *store.Store
	arts         *artifacts.Store
	sealer       *secrets.Sealer
	token        string
	redactor     *vault.Redactor
	approvalSvc  *approval.Service
	approvals    *research.ResearchApprovals
	caps         *research.Caps
	verifySvc    *verify.Service
	services     *research.Services
	enq          *apiFakeResearchEnqueuer
	runner       *apiResearchRunner
	oastProvider *apiResearchOASTProvider
	ts           *httptest.Server
	now          time.Time
	nowFn        func() time.Time
	engID        string
	runID        string
	uploadDir    string
	artifactDir  string
	imageEnv     map[string]string
}

func newResearchAPIEnv(t *testing.T, opts researchAPIEnvOptions) *apiResearchEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(root, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	engID := "eng-research-api"
	runID := "run-research-api"
	environment := opts.Environment
	if environment == "" {
		environment = domain.EnvironmentProduction
	}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research api", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: environment, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "research api test", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-research", EngagementID: engID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", Note: "authorized target", CreatedAt: now,
	}))
	if opts.CapsJSON == "" {
		opts.CapsJSON = `{"max_actions":100,"max_hosts":100,"max_accounts":100,"max_sessions":100,"max_vms":100,"max_cloud_resources":100}`
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: opts.CapsJSON, CampaignRulesJSON: opts.RulesJSON,
		AllowedCapabilitiesJSON: `[]`, UpdatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(root, "auth.token"))
	require.NoError(t, err)
	artifactDir := filepath.Join(root, "artifacts")
	uploadDir := filepath.Join(root, "uploads")
	require.NoError(t, os.MkdirAll(uploadDir, 0o700))
	arts := &artifacts.Store{Records: st, Dir: artifactDir, Now: nowFn}
	redactor := vault.NewRedactor()
	approvalSvc := &approval.Service{Store: st, Now: nowFn}
	approvals := &research.ResearchApprovals{Store: st, Service: approvalSvc, Now: nowFn}
	capTracker := &policy.CapTracker{Store: st, Now: nowFn}
	caps := &research.Caps{Tracker: capTracker, Store: st, Now: nowFn}
	runner := &apiResearchRunner{result: research.SandboxRunResult{ExitCode: 0, Stdout: []byte("ok\n"), Duration: time.Second}}
	availability := &research.ToolAvailability{Probe: runner.ProbeImage, Now: nowFn, CacheTTL: time.Minute}
	images := map[string]string{
		"PWNIX_BUILD_IMAGE_GO":   "build-go@sha256:" + strings.Repeat("a", 64),
		"PWNIX_BUILD_IMAGE_C":    "build-c@sha256:" + strings.Repeat("c", 64),
		"PWNIX_BUILD_IMAGE_PY":   "build-py@sha256:" + strings.Repeat("d", 64),
		"PWNIX_REPLICA_IMAGE_GO": "replica-go@sha256:" + strings.Repeat("a", 64),
		"PWNIX_REPLICA_IMAGE_C":  "replica-c@sha256:" + strings.Repeat("c", 64),
		"PWNIX_REPLICA_IMAGE_PY": "replica-py@sha256:" + strings.Repeat("d", 64),
		"PWNIX_FUZZ_IMAGE_GO":    "fuzz-go@sha256:" + strings.Repeat("f", 64),
		"PWNIX_FUZZ_IMAGE_C":     "fuzz-c@sha256:" + strings.Repeat("1", 64),
		"PWNIX_FUZZ_IMAGE_PY":    "fuzz-py@sha256:" + strings.Repeat("2", 64),
		"PWNIX_FUZZ_IMAGE_JS":    "fuzz-js@sha256:" + strings.Repeat("3", 64),
		"PWNIX_FUZZ_IMAGE_JAVA":  "fuzz-java@sha256:" + strings.Repeat("4", 64),
	}
	getenv := func(key string) string { return images[key] }
	allowlist, err := research.ParseRepoAllowlist([]string{"github.com/acme"})
	require.NoError(t, err)
	limits := research.DefaultLimits()
	if opts.MaxArchiveBytes > 0 {
		limits.MaxArchiveBytes = opts.MaxArchiveBytes
	}
	ingest := &research.IngestService{
		Store: st, Artifacts: arts, Redactor: redactor, Allowlist: allowlist,
		Limits: limits, UploadTmpDir: uploadDir, Now: nowFn,
	}
	query := &research.QueryService{Store: st, Artifacts: arts, Redactor: redactor, Now: nowFn}
	index := &research.IndexService{Store: st, Artifacts: arts, Now: nowFn}
	build := &research.BuildService{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: research.ToolAvailability{Probe: runner.ProbeImage, Now: nowFn, CacheTTL: time.Minute},
		Caps:         caps, Enabled: true,
		Profiles: research.DefaultBuildProfiles(), NetworkMode: "none", Now: nowFn, Getenv: getenv,
	}
	builtin := &research.BuiltinAnalyzer{Store: st, Artifacts: arts, Redactor: redactor, Now: nowFn}
	static := &research.StaticService{
		Store: st, Artifacts: arts, Redactor: redactor, Source: query, Builtin: builtin,
		Analyzers: map[string]research.Analyzer{}, Availability: availability, Caps: caps, Now: nowFn,
	}
	patches := &research.PatchService{Store: st, Artifacts: arts, Redactor: redactor, Now: nowFn}
	patchPack := &research.PatchPackService{Patches: patches, Now: nowFn}
	variant := &research.VariantService{Store: st, Source: query, Patches: patches, Caps: caps, Now: nowFn}
	harness := &research.HarnessGenerator{Store: st, Artifacts: arts, Source: query, Redactor: redactor, Now: nowFn}
	crash := &research.CrashService{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: availability, Caps: caps, Now: nowFn, Getenv: getenv,
	}
	fuzz := &research.FuzzService{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: availability, Harness: harness, CrashIngest: crash,
		Approvals: approvals, Caps: caps, Enabled: true, Now: nowFn, Getenv: getenv,
		NetworkMode: "none", MaxBudgetSeconds: 60, MaxCrashesLimit: 10, MaxFuzzInputBytes: 1 << 20,
		Heartbeat: 5 * time.Millisecond,
	}
	hypothesis := &research.HypothesisService{Store: st, Caps: caps, Approvals: approvals, Redactor: redactor, Now: nowFn, MaxIterations: 10}
	differential := &research.DifferentialService{
		Store: st, Artifacts: arts, Redactor: redactor, Approvals: approvals, Caps: caps, Now: nowFn,
		Client: &apiResearchDifferentialClient{},
	}
	replica := &research.ReplicaService{
		Store: st, Source: query, Build: build, Artifacts: arts, Redactor: redactor,
		Approvals: approvals, Caps: caps, Now: nowFn, Getenv: getenv,
		Profiles: research.DefaultReplicaProfiles(),
	}
	oastImage := "interactsh@sha256:" + strings.Repeat("b", 64)
	oastProvider := &apiResearchOASTProvider{}
	oast := &research.OASTAdapter{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: availability, Sealer: sealer, Approvals: approvals, Caps: caps, Now: nowFn,
		Provider: oastProvider,
		Config: research.OASTConfig{
			Enabled: true, ImageRef: oastImage, Domain: "oast.example.test",
			CallbackMode: research.DefaultOASTCallbackMode,
			PollInterval: time.Second, DefaultTTL: 5 * time.Minute, MaxTTL: research.MaxOASTTTL,
		},
	}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	verifier := &research.ResearchVerifier{
		Store: st, Verify: verifySvc, Artifacts: arts, Redactor: redactor,
		KB: &research.StoreKBLookup{Store: st}, Approvals: approvals, Caps: caps, Now: nowFn,
	}
	services := &research.Services{
		Store: st, Artifacts: arts, Redactor: redactor, Approvals: approvals, Caps: caps,
		Availability: availability, Ingest: ingest, Index: index, Query: query, Build: build,
		Static: static, Patches: patches, PatchPack: patchPack, Variant: variant,
		Harness: harness, Fuzz: fuzz, Crash: crash, Hypothesis: hypothesis,
		Differential: differential, Replica: replica, OAST: oast, Verify: verifier,
		UploadTmpDir: uploadDir,
	}
	enq := &apiFakeResearchEnqueuer{}
	srv := New(Deps{
		Store: st, Artifacts: arts, Sealer: sealer, Auth: NewAuth(token),
		Approvals: approvalSvc, Caps: capTracker, Verify: verifySvc,
		Research: services, ResearchJobs: enq, Now: nowFn,
		Vault: &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &apiResearchEnv{
		t: t, ctx: ctx, root: root, st: st, arts: arts, sealer: sealer, token: token,
		redactor: redactor, approvalSvc: approvalSvc, approvals: approvals, caps: caps,
		verifySvc: verifySvc, services: services, enq: enq, runner: runner,
		oastProvider: oastProvider, ts: ts, now: now, nowFn: nowFn,
		engID: engID, runID: runID, uploadDir: uploadDir, artifactDir: artifactDir,
		imageEnv: images,
	}
}

type apiResearchDifferentialClient struct{}

func (c *apiResearchDifferentialClient) Do(_ context.Context, req research.HTTPRequest) (research.HTTPResponse, error) {
	if strings.HasSuffix(req.URL, "/test") {
		return research.HTTPResponse{Status: 200, Body: []byte("test")}, nil
	}
	return research.HTTPResponse{Status: 200, Body: []byte("baseline")}, nil
}

func researchZipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func (e *apiResearchEnv) seedIndexedSource(slug string, files map[string]string) *domain.SourceAsset {
	e.t.Helper()
	data := researchZipBytes(e.t, files)
	path := filepath.Join(e.uploadDir, slug+".zip")
	require.NoError(e.t, os.WriteFile(path, data, 0o600))
	asset, err := e.services.Ingest.IngestArchive(e.ctx, research.IngestArchiveRequest{
		EngagementID: e.engID, ArchivePath: path, ArchiveName: slug + ".zip",
		License: "MIT", AuthorizationNote: "authorized test source",
	})
	require.NoError(e.t, err)
	require.NotNil(e.t, asset)
	_, err = e.services.Index.IndexSource(e.ctx, asset.ID)
	require.NoError(e.t, err)
	reloaded, err := e.st.GetSourceAsset(e.ctx, asset.ID)
	require.NoError(e.t, err)
	require.Equal(e.t, domain.SourceStatusIndexed, reloaded.Status)
	return reloaded
}

func (e *apiResearchEnv) seedCampaignAndCrash(campaignID, crashID, eventRunID string) (*domain.FuzzCampaign, *domain.FuzzCrash) {
	e.t.Helper()
	campaign := domain.FuzzCampaign{
		ID: campaignID, EngagementID: e.engID, NodeID: "node-" + campaignID,
		Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusQueued,
		BudgetJSON:   `{"fuzz_time_seconds":10,"cpus":1,"memory_bytes":67108864,"max_crashes":5,"max_input_bytes":1024}`,
		CoverageJSON: "{}", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFuzzCampaign(e.ctx, campaign))
	if eventRunID != "" {
		payload, err := json.Marshal(map[string]any{
			"campaign_id": campaignID, "engagement_id": e.engID, "run_id": eventRunID,
		})
		require.NoError(e.t, err)
		run := eventRunID
		_, err = e.st.AppendEvent(e.ctx, domain.Event{
			RunID: &run, Ts: e.now, Kind: "fuzz_started",
			ActorType: domain.EventActorSystem, ActorID: e.engID,
			NodeID: campaign.NodeID, PayloadJSON: string(payload),
		})
		require.NoError(e.t, err)
	}
	art, err := e.arts.Put(e.ctx, "", "fuzz:manual:"+campaignID, domain.ArtifactUntrusted, "application/octet-stream", []byte("crash input"))
	require.NoError(e.t, err)
	crash := domain.FuzzCrash{
		ID: crashID, CampaignID: campaignID, EngagementID: e.engID,
		StackHash: strings.Repeat("a", 64), CrashInputArtifactID: art.ID,
		TriageJSON: `{"fault_type":"crash","fault_class":"memory_corruption","summary":"heap overflow","frames":[]}`,
		Status:     domain.FuzzCrashStatusNew, CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFuzzCrash(e.ctx, crash))
	return &campaign, &crash
}

func (e *apiResearchEnv) createForeignRun(engID, runID string) {
	e.t.Helper()
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, domain.Engagement{
		ID: engID, Name: "foreign engagement", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: e.now.Add(-time.Hour), ValidTo: e.now.Add(24 * time.Hour),
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	require.NoError(e.t, e.st.CreateRun(e.ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "foreign run", Origin: domain.OriginAPI,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: e.now,
	}))
}

func (e *apiResearchEnv) postJSON(path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, http.MethodPost, e.ts.URL+path, e.token, body)
}

func (e *apiResearchEnv) get(path string) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, http.MethodGet, e.ts.URL+path, e.token, nil)
}

func (e *apiResearchEnv) approve(id string) {
	e.t.Helper()
	resp, data := e.postJSON("/api/v1/approvals/"+id+"/approve", map[string]any{"reason": "approved for test"})
	require.Equal(e.t, http.StatusOK, resp.StatusCode, string(data))
}

func (e *apiResearchEnv) deny(id string) {
	e.t.Helper()
	resp, data := e.postJSON("/api/v1/approvals/"+id+"/deny", map[string]any{"reason": "denied for test"})
	require.Equal(e.t, http.StatusOK, resp.StatusCode, string(data))
}

func (e *apiResearchEnv) expireApproval(id string) {
	e.t.Helper()
	past := e.now.Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err := e.st.DB().ExecContext(e.ctx, `UPDATE approvals SET expires_at=? WHERE id=?`, past, id)
	require.NoError(e.t, err)
}

func requireResearchStepUp(t *testing.T, data []byte, wantClass string) (string, string) {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal(data, &obj), string(data))
	require.Equal(t, "step_up_required", obj["error"], string(data))
	id, _ := obj["approval_id"].(string)
	hash, _ := obj["approval_hash"].(string)
	require.NotEmpty(t, id, string(data))
	require.NotEmpty(t, hash, string(data))
	classes := []string{}
	if raw, ok := obj["required_classes"].([]any); ok {
		for _, v := range raw {
			if s, ok := v.(string); ok {
				classes = append(classes, s)
			}
		}
	}
	require.Contains(t, classes, wantClass, string(data))
	return id, hash
}

func researchStepUpRequiredApprovals(t *testing.T, data []byte) []research.DifferentialApproval {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal(data, &obj), string(data))
	require.Equal(t, "step_up_required", obj["error"], string(data))
	raw, ok := obj["required_approvals"].([]any)
	require.True(t, ok, string(data))
	out := make([]research.DifferentialApproval, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		require.True(t, ok, string(data))
		class, _ := m["action_class"].(string)
		id, _ := m["approval_id"].(string)
		hash, _ := m["approval_hash"].(string)
		require.NotEmpty(t, class, string(data))
		require.NotEmpty(t, id, string(data))
		require.NotEmpty(t, hash, string(data))
		out = append(out, research.DifferentialApproval{ActionClass: class, ApprovalID: id, ApprovalHash: hash})
	}
	return out
}

func (e *apiResearchEnv) eventPayloads() []string {
	e.t.Helper()
	rows, err := e.st.DB().QueryContext(e.ctx, `SELECT payload_json FROM events ORDER BY seq`)
	require.NoError(e.t, err)
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var p string
		require.NoError(e.t, rows.Scan(&p))
		out = append(out, p)
	}
	require.NoError(e.t, rows.Err())
	return out
}

func (e *apiResearchEnv) assertNoSentinelsInEvents(sentinels ...string) {
	e.t.Helper()
	for _, payload := range e.eventPayloads() {
		for _, sentinel := range sentinels {
			require.NotContains(e.t, payload, sentinel, "sentinel leaked into event: %s", payload)
		}
	}
}

func assertNoSentinelsInTree(t *testing.T, root string, sentinels ...string) {
	t.Helper()
	if strings.TrimSpace(root) == "" {
		return
	}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		for _, sentinel := range sentinels {
			require.NotContainsf(t, string(data), sentinel, "sentinel leaked into artifact %s", path)
		}
		return nil
	})
}

func doMultipartUpload(t *testing.T, url, token string, fields map[string]string, filename string, data []byte) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if filename != "" {
		part, err := w.CreateFormFile("archive", filename)
		require.NoError(t, err)
		_, err = part.Write(data)
		require.NoError(t, err)
	}
	for key, value := range fields {
		require.NoError(t, w.WriteField(key, value))
	}
	require.NoError(t, w.Close())
	req, err := http.NewRequest(http.MethodPost, url, &buf)
	require.NoError(t, err)
	req.Header.Set("Content-Type", w.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respData, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, respData
}

func (e *apiResearchEnv) indexedGoSource(slug string) *domain.SourceAsset {
	return e.seedIndexedSource(slug, map[string]string{
		"src/parser.go": "package fixture\n\n// SAFECONTENTMARKER\nfunc Parse(data []byte) int { return len(data) }\n",
	})
}

func TestResearchAPIsValidationApprovalCapsMaskingAudit(t *testing.T) {
	t.Run("validation_auth_bounds_and_nil_services", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		// 401 missing/bad token.
		resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/sources?engagement_id="+env.engID, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
		resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/sources?engagement_id="+env.engID, "wrong-token", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

		// 400 invalid JSON / unknown fields.
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/research/patches", strings.NewReader("{not-json"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+env.token)
		req.Header.Set("Content-Type", "application/json")
		badResp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		badData, _ := io.ReadAll(badResp.Body)
		badResp.Body.Close()
		require.Equal(t, http.StatusBadRequest, badResp.StatusCode, string(badData))
		resp, data = env.postJSON("/api/v1/research/patches", map[string]any{
			"license": "MIT", "provenance": `{"source":"test"}`, "diff": "x", "unknown_field": true,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))

		// 413 oversized JSON request body.
		oversized := strings.Repeat("A", 70<<10)
		resp, data = env.postJSON("/api/v1/sources", map[string]any{
			"engagement_id": env.engID, "kind": "repo", "repo_url": "https://github.com/acme/repo",
			"license": "MIT", "authorization_note": oversized,
		})
		require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, string(data))

		// 415 unsupported content type.
		req, err = http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/sources", strings.NewReader("x"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+env.token)
		req.Header.Set("Content-Type", "text/plain")
		unsupported, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		unsupportedData, _ := io.ReadAll(unsupported.Body)
		unsupported.Body.Close()
		require.Equal(t, http.StatusUnsupportedMediaType, unsupported.StatusCode, string(unsupportedData))
		require.Equal(t, "unsupported_media_type", errorCode(t, unsupportedData))

		// 404 unknown source.
		resp, data = env.get("/api/v1/sources/does-not-exist")
		require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
		require.Equal(t, "not_found", errorCode(t, data))

		// 503 when research services are not wired.
		nilSrv := New(Deps{
			Store: env.st, Artifacts: env.arts, Sealer: env.sealer,
			Auth: NewAuth(env.token), Now: env.nowFn,
		})
		nilTS := httptest.NewServer(nilSrv.Handler())
		t.Cleanup(nilTS.Close)
		resp, data = doJSON(t, http.MethodGet, nilTS.URL+"/api/v1/sources?engagement_id="+env.engID, env.token, nil)
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
		require.Equal(t, "service_unavailable", errorCode(t, data))
	})

	t.Run("sources_upload_archive_traversal_masking_and_plain_reads", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		const rawSecret = "SUPERSECRET-UPLOAD-123"
		const authNote = "AUTHNOTE-SENSITIVE-456"
		traversal := researchZipBytes(t, map[string]string{"../escape.go": "package evil\n"})
		resp, data := doMultipartUpload(t, env.ts.URL+"/api/v1/sources", env.token, map[string]string{
			"engagement_id": env.engID, "license": "MIT", "authorization_note": authNote,
		}, "evil.zip", traversal)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		require.NotContains(t, string(data), authNote)

		valid := researchZipBytes(t, map[string]string{
			"src/parser.go": "package fixture\n\n// SAFECONTENTMARKER\n// password=" + rawSecret + "\n\nfunc Parse(data []byte) int { return len(data) }\n",
		})
		resp, data = doMultipartUpload(t, env.ts.URL+"/api/v1/sources", env.token, map[string]string{
			"engagement_id": env.engID, "license": "MIT", "authorization_note": authNote,
		}, "source.zip", valid)
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		require.NotContains(t, string(data), authNote)
		require.NotContains(t, string(data), rawSecret)
		require.NotContains(t, string(data), "authorization_note")
		obj := decodeObject(t, data)
		assetID, _ := obj["id"].(string)
		require.NotEmpty(t, assetID)
		require.NotEmpty(t, obj["manifest_artifact_id"])
		var storedNote string
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT authorization_note FROM source_assets WHERE id=?`, assetID).Scan(&storedNote))
		require.Equal(t, authNote, storedNote)

		// Index direct to exercise plain-text read APIs.
		_, err := env.services.Index.IndexSource(env.ctx, assetID)
		require.NoError(t, err)
		resp, data = env.get("/api/v1/sources/" + assetID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.NotContains(t, string(data), authNote)
		require.NotContains(t, string(data), "authorization_note")
		resp, data = env.get("/api/v1/sources/" + assetID + "/files")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		var filesResp struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(data, &filesResp))
		require.Len(t, filesResp.Data, 1)
		fileID, _ := filesResp.Data[0]["id"].(string)
		require.NotEmpty(t, fileID)

		resp, data = env.get("/api/v1/sources/" + assetID + "/files/" + fileID + "/content")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, resp.Header.Get("Content-Type"), "application/json")
		contentObj := decodeObject(t, data)
		require.Equal(t, "untrusted", contentObj["trust"])
		content, _ := contentObj["content"].(string)
		require.Contains(t, content, "SAFECONTENTMARKER")
		require.NotContains(t, content, rawSecret)
		require.NotContains(t, string(data), authNote)

		resp, data = env.get("/api/v1/sources/" + assetID + "/search?q=SAFECONTENTMARKER&limit=5")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, string(data), "SAFECONTENTMARKER")
		require.NotContains(t, string(data), rawSecret)
		require.NotContains(t, string(data), authNote)

		env.assertNoSentinelsInEvents(rawSecret, authNote, "SAFECONTENTMARKER")
		assertNoSentinelsInTree(t, env.artifactDir, rawSecret, authNote)
		require.True(t, env.hasEventKind("research_source_uploaded"))
		require.True(t, env.hasEventKind("research_source_rejected"))

		// Oversize archive is rejected with 413 before ingest.
		smallEnv := newResearchAPIEnv(t, researchAPIEnvOptions{MaxArchiveBytes: 1024})
		resp, data = doMultipartUpload(t, smallEnv.ts.URL+"/api/v1/sources", smallEnv.token, map[string]string{
			"engagement_id": smallEnv.engID, "license": "MIT", "authorization_note": "authorized",
		}, "huge.zip", bytes.Repeat([]byte("x"), 4096))
		require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, string(data))
		require.Equal(t, "too_large", errorCode(t, data))
	})

	t.Run("source_repo_index_and_build_approval_flow", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		const authNote = "REPO-AUTHNOTE-789"
		resp, data := env.postJSON("/api/v1/sources", map[string]any{
			"engagement_id": env.engID, "kind": "repo", "repo_url": "https://github.com/acme/repo",
			"ref": "main", "license": "MIT", "authorization_note": authNote,
		})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.NotContains(t, string(data), authNote)
		obj := decodeObject(t, data)
		jobID, _ := obj["job_id"].(string)
		require.NotEmpty(t, jobID)
		ingestJobs := env.enq.byKind(engine.JobKindResearchSourceIngest)
		require.Len(t, ingestJobs, 1)
		require.NotContains(t, string(ingestJobs[0].Payload), authNote)
		require.NotContains(t, string(ingestJobs[0].Payload), "authorization_note")
		var ingestPayload map[string]any
		require.NoError(t, json.Unmarshal(ingestJobs[0].Payload, &ingestPayload))
		ingestAssetID, _ := ingestPayload["source_asset_id"].(string)
		require.NotEmpty(t, ingestAssetID)
		var storedNote string
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT authorization_note FROM source_assets WHERE id=?`, ingestAssetID).Scan(&storedNote))
		require.Equal(t, authNote, storedNote)
		env.assertNoSentinelsInEvents(authNote)
		require.NotContains(t, string(data), authNote)
		// Disallowed repository fails closed without enqueueing.
		before := env.enq.count()
		resp, data = env.postJSON("/api/v1/sources", map[string]any{
			"engagement_id": env.engID, "kind": "repo", "repo_url": "https://evil.example/repo",
			"license": "MIT", "authorization_note": "authorized",
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, before, env.enq.count())

		asset := env.indexedGoSource("build-src")
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/index", map[string]any{})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Len(t, env.enq.byKind(engine.JobKindResearchSourceIndex), 1)

		before = env.enq.count()
		buildBody := map[string]any{"profile": "go_build"}
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", buildBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, _ := requireResearchStepUp(t, data, "source_build")
		require.Equal(t, before, env.enq.count())
		require.False(t, env.hasEventKind("research_source_build_requested"))

		// Tampered hash is rejected.
		tampered := map[string]any{"profile": "go_build", "approval_id": approvalID, "approval_hash": strings.Repeat("0", 64)}
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", tampered)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
		require.Equal(t, before, env.enq.count())

		// Expired pending approval is rejected.
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", buildBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		expiredID, expiredHash := requireResearchStepUp(t, data, "source_build")
		env.expireApproval(expiredID)
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", map[string]any{
			"profile": "go_build", "approval_id": expiredID, "approval_hash": expiredHash,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_expired", errorCode(t, data))
		require.Equal(t, before, env.enq.count())

		// Denied approval is rejected.
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", buildBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		deniedID, deniedHash := requireResearchStepUp(t, data, "source_build")
		env.deny(deniedID)
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", map[string]any{
			"profile": "go_build", "approval_id": deniedID, "approval_hash": deniedHash,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_invalid", errorCode(t, data))
		require.Equal(t, before, env.enq.count())

		// Approved retry consumes atomically and enqueues one job.
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", buildBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvedID, approvedHash := requireResearchStepUp(t, data, "source_build")
		env.approve(approvedID)
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", map[string]any{
			"profile": "go_build", "approval_id": approvedID, "approval_hash": approvedHash,
		})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Equal(t, before+1, env.enq.count())
		buildJobs := env.enq.byKind(engine.JobKindResearchSourceBuild)
		require.Len(t, buildJobs, 1)
		var buildPayload map[string]any
		require.NoError(t, json.Unmarshal(buildJobs[0].Payload, &buildPayload))
		ref, _ := buildPayload["approval_ref"].(string)
		require.True(t, strings.HasPrefix(ref, "research_source_build:"), ref)
		storedApproval, err := env.st.GetApproval(env.ctx, approvedID)
		require.NoError(t, err)
		require.False(t, storedApproval.ConsumedAt.IsZero())
		require.Equal(t, ref, storedApproval.ConsumedRef)

		// Replay is rejected with no additional job.
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", map[string]any{
			"profile": "go_build", "approval_id": approvedID, "approval_hash": approvedHash,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())
		require.True(t, env.hasEventKind("research_source_build_requested"))

		// Disabled build returns tool_unavailable and emits unavailable event.
		env.services.Build.Enabled = false
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", buildBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "tool_unavailable", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())
		require.True(t, env.hasEventKind("research_tool_unavailable"))
		env.assertNoSentinelsInEvents(authNote)
	})

	t.Run("patch_import_validation", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		resp, data := env.postJSON("/api/v1/research/patches", map[string]any{
			"provenance": `{"source":"advisory"}`, "diff": "x",
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		resp, data = env.postJSON("/api/v1/research/patches", map[string]any{
			"license": "MIT", "diff": "x",
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		diff := "--- a/src/app.c\n+++ b/src/app.c\n@@ -1,1 +1,1 @@\n-int x;\n+int y;\n"
		resp, data = env.postJSON("/api/v1/research/patches", map[string]any{
			"cve_id": "CVE-2026-0001", "title": "parser fix", "license": "MIT",
			"provenance": `{"source":"advisory"}`, "diff": diff,
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		obj := decodeObject(t, data)
		require.NotEmpty(t, obj["id"])
		require.NotEmpty(t, obj["diff_sha256"])
		require.Contains(t, string(data), "advisory")

		// Patch provenance is recursively key-aware redacted before DB/API/event
		// persistence; safe metadata and exact vault secrets are handled too.
		env.redactor.AddSecret("EXACT-PATCH-SECRET-999")
		provObj := map[string]any{
			"license":                "MIT",
			"provenance":             `{"password":"hunter2-provenance","api_key":"sk-live-provenance-1234"}`,
			"note":                   "EXACT-PATCH-SECRET-999",
			"sk-key-sentinel-123456": "secret-shaped-key-value",
			"credentials": map[string]any{
				"sk-live-nested-1234567890": "nested-secret-value",
				"child":                     "nested-child-value",
			},
			"token_list": []any{
				map[string]any{"api_key": "sk-array-1234567890", "inner": "array-secret-value"},
			},
		}
		provRaw, err := json.Marshal(provObj)
		require.NoError(t, err)
		secretDiff := "--- a/src/app.c\n+++ b/src/app.c\n@@ -1,1 +1,1 @@\n-int z;\n+int q;\n"
		resp, data = env.postJSON("/api/v1/research/patches", map[string]any{
			"cve_id": "CVE-2026-0002", "title": "redacted provenance", "license": "MIT",
			"provenance": string(provRaw), "diff": secretDiff,
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		secretObj := decodeObject(t, data)
		secretPatchID, _ := secretObj["id"].(string)
		require.NotEmpty(t, secretPatchID)
		for _, sentinel := range []string{"hunter2-provenance", "sk-live-provenance-1234", "EXACT-PATCH-SECRET-999", "sk-key-sentinel-123456", "sk-live-nested-1234567890", "nested-secret-value", "sk-array-1234567890", "array-secret-value", `"password"`, `"api_key"`} {
			require.NotContains(t, string(data), sentinel)
		}
		require.Contains(t, string(data), "MIT")
		var storedProv string
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT provenance_json FROM kb_patches WHERE id=?`, secretPatchID).Scan(&storedProv))
		for _, sentinel := range []string{"hunter2-provenance", "sk-live-provenance-1234", "EXACT-PATCH-SECRET-999", "sk-key-sentinel-123456", "sk-live-nested-1234567890", "nested-secret-value", "sk-array-1234567890", "array-secret-value", `"password"`, `"api_key"`} {
			require.NotContains(t, storedProv, sentinel)
		}
		require.Contains(t, storedProv, "MIT")
		resp, data = env.get("/api/v1/research/patches?limit=10")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		for _, sentinel := range []string{"hunter2-provenance", "sk-live-provenance-1234", "EXACT-PATCH-SECRET-999", "sk-key-sentinel-123456", "sk-live-nested-1234567890", "nested-secret-value", "sk-array-1234567890", "array-secret-value"} {
			require.NotContains(t, string(data), sentinel)
		}
		resp, data = env.get("/api/v1/research/patches?query=redacted")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		for _, sentinel := range []string{"hunter2-provenance", "sk-live-provenance-1234", "EXACT-PATCH-SECRET-999", "sk-key-sentinel-123456", "sk-live-nested-1234567890", "nested-secret-value", "sk-array-1234567890", "array-secret-value"} {
			require.NotContains(t, string(data), sentinel)
		}
		env.assertNoSentinelsInEvents("hunter2-provenance", "sk-live-provenance-1234", "EXACT-PATCH-SECRET-999", "sk-key-sentinel-123456", "sk-live-nested-1234567890", "nested-secret-value", "sk-array-1234567890", "array-secret-value")

		// Legacy raw DB provenance is redacted on GET response without exposing
		// nested secret-shaped child keys/values.
		legacyProv := `{"license":"MIT","credentials":{"sk-live-legacy-123456":"legacy-secret-value"},"token_values":[{"sk-legacy-array-123456":"array-value"}]}`
		_, _, err = env.st.ImportPatchIfNew(env.ctx, domain.PatchRecord{
			ID: "patch-legacy-raw", CVEID: "CVE-2026-0003", Source: "legacy", Title: "legacy raw",
			License: "MIT", Trust: domain.PatchTrustCurated, DiffSHA256: strings.Repeat("f", 64),
			ProvenanceJSON: legacyProv, CreatedAt: env.now, UpdatedAt: env.now,
		})
		require.NoError(t, err)
		resp, data = env.get("/api/v1/research/patches?limit=50")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		for _, sentinel := range []string{"sk-live-legacy-123456", "legacy-secret-value", "sk-legacy-array-123456", "array-value", `"credentials"`} {
			require.NotContains(t, string(data), sentinel)
		}
		require.Contains(t, string(data), "patch-legacy-raw")
		require.Contains(t, string(data), "MIT")
	})

	t.Run("source_static_scan_patch_variants_and_diff", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		assetA := env.seedIndexedSource("diff-a", map[string]string{
			"src/app.go": "package fixture\nfunc Run() int { return 1 }\n",
		})
		assetB := env.seedIndexedSource("diff-b", map[string]string{
			"src/app.go": "package fixture\nfunc Run() int { return 2 }\n",
		})
		// Static scan enqueues a job on an indexed source.
		resp, data := env.postJSON("/api/v1/sources/"+assetA.ID+"/static-scan", map[string]any{"analyzer": "builtin"})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Len(t, env.enq.byKind(engine.JobKindResearchStaticScan), 1)
		// Diff between two same-engagement indexed sources.
		resp, data = env.postJSON("/api/v1/sources/"+assetA.ID+"/diff", map[string]any{
			"from_source_id": assetA.ID, "to_source_id": assetB.ID, "path": "src/app.go",
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, string(data), "src/app.go")
		// Static scan rejects unknown analyzer without enqueueing.
		beforeStatic := env.enq.count()
		resp, data = env.postJSON("/api/v1/sources/"+assetA.ID+"/static-scan", map[string]any{"analyzer": "unknown"})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, beforeStatic, env.enq.count())

		// Strict policy forces a source_patch_variant approval; invalid foreign
		// scope must be rejected before the approval is consumed.
		strictEnv := newResearchAPIEnv(t, researchAPIEnvOptions{})
		require.NoError(t, strictEnv.st.UpsertEngagementPolicy(strictEnv.ctx, domain.EngagementPolicy{
			EngagementID: strictEnv.engID, ApprovalMode: domain.ApprovalModeStrict,
			CapsJSON:                `{"max_actions":100,"max_hosts":100,"max_accounts":100,"max_sessions":100,"max_vms":100,"max_cloud_resources":100}`,
			AllowedCapabilitiesJSON: `[]`, UpdatedAt: strictEnv.now,
		}))
		srcAsset := strictEnv.seedIndexedSource("variant-a", map[string]string{
			"src/app.c": "int main(void) { return 1; }\n",
		})
		strictEnv.createForeignRun("eng-foreign-variant", "run-foreign-variant")
		foreignAsset := domain.SourceAsset{
			ID: "asset-foreign-variant", EngagementID: "eng-foreign-variant", Kind: domain.SourceKindArchive,
			URI: "archive:foreign.zip", License: "MIT", Status: domain.SourceStatusIndexed,
			MetadataJSON: "{}", CreatedAt: strictEnv.now, UpdatedAt: strictEnv.now,
		}
		require.NoError(t, strictEnv.st.CreateSourceAsset(strictEnv.ctx, foreignAsset))
		diff := "--- a/src/app.c\n+++ b/src/app.c\n@@ -1,1 +1,1 @@\n-int x;\n+int y;\n"
		resp, data = strictEnv.postJSON("/api/v1/research/patches", map[string]any{
			"cve_id": "CVE-2026-9001", "title": "variant patch", "license": "MIT",
			"provenance": `{"source":"advisory"}`, "diff": diff,
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		patchID, _ := decodeObject(t, data)["id"].(string)
		require.NotEmpty(t, patchID)
		validBody := map[string]any{"patch_id": patchID, "source_asset_ids": []string{srcAsset.ID}}
		resp, data = strictEnv.postJSON("/api/v1/sources/"+srcAsset.ID+"/patch-variants", validBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, approvalHash := requireResearchStepUp(t, data, "source_patch_variant")
		strictEnv.approve(approvalID)
		foreignBody := map[string]any{
			"patch_id": patchID, "source_asset_ids": []string{srcAsset.ID, foreignAsset.ID},
			"approval_id": approvalID, "approval_hash": approvalHash,
		}
		resp, data = strictEnv.postJSON("/api/v1/sources/"+srcAsset.ID+"/patch-variants", foreignBody)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "scope_denied", errorCode(t, data))
		apr, err := strictEnv.st.GetApproval(strictEnv.ctx, approvalID)
		require.NoError(t, err)
		require.True(t, apr.ConsumedAt.IsZero(), "cross-engagement variant request must not burn approval")
		validBody["approval_id"] = approvalID
		validBody["approval_hash"] = approvalHash
		resp, data = strictEnv.postJSON("/api/v1/sources/"+srcAsset.ID+"/patch-variants", validBody)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		apr, err = strictEnv.st.GetApproval(strictEnv.ctx, approvalID)
		require.NoError(t, err)
		require.False(t, apr.ConsumedAt.IsZero())
	})

	t.Run("fuzz_harness_campaign_approval_and_crash_convert", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		asset := env.indexedGoSource("fuzz-src")
		resp, data := env.postJSON("/api/v1/fuzz-harnesses", map[string]any{
			"engagement_id": env.engID, "source_asset_id": asset.ID, "entrypoint": "Parse", "engine": "go_fuzz",
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		harnessObj := decodeObject(t, data)
		harnessID, _ := harnessObj["artifact_id"].(string)
		require.NotEmpty(t, harnessID)
		require.NotEmpty(t, harnessObj["sha256"])
		require.Empty(t, env.runner.requests())

		campaignBody := map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "node_id": "node-fuzz-api",
			"target_source_id": asset.ID, "harness_artifact_id": harnessID, "engine": "go_fuzz",
			"budget": map[string]any{
				"fuzz_time_seconds": 10, "cpus": 1, "memory_bytes": 64 << 20,
				"max_crashes": 2, "max_input_bytes": 1024,
			},
		}
		before := env.enq.count()
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", campaignBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, approvalHash := requireResearchStepUp(t, data, "fuzz_run")
		require.Equal(t, before, env.enq.count())
		campaigns, err := env.st.ListFuzzCampaignsByEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		require.Empty(t, campaigns)

		env.approve(approvalID)
		// Tampering with budget changes the canonical approval hash.
		tampered := map[string]any{}
		for k, v := range campaignBody {
			tampered[k] = v
		}
		tampered["approval_id"] = approvalID
		tampered["approval_hash"] = approvalHash
		tamperedBudget := map[string]any{"fuzz_time_seconds": 20, "cpus": 1, "memory_bytes": 64 << 20, "max_crashes": 2, "max_input_bytes": 1024}
		tampered["budget"] = tamperedBudget
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", tampered)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
		require.Equal(t, before, env.enq.count())

		campaignBody["approval_id"] = approvalID
		campaignBody["approval_hash"] = approvalHash
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", campaignBody)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		accepted := decodeObject(t, data)
		campaignID, _ := accepted["campaign_id"].(string)
		require.NotEmpty(t, campaignID)
		require.NotEmpty(t, accepted["job_id"])
		require.Equal(t, before+1, env.enq.count())
		fuzzJobs := env.enq.byKind(engine.JobKindFuzzCampaign)
		require.Len(t, fuzzJobs, 1)
		var fuzzPayload map[string]any
		require.NoError(t, json.Unmarshal(fuzzJobs[0].Payload, &fuzzPayload))
		require.Equal(t, "fuzz_campaign:"+campaignID, fuzzPayload["approval_ref"])
		storedCampaign, err := env.st.GetFuzzCampaign(env.ctx, campaignID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusQueued, storedCampaign.Status)
		require.Equal(t, "node-fuzz-api", storedCampaign.NodeID)

		// Replay rejected.
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", campaignBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())
		campaigns, err = env.st.ListFuzzCampaignsByEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		require.Len(t, campaigns, 1)

		// GET campaign endpoints.
		resp, data = env.get("/api/v1/fuzz-campaigns?engagement_id=" + env.engID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		resp, data = env.get("/api/v1/fuzz-campaigns/" + campaignID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

		// Seed a crash and convert it to a candidate-only research_repro finding.
		art, err := env.arts.Put(env.ctx, "", "fuzz:manual:"+campaignID, domain.ArtifactUntrusted, "application/octet-stream", []byte("crash input"))
		require.NoError(t, err)
		require.NoError(t, env.st.CreateFuzzCrash(env.ctx, domain.FuzzCrash{
			ID: "crash-api-1", CampaignID: campaignID, EngagementID: env.engID,
			StackHash: strings.Repeat("a", 64), CrashInputArtifactID: art.ID,
			TriageJSON: `{"fault_type":"crash","fault_class":"memory_corruption","summary":"heap overflow","frames":[]}`,
			Status:     domain.FuzzCrashStatusNew, CreatedAt: env.now, UpdatedAt: env.now,
		}))
		beforeMin := env.enq.count()
		resp, data = env.postJSON("/api/v1/fuzz-crashes/crash-api-1/minimize", map[string]any{})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Equal(t, beforeMin+1, env.enq.count())
		require.Len(t, env.enq.byKind(engine.JobKindResearchCrashMinimize), 1)
		resp, data = env.postJSON("/api/v1/fuzz-crashes/crash-api-1/convert", map[string]any{
			"title": "API crash candidate", "severity": "high", "confidence": 0.8, "run_id": env.runID,
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		findingObj := decodeObject(t, data)
		findingID, _ := findingObj["id"].(string)
		require.NotEmpty(t, findingID)
		require.Equal(t, "candidate", findingObj["status"])
		require.Equal(t, "research_repro", findingObj["verification_policy"])
		storedFinding, err := env.st.GetFinding(env.ctx, findingID)
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, storedFinding.Status)
		require.Equal(t, domain.VerificationPolicyResearchRepro, storedFinding.VerificationPolicy)
		require.Contains(t, storedFinding.MetadataJSON, `"crash_id":"crash-api-1"`)
		require.Equal(t, "{}", storedFinding.VerificationRecordJSON, "conversion must not forge a verification")
	})

	t.Run("experiment_approval_flow_and_destructive_lab", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		hyp, err := env.services.Hypothesis.CreateHypothesis(env.ctx, research.HypothesisRequest{
			EngagementID: env.engID, RunID: env.runID, Title: "API differential hypothesis",
		})
		require.NoError(t, err)
		body := map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "node_id": "node-exp-api",
			"hypothesis_id": hyp.ID, "environment": "production", "non_destructive": true,
			"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline"},
			"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
			"compare":  map[string]any{"status": true, "hash": true},
		}
		before := env.enq.count()
		resp, data := env.postJSON("/api/v1/research/experiments", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		required := researchStepUpRequiredApprovals(t, data)
		require.Len(t, required, 2)
		classes := []string{}
		for _, need := range required {
			classes = append(classes, need.ActionClass)
		}
		require.ElementsMatch(t, []string{"experiment_run", "live_verification"}, classes)
		require.Equal(t, before, env.enq.count())
		exps, err := env.st.ListExperimentsByRun(env.ctx, env.runID)
		require.NoError(t, err)
		require.Empty(t, exps)

		for _, need := range required {
			env.approve(need.ApprovalID)
		}
		body["approvals"] = required
		resp, data = env.postJSON("/api/v1/research/experiments", body)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		accepted := decodeObject(t, data)
		expID, _ := accepted["experiment_id"].(string)
		require.NotEmpty(t, expID)
		require.Equal(t, before+1, env.enq.count())
		expJobs := env.enq.byKind(engine.JobKindResearchExperimentRun)
		require.Len(t, expJobs, 1)
		var expPayload map[string]any
		require.NoError(t, json.Unmarshal(expJobs[0].Payload, &expPayload))
		require.Equal(t, "experiment:"+expID, expPayload["approval_ref"])
		require.Len(t, expPayload["setup_hash"], 64)
		require.NotContains(t, string(expJobs[0].Payload), "baseline")
		require.NotContains(t, string(expJobs[0].Payload), "test")
		require.NotContains(t, string(expJobs[0].Payload), "authorization")
		require.NotContains(t, string(expJobs[0].Payload), "hunter2")
		storedExp, err := research.GetExperiment(env.ctx, env.st, expID)
		require.NoError(t, err)
		require.Equal(t, domain.ExperimentStatusPending, storedExp.Status)
		// Both approvals are consumed on the experiment ref.
		for _, need := range required {
			apr, aerr := env.st.GetApproval(env.ctx, need.ApprovalID)
			require.NoError(t, aerr)
			require.False(t, apr.ConsumedAt.IsZero())
			require.Equal(t, "experiment:"+expID, apr.ConsumedRef)
		}
		// Replay rejected.
		resp, data = env.postJSON("/api/v1/research/experiments", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())
		resp, data = env.get("/api/v1/research/experiments?run_id=" + env.runID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

		// Raw secret-bearing headers/body are rejected before setup/job/event
		// persistence.
		secretEnv := newResearchAPIEnv(t, researchAPIEnvOptions{Environment: domain.EnvironmentLab})
		const exactReqSecret = "EXACT-REQ-SECRET-12345"
		secretEnv.redactor.AddSecret(exactReqSecret)
		secretHyp, err := secretEnv.services.Hypothesis.CreateHypothesis(secretEnv.ctx, research.HypothesisRequest{
			EngagementID: secretEnv.engID, RunID: secretEnv.runID, Title: "secret hypothesis",
		})
		require.NoError(t, err)
		secretBodies := []map[string]any{
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline", "headers": map[string]string{"Authorization": "Bearer sk-secret-header-12345678"}},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "POST", "url": "https://example.com/baseline", "body": base64.StdEncoding.EncodeToString([]byte(`{"password":"hunter2-secret-body"}`))},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline", "headers": map[string]string{"X-Trace": exactReqSecret}},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "POST", "url": "https://example.com/baseline", "body": base64.StdEncoding.EncodeToString([]byte(exactReqSecret))},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline/" + exactReqSecret},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline?trace=" + exactReqSecret},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
			{
				"engagement_id": secretEnv.engID, "run_id": secretEnv.runID, "hypothesis_id": secretHyp.ID,
				"environment": "lab", "non_destructive": true,
				"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline?token=not-a-real-token"},
				"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
				"compare":  map[string]any{"status": true},
			},
		}
		for _, secretBody := range secretBodies {
			resp, data = secretEnv.postJSON("/api/v1/research/experiments", secretBody)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
			require.Equal(t, "bad_request", errorCode(t, data))
			for _, sentinel := range []string{"sk-secret-header-12345678", "hunter2-secret-body", exactReqSecret, "not-a-real-token"} {
				require.NotContains(t, string(data), sentinel)
			}
		}
		require.Empty(t, secretEnv.enq.snapshot())
		exps, err = secretEnv.st.ListExperimentsByRun(secretEnv.ctx, secretEnv.runID)
		require.NoError(t, err)
		require.Empty(t, exps)
		secretEnv.assertNoSentinelsInEvents("sk-secret-header-12345678", "hunter2-secret-body", exactReqSecret)
		var dbSecretCount int
		require.NoError(t, secretEnv.st.DB().QueryRowContext(secretEnv.ctx,
			`SELECT COUNT(*) FROM experiments WHERE setup_json LIKE '%sk-secret-header%' OR setup_json LIKE '%hunter2-secret-body%' OR setup_json LIKE '%EXACT-REQ-SECRET-12345%'`).Scan(&dbSecretCount))
		require.Zero(t, dbSecretCount)
		// A legacy raw setup row with exact secret in header and base64 body is
		// still redacted (including encoded body) by the GET response view.
		encodedExact := base64.StdEncoding.EncodeToString([]byte(exactReqSecret))
		legacySetup := `{"hypothesis_id":"` + secretHyp.ID + `","environment":"lab","baseline":{"method":"GET","url":"https://example.com/baseline","headers":{"X-Trace":"` + exactReqSecret + `"},"body":"` + encodedExact + `"},"test":{"method":"GET","url":"https://example.com/test"},"compare":{"status":true},"non_destructive":true,"destructive":false}`
		require.NoError(t, secretEnv.st.CreateExperiment(secretEnv.ctx, domain.Experiment{
			ID: "exp_legacy_secret", RunID: secretEnv.runID, NodeID: "node-legacy",
			HypothesisID: secretHyp.ID, SetupJSON: legacySetup, ResultJSON: "{}", EvidenceIDsJSON: "[]",
			Status: domain.ExperimentStatusPending, CreatedAt: secretEnv.now, UpdatedAt: secretEnv.now,
		}))
		resp, data = secretEnv.get("/api/v1/research/experiments?run_id=" + secretEnv.runID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.NotContains(t, string(data), exactReqSecret)
		require.NotContains(t, string(data), encodedExact)
		require.Contains(t, string(data), "exp_legacy_secret")

		// Destructive method in lab still forces explicit destructive step-up.
		labEnv := newResearchAPIEnv(t, researchAPIEnvOptions{Environment: domain.EnvironmentLab})
		labHyp, err := labEnv.services.Hypothesis.CreateHypothesis(labEnv.ctx, research.HypothesisRequest{
			EngagementID: labEnv.engID, RunID: labEnv.runID, Title: "destructive lab hypothesis",
		})
		require.NoError(t, err)
		labBody := map[string]any{
			"engagement_id": labEnv.engID, "run_id": labEnv.runID, "node_id": "node-exp-destructive",
			"hypothesis_id": labHyp.ID, "environment": "lab", "non_destructive": false,
			"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline"},
			"test":     map[string]any{"method": "DELETE", "url": "https://example.com/test"},
			"compare":  map[string]any{"status": true, "hash": true},
		}
		resp, data = labEnv.postJSON("/api/v1/research/experiments", labBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		labRequired := researchStepUpRequiredApprovals(t, data)
		require.Len(t, labRequired, 1)
		require.Equal(t, "destructive", labRequired[0].ActionClass)
		require.Empty(t, labEnv.enq.snapshot())
		labEnv.approve(labRequired[0].ApprovalID)
		labBody["approval_id"] = labRequired[0].ApprovalID
		labBody["approval_hash"] = labRequired[0].ApprovalHash
		resp, data = labEnv.postJSON("/api/v1/research/experiments", labBody)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Len(t, labEnv.enq.byKind(engine.JobKindResearchExperimentRun), 1)
	})

	t.Run("replica_approval_flow", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		asset := env.indexedGoSource("replica-src")
		env.runner.setResult(research.SandboxRunResult{ExitCode: 0, Stdout: []byte("built\n"), Duration: time.Second})
		_, err := env.services.Build.Build(env.ctx, research.BuildRequest{
			EngagementID: env.engID, SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.NoError(t, err)
		built, err := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusBuildOK, built.Status)
		body := map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "node_id": "node-replica-api",
			"source_asset_id": asset.ID, "version": "v1", "ttl_minutes": 5,
		}
		before := env.enq.count()
		resp, data := env.postJSON("/api/v1/research/replicas", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, approvalHash := requireResearchStepUp(t, data, "experiment_run")
		require.Equal(t, before, env.enq.count())
		env.approve(approvalID)
		body["approval_id"] = approvalID
		body["approval_hash"] = approvalHash
		resp, data = env.postJSON("/api/v1/research/replicas", body)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		accepted := decodeObject(t, data)
		replicaID, _ := accepted["replica_id"].(string)
		require.NotEmpty(t, replicaID)
		require.Equal(t, before+1, env.enq.count())
		replicaJobs := env.enq.byKind(engine.JobKindResearchReplicaProvision)
		require.Len(t, replicaJobs, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal(replicaJobs[0].Payload, &payload))
		require.Equal(t, "replica:"+replicaID, payload["approval_ref"])
		require.NotContains(t, string(data), "http://")
		require.NotContains(t, string(data), "container")
		resp, data = env.get("/api/v1/research/replicas/" + replicaID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.NotContains(t, string(data), "http://")
		// Replay rejected.
		resp, data = env.postJSON("/api/v1/research/replicas", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())
		// Replica stop enqueues one stop job.
		resp, data = env.postJSON("/api/v1/research/replicas/"+replicaID+"/stop", map[string]any{})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Equal(t, before+2, env.enq.count())
		require.Len(t, env.enq.byKind(engine.JobKindResearchReplicaStop), 1)
	})

	t.Run("oast_approval_and_masking", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		body := map[string]any{"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": 5}
		before := env.enq.count()
		resp, data := env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, approvalHash := requireResearchStepUp(t, data, "c2_listener")
		require.Equal(t, before, env.enq.count())
		sessions, err := env.st.ListOASTSessionsByEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		require.Empty(t, sessions)
		env.approve(approvalID)
		body["approval_id"] = approvalID
		body["approval_hash"] = approvalHash
		resp, data = env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		sessionObj := decodeObject(t, data)
		sessionID, _ := sessionObj["session_id"].(string)
		require.NotEmpty(t, sessionID)
		require.Equal(t, "starting", sessionObj["status"])
		require.NotContains(t, string(data), "token")
		require.NotContains(t, string(data), "oast.example.test")
		require.NotContains(t, string(data), "correlation")
		require.Equal(t, before+1, env.enq.count())
		oastJobs := env.enq.byKind(engine.JobKindResearchOASTStart)
		require.Len(t, oastJobs, 1)
		var payload map[string]any
		require.NoError(t, json.Unmarshal(oastJobs[0].Payload, &payload))
		require.Equal(t, "oast_session:"+sessionID, payload["approval_ref"])
		// Replay rejected.
		resp, data = env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())

		// Seed secret metadata and a redactable interaction artifact; API views
		// and audit events must never expose token/correlation/server secrets.
		const tokenSentinel = "TOKEN-SECRET-XYZ"
		const interactionSecret = "OASTSECRET999"
		require.NoError(t, env.st.UpdateOASTSession(env.ctx, domain.OASTSession{
			ID: sessionID, Status: domain.OASTStatusRunning,
			ServerURL: "http://oast-secret.internal:8080", ClientID: "client-secret-id",
			CorrelationDomain: "https://corr-secret.oast.example.test",
			TokenEncrypted:    []byte(tokenSentinel), UpdatedAt: env.now,
		}))
		artsRaw, err := env.arts.Put(env.ctx, "", "oast:interaction:raw", domain.ArtifactUntrusted, "application/json",
			[]byte(`{"raw_request":"GET /x password=`+interactionSecret+` token=`+tokenSentinel+`","raw_response":"ok"}`))
		require.NoError(t, err)
		_, _, err = env.st.CreateOASTInteractionIfNew(env.ctx, domain.OASTInteraction{
			ID: "interaction-api-1", SessionID: sessionID, CorrelationID: "corr-api-1",
			Protocol: "http", RemoteAddr: "203.0.113.5:9999", RawArtifactID: artsRaw.ID,
			RawSHA256: strings.Repeat("b", 64), CreatedAt: env.now,
		})
		require.NoError(t, err)
		resp, data = env.get("/api/v1/research/oast/sessions?engagement_id=" + env.engID)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		combined := string(data)
		require.NotContains(t, combined, tokenSentinel)
		require.NotContains(t, combined, "corr-secret.oast.example.test")
		require.NotContains(t, combined, "http://oast-secret.internal")
		require.NotContains(t, combined, "client-secret-id")
		resp, data = env.get("/api/v1/research/oast/sessions/" + sessionID + "/interactions")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		combined += string(data)
		require.NotContains(t, combined, tokenSentinel)
		require.NotContains(t, combined, interactionSecret)
		require.NotContains(t, combined, "corr-secret.oast.example.test")
		require.NotContains(t, combined, "http://oast-secret.internal")
		require.NotContains(t, combined, "client-secret-id")
		env.assertNoSentinelsInEvents(tokenSentinel, interactionSecret, "corr-secret.oast.example.test", "http://oast-secret.internal", "client-secret-id")
		// Artifact raw request remains untrusted encrypted-at-rest input; the API
		// response content must be the redacted handling view, not raw secrets.
		var interResp struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(data, &interResp))
		require.Len(t, interResp.Data, 1)
		require.Equal(t, "untrusted", interResp.Data[0]["trust"])

		// Missing built-in provider URL fails at API preflight before approval,
		// session row, or job enqueue.
		badURL := newResearchAPIEnv(t, researchAPIEnvOptions{})
		badURL.services.OAST.Provider = nil
		badURL.services.OAST.Runner = nil
		badURL.services.OAST.Config.ServerBaseURL = ""
		resp, data = badURL.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": badURL.engID, "run_id": badURL.runID, "ttl_minutes": 5,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "tool_unavailable", errorCode(t, data))
		require.Empty(t, badURL.enq.snapshot())
		sessions, err = badURL.st.ListOASTSessionsByEngagement(badURL.ctx, badURL.engID)
		require.NoError(t, err)
		require.Empty(t, sessions)
		approvalsList, err := badURL.st.ListApprovals(badURL.ctx, "", badURL.engID)
		require.NoError(t, err)
		require.Empty(t, approvalsList)
		require.True(t, badURL.hasEventKind("research_tool_unavailable"))
		for _, evPayload := range badURL.eventPayloads() {
			require.NotContains(t, evPayload, "token")
		}
		// Provider nil/Runner nil (API daemon/rtd wiring) is accepted once a valid
		// built-in server URL is configured; the worker owns runner/container work.
		acceptEnv := newResearchAPIEnv(t, researchAPIEnvOptions{})
		acceptEnv.services.OAST.Provider = nil
		acceptEnv.services.OAST.Runner = nil
		acceptEnv.services.OAST.Config.ServerBaseURL = "https://oast.example.com"
		resp, data = acceptEnv.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": acceptEnv.engID, "run_id": acceptEnv.runID, "ttl_minutes": 5,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "step_up_required", decodeObject(t, data)["error"])
		require.Empty(t, acceptEnv.enq.snapshot())
		sessions, err = acceptEnv.st.ListOASTSessionsByEngagement(acceptEnv.ctx, acceptEnv.engID)
		require.NoError(t, err)
		require.Empty(t, sessions)
		acceptedApprovals, err := acceptEnv.st.ListApprovals(acceptEnv.ctx, "", acceptEnv.engID)
		require.NoError(t, err)
		require.Len(t, acceptedApprovals, 1)

		// Provider nil with a non-SandboxServiceRunner configured fails API
		// preflight before approval/session/job.
		badRunner := newResearchAPIEnv(t, researchAPIEnvOptions{})
		badRunner.services.OAST.Provider = nil
		badRunner.services.OAST.Runner = badRunner.runner
		badRunner.services.OAST.Config.ServerBaseURL = "https://oast.example.com"
		resp, data = badRunner.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": badRunner.engID, "run_id": badRunner.runID, "ttl_minutes": 5,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "tool_unavailable", errorCode(t, data))
		require.Empty(t, badRunner.enq.snapshot())
		sessions, err = badRunner.st.ListOASTSessionsByEngagement(badRunner.ctx, badRunner.engID)
		require.NoError(t, err)
		require.Empty(t, sessions)
		badRunnerApprovals, err := badRunner.st.ListApprovals(badRunner.ctx, "", badRunner.engID)
		require.NoError(t, err)
		require.Empty(t, badRunnerApprovals)
		require.True(t, badRunner.hasEventKind("research_tool_unavailable"))
	})

	t.Run("verify_and_cve_candidate_approval_flow", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		finding, err := env.verifySvc.CreateFinding(env.ctx, domain.Finding{
			EngagementID: env.engID, RunID: env.runID, NodeID: "node-finding-api",
			Title: "Research finding", Severity: domain.SeverityHigh,
			Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact",
			Remediation: "fix", VerificationPolicy: domain.VerificationPolicyResearchRepro,
		})
		require.NoError(t, err)
		before := env.enq.count()
		verifyBody := map[string]any{"mode": "live_target", "require_minimized": true}
		resp, data := env.postJSON("/api/v1/research/findings/"+finding.ID+"/verify", verifyBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, approvalHash := requireResearchStepUp(t, data, "live_verification")
		require.Equal(t, before, env.enq.count())
		env.approve(approvalID)
		verifyBody["approval_id"] = approvalID
		verifyBody["approval_hash"] = approvalHash
		resp, data = env.postJSON("/api/v1/research/findings/"+finding.ID+"/verify", verifyBody)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Equal(t, before+1, env.enq.count())
		verifyJobs := env.enq.byKind(engine.JobKindResearchVerify)
		require.Len(t, verifyJobs, 1)
		var verifyPayload map[string]any
		require.NoError(t, json.Unmarshal(verifyJobs[0].Payload, &verifyPayload))
		ref, _ := verifyPayload["approval_ref"].(string)
		require.True(t, strings.HasPrefix(ref, "research_verify:"+finding.ID+":live_target:"), ref)
		// Replay rejected.
		resp, data = env.postJSON("/api/v1/research/findings/"+finding.ID+"/verify", verifyBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())

		resp, data = env.get("/api/v1/research/findings/" + finding.ID + "/cve-candidate")
		require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
		resp, data = env.postJSON("/api/v1/research/findings/"+finding.ID+"/cve-candidate", map[string]any{})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Len(t, env.enq.byKind(engine.JobKindResearchCVECandidate), 1)
	})

	t.Run("fuzz_run_scope_autoallow_stop_and_unexpected_approval", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{
			Environment: domain.EnvironmentLab,
			RulesJSON:   `[{"id":"auto-fuzz","action_class":"fuzz_run","decision":"auto_allow"}]`,
		})
		asset := env.indexedGoSource("fuzz-scope-src")
		resp, data := env.postJSON("/api/v1/fuzz-harnesses", map[string]any{
			"engagement_id": env.engID, "source_asset_id": asset.ID, "entrypoint": "Parse", "engine": "go_fuzz",
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		harnessID, _ := decodeObject(t, data)["artifact_id"].(string)
		require.NotEmpty(t, harnessID)
		body := map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "node_id": "node-fuzz-scope",
			"target_source_id": asset.ID, "harness_artifact_id": harnessID, "engine": "go_fuzz",
			"budget": map[string]any{
				"fuzz_time_seconds": 10, "cpus": 1, "memory_bytes": 64 << 20,
				"max_crashes": 2, "max_input_bytes": 1024,
			},
		}
		before := env.enq.count()
		// Auto-allow rejects unexpected client approval credentials instead of
		// enqueueing a job that fails later.
		unexpected := map[string]any{}
		for k, v := range body {
			unexpected[k] = v
		}
		unexpected["approval_id"] = "approval-unexpected"
		unexpected["approval_hash"] = strings.Repeat("a", 64)
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", unexpected)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_invalid", errorCode(t, data))
		require.Equal(t, before, env.enq.count())
		campaigns, err := env.st.ListFuzzCampaignsByEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		require.Empty(t, campaigns)

		// Foreign and missing run scope are rejected before campaign/event/job.
		env.createForeignRun("eng-foreign-fuzz", "run-foreign-fuzz")
		for _, badRun := range []string{"run-foreign-fuzz", "run-missing-fuzz"} {
			foreign := map[string]any{}
			for k, v := range body {
				foreign[k] = v
			}
			foreign["run_id"] = badRun
			resp, data = env.postJSON("/api/v1/fuzz-campaigns", foreign)
			require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
			require.Equal(t, "scope_denied", errorCode(t, data))
			require.Equal(t, before, env.enq.count())
		}
		campaigns, err = env.st.ListFuzzCampaignsByEngagement(env.ctx, env.engID)
		require.NoError(t, err)
		require.Empty(t, campaigns)
		for _, ev := range env.eventPayloads() {
			require.NotContains(t, ev, "run-foreign-fuzz")
		}

		// Auto-allow valid campaign queues and stop transitions cleanly.
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", body)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		accepted := decodeObject(t, data)
		campaignID, _ := accepted["campaign_id"].(string)
		require.NotEmpty(t, campaignID)
		require.Equal(t, before+1, env.enq.count())
		resp, data = env.postJSON("/api/v1/fuzz-campaigns/"+campaignID+"/stop", map[string]any{})
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		stopped := decodeObject(t, data)
		require.Equal(t, "stopped", stopped["status"])
		require.True(t, env.hasEventKind("fuzz_stopped"))
	})

	t.Run("crash_run_scope_and_run_scoped_caps", func(t *testing.T) {
		// Foreign/missing draft run IDs are rejected without finding/event.
		env := newResearchAPIEnv(t, researchAPIEnvOptions{})
		env.seedCampaignAndCrash("camp-scope", "crash-scope", env.runID)
		env.createForeignRun("eng-foreign-crash-api", "run-foreign-crash-api")
		for _, badRun := range []string{"run-foreign-crash-api", "run-missing-crash-api"} {
			resp, data := env.postJSON("/api/v1/fuzz-crashes/crash-scope/convert", map[string]any{
				"title": "bad run", "severity": "high", "confidence": 0.5, "run_id": badRun,
			})
			require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
			require.Equal(t, "scope_denied", errorCode(t, data))
		}
		var findingsCount int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM findings`).Scan(&findingsCount))
		require.Zero(t, findingsCount)
		var candidateEventCount int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM events WHERE kind='finding_candidate' AND actor_id=?`, env.engID).Scan(&candidateEventCount))
		require.Zero(t, candidateEventCount)
		// Same-engagement run passes.
		resp, data := env.postJSON("/api/v1/fuzz-crashes/crash-scope/convert", map[string]any{
			"title": "good run", "severity": "high", "confidence": 0.5, "run_id": env.runID,
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		// Campaign without a resolvable run scope is rejected before minimize.
		missingEnv := newResearchAPIEnv(t, researchAPIEnvOptions{})
		missingEnv.seedCampaignAndCrash("camp-no-run", "crash-no-run", "")
		beforeMissing := missingEnv.enq.count()
		resp, data = missingEnv.postJSON("/api/v1/fuzz-crashes/crash-no-run/minimize", map[string]any{})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "scope_denied", errorCode(t, data))
		require.Equal(t, beforeMissing, missingEnv.enq.count())
		resp, data = missingEnv.postJSON("/api/v1/fuzz-crashes/crash-no-run/convert", map[string]any{
			"title": "no run", "severity": "high", "confidence": 0.5,
		})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "scope_denied", errorCode(t, data))

		metrics := []string{
			domain.CapMetricActions, domain.CapMetricHosts, domain.CapMetricAccounts,
			domain.CapMetricSessions, domain.CapMetricVMs, domain.CapMetricCloudResource,
			domain.CapMetricTimeBox, domain.CapMetricTokens,
		}
		for _, metric := range metrics {
			capsMap := map[string]any{
				"max_actions": 100, "max_hosts": 100, "max_accounts": 100,
				"max_sessions": 100, "max_vms": 100, "max_cloud_resources": 100,
				"time_box_minutes": 100, "max_tokens": 100,
			}
			switch metric {
			case domain.CapMetricActions:
				capsMap["max_actions"] = 1
			case domain.CapMetricHosts:
				capsMap["max_hosts"] = 1
			case domain.CapMetricAccounts:
				capsMap["max_accounts"] = 1
			case domain.CapMetricSessions:
				capsMap["max_sessions"] = 1
			case domain.CapMetricVMs:
				capsMap["max_vms"] = 1
			case domain.CapMetricCloudResource:
				capsMap["max_cloud_resources"] = 1
			case domain.CapMetricTimeBox:
				capsMap["time_box_minutes"] = 1
			case domain.CapMetricTokens:
				capsMap["max_tokens"] = 1
			}
			capsRaw, err := json.Marshal(capsMap)
			require.NoError(t, err)
			for _, op := range []string{"minimize", "convert"} {
				capEnv := newResearchAPIEnv(t, researchAPIEnvOptions{CapsJSON: string(capsRaw)})
				campaign, _ := capEnv.seedCampaignAndCrash("camp-cap-"+metric+"-"+op, "crash-cap-"+metric+"-"+op, capEnv.runID)
				if metric == domain.CapMetricTokens {
					_, err = capEnv.st.InsertUsage(capEnv.ctx, domain.UsageRecord{
						RunID: capEnv.runID, ProviderProfileID: "p", Protocol: domain.ProtocolOpenAIChat,
						Model: "m", TotalTokens: 1, CreatedAt: capEnv.now,
					})
					require.NoError(t, err)
				} else {
					_, err = capEnv.st.IncrementCapCounter(capEnv.ctx, capEnv.engID, capEnv.runID, metric, 1, 0, capEnv.now)
					require.NoError(t, err)
				}
				beforeCapJobs := capEnv.enq.count()
				var resp *http.Response
				var data []byte
				if op == "minimize" {
					resp, data = capEnv.postJSON("/api/v1/fuzz-crashes/crash-cap-"+metric+"-"+op+"/minimize", map[string]any{})
				} else {
					resp, data = capEnv.postJSON("/api/v1/fuzz-crashes/crash-cap-"+metric+"-"+op+"/convert", map[string]any{
						"title": "cap convert", "severity": "high", "confidence": 0.5,
					})
				}
				require.Equal(t, http.StatusConflict, resp.StatusCode, string(data), metric+"/"+op)
				capObj := decodeObject(t, data)
				require.Equal(t, "cap_reached", capObj["error"], metric+"/"+op)
				require.Equal(t, beforeCapJobs, capEnv.enq.count(), metric+"/"+op)
				run, rerr := capEnv.st.GetRun(capEnv.ctx, capEnv.runID)
				require.NoError(t, rerr)
				require.Equal(t, domain.RunPaused, run.Status, metric+"/"+op)
				blocked, berr := capEnv.st.GetFuzzCampaign(capEnv.ctx, "camp-cap-"+metric+"-"+op)
				require.NoError(t, berr)
				require.Equal(t, domain.FuzzCampaignStatusFailed, blocked.Status, metric+"/"+op)
				require.Equal(t, "cap_reached", blocked.Error, metric+"/"+op)
				require.True(t, capEnv.hasEventKind("cap_reached"), metric+"/"+op)
				require.True(t, capEnv.hasEventKind("fuzz_campaign_blocked"), metric+"/"+op)
				require.False(t, capEnv.hasEventKind("finding_candidate"), metric+"/"+op)
				require.Empty(t, capEnv.enq.snapshot(), metric+"/"+op)
				require.NotNil(t, campaign)
			}
		}
	})

	t.Run("caps_exhausted_no_side_effect", func(t *testing.T) {
		env := newResearchAPIEnv(t, researchAPIEnvOptions{
			CapsJSON: `{"max_actions":1,"max_hosts":1,"max_accounts":1,"max_sessions":1,"max_vms":1,"max_cloud_resources":1,"time_box_minutes":1,"max_tokens":1}`,
		})
		asset := env.indexedGoSource("caps-src")
		_, err := env.st.IncrementCapCounter(env.ctx, env.engID, "", domain.CapMetricActions, 1, 0, env.now)
		require.NoError(t, err)
		before := env.enq.count()
		resp, data := env.postJSON("/api/v1/sources/"+asset.ID+"/index", map[string]any{})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		obj := decodeObject(t, data)
		require.Equal(t, "cap_reached", obj["error"])
		require.Equal(t, "actions", obj["metric"])
		require.Equal(t, before, env.enq.count())
		require.True(t, env.hasEventKind("cap_reached"))
		resp, data = env.postJSON("/api/v1/sources/"+asset.ID+"/build", map[string]any{"profile": "go_build"})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "cap_reached", decodeObject(t, data)["error"])
		require.Equal(t, before, env.enq.count())
		var approvalCount int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM approvals`).Scan(&approvalCount))
		require.Zero(t, approvalCount, "cap block must happen before creating an approval")
		reloaded, err := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusIndexed, reloaded.Status)
	})
}

func (e *apiResearchEnv) hasEventKind(kind string) bool {
	return e.hasEventKindCount(kind) > 0
}

func (e *apiResearchEnv) hasEventKindCount(kind string) int {
	var count int
	_ = e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM events WHERE kind=?`, kind).Scan(&count)
	return count
}
