package engine

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"pwnix/internal/curator"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type researchEngineRunner struct {
	mu            sync.Mutex
	probes        []string
	probeErr      error
	reqs          []research.SandboxRunRequest
	serviceStarts []research.SandboxServiceRequest
	serviceStops  []research.SandboxServiceRef
	result        research.SandboxRunResult
	runErr        error
	runFn         func(context.Context, research.SandboxRunRequest) (research.SandboxRunResult, error)
}

func (r *researchEngineRunner) StartService(_ context.Context, req research.SandboxServiceRequest) (research.SandboxServiceRef, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.serviceStarts = append(r.serviceStarts, req)
	return research.SandboxServiceRef{
		ContainerID: "cid-" + req.SessionID, ContainerName: "pwnix-oast-" + req.SessionID,
		NetworkName: req.NetworkName, SessionID: req.SessionID,
	}, nil
}

func (r *researchEngineRunner) StopService(_ context.Context, ref research.SandboxServiceRef) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.serviceStops = append(r.serviceStops, ref)
	return nil
}

func (r *researchEngineRunner) serviceStopRequests() []research.SandboxServiceRef {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]research.SandboxServiceRef(nil), r.serviceStops...)
}

func (r *researchEngineRunner) Run(ctx context.Context, req research.SandboxRunRequest) (research.SandboxRunResult, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	fn := r.runFn
	result := r.result
	runErr := r.runErr
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return result, runErr
}

func (r *researchEngineRunner) ProbeImage(_ context.Context, image string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probes = append(r.probes, image)
	return r.probeErr
}

func (r *researchEngineRunner) requests() []research.SandboxRunRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]research.SandboxRunRequest(nil), r.reqs...)
}

func (r *researchEngineRunner) setResult(res research.SandboxRunResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.result = res
	r.runErr = nil
}

type researchEngineDifferentialClient struct {
	mu   sync.Mutex
	reqs []research.HTTPRequest
}

func (c *researchEngineDifferentialClient) Do(_ context.Context, req research.HTTPRequest) (research.HTTPResponse, error) {
	c.mu.Lock()
	c.reqs = append(c.reqs, req)
	c.mu.Unlock()
	if strings.HasSuffix(req.URL, "/test") {
		return research.HTTPResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: []byte("baseline-v1-test")}, nil
	}
	return research.HTTPResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: []byte("baseline-v1")}, nil
}

func (c *researchEngineDifferentialClient) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.reqs)
}

func (c *researchEngineDifferentialClient) recorded() []research.HTTPRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]research.HTTPRequest(nil), c.reqs...)
}

type researchEngineCloner struct {
	calls int
	res   research.CloneResult
	err   error
}

func (c *researchEngineCloner) Clone(_ context.Context, _ research.CloneRequest) (research.CloneResult, error) {
	c.calls++
	return c.res, c.err
}

type researchEngineOASTProvider struct {
	mu           sync.Mutex
	starts       int
	stops        int
	interactions []research.Interaction
	pollErr      error
}

func (p *researchEngineOASTProvider) Start(_ context.Context, _ research.StartRequest) (research.Endpoint, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts++
	return research.Endpoint{
		SessionID:         "oast-provider-session",
		CorrelationDomain: "https://abc123.oast.example.test",
		URL:               "http://oast-listener.internal:8080",
	}, nil
}

func (p *researchEngineOASTProvider) Poll(_ context.Context, _ string) ([]research.Interaction, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pollErr != nil {
		return nil, p.pollErr
	}
	return append([]research.Interaction(nil), p.interactions...), nil
}

func (p *researchEngineOASTProvider) Stop(_ context.Context, _ string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stops++
	return nil
}

func (p *researchEngineOASTProvider) snapshot() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts, p.stops
}

func (p *researchEngineOASTProvider) setInteractions(items ...research.Interaction) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.interactions = append([]research.Interaction(nil), items...)
}

type researchEngineEnv struct {
	t            *testing.T
	ctx          context.Context
	h            *harness
	st           *store.Store
	arts         *artifacts.Store
	redactor     *vault.Redactor
	services     *research.Services
	runner       *researchEngineRunner
	diffClient   *researchEngineDifferentialClient
	oastProvider *researchEngineOASTProvider
	approvalSvc  *approval.Service
	approvals    *research.ResearchApprovals
	caps         *research.Caps
	uploadDir    string
	artifactDir  string
	sealer       *secrets.Sealer
	imageEnv     map[string]string
	packDir      string
}

func newResearchEngineEnv(t *testing.T, environment domain.Environment, capsJSON, rulesJSON string) *researchEngineEnv {
	t.Helper()
	ctx := context.Background()
	h := newHarness(t)
	h.seedEngagement()
	eng, err := h.st.GetEngagement(ctx, testEngagementID)
	require.NoError(t, err)
	eng.Profile = domain.EngagementProfileResearch
	eng.Environment = environment
	eng.TestType = domain.TestWhitebox
	require.NoError(t, h.st.UpdateEngagement(ctx, *eng))
	if strings.TrimSpace(capsJSON) == "" {
		capsJSON = `{"max_actions":50,"max_hosts":50,"max_accounts":50,"max_sessions":50,"max_vms":50,"max_cloud_resources":50}`
	}
	require.NoError(t, h.st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID:      testEngagementID,
		ApprovalMode:      domain.ApprovalModeRiskBased,
		CapsJSON:          capsJSON,
		CampaignRulesJSON: rulesJSON,
		UpdatedAt:         *h.now,
	}))
	h.seedScopeAndRates()

	root := t.TempDir()
	artifactDir := filepath.Join(root, "artifacts")
	uploadDir := filepath.Join(root, "uploads")
	packDir := filepath.Join(root, "packs")
	require.NoError(t, os.MkdirAll(uploadDir, 0o700))
	require.NoError(t, os.MkdirAll(packDir, 0o700))
	clock := func() time.Time { return *h.now }
	arts := &artifacts.Store{Records: h.st, Dir: artifactDir, Now: clock}
	redactor := vault.NewRedactor()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	approvalSvc := &approval.Service{Store: h.st, Now: clock}
	approvals := &research.ResearchApprovals{Store: h.st, Service: approvalSvc, Now: clock}
	caps := &research.Caps{Tracker: &policy.CapTracker{Store: h.st, Now: clock}, Store: h.st, Now: clock}
	runner := &researchEngineRunner{result: research.SandboxRunResult{ExitCode: 0, Stdout: []byte("ok\n"), Duration: time.Second}}
	avail := &research.ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: time.Minute}
	getenv, imageEnv := researchEngineImageEnv()
	allowlist, err := research.ParseRepoAllowlist([]string{"github.com/acme"})
	require.NoError(t, err)

	ingest := &research.IngestService{
		Store: h.st, Artifacts: arts, Redactor: redactor, Allowlist: allowlist,
		Limits: research.DefaultLimits(), UploadTmpDir: uploadDir, Now: clock,
	}
	query := &research.QueryService{Store: h.st, Artifacts: arts, Redactor: redactor, Now: clock}
	index := &research.IndexService{Store: h.st, Artifacts: arts, Now: clock}
	build := &research.BuildService{
		Store: h.st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: research.ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: time.Minute},
		Caps:         caps, Enabled: true, Profiles: research.DefaultBuildProfiles(),
		NetworkMode: "none", Now: clock, Getenv: getenv,
	}
	builtin := &research.BuiltinAnalyzer{Store: h.st, Artifacts: arts, Redactor: redactor, Now: clock}
	static := &research.StaticService{
		Store: h.st, Artifacts: arts, Redactor: redactor, Source: query, Builtin: builtin,
		Analyzers: map[string]research.Analyzer{}, Availability: avail, Caps: caps, Now: clock,
	}
	patches := &research.PatchService{Store: h.st, Artifacts: arts, Redactor: redactor, Now: clock}
	patchPack := &research.PatchPackService{Patches: patches, Now: clock}
	variant := &research.VariantService{Store: h.st, Source: query, Patches: patches, Caps: caps, Now: clock}
	harnessGen := &research.HarnessGenerator{Store: h.st, Artifacts: arts, Source: query, Redactor: redactor, Now: clock}
	crashSvc := &research.CrashService{
		Store: h.st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: avail, Caps: caps, Now: clock, Getenv: getenv,
	}
	fuzz := &research.FuzzService{
		Store: h.st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: avail, Harness: harnessGen, CrashIngest: crashSvc,
		Approvals: approvals, Caps: caps, Enabled: true, Now: clock,
		Getenv: getenv, NetworkMode: "none",
		MaxBudgetSeconds: 60, MaxCrashesLimit: 10, MaxFuzzInputBytes: 1 << 20,
		Heartbeat: 5 * time.Millisecond,
	}
	hypothesis := &research.HypothesisService{
		Store: h.st, Caps: caps, Approvals: approvals, Redactor: redactor, Now: clock, MaxIterations: 10,
	}
	diffClient := &researchEngineDifferentialClient{}
	differential := &research.DifferentialService{
		Store: h.st, Artifacts: arts, Redactor: redactor, Client: diffClient,
		Approvals: approvals, Caps: caps, Now: clock,
	}
	replica := &research.ReplicaService{
		Store: h.st, Source: query, Build: build, Artifacts: arts, Redactor: redactor,
		Approvals: approvals, Caps: caps, Now: clock, Getenv: getenv,
		Profiles: research.DefaultReplicaProfiles(),
	}
	oastProvider := &researchEngineOASTProvider{}
	oastImage := "interactsh@sha256:" + strings.Repeat("b", 64)
	oast := &research.OASTAdapter{
		Store: h.st, Artifacts: arts, Redactor: redactor, Runner: runner,
		Availability: avail, Sealer: sealer, Approvals: approvals, Caps: caps, Now: clock,
		Provider: oastProvider,
		Config: research.OASTConfig{
			Enabled: true, ImageRef: oastImage, Domain: "oast.example.test",
			CallbackMode: research.DefaultOASTCallbackMode,
			PollInterval: time.Second, DefaultTTL: 5 * time.Minute, MaxTTL: research.MaxOASTTTL,
		},
	}
	verifier := &research.ResearchVerifier{
		Store: h.st, Verify: &verify.Service{Store: h.st, Now: clock}, Artifacts: arts,
		Redactor: redactor, KB: &research.StoreKBLookup{Store: h.st},
		Approvals: approvals, Caps: caps, Now: clock,
	}
	services := &research.Services{
		Store: h.st, Artifacts: arts, Redactor: redactor, Approvals: approvals, Caps: caps,
		Availability: avail, Ingest: ingest, Index: index, Query: query, Build: build,
		Static: static, Patches: patches, PatchPack: patchPack, Variant: variant,
		Harness: harnessGen, Fuzz: fuzz, Crash: crashSvc, Hypothesis: hypothesis,
		Differential: differential, Replica: replica, OAST: oast, Verify: verifier,
		UploadTmpDir: uploadDir,
	}
	h.eng.Research = services
	h.eng.ApprovalWorkflow = approvals
	h.eng.PatchCurator = &curator.PatchCurator{Store: h.st, Importer: patchPack, PackDirs: []string{packDir}, Now: clock}
	h.eng.Redactor = redactor
	require.NoError(t, h.eng.RegisterResearchExperimentKinds())

	return &researchEngineEnv{
		t: t, ctx: ctx, h: h, st: h.st, arts: arts, redactor: redactor,
		services: services, runner: runner, diffClient: diffClient,
		oastProvider: oastProvider, approvalSvc: approvalSvc, approvals: approvals,
		caps: caps, uploadDir: uploadDir, artifactDir: artifactDir, sealer: sealer,
		imageEnv: imageEnv, packDir: packDir,
	}
}

func researchEngineImageEnv() (func(string) string, map[string]string) {
	images := map[string]string{
		"PWNIX_BUILD_IMAGE_GO":   "build-go@sha256:" + strings.Repeat("a", 64),
		"PWNIX_BUILD_IMAGE_C":    "build-c@sha256:" + strings.Repeat("c", 64),
		"PWNIX_BUILD_IMAGE_PY":   "build-py@sha256:" + strings.Repeat("d", 64),
		"PWNIX_REPLICA_IMAGE_C":  "replica-c@sha256:" + strings.Repeat("c", 64),
		"PWNIX_REPLICA_IMAGE_GO": "replica-go@sha256:" + strings.Repeat("a", 64),
		"PWNIX_REPLICA_IMAGE_PY": "replica-py@sha256:" + strings.Repeat("d", 64),
		"PWNIX_FUZZ_IMAGE_GO":    "fuzz-go@sha256:" + strings.Repeat("f", 64),
		"PWNIX_FUZZ_IMAGE_C":     "fuzz-c@sha256:" + strings.Repeat("1", 64),
		"PWNIX_FUZZ_IMAGE_PY":    "fuzz-py@sha256:" + strings.Repeat("2", 64),
		"PWNIX_FUZZ_IMAGE_JS":    "fuzz-js@sha256:" + strings.Repeat("3", 64),
		"PWNIX_FUZZ_IMAGE_JAVA":  "fuzz-java@sha256:" + strings.Repeat("4", 64),
	}
	return func(key string) string { return images[key] }, images
}

func researchEngineZip(t *testing.T, files map[string]string) []byte {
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

func (e *researchEngineEnv) ingestAndIndex(slug string, files map[string]string) *domain.SourceAsset {
	e.t.Helper()
	archive := researchEngineZip(e.t, files)
	path := filepath.Join(e.uploadDir, slug+".zip")
	require.NoError(e.t, os.WriteFile(path, archive, 0o600))
	asset, err := e.services.Ingest.IngestArchive(e.ctx, research.IngestArchiveRequest{
		EngagementID: testEngagementID, ArchivePath: path, ArchiveName: slug + ".zip",
		License: "MIT", AuthorizationNote: "authorized for test",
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

func (e *researchEngineEnv) runJob(kind string, payload any) (string, error) {
	e.t.Helper()
	raw, err := json.Marshal(payload)
	require.NoError(e.t, err)
	jobID, err := e.h.eng.EnqueueResearchJob(e.ctx, kind, raw)
	require.NoError(e.t, err)
	job, err := e.h.q.Claim(e.ctx, "test-worker", 30*time.Second)
	require.NoError(e.t, err)
	require.NotNil(e.t, job)
	require.Equal(e.t, jobID, job.ID)
	runErr := e.h.eng.HandleJob(e.ctx, *job)
	if runErr != nil {
		_ = e.h.q.Fail(e.ctx, job.ID, "test-worker", "handled")
	} else {
		require.NoError(e.t, e.h.q.Complete(e.ctx, job.ID, "test-worker"))
	}
	return jobID, runErr
}

func (e *researchEngineEnv) eventPayloads(kind string) []map[string]any {
	e.t.Helper()
	rows, err := e.st.DB().QueryContext(e.ctx, `SELECT payload_json FROM events WHERE kind=? ORDER BY seq`, kind)
	require.NoError(e.t, err)
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var raw string
		require.NoError(e.t, rows.Scan(&raw))
		var m map[string]any
		require.NoError(e.t, json.Unmarshal([]byte(raw), &m))
		out = append(out, m)
	}
	require.NoError(e.t, rows.Err())
	return out
}

type researchEngineAtomicFake struct {
	mu    sync.Mutex
	calls int
}

func (f *researchEngineAtomicFake) ExecuteExperiment(_ context.Context, _ *domain.Run, _ *domain.Node, _ string) error {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return nil
}

func (f *researchEngineAtomicFake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestResearchJobKindsAndNodeRegistryCoexistence(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	expectedKinds := []string{
		JobKindResearchSourceIngest, JobKindResearchSourceIndex, JobKindResearchSourceBuild,
		JobKindResearchStaticScan, JobKindFuzzCampaign, JobKindResearchExperimentRun,
		JobKindResearchReplicaProvision, JobKindResearchReplicaStop,
		JobKindResearchOASTStart, JobKindResearchOASTPoll, JobKindResearchOASTStop,
		JobKindResearchVerify, JobKindResearchCrashMinimize,
		JobKindResearchCVECandidate, JobKindResearchPatchRefresh,
	}
	require.ElementsMatch(t, expectedKinds, ResearchJobKinds())
	for _, kind := range expectedKinds {
		require.True(t, IsResearchJobKind(kind), kind)
		_, err := h.eng.EnqueueResearchJob(h.ctx, kind, []byte(`{"unexpected_field":true}`))
		require.Error(t, err, "unknown field must be rejected for %s", kind)
	}
	require.False(t, IsResearchJobKind("research_unknown"))
	_, err := h.eng.EnqueueResearchJob(h.ctx, "research_unknown", []byte(`{}`))
	require.Error(t, err)
	// None of the rejected payloads may enqueue a job.
	job, err := h.q.Claim(h.ctx, "test-worker", time.Second)
	require.NoError(t, err)
	require.Nil(t, job)

	// Payload validation rejects missing required fields and trailing JSON for
	// every research kind, while accepting one minimal valid payload.
	validPayloads := map[string]string{
		JobKindResearchSourceIngest:     `{"engagement_id":"eng-1","source_asset_id":"asset-ingest-1","repo_url":"https://github.com/acme/repo","license":"MIT"}`,
		JobKindResearchSourceIndex:      `{"engagement_id":"eng-1","source_asset_id":"asset-1"}`,
		JobKindResearchSourceBuild:      `{"engagement_id":"eng-1","source_asset_id":"asset-1","profile":"go_build"}`,
		JobKindResearchStaticScan:       `{"engagement_id":"eng-1","source_asset_id":"asset-1","analyzer":"builtin"}`,
		JobKindFuzzCampaign:             `{"campaign_id":"camp-1"}`,
		JobKindResearchExperimentRun:    `{"engagement_id":"eng-1","run_id":"run-1","experiment_id":"exp-1"}`,
		JobKindResearchReplicaProvision: `{"engagement_id":"eng-1","run_id":"run-1","replica_id":"repl-1","source_asset_id":"asset-1"}`,
		JobKindResearchReplicaStop:      `{"session_id":"repl-1"}`,
		JobKindResearchOASTStart:        `{"session_id":"oast-1","engagement_id":"eng-1"}`,
		JobKindResearchOASTPoll:         `{"session_id":"oast-1"}`,
		JobKindResearchOASTStop:         `{"session_id":"oast-1"}`,
		JobKindResearchVerify:           `{"finding_id":"finding-1"}`,
		JobKindResearchCrashMinimize:    `{"crash_id":"crash-1"}`,
		JobKindResearchCVECandidate:     `{"finding_id":"finding-1"}`,
		JobKindResearchPatchRefresh:     `{}`,
	}
	for _, kind := range expectedKinds {
		raw := validPayloads[kind]
		_, err := h.eng.EnqueueResearchJob(h.ctx, kind, []byte(raw+` trailing`))
		require.Error(t, err, "trailing JSON must be rejected for %s", kind)
		require.NotEmpty(t, validPayloads[kind])
	}
	// Every minimal valid payload round-trips through enqueue validation.
	for _, kind := range expectedKinds {
		jobID, err := h.eng.EnqueueResearchJob(h.ctx, kind, []byte(validPayloads[kind]))
		require.NoError(t, err, "valid payload must enqueue for %s", kind)
		require.NotEmpty(t, jobID, kind)
	}
	accepted := 0
	for {
		claimed, claimErr := h.q.Claim(h.ctx, "test-worker", time.Second)
		require.NoError(t, claimErr)
		if claimed == nil {
			break
		}
		accepted++
	}
	require.Equal(t, len(expectedKinds), accepted, "every accepted research job kind must be claimable")

	// Shared experiment registry preserves an existing atomic/fake kind and
	// additively registers all U5 kinds.
	dispatcher := NewExperimentNodeDispatcher()
	atomic := &researchEngineAtomicFake{}
	require.NoError(t, dispatcher.Register("atomic", atomic))
	h.eng.ExperimentKinds = dispatcher
	h.eng.Research = &research.Services{}
	require.NoError(t, h.eng.RegisterResearchExperimentKinds())
	require.NoError(t, h.eng.RegisterResearchExperimentKinds())
	for _, kind := range []string{"atomic", ResearchExperimentKindDifferential, ResearchExperimentKindOAST, ResearchExperimentKindReplica, ResearchExperimentKindGeneric} {
		require.True(t, dispatcher.Has(kind), "kind %s must be registered", kind)
	}
	run := &domain.Run{ID: "run-reg", EngagementID: testEngagementID}
	node := &domain.Node{ID: "node-reg", RunID: "run-reg", Type: domain.NodeExperiment, InputJSON: `{"kind":"atomic"}`}
	require.NoError(t, dispatcher.Dispatch(h.ctx, "atomic", run, node, `{"kind":"atomic"}`))
	require.Equal(t, 1, atomic.count(), "atomic handler must not be clobbered")
	require.NoError(t, dispatcher.Dispatch(h.ctx, ResearchExperimentKindGeneric, run, node, `{"kind":"generic"}`))
	require.Error(t, dispatcher.Dispatch(h.ctx, "unknown", run, node, `{"kind":"unknown"}`))
}

func TestResearchJobWiringBuildFuzzOastAndReconcile(t *testing.T) {
	t.Run("source_build_ok_failed_and_unavailable", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		asset := env.ingestAndIndex("build-ok", map[string]string{"src/main.go": "package fixture\nfunc Parse() int { return 1 }\n"})
		env.runner.setResult(research.SandboxRunResult{ExitCode: 0, Stdout: []byte("build ok\n"), Duration: time.Second})
		_, err := env.runJob(JobKindResearchSourceBuild, ResearchSourceBuildPayload{
			EngagementID: testEngagementID, SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.NoError(t, err)
		reloaded, err := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusBuildOK, reloaded.Status)
		require.Contains(t, reloaded.MetadataJSON, "artifact")
		require.NotEmpty(t, env.runner.requests())
		buildEvents := env.eventPayloads("research_source_build")
		require.Len(t, buildEvents, 1)
		require.Equal(t, "build_ok", buildEvents[0]["status"])
		logArtifactID, _ := buildEvents[0]["log_artifact_id"].(string)
		require.NotEmpty(t, logArtifactID)
		_, rec, err := env.arts.Read(env.ctx, logArtifactID, research.MaxBuildLogBytes+1)
		require.NoError(t, err)
		require.NotNil(t, rec)

		failedAsset := env.ingestAndIndex("build-fail", map[string]string{"src/main.go": "package fixture\nfunc Parse() int { return 2 }\n"})
		env.runner.setResult(research.SandboxRunResult{ExitCode: 2, Stderr: []byte("compile error\n"), Duration: time.Second})
		_, err = env.runJob(JobKindResearchSourceBuild, ResearchSourceBuildPayload{
			EngagementID: testEngagementID, SourceAssetID: failedAsset.ID, Profile: "go_build",
		})
		require.NoError(t, err)
		reloadedFailed, err := env.st.GetSourceAsset(env.ctx, failedAsset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusBuildFailed, reloadedFailed.Status)
		events := env.eventPayloads("research_source_build")
		require.Len(t, events, 2)
		require.Equal(t, "build_failed", events[1]["status"])

		// Disabled builder emits an honest research_tool_unavailable event and
		// never fakes build_ok.
		disabledAsset := env.ingestAndIndex("build-disabled", map[string]string{"src/main.go": "package fixture\nfunc Parse() int { return 3 }\n"})
		env.services.Build.Enabled = false
		_, err = env.runJob(JobKindResearchSourceBuild, ResearchSourceBuildPayload{
			EngagementID: testEngagementID, SourceAssetID: disabledAsset.ID, Profile: "go_build",
		})
		require.Error(t, err)
		require.ErrorIs(t, err, research.ErrBuildDisabled)
		reloadedDisabled, gerr := env.st.GetSourceAsset(env.ctx, disabledAsset.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SourceStatusBuildFailed, reloadedDisabled.Status)
		unavailable := env.eventPayloads("research_tool_unavailable")
		require.NotEmpty(t, unavailable)
		require.Equal(t, "source_build", unavailable[len(unavailable)-1]["tool"])
		require.Equal(t, "build_disabled", unavailable[len(unavailable)-1]["reason"])
	})

	t.Run("fuzz_campaign_job_persists_crashes", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		asset := env.ingestAndIndex("fuzz-go", map[string]string{"parser.go": "package fixture\nfunc Parse(data []byte) int { return len(data) }\n"})
		draft, err := env.services.Harness.Generate(env.ctx, research.HarnessRequest{
			EngagementID: testEngagementID, SourceAssetID: asset.ID, Entrypoint: "Parse", Engine: "go_fuzz",
		})
		require.NoError(t, err)
		require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
			ID: "run-fuzz", EngagementID: testEngagementID, Goal: "fuzz job",
			Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
			CreatedAt: *env.h.now,
		}))
		campaign, err := env.services.Fuzz.StartCampaign(env.ctx, research.CampaignRequest{
			EngagementID: testEngagementID, RunID: "run-fuzz", NodeID: "node-fuzz",
			TargetSourceID: asset.ID, HarnessArtifactID: draft.ArtifactID, Engine: "go_fuzz",
			Budget: research.Budget{FuzzTimeSeconds: 10, CPUS: 1, MemoryBytes: 64 << 20, MaxCrashes: 5, MaxInputBytes: 1024},
		})
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusQueued, campaign.Status)
		env.runner.setResult(research.SandboxRunResult{
			ExitCode: 0, Stdout: []byte("fuzz ok\n"), Duration: time.Second,
			OutputFiles: []research.SandboxOutputFile{{Path: "/crashes/crash-1", Content: []byte("CRASH-MARKER")}},
		})
		_, err = env.runJob(JobKindFuzzCampaign, FuzzCampaignJobPayload{
			CampaignID: campaign.ID, EngagementID: testEngagementID, RunID: "run-fuzz", NodeID: "node-fuzz",
		})
		require.NoError(t, err)
		crashes, err := env.st.ListFuzzCrashesByCampaign(env.ctx, campaign.ID)
		require.NoError(t, err)
		require.Len(t, crashes, 1)
		done, err := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusCompleted, done.Status)
		require.NotEmpty(t, env.runner.requests())
	})

	t.Run("experiment_node_differential_and_atomic_both_dispatch", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		run, _ := newInternalRunNode(env.h, "recon")
		// Point the run at the research engagement scope used by env services.
		run.EngagementID = testEngagementID
		hyp, err := env.services.Hypothesis.CreateHypothesis(env.ctx, research.HypothesisRequest{
			EngagementID: testEngagementID, RunID: run.ID, Title: "differential hypothesis",
		})
		require.NoError(t, err)
		exp, err := env.services.Hypothesis.StartExperiment(env.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: run.ID, HypothesisID: hyp.ID,
			SetupJSON:   `{"environment":"lab","baseline":{"method":"GET"},"test":{"method":"GET"}}`,
			Environment: string(domain.EnvironmentLab),
		})
		require.NoError(t, err)
		atomic := &researchEngineAtomicFake{}
		require.NoError(t, env.h.eng.RegisterExperimentKind("atomic", atomic))
		node := &domain.Node{ID: "node-diff", RunID: run.ID, Type: domain.NodeExperiment, InputJSON: `{"kind":"differential"}`}
		diffInput, err := json.Marshal(map[string]any{
			"kind": "differential", "experiment_id": exp.ID,
			"baseline":    map[string]any{"method": "GET", "url": "https://example.com/baseline"},
			"test":        map[string]any{"method": "GET", "url": "https://example.com/test"},
			"compare":     map[string]any{"status": true, "hash": true},
			"environment": string(domain.EnvironmentLab), "non_destructive": true,
		})
		require.NoError(t, err)
		require.NoError(t, env.h.eng.ExperimentKinds.Dispatch(env.ctx, "differential", run, node, string(diffInput)))
		require.Equal(t, 2, env.diffClient.count())
		require.NoError(t, env.h.eng.ExperimentKinds.Dispatch(env.ctx, "atomic", run, node, `{"kind":"atomic"}`))
		require.Equal(t, 1, atomic.count())
		require.NoError(t, env.h.eng.ExperimentKinds.Dispatch(env.ctx, "generic", run, node, `{"kind":"generic"}`))
	})

	t.Run("verification_node_routes_research_and_preserves_generic", func(t *testing.T) {
		h := newHarness(t)
		h.seedEngagement()
		h.eng.ResearchVerifier = nil
		runner := &fakeVerificationRunner{fn: func(ctx context.Context, runID, nodeID, inputJSON string) (verify.POCRun, error) {
			return verify.POCRun{ID: "poc-run-generic", FindingID: "finding-generic", Result: domain.POCRunResultPass}, nil
		}}
		h.eng.VerificationRunner = runner

		researchRun := seedEngineNodeRun(t, h, "run-verify-research", []domain.Node{{
			ID: "node-verify-research", Type: domain.NodeVerification, Status: domain.NodeReady,
			Title: "Research verify", InputJSON: `{"research_finding_id":"rf-1","mode":"lab_replica"}`,
		}})
		err := h.eng.ExecuteRun(h.ctx, researchRun.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "research verifier is not configured")
		require.Empty(t, runner.snapshot(), "research node must not use the generic U1 verification runner")
		researchNode, err := h.st.GetNode(h.ctx, "node-verify-research")
		require.NoError(t, err)
		require.Equal(t, domain.NodeFailed, researchNode.Status)

		genericRun := seedEngineNodeRun(t, h, "run-verify-generic", []domain.Node{{
			ID: "node-verify-generic", Type: domain.NodeVerification, Status: domain.NodeReady,
			Title: "Generic verify", InputJSON: `{"finding_id":"finding-generic"}`,
		}})
		require.NoError(t, h.eng.ExecuteRun(h.ctx, genericRun.ID))
		calls := runner.snapshot()
		require.Len(t, calls, 1)
		require.Equal(t, "node-verify-generic", calls[0].nodeID)
		genericNode, err := h.st.GetNode(h.ctx, "node-verify-generic")
		require.NoError(t, err)
		require.Equal(t, domain.NodeDone, genericNode.Status)
	})

	t.Run("oast_start_poll_stop_jobs", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		plan, err := env.services.OAST.PreflightStart(env.ctx, research.OASTRequest{
			EngagementID: testEngagementID, TTL: 5 * time.Minute,
		})
		require.NoError(t, err)
		require.True(t, plan.NeedApproval)
		_, stepErr := env.services.OAST.RequireOrConsumeStartApproval(env.ctx, plan, "", "", "")
		var step *research.StepUpRequiredError
		require.ErrorAs(t, stepErr, &step)
		_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		sessionID := uuid.NewString()
		_, err = env.services.OAST.RequireOrConsumeStartApproval(env.ctx, plan, step.ApprovalID, step.ApprovalHash, sessionID)
		require.NoError(t, err)
		now := *env.h.now
		require.NoError(t, env.st.CreateOASTSession(env.ctx, domain.OASTSession{
			ID: sessionID, EngagementID: testEngagementID,
			Status: domain.OASTStatusStarting, TTLSeconds: plan.TTLSeconds,
			ExpiresAt: now.Add(plan.TTL), CreatedAt: now, UpdatedAt: now,
		}))
		_, err = env.runJob(JobKindResearchOASTStart, ResearchOASTStartPayload{
			SessionID: sessionID, EngagementID: testEngagementID, TTLSeconds: plan.TTLSeconds,
			ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
			ApprovalRef: "oast_session:" + sessionID,
		})
		require.NoError(t, err)
		sess, err := env.st.GetOASTSession(env.ctx, sessionID)
		require.NoError(t, err)
		require.Equal(t, domain.OASTStatusRunning, sess.Status)
		require.NotEmpty(t, sess.TokenEncrypted)
		starts, _ := env.oastProvider.snapshot()
		require.Equal(t, 1, starts)

		env.oastProvider.setInteractions(research.Interaction{
			CorrelationID: "corr-1", Protocol: "http", RemoteAddr: "203.0.113.10:4444",
			RawRequest:  []byte("GET /callback HTTP/1.1\r\nHost: x\r\n\r\npassword=SECRET-POLL-123"),
			RawResponse: []byte("HTTP/1.1 200 OK\r\n\r\nok"), ReceivedAt: now,
		})
		_, err = env.runJob(JobKindResearchOASTPoll, ResearchOASTPollPayload{SessionID: sessionID})
		require.NoError(t, err)
		interactions, err := env.st.ListOASTInteractionsBySession(env.ctx, sessionID)
		require.NoError(t, err)
		require.Len(t, interactions, 1)
		raw, _ := json.Marshal(interactions[0])
		require.NotContains(t, string(raw), "SECRET-POLL-123")
		if interactions[0].RawArtifactID != "" {
			rawArtifact, _, aerr := env.arts.Read(env.ctx, interactions[0].RawArtifactID, research.MaxOASTRawFieldBytes+4096)
			require.NoError(t, aerr)
			require.NotContains(t, string(rawArtifact), "SECRET-POLL-123")
		}

		_, err = env.runJob(JobKindResearchOASTStop, ResearchOASTStopPayload{SessionID: sessionID})
		require.NoError(t, err)
		stopped, err := env.st.GetOASTSession(env.ctx, sessionID)
		require.NoError(t, err)
		require.Equal(t, domain.OASTStatusStopped, stopped.Status)
		_, stops := env.oastProvider.snapshot()
		require.Equal(t, 1, stops)
	})

	t.Run("reconcile_stale_campaign_oast_replica_and_upload_temps", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		now := *env.h.now
		require.NoError(t, env.st.CreateFuzzCampaign(env.ctx, domain.FuzzCampaign{
			ID: "stale-campaign", EngagementID: testEngagementID, Status: domain.FuzzCampaignStatusRunning,
			Engine: domain.FuzzEngineGoFuzz, BudgetJSON: `{}`, CoverageJSON: `{}`,
			CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, env.st.CreateOASTSession(env.ctx, domain.OASTSession{
			ID: "stale-oast", EngagementID: testEngagementID, Status: domain.OASTStatusStarting,
			TTLSeconds: 60, ExpiresAt: now.Add(time.Minute), CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, env.st.CreateSession(env.ctx, domain.Session{
			ID: "stale-replica", EngagementID: testEngagementID, Provider: domain.SessionProviderDind,
			Kind: domain.SessionKindService, Status: domain.SessionStatusCreating,
			ImageRef:        "replica@sha256:" + strings.Repeat("e", 64),
			CleanupSpecJSON: "{}", MetadataJSON: `{"replica_pending":true}`,
			ExpiresAt: now.Add(time.Minute), CreatedAt: now, UpdatedAt: now,
		}))
		staleUpload := filepath.Join(env.uploadDir, ".research-upload-stale")
		require.NoError(t, os.WriteFile(staleUpload, []byte("stale"), 0o600))
		old := now.Add(-2 * time.Hour)
		require.NoError(t, os.Chtimes(staleUpload, old, old))
		freshUpload := filepath.Join(env.uploadDir, ".research-upload-fresh")
		require.NoError(t, os.WriteFile(freshUpload, []byte("fresh"), 0o600))
		require.NoError(t, os.Chtimes(freshUpload, now, now))

		require.NoError(t, env.h.eng.ReconcileResearch(env.ctx))
		campaign, err := env.st.GetFuzzCampaign(env.ctx, "stale-campaign")
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusFailed, campaign.Status)
		require.Equal(t, "stale_campaign_reconciled", campaign.Error)
		oast, err := env.st.GetOASTSession(env.ctx, "stale-oast")
		require.NoError(t, err)
		require.Equal(t, domain.OASTStatusStopped, oast.Status, "stale OAST session stop must cleanup even with empty token")
		replica, err := env.st.GetSession(env.ctx, "stale-replica")
		require.NoError(t, err)
		require.Equal(t, domain.SessionStatusFailed, replica.Status)
		_, statErr := os.Stat(staleUpload)
		require.True(t, os.IsNotExist(statErr), "stale upload temp must be removed")
		_, statErr = os.Stat(freshUpload)
		require.NoError(t, statErr, "fresh upload temp must remain")
		require.NotEmpty(t, env.eventPayloads("research_campaign_reconciled"))
		require.NotEmpty(t, env.eventPayloads("research_oast_reconciled"))
		require.NotEmpty(t, env.eventPayloads("research_replica_reconciled"))
		require.NotEmpty(t, env.eventPayloads("research_upload_tmp_cleaned"))
	})

	t.Run("reconcile_stale_oast_started_container_without_token_cleans_up", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		now := *env.h.now
		env.services.OAST.Provider = nil
		env.services.OAST.Runner = env.runner
		require.NoError(t, env.st.CreateOASTSession(env.ctx, domain.OASTSession{
			ID: "stale-oast-started-no-token", EngagementID: testEngagementID,
			Status: domain.OASTStatusStarting, TTLSeconds: 60, ExpiresAt: now.Add(time.Minute),
			CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, env.h.eng.ReconcileResearch(env.ctx))
		sess, err := env.st.GetOASTSession(env.ctx, "stale-oast-started-no-token")
		require.NoError(t, err)
		require.Equal(t, domain.OASTStatusStopped, sess.Status)
		stops := env.runner.serviceStopRequests()
		require.NotEmpty(t, stops)
		require.Equal(t, "stale-oast-started-no-token", stops[len(stops)-1].SessionID)
		require.NotEmpty(t, env.eventPayloads("research_oast_reconciled"))
	})

	t.Run("caps_block_all_metrics_and_pause_or_block_without_side_effect", func(t *testing.T) {
		metrics := []string{
			domain.CapMetricActions, domain.CapMetricHosts, domain.CapMetricAccounts,
			domain.CapMetricSessions, domain.CapMetricVMs, domain.CapMetricCloudResource,
			domain.CapMetricTimeBox, domain.CapMetricTokens,
		}
		for _, metric := range metrics {
			t.Run("check_at_cap_"+metric, func(t *testing.T) {
				env := newResearchEngineEnv(t, domain.EnvironmentLab,
					`{"max_actions":1,"max_hosts":1,"max_accounts":1,"max_sessions":1,"max_vms":1,"max_cloud_resources":1,"time_box_minutes":1,"max_tokens":1}`, "")
				runID := "run-cap-" + metric
				now := *env.h.now
				_, ierr := env.st.IncrementCapCounter(env.ctx, testEngagementID, runID, metric, 1, 0, now)
				require.NoError(t, ierr)
				err := env.caps.CheckAtCap(env.ctx, testEngagementID, runID, "")
				require.ErrorIs(t, err, research.ErrCapReached)
				var capErr *policy.CapExceededError
				require.ErrorAs(t, err, &capErr)
				require.Equal(t, metric, capErr.Metric)
				events := env.eventPayloads("cap_reached")
				require.NotEmpty(t, events)
				require.Equal(t, metric, events[len(events)-1]["metric"])
			})
		}

		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":1}`, "")
		asset := env.ingestAndIndex("cap-build", map[string]string{"src/main.go": "package fixture\nfunc Parse() int { return 1 }\n"})
		now := *env.h.now
		run := domain.Run{
			ID: "run-cap-block", EngagementID: testEngagementID, Goal: "cap block",
			Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}",
			CreatedAt: now, StartedAt: now,
		}
		require.NoError(t, env.st.CreateRun(env.ctx, run))
		_, err := env.st.IncrementCapCounter(env.ctx, testEngagementID, run.ID, domain.CapMetricActions, 1, 0, now)
		require.NoError(t, err)
		_, err = env.runJob(JobKindResearchSourceBuild, ResearchSourceBuildPayload{
			EngagementID: testEngagementID, RunID: run.ID, SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.NoError(t, err, "cap block is handled without crashing the job")
		paused, err := env.st.GetRun(env.ctx, run.ID)
		require.NoError(t, err)
		require.Equal(t, domain.RunPaused, paused.Status)
		require.Empty(t, env.runner.requests(), "cap block must not touch the sandbox runner")
		reloadedAsset, err := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusIndexed, reloadedAsset.Status, "cap block must not mutate asset status")

		// Campaign cap block marks the campaign failed/blocked without running.
		campaignEnv := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":1}`, "")
		capRunID := "run-cap-campaign"
		require.NoError(t, campaignEnv.st.CreateRun(campaignEnv.ctx, domain.Run{
			ID: capRunID, EngagementID: testEngagementID, Goal: "cap campaign",
			Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}",
			CreatedAt: *campaignEnv.h.now,
		}))
		campaign := domain.FuzzCampaign{
			ID: "cap-campaign", EngagementID: testEngagementID, NodeID: "node-cap-campaign",
			Status: domain.FuzzCampaignStatusQueued, Engine: domain.FuzzEngineGoFuzz,
			BudgetJSON: `{}`, CoverageJSON: `{}`,
			CreatedAt: *campaignEnv.h.now,
		}
		require.NoError(t, campaignEnv.st.CreateFuzzCampaign(campaignEnv.ctx, campaign))
		capEventPayload, _ := json.Marshal(map[string]any{
			"campaign_id": campaign.ID, "engagement_id": testEngagementID, "run_id": capRunID,
		})
		_, err = campaignEnv.st.AppendEvent(campaignEnv.ctx, domain.Event{
			RunID: &capRunID, Ts: *campaignEnv.h.now, Kind: "fuzz_started",
			ActorType: domain.EventActorSystem, ActorID: testEngagementID,
			NodeID: campaign.NodeID, PayloadJSON: string(capEventPayload),
		})
		require.NoError(t, err)
		_, err = campaignEnv.st.IncrementCapCounter(campaignEnv.ctx, testEngagementID, capRunID, domain.CapMetricActions, 1, 0, *campaignEnv.h.now)
		require.NoError(t, err)
		_, err = campaignEnv.runJob(JobKindFuzzCampaign, FuzzCampaignJobPayload{CampaignID: campaign.ID, RunID: capRunID})
		require.NoError(t, err)
		blocked, err := campaignEnv.st.GetFuzzCampaign(campaignEnv.ctx, campaign.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusFailed, blocked.Status)
		require.Equal(t, "cap_reached", blocked.Error)
		require.Empty(t, campaignEnv.runner.requests())
		require.NotEmpty(t, campaignEnv.eventPayloads("fuzz_campaign_blocked"))
	})

	t.Run("experiment_job_destructive_and_production_approvals_enforced", func(t *testing.T) {
		// Destructive lab experiment: real consumer consumes destructive
		// approval, worker validates consumed binding and passes
		// DestructiveApproved=true to the guarded client request.
		labEnv := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		labRunID := "run-exp-job-lab"
		require.NoError(t, labEnv.st.CreateRun(labEnv.ctx, domain.Run{
			ID: labRunID, EngagementID: testEngagementID, Goal: "exp lab", Origin: domain.OriginAPI,
			Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *labEnv.h.now,
		}))
		labHyp, err := labEnv.services.Hypothesis.CreateHypothesis(labEnv.ctx, research.HypothesisRequest{
			EngagementID: testEngagementID, RunID: labRunID, Title: "lab destructive experiment",
		})
		require.NoError(t, err)
		labSetup := map[string]any{
			"hypothesis_id": labHyp.ID, "environment": "lab",
			"baseline":        map[string]any{"method": "PUT", "url": "https://example.com/item", "body": []byte("x")},
			"test":            map[string]any{"method": "GET", "url": "https://example.com/item"},
			"compare":         map[string]any{"status": true, "hash": true},
			"non_destructive": false, "destructive": true,
		}
		labSetupRaw, err := json.Marshal(labSetup)
		require.NoError(t, err)
		labExp, err := labEnv.services.Hypothesis.StartExperiment(labEnv.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: labRunID, NodeID: "node-exp-job-lab",
			HypothesisID: labHyp.ID, SetupJSON: string(labSetupRaw), Environment: "lab",
		})
		var labStep *research.StepUpRequiredError
		require.ErrorAs(t, err, &labStep)
		require.Len(t, labStep.RequiredApprovals, 1)
		require.Equal(t, "destructive", labStep.RequiredApprovals[0].ActionClass)
		_, err = labEnv.approvalSvc.Decide(labEnv.ctx, labStep.RequiredApprovals[0].ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		labExp, err = labEnv.services.Hypothesis.StartExperiment(labEnv.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: labRunID, NodeID: "node-exp-job-lab",
			HypothesisID: labHyp.ID, SetupJSON: string(labSetupRaw), Environment: "lab",
			Approvals: []research.DifferentialApproval{{
				ActionClass: "destructive", ApprovalID: labStep.RequiredApprovals[0].ApprovalID, ApprovalHash: labStep.RequiredApprovals[0].ApprovalHash,
			}},
		})
		require.NoError(t, err)
		require.NotNil(t, labExp)
		labSetupHash, err := research.ExperimentSetupHash(labExp.SetupJSON)
		require.NoError(t, err)
		labPayload := ResearchExperimentRunPayload{
			EngagementID: testEngagementID, RunID: labRunID, NodeID: "node-exp-job-lab",
			HypothesisID: labHyp.ID, ExperimentID: labExp.ID, Environment: "lab",
			SetupHash: labSetupHash, ApprovalRef: "experiment:" + labExp.ID,
			Approvals: []research.DifferentialApproval{{
				ActionClass: "destructive", ApprovalID: labStep.RequiredApprovals[0].ApprovalID, ApprovalHash: labStep.RequiredApprovals[0].ApprovalHash,
			}},
		}
		_, err = labEnv.runJob(JobKindResearchExperimentRun, labPayload)
		require.NoError(t, err)
		reqs := labEnv.diffClient.recorded()
		require.Len(t, reqs, 2)
		require.True(t, reqs[0].DestructiveApproved, "destructive method must reach client with DestructiveApproved=true")
		require.False(t, reqs[1].DestructiveApproved)
		// Tampering the job setup hash is rejected before any client call.
		tampered := labPayload
		tampered.SetupHash = strings.Repeat("0", 64)
		_, err = labEnv.runJob(JobKindResearchExperimentRun, tampered)
		require.Error(t, err)
		require.Len(t, labEnv.diffClient.recorded(), 2)

		// Production GET experiment requires both experiment_run and
		// live_verification consumed approvals; missing live_verification is
		// denied before any client call.
		prodEnv := newResearchEngineEnv(t, domain.EnvironmentProduction, `{"max_actions":50}`, "")
		prodRunID := "run-exp-job-prod"
		require.NoError(t, prodEnv.st.CreateRun(prodEnv.ctx, domain.Run{
			ID: prodRunID, EngagementID: testEngagementID, Goal: "exp prod", Origin: domain.OriginAPI,
			Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *prodEnv.h.now,
		}))
		prodHyp, err := prodEnv.services.Hypothesis.CreateHypothesis(prodEnv.ctx, research.HypothesisRequest{
			EngagementID: testEngagementID, RunID: prodRunID, Title: "prod experiment",
		})
		require.NoError(t, err)
		prodSetup := map[string]any{
			"hypothesis_id": prodHyp.ID, "environment": "production",
			"baseline":        map[string]any{"method": "GET", "url": "https://example.com/baseline"},
			"test":            map[string]any{"method": "GET", "url": "https://example.com/test"},
			"compare":         map[string]any{"status": true, "hash": true},
			"non_destructive": true, "destructive": false,
		}
		prodSetupRaw, err := json.Marshal(prodSetup)
		require.NoError(t, err)
		_, err = prodEnv.services.Hypothesis.StartExperiment(prodEnv.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: prodRunID, NodeID: "node-exp-job-prod",
			HypothesisID: prodHyp.ID, SetupJSON: string(prodSetupRaw), Environment: "production",
		})
		var prodStep *research.StepUpRequiredError
		require.ErrorAs(t, err, &prodStep)
		prodClasses := []string{}
		for _, need := range prodStep.RequiredApprovals {
			prodClasses = append(prodClasses, need.ActionClass)
			_, derr := prodEnv.approvalSvc.Decide(prodEnv.ctx, need.ApprovalID, domain.ApprovalApproved, "approved")
			require.NoError(t, derr)
		}
		require.ElementsMatch(t, []string{"experiment_run", "live_verification"}, prodClasses)
		prodApprovals := make([]research.DifferentialApproval, 0, len(prodStep.RequiredApprovals))
		for _, need := range prodStep.RequiredApprovals {
			prodApprovals = append(prodApprovals, research.DifferentialApproval{
				ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash,
			})
		}
		prodExp, err := prodEnv.services.Hypothesis.StartExperiment(prodEnv.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: prodRunID, NodeID: "node-exp-job-prod",
			HypothesisID: prodHyp.ID, SetupJSON: string(prodSetupRaw), Environment: "production",
			Approvals: prodApprovals,
		})
		require.NoError(t, err)
		prodHash, err := research.ExperimentSetupHash(prodExp.SetupJSON)
		require.NoError(t, err)
		prodPayload := ResearchExperimentRunPayload{
			EngagementID: testEngagementID, RunID: prodRunID, NodeID: "node-exp-job-prod",
			HypothesisID: prodHyp.ID, ExperimentID: prodExp.ID, Environment: "production",
			SetupHash: prodHash, ApprovalRef: "experiment:" + prodExp.ID,
			Approvals: prodApprovals,
		}
		// Removing live_verification from a production job must fail closed
		// before any client call (use a separate experiment so the failed status
		// does not affect the valid flow below).
		missingHyp, err := prodEnv.services.Hypothesis.CreateHypothesis(prodEnv.ctx, research.HypothesisRequest{
			EngagementID: testEngagementID, RunID: prodRunID, Title: "prod experiment missing live",
		})
		require.NoError(t, err)
		missingSetup := map[string]any{
			"hypothesis_id": missingHyp.ID, "environment": "production",
			"baseline":        map[string]any{"method": "GET", "url": "https://example.com/baseline"},
			"test":            map[string]any{"method": "GET", "url": "https://example.com/test"},
			"compare":         map[string]any{"status": true, "hash": true},
			"non_destructive": true, "destructive": false,
		}
		missingSetupRaw, err := json.Marshal(missingSetup)
		require.NoError(t, err)
		_, err = prodEnv.services.Hypothesis.StartExperiment(prodEnv.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: prodRunID, NodeID: "node-exp-job-missing",
			HypothesisID: missingHyp.ID, SetupJSON: string(missingSetupRaw), Environment: "production",
		})
		var missingStep *research.StepUpRequiredError
		require.ErrorAs(t, err, &missingStep)
		missingApprovals := make([]research.DifferentialApproval, 0, len(missingStep.RequiredApprovals))
		for _, need := range missingStep.RequiredApprovals {
			_, derr := prodEnv.approvalSvc.Decide(prodEnv.ctx, need.ApprovalID, domain.ApprovalApproved, "approved")
			require.NoError(t, derr)
			missingApprovals = append(missingApprovals, research.DifferentialApproval{
				ActionClass: need.ActionClass, ApprovalID: need.ApprovalID, ApprovalHash: need.ApprovalHash,
			})
		}
		missingExp, err := prodEnv.services.Hypothesis.StartExperiment(prodEnv.ctx, research.ExperimentRequest{
			EngagementID: testEngagementID, RunID: prodRunID, NodeID: "node-exp-job-missing",
			HypothesisID: missingHyp.ID, SetupJSON: string(missingSetupRaw), Environment: "production",
			Approvals: missingApprovals,
		})
		require.NoError(t, err)
		missingHash, err := research.ExperimentSetupHash(missingExp.SetupJSON)
		require.NoError(t, err)
		missingPayload := ResearchExperimentRunPayload{
			EngagementID: testEngagementID, RunID: prodRunID, NodeID: "node-exp-job-missing",
			HypothesisID: missingHyp.ID, ExperimentID: missingExp.ID, Environment: "production",
			SetupHash: missingHash, ApprovalRef: "experiment:" + missingExp.ID,
		}
		for _, cred := range missingApprovals {
			if cred.ActionClass != "live_verification" {
				missingPayload.Approvals = append(missingPayload.Approvals, cred)
			}
		}
		_, err = prodEnv.runJob(JobKindResearchExperimentRun, missingPayload)
		require.Error(t, err)
		require.Zero(t, prodEnv.diffClient.count())
		_, err = prodEnv.runJob(JobKindResearchExperimentRun, prodPayload)
		require.NoError(t, err)
		require.Equal(t, 2, prodEnv.diffClient.count())
	})

	t.Run("crash_minimize_cap_pauses_run_blocks_campaign_without_oracle", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":1}`, "")
		now := *env.h.now
		runID := "run-crash-cap-engine"
		require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
			ID: runID, EngagementID: testEngagementID, Goal: "crash cap",
			Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}",
			CreatedAt: now,
		}))
		campaign := domain.FuzzCampaign{
			ID: "cap-crash-campaign", EngagementID: testEngagementID, NodeID: "node-crash-cap",
			Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusQueued,
			BudgetJSON: `{}`, CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, env.st.CreateFuzzCampaign(env.ctx, campaign))
		eventPayload, _ := json.Marshal(map[string]any{
			"campaign_id": campaign.ID, "engagement_id": testEngagementID, "run_id": runID,
		})
		_, err := env.st.AppendEvent(env.ctx, domain.Event{
			RunID: &runID, Ts: now, Kind: "fuzz_started",
			ActorType: domain.EventActorSystem, ActorID: testEngagementID,
			NodeID: campaign.NodeID, PayloadJSON: string(eventPayload),
		})
		require.NoError(t, err)
		inputArt, err := env.arts.Put(env.ctx, "", "fuzz:manual", domain.ArtifactUntrusted, "application/octet-stream", []byte("crash-input"))
		require.NoError(t, err)
		require.NoError(t, env.st.CreateFuzzCrash(env.ctx, domain.FuzzCrash{
			ID: "cap-crash-engine", CampaignID: campaign.ID, EngagementID: testEngagementID,
			StackHash: strings.Repeat("a", 64), CrashInputArtifactID: inputArt.ID,
			TriageJSON: `{"fault_type":"crash","fault_class":"memory_corruption","summary":"heap overflow","frames":[]}`,
			Status:     domain.FuzzCrashStatusNew, CreatedAt: now, UpdatedAt: now,
		}))
		_, err = env.st.IncrementCapCounter(env.ctx, testEngagementID, runID, domain.CapMetricActions, 1, 0, now)
		require.NoError(t, err)
		_, err = env.runJob(JobKindResearchCrashMinimize, ResearchCrashMinimizePayload{CrashID: "cap-crash-engine"})
		require.NoError(t, err)
		run, err := env.st.GetRun(env.ctx, runID)
		require.NoError(t, err)
		require.Equal(t, domain.RunPaused, run.Status)
		blocked, err := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusFailed, blocked.Status)
		require.Equal(t, "cap_reached", blocked.Error)
		require.Empty(t, env.runner.requests(), "cap block must not invoke oracle/runner")
		require.NotEmpty(t, env.eventPayloads("cap_reached"))
		require.NotEmpty(t, env.eventPayloads("fuzz_campaign_blocked"))
		crash, err := env.st.GetFuzzCrash(env.ctx, "cap-crash-engine")
		require.NoError(t, err)
		require.Empty(t, crash.MinimizedInputArtifactID)
		require.Equal(t, domain.FuzzCrashStatusNew, crash.Status)
	})

	t.Run("source_ingest_uses_source_asset_note_without_job_payload_note", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		const note = "ENGINE-AUTHNOTE-SECRET-321"
		now := *env.h.now
		require.NoError(t, env.st.CreateSourceAsset(env.ctx, domain.SourceAsset{
			ID: "asset-ingest-engine", EngagementID: testEngagementID, Kind: domain.SourceKindRepo,
			URI: "https://github.com/acme/repo", License: "MIT", AuthorizationNote: note,
			Status: domain.SourceStatusUploaded, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		cloner := &researchEngineCloner{res: research.CloneResult{
			RefCommit: "0123456789abcdef0123456789abcdef01234567",
			Files:     []research.CloneFile{{Path: "src/main.go", Content: []byte("package fixture\nfunc Parse() int { return 1 }\n")}},
		}}
		env.services.Ingest.Cloner = cloner
		payload := ResearchSourceIngestPayload{
			EngagementID: testEngagementID, SourceAssetID: "asset-ingest-engine",
			RepoURL: "https://github.com/acme/repo", Ref: "main", License: "MIT",
		}
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		require.NotContains(t, string(raw), note)
		require.NotContains(t, string(raw), "authorization_note")
		_, err = env.runJob(JobKindResearchSourceIngest, payload)
		require.NoError(t, err)
		require.Equal(t, 1, cloner.calls)
		asset, err := env.st.GetSourceAsset(env.ctx, "asset-ingest-engine")
		require.NoError(t, err)
		require.Equal(t, note, asset.AuthorizationNote)
		require.NotEmpty(t, asset.ArtifactID)
		require.Equal(t, "0123456789abcdef0123456789abcdef01234567", asset.RefCommit)
		for _, ev := range env.eventPayloads("research_source_ingested") {
			encoded, _ := json.Marshal(ev)
			require.NotContains(t, string(encoded), note)
		}
	})

	t.Run("patch_refresh_job", func(t *testing.T) {
		env := newResearchEngineEnv(t, domain.EnvironmentLab, `{"max_actions":50}`, "")
		packDir, absErr := filepath.Abs(filepath.Join("..", "research", "testdata", "patch-pack"))
		require.NoError(t, absErr)
		env.h.eng.PatchCurator.PackDirs = []string{packDir}
		_, err := env.runJob(JobKindResearchPatchRefresh, ResearchPatchRefreshPayload{})
		require.NoError(t, err)
		events := env.eventPayloads("research_kb_patch_refresh")
		require.Len(t, events, 1)
		require.Equal(t, "completed", events[0]["status"])
		require.Equal(t, float64(2), events[0]["imported"])
	})
}

// Compile-time guard that the engine still exposes the shared emulation step
// error used when research node handlers translate step-up responses.
var _ = errors.Is
var _ emulation.StepUpRequiredError
