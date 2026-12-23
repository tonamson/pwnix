package research

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fuzzTestRunner struct {
	mu         sync.Mutex
	reqs       []SandboxRunRequest
	probeCalls []string
	probeErr   error
	result     SandboxRunResult
	runErr     error
	runFn      func(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error)
}

func (r *fuzzTestRunner) Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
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

func (r *fuzzTestRunner) ProbeImage(ctx context.Context, image string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeCalls = append(r.probeCalls, image)
	return r.probeErr
}

func (r *fuzzTestRunner) requests() []SandboxRunRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]SandboxRunRequest(nil), r.reqs...)
}

func (r *fuzzTestRunner) probes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.probeCalls...)
}

type fuzzTestCrashIngestor struct {
	mu     sync.Mutex
	inputs []CrashInput
	err    error
}

func (f *fuzzTestCrashIngestor) IngestCrash(ctx context.Context, in CrashInput) (*domain.FuzzCrash, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := in
	copied.Input = append([]byte(nil), in.Input...)
	copied.RunnerOutput = append([]byte(nil), in.RunnerOutput...)
	f.inputs = append(f.inputs, copied)
	if f.err != nil {
		return nil, false, f.err
	}
	return &domain.FuzzCrash{
		ID: "crash-" + uuid.NewString(), CampaignID: in.CampaignID,
		EngagementID: in.EngagementID, StackHash: fmt.Sprintf("%x", sha256.Sum256(in.Input)),
		Status: domain.FuzzCrashStatusNew,
	}, true, nil
}

func (f *fuzzTestCrashIngestor) calls() []CrashInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]CrashInput, len(f.inputs))
	for i := range f.inputs {
		out[i] = f.inputs[i]
		out[i].Input = append([]byte(nil), f.inputs[i].Input...)
		out[i].RunnerOutput = append([]byte(nil), f.inputs[i].RunnerOutput...)
	}
	return out
}

type fuzzTestEnv struct {
	t           *testing.T
	ctx         context.Context
	base        *ingestEnv
	st          *store.Store
	arts        *artifacts.Store
	engID       string
	redactor    *vault.Redactor
	runner      *fuzzTestRunner
	avail       *ToolAvailability
	caps        *Caps
	approvalSvc *approval.Service
	approvals   *ResearchApprovals
	query       *QueryService
	gen         *HarnessGenerator
	ingest      *fuzzTestCrashIngestor
	svc         *FuzzService
}

func fuzzTestImageRef(name string) string {
	sum := sha256.Sum256([]byte("u5-fuzz-test-" + name))
	return name + "@sha256:" + fmt.Sprintf("%x", sum[:])
}

func newFuzzTestEnv(t *testing.T) *fuzzTestEnv {
	t.Helper()
	base := newIngestEnv(t)
	eng, err := base.st.GetEngagement(base.ctx, base.engID)
	require.NoError(t, err)
	for _, runID := range []string{
		"run-stop-concurrent", "run-event-fail", "run-corpus", "run-fuzz-1",
		"run-max-crashes", "run-timeout", "run-stop", "run-cap", "run-nil-ingest",
		"run-unavail", "run-probe-fail", "run-runner-fail", "run-binding",
		"run-missing-harness", "run-bad-engine", "run-harness-disabled", "run-deny",
	} {
		require.NoError(t, base.st.CreateRun(base.ctx, domain.Run{
			ID: runID, EngagementID: base.engID, Goal: "fuzz test run",
			Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}",
			CreatedAt: base.now,
		}))
	}
	eng.Environment = domain.EnvironmentProduction
	require.NoError(t, base.st.UpdateEngagement(base.ctx, *eng))
	require.NoError(t, base.st.UpsertEngagementPolicy(base.ctx, domain.EngagementPolicy{
		EngagementID: base.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{"max_actions":10}`, UpdatedAt: base.now,
	}))
	clock := func() time.Time { return base.now }
	redactor := vault.NewRedactor()
	runner := &fuzzTestRunner{result: SandboxRunResult{ExitCode: 0, Stdout: []byte("fuzz ok\n"), Duration: time.Second}}
	approvalSvc := &approval.Service{Store: base.st, Now: clock}
	approvals := &ResearchApprovals{Store: base.st, Service: approvalSvc, Now: clock}
	caps := &Caps{Tracker: &policy.CapTracker{Store: base.st, Now: clock}, Store: base.st, Now: clock}
	query := &QueryService{Store: base.st, Artifacts: base.arts, Redactor: redactor, Now: clock}
	gen := &HarnessGenerator{Store: base.st, Artifacts: base.arts, Source: query, Redactor: redactor, Now: clock}
	ingest := &fuzzTestCrashIngestor{}
	avail := &ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: time.Minute}
	svc := &FuzzService{
		Store: base.st, Artifacts: base.arts, Redactor: redactor, Runner: runner,
		Availability: avail, Harness: gen, CrashIngest: ingest, Approvals: approvals,
		Caps: caps, Enabled: true, Now: clock, Heartbeat: 5 * time.Millisecond,
	}
	images := map[string]string{
		"PWNIX_FUZZ_IMAGE_GO":   fuzzTestImageRef("fuzz-go"),
		"PWNIX_FUZZ_IMAGE_C":    fuzzTestImageRef("fuzz-c"),
		"PWNIX_FUZZ_IMAGE_PY":   fuzzTestImageRef("fuzz-py"),
		"PWNIX_FUZZ_IMAGE_JS":   fuzzTestImageRef("fuzz-js"),
		"PWNIX_FUZZ_IMAGE_JAVA": fuzzTestImageRef("fuzz-java"),
	}
	for key, value := range images {
		t.Setenv(key, value)
	}
	return &fuzzTestEnv{
		t: t, ctx: base.ctx, base: base, st: base.st, arts: base.arts, engID: base.engID,
		redactor: redactor, runner: runner, avail: avail, caps: caps,
		approvalSvc: approvalSvc, approvals: approvals, query: query, gen: gen,
		ingest: ingest, svc: svc,
	}
}

func (e *fuzzTestEnv) seedFuzzAsset(slug, path, content string) *domain.SourceAsset {
	e.t.Helper()
	return ingestCustomAsset(e.t, e.base, slug, CloneFile{Path: path, Content: []byte(content)})
}

func (e *fuzzTestEnv) generateHarness(assetID, entrypoint, engine string) *HarnessDraft {
	e.t.Helper()
	draft, err := e.gen.Generate(e.ctx, HarnessRequest{
		EngagementID: e.engID, SourceAssetID: assetID, Entrypoint: entrypoint, Engine: engine,
	})
	require.NoError(e.t, err)
	return draft
}

func (e *fuzzTestEnv) startApprovedCampaign(req CampaignRequest) *domain.FuzzCampaign {
	e.t.Helper()
	campaign, err := e.svc.StartCampaign(e.ctx, req)
	require.Nil(e.t, campaign)
	var step *StepUpRequiredError
	require.ErrorAs(e.t, err, &step)
	require.NotEmpty(e.t, step.ApprovalID)
	require.NotEmpty(e.t, step.ApprovalHash)
	_, err = e.approvalSvc.Decide(e.ctx, step.ApprovalID, domain.ApprovalApproved, "test approval")
	require.NoError(e.t, err)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	started, err := e.svc.StartCampaign(e.ctx, req)
	require.NoError(e.t, err)
	require.NotNil(e.t, started)
	return started
}

func (e *fuzzTestEnv) countRows(table string) int {
	e.t.Helper()
	var n int
	require.NoError(e.t, e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM `+table).Scan(&n))
	return n
}

func (e *fuzzTestEnv) events(kind string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsByKindAndActor(e.ctx, kind, e.engID)
	require.NoError(e.t, err)
	return evs
}

func (e *fuzzTestEnv) eventCount(kind string) int {
	e.t.Helper()
	var n int
	require.NoError(e.t, e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM events WHERE kind=?`, kind).Scan(&n))
	return n
}

func (e *fuzzTestEnv) actionsUsed(runID string) int {
	e.t.Helper()
	v, err := e.st.GetCapCounter(e.ctx, e.engID, runID, domain.CapMetricActions)
	require.NoError(e.t, err)
	return v
}

func requireAllowedEventKeys(t *testing.T, ev domain.Event, allowed map[string]bool) map[string]any {
	t.Helper()
	payload := decodeEventPayload(t, ev)
	for key := range payload {
		require.True(t, allowed[key], "unexpected event payload key %q in %s", key, ev.PayloadJSON)
	}
	return payload
}

func TestFuzzCampaignSandboxOutputCollectionBounded(t *testing.T) {
	tarBytes, err := dind.BuildTarArchive([]dind.TarFile{
		{Name: "crashes/crash-1", Data: []byte("CRASH-MARKER token=OUTPUTSECRET123"), Mode: 0o444},
		{Name: "crashes/huge", Data: bytes.Repeat([]byte("x"), int(MaxSandboxOutputFileBytes)+1), Mode: 0o444},
	})
	require.NoError(t, err)
	files, err := extractSandboxOutputTar("/crashes", tarBytes, vault.NewRedactor())
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "/crashes/crash-1", files[0].Path)
	require.Contains(t, string(files[0].Content), "CRASH-MARKER")
	require.NotContains(t, string(files[0].Content), "OUTPUTSECRET123")

	_, err = normalizeSandboxCollectDirs([]string{"/etc"})
	require.Error(t, err)
	dirs, err := normalizeSandboxCollectDirs([]string{"/out", "/crashes", "/out"})
	require.NoError(t, err)
	require.Equal(t, []string{"/crashes", "/out"}, dirs)
}

func TestFuzzCampaignStopConcurrentIdempotent(t *testing.T) {
	env := newFuzzTestEnv(t)
	asset := env.seedFuzzAsset("fuzz-stop-concurrent", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
	harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
	campaign := env.startApprovedCampaign(CampaignRequest{
		EngagementID: env.engID, RunID: "run-stop-concurrent", NodeID: "node-stop-concurrent",
		TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
	})
	const workers = 8
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- env.svc.StopCampaign(env.ctx, campaign.ID)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	reloaded, err := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FuzzCampaignStatusStopped, reloaded.Status)
	require.Len(t, env.events("fuzz_stopped"), 1, "concurrent stops must emit exactly one fuzz_stopped event")
	require.NoError(t, env.svc.StopCampaign(env.ctx, campaign.ID))
	require.Len(t, env.events("fuzz_stopped"), 1)
}

func TestFuzzCampaignStartEventCompensation(t *testing.T) {
	env := newFuzzTestEnv(t)
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON:          `{"max_actions":5}`,
		CampaignRulesJSON: `[{"id":"auto-fuzz","action_class":"fuzz_run","decision":"auto_allow"}]`,
		UpdatedAt:         env.base.now,
	}))
	asset := env.seedFuzzAsset("fuzz-event-fail", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
	harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
	_, err := env.st.DB().ExecContext(env.ctx,
		`CREATE TRIGGER fail_fuzz_started BEFORE INSERT ON events WHEN NEW.kind='fuzz_started' BEGIN SELECT RAISE(ABORT, 'fuzz_started fail'); END;`)
	require.NoError(t, err)
	req := CampaignRequest{
		EngagementID: env.engID, RunID: "run-event-fail", NodeID: "node-event-fail",
		TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
	}
	campaign, err := env.svc.StartCampaign(env.ctx, req)
	require.Nil(t, campaign)
	require.Error(t, err)
	require.Contains(t, err.Error(), "fuzz_started")
	require.Equal(t, 0, env.countRows("fuzz_campaigns"), "failed fuzz_started append must roll back the campaign row")
	require.Equal(t, 0, env.actionsUsed("run-event-fail"), "failed fuzz_started append must release the actions cap")
	require.Equal(t, 0, env.countRows("approvals"))
	require.Empty(t, env.runner.requests())

	_, err = env.st.DB().ExecContext(env.ctx, `DROP TRIGGER fail_fuzz_started`)
	require.NoError(t, err)
	started, err := env.svc.StartCampaign(env.ctx, req)
	require.NoError(t, err)
	require.NotNil(t, started)
	require.Equal(t, 1, env.countRows("fuzz_campaigns"))
	require.Equal(t, 1, env.actionsUsed("run-event-fail"))
}

func TestFuzzCampaignCorpusArtifactRejected(t *testing.T) {
	env := newFuzzTestEnv(t)
	asset := env.seedFuzzAsset("fuzz-corpus-artifact", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
	harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
	corpus, err := env.arts.Put(env.ctx, "", "fuzz_corpus:seed", domain.ArtifactUntrusted, "application/x-tar", []byte("CORPUS-BYTES"))
	require.NoError(t, err)
	req := CampaignRequest{
		EngagementID: env.engID, RunID: "run-corpus", NodeID: "node-corpus",
		TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
		CorpusArtifactID: corpus.ID,
	}
	campaign, err := env.svc.StartCampaign(env.ctx, req)
	require.Nil(t, campaign)
	require.Error(t, err)
	require.Contains(t, err.Error(), "corpus_artifact_id")
	require.Contains(t, err.Error(), "not supported")
	require.Equal(t, 0, env.countRows("fuzz_campaigns"))
	require.Equal(t, 0, env.countRows("approvals"))
	require.Zero(t, env.actionsUsed("run-corpus"))
	require.Empty(t, env.runner.probes())
	require.Empty(t, env.runner.requests())

	// Missing corpus artifacts still fail clearly before any side effect.
	missingReq := req
	missingReq.CorpusArtifactID = "missing-corpus"
	campaign, err = env.svc.StartCampaign(env.ctx, missingReq)
	require.Nil(t, campaign)
	require.Error(t, err)
	require.Contains(t, err.Error(), "corpus artifact unavailable")
	require.Equal(t, 0, env.countRows("fuzz_campaigns"))
	require.Zero(t, env.actionsUsed("run-corpus"))
}

func TestFuzzCampaignBudgetNoLLMAndArtifacts(t *testing.T) {
	t.Run("clamped_budget_approval_caps_and_redacted_artifacts_no_llm", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-go", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		env.svc.MaxBudgetSeconds = 90
		env.runner.result = SandboxRunResult{
			ExitCode: 0,
			Stdout: []byte("running fuzz\n==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x0\n" +
				"password=STDOUTSECRET111\n"),
			Stderr:   []byte("token=STDERRTOKEN222\n"),
			Duration: 2 * time.Second,
			OutputFiles: []SandboxOutputFile{
				{Path: "/crashes/crash-1", Content: []byte("CRASH-ONE token=CRASHSECRET333")},
				{Path: "/crashes/crash-2", Content: []byte("CRASH-TWO")},
				{Path: "/crashes/crash-3", Content: []byte("CRASH-THREE")},
				{Path: "/out/corpus/seed-1", Content: []byte("CORPUS-ONE password=CORPUSSECRET444")},
				{Path: "/out/corpus/seed-2", Content: []byte("CORPUS-TWO")},
				{Path: "/out/coverage.json", Content: []byte(`{"guard":"COVERAGE-MARKER","secret":"COVSECRET555"}`)},
			},
		}
		req := CampaignRequest{
			EngagementID: env.engID, RunID: "run-fuzz-1", NodeID: "node-fuzz-1",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
			Budget: Budget{FuzzTimeSeconds: 99999, CPUS: 9, MemoryBytes: 1 << 20, MaxCrashes: 150, MaxInputBytes: 99_999_999},
		}
		campaign, err := env.svc.StartCampaign(env.ctx, req)
		require.Nil(t, campaign)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.Equal(t, []string{"fuzz_run"}, step.RequiredClasses)
		require.Equal(t, 1, env.countRows("approvals"))
		require.Equal(t, 0, env.countRows("fuzz_campaigns"))
		require.Zero(t, env.actionsUsed("run-fuzz-1"))
		require.Empty(t, env.runner.requests())
		require.Len(t, env.runner.probes(), 1)

		pending, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, domain.ApprovalKindResearchAction, pending.ApprovalKind)
		require.Equal(t, "medium", pending.Risk)
		require.True(t, pending.ExpiresAt.Equal(env.base.now.Add(15*time.Minute)))

		_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, err)
		req.ApprovalID = step.ApprovalID
		req.ApprovalHash = step.ApprovalHash
		started, err := env.svc.StartCampaign(env.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusQueued, started.Status)
		wantBudget := Budget{FuzzTimeSeconds: 90, CPUS: 4, MemoryBytes: 64 << 20, MaxCrashes: 100, MaxInputBytes: 1 << 20}
		var storedBudget Budget
		require.NoError(t, json.Unmarshal([]byte(started.BudgetJSON), &storedBudget))
		require.Equal(t, wantBudget, storedBudget)
		require.Equal(t, 1, env.actionsUsed("run-fuzz-1"))
		used, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.Equal(t, "fuzz_campaign:"+started.ID, used.ConsumedRef)

		startedEvents := env.events("fuzz_started")
		require.Len(t, startedEvents, 1)
		startedPayload := requireAllowedEventKeys(t, startedEvents[0], map[string]bool{
			"campaign_id": true, "engagement_id": true, "run_id": true, "node_id": true,
			"target_source_id": true, "harness_artifact_id": true, "engine": true,
			"status": true, "budget": true,
		})
		require.Equal(t, started.ID, startedPayload["campaign_id"])
		require.Equal(t, "queued", startedPayload["status"])
		require.NotContains(t, startedEvents[0].PayloadJSON, "Parse")
		require.NotContains(t, startedEvents[0].PayloadJSON, "package fixture")
		require.NotContains(t, startedEvents[0].PayloadJSON, "APPSECRET")

		require.NoError(t, env.svc.ExecuteCampaign(env.ctx, started.ID))
		reqs := env.runner.requests()
		require.Len(t, reqs, 1)
		got := reqs[0]
		require.Equal(t, "fuzz", got.Kind)
		require.Equal(t, env.engID, got.EngagementID)
		require.Equal(t, "run-fuzz-1", got.RunID)
		require.Equal(t, "node-fuzz-1", got.NodeID)
		require.Equal(t, "none", got.NetworkMode)
		require.Equal(t, fuzzTestImageRef("fuzz-go"), got.ImageRef)
		require.Equal(t, 4, got.Limits.CPUS)
		require.Equal(t, int64(64<<20), got.Limits.MemoryBytes)
		require.Equal(t, DefaultBuildPids, got.Limits.PidsLimit)
		require.Equal(t, 90*time.Second, got.Timeout)
		require.Equal(t, 90*time.Second, got.MaxTimeout)
		require.Equal(t, []string{"/out", "/crashes"}, got.CollectOutputDirs)
		require.Equal(t, started.ID, got.Labels["research.campaign_id"])
		require.Equal(t, "go_fuzz", got.Labels["research.engine"])
		require.Equal(t, asset.ID, got.Labels["research.target_source_id"])
		require.Equal(t, harness.ArtifactID, got.Labels["research.harness_artifact_id"])
		require.NotEmpty(t, got.Args)
		require.Equal(t, "/usr/local/bin/pwnix-fuzz-run", got.Args[0])
		require.Contains(t, got.Args, "--engine=go_fuzz")
		require.Contains(t, got.Args, "--entrypoint=Parse")
		require.Contains(t, got.Args, "--time=90")
		for _, arg := range got.Args {
			require.False(t, strings.ContainsAny(arg, ";|&$()`<>"), "unsafe arg %q", arg)
		}
		sourcePaths := map[string]bool{}
		for _, sf := range got.SourceFiles {
			sourcePaths[sf.Path] = true
			require.True(t, sf.ReadOnly, sf.Path)
			require.NotContains(t, string(sf.Content), "password=")
		}
		require.True(t, sourcePaths["parser.go"])
		require.True(t, sourcePaths["fuzz_harness.go"])
		require.True(t, sourcePaths["harness.json"])
		require.Equal(t, "90", got.Env["FUZZ_BUDGET_SECONDS"])
		require.Equal(t, "go_fuzz", got.Env["FUZZ_ENGINE"])
		require.Equal(t, "Parse", got.Env["FUZZ_ENTRYPOINT"])

		ingested := env.ingest.calls()
		require.Len(t, ingested, 3)
		for i, in := range ingested {
			require.Equal(t, started.ID, in.CampaignID)
			require.Equal(t, env.engID, in.EngagementID)
			require.Contains(t, string(in.Input), fmt.Sprintf("CRASH-%s", []string{"ONE", "TWO", "THREE"}[i]))
			require.NotContains(t, string(in.Input), "CRASHSECRET333")
			require.NotContains(t, string(in.RunnerOutput), "STDOUTSECRET111")
			require.NotContains(t, string(in.RunnerOutput), "STDERRTOKEN222")
			require.NotEmpty(t, in.RawStack)
			require.NotContains(t, in.RawStack, "STDOUTSECRET111")
			require.Equal(t, "heap-buffer-overflow", in.FaultType)
		}

		reloaded, err := env.st.GetFuzzCampaign(env.ctx, started.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusCompleted, reloaded.Status)
		require.NotEmpty(t, reloaded.CorpusArtifactID)
		require.NotNil(t, reloaded.StartedAt)
		require.NotNil(t, reloaded.EndedAt)

		corpusData, corpusRec, err := env.arts.Read(env.ctx, reloaded.CorpusArtifactID, 2<<20)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, corpusRec.Trust)
		require.Equal(t, "fuzz_corpus:"+started.ID, corpusRec.Provenance)
		require.Contains(t, string(corpusData), "CORPUS-ONE")
		require.NotContains(t, string(corpusData), "CORPUSSECRET444")

		var coverage map[string]any
		require.NoError(t, json.Unmarshal([]byte(reloaded.CoverageJSON), &coverage))
		require.Equal(t, "completed", coverage["status"])
		coverageArtifactID, _ := coverage["coverage_artifact_id"].(string)
		require.NotEmpty(t, coverageArtifactID)
		coverageData, coverageRec, err := env.arts.Read(env.ctx, coverageArtifactID, 2<<20)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, coverageRec.Trust)
		require.Equal(t, "fuzz_coverage:"+started.ID, coverageRec.Provenance)
		require.Contains(t, string(coverageData), "COVERAGE-MARKER")
		require.NotContains(t, string(coverageData), "COVSECRET555")

		completedEvents := env.events("fuzz_completed")
		require.Len(t, completedEvents, 1)
		completedPayload := requireAllowedEventKeys(t, completedEvents[0], map[string]bool{
			"campaign_id": true, "engagement_id": true, "run_id": true, "node_id": true,
			"status": true, "crash_count": true, "corpus_files": true, "coverage_files": true,
			"corpus_artifact_id": true, "coverage_artifact_id": true,
		})
		require.Equal(t, "completed", completedPayload["status"])
		require.Equal(t, float64(3), completedPayload["crash_count"])
		require.Equal(t, float64(2), completedPayload["corpus_files"])
		require.Equal(t, float64(1), completedPayload["coverage_files"])
		require.NotContains(t, completedEvents[0].PayloadJSON, "CORPUS-ONE")
		require.NotContains(t, completedEvents[0].PayloadJSON, "COVERAGE-MARKER")
		require.NotContains(t, completedEvents[0].PayloadJSON, "CRASH-ONE")
		require.NotContains(t, completedEvents[0].PayloadJSON, "password=")

		// Campaign execution makes no LLM/provider/gateway calls and records no
		// usage rows or provider events.
		require.Equal(t, 0, env.countRows("usage_records"))
		require.Equal(t, 0, env.eventCount("provider.call"))
	})

	t.Run("max_crashes_stops_ingestion_and_marks_budget_exceeded", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-crashes", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		env.runner.result = SandboxRunResult{
			ExitCode: 0,
			Stdout:   []byte("crash\n"),
			OutputFiles: []SandboxOutputFile{
				{Path: "/crashes/crash-a", Content: []byte("A")},
				{Path: "/crashes/crash-b", Content: []byte("B")},
				{Path: "/crashes/crash-c", Content: []byte("C")},
			},
		}
		campaign := env.startApprovedCampaign(CampaignRequest{
			EngagementID: env.engID, RunID: "run-max-crashes", NodeID: "node-max-crashes",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
			Budget: Budget{FuzzTimeSeconds: 30, CPUS: 1, MemoryBytes: 64 << 20, MaxCrashes: 2, MaxInputBytes: 1024},
		})
		require.NoError(t, env.svc.ExecuteCampaign(env.ctx, campaign.ID))
		require.Len(t, env.ingest.calls(), 2)
		reloaded, err := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusBudgetExceeded, reloaded.Status)
		evs := env.events("fuzz_completed")
		require.Len(t, evs, 1)
		payload := decodeEventPayload(t, evs[0])
		require.Equal(t, "budget_exceeded", payload["status"])
		require.Equal(t, float64(2), payload["crash_count"])
	})

	t.Run("wall_clock_budget_exceeded", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-timeout", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		env.runner.runFn = func(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
			<-ctx.Done()
			return SandboxRunResult{}, ctx.Err()
		}
		campaign := env.startApprovedCampaign(CampaignRequest{
			EngagementID: env.engID, RunID: "run-timeout", NodeID: "node-timeout",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
			Budget: Budget{FuzzTimeSeconds: 1},
		})
		start := time.Now()
		require.NoError(t, env.svc.ExecuteCampaign(env.ctx, campaign.ID))
		elapsed := time.Since(start)
		require.GreaterOrEqual(t, elapsed, 500*time.Millisecond)
		require.Less(t, elapsed, 8*time.Second)
		reloaded, err := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusBudgetExceeded, reloaded.Status)
		evs := env.events("fuzz_completed")
		require.Len(t, evs, 1)
		require.Equal(t, "budget_exceeded", decodeEventPayload(t, evs[0])["status"])
		require.Empty(t, env.ingest.calls())
	})

	t.Run("stop_campaign_cancels_worker_cleanup_and_is_idempotent", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-stop", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		started := make(chan struct{})
		var canceled atomic.Bool
		env.runner.runFn = func(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
			close(started)
			<-ctx.Done()
			canceled.Store(true)
			return SandboxRunResult{}, ctx.Err()
		}
		campaign := env.startApprovedCampaign(CampaignRequest{
			EngagementID: env.engID, RunID: "run-stop", NodeID: "node-stop",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
		})
		done := make(chan error, 1)
		go func() { done <- env.svc.ExecuteCampaign(env.ctx, campaign.ID) }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("fake runner did not start")
		}
		require.NoError(t, env.svc.StopCampaign(env.ctx, campaign.ID))
		select {
		case execErr := <-done:
			require.NoError(t, execErr)
		case <-time.After(5 * time.Second):
			t.Fatal("ExecuteCampaign did not observe stop")
		}
		require.True(t, canceled.Load(), "worker must cancel the sandbox context on stop")
		reloaded, err := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusStopped, reloaded.Status)
		stoppedEvents := env.events("fuzz_stopped")
		require.Len(t, stoppedEvents, 1)
		stoppedPayload := requireAllowedEventKeys(t, stoppedEvents[0], map[string]bool{
			"campaign_id": true, "engagement_id": true, "run_id": true, "node_id": true, "status": true,
		})
		require.Equal(t, "stopped", stoppedPayload["status"])
		require.Len(t, env.events("fuzz_completed"), 1)
		require.Empty(t, env.ingest.calls())

		// Default budget runs with one CPU and network off.
		reqs := env.runner.requests()
		require.Len(t, reqs, 1)
		require.Equal(t, 1, reqs[0].Limits.CPUS)
		require.Equal(t, "none", reqs[0].NetworkMode)

		// Second stop is idempotent: same status, no extra event.
		require.NoError(t, env.svc.StopCampaign(env.ctx, campaign.ID))
		require.Len(t, env.events("fuzz_stopped"), 1)
	})

	t.Run("cap_reached_blocks_start_without_side_effects", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
			CapsJSON:          `{"max_actions":1}`,
			CampaignRulesJSON: `[{"id":"auto-fuzz","action_class":"fuzz_run","decision":"auto_allow"}]`,
			UpdatedAt:         env.base.now,
		}))
		asset := env.seedFuzzAsset("fuzz-cap", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		req := CampaignRequest{
			EngagementID: env.engID, RunID: "run-cap", NodeID: "node-cap",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
			Budget: Budget{FuzzTimeSeconds: 10},
		}
		first, err := env.svc.StartCampaign(env.ctx, req)
		require.NoError(t, err)
		require.NotEmpty(t, first.ID)
		require.Equal(t, 1, env.actionsUsed("run-cap"))

		second, err := env.svc.StartCampaign(env.ctx, req)
		require.Nil(t, second)
		require.ErrorIs(t, err, ErrCapReached)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		require.Equal(t, 1, env.countRows("fuzz_campaigns"))
		require.Equal(t, 1, env.actionsUsed("run-cap"))
		require.Equal(t, 0, env.countRows("approvals"))
		require.Empty(t, env.runner.requests())
		capEvents := env.events("cap_reached")
		require.Len(t, capEvents, 1)
		payload := decodeEventPayload(t, capEvents[0])
		require.Equal(t, "actions", payload["metric"])
		require.Equal(t, float64(1), payload["limit"])
		require.Equal(t, float64(2), payload["value"])
	})

	t.Run("nil_crash_ingestor_fails_before_runner", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-nil-ingestor", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		campaign := env.startApprovedCampaign(CampaignRequest{
			EngagementID: env.engID, RunID: "run-nil-ingest", NodeID: "node-nil-ingest",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
		})
		env.svc.CrashIngest = nil
		err := env.svc.ExecuteCampaign(env.ctx, campaign.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "crash ingestor")
		require.Empty(t, env.runner.requests())
		reloaded, getErr := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.FuzzCampaignStatusFailed, reloaded.Status)
	})

	t.Run("unavailable_start_and_execution_no_fake_crashes", func(t *testing.T) {
		// Disabled service.
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-disabled", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		baseReq := CampaignRequest{
			EngagementID: env.engID, RunID: "run-unavail", NodeID: "node-unavail",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
		}
		env.svc.Enabled = false
		campaign, err := env.svc.StartCampaign(env.ctx, baseReq)
		require.Nil(t, campaign)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Equal(t, 0, env.countRows("fuzz_campaigns"))
		require.Equal(t, 0, env.countRows("approvals"))
		require.Zero(t, env.actionsUsed("run-unavail"))
		require.Empty(t, env.runner.requests())
		require.Empty(t, env.runner.probes())
		evs := env.events("research_tool_unavailable")
		require.Len(t, evs, 1)
		require.Equal(t, "fuzz_disabled", decodeEventPayload(t, evs[0])["reason"])

		// Missing image env never calls probe/runner/approval.
		env.svc.Enabled = true
		t.Setenv("PWNIX_FUZZ_IMAGE_GO", "")
		campaign, err = env.svc.StartCampaign(env.ctx, baseReq)
		require.Nil(t, campaign)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Equal(t, 0, env.countRows("fuzz_campaigns"))
		require.Equal(t, 0, env.countRows("approvals"))
		require.Empty(t, env.runner.probes())
		evs = env.events("research_tool_unavailable")
		require.Len(t, evs, 2)
		require.Equal(t, "image_env_unset", decodeEventPayload(t, evs[1])["reason"])

		// Enabled but image probe fails with secret-shaped text: errors/events
		// never leak raw probe output.
		env2 := newFuzzTestEnv(t)
		asset2 := env2.seedFuzzAsset("fuzz-probe-fail", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness2 := env2.generateHarness(asset2.ID, "Parse", "go_fuzz")
		env2.runner.probeErr = errors.New("probe failed password=PROBESECRET999")
		campaign, err = env2.svc.StartCampaign(env2.ctx, CampaignRequest{
			EngagementID: env2.engID, RunID: "run-probe-fail", NodeID: "node-probe-fail",
			TargetSourceID: asset2.ID, HarnessArtifactID: harness2.ArtifactID, Engine: "go_fuzz",
		})
		require.Nil(t, campaign)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.NotContains(t, err.Error(), "PROBESECRET999")
		require.Equal(t, 0, env2.countRows("fuzz_campaigns"))
		require.Equal(t, 0, env2.countRows("approvals"))
		require.Empty(t, env2.runner.requests())
		evs = env2.events("research_tool_unavailable")
		require.Len(t, evs, 1)
		require.NotContains(t, evs[0].PayloadJSON, "PROBESECRET999")
		require.Equal(t, "image_unavailable", decodeEventPayload(t, evs[0])["reason"])

		// Enabled but image disappears before execution: queued campaign becomes
		// unavailable, records the tool event, and never calls the runner or
		// fabricates crashes.
		env3 := newFuzzTestEnv(t)
		asset3 := env3.seedFuzzAsset("fuzz-exec-unavail", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness3 := env3.generateHarness(asset3.ID, "Parse", "go_fuzz")
		now := env3.base.now
		budgetJSON, err := policy.CanonicalApprovalJSON(DefaultBudget())
		require.NoError(t, err)
		queued := domain.FuzzCampaign{
			ID: uuid.NewString(), EngagementID: env3.engID, NodeID: "node-exec-unavail",
			TargetSourceID: asset3.ID, HarnessArtifactID: harness3.ArtifactID,
			Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusQueued,
			BudgetJSON: string(budgetJSON), CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, env3.st.CreateFuzzCampaign(env3.ctx, queued))
		env3.runner.probeErr = errors.New("image missing password=EXECUTESECRET")
		err = env3.svc.ExecuteCampaign(env3.ctx, queued.ID)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.NotContains(t, err.Error(), "EXECUTESECRET")
		reloaded, getErr := env3.st.GetFuzzCampaign(env3.ctx, queued.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.FuzzCampaignStatusUnavailable, reloaded.Status)
		require.Empty(t, env3.runner.requests())
		require.Empty(t, env3.ingest.calls())
		unavailEvents := env3.events("research_tool_unavailable")
		require.Len(t, unavailEvents, 1)
		require.Equal(t, "image_unavailable", decodeEventPayload(t, unavailEvents[0])["reason"])
		require.NotContains(t, unavailEvents[0].PayloadJSON, "EXECUTESECRET")
		completed := env3.events("fuzz_completed")
		require.Len(t, completed, 1)
		require.Equal(t, "unavailable", decodeEventPayload(t, completed[0])["status"])
	})

	t.Run("runner_failure_marks_failed_redacted", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-runner-fail", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		env.runner.runErr = errors.New("remove container failed password=RUNNERSECRET123")
		campaign := env.startApprovedCampaign(CampaignRequest{
			EngagementID: env.engID, RunID: "run-runner-fail", NodeID: "node-runner-fail",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
		})
		err := env.svc.ExecuteCampaign(env.ctx, campaign.ID)
		require.Error(t, err)
		reloaded, getErr := env.st.GetFuzzCampaign(env.ctx, campaign.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.FuzzCampaignStatusFailed, reloaded.Status)
		require.NotContains(t, reloaded.Error, "RUNNERSECRET123")
		require.Empty(t, env.ingest.calls())
		evs := env.events("fuzz_completed")
		require.Len(t, evs, 1)
		require.Equal(t, "failed", decodeEventPayload(t, evs[0])["status"])
		require.NotContains(t, evs[0].PayloadJSON, "RUNNERSECRET123")
	})
}
