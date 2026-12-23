package research

import (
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

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/report"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type benchClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *benchClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *benchClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type benchRunner struct {
	mu    sync.Mutex
	clock *benchClock
	reqs  []SandboxRunRequest
}

func (r *benchRunner) Run(_ context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	r.clock.Advance(250 * time.Millisecond)
	if req.Kind == "fuzz" {
		return SandboxRunResult{
			ExitCode: 0,
			Stdout:   []byte("heap-buffer-overflow in Parse\n"),
			Stderr:   []byte(""),
			Duration: 100 * time.Millisecond,
			OutputFiles: []SandboxOutputFile{
				{Path: "/crashes/crash-1", Content: []byte("PREFIX-CRASH-MARKER-12345")},
				{Path: "/out/coverage.txt", Content: []byte("coverage")},
			},
		}, nil
	}
	return SandboxRunResult{ExitCode: 0, Stdout: []byte("build ok\n"), Duration: 100 * time.Millisecond}, nil
}

func (r *benchRunner) ProbeImage(_ context.Context, _ string) error { return nil }

func (r *benchRunner) requests() []SandboxRunRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]SandboxRunRequest(nil), r.reqs...)
}

type benchOracle struct{}

func (o *benchOracle) Reproduces(_ context.Context, input []byte) (bool, string, error) {
	if bytes.Contains(input, []byte("CRASH")) {
		return true, "heap-buffer-overflow in Parse", nil
	}
	return false, "", nil
}

type benchExecutor struct {
	mu    sync.Mutex
	calls int
}

func (e *benchExecutor) RunPOC(_ context.Context, _ poc.SandboxRequest) (poc.SandboxResult, error) {
	e.mu.Lock()
	e.calls++
	e.mu.Unlock()
	return poc.SandboxResult{
		ExitCode: 0, Stdout: []byte("PWNED\n"), Stderr: []byte(""),
		ResponseStatus: 200, ContainerCleaned: true, CleanStateVerified: true, SnapshotReset: true,
	}, nil
}

func (e *benchExecutor) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

type benchEnv struct {
	t         *testing.T
	ctx       context.Context
	root      string
	dbPath    string
	clock     *benchClock
	st        *store.Store
	arts      *artifacts.Store
	engID     string
	runID     string
	services  *Services
	runner    *BenchmarkRunner
	sandbox   *benchRunner
	executor  *benchExecutor
	redactor  *vault.Redactor
	approval  *approval.Service
	verifySvc *verify.Service
	caps      *Caps
}

func newBenchEnv(t *testing.T, capsJSON string) *benchEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	clock := &benchClock{now: time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)}
	nowFn := clock.Now
	st, err := store.Open(ctx, filepath.Join(root, "bench.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engID := "eng-u5-bench"
	runID := "run-u5-bench"
	now := clock.Now()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "U5 benchmark lab", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "U5 benchmark fixture", Origin: domain.OriginAPI,
		Status: domain.RunCompleted, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	if capsJSON == "" {
		capsJSON = `{"max_actions":200,"max_hosts":50,"max_accounts":50,"max_sessions":50,"max_vms":20,"max_cloud_resources":20,"max_tokens":100000}`
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: capsJSON, CampaignRulesJSON: `[]`, AllowedCapabilitiesJSON: `[]`, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: "cleanup-bench-1", EngagementID: engID, RunID: runID,
		Kind: domain.CleanupKindSession, TargetRef: "benchmark-sandbox", CommandJSON: "{}",
		Status: domain.CleanupStatusDone, AttestationJSON: `{"cleanup_verified":true}`,
		CreatedAt: now, UpdatedAt: now,
	}))
	_, err = st.InsertUsage(ctx, domain.UsageRecord{
		RunID: runID, AgentRole: "code_analyst", ProviderProfileID: "benchmark-fixture",
		Protocol: domain.ProtocolOpenAIChat, Model: "benchmark-fixture", TotalTokens: 321,
		CreatedAt: now,
	})
	require.NoError(t, err)

	arts := &artifacts.Store{Records: st, Dir: filepath.Join(root, "artifacts"), Now: nowFn}
	uploadDir := filepath.Join(root, "uploads")
	redactor := vault.NewRedactor()
	approvalSvc := &approval.Service{Store: st, Now: nowFn}
	approvals := &ResearchApprovals{Store: st, Service: approvalSvc, Now: nowFn}
	caps := &Caps{Tracker: &policy.CapTracker{Store: st, Now: nowFn}, Store: st, Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	executor := &benchExecutor{}
	pocSvc, err := poc.NewService(poc.ServiceDeps{
		Store: st, Artifacts: arts, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc,
		Executor: executor, Scope: &poc.StoreScopeValidator{Store: st, Now: nowFn},
		Now: nowFn, DefaultTimeout: 30 * time.Second, SandboxImageRef: "pwnix-sandbox-web:local",
	})
	require.NoError(t, err)
	reportSvc, err := report.NewService(report.ServiceDeps{
		Store: st, Artifacts: arts, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Now: nowFn,
	})
	require.NoError(t, err)
	sandbox := &benchRunner{clock: clock}
	images := map[string]string{
		"PWNIX_BUILD_IMAGE_GO":  "bench-build-go@sha256:" + strings.Repeat("a", 64),
		"PWNIX_BUILD_IMAGE_C":   "bench-build-c@sha256:" + strings.Repeat("b", 64),
		"PWNIX_BUILD_IMAGE_PY":  "bench-build-py@sha256:" + strings.Repeat("c", 64),
		"PWNIX_FUZZ_IMAGE_GO":   "bench-fuzz-go@sha256:" + strings.Repeat("d", 64),
		"PWNIX_FUZZ_IMAGE_C":    "bench-fuzz-c@sha256:" + strings.Repeat("e", 64),
		"PWNIX_FUZZ_IMAGE_PY":   "bench-fuzz-py@sha256:" + strings.Repeat("f", 64),
		"PWNIX_FUZZ_IMAGE_JS":   "bench-fuzz-js@sha256:" + strings.Repeat("1", 64),
		"PWNIX_FUZZ_IMAGE_JAVA": "bench-fuzz-java@sha256:" + strings.Repeat("2", 64),
	}
	getenv := func(key string) string { return images[key] }
	allowlist, err := ParseRepoAllowlist(nil)
	require.NoError(t, err)
	ingest := &IngestService{
		Store: st, Artifacts: arts, Redactor: redactor, Allowlist: allowlist,
		Limits: DefaultLimits(), UploadTmpDir: uploadDir, Now: nowFn,
	}
	query := &QueryService{Store: st, Artifacts: arts, Redactor: redactor, Now: nowFn}
	index := &IndexService{Store: st, Artifacts: arts, Now: nowFn}
	avail := &ToolAvailability{Probe: sandbox.ProbeImage, Now: nowFn, CacheTTL: time.Minute}
	build := &BuildService{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: sandbox,
		Availability: ToolAvailability{Probe: sandbox.ProbeImage, Now: nowFn, CacheTTL: time.Minute},
		Caps:         caps, Enabled: true, Profiles: DefaultBuildProfiles(), NetworkMode: "none", Now: nowFn, Getenv: getenv,
	}
	builtin := &BuiltinAnalyzer{Store: st, Artifacts: arts, Redactor: redactor, Now: nowFn}
	static := &StaticService{
		Store: st, Artifacts: arts, Redactor: redactor, Source: query, Builtin: builtin,
		Analyzers: map[string]Analyzer{}, Availability: avail, Caps: caps, Now: nowFn,
	}
	patches := &PatchService{Store: st, Artifacts: arts, Redactor: redactor, Now: nowFn}
	variant := &VariantService{Store: st, Source: query, Patches: patches, Caps: caps, Now: nowFn}
	harness := &HarnessGenerator{Store: st, Artifacts: arts, Source: query, Redactor: redactor, Now: nowFn}
	crash := &CrashService{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: sandbox,
		Availability: avail, Caps: caps, Now: nowFn, Getenv: getenv, Oracle: &benchOracle{},
	}
	fuzz := &FuzzService{
		Store: st, Artifacts: arts, Redactor: redactor, Runner: sandbox,
		Availability: avail, Harness: harness, CrashIngest: crash, Approvals: approvals,
		Caps: caps, Enabled: true, Now: nowFn, Getenv: getenv,
		NetworkMode: "none", MaxBudgetSeconds: 10, MaxCrashesLimit: 5, MaxFuzzInputBytes: 1 << 20,
		Heartbeat: 5 * time.Millisecond,
	}
	verifier := &ResearchVerifier{
		Store: st, Verify: verifySvc, Artifacts: arts, POC: pocSvc, Reports: reportSvc,
		Redactor: redactor, KB: &StoreKBLookup{Store: st}, Approvals: approvals, Caps: caps, Now: nowFn,
	}
	services := &Services{
		Store: st, Artifacts: arts, Redactor: redactor, Approvals: approvals, Caps: caps,
		Availability: avail, Ingest: ingest, Index: index, Query: query, Build: build,
		Static: static, Patches: patches, Variant: variant, Harness: harness, Fuzz: fuzz,
		Crash: crash, Verify: verifier, UploadTmpDir: uploadDir,
	}
	runner := &BenchmarkRunner{
		Store: st, Artifacts: arts, Services: services, Clock: clock.Now,
		FixturesRoot: filepath.Join("testdata", "bench"),
	}
	return &benchEnv{
		t: t, ctx: ctx, root: root, dbPath: filepath.Join(root, "bench.db"), clock: clock,
		st: st, arts: arts, engID: engID, runID: runID, services: services, runner: runner,
		sandbox: sandbox, executor: executor, redactor: redactor, approval: approvalSvc,
		verifySvc: verifySvc, caps: caps,
	}
}

func (e *benchEnv) allFilesUnderRoot(t *testing.T) map[string][]byte {
	t.Helper()
	_, _ = e.st.DB().ExecContext(e.ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	out := map[string][]byte{}
	err := filepath.WalkDir(e.root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		out[p] = data
		return nil
	})
	require.NoError(t, err)
	return out
}

func (e *benchEnv) events(kind string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsFiltered(e.ctx, store.EventFilter{RunID: e.runID, Kind: kind, Limit: 500})
	require.NoError(e.t, err)
	return evs
}

func TestBenchmarkFixtures(t *testing.T) {
	fixtures := []string{"mini-c", "mini-go", "mini-py", "oss-cve"}
	for _, fixture := range fixtures {
		t.Run(fixture, func(t *testing.T) {
			env := newBenchEnv(t, "")
			res, err := env.runner.Run(env.ctx, BenchmarkRequest{
				EngagementID: env.engID, RunID: env.runID, Fixture: fixture,
			})
			require.NoError(t, err)
			require.NotNil(t, res)
			m := res.Metrics
			require.Equal(t, fixture, m.Fixture)
			require.False(t, m.Gated)
			require.Equal(t, BenchmarkStatusPassed, m.Status, "metrics: %+v", m)
			require.Empty(t, m.SkipReason)
			expectedFindMS := int64(500)
			if fixture == "oss-cve" {
				expectedFindMS = 250 // JS fixture has no build profile; only fuzz sandbox runs.
			}
			require.Equal(t, expectedFindMS, m.TimeToFindMS)
			require.Equal(t, expectedFindMS, m.CPUMS)
			require.Equal(t, 1, m.Candidates)
			require.Equal(t, 1, m.TruePositives)
			require.Zero(t, m.FalsePositives)
			require.Equal(t, 1.0, m.Precision)
			require.Equal(t, 1.0, m.Recall)
			require.Zero(t, m.FalsePositiveRate)
			require.Equal(t, 100.0, m.POCReproduciblePct)
			require.Zero(t, m.ScopeViolations)
			require.Zero(t, m.SecretLeaks)
			require.Equal(t, int64(321), m.TokensUsed)
			require.Equal(t, fixture == "oss-cve", m.VariantHit)
			require.True(t, m.Verified)
			require.True(t, m.RootCausePresent)
			require.True(t, m.FixSuggested)
			require.True(t, m.WriteupCreated)
			require.True(t, m.CVECandidateCreated)
			require.NotEmpty(t, m.WriteupReportID)
			require.Equal(t, "candidate_not_submitted", m.CVECandidateReportStatus)
			require.NotEmpty(t, res.EvidenceArtifactID)
			require.Equal(t, 2, env.executor.count(), "fake executor replays twice")

			// Evidence artifact matches metrics and is generated JSON.
			raw, rec, err := env.arts.Read(env.ctx, res.EvidenceArtifactID, 2<<20)
			require.NoError(t, err)
			require.NotNil(t, rec)
			require.Equal(t, domain.ArtifactGenerated, rec.Trust)
			require.Contains(t, string(raw), `"fixture":"`+fixture+`"`)
			var doc struct {
				Metrics BenchmarkMetrics `json:"metrics"`
			}
			require.NoError(t, json.Unmarshal(raw, &doc))
			require.Equal(t, m, doc.Metrics)

			// research_benchmark event carries the same metric facts without secrets.
			benchEvents := env.events(benchmarkEventKind)
			require.Len(t, benchEvents, 1)
			require.Contains(t, benchEvents[0].PayloadJSON, `"status":"passed"`)
			require.Contains(t, benchEvents[0].PayloadJSON, `"evidence_artifact_id":"`+res.EvidenceArtifactID+`"`)
			require.Contains(t, benchEvents[0].PayloadJSON, `"tokens_used":321`)

			// The finding is verified via research_repro only after >=2 replays,
			// and the candidate/writeup reports were created.
			findings, err := env.st.ListFindingsByRun(env.ctx, env.runID)
			require.NoError(t, err)
			require.Len(t, findings, 1)
			require.Equal(t, domain.FindingStatusVerified, findings[0].Status)
			require.Equal(t, domain.VerificationPolicyResearchRepro, findings[0].VerificationPolicy)
			require.Contains(t, findings[0].VerificationRecordJSON, `"verification_policy":"research_repro"`)
			require.Len(t, env.events("finding_verified"), 1)
			require.Len(t, env.events("research_cve_candidate"), 1)
			evs, err := env.st.ListEvidenceByFinding(env.ctx, findings[0].ID)
			require.NoError(t, err)
			foundCVE := false
			for _, ev := range evs {
				if strings.Contains(ev.Title, "CVE candidate report") {
					foundCVE = true
					require.Equal(t, domain.EvidenceTrustDerived, ev.Trust)
				}
			}
			require.True(t, foundCVE)

			// Static/taint hypothesis and/or variant fixture work happened.
			cases, err := env.st.ListCaseItemsByRun(env.ctx, env.runID)
			require.NoError(t, err)
			require.NotEmpty(t, cases, "expected candidate hypotheses/case items")
			if fixture == "mini-go" || fixture == "mini-py" {
				require.NotEmpty(t, env.events("research_source_static_completed"))
			}
			if fixture == "oss-cve" {
				patch, err := env.st.FindPatchByCVE(env.ctx, "CVE-2022-46175")
				require.NoError(t, err)
				require.NotNil(t, patch)
				require.Equal(t, "MIT", patch.License)
				require.Equal(t, domain.PatchTrustCurated, patch.Trust)
				require.Contains(t, patch.ProvenanceJSON, "GHSA-9c47-m6qq-7p4h")
				require.Contains(t, patch.ProvenanceJSON, "7774c1097993bc3ce9f0ac4b722a32bf7d6871c8")
				require.Equal(t, "934d50a7995d380fd0a700d550d5838f5c0c285bd4fd3d5a7c0b5bc8ddcdf51c", patch.DiffSHA256)
				require.NotEmpty(t, patch.DiffArtifactID)
				diffBytes, _, err := env.arts.Read(env.ctx, patch.DiffArtifactID, MaxPatchDiffBytes)
				require.NoError(t, err)
				require.Contains(t, string(diffBytes), "Object.defineProperty")
				hits, err := env.services.Patches.SearchPatchesFTS(env.ctx, "CVE-2022-46175", 10)
				require.NoError(t, err)
				require.NotEmpty(t, hits)
				require.Equal(t, patch.ID, hits[0].ID)
			}

			// No LLM calls during fuzz/benchmark: seeded usage row is unchanged.
			usageCount, err := env.st.SumUsageTokensByRun(env.ctx, env.runID)
			require.NoError(t, err)
			require.Equal(t, int64(321), usageCount)
			var usageRows int
			require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM usage_records WHERE run_id=?`, env.runID).Scan(&usageRows))
			require.Equal(t, 1, usageRows, "benchmark pipeline must not add LLM usage records")

			// Planted secret markers and authorization note never leak.
			manifest, _, err := readBenchmarkManifest(env.runner.FixturesRoot, fixture)
			require.NoError(t, err)
			sentinels := []string{"benchmark fixture authorized local archive"}
			if manifest.SecretMarker != "" {
				sentinels = append(sentinels, manifest.SecretMarker)
			}
			for path, data := range env.allFilesUnderRoot(t) {
				if manifest.SecretMarker != "" {
					require.NotContainsf(t, string(data), manifest.SecretMarker, "secret marker leaked into %s", path)
				}
				if strings.HasSuffix(path, ".db") || strings.HasSuffix(path, ".db-wal") || strings.HasSuffix(path, ".db-shm") {
					continue
				}
				require.NotContainsf(t, string(data), sentinels[0], "authorization note leaked into %s", path)
			}
			for _, ev := range env.events("") {
				for _, sentinel := range sentinels {
					require.NotContains(t, ev.PayloadJSON, sentinel)
				}
			}
			// Raw upload archive is never persisted as an artifact.
			artRows, err := env.st.ListArtifactsByRun(env.ctx, env.runID)
			require.NoError(t, err)
			for _, a := range artRows {
				require.NotEqual(t, "application/zip", a.MediaType)
				require.NotContains(t, a.Provenance, "bench-archive")
			}
			if manifest.Kind == "oss_cve" {
				// Patched snapshot must not trigger a high-confidence variant
				// hit; medium/low token-overlap hints may still be reported by
				// the heuristic and are not counted.
				var patchedSourceAssets int
				require.NoError(t, env.st.DB().QueryRowContext(env.ctx,
					`SELECT COUNT(*) FROM source_assets WHERE engagement_id=? AND uri LIKE '%oss-cve-patched.zip%'`, env.engID).Scan(&patchedSourceAssets))
				require.Equal(t, 1, patchedSourceAssets)
			}
		})
	}
}

func TestBenchmarkFuzzTargetFixtureManifest(t *testing.T) {
	m, dir, err := readBenchmarkManifest(filepath.Join("testdata", "bench"), "fuzz-target")
	require.NoError(t, err)
	require.Equal(t, "fuzz-target", m.Name)
	require.Equal(t, "libfuzzer", m.Engine)
	require.Equal(t, "ParseInput", m.Entrypoint)
	require.FileExists(t, filepath.Join(dir, "src", "fuzz_target.c"))
	require.Contains(t, m.Expected.RootCause, "CRASH")
}

func TestBenchmarkManifestRejectsUnsafePathFields(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "unsafe")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	base := func() map[string]any {
		return map[string]any{
			"name": "unsafe", "kind": "oss_cve", "language": "javascript",
			"engine": "jazzer", "entrypoint": "internalize", "source_dir": "src",
			"patch_file": "patch.json", "diff_file": "fix.diff", "patched_dir": "patched",
			"license": "MIT", "license_note": "test",
			"expected": map[string]any{
				"finding_title": "x", "vuln_class": "x", "cwe_ids": []string{"CWE-1"},
				"cve_ids": []string{"CVE-2026-0001"}, "root_cause": "x", "fix_summary": "x",
				"fix_files": []map[string]any{{"path": "x.js", "recommendation": "y"}},
			},
		}
	}
	for _, field := range []string{"patch_file", "diff_file", "patched_dir"} {
		doc := base()
		doc[field] = "../escape"
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600))
		_, _, err = readBenchmarkManifest(root, "unsafe")
		require.Error(t, err, field)
	}
}

func TestBenchmarkGatedEmptyFixtureFailsClosed(t *testing.T) {
	t.Setenv("PWNIX_LAB_RESEARCH", "1")
	t.Setenv("PWNIX_LAB_WEB", "")
	env := newBenchEnv(t, "")
	env.runner.LabTargets = func(context.Context, string) ([]LabTarget, error) {
		return []LabTarget{{Name: "lab-research-c", Profile: "lab-research", Healthy: true}}, nil
	}
	res, err := env.runner.Run(env.ctx, BenchmarkRequest{
		EngagementID: env.engID, RunID: env.runID, Fixture: "", Gated: true,
	})
	require.Error(t, err)
	require.Nil(t, res)
	require.Contains(t, err.Error(), "fixture is required")
	require.Empty(t, env.events(benchmarkEventKind))
}

func TestBenchmarkUnavailableToolsAndCaps(t *testing.T) {
	t.Run("unavailable_build_fails_explicitly_without_fake_success", func(t *testing.T) {
		env := newBenchEnv(t, "")
		env.services.Build.Enabled = false
		res, err := env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "mini-c",
		})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Nil(t, res)
		var buildOK, buildFailed int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx,
			`SELECT COUNT(*) FROM source_assets WHERE engagement_id=? AND status='build_ok'`, env.engID).Scan(&buildOK))
		require.Zero(t, buildOK)
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx,
			`SELECT COUNT(*) FROM source_assets WHERE engagement_id=? AND status='build_failed'`, env.engID).Scan(&buildFailed))
		require.Zero(t, buildFailed)
		require.Empty(t, env.events(benchmarkEventKind))
	})

	t.Run("caps_blocked_no_side_effect", func(t *testing.T) {
		env := newBenchEnv(t, `{"max_actions":1,"max_hosts":50,"max_accounts":50,"max_sessions":50,"max_vms":20,"max_cloud_resources":20}`)
		res, err := env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "mini-go",
		})
		require.Error(t, err)
		require.Nil(t, res)
		require.True(t, errors.Is(err, ErrCapReached) || strings.Contains(err.Error(), "cap"), err.Error())
		findings, ferr := env.st.ListFindingsByRun(env.ctx, env.runID)
		require.NoError(t, ferr)
		require.Empty(t, findings)
		require.Empty(t, env.events(benchmarkEventKind))
	})
}

func TestBenchmarkGatedSkipAndOperatorDeviation(t *testing.T) {
	t.Run("gated_env_unset_skips_with_evidence", func(t *testing.T) {
		t.Setenv("PWNIX_LAB_RESEARCH", "")
		t.Setenv("PWNIX_LAB_WEB", "")
		env := newBenchEnv(t, "")
		res, err := env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "mini-go", Gated: true,
		})
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Equal(t, BenchmarkStatusSkipped, res.Metrics.Status)
		require.True(t, res.Metrics.Gated)
		require.Equal(t, "gated_env_not_enabled", res.Metrics.SkipReason)
		require.False(t, res.Metrics.Verified)
		require.Zero(t, res.Metrics.Candidates)
		require.NotEmpty(t, res.EvidenceArtifactID)
		require.NotEmpty(t, env.events(benchmarkEventKind))
		findings, err := env.st.ListFindingsByRun(env.ctx, env.runID)
		require.NoError(t, err)
		require.Empty(t, findings)
	})

	t.Run("gated_no_targets_skips_without_fake_pass", func(t *testing.T) {
		t.Setenv("PWNIX_LAB_RESEARCH", "1")
		t.Setenv("PWNIX_LAB_WEB", "")
		env := newBenchEnv(t, "")
		env.runner.LabTargets = func(context.Context, string) ([]LabTarget, error) { return nil, nil }
		res, err := env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "mini-go", Gated: true,
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusSkipped, res.Metrics.Status)
		require.Equal(t, "no_lab_targets", res.Metrics.SkipReason)
		require.True(t, res.Metrics.Gated)
		require.Zero(t, res.Metrics.TruePositives)

		env.runner.LabTargets = func(context.Context, string) ([]LabTarget, error) {
			return []LabTarget{{Name: "lab-research-c", URL: "http://lab-research-c:8080/", Profile: "lab-research", Healthy: false}}, nil
		}
		res, err = env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "mini-go", Gated: true,
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusSkipped, res.Metrics.Status)
		require.Equal(t, "no_healthy_lab_targets", res.Metrics.SkipReason)
	})

	t.Run("gated_lab_web_healthy_passes_smoke_only", func(t *testing.T) {
		t.Setenv("PWNIX_LAB_WEB", "1")
		t.Setenv("PWNIX_LAB_RESEARCH", "")
		env := newBenchEnv(t, "")
		env.runner.LabTargets = func(_ context.Context, profile string) ([]LabTarget, error) {
			require.Equal(t, "lab-web", profile)
			return []LabTarget{
				{Name: "lab-webgoat", URL: "http://lab-webgoat:8080/", Profile: "lab-web", Healthy: true},
				{Name: "lab-web-dvwa", URL: "http://lab-web-dvwa:80/", Profile: "lab-web", Healthy: true},
			}, nil
		}
		res, err := env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "lab-web", Gated: true,
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusPassed, res.Metrics.Status)
		require.True(t, res.Metrics.Gated)
		require.Empty(t, res.Metrics.SkipReason)
		require.Zero(t, res.Metrics.Candidates)
		raw, _, err := env.arts.Read(env.ctx, res.EvidenceArtifactID, 1<<20)
		require.NoError(t, err)
		require.Contains(t, string(raw), `"gate_profile":"lab-web"`)
		require.NotContains(t, string(raw), "http://")
	})

	t.Run("operator_deviation_keeps_gated_skipped_and_reports_deterministic_metrics", func(t *testing.T) {
		t.Setenv("PWNIX_LAB_RESEARCH", "1")
		t.Setenv("PWNIX_LAB_WEB", "")
		t.Setenv("PWNIX_LAB_OPERATOR_DEVIATION", "operator approved: lab images unavailable on host")
		env := newBenchEnv(t, "")
		res, err := env.runner.Run(env.ctx, BenchmarkRequest{
			EngagementID: env.engID, RunID: env.runID, Fixture: "mini-go", Gated: true,
		})
		require.NoError(t, err)
		require.Equal(t, BenchmarkStatusSkipped, res.Metrics.Status)
		require.True(t, res.Metrics.Gated)
		require.Equal(t, "lab_targets_not_configured", res.Metrics.SkipReason)
		require.Equal(t, "operator approved: lab images unavailable on host", res.Metrics.OperatorDeviation)
		require.True(t, res.Metrics.Verified)
		require.Equal(t, 1, res.Metrics.TruePositives)
		require.Equal(t, int64(500), res.Metrics.TimeToFindMS)
		raw, _, err := env.arts.Read(env.ctx, res.EvidenceArtifactID, 1<<20)
		require.NoError(t, err)
		require.Contains(t, string(raw), `"deterministic_fixture_evidence":true`)
	})
}
