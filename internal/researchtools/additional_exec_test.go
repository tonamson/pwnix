package researchtools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

type additionalDifferentialClient struct{}

func (c *additionalDifferentialClient) Do(_ context.Context, req research.HTTPRequest) (research.HTTPResponse, error) {
	if strings.HasSuffix(req.URL, "/test") {
		return research.HTTPResponse{Status: 500, Headers: map[string]string{"Content-Type": "text/plain"}, Body: []byte("test-body")}, nil
	}
	return research.HTTPResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: []byte("base-body")}, nil
}

type additionalFakeRunner struct {
	mu       sync.Mutex
	reqs     []research.SandboxRunRequest
	probes   []string
	probeErr error
	res      research.SandboxRunResult
	runErr   error
}

func (r *additionalFakeRunner) Run(_ context.Context, req research.SandboxRunRequest) (research.SandboxRunResult, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	res, err := r.res, r.runErr
	r.mu.Unlock()
	return res, err
}

func (r *additionalFakeRunner) ProbeImage(_ context.Context, image string) error {
	r.mu.Lock()
	r.probes = append(r.probes, image)
	err := r.probeErr
	r.mu.Unlock()
	return err
}

func (r *additionalFakeRunner) runCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func additionalPinnedImage(name string) string {
	sum := sha256.Sum256([]byte("additional-research-test:" + name))
	return name + "@sha256:" + hex.EncodeToString(sum[:])
}

type additionalTestEnv struct {
	*toolsEnv
	caps         *research.Caps
	runner       *additionalFakeRunner
	build        *research.BuildService
	static       *research.StaticService
	patches      *research.PatchService
	variant      *research.VariantService
	crash        *research.CrashService
	fuzz         *research.FuzzService
	hypothesis   *research.HypothesisService
	differential *research.DifferentialService
	verifySvc    *verify.Service
	verify       *research.ResearchVerifier
	approvals    *approval.Service
	oast         *research.OASTAdapter
	getenv       func(string) string
}

func (e *additionalTestEnv) newBuildService(enabled bool) *research.BuildService {
	clock := func() time.Time { return e.now }
	return &research.BuildService{
		Store: e.st, Artifacts: e.arts, Redactor: e.exec.redactor(), Runner: e.runner,
		Availability: research.ToolAvailability{Probe: e.runner.ProbeImage, Now: clock, CacheTTL: time.Minute},
		Caps:         e.caps, Enabled: enabled, Profiles: research.DefaultBuildProfiles(),
		NetworkMode: "none", Now: clock, Getenv: e.getenv,
	}
}

func newAdditionalTestEnv(t *testing.T) *additionalTestEnv {
	t.Helper()
	base := newToolsEnv(t)
	base.exec.Artifacts = base.arts
	base.seedRoleRun("run-1")
	red := base.exec.redactor()
	clock := func() time.Time { return base.now }
	caps := &research.Caps{Tracker: &policy.CapTracker{Store: base.st, Now: clock}, Store: base.st, Now: clock}
	for _, engID := range []string{base.engID, base.otherEng} {
		require.NoError(t, base.st.UpsertEngagementPolicy(base.ctx, domain.EngagementPolicy{
			EngagementID:      engID,
			ApprovalMode:      domain.ApprovalModeRiskBased,
			AllowedPacksTools: []string{"research", policy.PackCVEResearch},
			CapsJSON:          `{"max_actions":100,"max_hosts":10,"max_accounts":10,"max_sessions":5,"max_vms":2,"max_cloud_resources":5,"time_box_minutes":10,"max_tokens":1000}`,
			UpdatedAt:         base.now,
		}))
	}
	runner := &additionalFakeRunner{res: research.SandboxRunResult{
		ExitCode: 0, Stdout: []byte("build ok\n"), Stderr: []byte(""), Duration: 5 * time.Millisecond,
	}}
	avail := research.ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: time.Minute}
	images := map[string]string{
		"PWNIX_BUILD_IMAGE_GO": additionalPinnedImage("golang"),
		"PWNIX_BUILD_IMAGE_C":  additionalPinnedImage("gcc"),
		"PWNIX_BUILD_IMAGE_PY": additionalPinnedImage("python"),
		"PWNIX_FUZZ_IMAGE_GO":  additionalPinnedImage("fuzz-go"),
		"PWNIX_FUZZ_IMAGE_C":   additionalPinnedImage("fuzz-c"),
		"PWNIX_FUZZ_IMAGE_PY":  additionalPinnedImage("fuzz-py"),
		"PWNIX_FUZZ_IMAGE_JS":  additionalPinnedImage("fuzz-js"),
	}
	getenv := func(key string) string { return images[key] }
	build := &research.BuildService{
		Store: base.st, Artifacts: base.arts, Redactor: red, Runner: runner,
		Availability: research.ToolAvailability{Probe: runner.ProbeImage, Now: clock, CacheTTL: time.Minute},
		Caps:         caps, Enabled: true,
		Profiles: research.DefaultBuildProfiles(), NetworkMode: "none", Now: clock, Getenv: getenv,
	}
	static := &research.StaticService{
		Store: base.st, Artifacts: base.arts, Redactor: red, Source: base.query,
		Builtin:      &research.BuiltinAnalyzer{Store: base.st, Artifacts: base.arts, Redactor: red, Now: clock},
		Analyzers:    map[string]research.Analyzer{},
		Availability: &avail, Caps: caps, Now: clock,
	}
	patches := &research.PatchService{Store: base.st, Artifacts: base.arts, Redactor: red, Now: clock}
	variant := &research.VariantService{Store: base.st, Source: base.query, Patches: patches, Caps: caps, Now: clock}
	crash := &research.CrashService{Store: base.st, Artifacts: base.arts, Redactor: red, Caps: caps, Now: clock, Getenv: getenv}
	harnessGen := &research.HarnessGenerator{Store: base.st, Artifacts: base.arts, Source: base.query, Redactor: red, Now: clock}
	fuzz := &research.FuzzService{
		Store: base.st, Artifacts: base.arts, Redactor: red, Runner: runner,
		Availability: &avail, Harness: harnessGen, CrashIngest: crash,
		Approvals: &research.ResearchApprovals{Store: base.st, Now: clock}, Caps: caps,
		Enabled: true, Now: clock, Getenv: getenv, NetworkMode: "none",
		MaxBudgetSeconds: 60, MaxCrashesLimit: 10, MaxFuzzInputBytes: 1 << 20,
		Heartbeat: 5 * time.Millisecond,
	}
	approvalSvc := &approval.Service{Store: base.st, Now: clock}
	approvals := &research.ResearchApprovals{Store: base.st, Service: approvalSvc, Now: clock}
	fuzz.Approvals = approvals
	hypothesis := &research.HypothesisService{Store: base.st, Caps: caps, Approvals: approvals, Redactor: red, Now: clock}
	verifySvc := &verify.Service{Store: base.st, Now: clock, MinLabReplays: 1}
	verifier := &research.ResearchVerifier{Store: base.st, Verify: verifySvc, Artifacts: base.arts, Redactor: red, KB: &research.StoreKBLookup{Store: base.st}, Approvals: approvals, Caps: caps, Now: clock}
	oast := &research.OASTAdapter{Store: base.st, Artifacts: base.arts, Redactor: red, Caps: caps, Approvals: approvals, Now: clock}
	differential := &research.DifferentialService{
		Store: base.st, Artifacts: base.arts, Redactor: red,
		Client: &additionalDifferentialClient{}, Approvals: approvals, Caps: caps, Now: clock,
	}
	base.exec.Build = build
	base.exec.Static = static
	base.exec.Patches = patches
	base.exec.Variant = variant
	base.exec.Crash = crash
	base.exec.Fuzz = fuzz
	base.exec.Hypothesis = hypothesis
	base.exec.Differential = differential
	base.exec.Verify = verifier
	base.exec.VerifyService = verifySvc
	base.exec.OAST = oast
	base.exec.Caps = caps
	return &additionalTestEnv{
		toolsEnv: base, caps: caps, runner: runner, build: build, static: static,
		patches: patches, variant: variant, crash: crash, fuzz: fuzz,
		hypothesis: hypothesis, differential: differential,
		verifySvc: verifySvc, verify: verifier, approvals: approvalSvc, oast: oast,
		getenv: getenv,
	}
}

func (e *additionalTestEnv) seedArtifact(path string, data []byte) string {
	e.t.Helper()
	art, err := e.arts.Put(e.ctx, "run-1", path, domain.ArtifactUntrusted, "text/plain", data)
	require.NoError(e.t, err)
	return art.ID
}

func (e *additionalTestEnv) seedPatch(title string) *domain.PatchRecord {
	e.t.Helper()
	diff := []byte("diff --git a/c/copy.c b/c/copy.c\n--- a/c/copy.c\n+++ b/c/copy.c\n@@ -1,3 +1,4 @@\n int main() {\n-    char *bad = strcpy(dst, src);\n+    char *good = strncpy(dst, src, 63);\n }\n+// note " + uuid.NewString() + "\n")
	artID := e.seedArtifact("patch-diff", diff)
	sum := sha256.Sum256(diff)
	rec := domain.PatchRecord{
		ID: "patch-" + uuid.NewString(), CVEID: "CVE-2026-0042", Source: "fixture",
		Title: title, RepoURL: "https://example.invalid/repo", License: "MIT",
		LicenseNote: "fixture", Trust: "untrusted", PatchRef: "main",
		DiffSHA256: hex.EncodeToString(sum[:]), DiffArtifactID: artID,
		ProvenanceJSON: `{"source":"test"}`, CreatedAt: e.now, UpdatedAt: e.now,
	}
	inserted, _, err := e.st.ImportPatchIfNew(e.ctx, rec)
	require.NoError(e.t, err)
	return &inserted
}

func (e *additionalTestEnv) seedCampaignCrash() (string, string) {
	e.t.Helper()
	campaign := domain.FuzzCampaign{
		ID: "camp-" + uuid.NewString(), EngagementID: e.engID, NodeID: "node-1",
		TargetSourceID: e.assetID, HarnessArtifactID: "harness-1",
		Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusCompleted,
		BudgetJSON:   `{"fuzz_time_seconds":10,"cpus":1,"memory_bytes":67108864,"max_crashes":10,"max_input_bytes":1048576}`,
		CoverageJSON: "{}", CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFuzzCampaign(e.ctx, campaign))
	inputArt := e.seedArtifact("crash-input", []byte("AAAA"))
	crash := domain.FuzzCrash{
		ID: "crash-" + uuid.NewString(), CampaignID: campaign.ID, EngagementID: e.engID,
		StackHash: strings.Repeat("b", 64), CrashInputArtifactID: inputArt,
		TriageJSON: `{"summary":"heap overflow","fault_class":"heap-buffer-overflow","frames":["parse_chunk parser.c:42"]}`,
		Status:     domain.FuzzCrashStatusNew, CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFuzzCrash(e.ctx, crash))
	return campaign.ID, crash.ID
}

func (e *additionalTestEnv) seedFindingAndPoC(policyName string) (*domain.Finding, *domain.POC, string) {
	e.t.Helper()
	findingID := "finding-" + uuid.NewString()
	finding := domain.Finding{
		ID: findingID, EngagementID: e.engID, RunID: "run-1", NodeID: "node-1",
		Title: "Heap overflow in parser", Severity: domain.SeverityHigh,
		Status: domain.FindingStatusCandidate, VerificationPolicy: policyName,
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateFinding(e.ctx, finding))
	scriptArtID := e.seedArtifact("poc-script", []byte("print('PWNED')\n"))
	poc := domain.POC{
		ID: "poc-" + uuid.NewString(), FindingID: findingID, Title: "parser PoC",
		Language: domain.POCLanguagePython, ScriptArtifactID: scriptArtID,
		Entrypoint: "poc.py", ExpectedCheckJSON: `{"kind":"stdout_contains","value":"PWNED"}`,
		Status: domain.POCStatusDraft, CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreatePOC(e.ctx, poc))
	storedFinding, err := e.st.GetFinding(e.ctx, findingID)
	require.NoError(e.t, err)
	return storedFinding, &poc, scriptArtID
}

func (e *additionalTestEnv) actionsUsed(runID string) int {
	e.t.Helper()
	n, err := e.st.GetCapCounter(e.ctx, e.engID, runID, domain.CapMetricActions)
	require.NoError(e.t, err)
	return n
}

func (e *additionalTestEnv) capsUsed(runID, metric string) int {
	e.t.Helper()
	n, err := e.st.GetCapCounter(e.ctx, e.engID, runID, metric)
	require.NoError(e.t, err)
	return n
}

func TestAdditionalResearchToolsNilDepsFailClosed(t *testing.T) {
	exec := &Default{}
	validArgs := map[string]map[string]any{
		ToolResearchSourceBuild:      {"engagement_id": "e", "source_asset_id": "a"},
		ToolResearchStaticScan:       {"engagement_id": "e", "source_asset_id": "a"},
		ToolResearchPatchSearch:      {"engagement_id": "e", "query": "x"},
		ToolResearchVariantAnalyze:   {"engagement_id": "e", "source_asset_id": "a", "patch_id": "p"},
		ToolResearchFuzzRun:          {"engagement_id": "e", "source_asset_id": "a", "harness_artifact_id": "h", "engine": "go_fuzz"},
		ToolResearchCrashTriage:      {"engagement_id": "e", "campaign_id": "c", "crash_id": "x"},
		ToolResearchExperimentRun:    {"engagement_id": "e", "kind": "generic"},
		ToolResearchOASTSession:      {"engagement_id": "e", "op": "start"},
		ToolResearchOASTInteractions: {"engagement_id": "e", "session_id": "s"},
		ToolResearchVerifySubmit:     {"engagement_id": "e", "finding_id": "f", "poc_artifact_id": "p"},
		ToolResearchCandidateReport:  {"engagement_id": "e", "kind": "cve_candidate"},
	}
	roles := map[string]string{
		ToolResearchSourceBuild: RoleCodeAnalyst, ToolResearchStaticScan: RoleCodeAnalyst,
		ToolResearchPatchSearch: RoleCodeAnalyst, ToolResearchVariantAnalyze: RoleCodeAnalyst,
		ToolResearchFuzzRun: RoleVulnResearcher, ToolResearchCrashTriage: RoleVulnResearcher,
		ToolResearchExperimentRun: RoleVulnResearcher, ToolResearchOASTSession: RoleRecon,
		ToolResearchOASTInteractions: RoleRecon, ToolResearchVerifySubmit: RolePOCVerifier,
		ToolResearchCandidateReport: RoleVulnResearcher,
	}
	for name, args := range validArgs {
		raw, err := json.Marshal(args)
		require.NoError(t, err)
		res, err := exec.Execute(context.Background(), Request{
			ToolName: name, EngagementID: "e", RunID: "run-1", NodeID: "node-1",
			Role: roles[name], Args: raw,
		})
		require.Error(t, err, name)
		require.Empty(t, res.Output, name)
		require.False(t, strings.Contains(res.Output, `"status":"ok"`), name)
	}
}

func TestAdditionalResearchToolsRoleAndScopeDenials(t *testing.T) {
	env := newAdditionalTestEnv(t)
	deniedRoles := []struct {
		tool string
		role string
		args map[string]any
	}{
		{ToolResearchSourceBuild, RoleSupervisor, map[string]any{"engagement_id": env.engID, "source_asset_id": env.assetID}},
		{ToolResearchSourceBuild, RolePOCVerifier, map[string]any{"engagement_id": env.engID, "source_asset_id": env.assetID}},
		{ToolResearchFuzzRun, RoleCodeAnalyst, map[string]any{"engagement_id": env.engID, "source_asset_id": env.assetID, "harness_artifact_id": "h", "engine": "go_fuzz"}},
		{ToolResearchVerifySubmit, RoleVulnResearcher, map[string]any{"engagement_id": env.engID, "finding_id": "f", "poc_artifact_id": "p"}},
		{ToolResearchCandidateReport, RoleCodeAnalyst, map[string]any{"engagement_id": env.engID, "kind": "cve_candidate"}},
		{ToolResearchOASTSession, RoleCodeAnalyst, map[string]any{"engagement_id": env.engID, "op": "status", "session_id": "s"}},
	}
	for _, tc := range deniedRoles {
		_, err := env.call(tc.tool, tc.role, tc.args)
		require.ErrorIs(t, err, ErrRoleDenied, "%s %s", tc.tool, tc.role)
	}
	// source_* role matrix unchanged.
	_, err := env.call(ToolSourceSearch, RolePOCVerifier, map[string]any{"asset_id": env.assetID, "query": "strcpy"})
	require.ErrorIs(t, err, ErrRoleDenied)

	// Mismatched engagement argument vs request engagement.
	_, err = env.callWith(env.exec, ToolResearchSourceBuild, env.engID, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.otherEng, "source_asset_id": env.assetID,
	})
	require.ErrorIs(t, err, ErrScopeDenied)

	// Cross-engagement source asset.
	otherAsset := domain.SourceAsset{
		ID: "other-asset", EngagementID: env.otherEng, Kind: domain.SourceKindArchive,
		URI: "archive:other", Status: domain.SourceStatusIndexed, MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateSourceAsset(env.ctx, otherAsset))
	_, err = env.call(ToolResearchSourceBuild, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": otherAsset.ID,
	})
	require.ErrorIs(t, err, ErrScopeDenied)

	// Required run scope for fuzz/experiment; missing or foreign run denied.
	_, err = env.callWith(env.exec, ToolResearchFuzzRun, env.engID, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID, "harness_artifact_id": "h", "engine": "go_fuzz",
	})
	require.Error(t, err)
	require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
		ID: "run-other", EngagementID: env.otherEng, Goal: "other", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: env.now,
	}))
	req := Request{
		ToolName: ToolResearchFuzzRun, EngagementID: env.engID, RunID: "run-other", NodeID: "node-1",
		Role: RoleVulnResearcher,
		Args: json.RawMessage(`{"engagement_id":"` + env.engID + `","source_asset_id":"` + env.assetID + `","harness_artifact_id":"h","engine":"go_fuzz"}`),
	}
	_, err = env.exec.Execute(env.ctx, req)
	require.ErrorIs(t, err, ErrScopeDenied)
}

func TestAdditionalResearchToolPatchSearchReadOnlyRedactionNoCaps(t *testing.T) {
	env := newAdditionalTestEnv(t)
	patch := env.seedPatch("strcpy overflow password=" + toolSentinelPassword)
	res, err := env.call(ToolResearchPatchSearch, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "query": "strcpy", "cve_id": "cve-2026-0042", "limit": 5,
	})
	require.NoError(t, err)
	require.NotContains(t, res.Output, toolSentinelPassword)
	require.NotContains(t, res.Output, "password=")
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data struct {
		Hits []map[string]any `json:"hits"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Len(t, data.Hits, 1)
	require.Equal(t, patch.ID, data.Hits[0]["id"])
	require.Equal(t, "CVE-2026-0042", data.Hits[0]["cve_id"])
	require.Zero(t, env.actionsUsed("run-1"), "read-only patch search must not consume actions")
	// Unknown CVE filter yields an empty bounded list, not a fake hit.
	res, err = env.call(ToolResearchPatchSearch, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "query": "strcpy", "cve_id": "CVE-2099-9999",
	})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Empty(t, data.Hits)
}

func TestAdditionalResearchToolOutputCappedAndUntrusted(t *testing.T) {
	env := newAdditionalTestEnv(t)
	for i := 0; i < 8; i++ {
		env.seedPatch("overflow " + strings.Repeat("A", 120))
	}
	small := *env.exec
	small.MaxOutputBytes = 256
	res, err := small.Execute(env.ctx, Request{
		ToolName: ToolResearchPatchSearch, EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Role: RoleCodeAnalyst, Args: json.RawMessage(`{"engagement_id":"` + env.engID + `","query":"overflow","limit":20}`),
	})
	require.NoError(t, err)
	require.LessOrEqual(t, len(res.Output), 256)
	var envl toolEnvelope
	require.NoError(t, json.Unmarshal([]byte(res.Output), &envl))
	require.Equal(t, "untrusted", envl.Trust)
	require.True(t, envl.Truncated)
}

func TestAdditionalResearchToolSourceBuildSuccessUnavailableAndCaps(t *testing.T) {
	env := newAdditionalTestEnv(t)
	require.NotNil(t, env.assetID)
	res, err := env.call(ToolResearchSourceBuild, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data struct {
		Status        string `json:"status"`
		Profile       string `json:"profile"`
		LogArtifactID string `json:"log_artifact_id"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Equal(t, string(domain.SourceStatusBuildOK), data.Status)
	require.Equal(t, "go_build", data.Profile)
	require.NotEmpty(t, data.LogArtifactID)
	require.Equal(t, []string{data.LogArtifactID}, res.ArtifactIDs)
	require.Equal(t, 1, env.runner.runCount())
	require.Equal(t, 1, env.actionsUsed("run-1"))
	asset, err := env.st.GetSourceAsset(env.ctx, env.assetID)
	require.NoError(t, err)
	require.Equal(t, domain.SourceStatusBuildOK, asset.Status)

	// Build disabled returns typed unavailable envelope/error and never runs.
	disabled := env.newBuildService(false)
	directRes, err := disabled.Build(env.ctx, research.BuildRequest{EngagementID: env.engID, SourceAssetID: env.assetID, Profile: "go_build"})
	require.ErrorIs(t, err, research.ErrBuildDisabled)
	require.Nil(t, directRes)
	env.exec.Build = disabled
	res, err = env.call(ToolResearchSourceBuild, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
	})
	require.Error(t, err)
	var unavailable struct {
		Trust string `json:"trust"`
		Data  struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.Output), &unavailable))
	require.Equal(t, "untrusted", unavailable.Trust)
	require.Equal(t, "unavailable", unavailable.Data.Status)
	require.Equal(t, "build_disabled", unavailable.Data.Reason)
	require.Equal(t, 1, env.runner.runCount(), "disabled build must not touch runner")

	// Image unavailable returns typed unavailable with reason and no runner call.
	env.exec.Build = env.build
	resetAssetStatus := func() {
		_, uerr := env.st.DB().ExecContext(env.ctx, `UPDATE source_assets SET status=? WHERE id=?`, string(domain.SourceStatusIndexed), env.assetID)
		require.NoError(t, uerr)
	}
	resetAssetStatus()
	env.runner.mu.Lock()
	env.runner.probeErr = errors.New("docker pull denied")
	env.runner.mu.Unlock()
	imageBuild := env.newBuildService(true)
	env.exec.Build = imageBuild
	res, err = env.call(ToolResearchSourceBuild, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
	})
	require.Error(t, err)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &unavailable))
	require.Equal(t, "unavailable", unavailable.Data.Status)
	require.Equal(t, "image_unavailable", unavailable.Data.Reason)
	require.Equal(t, 1, env.runner.runCount())
	env.runner.mu.Lock()
	env.runner.probeErr = nil
	env.runner.mu.Unlock()

	// Cap exhaustion fails before runner/status mutation and emits cap_reached.
	resetAssetStatus()
	capBuild := env.newBuildService(true)
	env.exec.Build = capBuild
	beforeEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"}, CapsJSON: `{"max_actions":1}`, UpdatedAt: env.now,
	}))
	require.NoError(t, capsIncrement(env.ctx, env.st, env.engID, "run-1", domain.CapMetricActions, 1))
	beforeRunner := env.runner.runCount()
	res, err = env.call(ToolResearchSourceBuild, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
	})
	require.Error(t, err)
	_ = res
	require.Equal(t, beforeRunner, env.runner.runCount())
	afterEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	require.Greater(t, len(afterEvents), len(beforeEvents))
}

func capsIncrement(ctx context.Context, st *store.Store, engID, runID, metric string, delta int) error {
	tracker := &policy.CapTracker{Store: st}
	return tracker.Increment(ctx, engID, runID, metric, delta)
}

func TestAdditionalResearchToolCrashTriageAndCaps(t *testing.T) {
	env := newAdditionalTestEnv(t)
	campaignID, crashID := env.seedCampaignCrash()
	res, err := env.call(ToolResearchCrashTriage, RolePOCVerifier, map[string]any{
		"engagement_id": env.engID, "campaign_id": campaignID, "crash_id": crashID,
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Equal(t, string(domain.FuzzCrashStatusTriaged), data.Status)
	require.Equal(t, 1, env.actionsUsed("run-1"))
	// Wrong campaign id denied before side effect.
	_, err = env.call(ToolResearchCrashTriage, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "campaign_id": "camp-other", "crash_id": crashID,
	})
	require.ErrorIs(t, err, ErrScopeDenied)
	require.Equal(t, 1, env.actionsUsed("run-1"))
}

func TestAdditionalResearchToolExperimentRunHypothesisAndTokenCap(t *testing.T) {
	env := newAdditionalTestEnv(t)
	res, err := env.call(ToolResearchExperimentRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "kind": "hypothesis", "budget_json": `{"tokens_used":2}`,
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data struct {
		Kind       string `json:"kind"`
		Experiment struct {
			ID     string `json:"experiment_id"`
			Status string `json:"status"`
		} `json:"experiment"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Equal(t, "hypothesis", data.Kind)
	require.NotEmpty(t, data.Experiment.ID)
	require.Equal(t, string(domain.ExperimentStatusPending), data.Experiment.Status)
	require.Equal(t, 1, env.actionsUsed("run-1"))
	require.Equal(t, 2, env.capsUsed("run-1", domain.CapMetricTokens))

	// Missing specs fail before creating an experiment.
	beforeExps, err := env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	_, err = env.call(ToolResearchExperimentRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "kind": "differential",
	})
	require.Error(t, err)
	afterExps, err := env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, afterExps, len(beforeExps))

	// Token budget exhaustion fails before side effect and appends cap_reached.
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"},
		CapsJSON:          `{"max_actions":100,"max_tokens":3,"time_box_minutes":10}`, UpdatedAt: env.now,
	}))
	beforeEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	_, err = env.call(ToolResearchExperimentRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "kind": "generic", "budget_json": `{"tokens_used":5}`,
	})
	require.Error(t, err)
	afterExps, err = env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, afterExps, len(beforeExps))
	afterEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	require.Greater(t, len(afterEvents), len(beforeEvents))

	// time_box_minutes exhaustion blocks before side effect.
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"},
		CapsJSON:          `{"max_actions":100,"max_tokens":1000,"time_box_minutes":1}`, UpdatedAt: env.now,
	}))
	require.NoError(t, capsIncrement(env.ctx, env.st, env.engID, "run-1", domain.CapMetricTimeBox, 1))
	beforeTimeBoxEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	_, err = env.call(ToolResearchExperimentRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "kind": "generic", "budget_json": `{"tokens_used":3}`,
	})
	require.Error(t, err)
	require.Equal(t, 2, env.capsUsed("run-1", domain.CapMetricTokens), "time-box exhaustion must block before token cap consumption")
	afterExps, err = env.st.ListExperimentsByRun(env.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, afterExps, len(beforeExps))
	afterTimeBoxEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	require.Greater(t, len(afterTimeBoxEvents), len(beforeTimeBoxEvents))
}

func TestAdditionalResearchToolFuzzRunSuccessUnavailableAndCaps(t *testing.T) {
	env := newAdditionalTestEnv(t)
	gen := &research.HarnessGenerator{Store: env.st, Artifacts: env.arts, Source: env.query, Redactor: env.exec.redactor(), Now: func() time.Time { return env.now }}
	draft, err := gen.Generate(env.ctx, research.HarnessRequest{
		EngagementID: env.engID, SourceAssetID: env.assetID, Entrypoint: "GetUser", Engine: "go_fuzz",
	})
	require.NoError(t, err)
	require.NotEmpty(t, draft.ArtifactID)
	res, err := env.call(ToolResearchFuzzRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
		"harness_artifact_id": draft.ArtifactID, "engine": "go_fuzz",
		"budget_json": `{"fuzz_time_seconds":5,"cpus":1,"memory_bytes":67108864,"max_crashes":2,"max_input_bytes":1048576}`,
		"timeout_s":   30,
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data struct {
		CampaignID string `json:"campaign_id"`
		Status     string `json:"status"`
		Engine     string `json:"engine"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.NotEmpty(t, data.CampaignID)
	require.Equal(t, string(domain.FuzzCampaignStatusCompleted), data.Status)
	require.Equal(t, "go_fuzz", data.Engine)
	require.Equal(t, 1, env.actionsUsed("run-1"))
	require.GreaterOrEqual(t, env.runner.runCount(), 1)

	// Disabled engine returns typed unavailable and performs no new side effect.
	disabled := *env.fuzz
	disabled.Enabled = false
	env.exec.Fuzz = &disabled
	res, err = env.call(ToolResearchFuzzRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
		"harness_artifact_id": draft.ArtifactID, "engine": "go_fuzz",
	})
	require.Error(t, err)
	var unavailable struct {
		Data struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.Output), &unavailable))
	require.Equal(t, "unavailable", unavailable.Data.Status)
	require.Equal(t, "fuzz_unavailable", unavailable.Data.Reason)
	require.Equal(t, 1, env.actionsUsed("run-1"))
	beforeRuns := env.runner.runCount()

	// time_box_minutes cap exhaustion blocks before start/runner side effect.
	env.exec.Fuzz = env.fuzz
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research"},
		CapsJSON:          `{"max_actions":100,"max_tokens":1000,"time_box_minutes":1}`, UpdatedAt: env.now,
	}))
	require.NoError(t, capsIncrement(env.ctx, env.st, env.engID, "run-1", domain.CapMetricTimeBox, 1))
	beforeEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	_, err = env.call(ToolResearchFuzzRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID,
		"harness_artifact_id": draft.ArtifactID, "engine": "go_fuzz",
	})
	require.Error(t, err)
	require.Equal(t, beforeRuns, env.runner.runCount())
	require.Equal(t, 1, env.actionsUsed("run-1"))
	afterEvents, err := env.st.ListEventsByKindAndActor(env.ctx, "cap_reached", env.engID)
	require.NoError(t, err)
	require.Greater(t, len(afterEvents), len(beforeEvents))
}

func TestAdditionalResearchToolExperimentRunDifferentialCreatesHypothesisAndCompares(t *testing.T) {
	env := newAdditionalTestEnv(t)
	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "scope-1", EngagementID: env.engID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", Note: "lab target", CreatedAt: env.now,
	}))
	res, err := env.call(ToolResearchExperimentRun, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "kind": "differential",
		"budget_json": `{"baseline":{"method":"GET","url":"http://example.com/base"},` +
			`"test":{"method":"GET","url":"http://example.com/test"},` +
			`"compare":{"status":true,"hash":true},"non_destructive":true}`,
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var data struct {
		ExperimentID string `json:"experiment_id"`
		Result       struct {
			Same       bool `json:"same"`
			StatusDiff bool `json:"statusDiff"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.NotEmpty(t, data.ExperimentID)
	require.False(t, data.Result.Same)
	require.True(t, data.Result.StatusDiff)
	require.Equal(t, 2, env.actionsUsed("run-1"), "StartExperiment + Compare consume actions once each")
	require.Equal(t, 1, env.capsUsed("run-1", domain.CapMetricHosts))
}

func TestAdditionalResearchToolOASTSessionAndInteractionsRedacted(t *testing.T) {
	env := newAdditionalTestEnv(t)
	session := domain.OASTSession{
		ID: "oast-" + uuid.NewString(), EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		ServerURL: "https://internal.oast.invalid", ClientID: "client-secret-value",
		CorrelationDomain: "domain.oast.invalid", Status: domain.OASTStatusRunning,
		TokenEncrypted: []byte("SEALED-SECRET-TOKEN"), TTLSeconds: 600,
		ExpiresAt: env.now.Add(10 * time.Minute), CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateOASTSession(env.ctx, session))
	interaction, _, err := env.st.CreateOASTInteractionIfNew(env.ctx, domain.OASTInteraction{
		ID: "oi-" + uuid.NewString(), SessionID: session.ID, CorrelationID: "corr-" + toolSentinelPassword,
		Protocol: "http", RemoteAddr: "127.0.0.1", RawArtifactID: env.seedArtifact("raw-interaction", []byte("Authorization: Bearer "+toolSentinelJWT)),
		RawSHA256: strings.Repeat("c", 64), CreatedAt: env.now,
	})
	require.NoError(t, err)
	res, err := env.call(ToolResearchOASTInteractions, RoleRecon, map[string]any{
		"engagement_id": env.engID, "session_id": session.ID, "limit": 10,
	})
	require.NoError(t, err)
	require.NotContains(t, res.Output, toolSentinelPassword)
	require.NotContains(t, res.Output, toolSentinelJWT)
	require.NotContains(t, res.Output, "SEALED-SECRET-TOKEN")
	require.NotContains(t, res.Output, "client-secret-value")
	var data struct {
		Interactions []map[string]any `json:"interactions"`
	}
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	require.Len(t, data.Interactions, 1)
	require.Equal(t, interaction.ID, data.Interactions[0]["id"])
	require.NotContains(t, data.Interactions[0], "content")

	// Status never returns token/sealed bytes; cross-engagement denied.
	res, err = env.call(ToolResearchOASTSession, RoleRecon, map[string]any{
		"engagement_id": env.engID, "op": "status", "session_id": session.ID,
	})
	require.NoError(t, err)
	require.NotContains(t, res.Output, "SEALED-SECRET-TOKEN")
	require.NotContains(t, res.Output, "TokenEncrypted")
	require.NotContains(t, res.Output, "client-secret-value")
	require.NoError(t, json.Unmarshal([]byte(res.Output), &envl))
	require.NoError(t, json.Unmarshal(envl.Data, &data))
	_, err = env.call(ToolResearchOASTSession, RoleRecon, map[string]any{
		"engagement_id": env.otherEng, "op": "status", "session_id": session.ID,
	})
	require.ErrorIs(t, err, ErrScopeDenied)
}

func TestAdditionalResearchToolOASTStartUnavailable(t *testing.T) {
	env := newAdditionalTestEnv(t)
	res, err := env.call(ToolResearchOASTSession, RoleRecon, map[string]any{
		"engagement_id": env.engID, "op": "start",
	})
	require.Error(t, err)
	var unavailable struct {
		Data struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.Output), &unavailable))
	require.Equal(t, "unavailable", unavailable.Data.Status)
	require.Equal(t, "oast_not_configured", unavailable.Data.Reason)
	sessions, err := env.st.ListOASTSessionsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Empty(t, sessions)
}

func TestAdditionalResearchToolVerifySubmitPolicy(t *testing.T) {
	env := newAdditionalTestEnv(t)

	// Standard finding: one lab_replica pass verifies; in_scope_target never verifies.
	stdFinding, _, stdArt := env.seedFindingAndPoC(domain.VerificationPolicyStandard)
	res, err := env.call(ToolResearchVerifySubmit, RolePOCVerifier, map[string]any{
		"engagement_id": env.engID, "finding_id": stdFinding.ID, "poc_artifact_id": stdArt,
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var statusData struct {
		FindingStatus string `json:"finding_status"`
		Mode          string `json:"mode"`
		Verified      bool   `json:"verified"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &statusData))
	require.Equal(t, string(domain.POCRunModeInScopeTarget), statusData.Mode)
	require.Equal(t, string(domain.FindingStatusCandidate), statusData.FindingStatus)
	require.False(t, statusData.Verified)
	// Now a lab_replay pass verifies standard.
	res, err = env.call(ToolResearchVerifySubmit, RolePOCVerifier, map[string]any{
		"engagement_id": env.engID, "finding_id": stdFinding.ID, "poc_artifact_id": stdArt, "lab_replay": true,
	})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(envl.Data, &statusData))
	require.NoError(t, json.Unmarshal([]byte(res.Output), &envl))
	require.NoError(t, json.Unmarshal(envl.Data, &statusData))
	require.Equal(t, string(domain.POCRunModeLabReplica), statusData.Mode)
	require.Equal(t, string(domain.POCRunModeLabReplica), statusData.Mode)
	require.Equal(t, string(domain.FindingStatusVerified), statusData.FindingStatus)
	require.True(t, statusData.Verified)

	// research_repro: one lab pass doesn't verify, second matching lab pass verifies;
	// in_scope passes never verify.
	researchFinding, _, researchArt := env.seedFindingAndPoC(domain.VerificationPolicyResearchRepro)
	for i := 0; i < 2; i++ {
		res, err = env.call(ToolResearchVerifySubmit, RolePOCVerifier, map[string]any{
			"engagement_id": env.engID, "finding_id": researchFinding.ID, "poc_artifact_id": researchArt,
		})
		require.NoError(t, err)
	}
	updated, err := env.st.GetFinding(env.ctx, researchFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, updated.Status)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &envl))
	var countData struct {
		PassingLabReplays  int  `json:"passing_lab_replays"`
		RequiredLabReplays int  `json:"required_lab_replays"`
		Verified           bool `json:"verified"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &countData))
	require.Equal(t, 0, countData.PassingLabReplays)
	require.Equal(t, 2, countData.RequiredLabReplays)
	require.False(t, countData.Verified)
	for i := 0; i < 2; i++ {
		res, err = env.call(ToolResearchVerifySubmit, RolePOCVerifier, map[string]any{
			"engagement_id": env.engID, "finding_id": researchFinding.ID, "poc_artifact_id": researchArt, "lab_replay": true,
		})
		require.NoError(t, err)
	}
	updated, err = env.st.GetFinding(env.ctx, researchFinding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusVerified, updated.Status)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &envl))
	require.NoError(t, json.Unmarshal(envl.Data, &countData))
	require.Equal(t, 2, countData.PassingLabReplays)
	require.True(t, countData.Verified)
	// Wrong artifact rejected.
	_, err = env.call(ToolResearchVerifySubmit, RolePOCVerifier, map[string]any{
		"engagement_id": env.engID, "finding_id": researchFinding.ID, "poc_artifact_id": stdArt,
	})
	require.Error(t, err)
}

func TestAdditionalResearchToolCandidateReportReadOnly(t *testing.T) {
	env := newAdditionalTestEnv(t)
	finding, _, _ := env.seedFindingAndPoC(domain.VerificationPolicyResearchRepro)
	_, err := env.st.DB().ExecContext(env.ctx,
		`UPDATE findings SET status=?, cve_ids_json=? WHERE id=?`,
		string(domain.FindingStatusVerified), `["CVE-2026-1234"]`, finding.ID)
	require.NoError(t, err)
	art, err := env.arts.Put(env.ctx, "run-1", "research_cve_candidate:"+finding.ID, domain.ArtifactGenerated, "application/json", []byte(`{"status":"candidate_not_submitted"}`))
	require.NoError(t, err)
	require.NoError(t, env.st.CreateEvidence(env.ctx, domain.Evidence{
		ID: "ev-" + uuid.NewString(), EngagementID: env.engID, RunID: "run-1", FindingID: finding.ID,
		Kind: domain.EvidenceKindArtifact, Title: "CVE candidate report",
		ArtifactID: art.ID, SHA256: art.SHA256,
		ProvenanceJSON: `{"kind":"research_cve_candidate","status":"candidate_not_submitted","kev_status":"known_exploited","writeup_report_id":"rr-1"}`,
		Trust:          domain.EvidenceTrustDerived, Citation: "research_cve_candidate:" + finding.ID, CreatedAt: env.now,
	}))
	for _, kind := range []string{"cve_candidate", "kev_candidate"} {
		res, err := env.call(ToolResearchCandidateReport, RoleReporter, map[string]any{
			"engagement_id": env.engID, "kind": kind, "limit": 5,
		})
		require.NoError(t, err, kind)
		envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
		var data struct {
			Kind       string           `json:"kind"`
			Candidates []map[string]any `json:"candidates"`
		}
		require.NoError(t, json.Unmarshal(envl.Data, &data))
		require.Equal(t, kind, data.Kind)
		require.Len(t, data.Candidates, 1, kind)
		require.Equal(t, finding.ID, data.Candidates[0]["finding_id"])
		require.NotContains(t, res.Output, "print('PWNED')")
	}
	require.Zero(t, env.actionsUsed("run-1"), "candidate report is read-only")
}

func TestAdditionalResearchToolStaticScanAndVariant(t *testing.T) {
	env := newAdditionalTestEnv(t)
	res, err := env.call(ToolResearchStaticScan, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID, "analyzer": "builtin",
	})
	require.NoError(t, err)
	envl := decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var staticData struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &staticData))
	require.Equal(t, "ok", staticData.Status)
	require.Equal(t, 1, env.actionsUsed("run-1"))

	// Unavailable analyzer is reported honestly (typed unavailable error +
	// envelope), never as a fake ok result.
	res, err = env.call(ToolResearchStaticScan, RoleCodeAnalyst, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID, "analyzer": "semgrep",
	})
	require.Error(t, err)
	require.ErrorIs(t, err, research.ErrToolUnavailable)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &envl))
	require.NoError(t, json.Unmarshal(envl.Data, &staticData))
	require.Equal(t, "unavailable", staticData.Status)
	require.Equal(t, 2, env.actionsUsed("run-1"))

	patch := env.seedPatch("strcpy variant")
	res, err = env.call(ToolResearchVariantAnalyze, RoleVulnResearcher, map[string]any{
		"engagement_id": env.engID, "source_asset_id": env.assetID, "patch_id": patch.ID,
	})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	var variantData struct {
		PatchID string `json:"patch_id"`
	}
	require.NoError(t, json.Unmarshal(envl.Data, &variantData))
	require.Equal(t, patch.ID, variantData.PatchID)
	require.Equal(t, 3, env.actionsUsed("run-1"))

	// Variant service with only Store/Caps falls back to Default.Query/Patches.
	fallback := *env.exec
	fallback.Variant = &research.VariantService{Store: env.st, Caps: env.caps, Now: func() time.Time { return env.now }}
	res, err = fallback.Execute(env.ctx, Request{
		ToolName: ToolResearchVariantAnalyze, EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Role: RoleVulnResearcher,
		Args: json.RawMessage(`{"engagement_id":"` + env.engID + `","source_asset_id":"` + env.assetID + `","patch_id":"` + patch.ID + `"}`),
	})
	require.NoError(t, err)
	envl = decodeToolEnvelope(t, res.Output, MaxOutputBytes)
	require.NoError(t, json.Unmarshal(envl.Data, &variantData))
	require.Equal(t, patch.ID, variantData.PatchID)
	require.Equal(t, 4, env.actionsUsed("run-1"))
}
