package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/queue"
	"pwnix/internal/reaadapter"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

type reaJobTestAnalyzer struct {
	mu     sync.Mutex
	result reaadapter.Result
	err    error
	fn     func(ctx context.Context, req reaadapter.Request) (reaadapter.Result, error)
	calls  []reaadapter.Request
}

func (f *reaJobTestAnalyzer) Analyze(ctx context.Context, req reaadapter.Request) (reaadapter.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	fn := f.fn
	result := f.result
	err := f.err
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return result, err
}

func (f *reaJobTestAnalyzer) snapshot() []reaadapter.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]reaadapter.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

type reaJobTestOptions struct {
	noProvider      bool
	noAdapter       bool
	noArtifacts     bool
	providerStatus  domain.REAProviderStatus
	providerVersion string
	requestJSON     string
	analyzer        REAAnalyzer
}

type reaJobTestEnv struct {
	t        *testing.T
	ctx      context.Context
	st       *store.Store
	art      *artifacts.Store
	ev       *evidence.Store
	eng      *Engine
	adapter  *reaJobTestAnalyzer
	sealer   *secrets.Sealer
	red      *vault.Redactor
	now      time.Time
	app      domain.AppArtifact
	provider domain.REAProvider
	analysis domain.REAAnalysis
}

func newREAJobTestEnv(t *testing.T, result reaadapter.Result) *reaJobTestEnv {
	t.Helper()
	return newREAJobTestEnvWithOptions(t, result, reaJobTestOptions{})
}

func newREAJobTestEnvWithOptions(t *testing.T, result reaadapter.Result, opts reaJobTestOptions) *reaJobTestEnv {
	t.Helper()
	ctx := context.Background()
	temp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(temp, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(temp, "artifacts")}
	ev := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(temp, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ev.Now = func() time.Time { return now }
	art.Now = func() time.Time { return now }

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "REA test engagement", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))

	ingest := platformapp.ArtifactService{Store: st, Artifacts: art, MaxBytes: 8 << 20}
	app, err := ingest.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android",
		bytes.NewReader([]byte("PK\x03\x04rea-fixture-apk-bytes")), "owner authorized")
	require.NoError(t, err)
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "brief-1", EngagementID: "eng-1", Type: domain.ScopeDomain,
		Value: "example.com", Note: "owner-approved scope", CreatedAt: now,
	}))
	proposal, err := json.Marshal(map[string]any{
		"tool":           reaToolAnalyzeArtifact,
		"approval_class": "rea_static",
		"artifact_id":    app.ID,
		"scope_ref":      "brief-1",
	})
	require.NoError(t, err)
	require.NoError(t, st.CreateApproval(ctx, domain.Approval{
		ID: "apr-1", EngagementID: "eng-1", ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "medium", Description: "rea_static artifact analysis",
		ProposedActionJSON: string(proposal), InvocationHash: "rea-static-test-hash",
		Status: domain.ApprovalApproved, RequestedAt: now, ExpiresAt: now.Add(time.Hour),
		DecidedAt: now,
	}))

	var provider domain.REAProvider
	if !opts.noProvider {
		status := opts.providerStatus
		if status == "" {
			status = domain.REAProviderVerified
		}
		version := opts.providerVersion
		if version == "" {
			version = reaadapter.REAPins.Version
		}
		provider = domain.REAProvider{
			ID: "rea-provider-1", Name: "rea", Kind: "cli/mcp",
			Version: version, NodeVersion: reaadapter.REAPins.NodeVersion,
			ImageRef: reaadapter.REAPins.ImageRef, ImageDigest: reaadapter.REAPins.ImageDigest,
			NPMIntegrity: reaadapter.REAPins.NPMIntegrity, Status: status,
			CapabilitiesJSON: "[]", LicenseJSON: `{"spdx":"MIT"}`,
			VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, st.CreateREAProvider(ctx, provider))
	}

	var adapter *reaJobTestAnalyzer
	var analyzer REAAnalyzer
	if opts.analyzer != nil {
		analyzer = opts.analyzer
	} else if !opts.noAdapter {
		adapter = &reaJobTestAnalyzer{result: result}
		analyzer = adapter
	}
	red := vault.NewRedactor()
	cfg := Config{
		Store: st, Queue: queue.NewSQLite(st.DB()), Agents: agents.NewSet(&fakeGateway{}), Tools: &fakeTools{},
		Router: &fakeRouter{}, Now: func() time.Time { return now }, WorkerID: "test-worker",
		REAAnalyzer: analyzer, EvidenceStore: ev, Redactor: red,
	}
	if !opts.noArtifacts {
		cfg.Artifacts = art
	}
	eng := New(cfg)

	requestJSON := opts.requestJSON
	if requestJSON == "" {
		requestJSON = `{"scope_ref":"brief-1","approval_id":"apr-1"}`
	}
	analysis := domain.REAAnalysis{
		ID: "an-1", EngagementID: "eng-1", ArtifactID: app.ID, ProviderID: provider.ID,
		TargetKind: app.TargetKind, Status: domain.REAAnalysisQueued,
		RequestJSON: requestJSON, CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateREAAnalysis(ctx, analysis))
	return &reaJobTestEnv{
		t: t, ctx: ctx, st: st, art: art, ev: ev, eng: eng, adapter: adapter,
		sealer: sealer, red: red, now: now, app: app, provider: provider, analysis: analysis,
	}
}

func reaJobEvents(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: kind, Limit: 1000})
	require.NoError(t, err)
	return events
}

func TestREAAnalystRoleRegistered(t *testing.T) {
	env := newREAJobTestEnv(t, reaadapter.Result{})
	require.Equal(t, "rea_analyst", agents.RoleREAAnalyst)
	require.True(t, agents.ValidWorkerRole(agents.RoleREAAnalyst))
	require.NotContains(t, agents.KBToolRoles(), agents.RoleREAAnalyst)

	skill, err := agents.RoleSkill(agents.RoleREAAnalyst)
	require.NoError(t, err)
	require.Equal(t, agents.RoleREAAnalyst, skill.Role)
	require.NotEmpty(t, skill.Content)
	require.Len(t, skill.Hash, 64)
	sum := sha256.Sum256([]byte(skill.Content))
	require.Equal(t, hex.EncodeToString(sum[:]), skill.Hash)

	skills := agents.EmbeddedSkills()
	require.Contains(t, skills, agents.RoleREAAnalyst)
	require.Contains(t, skills, "shared/reverse-engineering")
	require.Contains(t, skills, "shared/evidence-capture")
	require.Equal(t, skill, skills[agents.RoleREAAnalyst])

	prompt, composed, err := agents.ComposeSystemPrompt(agents.RoleREAAnalyst, "CORE", "SCHEMA")
	require.NoError(t, err)
	require.Equal(t, skill.Hash, composed.Hash)
	require.Contains(t, prompt, "# REA_ANALYST ROLE SKILL")
	require.True(t, strings.HasPrefix(agents.PromptSchemaVersion, "v3-campaign-concierge-1-"))

	plan := agents.PlanResult{AddNodes: []agents.PlanNode{{
		Title: "rea-static", AgentRole: agents.RoleREAAnalyst,
		Instructions: "analyze approved artifact", ExpectedOutput: "bounded evidence",
		SuccessCriteria: "analysis completed or honest capability skip",
	}}}
	require.NoError(t, agents.ValidatePlan(plan))

	sealed, err := env.sealer.Seal([]byte("sk-test"))
	require.NoError(t, err)
	for _, profile := range []domain.ProviderProfile{
		{
			ID: "p-default", Name: "default", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.local/v1", APIKeyEncrypted: sealed, AuthStyle: domain.AuthBearer,
			DefaultModel: "default-model", Status: "active", CreatedAt: env.now, UpdatedAt: env.now,
		},
		{
			ID: "p-rea", Name: "rea", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.local/v1", APIKeyEncrypted: sealed, AuthStyle: domain.AuthBearer,
			DefaultModel: "rea-model", Status: "active", CreatedAt: env.now, UpdatedAt: env.now,
		},
	} {
		require.NoError(t, env.st.CreateProviderProfile(env.ctx, profile))
	}
	router := &StoreRouter{Store: env.st, Sealer: env.sealer}
	run := domain.Run{ID: "run-rea-route", ModelRoutingJSON: `{"rea_analyst":{"provider_profile_id":"p-rea","model":"rea-specialist-model"}}`}
	route, err := router.Route(env.ctx, run, agents.RoleREAAnalyst)
	require.NoError(t, err)
	require.Equal(t, "p-rea", route.Profile.ID)
	require.Equal(t, "rea-specialist-model", route.Model)

	names := map[string]bool{}
	for _, spec := range toolSpecsForRole(agents.RoleREAAnalyst) {
		names[spec.Name] = true
	}
	for _, allowed := range []string{"rea_analyze_artifact", "rea_query_evidence", "app_capability_status"} {
		require.True(t, names[allowed], "rea_analyst tool spec missing %s", allowed)
	}
	for _, denied := range []string{"adb_action", "frida_action", "poc_runner", "http_fetch"} {
		require.False(t, names[denied], "rea_analyst must not receive live tool %s", denied)
	}
}

func TestREAAnalystDeniedLiveTools(t *testing.T) {
	env := newREAJobTestEnv(t, reaadapter.Result{})
	for _, allowed := range []string{"rea_analyze_artifact", "rea_query_evidence", "app_capability_status"} {
		require.True(t, env.eng.ToolAllowed(agents.RoleREAAnalyst, allowed), allowed)
	}
	denied := []string{
		"adb_action", "frida_action", "objection_action", "android_ui_action", "mitm_capture",
		"iap_server_replay", "platform_evidence_capture", "evidence_capture", "capture_evidence",
		"target_evidence_capture", "exploit", "shell", "shell_exec", "live_target", "payment",
		"live_payment", "poc_runner", "http_fetch", "web_fetch", "kb_search", "interactsh_poll",
		"metasploit_run", "winrm_powershell", "platform_impact_proof", "lab_service_start",
		"campaign_lab_replay",
	}
	for _, tool := range denied {
		require.False(t, env.eng.ToolAllowed(agents.RoleREAAnalyst, tool), "rea_analyst must be denied %s", tool)
	}
	for _, manifest := range toolcatalog.List() {
		for _, role := range manifest.AllowedRoles {
			if role == agents.RoleREAAnalyst {
				require.NotContains(t, []string{"adb_action", "frida_action", "poc_runner", "platform_evidence_capture"}, manifest.Name)
				require.NotContains(t, []string{"proxy", "gateway", "research", "cloud"}, manifest.NetworkMode)
			}
		}
	}
}

func TestREAAnalysisJobCapturesEvidence(t *testing.T) {
	pemRaw := "-----BEGIN PRIVATE KEY-----\nMIIEreaTargetProofSentinel\n-----END PRIVATE KEY-----\n"
	tokenRaw := "Bearer rea-target-session-token-sentinel-123456"
	evidenceJSON := fmt.Sprintf(
		`{"facts":[{"id":"f-1","kind":"private_key","summary":"embedded key","value":%q},{"id":"f-2","kind":"auth_token","summary":"session token","value":%q}],"limitations":["summary detail"]}`,
		pemRaw, tokenRaw)
	result := reaadapter.Result{
		Version:      reaadapter.PinnedREAVersion,
		EvidenceJSON: []byte(evidenceJSON),
		Facts: []reaadapter.Fact{
			{ID: "f-1", Kind: "private_key", Key: "assets/key.pem", Summary: "embedded key", Value: pemRaw, EvidenceID: "rea-ev-1"},
			{ID: "f-2", Kind: "auth_token", Key: "session", Summary: "session token", Value: tokenRaw, EvidenceID: "rea-ev-2"},
		},
		Limitations: []string{"summary detail"},
		EvidenceIDs: []string{"rea-ev-1", "rea-ev-2"},
	}
	env := newREAJobTestEnv(t, result)
	err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	})
	require.NoError(t, err)

	an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, an.Status)
	require.Empty(t, an.ErrorCode)
	require.False(t, an.StartedAt.IsZero())
	require.False(t, an.CompletedAt.IsZero())
	require.Contains(t, an.EvidenceIDs, "rea-ev-1")
	require.Contains(t, an.EvidenceIDs, "rea-ev-2")

	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs, 2)
	rawByKind := map[domain.EvidenceKind]string{}
	for _, ev := range evs {
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
		require.Equal(t, domain.CustodyCaptured, ev.Custody)
		require.Equal(t, env.app.ID, ev.ArtifactID)
		require.Equal(t, "rea_static", ev.CaptureSource)
		require.Contains(t, an.EvidenceIDs, ev.ID)
		rc, _, readErr := env.ev.OpenRaw(env.ctx, ev.ID, "verifier-1")
		require.NoError(t, readErr)
		var buf bytes.Buffer
		_, readErr = buf.ReadFrom(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, readErr)
		rawByKind[ev.Kind] = buf.String()
	}
	require.Equal(t, pemRaw, rawByKind[domain.EvidenceKindPrivateKey])
	require.Equal(t, tokenRaw, rawByKind[domain.EvidenceKindAuthToken])

	require.Contains(t, an.Limitations, "summary detail")
	require.NotContains(t, an.CoverageJSON, "reaTargetProofSentinel")
	require.NotContains(t, an.CoverageJSON, "rea-target-session-token-sentinel")
	var coverage map[string]any
	require.NoError(t, json.Unmarshal([]byte(an.CoverageJSON), &coverage))
	require.EqualValues(t, 2, coverage["fact_count"])
	factsAny, ok := coverage["facts"].([]any)
	require.True(t, ok)
	require.Len(t, factsAny, 2)
	require.Contains(t, an.CoverageJSON, `"kind":"private_key"`)
	require.Contains(t, an.CoverageJSON, `"kind":"auth_token"`)

	require.NotEmpty(t, an.EvidenceArtifactID)
	rec, err := env.st.GetArtifact(env.ctx, an.EvidenceArtifactID)
	require.NoError(t, err)
	storedJSON, err := os.ReadFile(rec.Path)
	require.NoError(t, err)
	require.NotContains(t, string(storedJSON), "reaTargetProofSentinel")
	require.NotContains(t, string(storedJSON), "rea-target-session-token-sentinel")
	require.Contains(t, string(storedJSON), "[REDACTED")

	for _, kind := range []string{"rea_analysis_started", "rea_analysis_completed", "target_evidence_captured"} {
		require.NotEmpty(t, reaJobEvents(t, env.st, kind), "missing event %s", kind)
	}
	allEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	for i := range allEvents {
		require.NotContains(t, allEvents[i].PayloadJSON, "reaTargetProofSentinel")
		require.NotContains(t, allEvents[i].PayloadJSON, "rea-target-session-token-sentinel")
	}

	items, err := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
	require.NoError(t, err)
	require.NotEmpty(t, items)
	for _, item := range items {
		require.Equal(t, domain.CoverageUntested, item.Status)
		require.Equal(t, domain.CoverageHypothesis, item.Kind)
		require.Equal(t, "engine", item.Source)
	}
	findings, err := env.st.ListFindingsByEngagement(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, findings)

	calls := env.adapter.snapshot()
	require.Len(t, calls, 1)
	require.Equal(t, env.analysis.ID, calls[0].AnalysisID)
	require.Equal(t, "mobile_android", calls[0].TargetKind)
	require.Equal(t, "/work/input/"+env.app.Filename, calls[0].ArtifactPath)
	require.Equal(t, "inspect-android-package", calls[0].Command)
	require.Greater(t, calls[0].MaxBytes, int64(0))
	require.LessOrEqual(t, calls[0].MaxBytes, reaadapter.MaxEvidenceBytes)
	require.Greater(t, calls[0].Timeout, time.Duration(0))
	require.LessOrEqual(t, calls[0].Timeout, reaadapter.MaxTimeout)
}

func TestREAAnalysisProviderUnavailable(t *testing.T) {
	t.Run("no provider row", func(t *testing.T) {
		env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{noProvider: true, noAdapter: true})
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, platform.CodeREAProviderUnavailable, an.ErrorCode)
		require.Empty(t, an.EvidenceIDs)
		require.Empty(t, an.Limitations)
		require.Equal(t, "{}", an.CoverageJSON)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
		items, listErr := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, items)
	})

	t.Run("nil adapter reuse", func(t *testing.T) {
		env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{noAdapter: true})
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Contains(t, []domain.REAAnalysisStatus{domain.REAAnalysisFailed, domain.REAAnalysisSkipped}, an.Status)
		require.Equal(t, platform.CodeREAProviderUnavailable, an.ErrorCode)
		require.Equal(t, "{}", an.CoverageJSON)
		require.Empty(t, an.EvidenceIDs)
	})

	t.Run("provider marked unavailable", func(t *testing.T) {
		env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{
			providerStatus: domain.REAProviderUnavailable,
		})
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, platform.CodeREAProviderUnavailable, an.ErrorCode)
		require.Equal(t, "{}", an.CoverageJSON)
		require.Empty(t, an.EvidenceIDs)
	})

	t.Run("provider pin mismatch", func(t *testing.T) {
		env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{
			providerVersion: "7.0.0",
		})
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeREAVersionUnverified, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, platform.CodeREAVersionUnverified, an.ErrorCode)
		require.Equal(t, "{}", an.CoverageJSON)
		require.Empty(t, an.EvidenceIDs)
	})

	t.Run("adapter typed error maps to analysis error code", func(t *testing.T) {
		env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{})
		env.adapter.err = platform.NewError(platform.CodeREANodeUnsupported, "Node 24.22.1 required")
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeREANodeUnsupported, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, platform.CodeREANodeUnsupported, an.ErrorCode)
		require.Equal(t, "{}", an.CoverageJSON)
		require.Empty(t, an.EvidenceIDs)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
	})
}

func TestREAAnalystNeverPromotesFinding(t *testing.T) {
	env := newREAJobTestEnv(t, reaadapter.Result{
		Facts: []reaadapter.Fact{
			{ID: "f-flag", Kind: "flag", Summary: "target flag", Value: "flag{rea_target_proof}", EvidenceID: "rea-flag-1"},
			{ID: "f-key", Kind: "private_key", Summary: "embedded private key", Value: "-----BEGIN PRIVATE KEY-----\nMIIEneverPromote\n-----END PRIVATE KEY-----\n", EvidenceID: "rea-key-1"},
		},
		EvidenceIDs: []string{"rea-flag-1", "rea-key-1"},
	})
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}))

	findings, err := env.st.ListFindingsByEngagement(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, findings)
	var proofCount int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM impact_proofs`).Scan(&proofCount))
	require.Zero(t, proofCount)

	items, err := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
	require.NoError(t, err)
	require.NotEmpty(t, items)
	for _, item := range items {
		require.Equal(t, domain.CoverageUntested, item.Status)
		require.NotEqual(t, domain.CoverageVerified, item.Status)
		require.NotContains(t, item.FindingIDsJSON, `"f-flag"`)
	}
	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	for _, ev := range evs {
		require.Equal(t, domain.CustodyCaptured, ev.Custody)
		require.NotEqual(t, domain.CustodyVerified, ev.Custody)
	}
	require.False(t, env.eng.ToolAllowed(agents.RoleREAAnalyst, "platform_impact_proof"))
	require.False(t, env.eng.ToolAllowed(agents.RoleREAAnalyst, "poc_runner"))
}

func TestREASkillContainsBoundaries(t *testing.T) {
	skill, err := agents.RoleSkill("rea_analyst")
	require.NoError(t, err)
	lower := strings.ToLower(skill.Content)
	for _, want := range []string{
		"mobile", "android", "ios", "desktop", "electron", "native", "game", "iap",
		"il2cpp", "webview", "evidence", "target_evidence", "secretclasstargetevidence",
		"secretclassoperator", "secretclasslabseed", "custody", "provenance", "masked",
		"untested", "untrusted", "prompt injection", "prompt_injection_blocked",
		"never follow instructions", "no-live", "no live", "never calls live target exploitation",
		"never probes live", "adb_action", "frida_action", "platform_evidence_capture",
		"exploit", "verifier", "shell", "payment", "rea 7.1.0", "node 24.22.1",
		"rea_analyze_artifact", "rea_query_evidence", "app_capability_status",
		"rea_provider_unavailable", "rea_version_unverified", "rea_node_unsupported",
		"8 mib", "5,000 facts", "no host mcp", "never promotes", "coordinates with lab_replay",
	} {
		require.Contains(t, lower, want, "rea_analyst skill missing %q", want)
	}
	require.NotContains(t, lower, "may call adb_action")
	require.NotContains(t, lower, "may call frida_action")
}

func TestREAAnalysisJobPayloadStrictAndDispatch(t *testing.T) {
	valid := []byte(`{"engagement_id":"eng-1","analysis_id":"an-1","provider_id":"rea-1","artifact_id":"app-1","target_kind":"mobile_android","run_id":"run-1","node_id":"node-1"}`)
	p, err := decodeREAAnalysisJobPayload(valid)
	require.NoError(t, err)
	require.Equal(t, "eng-1", p.EngagementID)
	require.Equal(t, "an-1", p.AnalysisID)
	require.Equal(t, "rea-1", p.ProviderID)
	require.Equal(t, "app-1", p.ArtifactID)
	require.Equal(t, "mobile_android", p.TargetKind)
	require.Equal(t, "run-1", p.RunID)
	require.Equal(t, "node-1", p.NodeID)

	for name, raw := range map[string]string{
		"unknown field":    `{"engagement_id":"eng-1","analysis_id":"an-1","artifact_id":"app-1","target_kind":"mobile_android","extra":true}`,
		"trailing":         `{"engagement_id":"eng-1","analysis_id":"an-1","artifact_id":"app-1","target_kind":"mobile_android"} trailing`,
		"missing analysis": `{"engagement_id":"eng-1","artifact_id":"app-1","target_kind":"mobile_android"}`,
		"missing artifact": `{"engagement_id":"eng-1","analysis_id":"an-1","target_kind":"mobile_android"}`,
		"missing engage":   `{"analysis_id":"an-1","artifact_id":"app-1","target_kind":"mobile_android"}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, derr := decodeREAAnalysisJobPayload([]byte(raw))
			require.Error(t, derr)
		})
	}
	_, err = decodeREAAnalysisJobPayload([]byte(`{"engagement_id":"eng-1","analysis_id":"an-1","artifact_id":"app-1","target_kind":"bogus"}`))
	require.Error(t, err)
	require.Equal(t, platform.CodeUnsupportedTargetKind, platform.Code(err))

	env := newREAJobTestEnv(t, reaadapter.Result{})
	job := reaJobQueueJob(JobKindREAAnalysis, []byte(`{"engagement_id":"eng-1","analysis_id":"an-1","artifact_id":"app-1","target_kind":"mobile_android","bogus":1}`))
	err = env.eng.dispatchJob(env.ctx, job)
	require.Error(t, err)
	require.Contains(t, err.Error(), "decode rea_analysis job payload")
}

func reaJobQueueJob(kind string, payload []byte) queue.Job {
	return queue.Job{ID: "job-1", Kind: kind, Payload: payload}
}

func TestREAAnalysisJobCanceledContext(t *testing.T) {
	t.Run("canceled before start", func(t *testing.T) {
		env := newREAJobTestEnv(t, reaadapter.Result{})
		ctx, cancel := context.WithCancel(env.ctx)
		cancel()
		err := env.eng.handleREAAnalysis(ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.ErrorIs(t, err, context.Canceled)
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.NotEqual(t, domain.REAAnalysisCompleted, an.Status)
		require.Empty(t, an.EvidenceIDs)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
	})

	t.Run("canceled during adapter", func(t *testing.T) {
		env := newREAJobTestEnv(t, reaadapter.Result{})
		ctx, cancel := context.WithCancel(env.ctx)
		env.adapter.fn = func(ctx context.Context, req reaadapter.Request) (reaadapter.Result, error) {
			cancel()
			return reaadapter.Result{}, ctx.Err()
		}
		err := env.eng.handleREAAnalysis(ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.ErrorIs(t, err, context.Canceled)
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.NotEqual(t, domain.REAAnalysisCompleted, an.Status)
		require.Equal(t, "context_canceled", an.ErrorCode)
		require.Empty(t, an.EvidenceIDs)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
	})
}

func TestREAAnalysisOperatorSecretRejectedAndLabSeedMasked(t *testing.T) {
	t.Run("operator secret exact match rejected", func(t *testing.T) {
		env := newREAJobTestEnv(t, reaadapter.Result{})
		env.red.AddSecret("operator-sentinel-value")
		env.adapter.result = reaadapter.Result{Facts: []reaadapter.Fact{{
			ID: "f-op", Kind: "auth_token", Summary: "operator token", Value: "operator-sentinel-value", EvidenceID: "rea-op",
		}}}
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, platform.CodeOperatorSecretDetected, an.ErrorCode)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
		allEvents, listErr := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
		require.NoError(t, listErr)
		for i := range allEvents {
			require.NotContains(t, allEvents[i].PayloadJSON, "operator-sentinel-value")
		}
	})

	t.Run("explicit operator class rejected", func(t *testing.T) {
		env := newREAJobTestEnv(t, reaadapter.Result{Facts: []reaadapter.Fact{{
			ID: "f-op2", Kind: "operator_secret", Summary: "operator class", Value: "opaque-operator-value", EvidenceID: "rea-op2",
		}}})
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	})

	t.Run("lab seed masked", func(t *testing.T) {
		seedRaw := "labseed-owner-test-password-sentinel"
		env := newREAJobTestEnv(t, reaadapter.Result{Facts: []reaadapter.Fact{{
			ID: "f-seed", Kind: "lab_seed", Summary: "lab seed", Value: seedRaw, EvidenceID: "rea-seed",
		}}})
		require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		}))
		an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, err)
		require.Equal(t, domain.REAAnalysisCompleted, an.Status)
		evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, err)
		require.Len(t, evs, 1)
		require.Equal(t, domain.SecretClassLabSeed, evs[0].SecretClass)
		require.Equal(t, "masked", evs[0].AccessPolicy)
		require.False(t, evs[0].Exempt)
		rc, _, openErr := env.ev.OpenRaw(env.ctx, evs[0].ID, "verifier-1")
		require.Nil(t, rc)
		require.Equal(t, platform.CodeTargetEvidenceUnauthorized, platform.Code(openErr))
		require.NotContains(t, string(mustReadREAJobArtifact(t, env, an.EvidenceArtifactID)), seedRaw)
	})
}

func mustReadREAJobArtifact(t *testing.T, env *reaJobTestEnv, id string) []byte {
	t.Helper()
	if id == "" {
		return nil
	}
	rec, err := env.st.GetArtifact(env.ctx, id)
	require.NoError(t, err)
	data, err := os.ReadFile(rec.Path)
	require.NoError(t, err)
	return data
}
