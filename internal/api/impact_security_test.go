package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactplanner"
	"pwnix/internal/operatorsurface"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	impactAPISecret       = "ImpactApiSecretSentinel!a8f3c9d2"
	impactAPIRawSentinel  = "RAW_TARGET_EVIDENCE_API_SENTINEL_A8_9f3a"
	impactAPITestToken    = "impact-api-test-token-0123456789abcdef"
	impactAPITestGoalOne  = "info_exposure"
	impactAPITestGoalTwo  = "rce_code_execution"
	impactAPITestActionID = "api_impact_scan"
)

type impactTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *impactTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *impactTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type impactTestExecutor struct {
	mu    sync.Mutex
	calls []impactplanner.ActionRequest
	fn    func(context.Context, impactplanner.ActionRequest) (impactplanner.ActionResult, error)
}

func (e *impactTestExecutor) Execute(ctx context.Context, req impactplanner.ActionRequest) (impactplanner.ActionResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, req)
	fn := e.fn
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return impactplanner.ActionResult{Status: "ok"}, nil
}

func (e *impactTestExecutor) Calls() []impactplanner.ActionRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]impactplanner.ActionRequest(nil), e.calls...)
}

type impactTestCleanup struct {
	mu    sync.Mutex
	calls []string
	fn    func(context.Context, string, string) (impactplanner.CleanupAttestation, error)
}

func (c *impactTestCleanup) RunCleanup(ctx context.Context, engagementID, runID string) (impactplanner.CleanupAttestation, error) {
	c.mu.Lock()
	c.calls = append(c.calls, runID)
	fn := c.fn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, engagementID, runID)
	}
	return impactplanner.CleanupAttestation{
		AttestationRef: "cleanup_attestation:sha256:" + strings.Repeat("c", 64),
		Complete:       true,
	}, nil
}

type impactTestAdapter struct {
	entries []impactplanner.ActionEntry
}

func (a impactTestAdapter) Source() string { return "api_impact_test" }

func (a impactTestAdapter) List(context.Context, string) ([]impactplanner.ActionEntry, error) {
	out := make([]impactplanner.ActionEntry, len(a.entries))
	for i, entry := range a.entries {
		cp := entry
		cp.Caps = append([]string(nil), entry.Caps...)
		cp.Preconditions = append([]impactplanner.Precondition(nil), entry.Preconditions...)
		cp.Effects = append([]impactplanner.Effect(nil), entry.Effects...)
		out[i] = cp
	}
	return out, nil
}

func impactTestAction(id string, mutate func(*impactplanner.ActionEntry)) impactplanner.ActionEntry {
	entry := impactplanner.ActionEntry{
		ID: id, Source: "api_impact_test", ToolName: id,
		ActionClass: "recon", Risk: "low", ApprovalClass: "recon",
		Caps: []string{domain.CapMetricActions}, NetworkMode: "local",
		PlannerSelectable: true, OperatorOnly: false,
		ApprovalKind: string(domain.ApprovalKindToolInvocation),
	}
	if mutate != nil {
		mutate(&entry)
	}
	return entry
}

type impactAPIEnvOpts struct {
	actions     []impactplanner.ActionEntry
	approval    domain.ApprovalMode
	environment domain.Environment
	execFn      func(context.Context, impactplanner.ActionRequest) (impactplanner.ActionResult, error)
	cleanupFn   func(context.Context, string, string) (impactplanner.CleanupAttestation, error)
}

type impactAPIEnv struct {
	t         *testing.T
	ctx       context.Context
	ts        *httptest.Server
	srv       *Server
	st        *store.Store
	auth      *Auth
	token     string
	dir       string
	clock     *impactTestClock
	nowFn     func() time.Time
	sealer    *secrets.Sealer
	redactor  *vault.Redactor
	vaultSvc  *vault.Service
	art       *artifacts.Store
	verifySvc *verify.Service
	evSvc     *evidence.Service
	coverage  *campaign.CoverageService
	approvals *approval.Service
	caps      *policy.CapTracker
	registry  *impactplanner.Registry
	planner   *impactplanner.Planner
	executor  *impactTestExecutor
	cleanup   *impactTestCleanup
	engID     string
	runID     string
	nodeID    string
	goals     []string
	idSeq     int
}

func newImpactAPIEnv(t *testing.T, opts impactAPIEnvOpts) *impactAPIEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "impact-api.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x3a}, 32))
	require.NoError(t, err)
	clock := &impactTestClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	nowFn := clock.Now
	redactor := vault.NewRedactor()
	redactor.AddSecret(impactAPISecret)
	st.SetRedactor(redactor)
	redactorCopy := redactor
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactorCopy, Now: nowFn}
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	evRegistry := evidence.NewRegistry(st, redactorCopy)
	evRegistry.Artifacts = art
	evRegistry.Sealer = sealer
	evRegistry.Now = nowFn
	env := &impactAPIEnv{
		t: t, ctx: ctx, st: st, dir: dir, clock: clock, nowFn: nowFn,
		sealer: sealer, redactor: redactorCopy, vaultSvc: vaultSvc, art: art,
		verifySvc: verifySvc, engID: "eng-a8-api", runID: "run-a8-api",
		nodeID:   "node-a8-api",
		goals:    []string{impactAPITestGoalOne, impactAPITestGoalTwo},
		executor: &impactTestExecutor{fn: opts.execFn},
		cleanup:  &impactTestCleanup{fn: opts.cleanupFn},
	}
	env.evSvc = &evidence.Service{
		Store: st, Artifacts: art, Sealer: sealer, Verify: verifySvc,
		Redactor: redactorCopy, Registry: evRegistry, Now: nowFn,
		NewID: func() string {
			env.idSeq++
			return fmt.Sprintf("cap-a8-%04d", env.idSeq)
		},
	}
	env.coverage = campaign.NewCoverageService(st, redactorCopy)
	env.coverage.Now = nowFn
	env.coverage.NewID = func() string {
		env.idSeq++
		return fmt.Sprintf("cov-a8-%04d", env.idSeq)
	}
	env.approvals = &approval.Service{Store: st, Now: nowFn}
	env.caps = &policy.CapTracker{Store: st, Now: nowFn}

	actions := opts.actions
	if actions == nil {
		actions = []impactplanner.ActionEntry{impactTestAction(impactAPITestActionID, nil)}
	}
	approvalMode := opts.approval
	if approvalMode == "" {
		approvalMode = domain.ApprovalModeRiskBased
	}
	environment := opts.environment
	if environment == "" {
		environment = domain.EnvironmentLab
	}
	now := nowFn()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: env.engID, Name: "A8 impact API", Client: "owner", ContractRef: "C-a8",
		AuthorizedBy: "owner", Notes: "A8 impact API test",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: environment,
		CreatedAt: now, UpdatedAt: now,
	}))
	allowed := make([]string, 0, len(actions))
	for _, action := range actions {
		allowed = append(allowed, action.ID)
	}
	if len(allowed) == 0 {
		allowed = []string{"no-such-action"}
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: env.engID, ApprovalMode: approvalMode,
		AllowedPacksTools: allowed, AutoWebResearch: true,
		LabProfiles: []string{"lab-isolated", "lab-cloud", "lab-windows", "lab-game-iap"},
		CapsJSON:    "{}", UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCampaignState(ctx, domain.CampaignState{
		EngagementID: env.engID, State: domain.CampaignDraft,
		ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}))
	goalsJSON, err := json.Marshal(env.goals)
	require.NoError(t, err)
	brief := domain.CampaignBrief{
		ID: "brief-a8-api", EngagementID: env.engID, Version: 1,
		Status:    domain.CampaignBriefApproved,
		BriefJSON: `{"objective":"A8 impact API acceptance"}`,
		ScopeJSON: `[]`, ImpactGoalsJSON: string(goalsJSON),
		TargetSnapshotHash: "sha256:" + strings.Repeat("a", 64),
		ConfirmationText:   "operator confirmed authorized scope",
		ContentHash:        "sha256:" + strings.Repeat("b", 64),
		CreatedBy:          "operator", ApprovedBy: "operator",
		ApprovedAt: now, CreatedAt: now,
	}
	require.NoError(t, st.CreateCampaignBrief(ctx, brief))
	campState, err := st.GetCampaignState(ctx, env.engID)
	require.NoError(t, err)
	campState.CurrentBriefID = brief.ID
	campState.State = domain.CampaignPlanned
	campState.UpdatedAt = now
	require.NoError(t, st.UpdateCampaignState(ctx, *campState))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: env.runID, EngagementID: env.engID, Goal: "A8 impact campaign",
		Origin: domain.OriginAPI, Status: domain.RunRunning,
		CreatedAt: now, StartedAt: now,
	}))
	require.NoError(t, st.CreateNode(ctx, domain.Node{
		ID: env.nodeID, RunID: env.runID, Type: domain.NodePlan,
		Status: domain.NodeRunning, Title: "A8 impact node",
		InputJSON: "{}", OutputJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))

	reg, err := impactplanner.NewRegistry(impactplanner.RegistryDeps{Store: st, Now: nowFn})
	require.NoError(t, err)
	require.NoError(t, reg.RegisterSourceAdapter(impactTestAdapter{entries: actions}))
	env.registry = reg
	planner, err := impactplanner.NewPlanner(impactplanner.PlannerDeps{
		Store: st, Registry: reg, Evidence: env.evSvc, Coverage: env.coverage,
		Approvals: env.approvals, Caps: env.caps,
		Cleanup: env.cleanup, Executor: env.executor, Now: nowFn,
	})
	require.NoError(t, err)
	env.planner = planner

	env.auth = NewAuth(impactAPITestToken)
	env.token = impactAPITestToken
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: env.auth, Now: nowFn,
		Vault: vaultSvc, Artifacts: art, Verify: verifySvc,
		Evidence: env.evSvc, Coverage: env.coverage, Approvals: env.approvals,
		Caps: env.caps, ImpactPlanner: planner,
	})
	env.srv = srv
	env.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(env.ts.Close)
	return env
}

func (e *impactAPIEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func (e *impactAPIEnv) doRaw(method, path, raw string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, strings.NewReader(raw))
	require.NoError(e.t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp, data
}

func (e *impactAPIEnv) seedFinding(t *testing.T, id, title string, sev domain.Severity, verified bool) (domain.Finding, domain.EvidenceCapture) {
	t.Helper()
	now := e.nowFn()
	f, err := e.verifySvc.CreateFinding(e.ctx, domain.Finding{
		ID: id, EngagementID: e.engID, RunID: e.runID, NodeID: e.nodeID,
		Title: title, Severity: sev, VulnClass: "auth_bypass",
		Status:     domain.FindingStatusCandidate,
		CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
		AffectedAssetIDsJSON: `["asset-a8"]`,
		Summary:              "A8 finding summary",
		Impact:               "A8 finding impact " + impactAPISecret,
		Remediation:          "A8 finding fix", Confidence: 0.9,
		ProvenanceAgent: "verifier", ProvenanceNode: e.nodeID,
		VerificationPolicy:     domain.VerificationPolicyStandard,
		VerificationRecordJSON: "{}", MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	var capRow domain.EvidenceCapture
	if verified {
		capRow, err = e.evSvc.Capture(e.ctx, evidence.CaptureRequest{
			EngagementID: e.engID, RunID: e.runID, NodeID: e.nodeID, FindingID: f.ID,
			Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
			Format: "json", Source: "a8-api-test", SourceRef: "a8/fixture",
			Data:                   []byte(`{"raw":"` + impactAPIRawSentinel + `"}`),
			ProvenanceJSON:         json.RawMessage(`{"test":"a8-impact-api"}`),
			RequestExemptionScopes: []string{domain.EvidenceScopeVerifier},
			CapturedBy:             "operator",
		})
		require.NoError(t, err)
		require.NoError(t, e.st.UpdateFindingStatus(e.ctx, f.ID, domain.FindingStatusVerified))
	}
	return f, capRow
}

func impactTestBinding(engID, runID, nodeID string, goals []string, budget *impactCampaignBudget) (impactCampaignApprovalBinding, string, string, error) {
	_, normalized, err := parseImpactCampaignBudget(budget)
	if err != nil {
		return impactCampaignApprovalBinding{}, "", "", err
	}
	sorted := append([]string(nil), goals...)
	if len(sorted) == 0 {
		sorted = []string{impactAPITestGoalOne, impactAPITestGoalTwo}
	}
	// Callers pass the already-sorted requested goal set.
	binding := impactCampaignApprovalBinding{
		Kind: string(domain.ApprovalKindPhase), EngagementID: engID,
		RunID: runID, NodeID: nodeID, Goals: sorted, Budget: normalized,
	}
	canonical, err := binding.CanonicalJSON()
	if err != nil {
		return impactCampaignApprovalBinding{}, "", "", err
	}
	hash, err := binding.Hash()
	if err != nil {
		return impactCampaignApprovalBinding{}, "", "", err
	}
	return binding, canonical, hash, nil
}

func TestImpactAPIRoutesAuthAndNilDepsFailClosed(t *testing.T) {
	env := newImpactAPIEnv(t, impactAPIEnvOpts{})
	goalsPath := "/api/v1/engagements/" + env.engID + "/impact-goals"
	startPath := "/api/v1/engagements/" + env.engID + "/impact-campaigns"
	campaignPath := "/api/v1/impact-campaigns/" + env.runID
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, goalsPath},
		{http.MethodPost, startPath},
		{http.MethodGet, campaignPath},
		{http.MethodGet, campaignPath + "/iterations"},
		{http.MethodGet, campaignPath + "/scorecard"},
		{http.MethodPost, campaignPath + "/stop"},
	}
	for _, tc := range routes {
		var body any
		if tc.method == http.MethodPost {
			body = map[string]any{"run_id": env.runID, "goals": env.tags()}
		}
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", body)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}

	// Scoped token default-deny: read permission cannot start or stop.
	scopedToken := "impact-api-scoped-token-0123456789"
	require.NoError(t, env.auth.AddScopedToken(scopedToken, "engagements:read"))
	beforeEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	resp, data := doJSON(t, http.MethodPost, env.ts.URL+startPath, scopedToken, map[string]any{"run_id": env.runID, "goals": env.tags()})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+campaignPath+"/stop", scopedToken, map[string]any{"reason": "denied"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	afterEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	require.Len(t, afterEvents, len(beforeEvents), "denied requests must not mutate durable events")

	// Nil planner/evidence deps fail closed with 503 on every impact route.
	st := env.st
	srv := New(Deps{Store: st, Sealer: env.sealer, Auth: NewAuth(impactAPITestToken), Now: env.nowFn})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	for _, tc := range routes {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, impactAPITestToken, map[string]any{"run_id": env.runID})
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unavailable", errorCode(t, data))
	}
}

func (e *impactAPIEnv) tags() []string {
	return []string{impactAPITestGoalOne, impactAPITestGoalTwo}
}

func TestImpactGoalsAndScorecardSeparateCandidateAndVerified(t *testing.T) {
	env := newImpactAPIEnv(t, impactAPIEnvOpts{})
	env.seedFinding(t, "finding-a8-verified", "Verified impact", domain.SeverityHigh, true)
	env.seedFinding(t, "finding-a8-candidate", "Candidate impact", domain.SeverityCritical, false)

	resp, data := env.do(http.MethodGet, "/api/v1/engagements/"+env.engID+"/impact-goals", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	require.NotContains(t, string(data), impactAPIRawSentinel)
	goalsResp := decodeObject(t, data)
	require.Equal(t, env.engID, goalsResp["engagement_id"])
	require.Equal(t, []any{impactAPITestGoalOne, impactAPITestGoalTwo}, goalsResp["goals"])
	require.Equal(t, []any{impactAPITestGoalOne, impactAPITestGoalTwo}, goalsResp["confirmed_goals"])
	verifiedComponents, ok := goalsResp["verified_components"].([]any)
	require.True(t, ok)
	require.Len(t, verifiedComponents, 1)
	require.Equal(t, "finding-a8-verified", verifiedComponents[0].(map[string]any)["ref_id"])
	require.Equal(t, true, verifiedComponents[0].(map[string]any)["verified"])
	candidateComponents, ok := goalsResp["candidate_components"].([]any)
	require.True(t, ok)
	require.Len(t, candidateComponents, 1)
	require.Equal(t, "finding-a8-candidate", candidateComponents[0].(map[string]any)["ref_id"])
	require.Equal(t, false, candidateComponents[0].(map[string]any)["verified"])
	verifiedImpact, _ := goalsResp["verified_impact"].(float64)
	candidateImpact, _ := goalsResp["candidate_impact"].(float64)
	require.Greater(t, verifiedImpact, 0.0)
	require.Greater(t, candidateImpact, 0.0)
	details, ok := goalsResp["goal_details"].([]any)
	require.True(t, ok)
	require.Len(t, details, 2)
	gaps, ok := goalsResp["gaps"].([]any)
	require.True(t, ok)
	require.Len(t, gaps, 2, "both goals have no verified goal proof yet")

	// Unknown engagement and an engagement with no approved brief never leak
	// goals or fabricate entries.
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/missing-engagement/impact-goals", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	otherNow := env.nowFn()
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-a8-empty", Name: "Empty A8", Client: "owner", ContractRef: "C-empty",
		AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: otherNow.Add(-time.Hour), ValidTo: otherNow.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: otherNow, UpdatedAt: otherNow,
	}))
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/eng-a8-empty/impact-goals", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	empty := decodeObject(t, data)
	require.Empty(t, empty["goals"])
	require.Empty(t, empty["gaps"])
	require.NotContains(t, string(data), "finding-a8-verified")

	// Auto-allowed lab campaign (risk_based) starts without a start approval.
	startBody := map[string]any{
		"run_id":  env.runID,
		"node_id": env.nodeID,
		"goals":   env.tags(),
		"budget":  map[string]any{"max_iterations": 2, "max_actions": 2, "max_no_progress": 5},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+env.engID+"/impact-campaigns", startBody)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	require.NotContains(t, string(data), impactAPIRawSentinel)
	started := decodeObject(t, data)
	require.Equal(t, env.runID, started["campaign_id"])
	require.Equal(t, env.runID, started["run_id"])
	require.Equal(t, env.engID, started["engagement_id"])
	require.Equal(t, "budget_exhausted", started["status"])
	require.Equal(t, impactplanner.StopReasonBudgetExhausted, started["stop_reason"])
	require.Equal(t, float64(2), started["iterations"])
	require.Equal(t, float64(2), started["actions"])
	require.Equal(t, true, started["cleanup_attestation_complete"])
	require.NotEmpty(t, started["cleanup_attestation_ref"])
	require.NotContains(t, string(data), "finding-a8-candidate")

	// Campaign status and scorecard separate verified/candidate impact and
	// expose the exact A7 scorecard fields plus bounded thresholds.
	campaignPath := "/api/v1/impact-campaigns/" + env.runID
	resp, data = env.do(http.MethodGet, campaignPath, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	campaignView := decodeObject(t, data)
	require.Equal(t, "budget_exhausted", campaignView["status"])
	nested, ok := campaignView["scorecard"].(map[string]any)
	require.True(t, ok)
	for _, key := range []string{
		"iterations", "actions", "verified_impact", "candidate_impact",
		"verified_chains", "attack_coverage", "time_to_impact", "interventions",
		"cleanup_attestation_complete", "fake_claim_rejects", "loop_stalls",
		"budget_exhausted", "live_skips",
	} {
		_, exists := nested[key]
		require.True(t, exists, "campaign scorecard missing %q", key)
	}
	require.Equal(t, float64(2), nested["iterations"])
	require.Equal(t, float64(2), nested["actions"])
	require.Equal(t, verifiedImpact, nested["verified_impact"])
	require.Equal(t, candidateImpact, nested["candidate_impact"])
	require.Equal(t, true, nested["cleanup_attestation_complete"])
	require.Equal(t, float64(1), nested["budget_exhausted"])
	require.NotNil(t, nested["live_skips"])

	resp, data = env.do(http.MethodGet, campaignPath+"/scorecard", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	scorecard := decodeObject(t, data)
	require.Equal(t, env.runID, scorecard["campaign_id"])
	require.Equal(t, env.engID, scorecard["engagement_id"])
	require.Equal(t, "budget_exhausted", scorecard["status"])
	for _, key := range []string{
		"iterations", "actions", "verified_impact", "candidate_impact",
		"verified_chains", "attack_coverage", "time_to_impact", "interventions",
		"cleanup_attestation_complete", "fake_claim_rejects", "loop_stalls",
		"budget_exhausted", "live_skips", "thresholds",
	} {
		_, exists := scorecard[key]
		require.True(t, exists, "scorecard response missing %q", key)
	}
	require.Equal(t, verifiedImpact, scorecard["verified_impact"])
	require.Equal(t, candidateImpact, scorecard["candidate_impact"])
	thresholds, ok := scorecard["thresholds"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, float64(0), thresholds["max_candidate_counted_as_verified"])
	require.Equal(t, float64(100), thresholds["required_simulated_rejection_percent"])

	// Ownership query check rejects a foreign engagement ID generically.
	resp, data = env.do(http.MethodGet, campaignPath+"?engagement_id=foreign", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "foreign")
	resp, data = env.do(http.MethodGet, "/api/v1/impact-campaigns/missing-campaign/scorecard", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Iterations expose only refs/hashes, paginate deterministically and never
	// leak raw evidence or secrets.
	resp, data = env.do(http.MethodGet, campaignPath+"/iterations?limit=1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	require.NotContains(t, string(data), impactAPIRawSentinel)
	pageOne := decodeObject(t, data)
	rowsOne := pageOne["data"].([]any)
	require.Len(t, rowsOne, 1)
	paginationOne := pageOne["pagination"].(map[string]any)
	require.Equal(t, float64(2), paginationOne["total"])
	require.Equal(t, true, paginationOne["has_more"])
	nextCursor, _ := paginationOne["next_cursor"].(string)
	require.NotEmpty(t, nextCursor)
	rowOne := rowsOne[0].(map[string]any)
	require.NotEmpty(t, rowOne["plan_hash"])
	require.NotEmpty(t, rowOne["result_hash"])
	require.NotEmpty(t, rowOne["state_hash_before"])
	require.NotEmpty(t, rowOne["state_hash_after"])
	require.NotContains(t, rowOne, "plan")
	require.NotContains(t, rowOne, "prompt")
	require.NotContains(t, rowOne, "evidence")
	require.NotContains(t, rowOne, "raw")
	resp, data = env.do(http.MethodGet, campaignPath+"/iterations?limit=1&cursor="+nextCursor, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	pageTwo := decodeObject(t, data)
	rowsTwo := pageTwo["data"].([]any)
	require.Len(t, rowsTwo, 1)
	require.NotEqual(t, rowOne["id"], rowsTwo[0].(map[string]any)["id"])
	paginationTwo := pageTwo["pagination"].(map[string]any)
	require.Equal(t, false, paginationTwo["has_more"])
	require.Equal(t, "", paginationTwo["next_cursor"])
	for _, bad := range []string{"limit=0", "limit=201", "limit=abc", "cursor=not-a-cursor", "cursor=notbase64!"} {
		resp, data = env.do(http.MethodGet, campaignPath+"/iterations?"+bad, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad+": "+string(data))
	}

	// Audit events are redacted and the hash chain remains valid.
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: impactEventStarted, Limit: 100})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, impactAPISecret)
	require.NotContains(t, events[0].PayloadJSON, impactAPIRawSentinel)
	require.Contains(t, events[0].PayloadJSON, env.runID)
	require.Contains(t, events[0].PayloadJSON, `"cleanup_attestation_complete":true`)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestImpactStartStrictJSONGoalsBudgetAndPolicy(t *testing.T) {
	env := newImpactAPIEnv(t, impactAPIEnvOpts{})
	startPath := "/api/v1/engagements/" + env.engID + "/impact-campaigns"
	baseBody := func() map[string]any {
		return map[string]any{
			"run_id": env.runID, "node_id": env.nodeID,
			"goals": []string{impactAPITestGoalOne},
		}
	}

	// Strict JSON: unknown fields and trailing JSON are rejected.
	resp, data := env.doRaw(http.MethodPost, startPath, `{"run_id":"`+env.runID+`","approved":true}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.doRaw(http.MethodPost, startPath, `{"run_id":"`+env.runID+`"} {}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.doRaw(http.MethodPost, startPath, `{"run_id":"`+env.runID+`","goals":["info_exposure"],"budget":{"unknown_budget":1}}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.doRaw(http.MethodPost, startPath, `not-json`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Goal subset validation: new/unconfirmed/operator-only action names are
	// rejected; empty goals defaults to the operator-confirmed fixed set.
	for _, goals := range [][]string{
		{"not_a_real_goal"},
		{"crypto_sweep_execute"},
		{impactAPITestGoalOne, "new_subgoal"},
		{""},
	} {
		body := baseBody()
		body["goals"] = goals
		resp, data = env.do(http.MethodPost, startPath, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, fmt.Sprint(goals)+": "+string(data))
	}
	// Budget bounds and invalid values fail closed before side effects.
	for _, budget := range []map[string]any{
		{"max_iterations": -1},
		{"max_iterations": 201},
		{"max_actions": 501},
		{"max_wall_clock_seconds": 3601},
		{"max_tokens": 1000001},
		{"max_no_progress": 51},
	} {
		body := baseBody()
		body["budget"] = budget
		resp, data = env.do(http.MethodPost, startPath, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	}
	// Missing run/invalid node fields.
	resp, data = env.do(http.MethodPost, startPath, map[string]any{"goals": []string{impactAPITestGoalOne}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, startPath, map[string]any{"run_id": env.runID, "node_id": "missing-node"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/missing/impact-campaigns", baseBody())
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Cross-engagement run/node/approval is rejected generically without
	// leaking foreign IDs and without creating ledger events/consuming approval.
	now := env.nowFn()
	otherEng := "eng-a8-foreign"
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: otherEng, Name: "Foreign A8", Client: "owner", ContractRef: "C-foreign",
		AuthorizedBy: "owner", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: otherEng, ApprovalMode: domain.ApprovalModeStrict,
		AllowedPacksTools: []string{impactAPITestActionID}, AutoWebResearch: true,
		CapsJSON: "{}", UpdatedAt: now,
	}))
	require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
		ID: "run-a8-foreign", EngagementID: otherEng, Goal: "foreign",
		Origin: domain.OriginAPI, Status: domain.RunRunning, CreatedAt: now, StartedAt: now,
	}))
	require.NoError(t, env.st.CreateNode(env.ctx, domain.Node{
		ID: "node-a8-foreign", RunID: "run-a8-foreign", Type: domain.NodePlan,
		Status: domain.NodeRunning, Title: "foreign", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
	resp, data = env.do(http.MethodPost, startPath, map[string]any{"run_id": "run-a8-foreign"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "run-a8-foreign")
	require.Equal(t, "forbidden", errorCode(t, data))
	resp, data = env.do(http.MethodPost, startPath, map[string]any{"run_id": env.runID, "node_id": "node-a8-foreign"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "node-a8-foreign")

	_, canonical, hash, err := impactTestBinding(env.engID, env.runID, env.nodeID, []string{impactAPITestGoalOne}, nil)
	require.NoError(t, err)
	foreignApr, err := env.approvals.Request(env.ctx, approval.RequestInput{
		EngagementID: otherEng, ApprovalKind: domain.ApprovalKindPhase,
		RunID: "run-a8-foreign", NodeID: "node-a8-foreign",
		ProposedActionJSON: canonical, InvocationHash: hash,
	})
	require.NoError(t, err)
	_, err = env.approvals.Decide(env.ctx, foreignApr.ID, domain.ApprovalApproved, "foreign approval")
	require.NoError(t, err)
	body := baseBody()
	body["approval_id"] = foreignApr.ID
	body["approval_hash"] = hash
	resp, data = env.do(http.MethodPost, startPath, body)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "forbidden", errorCode(t, data))
	aprRow, err := env.st.GetApproval(env.ctx, foreignApr.ID)
	require.NoError(t, err)
	require.True(t, aprRow.ConsumedAt.IsZero(), "cross-engagement approval must not be consumed")

	// Policy denied (archived engagement) returns 403 and no side effects.
	engRow, err := env.st.GetEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	archived := *engRow
	archived.Status = domain.EngagementArchived
	require.NoError(t, env.st.UpdateEngagement(env.ctx, archived))
	eventsBefore, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: impactplanner.EventKindImpactPlannerIteration, Limit: 100})
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, startPath, baseBody())
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "policy_denied", errorCode(t, data))
	eventsAfter, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: impactplanner.EventKindImpactPlannerIteration, Limit: 100})
	require.NoError(t, err)
	require.Len(t, eventsAfter, len(eventsBefore))
}

func TestImpactStartApprovalStepUpTamperReplayExpired(t *testing.T) {
	env := newImpactAPIEnv(t, impactAPIEnvOpts{approval: domain.ApprovalModeStrict})
	startPath := "/api/v1/engagements/" + env.engID + "/impact-campaigns"
	requestBody := func() map[string]any {
		return map[string]any{
			"run_id": env.runID, "node_id": env.nodeID,
			"goals":  env.tags(),
			"budget": map[string]any{"max_iterations": 1, "max_actions": 1, "max_no_progress": 5},
		}
	}

	// First request creates a pending shared U1 phase approval and returns the
	// canonical step-up envelope; no campaign/ledger side effects exist yet.
	resp, data := env.do(http.MethodPost, startPath, requestBody())
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	stepUp := decodeObject(t, data)
	require.Equal(t, "step_up_required", stepUp["error"])
	approvalID, _ := stepUp["approval_id"].(string)
	approvalHash, _ := stepUp["approval_hash"].(string)
	require.NotEmpty(t, approvalID)
	require.Equal(t, 64, len(approvalHash))
	require.Equal(t, string(domain.ApprovalKindPhase), stepUp["approval_kind"])
	classes, ok := stepUp["required_classes"].([]any)
	require.True(t, ok)
	require.Contains(t, classes, impactApprovalActionClass)
	require.Contains(t, classes, string(domain.ApprovalKindPhase))
	require.NotEmpty(t, stepUp["reason"])

	binding, canonical, expectedHash, err := impactTestBinding(env.engID, env.runID, env.nodeID, env.tags(), &impactCampaignBudget{
		MaxIterations: 1, MaxActions: 1, MaxNoProgress: 5,
	})
	require.NoError(t, err)
	require.Equal(t, expectedHash, approvalHash)
	require.NoError(t, json.Unmarshal([]byte(canonical), new(map[string]any)))
	pending, err := env.st.ListApprovals(env.ctx, domain.ApprovalPending, env.engID)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, approvalID, pending[0].ID)
	require.Equal(t, domain.ApprovalKindPhase, pending[0].ApprovalKind)
	require.Equal(t, env.engID, pending[0].EngagementID)
	require.Equal(t, env.runID, pending[0].RunID)
	require.Equal(t, env.nodeID, pending[0].NodeID)
	require.Equal(t, approvalHash, pending[0].InvocationHash)
	require.Equal(t, canonical, pending[0].ProposedActionJSON)
	var storedBinding impactCampaignApprovalBinding
	require.NoError(t, json.Unmarshal([]byte(pending[0].ProposedActionJSON), &storedBinding))
	require.Equal(t, binding, storedBinding)
	require.NotContains(t, pending[0].ProposedActionJSON, impactAPISecret)
	_, stateErr := env.planner.CampaignState(env.ctx, env.runID)
	require.ErrorIs(t, stateErr, impactplanner.ErrCampaignNotFound)

	// Re-request reuses the same pending approval and does not duplicate the
	// audit event; requesting without approval never self-approves.
	resp, data = env.do(http.MethodPost, startPath, requestBody())
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, approvalID, decodeObject(t, data)["approval_id"])
	reqEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: impactEventApprovalRequested, Limit: 100})
	require.NoError(t, err)
	require.Len(t, reqEvents, 1)
	require.NotContains(t, reqEvents[0].PayloadJSON, impactAPISecret)

	// Presenting a pending approval is rejected and does not consume it.
	pendingReq := requestBody()
	pendingReq["approval_id"] = approvalID
	pendingReq["approval_hash"] = approvalHash
	resp, data = env.do(http.MethodPost, startPath, pendingReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	row, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, row.ConsumedAt.IsZero())

	// Deny through the shared U1 route; retry remains rejected.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/deny", map[string]any{"reason": "operator denied"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, startPath, pendingReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Create a new pending approval and approve it via the shared U1 API.
	resp, data = env.do(http.MethodPost, startPath, requestBody())
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	stepUp = decodeObject(t, data)
	approvalID = stepUp["approval_id"].(string)
	approvalHash = stepUp["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "operator approved"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])

	// Wrong hash is rejected without consuming the approval.
	wrongHashReq := requestBody()
	wrongHashReq["approval_id"] = approvalID
	wrongHashReq["approval_hash"] = strings.Repeat("0", 64)
	resp, data = env.do(http.MethodPost, startPath, wrongHashReq)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	row, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, row.ConsumedAt.IsZero())

	// Tampered budget changes the canonical hash and is rejected.
	tamperedReq := requestBody()
	tamperedReq["budget"] = map[string]any{"max_iterations": 2, "max_actions": 1, "max_no_progress": 5}
	tamperedReq["approval_id"] = approvalID
	tamperedReq["approval_hash"] = approvalHash
	resp, data = env.do(http.MethodPost, startPath, tamperedReq)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	row, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, row.ConsumedAt.IsZero())

	// Exact request consumes the approval once and runs the bounded campaign.
	approvedReq := requestBody()
	approvedReq["approval_id"] = approvalID
	approvedReq["approval_hash"] = approvalHash
	resp, data = env.do(http.MethodPost, startPath, approvedReq)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	require.Equal(t, "budget_exhausted", decodeObject(t, data)["status"])
	row, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, row.ConsumedAt.IsZero())
	require.Equal(t, "impact_campaign:"+env.runID, row.ConsumedRef)

	// Replaying the consumed approval fails closed with no new iterations.
	iterationsBefore, err := env.planner.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterationsBefore, 1)
	resp, data = env.do(http.MethodPost, startPath, approvedReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_consumed", errorCode(t, data))
	iterationsAfter, err := env.planner.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Len(t, iterationsAfter, len(iterationsBefore))

	// Server-side proposed-action tamper is rejected even with the right hash.
	_, _, tamperHash, err := impactTestBinding(env.engID, env.runID, env.nodeID, env.tags(), &impactCampaignBudget{
		MaxIterations: 1, MaxActions: 1, MaxNoProgress: 5,
	})
	require.NoError(t, err)
	tamperedApr, err := env.approvals.Request(env.ctx, approval.RequestInput{
		EngagementID: env.engID, ApprovalKind: domain.ApprovalKindPhase,
		RunID: env.runID, NodeID: env.nodeID,
		ProposedActionJSON: `{"kind":"phase","engagement_id":"` + env.engID + `"}`,
		InvocationHash:     tamperHash,
	})
	require.NoError(t, err)
	_, err = env.approvals.Decide(env.ctx, tamperedApr.ID, domain.ApprovalApproved, "tampered")
	require.NoError(t, err)
	tamperReq := requestBody()
	tamperReq["approval_id"] = tamperedApr.ID
	tamperReq["approval_hash"] = tamperHash
	resp, data = env.do(http.MethodPost, startPath, tamperReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	row, err = env.st.GetApproval(env.ctx, tamperedApr.ID)
	require.NoError(t, err)
	require.True(t, row.ConsumedAt.IsZero())

	// Expired pending and approved approvals are rejected.
	env2 := newImpactAPIEnv(t, impactAPIEnvOpts{approval: domain.ApprovalModeStrict})
	startPath2 := "/api/v1/engagements/" + env2.engID + "/impact-campaigns"
	body2 := map[string]any{
		"run_id": env2.runID, "node_id": env2.nodeID,
		"goals":  env2.tags(),
		"budget": map[string]any{"max_iterations": 1, "max_actions": 1, "max_no_progress": 5},
	}
	resp, data = env2.do(http.MethodPost, startPath2, body2)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step2 := decodeObject(t, data)
	expID := step2["approval_id"].(string)
	expHash := step2["approval_hash"].(string)
	resp, data = env2.do(http.MethodPost, "/api/v1/approvals/"+expID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	env2.clock.Advance(61 * time.Minute)
	expBody := map[string]any{
		"run_id": env2.runID, "node_id": env2.nodeID,
		"goals":       env2.tags(),
		"budget":      map[string]any{"max_iterations": 1, "max_actions": 1, "max_no_progress": 5},
		"approval_id": expID, "approval_hash": expHash,
	}
	resp, data = env2.do(http.MethodPost, startPath2, expBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	require.Contains(t, string(data), "expired")
	events, err := env2.st.ListEventsFiltered(env2.ctx, store.EventFilter{Kind: impactEventStarted, Limit: 100})
	require.NoError(t, err)
	require.Empty(t, events)
}

func TestImpactCampaignStopCleanupAttestationAndSanitizedAudit(t *testing.T) {
	action := impactTestAction("api_impact_gated", func(entry *impactplanner.ActionEntry) {
		entry.RequiresApproval = true
	})
	var pendingCleanup atomic.Bool
	pendingCleanup.Store(true)
	env := newImpactAPIEnv(t, impactAPIEnvOpts{
		actions: []impactplanner.ActionEntry{action},
		cleanupFn: func(context.Context, string, string) (impactplanner.CleanupAttestation, error) {
			if pendingCleanup.Load() {
				return impactplanner.CleanupAttestation{
					AttestationRef: "cleanup_attestation:sha256:" + strings.Repeat("d", 64),
					Complete:       false, Pending: 1,
				}, nil
			}
			return impactplanner.CleanupAttestation{
				AttestationRef: "cleanup_attestation:sha256:" + strings.Repeat("e", 64),
				Complete:       true,
			}, nil
		},
	})
	startPath := "/api/v1/engagements/" + env.engID + "/impact-campaigns"
	resp, data := env.do(http.MethodPost, startPath, map[string]any{
		"run_id": env.runID, "node_id": env.nodeID,
		"goals": []string{impactAPITestGoalOne},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	started := decodeObject(t, data)
	require.Equal(t, "approval_wait", started["status"])
	require.Equal(t, impactplanner.StopReasonApprovalWait, started["stop_reason"])
	require.Equal(t, false, started["cleanup_attestation_complete"])
	require.Zero(t, started["iterations"])

	campaignPath := "/api/v1/impact-campaigns/" + env.runID
	// Stop body validation: duplicate/unknown fields and oversized reason.
	resp, data = env.doRaw(http.MethodPost, campaignPath+"/stop", `{"reason":"x","approved":true}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.doRaw(http.MethodPost, campaignPath+"/stop", `{"reason":"x"} {}`)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, campaignPath+"/stop", map[string]any{"reason": strings.Repeat("x", 129)})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Cleanup pending refuses completion with 409 and records the stop without
	// claiming cleanup; denied ownership/query paths have no side effect.
	resp, data = env.do(http.MethodPost, campaignPath+"/stop?engagement_id=foreign", map[string]any{"reason": "denied"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	iterationsBefore, err := env.planner.ListIterations(env.ctx, env.runID)
	require.NoError(t, err)
	require.Empty(t, iterationsBefore)

	reason := "stop " + impactAPISecret + " \u0001 please"
	resp, data = env.do(http.MethodPost, campaignPath+"/stop", map[string]any{"reason": reason})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "cleanup_pending", errorCode(t, data))
	require.Contains(t, string(data), `"cleanup_attestation_complete":false`)
	require.NotContains(t, string(data), impactAPISecret)
	state, err := env.planner.CampaignState(env.ctx, env.runID)
	require.NoError(t, err)
	require.Equal(t, impactplanner.CampaignStatusStopped, state.Status)
	require.False(t, state.CleanupComplete)
	resp, data = env.do(http.MethodGet, campaignPath, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, false, decodeObject(t, data)["cleanup_attestation_complete"])

	// Resolve cleanup and retry idempotently: cleanup attestation completes,
	// stop reason is sanitized and redacted, and no secret reaches events.
	pendingCleanup.Store(false)
	resp, data = env.do(http.MethodPost, campaignPath+"/stop", map[string]any{"reason": reason})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), impactAPISecret)
	stopped := decodeObject(t, data)
	require.Equal(t, "stopped", stopped["status"])
	stopReason, _ := stopped["stop_reason"].(string)
	require.Contains(t, stopReason, "[REDACTED]")
	require.Equal(t, true, stopped["cleanup_attestation_complete"])
	cleanupRef, _ := stopped["cleanup_attestation_ref"].(string)
	require.NotEmpty(t, cleanupRef)
	require.Contains(t, cleanupRef, strings.Repeat("e", 64))

	// Empty body stop is idempotent and preserves the terminal attestation.
	resp, data = env.doRaw(http.MethodPost, campaignPath+"/stop", ``)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	again := decodeObject(t, data)
	require.Equal(t, cleanupRef, again["cleanup_attestation_ref"])
	require.Equal(t, "stopped", again["status"])

	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: impactEventStopped, Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	sawRedacted := false
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, impactAPISecret)
		if strings.Contains(ev.PayloadJSON, "[REDACTED]") {
			sawRedacted = true
		}
	}
	require.True(t, sawRedacted, "sanitized stop reason must be audited redacted")
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// Stop unknown campaign returns 404.
	resp, data = env.do(http.MethodPost, "/api/v1/impact-campaigns/missing/stop", map[string]any{"reason": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestImpactOperatorOnlyMatrixDeclaresRoutes(t *testing.T) {
	env := newImpactAPIEnv(t, impactAPIEnvOpts{})
	actual := map[string]bool{}
	err := chi.Walk(env.srv.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		actual[method+" "+normalizeAuditRoutePath(route)] = true
		return nil
	})
	require.NoError(t, err)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/engagements/{id}/impact-campaigns"},
		{http.MethodPost, "/api/v1/impact-campaigns/{id}/stop"},
	} {
		key := tc.method + " " + tc.path
		require.True(t, actual[key], "impact mutation route %s must be registered", key)
		surface, ok := operatorsurface.OperatorOnlyAPIRoute(tc.method, tc.path)
		require.True(t, ok, "impact mutation route %s must be declared operator-only", key)
		require.NotEmpty(t, surface.Action)
		require.NotEmpty(t, surface.Category)
		disposition, ok := classifyNonGetAPIRoute(tc.method, tc.path, map[string]bool{key: true}, map[string]string{})
		require.True(t, ok)
		require.Equal(t, mutationDispositionOperatorOnly, disposition)
	}
	// Read routes are GET and must not be declared as operator-only mutations.
	for _, path := range []string{
		"/api/v1/engagements/{id}/impact-goals",
		"/api/v1/impact-campaigns/{id}",
		"/api/v1/impact-campaigns/{id}/iterations",
		"/api/v1/impact-campaigns/{id}/scorecard",
	} {
		key := "GET " + path
		require.True(t, actual[key], "impact read route %s must be registered", key)
		disposition, ok := classifyNonGetAPIRoute(http.MethodGet, path, map[string]bool{}, map[string]string{})
		require.True(t, ok)
		require.Equal(t, mutationDispositionRead, disposition)
	}
}
