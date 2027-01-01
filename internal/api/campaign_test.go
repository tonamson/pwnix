package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type fakeCampaignPlanExecutor struct {
	mu        sync.Mutex
	starts    []domain.CampaignPlan
	updates   []domain.CampaignPlan
	nextRunID string
	startErr  error
	updateErr error
}

func (f *fakeCampaignPlanExecutor) StartCampaignPlan(_ context.Context, plan domain.CampaignPlan) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, plan)
	if f.startErr != nil {
		return "", f.startErr
	}
	if f.nextRunID != "" {
		return f.nextRunID, nil
	}
	return "run-api-1", nil
}

func (f *fakeCampaignPlanExecutor) ApplyCampaignPlanUpdate(_ context.Context, plan domain.CampaignPlan) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, plan)
	return f.updateErr
}

type fakeCampaignLabEnqueuer struct {
	mu    sync.Mutex
	calls []engine.LabReplayPayload
}

func (f *fakeCampaignLabEnqueuer) EnqueueCampaignLab(_ context.Context, payload engine.LabReplayPayload) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, payload)
	return "lab-job-" + payload.Action, nil
}

type campaignAPITestEnv struct {
	t      *testing.T
	ctx    context.Context
	ts     *httptest.Server
	st     *store.Store
	token  string
	svc    *campaign.Service
	cov    *campaign.CoverageService
	red    *vault.Redactor
	exec   *fakeCampaignPlanExecutor
	labEnq *fakeCampaignLabEnqueuer
	now    time.Time
	nowFn  func() time.Time
}

func newCampaignAPITestServer(t *testing.T) (*httptest.Server, *store.Store, string, *campaignAPITestEnv) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	token := "campaign-api-test-token-0123456789abcdef"
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	redactor := vault.NewRedactor()
	redactor.AddSecret("Sup3rSecret!")
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn}
	exec := &fakeCampaignPlanExecutor{nextRunID: "run-api-1"}
	svc := campaign.NewService(st, redactor)
	svc.Now = nowFn
	svc.Executor = exec
	cov := campaign.NewCoverageService(st, redactor)
	cov.Now = nowFn
	labEnq := &fakeCampaignLabEnqueuer{}
	notifySvc := &campaign.NotifyService{Store: st, Redactor: redactor, Now: nowFn}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Now: nowFn,
		Vault:               vaultSvc,
		Verify:              &verify.Service{Store: st, Now: nowFn},
		Approvals:           &approval.Service{Store: st, Now: nowFn},
		Caps:                &policy.CapTracker{Store: st, Now: nowFn},
		Campaign:            svc,
		Coverage:            cov,
		CampaignLab:         &engine.LabService{Store: st, Redactor: redactor, Now: nowFn},
		CampaignNotify:      notifySvc,
		CampaignLabEnqueuer: labEnq,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	env := &campaignAPITestEnv{
		t: t, ctx: ctx, ts: ts, st: st, token: token, svc: svc, cov: cov,
		red: redactor, exec: exec, labEnq: labEnq, now: now, nowFn: nowFn,
	}
	return ts, st, token, env
}

func campaignAPIValidBriefInput() campaign.BriefInput {
	return campaign.BriefInput{
		Name:      "xenforo audit",
		Objective: "prove maximum impact against the approved target",
		Targets:   []campaign.TargetSpec{{Kind: "url", Value: "http://172.33.10.20:8080"}},
		ScopeDelta: []campaign.ScopeRuleSpec{{
			Type: "url", Value: "http://172.33.10.20:8080", Note: "owner confirmed testing rights",
		}},
		ImpactGoals: []string{"account_takeover_admin", "rce_code_execution"},
	}
}

func campaignAPIConfirmFirstPlan(t *testing.T, env *campaignAPITestEnv, engID string) (domain.CampaignBrief, domain.CampaignPlan) {
	t.Helper()
	brief, err := env.svc.ProposeBrief(env.ctx, engID, campaignAPIValidBriefInput())
	require.NoError(t, err)
	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/campaigns/"+engID+"/briefs/1/confirm", env.token, map[string]any{
		"confirmation_text":    "I confirm I am authorized to test these targets",
		"target_snapshot_hash": brief.TargetSnapshotHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	plan, err := env.svc.ProposePlan(env.ctx, engID, campaign.PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID, GoalSummary: "initial campaign plan",
		PlanJSON:   json.RawMessage(`{"steps":["recon","verify"]}`),
		ReasonJSON: json.RawMessage(`{"why":"approved brief"}`),
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/campaigns/"+engID+"/plans/"+plan.ID+"/confirm", env.token, map[string]any{
		"content_hash": plan.ContentHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	storedPlan, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	storedBrief, err := env.st.GetCampaignBrief(env.ctx, brief.ID)
	require.NoError(t, err)
	return *storedBrief, *storedPlan
}

func TestCampaignAPIAuthValidationConfirmAndOwnership(t *testing.T) {
	ts, st, token, env := newCampaignAPITestServer(t)

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/campaigns"},
		{http.MethodGet, "/api/v1/campaigns"},
		{http.MethodGet, "/api/v1/campaigns/camp-1"},
		{http.MethodGet, "/api/v1/campaigns/camp-1/briefs"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/briefs/1/confirm"},
		{http.MethodGet, "/api/v1/campaigns/camp-1/plans"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/plans/plan-1/confirm"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/scope-proposals/prop-1/confirm"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/report-waiver"},
		{http.MethodGet, "/api/v1/campaigns/camp-1/coverage?kind=endpoint&status=untested&run_id=run-1"},
		{http.MethodGet, "/api/v1/campaigns/camp-1/iterations"},
		{http.MethodGet, "/api/v1/campaigns/camp-1/labs"},
		{http.MethodGet, "/api/v1/campaigns/camp-1/triggers"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/labs/lab-1/start"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/labs/lab-1/stop"},
		{http.MethodPost, "/api/v1/campaigns/camp-1/labs/lab-1/replay"},
		{http.MethodGet, "/api/v1/agents/skills"},
	}
	for _, tc := range routes {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}

	// Unknown JSON fields / client-supplied actor fields are rejected.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, map[string]any{"name": "x", "approved_by": "attacker"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, map[string]any{"name": "x", "actor": "attacker"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Create draft campaign: no scope rules, no runs, supervisor thread exists.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, map[string]any{"name": "xenforo"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	engID := created["engagement_id"].(string)
	threadID := created["thread_id"].(string)
	require.NotEmpty(t, engID)
	require.NotEmpty(t, threadID)
	require.Equal(t, "draft", created["state"])
	_, err := st.GetSupervisorThread(env.ctx, threadID)
	require.NoError(t, err)
	rules, err := st.ListScopeRules(env.ctx, engID)
	require.NoError(t, err)
	require.Empty(t, rules)
	runs, err := st.ListRunsByEngagement(env.ctx, engID)
	require.NoError(t, err)
	require.Empty(t, runs)
	state, err := st.GetCampaignState(env.ctx, engID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignDraft, state.State)

	// Empty body is accepted (optional name/notes) and defaults locally.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotEmpty(t, decodeObject(t, data)["engagement_id"])

	brief, err := env.svc.ProposeBrief(env.ctx, engID, campaignAPIValidBriefInput())
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/briefs/1/confirm", token, map[string]any{
		"confirmation_text":    "I confirm I am authorized to test these targets",
		"target_snapshot_hash": "sha256:" + strings.Repeat("0", 64),
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "campaign_conflict", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/briefs/1/confirm", token, map[string]any{
		"confirmation_text":    "I confirm I am authorized to test these targets",
		"target_snapshot_hash": brief.TargetSnapshotHash,
		"approved_by":          "attacker",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/briefs/1/confirm", token, map[string]any{
		"confirmation_text":    "I confirm I am authorized to test these targets",
		"target_snapshot_hash": brief.TargetSnapshotHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "planned", decodeObject(t, data)["state"])
	eng, err := st.GetEngagement(env.ctx, engID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, eng.Status)
	require.Equal(t, "operator", eng.AuthorizedBy)
	require.Equal(t, "campaign:"+engID, eng.ContractRef)
	rules, _ = st.ListScopeRules(env.ctx, engID)
	require.Len(t, rules, 1)
	state, _ = st.GetCampaignState(env.ctx, engID)
	require.Equal(t, domain.CampaignPlanned, state.State)
	// Replay confirmation conflicts without side effects.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/briefs/1/confirm", token, map[string]any{
		"confirmation_text":    "I confirm I am authorized to test these targets",
		"target_snapshot_hash": brief.TargetSnapshotHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	storedBrief, _ := st.GetCampaignBrief(env.ctx, brief.ID)
	plan, err := env.svc.ProposePlan(env.ctx, engID, campaign.PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: storedBrief.ID, GoalSummary: "initial campaign plan",
		PlanJSON: json.RawMessage(`{"steps":["recon","verify"]}`), ReasonJSON: json.RawMessage(`{"why":"approved brief"}`),
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/plans/"+plan.ID+"/confirm", token, map[string]any{"content_hash": "sha256:" + strings.Repeat("0", 64)})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "campaign_conflict", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/plans/"+plan.ID+"/confirm", token, map[string]any{
		"content_hash": plan.ContentHash, "approved_by": "attacker",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/plans/"+plan.ID+"/confirm", token, map[string]any{"content_hash": plan.ContentHash})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	confirmedPlan := decodeObject(t, data)
	require.Equal(t, "run-api-1", confirmedPlan["run_id"])
	require.Equal(t, "iterating", confirmedPlan["state"])
	require.Len(t, env.exec.starts, 1)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/plans/"+plan.ID+"/confirm", token, map[string]any{"content_hash": plan.ContentHash})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Len(t, env.exec.starts, 1)
	storedPlan, _ := st.GetCampaignPlan(env.ctx, plan.ID)
	require.Equal(t, "run-api-1", storedPlan.RunID)

	// Scope proposal confirmation requires the stored attestation and replays conflict.
	proposal, err := env.svc.ProposeScopeUpdate(env.ctx, engID, campaign.ScopeDeltaInput{
		Add:         []campaign.ScopeRuleSpec{{Type: "domain", Value: "extra.example.com"}},
		Attestation: "I confirm adding extra.example.com to scope",
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+proposal.ID+"/confirm", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+proposal.ID+"/confirm", token, map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+proposal.ID+"/confirm", token, map[string]any{"attestation": "   "})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+proposal.ID+"/confirm", token, map[string]any{"attestation": "wrong attestation"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+proposal.ID+"/confirm", token, map[string]any{"attestation": proposal.AttestationText})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rules, _ = st.ListScopeRules(env.ctx, engID)
	require.Len(t, rules, 2)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+proposal.ID+"/confirm", token, map[string]any{"attestation": proposal.AttestationText})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Cross-engagement proposal ownership fails closed.
	other, _, err := env.svc.CreateDraft(env.ctx, "other", "")
	require.NoError(t, err)
	ob, err := env.svc.ProposeBrief(env.ctx, other.ID, campaignAPIValidBriefInput())
	require.NoError(t, err)
	_, err = env.svc.ConfirmBrief(env.ctx, other.ID, ob.Version, "confirm", ob.TargetSnapshotHash, nil)
	require.NoError(t, err)
	otherProposal, err := env.svc.ProposeScopeUpdate(env.ctx, other.ID, campaign.ScopeDeltaInput{
		Add: []campaign.ScopeRuleSpec{{Type: "domain", Value: "other.example.com"}}, Attestation: "owner authorized other.example.com",
	})
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/scope-proposals/"+otherProposal.ID+"/confirm", token, map[string]any{"attestation": otherProposal.AttestationText})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Waiver requires >= 10 character reason, records once.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/report-waiver", token, map[string]any{"reason": "short"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/report-waiver", token, map[string]any{"reason": "owner accepts partial report due to time cap"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, decodeObject(t, data)["incomplete"])
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/report-waiver", token, map[string]any{"reason": "another waiver attempt should conflict"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))

	// Detail, list, briefs and plans.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detail := decodeObject(t, data)
	require.Equal(t, engID, detail["engagement_id"])
	require.Equal(t, "iterating", detail["state"])
	require.NotNil(t, detail["latest_brief"])
	require.NotNil(t, detail["approved_brief"])
	require.NotNil(t, detail["latest_plan"])
	require.NotNil(t, detail["approved_plan"])
	require.Equal(t, true, detail["waiver_recorded"])
	require.Equal(t, true, detail["incomplete"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list := decodeObject(t, data)["data"].([]any)
	require.GreaterOrEqual(t, len(list), 1)
	found := false
	for _, raw := range list {
		item := raw.(map[string]any)
		if item["engagement_id"] == engID {
			found = true
			require.Equal(t, "iterating", item["state"])
		}
	}
	require.True(t, found)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/briefs", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeObject(t, data)["data"].([]any), 1)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/plans", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeObject(t, data)["data"].([]any), 1)

	// Missing campaign/engagement ownership -> 404; cross-engagement lab -> 404.
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/missing/coverage", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NoError(t, st.VerifyEventChain(env.ctx))
}

func TestCampaignAPICoverageLabsTriggersIterationsAndSkills(t *testing.T) {
	ts, st, token, env := newCampaignAPITestServer(t)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, map[string]any{"name": "coverage campaign"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	engID := decodeObject(t, data)["engagement_id"].(string)
	_, plan := campaignAPIConfirmFirstPlan(t, env, engID)
	require.NoError(t, st.CreateRun(env.ctx, domain.Run{
		ID: plan.RunID, EngagementID: engID, Goal: "campaign run", Origin: domain.OriginSupervisor,
		Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: env.now,
	}))

	endpoint, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: engID, RunID: plan.RunID, Kind: domain.CoverageEndpoint,
		DedupeKey: "GET:/login", Title: "GET /login", Source: "recon",
		Metadata: map[string]any{"note": "Sup3rSecret!"},
	})
	require.NoError(t, err)
	input, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: engID, RunID: plan.RunID, Kind: domain.CoverageInput,
		DedupeKey: "form:login:email", Title: "login email", Source: "recon",
	})
	require.NoError(t, err)
	require.NoError(t, env.cov.UpdateStatus(env.ctx, engID, input.ID, domain.CoverageVerified, "", "verified by verifier evidence", "verifier", []string{"ev-1"}, []string{"finding-1"}))
	param, err := env.cov.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: engID, Kind: domain.CoverageParam, DedupeKey: "param:q", Title: "q param",
	})
	require.NoError(t, err)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/coverage", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	all := decodeObject(t, data)["data"].([]any)
	require.Len(t, all, 3)
	require.NotContains(t, string(data), "Sup3rSecret!")
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/coverage?kind=endpoint", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	filtered := decodeObject(t, data)["data"].([]any)
	require.Len(t, filtered, 1)
	require.Equal(t, endpoint.ID, filtered[0].(map[string]any)["id"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/coverage?status=verified", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verified := decodeObject(t, data)["data"].([]any)
	require.Len(t, verified, 1)
	require.Equal(t, input.ID, verified[0].(map[string]any)["id"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/coverage?run_id="+plan.RunID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Len(t, decodeObject(t, data)["data"].([]any), 2)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/coverage?kind=bogus", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/coverage?status=bogus", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	_ = param

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/iterations", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	iterations := decodeObject(t, data)["data"].([]any)
	require.NotEmpty(t, iterations)
	firstIter := iterations[0].(map[string]any)
	require.Equal(t, plan.ID, firstIter["plan_id"])
	require.Equal(t, plan.RunID, firstIter["run_id"])
	require.Equal(t, "queued", firstIter["run_status"])
	require.Equal(t, float64(1), firstIter["iteration"])

	// V3 lab rows: masked seeds, redacted spec notes, replay gate requires ready lab + approved plan.
	spec := campaign.LabSpec{
		Kind: campaign.LabKindReplicaService, ServiceName: "web", Port: 8080,
		SeedAccounts: []campaign.SeedAccount{{Role: "admin", Username: "admin", CredentialRef: "cred-lab-admin"}},
		Notes:        "lab notes Sup3rSecret!",
	}
	specJSON, err := campaign.MarshalLabSpec(spec)
	require.NoError(t, err)
	mkLab := func(id string, status domain.LabStatus) {
		require.NoError(t, st.CreateCampaignLab(env.ctx, domain.CampaignLab{
			ID: id, EngagementID: engID, PlanID: plan.ID, Status: status, SpecJSON: specJSON,
			CredentialsRefsJSON: `["cred-lab-admin"]`, RuntimeRefsJSON: `{}`, EvidenceRefsJSON: `[]`,
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
	}
	mkLab("lab-planned", domain.LabPlanned)
	mkLab("lab-ready", domain.LabReady)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/labs", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	labs := decodeObject(t, data)["data"].([]any)
	require.Len(t, labs, 2)
	require.NotContains(t, string(data), "Sup3rSecret!")
	require.NotContains(t, string(data), "credentials_refs_json")
	require.NotContains(t, string(data), "Sup3rSecret!")

	// Replay on a planned lab fails closed with 409 conflict.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/lab-planned/replay", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "campaign_conflict", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/lab-planned/start", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "start", decodeObject(t, data)["action"])
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/lab-ready/replay", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "replay", decodeObject(t, data)["action"])
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/lab-ready/stop", token, map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "stop", decodeObject(t, data)["action"])
	require.Len(t, env.labEnq.calls, 3)
	require.Equal(t, "lab-ready", env.labEnq.calls[1].LabID)
	require.Equal(t, "replay", env.labEnq.calls[1].Action)
	// Unknown action body field rejected.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/lab-ready/start", token, map[string]any{"unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	// Cross-engagement lab ownership fails closed with 404.
	other, _, err := env.svc.CreateDraft(env.ctx, "other labs", "")
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+other.ID+"/labs/lab-ready/start", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Triggers are listed with redacted payloads and notification status.
	require.NoError(t, st.CreateCampaignTrigger(env.ctx, domain.CampaignTrigger{
		ID: "tr-1", EngagementID: engID, Phase: domain.TriggerPhaseLab, Kind: domain.TriggerVictimTrigger,
		LabID: "lab-ready", DedupeKey: "lab:lab-ready:admin-visit",
		PayloadRedactedJSON: `{"milestone":"admin_visited_xss","detail":"Sup3rSecret!"}`,
		CreatedAt:           env.now,
	}))
	require.NoError(t, st.CreateCampaignTrigger(env.ctx, domain.CampaignTrigger{
		ID: "tr-2", EngagementID: engID, Phase: domain.TriggerPhaseLive, Kind: domain.TriggerChainMilestone,
		RunID: plan.RunID, DedupeKey: "live:run-api-1:n1:milestone",
		PayloadRedactedJSON: `{"milestone":"chain_milestone"}`, CreatedAt: env.now,
	}))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/triggers", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	triggers := decodeObject(t, data)["data"].([]any)
	require.Len(t, triggers, 2)
	require.NotContains(t, string(data), "Sup3rSecret!")
	firstTrigger := triggers[0].(map[string]any)
	require.NotEmpty(t, firstTrigger["phase"])
	require.NotEmpty(t, firstTrigger["kind"])
	require.Equal(t, false, firstTrigger["notified"])
	require.Contains(t, firstTrigger, "payload")

	// Read-only embedded skills endpoint.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/agents/skills", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	skills := decodeObject(t, data)
	require.Equal(t, true, skills["read_only"])
	rows := skills["data"].([]any)
	byRole := map[string]map[string]any{}
	for _, raw := range rows {
		row := raw.(map[string]any)
		byRole[row["role"].(string)] = row
		require.NotEmpty(t, row["version"])
		require.Len(t, row["hash"], 64)
		require.NotEmpty(t, row["content"])
	}
	for _, role := range []string{"supervisor", "planner", "recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst", "reporter", "curator", "shared/impact-escalation", "shared/lab-opsec", "shared/reverse-engineering", "shared/evidence-capture", "shared/role-boundaries"} {
		require.Contains(t, byRole, role)
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/agents/skills", token, map[string]any{})
	require.NotEqual(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, st.VerifyEventChain(env.ctx))
}

func TestCampaignAPISecretScanAndTargetEvidenceReadable(t *testing.T) {
	var svc *campaign.Service
	var covSvc *campaign.CoverageService
	env := newV4TestEnvWithMutate(t, func(deps *Deps) {
		svc = campaign.NewService(deps.Store, deps.Vault.Redactor)
		svc.Now = deps.Now
		svc.Executor = &fakeCampaignPlanExecutor{nextRunID: "run-secret"}
		covSvc = campaign.NewCoverageService(deps.Store, deps.Vault.Redactor)
		covSvc.Now = deps.Now
		deps.Campaign = svc
		deps.Coverage = covSvc
		deps.CampaignLab = &engine.LabService{Store: deps.Store, Redactor: deps.Vault.Redactor, Now: deps.Now}
		deps.CampaignNotify = &campaign.NotifyService{Store: deps.Store, Redactor: deps.Vault.Redactor, Now: deps.Now}
	})
	env.redactor.AddSecret(v4TelegramSentinel)
	sentinels := []string{v4TestOperatorSecret, v4TelegramSentinel}

	resp, data := env.do(http.MethodPost, "/api/v1/campaigns", map[string]any{
		"name": "campaign " + v4TestOperatorSecret, "notes": "notes " + v4TelegramSentinel,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	engID := mustJSONBody(t, data)["engagement_id"].(string)

	brief, err := svc.ProposeBrief(env.ctx, engID, campaign.BriefInput{
		Name: "brief " + v4TestOperatorSecret, Objective: "objective " + v4TelegramSentinel,
		Targets:     []campaign.TargetSpec{{Kind: "url", Value: "http://172.33.10.20:8080"}},
		ScopeDelta:  []campaign.ScopeRuleSpec{{Type: "url", Value: "http://172.33.10.20:8080", Note: "owner rights"}},
		ImpactGoals: []string{"rce_code_execution"},
	})
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engID+"/briefs/1/confirm", map[string]any{
		"confirmation_text":    "I confirm " + v4TestOperatorSecret,
		"target_snapshot_hash": brief.TargetSnapshotHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Scope proposal/confirmation, plan proposal/confirmation and waiver with
	// operator secrets in every user-controlled field must persist redacted.
	scopeProposal, err := svc.ProposeScopeUpdate(env.ctx, engID, campaign.ScopeDeltaInput{
		Add: []campaign.ScopeRuleSpec{{
			Type: string(domain.ScopeDomain), Value: "extra.example.com",
			Note: "scope note " + v4TestOperatorSecret + " " + v4TelegramSentinel,
		}},
		Attestation: "I confirm scope " + v4TestOperatorSecret,
	})
	require.NoError(t, err)
	require.NotContains(t, scopeProposal.DeltaJSON+scopeProposal.AttestationText, v4TestOperatorSecret)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engID+"/scope-proposals/"+scopeProposal.ID+"/confirm", map[string]any{
		"attestation": "I confirm scope " + v4TestOperatorSecret,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)

	plan, err := svc.ProposePlan(env.ctx, engID, campaign.PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: brief.ID,
		GoalSummary: "goal " + v4TestOperatorSecret + " " + v4TelegramSentinel,
		PlanJSON:    json.RawMessage(`{"steps":["recon","` + v4TestOperatorSecret + `"],"objective":"` + v4TelegramSentinel + `"}`),
		ReasonJSON:  json.RawMessage(`{"why":"reason ` + v4TestOperatorSecret + ` "}`),
	})
	require.NoError(t, err)
	require.NotContains(t, plan.PlanJSON+plan.ReasonJSON, v4TestOperatorSecret)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engID+"/plans/"+plan.ID+"/confirm", map[string]any{
		"content_hash": plan.ContentHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), v4TestOperatorSecret)

	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+engID+"/report-waiver", map[string]any{
		"reason": "owner accepts partial report " + v4TestOperatorSecret + " " + v4TelegramSentinel,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	_, err = covSvc.AddCandidate(env.ctx, campaign.CoverageCandidate{
		EngagementID: engID, Kind: domain.CoverageImpactGoal, DedupeKey: "rce_code_execution",
		Title: "RCE proof " + v4TestOperatorSecret, Metadata: map[string]any{"note": v4TelegramSentinel},
	})
	require.NoError(t, err)
	require.NoError(t, env.st.CreateCampaignTrigger(env.ctx, domain.CampaignTrigger{
		ID: "tr-leak", EngagementID: engID, Phase: domain.TriggerPhaseLive, Kind: domain.TriggerVictimTrigger,
		DedupeKey:           "live:run:" + v4TelegramSentinel,
		PayloadRedactedJSON: `{"milestone":"victim_trigger","detail":"` + v4TestOperatorSecret + ` ` + v4TelegramSentinel + `"}`,
		CreatedAt:           env.now,
	}))
	labSpec, err := campaign.MarshalLabSpec(campaign.LabSpec{
		Kind: campaign.LabKindReplicaService, ServiceName: "web", Port: 8080,
		SeedAccounts: []campaign.SeedAccount{{Role: "admin", Username: "admin", CredentialRef: "cred-1"}},
		Notes:        "notes " + v4TestOperatorSecret + " " + v4TelegramSentinel,
	})
	require.NoError(t, err)
	require.NoError(t, env.st.CreateCampaignLab(env.ctx, domain.CampaignLab{
		ID: "lab-leak", EngagementID: engID, Status: domain.LabReady, SpecJSON: labSpec,
		CredentialsRefsJSON: `["cred-1"]`, RuntimeRefsJSON: `{}`, EvidenceRefsJSON: `[]`,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))

	// Operator/system secrets are absent from every campaign response.
	for _, path := range []string{
		"/api/v1/campaigns",
		"/api/v1/campaigns/" + engID,
		"/api/v1/campaigns/" + engID + "/briefs",
		"/api/v1/campaigns/" + engID + "/plans",
		"/api/v1/campaigns/" + engID + "/coverage",
		"/api/v1/campaigns/" + engID + "/iterations",
		"/api/v1/campaigns/" + engID + "/labs",
		"/api/v1/campaigns/" + engID + "/triggers",
		"/api/v1/agents/skills",
	} {
		resp, body := env.do(http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(body))
		for _, sentinel := range sentinels {
			require.NotContains(t, string(body), sentinel, "campaign response leaked operator secret: "+path)
		}
	}

	// Authorized target evidence remains stored, masked in metadata and
	// readable as raw proof through the authenticated evidence endpoint.
	ev := env.seedEvidence(engID, v4TestTargetPEM, domain.EvidenceKindPrivateKey)
	resp, data = env.do(http.MethodGet, "/api/v1/campaigns/"+engID+"/evidence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), ev.ID)
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "TARGET_PRIVATE_KEY_SENTINEL")
	require.Equal(t, true, mustJSONBody(t, data)["raw_available"])
	resp, data = env.do(http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, v4TestTargetPEM, string(data))
	for _, sentinel := range sentinels {
		require.NotContains(t, string(data), sentinel)
	}

	// Stored campaign rows, events and the raw SQLite files contain no
	// operator or Telegram sentinel.
	assertSQLiteContainsNoSentinel(t, env.st, sentinels...)
	events, err := env.st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		for _, sentinel := range sentinels {
			require.NotContains(t, ev.PayloadJSON, sentinel, "campaign event leaked secret: %s", ev.Kind)
		}
	}

	// Campaign SSE streams stored events with secret payloads redacted.
	cursor := events[len(events)-1].Seq
	added := appendRunEvent(t, env.st, nil, "campaign_review", `{"engagement_id":"`+engID+`","state":"iterating","detail":"`+v4TestOperatorSecret+` `+v4TelegramSentinel+`"}`)
	require.Greater(t, added.Seq, cursor)
	respSSE, cancel := openSSE(t, env.ts, "/api/v1/campaigns/"+engID+"/events?after_seq="+strconv.FormatInt(cursor, 10), env.token, nil)
	defer closeSSEResponse(respSSE, cancel)
	require.Equal(t, http.StatusOK, respSSE.StatusCode)
	frame := nextSSEFrame(t, startSSEReader(respSSE.Body), 3*time.Second)
	require.Equal(t, strconv.FormatInt(added.Seq, 10), frame.ID)
	for _, sentinel := range sentinels {
		require.NotContains(t, frame.Data, sentinel)
	}
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

// assertSQLiteContainsNoSentinel scans every user table cell and the raw
// SQLite database/WAL/SHM files for each sentinel.
func assertSQLiteContainsNoSentinel(t *testing.T, st *store.Store, sentinels ...string) {
	t.Helper()
	rows, err := st.DB().Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range tables {
		colRows, err := st.DB().Query(`PRAGMA table_info("` + strings.ReplaceAll(table, `"`, `""`) + `")`)
		require.NoError(t, err)
		var cols []string
		for colRows.Next() {
			var cid, notnull, pk int
			var name, typ string
			var dflt any
			require.NoError(t, colRows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk))
			cols = append(cols, name)
		}
		require.NoError(t, colRows.Err())
		require.NoError(t, colRows.Close())
		dataRows, err := st.DB().Query(`SELECT * FROM "` + strings.ReplaceAll(table, `"`, `""`) + `"`)
		require.NoError(t, err)
		for dataRows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			require.NoError(t, dataRows.Scan(ptrs...))
			for i, value := range vals {
				var text string
				switch v := value.(type) {
				case nil:
					continue
				case []byte:
					text = string(v)
				case string:
					text = v
				default:
					text = fmt.Sprint(v)
				}
				for _, sentinel := range sentinels {
					require.NotContains(t, text, sentinel, "SQLite table %s column %s leaked secret", table, cols[i])
				}
			}
		}
		require.NoError(t, dataRows.Err())
		require.NoError(t, dataRows.Close())
	}
	// Also check raw database/WAL bytes.
	for _, suffix := range []string{"rt.db", "rt.db-wal", "rt.db-shm"} {
		path := filepath.Join(filepath.Dir(dbFilePath(t, st)), suffix)
		if data, err := os.ReadFile(path); err == nil {
			for _, sentinel := range sentinels {
				require.NotContains(t, string(data), sentinel, "raw SQLite file %s leaked secret", path)
			}
		}
	}
}

func dbFilePath(t *testing.T, st *store.Store) string {
	t.Helper()
	var seq int
	var name, file string
	require.NoError(t, st.DB().QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file))
	require.NotEmpty(t, file)
	return file
}

func TestCampaignEventsSSE(t *testing.T) {
	ts, st, token, env := newCampaignAPITestServer(t)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, map[string]any{"name": "sse campaign"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	engID := decodeObject(t, data)["engagement_id"].(string)
	other, _, err := env.svc.CreateDraft(env.ctx, "other sse", "")
	require.NoError(t, err)

	events, err := st.ListEvents(env.ctx, nil, 0, 1000)
	require.NoError(t, err)
	cursor := events[len(events)-1].Seq
	otherEvent := appendRunEvent(t, st, nil, "campaign_review", `{"engagement_id":"`+other.ID+`","state":"iterating"}`)
	matching := appendRunEvent(t, st, nil, "campaign_review", `{"engagement_id":"`+engID+`","state":"iterating"}`)

	respSSE, cancel := openSSE(t, ts, "/api/v1/campaigns/"+engID+"/events?after_seq="+strconv.FormatInt(cursor, 10), token, nil)
	defer closeSSEResponse(respSSE, cancel)
	require.Equal(t, http.StatusOK, respSSE.StatusCode)
	require.Equal(t, "text/event-stream", respSSE.Header.Get("Content-Type"))
	ch := startSSEReader(respSSE.Body)
	frame := nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(matching.Seq, 10), frame.ID)
	require.NotEqual(t, otherEvent.Seq, matching.Seq)

	next := appendRunEvent(t, st, nil, "campaign_waiver", `{"engagement_id":"`+engID+`","incomplete":true}`)
	frame = nextSSEFrame(t, ch, 3*time.Second)
	require.Equal(t, strconv.FormatInt(next.Seq, 10), frame.ID)
	closeSSEResponse(respSSE, cancel)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+engID+"/events?after_seq=bad", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/missing/events", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestCampaignEventsGETDoesNotCreateState(t *testing.T) {
	ts, st, token, env := newCampaignAPITestServer(t)
	require.NoError(t, st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-nostate", Name: "no state", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	ev := appendRunEvent(t, st, nil, "campaign_review", `{"engagement_id":"eng-nostate"}`)

	resp, cancel := openSSE(t, ts, "/api/v1/campaigns/eng-nostate/events", token, nil)
	defer closeSSEResponse(resp, cancel)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	frame := nextSSEFrame(t, startSSEReader(resp.Body), 3*time.Second)
	require.Equal(t, strconv.FormatInt(ev.Seq, 10), frame.ID)

	for _, sub := range []string{"", "/briefs", "/plans", "/coverage", "/iterations", "/triggers"} {
		got, body := doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/eng-nostate"+sub, token, nil)
		require.Equal(t, http.StatusOK, got.StatusCode, sub+": "+string(body))
		if sub == "" {
			require.Equal(t, string(domain.CampaignDraft), decodeObject(t, body)["state"])
		} else {
			require.Equal(t, []any{}, decodeObject(t, body)["data"], sub)
		}
	}

	var n int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM campaign_states WHERE engagement_id='eng-nostate'`).Scan(&n))
	require.Zero(t, n)

	missing, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/eng-missing/events", token, nil)
	require.Equal(t, http.StatusNotFound, missing.StatusCode, string(data))
}
