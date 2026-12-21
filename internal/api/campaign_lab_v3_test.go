package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func campaignTestApprovedPlan(t *testing.T, env *campaignAPITestEnv, engID, briefID string) domain.CampaignPlan {
	t.Helper()
	plan, err := env.svc.ProposePlan(env.ctx, engID, campaign.PlanInput{
		Kind: domain.CampaignPlanInitial, BriefID: briefID, GoalSummary: "initial plan",
		PlanJSON:   json.RawMessage(`{"steps":["recon","verify"],"objective":"prove impact"}`),
		ReasonJSON: json.RawMessage(`{"why":"approved brief"}`),
	})
	require.NoError(t, err)
	_, err = env.svc.ConfirmPlan(env.ctx, engID, plan.ID, plan.ContentHash)
	require.NoError(t, err)
	got, err := env.st.GetCampaignPlan(env.ctx, plan.ID)
	require.NoError(t, err)
	return *got
}

func TestCampaignV3LabCreateSourceUploadAndPromoteLive(t *testing.T) {
	ts, st, token, env := newCampaignAPITestServer(t)
	ctx := context.Background()
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns", token, map[string]any{"name": "lab campaign"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	engID := decodeObject(t, data)["engagement_id"].(string)
	other, _, err := env.svc.CreateDraft(ctx, "other lab campaign", "")
	require.NoError(t, err)

	// Routes require auth.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/campaigns/" + engID + "/labs"},
		{http.MethodPost, "/api/v1/campaigns/" + engID + "/labs/source"},
		{http.MethodPost, "/api/v1/campaigns/" + engID + "/labs/lab-x/promote"},
	} {
		resp, data = doJSON(t, tc.method, ts.URL+tc.path, "", map[string]any{})
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.path+": "+string(data))
	}

	// Upload a source archive as untrusted artifact, then create a V3 lab.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", "fixture.zip")
	require.NoError(t, err)
	_, err = fw.Write([]byte("PK\x03\x04fixture-source-archive"))
	require.NoError(t, err)
	require.NoError(t, mw.Close())
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/source", &buf)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer upResp.Body.Close()
	var upData map[string]any
	require.NoError(t, json.NewDecoder(upResp.Body).Decode(&upData))
	require.Equal(t, http.StatusCreated, upResp.StatusCode, upData)
	artifactID := upData["artifact_id"].(string)
	require.NotEmpty(t, artifactID)
	art, err := st.GetArtifact(ctx, artifactID)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	require.Equal(t, "campaign_lab_source:"+engID, art.Provenance)

	// Empty upload / bad content-type fail closed.
	req, err = http.NewRequest(http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/source", bytes.NewReader([]byte("x")))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()

	// Create brief + approved plan so lab creation can link the current plan.
	brief, err := env.svc.ProposeBrief(ctx, engID, campaign.BriefInput{
		Name: "lab brief", Objective: "prove impact via lab",
		Targets:     []campaign.TargetSpec{{Kind: "url", Value: "http://172.33.10.20:8080"}},
		ScopeDelta:  []campaign.ScopeRuleSpec{{Type: "url", Value: "http://172.33.10.20:8080"}},
		ImpactGoals: []string{"rce_code_execution"},
	})
	require.NoError(t, err)
	_, err = env.svc.ConfirmBrief(ctx, engID, brief.Version, "I confirm I am authorized", brief.TargetSnapshotHash, nil)
	require.NoError(t, err)
	plan := campaignTestApprovedPlan(t, env, engID, brief.ID)

	// Platform-layout fields are rejected for a V3 lab request.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs", token, map[string]any{
		"kind": "source_build", "source_artifact_id": artifactID, "service_name": "web", "port": 8080, "target_id": "t-1",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	// Invalid spec / unknown field / missing artifact fail closed.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs", token, map[string]any{
		"kind": "source_build", "source_artifact_id": "missing-artifact", "service_name": "web", "port": 8080,
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs", token, map[string]any{
		"kind": "source_build", "source_artifact_id": artifactID, "service_name": "web", "port": 0,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs", token, map[string]any{
		"kind": "source_build", "source_artifact_id": artifactID, "service_name": "web", "port": 8080, "unexpected": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	// Another engagement cannot use this uploaded source artifact.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+other.ID+"/labs", token, map[string]any{
		"kind": "source_build", "source_artifact_id": artifactID, "service_name": "web", "port": 8080,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))

	// Create a valid V3 lab referencing the uploaded source artifact.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs", token, map[string]any{
		"kind": "source_build", "source_artifact_id": artifactID, "service_name": "web", "port": 8080,
		"seed_accounts": []map[string]any{{"role": "admin", "username": "admin", "credential_ref": "cred-admin"}},
		"notes":         "source lab notes",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	labID := created["lab_id"].(string)
	require.Equal(t, artifactID, created["source_artifact_id"])
	require.Equal(t, string(domain.LabPlanned), created["status"])
	require.Equal(t, plan.ID, created["plan_id"])
	require.NotContains(t, string(data), "credentials_refs_json")
	require.Equal(t, []any{"[MASKED:lab_seed]"}, created["credentials_refs_masked"])
	require.NotContains(t, string(data), "cred-admin")
	storedLab, err := st.GetCampaignLab(ctx, labID)
	require.NoError(t, err)
	require.Equal(t, artifactID, storedLab.SourceArtifactID)
	require.Equal(t, plan.ID, storedLab.PlanID)
	spec, err := campaign.ParseLabSpec(storedLab.SpecJSON)
	require.NoError(t, err)
	require.Equal(t, "web", spec.ServiceName)

	// Promotion gates: non-verified lab, cross-engagement, missing OPSEC plan.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/"+labID+"/promote", token, map[string]any{
		"opsec_plan": "single low-noise request then stop",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+other.ID+"/labs/"+labID+"/promote", token, map[string]any{
		"opsec_plan": "single low-noise request then stop",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Mark the lab verified (normally set by the lab replay engine) and propose
	// a live follow-up plan. The plan remains proposed until operator confirm.
	storedLab.Status = domain.LabVerified
	storedLab.EvidenceRefsJSON = `["ev-lab-1"]`
	require.NoError(t, st.UpdateCampaignLab(ctx, *storedLab))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/"+labID+"/promote", token, map[string]any{
		"opsec_plan": "   ",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/labs/"+labID+"/promote", token, map[string]any{
		"opsec_plan": "single low-noise request, stop on unexpected state",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	promoted := decodeObject(t, data)
	promotedPlanID := promoted["plan_id"].(string)
	require.Equal(t, "followup", promoted["kind"])
	require.Equal(t, "proposed", promoted["status"])
	require.NotEmpty(t, promoted["content_hash"])
	promotedPlan, err := st.GetCampaignPlan(ctx, promotedPlanID)
	require.NoError(t, err)
	require.Equal(t, domain.CampaignPlanFollowup, promotedPlan.Kind)
	require.Equal(t, domain.CampaignPlanProposed, promotedPlan.Status)
	var planDoc, reasonDoc map[string]any
	require.NoError(t, json.Unmarshal([]byte(promotedPlan.PlanJSON), &planDoc))
	require.NoError(t, json.Unmarshal([]byte(promotedPlan.ReasonJSON), &reasonDoc))
	require.Equal(t, labID, planDoc["source_lab_id"])
	require.Equal(t, true, planDoc["live_promotion"])
	require.Equal(t, "single low-noise request, stop on unexpected state", planDoc["opsec_plan"])
	require.Equal(t, labID, reasonDoc["source_lab_id"])
	require.Equal(t, true, reasonDoc["low_noise"])
	hash, err := campaign.PlanContentHash(json.RawMessage(promotedPlan.PlanJSON))
	require.NoError(t, err)
	require.Equal(t, hash, promotedPlan.ContentHash)
	require.Equal(t, promotedPlan.ContentHash, promoted["content_hash"])
	proposedEvents, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "campaign_plan_proposed", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, proposedEvents)

	// The proposed live plan still requires the normal plan confirmation gate.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+engID+"/plans/"+promotedPlanID+"/confirm", token, map[string]any{
		"content_hash": promotedPlan.ContentHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotEmpty(t, env.exec.starts)
	require.Equal(t, promotedPlanID, env.exec.starts[len(env.exec.starts)-1].ID)
	require.NoError(t, st.VerifyEventChain(ctx))
}
