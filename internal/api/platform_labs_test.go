package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
)

func TestPlatformLabCreateUsesV3Actions(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("platform-lab")
	otherEng := env.seedEngagement("platform-lab-other")

	spec := campaign.PlatformLabSpec{
		Kind: campaign.PlatformLabKindMobile, Profile: "lab-android-emulator",
		Steps: []campaign.LabStep{
			{Role: campaign.PlatformStepRoleExploit, Tool: "adb_action"},
			{Role: campaign.PlatformStepRoleVerifier, Tool: "platform_impact_proof"},
		},
	}
	spec.RequiredGoals = []string{"currency_or_item_minting"}
	body := map[string]any{
		"kind": spec.Kind, "profile": spec.Profile, "steps": spec.Steps,
		"required_goals": spec.RequiredGoals,
	}
	resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := mustJSONBody(t, data)
	labID := created["lab_id"].(string)
	require.NotEmpty(t, labID)
	require.Equal(t, labID, created["id"])
	require.Equal(t, "planned", created["status"])
	require.True(t, env.auditHas("platform_lab_created", labID))

	// Persisted in campaign_labs with canonical platform spec JSON.
	lab, err := env.st.GetCampaignLab(env.ctx, labID)
	require.NoError(t, err)
	require.Equal(t, eng, lab.EngagementID)
	require.Equal(t, domain.LabPlanned, lab.Status)
	specJSON, err := campaign.MarshalPlatformLabSpec(spec)
	require.NoError(t, err)
	require.Equal(t, specJSON, lab.SpecJSON)

	resp, data = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/labs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	labs := mustJSONBody(t, data)["data"].([]any)
	require.Len(t, labs, 1)
	labView := labs[0].(map[string]any)
	require.Equal(t, labID, labView["id"])
	require.Equal(t, "mobile", labView["spec"].(map[string]any)["kind"])

	// Validation and ownership failures.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", map[string]any{"kind": "bogus"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "lab_replay_unavailable", errorCode(t, data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", map[string]any{"kind": "mobile", "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", map[string]any{"kind": "mobile", "target_id": "missing-target"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/missing/labs", map[string]any{"kind": "mobile"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// A target from another engagement is rejected without creating a lab.
	otherTarget := domain.PlatformTarget{
		ID: "target-other", EngagementID: otherEng, TargetKind: domain.AppTargetMobileAndroid,
		Name: "other-target", Platform: "android", AuthorizationNote: "authorized",
		AuthorizedBy: "operator", Status: domain.PlatformTargetAuthorized,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreatePlatformTarget(env.ctx, otherTarget))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs", map[string]any{
		"kind": "mobile", "target_id": otherTarget.ID,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "scope_denied", errorCode(t, data))

	// V3 lab actions are the only action routes: start/stop enqueue the shared
	// campaign_lab_replay job with the platform spec attached.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs/"+labID+"/start", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	startObj := mustJSONBody(t, data)
	startJobID := startObj["job_id"].(string)
	require.NotEmpty(t, startJobID)
	require.Equal(t, "start", startObj["action"])

	active, err := env.st.ListActiveJobsByKind(env.ctx, engine.JobKindCampaignLabReplay)
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, startJobID, active[0].ID)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(active[0].Payload, &payload))
	require.Equal(t, labID, payload["lab_id"])
	require.Equal(t, "start", payload["action"])
	require.Equal(t, "mobile", payload["lab_kind"])
	require.Equal(t, specJSON, payload["platform_spec_json"])

	// Idempotent V3 enqueue for same lab/action.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs/"+labID+"/start", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, startJobID, mustJSONBody(t, data)["job_id"])
	active, err = env.st.ListActiveJobsByKind(env.ctx, engine.JobKindCampaignLabReplay)
	require.NoError(t, err)
	require.Len(t, active, 1)

	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs/"+labID+"/stop", map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "stop", mustJSONBody(t, data)["action"])
	active, err = env.st.ListActiveJobsByKind(env.ctx, engine.JobKindCampaignLabReplay)
	require.NoError(t, err)
	require.Len(t, active, 2)

	// Cross-engagement, unknown lab, unknown engagement and strict action body.
	resp, _ = env.do(http.MethodPost, "/api/v1/campaigns/"+otherEng+"/labs/"+labID+"/start", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs/missing/start", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/campaigns/missing/labs/"+labID+"/start", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/labs/"+labID+"/start", map[string]any{"unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// No duplicate V4 lab action route namespace exists.
	resp, _ = env.do(http.MethodPost, "/api/v1/platform-labs/"+labID+"/start", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/platform-labs/"+labID+"/start", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}
