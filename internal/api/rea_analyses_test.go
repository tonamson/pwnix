package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/platform"
)

func TestREAAnalysisEnqueueAndProviderUnavailable(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("rea-analysis")
	otherEng := env.seedEngagement("rea-analysis-other")
	app := env.seedAppArtifact(eng)
	otherApp := env.seedAppArtifact(otherEng)

	// No verified provider => 409 rea_provider_unavailable before any row/job.
	resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{"artifact_id": app.ID})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rea_provider_unavailable", errorCode(t, data))
	analyses, err := env.st.ListREAAnalyses(env.ctx, eng)
	require.NoError(t, err)
	require.Empty(t, analyses)
	active, err := env.st.ListActiveJobsByKind(env.ctx, engine.JobKindREAAnalysis)
	require.NoError(t, err)
	require.Empty(t, active)

	// Unknown engagement, unknown artifact, cross-engagement artifact and
	// strict payload failures are rejected.
	resp, _ = env.do(http.MethodPost, "/api/v1/campaigns/missing/rea-analyses", map[string]any{"artifact_id": app.ID})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{"artifact_id": "missing"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{"artifact_id": otherApp.ID})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{"artifact_id": app.ID, "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Verified pinned provider + available capability => 202 idempotent enqueue.
	env.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	env.seedCapability(platform.CapREAProvider, platform.CapabilityAvailable, "")
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{"artifact_id": app.ID})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	first := mustJSONBody(t, data)
	analysisID := first["analysis_id"].(string)
	jobID := first["job_id"].(string)
	require.NotEmpty(t, analysisID)
	require.NotEmpty(t, jobID)
	require.Equal(t, "queued", first["status"])
	require.Equal(t, "rea-1", first["provider_id"])
	require.Equal(t, "mobile_android", first["target_kind"])
	require.Equal(t, eng, first["engagement_id"])

	// Analysis row and queued job exist with strict payload.
	analysis, err := env.st.GetREAAnalysis(env.ctx, analysisID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisQueued, analysis.Status)
	require.Equal(t, "rea-1", analysis.ProviderID)
	require.Equal(t, app.ID, analysis.ArtifactID)
	var requestObj map[string]any
	require.NoError(t, json.Unmarshal([]byte(analysis.RequestJSON), &requestObj))
	require.NotNil(t, requestObj)

	active, err = env.st.ListActiveJobsByKind(env.ctx, engine.JobKindREAAnalysis)
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, jobID, active[0].ID)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(active[0].Payload, &payload))
	require.Equal(t, analysisID, payload["analysis_id"])
	require.Equal(t, eng, payload["engagement_id"])
	require.Equal(t, app.ID, payload["artifact_id"])

	// A duplicate identical request returns the same analysis and job IDs
	// without enqueueing duplicate work.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{"artifact_id": app.ID})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	again := mustJSONBody(t, data)
	require.Equal(t, analysisID, again["analysis_id"])
	require.Equal(t, jobID, again["job_id"])
	active, err = env.st.ListActiveJobsByKind(env.ctx, engine.JobKindREAAnalysis)
	require.NoError(t, err)
	require.Len(t, active, 1)
	analyses, err = env.st.ListREAAnalyses(env.ctx, eng)
	require.NoError(t, err)
	require.Len(t, analyses, 1)
	require.True(t, env.auditHas("rea_analysis_queued", analysisID))

	// List and get routes expose status/evidence IDs/limitations only.
	resp, data = env.do(http.MethodGet, "/api/v1/campaigns/"+eng+"/rea-analyses", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	list := mustJSONBody(t, data)
	rows := list["data"].([]any)
	require.Len(t, rows, 1)
	require.Equal(t, analysisID, rows[0].(map[string]any)["id"])
	resp, data = env.do(http.MethodGet, "/api/v1/rea-analyses/"+analysisID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := mustJSONBody(t, data)
	require.Equal(t, analysisID, got["id"])
	require.Equal(t, []any{}, got["evidence_ids"])
	require.Equal(t, []any{}, got["limitations"])
	resp, _ = env.do(http.MethodGet, "/api/v1/rea-analyses/missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/campaigns/missing/rea-analyses", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Commercial provider that is license-gated stays rejected with canonical code.
	env.seedProvider("hopper-1", "hopper", domain.REAProviderLicenseGated, true)
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{
		"artifact_id": app.ID, "provider_id": "hopper-1",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "provider_license_unverified", errorCode(t, data))

	// Missing provider_id row is a 404 unknown ID.
	resp, data = env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{
		"artifact_id": app.ID, "provider_id": "missing-provider",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestREAAnalysisRejectsArbitraryCommand(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("rea-command")
	app := env.seedAppArtifact(eng)
	env.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	env.seedCapability(platform.CapREAProvider, platform.CapabilityAvailable, "")

	for _, command := range []string{"shell", "rm -rf /", "inspect-sqlite-database", "inspect-artifact"} {
		resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{
			"artifact_id": app.ID, "command": command,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, command+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		require.NotContains(t, string(data), command)
	}
	analyses, err := env.st.ListREAAnalyses(env.ctx, eng)
	require.NoError(t, err)
	require.Empty(t, analyses)
	active, err := env.st.ListActiveJobsByKind(env.ctx, engine.JobKindREAAnalysis)
	require.NoError(t, err)
	require.Empty(t, active)

	// The canonical per-target command is accepted.
	resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{
		"artifact_id": app.ID, "command": "inspect-android-package",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.NotEmpty(t, mustJSONBody(t, data)["analysis_id"])
}

func TestREAAnalysisCreationRejectsExcludedMissingAndForeignScopeRefs(t *testing.T) {
	env := newV4TestEnv(t)
	eng := env.seedEngagement("rea-scope-validation")
	otherEng := env.seedEngagement("rea-scope-validation-other")
	app := env.seedAppArtifact(eng)
	env.seedProvider("rea-1", "rea", domain.REAProviderVerified, false)
	env.seedCapability(platform.CapREAProvider, platform.CapabilityAvailable, "")

	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "scope-excluded", EngagementID: eng, Type: domain.ScopeExclude,
		Value: "10.0.0.9", CreatedAt: env.now,
	}))
	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "scope-foreign", EngagementID: otherEng, Type: domain.ScopeDomain,
		Value: "other.example.test", CreatedAt: env.now,
	}))

	for _, scopeRef := range []string{"scope-excluded", "scope-missing", "scope-foreign"} {
		resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{
			"artifact_id": app.ID, "scope_ref": scopeRef,
		})
		require.NotEqual(t, http.StatusAccepted, resp.StatusCode, scopeRef+": "+string(data))
		require.Equal(t, platform.CodeTargetEvidenceScopeDenied, errorCode(t, data), scopeRef+": "+string(data))
	}
	analyses, err := env.st.ListREAAnalyses(env.ctx, eng)
	require.NoError(t, err)
	require.Empty(t, analyses, "rejected scope_ref must not create analysis rows")
	active, err := env.st.ListActiveJobsByKind(env.ctx, engine.JobKindREAAnalysis)
	require.NoError(t, err)
	require.Empty(t, active, "rejected scope_ref must not enqueue analysis jobs")

	require.NoError(t, env.st.AddScopeRule(env.ctx, domain.ScopeRule{
		ID: "scope-ok", EngagementID: eng, Type: domain.ScopeDomain,
		Value: "example.test", CreatedAt: env.now,
	}))
	resp, data := env.do(http.MethodPost, "/api/v1/campaigns/"+eng+"/rea-analyses", map[string]any{
		"artifact_id": app.ID, "scope_ref": "scope-ok",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.NotEmpty(t, mustJSONBody(t, data)["analysis_id"])
}
