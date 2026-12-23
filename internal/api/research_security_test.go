package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/research"
)

func TestResearchSecuritySurfaceAuthValidationBoundsAndAvailability(t *testing.T) {
	env := newResearchAPIEnv(t, researchAPIEnvOptions{})

	t.Run("401_requires_bearer_token", func(t *testing.T) {
		routes := []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/api/v1/sources?engagement_id=" + env.engID},
			{http.MethodGet, "/api/v1/research/patches"},
			{http.MethodGet, "/api/v1/fuzz-campaigns?engagement_id=" + env.engID},
			{http.MethodGet, "/api/v1/research/experiments?run_id=" + env.runID},
			{http.MethodGet, "/api/v1/research/oast/sessions?engagement_id=" + env.engID},
		}
		for _, route := range routes {
			resp, data := doJSON(t, route.method, env.ts.URL+route.path, "", nil)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
			require.NotContains(t, string(data), env.token)
			resp, data = doJSON(t, route.method, env.ts.URL+route.path, "wrong-token", nil)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
		}
	})

	t.Run("400_invalid_json_unknown_fields_and_missing_query", func(t *testing.T) {
		resp, data := env.get("/api/v1/sources")
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		resp, data = env.get("/api/v1/fuzz-campaigns")
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

		resp, data = env.postJSON("/api/v1/fuzz-harnesses", map[string]any{
			"engagement_id": env.engID, "source_asset_id": "missing",
			"entrypoint": "Parse", "engine": "go_fuzz", "unexpected": true,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))

		resp, data = env.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": "not-a-number",
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

		resp, data = env.postJSON("/api/v1/research/oast/sessions", map[string]any{})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		resp, data = env.postJSON("/api/v1/fuzz-campaigns", map[string]any{
			"engagement_id": env.engID, "run_id": env.runID,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	})

	t.Run("404_unknown_research_resources", func(t *testing.T) {
		for _, path := range []string{
			"/api/v1/sources/missing-source",
			"/api/v1/fuzz-campaigns/missing-campaign",
			"/api/v1/fuzz-crashes/missing-crash",
			"/api/v1/research/replicas/missing-replica",
			"/api/v1/research/findings/missing-finding/cve-candidate",
		} {
			resp, data := env.get(path)
			require.Equal(t, http.StatusNotFound, resp.StatusCode, "%s: %s", path, string(data))
			require.Equal(t, "not_found", errorCode(t, data))
		}
		resp, data := env.postJSON("/api/v1/research/findings/missing/verify", map[string]any{"mode": "lab_replica"})
		require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	})

	t.Run("415_unsupported_content_type_and_413_oversize", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/sources", strings.NewReader("plain"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+env.token)
		req.Header.Set("Content-Type", "text/plain")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode, string(body))
		require.Equal(t, "unsupported_media_type", errorCode(t, body))

		largeDiff := "--- a/x\n+++ b/x\n@@ -1,1 +1,1 @@\n-" + strings.Repeat("a", 600<<10) + "\n+b\n"
		respMsg, bodyMsg := env.postJSON("/api/v1/research/patches", map[string]any{
			"cve_id": "CVE-2026-1337", "title": "oversized", "license": "MIT",
			"provenance": `{"source":"test"}`, "diff": largeDiff,
		})
		require.Equal(t, http.StatusRequestEntityTooLarge, respMsg.StatusCode, string(bodyMsg))
		require.Equal(t, "too_large", errorCode(t, bodyMsg))

		small := newResearchAPIEnv(t, researchAPIEnvOptions{MaxArchiveBytes: 512})
		respMsg, bodyMsg = doMultipartUpload(t, small.ts.URL+"/api/v1/sources", small.token, map[string]string{
			"engagement_id": small.engID, "license": "MIT", "authorization_note": "authorized",
		}, "big.zip", []byte(strings.Repeat("x", 2048)))
		require.Equal(t, http.StatusRequestEntityTooLarge, respMsg.StatusCode, string(bodyMsg))
		require.Equal(t, "too_large", errorCode(t, bodyMsg))
	})

	t.Run("503_when_research_service_not_wired", func(t *testing.T) {
		srv := New(Deps{
			Store: env.st, Artifacts: env.arts, Sealer: env.sealer, Auth: NewAuth(env.token),
			Now: env.nowFn,
		})
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/sources?engagement_id="+env.engID, env.token, nil)
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
		require.Equal(t, "service_unavailable", errorCode(t, data))
		resp, data = env.postJSONOn(ts.URL, "/api/v1/research/patches", map[string]any{
			"license": "MIT", "provenance": `{"source":"test"}`,
			"diff": "--- a/x\n+++ b/x\n@@ -1,1 +1,1 @@\n-a\n+b\n",
		})
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	})
}

func (e *apiResearchEnv) postJSONOn(baseURL, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, http.MethodPost, baseURL+path, e.token, body)
}

func TestResearchSecurityExperimentUIComparePayloadContract(t *testing.T) {
	env := newResearchAPIEnv(t, researchAPIEnvOptions{Environment: domain.EnvironmentLab})
	hyp, err := env.services.Hypothesis.CreateHypothesis(env.ctx, research.HypothesisRequest{
		EngagementID: env.engID, RunID: env.runID, Title: "UI compare contract hypothesis",
	})
	require.NoError(t, err)
	resp, data := env.postJSON("/api/v1/research/experiments", map[string]any{
		"engagement_id": env.engID, "run_id": env.runID, "hypothesis_id": hyp.ID,
		"environment": "lab", "non_destructive": true,
		"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline"},
		"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
		"compare":  map[string]any{"status": true, "hash": true, "body_normalize": "json"},
	})
	require.NotEqual(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "unknown field")
}

func TestResearchSecurityApprovalReplayTamperExpiryAndAuthz(t *testing.T) {
	env := newResearchAPIEnv(t, researchAPIEnvOptions{})

	t.Run("oast_step_up_consume_single_use_tamper_replay_expiry_deny", func(t *testing.T) {
		body := map[string]any{"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": 5}
		before := env.enq.count()
		resp, data := env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		approvalID, _ := requireResearchStepUp(t, data, "c2_listener")
		require.Equal(t, before, env.enq.count())

		resp, data = env.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": 5,
			"approval_id": approvalID, "approval_hash": strings.Repeat("0", 64),
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
		apr, err := env.st.GetApproval(env.ctx, approvalID)
		require.NoError(t, err)
		require.True(t, apr.ConsumedAt.IsZero(), "tampered retry must not consume approval")
		require.Equal(t, before, env.enq.count())

		resp, data = env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		deniedID, deniedHash := requireResearchStepUp(t, data, "c2_listener")
		env.deny(deniedID)
		resp, data = env.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": 5,
			"approval_id": deniedID, "approval_hash": deniedHash,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, before, env.enq.count())

		resp, data = env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		expiredID, expiredHash := requireResearchStepUp(t, data, "c2_listener")
		env.expireApproval(expiredID)
		resp, data = env.postJSON("/api/v1/research/oast/sessions", map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": 5,
			"approval_id": expiredID, "approval_hash": expiredHash,
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_expired", errorCode(t, data))
		require.Equal(t, before, env.enq.count())

		resp, data = env.postJSON("/api/v1/research/oast/sessions", body)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		okID, okHash := requireResearchStepUp(t, data, "c2_listener")
		env.approve(okID)
		acceptedBody := map[string]any{
			"engagement_id": env.engID, "run_id": env.runID, "ttl_minutes": 5,
			"approval_id": okID, "approval_hash": okHash,
		}
		resp, data = env.postJSON("/api/v1/research/oast/sessions", acceptedBody)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
		require.Equal(t, before+1, env.enq.count())
		apr, err = env.st.GetApproval(env.ctx, okID)
		require.NoError(t, err)
		require.False(t, apr.ConsumedAt.IsZero())

		resp, data = env.postJSON("/api/v1/research/oast/sessions", acceptedBody)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "approval_consumed", errorCode(t, data))
		require.Equal(t, before+1, env.enq.count())
	})

	t.Run("unscoped_source_ids_foreign_asset_and_run_scope_denied", func(t *testing.T) {
		foreignEng := "eng-research-security-foreign"
		foreignRun := "run-research-security-foreign"
		now := env.now
		require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
			ID: foreignEng, Name: "foreign", Client: "lab", AuthorizedBy: "operator",
			Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
			Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
			ID: foreignRun, EngagementID: foreignEng, Goal: "foreign", Origin: domain.OriginAPI,
			Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: now,
		}))
		foreignAsset := domain.SourceAsset{
			ID: "asset-research-security-foreign", EngagementID: foreignEng,
			Kind: domain.SourceKindArchive, URI: "archive:foreign.zip", License: "MIT",
			Status: domain.SourceStatusIndexed, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, env.st.CreateSourceAsset(env.ctx, foreignAsset))

		diff := "--- a/src/app.c\n+++ b/src/app.c\n@@ -1,1 +1,1 @@\n-int x;\n+int y;\n"
		resp, data := env.postJSON("/api/v1/research/patches", map[string]any{
			"cve_id": "CVE-2026-4242", "title": "authz patch", "license": "MIT",
			"provenance": `{"source":"security"}`, "diff": diff,
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		patchID, _ := decodeObject(t, data)["id"].(string)
		require.NotEmpty(t, patchID)

		ownAsset := env.indexedGoSource("security-own")
		resp, data = env.postJSON("/api/v1/sources/"+ownAsset.ID+"/patch-variants", map[string]any{
			"patch_id": patchID, "source_asset_ids": []string{foreignAsset.ID},
		})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "scope_denied", errorCode(t, data))

		resp, data = env.postJSON("/api/v1/sources/"+ownAsset.ID+"/diff", map[string]any{
			"from_source_id": ownAsset.ID, "to_source_id": foreignAsset.ID, "path": "src/parser.go",
		})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "scope_denied", errorCode(t, data))

		resp, data = env.postJSON("/api/v1/fuzz-harnesses", map[string]any{
			"engagement_id": env.engID, "source_asset_id": foreignAsset.ID,
			"entrypoint": "Parse", "engine": "go_fuzz",
		})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
		require.Equal(t, "scope_denied", errorCode(t, data))

		hyp, err := env.services.Hypothesis.CreateHypothesis(env.ctx, research.HypothesisRequest{
			EngagementID: env.engID, RunID: env.runID, Title: "scope security hypothesis",
		})
		require.NoError(t, err)
		resp, data = env.postJSON("/api/v1/research/experiments", map[string]any{
			"engagement_id": env.engID, "run_id": foreignRun, "hypothesis_id": hyp.ID,
			"environment": "lab", "non_destructive": true,
			"baseline": map[string]any{"method": "GET", "url": "https://example.com/baseline"},
			"test":     map[string]any{"method": "GET", "url": "https://example.com/test"},
			"compare":  map[string]any{"status": true},
		})
		require.True(t, resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest, "%d %s", resp.StatusCode, data)
	})

	t.Run("caps_and_tool_unavailable_audit_no_secret_content", func(t *testing.T) {
		capEnv := newResearchAPIEnv(t, researchAPIEnvOptions{})
		asset := capEnv.indexedGoSource("security-cap-source")
		capEnv.services.Build.Enabled = false
		resp, data := capEnv.postJSON("/api/v1/sources/"+asset.ID+"/build", map[string]any{"profile": "go_build"})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "tool_unavailable", errorCode(t, data))
		require.True(t, capEnv.hasEventKind("research_tool_unavailable"))
		require.Empty(t, capEnv.enq.snapshot())

		const secret = "SECURITYSENTINEL123"
		const note = "AUTHNOTE-SECURITY-456"
		const content = "SAFECONTENTMARKER"
		capsEnv := newResearchAPIEnv(t, researchAPIEnvOptions{})
		zipData := researchZipBytes(t, map[string]string{
			"src/secret.go": "package fixture\n// " + content + "\n// password=" + secret + "\nfunc Parse() {}\n",
		})
		resp, data = doMultipartUpload(t, capsEnv.ts.URL+"/api/v1/sources", capsEnv.token, map[string]string{
			"engagement_id": capsEnv.engID, "license": "MIT", "authorization_note": note,
		}, "security.zip", zipData)
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		sourceObj := decodeObject(t, data)
		assetID, _ := sourceObj["id"].(string)
		require.NotEmpty(t, assetID)
		for _, sentinel := range []string{secret, note, content, "authorization_note"} {
			require.NotContains(t, string(data), sentinel)
		}

		var auditUploadFound bool
		for _, payload := range capsEnv.eventPayloads() {
			for _, sentinel := range []string{secret, note, content} {
				require.NotContains(t, payload, sentinel)
			}
			require.NotContains(t, payload, "authorization_note")
			if strings.Contains(payload, assetID) && strings.Contains(payload, "license_set") {
				auditUploadFound = true
			}
		}
		require.True(t, auditUploadFound, "upload audit event must record ids/counts only")
		require.Empty(t, capsEnv.enq.snapshot(), "archive upload ingests synchronously and enqueues no job")

		_, err := capsEnv.services.Index.IndexSource(capsEnv.ctx, assetID)
		require.NoError(t, err)
		resp, data = capsEnv.get("/api/v1/sources/" + assetID + "/files")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		var files struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(data, &files))
		require.Len(t, files.Data, 1)
		fileID, _ := files.Data[0]["id"].(string)
		require.NotEmpty(t, fileID)
		resp, data = capsEnv.get("/api/v1/sources/" + assetID + "/files/" + fileID + "/content")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.Contains(t, string(data), content)
		require.Contains(t, string(data), `"trust":"untrusted"`)
		require.NotContains(t, string(data), secret)
		require.NotContains(t, string(data), note)
		require.NotContains(t, string(data), "authorization_note")

		capPolicies := newResearchAPIEnv(t, researchAPIEnvOptions{CapsJSON: `{"max_actions":1}`})
		_, err = capPolicies.st.IncrementCapCounter(capPolicies.ctx, capPolicies.engID, "", domain.CapMetricActions, 1, 0, capPolicies.now)
		require.NoError(t, err)
		resp, data = capPolicies.postJSON("/api/v1/research/patches", map[string]any{
			"engagement_id": capPolicies.engID, "cve_id": "CVE-2026-5555", "title": "cap",
			"license": "MIT", "provenance": `{"source":"security"}`,
			"diff": "--- a/x\n+++ b/x\n@@ -1,1 +1,1 @@\n-a\n+b\n",
		})
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "cap_reached", decodeObject(t, data)["error"])
		require.True(t, capPolicies.hasEventKind("cap_reached"))
	})

	t.Run("provenance_masking_events_and_lists_no_secret_leak", func(t *testing.T) {
		roEnv := newResearchAPIEnv(t, researchAPIEnvOptions{})
		const sentinel = "PROVISIONINGSECRET987"
		resp, data := roEnv.postJSON("/api/v1/research/patches", map[string]any{
			"cve_id": "CVE-2026-7777", "title": "masked provenance", "license": "MIT",
			"provenance": `{"source":"adv","token":"` + sentinel + `","credentials":{"password":"hunter2-nested"}}`,
			"diff":       "--- a/x\n+++ b/x\n@@ -1,1 +1,1 @@\n-a\n+b\n",
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
		require.NotContains(t, string(data), sentinel)
		require.NotContains(t, string(data), "hunter2-nested")
		require.NotContains(t, string(data), `"token"`)
		for _, payload := range roEnv.eventPayloads() {
			require.NotContains(t, payload, sentinel)
			require.NotContains(t, payload, "hunter2-nested")
		}
		resp, data = roEnv.get("/api/v1/research/patches?cve_id=CVE-2026-7777")
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		require.NotContains(t, string(data), sentinel)
		require.NotContains(t, string(data), "hunter2-nested")
		require.NotContains(t, string(data), "--- a/x")
	})
}
