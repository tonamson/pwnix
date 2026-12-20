package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/attackkb"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func secAPIWarningsDetailPresent(raw string) bool {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return false
	}
	for _, row := range rows {
		if _, ok := row["detail"].(string); ok {
			return true
		}
	}
	return false
}

func secAPIAssertNoSecrets(t *testing.T, data []byte, forbidden ...string) {
	t.Helper()
	text := string(data)
	for _, secret := range forbidden {
		require.NotContains(t, text, secret)
	}
}

func secAPIAssertEventKeys(t *testing.T, payload string, allowed map[string]bool) {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(payload), &m))
	for key := range m {
		require.True(t, allowed[key], "unexpected event key %q in %s", key, payload)
	}
	for _, forbidden := range []string{"warnings", "warning", "detail", "error", "errors", "note", "notes", "content", "prompt", "secret", "password", "message"} {
		_, exists := m[forbidden]
		require.False(t, exists, "forbidden free-form event key %q in %s", forbidden, payload)
	}
}

func TestAutoVerifySecurityAPIAuthStrictValidationAndNoSecrets(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a", "model-b"}, env.now)
	seedDistillProvider(t, env.store, "p-verify", "Verifier Primary", "active", []string{"model-v"}, env.now)
	seedDistillProvider(t, env.store, "p-inactive", "Inactive Profile", "inactive", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) {
		s.VerifierProviderProfileID = "p-verify"
		s.VerifierModel = "model-v"
		s.UpdatedBy = "operator"
	})
	providerMarker := "sk-live-provider-key-marker-123456"
	headerMarker := "Bearer provider-extra-header-marker-123456"
	_, err := env.store.DB().Exec(`UPDATE provider_profiles SET api_key_encrypted=?, extra_headers_encrypted=? WHERE id=?`,
		[]byte(providerMarker), []byte(headerMarker), "p-research")
	require.NoError(t, err)

	// Every route requires authentication; rejected auth causes no enqueues/events.
	authRoutes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/settings/cve-auto-verify"},
		{http.MethodPut, "/api/v1/settings/cve-auto-verify"},
		{http.MethodPost, "/api/v1/cve-auto-verify/research"},
		{http.MethodPost, "/api/v1/cve-auto-verify/batch"},
		{http.MethodPost, "/api/v1/cve-auto-verify/pause"},
		{http.MethodPost, "/api/v1/cve-auto-verify/resume"},
		{http.MethodGet, "/api/v1/cve-auto-verify/status"},
		{http.MethodGet, "/api/v1/cve-auto-verify/runs"},
		{http.MethodGet, "/api/v1/cve-auto-verify/runs/ver_" + uuid.NewString()},
		{http.MethodGet, "/api/v1/cve-auto-verify/cves/CVE-2026-4001"},
	}
	for _, tc := range authRoutes {
		for _, token := range []string{"", "wrong-token", "Bearer"} {
			resp, data := distillSecurityRawRequest(t, tc.method, env.ts.URL+tc.path, token, []byte(`{"paused":true}`), nil)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+" token=%q: %s", token, data)
			assert.Equal(t, "unauthorized", errorCode(t, data))
			secAPIAssertNoSecrets(t, data, providerMarker, headerMarker)
		}
	}
	require.Empty(t, env.enqueuer.researchCalls)
	require.Empty(t, env.enqueuer.batchCalls)
	require.Empty(t, allEvents(t, env.store))

	// Settings GET exposes defaults/status but never provider key material.
	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	settings := decodeObject(t, data)
	assert.Equal(t, true, settings["enabled"])
	assert.Equal(t, true, settings["auto_promote"])
	assert.Equal(t, "any", settings["verifier_independence_required"])
	assert.Equal(t, "Research Primary", settings["research_provider_name"])
	assert.Equal(t, "Verifier Primary", settings["verifier_provider_name"])
	assert.Equal(t, "operator", settings["updated_by"])
	secAPIAssertNoSecrets(t, data, providerMarker, headerMarker, "api_key_encrypted", "extra_headers_encrypted")

	// Strict JSON/range/provider/independence validation rejects without mutation or audit.
	before, err := env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	invalidBodies := []struct {
		name string
		body string
	}{
		{"unknown paused field", `{"paused":true}`},
		{"unknown arbitrary field", `{"enabled":true,"bogus":1}`},
		{"trailing object", `{"enabled":true}{"enabled":false}`},
		{"oversized field", `{"research_model":"` + strings.Repeat("x", 300) + `"}`},
		{"bad output cap", `{"max_output_tokens":100}`},
		{"negative budget", `{"token_budget_per_run":-1}`},
		{"max backlog over cap", `{"max_backlog":501}`},
		{"batch size zero", `{"batch_size":0}`},
		{"max attempts over cap", `{"max_attempts":6}`},
		{"confidence range", `{"min_verifier_confidence":1.5}`},
		{"unsupported prompt version", `{"research_prompt_version":"cve_research_v2"}`},
		{"inactive provider", `{"research_provider_profile_id":"p-inactive"}`},
		{"missing model", `{"research_model":"not-in-profile"}`},
		{"missing verifier model", `{"verifier_model":"not-in-profile"}`},
		{"bad score threshold", `{"min_verifier_score":2}`},
		{"bad contradiction cap", `{"max_contradictions":21}`},
		{"bad ttl", `{"evidence_ttl_hours":0}`},
		{"bad verifier prompt version", `{"verify_prompt_version":"cve_verify_v9"}`},
	}
	for _, tc := range invalidBodies {
		resp, data = distillSecurityRawRequest(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, []byte(tc.body), nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.name+": "+string(data))
		secAPIAssertNoSecrets(t, data, providerMarker, headerMarker)
	}
	oversized := []byte(`{"research_model":"` + strings.Repeat("a", 1<<20) + `"}`)
	resp, data = distillSecurityRawRequest(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, oversized, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	secAPIAssertNoSecrets(t, data, providerMarker, headerMarker)
	after, err := env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	assert.Equal(t, before.Enabled, after.Enabled)
	assert.Equal(t, before.ResearchModel, after.ResearchModel)
	assert.Equal(t, before.ResearchProviderProfileID, after.ResearchProviderProfileID)
	assert.Empty(t, allEvents(t, env.store), "rejected settings bodies must not emit audit events")

	// Valid update records only changed keys and sanitized audit payload.
	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, map[string]any{
		"enabled":                        true,
		"auto_promote":                   true,
		"research_provider_profile_id":   "p-research",
		"research_model":                 "model-a",
		"verifier_provider_profile_id":   "p-verify",
		"verifier_model":                 "model-v",
		"verifier_independence_required": "distinct_provider",
		"max_backlog":                    20,
		"batch_size":                     5,
		"max_attempts":                   2,
		"evidence_ttl_hours":             24,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	assert.Equal(t, true, updated["enabled"])
	assert.Equal(t, "distinct_provider", updated["effective_independence"])
	assert.Equal(t, "model-v", updated["effective_verifier_model"])
	secAPIAssertNoSecrets(t, data, providerMarker, headerMarker)
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_auto_verify_settings_updated", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	secAPIAssertEventKeys(t, events[0].PayloadJSON, map[string]bool{"changed": true})
	secAPIAssertNoSecrets(t, []byte(events[0].PayloadJSON), providerMarker, headerMarker, "paused")
	var changedPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &changedPayload))
	changed := changedPayload["changed"].(map[string]any)
	for key := range changed {
		require.Contains(t, []string{
			"enabled", "auto_promote", "research_provider_profile_id", "research_model",
			"verifier_provider_profile_id", "verifier_model", "research_prompt_version",
			"verify_prompt_version", "max_output_tokens", "token_budget_per_run", "max_backlog",
			"batch_size", "max_attempts", "min_verifier_confidence", "min_verifier_score",
			"max_unsupported_claims", "max_contradictions", "verifier_independence_required",
			"evidence_ttl_hours",
		}, key)
	}

	// Research / batch enqueue validation, caps, idempotent active response and
	// sanitized queue failures.
	seedDistillKBEntry(t, env.store, "CVE-2026-4001", domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-4002", domain.KBStatusReady, env.now)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token, map[string]any{"cve_id": "bad"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token, map[string]any{"cve_id": "CVE-2026-9999"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "cve_not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token, map[string]any{"cve_id": "CVE-2026-4001", "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Empty(t, env.enqueuer.researchCalls)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token, map[string]any{"cve_id": "CVE-2026-4001", "force": true})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted := decodeObject(t, data)
	assert.Equal(t, "CVE-2026-4001", accepted["cve_id"])
	assert.Equal(t, "queued", accepted["status"])
	require.Len(t, env.enqueuer.researchCalls, 1)
	secAPIAssertNoSecrets(t, data, providerMarker, headerMarker)
	researchEvents, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_research_requested", Limit: 10})
	require.NoError(t, err)
	require.Len(t, researchEvents, 1)
	secAPIAssertEventKeys(t, researchEvents[0].PayloadJSON, map[string]bool{"run_id": true, "job_id": true, "cve_id": true, "force": true})
	secAPIAssertNoSecrets(t, []byte(researchEvents[0].PayloadJSON), providerMarker, headerMarker)

	idemEnv := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, idemEnv.store, "p-research", "Research Primary", "active", []string{"model-a"}, idemEnv.now)
	seedAutoVerifySettingsAPI(t, idemEnv.store, idemEnv.now, nil)
	seedDistillKBEntry(t, idemEnv.store, "CVE-2026-4003", domain.KBStatusReady, idemEnv.now)
	idemEnv.enqueuer.researchJobID = "job_active_research"
	idemEnv.enqueuer.researchSet = true
	idemEnv.enqueuer.researchCreate = false
	resp, data = doJSON(t, http.MethodPost, idemEnv.ts.URL+"/api/v1/cve-auto-verify/research", idemEnv.token, map[string]any{"cve_id": "CVE-2026-4003"})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	idem := decodeObject(t, data)
	assert.Equal(t, "job_active_research", idem["job_id"])
	assert.Equal(t, "queued", idem["status"])
	// Secret-bearing queue error is sanitized in response and run row.
	env.enqueuer.researchErr = fmt.Errorf("queue failed sk-live-queue-secret-123456 password=queue-password-secret-123456")
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token, map[string]any{"cve_id": "CVE-2026-4002"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	assert.Equal(t, "internal_error", errorCode(t, data))
	secAPIAssertNoSecrets(t, data, "sk-live-queue-secret-123456", "queue-password-secret-123456", providerMarker, headerMarker)
	env.enqueuer.researchErr = nil
	runs, _, err := env.store.ListResearchRuns(context.Background(), "", "CVE-2026-4002", "", 10, 0)
	require.NoError(t, err)
	require.NotEmpty(t, runs)
	for _, run := range runs {
		secAPIAssertNoSecrets(t, []byte(run.Error), "sk-live-queue-secret-123456", "queue-password-secret-123456", providerMarker, headerMarker)
	}

	// Batch cap 50, duplicate skipping and invalid limit rejection.
	batchIDs := make([]string, 0, 51)
	for i := 0; i < 51; i++ {
		id := fmt.Sprintf("CVE-2026-%04d", 4100+i)
		seedDistillKBEntry(t, env.store, id, domain.KBStatusReady, env.now)
		batchIDs = append(batchIDs, id)
	}
	env.enqueuer.batchCalls = nil
	env.enqueuer.batchQueued = 50
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token, map[string]any{"cve_ids": batchIDs, "limit": 50})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	batch := decodeObject(t, data)
	require.Len(t, batch["cve_ids"].([]any), 50)
	assert.EqualValues(t, 50, batch["enqueued"])
	assert.EqualValues(t, 1, batch["skipped"])
	require.Len(t, env.enqueuer.batchCalls, 1)
	require.Len(t, env.enqueuer.batchCalls[0].cveIDs, 50)
	batchEvents, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_research_batch_requested", Limit: 10})
	require.NoError(t, err)
	require.Len(t, batchEvents, 1)
	secAPIAssertEventKeys(t, batchEvents[0].PayloadJSON, map[string]bool{"batch_id": true, "enqueued": true, "skipped": true, "requested": true, "force": true})
	secAPIAssertNoSecrets(t, []byte(batchEvents[0].PayloadJSON), providerMarker, headerMarker)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token, map[string]any{"cve_ids": []string{"CVE-2026-4001"}, "limit": 51})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Len(t, env.enqueuer.batchCalls, 1, "rejected batch must not reach queue")

	// Pause/resume only toggles automatic scheduling and records stable keys.
	beforePause, err := env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/pause", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.Equal(t, true, decodeObject(t, data)["paused"])
	afterPause, err := env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	assert.True(t, afterPause.Paused)
	assert.Equal(t, beforePause.Enabled, afterPause.Enabled, "pause must not toggle enabled")
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/resume", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	assert.Equal(t, false, decodeObject(t, data)["paused"])
	for _, kind := range []string{"cve_auto_verify_paused", "cve_auto_verify_resumed"} {
		evs, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: kind, Limit: 10})
		require.NoError(t, err)
		require.Len(t, evs, 1)
		secAPIAssertEventKeys(t, evs[0].PayloadJSON, map[string]bool{"paused": true})
	}
	secAPIAssertNoSecrets(t, data, providerMarker, headerMarker)
}

func TestAutoVerifySecurityAPIStatusRunsDispatchCVEAndRowBackedWarnings(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedDistillProvider(t, env.store, "p-verify", "Verifier Primary", "active", []string{"model-v"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) {
		s.VerifierProviderProfileID = "p-verify"
		s.VerifierModel = "model-v"
		s.UpdatedBy = "operator"
	})
	cveID := "CVE-2026-5001"
	seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)
	doc, ideas := seedDistillCorpus(t, env.store, cveID, "p-research", env.now)

	runID := "cres_" + uuid.NewString()
	run := autoVerifyTestRun(cveID, runID, "cbatch_sec_1", domain.ResearchRunCompleted, env.now)
	require.NoError(t, env.store.CreateResearchRun(context.Background(), run))
	verID := "ver_" + uuid.NewString()
	ver := autoVerifyTestVerification(cveID, verID, runID, domain.VerificationVerdictRejected, false, false, env.now)
	require.NoError(t, env.store.CreateVerification(context.Background(), ver))
	require.NoError(t, env.store.UpsertAutoVerifyState(context.Background(), domain.AutoVerifyState{
		CVEID: cveID, Stage: domain.AutoVerifyStageRejected, Attempts: 1,
		LastResearchRunID: runID, LastVerificationID: verID,
		DocID: doc.ID, DocVersion: doc.Version, DocContentHash: doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		WarningCodesJSON:     `["rate_limited","truncated"]`, WarningCount: 2,
		LastAttemptedAt: env.now, CreatedAt: env.now.Add(-time.Hour), UpdatedAt: env.now,
	}))
	evidenceContent := "RAW_EVIDENCE_BODY_SHOULD_NOT_APPEAR_SECRET_5001"
	evidenceRec, _ := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, cveID, "ev_sec_5001", "nvd",
		"https://nvd.nist.gov/vuln/detail/"+cveID, evidenceContent,
		`[{"code":"truncated","source_key":"nvd","detail":"bounded evidence warning detail"}]`, true, false)

	secretValues := []string{
		"SECRET_CLAIM_STATEMENT_SHOULD_NOT_APPEAR",
		"RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR",
		"api-password-secret-123456",
		"api-bearer-secret-123456",
		evidenceContent,
	}

	// /status: counts and latest summaries are compact, no content/raw evidence.
	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/status", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	status := decodeObject(t, data)
	assert.Equal(t, "operator", status["updated_by"])
	assert.Contains(t, status, "status")
	assert.Contains(t, status, "runs")
	require.NotNil(t, status["last_research"])
	require.NotNil(t, status["last_verification"])
	lastResearch := status["last_research"].(map[string]any)
	assert.Equal(t, runID, lastResearch["id"])
	assert.Equal(t, true, secAPIWarningsDetailPresent(mustJSON(t, lastResearch["warnings"])))
	secAPIAssertNoSecrets(t, data, secretValues...)

	// /runs listing for research and verify filters, pagination caps and
	// validation boundaries.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs?kind=research&cve_id="+cveID+"&status=completed&limit=10&offset=0", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	runsResp := decodeObject(t, data)
	assert.Equal(t, "research", runsResp["kind"])
	assert.EqualValues(t, 1, runsResp["total"])
	row := runsResp["data"].([]any)[0].(map[string]any)
	assert.Equal(t, runID, row["id"])
	assert.Equal(t, true, secAPIWarningsDetailPresent(mustJSON(t, row["warnings"])))
	assert.Equal(t, []any{"truncated"}, row["warning_codes"])
	secAPIAssertNoSecrets(t, data, secretValues...)

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs?kind=verify&cve_id="+cveID+"&status=rejected&limit=10", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verifyResp := decodeObject(t, data)
	assert.Equal(t, "verify", verifyResp["kind"])
	assert.EqualValues(t, 1, verifyResp["total"])
	vrow := verifyResp["data"].([]any)[0].(map[string]any)
	assert.Equal(t, verID, vrow["id"])
	assert.Equal(t, "rejected", vrow["verdict"])
	assert.Equal(t, true, secAPIWarningsDetailPresent(mustJSON(t, vrow["warnings"])))
	secAPIAssertNoSecrets(t, data, secretValues...)

	for _, query := range []string{
		"kind=unknown", "kind=research&status=bogus", "kind=verify&status=bogus",
		"limit=51", "offset=10001", "kind=research&cve_id=bad",
	} {
		resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs?"+query, env.token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		secAPIAssertNoSecrets(t, data, secretValues...)
	}

	// /runs/{id} prefix dispatch: cres_ -> research runs, ver_<uuid> ->
	// verification rows; missing/unrecorded ver returns 404, bad prefix 400.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/"+runID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detailRun := decodeObject(t, data)
	assert.Equal(t, "research", detailRun["kind"])
	assert.Equal(t, runID, detailRun["id"])
	assert.NotContains(t, string(data), "claims_json")
	assert.NotContains(t, string(data), "SECRET_CLAIM_STATEMENT")
	secAPIAssertNoSecrets(t, data, secretValues...)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/"+verID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detailVer := decodeObject(t, data)
	assert.Equal(t, "verify", detailVer["kind"])
	assert.Equal(t, verID, detailVer["id"])
	assert.Equal(t, "rejected", detailVer["verdict"])
	assert.Equal(t, false, detailVer["gate_passed"])
	assert.NotContains(t, string(data), "verdict_json")
	secAPIAssertNoSecrets(t, data, secretValues...)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/ver_"+uuid.NewString(), env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/cres_"+uuid.NewString(), env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/notprefix", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// /cves/{cve_id}: state + latest summaries + evidence metadata only, no raw
	// evidence text, row-backed warnings allowed.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/cves/"+cveID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cveResp := decodeObject(t, data)
	assert.Equal(t, cveID, cveResp["cve_id"])
	stateResp := cveResp["state"].(map[string]any)
	assert.Equal(t, "rejected", stateResp["stage"])
	assert.Equal(t, []any{"rate_limited", "truncated"}, stateResp["warning_codes"])
	assert.EqualValues(t, 2, stateResp["warning_count"])
	require.Len(t, cveResp["evidence"].([]any), 1)
	ev := cveResp["evidence"].([]any)[0].(map[string]any)
	assert.Equal(t, "ev_sec_5001", ev["id"])
	assert.Equal(t, evidenceRec.ID, ev["artifact_id"])
	assert.Equal(t, true, secAPIWarningsDetailPresent(mustJSON(t, ev["warnings"])))
	require.NotNil(t, cveResp["latest_research"])
	require.NotNil(t, cveResp["latest_verification"])
	secAPIAssertNoSecrets(t, data, secretValues...)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/cves/CVE-2026-9999", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/cves/not-a-cve", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// D1 docs/ideas expose additive verified_by/latest_verification provenance
	// distinctly; legacy verified rows without verified_by defensively report
	// operator provenance.
	ts := env.now.UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err := env.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='operator', verified_at=? WHERE id=?`, ts, doc.ID)
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE cve_attack_ideas SET trust='verified', verified_by='operator', verified_at=? WHERE id=?`, ts, ideas[0].ID)
	require.NoError(t, err)
	docsPaths := []string{
		"/api/v1/cve-distill/docs",
		"/api/v1/cve-distill/docs/" + cveID,
		"/api/v1/cve-distill/ideas?cve_id=" + cveID,
		"/api/v1/cve-distill/ideas/" + ideas[0].ID,
	}
	for _, path := range docsPaths {
		resp, data = doJSON(t, http.MethodGet, env.ts.URL+path, env.token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
		require.Contains(t, string(data), `"verified_by":"operator"`)
		require.Contains(t, string(data), `"latest_verification"`)
		require.Contains(t, string(data), verID)
		secAPIAssertNoSecrets(t, data, secretValues...)
		require.NotContains(t, string(data), "The supplied evidence supports this claim.")
	}

	// Tool JSON also distinguishes AI vs operator verified provenance without
	// leaking evidence/verification internals or secrets.
	_, err = env.store.DB().Exec(`UPDATE cve_distill_docs SET verified_by='ai_verifier' WHERE id=?`, doc.ID)
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE cve_attack_ideas SET verified_by='ai_verifier' WHERE id=?`, ideas[0].ID)
	require.NoError(t, err)
	doc.VerifiedBy = "ai_verifier"
	ideas[0].VerifiedBy = "ai_verifier"
	ex := attackkb.New(env.store, attackkb.WithRedactor(vault.NewRedactor()))
	searchOut, err := ex.Execute(context.Background(), attackkb.Request{
		ToolName: attackkb.ToolKnowledgeAttackSearch,
		Args:     json.RawMessage(`{"cve_id":"` + cveID + `","limit":5}`),
	})
	require.NoError(t, err)
	require.Contains(t, searchOut.Output, `"verified_by":"ai_verifier"`)
	secAPIAssertNoSecrets(t, []byte(searchOut.Output), secretValues...)
	require.NotContains(t, searchOut.Output, "verification_id")
	require.NotContains(t, searchOut.Output, "evidence_manifest_hash")
	getOut, err := ex.Execute(context.Background(), attackkb.Request{
		ToolName: attackkb.ToolKnowledgeAttackGet,
		Args:     json.RawMessage(`{"id":"` + doc.ID + `","include_doc":true}`),
	})
	require.NoError(t, err)
	require.Contains(t, getOut.Output, `"verified_by":"ai_verifier"`)
	secAPIAssertNoSecrets(t, []byte(getOut.Output), secretValues...)

	// Legacy verified row with empty verified_by reports operator (legacy backfill
	// compatibility) while derived remains empty.
	legacyCVE := "CVE-2026-5002"
	seedDistillKBEntry(t, env.store, legacyCVE, domain.KBStatusReady, env.now)
	legacyDoc, legacyIdeas := seedDistillCorpus(t, env.store, legacyCVE, "p-research", env.now)
	_, err = env.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='', verified_at='' WHERE id=?`, legacyDoc.ID)
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE cve_attack_ideas SET trust='verified', verified_by='', verified_at='' WHERE id=?`, legacyIdeas[0].ID)
	require.NoError(t, err)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/"+legacyCVE, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"verified_by":"operator"`)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas/"+legacyIdeas[0].ID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"verified_by":"operator"`)
	derivedCVE := "CVE-2026-5003"
	seedDistillKBEntry(t, env.store, derivedCVE, domain.KBStatusReady, env.now)
	seedDistillCorpus(t, env.store, derivedCVE, "p-research", env.now)
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/"+derivedCVE, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"trust":"derived"`)
	require.Contains(t, string(data), `"verified_by":""`)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

func TestAutoVerifySecurityDeleteCVEArtifactCleanupAndAuditAllowlist(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, nil)
	cveID := "CVE-2026-6001"
	otherCVE := "CVE-2026-6002"
	seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, otherCVE, domain.KBStatusReady, env.now)
	doc, ideas := seedDistillCorpus(t, env.store, cveID, "p-research", env.now)
	_, _ = seedDistillCorpus(t, env.store, otherCVE, "p-research", env.now)
	runID := "cres_" + uuid.NewString()
	run := autoVerifyTestRun(cveID, runID, "", domain.ResearchRunCompleted, env.now)
	require.NoError(t, env.store.CreateResearchRun(context.Background(), run))
	verID := "ver_" + uuid.NewString()
	ver := autoVerifyTestVerification(cveID, verID, runID, domain.VerificationVerdictRejected, false, false, env.now)
	require.NoError(t, env.store.CreateVerification(context.Background(), ver))
	require.NoError(t, env.store.UpsertAutoVerifyState(context.Background(), domain.AutoVerifyState{
		CVEID: cveID, Stage: domain.AutoVerifyStageRejected, Attempts: 1,
		LastResearchRunID: runID, LastVerificationID: verID,
		DocID: doc.ID, DocVersion: doc.Version, DocContentHash: doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		WarningCodesJSON:     `["rate_limited","truncated"]`, WarningCount: 2,
		LastAttemptedAt: env.now, CreatedAt: env.now.Add(-time.Hour), UpdatedAt: env.now,
	}))

	unsharedRec, _ := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, cveID, "ev_unshared_6001", "nvd",
		"https://nvd.nist.gov/vuln/detail/"+cveID, "UNSHARED_EVIDENCE_TEXT", "", false, false)
	sharedRec, sharedEv := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, cveID, "ev_shared_6001", "nvd",
		"https://nvd.nist.gov/vuln/detail/"+cveID+"-shared", "SHARED_EVIDENCE_TEXT", "", false, false)
	sharedEv.CVEID = otherCVE
	sharedEv.ID = "ev_shared_6002"
	sharedEv.URL = "https://nvd.nist.gov/vuln/detail/" + otherCVE
	sharedEv.URLHash = autoVerifyHashHex(sharedEv.URL)
	require.NoError(t, env.store.UpsertAutoEvidence(context.Background(), sharedEv))
	kbSharedRec, err := env.artifacts.Put(context.Background(), "", "cve_auto:"+cveID+":kev:kb", domain.ArtifactUntrusted, "text/plain", []byte("KB_SHARED_TEXT"))
	require.NoError(t, err)
	seedAutoVerifyEvidenceAPIWithArtifact(t, env.store, env.now, cveID, "ev_kb_shared_6001", "kev",
		"https://www.cisa.gov/known-exploited-vulnerabilities-catalog", kbSharedRec)
	_, err = env.store.UpsertKBSource(context.Background(), domain.KBSource{
		CVEID: otherCVE, Kind: "advisory", URL: "https://example.com/shared-kb",
		ArtifactID: kbSharedRec.ID, SHA256: kbSharedRec.SHA256, Trust: domain.ArtifactUntrusted, FetchedAt: env.now,
	})
	require.NoError(t, err)
	require.FileExists(t, unsharedRec.Path)
	require.FileExists(t, sharedRec.Path)
	require.FileExists(t, kbSharedRec.Path)

	// Authentication is required before cleanup.
	resp, _ := distillSecurityRawRequest(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/"+cveID, "", nil, nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_, err = env.store.GetKBCVE(context.Background(), cveID)
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/"+cveID, env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = env.store.GetKBCVE(context.Background(), cveID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetDistillDocByCVE(context.Background(), cveID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetKnowledgeItem(context.Background(), doc.KnowledgeItemID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetKnowledgeItem(context.Background(), ideas[0].KnowledgeItemID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetResearchRun(context.Background(), runID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetVerification(context.Background(), verID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetAutoVerifyState(context.Background(), cveID)
	require.ErrorIs(t, err, store.ErrNotFound)
	evidence, err := env.store.ListAutoEvidenceByCVE(context.Background(), cveID)
	require.NoError(t, err)
	require.Empty(t, evidence)
	hits, err := env.store.SearchAttackIdeas(context.Background(), domain.AttackIdeaQuery{Query: cveID, Limit: 10})
	require.NoError(t, err)
	require.Empty(t, hits)

	// Unshared evidence metadata/file removed; shared metadata/files retained.
	_, err = env.store.GetArtifact(context.Background(), unsharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(unsharedRec.Path)
	assert.True(t, os.IsNotExist(statErr))
	_, err = env.store.GetArtifact(context.Background(), sharedRec.ID)
	require.NoError(t, err)
	require.FileExists(t, sharedRec.Path)
	_, err = env.store.GetArtifact(context.Background(), kbSharedRec.ID)
	require.NoError(t, err)
	require.FileExists(t, kbSharedRec.Path)
	remainingEv, err := env.store.ListAutoEvidenceByCVE(context.Background(), otherCVE)
	require.NoError(t, err)
	require.Len(t, remainingEv, 1)

	fkRows, err := env.store.DB().Query(`PRAGMA foreign_key_check`)
	require.NoError(t, err)
	defer fkRows.Close()
	assert.False(t, fkRows.Next(), "cascade delete must not leave foreign key violations")

	events := eventsByKind(allEvents(t, env.store), kbAuditEntryDeleted)
	require.Len(t, events, 1)
	secAPIAssertEventKeys(t, events[0].PayloadJSON, map[string]bool{
		"cve_id": true, "artifact_count": true, "metadata_removed": true, "files_removed": true,
		"file_cleanup_errors": true, "shared_retained": true,
		"evidence_artifact_count": true, "evidence_metadata_removed": true,
		"evidence_files_removed": true, "evidence_cleanup_errors": true, "evidence_shared_retained": true,
	})
	secAPIAssertNoSecrets(t, []byte(events[0].PayloadJSON), "UNSHARED_EVIDENCE_TEXT", "SHARED_EVIDENCE_TEXT", "KB_SHARED_TEXT")

	// Deleting the remaining CVE releases the previously shared artifacts.
	resp, data = doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/"+otherCVE, env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = env.store.GetArtifact(context.Background(), sharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetArtifact(context.Background(), kbSharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Len(t, eventsByKind(allEvents(t, env.store), kbAuditEntryDeleted), 2)

	// Cleanup failure increments audit errors without resurrecting rows.
	failEnv := newAutoVerifyAPIEnv(t, time.Time{}, func(deps *Deps) { deps.Artifacts = nil })
	seedDistillKBEntry(t, failEnv.store, "CVE-2026-6003", domain.KBStatusReady, failEnv.now)
	failRec, err := (&artifacts.Store{Records: failEnv.store, Dir: failEnv.dir}).Put(context.Background(), "", "cve_auto:test", domain.ArtifactUntrusted, "text/plain", []byte("FAIL_CLEANUP_TEXT"))
	require.NoError(t, err)
	seedAutoVerifyEvidenceAPIWithArtifact(t, failEnv.store, failEnv.now, "CVE-2026-6003", "ev_fail_cleanup", "nvd",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-6003", failRec)
	resp, data = doJSON(t, http.MethodDelete, failEnv.ts.URL+"/api/v1/kb/CVE-2026-6003", failEnv.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = failEnv.store.GetKBCVE(context.Background(), "CVE-2026-6003")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = failEnv.store.GetArtifact(context.Background(), failRec.ID)
	require.NoError(t, err, "artifact metadata cannot be cleaned without artifact store")
	failEvents := eventsByKind(allEvents(t, failEnv.store), kbAuditEntryDeleted)
	require.Len(t, failEvents, 1)
	var failAudit map[string]any
	require.NoError(t, json.Unmarshal([]byte(failEvents[0].PayloadJSON), &failAudit))
	require.EqualValues(t, 1, failAudit["evidence_cleanup_errors"])
	secAPIAssertNoSecrets(t, []byte(failEvents[0].PayloadJSON), "FAIL_CLEANUP_TEXT")

	// Failed D1 doc cleanup aborts CVE deletion per D1 boundary preservation.
	abortEnv := newAutoVerifyAPIEnv(t, time.Time{}, func(deps *Deps) {
		deps.Distiller = &distill.Service{Store: deps.Store}
	})
	seedDistillKBEntry(t, abortEnv.store, "CVE-2026-6004", domain.KBStatusReady, abortEnv.now)
	abortDoc, _ := seedDistillCorpus(t, abortEnv.store, "CVE-2026-6004", "p-research", abortEnv.now)
	resp, data = doJSON(t, http.MethodDelete, abortEnv.ts.URL+"/api/v1/kb/CVE-2026-6004", abortEnv.token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	assert.Equal(t, "internal_error", errorCode(t, data))
	_, err = abortEnv.store.GetKBCVE(context.Background(), "CVE-2026-6004")
	require.NoError(t, err)
	_, err = abortEnv.store.GetDistillDocByCVE(context.Background(), "CVE-2026-6004")
	require.NoError(t, err)
	_, err = abortEnv.store.GetKnowledgeItem(context.Background(), abortDoc.KnowledgeItemID)
	require.NoError(t, err)
	require.Empty(t, eventsByKind(allEvents(t, abortEnv.store), kbAuditEntryDeleted))
}

func TestAutoVerifySecurityAPIStatusDoesNotExposeProviderSecrets(t *testing.T) {
	// Ensure existing D1 security contract remains: no raw provider key/header
	// material appears in API JSON even for provider profile fields.
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, nil)
	providerMarker := "sk-live-provider-key-marker-123456"
	_, err := env.store.DB().Exec(`UPDATE provider_profiles SET api_key_encrypted=? WHERE id=?`, []byte(providerMarker), "p-research")
	require.NoError(t, err)
	for _, path := range []string{
		"/api/v1/settings/cve-auto-verify",
		"/api/v1/cve-auto-verify/status",
		"/api/v1/cve-auto-verify/runs",
	} {
		resp, data := doJSON(t, http.MethodGet, env.ts.URL+path, env.token, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, path+": "+string(data))
		secAPIAssertNoSecrets(t, data, providerMarker, "api_key")
	}
}
