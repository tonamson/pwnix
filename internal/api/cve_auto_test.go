package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/cveauto"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/kb"
	"pwnix/internal/knowledge"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type fakeAutoVerifyResearchCall struct {
	cveID   string
	trigger string
	runID   string
	force   bool
}

type fakeAutoVerifyBatchCall struct {
	cveIDs  []string
	trigger string
	limit   int
	force   bool
}

type fakeAutoVerifyVerifyCall struct {
	cveID          string
	trigger        string
	verificationID string
	binding        *cveauto.VerificationBinding
	force          bool
}

type fakeAutoVerifyEnqueuer struct {
	researchJobID  string
	researchCreate bool
	researchSet    bool
	researchErr    error
	researchCalls  []fakeAutoVerifyResearchCall

	batchID     string
	batchQueued int
	batchSkip   int
	batchErr    error
	batchCalls  []fakeAutoVerifyBatchCall

	verifyJobID  string
	verifyCreate bool
	verifyErr    error
	verifyCalls  []fakeAutoVerifyVerifyCall
}

func (f *fakeAutoVerifyEnqueuer) EnqueueCVEResearch(_ context.Context, cveID, trigger, runID string, force bool) (string, bool, error) {
	f.researchCalls = append(f.researchCalls, fakeAutoVerifyResearchCall{cveID: cveID, trigger: trigger, runID: runID, force: force})
	if f.researchErr != nil {
		return "", false, f.researchErr
	}
	jobID := f.researchJobID
	if jobID == "" {
		jobID = fmt.Sprintf("job_cve_research_%d", len(f.researchCalls))
	}
	created := true
	if f.researchSet {
		created = f.researchCreate
	}
	return jobID, created, nil
}

func (f *fakeAutoVerifyEnqueuer) EnqueueCVEResearchBatch(_ context.Context, cveIDs []string, trigger string, limit int, force bool) (string, int, int, error) {
	f.batchCalls = append(f.batchCalls, fakeAutoVerifyBatchCall{cveIDs: append([]string(nil), cveIDs...), trigger: trigger, limit: limit, force: force})
	if f.batchErr != nil {
		return "", 0, 0, f.batchErr
	}
	batchID := f.batchID
	if batchID == "" {
		batchID = "cbatch_test_1"
	}
	return batchID, f.batchQueued, f.batchSkip, nil
}

func (f *fakeAutoVerifyEnqueuer) EnqueueCVEVerify(_ context.Context, cveID, trigger, verificationID string, binding *cveauto.VerificationBinding, force bool) (string, bool, error) {
	f.verifyCalls = append(f.verifyCalls, fakeAutoVerifyVerifyCall{cveID: cveID, trigger: trigger, verificationID: verificationID, binding: binding, force: force})
	if f.verifyErr != nil {
		return "", false, f.verifyErr
	}
	jobID := f.verifyJobID
	if jobID == "" {
		jobID = fmt.Sprintf("job_cve_verify_%d", len(f.verifyCalls))
	}
	return jobID, f.verifyCreate, nil
}

type autoVerifyAPIEnv struct {
	ts         *httptest.Server
	store      *store.Store
	artifacts  *artifacts.Store
	autoVerify *cveauto.Service
	enqueuer   *fakeAutoVerifyEnqueuer
	distiller  *distill.Service
	token      string
	now        time.Time
	dir        string
}

func newAutoVerifyAPIEnv(t *testing.T, now time.Time, mutate func(*Deps)) *autoVerifyAPIEnv {
	t.Helper()
	if now.IsZero() {
		now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	}
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New([]byte("01234567890123456789012345678901"))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := artifactsStoreForTest(t, st, dir, nowFn)
	kbSvc := kb.NewService(st, art, nowFn)
	lake := &distill.LakeIngestor{
		Knowledge: &knowledge.Service{Store: st, Now: nowFn},
		Now:       nowFn,
	}
	distiller := &distill.Service{Store: st, Lake: lake, Now: nowFn}
	svc := &cveauto.Service{
		Store:     st,
		KB:        kbSvc,
		Artifacts: art,
		Lake:      lake,
		Distiller: distiller,
		Now:       nowFn,
	}
	enq := &fakeAutoVerifyEnqueuer{}
	deps := Deps{
		Store:              st,
		Sealer:             sealer,
		Auth:               NewAuth(token),
		Artifacts:          art,
		Now:                nowFn,
		KB:                 kbSvc,
		Distiller:          distiller,
		AutoVerify:         svc,
		AutoVerifyEnqueuer: enq,
	}
	if mutate != nil {
		mutate(&deps)
	}
	srv := New(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &autoVerifyAPIEnv{
		ts:         ts,
		store:      st,
		artifacts:  deps.Artifacts,
		autoVerify: deps.AutoVerify,
		enqueuer:   enq,
		distiller:  deps.Distiller,
		token:      token,
		now:        now,
		dir:        dir,
	}
}

func seedAutoVerifySettingsAPI(t *testing.T, st *store.Store, now time.Time, mutate func(*domain.AutoVerifySettings)) {
	t.Helper()
	s := domain.DefaultAutoVerifySettings()
	s.Enabled = true
	s.ResearchProviderProfileID = "p-research"
	s.ResearchModel = "model-a"
	s.UpdatedAt = now
	s.UpdatedBy = "test"
	if mutate != nil {
		mutate(&s)
	}
	require.NoError(t, st.UpsertAutoVerifySettings(context.Background(), s))
}

func autoVerifyHashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func seedAutoVerifyEvidenceAPI(t *testing.T, st *store.Store, art *artifacts.Store, now time.Time, cveID, id, sourceKey, url, content, warningsJSON string, truncated, stale bool) (*domain.Artifact, domain.AutoEvidence) {
	t.Helper()
	rec, err := art.Put(context.Background(), "", "cve_auto:"+cveID+":"+sourceKey+":"+id, domain.ArtifactUntrusted, "text/plain", []byte(content))
	require.NoError(t, err)
	if warningsJSON == "" {
		warningsJSON = `[]`
	}
	ev := domain.AutoEvidence{
		ID:             id,
		CVEID:          cveID,
		SourceKey:      sourceKey,
		URL:            url,
		URLHash:        autoVerifyHashHex(url),
		Title:          "Evidence " + id,
		MediaType:      "text/plain",
		ArtifactID:     rec.ID,
		RawSHA256:      rec.SHA256,
		TextSHA256:     rec.SHA256,
		TextBytes:      len(content),
		Truncated:      truncated,
		Stale:          stale,
		HTTPStatus:     200,
		LicenseNote:    "test license",
		WarningsJSON:   warningsJSON,
		ProvenanceJSON: `{"source":"test"}`,
		FetchedAt:      now,
		ExpiresAt:      now.Add(24 * time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	require.NoError(t, st.UpsertAutoEvidence(context.Background(), ev))
	return rec, ev
}

func autoVerifyTestRun(cveID, id, batchID string, status domain.ResearchRunStatus, now time.Time) domain.ResearchRun {
	created := now.Add(-2 * time.Minute)
	return domain.ResearchRun{
		ID:                        id,
		BatchID:                   batchID,
		CVEID:                     cveID,
		Trigger:                   domain.DistillTriggerManual,
		Status:                    status,
		RequestedBy:               "operator",
		ResearchProviderProfileID: "p-research",
		ResearchModel:             "model-a",
		ResearchPromptVersion:     domain.AutoVerifyResearchPromptVersion,
		ResearchSchemaVersion:     "cve_research_v1",
		PromptSHA256:              strings.Repeat("a", 64),
		SkillHashesJSON:           `[]`,
		EvidenceManifestHash:      strings.Repeat("b", 64),
		EvidenceIDsJSON:           `["ev_1"]`,
		DocID:                     "kdoc_" + strings.ReplaceAll(cveID, "-", "_"),
		DocVersion:                1,
		DocContentHash:            strings.Repeat("c", 64),
		ClaimsJSON:                `[{"claim_id":"clm_abcd","statement":"SECRET_CLAIM_STATEMENT_SHOULD_NOT_APPEAR"}]`,
		WarningsJSON:              `[{"code":"truncated","source_key":"nvd","detail":"bounded warning detail"}]`,
		UsageRecordIDsJSON:        `[1]`,
		TokensInput:               100,
		TokensOutput:              20,
		Attempts:                  1,
		Error:                     "provider failure password=api-password-secret-123456 Authorization: Bearer api-bearer-secret-123456\nsecond line",
		StartedAt:                 created,
		CompletedAt:               now,
		CreatedAt:                 created,
		UpdatedAt:                 now,
	}
}

func autoVerifyTestVerification(cveID, id, researchRunID string, verdict domain.VerificationVerdict, gatePassed, promoted bool, now time.Time) domain.Verification {
	created := now.Add(-time.Minute)
	v := domain.Verification{
		ID:                        id,
		CVEID:                     cveID,
		ResearchRunID:             researchRunID,
		DocID:                     "kdoc_" + strings.ReplaceAll(cveID, "-", "_"),
		DocVersion:                1,
		DocContentHash:            strings.Repeat("c", 64),
		EvidenceManifestHash:      strings.Repeat("b", 64),
		VerifierProviderProfileID: "p-verify",
		VerifierModel:             "model-verify",
		VerifierPromptVersion:     domain.AutoVerifyVerifyPromptVersion,
		VerifierSchemaVersion:     "cve_verify_v1",
		PromptSHA256:              strings.Repeat("d", 64),
		SkillHashesJSON:           `[]`,
		Independence:              domain.VerifierIndependenceDistinctProvider,
		Verdict:                   verdict,
		GatePassed:                gatePassed,
		GatePolicyVersion:         "cve_verify_gate_v1",
		GateConfigHash:            strings.Repeat("e", 64),
		GateReasonsJSON:           `["claim_unsupported"]`,
		VerifierConfidence:        0.91,
		VerifierScore:             0.75,
		ClaimsTotal:               2,
		ClaimsSupported:           1,
		ClaimsUnsupported:         1,
		UsageRecordIDsJSON:        `[2]`,
		TokensInput:               200,
		TokensOutput:              50,
		Attempts:                  1,
		WarningsJSON:              `[{"code":"rate_limited","source_key":"epss","detail":"bounded warning detail"}]`,
		Error:                     "provider failure password=api-password-secret-123456 Authorization: Bearer api-bearer-secret-123456",
		VerdictJSON:               `{"raw":"RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR","model":"secret"}`,
		CreatedAt:                 created,
		UpdatedAt:                 now,
		CompletedAt:               now,
	}
	if promoted {
		v.Promoted = true
		v.PromotedAt = now
		v.GateReasonsJSON = `[]`
	}
	return v
}

func TestAutoVerifySettingsAPIValidationNoSecrets(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a", "model-b"}, env.now)
	seedDistillProvider(t, env.store, "p-verify", "Verifier Primary", "active", []string{"model-v"}, env.now)
	seedDistillProvider(t, env.store, "p-inactive", "Inactive", "inactive", []string{"model-a"}, env.now)
	keyMarker := []byte("provider-encrypted-key-marker-do-not-return")
	_, err := env.store.DB().Exec(`UPDATE provider_profiles SET api_key_encrypted=? WHERE id=?`, keyMarker, "p-research")
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	initial := decodeObject(t, data)
	assert.Equal(t, false, initial["enabled"])
	assert.Equal(t, true, initial["auto_promote"])
	assert.Equal(t, "any", initial["verifier_independence_required"])
	assert.Equal(t, false, initial["paused"])
	assert.Nil(t, initial["last_run_at"])
	assert.Equal(t, "operator", initial["updated_by"])
	assert.Equal(t, domain.AutoVerifyResearchPromptVersion, initial["research_prompt_version"])
	assert.Equal(t, domain.AutoVerifyVerifyPromptVersion, initial["verify_prompt_version"])
	statusCounts, ok := initial["status"].(map[string]any)
	require.True(t, ok, "settings response must include status counts: %s", string(data))
	for _, key := range []string{"verified_ai", "verified_operator", "derived", "rejected", "inconclusive", "needs_review", "pending", "promotion_pending", "stale", "queue_active"} {
		assert.Contains(t, statusCounts, key)
		assert.EqualValues(t, 0, statusCounts[key])
	}
	assertNoDistillSecrets(t, data, keyMarker, "sk-")

	validUpdate := map[string]any{
		"enabled":                        true,
		"auto_promote":                   false,
		"research_provider_profile_id":   "p-research",
		"research_model":                 "model-a",
		"verifier_provider_profile_id":   "p-verify",
		"verifier_model":                 "model-v",
		"verifier_independence_required": "distinct_provider",
		"max_output_tokens":              4096,
		"token_budget_per_run":           5000,
		"max_backlog":                    20,
		"batch_size":                     5,
		"max_attempts":                   2,
		"min_verifier_confidence":        0.9,
		"min_verifier_score":             0.8,
		"max_unsupported_claims":         2,
		"max_contradictions":             1,
		"evidence_ttl_hours":             24,
	}
	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, validUpdate)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated := decodeObject(t, data)
	assert.Equal(t, true, updated["enabled"])
	assert.Equal(t, false, updated["auto_promote"])
	assert.Equal(t, "p-research", updated["research_provider_profile_id"])
	assert.Equal(t, "Research Primary", updated["research_provider_name"])
	assert.Equal(t, "model-a", updated["research_model"])
	assert.ElementsMatch(t, []any{"model-a", "model-b"}, updated["research_models"].([]any))
	assert.Equal(t, "p-verify", updated["verifier_provider_profile_id"])
	assert.Equal(t, "Verifier Primary", updated["verifier_provider_name"])
	assert.Equal(t, "model-v", updated["verifier_model"])
	assert.ElementsMatch(t, []any{"model-v"}, updated["verifier_models"].([]any))
	assert.Equal(t, "distinct_provider", updated["effective_independence"])
	assert.Equal(t, "p-verify", updated["effective_verifier_provider_profile_id"])
	assert.Equal(t, "model-v", updated["effective_verifier_model"])
	assert.Equal(t, "operator", updated["updated_by"])
	assert.EqualValues(t, 0, updated["status"].(map[string]any)["verified_ai"])
	assertNoDistillSecrets(t, data, keyMarker, "sk-")
	stored, err := env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	assert.True(t, stored.Enabled)
	assert.False(t, stored.AutoPromote)
	assert.Equal(t, "p-verify", stored.VerifierProviderProfileID)
	assert.Equal(t, "distinct_provider", string(stored.VerifierIndependenceRequired))

	// Blank verifier fields inherit the research profile/model; the response
	// resolves effective provider names/models without exposing provider keys.
	resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, map[string]any{
		"verifier_provider_profile_id":   "",
		"verifier_model":                 "",
		"verifier_independence_required": "any",
		"enabled":                        true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	inherited := decodeObject(t, data)
	assert.Equal(t, "p-research", inherited["effective_verifier_provider_profile_id"])
	assert.Equal(t, "model-a", inherited["effective_verifier_model"])
	assert.Equal(t, "same_model_separate_call", inherited["effective_independence"])
	assert.Equal(t, "Research Primary", inherited["verifier_provider_name"])
	assertNoDistillSecrets(t, data, keyMarker, "sk-")

	badBodies := []struct {
		body map[string]any
		code string
	}{
		{map[string]any{"max_output_tokens": 0}, "validation_failed"},
		{map[string]any{"max_output_tokens": 100}, "validation_failed"},
		{map[string]any{"max_output_tokens": domain.DistillMaxOutputTokens + 1}, "validation_failed"},
		{map[string]any{"token_budget_per_run": -1}, "validation_failed"},
		{map[string]any{"max_backlog": 0}, "validation_failed"},
		{map[string]any{"max_backlog": 501}, "validation_failed"},
		{map[string]any{"batch_size": 0}, "validation_failed"},
		{map[string]any{"batch_size": 51}, "validation_failed"},
		{map[string]any{"max_attempts": 0}, "validation_failed"},
		{map[string]any{"max_attempts": 6}, "validation_failed"},
		{map[string]any{"min_verifier_confidence": 1.1}, "validation_failed"},
		{map[string]any{"min_verifier_score": -0.1}, "validation_failed"},
		{map[string]any{"max_unsupported_claims": 21}, "validation_failed"},
		{map[string]any{"max_contradictions": 21}, "validation_failed"},
		{map[string]any{"evidence_ttl_hours": 0}, "validation_failed"},
		{map[string]any{"evidence_ttl_hours": 721}, "validation_failed"},
		{map[string]any{"research_prompt_version": "cve_research_v2"}, "validation_failed"},
		{map[string]any{"verify_prompt_version": "cve_verify_v2"}, "validation_failed"},
		{map[string]any{"verifier_independence_required": "weird"}, "validation_failed"},
		{map[string]any{"research_provider_profile_id": "missing"}, "validation_failed"},
		{map[string]any{"research_model": "missing-model"}, "validation_failed"},
		{map[string]any{"research_provider_profile_id": "p-inactive"}, "validation_failed"},
		{map[string]any{"verifier_independence_required": "distinct_provider"}, "validation_failed"},
		{map[string]any{"paused": true}, "bad_request"},
	}
	for _, tc := range badBodies {
		resp, data = doJSON(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body %+v: %s", tc.body, string(data))
		assert.Equal(t, tc.code, errorCode(t, data), "body %+v", tc.body)
		assertNoDistillSecrets(t, data, keyMarker, "sk-")
	}
	// Strict JSON: unknown fields and trailing bodies are rejected.
	for _, raw := range []string{`{"enabled":true,"unknown":1}`, `{"enabled":true}{"enabled":false}`, `not-json`} {
		resp, data = distillSecurityRawRequest(t, http.MethodPut, env.ts.URL+"/api/v1/settings/cve-auto-verify", env.token, []byte(raw), nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, raw+": "+string(data))
		assert.Equal(t, "bad_request", errorCode(t, data))
	}
	// Validation failures and rejected bodies did not mutate settings or emit
	// audit events.
	stored, err = env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	assert.True(t, stored.Enabled)
	assert.Equal(t, "p-research", stored.ResearchProviderProfileID)
	assert.Equal(t, "", stored.VerifierProviderProfileID)
	assert.Equal(t, "any", string(stored.VerifierIndependenceRequired))
	assert.Equal(t, "operator", stored.UpdatedBy)
	assert.Equal(t, 2, distillEventCount(t, env.store, "cve_auto_verify_settings_updated"))
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_auto_verify_settings_updated", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 2)
	for _, ev := range events {
		assertNoDistillSecrets(t, []byte(ev.PayloadJSON), keyMarker, "sk-")
		assert.NotContains(t, ev.PayloadJSON, "paused")
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		changed, ok := payload["changed"].(map[string]any)
		require.True(t, ok, ev.PayloadJSON)
		assert.NotContains(t, changed, "paused")
		assert.NotContains(t, changed, "api_key")
	}
}

func TestAutoVerifyResearchBatchAPIEnqueuesIdempotent(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, nil)
	seedDistillKBEntry(t, env.store, "CVE-2026-1001", domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-1002", domain.KBStatusReady, env.now)

	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "cve-2026-1001", "force": true})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted := decodeObject(t, data)
	runID, _ := accepted["run_id"].(string)
	require.True(t, strings.HasPrefix(runID, "cres_"), string(data))
	assert.Equal(t, "job_cve_research_1", accepted["job_id"])
	assert.Equal(t, "CVE-2026-1001", accepted["cve_id"])
	assert.Equal(t, "queued", accepted["status"])
	require.Len(t, env.enqueuer.researchCalls, 1)
	call := env.enqueuer.researchCalls[0]
	assert.Equal(t, "CVE-2026-1001", call.cveID)
	assert.Equal(t, "manual", call.trigger)
	assert.Equal(t, runID, call.runID)
	assert.True(t, call.force)
	run, err := env.store.GetResearchRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, domain.ResearchRunQueued, run.Status)
	assert.Equal(t, "CVE-2026-1001", run.CVEID)
	assert.Equal(t, domain.DistillTriggerManual, run.Trigger)
	assert.Equal(t, "operator", run.RequestedBy)
	assert.Equal(t, 1, distillEventCount(t, env.store, "cve_research_requested"))
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_research_requested", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Contains(t, events[0].PayloadJSON, `"run_id":"`+runID+`"`)
	assert.Contains(t, events[0].PayloadJSON, `"job_id":"job_cve_research_1"`)
	assert.NotContains(t, events[0].PayloadJSON, "sk-")
	assert.NotContains(t, events[0].PayloadJSON, "password")

	// Active idempotent job: when the enqueuer reports an existing active job,
	// the response carries that job and the active queue status.
	q := queue.NewSQLite(env.store.DB(), queue.WithClock(func() time.Time { return env.now }))
	jobID, err := q.Enqueue(context.Background(), "cve_research", []byte(`{"cve_id":"CVE-2026-1001","trigger":"manual","run_id":"cres_existing"}`), env.now)
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE jobs SET status='leased' WHERE id=?`, jobID)
	require.NoError(t, err)
	env.enqueuer.researchJobID = jobID
	env.enqueuer.researchSet = true
	env.enqueuer.researchCreate = false
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	existing := decodeObject(t, data)
	assert.Equal(t, jobID, existing["job_id"])
	assert.Equal(t, "running", existing["status"])
	assert.Equal(t, "CVE-2026-1001", existing["cve_id"])

	// Manual runs are allowed while settings are disabled and/or paused.
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) {
		s.Enabled = false
		s.UpdatedBy = "test"
	})
	require.NoError(t, env.store.SetAutoVerifyPaused(context.Background(), true, env.now, "test"))
	env.enqueuer.researchSet = false
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-1002"})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))

	// Validation, missing CVE, provider validation and unavailable queue mapping.
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "bad"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-9999"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "cve_not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-1001", "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) {
		s.ResearchModel = "not-in-profile"
	})
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	assert.Equal(t, "provider_invalid", errorCode(t, data))
	seedAutoVerifySettingsAPI(t, env.store, env.now, nil)
	env.enqueuer.researchErr = cveauto.ErrAutoVerifyUnavailable
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	assert.Equal(t, "unavailable", errorCode(t, data))
	env.enqueuer.researchErr = errors.New("queue failure password=secret-password Authorization: Bearer secret-bearer")
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/research", env.token,
		map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	assert.Equal(t, "internal_error", errorCode(t, data))
	assertNoDistillSecrets(t, data, "secret-password", "secret-bearer")
	env.enqueuer.researchErr = nil

	// Batch: dedupe, uppercase, validation, cap, absent-ID selection and audit.
	env.enqueuer.batchCalls = nil
	env.enqueuer.batchID = "cbatch_api_1"
	env.enqueuer.batchQueued = 2
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token,
		map[string]any{"cve_ids": []string{"cve-2026-1002", "CVE-2026-1002", "CVE-2026-1001"}, "limit": 2, "force": true})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	batch := decodeObject(t, data)
	assert.Equal(t, "cbatch_api_1", batch["batch_id"])
	assert.EqualValues(t, 2, batch["enqueued"])
	assert.EqualValues(t, 1, batch["skipped"])
	assert.Equal(t, []any{"CVE-2026-1002", "CVE-2026-1001"}, batch["cve_ids"])
	require.Len(t, env.enqueuer.batchCalls, 1)
	assert.Equal(t, []string{"CVE-2026-1002", "CVE-2026-1001"}, env.enqueuer.batchCalls[0].cveIDs)
	assert.Equal(t, "batch", env.enqueuer.batchCalls[0].trigger)
	assert.Equal(t, 2, env.enqueuer.batchCalls[0].limit)
	assert.True(t, env.enqueuer.batchCalls[0].force)
	assert.Equal(t, 1, distillEventCount(t, env.store, "cve_research_batch_requested"))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token,
		map[string]any{"cve_ids": []string{"CVE-2026-1001"}, "limit": 51})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token,
		map[string]any{"cve_ids": []string{"not-a-cve"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token,
		map[string]any{"cve_ids": []string{"CVE-2026-9999"}})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "cve_not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token,
		map[string]any{"cve_ids": []string{"CVE-2026-1001"}, "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	assert.Equal(t, 1, len(env.enqueuer.batchCalls), "rejected batch requests must not enqueue")

	// Batch cap: 51 unique CVEs with limit 50 enqueues 50 and skips one.
	many := make([]string, 0, 51)
	for i := 0; i < 51; i++ {
		cveID := fmt.Sprintf("CVE-2026-%04d", 4000+i)
		seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)
		many = append(many, cveID)
	}
	env.enqueuer.batchCalls = nil
	env.enqueuer.batchQueued = 50
	env.enqueuer.batchSkip = 0
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token,
		map[string]any{"cve_ids": many, "limit": 50})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	capped := decodeObject(t, data)
	require.Len(t, capped["cve_ids"].([]any), 50)
	assert.EqualValues(t, 50, capped["enqueued"])
	assert.EqualValues(t, 1, capped["skipped"])
	require.Len(t, env.enqueuer.batchCalls, 1)
	assert.Len(t, env.enqueuer.batchCalls[0].cveIDs, 50)

	// Absent cve_ids selects ready KB CVEs needing work, excluding verified docs
	// and CVEs with active research jobs.
	selectEnv := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, selectEnv.store, "p-research", "Research Primary", "active", []string{"model-a"}, selectEnv.now)
	seedAutoVerifySettingsAPI(t, selectEnv.store, selectEnv.now, func(s *domain.AutoVerifySettings) { s.BatchSize = 5 })
	for _, cveID := range []string{"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"} {
		seedDistillKBEntry(t, selectEnv.store, cveID, domain.KBStatusReady, selectEnv.now)
	}
	seedDistillCorpus(t, selectEnv.store, "CVE-2026-2001", "p-research", selectEnv.now)
	_, err = selectEnv.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='operator', verified_at=? WHERE cve_id=?`, selectEnv.now.Format("2006-01-02T15:04:05.000000000Z"), "CVE-2026-2001")
	require.NoError(t, err)
	qSelect := queue.NewSQLite(selectEnv.store.DB(), queue.WithClock(func() time.Time { return selectEnv.now }))
	_, err = qSelect.Enqueue(context.Background(), "cve_research", []byte(`{"cve_id":"CVE-2026-2002","trigger":"manual","run_id":"cres_active"}`), selectEnv.now)
	require.NoError(t, err)
	selectEnv.enqueuer.batchQueued = 1
	resp, data = doJSON(t, http.MethodPost, selectEnv.ts.URL+"/api/v1/cve-auto-verify/batch", selectEnv.token, map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	selected := decodeObject(t, data)
	assert.Equal(t, []any{"CVE-2026-2003"}, selected["cve_ids"])
	require.Len(t, selectEnv.enqueuer.batchCalls, 1)
	assert.Equal(t, []string{"CVE-2026-2003"}, selectEnv.enqueuer.batchCalls[0].cveIDs)

	// Nil AutoVerify service fails closed with unavailable while D1 still works.
	noSvcEnv := newAutoVerifyAPIEnv(t, time.Time{}, func(deps *Deps) { deps.AutoVerify = nil })
	resp, data = doJSON(t, http.MethodPost, noSvcEnv.ts.URL+"/api/v1/cve-auto-verify/research", noSvcEnv.token, map[string]any{"cve_id": "CVE-2026-1001"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	assert.Equal(t, "unavailable", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, noSvcEnv.ts.URL+"/api/v1/cve-auto-verify/batch", noSvcEnv.token, map[string]any{})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	assert.Equal(t, "unavailable", errorCode(t, data))
}

func TestAutoVerifyBatchNoIDSelectionExcludesPromotionPendingAIVerifiedDoc(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) { s.BatchSize = 5 })
	for _, cveID := range []string{"CVE-2026-8001", "CVE-2026-8002"} {
		seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)
	}
	docA, _ := seedDistillCorpus(t, env.store, "CVE-2026-8001", "p-research", env.now)
	ts := env.now.Format("2006-01-02T15:04:05.000000000Z")
	_, err := env.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE cve_id=?`, ts, "CVE-2026-8001")
	require.NoError(t, err)
	verID := "ver_" + uuid.NewString()
	ver := autoVerifyTestVerification("CVE-2026-8001", verID, "cres_promotion_pending", domain.VerificationVerdictVerified, true, false, env.now)
	ver.DocID = docA.ID
	ver.DocContentHash = docA.ContentHash
	ver.GateReasonsJSON = `[]`
	ver.Error = ""
	require.NoError(t, env.store.CreateVerification(context.Background(), ver))
	require.NoError(t, env.store.UpsertAutoVerifyState(context.Background(), domain.AutoVerifyState{
		CVEID: "CVE-2026-8001", Stage: domain.AutoVerifyStagePromotionPending, Attempts: 1,
		NextRetryAt: env.now.Add(-time.Minute), LastVerificationID: verID,
		LastAttemptedAt: env.now.Add(-time.Hour), CreatedAt: env.now.Add(-time.Hour),
		UpdatedAt: env.now.Add(-time.Minute), WarningCodesJSON: "[]", WarningCount: 0,
	}))

	// The store candidate query includes the verified promotion_pending doc so
	// the scheduler can repair it; the no-ID manual batch picker must skip it.
	cands, _, _, err := env.store.ListAutoResearchCandidateCVEs(context.Background(), env.now, domain.AutoResearchCursor{}, 10)
	require.NoError(t, err)
	actions := map[string]string{}
	for _, cand := range cands {
		actions[cand.CVEID] = cand.Action
	}
	require.Equal(t, "retry_promotion", actions["CVE-2026-8001"])
	require.Equal(t, "research", actions["CVE-2026-8002"])

	env.enqueuer.batchCalls = nil
	env.enqueuer.batchQueued = 1
	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/batch", env.token, map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	selected := decodeObject(t, data)
	assert.Equal(t, []any{"CVE-2026-8002"}, selected["cve_ids"])
	require.Len(t, env.enqueuer.batchCalls, 1)
	assert.Equal(t, []string{"CVE-2026-8002"}, env.enqueuer.batchCalls[0].cveIDs)
	stateA, err := env.store.GetAutoVerifyState(context.Background(), "CVE-2026-8001")
	require.NoError(t, err)
	assert.Equal(t, domain.AutoVerifyStagePromotionPending, stateA.Stage, "no-ID batch must not clobber promotion_pending")
	docAfter, err := env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-8001")
	require.NoError(t, err)
	assert.Equal(t, domain.KnowledgeTrustVerified, docAfter.Trust)
	assert.Equal(t, string(domain.VerifiedByAIVerifier), docAfter.VerifiedBy)
}

func TestAutoVerifyRunsStatusCVEAPI(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedDistillProvider(t, env.store, "p-verify", "Verifier Primary", "active", []string{"model-v"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) {
		s.VerifierProviderProfileID = "p-verify"
		s.VerifierModel = "model-v"
		s.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctProvider
	})
	cveIDs := []string{
		"CVE-2026-3001", "CVE-2026-3002", "CVE-2026-3003", "CVE-2026-3004",
		"CVE-2026-3005", "CVE-2026-3006", "CVE-2026-3007",
	}
	for _, cveID := range cveIDs {
		seedDistillKBEntry(t, env.store, cveID, domain.KBStatusReady, env.now)
	}
	// Documents: one AI verified, one operator verified, one derived.
	seedDistillCorpus(t, env.store, "CVE-2026-3001", "p-research", env.now)
	seedDistillCorpus(t, env.store, "CVE-2026-3002", "p-research", env.now)
	seedDistillCorpus(t, env.store, "CVE-2026-3003", "p-research", env.now)
	tsFmt := env.now.Format("2006-01-02T15:04:05.000000000Z")
	_, err := env.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE cve_id=?`, tsFmt, "CVE-2026-3001")
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='operator', verified_at=? WHERE cve_id=?`, tsFmt, "CVE-2026-3002")
	require.NoError(t, err)

	// States covering every relevant counter.
	stateStages := []struct {
		cveID string
		stage domain.AutoVerifyStage
	}{
		{"CVE-2026-3001", domain.AutoVerifyStageRejected},
		{"CVE-2026-3002", domain.AutoVerifyStageInconclusive},
		{"CVE-2026-3003", domain.AutoVerifyStageNeedsReview},
		{"CVE-2026-3004", domain.AutoVerifyStagePromotionPending},
		{"CVE-2026-3005", domain.AutoVerifyStageStale},
		{"CVE-2026-3006", domain.AutoVerifyStageIdle},
		{"CVE-2026-3007", domain.AutoVerifyStageResearchQueued},
	}
	for _, stg := range stateStages {
		state := domain.AutoVerifyState{
			CVEID:            stg.cveID,
			Stage:            stg.stage,
			WarningCodesJSON: `["truncated"]`,
			WarningCount:     1,
			LastError:        "stable_reason_code",
			LastAttemptedAt:  env.now,
			CreatedAt:        env.now.Add(-time.Hour),
			UpdatedAt:        env.now,
		}
		require.NoError(t, env.store.UpsertAutoVerifyState(context.Background(), state))
	}

	// Evidence metadata with raw artifact text that must never be returned.
	evRec, ev := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, "CVE-2026-3001", "ev_3001", "nvd",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-3001", "RAW_EVIDENCE_TEXT_SHOULD_NOT_APPEAR",
		`[{"code":"truncated","source_key":"nvd","detail":"bounded warning detail"}]`, true, true)
	require.FileExists(t, evRec.Path)
	_ = ev

	run := autoVerifyTestRun("CVE-2026-3001", "cres_api_run_1", "cbatch_api_1", domain.ResearchRunFailed, env.now)
	require.NoError(t, env.store.CreateResearchRun(context.Background(), run))
	olderRun := autoVerifyTestRun("CVE-2026-3002", "cres_api_run_older", "cbatch_api_2", domain.ResearchRunQueued, env.now.Add(-time.Hour))
	olderRun.CreatedAt = env.now.Add(-time.Hour)
	olderRun.UpdatedAt = env.now.Add(-time.Hour)
	olderRun.StartedAt = time.Time{}
	olderRun.CompletedAt = time.Time{}
	require.NoError(t, env.store.CreateResearchRun(context.Background(), olderRun))

	latestVer := autoVerifyTestVerification("CVE-2026-3001", "ver_11111111-1111-1111-1111-111111111111", "cres_api_run_1", domain.VerificationVerdictRejected, false, false, env.now)
	latestVer.WarningsJSON = `[{"code":"rate_limited","source_key":"epss","detail":"bounded warning detail"}]`
	require.NoError(t, env.store.CreateVerification(context.Background(), latestVer))
	olderVer := autoVerifyTestVerification("CVE-2026-3002", "ver_22222222-2222-2222-2222-222222222222", "cres_api_run_older", domain.VerificationVerdictVerified, true, true, env.now.Add(-time.Hour))
	olderVer.CreatedAt = env.now.Add(-2 * time.Hour)
	olderVer.UpdatedAt = env.now.Add(-time.Hour)
	olderVer.CompletedAt = env.now.Add(-time.Hour)
	olderVer.PromotedAt = env.now.Add(-time.Hour)
	require.NoError(t, env.store.CreateVerification(context.Background(), olderVer))

	q := queue.NewSQLite(env.store.DB(), queue.WithClock(func() time.Time { return env.now }))
	_, err = q.Enqueue(context.Background(), "cve_research", []byte(`{"cve_id":"CVE-2026-3002","trigger":"manual","run_id":"cres_api_run_older"}`), env.now)
	require.NoError(t, err)
	_, err = q.Enqueue(context.Background(), "cve_verify", []byte(`{"cve_id":"CVE-2026-3001","trigger":"manual","verification_id":"ver_33333333-3333-3333-3333-333333333333"}`), env.now)
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/status", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	statusResp := decodeObject(t, data)
	statusCounts := statusResp["status"].(map[string]any)
	assert.EqualValues(t, 1, statusCounts["verified_ai"])
	assert.EqualValues(t, 1, statusCounts["verified_operator"])
	assert.EqualValues(t, 1, statusCounts["derived"])
	assert.EqualValues(t, 1, statusCounts["rejected"])
	assert.EqualValues(t, 1, statusCounts["inconclusive"])
	assert.EqualValues(t, 1, statusCounts["needs_review"])
	assert.EqualValues(t, 1, statusCounts["promotion_pending"])
	assert.EqualValues(t, 1, statusCounts["stale"])
	assert.EqualValues(t, 2, statusCounts["pending"])
	assert.EqualValues(t, 2, statusCounts["queue_active"])
	assert.Equal(t, true, statusResp["enabled"])
	assert.Equal(t, false, statusResp["paused"])
	runs := statusResp["runs"].(map[string]any)
	researchRuns := runs["research"].(map[string]any)
	assert.EqualValues(t, 1, researchRuns["queued"])
	assert.EqualValues(t, 1, researchRuns["failed"])
	verifyRuns := runs["verify"].(map[string]any)
	assert.EqualValues(t, 2, verifyRuns["total"])
	assert.EqualValues(t, 1, verifyRuns["rejected"])
	assert.EqualValues(t, 1, verifyRuns["verified"])
	assert.EqualValues(t, 1, verifyRuns["gate_passed"])
	assert.EqualValues(t, 1, verifyRuns["promoted"])
	lastResearch, ok := statusResp["last_research"].(map[string]any)
	require.True(t, ok, "status must include last_research summary: %s", string(data))
	assert.Equal(t, "cres_api_run_1", lastResearch["id"])
	assert.EqualValues(t, 1, lastResearch["claim_count"])
	assert.Equal(t, "CVE-2026-3001", lastResearch["cve_id"])
	lastWarning := lastResearch["warnings"].([]any)[0].(map[string]any)
	assert.Equal(t, "truncated", lastWarning["code"])
	lastVerification, ok := statusResp["last_verification"].(map[string]any)
	require.True(t, ok, "status must include last_verification summary")
	assert.Equal(t, "ver_11111111-1111-1111-1111-111111111111", lastVerification["id"])
	assert.Equal(t, "rejected", lastVerification["verdict"])
	assert.Equal(t, false, lastVerification["gate_passed"])
	assert.Equal(t, false, lastVerification["promoted"])
	assert.Equal(t, []any{"claim_unsupported"}, lastVerification["reason_codes"])
	assert.Equal(t, "p-verify", lastVerification["verifier_provider_profile_id"])
	assert.Equal(t, "model-verify", lastVerification["verifier_model"])
	assert.Equal(t, domain.AutoVerifyVerifyPromptVersion, lastVerification["verifier_prompt_version"])
	assert.Equal(t, "cve_verify_v1", lastVerification["verifier_schema_version"])
	assert.Equal(t, strings.Repeat("d", 64), lastVerification["prompt_sha256"])
	assert.Equal(t, "distinct_provider", lastVerification["independence"])
	assert.Equal(t, strings.Repeat("b", 64), lastVerification["evidence_manifest_hash"])
	_, hasConf := lastVerification["verifier_confidence"]
	assert.True(t, hasConf)
	assertNoDistillSecrets(t, data, "RAW_EVIDENCE_TEXT_SHOULD_NOT_APPEAR", "SECRET_CLAIM_STATEMENT_SHOULD_NOT_APPEAR", "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456", "api-bearer-secret-123456", "sk-")

	// Runs list: default kind=research, pagination/caps/filters.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	listed := decodeObject(t, data)
	assert.EqualValues(t, 2, listed["total"])
	assert.EqualValues(t, 20, listed["limit"])
	assert.EqualValues(t, 0, listed["offset"])
	items := listed["data"].([]any)
	require.Len(t, items, 2)
	firstRun := items[0].(map[string]any)
	assert.Equal(t, "cres_api_run_1", firstRun["id"])
	assert.Equal(t, "failed", firstRun["status"])
	assert.EqualValues(t, 1, firstRun["claim_count"])
	runErr, _ := firstRun["error"].(string)
	assert.Contains(t, runErr, "second line")
	assert.NotContains(t, runErr, "api-password-secret-123456")
	assert.NotContains(t, runErr, "api-bearer-secret-123456")
	assertNoDistillSecrets(t, data, "RAW_EVIDENCE_TEXT_SHOULD_NOT_APPEAR", "SECRET_CLAIM_STATEMENT_SHOULD_NOT_APPEAR", "api-password-secret-123456", "api-bearer-secret-123456", "sk-")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs?kind=research&batch_id=cbatch_api_1&cve_id=CVE-2026-3001&status=failed&limit=1&offset=0", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	filtered := decodeObject(t, data)
	assert.EqualValues(t, 1, filtered["total"])
	assert.EqualValues(t, 1, filtered["limit"])
	assert.EqualValues(t, 0, filtered["offset"])
	assert.Len(t, filtered["data"].([]any), 1)

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs?kind=verify&cve_id=CVE-2026-3001&status=rejected", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verifiedList := decodeObject(t, data)
	assert.EqualValues(t, 1, verifiedList["total"])
	verifyItem := verifiedList["data"].([]any)[0].(map[string]any)
	assert.Equal(t, "ver_11111111-1111-1111-1111-111111111111", verifyItem["id"])
	assert.Equal(t, "rejected", verifyItem["verdict"])
	assert.EqualValues(t, 2, verifyItem["claims_total"])
	assert.EqualValues(t, 1, verifyItem["claims_unsupported"])
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456", "sk-")

	for _, qs := range []string{
		"kind=bogus", "kind=research&limit=51", "kind=research&limit=0", "kind=research&offset=10001",
		"kind=research&cve_id=bad", "kind=research&status=bogus", "kind=verify&status=bogus",
	} {
		resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs?"+qs, env.token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, qs+": "+string(data))
	}

	// Run detail by prefix dispatch; queued verify job without a verification
	// row returns 404 while state/queue shows pending.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/cres_api_run_1", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	runDetail := decodeObject(t, data)
	assert.Equal(t, "cres_api_run_1", runDetail["id"])
	assert.EqualValues(t, 1, runDetail["claim_count"])
	assertNoDistillSecrets(t, data, "SECRET_CLAIM_STATEMENT_SHOULD_NOT_APPEAR", "RAW_EVIDENCE_TEXT_SHOULD_NOT_APPEAR", "api-password-secret-123456", "sk-")
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/ver_11111111-1111-1111-1111-111111111111", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	verDetail := decodeObject(t, data)
	assert.Equal(t, "ver_11111111-1111-1111-1111-111111111111", verDetail["id"])
	assert.Equal(t, "rejected", verDetail["verdict"])
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456", "sk-")
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/ver_33333333-3333-3333-3333-333333333333", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/other_id", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/runs/cres_missing", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// CVE detail: state + latest summaries + evidence metadata, no raw content.
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/cves/CVE-2026-3001", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cveDetail := decodeObject(t, data)
	assert.Equal(t, "CVE-2026-3001", cveDetail["cve_id"])
	stateObj := cveDetail["state"].(map[string]any)
	assert.Equal(t, "rejected", stateObj["stage"])
	assert.Equal(t, []any{"truncated"}, stateObj["warning_codes"])
	assert.EqualValues(t, 1, stateObj["warning_count"])
	assert.Equal(t, "cres_api_run_1", cveDetail["latest_research"].(map[string]any)["id"])
	assert.Equal(t, "ver_11111111-1111-1111-1111-111111111111", cveDetail["latest_verification"].(map[string]any)["id"])
	evidence := cveDetail["evidence"].([]any)
	require.Len(t, evidence, 1)
	evObj := evidence[0].(map[string]any)
	assert.Equal(t, "ev_3001", evObj["id"])
	assert.Equal(t, "nvd", evObj["source_key"])
	assert.Equal(t, "https://nvd.nist.gov/vuln/detail/CVE-2026-3001", evObj["url"])
	assert.Equal(t, "Evidence ev_3001", evObj["title"])
	assert.Equal(t, ev.TextSHA256, evObj["text_sha256"])
	assert.Equal(t, true, evObj["truncated"])
	assert.Equal(t, true, evObj["stale"])
	evWarnings := evObj["warnings"].([]any)
	require.Len(t, evWarnings, 1)
	assert.Equal(t, "truncated", evWarnings[0].(map[string]any)["code"])
	assertNoDistillSecrets(t, data, "RAW_EVIDENCE_TEXT_SHOULD_NOT_APPEAR", "SECRET_CLAIM_STATEMENT_SHOULD_NOT_APPEAR", "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456", "sk-")
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/cves/CVE-2026-9999", env.token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	assert.Equal(t, "cve_not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/cves/not-a-cve", env.token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Nil service returns unavailable on all read routes.
	noSvc := newAutoVerifyAPIEnv(t, time.Time{}, func(deps *Deps) { deps.AutoVerify = nil })
	for _, path := range []string{
		"/api/v1/settings/cve-auto-verify",
		"/api/v1/cve-auto-verify/status",
		"/api/v1/cve-auto-verify/runs",
		"/api/v1/cve-auto-verify/runs/cres_x",
		"/api/v1/cve-auto-verify/cves/CVE-2026-3001",
	} {
		resp, data = doJSON(t, http.MethodGet, noSvc.ts.URL+path, noSvc.token, nil)
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, path+": "+string(data))
		assert.Equal(t, "unavailable", errorCode(t, data))
	}
}

func TestAutoVerifyPauseResumeAndAuthz(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/settings/cve-auto-verify"},
		{http.MethodPut, "/api/v1/settings/cve-auto-verify"},
		{http.MethodPost, "/api/v1/cve-auto-verify/research"},
		{http.MethodPost, "/api/v1/cve-auto-verify/batch"},
		{http.MethodPost, "/api/v1/cve-auto-verify/pause"},
		{http.MethodPost, "/api/v1/cve-auto-verify/resume"},
		{http.MethodGet, "/api/v1/cve-auto-verify/status"},
		{http.MethodGet, "/api/v1/cve-auto-verify/runs"},
		{http.MethodGet, "/api/v1/cve-auto-verify/runs/cres_x"},
		{http.MethodGet, "/api/v1/cve-auto-verify/cves/CVE-2026-1001"},
	}
	for _, tc := range routes {
		for _, token := range []string{"", "wrong-token", "Bearer"} {
			resp, data := distillSecurityRawRequest(t, tc.method, env.ts.URL+tc.path, token, nil, nil)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+" token=%q: %s", token, data)
			assert.Equal(t, "unauthorized", errorCode(t, data))
		}
	}
	require.Empty(t, env.enqueuer.researchCalls)
	require.Empty(t, env.enqueuer.batchCalls)
	assert.Zero(t, distillEventCount(t, env.store, "cve_auto_verify_paused"))
	assert.Zero(t, distillEventCount(t, env.store, "cve_auto_verify_resumed"))
	assert.Zero(t, distillEventCount(t, env.store, "cve_research_requested"))
	assert.Zero(t, distillEventCount(t, env.store, "cve_research_batch_requested"))

	// Pause/resume toggle only automatic scheduling state and audit stable
	// payloads; they work even without provider profiles configured.
	resp, data := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/pause", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	paused := decodeObject(t, data)
	assert.Equal(t, true, paused["paused"])
	assert.Equal(t, "paused", paused["status"])
	settings, err := env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	assert.True(t, settings.Paused)
	assert.Equal(t, "operator", settings.UpdatedBy)
	assert.Equal(t, 1, distillEventCount(t, env.store, "cve_auto_verify_paused"))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-auto-verify/resume", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resumed := decodeObject(t, data)
	assert.Equal(t, false, resumed["paused"])
	assert.Equal(t, "resumed", resumed["status"])
	settings, err = env.store.GetAutoVerifySettings(context.Background())
	require.NoError(t, err)
	assert.False(t, settings.Paused)
	assert.Equal(t, 1, distillEventCount(t, env.store, "cve_auto_verify_resumed"))

	// Strict JSON bodies on mutation routes.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/cve-auto-verify/research", `{"cve_id":"CVE-2026-1001","paused":true}`},
		{"/api/v1/cve-auto-verify/research", `{"cve_id":"CVE-2026-1001"} trailing`},
		{"/api/v1/cve-auto-verify/batch", `{"cve_ids":["CVE-2026-1001"],"paused":true}`},
	} {
		resp, data = distillSecurityRawRequest(t, http.MethodPost, env.ts.URL+tc.path, env.token, []byte(tc.body), nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.path+" "+tc.body+": "+string(data))
		assert.Equal(t, "bad_request", errorCode(t, data))
	}
	assert.Empty(t, env.enqueuer.researchCalls)
	assert.Empty(t, env.enqueuer.batchCalls)

	// Cookie auth works on protected routes.
	resp, data = distillSecurityRawRequest(t, http.MethodPost, env.ts.URL+"/api/v1/auth/login", "", []byte(`{"token":"`+env.token+`"}`), nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	cookies := resp.Cookies()
	require.NotEmpty(t, cookies)
	resp, data = distillSecurityRawRequest(t, http.MethodGet, env.ts.URL+"/api/v1/cve-auto-verify/status", "", nil, cookies[0])
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
}

func TestDistillDocsAPIExposeVerifiedByAndVerification(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedDistillProvider(t, env.store, "p-verify", "Verifier Primary", "active", []string{"model-v"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, func(s *domain.AutoVerifySettings) {
		s.VerifierProviderProfileID = "p-verify"
		s.VerifierModel = "model-v"
		s.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctProvider
	})
	seedDistillKBEntry(t, env.store, "CVE-2026-5001", domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-5002", domain.KBStatusReady, env.now)
	doc, ideas := seedDistillCorpus(t, env.store, "CVE-2026-5001", "p-research", env.now)
	require.Len(t, ideas, 1)
	ver := autoVerifyTestVerification("CVE-2026-5001", "ver_44444444-4444-4444-4444-444444444444", "cres_5001", domain.VerificationVerdictVerified, true, true, env.now)
	ver.DocID = doc.ID
	ver.DocContentHash = doc.ContentHash
	ver.EvidenceManifestHash = doc.SourceHash
	require.NoError(t, env.store.CreateVerification(context.Background(), ver))
	tsFmt := env.now.Format("2006-01-02T15:04:05.000000000Z")
	_, err := env.store.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE cve_id=?`, tsFmt, "CVE-2026-5001")
	require.NoError(t, err)
	_, err = env.store.DB().Exec(`UPDATE cve_attack_ideas SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE cve_id=?`, tsFmt, "CVE-2026-5001")
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	docs := decodeObject(t, data)
	summary := docs["data"].([]any)[0].(map[string]any)
	assert.Equal(t, "ai_verifier", summary["verified_by"])
	assert.NotNil(t, summary["verified_at"])
	summaryVer := summary["latest_verification"].(map[string]any)
	assert.Equal(t, ver.ID, summaryVer["id"])
	assert.Equal(t, "verified", summaryVer["verdict"])
	assert.Equal(t, true, summaryVer["gate_passed"])
	assert.Equal(t, true, summaryVer["promoted"])
	assert.Equal(t, "p-verify", summaryVer["verifier_provider_profile_id"])
	assert.Equal(t, "model-verify", summaryVer["verifier_model"])
	assert.Equal(t, domain.AutoVerifyVerifyPromptVersion, summaryVer["verifier_prompt_version"])
	assert.Equal(t, "cve_verify_v1", summaryVer["verifier_schema_version"])
	assert.Equal(t, strings.Repeat("d", 64), summaryVer["prompt_sha256"])
	assert.Equal(t, "distinct_provider", summaryVer["independence"])
	assert.Equal(t, doc.SourceHash, summaryVer["evidence_manifest_hash"])
	assert.Equal(t, []any{}, summaryVer["reason_codes"])
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-5001", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detail := decodeObject(t, data)
	docObj := detail["doc"].(map[string]any)
	assert.Equal(t, "verified", docObj["trust"])
	assert.Equal(t, "ai_verifier", docObj["verified_by"])
	assert.NotNil(t, docObj["verified_at"])
	displayVer := docObj["latest_verification"].(map[string]any)
	assert.Equal(t, ver.ID, displayVer["id"])
	assert.Equal(t, "ai_verifier", detail["verified_by"])
	assert.Equal(t, ver.ID, detail["latest_verification"].(map[string]any)["id"])
	ideaObj := detail["ideas"].([]any)[0].(map[string]any)
	assert.Equal(t, "ai_verifier", ideaObj["verified_by"])
	assert.NotNil(t, ideaObj["verified_at"])
	if iv, ok := ideaObj["latest_verification"].(map[string]any); ok {
		assert.Equal(t, ver.ID, iv["id"])
	}
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas?cve_id=CVE-2026-5001", env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	ideasResp := decodeObject(t, data)
	ideaItem := ideasResp["items"].([]any)[0].(map[string]any)
	assert.Equal(t, "ai_verifier", ideaItem["verified_by"])
	assert.NotNil(t, ideaItem["verified_at"])
	if iv, ok := ideaItem["latest_verification"].(map[string]any); ok {
		assert.Equal(t, ver.ID, iv["id"])
	}
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456")

	resp, data = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/cve-distill/ideas/"+ideas[0].ID, env.token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	ideaDetail := decodeObject(t, data)
	ideaNested := ideaDetail["idea"].(map[string]any)
	assert.Equal(t, "ai_verifier", ideaNested["verified_by"])
	assert.NotNil(t, ideaNested["verified_at"])
	assert.Equal(t, "ai_verifier", ideaDetail["provenance"].(map[string]any)["verified_by"])
	require.NotNil(t, ideaDetail["latest_verification"])
	assert.Equal(t, ver.ID, ideaDetail["latest_verification"].(map[string]any)["id"])
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456")

	// Rejected verification on a derived doc: manually promote with operator
	// provenance; the rejected verification history remains visible.
	_, _ = seedDistillCorpus(t, env.store, "CVE-2026-5002", "p-research", env.now)
	rejected := autoVerifyTestVerification("CVE-2026-5002", "ver_55555555-5555-5555-5555-555555555555", "cres_5002", domain.VerificationVerdictRejected, false, false, env.now)
	require.NoError(t, env.store.CreateVerification(context.Background(), rejected))
	resp, data = doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/cve-distill/docs/CVE-2026-5002/promote", env.token,
		map[string]any{"trust": "verified", "note": "verified by lab replay on the target"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	promoted := decodeObject(t, data)
	assert.Equal(t, "verified", promoted["trust"])
	assert.Equal(t, "operator", promoted["verified_by"])
	assert.NotNil(t, promoted["verified_at"])
	promotedDoc := promoted["doc"].(map[string]any)
	assert.Equal(t, "operator", promotedDoc["verified_by"])
	assert.NotNil(t, promotedDoc["verified_at"])
	rejectedSummary := promotedDoc["latest_verification"].(map[string]any)
	assert.Equal(t, rejected.ID, rejectedSummary["id"])
	assert.Equal(t, "rejected", rejectedSummary["verdict"])
	assert.Equal(t, false, rejectedSummary["gate_passed"])
	assert.Equal(t, false, rejectedSummary["promoted"])
	assertNoDistillSecrets(t, data, "RAW_MODEL_OUTPUT_SHOULD_NOT_APPEAR", "api-password-secret-123456")
	events, err := env.store.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "cve_distill_trust_promoted", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Contains(t, events[0].PayloadJSON, `"verified_by":"operator"`)
	assert.NotContains(t, events[0].PayloadJSON, "verified by lab replay on the target")
}

func TestAutoVerifyDeleteCVECleansNewRows(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, nil)
	seedDistillKBEntry(t, env.store, "CVE-2026-6001", domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-6002", domain.KBStatusReady, env.now)
	doc, _ := seedDistillCorpus(t, env.store, "CVE-2026-6001", "p-research", env.now)
	_, _ = seedDistillCorpus(t, env.store, "CVE-2026-6002", "p-research", env.now)
	run := autoVerifyTestRun("CVE-2026-6001", "cres_delete_1", "", domain.ResearchRunCompleted, env.now)
	run.Error = ""
	require.NoError(t, env.store.CreateResearchRun(context.Background(), run))
	otherRun := autoVerifyTestRun("CVE-2026-6002", "cres_delete_other", "", domain.ResearchRunQueued, env.now)
	otherRun.Error = ""
	require.NoError(t, env.store.CreateResearchRun(context.Background(), otherRun))
	ver := autoVerifyTestVerification("CVE-2026-6001", "ver_66666666-6666-6666-6666-666666666666", "cres_delete_1", domain.VerificationVerdictVerified, true, true, env.now)
	ver.Error = ""
	ver.VerdictJSON = "{}"
	require.NoError(t, env.store.CreateVerification(context.Background(), ver))
	state := domain.AutoVerifyState{
		CVEID: "CVE-2026-6001", Stage: domain.AutoVerifyStageVerifiedAI, WarningCodesJSON: "[]",
		LastResearchRunID: "cres_delete_1", LastVerificationID: ver.ID,
		CreatedAt: env.now.Add(-time.Hour), UpdatedAt: env.now,
	}
	require.NoError(t, env.store.UpsertAutoVerifyState(context.Background(), state))
	otherState := domain.AutoVerifyState{
		CVEID: "CVE-2026-6002", Stage: domain.AutoVerifyStageIdle, WarningCodesJSON: "[]",
		CreatedAt: env.now.Add(-time.Hour), UpdatedAt: env.now,
	}
	require.NoError(t, env.store.UpsertAutoVerifyState(context.Background(), otherState))
	evRec, _ := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, "CVE-2026-6001", "ev_delete_1", "nvd",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-6001", "RAW_EVIDENCE_DELETE_TEXT", "", false, false)

	resp, data := doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/CVE-2026-6001", env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err := env.store.GetKBCVE(context.Background(), "CVE-2026-6001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-6001")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetKnowledgeItem(context.Background(), doc.KnowledgeItemID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetResearchRun(context.Background(), "cres_delete_1")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetVerification(context.Background(), ver.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.store.GetAutoVerifyState(context.Background(), "CVE-2026-6001")
	require.ErrorIs(t, err, store.ErrNotFound)
	evidence, err := env.store.ListAutoEvidenceByCVE(context.Background(), "CVE-2026-6001")
	require.NoError(t, err)
	assert.Empty(t, evidence)
	_, err = env.store.GetArtifact(context.Background(), evRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(evRec.Path)
	assert.True(t, os.IsNotExist(statErr))

	// Unrelated CVE rows remain.
	_, err = env.store.GetResearchRun(context.Background(), "cres_delete_other")
	require.NoError(t, err)
	_, err = env.store.GetAutoVerifyState(context.Background(), "CVE-2026-6002")
	require.NoError(t, err)
	_, err = env.store.GetDistillDocByCVE(context.Background(), "CVE-2026-6002")
	require.NoError(t, err)

	// No dangling foreign keys remain after cascade.
	rows, err := env.store.DB().Query(`PRAGMA foreign_key_check`)
	require.NoError(t, err)
	defer rows.Close()
	assert.False(t, rows.Next(), "cascade deletion must not leave foreign key violations")

	events := eventsByKind(allEvents(t, env.store), kbAuditEntryDeleted)
	require.Len(t, events, 1)
	var audit map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.Equal(t, "CVE-2026-6001", audit["cve_id"])
	assert.EqualValues(t, 1, audit["evidence_artifact_count"])
	assert.EqualValues(t, 1, audit["evidence_metadata_removed"])
	assert.EqualValues(t, 1, audit["evidence_files_removed"])
	assert.EqualValues(t, 0, audit["evidence_cleanup_errors"])
	assert.NotContains(t, events[0].PayloadJSON, "RAW_EVIDENCE_DELETE_TEXT")
}

func TestAutoVerifyDeleteCVECleansEvidenceArtifacts(t *testing.T) {
	env := newAutoVerifyAPIEnv(t, time.Time{}, nil)
	seedDistillProvider(t, env.store, "p-research", "Research Primary", "active", []string{"model-a"}, env.now)
	seedAutoVerifySettingsAPI(t, env.store, env.now, nil)
	seedDistillKBEntry(t, env.store, "CVE-2026-7001", domain.KBStatusReady, env.now)
	seedDistillKBEntry(t, env.store, "CVE-2026-7002", domain.KBStatusReady, env.now)
	unsharedRec, _ := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, "CVE-2026-7001", "ev_unshared", "nvd",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-7001", "UNSHARED_EVIDENCE_TEXT", `[{"code":"truncated","source_key":"nvd","detail":"secret detail?"}]`, false, false)
	sharedRec, sharedEv := seedAutoVerifyEvidenceAPI(t, env.store, env.artifacts, env.now, "CVE-2026-7001", "ev_shared_a", "nvd",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-7001-shared", "SHARED_EVIDENCE_TEXT", "", false, false)
	require.FileExists(t, unsharedRec.Path)
	require.FileExists(t, sharedRec.Path)
	// CVE-2026-7002 reuses the same artifact metadata ID, making it shared.
	sharedEv.CVEID = "CVE-2026-7002"
	sharedEv.ID = "ev_shared_b"
	sharedEv.URL = "https://nvd.nist.gov/vuln/detail/CVE-2026-7002"
	sharedEv.URLHash = autoVerifyHashHex(sharedEv.URL)
	require.NoError(t, env.store.UpsertAutoEvidence(context.Background(), sharedEv))

	// Also share an artifact via another KB source row to prove KB retention.
	kbSharedRec, err := env.artifacts.Put(context.Background(), "", "cve_auto:CVE-2026-7001:kev:kb", domain.ArtifactUntrusted, "text/plain", []byte("KB_SHARED_TEXT"))
	require.NoError(t, err)
	seedAutoVerifyEvidenceAPIWithArtifact(t, env.store, env.now, "CVE-2026-7001", "ev_kb_shared", "kev",
		"https://www.cisa.gov/known-exploited-vulnerabilities-catalog", kbSharedRec)
	_, err = env.store.UpsertKBSource(context.Background(), domain.KBSource{
		CVEID: "CVE-2026-7002", Kind: "advisory", URL: "https://example.com/shared-kb",
		ArtifactID: kbSharedRec.ID, SHA256: kbSharedRec.SHA256, Trust: domain.ArtifactUntrusted, FetchedAt: env.now,
	})
	require.NoError(t, err)

	resp, data := doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/CVE-2026-7001", env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))

	// Unshared evidence artifact metadata and file are removed.
	_, err = env.store.GetArtifact(context.Background(), unsharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr := os.Stat(unsharedRec.Path)
	assert.True(t, os.IsNotExist(statErr), "unshared evidence artifact file must be removed")

	// Shared evidence artifact metadata/file (other evidence row) stays.
	_, err = env.store.GetArtifact(context.Background(), sharedRec.ID)
	require.NoError(t, err)
	require.FileExists(t, sharedRec.Path)
	remainingEv, err := env.store.ListAutoEvidenceByCVE(context.Background(), "CVE-2026-7002")
	require.NoError(t, err)
	require.Len(t, remainingEv, 1)

	// Shared KB artifact metadata/file stays while CVE-2026-7002 references it.
	_, err = env.store.GetArtifact(context.Background(), kbSharedRec.ID)
	require.NoError(t, err)
	require.FileExists(t, kbSharedRec.Path)

	events := eventsByKind(allEvents(t, env.store), kbAuditEntryDeleted)
	require.Len(t, events, 1)
	var audit map[string]any
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.Equal(t, "CVE-2026-7001", audit["cve_id"])
	assert.EqualValues(t, 3, audit["evidence_artifact_count"])
	assert.EqualValues(t, 1, audit["evidence_metadata_removed"])
	assert.EqualValues(t, 1, audit["evidence_files_removed"])
	assert.EqualValues(t, 2, audit["evidence_shared_retained"])
	assert.EqualValues(t, 0, audit["evidence_cleanup_errors"])
	assert.NotContains(t, events[0].PayloadJSON, "UNSHARED_EVIDENCE_TEXT")
	assert.NotContains(t, events[0].PayloadJSON, "SHARED_EVIDENCE_TEXT")
	assert.NotContains(t, events[0].PayloadJSON, "secret detail")

	// Deleting the second CVE releases the shared evidence artifact and the KB
	// artifact once no references remain.
	resp, data = doJSON(t, http.MethodDelete, env.ts.URL+"/api/v1/kb/CVE-2026-7002", env.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = env.store.GetArtifact(context.Background(), sharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr = os.Stat(sharedRec.Path)
	assert.True(t, os.IsNotExist(statErr))
	_, err = env.store.GetArtifact(context.Background(), kbSharedRec.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, statErr = os.Stat(kbSharedRec.Path)
	assert.True(t, os.IsNotExist(statErr))

	// Cleanup failure increments the audit error count without resurrecting the
	// deleted CVE; response remains successful.
	failEnv := newAutoVerifyAPIEnv(t, time.Time{}, func(deps *Deps) { deps.Artifacts = nil })
	seedDistillKBEntry(t, failEnv.store, "CVE-2026-7003", domain.KBStatusReady, failEnv.now)
	failRec, err := (&artifacts.Store{Records: failEnv.store, Dir: failEnv.dir}).Put(context.Background(), "", "cve_auto:test", domain.ArtifactUntrusted, "text/plain", []byte("FAIL_CLEANUP_TEXT"))
	require.NoError(t, err)
	seedAutoVerifyEvidenceAPIWithArtifact(t, failEnv.store, failEnv.now, "CVE-2026-7003", "ev_fail_cleanup", "nvd",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-7003", failRec)
	resp, data = doJSON(t, http.MethodDelete, failEnv.ts.URL+"/api/v1/kb/CVE-2026-7003", failEnv.token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	_, err = failEnv.store.GetKBCVE(context.Background(), "CVE-2026-7003")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = failEnv.store.GetArtifact(context.Background(), failRec.ID)
	require.NoError(t, err, "artifact metadata cannot be cleaned without an artifact store")
	events = eventsByKind(allEvents(t, failEnv.store), kbAuditEntryDeleted)
	require.Len(t, events, 1)
	require.NoError(t, json.Unmarshal([]byte(events[0].PayloadJSON), &audit))
	assert.EqualValues(t, 1, audit["evidence_cleanup_errors"])
	assert.NotContains(t, events[0].PayloadJSON, "FAIL_CLEANUP_TEXT")
}

func seedAutoVerifyEvidenceAPIWithArtifact(t *testing.T, st *store.Store, now time.Time, cveID, id, sourceKey, url string, rec *domain.Artifact) {
	t.Helper()
	ev := domain.AutoEvidence{
		ID:             id,
		CVEID:          cveID,
		SourceKey:      sourceKey,
		URL:            url,
		URLHash:        autoVerifyHashHex(url),
		Title:          "Evidence " + id,
		MediaType:      "text/plain",
		ArtifactID:     rec.ID,
		RawSHA256:      rec.SHA256,
		TextSHA256:     rec.SHA256,
		TextBytes:      int(rec.Size),
		HTTPStatus:     200,
		WarningsJSON:   `[]`,
		ProvenanceJSON: `{}`,
		FetchedAt:      now,
		ExpiresAt:      now.Add(24 * time.Hour),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	require.NoError(t, st.UpsertAutoEvidence(context.Background(), ev))
}
