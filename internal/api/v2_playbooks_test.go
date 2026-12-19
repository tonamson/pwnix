package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/secrets"
)

func listPlaybookRows(t *testing.T, env *v2TestEnv) []map[string]any {
	t.Helper()
	resp, data := env.do(http.MethodGet, "/api/v1/playbooks", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.NotEmpty(t, list.Data)
	return list.Data
}

func playbookIDByName(t *testing.T, rows []map[string]any, name string) string {
	t.Helper()
	for _, row := range rows {
		if row["name"] == name {
			return row["id"].(string)
		}
	}
	t.Fatalf("playbook %q not found", name)
	return ""
}

func apiErrorCode(t *testing.T, data []byte) string {
	t.Helper()
	body := decodeObject(t, data)
	switch v := body["error"].(type) {
	case string:
		return v
	case map[string]any:
		if code, ok := v["code"].(string); ok {
			return code
		}
	}
	t.Fatalf("response has no error code: %s", string(data))
	return ""
}

func TestV2PlaybooksAPIAuthValidationAndCatalog(t *testing.T) {
	env := newV2TestEnv(t)

	authCases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/playbooks"},
		{http.MethodGet, "/api/v1/playbooks/pb-1"},
		{http.MethodPut, "/api/v1/playbooks/pb-1/enabled"},
		{http.MethodPost, "/api/v1/engagements/eng-1/playbook-runs"},
		{http.MethodGet, "/api/v1/engagements/eng-1/attack-steps"},
		{http.MethodGet, "/api/v1/runs/run-1/playbook-runs"},
		{http.MethodGet, "/api/v1/runs/run-1/attack-steps"},
		{http.MethodGet, "/api/v1/runs/run-1/persistence"},
		{http.MethodGet, "/api/v1/runs/run-1/cleanup-actions"},
	}
	for _, tc := range authCases {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
	}

	rows := listPlaybookRows(t, env)
	require.Len(t, rows, 4)
	for _, row := range rows {
		for _, key := range []string{"id", "name", "version", "profile", "description", "enabled", "license", "license_note", "trust", "technique_count"} {
			require.Contains(t, row, key)
		}
		require.NotEmpty(t, row["technique_count"])
		require.Equal(t, "derived", row["trust"])
	}
	resp, data := env.do(http.MethodGet, "/api/v1/playbooks?profile=apt&enabled=true", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var filtered struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &filtered))
	require.Len(t, filtered.Data, 4)
	for _, row := range filtered.Data {
		require.Equal(t, "apt", row["profile"])
		require.Equal(t, true, row["enabled"])
	}
	resp, _ = env.do(http.MethodGet, "/api/v1/playbooks?profile=bogus", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/playbooks?enabled=maybe", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	id := playbookIDByName(t, rows, "ad-enumeration")
	resp, data = env.do(http.MethodGet, "/api/v1/playbooks/"+id, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	detail := decodeObject(t, data)
	require.Equal(t, "ad-enumeration", detail["name"])
	require.Equal(t, float64(0), detail["runs_count"])
	spec, ok := detail["spec"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "lab", spec["environment"])
	require.NotEmpty(t, spec["techniques"])
	resp, _ = env.do(http.MethodGet, "/api/v1/playbooks/missing-playbook", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Toggle enablement with strict JSON and an id/enabled-only audit event.
	resp, data = env.do(http.MethodPut, "/api/v1/playbooks/"+id+"/enabled", map[string]any{"enabled": false})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, false, decodeObject(t, data)["enabled"])
	resp, _ = env.do(http.MethodPut, "/api/v1/playbooks/"+id+"/enabled", map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPut, "/api/v1/playbooks/"+id+"/enabled", map[string]any{"enabled": "yes"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPut, "/api/v1/playbooks/"+id+"/enabled", map[string]any{"enabled": true, "extra": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPut, "/api/v1/playbooks/missing-playbook/enabled", map[string]any{"enabled": true})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	events := eventsOfKind(t, env.st, playbookAuditUpdated)
	require.NotEmpty(t, events)
	last := events[len(events)-1]
	require.Contains(t, last.PayloadJSON, `"enabled":false`)
	require.Contains(t, last.PayloadJSON, `"id":"`+id+`"`)
	require.NotContains(t, last.PayloadJSON, "extra")
}

func TestV2PlaybookRunsAPIAuthzAndAudit(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	rows := listPlaybookRows(t, env)
	playbookID := playbookIDByName(t, rows, "ad-enumeration")

	// Unknown engagement is 404 before the engine is called.
	resp, data := env.do(http.MethodPost, "/api/v1/engagements/missing-engagement/playbook-runs", map[string]any{
		"playbook": "ad-enumeration",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	base := "/api/v1/engagements/" + engID + "/playbook-runs"
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "unknown": true})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "params": map[string]any{"dc_ip": 5}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "params": map[string]any{"password": "x"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "params": map[string]any{"dc_ip": "AKIAABCDEFGHIJKLMNOP"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "params": map[string]any{"dc_ip": strings.Repeat("A", 257)}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "params": map[string]any{"dc_ip": "10.10.0.5;id"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration", "params": map[string]any{"dc_ip": strings.Repeat("a", 1<<20)}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Empty(t, env.fake.playbookCallsSnapshot(), "invalid requests must not reach the engine")

	resp, data = env.do(http.MethodPost, base, map[string]any{
		"playbook": "ad-enumeration", "version": "1",
		"params": map[string]string{"dc_ip": "10.10.0.5", "credential_ref": "cred-1"},
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	started := decodeObject(t, data)
	require.Equal(t, "fake-playbook-run", started["run_id"])
	require.Equal(t, "fake-playbook-run-row", started["playbook_run_id"])
	require.Equal(t, "pending", started["status"])
	calls := env.fake.playbookCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, engID, calls[0].EngagementID)
	require.Equal(t, "ad-enumeration", calls[0].Playbook)
	require.Equal(t, "1", calls[0].Version)
	require.Equal(t, domain.OriginAPI, calls[0].Origin)
	require.JSONEq(t, `{"dc_ip":"10.10.0.5","credential_ref":"cred-1"}`, calls[0].ParamsJSON)
	events := eventsOfKind(t, env.st, playbookAuditRunStarted)
	require.NotEmpty(t, events)
	require.Contains(t, events[len(events)-1].PayloadJSON, `"playbook":"ad-enumeration"`)
	require.Contains(t, events[len(events)-1].PayloadJSON, `"playbook_run_id":"fake-playbook-run-row"`)
	require.NotContains(t, events[len(events)-1].PayloadJSON, "Password")

	// Engine/service conflicts map to structured 409s.
	conflictCases := []struct {
		name string
		err  error
		code string
	}{
		{"disabled", playbooks.ErrPlaybookDisabled, "playbook_disabled"},
		{"inactive", engine.ErrEngagementNotAuthorized, "engagement_not_authorized"},
		{"environment", engine.ErrPlaybookEnvironmentMismatch, "playbook_environment_mismatch"},
	}
	for _, tc := range conflictCases {
		env.fake.playbookRunErr = tc.err
		resp, data = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration"})
		require.Equal(t, http.StatusConflict, resp.StatusCode, tc.name+": "+string(data))
		require.Equal(t, tc.code, apiErrorCode(t, data))
	}
	env.fake.playbookRunErr = &policy.CapExceededError{Metric: domain.CapMetricActions, Limit: 0, Value: 0}
	resp, data = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	capBody := decodeObject(t, data)
	require.Equal(t, "cap_reached", capBody["error"])
	require.Equal(t, engID, capBody["engagement_id"])
	env.fake.playbookRunErr = playbooks.ErrInvalidRunParams
	resp, data = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "invalid_playbook_params", apiErrorCode(t, data))
	env.fake.playbookRunErr = errors.New("queue unavailable")
	resp, data = env.do(http.MethodPost, base, map[string]any{"playbook": "ad-enumeration"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", apiErrorCode(t, data))
	env.fake.playbookRunErr = playbooks.ErrPlaybookNotFound
	resp, _ = env.do(http.MethodPost, base, map[string]any{"playbook": "missing-playbook"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	env.fake.playbookRunErr = nil

	// Run-scoped playbook runs list exposes IDs/params/status only.
	run := domain.Run{
		ID: uuid.NewString(), EngagementID: engID, Goal: "playbook list",
		Origin: domain.OriginAPI, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, run))
	require.NoError(t, env.st.CreatePlaybookRun(env.ctx, domain.PlaybookRun{
		ID: uuid.NewString(), PlaybookID: playbookID, RunID: run.ID, EngagementID: engID,
		Status: domain.PlaybookRunRunning, ParamsJSON: `{"credential_ref":"cred-1"}`,
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}))
	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/playbook-runs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var runs struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &runs))
	require.Len(t, runs.Data, 1)
	require.Equal(t, "ad-enumeration", runs.Data[0]["playbook_name"])
	require.Equal(t, "running", runs.Data[0]["status"])
	require.Equal(t, "cred-1", runs.Data[0]["params"].(map[string]any)["credential_ref"])
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/missing-run/playbook-runs", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestV2AttackTimelineAPIFiltersAndRedaction(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	run := domain.Run{
		ID: uuid.NewString(), EngagementID: engID, Goal: "attack timeline",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *env.now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, run))
	const leaked = "AKIAABCDEFGHIJKLMNOP"
	require.NoError(t, env.st.CreateAttackStep(env.ctx, domain.AttackStep{
		ID: uuid.NewString(), EngagementID: engID, RunID: run.ID,
		Tactic: "discovery", TechniqueID: "T1046", TechniqueName: "Network Service Discovery",
		Target: "dc01 " + leaked, Outcome: "success", Timestamp: *env.now,
		EvidenceRefJSON: `["artifact-1","` + leaked + `"]`,
	}))
	require.NoError(t, env.st.CreateAttackStep(env.ctx, domain.AttackStep{
		ID: uuid.NewString(), EngagementID: engID, RunID: run.ID,
		Tactic: "persistence", TechniqueID: "T1053.005", TechniqueName: "Scheduled Task",
		Target: "dc01", Outcome: "unknown", Timestamp: env.now.Add(time.Minute),
		EvidenceRefJSON: `[]`,
	}))

	playbookRowID := playbookIDByName(t, listPlaybookRows(t, env), "ad-enumeration")
	playbookRunID := uuid.NewString()
	require.NoError(t, env.st.CreatePlaybookRun(env.ctx, domain.PlaybookRun{
		ID: playbookRunID, PlaybookID: playbookRowID, RunID: run.ID, EngagementID: engID,
		Status: domain.PlaybookRunRunning, ParamsJSON: `{}`, CreatedAt: *env.now, UpdatedAt: *env.now,
	}))

	resp, data := env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/attack-steps", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), leaked)
	var steps struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &steps))
	require.Len(t, steps.Data, 2)
	require.Equal(t, "T1046", steps.Data[0]["technique_id"])
	require.Equal(t, playbookRunID, steps.Data[0]["playbook_run_id"])
	require.Equal(t, playbookRunID, steps.Data[1]["playbook_run_id"])
	refs := steps.Data[0]["evidence_refs"].([]any)
	require.Equal(t, "artifact-1", refs[0])
	require.NotEqual(t, leaked, refs[1])
	_, hasRaw := steps.Data[0]["evidence_ref_json"]
	require.False(t, hasRaw, "raw evidence JSON must not be exposed")

	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/attack-steps?technique=T1053.005", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &steps))
	require.Len(t, steps.Data, 1)
	require.Equal(t, "T1053.005", steps.Data[0]["technique_id"])
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/attack-steps?technique=drop%20table", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/attack-steps?limit=201", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/attack-steps?limit=1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &steps))
	require.Len(t, steps.Data, 1)
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/missing-run/attack-steps", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/attack-steps?limit=1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &steps))
	require.Len(t, steps.Data, 1)
	require.Equal(t, playbookRunID, steps.Data[0]["playbook_run_id"])
	require.NotContains(t, string(data), leaked)
	resp, _ = env.do(http.MethodGet, "/api/v1/engagements/missing-engagement/attack-steps", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Persistence and cleanup attestation are read-only and redacted.
	require.NoError(t, env.st.CreatePersistenceItem(env.ctx, domain.PersistenceItem{
		ID: uuid.NewString(), EngagementID: engID, RunID: run.ID, TechniqueID: "T1053.005",
		Target: "dc01", Description: "scheduled task " + leaked, RollbackStatus: domain.RollbackStatusPending,
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}))
	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/persistence", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), leaked)
	var persisted struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &persisted))
	require.Len(t, persisted.Data, 1)
	require.Equal(t, "pending", persisted.Data[0]["rollback_status"])
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/missing-run/persistence", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	require.NoError(t, env.st.CreateCleanupAction(env.ctx, domain.CleanupAction{
		ID: uuid.NewString(), EngagementID: engID, RunID: run.ID,
		Kind: domain.CleanupKindPersistence, TargetRef: "dc01", CommandJSON: `{"target":"dc01"}`,
		Status: domain.CleanupStatusPending, AttestationJSON: `{"note":"` + leaked + `","status":"done"}`,
		CreatedAt: *env.now, UpdatedAt: *env.now,
	}))
	resp, data = env.do(http.MethodGet, "/api/v1/runs/"+run.ID+"/cleanup-actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), leaked)
	var cleanups struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &cleanups))
	require.Len(t, cleanups.Data, 1)
	require.Equal(t, "pending", cleanups.Data[0]["status"])
	require.Equal(t, "dc01", cleanups.Data[0]["command"].(map[string]any)["target"])
	require.Equal(t, "done", cleanups.Data[0]["attestation"].(map[string]any)["status"])
	resp, _ = env.do(http.MethodGet, "/api/v1/runs/missing-run/cleanup-actions", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestV2PlaybooksAPIMissingServiceFailsClosed(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	sealer, err := secrets.New([]byte(strings.Repeat("p", 32)))
	require.NoError(t, err)
	fake := &fakeRunController{}
	minimal := New(Deps{
		Store: env.st, Sealer: sealer, Auth: NewAuth(env.token), Engine: fake, Now: env.nowFn,
	})
	ts := httptest.NewServer(minimal.Handler())
	t.Cleanup(ts.Close)
	do := func(method, path string, body any) int {
		resp, _ := doJSON(t, method, ts.URL+path, env.token, body)
		return resp.StatusCode
	}
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodGet, "/api/v1/playbooks", nil))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodGet, "/api/v1/playbooks/pb-1", nil))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodPut, "/api/v1/playbooks/pb-1/enabled", map[string]any{"enabled": true}))
	require.Equal(t, http.StatusServiceUnavailable, do(http.MethodPost, "/api/v1/engagements/"+engID+"/playbook-runs", map[string]any{
		"playbook": "ad-enumeration",
	}))

	broken := New(Deps{
		Store: env.st, Sealer: sealer, Auth: NewAuth(env.token), Engine: fake, Now: env.nowFn,
		Playbooks: playbooks.NewService(nil, nil),
	})
	brokenTS := httptest.NewServer(broken.Handler())
	t.Cleanup(brokenTS.Close)
	resp, data := doJSON(t, http.MethodGet, brokenTS.URL+"/api/v1/playbooks", env.token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", apiErrorCode(t, data))
}
