package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type v3APIEnv struct {
	t         *testing.T
	ctx       context.Context
	ts        *httptest.Server
	st        *store.Store
	token     string
	dir       string
	dbPath    string
	art       *artifacts.Store
	fake      *fakeRunController
	now       time.Time
	nowFn     func() time.Time
	vault     *vault.Service
	sealer    *secrets.Sealer
	approvals *approval.Service
	caps      *policy.CapTracker
	broker    *cloudbroker.Broker
	services  *services.Manager
}

func newV3APIEnv(t *testing.T) *v3APIEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x33}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	env := &v3APIEnv{
		t: t, ctx: ctx, st: st, token: token, dir: dir, dbPath: dbPath,
		fake: &fakeRunController{jobID: "job-v3-test"}, now: fixed,
		sealer: sealer,
	}
	env.nowFn = func() time.Time { return env.now }
	redactor := vault.NewRedactor()
	env.vault = &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: env.nowFn}
	env.approvals = &approval.Service{Store: st, Now: env.nowFn}
	env.caps = &policy.CapTracker{Store: st, Now: env.nowFn}
	env.art = &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: env.nowFn}
	env.broker = cloudbroker.NewVaultBroker(st, env.vault, redactor)
	env.broker.Now = env.nowFn
	_, err = env.broker.MigrateLegacyCloudCredentials(ctx)
	require.NoError(t, err)
	env.services = &services.Manager{
		Store: st, Vault: env.vault, Redactor: redactor, Caps: env.caps,
		Approvals: services.NewSharedApprovals(env.approvals, env.nowFn),
		Registry:  services.BuiltinRegistry(), Now: env.nowFn,
	}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: env.art,
		Engine: env.fake, Now: env.nowFn, Vault: env.vault,
		Approvals: env.approvals, Caps: env.caps, CloudBroker: env.broker,
		Services: env.services,
	})
	env.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(env.ts.Close)
	return env
}

func (e *v3APIEnv) do(method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	return doJSON(e.t, method, e.ts.URL+path, e.token, body)
}

func (e *v3APIEnv) seedEngagement(id string, env domain.Environment) (engageID, segID string) {
	e.t.Helper()
	engageID = "eng-" + id
	segID = "seg-" + id
	eng := domain.Engagement{
		ID: engageID, Name: engageID, Client: "Lab", ContractRef: "C-1", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileAPTInternal,
		Environment: env, ValidFrom: e.now.Add(-time.Hour), ValidTo: e.now.Add(24 * time.Hour),
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(e.t, e.st.CreateEngagement(e.ctx, eng))
	require.NoError(e.t, e.st.UpsertEngagementPolicy(e.ctx, domain.EngagementPolicy{
		EngagementID: engageID, ApprovalMode: domain.ApprovalModeRiskBased,
		LabProfiles: []string{"lab-isolated", "lab-windows", "lab-cloud"}, Phase3Enabled: true,
		CloudEnabled: true, AllowedCapabilitiesJSON: `["NET_RAW","NET_ADMIN"]`, UpdatedAt: e.now,
	}))
	cidr := "10.10.0.0/24"
	if env != domain.EnvironmentLab {
		cidr = "10.20.0.0/24"
	}
	require.NoError(e.t, e.st.CreateSegment(e.ctx, domain.Segment{
		ID: segID, EngagementID: engageID, Name: "rt-lab-" + id, Zone: domain.ZoneInternal,
		CIDR: cidr, Profile: domain.SegmentProfileL3, AttributesJSON: "{}",
		CreatedAt: e.now, UpdatedAt: e.now,
	}))
	return engageID, segID
}

func (e *v3APIEnv) createServiceSessionViaAPI(engagementID, segID, profile string) map[string]any {
	e.t.Helper()
	resp, data := e.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": engagementID, "service_profile": profile, "segment_id": segID,
	})
	require.Equal(e.t, http.StatusConflict, resp.StatusCode, string(data))
	step := decodeObject(e.t, data)
	require.Equal(e.t, "step_up_required", step["error"])
	approvalID := step["approval_id"].(string)
	approvalHash := step["approval_hash"].(string)
	resp, data = e.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(e.t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = e.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": engagementID, "service_profile": profile, "segment_id": segID,
		"approval_id": approvalID, "approval_hash": approvalHash,
	})
	require.Equal(e.t, http.StatusAccepted, resp.StatusCode, string(data))
	return decodeObject(e.t, data)
}

func (e *v3APIEnv) markSessionRunning(sessionID string) {
	e.t.Helper()
	sess, err := e.st.GetSession(e.ctx, sessionID)
	require.NoError(e.t, err)
	meta := map[string]any{}
	require.NoError(e.t, json.Unmarshal([]byte(sess.MetadataJSON), &meta))
	meta["health"] = map[string]any{"status": "healthy", "checked_at": e.now.Format(time.RFC3339Nano)}
	metaJSON, err := json.Marshal(meta)
	require.NoError(e.t, err)
	sess.MetadataJSON = string(metaJSON)
	sess.Status = domain.SessionStatusRunning
	sess.ContainerID = "cid-" + sessionID
	sess.ExpiresAt = e.now.Add(45 * time.Minute)
	sess.UpdatedAt = e.now
	require.NoError(e.t, e.st.UpdateSession(e.ctx, *sess))
}

func TestV3ServicesProfilesListContractAndAuth(t *testing.T) {
	env := newV3APIEnv(t)
	resp, data := doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/service-profiles", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodGet, "/api/v1/service-profiles", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &body))
	require.Len(t, body.Data, 7)
	byName := map[string]map[string]any{}
	requiredKeys := []string{
		"name", "kind", "image_ref", "lab_only", "requires_lab_default",
		"requires_capabilities", "step_up_class", "allowed_actions", "ttl_minutes", "license_note",
	}
	for _, item := range body.Data {
		name, _ := item["name"].(string)
		byName[name] = item
		for _, key := range requiredKeys {
			require.Contains(t, item, key, "%s profile missing %s", name, key)
		}
	}
	require.Contains(t, byName, "sliver")
	require.Contains(t, byName, "responder")
	require.Contains(t, byName, "ligolo-ng")
	require.Equal(t, "c2", byName["sliver"]["kind"])
	require.Equal(t, true, byName["sliver"]["requires_lab_default"])
	require.Equal(t, false, byName["sliver"]["lab_only"])
	require.Equal(t, "pwnix-lab-sliver:local", byName["sliver"]["image_ref"])
	require.Equal(t, "c2_listener", byName["sliver"]["step_up_class"])
	require.Equal(t, true, byName["responder"]["lab_only"])
	require.ElementsMatch(t, []any{"NET_RAW", "NET_ADMIN"}, byName["responder"]["requires_capabilities"])
	require.ElementsMatch(t, []any{"NET_ADMIN"}, byName["ligolo-ng"]["requires_capabilities"])
	for _, forbidden := range []string{"secret", "token", "password"} {
		if forbidden == "token" {
			// "token" may appear in license notes? No: verify no credential material keys.
			require.NotContains(t, byName["sliver"], "env")
			continue
		}
		require.NotContains(t, strings.ToLower(byName["sliver"]["license_note"].(string)), forbidden)
	}
}

func TestV3ServicesSessionCreateStepUpGuardsCapsAndReplay(t *testing.T) {
	env := newV3APIEnv(t)
	labID, labSeg := env.seedEngagement("lab", domain.EnvironmentLab)
	prodID, prodSeg := env.seedEngagement("prod", domain.EnvironmentProduction)

	// Validation negatives.
	invalidBodies := []map[string]any{
		{"engagement_id": labID, "service_profile": "bogus", "segment_id": labSeg},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg, "kind": "shell"},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg, "image_ref": "evil:latest"},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg, "metadata": map[string]any{"x": 1}},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg, "provider": "dind"},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg, "unknown": true},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": "seg-prod"},
		{"engagement_id": labID, "service_profile": "sliver"},
		{"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg, "approval_id": "only"},
	}
	for _, body := range invalidBodies {
		resp, data := env.do(http.MethodPost, "/api/v1/sessions", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v: %s", body, string(data))
	}
	resp, data := env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": "missing", "service_profile": "sliver", "segment_id": labSeg,
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": prodID, "service_profile": "responder", "segment_id": prodSeg,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "lab_only_denied", decodeObject(t, data)["error"])
	require.Equal(t, true, decodeObject(t, data)["lab_only"])
	sessions, err := env.st.ListSessionsByEngagement(env.ctx, prodID)
	require.NoError(t, err)
	require.Empty(t, sessions)

	resp, data = env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": prodID, "service_profile": "sliver", "segment_id": prodSeg,
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "lab_default_denied", decodeObject(t, data)["error"])
	require.Equal(t, true, decodeObject(t, data)["requires_lab_default"])
	sessions, err = env.st.ListSessionsByEngagement(env.ctx, prodID)
	require.NoError(t, err)
	require.Empty(t, sessions)

	// Step-up required: no session row or cleanup action exists.
	createBody := map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
		"kind": "c2", "image_ref": "pwnix-lab-sliver:local",
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", createBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step := decodeObject(t, data)
	require.Equal(t, "step_up_required", step["error"])
	approvalID := step["approval_id"].(string)
	approvalHash := step["approval_hash"].(string)
	require.NotEmpty(t, approvalID)
	require.Len(t, approvalHash, 64)
	require.Contains(t, step["required_classes"], "c2_listener")
	require.NotEmpty(t, step["reason"])
	sessions, err = env.st.ListSessionsByEngagement(env.ctx, labID)
	require.NoError(t, err)
	require.Empty(t, sessions)
	cleanups, err := env.st.ListCleanupActionsByEngagement(env.ctx, labID)
	require.NoError(t, err)
	require.Empty(t, cleanups)
	require.Empty(t, env.fake.sessionCallsSnapshot())

	// Tampered hash rejected without consuming.
	tampered := map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
		"approval_id": approvalID, "approval_hash": strings.Repeat("0", 64),
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", tampered)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	pending, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, pending.Status)
	require.Equal(t, domain.ApprovalKindServiceAction, pending.ApprovalKind)

	// Approve, retry -> 202 session + job, approval consumed once.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "approved"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approved := map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
		"approval_id": approvalID, "approval_hash": approvalHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", approved)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	sessionObj := created["session"].(map[string]any)
	sessionID := sessionObj["id"].(string)
	require.Equal(t, "creating", sessionObj["status"])
	require.Equal(t, "c2", sessionObj["kind"])
	require.Equal(t, "job-v3-test", created["job_id"])
	require.Contains(t, sessionObj["metadata_json"].(string), `"service_profile":"sliver"`)
	require.Contains(t, sessionObj["metadata_json"].(string), `"service_managed":true`)
	consumed, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "service_create:"+sessionID, consumed.ConsumedRef)
	calls := env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, "start", calls[0].Op.Op)
	require.Equal(t, sessionID, calls[0].Op.SessionID)
	require.True(t, calls[0].Op.CapsReserved)
	cleanups, err = env.st.ListCleanupActionsByEngagement(env.ctx, labID)
	require.NoError(t, err)
	require.Len(t, cleanups, 1)
	require.Equal(t, domain.CleanupKindSession, cleanups[0].Kind)
	require.Equal(t, "session:"+sessionID, cleanups[0].TargetRef)
	count, err := env.st.GetCapCounter(env.ctx, labID, "", domain.CapMetricSessions)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	// Replay rejected.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", approved)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_consumed", errorCode(t, data))
	sessions, err = env.st.ListSessionsByEngagement(env.ctx, labID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)

	// Concurrent double-consume: exactly one request creates a session.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", createBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step2 := decodeObject(t, data)
	approval2 := step2["approval_id"].(string)
	hash2 := step2["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approval2+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	raceBody := map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
		"approval_id": approval2, "approval_hash": hash2,
	}
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, _ := env.do(http.MethodPost, "/api/v1/sessions", raceBody)
			statuses[i] = r.StatusCode
		}(i)
	}
	wg.Wait()
	success, conflict := 0, 0
	for _, st := range statuses {
		switch st {
		case http.StatusAccepted:
			success++
		case http.StatusConflict:
			conflict++
		}
	}
	require.Equal(t, 1, success, "statuses=%v", statuses)
	require.Equal(t, 1, conflict, "statuses=%v", statuses)
	sessions, err = env.st.ListSessionsByEngagement(env.ctx, labID)
	require.NoError(t, err)
	require.Len(t, sessions, 2)

	// Expired approval rejected.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", createBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step3 := decodeObject(t, data)
	approval3 := step3["approval_id"].(string)
	hash3 := step3["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approval3+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	env.now = env.now.Add(16 * time.Minute)
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
		"approval_id": approval3, "approval_hash": hash3,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Contains(t, strings.ToLower(string(data)), "expired")
	env.now = env.now.Add(-16 * time.Minute)

	// Cap exceeded -> 409 cap_reached + event, no extra session, approval unconsumed.
	resp, data = env.do(http.MethodPut, "/api/v1/engagements/"+labID+"/policy/campaign", map[string]any{
		"caps": map[string]any{"max_sessions": 2},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", createBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step4 := decodeObject(t, data)
	approval4 := step4["approval_id"].(string)
	hash4 := step4["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approval4+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
		"approval_id": approval4, "approval_hash": hash4,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	capBody := decodeObject(t, data)
	require.Equal(t, "cap_reached", capBody["error"])
	require.Equal(t, "sessions", capBody["metric"])
	evs := eventsOfKind(t, env.st, "cap_reached")
	sawSessions := false
	for _, ev := range evs {
		if strings.Contains(ev.PayloadJSON, `"metric":"sessions"`) {
			sawSessions = true
		}
	}
	require.True(t, sawSessions)
	stillPending, err := env.st.GetApproval(env.ctx, approval4)
	require.NoError(t, err)
	require.True(t, stillPending.ConsumedAt.IsZero(), "cap failure must happen before approval consumption")
	sessions, err = env.st.ListSessionsByEngagement(env.ctx, labID)
	require.NoError(t, err)
	require.Len(t, sessions, 2)

	// Missing service manager 503.
	minimal := New(Deps{Store: env.st, Sealer: env.sealer, Auth: NewAuth(env.token), Now: env.nowFn})
	minTS := httptest.NewServer(minimal.Handler())
	t.Cleanup(minTS.Close)
	resp, data = doJSON(t, http.MethodPost, minTS.URL+"/api/v1/sessions", env.token, map[string]any{
		"engagement_id": labID, "service_profile": "sliver", "segment_id": labSeg,
	})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
}

func TestV3ServiceSessionActionsApprovalsOpsAndRedaction(t *testing.T) {
	env := newV3APIEnv(t)
	labID, labSeg := env.seedEngagement("lab", domain.EnvironmentLab)
	created := env.createServiceSessionViaAPI(labID, labSeg, "sliver")
	sess := created["session"].(map[string]any)
	sessionID := sess["id"].(string)
	env.markSessionRunning(sessionID)
	baseJobs := len(env.fake.sessionCallsSnapshot())

	// Cross/unknown session and malformed bodies.
	resp, data := env.do(http.MethodPost, "/api/v1/sessions/missing/actions", map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{"op": "bogus"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action", "action": "exec", "input": map[string]any{"cmd": []string{"id"}}, "unknown": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{"extra": true},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action", "action": "not_an_action", "input": map[string]any{},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "exec", "action": "exec", "command": "id",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action", "action": "list_sessions", "input": []string{"x"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Step-up required for service_action list_sessions with no action row.
	actionReq := map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", actionReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step := decodeObject(t, data)
	require.Equal(t, "step_up_required", step["error"])
	approvalID := step["approval_id"].(string)
	approvalHash := step["approval_hash"].(string)
	require.Contains(t, step["required_classes"], "c2_listener")
	actions, err := env.st.ListSessionActionsBySession(env.ctx, sessionID)
	require.NoError(t, err)
	require.Empty(t, actions)
	require.Len(t, env.fake.sessionCallsSnapshot(), baseJobs)

	// Tampered hash rejected without consuming or creating row.
	tamperedReq := map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
		"approval_id": approvalID, "approval_hash": strings.Repeat("f", 64),
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", tamperedReq)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	appr, err := env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.True(t, appr.ConsumedAt.IsZero())

	// Approve -> retry consumes once and enqueues session_op.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approvedReq := map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
		"approval_id": approvalID, "approval_hash": approvalHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", approvedReq)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	actionResp := decodeObject(t, data)
	actionID := actionResp["action_id"].(string)
	require.NotEmpty(t, actionID)
	require.Equal(t, "job-v3-test", actionResp["job_id"])
	appr, err = env.st.GetApproval(env.ctx, approvalID)
	require.NoError(t, err)
	require.Equal(t, "session_action:"+actionID, appr.ConsumedRef)
	actions, err = env.st.ListSessionActionsBySession(env.ctx, sessionID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, actionID, actions[0].ID)
	require.Equal(t, "list_sessions", actions[0].Action)
	require.Equal(t, domain.SessionActionPending, actions[0].Status)
	require.Equal(t, approvalID, actions[0].ApprovalID)
	calls := env.fake.sessionCallsSnapshot()
	require.Len(t, calls, baseJobs+1)
	require.Equal(t, "service_action", calls[len(calls)-1].Op.Op)
	require.Equal(t, "list_sessions", calls[len(calls)-1].Op.Action)
	require.Equal(t, actionID, calls[len(calls)-1].Op.ActionID)
	require.Equal(t, "", calls[len(calls)-1].Op.InputJSON, "queue payload must not duplicate session input")

	// Replay rejected.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", approvedReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_consumed", errorCode(t, data))
	actions, err = env.st.ListSessionActionsBySession(env.ctx, sessionID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Len(t, env.fake.sessionCallsSnapshot(), baseJobs+1)

	// Double-consume race over HTTP: exactly one accepted.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", actionReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step2 := decodeObject(t, data)
	approval2 := step2["approval_id"].(string)
	hash2 := step2["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approval2+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	raceReq := map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
		"approval_id": approval2, "approval_hash": hash2,
	}
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, _ := env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", raceReq)
			statuses[i] = r.StatusCode
		}(i)
	}
	wg.Wait()
	ok, conflict := 0, 0
	for _, status := range statuses {
		if status == http.StatusAccepted {
			ok++
		} else if status == http.StatusConflict {
			conflict++
		}
	}
	require.Equal(t, 1, ok, "statuses=%v", statuses)
	require.Equal(t, 1, conflict, "statuses=%v", statuses)

	// Expired approval rejected with no action row.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", actionReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	step3 := decodeObject(t, data)
	approval3 := step3["approval_id"].(string)
	hash3 := step3["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approval3+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	env.now = env.now.Add(16 * time.Minute)
	beforeActions, err := env.st.ListSessionActionsBySession(env.ctx, sessionID)
	require.NoError(t, err)
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
		"approval_id": approval3, "approval_hash": hash3,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	afterActions, err := env.st.ListSessionActionsBySession(env.ctx, sessionID)
	require.NoError(t, err)
	require.Len(t, afterActions, len(beforeActions))
	env.now = env.now.Add(-16 * time.Minute)

	// Listener op validation and approval (strict per-profile schema).
	listenerReq := map[string]any{
		"op": "listener",
		"input": map[string]any{
			"op": "start", "protocol": "https", "port": 8443, "segment_id": labSeg,
		},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", listenerReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	listenerStep := decodeObject(t, data)
	require.Equal(t, "step_up_required", listenerStep["error"])
	require.NotEmpty(t, listenerStep["approval_id"])

	// credential_ref / file_upload redaction: approval and stored action never
	// contain the secret content; input schema validates credential_ref.
	secretValue := "SuperSecretServiceActionValue123!"
	env.vault.Redactor.AddSecretBytes([]byte(secretValue))
	cred, err := env.vault.AddCredential(env.ctx, vault.AddCredentialInput{
		EngagementID: labID, Kind: domain.CredentialPassword, Principal: "svc",
		Secret: []byte(secretValue), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	uploadReq := map[string]any{
		"op": "file_upload", "credential_ref": cred.ID,
		"input": map[string]any{
			"path": "notes/out.txt", "content": "value " + secretValue + " end",
			"credential_ref": cred.ID,
		},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", uploadReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretValue)
	uploadStep := decodeObject(t, data)
	require.Equal(t, "step_up_required", uploadStep["error"])
	rawApproval, err := env.st.GetApproval(env.ctx, uploadStep["approval_id"].(string))
	require.NoError(t, err)
	require.NotContains(t, rawApproval.ProposedActionJSON, secretValue)
	require.NotContains(t, string(data), secretValue)

	// credential_ref not declared for action rejected 400 before approval.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", map[string]any{
		"op": "service_action", "action": "list_sessions", "input": map[string]any{},
		"credential_ref": cred.ID,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretValue)

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+uploadStep["approval_id"].(string)+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	uploadApproved := map[string]any{
		"op": "file_upload", "credential_ref": cred.ID,
		"input": map[string]any{
			"path": "notes/out.txt", "content": "value " + secretValue + " end",
			"credential_ref": cred.ID,
		},
		"approval_id": uploadStep["approval_id"], "approval_hash": uploadStep["approval_hash"],
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/actions", uploadApproved)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretValue)

	// List actions/logs redacted, no secrets.
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/"+sessionID+"/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretValue)
	var actionList struct {
		Data []domain.SessionAction `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &actionList))
	require.GreaterOrEqual(t, len(actionList.Data), 3)
	for _, act := range actionList.Data {
		require.NotContains(t, act.InputJSON, secretValue)
		require.NotContains(t, act.Error, secretValue)
	}
	logsSecret := "log token=DebugLogSecretValue987!"
	art, err := env.art.Put(env.ctx, "", "session_logs_test", domain.ArtifactUntrusted, "text/plain", []byte(logsSecret))
	require.NoError(t, err)
	sessRow, err := env.st.GetSession(env.ctx, sessionID)
	require.NoError(t, err)
	sessRow.LogsArtifactID = art.ID
	require.NoError(t, env.st.UpdateSession(env.ctx, *sessRow))
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/"+sessionID+"/logs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "DebugLogSecretValue987!")
	require.Contains(t, string(data), "[REDACTED]")

	// Direct rotate step-up flow via shared approvals. Lab defaults auto-allow
	// medium-risk rotate, so use strict approval mode for this section only.
	pol, err := env.st.GetEngagementPolicy(env.ctx, labID)
	require.NoError(t, err)
	origMode := pol.ApprovalMode
	pol.ApprovalMode = domain.ApprovalModeStrict
	pol.UpdatedAt = env.now
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, *pol))
	rotateReq := map[string]any{}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/rotate", rotateReq)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	rotateStep := decodeObject(t, data)
	require.Equal(t, "step_up_required", rotateStep["error"])
	rotID := rotateStep["approval_id"].(string)
	rotHash := rotateStep["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+rotID+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/rotate", map[string]any{
		"approval_id": rotID, "approval_hash": strings.Repeat("1", 64),
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/rotate", map[string]any{
		"approval_id": rotID, "approval_hash": rotHash,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rotBody := decodeObject(t, data)
	require.Equal(t, true, rotBody["rotated"])
	require.NotContains(t, string(data), secretValue)
	require.NotContains(t, string(data), `"token"`)
	rotConsumed, err := env.st.GetApproval(env.ctx, rotID)
	require.NoError(t, err)
	require.Equal(t, "service_rotate:"+sessionID, rotConsumed.ConsumedRef)
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/rotate", map[string]any{
		"approval_id": rotID, "approval_hash": rotHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "approval_consumed", errorCode(t, data))

	pol.ApprovalMode = origMode
	pol.UpdatedAt = env.now
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, *pol))

	// Stop enqueues an op and is idempotent once cleaned.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	stopCalls := env.fake.sessionCallsSnapshot()
	require.Equal(t, "stop", stopCalls[len(stopCalls)-1].Op.Op)
	require.NoError(t, env.st.UpdateSessionStatus(env.ctx, sessionID, domain.SessionStatusCleaned, "", ""))
	before := len(env.fake.sessionCallsSnapshot())
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, decodeObject(t, data)["idempotent"])
	require.Len(t, env.fake.sessionCallsSnapshot(), before)

	// No plaintext secret persisted in the database bytes.
	assertDBBytesExclude(t, env.dir, secretValue)
	requireNoPlaintextInDB(t, env.dbPath, secretValue)
}

func TestV3CloudResourcesCredentialsAndCleanupAPI(t *testing.T) {
	env := newV3APIEnv(t)
	engID, _ := env.seedEngagement("lab", domain.EnvironmentLab)
	otherID, _ := env.seedEngagement("other", domain.EnvironmentLab)

	// Authz 401 for all new cloud/cleanup routes.
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/api/v1/engagements/" + engID + "/cloud-resources"},
		{http.MethodGet, "/api/v1/engagements/" + engID + "/cloud-credentials"},
		{http.MethodGet, "/api/v1/runs/run-1/cleanup"},
	} {
		resp, data := doJSON(t, tc.method, env.ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
	}

	// M7 account + credential routes backed by vault broker; credential_ref and
	// scope metadata returned, secrets masked.
	cloudSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	awsID := "AKIAIOSFODNN7EXAMPLE"
	response, data := env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/accounts", map[string]any{
		"provider": "aws", "account_id": "123456789012", "display_name": "Lab",
		"regions": []string{"us-east-1", "us-west-2"},
	})
	require.Equal(t, http.StatusCreated, response.StatusCode, string(data))
	accountID := decodeObject(t, data)["id"].(string)
	response, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/credentials", map[string]any{
		"cloud_account_id": accountID, "label": "vault cred", "credential_type": "access_key",
		"secret": map[string]any{"access_key_id": awsID, "secret_access_key": cloudSecret},
	})
	require.Equal(t, http.StatusCreated, response.StatusCode, string(data))
	created := decodeObject(t, data)
	credID := created["id"].(string)
	require.Equal(t, credID, created["credential_ref"])
	require.Equal(t, true, created["secret_set"])
	require.Equal(t, "****", created["secret_masked"])
	scope, ok := created["scope"].(map[string]any)
	require.True(t, ok, "scope metadata present: %s", string(data))
	require.Equal(t, "aws", scope["provider"])
	require.Equal(t, "123456789012", scope["account_id"])
	require.ElementsMatch(t, []any{"us-east-1", "us-west-2"}, scope["regions"])
	require.Equal(t, true, scope["read_only"])
	for _, forbidden := range []string{cloudSecret, awsID, "secret_access_key", "secret_encrypted"} {
		require.NotContains(t, string(data), forbidden)
	}
	response, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/cloud/credentials", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	var maskedList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &maskedList))
	require.Len(t, maskedList.Data, 1)
	require.Equal(t, credID, maskedList.Data[0]["credential_ref"])
	require.Equal(t, "****", maskedList.Data[0]["secret_masked"])
	for _, forbidden := range []string{cloudSecret, awsID} {
		require.NotContains(t, string(data), forbidden)
	}

	// Optional U3 scope fields preserve M7 compatibility.
	response, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/credentials", map[string]any{
		"cloud_account_id": accountID, "label": "scoped", "credential_type": "access_key",
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
		"projects": []string{}, "scopes": []string{"s3:GetObject"}, "read_only": true,
		"secret": map[string]any{"access_key_id": "AKIAIOSFODNN7EXAMPLB", "secret_access_key": "secretvalue-1234567890"},
	})
	require.Equal(t, http.StatusCreated, response.StatusCode, string(data))
	require.NotContains(t, string(data), "secretvalue-1234567890")

	// Vault cloud-kind alias list masks and filters out non-cloud credentials.
	response, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/credentials", map[string]any{
		"kind": "password", "principal": "alice", "secret": "PasswordSecret12345!",
	})
	require.Equal(t, http.StatusCreated, response.StatusCode, string(data))
	response, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/cloud-credentials", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	var vaultCloud struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &vaultCloud))
	require.Len(t, vaultCloud.Data, 2)
	for _, cred := range vaultCloud.Data {
		require.Equal(t, "cloud", cred["kind"])
		require.Equal(t, cred["id"], cred["credential_ref"])
		require.Equal(t, "****", cred["secret_masked"])
	}
	for _, forbidden := range []string{cloudSecret, awsID, "secretvalue-1234567890", "PasswordSecret12345!", "secret_encrypted"} {
		require.NotContains(t, string(data), forbidden)
	}
	response, data = env.do(http.MethodGet, "/api/v1/engagements/missing/cloud-credentials", nil)
	require.Equal(t, http.StatusNotFound, response.StatusCode, string(data))
	// Revoke ownership scoped: other engagement 404, own engagement 200.
	response, data = env.do(http.MethodPost, "/api/v1/engagements/"+otherID+"/cloud/credentials/"+credID+"/revoke", nil)
	require.Equal(t, http.StatusNotFound, response.StatusCode, string(data))
	response, data = env.do(http.MethodPost, "/api/v1/engagements/"+engID+"/cloud/credentials/"+credID+"/revoke", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	storedCred, err := env.st.GetCredential(env.ctx, credID)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, storedCred.Status)

	// Cloud resources: filters, cleanup action status, no secret leaks.
	tagSecret := "CloudTagSecretValue777"
	env.vault.Redactor.AddSecretBytes([]byte(tagSecret))
	cleanup := domain.CleanupAction{
		ID: "clean-cloud-1", EngagementID: engID, RunID: "run-cloud",
		Kind: domain.CleanupKindCloudResource, TargetRef: "cloud:s3-bucket-1",
		CommandJSON: `{"provider":"aws","credential_ref":"` + credID + `"}`,
		Status:      domain.CleanupStatusPending, AttestationJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCleanupAction(env.ctx, cleanup))
	require.NoError(t, env.st.UpdateCleanupAction(env.ctx, cleanup.ID, domain.CleanupStatusRunning, "", "{}"))
	require.NoError(t, env.st.UpdateCleanupAction(env.ctx, cleanup.ID, domain.CleanupStatusDone, "", `{"all_done":true,"provider":"aws","note":"bearer cleanattestationsecret123"}`))
	resource1, err := env.st.UpsertCloudResource(env.ctx, domain.CloudResource{
		ID: "res-1", EngagementID: engID, RunID: "run-cloud", Provider: "aws",
		Account: "123456789012", Region: "us-east-1", ResourceID: "s3-bucket-1",
		ARN: "arn:aws:s3:::s3-bucket-1", Kind: "bucket", Name: "s3-bucket-1",
		TagsJSON: `{"rt-engagement":"` + engID + `","note":"` + tagSecret + `"}`,
		Status:   domain.CloudResourceStatusCreated, CleanupActionID: "clean-cloud-1",
		FirstSeen: env.now, LastSeen: env.now, CreatedAt: env.now, UpdatedAt: env.now,
	})
	require.NoError(t, err)
	require.NotEmpty(t, resource1.ID)
	_, err = env.st.UpsertCloudResource(env.ctx, domain.CloudResource{
		ID: "res-2", EngagementID: engID, RunID: "run-cloud", Provider: "azure",
		Account: "acct-azure", Region: "eastus", ResourceID: "vm-1", Kind: "vm",
		Name: "vm-1", TagsJSON: "{}", Status: domain.CloudResourceStatusDiscovered,
		FirstSeen: env.now, LastSeen: env.now, CreatedAt: env.now, UpdatedAt: env.now,
	})
	require.NoError(t, err)
	_, err = env.st.UpsertCloudResource(env.ctx, domain.CloudResource{
		ID: "res-other", EngagementID: otherID, Provider: "aws", Account: "999999999999",
		Region: "us-east-1", ResourceID: "other-bucket", Kind: "bucket", Name: "other-bucket",
		TagsJSON: "{}", Status: domain.CloudResourceStatusCreated,
		FirstSeen: env.now, LastSeen: env.now, CreatedAt: env.now, UpdatedAt: env.now,
	})
	require.NoError(t, err)

	response, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/cloud-resources", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NotContains(t, string(data), tagSecret)
	require.NotContains(t, string(data), "cleanattestationsecret123")
	var resources struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &resources))
	require.Len(t, resources.Data, 2)
	byRes := map[string]map[string]any{}
	for _, res := range resources.Data {
		byRes[res["resource_id"].(string)] = res
	}
	require.Equal(t, "done", byRes["s3-bucket-1"]["cleanup_action_status"])
	require.Equal(t, "[REDACTED]", byRes["s3-bucket-1"]["tags"].(map[string]any)["note"])
	response, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/cloud-resources?status=created&provider=aws", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &resources))
	require.Len(t, resources.Data, 1)
	require.Equal(t, "s3-bucket-1", resources.Data[0]["resource_id"])
	response, data = env.do(http.MethodGet, "/api/v1/engagements/"+otherID+"/cloud-resources", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &resources))
	require.Len(t, resources.Data, 1)
	require.Equal(t, "other-bucket", resources.Data[0]["resource_id"])
	for _, query := range []string{"status=bogus", "provider=oracle"} {
		response, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/cloud-resources?"+query, nil)
		require.Equal(t, http.StatusBadRequest, response.StatusCode, query+": "+string(data))
	}
	response, data = env.do(http.MethodGet, "/api/v1/engagements/missing/cloud-resources", nil)
	require.Equal(t, http.StatusNotFound, response.StatusCode, string(data))

	// Run cleanup attestation, persistence enrichment, ATT&CK tactic filters.
	runID := "run-cleanup"
	require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "cleanup test", Origin: domain.OriginAPI,
		Status: domain.RunPaused, ModelRoutingJSON: "{}", CreatedAt: env.now,
	}))
	// Move cleanup action to the run via new row linked to run.
	runClean := domain.CleanupAction{
		ID: "clean-run-1", EngagementID: engID, RunID: runID,
		Kind: domain.CleanupKindPersistence, TargetRef: "file:/tmp/x",
		CommandJSON: `{"kind":"session_command","argv":["rm","-f","/tmp/x"]}`,
		Status:      domain.CleanupStatusDone, AttestationJSON: `{"verified":true,"note":"bearer cleanrunsecret123"}`,
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCleanupAction(env.ctx, runClean))
	failedClean := domain.CleanupAction{
		ID: "clean-run-2", EngagementID: engID, RunID: runID,
		Kind: domain.CleanupKindAccount, TargetRef: "account:svc",
		CommandJSON: `{}`, Status: domain.CleanupStatusFailed,
		AttestationJSON: `{"error":"failed"}`, CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateCleanupAction(env.ctx, failedClean))
	require.NoError(t, env.st.CreatePersistenceItem(env.ctx, domain.PersistenceItem{
		ID: "persist-1", EngagementID: engID, RunID: runID, TechniqueID: "T1053.005",
		Target: "dc01", Description: "scheduled task", CleanupActionID: "clean-run-1",
		RollbackStatus: domain.RollbackStatusPending, DetectionGuidance: "monitor schtasks password=guidancesecretvalue",
		InstalledAt: env.now, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = env.st.UpsertDetectionRule(env.ctx, domain.DetectionRule{
		ID: "rule-evasion-1", TechniqueID: "T1053.005", Source: "sigma", Name: "Scheduled task created",
		Description: "detects schtasks /create", Content: "title: task", Trust: domain.PlaybookTrustDerived,
	})
	require.NoError(t, err)
	for _, step := range []domain.AttackStep{
		{ID: "step-1", EngagementID: engID, RunID: runID, Tactic: "defense-evasion", TechniqueID: "T1027", TechniqueName: "Obfuscated Files", Platform: "linux", Target: "host1", Outcome: "success", Timestamp: env.now.Add(time.Minute), EvidenceRefJSON: "[]"},
		{ID: "step-2", EngagementID: engID, RunID: runID, Tactic: "discovery", TechniqueID: "T1046", TechniqueName: "Network Service Discovery", Platform: "linux", Target: "host1", Outcome: "success", Timestamp: env.now.Add(2 * time.Minute), EvidenceRefJSON: "[]"},
		{ID: "step-3", EngagementID: engID, RunID: runID, Tactic: "command-and-control", TechniqueID: "T1071", TechniqueName: "Application Layer Protocol", Platform: "linux", Target: "host1", Outcome: "failure", Timestamp: env.now.Add(3 * time.Minute), EvidenceRefJSON: "[]"},
	} {
		require.NoError(t, env.st.CreateAttackStep(env.ctx, step))
	}

	response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/cleanup", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NotContains(t, string(data), "cleanrunsecret123")
	require.NotContains(t, string(data), "cleanattestationsecret123")
	cleanupResp := decodeObject(t, data)
	require.Equal(t, runID, cleanupResp["run_id"])
	require.Equal(t, false, cleanupResp["all_done"])
	require.Len(t, cleanupResp["actions"].([]any), 2)
	att := cleanupResp["attestation"].(map[string]any)
	require.Equal(t, float64(1), att["done"])
	require.Equal(t, float64(1), att["failed"])
	require.Equal(t, float64(2), att["total"])
	response, data = env.do(http.MethodGet, "/api/v1/runs/missing/cleanup", nil)
	require.Equal(t, http.StatusNotFound, response.StatusCode, string(data))
	response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/cleanup-actions", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NotContains(t, string(data), "cleanattestationsecret123")
	require.NotContains(t, string(data), "cleanrunsecret123")

	response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/persistence", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NotContains(t, string(data), "guidancesecretvalue")
	var persistResp struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &persistResp))
	require.Len(t, persistResp.Data, 1)
	item := persistResp.Data[0]
	require.Equal(t, "pending", item["rollback_status"])
	require.Equal(t, "persistence", item["tactic"])
	require.Equal(t, "Scheduled Task", item["technique_name"])
	require.Equal(t, "done", item["cleanup_action_status"])
	require.NotEmpty(t, item["detection_rules"].([]any))
	require.Contains(t, item["detection_guidance"].(string), "[REDACTED]")

	// ATT&CK filters: tactic, technique, outcome, invalid values.
	response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/attack-steps", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	var stepsResp struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &stepsResp))
	require.Len(t, stepsResp.Data, 3)
	response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/attack-steps?tactic=defense-evasion", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &stepsResp))
	require.Len(t, stepsResp.Data, 1)
	require.Equal(t, "T1027", stepsResp.Data[0]["technique_id"])
	require.Equal(t, true, stepsResp.Data[0]["defense_evasion"])
	response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/attack-steps?outcome=failure", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &stepsResp))
	require.Len(t, stepsResp.Data, 1)
	require.Equal(t, "T1071", stepsResp.Data[0]["technique_id"])
	response, data = env.do(http.MethodGet, "/api/v1/engagements/"+engID+"/attack-steps?tactic=discovery", nil)
	require.Equal(t, http.StatusOK, response.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &stepsResp))
	require.Len(t, stepsResp.Data, 1)
	for _, query := range []string{"tactic=bogus", "outcome=bogus", "technique=NOTATECH"} {
		response, data = env.do(http.MethodGet, "/api/v1/runs/"+runID+"/attack-steps?"+query, nil)
		require.Equal(t, http.StatusBadRequest, response.StatusCode, query+": "+string(data))
	}
}

func TestV3M7LabRouteCompatibilityWithServicesManager(t *testing.T) {
	env := newV3APIEnv(t)
	labID, labSeg := env.seedEngagement("lab", domain.EnvironmentLab)
	otherID, _ := env.seedEngagement("other", domain.EnvironmentLab)
	created := env.createServiceSessionViaAPI(labID, labSeg, "sliver")
	sessionID := created["session"].(map[string]any)["id"].(string)
	env.markSessionRunning(sessionID)
	// Legacy lab row remains visible alongside services.Manager session.
	legacy := domain.LabService{
		ID: "legacy-svc-1", EngagementID: labID, RunID: "run-legacy", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		LimitsJSON:      json.RawMessage(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":1800,"timeout_seconds":60}`),
		CleanupSpecJSON: json.RawMessage(`{"containers":["service"]}`),
		MetadataJSON:    json.RawMessage(`{}`),
		CreatedAt:       env.now.Add(-time.Hour), UpdatedAt: env.now.Add(-time.Hour),
	}
	require.NoError(t, env.st.CreateLabService(env.ctx, legacy))

	resp, data := env.do(http.MethodGet, "/api/v1/engagements/"+labID+"/lab/services", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)
	byID := map[string]map[string]any{}
	for _, item := range list.Data {
		byID[item["id"].(string)] = item
	}
	require.Contains(t, byID, "legacy-svc-1")
	require.Contains(t, byID, sessionID)
	serviceSvc := byID[sessionID]
	require.Equal(t, "sliver", serviceSvc["service_name"])
	require.Equal(t, "running", serviceSvc["status"])
	require.Equal(t, "healthy", serviceSvc["health"])
	require.Equal(t, "lab-isolated", serviceSvc["lab_profile"])
	require.Equal(t, "pwnix-lab-sliver:local", serviceSvc["image_ref"])
	require.Equal(t, false, serviceSvc["lab_only"])
	require.Equal(t, true, serviceSvc["requires_lab_default"])
	require.ElementsMatch(t, []any{}, serviceSvc["capabilities"])
	require.Contains(t, serviceSvc["labels"].(map[string]any), "service_managed")
	require.NotContains(t, string(data), "metadata_json")
	require.NotContains(t, string(data), "approval_id")
	legacyResp := byID["legacy-svc-1"]
	require.Equal(t, "sliver", legacyResp["service_name"])
	require.Equal(t, "running", legacyResp["status"])

	// Actions route resolves service session profile actions + session_actions.
	require.NoError(t, env.st.CreateSessionAction(env.ctx, domain.SessionAction{
		ID: "act-v3-1", SessionID: sessionID, RunID: "", ApprovalID: "appr-v3",
		Action: "list_sessions", InputJSON: `{"note":"token=actionsecret"}`, Status: domain.SessionActionDone,
		CreatedAt: env.now,
	}))
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+labID+"/lab/services/"+sessionID+"/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	actionsBody := decodeObject(t, data)
	require.Equal(t, sessionID, actionsBody["service_id"])
	require.Equal(t, "sliver", actionsBody["service_name"])
	require.Equal(t, "c2_listener", actionsBody["approval_class"])
	require.NotEmpty(t, actionsBody["actions"].([]any))
	recorded := actionsBody["recorded_actions"].([]any)
	require.Len(t, recorded, 1)
	require.Equal(t, "list_sessions", recorded[0].(map[string]any)["action"])
	require.NotContains(t, string(data), "input_json")
	require.NotContains(t, string(data), "actionsecret")
	resp, data = env.do(http.MethodGet, "/api/v1/engagements/"+otherID+"/lab/services/"+sessionID+"/actions", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	// Stop service session enqueues stop op and is idempotent when cleaned.
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+labID+"/lab/services/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	stopResp := decodeObject(t, data)
	require.Equal(t, "job-v3-test", stopResp["job_id"])
	require.Equal(t, "stopping", stopResp["status"])
	calls := env.fake.sessionCallsSnapshot()
	require.Equal(t, "stop", calls[len(calls)-1].Op.Op)
	require.Equal(t, sessionID, calls[len(calls)-1].Op.SessionID)
	require.NoError(t, env.st.UpdateSessionStatus(env.ctx, sessionID, domain.SessionStatusCleaned, "", ""))
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+labID+"/lab/services/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, decodeObject(t, data)["idempotent"])
	resp, data = env.do(http.MethodPost, "/api/v1/engagements/"+otherID+"/lab/services/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	events := listEventsByKind(t, env.st, labAuditServiceStoppedByOperator)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "actionsecret")
	}
}
