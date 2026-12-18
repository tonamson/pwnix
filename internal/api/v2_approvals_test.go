package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestApprovalsAPIRequestDecideConsumeReplay(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileWeb, domain.EnvironmentProduction)

	// POST /api/v1/approvals -> pending approval_id/hash.
	resp, data := env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind":      "session_action",
		"engagement_id":      engID,
		"run_id":             "run-1",
		"node_id":            "node-1",
		"session_id":         "sess-generic",
		"session_action_id":  "act-generic",
		"plan_node_ids_json": []string{"n1"},
		"blast_radius_json":  map[string]any{"hosts": 1},
		"cleanup_plan_json":  map[string]any{"remove": true},
		"description":        "generic approval",
		"risk":               "high",
		"payload":            map[string]any{"tool": "x"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	generic := decodeObject(t, data)
	approvalID := generic["approval_id"].(string)
	require.NotEmpty(t, approvalID)
	hash := generic["approval_hash"].(string)
	require.Len(t, hash, 64)
	require.Equal(t, approvalID, generic["id"])
	require.Equal(t, "session_action", generic["approval_kind"])
	require.Equal(t, "pending", generic["status"])
	require.Equal(t, hash, generic["invocation_hash"])
	require.NotEmpty(t, generic["required_classes"])

	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approved := decodeObject(t, data)
	require.Equal(t, "approved", approved["status"])
	require.Equal(t, "ok", approved["reason"])
	require.Equal(t, approvalID, approved["approval_id"])
	require.Equal(t, hash, approved["approval_hash"])
	// Re-deciding conflicts.
	resp, _ = env.do(http.MethodPost, "/api/v1/approvals/"+approvalID+"/approve", map[string]any{"reason": "again"})
	require.Equal(t, http.StatusConflict, resp.StatusCode)

	// Step-up session create returns 409 with server-created approval_id/hash/classes and no side effect.
	sessionBody := map[string]any{
		"engagement_id": engID,
		"kind":          "shell",
		"image_ref":     "alpine:3.22",
		"segment_id":    "",
		"provider":      "container",
		"metadata":      map[string]any{"env": map[string]any{"A": "B"}},
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", sessionBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	stepUp := flatError(t, data)
	require.Equal(t, "step_up_required", stepUp["error"])
	require.NotEmpty(t, stepUp["approval_id"])
	require.NotEmpty(t, stepUp["approval_hash"])
	require.NotEmpty(t, stepUp["reason"])
	classes, ok := stepUp["required_classes"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, classes)
	stepApprovalID := stepUp["approval_id"].(string)
	stepApprovalHash := stepUp["approval_hash"].(string)
	resp, data = env.do(http.MethodGet, "/api/v1/sessions?engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var sessionsList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &sessionsList))
	require.Empty(t, sessionsList.Data, "step-up must not create a session row")
	require.Empty(t, env.fake.sessionCallsSnapshot())
	capCount, err := env.st.GetCapCounter(env.ctx, engID, "", domain.CapMetricSessions)
	require.NoError(t, err)
	require.Equal(t, 0, capCount)

	// Approve then retry -> 202 consumes once and enqueues start.
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+stepApprovalID+"/approve", map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	retryBody := map[string]any{
		"engagement_id": engID,
		"kind":          "shell",
		"image_ref":     "alpine:3.22",
		"segment_id":    "",
		"provider":      "container",
		"metadata":      map[string]any{"env": map[string]any{"A": "B"}},
		"approval_id":   stepApprovalID,
		"approval_hash": stepApprovalHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", retryBody)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	sessionObj := created["session"].(map[string]any)
	createdSessionID := sessionObj["id"].(string)
	require.Equal(t, "dind", sessionObj["provider"], "container alias must persist canonical dind")
	require.Equal(t, "creating", sessionObj["status"])
	require.NotEmpty(t, created["job_id"])
	calls := env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, "start", calls[0].Op.Op)
	require.Equal(t, createdSessionID, calls[0].Op.SessionID)
	require.True(t, calls[0].Op.CapsReserved)
	capCount, err = env.st.GetCapCounter(env.ctx, engID, "", domain.CapMetricSessions)
	require.NoError(t, err)
	require.Equal(t, 1, capCount)

	// Replay same approval -> 409 ErrApprovalConsumed and no new job/session.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", retryBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Len(t, env.fake.sessionCallsSnapshot(), 1)
	resp, data = env.do(http.MethodGet, "/api/v1/sessions?engagement_id="+engID, nil)
	require.NoError(t, json.Unmarshal(data, &sessionsList))
	require.Len(t, sessionsList.Data, 1)
	capCount, _ = env.st.GetCapCounter(env.ctx, engID, "", domain.CapMetricSessions)
	require.Equal(t, 1, capCount)

	// GET list includes consumed fields for all statuses.
	resp, data = env.do(http.MethodGet, "/api/v1/approvals?status=all&engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var approvalList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &approvalList))
	var consumedRow map[string]any
	for _, row := range approvalList.Data {
		if row["approval_id"] == stepApprovalID {
			consumedRow = row
		}
	}
	require.NotNil(t, consumedRow)
	require.Equal(t, "session_action", consumedRow["approval_kind"])
	require.NotEmpty(t, consumedRow["consumed_at"])
	require.NotEqual(t, "0001-01-01T00:00:00Z", consumedRow["consumed_at"])
	require.Contains(t, consumedRow["consumed_ref"].(string), "session:")
	require.Contains(t, consumedRow, "session_id")
	require.Contains(t, consumedRow, "session_action_id")
	require.Contains(t, consumedRow, "required_classes")

	// Tampered request with a fresh approval is rejected without side effect.
	tamperBody := map[string]any{
		"engagement_id": engID, "kind": "shell", "image_ref": "alpine:3.23", "provider": "dind",
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", tamperBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	tamperApproval := flatError(t, data)
	tamperID := tamperApproval["approval_id"].(string)
	tamperHash := tamperApproval["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+tamperID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	alteredBody := map[string]any{
		"engagement_id": engID, "kind": "shell", "image_ref": "debian:12", "provider": "dind",
		"approval_id": tamperID, "approval_hash": tamperHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", alteredBody)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "approval_hash_mismatch", errorCode(t, data))
	require.Len(t, env.fake.sessionCallsSnapshot(), 1)
	// Original request consumes the approval successfully.
	originalWithApproval := map[string]any{
		"engagement_id": engID, "kind": "shell", "image_ref": "alpine:3.23", "provider": "dind",
		"approval_id": tamperID, "approval_hash": tamperHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", originalWithApproval)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Len(t, env.fake.sessionCallsSnapshot(), 2)

	// Expired approved approval is rejected without side effect.
	expiringBody := map[string]any{
		"engagement_id": engID, "kind": "service", "image_ref": "alpine:3.24", "provider": "dind",
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", expiringBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	expApproval := flatError(t, data)
	expID := expApproval["approval_id"].(string)
	expHash := expApproval["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+expID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	*env.now = env.now.Add(16 * time.Minute)
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": engID, "kind": "service", "image_ref": "alpine:3.24", "provider": "dind",
		"approval_id": expID, "approval_hash": expHash,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Len(t, env.fake.sessionCallsSnapshot(), 2)

	// Double-consume race: exactly one request wins.
	raceBody := map[string]any{
		"engagement_id": engID, "kind": "shell", "image_ref": "alpine:3.25", "provider": "dind",
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions", raceBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	raceApproval := flatError(t, data)
	raceID := raceApproval["approval_id"].(string)
	raceHash := raceApproval["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+raceID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	racePayload, err := json.Marshal(map[string]any{
		"engagement_id": engID, "kind": "shell", "image_ref": "alpine:3.25", "provider": "dind",
		"approval_id": raceID, "approval_hash": raceHash,
	})
	require.NoError(t, err)
	statuses := make([]int, 2)
	bodies := make([][]byte, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			req, rerr := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/sessions", bytes.NewReader(racePayload))
			if rerr != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+env.token)
			r, derr := http.DefaultClient.Do(req)
			if derr != nil {
				return
			}
			defer r.Body.Close()
			b, _ := io.ReadAll(r.Body)
			statuses[idx] = r.StatusCode
			bodies[idx] = b
		}(i)
	}
	close(start)
	wg.Wait()
	require.ElementsMatch(t, []int{http.StatusAccepted, http.StatusConflict}, statuses, "bodies: %s | %s", bodies[0], bodies[1])
	require.Len(t, env.fake.sessionCallsSnapshot(), 3, "only the winning request may enqueue a job")
	resp, data = env.do(http.MethodGet, "/api/v1/sessions?engagement_id="+engID, nil)
	require.NoError(t, json.Unmarshal(data, &sessionsList))
	require.Len(t, sessionsList.Data, 3)

	// Validation and not-found cases.
	resp, _ = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "bogus", "engagement_id": engID,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "session_action",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_kind": "session_action", "engagement_id": "missing",
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/approvals/missing/approve", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/approvals?status=bogus", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestSessionsAPIActionsApprovalLogsAndAutoAllow(t *testing.T) {
	env := newV2TestEnv(t)
	// Lab environment auto-allows medium-risk session create.
	labEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	resp, data := env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": labEng, "kind": "shell", "image_ref": "alpine:3.22", "provider": "container",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	sessionID := created["session"].(map[string]any)["id"].(string)
	calls := env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, "start", calls[0].Op.Op)
	// Stop in lab is low risk auto_allow.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/"+sessionID+"/stop", nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	calls = env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 2)
	require.Equal(t, "stop", calls[1].Op.Op)

	// Production session action exec requires step-up approval and consumes once.
	prodEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentProduction)
	err := env.st.CreateSession(env.ctx, domain.Session{
		ID: "sess-prod", EngagementID: prodEng, Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindShell, Status: domain.SessionStatusCreating,
		ImageRef: "alpine:3.22", MetadataJSON: "{}", CleanupSpecJSON: "{}",
		CreatedAt: *env.now, UpdatedAt: *env.now,
	})
	require.NoError(t, err)
	require.NoError(t, env.st.UpdateSessionStatus(env.ctx, "sess-prod", domain.SessionStatusRunning, "cid-prod", ""))
	actionBody := map[string]any{"action": "exec", "command": []string{"id"}}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-prod/actions", actionBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	stepUp := flatError(t, data)
	require.Equal(t, "step_up_required", stepUp["error"])
	require.NotEmpty(t, stepUp["approval_id"])
	require.NotEmpty(t, stepUp["approval_hash"])
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-prod/actions", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var acts struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Empty(t, acts.Data, "step-up must not create an action row")
	require.Len(t, env.fake.sessionCallsSnapshot(), 2)

	actionApprovalID := stepUp["approval_id"].(string)
	actionApprovalHash := stepUp["approval_hash"].(string)
	resp, data = env.do(http.MethodPost, "/api/v1/approvals/"+actionApprovalID+"/approve", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	approvedBody := map[string]any{
		"action": "exec", "command": []string{"id"},
		"approval_id": actionApprovalID, "approval_hash": actionApprovalHash,
	}
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-prod/actions", approvedBody)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	actionObj := decodeObject(t, data)
	actionID := actionObj["action_id"].(string)
	require.NotEmpty(t, actionObj["job_id"])
	calls = env.fake.sessionCallsSnapshot()
	require.Len(t, calls, 3)
	require.Equal(t, "exec", calls[2].Op.Op)
	require.Equal(t, actionID, calls[2].Op.ActionID)
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-prod/actions", nil)
	require.NoError(t, json.Unmarshal(data, &acts))
	require.Len(t, acts.Data, 1)
	require.Equal(t, "pending", acts.Data[0]["status"])
	// Replay rejected with no new action/job.
	resp, data = env.do(http.MethodPost, "/api/v1/sessions/sess-prod/actions", approvedBody)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Len(t, env.fake.sessionCallsSnapshot(), 3)

	// Validation failures.
	resp, _ = env.do(http.MethodPost, "/api/v1/sessions/sess-prod/actions", map[string]any{"action": "bogus"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/sessions/sess-prod/actions", map[string]any{"action": "exec"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/sessions/sess-prod/actions", map[string]any{"action": "file_upload", "path": "../x", "content": "x"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/sessions/missing/actions", map[string]any{"action": "exec", "command": "id"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Logs read stored artifact redacted.
	art, err := env.art.Put(env.ctx, "", "log-test", domain.ArtifactUntrusted, "text/plain", []byte("session log line"))
	require.NoError(t, err)
	sess, err := env.st.GetSession(env.ctx, "sess-prod")
	require.NoError(t, err)
	sess.LogsArtifactID = art.ID
	require.NoError(t, env.st.UpdateSession(env.ctx, *sess))
	resp, data = env.do(http.MethodGet, "/api/v1/sessions/sess-prod/logs", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), "session log line")
	resp, _ = env.do(http.MethodGet, "/api/v1/sessions/missing/logs", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}
