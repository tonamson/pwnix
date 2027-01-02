package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func assistantTestThread(t *testing.T, st *store.Store) string {
	t.Helper()
	id := uuid.NewString()
	now := time.Now().UTC()
	require.NoError(t, st.CreateAssistantThread(context.Background(), domain.AssistantThread{
		ID: id, ContextJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func assistantTargetKind(actionType string) string {
	switch actionType {
	case domain.AssistantActionEngagementCreate, domain.AssistantActionEngagementUpdate,
		domain.AssistantActionEngagementActivate, domain.AssistantActionEngagementArchive:
		return domain.AssistantActionTargetEngagement
	case domain.AssistantActionScopeAdd, domain.AssistantActionScopeDelete:
		return domain.AssistantActionTargetScope
	case domain.AssistantActionPolicyUpdate:
		return domain.AssistantActionTargetPolicy
	case domain.AssistantActionPlaybookRun:
		return domain.AssistantActionTargetPlaybook
	case domain.AssistantActionReportRequest:
		return domain.AssistantActionTargetReport
	case domain.AssistantActionCleanupPropose:
		return domain.AssistantActionTargetCleanup
	default:
		return domain.AssistantActionTargetRun
	}
}

func seedTypedAssistantAction(t *testing.T, st *store.Store, threadID, actionType, targetKey string, payload any) domain.AssistantAction {
	t.Helper()
	now := time.Now().UTC()
	return seedTypedAssistantActionAt(t, st, threadID, actionType, targetKey, payload, now, now.Add(domain.AssistantActionTTL))
}

func seedTypedAssistantActionAt(t *testing.T, st *store.Store, threadID, actionType, targetKey string, payload any, createdAt, expiresAt time.Time) domain.AssistantAction {
	t.Helper()
	payloadJSON, err := json.Marshal(payload)
	require.NoError(t, err)
	summaryJSON, err := domain.MarshalAssistantActionSummary(domain.AssistantActionSummary{
		Complete: true,
		Target: domain.AssistantActionTarget{
			Kind:  assistantTargetKind(actionType),
			Label: "test target",
		},
		Fields:       []domain.AssistantActionField{{Key: "test", Value: "value"}},
		Consequences: []string{"createsDraft"},
	})
	require.NoError(t, err)
	action := domain.AssistantAction{
		ID:               uuid.NewString(),
		ThreadID:         threadID,
		RequestMessageID: uuid.NewString(),
		ContextJSON:      "{}",
		ActionType:       actionType,
		TargetKey:        targetKey,
		Status:           domain.AssistantActionPending,
		PayloadJSON:      string(payloadJSON),
		SummaryJSON:      string(summaryJSON),
		ResultJSON:       "{}",
		CreatedAt:        createdAt,
		ExpiresAt:        expiresAt,
	}
	created, _, err := st.CreateAssistantAction(context.Background(), action)
	require.NoError(t, err)
	return *created
}

func newAssistantAction(t *testing.T, st *store.Store, actionType string, payload any, targetKey string) (string, domain.AssistantAction) {
	t.Helper()
	threadID := assistantTestThread(t, st)
	return threadID, seedTypedAssistantAction(t, st, threadID, actionType, targetKey, payload)
}

func confirmActionAPI(t *testing.T, ts *httptest.Server, token, actionID, threadID, payloadHash string) (*http.Response, []byte) {
	t.Helper()
	return doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/actions/"+actionID+"/confirm", token, map[string]any{
		"thread_id": threadID, "payload_hash": payloadHash,
	})
}

type rawAssistantActionResponse struct {
	status int
	body   []byte
	err    error
}

// rawConfirmAction avoids testify calls from a non-test goroutine. Callers
// assert the returned values on the test goroutine.
func rawConfirmAction(ts *httptest.Server, token, actionID, threadID, payloadHash string) rawAssistantActionResponse {
	body := strings.NewReader(fmt.Sprintf(`{"thread_id":%q,"payload_hash":%q}`, threadID, payloadHash))
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/assistant/actions/"+actionID+"/confirm", body)
	if err != nil {
		return rawAssistantActionResponse{err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return rawAssistantActionResponse{err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return rawAssistantActionResponse{status: resp.StatusCode, err: err}
	}
	return rawAssistantActionResponse{status: resp.StatusCode, body: data}
}

func rejectActionAPI(t *testing.T, ts *httptest.Server, token, actionID, threadID, reason string) (*http.Response, []byte) {
	t.Helper()
	body := map[string]any{"thread_id": threadID}
	if reason != "" {
		body["reason"] = reason
	}
	return doJSON(t, http.MethodPost, ts.URL+"/api/v1/assistant/actions/"+actionID+"/reject", token, body)
}

func storedAction(t *testing.T, st *store.Store, id string) domain.AssistantAction {
	t.Helper()
	action, err := st.GetAssistantAction(context.Background(), id)
	require.NoError(t, err)
	return *action
}

// newAssistantActionStatefulEnv wires a real engine/queue/playbook service so
// authorization and policy revalidation at confirm time use live store state.
func newAssistantActionStatefulEnv(t *testing.T) (*httptest.Server, *store.Store, string, *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	now := func() time.Time { return time.Now().UTC() }
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: now}
	pb := playbooks.NewService(st, now)
	q := queue.NewSQLite(st.DB())
	eng := engine.New(engine.Config{Store: st, Queue: q, Playbooks: pb, Caps: &policy.CapTracker{Store: st, Now: now}, Now: now, WorkerID: "assistant-action-test"})
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Engine: eng, Now: now,
		Vault: vaultSvc, Verify: &verify.Service{Store: st, Now: now},
		Approvals: &approval.Service{Store: st, Now: now},
		Caps:      &policy.CapTracker{Store: st, Now: now},
		Playbooks: pb,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token, eng
}

func newAssistantActionServer(t *testing.T, st *store.Store, token string, eng RunController, pb *playbooks.Service) *httptest.Server {
	t.Helper()
	srv := New(Deps{
		Store: st, Auth: NewAuth(token), Engine: eng, Now: func() time.Time { return time.Now().UTC() },
		Playbooks: pb,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestAssistantActionConfirmAuthValidationAndStaleHash(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	threadID, action := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Acme Q1", Environment: domain.EnvironmentLab}, "engagement:new:acme-q1")
	otherThread := assistantTestThread(t, st)

	resp, data := confirmActionAPI(t, ts, "", action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))

	resp, data = confirmActionAPI(t, ts, token, uuid.NewString(), threadID, action.PayloadHash)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, "")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, strings.ToUpper(action.PayloadHash))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash[:32])
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	resp, data = confirmActionAPI(t, ts, token, action.ID, otherThread, action.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_cross_thread", errorCode(t, data))
	require.Equal(t, domain.AssistantActionPending, storedAction(t, st, action.ID).Status)

	wrongHash := strings.Repeat("0", 64)
	resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, wrongHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_stale", errorCode(t, data))
	require.Equal(t, domain.AssistantActionPending, storedAction(t, st, action.ID).Status)

	resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	envelope := decodeObject(t, data)
	require.NotEmpty(t, envelope["action"])
	require.NotEmpty(t, envelope["result"])
	actionView := envelope["action"].(map[string]any)
	require.Equal(t, domain.AssistantActionSucceeded, actionView["status"])
	require.NotContains(t, actionView, "payload_json")
}

func TestAssistantActionConfirmTerminalStates(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})

	t.Run("expired", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		now := time.Now().UTC()
		action := seedTypedAssistantActionAt(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:expired", domain.AssistantEngagementCreatePayload{Name: "Expired"},
			now.Add(-20*time.Minute), now.Add(-10*time.Minute))
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_expired", errorCode(t, data))
		require.Equal(t, domain.AssistantActionExpired, storedAction(t, st, action.ID).Status)
	})

	t.Run("superseded", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		first := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:desc", domain.AssistantEngagementCreatePayload{Name: "First"})
		second := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:desc", domain.AssistantEngagementCreatePayload{Name: "Second"})
		require.NotEqual(t, first.ID, second.ID)
		resp, data := confirmActionAPI(t, ts, token, first.ID, threadID, first.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_superseded", errorCode(t, data))
		require.Equal(t, domain.AssistantActionSuperseded, storedAction(t, st, first.ID).Status)
	})

	t.Run("executing", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		action := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:executing", domain.AssistantEngagementCreatePayload{Name: "Executing"})
		claimed, err := st.ClaimAssistantAction(context.Background(), action.ID, action.PayloadHash, time.Now().UTC())
		require.NoError(t, err)
		require.Equal(t, domain.AssistantActionExecuting, claimed.Status)
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_in_progress", errorCode(t, data))
	})

	t.Run("crashed execution recovers to failed interrupted", func(t *testing.T) {
		threadID := assistantTestThread(t, st)
		now := time.Now().UTC()
		action := seedTypedAssistantActionAt(t, st, threadID, domain.AssistantActionEngagementCreate,
			"engagement:new:interrupted", domain.AssistantEngagementCreatePayload{Name: "Interrupted"},
			now.Add(-20*time.Minute), now.Add(-6*time.Minute))
		claimed, err := st.ClaimAssistantAction(context.Background(), action.ID, action.PayloadHash, now.Add(-10*time.Minute))
		require.NoError(t, err)
		require.Equal(t, domain.AssistantActionExecuting, claimed.Status)
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_not_pending", errorCode(t, data))
		recovered := storedAction(t, st, action.ID)
		require.Equal(t, domain.AssistantActionFailed, recovered.Status)
		require.Equal(t, "interrupted", recovered.ErrorCode)
	})

	t.Run("rejected and failed are not pending", func(t *testing.T) {
		rejectedThread := assistantTestThread(t, st)
		rejected := seedTypedAssistantAction(t, st, rejectedThread, domain.AssistantActionEngagementCreate,
			"engagement:new:rejected", domain.AssistantEngagementCreatePayload{Name: "Rejected"})
		require.NoError(t, st.RejectAssistantAction(context.Background(), rejected.ID, "no", time.Now().UTC()))
		resp, data := confirmActionAPI(t, ts, token, rejected.ID, rejectedThread, rejected.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_not_pending", errorCode(t, data))

		failedThread := assistantTestThread(t, st)
		failed := seedTypedAssistantAction(t, st, failedThread, domain.AssistantActionEngagementCreate,
			"engagement:new:failed", domain.AssistantEngagementCreatePayload{Name: "Failed"})
		claimed, err := st.ClaimAssistantAction(context.Background(), failed.ID, failed.PayloadHash, time.Now().UTC())
		require.NoError(t, err)
		require.Equal(t, domain.AssistantActionExecuting, claimed.Status)
		require.NoError(t, st.FinishAssistantAction(context.Background(), failed.ID, domain.AssistantActionFailed,
			"{}", "invalid_argument", "failed", time.Now().UTC()))
		resp, data = confirmActionAPI(t, ts, token, failed.ID, failedThread, failed.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_not_pending", errorCode(t, data))
	})
}

func TestAssistantActionRejectValidationAndAudit(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	threadID, action := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Reject me"}, "engagement:new:reject")
	otherThread := assistantTestThread(t, st)

	resp, data := rejectActionAPI(t, ts, "", action.ID, threadID, "")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))

	resp, data = rejectActionAPI(t, ts, token, uuid.NewString(), threadID, "")
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	resp, data = rejectActionAPI(t, ts, token, action.ID, "", "")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	resp, data = rejectActionAPI(t, ts, token, action.ID, threadID, strings.Repeat("x", 301))
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	resp, data = rejectActionAPI(t, ts, token, action.ID, otherThread, "")
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_cross_thread", errorCode(t, data))

	resp, data = rejectActionAPI(t, ts, token, action.ID, threadID, "  not authorized  ")
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rejected := decodeObject(t, data)
	require.Equal(t, domain.AssistantActionRejected, rejected["status"])
	require.Equal(t, "not authorized", rejected["error_message"])
	stored := storedAction(t, st, action.ID)
	require.Equal(t, domain.AssistantActionRejected, stored.Status)
	require.Equal(t, "not authorized", stored.ErrorMessage)

	rejectedEvent := latestEvent(t, st, "assistant_action_rejected")
	eventPayload := decodeObject(t, []byte(rejectedEvent.PayloadJSON))
	require.Equal(t, action.ID, eventPayload["action_id"])
	require.Equal(t, float64(len([]rune("not authorized"))), eventPayload["reason_length"])
	require.NotContains(t, rejectedEvent.PayloadJSON, "not authorized")

	statusEvent := latestEvent(t, st, "assistant_action")
	statusPayload := decodeObject(t, []byte(statusEvent.PayloadJSON))
	require.Equal(t, domain.AssistantActionRejected, statusPayload["status"])
	require.NotContains(t, statusEvent.PayloadJSON, "not authorized")

	resp, data = rejectActionAPI(t, ts, token, action.ID, threadID, "")
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_not_pending", errorCode(t, data))

	expiredThread := assistantTestThread(t, st)
	now := time.Now().UTC()
	expired := seedTypedAssistantActionAt(t, st, expiredThread, domain.AssistantActionEngagementCreate,
		"engagement:new:reject-expired", domain.AssistantEngagementCreatePayload{Name: "Expired"},
		now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	resp, data = rejectActionAPI(t, ts, token, expired.ID, expiredThread, "")
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_expired", errorCode(t, data))
}

func TestAssistantActionConfirmReplayAndConcurrentClaim(t *testing.T) {
	t.Run("replay does not execute twice", func(t *testing.T) {
		fake := &fakeRunController{}
		ts, st, token := newM3Env(t, fake)
		engagement := seedActiveEngagement(t, st)
		threadID, action := newAssistantAction(t, st, domain.AssistantActionRunStart,
			domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "replay"},
			"run:new:"+engagement.ID)
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		first := decodeObject(t, data)
		resp, data = confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		second := decodeObject(t, data)
		require.Equal(t, first["result"], second["result"])
		require.Equal(t, domain.AssistantActionSucceeded, second["action"].(map[string]any)["status"])
		require.Len(t, fake.startCallsSnapshot(), 1)
	})

	t.Run("concurrent confirms execute once", func(t *testing.T) {
		blocking := &blockingRunController{
			fakeRunController: &fakeRunController{},
			started:           make(chan struct{}),
			release:           make(chan struct{}),
		}
		ts, st, token := newM3Env(t, blocking)
		engagement := seedActiveEngagement(t, st)
		threadID, action := newAssistantAction(t, st, domain.AssistantActionRunStart,
			domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "concurrent"},
			"run:new:"+engagement.ID)

		firstDone := make(chan rawAssistantActionResponse, 1)
		go func() {
			firstDone <- rawConfirmAction(ts, token, action.ID, threadID, action.PayloadHash)
		}()
		<-blocking.started
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_in_progress", errorCode(t, data))
		close(blocking.release)
		first := <-firstDone
		require.NoError(t, first.err)
		require.Equal(t, http.StatusOK, first.status, string(first.body))
		require.Len(t, blocking.fakeRunController.startCallsSnapshot(), 1)
	})
}

type blockingRunController struct {
	*fakeRunController
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingRunController) StartRun(ctx context.Context, engagementID, goal, origin, modelRouting string, budgetTokens ...int) (*domain.Run, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return b.fakeRunController.StartRun(ctx, engagementID, goal, origin, modelRouting)
}

func TestAssistantActionExecutorEngagementLifecycle(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})

	// create remains a draft with no scope rules.
	createThread, createAction := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{
			Name: "Draft Q1", Client: "Acme", Notes: "draft notes",
			Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentProduction,
			TraceCaptureMode: domain.TraceCaptureFull,
		}, "engagement:new:draft-q1")
	resp, data := confirmActionAPI(t, ts, token, createAction.ID, createThread, createAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	createEnvelope := decodeObject(t, data)
	createResult := createEnvelope["result"].(map[string]any)
	engagementID := createResult["engagement_id"].(string)
	require.Equal(t, "/engagements?id="+engagementID, createResult["ui_path"])
	engagement, err := st.GetEngagement(context.Background(), engagementID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, engagement.Status)
	require.Equal(t, "Draft Q1", engagement.Name)
	require.Equal(t, "draft notes", engagement.Notes)
	traceEvent := latestEvent(t, st, "engagement_trace_capture_changed")
	tracePayload := decodeObject(t, []byte(traceEvent.PayloadJSON))
	require.Equal(t, createAction.ID, tracePayload["action_id"])
	require.Equal(t, "full", tracePayload["new_mode"])
	rules, err := st.ListScopeRules(context.Background(), engagementID)
	require.NoError(t, err)
	require.Empty(t, rules)

	// partial update preserves omitted fields.
	existing := domain.Engagement{
		ID: uuid.NewString(), Name: "Original", Client: "Keep Client", ContractRef: "C-1",
		AuthorizedBy: "Alice", Notes: "keep notes", Status: domain.EngagementDraft,
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentProduction,
		ValidFrom: time.Now().UTC().Add(-time.Hour), ValidTo: time.Now().UTC().Add(time.Hour),
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	require.NoError(t, st.CreateEngagement(context.Background(), existing))
	name := "Renamed"
	updateThread, updateAction := newAssistantAction(t, st, domain.AssistantActionEngagementUpdate,
		domain.AssistantEngagementUpdatePayload{EngagementID: existing.ID, Name: &name},
		"engagement:"+existing.ID)
	resp, data = confirmActionAPI(t, ts, token, updateAction.ID, updateThread, updateAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated, err := st.GetEngagement(context.Background(), existing.ID)
	require.NoError(t, err)
	require.Equal(t, "Renamed", updated.Name)
	require.Equal(t, "Keep Client", updated.Client)
	require.Equal(t, "keep notes", updated.Notes)
	require.Equal(t, "Alice", updated.AuthorizedBy)

	// activate and archive run the shared status helpers.
	activateThread, activateAction := newAssistantAction(t, st, domain.AssistantActionEngagementActivate,
		domain.AssistantEngagementStatusPayload{EngagementID: existing.ID}, "engagement:"+existing.ID)
	resp, data = confirmActionAPI(t, ts, token, activateAction.ID, activateThread, activateAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated, err = st.GetEngagement(context.Background(), existing.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, updated.Status)

	archiveThread, archiveAction := newAssistantAction(t, st, domain.AssistantActionEngagementArchive,
		domain.AssistantEngagementStatusPayload{EngagementID: existing.ID}, "engagement:"+existing.ID)
	resp, data = confirmActionAPI(t, ts, token, archiveAction.ID, archiveThread, archiveAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	updated, err = st.GetEngagement(context.Background(), existing.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementArchived, updated.Status)

	// activation validation fails without changing the row.
	bad := domain.Engagement{
		ID: uuid.NewString(), Name: "Bad window", Status: domain.EngagementDraft,
		ValidFrom: time.Now().UTC().Add(time.Hour), ValidTo: time.Now().UTC().Add(-time.Hour),
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	require.NoError(t, st.CreateEngagement(context.Background(), bad))
	badThread, badAction := newAssistantAction(t, st, domain.AssistantActionEngagementActivate,
		domain.AssistantEngagementStatusPayload{EngagementID: bad.ID}, "engagement:"+bad.ID)
	resp, data = confirmActionAPI(t, ts, token, badAction.ID, badThread, badAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, badAction.ID)
	require.Equal(t, domain.AssistantActionFailed, failed.Status)
	require.Equal(t, "invalid_argument", failed.ErrorCode)
	require.NotContains(t, failed.ErrorMessage, "secret")
	unchanged, err := st.GetEngagement(context.Background(), bad.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, unchanged.Status)
}

func TestAssistantActionExecutorScope(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	engagement := seedActiveEngagement(t, st)

	addThread, addAction := newAssistantAction(t, st, domain.AssistantActionScopeAdd,
		domain.AssistantScopeAddPayload{EngagementID: engagement.ID, Type: "domain", Value: "example.com", Ports: "443", Note: "scope note"},
		"scope:"+engagement.ID+":domain:example.com:443")
	resp, data := confirmActionAPI(t, ts, token, addAction.ID, addThread, addAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	addResult := decodeObject(t, data)["result"].(map[string]any)
	ruleID := addResult["rule_id"].(string)
	require.NotEmpty(t, ruleID)
	require.Equal(t, "/engagements?id="+engagement.ID, addResult["ui_path"])
	rules, err := st.ListScopeRules(context.Background(), engagement.ID)
	require.NoError(t, err)
	require.Len(t, rules, 1)

	deleteThread, deleteAction := newAssistantAction(t, st, domain.AssistantActionScopeDelete,
		domain.AssistantScopeDeletePayload{EngagementID: engagement.ID, RuleID: ruleID},
		"scope-rule:"+ruleID)
	resp, data = confirmActionAPI(t, ts, token, deleteAction.ID, deleteThread, deleteAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	rules, err = st.ListScopeRules(context.Background(), engagement.ID)
	require.NoError(t, err)
	require.Empty(t, rules)

	// A rule deleted after proposal fails safely with no second side effect.
	rule := domain.ScopeRule{ID: uuid.NewString(), EngagementID: engagement.ID, Type: domain.ScopeDomain, Value: "gone.example", CreatedAt: time.Now().UTC()}
	require.NoError(t, st.AddScopeRule(context.Background(), rule))
	staleThread, staleAction := newAssistantAction(t, st, domain.AssistantActionScopeDelete,
		domain.AssistantScopeDeletePayload{EngagementID: engagement.ID, RuleID: rule.ID}, "scope-rule:"+rule.ID)
	require.NoError(t, st.DeleteScopeRule(context.Background(), rule.ID))
	resp, data = confirmActionAPI(t, ts, token, staleAction.ID, staleThread, staleAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	require.Equal(t, "not_found", storedAction(t, st, staleAction.ID).ErrorCode)

	// Invalid scope type fails before touching the store.
	badThread, badAction := newAssistantAction(t, st, domain.AssistantActionScopeAdd,
		domain.AssistantScopeAddPayload{EngagementID: engagement.ID, Type: "bogus", Value: "x"}, "scope:"+engagement.ID+":bogus:x:")
	resp, data = confirmActionAPI(t, ts, token, badAction.ID, badThread, badAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
}

func TestAssistantActionExecutorPolicyPartialMerge(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	engagement := seedActiveEngagement(t, st)
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: engagement.ID, ApprovalMode: domain.ApprovalModeStrict,
		PassiveSourcesEnabled: []string{"ct"}, AllowedPacksTools: []string{"nmap"},
		MaxRatePerMin: 42, AutoWebResearch: true, CVEWatchEnabled: true,
		DefaultBudgetTokens: 1234, LabProfiles: []string{},
		CampaignRulesJSON: "[]", CapsJSON: `{"max_hosts":10}`,
		StepUpClassesJSON: `["c2_listener"]`, AllowedCapabilitiesJSON: "[]",
		UpdatedAt: time.Now().UTC(),
	}))

	rate := 7
	threadID, action := newAssistantAction(t, st, domain.AssistantActionPolicyUpdate,
		domain.AssistantPolicyUpdatePayload{EngagementID: engagement.ID, MaxRatePerMin: &rate},
		"engagement:"+engagement.ID)
	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	policyRow, err := st.GetEngagementPolicy(context.Background(), engagement.ID)
	require.NoError(t, err)
	require.Equal(t, 7, policyRow.MaxRatePerMin)
	require.Equal(t, domain.ApprovalModeStrict, policyRow.ApprovalMode)
	require.True(t, policyRow.AutoWebResearch)
	require.Equal(t, 1234, policyRow.DefaultBudgetTokens)
	require.Equal(t, []string{"ct"}, policyRow.PassiveSourcesEnabled)
	require.Equal(t, `{"max_hosts":10}`, policyRow.CapsJSON)

	invalid := domain.ApprovalMode("bogus")
	badThread, badAction := newAssistantAction(t, st, domain.AssistantActionPolicyUpdate,
		domain.AssistantPolicyUpdatePayload{EngagementID: engagement.ID, ApprovalMode: &invalid},
		"engagement:"+engagement.ID)
	resp, data = confirmActionAPI(t, ts, token, badAction.ID, badThread, badAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, badAction.ID)
	require.Equal(t, "invalid_argument", failed.ErrorCode)
	after, err := st.GetEngagementPolicy(context.Background(), engagement.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalModeStrict, after.ApprovalMode)
	require.Equal(t, 7, after.MaxRatePerMin)
}

func TestAssistantActionExecutorRunAndReport(t *testing.T) {
	fake := &fakeRunController{reportJobID: "job-report-1"}
	ts, st, token := newM3Env(t, fake)
	engagement := seedActiveEngagement(t, st)

	runThread, runAction := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "assess target"}, "run:new:"+engagement.ID)
	resp, data := confirmActionAPI(t, ts, token, runAction.ID, runThread, runAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	runResult := decodeObject(t, data)["result"].(map[string]any)
	require.Equal(t, "fake-run", runResult["run_id"])
	require.Equal(t, engagement.ID, runResult["engagement_id"])
	calls := fake.startCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, domain.OriginSupervisor, calls[0].Origin)
	require.Equal(t, "assess target", calls[0].Goal)
	require.Equal(t, engagement.ID, calls[0].EngagementID)

	// Engine authorization failure is persisted as a sanitized failure.
	blockedThread, blockedAction := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "blocked"}, "run:new:blocked")
	fake.startErr = engine.ErrEngagementNotAuthorized
	resp, data = confirmActionAPI(t, ts, token, blockedAction.ID, blockedThread, blockedAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	require.Equal(t, "engagement_not_authorized", storedAction(t, st, blockedAction.ID).ErrorCode)
	fake.startErr = nil

	playThread, playAction := newAssistantAction(t, st, domain.AssistantActionPlaybookRun,
		domain.AssistantPlaybookRunPayload{EngagementID: engagement.ID, Playbook: "pb", Version: "1.0", Params: map[string]string{"target": "example.com"}},
		"playbook:"+engagement.ID+":pb:1.0")
	resp, data = confirmActionAPI(t, ts, token, playAction.ID, playThread, playAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	playResult := decodeObject(t, data)["result"].(map[string]any)
	require.Equal(t, "fake-playbook-run", playResult["run_id"])
	require.Equal(t, "fake-playbook-run-row", playResult["playbook_run_id"])
	plays := fake.playbookCallsSnapshot()
	require.Len(t, plays, 1)
	require.Equal(t, domain.OriginSupervisor, plays[0].Origin)
	require.JSONEq(t, `{"target":"example.com"}`, plays[0].ParamsJSON)

	// Invalid playbook params fail before the engine call.
	badPlayThread, badPlayAction := newAssistantAction(t, st, domain.AssistantActionPlaybookRun,
		domain.AssistantPlaybookRunPayload{EngagementID: engagement.ID, Playbook: "pb", Params: map[string]string{"api_key": "secret"}},
		"playbook:"+engagement.ID+":pb:")
	resp, data = confirmActionAPI(t, ts, token, badPlayAction.ID, badPlayThread, badPlayAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "invalid_playbook_params", storedAction(t, st, badPlayAction.ID).ErrorCode)
	require.Len(t, fake.playbookCallsSnapshot(), 1)

	run := seedRunRecord(t, st, engagement.ID, nil)
	reportThread, reportAction := newAssistantAction(t, st, domain.AssistantActionReportRequest,
		domain.AssistantReportRequestPayload{RunID: run.ID}, "report:"+run.ID)
	resp, data = confirmActionAPI(t, ts, token, reportAction.ID, reportThread, reportAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	reportResult := decodeObject(t, data)["result"].(map[string]any)
	require.Equal(t, run.ID, reportResult["run_id"])
	require.Equal(t, "job-report-1", reportResult["job_id"])
	require.Len(t, fake.reportCalls, 1)

	missingThread, missingAction := newAssistantAction(t, st, domain.AssistantActionReportRequest,
		domain.AssistantReportRequestPayload{RunID: uuid.NewString()}, "report:missing")
	resp, data = confirmActionAPI(t, ts, token, missingAction.ID, missingThread, missingAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "not_found", storedAction(t, st, missingAction.ID).ErrorCode)
	require.Len(t, fake.reportCalls, 1)
}

func TestAssistantActionExecutorRunControlAndCleanup(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	engagement := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, engagement.ID, nil)

	for _, control := range []string{"pause", "resume", "stop"} {
		threadID, action := newAssistantAction(t, st, domain.AssistantActionRunControl,
			domain.AssistantRunControlPayload{RunID: run.ID, Action: control, Reason: "operator request"},
			"run-control:"+run.ID+":"+control)
		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
		result := decodeObject(t, data)["result"].(map[string]any)
		require.Equal(t, run.ID, result["run_id"])
		require.NotEmpty(t, result["status"])
	}
	require.Equal(t, []string{run.ID}, fake.pauseCallsSnapshot())
	require.Equal(t, []string{run.ID}, fake.resumeCallsSnapshot())
	require.Equal(t, []string{run.ID}, fake.stopCallsSnapshot())

	invalidThread, invalidAction := newAssistantAction(t, st, domain.AssistantActionRunControl,
		domain.AssistantRunControlPayload{RunID: run.ID, Action: "delete"}, "run-control:"+run.ID+":delete")
	resp, data := confirmActionAPI(t, ts, token, invalidAction.ID, invalidThread, invalidAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "invalid_argument", storedAction(t, st, invalidAction.ID).ErrorCode)

	cleanupThread, cleanupAction := newAssistantAction(t, st, domain.AssistantActionCleanupPropose,
		domain.AssistantCleanupProposePayload{EngagementID: engagement.ID, RunID: run.ID, Reason: "cleanup"},
		"cleanup:"+run.ID)
	resp, data = confirmActionAPI(t, ts, token, cleanupAction.ID, cleanupThread, cleanupAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cleanupResult := decodeObject(t, data)["result"].(map[string]any)
	require.Equal(t, true, cleanupResult["acknowledged"])
	require.Equal(t, run.ID, cleanupResult["run_id"])
	require.Equal(t, engagement.ID, cleanupResult["engagement_id"])
	require.Empty(t, fake.sessionCallsSnapshot())

	other := seedActiveEngagement(t, st)
	mismatchThread, mismatchAction := newAssistantAction(t, st, domain.AssistantActionCleanupPropose,
		domain.AssistantCleanupProposePayload{EngagementID: other.ID, RunID: run.ID, Reason: "wrong linkage"},
		"cleanup:mismatch:"+run.ID)
	resp, data = confirmActionAPI(t, ts, token, mismatchAction.ID, mismatchThread, mismatchAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "invalid_argument", storedAction(t, st, mismatchAction.ID).ErrorCode)
}

func TestAssistantActionPlaybookCapFailure(t *testing.T) {
	fake := &fakeRunController{
		playbookRunErr: &policy.CapExceededError{Metric: "actions", Limit: 1, Value: 2},
	}
	ts, st, token := newM3Env(t, fake)
	engagement := seedActiveEngagement(t, st)
	threadID, action := newAssistantAction(t, st, domain.AssistantActionPlaybookRun,
		domain.AssistantPlaybookRunPayload{EngagementID: engagement.ID, Playbook: "pb"}, "playbook:"+engagement.ID+":pb:")
	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, action.ID)
	require.Equal(t, "cap_reached", failed.ErrorCode)
	require.Equal(t, "policy cap reached", failed.ErrorMessage)
}

func TestAssistantActionNoEngineAndAdvisoryOnly(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	engagement := seedActiveEngagement(t, st)

	runThread, runAction := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "needs engine"}, "run:new:"+engagement.ID)
	resp, data := confirmActionAPI(t, ts, token, runAction.ID, runThread, runAction.PayloadHash)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	require.Equal(t, domain.AssistantActionPending, storedAction(t, st, runAction.ID).Status)

	now := time.Now().UTC()
	expiredThread := assistantTestThread(t, st)
	expired := seedTypedAssistantActionAt(t, st, expiredThread, domain.AssistantActionRunStart,
		"run:new:expired", domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "expired"},
		now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	resp, data = confirmActionAPI(t, ts, token, expired.ID, expiredThread, expired.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_expired", errorCode(t, data))

	engThread, engAction := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "No engine draft", Environment: domain.EnvironmentLab}, "engagement:new:no-engine")
	resp, data = confirmActionAPI(t, ts, token, engAction.ID, engThread, engAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	run := seedRunRecord(t, st, engagement.ID, nil)
	cleanupThread, cleanupAction := newAssistantAction(t, st, domain.AssistantActionCleanupPropose,
		domain.AssistantCleanupProposePayload{EngagementID: engagement.ID, RunID: run.ID, Reason: "cleanup"},
		"cleanup:"+run.ID)
	resp, data = confirmActionAPI(t, ts, token, cleanupAction.ID, cleanupThread, cleanupAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
}

func TestAssistantActionSummaryAndStoredPayloadValidation(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	threadID, action := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Summary"}, "engagement:new:summary")
	_, err := st.DB().Exec(`UPDATE assistant_actions SET summary_json=? WHERE id=?`,
		`{"complete":false,"target":{"kind":"engagement","label":"x"}}`, action.ID)
	require.NoError(t, err)
	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, action.ID)
	require.Equal(t, domain.AssistantActionFailed, failed.Status)
	require.Equal(t, "invalid_argument", failed.ErrorCode)

	// A payload hash is verified against the stored bytes before execution.
	tamperThread, tamperAction := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Tamper"}, "engagement:new:tamper")
	_, err = st.DB().Exec(`UPDATE assistant_actions SET payload_json=? WHERE id=?`,
		`{"name":"tampered"}`, tamperAction.ID)
	require.NoError(t, err)
	resp, data = confirmActionAPI(t, ts, token, tamperAction.ID, tamperThread, tamperAction.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_stale", errorCode(t, data))
	require.Equal(t, domain.AssistantActionPending, storedAction(t, st, tamperAction.ID).Status)
}

func TestAssistantActionEventMetadataAndSanitizedFailure(t *testing.T) {
	fake := &fakeRunController{startErr: errors.New("open /tmp/rt-secret.db: SQL failure")}
	ts, st, token := newM3Env(t, fake)
	engagement := seedActiveEngagement(t, st)

	threadID, action := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "sensitive goal text"},
		"run:new:"+engagement.ID)
	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, action.ID)
	require.Equal(t, "internal_error", failed.ErrorCode)
	require.Equal(t, "internal server error", failed.ErrorMessage)
	require.NotContains(t, failed.ErrorMessage, "/tmp")

	statusEvent := latestEvent(t, st, "assistant_action")
	statusPayload := decodeObject(t, []byte(statusEvent.PayloadJSON))
	require.ElementsMatch(t, []string{"thread_id", "action_id", "action_type", "status"}, mapKeys(statusPayload))
	require.Equal(t, domain.AssistantActionFailed, statusPayload["status"])
	require.NotContains(t, statusEvent.PayloadJSON, "sensitive goal text")
	require.NotContains(t, statusEvent.PayloadJSON, "/tmp")

	failedEvent := latestEvent(t, st, "assistant_action_failed")
	failedPayload := decodeObject(t, []byte(failedEvent.PayloadJSON))
	require.ElementsMatch(t, []string{"thread_id", "action_id", "action_type", "error_code"}, mapKeys(failedPayload))
	require.Equal(t, "internal_error", failedPayload["error_code"])
	require.NotContains(t, failedEvent.PayloadJSON, "sensitive goal text")
	require.NotContains(t, failedEvent.PayloadJSON, "/tmp")

	// A successful engagement creation audit contains IDs only, never notes.
	createThread, createAction := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Audit draft", Notes: "notes must not be logged", Environment: domain.EnvironmentLab},
		"engagement:new:audit-draft")
	resp, data = confirmActionAPI(t, ts, token, createAction.ID, createThread, createAction.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	result := decodeObject(t, data)["result"].(map[string]any)
	successEvent := latestEvent(t, st, "assistant_action_succeeded")
	successPayload := decodeObject(t, []byte(successEvent.PayloadJSON))
	require.ElementsMatch(t, []string{"thread_id", "action_id", "action_type", "result_ids"}, mapKeys(successPayload))
	require.Equal(t, "engagement_id", mapKeys(successPayload["result_ids"].(map[string]any))[0])
	require.NotContains(t, successEvent.PayloadJSON, "notes must not be logged")
	require.NotContains(t, successEvent.PayloadJSON, createAction.PayloadHash)
	require.NotEmpty(t, result["engagement_id"])
}

func TestAssistantActionSSEStatusEvent(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	threadID, action := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "SSE draft", Environment: domain.EnvironmentLab}, "engagement:new:sse")

	events, err := st.ListEvents(context.Background(), nil, 0, 1)
	require.NoError(t, err)
	after := int64(0)
	if len(events) > 0 {
		after = events[len(events)-1].Seq
	}
	resp, cancel := openSSE(t, ts, fmt.Sprintf("/api/v1/assistant/threads/%s/events?after_seq=%d", threadID, after), token, nil)
	defer cancel()
	defer resp.Body.Close()
	ch := startSSEReader(resp.Body)
	confirmResp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusOK, confirmResp.StatusCode, string(data))
	var event domain.Event
	var payload map[string]any
	for i := 0; i < 3; i++ {
		frame := nextSSEFrame(t, ch, 2*time.Second)
		require.NoError(t, json.Unmarshal([]byte(frame.Data), &event))
		payload = nil
		require.NoError(t, json.Unmarshal([]byte(event.PayloadJSON), &payload))
		if event.Kind == "assistant_action" && payload["status"] == domain.AssistantActionSucceeded {
			break
		}
	}
	require.Equal(t, "assistant_action", event.Kind)
	require.Equal(t, threadID, payload["thread_id"])
	require.Equal(t, action.ID, payload["action_id"])
	require.Equal(t, domain.AssistantActionSucceeded, payload["status"])
	require.NotContains(t, event.PayloadJSON, action.PayloadHash)
}

func TestAssistantActionRevalidatesLiveAuthorizationAtConfirm(t *testing.T) {
	ts, st, token, _ := newAssistantActionStatefulEnv(t)

	t.Run("archived after proposal", func(t *testing.T) {
		engagement := seedActiveEngagement(t, st)
		runThread, runAction := newAssistantAction(t, st, domain.AssistantActionRunStart,
			domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "archived run"},
			"run:new:"+engagement.ID)
		playThread, playAction := newAssistantAction(t, st, domain.AssistantActionPlaybookRun,
			domain.AssistantPlaybookRunPayload{EngagementID: engagement.ID, Playbook: "pb", Version: "1.0", Params: map[string]string{"target": "example.com"}},
			"playbook:"+engagement.ID+":pb:1.0")

		current, err := st.GetEngagement(context.Background(), engagement.ID)
		require.NoError(t, err)
		current.Status = domain.EngagementArchived
		current.UpdatedAt = time.Now().UTC()
		require.NoError(t, st.UpdateEngagement(context.Background(), *current))

		for _, attempt := range []struct {
			thread  string
			action  domain.AssistantAction
			message string
		}{
			{runThread, runAction, "run"},
			{playThread, playAction, "playbook"},
		} {
			resp, data := confirmActionAPI(t, ts, token, attempt.action.ID, attempt.thread, attempt.action.PayloadHash)
			require.Equal(t, http.StatusConflict, resp.StatusCode, attempt.message+": "+string(data))
			require.Equal(t, "action_failed", errorCode(t, data))
			failed := storedAction(t, st, attempt.action.ID)
			require.Equal(t, domain.AssistantActionFailed, failed.Status)
			require.Equal(t, "engagement_not_authorized", failed.ErrorCode)
			require.Equal(t, "engagement is not active or authorization is invalid", failed.ErrorMessage)
		}

		runs, err := st.ListRunsByEngagement(context.Background(), engagement.ID)
		require.NoError(t, err)
		require.Empty(t, runs)
		playbookRuns, err := st.ListPlaybookRunsByEngagement(context.Background(), engagement.ID)
		require.NoError(t, err)
		require.Empty(t, playbookRuns)
	})

	t.Run("authorization window expired after proposal", func(t *testing.T) {
		engagement := seedActiveEngagement(t, st)
		threadID, action := newAssistantAction(t, st, domain.AssistantActionRunStart,
			domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "expired run"},
			"run:new:"+engagement.ID)

		current, err := st.GetEngagement(context.Background(), engagement.ID)
		require.NoError(t, err)
		current.ValidTo = time.Now().UTC().Add(-time.Hour)
		current.UpdatedAt = time.Now().UTC()
		require.NoError(t, st.UpdateEngagement(context.Background(), *current))

		resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
		require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
		require.Equal(t, "action_failed", errorCode(t, data))
		failed := storedAction(t, st, action.ID)
		require.Equal(t, "engagement_not_authorized", failed.ErrorCode)
		runs, err := st.ListRunsByEngagement(context.Background(), engagement.ID)
		require.NoError(t, err)
		require.Empty(t, runs)
	})
}

func TestAssistantActionPolicyRevalidatesLiveCapsAtConfirm(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	engagement := seedActiveEngagement(t, st)

	settings := defaultRateLimitSettings()
	settings.DefaultL3PacketsPerSecond = 1000
	require.NoError(t, st.UpsertRateLimitSettings(context.Background(), settings))
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: engagement.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		MaxRatePerMin: 42, LabProfiles: []string{},
		UpdatedAt: time.Now().UTC(),
	}))

	packets := 500
	threadID, action := newAssistantAction(t, st, domain.AssistantActionPolicyUpdate,
		domain.AssistantPolicyUpdatePayload{EngagementID: engagement.ID, L3MaxPacketsPerSecond: &packets},
		"engagement:"+engagement.ID)

	settings.DefaultL3PacketsPerSecond = 200
	require.NoError(t, st.UpsertRateLimitSettings(context.Background(), settings))

	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, action.ID)
	require.Equal(t, domain.AssistantActionFailed, failed.Status)
	require.Equal(t, "invalid_argument", failed.ErrorCode)
	require.Equal(t, "action validation failed", failed.ErrorMessage)
	require.NotContains(t, failed.ErrorMessage, "500")

	after, err := st.GetEngagementPolicy(context.Background(), engagement.ID)
	require.NoError(t, err)
	require.Equal(t, 42, after.MaxRatePerMin)
	require.Equal(t, 0, after.L3MaxPacketsPerSecond)
}

func TestAssistantActionValidationFailureDoesNotEchoPayload(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	engagement := seedActiveEngagement(t, st)
	secretProfile := "secret-profile-name"
	threadID, action := newAssistantAction(t, st, domain.AssistantActionPolicyUpdate,
		domain.AssistantPolicyUpdatePayload{EngagementID: engagement.ID, LabProfiles: &[]string{secretProfile}},
		"engagement:"+engagement.ID)

	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "action_failed", errorCode(t, data))
	failed := storedAction(t, st, action.ID)
	require.Equal(t, "invalid_argument", failed.ErrorCode)
	require.Equal(t, "action validation failed", failed.ErrorMessage)
	require.NotContains(t, failed.ErrorMessage, secretProfile)
	event := latestEvent(t, st, "assistant_action_failed")
	require.NotContains(t, event.PayloadJSON, secretProfile)
}

func TestAssistantActionPartialMergeFetchesCurrentRow(t *testing.T) {
	_, st, _ := newM3Env(t, nil)
	srv := &Server{deps: Deps{Store: st, Now: func() time.Time { return time.Now().UTC() }}}
	ctx := context.Background()

	engagement := domain.Engagement{
		ID: uuid.NewString(), Name: "Original", Client: "old client", Notes: "old notes",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentProduction,
		ValidFrom: time.Now().UTC().Add(-time.Hour), ValidTo: time.Now().UTC().Add(time.Hour),
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	require.NoError(t, st.CreateEngagement(ctx, engagement))
	current, err := st.GetEngagement(ctx, engagement.ID)
	require.NoError(t, err)
	current.Client = "concurrent client"
	current.Notes = "concurrent notes"
	require.NoError(t, st.UpdateEngagement(ctx, *current))

	name := "Renamed"
	updated, err := srv.updateEngagementRecordPartial(ctx, engagement.ID, engagementUpdatePatch{Name: &name})
	require.NoError(t, err)
	require.Equal(t, "Renamed", updated.Name)
	require.Equal(t, "concurrent client", updated.Client)
	require.Equal(t, "concurrent notes", updated.Notes)

	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engagement.ID, ApprovalMode: domain.ApprovalModeRiskBased,
		MaxRatePerMin: 42, LabProfiles: []string{}, UpdatedAt: time.Now().UTC(),
	}))
	currentPolicy, err := st.GetEngagementPolicy(ctx, engagement.ID)
	require.NoError(t, err)
	currentPolicy.AutoWebResearch = true
	require.NoError(t, st.UpsertEngagementPolicy(ctx, *currentPolicy))

	rate := 7
	policyRow, err := srv.applyAssistantPolicyUpdate(ctx, engagement.ID,
		domain.AssistantPolicyUpdatePayload{EngagementID: engagement.ID, MaxRatePerMin: &rate})
	require.NoError(t, err)
	require.Equal(t, 7, policyRow.MaxRatePerMin)
	require.True(t, policyRow.AutoWebResearch)
}

func TestAssistantActionFinishConflictMapsToActionNotPending(t *testing.T) {
	blocking := &blockingRunController{
		fakeRunController: &fakeRunController{},
		started:           make(chan struct{}),
		release:           make(chan struct{}),
	}
	ts, st, token := newM3Env(t, blocking)
	engagement := seedActiveEngagement(t, st)
	threadID, action := newAssistantAction(t, st, domain.AssistantActionRunStart,
		domain.AssistantRunStartPayload{EngagementID: engagement.ID, Goal: "finish conflict"},
		"run:new:"+engagement.ID)

	done := make(chan rawAssistantActionResponse, 1)
	go func() {
		done <- rawConfirmAction(ts, token, action.ID, threadID, action.PayloadHash)
	}()
	<-blocking.started
	_, err := st.DB().Exec(`UPDATE assistant_actions SET status=?, error_code=?, error_message=? WHERE id=?`,
		domain.AssistantActionFailed, "interrupted", "interrupted", action.ID)
	require.NoError(t, err)
	close(blocking.release)
	result := <-done
	require.NoError(t, result.err)
	require.Equal(t, http.StatusConflict, result.status, string(result.body))
	require.Equal(t, "action_not_pending", errorCode(t, result.body))
}

func TestAssistantActionPlaybookRequiresPlaybookService(t *testing.T) {
	_, st, token := newM3Env(t, &fakeRunController{})
	fake := &fakeRunController{}
	ts := newAssistantActionServer(t, st, token, fake, nil)
	engagement := seedActiveEngagement(t, st)
	threadID, action := newAssistantAction(t, st, domain.AssistantActionPlaybookRun,
		domain.AssistantPlaybookRunPayload{EngagementID: engagement.ID, Playbook: "pb", Params: map[string]string{"target": "example.com"}},
		"playbook:"+engagement.ID+":pb:")

	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	require.Equal(t, domain.AssistantActionPending, storedAction(t, st, action.ID).Status)

	srv := &Server{deps: Deps{Store: st, Engine: fake, Now: func() time.Time { return time.Now().UTC() }}}
	result, code, message := srv.executeAssistantAction(context.Background(), action)
	require.Nil(t, result)
	require.Equal(t, "unavailable", code)
	require.Equal(t, "playbook service is not configured", message)
	require.Len(t, fake.playbookCallsSnapshot(), 0)
}

func TestAssistantActionConfirmEnqueuesContinuation(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	threadID, action := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Acme Q1", Environment: domain.EnvironmentLab}, "engagement:new:acme-q1")

	resp, data := confirmActionAPI(t, ts, token, action.ID, threadID, action.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// A confirmed action kicks off the automatic follow-up assistant turn.
	calls := fake.continuationCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, threadID, calls[0].ThreadID)
	require.Equal(t, action.ID, calls[0].ActionID)
	require.Contains(t, calls[0].Note, domain.AssistantActionEngagementCreate)
	require.NotEmpty(t, calls[0].Note)

	// Rejecting an action must not continue the conversation.
	_, rejAction := newAssistantAction(t, st, domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Beta"}, "engagement:new:beta")
	rresp, rdata := rejectActionAPI(t, ts, token, rejAction.ID, rejAction.ThreadID, "not now")
	require.Equal(t, http.StatusOK, rresp.StatusCode, string(rdata))
	require.Len(t, fake.continuationCallsSnapshot(), 1)
}
