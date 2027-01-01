package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type startRunCall struct {
	EngagementID string
	Goal         string
	Origin       string
	ModelRouting string
	Budget       int
}

type assistantContinuationCall struct {
	ThreadID string
	ActionID string
	Note     string
}

type enqueueSupervisorCall struct {
	ThreadID  string
	MessageID string
}

type sessionOpCall struct {
	Op engine.SessionOpPayload
}

type startPlaybookRunCall struct {
	EngagementID string
	Playbook     string
	Version      string
	ParamsJSON   string
	Origin       string
}

// fakeRunController records calls from the API and returns configured results.
type fakeRunController struct {
	mu sync.Mutex

	startCalls        []startRunCall
	playbookCalls     []startPlaybookRunCall
	pauseCalls        []string
	resumeCalls       []string
	stopCalls         []string
	enqueueCalls      []enqueueSupervisorCall
	assistantCalls    []enqueueSupervisorCall
	continuationCalls []assistantContinuationCall
	reportCalls       []string
	pocReplayCalls    []poc.POCReplayPayload
	sessionCalls      []sessionOpCall

	startResult    *domain.Run
	startErr       error
	playbookRunID  string
	playbookRunErr error
	pauseErr       error
	resumeErr      error
	stopErr        error
	jobID          string
	enqueueErr     error
	assistantErr   error
	reportErr      error
	reportJobID    string
	pocReplayErr   error
	pocReplayJobID string
	retestResult   engine.RetestResult
	retestErr      error
}

func (f *fakeRunController) RetestFinding(_ context.Context, _ string) (engine.RetestResult, error) {
	return f.retestResult, f.retestErr
}

func (f *fakeRunController) StartRun(_ context.Context, engagementID, goal, origin, modelRouting string, budgetTokens ...int) (*domain.Run, error) {
	budget := 0
	if len(budgetTokens) > 0 {
		budget = budgetTokens[0]
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls = append(f.startCalls, startRunCall{
		EngagementID: engagementID, Goal: goal, Origin: origin, ModelRouting: modelRouting, Budget: budget,
	})
	if f.startErr != nil {
		return nil, f.startErr
	}
	if f.startResult != nil {
		return f.startResult, nil
	}
	return &domain.Run{
		ID: "fake-run", EngagementID: engagementID, Goal: goal, Origin: origin,
		Status: domain.RunQueued, ModelRoutingJSON: modelRouting, BudgetTokens: budget, CreatedAt: time.Now().UTC(),
	}, nil
}

func (f *fakeRunController) StartPlaybookRun(_ context.Context, engagementID, playbookName, version, paramsJSON, origin string) (*domain.Run, *domain.PlaybookRun, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.playbookCalls = append(f.playbookCalls, startPlaybookRunCall{
		EngagementID: engagementID, Playbook: playbookName, Version: version,
		ParamsJSON: paramsJSON, Origin: origin,
	})
	if f.playbookRunErr != nil {
		return nil, nil, f.playbookRunErr
	}
	run := &domain.Run{
		ID: "fake-playbook-run", EngagementID: engagementID, Goal: playbookName,
		Origin: origin, Status: domain.RunQueued, ModelRoutingJSON: "{}", CreatedAt: time.Now().UTC(),
	}
	if f.startResult != nil && f.startResult.ID != "" {
		run = f.startResult
	}
	playbookRunID := f.playbookRunID
	if playbookRunID == "" {
		playbookRunID = "fake-playbook-run-row"
	}
	return run, &domain.PlaybookRun{
		ID: playbookRunID, RunID: run.ID, EngagementID: engagementID,
		Status: domain.PlaybookRunPending,
	}, nil
}

func (f *fakeRunController) playbookCallsSnapshot() []startPlaybookRunCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]startPlaybookRunCall(nil), f.playbookCalls...)
}

func (f *fakeRunController) PauseRun(_ context.Context, runID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pauseCalls = append(f.pauseCalls, runID)
	return f.pauseErr
}

func (f *fakeRunController) ResumeRun(_ context.Context, runID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resumeCalls = append(f.resumeCalls, runID)
	return f.resumeErr
}

func (f *fakeRunController) StopRun(_ context.Context, runID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls = append(f.stopCalls, runID)
	return f.stopErr
}

func (f *fakeRunController) EnqueueSupervisorTurn(_ context.Context, threadID, messageID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enqueueCalls = append(f.enqueueCalls, enqueueSupervisorCall{ThreadID: threadID, MessageID: messageID})
	if f.enqueueErr != nil {
		return "", f.enqueueErr
	}
	if f.jobID == "" {
		return "job-fake", nil
	}
	return f.jobID, nil
}

func (f *fakeRunController) EnqueueAssistantTurn(_ context.Context, threadID, messageID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assistantCalls = append(f.assistantCalls, enqueueSupervisorCall{ThreadID: threadID, MessageID: messageID})
	if f.assistantErr != nil {
		return "", f.assistantErr
	}
	if f.jobID == "" {
		return "job-assistant-fake", nil
	}
	return f.jobID, nil
}

func (f *fakeRunController) EnqueueAssistantContinuation(_ context.Context, threadID, actionID, note string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.continuationCalls = append(f.continuationCalls, assistantContinuationCall{ThreadID: threadID, ActionID: actionID, Note: note})
	if f.assistantErr != nil {
		return "", f.assistantErr
	}
	if f.jobID == "" {
		return "job-continue-fake", nil
	}
	return f.jobID, nil
}

func (f *fakeRunController) continuationCallsSnapshot() []assistantContinuationCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]assistantContinuationCall(nil), f.continuationCalls...)
}

func (f *fakeRunController) EnqueueReport(_ context.Context, runID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reportCalls = append(f.reportCalls, runID)
	if f.reportErr != nil {
		return "", f.reportErr
	}
	if f.reportJobID == "" {
		return "job-report-fake", nil
	}
	return f.reportJobID, nil
}

func (f *fakeRunController) assistantCallsSnapshot() []enqueueSupervisorCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]enqueueSupervisorCall(nil), f.assistantCalls...)
}

func (f *fakeRunController) EnqueueSessionOp(_ context.Context, op engine.SessionOpPayload) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessionCalls = append(f.sessionCalls, sessionOpCall{Op: op})
	if f.enqueueErr != nil {
		return "", f.enqueueErr
	}
	if f.jobID == "" {
		return "job-session-fake", nil
	}
	return f.jobID, nil
}

func (f *fakeRunController) sessionCallsSnapshot() []sessionOpCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sessionOpCall(nil), f.sessionCalls...)
}

func (f *fakeRunController) startCallsSnapshot() []startRunCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]startRunCall(nil), f.startCalls...)
}

func (f *fakeRunController) resumeCallsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.resumeCalls...)
}

func (f *fakeRunController) enqueueCallsSnapshot() []enqueueSupervisorCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]enqueueSupervisorCall(nil), f.enqueueCalls...)
}

func (f *fakeRunController) pauseCallsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.pauseCalls...)
}

func (f *fakeRunController) stopCallsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.stopCalls...)
}

func newM3Env(t *testing.T, eng RunController) (*httptest.Server, *store.Store, string) {
	return newM3EnvWithClock(t, eng, nil)
}

func newM3EnvWithClock(t *testing.T, eng RunController, now func() time.Time) (*httptest.Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: now}
	srv := New(Deps{
		Store: st, Sealer: sealer, Auth: NewAuth(token), Artifacts: art, Engine: eng, Now: now,
		Vault:     vaultSvc,
		Verify:    &verify.Service{Store: st, Now: now},
		Approvals: &approval.Service{Store: st, Now: now},
		Caps:      &policy.CapTracker{Store: st, Now: now},
		Playbooks: playbooks.NewService(st, now),
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token
}

func seedActiveEngagement(t *testing.T, st *store.Store) domain.Engagement {
	t.Helper()
	now := time.Now().UTC()
	e := domain.Engagement{
		ID:        uuid.NewString(),
		Name:      "M3 active engagement",
		Client:    "Acme",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour),
		ValidTo:   now.Add(time.Hour),
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), e))
	return e
}

func seedRunRecord(t *testing.T, st *store.Store, engagementID string, mutate func(*domain.Run)) domain.Run {
	t.Helper()
	now := time.Now().UTC()
	r := domain.Run{
		ID:               uuid.NewString(),
		EngagementID:     engagementID,
		Goal:             "assess the target",
		Origin:           domain.OriginAPI,
		Status:           domain.RunQueued,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
	}
	if mutate != nil {
		mutate(&r)
	}
	require.NoError(t, st.CreateRun(context.Background(), r))
	return r
}

func createThreadViaAPI(t *testing.T, ts *httptest.Server, token, engagementID, title string) map[string]any {
	t.Helper()
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engagementID+"/threads", token, map[string]any{"title": title})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	return decodeObject(t, data)
}

func TestM3RoutesRequireAuth(t *testing.T) {
	ts, _, _ := newM3Env(t, nil)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/engagements/some-id/threads"},
		{http.MethodGet, "/api/v1/engagements/some-id/threads"},
		{http.MethodPost, "/api/v1/engagements/some-id/runs"},
		{http.MethodPost, "/api/v1/supervisor/threads"},
		{http.MethodGet, "/api/v1/supervisor/threads/some-id/messages"},
		{http.MethodPost, "/api/v1/supervisor/threads/some-id/messages"},
		{http.MethodGet, "/api/v1/supervisor/threads/some-id/events"},
		{http.MethodGet, "/api/v1/runs?engagement_id=some-id"},
		{http.MethodGet, "/api/v1/runs/some-id"},
		{http.MethodPost, "/api/v1/runs/some-id/pause"},
		{http.MethodPost, "/api/v1/runs/some-id/resume"},
		{http.MethodPost, "/api/v1/runs/some-id/stop"},
		{http.MethodGet, "/api/v1/runs/some-id/nodes"},
		{http.MethodGet, "/api/v1/runs/some-id/edges"},
		{http.MethodGet, "/api/v1/runs/some-id/graph"},
		{http.MethodGet, "/api/v1/runs/some-id/graph-snapshots"},
		{http.MethodGet, "/api/v1/runs/some-id/case-items"},
		{http.MethodGet, "/api/v1/runs/some-id/report"},
		{http.MethodGet, "/api/v1/runs/some-id/events"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, ts.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestSupervisorThreadRoutes(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	eng := seedActiveEngagement(t, st)

	// Missing engagement -> 404.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/missing/threads", token, map[string]any{"title": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/missing/threads", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Empty list starts as [].
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.NotNil(t, list.Data)
	require.Empty(t, list.Data)

	// Create with title (trimmed).
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, map[string]any{"title": "  Initial chat  "})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	require.ElementsMatch(t, []string{"id", "engagement_id", "title", "created_at", "updated_at"}, mapKeys(created))
	require.NotEmpty(t, created["id"])
	require.Equal(t, eng.ID, created["engagement_id"])
	require.Equal(t, "Initial chat", created["title"])
	_, err := time.Parse(time.RFC3339, created["created_at"].(string))
	require.NoError(t, err)
	_, err = time.Parse(time.RFC3339, created["updated_at"].(string))
	require.NoError(t, err)

	// Create with an empty body is allowed; unknown fields are rejected.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	emptyTitle := decodeObject(t, data)
	require.Equal(t, "", emptyTitle["title"])
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, map[string]any{"bogus": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	// List returns both threads.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)
	require.Equal(t, created["id"], list.Data[0]["id"])
	require.Equal(t, "Initial chat", list.Data[0]["title"])
	require.Equal(t, "", list.Data[1]["title"])
}

func TestCreateSupervisorThreadFromBodyRoute(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)

	// Auth is required.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads", "", map[string]any{"engagement_id": eng.ID})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, string(data))
	require.Equal(t, "unauthorized", errorCode(t, data))

	// Valid create with title (trimmed).
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads", token, map[string]any{
		"engagement_id": eng.ID,
		"title":         "  Global chat  ",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	require.ElementsMatch(t, []string{"id", "engagement_id", "title", "created_at", "updated_at"}, mapKeys(created))
	require.NotEmpty(t, created["id"])
	require.Equal(t, eng.ID, created["engagement_id"])
	require.Equal(t, "Global chat", created["title"])
	stored, err := st.GetSupervisorThread(context.Background(), created["id"].(string))
	require.NoError(t, err)
	require.Equal(t, eng.ID, stored.EngagementID)
	require.Equal(t, "Global chat", stored.Title)

	// Title is optional.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads", token, map[string]any{"engagement_id": eng.ID})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.Equal(t, "", decodeObject(t, data)["title"])

	// The thread is listed under the engagement.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)

	// Missing engagement -> 404.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads", token, map[string]any{"engagement_id": "missing"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Validation: missing/blank engagement_id, unknown fields, malformed body.
	badBodies := []any{
		nil,
		map[string]any{},
		map[string]any{"engagement_id": ""},
		map[string]any{"engagement_id": "   "},
		map[string]any{"engagement_id": eng.ID, "bogus": true},
		map[string]any{"engagement_id": 123},
	}
	for i, body := range badBodies {
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "case %d: %s", i, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	// No extra thread was created by failed requests.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)
}

func TestSupervisorMessageRoutes(t *testing.T) {
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var tick int64
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		tick++
		return base.Add(time.Duration(tick) * time.Second)
	}
	fake := &fakeRunController{jobID: "job-sup-1"}
	ts, st, token := newM3EnvWithClock(t, fake, clock)
	eng := seedActiveEngagement(t, st)
	thread := createThreadViaAPI(t, ts, token, eng.ID, "Chat")
	threadID := thread["id"].(string)

	// Empty message list.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.NotNil(t, list.Data)
	require.Empty(t, list.Data)

	// Post message with object content.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, map[string]any{
		"content": map[string]any{"text": "  please check example.com  "},
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted := decodeObject(t, data)
	require.ElementsMatch(t, []string{"message", "job_id"}, mapKeys(accepted))
	require.Equal(t, "job-sup-1", accepted["job_id"])
	msg, ok := accepted["message"].(map[string]any)
	require.True(t, ok)
	require.ElementsMatch(t, []string{"id", "thread_id", "role", "content_json", "agent_run_id", "usage_record_id", "created_at", "feedback_rating"}, mapKeys(msg))
	require.NotEmpty(t, msg["id"])
	require.Equal(t, threadID, msg["thread_id"])
	require.Equal(t, "operator", msg["role"])
	content, ok := msg["content_json"].(map[string]any)
	require.True(t, ok, "content_json should be parsed JSON")
	require.Equal(t, "please check example.com", content["text"])
	_, err := time.Parse(time.RFC3339, msg["created_at"].(string))
	require.NoError(t, err)
	calls := fake.enqueueCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, enqueueSupervisorCall{ThreadID: threadID, MessageID: msg["id"].(string)}, calls[0])

	// Post message with plain string content.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, map[string]any{
		"content": "follow up",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted = decodeObject(t, data)
	msg2 := accepted["message"].(map[string]any)
	content2 := msg2["content_json"].(map[string]any)
	require.Equal(t, "follow up", content2["text"])
	calls = fake.enqueueCallsSnapshot()
	require.Len(t, calls, 2)
	require.Equal(t, msg2["id"].(string), calls[1].MessageID)

	// List returns ascending messages with parsed content.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)
	require.Equal(t, msg["id"], list.Data[0]["id"])
	require.Equal(t, msg2["id"], list.Data[1]["id"])
	require.Equal(t, "please check example.com", list.Data[0]["content_json"].(map[string]any)["text"])
	require.Equal(t, "follow up", list.Data[1]["content_json"].(map[string]any)["text"])

	// Validation errors.
	badBodies := []any{
		map[string]any{},
		map[string]any{"content": ""},
		map[string]any{"content": "   "},
		map[string]any{"content": map[string]any{"text": "   "}},
		map[string]any{"content": map[string]any{}},
		map[string]any{"content": 123},
		map[string]any{"content": true},
		map[string]any{"content": "ok", "bogus": 1},
	}
	for i, body := range badBodies {
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "case %d: %s", i, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	require.Len(t, fake.enqueueCallsSnapshot(), 2)

	// Missing thread -> 404 for list and post (and no enqueue occurs).
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/supervisor/threads/missing/messages", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/missing/messages", token, map[string]any{"content": "hello"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
	require.Len(t, fake.enqueueCallsSnapshot(), 2)

	// Engine enqueue failure surfaces as 500 after the message is persisted.
	fake.mu.Lock()
	fake.enqueueErr = errors.New("queue unavailable")
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, map[string]any{"content": "third"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Equal(t, "internal server error", errorMessage(t, data))
	stored, err := st.ListSupervisorMessages(context.Background(), threadID, 200)
	require.NoError(t, err)
	require.Len(t, stored, 3)

	// Operator messages append supervisor_message events carrying thread_id,
	// message_id and role so thread SSE consumers observe them.
	events, err := st.ListEvents(context.Background(), nil, 0, 100)
	require.NoError(t, err)
	var supervisorMessages []domain.Event
	for _, ev := range events {
		if ev.Kind == "supervisor_message" {
			supervisorMessages = append(supervisorMessages, ev)
		}
	}
	require.Len(t, supervisorMessages, 3)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(supervisorMessages[1].PayloadJSON), &payload))
	require.Equal(t, threadID, payload["thread_id"])
	require.Equal(t, msg2["id"], payload["message_id"])
	require.Equal(t, "operator", payload["role"])
	require.Equal(t, domain.EventActorOperator, supervisorMessages[1].ActorType)
	require.Nil(t, supervisorMessages[1].RunID)
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestSupervisorRoutesWithoutEngine(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)

	// Thread creation and reads work from the store without an engine.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, map[string]any{"title": "No engine"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	threadID := decodeObject(t, data)["id"].(string)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/engagements/"+eng.ID+"/threads", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	// Posting a message requires the engine and must not persist when missing.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, map[string]any{"content": "hello"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	stored, err := st.ListSupervisorMessages(context.Background(), threadID, 200)
	require.NoError(t, err)
	require.Empty(t, stored)
}

func TestRunCreateRoute(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	eng := seedActiveEngagement(t, st)
	now := time.Now().UTC()
	fake.startResult = &domain.Run{
		ID:               "run-created",
		EngagementID:     eng.ID,
		Goal:             "assess example.com",
		Origin:           domain.OriginAPI,
		Status:           domain.RunQueued,
		BudgetTokens:     5000,
		ModelRoutingJSON: `{"default":{"model":"m1"}}`,
		CreatedAt:        now,
	}

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{
		"goal": "  assess example.com  ",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	require.ElementsMatch(t, []string{
		"id", "engagement_id", "goal", "origin", "status", "pause_requested",
		"stop_requested", "checkpoint_id", "budget_tokens", "model_routing",
		"error", "created_at", "started_at", "ended_at",
	}, mapKeys(created))
	require.Equal(t, "run-created", created["id"])
	require.Equal(t, eng.ID, created["engagement_id"])
	require.Equal(t, "assess example.com", created["goal"])
	require.Equal(t, "api", created["origin"])
	require.Equal(t, "queued", created["status"])
	require.Equal(t, false, created["pause_requested"])
	require.Equal(t, false, created["stop_requested"])
	require.EqualValues(t, 5000, created["budget_tokens"])
	require.Equal(t, map[string]any{"default": map[string]any{"model": "m1"}}, created["model_routing"])
	_, err := time.Parse(time.RFC3339, created["created_at"].(string))
	require.NoError(t, err)

	calls := fake.startCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, startRunCall{EngagementID: eng.ID, Goal: "assess example.com", Origin: "api", ModelRouting: ""}, calls[0])

	// model_routing as a JSON object.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{
		"goal": "second",
		"model_routing": map[string]any{
			"planner": map[string]any{"provider_profile_id": "p1", "model": "m2"},
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	// model_routing as a JSON string containing an object.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{
		"goal":          "third",
		"model_routing": `{"default":{"model":"m3"}}`,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))

	calls = fake.startCallsSnapshot()
	require.Len(t, calls, 3)
	var routingObj map[string]any
	require.NoError(t, json.Unmarshal([]byte(calls[1].ModelRouting), &routingObj))
	require.Equal(t, "m2", routingObj["planner"].(map[string]any)["model"])
	var routingObj2 map[string]any
	require.NoError(t, json.Unmarshal([]byte(calls[2].ModelRouting), &routingObj2))
	require.Equal(t, "m3", routingObj2["default"].(map[string]any)["model"])

	// Validation errors never reach the engine.
	badBodies := []any{
		map[string]any{},
		map[string]any{"goal": "   "},
		map[string]any{"goal": "x", "model_routing": []any{"a"}},
		map[string]any{"goal": "x", "model_routing": "not json"},
		map[string]any{"goal": "x", "model_routing": map[string]any{"bad": true}, "bogus": 1},
	}
	for i, body := range badBodies {
		resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "case %d: %s", i, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
	require.Len(t, fake.startCallsSnapshot(), 3)

	// Engine errors map to store sentinels.
	fake.mu.Lock()
	fake.startErr = store.ErrNotFound
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{"goal": "g"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	fake.mu.Lock()
	fake.startErr = fmt.Errorf("%w: run conflict", store.ErrConflict)
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{"goal": "g"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	// The engine's not-authorized sentinel maps to 409 with a stable code and
	// message (not 500 and no raw error echo).
	fake.mu.Lock()
	fake.startErr = fmt.Errorf("%w: %q", engine.ErrEngagementNotAuthorized, eng.ID)
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{"goal": "g"})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "engagement_not_authorized", errorCode(t, data))
	require.Equal(t, "engagement is not active or authorization is invalid", errorMessage(t, data))

	// Unexpected engine errors map to 500 with a static generic message and do
	// not echo raw internal error text.
	fake.mu.Lock()
	fake.startErr = errors.New("boom secret internal detail")
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{"goal": "g"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.Equal(t, "internal server error", errorMessage(t, data))
	require.NotContains(t, string(data), "boom")
}

func errorMessage(t *testing.T, data []byte) string {
	t.Helper()
	var env struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(data, &env), string(data))
	return env.Error.Message
}

func TestCreateRunWithoutEngine(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{"goal": "assess"})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	runs, err := st.ListRunsByEngagement(context.Background(), eng.ID)
	require.NoError(t, err)
	require.Empty(t, runs)
}

func TestRunListAndGetRoutes(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	t0 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	r1 := seedRunRecord(t, st, eng.ID, func(r *domain.Run) {
		r.ID = "run-first"
		r.Goal = "first goal"
		r.CreatedAt = t0
	})
	r2 := seedRunRecord(t, st, eng.ID, func(r *domain.Run) {
		r.ID = "run-second"
		r.Goal = "second goal"
		r.Status = domain.RunPaused
		r.PauseRequested = true
		r.ModelRoutingJSON = `{"default":{"model":"m2"}}`
		r.CreatedAt = t0.Add(time.Minute)
	})
	_ = r1
	_ = r2

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs?engagement_id="+eng.ID, token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 2)
	require.Equal(t, "run-first", list.Data[0]["id"])
	require.Equal(t, "second goal", list.Data[1]["goal"])
	require.Equal(t, "paused", list.Data[1]["status"])
	require.Equal(t, true, list.Data[1]["pause_requested"])
	require.Equal(t, map[string]any{"default": map[string]any{"model": "m2"}}, list.Data[1]["model_routing"])

	// Missing engagement_id -> 400.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs", token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	// Unknown engagement -> 404.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs?engagement_id=missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	// Get by id.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/run-first", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	got := decodeObject(t, data)
	require.Equal(t, "run-first", got["id"])
	require.Equal(t, "first goal", got["goal"])
	require.Equal(t, "queued", got["status"])
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
}

func TestRunControlRoutes(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, func(r *domain.Run) { r.Status = domain.RunPaused })

	// Pause / resume / stop dispatch to the engine and return the refreshed run.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/pause", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "paused", decodeObject(t, data)["status"])
	require.Equal(t, []string{run.ID}, fake.pauseCallsSnapshot())

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/resume", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []string{run.ID}, fake.resumeCallsSnapshot())

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/stop", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []string{run.ID}, fake.stopCallsSnapshot())

	// Conflict maps to 409; not found maps to 404.
	fake.mu.Lock()
	fake.pauseErr = fmt.Errorf("%w: run %s is paused", store.ErrConflict, run.ID)
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/pause", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	fake.mu.Lock()
	fake.stopErr = store.ErrNotFound
	fake.mu.Unlock()
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/missing/stop", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
}

func TestRunControlWithoutEngine(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	for _, action := range []string{"pause", "resume", "stop"} {
		resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+run.ID+"/"+action, token, nil)
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, action+": "+string(data))
		require.Equal(t, "unavailable", errorCode(t, data))
	}
}

func TestRunGraphAndSnapshotRoutes(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	n1 := domain.Node{
		ID: "node-plan", RunID: run.ID, Type: domain.NodePlan, AgentRole: "planner",
		Status: domain.NodeDone, Title: "Plan", InputJSON: `{"goal":"g"}`, OutputJSON: `{}`,
		Attempts: 1, CreatedAt: t0, UpdatedAt: t0,
	}
	n2 := domain.Node{
		ID: "node-recon", RunID: run.ID, Type: domain.NodeAgent, AgentRole: "recon",
		Status: domain.NodeRunning, Title: "Recon", InputJSON: `{"step":1,"nested":{"a":true}}`,
		OutputJSON: "{not-json", Attempts: 2, CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(2 * time.Second),
	}
	require.NoError(t, st.CreateNode(ctx, n1))
	require.NoError(t, st.CreateNode(ctx, n2))
	require.NoError(t, st.CreateNodeEdge(ctx, domain.NodeEdge{FromNode: n1.ID, ToNode: n2.ID, Kind: domain.EdgeDependsOn}))
	require.NoError(t, st.CreateGraphSnapshot(ctx, domain.GraphSnapshot{
		ID: "snap-1", RunID: run.ID, Seq: 1, Label: "planned",
		NodesJSON:  `[{"id":"node-plan","status":"done"}]`,
		EdgesJSON:  `[{"from_node":"node-plan","to_node":"node-recon","kind":"depends_on"}]`,
		ArtifactID: "artifact-1", CreatedAt: t0.Add(3 * time.Second),
	}))

	// Nodes.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/nodes", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var nodeList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &nodeList))
	require.Len(t, nodeList.Data, 2)
	require.ElementsMatch(t, []string{
		"id", "run_id", "type", "agent_role", "status", "title",
		"input_json", "output_json", "attempts", "created_at", "updated_at",
	}, mapKeys(nodeList.Data[0]))
	require.Equal(t, "node-plan", nodeList.Data[0]["id"])
	require.Equal(t, "plan", nodeList.Data[0]["type"])
	require.Equal(t, "done", nodeList.Data[0]["status"])
	require.Equal(t, map[string]any{"goal": "g"}, nodeList.Data[0]["input_json"])
	require.Equal(t, map[string]any{}, nodeList.Data[0]["output_json"])
	require.Equal(t, "node-recon", nodeList.Data[1]["id"])
	require.Equal(t, map[string]any{"step": float64(1), "nested": map[string]any{"a": true}}, nodeList.Data[1]["input_json"])
	require.Equal(t, map[string]any{}, nodeList.Data[1]["output_json"], "invalid stored JSON falls back to {}")
	require.EqualValues(t, 2, nodeList.Data[1]["attempts"])

	// Edges.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/edges", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var edgeList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &edgeList))
	require.Len(t, edgeList.Data, 1)
	require.ElementsMatch(t, []string{"from_node", "to_node", "kind"}, mapKeys(edgeList.Data[0]))
	require.Equal(t, map[string]any{"from_node": "node-plan", "to_node": "node-recon", "kind": "depends_on"}, edgeList.Data[0])

	// Graph envelope.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/graph", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var graph struct {
		Data struct {
			Nodes []map[string]any `json:"nodes"`
			Edges []map[string]any `json:"edges"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &graph))
	require.Len(t, graph.Data.Nodes, 2)
	require.Len(t, graph.Data.Edges, 1)

	// Graph snapshots with parsed nodes/edges JSON.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/graph-snapshots", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var snapList struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &snapList))
	require.Len(t, snapList.Data, 1)
	snap := snapList.Data[0]
	require.ElementsMatch(t, []string{
		"id", "run_id", "seq", "label", "nodes", "edges", "artifact_id", "created_at",
	}, mapKeys(snap))
	require.Equal(t, "snap-1", snap["id"])
	require.Equal(t, run.ID, snap["run_id"])
	require.EqualValues(t, 1, snap["seq"])
	require.Equal(t, "planned", snap["label"])
	require.Equal(t, "artifact-1", snap["artifact_id"])
	require.Equal(t, []any{map[string]any{"id": "node-plan", "status": "done"}}, snap["nodes"])
	require.Equal(t, []any{map[string]any{"from_node": "node-plan", "to_node": "node-recon", "kind": "depends_on"}}, snap["edges"])
	_, err := time.Parse(time.RFC3339, snap["created_at"].(string))
	require.NoError(t, err)

	// Empty graph still returns non-null arrays; unknown run -> 404 on all graph routes.
	emptyRun := seedRunRecord(t, st, eng.ID, nil)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+emptyRun.ID+"/graph", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"nodes":[]`)
	require.Contains(t, string(data), `"edges":[]`)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+emptyRun.ID+"/graph-snapshots", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[]`)

	for _, path := range []string{"/nodes", "/edges", "/graph", "/graph-snapshots"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing"+path, token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	}
}

func TestRunCaseAndReportRoutes(t *testing.T) {
	ts, st, token := newM3Env(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	items := []domain.CaseItem{
		{
			ID: "case-1", RunID: run.ID, Kind: domain.CaseObservation, Trust: domain.CaseTrustUntrusted,
			Status: domain.CaseStatusOpen, Title: "jQuery detected", ContentJSON: `{"tech":"jquery"}`,
			ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "httpx",
			ArtifactRefsJSON: `["artifact-1"]`, CreatedAt: t0, UpdatedAt: t0,
		},
		{
			ID: "case-report-old", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"report_kind":"report","markdown":"old","summary":"old"}`,
			ProvenanceAgent: "reporter", ProvenanceNode: "node-report-1", ProvenanceSource: "reporter",
			ArtifactRefsJSON: "[]", CreatedAt: t0.Add(time.Second), UpdatedAt: t0.Add(time.Second),
		},
		{
			ID: "case-finding", RunID: run.ID, Kind: domain.CaseFinding, Trust: domain.CaseTrustVerified,
			Status: domain.CaseStatusVerified, Title: "XSS", ContentJSON: `{"severity":"high"}`,
			ProvenanceAgent: "verifier", ProvenanceNode: "node-verify", ProvenanceSource: "poc_runner",
			ArtifactRefsJSON: `[]`, CreatedAt: t0.Add(2 * time.Second), UpdatedAt: t0.Add(2 * time.Second),
		},
		{
			ID: "case-report-new", RunID: run.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "Report", ContentJSON: `{"report_kind":"report","markdown":"# Final","summary":"final"}`,
			ProvenanceAgent: "reporter", ProvenanceNode: "node-report-2", ProvenanceSource: "reporter",
			ArtifactRefsJSON: "[]", CreatedAt: t0.Add(3 * time.Second), UpdatedAt: t0.Add(3 * time.Second),
		},
	}
	for _, item := range items {
		require.NoError(t, st.CreateCaseItem(ctx, item))
	}

	// Case items list.
	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/case-items", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 4)
	require.ElementsMatch(t, []string{
		"id", "run_id", "kind", "trust", "status", "title", "content_json",
		"provenance_agent", "provenance_node", "provenance_source",
		"artifact_refs_json", "created_at", "updated_at",
	}, mapKeys(list.Data[0]))
	require.Equal(t, "case-1", list.Data[0]["id"])
	require.Equal(t, "observation", list.Data[0]["kind"])
	require.Equal(t, "untrusted", list.Data[0]["trust"])
	require.Equal(t, map[string]any{"tech": "jquery"}, list.Data[0]["content_json"])
	require.Equal(t, []any{"artifact-1"}, list.Data[0]["artifact_refs_json"])

	// Latest report is returned.
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/report", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	reportEnvelope := decodeObject(t, data)
	require.ElementsMatch(t, []string{"report"}, mapKeys(reportEnvelope))
	report := reportEnvelope["report"].(map[string]any)
	require.Equal(t, "case-report-new", report["id"])
	require.Equal(t, "Report", report["title"])
	content := report["content_json"].(map[string]any)
	require.Equal(t, "report", content["report_kind"])
	require.Equal(t, "# Final", content["markdown"])
	require.Equal(t, "final", content["summary"])

	// Run without report -> 404; missing run -> 404; empty list returns [].
	noReportRun := seedRunRecord(t, st, eng.ID, nil)
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "case-note", RunID: noReportRun.ID, Kind: domain.CaseNote, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: "note", ContentJSON: `{"note":"hi"}`,
		ArtifactRefsJSON: "[]", CreatedAt: t0, UpdatedAt: t0,
	}))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+noReportRun.ID+"/report", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))

	emptyRun := seedRunRecord(t, st, eng.ID, nil)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+emptyRun.ID+"/case-items", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"data":[]`)
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+emptyRun.ID+"/report", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	for _, path := range []string{"/case-items", "/report"} {
		resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing"+path, token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
		require.Equal(t, "not_found", errorCode(t, data))
	}
}

func TestApprovalDecisionsResumeRunAndAuditEvent(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)

	approve := seedTestApproval(t, st, func(a *domain.Approval) {
		a.RunID = "run-approve"
		a.Status = domain.ApprovalPending
	})
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+approve.ID+"/approve", token, map[string]any{"reason": "looks good"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])
	require.Equal(t, []string{"run-approve"}, fake.resumeCallsSnapshot())

	deny := seedTestApproval(t, st, func(a *domain.Approval) {
		a.RunID = "run-deny"
		a.Status = domain.ApprovalPending
	})
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+deny.ID+"/deny", token, map[string]any{"reason": "too risky"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "denied", decodeObject(t, data)["status"])
	require.Equal(t, []string{"run-approve", "run-deny"}, fake.resumeCallsSnapshot())

	// Empty run id does not trigger a resume but still records the decision.
	noRun := seedTestApproval(t, st, func(a *domain.Approval) { a.RunID = "" })
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+noRun.ID+"/approve", token, map[string]any{"reason": "no run"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []string{"run-approve", "run-deny"}, fake.resumeCallsSnapshot())

	// A failed resume is best effort: the approval decision still succeeds.
	fake.mu.Lock()
	fake.resumeErr = errors.New("engine resume failed")
	fake.mu.Unlock()
	failing := seedTestApproval(t, st, func(a *domain.Approval) { a.RunID = "run-resume-fails" })
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/approvals/"+failing.ID+"/approve", token, map[string]any{"reason": "ok"})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "approved", decodeObject(t, data)["status"])
	require.Equal(t, []string{"run-approve", "run-deny", "run-resume-fails"}, fake.resumeCallsSnapshot())

	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	byApproval := map[string]map[string]any{}
	runIDs := map[string]*string{}
	for _, ev := range events {
		if ev.Kind != "approval_decided" {
			continue
		}
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		approvalID, _ := payload["approval_id"].(string)
		byApproval[approvalID] = payload
		runIDs[approvalID] = ev.RunID
	}
	require.Len(t, byApproval, 4)
	require.Equal(t, "approved", byApproval[approve.ID]["status"])
	require.Equal(t, "looks good", byApproval[approve.ID]["reason"])
	require.NotNil(t, runIDs[approve.ID])
	require.Equal(t, "run-approve", *runIDs[approve.ID])
	require.Equal(t, "denied", byApproval[deny.ID]["status"])
	require.Equal(t, "too risky", byApproval[deny.ID]["reason"])
	require.Equal(t, "approved", byApproval[noRun.ID]["status"])
	require.Nil(t, runIDs[noRun.ID])
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestM3RoutesWithRealEngine(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	q := queue.NewSQLite(st.DB())
	eng := engine.New(engine.Config{Store: st, Queue: q, WorkerID: "rtd"})
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Engine: eng})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	engagement := seedActiveEngagement(t, st)

	// Thread + message enqueues a supervisor_turn job for the real engine.
	thread := createThreadViaAPI(t, ts, token, engagement.ID, "Chat")
	threadID := thread["id"].(string)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, map[string]any{"content": "hello supervisor"})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	accepted := decodeObject(t, data)
	jobID, _ := accepted["job_id"].(string)
	require.NotEmpty(t, jobID)
	msgObj := accepted["message"].(map[string]any)
	msgID := msgObj["id"].(string)

	job, err := q.Claim(ctx, "api-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, engine.JobKindSupervisorTurn, job.Kind)
	var supPayload engine.SupervisorTurnPayload
	require.NoError(t, json.Unmarshal(job.Payload, &supPayload))
	require.Equal(t, threadID, supPayload.ThreadID)
	require.Equal(t, msgID, supPayload.MessageID)

	// Run creation enqueues a run job and creates the initial plan node.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engagement.ID+"/runs", token, map[string]any{
		"goal":          "assess example.com",
		"model_routing": map[string]any{"default": map[string]any{"model": "fake-model"}},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	run := decodeObject(t, data)
	runID := run["id"].(string)
	require.Equal(t, "queued", run["status"])
	require.Equal(t, engagement.ID, run["engagement_id"])

	runJob, err := q.Claim(ctx, "api-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, runJob)
	require.Equal(t, engine.JobKindRun, runJob.Kind)
	var runPayload engine.RunJobPayload
	require.NoError(t, json.Unmarshal(runJob.Payload, &runPayload))
	require.Equal(t, runID, runPayload.RunID)
	require.Equal(t, engagement.ID, runPayload.EngagementID)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/nodes", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var nodes struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &nodes))
	require.Len(t, nodes.Data, 1)
	require.Equal(t, "plan", nodes.Data[0]["type"])
	require.Equal(t, "ready", nodes.Data[0]["status"])

	// Queued run pause/resume/stop transitions and the resume job enqueue.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/pause", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "paused", decodeObject(t, data)["status"])

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/resume", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "queued", decodeObject(t, data)["status"])
	resumeJob, err := q.Claim(ctx, "api-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, resumeJob)
	require.Equal(t, engine.JobKindResume, resumeJob.Kind)
	var resumePayload engine.ResumeJobPayload
	require.NoError(t, json.Unmarshal(resumeJob.Payload, &resumePayload))
	require.Equal(t, runID, resumePayload.RunID)

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/stop", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "stopped", decodeObject(t, data)["status"])

	// Pause/stop conflicts from the real engine map to 409.
	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/resume", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))

	events, err := st.ListEvents(ctx, &runID, 0, 100)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestRunCreateInactiveEngagementRealEngine(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	q := queue.NewSQLite(st.DB())
	eng := engine.New(engine.Config{Store: st, Queue: q, WorkerID: "rtd"})
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Engine: eng})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	now := time.Now().UTC()
	draft := domain.Engagement{
		ID: "eng-draft", Name: "Draft engagement", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, draft))
	expired := domain.Engagement{
		ID: "eng-expired", Name: "Expired engagement", Status: domain.EngagementActive,
		ValidFrom: now.Add(-2 * time.Hour), ValidTo: now.Add(-time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, expired))

	for _, engagementID := range []string{draft.ID, expired.ID} {
		resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+engagementID+"/runs", token, map[string]any{"goal": "assess"})
		require.Equal(t, http.StatusConflict, resp.StatusCode, engagementID+": "+string(data))
		require.Equal(t, "engagement_not_authorized", errorCode(t, data))
		require.Equal(t, "engagement is not active or authorization is invalid", errorMessage(t, data))

		runs, err := st.ListRunsByEngagement(ctx, engagementID)
		require.NoError(t, err)
		require.Empty(t, runs, "no run may be created for %s", engagementID)
	}
	job, err := q.Claim(ctx, "api-test", time.Minute)
	require.NoError(t, err)
	require.Nil(t, job, "no run job may be enqueued for inactive engagements")
	events, err := st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	require.Empty(t, events)

	// Missing engagement still maps to 404 not_found through the real engine.
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/missing/runs", token, map[string]any{"goal": "assess"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
}

func (f *fakeRunController) EnqueuePOCReplay(_ context.Context, p poc.POCReplayPayload) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pocReplayCalls = append(f.pocReplayCalls, p)
	if f.pocReplayErr != nil {
		return "", f.pocReplayErr
	}
	if f.pocReplayJobID != "" {
		return f.pocReplayJobID, nil
	}
	if f.jobID != "" {
		return f.jobID, nil
	}
	return "poc-replay-job-1", nil
}

func TestSupervisorFirstMessageEnsuresCampaignState(t *testing.T) {
	for _, status := range []domain.EngagementStatus{domain.EngagementDraft, domain.EngagementActive} {
		t.Run(string(status), func(t *testing.T) {
			ts, st, token := newM3Env(t, &fakeRunController{jobID: "job-sup-1"})
			now := time.Now().UTC()
			const id = "eng-first-message"
			require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
				ID: id, Name: "first message", Client: "owner", AuthorizedBy: "owner",
				Status: status, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
				CreatedAt: now, UpdatedAt: now,
			}))
			threadID := createThreadViaAPI(t, ts, token, id, "Chat")["id"].(string)
			count := func() (n int) {
				require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM campaign_states WHERE engagement_id=?`, id).Scan(&n))
				return n
			}

			resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns/"+id, token, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
			require.Zero(t, count())

			resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, map[string]any{"content": "hi"})
			require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))

			// No row is what keeps an active engagement on the direct run path.
			draft := status == domain.EngagementDraft
			want := 0
			if draft {
				want = 1
			}
			require.Equal(t, want, count())

			resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/campaigns", token, nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
			require.Equal(t, draft, strings.Contains(string(data), id))
		})
	}
}
