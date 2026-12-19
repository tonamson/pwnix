package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/api"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/engine"
	"rtresearch/internal/gateway"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/queue"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

// Task 9 end-to-end acceptance. A fake model gateway drives the real assistant
// job and tool loop, the real API confirm endpoint executes proposals through
// the real engine, and every row lives in a temporary SQLite store.

const e2eWorker = "assistant-e2e-worker"

type e2eGateway struct {
	mu       sync.Mutex
	tool     []providers.ToolCall
	call     int
	requests []gateway.CallRequest
}

func (g *e2eGateway) next(tool []providers.ToolCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tool = tool
	g.call = 0
}

func (g *e2eGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests = append(g.requests, req)
	if g.call == 0 {
		g.call++
		if len(g.tool) == 0 {
			return gateway.CallResult{}, fmt.Errorf("e2e gateway: no tool scripted")
		}
		return gateway.CallResult{ToolCalls: g.tool, UsageRecordID: int64(len(g.requests)),
			StopReason: "tool_calls", Attempts: 1}, nil
	}
	g.call++
	return gateway.CallResult{
		Text:          `{"text":"Đã hiểu. Tôi chỉ đọc dữ liệu và tạo thẻ hành động chờ bạn xác nhận.","citations":[]}`,
		UsageRecordID: int64(len(g.requests)), StopReason: "stop", Attempts: 1,
	}, nil
}

func (g *e2eGateway) snapshot() []gateway.CallRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]gateway.CallRequest, len(g.requests))
	copy(out, g.requests)
	return out
}

type e2eRouter struct{}

func (e2eRouter) Route(context.Context, domain.Run, string) (engine.RouteResult, error) {
	return engine.RouteResult{
		Profile: domain.ProviderProfile{
			ID: "e2e-profile", Name: "E2E", Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://e2e.local/v1", DefaultModel: "e2e-model", Status: "active",
		},
		Creds: providers.Credentials{APIKey: "e2e-key"},
		Model: "e2e-model",
	}, nil
}

type e2eEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	q     *queue.SQLiteQueue
	eng   *engine.Engine
	gw    *e2eGateway
	ts    *httptest.Server
	token string
	pb    *playbooks.Service
	now   func() time.Time
}

func newAssistantE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, fmt.Sprintf("%s/rt.db", dir))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{6}, 32))
	require.NoError(t, err)
	token, err := api.LoadOrCreateToken(dir + "/auth.token")
	require.NoError(t, err)
	now := func() time.Time { return time.Now().UTC() }
	art := &artifacts.Store{Records: st, Dir: dir + "/artifacts"}
	pb := playbooks.NewService(st, now)
	_, err = pb.SyncCatalog(ctx)
	require.NoError(t, err)
	q := queue.NewSQLite(st.DB(), queue.WithClock(now))
	gw := &e2eGateway{}
	aset := agents.NewSet(gw)
	aset.Now = now
	eng := engine.New(engine.Config{
		Store: st, Queue: q, Agents: aset, Router: e2eRouter{}, Playbooks: pb,
		Caps: &policy.CapTracker{Store: st, Now: now}, Now: now, WorkerID: e2eWorker,
	})
	srv := api.New(api.Deps{
		Store: st, Sealer: sealer, Auth: api.NewAuth(token), Artifacts: art,
		Engine: eng, Now: now, Playbooks: pb, Caps: &policy.CapTracker{Store: st, Now: now},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &e2eEnv{t: t, ctx: ctx, st: st, q: q, eng: eng, gw: gw, ts: ts, token: token, pb: pb, now: now}
}

func (e *e2eEnv) do(method, path string, body any) (int, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(e.t, err)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(e.ctx, method, e.ts.URL+path, reader)
	require.NoError(e.t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp.StatusCode, data
}

func (e *e2eEnv) engagementNamed(name string) (*domain.Engagement, error) {
	engagements, err := e.st.ListEngagements(e.ctx)
	if err != nil {
		return nil, err
	}
	for i := range engagements {
		if engagements[i].Name == name {
			return &engagements[i], nil
		}
	}
	return nil, store.ErrNotFound
}

func (e *e2eEnv) createThread(context map[string]string) string {
	e.t.Helper()
	status, data := e.do(http.MethodPost, "/api/v1/assistant/threads",
		map[string]any{"title": "E2E Supervisor", "context": context})
	require.Equal(e.t, http.StatusCreated, status, string(data))
	var out struct {
		ID string `json:"id"`
	}
	require.NoError(e.t, json.Unmarshal(data, &out))
	require.NotEmpty(e.t, out.ID)
	return out.ID
}

func e2eTool(id, name string, args any) providers.ToolCall {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return providers.ToolCall{ID: id, Name: name, Arguments: string(raw)}
}

// turn posts one Vietnamese operator message, runs the queued assistant_turn
// job synchronously, and returns the thread's pending actions.
func (e *e2eEnv) turn(threadID, text string, tool ...providers.ToolCall) []e2eAction {
	e.t.Helper()
	e.gw.next(tool)
	status, data := e.do(http.MethodPost, "/api/v1/assistant/threads/"+threadID+"/messages",
		map[string]any{"text": text})
	require.Equal(e.t, http.StatusAccepted, status, string(data))
	e.processAssistantJob()
	return e.actions(threadID, "pending")
}

func (e *e2eEnv) processAssistantJob() {
	e.t.Helper()
	for i := 0; i < 20; i++ {
		job, err := e.q.Claim(e.ctx, e2eWorker, 30*time.Second)
		require.NoError(e.t, err)
		if job == nil {
			e.t.Fatal("assistant turn job was not enqueued")
		}
		if job.Kind == engine.JobKindAssistantTurn {
			require.NoError(e.t, e.eng.HandleJob(e.ctx, *job))
			require.NoError(e.t, e.q.Complete(e.ctx, job.ID, e2eWorker))
			return
		}
		// Do not execute unrelated worker jobs; this test exercises the
		// assistant and confirmation paths, not the scheduler.
		require.NoError(e.t, e.q.Complete(e.ctx, job.ID, e2eWorker))
	}
	e.t.Fatal("no assistant turn job found")
}

type e2eAction struct {
	ID          string         `json:"id"`
	ThreadID    string         `json:"thread_id"`
	ActionType  string         `json:"action_type"`
	Status      string         `json:"status"`
	PayloadHash string         `json:"payload_hash"`
	SummaryJSON map[string]any `json:"summary_json"`
	ResultJSON  map[string]any `json:"result_json"`
	ErrorCode   string         `json:"error_code"`
}

func (e *e2eEnv) actions(threadID, statusFilter string) []e2eAction {
	e.t.Helper()
	path := "/api/v1/assistant/threads/" + threadID + "/actions?limit=50"
	if statusFilter != "" {
		path += "&status=" + statusFilter
	}
	code, data := e.do(http.MethodGet, path, nil)
	require.Equal(e.t, http.StatusOK, code, string(data))
	var out struct {
		Data []e2eAction `json:"data"`
	}
	require.NoError(e.t, json.Unmarshal(data, &out))
	return out.Data
}

func (e *e2eEnv) confirm(threadID string, action e2eAction) (int, map[string]any, []byte) {
	e.t.Helper()
	code, data := e.do(http.MethodPost, "/api/v1/assistant/actions/"+action.ID+"/confirm",
		map[string]any{"thread_id": threadID, "payload_hash": action.PayloadHash})
	var envelope map[string]any
	if json.Valid(data) {
		_ = json.Unmarshal(data, &envelope)
	}
	return code, envelope, data
}

func (e *e2eEnv) singlePending(threadID string) e2eAction {
	e.t.Helper()
	pending := e.actions(threadID, "pending")
	require.Len(e.t, pending, 1, "expected exactly one pending action")
	return pending[0]
}

func (e *e2eEnv) pendingOfType(actions []e2eAction, actionType string) e2eAction {
	e.t.Helper()
	for _, action := range actions {
		if action.ActionType == actionType {
			return action
		}
	}
	e.t.Fatalf("pending action %s not found in %#v", actionType, actions)
	return e2eAction{}
}

func (e *e2eEnv) requireNoPending(threadID string) {
	e.t.Helper()
	require.Empty(e.t, e.actions(threadID, "pending"))
}

func (e *e2eEnv) confirmSuccess(threadID string, action e2eAction) map[string]any {
	e.t.Helper()
	code, envelope, data := e.confirm(threadID, action)
	require.Equal(e.t, http.StatusOK, code, string(data))
	result, _ := envelope["result"].(map[string]any)
	require.NotNil(e.t, result)
	return result
}

func TestAssistantE2ESiteWideSupervisorLifecycle(t *testing.T) {
	e := newAssistantE2EEnv(t)
	threadID := e.createThread(map[string]string{"locale": "vi", "page_path": "/engagements"})
	now := e.now()

	// 1. A Vietnamese request proposes a create-engagement action.
	createArgs := map[string]any{
		"name": "E2E GA Campaign", "client": "Acme", "authorized_by": "Operator",
		"valid_from": now.Add(-time.Hour).Format(time.RFC3339),
		"valid_to":   now.Add(24 * time.Hour).Format(time.RFC3339),
		"notes":      "Tạo nháp trước, chưa kích hoạt và chưa thêm scope.",
		"profile":    "apt_internal", "environment": "lab",
	}
	pending := e.turn(threadID,
		"Tạo giúp tôi một engagement nháp tên E2E GA Campaign, khách hàng Acme.",
		e2eTool("create", "propose_create_engagement", createArgs))
	require.Len(t, pending, 1)
	require.Equal(t, domain.AssistantActionEngagementCreate, pending[0].ActionType)
	// The proposal itself has no side effect.
	_, err := e.engagementNamed("E2E GA Campaign")
	require.Error(t, err, "create proposal must not write the engagement")

	// 2. Confirm creates a draft with no scope and no policy/activation.
	createResult := e.confirmSuccess(threadID, pending[0])
	engagementID := createResult["engagement_id"].(string)
	engagement, err := e.st.GetEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementDraft, engagement.Status)
	rules, err := e.st.ListScopeRules(e.ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, rules)
	_, err = e.st.GetEngagementPolicy(e.ctx, engagementID)
	require.ErrorIs(t, err, store.ErrNotFound)
	events, err := e.st.ListEventsByKindAndActor(e.ctx, "assistant_action_succeeded", "")
	require.NoError(t, err)
	require.NotEmpty(t, events)

	// 3. Asking to start a run on the draft is rejected at proposal time.
	pending = e.turn(threadID, "Chạy một run trên engagement vừa tạo.",
		e2eTool("draft-run", "propose_start_run",
			map[string]any{"engagement_id": engagementID, "goal": "draft run must not start"}))
	require.Empty(t, pending, "unauthorized draft run must not create a card")
	runs, err := e.st.ListRunsByEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, runs)

	// 4. Scope add and delete are separate operator confirms.
	pending = e.turn(threadID, "Thêm scope IP 10.10.10.10 với các cổng AD.",
		e2eTool("scope-add", "propose_add_scope_rule", map[string]any{
			"engagement_id": engagementID, "type": "ip", "value": "10.10.10.10",
			"ports": "88,135,139,389,445,464,636,3268,3269,5985", "note": "Domain controller",
		}))
	scopeResult := e.confirmSuccess(threadID, e.singlePending(threadID))
	ruleID := scopeResult["rule_id"].(string)
	rules, err = e.st.ListScopeRules(e.ctx, engagementID)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, ruleID, rules[0].ID)

	pending = e.turn(threadID, "Xóa scope vừa thêm.",
		e2eTool("scope-delete", "propose_delete_scope_rule",
			map[string]any{"engagement_id": engagementID, "rule_id": ruleID}))
	_ = e.confirmSuccess(threadID, e.singlePending(threadID))
	rules, err = e.st.ListScopeRules(e.ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, rules)

	// 5. Policy update and activation are separate confirms.
	pending = e.turn(threadID, "Đặt max_rate_per_min 77 và approval_mode strict.",
		e2eTool("policy", "propose_update_policy", map[string]any{
			"engagement_id": engagementID, "max_rate_per_min": 77, "approval_mode": "strict",
		}))
	_ = e.confirmSuccess(threadID, e.singlePending(threadID))
	engPolicy, err := e.st.GetEngagementPolicy(e.ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, 77, engPolicy.MaxRatePerMin)
	require.Equal(t, domain.ApprovalModeStrict, engPolicy.ApprovalMode)

	pending = e.turn(threadID, "Kích hoạt engagement.",
		e2eTool("activate", "propose_activate_engagement", map[string]any{"engagement_id": engagementID}))
	_ = e.confirmSuccess(threadID, e.singlePending(threadID))
	assembled, err := e.st.GetEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementActive, assembled.Status)

	// 6. Run start on the active engagement succeeds with supervisor origin.
	pending = e.turn(threadID, "Bắt đầu run đánh giá 10.10.10.10.",
		e2eTool("run", "propose_start_run",
			map[string]any{"engagement_id": engagementID, "goal": "assess 10.10.10.10"}))
	runResult := e.confirmSuccess(threadID, e.singlePending(threadID))
	runID := runResult["run_id"].(string)
	run, err := e.st.GetRun(e.ctx, runID)
	require.NoError(t, err)
	require.Equal(t, domain.OriginSupervisor, run.Origin)
	require.Equal(t, engagementID, run.EngagementID)
	require.Equal(t, domain.RunQueued, run.Status)

	// Replay returns the same durable result and never creates a second run.
	replayed := e.confirmSuccess(threadID, pending[0])
	require.Equal(t, runResult, replayed)
	runs, err = e.st.ListRunsByEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Len(t, runs, 1)

	// 7. Playbook start, report request and run controls each need a confirm.
	pending = e.turn(threadID, "Chạy playbook ad-enumeration trong lab.",
		e2eTool("playbook", "propose_run_playbook", map[string]any{
			"engagement_id": engagementID, "playbook": "ad-enumeration", "version": "1",
			"params": map[string]string{"domain": "lab.local", "dc_ip": "10.10.10.10", "credential_ref": "cred-1"},
		}))
	playbookResult := e.confirmSuccess(threadID, e.singlePending(threadID))
	require.NotEmpty(t, playbookResult["playbook_run_id"])
	require.NotEmpty(t, playbookResult["run_id"])

	pending = e.turn(threadID, "Yêu cầu xuất báo cáo cho run vừa tạo.",
		e2eTool("report", "propose_request_report", map[string]any{"run_id": runID}))
	reportResult := e.confirmSuccess(threadID, e.singlePending(threadID))
	require.NotEmpty(t, reportResult["job_id"])

	for _, control := range []string{"pause", "resume", "stop"} {
		pending = e.turn(threadID, "Điều khiển run: "+control,
			e2eTool("control-"+control, "propose_run_control",
				map[string]any{"run_id": runID, "action": control, "reason": "operator asked"}))
		_ = e.confirmSuccess(threadID, e.singlePending(threadID))
	}
	stopped, err := e.st.GetRun(e.ctx, runID)
	require.NoError(t, err)
	require.Equal(t, domain.RunStopped, stopped.Status)

	approvals, err := e.st.ListApprovals(e.ctx, "", engagementID)
	require.NoError(t, err)
	require.Empty(t, approvals, "confirmation must not auto-approve tool invocations")

	// 8. Stale proposals fail closed after archive without side effects.
	pending = e.turn(threadID, "Chuẩn bị một run nhưng chưa xác nhận.",
		e2eTool("stale-run", "propose_start_run",
			map[string]any{"engagement_id": engagementID, "goal": "stale run must fail"}))
	staleRun := e.pendingOfType(pending, domain.AssistantActionRunStart)
	pending = e.turn(threadID, "Chuẩn bị playbook nhưng chưa xác nhận.",
		e2eTool("stale-playbook", "propose_run_playbook", map[string]any{
			"engagement_id": engagementID, "playbook": "ad-enumeration", "version": "1",
			"params": map[string]string{"domain": "lab.local", "dc_ip": "10.10.10.10", "credential_ref": "cred-1"},
		}))
	stalePlaybook := e.pendingOfType(pending, domain.AssistantActionPlaybookRun)
	pending = e.turn(threadID, "Lưu trữ engagement.",
		e2eTool("archive", "propose_archive_engagement", map[string]any{"engagement_id": engagementID}))
	_ = e.confirmSuccess(threadID, e.pendingOfType(pending, domain.AssistantActionEngagementArchive))
	archived, err := e.st.GetEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementArchived, archived.Status)

	for _, stale := range []struct {
		action  e2eAction
		acode   string
		message string
	}{
		{staleRun, "engagement_not_authorized", "run"},
		{stalePlaybook, "engagement_not_authorized", "playbook"},
	} {
		code, _, data := e.confirm(threadID, stale.action)
		require.Equal(t, http.StatusConflict, code, stale.message+": "+string(data))
		failed, err := e.st.GetAssistantAction(e.ctx, stale.action.ID)
		require.NoError(t, err)
		require.Equal(t, domain.AssistantActionFailed, failed.Status)
		require.Equal(t, stale.acode, failed.ErrorCode)
	}
	runs, err = e.st.ListRunsByEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Len(t, runs, 2, "stale run proposals must not add runs (start + playbook)")
	playbookRuns, err := e.st.ListPlaybookRunsByEngagement(e.ctx, engagementID)
	require.NoError(t, err)
	require.Len(t, playbookRuns, 1)

	// 9. Scope delete after another path removed the row fails without effect.
	scopeStatus, scopeData := e.do(http.MethodPost,
		"/api/v1/engagements/"+engagementID+"/scope-rules",
		map[string]any{"type": "domain", "value": "stale.example", "ports": "443"})
	require.Equal(t, http.StatusCreated, scopeStatus, string(scopeData))
	var createdRule struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(scopeData, &createdRule))
	pending = e.turn(threadID, "Xóa scope stale.example.",
		e2eTool("stale-scope", "propose_delete_scope_rule",
			map[string]any{"engagement_id": engagementID, "rule_id": createdRule.ID}))
	staleScope := e.singlePending(threadID)
	delStatus, delData := e.do(http.MethodDelete,
		"/api/v1/engagements/"+engagementID+"/scope-rules/"+createdRule.ID, nil)
	require.Equal(t, http.StatusNoContent, delStatus, string(delData))
	code, _, data := e.confirm(threadID, staleScope)
	require.Equal(t, http.StatusConflict, code, string(data))
	failedScope, err := e.st.GetAssistantAction(e.ctx, staleScope.ID)
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionFailed, failedScope.Status)

	// 10. Policy revalidation after the global L3 cap changed fails closed.
	settings, err := e.st.GetRateLimitSettings(e.ctx)
	require.NoError(t, err)
	settings.DefaultL3PacketsPerSecond = 1000
	require.NoError(t, e.st.UpsertRateLimitSettings(e.ctx, *settings))
	l3 := 900
	pending = e.turn(threadID, "Cập nhật L3 packets per second 900.",
		e2eTool("stale-policy", "propose_update_policy",
			map[string]any{"engagement_id": engagementID, "max_rate_per_min": 88, "l3_max_packets_per_second": l3}))
	stalePolicy := e.singlePending(threadID)
	settings.DefaultL3PacketsPerSecond = 100
	require.NoError(t, e.st.UpsertRateLimitSettings(e.ctx, *settings))
	code, _, data = e.confirm(threadID, stalePolicy)
	require.Equal(t, http.StatusConflict, code, string(data))
	failedPolicy, err := e.st.GetAssistantAction(e.ctx, stalePolicy.ID)
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionFailed, failedPolicy.Status)
	require.Equal(t, "invalid_argument", failedPolicy.ErrorCode)
	afterPolicy, err := e.st.GetEngagementPolicy(e.ctx, engagementID)
	require.NoError(t, err)
	require.Equal(t, 77, afterPolicy.MaxRatePerMin)

	// 11. Cleanup is advisory only.
	pending = e.turn(threadID, "Đề xuất cleanup cho run đã dừng.",
		e2eTool("cleanup", "propose_cleanup", map[string]any{
			"engagement_id": engagementID, "run_id": runID, "reason": "operator cleanup review",
		}))
	cleanupResult := e.confirmSuccess(threadID, e.singlePending(threadID))
	require.Equal(t, true, cleanupResult["acknowledged"])
}

func e2eConsequences(actionType string) []string {
	switch actionType {
	case domain.AssistantActionEngagementCreate, domain.AssistantActionEngagementUpdate:
		return []string{"createsDraft"}
	case domain.AssistantActionEngagementActivate:
		return []string{"activates"}
	case domain.AssistantActionEngagementArchive:
		return []string{"archives"}
	case domain.AssistantActionRunStart, domain.AssistantActionRunControl:
		return []string{"startsRun"}
	case domain.AssistantActionPlaybookRun:
		return []string{"startsPlaybook"}
	case domain.AssistantActionScopeAdd:
		return []string{"addsScope"}
	case domain.AssistantActionScopeDelete:
		return []string{"deletesScope"}
	case domain.AssistantActionPolicyUpdate:
		return []string{"updatesPolicy"}
	case domain.AssistantActionReportRequest:
		return []string{"requestsReport"}
	case domain.AssistantActionCleanupPropose:
		return []string{"cleanup"}
	}
	return []string{"createsDraft"}
}

func e2eTargetKind(actionType string) string {
	switch actionType {
	case domain.AssistantActionRunStart, domain.AssistantActionRunControl:
		return domain.AssistantActionTargetRun
	case domain.AssistantActionPlaybookRun:
		return domain.AssistantActionTargetPlaybook
	}
	return domain.AssistantActionTargetEngagement
}

func (e *e2eEnv) e2eAction(a domain.AssistantAction) e2eAction {
	return e2eAction{ID: a.ID, ThreadID: a.ThreadID, ActionType: a.ActionType,
		Status: a.Status, PayloadHash: a.PayloadHash}
}

func TestAssistantE2EExpiredInactiveProposalAndCrashRecovery(t *testing.T) {
	e := newAssistantE2EEnv(t)
	threadID := e.createThread(map[string]string{"locale": "vi", "page_path": "/runs"})
	now := e.now()

	expired := domain.Engagement{
		ID: "expired-e2e", Name: "Expired E2E", Client: "Acme", AuthorizedBy: "Operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab, ValidFrom: now.Add(-2 * time.Hour),
		ValidTo: now.Add(-time.Hour), CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, e.st.CreateEngagement(e.ctx, expired))
	pending := e.turn(threadID, "Chạy run trên engagement đã hết hạn.",
		e2eTool("expired-run", "propose_start_run",
			map[string]any{"engagement_id": expired.ID, "goal": "expired run"}))
	require.Empty(t, pending)
	runs, err := e.st.ListRunsByEngagement(e.ctx, expired.ID)
	require.NoError(t, err)
	require.Empty(t, runs)

	// A claimed action older than five minutes is recovered as failed and can
	// never execute on a later confirm.
	crashThread := e.createThread(map[string]string{"locale": "vi", "page_path": "/runs"})
	action := e.e2eActionSeed(crashThread, "crash", domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Crash E2E"})
	_, err = e.st.ClaimAssistantAction(e.ctx, action.ID, action.PayloadHash, now)
	require.NoError(t, err)
	_, err = e.st.DB().Exec(`UPDATE assistant_actions SET updated_at=? WHERE id=?`,
		now.Add(-10*time.Minute).Format(time.RFC3339Nano), action.ID)
	require.NoError(t, err)
	status, data := e.do(http.MethodGet,
		"/api/v1/assistant/threads/"+crashThread+"/actions?limit=50", nil)
	require.Equal(t, http.StatusOK, status, string(data))
	recovered, err := e.st.GetAssistantAction(e.ctx, action.ID)
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionFailed, recovered.Status)
	require.Equal(t, "interrupted", recovered.ErrorCode)
	code, _, data := e.confirm(crashThread, e.e2eAction(*recovered))
	require.Equal(t, http.StatusConflict, code, string(data))
	_, err = e.engagementNamed("Crash E2E")
	require.Error(t, err)

	// Pending-first tray at the documented limit.
	for i := 0; i < 25; i++ {
		created := now.Add(-time.Duration(i+1) * time.Second)
		action := e.e2eActionSeedAt(threadID, fmt.Sprintf("tray-%d", i), domain.AssistantActionEngagementCreate,
			domain.AssistantEngagementCreatePayload{Name: fmt.Sprintf("Tray %d", i)}, created)
		_, err := e.st.ClaimAssistantAction(e.ctx, action.ID, action.PayloadHash, now)
		require.NoError(t, err)
		require.NoError(t, e.st.FinishAssistantAction(e.ctx, action.ID,
			domain.AssistantActionSucceeded, `{"engagement_id":"eng-tray"}`, "", "", now))
	}
	pendingAction := e.e2eActionSeedAt(threadID, "tray-pending", domain.AssistantActionEngagementCreate,
		domain.AssistantEngagementCreatePayload{Name: "Tray Pending"}, now.Add(-30*time.Second))
	listed := e.actions(threadID, "")
	require.Len(t, listed, 26)
	require.Equal(t, pendingAction.ID, listed[0].ID)

	// SSE action event carries IDs/status only, never proposal text/hash.
	events, err := e.st.ListEvents(e.ctx, nil, 0, 5000)
	require.NoError(t, err)
	after := int64(0)
	if len(events) > 0 {
		after = events[len(events)-1].Seq
	}
	_ = e.confirmSuccess(threadID, listed[0])
	sse, cancel := e.openSSE(threadID, after)
	defer cancel()
	frames := e.sseFrames(sse)
	var frame string
	for i := 0; i < 10; i++ {
		frame = e.nextSSEData(frames, 3*time.Second)
		if strings.Contains(frame, `"kind":"assistant_action"`) && strings.Contains(frame, "succeeded") {
			break
		}
	}
	require.Contains(t, frame, `"kind":"assistant_action"`)
	require.Contains(t, frame, "succeeded")
	require.NotContains(t, frame, pendingAction.PayloadHash)
	require.NotContains(t, frame, "Tray Pending")
}

func (e *e2eEnv) e2eActionSeed(threadID, suffix, actionType string, payload any) domain.AssistantAction {
	return e.e2eActionSeedAt(threadID, suffix, actionType, payload, e.now())
}

func (e *e2eEnv) e2eActionSeedAt(threadID, suffix, actionType string, payload any, created time.Time) domain.AssistantAction {
	e.t.Helper()
	raw, err := json.Marshal(payload)
	require.NoError(e.t, err)
	summary, err := domain.MarshalAssistantActionSummary(domain.AssistantActionSummary{
		Complete:     true,
		Target:       domain.AssistantActionTarget{Kind: e2eTargetKind(actionType), Label: "seed target"},
		Fields:       []domain.AssistantActionField{{Key: "test", Value: "value"}},
		Consequences: e2eConsequences(actionType),
	})
	require.NoError(e.t, err)
	action := domain.AssistantAction{
		ID: "seed-" + suffix + "-" + fmt.Sprint(time.Now().UnixNano()), ThreadID: threadID,
		RequestMessageID: "req-" + suffix, ActionType: actionType, TargetKey: "seed:" + suffix,
		Status: domain.AssistantActionPending, PayloadJSON: string(raw),
		PayloadHash: domain.HashAssistantActionPayload(raw), SummaryJSON: string(summary),
		ResultJSON: "{}", CreatedAt: created, UpdatedAt: created,
	}
	createdAction, _, err := e.st.CreateAssistantAction(e.ctx, action)
	require.NoError(e.t, err)
	return *createdAction
}

func (e *e2eEnv) openSSE(threadID string, after int64) (io.ReadCloser, context.CancelFunc) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/api/v1/assistant/threads/%s/events?after_seq=%d", e.ts.URL, threadID, after), nil)
	require.NoError(e.t, err)
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	require.Equal(e.t, http.StatusOK, resp.StatusCode)
	return resp.Body, cancel
}

func (e *e2eEnv) sseFrames(body io.Reader) <-chan string {
	ch := make(chan string, 16)
	go func() {
		defer close(ch)
		scanner := bufio.NewScanner(body)
		var data strings.Builder
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				data.Reset()
				data.WriteString(strings.TrimPrefix(line, "data: "))
			}
			if line == "" && data.Len() > 0 {
				ch <- data.String()
				data.Reset()
			}
		}
	}()
	return ch
}

func (e *e2eEnv) nextSSEData(ch <-chan string, timeout time.Duration) string {
	e.t.Helper()
	select {
	case frame, ok := <-ch:
		if !ok {
			e.t.Fatal("SSE stream closed before a frame arrived")
		}
		return frame
	case <-time.After(timeout):
		e.t.Fatal("timed out waiting for SSE frame")
		return ""
	}
}
