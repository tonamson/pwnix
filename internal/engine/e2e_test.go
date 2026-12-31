package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
)

const e2eEngagementID = "eng-e2e"

type e2eChatToolCall struct {
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type e2eChatMessage struct {
	Role       string            `json:"role"`
	Content    string            `json:"content"`
	ToolCalls  []e2eChatToolCall `json:"tool_calls"`
	ToolCallID string            `json:"tool_call_id"`
}

type e2eChatRequest struct {
	Model    string           `json:"model"`
	Messages []e2eChatMessage `json:"messages"`
	Tools    []struct {
		Type     string `json:"type"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tools"`
	Stream        bool `json:"stream"`
	StreamOptions *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options"`
}

type e2eRecordedRequest struct {
	Path string
	Auth string
	Body e2eChatRequest
}

type fakeChatLLM struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	requests []e2eRecordedRequest
	respond  func(w http.ResponseWriter, idx int)
}

func (f *fakeChatLLM) serveHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Errorf("fake LLM: read request body: %v", err)
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	var req e2eChatRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		f.t.Errorf("fake LLM: decode request body: %v", err)
		http.Error(w, "decode error", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	idx := len(f.requests)
	f.requests = append(f.requests, e2eRecordedRequest{
		Path: r.URL.Path,
		Auth: r.Header.Get("Authorization"),
		Body: req,
	})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	f.respond(w, idx)
}

func (f *fakeChatLLM) snapshot() []e2eRecordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]e2eRecordedRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func writeChatSSE(w http.ResponseWriter, chunks ...any) {
	for _, chunk := range chunks {
		b, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
}

func sseTextChunks(text string, inputTokens, outputTokens int) []any {
	mid := len(text) / 2
	if mid == 0 {
		mid = len(text)
	}
	return []any{
		map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"content": text[:mid]}}}},
		map[string]any{"choices": []any{map[string]any{
			"delta":         map[string]any{"content": text[mid:]},
			"finish_reason": "stop",
		}}},
		map[string]any{"choices": []any{}, "usage": map[string]any{
			"prompt_tokens":     inputTokens,
			"completion_tokens": outputTokens,
		}},
	}
}

func sseToolCallChunks(id, name, args string, inputTokens, outputTokens int) []any {
	return []any{
		map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
			"tool_calls": []any{map[string]any{
				"index": 0,
				"id":    id,
				"function": map[string]any{
					"name":      name,
					"arguments": args,
				},
			}},
		}}}},
		map[string]any{"choices": []any{map[string]any{
			"delta":         map[string]any{},
			"finish_reason": "tool_calls",
		}}},
		map[string]any{"choices": []any{}, "usage": map[string]any{
			"prompt_tokens":     inputTokens,
			"completion_tokens": outputTokens,
		}},
	}
}

func waitForRunStatus(t *testing.T, ctx context.Context, st *store.Store, runID string, want domain.RunStatus) *domain.Run {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		run, err := st.GetRun(ctx, runID)
		require.NoError(t, err)
		if run.Status == want {
			return run
		}
		if run.Status == domain.RunFailed {
			t.Fatalf("run failed while waiting for %q: %s", want, run.Error)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for run status %q (got %q, error=%q)", want, run.Status, run.Error)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForDoneJobs(t *testing.T, ctx context.Context, st *store.Store, wantDone int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var done, failed int
		err := st.DB().QueryRowContext(ctx,
			`SELECT COALESCE(SUM(CASE WHEN status='done' THEN 1 ELSE 0 END),0),
			        COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0)
			 FROM jobs`).Scan(&done, &failed)
		require.NoError(t, err)
		if failed > 0 {
			t.Fatalf("expected no failed jobs, got %d", failed)
		}
		if done >= wantDone {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d done jobs (got %d)", wantDone, done)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func e2eNodeByRole(t *testing.T, ctx context.Context, st *store.Store, runID, role string) domain.Node {
	t.Helper()
	nodes, err := st.ListNodesByRun(ctx, runID)
	require.NoError(t, err)
	for _, n := range nodes {
		if n.AgentRole == role {
			return n
		}
	}
	t.Fatalf("no node with role %q in run %s", role, runID)
	return domain.Node{}
}

func TestEndToEndFakeLLMApprovalResumeFlow(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "e2e.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID:           e2eEngagementID,
		Name:         "E2E Engagement",
		Client:       "Acme",
		ContractRef:  "CTR-E2E",
		AuthorizedBy: "Operator",
		Status:       domain.EngagementActive,
		ValidFrom:    now.Add(-time.Hour),
		ValidTo:      now.Add(24 * time.Hour),
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-e2e", EngagementID: e2eEngagementID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", Note: "e2e scope", CreatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID:          e2eEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{"passive"},
		AllowedPacksTools:     []string{"web-mvp"},
		MaxRatePerMin:         60,
		AutoWebResearch:       true,
		DefaultBudgetTokens:   100000,
		UpdatedAt:             now,
	}))

	plan := planJSON(t, []agents.PlanNode{{
		Title:            "Recon step",
		AgentRole:        agents.RoleRecon,
		Instructions:     "Fetch http://example.com and report observations",
		ToolIntent:       []string{"http_fetch"},
		ExpectedOutput:   "observations",
		SuccessCriteria:  "page fetched and summarized",
		DependsOnNodeIDs: nil,
	}})
	workerReport := reportJSON(t, "recon done after approval",
		[]string{"approved fetch returned login page"},
		[]string{"possibly exposed admin panel"},
		[]agents.AgentFinding{{
			Title:       "Exposed admin panel",
			Severity:    "medium",
			Evidence:    "HTTP 200 /admin",
			Impact:      "admin UI exposed",
			Remediation: "restrict access",
			Confidence:  "high",
		}},
	)
	const reporterNarrative = "Recon completed with the approved fetch. The exposed admin panel remains an unverified candidate. Persistence and evasion activity was not performed."

	emptyReport := reportJSON(t, "depth pass found nothing new", nil, nil, nil)

	// The engine's depth-escalation loop (maybeAutoReplanForDepth, up to
	// maxDepthReplans) issues extra planner + worker passes after the first
	// worker pass while candidate/unverified findings remain, so a run is no
	// longer a fixed plan→recon→report triple. Script by agent role rather than a
	// global call index, and tally the usage actually served so the token-sum and
	// row-count assertions track the real sequence. Depth-replan worker passes
	// report nothing new, so the finding set and tool calls are unchanged.
	var expectedInput, expectedOutput, llmCalls int
	plannerUsage, reportUsage := 0, 0
	reconCalls := 0
	llm := &fakeChatLLM{t: t}
	llm.respond = func(w http.ResponseWriter, idx int) {
		sys := llm.snapshot()[idx].Body.Messages[0].Content
		serve := func(in, out int, chunks ...any) {
			expectedInput += in
			expectedOutput += out
			llmCalls++
			writeChatSSE(w, chunks...)
		}
		switch {
		case strings.Contains(sys, "planner agent"):
			plannerUsage++
			serve(100, 20, sseTextChunks(plan, 100, 20)...)
		case strings.Contains(sys, "recon agent"):
			reconCalls++
			switch reconCalls {
			case 1:
				serve(120, 10, sseToolCallChunks("call-1", "http_fetch", `{"url":"http://example.com"}`, 120, 10)...)
			case 2:
				serve(130, 30, sseTextChunks(workerReport, 130, 30)...)
			default:
				serve(60, 15, sseTextChunks(emptyReport, 60, 15)...)
			}
		default: // reporter
			reportUsage++
			serve(200, 80, sseTextChunks(reporterNarrative, 200, 80)...)
		}
	}
	llm.srv = httptest.NewServer(http.HandlerFunc(llm.serveHTTP))
	t.Cleanup(llm.srv.Close)

	const fakeAPIKey = "test-secret-key"
	q := queue.NewSQLite(st.DB())
	gwClient := gateway.New(providers.NewRegistry(), st)
	agentSet := agents.NewSet(gwClient)
	router := &fakeRouter{result: RouteResult{
		Profile: domain.ProviderProfile{
			ID:           "profile-e2e",
			Name:         "Fake Profile",
			Protocol:     domain.ProtocolOpenAIChat,
			BaseURL:      llm.srv.URL + "/v1",
			DefaultModel: "fake-model",
			Status:       "active",
		},
		Creds: providers.Credentials{APIKey: fakeAPIKey},
		Model: "fake-model",
	}}
	tools := &fakeTools{}

	const approvalID = "approval-e2e-1"
	const invocationID = "inv-e2e-needs-approval"
	proposedJSON := `{"tool":"http_fetch","args":{"url":"http://example.com"}}`
	tools.fn = func(tctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		if req.ToolName != "http_fetch" {
			return toolexec.ExecuteResult{}, fmt.Errorf("unexpected tool %q", req.ToolName)
		}
		switch idx {
		case 0:
			if req.ApprovalID != "" {
				return toolexec.ExecuteResult{}, fmt.Errorf("first call must not carry approval id")
			}
			ts := time.Now().UTC()
			if err := st.CreateToolInvocation(tctx, domain.ToolInvocation{
				ID:                    invocationID,
				RunID:                 req.RunID,
				NodeID:                req.NodeID,
				ToolName:              req.ToolName,
				ArgsJSON:              string(req.Args),
				NormalizedArgvJSON:    `["/usr/local/bin/rt-fetch","-X","GET","-url","http://example.com","-max-bytes","1048576"]`,
				Status:                domain.InvocationNeedsApproval,
				Risk:                  "medium",
				ScopeCheckJSON:        `{"allowed":true}`,
				ApprovalID:            approvalID,
				RateLimitSnapshotJSON: "{}",
				CreatedAt:             ts,
				UpdatedAt:             ts,
			}); err != nil {
				return toolexec.ExecuteResult{}, err
			}
			approval := domain.Approval{
				ID:                 approvalID,
				RunID:              req.RunID,
				NodeID:             req.NodeID,
				ToolInvocationID:   invocationID,
				Description:        "medium tool http_fetch: fetch in-scope URL",
				Risk:               "medium",
				ProposedActionJSON: proposedJSON,
				InvocationHash:     "e2e-invocation-hash",
				Status:             domain.ApprovalPending,
				RequestedAt:        ts,
				ExpiresAt:          ts.Add(15 * time.Minute),
			}
			if err := st.CreateApproval(tctx, approval); err != nil {
				return toolexec.ExecuteResult{}, err
			}
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{ApprovalID: approval.ID, Approval: approval}
		case 1:
			if req.ApprovalID != approvalID {
				return toolexec.ExecuteResult{}, fmt.Errorf("approved call got approval id %q", req.ApprovalID)
			}
			return toolexec.ExecuteResult{
				Invocation: domain.ToolInvocation{
					ID: invocationID, RunID: req.RunID, NodeID: req.NodeID,
					ToolName: req.ToolName, Status: domain.InvocationDone,
				},
				Output: "status: 200\nbody: approved fetch output",
			}, nil
		default:
			return toolexec.ExecuteResult{}, fmt.Errorf("unexpected tool call #%d", idx)
		}
	}

	eng := New(Config{
		Store:    st,
		Queue:    q,
		Agents:   agentSet,
		Tools:    tools,
		Router:   router,
		WorkerID: "e2e-worker",
	})
	eng.ControlPollInterval = 10 * time.Millisecond

	loopCtx, cancelLoop := context.WithCancel(ctx)
	loop := NewWorkerLoop(eng, discardLogger())
	loop.PollInterval = 5 * time.Millisecond
	loop.ReclaimInterval = 20 * time.Millisecond
	loopErr := make(chan error, 1)
	go func() { loopErr <- loop.Run(loopCtx) }()
	t.Cleanup(func() {
		cancelLoop()
		require.NoError(t, waitForError(t, loopErr, "worker loop to stop"))
	})

	run, err := eng.StartRun(ctx, e2eEngagementID, "assess http://example.com", domain.OriginAPI, "")
	require.NoError(t, err)

	paused := waitForRunStatus(t, ctx, st, run.ID, domain.RunPaused)
	require.False(t, paused.PauseRequested)

	approvals, err := st.ListApprovalsByRun(ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	approval := approvals[0]
	require.Equal(t, approvalID, approval.ID)
	require.Equal(t, run.ID, approval.RunID)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.Equal(t, "medium", approval.Risk)
	require.Equal(t, invocationID, approval.ToolInvocationID)
	require.Equal(t, "e2e-invocation-hash", approval.InvocationHash)
	require.Contains(t, approval.ProposedActionJSON, "http_fetch")
	require.True(t, approval.ExpiresAt.After(approval.RequestedAt))

	recon := e2eNodeByRole(t, ctx, st, run.ID, agents.RoleRecon)
	require.Equal(t, domain.NodeWaitingApproval, recon.Status)
	require.Equal(t, 1, recon.Attempts)
	require.Equal(t, approval.NodeID, recon.ID)
	require.Len(t, tools.snapshot(), 1)
	require.Empty(t, tools.snapshot()[0].ApprovalID)
	require.JSONEq(t, `{"url":"http://example.com"}`, string(tools.snapshot()[0].Args))
	require.Len(t, llm.snapshot(), 2) // planner + recon tool-call turn

	// Operator approves the pending approval and the resume job is queued.
	require.NoError(t, st.DecideApproval(ctx, approval.ID, domain.ApprovalApproved, "approved for e2e test", time.Now().UTC()))
	_, err = eng.EnqueueResume(ctx, run.ID)
	require.NoError(t, err)

	final := waitForRunStatus(t, ctx, st, run.ID, domain.RunCompleted)
	require.False(t, final.StartedAt.IsZero())
	require.False(t, final.EndedAt.IsZero())
	require.Empty(t, final.Error)
	// The run row is finalized before ExecuteRun releases its execution lease
	// and the worker loop marks the queue job done; wait for that tail step so
	// the lease and job row assertions below observe the settled state.
	waitForDoneJobs(t, ctx, st, 2)
	final, err = st.GetRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunCompleted, final.Status)
	require.Empty(t, final.ExecutionOwner)

	// Nodes: plan, recon, report all done; recon ran a second attempt after approval.
	nodes, err := st.ListNodesByRun(ctx, run.ID)
	require.NoError(t, err)
	// One plan + one recon node per planner call (initial + each depth replan),
	// plus the single report node.
	expectedNodes := 2*plannerUsage + 1
	require.Len(t, nodes, expectedNodes)
	for _, n := range nodes {
		require.Equal(t, domain.NodeDone, n.Status, "node %s (%s)", n.Title, n.AgentRole)
	}
	recon = e2eNodeByRole(t, ctx, st, run.ID, agents.RoleRecon)
	require.Equal(t, 2, recon.Attempts)
	require.Equal(t, domain.NodeReport, e2eNodeByRole(t, ctx, st, run.ID, agents.RoleReporter).Type)

	// Approval persisted as approved.
	storedApproval, err := st.GetApproval(ctx, approval.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, storedApproval.Status)
	require.Equal(t, "approved for e2e test", storedApproval.Reason)
	require.False(t, storedApproval.DecidedAt.IsZero())

	// Tool invocations: first required approval, second ran with the approval id.
	toolCalls := tools.snapshot()
	require.Len(t, toolCalls, 2)
	require.Empty(t, toolCalls[0].ApprovalID)
	require.Equal(t, approval.ID, toolCalls[1].ApprovalID)
	require.Equal(t, "http_fetch", toolCalls[1].ToolName)
	require.Equal(t, recon.ID, toolCalls[1].NodeID)
	require.JSONEq(t, `{"url":"http://example.com"}`, string(toolCalls[1].Args))

	// Fake LLM requests: planner, recon tool call, recon final report, reporter.
	reqs := llm.snapshot()
	require.Len(t, reqs, llmCalls)
	for _, req := range reqs {
		require.Equal(t, "/v1/chat/completions", req.Path)
		require.Equal(t, "Bearer "+fakeAPIKey, req.Auth)
		require.Equal(t, "fake-model", req.Body.Model)
		require.True(t, req.Body.Stream)
		require.NotNil(t, req.Body.StreamOptions)
		require.True(t, req.Body.StreamOptions.IncludeUsage)
		require.NotEmpty(t, req.Body.Messages)
		require.Equal(t, "system", req.Body.Messages[0].Role)
	}
	require.Contains(t, reqs[0].Body.Messages[0].Content, "Planner agent")
	require.Contains(t, reqs[1].Body.Messages[0].Content, "recon agent")
	var sawHTTPFetchTool bool
	for _, tool := range reqs[1].Body.Tools {
		if tool.Function.Name == "http_fetch" {
			sawHTTPFetchTool = true
		}
	}
	require.True(t, sawHTTPFetchTool, "worker request must advertise http_fetch")
	require.Contains(t, reqs[2].Body.Messages[0].Content, "recon agent")
	var sawApprovedToolResult bool
	for _, msg := range reqs[2].Body.Messages {
		if msg.Role == "tool" && msg.ToolCallID == "call-1" && strings.Contains(msg.Content, "approved fetch output") {
			sawApprovedToolResult = true
		}
	}
	require.True(t, sawApprovedToolResult, "second worker turn must include approved tool output")
	// The reporter is the final call; depth-replan planner/worker calls sit
	// between the first worker report (reqs[2]) and it.
	require.Contains(t, reqs[len(reqs)-1].Body.Messages[0].Content, "Reporter agent")

	// Hash-chained events include the full lifecycle.
	evs, err := st.ListEvents(ctx, &run.ID, 0, 1000)
	require.NoError(t, err)
	for _, kind := range []string{
		"run_created", "run_started", "node_started", "node_done", "plan_created",
		"tool_call", "tool_result", "approval_requested", "run_paused",
		"report_created", "graph_snapshot", "run_completed",
	} {
		require.True(t, hasEventKind(evs, kind), "missing event %q", kind)
	}
	require.Equal(t, 2, eventCount(evs, "tool_call"))
	require.Equal(t, 2, eventCount(evs, "tool_result"))
	require.Equal(t, 1, eventCount(evs, "approval_requested"))
	require.Equal(t, 1, eventCount(evs, "run_completed"))
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, fakeAPIKey)
	}
	require.NoError(t, st.VerifyEventChain(ctx))

	// Usage records persisted for every agent call with provider-reported usage.
	var usageRows, inputSum, outputSum, estimatedRows int
	err = st.DB().QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		        COALESCE(SUM(CASE WHEN estimated != 0 THEN 1 ELSE 0 END),0)
		 FROM usage_records WHERE run_id=?`, run.ID).
		Scan(&usageRows, &inputSum, &outputSum, &estimatedRows)
	require.NoError(t, err)
	require.Equal(t, llmCalls, usageRows)
	require.Equal(t, expectedInput, inputSum)
	require.Equal(t, expectedOutput, outputSum)
	require.Equal(t, 0, estimatedRows)
	roleRows, err := st.DB().QueryContext(ctx, `SELECT agent_role, COUNT(*) FROM usage_records WHERE run_id=? GROUP BY agent_role`, run.ID)
	require.NoError(t, err)
	roleCounts := map[string]int{}
	for roleRows.Next() {
		var role string
		var count int
		require.NoError(t, roleRows.Scan(&role, &count))
		roleCounts[role] = count
	}
	require.NoError(t, roleRows.Err())
	require.NoError(t, roleRows.Close())
	require.Equal(t, map[string]int{"planner": plannerUsage, "recon": reconCalls, "reporter": reportUsage}, roleCounts)

	// Final graph snapshot holds all three completed nodes.
	snap, err := st.GetLatestGraphSnapshot(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, "final", snap.Label)
	require.Equal(t, 1, snap.Seq)
	var snapNodes []domain.Node
	require.NoError(t, json.Unmarshal([]byte(snap.NodesJSON), &snapNodes))
	require.Len(t, snapNodes, expectedNodes)
	for _, n := range snapNodes {
		require.Equal(t, domain.NodeDone, n.Status)
	}
	snaps, err := st.ListGraphSnapshotsByRun(ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, snaps, 1)

	// Report case item and agent-derived case items exist.
	items, err := st.ListCaseItemsByRun(ctx, run.ID)
	require.NoError(t, err)
	var hasReport, hasFinding bool
	for _, item := range items {
		switch item.Kind {
		case domain.CaseNote:
			if item.Title == "Report" {
				hasReport = true
				require.Equal(t, agents.RoleReporter, item.ProvenanceAgent)
				require.Contains(t, item.ContentJSON, "report_kind")
				require.Contains(t, item.ContentJSON, "markdown_en")
				require.Contains(t, item.ContentJSON, "markdown_vi")
				require.Contains(t, item.ContentJSON, "Exposed admin panel")
				require.Contains(t, item.ContentJSON, reporterNarrative)
			}
		case domain.CaseFinding:
			if item.Title == "Exposed admin panel" {
				hasFinding = true
			}
		}
	}
	require.True(t, hasReport, "expected report case item")
	require.True(t, hasFinding, "expected worker finding case item")

	// All queue jobs processed by the worker loop are done.
	jobRows, err := st.DB().QueryContext(ctx, `SELECT kind, status, attempts, last_error FROM jobs`)
	require.NoError(t, err)
	jobKinds := map[string]int{}
	for jobRows.Next() {
		var kind, status, lastError string
		var attempts int
		require.NoError(t, jobRows.Scan(&kind, &status, &attempts, &lastError))
		require.Equal(t, "done", status, "job kind %s", kind)
		require.Equal(t, 1, attempts, "job kind %s", kind)
		require.Empty(t, lastError)
		jobKinds[kind]++
	}
	require.NoError(t, jobRows.Err())
	require.NoError(t, jobRows.Close())
	require.Equal(t, map[string]int{JobKindRun: 1, JobKindResume: 1}, jobKinds)
}
