package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/toolexec"
)

type fakeInternalTools struct {
	mu    sync.Mutex
	calls []inteltools.Request
	fn    func(ctx context.Context, req inteltools.Request, index int) (inteltools.Result, error)
}

func (f *fakeInternalTools) IsInternalTool(name string) bool { return inteltools.IsInternalTool(name) }

func (f *fakeInternalTools) Execute(ctx context.Context, req inteltools.Request) (inteltools.Result, error) {
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, idx)
	}
	return defaultFakeInternalResult(req)
}

func (f *fakeInternalTools) snapshot() []inteltools.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]inteltools.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

func defaultFakeInternalResult(req inteltools.Request) (inteltools.Result, error) {
	switch req.ToolName {
	case inteltools.ToolWebSearch:
		return inteltools.Result{Output: `{"results":[{"title":"Advisory","url":"https://example.org/a","snippet":"sanitized snippet"}],"sanitized_query":"apache 2.4.49","removed_kinds":["hostname"],"citations":[{"source":"search:brave","url":"https://example.org/a","fetched_at":"2026-12-17T12:00:00Z","sha256":"abc"}],"stale":false}`}, nil
	case inteltools.ToolWebFetch:
		return inteltools.Result{
			Output:      `{"url":"https://nvd.nist.gov/vuln/detail/CVE-2021-41773","title":"NVD","snippet":"sanitized","fetched_at":"2026-12-17T12:00:00Z","sha256":"def","artifact_id":"art-web-1","citation":{"source":"web_fetch","url":"https://nvd.nist.gov/vuln/detail/CVE-2021-41773","fetched_at":"2026-12-17T12:00:00Z","sha256":"def"}}`,
			ArtifactIDs: []string{"art-web-1"},
		}, nil
	default:
		return inteltools.Result{Output: `{"candidates":[{"cve_id":"CVE-2021-41773","confidence":"high","match_reason":"version match"}],"total":1,"stale":true,"sources_queried":["nvd"],"citations":[{"source":"nvd","url":"https://nvd.nist.gov/vuln/detail/CVE-2021-41773"}]}`}, nil
	}
}

func seedIntelPolicy(t *testing.T, h *harness, mutate func(*domain.EngagementPolicy)) {
	t.Helper()
	h.seedEngagement()
	h.seedScopeAndRates()
	pol := domain.EngagementPolicy{
		EngagementID:          testEngagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{policy.PackCVEResearch},
		AutoWebResearch:       false,
		UpdatedAt:             *h.now,
	}
	if mutate != nil {
		mutate(&pol)
	}
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
}

func newInternalRunNode(h *harness, role string) (*domain.Run, *domain.Node) {
	h.t.Helper()
	now := *h.now
	run := &domain.Run{
		ID:               "run-" + uuid.NewString(),
		EngagementID:     testEngagementID,
		Goal:             "internal intel tool test",
		Origin:           domain.OriginAPI,
		Status:           domain.RunRunning,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
		StartedAt:        now,
	}
	require.NoError(h.t, h.st.CreateRun(h.ctx, *run))
	node := &domain.Node{
		ID:         "node-" + uuid.NewString(),
		RunID:      run.ID,
		Type:       domain.NodeAgent,
		AgentRole:  role,
		Status:     domain.NodeRunning,
		Title:      "intel node",
		InputJSON:  "{}",
		OutputJSON: "{}",
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	require.NoError(h.t, h.st.CreateNode(h.ctx, *node))
	return run, node
}

func internalToolCall(name, args string) providers.ToolCall {
	return providers.ToolCall{ID: "call-" + uuid.NewString(), Name: name, Arguments: args}
}

func eventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestInternalToolLowRiskExecutesWithoutApproval(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
	}

	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := internalToolCall(inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache","version":"2.4.49"}]}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status)
	require.Empty(t, outcome.Error)
	require.Contains(t, outcome.Output, `"candidates"`)
	require.Contains(t, outcome.Output, `"stale":true`)
	require.Contains(t, outcome.Output, `"citations"`)

	require.Len(t, fake.snapshot(), 1)
	require.Empty(t, h.tools.snapshot(), "sandbox Tools.Execute must not be called for internal tools")

	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 1)
	inv := invocations[0]
	require.Equal(t, inteltools.ToolTechToCVE, inv.ToolName)
	require.Equal(t, domain.InvocationDone, inv.Status)
	require.Equal(t, "low", inv.Risk)
	require.Equal(t, run.ID, inv.RunID)
	require.Equal(t, node.ID, inv.NodeID)
	require.Empty(t, inv.ApprovalID)

	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "tool_call"))
	require.Equal(t, 1, eventCount(evs, "tool_result"))
	var resultEv *domain.Event
	for i := range evs {
		if evs[i].Kind == "tool_result" {
			resultEv = &evs[i]
		}
	}
	require.NotNil(t, resultEv)
	payload := eventPayload(t, *resultEv)
	require.Equal(t, "done", payload["status"])
	require.Equal(t, inteltools.ToolTechToCVE, payload["tool_name"])
	require.Equal(t, inv.ID, payload["invocation_id"])
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolRoleAllowlist(t *testing.T) {
	cases := []struct {
		name       string
		role       string
		tool       string
		args       string
		autoWeb    bool
		wantStatus string
	}{
		{"reporter denied all intel tools", agents.RoleReporter, inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}]}`, false, agents.ToolStatusDenied},
		{"planner denied intel tools", agents.RolePlanner, inteltools.ToolCVESearch, `{"query":"apache"}`, false, agents.ToolStatusDenied},
		{"verifier cannot call web_search", agents.RoleVerifier, inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`, true, agents.ToolStatusDenied},
		{"exploit can call web_search", agents.RoleExploit, inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`, true, agents.ToolStatusDone},
		{"recon can call web_search", agents.RoleRecon, inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`, true, agents.ToolStatusDone},
		{"verifier can call tech_to_cve", agents.RoleVerifier, inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}]}`, false, agents.ToolStatusDone},
		{"analyst can call advisory_search", agents.RoleAnalyst, inteltools.ToolAdvisorySearch, `{"ecosystem":"npm","package":"lodash"}`, false, agents.ToolStatusDone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) { p.AutoWebResearch = tc.autoWeb })
			fake := &fakeInternalTools{}
			h.eng.InternalTools = fake
			run, node := newInternalRunNode(h, tc.role)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tc.tool, tc.args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, outcome.Status)
			if tc.wantStatus == agents.ToolStatusDenied {
				require.Contains(t, outcome.Error, "not allowed for role")
				require.Empty(t, fake.snapshot())
				approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
				require.NoError(t, err)
				require.Empty(t, approvals)
			} else {
				require.Len(t, fake.snapshot(), 1)
			}
			evs := h.events(run.ID)
			require.Equal(t, 1, eventCount(evs, "tool_result"))
			b, err := json.Marshal(evs)
			require.NoError(t, err)
			require.Contains(t, string(b), tc.wantStatus)
		})
	}
}

func TestInternalToolArgsValidation(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)

	cases := []struct {
		name string
		tool string
		args string
	}{
		{"malformed json", inteltools.ToolTechToCVE, `{"technologies":[`},
		{"unknown field", inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}],"bogus":true}`},
		{"missing required", inteltools.ToolWebSearch, `{}`},
		{"engagement override", inteltools.ToolWebSearch, `{"query":"apache","engagement_id":"other-engagement"}`},
		{"wrong type", inteltools.ToolCVEEnrich, `{"cve_ids":"CVE-2021-41773"}`},
		{"trailing content", inteltools.ToolWebFetch, `{"url":"https://nvd.nist.gov/x"} trailing`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tc.tool, tc.args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusFailed, outcome.Status)
			require.Contains(t, outcome.Error, "invalid arguments")
			require.NotEmpty(t, outcome.Output)
			var errOut map[string]any
			require.NoError(t, json.Unmarshal([]byte(outcome.Output), &errOut))
			require.Equal(t, "failed", errOut["status"])
			require.Equal(t, tc.tool, errOut["tool"])
		})
	}
	require.Empty(t, fake.snapshot())
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, invocations)
	for _, ev := range h.events(run.ID) {
		if ev.Kind == "tool_result" {
			require.Equal(t, "failed", eventPayload(t, ev)["status"])
		}
	}
}

func TestInternalToolAutoWebResearchStrictAndPackRestriction(t *testing.T) {
	t.Run("auto_web_research bypasses approval for web tools", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) { p.AutoWebResearch = true })
		fake := &fakeInternalTools{}
		h.eng.InternalTools = fake
		run, node := newInternalRunNode(h, agents.RoleAnalyst)
		for _, tc := range []struct{ tool, args string }{
			{inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`},
			{inteltools.ToolWebFetch, `{"url":"https://nvd.nist.gov/vuln/detail/CVE-2021-41773"}`},
		} {
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tc.tool, tc.args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDone, outcome.Status, tc.tool)
		}
		require.Len(t, fake.snapshot(), 2)
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 2)
		for _, inv := range invocations {
			require.Equal(t, domain.InvocationDone, inv.Status)
		}
	})

	t.Run("strict mode requires approval even for low intel and auto web research", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.ApprovalMode = domain.ApprovalModeStrict
			p.AutoWebResearch = true
		})
		fake := &fakeInternalTools{}
		h.eng.InternalTools = fake
		run, node := newInternalRunNode(h, agents.RoleRecon)
		for _, tc := range []struct{ tool, args string }{
			{inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}]}`},
			{inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`},
		} {
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tc.tool, tc.args), "nonce", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, tc.tool)
			require.NotEmpty(t, outcome.ApprovalID)
		}
		require.Empty(t, fake.snapshot())
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, approvals, 2)
		for _, a := range approvals {
			require.Equal(t, domain.ApprovalPending, a.Status)
		}
	})

	t.Run("allowed packs/tools restriction denies intel tools", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
			p.AllowedPacksTools = []string{"web-mvp"}
			p.AutoWebResearch = true
		})
		fake := &fakeInternalTools{}
		h.eng.InternalTools = fake
		run, node := newInternalRunNode(h, agents.RoleRecon)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status)
		require.Contains(t, outcome.Error, "not in allowed")
		require.Empty(t, fake.snapshot())
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)
	})
}

func TestInternalToolWebSearchApprovalFlow(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
	}

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "research CVE", SuccessCriteria: "researched"},
	})
	secretQuery := `{"query":"example.com apache 2.4.49 CVE-2021-41773 password=supersecret sk-live-abcdef123456","max_results":3}`
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-web-1", Name: inteltools.ToolWebSearch, Arguments: secretQuery,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "recon researched", []string{"research result received"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "web research approval", "", "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	h.requireRunStatus(run.ID, domain.RunPaused)
	reconNode := h.nodeByRole(run.ID, "recon")
	require.Equal(t, domain.NodeWaitingApproval, reconNode.Status)
	var state workerNodeState
	require.NoError(t, json.Unmarshal([]byte(reconNode.OutputJSON), &state))
	require.Equal(t, "awaiting_approval", state.Phase)
	require.NotEmpty(t, state.ApprovalID)
	require.NotNil(t, state.ToolCall)
	require.Equal(t, inteltools.ToolWebSearch, state.ToolCall.Name)
	require.NotContains(t, state.ToolCall.Arguments, "supersecret")
	require.NotContains(t, state.ToolCall.Arguments, "sk-live")
	require.NotContains(t, state.ToolCall.Arguments, "example.com")
	require.Contains(t, state.ToolCall.Arguments, "CVE-2021-41773")
	require.NotContains(t, reconNode.OutputJSON, "supersecret")
	require.NotContains(t, reconNode.OutputJSON, "sk-live")
	require.NotContains(t, reconNode.OutputJSON, "example.com")
	require.Empty(t, fake.snapshot(), "web_search must not execute before approval")
	require.Empty(t, h.tools.snapshot())

	approval, err := h.st.GetApproval(h.ctx, state.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.Equal(t, "medium", approval.Risk)
	require.Equal(t, run.ID, approval.RunID)
	require.Equal(t, reconNode.ID, approval.NodeID)
	require.Equal(t, *h.now, approval.RequestedAt)
	require.Equal(t, h.now.Add(15*time.Minute), approval.ExpiresAt)
	require.Len(t, approval.InvocationHash, 64)
	require.Contains(t, approval.Description, inteltools.ToolWebSearch)
	require.NotContains(t, approval.Description, "supersecret")

	var proposed struct {
		Tool string         `json:"tool"`
		Args map[string]any `json:"args"`
	}
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, inteltools.ToolWebSearch, proposed.Tool)
	require.NotNil(t, proposed.Args)
	require.NotContains(t, approval.ProposedActionJSON, "supersecret")
	require.NotContains(t, approval.ProposedActionJSON, "sk-live")
	require.NotContains(t, approval.ProposedActionJSON, "example.com")
	require.Contains(t, approval.ProposedActionJSON, "CVE-2021-41773")

	invocation, err := h.st.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, invocation.Status)
	require.Equal(t, approval.ID, invocation.ApprovalID)
	require.Equal(t, inteltools.ToolWebSearch, invocation.ToolName)
	require.Equal(t, "medium", invocation.Risk)
	require.NotContains(t, invocation.ArgsJSON, "supersecret")
	require.NotContains(t, invocation.ArgsJSON, "sk-live")
	require.NotContains(t, invocation.ArgsJSON, "example.com")
	require.Contains(t, invocation.ArgsJSON, "CVE-2021-41773")
	require.JSONEq(t, invocation.ArgsJSON, state.ToolCall.Arguments)
	proposedArgsJSON, err := json.Marshal(proposed.Args)
	require.NoError(t, err)
	require.JSONEq(t, invocation.ArgsJSON, string(proposedArgsJSON))
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "approval_requested"))
	require.True(t, hasEventKind(evs, "run_paused"))
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "supersecret")
		require.NotContains(t, ev.PayloadJSON, "sk-live")
		require.NotContains(t, ev.PayloadJSON, "example.com")
	}
	// tool_call + tool_result(needs_approval) before the pause events.
	require.Equal(t, 1, eventCount(evs, "tool_call"))
	require.Equal(t, 1, eventCount(evs, "tool_result"))

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	h.requireRunStatus(run.ID, domain.RunQueued)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))

	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Len(t, fake.snapshot(), 1)
	req := fake.snapshot()[0]
	require.Equal(t, inteltools.ToolWebSearch, req.ToolName)
	require.Equal(t, testEngagementID, req.EngagementID)
	require.JSONEq(t, invocation.ArgsJSON, string(req.Args))
	require.NotContains(t, string(req.Args), "supersecret")
	require.NotContains(t, string(req.Args), "sk-live")
	require.NotContains(t, string(req.Args), "example.com")
	require.Contains(t, string(req.Args), "CVE-2021-41773")
	require.Same(t, fake, h.eng.InternalTools)
	require.Empty(t, h.tools.snapshot(), "approved internal tool must not hit the sandbox")
	inv, err := h.st.GetToolInvocation(h.ctx, invocation.ID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, inv.Status)
	require.JSONEq(t, invocation.ArgsJSON, inv.ArgsJSON)

	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	foundToolResult := false
	for _, m := range msgs {
		require.NotContains(t, m.ContentJSON, "supersecret")
		require.NotContains(t, m.ContentJSON, "sk-live")
		require.NotContains(t, m.ContentJSON, "example.com")
		if m.Role != "tool" {
			continue
		}
		foundToolResult = true
		require.Contains(t, m.ContentJSON, "UNTRUSTED")
		require.Contains(t, m.ContentJSON, "citations")
		require.Contains(t, m.ContentJSON, "sanitized_query")
	}
	require.True(t, foundToolResult)

	evs = h.events(run.ID)
	require.Equal(t, 2, eventCount(evs, "tool_call"))
	require.Equal(t, 2, eventCount(evs, "tool_result"))
	require.True(t, hasEventKind(evs, "run_completed"))
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "supersecret")
		require.NotContains(t, ev.PayloadJSON, "sk-live")
		require.NotContains(t, ev.PayloadJSON, "example.com")
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolWebSearchApprovalDeniedFlow(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "research CVE", SuccessCriteria: "researched"},
	})
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-web-deny", Name: inteltools.ToolWebSearch, Arguments: `{"query":"apache 2.4.49"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "adapted after denial", []string{"denied but continued"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "web research denial", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)

	reconNode := h.nodeByRole(run.ID, "recon")
	var state workerNodeState
	require.NoError(t, json.Unmarshal([]byte(reconNode.OutputJSON), &state))
	require.NotEmpty(t, state.ApprovalID)
	require.NoError(t, h.st.DecideApproval(h.ctx, state.ApprovalID, domain.ApprovalDenied, "out of policy", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))

	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Empty(t, fake.snapshot(), "denied web_search must never execute")
	require.Equal(t, 2, reconCalls)

	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	foundDenied := false
	for _, m := range msgs {
		if m.Role == "tool" && strings.Contains(m.ContentJSON, "tool_denied") {
			foundDenied = true
			require.Contains(t, m.ContentJSON, "out of policy")
		}
	}
	require.True(t, foundDenied)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolApprovalValidation(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)

	// Tampered args: hash mismatch must deny without executing.
	callA := internalToolCall(inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, callA, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	approvalA, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, approvalA.ID, domain.ApprovalApproved, "", *h.now))

	tampered := internalToolCall(inteltools.ToolWebSearch, `{"query":"nginx 1.0.0"}`)
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, tampered, approvalA.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "does not match")
	require.Empty(t, fake.snapshot())
	invA, err := h.st.GetToolInvocation(h.ctx, approvalA.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, invA.Status)

	// Expired approval must deny without executing.
	callE := internalToolCall(inteltools.ToolWebSearch, `{"query":"expired query"}`)
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, callE, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	approvalE, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, approvalE.ID, domain.ApprovalApproved, "", *h.now))
	*h.now = h.now.Add(16 * time.Minute)
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, callE, approvalE.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "expired")
	require.Empty(t, fake.snapshot())

	// Single-use: executing the same approval twice must not rerun the tool.
	callS := internalToolCall(inteltools.ToolWebSearch, `{"query":"single use query"}`)
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, callS, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	approvalS, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, approvalS.ID, domain.ApprovalApproved, "", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, callS, approvalS.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status)
	require.Len(t, fake.snapshot(), 1)
	invS, err := h.st.GetToolInvocation(h.ctx, approvalS.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, invS.Status)

	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, callS, approvalS.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "already used")
	require.Len(t, fake.snapshot(), 1, "replayed approval must not execute the tool twice")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolServiceErrorBecomesStructuredFailure(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{
		fn: func(ctx context.Context, req inteltools.Request, _ int) (inteltools.Result, error) {
			return inteltools.Result{}, fmt.Errorf("%w: nvd sk-live-abcdef123456", intel.ErrSourceDisabled)
		},
	}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolCVESearch, `{"query":"apache"}`), "nonce", "")
	require.NoError(t, err, "service errors must not fail the run call")
	// A disabled upstream source is a structured tool failure (not a policy deny).
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "source disabled")
	require.NotContains(t, outcome.Error, "sk-live")
	require.NotContains(t, outcome.Output, "sk-live")
	require.True(t, json.Valid([]byte(outcome.Output)))
	var errOut map[string]any
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &errOut))
	require.Equal(t, "failed", errOut["status"])
	require.Contains(t, errOut["error"], "source disabled")

	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 1)
	require.Equal(t, domain.InvocationFailed, invocations[0].Status)
	current, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, current.Status)

	evs := h.events(run.ID)
	resultEv := evs[len(evs)-1]
	require.Equal(t, "tool_result", resultEv.Kind)
	payload := eventPayload(t, resultEv)
	require.Equal(t, "failed", payload["status"])
	require.Contains(t, payload["error"], "source disabled")
	require.NotContains(t, resultEv.PayloadJSON, "sk-live")

	// Nil internal executor is also a structured failure and never reaches the sandbox.
	h.eng.InternalTools = nil
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called")
	}
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}]}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "not configured")
	require.Empty(t, h.tools.snapshot())
}

func TestInternalToolLowRiskArgsRedactedBeforePersistAndExecution(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := internalToolCall(inteltools.ToolCVESearch, `{"query":"apache password=supersecret sk-live-abcdef123456"}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status)

	require.Len(t, fake.snapshot(), 1)
	req := fake.snapshot()[0]
	require.NotContains(t, string(req.Args), "supersecret")
	require.NotContains(t, string(req.Args), "sk-live")
	require.Contains(t, string(req.Args), "apache")
	invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, invocations, 1)
	require.JSONEq(t, string(req.Args), invocations[0].ArgsJSON)
	require.NotContains(t, invocations[0].ArgsJSON, "supersecret")
	require.NotContains(t, invocations[0].ArgsJSON, "sk-live")
}

func TestInternalToolWebFetchArgsSanitizedForApprovalAndExecution(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)
	rawArgs := `{"url":"https://nvd.nist.gov/x?token=supersecret&target=example.com&cve=CVE-2021-41773#frag"}`
	call := internalToolCall(inteltools.ToolWebFetch, rawArgs)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.Empty(t, fake.snapshot())

	approval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, approval.ProposedActionJSON, "supersecret")
	require.NotContains(t, approval.ProposedActionJSON, "example.com")
	require.NotContains(t, approval.ProposedActionJSON, "frag")
	require.Contains(t, approval.ProposedActionJSON, "CVE-2021-41773")
	require.Contains(t, approval.ProposedActionJSON, "https")

	invocation, err := h.st.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.NotContains(t, invocation.ArgsJSON, "supersecret")
	require.NotContains(t, invocation.ArgsJSON, "example.com")
	require.NotContains(t, invocation.ArgsJSON, "frag")
	require.Contains(t, invocation.ArgsJSON, "CVE-2021-41773")
	var stored struct {
		URL string `json:"url"`
	}
	require.NoError(t, json.Unmarshal([]byte(invocation.ArgsJSON), &stored))
	parsed, err := url.Parse(stored.URL)
	require.NoError(t, err)
	require.Equal(t, "https", parsed.Scheme)
	require.Equal(t, "nvd.nist.gov", parsed.Host)
	require.Equal(t, "[REDACTED]", parsed.Query().Get("token"))
	require.Equal(t, "[REDACTED]", parsed.Query().Get("target"))
	require.Equal(t, "CVE-2021-41773", parsed.Query().Get("cve"))

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
	// Execution receives the exact sanitized canonical args that were hashed.
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status)
	require.Len(t, fake.snapshot(), 1)
	req := fake.snapshot()[0]
	require.JSONEq(t, invocation.ArgsJSON, string(req.Args))
	require.NotContains(t, string(req.Args), "supersecret")
	require.NotContains(t, string(req.Args), "example.com")
	require.Contains(t, string(req.Args), "CVE-2021-41773")
	invDone, err := h.st.GetToolInvocation(h.ctx, invocation.ID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, invDone.Status)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolStrictCVESearchApprovalResumeSanitized(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) {
		p.ApprovalMode = domain.ApprovalModeStrict
	})
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
	}

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "search CVE", SuccessCriteria: "searched"},
	})
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-cve-1", Name: inteltools.ToolCVESearch, Arguments: `{"query":"apache password=supersecret"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "search done", []string{"cve result received"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "strict cve search", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)
	reconNode := h.nodeByRole(run.ID, "recon")
	var state workerNodeState
	require.NoError(t, json.Unmarshal([]byte(reconNode.OutputJSON), &state))
	require.NotNil(t, state.ToolCall)
	require.NotEmpty(t, state.ApprovalID)
	require.Equal(t, inteltools.ToolCVESearch, state.ToolCall.Name)
	require.NotContains(t, reconNode.OutputJSON, "supersecret")
	require.Contains(t, state.ToolCall.Arguments, "password=[REDACTED]")
	require.Empty(t, fake.snapshot())

	approval, err := h.st.GetApproval(h.ctx, state.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	require.NotContains(t, approval.ProposedActionJSON, "supersecret")
	require.Contains(t, approval.ProposedActionJSON, "password=[REDACTED]")
	invocation, err := h.st.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationNeedsApproval, invocation.Status)
	require.NotContains(t, invocation.ArgsJSON, "supersecret")
	require.JSONEq(t, invocation.ArgsJSON, state.ToolCall.Arguments)
	// Hash above is bound to the sanitized args currently in state/invocation.
	require.Equal(t, computeInternalInvocationHash(testEngagementID, inteltools.ToolCVESearch, invocation.ArgsJSON), approval.InvocationHash)

	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	for _, m := range msgs {
		require.NotContains(t, m.ContentJSON, "supersecret")
	}

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 2, reconCalls)
	require.Len(t, fake.snapshot(), 1)
	req := fake.snapshot()[0]
	require.JSONEq(t, invocation.ArgsJSON, string(req.Args))
	require.NotContains(t, string(req.Args), "supersecret")
	require.Contains(t, string(req.Args), "password=[REDACTED]")
	invDone, err := h.st.GetToolInvocation(h.ctx, invocation.ID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, invDone.Status)
	for _, ev := range h.events(run.ID) {
		require.NotContains(t, ev.PayloadJSON, "supersecret")
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolWebFetchStrictApprovalResumeSanitized(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, errors.New("sandbox must not be called for internal tools")
	}

	plan := planJSON(t, []agents.PlanNode{
		{Title: "Recon step", AgentRole: "recon", Instructions: "fetch advisory", SuccessCriteria: "fetched"},
	})
	rawArgs := `{"url":"https://nvd.nist.gov/password=supersecret/x?token=querysecret&cve=CVE-2021-41773"}`
	reconCalls := 0
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			return gateway.CallResult{Text: plan}, nil
		case agents.RoleRecon:
			reconCalls++
			if reconCalls == 1 {
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-fetch-1", Name: inteltools.ToolWebFetch, Arguments: rawArgs,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "fetch done", []string{"advisory fetched"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report"}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "web fetch approval", "", "")
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunPaused)
	reconNode := h.nodeByRole(run.ID, "recon")
	var state workerNodeState
	require.NoError(t, json.Unmarshal([]byte(reconNode.OutputJSON), &state))
	require.NotNil(t, state.ToolCall)
	require.NotEmpty(t, state.ApprovalID)
	require.Equal(t, inteltools.ToolWebFetch, state.ToolCall.Name)
	for _, secret := range []string{"supersecret", "querysecret"} {
		require.NotContains(t, reconNode.OutputJSON, secret)
	}
	require.Contains(t, state.ToolCall.Arguments, "CVE-2021-41773")

	approval, err := h.st.GetApproval(h.ctx, state.ApprovalID)
	require.NoError(t, err)
	for _, secret := range []string{"supersecret", "querysecret"} {
		require.NotContains(t, approval.ProposedActionJSON, secret)
	}
	require.Contains(t, approval.ProposedActionJSON, "CVE-2021-41773")
	invocation, err := h.st.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.NotContains(t, invocation.ArgsJSON, "supersecret")
	require.NotContains(t, invocation.ArgsJSON, "querysecret")
	require.JSONEq(t, invocation.ArgsJSON, state.ToolCall.Arguments)
	require.Equal(t, computeInternalInvocationHash(testEngagementID, inteltools.ToolWebFetch, invocation.ArgsJSON), approval.InvocationHash)

	var stored struct {
		URL string `json:"url"`
	}
	require.NoError(t, json.Unmarshal([]byte(invocation.ArgsJSON), &stored))
	u, err := url.Parse(stored.URL)
	require.NoError(t, err)
	require.Equal(t, "https", u.Scheme)
	require.Equal(t, "nvd.nist.gov", u.Host)
	require.Contains(t, u.Path, "[REDACTED]")
	require.Equal(t, "[REDACTED]", u.Query().Get("token"))
	require.Equal(t, "CVE-2021-41773", u.Query().Get("cve"))

	thread, err := h.st.GetOrCreateAgentThread(h.ctx, run.ID, reconNode.ID)
	require.NoError(t, err)
	msgs, err := h.st.ListAgentMessages(h.ctx, thread.ID)
	require.NoError(t, err)
	for _, m := range msgs {
		require.NotContains(t, m.ContentJSON, "supersecret")
		require.NotContains(t, m.ContentJSON, "querysecret")
	}

	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
	_, err = h.enqueueResumeAndCheck(run.ID)
	require.NoError(t, err)
	require.NoError(t, h.eng.HandleJob(h.ctx, *h.claimJob("test-worker")))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 2, reconCalls)
	require.Len(t, fake.snapshot(), 1)
	req := fake.snapshot()[0]
	require.JSONEq(t, invocation.ArgsJSON, string(req.Args))
	require.NotContains(t, string(req.Args), "supersecret")
	require.NotContains(t, string(req.Args), "querysecret")
	invDone, err := h.st.GetToolInvocation(h.ctx, invocation.ID)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, invDone.Status)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestInternalToolMaxLengthSanitizeExpansion(t *testing.T) {
	const maxLen = 1000
	expansion := len("password=[REDACTED]") - len("password=x")
	require.Positive(t, expansion)

	t.Run("near maxLength with secret expansion approve/resume succeeds", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, func(p *domain.EngagementPolicy) { p.ApprovalMode = domain.ApprovalModeStrict })
		fake := &fakeInternalTools{}
		h.eng.InternalTools = fake
		run, node := newInternalRunNode(h, agents.RoleRecon)
		fitsSuffix := " password=x"
		// Raw length stays within schema maxLength; sanitized length also fits
		// (997..1000) so approve/resume re-validation must succeed.
		rawLen := maxLen - expansion - 1
		query := strings.Repeat("a", rawLen-len(fitsSuffix)) + fitsSuffix
		require.Equal(t, rawLen, len(query))
		rawArgs, err := json.Marshal(map[string]string{"query": query})
		require.NoError(t, err)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolCVESearch, string(rawArgs)), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
		approval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
		require.NoError(t, err)
		invocation, err := h.st.GetToolInvocation(h.ctx, approval.ToolInvocationID)
		require.NoError(t, err)
		require.NotContains(t, invocation.ArgsJSON, "supersecret")
		var stored struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.Unmarshal([]byte(invocation.ArgsJSON), &stored))
		require.Equal(t, rawLen+expansion, len(stored.Query))
		require.LessOrEqual(t, len(stored.Query), maxLen)
		require.Contains(t, stored.Query, "password=[REDACTED]")
		require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
		// Resume uses the persisted sanitized args, exactly like node state.
		resumedCall := internalToolCall(inteltools.ToolCVESearch, invocation.ArgsJSON)
		outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, resumedCall, approval.ID)
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Len(t, fake.snapshot(), 1)
		require.JSONEq(t, invocation.ArgsJSON, string(fake.snapshot()[0].Args))
	})

	t.Run("sanitized expansion beyond maxLength is rejected before approval", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		fake := &fakeInternalTools{}
		h.eng.InternalTools = fake
		run, node := newInternalRunNode(h, agents.RoleRecon)
		suffix := " password=x"
		query := strings.Repeat("a", maxLen-len(suffix)) + suffix
		require.Equal(t, maxLen, len(query))
		rawArgs, err := json.Marshal(map[string]string{"query": query})
		require.NoError(t, err)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolCVESearch, string(rawArgs)), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, outcome.Status)
		require.Contains(t, outcome.Error, "after sanitization")
		require.Empty(t, fake.snapshot())
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals)
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, invocations)
	})
}

func TestInternalToolSanitizationFailClosed(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake

	// Invalid internal tool_call message args are replaced by a safe placeholder
	// (never persisted raw).
	run, node := newInternalRunNode(h, agents.RoleRecon)
	msg := h.eng.sanitizeInternalToolCallMessage(h.ctx, run, providers.Message{
		Role: providers.RoleAssistant,
		Content: []providers.ContentPart{{
			Type: "tool_call", ToolCallID: "c1", ToolName: inteltools.ToolWebSearch,
			Arguments: `{"query":"malformed supersecret`,
		}},
	})
	require.Equal(t, "{}", msg.Content[0].Arguments)
	require.NotContains(t, msg.Content[0].Arguments, "supersecret")

	// saveAwaitingApproval fails closed on sanitize failure and leaves state untouched.
	node.OutputJSON = "{}"
	err := h.eng.saveAwaitingApproval(h.ctx, testEngagementID, node, providers.ToolCall{
		ID: "c2", Name: inteltools.ToolWebSearch, Arguments: `{"query":"malformed supersecret`,
	}, "approval-x", "nonce")
	require.Error(t, err)
	require.Equal(t, "{}", node.OutputJSON)

	// A web_search query that is empty after sanitization fails without approval.
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolWebSearch, `{"query":"example.com"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "empty after sanitization")
	require.Empty(t, fake.snapshot())
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	// web_fetch URLs whose host is the engagement target are rejected.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolWebFetch, `{"url":"https://example.com/advisory"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Contains(t, outcome.Error, "engagement scope")
	require.NotContains(t, outcome.Error, "example.com")
	require.Empty(t, fake.snapshot())
}

func TestInternalToolOutputCapJSONSafe(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	big := `{"candidates":[],"big":"` + strings.Repeat("é", 70000) + `"}`
	fake := &fakeInternalTools{
		fn: func(ctx context.Context, req inteltools.Request, _ int) (inteltools.Result, error) {
			return inteltools.Result{Output: big}, nil
		},
	}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolTechToCVE, `{"technologies":[{"name":"apache"}]}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status)
	require.LessOrEqual(t, len(outcome.Output), inteltools.MaxOutputBytes)
	require.True(t, utf8.ValidString(outcome.Output))
	require.True(t, json.Valid([]byte(outcome.Output)), outcome.Output[:min(120, len(outcome.Output))])
	var wrapper struct {
		Truncated bool   `json:"truncated"`
		Partial   string `json:"partial"`
	}
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &wrapper))
	require.True(t, wrapper.Truncated)
	require.NotEmpty(t, wrapper.Partial)
}

func TestToolSpecsForRoleIncludesInternalTools(t *testing.T) {
	names := func(role string) []string {
		var out []string
		for _, spec := range toolSpecsForRole(role) {
			out = append(out, spec.Name)
		}
		return out
	}
	internalOnly := func(role string) []string {
		var out []string
		for _, spec := range toolSpecsForRole(role) {
			if inteltools.IsInternalTool(spec.Name) {
				out = append(out, spec.Name)
				require.NotEmpty(t, spec.Description)
				require.NotEmpty(t, spec.InputSchema)
			}
		}
		return out
	}
	require.ElementsMatch(t, []string{
		inteltools.ToolTechToCVE, inteltools.ToolCVESearch, inteltools.ToolCVEFresh, inteltools.ToolCVEEnrich,
		inteltools.ToolAdvisorySearch, inteltools.ToolWebSearch, inteltools.ToolWebFetch,
	}, internalOnly(agents.RoleRecon))
	require.ElementsMatch(t, []string{
		inteltools.ToolTechToCVE, inteltools.ToolCVESearch, inteltools.ToolCVEFresh, inteltools.ToolCVEEnrich,
		inteltools.ToolAdvisorySearch, inteltools.ToolWebFetch,
	}, internalOnly(agents.RoleVerifier))
	require.Empty(t, internalOnly(agents.RoleReporter))
	require.Empty(t, internalOnly(agents.RolePlanner))
	// Existing sandbox specs remain present alongside internal specs.
	reconNames := names(agents.RoleRecon)
	require.Contains(t, reconNames, "http_fetch")
	require.NotContains(t, reconNames, "poc_runner")
}

func TestInternalToolApprovedInvocationNotFoundIsDenied(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := internalToolCall(inteltools.ToolWebSearch, `{"query":"apache 2.4.49"}`)
	outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, "missing-approval")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "not found")
	require.Empty(t, fake.snapshot())
}

func TestInternalToolOutcomeSanitizedArgumentsOnApprovalAndFailure(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	fake := &fakeInternalTools{}
	h.eng.InternalTools = fake
	run, node := newInternalRunNode(h, agents.RoleRecon)

	// Approval path: outcome carries canonical sanitized args (no target host).
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolWebSearch, `{"query":"example.com Apache 2.4.49"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.NotEmpty(t, outcome.ApprovalID)
	require.NotEmpty(t, outcome.SanitizedArguments)
	require.NotContains(t, outcome.SanitizedArguments, "example.com")
	require.Contains(t, outcome.SanitizedArguments, "Apache")

	// Invalid JSON args fail closed with an empty object placeholder.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolWebSearch, `{"query":"unterminated`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Equal(t, "{}", outcome.SanitizedArguments)

	// Args that sanitize to empty fail closed with an empty object placeholder.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolWebSearch, `{"query":"example.com"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	require.Equal(t, "{}", outcome.SanitizedArguments)

	// Role-denied path still returns sanitized canonical args, never raw secrets.
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, internalToolCall(inteltools.ToolTechToCVE, `{"technologies":[{"name":"Apache HTTP Server","vendor":"Apache","version":"2.4.49"}]}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status)
	require.Contains(t, outcome.SanitizedArguments, "Apache HTTP Server")
	require.NotContains(t, outcome.SanitizedArguments, "password")
}
