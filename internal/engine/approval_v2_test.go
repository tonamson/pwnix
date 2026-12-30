package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/toolexec"
)

func TestApprovalDoesNotBlockIndependentNode(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}

	plan := planJSON(t, []agents.PlanNode{
		{Title: "A approval step", AgentRole: agents.RoleRecon, Instructions: "fetch the page", SuccessCriteria: "fetched"},
		{Title: "B independent step", AgentRole: agents.RoleAnalyst, Instructions: "analyze", SuccessCriteria: "analyzed"},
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
					ID: "call-a", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`,
				}}}, nil
			}
			return gateway.CallResult{Text: reportJSON(t, "A done after approval", []string{"approved output"}, nil, nil)}, nil
		case agents.RoleAnalyst:
			return gateway.CallResult{Text: reportJSON(t, "B done", []string{"independent observation"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "# Report\n\nAll good. Persistence and evasion activity was not performed."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
	proposed := `{"tool":"http_fetch","args":{"url":"http://example.com"},"image_id":"sha256:aaa","network_mode":"gateway"}`
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		switch req.ApprovalID {
		case "":
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-v2-a",
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-v2-a",
					Risk: "medium", ProposedActionJSON: proposed, Status: domain.ApprovalPending,
				},
			}
		case "appr-v2-a":
			return toolexec.ExecuteResult{
				Invocation: domain.ToolInvocation{
					ID: "inv-v2-a", RunID: req.RunID, NodeID: req.NodeID,
					ToolName: req.ToolName, Status: domain.InvocationDone,
				},
				Output: "approved fetch output",
			}, nil
		default:
			return toolexec.ExecuteResult{}, fmt.Errorf("unexpected approval id %q", req.ApprovalID)
		}
	}

	run, err := h.eng.StartRun(h.ctx, testEngagementID, "approval does not block", domain.OriginAPI, "")
	require.NoError(t, err)
	job := h.claimJob("test-worker")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	paused := h.requireRunStatus(run.ID, domain.RunPaused)
	require.False(t, paused.PauseRequested)
	reconNode := h.nodeByRole(run.ID, agents.RoleRecon)
	analystNode := h.nodeByRole(run.ID, agents.RoleAnalyst)
	require.Equal(t, domain.NodeWaitingApproval, reconNode.Status)
	require.Equal(t, domain.NodeDone, analystNode.Status, "independent node must run to done while A waits")

	var state workerNodeState
	require.NoError(t, json.Unmarshal([]byte(reconNode.OutputJSON), &state))
	require.Equal(t, "awaiting_approval", state.Phase)
	require.Equal(t, "appr-v2-a", state.ApprovalID)
	require.Len(t, state.ApprovalHash, 64)
	require.True(t, state.HashCanonical)
	require.NotNil(t, state.ToolCall)
	require.Equal(t, "http_fetch", state.ToolCall.Name)
	require.JSONEq(t, `{"url":"http://example.com"}`, state.ToolCall.Arguments)

	apr, err := h.st.GetApproval(h.ctx, "appr-v2-a")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, domain.ApprovalKindToolInvocation, apr.ApprovalKind)
	require.Equal(t, testEngagementID, apr.EngagementID)
	require.Equal(t, state.ApprovalHash, apr.InvocationHash)
	require.Equal(t, "inv-v2-a", apr.ToolInvocationID)
	require.Equal(t, *h.now, apr.RequestedAt)
	require.Equal(t, h.now.Add(15*time.Minute), apr.ExpiresAt)
	require.Contains(t, apr.ProposedActionJSON, "http_fetch")
	require.Empty(t, apr.ConsumedAt)

	tools := h.tools.snapshot()
	require.Len(t, tools, 1, "approval-gated tool must not execute before approval")
	require.Empty(t, tools[0].ApprovalID)

	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "approval_requested"))
	require.Equal(t, 1, eventCount(evs, "run_paused"))
	var approvalEventIdx, analystDoneIdx, runPausedIdx int = -1, -1, -1
	for i, ev := range evs {
		switch ev.Kind {
		case "approval_requested":
			approvalEventIdx = i
			payload := cleanupEventPayload(t, ev)
			require.Equal(t, "appr-v2-a", payload["approval_id"])
			require.Equal(t, state.ApprovalHash, payload["approval_hash"])
			require.Equal(t, reconNode.ID, payload["node_id"])
			require.Equal(t, "http_fetch", payload["tool_name"])
			require.NotContains(t, ev.PayloadJSON, "http://example.com")
			requireNotContainsSecret(t, ev.PayloadJSON)
		case "node_done":
			if ev.NodeID == analystNode.ID {
				analystDoneIdx = i
			}
		case "run_paused":
			runPausedIdx = i
			payload := cleanupEventPayload(t, ev)
			require.Equal(t, "approval_required", payload["reason"])
		}
	}
	require.GreaterOrEqual(t, approvalEventIdx, 0)
	require.GreaterOrEqual(t, analystDoneIdx, 0)
	require.GreaterOrEqual(t, runPausedIdx, 0)
	require.Less(t, approvalEventIdx, analystDoneIdx, "approval requested before independent node finishes")
	require.Less(t, analystDoneIdx, runPausedIdx, "run pauses only after independent node is done")

	cps := h.checkpoints(run.ID)
	require.NotEmpty(t, cps)
	require.Equal(t, "awaiting_approval", lastCheckpointPhase(t, h, run.ID))
	var cpState map[string]any
	require.NoError(t, json.Unmarshal([]byte(cps[len(cps)-1].StateJSON), &cpState))
	require.Equal(t, "awaiting_approval", cpState["phase"])
	require.Equal(t, "appr-v2-a", cpState["pending_approval_id"])
	require.Equal(t, state.ApprovalHash, cpState["approval_hash"])
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	_, err = h.eng.Approvals.Decide(h.ctx, "appr-v2-a", domain.ApprovalApproved, "approved by operator")
	require.NoError(t, err)
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	h.requireRunStatus(run.ID, domain.RunQueued)
	resumeJob := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, resumeJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *resumeJob))

	h.requireRunStatus(run.ID, domain.RunCompleted)
	reconNode = h.nodeByRole(run.ID, agents.RoleRecon)
	analystNode = h.nodeByRole(run.ID, agents.RoleAnalyst)
	require.Equal(t, domain.NodeDone, reconNode.Status)
	require.Equal(t, domain.NodeDone, analystNode.Status)
	require.Equal(t, 2, reconCalls)
	tools = h.tools.snapshot()
	require.Len(t, tools, 2)
	require.Empty(t, tools[0].ApprovalID)
	require.Equal(t, "appr-v2-a", tools[1].ApprovalID)
	require.JSONEq(t, `{"url":"http://example.com"}`, string(tools[1].Args))

	apr, err = h.st.GetApproval(h.ctx, "appr-v2-a")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, apr.Status)
	require.False(t, apr.ConsumedAt.IsZero())
	require.Equal(t, "invocation:inv-v2-a", apr.ConsumedRef)
	_, err = h.eng.Approvals.Consume(h.ctx, "appr-v2-a", state.ApprovalHash, "engine", "invocation:inv-v2-a")
	require.ErrorIs(t, err, approval.ErrApprovalConsumed, "replaying the consumed approval must fail")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func requireNotContainsSecret(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{"supersecret", "sk-live-", "password=", "Bearer "} {
		require.NotContains(t, s, secret)
	}
}

func TestApprovalSingleUseReplayAndWrongHashRejected(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := providers.ToolCall{ID: "call-single", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`}
	proposed := `{"tool":"http_fetch","args":{"url":"http://example.com"}}`
	toolCalls := 0
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if req.ApprovalID == "" {
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-single",
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-single",
					Risk: "medium", ProposedActionJSON: proposed,
				},
			}
		}
		toolCalls++
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: "inv-single", RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}

	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.Equal(t, "appr-single", outcome.ApprovalID)
	apr, err := h.st.GetApproval(h.ctx, "appr-single")
	require.NoError(t, err)
	require.Len(t, apr.InvocationHash, 64)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, 0, toolCalls)

	// Executing without approval must be denied and never call the tool.
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "pending")
	require.Equal(t, 0, toolCalls)

	require.NoError(t, h.st.DecideApproval(h.ctx, apr.ID, domain.ApprovalApproved, "ok", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, 1, toolCalls)
	stored, err := h.st.GetApproval(h.ctx, apr.ID)
	require.NoError(t, err)
	require.False(t, stored.ConsumedAt.IsZero())
	require.Equal(t, "invocation:inv-single", stored.ConsumedRef)

	// Replay of the consumed approval is rejected without executing the tool.
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "already used")
	require.Equal(t, 1, toolCalls)
	_, err = h.eng.Approvals.Consume(h.ctx, apr.ID, stored.InvocationHash, "engine", "invocation:inv-single")
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// Wrong/tampered invocation arguments for a fresh approved approval are rejected.
	tamperedCall := providers.ToolCall{ID: "call-wrong", Name: "http_fetch", Arguments: `{"url":"http://example.com/b"}`}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: "appr-wrong",
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-wrong",
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com/b"}}`,
			},
		}
	}
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, tamperedCall, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.Equal(t, "appr-wrong", outcome.ApprovalID)
	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-wrong", domain.ApprovalApproved, "ok", *h.now))
	changedCall := providers.ToolCall{ID: "call-wrong", Name: "http_fetch", Arguments: `{"url":"http://evil.example/c"}`}
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, changedCall, "appr-wrong")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "does not match")
	wrongApproval, err := h.st.GetApproval(h.ctx, "appr-wrong")
	require.NoError(t, err)
	require.True(t, wrongApproval.ConsumedAt.IsZero(), "hash-mismatched retry must not consume the approval")

	// Tampering only the stored approval hash is rejected on resume with the
	// state-captured canonical hash; the tool never executes.
	tamperedCall2 := providers.ToolCall{ID: "call-wrong2", Name: "http_fetch", Arguments: `{"url":"http://example.com/d"}`}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: "appr-hash-row",
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-hash-row",
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com/d"}}`,
			},
		}
	}
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, tamperedCall2, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	rowApr, err := h.st.GetApproval(h.ctx, "appr-hash-row")
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, rowApr.ID, domain.ApprovalApproved, "ok", *h.now))
	expectedHash := rowApr.InvocationHash
	_, err = h.st.DB().ExecContext(h.ctx, `UPDATE approvals SET invocation_hash=? WHERE id=?`, strings.Repeat("0", 64), rowApr.ID)
	require.NoError(t, err)
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		t.Fatalf("tool must not execute on hash mismatch")
		return toolexec.ExecuteResult{}, nil
	}
	outcome, err = h.eng.executeApprovedToolCallWithState(h.ctx, run, node, tamperedCall2, rowApr.ID, expectedHash, true)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "does not match")
	rowApr, err = h.st.GetApproval(h.ctx, "appr-hash-row")
	require.NoError(t, err)
	require.True(t, rowApr.ConsumedAt.IsZero())
}

// TestApprovedReplayWithSanitizedIPTargetExecutes guards the regression where
// an in-scope IP target (e.g. http://127.0.0.1:3000/) could never run: the
// approval service masks IPs in the stored ProposedActionJSON, so on resume the
// engine's value match compared the redacted proposal against the real call,
// denied with "does not match invocation", and the tool never executed.
func TestApprovedReplayWithSanitizedIPTargetExecutes(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	// Approval service masks IPs at rest, exactly like the production wiring
	// (store.TextSanitizer = anon.LocalIPRedactor().Redact).
	h.st.TextSanitizer = func(v string) string {
		return strings.ReplaceAll(v, "127.0.0.1", "[REDACTED-IP]")
	}
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }, Sanitizer: h.st.SanitizeText}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := providers.ToolCall{ID: "call-ip", Name: "http_fetch", Arguments: `{"url":"http://127.0.0.1:3000/"}`}
	proposed := `{"tool":"http_fetch","args":{"url":"http://127.0.0.1:3000/"}}`
	toolCalls := 0
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if req.ApprovalID == "" {
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-ip",
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-ip",
					Risk: "medium", ProposedActionJSON: proposed,
				},
			}
		}
		toolCalls++
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: "inv-ip", RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}

	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	apr, err := h.st.GetApproval(h.ctx, "appr-ip")
	require.NoError(t, err)
	// The stored proposal is redacted, but the call replays the real IP.
	require.Contains(t, apr.ProposedActionJSON, "[REDACTED-IP]")
	require.NotContains(t, apr.ProposedActionJSON, "127.0.0.1")

	require.NoError(t, h.st.DecideApproval(h.ctx, apr.ID, domain.ApprovalApproved, "ok", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, apr.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, 1, toolCalls)
	stored, err := h.st.GetApproval(h.ctx, apr.ID)
	require.NoError(t, err)
	require.False(t, stored.ConsumedAt.IsZero())

	// A genuinely different target must still be rejected at the engine gate
	// (non-IP text is unaffected by the sanitizer, so the value match catches it).
	call2 := providers.ToolCall{ID: "call-ip2", Name: "http_fetch", Arguments: `{"url":"http://127.0.0.1:3000/"}`}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: "appr-ip2",
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-ip2",
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://127.0.0.1:3000/"}}`,
			},
		}
	}
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, call2, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-ip2", domain.ApprovalApproved, "ok", *h.now))
	evil := providers.ToolCall{ID: "call-ip2", Name: "http_fetch", Arguments: `{"url":"http://evil.example/x"}`}
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, evil, "appr-ip2")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "does not match")
}

func TestApprovalPendingReuseAndNoAutoApprove(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := providers.ToolCall{ID: "call-reuse", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`}
	calls := 0
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		calls++
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: fmt.Sprintf("appr-reuse-%d", calls),
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: fmt.Sprintf("inv-reuse-%d", calls),
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com"}}`,
			},
		}
	}
	out1, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, out1.Status)
	out2, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, out2.Status)
	require.Equal(t, out1.ApprovalID, out2.ApprovalID, "pending approval for same node/tool/args is reused")
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	require.Equal(t, domain.ApprovalPending, approvals[0].Status)

	// No auto-approval: retry without an operator decision stays denied/pending.
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		t.Fatalf("unapproved tool must not execute")
		return toolexec.ExecuteResult{}, nil
	}
	outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, out1.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "pending")
}

func TestApprovalCanonicalHashChangesOnArgsPolicyImageNetwork(t *testing.T) {
	type hashCase struct {
		name       string
		args       string
		preview    string
		policyCaps string
		policyMode domain.ApprovalMode
	}
	basePreview := `{"tool":"http_fetch","args":{"url":"http://example.com"},"image_id":"sha256:base","network_mode":"gateway","approval_class":"web","risk":"medium"}`
	compute := func(t *testing.T, tc hashCase) string {
		t.Helper()
		h := newHarness(t)
		h.seedAll(0)
		if tc.policyCaps != "" || tc.policyMode != "" {
			mode := tc.policyMode
			if mode == "" {
				mode = domain.ApprovalModeRiskBased
			}
			require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
				EngagementID: testEngagementID, ApprovalMode: mode,
				PassiveSourcesEnabled: []string{"passive"}, AllowedPacksTools: []string{"web-mvp"},
				CapsJSON: tc.policyCaps, UpdatedAt: *h.now,
			}))
		}
		h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
		run, node := newInternalRunNode(h, agents.RoleRecon)
		args := tc.args
		if args == "" {
			args = `{"url":"http://example.com"}`
		}
		preview := tc.preview
		if preview == "" {
			preview = basePreview
		}
		call := providers.ToolCall{ID: "call-hash", Name: "http_fetch", Arguments: args}
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-hash-" + tc.name,
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-hash-" + tc.name,
					Risk: "medium", ProposedActionJSON: preview,
				},
			}
		}
		out, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusNeedsApproval, out.Status)
		apr, err := h.st.GetApproval(h.ctx, out.ApprovalID)
		require.NoError(t, err)
		require.Len(t, apr.InvocationHash, 64)
		return apr.InvocationHash
	}
	base := compute(t, hashCase{name: "base"})
	argsChanged := compute(t, hashCase{
		name: "args", args: `{"url":"http://example.com/other"}`,
		preview: `{"tool":"http_fetch","args":{"url":"http://example.com/other"},"image_id":"sha256:base","network_mode":"gateway","approval_class":"web","risk":"medium"}`,
	})
	imageChanged := compute(t, hashCase{
		name:    "image",
		preview: `{"tool":"http_fetch","args":{"url":"http://example.com"},"image_id":"sha256:other","network_mode":"gateway","approval_class":"web","risk":"medium"}`,
	})
	networkChanged := compute(t, hashCase{
		name:    "network",
		preview: `{"tool":"http_fetch","args":{"url":"http://example.com"},"image_id":"sha256:base","network_mode":"none","approval_class":"web","risk":"medium"}`,
	})
	policyChanged := compute(t, hashCase{name: "policy", policyCaps: `{"max_actions":3}`})
	policyModeChanged := compute(t, hashCase{name: "policymode", policyMode: domain.ApprovalModeStrict})
	require.NotEqual(t, base, argsChanged)
	require.NotEqual(t, base, imageChanged)
	require.NotEqual(t, base, networkChanged)
	require.NotEqual(t, base, policyChanged)
	require.NotEqual(t, base, policyModeChanged)
}

func TestApprovalExpiredApprovedRejectedWithoutExecution(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := providers.ToolCall{ID: "call-exp", Name: "http_fetch", Arguments: `{"url":"http://example.com"}`}
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
			ApprovalID: "appr-exp",
			Approval: domain.Approval{
				RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-exp",
				Risk: "medium", ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com"}}`,
			},
		}
	}
	out, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, out.Status)
	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-exp", domain.ApprovalApproved, "ok", *h.now))
	*h.now = h.now.Add(16 * time.Minute)
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		t.Fatalf("expired approval must not execute tool")
		return toolexec.ExecuteResult{}, nil
	}
	outcome, err := h.eng.executeApprovedToolCall(h.ctx, run, node, call, "appr-exp")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "expired")
	apr, err := h.st.GetApproval(h.ctx, "appr-exp")
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())
}

func TestApprovalResumeRunEnqueuesForRunningWaitingNode(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	run := domain.Run{
		ID: "run-running-waiting", EngagementID: testEngagementID, Goal: "running waiting",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
		ID: "node-waiting-running", RunID: run.ID, Type: domain.NodeAgent, AgentRole: agents.RoleRecon,
		Status: domain.NodeWaitingApproval, Title: "waiting", InputJSON: "{}",
		OutputJSON: `{"phase":"awaiting_approval","approval_id":"appr-running","approval_hash":"` + strings.Repeat("a", 64) + `"}`,
		CreatedAt:  *h.now, UpdatedAt: *h.now,
	}))
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	cur, err := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.RunRunning, cur.Status)
	require.True(t, hasEventKind(h.events(run.ID), "run_resume_requested"))
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, job.Kind)
	var payload ResumeJobPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, run.ID, payload.RunID)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
