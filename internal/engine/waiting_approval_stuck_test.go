package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
)

// TestResumeFailsStuckWaitingApprovalOnMismatch reproduces a run oscillation
// where an agent node stayed in waiting_approval forever. The node was
// bound to an approval row with status=approved but its ProposedActionJSON no
// longer matched the stored tool_call, so validateAndConsumeExternalApproval
// returned a denial text (not an error). The resume path then silently cleared
// state, let the worker LLM re-request approval, and the node re-entered
// waiting_approval with a fresh (or the same) approval_id; nothing advanced
// and the run toggled running<->paused on every resume job.
//
// Expected behaviour after the fix: the resume path surfaces the denial by
// marking the node Failed so the operator sees why and the oscillation stops.
func TestResumeFailsStuckWaitingApprovalOnMismatch(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, node := newInternalRunNode(h, agents.RoleRecon)

	// Arrange: node is waiting_approval with a saved tool_call, and an
	// already-approved approval whose ProposedActionJSON's `args` deliberately
	// disagrees with the saved tool_call arguments. This is the same shape the
	// stuck production nodes had: approval.status=approved but the value match
	// inside validateAndConsumeExternalApproval fails.
	call := workerStateToolCall{
		ID:        "call-stuck",
		Name:      "http_fetch",
		Arguments: `{"url":"http://example.com/real"}`,
	}
	state := workerNodeState{
		Phase:      "awaiting_approval",
		ApprovalID: "appr-stuck",
		ToolCall:   &call,
		Nonce:      "nonce-stuck",
	}
	stateJSON, err := json.Marshal(state)
	require.NoError(t, err)
	node.Status = domain.NodeWaitingApproval
	node.OutputJSON = string(stateJSON)
	node.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *node))

	approval := domain.Approval{
		ID:                 "appr-stuck",
		EngagementID:       testEngagementID,
		RunID:              run.ID,
		NodeID:             node.ID,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		Status:             domain.ApprovalApproved,
		Risk:               "high",
		ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com/mismatch"}}`,
		RequestedAt:        *h.now,
	}
	require.NoError(t, h.st.CreateApproval(h.ctx, approval))

	// Without the fix, the awaiting branch would silently append a denied
	// tool_result, clear state and fall through to the worker LLM. Script the
	// gateway to return a trivially-valid report so that without the fix the
	// node would end up Done despite the approval never having been consumed.
	// This makes the assertion below non-trivial: only the fix surfaces the
	// denial as NodeFailed.
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: reportJSON(t, "fell through with denied approval", []string{"obs"}, nil, nil)}, nil
	}

	// Act: resume the waiting node.
	err = h.eng.executeWorkerNode(h.ctx, run, node)
	require.Error(t, err, "mismatched approved approval must surface as a node failure")

	// Assert: node left waiting_approval and landed in a terminal failed state.
	got, gerr := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, gerr)
	require.NotEqual(t, domain.NodeWaitingApproval, got.Status,
		"node must not remain waiting_approval after a denied-on-resume mismatch")
	require.Equal(t, domain.NodeFailed, got.Status,
		"denial on resume must move the node to failed, not back to waiting")

	// The approval row is not consumed (match failed before Consume), confirming
	// the test really exercised the mismatch branch.
	aprAfter, aerr := h.st.GetApproval(h.ctx, "appr-stuck")
	require.NoError(t, aerr)
	require.True(t, aprAfter.ConsumedAt.IsZero(),
		"approval must not be consumed when value match fails")
}

// TestResumeExpiredApprovalReasksInsteadOfFailing: an approval that lapsed
// while the run sat paused (operator pause, watchdog pause) must not kill the
// node/run. Live evidence: run 08811264 node 484a6f23 failed at 10:07:56 with
// `approved tool "http_request" denied on resume: approval "22b4ca72-…" expired`
// and the whole run went to failed. The worker must instead see the expiry as
// a denied tool result and ask for a fresh approval.
func TestResumeExpiredApprovalReasksInsteadOfFailing(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, node := newInternalRunNode(h, agents.RoleRecon)

	call := workerStateToolCall{
		ID:        "call-expired",
		Name:      "http_fetch",
		Arguments: `{"url":"http://example.com/real"}`,
	}
	state := workerNodeState{
		Phase:      "awaiting_approval",
		ApprovalID: "appr-expired",
		ToolCall:   &call,
		Nonce:      "nonce-expired",
	}
	stateJSON, err := json.Marshal(state)
	require.NoError(t, err)
	node.Status = domain.NodeWaitingApproval
	node.OutputJSON = string(stateJSON)
	node.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *node))

	approval := domain.Approval{
		ID:                 "appr-expired",
		EngagementID:       testEngagementID,
		RunID:              run.ID,
		NodeID:             node.ID,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		Status:             domain.ApprovalApproved,
		Risk:               "high",
		ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com/real"}}`,
		RequestedAt:        *h.now,
		ExpiresAt:          h.now.Add(-time.Hour),
	}
	require.NoError(t, h.st.CreateApproval(h.ctx, approval))

	// The worker turn after the denial ends the node cleanly. Script the
	// gateway to return a valid report so the assertion is about the node
	// surviving rather than about the denial text.
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: reportJSON(t, "re-asked for a fresh approval", []string{"obs"}, nil, nil)}, nil
	}

	require.NoError(t, h.eng.executeWorkerNode(h.ctx, run, node),
		"an expired approval must not fail the node")

	got, gerr := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, gerr)
	require.NotEqual(t, domain.NodeFailed, got.Status,
		"expired approval must re-ask, not fail the node")
	aprAfter, aerr := h.st.GetApproval(h.ctx, "appr-expired")
	require.NoError(t, aerr)
	require.True(t, aprAfter.ConsumedAt.IsZero(), "expired approval must not be consumed")
}

// TestResumeConsumedApprovalReasksInsteadOfFailing: two resume jobs can race
// for the same approved node (a stale resume re-enters it). The approval was
// already consumed by the first one, so validateAndConsumeExternalApproval
// denies with "already used or consumed" — that must not fail the node (and
// with it the whole run). Live evidence: run 5c731f4d node 33670c06 failed at
// 10:29:17 with `approved tool "nikto_scan" denied on resume: approval "a8b0fa82-…"
// was already used or consumed`.
func TestResumeConsumedApprovalReasksInsteadOfFailing(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	run, node := newInternalRunNode(h, agents.RoleRecon)

	call := workerStateToolCall{
		ID:        "call-consumed",
		Name:      "http_fetch",
		Arguments: `{"url":"http://example.com/consumed"}`,
	}
	state := workerNodeState{
		Phase:      "awaiting_approval",
		ApprovalID: "appr-consumed",
		ToolCall:   &call,
		Nonce:      "nonce-consumed",
	}
	stateJSON, err := json.Marshal(state)
	require.NoError(t, err)
	node.Status = domain.NodeWaitingApproval
	node.OutputJSON = string(stateJSON)
	node.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateNode(h.ctx, *node))

	approval := domain.Approval{
		ID:                 "appr-consumed",
		EngagementID:       testEngagementID,
		RunID:              run.ID,
		NodeID:             node.ID,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		Status:             domain.ApprovalApproved,
		Risk:               "high",
		ProposedActionJSON: `{"tool":"http_fetch","args":{"url":"http://example.com/consumed"}}`,
		RequestedAt:        *h.now,
	}
	// Bind the approval to the exact canonical invocation hash and consume it
	// first, so the resumed call passes every check except "already consumed".
	hash, herr := h.eng.computeEngineToolApprovalHash(h.ctx, run, node,
		providers.ToolCall{ID: call.ID, Name: call.Name, Arguments: call.Arguments}, &approval)
	require.NoError(t, herr)
	approval.InvocationHash = hash
	require.NoError(t, h.st.CreateApproval(h.ctx, approval))
	svc := h.eng.effectiveApprovals()
	require.NotNil(t, svc)
	_, cerr := svc.Consume(h.ctx, approval.ID, hash, "engine", "invocation:inv-consumed")
	require.NoError(t, cerr)

	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: reportJSON(t, "re-asked after consumed approval", []string{"obs"}, nil, nil)}, nil
	}

	require.NoError(t, h.eng.executeWorkerNode(h.ctx, run, node),
		"a consumed approval must not fail the node")

	got, gerr := h.st.GetNode(h.ctx, node.ID)
	require.NoError(t, gerr)
	require.NotEqual(t, domain.NodeFailed, got.Status,
		"consumed approval must re-ask, not fail the node")
}
