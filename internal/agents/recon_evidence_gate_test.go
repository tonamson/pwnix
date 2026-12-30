package agents

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/gateway"
	"pwnix/internal/providers"
)

// reconReport is a valid AgentReport the model may return. Without the evidence
// gate, a recon worker that emits this on iteration 1 (no tool call) would be
// accepted with zero evidence, leaving the pipeline nothing to analyze.
const reconReport = `{"status":"done","summary":"s","observations":[],"hypotheses":["maybe vulnerable"],"findings":[],"artifacts":[],"proposed_next":[]}`

// groundedReconReport carries substantive content (an observation and a finding)
// but no live tool call. The harness also supports grounding from the knowledge
// base or a prior resume, so the gate must accept this without a re-prompt; only
// an entirely empty report (reconReport) is re-prompted.
const groundedReconReport = `{"status":"done","summary":"s","observations":["Observed nginx 1.24"],"hypotheses":[],"findings":[{"title":"Exposed admin","severity":"high","evidence":"GET /admin 200","impact":"x","remediation":"y","confidence":"high"}],"artifacts":[],"proposed_next":[]}`

func evidenceGateToolSpecs() []providers.ToolSpec {
	return []providers.ToolSpec{{Name: "http_fetch", Description: "fetch", InputSchema: json.RawMessage(`{"type":"object"}`)}}
}

// TestReconEvidenceGateRepromptsThenAcceptsAfterFetch proves recon cannot
// conclude without reaching its target: a report with no fetch is rejected and
// re-prompted, and once http_fetch succeeds the next report is accepted.
func TestReconEvidenceGateRepromptsThenAcceptsAfterFetch(t *testing.T) {
	gw := &fakeGateway{results: []gateway.CallResult{
		{Text: reconReport}, // iter 1: tries to conclude with no fetch
		{Text: "fetching", ToolCalls: []providers.ToolCall{{ID: "c1", Name: "http_fetch", Arguments: `{"url":"https://app.acme.test/"}`}}}, // iter 2: fetches after nudge
		{Text: reconReport}, // iter 3: concludes with evidence
	}}
	s := NewSet(gw)
	var fetched bool
	res, err := s.RunWorker(context.Background(), WorkerRequest{
		Call: testCallContext(), Role: RoleRecon, Goal: "g", Instructions: "probe https://app.acme.test",
		SuccessCriteria: "c", Nonce: "n", MaxIterations: 8, ToolSpecs: evidenceGateToolSpecs(),
		ExecuteTool: func(ctx context.Context, call providers.ToolCall) (ToolCallOutcome, error) {
			fetched = true
			return ToolCallOutcome{Status: ToolStatusDone, Output: "HTTP/1.1 200 OK"}, nil
		},
	})
	require.NoError(t, err)
	require.Equal(t, ReportStatusDone, res.Report.Status)
	require.True(t, fetched, "http_fetch must have been executed")
	require.Equal(t, 3, res.Iterations)
	require.Len(t, gw.calls, 3)
	// The nudge on the second model call must demand http_fetch.
	require.Contains(t, messageTexts(gw.calls[1].Req.Messages), "http_fetch")
}

// TestReconEvidenceGateAcceptsWhenFetchAlreadyHappened: a recon that fetches
// first and then reports is accepted with no extra re-prompt.
func TestReconEvidenceGateAcceptsWhenFetchAlreadyHappened(t *testing.T) {
	gw := &fakeGateway{results: []gateway.CallResult{
		{Text: "fetching", ToolCalls: []providers.ToolCall{{ID: "c1", Name: "http_fetch", Arguments: `{"url":"https://app.acme.test/"}`}}},
		{Text: reconReport},
	}}
	s := NewSet(gw)
	res, err := s.RunWorker(context.Background(), WorkerRequest{
		Call: testCallContext(), Role: RoleRecon, Goal: "g", Instructions: "i",
		SuccessCriteria: "c", Nonce: "n", MaxIterations: 8, ToolSpecs: evidenceGateToolSpecs(),
		ExecuteTool: func(ctx context.Context, call providers.ToolCall) (ToolCallOutcome, error) {
			return ToolCallOutcome{Status: ToolStatusDone, Output: "HTTP/1.1 200 OK"}, nil
		},
	})
	require.NoError(t, err)
	require.Equal(t, ReportStatusDone, res.Report.Status)
	require.Equal(t, 2, res.Iterations)
}

// TestReconEvidenceGateAcceptsGroundedReportWithoutFetch: a recon report that
// surfaces findings or observations is accepted even with no live http_fetch,
// since the gate only re-prompts an entirely empty report.
func TestReconEvidenceGateAcceptsGroundedReportWithoutFetch(t *testing.T) {
	gw := &fakeGateway{results: []gateway.CallResult{{Text: groundedReconReport}}}
	s := NewSet(gw)
	res, err := s.RunWorker(context.Background(), WorkerRequest{
		Call: testCallContext(), Role: RoleRecon, Goal: "g", Instructions: "i",
		SuccessCriteria: "c", Nonce: "n", MaxIterations: 8, ToolSpecs: evidenceGateToolSpecs(),
	})
	require.NoError(t, err)
	require.Equal(t, ReportStatusDone, res.Report.Status)
	require.Equal(t, 1, res.Iterations, "grounded report must be accepted without a re-prompt")
}

// TestNonReconRoleHasNoEvidenceGate: a non-recon role may conclude from prior
// evidence without its own fetch, so the gate must not touch it.
func TestNonReconRoleHasNoEvidenceGate(t *testing.T) {
	gw := &fakeGateway{results: []gateway.CallResult{{Text: reconReport}}}
	s := NewSet(gw)
	res, err := s.RunWorker(context.Background(), WorkerRequest{
		Call: testCallContext(), Role: RoleAnalyst, Goal: "g", Instructions: "i",
		SuccessCriteria: "c", Nonce: "n", MaxIterations: 8, ToolSpecs: evidenceGateToolSpecs(),
	})
	require.NoError(t, err)
	require.Equal(t, 1, res.Iterations)
}

// TestReconEvidenceGateFailsOpenOnUnreachableTarget: when the target cannot be
// reached the gate must not pin the worker in an endless re-prompt loop; after
// the bounded nudges it accepts the model's report.
func TestReconEvidenceGateFailsOpenOnUnreachableTarget(t *testing.T) {
	results := make([]gateway.CallResult, maxWorkerEvidenceReprompts+1)
	for i := range results {
		results[i] = gateway.CallResult{Text: reconReport}
	}
	gw := &fakeGateway{results: results}
	s := NewSet(gw)
	res, err := s.RunWorker(context.Background(), WorkerRequest{
		Call: testCallContext(), Role: RoleRecon, Goal: "g", Instructions: "i",
		SuccessCriteria: "c", Nonce: "n", MaxIterations: 8, ToolSpecs: evidenceGateToolSpecs(),
	})
	require.NoError(t, err)
	require.Equal(t, ReportStatusDone, res.Report.Status)
	require.Equal(t, maxWorkerEvidenceReprompts+1, res.Iterations)
}

// TestWorkerConversationLimitsCountsSuccessfulFetch: the resume-safe counter
// must credit a successful http_fetch result and ignore an errored one.
func TestWorkerConversationLimitsCountsSuccessfulFetch(t *testing.T) {
	messages := []providers.Message{
		{Role: providers.RoleAssistant, Content: []providers.ContentPart{{Type: "tool_call", ToolCallID: "c1", ToolName: "http_fetch", Arguments: `{"url":"u"}`}}},
		{Role: providers.RoleTool, Content: []providers.ContentPart{{Type: "tool_result", ToolCallID: "c1", Output: "ok"}}},
		{Role: providers.RoleAssistant, Content: []providers.ContentPart{{Type: "tool_call", ToolCallID: "c2", ToolName: "http_fetch", Arguments: `{"url":"v"}`}}},
		{Role: providers.RoleTool, Content: []providers.ContentPart{{Type: "tool_result", ToolCallID: "c2", Output: "boom", IsError: true}}},
	}
	st := workerConversationLimits(messages)
	assert.Equal(t, 1, st.SuccessByTool["http_fetch"], "only the non-error fetch counts")
	assert.Equal(t, []string{"http_fetch"}, workerRequiredEvidenceTools(RoleRecon))
	assert.Nil(t, workerRequiredEvidenceTools(RoleAnalyst))
}
