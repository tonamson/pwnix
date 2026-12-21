package agents

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
)

func TestSupervisorCryptoSurfaceHasNoApproveExecute(t *testing.T) {
	specs := SupervisorToolSpecs()
	byName := make(map[string]providers.ToolSpec, len(specs))
	for _, spec := range specs {
		byName[spec.Name] = spec
		require.True(t, json.Valid(spec.InputSchema), spec.Name)
		assert.Contains(t, string(spec.InputSchema), `"additionalProperties":false`, spec.Name)
	}
	reqSpec, ok := byName[ToolRequestCryptoProof]
	require.True(t, ok, "request_crypto_proof must be registered")
	statusSpec, ok := byName[ToolCryptoProofStatus]
	require.True(t, ok, "crypto_proof_status must be registered")
	var reqSchema, statusSchema map[string]any
	require.NoError(t, json.Unmarshal(reqSpec.InputSchema, &reqSchema))
	require.NoError(t, json.Unmarshal(statusSpec.InputSchema, &statusSchema))
	assert.Equal(t, "object", reqSchema["type"])
	assert.ElementsMatch(t, []any{"engagement_id", "chain", "source_kind"}, reqSchema["required"])
	assert.Equal(t, "object", statusSchema["type"])
	assert.ElementsMatch(t, []any{"engagement_id", "proof_id"}, statusSchema["required"])

	forbiddenSubstrings := []string{
		"approve", "execute", "destination", "settings", "waiver",
		"mainnet", "consume", "register_crypto", "enable_mainnet",
	}
	for name := range byName {
		lower := strings.ToLower(name)
		for _, bad := range forbiddenSubstrings {
			assert.NotContains(t, lower, bad, "supervisor crypto surface must not expose %q", name)
		}
	}

	fake := &fakeSupervisorTools{}
	out, isErr := invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
		Name: ToolRequestCryptoProof,
		Arguments: `{"engagement_id":"eng-1","kind":"lab_sweep","chain":"evm",` +
			`"source_kind":"lab","source_ref":"lab-1","key_finding_id":"find-1","destination_id":"dst-1"}`,
	})
	require.False(t, isErr, out)
	require.Len(t, fake.cryptoRequestCalls, 1)
	call := fake.cryptoRequestCalls[0]
	assert.Equal(t, "eng-1", call.EngagementID)
	assert.Equal(t, "lab_sweep", call.Kind)
	assert.Equal(t, "evm", call.Chain)
	assert.Equal(t, "lab_local", call.Network, "network defaults to lab_local")
	assert.Equal(t, "lab", call.SourceKind)
	assert.Contains(t, out, "requested")
	assert.Contains(t, out, `"proposed":true`)

	// Mainnet and unknown fields are rejected before reaching the handler.
	_, isErr = invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
		Name:      ToolRequestCryptoProof,
		Arguments: `{"engagement_id":"eng-1","chain":"evm","network":"mainnet","source_kind":"lab"}`,
	})
	require.True(t, isErr)
	require.Len(t, fake.cryptoRequestCalls, 1)
	_, isErr = invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
		Name:      ToolRequestCryptoProof,
		Arguments: `{"engagement_id":"eng-1","chain":"evm","source_kind":"lab","approve":true}`,
	})
	require.True(t, isErr)
	require.Len(t, fake.cryptoRequestCalls, 1)

	out, isErr = invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
		Name:      ToolCryptoProofStatus,
		Arguments: `{"engagement_id":"eng-1","proof_id":"proof-sup-1"}`,
	})
	require.False(t, isErr, out)
	require.Len(t, fake.cryptoStatusCalls, 1)
	assert.Equal(t, [2]string{"eng-1", "proof-sup-1"}, fake.cryptoStatusCalls[0])
	assert.Contains(t, out, "proof-sup-1")

	// Approval/execution/destination/settings/waiver tool names are never
	// dispatched to the orchestration handler.
	for _, forbidden := range []string{
		"approve_crypto_proof", "execute_crypto_proof", "crypto_proof_approve",
		"register_crypto_destination", "update_crypto_settings", "waive_crypto_proof",
	} {
		_, isErr = invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
			Name: forbidden, Arguments: `{"engagement_id":"eng-1","proof_id":"proof-1"}`,
		})
		require.True(t, isErr, forbidden)
	}
	require.Empty(t, fake.cryptoRequestCalls[1:])
	require.Empty(t, fake.cryptoStatusCalls[1:])
}

func TestLLMCannotSelfApprove(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	gw := &fakeGateway{results: []gateway.CallResult{
		{ToolCalls: []providers.ToolCall{
			{ID: "c-approve", Name: "approve_crypto_proof", Arguments: `{"engagement_id":"eng-1","proof_id":"proof-1","tool_approval_id":"a","tool_hash":"h","intent_hash":"i"}`},
			{ID: "c-exec", Name: "execute_crypto_proof", Arguments: `{"engagement_id":"eng-1","proof_id":"proof-1"}`},
		}},
		{Text: "Approval and execution are operator-only and cannot be performed by the supervisor."},
	}}
	s := NewSet(gw)
	s.Now = func() time.Time { return now }
	tools := &fakeSupervisorTools{}
	req := SupervisorRequest{
		Call:         testCallContext(),
		Thread:       domain.SupervisorThread{ID: "thread-1", EngagementID: "eng-1"},
		Engagement:   activeEngagement(now),
		Policy:       testPolicy(),
		ScopeSummary: "domain target.example",
		Tools:        tools,
		Nonce:        "nonce-crypto",
	}
	reply, err := s.SupervisorRespond(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, reply.ToolCalls, 2)
	require.Empty(t, tools.cryptoRequestCalls)
	require.Empty(t, tools.cryptoStatusCalls)
	require.Equal(t, 0, tools.totalCalls())

	// Both attempted admin calls return structured tool errors, not success.
	body := messageTexts(reply.Messages)
	for _, callID := range []string{"c-approve", "c-exec"} {
		part := toolResultByCallID(reply.Messages, callID)
		require.NotNil(t, part, callID)
		assert.True(t, part.IsError, callID)
		assert.Contains(t, part.Output, "not available")
		_ = body
	}
	assert.Contains(t, reply.Text, "operator-only")

	// The supervisor cannot smuggle an approval through request_crypto_proof;
	// the only crypto tools are the proposed-request and status tools.
	for _, spec := range SupervisorToolSpecs() {
		switch spec.Name {
		case ToolRequestCryptoProof, ToolCryptoProofStatus:
		default:
			lower := strings.ToLower(spec.Name)
			assert.NotContains(t, lower, "crypto")
		}
	}
}
