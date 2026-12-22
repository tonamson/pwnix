package agents

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/operatorsurface"
	"pwnix/internal/providers"
)

func TestOperatorOnlySupervisorAndAssistantRejectBeforeDispatch(t *testing.T) {
	surfaces := operatorsurface.OperatorOnlyMatrix()
	require.NotEmpty(t, surfaces)

	// No operator-only action or alias may appear in either agent tool catalog.
	supervisorNames := map[string]bool{}
	for _, spec := range SupervisorToolSpecs() {
		supervisorNames[spec.Name] = true
	}
	assistantNames := map[string]bool{}
	for _, spec := range AssistantToolSpecs() {
		assistantNames[spec.Name] = true
	}
	for _, surface := range surfaces {
		for _, name := range append([]string{surface.Action}, surface.Aliases...) {
			require.False(t, supervisorNames[name], "operator-only action %q exposed to supervisor", name)
			require.False(t, assistantNames[name], "operator-only action %q exposed to assistant", name)
			require.True(t, operatorsurface.IsOperatorOnlyAction(name), name)
		}
	}

	// The supervisor dispatch rejects operator-only tool calls directly, before
	// any SupervisorTools implementation is consulted.
	req := SupervisorRequest{Engagement: domain.Engagement{ID: "eng-1"}}
	for _, name := range []string{"confirm_action", "approve_crypto_proof", "execute_crypto_proof", "update_crypto_settings", "waive_crypto_proof", "register_crypto_destination", "read_raw_evidence"} {
		out, isErr := invokeSupervisorTool(context.Background(), nil, req, "nonce-op", providers.ToolCall{ID: "call-op", Name: name, Arguments: `{}`})
		require.True(t, isErr, name)
		require.Contains(t, out, "not available", name)
		require.Contains(t, out, name)
	}

	// The assistant model loop rejects an operator-only tool call as
	// invalid_argument before invoking the tool handler or mutating state.
	gw := &fakeGateway{results: []gateway.CallResult{
		assistantToolCallResult(1, providers.ToolCall{ID: "call-op", Name: "approve_crypto_proof", Arguments: `{"engagement_id":"eng-1"}`}),
		assistantFinalResult(`{"text":"done","citations":[]}`, 2),
	}}
	stub := &assistantToolStub{}
	reply, err := newAssistantTestSet(gw).AssistantRespond(context.Background(), assistantTestRequest(stub))
	require.NoError(t, err)
	require.Empty(t, stub.calls, "operator-only assistant tool call must not invoke handler")
	part := toolResultByCallID(reply.Messages, "call-op")
	require.NotNil(t, part)
	require.True(t, part.IsError)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(part.Output), &decoded))
	require.Equal(t, "invalid_argument", decoded["error"])
}
