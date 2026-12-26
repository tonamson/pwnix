package agents

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/providers"
)

func TestImpactSupervisorCannotSelfApprove(t *testing.T) {
	specs := SupervisorToolSpecs()
	byName := map[string]providers.ToolSpec{}
	for _, spec := range specs {
		byName[spec.Name] = spec
	}
	spec, ok := byName[ToolRequestImpactConfirmation]
	require.True(t, ok, "request_impact_confirmation must be registered")
	require.JSONEq(t, string(spec.InputSchema), `{"type":"object","additionalProperties":false,"required":["engagement_id","target_id","action","destructive"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128},"target_id":{"type":"string","minLength":1,"maxLength":128},"endpoint_ref":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","minLength":1,"maxLength":64},"destructive":{"type":"boolean"},"target_path":{"type":"string","minLength":1,"maxLength":512},"plan_hash":{"type":"string","minLength":1,"maxLength":128}}}`)
	// The supervisor surface never exposes decide/consume/execute impact tools.
	for name := range byName {
		lower := strings.ToLower(name)
		assert.NotContains(t, lower, "decide_impact")
		assert.NotContains(t, lower, "consume_impact")
		assert.NotContains(t, lower, "execute_impact")
	}

	fake := &fakeSupervisorTools{}
	out, isErr := invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
		Name: ToolRequestImpactConfirmation,
		Arguments: `{"engagement_id":"eng-1","target_id":"tgt-1","endpoint_ref":"ep-1",` +
			`"action":"canary_delete_restore","destructive":true,"target_path":"/tmp/rt-impact/canary.bin"}`,
	})
	require.False(t, isErr, out)
	require.Len(t, fake.impactConfirmCalls, 1)
	assert.Contains(t, fake.impactConfirmCalls[0], "eng-1:")
	assert.Contains(t, out, "impact_confirmation")
	assert.Contains(t, out, `"proposed":true`)
	assert.Contains(t, out, `"execution":false`)

	// Non-destructive, unknown action, unknown field and wrong engagement
	// are rejected before reaching the handler.
	for _, args := range []string{
		`{"engagement_id":"eng-1","target_id":"tgt-1","action":"canary_delete_restore","destructive":false}`,
		`{"engagement_id":"eng-1","target_id":"tgt-1","action":"wiper","destructive":true}`,
		`{"engagement_id":"eng-1","target_id":"tgt-1","action":"canary_delete_restore","destructive":true,"approve":true}`,
	} {
		_, isErr = invokeSupervisorTool(context.Background(), fake, SupervisorRequest{}, "nonce-1", providers.ToolCall{
			Name: ToolRequestImpactConfirmation, Arguments: args,
		})
		require.True(t, isErr, args)
	}
	_, isErr = invokeSupervisorTool(context.Background(), fake, SupervisorRequest{
		Engagement: activeEngagement(time.Now().UTC()),
	}, "nonce-1", providers.ToolCall{
		Name:      ToolRequestImpactConfirmation,
		Arguments: `{"engagement_id":"eng-other","target_id":"tgt-1","action":"canary_delete_restore","destructive":true}`,
	})
	require.True(t, isErr)
	require.Len(t, fake.impactConfirmCalls, 1)
}
