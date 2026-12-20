package engine

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/attackkb"
)

func TestSupervisorKnowledgeToolsDelegateReadOnly(t *testing.T) {
	h := newHarness(t)
	fake := &digestAttackKB{output: `{"schema_version":"knowledge_attack_v1","items":[]}`}
	h.eng.AttackKB = fake
	tools := &supervisorTools{engine: h.eng, threadID: "thread-1", engagementID: testEngagementID}

	out, err := tools.SearchKnowledgeAttacks(h.ctx, json.RawMessage(`{"query":"path traversal","limit":5}`))
	require.NoError(t, err)
	assert.Equal(t, fake.output, out)
	require.Len(t, fake.requests, 1)
	assert.Equal(t, attackkb.ToolKnowledgeAttackSearch, fake.requests[0].ToolName)
	assert.Equal(t, "supervisor", fake.requests[0].Role)
	assert.Equal(t, testEngagementID, fake.requests[0].EngagementID)
	assert.Equal(t, "thread-1", fake.requests[0].ThreadID)
	assert.Empty(t, fake.requests[0].RunID)
	assert.JSONEq(t, `{"query":"path traversal","limit":5}`, string(fake.requests[0].Args))
	assert.Empty(t, h.tools.snapshot(), "supervisor knowledge search must not touch the sandbox")

	out, err = tools.GetKnowledgeAttack(h.ctx, "idea_12345678", true)
	require.NoError(t, err)
	assert.Equal(t, fake.output, out)
	require.Len(t, fake.requests, 2)
	assert.Equal(t, attackkb.ToolKnowledgeAttackGet, fake.requests[1].ToolName)
	assert.Equal(t, "supervisor", fake.requests[1].Role)
	assert.Equal(t, testEngagementID, fake.requests[1].EngagementID)
	assert.Equal(t, "thread-1", fake.requests[1].ThreadID)
	assert.JSONEq(t, `{"id":"idea_12345678","include_doc":true}`, string(fake.requests[1].Args))
	assert.Empty(t, h.tools.snapshot())
}

func TestPlannerAndSupervisorRoleVisibility(t *testing.T) {
	namesFor := func(role string) map[string]bool {
		out := map[string]bool{}
		for _, spec := range InternalToolSpecsForRole(role) {
			out[spec.Name] = true
		}
		return out
	}

	for _, role := range []string{"supervisor", "planner", "recon", "analyst", "exploit", "verifier"} {
		names := namesFor(role)
		assert.True(t, names[attackkb.ToolKnowledgeAttackSearch], role)
		assert.True(t, names[attackkb.ToolKnowledgeAttackGet], role)
	}
	for _, role := range []string{"reporter", "curator", "assistant", "lab_replay", "rea_analyst"} {
		names := namesFor(role)
		assert.False(t, names[attackkb.ToolKnowledgeAttackSearch], role)
		assert.False(t, names[attackkb.ToolKnowledgeAttackGet], role)
	}

	supervisor := namesFor("supervisor")
	assert.True(t, supervisor[attackkb.ToolKnowledgeAttackSearch])
	assert.True(t, supervisor[attackkb.ToolKnowledgeAttackGet])
	for _, forbidden := range []string{"http_fetch", "poc_runner", "kb_poc_get", "exec_shell"} {
		assert.False(t, supervisor[forbidden], "supervisor must not expose %s", forbidden)
	}

	planner := namesFor("planner")
	assert.True(t, planner[attackkb.ToolKnowledgeAttackSearch])
	assert.True(t, planner[attackkb.ToolKnowledgeAttackGet])
	assert.False(t, planner["run_playbook"], "planner must not get supervisor orchestration tools")
}

func TestSupervisorKnowledgeToolsFailClosed(t *testing.T) {
	h := newHarness(t)
	tools := &supervisorTools{engine: h.eng, threadID: "thread-1", engagementID: testEngagementID}

	_, err := tools.SearchKnowledgeAttacks(h.ctx, json.RawMessage(`{"query":"x"}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not configured")
	assert.Empty(t, h.tools.snapshot())

	fake := &digestAttackKB{output: `{}`}
	h.eng.AttackKB = fake
	_, err = tools.SearchKnowledgeAttacks(h.ctx, json.RawMessage(`{"query":""}`))
	require.Error(t, err)
	_, err = tools.GetKnowledgeAttack(h.ctx, "idea_1", false)
	require.Error(t, err)
	assert.Empty(t, fake.requests, "invalid args must be rejected before the executor")
	assert.Empty(t, h.tools.snapshot())
}
