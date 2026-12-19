package attackkb

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/policy"
)

func TestAttackKBSpecsSchemasAndRoles(t *testing.T) {
	specs := List()
	require.Len(t, specs, 2)

	byName := map[string]Spec{}
	for _, spec := range specs {
		byName[spec.Name] = spec
		require.Equal(t, PackKB, spec.Pack)
		require.Equal(t, policy.PackCVEKnowledgeBase, spec.Pack)
		require.Equal(t, "kb", spec.Class)
		require.Equal(t, policy.ClassKB, policy.ToolClass(spec.Class))
		require.Equal(t, "low", spec.Risk)
		require.Equal(t, "local", spec.NetworkMode)
		require.NotEmpty(t, spec.Description)
		require.ElementsMatch(t, []string{
			agents.RoleSupervisor, agents.RolePlanner, agents.RoleRecon,
			agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier,
		}, spec.AllowedRoles)
		require.Contains(t, spec.AllowedRoles, agents.RoleSupervisor)
		require.Contains(t, spec.AllowedRoles, agents.RolePlanner)
		require.NotContains(t, spec.AllowedRoles, agents.RoleReporter)
		require.NotContains(t, spec.AllowedRoles, agents.RoleCurator)
		meta := spec.PolicyMeta()
		require.False(t, meta.RequiresApproval)
		require.Equal(t, policy.ClassKB, meta.Class)
		require.Equal(t, "low", meta.Risk)
		require.Equal(t, "local", meta.NetworkMode)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.InputSchema, &schema))
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"])
		_, err := compileSpecSchema(spec)
		require.NoError(t, err)
	}

	search := byName[ToolKnowledgeAttackSearch]
	require.NotEmpty(t, search.InputSchema)
	require.Contains(t, string(search.InputSchema), `"query"`)
	require.Contains(t, string(search.InputSchema), `"anyOf"`)
	get := byName[ToolKnowledgeAttackGet]
	require.Contains(t, string(get.InputSchema), `"^(idea|kdoc)_[A-Za-z0-9-]{8,64}$"`)
	require.Contains(t, string(get.InputSchema), `"include_doc"`)

	// Role-filtered LLM specs preserve the same visibility.
	require.Len(t, ToolSpecsForRole(agents.RoleSupervisor), 2)
	require.Len(t, ToolSpecsForRole(agents.RolePlanner), 2)
	require.Len(t, ToolSpecsForRole(agents.RoleAnalyst), 2)
	require.Empty(t, ToolSpecsForRole(agents.RoleReporter))
	require.Empty(t, ToolSpecsForRole(agents.RoleCurator))

	valid := []struct {
		name string
		args string
	}{
		{ToolKnowledgeAttackSearch, `{"query":"path traversal"}`},
		{ToolKnowledgeAttackSearch, `{"cve_id":"CVE-2025-1234","limit":20}`},
		{ToolKnowledgeAttackSearch, `{"stack":["nginx","php"],"target_context":"upload endpoint"}`},
		{ToolKnowledgeAttackSearch, `{"cwe":"CWE-22","tactic":"initial-access","tool":"http_fetch","vuln_class":"path traversal"}`},
		{ToolKnowledgeAttackGet, `{"id":"idea_12345678"}`},
		{ToolKnowledgeAttackGet, `{"id":"kdoc_12345678","include_doc":true}`},
	}
	for _, tc := range valid {
		_, err := ValidateArgs(tc.name, json.RawMessage(tc.args))
		require.NoError(t, err, tc.args)
	}
	invalid := []struct {
		name string
		args string
	}{
		{ToolKnowledgeAttackSearch, `{}`},
		{ToolKnowledgeAttackSearch, `{"query":""}`},
		{ToolKnowledgeAttackSearch, `{"query":"x","limit":21}`},
		{ToolKnowledgeAttackSearch, `{"query":"x","unknown":true}`},
		{ToolKnowledgeAttackSearch, `{"cwe":"22"}`},
		{ToolKnowledgeAttackSearch, `{"cve_id":"2025-1234"}`},
		{ToolKnowledgeAttackSearch, `{"stack":[]}`},
		{ToolKnowledgeAttackGet, `{}`},
		{ToolKnowledgeAttackGet, `{"id":"missing_12345678"}`},
		{ToolKnowledgeAttackGet, `{"id":"idea_1"}`},
		{ToolKnowledgeAttackGet, `{"id":"idea_12345678","include_doc":"yes"}`},
		{ToolKnowledgeAttackGet, `{"id":"idea_12345678"} trailing`},
		{"unknown_tool", `{}`},
	}
	for _, tc := range invalid {
		_, err := ValidateArgs(tc.name, json.RawMessage(tc.args))
		require.Error(t, err, tc.args)
	}

	sanitized, err := SanitizeArgsForExecution(ToolKnowledgeAttackSearch,
		json.RawMessage(`{"query":"x\u0000y password=supersecret"}`), nil)
	require.NoError(t, err)
	require.NotContains(t, string(sanitized), "\u0000")
	require.True(t, json.Valid(sanitized))
	_, err = SanitizeArgsForExecution("unknown_tool", json.RawMessage(`{}`), nil)
	require.Error(t, err)
}

func TestAttackKBSpecsAreCopied(t *testing.T) {
	specs := List()
	require.Len(t, specs, 2)
	specs[0].AllowedRoles[0] = "mutated"
	require.NotEqual(t, "mutated", List()[0].AllowedRoles[0])
	require.True(t, strings.Contains(string(List()[0].InputSchema), "properties"))
}
