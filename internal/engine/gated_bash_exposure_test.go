package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/argvgate"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
)

func toolSpecNames(specs []providers.ToolSpec) map[string]bool {
	out := map[string]bool{}
	for _, spec := range specs {
		out[spec.Name] = true
	}
	return out
}

func TestGatedBashToolExposureRequiresExplicitPolicy(t *testing.T) {
	// Role-only catalog includes the manifest for allowed roles.
	roleNames := toolSpecNames(toolSpecsForRole("recon"))
	require.True(t, roleNames[argvgate.ToolName], "manifest role exposure expected")

	// Default policy and pack-only policy must not expose gated_bash.
	deniedPolicies := []domain.EngagementPolicy{
		{},
		{AllowedPacksTools: []string{"web-mvp"}},
		{AllowedPacksTools: []string{"http_fetch", "nmap_scan"}},
	}
	for i, pol := range deniedPolicies {
		names := toolSpecNames(toolSpecsForNode("recon", workerNodeInput{}, pol))
		require.False(t, names[argvgate.ToolName], "policy %d must not expose gated_bash", i)
		// Existing role tools remain exposed.
		require.True(t, names["http_fetch"])
	}

	// Explicitly listing gated_bash exposes it to an allowed role.
	allowed := domain.EngagementPolicy{AllowedPacksTools: []string{argvgate.ToolName}}
	names := toolSpecNames(toolSpecsForNode("recon", workerNodeInput{}, allowed))
	require.True(t, names[argvgate.ToolName])

	// Roles not allowed by the manifest still never see it.
	names = toolSpecNames(toolSpecsForNode("reporter", workerNodeInput{}, allowed))
	require.False(t, names[argvgate.ToolName])

	// Playbook allowlist still filters it out when not listed.
	names = toolSpecNames(toolSpecsForNode("recon", workerNodeInput{PlaybookNode: true, AllowedTools: []string{"http_fetch"}}, allowed))
	require.False(t, names[argvgate.ToolName])
	require.True(t, names["http_fetch"])
}

func TestGatedBashAssistantListToolsDefaultDenyAnnotation(t *testing.T) {
	h := newHarness(t)
	tools := newAssistantTools(t, h)
	payload, isErr := invokeAssistantTool(t, tools, "list_tools", `{"name":"gated_bash"}`)
	require.False(t, isErr, payload)
	data, ok := payload["data"].([]any)
	require.True(t, ok)
	require.Len(t, data, 1)
	item, ok := data[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "gated_bash", item["name"])
	require.Equal(t, false, item["enabled"])
	require.Equal(t, true, item["requires_policy_allow"])
	require.Equal(t, true, item["requires_approval"])
}
