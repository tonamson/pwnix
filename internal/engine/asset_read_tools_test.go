package engine

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
)

func callAssetRead(t *testing.T, h *harness, role, tool, args string) agents.ToolCallOutcome {
	t.Helper()
	run, node := newInternalRunNode(h, role)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tool, args), "nonce-asset-read", "")
	require.NoError(t, err)
	return outcome
}

func decodeAssetPayload(t *testing.T, output string) map[string]any {
	t.Helper()
	require.True(t, json.Valid([]byte(output)), "output must be valid JSON: %s", output)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(output), &payload))
	require.Equal(t, "untrusted", payload["trust"])
	return payload
}

func seedAssetReadFixtures(t *testing.T, h *harness) {
	t.Helper()
	now := *h.now
	// In-scope apex (scope rule allows example.com).
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-apex", EngagementID: testEngagementID, Kind: domain.AssetDomain,
		Name: "example.com", Hostname: "example.com", Status: "discovered",
		Source: "recon:subfinder", FirstSeen: now, LastSeen: now,
	}))
	// Resolved IP + edge.
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-ip", EngagementID: testEngagementID, Kind: domain.AssetIP,
		Name: "93.184.216.34", IP: "93.184.216.34", Status: "discovered",
		Source: "recon:dnsx", FirstSeen: now, LastSeen: now,
	}))
	require.NoError(t, h.st.CreateAssetEdge(h.ctx, domain.AssetEdge{
		ID: "edge-1", EngagementID: testEngagementID, FromAssetID: "asset-apex",
		ToAssetID: "asset-ip", Kind: "resolves_to",
	}))
	require.NoError(t, h.st.CreateService(h.ctx, domain.Service{
		ID: "svc-1", AssetID: "asset-apex", Port: 443, Protocol: "tcp", Banner: "nginx",
	}))
	// Out-of-scope host.
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-evil", EngagementID: testEngagementID, Kind: domain.AssetDomain,
		Name: "out.evil.test", Hostname: "out.evil.test", Status: "discovered",
		Source: "recon:subfinder", FirstSeen: now, LastSeen: now,
	}))
}

func TestListAssetsReturnsScopedInventory(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000)
	seedAssetReadFixtures(t, h)

	out := callAssetRead(t, h, agents.RoleRecon, ToolListAssets,
		`{"engagement_id":"`+testEngagementID+`"}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	payload := decodeAssetPayload(t, out.Output)

	require.EqualValues(t, 3, payload["total"])
	assets, ok := payload["assets"].([]any)
	require.True(t, ok)
	require.Len(t, assets, 3)

	scopeByName := map[string]bool{}
	for _, raw := range assets {
		a := raw.(map[string]any)
		scopeByName[a["name"].(string)] = a["in_scope"].(bool)
	}
	require.True(t, scopeByName["example.com"], "apex is in scope")
	require.False(t, scopeByName["out.evil.test"], "evil host is out of scope")
}

func TestListAssetsScopeOnlyFilters(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000)
	seedAssetReadFixtures(t, h)

	out := callAssetRead(t, h, agents.RolePlanner, ToolListAssets,
		`{"engagement_id":"`+testEngagementID+`","scope_only":true}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	payload := decodeAssetPayload(t, out.Output)

	assets := payload["assets"].([]any)
	for _, raw := range assets {
		a := raw.(map[string]any)
		require.True(t, a["in_scope"].(bool), "scope_only must exclude out-of-scope assets: %v", a["name"])
		require.NotEqual(t, "out.evil.test", a["name"])
	}
}

func TestListAssetsKindFilter(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000)
	seedAssetReadFixtures(t, h)

	out := callAssetRead(t, h, agents.RoleExploit, ToolListAssets,
		`{"engagement_id":"`+testEngagementID+`","kind":"ip"}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	payload := decodeAssetPayload(t, out.Output)
	assets := payload["assets"].([]any)
	require.Len(t, assets, 1)
	require.Equal(t, "93.184.216.34", assets[0].(map[string]any)["name"])
}

func TestGetAssetReturnsServicesAndEdges(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000)
	seedAssetReadFixtures(t, h)

	out := callAssetRead(t, h, agents.RoleRecon, ToolGetAsset,
		`{"engagement_id":"`+testEngagementID+`","asset_id":"asset-apex"}`)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	payload := decodeAssetPayload(t, out.Output)

	asset := payload["asset"].(map[string]any)
	require.Equal(t, "example.com", asset["name"])
	require.True(t, asset["in_scope"].(bool))

	services := payload["services"].([]any)
	require.Len(t, services, 1)
	require.EqualValues(t, 443, services[0].(map[string]any)["port"])

	edges := payload["edges"].([]any)
	require.Len(t, edges, 1)
	edge := edges[0].(map[string]any)
	require.Equal(t, "resolves_to", edge["kind"])
	require.Equal(t, "asset-ip", edge["to_asset_id"])
	require.Equal(t, "93.184.216.34", edge["to_name"])
}

func TestAssetReadToolsRejectForeignEngagement(t *testing.T) {
	h := newHarness(t)
	h.seedAll(10000)
	seedAssetReadFixtures(t, h)

	// A well-formed but non-matching engagement id must be denied, not leak.
	out := callAssetRead(t, h, agents.RoleRecon, ToolGetAsset,
		`{"engagement_id":"other-engagement","asset_id":"asset-apex"}`)
	require.Equal(t, agents.ToolStatusFailed, out.Status)
}

func TestAssetReadToolsRoleGating(t *testing.T) {
	require.True(t, assetReadRoleAllowed(agents.RoleRecon))
	require.True(t, assetReadRoleAllowed(agents.RolePlanner))
	require.True(t, assetReadRoleAllowed(agents.RoleExploit))
	require.False(t, assetReadRoleAllowed(agents.RoleReporter))
	require.False(t, assetReadRoleAllowed(agents.RoleCurator))

	// Registered and discoverable.
	_, ok := LookupInternalTool(ToolListAssets)
	require.True(t, ok)
	_, ok = LookupInternalTool(ToolGetAsset)
	require.True(t, ok)
}
