package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
)

const attackPathBannerSentinel = "SECRET-BANNER-SENTINEL"

func seedAttackPathTopology(t *testing.T, h *harness) {
	t.Helper()
	segs := []domain.Segment{
		{ID: "seg-dmz", EngagementID: testEngagementID, Name: "dmz", Zone: domain.ZoneDMZ, CIDR: "203.0.113.0/28", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "seg-int", EngagementID: testEngagementID, Name: "internal", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "seg-empty", EngagementID: testEngagementID, Name: "server-vlan", Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
	}
	for _, s := range segs {
		require.NoError(t, h.st.CreateSegment(h.ctx, s))
	}
	assets := []domain.Asset{
		{ID: "web01", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "web01", IP: "203.0.113.10", SegmentID: "seg-dmz", PortsServicesJSON: "[]", TechJSON: "[]", AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "dc01", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "dc01", IP: "10.10.0.5", SegmentID: "seg-int", PortsServicesJSON: "[]", TechJSON: "[]", AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "db01", EngagementID: testEngagementID, Kind: domain.AssetHost, Name: "db01", IP: "10.10.0.30", SegmentID: "seg-int", PortsServicesJSON: "[]", TechJSON: "[]", AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
	}
	for _, a := range assets {
		require.NoError(t, h.st.CreateAsset(h.ctx, a))
	}
	svcs := []domain.Service{
		{ID: "svc-web-443", AssetID: "web01", Port: 443, Protocol: "tcp", Tech: "nginx", Banner: attackPathBannerSentinel, TLSJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "svc-dc-88", AssetID: "dc01", Port: 88, Protocol: "tcp", TLSJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "svc-dc-389", AssetID: "dc01", Port: 389, Protocol: "tcp", TLSJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "svc-dc-445", AssetID: "dc01", Port: 445, Protocol: "tcp", TLSJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
		{ID: "svc-db-5432", AssetID: "db01", Port: 5432, Protocol: "tcp", Tech: "PostgreSQL", TLSJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now},
	}
	for _, s := range svcs {
		require.NoError(t, h.st.CreateService(h.ctx, s))
	}
	require.NoError(t, h.st.CreateAssetEdge(h.ctx, domain.AssetEdge{
		ID: "edge-web-dc", EngagementID: testEngagementID, FromAssetID: "web01", ToAssetID: "dc01", Kind: "route", CreatedAt: *h.now,
	}))
}

func TestSuggestAttackPathsRegisteredAndRoleScoped(t *testing.T) {
	spec, ok := LookupInternalTool(ToolSuggestAttackPaths)
	require.True(t, ok, "suggest_attack_paths must be registered")
	require.Equal(t, GateModeReadonlyLocal, spec.GateMode)
	require.False(t, spec.RequiresApproval)
	require.True(t, spec.PlannerSelectable)

	counts := map[string]int{}
	for _, s := range ListInternalTools("") {
		counts[s.Name]++
	}
	require.Equal(t, 1, counts[ToolSuggestAttackPaths], "exactly one registration")

	// Offensive planning roles see the tool; a reporter does not.
	visible := func(role string) bool {
		for _, s := range toolSpecsForRole(role) {
			if s.Name == ToolSuggestAttackPaths {
				return true
			}
		}
		return false
	}
	require.True(t, visible(agents.RoleRecon), "recon should see the tool")
	require.True(t, visible(agents.RoleExploit), "exploit should see the tool")
	require.False(t, visible(agents.RoleReporter), "reporter should not see the tool")
}

func TestSuggestAttackPathsDispatch(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAttackPathTopology(t, h)

	run, node := newInternalRunNode(h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(
		h.ctx, run, node,
		internalToolCall(ToolSuggestAttackPaths, `{"engagement_id":"`+testEngagementID+`"}`),
		"nonce-attackpaths", "",
	)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, "untrusted", outcome.Trust)
	require.LessOrEqual(t, len(outcome.Output), maxInternalToolOutputBytes)
	require.True(t, json.Valid([]byte(outcome.Output)), "output must be valid JSON")

	// Raw service banners are never echoed.
	require.NotContains(t, outcome.Output, attackPathBannerSentinel)

	var payload struct {
		Trust        string `json:"trust"`
		EngagementID string `json:"engagement_id"`
		AssetCount   int    `json:"asset_count"`
		Suggestions  []struct {
			Category     string   `json:"category"`
			Priority     string   `json:"priority"`
			AssetName    string   `json:"asset_name"`
			TechniqueIDs []string `json:"technique_ids"`
		} `json:"suggestions"`
	}
	require.NoError(t, json.Unmarshal([]byte(outcome.Output), &payload))
	require.Equal(t, "untrusted", payload.Trust)
	require.Equal(t, testEngagementID, payload.EngagementID)
	require.Equal(t, 3, payload.AssetCount)
	require.NotEmpty(t, payload.Suggestions)

	// The domain controller is surfaced as a credential-access objective.
	foundDC := false
	for _, s := range payload.Suggestions {
		if s.Category == "credential_access" && strings.Contains(s.AssetName, "dc01") {
			foundDC = true
			require.Equal(t, "high", s.Priority)
			require.NotEmpty(t, s.TechniqueIDs)
		}
	}
	require.True(t, foundDC, "expected a credential_access suggestion for the domain controller")
}

func TestSuggestAttackPathsRoleDenied(t *testing.T) {
	_, err := executeSuggestAttackPathsTool(context.Background(), InternalToolRequest{
		Role:          agents.RoleReporter,
		EngagementID:  testEngagementID,
		ToolName:      ToolSuggestAttackPaths,
		CanonicalArgs: `{"engagement_id":"` + testEngagementID + `"}`,
	})
	require.Error(t, err, "a disallowed role must be rejected before any store access")
	require.Contains(t, err.Error(), "role is not allowed")
}

func TestSuggestAttackPathsRejectsCrossEngagementArgs(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedAttackPathTopology(t, h)

	run, node := newInternalRunNode(h, agents.RoleRecon)
	// args engagement_id differs from the run's engagement → access denied.
	outcome, err := h.eng.executeToolCall(
		h.ctx, run, node,
		internalToolCall(ToolSuggestAttackPaths, `{"engagement_id":"eng-other"}`),
		"nonce-attackpaths-x", "",
	)
	require.NoError(t, err)
	require.NotEqual(t, agents.ToolStatusDone, outcome.Status)
}
