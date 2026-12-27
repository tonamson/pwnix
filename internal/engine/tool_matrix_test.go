package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/store"
)

func matrixTestAllPacks() []string {
	return []string{
		"web-mvp", "web-phase2", "apt-internal", "mobile", "desktop", "v4-platform",
		"game_iap", "phase3", "cloud", policy.PackCVEResearch, policy.PackCVEKnowledgeBase,
		policy.PackCuratedData, policy.PackCrypto, "research",
	}
}

func matrixTestPolicy(now time.Time, packs ...string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:      testEngagementID,
		ApprovalMode:      domain.ApprovalModeRiskBased,
		AllowedPacksTools: append([]string(nil), packs...),
		AutoWebResearch:   true,
		CloudEnabled:      true,
		Phase3Enabled:     true,
		LabProfiles:       []string{"lab-isolated", "lab-cloud", "lab-windows", "lab-game-iap"},
		UpdatedAt:         now,
	}
}

func findMatrixEntry(entries []ToolMatrixEntry, source ToolSource, name string) (ToolMatrixEntry, bool) {
	for _, entry := range entries {
		if entry.Source == string(source) && entry.Name == name {
			return entry, true
		}
	}
	return ToolMatrixEntry{}, false
}

func entriesJSON(t *testing.T, entries []ToolMatrixEntry) string {
	t.Helper()
	raw, err := json.Marshal(entries)
	require.NoError(t, err)
	return string(raw)
}

type matrixTestSource struct {
	source  ToolSource
	entries []ToolMatrixEntry
}

func (s matrixTestSource) Source() ToolSource { return s.source }

func (s matrixTestSource) Entries(context.Context, *store.Store, *domain.Engagement, domain.EngagementPolicy, string, time.Time) ([]ToolMatrixEntry, error) {
	out := make([]ToolMatrixEntry, len(s.entries))
	for i, entry := range s.entries {
		if entry.InputSchema != nil {
			entry.InputSchema = append(json.RawMessage(nil), entry.InputSchema...)
		}
		entry.Roles = append([]string(nil), entry.Roles...)
		entry.Capabilities = append([]string(nil), entry.Capabilities...)
		out[i] = entry
	}
	return out, nil
}

func TestToolMatrixBuildIncludesAllSourcesAndDeterministic(t *testing.T) {
	h := newHarness(t)
	now := *h.now
	h.seedEngagement()
	pol := matrixTestPolicy(now, matrixTestAllPacks()...)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Notes = "matrix-secret-note-SENTINEL"
	eng.ContractRef = "matrix-contract-SENTINEL"
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	eng, err = h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)

	var probed []string
	probe := func(_ context.Context, image string) error {
		probed = append(probed, image)
		return nil
	}
	entries, err := BuildToolMatrix(h.st, eng, pol, "", now, probe)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	require.Contains(t, probed, "pwnix-sandbox-web:local")

	// Deterministic sorting: Name then Source.
	sorted := append([]ToolMatrixEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Source < sorted[j].Source
	})
	require.Equal(t, sorted, entries)
	seenKey := map[string]bool{}
	for _, entry := range entries {
		require.NotEmpty(t, entry.Name)
		require.NotEmpty(t, entry.Source)
		require.NotEmpty(t, entry.Description)
		require.True(t, json.Valid(entry.InputSchema), "%s/%s schema must be valid JSON", entry.Source, entry.Name)
		require.NotEmpty(t, entry.Roles, "%s/%s roles", entry.Source, entry.Name)
		key := entry.Source + "\x00" + entry.Name
		require.False(t, seenKey[key], "duplicate source+name %q", key)
		seenKey[key] = true
	}

	httpFetch, ok := findMatrixEntry(entries, ToolSourceManifest, "http_fetch")
	require.True(t, ok)
	require.Equal(t, "medium", httpFetch.Risk)
	require.True(t, httpFetch.RequiresApproval)
	require.False(t, httpFetch.OperatorOnly)
	require.True(t, httpFetch.PlannerSelectable)
	require.True(t, httpFetch.Available)
	require.Empty(t, httpFetch.UnavailableReason)
	require.Equal(t, domain.CapMetricActions, httpFetch.CapMetric)
	require.ElementsMatch(t, []string{"recon", "analyst", "exploit", "verifier"}, httpFetch.Roles)

	rubeus, ok := findMatrixEntry(entries, ToolSourceManifest, "rubeus_action")
	require.True(t, ok)
	require.ElementsMatch(t, []string{"winrm", "qemu_windows"}, rubeus.Capabilities)
	require.Equal(t, "high", rubeus.Risk)
	require.True(t, rubeus.RequiresApproval)
	require.False(t, rubeus.PlannerSelectable, "high-risk destructive/credential tool is not planner-selectable")

	gated, ok := findMatrixEntry(entries, ToolSourceGatedBash, "gated_bash")
	require.True(t, ok)
	require.Equal(t, "high", gated.Risk)
	require.Equal(t, "recon", gated.ApprovalClass)
	require.True(t, gated.RequiresApproval)
	require.False(t, gated.OperatorOnly)
	require.False(t, gated.PlannerSelectable)
	require.False(t, gated.Available)
	require.Contains(t, gated.UnavailableReason, "allowed_packs_tools")
	if _, dup := findMatrixEntry(entries, ToolSourceManifest, "gated_bash"); dup {
		t.Fatal("gated_bash must only be emitted by the gated_bash source")
	}

	webSearch, ok := findMatrixEntry(entries, ToolSourceInternal, "web_search")
	require.True(t, ok)
	require.Equal(t, "medium", webSearch.Risk)
	require.True(t, webSearch.RequiresApproval)
	require.True(t, webSearch.Available)
	require.False(t, webSearch.OperatorOnly)
	require.True(t, webSearch.PlannerSelectable)
	require.Equal(t, domain.CapMetricActions, webSearch.CapMetric)

	listAvailable, ok := findMatrixEntry(entries, ToolSourceInternal, ToolListAvailableTools)
	require.True(t, ok)
	require.Equal(t, "low", listAvailable.Risk)
	require.False(t, listAvailable.RequiresApproval)
	require.False(t, listAvailable.OperatorOnly)
	require.True(t, listAvailable.PlannerSelectable)
	require.True(t, listAvailable.Available)
	require.ElementsMatch(t, []string{
		"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst",
		"reporter", "curator", "code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier",
		"apt_operator", "exploit_researcher",
	}, listAvailable.Roles)

	reaAnalyze, ok := findMatrixEntry(entries, ToolSourceV4, "rea_analyze_artifact")
	require.True(t, ok)
	require.Equal(t, "medium", reaAnalyze.Risk)
	require.Equal(t, "rea_static", reaAnalyze.ApprovalClass)
	require.True(t, reaAnalyze.RequiresApproval)
	require.False(t, reaAnalyze.OperatorOnly)
	require.True(t, reaAnalyze.Available)
	require.ElementsMatch(t, []string{"rea_analyst"}, reaAnalyze.Roles)

	platformCapture, ok := findMatrixEntry(entries, ToolSourceV4, PlatformToolEvidenceCapture)
	require.True(t, ok)
	require.Equal(t, "high", platformCapture.Risk)
	require.True(t, platformCapture.RequiresApproval)
	require.False(t, platformCapture.OperatorOnly)
	require.False(t, platformCapture.PlannerSelectable)
	require.True(t, platformCapture.Available)

	// V5 crypto matrix: six tools, sweep execute remain agent-callable but not
	// planner-selectable.
	for _, name := range []string{
		"crypto_key_scan", "crypto_wallet_inspect", "crypto_sweep_plan",
		"crypto_sweep_execute", "crypto_sweep_verify", "crypto_capability_probe",
	} {
		entry, ok := findMatrixEntry(entries, ToolSourceV5, name)
		require.True(t, ok, "missing V5 tool %s", name)
		require.True(t, json.Valid(entry.InputSchema), name)
		require.NotEmpty(t, entry.Roles, name)
		require.Equal(t, "actions", entry.CapMetric, name)
	}
	sweepExecute, ok := findMatrixEntry(entries, ToolSourceV5, "crypto_sweep_execute")
	require.True(t, ok)
	require.Equal(t, "critical", sweepExecute.Risk)
	require.Equal(t, "crypto_transfer", sweepExecute.ApprovalClass)
	require.True(t, sweepExecute.RequiresApproval)
	require.False(t, sweepExecute.OperatorOnly, "crypto_sweep_execute is agent-callable per V5 contract")
	require.False(t, sweepExecute.PlannerSelectable, "critical/two-key crypto_sweep_execute is not planner-selectable")
	require.ElementsMatch(t, []string{"exploit"}, sweepExecute.Roles)
	require.True(t, sweepExecute.Available)

	sweepPlan, ok := findMatrixEntry(entries, ToolSourceV5, "crypto_sweep_plan")
	require.True(t, ok)
	require.True(t, sweepPlan.RequiresApproval)
	require.False(t, sweepPlan.PlannerSelectable)

	// U5 source_* specs are registered in the shared M6 internal tool registry
	// and exposed via the U5 matrix source with matching role metadata.
	u5Specs := researchtools.AllSpecs()
	require.NotEmpty(t, u5Specs)
	for _, spec := range u5Specs {
		entry, ok := findMatrixEntry(entries, ToolSourceU5, spec.Name)
		require.True(t, ok, "missing U5 tool %s", spec.Name)
		require.ElementsMatch(t, spec.AllowedRoles, entry.Roles)
		require.True(t, json.Valid(entry.InputSchema))
		require.False(t, entry.OperatorOnly)
		require.True(t, entry.Available, "%s must be registered/available", spec.Name)
		require.Empty(t, entry.UnavailableReason)
	}

	requestReport, ok := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolRequestReport)
	require.True(t, ok)
	require.Equal(t, "low", requestReport.Risk)
	require.False(t, requestReport.RequiresApproval)
	require.False(t, requestReport.OperatorOnly)
	require.False(t, requestReport.PlannerSelectable)
	require.True(t, requestReport.Available)
	require.ElementsMatch(t, []string{"supervisor"}, requestReport.Roles)

	requestCrypto, ok := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolRequestCryptoProof)
	require.True(t, ok)
	require.True(t, requestCrypto.RequiresApproval, "proposal requires operator confirmation")
	require.False(t, requestCrypto.OperatorOnly, "supervisor tool remains agent-callable as a proposal")
	require.False(t, requestCrypto.PlannerSelectable)
	require.Equal(t, "operator_confirmation", requestCrypto.ApprovalClass)

	proposeScope, ok := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolProposeScopeUpdate)
	require.True(t, ok)
	require.True(t, proposeScope.RequiresApproval)
	require.False(t, proposeScope.OperatorOnly)
	require.False(t, proposeScope.PlannerSelectable)

	listTools, ok := findMatrixEntry(entries, ToolSourceAssistant, "list_tools")
	require.True(t, ok)
	require.Equal(t, "low", listTools.Risk)
	require.False(t, listTools.RequiresApproval)
	require.False(t, listTools.OperatorOnly)
	require.False(t, listTools.PlannerSelectable)
	require.True(t, listTools.Available)
	require.ElementsMatch(t, []string{"assistant"}, listTools.Roles)
	listToolsCount := 0
	for _, entry := range entries {
		if entry.Name == "list_tools" {
			listToolsCount++
		}
	}
	require.Equal(t, 1, listToolsCount, "global assistant list_tools must not be duplicated")

	proposeRule, ok := findMatrixEntry(entries, ToolSourceAssistant, "propose_add_scope_rule")
	require.True(t, ok)
	require.True(t, proposeRule.RequiresApproval)
	require.False(t, proposeRule.OperatorOnly)
	require.False(t, proposeRule.PlannerSelectable)
	require.Equal(t, "operator_confirmation", proposeRule.ApprovalClass)

	names := map[string]bool{}
	for _, entry := range entries {
		names[entry.Name] = true
	}
	for _, hidden := range []string{
		"confirm_action", "approve_crypto_proof", "execute_crypto_proof",
		"update_crypto_settings", "waive_crypto_proof", "register_crypto_destination",
	} {
		require.False(t, names[hidden], "hidden/operator-only action %q must not be exposed as a tool", hidden)
	}

	// No secrets appear in the matrix JSON.
	encoded := entriesJSON(t, entries)
	require.NotContains(t, encoded, "matrix-secret-note-SENTINEL")
	require.NotContains(t, encoded, "matrix-contract-SENTINEL")

	// Deterministic and immutable: caller mutation does not alter subsequent builds.
	again, err := BuildToolMatrix(h.st, eng, pol, "", now, nil)
	require.NoError(t, err)
	require.Equal(t, len(entries), len(again))
	for i := range entries {
		require.Equal(t, entries[i].Name, again[i].Name)
		require.Equal(t, entries[i].Source, again[i].Source)
	}
	mutated := append([]ToolMatrixEntry(nil), again...)
	mutated[0].Name = "mutated"
	if len(mutated[0].Roles) > 0 {
		mutated[0].Roles[0] = "mutated"
	}
	if len(mutated[0].InputSchema) > 0 {
		mutated[0].InputSchema[0] = 'x'
	}
	fresh, err := BuildToolMatrix(h.st, eng, pol, "", now, nil)
	require.NoError(t, err)
	require.NotEqual(t, "mutated", fresh[0].Name)
	require.True(t, json.Valid(fresh[0].InputSchema))
}

func TestToolMatrixAvailabilityPolicyLabCloudFlagsAndImageProbe(t *testing.T) {
	t.Run("inactive engagement denies execution surfaces but global assistant stays available", func(t *testing.T) {
		h := newHarness(t)
		now := *h.now
		h.seedEngagement()
		pol := matrixTestPolicy(now, matrixTestAllPacks()...)
		require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		eng.Status = domain.EngagementDraft
		require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
		eng, err = h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)

		entries, err := BuildToolMatrix(h.st, eng, pol, "", now, nil)
		require.NoError(t, err)
		for _, key := range []struct {
			source ToolSource
			name   string
		}{
			{ToolSourceManifest, "http_fetch"},
			{ToolSourceInternal, "web_search"},
			{ToolSourceInternal, ToolListAvailableTools},
			{ToolSourceSupervisor, agents.ToolRequestReport},
			{ToolSourceV5, "crypto_key_scan"},
		} {
			entry, ok := findMatrixEntry(entries, key.source, key.name)
			require.True(t, ok, "%s/%s", key.source, key.name)
			require.False(t, entry.Available, "%s/%s must be unavailable for inactive engagement", key.source, key.name)
			require.NotEmpty(t, entry.UnavailableReason)
		}
		assistantList, ok := findMatrixEntry(entries, ToolSourceAssistant, "list_tools")
		require.True(t, ok)
		require.True(t, assistantList.Available, "global assistant catalog is not engagement-scoped")
	})

	t.Run("policy allowed packs, cloud/lab flags and explicit gated_bash allow", func(t *testing.T) {
		h := newHarness(t)
		now := *h.now
		pol := matrixTestPolicy(now, "web-mvp", policy.PackCVEResearch, policy.PackCloud, policy.PackPhase3)
		pol.CloudEnabled = false
		pol.Phase3Enabled = false
		pol.LabProfiles = nil
		h.seedEngagement()
		require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)

		entries, err := BuildToolMatrix(h.st, eng, pol, "", now, nil)
		require.NoError(t, err)
		httpFetch, _ := findMatrixEntry(entries, ToolSourceManifest, "http_fetch")
		require.True(t, httpFetch.Available)
		nmap, ok := findMatrixEntry(entries, ToolSourceManifest, "nmap_scan")
		require.True(t, ok)
		require.False(t, nmap.Available)
		require.Contains(t, nmap.UnavailableReason, "not in allowed packs/tools")
		webSearch, _ := findMatrixEntry(entries, ToolSourceInternal, "web_search")
		require.True(t, webSearch.Available, "auto web research allows medium web_research in cve-research pack")
		prowler, ok := findMatrixEntry(entries, ToolSourceManifest, "prowler_scan")
		require.True(t, ok)
		require.False(t, prowler.Available)
		require.Contains(t, prowler.UnavailableReason, "cloud tools are disabled")
		metasploit, ok := findMatrixEntry(entries, ToolSourceManifest, "metasploit_run")
		require.True(t, ok)
		require.False(t, metasploit.Available)
		require.Contains(t, metasploit.UnavailableReason, "phase3 tools are disabled")
		gated, _ := findMatrixEntry(entries, ToolSourceGatedBash, "gated_bash")
		require.False(t, gated.Available)
		require.Contains(t, gated.UnavailableReason, "allowed_packs_tools")
		requestReport, _ := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolRequestReport)
		require.True(t, requestReport.Available)
		requestCrypto, _ := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolRequestCryptoProof)
		require.False(t, requestCrypto.Available, "crypto supervisor surface requires crypto pack when allowlist is set")
		require.Contains(t, requestCrypto.UnavailableReason, "allowed packs/tools")

		// Enable cloud + phase3 lab profile; cloud tool becomes available, lab
		// profile mismatches stay truthfully unavailable.
		pol.CloudEnabled = true
		pol.Phase3Enabled = true
		pol.LabProfiles = []string{"lab-isolated"}
		require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
		entries, err = BuildToolMatrix(h.st, eng, pol, "", now, nil)
		require.NoError(t, err)
		prowler, _ = findMatrixEntry(entries, ToolSourceManifest, "prowler_scan")
		require.True(t, prowler.Available)
		metasploit, _ = findMatrixEntry(entries, ToolSourceManifest, "metasploit_run")
		require.True(t, metasploit.Available)
		stratus, ok := findMatrixEntry(entries, ToolSourceManifest, "stratus_run")
		require.True(t, ok)
		require.False(t, stratus.Available)
		require.Contains(t, stratus.UnavailableReason, "lab-cloud")

		// Explicit gated_bash allowlist unlocks it (subject to image probe).
		pol.AllowedPacksTools = append(pol.AllowedPacksTools, "gated_bash")
		require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
		entries, err = BuildToolMatrix(h.st, eng, pol, "", now, nil)
		require.NoError(t, err)
		gated, _ = findMatrixEntry(entries, ToolSourceGatedBash, "gated_bash")
		require.True(t, gated.Available)
	})

	t.Run("image probe failure marks unavailable without leaking probe error", func(t *testing.T) {
		h := newHarness(t)
		now := *h.now
		pol := matrixTestPolicy(now, "web-mvp", "gated_bash")
		h.seedEngagement()
		require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		probe := func(_ context.Context, image string) error {
			if image == "pwnix-sandbox-web:local" {
				return errors.New("probe token=matrix-probe-secret failed")
			}
			return nil
		}
		entries, err := BuildToolMatrix(h.st, eng, pol, "", now, probe)
		require.NoError(t, err)
		httpFetch, _ := findMatrixEntry(entries, ToolSourceManifest, "http_fetch")
		require.False(t, httpFetch.Available)
		require.Contains(t, httpFetch.UnavailableReason, "image unavailable")
		require.Contains(t, httpFetch.UnavailableReason, "pwnix-sandbox-web:local")
		gated, _ := findMatrixEntry(entries, ToolSourceGatedBash, "gated_bash")
		require.False(t, gated.Available)
		require.Contains(t, gated.UnavailableReason, "image unavailable")
		encoded := entriesJSON(t, entries)
		require.NotContains(t, encoded, "matrix-probe-secret")

		// nil probe is safe and skips the image check.
		entries, err = BuildToolMatrix(h.st, eng, pol, "", now, nil)
		require.NoError(t, err)
		httpFetch, _ = findMatrixEntry(entries, ToolSourceManifest, "http_fetch")
		require.True(t, httpFetch.Available)
	})

	t.Run("role filtering preserves specialist restrictions", func(t *testing.T) {
		h := newHarness(t)
		now := *h.now
		pol := matrixTestPolicy(now, matrixTestAllPacks()...)
		h.seedEngagement()
		require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
		eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
		require.NoError(t, err)
		name := fmt.Sprintf("frida_matrix_%d", internalToolTestSeq.Add(1))
		custom := testInternalToolSpec(name, policy.ToolMeta{
			Name: name, Pack: policy.PackV4Platform, Class: policy.ClassInternal,
			Risk: "low", RequiresApproval: false, NetworkMode: "local",
		}, nil, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{}`}, nil
		})
		custom.Roles = []string{agents.RoleREAAnalyst}
		custom.AllowedRoles = []string{agents.RoleREAAnalyst}
		require.NoError(t, RegisterInternalTool(custom))

		reaEntries, err := BuildToolMatrix(h.st, eng, pol, agents.RoleREAAnalyst, now, nil)
		require.NoError(t, err)
		require.NotEmpty(t, reaEntries)
		seen := map[string]bool{}
		for _, entry := range reaEntries {
			require.Contains(t, entry.Roles, agents.RoleREAAnalyst, "%s must be allowed for rea_analyst", entry.Name)
			require.False(t, reaAnalystToolDenied(entry.Name), "rea_analyst denied tool %s leaked into matrix", entry.Name)
			seen[entry.Name] = true
		}
		require.True(t, seen["rea_analyze_artifact"])
		require.True(t, seen["rea_query_evidence"])
		require.True(t, seen["crypto_key_scan"])
		require.True(t, seen[ToolListAvailableTools])
		for _, forbidden := range []string{"http_fetch", "poc_runner", "platform_evidence_capture", "platform_lab_plan", name, "request_report", "list_tools", "metasploit_run"} {
			require.False(t, seen[forbidden], "rea_analyst matrix must not expose %s", forbidden)
		}

		reconEntries, err := BuildToolMatrix(h.st, eng, pol, "recon", now, nil)
		require.NoError(t, err)
		reconNames := map[string]bool{}
		for _, entry := range reconEntries {
			require.Contains(t, entry.Roles, "recon")
			reconNames[entry.Name] = true
		}
		require.True(t, reconNames["http_fetch"])
		require.True(t, reconNames["web_search"])
		require.True(t, reconNames["payload_lookup"])
		require.True(t, reconNames[ToolListAvailableTools])
		for _, forbidden := range []string{"poc_runner", "request_report", "list_tools", "rea_analyze_artifact", "crypto_sweep_execute", "source_search"} {
			require.False(t, reconNames[forbidden], "recon matrix must not expose %s", forbidden)
		}

		labEntries, err := BuildToolMatrix(h.st, eng, pol, agents.RoleLabReplay, now, nil)
		require.NoError(t, err)
		labNames := map[string]bool{}
		for _, entry := range labEntries {
			require.Contains(t, entry.Roles, agents.RoleLabReplay)
			labNames[entry.Name] = true
		}
		require.True(t, labNames["platform_lab_plan"])
		require.True(t, labNames["crypto_key_scan"])
		require.True(t, labNames[ToolListAvailableTools])
		for _, forbidden := range []string{"http_fetch", "poc_runner", "rea_analyze_artifact", "request_report", "list_tools"} {
			require.False(t, labNames[forbidden], "lab_replay matrix must not expose %s", forbidden)
		}

		unknownEntries, err := BuildToolMatrix(h.st, eng, pol, "no-such-role", now, nil)
		require.NoError(t, err)
		require.Empty(t, unknownEntries)
	})
}

func TestToolMatrixFilterWorkerOmitsOperatorOnly(t *testing.T) {
	src := matrixTestSource{
		source: ToolSourceInternal,
		entries: []ToolMatrixEntry{
			{
				Name: "alpha_available", Source: string(ToolSourceInternal), Description: "a",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
				Roles:       []string{"recon"}, Risk: "low", ApprovalClass: "recon",
				PlannerSelectable: true, Available: true,
			},
			{
				Name: "beta_operator", Source: string(ToolSourceInternal), Description: "b",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
				Roles:       []string{"recon"}, Risk: "low", ApprovalClass: "operator_confirmation",
				OperatorOnly: true, RequiresApproval: true, Available: true,
			},
			{
				Name: "gamma_unavailable", Source: string(ToolSourceInternal), Description: "c",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
				Roles:       []string{"recon"}, Risk: "low", ApprovalClass: "recon",
				Available: false, UnavailableReason: "image unavailable: x",
			},
		},
	}
	matrix, err := NewToolMatrix(src)
	require.NoError(t, err)
	entries, err := matrix.Build(context.Background(), nil, nil, domain.EngagementPolicy{}, "recon", time.Now(), nil)
	require.NoError(t, err)
	require.Len(t, entries, 3)
	filtered := FilterToolMatrixForWorker(entries)
	require.Len(t, filtered, 2)
	require.Equal(t, "alpha_available", filtered[0].Name)
	require.Equal(t, "gamma_unavailable", filtered[1].Name)
	require.False(t, filtered[1].Available)
	require.Equal(t, "image unavailable: x", filtered[1].UnavailableReason)

	// Duplicate source adapters and duplicate names within a source fail closed.
	_, err = NewToolMatrix(src, src)
	require.Error(t, err)
	dup := matrixTestSource{
		source: ToolSourceInternal,
		entries: []ToolMatrixEntry{
			{Name: "dup", Source: string(ToolSourceInternal), Description: "one", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`), Roles: []string{"recon"}},
			{Name: "dup", Source: string(ToolSourceInternal), Description: "two", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`), Roles: []string{"recon"}},
		},
	}
	dupMatrix, err := NewToolMatrix(dup)
	require.NoError(t, err)
	_, err = dupMatrix.Build(context.Background(), nil, nil, domain.EngagementPolicy{}, "", time.Now(), nil)
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "duplicate"))
}

func TestToolMatrixFormatSummaryCompactDeterministicSafe(t *testing.T) {
	entries := []ToolMatrixEntry{
		{
			Name: "zeta", Source: string(ToolSourceManifest), Description: "secret=summary-secret",
			Roles: []string{"exploit"}, Risk: "high", ApprovalClass: "scan",
			RequiresApproval: true, PlannerSelectable: false, Available: true,
		},
		{
			Name: "alpha", Source: string(ToolSourceManifest), Description: "read",
			Roles: []string{"recon"}, Risk: "medium", ApprovalClass: "recon",
			PlannerSelectable: true, Available: true,
		},
		{
			Name: "beta", Source: string(ToolSourceInternal), Description: "unavailable",
			Roles: []string{"recon"}, Risk: "low", ApprovalClass: "recon",
			PlannerSelectable: true, Available: false, UnavailableReason: "image unavailable: x",
		},
		{
			Name: "operator_only_tool", Source: string(ToolSourceV5), Description: "operator",
			Roles: []string{"exploit"}, Risk: "low", ApprovalClass: "operator_confirmation",
			OperatorOnly: true, PlannerSelectable: true, Available: true,
		},
		{
			Name: "supervisor_read", Source: string(ToolSourceSupervisor), Description: "read",
			Roles: []string{"supervisor"}, Risk: "low", ApprovalClass: "recon",
			PlannerSelectable: false, Available: true,
		},
	}
	summary := FormatToolMatrixSummary(entries)
	require.NotEmpty(t, summary)
	require.Contains(t, summary, "alpha")
	require.Contains(t, summary, "beta")
	require.Contains(t, summary, "unavailable")
	require.NotContains(t, summary, "operator_only_tool")
	require.NotContains(t, summary, "supervisor_read")
	require.NotContains(t, summary, "zeta")
	require.NotContains(t, summary, "summary-secret")
	require.LessOrEqual(t, len(summary), 4096)
	require.Equal(t, summary, FormatToolMatrixSummary(entries), "summary must be deterministic")
	require.Less(t, strings.Index(summary, "alpha"), strings.Index(summary, "beta"), "summary sorted by tool name")
}
