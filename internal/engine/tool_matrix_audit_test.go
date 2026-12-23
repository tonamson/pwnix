package engine

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/toolcatalog"
)

func h5MatrixAuditEntries(t *testing.T) ([]ToolMatrixEntry, *harness, domain.EngagementPolicy) {
	t.Helper()
	h := newHarness(t)
	now := *h.now
	h.seedEngagement()
	pol := matrixTestPolicy(now, matrixTestAllPacks()...)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	entries, err := BuildToolMatrix(h.st, eng, pol, "", now, nil)
	require.NoError(t, err)
	return entries, h, pol
}

func h5MatrixEntriesByName(entries []ToolMatrixEntry, name string) []ToolMatrixEntry {
	var out []ToolMatrixEntry
	for _, entry := range entries {
		if entry.Name == name {
			out = append(out, entry)
		}
	}
	return out
}

func h5StrictSchema(t *testing.T, raw json.RawMessage, label string) {
	t.Helper()
	require.NotEmpty(t, raw, "%s schema must be present", label)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(raw, &schema), "%s schema must be valid JSON", label)
	require.Equal(t, "object", schema["type"], "%s schema top-level type", label)
	require.Equal(t, false, schema["additionalProperties"], "%s schema additionalProperties must be false", label)
}

func TestToolCoverageMatrixCoversAllAgentToolSourcesAndMetadata(t *testing.T) {
	entries, _, _ := h5MatrixAuditEntries(t)
	require.NotEmpty(t, entries)

	validRisks := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	seenSourceName := map[string]bool{}
	for _, entry := range entries {
		label := entry.Source + "/" + entry.Name
		require.NotEmpty(t, entry.Name, label)
		require.NotEmpty(t, entry.Source, label)
		require.NotEmpty(t, entry.Description, label)
		require.False(t, seenSourceName[entry.Source+"\x00"+entry.Name], "duplicate source+name %s", label)
		seenSourceName[entry.Source+"\x00"+entry.Name] = true
		require.NotEmpty(t, entry.Roles, "%s roles", label)
		roleSeen := map[string]bool{}
		for _, role := range entry.Roles {
			require.NotEmpty(t, role, label)
			require.Equal(t, strings.TrimSpace(role), role, "%s role", label)
			require.NotEmpty(t, role, "%s role must not be empty", label)
			require.False(t, roleSeen[role], "%s duplicate role %q", label, role)
			roleSeen[role] = true
		}
		h5StrictSchema(t, entry.InputSchema, label)
		require.True(t, validRisks[entry.Risk], "%s invalid risk %q", label, entry.Risk)
		if entry.ApprovalClass != "" && entry.ApprovalClass != "operator_confirmation" {
			require.True(t, policy.ValidApprovalClass(entry.ApprovalClass), "%s invalid approval class %q", label, entry.ApprovalClass)
		}
		if entry.Risk == "high" || entry.Risk == "critical" ||
			policy.IsDangerousApprovalClass(entry.ApprovalClass) ||
			entry.ApprovalClass == "operator_confirmation" ||
			entry.ApprovalClass == policy.ApprovalClassCryptoTransfer {
			require.True(t, entry.RequiresApproval, "%s must require approval", label)
		}
		if entry.PlannerSelectable {
			require.False(t, entry.OperatorOnly, "%s operator-only entry must not be planner-selectable", label)
			require.True(t, rolesContainAnyWorkerRole(entry.Roles), "%s planner-selectable must target a worker role", label)
			require.Contains(t, []string{"low", "medium"}, entry.Risk, "%s planner-selectable risk", label)
			require.False(t, policy.IsDangerousApprovalClass(entry.ApprovalClass), "%s planner-selectable dangerous approval class", label)
			require.NotEqual(t, "operator_confirmation", entry.ApprovalClass, "%s proposal-only must not be planner-selectable", label)
		}
		if entry.Source == string(ToolSourceSupervisor) || entry.Source == string(ToolSourceAssistant) {
			require.False(t, entry.PlannerSelectable, "%s %s must not be planner-selectable", entry.Source, entry.Name)
		}
		if !entry.Available {
			require.NotEmpty(t, entry.UnavailableReason, "%s unavailable must include an exact reason", label)
		}
		require.False(t, IsOperatorOnlyAction(entry.Name), "operator-only action %q exposed in ToolMatrix", entry.Name)
	}

	// Every embedded manifest is covered by exactly one manifest/gated_bash entry.
	manifests, err := toolcatalog.Load()
	require.NoError(t, err)
	for _, manifest := range manifests {
		source := ToolSourceManifest
		if manifest.Name == toolcatalog.GatedBashToolName {
			source = ToolSourceGatedBash
		}
		entry, ok := findMatrixEntry(entries, source, manifest.Name)
		require.True(t, ok, "manifest %s missing from %s source", manifest.Name, source)
		require.ElementsMatch(t, manifest.AllowedRoles, entry.Roles, "manifest %s roles", manifest.Name)
		require.JSONEq(t, string(manifest.InputSchema), string(entry.InputSchema), "manifest %s schema", manifest.Name)
		require.False(t, entry.OperatorOnly, "manifest %s operator-only", manifest.Name)
		otherSource := ToolSourceGatedBash
		if source == ToolSourceGatedBash {
			otherSource = ToolSourceManifest
		}
		if _, duplicate := findMatrixEntry(entries, otherSource, manifest.Name); duplicate {
			t.Fatalf("manifest %s duplicated in %s source", manifest.Name, otherSource)
		}
	}

	// Every registered internal tool appears in exactly one internal adapter
	// source (internal/V4/U3/U4/U5/V5) with matching roles/schema.
	internalSources := map[string]bool{
		string(ToolSourceInternal): true, string(ToolSourceV4): true,
		string(ToolSourceU3): true, string(ToolSourceU4): true,
		string(ToolSourceU5): true, string(ToolSourceU8): true,
		string(ToolSourceV5): true,
	}
	for _, spec := range ListInternalTools("") {
		var matches []ToolMatrixEntry
		for _, entry := range entries {
			if entry.Name == spec.Name && internalSources[entry.Source] {
				matches = append(matches, entry)
			}
		}
		require.Len(t, matches, 1, "internal tool %s must have exactly one matrix entry", spec.Name)
		require.ElementsMatch(t, spec.Roles, matches[0].Roles, "internal tool %s roles", spec.Name)
		require.JSONEq(t, string(spec.Schema), string(matches[0].InputSchema), "internal tool %s schema", spec.Name)
		require.False(t, matches[0].OperatorOnly, "internal tool %s operator-only", spec.Name)
	}

	// Every supervisor tool appears once in the supervisor source.
	seenSupervisor := map[string]bool{}
	for _, spec := range agents.SupervisorToolSpecs() {
		require.False(t, seenSupervisor[spec.Name], "duplicate supervisor tool %s", spec.Name)
		seenSupervisor[spec.Name] = true
		entry, ok := findMatrixEntry(entries, ToolSourceSupervisor, spec.Name)
		require.True(t, ok, "supervisor tool %s missing from matrix", spec.Name)
		require.ElementsMatch(t, []string{agents.RoleSupervisor}, entry.Roles, "supervisor tool %s roles", spec.Name)
		require.JSONEq(t, string(spec.InputSchema), string(entry.InputSchema), "supervisor tool %s schema", spec.Name)
		require.False(t, entry.OperatorOnly, "supervisor tool %s operator-only", spec.Name)
		require.False(t, entry.PlannerSelectable, "supervisor tool %s planner-selectable", spec.Name)
	}

	// Every assistant tool appears once in the assistant source.
	seenAssistant := map[string]bool{}
	for _, spec := range agents.AssistantToolSpecs() {
		require.False(t, seenAssistant[spec.Name], "duplicate assistant tool %s", spec.Name)
		seenAssistant[spec.Name] = true
		entry, ok := findMatrixEntry(entries, ToolSourceAssistant, spec.Name)
		require.True(t, ok, "assistant tool %s missing from matrix", spec.Name)
		require.ElementsMatch(t, []string{agents.RoleAssistant}, entry.Roles, "assistant tool %s roles", spec.Name)
		require.JSONEq(t, string(spec.InputSchema), string(entry.InputSchema), "assistant tool %s schema", spec.Name)
		require.False(t, entry.OperatorOnly, "assistant tool %s operator-only", spec.Name)
		require.False(t, entry.PlannerSelectable, "assistant tool %s planner-selectable", spec.Name)
	}

	// U5 research declarations are covered even before Task 11 registration.
	for _, spec := range researchtools.AllSpecs() {
		entry, ok := findMatrixEntry(entries, ToolSourceU5, spec.Name)
		require.True(t, ok, "U5 tool %s missing from matrix", spec.Name)
		require.ElementsMatch(t, spec.AllowedRoles, entry.Roles, "U5 tool %s roles", spec.Name)
		require.JSONEq(t, string(spec.InputSchema), string(entry.InputSchema), "U5 tool %s schema", spec.Name)
		require.False(t, entry.OperatorOnly, "U5 tool %s operator-only", spec.Name)
		if _, registered := LookupInternalTool(spec.Name); !registered {
			require.False(t, entry.Available, "unregistered U5 tool %s must be unavailable", spec.Name)
			require.Contains(t, entry.UnavailableReason, "not registered")
		}
	}

	// Role-filtered matrices have unique names, contain only allowed roles and
	// cover every spec visible to that role's worker/agent catalog.
	workerRoles := []string{
		agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier,
		agents.RoleLabReplay, agents.RoleREAAnalyst, agents.RoleReporter, agents.RoleCurator,
		researchtools.RoleCodeAnalyst, researchtools.RoleVulnResearcher,
		researchtools.RoleExploitDev, researchtools.RolePOCVerifier,
	}
	h := newHarness(t)
	now := *h.now
	h.seedEngagement()
	pol := matrixTestPolicy(now, matrixTestAllPacks()...)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	for _, role := range workerRoles {
		roleEntries, err := BuildToolMatrix(h.st, eng, pol, role, now, nil)
		require.NoError(t, err)
		names := map[string]bool{}
		for _, entry := range roleEntries {
			require.Contains(t, entry.Roles, role, "role %s entry %s roles", role, entry.Name)
			require.False(t, names[entry.Name], "role %s duplicate matrix entry %s", role, entry.Name)
			names[entry.Name] = true
		}
		for _, spec := range toolSpecsForRole(role) {
			require.True(t, names[spec.Name], "role %s spec %s missing from role matrix", role, spec.Name)
		}
	}
}

func TestToolCoverageProposalCryptoV4U4P2Surfaces(t *testing.T) {
	entries, _, _ := h5MatrixAuditEntries(t)

	// Proposal-only supervisor tools require operator confirmation and are never
	// planner-selectable.
	for _, name := range []string{
		agents.ToolProposeRunControl, agents.ToolProposeCleanup,
		agents.ToolUpdateCampaignBrief, agents.ToolProposeScopeUpdate,
		agents.ToolProposeCampaignPlan, agents.ToolProposePlanUpdate,
		agents.ToolRequestCryptoProof,
	} {
		entry, ok := findMatrixEntry(entries, ToolSourceSupervisor, name)
		require.True(t, ok, "supervisor proposal %s missing", name)
		require.True(t, entry.RequiresApproval, "%s must require operator confirmation", name)
		require.Equal(t, "operator_confirmation", entry.ApprovalClass, name)
		require.False(t, entry.OperatorOnly, "%s remains agent-callable proposal", name)
		require.False(t, entry.PlannerSelectable, "%s must not be planner-selectable", name)
	}
	cryptoStatus, ok := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolCryptoProofStatus)
	require.True(t, ok, "supervisor crypto_proof_status missing")
	require.Equal(t, "low", cryptoStatus.Risk)
	require.False(t, cryptoStatus.RequiresApproval)
	require.False(t, cryptoStatus.OperatorOnly)
	require.False(t, cryptoStatus.PlannerSelectable)
	require.True(t, cryptoStatus.Available)
	require.ElementsMatch(t, []string{agents.RoleSupervisor}, cryptoStatus.Roles)

	// V3 campaign orchestration read-only tools remain available to supervisor
	// while proposal tools stay confirmation-gated.
	for _, name := range []string{agents.ToolReviewCampaignProgress, agents.ToolCampaignConvergenceAudit} {
		entry, ok := findMatrixEntry(entries, ToolSourceSupervisor, name)
		require.True(t, ok, "V3 read-only supervisor tool %s missing", name)
		require.False(t, entry.RequiresApproval, name)
		require.False(t, entry.OperatorOnly, name)
		require.False(t, entry.PlannerSelectable, name)
	}
	// U8 Task 4 forbids a chain_propose integration tool; chain verification and
	// rejection remain operator API decisions only.
	for _, name := range []string{"chain_propose", "chain_verify", "chain_reject", "chain_analysis_run"} {
		require.Empty(t, h5MatrixEntriesByName(entries, name), "forbidden/unexposed chain tool %q", name)
		if _, exists := LookupInternalTool(name); exists {
			t.Fatalf("chain action %q must not be registered as an internal tool", name)
		}
		for _, spec := range agents.SupervisorToolSpecs() {
			require.NotEqual(t, name, spec.Name)
		}
		for _, spec := range agents.AssistantToolSpecs() {
			require.NotEqual(t, name, spec.Name)
		}
	}

	// Assistant proposal tools require operator confirmation; read tools do not.
	for _, spec := range agents.AssistantToolSpecs() {
		entry, ok := findMatrixEntry(entries, ToolSourceAssistant, spec.Name)
		require.True(t, ok, "assistant tool %s missing", spec.Name)
		if strings.HasPrefix(spec.Name, "propose_") {
			require.True(t, entry.RequiresApproval, "assistant proposal %s must require confirmation", spec.Name)
			require.Equal(t, "operator_confirmation", entry.ApprovalClass, spec.Name)
			require.False(t, entry.OperatorOnly, spec.Name)
			require.False(t, entry.PlannerSelectable, spec.Name)
		} else {
			require.False(t, entry.RequiresApproval, "assistant read tool %s must not require approval", spec.Name)
			require.Equal(t, "recon", entry.ApprovalClass, spec.Name)
			require.False(t, entry.OperatorOnly, spec.Name)
			require.False(t, entry.PlannerSelectable, spec.Name)
		}
	}

	// V5 crypto declarations: exact six names, roles/risk/approval/operator flags.
	v5Expected := map[string]struct {
		roles            []string
		risk             string
		approvalClass    string
		requiresApproval bool
		plannerSelect    bool
	}{
		"crypto_key_scan":         {[]string{"exploit", "rea_analyst", "lab_replay", "verifier"}, "medium", policy.ApprovalClassCryptoDiscovery, false, true},
		"crypto_wallet_inspect":   {[]string{"exploit", "verifier"}, "low", policy.ApprovalClassCryptoDiscovery, false, true},
		"crypto_sweep_plan":       {[]string{"exploit"}, "high", policy.ApprovalClassCryptoTransfer, true, false},
		"crypto_sweep_execute":    {[]string{"exploit"}, "critical", policy.ApprovalClassCryptoTransfer, true, false},
		"crypto_sweep_verify":     {[]string{"verifier"}, "low", policy.ApprovalClassCryptoDiscovery, false, true},
		"crypto_capability_probe": {[]string{"recon", "exploit"}, "low", policy.ApprovalClassCryptoDiscovery, false, true},
	}
	for name, want := range v5Expected {
		entry, ok := findMatrixEntry(entries, ToolSourceV5, name)
		require.True(t, ok, "V5 tool %s missing from v5 source", name)
		require.ElementsMatch(t, want.roles, entry.Roles, name)
		require.Equal(t, want.risk, entry.Risk, name)
		require.Equal(t, want.approvalClass, entry.ApprovalClass, name)
		require.Equal(t, want.requiresApproval, entry.RequiresApproval, name)
		require.False(t, entry.OperatorOnly, "%s is agent-callable per V5 contract", name)
		require.Equal(t, want.plannerSelect, entry.PlannerSelectable, name)
		h5StrictSchema(t, entry.InputSchema, "v5/"+name)
	}
	sweepExecute, ok := findMatrixEntry(entries, ToolSourceV5, "crypto_sweep_execute")
	require.True(t, ok)
	require.False(t, sweepExecute.OperatorOnly)
	require.False(t, sweepExecute.PlannerSelectable)
	require.True(t, sweepExecute.RequiresApproval)
	require.Equal(t, "critical", sweepExecute.Risk)
	require.ElementsMatch(t, []string{"exploit"}, sweepExecute.Roles)
	var sweepSchema map[string]any
	require.NoError(t, json.Unmarshal(sweepExecute.InputSchema, &sweepSchema))
	require.ElementsMatch(t, []string{"proof_id", "plan_id", "intent_hash", "approval_id", "approval_hash"}, sweepSchema["required"])

	// V4 REA/platform internal tools and platform manifests.
	v4Tools := map[string]struct {
		roles            []string
		risk             string
		requiresApproval bool
		plannerSelect    bool
	}{
		"rea_analyze_artifact":      {[]string{"rea_analyst"}, "medium", true, true},
		"rea_query_evidence":        {[]string{"rea_analyst", "analyst"}, "low", false, true},
		"app_capability_status":     {[]string{"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst"}, "low", false, true},
		"coverage_import":           {[]string{"rea_analyst"}, "medium", true, true},
		"evidence_import":           {[]string{"rea_analyst"}, "medium", true, true},
		"platform_evidence_capture": {[]string{"exploit", "verifier"}, "high", true, false},
		"platform_impact_proof":     {[]string{"verifier"}, "high", true, false},
		"platform_lab_plan":         {[]string{"lab_replay"}, "high", true, false},
	}
	for name, want := range v4Tools {
		entry, ok := findMatrixEntry(entries, ToolSourceV4, name)
		require.True(t, ok, "V4 tool %s missing from v4 source", name)
		require.ElementsMatch(t, want.roles, entry.Roles, name)
		require.Equal(t, want.risk, entry.Risk, name)
		require.Equal(t, want.requiresApproval, entry.RequiresApproval, name)
		require.False(t, entry.OperatorOnly, name)
		require.Equal(t, want.plannerSelect, entry.PlannerSelectable, name)
		h5StrictSchema(t, entry.InputSchema, "v4/"+name)
	}
	for _, pack := range []string{"v4-platform", "mobile", "desktop", "game_iap"} {
		for _, manifest := range toolcatalog.List() {
			if manifest.Pack != pack {
				continue
			}
			entry, ok := findMatrixEntry(entries, ToolSourceManifest, manifest.Name)
			require.True(t, ok, "V4 pack manifest %s missing", manifest.Name)
			require.False(t, entry.OperatorOnly, manifest.Name)
			if entry.Risk == "high" || entry.Risk == "critical" {
				require.True(t, entry.RequiresApproval, manifest.Name)
				require.False(t, entry.PlannerSelectable, manifest.Name)
			}
		}
	}

	// U4 report/PoC surfaces: reused manifest/supervisor/assistant entries,
	// workflow node report_render is not an agent tool, and the new safe worker
	// read tools are concrete U4 matrix entries.
	pocRunner, ok := findMatrixEntry(entries, ToolSourceManifest, "poc_runner")
	require.True(t, ok)
	require.Equal(t, "high", pocRunner.Risk)
	require.True(t, pocRunner.RequiresApproval)
	require.False(t, pocRunner.OperatorOnly)
	require.False(t, pocRunner.PlannerSelectable)
	require.ElementsMatch(t, []string{"exploit", "verifier", "exploit_dev", "poc_verifier"}, pocRunner.Roles)

	requestReport, ok := findMatrixEntry(entries, ToolSourceSupervisor, agents.ToolRequestReport)
	require.True(t, ok)
	require.Equal(t, "low", requestReport.Risk)
	require.False(t, requestReport.RequiresApproval)
	require.False(t, requestReport.OperatorOnly)
	require.False(t, requestReport.PlannerSelectable)
	require.ElementsMatch(t, []string{agents.RoleSupervisor}, requestReport.Roles)

	proposeReport, ok := findMatrixEntry(entries, ToolSourceAssistant, "propose_request_report")
	require.True(t, ok)
	require.True(t, proposeReport.RequiresApproval)
	require.Equal(t, "operator_confirmation", proposeReport.ApprovalClass)
	require.False(t, proposeReport.OperatorOnly)
	require.False(t, proposeReport.PlannerSelectable)
	require.ElementsMatch(t, []string{agents.RoleAssistant}, proposeReport.Roles)

	require.True(t, domain.NodeType(domain.NodeReportRender).Valid())
	require.Equal(t, 0, len(h5MatrixEntriesByName(entries, "report_render")), "report_render is a workflow node, not an agent tool")
	if _, exists := LookupInternalTool("report_render"); exists {
		t.Fatal("report_render must not be registered as an internal agent tool")
	}
	for _, spec := range agents.SupervisorToolSpecs() {
		require.NotEqual(t, "report_render", spec.Name)
	}
	for _, spec := range agents.AssistantToolSpecs() {
		require.NotEqual(t, "report_render", spec.Name)
	}

	reportStatus, ok := findMatrixEntry(entries, ToolSourceU4, ToolReportStatus)
	require.True(t, ok, "U4 report_status missing")
	require.Equal(t, "low", reportStatus.Risk)
	require.Equal(t, "recon", reportStatus.ApprovalClass)
	require.False(t, reportStatus.RequiresApproval)
	require.False(t, reportStatus.OperatorOnly)
	require.True(t, reportStatus.PlannerSelectable)
	require.True(t, reportStatus.Available)
	require.Equal(t, domain.CapMetricActions, reportStatus.CapMetric)
	require.ElementsMatch(t, []string{agents.RoleReporter}, reportStatus.Roles)
	h5StrictSchema(t, reportStatus.InputSchema, "u4/report_status")

	pocPackageStatus, ok := findMatrixEntry(entries, ToolSourceU4, ToolPOCPackageStatus)
	require.True(t, ok, "U4 poc_package_status missing")
	require.Equal(t, "low", pocPackageStatus.Risk)
	require.Equal(t, "recon", pocPackageStatus.ApprovalClass)
	require.False(t, pocPackageStatus.RequiresApproval)
	require.False(t, pocPackageStatus.OperatorOnly)
	require.True(t, pocPackageStatus.PlannerSelectable)
	require.True(t, pocPackageStatus.Available)
	require.Equal(t, domain.CapMetricActions, pocPackageStatus.CapMetric)
	require.ElementsMatch(t, []string{"exploit", "verifier", "reporter"}, pocPackageStatus.Roles)
	h5StrictSchema(t, pocPackageStatus.InputSchema, "u4/poc_package_status")
	for _, name := range []string{ToolReportStatus, ToolPOCPackageStatus} {
		require.Len(t, h5MatrixEntriesByName(entries, name), 1, "tool %s must not be duplicated across matrix sources", name)
	}

	// P2 gated_bash remains explicit-allowlist only, high risk and never
	// planner-selectable.
	gated, ok := findMatrixEntry(entries, ToolSourceGatedBash, toolcatalog.GatedBashToolName)
	require.True(t, ok, "gated_bash missing from gated_bash source")
	require.Equal(t, "high", gated.Risk)
	require.Equal(t, "recon", gated.ApprovalClass)
	require.True(t, gated.RequiresApproval)
	require.False(t, gated.OperatorOnly)
	require.False(t, gated.PlannerSelectable)
	require.False(t, gated.Available)
	require.Contains(t, gated.UnavailableReason, "allowed_packs_tools")
}

func TestOperatorOnlyMatrixDeclarationsAndNoAgentToolSurface(t *testing.T) {
	surfaces := OperatorOnlyMatrix()
	require.NotEmpty(t, surfaces)
	categories := map[string]bool{}
	actions := map[string]bool{}
	aliases := map[string]bool{}
	routes := map[string]bool{}
	for _, surface := range surfaces {
		require.NotEmpty(t, surface.Action, "operator-only action required")
		require.Equal(t, strings.ToLower(surface.Action), surface.Action, "action %q", surface.Action)
		require.NotEmpty(t, surface.Category, surface.Action)
		require.NotEmpty(t, surface.Summary, surface.Action)
		require.False(t, actions[surface.Action], "duplicate operator-only action %q", surface.Action)
		actions[surface.Action] = true
		categories[string(surface.Category)] = true
		require.True(t, IsOperatorOnlyAction(surface.Action), surface.Action)
		for _, alias := range surface.Aliases {
			require.NotEmpty(t, alias)
			require.Equal(t, strings.ToLower(alias), alias)
			require.False(t, actions[alias], "alias %q collides with action", alias)
			require.False(t, aliases[alias], "duplicate operator-only alias %q", alias)
			aliases[alias] = true
			require.True(t, IsOperatorOnlyAction(alias), alias)
		}
		if surface.Method == "" {
			require.Empty(t, surface.Path, "%s path requires method", surface.Action)
			continue
		}
		require.Contains(t, []string{"GET", "POST", "PUT", "PATCH", "DELETE"}, surface.Method, surface.Action)
		require.True(t, strings.HasPrefix(surface.Path, "/api/v1/"), "%s path %q", surface.Action, surface.Path)
		require.Equal(t, strings.TrimSpace(surface.Path), surface.Path)
		key := surface.Method + " " + surface.Path
		require.False(t, routes[key], "duplicate operator-only route %s", key)
		routes[key] = true
		if _, ok := OperatorOnlyAPIRoute(surface.Method, surface.Path); !ok {
			t.Fatalf("declared operator-only route %s not found by helper", key)
		}
	}
	if _, ok := OperatorOnlyAPIRoute("GET", "/api/v1/health"); ok {
		t.Fatal("GET /api/v1/health must not be declared operator-only")
	}

	for _, requiredCategory := range []string{
		string(OperatorOnlyCategoryApprovalDecision),
		string(OperatorOnlyCategoryEngagementConfirmation),
		string(OperatorOnlyCategoryScopeControl),
		string(OperatorOnlyCategoryBriefConfirmation),
		string(OperatorOnlyCategoryPlanConfirmation),
		string(OperatorOnlyCategoryDestinationRegistration),
		string(OperatorOnlyCategoryMainnetSettings),
		string(OperatorOnlyCategoryWaiver),
		string(OperatorOnlyCategoryProviderAuthSettings),
		string(OperatorOnlyCategoryRawEvidenceRead),
		string(OperatorOnlyCategoryOperatorSettings),
		string(OperatorOnlyCategoryPOCExecution),
		string(OperatorOnlyCategoryReportExport),
	} {
		require.True(t, categories[requiredCategory], "operator-only matrix missing category %s", requiredCategory)
	}

	for _, required := range []string{
		"create_approval", "approve_approval", "deny_approval",
		"confirm_assistant_action", "reject_assistant_action",
		"create_supervisor_thread", "create_supervisor_thread_from_body",
		"post_supervisor_message", "set_supervisor_message_feedback", "clear_supervisor_message_feedback",
		"create_assistant_thread", "post_assistant_message",
		"set_assistant_message_feedback", "clear_assistant_message_feedback",
		"update_case_item_status",
		"create_engagement", "update_engagement", "delete_engagement",
		"activate_engagement", "archive_engagement",
		"create_scope_rule", "delete_scope_rule", "update_policy", "update_campaign_policy",
		"confirm_campaign_brief", "confirm_campaign_plan", "confirm_campaign_scope_proposal",
		"register_crypto_destination", "delete_crypto_destination",
		"get_crypto_config", "update_crypto_config",
		"get_crypto_settings", "update_crypto_settings",
		"waive_campaign_report", "waive_crypto_proof",
		"approve_crypto_proof", "execute_crypto_proof", "verify_crypto_proof",
		"build_poc_package", "submit_poc_replay", "export_report",
		"create_provider", "update_provider", "delete_provider", "test_provider",
		"create_credential", "revoke_credential",
		"read_raw_evidence", "read_raw_artifact", "verify_evidence",
	} {
		require.True(t, actions[required], "declarative operator-only matrix missing action %q", required)
	}
	for _, requiredAlias := range []string{
		"confirm_action", "approve_action", "deny_action", "execute_poc_replay", "enable_mainnet",
	} {
		require.True(t, aliases[requiredAlias] || actions[requiredAlias], "missing operator-only alias %q", requiredAlias)
	}
	for _, requiredRoute := range []struct {
		method string
		path   string
	}{
		{"POST", "/api/v1/approvals/{id}/approve"},
		{"POST", "/api/v1/approvals/{id}/deny"},
		{"POST", "/api/v1/assistant/actions/{id}/confirm"},
		{"POST", "/api/v1/assistant/actions/{id}/reject"},
		{"POST", "/api/v1/campaigns/{id}/briefs/{version}/confirm"},
		{"POST", "/api/v1/campaigns/{id}/plans/{plan_id}/confirm"},
		{"POST", "/api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm"},
		{"POST", "/api/v1/campaigns/{id}/report-waiver"},
		{"POST", "/api/v1/engagements/{id}/threads"},
		{"POST", "/api/v1/supervisor/threads"},
		{"POST", "/api/v1/supervisor/threads/{id}/messages"},
		{"PUT", "/api/v1/supervisor/threads/{id}/messages/{messageId}/feedback"},
		{"DELETE", "/api/v1/supervisor/threads/{id}/messages/{messageId}/feedback"},
		{"POST", "/api/v1/assistant/threads"},
		{"POST", "/api/v1/assistant/threads/{id}/messages"},
		{"PUT", "/api/v1/assistant/threads/{id}/messages/{messageId}/feedback"},
		{"DELETE", "/api/v1/assistant/threads/{id}/messages/{messageId}/feedback"},
		{"PATCH", "/api/v1/runs/{id}/case-items/{itemID}"},
		{"POST", "/api/v1/engagements/{id}/crypto-destinations"},
		{"PUT", "/api/v1/engagements/{id}/crypto-config"},
		{"PUT", "/api/v1/settings/crypto"},
		{"POST", "/api/v1/crypto-proofs/{proofID}/approve"},
		{"POST", "/api/v1/crypto-proofs/{proofID}/execute"},
		{"POST", "/api/v1/crypto-proofs/{proofID}/waiver"},
		{"GET", "/api/v1/evidence/{id}/raw"},
		{"POST", "/api/v1/pocs/{id}/replays"},
	} {
		require.True(t, routes[requiredRoute.method+" "+requiredRoute.path], "missing operator-only route %s %s", requiredRoute.method, requiredRoute.path)
	}

	// Hidden/operator-only actions and aliases must never be exposed as agent
	// tool specs or ToolMatrix entries.
	operatorNames := map[string]bool{}
	for name := range actions {
		operatorNames[name] = true
	}
	for name := range aliases {
		operatorNames[name] = true
	}
	agentNames := map[string]string{}
	addAgentName := func(surface, name string) {
		agentNames[name] = surface
		require.False(t, operatorNames[name], "operator-only action %q exposed as agent tool in %s", name, surface)
	}
	manifests, err := toolcatalog.Load()
	require.NoError(t, err)
	for _, manifest := range manifests {
		addAgentName("manifest", manifest.Name)
	}
	for _, spec := range ListInternalTools("") {
		addAgentName("internal registry", spec.Name)
	}
	for _, spec := range agents.SupervisorToolSpecs() {
		addAgentName("supervisor", spec.Name)
	}
	for _, spec := range agents.AssistantToolSpecs() {
		addAgentName("assistant", spec.Name)
	}
	for _, spec := range researchtools.AllSpecs() {
		addAgentName("u5", spec.Name)
	}
	for _, decl := range v5CryptoMatrixDeclarations() {
		addAgentName("v5", decl.name)
	}
	for _, name := range []string{"confirm_action", "approve_crypto_proof", "execute_crypto_proof", "update_crypto_settings", "waive_crypto_proof", "register_crypto_destination"} {
		require.Empty(t, agentNames[name], "hidden operator-only action %q leaked as agent spec", name)
		require.True(t, IsOperatorOnlyAction(name), "hidden operator-only action %q must be declared", name)
	}
	require.True(t, operatorNames["confirm_action"])
	require.True(t, operatorNames["approve_crypto_proof"])
	require.True(t, operatorNames["execute_crypto_proof"])
	require.True(t, operatorNames["update_crypto_settings"])
	require.True(t, operatorNames["waive_crypto_proof"])
	require.True(t, operatorNames["register_crypto_destination"])
	for _, forbiddenChain := range []string{"chain_propose", "chain_verify", "chain_reject", "chain_analysis_run"} {
		require.Empty(t, agentNames[forbiddenChain], "U8 chain action %q must not be an agent tool", forbiddenChain)
	}

	entries, h, _ := h5MatrixAuditEntries(t)
	_ = h
	for _, entry := range entries {
		require.False(t, operatorNames[entry.Name], "operator-only action %q in ToolMatrix", entry.Name)
	}
	for _, name := range []string{"confirm_action", "approve_crypto_proof", "execute_crypto_proof", "update_crypto_settings", "waive_crypto_proof", "register_crypto_destination"} {
		require.Empty(t, h5MatrixEntriesByName(entries, name), "hidden operator-only action %q in ToolMatrix", name)
	}

	// Planner/role matrices never include operator-only actions and summaries
	// never propose them.
	now := *h.now
	pol := matrixTestPolicy(now, matrixTestAllPacks()...)
	reqEng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	for _, role := range append([]string{""}, []string{
		agents.RolePlanner, agents.RoleSupervisor, agents.RoleAssistant,
		agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier,
		agents.RoleReporter, agents.RoleCurator, agents.RoleREAAnalyst, agents.RoleLabReplay,
		researchtools.RoleCodeAnalyst, researchtools.RoleVulnResearcher,
		researchtools.RoleExploitDev, researchtools.RolePOCVerifier,
	}...) {
		roleEntries, err := BuildToolMatrix(h.st, reqEng, pol, role, now, nil)
		require.NoError(t, err)
		for _, entry := range roleEntries {
			require.False(t, operatorNames[entry.Name], "role %q matrix exposes operator-only action %q", role, entry.Name)
			if entry.OperatorOnly {
				require.False(t, entry.PlannerSelectable, "role %q operator-only entry planner-selectable", role)
			}
		}
		summary := FormatToolMatrixSummary(roleEntries)
		for name := range operatorNames {
			require.NotContains(t, summary, name, "planner summary must never propose operator-only action %q", name)
		}
	}

	// Policy/flag helper checks: operator-only and proposal-only actions are
	// never planner-selectable; synthetic operator-only spec fails closed.
	require.False(t, plannerSelectableFor([]string{agents.RoleExploit}, "low", "recon", true, ToolSourceInternal))
	require.False(t, plannerSelectableFor([]string{agents.RoleExploit}, "low", "operator_confirmation", false, ToolSourceInternal))
	require.False(t, plannerSelectableFor([]string{agents.RoleExploit}, "high", "recon", false, ToolSourceInternal))
	synthetic := InternalToolSpec{
		Name:        "approve_crypto_proof",
		Description: "synthetic operator-only action",
		Roles:       []string{agents.RoleExploit},
		Schema:      json.RawMessage(`{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string"}}}`),
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{
				Name: "approve_crypto_proof", Class: policy.ClassInternal, Risk: "low",
				NetworkMode: "local", ApprovalClass: "recon", RequiresApproval: false,
			}, nil
		},
	}
	engEntry := buildInternalMatrixEntry(synthetic, ToolSourceInternal, reqEng, pol, now)
	require.True(t, engEntry.OperatorOnly, "synthetic operator-only spec must be flagged")
	require.False(t, engEntry.PlannerSelectable, "synthetic operator-only spec must not be planner-selectable")
	require.Empty(t, FilterToolMatrixForWorker([]ToolMatrixEntry{engEntry}), "operator-only entry must be omitted from worker catalog")
	require.NotContains(t, FormatToolMatrixSummary([]ToolMatrixEntry{engEntry}), "approve_crypto_proof")
}

func TestOperatorOnlyWorkerAttemptDeniedBeforeSideEffects(t *testing.T) {
	// Planner plan tool intents naming operator-only actions are rejected during
	// engine plan validation; legitimate existing intents remain accepted.
	for _, intent := range []string{
		"approve_crypto_proof", "execute_crypto_proof", "update_crypto_settings",
		"register_crypto_destination", "post_supervisor_message",
		"create_assistant_thread", "update_case_item_status", "read_raw_evidence",
	} {
		plan := agents.PlanResult{AddNodes: []agents.PlanNode{{
			Title: "operator intent", AgentRole: agents.RoleExploit,
			Instructions: "do work", ToolIntent: []string{intent},
		}}}
		err := validatePlanToolIntents(plan)
		require.Error(t, err, intent)
		require.Contains(t, err.Error(), "operator-only", intent)
	}
	for _, plan := range []agents.PlanResult{
		{AddNodes: []agents.PlanNode{{Title: "recon", AgentRole: agents.RoleRecon, Instructions: "probe", ToolIntent: []string{"http_fetch", "kb_search"}}}},
		{AddNodes: []agents.PlanNode{{Title: "exploit", AgentRole: agents.RoleExploit, Instructions: "verify", ToolIntent: []string{"poc_runner"}}}},
		{AddNodes: []agents.PlanNode{{Title: "no tools", AgentRole: agents.RoleAnalyst, Instructions: "analyse", ToolIntent: []string{}}}},
	} {
		require.NoError(t, validatePlanToolIntents(plan))
	}

	h := newHarness(t)
	h.seedEngagement()
	run, node := newInternalRunNode(h, agents.RoleExploit)
	replan := agents.PlanResult{AddNodes: []agents.PlanNode{{
		Title: "operator intent", AgentRole: agents.RoleExploit,
		Instructions: "do work", ToolIntent: []string{"approve_crypto_proof"},
	}}}
	err := h.eng.ReplanPending(h.ctx, run.ID, replan)
	require.Error(t, err)
	require.Contains(t, err.Error(), "operator-only")
	require.Empty(t, h.events(run.ID), "operator-only planner intent must fail before side effects")
	for _, name := range []string{"approve_crypto_proof", "execute_crypto_proof", "confirm_action", "read_raw_evidence", "update_crypto_settings", "post_supervisor_message", "create_assistant_thread", "update_case_item_status"} {
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{}`), "nonce", "")
		require.NoError(t, err, name)
		require.Equal(t, agents.ToolStatusDenied, outcome.Status, name)
		require.Contains(t, outcome.Error, "operator-only", name)
		require.Empty(t, outcome.Output, name)
		require.Empty(t, h.tools.snapshot(), "%s must not reach sandbox tools", name)
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, invocations, "%s must not create tool invocations", name)
		approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, approvals, "%s must not create approvals", name)
		require.Empty(t, h.events(run.ID), "%s must fail before emitting events/side effects", name)

		approvedOutcome, err := h.eng.executeApprovedToolCallWithState(h.ctx, run, node, internalToolCall(name, `{}`), "", "", false)
		require.NoError(t, err, name)
		require.Equal(t, agents.ToolStatusDenied, approvedOutcome.Status, name)
		require.Contains(t, approvedOutcome.Error, "operator-only", name)
		require.Empty(t, h.tools.snapshot(), name)
		require.Empty(t, h.events(run.ID), name)
	}
}

func TestToolCoverageU4SafeReadToolsSchemaRolesAndEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name  string
		roles []string
		raw   string
	}{
		{ToolReportStatus, []string{agents.RoleReporter}, `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"report_run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"run_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"limit":{"type":"integer","minimum":1,"maximum":20}}}`},
		{ToolPOCPackageStatus, []string{agents.RoleExploit, agents.RoleVerifier, agents.RoleReporter}, `{"type":"object","additionalProperties":false,"required":["engagement_id"],"anyOf":[{"required":["package_id"]},{"required":["poc_id"]},{"required":["finding_id"]}],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"package_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"poc_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"finding_id":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},"limit":{"type":"integer","minimum":1,"maximum":20}}}`},
	} {
		spec, ok := LookupInternalTool(tc.name)
		require.True(t, ok, "missing U4 read tool %s", tc.name)
		require.ElementsMatch(t, tc.roles, spec.Roles, tc.name)
		require.ElementsMatch(t, tc.roles, spec.AllowedRoles, tc.name)
		require.False(t, spec.AdditionalProperties, tc.name)
		require.JSONEq(t, tc.raw, string(spec.Schema), tc.name)
		require.NotNil(t, spec.Validate, tc.name)
		require.NotNil(t, spec.Sanitize, tc.name)
		require.NotNil(t, spec.PolicyMeta, tc.name)
		require.NotNil(t, spec.Execute, tc.name)
		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err, tc.name)
		require.Equal(t, tc.name, meta.Name)
		require.Equal(t, policy.ClassInternal, meta.Class)
		require.Equal(t, "low", meta.Risk)
		require.False(t, meta.RequiresApproval)
		require.Equal(t, "local", meta.NetworkMode)
		require.Equal(t, "recon", meta.ApprovalClass)
		require.True(t, policy.ValidApprovalClass(meta.ApprovalClass))
	}

	h := newHarness(t)
	h.seedEngagement()
	h.seedPolicy(0)
	now := *h.now
	run, _ := newInternalRunNode(h, agents.RoleReporter)
	finding := domain.Finding{
		ID: "finding-u4", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-u4",
		Title: "Verified finding", Severity: domain.SeverityHigh, Status: domain.FindingStatusVerified,
		VulnClass: "web", Summary: "s", Impact: "i", Remediation: "r",
		ProvenanceAgent: "verifier", ProvenanceNode: "node-u4",
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.st.CreateFinding(h.ctx, finding))
	pocRow := domain.POC{
		ID: "poc-u4", FindingID: finding.ID, Title: "PoC", Language: domain.POCLanguagePython,
		ScriptArtifactID: "art-script-secret-content", Entrypoint: "poc.py", Status: domain.POCStatusDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.st.CreatePOC(h.ctx, pocRow))
	require.NoError(t, h.st.CreatePOCPackage(h.ctx, domain.POCPackage{
		ID: "pkg-u4", FindingID: finding.ID, POCID: pocRow.ID,
		PackageArtifactID: "art-bundle-secret-content", ManifestSHA256: strings.Repeat("a", 64),
		Entrypoint: "poc.py", Language: "python", Status: domain.POCPackageStatusPackaged,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateReportRun(h.ctx, domain.ReportRun{
		ID: "report-u4", EngagementID: testEngagementID, RunID: run.ID,
		Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN,
		InputHash: "sha256:" + strings.Repeat("b", 64), Status: domain.ReportRunStatusRendered,
		ArtifactID: "art-report-secret-content", CreatedAt: now, UpdatedAt: now,
	}))

	t.Run("report_status returns bounded untrusted metadata and no artifact content", func(t *testing.T) {
		output, ok := h5CallU4ReadTool(t, h, agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, output)
		require.LessOrEqual(t, len(output), maxInternalToolOutputBytes)
		require.NotContains(t, output, "art-report-secret-content")
		var payload struct {
			Trust        string `json:"trust"`
			EngagementID string `json:"engagement_id"`
			Count        int    `json:"count"`
			Reports      []struct {
				ReportRunID         string `json:"report_run_id"`
				RunID               string `json:"run_id"`
				Profile             string `json:"profile"`
				Language            string `json:"language"`
				Status              string `json:"status"`
				InputHash           string `json:"input_hash"`
				HasDocumentArtifact bool   `json:"has_document_artifact"`
			} `json:"reports"`
		}
		require.NoError(t, json.Unmarshal([]byte(output), &payload))
		require.Equal(t, "untrusted", payload.Trust)
		require.Equal(t, testEngagementID, payload.EngagementID)
		require.Equal(t, 1, payload.Count)
		require.Len(t, payload.Reports, 1)
		require.Equal(t, "report-u4", payload.Reports[0].ReportRunID)
		require.Equal(t, run.ID, payload.Reports[0].RunID)
		require.Equal(t, "bug_bounty", payload.Reports[0].Profile)
		require.Equal(t, "rendered", payload.Reports[0].Status)
		require.True(t, payload.Reports[0].HasDocumentArtifact)

		output, ok = h5CallU4ReadTool(t, h, agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","report_run_id":"report-u4"}`)
		require.True(t, ok, output)
		require.Contains(t, output, "report-u4")
		output, ok = h5CallU4ReadTool(t, h, agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","run_id":"`+run.ID+`"}`)
		require.True(t, ok, output)
		require.Contains(t, output, "report-u4")

		// Bounded row limit: default 10 and maximum 20.
		for i := 0; i < 24; i++ {
			require.NoError(t, h.st.CreateReportRun(h.ctx, domain.ReportRun{
				ID: "report-extra-" + string(rune('a'+i)), EngagementID: testEngagementID, RunID: run.ID,
				Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN,
				InputHash: "hash-extra", Status: domain.ReportRunStatusRendered, CreatedAt: now, UpdatedAt: now,
			}))
		}
		output, ok = h5CallU4ReadTool(t, h, agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, output)
		var bounded struct {
			Count   int               `json:"count"`
			Reports []json.RawMessage `json:"reports"`
		}
		require.NoError(t, json.Unmarshal([]byte(output), &bounded))
		require.Equal(t, 10, bounded.Count)
		require.Len(t, bounded.Reports, 10)
		output, ok = h5CallU4ReadTool(t, h, agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","limit":20}`)
		require.True(t, ok, output)
		require.NoError(t, json.Unmarshal([]byte(output), &bounded))
		require.Equal(t, 20, bounded.Count)
		require.Len(t, bounded.Reports, 20)
		require.Empty(t, h.tools.snapshot())
	})

	t.Run("poc_package_status returns bounded untrusted metadata for allowed roles", func(t *testing.T) {
		for _, role := range []string{agents.RoleReporter, agents.RoleExploit, agents.RoleVerifier} {
			for _, args := range []string{
				`{"engagement_id":"eng-1","package_id":"pkg-u4"}`,
				`{"engagement_id":"eng-1","poc_id":"poc-u4"}`,
				`{"engagement_id":"eng-1","finding_id":"finding-u4"}`,
			} {
				output, ok := h5CallU4ReadTool(t, h, role, ToolPOCPackageStatus, args)
				require.True(t, ok, "%s %s: %s", role, args, output)
				require.NotContains(t, output, "art-bundle-secret-content")
				require.NotContains(t, output, "art-script-secret-content")
				var payload struct {
					Trust    string `json:"trust"`
					Count    int    `json:"count"`
					Packages []struct {
						PackageID          string `json:"package_id"`
						FindingID          string `json:"finding_id"`
						POCID              string `json:"poc_id"`
						Status             string `json:"status"`
						ManifestSHA256     string `json:"manifest_sha256"`
						HasPackageArtifact bool   `json:"has_package_artifact"`
					} `json:"packages"`
				}
				require.NoError(t, json.Unmarshal([]byte(output), &payload))
				require.Equal(t, "untrusted", payload.Trust)
				require.Equal(t, 1, payload.Count)
				require.Len(t, payload.Packages, 1)
				require.Equal(t, "pkg-u4", payload.Packages[0].PackageID)
				require.Equal(t, "finding-u4", payload.Packages[0].FindingID)
				require.Equal(t, "poc-u4", payload.Packages[0].POCID)
				require.Equal(t, "packaged", payload.Packages[0].Status)
				require.True(t, payload.Packages[0].HasPackageArtifact)
			}
		}
		require.Empty(t, h.tools.snapshot())
	})

	t.Run("strict validation role denial and engagement scope fail before reads", func(t *testing.T) {
		cases := []struct {
			name string
			role string
			tool string
			args string
		}{
			{"report unknown field", agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","path":"/etc/passwd"}`},
			{"report trailing data", agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1"}{}`},
			{"report missing engagement", agents.RoleReporter, ToolReportStatus, `{}`},
			{"report both selectors", agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","run_id":"run-1","report_run_id":"report-u4"}`},
			{"report invalid limit", agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","limit":21}`},
			{"report denied role", agents.RoleExploit, ToolReportStatus, `{"engagement_id":"eng-1"}`},
			{"poc unknown field", agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1","finding_id":"finding-u4","extra":true}`},
			{"poc multiple selectors", agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1","finding_id":"finding-u4","poc_id":"poc-u4"}`},
			{"poc missing selector", agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1"}`},
			{"poc denied role", agents.RoleRecon, ToolPOCPackageStatus, `{"engagement_id":"eng-1","finding_id":"finding-u4"}`},
			{"poc invalid id", agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1","finding_id":"bad id"}`},
		}
		for _, tc := range cases {
			run, node := newInternalRunNode(h, tc.role)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tc.tool, tc.args), "nonce", "")
			require.NoError(t, err, tc.name)
			require.NotEqual(t, agents.ToolStatusDone, outcome.Status, tc.name)
			require.NotEmpty(t, outcome.Error, tc.name)
		}

		// Cross-engagement rows are never returned.
		other := domain.Engagement{
			ID: "eng-other-u4", Name: "Other", Client: "Acme", ContractRef: "C-2", AuthorizedBy: "op",
			Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
			CreatedAt: now, UpdatedAt: now,
		}
		require.NoError(t, h.st.CreateEngagement(h.ctx, other))
		require.NoError(t, h.st.CreateReportRun(h.ctx, domain.ReportRun{
			ID: "report-other", EngagementID: other.ID, RunID: "run-other",
			Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN,
			InputHash: "hash-other", Status: domain.ReportRunStatusRendered, CreatedAt: now, UpdatedAt: now,
		}))
		output, ok := h5CallU4ReadTool(t, h, agents.RoleReporter, ToolReportStatus, `{"engagement_id":"eng-1","report_run_id":"report-other"}`)
		require.False(t, ok, output)
		require.Contains(t, output, "does not belong")

		require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
			ID: "finding-other", EngagementID: other.ID, RunID: "run-other", NodeID: "node-other",
			Title: "Other finding", Severity: domain.SeverityHigh, Status: domain.FindingStatusVerified,
			VulnClass: "web", Summary: "s", Impact: "i", Remediation: "r",
			ProvenanceAgent: "verifier", ProvenanceNode: "node-other",
			MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, h.st.CreatePOC(h.ctx, domain.POC{
			ID: "poc-other", FindingID: "finding-other", Title: "PoC", Language: domain.POCLanguagePython,
			Status: domain.POCStatusDraft, CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, h.st.CreatePOCPackage(h.ctx, domain.POCPackage{
			ID: "pkg-other", FindingID: "finding-other", POCID: "poc-other",
			ManifestSHA256: strings.Repeat("c", 64), Entrypoint: "poc.py", Language: "python",
			Status: domain.POCPackageStatusPackaged, CreatedAt: now, UpdatedAt: now,
		}))
		output, ok = h5CallU4ReadTool(t, h, agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1","package_id":"pkg-other"}`)
		require.False(t, ok, output)
		require.Contains(t, output, "does not belong")
		output, ok = h5CallU4ReadTool(t, h, agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1","finding_id":"finding-other"}`)
		require.False(t, ok, output)
		require.Contains(t, output, "does not belong")
		require.Empty(t, h.tools.snapshot())
	})

	t.Run("poc_id latest package must match the verified finding binding", func(t *testing.T) {
		require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
			ID: "finding-u4-mismatch", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-u4",
			Title: "Mismatch finding", Severity: domain.SeverityHigh, Status: domain.FindingStatusVerified,
			VulnClass: "web", Summary: "s", Impact: "i", Remediation: "r",
			ProvenanceAgent: "verifier", ProvenanceNode: "node-u4",
			MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, h.st.CreatePOCPackage(h.ctx, domain.POCPackage{
			ID: "pkg-mismatch", FindingID: "finding-u4-mismatch", POCID: "poc-u4",
			PackageArtifactID: "pkg-mismatch-art", ManifestSHA256: strings.Repeat("d", 64),
			Entrypoint: "poc.py", Language: "python", Status: domain.POCPackageStatusPackaged,
			CreatedAt: now.Add(time.Hour), UpdatedAt: now.Add(time.Hour),
		}))
		output, ok := h5CallU4ReadTool(t, h, agents.RoleReporter, ToolPOCPackageStatus, `{"engagement_id":"eng-1","poc_id":"poc-u4"}`)
		require.False(t, ok, output)
		require.Contains(t, output, "does not match finding")
		require.NotContains(t, output, "pkg-mismatch-art")
		require.NotContains(t, output, "manifest")
		require.Empty(t, h.tools.snapshot())
	})
}

func h5CallU4ReadTool(t *testing.T, h *harness, role, tool, args string) (string, bool) {
	t.Helper()
	run, node := newInternalRunNode(h, role)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(tool, args), "nonce-h5", "")
	require.NoError(t, err)
	if outcome.Status == agents.ToolStatusDone {
		return outcome.Output, true
	}
	return outcome.Error, false
}

func TestToolCoverageDeterministicAndNoSecretLeakInAuditFixtures(t *testing.T) {
	entries, h, _ := h5MatrixAuditEntries(t)
	// Ensure deterministic sorted order for empty role and named sort key.
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name+"\x00"+entry.Source)
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	require.Equal(t, sorted, names)
	encoded, err := json.Marshal(entries)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "matrix-secret")
	require.Empty(t, h.tools.snapshot())
}
