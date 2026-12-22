package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
)

func listAvailableToolsRolesExpected() []string {
	return []string{
		agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier,
		agents.RoleLabReplay, agents.RoleREAAnalyst, agents.RoleReporter, agents.RoleCurator,
		"code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier",
	}
}

type listAvailableToolsPayload struct {
	Trust        string            `json:"trust"`
	EngagementID string            `json:"engagement_id"`
	Role         string            `json:"role"`
	Count        int               `json:"count"`
	Tools        []ToolMatrixEntry `json:"tools"`
}

func callListAvailableTools(t *testing.T, h *harness, role, args string) (string, bool) {
	t.Helper()
	run, node := newInternalRunNode(h, role)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(ToolListAvailableTools, args), "nonce-catalog", "")
	require.NoError(t, err)
	if outcome.Status == agents.ToolStatusDone {
		return outcome.Output, true
	}
	return outcome.Error, false
}

func decodeListAvailableTools(t *testing.T, output string) listAvailableToolsPayload {
	t.Helper()
	require.True(t, json.Valid([]byte(output)), "output must be valid JSON: %s", output)
	var payload listAvailableToolsPayload
	require.NoError(t, json.Unmarshal([]byte(output), &payload))
	require.Equal(t, "untrusted", payload.Trust)
	require.Equal(t, len(payload.Tools), payload.Count)
	return payload
}

func findCatalogTool(t *testing.T, payload listAvailableToolsPayload, name string) (ToolMatrixEntry, bool) {
	t.Helper()
	for _, entry := range payload.Tools {
		if entry.Name == name {
			return entry, true
		}
	}
	return ToolMatrixEntry{}, false
}

func newListCatalogHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.seedEngagement()
	now := *h.now
	pol := matrixTestPolicy(now,
		"web-mvp", policy.PackCVEResearch, policy.PackCVEKnowledgeBase, policy.PackCuratedData,
		"web-phase2", "v4-platform", policy.PackCrypto, "research",
	)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Notes = "catalog-secret-SENTINEL"
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	return h
}

func TestListAvailableToolsRegistrationSchemaRolesAndNoDuplicates(t *testing.T) {
	spec, ok := LookupInternalTool(ToolListAvailableTools)
	require.True(t, ok)
	require.Equal(t, ToolListAvailableTools, spec.Name)
	require.NotEmpty(t, spec.Description)
	require.ElementsMatch(t, listAvailableToolsRolesExpected(), spec.Roles)
	require.ElementsMatch(t, listAvailableToolsRolesExpected(), spec.AllowedRoles)
	require.NotNil(t, spec.Validate)
	require.NotNil(t, spec.Sanitize)
	require.NotNil(t, spec.PolicyMeta)
	require.NotNil(t, spec.Execute)

	var schema map[string]any
	require.NoError(t, json.Unmarshal(spec.Schema, &schema))
	require.Equal(t, "object", schema["type"])
	require.Equal(t, false, schema["additionalProperties"])
	require.Equal(t, []any{"engagement_id"}, schema["required"])
	props, ok := schema["properties"].(map[string]any)
	require.True(t, ok)
	require.Len(t, props, 1)
	require.Contains(t, props, "engagement_id")
	require.NotContains(t, props, "role", "role must come from the requesting worker context, never model args")

	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, ToolListAvailableTools, meta.Name)
	require.Equal(t, policy.ClassInternal, meta.Class)
	require.Equal(t, "low", meta.Risk)
	require.False(t, meta.RequiresApproval)
	require.Equal(t, "local", meta.NetworkMode)
	require.True(t, policy.ValidApprovalClass(meta.ApprovalClass))

	// Duplicate registration fails closed; one registry entry only.
	require.Error(t, RegisterInternalTool(spec))
	count := 0
	for _, listed := range ListInternalTools("") {
		if listed.Name == ToolListAvailableTools {
			count++
		}
	}
	require.Equal(t, 1, count)

	// Global assistant keeps list_tools; no duplicate global tool.
	if _, ok := LookupInternalTool("list_tools"); ok {
		t.Fatal("assistant global list_tools must not be registered as an internal tool")
	}
	assistantHasListTools := false
	assistantHasAvailable := false
	for _, aspec := range agents.AssistantToolSpecs() {
		switch aspec.Name {
		case "list_tools":
			assistantHasListTools = true
		case ToolListAvailableTools:
			assistantHasAvailable = true
		}
	}
	require.True(t, assistantHasListTools)
	require.False(t, assistantHasAvailable, "assistant must reuse list_tools, not duplicate list_available_tools")
	supervisorHasAvailable := false
	for _, sspec := range agents.SupervisorToolSpecs() {
		if sspec.Name == ToolListAvailableTools {
			supervisorHasAvailable = true
		}
	}
	require.False(t, supervisorHasAvailable, "H1 does not add a supervisor list_available_tools dispatch")

	// Exact worker role allowlist: allowed roles see the tool, control/global
	// roles and unknown roles do not.
	allowed := map[string]bool{}
	for _, role := range listAvailableToolsRolesExpected() {
		allowed[role] = true
		specs := InternalToolSpecsForRole(role)
		found := false
		for _, ts := range specs {
			if ts.Name == ToolListAvailableTools {
				found = true
				require.True(t, json.Valid(ts.InputSchema))
			}
		}
		require.True(t, found, "role %s must see %s", role, ToolListAvailableTools)
	}
	for _, role := range []string{
		agents.RoleSupervisor, agents.RolePlanner, agents.RoleAssistant,
		agents.RoleDistiller, agents.RoleCVEResearcher, agents.RoleCVEVerifier, "unknown",
	} {
		if allowed[role] {
			continue
		}
		for _, ts := range InternalToolSpecsForRole(role) {
			require.NotEqual(t, ToolListAvailableTools, ts.Name, "role %s must not see %s", role, ToolListAvailableTools)
		}
		for _, ts := range toolSpecsForRole(role) {
			require.NotEqual(t, ToolListAvailableTools, ts.Name, "role %s must not see %s", role, ToolListAvailableTools)
		}
	}
}

func TestListAvailableToolsExecutionFilteringScopeAndNoSecrets(t *testing.T) {
	h := newListCatalogHarness(t)

	t.Run("recon gets filtered matrix with unavailable reasons", func(t *testing.T) {
		output, ok := callListAvailableTools(t, h, agents.RoleRecon, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, output)
		require.LessOrEqual(t, len(output), maxInternalToolOutputBytes)
		payload := decodeListAvailableTools(t, output)
		require.Equal(t, testEngagementID, payload.EngagementID)
		require.Equal(t, agents.RoleRecon, payload.Role)
		require.NotEmpty(t, payload.Tools)
		httpFetch, found := findCatalogTool(t, payload, "http_fetch")
		require.True(t, found)
		require.Equal(t, "manifest", httpFetch.Source)
		require.True(t, httpFetch.Available)
		require.True(t, json.Valid(httpFetch.InputSchema))
		require.NotEmpty(t, httpFetch.Roles)
		gated, found := findCatalogTool(t, payload, "gated_bash")
		require.True(t, found)
		require.False(t, gated.Available)
		require.Contains(t, gated.UnavailableReason, "allowed_packs_tools")
		webSearch, found := findCatalogTool(t, payload, "web_search")
		require.True(t, found)
		require.True(t, webSearch.Available)
		require.True(t, webSearch.RequiresApproval, "medium web_search remains approval-flagged in metadata")
		listTool, found := findCatalogTool(t, payload, ToolListAvailableTools)
		require.True(t, found)
		require.True(t, listTool.Available)
		for _, forbidden := range []string{
			"poc_runner", "request_report", "list_tools", "source_search",
			"crypto_sweep_execute", "platform_evidence_capture",
			"confirm_action", "approve_crypto_proof",
		} {
			_, found := findCatalogTool(t, payload, forbidden)
			require.False(t, found, "recon catalog must not expose %s", forbidden)
		}
		for _, entry := range payload.Tools {
			require.False(t, entry.OperatorOnly, "worker catalog must omit operator-only entries")
			require.Contains(t, entry.Roles, agents.RoleRecon)
		}
		require.NotContains(t, output, "catalog-secret-SENTINEL")
		require.Empty(t, h.tools.snapshot(), "catalog read must not touch sandbox/tools")
	})

	t.Run("exploit sees V5 crypto sweep execute agent-callable not planner-selectable", func(t *testing.T) {
		output, ok := callListAvailableTools(t, h, agents.RoleExploit, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, output)
		require.LessOrEqual(t, len(output), maxInternalToolOutputBytes)
		payload := decodeListAvailableTools(t, output)
		sweepExecute, found := findCatalogTool(t, payload, "crypto_sweep_execute")
		require.True(t, found)
		require.Equal(t, "v5", sweepExecute.Source)
		require.True(t, sweepExecute.Available)
		require.False(t, sweepExecute.OperatorOnly)
		require.False(t, sweepExecute.PlannerSelectable)
		require.True(t, sweepExecute.RequiresApproval)
		require.Equal(t, "critical", sweepExecute.Risk)
		require.ElementsMatch(t, []string{"exploit"}, sweepExecute.Roles)
		poc, found := findCatalogTool(t, payload, "poc_runner")
		require.True(t, found)
		require.True(t, poc.Available)
		platformCapture, found := findCatalogTool(t, payload, "platform_evidence_capture")
		require.True(t, found)
		require.Equal(t, "v4", platformCapture.Source)
		for _, forbidden := range []string{"request_report", "list_tools", "source_search"} {
			_, found := findCatalogTool(t, payload, forbidden)
			require.False(t, found, "exploit catalog must respect roles (%s)", forbidden)
		}
		for _, entry := range payload.Tools {
			require.False(t, entry.OperatorOnly)
			require.Contains(t, entry.Roles, agents.RoleExploit)
		}
	})

	t.Run("U5 roles see registered source tools and their role matrix", func(t *testing.T) {
		output, ok := callListAvailableTools(t, h, "code_analyst", `{"engagement_id":"eng-1"}`)
		require.True(t, ok, output)
		payload := decodeListAvailableTools(t, output)
		require.Equal(t, "code_analyst", payload.Role)
		sourceSearch, found := findCatalogTool(t, payload, "source_search")
		require.True(t, found)
		require.Equal(t, "u5", sourceSearch.Source)
		require.True(t, sourceSearch.Available)
		require.Empty(t, sourceSearch.UnavailableReason)
		require.ElementsMatch(t, []string{"code_analyst", "vuln_researcher", "exploit_dev"}, sourceSearch.Roles)
		_, found = findCatalogTool(t, payload, "kb_search")
		require.True(t, found)
		_, found = findCatalogTool(t, payload, "poc_runner")
		require.False(t, found)
		_, found = findCatalogTool(t, payload, "http_fetch")
		require.False(t, found)
		_, found = findCatalogTool(t, payload, ToolListAvailableTools)
		require.True(t, found)
	})

	t.Run("reporter and curator get only their own safe read tools", func(t *testing.T) {
		expected := map[string][]string{
			agents.RoleReporter: {ToolListAvailableTools, ToolReportStatus, ToolPOCPackageStatus, researchtools.ToolReportRead, researchtools.ToolCaseRead},
			agents.RoleCurator:  {ToolListAvailableTools},
		}
		for _, role := range []string{agents.RoleReporter, agents.RoleCurator} {
			output, ok := callListAvailableTools(t, h, role, `{"engagement_id":"eng-1"}`)
			require.True(t, ok, role+": "+output)
			payload := decodeListAvailableTools(t, output)
			require.Equal(t, role, payload.Role)
			names := make([]string, 0, len(payload.Tools))
			for _, entry := range payload.Tools {
				names = append(names, entry.Name)
				require.True(t, entry.Available, "%s/%s", role, entry.Name)
			}
			require.ElementsMatch(t, expected[role], names, role)
			require.NotContains(t, output, "catalog-secret-SENTINEL")
		}
		require.ElementsMatch(t, []string{ToolListAvailableTools, researchtools.ToolReportRead, researchtools.ToolCaseRead}, reporterNames)
		require.NotContains(t, reporterOutput, "catalog-secret-SENTINEL")

		curatorOutput, ok := callListAvailableTools(t, h, agents.RoleCurator, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, curatorOutput)
		curatorPayload := decodeListAvailableTools(t, curatorOutput)
		require.Equal(t, agents.RoleCurator, curatorPayload.Role)
		require.Len(t, curatorPayload.Tools, 1)
		require.Equal(t, ToolListAvailableTools, curatorPayload.Tools[0].Name)
		require.True(t, curatorPayload.Tools[0].Available)
		require.NotContains(t, curatorOutput, "catalog-secret-SENTINEL")
	})

	t.Run("specialist roles remain restricted to lab/artifact tools", func(t *testing.T) {
		h.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasLabContext: true, HasREAProvider: true}}

		reaOutput, ok := callListAvailableTools(t, h, agents.RoleREAAnalyst, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, reaOutput)
		rea := decodeListAvailableTools(t, reaOutput)
		reaAnalyze, found := findCatalogTool(t, rea, "rea_analyze_artifact")
		require.True(t, found)
		require.Equal(t, "v4", reaAnalyze.Source)
		_, found = findCatalogTool(t, rea, "crypto_key_scan")
		require.True(t, found)
		for _, forbidden := range []string{
			"http_fetch", "poc_runner", "platform_evidence_capture", "platform_lab_plan",
			"adb_action", "frida_action", "request_report", "list_tools", "metasploit_run",
		} {
			_, found := findCatalogTool(t, rea, forbidden)
			require.False(t, found, "rea_analyst catalog must not expose %s", forbidden)
		}
		for _, entry := range rea.Tools {
			require.False(t, reaAnalystToolDenied(entry.Name))
			require.Contains(t, entry.Roles, agents.RoleREAAnalyst)
		}

		labOutput, ok := callListAvailableTools(t, h, agents.RoleLabReplay, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, labOutput)
		lab := decodeListAvailableTools(t, labOutput)
		_, found = findCatalogTool(t, lab, "platform_lab_plan")
		require.True(t, found)
		_, found = findCatalogTool(t, lab, "crypto_key_scan")
		require.True(t, found)
		for _, forbidden := range []string{"http_fetch", "poc_runner", "rea_analyze_artifact", "request_report", "list_tools"} {
			_, found := findCatalogTool(t, lab, forbidden)
			require.False(t, found, "lab_replay catalog must not expose %s", forbidden)
		}
		for _, entry := range lab.Tools {
			require.Contains(t, entry.Roles, agents.RoleLabReplay)
		}
	})

	t.Run("operator-only entries are omitted from worker catalog", func(t *testing.T) {
		operatorEntry := ToolMatrixEntry{
			Name: "operator_only_probe", Source: string(ToolSourceInternal), Description: "operator only",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
			Roles:       []string{"recon"}, Risk: "low", ApprovalClass: "operator_confirmation",
			OperatorOnly: true, RequiresApproval: true, Available: true,
		}
		entry, err := json.Marshal(operatorEntry)
		require.NoError(t, err)
		filtered := FilterToolMatrixForWorker([]ToolMatrixEntry{operatorEntry})
		require.Empty(t, filtered, "operator-only entry must be omitted: %s", entry)
	})

	t.Run("unauthorized roles are denied before execution", func(t *testing.T) {
		for _, role := range []string{agents.RoleSupervisor, agents.RolePlanner, agents.RoleAssistant, "unknown_role"} {
			run, node := newInternalRunNode(h, role)
			outcome, err := h.eng.executeToolCall(h.ctx, run, node,
				internalToolCall(ToolListAvailableTools, `{"engagement_id":"eng-1"}`), "nonce-catalog", "")
			require.NoError(t, err)
			require.Equal(t, agents.ToolStatusDenied, outcome.Status, role)
			require.Contains(t, outcome.Error, "not allowed for role")
			require.Empty(t, outcome.Output, role)
		}
		spec, ok := LookupInternalTool(ToolListAvailableTools)
		require.True(t, ok)
		ctx := withInternalToolExecutors(h.ctx, h.eng)
		_, err := spec.Execute(ctx, InternalToolRequest{
			EngagementID: testEngagementID, Role: agents.RoleSupervisor,
			ToolName: ToolListAvailableTools, CanonicalArgs: `{"engagement_id":"eng-1"}`,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "not allowed")
	})

	t.Run("strict schema and engagement scope fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args string
		}{
			{"missing engagement", `{}`},
			{"role injection", `{"engagement_id":"eng-1","role":"supervisor"}`},
			{"invalid pattern", `{"engagement_id":"bad id"}`},
			{"trailing data", `{"engagement_id":"eng-1"}{}`},
		} {
			output, ok := callListAvailableTools(t, h, agents.RoleRecon, tc.args)
			require.False(t, ok, tc.name)
			require.NotEmpty(t, output)
		}

		// Cross-engagement request is rejected before returning any matrix data.
		require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
			ID: "eng-other", Name: "Other", Client: "Acme", ContractRef: "C-2", AuthorizedBy: "op",
			Status: domain.EngagementActive, ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(time.Hour),
			CreatedAt: *h.now, UpdatedAt: *h.now, Notes: "other-engagement-SENTINEL",
		}))
		output, ok := callListAvailableTools(t, h, agents.RoleRecon, `{"engagement_id":"eng-other"}`)
		require.False(t, ok)
		require.Contains(t, output, "does not match")
		require.NotContains(t, output, "other-engagement-SENTINEL")
		require.NotContains(t, output, "http_fetch")

		spec, _ := LookupInternalTool(ToolListAvailableTools)
		ctx := withInternalToolExecutors(h.ctx, h.eng)
		_, err := spec.Execute(ctx, InternalToolRequest{
			EngagementID: "missing-engagement", Role: agents.RoleRecon,
			ToolName: ToolListAvailableTools, CanonicalArgs: `{"engagement_id":"missing-engagement"}`,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "not found")
	})

	t.Run("inactive engagement is denied", func(t *testing.T) {
		inactive := newListCatalogHarness(t)
		eng, err := inactive.st.GetEngagement(inactive.ctx, testEngagementID)
		require.NoError(t, err)
		eng.Status = domain.EngagementDraft
		require.NoError(t, inactive.st.UpdateEngagement(inactive.ctx, *eng))
		output, ok := callListAvailableTools(t, inactive, agents.RoleRecon, `{"engagement_id":"eng-1"}`)
		require.False(t, ok)
		require.Contains(t, output, "not active")
	})
}

func TestListAvailableToolsSurfacesAndReuse(t *testing.T) {
	h := newListCatalogHarness(t)
	now := *h.now
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)

	// Assistant list_tools remains the single global discovery tool and sees
	// the new internal catalog tool from the shared registry.
	tools := newAssistantTools(t, h)
	payload, isErr := invokeAssistantTool(t, tools, "list_tools", `{"name":"list_available_tools"}`)
	require.False(t, isErr, payload)
	data, ok := payload["data"].([]any)
	require.True(t, ok)
	require.Len(t, data, 1)
	item := data[0].(map[string]any)
	require.Equal(t, ToolListAvailableTools, item["name"])
	require.Equal(t, "internal", item["kind"])
	payload, isErr = invokeAssistantTool(t, tools, "list_tools", `{"name":"list_tools"}`)
	require.False(t, isErr, payload)
	require.Empty(t, payload["data"], "assistant list_tools is not duplicated in the internal registry")

	// Supervisor surface is unchanged; planner gets read-only knowledge tools
	// but no worker catalog tool and no assistant global tool.
	supEntries, err := BuildToolMatrix(h.st, eng, *pol, agents.RoleSupervisor, now, nil)
	require.NoError(t, err)
	supNames := map[string]int{}
	for _, entry := range supEntries {
		supNames[entry.Name]++
	}
	require.Equal(t, 1, supNames[agents.ToolRequestReport])
	require.Equal(t, 1, supNames[agents.ToolKnowledgeAttackSearch], "role-filtered supervisor matrix must dedupe internal overlap")
	require.Equal(t, 1, supNames[agents.ToolRunPlaybook], "role-filtered supervisor matrix must dedupe internal overlap")
	require.Equal(t, 0, supNames[ToolListAvailableTools])
	require.Equal(t, 0, supNames["list_tools"])
	requestReport, found := findMatrixEntry(supEntries, ToolSourceSupervisor, agents.ToolRequestReport)
	require.True(t, found)
	require.ElementsMatch(t, []string{agents.RoleSupervisor}, requestReport.Roles)

	assistantEntries, err := BuildToolMatrix(h.st, eng, *pol, agents.RoleAssistant, now, nil)
	require.NoError(t, err)
	assistantNames := map[string]int{}
	for _, entry := range assistantEntries {
		assistantNames[entry.Name]++
		require.Equal(t, "assistant", entry.Source)
	}
	require.Equal(t, 1, assistantNames["list_tools"])
	require.Equal(t, 0, assistantNames[ToolListAvailableTools])
	require.Equal(t, 0, assistantNames["request_report"])

	plannerEntries, err := BuildToolMatrix(h.st, eng, *pol, agents.RolePlanner, now, nil)
	require.NoError(t, err)
	plannerNames := map[string]bool{}
	for _, entry := range plannerEntries {
		plannerNames[entry.Name] = true
		require.Equal(t, "internal", entry.Source)
	}
	require.True(t, plannerNames[agents.ToolKnowledgeAttackSearch])
	require.True(t, plannerNames[agents.ToolKnowledgeAttackGet])
	require.False(t, plannerNames[ToolListAvailableTools])
	require.False(t, plannerNames["list_tools"])
	require.False(t, plannerNames[agents.ToolRequestReport])

	// Formatting helper is safe for supervisor/worker summaries (planner H9 wiring).
	summary := FormatToolMatrixSummary(plannerEntries)
	require.Contains(t, summary, agents.ToolKnowledgeAttackSearch)
	require.NotContains(t, summary, "list_tools")
}

func TestListAvailableToolsOutputBoundedAndNoRawSchemaLeak(t *testing.T) {
	h := newListCatalogHarness(t)
	for _, role := range []string{agents.RoleExploit, agents.RoleAnalyst, agents.RoleVerifier} {
		output, ok := callListAvailableTools(t, h, role, `{"engagement_id":"eng-1"}`)
		require.True(t, ok, role+": "+output)
		require.LessOrEqual(t, len(output), maxInternalToolOutputBytes, "%s catalog output must stay bounded", role)
		require.NotContains(t, output, "catalog-secret-SENTINEL")
		payload := decodeListAvailableTools(t, output)
		for _, entry := range payload.Tools {
			if len(entry.InputSchema) > 0 {
				require.True(t, json.Valid(entry.InputSchema), "%s schema valid", entry.Name)
			}
			require.False(t, entry.OperatorOnly, "%s operator-only", entry.Name)
		}
	}
}
