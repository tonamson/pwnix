package engine

import (
	"encoding/json"
	"errors"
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

func h9MatrixEntries(t *testing.T) ([]ToolMatrixEntry, *harness, domain.EngagementPolicy, domain.Engagement) {
	t.Helper()
	h := newHarness(t)
	now := *h.now
	h.seedEngagement()
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Notes = "TOOL_MATRIX_NOTES_SENTINEL_TOKEN=guidance-notes-secret"
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	eng, err = h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol := matrixTestPolicy(now, matrixTestAllPacks()...)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, pol))
	entries, err := BuildToolMatrix(h.st, eng, pol, "", now, nil)
	require.NoError(t, err)
	return entries, h, pol, *eng
}

func h9NamesFromEntries(entries []ToolMatrixEntry) []string {
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	sort.Strings(names)
	return names
}

func h9AssertNoDuplicateNames(t *testing.T, label string, names []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, name := range names {
		require.NotEmpty(t, name, label)
		require.False(t, seen[name], "%s duplicate name %q", label, name)
		seen[name] = true
	}
}

func h9OperatorOnlyNames() map[string]bool {
	out := map[string]bool{}
	for _, surface := range OperatorOnlyMatrix() {
		out[surface.Action] = true
		for _, alias := range surface.Aliases {
			out[alias] = true
		}
	}
	return out
}

func h9NameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':'
}

func h9ContainsBareToolName(text, name string) bool {
	if name == "" {
		return false
	}
	for start := 0; start < len(text); {
		idx := strings.Index(text[start:], name)
		if idx < 0 {
			return false
		}
		idx += start
		beforeOK := idx == 0 || !h9NameChar(text[idx-1])
		after := idx + len(name)
		afterOK := after >= len(text) || !h9NameChar(text[after])
		if beforeOK && afterOK {
			return true
		}
		start = idx + 1
	}
	return false
}

func TestToolCoverageMatrixMetaErrApprovalClassConservative(t *testing.T) {
	spec := InternalToolSpec{
		Name:              "matrix_meta_err_tool",
		Description:       "policy metadata requires invocation arguments",
		Roles:             []string{agents.RoleRecon},
		Schema:            json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
		GateMode:          GateModeGated,
		PlannerSelectable: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{}, errors.New("args required")
		},
	}
	entry := buildInternalMatrixEntry(spec, ToolSourceInternal, nil, domain.EngagementPolicy{}, time.Now())
	require.Equal(t, "high", entry.Risk)
	require.Equal(t, "exploit", entry.ApprovalClass, "meta error must use conservative high-risk approval class")
	require.True(t, entry.RequiresApproval)
	require.False(t, entry.PlannerSelectable)
	require.False(t, entry.Available)
	require.NotEmpty(t, entry.UnavailableReason)
}

func TestToolCoverageRegistriesMirrorToolMatrixAndGuidance(t *testing.T) {
	entries, h, pol, eng := h9MatrixEntries(t)
	require.NotEmpty(t, entries)
	operatorNames := h9OperatorOnlyNames()
	require.NotContains(t, entriesJSON(t, entries), "TOOL_MATRIX_NOTES_SENTINEL", "engagement notes/secrets must never enter matrix metadata")

	// Matrix rows never disclose operator-only actions and always carry the
	// metadata required for filters, guidance and tests.
	validRisks := map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	seenSourceName := map[string]bool{}
	for _, entry := range entries {
		label := entry.Source + "/" + entry.Name
		require.NotEmpty(t, entry.Name, label)
		require.NotEmpty(t, entry.Description, label)
		require.NotEmpty(t, entry.Source, label)
		require.NotEmpty(t, entry.Roles, label)
		require.True(t, validRisks[entry.Risk], "%s risk=%q", label, entry.Risk)
		require.NotEmpty(t, entry.ApprovalClass, label)
		if entry.ApprovalClass != "operator_confirmation" {
			require.True(t, policy.ValidApprovalClass(entry.ApprovalClass), "%s approval_class=%q", label, entry.ApprovalClass)
		}
		require.NotEmpty(t, entry.InputSchema, label)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(entry.InputSchema, &schema), label)
		require.Equal(t, "object", schema["type"], label)
		require.Equal(t, false, schema["additionalProperties"], label)
		require.False(t, seenSourceName[entry.Source+"\x00"+entry.Name], "duplicate matrix source+name %s", label)
		seenSourceName[entry.Source+"\x00"+entry.Name] = true
		require.False(t, operatorNames[entry.Name], "operator-only action %q in ToolMatrix", entry.Name)
		require.False(t, IsOperatorOnlyAction(entry.Name), label)
		if entry.Risk == "high" || entry.Risk == "critical" ||
			policy.IsDangerousApprovalClass(entry.ApprovalClass) ||
			entry.ApprovalClass == "operator_confirmation" ||
			entry.ApprovalClass == policy.ApprovalClassCryptoTransfer {
			require.True(t, entry.RequiresApproval, "%s high/dangerous/proposal/transfer tool must require approval", label)
		}
		if entry.PlannerSelectable {
			require.False(t, entry.OperatorOnly, label)
			require.Contains(t, []string{"low", "medium"}, entry.Risk, label)
			require.False(t, policy.IsDangerousApprovalClass(entry.ApprovalClass), label)
			require.NotEqual(t, "operator_confirmation", entry.ApprovalClass, label)
		}
		if entry.OperatorOnly {
			require.False(t, entry.PlannerSelectable, label)
		}
		if !entry.Available {
			require.NotEmpty(t, entry.UnavailableReason, label)
		}
	}

	// Every manifest is covered exactly once by manifest/gated_bash.
	manifests, err := toolcatalog.Load()
	require.NoError(t, err)
	for _, manifest := range manifests {
		source := ToolSourceManifest
		if manifest.Name == toolcatalog.GatedBashToolName {
			source = ToolSourceGatedBash
		}
		entry, ok := findMatrixEntry(entries, source, manifest.Name)
		require.True(t, ok, "manifest %s missing from matrix source %s", manifest.Name, source)
		require.ElementsMatch(t, manifest.AllowedRoles, entry.Roles, manifest.Name)
		require.JSONEq(t, string(manifest.InputSchema), string(entry.InputSchema), manifest.Name)
		other := ToolSourceGatedBash
		if source == ToolSourceGatedBash {
			other = ToolSourceManifest
		}
		_, dup := findMatrixEntry(entries, other, manifest.Name)
		require.False(t, dup, "manifest %s duplicated across matrix sources", manifest.Name)
	}

	// Every registered internal tool is represented exactly once across the
	// internal/V4/U3/U4/U5/U8/V5 adapters, has metadata, strict schema and a
	// valid H6 gate declaration.
	internalSources := map[string]bool{
		string(ToolSourceInternal): true, string(ToolSourceV4): true,
		string(ToolSourceU3): true, string(ToolSourceU4): true,
		string(ToolSourceU5): true, string(ToolSourceU8): true,
		string(ToolSourceV5): true,
	}
	internalSpecNames := map[string]bool{}
	for _, spec := range ListInternalTools("") {
		require.False(t, internalSpecNames[spec.Name], "duplicate internal registry spec %s", spec.Name)
		internalSpecNames[spec.Name] = true
		require.False(t, operatorNames[spec.Name], "operator-only action %q registered as internal tool", spec.Name)
		require.NoError(t, ValidateInternalToolGateMetadata(spec), "H6 gate metadata invalid for %s", spec.Name)
		require.NotEmpty(t, spec.Roles, spec.Name)
		require.NotEmpty(t, spec.Schema, spec.Name)
		var matches []ToolMatrixEntry
		for _, entry := range entries {
			if entry.Name == spec.Name && internalSources[entry.Source] {
				matches = append(matches, entry)
			}
		}
		require.Len(t, matches, 1, "internal tool %s must have exactly one matrix source entry", spec.Name)
		require.ElementsMatch(t, spec.Roles, matches[0].Roles, spec.Name)
		require.JSONEq(t, string(spec.Schema), string(matches[0].InputSchema), spec.Name)
		if spec.OperatorOnly {
			require.True(t, matches[0].OperatorOnly, spec.Name)
		} else {
			require.False(t, matches[0].OperatorOnly, spec.Name)
		}
	}

	// Explicit H2/H3/H4/H5 surface coverage: U3 service tools, U4 safe reads,
	// U5 source_* + H3 research tools, U8 chain reads, V4 REA/platform and V5
	// crypto tools are all present in the matrix and the internal registry.
	expectedInternal := []string{
		// U3
		ToolServiceProfilesList, ToolSessionCreate, ToolSessionAction, ToolSessionGet,
		ToolSessionActionsList, ToolCloudResourcesList, ToolCleanupAttestationGet,
		// U4
		ToolReportStatus, ToolPOCPackageStatus,
		// U8
		ToolChainList, ToolChainGet,
		// V4
		reaToolAnalyzeArtifact, reaToolQueryEvidence, reaToolCapabilityStatus,
		reaToolCoverageImport, reaToolEvidenceImport,
		PlatformToolEvidenceCapture, PlatformToolImpactProof, PlatformToolLabPlan,
		// U5 H3 additional research tools
		researchtools.ToolResearchSourceBuild, researchtools.ToolResearchStaticScan,
		researchtools.ToolResearchPatchSearch, researchtools.ToolResearchVariantAnalyze,
		researchtools.ToolResearchFuzzRun, researchtools.ToolResearchCrashTriage,
		researchtools.ToolResearchExperimentRun, researchtools.ToolResearchOASTSession,
		researchtools.ToolResearchOASTInteractions, researchtools.ToolResearchVerifySubmit,
		researchtools.ToolResearchCandidateReport,
		// U5 source_* tools
		researchtools.ToolSourceSearch, researchtools.ToolSourceRead,
		researchtools.ToolSourceSymbol, researchtools.ToolSourceCallgraph,
		researchtools.ToolSourceRoutes, researchtools.ToolSourceSBOM,
		researchtools.ToolSourceSecretScan, researchtools.ToolSourceDiff,
		researchtools.ToolSourcePatchVariant,
	}
	for _, name := range expectedInternal {
		require.True(t, internalSpecNames[name], "expected internal tool %s missing from registry", name)
		require.Len(t, h5MatrixEntriesByName(entries, name), 1, "expected tool %s missing/duplicated in matrix", name)
	}

	// V5 crypto tools are registered by cryptotools when the runtime wires
	// them (import-cycle safe here); their matrix declarations must always
	// match the six-tool V5 contract, and registered specs (when present) were
	// already compared to their matrix entries above.
	for _, decl := range v5CryptoMatrixDeclarations() {
		entry, ok := findMatrixEntry(entries, ToolSourceV5, decl.name)
		require.True(t, ok, "V5 tool %s missing from v5 matrix source", decl.name)
		require.Len(t, h5MatrixEntriesByName(entries, decl.name), 1, "V5 tool %s duplicated across matrix sources", decl.name)
		require.ElementsMatch(t, decl.roles, entry.Roles, decl.name)
		require.Equal(t, decl.risk, entry.Risk, decl.name)
		require.Equal(t, decl.approvalClass, entry.ApprovalClass, decl.name)
		require.Equal(t, decl.requiresApproval ||
			decl.risk == "high" || decl.risk == "critical" ||
			policy.IsDangerousApprovalClass(decl.approvalClass), entry.RequiresApproval, decl.name)
		require.False(t, entry.OperatorOnly, decl.name)
		require.JSONEq(t, decl.schema, string(entry.InputSchema), decl.name)
	}

	// U5 researchtools.AllSpecs() entries are covered by U5 matrix entries with
	// matching roles/schemas and role-filtered agent specs.
	for _, spec := range researchtools.AllSpecs() {
		entry, ok := findMatrixEntry(entries, ToolSourceU5, spec.Name)
		require.True(t, ok, "U5 tool %s missing from matrix U5 source", spec.Name)
		require.ElementsMatch(t, spec.AllowedRoles, entry.Roles, spec.Name)
		require.JSONEq(t, string(spec.InputSchema), string(entry.InputSchema), spec.Name)
		for _, role := range spec.AllowedRoles {
			specs := toolSpecsForRole(role)
			var names []string
			for _, s := range specs {
				names = append(names, s.Name)
			}
			require.Contains(t, names, spec.Name, "U5 tool %s missing from role %s specs", spec.Name, role)
		}
	}

	// Supervisor and assistant tool registries mirror their matrix sources
	// exactly (names, roles, schemas, strictness) with no duplicates.
	supervisorSpecs := agents.SupervisorToolSpecs()
	supervisorNames := make([]string, 0, len(supervisorSpecs))
	for _, spec := range supervisorSpecs {
		supervisorNames = append(supervisorNames, spec.Name)
		entry, ok := findMatrixEntry(entries, ToolSourceSupervisor, spec.Name)
		require.True(t, ok, "supervisor tool %s missing from matrix", spec.Name)
		require.ElementsMatch(t, []string{agents.RoleSupervisor}, entry.Roles, spec.Name)
		require.JSONEq(t, string(spec.InputSchema), string(entry.InputSchema), spec.Name)
		require.False(t, entry.OperatorOnly, spec.Name)
		require.False(t, entry.PlannerSelectable, spec.Name)
	}
	h9AssertNoDuplicateNames(t, "supervisor", supervisorNames)
	assistantSpecs := agents.AssistantToolSpecs()
	assistantNames := make([]string, 0, len(assistantSpecs))
	for _, spec := range assistantSpecs {
		assistantNames = append(assistantNames, spec.Name)
		entry, ok := findMatrixEntry(entries, ToolSourceAssistant, spec.Name)
		require.True(t, ok, "assistant tool %s missing from matrix", spec.Name)
		require.ElementsMatch(t, []string{agents.RoleAssistant}, entry.Roles, spec.Name)
		require.JSONEq(t, string(spec.InputSchema), string(entry.InputSchema), spec.Name)
		require.False(t, entry.OperatorOnly, spec.Name)
		require.False(t, entry.PlannerSelectable, spec.Name)
	}
	h9AssertNoDuplicateNames(t, "assistant", assistantNames)

	// Operator-only actions/aliases are absent from every agent-callable spec
	// and every matrix role surface (H5 exclusions preserved).
	agentCallable := map[string]bool{}
	for _, spec := range ListInternalTools("") {
		agentCallable[spec.Name] = true
	}
	for _, spec := range supervisorSpecs {
		agentCallable[spec.Name] = true
	}
	for _, spec := range assistantSpecs {
		agentCallable[spec.Name] = true
	}
	for _, spec := range researchtools.AllSpecs() {
		agentCallable[spec.Name] = true
	}
	for _, manifest := range manifests {
		agentCallable[manifest.Name] = true
	}
	for name := range operatorNames {
		require.False(t, agentCallable[name], "operator-only action %q exposed to agent specs", name)
	}

	// Worker role surfaces: toolSpecsForRole(role) and role-filtered matrix
	// contain the same agent-callable tool names, with guidance covering every
	// role-visible entry and omitting operator-only names/secrets.
	workerRoles := append(agents.WorkerRoles(), agents.RoleReporter, agents.RoleCurator)
	now := *h.now
	for _, role := range workerRoles {
		roleEntries, err := BuildToolMatrix(h.st, &eng, pol, role, now, nil)
		require.NoError(t, err)
		matrixNames := h9NamesFromEntries(roleEntries)
		h9AssertNoDuplicateNames(t, "matrix role "+role, matrixNames)
		specNames := make([]string, 0)
		for _, spec := range toolSpecsForRole(role) {
			specNames = append(specNames, spec.Name)
			require.NotEmpty(t, spec.Description, role+"/"+spec.Name)
			require.True(t, json.Valid(spec.InputSchema), role+"/"+spec.Name)
			var schema map[string]any
			require.NoError(t, json.Unmarshal(spec.InputSchema, &schema), role+"/"+spec.Name)
			require.Equal(t, "object", schema["type"], role+"/"+spec.Name)
			require.Equal(t, false, schema["additionalProperties"], role+"/"+spec.Name)
		}
		h9AssertNoDuplicateNames(t, "spec role "+role, specNames)
		expectedMatrixNames := make([]string, 0, len(matrixNames))
		for _, entry := range roleEntries {
			// V5 crypto declarations are present in the matrix even when the
			// cryptotools package has not wired its specs into the registry in
			// this engine-only test process (it imports engine in production);
			// when registered, internalSpecNames includes them and they must
			// match toolSpecsForRole exactly.
			if entry.Source == string(ToolSourceV5) && !internalSpecNames[entry.Name] {
				continue
			}
			expectedMatrixNames = append(expectedMatrixNames, entry.Name)
		}
		require.ElementsMatch(t, specNames, expectedMatrixNames, "role %s registry/matrix drift", role)
		for _, entry := range roleEntries {
			require.Contains(t, entry.Roles, role, "role %s entry %s roles", role, entry.Name)
			require.False(t, operatorNames[entry.Name], "role %s matrix exposes operator-only %s", role, entry.Name)
		}
		guidance := FormatRoleToolGuidance(roleEntries, role)
		require.NotEmpty(t, guidance)
		require.LessOrEqual(t, len(guidance), agents.MaxRoleToolGuidanceBytes, role)
		require.Equal(t, guidance, FormatRoleToolGuidance(roleEntries, role), role)
		require.Equal(t, guidance, h.eng.roleToolGuidanceFor(h.ctx, testEngagementID, role), "engine guidance integration for %s", role)
		lower := strings.ToLower(guidance)
		for _, want := range []string{"strict json schema", "approval pause", "needs_approval", "untrusted", "operator-only", "unavailable", "skip"} {
			require.Contains(t, lower, want, "role %s guidance missing %q", role, want)
		}
		for _, name := range matrixNames {
			require.Contains(t, guidance, name, "role %s guidance missing matrix tool %s", role, name)
			require.False(t, operatorNames[name], role+"/"+name)
		}
		for name := range operatorNames {
			require.False(t, h9ContainsBareToolName(guidance, name), "role %s guidance exposes operator-only %s", role, name)
		}
		require.NotContains(t, guidance, "TOOL_MATRIX_NOTES_SENTINEL")
	}

	// Supervisor/assistant guidance list all their tools and remain bounded.
	for _, role := range []string{agents.RoleSupervisor, agents.RoleAssistant} {
		roleEntries, err := BuildToolMatrix(h.st, &eng, pol, role, now, nil)
		require.NoError(t, err)
		guidance := FormatRoleToolGuidance(roleEntries, role)
		require.LessOrEqual(t, len(guidance), agents.MaxRoleToolGuidanceBytes, role)
		for _, entry := range roleEntries {
			require.Contains(t, guidance, entry.Name, "role %s guidance missing %s", role, entry.Name)
			require.False(t, operatorNames[entry.Name], role+"/"+entry.Name)
		}
		for name := range operatorNames {
			require.False(t, h9ContainsBareToolName(guidance, name), "role %s guidance exposes operator-only %s", role, name)
		}
		require.NotContains(t, guidance, "TOOL_MATRIX_NOTES_SENTINEL")
	}

	// Planner receives only a bounded matrix summary (no operator-only /
	// unavailable-non-selectable names) and static planner rules; planner
	// handoff never receives tool dispatch specs (verified in agents tests).
	summary := h.eng.plannerToolMatrixSummaryFor(h.ctx, testEngagementID)
	require.NotEmpty(t, summary)
	require.LessOrEqual(t, len(summary), maxToolMatrixSummaryBytes)
	require.Equal(t, FormatToolMatrixSummary(entries), summary, "planner summary must come from the H1 ToolMatrix")
	require.Equal(t, summary, h.eng.plannerToolMatrixSummaryFor(h.ctx, testEngagementID))
	for name := range operatorNames {
		require.False(t, h9ContainsBareToolName(summary, name), "planner summary exposes operator-only %s", name)
	}
	require.NotContains(t, summary, "TOOL_MATRIX_NOTES_SENTINEL")
	if !strings.Contains(summary, "...[truncated]") {
		for _, entry := range entries {
			if entry.PlannerSelectable && !entry.OperatorOnly {
				require.Contains(t, summary, entry.Name, "planner summary missing planner-selectable tool %s", entry.Name)
			}
		}
	}
	plannerGuidance := agents.BuildPlannerToolGuidance(summary)
	require.LessOrEqual(t, len(plannerGuidance), agents.MaxPlannerToolGuidanceBytes)
	for _, want := range []string{"strict json schema", "approval pause", "needs_approval", "untrusted", "operator-only", "unavailable", "skip", "never dispatch"} {
		require.Contains(t, strings.ToLower(plannerGuidance), want)
	}
	require.Equal(t, plannerGuidance, agents.BuildPlannerToolGuidance(summary))
}
