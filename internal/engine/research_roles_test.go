package engine

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/store"
)

type fakeResearchToolsExecutor struct {
	mu    sync.Mutex
	calls []researchtools.Request
	out   string
}

func (f *fakeResearchToolsExecutor) IsInternalTool(name string) bool {
	return researchtools.IsTool(name)
}

func (f *fakeResearchToolsExecutor) Execute(ctx context.Context, req researchtools.Request) (researchtools.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	out := f.out
	f.mu.Unlock()
	if out == "" {
		out = `{"trust":"untrusted","data":{"ok":true}}`
	}
	return researchtools.Result{Output: out}, nil
}

func (f *fakeResearchToolsExecutor) snapshot() []researchtools.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]researchtools.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

func researchSpecNames(role string) map[string]bool {
	out := map[string]bool{}
	for _, spec := range toolSpecsForRole(role) {
		out[spec.Name] = true
	}
	return out
}

func seedResearchEnginePolicy(t *testing.T, h *harness) {
	t.Helper()
	h.seedEngagement()
	now := *h.now
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"research", policy.PackCVEResearch, policy.PackCVEKnowledgeBase, "web-mvp"},
		UpdatedAt:         now,
	}))
}

func TestResearchRoleToolAllowlistsRegistryRoutingAndCrossRoleDeny(t *testing.T) {
	// Shared registry contains each source_* tool exactly once with expected roles.
	for _, spec := range researchtools.AllSpecs() {
		registered, ok := LookupInternalTool(spec.Name)
		require.True(t, ok, spec.Name)
		require.ElementsMatch(t, []string{researchtools.RoleCodeAnalyst, researchtools.RoleVulnResearcher, researchtools.RoleExploitDev}, registered.Roles)
		require.ElementsMatch(t, registered.Roles, registered.AllowedRoles)
		count := 0
		for _, listed := range ListInternalTools("") {
			if listed.Name == spec.Name {
				count++
			}
		}
		require.Equal(t, 1, count, "source tool %s must not be registered twice", spec.Name)
	}
	require.False(t, internalToolAllowsRole([]string{researchtools.RoleSupervisor}, researchtools.ToolSourceSearch))

	sourceNames := []string{
		researchtools.ToolSourceSearch, researchtools.ToolSourceRead, researchtools.ToolSourceSymbol,
		researchtools.ToolSourceCallgraph, researchtools.ToolSourceRoutes, researchtools.ToolSourceSBOM,
		researchtools.ToolSourceSecretScan, researchtools.ToolSourceDiff, researchtools.ToolSourcePatchVariant,
	}
	kbNames := []string{"kb_search", "kb_get", "kb_poc_get", "kb_tech_lookup", "kb_recent", "kb_related"}
	intelNames := []string{"tech_to_cve", "cve_search", "cve_fresh", "cve_enrich", "advisory_search", "web_search", "web_fetch"}

	// Every role sees a unique tool list; exact allowlists match the role matrix.
	for _, role := range []string{
		agents.RoleCodeAnalyst, agents.RoleVulnResearcher, agents.RoleExploitDev, agents.RolePOCVerifier,
		agents.RoleReporter, agents.RoleSupervisor, agents.RolePlanner, agents.RoleCurator,
	} {
		seen := map[string]bool{}
		for _, spec := range toolSpecsForRole(role) {
			require.False(t, seen[spec.Name], "duplicate tool %s for role %s", spec.Name, role)
			seen[spec.Name] = true
		}
	}
	code := researchSpecNames(agents.RoleCodeAnalyst)
	for _, name := range append(append([]string{}, sourceNames...), kbNames...) {
		require.True(t, code[name], "code_analyst missing %s", name)
	}
	require.True(t, code[ToolListAvailableTools])
	for _, forbidden := range []string{"poc_runner", "http_fetch", "web_search", "nmap_scan", "lab_service_start", "session_exec", "gated_bash"} {
		require.False(t, code[forbidden], "code_analyst must not see %s", forbidden)
	}

	vuln := researchSpecNames(agents.RoleVulnResearcher)
	for _, name := range append(append([]string{}, sourceNames...), intelNames...) {
		require.True(t, vuln[name], "vuln_researcher missing %s", name)
	}
	require.True(t, vuln[ToolListAvailableTools])
	for _, forbidden := range []string{"poc_runner", "http_fetch", "nmap_scan", "lab_service_start", "session_exec", "gated_bash"} {
		require.False(t, vuln[forbidden], "vuln_researcher must not see %s", forbidden)
	}

	exploitDev := researchSpecNames(agents.RoleExploitDev)
	for _, name := range append(sourceNames, "poc_runner") {
		require.True(t, exploitDev[name], "exploit_dev missing %s", name)
	}
	require.True(t, exploitDev[ToolListAvailableTools])
	for _, forbidden := range []string{"http_fetch", "web_search", "kb_search", "nmap_scan", "lab_service_start", "session_exec"} {
		require.False(t, exploitDev[forbidden], "exploit_dev must not see %s", forbidden)
	}

	verifier := researchSpecNames(agents.RolePOCVerifier)
	require.True(t, verifier["poc_runner"])
	require.True(t, verifier[ToolListAvailableTools])
	for _, forbidden := range append(append([]string{}, sourceNames...), append(kbNames, "http_fetch", "web_search", "nmap_scan", "lab_service_start", "session_exec")...) {
		require.False(t, verifier[forbidden], "poc_verifier must not see %s", forbidden)
	}

	reporter := researchSpecNames(agents.RoleReporter)
	require.True(t, reporter[ToolListAvailableTools])
	for _, forbidden := range append(append([]string{}, sourceNames...), "poc_runner", "http_fetch", "web_search", "nmap_scan", "lab_service_start", "session_exec") {
		require.False(t, reporter[forbidden], "reporter must not see %s", forbidden)
	}
	for _, role := range []string{agents.RoleSupervisor, agents.RolePlanner, agents.RoleCurator} {
		names := researchSpecNames(role)
		for _, forbidden := range append(append([]string{}, sourceNames...), "poc_runner", "http_fetch", "web_search", "nmap_scan", "lab_service_start", "session_exec") {
			require.False(t, names[forbidden], "%s must not see %s", role, forbidden)
		}
	}

	// Execute path dispatch with ResearchTools wired receives RunID/NodeID/Role.
	h := newHarness(t)
	seedResearchEnginePolicy(t, h)
	fake := &fakeResearchToolsExecutor{}
	h.eng.ResearchTools = fake
	run, node := newInternalRunNode(h, agents.RoleCodeAnalyst)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(researchtools.ToolSourceRoutes, `{"asset_id":"asset-1"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	calls := fake.snapshot()
	require.Len(t, calls, 1)
	require.Equal(t, researchtools.ToolSourceRoutes, calls[0].ToolName)
	require.Equal(t, testEngagementID, calls[0].EngagementID)
	require.Equal(t, run.ID, calls[0].RunID)
	require.Equal(t, node.ID, calls[0].NodeID)
	require.Equal(t, agents.RoleCodeAnalyst, calls[0].Role)
	require.Empty(t, h.tools.snapshot(), "research internal tool must never touch the sandbox runner")

	// Cross-role calls denied before executor/sandbox: code_analyst cannot call
	// poc_runner, poc_verifier cannot call source tools, supervisor cannot call
	// source tools, and exploit_dev poc_runner is lab-replica only.
	crossCases := []struct {
		role string
		tool string
		args string
	}{
		{agents.RoleCodeAnalyst, "poc_runner", `{"script_artifact_id":"art-1","interpreter":"python3"}`},
		{agents.RolePOCVerifier, researchtools.ToolSourceRoutes, `{"asset_id":"asset-1"}`},
		{agents.RoleSupervisor, researchtools.ToolSourceRoutes, `{"asset_id":"asset-1"}`},
		{agents.RoleReporter, researchtools.ToolSourceRoutes, `{"asset_id":"asset-1"}`},
		{agents.RolePlanner, "poc_runner", `{"script_artifact_id":"art-1","interpreter":"python3"}`},
		{agents.RoleCurator, researchtools.ToolSourceSearch, `{"asset_id":"asset-1","query":"x"}`},
	}
	beforeCalls := len(fake.snapshot())
	for _, tc := range crossCases {
		runX, nodeX := newInternalRunNode(h, tc.role)
		out, err := h.eng.executeToolCall(h.ctx, runX, nodeX, internalToolCall(tc.tool, tc.args), "nonce", "")
		require.NoError(t, err, "%s %s", tc.role, tc.tool)
		require.Equal(t, agents.ToolStatusDenied, out.Status, "%s %s", tc.role, tc.tool)
		require.Contains(t, out.Error, "not allowed for role")
	}
	require.Len(t, fake.snapshot(), beforeCalls, "denied cross-role calls must not invoke research executor")
	require.Empty(t, h.tools.snapshot(), "denied cross-role calls must never invoke sandbox/runtime tools")

	// exploit_dev poc_runner denied on production engagement without touching tools.
	runExp, nodeExp := newInternalRunNode(h, agents.RoleExploitDev)
	out, err := h.eng.executeToolCall(h.ctx, runExp, nodeExp, internalToolCall("poc_runner", `{"script_artifact_id":"art-1","interpreter":"python3"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, out.Status)
	require.Contains(t, out.Error, "lab replica")
	require.Empty(t, h.tools.snapshot())
	require.Len(t, fake.snapshot(), beforeCalls)

	// Nil ResearchTools fails closed without sandbox.
	hNil := newHarness(t)
	seedResearchEnginePolicy(t, hNil)
	runNil, nodeNil := newInternalRunNode(hNil, agents.RoleCodeAnalyst)
	outNil, err := hNil.eng.executeToolCall(hNil.ctx, runNil, nodeNil, internalToolCall(researchtools.ToolSourceRoutes, `{"asset_id":"asset-1"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outNil.Status)
	require.Contains(t, outNil.Error, "research tool executor is not configured")
	require.Empty(t, hNil.tools.snapshot())

	// Config.ResearchTools is preserved by engine.New.
	eng := New(Config{Store: h.st, ResearchTools: fake})
	require.Equal(t, fake, eng.ResearchTools)

	// Router resolves each new role from model_routing_json with default fallback.
	sealer := newTestSealer(t)
	now := *h.now
	mkProfile := func(id, status, model string, createdAt int) domain.ProviderProfile {
		return domain.ProviderProfile{
			ID: id, Name: "Profile " + id, Protocol: domain.ProtocolOpenAIChat,
			BaseURL: "http://provider.local/v1", AuthStyle: domain.AuthBearer,
			APIKeyEncrypted: sealBytes(t, sealer, "sk-test-key"),
			DefaultModel:    model, Status: status, CreatedAt: now.Add(time.Duration(createdAt) * time.Minute),
			UpdatedAt: now.Add(time.Duration(createdAt) * time.Minute),
		}
	}
	rstore, err := store.Open(h.ctx, filepath.Join(t.TempDir(), "router.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = rstore.Close() })
	require.NoError(t, rstore.CreateProviderProfile(h.ctx, mkProfile("p1", "active", "model-default", 0)))
	require.NoError(t, rstore.CreateProviderProfile(h.ctx, mkProfile("p2", "active", "model-role", 1)))
	router := &StoreRouter{Store: rstore, Sealer: sealer}
	routing := `{
		"code_analyst":{"provider_profile_id":"p2","model":"model-code"},
		"vuln_researcher":{"provider_profile_id":"p2","model":"model-vuln"},
		"exploit_dev":{"provider_profile_id":"p2","model":"model-exploit"},
		"poc_verifier":{"provider_profile_id":"p2","model":"model-verify"},
		"default":{"provider_profile_id":"p1"}
	}`
	runRoute := domain.Run{ID: "run-research-routing", ModelRoutingJSON: routing}
	for role, wantModel := range map[string]string{
		agents.RoleCodeAnalyst: "model-code", agents.RoleVulnResearcher: "model-vuln",
		agents.RoleExploitDev: "model-exploit", agents.RolePOCVerifier: "model-verify",
	} {
		res, err := router.Route(h.ctx, runRoute, role)
		require.NoError(t, err, role)
		require.Equal(t, "p2", res.Profile.ID, role)
		require.Equal(t, wantModel, res.Model, role)
	}
	defaultRun := domain.Run{ID: "run-research-routing-default", ModelRoutingJSON: `{"default":{"provider_profile_id":"p1"}}`}
	for _, role := range []string{agents.RoleCodeAnalyst, agents.RoleVulnResearcher, agents.RoleExploitDev, agents.RolePOCVerifier} {
		res, err := router.Route(h.ctx, defaultRun, role)
		require.NoError(t, err, role)
		require.Equal(t, "p1", res.Profile.ID, role)
		require.Equal(t, "model-default", res.Model, role)
	}

	// Tool matrix metadata matches the registry/role allowlist.
	engRow, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := h.st.GetEngagementPolicy(h.ctx, testEngagementID)
	require.NoError(t, err)
	entries, err := BuildToolMatrix(h.st, engRow, *pol, agents.RoleCodeAnalyst, now, nil)
	require.NoError(t, err)
	foundSource := false
	for _, entry := range entries {
		if entry.Name == researchtools.ToolSourceRoutes {
			foundSource = true
			require.Equal(t, string(ToolSourceU5), entry.Source)
			require.Equal(t, "low", entry.Risk)
			require.True(t, entry.Available)
			require.ElementsMatch(t, []string{agents.RoleCodeAnalyst, agents.RoleVulnResearcher, agents.RoleExploitDev}, entry.Roles)
		}
		if entry.Name == "poc_runner" {
			t.Fatal("code_analyst matrix must not include poc_runner")
		}
	}
	require.True(t, foundSource)
}
