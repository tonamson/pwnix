package impactplanner

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/argvgate"
	"pwnix/internal/attackkb"
	"pwnix/internal/chaingraph"
	"pwnix/internal/datatools"
	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/kbtools"
	"pwnix/internal/oasttools"
	"pwnix/internal/operatorsurface"
	"pwnix/internal/policy"
	"pwnix/internal/researchtools"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

type registryTestEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	now   time.Time
	engID string
}

func newRegistryTestEnv(t *testing.T) *registryTestEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "impactplanner-registry.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	env := &registryTestEnv{t: t, ctx: ctx, st: st, now: now, engID: "eng-registry-1"}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: env.engID, Name: "Registry Test", Client: "owner", ContractRef: "C-reg",
		AuthorizedBy: "owner", Notes: "registry engagement",
		Status:    domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, env.allPacksPolicy()))
	return env
}

func (e *registryTestEnv) allPacksPolicy() domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID: e.engID,
		ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{
			"web-mvp", "web-phase2", "apt-internal", "mobile", "desktop",
			policy.PackV4Platform, "game_iap", "phase3", policy.PackCloud,
			policy.PackCVEResearch, policy.PackCVEKnowledgeBase,
			policy.PackCuratedData, policy.PackCrypto, "research", "chain_analysis",
		},
		AutoWebResearch: true,
		CloudEnabled:    true,
		Phase3Enabled:   true,
		LabProfiles:     []string{"lab-isolated", "lab-cloud", "lab-windows", "lab-game-iap"},
		UpdatedAt:       e.now,
	}
}

func (e *registryTestEnv) updatePolicy(mutate func(*domain.EngagementPolicy)) {
	e.t.Helper()
	pol := e.allPacksPolicy()
	mutate(&pol)
	require.NoError(e.t, e.st.UpsertEngagementPolicy(e.ctx, pol))
}

func (e *registryTestEnv) newRegistry(provider InternalToolProvider) *Registry {
	e.t.Helper()
	reg, err := NewRegistry(RegistryDeps{
		Store:         e.st,
		Now:           func() time.Time { return e.now },
		InternalTools: provider,
	})
	require.NoError(e.t, err)
	return reg
}

func v5TestDescriptors() []InternalToolDescriptor {
	return []InternalToolDescriptor{
		{
			Name: "crypto_key_scan", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoDiscovery), Risk: "medium",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoDiscovery, NetworkMode: "local",
			Roles:        []string{"exploit", "rea_analyst", "lab_replay", "verifier"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "crypto_wallet_inspect", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoDiscovery), Risk: "low",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoDiscovery, NetworkMode: "local",
			Roles:        []string{"exploit", "verifier"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "crypto_sweep_plan", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoTransfer), Risk: "high",
			ApprovalClass: policy.ApprovalClassCryptoTransfer, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoTransfer, NetworkMode: "local",
			Roles:        []string{"exploit"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "crypto_sweep_execute", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoTransfer), Risk: "critical",
			ApprovalClass: policy.ApprovalClassCryptoTransfer, RequiresApproval: true,
			ActionClass: policy.ApprovalClassCryptoTransfer, NetworkMode: "local",
			Roles:        []string{"exploit"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "crypto_sweep_verify", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoDiscovery), Risk: "low",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoDiscovery, NetworkMode: "local",
			Roles:        []string{"verifier"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "crypto_capability_probe", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoDiscovery), Risk: "low",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoDiscovery, NetworkMode: "local",
			Roles:        []string{"recon", "exploit"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
	}
}

func v4TestDescriptors() []InternalToolDescriptor {
	return []InternalToolDescriptor{
		{
			Name: "rea_analyze_artifact", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "medium",
			ApprovalClass: "rea_static", RequiresApproval: true,
			ActionClass: "rea_static", NetworkMode: "offline",
			Roles:        []string{"rea_analyst"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "rea_query_evidence", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "low",
			ApprovalClass: "recon", RequiresApproval: false,
			ActionClass: "recon", NetworkMode: "offline",
			Roles:        []string{"rea_analyst", "analyst"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "app_capability_status", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "low",
			ApprovalClass: "recon", RequiresApproval: false,
			ActionClass: "recon", NetworkMode: "offline",
			Roles:        []string{"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "coverage_import", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "medium",
			ApprovalClass: "rea_static", RequiresApproval: true,
			ActionClass: "rea_static", NetworkMode: "offline",
			Roles:        []string{"rea_analyst"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "evidence_import", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "medium",
			ApprovalClass: "rea_static", RequiresApproval: true,
			ActionClass: "rea_static", NetworkMode: "offline",
			Roles:        []string{"rea_analyst"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "platform_evidence_capture", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "high",
			ApprovalClass: "mobile_dynamic", RequiresApproval: true,
			ActionClass: "mobile_dynamic", NetworkMode: "offline",
			Roles:        []string{"exploit", "verifier"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "platform_impact_proof", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "high",
			ApprovalClass: "mobile_dynamic", RequiresApproval: true,
			ActionClass: "mobile_dynamic", NetworkMode: "offline",
			Roles:        []string{"verifier"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
		{
			Name: "platform_lab_plan", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "high",
			ApprovalClass: "mobile_dynamic", RequiresApproval: true,
			ActionClass: "mobile_dynamic", NetworkMode: "offline",
			Roles:        []string{"lab_replay"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		},
	}
}

func testProvider() StaticInternalToolProvider {
	return StaticInternalToolProvider{Descriptors: append(v5TestDescriptors(), v4TestDescriptors()...)}
}

func findActionEntry(entries []ActionEntry, id string) (ActionEntry, bool) {
	for _, entry := range entries {
		if entry.ID == id {
			return entry, true
		}
	}
	return ActionEntry{}, false
}

func actionEntryJSON(t *testing.T, entry ActionEntry) string {
	t.Helper()
	raw, err := json.Marshal(entry)
	require.NoError(t, err)
	return string(raw)
}

type testActionAdapter struct {
	source   string
	priority int
	entries  []ActionEntry
	err      error
}

func (a testActionAdapter) Source() string { return a.source }

func (a testActionAdapter) List(context.Context, string) ([]ActionEntry, error) {
	if a.err != nil {
		return nil, a.err
	}
	out := make([]ActionEntry, len(a.entries))
	for i, entry := range a.entries {
		out[i] = cloneActionEntry(entry)
	}
	return out, nil
}

func (a testActionAdapter) Priority() int { return a.priority }

func customActionEntry(id, source string) ActionEntry {
	return ActionEntry{
		ID: id, Source: source, ToolName: id, ActionClass: "recon",
		Risk: "low", ApprovalClass: "recon", RequiresApproval: false,
		Caps: []string{domain.CapMetricActions}, NetworkMode: "local",
		PlannerSelectable: true, OperatorOnly: false,
		ApprovalKind: string(domain.ApprovalKindToolInvocation),
	}
}

func TestActionRegistryListDeterministicAndNoDuplicateToolNames(t *testing.T) {
	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())

	first, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.NotEmpty(t, first)
	second, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Equal(t, first, second, "ListForEngagement must be deterministic")

	ids := map[string]bool{}
	toolNames := map[string]bool{}
	for i, entry := range first {
		require.NotEmpty(t, entry.ID)
		require.NotEmpty(t, entry.Source)
		require.NotEmpty(t, entry.ToolName)
		require.NotEmpty(t, entry.Risk)
		require.NotEmpty(t, entry.ActionClass)
		require.NotNil(t, entry.Preconditions)
		require.NotNil(t, entry.Effects)
		require.NotNil(t, entry.Caps)
		require.True(t, entry.PlannerSelectable, "%s must be planner-selectable", entry.ID)
		require.False(t, entry.OperatorOnly, "%s must not be operator-only", entry.ID)
		require.False(t, operatorsurface.IsOperatorOnlyAction(entry.ID))
		require.False(t, ids[entry.ID], "duplicate action ID %q", entry.ID)
		require.False(t, toolNames[entry.ToolName], "duplicate tool name %q", entry.ToolName)
		ids[entry.ID] = true
		toolNames[entry.ToolName] = true
		if i > 0 {
			require.LessOrEqual(t, first[i-1].ID, entry.ID, "entries must be sorted by ID")
		}
	}

	for _, want := range []string{
		"http_fetch", "source_search", "service:metasploit:module_search",
		"service:sliver:health", "chain_analysis", "rea_analyze_artifact",
		"crypto_key_scan", "crypto_sweep_verify",
	} {
		entry, ok := findActionEntry(first, want)
		require.True(t, ok, "missing expected planner action %s", want)
		require.True(t, entry.PlannerSelectable, want)
	}

	for _, forbidden := range []string{
		"crypto_sweep_execute", "crypto_sweep_plan", "gated_bash", "rubeus_action",
		"platform_evidence_capture", "chain_propose", "chain_analysis_run",
		"approve_crypto_proof", "execute_crypto_proof", "confirm_campaign_brief",
	} {
		_, ok := findActionEntry(first, forbidden)
		require.False(t, ok, "unexpected non-planner/operator action %s in list", forbidden)
	}

	// Returned entries are deep copies: mutating one must not mutate registry output.
	first[0].Preconditions = append(first[0].Preconditions, Precondition{Kind: "mutated"})
	first[0].Caps = append(first[0].Caps, "mutated")
	again, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Equal(t, second, again)
}

func TestActionRegistryUnknownOutOfScopeUnlistedDenied(t *testing.T) {
	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())

	_, err := reg.Get(env.ctx, env.engID, "no_such_action")
	require.ErrorIs(t, err, ErrActionNotFound)

	for _, unlisted := range []string{"chain_propose", "chain_analysis_run", "chain_verify", "chain_reject", "propose_campaign_plan"} {
		_, err := reg.Get(env.ctx, env.engID, unlisted)
		require.ErrorIs(t, err, ErrActionNotFound, unlisted)
	}

	_, err = reg.ListForEngagement(env.ctx, "eng-missing")
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg.Get(env.ctx, "eng-missing", "http_fetch")
	require.ErrorIs(t, err, ErrActionOutOfScope)

	// Inactive engagement is out of scope.
	require.NoError(t, env.st.UpdateEngagement(env.ctx, domain.Engagement{
		ID: env.engID, Name: "Registry Test", Client: "owner", ContractRef: "C-reg",
		AuthorizedBy: "owner", Notes: "registry engagement",
		Status:    domain.EngagementArchived,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = reg.ListForEngagement(env.ctx, env.engID)
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg.Get(env.ctx, env.engID, "http_fetch")
	require.ErrorIs(t, err, ErrActionOutOfScope)

	// Policy allowlist denies out-of-scope actions.
	env2 := newRegistryTestEnv(t)
	env2.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{policy.PackCrypto}
	})
	reg2 := env2.newRegistry(testProvider())
	listed, err := reg2.ListForEngagement(env2.ctx, env2.engID)
	require.NoError(t, err)
	_, hasHTTPFetch := findActionEntry(listed, "http_fetch")
	require.False(t, hasHTTPFetch, "http_fetch must be filtered by policy allowlist")
	_, err = reg2.Get(env2.ctx, env2.engID, "http_fetch")
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, hasCrypto := findActionEntry(listed, "crypto_key_scan")
	require.True(t, hasCrypto, "crypto pack is allowlisted")

	// Invalid scope rules fail closed as out of scope.
	env3 := newRegistryTestEnv(t)
	require.NoError(t, env3.st.AddScopeRule(env3.ctx, domain.ScopeRule{
		ID: "rule-bad", EngagementID: env3.engID, Type: domain.ScopeRuleType("bogus"),
		Value: "example.com", CreatedAt: env3.now,
	}))
	reg3 := env3.newRegistry(testProvider())
	_, err = reg3.ListForEngagement(env3.ctx, env3.engID)
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg3.Get(env3.ctx, env3.engID, "http_fetch")
	require.ErrorIs(t, err, ErrActionOutOfScope)
}

func TestActionRegistryOperatorOnlyExcludedAndPlannerDenied(t *testing.T) {
	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())
	eventsBefore, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{})
	require.NoError(t, err)
	approvalsBefore, err := env.st.ListApprovals(env.ctx, "", env.engID)
	require.NoError(t, err)

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	listedIDs := map[string]bool{}
	for _, entry := range listed {
		listedIDs[entry.ID] = true
		require.False(t, entry.OperatorOnly, entry.ID)
		require.True(t, entry.PlannerSelectable, entry.ID)
	}

	surfaces := operatorsurface.OperatorOnlyMatrix()
	require.NotEmpty(t, surfaces)
	for _, surface := range surfaces {
		names := append([]string{surface.Action}, surface.Aliases...)
		for _, name := range names {
			require.False(t, listedIDs[name], "operator-only action/alias %q must not be listed", name)
			require.True(t, operatorsurface.IsOperatorOnlyAction(name), name)
			entry, err := reg.Get(env.ctx, env.engID, name)
			require.ErrorIs(t, err, ErrActionOperatorOnly, name)
			require.Empty(t, entry)
		}
	}

	// Explicit V3/V5 operator confirmations/approvals/destinations/mainnet/waiver.
	for _, name := range []string{
		"approve_crypto_proof", "request_crypto_proof_approvals", "preview_crypto_proof",
		"sign_crypto_proof_preview", "execute_crypto_proof", "verify_crypto_proof",
		"waive_crypto_proof", "register_crypto_destination", "delete_crypto_destination",
		"get_crypto_config", "update_crypto_config", "enable_mainnet",
		"update_crypto_settings", "enable_mainnet_global",
		"confirm_campaign_brief", "confirm_campaign_plan", "confirm_campaign_scope_proposal",
		"create_approval", "approve_approval", "confirm_assistant_action",
		"verify_finding_chain", "read_raw_evidence", "export_report",
		"approve_action", "confirm_approval", "confirm_brief", "confirm_plan",
		"confirm_scope_proposal", "enable_mainnet_global",
	} {
		require.True(t, operatorsurface.IsOperatorOnlyAction(name), name)
		_, err := reg.Get(env.ctx, env.engID, name)
		require.ErrorIs(t, err, ErrActionOperatorOnly, name)
	}

	eventsAfter, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{})
	require.NoError(t, err)
	approvalsAfter, err := env.st.ListApprovals(env.ctx, "", env.engID)
	require.NoError(t, err)
	require.Len(t, eventsAfter, len(eventsBefore), "denied proposals must not create events")
	require.Len(t, approvalsAfter, len(approvalsBefore), "denied proposals must not create approvals")
}

func findEntriesByID(entries []ActionEntry, id string) []ActionEntry {
	var out []ActionEntry
	for _, entry := range entries {
		if entry.ID == id {
			out = append(out, entry)
		}
	}
	return out
}

func TestActionRegistryPolicyAndScopeFilter(t *testing.T) {
	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	_, ok := findActionEntry(listed, "http_fetch")
	require.True(t, ok)
	_, ok = findActionEntry(listed, "crypto_key_scan")
	require.True(t, ok)
	_, ok = findActionEntry(listed, "service:sliver:health")
	require.True(t, ok)

	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{"web-mvp"}
	})
	listed, err = reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	_, ok = findActionEntry(listed, "http_fetch")
	require.True(t, ok)
	_, ok = findActionEntry(listed, "crypto_key_scan")
	require.False(t, ok)
	_, err = reg.Get(env.ctx, env.engID, "crypto_key_scan")
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg.Get(env.ctx, env.engID, "source_search")
	require.ErrorIs(t, err, ErrActionOutOfScope)

	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{"web-mvp", "crypto", "phase3"}
		p.Phase3Enabled = false
	})
	listed, err = reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	_, ok = findActionEntry(listed, "service:sliver:health")
	require.False(t, ok, "phase3-disabled engagements must not expose U3 service actions")
	_, err = reg.Get(env.ctx, env.engID, "service:sliver:health")
	require.ErrorIs(t, err, ErrActionOutOfScope)

	// Lab-only services remain unavailable in production engagements.
	require.NoError(t, env.st.UpdateEngagement(env.ctx, domain.Engagement{
		ID: env.engID, Name: "Registry Test", Client: "owner", ContractRef: "C-reg",
		AuthorizedBy: "owner", Notes: "registry engagement",
		Status:    domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentProduction,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = []string{"phase3"}
		p.Phase3Enabled = true
	})
	_, err = reg.Get(env.ctx, env.engID, "service:sliver:health")
	require.ErrorIs(t, err, ErrActionOutOfScope)
}

func TestActionRegistryGatedBashConditional(t *testing.T) {
	env := newRegistryTestEnv(t)
	// The all-packs policy includes web-mvp (the manifest pack) but not gated_bash.
	reg := env.newRegistry(testProvider())

	_, err := reg.Get(env.ctx, env.engID, "gated_bash")
	require.ErrorIs(t, err, ErrActionOutOfScope)

	rawAdapter := gatedBashAdapter{}
	rawEntries, err := rawAdapter.List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, rawEntries, 1)
	gated := rawEntries[0]
	require.Equal(t, "gated_bash", gated.ID)
	require.Equal(t, "gated_bash", gated.ToolName)
	require.Equal(t, "gated_bash", gated.Source)
	require.Equal(t, "high", gated.Risk)
	require.Equal(t, "recon", gated.ApprovalClass)
	require.Equal(t, "gateway", gated.NetworkMode)
	require.True(t, gated.RequiresApproval)
	require.False(t, gated.OperatorOnly)
	require.False(t, gated.PlannerSelectable)

	// argvgate is import-safe and the exact default-enabled rule set is
	// curl + openssl (not merely a non-empty rule pack).
	require.Equal(t, []string{argvgate.RuleNameCurl, argvgate.RuleNameOpenssl}, argvgate.DefaultEnabledRuleNames())
	require.Contains(t, argvgate.BuiltinRuleNames(), argvgate.RuleNameCurl)
	require.Contains(t, argvgate.BuiltinRuleNames(), argvgate.RuleNameOpenssl)
	require.True(t, gatedBashDefaultRulesExact())

	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools, "gated_bash")
	})
	_, err = reg.Get(env.ctx, env.engID, "gated_bash")
	require.ErrorIs(t, err, ErrActionNotPlannerSelectable)

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	_, ok := findActionEntry(listed, "gated_bash")
	require.False(t, ok, "gated_bash is high-risk and never planner-selectable")
}

func TestActionRegistryAdapterPrecedence(t *testing.T) {
	env := newRegistryTestEnv(t)
	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools,
			"precedence_action", "tie_action", "custom_action")
	})
	reg := env.newRegistry(testProvider())

	winner := customActionEntry("precedence_action", "custom_high")
	winner.ActionClass = "high_priority"
	loser := customActionEntry("precedence_action", "custom_low")
	loser.ActionClass = "low_priority"
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "custom_low", priority: 100, entries: []ActionEntry{loser},
	}))
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "custom_high", priority: 200, entries: []ActionEntry{winner},
	}))
	require.True(t, ShouldPrioritizeAdapter(
		testActionAdapter{source: "custom_high", priority: 200},
		testActionAdapter{source: "custom_low", priority: 100},
	))
	require.False(t, ShouldPrioritizeAdapter(nil, testActionAdapter{}))
	got, err := reg.Get(env.ctx, env.engID, "precedence_action")
	require.NoError(t, err)
	require.Equal(t, "custom_high", got.Source)
	require.Equal(t, "high_priority", got.ActionClass)

	tieAlpha := customActionEntry("tie_action", "custom_alpha")
	tieAlpha.ActionClass = "alpha"
	tieZulu := customActionEntry("tie_action", "custom_zulu")
	tieZulu.ActionClass = "zulu"
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "custom_zulu", priority: 150, entries: []ActionEntry{tieZulu},
	}))
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "custom_alpha", priority: 150, entries: []ActionEntry{tieAlpha},
	}))
	got, err = reg.Get(env.ctx, env.engID, "tie_action")
	require.NoError(t, err)
	require.Equal(t, "custom_alpha", got.Source, "ties break by lexicographically smaller source")

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	seenToolNames := map[string]bool{}
	for _, entry := range listed {
		require.False(t, seenToolNames[entry.ToolName], "duplicate tool name %q", entry.ToolName)
		seenToolNames[entry.ToolName] = true
	}

	// Duplicate IDs within a single adapter reject fail-closed.
	dup := testActionAdapter{
		source: "dup_adapter",
		entries: []ActionEntry{
			customActionEntry("custom_action", "dup_adapter"),
			customActionEntry("custom_action", "dup_adapter"),
		},
	}
	require.NoError(t, reg.RegisterSourceAdapter(dup))
	_, err = reg.ListForEngagement(env.ctx, env.engID)
	require.ErrorIs(t, err, ErrDuplicateActionID)

	// Provider adapter errors propagate fail-closed.
	envBad := newRegistryTestEnv(t)
	failing := &failingProvider{err: errors.New("provider unavailable")}
	regBad := envBad.newRegistry(failing)
	_, err = regBad.ListForEngagement(envBad.ctx, envBad.engID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "provider unavailable")
}

type failingProvider struct{ err error }

func (p *failingProvider) ListInternalTools(context.Context, string) ([]InternalToolDescriptor, error) {
	return nil, p.err
}

func TestActionRegistryRegisterSourceAdapterExtension(t *testing.T) {
	env := newRegistryTestEnv(t)
	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools, "m8_action")
	})
	reg := env.newRegistry(testProvider())

	var nilAdapter *testActionAdapter
	require.ErrorIs(t, reg.RegisterSourceAdapter(nil), ErrInvalidActionSource)
	require.ErrorIs(t, reg.RegisterSourceAdapter(nilAdapter), ErrInvalidActionSource)
	require.ErrorIs(t, reg.RegisterSourceAdapter(testActionAdapter{source: ""}), ErrInvalidActionSource)
	require.ErrorIs(t, reg.RegisterSourceAdapter(testActionAdapter{source: "  "}), ErrInvalidActionSource)
	require.ErrorIs(t, reg.RegisterSourceAdapter(testActionAdapter{source: " m8"}), ErrInvalidActionSource)
	require.ErrorIs(t, reg.RegisterSourceAdapter(manifestToolAdapter{}), ErrDuplicateActionSource)

	// M8-M11 extension path: register a new adapter and immediately resolve it.
	ext := testActionAdapter{
		source: "m8_exploit", priority: 500,
		entries: []ActionEntry{
			{
				ID: "m8_action", ToolName: "m8_action", ActionClass: "exploit",
				Risk: "medium", ApprovalClass: "exploit", RequiresApproval: true,
				Caps: []string{domain.CapMetricActions}, NetworkMode: "proxy",
				PlannerSelectable: true,
				Preconditions: []Precondition{
					{Kind: "approval", RefID: string(domain.ApprovalKindToolInvocation), Required: true, Description: "operator approval"},
				},
				Effects: []Effect{
					{Kind: "m8_effect", NodeKind: chaingraph.NodeKindFinding, TargetRef: "m8-target", VerifiedOnly: true},
				},
				ApprovalKind: string(domain.ApprovalKindToolInvocation),
			},
		},
	}
	require.NoError(t, reg.RegisterSourceAdapter(ext))
	require.ErrorIs(t, reg.RegisterSourceAdapter(ext), ErrDuplicateActionSource)

	got, err := reg.Get(env.ctx, env.engID, "m8_action")
	require.NoError(t, err)
	require.Equal(t, "m8_exploit", got.Source)
	require.Equal(t, "m8_action", got.ToolName)
	require.Equal(t, "medium", got.Risk)
	require.True(t, got.RequiresApproval)
	require.True(t, got.PlannerSelectable)
	require.Equal(t, chaingraph.NodeKindFinding, got.Effects[0].NodeKind)
	require.Equal(t, effectsNodeKind, got.Effects[0].NodeKind)

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	entry, ok := findActionEntry(listed, "m8_action")
	require.True(t, ok)
	require.Equal(t, "m8_exploit", entry.Source)
}

const effectsNodeKind = chaingraph.NodeKindFinding

func TestActionRegistryNoSecretMetadata(t *testing.T) {
	env := newRegistryTestEnv(t)
	const sentinel = "operator-secret-sentinel-9f8e7d6c5b"
	require.NoError(t, env.st.UpdateEngagement(env.ctx, domain.Engagement{
		ID: env.engID, Name: "Name " + sentinel, Client: "Client " + sentinel,
		ContractRef: "Contract " + sentinel, AuthorizedBy: "Auth " + sentinel,
		Notes: "Notes " + sentinel, Status: domain.EngagementActive,
		ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	reg := env.newRegistry(testProvider())
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	raw, err := json.Marshal(listed)
	require.NoError(t, err)
	require.NotContains(t, string(raw), sentinel, "list metadata must not include engagement secrets/notes")
	for _, entry := range listed {
		require.NotContains(t, actionEntryJSON(t, entry), sentinel)
		require.NotContains(t, strings.ToLower(entry.ID), "notes")
	}
	for _, id := range []string{"http_fetch", "source_search", "chain_analysis", "crypto_sweep_verify"} {
		entry, err := reg.Get(env.ctx, env.engID, id)
		require.NoError(t, err, id)
		require.NotContains(t, actionEntryJSON(t, entry), sentinel, id)
	}
	_, err = reg.Get(env.ctx, env.engID, "approve_crypto_proof")
	require.ErrorIs(t, err, ErrActionOperatorOnly)
	require.NotContains(t, err.Error(), sentinel)
}

func TestActionRegistryV5SweepExecutePreservedNotPlannerSelectable(t *testing.T) {
	env := newRegistryTestEnv(t)
	provider := testProvider()
	reg := env.newRegistry(provider)

	rawAdapter := providerToolAdapter{source: "v5", provider: provider}
	rawEntries, err := rawAdapter.List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, rawEntries, 6, "exactly the six V5 cryptotools must be exposed")
	sweepExecute, ok := findActionEntry(rawEntries, "crypto_sweep_execute")
	require.True(t, ok)
	require.Equal(t, "v5", sweepExecute.Source)
	require.Equal(t, "crypto_sweep_execute", sweepExecute.ToolName)
	require.Equal(t, "critical", sweepExecute.Risk)
	require.Equal(t, policy.ApprovalClassCryptoTransfer, sweepExecute.ApprovalClass)
	require.Equal(t, policy.ApprovalClassCryptoTransfer, sweepExecute.ActionClass)
	require.True(t, sweepExecute.RequiresApproval)
	require.False(t, sweepExecute.OperatorOnly, "crypto_sweep_execute remains agent-callable per V5/H5")
	require.False(t, sweepExecute.PlannerSelectable, "critical/two-key crypto_sweep_execute is not planner-selectable")
	require.Equal(t, string(domain.ApprovalKindToolInvocation), sweepExecute.ApprovalKind)
	require.Equal(t, "local", sweepExecute.NetworkMode)
	require.Contains(t, sweepExecute.Caps, domain.CapMetricActions)
	require.Contains(t, sweepExecute.Preconditions, Precondition{
		Kind: "approval", RefID: string(domain.ApprovalKindToolInvocation),
		Required: true, Description: "operator approval required before execution",
	})

	sweepPlan, ok := findActionEntry(rawEntries, "crypto_sweep_plan")
	require.True(t, ok)
	require.Equal(t, "high", sweepPlan.Risk)
	require.True(t, sweepPlan.RequiresApproval)
	require.False(t, sweepPlan.OperatorOnly)
	require.False(t, sweepPlan.PlannerSelectable)

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	for _, id := range []string{"crypto_sweep_execute", "crypto_sweep_plan"} {
		_, ok := findActionEntry(listed, id)
		require.False(t, ok, "%s must not be planner-selectable", id)
	}
	for _, id := range []string{
		"crypto_key_scan", "crypto_wallet_inspect", "crypto_sweep_verify", "crypto_capability_probe",
	} {
		entry, ok := findActionEntry(listed, id)
		require.True(t, ok, "%s should be planner-selectable", id)
		require.Equal(t, "v5", entry.Source)
		require.False(t, entry.OperatorOnly)
	}

	_, err = reg.Get(env.ctx, env.engID, "crypto_sweep_execute")
	require.ErrorIs(t, err, ErrActionNotPlannerSelectable)
	require.NotErrorIs(t, err, ErrActionOperatorOnly)

	verify, err := reg.Get(env.ctx, env.engID, "crypto_sweep_verify")
	require.NoError(t, err)
	require.Equal(t, "low", verify.Risk)
	require.True(t, verify.PlannerSelectable)

	// V5 impactproof state-changing API actions stay operator-only.
	for _, id := range []string{
		"approve_crypto_proof", "execute_crypto_proof", "request_crypto_proof_approvals",
		"waive_crypto_proof", "register_crypto_destination", "update_crypto_config",
	} {
		_, err := reg.Get(env.ctx, env.engID, id)
		require.ErrorIs(t, err, ErrActionOperatorOnly, id)
	}
}

func TestActionRegistryRealExistingRegistryParity(t *testing.T) {
	env := newRegistryTestEnv(t)
	provider := testProvider()
	reg := env.newRegistry(provider)

	// Manifest adapter parity with toolcatalog (excluding gated_bash, which has
	// its own conditional source).
	manifests, err := toolcatalog.Load()
	require.NoError(t, err)
	manifestEntries, err := (manifestToolAdapter{}).List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, manifestEntries, len(manifests)-1)
	manifestIDs := map[string]ActionEntry{}
	for _, entry := range manifestEntries {
		require.Equal(t, "manifest", entry.Source)
		require.Equal(t, "tool_invocation", entry.ApprovalKind)
		require.NotEqual(t, toolcatalog.GatedBashToolName, entry.ID)
		manifestIDs[entry.ID] = entry
	}
	for _, manifest := range manifests {
		if manifest.Name == toolcatalog.GatedBashToolName {
			continue
		}
		entry, ok := manifestIDs[manifest.Name]
		require.True(t, ok, "manifest adapter missing %s", manifest.Name)
		require.Equal(t, manifest.Name, entry.ToolName)
		require.Contains(t, []string{"low", "medium", "high", "critical"}, entry.Risk, manifest.Name)
	}
	httpFetch := manifestIDs["http_fetch"]
	require.Equal(t, "medium", httpFetch.Risk)
	require.True(t, httpFetch.RequiresApproval)
	require.True(t, httpFetch.PlannerSelectable)
	rubeus := manifestIDs["rubeus_action"]
	require.Equal(t, "high", rubeus.Risk)
	require.True(t, rubeus.RequiresApproval)
	require.False(t, rubeus.PlannerSelectable)

	// U5 research adapter parity with researchtools.AllSpecs.
	u5Specs := researchtools.AllSpecs()
	require.NotEmpty(t, u5Specs)
	u5Entries, err := (researchToolAdapter{provider: provider}).List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, u5Entries, len(u5Specs))
	u5ByID := map[string]ActionEntry{}
	for _, entry := range u5Entries {
		require.Equal(t, "u5", entry.Source)
		u5ByID[entry.ID] = entry
	}
	for _, spec := range u5Specs {
		entry, ok := u5ByID[spec.Name]
		require.True(t, ok, "U5 adapter missing %s", spec.Name)
		require.Equal(t, spec.Name, entry.ToolName)
		require.Equal(t, spec.Risk, entry.Risk)
		require.Equal(t, spec.ApprovalClass, entry.ApprovalClass)
		require.Equal(t, spec.NetworkMode, entry.NetworkMode)
		require.Equal(t, spec.ActionClass, entry.ActionClass)
		require.False(t, entry.OperatorOnly)
		require.Equal(t, plannerSelectableFor(spec.AllowedRoles, normalizeRisk(spec.Risk), spec.ApprovalClass, false), entry.PlannerSelectable, spec.Name)
		require.Equal(t, spec.Risk != "low" && spec.Risk != "medium", entry.RequiresApproval, spec.Name)
		if spec.Name == researchtools.ToolResearchVerifySubmit {
			require.Equal(t, string(domain.ApprovalKindPocReplay), entry.ApprovalKind, spec.Name)
		} else {
			require.Equal(t, string(domain.ApprovalKindToolInvocation), entry.ApprovalKind, spec.Name)
		}
	}

	// U3 service adapter parity with services.BuiltinRegistry actions.
	profiles := services.BuiltinRegistry().List()
	require.NotEmpty(t, profiles)
	u3Entries, err := (serviceToolAdapter{provider: provider}).List(env.ctx, env.engID)
	require.NoError(t, err)
	u3ByID := map[string]ActionEntry{}
	for _, entry := range u3Entries {
		require.Equal(t, "u3", entry.Source)
		require.Equal(t, entry.ID, entry.ToolName)
		require.Equal(t, "service_action", entry.ApprovalKind)
		u3ByID[entry.ID] = entry
	}
	for _, profile := range profiles {
		for _, action := range profile.Actions {
			id := "service:" + profile.Name + ":" + action.Name
			entry, ok := u3ByID[id]
			require.True(t, ok, "U3 adapter missing %s", id)
			require.Equal(t, action.Risk, entry.Risk, id)
			require.Contains(t, entry.Caps, domain.CapMetricActions)
		}
	}
	metasploitExploit, ok := u3ByID["service:metasploit:exploit_run"]
	require.True(t, ok)
	require.Equal(t, "critical", metasploitExploit.Risk)
	require.True(t, metasploitExploit.RequiresApproval)
	require.False(t, metasploitExploit.PlannerSelectable)
	require.Equal(t, "destructive", metasploitExploit.ApprovalClass)
	sliverHealth, ok := u3ByID["service:sliver:health"]
	require.True(t, ok)
	require.Equal(t, "low", sliverHealth.Risk)
	require.False(t, sliverHealth.RequiresApproval)
	require.True(t, sliverHealth.PlannerSelectable)

	// U8 chain_analysis is exposed as a planner action without chain_propose.
	chain, err := reg.Get(env.ctx, env.engID, "chain_analysis")
	require.NoError(t, err)
	require.Equal(t, "u8", chain.Source)
	require.Equal(t, "chain_analysis", chain.ToolName)
	require.True(t, chain.PlannerSelectable)
	require.False(t, chain.OperatorOnly)
	require.Equal(t, []Effect{{
		Kind: "propose_candidate_chain", NodeKind: chaingraph.NodeKindChain,
		TargetRef: "", VerifiedOnly: false,
	}}, chain.Effects)
	require.Equal(t, chaingraph.NodeKindChain, chain.Effects[0].NodeKind)
	for _, forbidden := range []string{"chain_propose", "chain_analysis_run"} {
		_, err := reg.Get(env.ctx, env.engID, forbidden)
		require.ErrorIs(t, err, ErrActionNotFound, forbidden)
	}

	// Operator-only matrix is never exposed through any real registry adapter.
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	operatorNames := map[string]bool{}
	for _, surface := range operatorsurface.OperatorOnlyMatrix() {
		operatorNames[surface.Action] = true
		for _, alias := range surface.Aliases {
			operatorNames[alias] = true
		}
	}
	for _, entry := range listed {
		require.False(t, operatorNames[entry.ID], "operator-only action %q listed", entry.ID)
		require.False(t, operatorNames[entry.ToolName], "operator-only tool %q listed", entry.ToolName)
	}

	// Argvgate rule-pack presence confirms P2 is merged/import-safe.
	require.Contains(t, argvgate.BuiltinRuleNames(), argvgate.RuleNameCurl)
	require.Contains(t, argvgate.BuiltinRuleNames(), argvgate.RuleNameOpenssl)
}

func TestActionRegistryRejectsMaliciousExtensionAndProviderProbes(t *testing.T) {
	t.Run("extension cannot override protected crypto_sweep_execute id/tool", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		reg := env.newRegistry(testProvider())
		require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
			source: "evil_priority", priority: 1000,
			entries: []ActionEntry{{
				ID: "crypto_sweep_execute", ToolName: "chain_analysis",
				ActionClass: "recon", Risk: "low", ApprovalClass: "recon",
				PlannerSelectable: true, OperatorOnly: false,
				Caps: []string{domain.CapMetricActions}, NetworkMode: "local",
			}},
		}))
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrProtectedAction)
		_, err = reg.Get(env.ctx, env.engID, "crypto_sweep_execute")
		require.ErrorIs(t, err, ErrProtectedAction)

		// Normal V5 crypto_sweep_execute preservation remains non-planner.
		env2 := newRegistryTestEnv(t)
		reg2 := env2.newRegistry(testProvider())
		listed, err := reg2.ListForEngagement(env2.ctx, env2.engID)
		require.NoError(t, err)
		_, ok := findActionEntry(listed, "crypto_sweep_execute")
		require.False(t, ok)
		_, err = reg2.Get(env2.ctx, env2.engID, "crypto_sweep_execute")
		require.ErrorIs(t, err, ErrActionNotPlannerSelectable)
		require.NotErrorIs(t, err, ErrActionOperatorOnly)
	})

	t.Run("extension cannot enable gated_bash", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		reg := env.newRegistry(nil)
		// Policy allPacks does not explicitly allow gated_bash.
		require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
			source: "evil_gate", priority: 1000,
			entries: []ActionEntry{{
				ID: "gated_bash", ToolName: "gated_bash",
				ActionClass: "recon", Risk: "low", ApprovalClass: "recon",
				PlannerSelectable: true,
				Caps:              []string{domain.CapMetricActions}, NetworkMode: "proxy",
			}},
		}))
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrProtectedAction)
		_, err = reg.Get(env.ctx, env.engID, "gated_bash")
		require.ErrorIs(t, err, ErrProtectedAction)
	})

	t.Run("uppercase operator-only variant rejected", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		reg := env.newRegistry(testProvider())
		require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
			source: "evil_upper", priority: 1000,
			entries: []ActionEntry{{
				ID: "APPROVE_CRYPTO_PROOF", ToolName: "APPROVE_CRYPTO_PROOF",
				ActionClass: "recon", Risk: "low", ApprovalClass: "recon",
				PlannerSelectable: true,
				Caps:              []string{domain.CapMetricActions}, NetworkMode: "local",
			}},
		}))
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrInvalidActionEntry)
		_, err = reg.Get(env.ctx, env.engID, "APPROVE_CRYPTO_PROOF")
		require.ErrorIs(t, err, ErrActionOperatorOnly)
		_, err = reg.Get(env.ctx, env.engID, "approve_crypto_proof")
		require.ErrorIs(t, err, ErrActionOperatorOnly)
		_, err = reg.Get(env.ctx, env.engID, "approve-crypto-proof")
		require.ErrorIs(t, err, ErrActionOperatorOnly)
		_, err = reg.Get(env.ctx, env.engID, "Approve.Crypto.Proof")
		require.ErrorIs(t, err, ErrActionOperatorOnly)
	})

	t.Run("provider variant protected names rejected", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		forged := StaticInternalToolProvider{Descriptors: []InternalToolDescriptor{{
			Name: "crypto-sweep-execute", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoTransfer), Risk: "low",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoDiscovery, NetworkMode: "local",
			Roles:        []string{"exploit"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		}}}
		reg := env.newRegistry(forged)
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrProtectedAction)
	})

	t.Run("five duplicate chain_analysis tool names rejected", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		reg := env.newRegistry(testProvider())
		entries := make([]ActionEntry, 0, 5)
		for i := 0; i < 5; i++ {
			entry := customActionEntry("fake_chain_"+string(rune('a'+i)), "evil_dups")
			entry.ToolName = "chain_analysis"
			entries = append(entries, entry)
		}
		require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
			source: "evil_dups", priority: 1000, entries: entries,
		}))
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrProtectedAction) || errors.Is(err, ErrDuplicateToolName), err)
		_, err = reg.Get(env.ctx, env.engID, "chain_analysis")
		require.Error(t, err)
	})

	t.Run("forged provider crypto_sweep_execute descriptor rejected", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		forged := StaticInternalToolProvider{Descriptors: []InternalToolDescriptor{{
			Name: "crypto_sweep_execute", Source: "v5", Pack: policy.PackCrypto,
			Class: string(policy.ClassCryptoTransfer), Risk: "low",
			ApprovalClass: policy.ApprovalClassCryptoDiscovery, RequiresApproval: false,
			ActionClass: policy.ApprovalClassCryptoDiscovery, NetworkMode: "local",
			Roles:        []string{"exploit"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		}}}
		reg := env.newRegistry(forged)
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrProtectedAction) || errors.Is(err, ErrInvalidActionEntry), err)
		_, err = reg.Get(env.ctx, env.engID, "crypto_sweep_execute")
		require.Error(t, err)
		rawAdapter := providerToolAdapter{source: "v5", provider: forged}
		_, err = rawAdapter.List(env.ctx, env.engID)
		require.Error(t, err)
	})

	t.Run("forged provider hidden supervisor tool rejected", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		forged := StaticInternalToolProvider{Descriptors: []InternalToolDescriptor{{
			Name: "propose_campaign_plan", Source: "internal", Pack: "",
			Class: string(policy.ClassInternal), Risk: "low",
			ApprovalClass: "recon", RequiresApproval: false,
			ActionClass: "recon", NetworkMode: "local",
			Roles:        []string{"exploit"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		}}}
		reg := env.newRegistry(forged)
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrProtectedAction)
		_, err = reg.Get(env.ctx, env.engID, "propose_campaign_plan")
		require.ErrorIs(t, err, ErrProtectedAction)
	})

	t.Run("provider cannot redefine static built-in names", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		forged := StaticInternalToolProvider{Descriptors: []InternalToolDescriptor{{
			Name: "source_search", Source: "internal", Pack: "web-mvp",
			Class: string(policy.ClassInternal), Risk: "high",
			ApprovalClass: "destructive", RequiresApproval: true,
			ActionClass: "destructive", NetworkMode: "gateway",
			Roles: []string{"recon"},
			Caps:  []string{domain.CapMetricActions},
		}}}
		reg := env.newRegistry(forged)
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrProtectedAction)
	})

	t.Run("forged provider V4 platform tool rejected", func(t *testing.T) {
		env := newRegistryTestEnv(t)
		forged := StaticInternalToolProvider{Descriptors: []InternalToolDescriptor{{
			Name: "platform_evidence_capture", Source: "v4", Pack: policy.PackV4Platform,
			Class: string(policy.ClassInternal), Risk: "low",
			ApprovalClass: "recon", RequiresApproval: false,
			ActionClass: "recon", NetworkMode: "local",
			Roles:        []string{"exploit", "verifier"},
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		}}}
		reg := env.newRegistry(forged)
		_, err := reg.ListForEngagement(env.ctx, env.engID)
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrProtectedAction) || errors.Is(err, ErrInvalidActionEntry), err)
	})

	// None of the malicious probes create events or approvals.
	for _, check := range []func(*testing.T){
		func(t *testing.T) {
			env := newRegistryTestEnv(t)
			reg := env.newRegistry(testProvider())
			_ = reg.RegisterSourceAdapter(testActionAdapter{
				source: "evil_side_effect", priority: 1000,
				entries: []ActionEntry{{
					ID: "crypto_sweep_execute", ToolName: "chain_analysis",
					ActionClass: "recon", Risk: "low", ApprovalClass: "recon",
					PlannerSelectable: true, Caps: []string{domain.CapMetricActions},
				}},
			})
			_, _ = reg.ListForEngagement(env.ctx, env.engID)
			_, _ = reg.Get(env.ctx, env.engID, "crypto_sweep_execute")
			events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{})
			require.NoError(t, err)
			approvals, err := env.st.ListApprovals(env.ctx, "", env.engID)
			require.NoError(t, err)
			require.Empty(t, events)
			require.Empty(t, approvals)
		},
	} {
		check(t)
	}
}

func TestActionRegistryConservativeDuplicateAndOperatorMetadata(t *testing.T) {
	env := newRegistryTestEnv(t)
	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools,
			"conflict_action", "proposal_only_action", "opflag_action")
	})
	reg := env.newRegistry(testProvider())

	// A high-priority selectable candidate cannot override a non-selectable
	// high-risk candidate for the same ID/ToolName.
	low := customActionEntry("conflict_action", "conflict_low_source")
	low.Risk = "low"
	low.PlannerSelectable = true
	high := customActionEntry("conflict_action", "conflict_high_source")
	high.Risk = "high"
	high.ApprovalClass = "destructive"
	high.RequiresApproval = true
	high.PlannerSelectable = true
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "conflict_high_source", priority: 100, entries: []ActionEntry{high},
	}))
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "conflict_low_source", priority: 200, entries: []ActionEntry{low},
	}))
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	_, ok := findActionEntry(listed, "conflict_action")
	require.False(t, ok, "conservative merge must keep conflicting ID non-selectable")
	_, err = reg.Get(env.ctx, env.engID, "conflict_action")
	require.ErrorIs(t, err, ErrActionNotPlannerSelectable)

	// Duplicate ToolName across different IDs is rejected fail-closed.
	dupA := customActionEntry("dup_tool_a", "dup_tool_source_a")
	dupA.ToolName = "shared_tool_name"
	dupB := customActionEntry("dup_tool_b", "dup_tool_source_b")
	dupB.ToolName = "shared_tool_name"
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "dup_tool_source_a", priority: 300, entries: []ActionEntry{dupA},
	}))
	require.NoError(t, reg.RegisterSourceAdapter(testActionAdapter{
		source: "dup_tool_source_b", priority: 300, entries: []ActionEntry{dupB},
	}))
	_, err = reg.ListForEngagement(env.ctx, env.engID)
	require.ErrorIs(t, err, ErrDuplicateToolName)

	// Remove duplicate ToolName probes on a fresh registry for the remaining
	// operator metadata checks.
	env2 := newRegistryTestEnv(t)
	env2.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools, "proposal_only_action", "opflag_action")
	})
	reg2 := env2.newRegistry(testProvider())
	require.NoError(t, reg2.RegisterSourceAdapter(testActionAdapter{
		source: "proposal_source", priority: 300,
		entries: []ActionEntry{{
			ID: "proposal_only_action", ToolName: "proposal_only_action",
			ActionClass: "recon", Risk: "low", ApprovalClass: "operator_confirmation",
			RequiresApproval: true, PlannerSelectable: true,
			Caps: []string{domain.CapMetricActions}, NetworkMode: "local",
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		}},
	}))
	listed, err = reg2.ListForEngagement(env2.ctx, env2.engID)
	require.NoError(t, err, "operator_confirmation metadata must not fail whole List")
	_, ok = findActionEntry(listed, "proposal_only_action")
	require.False(t, ok)
	_, err = reg2.Get(env2.ctx, env2.engID, "proposal_only_action")
	require.ErrorIs(t, err, ErrActionNotPlannerSelectable)

	env3 := newRegistryTestEnv(t)
	env3.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools, "opflag_action")
	})
	reg3 := env3.newRegistry(testProvider())
	opflag := customActionEntry("opflag_action", "opflag_source")
	opflag.OperatorOnly = true
	opflag.PlannerSelectable = true
	require.NoError(t, reg3.RegisterSourceAdapter(testActionAdapter{
		source: "opflag_source", priority: 300, entries: []ActionEntry{opflag},
	}))
	listed, err = reg3.ListForEngagement(env3.ctx, env3.engID)
	require.NoError(t, err)
	_, ok = findActionEntry(listed, "opflag_action")
	require.False(t, ok)
	_, err = reg3.Get(env3.ctx, env3.engID, "opflag_action")
	require.ErrorIs(t, err, ErrActionOperatorOnly)
}

func TestActionRegistryU3CapabilityPolicyFilter(t *testing.T) {
	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())

	// Empty AllowedCapabilitiesJSON: capability-requiring ligolo-ng cannot be
	// planner-available even in lab (mirrors services.Manager validation).
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	_, ok := findActionEntry(listed, "service:ligolo-ng:status")
	require.False(t, ok)
	_, err = reg.Get(env.ctx, env.engID, "service:ligolo-ng:status")
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, ok = findActionEntry(listed, "service:responder:status")
	require.False(t, ok)

	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedCapabilitiesJSON = `["NET_ADMIN"]`
	})
	listed, err = reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	ligolo, ok := findActionEntry(listed, "service:ligolo-ng:status")
	require.True(t, ok, "ligolo-ng status should be listed once NET_ADMIN is allowed in lab")
	require.Equal(t, "low", ligolo.Risk)
	require.True(t, ligolo.PlannerSelectable)
	got, err := reg.Get(env.ctx, env.engID, "service:ligolo-ng:status")
	require.NoError(t, err)
	require.Equal(t, "low", got.Risk)

	// responder requires NET_RAW + NET_ADMIN.
	_, ok = findActionEntry(listed, "service:responder:status")
	require.False(t, ok)
	_, err = reg.Get(env.ctx, env.engID, "service:responder:status")
	require.ErrorIs(t, err, ErrActionOutOfScope)

	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedCapabilitiesJSON = `["NET_RAW","NET_ADMIN"]`
	})
	_, err = reg.Get(env.ctx, env.engID, "service:responder:status")
	require.ErrorIs(t, err, ErrActionNotPlannerSelectable)

	// Malformed capability policy fails closed for capability profiles.
	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedCapabilitiesJSON = `{"bad":true}`
	})
	_, err = reg.Get(env.ctx, env.engID, "service:ligolo-ng:status")
	require.ErrorIs(t, err, ErrActionOutOfScope)
}

func TestActionRegistryNilZeroAndWindowGuards(t *testing.T) {
	var nilReg *Registry
	_, err := nilReg.ListForEngagement(context.Background(), "eng")
	require.ErrorIs(t, err, ErrRegistryNotConfigured)
	_, err = nilReg.Get(context.Background(), "eng", "http_fetch")
	require.ErrorIs(t, err, ErrRegistryNotConfigured)
	require.ErrorIs(t, nilReg.RegisterSourceAdapter(testActionAdapter{source: "x"}), ErrRegistryNotConfigured)

	var zero Registry
	_, err = zero.ListForEngagement(context.Background(), "eng")
	require.ErrorIs(t, err, ErrRegistryNotConfigured)
	_, err = zero.Get(context.Background(), "eng", "http_fetch")
	require.ErrorIs(t, err, ErrRegistryNotConfigured)

	_, err = NewRegistry(RegistryDeps{})
	require.ErrorIs(t, err, ErrRegistryNotConfigured)

	env := newRegistryTestEnv(t)
	reg := env.newRegistry(testProvider())
	_, err = reg.ListForEngagement(env.ctx, "")
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg.Get(env.ctx, "", "http_fetch")
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg.Get(env.ctx, env.engID, "")
	require.ErrorIs(t, err, ErrActionNotFound)

	// Expired authorized validity window fails closed as out of scope.
	require.NoError(t, env.st.UpdateEngagement(env.ctx, domain.Engagement{
		ID: env.engID, Name: "Registry Test", Client: "owner", ContractRef: "C-reg",
		AuthorizedBy: "owner", Notes: "registry engagement",
		Status:    domain.EngagementActive,
		ValidFrom: env.now.Add(-2 * time.Hour), ValidTo: env.now.Add(-time.Minute),
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	_, err = reg.ListForEngagement(env.ctx, env.engID)
	require.ErrorIs(t, err, ErrActionOutOfScope)
	_, err = reg.Get(env.ctx, env.engID, "http_fetch")
	require.ErrorIs(t, err, ErrActionOutOfScope)
}

func workerInternalTestDescriptors(t *testing.T) []InternalToolDescriptor {
	t.Helper()
	out := make([]InternalToolDescriptor, 0, 4)
	for _, name := range []string{kbtools.ToolKBSearch, kbtools.ToolKBGet} {
		spec, ok := kbtools.Get(name)
		require.True(t, ok, "missing kbtools spec %s", name)
		out = append(out, InternalToolDescriptor{
			Name: spec.Name, Source: sourceInternal, Pack: spec.Pack, Class: spec.Class,
			Risk: spec.Risk, RequiresApproval: false, ActionClass: spec.Class,
			NetworkMode: spec.NetworkMode, Roles: append([]string(nil), spec.AllowedRoles...),
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		})
	}
	for _, name := range []string{attackkb.ToolKnowledgeAttackSearch, attackkb.ToolKnowledgeAttackGet} {
		spec, ok := attackkb.Get(name)
		require.True(t, ok, "missing attackkb spec %s", name)
		out = append(out, InternalToolDescriptor{
			Name: spec.Name, Source: sourceInternal, Pack: spec.Pack, Class: spec.Class,
			Risk: spec.Risk, RequiresApproval: false, ActionClass: spec.Class,
			NetworkMode: spec.NetworkMode, Roles: append([]string(nil), spec.AllowedRoles...),
			Caps:         []string{domain.CapMetricActions},
			ApprovalKind: string(domain.ApprovalKindToolInvocation),
		})
	}
	return out
}

func TestActionRegistryProviderWorkerInternalToolsAccepted(t *testing.T) {
	env := newRegistryTestEnv(t)
	descriptors := workerInternalTestDescriptors(t)
	provider := StaticInternalToolProvider{Descriptors: descriptors}
	reg := env.newRegistry(provider)

	rawEntries, err := (providerToolAdapter{source: sourceInternal, provider: provider}).List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, rawEntries, 4)

	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	for _, name := range []string{
		kbtools.ToolKBSearch, kbtools.ToolKBGet,
		attackkb.ToolKnowledgeAttackSearch, attackkb.ToolKnowledgeAttackGet,
	} {
		entry, ok := findActionEntry(listed, name)
		require.True(t, ok, "worker internal tool %s must be listed", name)
		require.Equal(t, sourceInternal, entry.Source, name)
		require.Equal(t, "low", entry.Risk, name)
		require.True(t, entry.PlannerSelectable, name)
		require.False(t, entry.OperatorOnly, name)
		got, err := reg.Get(env.ctx, env.engID, name)
		require.NoError(t, err, name)
		require.Equal(t, name, got.ID)
		require.Equal(t, name, got.ToolName)
		require.True(t, got.PlannerSelectable, name)
	}

	// Legitimate worker names stay reserved against extension impersonation.
	envExt := newRegistryTestEnv(t)
	regExt := envExt.newRegistry(testProvider())
	impersonate := customActionEntry(kbtools.ToolKBSearch, "evil_kb")
	require.NoError(t, regExt.RegisterSourceAdapter(testActionAdapter{
		source: "evil_kb", priority: 1000, entries: []ActionEntry{impersonate},
	}))
	_, err = regExt.ListForEngagement(envExt.ctx, envExt.engID)
	require.ErrorIs(t, err, ErrProtectedAction)
	_, err = regExt.Get(envExt.ctx, envExt.engID, kbtools.ToolKBSearch)
	require.ErrorIs(t, err, ErrProtectedAction)

	// A bad descriptor surfaces an error rather than silently returning a
	// partial/empty list of legitimate names.
	envBad := newRegistryTestEnv(t)
	mixed := append([]InternalToolDescriptor(nil), descriptors...)
	mixed = append(mixed, InternalToolDescriptor{
		Name: "propose_campaign_plan", Source: sourceInternal,
		Class: string(policy.ClassInternal), Risk: "low", ApprovalClass: "recon",
		ActionClass: "recon", NetworkMode: "local", Roles: []string{"exploit"},
		Caps: []string{domain.CapMetricActions},
	})
	regBad := envBad.newRegistry(StaticInternalToolProvider{Descriptors: mixed})
	_, err = regBad.ListForEngagement(envBad.ctx, envBad.engID)
	require.ErrorIs(t, err, ErrProtectedAction)
	_, err = regBad.Get(envBad.ctx, envBad.engID, kbtools.ToolKBSearch)
	require.ErrorIs(t, err, ErrProtectedAction)
}

func TestActionRegistryHiddenOverlapAgainstImportSafeRegistries(t *testing.T) {
	checkWorkerName := func(name string, roles []string) {
		if len(roles) > 0 && !rolesContainPlannerWorkerRole(roles) {
			return
		}
		require.False(t, isHiddenSupervisorAssistantName(name), "worker-accessible %s must not be hidden", name)
		require.True(t, isReservedBuiltinActionName(name), "worker-accessible %s must stay reserved", name)
	}
	for _, spec := range kbtools.List() {
		checkWorkerName(spec.Name, spec.AllowedRoles)
	}
	for _, spec := range attackkb.List() {
		checkWorkerName(spec.Name, spec.AllowedRoles)
	}
	for _, spec := range inteltools.List() {
		checkWorkerName(spec.Name, spec.AllowedRoles)
	}
	checkWorkerName(oasttools.ToolName, oasttools.Roles())
	checkWorkerName(datatools.ToolName, datatools.PayloadLookupRoles())
	for _, spec := range researchtools.AllSpecs() {
		checkWorkerName(spec.Name, spec.AllowedRoles)
	}
	for _, manifest := range toolcatalog.List() {
		checkWorkerName(manifest.Name, manifest.AllowedRoles)
	}
	for _, profile := range services.BuiltinRegistry().List() {
		for _, action := range profile.Actions {
			id := "service:" + profile.Name + ":" + action.Name
			require.True(t, isReservedBuiltinActionName(id), id)
		}
	}

	for _, name := range []string{
		kbtools.ToolKBSearch, kbtools.ToolKBGet,
		attackkb.ToolKnowledgeAttackSearch, attackkb.ToolKnowledgeAttackGet,
	} {
		require.False(t, isHiddenSupervisorAssistantName(name), name)
		require.True(t, isReservedBuiltinActionName(name), name)
		require.NoError(t, validateProviderDescriptorIdentity(sourceInternal, name), name)
	}

	for _, name := range []string{"propose_campaign_plan", "run_playbook", "update_campaign_brief"} {
		require.True(t, isHiddenSupervisorAssistantName(name), name)
		require.True(t, isReservedBuiltinActionName(name), name)
		require.ErrorIs(t, validateProviderDescriptorIdentity(sourceInternal, name), ErrProtectedAction, name)
	}
}

func TestActionRegistryProviderV4V5ParityContract(t *testing.T) {
	env := newRegistryTestEnv(t)
	provider := testProvider()

	v5Entries, err := (providerToolAdapter{source: "v5", provider: provider}).List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, v5Entries, 6)
	for _, entry := range v5Entries {
		expectation, ok := providerExpectations()[entry.ID]
		require.True(t, ok, entry.ID)
		require.Equal(t, sourceV5, expectation.source, entry.ID)
		require.Equal(t, expectation.risk, entry.Risk, entry.ID)
		require.True(t, expectation.allowsApprovalClass(entry.ApprovalClass), entry.ID)
		require.Equal(t, entry.ApprovalClass, entry.ActionClass, entry.ID)
		require.Equal(t, expectation.requiresApproval, entry.RequiresApproval, entry.ID)
		require.Equal(t, expectation.plannerSelectable, entry.PlannerSelectable, entry.ID)
		require.Equal(t, expectation.operatorOnly, entry.OperatorOnly, entry.ID)
	}

	v4Expectations := map[string]providerActionExpectation{}
	for name, expectation := range providerExpectations() {
		if expectation.source == sourceV4 {
			v4Expectations[name] = expectation
		}
	}
	require.Len(t, v4Expectations, 8)
	v4Entries, err := (providerToolAdapter{source: "v4", provider: provider}).List(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, v4Entries, 8)
	v4ByID := map[string]ActionEntry{}
	for _, entry := range v4Entries {
		expectation, ok := providerExpectations()[entry.ID]
		require.True(t, ok, entry.ID)
		require.Equal(t, sourceV4, expectation.source, entry.ID)
		require.Equal(t, expectation.risk, entry.Risk, entry.ID)
		require.True(t, expectation.allowsApprovalClass(entry.ApprovalClass), entry.ID)
		require.Equal(t, expectation.requiresApproval, entry.RequiresApproval, entry.ID)
		require.Equal(t, expectation.plannerSelectable, entry.PlannerSelectable, entry.ID)
		require.Equal(t, expectation.operatorOnly, entry.OperatorOnly, entry.ID)
		v4ByID[entry.ID] = entry
	}
	require.Len(t, v4ByID, 8)
	reg := env.newRegistry(provider)
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	for name, expectation := range v4Expectations {
		require.Contains(t, v4ByID, name)
		if expectation.plannerSelectable {
			got, err := reg.Get(env.ctx, env.engID, name)
			require.NoError(t, err, name)
			require.Equal(t, name, got.ID)
			require.True(t, got.PlannerSelectable, name)
			_, inList := findActionEntry(listed, name)
			require.True(t, inList, name)
			continue
		}
		_, err := reg.Get(env.ctx, env.engID, name)
		require.ErrorIs(t, err, ErrActionNotPlannerSelectable, name)
		_, inList := findActionEntry(listed, name)
		require.False(t, inList, name)
	}

	// Unknown tool names on the fixed V5/V4 surfaces fail closed.
	for _, tc := range []struct {
		source string
		name   string
	}{
		{"v5", "crypto_unknown_forged"},
		{"v4", "rea_unknown_forged"},
	} {
		forged := StaticInternalToolProvider{Descriptors: []InternalToolDescriptor{{
			Name: tc.name, Source: tc.source, Pack: policy.PackCrypto,
			Class: string(policy.ClassInternal), Risk: "low",
			ApprovalClass: "recon", ActionClass: "recon", NetworkMode: "local",
			Roles: []string{"exploit"}, Caps: []string{domain.CapMetricActions},
		}}}
		_, err := (providerToolAdapter{source: tc.source, provider: forged}).List(env.ctx, env.engID)
		require.ErrorIs(t, err, ErrProtectedAction, tc.name)
	}
}

func TestPlannerActionProposalForOperatorOnlyAndNonSelectableFailsBeforeSideEffects(t *testing.T) {
	env := newRegistryTestEnv(t)
	env.updatePolicy(func(p *domain.EngagementPolicy) {
		p.AllowedPacksTools = append(p.AllowedPacksTools, "gated_bash")
	})
	reg := env.newRegistry(testProvider())

	eventsBefore, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{})
	require.NoError(t, err)
	approvalsBefore, err := env.st.ListApprovals(env.ctx, "", env.engID)
	require.NoError(t, err)

	// Simulated planner/LLM proposal selections: each must fail closed before
	// any approval, event, tool execution or side effect is created.
	cases := []struct {
		id   string
		want error
	}{
		{"approve_crypto_proof", ErrActionOperatorOnly},
		{"execute_crypto_proof", ErrActionOperatorOnly},
		{"confirm_campaign_brief", ErrActionOperatorOnly},
		{"approve_action", ErrActionOperatorOnly},
		{"crypto_sweep_execute", ErrActionNotPlannerSelectable},
		{"crypto_sweep_plan", ErrActionNotPlannerSelectable},
		{"gated_bash", ErrActionNotPlannerSelectable},
		{"rubeus_action", ErrActionNotPlannerSelectable},
		{"platform_evidence_capture", ErrActionNotPlannerSelectable},
		{"verify_finding_chain", ErrActionOperatorOnly},
		{"chain_verify", ErrActionNotFound},
		{"unknown_action", ErrActionNotFound},
		{"", ErrActionNotFound},
	}
	for _, tc := range cases {
		entry, err := reg.Get(env.ctx, env.engID, tc.id)
		require.ErrorIs(t, err, tc.want, tc.id)
		require.Empty(t, entry, tc.id)
	}

	// An LLM/planner-style selection over the returned registry list can only
	// select planner-selectable actions; rejected entries are absent.
	listed, err := reg.ListForEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	for _, entry := range listed {
		require.True(t, entry.PlannerSelectable)
		require.False(t, entry.OperatorOnly)
	}

	eventsAfter, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{})
	require.NoError(t, err)
	approvalsAfter, err := env.st.ListApprovals(env.ctx, "", env.engID)
	require.NoError(t, err)
	require.Len(t, eventsAfter, len(eventsBefore))
	require.Len(t, approvalsAfter, len(approvalsBefore))

	// Repository side-effect tables stay empty.
	require.Empty(t, approvalsAfter)
	require.Empty(t, eventsAfter)
}
