package policy_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

var testNow = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func activeEngagement() domain.Engagement {
	return domain.Engagement{
		ID: "eng-1", Name: "Test engagement", Status: domain.EngagementActive,
		ValidFrom: testNow.Add(-24 * time.Hour), ValidTo: testNow.Add(24 * time.Hour),
	}
}

func riskPolicy() domain.EngagementPolicy {
	return domain.EngagementPolicy{EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased}
}

func strictPolicy() domain.EngagementPolicy {
	return domain.EngagementPolicy{EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeStrict}
}

func TestEvaluate(t *testing.T) {
	passiveEnabledPolicy := riskPolicy()
	passiveEnabledPolicy.PassiveSourcesEnabled = []string{"crtsh"}

	autoResearchPolicy := riskPolicy()
	autoResearchPolicy.AutoWebResearch = true

	allowByName := riskPolicy()
	allowByName.AllowedPacksTools = []string{"case_add"}

	allowByPack := riskPolicy()
	allowByPack.AllowedPacksTools = []string{"web-mvp"}

	allowMismatch := riskPolicy()
	allowMismatch.AllowedPacksTools = []string{"case_add"}

	allowMismatchStrict := strictPolicy()
	allowMismatchStrict.AllowedPacksTools = []string{"case_add"}

	emptyAllowlist := riskPolicy()
	emptyAllowlist.AllowedPacksTools = []string{}

	draft := activeEngagement()
	draft.Status = domain.EngagementDraft

	archived := activeEngagement()
	archived.Status = domain.EngagementArchived

	future := activeEngagement()
	future.ValidFrom = testNow.Add(time.Hour)
	future.ValidTo = testNow.Add(2 * time.Hour)

	expired := activeEngagement()
	expired.ValidTo = testNow.Add(-time.Hour)

	exactBoundary := activeEngagement()
	exactBoundary.ValidFrom = testNow
	exactBoundary.ValidTo = testNow

	unbounded := activeEngagement()
	unbounded.ValidFrom = time.Time{}
	unbounded.ValidTo = time.Time{}

	strictPassive := strictPolicy()
	strictPassive.PassiveSourcesEnabled = []string{"crtsh"}

	wrongModeEmpty := riskPolicy()
	wrongModeEmpty.ApprovalMode = ""

	wrongModeUnknown := riskPolicy()
	wrongModeUnknown.ApprovalMode = "yolo"

	cases := []struct {
		name      string
		eng       domain.Engagement
		pol       domain.EngagementPolicy
		tool      policy.ToolMeta
		wantKind  policy.DecisionKind
		reasonHas string
	}{
		{
			name: "risk_based low internal allowed",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow, reasonHas: "allowed",
		},
		{
			name: "risk_based low kb allowed",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "kb_search", Risk: "low", Class: policy.ClassKB},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "risk_based medium internal requires approval",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassInternal},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based high active requires approval",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "poc_runner", Risk: "high", Class: policy.ClassActive},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based high passive requires approval even with sources enabled",
			eng:  activeEngagement(), pol: passiveEnabledPolicy,
			tool:     policy.ToolMeta{Name: "passive_scan", Risk: "high", Class: policy.ClassPassive},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based low passive allowed when sources enabled",
			eng:  activeEngagement(), pol: passiveEnabledPolicy,
			tool:     policy.ToolMeta{Name: "passive_lookup", Risk: "low", Class: policy.ClassPassive},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "risk_based low passive denied when sources disabled",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "passive_lookup", Risk: "low", Class: policy.ClassPassive},
			wantKind: policy.DecisionDeny, reasonHas: "passive",
		},
		{
			name: "risk_based low web_research auto enabled allowed",
			eng:  activeEngagement(), pol: autoResearchPolicy,
			tool:     policy.ToolMeta{Name: "web_search", Risk: "low", Class: policy.ClassWebResearch},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "risk_based low web_research auto disabled requires approval",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "web_search", Risk: "low", Class: policy.ClassWebResearch},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based medium web_research requires approval even with auto enabled",
			eng:  activeEngagement(), pol: autoResearchPolicy,
			tool:     policy.ToolMeta{Name: "web_fetch", Risk: "medium", Class: policy.ClassWebResearch},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based low active requires approval",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "active_probe", Risk: "low", Class: policy.ClassActive},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based low intel requires approval",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "cve_lookup", Risk: "low", Class: policy.ClassIntel},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "risk_based low unknown class denied",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "mystery", Risk: "low", Class: policy.ToolClass("bogus")},
			wantKind: policy.DecisionDeny, reasonHas: "class",
		},
		{
			name: "risk_based critical risk requires approval",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "mystery", Risk: "critical", Class: policy.ClassInternal, ApprovalClass: "recon"},
			wantKind: policy.DecisionRequireApproval, reasonHas: "critical",
		},
		{
			name: "risk_based unknown risk denied",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "mystery", Risk: "mystery", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "risk",
		},
		{
			name: "risk_based empty risk denied",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "mystery", Risk: "", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "risk",
		},
		{
			name: "risk normalized lowercase",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "http_fetch", Risk: "HIGH", Class: policy.ClassActive},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "strict low internal requires approval",
			eng:  activeEngagement(), pol: strictPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionRequireApproval, reasonHas: "strict",
		},
		{
			name: "strict low passive requires approval even with sources enabled",
			eng:  activeEngagement(), pol: strictPassive,
			tool:     policy.ToolMeta{Name: "passive_lookup", Risk: "low", Class: policy.ClassPassive},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "strict medium active requires approval",
			eng:  activeEngagement(), pol: strictPolicy(),
			tool:     policy.ToolMeta{Name: "http_fetch", Risk: "medium", Class: policy.ClassActive},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "strict unknown risk denied",
			eng:  activeEngagement(), pol: strictPolicy(),
			tool:     policy.ToolMeta{Name: "mystery", Risk: "mystery", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "risk",
		},
		{
			name: "requires approval upgrades risk_based allow",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal, RequiresApproval: true},
			wantKind: policy.DecisionRequireApproval, reasonHas: "approval",
		},
		{
			name: "requires approval does not override passive deny",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "passive_lookup", Risk: "low", Class: policy.ClassPassive, RequiresApproval: true},
			wantKind: policy.DecisionDeny,
		},
		{
			name: "requires approval does not override allowlist deny",
			eng:  activeEngagement(), pol: allowMismatch,
			tool:     policy.ToolMeta{Name: "http_fetch", Pack: "web-mvp", Risk: "low", Class: policy.ClassInternal, RequiresApproval: true},
			wantKind: policy.DecisionDeny, reasonHas: "packs",
		},
		{
			name: "strict requires approval remains approval",
			eng:  activeEngagement(), pol: strictPolicy(),
			tool:     policy.ToolMeta{Name: "kb_search", Risk: "low", Class: policy.ClassKB, RequiresApproval: true},
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "draft engagement denied",
			eng:  draft, pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "active",
		},
		{
			name: "archived engagement denied",
			eng:  archived, pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny,
		},
		{
			name: "before validity window denied",
			eng:  future, pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny,
		},
		{
			name: "after validity window denied",
			eng:  expired, pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny,
		},
		{
			name: "validity window boundaries inclusive",
			eng:  exactBoundary, pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "unbounded validity window allowed",
			eng:  unbounded, pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "allowlist by tool name allows",
			eng:  activeEngagement(), pol: allowByName,
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "allowlist by pack name allows",
			eng:  activeEngagement(), pol: allowByPack,
			tool:     policy.ToolMeta{Name: "recon_scan", Pack: "web-mvp", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "allowlist mismatch denied",
			eng:  activeEngagement(), pol: allowMismatch,
			tool:     policy.ToolMeta{Name: "http_fetch", Pack: "web-mvp", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "not in allowed",
		},
		{
			name: "allowlist mismatch denied under strict",
			eng:  activeEngagement(), pol: allowMismatchStrict,
			tool:     policy.ToolMeta{Name: "http_fetch", Pack: "web-mvp", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny,
		},
		{
			name: "empty allowlist slice allows",
			eng:  activeEngagement(), pol: emptyAllowlist,
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "nil allowlist allows",
			eng:  activeEngagement(), pol: riskPolicy(),
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionAllow,
		},
		{
			name: "empty approval mode denied",
			eng:  activeEngagement(), pol: wrongModeEmpty,
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "approval mode",
		},
		{
			name: "unknown approval mode denied",
			eng:  activeEngagement(), pol: wrongModeUnknown,
			tool:     policy.ToolMeta{Name: "case_add", Risk: "low", Class: policy.ClassInternal},
			wantKind: policy.DecisionDeny, reasonHas: "approval mode",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := policy.Evaluate(tc.eng, tc.pol, tc.tool, testNow)
			require.Equal(t, tc.wantKind, got.Kind)
			require.NotEmpty(t, got.Reason)
			if tc.reasonHas != "" {
				require.Contains(t, got.Reason, tc.reasonHas)
			}
		})
	}
}

func TestEvaluateDecisionKinds(t *testing.T) {
	require.Equal(t, policy.DecisionKind("allow"), policy.DecisionAllow)
	require.Equal(t, policy.DecisionKind("require_approval"), policy.DecisionRequireApproval)
	require.Equal(t, policy.DecisionKind("deny"), policy.DecisionDeny)
}

func TestToolClassConstants(t *testing.T) {
	require.Equal(t, policy.ToolClass("internal"), policy.ClassInternal)
	require.Equal(t, policy.ToolClass("passive"), policy.ClassPassive)
	require.Equal(t, policy.ToolClass("active"), policy.ClassActive)
	require.Equal(t, policy.ToolClass("web_research"), policy.ClassWebResearch)
	require.Equal(t, policy.ToolClass("intel"), policy.ClassIntel)
	require.Equal(t, policy.ToolClass("kb"), policy.ClassKB)
}
