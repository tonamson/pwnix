package policy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/policy"
)

func intelMeta(t *testing.T, name string) policy.ToolMeta {
	t.Helper()
	spec, ok := inteltools.Get(name)
	require.True(t, ok, "internal tool %q must exist", name)
	return spec.PolicyMeta()
}

func TestEvaluateIntelTools(t *testing.T) {
	eng := activeEngagement()

	auto := riskPolicy()
	auto.AutoWebResearch = true

	packLimited := riskPolicy()
	packLimited.AllowedPacksTools = []string{policy.PackCVEResearch}

	onlyWeb := riskPolicy()
	onlyWeb.AllowedPacksTools = []string{"web-mvp"}

	onlyNamed := riskPolicy()
	onlyNamed.AllowedPacksTools = []string{inteltools.ToolCVESearch}

	strict := strictPolicy()

	strictAuto := strictPolicy()
	strictAuto.AutoWebResearch = true

	inactive := activeEngagement()
	inactive.Status = domain.EngagementDraft

	cases := []struct {
		name      string
		eng       domain.Engagement
		pol       domain.EngagementPolicy
		toolName  string
		wantKind  policy.DecisionKind
		reasonHas string
	}{
		{
			name: "risk_based low intel CVE tool auto allowed with empty allowlist",
			eng:  eng, pol: riskPolicy(), toolName: inteltools.ToolTechToCVE,
			wantKind: policy.DecisionAllow, reasonHas: "CVE research",
		},
		{
			name: "risk_based low intel CVE search allowed with cve-research pack",
			eng:  eng, pol: packLimited, toolName: inteltools.ToolCVESearch,
			wantKind: policy.DecisionAllow,
		},
		{
			name: "risk_based low intel tool denied when allowlist excludes pack",
			eng:  eng, pol: onlyWeb, toolName: inteltools.ToolCVEFresh,
			wantKind: policy.DecisionDeny, reasonHas: "not in allowed",
		},
		{
			name: "risk_based low intel tool allowed when explicitly named",
			eng:  eng, pol: onlyNamed, toolName: inteltools.ToolCVESearch,
			wantKind: policy.DecisionAllow,
		},
		{
			name: "risk_based medium web_search requires approval when auto disabled",
			eng:  eng, pol: riskPolicy(), toolName: inteltools.ToolWebSearch,
			wantKind: policy.DecisionRequireApproval, reasonHas: "approval",
		},
		{
			name: "risk_based medium web_search allowed when auto_web_research enabled",
			eng:  eng, pol: auto, toolName: inteltools.ToolWebSearch,
			wantKind: policy.DecisionAllow, reasonHas: "auto web research",
		},
		{
			name: "risk_based medium web_fetch allowed when auto_web_research enabled",
			eng:  eng, pol: auto, toolName: inteltools.ToolWebFetch,
			wantKind: policy.DecisionAllow, reasonHas: "auto web research",
		},
		{
			name: "web_search denied when allowlist excludes cve-research pack",
			eng:  eng, pol: onlyWeb, toolName: inteltools.ToolWebSearch,
			wantKind: policy.DecisionDeny, reasonHas: "not in allowed",
		},
		{
			name: "web_search allowed by cve-research pack still requires approval when auto disabled",
			eng:  eng, pol: packLimited, toolName: inteltools.ToolWebSearch,
			wantKind: policy.DecisionRequireApproval,
		},
		{
			name: "strict requires approval for low intel tool",
			eng:  eng, pol: strict, toolName: inteltools.ToolTechToCVE,
			wantKind: policy.DecisionRequireApproval, reasonHas: "strict",
		},
		{
			name: "strict requires approval for web_search even with auto enabled",
			eng:  eng, pol: strictAuto, toolName: inteltools.ToolWebSearch,
			wantKind: policy.DecisionRequireApproval, reasonHas: "strict",
		},
		{
			name: "strict requires approval for web_fetch even with auto enabled",
			eng:  eng, pol: strictAuto, toolName: inteltools.ToolWebFetch,
			wantKind: policy.DecisionRequireApproval, reasonHas: "strict",
		},
		{
			name: "inactive engagement denied even with auto web research",
			eng:  inactive, pol: auto, toolName: inteltools.ToolWebSearch,
			wantKind: policy.DecisionDeny, reasonHas: "not active",
		},
		{
			name: "inactive engagement denied for low intel tool",
			eng:  inactive, pol: riskPolicy(), toolName: inteltools.ToolCVESearch,
			wantKind: policy.DecisionDeny, reasonHas: "not active",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := policy.Evaluate(tc.eng, tc.pol, intelMeta(t, tc.toolName), testNow)
			require.Equal(t, tc.wantKind, got.Kind)
			require.NotEmpty(t, got.Reason)
			if tc.reasonHas != "" {
				require.Contains(t, got.Reason, tc.reasonHas)
			}
		})
	}
}

func TestEvaluateIntelPackAllowlistMatrix(t *testing.T) {
	eng := activeEngagement()
	pol := riskPolicy()
	pol.AllowedPacksTools = []string{"web-mvp"}
	pol.AutoWebResearch = true

	for _, name := range []string{
		inteltools.ToolTechToCVE,
		inteltools.ToolCVESearch,
		inteltools.ToolCVEFresh,
		inteltools.ToolCVEEnrich,
		inteltools.ToolAdvisorySearch,
		inteltools.ToolWebSearch,
		inteltools.ToolWebFetch,
	} {
		got := policy.Evaluate(eng, pol, intelMeta(t, name), testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind, name)
		require.Contains(t, got.Reason, "not in allowed")
	}
}
