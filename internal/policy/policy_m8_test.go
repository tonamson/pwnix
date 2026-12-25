package policy_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func m8Engagement() domain.Engagement {
	return domain.Engagement{
		ID: "eng-1", Name: "M8 engagement", Status: domain.EngagementActive,
		Profile:     domain.EngagementProfileAPTInternal,
		Environment: domain.EnvironmentLab,
		ValidFrom:   testNow.Add(-24 * time.Hour), ValidTo: testNow.Add(24 * time.Hour),
	}
}

func m8Policy(mode domain.ApprovalMode, passive ...string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:          "eng-1",
		ApprovalMode:          mode,
		PassiveSourcesEnabled: passive,
	}
}

func m8Tool(name, risk string, class policy.ToolClass, approval, passive string, requiresApproval bool) policy.ToolMeta {
	return policy.ToolMeta{
		Name:             name,
		Risk:             risk,
		Pack:             policy.PackWebMVP,
		Class:            class,
		ApprovalClass:    approval,
		ActionKey:        "_default",
		RequiresApproval: requiresApproval,
		PassiveSource:    passive,
	}
}

func legacyDecision(t *testing.T, pol domain.EngagementPolicy, tool policy.ToolMeta) policy.DecisionKind {
	t.Helper()
	return policy.Evaluate(m8Engagement(), pol, tool, testNow).Kind
}

func v2Decision(t *testing.T, pol domain.EngagementPolicy, tool policy.ToolMeta) string {
	t.Helper()
	actionClass := tool.ActionKey
	if tool.ApprovalClass != "" {
		actionClass = tool.ApprovalClass
	}
	d := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool:             tool.Name,
		Pack:             tool.Pack,
		ActionClass:      actionClass,
		ApprovalClass:    tool.ApprovalClass,
		Risk:             tool.Risk,
		LabProfile:       tool.LabProfile,
		LabOnly:          tool.LabOnly,
		NetworkMode:      tool.NetworkMode,
		RequiresApproval: tool.RequiresApproval,
		PassiveSource:    tool.PassiveSource,
		Engagement:       m8Engagement(),
		Policy:           pol,
		TargetHost:       "example.com",
		Caps:             domain.DefaultCaps(),
		Now:              testNow,
	})
	switch d.Decision {
	case policy.DecisionStepUp:
		return "step_up"
	default:
		return d.Decision
	}
}

func TestPassiveSourcePolicyLegacy(t *testing.T) {
	risk := domain.ApprovalModeRiskBased
	strict := domain.ApprovalModeStrict

	// Low passive tools require the exact case-insensitive token in both modes.
	for _, name := range []string{"subfinder", "gau", "dnsx"} {
		tool := m8Tool(name, "low", policy.ClassPassive, "recon", name, false)

		require.Equal(t, policy.DecisionAllow, legacyDecision(t, m8Policy(risk, name), tool),
			"%s risk_based token listed", name)
		require.Equal(t, policy.DecisionAllow, legacyDecision(t, m8Policy(risk, strings.ToUpper(name)), tool),
			"%s risk_based token case-insensitive", name)
		require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(risk), tool),
			"%s risk_based token missing", name)
		require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(risk, "other-tool"), tool),
			"%s risk_based wrong token", name)

		require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(strict, name), tool),
			"%s strict token listed requires approval", name)
		require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(strict), tool),
			"%s strict token missing denies before step-up", name)
	}

	// Medium active tools require approval in both modes even with passive token.
	for _, name := range []string{"httpx", "katana"} {
		tool := m8Tool(name, "medium", policy.ClassActive, "web_scan", "", true)
		require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(risk), tool))
		require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(strict), tool))
		// RequiresApproval false still step-up for medium risk in risk_based.
		toolNoReq := tool
		toolNoReq.RequiresApproval = false
		require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(risk), toolNoReq))
	}

	// High risk tools require approval in both modes.
	for _, name := range []string{"sqlmap", "nuclei", "ffuf", "dns_axfr"} {
		tool := m8Tool(name, "high", policy.ClassActive, "exploit", "", true)
		require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(risk), tool), name)
		require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(strict), tool), name)
	}

	// Pack/tool allowlist denial wins over token presence.
	denied := m8Policy(risk, "subfinder")
	denied.AllowedPacksTools = []string{"cve-kb"}
	tool := m8Tool("subfinder", "low", policy.ClassPassive, "recon", "subfinder", false)
	d := policy.Evaluate(m8Engagement(), denied, tool, testNow)
	require.Equal(t, policy.DecisionDeny, d.Kind)
	require.Contains(t, d.Reason, "not in allowed packs/tools")
}

func TestM8PolicyV2(t *testing.T) {
	risk := domain.ApprovalModeRiskBased
	strict := domain.ApprovalModeStrict

	// Low passive tools: passive token required in both modes; allowed only
	// when the exact token is listed.
	for _, name := range []string{"subfinder", "gau", "dnsx"} {
		tool := m8Tool(name, "low", policy.ClassPassive, "recon", name, false)
		require.Equal(t, "auto_allow", v2Decision(t, m8Policy(risk, name), tool), name)
		require.Equal(t, "deny", v2Decision(t, m8Policy(risk), tool), name)
		require.Equal(t, "deny", v2Decision(t, m8Policy(risk, "other-tool"), tool), name)
		require.Equal(t, "step_up", v2Decision(t, m8Policy(strict, name), tool), name)
		require.Equal(t, "deny", v2Decision(t, m8Policy(strict), tool), name)
	}

	// Medium active tools require step-up in lab and production risk_based.
	for _, name := range []string{"httpx", "katana"} {
		tool := m8Tool(name, "medium", policy.ClassActive, "web_scan", "", true)
		require.Equal(t, "step_up", v2Decision(t, m8Policy(risk), tool), name)
		require.Equal(t, "step_up", v2Decision(t, m8Policy(strict), tool), name)
		toolNoReq := tool
		toolNoReq.RequiresApproval = false
		// Zero-value RequiresApproval keeps the existing U2 behavior: medium
		// risk in a lab engagement auto-allows; M8 manifests set
		// RequiresApproval:true to force step-up even in lab.
		require.Equal(t, "auto_allow", v2Decision(t, m8Policy(risk), toolNoReq), name)
	}

	// High risk tools step-up.
	for _, name := range []string{"sqlmap", "nuclei", "ffuf", "dns_axfr"} {
		tool := m8Tool(name, "high", policy.ClassActive, "exploit", "", true)
		require.Equal(t, "step_up", v2Decision(t, m8Policy(risk), tool), name)
		require.Equal(t, "step_up", v2Decision(t, m8Policy(strict), tool), name)
	}

	// Pack allowlist denial wins.
	denied := m8Policy(risk, "subfinder")
	denied.AllowedPacksTools = []string{"cve-kb"}
	tool := m8Tool("subfinder", "low", policy.ClassPassive, "recon", "subfinder", false)
	require.Equal(t, "deny", v2Decision(t, denied, tool))

	// OSINT providers: low crtsh/urlscan auto-allow only with exact token;
	// medium providers require approval even with token.
	osintLow := policy.ToolMeta{
		Name: "osint_lookup", Risk: "low", Pack: policy.PackReconExt,
		Class: policy.ClassPassive, ApprovalClass: "recon", ActionKey: "_default",
		PassiveSource: "osint:crtsh", RequiresApproval: false,
	}
	require.Equal(t, policy.DecisionAllow, legacyDecision(t, m8Policy(risk, "osint:crtsh"), osintLow))
	require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(risk, "crtsh"), osintLow))
	require.Equal(t, "auto_allow", v2Decision(t, m8Policy(risk, "OSINT:CRTSH"), osintLow))
	require.Equal(t, "deny", v2Decision(t, m8Policy(risk), osintLow))
	require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(strict, "osint:crtsh"), osintLow))
	require.Equal(t, "step_up", v2Decision(t, m8Policy(strict, "osint:crtsh"), osintLow))
	require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(strict), osintLow))
	require.Equal(t, "deny", v2Decision(t, m8Policy(strict), osintLow))

	osintMedium := policy.ToolMeta{
		Name: "osint_lookup", Risk: "medium", Pack: policy.PackReconExt,
		Class: policy.ClassPassive, ApprovalClass: "recon", ActionKey: "_default",
		PassiveSource: "osint:shodan", RequiresApproval: true,
	}
	require.Equal(t, policy.DecisionRequireApproval, legacyDecision(t, m8Policy(risk, "osint:shodan"), osintMedium))
	require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(risk), osintMedium))
	require.Equal(t, "step_up", v2Decision(t, m8Policy(risk, "osint:shodan"), osintMedium))
	require.Equal(t, "deny", v2Decision(t, m8Policy(risk), osintMedium))
	require.Equal(t, "deny", v2Decision(t, m8Policy(risk, "osint:crtsh"), osintMedium))

	// Existing non-M8 manifests with zero-value new fields behave unchanged.
	legacyPassive := policy.ToolMeta{Name: "legacy_passive", Risk: "low", Pack: policy.PackCVEResearch, Class: policy.ClassPassive}
	require.Equal(t, policy.DecisionAllow, legacyDecision(t, m8Policy(risk, "crtsh"), legacyPassive))
	require.Equal(t, policy.DecisionDeny, legacyDecision(t, m8Policy(risk), legacyPassive))
	require.Equal(t, "auto_allow", v2Decision(t, m8Policy(risk), policy.ToolMeta{
		Name: "tech_to_cve", Risk: "low", Pack: policy.PackCVEResearch, Class: policy.ClassIntel, ActionKey: "research",
	}))
	// Existing zero-field tool with risk_based non-passive class unchanged.
	internal := policy.ToolMeta{Name: "case_add", Risk: "low", Pack: policy.PackCVEKnowledgeBase, Class: policy.ClassInternal}
	require.Equal(t, policy.DecisionAllow, legacyDecision(t, m8Policy(risk), internal))
	require.Equal(t, "auto_allow", v2Decision(t, m8Policy(risk), policy.ToolMeta{
		Name: "kb_search", Risk: "low", Pack: policy.PackReconExt, Class: policy.ClassKB, ActionKey: "kb",
	}))
}
