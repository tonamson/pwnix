package policy_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

func tokenDecision(d policy.DecisionV2) string {
	if d.Decision == policy.DecisionStepUp {
		return "step_up"
	}
	return string(d.Decision)
}

func TestPolicyV2StepUpForCredentialDump(t *testing.T) {
	eng := domain.Engagement{
		Status: domain.EngagementActive, Profile: domain.EngagementProfileAPTInternal,
		Environment: domain.EnvironmentLab,
	}
	pol := domain.EngagementPolicy{
		ApprovalMode: domain.ApprovalModeRiskBased, StepUpClassesJSON: `["credential_dump"]`,
	}
	d := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "impacket_action", ActionClass: "credential_dump", ApprovalClass: "credential_dump",
		Risk: "high", Engagement: eng, Policy: pol, TargetHost: "10.10.0.5",
	})
	require.Equal(t, "step_up", tokenDecision(d))
	require.Equal(t, "credential_dump", d.Class)
	require.NotEmpty(t, d.Reason)
}

func TestPolicyV2AdapterPrecedenceAndFailClosed(t *testing.T) {
	eng := domain.Engagement{
		Status: domain.EngagementActive, Profile: domain.EngagementProfileAPTInternal,
		Environment: domain.EnvironmentLab,
		ValidFrom:   testNow.Add(-time.Hour), ValidTo: testNow.Add(time.Hour),
	}
	basePolicy := func(rules string) domain.EngagementPolicy {
		return domain.EngagementPolicy{
			EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
			CampaignRulesJSON: rules,
		}
	}

	// Low risk recon auto-allows.
	d := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "nmap_scan", ActionClass: "recon", ApprovalClass: "recon", Risk: "low",
		Engagement: eng, Policy: basePolicy(""), TargetHost: "10.10.0.5", Now: testNow,
	})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)

	// Deny rule wins over allow/step-up and risk.
	deny := basePolicy(`[{"id":"deny-recon","action_class":"recon","decision":"deny"}]`)
	d = policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "nmap_scan", ActionClass: "recon", ApprovalClass: "recon", Risk: "low",
		Engagement: eng, Policy: deny, TargetHost: "10.10.0.5", Now: testNow,
	})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Equal(t, "deny-recon", d.RuleID)

	// Default and configured step-up classes always step up, even when a
	// campaign auto_allow rule or low risk would otherwise allow.
	for _, class := range []string{
		"c2_listener", "credential_dump", "persistence", "destructive",
		"cloud_write", "l2_poisoning", "pivot_tunnel",
	} {
		allow := basePolicy(`[{"id":"allow-all","decision":"auto_allow"}]`)
		d = policy.EvaluateToolV2(policy.ToolV2Context{
			Tool: "apt_tool", ActionClass: class, ApprovalClass: class, Risk: "low",
			Engagement: eng, Policy: allow, TargetHost: "10.10.0.5", Now: testNow,
		})
		require.Equal(t, policy.DecisionStepUp, d.Decision, class)
		require.Equal(t, class, d.Class)
	}

	// Approval class in configured StepUpClassesJSON also triggers step-up
	// even when the action class differs.
	custom := basePolicy("")
	custom.StepUpClassesJSON = `["kerberos_abuse"]`
	d = policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "impacket_action", ActionClass: "recon", ApprovalClass: "kerberos_abuse",
		Risk: "low", Engagement: eng, Policy: custom, TargetHost: "10.10.0.5", Now: testNow,
	})
	require.Equal(t, policy.DecisionStepUp, d.Decision)

	// High/critical risk never auto-allows even with a matching allow rule.
	for _, risk := range []string{"high", "critical"} {
		allow := basePolicy(`[{"id":"allow-all","decision":"auto_allow"}]`)
		d = policy.EvaluateToolV2(policy.ToolV2Context{
			Tool: "nmap_scan", ActionClass: "recon", ApprovalClass: "recon", Risk: risk,
			Engagement: eng, Policy: allow, TargetHost: "10.10.0.5", Now: testNow,
		})
		require.Equal(t, policy.DecisionStepUp, d.Decision, risk)
	}

	// Malformed policy/rules/step-up classes fail closed.
	for name, pol := range map[string]domain.EngagementPolicy{
		"malformed rules":        basePolicy(`{`),
		"malformed stepup":       func() domain.EngagementPolicy { p := basePolicy(""); p.StepUpClassesJSON = `{`; return p }(),
		"unknown mode":           func() domain.EngagementPolicy { p := basePolicy(""); p.ApprovalMode = "yolo"; return p }(),
		"malformed caps":         func() domain.EngagementPolicy { p := basePolicy(""); p.CapsJSON = `{`; return p }(),
		"unknown approval class": func() domain.EngagementPolicy { return basePolicy("") }(),
	} {
		ctx := policy.ToolV2Context{
			Tool: "nmap_scan", ActionClass: "recon", ApprovalClass: "recon", Risk: "low",
			Engagement: eng, Policy: pol, TargetHost: "10.10.0.5", Now: testNow,
		}
		if name == "unknown approval class" {
			ctx.ApprovalClass = "bogus"
		}
		d := policy.EvaluateToolV2(ctx)
		require.Equal(t, policy.DecisionDeny, d.Decision, name)
		require.NotEmpty(t, d.Reason, name)
	}

	// Unknown risk fails closed as step-up, matching EvaluateV2 fallback.
	unknownRisk := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "nmap_scan", ActionClass: "recon", ApprovalClass: "recon", Risk: "mystery",
		Engagement: eng, Policy: basePolicy(""), TargetHost: "10.10.0.5", Now: testNow,
	})
	require.Equal(t, policy.DecisionStepUp, unknownRisk.Decision)

	// lab_only outside the configured lab profile denies.
	labEng := eng
	labEng.Environment = domain.EnvironmentProduction
	d = policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "apt_tool", ActionClass: "recon", ApprovalClass: "recon", Risk: "low",
		LabProfile: "lab-isolated", LabOnly: true, Engagement: labEng,
		Policy: basePolicy(""), TargetHost: "10.10.0.5", Now: testNow,
	})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Contains(t, strings.ToLower(d.Reason), "lab")

	// allowlisted packs/tools denies out-of-scope tools.
	scopePol := basePolicy("")
	scopePol.AllowedPacksTools = []string{"web-mvp"}
	d = policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "nmap_scan", ActionClass: "recon", ApprovalClass: "recon", Risk: "low",
		Engagement: eng, Policy: scopePol, TargetHost: "10.10.0.5", Now: testNow,
	})
	require.Equal(t, policy.DecisionDeny, d.Decision)
}

func TestPolicyV2RequiresApprovalForcesStepUpInLab(t *testing.T) {
	eng := domain.Engagement{
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   testNow.Add(-time.Hour), ValidTo: testNow.Add(time.Hour),
	}
	pol := domain.EngagementPolicy{
		EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
		CampaignRulesJSON: `[{"id":"allow-scan","action_class":"scan","decision":"auto_allow"}]`,
	}
	ctx := policy.ToolV2Context{
		Tool: "gitleaks_scan", Pack: "web-phase2", ActionClass: "scan", ApprovalClass: "scan",
		Risk: "medium", RequiresApproval: true,
		Engagement: eng, Policy: pol, TargetHost: "10.10.0.5", Now: testNow,
	}
	d := policy.EvaluateToolV2(ctx)
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	require.Contains(t, strings.ToLower(d.Reason), "requires_approval")

	// The same medium-risk tool auto-allows in a lab only when the manifest
	// does not declare requires_approval.
	ctx.RequiresApproval = false
	d = policy.EvaluateToolV2(ctx)
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)

	// Explicit deny still wins over requires_approval.
	deny := pol
	deny.CampaignRulesJSON = `[{"id":"deny-scan","action_class":"scan","decision":"deny"}]`
	ctx.RequiresApproval = true
	ctx.Policy = deny
	d = policy.EvaluateToolV2(ctx)
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Equal(t, "deny-scan", d.RuleID)
}

func TestLegacyPolicyEvaluateUnchangedRegression(t *testing.T) {
	eng := domain.Engagement{
		ID: "eng-1", Name: "legacy", Status: domain.EngagementActive,
		ValidFrom: testNow.Add(-time.Hour), ValidTo: testNow.Add(time.Hour),
	}
	pol := domain.EngagementPolicy{EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased}
	meta := policy.ToolMeta{
		Name: "http_fetch", Pack: "web-mvp", Class: policy.ClassActive,
		Risk: "medium", NetworkMode: "proxy", RequiresApproval: true,
	}
	got := policy.Evaluate(eng, pol, meta, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)

	allow := policy.ToolMeta{Name: "case_add", Pack: "web-mvp", Class: policy.ClassInternal, Risk: "low"}
	got = policy.Evaluate(eng, pol, allow, testNow)
	require.Equal(t, policy.DecisionAllow, got.Kind)
}
