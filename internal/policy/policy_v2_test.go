package policy_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func v2Engagement() domain.Engagement {
	return domain.Engagement{
		ID: "eng-v2", Name: "v2", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentProduction,
	}
}

func v2Policy(rules string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:      "eng-v2",
		ApprovalMode:      domain.ApprovalModeRiskBased,
		CampaignRulesJSON: rules,
	}
}

func TestEvaluateV2PrecedenceAndStepUp(t *testing.T) {
	eng := v2Engagement()
	pol := v2Policy(`[{"id":"r1","action_class":"recon","tool":"nmap_scan","risk_min":"low","risk_max":"high","environment":"production","decision":"auto_allow"}]`)
	d := policy.EvaluateV2(policy.ActionContext{
		Tool: "nmap_scan", ActionClass: "recon", Risk: "high",
		Engagement: eng, Policy: pol,
	})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "r1", d.RuleID)
	require.Equal(t, "recon", d.Class)
	require.NotEmpty(t, d.Reason)

	// Credential dump is a default step-up class even without a matching rule.
	d = policy.EvaluateV2(policy.ActionContext{
		Tool: "secretsdump", ActionClass: "credential_dump", Risk: "high",
		Engagement: eng, Policy: pol,
	})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	require.Equal(t, "credential_dump", d.Class)
	require.NotEmpty(t, d.Reason)

	// Deterministic repeat of the rule-matched decision.
	repeat := policy.EvaluateV2(policy.ActionContext{
		Tool: "nmap_scan", ActionClass: "recon", Risk: "high", Engagement: eng, Policy: pol,
	})
	require.Equal(t, policy.DecisionV2{
		Decision: policy.DecisionAutoAllow, RuleID: "r1", Class: "recon", Reason: repeat.Reason,
	}, repeat)

	// deny > step_up > auto_allow across matching rules.
	allThree := v2Policy(`[
		{"id":"r-allow","tool":"nmap_scan","decision":"auto_allow"},
		{"id":"r-step","tool":"nmap_scan","decision":"step_up"},
		{"id":"r-deny","tool":"nmap_scan","decision":"deny"}
	]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: allThree})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Equal(t, "r-deny", d.RuleID)
	require.Contains(t, d.Reason, "denied")

	allowAndStep := v2Policy(`[
		{"id":"r-allow","tool":"nmap_scan","decision":"auto_allow"},
		{"id":"r-step","tool":"nmap_scan","decision":"step_up"}
	]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: allowAndStep})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	require.Equal(t, "r-step", d.RuleID)

	allowOnly := v2Policy(`[{"id":"r-allow","tool":"nmap_scan","decision":"auto_allow"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "high", Engagement: eng, Policy: allowOnly})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "r-allow", d.RuleID)

	// Explicit deny wins over step-up class as well.
	denyCred := v2Policy(`[{"id":"r-deny-cred","action_class":"credential_dump","decision":"deny"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "secretsdump", ActionClass: "credential_dump", Risk: "critical", Engagement: eng, Policy: denyCred})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Equal(t, "r-deny-cred", d.RuleID)

	// Rule matching requires all configured fields; tool/action_class mismatches fall through.
	noMatch := v2Policy(`[{"id":"r1","action_class":"recon","tool":"other_tool","environment":"production","decision":"deny"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: noMatch})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Empty(t, d.RuleID)
	noMatchClass := v2Policy(`[{"id":"r1","action_class":"scan","tool":"nmap_scan","decision":"deny"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: noMatchClass})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
}

func TestEvaluateV2StepUpClassesAndRiskFallbacks(t *testing.T) {
	eng := v2Engagement()
	pol := v2Policy("")
	// Every binding default step-up class requires step_up regardless of risk.
	require.ElementsMatch(t, []string{
		"c2_listener", "credential_dump", "persistence", "destructive",
		"cloud_write", "l2_poisoning", "pivot_tunnel",
		"exfiltration", "defense_impairment", "impact", "initial_access",
		"identity_cloud", "kubernetes_access", "endpoint_access", "mobile_dynamic",
	}, domain.DefaultStepUpClasses())
	for _, class := range domain.DefaultStepUpClasses() {
		d := policy.EvaluateV2(policy.ActionContext{
			Tool: "action", ActionClass: class, Risk: "low", Engagement: eng, Policy: pol,
		})
		require.Equal(t, policy.DecisionStepUp, d.Decision, class)
		require.Equal(t, class, d.Class)
		// Step-up class beats a matching auto_allow rule (precedence).
		allowRule := v2Policy(`[{"id":"allow-` + class + `","action_class":"` + class + `","decision":"auto_allow"}]`)
		d = policy.EvaluateV2(policy.ActionContext{
			Tool: "action", ActionClass: class, Risk: "low", Engagement: eng, Policy: allowRule,
		})
		require.Equal(t, policy.DecisionStepUp, d.Decision, class)
		require.Empty(t, d.RuleID, class)
	}

	// Configured step-up classes extend the binding default floor.
	custom := v2Policy("")
	custom.StepUpClassesJSON = `["recon"]`
	d := policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: custom})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "http", ActionClass: "scan", Risk: "low", Engagement: eng, Policy: custom})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "secretsdump", ActionClass: "credential_dump", Risk: "low", Engagement: eng, Policy: custom})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	// An explicit empty list cannot disable the seven binding classes.
	emptyClasses := v2Policy("")
	emptyClasses.StepUpClassesJSON = `[]`
	d = policy.EvaluateV2(policy.ActionContext{Tool: "secretsdump", ActionClass: "credential_dump", Risk: "low", Engagement: eng, Policy: emptyClasses})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	// The stored default list itself is accepted.
	defaultClasses := v2Policy("")
	defaultClasses.StepUpClassesJSON = `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`
	d = policy.EvaluateV2(policy.ActionContext{Tool: "secretsdump", ActionClass: "credential_dump", Risk: "low", Engagement: eng, Policy: defaultClasses})
	require.Equal(t, policy.DecisionStepUp, d.Decision)

	// Medium risk: lab auto_allow, production step_up; zero environment defaults to production.
	labEng := v2Engagement()
	labEng.Environment = domain.EnvironmentLab
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "scan", Risk: "medium", Engagement: labEng, Policy: pol})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "scan", Risk: "medium", Engagement: eng, Policy: pol})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	zeroEnv := v2Engagement()
	zeroEnv.Environment = ""
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "scan", Risk: "medium", Engagement: zeroEnv, Policy: pol})
	require.Equal(t, policy.DecisionStepUp, d.Decision)

	// Low auto_allow, high/critical/unknown step_up.
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: pol})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	for _, risk := range []string{"high", "critical", "unknown", ""} {
		d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: risk, Engagement: eng, Policy: pol})
		require.Equal(t, policy.DecisionStepUp, d.Decision, risk)
		require.Equal(t, "recon", d.Class)
		require.NotEmpty(t, d.Reason)
	}

	// Risk ordering low < medium < high < critical with inclusive bounds.
	rule := v2Policy(`[{"id":"mid","action_class":"recon","tool":"scan","risk_min":"medium","risk_max":"high","decision":"auto_allow"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: rule})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Empty(t, d.RuleID) // fallback low, not rule match
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "recon", Risk: "medium", Engagement: eng, Policy: rule})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "mid", d.RuleID)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "recon", Risk: "high", Engagement: eng, Policy: rule})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "mid", d.RuleID)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "recon", Risk: "critical", Engagement: eng, Policy: rule})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	require.Empty(t, d.RuleID)

	// Environment-specific rule match: deny only applies in production.
	envRule := v2Policy(`[{"id":"prod-deny","action_class":"recon","environment":"production","decision":"deny"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "recon", Risk: "low", Engagement: labEng, Policy: envRule})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Empty(t, d.RuleID)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "scan", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: envRule})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Equal(t, "prod-deny", d.RuleID)
}

func TestEvaluateV2StrictAndFailClosed(t *testing.T) {
	eng := v2Engagement()
	// Strict mode steps up low-risk actions even when an auto_allow rule matches.
	strict := domain.EngagementPolicy{
		EngagementID:      "eng-v2",
		ApprovalMode:      domain.ApprovalModeStrict,
		CampaignRulesJSON: `[{"id":"allow-all","action_class":"recon","decision":"auto_allow"}]`,
	}
	d := policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: strict})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	require.Contains(t, d.Reason, "strict")
	// Explicit deny still wins over strict.
	strictDeny := strict
	strictDeny.CampaignRulesJSON = `[{"id":"deny-recon","action_class":"recon","decision":"deny"}]`
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: strictDeny})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Equal(t, "deny-recon", d.RuleID)

	// Malformed campaign rules or step-up classes fail closed as deny.
	malformedRules := []string{
		`{`,
		`{"id":"r1","decision":"auto_allow"}`,
		`[{"id":"r1","decision":"bogus"}]`,
		`[{"id":"r1","decision":"auto_allow","risk_min":"extreme"}]`,
		`[{"id":"r1","decision":"auto_allow","risk_min":"critical","risk_max":"low"}]`,
		`[{"id":"r1","decision":"auto_allow","environment":"prod"}]`,
		`[{"id":"r1","decision":"auto_allow","tool_name":"nmap_scan"}]`,
		`[{"id":"r1","decision":"auto_allow","bogus":"x"}]`,
		`[{"id":"r1","decision":"auto_allow"},{"id":"r1","decision":"deny"}]`,
		`[{"id":"r1","decision":"auto_allow","scope_constraint":10}]`,
		`[{"id":"r1","decision":"auto_allow","scope_constraint":""}]`,
		`[{"id":"r1","decision":"auto_allow","scope_constraint":"10.0.0.0/99"}]`,
		`[{"id":"r1","decision":"auto_allow","constraints":[]}]`,
		`[{"id":"r1","decision":"auto_allow","constraints":{}}]`,
		`[{"id":"r1","decision":"auto_allow","constraints":{"region":"us"}}]`,
		`[{"id":"r1","decision":"auto_allow","constraints":{"cidrs":["not-a-cidr"]}}]`,
		`[{"id":"r1","decision":"auto_allow","constraints":{"hosts":[]}}]`,
		`[{"id":"r1","decision":"auto_allow","constraints":{"segments":[null]}}]`,
		`[{"decision":"auto_allow"}]`,
		`[{"id":"r1","decision":"auto_allow"}] trailing`,
	}
	for _, raw := range malformedRules {
		d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: v2Policy(raw)})
		require.Equal(t, policy.DecisionDeny, d.Decision, raw)
		require.Contains(t, d.Reason, "malformed campaign rules", raw)
	}
	for _, raw := range []string{`{"x":1}`, `["not-a-class"]`, `[""]`, `[`} {
		bad := v2Policy("")
		bad.StepUpClassesJSON = raw
		d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: bad})
		require.Equal(t, policy.DecisionDeny, d.Decision, raw)
		require.Contains(t, d.Reason, "malformed step-up classes", raw)
	}
	dup := v2Policy("")
	dup.StepUpClassesJSON = `["recon","recon"]`
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: dup})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Contains(t, d.Reason, "malformed step-up classes")
	for _, raw := range []string{`["recon","bogus"]`, `[null]`, `[1]`} {
		bad := v2Policy("")
		bad.StepUpClassesJSON = raw
		d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: bad})
		require.Equal(t, policy.DecisionDeny, d.Decision, raw)
		require.Contains(t, d.Reason, "malformed step-up classes", raw)
	}

	// Unknown/empty approval mode fails closed.
	for _, mode := range []domain.ApprovalMode{"", "yolo"} {
		bad := v2Policy("")
		bad.ApprovalMode = mode
		d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: bad})
		require.Equal(t, policy.DecisionDeny, d.Decision, string(mode))
		require.True(t, strings.Contains(d.Reason, "approval mode"))
	}

	// Engagement must be active with valid environment/profile.
	for _, status := range []domain.EngagementStatus{domain.EngagementDraft, domain.EngagementArchived, ""} {
		badEng := v2Engagement()
		badEng.Status = status
		d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: badEng, Policy: v2Policy("")})
		require.Equal(t, policy.DecisionDeny, d.Decision, string(status))
	}
	badEnv := v2Engagement()
	badEnv.Environment = "staging"
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: badEnv, Policy: v2Policy("")})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	badProfile := v2Engagement()
	badProfile.Profile = "mobile"
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: badProfile, Policy: v2Policy("")})
	require.Equal(t, policy.DecisionDeny, d.Decision)
}

func TestEvaluateV2CampaignRuleScopeConstraintAndConstraints(t *testing.T) {
	eng := v2Engagement()
	// Scoped auto_allow rules never match every recon action/target.
	hostRule := v2Policy(`[{"id":"host-scope","action_class":"recon","tool":"nmap_scan","scope_constraint":"10.10.0.0/24","decision":"auto_allow"}]`)
	d := policy.EvaluateV2(policy.ActionContext{
		Tool: "nmap_scan", ActionClass: "recon", Risk: "high",
		TargetHost: "10.10.0.5", Engagement: eng, Policy: hostRule,
	})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "host-scope", d.RuleID)
	// Non-matching and missing target contexts fail closed to the risk fallback.
	for _, target := range []string{"10.20.0.5", "", "app.internal"} {
		d = policy.EvaluateV2(policy.ActionContext{
			Tool: "nmap_scan", ActionClass: "recon", Risk: "high",
			TargetHost: target, Engagement: eng, Policy: hostRule,
		})
		require.Equal(t, policy.DecisionStepUp, d.Decision, target)
		require.Empty(t, d.RuleID, target)
	}
	// Exact host/segment and port-qualified target matching.
	exactHost := v2Policy(`[{"id":"exact-host","scope_constraint":"app.internal","decision":"auto_allow"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "x", ActionClass: "recon", Risk: "high", TargetHost: "APP.INTERNAL", Engagement: eng, Policy: exactHost})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "exact-host", d.RuleID)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "x", ActionClass: "recon", Risk: "high", TargetHost: "app.internal:8443", Engagement: eng, Policy: exactHost})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	segRule := v2Policy(`[{"id":"seg-scope","scope_constraint":"seg-lab","decision":"auto_allow"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "x", ActionClass: "recon", Risk: "high", SegmentID: "seg-lab", Engagement: eng, Policy: segRule})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "seg-scope", d.RuleID)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "x", ActionClass: "recon", Risk: "high", SegmentID: "seg-prod", TargetHost: "10.10.0.5", Engagement: eng, Policy: segRule})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	require.Empty(t, d.RuleID)

	// constraints object: all configured groups must match.
	constraintsRule := v2Policy(`[{"id":"multi","action_class":"recon","constraints":{"hosts":["10.10.0.5"],"cidrs":["10.10.0.0/24"],"segments":["seg-1"]},"decision":"auto_allow"}]`)
	matchCtx := policy.ActionContext{
		Tool: "nmap_scan", ActionClass: "recon", Risk: "high",
		TargetHost: "10.10.0.5:445", SegmentID: "seg-1", Engagement: eng, Policy: constraintsRule,
	}
	d = policy.EvaluateV2(matchCtx)
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	require.Equal(t, "multi", d.RuleID)
	mismatches := []policy.ActionContext{
		func() policy.ActionContext { c := matchCtx; c.TargetHost = "10.10.0.6"; return c }(),
		func() policy.ActionContext { c := matchCtx; c.TargetHost = "10.20.0.5"; return c }(),
		func() policy.ActionContext { c := matchCtx; c.SegmentID = "seg-2"; return c }(),
		func() policy.ActionContext { c := matchCtx; c.SegmentID = ""; return c }(),
		func() policy.ActionContext { c := matchCtx; c.TargetHost = ""; return c }(),
	}
	for _, c := range mismatches {
		d = policy.EvaluateV2(c)
		require.Equal(t, policy.DecisionStepUp, d.Decision, "%+v", c)
		require.Empty(t, d.RuleID, "%+v", c)
	}
	// Both scope_constraint and constraints apply conjunctively.
	both := v2Policy(`[{"id":"both","scope_constraint":"seg-1","constraints":{"hosts":["10.10.0.5"]},"decision":"auto_allow"}]`)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "x", ActionClass: "recon", Risk: "high", TargetHost: "10.10.0.5", SegmentID: "seg-1", Engagement: eng, Policy: both})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "x", ActionClass: "recon", Risk: "high", TargetHost: "10.10.0.5", SegmentID: "seg-2", Engagement: eng, Policy: both})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
}

func TestEvaluateV2EngagementValidityWindow(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	eng := v2Engagement()
	eng.ValidFrom = now.Add(-time.Hour)
	eng.ValidTo = now.Add(time.Hour)
	pol := v2Policy("")
	d := policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: eng, Policy: pol, Now: now})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)

	expired := eng
	expired.ValidTo = now.Add(-time.Second)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: expired, Policy: pol, Now: now})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Contains(t, d.Reason, "validity window")

	notYet := eng
	notYet.ValidFrom = now.Add(time.Second)
	d = policy.EvaluateV2(policy.ActionContext{Tool: "fetch", ActionClass: "recon", Risk: "low", Engagement: notYet, Policy: pol, Now: now})
	require.Equal(t, policy.DecisionDeny, d.Decision)
	require.Contains(t, d.Reason, "validity window")
}
