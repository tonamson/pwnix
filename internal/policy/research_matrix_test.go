package policy_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func researchTestNow() time.Time {
	return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
}

func researchTestEngagement(env domain.Environment) domain.Engagement {
	now := researchTestNow()
	return domain.Engagement{
		ID: "eng-research", Name: "research matrix", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileResearch, Environment: env, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
	}
}

func researchTestPolicy(mode domain.ApprovalMode, rules, stepUp string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID: "eng-research", ApprovalMode: mode,
		CampaignRulesJSON: rules, StepUpClassesJSON: stepUp,
	}
}

func TestResearchActionMetaMapping(t *testing.T) {
	want := map[string]policy.ResearchActionMeta{
		"source_ingest":        {ActionClass: "source_ingest", Risk: "low"},
		"source_query":         {ActionClass: "source_query", Risk: "low"},
		"source_build":         {ActionClass: "source_build", Risk: "medium"},
		"static_scan":          {ActionClass: "static_scan", Risk: "low"},
		"source_patch_variant": {ActionClass: "source_patch_variant", Risk: "low"},
		"fuzz_run":             {ActionClass: "fuzz_run", Risk: "medium"},
		"experiment_run":       {ActionClass: "experiment_run", Risk: "medium"},
		"oast_listener":        {ActionClass: "oast_listener", Risk: "high", DefaultStepUpClass: "c2_listener"},
		"live_verification":    {ActionClass: "live_verification", Risk: "high", DefaultStepUpClass: "live_verification"},
		"poc_replay":           {ActionClass: "poc_replay", Risk: "high"},
	}
	for action, expected := range want {
		got, ok := policy.ResearchActionMetaFor(action)
		require.True(t, ok, action)
		require.Equal(t, expected, got, action)
	}
	for _, unknown := range []string{"", "unknown_action", "destructive", "cloud_write", "source_ingest_extra"} {
		_, ok := policy.ResearchActionMetaFor(unknown)
		require.False(t, ok, unknown)
		d := policy.EvaluateResearchAction(policy.ActionContext{
			ActionClass: unknown, Risk: "low",
			Engagement: researchTestEngagement(domain.EnvironmentLab),
			Policy:     researchTestPolicy(domain.ApprovalModeRiskBased, "", ""),
		})
		require.Equal(t, policy.DecisionDeny, d.Decision, unknown)
	}
}

func TestResearchActionMatrixClassesEnvironmentScopeAndApprovalMode(t *testing.T) {
	now := researchTestNow()
	basePolicy := researchTestPolicy(domain.ApprovalModeRiskBased, "", "")
	type tc struct {
		name       string
		action     string
		env        domain.Environment
		active     bool
		expired    bool
		mode       domain.ApprovalMode
		rules      string
		stepUp     string
		targetHost string
		want       string
	}
	table := []tc{
		// Low-risk actions: auto in risk_based active in-scope lab/prod, strict -> step_up.
		{name: "source_ingest lab auto", action: "source_ingest", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "source_query prod auto", action: "source_query", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "static_scan prod auto", action: "static_scan", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "source_patch_variant lab auto", action: "source_patch_variant", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "low strict step_up", action: "source_ingest", env: domain.EnvironmentLab, mode: domain.ApprovalModeStrict, want: policy.DecisionStepUp},
		// Medium-risk actions: lab auto, prod step_up, strict step_up.
		{name: "source_build lab auto", action: "source_build", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "source_build prod step_up", action: "source_build", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "fuzz_run lab auto", action: "fuzz_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "fuzz_run prod step_up", action: "fuzz_run", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "experiment_run lab auto", action: "experiment_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionAutoAllow},
		{name: "experiment_run prod step_up", action: "experiment_run", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "medium strict step_up", action: "fuzz_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeStrict, want: policy.DecisionStepUp},
		// High-risk actions: step_up in both environments under risk_based.
		{name: "oast_listener lab default step_up", action: "oast_listener", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "oast_listener prod default step_up", action: "oast_listener", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "live_verification lab default step_up", action: "live_verification", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "live_verification prod default step_up", action: "live_verification", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "poc_replay lab default step_up", action: "poc_replay", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		{name: "poc_replay prod default step_up", action: "poc_replay", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased, want: policy.DecisionStepUp},
		// Campaign rule precedence.
		{name: "deny rule wins over strict", action: "source_query", env: domain.EnvironmentLab, mode: domain.ApprovalModeStrict,
			rules: `[{"id":"deny-low","action_class":"source_query","decision":"deny"}]`, want: policy.DecisionDeny},
		{name: "explicit allow medium prod", action: "fuzz_run", env: domain.EnvironmentProduction, mode: domain.ApprovalModeRiskBased,
			rules: `[{"id":"allow-fuzz","action_class":"fuzz_run","decision":"auto_allow"}]`, want: policy.DecisionAutoAllow},
		{name: "strict beats allow rule", action: "fuzz_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeStrict,
			rules: `[{"id":"allow-fuzz","action_class":"fuzz_run","decision":"auto_allow"}]`, want: policy.DecisionStepUp},
		{name: "oast lab allow rule matches EvaluateV2", action: "oast_listener", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			rules: `[{"id":"allow-oast","action_class":"oast_listener","decision":"auto_allow"}]`, want: policy.DecisionAutoAllow},
		{name: "oast deny rule wins", action: "oast_listener", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			rules: `[{"id":"deny-oast","action_class":"oast_listener","decision":"deny"}]`, want: policy.DecisionDeny},
		{name: "oast step_up rule", action: "oast_listener", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			rules: `[{"id":"step-oast","action_class":"oast_listener","decision":"step_up"}]`, want: policy.DecisionStepUp},
		{name: "scope deny matches exact target", action: "experiment_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			rules:      `[{"id":"deny-host","action_class":"experiment_run","scope_constraint":"app.lab.test","decision":"deny"}]`,
			targetHost: "app.lab.test", want: policy.DecisionDeny},
		{name: "scope deny out of scope falls back", action: "experiment_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			rules:      `[{"id":"deny-host","action_class":"experiment_run","scope_constraint":"app.lab.test","decision":"deny"}]`,
			targetHost: "other.lab.test", want: policy.DecisionAutoAllow},
		{name: "unrelated configured step-up class does not force low step_up", action: "source_query", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			stepUp: `["recon"]`, want: policy.DecisionAutoAllow},
		{name: "configured step-up class forces low step_up", action: "source_query", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			stepUp: `["source_query"]`, want: policy.DecisionStepUp},
		{name: "configured step-up class forces medium step_up in lab", action: "fuzz_run", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			stepUp: `["fuzz_run"]`, want: policy.DecisionStepUp},
		// Engagement status / authorization / malformed policy fail closed.
		{name: "inactive engagement denied", action: "source_query", env: domain.EnvironmentLab, active: true, mode: domain.ApprovalModeRiskBased, want: policy.DecisionDeny},
		{name: "expired authorization denied", action: "source_query", env: domain.EnvironmentLab, expired: true, mode: domain.ApprovalModeRiskBased, want: policy.DecisionDeny},
		{name: "malformed campaign rules denied", action: "source_query", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			rules: `{"not":"array"}`, want: policy.DecisionDeny},
		{name: "malformed step-up classes denied", action: "source_query", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased,
			stepUp: `{"bad":true}`, want: policy.DecisionDeny},
		{name: "unknown approval mode denied", action: "source_query", env: domain.EnvironmentLab, mode: "sometimes", want: policy.DecisionDeny},
		{name: "unknown action denied even low risk", action: "not_a_research_action", env: domain.EnvironmentLab, mode: domain.ApprovalModeRiskBased, want: policy.DecisionDeny},
	}
	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			eng := researchTestEngagement(tt.env)
			if tt.active {
				// inactive engagement sentinel
				eng.Status = domain.EngagementDraft
			}
			if tt.expired {
				eng.ValidTo = now.Add(-time.Minute)
			}
			pol := basePolicy
			pol.ApprovalMode = tt.mode
			pol.CampaignRulesJSON = tt.rules
			pol.StepUpClassesJSON = tt.stepUp
			d := policy.EvaluateResearchAction(policy.ActionContext{
				ActionClass: tt.action, Risk: "low", Engagement: eng, Policy: pol,
				TargetHost: tt.targetHost, Now: now,
			})
			require.Equal(t, tt.want, d.Decision, tt.name)
		})
	}

	// Configured step-up classes extend the default floor and force step_up
	// for the matching low/medium/high research action classes.
	eng := researchTestEngagement(domain.EnvironmentLab)
	lowPol := researchTestPolicy(domain.ApprovalModeRiskBased, "", `["source_query"]`)
	d := policy.EvaluateResearchAction(policy.ActionContext{ActionClass: "source_query", Engagement: eng, Policy: lowPol, Now: now})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	mediumPol := researchTestPolicy(domain.ApprovalModeRiskBased, "", `["fuzz_run"]`)
	d = policy.EvaluateResearchAction(policy.ActionContext{ActionClass: "fuzz_run", Engagement: eng, Policy: mediumPol, Now: now})
	require.Equal(t, policy.DecisionStepUp, d.Decision)
	pol := researchTestPolicy(domain.ApprovalModeRiskBased, "", `["live_verification"]`)
	d = policy.EvaluateResearchAction(policy.ActionContext{ActionClass: "live_verification", Engagement: eng, Policy: pol, Now: now})
	require.Equal(t, policy.DecisionStepUp, d.Decision)

	// oast_listener mapping/precedence matches U1 EvaluateV2 for the same
	// contexts (auto_allow rule, deny rule, strict mode, malformed policy).
	for _, p := range []domain.EngagementPolicy{
		researchTestPolicy(domain.ApprovalModeRiskBased, "", ""),
		researchTestPolicy(domain.ApprovalModeRiskBased, `[{"id":"allow-oast","action_class":"oast_listener","decision":"auto_allow"}]`, ""),
		researchTestPolicy(domain.ApprovalModeRiskBased, `[{"id":"deny-oast","action_class":"oast_listener","decision":"deny"}]`, ""),
		researchTestPolicy(domain.ApprovalModeStrict, "", ""),
		researchTestPolicy(domain.ApprovalModeRiskBased, `{"bad":true}`, ""),
	} {
		got := policy.EvaluateResearchAction(policy.ActionContext{ActionClass: "oast_listener", Engagement: eng, Policy: p, Now: now})
		want := policy.EvaluateV2(policy.ActionContext{ActionClass: "oast_listener", Risk: "high", Engagement: eng, Policy: p, Now: now})
		require.Equal(t, want.Decision, got.Decision)
		require.Equal(t, want.Class, got.Class)
	}
}
