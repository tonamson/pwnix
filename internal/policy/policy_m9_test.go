package policy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

func TestM9PolicyExtension(t *testing.T) {
	// Packs/classes/approval class constants.
	require.Equal(t, "collection", policy.PackCollection)
	require.Equal(t, "exfiltration", policy.PackExfiltration)
	require.Equal(t, "defense-impairment", policy.PackDefenseImpairment)
	require.Equal(t, "attack-validation", policy.PackAttackValidation)
	require.Equal(t, "impact", policy.PackImpact)
	require.Equal(t, "initial-access", policy.PackInitialAccess)
	require.Equal(t, "apt-campaign", policy.PackAPTCampaign)
	require.Equal(t, policy.ToolClass("collection"), policy.ClassCollection)
	require.Equal(t, policy.ToolClass("exfiltration"), policy.ClassExfiltration)
	require.Equal(t, policy.ToolClass("defense_impairment"), policy.ClassDefenseImpairment)
	require.Equal(t, policy.ToolClass("impact"), policy.ClassImpact)
	require.Equal(t, policy.ToolClass("initial_access"), policy.ClassInitialAccess)
	require.Equal(t, "impact", policy.CampaignActionClassImpact)
	require.Equal(t, "impact_destructive", policy.CampaignActionClassImpactDestructive)

	for _, pack := range []string{
		policy.PackCollection, policy.PackExfiltration, policy.PackDefenseImpairment,
		policy.PackAttackValidation, policy.PackImpact, policy.PackInitialAccess, policy.PackAPTCampaign,
	} {
		require.True(t, policy.ValidPack(pack), pack)
		require.True(t, policy.ValidM9Pack(pack), pack)
	}
	require.False(t, policy.ValidM9Pack("web-mvp"))

	// Approval classes: collection is valid but not dangerous;
	// exfiltration/defense_impairment/impact/initial_access are dangerous.
	require.True(t, policy.ValidApprovalClass(policy.ApprovalClassCollection))
	require.False(t, policy.IsDangerousApprovalClass(policy.ApprovalClassCollection))
	for _, class := range []string{
		policy.ApprovalClassExfiltration, policy.ApprovalClassDefenseImpairment,
		policy.ApprovalClassImpact, policy.ApprovalClassInitialAccess,
	} {
		require.True(t, policy.ValidApprovalClass(class), class)
		require.True(t, policy.IsDangerousApprovalClass(class), class)
	}

	// Default step-up classes append the four M9 step-up classes additively.
	require.ElementsMatch(t, []string{
		"c2_listener", "credential_dump", "persistence", "destructive",
		"cloud_write", "l2_poisoning", "pivot_tunnel",
		"exfiltration", "defense_impairment", "impact", "initial_access",
		"identity_cloud", "kubernetes_access", "endpoint_access", "mobile_dynamic",
	}, domain.DefaultStepUpClasses())
	require.Contains(t, policy.DefaultStepUpClasses(), "crypto_transfer")
	for _, class := range policy.M9DefaultStepUpClasses() {
		require.Contains(t, policy.DefaultStepUpClasses(), class)
	}
	require.ElementsMatch(t, []string{"exfiltration", "defense_impairment", "impact", "initial_access"}, policy.M9DangerousApprovalClasses())

	eng := activeEngagement()
	// risk_based: low-risk collection allows unless RequiresApproval upgrades it.
	collection := policy.ToolMeta{Name: "session_collect", Pack: policy.PackCollection, Class: policy.ClassCollection, Risk: "low", ApprovalClass: policy.ApprovalClassCollection}
	require.Equal(t, policy.DecisionAllow, policy.Evaluate(eng, riskPolicy(), collection, testNow).Kind)
	collectionRequires := collection
	collectionRequires.RequiresApproval = true
	require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, riskPolicy(), collectionRequires, testNow).Kind)
	require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, strictPolicy(), collection, testNow).Kind)
	// Medium-risk collection still requires approval.
	collectionMedium := collection
	collectionMedium.Risk = "medium"
	require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, riskPolicy(), collectionMedium, testNow).Kind)

	// risk_based: exfiltration/defense_impairment/impact/initial_access require approval
	// even at low risk without RequiresApproval; strict also requires approval.
	for _, meta := range []policy.ToolMeta{
		{Name: "exfil_stage", Pack: policy.PackExfiltration, Class: policy.ClassExfiltration, Risk: "low", ApprovalClass: policy.ApprovalClassExfiltration},
		{Name: "defense_impairment", Pack: policy.PackDefenseImpairment, Class: policy.ClassDefenseImpairment, Risk: "low", ApprovalClass: policy.ApprovalClassDefenseImpairment},
		{Name: "impact_simulate", Pack: policy.PackImpact, Class: policy.ClassImpact, Risk: "low", ApprovalClass: policy.ApprovalClassImpact},
		{Name: "phishing_simulate", Pack: policy.PackInitialAccess, Class: policy.ClassInitialAccess, Risk: "low", ApprovalClass: policy.ApprovalClassInitialAccess},
	} {
		require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, riskPolicy(), meta, testNow).Kind, meta.Name)
		require.Equal(t, policy.DecisionRequireApproval, policy.Evaluate(eng, strictPolicy(), meta, testNow).Kind, meta.Name)
	}

	// Pack allowlist denial wins for collection even when class would allow.
	packDenied := riskPolicy()
	packDenied.AllowedPacksTools = []string{policy.PackCVEResearch}
	require.Equal(t, policy.DecisionDeny, policy.Evaluate(eng, packDenied, collection, testNow).Kind)

	// V2 path: new step-up classes always step up even with an auto_allow rule.
	v2eng := v2Engagement()
	v2pol := v2Policy(`[{"id":"allow-all","decision":"auto_allow"}]`)
	for _, class := range []string{"exfiltration", "defense_impairment", "impact", "initial_access"} {
		d := policy.EvaluateV2(policy.ActionContext{
			Tool: "m9", ActionClass: class, Risk: "low", Engagement: v2eng, Policy: v2pol,
		})
		require.Equal(t, policy.DecisionStepUp, d.Decision, class)
		require.Equal(t, class, d.Class, class)
	}
	// collection is not a default step-up class on the v2 path.
	d := policy.EvaluateV2(policy.ActionContext{
		Tool: "session_collect", ActionClass: "collection", Risk: "low", Engagement: v2eng, Policy: v2Policy(""),
	})
	require.Equal(t, policy.DecisionAutoAllow, d.Decision)
	// EvaluateToolV2 uses the same step-up decision for the M9 approval classes.
	dv := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool: "impact_simulate", Pack: policy.PackImpact, ActionClass: "impact", ApprovalClass: "impact",
		Risk: "low", Engagement: v2eng, Policy: v2Policy(""), TargetHost: "172.31.240.10", Now: testNow,
	})
	require.Equal(t, policy.DecisionStepUp, dv.Decision)
}
