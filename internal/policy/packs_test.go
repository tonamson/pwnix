package policy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

func TestEvaluatePacksConstantsAndApprovalMatrix(t *testing.T) {
	require.Equal(t, "apt-internal", policy.PackAPTInternal)
	require.Equal(t, "web-phase2", policy.PackWebPhase2)
	require.Equal(t, "curated-data", policy.PackCuratedData)
	require.Equal(t, policy.ToolClass("apt"), policy.ClassAPT)

	t.Run("class apt always requires approval under risk_based and strict", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			risk string
			pol  domain.EngagementPolicy
		}{
			{"risk_based low", "low", riskPolicy()},
			{"risk_based medium", "medium", riskPolicy()},
			{"risk_based high", "high", riskPolicy()},
			{"risk_based critical", "critical", riskPolicy()},
			{"strict low", "low", strictPolicy()},
			{"strict medium", "medium", strictPolicy()},
			{"strict high", "high", strictPolicy()},
			{"strict critical", "critical", strictPolicy()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				meta := policy.ToolMeta{
					Name: "nmap_scan", Pack: policy.PackAPTInternal, Class: policy.ClassAPT,
					Risk: tc.risk, NetworkMode: "gateway", RequiresApproval: true,
					ApprovalClass: "scan",
				}
				got := policy.Evaluate(activeEngagement(), tc.pol, meta, testNow)
				require.Equal(t, policy.DecisionRequireApproval, got.Kind)
				require.NotEmpty(t, got.Reason)
			})
		}
	})

	t.Run("critical risk always requires approval", func(t *testing.T) {
		for _, pol := range []domain.EngagementPolicy{riskPolicy(), strictPolicy()} {
			got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
				Name: "crit_tool", Risk: "critical", Class: policy.ClassInternal, ApprovalClass: "recon",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		}
	})

	t.Run("dangerous approval classes always require approval", func(t *testing.T) {
		for _, class := range []string{
			"credential_access", "credential_dump", "remote_exec", "adcs_abuse",
			"kerberos_abuse", "ad_graph", "cloud_write", "c2_listener",
			"persistence", "destructive", "l2_poisoning", "pivot_tunnel",
		} {
			for _, pol := range []domain.EngagementPolicy{riskPolicy(), strictPolicy()} {
				got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
					Name: "danger_tool", Risk: "low", Class: policy.ClassInternal,
					ApprovalClass: class,
				}, testNow)
				require.Equal(t, policy.DecisionRequireApproval, got.Kind, class)
			}
		}
		got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
			Name: "safe_tool", Risk: "low", Class: policy.ClassInternal, ApprovalClass: "recon",
		}, testNow)
		require.Equal(t, policy.DecisionAllow, got.Kind)
	})

	t.Run("unknown risk denied in both modes", func(t *testing.T) {
		for _, pol := range []domain.EngagementPolicy{riskPolicy(), strictPolicy()} {
			got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
				Name: "mystery", Risk: "mystery", Class: policy.ClassInternal,
			}, testNow)
			require.Equal(t, policy.DecisionDeny, got.Kind)
			require.Contains(t, got.Reason, "unknown risk")
		}
	})

	t.Run("unknown approval mode denied", func(t *testing.T) {
		pol := riskPolicy()
		pol.ApprovalMode = "yolo"
		got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
			Name: "case_add", Risk: "low", Class: policy.ClassInternal,
		}, testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind)
	})

	t.Run("pack allowlist denial wins over apt/critical/dangerous approval requirements", func(t *testing.T) {
		pol := riskPolicy()
		pol.AllowedPacksTools = []string{"web-mvp"}
		got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
			Name: "nmap_scan", Pack: policy.PackAPTInternal, Class: policy.ClassAPT,
			Risk: "critical", RequiresApproval: true, ApprovalClass: "remote_exec",
		}, testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind)
		require.Contains(t, got.Reason, "not in allowed")
	})

	t.Run("required approval upgrades allow but not deny", func(t *testing.T) {
		got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
			Name: "case_add", Risk: "low", Class: policy.ClassInternal, RequiresApproval: true,
		}, testNow)
		require.Equal(t, policy.DecisionRequireApproval, got.Kind)

		got = policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
			Name: "passive_lookup", Risk: "low", Class: policy.ClassPassive, RequiresApproval: true,
		}, testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind)
	})
}
