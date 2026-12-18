package policy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

func TestPolicyM7Constants(t *testing.T) {
	require.Equal(t, "cloud", policy.PackCloud)
	require.Equal(t, "phase3", policy.PackPhase3)
	require.Equal(t, policy.ToolClass("cloud"), policy.ClassCloud)
	require.Equal(t, policy.ToolClass("cloud_osint"), policy.ClassCloudOSINT)
	require.Equal(t, policy.ToolClass("phase3"), policy.ClassPhase3)
	require.Equal(t, policy.ToolClass("windows_native"), policy.ClassWindowsNative)
}

func TestPolicyM7CloudPhase3Gating(t *testing.T) {
	cloudEnabled := riskPolicy()
	cloudEnabled.CloudEnabled = true
	cloudEnabled.LabProfiles = []string{"lab-cloud"}

	phaseEnabled := riskPolicy()
	phaseEnabled.Phase3Enabled = true
	phaseEnabled.LabProfiles = []string{"lab-windows", "lab-isolated"}

	strictCloud := strictPolicy()
	strictCloud.CloudEnabled = true
	strictCloud.LabProfiles = []string{"lab-cloud"}

	strictPhase := strictPolicy()
	strictPhase.Phase3Enabled = true
	strictPhase.LabProfiles = []string{"lab-windows"}

	for _, class := range []policy.ToolClass{policy.ClassCloud, policy.ClassCloudOSINT} {
		t.Run("cloud disabled denies "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
				Name: "cloud_tool", Pack: policy.PackCloud, Class: class,
				Risk: "medium", ApprovalClass: "cloud_read", RequiresApproval: true,
			}, testNow)
			require.Equal(t, policy.DecisionDeny, got.Kind)
			require.Contains(t, got.Reason, "cloud")
		})
		t.Run("cloud enabled requires approval "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), cloudEnabled, policy.ToolMeta{
				Name: "cloud_tool", Pack: policy.PackCloud, Class: class,
				Risk: "medium", ApprovalClass: "cloud_read",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		})
		t.Run("cloud enabled low risk still requires approval "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), cloudEnabled, policy.ToolMeta{
				Name: "cloud_low", Pack: policy.PackCloud, Class: class,
				Risk: "low", ApprovalClass: "recon",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		})
		t.Run("cloud strict requires approval "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), strictCloud, policy.ToolMeta{
				Name: "cloud_strict", Pack: policy.PackCloud, Class: class,
				Risk: "low", ApprovalClass: "recon",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		})
	}

	for _, class := range []policy.ToolClass{policy.ClassPhase3, policy.ClassWindowsNative} {
		t.Run("phase3 disabled denies "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
				Name: "phase3_tool", Pack: policy.PackPhase3, Class: class,
				Risk: "medium", ApprovalClass: "exploit", RequiresApproval: true,
			}, testNow)
			require.Equal(t, policy.DecisionDeny, got.Kind)
			require.Contains(t, got.Reason, "phase3")
		})
		t.Run("phase3 enabled requires approval "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), phaseEnabled, policy.ToolMeta{
				Name: "phase3_tool", Pack: policy.PackPhase3, Class: class,
				Risk: "medium", ApprovalClass: "exploit",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		})
		t.Run("phase3 enabled low risk still requires approval "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), phaseEnabled, policy.ToolMeta{
				Name: "phase3_low", Pack: policy.PackPhase3, Class: class,
				Risk: "low", ApprovalClass: "recon",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		})
		t.Run("phase3 strict requires approval "+string(class), func(t *testing.T) {
			got := policy.Evaluate(activeEngagement(), strictPhase, policy.ToolMeta{
				Name: "phase3_strict", Pack: policy.PackPhase3, Class: class,
				Risk: "low", ApprovalClass: "recon",
			}, testNow)
			require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		})
	}

	// Pack-level gating fails closed even if class metadata is unusual.
	got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
		Name: "cloud_weird", Pack: policy.PackCloud, Class: policy.ClassActive,
		Risk: "low", ApprovalClass: "recon",
	}, testNow)
	require.Equal(t, policy.DecisionDeny, got.Kind)
	got = policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
		Name: "phase3_weird", Pack: policy.PackPhase3, Class: policy.ClassActive,
		Risk: "low", ApprovalClass: "recon",
	}, testNow)
	require.Equal(t, policy.DecisionDeny, got.Kind)
}

func TestPolicyM7PacuCloudWriteLabCloudApproval(t *testing.T) {
	pol := riskPolicy()
	pol.CloudEnabled = true
	pol.LabProfiles = []string{"lab-cloud"}
	meta := policy.ToolMeta{
		Name: "pacu_action", Pack: policy.PackCloud, Class: policy.ClassCloud,
		Risk: "high", ApprovalClass: "cloud_write", ActionKey: "write",
		LabProfile: "lab-cloud", LabOnly: true, NetworkMode: "cloud_lab",
		RequiresApproval: true,
	}
	got := policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)

	// Missing lab-cloud profile denies even if cloud is enabled.
	noLab := pol
	noLab.LabProfiles = []string{"lab-windows"}
	got = policy.Evaluate(activeEngagement(), noLab, meta, testNow)
	require.Equal(t, policy.DecisionDeny, got.Kind)
	require.Contains(t, got.Reason, "lab")

	// Cloud read medium also requires approval when lab-cloud is allowed.
	meta.Risk = "medium"
	meta.ApprovalClass = "cloud_read"
	got = policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)

	// Cloud write is a step-up class even at low risk and without RequiresApproval.
	meta.Risk = "low"
	meta.RequiresApproval = false
	got = policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)
}

func TestPolicyM7CriticalAndStepUpNeverAutoAllow(t *testing.T) {
	for _, class := range []string{
		"c2_listener", "credential_dump", "persistence", "destructive",
		"cloud_write", "l2_poisoning", "pivot_tunnel",
	} {
		got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
			Name: "stepup", Risk: "low", Class: policy.ClassInternal, ApprovalClass: class,
		}, testNow)
		require.Equal(t, policy.DecisionRequireApproval, got.Kind, class)
		require.NotEmpty(t, got.Reason)
	}

	// Critical with valid approval class requires approval in both modes.
	for _, pol := range []domain.EngagementPolicy{riskPolicy(), strictPolicy()} {
		got := policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
			Name: "crit", Risk: "critical", Class: policy.ClassInternal, ApprovalClass: "recon",
		}, testNow)
		require.Equal(t, policy.DecisionRequireApproval, got.Kind)
		// Missing or unknown approval class on critical fails closed with deny.
		got = policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
			Name: "crit-missing", Risk: "critical", Class: policy.ClassInternal,
		}, testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind)
		require.Contains(t, got.Reason, "approval")
		got = policy.Evaluate(activeEngagement(), pol, policy.ToolMeta{
			Name: "crit-unknown", Risk: "critical", Class: policy.ClassInternal, ApprovalClass: "bogus",
		}, testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind)
		require.Contains(t, got.Reason, "approval")
	}

	// Critical still requires approval even if risk_based would otherwise allow class/risk.
	got := policy.Evaluate(activeEngagement(), riskPolicy(), policy.ToolMeta{
		Name: "crit-low-class", Risk: "critical", Class: policy.ClassInternal,
		ApprovalClass: "scan", RequiresApproval: false,
	}, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)
}

func TestPolicyM7LabProfilesAndFailClosed(t *testing.T) {
	pol := riskPolicy()
	pol.Phase3Enabled = true
	pol.LabProfiles = []string{"lab-windows"}

	meta := policy.ToolMeta{
		Name: "rubeus_action", Pack: policy.PackPhase3, Class: policy.ClassPhase3,
		Risk: "medium", ApprovalClass: "exploit",
		LabProfile: "lab-windows", LabOnly: true, NetworkMode: "lab_windows",
	}
	got := policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)

	// Profile mismatch denies.
	meta.LabProfile = "lab-isolated"
	got = policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionDeny, got.Kind)
	require.Contains(t, got.Reason, "lab")
	require.Contains(t, got.Reason, "lab-isolated")

	// LabOnly without resolved profile denies fail-closed.
	meta.LabProfile = ""
	meta.LabOnly = true
	got = policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionDeny, got.Kind)
	require.Contains(t, got.Reason, "lab")

	// Unknown tool lab profile fails closed.
	meta.LabProfile = "lab-home"
	meta.LabOnly = false
	got = policy.Evaluate(activeEngagement(), pol, meta, testNow)
	require.Equal(t, policy.DecisionDeny, got.Kind)

	// Malformed stored profile list fails closed.
	for _, profiles := range [][]string{
		{"lab-home"},
		{"lab-windows", "lab-windows"},
		{"lab-windows "},
	} {
		bad := pol
		bad.LabProfiles = profiles
		got = policy.Evaluate(activeEngagement(), bad, policy.ToolMeta{
			Name: "rubeus_action", Pack: policy.PackPhase3, Class: policy.ClassPhase3,
			Risk: "medium", ApprovalClass: "exploit", LabProfile: "lab-windows", LabOnly: true,
		}, testNow)
		require.Equal(t, policy.DecisionDeny, got.Kind, "%v", profiles)
	}

	// Strict mode still requires approval for enabled lab tools with matching profile.
	strict := strictPolicy()
	strict.Phase3Enabled = true
	strict.LabProfiles = []string{"lab-windows"}
	got = policy.Evaluate(activeEngagement(), strict, policy.ToolMeta{
		Name: "rubeus_action", Pack: policy.PackPhase3, Class: policy.ClassPhase3,
		Risk: "low", ApprovalClass: "exploit", LabProfile: "lab-windows", LabOnly: true,
	}, testNow)
	require.Equal(t, policy.DecisionRequireApproval, got.Kind)
}

func TestPolicyM7EffectiveCloudRate(t *testing.T) {
	def, err := policy.EffectiveCloudRate(domain.CloudSettings{})
	require.NoError(t, err)
	require.Equal(t, domain.CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}, def)

	custom := domain.CloudRatePolicy{RequestsPerMinute: 600, Burst: 100, MaxConcurrent: 16}
	got, err := policy.EffectiveCloudRate(domain.CloudSettings{RateLimit: custom})
	require.NoError(t, err)
	require.Equal(t, custom, got)

	minimum := domain.CloudRatePolicy{RequestsPerMinute: 1, Burst: 1, MaxConcurrent: 1}
	got, err = policy.EffectiveCloudRate(domain.CloudSettings{RateLimit: minimum})
	require.NoError(t, err)
	require.Equal(t, minimum, got)

	for _, bad := range []domain.CloudRatePolicy{
		{RequestsPerMinute: 0, Burst: 10, MaxConcurrent: 2},
		{RequestsPerMinute: 601, Burst: 10, MaxConcurrent: 2},
		{RequestsPerMinute: 60, Burst: 0, MaxConcurrent: 2},
		{RequestsPerMinute: 60, Burst: 101, MaxConcurrent: 2},
		{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 0},
		{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 17},
		{RequestsPerMinute: -1, Burst: 10, MaxConcurrent: 2},
		{RequestsPerMinute: 0, Burst: 0, MaxConcurrent: 2},
	} {
		_, err := policy.EffectiveCloudRate(domain.CloudSettings{RateLimit: bad})
		require.Error(t, err, "%+v", bad)
	}
}
