package policy

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func validM12Profile() domain.AutonomousAPTProfile {
	return domain.AutonomousAPTProfile{
		Goal: "campaign",
		AllowedActionClasses: []string{
			domain.APTActionClassPersistence, domain.APTActionClassStealthEvasion,
			domain.APTActionClassRealExfiltration, domain.APTActionClassAutonomousCampaign,
		},
		TargetIDs:           []string{"target-1"},
		Budgets:             domain.CampaignBudget{MaxDurationSeconds: 600, MaxActions: 10, MaxTokens: 100, MaxBytes: 100, MaxHosts: 1},
		ExfilDestinationIDs: []string{"dest-1"},
		RetentionHours:      24,
		ReportConfig:        domain.ReportConfig{Language: "en"},
		KillSwitch:          true,
	}
}

func TestM12PolicyPackClassesAndApprovalMapping(t *testing.T) {
	require.Equal(t, "autonomous_apt", PackAutonomousAPT)
	require.True(t, ValidM12Pack(PackAutonomousAPT))
	require.False(t, ValidM12Pack(PackPartnerOps))
	classes := M12ToolClasses()
	require.Len(t, classes, 6)
	seen := map[ToolClass]bool{}
	for _, class := range classes {
		require.False(t, seen[class], class)
		seen[class] = true
		approvalClass, ok := M12ApprovalClassForClass(class)
		require.True(t, ok, class)
		require.True(t, ValidApprovalClass(approvalClass), approvalClass)
		require.True(t, IsDangerousApprovalClass(approvalClass), approvalClass)
		require.NotEmpty(t, M12ClassRisk(class))
		require.NoError(t, ValidateM12ToolManifest(PackAutonomousAPT, class, approvalClass, M12ClassRisk(class), true))
	}
	require.Error(t, ValidateM12ToolManifest("wrong", ClassPersistence, ApprovalClassPersistence, "high", true))
	require.Error(t, ValidateM12ToolManifest(PackAutonomousAPT, "unknown", ApprovalClassPersistence, "high", true))
	require.Error(t, ValidateM12ToolManifest(PackAutonomousAPT, ClassPersistence, "scan", "high", true))
	require.Error(t, ValidateM12ToolManifest(PackAutonomousAPT, ClassPersistence, ApprovalClassPersistence, "low", true))
	require.Error(t, ValidateM12ToolManifest(PackAutonomousAPT, ClassPersistence, ApprovalClassPersistence, "high", false))

	// Persistence reuses the existing canonical approval class (no duplicate kind).
	require.Equal(t, "persistence", ApprovalClassPersistence)
	require.Equal(t, ApprovalClassPersistence, M12DangerousApprovalClasses()[0])
	// Step-up and dangerous lists are unique.
	for name, list := range map[string][]string{
		"stepup": M12DefaultStepUpClasses(), "dangerous": M12DangerousApprovalClasses(),
	} {
		got := append([]string(nil), list...)
		sort.Strings(got)
		for i := 1; i < len(got); i++ {
			require.NotEqual(t, got[i-1], got[i], "%s duplicate %s", name, got[i])
		}
		for _, class := range list {
			require.True(t, ValidApprovalClass(class), class)
		}
	}
}

func TestM12AutonomousAutoApprovalRules(t *testing.T) {
	profile := validM12Profile()
	ok, reason := AutonomousAPTAutoApproval(profile, ClassRealExfiltration, false)
	require.True(t, ok, reason)
	ok, _ = AutonomousAPTAutoApproval(profile, ClassAutonomousCampaign, false)
	require.True(t, ok)
	// Class missing from profile is denied.
	ok, reason = AutonomousAPTAutoApproval(profile, ClassExploitResearch, false)
	require.False(t, ok)
	require.Contains(t, reason, "not allowed")
	// Unknown class denied.
	ok, _ = AutonomousAPTAutoApproval(profile, ToolClass("unknown"), false)
	require.False(t, ok)
	// Destructive action is never auto-approved, even with destructive two-key.
	profile.Destructive = true
	profile.TwoKeyRequired = true
	ok, reason = AutonomousAPTAutoApproval(profile, ClassPersistence, true)
	require.False(t, ok)
	require.Contains(t, reason, "explicit two-key")
	// Invalid profile fails closed.
	bad := profile
	bad.KillSwitch = false
	ok, reason = AutonomousAPTAutoApproval(bad, ClassPersistence, false)
	require.False(t, ok)
	require.Contains(t, reason, "profile invalid")
}
