package campaign

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestAutoCampaignProfileHooksFailClosed(t *testing.T) {
	profile := domain.AutonomousAPTProfile{
		Goal:                 "profile hook",
		AllowedActionClasses: []string{domain.APTActionClassStealthEvasion},
		TargetIDs:            []string{"target-1"},
		Budgets: domain.CampaignBudget{
			MaxDurationSeconds: 60, MaxActions: 2, MaxTokens: 100, MaxBytes: 100, MaxHosts: 1,
		},
		RetentionHours: 1,
		KillSwitch:     true,
	}
	require.True(t, AutoCampaignProfileAllowsClass(profile, domain.APTActionClassStealthEvasion))
	require.False(t, AutoCampaignProfileAllowsClass(profile, domain.APTActionClassPersistence))
	require.False(t, AutoCampaignProfileAllowsClass(profile, "not_a_class"))
	require.True(t, AutoCampaignProfileAllowsTarget(profile, "target-1"))
	require.False(t, AutoCampaignProfileAllowsTarget(profile, "target-2"))
	require.False(t, AutoCampaignProfileAllowsTarget(profile, ""))
	invalid := profile
	invalid.KillSwitch = false
	require.False(t, AutoCampaignProfileAllowsClass(invalid, domain.APTActionClassStealthEvasion))
	require.False(t, AutoCampaignProfileAllowsTarget(invalid, "target-1"))
}
