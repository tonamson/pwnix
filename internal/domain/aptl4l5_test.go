package domain

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func validAutonomousProfile() AutonomousAPTProfile {
	return AutonomousAPTProfile{
		Goal: "validate assigned target exposure",
		AllowedActionClasses: []string{
			APTActionClassPersistence, APTActionClassStealthEvasion,
			APTActionClassRealExfiltration, APTActionClassAutonomousCampaign,
		},
		TargetIDs: []string{"target-1", "target-2"},
		Budgets: CampaignBudget{
			MaxDurationSeconds: 3600, MaxActions: 100, MaxTokens: 10000,
			MaxBytes: 1 << 20, MaxHosts: 2,
		},
		Destructive:         false,
		TwoKeyRequired:      false,
		ExfilDestinationIDs: []string{"dest-1"},
		RetentionHours:      24,
		ReportConfig:        ReportConfig{Language: "en", IncludeTechnical: true, IncludeDev: true, Profiles: []string{"technical", "dev"}},
		KillSwitch:          true,
	}
}

func TestAutonomousAPTProfileValidateAndStrictDecode(t *testing.T) {
	p := validAutonomousProfile()
	require.NoError(t, p.Validate())
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	decoded, err := DecodeAutonomousAPTProfile(raw)
	require.NoError(t, err)
	require.Equal(t, p, decoded)

	// Strict decode rejects unknown fields, trailing data, empty and oversize input.
	_, err = DecodeAutonomousAPTProfile([]byte(`{"goal":"x","unknown":1}`))
	require.ErrorContains(t, err, "unknown field")
	_, err = DecodeAutonomousAPTProfile(append(append([]byte{}, raw...), []byte(`{"extra":true}`)...))
	require.Error(t, err)
	_, err = DecodeAutonomousAPTProfile(nil)
	require.Error(t, err)
	_, err = DecodeAutonomousAPTProfile([]byte(`{"goal":"` + strings.Repeat("a", maxAutonomousAPTProfileJSONBytes+1) + `"}`))
	require.ErrorContains(t, err, "exceeds bound")

	// Empty goal and control characters fail closed.
	p = validAutonomousProfile()
	p.Goal = "   "
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Goal = "bad\nline"
	require.Error(t, p.Validate())

	// Unknown/duplicate action classes.
	p = validAutonomousProfile()
	p.AllowedActionClasses = []string{"unknown_class"}
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.AllowedActionClasses = append(p.AllowedActionClasses, APTActionClassPersistence)
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.AllowedActionClasses = nil
	require.Error(t, p.Validate())

	// Bad target IDs: empty, duplicate, whitespace/control.
	p = validAutonomousProfile()
	p.TargetIDs = nil
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.TargetIDs = []string{"target-1", "target-1"}
	require.Error(t, p.Validate())
	for _, bad := range []string{"", " target-1", "target 1", "target/1", strings.Repeat("a", 129)} {
		p = validAutonomousProfile()
		p.TargetIDs = []string{bad}
		require.Error(t, p.Validate(), bad)
	}

	// Budget bounds fail closed for every field.
	p = validAutonomousProfile()
	p.Budgets.MaxDurationSeconds = 0
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Budgets.MaxDurationSeconds = maxAutonomousAPTBudgetDuration + 1
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Budgets.MaxActions = 0
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Budgets.MaxTokens = -1
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Budgets.MaxBytes = maxAutonomousAPTBudgetBytes + 1
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Budgets.MaxHosts = 0
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.Budgets.MaxHosts = maxAutonomousAPTBudgetHosts + 1
	require.Error(t, p.Validate())

	// Destructive requires two-key and never auto-approves (profile semantics).
	p = validAutonomousProfile()
	p.Destructive = true
	require.Error(t, p.Validate())
	p.TwoKeyRequired = true
	require.NoError(t, p.Validate())

	// Real exfiltration requires explicit destination IDs; bad destinations fail.
	p = validAutonomousProfile()
	p.ExfilDestinationIDs = nil
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.ExfilDestinationIDs = []string{"bad destination"}
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.ExfilDestinationIDs = []string{"dest-1", "dest-1"}
	require.Error(t, p.Validate())

	// Retention and report config bounds.
	p = validAutonomousProfile()
	p.RetentionHours = 0
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.RetentionHours = maxAutonomousAPTRetentionHours + 1
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.ReportConfig.Language = "fr"
	require.Error(t, p.Validate())
	p = validAutonomousProfile()
	p.ReportConfig.Profiles = []string{"technical", "technical"}
	require.Error(t, p.Validate())

	// Kill switch is mandatory.
	p = validAutonomousProfile()
	p.KillSwitch = false
	require.Error(t, p.Validate())
}

func TestAutonomousAPTProfileEngagementIntegrationAndNoLabProfile(t *testing.T) {
	p := validAutonomousProfile()
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	eng := Engagement{ID: "eng-m12", Environment: EnvironmentProduction}
	got, err := eng.ValidateAutonomousAPTProfileJSON(raw)
	require.NoError(t, err)
	require.Equal(t, p, got)
	lab := Engagement{ID: "eng-lab", Environment: EnvironmentLab}
	_, err = lab.ValidateAutonomousAPTProfileJSON(raw)
	require.ErrorContains(t, err, "lab")
	// M12 is a profile JSON authorization, never a new engagement profile enum.
	require.False(t, EngagementProfile("autonomous_apt").Valid())
}
