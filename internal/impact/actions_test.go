package impact_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/impact"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
)

func TestImpactDefaults(t *testing.T) {
	actions := impact.Actions()
	require.Len(t, actions, 8)
	seen := map[string]impact.Action{}
	var nonDestructive, destructive []string
	for _, a := range actions {
		require.NotEmpty(t, a.Name)
		require.NotEmpty(t, a.TechniqueIDs)
		require.NotEmpty(t, a.LinuxCommand)
		require.NotEmpty(t, a.WindowsCommand)
		require.NotEmpty(t, a.TargetKind)
		for _, id := range a.TechniqueIDs {
			require.True(t, domain.ValidAttackTechniqueID(id), id)
			_, ok := playbooks.LookupTechnique(id)
			require.True(t, ok, "technique %s must be recorded-able", id)
		}
		require.False(t, seen[a.Name].Name != "", "duplicate action %s", a.Name)
		seen[a.Name] = a
		if a.Destructive {
			destructive = append(destructive, a.Name)
		} else {
			nonDestructive = append(nonDestructive, a.Name)
		}
	}
	require.ElementsMatch(t, []string{"canary_create", "canary_modify", "config_toggle_restore", "detection_time"}, nonDestructive)
	require.ElementsMatch(t, []string{"canary_encrypt_restore", "canary_delete_restore", "service_stop_restart", "deface_marker"}, destructive)
	for _, forbidden := range []string{"wiper", "ransomware", "dos", "http_flood", "process_kill"} {
		_, ok := impact.LookupAction(forbidden)
		require.False(t, ok, forbidden)
	}
	require.Len(t, impact.Actions(), 8)

	// Fixed command template substitution and placeholder rejection.
	argv, err := impact.RenderCommand(seen["canary_create"].LinuxCommand, "/tmp/rt-impact/file.bin")
	require.NoError(t, err)
	joined := strings.Join(argv, " ")
	require.Contains(t, joined, "/tmp/rt-impact/file.bin")
	require.NotContains(t, joined, impact.TargetPathPlaceholder)
	_, err = impact.RenderCommand(nil, "/tmp/rt-impact/file.bin")
	require.Error(t, err)

	// Path validation rejections.
	valid, err := impact.ValidateTargetPath("linux", "/tmp/rt-impact/canary/one.bin")
	require.NoError(t, err)
	require.Equal(t, "/tmp/rt-impact/canary/one.bin", valid)
	for _, bad := range []string{
		"", "relative.bin", "/etc/passwd", "/tmp/rt-impact/../etc/passwd",
		"/tmp/rt-impact/", "/tmp/rt-impact/dir/", "/tmp/rt-impact/a\x00b",
		"/tmp/rt-impact/a\nb", "/tmp/rt-impact/a//b", "/tmp/rt-impact/" + strings.Repeat("a", 520),
	} {
		_, err := impact.ValidateTargetPath("linux", bad)
		require.Error(t, err, bad)
	}
	win, err := impact.ValidateTargetPath("windows", `C:\ProgramData\rt\impact\canary\one.bin`)
	require.NoError(t, err)
	require.Equal(t, `C:\ProgramData\rt\impact\canary\one.bin`, win)
	for _, bad := range []string{
		`C:\Windows\Temp\x.bin`, `C:\ProgramData\rt\impact\`, `C:\ProgramData\rt\impact\..\..\x`,
		`C:\ProgramData\rt\impact\a/b`, `relative\x`,
	} {
		_, err := impact.ValidateTargetPath("windows", bad)
		require.Error(t, err, bad)
	}
	_, err = impact.ValidateTargetPath("solaris", "/tmp/rt-impact/x")
	require.Error(t, err)

	// Policy-only: impact class is dangerous/step-up; campaign action classes present.
	require.True(t, policy.IsDangerousApprovalClass(policy.ApprovalClassImpact))
	require.Contains(t, domain.DefaultStepUpClasses(), policy.ApprovalClassImpact)
	require.Equal(t, "impact", policy.CampaignActionClassImpact)
	require.Equal(t, "impact_destructive", policy.CampaignActionClassImpactDestructive)
}
