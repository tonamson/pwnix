package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRetentionPolicyDefaultsAndValidation(t *testing.T) {
	def := DefaultRetentionPolicy()
	require.Equal(t, 30, def.ArtifactsOrphanDays)
	require.Equal(t, 7, def.BackupKeepCount)
	require.Equal(t, 30, def.BackupMaxAgeDays)
	require.Equal(t, 30, def.LogsMaxAgeDays)
	require.Equal(t, 0, def.KBPendingDays)
	require.Equal(t, 0, def.ReportDays)
	require.True(t, def.ScheduleEnabled)
	require.NoError(t, def.Validate())

	max := RetentionPolicy{
		ArtifactsOrphanDays: MaxRetentionDays, BackupKeepCount: MaxRetentionKeepCount,
		BackupMaxAgeDays: MaxRetentionDays, LogsMaxAgeDays: MaxRetentionDays,
		KBPendingDays: MaxRetentionDays, ReportDays: MaxRetentionDays, ScheduleEnabled: false,
	}
	require.NoError(t, max.Validate())

	for _, mutate := range []func(*RetentionPolicy){
		func(p *RetentionPolicy) { p.ArtifactsOrphanDays = -1 },
		func(p *RetentionPolicy) { p.ArtifactsOrphanDays = MaxRetentionDays + 1 },
		func(p *RetentionPolicy) { p.BackupKeepCount = -1 },
		func(p *RetentionPolicy) { p.BackupKeepCount = MaxRetentionKeepCount + 1 },
		func(p *RetentionPolicy) { p.BackupMaxAgeDays = -1 },
		func(p *RetentionPolicy) { p.BackupMaxAgeDays = MaxRetentionDays + 1 },
		func(p *RetentionPolicy) { p.LogsMaxAgeDays = -1 },
		func(p *RetentionPolicy) { p.LogsMaxAgeDays = MaxRetentionDays + 1 },
		func(p *RetentionPolicy) { p.KBPendingDays = -1 },
		func(p *RetentionPolicy) { p.KBPendingDays = MaxRetentionDays + 1 },
		func(p *RetentionPolicy) { p.ReportDays = -1 },
		func(p *RetentionPolicy) { p.ReportDays = MaxRetentionDays + 1 },
	} {
		p := def
		mutate(&p)
		require.Error(t, p.Validate(), "%+v", p)
	}
}

func TestDecodeRetentionPolicyJSONStrict(t *testing.T) {
	valid := `{"artifacts_orphan_days":10,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":false}`
	p, err := DecodeRetentionPolicyJSON([]byte(valid))
	require.NoError(t, err)
	require.Equal(t, RetentionPolicy{
		ArtifactsOrphanDays: 10, BackupKeepCount: 3, BackupMaxAgeDays: 20,
		LogsMaxAgeDays: 15, KBPendingDays: 5, ReportDays: 7, ScheduleEnabled: false,
	}, p)

	invalid := []string{
		``,
		`null`,
		`[]`,
		`{"artifacts_orphan_days":10}`,
		`{"artifacts_orphan_days":10,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true,"unknown":1}`,
		`{"artifacts_orphan_days":10,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true,"updated_at":"2026-01-01T00:00:00Z"}`,
		`{"artifacts_orphan_days":10,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true,"updated_by":"operator"}`,
		`{"artifacts_orphan_days":10,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true,"last_run":null}`,
		`{"artifacts_orphan_days":-1,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":3651,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":10,"backup_keep_count":101,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":10.5,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":true}`,
		`{"artifacts_orphan_days":10,"backup_keep_count":3,"backup_max_age_days":20,"logs_max_age_days":15,"kb_pending_days":5,"report_days":7,"schedule_enabled":"true"}`,
		valid + `{}`,
		valid + valid,
	}
	for _, raw := range invalid {
		_, err := DecodeRetentionPolicyJSON([]byte(raw))
		require.Error(t, err, "raw %q", raw)
	}
}

func TestRetentionPolicyChangedFields(t *testing.T) {
	def := DefaultRetentionPolicy()
	changed := def
	changed.ReportDays = 14
	changed.ScheduleEnabled = false
	require.Equal(t, []string{"report_days", "schedule_enabled"}, def.ChangedFields(changed))
	require.Empty(t, def.ChangedFields(def))
}
