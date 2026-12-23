package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// U6 retention policy bounds. Zero values for the day/count fields disable the
// corresponding cleanup; schedule_enabled controls only the periodic worker
// scheduler and never an explicit operator run.
const (
	MaxRetentionDays      = 3650
	MaxRetentionKeepCount = 100
)

// RetentionPolicy is the operator-configured safe retention policy stored in
// the generic settings table under the "retention_policy" key. All fields are
// required on update; read-only response metadata (updated_at, updated_by,
// last_run) is deliberately absent from this type.
type RetentionPolicy struct {
	ArtifactsOrphanDays int  `json:"artifacts_orphan_days"`
	BackupKeepCount     int  `json:"backup_keep_count"`
	BackupMaxAgeDays    int  `json:"backup_max_age_days"`
	LogsMaxAgeDays      int  `json:"logs_max_age_days"`
	KBPendingDays       int  `json:"kb_pending_days"`
	ReportDays          int  `json:"report_days"`
	ScheduleEnabled     bool `json:"schedule_enabled"`
}

// DefaultRetentionPolicy returns the documented defaults used whenever no
// retention policy has been stored: artifact/orphan cleanup after 30 days,
// keep the newest 7 backups and drop backups/logs older than 30 days; KB
// pending and report pruning are opt-in (disabled at 0); the periodic
// scheduler is enabled.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		ArtifactsOrphanDays: 30,
		BackupKeepCount:     7,
		BackupMaxAgeDays:    30,
		LogsMaxAgeDays:      30,
		KBPendingDays:       0,
		ReportDays:          0,
		ScheduleEnabled:     true,
	}
}

func validateRetentionDays(name string, v int) error {
	if v < 0 {
		return fmt.Errorf("retention policy %s must be non-negative", name)
	}
	if v > MaxRetentionDays {
		return fmt.Errorf("retention policy %s must not exceed %d", name, MaxRetentionDays)
	}
	return nil
}

// Validate checks all retention policy bounds fail-closed.
func (p RetentionPolicy) Validate() error {
	if err := validateRetentionDays("artifacts_orphan_days", p.ArtifactsOrphanDays); err != nil {
		return err
	}
	if p.BackupKeepCount < 0 {
		return errors.New("retention policy backup_keep_count must be non-negative")
	}
	if p.BackupKeepCount > MaxRetentionKeepCount {
		return fmt.Errorf("retention policy backup_keep_count must not exceed %d", MaxRetentionKeepCount)
	}
	if err := validateRetentionDays("backup_max_age_days", p.BackupMaxAgeDays); err != nil {
		return err
	}
	if err := validateRetentionDays("logs_max_age_days", p.LogsMaxAgeDays); err != nil {
		return err
	}
	if err := validateRetentionDays("kb_pending_days", p.KBPendingDays); err != nil {
		return err
	}
	if err := validateRetentionDays("report_days", p.ReportDays); err != nil {
		return err
	}
	return nil
}

// Equal reports whether every policy field matches.
func (p RetentionPolicy) Equal(other RetentionPolicy) bool {
	return p == other
}

// ChangedFields returns the stable, sorted JSON names of policy fields whose
// values differ between p and other.
func (p RetentionPolicy) ChangedFields(other RetentionPolicy) []string {
	out := make([]string, 0, 7)
	if p.ArtifactsOrphanDays != other.ArtifactsOrphanDays {
		out = append(out, "artifacts_orphan_days")
	}
	if p.BackupKeepCount != other.BackupKeepCount {
		out = append(out, "backup_keep_count")
	}
	if p.BackupMaxAgeDays != other.BackupMaxAgeDays {
		out = append(out, "backup_max_age_days")
	}
	if p.KBPendingDays != other.KBPendingDays {
		out = append(out, "kb_pending_days")
	}
	if p.LogsMaxAgeDays != other.LogsMaxAgeDays {
		out = append(out, "logs_max_age_days")
	}
	if p.ReportDays != other.ReportDays {
		out = append(out, "report_days")
	}
	if p.ScheduleEnabled != other.ScheduleEnabled {
		out = append(out, "schedule_enabled")
	}
	return out
}

type retentionPolicyJSON struct {
	ArtifactsOrphanDays *int  `json:"artifacts_orphan_days"`
	BackupKeepCount     *int  `json:"backup_keep_count"`
	BackupMaxAgeDays    *int  `json:"backup_max_age_days"`
	LogsMaxAgeDays      *int  `json:"logs_max_age_days"`
	KBPendingDays       *int  `json:"kb_pending_days"`
	ReportDays          *int  `json:"report_days"`
	ScheduleEnabled     *bool `json:"schedule_enabled"`
}

// DecodeRetentionPolicyJSON strictly decodes a full retention policy update
// body. Unknown fields (including read-only updated_at/updated_by/last_run),
// partial bodies, duplicate trailing JSON and non-integer numeric values are
// rejected. The decoded policy is validated before being returned.
func DecodeRetentionPolicyJSON(data []byte) (RetentionPolicy, error) {
	var zero RetentionPolicy
	if len(bytes.TrimSpace(data)) == 0 {
		return zero, errors.New("retention policy body is required")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw retentionPolicyJSON
	if err := dec.Decode(&raw); err != nil {
		return zero, fmt.Errorf("invalid retention policy JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return zero, errors.New("retention policy body must contain a single JSON object")
	}
	missing := []string{}
	if raw.ArtifactsOrphanDays == nil {
		missing = append(missing, "artifacts_orphan_days")
	}
	if raw.BackupKeepCount == nil {
		missing = append(missing, "backup_keep_count")
	}
	if raw.BackupMaxAgeDays == nil {
		missing = append(missing, "backup_max_age_days")
	}
	if raw.LogsMaxAgeDays == nil {
		missing = append(missing, "logs_max_age_days")
	}
	if raw.KBPendingDays == nil {
		missing = append(missing, "kb_pending_days")
	}
	if raw.ReportDays == nil {
		missing = append(missing, "report_days")
	}
	if raw.ScheduleEnabled == nil {
		missing = append(missing, "schedule_enabled")
	}
	if len(missing) > 0 {
		return zero, fmt.Errorf("retention policy is missing required field(s): %s", strings.Join(missing, ", "))
	}
	p := RetentionPolicy{
		ArtifactsOrphanDays: *raw.ArtifactsOrphanDays,
		BackupKeepCount:     *raw.BackupKeepCount,
		BackupMaxAgeDays:    *raw.BackupMaxAgeDays,
		LogsMaxAgeDays:      *raw.LogsMaxAgeDays,
		KBPendingDays:       *raw.KBPendingDays,
		ReportDays:          *raw.ReportDays,
		ScheduleEnabled:     *raw.ScheduleEnabled,
	}
	if err := p.Validate(); err != nil {
		return zero, err
	}
	return p, nil
}
