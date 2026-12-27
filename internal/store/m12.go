package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pwnix/internal/domain"
)

func m12Text(s *Store, v string) string { return s.SanitizeText(v) }

func m12ValidateStatus(kind, status string, allowed ...string) error {
	if strings.TrimSpace(status) == "" {
		return errors.New("store: " + kind + " status is required")
	}
	for _, a := range allowed {
		if status == a {
			return nil
		}
	}
	return errors.New("store: " + kind + " invalid status " + status)
}

func (s *Store) CreateAPTImplant(ctx context.Context, in domain.APTImplant) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.TargetID) == "" {
		return errors.New("store: apt implant requires id, engagement_id and target_id")
	}
	if in.Platform == "" || in.Architecture == "" {
		return errors.New("store: apt implant requires platform and architecture")
	}
	if in.Status == "" {
		in.Status = "pending"
	}
	if err := m12ValidateStatus("apt implant", in.Status, "pending", "enrolled", "active", "disconnected", "uninstalled", "revoked"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_implants
		(id, engagement_id, target_id, platform, architecture, builder_image_ref, binary_sha256,
		 config_artifact_id, status, enrolled_at, last_seen_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.TargetID), in.Platform, in.Architecture,
		m12Text(s, in.BuilderImage), m12Text(s, in.BinarySHA256), m12Text(s, in.ConfigArtifact),
		in.Status, formatTimeOrEmpty(in.EnrolledAt), formatTimeOrEmpty(in.LastSeenAt),
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func scanAPTImplant(sc interface{ Scan(...any) error }) (domain.APTImplant, error) {
	var in domain.APTImplant
	var enrolled, lastSeen, created, updated string
	err := sc.Scan(&in.ID, &in.EngagementID, &in.TargetID, &in.Platform, &in.Architecture,
		&in.BuilderImage, &in.BinarySHA256, &in.ConfigArtifact, &in.Status,
		&enrolled, &lastSeen, &created, &updated)
	if err != nil {
		return in, err
	}
	in.EnrolledAt = parseTime(enrolled)
	in.LastSeenAt = parseTime(lastSeen)
	in.CreatedAt = parseTime(created)
	in.UpdatedAt = parseTime(updated)
	return in, nil
}

func (s *Store) GetAPTImplant(ctx context.Context, id string) (*domain.APTImplant, error) {
	in, err := scanAPTImplant(s.db.QueryRowContext(ctx, `SELECT id, engagement_id, target_id, platform, architecture,
		builder_image_ref, binary_sha256, config_artifact_id, status, enrolled_at, last_seen_at, created_at, updated_at
		FROM apt_implants WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &in, nil
}

func (s *Store) UpdateAPTImplantStatus(ctx context.Context, id, status string, at time.Time) error {
	if err := m12ValidateStatus("apt implant", status, "pending", "enrolled", "active", "disconnected", "uninstalled", "revoked"); err != nil {
		return err
	}
	if at.IsZero() {
		at = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_implants SET status=?, last_seen_at=CASE WHEN ?='active' THEN ? ELSE last_seen_at END, updated_at=? WHERE id=?`,
		status, status, formatTime(at), formatTime(at), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateAPTImplantSession(ctx context.Context, in domain.APTImplantSession) error {
	if in.ID == "" || in.ImplantID == "" || in.EngagementID == "" {
		return errors.New("store: apt implant session requires id, implant_id and engagement_id")
	}
	if in.Status == "" {
		in.Status = "open"
	}
	if err := m12ValidateStatus("apt implant session", in.Status, "open", "closed", "expired"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_implant_sessions
		(id, implant_id, engagement_id, session_key_hash, status, sequence_high, last_seen_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		in.ID, in.ImplantID, in.EngagementID, m12Text(s, in.SessionKeyHash), in.Status,
		in.SequenceHigh, formatTimeOrEmpty(in.LastSeenAt), formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetAPTImplantSession(ctx context.Context, id string) (*domain.APTImplantSession, error) {
	var in domain.APTImplantSession
	var lastSeen, created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, implant_id, engagement_id, session_key_hash, status, sequence_high,
		last_seen_at, created_at, updated_at FROM apt_implant_sessions WHERE id=?`, id).
		Scan(&in.ID, &in.ImplantID, &in.EngagementID, &in.SessionKeyHash, &in.Status,
			&in.SequenceHigh, &lastSeen, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	in.LastSeenAt = parseTime(lastSeen)
	in.CreatedAt = parseTime(created)
	in.UpdatedAt = parseTime(updated)
	return &in, nil
}

func (s *Store) CreateAPTPersistenceRecord(ctx context.Context, in domain.APTPersistenceRecord) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.TargetID) == "" || strings.TrimSpace(in.Technique) == "" {
		return errors.New("store: apt persistence record requires id, engagement_id, target_id and technique")
	}
	if in.Status == "" {
		in.Status = "installed"
	}
	if err := m12ValidateStatus("apt persistence", in.Status, "installed", "verified", "removed", "failed"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_persistence_records
		(id, engagement_id, implant_id, target_id, technique, artifact_id, status, installed_at, removed_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.ImplantID), m12Text(s, in.TargetID), m12Text(s, in.Technique),
		m12Text(s, in.ArtifactID), in.Status, formatTimeOrEmpty(in.InstalledAt), formatTimeOrEmpty(in.RemovedAt),
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateAPTExfilJob(ctx context.Context, in domain.APTExfilJob) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.TargetID) == "" || strings.TrimSpace(in.DestinationID) == "" {
		return errors.New("store: apt exfil job requires id, engagement_id, target_id and destination_id")
	}
	if in.Status == "" {
		in.Status = "planned"
	}
	if err := m12ValidateStatus("apt exfil job", in.Status, "planned", "running", "paused", "completed", "failed", "aborted"); err != nil {
		return err
	}
	if in.TotalBytes < 0 || in.ChunkCount < 0 {
		return errors.New("store: apt exfil job totals must be non-negative")
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_exfil_jobs
		(id, engagement_id, run_id, target_id, implant_id, destination_id, status, total_bytes, chunk_count,
		 manifest_sha256, encryption_key_ref, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.RunID), m12Text(s, in.TargetID), m12Text(s, in.ImplantID),
		m12Text(s, in.DestinationID), in.Status, in.TotalBytes, in.ChunkCount,
		m12Text(s, in.ManifestSHA256), m12Text(s, in.EncryptionKeyRef),
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateAPTExfilChunk(ctx context.Context, in domain.APTExfilChunk) error {
	if in.ID == "" || in.JobID == "" || in.SizeBytes <= 0 || strings.TrimSpace(in.SHA256) == "" {
		return errors.New("store: apt exfil chunk requires id, job_id, positive size and sha256")
	}
	if in.ChunkIndex < 0 {
		return errors.New("store: apt exfil chunk index must be non-negative")
	}
	if in.Status == "" {
		in.Status = "pending"
	}
	if err := m12ValidateStatus("apt exfil chunk", in.Status, "pending", "sent", "acked", "failed"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_exfil_chunks
		(id, job_id, chunk_index, size_bytes, sha256, ciphertext_sha256, artifact_id, status, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.JobID, in.ChunkIndex, in.SizeBytes, m12Text(s, in.SHA256),
		m12Text(s, in.CiphertextSHA256), m12Text(s, in.ArtifactID), in.Status,
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListAPTExfilChunks(ctx context.Context, jobID string) ([]domain.APTExfilChunk, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, job_id, chunk_index, size_bytes, sha256, ciphertext_sha256,
		artifact_id, status, created_at, updated_at FROM apt_exfil_chunks WHERE job_id=? ORDER BY chunk_index ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTExfilChunk{}
	for rows.Next() {
		var c domain.APTExfilChunk
		var created, updated string
		if err := rows.Scan(&c.ID, &c.JobID, &c.ChunkIndex, &c.SizeBytes, &c.SHA256,
			&c.CiphertextSHA256, &c.ArtifactID, &c.Status, &created, &updated); err != nil {
			return nil, err
		}
		c.CreatedAt = parseTime(created)
		c.UpdatedAt = parseTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CreateAPTStealthAction(ctx context.Context, in domain.APTStealthAction) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.Action) == "" || in.Class == "" {
		return errors.New("store: apt stealth action requires id, engagement_id, class and action")
	}
	if in.Status == "" {
		in.Status = "planned"
	}
	if err := m12ValidateStatus("apt stealth action", in.Status, "planned", "applied", "reverted", "failed", "skipped"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_stealth_actions
		(id, engagement_id, implant_id, class, action, status, approval_id, artifact_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.ImplantID), in.Class, m12Text(s, in.Action),
		in.Status, m12Text(s, in.ApprovalID), m12Text(s, in.ArtifactID),
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateAPTCampaign(ctx context.Context, in domain.APTCampaign) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.Goal) == "" || strings.TrimSpace(in.ProfileJSON) == "" {
		return errors.New("store: apt campaign requires id, engagement_id, goal and profile_json")
	}
	if in.Status == "" {
		in.Status = "planned"
	}
	if err := m12ValidateStatus("apt campaign", in.Status, "planned", "running", "paused", "stopped", "completed", "failed"); err != nil {
		return err
	}
	if strings.TrimSpace(in.BudgetJSON) == "" {
		in.BudgetJSON = "{}"
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_campaigns
		(id, engagement_id, goal, profile_json, status, budget_json, started_at, stopped_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.Goal), m12Text(s, in.ProfileJSON), in.Status,
		m12Text(s, in.BudgetJSON), formatTimeOrEmpty(in.StartedAt), formatTimeOrEmpty(in.StoppedAt),
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetAPTCampaign(ctx context.Context, id string) (*domain.APTCampaign, error) {
	var c domain.APTCampaign
	var started, stopped, created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, engagement_id, goal, profile_json, status, budget_json,
		started_at, stopped_at, created_at, updated_at FROM apt_campaigns WHERE id=?`, id).
		Scan(&c.ID, &c.EngagementID, &c.Goal, &c.ProfileJSON, &c.Status, &c.BudgetJSON,
			&started, &stopped, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.StartedAt = parseTime(started)
	c.StoppedAt = parseTime(stopped)
	c.CreatedAt = parseTime(created)
	c.UpdatedAt = parseTime(updated)
	return &c, nil
}

func (s *Store) UpdateAPTCampaignStatus(ctx context.Context, id, status string, at time.Time) error {
	if err := m12ValidateStatus("apt campaign", status, "planned", "running", "paused", "stopped", "completed", "failed"); err != nil {
		return err
	}
	if at.IsZero() {
		at = s.nowUTC()
	}
	var started, stopped any
	switch status {
	case "running":
		started = formatTime(at)
	case "stopped", "completed", "failed":
		stopped = formatTime(at)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_campaigns SET status=?,
		started_at=CASE WHEN ? IS NOT NULL THEN ? ELSE started_at END,
		stopped_at=CASE WHEN ? IS NOT NULL THEN ? ELSE stopped_at END,
		updated_at=? WHERE id=?`,
		status, started, started, stopped, stopped, formatTime(at), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateAPTCampaignStep(ctx context.Context, in domain.APTCampaignStep) error {
	if in.ID == "" || in.CampaignID == "" || strings.TrimSpace(in.Kind) == "" {
		return errors.New("store: apt campaign step requires id, campaign_id and kind")
	}
	if in.StepIndex < 0 {
		return errors.New("store: apt campaign step index must be non-negative")
	}
	if in.Status == "" {
		in.Status = "pending"
	}
	if err := m12ValidateStatus("apt campaign step", in.Status, "pending", "running", "waiting_approval", "completed", "failed", "skipped", "stopped"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_campaign_steps
		(id, campaign_id, step_index, kind, status, input_hash, output_hash, approval_id, started_at, ended_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.CampaignID, in.StepIndex, m12Text(s, in.Kind), in.Status,
		m12Text(s, in.InputHash), m12Text(s, in.OutputHash), m12Text(s, in.ApprovalID),
		formatTimeOrEmpty(in.StartedAt), formatTimeOrEmpty(in.EndedAt),
		formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListAPTCampaignSteps(ctx context.Context, campaignID string) ([]domain.APTCampaignStep, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, campaign_id, step_index, kind, status, input_hash, output_hash,
		approval_id, started_at, ended_at, created_at, updated_at FROM apt_campaign_steps WHERE campaign_id=? ORDER BY step_index ASC`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTCampaignStep{}
	for rows.Next() {
		var st domain.APTCampaignStep
		var started, ended, created, updated string
		if err := rows.Scan(&st.ID, &st.CampaignID, &st.StepIndex, &st.Kind, &st.Status,
			&st.InputHash, &st.OutputHash, &st.ApprovalID, &started, &ended, &created, &updated); err != nil {
			return nil, err
		}
		st.StartedAt = parseTime(started)
		st.EndedAt = parseTime(ended)
		st.CreatedAt = parseTime(created)
		st.UpdatedAt = parseTime(updated)
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) CreateAPTVulnRun(ctx context.Context, in domain.APTVulnRun) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.TargetID) == "" {
		return errors.New("store: apt vuln run requires id, engagement_id and target_id")
	}
	if in.Status == "" {
		in.Status = "planned"
	}
	if err := m12ValidateStatus("apt vuln run", in.Status, "planned", "running", "completed", "failed", "stopped"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_vuln_runs
		(id, engagement_id, campaign_id, target_id, status, findings_artifact_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.CampaignID), m12Text(s, in.TargetID), in.Status,
		m12Text(s, in.ArtifactID), formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateAPTExploitCandidate(ctx context.Context, in domain.APTExploitCandidate) error {
	if in.ID == "" || in.EngagementID == "" || in.VulnRunID == "" {
		return errors.New("store: apt exploit candidate requires id, engagement_id and vuln_run_id")
	}
	if in.Status == "" {
		in.Status = "candidate"
	}
	if err := m12ValidateStatus("apt exploit candidate", in.Status, "candidate", "verified", "rejected", "exploited"); err != nil {
		return err
	}
	if in.Confidence < 0 || in.Confidence > 1 {
		return errors.New("store: apt exploit candidate confidence must be in [0,1]")
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_exploit_candidates
		(id, engagement_id, vuln_run_id, finding_id, status, confidence, artifact_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, in.VulnRunID, m12Text(s, in.FindingID), in.Status,
		in.Confidence, m12Text(s, in.ArtifactID), formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateAPTExploitAttempt(ctx context.Context, in domain.APTExploitAttempt) error {
	if in.ID == "" || in.CandidateID == "" || in.EngagementID == "" {
		return errors.New("store: apt exploit attempt requires id, candidate_id and engagement_id")
	}
	if in.Status == "" {
		in.Status = "planned"
	}
	if err := m12ValidateStatus("apt exploit attempt", in.Status, "planned", "succeeded", "failed", "blocked", "skipped"); err != nil {
		return err
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_exploit_attempts
		(id, candidate_id, engagement_id, status, approval_id, artifact_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		in.ID, in.CandidateID, in.EngagementID, in.Status, m12Text(s, in.ApprovalID),
		m12Text(s, in.ArtifactID), formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateAPTTelemetrySource(ctx context.Context, in domain.APTTelemetrySource) error {
	if in.ID == "" || in.EngagementID == "" || strings.TrimSpace(in.Kind) == "" {
		return errors.New("store: apt telemetry source requires id, engagement_id and kind")
	}
	if strings.TrimSpace(in.ConfigJSON) == "" {
		in.ConfigJSON = "{}"
	}
	enabled := 0
	if in.Enabled {
		enabled = 1
	}
	now := s.nowUTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO apt_telemetry_sources
		(id, engagement_id, kind, endpoint, enabled, config_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		in.ID, in.EngagementID, m12Text(s, in.Kind), m12Text(s, in.Endpoint), enabled,
		m12Text(s, in.ConfigJSON), formatTime(in.CreatedAt), formatTime(in.UpdatedAt))
	return mapConstraintErr(err)
}

func scanAPTPersistenceRecord(sc interface{ Scan(...any) error }) (domain.APTPersistenceRecord, error) {
	var r domain.APTPersistenceRecord
	var installedAt, removedAt, createdAt, updatedAt string
	err := sc.Scan(&r.ID, &r.EngagementID, &r.ImplantID, &r.TargetID, &r.Technique,
		&r.ArtifactID, &r.Status, &installedAt, &removedAt, &createdAt, &updatedAt)
	if err != nil {
		return r, err
	}
	r.InstalledAt = parseTime(installedAt)
	r.RemovedAt = parseTime(removedAt)
	r.CreatedAt = parseTime(createdAt)
	r.UpdatedAt = parseTime(updatedAt)
	return r, nil
}

func (s *Store) GetAPTPersistenceRecord(ctx context.Context, id string) (*domain.APTPersistenceRecord, error) {
	r, err := scanAPTPersistenceRecord(s.db.QueryRowContext(ctx, `SELECT id, engagement_id, implant_id, target_id,
		technique, artifact_id, status, installed_at, removed_at, created_at, updated_at
		FROM apt_persistence_records WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListAPTPersistenceRecordsByEngagement(ctx context.Context, engagementID string) ([]domain.APTPersistenceRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, implant_id, target_id, technique, artifact_id,
		status, installed_at, removed_at, created_at, updated_at FROM apt_persistence_records
		WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTPersistenceRecord{}
	for rows.Next() {
		r, err := scanAPTPersistenceRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAPTPersistenceStatus(ctx context.Context, id, status string, installedAt, removedAt time.Time) error {
	if err := m12ValidateStatus("apt persistence", status, "installed", "verified", "removed", "failed"); err != nil {
		return err
	}
	now := s.nowUTC()
	var installed, removed any
	if !installedAt.IsZero() {
		installed = formatTime(installedAt)
	}
	if !removedAt.IsZero() {
		removed = formatTime(removedAt)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_persistence_records SET status=?,
		installed_at=CASE WHEN ? IS NOT NULL THEN ? ELSE installed_at END,
		removed_at=CASE WHEN ? IS NOT NULL THEN ? ELSE removed_at END,
		updated_at=? WHERE id=?`,
		status, installed, installed, removed, removed, formatTime(now), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanAPTExfilJob(sc interface{ Scan(...any) error }) (domain.APTExfilJob, error) {
	var j domain.APTExfilJob
	var created, updated string
	err := sc.Scan(&j.ID, &j.EngagementID, &j.RunID, &j.TargetID, &j.ImplantID, &j.DestinationID,
		&j.Status, &j.TotalBytes, &j.ChunkCount, &j.ManifestSHA256, &j.EncryptionKeyRef, &created, &updated)
	if err != nil {
		return j, err
	}
	j.CreatedAt = parseTime(created)
	j.UpdatedAt = parseTime(updated)
	return j, nil
}

func (s *Store) GetAPTExfilJob(ctx context.Context, id string) (*domain.APTExfilJob, error) {
	j, err := scanAPTExfilJob(s.db.QueryRowContext(ctx, `SELECT id, engagement_id, run_id, target_id, implant_id,
		destination_id, status, total_bytes, chunk_count, manifest_sha256, encryption_key_ref, created_at, updated_at
		FROM apt_exfil_jobs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (s *Store) ListAPTExfilJobsByEngagement(ctx context.Context, engagementID string) ([]domain.APTExfilJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, run_id, target_id, implant_id, destination_id,
		status, total_bytes, chunk_count, manifest_sha256, encryption_key_ref, created_at, updated_at
		FROM apt_exfil_jobs WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTExfilJob{}
	for rows.Next() {
		j, err := scanAPTExfilJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAPTExfilJobProgress(ctx context.Context, id, status string, totalBytes, chunkCount int64, manifestSHA256 string, updatedAt time.Time) error {
	if err := m12ValidateStatus("apt exfil job", status, "planned", "running", "paused", "completed", "failed", "aborted"); err != nil {
		return err
	}
	if totalBytes < 0 || chunkCount < 0 {
		return errors.New("store: apt exfil job totals must be non-negative")
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_exfil_jobs SET status=?, total_bytes=?, chunk_count=?,
		manifest_sha256=?, updated_at=? WHERE id=?`,
		status, totalBytes, chunkCount, m12Text(s, manifestSHA256), formatTime(updatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateAPTExfilChunkStatus(ctx context.Context, id, status, artifactID, ciphertextSHA256 string) error {
	if err := m12ValidateStatus("apt exfil chunk", status, "pending", "sent", "acked", "failed"); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_exfil_chunks SET status=?, artifact_id=COALESCE(NULLIF(?,''),artifact_id),
		ciphertext_sha256=COALESCE(NULLIF(?,''),ciphertext_sha256), updated_at=? WHERE id=?`,
		status, m12Text(s, artifactID), m12Text(s, ciphertextSHA256), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ClearAPTExfilChunkArtifacts(ctx context.Context, jobID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE apt_exfil_chunks SET artifact_id='', status='failed', updated_at=? WHERE job_id=?`,
		formatTime(s.nowUTC()), jobID)
	if err != nil {
		return mapConstraintErr(err)
	}
	_ = res
	return nil
}

func (s *Store) UpdateAPTCampaignBudget(ctx context.Context, id, budgetJSON string, updatedAt time.Time) error {
	if strings.TrimSpace(budgetJSON) == "" {
		budgetJSON = "{}"
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_campaigns SET budget_json=?, updated_at=? WHERE id=?`,
		m12Text(s, budgetJSON), formatTime(updatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateAPTCampaignStepStatus(ctx context.Context, id, status, outputHash, approvalID string) error {
	if err := m12ValidateStatus("apt campaign step", status, "pending", "running", "waiting_approval", "completed", "failed", "skipped", "stopped"); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_campaign_steps SET status=?,
		output_hash=CASE WHEN ?<>'' THEN ? ELSE output_hash END,
		approval_id=CASE WHEN ?<>'' THEN ? ELSE approval_id END,
		updated_at=? WHERE id=?`,
		status, m12Text(s, outputHash), m12Text(s, outputHash), m12Text(s, approvalID), m12Text(s, approvalID), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClaimAPTCampaign atomically claims a planned/paused campaign for execution.
// It returns false when another worker already claimed or changed the row.
func (s *Store) ClaimAPTCampaign(ctx context.Context, id string, expectedUpdatedAt, at time.Time) (bool, error) {
	if strings.TrimSpace(id) == "" || expectedUpdatedAt.IsZero() {
		return false, errors.New("store: apt campaign claim requires id and expected updated_at")
	}
	if at.IsZero() {
		at = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_campaigns SET status='running',
		started_at=CASE WHEN started_at='' THEN ? ELSE started_at END, updated_at=?
		WHERE id=? AND status IN ('planned','paused') AND updated_at=?`,
		formatTime(at), formatTime(at), id, formatTime(expectedUpdatedAt))
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ResumeAPTCampaign atomically claims a paused, crash-interrupted running or
// planned campaign for resume/execution with optimistic updated_at CAS.
func (s *Store) ResumeAPTCampaign(ctx context.Context, id string, expectedUpdatedAt, at time.Time) (bool, error) {
	if strings.TrimSpace(id) == "" || expectedUpdatedAt.IsZero() {
		return false, errors.New("store: apt campaign resume claim requires id and expected updated_at")
	}
	if at.IsZero() {
		at = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_campaigns SET status='running',
		started_at=CASE WHEN started_at='' THEN ? ELSE started_at END, updated_at=?
		WHERE id=? AND status IN ('planned','paused','running') AND updated_at=?`,
		formatTime(at), formatTime(at), id, formatTime(expectedUpdatedAt))
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) GetAPTVulnRun(ctx context.Context, id string) (*domain.APTVulnRun, error) {
	var r domain.APTVulnRun
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, engagement_id, campaign_id, target_id, status,
		findings_artifact_id, created_at, updated_at FROM apt_vuln_runs WHERE id=?`, id).
		Scan(&r.ID, &r.EngagementID, &r.CampaignID, &r.TargetID, &r.Status, &r.ArtifactID, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt = parseTime(created)
	r.UpdatedAt = parseTime(updated)
	return &r, nil
}

func (s *Store) ListAPTVulnRunsByEngagement(ctx context.Context, engagementID string) ([]domain.APTVulnRun, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, campaign_id, target_id, status,
		findings_artifact_id, created_at, updated_at FROM apt_vuln_runs WHERE engagement_id=?
		ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTVulnRun{}
	for rows.Next() {
		var r domain.APTVulnRun
		var created, updated string
		if err := rows.Scan(&r.ID, &r.EngagementID, &r.CampaignID, &r.TargetID, &r.Status,
			&r.ArtifactID, &created, &updated); err != nil {
			return nil, err
		}
		r.CreatedAt = parseTime(created)
		r.UpdatedAt = parseTime(updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAPTVulnRunStatus(ctx context.Context, id, status, artifactID string, updatedAt time.Time) error {
	if err := m12ValidateStatus("apt vuln run", status, "planned", "running", "completed", "failed", "stopped"); err != nil {
		return err
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_vuln_runs SET status=?,
		findings_artifact_id=CASE WHEN ?<>'' THEN ? ELSE findings_artifact_id END,
		updated_at=? WHERE id=?`,
		status, m12Text(s, artifactID), m12Text(s, artifactID), formatTime(updatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetAPTExploitCandidate(ctx context.Context, id string) (*domain.APTExploitCandidate, error) {
	var c domain.APTExploitCandidate
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, engagement_id, vuln_run_id, finding_id, status, confidence,
		artifact_id, created_at, updated_at FROM apt_exploit_candidates WHERE id=?`, id).
		Scan(&c.ID, &c.EngagementID, &c.VulnRunID, &c.FindingID, &c.Status, &c.Confidence, &c.ArtifactID, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.CreatedAt = parseTime(created)
	c.UpdatedAt = parseTime(updated)
	return &c, nil
}

func (s *Store) ListAPTExploitCandidatesByRun(ctx context.Context, vulnRunID string) ([]domain.APTExploitCandidate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, vuln_run_id, finding_id, status, confidence,
		artifact_id, created_at, updated_at FROM apt_exploit_candidates WHERE vuln_run_id=?
		ORDER BY created_at ASC, id ASC`, vulnRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTExploitCandidate{}
	for rows.Next() {
		var c domain.APTExploitCandidate
		var created, updated string
		if err := rows.Scan(&c.ID, &c.EngagementID, &c.VulnRunID, &c.FindingID, &c.Status,
			&c.Confidence, &c.ArtifactID, &created, &updated); err != nil {
			return nil, err
		}
		c.CreatedAt = parseTime(created)
		c.UpdatedAt = parseTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAPTExploitCandidateStatus(ctx context.Context, id, status, artifactID string, confidence float64, updatedAt time.Time) error {
	if err := m12ValidateStatus("apt exploit candidate", status, "candidate", "verified", "rejected", "exploited"); err != nil {
		return err
	}
	if confidence < 0 || confidence > 1 {
		return errors.New("store: apt exploit candidate confidence must be in [0,1]")
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_exploit_candidates SET status=?, confidence=?,
		artifact_id=CASE WHEN ?<>'' THEN ? ELSE artifact_id END, updated_at=? WHERE id=?`,
		status, confidence, m12Text(s, artifactID), m12Text(s, artifactID), formatTime(updatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListAPTCampaignsByEngagement(ctx context.Context, engagementID string) ([]domain.APTCampaign, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, goal, profile_json, status, budget_json,
		started_at, stopped_at, created_at, updated_at FROM apt_campaigns WHERE engagement_id=?
		ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTCampaign{}
	for rows.Next() {
		var c domain.APTCampaign
		var started, stopped, created, updated string
		if err := rows.Scan(&c.ID, &c.EngagementID, &c.Goal, &c.ProfileJSON, &c.Status, &c.BudgetJSON,
			&started, &stopped, &created, &updated); err != nil {
			return nil, err
		}
		c.StartedAt = parseTime(started)
		c.StoppedAt = parseTime(stopped)
		c.CreatedAt = parseTime(created)
		c.UpdatedAt = parseTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListAPTImplantsByEngagement(ctx context.Context, engagementID string) ([]domain.APTImplant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, target_id, platform, architecture,
		builder_image_ref, binary_sha256, config_artifact_id, status, enrolled_at, last_seen_at, created_at, updated_at
		FROM apt_implants WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTImplant{}
	for rows.Next() {
		var in domain.APTImplant
		var enrolled, lastSeen, created, updated string
		if err := rows.Scan(&in.ID, &in.EngagementID, &in.TargetID, &in.Platform, &in.Architecture,
			&in.BuilderImage, &in.BinarySHA256, &in.ConfigArtifact, &in.Status,
			&enrolled, &lastSeen, &created, &updated); err != nil {
			return nil, err
		}
		in.EnrolledAt = parseTime(enrolled)
		in.LastSeenAt = parseTime(lastSeen)
		in.CreatedAt = parseTime(created)
		in.UpdatedAt = parseTime(updated)
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *Store) ListAPTImplantSessionsByEngagement(ctx context.Context, engagementID string) ([]domain.APTImplantSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, implant_id, engagement_id, session_key_hash, status,
		sequence_high, last_seen_at, created_at, updated_at FROM apt_implant_sessions
		WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTImplantSession{}
	for rows.Next() {
		var ss domain.APTImplantSession
		var lastSeen, created, updated string
		if err := rows.Scan(&ss.ID, &ss.ImplantID, &ss.EngagementID, &ss.SessionKeyHash, &ss.Status,
			&ss.SequenceHigh, &lastSeen, &created, &updated); err != nil {
			return nil, err
		}
		ss.LastSeenAt = parseTime(lastSeen)
		ss.CreatedAt = parseTime(created)
		ss.UpdatedAt = parseTime(updated)
		out = append(out, ss)
	}
	return out, rows.Err()
}

func (s *Store) ListAPTStealthActionsByEngagement(ctx context.Context, engagementID string) ([]domain.APTStealthAction, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, implant_id, class, action, status,
		approval_id, artifact_id, created_at, updated_at FROM apt_stealth_actions
		WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTStealthAction{}
	for rows.Next() {
		var a domain.APTStealthAction
		var created, updated string
		if err := rows.Scan(&a.ID, &a.EngagementID, &a.ImplantID, &a.Class, &a.Action, &a.Status,
			&a.ApprovalID, &a.ArtifactID, &created, &updated); err != nil {
			return nil, err
		}
		a.CreatedAt = parseTime(created)
		a.UpdatedAt = parseTime(updated)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetAPTTelemetrySource(ctx context.Context, id string) (*domain.APTTelemetrySource, error) {
	var t domain.APTTelemetrySource
	var enabled int
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id, engagement_id, kind, endpoint, enabled, config_json,
		created_at, updated_at FROM apt_telemetry_sources WHERE id=?`, id).
		Scan(&t.ID, &t.EngagementID, &t.Kind, &t.Endpoint, &enabled, &t.ConfigJSON, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Enabled = enabled == 1
	t.CreatedAt = parseTime(created)
	t.UpdatedAt = parseTime(updated)
	return &t, nil
}

func (s *Store) ListAPTTelemetrySourcesByEngagement(ctx context.Context, engagementID string) ([]domain.APTTelemetrySource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, kind, endpoint, enabled, config_json,
		created_at, updated_at FROM apt_telemetry_sources WHERE engagement_id=?
		ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.APTTelemetrySource{}
	for rows.Next() {
		var t domain.APTTelemetrySource
		var enabled int
		var created, updated string
		if err := rows.Scan(&t.ID, &t.EngagementID, &t.Kind, &t.Endpoint, &enabled, &t.ConfigJSON, &created, &updated); err != nil {
			return nil, err
		}
		t.Enabled = enabled == 1
		t.CreatedAt = parseTime(created)
		t.UpdatedAt = parseTime(updated)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAPTTelemetrySourceEnabled(ctx context.Context, id string, enabled bool, updatedAt time.Time) error {
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	e := 0
	if enabled {
		e = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apt_telemetry_sources SET enabled=?, updated_at=? WHERE id=?`,
		e, formatTime(updatedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
