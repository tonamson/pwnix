package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pwnix/internal/domain"
)

func (s *Store) GetTorSettings(ctx context.Context) (domain.TorSettings, error) {
	var t domain.TorSettings
	var enabled, controlEnabled int
	var updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT enabled, socks_port, dns_port, control_port, control_enabled,
		control_password_encrypted, bridge_transport, bridges_encrypted, bootstrap_timeout_seconds,
		max_retry_attempts, retry_base_ms, retry_max_ms, rotation_strategy, request_timeout_seconds,
		oast_mode, updated_at, updated_by FROM tor_settings WHERE id=1`).Scan(
		&enabled, &t.SocksPort, &t.DNSPort, &t.ControlPort, &controlEnabled,
		&t.ControlPasswordEncrypted, &t.BridgeTransport, &t.BridgesEncrypted,
		&t.BootstrapTimeoutSeconds, &t.MaxRetryAttempts, &t.RetryBaseMS, &t.RetryMaxMS,
		&t.RotationStrategy, &t.RequestTimeoutSeconds, &t.OASTMode, &updatedAt, &t.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.TorSettings{}, ErrNotFound
	}
	if err != nil {
		return domain.TorSettings{}, err
	}
	t.Enabled = enabled != 0
	t.ControlEnabled = controlEnabled != 0
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) UpsertTorSettings(ctx context.Context, t domain.TorSettings) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if t.ControlPasswordEncrypted == nil {
		t.ControlPasswordEncrypted = []byte{}
	}
	if t.BridgesEncrypted == nil {
		t.BridgesEncrypted = []byte{}
	}
	t.UpdatedBy = s.SanitizeText(t.UpdatedBy)
	t.BridgeTransport = s.SanitizeText(t.BridgeTransport)
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = time.Now().UTC()
	}
	enabled, controlEnabled := 0, 0
	if t.Enabled {
		enabled = 1
	}
	if t.ControlEnabled {
		controlEnabled = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tor_settings (id, enabled, socks_port, dns_port, control_port,
		control_enabled, control_password_encrypted, bridge_transport, bridges_encrypted,
		bootstrap_timeout_seconds, max_retry_attempts, retry_base_ms, retry_max_ms, rotation_strategy,
		request_timeout_seconds, oast_mode, updated_at, updated_by)
		VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, socks_port=excluded.socks_port,
		dns_port=excluded.dns_port, control_port=excluded.control_port, control_enabled=excluded.control_enabled,
		control_password_encrypted=excluded.control_password_encrypted, bridge_transport=excluded.bridge_transport,
		bridges_encrypted=excluded.bridges_encrypted, bootstrap_timeout_seconds=excluded.bootstrap_timeout_seconds,
		max_retry_attempts=excluded.max_retry_attempts, retry_base_ms=excluded.retry_base_ms,
		retry_max_ms=excluded.retry_max_ms, rotation_strategy=excluded.rotation_strategy,
		request_timeout_seconds=excluded.request_timeout_seconds, oast_mode=excluded.oast_mode,
		updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		enabled, t.SocksPort, t.DNSPort, t.ControlPort, controlEnabled, t.ControlPasswordEncrypted,
		t.BridgeTransport, t.BridgesEncrypted, t.BootstrapTimeoutSeconds, t.MaxRetryAttempts,
		t.RetryBaseMS, t.RetryMaxMS, t.RotationStrategy, t.RequestTimeoutSeconds, t.OASTMode,
		formatTime(t.UpdatedAt.UTC()), t.UpdatedBy)
	return mapConstraintErr(err)
}

func (s *Store) GetTorProfile(ctx context.Context, engagementID string) (*domain.TorProfile, error) {
	var p domain.TorProfile
	var enabled int
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT engagement_id, enabled, socks_username, socks_password_encrypted,
		circuit_generation, exit_fingerprint_hash, last_bootstrap_percent, last_proof_at, created_at, updated_at
		FROM tor_profiles WHERE engagement_id=?`, engagementID).Scan(
		&p.EngagementID, &enabled, &p.SocksUsername, &p.SocksPasswordEncrypted,
		&p.CircuitGeneration, &p.ExitFingerprintHash, &p.LastBootstrapPercent, &p.LastProofAt, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Enabled = enabled != 0
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return &p, nil
}

func (s *Store) UpsertTorProfile(ctx context.Context, p domain.TorProfile) error {
	if p.EngagementID == "" || p.SocksUsername == "" {
		return errors.New("store: tor profile requires engagement_id and socks_username")
	}
	p.SocksUsername = s.SanitizeText(p.SocksUsername)
	p.ExitFingerprintHash = s.SanitizeText(p.ExitFingerprintHash)
	enabled := 0
	if p.Enabled {
		enabled = 1
	}
	if p.SocksPasswordEncrypted == nil {
		p.SocksPasswordEncrypted = []byte{}
	}
	now := s.nowUTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tor_profiles (engagement_id, enabled, socks_username,
		socks_password_encrypted, circuit_generation, exit_fingerprint_hash, last_bootstrap_percent,
		last_proof_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id) DO UPDATE SET enabled=excluded.enabled, socks_username=excluded.socks_username,
		socks_password_encrypted=excluded.socks_password_encrypted, circuit_generation=excluded.circuit_generation,
		exit_fingerprint_hash=excluded.exit_fingerprint_hash, last_bootstrap_percent=excluded.last_bootstrap_percent,
		last_proof_at=excluded.last_proof_at, updated_at=excluded.updated_at`,
		p.EngagementID, enabled, p.SocksUsername, p.SocksPasswordEncrypted, p.CircuitGeneration,
		p.ExitFingerprintHash, p.LastBootstrapPercent, p.LastProofAt, formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanPartnerEngagement(sc interface{ Scan(...any) error }) (domain.PartnerEngagement, error) {
	var p domain.PartnerEngagement
	var targetKind, telemetry, egress string
	var createdAt, updatedAt string
	err := sc.Scan(&p.EngagementID, &p.PartnerName, &targetKind, &p.AuthorizationRecordArtifactID,
		&p.PartnerContact, &telemetry, &egress, &p.JumpHostEndpoint, &p.JumpHostCredentialRef,
		&p.SourceMaxTotalBytes, &p.SourceChunkBytes, &p.SourceMaxFiles, &p.RetentionDays,
		&p.FlagFingerprintSalt, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.TargetKind = domain.TargetKind(targetKind)
	p.BlueTeamTelemetry = domain.BlueTeamTelemetryMode(telemetry)
	p.EgressMode = domain.PartnerEgressMode(egress)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

const partnerEngagementCols = `engagement_id, partner_name, target_kind, authorization_record_artifact_id,
	partner_contact, blue_team_telemetry, egress_mode, jump_host_endpoint, jump_host_credential_ref,
	source_max_total_bytes, source_chunk_bytes, source_max_files, retention_days,
	flag_fingerprint_salt, created_at, updated_at`

func (s *Store) UpsertPartnerEngagement(ctx context.Context, p domain.PartnerEngagement) error {
	if p.EngagementID == "" || p.PartnerName == "" || len(p.FlagFingerprintSalt) != 32 {
		return errors.New("store: partner engagement requires engagement_id, partner_name and 32-byte salt")
	}
	p.PartnerName = s.SanitizeText(p.PartnerName)
	p.AuthorizationRecordArtifactID = s.SanitizeText(p.AuthorizationRecordArtifactID)
	p.PartnerContact = s.SanitizeText(p.PartnerContact)
	p.JumpHostEndpoint = s.SanitizeText(p.JumpHostEndpoint)
	p.JumpHostCredentialRef = s.SanitizeText(p.JumpHostCredentialRef)
	now := s.nowUTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_engagements (`+partnerEngagementCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id) DO UPDATE SET partner_name=excluded.partner_name,
		target_kind=excluded.target_kind, authorization_record_artifact_id=excluded.authorization_record_artifact_id,
		partner_contact=excluded.partner_contact, blue_team_telemetry=excluded.blue_team_telemetry,
		egress_mode=excluded.egress_mode, jump_host_endpoint=excluded.jump_host_endpoint,
		jump_host_credential_ref=excluded.jump_host_credential_ref,
		source_max_total_bytes=excluded.source_max_total_bytes, source_chunk_bytes=excluded.source_chunk_bytes,
		source_max_files=excluded.source_max_files, retention_days=excluded.retention_days,
		flag_fingerprint_salt=excluded.flag_fingerprint_salt, updated_at=excluded.updated_at`,
		p.EngagementID, p.PartnerName, string(p.TargetKind), p.AuthorizationRecordArtifactID,
		p.PartnerContact, string(p.BlueTeamTelemetry), string(p.EgressMode), p.JumpHostEndpoint,
		p.JumpHostCredentialRef, p.SourceMaxTotalBytes, p.SourceChunkBytes, p.SourceMaxFiles,
		p.RetentionDays, p.FlagFingerprintSalt, formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetPartnerEngagement(ctx context.Context, engagementID string) (*domain.PartnerEngagement, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+partnerEngagementCols+` FROM partner_engagements WHERE engagement_id=?`, engagementID)
	p, err := scanPartnerEngagement(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

const partnerTargetCols = `id, engagement_id, label, kind, endpoint, port, protocol, fingerprint_kind,
	expected_fingerprint, scope_rule_id, credential_ref, platform_target_id, created_at`

func scanPartnerTarget(sc interface{ Scan(...any) error }) (domain.PartnerTarget, error) {
	var t domain.PartnerTarget
	var createdAt string
	err := sc.Scan(&t.ID, &t.EngagementID, &t.Label, &t.Kind, &t.Endpoint, &t.Port, &t.Protocol,
		&t.FingerprintKind, &t.ExpectedFingerprint, &t.ScopeRuleID, &t.CredentialRef,
		&t.PlatformTargetID, &createdAt)
	if err != nil {
		return t, err
	}
	t.CreatedAt = parseTime(createdAt)
	return t, nil
}

func (s *Store) CreatePartnerTarget(ctx context.Context, t domain.PartnerTarget) error {
	if t.ID == "" || t.EngagementID == "" || t.Label == "" || t.Endpoint == "" {
		return errors.New("store: partner target requires id, engagement_id, label and endpoint")
	}
	if t.Protocol == "" {
		t.Protocol = "tcp"
	}
	t.Label = s.SanitizeText(t.Label)
	t.Endpoint = s.SanitizeText(t.Endpoint)
	t.ScopeRuleID = s.SanitizeText(t.ScopeRuleID)
	t.CredentialRef = s.SanitizeText(t.CredentialRef)
	t.PlatformTargetID = s.SanitizeText(t.PlatformTargetID)
	if t.CreatedAt.IsZero() {
		t.CreatedAt = s.nowUTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_targets (`+partnerTargetCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.EngagementID, t.Label, t.Kind, t.Endpoint, t.Port, t.Protocol, t.FingerprintKind,
		t.ExpectedFingerprint, t.ScopeRuleID, t.CredentialRef, t.PlatformTargetID, formatTime(t.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListPartnerTargets(ctx context.Context, engagementID string) ([]domain.PartnerTarget, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+partnerTargetCols+` FROM partner_targets WHERE engagement_id=? ORDER BY created_at ASC, label ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PartnerTarget{}
	for rows.Next() {
		t, err := scanPartnerTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetPartnerTarget(ctx context.Context, id string) (*domain.PartnerTarget, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+partnerTargetCols+` FROM partner_targets WHERE id=?`, id)
	t, err := scanPartnerTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) DeletePartnerTarget(ctx context.Context, engagementID, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM partner_targets WHERE id=? AND engagement_id=?`, id, engagementID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

const partnerOperationCols = `id, engagement_id, run_id, node_id, kind, plane, status, failure_reason,
	jump_session_id, anonymity_proof_id, impact_dossier_artifact_id, started_at, ended_at, created_at, updated_at`

func scanPartnerOperation(sc interface{ Scan(...any) error }) (domain.PartnerOperation, error) {
	var o domain.PartnerOperation
	var startedAt, endedAt, createdAt, updatedAt string
	err := sc.Scan(&o.ID, &o.EngagementID, &o.RunID, &o.NodeID, &o.Kind, &o.Plane, &o.Status,
		&o.FailureReason, &o.JumpSessionID, &o.AnonymityProofID, &o.ImpactDossierArtifactID,
		&startedAt, &endedAt, &createdAt, &updatedAt)
	if err != nil {
		return o, err
	}
	if startedAt != "" {
		o.StartedAt = parseTime(startedAt)
	}
	if endedAt != "" {
		o.EndedAt = parseTime(endedAt)
	}
	o.CreatedAt = parseTime(createdAt)
	o.UpdatedAt = parseTime(updatedAt)
	return o, nil
}

func (s *Store) UpsertPartnerOperation(ctx context.Context, o domain.PartnerOperation) error {
	if o.ID == "" || o.EngagementID == "" || o.Kind == "" {
		return errors.New("store: partner operation requires id, engagement_id and kind")
	}
	if o.Plane == "" {
		o.Plane = "tor"
	}
	if o.Status == "" {
		o.Status = "pending"
	}
	o.FailureReason = s.SanitizeText(o.FailureReason)
	o.JumpSessionID = s.SanitizeText(o.JumpSessionID)
	now := s.nowUTC()
	if o.CreatedAt.IsZero() {
		o.CreatedAt = now
	}
	if o.UpdatedAt.IsZero() {
		o.UpdatedAt = now
	}
	startedAt, endedAt := "", ""
	if !o.StartedAt.IsZero() {
		startedAt = formatTime(o.StartedAt)
	}
	if !o.EndedAt.IsZero() {
		endedAt = formatTime(o.EndedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_operations (`+partnerOperationCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET run_id=excluded.run_id, node_id=excluded.node_id, kind=excluded.kind,
		plane=excluded.plane, status=excluded.status, failure_reason=excluded.failure_reason,
		jump_session_id=excluded.jump_session_id, anonymity_proof_id=excluded.anonymity_proof_id,
		impact_dossier_artifact_id=excluded.impact_dossier_artifact_id,
		started_at=excluded.started_at, ended_at=excluded.ended_at, updated_at=excluded.updated_at`,
		o.ID, o.EngagementID, o.RunID, o.NodeID, o.Kind, o.Plane, o.Status, o.FailureReason,
		o.JumpSessionID, o.AnonymityProofID, o.ImpactDossierArtifactID, startedAt, endedAt,
		formatTime(o.CreatedAt), formatTime(o.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetPartnerOperation(ctx context.Context, id string) (*domain.PartnerOperation, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+partnerOperationCols+` FROM partner_operations WHERE id=?`, id)
	o, err := scanPartnerOperation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (s *Store) ListPartnerOperationsByEngagement(ctx context.Context, engagementID string) ([]domain.PartnerOperation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+partnerOperationCols+` FROM partner_operations WHERE engagement_id=? ORDER BY created_at DESC, id DESC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PartnerOperation{}
	for rows.Next() {
		o, err := scanPartnerOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

const partnerNotificationCols = `id, engagement_id, operation_id, kind, severity, status, summary, artifact_id, created_at, acknowledged_at, acknowledged_by`

func scanPartnerNotification(sc interface{ Scan(...any) error }) (domain.PartnerNotification, error) {
	var n domain.PartnerNotification
	var createdAt, acknowledgedAt string
	err := sc.Scan(&n.ID, &n.EngagementID, &n.OperationID, &n.Kind, &n.Severity, &n.Status,
		&n.Summary, &n.ArtifactID, &createdAt, &acknowledgedAt, &n.AcknowledgedBy)
	if err != nil {
		return n, err
	}
	n.CreatedAt = parseTime(createdAt)
	if acknowledgedAt != "" {
		n.AcknowledgedAt = parseTime(acknowledgedAt)
	}
	return n, nil
}

func (s *Store) CreatePartnerNotification(ctx context.Context, n domain.PartnerNotification) error {
	if n.ID == "" || n.EngagementID == "" || n.Kind == "" || n.Severity == "" {
		return errors.New("store: partner notification requires id, engagement_id, kind and severity")
	}
	if n.Status == "" {
		n.Status = "pending"
	}
	n.Summary = s.SanitizeText(n.Summary)
	if n.CreatedAt.IsZero() {
		n.CreatedAt = s.nowUTC()
	}
	ackAt := ""
	if !n.AcknowledgedAt.IsZero() {
		ackAt = formatTime(n.AcknowledgedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_notifications (`+partnerNotificationCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		n.ID, n.EngagementID, n.OperationID, n.Kind, n.Severity, n.Status, n.Summary, n.ArtifactID,
		formatTime(n.CreatedAt), ackAt, n.AcknowledgedBy)
	return mapConstraintErr(err)
}

func (s *Store) ListPartnerNotifications(ctx context.Context, engagementID string) ([]domain.PartnerNotification, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+partnerNotificationCols+` FROM partner_notifications WHERE engagement_id=? ORDER BY created_at DESC, id DESC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PartnerNotification{}
	for rows.Next() {
		n, err := scanPartnerNotification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) GetPartnerNotification(ctx context.Context, id string) (*domain.PartnerNotification, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+partnerNotificationCols+` FROM partner_notifications WHERE id=?`, id)
	n, err := scanPartnerNotification(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (s *Store) AcknowledgePartnerNotification(ctx context.Context, id, by string, at time.Time) error {
	if strings.TrimSpace(by) == "" {
		return errors.New("store: acknowledged_by is required")
	}
	if at.IsZero() {
		at = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE partner_notifications SET status='acknowledged', acknowledged_at=?, acknowledged_by=? WHERE id=? AND status <> 'acknowledged'`,
		formatTime(at), s.SanitizeText(strings.TrimSpace(by)), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, gerr := s.GetPartnerNotification(ctx, id); gerr != nil {
			return gerr
		}
	}
	return nil
}
