package store

import (
	"context"
	"database/sql"
	"errors"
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
