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

const partnerCollectionCols = `id, engagement_id, run_id, operation_id, category, artifact_id, sha256, size_bytes,
	sample_artifact_id, provenance_json, custody_json, custody_status, retention_until, created_at, updated_at`

func scanPartnerCollection(sc interface{ Scan(...any) error }) (domain.PartnerCollection, error) {
	var c domain.PartnerCollection
	var status, retentionUntil, createdAt, updatedAt string
	err := sc.Scan(&c.ID, &c.EngagementID, &c.RunID, &c.OperationID, &c.Category, &c.ArtifactID,
		&c.SHA256, &c.SizeBytes, &c.SampleArtifactID, &c.ProvenanceJSON, &c.CustodyJSON, &status,
		&retentionUntil, &createdAt, &updatedAt)
	if err != nil {
		return c, err
	}
	c.CustodyStatus = domain.CustodyState(status)
	if retentionUntil != "" {
		c.RetentionUntil = parseTime(retentionUntil)
	}
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) CreatePartnerCollection(ctx context.Context, c domain.PartnerCollection) error {
	if c.ID == "" || c.EngagementID == "" || c.Category == "" {
		return errors.New("store: partner collection requires id, engagement_id and category")
	}
	if c.CustodyStatus == "" {
		c.CustodyStatus = domain.PartnerCustodyCollected
	}
	if c.ProvenanceJSON == "" {
		c.ProvenanceJSON = "{}"
	}
	if c.CustodyJSON == "" {
		c.CustodyJSON = "[]"
	}
	c.ProvenanceJSON = s.SanitizeText(c.ProvenanceJSON)
	c.CustodyJSON = s.SanitizeText(c.CustodyJSON)
	now := s.nowUTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = c.CreatedAt
	}
	ret := ""
	if !c.RetentionUntil.IsZero() {
		ret = formatTime(c.RetentionUntil)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_collections (`+partnerCollectionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.EngagementID, c.RunID, c.OperationID, c.Category, c.ArtifactID, c.SHA256, c.SizeBytes,
		c.SampleArtifactID, c.ProvenanceJSON, c.CustodyJSON, string(c.CustodyStatus), ret,
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetPartnerCollection(ctx context.Context, id string) (*domain.PartnerCollection, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+partnerCollectionCols+` FROM partner_collections WHERE id=?`, id)
	c, err := scanPartnerCollection(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpdatePartnerCollectionCustody(ctx context.Context, id string, state domain.CustodyState, custodyJSON string, updatedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE partner_collections SET custody_status=?, custody_json=?, updated_at=? WHERE id=?`,
		string(state), s.SanitizeText(custodyJSON), formatTime(updatedAt), id)
	return mapConstraintErr(err)
}

func (s *Store) ListPartnerCollectionsByOperation(ctx context.Context, operationID string) ([]domain.PartnerCollection, error) {
	return s.listPartnerCollections(ctx, `SELECT `+partnerCollectionCols+` FROM partner_collections WHERE operation_id=? ORDER BY created_at ASC, id ASC`, operationID)
}

func (s *Store) ListPartnerCollectionsByEngagement(ctx context.Context, engagementID string) ([]domain.PartnerCollection, error) {
	return s.listPartnerCollections(ctx, `SELECT `+partnerCollectionCols+` FROM partner_collections WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
}

func (s *Store) listPartnerCollections(ctx context.Context, query string, arg any) ([]domain.PartnerCollection, error) {
	rows, err := s.db.QueryContext(ctx, query, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PartnerCollection{}
	for rows.Next() {
		c, err := scanPartnerCollection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const partnerFlagCols = `id, engagement_id, operation_id, collection_id, label, path, filename, format,
	size_bytes, sha256, wallet_address, chain, key_type, fingerprint, raw_value, raw_encoding, captured,
	storage_ref, provenance_json, captured_at, purged_at, created_at`

func scanPartnerFlag(sc interface{ Scan(...any) error }) (domain.FlagRecord, error) {
	var fl domain.FlagRecord
	var captured int
	var capturedAt, purgedAt, createdAt string
	err := sc.Scan(&fl.ID, &fl.EngagementID, &fl.OperationID, &fl.CollectionID, &fl.Label, &fl.Path,
		&fl.Filename, &fl.Format, &fl.SizeBytes, &fl.SHA256, &fl.WalletAddress, &fl.Chain, &fl.KeyType,
		&fl.Fingerprint, &fl.RawValue, &fl.RawEncoding, &captured, &fl.StorageRef, &fl.ProvenanceJSON,
		&capturedAt, &purgedAt, &createdAt)
	if err != nil {
		return fl, err
	}
	fl.Captured = captured != 0
	if capturedAt != "" {
		fl.CapturedAt = parseTime(capturedAt)
	}
	if purgedAt != "" {
		fl.PurgedAt = parseTime(purgedAt)
	}
	fl.CreatedAt = parseTime(createdAt)
	return fl, nil
}

func (s *Store) CreatePartnerFlag(ctx context.Context, fl domain.FlagRecord) error {
	if fl.ID == "" || fl.EngagementID == "" || fl.SHA256 == "" || fl.Format == "" {
		return errors.New("store: partner flag requires id, engagement_id, sha256 and format")
	}
	if fl.RawEncoding == "" {
		fl.RawEncoding = "utf8"
	}
	if fl.ProvenanceJSON == "" {
		fl.ProvenanceJSON = "{}"
	}
	fl.Label = s.SanitizeText(fl.Label)
	fl.Path = s.SanitizeText(fl.Path)
	fl.Filename = s.SanitizeText(fl.Filename)
	fl.WalletAddress = s.SanitizeText(fl.WalletAddress)
	fl.ProvenanceJSON = s.SanitizeText(fl.ProvenanceJSON)
	fl.StorageRef = s.SanitizeText(fl.StorageRef)
	captured := 0
	if fl.Captured {
		captured = 1
	}
	capturedAt, purgedAt := "", ""
	if !fl.CapturedAt.IsZero() {
		capturedAt = formatTime(fl.CapturedAt)
	}
	if !fl.PurgedAt.IsZero() {
		purgedAt = formatTime(fl.PurgedAt)
	}
	if fl.CreatedAt.IsZero() {
		fl.CreatedAt = s.nowUTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_flags (`+partnerFlagCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		fl.ID, fl.EngagementID, fl.OperationID, fl.CollectionID, fl.Label, fl.Path, fl.Filename, fl.Format,
		fl.SizeBytes, fl.SHA256, fl.WalletAddress, fl.Chain, fl.KeyType, fl.Fingerprint, fl.RawValue,
		fl.RawEncoding, captured, fl.StorageRef, fl.ProvenanceJSON, capturedAt, purgedAt, formatTime(fl.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetPartnerFlag(ctx context.Context, id string) (*domain.FlagRecord, error) {
	fl, err := scanPartnerFlag(s.db.QueryRowContext(ctx, `SELECT `+partnerFlagCols+` FROM partner_flags WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &fl, nil
}

func (s *Store) UpdatePartnerFlagProvenance(ctx context.Context, id, provenanceJSON string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("store: partner flag id is required")
	}
	if strings.TrimSpace(provenanceJSON) == "" {
		provenanceJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `UPDATE partner_flags SET provenance_json=? WHERE id=?`,
		s.SanitizeText(provenanceJSON), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListPartnerFlagsByOperation(ctx context.Context, operationID string) ([]domain.FlagRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+partnerFlagCols+` FROM partner_flags WHERE operation_id=? AND purged_at='' ORDER BY created_at ASC, id ASC`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FlagRecord{}
	for rows.Next() {
		fl, err := scanPartnerFlag(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, fl)
	}
	return out, rows.Err()
}

func (s *Store) ListPartnerFlagExemptions(ctx context.Context) ([]domain.FlagRawExemption, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, raw_value FROM partner_flags WHERE purged_at='' AND raw_value <> '' ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FlagRawExemption{}
	for rows.Next() {
		var e domain.FlagRawExemption
		if err := rows.Scan(&e.FlagID, &e.RawValue); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListTorProfiles(ctx context.Context) ([]domain.TorProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT engagement_id, enabled, socks_username, socks_password_encrypted,
		circuit_generation, exit_fingerprint_hash, last_bootstrap_percent, last_proof_at, created_at, updated_at FROM tor_profiles`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.TorProfile{}
	for rows.Next() {
		var p domain.TorProfile
		var enabled int
		var createdAt, updatedAt string
		if err := rows.Scan(&p.EngagementID, &enabled, &p.SocksUsername, &p.SocksPasswordEncrypted,
			&p.CircuitGeneration, &p.ExitFingerprintHash, &p.LastBootstrapPercent, &p.LastProofAt,
			&createdAt, &updatedAt); err != nil {
			return nil, err
		}
		p.Enabled = enabled != 0
		p.CreatedAt = parseTime(createdAt)
		p.UpdatedAt = parseTime(updatedAt)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) FindPartnerOperationForCapture(ctx context.Context, engagementID, runID, nodeID string) (*domain.PartnerOperation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+partnerOperationCols+` FROM partner_operations
		WHERE engagement_id=? AND status NOT IN ('completed','failed','stopped','awaiting_approval')`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var matches []domain.PartnerOperation
	for rows.Next() {
		o, err := scanPartnerOperation(rows)
		if err != nil {
			return nil, err
		}
		if runID != "" && o.RunID != "" && o.RunID != runID {
			continue
		}
		if nodeID != "" && o.NodeID != "" && o.NodeID != nodeID {
			continue
		}
		matches = append(matches, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(matches) != 1 {
		return nil, ErrNotFound
	}
	return &matches[0], nil
}

const sourceTransferCols = `id, engagement_id, operation_id, session_id, root_path, manifest_sha256,
	total_bytes, transferred_bytes, next_offset, chunk_chain_hash, chunk_plan_json, status, attempts,
	archive_evidence_ref, manifest_evidence_ref, archive_artifact_id, source_asset_id, license,
	authorization_note, handoff_status, handoff_indexed_files, handoff_skipped_files,
	handoff_scanner_findings, handoff_error, handoff_metadata_json, updated_at`

func (s *Store) ListSourceTransfersByOperation(ctx context.Context, operationID string) ([]domain.SourceTransfer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceTransferCols+` FROM partner_source_transfers WHERE operation_id=? ORDER BY updated_at DESC, id DESC`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceTransfer{}
	for rows.Next() {
		var t domain.SourceTransfer
		var updatedAt string
		if err := rows.Scan(&t.ID, &t.EngagementID, &t.OperationID, &t.SessionID, &t.RootPath,
			&t.ManifestSHA256, &t.TotalBytes, &t.TransferredBytes, &t.NextOffset, &t.ChunkChainHash,
			&t.ChunkPlanJSON, &t.Status, &t.Attempts, &t.ArchiveEvidenceRef, &t.ManifestEvidenceRef,
			&t.ArchiveArtifactID, &t.SourceAssetID, &t.License, &t.AuthorizationNote, &t.HandoffStatus,
			&t.HandoffIndexedFiles, &t.HandoffSkippedFiles, &t.HandoffScannerFindings, &t.HandoffError,
			&t.HandoffMetadataJSON, &updatedAt); err != nil {
			return nil, err
		}
		t.UpdatedAt = parseTime(updatedAt)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) ListSourceFindingsByOperation(ctx context.Context, operationID string) ([]domain.SourceFinding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, operation_id, file_path, line, scanner, rule_id, severity, title, evidence_sha256, attack_ids_json, report_section, created_at FROM partner_source_findings WHERE operation_id=? ORDER BY created_at ASC, id ASC`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceFinding{}
	for rows.Next() {
		var f domain.SourceFinding
		var id, engagementID, operationID, filePath, scanner, ruleID, severity, title, evidenceSHA, attackIDs, reportSection, createdAt string
		var line int
		if err := rows.Scan(&id, &engagementID, &operationID, &filePath, &line, &scanner,
			&ruleID, &severity, &title, &evidenceSHA, &attackIDs, &reportSection, &createdAt); err != nil {
			return nil, err
		}
		f = domain.SourceFinding{
			ID: id, SourceAssetID: engagementID, Path: filePath, Line: line, Kind: scanner,
			Severity: severity, Title: title, Description: ruleID, Status: domain.SourceFindingStatusNew,
			ProvenanceJSON: `{"operation_id":"` + operationID + `","evidence_sha256":"` + evidenceSHA + `","attack_ids_json":` + attackIDs + `,"report_section":"` + reportSection + `"}`,
			CreatedAt:      parseTime(createdAt),
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ListPartnerFlagsForPurge(ctx context.Context) ([]domain.FlagRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+partnerFlagCols+` FROM partner_flags WHERE purged_at='' ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FlagRecord{}
	for rows.Next() {
		fl, err := scanPartnerFlag(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, fl)
	}
	return out, rows.Err()
}

func (s *Store) PurgePartnerFlag(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE partner_flags SET raw_value='', storage_ref='', purged_at=? WHERE id=? AND purged_at=''`,
		formatTime(at.UTC()), id)
	return mapConstraintErr(err)
}

func (s *Store) CreatePartnerSourceTransfer(ctx context.Context, t domain.SourceTransfer) error {
	if t.ID == "" || t.EngagementID == "" || t.OperationID == "" || t.SessionID == "" {
		return errors.New("store: source transfer requires id, engagement_id, operation_id and session_id")
	}
	if t.Status == "" {
		t.Status = "pending"
	}
	t.RootPath = s.SanitizeText(t.RootPath)
	if t.ChunkPlanJSON == "" {
		t.ChunkPlanJSON = "[]"
	}
	if t.HandoffMetadataJSON == "" {
		t.HandoffMetadataJSON = "{}"
	}
	now := s.nowUTC()
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_source_transfers (`+sourceTransferCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.EngagementID, t.OperationID, t.SessionID, t.RootPath, t.ManifestSHA256,
		t.TotalBytes, t.TransferredBytes, t.NextOffset, t.ChunkChainHash, s.SanitizeText(t.ChunkPlanJSON),
		t.Status, t.Attempts, t.ArchiveEvidenceRef, t.ManifestEvidenceRef, t.ArchiveArtifactID,
		t.SourceAssetID, s.SanitizeText(t.License), s.SanitizeText(t.AuthorizationNote), t.HandoffStatus,
		t.HandoffIndexedFiles, t.HandoffSkippedFiles, t.HandoffScannerFindings, s.SanitizeText(t.HandoffError),
		s.SanitizeText(t.HandoffMetadataJSON), formatTime(t.UpdatedAt))
	return mapConstraintErr(err)
}

func scanSourceTransfer(sc interface{ Scan(...any) error }) (domain.SourceTransfer, error) {
	var t domain.SourceTransfer
	var updatedAt string
	err := sc.Scan(&t.ID, &t.EngagementID, &t.OperationID, &t.SessionID, &t.RootPath, &t.ManifestSHA256,
		&t.TotalBytes, &t.TransferredBytes, &t.NextOffset, &t.ChunkChainHash, &t.ChunkPlanJSON, &t.Status,
		&t.Attempts, &t.ArchiveEvidenceRef, &t.ManifestEvidenceRef, &t.ArchiveArtifactID, &t.SourceAssetID,
		&t.License, &t.AuthorizationNote, &t.HandoffStatus, &t.HandoffIndexedFiles, &t.HandoffSkippedFiles,
		&t.HandoffScannerFindings, &t.HandoffError, &t.HandoffMetadataJSON, &updatedAt)
	if err != nil {
		return t, err
	}
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) GetPartnerSourceTransfer(ctx context.Context, id string) (*domain.SourceTransfer, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+sourceTransferCols+` FROM partner_source_transfers WHERE id=?`, id)
	t, err := scanSourceTransfer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) UpdatePartnerSourceTransfer(ctx context.Context, t domain.SourceTransfer) error {
	if t.ID == "" {
		return errors.New("store: source transfer id is required")
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE partner_source_transfers SET manifest_sha256=?, total_bytes=?,
		transferred_bytes=?, next_offset=?, chunk_chain_hash=?, chunk_plan_json=?, status=?, attempts=?,
		archive_evidence_ref=?, manifest_evidence_ref=?, archive_artifact_id=?, source_asset_id=?,
		license=?, authorization_note=?, handoff_status=?, handoff_indexed_files=?, handoff_skipped_files=?,
		handoff_scanner_findings=?, handoff_error=?, handoff_metadata_json=?, updated_at=? WHERE id=?`,
		t.ManifestSHA256, t.TotalBytes, t.TransferredBytes, t.NextOffset, t.ChunkChainHash,
		s.SanitizeText(t.ChunkPlanJSON), t.Status, t.Attempts, t.ArchiveEvidenceRef, t.ManifestEvidenceRef,
		t.ArchiveArtifactID, t.SourceAssetID, s.SanitizeText(t.License), s.SanitizeText(t.AuthorizationNote),
		t.HandoffStatus, t.HandoffIndexedFiles, t.HandoffSkippedFiles, t.HandoffScannerFindings,
		s.SanitizeText(t.HandoffError), s.SanitizeText(t.HandoffMetadataJSON), formatTime(t.UpdatedAt), t.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreatePartnerSourceFinding(ctx context.Context, f domain.SourceFinding) error {
	if f.ID == "" {
		return errors.New("store: source finding id is required")
	}
	engagementID := ""
	if f.SourceAssetID != "" {
		engagementID = f.SourceAssetID
	}
	// partner_source_findings requires an engagement id; callers pass one via
	// ProvenanceJSON or use CreatePartnerSourceFindingForEngagement.
	if engagementID == "" {
		return errors.New("store: source finding engagement_id is required")
	}
	operationID := ""
	scanner := f.Kind
	ruleID := f.Description
	now := s.nowUTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_source_findings
		(id, engagement_id, operation_id, file_path, line, scanner, rule_id, severity, title, evidence_sha256, attack_ids_json, report_section, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, engagementID, operationID, s.SanitizeText(f.Path), f.Line, s.SanitizeText(scanner),
		s.SanitizeText(ruleID), f.Severity, s.SanitizeText(f.Title), "", "[]", "", formatTime(now))
	return mapConstraintErr(err)
}

func (s *Store) CreatePartnerSourceFindingForOperation(ctx context.Context, engagementID, operationID string, f domain.SourceFinding) error {
	if f.ID == "" || engagementID == "" || operationID == "" {
		return errors.New("store: source finding requires id, engagement_id and operation_id")
	}
	now := s.nowUTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO partner_source_findings
		(id, engagement_id, operation_id, file_path, line, scanner, rule_id, severity, title, evidence_sha256, attack_ids_json, report_section, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, engagementID, operationID, s.SanitizeText(f.Path), f.Line, s.SanitizeText(f.Kind),
		s.SanitizeText(f.Description), f.Severity, s.SanitizeText(f.Title), "", "[]", "", formatTime(now))
	return mapConstraintErr(err)
}

func (s *Store) UpsertAnonymityProof(ctx context.Context, p domain.AnonymityProof) error {
	if p.ID == "" || p.EngagementID == "" || p.Status == "" {
		return errors.New("store: anonymity proof requires id, engagement_id and status")
	}
	if p.LeakChecksJSON == "" {
		p.LeakChecksJSON = "[]"
	}
	confirmed := 0
	if p.PartnerConfirmed {
		confirmed = 1
	}
	createdAt := p.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.nowUTC()
	}
	confirmedAt := ""
	if !p.PartnerConfirmedAt.IsZero() {
		confirmedAt = formatTime(p.PartnerConfirmedAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO anonymity_proofs (id, engagement_id, run_id, operation_id,
		circuit_generation, exit_fingerprint_hash, socks_credential_hash, leak_checks_json, status,
		partner_confirmed, partner_confirmation_artifact_id, partner_confirmed_by, partner_confirmed_at,
		evidence_artifact_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET circuit_generation=excluded.circuit_generation,
		exit_fingerprint_hash=excluded.exit_fingerprint_hash, socks_credential_hash=excluded.socks_credential_hash,
		leak_checks_json=excluded.leak_checks_json, status=excluded.status,
		partner_confirmed=excluded.partner_confirmed,
		partner_confirmation_artifact_id=excluded.partner_confirmation_artifact_id,
		partner_confirmed_by=excluded.partner_confirmed_by, partner_confirmed_at=excluded.partner_confirmed_at,
		evidence_artifact_id=excluded.evidence_artifact_id`,
		p.ID, p.EngagementID, p.RunID, p.OperationID, p.CircuitGeneration, p.ExitFingerprintHash,
		p.SocksCredentialHash, s.SanitizeText(p.LeakChecksJSON), p.Status, confirmed,
		p.PartnerConfirmationArtifactID, s.SanitizeText(p.PartnerConfirmedBy), confirmedAt,
		p.EvidenceArtifactID, formatTime(createdAt))
	return mapConstraintErr(err)
}

func (s *Store) GetAnonymityProof(ctx context.Context, id string) (*domain.AnonymityProof, error) {
	var p domain.AnonymityProof
	var confirmed int
	var createdAt, confirmedAt string
	err := s.db.QueryRowContext(ctx, `SELECT id, engagement_id, run_id, operation_id, circuit_generation,
		exit_fingerprint_hash, socks_credential_hash, leak_checks_json, status, partner_confirmed,
		partner_confirmation_artifact_id, partner_confirmed_by, partner_confirmed_at, evidence_artifact_id,
		created_at FROM anonymity_proofs WHERE id=?`, id).Scan(
		&p.ID, &p.EngagementID, &p.RunID, &p.OperationID, &p.CircuitGeneration, &p.ExitFingerprintHash,
		&p.SocksCredentialHash, &p.LeakChecksJSON, &p.Status, &confirmed, &p.PartnerConfirmationArtifactID,
		&p.PartnerConfirmedBy, &confirmedAt, &p.EvidenceArtifactID, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.PartnerConfirmed = confirmed != 0
	p.CreatedAt = parseTime(createdAt)
	if confirmedAt != "" {
		p.PartnerConfirmedAt = parseTime(confirmedAt)
	}
	return &p, nil
}

func (s *Store) UpdateAnonymityProofConfirmation(ctx context.Context, proofID, artifactID, by string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE anonymity_proofs SET partner_confirmed=1,
		partner_confirmation_artifact_id=?, partner_confirmed_by=?, partner_confirmed_at=? WHERE id=?`,
		artifactID, s.SanitizeText(by), formatTime(at.UTC()), proofID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListAnonymityProofsByOperation(ctx context.Context, operationID string) ([]domain.AnonymityProof, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, run_id, operation_id, circuit_generation,
		exit_fingerprint_hash, socks_credential_hash, leak_checks_json, status, partner_confirmed,
		partner_confirmation_artifact_id, partner_confirmed_by, partner_confirmed_at, evidence_artifact_id,
		created_at FROM anonymity_proofs WHERE operation_id=? ORDER BY created_at DESC, id DESC`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AnonymityProof{}
	for rows.Next() {
		var p domain.AnonymityProof
		var confirmed int
		var createdAt, confirmedAt string
		if err := rows.Scan(&p.ID, &p.EngagementID, &p.RunID, &p.OperationID, &p.CircuitGeneration,
			&p.ExitFingerprintHash, &p.SocksCredentialHash, &p.LeakChecksJSON, &p.Status, &confirmed,
			&p.PartnerConfirmationArtifactID, &p.PartnerConfirmedBy, &confirmedAt,
			&p.EvidenceArtifactID, &createdAt); err != nil {
			return nil, err
		}
		p.PartnerConfirmed = confirmed != 0
		p.CreatedAt = parseTime(createdAt)
		if confirmedAt != "" {
			p.PartnerConfirmedAt = parseTime(confirmedAt)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) CreateBlueTeamDetection(ctx context.Context, d domain.BlueTeamDetection) error {
	if d.ID == "" || d.EngagementID == "" || d.ActionRef == "" || d.Outcome == "" {
		return errors.New("store: blue team detection requires id, engagement_id, action_ref and outcome")
	}
	if d.TelemetrySource == "" {
		d.TelemetrySource = "operator_manual"
	}
	high := 0
	if d.HighImpact {
		high = 1
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = s.nowUTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO blue_team_detections
		(id, engagement_id, run_id, operation_id, action_ref, outcome, time_to_detect_seconds,
		 high_impact, alert_ref, containment_note, telemetry_source, evidence_artifact_id, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.EngagementID, s.SanitizeText(d.RunID), s.SanitizeText(d.OperationID),
		s.SanitizeText(d.ActionRef), d.Outcome, d.TimeToDetectSeconds, high,
		s.SanitizeText(d.AlertRef), s.SanitizeText(d.ContainmentNote), s.SanitizeText(d.TelemetrySource),
		s.SanitizeText(d.EvidenceArtifactID), formatTime(d.CreatedAt.UTC()))
	return mapConstraintErr(err)
}

func (s *Store) ListBlueTeamDetectionsByOperation(ctx context.Context, operationID string) ([]domain.BlueTeamDetection, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, engagement_id, run_id, operation_id, action_ref, outcome,
		time_to_detect_seconds, high_impact, alert_ref, containment_note, telemetry_source, evidence_artifact_id, created_at
		FROM blue_team_detections WHERE operation_id=? ORDER BY created_at ASC, id ASC`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.BlueTeamDetection{}
	for rows.Next() {
		var d domain.BlueTeamDetection
		var high int
		var createdAt string
		if err := rows.Scan(&d.ID, &d.EngagementID, &d.RunID, &d.OperationID, &d.ActionRef, &d.Outcome,
			&d.TimeToDetectSeconds, &high, &d.AlertRef, &d.ContainmentNote, &d.TelemetrySource,
			&d.EvidenceArtifactID, &createdAt); err != nil {
			return nil, err
		}
		d.HighImpact = high != 0
		d.CreatedAt = parseTime(createdAt)
		out = append(out, d)
	}
	return out, rows.Err()
}
