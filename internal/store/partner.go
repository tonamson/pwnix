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
