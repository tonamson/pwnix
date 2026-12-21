package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// Vault persistence (V2 U1). The store seals nothing and opens nothing: it
// only moves opaque ciphertext between the domain types and SQLite. Metadata
// JSON defaults and timestamps are normalized before validation; missing rows
// map to ErrNotFound.

func normalizeVaultMetadata(raw string) string {
	if raw == "" {
		return "{}"
	}
	return raw
}

const credentialCols = `id, engagement_id, kind, principal, domain, target, secret_encrypted, metadata_json, provenance_invocation_id, provenance_artifact_id, source_host, confidence, valid_until, status, created_at, updated_at`

func normalizeCredential(c domain.Credential) domain.Credential {
	c.MetadataJSON = normalizeVaultMetadata(c.MetadataJSON)
	if c.Status == "" {
		c.Status = domain.CredentialStatusActive
	}
	c.CreatedAt, c.UpdatedAt = normalizeCreatedUpdated(c.CreatedAt, c.UpdatedAt)
	return c
}

func insertCredential(ctx context.Context, exec execContexter, c domain.Credential) error {
	c = normalizeCredential(c)
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := exec.ExecContext(ctx, `INSERT INTO credentials (`+credentialCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.EngagementID, string(c.Kind), c.Principal, c.Domain, c.Target,
		c.SecretEncrypted, c.MetadataJSON, c.ProvenanceInvocationID, c.ProvenanceArtifactID,
		c.SourceHost, c.Confidence, formatOptionalTime(c.ValidUntil), string(c.Status),
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) CreateCredential(ctx context.Context, c domain.Credential) error {
	return insertCredential(ctx, s.db, c)
}

// CreateCredentialTx inserts a credential on an existing transaction
// connection. It is used by atomic migration/rotation paths that must commit
// or roll back together with related rows.
func (s *Store) CreateCredentialTx(ctx context.Context, conn *sql.Conn, c domain.Credential) error {
	if conn == nil {
		return fmt.Errorf("store: credential tx connection is required")
	}
	return insertCredential(ctx, conn, c)
}

// UpdateCredentialSecret replaces the sealed secret, metadata and updated_at
// for an existing active credential. Revoked credentials are immutable
// (ErrConflict). It is the storage primitive used by vault credential
// rotation; callers must seal the secret before calling.
func (s *Store) UpdateCredentialSecret(ctx context.Context, id string, secretEncrypted []byte, metadataJSON string, now time.Time) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("credential id is required")
	}
	if len(secretEncrypted) == 0 {
		return fmt.Errorf("credential secret_encrypted is required")
	}
	metadataJSON = normalizeVaultMetadata(metadataJSON)
	trimmedMeta := strings.TrimSpace(metadataJSON)
	if !strings.HasPrefix(trimmedMeta, "{") || !json.Valid([]byte(trimmedMeta)) {
		return fmt.Errorf("credential metadata_json must be a JSON object")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM credentials WHERE id=?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if domain.CredentialStatus(status) != domain.CredentialStatusActive {
		return fmt.Errorf("%w: credential %s is not active", ErrConflict, id)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE credentials SET secret_encrypted=?, metadata_json=?, updated_at=? WHERE id=?`,
		secretEncrypted, metadataJSON, formatTime(now.UTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanCredential(sc scanner) (domain.Credential, error) {
	var c domain.Credential
	var kind, validUntil, status, createdAt, updatedAt string
	if err := sc.Scan(&c.ID, &c.EngagementID, &kind, &c.Principal, &c.Domain, &c.Target,
		&c.SecretEncrypted, &c.MetadataJSON, &c.ProvenanceInvocationID, &c.ProvenanceArtifactID,
		&c.SourceHost, &c.Confidence, &validUntil, &status, &createdAt, &updatedAt); err != nil {
		return c, err
	}
	c.Kind = domain.CredentialKind(kind)
	if !c.Kind.Valid() {
		return domain.Credential{}, fmt.Errorf("stored credential %s has invalid kind %q", c.ID, kind)
	}
	c.Status = domain.CredentialStatus(status)
	if !c.Status.Valid() {
		return domain.Credential{}, fmt.Errorf("stored credential %s has invalid status %q", c.ID, status)
	}
	c.ValidUntil = parseOptionalTime(validUntil)
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) GetCredential(ctx context.Context, id string) (*domain.Credential, error) {
	c, err := scanCredential(s.db.QueryRowContext(ctx, `SELECT `+credentialCols+` FROM credentials WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListCredentialsByEngagement(ctx context.Context, engagementID string) ([]domain.Credential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+credentialCols+` FROM credentials WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Credential{}
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// credentialStatusTransitionAllowed is the lifecycle matrix enforced by
// UpdateCredentialStatus:
//
//	active  -> active (no-op), expired, revoked
//	expired -> expired (no-op), active (renewal after revalidation), revoked
//	revoked -> revoked (idempotent re-revoke) only
//
// Revocation is terminal on purpose: a revoked credential must never become
// active or expired again, so a leaked secret cannot be resurrected by a
// status update.
func credentialStatusTransitionAllowed(from, to domain.CredentialStatus) bool {
	switch from {
	case domain.CredentialStatusActive:
		return to == domain.CredentialStatusActive || to == domain.CredentialStatusExpired || to == domain.CredentialStatusRevoked
	case domain.CredentialStatusExpired:
		return to == domain.CredentialStatusExpired || to == domain.CredentialStatusActive || to == domain.CredentialStatusRevoked
	case domain.CredentialStatusRevoked:
		return to == domain.CredentialStatusRevoked
	default:
		return false
	}
}

// UpdateCredentialStatus changes the lifecycle status. A zero now is
// normalized to the current UTC time. Illegal transitions (notably any attempt
// to leave the terminal revoked state) return ErrConflict; a missing
// credential returns ErrNotFound.
func (s *Store) UpdateCredentialStatus(ctx context.Context, id string, status domain.CredentialStatus, now time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("unknown credential status %q", status)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var current string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM credentials WHERE id=?`, id).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	from := domain.CredentialStatus(current)
	if !credentialStatusTransitionAllowed(from, status) {
		return fmt.Errorf("%w: credential %s cannot transition from %q to %q (revocation is terminal)", ErrConflict, id, from, status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE credentials SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Loot ---

const lootItemCols = `id, engagement_id, kind, title, asset_id, artifact_id, provenance_invocation_id, metadata_json, secret_kind, secret_encrypted, created_at, updated_at`

func normalizeLootItem(l domain.LootItem) domain.LootItem {
	l.MetadataJSON = normalizeVaultMetadata(l.MetadataJSON)
	l.CreatedAt, l.UpdatedAt = normalizeCreatedUpdated(l.CreatedAt, l.UpdatedAt)
	return l
}

func (s *Store) CreateLootItem(ctx context.Context, l domain.LootItem) error {
	l = normalizeLootItem(l)
	if err := l.Validate(); err != nil {
		return err
	}
	secret := l.SecretEncrypted
	if secret == nil {
		secret = []byte{}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO loot_items (`+lootItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		l.ID, l.EngagementID, l.Kind, l.Title, l.AssetID, l.ArtifactID,
		l.ProvenanceInvocationID, l.MetadataJSON, l.SecretKind, secret,
		formatTime(l.CreatedAt), formatTime(l.UpdatedAt))
	return mapConstraintErr(err)
}

func scanLootItem(sc scanner) (domain.LootItem, error) {
	var l domain.LootItem
	var createdAt, updatedAt string
	if err := sc.Scan(&l.ID, &l.EngagementID, &l.Kind, &l.Title, &l.AssetID, &l.ArtifactID,
		&l.ProvenanceInvocationID, &l.MetadataJSON, &l.SecretKind, &l.SecretEncrypted,
		&createdAt, &updatedAt); err != nil {
		return l, err
	}
	l.HasSecret = len(l.SecretEncrypted) > 0
	l.CreatedAt = parseTime(createdAt)
	l.UpdatedAt = parseTime(updatedAt)
	return l, nil
}

func (s *Store) GetLootItem(ctx context.Context, id string) (*domain.LootItem, error) {
	l, err := scanLootItem(s.db.QueryRowContext(ctx, `SELECT `+lootItemCols+` FROM loot_items WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

// UpdateLootItem replaces the mutable fields (title, asset_id, artifact_id,
// provenance_invocation_id, metadata_json, secret_kind, secret_encrypted) and
// refreshes updated_at. ID and engagement_id are immutable.
func (s *Store) UpdateLootItem(ctx context.Context, l domain.LootItem) error {
	l.MetadataJSON = normalizeVaultMetadata(l.MetadataJSON)
	if l.UpdatedAt.IsZero() {
		l.UpdatedAt = time.Now().UTC()
	}
	if err := l.Validate(); err != nil {
		return err
	}
	secret := l.SecretEncrypted
	if secret == nil {
		secret = []byte{}
	}
	res, err := s.db.ExecContext(ctx, `UPDATE loot_items SET title=?, asset_id=?, artifact_id=?, provenance_invocation_id=?, metadata_json=?, secret_kind=?, secret_encrypted=?, updated_at=? WHERE id=?`,
		l.Title, l.AssetID, l.ArtifactID, l.ProvenanceInvocationID, l.MetadataJSON,
		l.SecretKind, secret, formatTime(l.UpdatedAt), l.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListLootItemsByEngagement(ctx context.Context, engagementID string) ([]domain.LootItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+lootItemCols+` FROM loot_items WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LootItem{}
	for rows.Next() {
		l, err := scanLootItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// --- Secret uses ---

const secretUseCols = `id, credential_id, engagement_id, run_id, node_id, session_id, invocation_id, purpose, used_at`

// RecordSecretUse appends an audit row. The engagement must own the
// credential; a missing credential maps to ErrNotFound and a mismatch to
// ErrConflict.
func (s *Store) RecordSecretUse(ctx context.Context, u domain.SecretUse) error {
	if u.UsedAt.IsZero() {
		u.UsedAt = time.Now().UTC()
	}
	if err := u.Validate(); err != nil {
		return err
	}
	var credentialEngagement string
	err := s.db.QueryRowContext(ctx, `SELECT engagement_id FROM credentials WHERE id=?`, u.CredentialID).Scan(&credentialEngagement)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if credentialEngagement != u.EngagementID {
		return fmt.Errorf("%w: secret use engagement does not own credential", ErrConflict)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO secret_uses (`+secretUseCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		u.ID, u.CredentialID, u.EngagementID, u.RunID, u.NodeID, u.SessionID,
		u.InvocationID, u.Purpose, formatTime(u.UsedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListSecretUses(ctx context.Context, credentialID string) ([]domain.SecretUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+secretUseCols+` FROM secret_uses WHERE credential_id=? ORDER BY used_at, id`, credentialID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SecretUse{}
	for rows.Next() {
		var u domain.SecretUse
		var usedAt string
		if err := rows.Scan(&u.ID, &u.CredentialID, &u.EngagementID, &u.RunID, &u.NodeID,
			&u.SessionID, &u.InvocationID, &u.Purpose, &usedAt); err != nil {
			return nil, err
		}
		u.UsedAt = parseTime(usedAt)
		out = append(out, u)
	}
	return out, rows.Err()
}
