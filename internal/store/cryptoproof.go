package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
)

// V5 crypto proof persistence: config, RPC endpoints, destinations, proof
// runs, wallet findings, sweep plans/items, asset transfers, tx evidence and
// capabilities. All writes validate through domain before touching SQLite;
// unique/partial-unique constraint violations map to ErrConflict and missing
// rows map to ErrNotFound.

const cryptoProofConfigCols = `engagement_id, fingerprint_salt, default_network,
	mainnet_enabled, token_allowlist_json, caps_json, updated_by, updated_at`

func (s *Store) normalizeCryptoProofConfig(cfg domain.CryptoProofConfig) domain.CryptoProofConfig {
	if cfg.DefaultNetwork == "" {
		cfg.DefaultNetwork = domain.NetworkLabLocal
	}
	cfg.TokenAllowlistJSON = v4JSONOr(cfg.TokenAllowlistJSON, "[]")
	cfg.CapsJSON = v4JSONOr(cfg.CapsJSON, "{}")
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = s.nowUTC()
	} else {
		cfg.UpdatedAt = cfg.UpdatedAt.UTC()
	}
	return cfg
}

func scanCryptoProofConfig(sc scanner) (domain.CryptoProofConfig, error) {
	var cfg domain.CryptoProofConfig
	var network, updatedAt string
	var mainnetEnabled int
	if err := sc.Scan(&cfg.EngagementID, &cfg.FingerprintSalt, &network,
		&mainnetEnabled, &cfg.TokenAllowlistJSON, &cfg.CapsJSON, &cfg.UpdatedBy,
		&updatedAt); err != nil {
		return cfg, err
	}
	cfg.DefaultNetwork = domain.Network(network)
	cfg.MainnetEnabled = mainnetEnabled != 0
	cfg.UpdatedAt = parseTime(updatedAt)
	return cfg, nil
}

func (s *Store) UpsertCryptoProofConfig(ctx context.Context, cfg domain.CryptoProofConfig) error {
	cfg = s.normalizeCryptoProofConfig(cfg)
	if err := cfg.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_proof_configs (`+cryptoProofConfigCols+`)
		VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id) DO UPDATE SET
			fingerprint_salt=excluded.fingerprint_salt,
			default_network=excluded.default_network,
			mainnet_enabled=excluded.mainnet_enabled,
			token_allowlist_json=excluded.token_allowlist_json,
			caps_json=excluded.caps_json,
			updated_by=excluded.updated_by,
			updated_at=excluded.updated_at`,
		cfg.EngagementID, cfg.FingerprintSalt, string(cfg.DefaultNetwork),
		boolInt(cfg.MainnetEnabled), cfg.TokenAllowlistJSON, cfg.CapsJSON,
		cfg.UpdatedBy, formatTime(cfg.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoProofConfig(ctx context.Context, engagementID string) (*domain.CryptoProofConfig, error) {
	cfg, err := scanCryptoProofConfig(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoProofConfigCols+` FROM crypto_proof_configs WHERE engagement_id=?`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

// --- RPC endpoints ---

const cryptoRPCEndpointCols = `id, engagement_id, chain, network, kind, url_ref,
	expected_chain_id, enabled, created_at, updated_at`

func (s *Store) normalizeCryptoRPCEndpoint(ep domain.CryptoRPCEndpoint) domain.CryptoRPCEndpoint {
	if strings.TrimSpace(ep.ID) == "" {
		ep.ID = "rpc_" + uuid.NewString()
	}
	ep.CreatedAt, ep.UpdatedAt = s.v4Times(ep.CreatedAt, ep.UpdatedAt)
	return ep
}

func scanCryptoRPCEndpoint(sc scanner) (domain.CryptoRPCEndpoint, error) {
	var ep domain.CryptoRPCEndpoint
	var chain, network, kind, createdAt, updatedAt string
	var enabled int
	if err := sc.Scan(&ep.ID, &ep.EngagementID, &chain, &network, &kind, &ep.URLRef,
		&ep.ExpectedChainID, &enabled, &createdAt, &updatedAt); err != nil {
		return ep, err
	}
	ep.Chain = domain.Chain(chain)
	ep.Network = domain.Network(network)
	ep.Kind = domain.RPCEndpointKind(kind)
	ep.Enabled = enabled != 0
	ep.CreatedAt = parseTime(createdAt)
	ep.UpdatedAt = parseTime(updatedAt)
	return ep, nil
}

func (s *Store) CreateCryptoRPCEndpoint(ctx context.Context, ep domain.CryptoRPCEndpoint) error {
	ep = s.normalizeCryptoRPCEndpoint(ep)
	if err := ep.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_rpc_endpoints (`+cryptoRPCEndpointCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		ep.ID, ep.EngagementID, string(ep.Chain), string(ep.Network), string(ep.Kind),
		ep.URLRef, ep.ExpectedChainID, boolInt(ep.Enabled), formatTime(ep.CreatedAt),
		formatTime(ep.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoRPCEndpoint(ctx context.Context, id string) (*domain.CryptoRPCEndpoint, error) {
	ep, err := scanCryptoRPCEndpoint(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoRPCEndpointCols+` FROM crypto_rpc_endpoints WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ep, nil
}

func (s *Store) ListCryptoRPCEndpoints(ctx context.Context, engagementID string) ([]domain.CryptoRPCEndpoint, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoRPCEndpointCols+` FROM crypto_rpc_endpoints WHERE engagement_id=? ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoRPCEndpoint{}
	for rows.Next() {
		ep, err := scanCryptoRPCEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCryptoRPCEndpoint(ctx context.Context, ep domain.CryptoRPCEndpoint) error {
	if strings.TrimSpace(ep.ID) == "" {
		return fmt.Errorf("crypto rpc endpoint id is required")
	}
	if ep.CreatedAt.IsZero() {
		existing, err := s.GetCryptoRPCEndpoint(ctx, ep.ID)
		if err != nil {
			return err
		}
		ep.CreatedAt = existing.CreatedAt
	}
	ep.UpdatedAt = s.nowUTC()
	if err := ep.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE crypto_rpc_endpoints SET engagement_id=?,
		chain=?, network=?, kind=?, url_ref=?, expected_chain_id=?, enabled=?, updated_at=?
		WHERE id=?`,
		ep.EngagementID, string(ep.Chain), string(ep.Network), string(ep.Kind),
		ep.URLRef, ep.ExpectedChainID, boolInt(ep.Enabled), formatTime(ep.UpdatedAt), ep.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteCryptoRPCEndpoint(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM crypto_rpc_endpoints WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Destinations ---

const cryptoDestinationCols = `id, engagement_id, chain, address, label,
	registered_by, created_at, revoked_at`

func (s *Store) normalizeCryptoDestination(d domain.CryptoDestination) domain.CryptoDestination {
	if strings.TrimSpace(d.ID) == "" {
		d.ID = "dst_" + uuid.NewString()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = s.nowUTC()
	} else {
		d.CreatedAt = d.CreatedAt.UTC()
	}
	if !d.RevokedAt.IsZero() {
		d.RevokedAt = d.RevokedAt.UTC()
	}
	return d
}

func scanCryptoDestination(sc scanner) (domain.CryptoDestination, error) {
	var d domain.CryptoDestination
	var chain, createdAt, revokedAt string
	if err := sc.Scan(&d.ID, &d.EngagementID, &chain, &d.Address, &d.Label,
		&d.RegisteredBy, &createdAt, &revokedAt); err != nil {
		return d, err
	}
	d.Chain = domain.Chain(chain)
	d.CreatedAt = parseTime(createdAt)
	d.RevokedAt = parseOptionalTime(revokedAt)
	return d, nil
}

func (s *Store) CreateCryptoDestination(ctx context.Context, d domain.CryptoDestination) error {
	d = s.normalizeCryptoDestination(d)
	if err := d.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_destinations (`+cryptoDestinationCols+`)
		VALUES (?,?,?,?,?,?,?,?)`,
		d.ID, d.EngagementID, string(d.Chain), d.Address, d.Label, d.RegisteredBy,
		formatTime(d.CreatedAt), formatOptionalTime(d.RevokedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoDestination(ctx context.Context, id string) (*domain.CryptoDestination, error) {
	d, err := scanCryptoDestination(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoDestinationCols+` FROM crypto_destinations WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Store) ListCryptoDestinations(ctx context.Context, engagementID string) ([]domain.CryptoDestination, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoDestinationCols+` FROM crypto_destinations WHERE engagement_id=? ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoDestination{}
	for rows.Next() {
		d, err := scanCryptoDestination(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) RevokeCryptoDestination(ctx context.Context, id string, revokedAt ...time.Time) error {
	now := s.nowUTC()
	if len(revokedAt) > 0 && !revokedAt[0].IsZero() {
		now = revokedAt[0].UTC()
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var current string
		err := conn.QueryRowContext(ctx,
			`SELECT revoked_at FROM crypto_destinations WHERE id=?`, id).Scan(&current)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if current != "" {
			return fmt.Errorf("%w: crypto destination %s is already revoked", ErrConflict, id)
		}
		_, err = conn.ExecContext(ctx,
			`UPDATE crypto_destinations SET revoked_at=? WHERE id=?`, formatTime(now), id)
		return mapConstraintErr(err)
	})
}

// --- Proof runs ---

const cryptoProofRunCols = `id, engagement_id, run_id, node_id, kind, status, chain,
	network, source_kind, source_ref, key_finding_id, wallet_address, destination_id,
	destination_address, lab_proof_run_id, intent_hash, plan_hash, capability_json,
	caps_json, result_json, evidence_refs_json, verifier_status, skip_reason, created_by,
	approved_by, created_at, updated_at`

func (s *Store) normalizeCryptoProofRun(r domain.CryptoProofRun) domain.CryptoProofRun {
	if strings.TrimSpace(r.ID) == "" {
		r.ID = "proof_" + uuid.NewString()
	}
	if r.Status == "" {
		r.Status = domain.ProofRequested
	}
	if r.Network == "" {
		r.Network = domain.NetworkLabLocal
	}
	r.CapabilityJSON = v4JSONOr(r.CapabilityJSON, "{}")
	r.CapsJSON = v4JSONOr(r.CapsJSON, "{}")
	r.ResultJSON = v4JSONOr(r.ResultJSON, "{}")
	r.EvidenceRefsJSON = v4JSONOr(r.EvidenceRefsJSON, "[]")
	r.CreatedAt, r.UpdatedAt = s.v4Times(r.CreatedAt, r.UpdatedAt)
	return r
}

func scanCryptoProofRun(sc scanner) (domain.CryptoProofRun, error) {
	var r domain.CryptoProofRun
	var kind, status, chain, network, sourceKind, createdAt, updatedAt string
	if err := sc.Scan(&r.ID, &r.EngagementID, &r.RunID, &r.NodeID, &kind, &status,
		&chain, &network, &sourceKind, &r.SourceRef, &r.KeyFindingID, &r.WalletAddress,
		&r.DestinationID, &r.DestinationAddress, &r.LabProofRunID, &r.IntentHash,
		&r.PlanHash, &r.CapabilityJSON, &r.CapsJSON, &r.ResultJSON, &r.EvidenceRefsJSON,
		&r.VerifierStatus, &r.SkipReason, &r.CreatedBy, &r.ApprovedBy, &createdAt,
		&updatedAt); err != nil {
		return r, err
	}
	r.Kind = domain.ProofKind(kind)
	r.Status = domain.CryptoProofStatus(status)
	r.Chain = domain.Chain(chain)
	r.Network = domain.Network(network)
	r.SourceKind = domain.KeySourceKind(sourceKind)
	r.CreatedAt = parseTime(createdAt)
	r.UpdatedAt = parseTime(updatedAt)
	return r, nil
}

func (s *Store) CreateCryptoProofRun(ctx context.Context, r domain.CryptoProofRun) error {
	r = s.normalizeCryptoProofRun(r)
	if err := r.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_proof_runs (`+cryptoProofRunCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.EngagementID, r.RunID, r.NodeID, string(r.Kind), string(r.Status),
		string(r.Chain), string(r.Network), string(r.SourceKind), r.SourceRef,
		r.KeyFindingID, r.WalletAddress, r.DestinationID, r.DestinationAddress,
		r.LabProofRunID, r.IntentHash, r.PlanHash, r.CapabilityJSON, r.CapsJSON,
		r.ResultJSON, r.EvidenceRefsJSON, r.VerifierStatus, r.SkipReason, r.CreatedBy,
		r.ApprovedBy, formatTime(r.CreatedAt), formatTime(r.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoProofRun(ctx context.Context, id string) (*domain.CryptoProofRun, error) {
	r, err := scanCryptoProofRun(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoProofRunCols+` FROM crypto_proof_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListCryptoProofRuns(ctx context.Context, engagementID string) ([]domain.CryptoProofRun, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoProofRunCols+` FROM crypto_proof_runs WHERE engagement_id=? ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoProofRun{}
	for rows.Next() {
		r, err := scanCryptoProofRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) prepareCryptoProofRunForUpdate(ctx context.Context, r domain.CryptoProofRun) (domain.CryptoProofRun, error) {
	if strings.TrimSpace(r.ID) == "" {
		return domain.CryptoProofRun{}, fmt.Errorf("crypto proof run id is required")
	}
	if r.Status == "" {
		r.Status = domain.ProofRequested
	}
	if r.Network == "" {
		r.Network = domain.NetworkLabLocal
	}
	r.CapabilityJSON = v4JSONOr(r.CapabilityJSON, "{}")
	r.CapsJSON = v4JSONOr(r.CapsJSON, "{}")
	r.ResultJSON = v4JSONOr(r.ResultJSON, "{}")
	r.EvidenceRefsJSON = v4JSONOr(r.EvidenceRefsJSON, "[]")
	if r.CreatedAt.IsZero() {
		existing, err := s.GetCryptoProofRun(ctx, r.ID)
		if err != nil {
			return domain.CryptoProofRun{}, err
		}
		r.CreatedAt = existing.CreatedAt
	} else {
		r.CreatedAt = r.CreatedAt.UTC()
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = s.nowUTC()
	} else {
		r.UpdatedAt = r.UpdatedAt.UTC()
	}
	if err := r.Validate(); err != nil {
		return domain.CryptoProofRun{}, err
	}
	return r, nil
}

func (s *Store) UpdateCryptoProofRun(ctx context.Context, r domain.CryptoProofRun) error {
	r, err := s.prepareCryptoProofRunForUpdate(ctx, r)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE crypto_proof_runs SET engagement_id=?,
		run_id=?, node_id=?, kind=?, status=?, chain=?, network=?, source_kind=?,
		source_ref=?, key_finding_id=?, wallet_address=?, destination_id=?,
		destination_address=?, lab_proof_run_id=?, intent_hash=?, plan_hash=?,
		capability_json=?, caps_json=?, result_json=?, evidence_refs_json=?,
		verifier_status=?, skip_reason=?, created_by=?, approved_by=?, updated_at=?
		WHERE id=?`,
		r.EngagementID, r.RunID, r.NodeID, string(r.Kind), string(r.Status),
		string(r.Chain), string(r.Network), string(r.SourceKind), r.SourceRef,
		r.KeyFindingID, r.WalletAddress, r.DestinationID, r.DestinationAddress,
		r.LabProofRunID, r.IntentHash, r.PlanHash, r.CapabilityJSON, r.CapsJSON,
		r.ResultJSON, r.EvidenceRefsJSON, r.VerifierStatus, r.SkipReason, r.CreatedBy,
		r.ApprovedBy, formatTime(r.UpdatedAt), r.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateCryptoProofRunIfStatus atomically updates a crypto proof run only when
// its persisted status is one of allowedFrom. It returns false with no error
// when the guarded status no longer matches so callers can fail closed without
// downgrading verified/broadcast/terminal proof states.
func (s *Store) UpdateCryptoProofRunIfStatus(ctx context.Context, r domain.CryptoProofRun, allowedFrom ...domain.CryptoProofStatus) (bool, error) {
	if len(allowedFrom) == 0 {
		return false, fmt.Errorf("crypto proof run status guard requires allowed statuses")
	}
	r, err := s.prepareCryptoProofRunForUpdate(ctx, r)
	if err != nil {
		return false, err
	}
	placeholders := make([]string, 0, len(allowedFrom))
	args := []any{
		r.EngagementID, r.RunID, r.NodeID, string(r.Kind), string(r.Status),
		string(r.Chain), string(r.Network), string(r.SourceKind), r.SourceRef,
		r.KeyFindingID, r.WalletAddress, r.DestinationID, r.DestinationAddress,
		r.LabProofRunID, r.IntentHash, r.PlanHash, r.CapabilityJSON, r.CapsJSON,
		r.ResultJSON, r.EvidenceRefsJSON, r.VerifierStatus, r.SkipReason, r.CreatedBy,
		r.ApprovedBy, formatTime(r.UpdatedAt), r.ID,
	}
	for _, status := range allowedFrom {
		if !status.Valid() {
			return false, fmt.Errorf("crypto proof run status guard contains unknown status %q", status)
		}
		placeholders = append(placeholders, "?")
		args = append(args, string(status))
	}
	query := `UPDATE crypto_proof_runs SET engagement_id=?,
		run_id=?, node_id=?, kind=?, status=?, chain=?, network=?, source_kind=?,
		source_ref=?, key_finding_id=?, wallet_address=?, destination_id=?,
		destination_address=?, lab_proof_run_id=?, intent_hash=?, plan_hash=?,
		capability_json=?, caps_json=?, result_json=?, evidence_refs_json=?,
		verifier_status=?, skip_reason=?, created_by=?, approved_by=?, updated_at=?
		WHERE id=? AND status IN (` + strings.Join(placeholders, ",") + `)`
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// --- Wallet findings ---

const cryptoWalletFindingCols = `id, engagement_id, proof_run_id, node_id, evidence_id,
	source_kind, source_ref, artifact_id, path, line, format, chain, address,
	derivation_path, key_fingerprint, raw_sha256, masked_preview, confidence,
	validated, validation_error, provenance_json, created_at, purged_at`

func (s *Store) normalizeCryptoWalletFinding(f domain.CryptoWalletFinding) domain.CryptoWalletFinding {
	if strings.TrimSpace(f.ID) == "" {
		f.ID = "find_" + uuid.NewString()
	}
	f.ProvenanceJSON = v4JSONOr(f.ProvenanceJSON, "{}")
	if f.CreatedAt.IsZero() {
		f.CreatedAt = s.nowUTC()
	} else {
		f.CreatedAt = f.CreatedAt.UTC()
	}
	if !f.PurgedAt.IsZero() {
		f.PurgedAt = f.PurgedAt.UTC()
	}
	return f
}

func scanCryptoWalletFinding(sc scanner) (domain.CryptoWalletFinding, error) {
	var f domain.CryptoWalletFinding
	var evidenceID sql.NullString
	var sourceKind, format, chain, createdAt, purgedAt string
	var validated int
	if err := sc.Scan(&f.ID, &f.EngagementID, &f.ProofRunID, &f.NodeID, &evidenceID,
		&sourceKind, &f.SourceRef, &f.ArtifactID, &f.Path, &f.Line, &format, &chain,
		&f.Address, &f.DerivationPath, &f.KeyFingerprint, &f.RawSHA256,
		&f.MaskedPreview, &f.Confidence, &validated, &f.ValidationError,
		&f.ProvenanceJSON, &createdAt, &purgedAt); err != nil {
		return f, err
	}
	if evidenceID.Valid {
		f.EvidenceID = evidenceID.String
	}
	f.SourceKind = domain.KeySourceKind(sourceKind)
	f.Format = domain.KeyFormat(format)
	f.Chain = domain.Chain(chain)
	f.Validated = validated != 0
	f.CreatedAt = parseTime(createdAt)
	f.PurgedAt = parseOptionalTime(purgedAt)
	return f, nil
}

// UpsertCryptoWalletFinding dedupes findings by (engagement_id,
// key_fingerprint, source_ref), preserving the canonical finding row while
// updating mutable fields.
func (s *Store) UpsertCryptoWalletFinding(ctx context.Context, f domain.CryptoWalletFinding) error {
	f = s.normalizeCryptoWalletFinding(f)
	if err := f.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_wallet_findings (`+cryptoWalletFindingCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id, key_fingerprint, source_ref) DO UPDATE SET
			proof_run_id=excluded.proof_run_id,
			node_id=excluded.node_id,
			evidence_id=excluded.evidence_id,
			source_kind=excluded.source_kind,
			artifact_id=excluded.artifact_id,
			path=excluded.path,
			line=excluded.line,
			format=excluded.format,
			chain=excluded.chain,
			address=excluded.address,
			derivation_path=excluded.derivation_path,
			raw_sha256=excluded.raw_sha256,
			masked_preview=excluded.masked_preview,
			confidence=excluded.confidence,
			validated=excluded.validated,
			validation_error=excluded.validation_error,
			provenance_json=excluded.provenance_json,
			purged_at=excluded.purged_at`,
		f.ID, f.EngagementID, f.ProofRunID, f.NodeID, nullableID(f.EvidenceID),
		string(f.SourceKind), f.SourceRef, f.ArtifactID, f.Path, f.Line,
		string(f.Format), string(f.Chain), f.Address, f.DerivationPath,
		f.KeyFingerprint, f.RawSHA256, f.MaskedPreview, f.Confidence,
		boolInt(f.Validated), f.ValidationError, f.ProvenanceJSON,
		formatTime(f.CreatedAt), formatOptionalTime(f.PurgedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoWalletFinding(ctx context.Context, id string) (*domain.CryptoWalletFinding, error) {
	f, err := scanCryptoWalletFinding(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoWalletFindingCols+` FROM crypto_wallet_findings WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// CountActiveCryptoWalletFindingsByEvidenceID reports how many non-purged
// wallet findings still reference an evidence capture. Purge of the referenced
// capture is blocked while any active wallet finding points at it.
func (s *Store) CountActiveCryptoWalletFindingsByEvidenceID(ctx context.Context, evidenceID string) (int, error) {
	var n int
	if strings.TrimSpace(evidenceID) == "" {
		return 0, nil
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM crypto_wallet_findings WHERE evidence_id=? AND purged_at=''`,
		evidenceID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) ListCryptoWalletFindings(ctx context.Context, engagementID string) ([]domain.CryptoWalletFinding, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoWalletFindingCols+` FROM crypto_wallet_findings WHERE engagement_id=? ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoWalletFinding{}
	for rows.Next() {
		f, err := scanCryptoWalletFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// --- Sweep plans and items ---

const cryptoSweepPlanCols = `id, proof_run_id, engagement_id, chain, network,
	from_address, destination_address, token_scope_json, discovered_tokens_json,
	fee_policy_json, gas_policy_json, plan_json, intent_hash, plan_hash, status,
	skip_reason, created_at, updated_at`

func (s *Store) normalizeCryptoSweepPlan(p domain.CryptoSweepPlan) domain.CryptoSweepPlan {
	if strings.TrimSpace(p.ID) == "" {
		p.ID = "plan_" + uuid.NewString()
	}
	if p.Status == "" {
		p.Status = domain.SweepDraft
	}
	p.TokenScopeJSON = v4JSONOr(p.TokenScopeJSON, "{}")
	p.DiscoveredTokensJSON = v4JSONOr(p.DiscoveredTokensJSON, "[]")
	p.FeePolicyJSON = v4JSONOr(p.FeePolicyJSON, "{}")
	p.GasPolicyJSON = v4JSONOr(p.GasPolicyJSON, "{}")
	p.PlanJSON = v4JSONOr(p.PlanJSON, "{}")
	p.CreatedAt, p.UpdatedAt = s.v4Times(p.CreatedAt, p.UpdatedAt)
	return p
}

func scanCryptoSweepPlan(sc scanner) (domain.CryptoSweepPlan, error) {
	var p domain.CryptoSweepPlan
	var chain, network, status, createdAt, updatedAt string
	if err := sc.Scan(&p.ID, &p.ProofRunID, &p.EngagementID, &chain, &network,
		&p.FromAddress, &p.DestinationAddress, &p.TokenScopeJSON,
		&p.DiscoveredTokensJSON, &p.FeePolicyJSON, &p.GasPolicyJSON, &p.PlanJSON,
		&p.IntentHash, &p.PlanHash, &status, &p.SkipReason, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Chain = domain.Chain(chain)
	p.Network = domain.Network(network)
	p.Status = domain.SweepPlanStatus(status)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) CreateCryptoSweepPlan(ctx context.Context, p domain.CryptoSweepPlan) error {
	p = s.normalizeCryptoSweepPlan(p)
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_sweep_plans (`+cryptoSweepPlanCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.ProofRunID, p.EngagementID, string(p.Chain), string(p.Network),
		p.FromAddress, p.DestinationAddress, p.TokenScopeJSON, p.DiscoveredTokensJSON,
		p.FeePolicyJSON, p.GasPolicyJSON, p.PlanJSON, p.IntentHash, p.PlanHash,
		string(p.Status), p.SkipReason, formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoSweepPlan(ctx context.Context, id string) (*domain.CryptoSweepPlan, error) {
	p, err := scanCryptoSweepPlan(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoSweepPlanCols+` FROM crypto_sweep_plans WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) UpdateCryptoSweepPlan(ctx context.Context, p domain.CryptoSweepPlan) error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("crypto sweep plan id is required")
	}
	if p.Status == "" {
		p.Status = domain.SweepDraft
	}
	p.TokenScopeJSON = v4JSONOr(p.TokenScopeJSON, "{}")
	p.DiscoveredTokensJSON = v4JSONOr(p.DiscoveredTokensJSON, "[]")
	p.FeePolicyJSON = v4JSONOr(p.FeePolicyJSON, "{}")
	p.GasPolicyJSON = v4JSONOr(p.GasPolicyJSON, "{}")
	p.PlanJSON = v4JSONOr(p.PlanJSON, "{}")
	if p.CreatedAt.IsZero() {
		existing, err := s.GetCryptoSweepPlan(ctx, p.ID)
		if err != nil {
			return err
		}
		p.CreatedAt = existing.CreatedAt
	} else {
		p.CreatedAt = p.CreatedAt.UTC()
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = s.nowUTC()
	} else {
		p.UpdatedAt = p.UpdatedAt.UTC()
	}
	if err := p.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE crypto_sweep_plans SET proof_run_id=?,
		engagement_id=?, chain=?, network=?, from_address=?, destination_address=?,
		token_scope_json=?, discovered_tokens_json=?, fee_policy_json=?, gas_policy_json=?,
		plan_json=?, intent_hash=?, plan_hash=?, status=?, skip_reason=?, updated_at=?
		WHERE id=?`,
		p.ProofRunID, p.EngagementID, string(p.Chain), string(p.Network),
		p.FromAddress, p.DestinationAddress, p.TokenScopeJSON, p.DiscoveredTokensJSON,
		p.FeePolicyJSON, p.GasPolicyJSON, p.PlanJSON, p.IntentHash, p.PlanHash,
		string(p.Status), p.SkipReason, formatTime(p.UpdatedAt), p.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListCryptoSweepPlansByProofRun lists plans for one proof run in creation
// order (V5 Task 7 additive query helper; no schema change).
func (s *Store) ListCryptoSweepPlansByProofRun(ctx context.Context, proofRunID string) ([]domain.CryptoSweepPlan, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoSweepPlanCols+` FROM crypto_sweep_plans WHERE proof_run_id=? ORDER BY created_at, id`,
		proofRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoSweepPlan{}
	for rows.Next() {
		p, err := scanCryptoSweepPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListCryptoSweepPlansByEngagement returns all sweep plans for an engagement
// (additive V5 Task 8 query used for per-engagement daily plan cap
// accounting; no schema change).
func (s *Store) ListCryptoSweepPlansByEngagement(ctx context.Context, engagementID string) ([]domain.CryptoSweepPlan, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoSweepPlanCols+` FROM crypto_sweep_plans WHERE engagement_id=? ORDER BY created_at, id`,
		engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoSweepPlan{}
	for rows.Next() {
		p, err := scanCryptoSweepPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const cryptoSweepPlanItemCols = `id, plan_id, asset_kind, asset_id, symbol, decimals,
	amount_atomic, balance_before_atomic, transferable, skip_reason, created_at`

func scanCryptoSweepPlanItem(sc scanner) (domain.CryptoSweepPlanItem, error) {
	var i domain.CryptoSweepPlanItem
	var assetKind, createdAt string
	var transferable int
	if err := sc.Scan(&i.ID, &i.PlanID, &assetKind, &i.AssetID, &i.Symbol, &i.Decimals,
		&i.AmountAtomic, &i.BalanceBeforeAtomic, &transferable, &i.SkipReason,
		&createdAt); err != nil {
		return i, err
	}
	i.AssetKind = domain.CryptoAssetKind(assetKind)
	i.Transferable = transferable != 0
	i.CreatedAt = parseTime(createdAt)
	return i, nil
}

func (s *Store) AddCryptoSweepPlanItem(ctx context.Context, i domain.CryptoSweepPlanItem) error {
	if strings.TrimSpace(i.ID) == "" {
		i.ID = "item_" + uuid.NewString()
	}
	if i.CreatedAt.IsZero() {
		i.CreatedAt = s.nowUTC()
	} else {
		i.CreatedAt = i.CreatedAt.UTC()
	}
	if err := i.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_sweep_plan_items (`+cryptoSweepPlanItemCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		i.ID, i.PlanID, string(i.AssetKind), i.AssetID, i.Symbol, i.Decimals,
		i.AmountAtomic, i.BalanceBeforeAtomic, boolInt(i.Transferable),
		i.SkipReason, formatTime(i.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListCryptoSweepPlanItems(ctx context.Context, planID string) ([]domain.CryptoSweepPlanItem, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoSweepPlanItemCols+` FROM crypto_sweep_plan_items WHERE plan_id=? ORDER BY created_at, id`,
		planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoSweepPlanItem{}
	for rows.Next() {
		i, err := scanCryptoSweepPlanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// --- Asset transfers ---

const cryptoAssetTransferCols = `id, plan_id, proof_run_id, engagement_id, chain,
	network, from_address, to_address, asset_kind, asset_id, asset_ids_json,
	amount_atomic, decimals, fee_amount_atomic, fee_asset, nonce_or_blockhash,
	raw_signed_artifact_id, signed_tx_sha256, tx_hash, status, block_number,
	confirmations, idempotency_key, attempt, approval_confirmation_id,
	approval_tool_id, evidence_id, skip_reason, created_at, updated_at`

func (s *Store) normalizeCryptoAssetTransfer(t domain.CryptoAssetTransfer) domain.CryptoAssetTransfer {
	if strings.TrimSpace(t.ID) == "" {
		t.ID = "tr_" + uuid.NewString()
	}
	if t.Status == "" {
		t.Status = domain.TransferPlanned
	}
	if t.Attempt == 0 {
		t.Attempt = 1
	}
	if strings.TrimSpace(t.FeeAmountAtomic) == "" {
		t.FeeAmountAtomic = "0"
	}
	t.AssetIDsJSON = v4JSONOr(t.AssetIDsJSON, "[]")
	t.CreatedAt, t.UpdatedAt = s.v4Times(t.CreatedAt, t.UpdatedAt)
	return t
}

func scanCryptoAssetTransfer(sc scanner) (domain.CryptoAssetTransfer, error) {
	var t domain.CryptoAssetTransfer
	var chain, network, assetKind, status, createdAt, updatedAt string
	if err := sc.Scan(&t.ID, &t.PlanID, &t.ProofRunID, &t.EngagementID, &chain,
		&network, &t.FromAddress, &t.ToAddress, &assetKind, &t.AssetID,
		&t.AssetIDsJSON, &t.AmountAtomic, &t.Decimals, &t.FeeAmountAtomic,
		&t.FeeAsset, &t.NonceOrBlockhash, &t.RawSignedArtifactID, &t.SignedTxSHA256,
		&t.TxHash, &status, &t.BlockNumber, &t.Confirmations, &t.IdempotencyKey,
		&t.Attempt, &t.ApprovalConfirmationID, &t.ApprovalToolID, &t.EvidenceID,
		&t.SkipReason, &createdAt, &updatedAt); err != nil {
		return t, err
	}
	t.Chain = domain.Chain(chain)
	t.Network = domain.Network(network)
	t.AssetKind = domain.CryptoAssetKind(assetKind)
	t.Status = domain.AssetTransferStatus(status)
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

// ReserveCryptoTransfer atomically reserves an idempotency key and (when set)
// a nonce/tx-hash slot in a BEGIN IMMEDIATE transaction. Duplicate
// idempotency keys, nonce conflicts and tx-hash conflicts fail closed with
// ErrConflict; a missing parent plan fails with ErrNotFound.
func (s *Store) ReserveCryptoTransfer(ctx context.Context, t domain.CryptoAssetTransfer) error {
	t = s.normalizeCryptoAssetTransfer(t)
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var planEngagement, planProofRun, planChain, planNetwork, planFrom, planDest string
		err := conn.QueryRowContext(ctx,
			`SELECT engagement_id, proof_run_id, chain, network, from_address, destination_address
			 FROM crypto_sweep_plans WHERE id=?`, t.PlanID).
			Scan(&planEngagement, &planProofRun, &planChain, &planNetwork, &planFrom, &planDest)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(t.EngagementID) == "" {
			t.EngagementID = planEngagement
		} else if t.EngagementID != planEngagement {
			return fmt.Errorf("%w: crypto transfer engagement does not match plan", ErrConflict)
		}
		if strings.TrimSpace(t.ProofRunID) == "" {
			t.ProofRunID = planProofRun
		} else if t.ProofRunID != planProofRun {
			return fmt.Errorf("%w: crypto transfer proof_run_id does not match plan", ErrConflict)
		}
		if string(t.Chain) != planChain || string(t.Network) != planNetwork ||
			t.FromAddress != planFrom || t.ToAddress != planDest {
			return fmt.Errorf("%w: crypto transfer intent does not match plan", ErrConflict)
		}
		if err := t.Validate(); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO crypto_asset_transfers (`+cryptoAssetTransferCols+`)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			t.ID, t.PlanID, t.ProofRunID, t.EngagementID, string(t.Chain),
			string(t.Network), t.FromAddress, t.ToAddress, string(t.AssetKind),
			t.AssetID, t.AssetIDsJSON, t.AmountAtomic, t.Decimals, t.FeeAmountAtomic,
			t.FeeAsset, t.NonceOrBlockhash, t.RawSignedArtifactID, t.SignedTxSHA256,
			t.TxHash, string(t.Status), t.BlockNumber, t.Confirmations,
			t.IdempotencyKey, t.Attempt, t.ApprovalConfirmationID, t.ApprovalToolID,
			t.EvidenceID, t.SkipReason, formatTime(t.CreatedAt), formatTime(t.UpdatedAt))
		return mapConstraintErr(err)
	})
}

func (s *Store) UpdateCryptoTransfer(ctx context.Context, t domain.CryptoAssetTransfer) error {
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("crypto asset transfer id is required")
	}
	if t.Status == "" {
		t.Status = domain.TransferPlanned
	}
	if t.Attempt == 0 {
		t.Attempt = 1
	}
	if strings.TrimSpace(t.FeeAmountAtomic) == "" {
		t.FeeAmountAtomic = "0"
	}
	t.AssetIDsJSON = v4JSONOr(t.AssetIDsJSON, "[]")
	if t.CreatedAt.IsZero() {
		existing, err := s.GetCryptoTransfer(ctx, t.ID)
		if err != nil {
			return err
		}
		t.CreatedAt = existing.CreatedAt
	} else {
		t.CreatedAt = t.CreatedAt.UTC()
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = s.nowUTC()
	} else {
		t.UpdatedAt = t.UpdatedAt.UTC()
	}
	if err := t.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE crypto_asset_transfers SET plan_id=?,
		proof_run_id=?, engagement_id=?, chain=?, network=?, from_address=?, to_address=?,
		asset_kind=?, asset_id=?, asset_ids_json=?, amount_atomic=?, decimals=?,
		fee_amount_atomic=?, fee_asset=?, nonce_or_blockhash=?, raw_signed_artifact_id=?,
		signed_tx_sha256=?, tx_hash=?, status=?, block_number=?, confirmations=?,
		idempotency_key=?, attempt=?, approval_confirmation_id=?, approval_tool_id=?,
		evidence_id=?, skip_reason=?, updated_at=?
		WHERE id=?`,
		t.PlanID, t.ProofRunID, t.EngagementID, string(t.Chain), string(t.Network),
		t.FromAddress, t.ToAddress, string(t.AssetKind), t.AssetID, t.AssetIDsJSON,
		t.AmountAtomic, t.Decimals, t.FeeAmountAtomic, t.FeeAsset, t.NonceOrBlockhash,
		t.RawSignedArtifactID, t.SignedTxSHA256, t.TxHash, string(t.Status),
		t.BlockNumber, t.Confirmations, t.IdempotencyKey, t.Attempt,
		t.ApprovalConfirmationID, t.ApprovalToolID, t.EvidenceID, t.SkipReason,
		formatTime(t.UpdatedAt), t.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetCryptoTransfer(ctx context.Context, id string) (*domain.CryptoAssetTransfer, error) {
	t, err := scanCryptoAssetTransfer(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoAssetTransferCols+` FROM crypto_asset_transfers WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) ListCryptoTransfersByPlan(ctx context.Context, planID string) ([]domain.CryptoAssetTransfer, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoAssetTransferCols+` FROM crypto_asset_transfers WHERE plan_id=? ORDER BY created_at, id`,
		planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoAssetTransfer{}
	for rows.Next() {
		t, err := scanCryptoAssetTransfer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListCryptoTransfersByProofRun lists transfers for one proof run in creation
// order (V5 Task 7 additive query helper; no schema change).
func (s *Store) ListCryptoTransfersByProofRun(ctx context.Context, proofRunID string) ([]domain.CryptoAssetTransfer, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoAssetTransferCols+` FROM crypto_asset_transfers WHERE proof_run_id=? ORDER BY created_at, id`,
		proofRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoAssetTransfer{}
	for rows.Next() {
		t, err := scanCryptoAssetTransfer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetCryptoTransferByIdempotencyKey returns the transfer reserved for an
// idempotency key (V5 Task 7 additive idempotent execute helper).
func (s *Store) GetCryptoTransferByIdempotencyKey(ctx context.Context, idempotencyKey string) (*domain.CryptoAssetTransfer, error) {
	t, err := scanCryptoAssetTransfer(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoAssetTransferCols+` FROM crypto_asset_transfers WHERE idempotency_key=?`, idempotencyKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// --- Tx evidence ---

const cryptoTxEvidenceCols = `id, transfer_id, proof_run_id, chain, network, tx_hash,
	block_number, block_hash, confirmations, receipt_json, before_balances_json,
	after_balances_json, raw_response_sha256, verification_mode, verifier_actor,
	verified_at, evidence_id, created_at`

func (s *Store) normalizeCryptoTxEvidence(e domain.CryptoTxEvidence) domain.CryptoTxEvidence {
	if strings.TrimSpace(e.ID) == "" {
		e.ID = "txe_" + uuid.NewString()
	}
	e.ReceiptJSON = v4JSONOr(e.ReceiptJSON, "{}")
	e.BeforeBalancesJSON = v4JSONOr(e.BeforeBalancesJSON, "[]")
	e.AfterBalancesJSON = v4JSONOr(e.AfterBalancesJSON, "[]")
	if e.CreatedAt.IsZero() {
		e.CreatedAt = s.nowUTC()
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}
	if !e.VerifiedAt.IsZero() {
		e.VerifiedAt = e.VerifiedAt.UTC()
	}
	return e
}

func scanCryptoTxEvidence(sc scanner) (domain.CryptoTxEvidence, error) {
	var e domain.CryptoTxEvidence
	var chain, network, mode, createdAt, verifiedAt string
	if err := sc.Scan(&e.ID, &e.TransferID, &e.ProofRunID, &chain, &network,
		&e.TxHash, &e.BlockNumber, &e.BlockHash, &e.Confirmations, &e.ReceiptJSON,
		&e.BeforeBalancesJSON, &e.AfterBalancesJSON, &e.RawResponseSHA256, &mode,
		&e.VerifierActor, &verifiedAt, &e.EvidenceID, &createdAt); err != nil {
		return e, err
	}
	e.Chain = domain.Chain(chain)
	e.Network = domain.Network(network)
	e.VerificationMode = domain.TxVerificationMode(mode)
	e.VerifiedAt = parseOptionalTime(verifiedAt)
	e.CreatedAt = parseTime(createdAt)
	return e, nil
}

func (s *Store) CreateCryptoTxEvidence(ctx context.Context, e domain.CryptoTxEvidence) error {
	e = s.normalizeCryptoTxEvidence(e)
	if err := e.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_tx_evidence (`+cryptoTxEvidenceCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.TransferID, e.ProofRunID, string(e.Chain), string(e.Network),
		e.TxHash, e.BlockNumber, e.BlockHash, e.Confirmations, e.ReceiptJSON,
		e.BeforeBalancesJSON, e.AfterBalancesJSON, e.RawResponseSHA256,
		string(e.VerificationMode), e.VerifierActor, formatOptionalTime(e.VerifiedAt),
		e.EvidenceID, formatTime(e.CreatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetCryptoTxEvidence(ctx context.Context, id string) (*domain.CryptoTxEvidence, error) {
	e, err := scanCryptoTxEvidence(s.db.QueryRowContext(ctx,
		`SELECT `+cryptoTxEvidenceCols+` FROM crypto_tx_evidence WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Store) ListCryptoTxEvidence(ctx context.Context, transferID string) ([]domain.CryptoTxEvidence, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cryptoTxEvidenceCols+` FROM crypto_tx_evidence WHERE transfer_id=? ORDER BY created_at, id`,
		transferID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoTxEvidence{}
	for rows.Next() {
		e, err := scanCryptoTxEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Capabilities ---

const cryptoCapabilityCols = `id, engagement_id, chain, network, capability,
	status, reason, detail_json, checked_at`

func (s *Store) normalizeCryptoCapability(c domain.CryptoCapability) domain.CryptoCapability {
	if strings.TrimSpace(c.ID) == "" {
		c.ID = "ccap_" + uuid.NewString()
	}
	c.DetailJSON = v4JSONOr(c.DetailJSON, "{}")
	if c.CheckedAt.IsZero() {
		c.CheckedAt = s.nowUTC()
	} else {
		c.CheckedAt = c.CheckedAt.UTC()
	}
	return c
}

func scanCryptoCapability(sc scanner) (domain.CryptoCapability, error) {
	var c domain.CryptoCapability
	var chain, network, status, checkedAt string
	if err := sc.Scan(&c.ID, &c.EngagementID, &chain, &network, &c.Capability,
		&status, &c.Reason, &c.DetailJSON, &checkedAt); err != nil {
		return c, err
	}
	c.Chain = domain.Chain(chain)
	c.Network = domain.Network(network)
	c.Status = domain.CapabilityStatus(status)
	c.CheckedAt = parseTime(checkedAt)
	return c, nil
}

func (s *Store) UpsertCryptoCapability(ctx context.Context, c domain.CryptoCapability) error {
	c = s.normalizeCryptoCapability(c)
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO crypto_capabilities (`+cryptoCapabilityCols+`)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id, chain, network, capability) DO UPDATE SET
			status=excluded.status,
			reason=excluded.reason,
			detail_json=excluded.detail_json,
			checked_at=excluded.checked_at`,
		c.ID, c.EngagementID, string(c.Chain), string(c.Network), c.Capability,
		string(c.Status), c.Reason, c.DetailJSON, formatTime(c.CheckedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListCryptoCapabilities(ctx context.Context, engagementID string, filters ...string) ([]domain.CryptoCapability, error) {
	query := `SELECT ` + cryptoCapabilityCols + ` FROM crypto_capabilities WHERE engagement_id=?`
	args := []any{engagementID}
	if len(filters) > 0 && strings.TrimSpace(filters[0]) != "" {
		query += ` AND chain=?`
		args = append(args, filters[0])
	}
	if len(filters) > 1 && strings.TrimSpace(filters[1]) != "" {
		query += ` AND network=?`
		args = append(args, filters[1])
	}
	query += ` ORDER BY checked_at, id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CryptoCapability{}
	for rows.Next() {
		c, err := scanCryptoCapability(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
