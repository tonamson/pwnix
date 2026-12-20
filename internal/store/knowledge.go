package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// Knowledge lake persistence (V2 U7). knowledge_items stores metadata and
// artifact references only. The FTS5 index knowledge_items_fts is
// service-managed: writes to it happen in the same transaction as the
// knowledge_items write (there are no triggers), so index and table cannot
// drift apart.

const knowledgeItemCols = `id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, visibility, created_at, updated_at`

const knowledgeItemColsAliased = `k.id, k.kind, k.title, k.content_artifact_id, k.sha256, k.provenance_json, k.license_note, k.trust, k.source_ref, k.version, k.visibility, k.created_at, k.updated_at`

const (
	knowledgeDefaultSearchLimit = 20
	knowledgeMaxSearchLimit     = 100
)

func normalizeKnowledgeItem(k domain.KnowledgeItem) domain.KnowledgeItem {
	k.Trust = k.Trust.Effective()
	k.Visibility = domain.NormalizeKnowledgeVisibility(k.Visibility)
	if strings.TrimSpace(k.ProvenanceJSON) == "" {
		k.ProvenanceJSON = "{}"
	}
	if k.Version == 0 {
		k.Version = 1
	}
	k.CreatedAt, k.UpdatedAt = normalizeCreatedUpdated(k.CreatedAt, k.UpdatedAt)
	return k
}

// CreateKnowledgeItem inserts the item and its FTS entry atomically. Only
// item.Content (sanitized index text) reaches the FTS table; it is never
// written to knowledge_items.
func (s *Store) CreateKnowledgeItem(ctx context.Context, item domain.KnowledgeItem) error {
	item = normalizeKnowledgeItem(item)
	if err := item.Validate(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO knowledge_items (`+knowledgeItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, string(item.Kind), item.Title, item.ContentArtifactID, item.SHA256,
		item.ProvenanceJSON, item.LicenseNote, string(item.Trust), item.SourceRef,
		item.Version, item.Visibility, formatTime(item.CreatedAt), formatTime(item.UpdatedAt))
	if err != nil {
		return mapConstraintErr(err)
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_items_fts(rowid, title, provenance_json, content) VALUES (?,?,?,?)`,
		rowid, item.Title, item.ProvenanceJSON, item.Content); err != nil {
		return err
	}
	return tx.Commit()
}

func scanKnowledgeItem(sc scanner) (domain.KnowledgeItem, error) {
	var k domain.KnowledgeItem
	var kind, trust, visibility, createdAt, updatedAt string
	if err := sc.Scan(&k.ID, &kind, &k.Title, &k.ContentArtifactID, &k.SHA256,
		&k.ProvenanceJSON, &k.LicenseNote, &trust, &k.SourceRef, &k.Version,
		&visibility, &createdAt, &updatedAt); err != nil {
		return k, err
	}
	k.Kind = domain.KnowledgeKind(kind)
	if !k.Kind.Valid() {
		return domain.KnowledgeItem{}, fmt.Errorf("stored knowledge item %s has invalid kind %q", k.ID, kind)
	}
	k.Trust = domain.KnowledgeTrust(trust).Effective()
	if !k.Trust.Valid() {
		return domain.KnowledgeItem{}, fmt.Errorf("stored knowledge item %s has invalid trust %q", k.ID, trust)
	}
	k.Visibility = domain.NormalizeKnowledgeVisibility(visibility)
	if !domain.KnowledgeVisibilityValid(k.Visibility) {
		return domain.KnowledgeItem{}, fmt.Errorf("stored knowledge item %s has invalid visibility %q", k.ID, visibility)
	}
	k.CreatedAt = parseTime(createdAt)
	k.UpdatedAt = parseTime(updatedAt)
	return k, nil
}

// GetKnowledgeItem returns one item by ID regardless of visibility. Default
// lake reads apply the published filter in the service; this raw read exists
// for publish/promotion/export-adjacent paths and must not be exposed directly
// to agents.
func (s *Store) GetKnowledgeItem(ctx context.Context, id string) (*domain.KnowledgeItem, error) {
	k, err := scanKnowledgeItem(s.db.QueryRowContext(ctx, `SELECT `+knowledgeItemCols+` FROM knowledge_items WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// buildKnowledgeFTSQuery turns free text into a safe FTS5 MATCH expression:
// every whitespace-separated token is reduced to letters/digits/-_./, quoted
// and turned into a prefix query. Quotes and FTS operators therefore never
// reach MATCH; an input with no usable token yields "".
func buildKnowledgeFTSQuery(raw string) string {
	fields := strings.Fields(raw)
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		cleaned := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
				return r
			}
			return ' '
		}, field)
		for _, tok := range strings.Fields(cleaned) {
			tok = strings.Trim(tok, "-_.")
			if tok == "" {
				continue
			}
			if utf8.RuneCountInString(tok) > 64 {
				tok = string([]rune(tok)[:64])
			}
			parts = append(parts, `"`+strings.ReplaceAll(tok, `"`, `""`)+`"*`)
			if len(parts) >= 16 {
				return strings.Join(parts, " ")
			}
		}
	}
	return strings.Join(parts, " ")
}

// SearchKnowledgeItemsFTS returns published items matching the sanitized FTS
// query, best match first, ties broken by item ID. An empty/sanitized-empty
// query returns an empty result. Limit defaults to 20 and is capped at 100.
// Provisional (unpublished distiller) rows are never returned.
func (s *Store) SearchKnowledgeItemsFTS(ctx context.Context, query string, limit int) ([]domain.KnowledgeItem, error) {
	return s.searchKnowledgeItemsFTS(ctx, query, "", limit)
}

// SearchKnowledgeItemsFTSByKind is SearchKnowledgeItemsFTS restricted to one
// knowledge kind. The kind is validated before it reaches SQL; provisional
// rows remain invisible.
func (s *Store) SearchKnowledgeItemsFTSByKind(ctx context.Context, query, kind string, limit int) ([]domain.KnowledgeItem, error) {
	k := domain.KnowledgeKind(kind)
	if !k.Valid() {
		return nil, fmt.Errorf("unknown knowledge kind %q", kind)
	}
	return s.searchKnowledgeItemsFTS(ctx, query, string(k), limit)
}

func (s *Store) searchKnowledgeItemsFTS(ctx context.Context, query, kind string, limit int) ([]domain.KnowledgeItem, error) {
	ftsQuery := buildKnowledgeFTSQuery(query)
	if ftsQuery == "" {
		return []domain.KnowledgeItem{}, nil
	}
	if limit <= 0 {
		limit = knowledgeDefaultSearchLimit
	}
	if limit > knowledgeMaxSearchLimit {
		limit = knowledgeMaxSearchLimit
	}
	sqlText := `SELECT ` + knowledgeItemColsAliased + `
		FROM knowledge_items_fts JOIN knowledge_items k ON k.rowid = knowledge_items_fts.rowid
		WHERE knowledge_items_fts MATCH ? AND k.visibility=?`
	args := []any{ftsQuery, domain.KnowledgeVisibilityPublished}
	if kind != "" {
		sqlText += ` AND k.kind=?`
		args = append(args, kind)
	}
	sqlText += ` ORDER BY bm25(knowledge_items_fts), k.id LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KnowledgeItem{}
	for rows.Next() {
		k, err := scanKnowledgeItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// PublishKnowledgeItems flips the given lake rows to visibility='published' in
// one transaction. Every ID must exist; any missing row rolls back all flips
// so a publish cannot expose a partial set. The distiller publish transaction
// performs the same flip inline; this method is the reusable standalone path.
func (s *Store) PublishKnowledgeItems(ctx context.Context, ids []string) error {
	clean := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return errors.New("knowledge item id is required")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return nil
	}
	now := formatTime(s.nowUTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range clean {
		res, err := tx.ExecContext(ctx, `UPDATE knowledge_items
			SET visibility=?, updated_at=? WHERE id=?`, domain.KnowledgeVisibilityPublished, now, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: knowledge item %s", ErrNotFound, id)
		}
	}
	return tx.Commit()
}

// ListProvisionalKnowledgeItemIDsBefore returns provisional lake IDs created
// before the cutoff, oldest first, for audited crash-orphan sweeps. Limit
// defaults to 100 and caps at 1000. A zero cutoff is rejected so an accidental
// call cannot sweep every unpublished row.
func (s *Store) ListProvisionalKnowledgeItemIDsBefore(ctx context.Context, before time.Time, limit int) ([]string, error) {
	if before.IsZero() {
		return nil, errors.New("provisional sweep cutoff is required")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM knowledge_items
		WHERE visibility=? AND created_at < ? ORDER BY created_at, id LIMIT ?`,
		domain.KnowledgeVisibilityProvisional, formatTime(before.UTC()), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DeleteKnowledgeItem removes one lake row and its FTS entry in one
// transaction. The encrypted content-addressed blob is intentionally retained
// (it may be shared by other rows). Missing rows return ErrNotFound.
func (s *Store) DeleteKnowledgeItem(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_items_fts
		WHERE rowid = (SELECT rowid FROM knowledge_items WHERE id=?)`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM knowledge_items WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// UpdateKnowledgeItemTrust advances one lake row's trust monotonically
// (untrusted -> derived -> verified) and returns the updated metadata. Equal or
// lower targets, unknown targets and missing rows return ErrConflict or
// ErrNotFound; the check and update run in one transaction.
func (s *Store) UpdateKnowledgeItemTrust(ctx context.Context, id string, trust domain.KnowledgeTrust, updatedAt time.Time) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	id = strings.TrimSpace(id)
	if id == "" {
		return zero, ErrNotFound
	}
	target := trust.Effective()
	if !target.Valid() {
		return zero, fmt.Errorf("%w: invalid knowledge trust %q", ErrConflict, trust)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	current, err := scanKnowledgeItem(tx.QueryRowContext(ctx,
		`SELECT `+knowledgeItemCols+` FROM knowledge_items WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrNotFound
	}
	if err != nil {
		return zero, err
	}
	if target.Rank() <= current.Trust.Rank() {
		return zero, fmt.Errorf("%w: knowledge item %s trust %s cannot move to %s",
			ErrConflict, id, current.Trust, target)
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	res, err := tx.ExecContext(ctx, `UPDATE knowledge_items SET trust=?, updated_at=? WHERE id=?`,
		string(target), formatTime(updatedAt.UTC()), id)
	if err != nil {
		return zero, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, fmt.Errorf("%w: knowledge item %s", ErrConflict, id)
	}
	current.Trust = target
	current.UpdatedAt = updatedAt.UTC()
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return current, nil
}

func validateStoredKnowledgeProvenance(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' || !json.Valid([]byte(trimmed)) {
		return "", fmt.Errorf("%w: knowledge provenance_json must be a JSON object", ErrConflict)
	}
	if len(trimmed) > 64*1024 {
		return "", fmt.Errorf("%w: knowledge provenance_json exceeds 64 KiB", ErrConflict)
	}
	return trimmed, nil
}

func (s *Store) updateKnowledgeItemFTSEProvenanceTx(ctx context.Context, conn *sql.Conn, id, provenanceJSON string) error {
	// knowledge_items_fts is service-managed (no triggers): keep the FTS
	// provenance metadata column in sync in the same transaction as the row.
	if _, err := conn.ExecContext(ctx, `UPDATE knowledge_items_fts SET provenance_json=?
		WHERE rowid = (SELECT rowid FROM knowledge_items WHERE id=?)`, provenanceJSON, id); err != nil {
		return err
	}
	return nil
}

// UpdateKnowledgeItemTrustWithProvenance atomically advances one lake row's
// trust monotonically (untrusted -> derived -> verified) together with its
// bounded provenance JSON and FTS provenance metadata. Equal/lower targets,
// unknown targets, malformed provenance and missing rows fail closed without
// mutating the row. The caller is responsible for validating/sanitizing the
// provenance JSON before passing it here.
func (s *Store) UpdateKnowledgeItemTrustWithProvenance(ctx context.Context, id string, trust domain.KnowledgeTrust, provenanceJSON string, updatedAt time.Time) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	id = strings.TrimSpace(id)
	if id == "" {
		return zero, ErrNotFound
	}
	target := trust.Effective()
	if !target.Valid() {
		return zero, fmt.Errorf("%w: invalid knowledge trust %q", ErrConflict, trust)
	}
	provenance, err := validateStoredKnowledgeProvenance(provenanceJSON)
	if err != nil {
		return zero, err
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	updatedAt = updatedAt.UTC()
	var out domain.KnowledgeItem
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanKnowledgeItem(conn.QueryRowContext(ctx,
			`SELECT `+knowledgeItemCols+` FROM knowledge_items WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if target.Rank() <= current.Trust.Rank() {
			return fmt.Errorf("%w: knowledge item %s trust %s cannot move to %s",
				ErrConflict, id, current.Trust, target)
		}
		res, err := conn.ExecContext(ctx, `UPDATE knowledge_items SET trust=?, provenance_json=?, updated_at=? WHERE id=?`,
			string(target), provenance, formatTime(updatedAt), id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: knowledge item %s", ErrConflict, id)
		}
		if err := s.updateKnowledgeItemFTSEProvenanceTx(ctx, conn, id, provenance); err != nil {
			return err
		}
		current.Trust = target
		current.ProvenanceJSON = provenance
		current.UpdatedAt = updatedAt
		out = current
		return nil
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

// UpdateKnowledgeItemProvenance updates only one lake row's provenance JSON
// and FTS provenance metadata (trust, content and visibility are unchanged).
// It backs idempotent verified-provenance repair without trust events.
func (s *Store) UpdateKnowledgeItemProvenance(ctx context.Context, id, provenanceJSON string, updatedAt time.Time) (domain.KnowledgeItem, error) {
	var zero domain.KnowledgeItem
	id = strings.TrimSpace(id)
	if id == "" {
		return zero, ErrNotFound
	}
	provenance, err := validateStoredKnowledgeProvenance(provenanceJSON)
	if err != nil {
		return zero, err
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	updatedAt = updatedAt.UTC()
	var out domain.KnowledgeItem
	err = s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := scanKnowledgeItem(conn.QueryRowContext(ctx,
			`SELECT `+knowledgeItemCols+` FROM knowledge_items WHERE id=?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `UPDATE knowledge_items SET provenance_json=?, updated_at=? WHERE id=?`,
			provenance, formatTime(updatedAt), id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: knowledge item %s", ErrConflict, id)
		}
		if err := s.updateKnowledgeItemFTSEProvenanceTx(ctx, conn, id, provenance); err != nil {
			return err
		}
		current.ProvenanceJSON = provenance
		current.UpdatedAt = updatedAt
		out = current
		return nil
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

// RebuildKnowledgeFTS clears and repopulates the FTS index from
// knowledge_items. Because knowledge_items stores only the content artifact
// reference (never the indexed text), rebuild restores title/provenance
// matching but resets the content column: callers that need content search
// afterwards must reindex content through CreateKnowledgeItem or a future
// reindex path.
func (s *Store) RebuildKnowledgeFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_items_fts`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_items_fts(rowid, title, provenance_json, content)
		SELECT rowid, title, provenance_json, '' FROM knowledge_items`); err != nil {
		return err
	}
	return tx.Commit()
}
