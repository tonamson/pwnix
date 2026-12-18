package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/domain"
)

// Knowledge lake persistence (V2 U7). knowledge_items stores metadata and
// artifact references only. The FTS5 index knowledge_items_fts is
// service-managed: writes to it happen in the same transaction as the
// knowledge_items write (there are no triggers), so index and table cannot
// drift apart.

const knowledgeItemCols = `id, kind, title, content_artifact_id, sha256, provenance_json, license_note, trust, source_ref, version, created_at, updated_at`

const knowledgeItemColsAliased = `k.id, k.kind, k.title, k.content_artifact_id, k.sha256, k.provenance_json, k.license_note, k.trust, k.source_ref, k.version, k.created_at, k.updated_at`

const (
	knowledgeDefaultSearchLimit = 20
	knowledgeMaxSearchLimit     = 100
)

func normalizeKnowledgeItem(k domain.KnowledgeItem) domain.KnowledgeItem {
	k.Trust = k.Trust.Effective()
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
	res, err := tx.ExecContext(ctx, `INSERT INTO knowledge_items (`+knowledgeItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, string(item.Kind), item.Title, item.ContentArtifactID, item.SHA256,
		item.ProvenanceJSON, item.LicenseNote, string(item.Trust), item.SourceRef,
		item.Version, formatTime(item.CreatedAt), formatTime(item.UpdatedAt))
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
	var kind, trust, createdAt, updatedAt string
	if err := sc.Scan(&k.ID, &kind, &k.Title, &k.ContentArtifactID, &k.SHA256,
		&k.ProvenanceJSON, &k.LicenseNote, &trust, &k.SourceRef, &k.Version,
		&createdAt, &updatedAt); err != nil {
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
	k.CreatedAt = parseTime(createdAt)
	k.UpdatedAt = parseTime(updatedAt)
	return k, nil
}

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

// SearchKnowledgeItemsFTS returns items matching the sanitized FTS query,
// best match first, ties broken by item ID. An empty/sanitized-empty query
// returns an empty result. Limit defaults to 20 and is capped at 100.
func (s *Store) SearchKnowledgeItemsFTS(ctx context.Context, query string, limit int) ([]domain.KnowledgeItem, error) {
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
	rows, err := s.db.QueryContext(ctx, `SELECT `+knowledgeItemColsAliased+`
		FROM knowledge_items_fts JOIN knowledge_items k ON k.rowid = knowledge_items_fts.rowid
		WHERE knowledge_items_fts MATCH ?
		ORDER BY bm25(knowledge_items_fts), k.id
		LIMIT ?`, ftsQuery, limit)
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
