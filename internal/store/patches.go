package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// V2 U5 kb_patches persistence with SQL-trigger-maintained FTS5 and
// diff_sha256 dedupe. Trust is validated fail-closed and never defaults to
// verified.

const patchCols = `id, cve_id, source, title, repo_url, license, license_note, trust,
	patch_ref, diff_sha256, diff_artifact_id, provenance_json, created_at, updated_at`

func normalizePatchForCreate(p domain.PatchRecord, now time.Time) domain.PatchRecord {
	p.CVEID = normalizeCVEID(p.CVEID)
	p.Trust = p.Trust.Effective()
	if strings.TrimSpace(p.ProvenanceJSON) == "" {
		p.ProvenanceJSON = "{}"
	}
	p.CreatedAt, p.UpdatedAt = normalizeResearchTimes(p.CreatedAt, p.UpdatedAt, now)
	return p
}

func scanPatch(sc scanner) (domain.PatchRecord, error) {
	var p domain.PatchRecord
	var trust, createdAt, updatedAt string
	if err := sc.Scan(&p.ID, &p.CVEID, &p.Source, &p.Title, &p.RepoURL, &p.License,
		&p.LicenseNote, &trust, &p.PatchRef, &p.DiffSHA256, &p.DiffArtifactID,
		&p.ProvenanceJSON, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Trust = domain.PatchTrust(trust)
	if !p.Trust.Valid() {
		return domain.PatchRecord{}, fmt.Errorf("stored patch %s has invalid trust %q", p.ID, trust)
	}
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) InsertPatch(ctx context.Context, patch domain.PatchRecord) error {
	patch = normalizePatchForCreate(patch, s.nowUTC())
	if err := patch.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_patches (`+patchCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		patch.ID, patch.CVEID, patch.Source, patch.Title, patch.RepoURL, patch.License,
		patch.LicenseNote, string(patch.Trust), patch.PatchRef, patch.DiffSHA256,
		patch.DiffArtifactID, patch.ProvenanceJSON, formatTime(patch.CreatedAt), formatTime(patch.UpdatedAt))
	return mapConstraintErr(err)
}

// ImportPatchIfNew inserts a patch unless a row with the same non-empty
// diff_sha256 already exists, in which case the existing row is returned with
// created=false.
func (s *Store) ImportPatchIfNew(ctx context.Context, patch domain.PatchRecord) (domain.PatchRecord, bool, error) {
	patch = normalizePatchForCreate(patch, s.nowUTC())
	if err := patch.Validate(); err != nil {
		return domain.PatchRecord{}, false, err
	}
	var result domain.PatchRecord
	created := false
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if strings.TrimSpace(patch.DiffSHA256) != "" {
			existing, err := scanPatch(conn.QueryRowContext(ctx,
				`SELECT `+patchCols+` FROM kb_patches WHERE diff_sha256=? ORDER BY created_at, id LIMIT 1`,
				patch.DiffSHA256))
			if err == nil {
				result = existing
				created = false
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		_, err := conn.ExecContext(ctx, `INSERT INTO kb_patches (`+patchCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			patch.ID, patch.CVEID, patch.Source, patch.Title, patch.RepoURL, patch.License,
			patch.LicenseNote, string(patch.Trust), patch.PatchRef, patch.DiffSHA256,
			patch.DiffArtifactID, patch.ProvenanceJSON, formatTime(patch.CreatedAt), formatTime(patch.UpdatedAt))
		if err != nil {
			mapped := mapConstraintErr(err)
			if errors.Is(mapped, ErrConflict) && strings.TrimSpace(patch.DiffSHA256) != "" {
				existing, qerr := scanPatch(conn.QueryRowContext(ctx,
					`SELECT `+patchCols+` FROM kb_patches WHERE diff_sha256=? ORDER BY created_at, id LIMIT 1`,
					patch.DiffSHA256))
				if qerr == nil {
					result = existing
					created = false
					return nil
				}
			}
			return mapped
		}
		result = patch
		created = true
		return nil
	})
	if err != nil {
		return domain.PatchRecord{}, false, err
	}
	return result, created, nil
}

func (s *Store) GetPatch(ctx context.Context, id string) (*domain.PatchRecord, error) {
	p, err := scanPatch(s.db.QueryRowContext(ctx, `SELECT `+patchCols+` FROM kb_patches WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListPatches returns patches ordered newest-updated first with deterministic
// id tie-break.
func (s *Store) ListPatches(ctx context.Context) ([]domain.PatchRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+patchCols+` FROM kb_patches ORDER BY updated_at DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PatchRecord{}
	for rows.Next() {
		p, err := scanPatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// FindPatchByCVE returns the most recently updated patch for a CVE
// (case-insensitive canonical CVE id), or ErrNotFound.
func (s *Store) FindPatchByCVE(ctx context.Context, cveID string) (*domain.PatchRecord, error) {
	cveID = normalizeCVEID(cveID)
	if cveID == "" {
		return nil, ErrNotFound
	}
	p, err := scanPatch(s.db.QueryRowContext(ctx,
		`SELECT `+patchCols+` FROM kb_patches WHERE cve_id=? ORDER BY updated_at DESC, created_at DESC, id ASC LIMIT 1`, cveID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// SearchPatchesFTS runs a sanitized FTS5 MATCH over kb_patches_fts, ordered by
// bm25 ascending then cve_id/id, bounded to 50 hits, and returns sanitized
// plain-text snippets <= 240 runes.
func (s *Store) SearchPatchesFTS(ctx context.Context, query string, limit int) ([]domain.PatchSearchHit, error) {
	out := []domain.PatchSearchHit{}
	fts := sanitizeResearchFTSQuery(query)
	if fts == "" {
		return out, nil
	}
	limit = normalizeResearchSearchLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT `+`p.id, p.cve_id, p.source, p.title, p.repo_url, p.license, p.license_note, p.trust,
		p.patch_ref, p.diff_sha256, p.diff_artifact_id, p.provenance_json, p.created_at, p.updated_at,
		snippet(kb_patches_fts, -1, '', '', '...', 16), bm25(kb_patches_fts)
		FROM kb_patches_fts
		JOIN kb_patches p ON p.rowid = kb_patches_fts.rowid
		WHERE kb_patches_fts MATCH ?
		ORDER BY bm25(kb_patches_fts), p.cve_id, p.id
		LIMIT ?`, fts, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hit domain.PatchSearchHit
		var trust, createdAt, updatedAt, snippet string
		if err := rows.Scan(&hit.ID, &hit.CVEID, &hit.Source, &hit.Title, &hit.RepoURL,
			&hit.License, &hit.LicenseNote, &trust, &hit.PatchRef, &hit.DiffSHA256,
			&hit.DiffArtifactID, &hit.ProvenanceJSON, &createdAt, &updatedAt,
			&snippet, &hit.Score); err != nil {
			return nil, err
		}
		hit.Trust = domain.PatchTrust(trust)
		if !hit.Trust.Valid() {
			return nil, fmt.Errorf("stored patch %s has invalid trust %q", hit.ID, trust)
		}
		hit.CreatedAt = parseTime(createdAt)
		hit.UpdatedAt = parseTime(updatedAt)
		hit.Snippet = sanitizeResearchSnippet(snippet)
		out = append(out, hit)
	}
	return out, rows.Err()
}

// RebuildPatchFTS clears and repopulates kb_patches_fts from kb_patches using
// the same content expression as the kb_patches triggers.
func (s *Store) RebuildPatchFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kb_patches_fts`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_patches_fts(rowid, patch_id, cve_id, title, source, content)
		SELECT rowid, id, cve_id, title, source,
		title || ' ' || source || ' ' || cve_id || ' ' || license_note || ' ' || patch_ref
		FROM kb_patches`); err != nil {
		return err
	}
	return tx.Commit()
}
