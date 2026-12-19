package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
)

const (
	kbDefaultSearchLimit = 20
	kbMaxSearchLimit     = 100
	kbScoreKEVBoost      = 5.0
	kbScoreEPSSWeight    = 3.0
	kbScoreRecencyMax    = 1.5
	kbRecencyWindowDays  = 90.0
)

const kbCVECols = `id, cve_id, title, summary, description, cvss_score, cvss_vector, severity,
	cisa_kev, epss_score, published_at, updated_at, status, confidence, content_hash, last_checked_at,
	created_at, vuln_class, tags_json, prerequisites_json, exploitation_steps_json, poc_summary,
	detection, remediation, references_json, has_poc, has_writeup, source_primary`

const kbCVEColsAliased = `c.id, c.cve_id, c.title, c.summary, c.description, c.cvss_score, c.cvss_vector,
	c.severity, c.cisa_kev, c.epss_score, c.published_at, c.updated_at, c.status, c.confidence,
	c.content_hash, c.last_checked_at, c.created_at, c.vuln_class, c.tags_json, c.prerequisites_json,
	c.exploitation_steps_json, c.poc_summary, c.detection, c.remediation, c.references_json,
	c.has_poc, c.has_writeup, c.source_primary`

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

func normalizeCVEID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func defaultJSON(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func scanKBCVE(sc interface{ Scan(...any) error }) (domain.KBCVE, error) {
	var c domain.KBCVE
	var status string
	var kev, hasPOC, hasWriteup int
	var publishedAt, updatedAt, lastCheckedAt, createdAt string
	err := sc.Scan(
		&c.ID, &c.CVEID, &c.Title, &c.Summary, &c.Description, &c.CVSSScore, &c.CVSSVector, &c.Severity,
		&kev, &c.EPSSScore, &publishedAt, &updatedAt, &status, &c.Confidence, &c.ContentHash, &lastCheckedAt,
		&createdAt, &c.VulnClass, &c.TagsJSON, &c.PrerequisitesJSON, &c.ExploitationStepsJSON, &c.POCSummary,
		&c.Detection, &c.Remediation, &c.ReferencesJSON, &hasPOC, &hasWriteup, &c.SourcePrimary,
	)
	if err != nil {
		return c, err
	}
	c.Status = domain.KBStatus(status)
	c.CISAKEV = kev != 0
	c.HasPOC = hasPOC != 0
	c.HasWriteup = hasWriteup != 0
	c.PublishedAt = parseTime(publishedAt)
	c.UpdatedAt = parseTime(updatedAt)
	c.LastCheckedAt = parseTime(lastCheckedAt)
	c.CreatedAt = parseTime(createdAt)
	return c, nil
}

func scanKBCVEWithScore(sc interface{ Scan(...any) error }) (domain.KBCVE, float64, error) {
	var c domain.KBCVE
	var status string
	var kev, hasPOC, hasWriteup int
	var publishedAt, updatedAt, lastCheckedAt, createdAt string
	var score float64
	err := sc.Scan(
		&c.ID, &c.CVEID, &c.Title, &c.Summary, &c.Description, &c.CVSSScore, &c.CVSSVector, &c.Severity,
		&kev, &c.EPSSScore, &publishedAt, &updatedAt, &status, &c.Confidence, &c.ContentHash, &lastCheckedAt,
		&createdAt, &c.VulnClass, &c.TagsJSON, &c.PrerequisitesJSON, &c.ExploitationStepsJSON, &c.POCSummary,
		&c.Detection, &c.Remediation, &c.ReferencesJSON, &hasPOC, &hasWriteup, &c.SourcePrimary, &score,
	)
	if err != nil {
		return c, 0, err
	}
	c.Status = domain.KBStatus(status)
	c.CISAKEV = kev != 0
	c.HasPOC = hasPOC != 0
	c.HasWriteup = hasWriteup != 0
	c.PublishedAt = parseTime(publishedAt)
	c.UpdatedAt = parseTime(updatedAt)
	c.LastCheckedAt = parseTime(lastCheckedAt)
	c.CreatedAt = parseTime(createdAt)
	return c, score, nil
}

// UpsertKBCVE inserts or updates a KB CVE row keyed by canonical cve_id.
// A non-empty content_hash is unique across entries; attempting to attach the
// same hash to a different CVE returns ErrConflict. ID and CreatedAt are
// preserved on update.
func (s *Store) UpsertKBCVE(ctx context.Context, c domain.KBCVE) (*domain.KBCVE, error) {
	c.CVEID = normalizeCVEID(c.CVEID)
	if c.CVEID == "" {
		return nil, errors.New("kb cve_id is required")
	}
	if c.Status == "" {
		c.Status = domain.KBStatusPending
	}
	if !c.Status.Valid() {
		return nil, fmt.Errorf("invalid kb status: %q", c.Status)
	}
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	c.TagsJSON = defaultJSON(c.TagsJSON, "[]")
	c.PrerequisitesJSON = defaultJSON(c.PrerequisitesJSON, "[]")
	c.ExploitationStepsJSON = defaultJSON(c.ExploitationStepsJSON, "[]")
	c.ReferencesJSON = defaultJSON(c.ReferencesJSON, "[]")
	c.ContentHash = strings.TrimSpace(c.ContentHash)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `INSERT INTO kb_cves (`+kbCVECols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET
		  title=excluded.title,
		  summary=excluded.summary,
		  description=excluded.description,
		  cvss_score=excluded.cvss_score,
		  cvss_vector=excluded.cvss_vector,
		  severity=excluded.severity,
		  cisa_kev=excluded.cisa_kev,
		  epss_score=excluded.epss_score,
		  published_at=excluded.published_at,
		  updated_at=excluded.updated_at,
		  status=excluded.status,
		  confidence=excluded.confidence,
		  content_hash=excluded.content_hash,
		  last_checked_at=excluded.last_checked_at,
		  vuln_class=excluded.vuln_class,
		  tags_json=excluded.tags_json,
		  prerequisites_json=excluded.prerequisites_json,
		  exploitation_steps_json=excluded.exploitation_steps_json,
		  poc_summary=excluded.poc_summary,
		  detection=excluded.detection,
		  remediation=excluded.remediation,
		  references_json=excluded.references_json,
		  has_poc=CASE WHEN excluded.has_poc = 1 OR EXISTS (SELECT 1 FROM kb_pocs WHERE kb_pocs.cve_id=kb_cves.cve_id) THEN 1 ELSE 0 END,
		  has_writeup=CASE WHEN excluded.has_writeup = 1 OR EXISTS (SELECT 1 FROM kb_writeups WHERE kb_writeups.cve_id=kb_cves.cve_id) THEN 1 ELSE 0 END,
		  source_primary=excluded.source_primary`,
		c.ID, c.CVEID, c.Title, c.Summary, c.Description, c.CVSSScore, c.CVSSVector, c.Severity,
		boolInt(c.CISAKEV), c.EPSSScore, formatOptionalTime(c.PublishedAt), formatOptionalTime(c.UpdatedAt),
		string(c.Status), c.Confidence, c.ContentHash, formatOptionalTime(c.LastCheckedAt),
		formatOptionalTime(c.CreatedAt), c.VulnClass, c.TagsJSON, c.PrerequisitesJSON,
		c.ExploitationStepsJSON, c.POCSummary, c.Detection, c.Remediation, c.ReferencesJSON,
		boolInt(c.HasPOC), boolInt(c.HasWriteup), c.SourcePrimary)
	if err != nil {
		return nil, mapConstraintErr(err)
	}

	row := tx.QueryRowContext(ctx, `SELECT `+kbCVECols+` FROM kb_cves WHERE cve_id=?`, c.CVEID)
	saved, err := scanKBCVE(row)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &saved, nil
}

func (s *Store) GetKBCVE(ctx context.Context, cveID string) (*domain.KBCVE, error) {
	cveID = normalizeCVEID(cveID)
	if cveID == "" {
		return nil, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+kbCVECols+` FROM kb_cves WHERE cve_id=?`, cveID)
	c, err := scanKBCVE(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// FindKBCVEByContentHash returns the entry holding hash, or ErrNotFound.
func (s *Store) FindKBCVEByContentHash(ctx context.Context, hash string) (*domain.KBCVE, error) {
	hash = strings.TrimSpace(hash)
	if hash == "" {
		return nil, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+kbCVECols+` FROM kb_cves WHERE content_hash=?`, hash)
	c, err := scanKBCVE(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListKBCVEs returns entries ordered by recency (updated_at desc, cve_id asc).
func (s *Store) ListKBCVEs(ctx context.Context, limit, offset int) ([]domain.KBCVE, int, error) {
	limit, offset = normalizeLimitOffset(limit, offset, kbDefaultSearchLimit, kbMaxSearchLimit)
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_cves`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbCVECols+` FROM kb_cves ORDER BY updated_at DESC, cve_id ASC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.KBCVE{}
	for rows.Next() {
		c, err := scanKBCVE(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

func normalizeLimitOffset(limit, offset, def, max int) (int, int) {
	if limit <= 0 {
		limit = def
	}
	if limit > max {
		limit = max
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// KBEntry is the aggregate view of a KB CVE and all its child records.
type KBEntry struct {
	CVE      domain.KBCVE       `json:"cve"`
	Products []domain.KBProduct `json:"products"`
	Sources  []domain.KBSource  `json:"sources"`
	Writeups []domain.KBWriteup `json:"writeups"`
	POCs     []domain.KBPOC     `json:"pocs"`
}

func (s *Store) GetKBEntry(ctx context.Context, cveID string) (*KBEntry, error) {
	cve, err := s.GetKBCVE(ctx, cveID)
	if err != nil {
		return nil, err
	}
	products, err := s.ListKBProducts(ctx, cve.CVEID)
	if err != nil {
		return nil, err
	}
	sources, err := s.ListKBSources(ctx, cve.CVEID)
	if err != nil {
		return nil, err
	}
	writeups, err := s.ListKBWriteups(ctx, cve.CVEID)
	if err != nil {
		return nil, err
	}
	pocs, err := s.ListKBPOCs(ctx, cve.CVEID)
	if err != nil {
		return nil, err
	}
	return &KBEntry{CVE: *cve, Products: products, Sources: sources, Writeups: writeups, POCs: pocs}, nil
}

// KBArtifactIDs returns the distinct non-empty artifact IDs referenced by a
// KB entry's sources/writeups/PoCs. Callers can use it before DeleteKBEntry to
// remove physical artifact files through an artifacts store.
func (s *Store) KBArtifactIDs(ctx context.Context, cveID string) ([]string, error) {
	cveID = normalizeCVEID(cveID)
	rows, err := s.db.QueryContext(ctx, `
		SELECT artifact_id FROM kb_sources WHERE cve_id=? AND artifact_id<>''
		UNION
		SELECT artifact_id FROM kb_writeups WHERE cve_id=? AND artifact_id<>''
		UNION
		SELECT artifact_id FROM kb_pocs WHERE cve_id=? AND artifact_id<>''
		ORDER BY 1`, cveID, cveID, cveID)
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

// DeleteKBEntry removes a KB entry and, via cascade, its products, sources,
// writeups and PoCs. FTS sync runs through triggers. Artifact metadata rows in
// the artifacts table are deleted only when they were referenced by this entry
// and are no longer referenced by any remaining KB child row or external owner
// (tool invocation stdout/stderr/args JSON, case item artifact_refs_json, or
// graph snapshot artifact_id). Shared artifact metadata and all physical files
// are retained. Physical cleanup is owned by the artifacts store/API layer:
// callers should snapshot KBArtifactIDs before deleting, then remove a file
// only when its metadata row is gone after DeleteKBEntry (ErrNotFound from
// GetArtifact), preserving artifacts still referenced elsewhere. The entry
// deletion and metadata cleanup are committed atomically in one transaction.
func (s *Store) DeleteKBEntry(ctx context.Context, cveID string) error {
	cveID = normalizeCVEID(cveID)
	if cveID == "" {
		return ErrNotFound
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		artifactIDs, err := kbArtifactIDsTx(ctx, conn, cveID)
		if err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `DELETE FROM kb_cves WHERE cve_id=?`, cveID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		for _, id := range artifactIDs {
			referenced, err := kbArtifactReferencedTx(ctx, conn, id)
			if err != nil {
				return err
			}
			if !referenced {
				if _, err := conn.ExecContext(ctx, `DELETE FROM artifacts WHERE id=?`, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// txQueryer is the shared subset of *sql.Tx and *sql.Conn used by KB helpers so
// the same SQL can run inside deferred or immediate write transactions.
type txQueryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// kbArtifactReferencedTx reports whether an artifact ID is still referenced by
// any remaining KB row or by an external run/case/graph table. JSON columns are
// scanned only when json_valid() succeeds so malformed legacy JSON is treated
// as no reference rather than aborting deletion.
func kbArtifactReferencedTx(ctx context.Context, tx txQueryer, artifactID string) (bool, error) {
	var referenced int
	err := tx.QueryRowContext(ctx, `
		SELECT
			EXISTS(SELECT 1 FROM kb_sources WHERE artifact_id=?)
			OR EXISTS(SELECT 1 FROM kb_writeups WHERE artifact_id=?)
			OR EXISTS(SELECT 1 FROM kb_pocs WHERE artifact_id=?)
			OR EXISTS(SELECT 1 FROM tool_invocations WHERE stdout_artifact_id=? OR stderr_artifact_id=?)
			OR EXISTS(SELECT 1 FROM graph_snapshots WHERE artifact_id=?)
			OR EXISTS(
				SELECT 1 FROM case_items ci
				WHERE CASE WHEN json_valid(ci.artifact_refs_json)
					THEN EXISTS (SELECT 1 FROM json_tree(ci.artifact_refs_json) jt WHERE jt.type='text' AND jt.value=?)
					ELSE 0 END
			)
			OR EXISTS(
				SELECT 1 FROM tool_invocations ti
				WHERE CASE WHEN json_valid(ti.args_json)
					THEN EXISTS (SELECT 1 FROM json_tree(ti.args_json) jt WHERE jt.type='text' AND jt.value=?)
					ELSE 0 END
			)`,
		artifactID, artifactID, artifactID, artifactID, artifactID, artifactID, artifactID, artifactID).Scan(&referenced)
	if err != nil {
		return false, err
	}
	return referenced != 0, nil
}

func kbArtifactIDsTx(ctx context.Context, tx txQueryer, cveID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT artifact_id FROM kb_sources WHERE cve_id=? AND artifact_id<>''
		UNION
		SELECT artifact_id FROM kb_writeups WHERE cve_id=? AND artifact_id<>''
		UNION
		SELECT artifact_id FROM kb_pocs WHERE cve_id=? AND artifact_id<>''
		ORDER BY 1`, cveID, cveID, cveID)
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

// KBStats is a compact snapshot of Knowledge Base row counts and timestamps
// used by the curator dashboard and library stats APIs.
type KBStats struct {
	Total         int
	Ready         int
	Pending       int
	PendingNoPOC  int
	NeedsReview   int
	Stale         int
	KEV           int
	HasPOC        int
	HasWriteup    int
	Products      int
	Sources       int
	Writeups      int
	POCs          int
	LastUpdated   time.Time
	LastCheckedAt time.Time
}

// GetKBStats aggregates KB entry counts by status plus child-table row counts
// and the most recent updated/last_checked timestamps.
func (s *Store) GetKBStats(ctx context.Context) (KBStats, error) {
	var stats KBStats
	var lastUpdated, lastChecked string
	err := s.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM kb_cves),
			(SELECT COUNT(*) FROM kb_cves WHERE status='ready'),
			(SELECT COUNT(*) FROM kb_cves WHERE status='pending'),
			(SELECT COUNT(*) FROM kb_cves WHERE status='pending' AND has_poc=0),
			(SELECT COUNT(*) FROM kb_cves WHERE status='needs_review'),
			(SELECT COUNT(*) FROM kb_cves WHERE status='stale'),
			(SELECT COUNT(*) FROM kb_cves WHERE cisa_kev=1),
			(SELECT COUNT(*) FROM kb_cves WHERE has_poc=1),
			(SELECT COUNT(*) FROM kb_cves WHERE has_writeup=1),
			(SELECT COUNT(*) FROM kb_products),
			(SELECT COUNT(*) FROM kb_sources),
			(SELECT COUNT(*) FROM kb_writeups),
			(SELECT COUNT(*) FROM kb_pocs),
			COALESCE((SELECT MAX(updated_at) FROM kb_cves WHERE updated_at<>''), ''),
			COALESCE((SELECT MAX(last_checked_at) FROM kb_cves WHERE last_checked_at<>''), '')`).
		Scan(&stats.Total, &stats.Ready, &stats.Pending, &stats.PendingNoPOC, &stats.NeedsReview, &stats.Stale,
			&stats.KEV, &stats.HasPOC, &stats.HasWriteup, &stats.Products, &stats.Sources,
			&stats.Writeups, &stats.POCs, &lastUpdated, &lastChecked)
	if err != nil {
		return stats, err
	}
	stats.LastUpdated = parseTime(lastUpdated)
	stats.LastCheckedAt = parseTime(lastChecked)
	return stats, nil
}

// ListPendingKBCVEsDueRecheck returns pending entries whose last_checked_at is
// older than or equal to cutoff (or missing), oldest-checked first, bounded by
// limit (default 100, max 500). Pending entries are the only recheck targets;
// ready/needs_review/stale entries are never returned.
func (s *Store) ListPendingKBCVEsDueRecheck(ctx context.Context, cutoff time.Time, limit int) ([]domain.KBCVE, error) {
	limit, _ = normalizeLimitOffset(limit, 0, 100, 500)
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbCVECols+` FROM kb_cves
		WHERE status='pending' AND (last_checked_at='' OR last_checked_at <= ?)
		ORDER BY last_checked_at ASC, cve_id ASC LIMIT ?`,
		formatOptionalTime(cutoff), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBCVE{}
	for rows.Next() {
		c, err := scanKBCVE(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const kbProductCols = `id, cve_id, vendor, product, versions_json, cpe_entries_json, source`

func scanKBProduct(sc interface{ Scan(...any) error }) (domain.KBProduct, error) {
	var p domain.KBProduct
	err := sc.Scan(&p.ID, &p.CVEID, &p.Vendor, &p.Product, &p.VersionsJSON, &p.CPEEntriesJSON, &p.Source)
	return p, err
}

func (s *Store) UpsertKBProduct(ctx context.Context, p domain.KBProduct) (domain.KBProduct, error) {
	p.CVEID = normalizeCVEID(p.CVEID)
	if p.CVEID == "" {
		return p, errors.New("kb product cve_id is required")
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	p.VersionsJSON = defaultJSON(p.VersionsJSON, "[]")
	p.CPEEntriesJSON = defaultJSON(p.CPEEntriesJSON, "[]")
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_products (`+kbProductCols+`) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  cve_id=excluded.cve_id, vendor=excluded.vendor, product=excluded.product,
		  versions_json=excluded.versions_json, cpe_entries_json=excluded.cpe_entries_json,
		  source=excluded.source`,
		p.ID, p.CVEID, p.Vendor, p.Product, p.VersionsJSON, p.CPEEntriesJSON, p.Source)
	if err != nil {
		return p, mapConstraintErr(err)
	}
	return p, nil
}

func (s *Store) ListKBProducts(ctx context.Context, cveID string) ([]domain.KBProduct, error) {
	cveID = normalizeCVEID(cveID)
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbProductCols+` FROM kb_products WHERE cve_id=? ORDER BY vendor COLLATE NOCASE, product COLLATE NOCASE, id`, cveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBProduct{}
	for rows.Next() {
		p, err := scanKBProduct(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteKBProduct(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM kb_products WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const kbSourceCols = `id, cve_id, kind, url, title, fetched_at, artifact_id, sha256, license_note, trust`

func scanKBSource(sc interface{ Scan(...any) error }) (domain.KBSource, error) {
	var src domain.KBSource
	var fetchedAt string
	err := sc.Scan(&src.ID, &src.CVEID, &src.Kind, &src.URL, &src.Title, &fetchedAt,
		&src.ArtifactID, &src.SHA256, &src.LicenseNote, &src.Trust)
	if err != nil {
		return src, err
	}
	src.FetchedAt = parseTime(fetchedAt)
	return src, nil
}

func (s *Store) UpsertKBSource(ctx context.Context, src domain.KBSource) (domain.KBSource, error) {
	src.CVEID = normalizeCVEID(src.CVEID)
	if src.CVEID == "" {
		return src, errors.New("kb source cve_id is required")
	}
	if src.ID == "" {
		src.ID = uuid.NewString()
	}
	if src.Trust == "" {
		src.Trust = domain.ArtifactUntrusted
	}
	if !domain.ArtifactTrust(src.Trust).Valid() {
		return src, fmt.Errorf("invalid kb source trust: %q", src.Trust)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_sources (`+kbSourceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  cve_id=excluded.cve_id, kind=excluded.kind, url=excluded.url, title=excluded.title,
		  fetched_at=CASE WHEN excluded.fetched_at<>'' THEN excluded.fetched_at ELSE kb_sources.fetched_at END,
		  artifact_id=excluded.artifact_id, sha256=excluded.sha256,
		  license_note=excluded.license_note, trust=excluded.trust`,
		src.ID, src.CVEID, src.Kind, src.URL, src.Title, formatOptionalTime(src.FetchedAt),
		src.ArtifactID, src.SHA256, src.LicenseNote, src.Trust)
	if err != nil {
		return src, mapConstraintErr(err)
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+kbSourceCols+` FROM kb_sources WHERE id=?`, src.ID)
	saved, err := scanKBSource(row)
	if err != nil {
		return src, err
	}
	return saved, nil
}

func (s *Store) ListKBSources(ctx context.Context, cveID string) ([]domain.KBSource, error) {
	cveID = normalizeCVEID(cveID)
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbSourceCols+` FROM kb_sources WHERE cve_id=? ORDER BY fetched_at, id`, cveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBSource{}
	for rows.Next() {
		src, err := scanKBSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// DeleteKBSource removes a source; dependent writeups/PoCs cascade via FK and
// the parent entry's has_poc/has_writeup flags plus FTS index are refreshed.
func (s *Store) DeleteKBSource(ctx context.Context, id string) error {
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var cveID string
		err := conn.QueryRowContext(ctx, `SELECT cve_id FROM kb_sources WHERE id=?`, id).Scan(&cveID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM kb_sources WHERE id=?`, id); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `UPDATE kb_cves SET
			has_poc = CASE WHEN EXISTS (SELECT 1 FROM kb_pocs WHERE cve_id=kb_cves.cve_id) THEN 1 ELSE 0 END,
			has_writeup = CASE WHEN EXISTS (SELECT 1 FROM kb_writeups WHERE cve_id=kb_cves.cve_id) THEN 1 ELSE 0 END
			WHERE cve_id=?`, cveID); err != nil {
			return err
		}
		return nil
	})
}

const kbWriteupCols = `id, cve_id, source_id, title, summary, language, extracted_steps_json, artifact_id, sha256, created_at`

func scanKBWriteup(sc interface{ Scan(...any) error }) (domain.KBWriteup, error) {
	var w domain.KBWriteup
	var sourceID sql.NullString
	var createdAt string
	err := sc.Scan(&w.ID, &w.CVEID, &sourceID, &w.Title, &w.Summary, &w.Language,
		&w.ExtractedStepsJSON, &w.ArtifactID, &w.SHA256, &createdAt)
	if err != nil {
		return w, err
	}
	w.SourceID = sourceID.String
	w.CreatedAt = parseTime(createdAt)
	return w, nil
}

func (s *Store) UpsertKBWriteup(ctx context.Context, w domain.KBWriteup) (domain.KBWriteup, error) {
	w.CVEID = normalizeCVEID(w.CVEID)
	if w.CVEID == "" {
		return w, errors.New("kb writeup cve_id is required")
	}
	if w.ID == "" {
		w.ID = uuid.NewString()
	}
	w.ExtractedStepsJSON = defaultJSON(w.ExtractedStepsJSON, "[]")
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_writeups (`+kbWriteupCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  cve_id=excluded.cve_id, source_id=excluded.source_id, title=excluded.title,
		  summary=excluded.summary, language=excluded.language,
		  extracted_steps_json=excluded.extracted_steps_json, artifact_id=excluded.artifact_id,
		  sha256=excluded.sha256,
		  created_at=CASE WHEN kb_writeups.created_at<>'' THEN kb_writeups.created_at ELSE excluded.created_at END`,
		w.ID, w.CVEID, nullString(w.SourceID), w.Title, w.Summary, w.Language, w.ExtractedStepsJSON,
		w.ArtifactID, w.SHA256, formatOptionalTime(w.CreatedAt))
	if err != nil {
		return w, mapConstraintErr(err)
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+kbWriteupCols+` FROM kb_writeups WHERE id=?`, w.ID)
	saved, err := scanKBWriteup(row)
	if err != nil {
		return w, err
	}
	return saved, nil
}

func (s *Store) ListKBWriteups(ctx context.Context, cveID string) ([]domain.KBWriteup, error) {
	cveID = normalizeCVEID(cveID)
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbWriteupCols+` FROM kb_writeups WHERE cve_id=? ORDER BY created_at, id`, cveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBWriteup{}
	for rows.Next() {
		w, err := scanKBWriteup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) DeleteKBWriteup(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM kb_writeups WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const kbPOCCols = `id, cve_id, source_id, repo_url, file_url, language, artifact_id, sha256, license_note, summary, created_at`

func scanKBPOC(sc interface{ Scan(...any) error }) (domain.KBPOC, error) {
	var p domain.KBPOC
	var sourceID sql.NullString
	var createdAt string
	err := sc.Scan(&p.ID, &p.CVEID, &sourceID, &p.RepoURL, &p.FileURL, &p.Language,
		&p.ArtifactID, &p.SHA256, &p.LicenseNote, &p.Summary, &createdAt)
	if err != nil {
		return p, err
	}
	p.SourceID = sourceID.String
	p.CreatedAt = parseTime(createdAt)
	return p, nil
}

func (s *Store) UpsertKBPOC(ctx context.Context, p domain.KBPOC) (domain.KBPOC, error) {
	p.CVEID = normalizeCVEID(p.CVEID)
	if p.CVEID == "" {
		return p, errors.New("kb poc cve_id is required")
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO kb_pocs (`+kbPOCCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  cve_id=excluded.cve_id, source_id=excluded.source_id, repo_url=excluded.repo_url,
		  file_url=excluded.file_url, language=excluded.language, artifact_id=excluded.artifact_id,
		  sha256=excluded.sha256, license_note=excluded.license_note, summary=excluded.summary,
		  created_at=CASE WHEN kb_pocs.created_at<>'' THEN kb_pocs.created_at ELSE excluded.created_at END`,
		p.ID, p.CVEID, nullString(p.SourceID), p.RepoURL, p.FileURL, p.Language, p.ArtifactID,
		p.SHA256, p.LicenseNote, p.Summary, formatOptionalTime(p.CreatedAt))
	if err != nil {
		return p, mapConstraintErr(err)
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+kbPOCCols+` FROM kb_pocs WHERE id=?`, p.ID)
	saved, err := scanKBPOC(row)
	if err != nil {
		return p, err
	}
	return saved, nil
}

func (s *Store) GetKBPOC(ctx context.Context, id string) (*domain.KBPOC, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+kbPOCCols+` FROM kb_pocs WHERE id=?`, id)
	p, err := scanKBPOC(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListKBPOCs(ctx context.Context, cveID string) ([]domain.KBPOC, error) {
	cveID = normalizeCVEID(cveID)
	rows, err := s.db.QueryContext(ctx, `SELECT `+kbPOCCols+` FROM kb_pocs WHERE cve_id=? ORDER BY created_at, id`, cveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KBPOC{}
	for rows.Next() {
		p, err := scanKBPOC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteKBPOC(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM kb_pocs WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SearchQuery is the store-level KB search request. Since filters on
// updated_at; Now is an optional clock reference for deterministic recency
// scoring (zero uses time.Now UTC).
type SearchQuery struct {
	Query      string
	Vendor     string
	Product    string
	CVSSMin    float64
	EPSSMin    float64
	KEVOnly    bool
	HasPOC     bool
	HasWriteup bool
	Since      *time.Time
	Status     domain.KBStatus
	Limit      int
	Offset     int
	Now        time.Time
}

// KBSearchHit is a ranked KB search result. Score = BM25 relevance (higher is
// better; 0 for empty-text queries) + KEV boost (5.0) + EPSS boost (3.0 * EPSS)
// + recency boost (up to 1.5 decaying over 90 days from UpdatedAt/LastCheckedAt).
type KBSearchHit struct {
	CVE             domain.KBCVE       `json:"cve"`
	Score           float64            `json:"score"`
	MatchedProducts []domain.KBProduct `json:"matched_products,omitempty"`
}

type SearchResult struct {
	Items []KBSearchHit `json:"items"`
	Total int           `json:"total"`
}

// Shared FTS5 query sanitizer bounds. Every term is quoted and kept short so a
// hostile query can never reach the MATCH parser as syntax.
const (
	ftsMaxInputRunes = 256
	ftsMaxTerms      = 32
	ftsMaxTermRunes  = 64
	kbFTSMaxTerms    = 16
)

// ftsReservedTerms are FTS5 bare-word operators that are dropped before
// quoting; quoting them is safe but dropping matches operator intent without
// turning user text into query syntax.
var ftsReservedTerms = map[string]struct{}{
	"and": {}, "or": {}, "not": {}, "near": {},
}

// sanitizeFTSQuery normalizes free text into a bounded, fully quoted FTS5
// expression (terms are implicitly ANDed). Empty/syntax-only input returns "".
func sanitizeFTSQuery(raw string) string {
	return buildFTSQuery(raw)
}

// buildFTSQuery is the strict variant used by the U2 KB TTP/detection/playbook
// search: up to 32 terms, no prefix syntax.
func buildFTSQuery(raw string) string {
	return buildFTSQueryOpts(raw, ftsMaxTerms, false)
}

// buildKBFTSQuery preserves the M4 CVE search behavior: up to 16 terms and a
// trailing '*' on a term becomes an FTS5 prefix query.
func buildKBFTSQuery(raw string) string {
	return buildFTSQueryOpts(raw, kbFTSMaxTerms, true)
}

func buildFTSQueryOpts(raw string, maxTerms int, allowPrefix bool) string {
	raw = strings.ToValidUTF8(raw, " ")
	if runes := []rune(raw); len(runes) > ftsMaxInputRunes {
		raw = string(runes[:ftsMaxInputRunes])
	}
	fields := strings.Fields(raw)
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		prefix := allowPrefix && strings.HasSuffix(field, "*")
		if prefix {
			field = strings.TrimRight(field, "*")
		}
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
			if _, reserved := ftsReservedTerms[strings.ToLower(tok)]; reserved {
				continue
			}
			if utf8.RuneCountInString(tok) > ftsMaxTermRunes {
				tok = string([]rune(tok)[:ftsMaxTermRunes])
			}
			q := `"` + strings.ReplaceAll(tok, `"`, `""`) + `"`
			if prefix {
				q += "*"
			}
			parts = append(parts, q)
			if len(parts) >= maxTerms {
				return strings.Join(parts, " ")
			}
		}
	}
	return strings.Join(parts, " ")
}

func escapeLike(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func likeContains(s string) string {
	return "%" + escapeLike(strings.TrimSpace(s)) + "%"
}

func kbBoost(c domain.KBCVE, now time.Time) float64 {
	var boost float64
	if c.CISAKEV {
		boost += kbScoreKEVBoost
	}
	epss := c.EPSSScore
	if epss < 0 {
		epss = 0
	}
	if epss > 1 {
		epss = 1
	}
	boost += kbScoreEPSSWeight * epss
	recencyAt := c.UpdatedAt
	if c.LastCheckedAt.After(recencyAt) {
		recencyAt = c.LastCheckedAt
	}
	if !recencyAt.IsZero() {
		ageDays := now.Sub(recencyAt).Hours() / 24
		if ageDays < 0 {
			ageDays = 0
		}
		if ageDays < kbRecencyWindowDays {
			boost += kbScoreRecencyMax * (1 - ageDays/kbRecencyWindowDays)
		}
	}
	return boost
}

// SearchKB runs an optional FTS5 MATCH query plus structured filters and
// returns ranked, deterministically paginated hits. Empty query lists entries
// by updated_at desc (filters still apply). Limit defaults to 20, max 100.
func (s *Store) SearchKB(ctx context.Context, q SearchQuery) (SearchResult, error) {
	if q.Status != "" && !q.Status.Valid() {
		return SearchResult{}, fmt.Errorf("invalid kb status: %q", q.Status)
	}
	limit, offset := normalizeLimitOffset(q.Limit, q.Offset, kbDefaultSearchLimit, kbMaxSearchLimit)
	now := q.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	hasTextQuery := strings.TrimSpace(q.Query) != ""
	ftsQuery := ""
	if hasTextQuery {
		ftsQuery = buildKBFTSQuery(q.Query)
		if ftsQuery == "" {
			return SearchResult{Items: []KBSearchHit{}, Total: 0}, nil
		}
	}

	var b strings.Builder
	args := []any{}
	if hasTextQuery {
		b.WriteString(`SELECT ` + kbCVEColsAliased + `, -bm25(kb_fts) FROM kb_fts JOIN kb_cves c ON c.rowid = kb_fts.rowid WHERE kb_fts MATCH ?`)
		args = append(args, ftsQuery)
	} else {
		b.WriteString(`SELECT ` + kbCVEColsAliased + `, 0.0 FROM kb_cves c WHERE 1=1`)
	}
	if strings.TrimSpace(q.Vendor) != "" {
		b.WriteString(` AND EXISTS (SELECT 1 FROM kb_products p WHERE p.cve_id = c.cve_id AND LOWER(p.vendor) LIKE ? ESCAPE '\')`)
		args = append(args, likeContains(q.Vendor))
	}
	if strings.TrimSpace(q.Product) != "" {
		b.WriteString(` AND EXISTS (SELECT 1 FROM kb_products p WHERE p.cve_id = c.cve_id AND LOWER(p.product) LIKE ? ESCAPE '\')`)
		args = append(args, likeContains(q.Product))
	}
	if q.CVSSMin > 0 {
		b.WriteString(` AND c.cvss_score >= ?`)
		args = append(args, q.CVSSMin)
	}
	if q.EPSSMin > 0 {
		b.WriteString(` AND c.epss_score >= ?`)
		args = append(args, q.EPSSMin)
	}
	if q.KEVOnly {
		b.WriteString(` AND c.cisa_kev = 1`)
	}
	if q.HasPOC {
		b.WriteString(` AND c.has_poc = 1`)
	}
	if q.HasWriteup {
		b.WriteString(` AND c.has_writeup = 1`)
	}
	if q.Since != nil && !q.Since.IsZero() {
		b.WriteString(` AND c.updated_at >= ?`)
		args = append(args, formatTime(*q.Since))
	}
	if q.Status != "" {
		b.WriteString(` AND c.status = ?`)
		args = append(args, string(q.Status))
	}

	rows, err := s.db.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return SearchResult{}, err
	}
	candidates := make([]KBSearchHit, 0)
	for rows.Next() {
		cve, bm, err := scanKBCVEWithScore(rows)
		if err != nil {
			rows.Close()
			return SearchResult{}, err
		}
		score := bm + kbBoost(cve, now)
		candidates = append(candidates, KBSearchHit{CVE: cve, Score: score})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return SearchResult{}, err
	}
	rows.Close()

	sort.SliceStable(candidates, func(i, j int) bool {
		if hasTextQuery && candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		if !candidates[i].CVE.UpdatedAt.Equal(candidates[j].CVE.UpdatedAt) {
			return candidates[i].CVE.UpdatedAt.After(candidates[j].CVE.UpdatedAt)
		}
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].CVE.CVEID < candidates[j].CVE.CVEID
	})

	total := len(candidates)
	page := []KBSearchHit{}
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		page = candidates[offset:end]
	}
	for i := range page {
		products, err := s.ListKBProducts(ctx, page[i].CVE.CVEID)
		if err != nil {
			return SearchResult{}, err
		}
		if strings.TrimSpace(q.Vendor) == "" && strings.TrimSpace(q.Product) == "" {
			page[i].MatchedProducts = products
			continue
		}
		matched := []domain.KBProduct{}
		for _, p := range products {
			if strings.TrimSpace(q.Vendor) != "" && !strings.Contains(strings.ToLower(p.Vendor), strings.ToLower(strings.TrimSpace(q.Vendor))) {
				continue
			}
			if strings.TrimSpace(q.Product) != "" && !strings.Contains(strings.ToLower(p.Product), strings.ToLower(strings.TrimSpace(q.Product))) {
				continue
			}
			matched = append(matched, p)
		}
		page[i].MatchedProducts = matched
	}
	return SearchResult{Items: page, Total: total}, nil
}

// RebuildKBFTS clears and repopulates the FTS5 index from kb_cves plus its
// products/writeups. Safe to run at any time; used after migration/import.
// kb_fts.rowid mirrors kb_cves.rowid; SQLite VACUUM (or any operation that
// renumbers implicit rowids) can break that pairing, so callers/maintenance
// should invoke RebuildKBFTS after VACUUM or restore/import operations.
func (s *Store) RebuildKBFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kb_fts`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_fts(rowid, cve_id, title, summary, description, products, tags, writeup_text)
		SELECT
			c.rowid,
			c.cve_id,
			c.title,
			c.summary,
			c.description,
			COALESCE((SELECT group_concat(p.vendor || ' ' || p.product, ' ') FROM kb_products p WHERE p.cve_id = c.cve_id), ''),
			c.tags_json,
			COALESCE((SELECT group_concat(w.title || ' ' || w.summary || ' ' || w.language || ' ' || w.extracted_steps_json, ' ') FROM kb_writeups w WHERE w.cve_id = c.cve_id), '')
		FROM kb_cves c`); err != nil {
		return err
	}
	return tx.Commit()
}
