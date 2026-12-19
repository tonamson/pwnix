package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
)

// U2 KB TTP and detection-rule persistence with FTS5 search. Trust is
// monotonic: a lower-trust upsert never overwrites a higher-trust row unless
// the caller explicitly forces it. Content hashes cover the canonical English
// fields so re-ingesting the same pack is deterministic.

const (
	kbTTPCols = `id, technique_id, tactic, platform, name, description,
	detection_refs_json, playbook_ids_json, source, source_url, source_version,
	license, license_note, trust, provenance_json, content_hash, created_at, updated_at`

	kbTTPColsAliased = `t.id, t.technique_id, t.tactic, t.platform, t.name, t.description,
	t.detection_refs_json, t.playbook_ids_json, t.source, t.source_url, t.source_version,
	t.license, t.license_note, t.trust, t.provenance_json, t.content_hash, t.created_at, t.updated_at`

	kbDetectionRuleCols = `id, technique_id, source, name, description, content,
	source_url, source_version, license, license_note, trust, provenance_json,
	content_hash, created_at, updated_at`

	kbDetectionRuleColsAliased = `d.id, d.technique_id, d.source, d.name, d.description, d.content,
	d.source_url, d.source_version, d.license, d.license_note, d.trust, d.provenance_json,
	d.content_hash, d.created_at, d.updated_at`

	kbSnippetMaxBytes = 4096

	playbookColsAliased = `p.id, p.name, p.version, p.profile, p.description, p.spec_json,
	p.license, p.license_note, p.trust, p.provenance_json, p.content_hash, p.enabled,
	p.created_at, p.updated_at`
)

// ErrTrustProtected is returned when a lower-trust upsert would replace a
// verified or higher-trust KB row. It wraps ErrConflict for API mapping.
var ErrTrustProtected = fmt.Errorf("%w: verified kb content is protected from lower-trust upserts", ErrConflict)

func kbTrustRank(t domain.PlaybookTrust) int {
	switch t {
	case domain.PlaybookTrustVerified:
		return 2
	case domain.PlaybookTrustDerived:
		return 1
	default:
		return 0
	}
}

func normalizeKBTechniqueID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

// normalizeKBJSON replaces omitted/null JSON columns with their canonical
// fallback. json.Marshal(nil []string) emits "null", which must not reach
// domain validation (arrays must start with "["; provenance must be an object).
func normalizeKBJSON(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return fallback
	}
	return raw
}

func normalizeKBTTP(t domain.KB_TTP) domain.KB_TTP {
	t.TechniqueID = normalizeKBTechniqueID(t.TechniqueID)
	t.Tactic = strings.TrimSpace(t.Tactic)
	t.Platform = strings.TrimSpace(t.Platform)
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
	t.Source = strings.TrimSpace(t.Source)
	t.SourceURL = strings.TrimSpace(t.SourceURL)
	t.SourceVersion = strings.TrimSpace(t.SourceVersion)
	t.License = strings.TrimSpace(t.License)
	t.LicenseNote = strings.TrimSpace(t.LicenseNote)
	t.DetectionRefsJSON = normalizeKBJSON(t.DetectionRefsJSON, "[]")
	t.PlaybookIDsJSON = normalizeKBJSON(t.PlaybookIDsJSON, "[]")
	t.ProvenanceJSON = normalizeKBJSON(t.ProvenanceJSON, "{}")
	if t.Trust == "" {
		t.Trust = domain.PlaybookTrustUntrusted
	}
	return t
}

func normalizeDetectionRule(d domain.DetectionRule) domain.DetectionRule {
	d.TechniqueID = normalizeKBTechniqueID(d.TechniqueID)
	d.Source = strings.TrimSpace(d.Source)
	d.Name = strings.TrimSpace(d.Name)
	d.Description = strings.TrimSpace(d.Description)
	d.Content = strings.TrimSpace(d.Content)
	d.SourceURL = strings.TrimSpace(d.SourceURL)
	d.SourceVersion = strings.TrimSpace(d.SourceVersion)
	d.License = strings.TrimSpace(d.License)
	d.LicenseNote = strings.TrimSpace(d.LicenseNote)
	d.ProvenanceJSON = normalizeKBJSON(d.ProvenanceJSON, "{}")
	if d.Trust == "" {
		d.Trust = domain.PlaybookTrustUntrusted
	}
	return d
}

// canonicalKBStringList parses a JSON string array, trims/dedupes/sorts it and
// falls back to the raw text when the JSON is invalid (validation rejects that
// input later). The stable order keeps content hashes deterministic.
func canonicalKBStringList(raw string) []string {
	var items []string
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return []string{}
		}
		return []string{trimmed}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

// ComputeKBTTPContentHash returns the canonical SHA-256 hash for a TTP row.
func ComputeKBTTPContentHash(t domain.KB_TTP) string {
	payload, err := json.Marshal(struct {
		TechniqueID   string   `json:"technique_id"`
		Tactic        string   `json:"tactic"`
		Platform      string   `json:"platform"`
		Name          string   `json:"name"`
		Description   string   `json:"description"`
		DetectionRefs []string `json:"detection_refs"`
		PlaybookIDs   []string `json:"playbook_ids"`
	}{
		TechniqueID:   normalizeKBTechniqueID(t.TechniqueID),
		Tactic:        strings.TrimSpace(t.Tactic),
		Platform:      strings.TrimSpace(t.Platform),
		Name:          strings.TrimSpace(t.Name),
		Description:   strings.TrimSpace(t.Description),
		DetectionRefs: canonicalKBStringList(t.DetectionRefsJSON),
		PlaybookIDs:   canonicalKBStringList(t.PlaybookIDsJSON),
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// ComputeDetectionRuleContentHash returns the canonical SHA-256 hash for a
// detection rule row.
func ComputeDetectionRuleContentHash(d domain.DetectionRule) string {
	payload, err := json.Marshal(struct {
		TechniqueID string `json:"technique_id"`
		Source      string `json:"source"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Content     string `json:"content"`
	}{
		TechniqueID: normalizeKBTechniqueID(d.TechniqueID),
		Source:      strings.TrimSpace(d.Source),
		Name:        strings.TrimSpace(d.Name),
		Description: strings.TrimSpace(d.Description),
		Content:     strings.TrimSpace(d.Content),
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func scanKBTTP(sc scanner) (domain.KB_TTP, error) {
	var t domain.KB_TTP
	var trust, createdAt, updatedAt string
	if err := sc.Scan(&t.ID, &t.TechniqueID, &t.Tactic, &t.Platform, &t.Name, &t.Description,
		&t.DetectionRefsJSON, &t.PlaybookIDsJSON, &t.Source, &t.SourceURL, &t.SourceVersion,
		&t.License, &t.LicenseNote, &trust, &t.ProvenanceJSON, &t.ContentHash,
		&createdAt, &updatedAt); err != nil {
		return t, err
	}
	t.Trust = domain.PlaybookTrust(trust)
	if !t.Trust.Valid() {
		return domain.KB_TTP{}, fmt.Errorf("stored kb ttp %s has invalid trust %q", t.ID, trust)
	}
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func scanDetectionRule(sc scanner) (domain.DetectionRule, error) {
	var d domain.DetectionRule
	var trust, createdAt, updatedAt string
	if err := sc.Scan(&d.ID, &d.TechniqueID, &d.Source, &d.Name, &d.Description, &d.Content,
		&d.SourceURL, &d.SourceVersion, &d.License, &d.LicenseNote, &trust,
		&d.ProvenanceJSON, &d.ContentHash, &createdAt, &updatedAt); err != nil {
		return d, err
	}
	d.Trust = domain.PlaybookTrust(trust)
	if !d.Trust.Valid() {
		return domain.DetectionRule{}, fmt.Errorf("stored detection rule %s has invalid trust %q", d.ID, trust)
	}
	d.CreatedAt = parseTime(createdAt)
	d.UpdatedAt = parseTime(updatedAt)
	return d, nil
}

func (s *Store) GetTTP(ctx context.Context, id string) (*domain.KB_TTP, error) {
	t, err := scanKBTTP(s.db.QueryRowContext(ctx, `SELECT `+kbTTPCols+` FROM kb_ttps WHERE id=?`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// GetTTPByTechniquePlatform resolves the natural TTP key.
func (s *Store) GetTTPByTechniquePlatform(ctx context.Context, techniqueID, platform string) (*domain.KB_TTP, error) {
	t, err := scanKBTTP(s.db.QueryRowContext(ctx,
		`SELECT `+kbTTPCols+` FROM kb_ttps WHERE technique_id=? AND platform=?`,
		normalizeKBTechniqueID(techniqueID), strings.TrimSpace(platform)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpsertTTP inserts or updates a TTP keyed by (technique_id, platform) without
// forcing a trust downgrade.
func (s *Store) UpsertTTP(ctx context.Context, t domain.KB_TTP) (*domain.KB_TTP, error) {
	return s.UpsertTTPForce(ctx, t, false)
}

// UpsertTTPForce is UpsertTTP with an explicit force flag for operator
// corrections that intentionally replace higher-trust content.
func (s *Store) UpsertTTPForce(ctx context.Context, t domain.KB_TTP, force bool) (*domain.KB_TTP, error) {
	if s == nil {
		return nil, errors.New("store: nil")
	}
	t = normalizeKBTTP(t)
	now := s.nowUTC()
	if t.ID == "" {
		t.ID = uuid.NewString()
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	if strings.TrimSpace(t.ContentHash) == "" {
		t.ContentHash = ComputeKBTTPContentHash(t)
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	existing, err := s.GetTTPByTechniquePlatform(ctx, t.TechniqueID, t.Platform)
	switch {
	case err == nil:
		if !force && kbTrustRank(existing.EffectiveTrust()) > kbTrustRank(t.EffectiveTrust()) {
			return nil, fmt.Errorf("%w: kb ttp %s/%s", ErrTrustProtected, t.TechniqueID, t.Platform)
		}
		t.ID = existing.ID
		t.CreatedAt = existing.CreatedAt
	case errors.Is(err, ErrNotFound):
	default:
		return nil, err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO kb_ttps (`+kbTTPCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(technique_id, platform) DO UPDATE SET
		  tactic=excluded.tactic,
		  name=excluded.name,
		  description=excluded.description,
		  detection_refs_json=excluded.detection_refs_json,
		  playbook_ids_json=excluded.playbook_ids_json,
		  source=excluded.source,
		  source_url=excluded.source_url,
		  source_version=excluded.source_version,
		  license=excluded.license,
		  license_note=excluded.license_note,
		  trust=excluded.trust,
		  provenance_json=excluded.provenance_json,
		  content_hash=excluded.content_hash,
		  updated_at=excluded.updated_at`,
		t.ID, t.TechniqueID, t.Tactic, t.Platform, t.Name, t.Description,
		t.DetectionRefsJSON, t.PlaybookIDsJSON, t.Source, t.SourceURL, t.SourceVersion,
		t.License, t.LicenseNote, string(t.Trust), t.ProvenanceJSON, t.ContentHash,
		formatTime(t.CreatedAt), formatTime(t.UpdatedAt))
	if err != nil {
		return nil, mapConstraintErr(err)
	}
	return s.GetTTP(ctx, t.ID)
}

func (s *Store) GetDetectionRule(ctx context.Context, techniqueID, source, name string) (*domain.DetectionRule, error) {
	d, err := scanDetectionRule(s.db.QueryRowContext(ctx,
		`SELECT `+kbDetectionRuleCols+` FROM kb_detection_rules WHERE technique_id=? AND source=? AND name=?`,
		normalizeKBTechniqueID(techniqueID), strings.TrimSpace(source), strings.TrimSpace(name)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// UpsertDetectionRule inserts or updates a rule keyed by
// (technique_id, source, name) without forcing a trust downgrade.
func (s *Store) UpsertDetectionRule(ctx context.Context, d domain.DetectionRule) (*domain.DetectionRule, error) {
	return s.UpsertDetectionRuleForce(ctx, d, false)
}

// UpsertDetectionRuleForce is UpsertDetectionRule with an explicit force flag.
func (s *Store) UpsertDetectionRuleForce(ctx context.Context, d domain.DetectionRule, force bool) (*domain.DetectionRule, error) {
	if s == nil {
		return nil, errors.New("store: nil")
	}
	d = normalizeDetectionRule(d)
	now := s.nowUTC()
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	}
	d.UpdatedAt = now
	if strings.TrimSpace(d.ContentHash) == "" {
		d.ContentHash = ComputeDetectionRuleContentHash(d)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	existing, err := s.GetDetectionRule(ctx, d.TechniqueID, d.Source, d.Name)
	switch {
	case err == nil:
		if !force && kbTrustRank(existing.EffectiveTrust()) > kbTrustRank(d.EffectiveTrust()) {
			return nil, fmt.Errorf("%w: detection rule %s/%s/%s", ErrTrustProtected, d.TechniqueID, d.Source, d.Name)
		}
		d.ID = existing.ID
		d.CreatedAt = existing.CreatedAt
	case errors.Is(err, ErrNotFound):
	default:
		return nil, err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO kb_detection_rules (`+kbDetectionRuleCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(technique_id, source, name) DO UPDATE SET
		  description=excluded.description,
		  content=excluded.content,
		  source_url=excluded.source_url,
		  source_version=excluded.source_version,
		  license=excluded.license,
		  license_note=excluded.license_note,
		  trust=excluded.trust,
		  provenance_json=excluded.provenance_json,
		  content_hash=excluded.content_hash,
		  updated_at=excluded.updated_at`,
		d.ID, d.TechniqueID, d.Source, d.Name, d.Description, d.Content,
		d.SourceURL, d.SourceVersion, d.License, d.LicenseNote, string(d.Trust),
		d.ProvenanceJSON, d.ContentHash, formatTime(d.CreatedAt), formatTime(d.UpdatedAt))
	if err != nil {
		return nil, mapConstraintErr(err)
	}
	return s.GetDetectionRule(ctx, d.TechniqueID, d.Source, d.Name)
}

// ListDetectionRulesByTechnique returns rules ordered deterministically.
func (s *Store) ListDetectionRulesByTechnique(ctx context.Context, techniqueID string) ([]domain.DetectionRule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+kbDetectionRuleCols+` FROM kb_detection_rules WHERE technique_id=? ORDER BY source, name, id`,
		normalizeKBTechniqueID(techniqueID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.DetectionRule{}
	for rows.Next() {
		d, err := scanDetectionRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListPlaybookKB lists the kb_playbooks view, optionally filtered by profile.
func (s *Store) ListPlaybookKB(ctx context.Context, profile string, limit int) ([]domain.Playbook, error) {
	profile = strings.TrimSpace(profile)
	if profile != "" && !domain.PlaybookProfile(profile).Valid() {
		return nil, fmt.Errorf("invalid playbook profile %q", profile)
	}
	limit = normalizeKBSearchLimit(limit)
	query := `SELECT ` + playbookCols + ` FROM kb_playbooks`
	var args []any
	if profile != "" {
		query += ` WHERE profile=?`
		args = append(args, profile)
	}
	query += ` ORDER BY name, version, id LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Playbook{}
	for rows.Next() {
		p, err := scanPlaybook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RebuildKBTTPSFTS rebuilds the external-content FTS index from kb_ttps.
func (s *Store) RebuildKBTTPSFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_ttps_fts(kb_ttps_fts) VALUES('delete-all')`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_ttps_fts(rowid, technique_id, name, description, tactic)
		SELECT rowid, technique_id, name, description, tactic FROM kb_ttps`); err != nil {
		return err
	}
	return tx.Commit()
}

// RebuildKBDetectionRulesFTS rebuilds the detection-rule FTS index.
func (s *Store) RebuildKBDetectionRulesFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts) VALUES('delete-all')`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_detection_rules_fts(rowid, technique_id, name, description, content)
		SELECT rowid, technique_id, name, description, content FROM kb_detection_rules`); err != nil {
		return err
	}
	return tx.Commit()
}

// RebuildKBPlaybooksFTS rebuilds the playbook FTS index.
func (s *Store) RebuildKBPlaybooksFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_playbooks_fts(kb_playbooks_fts) VALUES('delete-all')`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kb_playbooks_fts(rowid, name, version, profile, description)
		SELECT rowid, name, version, profile, description FROM playbooks`); err != nil {
		return err
	}
	return tx.Commit()
}

func normalizeKBSearchLimit(limit int) int {
	if limit <= 0 {
		return kbDefaultSearchLimit
	}
	if limit > kbMaxSearchLimit {
		return kbMaxSearchLimit
	}
	return limit
}

// sanitizeKBSnippet bounds stored text returned by search to max bytes and
// replaces control characters. It never interprets the content.
func sanitizeKBSnippet(s string, max int) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) <= max {
		return out
	}
	cut := 0
	for i := range out {
		if i > max {
			break
		}
		cut = i
	}
	if cut <= 0 {
		return ""
	}
	return strings.TrimSpace(strings.ToValidUTF8(out[:cut], " "))
}

func (s *Store) SearchTTPs(ctx context.Context, query string, limit int) ([]domain.KB_TTP, error) {
	limit = normalizeKBSearchLimit(limit)
	fts := sanitizeFTSQuery(query)
	var rows *sql.Rows
	var err error
	if fts != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+kbTTPColsAliased+` FROM kb_ttps_fts
			JOIN kb_ttps t ON t.rowid = kb_ttps_fts.rowid
			WHERE kb_ttps_fts MATCH ?
			ORDER BY bm25(kb_ttps_fts), t.technique_id, t.platform LIMIT ?`, fts, limit)
	} else if like := kbFallbackLike(query); like != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+kbTTPColsAliased+` FROM kb_ttps t
			WHERE lower(t.technique_id || ' ' || t.name || ' ' || t.description || ' ' || t.tactic || ' ' || t.platform) LIKE ? ESCAPE '\'
			ORDER BY t.technique_id, t.platform, t.id LIMIT ?`, like, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+kbTTPColsAliased+` FROM kb_ttps t
			ORDER BY t.technique_id, t.platform, t.id LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.KB_TTP{}
	for rows.Next() {
		t, err := scanKBTTP(rows)
		if err != nil {
			return nil, err
		}
		t.Name = sanitizeKBSnippet(t.Name, 512)
		t.Description = sanitizeKBSnippet(t.Description, kbSnippetMaxBytes)
		t.Tactic = sanitizeKBSnippet(t.Tactic, 128)
		t.Platform = sanitizeKBSnippet(t.Platform, 64)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) SearchDetectionRules(ctx context.Context, query string, limit int) ([]domain.DetectionRule, error) {
	limit = normalizeKBSearchLimit(limit)
	fts := sanitizeFTSQuery(query)
	var rows *sql.Rows
	var err error
	if fts != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+kbDetectionRuleColsAliased+` FROM kb_detection_rules_fts
			JOIN kb_detection_rules d ON d.rowid = kb_detection_rules_fts.rowid
			WHERE kb_detection_rules_fts MATCH ?
			ORDER BY bm25(kb_detection_rules_fts), d.technique_id, d.source, d.name LIMIT ?`, fts, limit)
	} else if like := kbFallbackLike(query); like != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+kbDetectionRuleColsAliased+` FROM kb_detection_rules d
			WHERE lower(d.technique_id || ' ' || d.source || ' ' || d.name || ' ' || d.description || ' ' || d.content) LIKE ? ESCAPE '\'
			ORDER BY d.technique_id, d.source, d.name, d.id LIMIT ?`, like, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+kbDetectionRuleColsAliased+` FROM kb_detection_rules d
			ORDER BY d.technique_id, d.source, d.name, d.id LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.DetectionRule{}
	for rows.Next() {
		d, err := scanDetectionRule(rows)
		if err != nil {
			return nil, err
		}
		d.Name = sanitizeKBSnippet(d.Name, 512)
		d.Description = sanitizeKBSnippet(d.Description, kbSnippetMaxBytes)
		d.Content = sanitizeKBSnippet(d.Content, kbSnippetMaxBytes)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) SearchPlaybooks(ctx context.Context, query string, limit int) ([]domain.Playbook, error) {
	return s.SearchPlaybooksByProfile(ctx, query, "", limit)
}

// SearchPlaybooksByProfile applies the profile filter in SQL before the limit so
// matches beyond the first unfiltered page are not silently dropped.
func (s *Store) SearchPlaybooksByProfile(ctx context.Context, query, profile string, limit int) ([]domain.Playbook, error) {
	profile = strings.TrimSpace(profile)
	if profile != "" && !domain.PlaybookProfile(profile).Valid() {
		return nil, fmt.Errorf("invalid playbook profile %q", profile)
	}
	limit = normalizeKBSearchLimit(limit)
	fts := sanitizeFTSQuery(query)
	var rows *sql.Rows
	var err error
	if fts != "" {
		sqlQuery := `SELECT ` + playbookColsAliased + ` FROM kb_playbooks_fts
			JOIN playbooks p ON p.rowid = kb_playbooks_fts.rowid
			WHERE kb_playbooks_fts MATCH ?`
		args := []any{fts}
		if profile != "" {
			sqlQuery += ` AND p.profile=?`
			args = append(args, profile)
		}
		sqlQuery += ` ORDER BY bm25(kb_playbooks_fts), p.name, p.version LIMIT ?`
		args = append(args, limit)
		rows, err = s.db.QueryContext(ctx, sqlQuery, args...)
	} else if like := kbFallbackLike(query); like != "" {
		sqlQuery := `SELECT ` + playbookColsAliased + ` FROM playbooks p
			WHERE lower(p.name || ' ' || p.description || ' ' || p.profile || ' ' || p.license || ' ' || p.license_note) LIKE ? ESCAPE '\'`
		args := []any{like}
		if profile != "" {
			sqlQuery += ` AND p.profile=?`
			args = append(args, profile)
		}
		sqlQuery += ` ORDER BY p.name, p.version, p.id LIMIT ?`
		args = append(args, limit)
		rows, err = s.db.QueryContext(ctx, sqlQuery, args...)
	} else {
		sqlQuery := `SELECT ` + playbookColsAliased + ` FROM playbooks p`
		args := []any{}
		if profile != "" {
			sqlQuery += ` WHERE p.profile=?`
			args = append(args, profile)
		}
		sqlQuery += ` ORDER BY p.name, p.version, p.id LIMIT ?`
		args = append(args, limit)
		rows, err = s.db.QueryContext(ctx, sqlQuery, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Playbook{}
	for rows.Next() {
		p, err := scanPlaybook(rows)
		if err != nil {
			return nil, err
		}
		// Search results are compact metadata; the full spec is available from
		// GetPlaybook for callers that need to execute it.
		p.SpecJSON = ""
		p.Description = sanitizeKBSnippet(p.Description, kbSnippetMaxBytes)
		out = append(out, p)
	}
	return out, rows.Err()
}

// kbFallbackLike derives a safe LIKE pattern for a query whose FTS sanitized
// form was empty. Reserved operator-only queries return "" (match-all).
func kbFallbackLike(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return ' '
	}, raw)
	fields := strings.Fields(cleaned)
	usable := fields[:0]
	for _, field := range fields {
		if _, reserved := ftsReservedTerms[field]; reserved {
			continue
		}
		usable = append(usable, field)
	}
	if len(usable) == 0 {
		return ""
	}
	return likeContains(strings.Join(usable, " "))
}
