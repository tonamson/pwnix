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

	"pwnix/internal/domain"
)

// V2 U5 source asset/index persistence (migration 00029). ReplaceSourceIndex
// is transactional and sanitizes bounded file content into source_fts; source
// findings are never removed by index replacement.

const (
	researchDefaultSearchLimit = 20
	researchMaxSearchLimit     = 50
	researchSnippetMaxRunes    = 240
	researchFTSMaxInputRunes   = 256
	researchFTSMaxTerms        = 8
	researchFTSMinQueryRunes   = 2
	researchFTSMinTermRunes    = 2
	researchFTSMaxTermRunes    = 64
)

const sourceAssetCols = `id, engagement_id, kind, uri, artifact_id, ref_commit, license,
	authorization_note, status, metadata_json, created_at, updated_at`

const sourceFileCols = `id, source_asset_id, path, language, sha256, size, artifact_id, indexed_at`

const sourceSymbolCols = `id, source_asset_id, source_file_id, name, kind, signature,
	language, line, col, metadata_json`

const sourceEdgeCols = `id, source_asset_id, from_symbol_id, to_symbol_id, kind, file_id, line, confidence`

const sourceRouteCols = `id, source_asset_id, source_file_id, method, path, handler,
	auth_required, line, metadata_json`

const sourceSinkCols = `id, source_asset_id, source_file_id, kind, line, snippet_hash,
	confidence, analyzer, metadata_json`

const sourceDepCols = `id, source_asset_id, ecosystem, name, version, license, advisory_refs_json, direct`

const sourceFindingCols = `id, source_asset_id, finding_id, file_id, path, kind, severity,
	title, description, confidence, status, provenance_json, line, created_at, updated_at`

// sanitizeResearchFTSQuery normalizes arbitrary search text into a bounded,
// fully quoted FTS5 expression shared by source and patch search. It trims,
// caps input at 256 runes, rejects queries shorter than 2 runes, strips FTS
// operators/quotes/parentheses/*/^/:/-, splits into at most 8 tokens, drops
// reserved operators and <2-rune tokens, and quotes each remaining token.
// Empty/syntax-only input returns "".
func sanitizeResearchFTSQuery(raw string) string {
	raw = strings.ToValidUTF8(raw, " ")
	raw = strings.TrimSpace(raw)
	runes := []rune(raw)
	if len(runes) > researchFTSMaxInputRunes {
		runes = runes[:researchFTSMaxInputRunes]
	}
	raw = strings.TrimSpace(string(runes))
	if utf8.RuneCountInString(raw) < researchFTSMinQueryRunes {
		return ""
	}
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' {
			return r
		}
		return ' '
	}, raw)
	fields := strings.Fields(cleaned)
	parts := make([]string, 0, researchFTSMaxTerms)
	for _, field := range fields {
		tok := strings.Trim(field, "._")
		if tok == "" {
			continue
		}
		if utf8.RuneCountInString(tok) < researchFTSMinTermRunes {
			continue
		}
		if _, reserved := ftsReservedTerms[strings.ToLower(tok)]; reserved {
			continue
		}
		if utf8.RuneCountInString(tok) > researchFTSMaxTermRunes {
			tok = string([]rune(tok)[:researchFTSMaxTermRunes])
		}
		parts = append(parts, `"`+strings.ReplaceAll(tok, `"`, `""`)+`"`)
		if len(parts) >= researchFTSMaxTerms {
			break
		}
	}
	return strings.Join(parts, " ")
}

func normalizeResearchSearchLimit(limit int) int {
	if limit <= 0 {
		return researchDefaultSearchLimit
	}
	if limit > researchMaxSearchLimit {
		return researchMaxSearchLimit
	}
	return limit
}

// sanitizeResearchSnippet returns bounded plain text for FTS results: valid
// UTF-8, control characters replaced, trimmed and capped at 240 runes. The
// store never interprets HTML; callers render snippets as text.
func sanitizeResearchSnippet(s string) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			b.WriteByte(' ')
			continue
		}
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > researchSnippetMaxRunes {
		runes = runes[:researchSnippetMaxRunes]
	}
	return strings.TrimSpace(string(runes))
}

func normalizeSourceAssetForCreate(a domain.SourceAsset, now time.Time) domain.SourceAsset {
	if a.Status == "" {
		a.Status = domain.SourceStatusUploaded
	}
	if strings.TrimSpace(a.MetadataJSON) == "" {
		a.MetadataJSON = "{}"
	}
	a.CreatedAt, a.UpdatedAt = normalizeResearchTimes(a.CreatedAt, a.UpdatedAt, now)
	return a
}

func normalizeResearchTimes(createdAt, updatedAt, now time.Time) (time.Time, time.Time) {
	if createdAt.IsZero() {
		createdAt = now
	} else {
		createdAt = createdAt.UTC()
	}
	if updatedAt.IsZero() {
		updatedAt = createdAt
	} else {
		updatedAt = updatedAt.UTC()
	}
	return createdAt, updatedAt
}

func scanSourceAsset(sc scanner) (domain.SourceAsset, error) {
	var a domain.SourceAsset
	var kind, status, createdAt, updatedAt string
	if err := sc.Scan(&a.ID, &a.EngagementID, &kind, &a.URI, &a.ArtifactID,
		&a.RefCommit, &a.License, &a.AuthorizationNote, &status, &a.MetadataJSON,
		&createdAt, &updatedAt); err != nil {
		return a, err
	}
	a.Kind = domain.SourceAssetKind(kind)
	if !a.Kind.Valid() {
		return domain.SourceAsset{}, fmt.Errorf("stored source asset %s has invalid kind %q", a.ID, kind)
	}
	a.Status = domain.SourceAssetStatus(status)
	if !a.Status.Valid() {
		return domain.SourceAsset{}, fmt.Errorf("stored source asset %s has invalid status %q", a.ID, status)
	}
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) CreateSourceAsset(ctx context.Context, asset domain.SourceAsset) error {
	asset = normalizeSourceAssetForCreate(asset, s.nowUTC())
	if err := asset.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO source_assets (`+sourceAssetCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		asset.ID, asset.EngagementID, string(asset.Kind), asset.URI, asset.ArtifactID,
		asset.RefCommit, asset.License, asset.AuthorizationNote, string(asset.Status),
		asset.MetadataJSON, formatTime(asset.CreatedAt), formatTime(asset.UpdatedAt))
	return mapConstraintErr(err)
}

// UpdateSourceAssetIngested updates the pre-created placeholder source asset
// with finalized ingestion metadata. It preserves the row id and the
// authorization_note stored on source_assets only.
func (s *Store) UpdateSourceAssetIngested(ctx context.Context, id, artifactID, refCommit, license, authorizationNote string, updatedAt time.Time) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("source asset id is required")
	}
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE source_assets SET artifact_id=?, ref_commit=?, license=?, authorization_note=?, status=?, metadata_json=?, updated_at=? WHERE id=?`,
		artifactID, refCommit, license, authorizationNote, string(domain.SourceStatusUploaded), "{}", formatTime(updatedAt.UTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetSourceAsset(ctx context.Context, id string) (*domain.SourceAsset, error) {
	a, err := scanSourceAsset(s.db.QueryRowContext(ctx, `SELECT `+sourceAssetCols+` FROM source_assets WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ListSourceAssetsByEngagement(ctx context.Context, engagementID string) ([]domain.SourceAsset, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceAssetCols+` FROM source_assets WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceAsset{}
	for rows.Next() {
		a, err := scanSourceAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateSourceAssetStatus(ctx context.Context, id string, status domain.SourceAssetStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown source asset status %q", status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE source_assets SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ReplaceSourceIndex transactionally replaces all index rows and FTS rows for
// an asset. Stale files/symbols/edges/routes/sinks/deps and their FTS rows are
// deleted; source_findings are preserved. Validation happens before the
// transaction so invalid input leaves the previous index intact.
func (s *Store) ReplaceSourceIndex(ctx context.Context, assetID string, files []domain.SourceFile, symbols []domain.SourceSymbol, edges []domain.SourceEdge, routes []domain.SourceRoute, sinks []domain.SourceSink, deps []domain.SourceDep) error {
	if strings.TrimSpace(assetID) == "" {
		return fmt.Errorf("source asset id is required")
	}
	now := s.nowUTC()

	normFiles := make([]domain.SourceFile, len(files))
	for i, f := range files {
		if strings.TrimSpace(f.SourceAssetID) == "" {
			f.SourceAssetID = assetID
		}
		if f.SourceAssetID != assetID {
			return fmt.Errorf("source file %s belongs to asset %q, not %q", f.ID, f.SourceAssetID, assetID)
		}
		if strings.TrimSpace(f.Language) == "" {
			f.Language = "other"
		}
		if len(f.Content) > domain.MaxSourceContentBytes {
			return fmt.Errorf("source file %s content exceeds %d bytes", f.ID, domain.MaxSourceContentBytes)
		}
		if err := f.Validate(); err != nil {
			return err
		}
		sha, err := domain.NormalizeSourceSHA256(f.SHA256)
		if err != nil {
			return err
		}
		f.SHA256 = sha
		f.Content = domain.SanitizeSourceContent(f.Content)
		if len(f.Content) > domain.MaxSourceContentBytes {
			return fmt.Errorf("source file %s sanitized content exceeds %d bytes", f.ID, domain.MaxSourceContentBytes)
		}
		if f.IndexedAt.IsZero() {
			f.IndexedAt = now
		} else {
			f.IndexedAt = f.IndexedAt.UTC()
		}
		normFiles[i] = f
	}
	sort.Slice(normFiles, func(i, j int) bool {
		if normFiles[i].Path != normFiles[j].Path {
			return normFiles[i].Path < normFiles[j].Path
		}
		return normFiles[i].ID < normFiles[j].ID
	})

	normSymbols := make([]domain.SourceSymbol, len(symbols))
	for i, sym := range symbols {
		if strings.TrimSpace(sym.SourceAssetID) == "" {
			sym.SourceAssetID = assetID
		}
		if sym.SourceAssetID != assetID {
			return fmt.Errorf("source symbol %s belongs to asset %q, not %q", sym.ID, sym.SourceAssetID, assetID)
		}
		if strings.TrimSpace(sym.MetadataJSON) == "" {
			sym.MetadataJSON = "{}"
		}
		if err := sym.Validate(); err != nil {
			return err
		}
		normSymbols[i] = sym
	}
	sort.Slice(normSymbols, func(i, j int) bool { return normSymbols[i].ID < normSymbols[j].ID })

	normEdges := make([]domain.SourceEdge, len(edges))
	for i, edge := range edges {
		if strings.TrimSpace(edge.SourceAssetID) == "" {
			edge.SourceAssetID = assetID
		}
		if edge.SourceAssetID != assetID {
			return fmt.Errorf("source edge %s belongs to asset %q, not %q", edge.ID, edge.SourceAssetID, assetID)
		}
		if strings.TrimSpace(edge.Confidence) == "" {
			edge.Confidence = "heuristic"
		}
		if err := edge.Validate(); err != nil {
			return err
		}
		normEdges[i] = edge
	}
	sort.Slice(normEdges, func(i, j int) bool { return normEdges[i].ID < normEdges[j].ID })

	normRoutes := make([]domain.SourceRoute, len(routes))
	for i, rt := range routes {
		if strings.TrimSpace(rt.SourceAssetID) == "" {
			rt.SourceAssetID = assetID
		}
		if rt.SourceAssetID != assetID {
			return fmt.Errorf("source route %s belongs to asset %q, not %q", rt.ID, rt.SourceAssetID, assetID)
		}
		if strings.TrimSpace(rt.MetadataJSON) == "" {
			rt.MetadataJSON = "{}"
		}
		if err := rt.Validate(); err != nil {
			return err
		}
		normRoutes[i] = rt
	}
	sort.Slice(normRoutes, func(i, j int) bool { return normRoutes[i].ID < normRoutes[j].ID })

	normSinks := make([]domain.SourceSink, len(sinks))
	for i, sink := range sinks {
		if strings.TrimSpace(sink.SourceAssetID) == "" {
			sink.SourceAssetID = assetID
		}
		if sink.SourceAssetID != assetID {
			return fmt.Errorf("source sink %s belongs to asset %q, not %q", sink.ID, sink.SourceAssetID, assetID)
		}
		if strings.TrimSpace(sink.Confidence) == "" {
			sink.Confidence = "heuristic"
		}
		if strings.TrimSpace(sink.MetadataJSON) == "" {
			sink.MetadataJSON = "{}"
		}
		if err := sink.Validate(); err != nil {
			return err
		}
		normSinks[i] = sink
	}
	sort.Slice(normSinks, func(i, j int) bool { return normSinks[i].ID < normSinks[j].ID })

	normDeps := make([]domain.SourceDep, len(deps))
	for i, dep := range deps {
		if strings.TrimSpace(dep.SourceAssetID) == "" {
			dep.SourceAssetID = assetID
		}
		if dep.SourceAssetID != assetID {
			return fmt.Errorf("source dep %s belongs to asset %q, not %q", dep.ID, dep.SourceAssetID, assetID)
		}
		if strings.TrimSpace(dep.AdvisoryRefsJSON) == "" {
			dep.AdvisoryRefsJSON = "[]"
		}
		if err := dep.Validate(); err != nil {
			return err
		}
		normDeps[i] = dep
	}
	sort.Slice(normDeps, func(i, j int) bool { return normDeps[i].ID < normDeps[j].ID })

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM source_assets WHERE id=?`, assetID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM source_fts WHERE source_asset_id=?`, assetID); err != nil {
		return err
	}
	for _, table := range []string{"source_symbols", "source_edges", "source_routes", "source_sinks", "source_deps", "source_files"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE source_asset_id=?`, assetID); err != nil {
			return err
		}
	}
	for _, f := range normFiles {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_files (`+sourceFileCols+`) VALUES (?,?,?,?,?,?,?,?)`,
			f.ID, f.SourceAssetID, f.Path, f.Language, f.SHA256, f.Size, f.ArtifactID, formatTime(f.IndexedAt)); err != nil {
			return mapConstraintErr(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_fts (path, content, source_asset_id, source_file_id) VALUES (?,?,?,?)`,
			f.Path, f.Content, f.SourceAssetID, f.ID); err != nil {
			return mapConstraintErr(err)
		}
	}
	for _, sym := range normSymbols {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_symbols (`+sourceSymbolCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			sym.ID, sym.SourceAssetID, sym.SourceFileID, sym.Name, sym.Kind, sym.Signature,
			sym.Language, sym.Line, sym.Col, sym.MetadataJSON); err != nil {
			return mapConstraintErr(err)
		}
	}
	for _, edge := range normEdges {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_edges (`+sourceEdgeCols+`) VALUES (?,?,?,?,?,?,?,?)`,
			edge.ID, edge.SourceAssetID, edge.FromSymbolID, edge.ToSymbolID, edge.Kind,
			edge.FileID, edge.Line, edge.Confidence); err != nil {
			return mapConstraintErr(err)
		}
	}
	for _, rt := range normRoutes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_routes (`+sourceRouteCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
			rt.ID, rt.SourceAssetID, rt.SourceFileID, rt.Method, rt.Path, rt.Handler,
			boolToInt(rt.AuthRequired), rt.Line, rt.MetadataJSON); err != nil {
			return mapConstraintErr(err)
		}
	}
	for _, sink := range normSinks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_sinks (`+sourceSinkCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
			sink.ID, sink.SourceAssetID, sink.SourceFileID, sink.Kind, sink.Line,
			sink.SnippetHash, sink.Confidence, sink.Analyzer, sink.MetadataJSON); err != nil {
			return mapConstraintErr(err)
		}
	}
	for _, dep := range normDeps {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_deps (`+sourceDepCols+`) VALUES (?,?,?,?,?,?,?,?)`,
			dep.ID, dep.SourceAssetID, dep.Ecosystem, dep.Name, dep.Version, dep.License,
			dep.AdvisoryRefsJSON, boolToInt(dep.Direct)); err != nil {
			return mapConstraintErr(err)
		}
	}
	return tx.Commit()
}

func scanSourceFile(sc scanner) (domain.SourceFile, error) {
	var f domain.SourceFile
	var indexedAt string
	if err := sc.Scan(&f.ID, &f.SourceAssetID, &f.Path, &f.Language, &f.SHA256, &f.Size, &f.ArtifactID, &indexedAt); err != nil {
		return f, err
	}
	f.IndexedAt = parseTime(indexedAt)
	return f, nil
}

func (s *Store) ListSourceFilesByAsset(ctx context.Context, assetID string) ([]domain.SourceFile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceFileCols+` FROM source_files WHERE source_asset_id=? ORDER BY path, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceFile{}
	for rows.Next() {
		f, err := scanSourceFile(rows)
		if err != nil {
			return nil, err
		}
		f.Content = ""
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) GetSourceFileByPath(ctx context.Context, assetID, filePath string) (*domain.SourceFile, error) {
	f, err := scanSourceFile(s.db.QueryRowContext(ctx,
		`SELECT `+sourceFileCols+` FROM source_files WHERE source_asset_id=? AND path=?`, assetID, filePath))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	f.Content = ""
	return &f, nil
}

func (s *Store) ListSourceSymbolsByAsset(ctx context.Context, assetID string) ([]domain.SourceSymbol, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceSymbolCols+` FROM source_symbols WHERE source_asset_id=? ORDER BY line, col, name, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceSymbol{}
	for rows.Next() {
		var sym domain.SourceSymbol
		if err := rows.Scan(&sym.ID, &sym.SourceAssetID, &sym.SourceFileID, &sym.Name, &sym.Kind,
			&sym.Signature, &sym.Language, &sym.Line, &sym.Col, &sym.MetadataJSON); err != nil {
			return nil, err
		}
		out = append(out, sym)
	}
	return out, rows.Err()
}

func (s *Store) ListSourceEdgesByAsset(ctx context.Context, assetID string) ([]domain.SourceEdge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceEdgeCols+` FROM source_edges WHERE source_asset_id=? ORDER BY line, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceEdge{}
	for rows.Next() {
		var e domain.SourceEdge
		if err := rows.Scan(&e.ID, &e.SourceAssetID, &e.FromSymbolID, &e.ToSymbolID, &e.Kind,
			&e.FileID, &e.Line, &e.Confidence); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListSourceRoutesByAsset(ctx context.Context, assetID string) ([]domain.SourceRoute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceRouteCols+` FROM source_routes WHERE source_asset_id=? ORDER BY path, method, line, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceRoute{}
	for rows.Next() {
		var r domain.SourceRoute
		var auth int
		if err := rows.Scan(&r.ID, &r.SourceAssetID, &r.SourceFileID, &r.Method, &r.Path,
			&r.Handler, &auth, &r.Line, &r.MetadataJSON); err != nil {
			return nil, err
		}
		r.AuthRequired = auth != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListSourceSinksByAsset(ctx context.Context, assetID string) ([]domain.SourceSink, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceSinkCols+` FROM source_sinks WHERE source_asset_id=? ORDER BY line, kind, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceSink{}
	for rows.Next() {
		var sk domain.SourceSink
		if err := rows.Scan(&sk.ID, &sk.SourceAssetID, &sk.SourceFileID, &sk.Kind, &sk.Line,
			&sk.SnippetHash, &sk.Confidence, &sk.Analyzer, &sk.MetadataJSON); err != nil {
			return nil, err
		}
		out = append(out, sk)
	}
	return out, rows.Err()
}

func (s *Store) ListSourceDepsByAsset(ctx context.Context, assetID string) ([]domain.SourceDep, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceDepCols+` FROM source_deps WHERE source_asset_id=? ORDER BY ecosystem, name, version, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceDep{}
	for rows.Next() {
		var d domain.SourceDep
		var direct int
		if err := rows.Scan(&d.ID, &d.SourceAssetID, &d.Ecosystem, &d.Name, &d.Version,
			&d.License, &d.AdvisoryRefsJSON, &direct); err != nil {
			return nil, err
		}
		d.Direct = direct != 0
		out = append(out, d)
	}
	return out, rows.Err()
}

// SearchSourceFilesFTS runs a sanitized FTS5 MATCH against one asset's files,
// ordered by bm25 ascending then path/source_file_id, bounded to 50 hits, and
// returns sanitized plain-text snippets <= 240 runes.
func (s *Store) SearchSourceFilesFTS(ctx context.Context, assetID, query string, limit int) ([]domain.SourceSearchHit, error) {
	out := []domain.SourceSearchHit{}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return out, nil
	}
	fts := sanitizeResearchFTSQuery(query)
	if fts == "" {
		return out, nil
	}
	limit = normalizeResearchSearchLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT path, source_file_id, snippet(source_fts, -1, '', '', '...', 16), bm25(source_fts)
		FROM source_fts
		WHERE source_fts MATCH ? AND source_asset_id = ?
		ORDER BY bm25(source_fts), path, source_file_id
		LIMIT ?`, fts, assetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hit domain.SourceSearchHit
		var snippet string
		if err := rows.Scan(&hit.Path, &hit.SourceFileID, &snippet, &hit.Score); err != nil {
			return nil, err
		}
		hit.Snippet = sanitizeResearchSnippet(snippet)
		out = append(out, hit)
	}
	return out, rows.Err()
}

func normalizeSourceFindingForCreate(f domain.SourceFinding, now time.Time) domain.SourceFinding {
	if f.Status == "" {
		f.Status = domain.SourceFindingStatusNew
	}
	if strings.TrimSpace(f.Severity) == "" {
		f.Severity = "info"
	}
	if strings.TrimSpace(f.ProvenanceJSON) == "" {
		f.ProvenanceJSON = "{}"
	}
	f.CreatedAt, f.UpdatedAt = normalizeResearchTimes(f.CreatedAt, f.UpdatedAt, now)
	return f
}

func scanSourceFinding(sc scanner) (domain.SourceFinding, error) {
	var f domain.SourceFinding
	var status, createdAt, updatedAt string
	if err := sc.Scan(&f.ID, &f.SourceAssetID, &f.FindingID, &f.FileID, &f.Path, &f.Kind,
		&f.Severity, &f.Title, &f.Description, &f.Confidence, &status, &f.ProvenanceJSON,
		&f.Line, &createdAt, &updatedAt); err != nil {
		return f, err
	}
	f.Status = domain.SourceFindingStatus(status)
	if !f.Status.Valid() {
		return domain.SourceFinding{}, fmt.Errorf("stored source finding %s has invalid status %q", f.ID, status)
	}
	f.CreatedAt = parseTime(createdAt)
	f.UpdatedAt = parseTime(updatedAt)
	return f, nil
}

func (s *Store) CreateSourceFinding(ctx context.Context, finding domain.SourceFinding) error {
	finding = normalizeSourceFindingForCreate(finding, s.nowUTC())
	if err := finding.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO source_findings (`+sourceFindingCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		finding.ID, finding.SourceAssetID, finding.FindingID, finding.FileID, finding.Path,
		finding.Kind, finding.Severity, finding.Title, finding.Description, finding.Confidence,
		string(finding.Status), finding.ProvenanceJSON, finding.Line,
		formatTime(finding.CreatedAt), formatTime(finding.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) ListSourceFindingsByAsset(ctx context.Context, assetID string) ([]domain.SourceFinding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceFindingCols+` FROM source_findings WHERE source_asset_id=? ORDER BY created_at, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SourceFinding{}
	for rows.Next() {
		f, err := scanSourceFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) UpdateSourceFindingStatus(ctx context.Context, id string, status domain.SourceFindingStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown source finding status %q", status)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var currentRaw string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM source_findings WHERE id=?`, id).Scan(&currentRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	current := domain.SourceFindingStatus(currentRaw)
	if !current.Valid() {
		return fmt.Errorf("stored source finding %s has invalid status %q", id, currentRaw)
	}
	if !current.CanTransitionTo(status) {
		return fmt.Errorf("%w: invalid source finding status transition %s -> %s", ErrConflict, current, status)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE source_findings SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(s.nowUTC()), id); err != nil {
		return mapConstraintErr(err)
	}
	return tx.Commit()
}
