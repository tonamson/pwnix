package store

import (
	"context"
	"database/sql"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func u5ResearchMigrationNumber(t *testing.T) int {
	t.Helper()
	matches, err := fs.Glob(migrationsFS, "migrations/*_v2_u5_research.sql")
	require.NoError(t, err)
	require.Len(t, matches, 1, "expected exactly one *_v2_u5_research.sql migration")
	base := path.Base(matches[0])
	prefix := strings.SplitN(base, "_", 2)[0]
	n, err := strconv.Atoi(prefix)
	require.NoError(t, err)
	require.Greater(t, n, 1)
	return n
}

func TestSourceIndexRoundTripAndFTS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	sa := domain.SourceAsset{
		ID: "sa-1", EngagementID: engID, Kind: domain.SourceKindArchive,
		URI: "archive:fixture.zip", License: "MIT", AuthorizationNote: "operator lab fixture",
		Status: domain.SourceStatusUploaded,
	}
	require.NoError(t, st.CreateSourceAsset(ctx, sa))
	gotAsset, err := st.GetSourceAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SourceKindArchive, gotAsset.Kind)
	require.Equal(t, domain.SourceStatusUploaded, gotAsset.Status)
	require.Equal(t, "{}", gotAsset.MetadataJSON)
	require.Equal(t, now, gotAsset.CreatedAt)
	require.Equal(t, now, gotAsset.UpdatedAt)
	_, err = st.GetSourceAsset(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Defaults and validation.
	defaultAsset := domain.SourceAsset{ID: "sa-default", EngagementID: engID, Kind: domain.SourceKindRepo}
	require.NoError(t, st.CreateSourceAsset(ctx, defaultAsset))
	gotDefault, err := st.GetSourceAsset(ctx, defaultAsset.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SourceStatusUploaded, gotDefault.Status)
	require.Error(t, st.CreateSourceAsset(ctx, domain.SourceAsset{ID: "sa-bad-kind", EngagementID: engID, Kind: "git"}))
	require.Error(t, st.CreateSourceAsset(ctx, domain.SourceAsset{ID: "sa-bad-status", EngagementID: engID, Kind: domain.SourceKindArchive, Status: "done"}))
	require.Error(t, st.CreateSourceAsset(ctx, domain.SourceAsset{EngagementID: engID, Kind: domain.SourceKindArchive}))
	require.Error(t, st.CreateSourceAsset(ctx, domain.SourceAsset{ID: sa.ID, EngagementID: engID, Kind: domain.SourceKindArchive}))
	require.ErrorIs(t, st.UpdateSourceAssetStatus(ctx, "missing", domain.SourceStatusIndexed), ErrNotFound)
	require.Error(t, st.UpdateSourceAssetStatus(ctx, sa.ID, "bogus"))
	require.NoError(t, st.UpdateSourceAssetStatus(ctx, sa.ID, domain.SourceStatusIndexed))
	gotAsset, err = st.GetSourceAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SourceStatusIndexed, gotAsset.Status)
	require.Equal(t, now, gotAsset.UpdatedAt)

	// Deterministic list ordering even when timestamps tie.
	assets, err := st.ListSourceAssetsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, assets, 2)
	require.Equal(t, []string{"sa-1", "sa-default"}, []string{assets[0].ID, assets[1].ID})

	files := []domain.SourceFile{{
		ID: "f-1", SourceAssetID: sa.ID, Path: "a.c", Language: "c",
		SHA256: strings.Repeat("a", 64), Size: 24,
		Content: "int copy(void){ return strcpy(dst, src); }\n",
	}}
	require.NoError(t, st.ReplaceSourceIndex(ctx, sa.ID, files,
		[]domain.SourceSymbol{{ID: "sym-1", SourceAssetID: sa.ID, SourceFileID: "f-1", Name: "strcpy", Kind: "function", Language: "c", Line: 1, Col: 20}},
		[]domain.SourceEdge{{ID: "e-1", SourceAssetID: sa.ID, FromSymbolID: "sym-1", ToSymbolID: "sym-1", Kind: "call", FileID: "f-1", Line: 1, Confidence: "heuristic"}},
		[]domain.SourceRoute{{ID: "r-1", SourceAssetID: sa.ID, SourceFileID: "f-1", Method: "GET", Path: "/x", Handler: "h", Line: 1}},
		[]domain.SourceSink{{ID: "k-1", SourceAssetID: sa.ID, SourceFileID: "f-1", Kind: "sql", Line: 1, SnippetHash: "h", Confidence: "heuristic", Analyzer: "builtin"}},
		[]domain.SourceDep{{ID: "d-1", SourceAssetID: sa.ID, Ecosystem: "c", Name: "libc", Direct: true}},
	))
	got, err := st.SearchSourceFilesFTS(ctx, sa.ID, "strcpy", 10)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "f-1", got[0].SourceFileID)
	require.Equal(t, "a.c", got[0].Path)
	require.Contains(t, got[0].Snippet, "strcpy")

	// Content is input-only: reads return metadata with empty Content.
	meta, err := st.GetSourceFileByPath(ctx, sa.ID, "a.c")
	require.NoError(t, err)
	require.Empty(t, meta.Content)
	require.Equal(t, int64(24), meta.Size)
	require.Equal(t, strings.Repeat("a", 64), meta.SHA256)
	require.Equal(t, now, meta.IndexedAt)
	_, err = st.GetSourceFileByPath(ctx, sa.ID, "missing.c")
	require.ErrorIs(t, err, ErrNotFound)
	listedFiles, err := st.ListSourceFilesByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, listedFiles, 1)
	require.Empty(t, listedFiles[0].Content)

	syms, err := st.ListSourceSymbolsByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, syms, 1)
	require.Equal(t, "strcpy", syms[0].Name)
	edges, err := st.ListSourceEdgesByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, edges, 1)
	require.Equal(t, "heuristic", edges[0].Confidence)
	routes, err := st.ListSourceRoutesByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, routes, 1)
	require.Equal(t, "/x", routes[0].Path)
	sinks, err := st.ListSourceSinksByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, sinks, 1)
	require.Equal(t, "sql", sinks[0].Kind)
	deps, err := st.ListSourceDepsByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, deps, 1)
	require.True(t, deps[0].Direct)
	require.Equal(t, "[]", deps[0].AdvisoryRefsJSON)

	// FTS operator/path-traversal queries are sanitized and never break SQL.
	for _, q := range []string{
		"", " ", "a", `"`, `*`, `**`, "AND", "OR", "NOT", "NEAR/3", `(strcpy)`,
		`"strcpy"`, "strcpy*", "strcpy:path", "-strcpy", "foo OR bar",
		`'; DROP TABLE source_fts; --`, "../../etc/passwd", strings.Repeat("a", 5000),
		"\x00\x01",
	} {
		hits, err := st.SearchSourceFilesFTS(ctx, sa.ID, q, 10)
		require.NoError(t, err, "query %q", q)
		require.LessOrEqual(t, len(hits), 10)
	}
	hits, err := st.SearchSourceFilesFTS(ctx, sa.ID, `"strcpy"`, 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	hits, err = st.SearchSourceFilesFTS(ctx, sa.ID, "../../etc/passwd", 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	hits, err = st.SearchSourceFilesFTS(ctx, sa.ID, "AND OR NOT", 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	// Asset scoping: another asset's FTS rows never leak into results.
	other := domain.SourceAsset{ID: "sa-other", EngagementID: engID, Kind: domain.SourceKindRepo}
	require.NoError(t, st.CreateSourceAsset(ctx, other))
	require.NoError(t, st.ReplaceSourceIndex(ctx, other.ID, []domain.SourceFile{{
		ID: "f-other", SourceAssetID: other.ID, Path: "other.c", SHA256: strings.Repeat("b", 64),
		Content: "strcpy(other);\n",
	}}, nil, nil, nil, nil, nil))
	hits, err = st.SearchSourceFilesFTS(ctx, sa.ID, "strcpy", 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "f-1", hits[0].SourceFileID)
	require.Empty(t, func() []domain.SourceSearchHit {
		h, err := st.SearchSourceFilesFTS(ctx, "", "strcpy", 10)
		require.NoError(t, err)
		return h
	}())

	// Limit clamping (<=50), deterministic tie-break by path then id, snippet
	// sanitization (<=240 chars, plain text).
	tieAsset := domain.SourceAsset{ID: "sa-tie", EngagementID: engID, Kind: domain.SourceKindArchive}
	require.NoError(t, st.CreateSourceAsset(ctx, tieAsset))
	longPrefix := strings.Repeat("context ", 40)
	longContent := longPrefix + " needle " + longPrefix + "\x00\x07<script>alert(1)</script>\n"
	tieFiles := []domain.SourceFile{
		{ID: "f-b", SourceAssetID: tieAsset.ID, Path: "b.c", SHA256: strings.Repeat("c", 64), Content: "needle\n"},
		{ID: "f-a", SourceAssetID: tieAsset.ID, Path: "a.c", SHA256: strings.Repeat("d", 64), Content: "needle\n"},
		{ID: "f-long", SourceAssetID: tieAsset.ID, Path: "long.c", SHA256: strings.Repeat("e", 64), Content: longContent},
	}
	require.NoError(t, st.ReplaceSourceIndex(ctx, tieAsset.ID, tieFiles, nil, nil, nil, nil, nil))
	tieHits, err := st.SearchSourceFilesFTS(ctx, tieAsset.ID, "needle", 10)
	require.NoError(t, err)
	require.Len(t, tieHits, 3)
	require.Equal(t, []string{"a.c", "b.c"}, []string{tieHits[0].Path, tieHits[1].Path})
	for _, hit := range tieHits {
		require.LessOrEqual(t, len([]rune(hit.Snippet)), 240)
		require.True(t, utf8.ValidString(hit.Snippet))
		require.NotContains(t, hit.Snippet, "\x00")
		require.NotContains(t, hit.Snippet, "\x07")
	}
	limited, err := st.SearchSourceFilesFTS(ctx, tieAsset.ID, "needle", 1)
	require.NoError(t, err)
	require.Len(t, limited, 1)
	capped, err := st.SearchSourceFilesFTS(ctx, tieAsset.ID, "needle", 1000)
	require.NoError(t, err)
	require.Len(t, capped, 3)
	// Deterministic FTS insertion order: sorted by path then id.
	rows, err := st.DB().QueryContext(ctx, `SELECT source_file_id FROM source_fts WHERE source_asset_id=? ORDER BY rowid`, tieAsset.ID)
	require.NoError(t, err)
	var ftsOrder []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		ftsOrder = append(ftsOrder, id)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Equal(t, []string{"f-a", "f-b", "f-long"}, ftsOrder)

	// Source findings survive index replacement and validate status transitions.
	finding := domain.SourceFinding{
		ID: "sf-1", SourceAssetID: sa.ID, FindingID: "finding-1", FileID: "f-1",
		Path: "a.c", Kind: "secret", Severity: "medium", Title: "masked",
		Description: "masked preview", Status: domain.SourceFindingStatusNew,
		ProvenanceJSON: `{"type":"token"}`,
	}
	require.NoError(t, st.CreateSourceFinding(ctx, finding))
	require.Error(t, st.CreateSourceFinding(ctx, domain.SourceFinding{ID: "sf-bad", SourceAssetID: sa.ID, Status: "fixed"}))
	require.Error(t, st.CreateSourceFinding(ctx, domain.SourceFinding{ID: "sf-bad2"}))
	require.Error(t, st.UpdateSourceFindingStatus(ctx, "missing", domain.SourceFindingStatusTriaged))
	require.Error(t, st.UpdateSourceFindingStatus(ctx, finding.ID, "bogus"))
	require.NoError(t, st.UpdateSourceFindingStatus(ctx, finding.ID, domain.SourceFindingStatusTriaged))
	require.Error(t, st.UpdateSourceFindingStatus(ctx, finding.ID, domain.SourceFindingStatusNew))
	require.NoError(t, st.UpdateSourceFindingStatus(ctx, finding.ID, domain.SourceFindingStatusConvertedFinding))
	findings, err := st.ListSourceFindingsByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	require.Equal(t, domain.SourceFindingStatusConvertedFinding, findings[0].Status)

	// Stale rows and old FTS rows are removed on replace; findings remain.
	require.NoError(t, st.ReplaceSourceIndex(ctx, sa.ID, []domain.SourceFile{{
		ID: "f-2", SourceAssetID: sa.ID, Path: "b.go", Language: "go",
		SHA256: strings.Repeat("f", 64), Content: "package main\nfunc newtoken() {}\n",
	}}, []domain.SourceSymbol{{ID: "sym-2", SourceAssetID: sa.ID, SourceFileID: "f-2", Name: "newtoken", Kind: "function"}}, nil, nil, nil, nil))
	_, err = st.GetSourceFileByPath(ctx, sa.ID, "a.c")
	require.ErrorIs(t, err, ErrNotFound)
	hits, err = st.SearchSourceFilesFTS(ctx, sa.ID, "strcpy", 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	hits, err = st.SearchSourceFilesFTS(ctx, sa.ID, "newtoken", 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "b.go", hits[0].Path)
	oldSyms, err := st.ListSourceSymbolsByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, oldSyms, 1)
	require.Equal(t, "sym-2", oldSyms[0].ID)
	findings, err = st.ListSourceFindingsByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, findings, 1)

	// Validation negatives: path traversal, bad sha256, oversized content and
	// sanitization of control chars/invalid UTF-8/line cap. Failed replace is
	// atomic and preserves the previous index.
	for _, badPath := range []string{"../evil.c", "/etc/passwd", `a\b.c`, "", "./a.c"} {
		err = st.ReplaceSourceIndex(ctx, sa.ID, []domain.SourceFile{{
			ID: "f-bad", SourceAssetID: sa.ID, Path: badPath, SHA256: strings.Repeat("a", 64), Content: "x",
		}}, nil, nil, nil, nil, nil)
		require.Error(t, err, "path %q", badPath)
	}
	for _, badSHA := range []string{"short", strings.Repeat("g", 64)} {
		err = st.ReplaceSourceIndex(ctx, sa.ID, []domain.SourceFile{{
			ID: "f-bad", SourceAssetID: sa.ID, Path: "ok.c", SHA256: badSHA, Content: "x",
		}}, nil, nil, nil, nil, nil)
		require.Error(t, err, "sha %q", badSHA)
	}
	err = st.ReplaceSourceIndex(ctx, sa.ID, []domain.SourceFile{{
		ID: "f-big", SourceAssetID: sa.ID, Path: "big.c", SHA256: strings.Repeat("a", 64),
		Content: strings.Repeat("a", domain.MaxSourceContentBytes+1),
	}}, nil, nil, nil, nil, nil)
	require.Error(t, err)
	err = st.ReplaceSourceIndex(ctx, sa.ID, []domain.SourceFile{
		{ID: "f-ok", SourceAssetID: sa.ID, Path: "ok.c", SHA256: strings.Repeat("a", 64), Content: "ok"},
		{ID: "f-bad", SourceAssetID: sa.ID, Path: "../bad.c", SHA256: strings.Repeat("a", 64), Content: "bad"},
	}, nil, nil, nil, nil, nil)
	require.Error(t, err)
	// Previous index intact after failed transactional replace.
	hits, err = st.SearchSourceFilesFTS(ctx, sa.ID, "newtoken", 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	err = st.ReplaceSourceIndex(ctx, "missing-asset", nil, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrNotFound)

	cleanAsset := domain.SourceAsset{ID: "sa-clean", EngagementID: engID, Kind: domain.SourceKindArchive}
	require.NoError(t, st.CreateSourceAsset(ctx, cleanAsset))
	rawContent := "ok\x00\x07" + string([]byte{0xff, 0xfe}) + "tail\n" + strings.Repeat("z", 450) + "\n"
	require.NoError(t, st.ReplaceSourceIndex(ctx, cleanAsset.ID, []domain.SourceFile{{
		ID: "f-clean", SourceAssetID: cleanAsset.ID, Path: "clean.txt", SHA256: strings.Repeat("9", 64), Content: rawContent,
	}}, nil, nil, nil, nil, nil))
	var storedContent string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT content FROM source_fts WHERE source_file_id=?`, "f-clean").Scan(&storedContent))
	require.True(t, utf8.ValidString(storedContent))
	require.NotContains(t, storedContent, "\x00")
	require.NotContains(t, storedContent, "\x07")
	for _, line := range strings.Split(storedContent, "\n") {
		require.LessOrEqual(t, len([]rune(line)), domain.MaxSourceLineRunes)
	}
	// Empty replace clears files and FTS but not findings.
	require.NoError(t, st.ReplaceSourceIndex(ctx, cleanAsset.ID, nil, nil, nil, nil, nil, nil))
	cleanFiles, err := st.ListSourceFilesByAsset(ctx, cleanAsset.ID)
	require.NoError(t, err)
	require.Empty(t, cleanFiles)
	var cleanFTS int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_fts WHERE source_file_id=?`, "f-clean").Scan(&cleanFTS))
	require.Zero(t, cleanFTS)

	// Cascade delete engagement removes asset, index rows, findings and FTS rows.
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	_, err = st.GetSourceAsset(ctx, sa.ID)
	require.ErrorIs(t, err, ErrNotFound)
	filesAfter, err := st.ListSourceFilesByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Empty(t, filesAfter)
	findingsAfter, err := st.ListSourceFindingsByAsset(ctx, sa.ID)
	require.NoError(t, err)
	require.Empty(t, findingsAfter)
	var assetFTS int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_fts WHERE source_asset_id=?`, sa.ID).Scan(&assetFTS))
	require.Zero(t, assetFTS)
	var rawFindings int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_findings WHERE source_asset_id=?`, sa.ID).Scan(&rawFindings))
	require.Zero(t, rawFindings)
}

func TestPatchFTSProvenanceTrustAndMigrationRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	diffSHA := strings.Repeat("1", 64)
	patch := domain.PatchRecord{
		ID: "patch-1", CVEID: "CVE-2026-1234", Source: "offline-fixture",
		Title: "Fix fixture overflow", RepoURL: "https://example.invalid/repo",
		License: "Apache-2.0", LicenseNote: "Fixture patch licensed for lab use.",
		Trust: domain.PatchTrustCurated, PatchRef: "abc123",
		DiffSHA256: diffSHA, DiffArtifactID: "art-diff-1",
		ProvenanceJSON: `{"source":"offline-pack","pack":"fixture"}`,
	}
	saved, created, err := st.ImportPatchIfNew(ctx, patch)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "patch-1", saved.ID)
	require.Equal(t, domain.PatchTrustCurated, saved.Trust)
	require.Equal(t, "Apache-2.0", saved.License)
	require.Equal(t, "Fixture patch licensed for lab use.", saved.LicenseNote)
	require.Equal(t, patch.ProvenanceJSON, saved.ProvenanceJSON)
	require.Equal(t, now, saved.CreatedAt)
	require.Equal(t, now, saved.UpdatedAt)

	// Duplicate diff_sha256 returns the existing row without inserting.
	dup := patch
	dup.ID = "patch-dup"
	dup.Title = "Duplicate patch"
	existing, created, err := st.ImportPatchIfNew(ctx, dup)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, "patch-1", existing.ID)
	require.Equal(t, "Fix fixture overflow", existing.Title)

	// Default trust is untrusted; invalid trust rejected; InsertPatch throws on duplicate id.
	defPatch := domain.PatchRecord{ID: "patch-default", CVEID: "CVE-2026-9999", DiffSHA256: strings.Repeat("2", 64)}
	require.NoError(t, st.InsertPatch(ctx, defPatch))
	gotDefault, err := st.GetPatch(ctx, defPatch.ID)
	require.NoError(t, err)
	require.Equal(t, domain.PatchTrustUntrusted, gotDefault.Trust)
	require.Equal(t, "{}", gotDefault.ProvenanceJSON)
	require.Equal(t, "CVE-2026-9999", gotDefault.CVEID)
	require.Error(t, st.InsertPatch(ctx, domain.PatchRecord{ID: "patch-bad-trust", Trust: "trusted"}))
	_, _, err = st.ImportPatchIfNew(ctx, domain.PatchRecord{ID: "patch-bad-trust2", DiffSHA256: strings.Repeat("3", 64), Trust: "trusted"})
	require.Error(t, err)
	require.ErrorIs(t, st.InsertPatch(ctx, defPatch), ErrConflict)
	require.Error(t, st.InsertPatch(ctx, domain.PatchRecord{Trust: domain.PatchTrustCurated}))
	_, err = st.GetPatch(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// FindPatchByCVE is case-insensitive and newest-first deterministic.
	found, err := st.FindPatchByCVE(ctx, "cve-2026-1234")
	require.NoError(t, err)
	require.Equal(t, "patch-1", found.ID)
	older := domain.PatchRecord{
		ID: "patch-older", CVEID: "CVE-2026-1234", Source: "offline-fixture",
		Title: "Older fix", Trust: domain.PatchTrustVerified, DiffSHA256: strings.Repeat("4", 64),
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	}
	require.NoError(t, st.InsertPatch(ctx, older))
	found, err = st.FindPatchByCVE(ctx, "CVE-2026-1234")
	require.NoError(t, err)
	require.Equal(t, "patch-1", found.ID, "newest patch must win deterministically")
	_, err = st.FindPatchByCVE(ctx, "CVE-2000-0000")
	require.ErrorIs(t, err, ErrNotFound)

	// ListPatches deterministic newest-first order.
	list, err := st.ListPatches(ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(list), 3)
	require.Equal(t, "patch-1", list[0].ID)
	require.Equal(t, "patch-default", list[1].ID)

	// FTS trigger-backed search finds cve_id/title/source; query operators and
	// traversal strings are sanitized; snippets bounded plain text.
	for _, q := range []string{
		"fixture", "Fix fixture overflow", "CVE-2026-1234", "offline-fixture",
		"", " ", "a", `"`, `*`, "AND", "OR", "NOT", "NEAR/3", `(fixture)`,
		`"fixture"`, "fixture*", "fixture:title", "-fixture", "foo OR bar",
		`'; DROP TABLE kb_patches_fts; --`, "../../etc/passwd", strings.Repeat("x", 5000),
		"\x00\x01",
	} {
		hits, err := st.SearchPatchesFTS(ctx, q, 10)
		require.NoError(t, err, "query %q", q)
		require.LessOrEqual(t, len(hits), 10)
	}
	hits, err := st.SearchPatchesFTS(ctx, "fixture", 40)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(hits), 1)
	require.LessOrEqual(t, len(hits), 50)
	foundPatchHit := false
	for _, hit := range hits {
		require.True(t, utf8.ValidString(hit.Snippet))
		require.LessOrEqual(t, len([]rune(hit.Snippet)), 240)
		if hit.ID == "patch-1" {
			foundPatchHit = true
			require.Equal(t, domain.PatchTrustCurated, hit.Trust)
			require.Equal(t, "Apache-2.0", hit.License)
			require.Equal(t, patch.ProvenanceJSON, hit.ProvenanceJSON)
		}
	}
	require.True(t, foundPatchHit)
	cveHits, err := st.SearchPatchesFTS(ctx, "CVE-2026-1234", 10)
	require.NoError(t, err)
	require.NotEmpty(t, cveHits)
	cveHitIDs := make([]string, 0, len(cveHits))
	for _, hit := range cveHits {
		cveHitIDs = append(cveHitIDs, hit.ID)
	}
	require.Contains(t, cveHitIDs, "patch-1")
	require.Contains(t, cveHitIDs, "patch-older")
	titleHits, err := st.SearchPatchesFTS(ctx, "overflow", 10)
	require.NoError(t, err)
	require.Len(t, titleHits, 1)
	require.Contains(t, titleHits[0].Snippet, "overflow")
	traversalHits, err := st.SearchPatchesFTS(ctx, "../../etc/passwd", 10)
	require.NoError(t, err)
	require.Empty(t, traversalHits)
	limited, err := st.SearchPatchesFTS(ctx, "fixture", 1)
	require.NoError(t, err)
	require.Len(t, limited, 1)

	// RebuildPatchFTS restores rows after manual FTS wipe and is idempotent.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM kb_patches_fts`)
	require.NoError(t, err)
	wiped, err := st.SearchPatchesFTS(ctx, "fixture", 10)
	require.NoError(t, err)
	require.Empty(t, wiped)
	require.NoError(t, st.RebuildPatchFTS(ctx))
	require.NoError(t, st.RebuildPatchFTS(ctx))
	restored, err := st.SearchPatchesFTS(ctx, "fixture", 10)
	require.NoError(t, err)
	require.NotEmpty(t, restored)
	var ftsRows int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_patches_fts`).Scan(&ftsRows))
	var patchRows int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_patches`).Scan(&patchRows))
	require.Equal(t, patchRows, ftsRows)

	// Triggers keep FTS in sync on raw UPDATE/DELETE.
	_, err = st.DB().ExecContext(ctx, `UPDATE kb_patches SET title=? WHERE id=?`, "renamed updatetoken", "patch-default")
	require.NoError(t, err)
	renamed, err := st.SearchPatchesFTS(ctx, "updatetoken", 10)
	require.NoError(t, err)
	require.Len(t, renamed, 1)
	require.Equal(t, "patch-default", renamed[0].ID)
	oldTitle, err := st.SearchPatchesFTS(ctx, "Fix", 10)
	require.NoError(t, err)
	for _, hit := range oldTitle {
		require.NotEqual(t, "patch-default", hit.ID)
	}
	_, err = st.DB().ExecContext(ctx, `DELETE FROM kb_patches WHERE id=?`, "patch-default")
	require.NoError(t, err)
	deletedHits, err := st.SearchPatchesFTS(ctx, "updatetoken", 10)
	require.NoError(t, err)
	require.Empty(t, deletedHits)

	// Migration roundtrip on a fresh DB: Up creates U5 tables/FTS/triggers and
	// leaves U2 KB tables intact; Down drops only U5 objects; Up reapplies.
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	migNum := u5ResearchMigrationNumber(t)
	for _, table := range []string{
		"source_assets", "source_files", "source_fts", "source_symbols", "source_edges",
		"source_routes", "source_sinks", "source_deps", "source_findings", "target_bindings",
		"fuzz_campaigns", "fuzz_crashes", "kb_patches", "kb_patches_fts",
		"oast_sessions", "oast_interactions",
	} {
		require.True(t, objectExists(t, db, "table", table), "missing table %s", table)
	}
	for _, index := range []string{
		"idx_source_assets_engagement", "idx_source_files_asset", "idx_source_symbols_asset",
		"idx_source_edges_asset", "idx_source_routes_asset", "idx_source_sinks_asset",
		"idx_source_deps_asset", "idx_source_findings_asset", "idx_target_bindings_engagement",
		"idx_fuzz_campaigns_engagement", "idx_fuzz_crashes_campaign", "idx_kb_patches_cve",
		"idx_kb_patches_diff_sha", "idx_kb_patches_source_trust", "idx_kb_patches_updated",
		"idx_oast_sessions_engagement", "idx_oast_interactions_session", "idx_oast_interactions_correlation",
	} {
		require.True(t, objectExists(t, db, "index", index), "missing index %s", index)
	}
	for _, trigger := range []string{"kb_patches_ai", "kb_patches_au", "kb_patches_ad"} {
		require.True(t, objectExists(t, db, "trigger", trigger), "missing trigger %s", trigger)
	}
	require.True(t, objectExists(t, db, "table", "kb_ttps"), "U2 table kb_ttps must exist")
	require.True(t, objectExists(t, db, "table", "kb_detection_rules"), "U2 table kb_detection_rules must exist")
	require.True(t, objectExists(t, db, "view", "kb_playbooks"), "U2 view kb_playbooks must exist")
	ts := formatTime(now)
	_, err = db.ExecContext(ctx, `INSERT INTO kb_ttps (id, technique_id, tactic, platform, name, description, created_at, updated_at)
		VALUES ('ttp-u5-keep','T1999','discovery','linux','U2 preserved','keep me',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO kb_patches (id, cve_id, source, title, trust, diff_sha256, created_at, updated_at)
		VALUES ('raw-patch','CVE-2026-7777','raw-source','Raw patch title','curated',?,?,?)`, strings.Repeat("7", 64), ts, ts)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, db, "kb_patches_fts", `"7777"`))

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", int64(migNum-1)))
	for _, table := range []string{
		"source_assets", "source_files", "source_fts", "source_symbols", "source_edges",
		"source_routes", "source_sinks", "source_deps", "source_findings", "target_bindings",
		"fuzz_campaigns", "fuzz_crashes", "kb_patches", "kb_patches_fts",
		"oast_sessions", "oast_interactions",
	} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	for _, trigger := range []string{"kb_patches_ai", "kb_patches_au", "kb_patches_ad"} {
		require.False(t, objectExists(t, db, "trigger", trigger), "trigger %s should be dropped", trigger)
	}
	require.True(t, objectExists(t, db, "table", "kb_ttps"), "U2 table kb_ttps must survive U5 down")
	require.True(t, objectExists(t, db, "table", "kb_detection_rules"), "U2 table kb_detection_rules must survive U5 down")
	require.True(t, objectExists(t, db, "view", "kb_playbooks"), "U2 view kb_playbooks must survive U5 down")
	var kept int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_ttps WHERE id='ttp-u5-keep'`).Scan(&kept))
	require.Equal(t, 1, kept)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.Equal(t, int64(migNum), assistantMigrationVersion(t, db))
	require.True(t, objectExists(t, db, "table", "kb_patches_fts"))
	require.True(t, objectExists(t, db, "trigger", "kb_patches_ai"))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_ttps WHERE id='ttp-u5-keep'`).Scan(&kept))
	require.Equal(t, 1, kept)
	_, err = db.ExecContext(ctx, `INSERT INTO kb_patches (id, cve_id, source, title, trust, diff_sha256, created_at, updated_at)
		VALUES ('raw-patch-2','CVE-2026-8888','raw-source-2','Second raw patch','verified',?,?,?)`, strings.Repeat("8", 64), ts, ts)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, db, "kb_patches_fts", `"8888"`))
	// U5 migration SQL never alters U2-owned KB tables.
	raw, err := fs.ReadFile(migrationsFS, "migrations/"+path.Base(mustU5MigrationGlob(t)))
	require.NoError(t, err)
	for _, u2Table := range []string{"kb_ttps", "kb_detection_rules", "kb_playbooks"} {
		require.NotContains(t, string(raw), "TABLE "+u2Table)
		require.NotContains(t, string(raw), "TABLE IF EXISTS "+u2Table)
	}
}

func mustU5MigrationGlob(t *testing.T) string {
	t.Helper()
	matches, err := fs.Glob(migrationsFS, "migrations/*_v2_u5_research.sql")
	require.NoError(t, err)
	require.Len(t, matches, 1)
	return matches[0]
}

func TestFuzzCrashDedupeAndOASTInteractionIdempotency(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	campaign := domain.FuzzCampaign{
		ID: "camp-1", EngagementID: engID, NodeID: "node-1", TargetSourceID: "sa-1",
		HarnessArtifactID: "art-harness", Engine: domain.FuzzEngineGoFuzz,
		BudgetJSON: `{"wall_seconds":60}`,
	}
	require.NoError(t, st.CreateFuzzCampaign(ctx, campaign))
	gotCamp, err := st.GetFuzzCampaign(ctx, "camp-1")
	require.NoError(t, err)
	require.Equal(t, domain.FuzzCampaignStatusQueued, gotCamp.Status)
	require.Equal(t, "{}", gotCamp.CoverageJSON)
	require.Nil(t, gotCamp.StartedAt)
	require.Nil(t, gotCamp.EndedAt)
	require.Equal(t, now, gotCamp.CreatedAt)
	_, err = st.GetFuzzCampaign(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	require.Error(t, st.CreateFuzzCampaign(ctx, domain.FuzzCampaign{ID: "camp-bad", EngagementID: engID, Engine: "afl"}))
	require.Error(t, st.CreateFuzzCampaign(ctx, domain.FuzzCampaign{ID: "camp-bad2", EngagementID: engID, Engine: domain.FuzzEngineGoFuzz, Status: "paused"}))
	require.Error(t, st.CreateFuzzCampaign(ctx, domain.FuzzCampaign{EngagementID: engID, Engine: domain.FuzzEngineGoFuzz}))
	campaign2 := domain.FuzzCampaign{ID: "camp-2", EngagementID: engID, Engine: domain.FuzzEngineLibFuzzer}
	require.NoError(t, st.CreateFuzzCampaign(ctx, campaign2))
	camps, err := st.ListFuzzCampaignsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, camps, 2)
	require.Equal(t, []string{"camp-1", "camp-2"}, []string{camps[0].ID, camps[1].ID})

	started := now.Add(time.Minute)
	gotCamp.Status = domain.FuzzCampaignStatusRunning
	gotCamp.StartedAt = &started
	gotCamp.CoverageJSON = `{"edges":1}`
	gotCamp.UpdatedAt = now.Add(2 * time.Minute)
	require.NoError(t, st.UpdateFuzzCampaign(ctx, *gotCamp))
	updated, err := st.GetFuzzCampaign(ctx, "camp-1")
	require.NoError(t, err)
	require.Equal(t, domain.FuzzCampaignStatusRunning, updated.Status)
	require.NotNil(t, updated.StartedAt)
	require.Equal(t, started, *updated.StartedAt)
	require.Equal(t, `{"edges":1}`, updated.CoverageJSON)
	require.Error(t, st.UpdateFuzzCampaign(ctx, domain.FuzzCampaign{ID: "camp-1", EngagementID: engID, Engine: domain.FuzzEngineGoFuzz, Status: "bogus"}))
	// Terminal transitions fail closed.
	ended := now.Add(3 * time.Minute)
	updated.Status = domain.FuzzCampaignStatusCompleted
	updated.EndedAt = &ended
	require.NoError(t, st.UpdateFuzzCampaign(ctx, *updated))
	illegal := *updated
	illegal.Status = domain.FuzzCampaignStatusRunning
	require.Error(t, st.UpdateFuzzCampaign(ctx, illegal))
	require.ErrorIs(t, st.UpdateFuzzCampaign(ctx, domain.FuzzCampaign{ID: "missing", EngagementID: engID, Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusQueued}), ErrNotFound)

	// Crash create + dedupe by (campaign, stack_hash) via Upsert.
	stackHash := strings.Repeat("a", 64)
	crash := domain.FuzzCrash{
		ID: "crash-1", CampaignID: "camp-1", EngagementID: engID, StackHash: stackHash,
		CrashInputArtifactID: "art-crash-1", TriageJSON: `{"fault_type":"heap-buffer-overflow"}`,
	}
	require.NoError(t, st.CreateFuzzCrash(ctx, crash))
	gotCrash, err := st.ListFuzzCrashesByCampaign(ctx, "camp-1")
	require.NoError(t, err)
	require.Len(t, gotCrash, 1)
	require.Equal(t, domain.FuzzCrashStatusNew, gotCrash[0].Status)
	require.Error(t, st.CreateFuzzCrash(ctx, domain.FuzzCrash{ID: "crash-2", CampaignID: "camp-1", EngagementID: engID, StackHash: stackHash, Status: "bogus"}))
	crashOther := domain.FuzzCrash{ID: "crash-2", CampaignID: "camp-1", EngagementID: engID, StackHash: stackHash}
	require.ErrorIs(t, st.CreateFuzzCrash(ctx, crashOther), ErrConflict)
	require.Error(t, st.CreateFuzzCrash(ctx, domain.FuzzCrash{ID: "crash-noid", CampaignID: "camp-1", EngagementID: engID, StackHash: stackHash}))

	upserted, created, err := st.UpsertFuzzCrashByStackHash(ctx, domain.FuzzCrash{
		ID: "crash-3", CampaignID: "camp-2", EngagementID: engID, StackHash: stackHash,
		CrashInputArtifactID: "art-crash-3",
	})
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "crash-3", upserted.ID)
	dupe, created, err := st.UpsertFuzzCrashByStackHash(ctx, domain.FuzzCrash{
		ID: "crash-4", CampaignID: "camp-2", EngagementID: engID, StackHash: stackHash,
		CrashInputArtifactID: "art-other",
	})
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, "crash-3", dupe.ID)
	require.Equal(t, "art-crash-3", dupe.CrashInputArtifactID)
	crash2 := domain.FuzzCrash{ID: "crash-5", CampaignID: "camp-2", EngagementID: engID, StackHash: strings.Repeat("b", 64)}
	require.NoError(t, st.CreateFuzzCrash(ctx, crash2))
	orderedCrashes, err := st.ListFuzzCrashesByCampaign(ctx, "camp-2")
	require.NoError(t, err)
	require.Len(t, orderedCrashes, 2)
	require.Equal(t, []string{"crash-3", "crash-5"}, []string{orderedCrashes[0].ID, orderedCrashes[1].ID})

	dupe.Status = domain.FuzzCrashStatusTriaged
	dupe.TriageJSON = `{"fault_type":"heap-buffer-overflow","summary":"triaged"}`
	dupe.UpdatedAt = now.Add(4 * time.Minute)
	require.NoError(t, st.UpdateFuzzCrash(ctx, dupe))
	crashes, err := st.ListFuzzCrashesByCampaign(ctx, "camp-2")
	require.NoError(t, err)
	require.Equal(t, domain.FuzzCrashStatusTriaged, crashes[0].Status)
	require.Contains(t, crashes[0].TriageJSON, "triaged")
	require.Error(t, st.UpdateFuzzCrash(ctx, domain.FuzzCrash{ID: "crash-3", CampaignID: "camp-2", EngagementID: engID, StackHash: stackHash, Status: "bogus"}))
	terminalCrash := crashes[0]
	terminalCrash.Status = domain.FuzzCrashStatusRejected
	require.NoError(t, st.UpdateFuzzCrash(ctx, terminalCrash))
	terminalCrash.Status = domain.FuzzCrashStatusNew
	require.Error(t, st.UpdateFuzzCrash(ctx, terminalCrash))
	require.ErrorIs(t, st.UpdateFuzzCrash(ctx, domain.FuzzCrash{ID: "missing", Status: domain.FuzzCrashStatusNew}), ErrNotFound)
	require.Error(t, st.CreateFuzzCrash(ctx, domain.FuzzCrash{ID: "crash-bad-camp", CampaignID: "missing", EngagementID: engID, StackHash: strings.Repeat("c", 64)}))

	// OAST sessions validate status/TTL and persist sealed token bytes.
	oast := domain.OASTSession{
		ID: "oast-1", EngagementID: engID, RunID: "run-1", NodeID: "node-1",
		ServerURL: "http://oast.internal:8080", ClientID: "client-1",
		CorrelationDomain: "abc123.oast.example.invalid", TokenEncrypted: []byte{1, 2, 3},
		Status: domain.OASTStatusStarting,
	}
	require.NoError(t, st.CreateOASTSession(ctx, oast))
	gotOAST, err := st.GetOASTSession(ctx, "oast-1")
	require.NoError(t, err)
	require.Equal(t, domain.OASTStatusStarting, gotOAST.Status)
	require.Equal(t, 3600, gotOAST.TTLSeconds)
	require.Equal(t, []byte{1, 2, 3}, gotOAST.TokenEncrypted)
	require.Equal(t, now, gotOAST.CreatedAt)
	_, err = st.GetOASTSession(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	require.Error(t, st.CreateOASTSession(ctx, domain.OASTSession{ID: "oast-bad", EngagementID: engID, Status: "listening"}))
	require.Error(t, st.CreateOASTSession(ctx, domain.OASTSession{ID: "oast-bad2", EngagementID: engID, Status: domain.OASTStatusStarting, TTLSeconds: -1}))
	oast2 := domain.OASTSession{ID: "oast-2", EngagementID: engID, Status: domain.OASTStatusRunning}
	require.NoError(t, st.CreateOASTSession(ctx, oast2))
	sessions, err := st.ListOASTSessionsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, sessions, 2)
	require.Equal(t, []string{"oast-1", "oast-2"}, []string{sessions[0].ID, sessions[1].ID})

	gotOAST.Status = domain.OASTStatusRunning
	gotOAST.UpdatedAt = now.Add(5 * time.Minute)
	require.NoError(t, st.UpdateOASTSession(ctx, *gotOAST))
	require.Error(t, st.UpdateOASTSession(ctx, domain.OASTSession{ID: "oast-1", EngagementID: engID, Status: "bogus"}))
	gotOAST.Status = domain.OASTStatusStopped
	require.NoError(t, st.UpdateOASTSession(ctx, *gotOAST))
	stopped := *gotOAST
	stopped.Status = domain.OASTStatusRunning
	require.Error(t, st.UpdateOASTSession(ctx, stopped))
	require.ErrorIs(t, st.UpdateOASTSession(ctx, domain.OASTSession{ID: "missing", Status: domain.OASTStatusRunning}), ErrNotFound)

	// Interaction idempotency on (session, correlation_id, raw_sha256).
	rawSHA := strings.Repeat("d", 64)
	interaction := domain.OASTInteraction{
		ID: "oi-1", SessionID: "oast-1", CorrelationID: "corr-1", Protocol: "http",
		RemoteAddr: "10.0.0.5:1234", RawArtifactID: "art-raw-1", RawSHA256: rawSHA,
	}
	first, created, err := st.CreateOASTInteractionIfNew(ctx, interaction)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "oi-1", first.ID)
	require.Equal(t, now, first.CreatedAt)
	dupInteraction := interaction
	dupInteraction.ID = "oi-2"
	existing, created, err := st.CreateOASTInteractionIfNew(ctx, dupInteraction)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, "oi-1", existing.ID)
	third, created, err := st.CreateOASTInteractionIfNew(ctx, domain.OASTInteraction{
		ID: "oi-3", SessionID: "oast-1", CorrelationID: "corr-2", Protocol: "dns", RawSHA256: rawSHA,
	})
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "oi-3", third.ID)
	fourth, created, err := st.CreateOASTInteractionIfNew(ctx, domain.OASTInteraction{
		ID: "oi-4", SessionID: "oast-1", CorrelationID: "corr-1", Protocol: "http", RawSHA256: strings.Repeat("e", 64),
	})
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "oi-4", fourth.ID)
	_, _, err = st.CreateOASTInteractionIfNew(ctx, domain.OASTInteraction{ID: "", SessionID: "oast-1"})
	require.Error(t, err)
	_, _, err = st.CreateOASTInteractionIfNew(ctx, domain.OASTInteraction{ID: "oi-bad", SessionID: ""})
	require.Error(t, err)

	bySession, err := st.ListOASTInteractionsBySession(ctx, "oast-1")
	require.NoError(t, err)
	require.Len(t, bySession, 3)
	byCorr, err := st.ListOASTInteractionsByCorrelation(ctx, "corr-1")
	require.NoError(t, err)
	require.Len(t, byCorr, 2)

	// Cascade engagement delete removes campaigns, crashes, OAST sessions and
	// interactions.
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	require.Empty(t, func() []domain.FuzzCampaign {
		v, err := st.ListFuzzCampaignsByEngagement(ctx, engID)
		require.NoError(t, err)
		return v
	}())
	require.Empty(t, func() []domain.OASTSession {
		v, err := st.ListOASTSessionsByEngagement(ctx, engID)
		require.NoError(t, err)
		return v
	}())
	var crashCount, sessionCount, interactionCount int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM fuzz_crashes`).Scan(&crashCount))
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM oast_sessions`).Scan(&sessionCount))
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM oast_interactions`).Scan(&interactionCount))
	require.Zero(t, crashCount)
	require.Zero(t, sessionCount)
	require.Zero(t, interactionCount)
}

func TestPatchAndTargetBindingRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	// Patch import new/duplicate/lookup by CVE and provenance/trust retention.
	diff := strings.Repeat("5", 64)
	patches := []domain.PatchRecord{
		{
			ID: "p-1", CVEID: "CVE-2026-2001", Source: "offline-pack", Title: "Fix one",
			RepoURL: "https://example.invalid/one", License: "MIT", LicenseNote: "Pack license",
			Trust: domain.PatchTrustCurated, PatchRef: "ref-1", DiffSHA256: diff,
			DiffArtifactID: "art-diff-p1", ProvenanceJSON: `{"pack":"offline"}`,
		},
		{
			ID: "p-2", CVEID: "CVE-2026-2002", Source: "offline-pack", Title: "Fix two",
			License: "Apache-2.0", Trust: domain.PatchTrustVerified,
			DiffSHA256: strings.Repeat("6", 64), ProvenanceJSON: `{"pack":"offline"}`,
			CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute),
		},
	}
	for _, p := range patches {
		saved, created, err := st.ImportPatchIfNew(ctx, p)
		require.NoError(t, err)
		require.True(t, created)
		require.Equal(t, p.ID, saved.ID)
	}
	dup := patches[0]
	dup.ID = "p-dup"
	savedDup, created, err := st.ImportPatchIfNew(ctx, dup)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, "p-1", savedDup.ID)
	require.Equal(t, "Pack license", savedDup.LicenseNote)
	require.Equal(t, domain.PatchTrustCurated, savedDup.Trust)
	require.Equal(t, `{"pack":"offline"}`, savedDup.ProvenanceJSON)

	found, err := st.FindPatchByCVE(ctx, "CVE-2026-2001")
	require.NoError(t, err)
	require.Equal(t, "p-1", found.ID)
	require.Equal(t, "MIT", found.License)
	require.Equal(t, "Pack license", found.LicenseNote)
	require.Equal(t, domain.PatchTrustCurated, found.Trust)
	require.Equal(t, `{"pack":"offline"}`, found.ProvenanceJSON)
	_, err = st.FindPatchByCVE(ctx, "CVE-2026-4040")
	require.ErrorIs(t, err, ErrNotFound)
	all, err := st.ListPatches(ctx)
	require.NoError(t, err)
	require.Len(t, all, 2)
	require.Equal(t, []string{"p-2", "p-1"}, []string{all[0].ID, all[1].ID})
	searchHits, err := st.SearchPatchesFTS(ctx, "CVE-2026-2002", 10)
	require.NoError(t, err)
	require.Len(t, searchHits, 1)
	require.Equal(t, "p-2", searchHits[0].ID)
	require.Equal(t, domain.PatchTrustVerified, searchHits[0].Trust)

	// Target bindings by source and engagement; deterministic ordering.
	sa := domain.SourceAsset{ID: "sa-bind", EngagementID: engID, Kind: domain.SourceKindRepo}
	require.NoError(t, st.CreateSourceAsset(ctx, sa))
	binding := domain.TargetBinding{
		ID: "tb-1", EngagementID: engID, SourceAssetID: sa.ID, AssetID: "asset-1",
		URL: "http://lab-1:8080", Version: "1.2.3", Ref: "main", Note: "lab target",
	}
	require.NoError(t, st.CreateTargetBinding(ctx, binding))
	binding2 := domain.TargetBinding{
		ID: "tb-2", EngagementID: engID, SourceAssetID: sa.ID, AssetID: "asset-2",
		URL: "http://lab-2:8080", Version: "1.2.4", Ref: "main",
		CreatedAt: now.Add(time.Minute),
	}
	require.NoError(t, st.CreateTargetBinding(ctx, binding2))
	otherEng := seedV2Engagement(t, st)
	bindingOther := domain.TargetBinding{ID: "tb-other", EngagementID: otherEng, SourceAssetID: "sa-else", URL: "http://other.invalid"}
	require.NoError(t, st.CreateTargetBinding(ctx, bindingOther))

	byEng, err := st.ListTargetBindingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, byEng, 2)
	require.Equal(t, []string{"tb-1", "tb-2"}, []string{byEng[0].ID, byEng[1].ID})
	require.Equal(t, now, byEng[0].CreatedAt)
	require.Equal(t, "lab target", byEng[0].Note)
	bySource, err := st.ListTargetBindingsBySource(ctx, sa.ID)
	require.NoError(t, err)
	require.Len(t, bySource, 2)
	require.Equal(t, "tb-1", bySource[0].ID)
	// Deleting a source asset removes its target bindings (asset cleanup).
	directAsset := domain.SourceAsset{ID: "sa-direct", EngagementID: engID, Kind: domain.SourceKindArchive}
	require.NoError(t, st.CreateSourceAsset(ctx, directAsset))
	require.NoError(t, st.CreateTargetBinding(ctx, domain.TargetBinding{
		ID: "tb-direct", EngagementID: engID, SourceAssetID: directAsset.ID, URL: "http://direct.invalid",
	}))
	_, err = st.DB().ExecContext(ctx, `DELETE FROM source_assets WHERE id=?`, directAsset.ID)
	require.NoError(t, err)
	directBindings, err := st.ListTargetBindingsBySource(ctx, directAsset.ID)
	require.NoError(t, err)
	require.Empty(t, directBindings)
	require.Error(t, st.CreateTargetBinding(ctx, domain.TargetBinding{EngagementID: engID}))
	require.Error(t, st.CreateTargetBinding(ctx, domain.TargetBinding{ID: "tb-bad-eng", EngagementID: "missing", SourceAssetID: sa.ID}))
	require.ErrorIs(t, st.CreateTargetBinding(ctx, domain.TargetBinding{ID: binding.ID, EngagementID: engID}), ErrConflict)

	// Cascade delete engagement removes target bindings and source assets.
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	byEng, err = st.ListTargetBindingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Empty(t, byEng)
	bySource, err = st.ListTargetBindingsBySource(ctx, sa.ID)
	require.NoError(t, err)
	require.Empty(t, bySource)
	var remaining int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM target_bindings WHERE engagement_id=?`, engID).Scan(&remaining))
	require.Zero(t, remaining)
	var assetsRemaining int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_assets WHERE id=?`, sa.ID).Scan(&assetsRemaining))
	require.Zero(t, assetsRemaining)

	// Raw SQL constraint checks: invalid trust/status are rejected by schema too.
	ts := formatTime(now)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_patches (id, trust, created_at, updated_at) VALUES ('bad-sql-trust','trusted',?,?)`, ts, ts)
	require.Error(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO source_assets (id, engagement_id, kind, status, created_at, updated_at) VALUES ('bad-sql-status', ?, 'archive', 'done', ?, ?)`, otherEng, ts, ts)
	require.Error(t, err)
	var _ sql.NullString
	_ = sql.ErrNoRows
}
