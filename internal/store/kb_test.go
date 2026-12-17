package store

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func seedKBArtifact(t *testing.T, st *Store, id string) {
	t.Helper()
	require.NoError(t, st.CreateArtifact(context.Background(), domain.Artifact{
		ID:         id,
		RunID:      "run-1",
		Path:       "/tmp/" + id,
		MediaType:  "text/plain",
		Size:       10,
		SHA256:     "sha-" + id,
		Provenance: "curator",
		Trust:      domain.ArtifactUntrusted,
		CreatedAt:  time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC),
	}))
}

func TestKBMigrationFTSSchemaAndDefaults(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	for _, table := range []string{
		"kb_cves", "kb_products", "kb_sources", "kb_writeups", "kb_pocs",
		"kb_fts", "kb_curation_runs", "kb_cursors", "curator_settings",
	} {
		var name string
		require.NoError(t, st.DB().QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name=?`, table).Scan(&name),
			"table %s", table)
	}

	var version int64
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version`).Scan(&version))
	require.GreaterOrEqual(t, version, int64(6))

	// FTS5 is available and kept in sync by triggers when entries are written.
	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID:       "CVE-2026-1001",
		Title:       "SQLite FTS5 availability probe",
		Description: "A vulnerability in a widget parser allows command injection.",
		Status:      domain.KBStatusReady,
		UpdatedAt:   time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC),
	})
	require.NoError(t, err)

	var cveID string
	require.NoError(t, st.DB().QueryRowContext(ctx,
		`SELECT cve_id FROM kb_fts WHERE kb_fts MATCH ?`, `"availability"`).Scan(&cveID))
	require.Equal(t, "CVE-2026-1001", cveID)

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM curator_settings WHERE id=1`).Scan(&count))
	require.Equal(t, 1, count)
}

func TestKBEntryUpsertDedupeAndContentHash(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	pub := time.Date(2026, 11, 1, 8, 0, 0, 123456789, time.UTC)
	upd := time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)
	checked := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	in := domain.KBCVE{
		ID:                    "kb-1",
		CVEID:                 "  cve-2026-1234  ",
		Title:                 "Widget RCE",
		Summary:               "Remote code execution in Widget.",
		Description:           "A stack overflow in widget parse.",
		CVSSScore:             9.8,
		CVSSVector:            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Severity:              "critical",
		CISAKEV:               true,
		EPSSScore:             0.91,
		PublishedAt:           pub,
		UpdatedAt:             upd,
		Status:                domain.KBStatusReady,
		Confidence:            0.88,
		ContentHash:           "hash-aaaa",
		LastCheckedAt:         checked,
		CreatedAt:             checked,
		VulnClass:             "rce",
		TagsJSON:              `["rce","widget"]`,
		HasPOC:                true,
		HasWriteup:            true,
		SourcePrimary:         "nvd",
		Detection:             "look for trace",
		Remediation:           "upgrade",
		ReferencesJSON:        `["https://example.invalid/a"]`,
		ExploitationStepsJSON: `["send payload"]`,
		PrerequisitesJSON:     `["network"]`,
		POCSummary:            "poc summary",
	}
	got, err := st.UpsertKBCVE(ctx, in)
	require.NoError(t, err)
	require.Equal(t, "kb-1", got.ID)
	require.Equal(t, "CVE-2026-1234", got.CVEID)
	require.Equal(t, "Widget RCE", got.Title)
	require.Equal(t, "Remote code execution in Widget.", got.Summary)
	require.Equal(t, in.Description, got.Description)
	require.InDelta(t, 9.8, got.CVSSScore, 1e-9)
	require.Equal(t, in.CVSSVector, got.CVSSVector)
	require.Equal(t, "critical", got.Severity)
	require.True(t, got.CISAKEV)
	require.InDelta(t, 0.91, got.EPSSScore, 1e-9)
	require.True(t, pub.Equal(got.PublishedAt))
	require.True(t, upd.Equal(got.UpdatedAt))
	require.Equal(t, domain.KBStatusReady, got.Status)
	require.InDelta(t, 0.88, got.Confidence, 1e-9)
	require.Equal(t, "hash-aaaa", got.ContentHash)
	require.True(t, checked.Equal(got.LastCheckedAt))
	require.True(t, checked.Equal(got.CreatedAt))
	require.Equal(t, in.TagsJSON, got.TagsJSON)
	require.Equal(t, in.ReferencesJSON, got.ReferencesJSON)
	require.Equal(t, in.ExploitationStepsJSON, got.ExploitationStepsJSON)
	require.Equal(t, in.PrerequisitesJSON, got.PrerequisitesJSON)
	require.Equal(t, in.POCSummary, got.POCSummary)
	require.Equal(t, in.Detection, got.Detection)
	require.Equal(t, in.Remediation, got.Remediation)
	require.Equal(t, in.SourcePrimary, got.SourcePrimary)
	require.True(t, got.HasPOC)
	require.True(t, got.HasWriteup)

	fetched, err := st.GetKBCVE(ctx, "cve-2026-1234")
	require.NoError(t, err)
	require.Equal(t, *got, *fetched)

	byHash, err := st.FindKBCVEByContentHash(ctx, "hash-aaaa")
	require.NoError(t, err)
	require.Equal(t, "CVE-2026-1234", byHash.CVEID)
	_, err = st.FindKBCVEByContentHash(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Upserting by the same cve_id updates in place, preserves ID/created_at,
	// and is idempotent for the same content hash.
	upd2 := in
	upd2.CVEID = "CVE-2026-1234"
	upd2.ID = "ignored-new-id"
	upd2.Title = "Widget RCE (updated)"
	upd2.ContentHash = "hash-aaaa"
	upd2.UpdatedAt = upd.Add(time.Hour)
	upd2.CreatedAt = upd.Add(5 * time.Hour) // ignored on conflict
	got2, err := st.UpsertKBCVE(ctx, upd2)
	require.NoError(t, err)
	require.Equal(t, "kb-1", got2.ID)
	require.Equal(t, "Widget RCE (updated)", got2.Title)
	require.True(t, checked.Equal(got2.CreatedAt))
	require.True(t, upd2.UpdatedAt.Equal(got2.UpdatedAt))

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_cves`).Scan(&count))
	require.Equal(t, 1, count)

	// Same content_hash cannot be attached to a different CVE entry.
	dup := domain.KBCVE{
		CVEID:       "CVE-2026-9999",
		Description: "duplicate content",
		Status:      domain.KBStatusReady,
		ContentHash: "hash-aaaa",
		UpdatedAt:   upd,
	}
	_, err = st.UpsertKBCVE(ctx, dup)
	require.ErrorIs(t, err, ErrConflict)

	// Empty content hashes are not deduplicated and IDs auto-generate.
	empty1, err := st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-2001", Status: domain.KBStatusPending})
	require.NoError(t, err)
	empty2, err := st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-2002", Status: domain.KBStatusPending})
	require.NoError(t, err)
	require.NotEmpty(t, empty1.ID)
	require.NotEmpty(t, empty2.ID)
	require.NotEqual(t, empty1.ID, empty2.ID)

	// Moving an entry to a fresh hash releases the old hash.
	upd3 := upd2
	upd3.ContentHash = "hash-bbbb"
	_, err = st.UpsertKBCVE(ctx, upd3)
	require.NoError(t, err)
	_, err = st.FindKBCVEByContentHash(ctx, "hash-aaaa")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.FindKBCVEByContentHash(ctx, "hash-bbbb")
	require.NoError(t, err)

	// Validation errors.
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: ""})
	require.Error(t, err)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-3000", Status: "bogus"})
	require.Error(t, err)
	_, err = st.GetKBCVE(ctx, "CVE-2026-4040")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestKBChildrenRoundTripCascadeAndDeleteArtifacts(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID:       "CVE-2026-5555",
		Description: "cascade test",
		Status:      domain.KBStatusReady,
		UpdatedAt:   now,
	})
	require.NoError(t, err)

	// Children require an existing parent.
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2099-0001", Vendor: "x", Product: "y"})
	require.Error(t, err)

	seedKBArtifact(t, st, "art-src")
	seedKBArtifact(t, st, "art-wr")
	seedKBArtifact(t, st, "art-poc")

	src, err := st.UpsertKBSource(ctx, domain.KBSource{
		CVEID:       "CVE-2026-5555",
		Kind:        "writeup",
		URL:         "https://example.invalid/writeup",
		Title:       "Writeup",
		FetchedAt:   now,
		ArtifactID:  "art-src",
		SHA256:      "sha-src",
		LicenseNote: "CC-BY-4.0",
	})
	require.NoError(t, err)
	require.NotEmpty(t, src.ID)
	require.Equal(t, domain.ArtifactUntrusted, src.Trust)

	prod, err := st.UpsertKBProduct(ctx, domain.KBProduct{
		CVEID:          "CVE-2026-5555",
		Vendor:         "Acme",
		Product:        "Widget",
		VersionsJSON:   `["1.0","1.1"]`,
		CPEEntriesJSON: `["cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"]`,
		Source:         "nvd",
	})
	require.NoError(t, err)
	require.NotEmpty(t, prod.ID)

	wr, err := st.UpsertKBWriteup(ctx, domain.KBWriteup{
		CVEID:      "CVE-2026-5555",
		SourceID:   src.ID,
		Title:      "Writeup title",
		Summary:    "Explains exploitation",
		ArtifactID: "art-wr",
		SHA256:     "sha-wr",
		CreatedAt:  now,
	})
	require.NoError(t, err)
	require.NotEmpty(t, wr.ID)

	poc, err := st.UpsertKBPOC(ctx, domain.KBPOC{
		CVEID:       "CVE-2026-5555",
		SourceID:    src.ID,
		RepoURL:     "https://github.com/example/poc",
		FileURL:     "https://raw.githubusercontent.com/example/poc/main/exploit.py",
		Language:    "python",
		ArtifactID:  "art-poc",
		SHA256:      "sha-poc",
		LicenseNote: "MIT",
		Summary:     "PoC script",
		CreatedAt:   now,
	})
	require.NoError(t, err)
	require.NotEmpty(t, poc.ID)

	entry, err := st.GetKBEntry(ctx, "CVE-2026-5555")
	require.NoError(t, err)
	require.Equal(t, "CVE-2026-5555", entry.CVE.CVEID)
	require.True(t, entry.CVE.HasPOC)
	require.True(t, entry.CVE.HasWriteup)
	require.Len(t, entry.Products, 1)
	require.Equal(t, prod, entry.Products[0])
	require.Len(t, entry.Sources, 1)
	require.Equal(t, "art-src", entry.Sources[0].ArtifactID)
	require.Equal(t, "CC-BY-4.0", entry.Sources[0].LicenseNote)
	require.Equal(t, domain.ArtifactUntrusted, entry.Sources[0].Trust)
	require.Len(t, entry.Writeups, 1)
	require.Equal(t, "Explains exploitation", entry.Writeups[0].Summary)
	require.Len(t, entry.POCs, 1)
	require.Equal(t, "python", entry.POCs[0].Language)
	require.Equal(t, "MIT", entry.POCs[0].LicenseNote)
	require.Equal(t, "sha-poc", entry.POCs[0].SHA256)
	require.True(t, now.Equal(entry.POCs[0].CreatedAt))

	// Source deletion cascades to dependent writeups/PoCs and refreshes flags.
	require.NoError(t, st.DeleteKBSource(ctx, src.ID))
	require.ErrorIs(t, st.DeleteKBSource(ctx, src.ID), ErrNotFound)
	entry, err = st.GetKBEntry(ctx, "CVE-2026-5555")
	require.NoError(t, err)
	require.Empty(t, entry.Writeups)
	require.Empty(t, entry.POCs)
	require.False(t, entry.CVE.HasPOC)
	require.False(t, entry.CVE.HasWriteup)

	// Re-add children without source, then delete entry and verify cleanup.
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{CVEID: "CVE-2026-5555", Title: "w2", Summary: "s2", ArtifactID: "art-wr", SHA256: "sha-wr"})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-5555", Language: "go", ArtifactID: "art-poc", SHA256: "sha-poc"})
	require.NoError(t, err)
	src2, err := st.UpsertKBSource(ctx, domain.KBSource{CVEID: "CVE-2026-5555", Kind: "nvd", URL: "https://example.invalid/nvd", ArtifactID: "art-src"})
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, src2.Trust)

	artIDs, err := st.KBArtifactIDs(ctx, "CVE-2026-5555")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"art-src", "art-wr", "art-poc"}, artIDs)

	inval := domain.KBSource{CVEID: "CVE-2026-5555", URL: "https://example.invalid/bad", Trust: "bogus"}
	_, err = st.UpsertKBSource(ctx, inval)
	require.Error(t, err)

	require.NoError(t, st.DeleteKBEntry(ctx, "CVE-2026-5555"))
	_, err = st.GetKBEntry(ctx, "CVE-2026-5555")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteKBEntry(ctx, "CVE-2026-5555"), ErrNotFound)

	for _, table := range []string{"kb_products", "kb_sources", "kb_writeups", "kb_pocs"} {
		var n int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE cve_id=?`, "CVE-2026-5555").Scan(&n))
		require.Zero(t, n, table)
	}
	var ftsN int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_fts WHERE cve_id=?`, "CVE-2026-5555").Scan(&ftsN))
	require.Zero(t, ftsN)

	for _, id := range []string{"art-src", "art-wr", "art-poc"} {
		_, err := st.GetArtifact(ctx, id)
		require.ErrorIs(t, err, ErrNotFound, "artifact %s should be removed", id)
	}
}

func TestKBDeleteEntryArtifactRetentionAndTransaction(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	m3SeedEngagement(t, st, "eng-1")
	m3SeedRun(t, st, "run-1", "eng-1")

	for _, id := range []string{
		"art-only", "art-case", "art-kb-shared", "art-inv-out", "art-inv-err",
		"art-inv-args", "art-graph", "art-b-only", "art-rollback",
	} {
		seedKBArtifact(t, st, id)
	}

	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-6001", Description: "entry a", Status: domain.KBStatusReady, UpdatedAt: now})
	require.NoError(t, err)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-6002", Description: "entry b", Status: domain.KBStatusReady, UpdatedAt: now})
	require.NoError(t, err)

	// Entry A references: one KB-only artifact, one shared with entry B, one
	// shared with a case item, tool invocation, args JSON and graph snapshot.
	for _, art := range []string{"art-case", "art-kb-shared", "art-inv-args"} {
		_, err = st.UpsertKBSource(ctx, domain.KBSource{CVEID: "CVE-2026-6001", Kind: "nvd", URL: "https://example.invalid/" + art, ArtifactID: art})
		require.NoError(t, err)
	}
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{CVEID: "CVE-2026-6001", Title: "w", ArtifactID: "art-inv-out"})
	require.NoError(t, err)
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{CVEID: "CVE-2026-6001", Title: "w2", ArtifactID: "art-graph"})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-6001", FileURL: "https://example.invalid/a", ArtifactID: "art-inv-err"})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-6001", FileURL: "https://example.invalid/b", ArtifactID: "art-only"})
	require.NoError(t, err)

	_, err = st.UpsertKBSource(ctx, domain.KBSource{CVEID: "CVE-2026-6002", Kind: "nvd", URL: "https://example.invalid/b-shared", ArtifactID: "art-kb-shared"})
	require.NoError(t, err)
	_, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{CVEID: "CVE-2026-6002", Title: "b", ArtifactID: "art-b-only"})
	require.NoError(t, err)

	// External references across run/case/graph tables plus malformed JSON.
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "case-1", RunID: "run-1", Kind: domain.CaseFinding, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, ArtifactRefsJSON: `["art-case"]`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
		ID: "case-malformed", RunID: "run-1", Kind: domain.CaseFinding, Trust: domain.CaseTrustUntrusted,
		Status: domain.CaseStatusOpen, ArtifactRefsJSON: `{"broken": [`, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateToolInvocation(ctx, domain.ToolInvocation{
		ID: "inv-1", RunID: "run-1", ToolName: "nmap", ArgsJSON: `{"input_artifact_id":"art-inv-args"}`,
		NormalizedArgvJSON: "[]", Status: domain.InvocationDone,
		StdoutArtifactID: "art-inv-out", StderrArtifactID: "art-inv-err",
		ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateToolInvocation(ctx, domain.ToolInvocation{
		ID: "inv-malformed", RunID: "run-1", ToolName: "nmap", ArgsJSON: `{bad`,
		NormalizedArgvJSON: "[]", Status: domain.InvocationDone,
		ScopeCheckJSON: "{}", RateLimitSnapshotJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateGraphSnapshot(ctx, domain.GraphSnapshot{
		ID: "gs-1", RunID: "run-1", Seq: 1, Label: "snap", NodesJSON: "[]", EdgesJSON: "[]",
		ArtifactID: "art-graph", CreatedAt: now,
	}))

	// First delete removes entry A and only its unreferenced KB-only artifact.
	require.NoError(t, st.DeleteKBEntry(ctx, "CVE-2026-6001"))
	_, err = st.GetKBCVE(ctx, "CVE-2026-6001")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetArtifact(ctx, "art-only")
	require.ErrorIs(t, err, ErrNotFound, "KB-only artifact should be removed")
	for _, id := range []string{"art-case", "art-kb-shared", "art-inv-out", "art-inv-err", "art-inv-args", "art-graph"} {
		_, err = st.GetArtifact(ctx, id)
		require.NoError(t, err, "shared/externally referenced artifact %s should survive", id)
	}
	// Entry B still exists and still owns art-kb-shared until its own delete.
	_, err = st.GetKBCVE(ctx, "CVE-2026-6002")
	require.NoError(t, err)

	// Deleting the last KB entry removes only artifacts with no external ref.
	require.NoError(t, st.DeleteKBEntry(ctx, "CVE-2026-6002"))
	for _, id := range []string{"art-kb-shared", "art-b-only"} {
		_, err = st.GetArtifact(ctx, id)
		require.ErrorIs(t, err, ErrNotFound, "artifact %s should be removed after last owner delete", id)
	}
	for _, id := range []string{"art-case", "art-inv-out", "art-inv-err", "art-inv-args", "art-graph"} {
		_, err = st.GetArtifact(ctx, id)
		require.NoError(t, err, "externally referenced artifact %s should remain", id)
	}

	// Deletion is transactional: an artifact delete failure rolls back entry.
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-6003", Description: "rollback", Status: domain.KBStatusReady, UpdatedAt: now})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-6003", ArtifactID: "art-rollback"})
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `CREATE TRIGGER kb_test_abort_artifact_delete
		BEFORE DELETE ON artifacts WHEN OLD.id = 'art-rollback'
		BEGIN SELECT RAISE(ABORT, 'blocked'); END;`)
	require.NoError(t, err)
	require.Error(t, st.DeleteKBEntry(ctx, "CVE-2026-6003"))
	_, err = st.GetKBEntry(ctx, "CVE-2026-6003")
	require.NoError(t, err, "entry must survive failed artifact cleanup")
	_, err = st.GetArtifact(ctx, "art-rollback")
	require.NoError(t, err)
	var ftsN int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_fts WHERE cve_id='CVE-2026-6003'`).Scan(&ftsN))
	require.Equal(t, 1, ftsN)
	_, err = st.DB().ExecContext(ctx, `DROP TRIGGER kb_test_abort_artifact_delete`)
	require.NoError(t, err)
}

func TestKBChildUpsertPreservesTimestamps(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	t1 := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-6100", Status: domain.KBStatusReady})
	require.NoError(t, err)

	src, err := st.UpsertKBSource(ctx, domain.KBSource{ID: "src-ts", CVEID: "CVE-2026-6100", URL: "https://example.invalid/a", FetchedAt: t1})
	require.NoError(t, err)
	require.True(t, t1.Equal(src.FetchedAt))
	src, err = st.UpsertKBSource(ctx, domain.KBSource{ID: "src-ts", CVEID: "CVE-2026-6100", URL: "https://example.invalid/b"})
	require.NoError(t, err)
	require.True(t, t1.Equal(src.FetchedAt), "zero fetched_at on conflict must preserve existing")
	src, err = st.UpsertKBSource(ctx, domain.KBSource{ID: "src-ts", CVEID: "CVE-2026-6100", URL: "https://example.invalid/c", FetchedAt: t2})
	require.NoError(t, err)
	require.True(t, t2.Equal(src.FetchedAt), "explicit fetched_at update should apply")

	wr, err := st.UpsertKBWriteup(ctx, domain.KBWriteup{ID: "wr-ts", CVEID: "CVE-2026-6100", Title: "old", CreatedAt: t1})
	require.NoError(t, err)
	require.True(t, t1.Equal(wr.CreatedAt))
	wr, err = st.UpsertKBWriteup(ctx, domain.KBWriteup{ID: "wr-ts", CVEID: "CVE-2026-6100", Title: "new", CreatedAt: t2})
	require.NoError(t, err)
	require.Equal(t, "new", wr.Title)
	require.True(t, t1.Equal(wr.CreatedAt), "created_at must be preserved on conflict")

	poc, err := st.UpsertKBPOC(ctx, domain.KBPOC{ID: "poc-ts", CVEID: "CVE-2026-6100", Summary: "old", CreatedAt: t1})
	require.NoError(t, err)
	require.True(t, t1.Equal(poc.CreatedAt))
	poc, err = st.UpsertKBPOC(ctx, domain.KBPOC{ID: "poc-ts", CVEID: "CVE-2026-6100", Summary: "new"})
	require.NoError(t, err)
	require.Equal(t, "new", poc.Summary)
	require.True(t, t1.Equal(poc.CreatedAt), "created_at must be preserved on conflict")
}

func TestKBDeleteChildRefreshFTSFiltersAndEscaping(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2026-6200", Title: "initialtoken", Description: "description initialtoken",
		EPSSScore: 0.8, Status: domain.KBStatusReady, UpdatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2026-6201", Title: "othertoken", Description: "description othertoken",
		EPSSScore: 0.2, Status: domain.KBStatusReady, UpdatedAt: now,
	})
	require.NoError(t, err)

	// CVE update refreshes FTS: old term gone, new term searchable.
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2026-6200", Title: "updatedtoken", Description: "description updatedtoken",
		EPSSScore: 0.8, Status: domain.KBStatusReady, UpdatedAt: now,
	})
	require.NoError(t, err)
	res, err := st.SearchKB(ctx, SearchQuery{Query: "initialtoken", Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "updatedtoken", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)

	// Product insert/delete refreshes parent FTS and row.
	prod, err := st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-6200", Vendor: "Contoso", Product: "GizmoUnique"})
	require.NoError(t, err)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "GizmoUnique", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.NoError(t, st.DeleteKBProduct(ctx, prod.ID))
	require.ErrorIs(t, st.DeleteKBProduct(ctx, prod.ID), ErrNotFound)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "GizmoUnique", Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	products, err := st.ListKBProducts(ctx, "CVE-2026-6200")
	require.NoError(t, err)
	require.Empty(t, products)

	// Writeup insert sets flag/FTS; delete clears flag/FTS.
	wr, err := st.UpsertKBWriteup(ctx, domain.KBWriteup{CVEID: "CVE-2026-6200", Title: "Writeup", Summary: "exploitwriteupterm"})
	require.NoError(t, err)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "exploitwriteupterm", HasWriteup: true, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.True(t, res.Items[0].CVE.HasWriteup)
	require.NoError(t, st.DeleteKBWriteup(ctx, wr.ID))
	require.ErrorIs(t, st.DeleteKBWriteup(ctx, wr.ID), ErrNotFound)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "exploitwriteupterm", Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "updatedtoken", HasWriteup: true, Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	cve, err := st.GetKBCVE(ctx, "CVE-2026-6200")
	require.NoError(t, err)
	require.False(t, cve.HasWriteup)

	// PoC insert/delete refreshes has_poc flag.
	poc, err := st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-6200", Summary: "poc"})
	require.NoError(t, err)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "updatedtoken", HasPOC: true, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.NoError(t, st.DeleteKBPOC(ctx, poc.ID))
	require.ErrorIs(t, st.DeleteKBPOC(ctx, poc.ID), ErrNotFound)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "updatedtoken", HasPOC: true, Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	cve, err = st.GetKBCVE(ctx, "CVE-2026-6200")
	require.NoError(t, err)
	require.False(t, cve.HasPOC)

	// EPSSMin positive filter.
	res, err = st.SearchKB(ctx, SearchQuery{EPSSMin: 0.5, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-6200", res.Items[0].CVE.CVEID)

	// LIKE escaping for literal % and _ in vendor/product.
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-6202", Title: "percent", Status: domain.KBStatusReady, UpdatedAt: now})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-6202", Vendor: "100%Real", Product: "foo_bar"})
	require.NoError(t, err)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{CVEID: "CVE-2026-6203", Title: "no percent", Status: domain.KBStatusReady, UpdatedAt: now})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-6203", Vendor: "100XReal", Product: "fooXbar"})
	require.NoError(t, err)

	res, err = st.SearchKB(ctx, SearchQuery{Product: "foo_bar", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-6202", res.Items[0].CVE.CVEID)
	res, err = st.SearchKB(ctx, SearchQuery{Vendor: "%", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-6202", res.Items[0].CVE.CVEID)
	res, err = st.SearchKB(ctx, SearchQuery{Vendor: "_", Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	res, err = st.SearchKB(ctx, SearchQuery{Vendor: "100%", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-6202", res.Items[0].CVE.CVEID)
}

func TestKBFTSQueryRuneSafeTruncation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	long := strings.Repeat("é", 70)
	q := buildKBFTSQuery(long + "*")
	require.True(t, utf8.ValidString(q), "FTS query must remain valid UTF-8")
	require.Equal(t, `"`+strings.Repeat("é", 64)+`"*`, q)
	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2026-6300", Title: "Unicode entry", Status: domain.KBStatusReady,
	})
	require.NoError(t, err)
	res, err := st.SearchKB(ctx, SearchQuery{Query: long})
	require.NoError(t, err)
	require.NotNil(t, res.Items)
}

func TestKBSearchFiltersRankingAndPagination(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	mk := func(c domain.KBCVE) domain.KBCVE {
		out, err := st.UpsertKBCVE(ctx, c)
		require.NoError(t, err)
		return *out
	}

	mk(domain.KBCVE{
		CVEID: "CVE-2026-0001", Title: "Acme Widget sql injection",
		Description: "sql injection in acme widget permits data theft",
		CVSSScore:   9.1, EPSSScore: 0.80, CISAKEV: true, Severity: "critical",
		Status: domain.KBStatusReady, UpdatedAt: now.Add(-48 * time.Hour),
	})
	_, err := st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-0001", Vendor: "Acme", Product: "Widget"})
	require.NoError(t, err)
	acme2 := mk(domain.KBCVE{
		CVEID: "CVE-2026-0002", Title: "Acme Widget sql injection variant",
		Description: "sql injection in acme widget permits data theft",
		CVSSScore:   7.5, EPSSScore: 0.20, CISAKEV: false, Severity: "high",
		Status: domain.KBStatusReady, UpdatedAt: now.Add(-24 * time.Hour),
	})
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-0002", Vendor: "Acme", Product: "Widget"})
	require.NoError(t, err)
	_, err = st.UpsertKBPOC(ctx, domain.KBPOC{CVEID: "CVE-2026-0002", Language: "python", Summary: "poc"})
	require.NoError(t, err)

	mk(domain.KBCVE{
		CVEID: "CVE-2026-0003", Title: "Globex Gadget sql injection",
		Description: "sql injection in globex gadget",
		CVSSScore:   5.0, EPSSScore: 0.05, CISAKEV: false, Severity: "medium",
		Status: domain.KBStatusPending, UpdatedAt: now.Add(-72 * time.Hour),
	})
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-0003", Vendor: "Globex", Product: "Gadget"})
	require.NoError(t, err)

	mk(domain.KBCVE{
		CVEID: "CVE-2026-0004", Title: "Initech vulnerability in printer",
		Description: "remote code execution bug",
		CVSSScore:   8.0, EPSSScore: 0.10, Severity: "high",
		Status: domain.KBStatusReady, UpdatedAt: now.Add(-1 * time.Hour),
	})

	mk(domain.KBCVE{
		CVEID: "CVE-2026-0005", Title: "Stale entry documentation",
		Description: "something unrelated entirely",
		CVSSScore:   2.0, EPSSScore: 0.01, Severity: "low",
		Status: domain.KBStatusStale, UpdatedAt: now.Add(-1000 * time.Hour),
	})

	// FTS text search.
	res, err := st.SearchKB(ctx, SearchQuery{Query: "sql injection", Now: now})
	require.NoError(t, err)
	require.Equal(t, 3, res.Total)
	require.Len(t, res.Items, 3)
	// KEV entry should receive the KEV boost and rank first.
	require.Equal(t, "CVE-2026-0001", res.Items[0].CVE.CVEID)
	require.Greater(t, res.Items[0].Score, res.Items[1].Score)

	// CVE ID and prefix queries.
	res, err = st.SearchKB(ctx, SearchQuery{Query: "CVE-2026-0004", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0004", res.Items[0].CVE.CVEID)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "vuln*", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0004", res.Items[0].CVE.CVEID)

	// Query syntax characters are safely escaped, not injected.
	res, err = st.SearchKB(ctx, SearchQuery{Query: `sql " ( injection`, Now: now})
	require.NoError(t, err)
	require.Equal(t, 3, res.Total)
	res, err = st.SearchKB(ctx, SearchQuery{Query: `sql AND ( injection OR`, Now: now})
	require.NoError(t, err)

	// Filters.
	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", Vendor: "acme", Now: now})
	require.NoError(t, err)
	require.Equal(t, 2, res.Total)
	for _, hit := range res.Items {
		require.Equal(t, "Acme", hit.MatchedProducts[0].Vendor)
	}

	res, err = st.SearchKB(ctx, SearchQuery{Product: "Gadget", Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0003", res.Items[0].CVE.CVEID)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", CVSSMin: 8.0, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0001", res.Items[0].CVE.CVEID)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", KEVOnly: true, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0001", res.Items[0].CVE.CVEID)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", HasPOC: true, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0002", res.Items[0].CVE.CVEID)
	require.True(t, res.Items[0].CVE.HasPOC)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", HasWriteup: true, Now: now})
	require.NoError(t, err)
	require.Equal(t, 0, res.Total)
	require.Empty(t, res.Items)

	res, err = st.SearchKB(ctx, SearchQuery{Status: domain.KBStatusReady, Now: now})
	require.NoError(t, err)
	require.Equal(t, 3, res.Total)

	since := now.Add(-24 * time.Hour)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", Since: &since, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0002", res.Items[0].CVE.CVEID)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", Vendor: "acme", Product: "Widget", CVSSMin: 7.0, HasPOC: true, Now: now})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-0002", res.Items[0].CVE.CVEID)

	// EPSS and recency boost between entries with no KEV.
	mk(domain.KBCVE{
		CVEID: "CVE-2026-0011", Title: "Equal match ransomware alpha",
		Description: "same text ransomware",
		EPSSScore:   0.90, UpdatedAt: now.Add(-10 * 24 * time.Hour), Status: domain.KBStatusReady,
	})
	mk(domain.KBCVE{
		CVEID: "CVE-2026-0012", Title: "Equal match ransomware beta",
		Description: "same text ransomware",
		EPSSScore:   0.10, UpdatedAt: now.Add(-1 * time.Hour), Status: domain.KBStatusReady,
	})
	res, err = st.SearchKB(ctx, SearchQuery{Query: "ransomware", Now: now})
	require.NoError(t, err)
	require.Equal(t, 2, res.Total)
	require.Equal(t, "CVE-2026-0011", res.Items[0].CVE.CVEID, "EPSS boost should dominate small recency difference")

	// Pagination and deterministic ordering.
	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", Limit: 2, Offset: 0, Now: now})
	require.NoError(t, err)
	require.Equal(t, 3, res.Total)
	require.Len(t, res.Items, 2)
	page2, err := st.SearchKB(ctx, SearchQuery{Query: "sql injection", Limit: 2, Offset: 2, Now: now})
	require.NoError(t, err)
	require.Equal(t, 3, page2.Total)
	require.Len(t, page2.Items, 1)
	require.NotEqual(t, res.Items[0].CVE.CVEID, page2.Items[0].CVE.CVEID)
	require.NotEqual(t, res.Items[1].CVE.CVEID, page2.Items[0].CVE.CVEID)

	// Empty query lists by filters/recency.
	res, err = st.SearchKB(ctx, SearchQuery{Status: domain.KBStatusReady, Now: now})
	require.NoError(t, err)
	require.Equal(t, 5, res.Total)
	require.Equal(t, "CVE-2026-0004", res.Items[0].CVE.CVEID, "most recently updated first")

	// No matches.
	res, err = st.SearchKB(ctx, SearchQuery{Query: "nonexistenttoken", Now: now})
	require.NoError(t, err)
	require.Zero(t, res.Total)
	require.NotNil(t, res.Items)

	// Invalid status and limit handling.
	_, err = st.SearchKB(ctx, SearchQuery{Status: "bogus"})
	require.Error(t, err)
	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", Limit: 1000, Now: now})
	require.NoError(t, err)
	require.LessOrEqual(t, len(res.Items), 100)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "sql injection", Limit: -5, Now: now})
	require.NoError(t, err)
	require.Len(t, res.Items, 3)
	_ = acme2
}

func TestKBRebuildFTS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	_, err := st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2026-7777", Title: "Rediscoverable entry",
		Description: "unique rebuild marker",
		Status:      domain.KBStatusReady, UpdatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBProduct(ctx, domain.KBProduct{CVEID: "CVE-2026-7777", Vendor: "Umbrella", Product: "Sensor"})
	require.NoError(t, err)

	// Simulate a damaged/empty index; rebuild restores both fields and content.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM kb_fts`)
	require.NoError(t, err)
	res, err := st.SearchKB(ctx, SearchQuery{Query: "unique rebuild marker"})
	require.NoError(t, err)
	require.Zero(t, res.Total)

	require.NoError(t, st.RebuildKBFTS(ctx))
	require.NoError(t, st.RebuildKBFTS(ctx))

	res, err = st.SearchKB(ctx, SearchQuery{Query: "unique rebuild"})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, "CVE-2026-7777", res.Items[0].CVE.CVEID)

	res, err = st.SearchKB(ctx, SearchQuery{Query: "Umbrella"})
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
}

func TestCuratorSettingsRunsAndCursorsCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	// Defaults are seeded by migration.
	settings, err := st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	require.False(t, settings.Enabled)
	require.Equal(t, 360, settings.IntervalMinutes)
	require.Equal(t, 30, settings.InitialBackfillDays)
	require.Equal(t, 30, settings.PendingRecheckDays)
	require.Equal(t, 100, settings.MaxItemsPerRun)
	require.Equal(t, 200000, settings.TokenBudgetPerRun)
	require.Equal(t, "{}", settings.ModelRoutingJSON)
	require.Equal(t, "[]", settings.EnabledSourcesJSON)
	require.False(t, settings.Paused)
	require.True(t, settings.LastRunAt.IsZero())
	require.False(t, settings.UpdatedAt.IsZero())

	now := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	want := domain.CuratorSettings{
		Enabled:             true,
		IntervalMinutes:     60,
		InitialBackfillDays: 14,
		PendingRecheckDays:  7,
		MaxItemsPerRun:      25,
		TokenBudgetPerRun:   50000,
		ModelRoutingJSON:    `{"curator":{"profile_id":"p1","model":"m1"}}`,
		EnabledSourcesJSON:  `["nvd","cisa_kev","poc_in_github"]`,
		Paused:              true,
		LastRunAt:           now.Add(-time.Hour),
		UpdatedAt:           now,
	}
	require.NoError(t, st.UpsertCuratorSettings(ctx, want))
	got, err := st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, want.Enabled, got.Enabled)
	require.Equal(t, want.IntervalMinutes, got.IntervalMinutes)
	require.Equal(t, want.InitialBackfillDays, got.InitialBackfillDays)
	require.Equal(t, want.PendingRecheckDays, got.PendingRecheckDays)
	require.Equal(t, want.MaxItemsPerRun, got.MaxItemsPerRun)
	require.Equal(t, want.TokenBudgetPerRun, got.TokenBudgetPerRun)
	require.Equal(t, want.ModelRoutingJSON, got.ModelRoutingJSON)
	require.Equal(t, want.EnabledSourcesJSON, got.EnabledSourcesJSON)
	require.Equal(t, want.Paused, got.Paused)
	require.True(t, want.LastRunAt.Equal(got.LastRunAt))
	require.True(t, want.UpdatedAt.Equal(got.UpdatedAt))

	// Empty JSON payloads normalize to defaults; zero UpdatedAt defaults to now.
	require.NoError(t, st.UpsertCuratorSettings(ctx, domain.CuratorSettings{UpdatedAt: now}))
	got, err = st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, "{}", got.ModelRoutingJSON)
	require.Equal(t, "[]", got.EnabledSourcesJSON)
	before := time.Now().Add(-time.Minute)
	require.NoError(t, st.UpsertCuratorSettings(ctx, domain.CuratorSettings{IntervalMinutes: 5}))
	got, err = st.GetCuratorSettings(ctx)
	require.NoError(t, err)
	require.False(t, got.UpdatedAt.IsZero())
	require.True(t, got.UpdatedAt.After(before))

	// Negative numeric settings are rejected.
	for _, bad := range []domain.CuratorSettings{
		{IntervalMinutes: -1},
		{InitialBackfillDays: -1},
		{PendingRecheckDays: -1},
		{MaxItemsPerRun: -1},
		{TokenBudgetPerRun: -1},
	} {
		require.Error(t, st.UpsertCuratorSettings(ctx, bad))
	}

	// Singleton enforcement.
	_, err = st.DB().ExecContext(ctx, `INSERT INTO curator_settings (id, updated_at) VALUES (2, 'x')`)
	require.Error(t, err)

	// Cursors.
	_, err = st.GetKBCursor(ctx, "nvd")
	require.ErrorIs(t, err, ErrNotFound)
	require.NoError(t, st.UpsertKBCursor(ctx, domain.KBCursor{Source: "nvd", CursorJSON: `{"last_mod":"2026-12-17"}`}))
	cur, err := st.GetKBCursor(ctx, "nvd")
	require.NoError(t, err)
	require.Equal(t, "nvd", cur.Source)
	require.Equal(t, `{"last_mod":"2026-12-17"}`, cur.CursorJSON)
	require.False(t, cur.UpdatedAt.IsZero())

	require.NoError(t, st.UpsertKBCursor(ctx, domain.KBCursor{Source: "nvd", CursorJSON: `{"last_mod":"2026-12-18"}`, UpdatedAt: now}))
	cur, err = st.GetKBCursor(ctx, "nvd")
	require.NoError(t, err)
	require.Equal(t, `{"last_mod":"2026-12-18"}`, cur.CursorJSON)
	require.True(t, now.Equal(cur.UpdatedAt))

	require.NoError(t, st.UpsertKBCursor(ctx, domain.KBCursor{Source: "kev"}))
	cur, err = st.GetKBCursor(ctx, "kev")
	require.NoError(t, err)
	require.Equal(t, "{}", cur.CursorJSON)
	require.Error(t, st.UpsertKBCursor(ctx, domain.KBCursor{Source: ""}))

	cursors, err := st.ListKBCursors(ctx)
	require.NoError(t, err)
	require.Len(t, cursors, 2)
	require.Equal(t, "kev", cursors[0].Source)
	require.Equal(t, "nvd", cursors[1].Source)

	// Curation runs.
	started := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	run, err := st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		Trigger:   domain.KBCurationTriggerManual,
		StartedAt: started,
	})
	require.NoError(t, err)
	require.NotEmpty(t, run.ID)
	require.Equal(t, domain.KBCurationStatusRunning, run.Status)
	require.Equal(t, "{}", run.CountersJSON)
	require.Equal(t, "{}", run.UsageJSON)
	require.Equal(t, "{}", run.CursorJSON)
	require.True(t, started.Equal(run.StartedAt))
	require.True(t, run.EndedAt.IsZero())

	fetched, err := st.GetKBCurationRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, *run, *fetched)

	ended := started.Add(5 * time.Minute)
	run.Status = domain.KBCurationStatusPaused
	run.CountersJSON = `{"discovered":10,"ready":2}`
	run.UsageJSON = `{"total_tokens":1234}`
	run.CursorJSON = `{"nvd":{"last_mod":"2026-12-17"}}`
	run.Error = "budget exceeded"
	run.EndedAt = ended
	require.NoError(t, st.UpdateKBCurationRun(ctx, *run))
	fetched, err = st.GetKBCurationRun(ctx, run.ID)
	require.NoError(t, err)
	require.Equal(t, domain.KBCurationStatusPaused, fetched.Status)
	require.Equal(t, run.CountersJSON, fetched.CountersJSON)
	require.Equal(t, run.UsageJSON, fetched.UsageJSON)
	require.Equal(t, run.CursorJSON, fetched.CursorJSON)
	require.Equal(t, "budget exceeded", fetched.Error)
	require.True(t, ended.Equal(fetched.EndedAt))

	run2, err := st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		Trigger:   domain.KBCurationTriggerScheduled,
		Status:    domain.KBCurationStatusCompleted,
		StartedAt: started.Add(time.Hour),
		EndedAt:   started.Add(time.Hour + time.Minute),
	})
	require.NoError(t, err)
	run3, err := st.CreateKBCurationRun(ctx, domain.KBCurationRun{
		Trigger:   domain.KBCurationTriggerRecheck,
		StartedAt: started.Add(2 * time.Hour),
	})
	require.NoError(t, err)

	runs, err := st.ListKBCurationRuns(ctx, KBCurationRunFilter{Limit: 2})
	require.NoError(t, err)
	require.Len(t, runs, 2)
	require.Equal(t, run3.ID, runs[0].ID)
	require.Equal(t, run2.ID, runs[1].ID)

	runs, err = st.ListKBCurationRuns(ctx, KBCurationRunFilter{Status: domain.KBCurationStatusPaused})
	require.NoError(t, err)
	require.Len(t, runs, 1)
	require.Equal(t, run.ID, runs[0].ID)

	// Validation and missing rows.
	_, err = st.CreateKBCurationRun(ctx, domain.KBCurationRun{Trigger: "bogus"})
	require.Error(t, err)
	_, err = st.CreateKBCurationRun(ctx, domain.KBCurationRun{Trigger: domain.KBCurationTriggerManual, Status: "bogus"})
	require.Error(t, err)
	missing := *run
	missing.ID = "missing"
	require.ErrorIs(t, st.UpdateKBCurationRun(ctx, missing), ErrNotFound)
	_, err = st.GetKBCurationRun(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.ListKBCurationRuns(ctx, KBCurationRunFilter{Status: "bogus"})
	require.Error(t, err)
}
