package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestReportRunExportPackageRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	rr := domain.ReportRun{ID: "rr-1", EngagementID: engID, RunID: "run-1", Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN, InputHash: "abc", Status: domain.ReportRunStatusPending, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreateReportRun(ctx, rr))
	got, err := st.GetReportRun(ctx, rr.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ReportRunStatusPending, got.Status)
	require.NoError(t, st.UpdateReportRunStatus(ctx, rr.ID, domain.ReportRunStatusRendered, "art-1"))
	got, err = st.GetReportRun(ctx, rr.ID)
	require.NoError(t, err)
	require.Equal(t, "art-1", got.ArtifactID)
	require.Equal(t, domain.ReportRunStatusRendered, got.Status)
	require.ErrorIs(t, st.UpdateReportRunStatus(ctx, "missing", domain.ReportRunStatusFailed, ""), ErrNotFound)
	_, err = st.GetReportRun(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Invalid enum values rejected.
	require.Error(t, st.CreateReportRun(ctx, domain.ReportRun{ID: "bad-p", EngagementID: engID, Profile: "pdf", Language: domain.ReportLanguageEN, InputHash: "x"}))
	require.Error(t, st.CreateReportRun(ctx, domain.ReportRun{ID: "bad-l", EngagementID: engID, Profile: domain.ReportProfileBugBounty, Language: "fr", InputHash: "x"}))
	require.Error(t, st.UpdateReportRunStatus(ctx, rr.ID, "done", ""))

	// Listings by engagement/run/scope deterministic newest-first.
	later := rr
	later.ID = "rr-2"
	later.CreatedAt = now.Add(time.Minute)
	later.UpdatedAt = later.CreatedAt
	later.Profile = domain.ReportProfileAPTAttack
	require.NoError(t, st.CreateReportRun(ctx, later))
	byEng, err := st.ListReportRunsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, byEng, 2)
	byRun, err := st.ListReportRunsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 2)
	scoped, total, err := st.ListReportRunsByScope(ctx, engID, "", "", "", 1, 0)
	require.NoError(t, err)
	require.Equal(t, 2, total)
	require.Len(t, scoped, 1)
	require.Equal(t, "rr-2", scoped[0].ID)
	scoped2, total2, err := st.ListReportRunsByScope(ctx, engID, "", domain.ReportProfileBugBounty, domain.ReportLanguageEN, 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total2)
	require.Equal(t, "rr-1", scoped2[0].ID)

	ex := domain.ReportExport{ID: "ex-1", ReportRunID: rr.ID, Format: domain.ReportFormatZip, ArtifactID: "art-z", SHA256: strings.Repeat("a", 64), SizeBytes: 12, CreatedAt: now}
	require.NoError(t, st.CreateReportExport(ctx, ex))
	ex2 := ex
	ex2.ID = "ex-2"
	ex2.Format = domain.ReportFormatMD
	ex2.CreatedAt = now.Add(time.Second)
	require.NoError(t, st.CreateReportExport(ctx, ex2))
	exs, err := st.ListReportExportsByReportRun(ctx, rr.ID)
	require.NoError(t, err)
	require.Len(t, exs, 2)
	require.Equal(t, []string{"ex-1", "ex-2"}, []string{exs[0].ID, exs[1].ID})
	latest, err := st.GetLatestReportExport(ctx, rr.ID)
	require.NoError(t, err)
	require.Equal(t, "ex-2", latest.ID)
	require.Error(t, st.CreateReportExport(ctx, domain.ReportExport{ID: "bad-fmt", ReportRunID: rr.ID, Format: "pdf"}))

	// POC package round trip and ordering.
	f := storeFinding("f-u4", engID, "run-1", domain.FindingStatusVerified)
	require.NoError(t, st.CreateFinding(ctx, f))
	p := storePOC("poc-u4", f.ID, "script-u4", `{"kind":"marker","value":"PWNED"}`)
	require.NoError(t, st.CreatePOC(ctx, p))
	require.Error(t, st.CreatePOCPackage(ctx, domain.POCPackage{ID: "pkg-bad", FindingID: f.ID, POCID: p.ID, Status: "bogus"}))
	pkg := domain.POCPackage{ID: "pkg-1", FindingID: f.ID, POCID: p.ID, PackageArtifactID: "art-pkg", ManifestSHA256: strings.Repeat("b", 64), Entrypoint: "poc.py", Language: "python", Status: domain.POCPackageStatusDraft, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreatePOCPackage(ctx, pkg))
	require.NoError(t, st.UpdatePOCPackageStatus(ctx, pkg.ID, domain.POCPackageStatusPackaged))
	require.NoError(t, st.UpdatePOCPackageStatus(ctx, pkg.ID, domain.POCPackageStatusVerified))
	require.ErrorIs(t, st.UpdatePOCPackageStatus(ctx, "missing", domain.POCPackageStatusInvalid), ErrNotFound)
	gotPkg, err := st.GetPOCPackage(ctx, pkg.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCPackageStatusVerified, gotPkg.Status)
	pkg2 := pkg
	pkg2.ID = "pkg-2"
	pkg2.CreatedAt = now.Add(time.Second)
	require.NoError(t, st.CreatePOCPackage(ctx, pkg2))
	latestPkg, err := st.GetLatestPOCPackageByPOC(ctx, p.ID)
	require.NoError(t, err)
	require.Equal(t, "pkg-2", latestPkg.ID)
	byFinding, err := st.ListPOCPackagesByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, byFinding, 2)
	require.Equal(t, []string{"pkg-1", "pkg-2"}, []string{byFinding[0].ID, byFinding[1].ID})
	_, err = st.GetLatestPOCPackageByPOC(ctx, "missing-poc")
	require.ErrorIs(t, err, ErrNotFound)

	// Additive engagement queries.
	ev := domain.Evidence{ID: "ev-u4", EngagementID: engID, RunID: "run-1", FindingID: f.ID, Kind: domain.EvidenceKindArtifact, Title: "ev", CreatedAt: now}
	require.NoError(t, st.CreateEvidence(ctx, ev))
	evs, err := st.ListEvidenceByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	run := domain.POCRun{ID: "pr-u4", POCID: p.ID, FindingID: f.ID, RunID: "run-1", Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: now, EndedAt: now}
	require.NoError(t, st.CreatePOCRun(ctx, run))
	runs, err := st.ListPOCRunByPOC(ctx, p.ID)
	require.NoError(t, err)
	require.Len(t, runs, 1)

	// Engagement delete cascade chain removes runs, exports and packages.
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	_, err = st.GetReportRun(ctx, rr.ID)
	require.ErrorIs(t, err, ErrNotFound)
	exs, err = st.ListReportExportsByReportRun(ctx, rr.ID)
	require.NoError(t, err)
	require.Empty(t, exs)
	_, err = st.GetPOCPackage(ctx, pkg.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestU4MigrationUpDown(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "u4.db")
	st, err := Open(ctx, path)
	require.NoError(t, err)
	latest := embeddedLatestMigrationVersion(t)
	require.Equal(t, latest, assistantMigrationVersion(t, st.DB()))
	for _, table := range []string{"report_runs", "report_exports", "poc_packages"} {
		var n int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n))
		require.Equal(t, 1, n, table)
	}
	for _, idx := range []string{"idx_report_runs_engagement_created", "idx_report_runs_run", "idx_report_exports_report_run_created", "idx_poc_packages_finding_created"} {
		var n int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&n))
		require.Equal(t, 1, n, idx)
	}
	// Preserve prior M1-M5 data across Down/Up.
	engID := seedV2Engagement(t, st)
	entries, err := migrationsFS.ReadDir("migrations")
	require.NoError(t, err)
	u4Migration := ""
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), "_v2_u4_reports.sql") {
			u4Migration = entry.Name()
			break
		}
	}
	require.NotEmpty(t, u4Migration)
	raw, err := migrationsFS.ReadFile("migrations/" + u4Migration)
	require.NoError(t, err)
	text := string(raw)
	downIdx := strings.Index(text, "-- +goose Down")
	require.Greater(t, downIdx, 0)
	down := text[downIdx+len("-- +goose Down"):]
	for _, stmt := range strings.Split(down, ";") {
		s := strings.TrimSpace(stmt)
		if s == "" {
			continue
		}
		_, err := st.DB().ExecContext(ctx, s)
		require.NoError(t, err, s)
	}
	for _, table := range []string{"report_runs", "report_exports", "poc_packages"} {
		var n int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n))
		require.Equal(t, 0, n)
	}
	var engCount int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM engagements WHERE id=?`, engID).Scan(&engCount))
	require.Equal(t, 1, engCount)
	// Remove the latest goose version and reopen to apply Up cleanly.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM goose_db_version WHERE version_id=?`, latest)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	st, err = Open(ctx, path)
	require.NoError(t, err)
	defer st.Close()
	require.Equal(t, latest, assistantMigrationVersion(t, st.DB()))
	require.NoError(t, st.CreateReportRun(ctx, domain.ReportRun{ID: "rr-after", EngagementID: engID, Profile: domain.ReportProfileBugBounty, Language: domain.ReportLanguageEN, InputHash: "h"}))
}
