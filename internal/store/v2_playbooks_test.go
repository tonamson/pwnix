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

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func playbookMigrationNumber(t *testing.T) int {
	t.Helper()
	matches, err := fs.Glob(migrationsFS, "migrations/*_v2_playbooks.sql")
	require.NoError(t, err)
	require.Len(t, matches, 1, "expected exactly one *_v2_playbooks.sql migration")
	base := path.Base(matches[0])
	prefix := strings.SplitN(base, "_", 2)[0]
	n, err := strconv.Atoi(prefix)
	require.NoError(t, err)
	require.Greater(t, n, 1)
	return n
}

func objectExists(t *testing.T, db *sql.DB, kind, name string) bool {
	t.Helper()
	var count int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type=? AND name=?`, kind, name).Scan(&count))
	return count > 0
}

func ftsCount(t *testing.T, db *sql.DB, table, query string) int {
	t.Helper()
	var count int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM `+table+` WHERE `+table+` MATCH ?`, query).Scan(&count))
	return count
}

func TestPlaybookMigrationUpDownAndFTS(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	migrationNum := playbookMigrationNumber(t)

	for _, table := range []string{
		"playbooks", "playbook_runs", "kb_ttps", "kb_detection_rules",
		"kb_ttps_fts", "kb_detection_rules_fts", "kb_playbooks_fts",
	} {
		require.True(t, objectExists(t, db, "table", table), "missing table %s", table)
	}
	require.True(t, objectExists(t, db, "view", "kb_playbooks"), "missing kb_playbooks view")
	for _, idx := range []string{
		"idx_playbook_runs_run", "idx_playbook_runs_engagement",
		"idx_playbook_runs_playbook", "idx_playbook_runs_status",
		"idx_kb_ttps_technique", "idx_kb_ttps_trust", "idx_kb_ttps_content_hash",
		"idx_kb_detection_rules_technique", "idx_kb_detection_rules_trust",
		"uq_kb_detection_rules_identity",
	} {
		require.True(t, objectExists(t, db, "index", idx), "missing index %s", idx)
	}
	for _, trg := range []string{
		"kb_ttps_ai", "kb_ttps_ad", "kb_ttps_au",
		"kb_detection_rules_ai", "kb_detection_rules_ad", "kb_detection_rules_au",
		"playbooks_ai", "playbooks_ad", "playbooks_au",
	} {
		require.True(t, objectExists(t, db, "trigger", trg), "missing trigger %s", trg)
	}

	now := formatTime(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO kb_ttps
		(id, technique_id, tactic, platform, name, description, created_at, updated_at)
		VALUES ('ttp-1', 'T1558.003', 'credential-access', 'windows', 'zzuniquettptoken', 'kerberos service ticket', ?, ?)`, now, now)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, db, "kb_ttps_fts", "zzuniquettptoken"))

	_, err = db.ExecContext(ctx, `UPDATE kb_ttps SET name='zzuniqueupdatedtoken', updated_at=? WHERE id='ttp-1'`, now)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, db, "kb_ttps_fts", "zzuniquettptoken"))
	require.Equal(t, 1, ftsCount(t, db, "kb_ttps_fts", "zzuniqueupdatedtoken"))

	_, err = db.ExecContext(ctx, `DELETE FROM kb_ttps WHERE id='ttp-1'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, db, "kb_ttps_fts", "zzuniqueupdatedtoken"))

	_, err = db.ExecContext(ctx, `INSERT INTO kb_detection_rules
		(id, technique_id, source, name, content, created_at, updated_at)
		VALUES ('rule-1', 'T1558.003', 'sigma', 'Kerberoast', 'zzuniquedetectiontoken', ?, ?)`, now, now)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, db, "kb_detection_rules_fts", "zzuniquedetectiontoken"))
	_, err = db.ExecContext(ctx, `UPDATE kb_detection_rules SET content='zzuniqueupdateddetection' WHERE id='rule-1'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, db, "kb_detection_rules_fts", "zzuniquedetectiontoken"))
	require.Equal(t, 1, ftsCount(t, db, "kb_detection_rules_fts", "zzuniqueupdateddetection"))
	_, err = db.ExecContext(ctx, `DELETE FROM kb_detection_rules WHERE id='rule-1'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, db, "kb_detection_rules_fts", "zzuniqueupdateddetection"))

	_, err = db.ExecContext(ctx, `INSERT INTO playbooks
		(id, name, version, profile, description, spec_json, created_at, updated_at)
		VALUES ('pb-fts', 'fts-playbook', '1', 'apt', 'zzuniqueplaybooktoken', '{"name":"fts-playbook"}', ?, ?)`, now, now)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, db, "kb_playbooks_fts", "zzuniqueplaybooktoken"))
	_, err = db.ExecContext(ctx, `UPDATE playbooks SET description='zzuniqueplaybooktwotoken' WHERE id='pb-fts'`)
	require.NoError(t, err)
	require.Equal(t, 0, ftsCount(t, db, "kb_playbooks_fts", "zzuniqueplaybooktoken"))
	require.Equal(t, 1, ftsCount(t, db, "kb_playbooks_fts", "zzuniqueplaybooktwotoken"))

	var viewName, viewProfile string
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT name, profile FROM kb_playbooks WHERE id='pb-fts'`).Scan(&viewName, &viewProfile))
	require.Equal(t, "fts-playbook", viewName)
	require.Equal(t, "apt", viewProfile)

	// External-content FTS rebuilds remain consistent after manual changes.
	_, err = db.ExecContext(ctx, `INSERT INTO kb_ttps_fts(kb_ttps_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO kb_playbooks_fts(kb_playbooks_fts) VALUES('rebuild')`)
	require.NoError(t, err)
	require.Equal(t, 1, ftsCount(t, db, "kb_playbooks_fts", "zzuniqueplaybooktwotoken"))
	require.Equal(t, 0, ftsCount(t, db, "kb_ttps_fts", "zzuniqueupdatedtoken"))
	require.Equal(t, 0, ftsCount(t, db, "kb_detection_rules_fts", "zzuniqueupdateddetection"))

	// Deleting the playbook row cascades to playbook_runs and clears FTS.
	_, err = db.ExecContext(ctx, `INSERT INTO playbook_runs
		(id, playbook_id, engagement_id, created_at, updated_at)
		VALUES ('pbr-1', 'pb-fts', 'eng-1', ?, ?)`, now, now)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM playbooks WHERE id='pb-fts'`)
	require.NoError(t, err)
	var runCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM playbook_runs WHERE id='pbr-1'`).Scan(&runCount))
	require.Zero(t, runCount)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", int64(migrationNum-1)))
	for _, table := range []string{
		"playbooks", "playbook_runs", "kb_ttps", "kb_detection_rules",
		"kb_ttps_fts", "kb_detection_rules_fts", "kb_playbooks_fts",
	} {
		require.False(t, objectExists(t, db, "table", table), "table %s survived down", table)
	}
	require.False(t, objectExists(t, db, "view", "kb_playbooks"))
	for _, idx := range []string{
		"idx_playbook_runs_run", "idx_playbook_runs_engagement",
		"idx_playbook_runs_playbook", "idx_playbook_runs_status",
		"idx_kb_ttps_technique", "idx_kb_ttps_trust", "idx_kb_ttps_content_hash",
		"idx_kb_detection_rules_technique", "idx_kb_detection_rules_trust",
		"uq_kb_detection_rules_identity",
	} {
		require.False(t, objectExists(t, db, "index", idx), "index %s survived down", idx)
	}
	for _, trg := range []string{
		"kb_ttps_ai", "kb_ttps_ad", "kb_ttps_au",
		"kb_detection_rules_ai", "kb_detection_rules_ad", "kb_detection_rules_au",
		"playbooks_ai", "playbooks_ad", "playbooks_au",
	} {
		require.False(t, objectExists(t, db, "trigger", trg), "trigger %s survived down", trg)
	}

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, objectExists(t, db, "table", "playbooks"))
	require.True(t, objectExists(t, db, "view", "kb_playbooks"))
}

func TestPlaybookStoreCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)

	p := domain.Playbook{
		ID: "pb-1", Name: "ad-enumeration", Version: "1", Profile: domain.PlaybookProfileAPT,
		Description: "enum", SpecJSON: `{"name":"ad-enumeration"}`, License: "Apache-2.0",
		LicenseNote: "embedded", Trust: domain.PlaybookTrustDerived,
		ProvenanceJSON: `{"source":"embedded"}`, ContentHash: hashA, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}
	stored, err := st.UpsertPlaybook(ctx, p)
	require.NoError(t, err)
	require.Equal(t, "pb-1", stored.ID)
	require.True(t, stored.Enabled)

	got, err := st.GetPlaybook(ctx, "pb-1")
	require.NoError(t, err)
	require.Equal(t, p, *got)
	byName, err := st.GetPlaybookByNameVersion(ctx, "ad-enumeration", "1")
	require.NoError(t, err)
	require.Equal(t, "pb-1", byName.ID)

	// A second upsert with a different id keeps the original identity and
	// created_at but applies the new content and disabled state.
	updated := p
	updated.ID = "pb-2"
	updated.Description = "renamed"
	updated.ContentHash = hashB
	updated.Enabled = false
	updated.CreatedAt = now.Add(time.Hour)
	updated.UpdatedAt = now.Add(time.Hour)
	stored, err = st.UpsertPlaybook(ctx, updated)
	require.NoError(t, err)
	require.Equal(t, "pb-1", stored.ID)
	require.Equal(t, now, stored.CreatedAt)
	require.Equal(t, "renamed", stored.Description)
	require.Equal(t, hashB, stored.ContentHash)
	require.False(t, stored.Enabled)

	// Verified trust is never downgraded by a later derived upsert.
	verified := stored
	verified.Trust = domain.PlaybookTrustVerified
	verified.Enabled = true
	_, err = st.UpsertPlaybook(ctx, verified)
	require.NoError(t, err)
	downgrade := verified
	downgrade.Trust = domain.PlaybookTrustUntrusted
	downgrade.Description = "again"
	stored, err = st.UpsertPlaybook(ctx, downgrade)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustVerified, stored.Trust)
	require.Equal(t, "again", stored.Description)

	// Verified trust is not carried across a content change: the row falls
	// back to the incoming (lower) trust until an operator re-verifies it.
	changedContent := stored
	changedContent.ContentHash = hashA
	changedContent.Trust = domain.PlaybookTrustUntrusted
	changedContent.Description = "new content"
	stored, err = st.UpsertPlaybook(ctx, changedContent)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustUntrusted, stored.Trust)
	require.Equal(t, hashA, stored.ContentHash)

	other := p
	other.ID = "pb-cloud"
	other.Name = "cloud-enum"
	other.Profile = domain.PlaybookProfileCloud
	other.ContentHash = strings.Repeat("c", 64)
	_, err = st.UpsertPlaybook(ctx, other)
	require.NoError(t, err)

	enabled := true
	list, err := st.ListPlaybooks(ctx, "apt", &enabled)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "ad-enumeration", list[0].Name)
	list, err = st.ListPlaybooks(ctx, "", nil)
	require.NoError(t, err)
	require.Len(t, list, 2)

	require.ErrorIs(t, st.SetPlaybookEnabled(ctx, "missing", false), ErrNotFound)
	fixedClock := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	st.now = func() time.Time { return fixedClock }
	require.NoError(t, st.SetPlaybookEnabled(ctx, "pb-1", false))
	enabledRow, err := st.GetPlaybook(ctx, "pb-1")
	require.NoError(t, err)
	require.Equal(t, fixedClock, enabledRow.UpdatedAt)
	disabled := false
	list, err = st.ListPlaybooks(ctx, "apt", &disabled)
	require.NoError(t, err)
	require.Len(t, list, 1)

	run := domain.PlaybookRun{
		ID: "pbr-1", PlaybookID: "pb-1", RunID: "run-1", EngagementID: "eng-1",
		Status: domain.PlaybookRunPending, ParamsJSON: `{"credential_ref":"cred-1"}`,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreatePlaybookRun(ctx, run))
	require.ErrorIs(t, st.CreatePlaybookRun(ctx, run), ErrConflict)
	gotRun, err := st.GetPlaybookRun(ctx, "pbr-1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunPending, gotRun.Status)

	started := now.Add(time.Minute)
	ended := now.Add(2 * time.Minute)
	require.NoError(t, st.UpdatePlaybookRunStatus(ctx, "pbr-1", "running", "", started, time.Time{}))
	require.ErrorIs(t, st.UpdatePlaybookRunStatus(ctx, "missing", "running", "", started, time.Time{}), ErrNotFound)
	require.Error(t, st.UpdatePlaybookRunStatus(ctx, "pbr-1", "bogus", "", started, time.Time{}))
	require.NoError(t, st.UpdatePlaybookRunStatus(ctx, "pbr-1", "completed", "", time.Time{}, ended))

	gotRun, err = st.GetPlaybookRun(ctx, "pbr-1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunCompleted, gotRun.Status)
	require.Equal(t, started, gotRun.StartedAt)
	require.Equal(t, ended, gotRun.EndedAt)

	byRun, err := st.ListPlaybookRunsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 1)
	byEng, err := st.ListPlaybookRunsByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, byEng, 1)

	// Deleting the playbook cascades to its runs.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM playbooks WHERE id='pb-1'`)
	require.NoError(t, err)
	_, err = st.GetPlaybookRun(ctx, "pbr-1")
	require.ErrorIs(t, err, ErrNotFound)
}
