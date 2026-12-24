package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"pwnix/internal/store"
)

func writeUpgradeKeys(t *testing.T, dir string) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 55)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "master.key"), key, 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, "master.key"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "auth.token"), []byte("migrate-token-sentinel-0123456789abcdef"), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, "auth.token"), 0o600))
}

func writeFreshMigrationBackup(t *testing.T, dir string) {
	t.Helper()
	backupDir := filepath.Join(dir, "backups")
	require.NoError(t, os.MkdirAll(backupDir, 0o700))
	p := filepath.Join(backupDir, "rt-backup-20261224T110000Z.rtbak")
	require.NoError(t, os.WriteFile(p, []byte("synthetic-backup"), 0o600))
}

func moduleRootForCLITest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, parent, dir)
		dir = parent
	}
}

func createOlderSchemaDB(t *testing.T, dir string, version int64) {
	t.Helper()
	root := moduleRootForCLITest(t)
	// Build the real previous schema with upstream goose directly (test-only).
	raw, err := sql.Open("sqlite", filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	defer raw.Close()
	goose.SetBaseFS(os.DirFS(root))
	require.NoError(t, goose.SetDialect("sqlite3"))
	require.NoError(t, goose.UpToContext(context.Background(), raw, "internal/store/migrations", version))
}

func TestMigratePlanCLIReadOnlyAndExitCodes(t *testing.T) {
	dir := setupPreflightCLIFixture(t)
	code, stdout, stderr := runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	var plan map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &plan), stdout)
	require.Equal(t, float64(store.ExpectedSchemaVersion()), plan["current"])
	require.Equal(t, float64(store.ExpectedSchemaVersion()), plan["target"])
	require.Equal(t, false, plan["unknown"])
	require.NotContains(t, stdout, dir)

	// Older schema: known pending, exit 0, and no migration side effect.
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	_, err = st.DB().Exec(`DELETE FROM goose_db_version WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	code, stdout, stderr = runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.NoError(t, json.Unmarshal([]byte(stdout), &plan), stdout)
	require.Equal(t, false, plan["unknown"])
	require.Equal(t, float64(store.ExpectedSchemaVersion()-1), plan["current"])
	pending, ok := plan["pending"].([]any)
	require.True(t, ok)
	require.Len(t, pending, 1)
	// Validate original max stayed older by read-only ops check.
	code, out, _ := runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 0, code)
	require.Contains(t, out, `"current":`+itoa(store.ExpectedSchemaVersion()-1))
	require.NotContains(t, out, dir)

	// Newer schema: unknown=true and exit 3.
	rawSt, err := sql.Open("sqlite", filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	_, err = rawSt.Exec(`UPDATE goose_db_version SET version_id=? WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, store.ExpectedSchemaVersion()+1)
	require.NoError(t, err)
	require.NoError(t, rawSt.Close())
	code, stdout, stderr = runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
	require.NoError(t, json.Unmarshal([]byte(stdout), &plan), stdout)
	require.Equal(t, true, plan["unknown"])
	require.NotContains(t, stdout, dir)
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestMigratePlanCLIMissingDBAndUsage(t *testing.T) {
	dir := setupPreflightCLIFixture(t)
	require.NoError(t, os.Remove(filepath.Join(dir, "rt.db")))
	code, stdout, _ := runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 3, code, stdout)
	require.Contains(t, stdout, `"unknown":true`)
	require.NotContains(t, stdout, dir)
	code, _, _ = runOpsCLI(t, "migrate-plan", "--bogus")
	require.Equal(t, 2, code)
	code, _, _ = runOpsCLI(t, "migrate-plan", "--help")
	require.Equal(t, 0, code)
}

func TestMigrateCLIAppliesPendingMigrationsAfterPreflight(t *testing.T) {
	dir := clearOpsTestEnv(t)
	t.Setenv("PWNIX_ENV", "")
	t.Setenv("PWNIX_TEST_MODE", "")
	createOlderSchemaDB(t, dir, store.ExpectedSchemaVersion()-1)
	writeUpgradeKeys(t, dir)
	writeFreshMigrationBackup(t, dir)

	// Without --confirm, no mutation.
	code, stdout, stderr := runOpsCLI(t, "migrate", "--require-backup-fresh", "--json")
	require.Equal(t, 2, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, "confirmation_required")
	code, stdout, _ = runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 0, code)
	require.Contains(t, stdout, `"current":`+itoa(store.ExpectedSchemaVersion()-1))

	code, stdout, stderr = runOpsCLI(t, "migrate", "--confirm", "--require-backup-fresh", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &result), stdout)
	require.Equal(t, true, result["ok"])
	require.Equal(t, true, result["migrated"])
	require.NotContains(t, stdout, dir)
	require.NotContains(t, stdout, "migrate-token-sentinel")

	code, stdout, stderr = runOpsCLI(t, "migrate-plan", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"current":`+itoa(store.ExpectedSchemaVersion()))
	require.Contains(t, stdout, `"pending":[]`)
	require.Contains(t, stdout, `"unknown":false`)

	// Idempotent second run: no pending migrations, no mutation.
	code, stdout, stderr = runOpsCLI(t, "migrate", "--confirm", "--require-backup-fresh", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"migrated":false`)
	require.NotContains(t, stdout, dir)
}

func TestMigrateCLIAbortsOnPreflightActiveJobAndNewerSchema(t *testing.T) {
	t.Run("active_job_blocks_migration", func(t *testing.T) {
		dir := clearOpsTestEnv(t)
		t.Setenv("PWNIX_ENV", "")
		t.Setenv("PWNIX_TEST_MODE", "")
		createOlderSchemaDB(t, dir, store.ExpectedSchemaVersion()-1)
		writeUpgradeKeys(t, dir)
		writeFreshMigrationBackup(t, dir)
		raw, err := sql.Open("sqlite", filepath.Join(dir, "rt.db"))
		require.NoError(t, err)
		ts := "2026-12-24T00:00:00.000000000Z"
		_, err = raw.Exec(`INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at) VALUES ('job-block','fixture','{}','queued',?,?,?)`, ts, ts, ts)
		require.NoError(t, err)
		require.NoError(t, raw.Close())
		code, stdout, stderr := runOpsCLI(t, "migrate", "--confirm", "--require-backup-fresh", "--json")
		require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
		require.Contains(t, stdout, "preflight_failed")
		code, planOut, _ := runOpsCLI(t, "migrate-plan", "--json")
		require.Equal(t, 0, code)
		require.Contains(t, planOut, `"current":`+itoa(store.ExpectedSchemaVersion()-1))
	})

	t.Run("newer_schema_no_mutation", func(t *testing.T) {
		dir := setupPreflightCLIFixture(t)
		st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
		require.NoError(t, err)
		_, err = st.DB().Exec(`UPDATE goose_db_version SET version_id=? WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, store.ExpectedSchemaVersion()+1)
		require.NoError(t, err)
		require.NoError(t, st.Close())
		code, stdout, stderr := runOpsCLI(t, "migrate", "--confirm", "--json")
		require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
		var result map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &result), stdout)
		require.Equal(t, true, result["unknown"])
		require.Contains(t, stdout, "newer_schema")
		require.NotContains(t, stdout, dir)
	})

	t.Run("usage", func(t *testing.T) {
		setupPreflightCLIFixture(t)
		code, _, _ := runOpsCLI(t, "migrate", "--bogus")
		require.Equal(t, 2, code)
		code, stdout, _ := runOpsCLI(t, "migrate", "--help")
		require.Equal(t, 0, code)
		require.True(t, strings.Contains(stdout, "migrate"))
	})
}
