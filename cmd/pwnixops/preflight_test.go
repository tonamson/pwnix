package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

func setupPreflightCLIFixture(t *testing.T) string {
	t.Helper()
	dir := clearOpsTestEnv(t)
	t.Setenv("PWNIX_ENV", "")
	t.Setenv("PWNIX_TEST_MODE", "")
	t.Setenv("PWNIX_REPO_ROOT", "")
	t.Setenv("PWNIX_OPS_PREFLIGHT_RO", "")
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 33)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "master.key"), key, 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, "master.key"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "auth.token"), []byte("cli-preflight-token-sentinel-0123456789abcdef"), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, "auth.token"), 0o600))
	return dir
}

func writeFreshBackupFixture(t *testing.T, dir string) string {
	t.Helper()
	backupDir := filepath.Join(dir, "backups")
	require.NoError(t, os.MkdirAll(backupDir, 0o700))
	p := filepath.Join(backupDir, "rt-backup-20261224T110000Z.rtbak")
	require.NoError(t, os.WriteFile(p, []byte("synthetic-backup"), 0o600))
	now := time.Now()
	require.NoError(t, os.Chtimes(p, now, now))
	return p
}

func TestPreflightCLIJSONSanitized(t *testing.T) {
	dir := setupPreflightCLIFixture(t)
	code, stdout, stderr := runOpsCLI(t, "preflight", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, true, out["ok"])
	require.Equal(t, float64(store.ExpectedSchemaVersion()), out["schema_version"])
	require.Equal(t, float64(0), out["pending"])
	checks, ok := out["checks"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, checks)
	for _, forbidden := range []string{dir, "rt.db", "master.key", "auth.token", "cli-preflight-token-sentinel", "/tmp/"} {
		require.NotContains(t, stdout, forbidden)
	}
	require.NotContains(t, stderr, dir)
}

func TestPreflightCLIRequireFreshBackupAndEnvironmentExit3(t *testing.T) {
	dir := setupPreflightCLIFixture(t)
	code, stdout, stderr := runOpsCLI(t, "preflight", "--require-backup-fresh", "--json")
	require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, false, out["ok"])
	require.Contains(t, stdout, "backup_age")
	require.NotContains(t, stdout, dir)

	writeFreshBackupFixture(t, dir)
	code, stdout, stderr = runOpsCLI(t, "preflight", "--require-backup-fresh", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"ok":true`)

	// Missing auth token is an environment failure (exit 3), sanitized.
	require.NoError(t, os.Remove(filepath.Join(dir, "auth.token")))
	code, stdout, stderr = runOpsCLI(t, "preflight", "--json")
	require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, "auth_token")
	require.NotContains(t, stdout, dir)
}

func TestPreflightCLINewerSchemaExit3(t *testing.T) {
	dir := setupPreflightCLIFixture(t)
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	_, err = st.DB().Exec(`UPDATE goose_db_version SET version_id=? WHERE version_id=(SELECT MAX(version_id) FROM goose_db_version)`, store.ExpectedSchemaVersion()+1)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	code, stdout, stderr := runOpsCLI(t, "preflight", "--json")
	require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"ok":false`)
	require.Contains(t, stdout, "newer")
	require.NotContains(t, stdout, dir)
}

func TestPreflightCLIProductionConfigInvalidExit2(t *testing.T) {
	dir := setupPreflightCLIFixture(t)
	t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
	t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "0")
	code, stdout, stderr := runOpsCLI(t, "preflight", "--json")
	require.Equal(t, 2, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, false, out["ok"])
	require.Contains(t, stdout, "PWNIX_SINGLE_OPERATOR_ACK")
	require.NotContains(t, stdout, dir)
	require.NotContains(t, stdout, "cli-preflight-token-sentinel")
}

func TestPreflightCLIUsageAndHelp(t *testing.T) {
	setupPreflightCLIFixture(t)
	code, _, _ := runOpsCLI(t, "preflight", "--bogus")
	require.Equal(t, 2, code)
	code, stdout, _ := runOpsCLI(t, "preflight", "--help")
	require.Equal(t, 0, code)
	require.True(t, strings.Contains(stdout, "preflight"))
}
