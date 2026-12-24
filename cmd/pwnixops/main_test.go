package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func clearOpsTestEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, key := range []string{
		"PWNIX_DATA_DIR", "PWNIX_DEPLOYMENT_MODE", "PWNIX_SINGLE_OPERATOR_ACK",
		"PWNIX_TLS_TERMINATED", "PWNIX_READY_PATH", "PWNIX_SHUTDOWN_TIMEOUT",
		"PWNIX_HTTP_SHUTDOWN_TIMEOUT", "PWNIX_HTTP_ADDR", "PWNIX_LOG_LEVEL",
		"PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "PWNIX_LOG_DIR",
		"PWNIX_OPS_CONFIG_CHECK_RO",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("PWNIX_DATA_DIR", dir)
	t.Setenv("PWNIX_DEPLOYMENT_MODE", "local")
	t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "")
	t.Setenv("PWNIX_TLS_TERMINATED", "")
	t.Setenv("PWNIX_READY_PATH", "")
	t.Setenv("PWNIX_SHUTDOWN_TIMEOUT", "")
	t.Setenv("PWNIX_HTTP_SHUTDOWN_TIMEOUT", "")
	t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")
	t.Setenv("PWNIX_LOG_LEVEL", "info")
	t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "")
	return dir
}

func runOpsCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestConfigCheckLocalJSON(t *testing.T) {
	dir := clearOpsTestEnv(t)
	// Local config check must not echo paths or secrets.
	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "local", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, true, out["ok"])
	require.Equal(t, "local", out["mode"])
	checks, ok := out["checks"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, checks)
	require.NotContains(t, stdout, dir)
	require.NotContains(t, stdout, "/tmp/")
	require.NotContains(t, stdout, "auth.token")
	require.NotContains(t, stdout, "master.key")
}

func TestConfigCheckProductionMissingAckAndUnsafeConfig(t *testing.T) {
	clearOpsTestEnv(t)
	t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
	t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "0")
	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "production", "--json")
	require.Equal(t, 2, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, false, out["ok"])
	require.Equal(t, "production", out["mode"])
	require.Contains(t, stdout, "PWNIX_SINGLE_OPERATOR_ACK")
	require.NotContains(t, stdout, "/tmp/")

	for _, tc := range []struct{ key, value, want string }{
		{"PWNIX_SINGLE_OPERATOR_ACK", "1", ""},
		{"PWNIX_LOG_LEVEL", "debug", "log level"},
		{"PWNIX_HTTP_ADDR", "0.0.0.0:8787", "TLS"},
		{"PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "1", "PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS"},
	} {
		clearOpsTestEnv(t)
		t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
		t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "1")
		t.Setenv(tc.key, tc.value)
		code, stdout, _ = runOpsCLI(t, "config-check", "--mode", "production", "--json")
		if tc.key == "PWNIX_SINGLE_OPERATOR_ACK" {
			// Missing ack baseline invalid; setting ack valid.
			require.Equal(t, 0, code, stdout)
			continue
		}
		require.Equal(t, 2, code, tc.key+"="+tc.value+": "+stdout)
		require.Contains(t, stdout, tc.want)
		require.NotContains(t, stdout, "/tmp/")
	}
}

func TestConfigCheckProductionValidSanitized(t *testing.T) {
	dir := clearOpsTestEnv(t)
	t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
	t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "1")
	t.Setenv("PWNIX_TLS_TERMINATED", "0")
	t.Setenv("PWNIX_LOG_LEVEL", "info")
	t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")
	keySentinel := "MASTER-KEY-SENTINEL-0123456789ab"
	tokenSentinel := "AUTH-TOKEN-SENTINEL-0123456789abcdef"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "master.key"), []byte(keySentinel), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "auth.token"), []byte(tokenSentinel), 0o600))

	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "production", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, true, out["ok"])
	require.Equal(t, "production", out["mode"])
	require.NotContains(t, stdout, keySentinel)
	require.NotContains(t, stdout, tokenSentinel)
	require.NotContains(t, stdout, dir)
}

func TestConfigCheckProductionEnvironmentFailureExit3(t *testing.T) {
	dir := clearOpsTestEnv(t)
	link := filepath.Join(t.TempDir(), "data-link")
	require.NoError(t, os.Symlink(dir, link))
	t.Setenv("PWNIX_DATA_DIR", link)
	t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
	t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "1")
	t.Setenv("PWNIX_LOG_LEVEL", "info")
	t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")

	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "production", "--json")
	require.Equal(t, 3, code, "stderr=%s stdout=%s", stderr, stdout)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), stdout)
	require.Equal(t, false, out["ok"])
	require.Contains(t, stdout, "data_dir")
	require.NotContains(t, stdout, link)
	require.NotContains(t, stdout, dir)
}

func TestConfigCheckModeFlagOverridesEnvMode(t *testing.T) {
	dir := clearOpsTestEnv(t)
	// Ambient production env is invalid (missing ack); explicit --mode local
	// must take effect before Load validation.
	t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
	t.Setenv("PWNIX_LOG_LEVEL", "info")
	t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")
	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "local", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"ok":true`)
	require.Contains(t, stdout, `"mode":"local"`)
	require.NotContains(t, stdout, dir)

	// Ambient local env with ack set; explicit --mode production validates
	// production and succeeds with safe settings.
	clearOpsTestEnv(t)
	t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "1")
	t.Setenv("PWNIX_LOG_LEVEL", "info")
	t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")
	code, stdout, stderr = runOpsCLI(t, "config-check", "--mode", "production", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"ok":true`)
	require.Contains(t, stdout, `"mode":"production"`)

	// Ambient local env without ack; explicit --mode production must fail 2.
	clearOpsTestEnv(t)
	t.Setenv("PWNIX_LOG_LEVEL", "info")
	t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")
	code, stdout, stderr = runOpsCLI(t, "config-check", "--mode", "production", "--json")
	require.Equal(t, 2, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, "PWNIX_SINGLE_OPERATOR_ACK")
}

func TestConfigCheckReadOnlyProbeEnvAccepted(t *testing.T) {
	dir := clearOpsTestEnv(t)
	t.Setenv("PWNIX_OPS_CONFIG_CHECK_RO", "1")
	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "local", "--json")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, `"ok":true`)
	require.NotContains(t, stdout, dir)
}

func TestConfigCheckInvalidUsageAndNonJSON(t *testing.T) {
	clearOpsTestEnv(t)
	for _, args := range [][]string{
		{"config-check", "--mode", "staging"},
		{"unknown"},
		{"config-check", "--unknown"},
	} {
		code, _, _ := runOpsCLI(t, args...)
		require.Equal(t, 2, code, "%v", args)
	}
	code, stdout, stderr := runOpsCLI(t, "config-check", "--mode", "local")
	require.Equal(t, 0, code, "stderr=%s stdout=%s", stderr, stdout)
	require.Contains(t, stdout, "ok")
	require.NotContains(t, stdout, "auth.token")

	code, _, _ = runOpsCLI(t, "--help")
	require.Equal(t, 0, code)
}
