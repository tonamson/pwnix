package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLoadUsesEnvAndDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_HTTP_ADDR", "")
	t.Setenv("RT_LOG_LEVEL", "")
	t.Setenv("RT_WORKER_ID", "w-test")
	t.Setenv("RT_DOCKER_HOST", "")
	t.Setenv("RT_ASSETS_DIR", "")
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")
	t.Setenv("RT_LOG_DIR", "")
	t.Setenv("RT_LOG_MAX_MB", "")
	t.Setenv("RT_LOG_MAX_FILES", "")
	t.Setenv("RT_ALLOW_INSECURE_LAB_ENDPOINTS", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "data", "logs"), cfg.LogDir)
	require.Equal(t, int64(10*1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 5, cfg.LogMaxFiles)
	require.Equal(t, filepath.Join(dir, "data", "rt.db"), cfg.DBPath)
	require.Equal(t, filepath.Join(dir, "data", "master.key"), cfg.MasterKeyPath)
	require.Equal(t, filepath.Join(dir, "data", "auth.token"), cfg.AuthTokenPath)
	require.Equal(t, "127.0.0.1:8787", cfg.HTTPAddr)
	require.Equal(t, "info", cfg.LogLevel)
	require.Equal(t, "w-test", cfg.WorkerID)
	require.Equal(t, "tcp://dind:2375", cfg.DockerHost)
	require.Equal(t, "/opt/rt-assets", cfg.AssetsDir)
	require.Equal(t, 300*time.Second, cfg.CVEWatchTickInterval)
	require.Equal(t, 60*time.Second, cfg.CuratorTickInterval)
	require.False(t, cfg.AllowInsecureLabEndpoints)
}

func TestLoadDockerHostAndAssetsDirFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_DOCKER_HOST", "tcp://127.0.0.1:2375")
	t.Setenv("RT_ASSETS_DIR", "/srv/rt-assets")
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "tcp://127.0.0.1:2375", cfg.DockerHost)
	require.Equal(t, "/srv/rt-assets", cfg.AssetsDir)
}

func TestLoadLogConfigFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")

	customDir := filepath.Join(dir, "custom-logs")
	t.Setenv("RT_LOG_DIR", customDir)
	t.Setenv("RT_LOG_MAX_MB", "25")
	t.Setenv("RT_LOG_MAX_FILES", "7")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, customDir, cfg.LogDir)
	require.Equal(t, int64(25*1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 7, cfg.LogMaxFiles)

	// Boundaries accepted.
	t.Setenv("RT_LOG_MAX_MB", "1")
	t.Setenv("RT_LOG_MAX_FILES", "1")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 1, cfg.LogMaxFiles)

	t.Setenv("RT_LOG_MAX_MB", "1000")
	t.Setenv("RT_LOG_MAX_FILES", "50")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1000*1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 50, cfg.LogMaxFiles)

	invalid := []struct {
		key   string
		value string
	}{
		{"RT_LOG_MAX_MB", "0"},
		{"RT_LOG_MAX_MB", "-1"},
		{"RT_LOG_MAX_MB", "1001"},
		{"RT_LOG_MAX_MB", "abc"},
		{"RT_LOG_MAX_MB", "9223372036854775808"},
		{"RT_LOG_MAX_FILES", "0"},
		{"RT_LOG_MAX_FILES", "-3"},
		{"RT_LOG_MAX_FILES", "51"},
		{"RT_LOG_MAX_FILES", "abc"},
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv("RT_LOG_MAX_MB", "10")
			t.Setenv("RT_LOG_MAX_FILES", "5")
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}

	// Relative RT_LOG_DIR is resolved to an absolute path.
	t.Run("relative dir", func(t *testing.T) {
		t.Setenv("RT_LOG_MAX_MB", "")
		t.Setenv("RT_LOG_MAX_FILES", "")
		t.Setenv("RT_LOG_DIR", filepath.Join("relative", "logs"))
		cfg, err := Load()
		require.NoError(t, err)
		require.True(t, filepath.IsAbs(cfg.LogDir))
		require.True(t, strings.HasSuffix(cfg.LogDir, filepath.Join("relative", "logs")))
	})
}

func TestLoadCuratorTickSecondsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")

	t.Setenv("RT_CURATOR_TICK_SECONDS", "30")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, cfg.CuratorTickInterval)

	t.Setenv("RT_CURATOR_TICK_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.CuratorTickInterval)

	t.Setenv("RT_CURATOR_TICK_SECONDS", "-1")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "RT_CURATOR_TICK_SECONDS")

	t.Setenv("RT_CURATOR_TICK_SECONDS", "abc")
	_, err = Load()
	require.Error(t, err)

	t.Setenv("RT_CURATOR_TICK_SECONDS", "9223372036854775807")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "RT_CURATOR_TICK_SECONDS")
}

func TestLoadCVEWatchTickSecondsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")

	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "45")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 45*time.Second, cfg.CVEWatchTickInterval)

	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.CVEWatchTickInterval)

	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "-5")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "RT_CVE_WATCH_TICK_SECONDS")

	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "abc")
	_, err = Load()
	require.Error(t, err)

	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "9223372036854775807")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "RT_CVE_WATCH_TICK_SECONDS")
}

func TestLoadAllowInsecureLabEndpointsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")

	// Default is off (deny insecure lab endpoints).
	t.Setenv("RT_ALLOW_INSECURE_LAB_ENDPOINTS", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.False(t, cfg.AllowInsecureLabEndpoints)

	for _, raw := range []string{"1", "true", "TRUE"} {
		t.Setenv("RT_ALLOW_INSECURE_LAB_ENDPOINTS", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.True(t, cfg.AllowInsecureLabEndpoints, raw)
	}
	for _, raw := range []string{"0", "false", "FALSE"} {
		t.Setenv("RT_ALLOW_INSECURE_LAB_ENDPOINTS", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.False(t, cfg.AllowInsecureLabEndpoints, raw)
	}
	for _, raw := range []string{"yes", "on", "2", "abc"} {
		t.Setenv("RT_ALLOW_INSECURE_LAB_ENDPOINTS", raw)
		_, err = Load()
		require.Error(t, err, raw)
		require.Contains(t, err.Error(), "RT_ALLOW_INSECURE_LAB_ENDPOINTS")
	}
}
