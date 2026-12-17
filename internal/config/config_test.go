package config

import (
	"path/filepath"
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

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "data", "rt.db"), cfg.DBPath)
	require.Equal(t, filepath.Join(dir, "data", "master.key"), cfg.MasterKeyPath)
	require.Equal(t, filepath.Join(dir, "data", "auth.token"), cfg.AuthTokenPath)
	require.Equal(t, "127.0.0.1:8787", cfg.HTTPAddr)
	require.Equal(t, "info", cfg.LogLevel)
	require.Equal(t, "w-test", cfg.WorkerID)
	require.Equal(t, "tcp://dind:2375", cfg.DockerHost)
	require.Equal(t, "/opt/rt-assets", cfg.AssetsDir)
	require.Equal(t, 300*time.Second, cfg.CVEWatchTickInterval)
}

func TestLoadDockerHostAndAssetsDirFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_DOCKER_HOST", "tcp://127.0.0.1:2375")
	t.Setenv("RT_ASSETS_DIR", "/srv/rt-assets")
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "tcp://127.0.0.1:2375", cfg.DockerHost)
	require.Equal(t, "/srv/rt-assets", cfg.AssetsDir)
}

func TestLoadCVEWatchTickSecondsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))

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
