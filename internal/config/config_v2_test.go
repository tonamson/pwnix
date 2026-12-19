package config

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func resetV2ConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("RT_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	t.Setenv("RT_MAX_CONCURRENT_NODES", "")
	t.Setenv("RT_SESSION_TTL", "")
	t.Setenv("RT_RECONCILE_INTERVAL", "")
	t.Setenv("RT_KB_PACKS_DIR", "")
	t.Setenv("RT_MIN_LAB_REPLAYS", "")
	t.Setenv("RT_QEMU_IMAGE_DIR", "")
	t.Setenv("RT_QEMU_RUNNER_IMAGE", "")
	t.Setenv("RT_QEMU_DATA_VOLUME", "")
}

func TestConfigV2Defaults(t *testing.T) {
	resetV2ConfigEnv(t)
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 4, cfg.MaxConcurrentNodes)
	require.Equal(t, 60*time.Minute, cfg.SessionTTL)
	require.Equal(t, 60*time.Second, cfg.ReconcileInterval)
	require.Empty(t, cfg.KBPacksDir)
	require.Equal(t, 1, cfg.MinLabReplays)
	require.Equal(t, filepath.Join(cfg.DataDir, "vm-images"), cfg.QEMUImageDir)
	require.Equal(t, "rt-qemu-runner:local", cfg.QEMURunnerImage)
	require.Equal(t, "rt-lab-vm-images", cfg.QEMUDataVolume)
}

func TestConfigV2Overrides(t *testing.T) {
	resetV2ConfigEnv(t)
	t.Setenv("RT_MAX_CONCURRENT_NODES", "8")
	t.Setenv("RT_SESSION_TTL", "90m")
	t.Setenv("RT_RECONCILE_INTERVAL", "15s")
	t.Setenv("RT_MIN_LAB_REPLAYS", "3")
	packsDir := filepath.Join(t.TempDir(), "kb-packs")
	t.Setenv("RT_KB_PACKS_DIR", packsDir)
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 8, cfg.MaxConcurrentNodes)
	require.Equal(t, 90*time.Minute, cfg.SessionTTL)
	require.Equal(t, 15*time.Second, cfg.ReconcileInterval)
	require.Equal(t, 3, cfg.MinLabReplays)
	require.Equal(t, packsDir, cfg.KBPacksDir)

	qemuImages := filepath.Join(t.TempDir(), "qemu-images")
	t.Setenv("RT_QEMU_IMAGE_DIR", qemuImages)
	t.Setenv("RT_QEMU_RUNNER_IMAGE", "rt-qemu-runner-dev:local")
	t.Setenv("RT_QEMU_DATA_VOLUME", "rt-lab-vm-images-dev")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, qemuImages, cfg.QEMUImageDir)
	require.Equal(t, "rt-qemu-runner-dev:local", cfg.QEMURunnerImage)
	require.Equal(t, "rt-lab-vm-images-dev", cfg.QEMUDataVolume)
	t.Setenv("RT_QEMU_IMAGE_DIR", "")
	t.Setenv("RT_QEMU_RUNNER_IMAGE", "")
	t.Setenv("RT_QEMU_DATA_VOLUME", "")

	// Boundary values: 1 is allowed for every integer field and sub-minute
	// positive durations are accepted.
	t.Setenv("RT_MAX_CONCURRENT_NODES", "1")
	t.Setenv("RT_SESSION_TTL", "30s")
	t.Setenv("RT_RECONCILE_INTERVAL", "1m")
	t.Setenv("RT_MIN_LAB_REPLAYS", "1")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 1, cfg.MaxConcurrentNodes)
	require.Equal(t, 30*time.Second, cfg.SessionTTL)
	require.Equal(t, time.Minute, cfg.ReconcileInterval)
	require.Equal(t, 1, cfg.MinLabReplays)
}

func TestConfigV2InvalidValues(t *testing.T) {
	cases := []struct {
		key   string
		value string
	}{
		{"RT_MAX_CONCURRENT_NODES", "0"},
		{"RT_MAX_CONCURRENT_NODES", "-1"},
		{"RT_MAX_CONCURRENT_NODES", "abc"},
		{"RT_MAX_CONCURRENT_NODES", "1.5"},
		{"RT_SESSION_TTL", "0"},
		{"RT_SESSION_TTL", "0s"},
		{"RT_SESSION_TTL", "-5m"},
		{"RT_SESSION_TTL", "abc"},
		{"RT_SESSION_TTL", "60"},
		{"RT_RECONCILE_INTERVAL", "0"},
		{"RT_RECONCILE_INTERVAL", "0s"},
		{"RT_RECONCILE_INTERVAL", "-1s"},
		{"RT_RECONCILE_INTERVAL", "nope"},
		{"RT_RECONCILE_INTERVAL", "60"},
		{"RT_MIN_LAB_REPLAYS", "0"},
		{"RT_MIN_LAB_REPLAYS", "-2"},
		{"RT_MIN_LAB_REPLAYS", "abc"},
		{"RT_MIN_LAB_REPLAYS", "2.5"},
		{"RT_QEMU_RUNNER_IMAGE", "http://bad:local"},
		{"RT_QEMU_RUNNER_IMAGE", "rt-qemu-runner"},
		{"RT_QEMU_DATA_VOLUME", "../escape"},
		{"RT_QEMU_DATA_VOLUME", "-bad"},
		{"RT_QEMU_DATA_VOLUME", "bad/name"},
	}
	for _, tc := range cases {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			resetV2ConfigEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

func TestConfigV2RejectsRelativeKBPacksDir(t *testing.T) {
	resetV2ConfigEnv(t)
	t.Setenv("RT_KB_PACKS_DIR", "relative/kb-packs")
	_, err := Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "RT_KB_PACKS_DIR must be an absolute path")
}
