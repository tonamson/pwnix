package config

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func resetV2ConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	t.Setenv("PWNIX_MAX_CONCURRENT_NODES", "")
	t.Setenv("PWNIX_SESSION_TTL", "")
	t.Setenv("PWNIX_RECONCILE_INTERVAL", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")
	t.Setenv("PWNIX_ATOMIC_DIR", "")
	t.Setenv("PWNIX_MIN_LAB_REPLAYS", "")
	t.Setenv("PWNIX_RESEARCH_MAX_ITERATIONS", "")
	t.Setenv("PWNIX_QEMU_IMAGE_DIR", "")
	t.Setenv("PWNIX_QEMU_RUNNER_IMAGE", "")
	t.Setenv("PWNIX_QEMU_DATA_VOLUME", "")
}

func TestConfigV2Defaults(t *testing.T) {
	resetV2ConfigEnv(t)
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 4, cfg.MaxConcurrentNodes)
	require.Equal(t, 60*time.Minute, cfg.SessionTTL)
	require.Equal(t, 60*time.Second, cfg.ReconcileInterval)
	require.Empty(t, cfg.KBPacksDir)
	require.Equal(t, DefaultAtomicCatalogDir, cfg.AtomicCatalogDir)
	require.Equal(t, 1, cfg.MinLabReplays)
	require.Equal(t, 5, cfg.ResearchMaxIterations)
	require.Equal(t, filepath.Join(cfg.DataDir, "vm-images"), cfg.QEMUImageDir)
	require.Equal(t, "pwnix-qemu-runner:local", cfg.QEMURunnerImage)
	require.Equal(t, "pwnix-lab-vm-images", cfg.QEMUDataVolume)
}

func TestConfigV2Overrides(t *testing.T) {
	resetV2ConfigEnv(t)
	t.Setenv("PWNIX_MAX_CONCURRENT_NODES", "8")
	t.Setenv("PWNIX_SESSION_TTL", "90m")
	t.Setenv("PWNIX_RECONCILE_INTERVAL", "15s")
	t.Setenv("PWNIX_MIN_LAB_REPLAYS", "3")
	t.Setenv("PWNIX_RESEARCH_MAX_ITERATIONS", "9")
	packsDir := filepath.Join(t.TempDir(), "kb-packs")
	t.Setenv("PWNIX_KB_PACKS_DIR", packsDir)
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 8, cfg.MaxConcurrentNodes)
	require.Equal(t, 90*time.Minute, cfg.SessionTTL)
	require.Equal(t, 15*time.Second, cfg.ReconcileInterval)
	require.Equal(t, 3, cfg.MinLabReplays)
	require.Equal(t, 9, cfg.ResearchMaxIterations)
	require.Equal(t, packsDir, cfg.KBPacksDir)
	atomicDir := filepath.Join(t.TempDir(), "atomic")
	t.Setenv("PWNIX_ATOMIC_DIR", atomicDir)
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, atomicDir, cfg.AtomicCatalogDir)
	t.Setenv("PWNIX_ATOMIC_DIR", "")

	qemuImages := filepath.Join(t.TempDir(), "qemu-images")
	t.Setenv("PWNIX_QEMU_IMAGE_DIR", qemuImages)
	t.Setenv("PWNIX_QEMU_RUNNER_IMAGE", "pwnix-qemu-runner-dev:local")
	t.Setenv("PWNIX_QEMU_DATA_VOLUME", "pwnix-lab-vm-images-dev")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, qemuImages, cfg.QEMUImageDir)
	require.Equal(t, "pwnix-qemu-runner-dev:local", cfg.QEMURunnerImage)
	require.Equal(t, "pwnix-lab-vm-images-dev", cfg.QEMUDataVolume)
	t.Setenv("PWNIX_QEMU_IMAGE_DIR", "")
	t.Setenv("PWNIX_QEMU_RUNNER_IMAGE", "")
	t.Setenv("PWNIX_QEMU_DATA_VOLUME", "")

	// Boundary values: 1 is allowed for every integer field and sub-minute
	// positive durations are accepted.
	t.Setenv("PWNIX_MAX_CONCURRENT_NODES", "1")
	t.Setenv("PWNIX_SESSION_TTL", "30s")
	t.Setenv("PWNIX_RECONCILE_INTERVAL", "1m")
	t.Setenv("PWNIX_MIN_LAB_REPLAYS", "1")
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
		{"PWNIX_MAX_CONCURRENT_NODES", "0"},
		{"PWNIX_MAX_CONCURRENT_NODES", "-1"},
		{"PWNIX_MAX_CONCURRENT_NODES", "abc"},
		{"PWNIX_MAX_CONCURRENT_NODES", "1.5"},
		{"PWNIX_SESSION_TTL", "0"},
		{"PWNIX_SESSION_TTL", "0s"},
		{"PWNIX_SESSION_TTL", "-5m"},
		{"PWNIX_SESSION_TTL", "abc"},
		{"PWNIX_SESSION_TTL", "60"},
		{"PWNIX_RECONCILE_INTERVAL", "0"},
		{"PWNIX_RECONCILE_INTERVAL", "0s"},
		{"PWNIX_RECONCILE_INTERVAL", "-1s"},
		{"PWNIX_RECONCILE_INTERVAL", "nope"},
		{"PWNIX_RECONCILE_INTERVAL", "60"},
		{"PWNIX_MIN_LAB_REPLAYS", "0"},
		{"PWNIX_MIN_LAB_REPLAYS", "-2"},
		{"PWNIX_MIN_LAB_REPLAYS", "abc"},
		{"PWNIX_MIN_LAB_REPLAYS", "2.5"},
		{"PWNIX_RESEARCH_MAX_ITERATIONS", "0"},
		{"PWNIX_RESEARCH_MAX_ITERATIONS", "101"},
		{"PWNIX_RESEARCH_MAX_ITERATIONS", "abc"},
		{"PWNIX_QEMU_RUNNER_IMAGE", "http://bad:local"},
		{"PWNIX_QEMU_RUNNER_IMAGE", "pwnix-qemu-runner"},
		{"PWNIX_QEMU_DATA_VOLUME", "../escape"},
		{"PWNIX_QEMU_DATA_VOLUME", "-bad"},
		{"PWNIX_QEMU_DATA_VOLUME", "bad/name"},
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
	t.Setenv("PWNIX_KB_PACKS_DIR", "relative/kb-packs")
	_, err := Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_KB_PACKS_DIR must be an absolute path")
}

func TestConfigV2RejectsRelativeAtomicDir(t *testing.T) {
	resetV2ConfigEnv(t)
	t.Setenv("PWNIX_ATOMIC_DIR", "relative/atomic")
	_, err := Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_ATOMIC_DIR must be an absolute path")
}
