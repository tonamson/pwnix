package config

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLoadLabConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_LAB_RECONCILE_SECONDS", "")
	t.Setenv("RT_LAB_WINE_IMAGE", "")
	t.Setenv("RT_LAB_QEMU_IMAGE", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 60*time.Second, cfg.LabReconcileInterval)
	require.Equal(t, "rt-lab-wine:local", cfg.LabWineImage)
	require.Equal(t, "", cfg.LabQEMUImage)
}

func TestLoadLabConfigEnvOverridesAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))

	t.Setenv("RT_LAB_RECONCILE_SECONDS", "15")
	t.Setenv("RT_LAB_WINE_IMAGE", "rt-lab-wine-dev:local")
	t.Setenv("RT_LAB_QEMU_IMAGE", "rt-lab-qemu:local")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 15*time.Second, cfg.LabReconcileInterval)
	require.Equal(t, "rt-lab-wine-dev:local", cfg.LabWineImage)
	require.Equal(t, "rt-lab-qemu:local", cfg.LabQEMUImage)

	// Zero reconcile interval is allowed (disables periodic scheduling).
	t.Setenv("RT_LAB_RECONCILE_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.LabReconcileInterval)

	for _, tc := range []struct {
		key string
		val string
	}{
		{"RT_LAB_RECONCILE_SECONDS", "-1"},
		{"RT_LAB_RECONCILE_SECONDS", "abc"},
		{"RT_LAB_WINE_IMAGE", "docker.io/rt-lab-wine:local"},
		{"RT_LAB_WINE_IMAGE", "rt-lab-wine"},
		{"RT_LAB_WINE_IMAGE", "rt-lab-wine:local:extra"},
		{"RT_LAB_WINE_IMAGE", "rt-lab-wine:local..x"},
		{"RT_LAB_WINE_IMAGE", "RT_LAB-wine:local"},
		{"RT_LAB_WINE_IMAGE", "rt-Lab-wine:local"},
		{"RT_LAB_WINE_IMAGE", "rt-lab-wine:bad/tag"},
		{"RT_LAB_QEMU_IMAGE", "http://rt-lab-qemu:local"},
		{"RT_LAB_QEMU_IMAGE", "rt-lab-qemu:local:extra"},
		{"RT_LAB_QEMU_IMAGE", "rt-lab-qemu"},
	} {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			t.Setenv("RT_LAB_RECONCILE_SECONDS", "60")
			t.Setenv("RT_LAB_WINE_IMAGE", "")
			t.Setenv("RT_LAB_QEMU_IMAGE", "")
			t.Setenv(tc.key, tc.val)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}
