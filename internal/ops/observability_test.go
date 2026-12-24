package ops_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/metrics"
	"pwnix/internal/ops"
	"pwnix/internal/store"
)

func obsRepoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	return abs
}

func loadProdSLO(t *testing.T) ops.SLOConfig {
	t.Helper()
	cfg, err := ops.LoadSLOConfig(filepath.Join(obsRepoRoot(t), "ops", "slo", "production.json"))
	require.NoError(t, err)
	require.NotEmpty(t, cfg.Objectives)
	return cfg
}

func TestSLOInsufficientDataIsNotGreen(t *testing.T) {
	cfg := loadProdSLO(t)
	rep := ops.EvaluateSLO(ops.SLOWindow{Samples: map[string][]float64{}}, cfg)
	require.NotEqual(t, ops.SLOStatusPass, rep.Status)
	require.Equal(t, ops.SLOStatusInsufficient, rep.Status)
	for _, o := range rep.Objectives {
		require.Equal(t, ops.SLOStatusInsufficient, o.Status)
	}
}

func TestSLOSnapshotEvaluatesHealthyAndUnhealthy(t *testing.T) {
	cfg := loadProdSLO(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	healthy := metrics.Snapshot{
		Storage: metrics.StorageMetrics{DiskSupported: true, DiskFreeBytes: 5 << 30},
		Events:  metrics.EventsMetrics{ChainOK: true},
		Runs:    store.RunOperationalCounts{Total: 10, ByStatus: map[string]int64{"done": 10}},
		Jobs:    store.JobOperationalCounts{OldestQueuedAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
	}
	rep := ops.EvaluateSLO(ops.SLOWindowFromSnapshot(healthy, now), cfg)
	require.Equal(t, ops.SLOStatusPass, rep.Status, "%+v", rep)

	unhealthy := healthy
	unhealthy.Events.ChainOK = false
	unhealthy.Storage.DiskFreeBytes = 1 << 20 // 1 MiB
	rep = ops.EvaluateSLO(ops.SLOWindowFromSnapshot(unhealthy, now), cfg)
	require.Equal(t, ops.SLOStatusFail, rep.Status)
}

func TestProductionAlertRulesReferenceKnownMetrics(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(obsRepoRoot(t), "ops", "prometheus", "production.rules.yml"))
	require.NoError(t, err)
	rep, err := ops.ValidateAlertRules(string(data), metrics.MetricNames())
	require.NoError(t, err)
	require.True(t, rep.OK, "unknown metrics referenced: %v", rep.UnknownMetrics)
	require.Empty(t, rep.UnknownMetrics)
	require.Greater(t, rep.Referenced, 0)
}

func TestAlertRulesRejectUnknownMetric(t *testing.T) {
	rep, err := ops.ValidateAlertRules("expr: rt_bogus_metric > 0", metrics.MetricNames())
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Contains(t, rep.UnknownMetrics, "rt_bogus_metric")
}

func TestVerifyLogsActiveAndRotated(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pwnix.log"), []byte("active"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pwnix.log.1"), []byte("rotated"), 0o600))
	rep, err := ops.VerifyLogs(ops.LogVerifyOptions{LogDir: dir, MaxBytes: 1 << 20, MaxFiles: 10})
	require.NoError(t, err)
	require.True(t, rep.OK)
	require.True(t, rep.ActivePresent)
	require.Equal(t, 1, rep.RotatedFiles)
	require.Equal(t, 2, rep.TotalFiles)

	// Oversized active file fails the budget.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pwnix.log"), make([]byte, 2048), 0o600))
	rep, err = ops.VerifyLogs(ops.LogVerifyOptions{LogDir: dir, MaxBytes: 1024})
	require.NoError(t, err)
	require.False(t, rep.OK)
	require.Equal(t, 1, rep.OverMaxBytes)
}
