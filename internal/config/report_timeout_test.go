package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReportAndPOCReplayTimeoutConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", dir)
	t.Setenv("PWNIX_REPORT_TIMEOUT", "")
	t.Setenv("PWNIX_POC_REPLAY_TIMEOUT", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, cfg.ReportTimeout)
	require.Equal(t, 120*time.Second, cfg.POCReplayTimeout)
	t.Setenv("PWNIX_REPORT_TIMEOUT", "45s")
	t.Setenv("PWNIX_POC_REPLAY_TIMEOUT", "90s")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 45*time.Second, cfg.ReportTimeout)
	require.Equal(t, 90*time.Second, cfg.POCReplayTimeout)
	for _, bad := range []string{"0", "-1s", "nope"} {
		t.Setenv("PWNIX_REPORT_TIMEOUT", bad)
		_, err = Load()
		require.Error(t, err, bad)
	}
	t.Setenv("PWNIX_REPORT_TIMEOUT", "")
	t.Setenv("PWNIX_POC_REPLAY_TIMEOUT", "0s")
	_, err = Load()
	require.Error(t, err)
}
