package config

import (
	"fmt"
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
	t.Setenv("RT_KB_PACKS_DIR", "")
	t.Setenv("RT_LOG_DIR", "")
	t.Setenv("RT_LOG_MAX_MB", "")
	t.Setenv("RT_LOG_MAX_FILES", "")
	t.Setenv("RT_ALLOW_INSECURE_LAB_ENDPOINTS", "")
	t.Setenv("RT_TRACE_CAPTURE", "")
	t.Setenv("RT_DATASET_DIR", "")
	t.Setenv("RT_TRAJECTORY_BLOB_DIR", "")
	t.Setenv("RT_TRACE_MAX_BLOB_BYTES", "")
	t.Setenv("RT_TRACE_SAMPLE_RATE", "")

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
	require.Empty(t, cfg.KBPacksDir)
	require.False(t, cfg.AllowInsecureLabEndpoints)
	require.Equal(t, "off", cfg.TraceCaptureMode)
	require.Equal(t, filepath.Join(dir, "data", "datasets"), cfg.DatasetDir)
	require.Equal(t, filepath.Join(dir, "data", "blobs"), cfg.TrajectoryBlobDir)
	require.Equal(t, int64(2<<20), cfg.TraceMaxBlobBytes)
	require.Equal(t, 1.0, cfg.TraceSampleRate)
}

func TestLoadDockerHostAndAssetsDirFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_DOCKER_HOST", "tcp://127.0.0.1:2375")
	t.Setenv("RT_ASSETS_DIR", "/srv/rt-assets")
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")
	t.Setenv("RT_KB_PACKS_DIR", "")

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
	t.Setenv("RT_KB_PACKS_DIR", "")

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
	t.Setenv("RT_KB_PACKS_DIR", "")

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
	t.Setenv("RT_KB_PACKS_DIR", "")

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

func TestConfigTraceDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	t.Setenv("RT_DATA_DIR", dataDir)
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")
	t.Setenv("RT_KB_PACKS_DIR", "")
	t.Setenv("RT_TRACE_CAPTURE", "")
	t.Setenv("RT_DATASET_DIR", "")
	t.Setenv("RT_TRAJECTORY_BLOB_DIR", "")
	t.Setenv("RT_TRACE_MAX_BLOB_BYTES", "")
	t.Setenv("RT_TRACE_SAMPLE_RATE", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "off", cfg.TraceCaptureMode)
	require.Equal(t, filepath.Join(dataDir, "datasets"), cfg.DatasetDir)
	require.Equal(t, filepath.Join(dataDir, "blobs"), cfg.TrajectoryBlobDir)
	require.Equal(t, int64(2<<20), cfg.TraceMaxBlobBytes)
	require.Equal(t, 1.0, cfg.TraceSampleRate)

	for _, raw := range []string{"metadata", "full", "OFF", " Full "} {
		t.Setenv("RT_TRACE_CAPTURE", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.Equal(t, strings.ToLower(strings.TrimSpace(raw)), cfg.TraceCaptureMode)
	}
	t.Setenv("RT_TRACE_CAPTURE", "metadata")

	customDatasets := filepath.Join(dir, "custom-datasets")
	customBlobs := filepath.Join(dir, "custom-blobs")
	t.Setenv("RT_DATASET_DIR", customDatasets)
	t.Setenv("RT_TRAJECTORY_BLOB_DIR", customBlobs)
	t.Setenv("RT_TRACE_MAX_BLOB_BYTES", "12345")
	t.Setenv("RT_TRACE_SAMPLE_RATE", "0.25")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, "metadata", cfg.TraceCaptureMode)
	require.Equal(t, customDatasets, cfg.DatasetDir)
	require.Equal(t, customBlobs, cfg.TrajectoryBlobDir)
	require.Equal(t, int64(12345), cfg.TraceMaxBlobBytes)
	require.Equal(t, 0.25, cfg.TraceSampleRate)

	// Boundaries accepted.
	for _, rate := range []string{"0", "1", "1.0"} {
		t.Setenv("RT_TRACE_SAMPLE_RATE", rate)
		cfg, err = Load()
		require.NoError(t, err, rate)
		require.Equal(t, map[string]float64{"0": 0, "1": 1, "1.0": 1}[rate], cfg.TraceSampleRate)
	}
	t.Setenv("RT_TRACE_SAMPLE_RATE", "")

	// Relative overrides resolve to absolute paths.
	t.Setenv("RT_DATASET_DIR", filepath.Join("relative", "datasets"))
	t.Setenv("RT_TRAJECTORY_BLOB_DIR", filepath.Join("relative", "blobs"))
	cfg, err = Load()
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(cfg.DatasetDir))
	require.True(t, filepath.IsAbs(cfg.TrajectoryBlobDir))
	require.True(t, strings.HasSuffix(cfg.DatasetDir, filepath.Join("relative", "datasets")))
	require.True(t, strings.HasSuffix(cfg.TrajectoryBlobDir, filepath.Join("relative", "blobs")))
}

func TestConfigTraceInvalidValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("RT_CURATOR_TICK_SECONDS", "")
	t.Setenv("RT_KB_PACKS_DIR", "")

	resetTraceEnv := func() {
		t.Setenv("RT_TRACE_CAPTURE", "")
		t.Setenv("RT_DATASET_DIR", "")
		t.Setenv("RT_TRAJECTORY_BLOB_DIR", "")
		t.Setenv("RT_TRACE_MAX_BLOB_BYTES", "")
		t.Setenv("RT_TRACE_SAMPLE_RATE", "")
	}

	for _, raw := range []string{"on", "none", "chat", "true", "0"} {
		t.Run("RT_TRACE_CAPTURE="+raw, func(t *testing.T) {
			resetTraceEnv()
			t.Setenv("RT_TRACE_CAPTURE", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "RT_TRACE_CAPTURE")
		})
	}
	for _, raw := range []string{"0", "-1", "abc", "1.5", "9223372036854775808"} {
		t.Run("RT_TRACE_MAX_BLOB_BYTES="+raw, func(t *testing.T) {
			resetTraceEnv()
			t.Setenv("RT_TRACE_MAX_BLOB_BYTES", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "RT_TRACE_MAX_BLOB_BYTES")
		})
	}
	for _, raw := range []string{"-0.1", "1.1", "abc", "NaN", "Inf", "+Inf", "-Inf"} {
		t.Run("RT_TRACE_SAMPLE_RATE="+raw, func(t *testing.T) {
			resetTraceEnv()
			t.Setenv("RT_TRACE_SAMPLE_RATE", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "RT_TRACE_SAMPLE_RATE")
		})
	}
}

func TestLabSourceConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_LAB_SOURCE_MAX_BYTES", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, int64(64<<20), cfg.LabSourceMaxBytes)

	t.Setenv("RT_LAB_SOURCE_MAX_BYTES", "1048576")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1048576), cfg.LabSourceMaxBytes)

	t.Setenv("RT_LAB_SOURCE_MAX_BYTES", "1")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1), cfg.LabSourceMaxBytes)

	t.Setenv("RT_LAB_SOURCE_MAX_BYTES", fmt.Sprintf("%d", MaxLabSourceMaxBytes))
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, MaxLabSourceMaxBytes, cfg.LabSourceMaxBytes)

	for _, raw := range []string{"0", "-1", "abc", "1.5", "9223372036854775807", "9223372036854775808", fmt.Sprintf("%d", MaxLabSourceMaxBytes+1)} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("RT_LAB_SOURCE_MAX_BYTES", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "RT_LAB_SOURCE_MAX_BYTES")
		})
	}
}

func TestTelegramConfigDisabledByDefault(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_V3_TELEGRAM_BOT_TOKEN", "")
	t.Setenv("RT_V3_TELEGRAM_CHAT_ID", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Empty(t, cfg.TelegramBotToken)
	require.Empty(t, cfg.TelegramChatID)
	require.False(t, cfg.TelegramConfigured())
}

func TestTelegramConfigValidationAndNoSecretLeak(t *testing.T) {
	dir := t.TempDir()
	const token = "123456:SENTINEL_TOKEN_abc"
	const chatID = "-1001234567890"
	t.Setenv("RT_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("RT_V3_TELEGRAM_BOT_TOKEN", token)
	t.Setenv("RT_V3_TELEGRAM_CHAT_ID", chatID)

	cfg, err := Load()
	require.NoError(t, err)
	require.True(t, cfg.TelegramConfigured())
	require.Equal(t, token, cfg.TelegramBotToken)
	require.Equal(t, chatID, cfg.TelegramChatID)
	require.NotContains(t, cfg.String(), token)
	require.NotContains(t, cfg.String(), chatID)
	require.NotContains(t, fmt.Sprintf("%+v", cfg), token)
	require.NotContains(t, fmt.Sprintf("%+v", cfg), chatID)

	t.Run("partial token only", func(t *testing.T) {
		t.Setenv("RT_V3_TELEGRAM_BOT_TOKEN", token)
		t.Setenv("RT_V3_TELEGRAM_CHAT_ID", "")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "RT_V3_TELEGRAM_CHAT_ID")
		require.NotContains(t, err.Error(), token)
	})

	t.Run("partial chat only", func(t *testing.T) {
		t.Setenv("RT_V3_TELEGRAM_BOT_TOKEN", "")
		t.Setenv("RT_V3_TELEGRAM_CHAT_ID", chatID)
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "RT_V3_TELEGRAM_BOT_TOKEN")
		require.NotContains(t, err.Error(), chatID)
	})

	for _, tc := range []struct {
		name   string
		token  string
		chatID string
		key    string
	}{
		{"token with whitespace", "123:bad token", chatID, "RT_V3_TELEGRAM_BOT_TOKEN"},
		{"token with slash", "123/abc", chatID, "RT_V3_TELEGRAM_BOT_TOKEN"},
		{"token with newline", "123:abc\ndef", chatID, "RT_V3_TELEGRAM_BOT_TOKEN"},
		{"token too long", "1:" + strings.Repeat("a", 300), chatID, "RT_V3_TELEGRAM_BOT_TOKEN"},
		{"chat with whitespace", token, "chat id", "RT_V3_TELEGRAM_CHAT_ID"},
		{"chat with slash", token, "-100/123", "RT_V3_TELEGRAM_CHAT_ID"},
		{"chat too long", token, strings.Repeat("9", 200), "RT_V3_TELEGRAM_CHAT_ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("RT_V3_TELEGRAM_BOT_TOKEN", tc.token)
			t.Setenv("RT_V3_TELEGRAM_CHAT_ID", tc.chatID)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
			require.NotContains(t, err.Error(), tc.token)
			require.NotContains(t, err.Error(), tc.chatID)
		})
	}
}
