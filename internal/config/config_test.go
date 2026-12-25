package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/notify"
)

func TestLoadUsesEnvAndDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_HTTP_ADDR", "")
	t.Setenv("PWNIX_LOG_LEVEL", "")
	t.Setenv("PWNIX_WORKER_ID", "w-test")
	t.Setenv("PWNIX_DOCKER_HOST", "")
	t.Setenv("PWNIX_ASSETS_DIR", "")
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")
	t.Setenv("PWNIX_ATOMIC_DIR", "")
	t.Setenv("PWNIX_LOG_DIR", "")
	t.Setenv("PWNIX_LOG_MAX_MB", "")
	t.Setenv("PWNIX_LOG_MAX_FILES", "")
	t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "")
	t.Setenv("PWNIX_TRACE_CAPTURE", "")
	t.Setenv("PWNIX_DATASET_DIR", "")
	t.Setenv("PWNIX_TRAJECTORY_BLOB_DIR", "")
	t.Setenv("PWNIX_TRACE_MAX_BLOB_BYTES", "")
	t.Setenv("PWNIX_TRACE_SAMPLE_RATE", "")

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
	require.Equal(t, "/opt/pwnix-assets", cfg.AssetsDir)
	require.Equal(t, 300*time.Second, cfg.CVEWatchTickInterval)
	require.Equal(t, 60*time.Second, cfg.CuratorTickInterval)
	require.Empty(t, cfg.KBPacksDir)
	require.Equal(t, DefaultAtomicCatalogDir, cfg.AtomicCatalogDir)
	require.False(t, cfg.AllowInsecureLabEndpoints)
	require.Equal(t, "full", cfg.TraceCaptureMode) // capture is always-on by default
	require.Equal(t, filepath.Join(dir, "data", "datasets"), cfg.DatasetDir)
	require.Equal(t, filepath.Join(dir, "data", "blobs"), cfg.TrajectoryBlobDir)
	require.Equal(t, int64(2<<20), cfg.TraceMaxBlobBytes)
	require.Equal(t, 1.0, cfg.TraceSampleRate)
}

func TestLoadDockerHostAndAssetsDirFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_DOCKER_HOST", "tcp://127.0.0.1:2375")
	t.Setenv("PWNIX_ASSETS_DIR", "/srv/rt-assets")
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "tcp://127.0.0.1:2375", cfg.DockerHost)
	require.Equal(t, "/srv/rt-assets", cfg.AssetsDir)
}

func TestLoadLogConfigFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")

	customDir := filepath.Join(dir, "custom-logs")
	t.Setenv("PWNIX_LOG_DIR", customDir)
	t.Setenv("PWNIX_LOG_MAX_MB", "25")
	t.Setenv("PWNIX_LOG_MAX_FILES", "7")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, customDir, cfg.LogDir)
	require.Equal(t, int64(25*1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 7, cfg.LogMaxFiles)

	// Boundaries accepted.
	t.Setenv("PWNIX_LOG_MAX_MB", "1")
	t.Setenv("PWNIX_LOG_MAX_FILES", "1")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 1, cfg.LogMaxFiles)

	t.Setenv("PWNIX_LOG_MAX_MB", "1000")
	t.Setenv("PWNIX_LOG_MAX_FILES", "50")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1000*1024*1024), cfg.LogMaxBytes)
	require.Equal(t, 50, cfg.LogMaxFiles)

	invalid := []struct {
		key   string
		value string
	}{
		{"PWNIX_LOG_MAX_MB", "0"},
		{"PWNIX_LOG_MAX_MB", "-1"},
		{"PWNIX_LOG_MAX_MB", "1001"},
		{"PWNIX_LOG_MAX_MB", "abc"},
		{"PWNIX_LOG_MAX_MB", "9223372036854775808"},
		{"PWNIX_LOG_MAX_FILES", "0"},
		{"PWNIX_LOG_MAX_FILES", "-3"},
		{"PWNIX_LOG_MAX_FILES", "51"},
		{"PWNIX_LOG_MAX_FILES", "abc"},
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv("PWNIX_LOG_MAX_MB", "10")
			t.Setenv("PWNIX_LOG_MAX_FILES", "5")
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}

	// Relative PWNIX_LOG_DIR is resolved to an absolute path.
	t.Run("relative dir", func(t *testing.T) {
		t.Setenv("PWNIX_LOG_MAX_MB", "")
		t.Setenv("PWNIX_LOG_MAX_FILES", "")
		t.Setenv("PWNIX_LOG_DIR", filepath.Join("relative", "logs"))
		cfg, err := Load()
		require.NoError(t, err)
		require.True(t, filepath.IsAbs(cfg.LogDir))
		require.True(t, strings.HasSuffix(cfg.LogDir, filepath.Join("relative", "logs")))
	})
}

func TestLoadCuratorTickSecondsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")

	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "30")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, cfg.CuratorTickInterval)

	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.CuratorTickInterval)

	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "-1")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CURATOR_TICK_SECONDS")

	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "abc")
	_, err = Load()
	require.Error(t, err)

	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "9223372036854775807")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CURATOR_TICK_SECONDS")
}

func TestLoadCVEWatchTickSecondsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")

	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "45")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 45*time.Second, cfg.CVEWatchTickInterval)

	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.CVEWatchTickInterval)

	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "-5")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CVE_WATCH_TICK_SECONDS")

	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "abc")
	_, err = Load()
	require.Error(t, err)

	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "9223372036854775807")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CVE_WATCH_TICK_SECONDS")
}

func TestLoadRetentionTickSecondsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")

	t.Setenv("PWNIX_RETENTION_TICK_SECONDS", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, time.Hour, cfg.RetentionTickInterval)

	t.Setenv("PWNIX_RETENTION_TICK_SECONDS", "45")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 45*time.Second, cfg.RetentionTickInterval)

	t.Setenv("PWNIX_RETENTION_TICK_SECONDS", "0")
	cfg, err = Load()
	require.NoError(t, err)
	require.Zero(t, cfg.RetentionTickInterval)

	t.Setenv("PWNIX_RETENTION_TICK_SECONDS", "-1")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_RETENTION_TICK_SECONDS")

	t.Setenv("PWNIX_RETENTION_TICK_SECONDS", "abc")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_RETENTION_TICK_SECONDS")

	t.Setenv("PWNIX_RETENTION_TICK_SECONDS", "9223372036854775807")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_RETENTION_TICK_SECONDS")
}

func TestLoadAllowInsecureLabEndpointsFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")

	// Default is off (deny insecure lab endpoints).
	t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.False(t, cfg.AllowInsecureLabEndpoints)

	for _, raw := range []string{"1", "true", "TRUE"} {
		t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.True(t, cfg.AllowInsecureLabEndpoints, raw)
	}
	for _, raw := range []string{"0", "false", "FALSE"} {
		t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.False(t, cfg.AllowInsecureLabEndpoints, raw)
	}
	for _, raw := range []string{"yes", "on", "2", "abc"} {
		t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", raw)
		_, err = Load()
		require.Error(t, err, raw)
		require.Contains(t, err.Error(), "PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS")
	}
}

func TestConfigTraceDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	t.Setenv("PWNIX_DATA_DIR", dataDir)
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")
	t.Setenv("PWNIX_TRACE_CAPTURE", "")
	t.Setenv("PWNIX_DATASET_DIR", "")
	t.Setenv("PWNIX_TRAJECTORY_BLOB_DIR", "")
	t.Setenv("PWNIX_TRACE_MAX_BLOB_BYTES", "")
	t.Setenv("PWNIX_TRACE_SAMPLE_RATE", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "full", cfg.TraceCaptureMode) // always-on default
	require.Equal(t, filepath.Join(dataDir, "datasets"), cfg.DatasetDir)
	require.Equal(t, filepath.Join(dataDir, "blobs"), cfg.TrajectoryBlobDir)
	require.Equal(t, int64(2<<20), cfg.TraceMaxBlobBytes)
	require.Equal(t, 1.0, cfg.TraceSampleRate)

	for _, raw := range []string{"metadata", "full", "OFF", " Full "} {
		t.Setenv("PWNIX_TRACE_CAPTURE", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.Equal(t, strings.ToLower(strings.TrimSpace(raw)), cfg.TraceCaptureMode)
	}
	t.Setenv("PWNIX_TRACE_CAPTURE", "metadata")

	customDatasets := filepath.Join(dir, "custom-datasets")
	customBlobs := filepath.Join(dir, "custom-blobs")
	t.Setenv("PWNIX_DATASET_DIR", customDatasets)
	t.Setenv("PWNIX_TRAJECTORY_BLOB_DIR", customBlobs)
	t.Setenv("PWNIX_TRACE_MAX_BLOB_BYTES", "12345")
	t.Setenv("PWNIX_TRACE_SAMPLE_RATE", "0.25")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, "metadata", cfg.TraceCaptureMode)
	require.Equal(t, customDatasets, cfg.DatasetDir)
	require.Equal(t, customBlobs, cfg.TrajectoryBlobDir)
	require.Equal(t, int64(12345), cfg.TraceMaxBlobBytes)
	require.Equal(t, 0.25, cfg.TraceSampleRate)

	// Boundaries accepted.
	for _, rate := range []string{"0", "1", "1.0"} {
		t.Setenv("PWNIX_TRACE_SAMPLE_RATE", rate)
		cfg, err = Load()
		require.NoError(t, err, rate)
		require.Equal(t, map[string]float64{"0": 0, "1": 1, "1.0": 1}[rate], cfg.TraceSampleRate)
	}
	t.Setenv("PWNIX_TRACE_SAMPLE_RATE", "")

	// Relative overrides resolve to absolute paths.
	t.Setenv("PWNIX_DATASET_DIR", filepath.Join("relative", "datasets"))
	t.Setenv("PWNIX_TRAJECTORY_BLOB_DIR", filepath.Join("relative", "blobs"))
	cfg, err = Load()
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(cfg.DatasetDir))
	require.True(t, filepath.IsAbs(cfg.TrajectoryBlobDir))
	require.True(t, strings.HasSuffix(cfg.DatasetDir, filepath.Join("relative", "datasets")))
	require.True(t, strings.HasSuffix(cfg.TrajectoryBlobDir, filepath.Join("relative", "blobs")))
}

func TestConfigTraceInvalidValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CVE_WATCH_TICK_SECONDS", "")
	t.Setenv("PWNIX_CURATOR_TICK_SECONDS", "")
	t.Setenv("PWNIX_KB_PACKS_DIR", "")

	resetTraceEnv := func() {
		t.Setenv("PWNIX_TRACE_CAPTURE", "")
		t.Setenv("PWNIX_DATASET_DIR", "")
		t.Setenv("PWNIX_TRAJECTORY_BLOB_DIR", "")
		t.Setenv("PWNIX_TRACE_MAX_BLOB_BYTES", "")
		t.Setenv("PWNIX_TRACE_SAMPLE_RATE", "")
	}

	for _, raw := range []string{"on", "none", "chat", "true", "0"} {
		t.Run("PWNIX_TRACE_CAPTURE="+raw, func(t *testing.T) {
			resetTraceEnv()
			t.Setenv("PWNIX_TRACE_CAPTURE", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "PWNIX_TRACE_CAPTURE")
		})
	}
	for _, raw := range []string{"0", "-1", "abc", "1.5", "9223372036854775808"} {
		t.Run("PWNIX_TRACE_MAX_BLOB_BYTES="+raw, func(t *testing.T) {
			resetTraceEnv()
			t.Setenv("PWNIX_TRACE_MAX_BLOB_BYTES", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "PWNIX_TRACE_MAX_BLOB_BYTES")
		})
	}
	for _, raw := range []string{"-0.1", "1.1", "abc", "NaN", "Inf", "+Inf", "-Inf"} {
		t.Run("PWNIX_TRACE_SAMPLE_RATE="+raw, func(t *testing.T) {
			resetTraceEnv()
			t.Setenv("PWNIX_TRACE_SAMPLE_RATE", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "PWNIX_TRACE_SAMPLE_RATE")
		})
	}
}

func TestLabSourceConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_LAB_SOURCE_MAX_BYTES", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, int64(64<<20), cfg.LabSourceMaxBytes)

	t.Setenv("PWNIX_LAB_SOURCE_MAX_BYTES", "1048576")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1048576), cfg.LabSourceMaxBytes)

	t.Setenv("PWNIX_LAB_SOURCE_MAX_BYTES", "1")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(1), cfg.LabSourceMaxBytes)

	t.Setenv("PWNIX_LAB_SOURCE_MAX_BYTES", fmt.Sprintf("%d", MaxLabSourceMaxBytes))
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, MaxLabSourceMaxBytes, cfg.LabSourceMaxBytes)

	for _, raw := range []string{"0", "-1", "abc", "1.5", "9223372036854775807", "9223372036854775808", fmt.Sprintf("%d", MaxLabSourceMaxBytes+1)} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("PWNIX_LAB_SOURCE_MAX_BYTES", raw)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), "PWNIX_LAB_SOURCE_MAX_BYTES")
		})
	}
}

func TestTelegramConfigDisabledByDefault(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_V3_TELEGRAM_BOT_TOKEN", "")
	t.Setenv("PWNIX_V3_TELEGRAM_CHAT_ID", "")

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
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_V3_TELEGRAM_BOT_TOKEN", token)
	t.Setenv("PWNIX_V3_TELEGRAM_CHAT_ID", chatID)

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
		t.Setenv("PWNIX_V3_TELEGRAM_BOT_TOKEN", token)
		t.Setenv("PWNIX_V3_TELEGRAM_CHAT_ID", "")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_V3_TELEGRAM_CHAT_ID")
		require.NotContains(t, err.Error(), token)
	})

	t.Run("partial chat only", func(t *testing.T) {
		t.Setenv("PWNIX_V3_TELEGRAM_BOT_TOKEN", "")
		t.Setenv("PWNIX_V3_TELEGRAM_CHAT_ID", chatID)
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_V3_TELEGRAM_BOT_TOKEN")
		require.NotContains(t, err.Error(), chatID)
	})

	for _, tc := range []struct {
		name   string
		token  string
		chatID string
		key    string
	}{
		{"token with whitespace", "123:bad token", chatID, "PWNIX_V3_TELEGRAM_BOT_TOKEN"},
		{"token with slash", "123/abc", chatID, "PWNIX_V3_TELEGRAM_BOT_TOKEN"},
		{"token with newline", "123:abc\ndef", chatID, "PWNIX_V3_TELEGRAM_BOT_TOKEN"},
		{"token too long", "1:" + strings.Repeat("a", 300), chatID, "PWNIX_V3_TELEGRAM_BOT_TOKEN"},
		{"chat with whitespace", token, "chat id", "PWNIX_V3_TELEGRAM_CHAT_ID"},
		{"chat with slash", token, "-100/123", "PWNIX_V3_TELEGRAM_CHAT_ID"},
		{"chat too long", token, strings.Repeat("9", 200), "PWNIX_V3_TELEGRAM_CHAT_ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PWNIX_V3_TELEGRAM_BOT_TOKEN", tc.token)
			t.Setenv("PWNIX_V3_TELEGRAM_CHAT_ID", tc.chatID)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
			require.NotContains(t, err.Error(), tc.token)
			require.NotContains(t, err.Error(), tc.chatID)
		})
	}
}

func TestLoadCryptoAPIConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CRYPTO_DEFAULT_NETWORK", "")
	t.Setenv("PWNIX_CRYPTO_MAINNET_ENABLED", "")
	t.Setenv("PWNIX_CRYPTO_SOLANA_EXPECTED_GENESIS", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, domain.NetworkLabLocal, cfg.CryptoDefaultNetwork)
	require.False(t, cfg.CryptoLiveEnabled, "mainnet must be disabled by default")
	require.Empty(t, cfg.CryptoSolanaExpectedGenesis, "no public genesis defaults are bundled")
	require.NotContains(t, strings.ToLower(cfg.String()), "mainnet_enabled:true")

	t.Setenv("PWNIX_CRYPTO_DEFAULT_NETWORK", "testnet")
	t.Setenv("PWNIX_CRYPTO_MAINNET_ENABLED", "true")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, domain.NetworkTestnet, cfg.CryptoDefaultNetwork)
	require.True(t, cfg.CryptoLiveEnabled)

	t.Setenv("PWNIX_CRYPTO_MAINNET_ENABLED", "false")
	t.Setenv("PWNIX_CRYPTO_DEFAULT_NETWORK", "mainnet")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CRYPTO_DEFAULT_NETWORK")
	require.NotContains(t, err.Error(), "http://")
	require.NotContains(t, err.Error(), "https://")

	t.Setenv("PWNIX_CRYPTO_DEFAULT_NETWORK", "bogus")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CRYPTO_DEFAULT_NETWORK")

	t.Setenv("PWNIX_CRYPTO_DEFAULT_NETWORK", "")
	t.Setenv("PWNIX_CRYPTO_MAINNET_ENABLED", "maybe")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_CRYPTO_MAINNET_ENABLED")
}

func TestLoadCryptoLabConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CRYPTO_LAB", "")
	t.Setenv("PWNIX_CRYPTO_LAB_EVM_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_SOLANA_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_BITCOIN_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_FIXTURE_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_TIMEOUT", "")
	t.Setenv("PWNIX_CRYPTO_DEFAULT_NETWORK", "")
	t.Setenv("PWNIX_CRYPTO_MAINNET_ENABLED", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.False(t, cfg.CryptoLabEnabled, "crypto lab must be disabled/lazy by default")
	require.Equal(t, DefaultCryptoLabEVMImage, cfg.CryptoLabEVMImage)
	require.Equal(t, DefaultCryptoLabSolanaImage, cfg.CryptoLabSolanaImage)
	require.Equal(t, DefaultCryptoLabBitcoinImage, cfg.CryptoLabBitcoinImage)
	require.Equal(t, DefaultCryptoLabFixtureImage, cfg.CryptoLabFixtureImage)
	require.Equal(t, 4*time.Minute, cfg.CryptoLabTimeout)
	for _, ref := range []string{cfg.CryptoLabEVMImage, cfg.CryptoLabSolanaImage, cfg.CryptoLabBitcoinImage} {
		require.Regexp(t, regexp.MustCompile(`@sha256:[0-9a-f]{64}$`), ref, "lab chain images must be digest-pinned")
		require.NotContains(t, strings.ToLower(ref), ":latest")
	}
	require.NotContains(t, strings.ToLower(cfg.String()), "mainnet")
	require.NotContains(t, strings.ToLower(cfg.String()), "http://")
	require.NotContains(t, strings.ToLower(cfg.String()), "https://")
}

func TestLoadCryptoLabEnvOverridesAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_CRYPTO_LAB", "")
	t.Setenv("PWNIX_CRYPTO_LAB_EVM_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_SOLANA_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_BITCOIN_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_FIXTURE_IMAGE", "")
	t.Setenv("PWNIX_CRYPTO_LAB_TIMEOUT", "")

	for _, raw := range []string{"1", "true", "TRUE"} {
		t.Setenv("PWNIX_CRYPTO_LAB", raw)
		cfg, err := Load()
		require.NoError(t, err, raw)
		require.True(t, cfg.CryptoLabEnabled, raw)
	}
	for _, raw := range []string{"0", "false", "FALSE"} {
		t.Setenv("PWNIX_CRYPTO_LAB", raw)
		cfg, err := Load()
		require.NoError(t, err, raw)
		require.False(t, cfg.CryptoLabEnabled, raw)
	}
	for _, raw := range []string{"yes", "on", "2", "abc"} {
		t.Setenv("PWNIX_CRYPTO_LAB", raw)
		_, err := Load()
		require.Error(t, err, raw)
		require.Contains(t, err.Error(), "PWNIX_CRYPTO_LAB")
	}
	t.Setenv("PWNIX_CRYPTO_LAB", "1")
	t.Setenv("PWNIX_CRYPTO_LAB_TIMEOUT", "90s")
	cfg, err := Load()
	require.NoError(t, err)
	require.True(t, cfg.CryptoLabEnabled)
	require.Equal(t, 90*time.Second, cfg.CryptoLabTimeout)

	t.Setenv("PWNIX_CRYPTO_LAB_TIMEOUT", "")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 4*time.Minute, cfg.CryptoLabTimeout)

	customEVM := "ghcr.io/foundry-rs/foundry:v1.4.1@sha256:" + strings.Repeat("a", 64)
	t.Setenv("PWNIX_CRYPTO_LAB_EVM_IMAGE", customEVM)
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, customEVM, cfg.CryptoLabEVMImage)
	t.Setenv("PWNIX_CRYPTO_LAB_EVM_IMAGE", "")

	for _, tc := range []struct {
		key string
		val string
	}{
		{"PWNIX_CRYPTO_LAB_TIMEOUT", "0"},
		{"PWNIX_CRYPTO_LAB_TIMEOUT", "-1s"},
		{"PWNIX_CRYPTO_LAB_TIMEOUT", "1s"},
		{"PWNIX_CRYPTO_LAB_TIMEOUT", "16m"},
		{"PWNIX_CRYPTO_LAB_TIMEOUT", "abc"},
		{"PWNIX_CRYPTO_LAB_EVM_IMAGE", "ghcr.io/foundry-rs/foundry:stable"},
		{"PWNIX_CRYPTO_LAB_EVM_IMAGE", "ghcr.io/foundry-rs/foundry:v1.4.1@sha256:latest"},
		{"PWNIX_CRYPTO_LAB_EVM_IMAGE", "http://127.0.0.1:8545"},
		{"PWNIX_CRYPTO_LAB_SOLANA_IMAGE", "solanalabs/solana:v1.18.26"},
		{"PWNIX_CRYPTO_LAB_BITCOIN_IMAGE", "bitcoin/bitcoin:latest"},
		{"PWNIX_CRYPTO_LAB_FIXTURE_IMAGE", "pwnix-crypto-lab-target:latest"},
		{"PWNIX_CRYPTO_LAB_FIXTURE_IMAGE", "http://127.0.0.1/fixture"},
	} {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			t.Setenv("PWNIX_CRYPTO_LAB_TIMEOUT", "4m")
			t.Setenv("PWNIX_CRYPTO_LAB_EVM_IMAGE", "")
			t.Setenv("PWNIX_CRYPTO_LAB_SOLANA_IMAGE", "")
			t.Setenv("PWNIX_CRYPTO_LAB_BITCOIN_IMAGE", "")
			t.Setenv("PWNIX_CRYPTO_LAB_FIXTURE_IMAGE", "")
			t.Setenv(tc.key, tc.val)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

var researchConfigEnvKeys = []string{
	"PWNIX_RESEARCH_MAX_ARCHIVE_MB",
	"PWNIX_RESEARCH_MAX_EXTRACTED_MB",
	"PWNIX_RESEARCH_MAX_FILES",
	"PWNIX_RESEARCH_MAX_FILE_BYTES",
	"PWNIX_RESEARCH_MAX_PATH_LEN",
	"PWNIX_RESEARCH_MAX_LINE_RUNES",
	"PWNIX_RESEARCH_MAX_COMPRESSION_RATIO",
	"PWNIX_RESEARCH_REPO_ALLOWLIST",
	"PWNIX_RESEARCH_UPLOAD_TMP_DIR",
	"PWNIX_RESEARCH_ENABLE_BUILD",
	"PWNIX_BUILD_IMAGE_C",
	"PWNIX_BUILD_IMAGE_GO",
	"PWNIX_BUILD_IMAGE_PY",
	"PWNIX_RESEARCH_BUILD_TIMEOUT",
	"PWNIX_RESEARCH_SANDBOX_NETWORK",
	"PWNIX_RESEARCH_PATCH_PACK_DIRS",
	"PWNIX_RESEARCH_ENABLE_FUZZ",
	"PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS",
	"PWNIX_RESEARCH_MAX_CRASHES",
	"PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES",
	"PWNIX_RESEARCH_MAX_ITERATIONS",
	"PWNIX_FUZZ_IMAGE_GO",
	"PWNIX_FUZZ_IMAGE_C",
	"PWNIX_FUZZ_IMAGE_PY",
	"PWNIX_FUZZ_IMAGE_JS",
	"PWNIX_FUZZ_IMAGE_JAVA",
	"PWNIX_INTERACTSH_IMAGE",
	"PWNIX_OAST_DOMAIN",
	"PWNIX_OAST_SERVER_URL",
	"PWNIX_OAST_POLL_INTERVAL",
	"PWNIX_RESEARCH_ENABLE_OAST",
	"PWNIX_OAST_TTL",
	"PWNIX_OAST_CALLBACK_MODE",
}

func clearResearchConfigEnv(t *testing.T) {
	t.Helper()
	for _, key := range researchConfigEnvKeys {
		t.Setenv(key, "")
	}
}

func TestResearchConfigDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	t.Setenv("PWNIX_DATA_DIR", dataDir)
	clearResearchConfigEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, int64(64<<20), cfg.ResearchMaxArchiveBytes)
	require.Equal(t, int64(128<<20), cfg.ResearchMaxExtractedBytes)
	require.Equal(t, 5000, cfg.ResearchMaxFiles)
	require.Equal(t, int64(2<<20), cfg.ResearchMaxFileBytes)
	require.Equal(t, 512, cfg.ResearchMaxPathLen)
	require.Equal(t, 400, cfg.ResearchMaxLineRunes)
	require.Equal(t, 100, cfg.ResearchMaxCompressionRatio)
	require.Empty(t, cfg.ResearchRepoAllowlist)
	require.Empty(t, cfg.OASTServerURL)
	require.Equal(t, filepath.Join(dataDir, "tmp", "research-uploads"), cfg.ResearchUploadTmpDir)

	t.Setenv("PWNIX_RESEARCH_MAX_ARCHIVE_MB", "1")
	t.Setenv("PWNIX_RESEARCH_MAX_EXTRACTED_MB", "1")
	t.Setenv("PWNIX_RESEARCH_MAX_FILES", "1")
	t.Setenv("PWNIX_RESEARCH_MAX_FILE_BYTES", fmt.Sprintf("%d", 64<<10))
	t.Setenv("PWNIX_RESEARCH_MAX_PATH_LEN", "64")
	t.Setenv("PWNIX_RESEARCH_MAX_LINE_RUNES", "80")
	t.Setenv("PWNIX_RESEARCH_MAX_COMPRESSION_RATIO", "1")
	t.Setenv("PWNIX_RESEARCH_REPO_ALLOWLIST", " GitHub.com/acme , *.Example.org/org/ ")
	customUpload := filepath.Join(dir, "custom-uploads")
	t.Setenv("PWNIX_RESEARCH_UPLOAD_TMP_DIR", customUpload)
	t.Setenv("PWNIX_OAST_SERVER_URL", " http://pwnix-oast:8080 ")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, "http://pwnix-oast:8080", cfg.OASTServerURL)
	require.Equal(t, int64(1<<20), cfg.ResearchMaxArchiveBytes)
	require.Equal(t, int64(1<<20), cfg.ResearchMaxExtractedBytes)
	require.Equal(t, 1, cfg.ResearchMaxFiles)
	require.Equal(t, int64(64<<10), cfg.ResearchMaxFileBytes)
	require.Equal(t, 64, cfg.ResearchMaxPathLen)
	require.Equal(t, 80, cfg.ResearchMaxLineRunes)
	require.Equal(t, 1, cfg.ResearchMaxCompressionRatio)
	require.Equal(t, []string{"github.com/acme", "*.example.org/org"}, cfg.ResearchRepoAllowlist)
	require.Equal(t, customUpload, cfg.ResearchUploadTmpDir)

	t.Setenv("PWNIX_RESEARCH_MAX_ARCHIVE_MB", "512")
	t.Setenv("PWNIX_RESEARCH_MAX_EXTRACTED_MB", "1024")
	t.Setenv("PWNIX_RESEARCH_MAX_FILES", "20000")
	t.Setenv("PWNIX_RESEARCH_MAX_FILE_BYTES", fmt.Sprintf("%d", 16<<20))
	t.Setenv("PWNIX_RESEARCH_MAX_PATH_LEN", "4096")
	t.Setenv("PWNIX_RESEARCH_MAX_LINE_RUNES", "10000")
	t.Setenv("PWNIX_RESEARCH_MAX_COMPRESSION_RATIO", "1000")
	t.Setenv("PWNIX_RESEARCH_REPO_ALLOWLIST", "")
	t.Setenv("PWNIX_RESEARCH_UPLOAD_TMP_DIR", filepath.Join("relative", "uploads"))
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, int64(512<<20), cfg.ResearchMaxArchiveBytes)
	require.Equal(t, int64(1024<<20), cfg.ResearchMaxExtractedBytes)
	require.Equal(t, 20000, cfg.ResearchMaxFiles)
	require.Equal(t, int64(16<<20), cfg.ResearchMaxFileBytes)
	require.Equal(t, 4096, cfg.ResearchMaxPathLen)
	require.Equal(t, 10000, cfg.ResearchMaxLineRunes)
	require.Equal(t, 1000, cfg.ResearchMaxCompressionRatio)
	require.Empty(t, cfg.ResearchRepoAllowlist)
	require.True(t, filepath.IsAbs(cfg.ResearchUploadTmpDir))
	require.True(t, strings.HasSuffix(cfg.ResearchUploadTmpDir, filepath.Join("relative", "uploads")))
}

func TestResearchConfigStrictValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	clearResearchConfigEnv(t)

	invalid := []struct {
		key   string
		value string
	}{
		{"PWNIX_RESEARCH_MAX_ARCHIVE_MB", "0"},
		{"PWNIX_RESEARCH_MAX_ARCHIVE_MB", "513"},
		{"PWNIX_RESEARCH_MAX_ARCHIVE_MB", "abc"},
		{"PWNIX_RESEARCH_MAX_EXTRACTED_MB", "0"},
		{"PWNIX_RESEARCH_MAX_EXTRACTED_MB", "1025"},
		{"PWNIX_RESEARCH_MAX_EXTRACTED_MB", "1.5"},
		{"PWNIX_RESEARCH_MAX_FILES", "0"},
		{"PWNIX_RESEARCH_MAX_FILES", "20001"},
		{"PWNIX_RESEARCH_MAX_FILES", "abc"},
		{"PWNIX_RESEARCH_MAX_FILE_BYTES", "65535"},
		{"PWNIX_RESEARCH_MAX_FILE_BYTES", fmt.Sprintf("%d", (16<<20)+1)},
		{"PWNIX_RESEARCH_MAX_FILE_BYTES", "abc"},
		{"PWNIX_RESEARCH_MAX_PATH_LEN", "0"},
		{"PWNIX_RESEARCH_MAX_PATH_LEN", "4097"},
		{"PWNIX_RESEARCH_MAX_PATH_LEN", "abc"},
		{"PWNIX_RESEARCH_MAX_LINE_RUNES", "0"},
		{"PWNIX_RESEARCH_MAX_LINE_RUNES", "10001"},
		{"PWNIX_RESEARCH_MAX_LINE_RUNES", "abc"},
		{"PWNIX_RESEARCH_MAX_COMPRESSION_RATIO", "0"},
		{"PWNIX_RESEARCH_MAX_COMPRESSION_RATIO", "1001"},
		{"PWNIX_RESEARCH_MAX_COMPRESSION_RATIO", "abc"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "github.com,,example.org"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "http://github.com/acme"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "user@github.com/acme"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "github.com/acme?x=1"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "github.com/../acme"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "github.com/a//b"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "*."},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "*"},
		{"PWNIX_RESEARCH_REPO_ALLOWLIST", "github.com/acme\\evil"},
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clearResearchConfigEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

func TestValidatePinnedImageRefDigestAndTagRegression(t *testing.T) {
	digest := strings.Repeat("a", 64)
	valid := []string{
		"golang:1.26",
		"pwnix-build-go:local",
		"localhost:5000/repo:tag",
		"golang@sha256:" + digest,
		"golang:1.26@sha256:" + digest,
		"localhost:5000/repo@sha256:" + digest,
	}
	for _, ref := range valid {
		require.NoError(t, ValidatePinnedImageRef(ref), ref)
	}
	invalid := []string{
		"golang",
		"golang:",
		"golang:latest",
		"golang:latest@sha256:" + digest,
		"golang:-bad@sha256:" + digest,
		"golang:@sha256:" + digest,
		"golang@foo@sha256:" + digest,
		"golang:1.26@sha256:" + strings.Repeat("A", 64),
		"golang@sha256:" + strings.Repeat("a", 63),
		"golang@sha256:" + digest + "@extra",
		"golang:bad:tag@sha256:" + digest,
		"localhost:5000/repo:latest@sha256:" + digest,
	}
	for _, ref := range invalid {
		require.Error(t, ValidatePinnedImageRef(ref), ref)
	}
}

func TestResearchBuildConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	clearResearchConfigEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	require.False(t, cfg.ResearchEnableBuild)
	require.Empty(t, cfg.BuildImageC)
	require.Empty(t, cfg.BuildImageGO)
	require.Empty(t, cfg.BuildImagePY)
	require.Equal(t, 120*time.Second, cfg.ResearchBuildTimeout)
	require.Equal(t, "none", cfg.ResearchSandboxNetwork)

	for _, raw := range []string{"1", "true", "TRUE"} {
		t.Setenv("PWNIX_RESEARCH_ENABLE_BUILD", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.True(t, cfg.ResearchEnableBuild, raw)
	}
	for _, raw := range []string{"0", "false", "FALSE", ""} {
		t.Setenv("PWNIX_RESEARCH_ENABLE_BUILD", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.False(t, cfg.ResearchEnableBuild, raw)
	}

	imgC := "gcc@sha256:" + strings.Repeat("a", 64)
	imgGo := "pwnix-build-go:local"
	imgPy := "python@sha256:" + strings.Repeat("b", 64)
	t.Setenv("PWNIX_BUILD_IMAGE_C", imgC)
	t.Setenv("PWNIX_BUILD_IMAGE_GO", imgGo)
	t.Setenv("PWNIX_BUILD_IMAGE_PY", imgPy)
	t.Setenv("PWNIX_RESEARCH_BUILD_TIMEOUT", "5m")
	t.Setenv("PWNIX_RESEARCH_SANDBOX_NETWORK", "internal-mirror")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, imgC, cfg.BuildImageC)
	require.Equal(t, imgGo, cfg.BuildImageGO)
	require.Equal(t, imgPy, cfg.BuildImagePY)
	require.Equal(t, 5*time.Minute, cfg.ResearchBuildTimeout)
	require.Equal(t, "internal-mirror", cfg.ResearchSandboxNetwork)

	t.Setenv("PWNIX_RESEARCH_BUILD_TIMEOUT", "1s")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, time.Second, cfg.ResearchBuildTimeout)
	t.Setenv("PWNIX_RESEARCH_BUILD_TIMEOUT", "600s")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 600*time.Second, cfg.ResearchBuildTimeout)

	t.Setenv("PWNIX_RESEARCH_SANDBOX_NETWORK", "none")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, "none", cfg.ResearchSandboxNetwork)

	invalid := []struct {
		key   string
		value string
	}{
		{"PWNIX_RESEARCH_ENABLE_BUILD", "yes"},
		{"PWNIX_RESEARCH_ENABLE_BUILD", "2"},
		{"PWNIX_RESEARCH_BUILD_TIMEOUT", "0"},
		{"PWNIX_RESEARCH_BUILD_TIMEOUT", "0s"},
		{"PWNIX_RESEARCH_BUILD_TIMEOUT", "-1s"},
		{"PWNIX_RESEARCH_BUILD_TIMEOUT", "500ms"},
		{"PWNIX_RESEARCH_BUILD_TIMEOUT", "601s"},
		{"PWNIX_RESEARCH_BUILD_TIMEOUT", "abc"},
		{"PWNIX_RESEARCH_SANDBOX_NETWORK", "bridge"},
		{"PWNIX_RESEARCH_SANDBOX_NETWORK", "host"},
		{"PWNIX_RESEARCH_SANDBOX_NETWORK", "internal"},
		{"PWNIX_RESEARCH_SANDBOX_NETWORK", "default"},
		{"PWNIX_BUILD_IMAGE_C", "bad ref"},
		{"PWNIX_BUILD_IMAGE_C", "http://127.0.0.1:8080"},
		{"PWNIX_BUILD_IMAGE_C", "gcc:latest"},
		{"PWNIX_BUILD_IMAGE_C", "gcc@sha256:short"},
		{"PWNIX_BUILD_IMAGE_C", "-gcc:local"},
		{"PWNIX_BUILD_IMAGE_C", "gcc@sha256:" + strings.Repeat("A", 64)},
		{"PWNIX_BUILD_IMAGE_C", "golang"},
		{"PWNIX_BUILD_IMAGE_C", "golang:"},
		{"PWNIX_BUILD_IMAGE_C", "gcc@sha256:" + strings.Repeat("a", 63)},
		{"PWNIX_BUILD_IMAGE_C", "golang:-bad@sha256:" + strings.Repeat("a", 64)},
		{"PWNIX_BUILD_IMAGE_C", "golang:@sha256:" + strings.Repeat("a", 64)},
		{"PWNIX_BUILD_IMAGE_C", "golang@foo@sha256:" + strings.Repeat("a", 64)},
		{"PWNIX_BUILD_IMAGE_GO", "golang:latest"},
		{"PWNIX_BUILD_IMAGE_GO", "golang@sha256:nothex"},
		{"PWNIX_BUILD_IMAGE_PY", "python:latest"},
		{"PWNIX_BUILD_IMAGE_PY", "python image:tag"},
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clearResearchConfigEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

func TestResearchFuzzConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	clearResearchConfigEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	require.False(t, cfg.ResearchEnableFuzz)
	require.Equal(t, 600, cfg.ResearchFuzzBudgetSeconds)
	require.Equal(t, 100, cfg.ResearchMaxCrashes)
	require.Equal(t, int64(1<<20), cfg.ResearchMaxFuzzInputBytes)
	require.Empty(t, cfg.FuzzImageGO)
	require.Empty(t, cfg.FuzzImageC)
	require.Empty(t, cfg.FuzzImagePY)
	require.Empty(t, cfg.FuzzImageJS)
	require.Empty(t, cfg.FuzzImageJAVA)

	for _, raw := range []string{"1", "true", "TRUE"} {
		t.Setenv("PWNIX_RESEARCH_ENABLE_FUZZ", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.True(t, cfg.ResearchEnableFuzz, raw)
	}
	for _, raw := range []string{"0", "false", "FALSE", ""} {
		t.Setenv("PWNIX_RESEARCH_ENABLE_FUZZ", raw)
		cfg, err = Load()
		require.NoError(t, err, raw)
		require.False(t, cfg.ResearchEnableFuzz, raw)
	}

	imgGo := "golang@sha256:" + strings.Repeat("a", 64)
	imgC := "pwnix-fuzz-c:local"
	imgPy := "python@sha256:" + strings.Repeat("b", 64)
	imgJS := "pwnix-fuzz-js@sha256:" + strings.Repeat("c", 64)
	imgJava := "pwnix-fuzz-java:local"
	t.Setenv("PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", "3600")
	t.Setenv("PWNIX_RESEARCH_MAX_CRASHES", "100")
	t.Setenv("PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES", fmt.Sprintf("%d", 1<<20))
	t.Setenv("PWNIX_FUZZ_IMAGE_GO", imgGo)
	t.Setenv("PWNIX_FUZZ_IMAGE_C", imgC)
	t.Setenv("PWNIX_FUZZ_IMAGE_PY", imgPy)
	t.Setenv("PWNIX_FUZZ_IMAGE_JS", imgJS)
	t.Setenv("PWNIX_FUZZ_IMAGE_JAVA", imgJava)
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 3600, cfg.ResearchFuzzBudgetSeconds)
	require.Equal(t, 100, cfg.ResearchMaxCrashes)
	require.Equal(t, int64(1<<20), cfg.ResearchMaxFuzzInputBytes)
	require.Equal(t, imgGo, cfg.FuzzImageGO)
	require.Equal(t, imgC, cfg.FuzzImageC)
	require.Equal(t, imgPy, cfg.FuzzImagePY)
	require.Equal(t, imgJS, cfg.FuzzImageJS)
	require.Equal(t, imgJava, cfg.FuzzImageJAVA)

	t.Setenv("PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", "1")
	t.Setenv("PWNIX_RESEARCH_MAX_CRASHES", "1")
	t.Setenv("PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES", "1")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 1, cfg.ResearchFuzzBudgetSeconds)
	require.Equal(t, 1, cfg.ResearchMaxCrashes)
	require.Equal(t, int64(1), cfg.ResearchMaxFuzzInputBytes)

	invalid := []struct {
		key   string
		value string
	}{
		{"PWNIX_RESEARCH_ENABLE_FUZZ", "yes"},
		{"PWNIX_RESEARCH_ENABLE_FUZZ", "2"},
		{"PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", "0"},
		{"PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", "3601"},
		{"PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", "abc"},
		{"PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", "1.5"},
		{"PWNIX_RESEARCH_MAX_CRASHES", "0"},
		{"PWNIX_RESEARCH_MAX_CRASHES", "101"},
		{"PWNIX_RESEARCH_MAX_CRASHES", "abc"},
		{"PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES", "0"},
		{"PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES", fmt.Sprintf("%d", (1<<20)+1)},
		{"PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES", "abc"},
	}
	for _, key := range []string{"PWNIX_FUZZ_IMAGE_GO", "PWNIX_FUZZ_IMAGE_C", "PWNIX_FUZZ_IMAGE_PY", "PWNIX_FUZZ_IMAGE_JS", "PWNIX_FUZZ_IMAGE_JAVA"} {
		for _, value := range []string{
			"bad ref", "http://127.0.0.1:8080", "fuzz:latest", "fuzz",
			"fuzz@sha256:short", "-fuzz:local", "fuzz@sha256:" + strings.Repeat("A", 64),
		} {
			invalid = append(invalid, struct {
				key   string
				value string
			}{key, value})
		}
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clearResearchConfigEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

func TestResearchPatchPackDirsConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	clearResearchConfigEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	require.Empty(t, cfg.ResearchPatchPackDirs)

	packA := filepath.Join(dir, "patch-packs", "a")
	packB := filepath.Join(dir, "patch-packs", "b")
	t.Setenv("PWNIX_RESEARCH_PATCH_PACK_DIRS", " "+packA+" : "+packB+" ")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, []string{packA, packB}, cfg.ResearchPatchPackDirs)

	// Duplicate entries collapse deterministically.
	t.Setenv("PWNIX_RESEARCH_PATCH_PACK_DIRS", packA+":"+packB+":"+packA)
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, []string{packA, packB}, cfg.ResearchPatchPackDirs)

	for _, bad := range []string{
		"relative/packs",
		packA + ":/etc/../packs",
		"/tmp/pack\tevil",
	} {
		t.Setenv("PWNIX_RESEARCH_PATCH_PACK_DIRS", bad)
		_, err := Load()
		require.Error(t, err, bad)
	}
}

func TestOASTConfigDefaultsValidationAndCallbackPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	clearResearchConfigEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	require.False(t, cfg.ResearchEnableOAST)
	require.Empty(t, cfg.InteractshImage)
	require.Empty(t, cfg.OASTDomain)
	require.Equal(t, "operator_tunnel", cfg.OASTCallbackMode)
	require.Equal(t, 5*time.Second, cfg.OASTPollInterval)
	require.Equal(t, 60*time.Minute, cfg.OASTTTL)

	img := "projectdiscovery/interactsh-server@sha256:" + strings.Repeat("a", 64)
	t.Setenv("PWNIX_RESEARCH_ENABLE_OAST", "true")
	t.Setenv("PWNIX_INTERACTSH_IMAGE", img)
	t.Setenv("PWNIX_OAST_DOMAIN", "oast.lab.test")
	t.Setenv("PWNIX_OAST_CALLBACK_MODE", "operator_tunnel")
	t.Setenv("PWNIX_OAST_POLL_INTERVAL", "2s")
	t.Setenv("PWNIX_OAST_TTL", "30m")
	cfg, err = Load()
	require.NoError(t, err)
	require.True(t, cfg.ResearchEnableOAST)
	require.Equal(t, img, cfg.InteractshImage)
	require.Equal(t, "oast.lab.test", cfg.OASTDomain)
	require.Equal(t, "operator_tunnel", cfg.OASTCallbackMode)
	require.Equal(t, 2*time.Second, cfg.OASTPollInterval)
	require.Equal(t, 30*time.Minute, cfg.OASTTTL)

	// Boundary values remain valid and bounded.
	t.Setenv("PWNIX_OAST_POLL_INTERVAL", "1s")
	t.Setenv("PWNIX_OAST_TTL", "1s")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, time.Second, cfg.OASTPollInterval)
	require.Equal(t, time.Second, cfg.OASTTTL)
	t.Setenv("PWNIX_OAST_POLL_INTERVAL", "5m")
	t.Setenv("PWNIX_OAST_TTL", "4h")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 5*time.Minute, cfg.OASTPollInterval)
	require.Equal(t, 4*time.Hour, cfg.OASTTTL)

	invalid := []struct {
		key   string
		value string
	}{
		{"PWNIX_RESEARCH_ENABLE_OAST", "yes"},
		{"PWNIX_RESEARCH_ENABLE_OAST", "2"},
		{"PWNIX_INTERACTSH_IMAGE", "bad ref"},
		{"PWNIX_INTERACTSH_IMAGE", "interactsh:latest"},
		{"PWNIX_INTERACTSH_IMAGE", "interactsh@sha256:short"},
		{"PWNIX_INTERACTSH_IMAGE", "interactsh@sha256:" + strings.Repeat("A", 64)},
		{"PWNIX_INTERACTSH_IMAGE", "https://registry/interactsh:1"},
		{"PWNIX_OAST_DOMAIN", "https://oast.example.com"},
		{"PWNIX_OAST_DOMAIN", "oast.example.com/path"},
		{"PWNIX_OAST_DOMAIN", "oast.example.com:443"},
		{"PWNIX_OAST_DOMAIN", "*.oast.example.com"},
		{"PWNIX_OAST_DOMAIN", "Oast.Example.COM"},
		{"PWNIX_OAST_DOMAIN", "localhost"},
		{"PWNIX_OAST_DOMAIN", "oast.local"},
		{"PWNIX_OAST_DOMAIN", "oast.internal"},
		{"PWNIX_OAST_DOMAIN", "metadata.google.internal"},
		{"PWNIX_OAST_DOMAIN", "127.0.0.1"},
		{"PWNIX_OAST_DOMAIN", "169.254.169.254"},
		{"PWNIX_OAST_DOMAIN", "10.0.0.5"},
		{"PWNIX_OAST_DOMAIN", "example.com."},
		{"PWNIX_OAST_DOMAIN", "bad_label.example.com"},
		{"PWNIX_OAST_DOMAIN", strings.Repeat("a", 64) + ".example.com"},
		{"PWNIX_OAST_DOMAIN", strings.Repeat("a.", 127) + "com"},
		{"PWNIX_OAST_CALLBACK_MODE", "host_port"},
		{"PWNIX_OAST_CALLBACK_MODE", "operator-proxy"},
		{"PWNIX_OAST_POLL_INTERVAL", "0"},
		{"PWNIX_OAST_POLL_INTERVAL", "0s"},
		{"PWNIX_OAST_POLL_INTERVAL", "-1s"},
		{"PWNIX_OAST_POLL_INTERVAL", "500ms"},
		{"PWNIX_OAST_POLL_INTERVAL", "5m1s"},
		{"PWNIX_OAST_POLL_INTERVAL", "abc"},
		{"PWNIX_OAST_TTL", "0"},
		{"PWNIX_OAST_TTL", "0s"},
		{"PWNIX_OAST_TTL", "-1s"},
		{"PWNIX_OAST_TTL", "4h1s"},
		{"PWNIX_OAST_TTL", "abc"},
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clearResearchConfigEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}
}

func TestNotifyConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	baseEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
		t.Setenv("PWNIX_PUBLIC_BASE_URL", "")
		t.Setenv("PWNIX_TELEGRAM_API_BASE", "")
		t.Setenv("PWNIX_ENV", "")
		t.Setenv("PWNIX_TEST_MODE", "")
		t.Setenv("PWNIX_DEPLOYMENT_MODE", "")
		t.Setenv("PWNIX_V3_TELEGRAM_BOT_TOKEN", "")
		t.Setenv("PWNIX_V3_TELEGRAM_CHAT_ID", "")
	}

	t.Run("defaults", func(t *testing.T) {
		baseEnv(t)
		cfg, err := Load()
		require.NoError(t, err)
		require.Empty(t, cfg.PublicBaseURL)
		require.Equal(t, notify.DefaultTelegramBaseURL, cfg.TelegramAPIBase)
		require.Equal(t, "https://api.telegram.org", cfg.TelegramAPIBase)
		require.Equal(t, domain.SeverityLow, DefaultNotifyMinSeverity)
		require.Equal(t, domain.DefaultNotifyOnJSON, DefaultNotifyOnJSON)
		require.Equal(t, 10*time.Second, DefaultNotifyHTTPTimeout)
	})

	t.Run("public base URL valid", func(t *testing.T) {
		for _, raw := range []string{
			"https://pwnix.example",
			"https://pwnix.example/base/",
			"http://127.0.0.1:8787",
			"http://localhost:8787/ui",
		} {
			baseEnv(t)
			t.Setenv("PWNIX_PUBLIC_BASE_URL", raw)
			cfg, err := Load()
			require.NoError(t, err, raw)
			require.Equal(t, raw, cfg.PublicBaseURL, raw)
		}
	})

	t.Run("public base URL invalid", func(t *testing.T) {
		for _, raw := range []string{
			"ftp://pwnix.example",
			"javascript:alert(1)",
			"https://user:pass@pwnix.example",
			"https://pwnix.example/?x=1",
			"https://pwnix.example/#frag",
			"https://pwnix.example/../admin",
			"https://pwnix.example/%2e%2e/admin",
			"https://bad host",
			"https://pwnix.example/with space",
			"//pwnix.example",
			"not-a-url",
		} {
			baseEnv(t)
			t.Setenv("PWNIX_PUBLIC_BASE_URL", raw)
			_, err := Load()
			require.Error(t, err, raw)
			require.Contains(t, err.Error(), "PWNIX_PUBLIC_BASE_URL")
		}
	})

	t.Run("telegram base default allowlist", func(t *testing.T) {
		for _, raw := range []string{
			"",
			"https://api.telegram.org",
			"https://api.telegram.org/",
			"https://api.telegram.org:443",
		} {
			baseEnv(t)
			t.Setenv("PWNIX_TELEGRAM_API_BASE", raw)
			cfg, err := Load()
			require.NoError(t, err, raw)
			want := raw
			if want == "" {
				want = notify.DefaultTelegramBaseURL
			}
			require.Equal(t, want, cfg.TelegramAPIBase, raw)
		}
	})

	t.Run("telegram base loopback rejected outside test or lab", func(t *testing.T) {
		for _, raw := range []string{
			"http://127.0.0.1:18081",
			"https://localhost:18081",
		} {
			baseEnv(t)
			t.Setenv("PWNIX_TELEGRAM_API_BASE", raw)
			_, err := Load()
			require.Error(t, err, raw)
			require.Contains(t, err.Error(), "PWNIX_TELEGRAM_API_BASE")

			baseEnv(t)
			t.Setenv("PWNIX_ENV", "production")
			t.Setenv("PWNIX_TEST_MODE", "1")
			t.Setenv("PWNIX_TELEGRAM_API_BASE", raw)
			_, err = Load()
			require.Error(t, err, raw)
			require.Contains(t, err.Error(), "PWNIX_TELEGRAM_API_BASE")

			baseEnv(t)
			t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
			t.Setenv("PWNIX_ENV", "test")
			t.Setenv("PWNIX_TELEGRAM_API_BASE", raw)
			_, err = Load()
			require.Error(t, err, raw)
			require.Contains(t, err.Error(), "PWNIX_TELEGRAM_API_BASE")
		}
	})

	t.Run("telegram base loopback allowed in test or lab", func(t *testing.T) {
		for _, raw := range []string{
			"http://127.0.0.1:18081",
			"http://localhost:18081",
			"https://127.0.0.1:18081",
		} {
			for _, testEnv := range []struct {
				key, value string
			}{
				{"PWNIX_ENV", "test"},
				{"PWNIX_ENV", "lab"},
				{"PWNIX_TEST_MODE", "1"},
				{"PWNIX_TEST_MODE", "true"},
			} {
				baseEnv(t)
				t.Setenv(testEnv.key, testEnv.value)
				t.Setenv("PWNIX_TELEGRAM_API_BASE", raw)
				cfg, err := Load()
				require.NoError(t, err, raw+" "+testEnv.key+"="+testEnv.value)
				require.Equal(t, raw, cfg.TelegramAPIBase)
			}
		}
	})

	t.Run("telegram base rejects unsafe URLs even in test mode", func(t *testing.T) {
		for _, raw := range []string{
			"http://api.telegram.org",
			"https://evil.example",
			"https://api.telegram.org:8443",
			"https://api.telegram.org/path",
			"https://api.telegram.org/?x=1",
			"https://api.telegram.org/#frag",
			"https://user:pass@api.telegram.org",
			"http://user:pass@127.0.0.1:18081",
			"http://127.0.0.1:18081/path",
			"http://127.0.0.1:18081?x=1",
			"http://127.0.0.1:18081#frag",
			"http://127.0.0.1:18081/../x",
			"ftp://127.0.0.1:18081",
			"http://10.0.0.5:18081",
			"http://169.254.169.254",
			"http://bad host",
		} {
			baseEnv(t)
			t.Setenv("PWNIX_ENV", "test")
			t.Setenv("PWNIX_TELEGRAM_API_BASE", raw)
			_, err := Load()
			require.Error(t, err, raw)
			require.Contains(t, err.Error(), "PWNIX_TELEGRAM_API_BASE")
		}
	})

	t.Run("telegram test mode env must be boolean", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("PWNIX_TEST_MODE", "maybe")
		t.Setenv("PWNIX_TELEGRAM_API_BASE", "http://127.0.0.1:18081")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_TEST_MODE")
	})
}

func TestLoadSigmaConfigFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))

	// Defaults: all Sigma config empty, fetch/ingest fail closed.
	t.Setenv("PWNIX_SIGMA_PACKS_DIR", "")
	t.Setenv("PWNIX_SIGMA_ARCHIVE_URL", "")
	t.Setenv("PWNIX_SIGMA_ARCHIVE_SHA256", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Empty(t, cfg.SigmaPacksDir)
	require.Empty(t, cfg.SigmaArchiveURL)
	require.Empty(t, cfg.SigmaArchiveSHA256)

	// Valid overrides are accepted; SHA-256 is lowercased.
	packs := filepath.Join(dir, "sigma")
	sha := "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
	t.Setenv("PWNIX_SIGMA_PACKS_DIR", packs)
	t.Setenv("PWNIX_SIGMA_ARCHIVE_URL", "https://github.com/SigmaHQ/sigma/archive/refs/tags/r2026-12-01.tar.gz")
	t.Setenv("PWNIX_SIGMA_ARCHIVE_SHA256", sha)
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, packs, cfg.SigmaPacksDir)
	require.Equal(t, "https://github.com/SigmaHQ/sigma/archive/refs/tags/r2026-12-01.tar.gz", cfg.SigmaArchiveURL)
	require.Equal(t, strings.ToLower(sha), cfg.SigmaArchiveSHA256)

	// A relative packs dir is rejected.
	t.Setenv("PWNIX_SIGMA_PACKS_DIR", "relative/sigma")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_SIGMA_PACKS_DIR must be an absolute path")

	// A malformed SHA-256 is rejected.
	t.Setenv("PWNIX_SIGMA_PACKS_DIR", packs)
	t.Setenv("PWNIX_SIGMA_ARCHIVE_SHA256", "not-a-digest")
	_, err = Load()
	require.Error(t, err)
	require.Contains(t, err.Error(), "PWNIX_SIGMA_ARCHIVE_SHA256")
}
