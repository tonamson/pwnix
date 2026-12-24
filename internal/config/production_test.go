package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProductionModeRejectsUnsafeConfig(t *testing.T) {
	cases := []Config{
		{DeploymentMode: DeploymentProduction},
		{DeploymentMode: DeploymentProduction, SingleOperatorAck: true, AllowInsecureLabEndpoints: true},
		{DeploymentMode: DeploymentProduction, SingleOperatorAck: true, LogLevel: "debug"},
		{DeploymentMode: DeploymentProduction, SingleOperatorAck: true, HTTPAddr: "0.0.0.0:8787"},
	}
	for i, c := range cases {
		if err := c.ValidateProduction(); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestProductionModeRejectsUnknownModeAndMalformedAddr(t *testing.T) {
	for _, c := range []Config{
		{DeploymentMode: DeploymentMode("staging"), SingleOperatorAck: true, LogLevel: "info", HTTPAddr: "127.0.0.1:8787"},
		{DeploymentMode: DeploymentProduction, SingleOperatorAck: true, LogLevel: "info", HTTPAddr: "not-an-addr"},
		{DeploymentMode: DeploymentProduction, SingleOperatorAck: true, LogLevel: "trace", HTTPAddr: "127.0.0.1:8787"},
	} {
		require.Error(t, c.ValidateProduction(), "%+v", c)
	}
}

func TestProductionModeValidConfigAndTLSBound(t *testing.T) {
	base := Config{
		DeploymentMode:    DeploymentProduction,
		SingleOperatorAck: true,
		LogLevel:          "info",
		HTTPAddr:          "127.0.0.1:8787",
	}
	require.NoError(t, base.ValidateProduction())

	withTLS := base
	withTLS.HTTPAddr = "0.0.0.0:8787"
	withTLS.TLSTerminated = true
	require.NoError(t, withTLS.ValidateProduction())

	// Empty LogLevel and HTTPAddr use safe local defaults.
	minimal := Config{DeploymentMode: DeploymentProduction, SingleOperatorAck: true}
	require.NoError(t, minimal.ValidateProduction())
}

func TestLocalModeBehaviorUnchanged(t *testing.T) {
	for _, c := range []Config{
		{},
		{DeploymentMode: DeploymentLocal},
		{DeploymentMode: DeploymentLocal, AllowInsecureLabEndpoints: true, LogLevel: "debug", HTTPAddr: "0.0.0.0:8787"},
	} {
		require.NoError(t, c.ValidateProduction())
	}
}

func TestProductionModeRejectsInsecureSecretFilesAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "master.key")
	require.NoError(t, os.WriteFile(key, make([]byte, 32), 0o644))
	token := filepath.Join(dir, "auth.token")
	require.NoError(t, os.WriteFile(token, []byte("token-value"), 0o600))

	cfg := Config{
		DeploymentMode:    DeploymentProduction,
		SingleOperatorAck: true,
		LogLevel:          "info",
		HTTPAddr:          "127.0.0.1:8787",
		DataDir:           dir,
		MasterKeyPath:     key,
		AuthTokenPath:     token,
	}
	err := cfg.ValidateProduction()
	require.Error(t, err)
	require.NotContains(t, err.Error(), dir)
	require.NotContains(t, err.Error(), string(make([]byte, 32)))

	// World-readable token file is rejected too.
	require.NoError(t, os.Chmod(key, 0o600))
	require.NoError(t, os.Chmod(token, 0o605))
	require.Error(t, cfg.ValidateProduction())

	// Symlinked master key/token paths are rejected.
	realDir := t.TempDir()
	realKey := filepath.Join(realDir, "real.key")
	require.NoError(t, os.WriteFile(realKey, make([]byte, 32), 0o600))
	linkKey := filepath.Join(dir, "linked.key")
	require.NoError(t, os.Symlink(realKey, linkKey))
	cfg.AuthTokenPath = filepath.Join(realDir, "missing.token")
	cfg.MasterKeyPath = linkKey
	require.Error(t, cfg.ValidateProduction())

	// Backup files readable by group/other are rejected.
	require.NoError(t, os.Chmod(key, 0o600))
	cfg.MasterKeyPath = key
	backupDir := filepath.Join(dir, "backups")
	require.NoError(t, os.MkdirAll(backupDir, 0o700))
	backupFile := filepath.Join(backupDir, "backup.rtbak")
	require.NoError(t, os.WriteFile(backupFile, []byte("ciphertext"), 0o640))
	err = cfg.ValidateProduction()
	require.Error(t, err)
	require.NotContains(t, err.Error(), backupFile)
}

func TestLoadProductionConfigValidation(t *testing.T) {
	baseEnv := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		t.Setenv("PWNIX_DATA_DIR", dir)
		t.Setenv("PWNIX_DEPLOYMENT_MODE", "production")
		t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "1")
		t.Setenv("PWNIX_TLS_TERMINATED", "0")
		t.Setenv("PWNIX_HTTP_ADDR", "127.0.0.1:8787")
		t.Setenv("PWNIX_LOG_LEVEL", "info")
		t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "0")
		t.Setenv("PWNIX_READY_PATH", "")
		t.Setenv("PWNIX_SHUTDOWN_TIMEOUT", "")
		t.Setenv("PWNIX_HTTP_SHUTDOWN_TIMEOUT", "")
		return dir
	}

	t.Run("valid production env", func(t *testing.T) {
		dir := baseEnv(t)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "master.key"), make([]byte, 32), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "auth.token"), []byte("token-value"), 0o600))
		cfg, err := Load()
		require.NoError(t, err)
		require.Equal(t, DeploymentProduction, cfg.DeploymentMode)
		require.True(t, cfg.SingleOperatorAck)
		require.Equal(t, filepath.Join(dir, "rtw.ready"), cfg.ReadyPath)
		require.Equal(t, DefaultShutdownTimeout, cfg.ShutdownTimeout)
		require.Equal(t, DefaultHTTPShutdownTimeout, cfg.HTTPShutdownTimeout)
		require.Equal(t, 45*time.Second, cfg.ShutdownTimeout)
		require.Equal(t, 10*time.Second, cfg.HTTPShutdownTimeout)
	})

	t.Run("missing ack rejected", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "0")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_SINGLE_OPERATOR_ACK")
	})

	t.Run("debug logging rejected", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("PWNIX_LOG_LEVEL", "debug")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "log level")
	})

	t.Run("non-loopback without tls ack rejected", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("PWNIX_HTTP_ADDR", "0.0.0.0:8787")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "TLS")
	})

	t.Run("non-loopback with tls ack accepted", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("PWNIX_TLS_TERMINATED", "1")
		t.Setenv("PWNIX_HTTP_ADDR", "0.0.0.0:8787")
		_, err := Load()
		require.NoError(t, err)
	})

	t.Run("unsafe lab endpoints rejected", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "1")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS")
	})
}

func TestLoadNewEnvValidationAndDefaults(t *testing.T) {
	clear := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		t.Setenv("PWNIX_DATA_DIR", dir)
		t.Setenv("PWNIX_DEPLOYMENT_MODE", "")
		t.Setenv("PWNIX_SINGLE_OPERATOR_ACK", "")
		t.Setenv("PWNIX_TLS_TERMINATED", "")
		t.Setenv("PWNIX_READY_PATH", "")
		t.Setenv("PWNIX_SHUTDOWN_TIMEOUT", "")
		t.Setenv("PWNIX_HTTP_SHUTDOWN_TIMEOUT", "")
		return dir
	}

	t.Run("local defaults", func(t *testing.T) {
		dir := clear(t)
		cfg, err := Load()
		require.NoError(t, err)
		require.Equal(t, DeploymentLocal, cfg.DeploymentMode)
		require.False(t, cfg.SingleOperatorAck)
		require.False(t, cfg.TLSTerminated)
		require.Equal(t, filepath.Join(dir, "rtw.ready"), cfg.ReadyPath)
		require.Equal(t, 45*time.Second, cfg.ShutdownTimeout)
		require.Equal(t, 10*time.Second, cfg.HTTPShutdownTimeout)
	})

	t.Run("custom values", func(t *testing.T) {
		dir := clear(t)
		ready := filepath.Join(dir, "worker.ready")
		t.Setenv("PWNIX_READY_PATH", ready)
		t.Setenv("PWNIX_SHUTDOWN_TIMEOUT", "90s")
		t.Setenv("PWNIX_HTTP_SHUTDOWN_TIMEOUT", "15s")
		cfg, err := Load()
		require.NoError(t, err)
		require.Equal(t, ready, cfg.ReadyPath)
		require.Equal(t, 90*time.Second, cfg.ShutdownTimeout)
		require.Equal(t, 15*time.Second, cfg.HTTPShutdownTimeout)
	})

	invalid := []struct{ key, value string }{
		{"PWNIX_DEPLOYMENT_MODE", "staging"},
		{"PWNIX_SINGLE_OPERATOR_ACK", "maybe"},
		{"PWNIX_TLS_TERMINATED", "maybe"},
		{"PWNIX_SHUTDOWN_TIMEOUT", "0s"},
		{"PWNIX_SHUTDOWN_TIMEOUT", "-1s"},
		{"PWNIX_SHUTDOWN_TIMEOUT", "not-a-duration"},
		{"PWNIX_HTTP_SHUTDOWN_TIMEOUT", "0"},
		{"PWNIX_HTTP_SHUTDOWN_TIMEOUT", "abc"},
	}
	for _, tc := range invalid {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			clear(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.key)
		})
	}

	t.Run("ready path rejects control characters", func(t *testing.T) {
		clear(t)
		t.Setenv("PWNIX_READY_PATH", "bad\npath")
		_, err := Load()
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_READY_PATH")
	})

	t.Run("local unsafe settings still load", func(t *testing.T) {
		clear(t)
		t.Setenv("PWNIX_LOG_LEVEL", "debug")
		t.Setenv("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", "1")
		t.Setenv("PWNIX_HTTP_ADDR", "0.0.0.0:8787")
		cfg, err := Load()
		require.NoError(t, err)
		require.Equal(t, DeploymentLocal, cfg.DeploymentMode)
		require.True(t, cfg.AllowInsecureLabEndpoints)
		require.Equal(t, "debug", cfg.LogLevel)
	})
}

func TestProductionSettingsExposeConfigValues(t *testing.T) {
	cfg := Config{
		SingleOperatorAck:   true,
		TLSTerminated:       true,
		ReadyPath:           "/data/rtw.ready",
		ShutdownTimeout:     45 * time.Second,
		HTTPShutdownTimeout: 10 * time.Second,
	}
	ps := cfg.ProductionSettings()
	require.True(t, ps.SingleOperatorAck)
	require.True(t, ps.TLSTerminated)
	require.Equal(t, "/data/rtw.ready", ps.ReadyPath)
	require.Equal(t, 45*time.Second, ps.ShutdownTimeout)
	require.Equal(t, 10*time.Second, ps.HTTPShutdownTimeout)
	if strings.Contains(ps.ReadyPath, "SECRET") {
		t.Fatal("unexpected secret")
	}
}
