package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLoadServiceTTLAndHealthIntervalDefaults(t *testing.T) {
	t.Setenv("PWNIX_SERVICE_TTL", "")
	t.Setenv("PWNIX_SERVICE_HEALTH_INTERVAL", "")
	t.Setenv("PWNIX_SESSION_TTL", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 60*time.Minute, cfg.ServiceTTL)
	require.Equal(t, 30*time.Second, cfg.ServiceHealthInterval)
}

func TestLoadServiceTTLAndHealthIntervalOverridesAndValidation(t *testing.T) {
	t.Setenv("PWNIX_SERVICE_TTL", "15m")
	t.Setenv("PWNIX_SERVICE_HEALTH_INTERVAL", "10s")
	t.Setenv("PWNIX_SESSION_TTL", "45m")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, 15*time.Minute, cfg.ServiceTTL)
	require.Equal(t, 10*time.Second, cfg.ServiceHealthInterval)

	// Unset PWNIX_SERVICE_TTL inherits the U1 SessionTTL.
	t.Setenv("PWNIX_SERVICE_TTL", "")
	cfg, err = Load()
	require.NoError(t, err)
	require.Equal(t, 45*time.Minute, cfg.ServiceTTL)

	t.Setenv("PWNIX_SERVICE_TTL", "not-a-duration")
	_, err = Load()
	require.Error(t, err)
	t.Setenv("PWNIX_SERVICE_TTL", "15m")
	t.Setenv("PWNIX_SERVICE_HEALTH_INTERVAL", "0s")
	_, err = Load()
	require.Error(t, err)
	t.Setenv("PWNIX_SERVICE_HEALTH_INTERVAL", "-5s")
	_, err = Load()
	require.Error(t, err)
}
