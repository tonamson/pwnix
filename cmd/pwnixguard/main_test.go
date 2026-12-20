package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func envMap(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadConfigRequiresAdminToken(t *testing.T) {
	for _, values := range []map[string]string{
		nil,
		{"PWNIX_GUARD_ADMIN_TOKEN": ""},
		{"PWNIX_GUARD_ADMIN_TOKEN": "   "},
	} {
		_, _, _, err := loadConfig(envMap(values))
		require.Error(t, err)
		require.Contains(t, err.Error(), "PWNIX_GUARD_ADMIN_TOKEN")
	}
}

func TestLoadConfigDefaultsAndOverrides(t *testing.T) {
	cfg, proxyAddr, adminAddr, err := loadConfig(envMap(map[string]string{
		"PWNIX_GUARD_ADMIN_TOKEN": "token-1",
	}))
	require.NoError(t, err)
	require.Equal(t, "token-1", cfg.AdminToken)
	require.Nil(t, cfg.Resolver)
	require.Nil(t, cfg.Now)
	require.Nil(t, cfg.Dialer)
	require.Zero(t, cfg.AuditLimit)
	require.Equal(t, ":8080", proxyAddr)
	require.Equal(t, ":18080", adminAddr)

	cfg, proxyAddr, adminAddr, err = loadConfig(envMap(map[string]string{
		"PWNIX_GUARD_ADMIN_TOKEN": " token-2 ",
		"PWNIX_GUARD_PROXY_ADDR":  "127.0.0.1:18081",
		"PWNIX_GUARD_ADMIN_ADDR":  "172.29.0.2:18080",
	}))
	require.NoError(t, err)
	require.Equal(t, "token-2", cfg.AdminToken)
	require.Equal(t, "127.0.0.1:18081", proxyAddr)
	require.Equal(t, "172.29.0.2:18080", adminAddr)
}
