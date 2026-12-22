package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/argvgate"
)

func TestConfigArgvGateEnabledRulesDefaultsAndSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_ARGVGATE_ENABLED_RULES", "")

	cfg, err := Load()
	require.NoError(t, err)
	require.Empty(t, cfg.ArgvGateEnabledRules)
	reg, err := argvgate.NewRegistryFromEnabledRules(cfg.ArgvGateEnabledRules)
	require.NoError(t, err)
	require.Equal(t, []string{"curl", "openssl"}, reg.Names())

	cases := []struct {
		raw  string
		want []string
	}{
		{"curl", []string{"curl"}},
		{"openssl", []string{"openssl"}},
		{"curl,openssl", []string{"curl", "openssl"}},
		{"openssl,curl", []string{"curl", "openssl"}},
		{" curl , openssl ", []string{"curl", "openssl"}},
	}
	for _, tc := range cases {
		t.Setenv("PWNIX_ARGVGATE_ENABLED_RULES", tc.raw)
		cfg, err = Load()
		require.NoError(t, err, tc.raw)
		require.Equal(t, tc.want, cfg.ArgvGateEnabledRules, tc.raw)
		reg, err = argvgate.NewRegistryFromEnabledRules(cfg.ArgvGateEnabledRules)
		require.NoError(t, err, tc.raw)
		require.Equal(t, tc.want, reg.Names(), tc.raw)
		// Config can only select compiled built-ins; no other command/rule is
		// introduced by loading a configuration.
		for _, forbidden := range []string{"dig", "whois", "jq", "rg", "sed", "file", "bash", "sh", "cat", "echo"} {
			_, ok := reg.Lookup(forbidden)
			require.False(t, ok, "config unexpectedly enabled %q", forbidden)
		}
	}
}

func TestConfigArgvGateEnabledRulesRejectsInvalidValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))

	bad := []string{
		" ", "\t", "\n",
		",", ",curl", "curl,", "curl,,openssl", "curl, ,openssl",
		"curl,curl", "openssl,curl,openssl",
		"dig", "whois", "jq", "rg", "sed", "file", "bash", "sh", "cat", "echo",
		"find", "xargs", "env", "sudo", "nc", "socat",
		"*", "all", "default", "curl-readonly", "openssl-x509-sclient",
		"curl -s https://example.com", "curl -X POST https://example.com",
		"/usr/bin/curl", "Curl", "OPENSSL", "curl;id", "curl|openssl",
		"curl:validate", "validator", `{"name":"curl"}`, ".*", "curl.*",
		"curl\nopenssl", "curl,dig",
	}
	for _, raw := range bad {
		t.Setenv("PWNIX_ARGVGATE_ENABLED_RULES", raw)
		cfg, err := Load()
		require.Error(t, err, "raw=%q", raw)
		require.Contains(t, err.Error(), "PWNIX_ARGVGATE_ENABLED_RULES", "raw=%q", raw)
		require.Empty(t, cfg.ArgvGateEnabledRules, "raw=%q", raw)
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			require.NotContains(t, err.Error(), trimmed, "raw=%q", raw)
		}
	}

	sentinel := "secret-token-sentinel-value"
	t.Setenv("PWNIX_ARGVGATE_ENABLED_RULES", sentinel)
	cfg, err := Load()
	require.Error(t, err)
	require.NotContains(t, err.Error(), sentinel)
	require.NotContains(t, cfg.String(), sentinel)
}
