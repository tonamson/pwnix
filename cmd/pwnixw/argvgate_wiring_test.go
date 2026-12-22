package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/toolexec"
)

func TestConfigureArgvGateExecutorUsesCompiledRulePackConfig(t *testing.T) {
	ex := &toolexec.Executor{}
	require.NoError(t, configureArgvGateExecutor(ex, config.Config{}))
	require.NotNil(t, ex.ArgvGateRegistry)
	require.Equal(t, []string{"curl", "openssl"}, ex.ArgvGateRegistry.Names())

	exSubset := &toolexec.Executor{}
	require.NoError(t, configureArgvGateExecutor(exSubset, config.Config{ArgvGateEnabledRules: []string{"openssl"}}))
	require.NotNil(t, exSubset.ArgvGateRegistry)
	require.Equal(t, []string{"openssl"}, exSubset.ArgvGateRegistry.Names())

	exBad := &toolexec.Executor{}
	err := configureArgvGateExecutor(exBad, config.Config{ArgvGateEnabledRules: []string{"dig"}})
	require.Error(t, err)
	require.Nil(t, exBad.ArgvGateRegistry)

	require.Error(t, configureArgvGateExecutor(nil, config.Config{}))
}
