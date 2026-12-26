package coveragetools_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/coveragetools"
	"pwnix/internal/engine"
)

var (
	coverageRegisterOnce sync.Once
	coverageRegisterErr  error
)

func ensureCoverageToolRegistered(t *testing.T) {
	t.Helper()
	coverageRegisterOnce.Do(func() { coverageRegisterErr = coveragetools.Register() })
	require.NoError(t, coverageRegisterErr)
}

func TestCoverageToolMetadata(t *testing.T) {
	ensureCoverageToolRegistered(t)
	require.Error(t, coveragetools.Register())
	spec, ok := engine.LookupInternalTool(coveragetools.ToolName)
	require.True(t, ok)
	require.Equal(t, engine.GateModeReadonlyLocal, spec.GateMode)
	require.False(t, spec.RequiresApproval)
	require.Contains(t, spec.Roles, "analyst")
	meta, err := spec.PolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "none", meta.NetworkMode)
	canonical, err := spec.Validate([]byte(`{"matrix":"enterprise","format":"json"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"matrix":"enterprise","format":"json"}`, string(canonical))
	_, err = spec.Validate([]byte(`{"matrix":"ics","format":"json"}`))
	require.Error(t, err)
	_, err = spec.Validate([]byte(`{"matrix":"enterprise","format":"xml"}`))
	require.Error(t, err)
	_, err = spec.Validate([]byte(`{"matrix":"enterprise","format":"json","extra":1}`))
	require.Error(t, err)
}

func TestCoverageToolExecute(t *testing.T) {
	ensureCoverageToolRegistered(t)
	spec, _ := engine.LookupInternalTool(coveragetools.ToolName)
	_, err := spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: `{"matrix":"enterprise","format":"json"}`})
	if err != nil {
		require.True(t, strings.Contains(err.Error(), "attack_snapshot_missing"), err)
		t.Skip("truthful skip: attack_v20.json snapshot not generated (network verification unavailable)")
	}
}
