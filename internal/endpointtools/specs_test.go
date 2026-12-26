package endpointtools_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/endpointtools"
	"pwnix/internal/engine"
)

func TestEndpointToolsRegister(t *testing.T) {
	require.NoError(t, endpointtools.Register())
	require.Error(t, endpointtools.Register())
	spec, ok := engine.LookupInternalTool(endpointtools.ToolName)
	require.True(t, ok)
	canonical, err := spec.Validate([]byte(`{}`))
	require.NoError(t, err)
	res, err := spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: string(canonical)})
	require.NoError(t, err)
	require.Contains(t, res.Output, "system_info")
	require.Contains(t, res.Output, "T1082")
	_, err = spec.Validate([]byte(`{"action":"evil"}`))
	require.Error(t, err)
}
