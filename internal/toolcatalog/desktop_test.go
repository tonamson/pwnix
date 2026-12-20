package toolcatalog

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDesktopRawInputPathValidation(t *testing.T) {
	m, ok := Get("electron_asar_inspect")
	require.True(t, ok)
	require.Equal(t, "/work/input/artifact.asar", m.RawInputPath)
	require.NoError(t, Validate(m))

	native, ok := Get("desktop_native_analyze")
	require.True(t, ok)
	require.Equal(t, "/work/input/artifact.bin", native.RawInputPath)
	require.NoError(t, Validate(native))

	base := cloneManifest(m)
	for _, bad := range []string{
		"/etc/passwd",
		"/work/input/../etc/passwd",
		"/work/input/sub/artifact.asar",
		"/work/input/bad name",
		"/work/input/artifact.asar\x00",
		"relative/artifact.asar",
	} {
		invalid := base
		invalid.RawInputPath = bad
		err := Validate(invalid)
		require.Error(t, err, bad)
		require.Contains(t, err.Error(), "raw_input_path", bad)
	}

	withoutInputSchema := base
	withoutInputSchema.RawInputPath = "/work/input/artifact.asar"
	withoutInputSchema.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"other":{"type":"string"}},"required":["other"]}`)
	err := Validate(withoutInputSchema)
	require.Error(t, err)
	require.Contains(t, err.Error(), "input_artifact_id")

	cleared := base
	cleared.RawInputPath = ""
	require.NoError(t, Validate(cleared))
}
