package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEndpointToolsAfPyMatchesToolkit keeps the image copy of af.py byte-for-byte
// in sync with tools/antiforensics/af.py (the in-repo source of truth). The
// endpoint wrapper pipes this file to `python3 -` over SSH stdin.
func TestEndpointToolsAfPyMatchesToolkit(t *testing.T) {
	image, err := os.ReadFile(filepath.Join("..", "..", "docker", "endpoint-tools", "af.py"))
	require.NoError(t, err)
	source, err := os.ReadFile(filepath.Join("..", "..", "tools", "antiforensics", "af.py"))
	require.NoError(t, err)
	require.Equal(t, string(source), string(image),
		"docker/endpoint-tools/af.py drifted from tools/antiforensics/af.py")
	require.Contains(t, string(image), "af.py - Linux host anti-forensics toolkit")
}
