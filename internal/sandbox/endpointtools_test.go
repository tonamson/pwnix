package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEndpointToolsImageEmbeddedSyncAndPins(t *testing.T) {
	spec, ok := LookupToolImage("pwnix-tools-endpoint:local")
	require.True(t, ok)
	require.Equal(t, endpointToolsBaseImageRef, spec.BaseImageRef)
	require.Contains(t, endpointToolsBaseImageRef, "@sha256:")
	repoDF, err := os.ReadFile(filepath.Join("..", "..", "docker", "endpoint-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoDF), spec.Dockerfile)
	require.Equal(t, endpointToolsDockerfile, spec.Dockerfile)
	sum := sha256.Sum256(repoDF)
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Contains(t, spec.Dockerfile, "USER 65532:65532")
	require.Contains(t, spec.Dockerfile, "/opt/rt-endpoint/run_endpoint.sh")
	require.NotContains(t, spec.Dockerfile, ":latest")
}
