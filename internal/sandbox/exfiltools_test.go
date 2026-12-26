package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExfilToolsImageEmbeddedSyncAndPins(t *testing.T) {
	spec, ok := LookupToolImage("pwnix-tools-exfil:local")
	require.True(t, ok, "pwnix-tools-exfil:local must be registered")
	require.Equal(t, "pwnix-tools-exfil:local", spec.ImageRef)
	require.Equal(t, exfilToolsBaseImageRef, spec.BaseImageRef)
	require.Contains(t, exfilToolsBaseImageRef, "@sha256:")
	repoDF, err := os.ReadFile(filepath.Join("..", "..", "docker", "exfil-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoDF), spec.Dockerfile)
	require.Equal(t, exfilToolsDockerfile, spec.Dockerfile)
	repoWrapper, err := os.ReadFile(filepath.Join("..", "..", "docker", "exfil-tools", "rt-exfil"))
	require.NoError(t, err)
	require.Equal(t, string(repoWrapper), exfilWrapperScript)
	require.Equal(t, map[string][]byte{"rt-exfil": repoWrapper}, spec.BuildFiles)
	sum := sha256.Sum256(repoDF)
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	require.Contains(t, spec.Dockerfile, "curl=8.14.1-r4")
	require.Contains(t, spec.Dockerfile, "bind-tools=9.20.30-r0")
	require.Contains(t, spec.Dockerfile, "samba-client=4.21.9-r1")
	require.Contains(t, spec.Dockerfile, "coreutils=9.7-r1")
	require.Contains(t, spec.Dockerfile, "USER 65532:65532")
	require.NotContains(t, spec.Dockerfile, ":latest")
}
