package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIdentityToolsImageEmbeddedSyncAndPins(t *testing.T) {
	spec, ok := LookupToolImage("pwnix-tools-identity:local")
	require.True(t, ok)
	require.Equal(t, identityToolsBaseImageRef, spec.BaseImageRef)
	require.Contains(t, identityToolsBaseImageRef, "@sha256:")
	require.Contains(t, identityToolsBuildImageRef, "@sha256:")
	repoDF, err := os.ReadFile(filepath.Join("..", "..", "docker", "identity-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoDF), spec.Dockerfile)
	require.Equal(t, identityToolsDockerfile, spec.Dockerfile)
	sum := sha256.Sum256(repoDF)
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), spec.Checksum)
	for _, want := range []string{"USER 65532:65532", "ca-certificates=20261020-r0", "/usr/local/bin/rt-identity"} {
		require.Contains(t, spec.Dockerfile, want)
	}
	require.NotContains(t, spec.Dockerfile, ":latest")
	require.Contains(t, spec.Dockerfile, "COPY cmd/rt-identity ./cmd/rt-identity")
	require.Contains(t, spec.Dockerfile, "COPY internal/identitytarget ./internal/identitytarget")
}
