package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestImplantBuilderImageSpecAndSync(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "implant-builder.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), implantBuilderDockerfile,
		"docker/implant-builder.Dockerfile and internal/sandbox/implantbuilder.go must stay in sync")
	require.Equal(t, "pwnix-implant-builder:local", ImplantBuilderImageRef)
	require.Equal(t, "golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe", ImplantBuilderBuildImageRef)
	require.Equal(t, "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", ImplantBuilderBaseImageRef)

	df := implantBuilderDockerfile
	for _, marker := range []string{
		"FROM golang:1.26-alpine@" + strings.TrimPrefix(ImplantBuilderBuildImageRef, "golang@"),
		"FROM alpine:3.22@" + strings.TrimPrefix(ImplantBuilderBaseImageRef, "alpine@"),
		"linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64",
		"CGO_ENABLED=0", "-trimpath", "-buildvcs=false", `-ldflags="-s -w -buildid="`,
		"sha256sum pwnix-implant-* > SHA256SUMS", "USER 65532:65532",
	} {
		require.Contains(t, df, marker)
	}
	require.NotContains(t, strings.ToLower(df), ":latest")

	labels := ImplantBuilderProvenanceLabels()
	require.Equal(t, "implant-builder", labels["org.pwnix.implant.tool"])
	require.Equal(t, "assigned-target-only", labels["org.pwnix.implant.mode"])
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile missing label %s", key)
	}

	spec, ok := LookupToolImage(ImplantBuilderImageRef)
	require.True(t, ok)
	require.Equal(t, ImplantBuilderImageRef, spec.ImageRef)
	require.Equal(t, ImplantBuilderBaseImageRef, spec.BaseImageRef)
	require.Equal(t, implantBuilderDockerfile, spec.Dockerfile)
	require.Equal(t, implantBuilderChecksum(), spec.Checksum)
	require.NotEmpty(t, spec.BuildFiles)
	for _, required := range []string{
		"go.mod", "go.sum", "docker/implant/agent.go",
		"internal/implant/agent.go", "internal/implant/crypto.go", "internal/implant/protocol.go",
		"internal/implant/config.go", "internal/implant/enroll.go", "internal/implant/reconnect.go",
	} {
		require.Contains(t, spec.BuildFiles, required, "implant builder context missing %s", required)
	}
	for name, data := range spec.BuildFiles {
		require.False(t, strings.HasSuffix(name, "_test.go"), name)
		require.NotContains(t, data, []byte("BEGIN PRIVATE KEY"), name)
		repoBytes, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		require.NoError(t, err, name)
		require.Equal(t, repoBytes, data, "embedded implant builder file drifted: %s", name)
	}
	// No plaintext enrollment token fixture in the build context.
	for name, data := range spec.BuildFiles {
		require.NotContains(t, string(data), "PWNIX_ENROLLMENT_TOKEN", name)
	}
}
