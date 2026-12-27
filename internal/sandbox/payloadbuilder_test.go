package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPayloadBuilderImageSpecAndSync(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "payload-builder.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), payloadBuilderDockerfile,
		"docker/payload-builder.Dockerfile and internal/sandbox/payloadbuilder.go must stay in sync")
	require.Equal(t, "pwnix-payload-builder:local", PayloadBuilderImageRef)
	require.Equal(t, "golang@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe", PayloadBuilderBuildImageRef)
	require.Equal(t, "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", PayloadBuilderBaseImageRef)
	df := payloadBuilderDockerfile
	for _, marker := range []string{
		"FROM golang:1.26-alpine@" + strings.TrimPrefix(PayloadBuilderBuildImageRef, "golang@"),
		"FROM alpine:3.22@" + strings.TrimPrefix(PayloadBuilderBaseImageRef, "alpine@"),
		"linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64",
		"CGO_ENABLED=0", "-trimpath", "-buildvcs=false", `-ldflags="-s -w -buildid="`,
		"sha256sum pwnix-payload-* > SHA256SUMS", "USER 65532:65532",
	} {
		require.Contains(t, df, marker)
	}
	require.NotContains(t, strings.ToLower(df), ":latest")
	labels := PayloadBuilderProvenanceLabels()
	require.Equal(t, "payload-builder", labels["org.pwnix.payload.tool"])
	require.Equal(t, "assigned-target-only", labels["org.pwnix.payload.mode"])
	for key, value := range labels {
		require.Contains(t, df, key+"=\""+value+"\"", "Dockerfile missing label %s", key)
	}
	spec, ok := LookupToolImage(PayloadBuilderImageRef)
	require.True(t, ok)
	require.Equal(t, PayloadBuilderImageRef, spec.ImageRef)
	require.Equal(t, PayloadBuilderBaseImageRef, spec.BaseImageRef)
	require.Equal(t, payloadBuilderDockerfile, spec.Dockerfile)
	require.Equal(t, payloadBuilderChecksum(), spec.Checksum)
	for _, required := range []string{
		"go.mod", "go.sum", "docker/payload/main.go",
		"internal/implant/agent.go", "internal/payload/builder.go", "internal/payload/profiles.go",
		"internal/payload/encoders.go", "internal/payload/stager.go",
	} {
		require.Contains(t, spec.BuildFiles, required, "payload builder context missing %s", required)
	}
	for name, data := range spec.BuildFiles {
		require.False(t, strings.HasSuffix(name, "_test.go"), name)
		require.NotContains(t, string(data), "BEGIN PRIVATE KEY", name)
		repoBytes, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		require.NoError(t, err, name)
		require.Equal(t, repoBytes, data, "embedded payload builder file drifted: %s", name)
	}
}
