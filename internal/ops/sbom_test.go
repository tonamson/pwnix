package ops_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	return root
}

func TestSBOMPinsAllImages(t *testing.T) {
	sbom, err := ops.BuildSBOM(context.Background(), repoRoot(t), []string{"alpine@sha256:aaaa"})
	require.NoError(t, err)
	require.Len(t, sbom.Images, 1)
	require.Equal(t, "sha256:aaaa", sbom.Images[0].Digest)
	require.NotEmpty(t, sbom.Images[0].Digest)
	require.NotEmpty(t, sbom.SHA256)
	// Go modules come from the repo go.mod; the repo has real deps.
	require.NotEmpty(t, sbom.GoModules)
}

func TestSBOMDeterministicHash(t *testing.T) {
	a, err := ops.BuildSBOM(context.Background(), repoRoot(t), []string{"b:1", "a:2"})
	require.NoError(t, err)
	b, err := ops.BuildSBOM(context.Background(), repoRoot(t), []string{"a:2", "b:1"})
	require.NoError(t, err)
	require.Equal(t, a.SHA256, b.SHA256, "ordering of images must not change the hash")
}
