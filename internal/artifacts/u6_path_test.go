package artifacts_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
)

func seedEvilArtifactPath(t *testing.T, ctx context.Context, s *artifacts.Store, id, path string) {
	t.Helper()
	sum := sha256.Sum256([]byte("u6-path-test:" + id))
	require.NoError(t, s.Records.CreateArtifact(ctx, domain.Artifact{
		ID: id, RunID: "run-u6", Path: path, MediaType: "text/plain",
		Size: 32, SHA256: hex.EncodeToString(sum[:]), Provenance: "u6-path-test",
		Trust: domain.ArtifactUntrusted, CreatedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	}))
}

// TestU6ArtifactPathConfinementEdgeCases extends existing traversal/symlink
// coverage with symlinked directories, sibling-prefix paths, NUL paths and
// safety of deletion paths outside the managed directory.
func TestU6ArtifactPathConfinementEdgeCases(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	base := t.TempDir()
	dir := filepath.Join(base, "artifacts")
	require.NoError(t, os.MkdirAll(dir, 0o700))

	outsideDir := filepath.Join(base, "outside")
	require.NoError(t, os.MkdirAll(outsideDir, 0o700))
	const secret = "ARTIFACT-OUTSIDE-SECRET-SENTINEL"
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(outsideSecret, []byte(secret), 0o600))
	sibling := filepath.Join(base, "artifacts-secret")
	require.NoError(t, os.WriteFile(sibling, []byte(secret), 0o600))
	require.NoError(t, os.Symlink(outsideDir, filepath.Join(dir, "linked-dir")))

	s := &artifacts.Store{Records: records, Dir: dir}
	cases := map[string]string{
		"symlink-dir-relative": filepath.Join("linked-dir", "secret.txt"),
		"symlink-dir-absolute": filepath.Join(dir, "linked-dir", "secret.txt"),
		"sibling-prefix":       sibling,
		"sibling-relative":     filepath.Join("..", "artifacts-secret"),
		"nul-byte":             filepath.Join(dir, "bad\x00name"),
		"dot-self":             ".",
		"dotdot-only":          "..",
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			id := "u6-evil-" + name
			seedEvilArtifactPath(t, ctx, s, id, path)
			data, _, err := s.Read(ctx, id, 0)
			require.Error(t, err, path)
			require.NotContains(t, string(data), secret)
			require.NotContains(t, err.Error(), secret)
		})
	}

	t.Run("symlink-dir returns path-outside sentinel", func(t *testing.T) {
		seedEvilArtifactPath(t, ctx, s, "u6-evil-linked", filepath.Join("linked-dir", "secret.txt"))
		data, _, err := s.Read(ctx, "u6-evil-linked", 0)
		require.ErrorIs(t, err, artifacts.ErrPathOutsideDir)
		require.NotContains(t, string(data), secret)
	})
}

func TestU6ArtifactDeletePathConfinement(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	base := t.TempDir()
	dir := filepath.Join(base, "artifacts")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	outside := filepath.Join(base, "outside-keep.txt")
	require.NoError(t, os.WriteFile(outside, []byte("outside-keep"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "link-outside")))

	s := &artifacts.Store{Records: records, Dir: dir}
	for _, tc := range []struct {
		id   string
		path string
	}{
		{"u6-del-traversal", filepath.Join("..", "outside-keep.txt")},
		{"u6-del-absolute", outside},
		{"u6-del-symlink", filepath.Join(dir, "link-outside")},
	} {
		seedEvilArtifactPath(t, ctx, s, tc.id, tc.path)
		deleted, err := s.DeleteIfUnreferenced(ctx, tc.id)
		require.NoError(t, err, tc.id)
		require.True(t, deleted, tc.id)
		raw, readErr := os.ReadFile(outside)
		require.NoError(t, readErr, tc.id)
		require.Equal(t, "outside-keep", string(raw), tc.id)
	}
	// Confined removal still works for a normal record.
	rec, err := s.Put(ctx, "", "u6", domain.ArtifactGenerated, "text/plain", []byte("inside"))
	require.NoError(t, err)
	require.NoError(t, s.RemoveArtifactFile(*rec))
	_, statErr := os.Stat(rec.Path)
	require.True(t, os.IsNotExist(statErr))
	require.ErrorIs(t, s.RemoveArtifactFile(domain.Artifact{Path: filepath.Join("..", "outside-keep.txt")}), artifacts.ErrPathOutsideDir)
}
