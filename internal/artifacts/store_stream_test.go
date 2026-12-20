package artifacts_test

import (
	"bytes"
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

func TestPutReaderStreamsContentAddressedFileAndRecord(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	fixed := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	s := &artifacts.Store{Records: records, Dir: dir, Now: func() time.Time { return fixed }}

	data := []byte("streamed\x00artifact\xffpayload")
	rec, err := s.PutReader(ctx, "run-1", "tool:upload", domain.ArtifactUntrusted, "application/octet-stream", bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.NotNil(t, rec)

	sum := sha256.Sum256(data)
	wantSHA := hex.EncodeToString(sum[:])
	require.NotEmpty(t, rec.ID)
	require.Equal(t, "run-1", rec.RunID)
	require.Equal(t, wantSHA, rec.SHA256)
	require.Equal(t, wantSHA, filepath.Base(rec.Path))
	require.Equal(t, int64(len(data)), rec.Size)
	require.Equal(t, "tool:upload", rec.Provenance)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Equal(t, "application/octet-stream", rec.MediaType)
	require.True(t, rec.CreatedAt.Equal(fixed))

	info, err := os.Stat(rec.Path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	got, err := os.ReadFile(rec.Path)
	require.NoError(t, err)
	require.Equal(t, data, got)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "streaming temp file must be renamed or removed")

	stored, err := records.GetArtifact(ctx, rec.ID)
	require.NoError(t, err)
	require.Equal(t, rec.Path, stored.Path)
	require.Equal(t, rec.SHA256, stored.SHA256)
	require.Equal(t, rec.Size, stored.Size)
	require.Equal(t, rec.Trust, stored.Trust)
}

func TestPutReaderRejectsOversizeAndInvalidInputs(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	s := &artifacts.Store{Records: records, Dir: dir}

	_, err := s.PutReader(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", bytes.NewReader([]byte("12345")), 4)
	require.ErrorIs(t, err, artifacts.ErrTooLarge)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "oversize stream must not leave temp or final files")
	var count int
	require.NoError(t, records.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&count))
	require.Zero(t, count)

	_, err = s.PutReader(ctx, "", "prov", "bogus", "text/plain", bytes.NewReader([]byte("x")), 4)
	require.ErrorIs(t, err, artifacts.ErrInvalidTrust)

	_, err = s.PutReader(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", nil, 4)
	require.Error(t, err)

	_, err = s.PutReader(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", bytes.NewReader([]byte("x")), 0)
	require.Error(t, err)

	_, err = (&artifacts.Store{Dir: dir}).PutReader(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", bytes.NewReader([]byte("x")), 4)
	require.Error(t, err)

	// Exact boundary is accepted and leaves no temp files behind.
	rec, err := s.PutReader(ctx, "", "prov", domain.ArtifactUntrusted, "text/plain", bytes.NewReader([]byte("1234")), 4)
	require.NoError(t, err)
	require.Equal(t, int64(4), rec.Size)
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}
