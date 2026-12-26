package partner

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestSourceManifestAndChunkPlan(t *testing.T) {
	caps := SourceCaps{ChunkBytes: 4, MaxTotalBytes: 1024, MaxFiles: 10, MaxPathBytes: 4096}
	entries := []SourceEntry{
		{Path: "b.txt", Size: 5, Mode: 0o600},
		{Path: "a.txt", Size: 3, Mode: 0o600},
	}
	m, err := BuildSourceManifest(entries, caps)
	require.NoError(t, err)
	require.Equal(t, []string{"a.txt", "b.txt"}, []string{m.Entries[0].Path, m.Entries[1].Path})
	require.Equal(t, int64(8), m.TotalBytes)
	require.Len(t, m.ManifestSHA256, 64)

	// Safety rejections.
	_, err = BuildSourceManifest([]SourceEntry{{Path: "/abs", Size: 1}}, caps)
	require.Error(t, err)
	_, err = BuildSourceManifest([]SourceEntry{{Path: "../x", Size: 1}}, caps)
	require.Error(t, err)
	_, err = BuildSourceManifest([]SourceEntry{{Path: "a", Size: 1}, {Path: "a", Size: 1}}, caps)
	require.Error(t, err)
	_, err = BuildSourceManifest([]SourceEntry{{Path: "a", Size: 1, Symlink: true}}, caps)
	require.Error(t, err)
	_, err = BuildSourceManifest([]SourceEntry{{Path: "a", Size: 2048}}, caps)
	require.Error(t, err)

	chunks, err := PlanSourceChunks(m, 4)
	require.NoError(t, err)
	require.Len(t, chunks, 3)
	require.Equal(t, int64(0), chunks[0].Offset)
	require.Equal(t, int64(3), chunks[0].Length)
	require.Equal(t, "a.txt", chunks[0].Path)
	require.Equal(t, int64(3), chunks[1].Offset)
	require.Equal(t, int64(0), chunks[1].FileOffset)
	require.Equal(t, "b.txt", chunks[1].Path)
	require.Equal(t, int64(4), chunks[1].Length)
	require.Equal(t, int64(4), chunks[2].FileOffset)
	require.Equal(t, int64(7), chunks[2].Offset)
	require.Equal(t, int64(1), chunks[2].Length)
	require.Empty(t, chunks[0].ExpectedChunkSHA256)

	genesis := SourceGenesisHash(m.ManifestSHA256)
	require.Len(t, genesis, 64)
	sum := sha256.Sum256([]byte("chunk"))
	chunkSHA := hex.EncodeToString(sum[:])
	next := SourceChainNext(genesis, chunkSHA, 3)
	require.Len(t, next, 64)
	require.NotEqual(t, genesis, next)
}

func TestValidateSourceArchive(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("dir/file.txt")
	require.NoError(t, err)
	_, _ = w.Write([]byte("hello"))
	require.NoError(t, zw.Close())
	data := buf.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Len(t, zr.File, 1)

	m, err := ValidateSourceArchive(bytes.NewReader(data), int64(len(data)), "zip", SourceCaps{MaxTotalBytes: 1024, MaxFiles: 10})
	require.NoError(t, err)
	require.Equal(t, 1, m.EntryCount)
	require.Equal(t, int64(5), m.TotalBytes)
	require.Equal(t, "dir/file.txt", m.Entries[0].Path)
	require.Len(t, m.Entries[0].SHA256, 64)

	_, err = ValidateSourceArchive(bytes.NewReader(data), int64(len(data)), "rar", SourceCaps{})
	require.Error(t, err)
	_, err = ValidateSourceArchive(bytes.NewReader(data), int64(len(data)), "zip", SourceCaps{MaxTotalBytes: 2})
	require.Error(t, err)
	a := SourceArchive{Format: "zip"}
	require.Error(t, a.Validate())
	_ = domain.SourceChunk{}
}
