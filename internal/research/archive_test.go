package research

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type zipTestEntry struct {
	Name   string
	Body   []byte
	Mode   os.FileMode
	Method uint16
}

func buildZipBytes(t *testing.T, entries ...zipTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		method := e.Method
		if method == 0 {
			method = zip.Deflate
		}
		h := &zip.FileHeader{Name: e.Name, Method: method}
		if e.Mode != 0 {
			h.SetMode(e.Mode)
		}
		w, err := zw.CreateHeader(h)
		require.NoError(t, err)
		if len(e.Body) > 0 {
			_, err = w.Write(e.Body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func markZipEntriesEncrypted(data []byte) []byte {
	out := append([]byte(nil), data...)
	for i := 0; i+10 <= len(out); i++ {
		if out[i] == 'P' && out[i+1] == 'K' && out[i+2] == 0x03 && out[i+3] == 0x04 {
			out[i+6] |= 0x01
			out[i+7] |= 0x00
		}
		if out[i] == 'P' && out[i+1] == 'K' && out[i+2] == 0x01 && out[i+3] == 0x02 {
			out[i+8] |= 0x01
			out[i+9] |= 0x00
		}
	}
	return out
}

type tarTestEntry struct {
	Name     string
	Body     []byte
	Typeflag byte
	Linkname string
}

func buildTarGzBytes(t *testing.T, entries ...tarTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.Typeflag
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.Name,
			Mode:     0o644,
			Size:     int64(len(e.Body)),
			Typeflag: typ,
			Linkname: e.Linkname,
		}
		if typ == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if typ != tar.TypeReg && typ != tar.TypeRegA {
			hdr.Size = 0
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if typ == tar.TypeReg || typ == tar.TypeRegA {
			if len(e.Body) > 0 {
				_, err := tw.Write(e.Body)
				require.NoError(t, err)
			}
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func withLimits(mut func(*Limits)) Limits {
	l := DefaultLimits()
	if mut != nil {
		mut(&l)
	}
	return l
}

func extractTestArchive(t *testing.T, archiveName string, data []byte, limits Limits) ([]extractedArchiveFile, string, error) {
	t.Helper()
	dir := t.TempDir()
	archivePath := filepath.Join(dir, archiveName)
	require.NoError(t, os.WriteFile(archivePath, data, 0o600))
	f, err := os.Open(archivePath)
	require.NoError(t, err)
	defer f.Close()
	st, err := f.Stat()
	require.NoError(t, err)
	work := filepath.Join(dir, "work")
	require.NoError(t, os.Mkdir(work, 0o700))
	files, err := extractArchive(f, st.Size(), work, limits)
	return files, work, err
}

func readExtracted(t *testing.T, files []extractedArchiveFile) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(f.TempPath)
		require.NoError(t, err)
		out[f.Path] = string(data)
	}
	return out
}

func TestExtractArchiveZipAndTarGzBoundedStreaming(t *testing.T) {
	t.Run("zip", func(t *testing.T) {
		data := buildZipBytes(t,
			zipTestEntry{Name: "dir/", Mode: os.ModeDir | 0o755},
			zipTestEntry{Name: "./src/a.go", Body: []byte("package main\n")},
			zipTestEntry{Name: "dir/b.txt", Body: []byte("hello\n")},
		)
		files, work, err := extractTestArchive(t, "src.zip", data, DefaultLimits())
		require.NoError(t, err)
		require.Len(t, files, 2)
		got := readExtracted(t, files)
		require.Equal(t, map[string]string{
			"src/a.go":  "package main\n",
			"dir/b.txt": "hello\n",
		}, got)
		for _, f := range files {
			require.True(t, strings.HasPrefix(f.TempPath, work+string(os.PathSeparator)))
			info, err := os.Stat(f.TempPath)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			require.Equal(t, int64(len(got[f.Path])), f.Size)
		}
	})

	t.Run("tar.gz", func(t *testing.T) {
		data := buildTarGzBytes(t,
			tarTestEntry{Name: "pkg/", Typeflag: tar.TypeDir},
			tarTestEntry{Name: "pkg/main.py", Body: []byte("print('hi')\n")},
			tarTestEntry{Name: "docs/readme.md", Body: []byte("readme\n")},
		)
		files, _, err := extractTestArchive(t, "src.tar.gz", data, DefaultLimits())
		require.NoError(t, err)
		require.Len(t, files, 2)
		require.Equal(t, map[string]string{
			"pkg/main.py":    "print('hi')\n",
			"docs/readme.md": "readme\n",
		}, readExtracted(t, files))
	})

	t.Run("unsupported formats", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{"empty", nil},
			{"plain", []byte("not an archive")},
			{"bad-gzip", []byte{0x1f, 0x8b, 0x00, 0x01, 0x02}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := extractTestArchive(t, "bad.bin", tc.data, DefaultLimits())
				require.Error(t, err)
				require.True(t, errors.Is(err, ErrArchiveRejected), "err=%v", err)
			})
		}
	})
}

func TestExtractArchiveRejectsUnsafePathsEntriesAndTypes(t *testing.T) {
	zipUnsafe := []struct {
		name    string
		entries []zipTestEntry
	}{
		{"traversal", []zipTestEntry{{Name: "../evil.txt", Body: []byte("x")}}},
		{"absolute", []zipTestEntry{{Name: "/abs.txt", Body: []byte("x")}}},
		{"backslash", []zipTestEntry{{Name: `a\b.txt`, Body: []byte("x")}}},
		{"drive", []zipTestEntry{{Name: "C:/evil.txt", Body: []byte("x")}}},
		{"nul", []zipTestEntry{{Name: "a\x00b.txt", Body: []byte("x")}}},
		{"control", []zipTestEntry{{Name: "a\x01b.txt", Body: []byte("x")}}},
		{"double-slash", []zipTestEntry{{Name: "a//b.txt", Body: []byte("x")}}},
		{"dot-segment", []zipTestEntry{{Name: "a/./b.txt", Body: []byte("x")}}},
		{"dotdot-segment", []zipTestEntry{{Name: "a/../b.txt", Body: []byte("x")}}},
		{"duplicate", []zipTestEntry{{Name: "dup.txt", Body: []byte("a")}, {Name: "dup.txt", Body: []byte("b")}}},
		{"case-collision", []zipTestEntry{{Name: "A.go", Body: []byte("a")}, {Name: "a.go", Body: []byte("b")}}},
		{"symlink", []zipTestEntry{{Name: "link", Body: []byte("target"), Mode: os.ModeSymlink | 0o777}}},
		{"special-mode", []zipTestEntry{{Name: "dev", Body: []byte("x"), Mode: os.ModeDevice | 0o600}}},
	}
	for _, tc := range zipUnsafe {
		t.Run("zip-"+tc.name, func(t *testing.T) {
			data := buildZipBytes(t, tc.entries...)
			_, _, err := extractTestArchive(t, "bad.zip", data, DefaultLimits())
			require.Error(t, err)
			require.ErrorIs(t, err, ErrArchiveRejected)
			require.NotContains(t, err.Error(), "evil")
		})
	}

	t.Run("zip-encrypted", func(t *testing.T) {
		data := markZipEntriesEncrypted(buildZipBytes(t, zipTestEntry{Name: "a.txt", Body: []byte("secret")}))
		_, _, err := extractTestArchive(t, "enc.zip", data, DefaultLimits())
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "encrypted")
	})

	tarUnsafe := []struct {
		name    string
		entries []tarTestEntry
	}{
		{"traversal", []tarTestEntry{{Name: "../evil.txt", Body: []byte("x")}}},
		{"absolute", []tarTestEntry{{Name: "/abs.txt", Body: []byte("x")}}},
		{"backslash", []tarTestEntry{{Name: `a\b.txt`, Body: []byte("x")}}},
		{"drive", []tarTestEntry{{Name: "C:/evil.txt", Body: []byte("x")}}},
		{"control", []tarTestEntry{{Name: "a\x01b.txt", Body: []byte("x")}}},
		{"duplicate", []tarTestEntry{{Name: "dup.txt", Body: []byte("a")}, {Name: "dup.txt", Body: []byte("b")}}},
		{"case-collision", []tarTestEntry{{Name: "A.go", Body: []byte("a")}, {Name: "a.go", Body: []byte("b")}}},
		{"symlink", []tarTestEntry{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "target"}}},
		{"hardlink", []tarTestEntry{{Name: "link", Typeflag: tar.TypeLink, Linkname: "target"}}},
		{"char-device", []tarTestEntry{{Name: "char", Typeflag: tar.TypeChar}}},
		{"block-device", []tarTestEntry{{Name: "blk", Typeflag: tar.TypeBlock}}},
		{"fifo", []tarTestEntry{{Name: "fifo", Typeflag: tar.TypeFifo}}},
	}
	for _, tc := range tarUnsafe {
		t.Run("tar-"+tc.name, func(t *testing.T) {
			data := buildTarGzBytes(t, tc.entries...)
			_, _, err := extractTestArchive(t, "bad.tar.gz", data, DefaultLimits())
			require.Error(t, err)
			require.ErrorIs(t, err, ErrArchiveRejected)
		})
	}
}

func TestExtractArchiveEnforcesLimits(t *testing.T) {
	t.Run("entry-count-zip", func(t *testing.T) {
		data := buildZipBytes(t,
			zipTestEntry{Name: "a.txt", Body: []byte("a")},
			zipTestEntry{Name: "b.txt", Body: []byte("b")},
			zipTestEntry{Name: "c.txt", Body: []byte("c")},
		)
		_, _, err := extractTestArchive(t, "e.zip", data, withLimits(func(l *Limits) { l.MaxArchiveEntries = 2 }))
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "entry_count")
	})
	t.Run("entry-count-tar", func(t *testing.T) {
		data := buildTarGzBytes(t,
			tarTestEntry{Name: "a.txt", Body: []byte("a")},
			tarTestEntry{Name: "b.txt", Body: []byte("b")},
			tarTestEntry{Name: "c.txt", Body: []byte("c")},
		)
		_, _, err := extractTestArchive(t, "e.tar.gz", data, withLimits(func(l *Limits) { l.MaxArchiveEntries = 2 }))
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "entry_count")
	})
	t.Run("file-count", func(t *testing.T) {
		data := buildZipBytes(t,
			zipTestEntry{Name: "a.txt", Body: []byte("a")},
			zipTestEntry{Name: "b.txt", Body: []byte("b")},
		)
		_, _, err := extractTestArchive(t, "f.zip", data, withLimits(func(l *Limits) { l.MaxFiles = 1 }))
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "file_count")
	})
	t.Run("path-length", func(t *testing.T) {
		data := buildZipBytes(t, zipTestEntry{Name: "lengthy-name.txt", Body: []byte("x")})
		_, _, err := extractTestArchive(t, "p.zip", data, withLimits(func(l *Limits) { l.MaxPathLen = 8 }))
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "path_too_long")
	})
	t.Run("per-file-zip", func(t *testing.T) {
		data := buildZipBytes(t, zipTestEntry{Name: "a.txt", Body: []byte("12345")})
		_, _, err := extractTestArchive(t, "big.zip", data, withLimits(func(l *Limits) {
			l.MaxFileBytes = 4
			l.MaxCompressionRatio = 10000
		}))
		require.ErrorIs(t, err, ErrArchiveTooLarge)
	})
	t.Run("per-file-tar", func(t *testing.T) {
		data := buildTarGzBytes(t, tarTestEntry{Name: "a.txt", Body: []byte("12345")})
		_, _, err := extractTestArchive(t, "big.tar.gz", data, withLimits(func(l *Limits) {
			l.MaxFileBytes = 4
			l.MaxCompressionRatio = 10000
		}))
		require.ErrorIs(t, err, ErrArchiveTooLarge)
	})
	t.Run("total-extracted-zip", func(t *testing.T) {
		data := buildZipBytes(t,
			zipTestEntry{Name: "a.txt", Body: []byte("1234")},
			zipTestEntry{Name: "b.txt", Body: []byte("5678")},
		)
		_, _, err := extractTestArchive(t, "total.zip", data, withLimits(func(l *Limits) {
			l.MaxExtractedBytes = 6
			l.MaxCompressionRatio = 10000
		}))
		require.ErrorIs(t, err, ErrArchiveTooLarge)
	})
	t.Run("total-extracted-tar", func(t *testing.T) {
		data := buildTarGzBytes(t,
			tarTestEntry{Name: "a.txt", Body: []byte("1234")},
			tarTestEntry{Name: "b.txt", Body: []byte("5678")},
		)
		_, _, err := extractTestArchive(t, "total.tar.gz", data, withLimits(func(l *Limits) {
			l.MaxExtractedBytes = 6
			l.MaxCompressionRatio = 10000
		}))
		require.ErrorIs(t, err, ErrArchiveTooLarge)
	})
	t.Run("per-entry-ratio-zip", func(t *testing.T) {
		data := buildZipBytes(t, zipTestEntry{Name: "bomb.txt", Body: bytes.Repeat([]byte("A"), 100000)})
		_, _, err := extractTestArchive(t, "bomb.zip", data, withLimits(func(l *Limits) { l.MaxCompressionRatio = 5 }))
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "compression_ratio")
	})
	t.Run("cumulative-ratio-tar", func(t *testing.T) {
		data := buildTarGzBytes(t, tarTestEntry{Name: "bomb.txt", Body: bytes.Repeat([]byte("A"), 100000)})
		_, _, err := extractTestArchive(t, "bomb.tar.gz", data, withLimits(func(l *Limits) { l.MaxCompressionRatio = 5 }))
		require.ErrorIs(t, err, ErrArchiveRejected)
		require.Contains(t, err.Error(), "compression_ratio")
	})
}

func TestExtractArchiveDeterministicOrderIndependentOfInputOrder(t *testing.T) {
	// Extraction keeps member order; callers sort by path. This test documents
	// that paths are normalized and unique regardless of archive order.
	data := buildZipBytes(t,
		zipTestEntry{Name: "z.txt", Body: []byte("z")},
		zipTestEntry{Name: "a.txt", Body: []byte("a")},
	)
	files, _, err := extractTestArchive(t, "order.zip", data, DefaultLimits())
	require.NoError(t, err)
	paths := make([]string, 0, len(files))
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	sort.Strings(paths)
	require.Equal(t, []string{"a.txt", "z.txt"}, paths)
}
