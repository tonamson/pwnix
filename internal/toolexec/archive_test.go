package toolexec

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func buildTarBytes(t *testing.T, entries []packOperation) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Typeflag: typ,
			Linkname: e.linkname,
			Size:     int64(len(e.data)),
		}
		if hdr.Mode == 0 {
			hdr.Mode = 0o644
		}
		if typ != tar.TypeReg && typ != tar.TypeRegA {
			hdr.Size = 0
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if hdr.Size > 0 {
			_, err := tw.Write(e.data)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

type packOperation struct {
	name     string
	data     []byte
	mode     int64
	typ      byte
	linkname string
}

func buildZipBytes(t *testing.T, entries []packOperation) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(os.FileMode(e.mode))
		}
		if e.typ == tar.TypeSymlink {
			hdr.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		if e.typ == tar.TypeSymlink {
			_, err = w.Write([]byte(e.linkname))
		} else {
			_, err = w.Write(e.data)
		}
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestArchiveExtractSourceArchiveAcceptsZipTarAndTarGz(t *testing.T) {
	want := map[string][]byte{
		"src/main.go": []byte("package main\n"),
		"README.md":   []byte("readme\n"),
	}
	tarBytes := buildTarBytes(t, []packOperation{
		{name: "src/", typ: tar.TypeDir},
		{name: "src/main.go", data: want["src/main.go"]},
		{name: "README.md", data: want["README.md"]},
	})
	zipBytes := buildZipBytes(t, []packOperation{
		{name: "src/", typ: tar.TypeDir},
		{name: "src/main.go", data: want["src/main.go"]},
		{name: "README.md", data: want["README.md"]},
	})
	cases := []struct {
		name    string
		archive []byte
	}{
		{name: "tar", archive: tarBytes},
		{name: "tar.gz", archive: gzipBytes(t, tarBytes)},
		{name: "zip", archive: zipBytes},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtractSourceArchive(tc.archive)
			require.NoError(t, err)
			require.Equal(t, want, got)
			// Returned map must be independent from the archive bytes.
			got["README.md"][0] = 'X'
			again, err := ExtractSourceArchive(tc.archive)
			require.NoError(t, err)
			require.Equal(t, want, again)
		})
	}
}

func TestArchiveExtractSourceArchiveRejectsUnsafeEntries(t *testing.T) {
	tests := []struct {
		name    string
		archive func(t *testing.T) []byte
	}{
		{name: "empty", archive: func(*testing.T) []byte { return nil }},
		{name: "random bytes", archive: func(*testing.T) []byte { return []byte("not an archive at all") }},
		{name: "tar absolute path", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "/etc/passwd", data: []byte("x")}})
		}},
		{name: "tar traversal", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "../evil", data: []byte("x")}})
		}},
		{name: "tar nested traversal", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "a/../../evil", data: []byte("x")}})
		}},
		{name: "tar dot prefix", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "./a.txt", data: []byte("x")}})
		}},
		{name: "tar backslash traversal", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "..\\evil", data: []byte("x")}})
		}},
		{name: "tar symlink", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "link", typ: tar.TypeSymlink, linkname: "/etc/passwd"}})
		}},
		{name: "tar hardlink", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "hard", typ: tar.TypeLink, linkname: "other"}})
		}},
		{name: "tar char device", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "dev", typ: tar.TypeChar}})
		}},
		{name: "tar block device", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "blk", typ: tar.TypeBlock}})
		}},
		{name: "tar fifo", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "fifo", typ: tar.TypeFifo}})
		}},
		{name: "tar duplicate", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{
				{name: "dup.txt", data: []byte("a")},
				{name: "dup.txt", data: []byte("b")},
			})
		}},
		{name: "tar directory traversal", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, []packOperation{{name: "../dir/", typ: tar.TypeDir}})
		}},
		{name: "zip absolute", archive: func(t *testing.T) []byte {
			return buildZipBytes(t, []packOperation{{name: "/abs.txt", data: []byte("x")}})
		}},
		{name: "zip traversal", archive: func(t *testing.T) []byte {
			return buildZipBytes(t, []packOperation{{name: "../escape.txt", data: []byte("x")}})
		}},
		{name: "zip backslash", archive: func(t *testing.T) []byte {
			return buildZipBytes(t, []packOperation{{name: "..\\escape.txt", data: []byte("x")}})
		}},
		{name: "zip nul", archive: func(t *testing.T) []byte {
			return buildZipBytes(t, []packOperation{{name: "bad\x00name", data: []byte("x")}})
		}},
		{name: "zip symlink", archive: func(t *testing.T) []byte {
			return buildZipBytes(t, []packOperation{{name: "link", typ: tar.TypeSymlink, linkname: "/etc/passwd"}})
		}},
		{name: "zip duplicate", archive: func(t *testing.T) []byte {
			return buildZipBytes(t, []packOperation{
				{name: "dup.txt", data: []byte("a")},
				{name: "dup.txt", data: []byte("b")},
			})
		}},
		{name: "gzip invalid tar", archive: func(t *testing.T) []byte {
			return gzipBytes(t, []byte("not tar data"))
		}},
		{name: "empty tar no files", archive: func(t *testing.T) []byte {
			return buildTarBytes(t, nil)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtractSourceArchive(tc.archive(t))
			require.Error(t, err)
			require.Nil(t, got)
		})
	}
}

func TestArchiveExtractSourceArchiveCapsAndBombs(t *testing.T) {
	t.Run("compressed archive over 8 MiB", func(t *testing.T) {
		_, err := ExtractSourceArchive(bytes.Repeat([]byte("x"), 8<<20+1))
		require.Error(t, err)
	})

	t.Run("per-file over 2 MiB", func(t *testing.T) {
		zipBytes := buildZipBytes(t, []packOperation{{
			name: "big.txt",
			data: bytes.Repeat([]byte("a"), 2<<20+1),
		}})
		_, err := ExtractSourceArchive(zipBytes)
		require.Error(t, err)
	})

	t.Run("total extracted over 8 MiB", func(t *testing.T) {
		var entries []packOperation
		for i := 0; i < 5; i++ {
			entries = append(entries, packOperation{
				name: fmt.Sprintf("f%d.bin", i),
				data: bytes.Repeat([]byte("b"), 2<<20),
			})
		}
		_, err := ExtractSourceArchive(buildZipBytes(t, entries))
		require.Error(t, err)
	})

	t.Run("too many entries", func(t *testing.T) {
		var entries []packOperation
		for i := 0; i < 1001; i++ {
			entries = append(entries, packOperation{name: fmt.Sprintf("f%d.txt", i), data: []byte("x")})
		}
		_, err := ExtractSourceArchive(buildZipBytes(t, entries))
		require.Error(t, err)
	})

	t.Run("gzip tar total bomb", func(t *testing.T) {
		var entries []packOperation
		for i := 0; i < 5; i++ {
			entries = append(entries, packOperation{
				name: fmt.Sprintf("f%d.bin", i),
				data: bytes.Repeat([]byte("c"), 2<<20),
			})
		}
		tarBytes := buildTarBytes(t, entries)
		_, err := ExtractSourceArchive(gzipBytes(t, tarBytes))
		require.Error(t, err)
	})

	t.Run("gzip decompression bomb", func(t *testing.T) {
		gz := gzipBytes(t, bytes.Repeat([]byte("d"), 17<<20))
		_, err := ExtractSourceArchive(gz)
		require.Error(t, err)
	})

	t.Run("zip bomb compressed small", func(t *testing.T) {
		zipBytes := buildZipBytes(t, []packOperation{{
			name: "zeros.bin",
			data: bytes.Repeat([]byte{0}, 2<<20+1),
		}})
		require.Less(t, len(zipBytes), 64<<10)
		_, err := ExtractSourceArchive(zipBytes)
		require.Error(t, err)
	})

}
