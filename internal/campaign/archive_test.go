package campaign

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func zipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.SetMode(0644)
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func zipWithMode(t *testing.T, name, body string, mode os.FileMode) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: name}
	hdr.SetMode(mode)
	w, err := zw.CreateHeader(hdr)
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	body     string
	mode     int64
	typeflag byte
	linkname string
}

func tarBytes(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0644
		}
		typeflag := e.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: mode, Typeflag: typeflag, Linkname: e.linkname}
		if typeflag == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if typeflag == tar.TypeReg {
			_, err := tw.Write([]byte(e.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func TestExtractLabSourceArchiveRejectsTraversalSymlinkAndLimits(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		maxBytes int64
		want     string
	}{
		{"traversal", map[string]string{"../evil.php": "x"}, 1 << 20, "path"},
		{"absolute", map[string]string{"/etc/passwd": "x"}, 1 << 20, "path"},
		{"symlink", map[string]string{"link": "!"}, 1 << 20, "symlink"},
		{"oversize", map[string]string{"big.txt": strings.Repeat("a", 2048)}, 1024, "size"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			for n, body := range tc.files {
				hdr := &zip.FileHeader{Name: n}
				if tc.name == "symlink" {
					hdr.SetMode(os.ModeSymlink | 0777)
				} else {
					hdr.SetMode(0644)
				}
				w, err := zw.CreateHeader(hdr)
				require.NoError(t, err)
				_, _ = w.Write([]byte(body))
			}
			require.NoError(t, zw.Close())
			_, err := ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(buf.Bytes()), tc.maxBytes, 100)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
		})
	}
	valid := zipBytes(t, map[string]string{"index.php": "<?php echo 1;"})
	out, err := ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(valid), 1<<20, 100)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(out.Dir, "index.php"))
	require.Equal(t, 1, out.Files)
	require.Equal(t, int64(len("<?php echo 1;")), out.Bytes)
}

func TestExtractLabSourceArchiveTarPermissionsAndRejections(t *testing.T) {
	root := t.TempDir()
	archive := tarBytes(t,
		tarEntry{name: "src/", mode: 0755, typeflag: tar.TypeDir},
		tarEntry{name: "src/index.php", body: "<?php echo 1;", mode: 0777},
		tarEntry{name: "src/nested/app.js", body: "console.log(1)", mode: 0644},
	)
	out, err := ExtractLabSourceArchive(root, bytes.NewReader(archive), 1<<20, 100)
	require.NoError(t, err)
	require.Equal(t, 2, out.Files)
	require.DirExists(t, filepath.Join(out.Dir, "src"))
	require.FileExists(t, filepath.Join(out.Dir, "src", "index.php"))
	require.FileExists(t, filepath.Join(out.Dir, "src", "nested", "app.js"))
	fi, err := os.Stat(filepath.Join(out.Dir, "src", "index.php"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), fi.Mode().Perm(), "extracted files must not preserve executable/world bits")
	dfi, err := os.Stat(filepath.Join(out.Dir, "src"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0700), dfi.Mode().Perm())

	cases := []struct {
		name    string
		entries []tarEntry
		want    string
	}{
		{"traversal", []tarEntry{{name: "../evil.php", body: "x"}}, "path"},
		{"absolute", []tarEntry{{name: "/etc/passwd", body: "x"}}, "path"},
		{"symlink", []tarEntry{{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}}, "symlink"},
		{"hardlink", []tarEntry{{name: "hard", typeflag: tar.TypeLink, linkname: "index.php"}}, "hardlink"},
		{"device", []tarEntry{{name: "dev", typeflag: tar.TypeChar}}, "device"},
		{"fifo", []tarEntry{{name: "fifo", typeflag: tar.TypeFifo}}, "special"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			_, err := ExtractLabSourceArchive(dst, bytes.NewReader(tarBytes(t, tc.entries...)), 1<<20, 100)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
			entries, readErr := os.ReadDir(dst)
			require.NoError(t, readErr)
			require.Empty(t, entries, "partial extraction must be cleaned up")
		})
	}
}

func TestExtractLabSourceArchiveEntryCountDepthAndZipBomb(t *testing.T) {
	// Entry count limit (directories/file entries are both bounded).
	many := map[string]string{}
	for i := 0; i < 5; i++ {
		many["file"+string(rune('a'+i))+".txt"] = "x"
	}
	_, err := ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(zipBytes(t, many)), 1<<20, 4)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "entr")

	// Depth limit (32 allowed; 33 rejected).
	atLimit := strings.Repeat("d/", 31) + "file.txt" // 32 segments
	out, err := ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(zipBytes(t, map[string]string{atLimit: "ok"})), 1<<20, 100)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(out.Dir, filepath.FromSlash(atLimit)))

	tooDeep := strings.Repeat("d/", 32) + "file.txt" // 33 segments
	_, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(zipBytes(t, map[string]string{tooDeep: "no"})), 1<<20, 100)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "depth")

	// Deep tar directory also rejected.
	_, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(tarBytes(t, tarEntry{
		name: strings.Repeat("d/", 32) + "file.txt", body: "no",
	})), 1<<20, 100)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "depth")

	// Highly compressed zip bomb exceeds actual expanded byte limit even though
	// the compressed archive is small.
	bomb := zipBytes(t, map[string]string{"bomb.txt": strings.Repeat("a", 8<<20)})
	require.Less(t, len(bomb), 64<<10, "test zip bomb should be tiny compressed")
	_, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(bomb), 1<<20, 100)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "size")

	// Multiple entries whose sum exceeds the limit.
	splitBomb := zipBytes(t, map[string]string{
		"a.txt": strings.Repeat("a", 700),
		"b.txt": strings.Repeat("b", 700),
	})
	_, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(splitBomb), 1024, 100)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "size")

	// Device/socket modes in zip are rejected.
	_, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(zipWithMode(t, "dev", "x", os.ModeDevice|0600)), 1<<20, 100)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "device")

	// Partial extraction cleanup: first entry valid, second unsafe.
	partial := tarBytes(t,
		tarEntry{name: "ok.txt", body: "ok"},
		tarEntry{name: "../escape.txt", body: "no"},
	)
	dst := t.TempDir()
	_, err = ExtractLabSourceArchive(dst, bytes.NewReader(partial), 1<<20, 100)
	require.Error(t, err)
	entries, readErr := os.ReadDir(dst)
	require.NoError(t, readErr)
	require.Empty(t, entries)

	// Unsupported format fails closed.
	_, err = ExtractLabSourceArchive(t.TempDir(), strings.NewReader("not an archive"), 1<<20, 100)
	require.Error(t, err)

	// Zero/negative limits fall back to defaults instead of disabling safety.
	_, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(zipBytes(t, map[string]string{
		"a.txt": strings.Repeat("x", 16),
	})), 0, 0)
	require.NoError(t, err)

	// Huge caller limits are clamped to the documented maximum instead of
	// overflowing archive input/expansion arithmetic.
	out, err = ExtractLabSourceArchive(t.TempDir(), bytes.NewReader(zipBytes(t, map[string]string{
		"a.txt": "ok",
	})), math.MaxInt64, 100)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(out.Dir, "a.txt"))
}
