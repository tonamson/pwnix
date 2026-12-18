package sandbox

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

type packedTarHeader struct {
	Name     string
	Mode     int64
	Uid      int
	Gid      int
	Typeflag byte
	Linkname string
	Data     []byte
}

func readPackedTarEntries(t *testing.T, data []byte) []packedTarHeader {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	var out []packedTarHeader
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		content, err := io.ReadAll(tr)
		require.NoError(t, err)
		out = append(out, packedTarHeader{
			Name:     hdr.Name,
			Mode:     hdr.Mode,
			Uid:      hdr.Uid,
			Gid:      hdr.Gid,
			Typeflag: hdr.Typeflag,
			Linkname: hdr.Linkname,
			Data:     content,
		})
	}
	return out
}

func TestBuildSingleFileTarHeadersModesAndUIDGID(t *testing.T) {
	cases := []struct {
		name string
		mode int64
		uid  int
		gid  int
	}{
		{name: "cred.dat", mode: 0o400, uid: 65532, gid: 65532},
		{name: "read-only.dat", mode: 0o444, uid: 65532, gid: 65532},
		{name: "poc", mode: 0o755, uid: 0, gid: 0},
		{name: "nested/path/file.txt", mode: 0o444, uid: 65532, gid: 65532},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte("payload-" + tc.name)
			tarBytes, err := BuildSingleFileTar(tc.name, data, tc.mode, tc.uid, tc.gid)
			require.NoError(t, err)
			entries := readPackedTarEntries(t, tarBytes)
			require.Len(t, entries, 1)
			e := entries[0]
			require.Equal(t, tc.name, e.Name)
			require.Equal(t, tc.mode, e.Mode)
			require.Equal(t, tc.uid, e.Uid)
			require.Equal(t, tc.gid, e.Gid)
			require.Equal(t, byte(tar.TypeReg), e.Typeflag)
			require.Equal(t, data, e.Data)
			require.Empty(t, e.Linkname)
		})
	}

	// Compatibility wrapper used by existing writable input uploads.
	tarBytes, err := singleFileTar("poc", []byte("print(1)"))
	require.NoError(t, err)
	entries := readPackedTarEntries(t, tarBytes)
	require.Len(t, entries, 1)
	require.Equal(t, "poc", entries[0].Name)
	require.Equal(t, int64(0o755), entries[0].Mode)
	require.Equal(t, []byte("print(1)"), entries[0].Data)
}

func TestBuildSingleFileTarRejectsUnsafeNamesAndInputs(t *testing.T) {
	badNames := []string{
		"",
		"/abs",
		"../escape",
		"a/../b",
		"a/../../b",
		"a\\b",
		"..\\escape",
		"bad\x00name",
		".",
		"..",
		"dir/",
		"a//b",
		"./a",
	}
	for _, name := range badNames {
		_, err := BuildSingleFileTar(name, []byte("x"), 0o400, 65532, 65532)
		require.Error(t, err, "name %q must be rejected", name)
	}
	for _, mode := range []int64{-1, 0, -0o400, 0o10000} {
		_, err := BuildSingleFileTar("ok.txt", []byte("x"), mode, 65532, 65532)
		require.Error(t, err, "mode %o must be rejected", mode)
	}
	_, err := BuildSingleFileTar("ok.txt", []byte("x"), 0o400, -1, 65532)
	require.Error(t, err)
	_, err = BuildSingleFileTar("ok.txt", []byte("x"), 0o400, 65532, -1)
	require.Error(t, err)
}
