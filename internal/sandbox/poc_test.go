package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
)

func TestBuildPOCTarHardenedModesAndTraversal(t *testing.T) {
	tarBytes, err := buildPOCTar(map[string][]byte{"poc.py": []byte("print('PWNED')"), "sub/data.txt": []byte("x")})
	require.NoError(t, err)
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	seenDir := false
	seenFile := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		require.Equal(t, SandboxFileUID, hdr.Uid)
		require.Equal(t, SandboxFileGID, hdr.Gid)
		if hdr.Typeflag == tar.TypeDir {
			seenDir = true
			require.Equal(t, int64(0o555), hdr.Mode&0o7777)
		}
		if hdr.Typeflag == tar.TypeReg {
			seenFile = true
			require.Equal(t, int64(0o444), hdr.Mode&0o7777)
			require.True(t, hdr.ModTime.Equal(time.Unix(0, 0).UTC()))
		}
	}
	require.True(t, seenDir)
	require.True(t, seenFile)
	for _, bad := range []string{"../evil.py", "/etc/passwd", "a/../b", "a\\b", "a\x00b"} {
		_, err := buildPOCTar(map[string][]byte{bad: []byte("x")})
		require.Error(t, err, bad)
	}
}

func TestSandboxManagerSandboxImageRef(t *testing.T) {
	m := &Manager{SandboxImage: "custom:local"}
	require.Equal(t, "custom:local", m.SandboxImageRef())
	require.Equal(t, "pwnix-sandbox-web:local", (&Manager{}).SandboxImageRef())
}

func TestPOCInterpreterAvailableRejectsUnsupported(t *testing.T) {
	fe := newFakeEngine(t)
	m := &Manager{Engine: fe.client(t), SandboxImage: "img", Now: time.Now}
	ok, err := m.POCInterpreterAvailable(context.Background(), "img", "sh")
	require.NoError(t, err)
	require.False(t, ok)
}

var _ = dind.ErrNotFound
