package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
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

func assertProbeContainersRemoved(t *testing.T, fe *fakeEngine) {
	t.Helper()
	fe.mu.Lock()
	defer fe.mu.Unlock()
	found := false
	for _, c := range fe.containers {
		if strings.HasPrefix(c.Name, "rt-probe-") {
			found = true
			require.True(t, c.Removed, "probe container %s was not force-removed", c.Name)
		}
	}
	require.True(t, found, "expected at least one probe container")
}

func TestPOCInterpreterAvailableProbeOutcomes(t *testing.T) {
	newProbeManager := func(t *testing.T) (*Manager, *fakeEngine) {
		t.Helper()
		fe := newFakeEngine(t)
		return &Manager{Engine: fe.client(t), SandboxImage: "img", Now: time.Now}, fe
	}
	t.Run("available", func(t *testing.T) {
		m, fe := newProbeManager(t)
		ok, err := m.POCInterpreterAvailable(context.Background(), "img", "python3")
		require.NoError(t, err)
		require.True(t, ok)
		assertProbeContainersRemoved(t, fe)
	})
	t.Run("missing executable exit 127 is unavailable", func(t *testing.T) {
		m, fe := newProbeManager(t)
		fe.setExitCode(127)
		ok, err := m.POCInterpreterAvailable(context.Background(), "img", "bash")
		require.NoError(t, err)
		require.False(t, ok)
		assertProbeContainersRemoved(t, fe)
	})
	t.Run("broken interpreter exit is an error", func(t *testing.T) {
		m, fe := newProbeManager(t)
		fe.setExitCode(2)
		ok, err := m.POCInterpreterAvailable(context.Background(), "img", "curl")
		require.Error(t, err)
		require.Contains(t, err.Error(), "exited with code 2")
		require.False(t, ok)
		assertProbeContainersRemoved(t, fe)
	})
	t.Run("transport wait error is an error", func(t *testing.T) {
		m, fe := newProbeManager(t)
		fe.fail("container-wait", http.StatusInternalServerError)
		ok, err := m.POCInterpreterAvailable(context.Background(), "img", "python3")
		require.Error(t, err)
		require.Contains(t, err.Error(), "wait for poc probe container")
		require.False(t, ok)
		assertProbeContainersRemoved(t, fe)
	})
	t.Run("timeout is an error and kills container", func(t *testing.T) {
		m, fe := newProbeManager(t)
		fe.setWaitBlock(true)
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		ok, err := m.POCInterpreterAvailable(ctx, "img", "python3")
		require.Error(t, err)
		require.True(t, errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "deadline"), err.Error())
		require.False(t, ok)
		fe.mu.Lock()
		for _, c := range fe.containers {
			if strings.HasPrefix(c.Name, "rt-probe-") {
				require.True(t, c.Removed)
			}
		}
		fe.mu.Unlock()
	})
}
