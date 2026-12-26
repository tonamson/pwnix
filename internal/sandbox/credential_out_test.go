package sandbox

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSandboxCredentialOut(t *testing.T) {
	fe := newFakeEngine(t)
	var logs bytes.Buffer
	logs.Write(fakeLogFrame(1, "ok\n"))
	fe.setLogsBody(logs.Bytes())
	sentinel := []byte("SENTINEL-CRED-OUT-12345")
	tarBytes, err := BuildSingleFileTar("token", sentinel, 0o600, 65532, 65532)
	require.NoError(t, err)
	fe.setCopiedArchiveForPath("/work/secret-out/token", tarBytes)

	m := NewManager(fe.client(t), t.TempDir())
	spec := ToolRunSpec{
		EngagementID:       "eng-1",
		RunID:              "run-1",
		ContainerName:      "rt-tool-credout",
		Image:              "pwnix-sandbox-web:local",
		NetworkName:        "rt-eng-12345678-123",
		Offline:            true,
		Cmd:                []string{"/bin/true"},
		Timeout:            5 * time.Second,
		CredentialOutFiles: []string{"/work/secret-out/token"},
	}
	res, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Empty(t, res.CollectedFiles, "credential out files must never merge into CollectedFiles")
	require.Len(t, res.CredentialOutFiles, 1)
	require.Equal(t, "/work/secret-out/token", res.CredentialOutFiles[0].Path)
	require.Equal(t, sentinel, res.CredentialOutFiles[0].Data)
	require.NotContains(t, string(res.Stdout), "SENTINEL-CRED-OUT")
	view := fe.containerView("cid-1")
	require.True(t, view.Removed)
	require.True(t, view.VolumesRemoved, "container removal deletes the anonymous /work volume holding secret-out files")

	// Outside-prefix path rejected before any container is created.
	fe2 := newFakeEngine(t)
	fe2.setLogsBody(fakeLogFrame(1, "ok\n"))
	m2 := NewManager(fe2.client(t), t.TempDir())
	badSpec := spec
	badSpec.CredentialOutFiles = []string{"/work/out/token"}
	_, err = m2.RunTool(context.Background(), badSpec)
	require.Error(t, err)
	require.Empty(t, fe2.requestsFor("container-create"))

	// Limit checks: duplicate, too many, traversal.
	for name, paths := range map[string][]string{
		"duplicate":  {"/work/secret-out/token", "/work/secret-out/token"},
		"too many":   {"/work/secret-out/a", "/work/secret-out/b", "/work/secret-out/c", "/work/secret-out/d", "/work/secret-out/e"},
		"traversal":  {"/work/secret-out/../out/token"},
		"nested":     {"/work/secret-out/sub/token"},
		"trailingcr": {"/work/secret-out/token\r\n"},
	} {
		s := spec
		s.CredentialOutFiles = paths
		_, err := m2.RunTool(context.Background(), s)
		require.Error(t, err, name)
		require.Empty(t, fe2.requestsFor("container-create"), name)
	}

	// Oversize file fails closed.
	fe3 := newFakeEngine(t)
	fe3.setLogsBody(fakeLogFrame(1, "ok\n"))
	big := bytes.Repeat([]byte("A"), MaxCredentialOutFileBytes+1)
	bigTar, err := BuildSingleFileTar("token", big, 0o600, 65532, 65532)
	require.NoError(t, err)
	fe3.setCopiedArchiveForPath("/work/secret-out/token", bigTar)
	m3 := NewManager(fe3.client(t), t.TempDir())
	_, err = m3.RunTool(context.Background(), spec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds")
}
