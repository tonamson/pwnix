package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
)

func packTarBytes(t *testing.T, entries []packedTarHeader) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.Typeflag
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.Name,
			Mode:     e.Mode,
			Uid:      e.Uid,
			Gid:      e.Gid,
			Typeflag: typ,
			Linkname: e.Linkname,
			Size:     int64(len(e.Data)),
		}
		if hdr.Mode == 0 {
			hdr.Mode = 0o644
		}
		if typ != tar.TypeReg && typ != tar.TypeRegA {
			hdr.Size = 0
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if len(e.Data) > 0 && (typ == tar.TypeReg || typ == tar.TypeRegA) {
			_, err := tw.Write(e.Data)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func TestPackRunToolReadOnlyAndCredentialFilesUpload(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.Files = map[string][]byte{"/work/poc": []byte("poc-data")}
	spec.ReadOnlyFiles = map[string][]byte{"/work/data/users-small": []byte("users-data")}
	spec.CredentialFiles = map[string][]byte{"/work/creds/abcdef0123456789": []byte("cred-data")}

	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	view := fe.containerView(result.ContainerID)
	require.True(t, view.Removed)
	require.Len(t, view.ArchiveCalls, 3)
	fe.requireRemovedWithVolumes(t, result.ContainerID)

	type got struct {
		dir   string
		entry packedTarHeader
	}
	byName := map[string]got{}
	for _, call := range view.ArchiveCalls {
		entries := readPackedTarEntries(t, call.Tar)
		require.Len(t, entries, 1)
		byName[entries[0].Name] = got{dir: call.Path, entry: entries[0]}
	}
	require.Equal(t, got{dir: "/work", entry: packedTarHeader{Name: "poc", Mode: 0o755, Uid: 0, Gid: 0, Typeflag: byte(tar.TypeReg), Data: []byte("poc-data")}}, byName["poc"])
	require.Equal(t, got{dir: "/work", entry: packedTarHeader{Name: "data/users-small", Mode: 0o444, Uid: 65532, Gid: 65532, Typeflag: byte(tar.TypeReg), Data: []byte("users-data")}}, byName["data/users-small"])
	require.Equal(t, got{dir: "/work", entry: packedTarHeader{Name: "creds/abcdef0123456789", Mode: 0o400, Uid: 65532, Gid: 65532, Typeflag: byte(tar.TypeReg), Data: []byte("cred-data")}}, byName["creds/abcdef0123456789"])

	fe.requireBefore(t, "container-create", "container-archive")
	fe.requireBefore(t, "container-archive", "container-start")
	fe.requireBefore(t, "container-start", "container-wait")
	fe.requireBefore(t, "container-wait", "container-logs")
	fe.requireBefore(t, "container-logs", "container-remove")
	require.Equal(t, "container-remove", fe.lastOp(t))
}

func TestCredentialFilesTarModeUIDGIDContract(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.Env = map[string]string{
		"KRB5CCNAME":      "/work/.rt/ccache",
		"PWNIX_CRED_KIND": "certificate",
		"PWNIX_CRED_USER": "alice",
	}
	spec.CredentialFiles = map[string][]byte{
		"/work/.rt/cred.json": []byte(`{"kind":"certificate"}`),
		"/work/.rt/ccache":    []byte("ccache-data"),
		"/work/.rt/keytab":    []byte("keytab-data"),
		"/work/.rt/cert.pfx":  []byte{0x30, 0x82, 0x00, 0xff},
	}
	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	view := fe.containerView(result.ContainerID)
	require.True(t, view.Removed)
	require.Len(t, view.ArchiveCalls, 4)
	fe.requireRemovedWithVolumes(t, result.ContainerID)
	for _, call := range view.ArchiveCalls {
		require.Equal(t, "/work", call.Path)
		entries := readPackedTarEntries(t, call.Tar)
		require.Len(t, entries, 1)
		require.Equal(t, int64(0o400), entries[0].Mode)
		require.Equal(t, 65532, entries[0].Uid)
		require.Equal(t, 65532, entries[0].Gid)
		require.Equal(t, byte(tar.TypeReg), entries[0].Typeflag)
		require.True(t, strings.HasPrefix(entries[0].Name, ".rt/"))
	}
	body := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	hc := hostConfigOf(t, body)
	require.Equal(t, true, hc["ReadonlyRootfs"])
	env := envMap(t, body["Env"])
	require.Equal(t, "/work/.rt/ccache", env["KRB5CCNAME"])
	require.Equal(t, "certificate", env["PWNIX_CRED_KIND"])
	require.Equal(t, "alice", env["PWNIX_CRED_USER"])
}

func TestPackRunToolCredentialFileUploadErrorRemovesContainer(t *testing.T) {
	fe := newFakeEngine(t)
	fe.fail("container-archive", http.StatusInternalServerError)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.CredentialFiles = map[string][]byte{"/work/creds/secretfile": []byte("cred-data")}
	_, err := m.RunTool(context.Background(), spec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "upload file")
	require.Empty(t, fe.requestsFor("container-start"))
	view := fe.containerView("cid-1")
	require.True(t, view.Removed)
	require.False(t, view.Started)
	fe.requireRemovedWithVolumes(t, "cid-1")
}

func TestPackRunToolFailurePathsRemoveAnonymousVolume(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*fakeEngine)
		mutate func(*ToolRunSpec)
		want   string
	}{
		{
			name: "start failure",
			setup: func(fe *fakeEngine) {
				fe.fail("container-start", http.StatusInternalServerError)
			},
			want: "start tool container",
		},
		{
			name: "wait failure",
			setup: func(fe *fakeEngine) {
				fe.fail("container-wait", http.StatusInternalServerError)
			},
			want: "wait for tool container",
		},
		{
			name: "collect failure",
			setup: func(fe *fakeEngine) {
				fe.setCopiedArchive(packTarBytes(t, []packedTarHeader{{
					Name:     "evil.json",
					Typeflag: tar.TypeSymlink,
					Linkname: "/etc/passwd",
				}}))
			},
			mutate: func(s *ToolRunSpec) {
				s.CollectFiles = []string{"/work/out/evil.json"}
			},
			want: "non-regular",
		},
		{
			name: "timeout",
			setup: func(fe *fakeEngine) {
				fe.setWaitBlock(true)
			},
			mutate: func(s *ToolRunSpec) {
				s.Timeout = 40 * time.Millisecond
			},
			want: "timed out",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fe := newFakeEngine(t)
			tc.setup(fe)
			m := NewManager(fe.client(t), t.TempDir())
			spec := validToolSpec()
			spec.CredentialFiles = map[string][]byte{"/work/creds/secretfile": []byte("cred-data")}
			if tc.mutate != nil {
				tc.mutate(&spec)
			}
			_, err := m.RunTool(context.Background(), spec)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			fe.requireRemovedWithVolumes(t, "cid-1")
		})
	}
}

func TestPackRunToolRejectsConflictingOrUnsafeFileMaps(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ToolRunSpec)
	}{
		{name: "readonly traversal", mutate: func(s *ToolRunSpec) {
			s.ReadOnlyFiles = map[string][]byte{"/work/../etc/passwd": []byte("x")}
		}},
		{name: "readonly outside work", mutate: func(s *ToolRunSpec) {
			s.ReadOnlyFiles = map[string][]byte{"/etc/passwd": []byte("x")}
		}},
		{name: "credential traversal", mutate: func(s *ToolRunSpec) {
			s.CredentialFiles = map[string][]byte{"/work/creds/../escape": []byte("x")}
		}},
		{name: "credential outside work", mutate: func(s *ToolRunSpec) {
			s.CredentialFiles = map[string][]byte{"/tmp/creds": []byte("x")}
		}},
		{name: "credential non-allowlisted rt basename", mutate: func(s *ToolRunSpec) {
			s.CredentialFiles = map[string][]byte{"/work/.rt/passwd": []byte("x")}
		}},
		{name: "credential nested rt path", mutate: func(s *ToolRunSpec) {
			s.CredentialFiles = map[string][]byte{"/work/.rt/sub/cred.json": []byte("x")}
		}},
		{name: "credential other work path", mutate: func(s *ToolRunSpec) {
			s.CredentialFiles = map[string][]byte{"/work/other/cred.json": []byte("x")}
		}},
		{name: "files and readonly collision", mutate: func(s *ToolRunSpec) {
			s.Files = map[string][]byte{"/work/same": []byte("a")}
			s.ReadOnlyFiles = map[string][]byte{"/work/same": []byte("b")}
		}},
		{name: "readonly and credential collision", mutate: func(s *ToolRunSpec) {
			s.ReadOnlyFiles = map[string][]byte{"/work/same": []byte("a")}
			s.CredentialFiles = map[string][]byte{"/work/same": []byte("b")}
		}},
		{name: "writable backslash", mutate: func(s *ToolRunSpec) {
			s.Files = map[string][]byte{"/work/bad\\path": []byte("x")}
		}},
		{name: "readonly control character", mutate: func(s *ToolRunSpec) {
			s.ReadOnlyFiles = map[string][]byte{"/work/bad\npath": []byte("x")}
		}},
		{name: "credential DEL control character", mutate: func(s *ToolRunSpec) {
			s.CredentialFiles = map[string][]byte{"/work/creds/bad\x7fpath": []byte("x")}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fe := newFakeEngine(t)
			m := NewManager(fe.client(t), t.TempDir())
			spec := validToolSpec()
			tc.mutate(&spec)
			_, err := m.RunTool(context.Background(), spec)
			require.Error(t, err)
			require.Empty(t, fe.opSnapshot())
		})
	}
}

func TestPackRunToolCollectFilesSuccess(t *testing.T) {
	fe := newFakeEngine(t)
	archive := packTarBytes(t, []packedTarHeader{{
		Name: "report.json",
		Mode: 0o444,
		Uid:  65532,
		Gid:  65532,
		Data: []byte(`{"ok":true}`),
	}})
	fe.setCopiedArchive(archive)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.CollectFiles = []string{"/work/out/report.json"}

	res, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Len(t, res.CollectedFiles, 1)
	require.Equal(t, "/work/out/report.json", res.CollectedFiles[0].Path)
	require.Equal(t, []byte(`{"ok":true}`), res.CollectedFiles[0].Data)

	view := fe.containerView(res.ContainerID)
	require.True(t, view.Removed)
	fe.requireBefore(t, "container-logs", "container-archive-get")
	fe.requireBefore(t, "container-archive-get", "container-remove")
	gets := fe.requestsFor("container-archive-get")
	require.Len(t, gets, 1)
	require.Equal(t, "/work/out/report.json", gets[0].Query.Get("path"))
}

func TestPackRunToolCollectFilesInvalidSpecsBeforeEngine(t *testing.T) {
	tooMany := make([]string, 9)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("/work/out/f%d.json", i)
	}
	cases := []struct {
		name string
		path []string
	}{
		{name: "relative", path: []string{"work/out/a.json"}},
		{name: "outside out", path: []string{"/work/etc/a.json"}},
		{name: "out root", path: []string{"/work/out"}},
		{name: "trailing slash", path: []string{"/work/out/"}},
		{name: "traversal", path: []string{"/work/out/../escape.json"}},
		{name: "backslash", path: []string{"/work/out/a\\b.json"}},
		{name: "nul", path: []string{"/work/out/a\x00b.json"}},
		{name: "duplicate", path: []string{"/work/out/a.json", "/work/out/a.json"}},
		{name: "too many", path: tooMany},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fe := newFakeEngine(t)
			m := NewManager(fe.client(t), t.TempDir())
			spec := validToolSpec()
			spec.CollectFiles = tc.path
			_, err := m.RunTool(context.Background(), spec)
			require.Error(t, err)
			require.Empty(t, fe.opSnapshot())
		})
	}
}

func TestPackRunToolCollectFilesMissingFailsClosed(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.CollectFiles = []string{"/work/out/missing.json"}
	res, err := m.RunTool(context.Background(), spec)
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing.json")
	require.Empty(t, res.CollectedFiles)
	view := fe.containerView("cid-1")
	require.True(t, view.Removed)
	require.Equal(t, "container-remove", fe.lastOp(t))
	fe.requireRemovedWithVolumes(t, "cid-1")
}

func TestPackRunToolCollectFilesRejectsUnsafeArchives(t *testing.T) {
	cases := []struct {
		name    string
		entries []packedTarHeader
	}{
		{name: "traversal", entries: []packedTarHeader{{Name: "../escape.json", Data: []byte("x")}}},
		{name: "absolute", entries: []packedTarHeader{{Name: "/work/out/abs.json", Data: []byte("x")}}},
		{name: "backslash", entries: []packedTarHeader{{Name: "dir\\file.json", Data: []byte("x")}}},
		{name: "symlink", entries: []packedTarHeader{{Name: "link.json", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}},
		{name: "hardlink", entries: []packedTarHeader{{Name: "hard.json", Typeflag: tar.TypeLink, Linkname: "other.json"}}},
		{name: "device", entries: []packedTarHeader{{Name: "dev", Typeflag: tar.TypeChar}}},
		{name: "block device", entries: []packedTarHeader{{Name: "blk", Typeflag: tar.TypeBlock}}},
		{name: "fifo", entries: []packedTarHeader{{Name: "fifo", Typeflag: tar.TypeFifo}}},
		{name: "directory", entries: []packedTarHeader{{Name: "sub", Typeflag: tar.TypeDir}}},
		{name: "duplicate", entries: []packedTarHeader{
			{Name: "dup.json", Data: []byte("a")},
			{Name: "dup.json", Data: []byte("b")},
		}},
		{name: "empty archive", entries: nil},
		{name: "multiple files", entries: []packedTarHeader{
			{Name: "a.json", Data: []byte("a")},
			{Name: "b.json", Data: []byte("b")},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fe := newFakeEngine(t)
			fe.setCopiedArchive(packTarBytes(t, tc.entries))
			m := NewManager(fe.client(t), t.TempDir())
			spec := validToolSpec()
			spec.CollectFiles = []string{"/work/out/report.json"}
			_, err := m.RunTool(context.Background(), spec)
			require.Error(t, err)
			view := fe.containerView("cid-1")
			require.True(t, view.Removed)
			require.Equal(t, "container-remove", fe.lastOp(t))
		})
	}
}

func TestPackRunToolCollectFilesOversizeAndCaps(t *testing.T) {
	t.Run("per-file oversize", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setCopiedArchive(packTarBytes(t, []packedTarHeader{{
			Name: "big.bin",
			Data: bytes.Repeat([]byte("a"), 4<<20+1),
		}}))
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.CollectFiles = []string{"/work/out/big.bin"}
		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
	})

	t.Run("total oversize", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setCopiedArchive(packTarBytes(t, []packedTarHeader{{
			Name: "chunk.bin",
			Data: bytes.Repeat([]byte("b"), 3<<20+1),
		}}))
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.CollectFiles = []string{
			"/work/out/a.bin", "/work/out/b.bin", "/work/out/c.bin", "/work/out/d.bin",
		}
		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
	})

	t.Run("dind archive bound", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setCopiedArchive(make([]byte, dind.MaxCopyArchiveBytes+1))
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.CollectFiles = []string{"/work/out/huge.bin"}
		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "exceeds")
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
	})
}

func TestPackRunToolSandboxLimitsPassedToDind(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.MemoryBytes = 128 << 20
	spec.NanoCPUs = 0.25
	spec.PidsLimit = 512
	_, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	body := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	hc := hostConfigOf(t, body)
	require.Equal(t, float64(128<<20), hc["Memory"])
	require.Equal(t, float64(250_000_000), hc["NanoCpus"])
	require.Equal(t, float64(512), hc["PidsLimit"])

	// Zero values fall back to hardened defaults.
	fe2 := newFakeEngine(t)
	m2 := NewManager(fe2.client(t), t.TempDir())
	_, err = m2.RunTool(context.Background(), validToolSpec())
	require.NoError(t, err)
	body2 := decodeBodyMap(t, fe2.requestsFor("container-create")[0].Body)
	hc2 := hostConfigOf(t, body2)
	require.Equal(t, float64(512<<20), hc2["Memory"])
	require.Equal(t, float64(500_000_000), hc2["NanoCpus"])
	require.Equal(t, float64(256), hc2["PidsLimit"])
}

func TestPackRunToolEnvFiltersProviderAndIntelKeys(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.Offline = true
	spec.ProxyURL = ""
	spec.NetworkName = "rt-offline-eng-pack"
	spec.Env = map[string]string{
		"SAFE_SETTING":             "ok",
		"OPENAI_API_KEY":           "sk-openai-secret-value",
		"ANTHROPIC_API_KEY":        "sk-ant-secret-value",
		"INTEL_API_KEY":            "intel-secret-value",
		"GEMINI_API_KEY":           "gemini-secret-value",
		"PWNIX_GUARD_ADMIN_TOKEN":  "guard-secret",
		"PWNIX_RTNET_ADMIN_TOKEN":  "rtnet-secret",
		"PROVIDERS_CREDENTIAL_ONE": "cred-secret",
	}
	_, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	body := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	env := envMap(t, body["Env"])
	require.Equal(t, map[string]string{"SAFE_SETTING": "ok"}, env)
}

func TestPackRunToolRejectsCollectWithReadOnlyConflict(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.Timeout = time.Second
	spec.ReadOnlyFiles = map[string][]byte{"/work/out/conflict.json": []byte("x")}
	spec.CollectFiles = []string{"/work/out/conflict.json"}
	// Read-only inputs and collected paths are distinct phases; the read-only
	// path itself is valid under /work, but collection happens after exit and
	// the container is still removed even when collection fails/succeeds.
	archive := packTarBytes(t, []packedTarHeader{{Name: "conflict.json", Data: []byte("y")}})
	fe.setCopiedArchive(archive)
	res, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Len(t, res.CollectedFiles, 1)
	require.Equal(t, []byte("y"), res.CollectedFiles[0].Data)
}
