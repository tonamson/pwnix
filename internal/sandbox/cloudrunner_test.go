package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func cloudTestSpec() CloudToolRunSpec {
	return CloudToolRunSpec{
		EngagementID:     "eng-1",
		RunID:            "run-1",
		ToolInvocationID: "inv-1",
		ContainerName:    "rt-cloud-test",
		Image:            "rt-cloud-tools:local",
		CloudNetwork:     "rt-cloud-eng-1",
		ProxyHosts:       []string{"sts.amazonaws.com", "*.s3.amazonaws.com"},
		Cmd: []string{
			"/usr/local/bin/rt-prowler",
			"--provider", "aws",
			"--account-id", "123456789012",
			"--account-ref", "acct_abc123",
			"--region", "us-east-1",
			"--endpoint", "https://sts.amazonaws.com",
			"--profile", "rt-cloud",
			"--output=json",
		},
		SecretFiles: []CloudSecretFile{
			{
				Path: "/run/rt-cloud/credentials",
				Data: []byte("[rt-cloud]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = supersecretvalue\n"),
				Mode: CredentialFileMode, UID: SandboxFileUID, GID: SandboxFileGID,
			},
			{
				Path: "/run/rt-cloud/config",
				Data: []byte("[profile rt-cloud]\nregion = us-east-1\n"),
				Mode: CredentialFileMode, UID: SandboxFileUID, GID: SandboxFileGID,
			},
			{
				Path: "/run/rt-cloud/data.json",
				Data: []byte(`{"provider":"aws"}`),
				Mode: ReadOnlyFileMode, UID: SandboxFileUID, GID: SandboxFileGID,
			},
		},
		Env: map[string]string{
			"AWS_SHARED_CREDENTIALS_FILE": "/run/rt-cloud/credentials",
			"AWS_CONFIG_FILE":             "/run/rt-cloud/config",
			"AWS_PROFILE":                 "rt-cloud",
			"AWS_EC2_METADATA_DISABLED":   "true",
		},
		MaxOutputBytes: 4096,
		Timeout:        2 * time.Second,
	}
}

type cloudTarEntry struct {
	Name    string
	Mode    int64
	UID     int
	GID     int
	Type    byte
	Link    string
	Content []byte
}

func readCloudTar(t *testing.T, data []byte) []cloudTarEntry {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	var out []cloudTarEntry
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		content, err := io.ReadAll(tr)
		require.NoError(t, err)
		out = append(out, cloudTarEntry{
			Name: hdr.Name, Mode: hdr.Mode, UID: hdr.Uid, GID: hdr.Gid,
			Type: hdr.Typeflag, Link: hdr.Linkname, Content: content,
		})
	}
	return out
}

func TestCloudRunToolPostsStartSecretsExactHeadersAndHardening(t *testing.T) {
	fe := newFakeEngine(t)
	var logs bytes.Buffer
	logs.Write(fakeLogFrame(1, "stdout supersecretvalue AKIAIOSFODNN7EXAMPLE\n"))
	logs.Write(fakeLogFrame(2, "stderr [rt-cloud]\naws_secret_access_key = supersecretvalue\n"))
	fe.setLogsBody(logs.Bytes())

	m := NewManager(fe.client(t), t.TempDir())
	spec := cloudTestSpec()
	result, err := m.RunCloudTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", result.ContainerID)
	require.Equal(t, 0, result.ExitCode)
	require.NotContains(t, string(result.Stdout), "supersecretvalue")
	require.NotContains(t, string(result.Stdout), "AKIAIOSFODNN7EXAMPLE")
	require.Contains(t, string(result.Stdout), "[REDACTED]")
	require.NotContains(t, string(result.Stderr), "supersecretvalue")
	require.Contains(t, string(result.Stderr), "[REDACTED]")

	// Create body: hardened flags, wait entrypoint, fixed wrapper argv, tmpfs,
	// allowlisted env only, no host ports/mounts/sockets.
	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, "rt-cloud-tools:local", body["Image"])
	require.Equal(t, []any{"/usr/local/bin/rt-cloud-wait"}, body["Entrypoint"])
	require.Equal(t, []any{
		"/usr/local/bin/rt-prowler",
		"--provider", "aws",
		"--account-id", "123456789012",
		"--account-ref", "acct_abc123",
		"--region", "us-east-1",
		"--endpoint", "https://sts.amazonaws.com",
		"--profile", "rt-cloud",
		"--output=json",
	}, body["Cmd"])
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, map[string]string{
		"AWS_CONFIG_FILE":             "/run/rt-cloud/config",
		"AWS_EC2_METADATA_DISABLED":   "true",
		"AWS_PROFILE":                 "rt-cloud",
		"AWS_SHARED_CREDENTIALS_FILE": "/run/rt-cloud/credentials",
	}, envMap(t, body["Env"]))
	require.NotContains(t, string(createReqs[0].Body), "supersecretvalue")
	require.NotContains(t, string(createReqs[0].Body), "AKIAIOSFODNN7EXAMPLE")
	hc := hostConfigOf(t, body)
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, map[string]any{
		"/run/rt-cloud": "rw,noexec,nosuid,size=1m,mode=0700,uid=65532",
		"/tmp":          "rw,noexec,nosuid,size=64m",
	}, hc["Tmpfs"])
	_, hasMounts := hc["Mounts"]
	require.False(t, hasMounts)
	_, hasPorts := hc["PortBindings"]
	require.False(t, hasPorts)
	_, hasExposed := body["ExposedPorts"]
	require.False(t, hasExposed)
	require.Equal(t, float64(536870912), hc["Memory"])
	require.Equal(t, float64(256), hc["PidsLimit"])
	require.Equal(t, float64(500000000), hc["NanoCpus"])
	require.Equal(t, "rt-cloud-eng-1", hc["NetworkMode"])
	require.Equal(t, false, hc["AutoRemove"])

	// No archive upload before container start.
	createIdx := fe.firstOpIndex(t, "container-create")
	startIdx := fe.firstOpIndex(t, "container-start")
	archiveIdxs := fe.opIndexes("container-archive")
	require.Greater(t, startIdx, createIdx)
	require.Len(t, archiveIdxs, 2)
	require.Less(t, startIdx, archiveIdxs[0], "secret upload must occur after StartContainer")
	require.Less(t, archiveIdxs[0], archiveIdxs[1])
	require.Less(t, archiveIdxs[1], fe.firstOpIndex(t, "container-wait"))
	require.Less(t, fe.firstOpIndex(t, "container-wait"), fe.firstOpIndex(t, "container-logs"))
	require.Less(t, fe.firstOpIndex(t, "container-logs"), fe.firstOpIndex(t, "container-remove"))

	view := fe.containerView("cid-1")
	require.True(t, view.Started)
	require.True(t, view.Removed)
	require.True(t, view.VolumesRemoved)
	require.Len(t, view.ArchiveCalls, 2)
	for _, call := range view.ArchiveCalls {
		require.Equal(t, "/run/rt-cloud", call.Path)
	}
	first := readCloudTar(t, view.ArchiveCalls[0].Tar)
	require.Len(t, first, 3)
	wantFirst := []struct {
		name string
		mode int64
		data []byte
	}{
		{"credentials", 0o400, spec.SecretFiles[0].Data},
		{"config", 0o400, spec.SecretFiles[1].Data},
		{"data.json", 0o444, spec.SecretFiles[2].Data},
	}
	for i, want := range wantFirst {
		require.Equal(t, want.name, first[i].Name)
		require.Equal(t, want.mode, first[i].Mode)
		require.Equal(t, 65532, first[i].UID)
		require.Equal(t, 65532, first[i].GID)
		require.Equal(t, byte(tar.TypeReg), first[i].Type)
		require.Empty(t, first[i].Link)
		require.Equal(t, want.data, first[i].Content)
	}
	second := readCloudTar(t, view.ArchiveCalls[1].Tar)
	require.Len(t, second, 1)
	require.Equal(t, ".ready", second[0].Name)
	require.Equal(t, int64(0o400), second[0].Mode)
	require.Equal(t, 65532, second[0].UID)
	require.Equal(t, 65532, second[0].GID)
	require.Empty(t, second[0].Content)
}

func TestCloudRunToolLimitsClampAndDefaults(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := cloudTestSpec()
	spec.Limits = &EffectiveLimits{
		MemoryBytes: 8 << 30,
		NanoCPUs:    4.0,
		PidsLimit:   2048,
	}
	spec.ContainerName = "rt-cloud-clamp"
	_, err := m.RunCloudTool(context.Background(), spec)
	require.NoError(t, err)
	body := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	hc := hostConfigOf(t, body)
	require.Equal(t, float64(4<<30), hc["Memory"])
	require.Equal(t, float64(2_000_000_000), hc["NanoCpus"])
	require.Equal(t, float64(1024), hc["PidsLimit"])

	// Invalid provided limits fail closed before any Docker request.
	bad := cloudTestSpec()
	bad.Limits = &EffectiveLimits{MemoryBytes: 1 << 20}
	fe2 := newFakeEngine(t)
	m2 := NewManager(fe2.client(t), t.TempDir())
	_, err = m2.RunCloudTool(context.Background(), bad)
	require.Error(t, err)
	require.Empty(t, fe2.requestsFor("container-create"))
}

func TestCloudRunToolValidationFailures(t *testing.T) {
	cases := map[string]func(*CloudToolRunSpec){
		"missing image":         func(s *CloudToolRunSpec) { s.Image = "" },
		"missing cloud network": func(s *CloudToolRunSpec) { s.CloudNetwork = "" },
		"non-cloud network":     func(s *CloudToolRunSpec) { s.CloudNetwork = "rt-eng-123" },
		"missing cmd":           func(s *CloudToolRunSpec) { s.Cmd = nil },
		"nonwrapper cmd":        func(s *CloudToolRunSpec) { s.Cmd = []string{"/bin/sh", "-c", "id"} },
		"control arg":           func(s *CloudToolRunSpec) { s.Cmd = append(s.Cmd, "bad\narg") },
		"bad proxy host":        func(s *CloudToolRunSpec) { s.ProxyHosts = []string{"evil host"} },
		"secret outside dir":    func(s *CloudToolRunSpec) { s.SecretFiles[0].Path = "/etc/passwd" },
		"secret nested dir":     func(s *CloudToolRunSpec) { s.SecretFiles[0].Path = "/run/rt-cloud/sub/credentials" },
		"secret traversal":      func(s *CloudToolRunSpec) { s.SecretFiles[0].Path = "/run/rt-cloud/../credentials" },
		"secret ready marker":   func(s *CloudToolRunSpec) { s.SecretFiles[0].Path = "/run/rt-cloud/.ready" },
		"duplicate secret": func(s *CloudToolRunSpec) {
			s.SecretFiles = append(s.SecretFiles, s.SecretFiles[0])
		},
		"bad secret mode": func(s *CloudToolRunSpec) { s.SecretFiles[0].Mode = 0o600 },
		"bad secret owner": func(s *CloudToolRunSpec) {
			s.SecretFiles[0].UID = 0
		},
		"oversized secret": func(s *CloudToolRunSpec) {
			s.SecretFiles = []CloudSecretFile{{
				Path: "/run/rt-cloud/credentials", Data: bytes.Repeat([]byte("x"), maxCloudSecretFileBytes+1),
				Mode: CredentialFileMode, UID: SandboxFileUID, GID: SandboxFileGID,
			}}
		},
		"unknown env key": func(s *CloudToolRunSpec) { s.Env = map[string]string{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"} },
		"wrong env path":  func(s *CloudToolRunSpec) { s.Env = map[string]string{"AWS_SHARED_CREDENTIALS_FILE": "/tmp/creds"} },
		"secret value env": func(s *CloudToolRunSpec) {
			s.Env = map[string]string{"AWS_PROFILE": "supersecretvalue"}
		},
		"bad container name": func(s *CloudToolRunSpec) { s.ContainerName = "bad/name" },
		"bad pids":           func(s *CloudToolRunSpec) { s.Limits = &EffectiveLimits{PidsLimit: 8} },
		"bad cpu":            func(s *CloudToolRunSpec) { s.Limits = &EffectiveLimits{NanoCPUs: 0.01} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fe := newFakeEngine(t)
			m := NewManager(fe.client(t), t.TempDir())
			spec := cloudTestSpec()
			mutate(&spec)
			_, err := m.RunCloudTool(context.Background(), spec)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "supersecretvalue")
			require.NotContains(t, err.Error(), "AKIAIOSFODNN7EXAMPLE")
			require.Empty(t, fe.requestsFor("container-create"))
			require.Empty(t, fe.requestsFor("container-start"))
		})
	}
}

func TestCloudRunToolFailuresCleanupAndRedaction(t *testing.T) {
	t.Run("upload failure after start removes container", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-archive", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		spec := cloudTestSpec()
		_, err := m.RunCloudTool(context.Background(), spec)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "supersecretvalue")
		require.NotContains(t, err.Error(), "AKIAIOSFODNN7EXAMPLE")
		fe.requireBefore(t, "container-start", "container-archive")
		view := fe.containerView("cid-1")
		require.True(t, view.Started)
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
		require.Empty(t, fe.requestsFor("container-wait"))
	})

	t.Run("start failure removes container with no archive", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-start", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunCloudTool(context.Background(), cloudTestSpec())
		require.Error(t, err)
		require.Empty(t, fe.requestsFor("container-archive"))
		view := fe.containerView("cid-1")
		require.False(t, view.Started)
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
	})

	t.Run("timeout kills removes and keeps redacted logs", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setWaitBlock(true)
		fe.setLogsBody(fakeLogFrame(1, "timeout supersecretvalue\n"))
		m := NewManager(fe.client(t), t.TempDir())
		spec := cloudTestSpec()
		spec.Timeout = 25 * time.Millisecond
		res, err := m.RunCloudTool(context.Background(), spec)
		require.ErrorIs(t, err, ErrToolTimeout)
		require.NotContains(t, string(res.Stdout), "supersecretvalue")
		require.Contains(t, string(res.Stdout), "[REDACTED]")
		view := fe.containerView("cid-1")
		require.True(t, view.Killed)
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
		fe.requireBefore(t, "container-start", "container-archive")
	})

	t.Run("cleanup failure after success surfaces error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-remove", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunCloudTool(context.Background(), cloudTestSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "remove cloud tool container")
	})
}

func TestEnsureCloudNetworkIsolatedAndHardened(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	m.GuardContainerID = "guard-cid-1"
	engagementID := "12345678-1234-5678-9abc-def012345678"
	secret := "cloud-proxy-value"

	info, err := m.EnsureCloudNetwork(context.Background(), engagementID, secret)
	require.NoError(t, err)
	require.Equal(t, "rt-cloud-12345678-123", info.Name)
	require.Equal(t, "http://cloud_"+engagementID+":"+secret+"@rtguard:8080", info.ProxyURL)
	fe.requireBefore(t, "network-inspect", "network-create")
	fe.requireBefore(t, "network-create", "network-connect")
	createBody := decodeBodyMap(t, fe.requestsFor("network-create")[0].Body)
	require.Equal(t, "rt-cloud-12345678-123", createBody["Name"])
	require.Equal(t, true, createBody["Internal"])
	require.Equal(t, map[string]any{
		"rt.m7.cloud":   "true",
		"rt.engagement": engagementID,
	}, createBody["Labels"])
	_, hasIPAM := createBody["IPAM"]
	require.False(t, hasIPAM)
	connectBody := decodeBodyMap(t, fe.requestsFor("network-connect")[0].Body)
	require.Equal(t, "guard-cid-1", connectBody["Container"])
	ep := connectBody["EndpointConfig"].(map[string]any)
	require.Equal(t, []any{"rtguard"}, ep["Aliases"])

	// Reuse is idempotent (already connected is tolerated).
	info2, err := m.EnsureCloudNetwork(context.Background(), engagementID, secret)
	require.NoError(t, err)
	require.Equal(t, info, info2)
	require.Len(t, fe.requestsFor("network-create"), 1)

	// Fail-closed guards: absent guard or empty secret makes no Docker calls.
	fe2 := newFakeEngine(t)
	m2 := NewManager(fe2.client(t), t.TempDir())
	_, err = m2.EnsureCloudNetwork(context.Background(), engagementID, secret)
	require.ErrorIs(t, err, ErrNoGuardContainer)
	require.Empty(t, fe2.opSnapshot())

	m.GuardContainerID = "guard-cid-1"
	for _, bad := range []string{"", "   "} {
		_, err := m.EnsureCloudNetwork(context.Background(), engagementID, bad)
		require.Error(t, err)
		require.Contains(t, err.Error(), "proxy secret")
	}
	fe3 := newFakeEngine(t)
	fe3.fail("network-create", http.StatusInternalServerError)
	m3 := NewManager(fe3.client(t), t.TempDir())
	m3.GuardContainerID = "guard-cid-1"
	_, err = m3.EnsureCloudNetwork(context.Background(), engagementID, secret)
	require.Error(t, err)
	require.Contains(t, err.Error(), "create cloud network")
}

func cloudWrapperStub(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	stub := filepath.Join(dir, "stub.sh")
	script := `#!/bin/sh
for arg in "$@"; do
  printf 'ARG=%s\n' "$arg"
done
printf 'ENV_AWS_ENDPOINT_URL=%s\n' "${AWS_ENDPOINT_URL:-}"
printf 'ENV_AWS_DEFAULT_REGION=%s\n' "${AWS_DEFAULT_REGION:-}"
printf 'ENV_AWS_REGION=%s\n' "${AWS_REGION:-}"
printf 'ENV_AWS_PROFILE=%s\n' "${AWS_PROFILE:-}"
printf 'ENV_HTTP_PROXY=%s\n' "${HTTP_PROXY:-}"
`
	require.NoError(t, os.WriteFile(stub, []byte(script), 0o755))
	return stub
}

func runCloudWrapper(t *testing.T, repoPath, execPath string, args []string, cloudDir string) (string, string, int) {
	t.Helper()
	wrapperBytes := m7RepoFile(t, repoPath)
	wrapper := strings.ReplaceAll(string(wrapperBytes), execPath, cloudWrapperStub(t))
	tmp := filepath.Join(t.TempDir(), "wrapper.sh")
	require.NoError(t, os.WriteFile(tmp, []byte(wrapper), 0o755))
	cmd := exec.Command("sh", append([]string{tmp}, args...)...)
	cmd.Env = append(os.Environ(), "RT_CLOUD_DIR="+cloudDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			require.NoError(t, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func cloudContextArgs() []string {
	return []string{
		"--provider", "aws",
		"--account-id", "123456789012",
		"--account-ref", "acct_abc123",
		"--region", "us-east-1",
		"--endpoint", "https://sts.amazonaws.com",
		"--profile", "rt-cloud",
		"--output=json",
	}
}

func TestCloudWrappersTranslateContextAndKeepSecretsOutOfArgv(t *testing.T) {
	cloudDir := t.TempDir()
	proxyURL := "http://cloud_eng-1:proxy-value-123@rtguard:8080"
	require.NoError(t, os.WriteFile(filepath.Join(cloudDir, "proxy-url"), []byte(proxyURL), 0o400))

	t.Run("prowler", func(t *testing.T) {
		args := append(cloudContextArgs(), "--services", "s3")
		out, stderr, code := runCloudWrapper(t, "docker/cloud-tools/rt-prowler", "/opt/rt-cloud/venv-prowler/bin/prowler", args, cloudDir)
		require.Equal(t, 0, code, stderr)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		require.Equal(t, []string{
			"ARG=aws",
			"ARG=--region", "ARG=us-east-1",
			"ARG=--profile", "ARG=rt-cloud",
			"ARG=-M", "ARG=json-ocsf",
			"ARG=-o", "ARG=/work/out",
			"ARG=--services", "ARG=s3",
			"ENV_AWS_ENDPOINT_URL=https://sts.amazonaws.com",
			"ENV_AWS_DEFAULT_REGION=",
			"ENV_AWS_REGION=",
			"ENV_AWS_PROFILE=",
			"ENV_HTTP_PROXY=" + proxyURL,
		}, lines)
		argvOnly := strings.Join(args, " ")
		require.NotContains(t, argvOnly, "proxy-value-123")
	})

	t.Run("pacu", func(t *testing.T) {
		args := append(cloudContextArgs(), "--module", "whoami", "--session", "rt-cloud")
		out, stderr, code := runCloudWrapper(t, "docker/cloud-tools/rt-pacu", "/opt/rt-cloud/venv-pacu/bin/pacu", args, cloudDir)
		require.Equal(t, 0, code, stderr)
		require.Contains(t, out, "ARG=--module\nARG=whoami\nARG=--session\nARG=rt-cloud\n")
		require.NotContains(t, out, "ARG=--provider")
		require.NotContains(t, out, "ARG=--account-id")
		require.Contains(t, out, "ENV_AWS_DEFAULT_REGION=us-east-1\n")
		require.Contains(t, out, "ENV_AWS_ENDPOINT_URL=https://sts.amazonaws.com\n")
		require.Contains(t, out, "ENV_AWS_PROFILE=rt-cloud\n")
	})

	t.Run("pacu rejects non-aws", func(t *testing.T) {
		args := cloudContextArgs()
		args[1] = "gcp"
		_, stderr, code := runCloudWrapper(t, "docker/cloud-tools/rt-pacu", "/opt/rt-cloud/venv-pacu/bin/pacu", args, cloudDir)
		require.Equal(t, 64, code)
		require.Contains(t, stderr, "unsupported provider")
	})

	t.Run("stratus", func(t *testing.T) {
		args := append(cloudContextArgs(), "--technique", "aws.defense-evasion.cloudtrail-stop", "--detonate", "--cleanup")
		out, stderr, code := runCloudWrapper(t, "docker/cloud-tools/rt-stratus", "/usr/local/bin/stratus", args, cloudDir)
		require.Equal(t, 0, code, stderr)
		require.Contains(t, out, "ARG=--technique\nARG=aws.defense-evasion.cloudtrail-stop\nARG=--detonate\nARG=--cleanup\n")
		require.Contains(t, out, "ENV_AWS_ENDPOINT_URL=https://sts.amazonaws.com\n")
	})

	t.Run("scoutsuite", func(t *testing.T) {
		args := append(cloudContextArgs(), "--output-dir", "/work/out")
		out, stderr, code := runCloudWrapper(t, "docker/cloud-scoutsuite/rt-cloud-scoutsuite", "/opt/rt-cloud/venv-scoutsuite/bin/scout", args, cloudDir)
		require.Equal(t, 0, code, stderr)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		require.Equal(t, []string{
			"ARG=aws",
			"ARG=--region", "ARG=us-east-1",
			"ARG=--profile", "ARG=rt-cloud",
			"ARG=--output-dir", "ARG=/work/out",
			"ENV_AWS_ENDPOINT_URL=https://sts.amazonaws.com",
			"ENV_AWS_DEFAULT_REGION=",
			"ENV_AWS_REGION=",
			"ENV_AWS_PROFILE=",
			"ENV_HTTP_PROXY=" + proxyURL,
		}, lines)
	})

	t.Run("cloud_enum", func(t *testing.T) {
		out, stderr, code := runCloudWrapper(t, "docker/cloud-tools/rt-cloud-enum", "/opt/rt-cloud/venv-cloud-enum/bin/python", []string{"--keyword", "acme-corp", "--output=json"}, cloudDir)
		require.Equal(t, 0, code, stderr)
		require.Contains(t, out, "ARG=--keyword\nARG=acme-corp\nARG=--output=json\n")
		require.Contains(t, out, "ENV_HTTP_PROXY="+proxyURL)
	})

	t.Run("shell tamper and invalid context rejected", func(t *testing.T) {
		// Valid prefix but shell metacharacter in endpoint/provider/order.
		cases := [][]string{
			{"--provider", "aws"},
			{"--provider", "aws", "--account-id", "123456789012", "--account-ref", "acct", "--region", "us-east-1", "--endpoint", "https://sts.amazonaws.com;rm", "--profile", "rt-cloud", "--output=json"},
			{"--provider", "aws;id", "--account-id", "123456789012", "--account-ref", "acct", "--region", "us-east-1", "--endpoint", "https://sts.amazonaws.com", "--profile", "rt-cloud", "--output=json"},
			{"--provider", "aws", "--account-id", "123 456", "--account-ref", "acct", "--region", "us-east-1", "--endpoint", "https://sts.amazonaws.com", "--profile", "rt-cloud", "--output=json"},
			{"--provider", "aws", "--account-id", "123", "--account-ref", "acct", "--region", "us-east-1", "--endpoint", "https://sts.amazonaws.com", "--profile", "other", "--output=json"},
		}
		for _, args := range cases {
			_, _, code := runCloudWrapper(t, "docker/cloud-tools/rt-prowler", "/opt/rt-cloud/venv-prowler/bin/prowler", args, cloudDir)
			require.Equal(t, 64, code, "args=%v", args)
		}
	})

	t.Run("version and help passthrough", func(t *testing.T) {
		out, stderr, code := runCloudWrapper(t, "docker/cloud-tools/rt-prowler", "/opt/rt-cloud/venv-prowler/bin/prowler", []string{"--version"}, cloudDir)
		require.Equal(t, 0, code, stderr)
		require.Contains(t, out, "ARG=--version\n")
		out, stderr, code = runCloudWrapper(t, "docker/cloud-tools/rt-stratus", "/usr/local/bin/stratus", []string{"--help"}, cloudDir)
		require.Equal(t, 0, code, stderr)
		require.Contains(t, out, "ARG=--help\n")
	})

	t.Run("wrappers remain valid sh syntax", func(t *testing.T) {
		for _, rel := range []string{
			"docker/cloud-tools/rt-prowler",
			"docker/cloud-tools/rt-pacu",
			"docker/cloud-tools/rt-stratus",
			"docker/cloud-tools/rt-cloud-enum",
			"docker/cloud-tools/rt-cloud-wait",
			"docker/cloud-scoutsuite/rt-cloud-scoutsuite",
		} {
			cmd := exec.Command("sh", "-n", filepath.Join("..", "..", filepath.FromSlash(rel)))
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s: %s", rel, output)
		}
	})
}
