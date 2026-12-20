package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/phase3"
)

// assertNoHostEscapeFields verifies a docker create body carries no host
// socket, host network/PID/IPC namespace, published port, bind mount or
// privileged flag.
func assertNoHostEscapeFields(t *testing.T, body []byte, decoded map[string]any, hc map[string]any) {
	t.Helper()
	raw := string(body)
	for _, forbidden := range []string{
		"/var/run/docker.sock", "docker.sock", `"Privileged":true`,
		`"Binds"`, `"PortBindings"`, `"HostNetwork"`, `"PidMode"`, `"IpcMode"`,
		`"PublishAllPorts":true`,
	} {
		require.NotContains(t, raw, forbidden, "container create body must not contain %s", forbidden)
	}
	_, hasPrivileged := hc["Privileged"]
	require.False(t, hasPrivileged)
	_, hasBinds := hc["Binds"]
	require.False(t, hasBinds)
	_, hasPorts := hc["PortBindings"]
	require.False(t, hasPorts)
	_, hasHostNetwork := hc["HostNetwork"]
	require.False(t, hasHostNetwork)
	_, hasExposed := decoded["ExposedPorts"]
	require.False(t, hasExposed)
	for _, field := range []string{"Hostname", "Domainname", "PidMode", "IpcMode", "UTSMode", "UsernsMode"} {
		_, exists := hc[field]
		require.False(t, exists, "unexpected %s field", field)
	}
}

func TestSecurityM7CloudContainerHardeningPostStartInjectionAndBounds(t *testing.T) {
	fe := newFakeEngine(t)
	var logs bytes.Buffer
	logs.Write(fakeLogFrame(1, "stdout supersecretvalue AKIAIOSFODNN7EXAMPLE\n"))
	logs.Write(fakeLogFrame(2, "stderr "+strings.Repeat("Z", 2048)))
	fe.setLogsBody(logs.Bytes())
	m := NewManager(fe.client(t), t.TempDir())

	spec := cloudTestSpec()
	spec.MaxOutputBytes = 128
	spec.Timeout = 2 * time.Second
	res, err := m.RunCloudTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", res.ContainerID)
	require.Equal(t, 0, res.ExitCode)

	// Bounded + redacted logs.
	require.True(t, res.Truncated, "oversized logs must be flagged truncated")
	require.LessOrEqual(t, len(res.Stdout), 128)
	require.NotContains(t, string(res.Stdout), "supersecretvalue")
	require.NotContains(t, string(res.Stdout), "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, string(res.Stderr), "supersecretvalue")
	require.Contains(t, string(res.Stdout), "[REDACTED]")

	// Container create body hardening contract.
	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	hc := hostConfigOf(t, body)
	require.Equal(t, "pwnix-cloud-tools:local", body["Image"])
	require.Equal(t, []any{"/usr/local/bin/pwnix-cloud-wait"}, body["Entrypoint"])
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, "/work", body["WorkingDir"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, map[string]any{
		"/run/pwnix-cloud": "rw,noexec,nosuid,size=1m,mode=0700,uid=65532",
		"/tmp":             "rw,noexec,nosuid,size=64m",
	}, hc["Tmpfs"])
	require.Equal(t, []any{map[string]any{"Type": "volume", "Target": "/work"}}, hc["Mounts"])
	require.Equal(t, "pwnix-cloud-eng-1", hc["NetworkMode"])
	require.Equal(t, false, hc["AutoRemove"])
	require.Equal(t, float64(512<<20), hc["Memory"])
	require.Equal(t, float64(500_000_000), hc["NanoCpus"])
	require.Equal(t, float64(256), hc["PidsLimit"])
	_, hasCapAdd := hc["CapAdd"]
	require.False(t, hasCapAdd)
	assertNoHostEscapeFields(t, createReqs[0].Body, body, hc)

	// Secret bytes never appear in container create/start requests, only in
	// post-start archive uploads.
	for _, req := range fe.requestsFor("container-create") {
		require.NotContains(t, string(req.Body), "supersecretvalue")
		require.NotContains(t, string(req.Body), "AKIAIOSFODNN7EXAMPLE")
	}
	require.Empty(t, fe.requestsFor("container-start")[0].Body)

	// Upload order: start strictly before any archive, credentials/data before
	// readiness marker, all before wait/logs/remove.
	startIdx := fe.firstOpIndex(t, "container-start")
	archiveIdxs := fe.opIndexes("container-archive")
	require.Len(t, archiveIdxs, 2)
	require.Greater(t, archiveIdxs[0], startIdx, "no pre-start PutArchive allowed")
	require.Greater(t, archiveIdxs[1], archiveIdxs[0])
	require.Less(t, archiveIdxs[1], fe.firstOpIndex(t, "container-wait"))
	require.Less(t, fe.firstOpIndex(t, "container-wait"), fe.firstOpIndex(t, "container-logs"))
	require.Less(t, fe.firstOpIndex(t, "container-logs"), fe.firstOpIndex(t, "container-remove"))

	view := fe.containerView("cid-1")
	require.True(t, view.Started)
	require.True(t, view.Removed)
	require.True(t, view.VolumesRemoved)
	require.Len(t, view.ArchiveCalls, 2)
	for _, call := range view.ArchiveCalls {
		require.Equal(t, CloudRunDir, call.Path)
	}
	entries := readCloudTar(t, view.ArchiveCalls[0].Tar)
	require.Len(t, entries, 3)
	byName := map[string]cloudTarEntry{}
	for _, e := range entries {
		byName[e.Name] = e
		require.Equal(t, 65532, e.UID)
		require.Equal(t, 65532, e.GID)
		require.Equal(t, byte(tar.TypeReg), e.Type)
		require.Empty(t, e.Link)
	}
	require.Equal(t, int64(0o400), byName["credentials"].Mode)
	require.Equal(t, int64(0o400), byName["config"].Mode)
	require.Equal(t, int64(0o444), byName["data.json"].Mode)
	ready := readCloudTar(t, view.ArchiveCalls[1].Tar)
	require.Len(t, ready, 1)
	require.Equal(t, ".ready", ready[0].Name)
	require.Equal(t, int64(0o400), ready[0].Mode)
	require.Equal(t, 65532, ready[0].UID)
	require.Equal(t, 65532, ready[0].GID)
	require.Empty(t, ready[0].Content)

	// Pids boundary/clamp contract: default 256, schema bounds 32..2048,
	// effective cap 1024, out-of-range rejected before any Docker request.
	fe2 := newFakeEngine(t)
	m2 := NewManager(fe2.client(t), t.TempDir())
	clamped := cloudTestSpec()
	clamped.Limits = &EffectiveLimits{MemoryBytes: 8 << 30, NanoCPUs: 4.0, PidsLimit: 2048}
	clamped.ContainerName = "pwnix-cloud-clamp"
	_, err = m2.RunCloudTool(context.Background(), clamped)
	require.NoError(t, err)
	hc2 := hostConfigOf(t, decodeBodyMap(t, fe2.requestsFor("container-create")[0].Body))
	require.Equal(t, float64(1024), hc2["PidsLimit"])
	require.Equal(t, float64(4<<30), hc2["Memory"])
	require.Equal(t, float64(2_000_000_000), hc2["NanoCpus"])

	fe3 := newFakeEngine(t)
	m3 := NewManager(fe3.client(t), t.TempDir())
	for _, bad := range []*EffectiveLimits{
		{PidsLimit: 31},
		{PidsLimit: 2049},
		{MemoryBytes: 64<<20 - 1},
		{NanoCPUs: 0.04},
	} {
		s := cloudTestSpec()
		s.Limits = bad
		_, err := m3.RunCloudTool(context.Background(), s)
		require.Error(t, err, "limits %+v must be rejected", bad)
	}
	require.Empty(t, fe3.opSnapshot(), "invalid limits must fail before any Docker request")
	s := cloudTestSpec()
	s.Limits = &EffectiveLimits{PidsLimit: 32}
	_, err = m3.RunCloudTool(context.Background(), s)
	require.NoError(t, err)
	hc3 := hostConfigOf(t, decodeBodyMap(t, fe3.requestsFor("container-create")[0].Body))
	require.Equal(t, float64(32), hc3["PidsLimit"])
}

func TestSecurityM7LabContainerHardeningNetworkAndBounds(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage(phase3.ImageLabTools)
	var logs bytes.Buffer
	logs.Write(fakeLogFrame(1, strings.Repeat("L", 2048)))
	fe.setLogsBody(logs.Bytes())
	m := NewManager(fe.client(t), t.TempDir())
	spec := labTestSpec()
	spec.MaxOutputBytes = 128
	spec.Limits = &EffectiveLimits{MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: 2048}
	res, err := m.RunLabTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode)
	require.True(t, res.Truncated)
	require.LessOrEqual(t, len(res.Stdout), 128)

	// Network: internal bridge, no masquerade, no gateway.
	netReqs := fe.requestsFor("network-create")
	require.Len(t, netReqs, 1)
	netBody := decodeBodyMap(t, netReqs[0].Body)
	require.Equal(t, true, netBody["Internal"])
	require.Equal(t, "bridge", netBody["Driver"])
	netOpts, ok := netBody["Options"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "false", netOpts["com.docker.network.bridge.enable_ip_masquerade"])
	require.Equal(t, "none", netOpts["com.docker.network.bridge.gateway_mode_ipv4"])
	require.Equal(t, "none", netOpts["com.docker.network.bridge.gateway_mode_ipv6"])

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	hc := hostConfigOf(t, body)
	require.Equal(t, phase3.ImageLabTools, body["Image"])
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, map[string]any{"/tmp": "rw,noexec,nosuid,nodev,size=64m"}, hc["Tmpfs"])
	require.Equal(t, []any{map[string]any{"Type": "volume", "Target": "/work"}}, hc["Mounts"])
	require.Contains(t, hc["NetworkMode"].(string), "pwnix-lab-ephem-iso-")
	require.Equal(t, float64(512<<20), hc["Memory"])
	require.Equal(t, float64(500_000_000), hc["NanoCpus"])
	require.Equal(t, float64(1024), hc["PidsLimit"], "pids above cap must clamp to 1024")
	require.Equal(t, false, hc["AutoRemove"])
	assertNoHostEscapeFields(t, createReqs[0].Body, body, hc)
	require.True(t, fe.containerView("cid-1").Removed)
	require.True(t, fe.containerView("cid-1").VolumesRemoved)

	// Default effective pids limit is 256.
	fe2 := newFakeEngine(t)
	fe2.markImage(phase3.ImageLabTools)
	m2 := NewManager(fe2.client(t), t.TempDir())
	_, err = m2.RunLabTool(context.Background(), labTestSpec())
	require.NoError(t, err)
	hcDefault := hostConfigOf(t, decodeBodyMap(t, fe2.requestsFor("container-create")[0].Body))
	require.Equal(t, float64(256), hcDefault["PidsLimit"])
	require.Equal(t, float64(512<<20), hcDefault["Memory"])
	require.Equal(t, float64(500_000_000), hcDefault["NanoCpus"])

	// Schema bounds 32..2048 rejected outside range before any network or
	// container side effect; lab-windows uses its own internal no-gateway net.
	fe3 := newFakeEngine(t)
	fe3.markImage(phase3.ImageLabTools)
	m3 := NewManager(fe3.client(t), t.TempDir())
	for _, pids := range []int{31, 2049} {
		bad := labTestSpec()
		bad.Limits = &EffectiveLimits{PidsLimit: pids}
		_, err := m3.RunLabTool(context.Background(), bad)
		require.Error(t, err, "pids %d", pids)
	}
	require.Empty(t, fe3.opSnapshot(), "invalid pids must fail before network/container creation")

	fe4 := newFakeEngine(t)
	fe4.markImage(phase3.ImageLabWine)
	m4 := NewManager(fe4.client(t), t.TempDir())
	windows := labTestSpec()
	windows.Image = phase3.ImageLabWine
	windows.Profile = "lab-windows"
	windows.Cmd = []string{"/usr/local/bin/pwnix-atomic", "--technique-id", "T1082", "--target-profile", "windows_wine"}
	_, err = m4.RunLabTool(context.Background(), windows)
	require.NoError(t, err)
	winNet := decodeBodyMap(t, fe4.requestsFor("network-create")[0].Body)
	require.Equal(t, true, winNet["Internal"])
	winLabels, ok := winNet["Labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "lab-windows", winLabels["rt.m7.profile"])
	winNetName, _ := winNet["Name"].(string)
	require.True(t, strings.HasPrefix(winNetName, labEphemeralNetworkPrefix+"win-"))
	winOpts, ok := winNet["Options"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "none", winOpts["com.docker.network.bridge.gateway_mode_ipv4"])
}
