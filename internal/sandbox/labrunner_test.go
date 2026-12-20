package sandbox

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/phase3"
)

func labTestSpec() LabToolRunSpec {
	return LabToolRunSpec{
		EngagementID:     "eng-1",
		RunID:            "run-1",
		ToolInvocationID: "inv-1",
		ContainerName:    "pwnix-lab-test",
		Image:            phase3.ImageLabTools,
		Profile:          "lab-isolated",
		Cmd:              []string{"/usr/local/bin/pwnix-msf", "--module-id", "auxiliary/scanner/http/http_version", "--target", "example.com"},
		MaxOutputBytes:   4096,
		Timeout:          2 * time.Second,
	}
}

func TestLabEnsureNetworkInternalNoGatewayNoMasquerade(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	// Lab image present.
	fe.markImage(phase3.ImageLabTools)

	netInfo, err := m.EnsureLabNetwork(context.Background(), "eng-1", "lab-isolated")
	require.NoError(t, err)
	require.Contains(t, netInfo.Name, "pwnix-lab-ephem-iso-")
	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, true, body["Internal"])
	require.Equal(t, "bridge", body["Driver"])
	labels, ok := body["Labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "true", labels["rt.m7.ephemeral"])
	require.Equal(t, "eng-1", labels["rt.engagement"])
	require.Equal(t, "lab-isolated", labels["rt.m7.profile"])
	options, ok := body["Options"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "false", options["com.docker.network.bridge.enable_ip_masquerade"])
	require.Equal(t, "none", options["com.docker.network.bridge.gateway_mode_ipv4"])
	require.Equal(t, "none", options["com.docker.network.bridge.gateway_mode_ipv6"])

	// Reuse does not create a second network.
	again, err := m.EnsureLabNetwork(context.Background(), "eng-1", "lab-isolated")
	require.NoError(t, err)
	require.Equal(t, netInfo.Name, again.Name)
	require.Len(t, fe.requestsFor("network-create"), 1)

	// Invalid profile fails closed.
	_, err = m.EnsureLabNetwork(context.Background(), "eng-1", "host")
	require.Error(t, err)
}

func TestLabRunToolHardeningLimitsAndCleanup(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage(phase3.ImageLabTools)
	var logs bytes.Buffer
	logs.Write(fakeLogFrame(1, "stdout line\n"))
	logs.Write(fakeLogFrame(2, "stderr line\n"))
	fe.setLogsBody(logs.Bytes())
	m := NewManager(fe.client(t), t.TempDir())
	spec := labTestSpec()
	spec.Limits = &EffectiveLimits{MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: 2048}
	res, err := m.RunLabTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", res.ContainerID)
	require.Equal(t, 0, res.ExitCode)
	require.Contains(t, string(res.Stdout), "stdout line")
	require.Contains(t, string(res.Stderr), "stderr line")

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, phase3.ImageLabTools, body["Image"])
	require.Equal(t, []any{"/usr/local/bin/pwnix-msf", "--module-id", "auxiliary/scanner/http/http_version", "--target", "example.com"}, body["Cmd"])
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, "/work", body["WorkingDir"])
	hc := hostConfigOf(t, body)
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, map[string]any{"/tmp": "rw,noexec,nosuid,nodev,size=64m"}, hc["Tmpfs"])
	require.Equal(t, []any{map[string]any{"Type": "volume", "Target": "/work"}}, hc["Mounts"])
	require.Equal(t, float64(512<<20), hc["Memory"])
	require.Equal(t, float64(500000000), hc["NanoCpus"])
	require.Equal(t, float64(1024), hc["PidsLimit"], "pids above cap must clamp to 1024")
	require.Equal(t, false, hc["AutoRemove"])
	require.Contains(t, hc["NetworkMode"].(string), "pwnix-lab-ephem-iso-")
	_, hasPorts := hc["PortBindings"]
	require.False(t, hasPorts)
	_, hasExposed := body["ExposedPorts"]
	require.False(t, hasExposed)
	_, hasPrivileged := hc["Privileged"]
	require.False(t, hasPrivileged)
	_, hasBinds := hc["Binds"]
	require.False(t, hasBinds)
	labels, ok := body["Labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "true", labels["rt.m7.ephemeral"])
	require.Equal(t, "lab-isolated", labels["rt.m7.profile"])
	require.Equal(t, "run-1", labels["rt.m7.run"])

	// Ordered lifecycle: network -> create -> start -> wait -> logs -> remove.
	require.Less(t, fe.firstOpIndex(t, "network-inspect"), fe.firstOpIndex(t, "container-create"))
	require.Less(t, fe.firstOpIndex(t, "container-create"), fe.firstOpIndex(t, "container-start"))
	require.Less(t, fe.firstOpIndex(t, "container-start"), fe.firstOpIndex(t, "container-wait"))
	require.Less(t, fe.firstOpIndex(t, "container-wait"), fe.firstOpIndex(t, "container-logs"))
	require.Less(t, fe.firstOpIndex(t, "container-logs"), fe.firstOpIndex(t, "container-remove"))
	view := fe.containerView("cid-1")
	require.True(t, view.Started)
	require.True(t, view.Removed)
	require.True(t, view.VolumesRemoved)
}

func TestLabRunToolValidationAndDefaults(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage(phase3.ImageLabTools)
	m := NewManager(fe.client(t), t.TempDir())
	// Default limits when nil.
	spec := labTestSpec()
	res, err := m.RunLabTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", res.ContainerID)
	body := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	hc := hostConfigOf(t, body)
	require.Equal(t, float64(256), hc["PidsLimit"])
	require.Equal(t, float64(512<<20), hc["Memory"])
	require.Equal(t, float64(500000000), hc["NanoCpus"])

	for _, tc := range []struct {
		name   string
		mutate func(*LabToolRunSpec)
	}{
		{"wrong image for isolated profile", func(s *LabToolRunSpec) { s.Image = phase3.ImageLabWine }},
		{"unknown profile", func(s *LabToolRunSpec) { s.Profile = "host" }},
		{"empty cmd", func(s *LabToolRunSpec) { s.Cmd = nil }},
		{"control char cmd", func(s *LabToolRunSpec) { s.Cmd = []string{"/bin/sh", "x\n"} }},
		{"pids below min", func(s *LabToolRunSpec) { s.Limits = &EffectiveLimits{PidsLimit: 31} }},
		{"pids above schema max", func(s *LabToolRunSpec) { s.Limits = &EffectiveLimits{PidsLimit: 2049} }},
		{"memory above max", func(s *LabToolRunSpec) { s.Limits = &EffectiveLimits{MemoryBytes: 4<<30 + 1} }},
		{"cpu above max", func(s *LabToolRunSpec) { s.Limits = &EffectiveLimits{NanoCPUs: 2.1} }},
		{"collect escape", func(s *LabToolRunSpec) { s.CollectFiles = []string{"/etc/passwd"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := labTestSpec()
			tc.mutate(&s)
			_, err := m.RunLabTool(context.Background(), s)
			require.Error(t, err)
		})
	}
}
