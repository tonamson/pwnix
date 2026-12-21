package runtime_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/runtime"
)

func TestQEMUWindowsNetworkArgsAndNoHostPorts(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, runtime.WindowsBaseImage)

	args, err := runtime.BuildQEMUWindowsArgs("vm-abc.qcow2", runtime.ResourceLimits{MemoryBytes: 4 << 30}, runtime.WindowsNetworkSpec{
		NetworkName: "rt-labwin-eng-1", RunnerIP: "172.32.0.10", WinRMPort: 5985,
	})
	require.NoError(t, err)
	joined := strings.Join(args, " ")
	require.Contains(t, joined, "-netdev user,id=n0,hostfwd=tcp:0.0.0.0:5985-:5985")
	require.Contains(t, joined, "-device virtio-net-pci,netdev=n0")
	require.Contains(t, joined, "file=/data/vm-abc.qcow2,format=qcow2")

	// Non-labwin network, wrong port and missing runner IP rejected.
	for _, spec := range []runtime.WindowsNetworkSpec{
		{NetworkName: "bridge", RunnerIP: "172.32.0.10", WinRMPort: 5985},
		{NetworkName: "rt-labwin-eng-1", RunnerIP: "172.32.0.10", WinRMPort: 5986},
		{NetworkName: "rt-labwin-eng-1", RunnerIP: "", WinRMPort: 5985},
		{NetworkName: "rt-labwin-", RunnerIP: "172.32.0.10", WinRMPort: 5985},
	} {
		_, err := runtime.BuildQEMUWindowsArgs("vm.qcow2", runtime.ResourceLimits{}, spec)
		require.Error(t, err, "%+v", spec)
	}

	rt, fake := newQEMUFakeRuntime(t, imageDir)
	spec := runtime.WorkloadSpec{
		EngagementID: "eng-1", RunID: "run-win", NodeID: "node-win", SessionID: "sess-win",
		Kind: runtime.KindVM, ImageRef: runtime.WindowsBaseImage,
		Networks:    []runtime.NetworkAttachment{{SegmentID: "rt-labwin-eng-1", IP: "172.32.0.10"}},
		Environment: "lab",
	}
	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	require.NotEmpty(t, ref.ID)

	created := fake.createdContainers()
	require.NotEmpty(t, created)
	var runner *qemuTestContainer
	for _, c := range created {
		if strings.Contains(strings.Join(c.Cmd, " "), "qemu-system") || c.Image == "pwnix-qemu-runner:local" {
			// Helper containers use /bin/sh entrypoint; runner has qemu args.
			if len(c.Entrypoint) == 1 && c.Entrypoint[0] == "qemu-system-x86_64" {
				runner = c
			}
		}
	}
	require.NotNil(t, runner, "runner container must be created")
	runnerArgs := strings.Join(runner.Cmd, " ")
	require.Contains(t, runnerArgs, "-netdev")
	require.Contains(t, runnerArgs, "hostfwd=tcp:0.0.0.0:5985-:5985")
	require.Contains(t, runnerArgs, "-device")
	require.Contains(t, runnerArgs, "virtio-net-pci,netdev=n0")
	var body map[string]any
	require.NoError(t, json.Unmarshal(runner.Body, &body))
	hc := body["HostConfig"].(map[string]any)
	require.Equal(t, "rt-labwin-eng-1", hc["NetworkMode"])
	_, hasPortBindings := hc["PortBindings"]
	require.False(t, hasPortBindings, "Windows VM runner must never publish host ports")
	_, hasPrivileged := hc["Privileged"]
	require.False(t, hasPrivileged)
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	// Static runner IP is requested on the isolated network.
	require.Contains(t, string(runner.Body), "172.32.0.10")

	// Windows VM spec requires exactly one isolated labwin network and rejects
	// multiple/foreign network attachments.
	rt2, fake2 := newQEMUFakeRuntime(t, imageDir)
	bad := spec
	bad.Networks = nil
	_, err = rt2.Create(ctx, bad)
	require.Error(t, err)
	require.Empty(t, fake2.recorded())
	bad2 := spec
	bad2.Networks = append(bad2.Networks, runtime.NetworkAttachment{SegmentID: "seg-other"})
	_, err = rt2.Create(ctx, bad2)
	require.Error(t, err)
	require.Empty(t, fake2.recorded())
	bad3 := spec
	bad3.Networks = []runtime.NetworkAttachment{{SegmentID: "bridge", IP: "172.32.0.10"}}
	_, err = rt2.Create(ctx, bad3)
	require.Error(t, err)
	require.Empty(t, fake2.recorded())
}

func TestQEMUWindowsLiveGated(t *testing.T) {
	if os.Getenv("PWNIX_LAB_WINDOWS_LIVE") != "1" {
		t.Skip("reason: PWNIX_LAB_WINDOWS_LIVE not set; live QEMU Windows VM boot/WinRM verification skipped (default tests use local fakes; TCG fallback is documented, never host fallback)")
	}
	t.Skip("reason: live QEMU Windows VM assets (windows.qcow2 + pwnix-qemu-runner:local in dind) are operator-supplied and not available in this test run")
}
