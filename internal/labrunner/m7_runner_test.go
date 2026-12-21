package labrunner

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/phase3"
	"pwnix/internal/sandbox"
)

func TestSecurityM7RunnerUnavailableFailClosed(t *testing.T) {
	ctx := context.Background()

	// Nil dind engine is unavailable with a clear reason; all side-effecting
	// methods fail closed with ErrRunnerUnavailable.
	nilRunner := NewDindRunner(nil, nil)
	avail, err := nilRunner.Available(ctx)
	require.NoError(t, err)
	require.False(t, avail.Available)
	require.Contains(t, avail.Reason, "dind engine is not configured")
	_, err = nilRunner.NetworkEnsure(ctx, NetworkSpec{Name: "pwnix-lab-eng1-net", EngagementID: "eng1", Profile: NetworkProfileIsolated})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	_, err = nilRunner.CreateContainer(ctx, ContainerSpec{})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	_, err = nilRunner.RunEphemeral(ctx, EphemeralSpec{})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))

	// Unreachable dind reports unavailable instead of fake success.
	unreachable, err := dind.New("http://127.0.0.1:1", &http.Client{Timeout: 200 * time.Millisecond})
	require.NoError(t, err)
	downRunner := NewDindRunner(unreachable, nil)
	avail, err = downRunner.Available(ctx)
	require.NoError(t, err)
	require.False(t, avail.Available)
	require.NotEmpty(t, avail.Reason)
	require.NotContains(t, avail.Reason, "available: true")
	status, err := downRunner.EnsureImage(ctx, phase3.ImageLabTools)
	require.Error(t, err)
	require.False(t, status.Available, "unreachable dind must never report image availability")

	// Missing images fail closed; images without a registered lazy builder
	// never build and never report success.
	engine, client := newFakeLabDind(t)
	runner := NewDindRunner(client, nil)
	_, err = runner.EnsureImage(ctx, phase3.ImageLabTools)
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	require.Contains(t, err.Error(), "not present")

	images := sandbox.NewManager(client, "")
	lazyRunner := NewDindRunner(client, images)
	for _, ref := range []string{
		phase3.ImageCaldera,
		phase3.ImageMythic,
		phase3.ImageEmpire,
		"pwnix-lab-unknown:local",
	} {
		_, err := lazyRunner.EnsureImage(ctx, ref)
		require.Error(t, err, ref)
		require.True(t, IsRunnerUnavailable(err), ref)
		require.Contains(t, err.Error(), "no lazy builder registered", ref)
	}
	require.Empty(t, engine.imageBuilds)
	require.Empty(t, engine.imagePulls)

	// Registered Wine image builder still fails closed when the fake dind
	// cannot provide verified provenance labels; success is never reported.
	_, err = lazyRunner.EnsureImage(ctx, phase3.ImageLabWine)
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	require.NotContains(t, err.Error(), "no lazy builder registered")
	require.Contains(t, engine.imageBuilds, phase3.ImageLabWine)

	// Wine runner fails closed when the image cannot be built/verified; no
	// container is created.
	wineEngine, wineClient := newFakeLabDind(t)
	wineEngine.failBuild = true
	wineEngine.images[phase3.ImageLabTools] = true
	wine, err := NewWineRunner(wineClient, sandbox.NewManager(wineClient, ""), "")
	require.NoError(t, err)
	avail, err = wine.Available(ctx)
	require.NoError(t, err)
	require.False(t, avail.Available)
	require.Contains(t, avail.Reason, phase3.ImageLabWine)
	_, err = wine.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: phase3.ImageLabWine,
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	require.Empty(t, wineEngine.containerCreates)

	// QEMU adapter is explicitly notconfigured, never available.
	qemu := NewQEMURunnerAdapter()
	avail, err = qemu.Available(ctx)
	require.NoError(t, err)
	require.False(t, avail.Available)
	require.Contains(t, avail.Reason, "qemu runtime not installed")
	for _, call := range []func() error{
		func() error { _, err := qemu.EnsureImage(ctx, "pwnix-lab-qemu:local"); return err },
		func() error { _, err := qemu.CreateContainer(ctx, ContainerSpec{}); return err },
		func() error { _, err := qemu.RunEphemeral(ctx, EphemeralSpec{}); return err },
		func() error { _, err := qemu.ListOrphans(ctx, "eng1"); return err },
	} {
		err := call()
		require.Error(t, err)
		require.True(t, IsRunnerUnavailable(err))
		require.Contains(t, err.Error(), QEMUNotConfiguredReason)
	}
}

func TestSecurityM7RunnerHardeningIsolatedL2AndBounds(t *testing.T) {
	ctx := context.Background()
	engine, client := newFakeLabDind(t)
	runner := NewDindRunner(client, nil)

	// isolated_l2: internal bridge, no IP masquerade, no fallback gateway.
	l2, err := runner.NetworkEnsure(ctx, NetworkSpec{
		Name: "pwnix-lab-eng1-svc-l2", EngagementID: "eng1",
		Profile: NetworkProfileIsolatedL2,
		Labels:  map[string]string{labelService: "responder"},
	})
	require.NoError(t, err)
	require.True(t, l2.Internal)
	require.Equal(t, NetworkProfileIsolatedL2, l2.Profile)
	require.Len(t, engine.networkCreates, 1)
	netBody := engine.networkCreates[0]
	require.Equal(t, true, netBody["Internal"])
	require.Equal(t, "bridge", netBody["Driver"])
	require.NotContains(t, netBody, "IPAM")
	opts, ok := netBody["Options"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "false", opts["com.docker.network.bridge.enable_ip_masquerade"])
	require.Equal(t, "none", opts["com.docker.network.bridge.gateway_mode_ipv4"])
	require.Equal(t, "none", opts["com.docker.network.bridge.gateway_mode_ipv6"])
	rawNet, err := json.Marshal(netBody)
	require.NoError(t, err)
	for _, forbidden := range []string{"Gateway", "gateway\"", "172.", "host"} {
		if forbidden == "host" {
			require.NotContains(t, strings.ToLower(string(rawNet)), "host")
			continue
		}
		require.NotContains(t, string(rawNet), forbidden)
	}

	// Reject unsafe network specs before any Docker call.
	beforeNetCreates := len(engine.networkCreates)
	for _, spec := range []NetworkSpec{
		{Name: "host", EngagementID: "eng1", Profile: NetworkProfileIsolated},
		{Name: "pwnix-lab-eng1-x", EngagementID: "eng1", Profile: "host"},
		{Name: "rt-egress-eng1", EngagementID: "eng1", Profile: NetworkProfileIsolated},
		{Name: "pwnix-lab-eng1-bad", EngagementID: "", Profile: NetworkProfileIsolated},
	} {
		_, err := runner.NetworkEnsure(ctx, spec)
		require.Error(t, err, spec.Name)
	}
	require.Len(t, engine.networkCreates, beforeNetCreates)

	// Hardened container spec: defaults, non-root, cap drop, no-new-privileges,
	// read-only rootfs, bounded tmpfs, no host socket/network/ports/binds.
	cid, err := runner.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceID: "svc-1", ServiceName: "responder",
		Image: phase3.ImageLabTools,
		Networks: []NetworkAttachment{{
			Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: true,
		}},
		ReadOnlyRootfs: true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, cid)
	require.Len(t, engine.containerCreates, 1)
	body := engine.containerCreates[0]
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, "/work", body["WorkingDir"])
	hc := bodyMap(t, body["HostConfig"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []string{"ALL"}, stringSlice(hc["CapDrop"]))
	require.Equal(t, []string{"no-new-privileges"}, stringSlice(hc["SecurityOpt"]))
	tmpfs := bodyMap(t, hc["Tmpfs"])
	for _, path := range []string{"/tmp", "/work"} {
		opts, ok := tmpfs[path].(string)
		require.True(t, ok, path)
		require.Contains(t, opts, "noexec")
		require.Contains(t, opts, "nosuid")
		require.Contains(t, opts, "nodev")
		require.Contains(t, opts, "size=")
	}
	require.Equal(t, float64(512<<20), hc["Memory"])
	require.Equal(t, float64(500_000_000), hc["NanoCpus"])
	require.Equal(t, float64(256), hc["PidsLimit"])
	require.Equal(t, false, hc["AutoRemove"])
	require.Equal(t, l2.Name, hc["NetworkMode"])
	require.NotEqual(t, "host", hc["NetworkMode"])
	_, hasMounts := hc["Mounts"]
	require.False(t, hasMounts)
	for _, field := range []string{"Privileged", "PortBindings", "Binds", "HostNetwork", "PidMode", "IpcMode", "PublishAllPorts"} {
		require.NotContains(t, hc, field)
	}
	_, hasExposed := body["ExposedPorts"]
	require.False(t, hasExposed)
	rawBody, err := json.Marshal(body)
	require.NoError(t, err)
	for _, forbidden := range []string{"/var/run/docker.sock", "docker.sock", `"Privileged":true`, `"PortBindings"`, `"Binds"`, `"HostNetwork"`} {
		require.NotContains(t, string(rawBody), forbidden)
	}
	// Label values never carry secrets.
	labels := bodyMap(t, body["Labels"])
	for k, v := range labels {
		require.NotContains(t, strings.ToLower(k), "secret")
		require.NotContains(t, strings.ToLower(k), "password")
		require.NotContains(t, strings.ToLower(k), "token")
		require.NotEmpty(t, v)
	}

	// Pids 2048 clamps to effective cap 1024; 31/2049 rejected before create.
	beforeCreates := len(engine.containerCreates)
	_, err = runner.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "sliver", Image: phase3.ImageLabTools,
		Networks:       []NetworkAttachment{{Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: true}},
		ReadOnlyRootfs: true,
		Limits:         ResourceLimits{PidsLimit: 2048},
	})
	require.NoError(t, err)
	hcClamp := bodyMap(t, engine.containerCreates[len(engine.containerCreates)-1]["HostConfig"])
	require.Equal(t, float64(1024), hcClamp["PidsLimit"])
	beforeCreates = len(engine.containerCreates)
	for _, bad := range []ResourceLimits{
		{PidsLimit: 31},
		{PidsLimit: 2049},
		{MemoryBytes: MinMemoryBytes - 1},
		{MemoryBytes: MaxMemoryBytes + 1},
		{NanoCPUs: 0.01},
		{NanoCPUs: 2.5},
	} {
		_, err := runner.CreateContainer(ctx, ContainerSpec{
			EngagementID: "eng1", ServiceName: "sliver", Image: phase3.ImageLabTools,
			Networks:       []NetworkAttachment{{Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: true}},
			ReadOnlyRootfs: true, Limits: bad,
		})
		require.Error(t, err, "%+v", bad)
	}
	require.Len(t, engine.containerCreates, beforeCreates, "invalid limits must not create containers")

	// Unsafe capabilities, non-internal network, writable rootfs rejected.
	for _, spec := range []ContainerSpec{
		{
			EngagementID: "eng1", ServiceName: "x", Image: phase3.ImageLabTools,
			Networks:       []NetworkAttachment{{Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: true}},
			ReadOnlyRootfs: true, Capabilities: []string{"SYS_ADMIN"},
		},
		{
			EngagementID: "eng1", ServiceName: "x", Image: phase3.ImageLabTools,
			Networks:       []NetworkAttachment{{Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: false}},
			ReadOnlyRootfs: true,
		},
		{
			EngagementID: "eng1", ServiceName: "x", Image: phase3.ImageLabTools,
			Networks: []NetworkAttachment{{Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: true}},
		},
		{
			EngagementID: "eng1", ServiceName: "x", Image: phase3.ImageLabTools,
			Networks:       []NetworkAttachment{{Name: "rt-egress", Profile: NetworkProfileIsolated, Internal: true}},
			ReadOnlyRootfs: true,
		},
	} {
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
	require.Len(t, engine.containerCreates, beforeCreates)

	// RunEphemeral fails closed on missing image / bad network / unsafe collect
	// path before container creation.
	missing := EphemeralSpec{
		EngagementID: "eng1", Image: "pwnix-lab-missing:local", Cmd: []string{"/bin/true"},
		NetworkName: l2.Name,
	}
	_, err = runner.RunEphemeral(ctx, missing)
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	engine.images[phase3.ImageLabTools] = true
	for _, mutate := range []func(*EphemeralSpec){
		func(s *EphemeralSpec) { s.NetworkName = "control" },
		func(s *EphemeralSpec) { s.NetworkName = "host" },
		func(s *EphemeralSpec) { s.CollectFiles = []string{"/etc/passwd"} },
		func(s *EphemeralSpec) { s.Cmd = nil },
	} {
		spec := EphemeralSpec{
			EngagementID: "eng1", Image: phase3.ImageLabTools, Cmd: []string{"/bin/true"},
			NetworkName: l2.Name,
		}
		mutate(&spec)
		_, err := runner.RunEphemeral(ctx, spec)
		require.Error(t, err)
	}
	require.Len(t, engine.containerCreates, beforeCreates)

	// Wine runner accepts only its configured image and isolated internal
	// networks; QEMU is always notconfigured.
	engine.images[phase3.ImageLabWine] = true
	wine, err := NewWineRunner(client, nil, "")
	require.NoError(t, err)
	beforeWineCreates := len(engine.containerCreates)
	_, err = wine.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: phase3.ImageLabTools,
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	_, err = wine.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: phase3.ImageLabWine,
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-l2", Profile: NetworkProfileIsolatedL2, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.Error(t, err)
	_, err = wine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", Image: phase3.ImageLabTools, Cmd: []string{"/bin/true"},
		NetworkName: "pwnix-lab-eng1-win-net",
	})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	require.Len(t, engine.containerCreates, beforeWineCreates)
}

func realLabDindClientForTest(t *testing.T) *dind.Client {
	t.Helper()
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	return client
}

// TestM7RunnerLiveSmoke is the guarded real-dind smoke for post-start secret
// injection visibility/mode and the hardened service resource lifecycle. It
// is skipped with an explicit printed reason unless PWNIX_M7_LAB_SMOKE=1 and
// fails clearly when set but dind/images are unavailable. The lab-cloud attach
// check is driven by scripts/lab-cloud-smoke.sh via its
// attach_lab_cloud_to_dind helper.
func TestM7RunnerLiveSmoke(t *testing.T) {
	if os.Getenv("PWNIX_M7_LAB_SMOKE") != "1" {
		t.Skip("reason: PWNIX_M7_LAB_SMOKE not set; real-dind secret injection visibility/mode and service lifecycle smoke skipped (run via scripts/lab-cloud-smoke.sh with PWNIX_LAB_CLOUD_LIVE=1 PWNIX_M7_LAB_SMOKE=1)")
	}
	client := realLabDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("PWNIX_M7_LAB_SMOKE=1 but dind is unreachable at %s: %v", os.Getenv("DOCKER_HOST"), err)
	}
	for _, image := range []string{"pwnix-cloud-tools:local", phase3.ImageLabTools} {
		present, err := client.ImageInspect(ctx, image)
		require.NoError(t, err)
		require.True(t, present, "PWNIX_M7_LAB_SMOKE=1 requires %s built in dind; run PWNIX_TOOLS_BUILD_LIVE=1 live builds first", image)
	}

	t.Run("secret-injection-visibility-mode", func(t *testing.T) {
		pids := int64(64)
		name := "rt-m7-secret-smoke-" + strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000000"), ".", "")
		id, err := client.ContainerCreate(ctx, name, dind.ContainerSpec{
			Image:          "pwnix-cloud-tools:local",
			Entrypoint:     []string{"/usr/local/bin/pwnix-cloud-wait"},
			Cmd:            []string{"/bin/sh", "-c", `stat -c '%a %u %g' /run/pwnix-cloud/credentials`},
			User:           "65532:65532",
			WorkingDir:     "/work",
			ReadOnlyRootfs: true,
			Tmpfs: map[string]string{
				sandbox.CloudRunDir: "rw,noexec,nosuid,size=1m,mode=0700,uid=65532",
				"/tmp":              "rw,noexec,nosuid,size=64m",
			},
			Mounts:      []dind.Mount{{Type: "volume", Target: "/work"}},
			Memory:      128 << 20,
			PidsLimit:   &pids,
			CapDrop:     []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges"},
			NetworkMode: "none",
			AutoRemove:  false,
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cleanupCancel()
			_ = client.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
		})
		require.NoError(t, client.ContainerStart(ctx, id))
		_, err = client.CopyFromContainer(ctx, id, sandbox.CloudRunDir+"/credentials")
		require.Error(t, err, "secret file must not exist before post-start upload")
		dummySecret := []byte("[pwnix-cloud]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = dummy-smoke-secret-value\n")
		require.NoError(t, client.PutArchiveFiles(ctx, id, sandbox.CloudRunDir, []dind.ArchiveFile{{
			Path: "credentials", Data: dummySecret,
			Mode: sandbox.CredentialFileMode, UID: sandbox.SandboxFileUID, GID: sandbox.SandboxFileGID,
		}}))
		require.NoError(t, client.PutArchiveFiles(ctx, id, sandbox.CloudRunDir, []dind.ArchiveFile{{
			Path: ".ready", Mode: sandbox.CredentialFileMode,
			UID: sandbox.SandboxFileUID, GID: sandbox.SandboxFileGID,
		}}))
		code, err := client.ContainerWait(ctx, id)
		require.NoError(t, err)
		require.Equal(t, 0, code)
		stdout, stderr, err := client.ContainerLogs(ctx, id)
		require.NoError(t, err)
		out := string(stdout) + string(stderr)
		require.Contains(t, out, "400 65532 65532")
		require.NotContains(t, out, "dummy-smoke-secret-value")
		require.NotContains(t, out, "AKIAIOSFODNN7EXAMPLE")
	})

	t.Run("service-lifecycle", func(t *testing.T) {
		runner := NewDindRunner(client, nil)
		stamp := strings.ReplaceAll(time.Now().UTC().Format("150405.000000000"), ".", "")
		engID := "smoke-" + stamp
		netName := "pwnix-lab-" + engID + "-svc-net"
		volName := "pwnix-lab-" + engID + "-svc-work"
		netInfo, err := runner.NetworkEnsure(ctx, NetworkSpec{
			Name: netName, EngagementID: engID, Profile: NetworkProfileIsolated,
			Labels: map[string]string{labelService: "atomic"},
		})
		require.NoError(t, err)
		require.True(t, netInfo.Internal)
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cleanupCancel()
			_ = runner.NetworkRemove(cleanupCtx, netName)
		})
		vol, err := runner.VolumeEnsure(ctx, VolumeSpec{
			Name: volName, EngagementID: engID, Labels: map[string]string{labelService: "atomic"},
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cleanupCancel()
			_ = runner.VolumeRemove(cleanupCtx, vol)
		})
		id, err := runner.CreateContainer(ctx, ContainerSpec{
			EngagementID: engID, ServiceID: "svc-" + stamp, ServiceName: "atomic",
			Image: phase3.ImageLabTools,
			Networks: []NetworkAttachment{{
				Name: netInfo.Name, Profile: NetworkProfileIsolated, Internal: true,
			}},
			Volumes: []VolumeSpec{{Name: vol, EngagementID: engID}},
			Labels:  map[string]string{labelService: "atomic"},
			Limits: ResourceLimits{
				MemoryBytes: 256 << 20, NanoCPUs: 0.25, PidsLimit: 128,
				TTL: 5 * time.Minute, Timeout: 30 * time.Second,
			},
			ReadOnlyRootfs: true,
			Tmpfs:          DefaultTmpfs(),
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cleanupCancel()
			_ = runner.RemoveContainer(cleanupCtx, id, true)
		})
		require.NoError(t, runner.StartContainer(ctx, id))
		info, err := runner.InspectContainer(ctx, id)
		require.NoError(t, err)
		require.True(t, info.Running)
		require.NoError(t, runner.StopContainer(ctx, id, 5*time.Second))
		require.NoError(t, runner.RemoveContainer(ctx, id, true))
		_, err = runner.InspectContainer(ctx, id)
		require.ErrorIs(t, err, ErrContainerNotFound)
		require.NoError(t, runner.VolumeRemove(ctx, vol))
		require.NoError(t, runner.NetworkRemove(ctx, netInfo.Name))
		orphans, err := runner.ListOrphans(ctx, engID)
		require.NoError(t, err)
		require.Empty(t, orphans.Containers)
		require.Empty(t, orphans.Networks)
		require.Empty(t, orphans.Volumes)
	})
}

// TestM7RunnerLiveBuildPrereqs is the guarded live-build prerequisite check.
// It prints an explicit skip reason unless PWNIX_TOOLS_BUILD_LIVE=1 and never
// performs builds itself; when enabled it fails clearly if the verified
// canonical images are missing in dind.
func TestM7RunnerLiveBuildPrereqs(t *testing.T) {
	if os.Getenv("PWNIX_TOOLS_BUILD_LIVE") != "1" {
		t.Skip("reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build verification (pwnix-cloud-tools, pwnix-cloud-scoutsuite, pwnix-lab-tools, pwnix-lab-sliver, pwnix-lab-pivot) skipped; covered by sandbox TestCloudToolsLiveBuild and TestM7LabImageLiveBuild")
	}
	client := realLabDindClientForTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("PWNIX_TOOLS_BUILD_LIVE=1 but dind is unreachable: %v", err)
	}
	for _, ref := range []string{
		"pwnix-cloud-tools:local",
		"pwnix-cloud-scoutsuite:local",
		phase3.ImageLabTools,
		phase3.ImageSliver,
		phase3.ImagePivot,
	} {
		present, err := client.ImageInspect(ctx, ref)
		require.NoError(t, err)
		require.True(t, present, "PWNIX_TOOLS_BUILD_LIVE=1 requires built image %s; run the live build tests with PWNIX_TOOLS_BUILD_LIVE=1", ref)
	}
	for _, ref := range []string{phase3.ImageCaldera, phase3.ImageMythic, phase3.ImageEmpire} {
		present, err := client.ImageInspect(ctx, ref)
		require.NoError(t, err)
		require.False(t, present, "skipped image %s must not exist/build (skip policy)", ref)
	}
}
