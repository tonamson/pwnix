package labrunner

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/sandbox"
)

var (
	_ Runner = (*DindRunner)(nil)
	_ Runner = (*WineRunner)(nil)
	_ Runner = (*QEMURunnerAdapter)(nil)
)

func TestResourceLimitsAndAllowlists(t *testing.T) {
	limits, err := NormalizeResourceLimits(ResourceLimits{})
	require.NoError(t, err)
	require.Equal(t, ResourceLimits{
		MemoryBytes: DefaultMemoryBytes,
		NanoCPUs:    DefaultNanoCPUs,
		PidsLimit:   DefaultPidsLimit,
		TTL:         DefaultTTL,
		Timeout:     DefaultTimeout,
	}, limits)

	// Pids above the execution cap are clamped; schema-level bounds stay 32..2048.
	clamped, err := NormalizeResourceLimits(ResourceLimits{PidsLimit: 2048})
	require.NoError(t, err)
	require.Equal(t, CapPidsLimit, clamped.PidsLimit)
	require.NoError(t, ValidateResourceLimits(ResourceLimits{
		MemoryBytes: 1024 * 1024 * 1024, NanoCPUs: 1.0, PidsLimit: 2048,
		TTL: 10 * time.Minute, Timeout: 10 * time.Second,
	}))
	require.Error(t, ValidateResourceLimits(ResourceLimits{}))

	for _, tc := range []ResourceLimits{
		{MemoryBytes: MinMemoryBytes - 1},
		{MemoryBytes: MaxMemoryBytes + 1},
		{NanoCPUs: 0.04},
		{NanoCPUs: 2.01},
		{PidsLimit: 31},
		{PidsLimit: 2049},
		{TTL: 59 * time.Second},
		{TTL: 7201 * time.Second},
		{Timeout: 500 * time.Millisecond},
		{Timeout: 3601 * time.Second},
	} {
		_, err := NormalizeResourceLimits(tc)
		require.Error(t, err, "limits should reject: %+v", tc)
	}

	require.NoError(t, ValidateCapabilities(nil))
	require.NoError(t, ValidateCapabilities([]string{CapabilityNetRaw, CapabilityNetAdmin}))
	for _, caps := range [][]string{
		{"SYS_ADMIN"},
		{"NET_RAW", "NET_RAW"},
		{"privileged"},
		{""},
	} {
		require.Error(t, ValidateCapabilities(caps))
	}

	require.Error(t, ValidateNetworkAttachment(NetworkAttachment{Name: "control", Profile: NetworkProfileIsolated, Internal: true}))
	require.Error(t, ValidateNetworkAttachment(NetworkAttachment{Name: "pwnix-lab-x", Profile: NetworkProfileIsolated, Internal: false}))
	require.Error(t, ValidateNetworkAttachment(NetworkAttachment{Name: "pwnix-lab-x", Profile: "host", Internal: true}))
	require.NoError(t, ValidateNetworkAttachment(NetworkAttachment{Name: "pwnix-lab-x", Profile: NetworkProfileIsolatedL2, Internal: true}))
}

func TestImageRefValidation(t *testing.T) {
	require.NoError(t, ValidateLocalImageRef("pwnix-lab-wine:local"))
	require.NoError(t, ValidateImageRef("pwnix-lab-sliver:local"))
	for _, ref := range []string{
		"", " docker.io/pwnix-lab-wine:local", "pwnix-lab-wine", "pwnix-lab-wine:", ":local",
		"pwnix-lab-wine:local\n", "pwnix-lab-wine:local/extra", "PWNIX_LAB-wine:local",
		"pwnix-lab-wine:local:extra", "pwnix-lab-wine:local..x",
	} {
		require.Error(t, ValidateLocalImageRef(ref), "local ref should reject %q", ref)
	}
}

func TestQEMUAdapterNotConfigured(t *testing.T) {
	ctx := context.Background()
	q := NewQEMURunnerAdapter()
	require.Equal(t, "qemu", q.Name())
	avail, err := q.Available(ctx)
	require.NoError(t, err)
	require.False(t, avail.Available)
	require.Contains(t, avail.Reason, "qemu runtime not installed")

	calls := []struct {
		name string
		err  error
	}{
		{"ensure_image", func() error { _, err := q.EnsureImage(ctx, "pwnix-lab-qemu:local"); return err }()},
		{"network_ensure", func() error { _, err := q.NetworkEnsure(ctx, NetworkSpec{}); return err }()},
		{"network_remove", q.NetworkRemove(ctx, "pwnix-lab-x")},
		{"volume_ensure", func() error { _, err := q.VolumeEnsure(ctx, VolumeSpec{}); return err }()},
		{"volume_remove", q.VolumeRemove(ctx, "pwnix-lab-x")},
		{"create_container", func() error { _, err := q.CreateContainer(ctx, ContainerSpec{}); return err }()},
		{"start_container", q.StartContainer(ctx, "c")},
		{"stop_container", q.StopContainer(ctx, "c", time.Second)},
		{"remove_container", q.RemoveContainer(ctx, "c", true)},
		{"inspect_container", func() error { _, err := q.InspectContainer(ctx, "c"); return err }()},
		{"container_logs", func() error { _, err := q.ContainerLogs(ctx, "c", 10); return err }()},
		{"list_orphans", func() error { _, err := q.ListOrphans(ctx, "eng"); return err }()},
		{"run_ephemeral", func() error { _, err := q.RunEphemeral(ctx, EphemeralSpec{}); return err }()},
	}
	for _, tc := range calls {
		require.Error(t, tc.err, "call %s", tc.name)
		require.True(t, IsRunnerUnavailable(tc.err), "call %s must be ErrRunnerUnavailable", tc.name)
		require.Contains(t, tc.err.Error(), "qemu runtime not installed (V2 U1 runtime adapter)")
	}
}

func TestWineRunnerAvailabilityAndHardening(t *testing.T) {
	ctx := context.Background()
	engine, client := newFakeLabDind(t)

	// Env override validation: remote/invalid refs rejected; default is local.
	_, err := NewWineRunner(client, nil, "docker.io/pwnix-lab-wine:local")
	require.Error(t, err)
	_, err = NewWineRunner(client, nil, "pwnix-lab-wine")
	require.Error(t, err)
	t.Setenv(WineImageEnv, "ghcr.io/abc/wine:local")
	_, err = NewWineRunnerFromEnv(client, nil)
	require.Error(t, err)
	t.Setenv(WineImageEnv, "pwnix-lab-wine-override:local")
	wineOverride, err := NewWineRunnerFromEnv(client, nil)
	require.NoError(t, err)
	require.Equal(t, "pwnix-lab-wine-override:local", wineOverride.ImageRef)
	t.Setenv(WineImageEnv, "")
	wineEnvDefault, err := NewWineRunnerFromEnv(client, nil)
	require.NoError(t, err)
	require.Equal(t, WineImageRef, wineEnvDefault.ImageRef)

	// Missing/unregistered image fails closed with clear ErrRunnerUnavailable.
	unregistered := "pwnix-lab-wine-unregistered:local"
	wine, err := NewWineRunner(client, sandbox.NewManager(client, ""), unregistered)
	require.NoError(t, err)
	require.Equal(t, "wine", wine.Name())
	avail, err := wine.Available(ctx)
	require.NoError(t, err)
	require.False(t, avail.Available)
	require.Contains(t, avail.Reason, "not registered")
	status, err := wine.EnsureImage(ctx, unregistered)
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	require.False(t, status.Available)
	require.Contains(t, err.Error(), "not registered")

	// Present Wine image is available and executes hardened container on an
	// isolated internal network only.
	engine.images[WineImageRef] = true
	wineDefault, err := NewWineRunner(client, nil, "")
	require.NoError(t, err)
	require.Equal(t, WineImageRef, wineDefault.ImageRef)
	avail, err = wineDefault.Available(ctx)
	require.NoError(t, err)
	require.True(t, avail.Available)

	// Wrong image and non-isolated network are rejected.
	_, err = wineDefault.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: "pwnix-lab-sliver:local",
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	_, err = wineDefault.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: WineImageRef,
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-l2", Profile: NetworkProfileIsolatedL2, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.Error(t, err)
	_, err = wineDefault.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: WineImageRef,
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-net", Profile: NetworkProfileIsolated, Internal: false}},
		ReadOnlyRootfs: true,
	})
	require.Error(t, err)

	cid, err := wineDefault.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: WineImageRef,
		Cmd:            []string{"/usr/local/bin/rt-rubeus"},
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-win-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, cid)
	require.NotEmpty(t, engine.containerCreates)
	body := engine.containerCreates[len(engine.containerCreates)-1]
	require.Equal(t, SandboxUser, body["User"])
	hc := bodyMap(t, body["HostConfig"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, "pwnix-lab-eng1-win-net", hc["NetworkMode"])
	require.NotContains(t, hc, "CapAdd")
	require.Equal(t, []string{"ALL"}, stringSlice(hc["CapDrop"]))
	labels := bodyMap(t, body["Labels"])
	require.Equal(t, "rubeus", labels[labelService])

	// Lazy Wine image build uses the sandbox image registry/mgr hook.
	lazyRef := "pwnix-lab-wine-lazy-test:local"
	if _, ok := sandbox.LookupToolImage(lazyRef); !ok {
		require.NoError(t, sandbox.RegisterToolImage(sandbox.ToolImageSpec{
			ImageRef: lazyRef, BaseImageRef: "alpine:3.22",
			Dockerfile: "FROM alpine:3.22\n",
		}))
	}
	engine.images["alpine:3.22"] = true
	lazyWine, err := NewWineRunner(client, sandbox.NewManager(client, ""), lazyRef)
	require.NoError(t, err)
	st, err := lazyWine.EnsureImage(ctx, lazyRef)
	require.NoError(t, err)
	require.True(t, st.Available)
	require.Contains(t, engine.imageBuilds, lazyRef)

	// Build failure is unavailable, never fake success.
	failRef := "pwnix-lab-wine-build-fail-test:local"
	if _, ok := sandbox.LookupToolImage(failRef); !ok {
		require.NoError(t, sandbox.RegisterToolImage(sandbox.ToolImageSpec{
			ImageRef: failRef, BaseImageRef: "alpine:3.22",
			Dockerfile: "FROM alpine:3.22\n",
		}))
	}
	engine.failBuild = true
	failWine, err := NewWineRunner(client, sandbox.NewManager(client, ""), failRef)
	require.NoError(t, err)
	status, err = failWine.EnsureImage(ctx, failRef)
	require.Error(t, err)
	require.False(t, status.Available)
	require.True(t, IsRunnerUnavailable(err))
	require.Contains(t, strings.ToLower(status.Reason), "build")
}

func TestWineRunnerRunEphemeralEnforcesImageNetworkAndOverride(t *testing.T) {
	ctx := context.Background()
	engine, client := newFakeLabDind(t)
	engine.images[WineImageRef] = true
	wine, err := NewWineRunner(client, nil, "")
	require.NoError(t, err)
	_, err = wine.NetworkEnsure(ctx, NetworkSpec{
		Name: "pwnix-lab-eng1-win-net", EngagementID: "eng1", Profile: NetworkProfileIsolated,
	})
	require.NoError(t, err)

	// Wrong image fails closed before creating a container.
	createsBefore := len(engine.containerCreates)
	_, err = wine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: "pwnix-lab-sliver:local",
		Cmd: []string{"/usr/local/bin/rt-rubeus"}, NetworkName: "pwnix-lab-eng1-win-net",
	})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	require.Equal(t, createsBefore, len(engine.containerCreates))

	// Missing/non-internal network is rejected.
	_, err = wine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: WineImageRef,
		Cmd: []string{"/usr/local/bin/rt-rubeus"}, NetworkName: "pwnix-lab-eng1-missing-net",
	})
	require.Error(t, err)
	engine.networks["pwnix-lab-eng1-public-net"] = &fakeLabNetwork{
		ID: "net-public", Name: "pwnix-lab-eng1-public-net", Internal: false,
		Labels: map[string]string{labelEngagement: "eng1", labelProfile: NetworkProfileIsolated},
	}
	_, err = wine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: WineImageRef,
		Cmd: []string{"/usr/local/bin/rt-rubeus"}, NetworkName: "pwnix-lab-eng1-public-net",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "internal")
	require.Equal(t, createsBefore, len(engine.containerCreates))

	// Valid Wine ephemeral run uses the configured image, isolated internal
	// network, collects allowlisted output and removes the container.
	archive, err := dind.BuildTarArchive([]dind.TarFile{{Name: "out.json", Data: []byte("{\"wine\":true}"), Mode: 0o644}})
	require.NoError(t, err)
	engine.archives["/work/out/out.json"] = archive
	engine.nextLogs = "wine ok\n"
	res, err := wine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", RunID: "run-win", ServiceName: "rubeus", Image: WineImageRef,
		Cmd: []string{"/usr/local/bin/rt-rubeus"}, NetworkName: "pwnix-lab-eng1-win-net",
		Timeout: 5 * time.Second, CollectFiles: []string{"/work/out/out.json"},
	})
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode)
	require.Len(t, res.CollectedFiles, 1)
	require.Equal(t, "/work/out/out.json", res.CollectedFiles[0].Path)
	require.Empty(t, engine.containers, "wine ephemeral container must be removed")
	require.Len(t, engine.containerCreates, createsBefore+1)
	body := engine.containerCreates[len(engine.containerCreates)-1]
	require.Equal(t, WineImageRef, body["Image"])
	hc := bodyMap(t, body["HostConfig"])
	require.Equal(t, "pwnix-lab-eng1-win-net", hc["NetworkMode"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, SandboxUser, body["User"])

	// Image override semantics: an override WineRunner serves only its
	// configured override ref and fails closed for the canonical ref.
	const overrideRef = "pwnix-lab-wine-override-test:local"
	engine.images[overrideRef] = true
	overrideWine, err := NewWineRunner(client, nil, overrideRef)
	require.NoError(t, err)
	_, err = overrideWine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: WineImageRef,
		Cmd: []string{"/usr/local/bin/rt-rubeus"}, NetworkName: "pwnix-lab-eng1-win-net",
	})
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	res, err = overrideWine.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "rubeus", Image: overrideRef,
		Cmd: []string{"/usr/local/bin/rt-rubeus"}, NetworkName: "pwnix-lab-eng1-win-net",
		Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode)
	lastBody := engine.containerCreates[len(engine.containerCreates)-1]
	require.Equal(t, overrideRef, lastBody["Image"])
}
