package labservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/phase3"
	"pwnix/internal/store"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

type fakeNet struct {
	Profile      string
	EngagementID string
	Labels       map[string]string
}

type fakeVol struct {
	EngagementID string
	Labels       map[string]string
}

type fakeCtr struct {
	Spec    labrunner.ContainerSpec
	Running bool
	Healthy bool
	Health  string
}

type fakeLabRunner struct {
	name string

	available   bool
	availReason string
	availErr    error
	imageStatus map[string]labrunner.ImageStatus
	ensureErr   map[string]error
	imageCalls  []string

	networks map[string]fakeNet
	volumes  map[string]fakeVol
	calls    []string

	failNetworkEnsure map[string]error
	failVolumeEnsure  map[string]error
	failCreate        error
	failStart         error
	failInspect       error
	failListOrphans   error

	networkRemoveFailures   map[string]int
	volumeRemoveFailures    map[string]int
	containerRemoveFailures map[string]int
	networkRemoveAttempts   map[string]int
	volumeRemoveAttempts    map[string]int
	containerRemoveAttempts map[string]int

	containers      map[string]*fakeCtr
	containerOrder  []string
	containerSeq    int
	supportsCaps    bool
	runEphemeralErr error

	// Hooks used by concurrency/health/bookkeeping tests.
	onStart         func(containerID string)
	onNetworkRemove func(name string)
	healthSeq       []string
	forceHealth     string
}

func newFakeLabRunner() *fakeLabRunner {
	return &fakeLabRunner{
		name:                    "fake-runner",
		available:               true,
		imageStatus:             map[string]labrunner.ImageStatus{},
		ensureErr:               map[string]error{},
		networks:                map[string]fakeNet{},
		volumes:                 map[string]fakeVol{},
		failNetworkEnsure:       map[string]error{},
		failVolumeEnsure:        map[string]error{},
		networkRemoveFailures:   map[string]int{},
		volumeRemoveFailures:    map[string]int{},
		containerRemoveFailures: map[string]int{},
		networkRemoveAttempts:   map[string]int{},
		volumeRemoveAttempts:    map[string]int{},
		containerRemoveAttempts: map[string]int{},
		containers:              map[string]*fakeCtr{},
		supportsCaps:            true,
	}
}

func (f *fakeLabRunner) record(call string) { f.calls = append(f.calls, call) }

func (f *fakeLabRunner) Name() string { return f.name }

func (f *fakeLabRunner) SupportsCapabilities(caps []string) error {
	if err := labrunner.ValidateCapabilities(caps); err != nil {
		return err
	}
	if !f.supportsCaps {
		return errors.New("fake runner does not support capabilities")
	}
	return nil
}

func (f *fakeLabRunner) Available(ctx context.Context) (labrunner.Availability, error) {
	f.record("available")
	if f.availErr != nil {
		return labrunner.Availability{}, f.availErr
	}
	return labrunner.Availability{Available: f.available, Reason: f.availReason}, nil
}

func (f *fakeLabRunner) EnsureImage(ctx context.Context, imageRef string) (labrunner.ImageStatus, error) {
	f.record("ensure_image:" + imageRef)
	f.imageCalls = append(f.imageCalls, imageRef)
	if err := f.ensureErr[imageRef]; err != nil {
		return labrunner.ImageStatus{Available: false, Reason: err.Error()}, err
	}
	if status, ok := f.imageStatus[imageRef]; ok {
		return status, nil
	}
	return labrunner.ImageStatus{Available: true}, nil
}

func (f *fakeLabRunner) NetworkEnsure(ctx context.Context, spec labrunner.NetworkSpec) (labrunner.NetworkInfo, error) {
	f.record("network_ensure:" + spec.Name)
	if err := f.failNetworkEnsure[spec.Name]; err != nil {
		return labrunner.NetworkInfo{}, err
	}
	if existing, ok := f.networks[spec.Name]; ok {
		return labrunner.NetworkInfo{ID: "net-" + spec.Name, Name: spec.Name, Profile: existing.Profile, Internal: true, Labels: existing.Labels}, nil
	}
	f.networks[spec.Name] = fakeNet{Profile: spec.Profile, EngagementID: spec.EngagementID, Labels: map[string]string{}}
	for k, v := range spec.Labels {
		f.networks[spec.Name].Labels[k] = v
	}
	return labrunner.NetworkInfo{ID: "net-" + spec.Name, Name: spec.Name, Profile: spec.Profile, Internal: true, Labels: spec.Labels}, nil
}

func (f *fakeLabRunner) NetworkRemove(ctx context.Context, name string) error {
	f.record("network_remove:" + name)
	if f.onNetworkRemove != nil {
		f.onNetworkRemove(name)
	}
	f.networkRemoveAttempts[name]++
	if n := f.networkRemoveFailures[name]; n > 0 {
		f.networkRemoveFailures[name] = n - 1
		return fmt.Errorf("injected network remove failure for %s", name)
	}
	delete(f.networks, name)
	return nil
}

func (f *fakeLabRunner) VolumeEnsure(ctx context.Context, spec labrunner.VolumeSpec) (string, error) {
	f.record("volume_ensure:" + spec.Name)
	if err := f.failVolumeEnsure[spec.Name]; err != nil {
		return "", err
	}
	if _, ok := f.volumes[spec.Name]; !ok {
		f.volumes[spec.Name] = fakeVol{EngagementID: spec.EngagementID, Labels: map[string]string{}}
		for k, v := range spec.Labels {
			f.volumes[spec.Name].Labels[k] = v
		}
	}
	return spec.Name, nil
}

func (f *fakeLabRunner) VolumeRemove(ctx context.Context, name string) error {
	f.record("volume_remove:" + name)
	f.volumeRemoveAttempts[name]++
	if n := f.volumeRemoveFailures[name]; n > 0 {
		f.volumeRemoveFailures[name] = n - 1
		return fmt.Errorf("injected volume remove failure for %s", name)
	}
	delete(f.volumes, name)
	return nil
}

func (f *fakeLabRunner) CreateContainer(ctx context.Context, spec labrunner.ContainerSpec) (string, error) {
	f.record("create_container:" + spec.ServiceName)
	if f.failCreate != nil {
		return "", f.failCreate
	}
	f.containerSeq++
	id := fmt.Sprintf("ctr-%d", f.containerSeq)
	f.containers[id] = &fakeCtr{Spec: spec, Healthy: true, Health: "healthy"}
	f.containerOrder = append(f.containerOrder, id)
	return id, nil
}

func (f *fakeLabRunner) StartContainer(ctx context.Context, containerID string) error {
	f.record("start_container:" + containerID)
	if f.failStart != nil {
		return f.failStart
	}
	c, ok := f.containers[containerID]
	if !ok {
		return labrunner.ErrContainerNotFound
	}
	c.Running = true
	if f.onStart != nil {
		f.onStart(containerID)
	}
	return nil
}

func (f *fakeLabRunner) StopContainer(ctx context.Context, containerID string, timeout time.Duration) error {
	f.record("stop_container:" + containerID)
	if c, ok := f.containers[containerID]; ok {
		c.Running = false
	}
	return nil
}

func (f *fakeLabRunner) RemoveContainer(ctx context.Context, containerID string, force bool) error {
	f.record("remove_container:" + containerID)
	f.containerRemoveAttempts[containerID]++
	if n := f.containerRemoveFailures[containerID]; n > 0 {
		f.containerRemoveFailures[containerID] = n - 1
		return fmt.Errorf("injected container remove failure for %s", containerID)
	}
	delete(f.containers, containerID)
	return nil
}

func (f *fakeLabRunner) InspectContainer(ctx context.Context, containerID string) (labrunner.ContainerInfo, error) {
	f.record("inspect_container:" + containerID)
	if f.failInspect != nil {
		return labrunner.ContainerInfo{}, f.failInspect
	}
	c, ok := f.containers[containerID]
	if !ok {
		return labrunner.ContainerInfo{}, fmt.Errorf("%w: %s", labrunner.ErrContainerNotFound, containerID)
	}
	health := c.Health
	if len(f.healthSeq) > 0 {
		health = f.healthSeq[0]
		f.healthSeq = f.healthSeq[1:]
		c.Health = health
	}
	if f.forceHealth != "" {
		health = f.forceHealth
	}
	return labrunner.ContainerInfo{
		ID: containerID, Name: c.Spec.ServiceName, Running: c.Running,
		Healthy: c.Running && health == "healthy", Health: health, Labels: c.Spec.Labels,
	}, nil
}

func (f *fakeLabRunner) ContainerLogs(ctx context.Context, containerID string, tail int) ([]byte, error) {
	return []byte("logs"), nil
}

func (f *fakeLabRunner) ListOrphans(ctx context.Context, engagementID string) (labrunner.OrphanSet, error) {
	f.record("list_orphans:" + engagementID)
	if f.failListOrphans != nil {
		return labrunner.OrphanSet{}, f.failListOrphans
	}
	out := labrunner.OrphanSet{}
	for name, net := range f.networks {
		if net.EngagementID == engagementID {
			out.Networks = append(out.Networks, name)
		}
	}
	for name, vol := range f.volumes {
		if vol.EngagementID == engagementID {
			out.Volumes = append(out.Volumes, name)
		}
	}
	for id, c := range f.containers {
		if c.Spec.EngagementID == engagementID {
			out.Containers = append(out.Containers, id)
		}
	}
	sort.Strings(out.Containers)
	sort.Strings(out.Networks)
	sort.Strings(out.Volumes)
	return out, nil
}

func (f *fakeLabRunner) RunEphemeral(ctx context.Context, spec labrunner.EphemeralSpec) (labrunner.ExecResult, error) {
	if f.runEphemeralErr != nil {
		return labrunner.ExecResult{}, f.runEphemeralErr
	}
	return labrunner.ExecResult{ExitCode: 0}, nil
}

func newTestStoreAndClock(t *testing.T) (*store.Store, *fakeClock) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	clk := &fakeClock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: "eng-1", Name: "Engagement 1", Status: domain.EngagementActive,
		CreatedAt: clk.t, UpdatedAt: clk.t,
	}))
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: "eng-2", Name: "Engagement 2", Status: domain.EngagementActive,
		CreatedAt: clk.t, UpdatedAt: clk.t,
	}))
	return st, clk
}

func setLabSettings(t *testing.T, st *store.Store, profiles []string, services []string, now time.Time) {
	t.Helper()
	require.NoError(t, st.UpsertLabSettings(context.Background(), domain.LabSettings{
		AllowedLabProfiles: profiles, EnabledServices: services, UpdatedAt: now,
	}))
}

func setEngPolicy(t *testing.T, st *store.Store, engagementID string, phase3 bool, profiles []string, now time.Time) {
	t.Helper()
	require.NoError(t, st.UpsertEngagementPolicy(context.Background(), domain.EngagementPolicy{
		EngagementID: engagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: phase3, LabProfiles: profiles, UpdatedAt: now,
	}))
}

func newTestManager(t *testing.T) (*Manager, *store.Store, *fakeLabRunner, *fakeClock) {
	t.Helper()
	st, clk := newTestStoreAndClock(t)
	fr := newFakeLabRunner()
	m := &Manager{Store: st, Runner: fr, Now: clk.Now, MaxServicesPerEngagement: 4}
	return m, st, fr, clk
}

func enableAllLab(t *testing.T, st *store.Store, now time.Time) {
	t.Helper()
	profiles := []string{"lab-isolated"}
	var services []string
	for _, d := range Phase3Descriptors() {
		services = append(services, d.Name)
	}
	setLabSettings(t, st, profiles, services, now)
	setEngPolicy(t, st, "eng-1", true, profiles, now)
	setEngPolicy(t, st, "eng-2", true, profiles, now)
}

// addTestL2Descriptor temporarily injects a synthetic available L2/capability
// descriptor so Task 7 lifecycle/capability gates remain covered after
// Responder became fail-closed unavailable.
func addTestL2Descriptor(t *testing.T) string {
	t.Helper()
	base, ok := LookupDescriptor("responder")
	require.True(t, ok)
	d := cloneDescriptor(base)
	d.Name = "test-l2"
	d.Title = "Synthetic L2 Capability Test Service"
	d.UnavailableReason = ""
	require.NoError(t, ValidateDescriptor(d))
	orig := phase3Descriptors
	phase3Descriptors = append(append([]ServiceDescriptor(nil), orig...), d)
	t.Cleanup(func() { phase3Descriptors = orig })
	return d.Name
}

func eventsByKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	out := []domain.Event{}
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func TestStartServiceDefaultDenyAndGates(t *testing.T) {
	ctx := context.Background()
	testL2 := addTestL2Descriptor(t)
	m, st, fr, clk := newTestManager(t)
	input := StartInput{EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ServiceName: "sliver", ApprovalID: "appr-1", ActorID: "op-1"}

	assertDeniedNoResources := func(err error, contains string) {
		t.Helper()
		require.Error(t, err)
		require.True(t, IsServiceUnavailable(err) || errors.Is(err, ErrInvalidInput), "expected unavailable/invalid error, got %v", err)
		if contains != "" {
			require.Contains(t, err.Error(), contains)
		}
		rows, listErr := st.ListLabServicesByEngagement(ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, rows)
		require.Empty(t, fr.networks)
		require.Empty(t, fr.volumes)
		require.Empty(t, fr.containers)
	}

	// Default settings deny everything.
	assertDeniedNoResources(func() error { _, err := m.StartService(ctx, input); return err }(), "not allowed")

	// Missing approval / invalid input fail before resources.
	setLabSettings(t, st, []string{"lab-isolated"}, []string{"sliver"}, clk.t)
	setEngPolicy(t, st, "eng-1", false, []string{"lab-isolated"}, clk.t)
	bad := input
	bad.ApprovalID = ""
	_, err := m.StartService(ctx, bad)
	require.ErrorIs(t, err, ErrInvalidInput)
	_, err = m.StartService(ctx, StartInput{EngagementID: "eng-1", ServiceName: "unknown", ApprovalID: "appr"})
	assertDeniedNoResources(err, "unknown lab service")

	// Engagement policy gates.
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "phase3 is not enabled")
	setEngPolicy(t, st, "eng-1", true, []string{"lab-cloud"}, clk.t)
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "lab profile")
	setEngPolicy(t, st, "eng-1", true, []string{}, clk.t)
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "lab profile")

	// Global lab settings gates.
	enableAllLab(t, st, clk.t)
	setEngPolicy(t, st, "eng-1", true, []string{"lab-isolated"}, clk.t)
	setLabSettings(t, st, []string{"lab-cloud"}, []string{"sliver"}, clk.t)
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "not allowed by global lab settings")
	setLabSettings(t, st, []string{"lab-isolated"}, []string{}, clk.t)
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "not enabled by global lab settings")
	setLabSettings(t, st, []string{"lab-isolated"}, []string{"sliver", testL2, "ligolo-ng"}, clk.t)

	// Runner unavailable and image unavailable.
	fr.available = false
	fr.availReason = "runner down"
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "runner down")
	fr.available = true
	fr.availReason = ""
	fr.imageStatus["pwnix-lab-sliver:local"] = labrunner.ImageStatus{Available: false, Reason: "image missing"}
	_, err = m.StartService(ctx, input)
	assertDeniedNoResources(err, "image missing")
	delete(fr.imageStatus, "pwnix-lab-sliver:local")

	// Privileged network service always fails closed and never creates anything.
	beforeCalls := len(fr.calls)
	_, err = m.StartService(ctx, StartInput{
		EngagementID: "eng-1", ServiceName: "ligolo-ng", ApprovalID: "appr-ligolo",
	})
	assertDeniedNoResources(err, "privileged network")
	require.Equal(t, beforeCalls, len(fr.calls), "ligolo must fail before any runner side effect")
	require.NotContains(t, fr.calls, "create_container:ligolo-ng")
	for _, call := range fr.calls {
		require.False(t, strings.HasPrefix(call, "network_ensure:"), "ligolo must not ensure networks: %s", call)
	}

	// Capability support is required for capability-bearing services.
	fr.supportsCaps = false
	_, err = m.StartService(ctx, StartInput{
		EngagementID: "eng-1", ServiceName: testL2, ApprovalID: "appr-resp",
	})
	assertDeniedNoResources(err, "capabilities")
	fr.supportsCaps = true

	// Nothing has been persisted or created.
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.Empty(t, fr.containers)
	rows, err := st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestSkippedDescriptorsFailClosedUnavailable(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	for name, wantReason := range map[string]string{
		"responder": phase3.ResponderUnavailableReason,
		"caldera":   phase3.CalderaUnavailableReason,
		"mythic":    phase3.MythicUnavailableReason,
		"empire":    phase3.EmpireUnavailableReason,
	} {
		_, err := m.StartService(ctx, StartInput{
			EngagementID: "eng-1", RunID: "run-1", ServiceName: name, ApprovalID: "appr-skip",
		})
		require.Error(t, err, name)
		require.True(t, IsServiceUnavailable(err), name)
		require.Contains(t, err.Error(), wantReason, name)
		require.Empty(t, fr.calls, "skipped descriptor %s must fail before any runner side effect", name)
		require.Empty(t, fr.containers, name)
		require.Empty(t, fr.networks, name)
		require.Empty(t, fr.volumes, name)
		rows, listErr := st.ListLabServicesByEngagement(ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, rows, name)
	}
}

func TestStartServiceLifecycleHardenedAndStop(t *testing.T) {
	ctx := context.Background()
	testL2 := addTestL2Descriptor(t)
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	row, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		ServiceName: "sliver", ApprovalID: "appr-1", ActorID: "op-1",
	})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, row.Status)
	require.Equal(t, domain.LabServiceHealthHealthy, row.Health)
	require.Equal(t, domain.LabServiceCleanupStateNone, row.CleanupState)
	require.Equal(t, domain.LabProfileIsolated, row.LabProfile)
	require.Equal(t, "pwnix-lab-sliver:local", row.ImageRef)
	require.Equal(t, "appr-1", row.ApprovalID)
	require.Equal(t, clk.t.Add(30*time.Minute), row.ExpiresAt)
	require.NotEmpty(t, row.ContainerID)
	require.Contains(t, row.NetworkName, "pwnix-lab-eng-1-sliver-")

	// Limits/cleanup spec persisted and validated.
	var limits map[string]any
	require.NoError(t, json.Unmarshal(row.LimitsJSON, &limits))
	require.Equal(t, float64(1024*1024*1024), limits["memory_bytes"])
	require.Equal(t, 0.5, limits["nano_cpus"])
	require.Equal(t, float64(256), limits["pids_limit"])
	require.Equal(t, float64(1800), limits["ttl_seconds"])
	require.Equal(t, float64(60), limits["timeout_seconds"])
	require.NoError(t, domain.ValidateCleanupSpecJSON(row.CleanupSpecJSON))

	// Fake runtime received a hardened, lab-only service spec.
	require.Len(t, fr.networks, 1)
	require.Len(t, fr.volumes, 1)
	require.Len(t, fr.containers, 1)
	netName := row.NetworkName
	net := fr.networks[netName]
	require.Equal(t, labrunner.NetworkProfileIsolated, net.Profile)
	require.Equal(t, "eng-1", net.EngagementID)
	require.Equal(t, "sliver", net.Labels["rt.m7.service"])
	require.Equal(t, row.ID, net.Labels["rt.m7.service_id"])
	ctr := fr.containers[row.ContainerID]
	require.NotNil(t, ctr)
	spec := ctr.Spec
	require.Equal(t, "pwnix-lab-sliver:local", spec.Image)
	require.Equal(t, "eng-1", spec.EngagementID)
	require.Equal(t, "run-1", spec.RunID)
	require.Equal(t, "node-1", spec.NodeID)
	require.True(t, spec.ReadOnlyRootfs)
	require.Empty(t, spec.Capabilities)
	require.Equal(t, 1, len(spec.Networks))
	require.True(t, spec.Networks[0].Internal)
	require.Equal(t, labrunner.NetworkProfileIsolated, spec.Networks[0].Profile)
	require.Equal(t, 1, len(spec.Volumes))
	require.Equal(t, spec.ServiceID, row.ID)
	require.Len(t, spec.Tmpfs, 2)
	require.Equal(t, "/tmp", spec.Tmpfs[0].Path)
	require.Equal(t, "/work", spec.Tmpfs[1].Path)
	require.Equal(t, int64(1024*1024*1024), spec.Limits.MemoryBytes)
	require.Equal(t, 0.5, spec.Limits.NanoCPUs)
	require.Equal(t, 256, spec.Limits.PidsLimit)
	require.Equal(t, "sliver", spec.Labels["rt.m7.service"])
	require.Equal(t, row.ID, spec.Labels["rt.m7.service_id"])
	require.True(t, ctr.Running)

	// Persisted row matches.
	persisted, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, persisted.Status)
	require.Equal(t, domain.LabServiceHealthHealthy, persisted.Health)
	require.Equal(t, row.ContainerID, persisted.ContainerID)
	require.Equal(t, row.ExpiresAt, persisted.ExpiresAt)

	// Events are hash-chained and contain no secret-like payload.
	started := eventsByKind(t, st, "lab_service_started")
	require.Len(t, started, 1)
	require.Contains(t, started[0].PayloadJSON, row.ID)
	require.NotContains(t, strings.ToLower(started[0].PayloadJSON), "secret")
	require.NotContains(t, strings.ToLower(started[0].PayloadJSON), "password")

	// Availability rows persisted on start.
	av, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "fake-runner")
	require.NoError(t, err)
	require.True(t, av.Available)
	imgAv, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, "pwnix-lab-sliver:local")
	require.NoError(t, err)
	require.True(t, imgAv.Available)

	// Stop removes container, volume and all networks; status/cleanup done.
	require.NoError(t, m.StopService(ctx, "eng-1", row.ID, "operator stop"))
	cleaned, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.Equal(t, domain.LabServiceHealthUnknown, cleaned.Health)
	require.Equal(t, clk.t, cleaned.StoppedAt)
	require.Empty(t, fr.containers)
	require.Empty(t, fr.volumes)
	require.Empty(t, fr.networks)
	stopped := eventsByKind(t, st, "lab_service_stopped")
	require.Len(t, stopped, 1)
	require.Contains(t, stopped[0].PayloadJSON, `"attestation":true`)
	cleanup := eventsByKind(t, st, "lab_service_cleanup")
	require.Len(t, cleanup, 1)
	require.Contains(t, cleanup[0].PayloadJSON, `"cleanup_state":"done"`)
	require.Empty(t, eventsByKind(t, st, "lab_service_cleanup_failed"))

	// Idempotent stop does not call cleanup again.
	removeCallsBefore := fr.containerRemoveAttempts[row.ContainerID]
	require.NoError(t, m.StopService(ctx, "eng-1", row.ID, "again"))
	require.Equal(t, removeCallsBefore, fr.containerRemoveAttempts[row.ContainerID])

	// Wrong engagement is not found.
	require.ErrorIs(t, m.StopService(ctx, "eng-2", row.ID, "x"), store.ErrNotFound)
	_, err = m.Status(ctx, "eng-2", row.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	got, err := m.Status(ctx, "eng-1", row.ID)
	require.NoError(t, err)
	require.Equal(t, row.ID, got.ID)
	byEng, err := m.ListByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, byEng, 1)
	byRun, err := m.ListByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 1)

	// Multi-network chisel and capability/L2 test descriptor lifecycle.
	chisel, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", ServiceName: "chisel", ApprovalID: "appr-chisel",
	})
	require.NoError(t, err)
	chiselSpec := fr.containers[chisel.ContainerID].Spec
	require.Len(t, chiselSpec.Networks, 2)
	require.Len(t, fr.networks, 2)
	require.NoError(t, m.RequestStop(ctx, "eng-1", chisel.ID, "op-1"))
	stopping, err := st.GetLabService(ctx, chisel.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, stopping.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, stopping.CleanupState)
	require.NotEmpty(t, eventsByKind(t, st, "lab_service_stop_requested"))
	// Idempotent request stop.
	require.NoError(t, m.RequestStop(ctx, "eng-1", chisel.ID, "op-1"))
	require.NoError(t, m.StopService(ctx, "eng-1", chisel.ID, "operator"))
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.Empty(t, fr.containers)

	resp, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", ServiceName: testL2, ApprovalID: "appr-resp",
	})
	require.NoError(t, err)
	respSpec := fr.containers[resp.ContainerID].Spec
	require.ElementsMatch(t, []string{labrunner.CapabilityNetRaw, labrunner.CapabilityNetAdmin}, respSpec.Capabilities)
	require.Equal(t, labrunner.NetworkProfileIsolatedL2, respSpec.Networks[0].Profile)
	require.Len(t, fr.networks, 1)
	for _, net := range fr.networks {
		require.Equal(t, labrunner.NetworkProfileIsolatedL2, net.Profile)
	}
	require.NoError(t, m.StopService(ctx, "eng-1", resp.ID, "done"))
	require.Empty(t, fr.networks)
}

func TestStartFailureCleanupRetryAndEscalation(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	// Start failure cleans up resources with retry; transient cleanup failure
	// succeeds on retry and row marks failed + cleanup done.
	fr.failStart = errors.New("boom start")
	var startNetName string
	// Capture deterministic names from a first failed attempt by inspecting
	// created resources after failure.
	_, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-a", ServiceName: "sliver", ApprovalID: "appr-a"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom start")
	rows, err := st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	failedRow := rows[0]
	require.Equal(t, domain.LabServiceStatusFailed, failedRow.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, failedRow.CleanupState)
	require.NotEmpty(t, failedRow.LastError)
	require.Empty(t, fr.containers)
	require.Empty(t, fr.volumes)
	require.Empty(t, fr.networks)
	require.Len(t, eventsByKind(t, st, "lab_service_failed"), 1)
	require.Empty(t, eventsByKind(t, st, "lab_service_started"))
	require.Empty(t, eventsByKind(t, st, "lab_service_cleanup_failed"))

	// Cleanup failure on start retries once then escalates; never claims cleaned.
	fr.failStart = errors.New("boom start 2")
	// Deterministic network name includes service id, so inject failure based
	// on prefix through a wrapper runner around the fake for the next call.
	wrapped := &failingRemoveRunner{fakeLabRunner: fr, networkPrefix: "pwnix-lab-eng-1-sliver-"}
	m2 := &Manager{Store: st, Runner: wrapped, Now: clk.Now}
	_, err = m2.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-b", ServiceName: "sliver", ApprovalID: "appr-b"})
	require.Error(t, err)
	rows, err = st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 2)
	var failedCleanup *domain.LabService
	for i := range rows {
		if rows[i].RunID == "run-b" {
			failedCleanup = &rows[i]
		}
	}
	require.NotNil(t, failedCleanup)
	require.Equal(t, domain.LabServiceStatusFailed, failedCleanup.Status)
	require.Equal(t, domain.LabServiceCleanupStateFailed, failedCleanup.CleanupState)
	// Network resources that could not be removed still exist; container was removed.
	require.Empty(t, fr.containers)
	require.NotEmpty(t, fr.networks)
	require.Len(t, eventsByKind(t, st, "lab_service_cleanup_failed"), 1)
	require.Contains(t, eventsByKind(t, st, "lab_service_cleanup_failed")[0].PayloadJSON, `"escalation":true`)
	require.Empty(t, eventsByKind(t, st, "lab_service_stopped"))
	startNetName = ""
	for name := range fr.networks {
		startNetName = name
	}
	require.NotEmpty(t, startNetName)
	require.GreaterOrEqual(t, wrapped.failedNetworkAttempts[startNetName], 2)

	// Retrying StopService after clearing failure cleans up and marks cleaned.
	wrapped.failNetworks = false
	require.NoError(t, m2.StopService(ctx, "eng-1", failedCleanup.ID, "retry"))
	retried, err := st.GetLabService(ctx, failedCleanup.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, retried.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, retried.CleanupState)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
}

// failingRemoveRunner injects network remove failures for names with a prefix.
type failingRemoveRunner struct {
	*fakeLabRunner
	networkPrefix         string
	failNetworks          bool
	failedNetworkAttempts map[string]int
}

func (f *failingRemoveRunner) NetworkRemove(ctx context.Context, name string) error {
	if strings.HasPrefix(name, f.networkPrefix) {
		if f.failedNetworkAttempts == nil {
			f.failedNetworkAttempts = map[string]int{}
		}
		f.failedNetworkAttempts[name]++
		if f.failNetworks || f.failedNetworkAttempts[name] <= 2 {
			return fmt.Errorf("injected cleanup failure for %s", name)
		}
	}
	return f.fakeLabRunner.NetworkRemove(ctx, name)
}

func TestStopCleanupRetrySuccessOnceAndEscalation(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	// First attempt fails, retry succeeds.
	row, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	netName := row.NetworkName
	fr.networkRemoveFailures[netName] = 1
	require.NoError(t, m.StopService(ctx, "eng-1", row.ID, "stop"))
	cleaned, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.Equal(t, 2, fr.networkRemoveAttempts[netName])
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.Empty(t, fr.containers)

	// Two failures -> failed/cleanup_state failed + escalation + error.
	row2, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-2", ServiceName: "sliver", ApprovalID: "a2"})
	require.NoError(t, err)
	fr.networkRemoveFailures[row2.NetworkName] = 5
	err = m.StopService(ctx, "eng-1", row2.ID, "stop-fail")
	require.Error(t, err)
	failed, err := st.GetLabService(ctx, row2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, failed.Status)
	require.Equal(t, domain.LabServiceCleanupStateFailed, failed.CleanupState)
	require.NotEmpty(t, failed.LastError)
	require.Equal(t, 2, fr.networkRemoveAttempts[row2.NetworkName])
	require.Len(t, eventsByKind(t, st, "lab_service_cleanup_failed"), 1)
	for _, ev := range eventsByKind(t, st, "lab_service_stopped") {
		require.NotContains(t, ev.PayloadJSON, row2.ID, "failed cleanup must never claim stopped")
	}
	// Container removed even though network removal failed.
	require.Empty(t, fr.containers)
	require.NotEmpty(t, fr.networks)
}

func TestMaxInstancesCleanupExpiredAndCleanupForRun(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	// Manager cap.
	m.MaxServicesPerEngagement = 1
	s1, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	_, err = m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "chisel", ApprovalID: "a2"})
	require.Error(t, err)
	require.True(t, IsServiceUnavailable(err))
	require.Contains(t, err.Error(), "max lab services")
	// Other engagement is independent.
	_, err = m.StartService(ctx, StartInput{EngagementID: "eng-2", RunID: "run-2", ServiceName: "chisel", ApprovalID: "a3"})
	require.NoError(t, err)
	require.NoError(t, m.CleanupForRun(ctx, "run-2"))
	require.NoError(t, m.StopService(ctx, "eng-1", s1.ID, "clear"))

	// Descriptor cap (sliver max 2).
	m.MaxServicesPerEngagement = 4
	s1, err = m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a4"})
	require.NoError(t, err)
	s2, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a5"})
	require.NoError(t, err)
	_, err = m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a6"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "max instances")
	// CleanupForRun stops active services for that run only.
	s3, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-other", ServiceName: "chisel", ApprovalID: "a7"})
	require.NoError(t, err)
	require.NoError(t, m.CleanupForRun(ctx, "run-1"))
	for _, id := range []string{s1.ID, s2.ID} {
		svc, err := st.GetLabService(ctx, id)
		require.NoError(t, err)
		require.Equal(t, domain.LabServiceStatusCleaned, svc.Status)
	}
	still, err := st.GetLabService(ctx, s3.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, still.Status)
	require.NoError(t, m.StopService(ctx, "eng-1", s3.ID, "clear"))

	// TTL expiry sweep with fake clock.
	ttlMgr := &Manager{Store: st, Runner: fr, Now: clk.Now}
	longSvc, err := ttlMgr.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-ttl", ServiceName: "sliver", ApprovalID: "a8"})
	require.NoError(t, err)
	shortSvc, err := ttlMgr.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-ttl", ServiceName: "chisel", ApprovalID: "a9"})
	require.NoError(t, err)
	// Nothing expires before TTL.
	require.NoError(t, ttlMgr.CleanupExpired(ctx, clk.t.Add(15*time.Minute-1*time.Second)))
	shortRow, err := st.GetLabService(ctx, shortSvc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, shortRow.Status)
	// Chisel expires at +15m; sliver at +30m.
	require.NoError(t, ttlMgr.CleanupExpired(ctx, clk.t.Add(15*time.Minute)))
	shortRow, err = st.GetLabService(ctx, shortSvc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, shortRow.Status)
	longRow, err := st.GetLabService(ctx, longSvc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, longRow.Status)
	require.NoError(t, ttlMgr.CleanupExpired(ctx, clk.t.Add(30*time.Minute)))
	longRow, err = st.GetLabService(ctx, longSvc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, longRow.Status)
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	stopped := eventsByKind(t, st, "lab_service_stopped")
	foundTTL := false
	for _, ev := range stopped {
		if strings.Contains(ev.PayloadJSON, `"reason":"ttl_expired"`) {
			foundTTL = true
		}
	}
	require.True(t, foundTTL)
}

func TestRecordActionAndUpdateAction(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	svc, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)

	action, err := m.RecordAction(ctx, domain.LabServiceAction{
		ServiceID: svc.ID, EngagementID: "eng-1", Action: "start_listener",
		InputJSON: json.RawMessage(`{"protocol":"tcp","port":4444}`), ApprovalID: "appr-act",
	})
	require.NoError(t, err)
	require.NotEmpty(t, action.ID)
	require.Equal(t, domain.LabServiceActionStatusPending, action.Status)
	require.Equal(t, "run-1", action.RunID)
	require.Equal(t, "node-1", action.NodeID)
	actions, err := st.ListLabServiceActions(ctx, svc.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, action.ID, actions[0].ID)
	require.Len(t, eventsByKind(t, st, "lab_service_action"), 1)

	// Empty schema action accepts {}.
	emptyAction, err := m.RecordAction(ctx, domain.LabServiceAction{
		ServiceID: svc.ID, EngagementID: "eng-1", Action: "list_sessions", ApprovalID: "appr-empty",
		InputJSON: json.RawMessage(`{}`),
	})
	require.NoError(t, err)
	require.NotEmpty(t, emptyAction.ID)

	// Denials.
	for _, tc := range []struct {
		name string
		act  domain.LabServiceAction
	}{
		{"unknown action", domain.LabServiceAction{ServiceID: svc.ID, EngagementID: "eng-1", Action: "rm_rf", InputJSON: json.RawMessage(`{}`), ApprovalID: "a"}},
		{"extra field input", domain.LabServiceAction{ServiceID: svc.ID, EngagementID: "eng-1", Action: "start_listener", InputJSON: json.RawMessage(`{"protocol":"tcp","port":4444,"extra":1}`), ApprovalID: "a"}},
		{"invalid enum", domain.LabServiceAction{ServiceID: svc.ID, EngagementID: "eng-1", Action: "start_listener", InputJSON: json.RawMessage(`{"protocol":"udp","port":4444}`), ApprovalID: "a"}},
		{"missing approval", domain.LabServiceAction{ServiceID: svc.ID, EngagementID: "eng-1", Action: "start_listener", InputJSON: json.RawMessage(`{"protocol":"tcp","port":4444}`)}},
		{"wrong engagement", domain.LabServiceAction{ServiceID: svc.ID, EngagementID: "eng-2", Action: "list_sessions", InputJSON: json.RawMessage(`{}`), ApprovalID: "a"}},
	} {
		_, err := m.RecordAction(ctx, tc.act)
		require.Error(t, err, tc.name)
		var denied ErrActionDenied
		if errors.As(err, &denied) {
			continue
		}
		require.ErrorIs(t, err, store.ErrNotFound, tc.name)
	}

	// UpdateAction persists terminal status/end time and revalidates input.
	action.Status = domain.LabServiceActionStatusDone
	action.OutputArtifactID = "art-1"
	updated, err := m.UpdateAction(ctx, *action)
	require.NoError(t, err)
	require.False(t, updated.EndedAt.IsZero())
	actions, err = st.ListLabServiceActions(ctx, svc.ID)
	require.NoError(t, err)
	var stored domain.LabServiceAction
	for _, a := range actions {
		if a.ID == action.ID {
			stored = a
		}
	}
	require.Equal(t, domain.LabServiceActionStatusDone, stored.Status)
	require.Equal(t, "art-1", stored.OutputArtifactID)
	require.False(t, stored.EndedAt.IsZero())

	// Caller-supplied terminal status is ignored on create: always pending.
	terminal, err := m.RecordAction(ctx, domain.LabServiceAction{
		ServiceID: svc.ID, EngagementID: "eng-1", Action: "list_sessions",
		InputJSON: json.RawMessage(`{}`), ApprovalID: "appr-term",
		Status: domain.LabServiceActionStatusDone,
	})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceActionStatusPending, terminal.Status)
	persistedActions, err := st.ListLabServiceActions(ctx, svc.ID)
	require.NoError(t, err)
	for _, a := range persistedActions {
		if a.ID == terminal.ID {
			require.Equal(t, domain.LabServiceActionStatusPending, a.Status)
		}
	}

	// UpdateAction rejects an action that belongs to another service.
	otherSvc, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-2", ServiceName: "chisel", ApprovalID: "a2"})
	require.NoError(t, err)
	crossUpdate := *action
	crossUpdate.ServiceID = otherSvc.ID
	crossUpdate.Status = domain.LabServiceActionStatusDenied
	_, err = m.UpdateAction(ctx, crossUpdate)
	require.Error(t, err)
	var crossDenied ErrActionDenied
	require.ErrorAs(t, err, &crossDenied)
	persistedActions, err = st.ListLabServiceActions(ctx, svc.ID)
	require.NoError(t, err)
	for _, a := range persistedActions {
		if a.ID == action.ID {
			require.Equal(t, domain.LabServiceActionStatusDone, a.Status, "cross-service update must not touch the action")
			require.Equal(t, "art-1", a.OutputArtifactID, "cross-service update must not touch the action")
		}
	}
	require.NoError(t, m.StopService(ctx, "eng-1", otherSvc.ID, "done"))

	badUpdate := stored
	badUpdate.InputJSON = json.RawMessage(`{"protocol":"tcp","port":4444,"evil":true}`)
	_, err = m.UpdateAction(ctx, badUpdate)
	require.Error(t, err)
	badStatus := stored
	badStatus.Status = "bogus"
	_, err = m.UpdateAction(ctx, badStatus)
	require.ErrorIs(t, err, ErrInvalidInput)

	// Stopped service rejects new actions.
	require.NoError(t, m.StopService(ctx, "eng-1", svc.ID, "stop"))
	_, err = m.RecordAction(ctx, domain.LabServiceAction{
		ServiceID: svc.ID, EngagementID: "eng-1", Action: "list_sessions", InputJSON: json.RawMessage(`{}`), ApprovalID: "a",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not running")
	require.Empty(t, fr.containers)
}

func TestUpdateAvailabilityPersisted(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	require.NoError(t, m.UpdateAvailability(ctx))
	runnerAv, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "fake-runner")
	require.NoError(t, err)
	require.True(t, runnerAv.Available)
	require.Empty(t, runnerAv.Reason)
	rows, err := st.ListLabAvailability(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1+len(DescriptorImageRefs()))

	// Unavailable runner/image status with clear reasons is persisted; no fake success.
	fr.available = false
	fr.availReason = "dind unreachable"
	fr.imageStatus["pwnix-lab-sliver:local"] = labrunner.ImageStatus{Available: false, Reason: "image pull denied"}
	require.NoError(t, m.UpdateAvailability(ctx))
	runnerAv, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "fake-runner")
	require.NoError(t, err)
	require.False(t, runnerAv.Available)
	require.Contains(t, runnerAv.Reason, "dind unreachable")
	imgAv, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, "pwnix-lab-sliver:local")
	require.NoError(t, err)
	require.False(t, imgAv.Available)
	require.Contains(t, imgAv.Reason, "image pull denied")
	otherImg, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, "pwnix-lab-pivot:local")
	require.NoError(t, err)
	require.True(t, otherImg.Available)

	// EnsureImage error persists unavailable reason.
	fr.imageStatus = map[string]labrunner.ImageStatus{}
	fr.ensureErr["pwnix-lab-caldera:local"] = errors.New("ensure failed")
	require.NoError(t, m.UpdateAvailability(ctx))
	imgAv, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, "pwnix-lab-caldera:local")
	require.NoError(t, err)
	require.False(t, imgAv.Available)
	require.Contains(t, imgAv.Reason, "ensure failed")
	require.Equal(t, clk.t, imgAv.UpdatedAt)

	// No runner configured -> unavailable rows, never fake success.
	noRunner := &Manager{Store: st, Now: clk.Now}
	require.NoError(t, noRunner.UpdateAvailability(ctx))
	runnerAv, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "none")
	require.NoError(t, err)
	require.False(t, runnerAv.Available)
	require.Contains(t, runnerAv.Reason, "no lab runner configured")
}

func TestStartServiceHealthPolling(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	// HEALTHCHECK "starting" is pending; poll until healthy.
	fr.healthSeq = []string{"starting", "starting", "healthy"}
	row, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, row.Status)
	require.Equal(t, domain.LabServiceHealthHealthy, row.Health)
	require.Empty(t, fr.healthSeq)
	require.NoError(t, m.StopService(ctx, "eng-1", row.ID, "done"))

	// "unhealthy" fails fast and cleans up every resource.
	fr.forceHealth = "unhealthy"
	_, err = m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-2", ServiceName: "sliver", ApprovalID: "a2"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unhealthy")
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	rows, err := st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, r := range rows {
		if r.RunID == "run-2" {
			require.Equal(t, domain.LabServiceStatusFailed, r.Status)
			require.Equal(t, domain.LabServiceCleanupStateDone, r.CleanupState)
		}
	}
	fr.forceHealth = ""

	// A healthcheck stuck in "starting" times out within the bound.
	cid, err := fr.CreateContainer(ctx, labrunner.ContainerSpec{
		EngagementID: "eng-1", ServiceName: "sliver", Image: "pwnix-lab-sliver:local",
		Networks:       []labrunner.NetworkAttachment{{Name: "pwnix-lab-eng-1-sliver-net", Profile: labrunner.NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.NoError(t, err)
	require.NoError(t, fr.StartContainer(ctx, cid))
	fr.forceHealth = "starting"
	_, err = m.waitContainerHealthy(ctx, cid, 120*time.Millisecond)
	require.Error(t, err)
	require.Contains(t, err.Error(), "timed out")
}

func TestStartServiceConcurrentStopWins(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	var serviceID string
	fr.onStart = func(containerID string) {
		serviceID = fr.containers[containerID].Spec.ServiceID
		require.NoError(t, st.RequestLabServiceStop(ctx, serviceID, clk.t))
	}
	_, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.Error(t, err)
	require.ErrorIs(t, err, store.ErrConflict)
	require.NotEmpty(t, serviceID)
	svc, err := st.GetLabService(ctx, serviceID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, svc.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, svc.CleanupState)
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
}

func TestStartFailureBookkeepingErrorsJoined(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	fr.onStart = func(string) { _ = st.Close() }
	fr.failInspect = errors.New("inspect boom")
	_, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "inspect boom")
	require.Contains(t, err.Error(), "persist failed lab service state")
	require.Contains(t, err.Error(), "record lab_service_failed event")
	require.Contains(t, err.Error(), "update lab availability")
}

func TestStopCleanupFailureBookkeepingErrorsJoined(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	row, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	fr.networkRemoveFailures[row.NetworkName] = 5
	closed := false
	fr.onNetworkRemove = func(name string) {
		if name == row.NetworkName && !closed {
			closed = true
			_ = st.Close()
		}
	}
	err = m.StopService(ctx, "eng-1", row.ID, "stop")
	require.Error(t, err)
	require.Contains(t, err.Error(), "cleanup lab service")
	require.Contains(t, err.Error(), "persist failed lab service")
	require.Contains(t, err.Error(), "record lab_service_cleanup_failed escalation")
	require.Contains(t, err.Error(), "update lab availability")
}
