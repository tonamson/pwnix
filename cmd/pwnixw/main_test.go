package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/config"
	"pwnix/internal/datatools"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/kb"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/notify"
	"pwnix/internal/phase3tools"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/report"
	"pwnix/internal/rtguard"
	"pwnix/internal/rtnet"
	runtimepkg "pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func TestPreparePlaybookRuntimeSyncsCatalogAndRoles(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	svc, err := preparePlaybookRuntime(ctx, st)
	require.NoError(t, err)
	rows, err := svc.List(ctx, "", nil)
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	require.NoError(t, playbooks.ValidateSpec(playbooks.PlaybookSpec{
		Name: "internal-tool-check", Version: "1", Profile: "apt", Description: "internal tool allowlist check",
		Environment: "lab",
		Techniques: []playbooks.PlaybookTechnique{{
			ID: "T1046", Tactic: "discovery", Name: "Network Service Discovery",
			NodeRole: agents.RoleRecon, Title: "lookup", Instructions: "lookup only",
			ToolAllowlist: []string{datatools.ToolName}, Risk: "low", ApprovalHint: "none", Verification: "recorded",
		}},
	}))
	// Idempotent role registration must union rather than replace.
	require.NoError(t, engine.RegisterInternalToolRoles())
}

func TestBuildCuratorPipelineWiresDependencies(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	intelClient := &intel.Client{}
	intelSvc := intel.NewService(st, sealer, intelClient, nil)
	agentSet := agents.NewSet(nil)
	kbSvc := kb.NewService(st, artStore, nil)

	p := buildCuratorPipeline(st, sealer, artStore, intelSvc, intelClient, agentSet, kbSvc)
	require.NotNil(t, p)
	require.Same(t, st, p.Store)
	require.Same(t, sealer, p.Sealer)
	require.Same(t, artStore, p.Artifacts)
	require.Same(t, intelSvc, p.Intel)
	require.Same(t, intelClient, p.HTTP)
	require.Same(t, agentSet, p.Agents)
	require.Same(t, kbSvc, p.KB)
	require.Nil(t, p.ResolveCall, "production uses default store/profile/sealer resolution")
	require.Nil(t, p.Settings, "production loads curator settings from the store")
}

func TestGenerateAdminToken(t *testing.T) {
	token, err := generateAdminToken()
	require.NoError(t, err)
	require.Len(t, token, adminTokenBytes*2)
	for _, r := range token {
		require.Contains(t, "0123456789abcdef", string(r))
	}

	other, err := generateAdminToken()
	require.NoError(t, err)
	require.NotEqual(t, token, other)
}

func TestRtwConfigDefaultsUsedByV2Wiring(t *testing.T) {
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	for _, key := range []string{
		"PWNIX_MAX_CONCURRENT_NODES", "PWNIX_SESSION_TTL", "PWNIX_RECONCILE_INTERVAL", "PWNIX_MIN_LAB_REPLAYS",
		"PWNIX_QEMU_IMAGE_DIR", "PWNIX_QEMU_RUNNER_IMAGE", "PWNIX_QEMU_DATA_VOLUME",
	} {
		t.Setenv(key, "")
	}
	cfg, err := config.Load()
	require.NoError(t, err)
	require.Equal(t, 4, cfg.MaxConcurrentNodes)
	require.Equal(t, 60*time.Minute, cfg.SessionTTL)
	require.Equal(t, 60*time.Second, cfg.ReconcileInterval)
	require.Equal(t, 1, cfg.MinLabReplays)

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x62}, 32))
	require.NoError(t, err)
	engineClient, err := dind.New("http://127.0.0.1:1", nil)
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer}
	wiring, err := buildV2Wiring(st, engineClient, vaultSvc, vault.NewRedactor(), cfg)
	require.NoError(t, err)
	require.Equal(t, 1, wiring.Verify.MinLabReplays)
	qemuRT, ok := wiring.Runtimes[runtimepkg.ProviderQEMU].(*runtimepkg.QEMURuntime)
	require.True(t, ok)
	require.Equal(t, filepath.Join(cfg.DataDir, "vm-images"), qemuRT.ImageDir)
	require.Equal(t, "pwnix-qemu-runner:local", qemuRT.RunnerImage)
	require.Equal(t, "pwnix-lab-vm-images", qemuRT.DataVolume)
	eng := newWorkerEngine(cfg, engine.Config{Store: st, WorkerID: "rtw-defaults"}, wiring)
	require.Equal(t, 4, eng.MaxConcurrentNodes)
	require.Equal(t, 60*time.Minute, eng.SessionTTL)
}

func TestRtwRTNetAdminClientEndpointHealthFailClosed(t *testing.T) {
	ctx := context.Background()
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/admin/health" && r.Header.Get("Authorization") == "Bearer net-admin-token" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	t.Cleanup(srv.Close)

	client, err := newRTNetAdminClient(ctx, sandbox.GuardEndpoint{AdminURL: srv.URL}, "net-admin-token", srv.Client())
	require.NoError(t, err)
	require.NotNil(t, client)
	require.Equal(t, "/admin/health", gotPath)
	require.Equal(t, "Bearer net-admin-token", gotAuth)
	require.Equal(t, srv.URL, client.BaseURL)
	require.Equal(t, "net-admin-token", client.Token)
	require.Same(t, srv.Client(), client.HTTP)

	// Wrong bearer token fails closed.
	_, err = newRTNetAdminClient(ctx, sandbox.GuardEndpoint{AdminURL: srv.URL}, "wrong-token", srv.Client())
	require.Error(t, err)
	require.Contains(t, err.Error(), "401")

	// The unauthenticated /health alias must never satisfy the admin health
	// gate; only /admin/health does.
	aliasSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	t.Cleanup(aliasSrv.Close)
	_, err = newRTNetAdminClient(ctx, sandbox.GuardEndpoint{AdminURL: aliasSrv.URL}, "net-admin-token", aliasSrv.Client())
	require.Error(t, err)
	require.Contains(t, err.Error(), "404")
	require.Equal(t, "/admin/health", gotPath)

	// Missing endpoint/token and unreachable endpoint fail closed.
	_, err = newRTNetAdminClient(ctx, sandbox.GuardEndpoint{}, "net-admin-token", srv.Client())
	require.Error(t, err)
	_, err = newRTNetAdminClient(ctx, sandbox.GuardEndpoint{AdminURL: srv.URL}, "", srv.Client())
	require.Error(t, err)
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	_, err = newRTNetAdminClient(ctx, sandbox.GuardEndpoint{AdminURL: closedURL}, "net-admin-token", nil)
	require.Error(t, err)
}

func TestRtwV2WiringRuntimeEngineAndVerifyConfig(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	engineClient, err := dind.New("http://127.0.0.1:1", nil)
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: st, Sealer: sealer}
	redactor := vault.NewRedactor()
	vaultSvc.Redactor = redactor

	cfg := config.Config{
		DataDir:            dir,
		MaxConcurrentNodes: 6,
		SessionTTL:         45 * time.Minute,
		ReconcileInterval:  20 * time.Second,
		MinLabReplays:      3,
		QEMUImageDir:       filepath.Join(dir, "custom-vm-images"),
		QEMURunnerImage:    "pwnix-qemu-runner:test",
		QEMUDataVolume:     "pwnix-lab-vm-images-test",
	}
	wiring, err := buildV2Wiring(st, engineClient, vaultSvc, redactor, cfg)
	require.NoError(t, err)
	require.Same(t, vaultSvc, wiring.Vault)
	require.Same(t, redactor, wiring.Redactor)
	require.NotNil(t, wiring.Approvals)
	require.Same(t, st, wiring.Approvals.Store)
	require.NotNil(t, wiring.Approvals.Now)
	require.NotNil(t, wiring.Verify)
	require.Same(t, st, wiring.Verify.Store)
	require.Equal(t, 3, wiring.Verify.MinLabReplays)
	require.NotNil(t, wiring.Verify.Now)
	require.NotNil(t, wiring.Caps)
	require.Same(t, st, wiring.Caps.Store)
	require.NotNil(t, wiring.Caps.Now)
	require.Len(t, wiring.Runtimes, 2)

	dindRT, ok := wiring.Runtimes[runtimepkg.ProviderDind].(*runtimepkg.DindRuntime)
	require.True(t, ok, "dind runtime must be wired")
	require.Same(t, engineClient, dindRT.Engine)
	require.Same(t, vaultSvc, dindRT.Vault)
	require.Same(t, redactor, dindRT.Redactor)
	require.NotNil(t, dindRT.Now)

	qemuRT, ok := wiring.Runtimes[runtimepkg.ProviderQEMU].(*runtimepkg.QEMURuntime)
	require.True(t, ok, "qemu runtime must be wired")
	require.Same(t, engineClient, qemuRT.Engine)
	require.Equal(t, filepath.Join(dir, "custom-vm-images"), qemuRT.ImageDir)
	require.Equal(t, "pwnix-qemu-runner:test", qemuRT.RunnerImage)
	require.Equal(t, "pwnix-lab-vm-images-test", qemuRT.DataVolume)
	require.NotNil(t, qemuRT.Now)

	require.NotNil(t, wiring.Cleanup)
	require.Same(t, st, wiring.Cleanup.Store)
	require.Equal(t, wiring.Runtimes, wiring.Cleanup.Runtimes)
	require.NotNil(t, wiring.Cleanup.Now)
	require.Empty(t, wiring.Cleanup.Executors, "built-in default session executor handles cleanup_kind=session")

	eng := newWorkerEngine(cfg, engine.Config{Store: st, WorkerID: "rtw-test"}, wiring)
	require.NotNil(t, eng)
	require.Equal(t, 6, eng.MaxConcurrentNodes)
	require.Equal(t, 45*time.Minute, eng.SessionTTL)
	require.Equal(t, wiring.Runtimes, eng.Runtimes)
	require.Same(t, wiring.Cleanup, eng.Cleanup)
	require.Same(t, wiring.Caps, eng.Caps)
	require.Same(t, wiring.Caps, eng.CapTracker)
	require.Same(t, wiring.Approvals, eng.Approvals)
	require.Same(t, wiring.Vault, eng.Vault)
	require.Same(t, redactor, eng.Redactor)
	require.Same(t, wiring.Verify, eng.Verify)

	// Empty QEMU config fields fall back to defaults derived from DataDir and
	// config constants so the runtime validates host images under
	// <DataDir>/vm-images and uses the compose volume name pwnix-lab-vm-images.
	defaultWiring, err := buildV2Wiring(st, engineClient, vaultSvc, redactor, config.Config{DataDir: dir, MinLabReplays: 1})
	require.NoError(t, err)
	defaultQEMU, ok := defaultWiring.Runtimes[runtimepkg.ProviderQEMU].(*runtimepkg.QEMURuntime)
	require.True(t, ok)
	require.Equal(t, filepath.Join(dir, "vm-images"), defaultQEMU.ImageDir)
	require.Equal(t, config.DefaultQEMURunnerImage, defaultQEMU.RunnerImage)
	require.Equal(t, config.DefaultQEMUDataVolume, defaultQEMU.DataVolume)
	require.Equal(t, "pwnix-lab-vm-images", defaultQEMU.DataVolume)
	require.Equal(t, "pwnix-qemu-runner:local", defaultQEMU.RunnerImage)

	// Missing dependencies fail closed at construction.
	_, err = buildV2Wiring(nil, engineClient, vaultSvc, redactor, cfg)
	require.Error(t, err)
	_, err = buildV2Wiring(st, nil, vaultSvc, redactor, cfg)
	require.Error(t, err)
	_, err = buildV2Wiring(st, engineClient, nil, redactor, cfg)
	require.Error(t, err)
	_, err = buildV2Wiring(st, engineClient, &vault.Service{Store: st}, redactor, cfg)
	require.Error(t, err)
}

func TestProxySecretStoreStablePerEngagement(t *testing.T) {
	store := &proxySecretStore{}
	first := store.get("eng-1")
	require.Len(t, first, proxySecretBytes*2)
	for _, r := range first {
		require.Contains(t, "0123456789abcdef", string(r))
	}
	require.Equal(t, first, store.get("eng-1"))
	other := store.get("eng-2")
	require.Len(t, other, proxySecretBytes*2)
	require.NotEqual(t, first, other)
}

func TestBuildToolExecutorWiresRTNetGateway(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	manager := sandbox.NewManager(nil, dir)
	guardClient := rtguard.NewAdminClient("http://dind:18080", "guard-token", nil)
	netClient := rtnet.NewAdminClient("http://dind:18081", "net-token", nil)
	proxySecrets := &proxySecretStore{}

	ex := buildToolExecutor(st, artStore, manager, guardClient, netClient, proxySecrets.get, "net-token")
	require.NotNil(t, ex)
	require.Same(t, st, ex.Store)
	require.Same(t, artStore, ex.Artifacts)
	require.Same(t, manager, ex.Sandbox)
	require.Same(t, guardClient, ex.Guard)
	require.Same(t, netClient, ex.NetGuard)
	require.Same(t, netClient, ex.NetAudit)
	require.Same(t, st, ex.AuditStore)
	require.NotNil(t, ex.L3)
	l3, ok := ex.L3.(*toolexec.L3Gateway)
	require.True(t, ok)
	require.Same(t, st, l3.Store)
	require.Same(t, manager, l3.Sandbox)
	require.Same(t, netClient, l3.Client)
	require.Same(t, st, l3.Events)
	require.NotNil(t, l3.Rates)
	require.NotNil(t, l3.Now)
	require.NotNil(t, ex.Resolver)
	require.NotNil(t, ex.Now)
	require.Equal(t, "net-token", ex.RTNetAdminToken)
	require.NotNil(t, ex.ProxySecret)
	first := ex.ProxySecret("eng")
	require.Len(t, first, proxySecretBytes*2)
	require.Equal(t, first, ex.ProxySecret("eng"))
	require.Nil(t, ex.CredentialResolver, "production M6 fails closed until V2 U1 vault wiring")
	stager, ok := ex.DataStager.(datatools.Stager)
	require.True(t, ok, "DataStager must be wired to datatools.Stager")
	require.Equal(t, manager, stager.Reader, "Stager must read curated data through the sandbox manager")
}

func TestBuildPayloadLookupServiceWiring(t *testing.T) {
	dir := t.TempDir()
	manager := sandbox.NewManager(nil, dir)
	svc := buildPayloadLookupService(manager)
	require.NotNil(t, svc)
	require.Equal(t, manager, svc.Reader)
}

func TestBuildToolExecutorCredentialResolverNilFailClosedWiring(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	manager := sandbox.NewManager(nil, dir)
	guardClient := rtguard.NewAdminClient("http://dind:18080", "guard-token", nil)
	netClient := rtnet.NewAdminClient("http://dind:18081", "net-token", nil)
	proxySecrets := &proxySecretStore{}

	ex := buildToolExecutor(st, artStore, manager, guardClient, netClient, proxySecrets.get, "net-token")
	require.Nil(t, ex.CredentialResolver)
}

func TestRTNetAdminURLForManager(t *testing.T) {
	m := sandbox.NewManager(nil, "/assets")
	require.Equal(t, "http://dind:18081", rtnetAdminURLForManager(m))
	m.RTNetAdminPort = 28081
	require.Equal(t, "http://dind:28081", rtnetAdminURLForManager(m))
	m.RTNetAdminURL = "http://rtnet.example:19000/"
	require.Equal(t, "http://rtnet.example:19000", rtnetAdminURLForManager(m))
}

func TestRtwM7CloudExecutorWiring(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x52}, 32))
	require.NoError(t, err)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	manager := sandbox.NewManager(nil, dir)
	guardClient := rtguard.NewAdminClient("http://dind:18080", "guard-token", nil)
	netClient := rtnet.NewAdminClient("http://dind:18081", "net-token", nil)
	proxySecrets := &proxySecretStore{}
	ex := buildToolExecutor(st, artStore, manager, guardClient, netClient, proxySecrets.get, "net-token")
	require.Nil(t, ex.CloudBroker, "cloud broker must be unconfigured until wired")
	require.Nil(t, ex.CloudRunner)
	require.Nil(t, ex.CloudSettings)

	broker := buildCloudBroker(st, sealer, true)
	require.NotNil(t, broker)
	require.Same(t, st, broker.Store)
	require.Same(t, sealer, broker.Sealer)
	require.True(t, broker.AllowInsecureLabEndpoints)

	configureCloudExecutor(ex, broker, manager, st)
	require.Same(t, broker, ex.CloudBroker)
	var runner toolexec.CloudRunner = manager
	require.Equal(t, runner, ex.CloudRunner)
	require.Same(t, st, ex.CloudSettings)
	require.Same(t, manager, ex.Sandbox, "manager is reused, not replaced")
	require.Same(t, guardClient, ex.Guard)
	require.Same(t, netClient, ex.NetGuard)

	// Default (unconfigured) executor denies cloud tools with structured codes
	// and no container creation; the broker/runner wiring is required.
	bare := &toolexec.Executor{Store: st, Artifacts: artStore, Sandbox: manager, Guard: guardClient, Now: ex.Now}
	_, err = bare.Execute(ctx, toolexec.ExecuteRequest{ToolName: "prowler_scan", Args: []byte(`{"cloud_account_id":"acct","credential_ref":"cred"}`)})
	require.Error(t, err)
	require.ErrorIs(t, err, toolexec.ErrDenied)
}

var _ = cloudbroker.SecretMasked

// --- Phase 3 lab runtime wiring tests --------------------------------------

type rtwFakeLabRunner struct {
	available   bool
	availReason string
	imageReady  bool
	calls       []string
	orphans     labrunner.OrphanSet
	missing     map[string]bool
}

func newRtwFakeLabRunner() *rtwFakeLabRunner {
	return &rtwFakeLabRunner{available: true, imageReady: true, missing: map[string]bool{}}
}

func (f *rtwFakeLabRunner) record(s string) { f.calls = append(f.calls, s) }
func (f *rtwFakeLabRunner) Name() string    { return "rtw-fake" }
func (f *rtwFakeLabRunner) SupportsCapabilities(caps []string) error {
	return labrunner.ValidateCapabilities(caps)
}
func (f *rtwFakeLabRunner) Available(context.Context) (labrunner.Availability, error) {
	f.record("available")
	return labrunner.Availability{Available: f.available, Reason: f.availReason}, nil
}
func (f *rtwFakeLabRunner) EnsureImage(_ context.Context, ref string) (labrunner.ImageStatus, error) {
	f.record("ensure_image:" + ref)
	if !f.imageReady {
		return labrunner.ImageStatus{Available: false, Reason: "image missing"}, nil
	}
	return labrunner.ImageStatus{Available: true}, nil
}
func (f *rtwFakeLabRunner) NetworkEnsure(_ context.Context, spec labrunner.NetworkSpec) (labrunner.NetworkInfo, error) {
	f.record("network_ensure:" + spec.Name)
	return labrunner.NetworkInfo{ID: "net-" + spec.Name, Name: spec.Name, Profile: spec.Profile, Internal: true}, nil
}
func (f *rtwFakeLabRunner) NetworkRemove(_ context.Context, name string) error {
	f.record("network_remove:" + name)
	return nil
}
func (f *rtwFakeLabRunner) VolumeEnsure(_ context.Context, spec labrunner.VolumeSpec) (string, error) {
	f.record("volume_ensure:" + spec.Name)
	return spec.Name, nil
}
func (f *rtwFakeLabRunner) VolumeRemove(_ context.Context, name string) error {
	f.record("volume_remove:" + name)
	return nil
}
func (f *rtwFakeLabRunner) CreateContainer(_ context.Context, spec labrunner.ContainerSpec) (string, error) {
	f.record("create_container:" + spec.ServiceName)
	return "ctr-1", nil
}
func (f *rtwFakeLabRunner) StartContainer(_ context.Context, id string) error {
	f.record("start_container:" + id)
	return nil
}
func (f *rtwFakeLabRunner) StopContainer(_ context.Context, id string, _ time.Duration) error {
	f.record("stop_container:" + id)
	return nil
}
func (f *rtwFakeLabRunner) RemoveContainer(_ context.Context, id string, _ bool) error {
	f.record("remove_container:" + id)
	return nil
}
func (f *rtwFakeLabRunner) InspectContainer(_ context.Context, id string) (labrunner.ContainerInfo, error) {
	f.record("inspect_container:" + id)
	if f.missing[id] {
		return labrunner.ContainerInfo{}, labrunner.ErrContainerNotFound
	}
	return labrunner.ContainerInfo{ID: id, Running: true, Healthy: true, Health: "healthy"}, nil
}
func (f *rtwFakeLabRunner) ContainerLogs(context.Context, string, int) ([]byte, error) {
	return nil, nil
}
func (f *rtwFakeLabRunner) ListOrphans(context.Context, string) (labrunner.OrphanSet, error) {
	f.record("list_orphans")
	return f.orphans, nil
}
func (f *rtwFakeLabRunner) RunEphemeral(context.Context, labrunner.EphemeralSpec) (labrunner.ExecResult, error) {
	return labrunner.ExecResult{ExitCode: 0}, nil
}

func TestBuildLabServiceRuntimeAndPhase3ExecutorWiring(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engineClient, err := dind.New("http://127.0.0.1:1", nil)
	require.NoError(t, err)
	sb := sandbox.NewManager(engineClient, dir)
	cfg := config.Config{LabWineImage: config.DefaultLabWineImage}
	lr, err := buildLabServiceRuntime(st, engineClient, sb, cfg)
	require.NoError(t, err)
	require.NotNil(t, lr.Manager)
	require.Same(t, st, lr.Manager.Store)
	require.NotNil(t, lr.Manager.Runner)
	require.NotNil(t, lr.Manager.Now)
	require.Len(t, lr.Manager.AuxRunners, 2)
	require.Equal(t, "wine", lr.Manager.AuxRunners[0].Name())
	require.Equal(t, "qemu", lr.Manager.AuxRunners[1].Name())

	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	tools := &toolexec.Executor{Store: st, Artifacts: artStore, Sandbox: sb}
	require.Nil(t, tools.LabRunner)
	require.Nil(t, tools.WineRunner)
	require.Nil(t, tools.QEMURunner)
	configurePhase3Executor(tools, sb, lr.Wine, lr.QEMU)
	require.Same(t, sb, tools.LabRunner)
	require.Same(t, lr.Wine, tools.WineRunner)
	require.Same(t, lr.QEMU, tools.QEMURunner)
}

func TestRegisterPhase3InternalTools(t *testing.T) {
	exec := &phase3tools.Executor{}
	require.NoError(t, registerPhase3InternalTools(exec))
	// Idempotent re-registration keeps specs intact.
	require.NoError(t, registerPhase3InternalTools(exec))
	for _, name := range []string{
		phase3tools.ToolLabServiceStart,
		phase3tools.ToolLabServiceStop,
		phase3tools.ToolLabServiceStatus,
		phase3tools.ToolLabServiceAction,
		phase3tools.ToolLabServiceReconcile,
	} {
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, name)
		require.NotEmpty(t, spec.Roles)
		if name == phase3tools.ToolLabServiceStatus {
			require.Contains(t, spec.Roles, "verifier")
			require.Contains(t, spec.Roles, "exploit")
		} else {
			require.Equal(t, []string{"exploit"}, spec.Roles)
		}
	}
}

func TestRtwLabMaintenanceReconcileAvailabilityAndShutdownCleanup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	// Fixed future clock proves maintenance uses the manager clock for TTL.
	now := time.Date(2030, 12, 19, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-lab", Name: "Lab Engagement", Client: "Client", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	// Second engagement has no service rows but must still be reconciled so
	// untracked orphan lab resources are swept.
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-orphan", Name: "Orphan Engagement", Client: "Client", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated"}, UpdatedAt: now,
	}))
	fr := newRtwFakeLabRunner()
	mgr := &labservice.Manager{Store: st, Runner: fr, Now: func() time.Time { return now }}

	limits := json.RawMessage(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":900,"timeout_seconds":60}`)
	cleanupSpec := json.RawMessage(`{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`)
	// Expired running service is stopped by the TTL sweep.
	require.NoError(t, st.CreateLabService(ctx, domain.LabService{
		ID: "svc-expired", EngagementID: "eng-lab", RunID: "run-expired", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		ContainerID: "ctr-expired", ApprovalID: "appr-expired",
		LimitsJSON: limits, CleanupSpecJSON: cleanupSpec, MetadataJSON: json.RawMessage(`{}`),
		ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	}))
	// Active service whose runtime container disappeared is marked failed by reconcile.
	fr.missing["ctr-missing"] = true
	require.NoError(t, st.CreateLabService(ctx, domain.LabService{
		ID: "svc-missing", EngagementID: "eng-lab", RunID: "run-missing", NodeID: "node-1",
		ServiceName: "chisel", ImageRef: "pwnix-lab-pivot:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		ContainerID: "ctr-missing", ApprovalID: "appr-missing",
		LimitsJSON: limits, CleanupSpecJSON: cleanupSpec, MetadataJSON: json.RawMessage(`{}`),
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute),
	}))
	fr.orphans = labrunner.OrphanSet{
		Containers: []string{"orphan-ctr"},
		Networks:   []string{"pwnix-lab-orphan-net"},
		Volumes:    []string{"pwnix-lab-orphan-vol"},
	}

	require.NoError(t, runLabMaintenanceOnce(ctx, st, mgr))
	// TTL sweep stopped expired service and removed resources.
	expired, err := st.GetLabService(ctx, "svc-expired")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, expired.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, expired.CleanupState)
	require.Contains(t, fr.calls, "remove_container:ctr-expired")
	// Reconcile cleaned missing service and removed orphans.
	missing, err := st.GetLabService(ctx, "svc-missing")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, missing.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, missing.CleanupState)
	for _, want := range []string{
		"remove_container:ctr-missing", "remove_container:orphan-ctr",
		"network_remove:pwnix-lab-orphan-net", "volume_remove:pwnix-lab-orphan-vol",
	} {
		require.Contains(t, fr.calls, want)
	}
	orphanListCalls := 0
	for _, call := range fr.calls {
		if call == "list_orphans" {
			orphanListCalls++
		}
	}
	require.Equal(t, 2, orphanListCalls, "every engagement must be reconciled, including ones with no service rows")
	// Availability rows persisted for rtd reads (runner + images).
	avail, err := st.ListLabAvailability(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, avail)
	runnerRow, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "rtw-fake")
	require.NoError(t, err)
	require.True(t, runnerRow.Available)
	for _, ref := range []string{"pwnix-lab-sliver:local", "pwnix-lab-pivot:local", "pwnix-lab-tools:local"} {
		imageRow, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, ref)
		require.NoError(t, err, ref)
		require.True(t, imageRow.Available, ref)
	}
	// Availability reflects an unavailable runner reason (no fake success).
	fr.available = false
	fr.availReason = "dind unreachable"
	fr.imageReady = false
	require.NoError(t, mgr.UpdateAvailability(ctx))
	runnerRow, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "rtw-fake")
	require.NoError(t, err)
	require.False(t, runnerRow.Available)
	require.Contains(t, runnerRow.Reason, "dind unreachable")

	// Operator kill cleanup on shutdown removes active services.
	fr.available = true
	fr.imageReady = true
	require.NoError(t, st.CreateLabService(ctx, domain.LabService{
		ID: "svc-live", EngagementID: "eng-lab", RunID: "run-live", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		ContainerID: "ctr-live", ApprovalID: "appr-live",
		LimitsJSON: limits, CleanupSpecJSON: cleanupSpec, MetadataJSON: json.RawMessage(`{}`),
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, cleanupLabServicesOnShutdown(context.Background(), mgr))
	live, err := st.GetLabService(ctx, "svc-live")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, live.Status)
	require.Contains(t, fr.calls, "stop_container:ctr-live")
	require.Contains(t, fr.calls, "remove_container:ctr-live")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestRunLabMaintenanceSchedulerTicksAndStops(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	fr := newRtwFakeLabRunner()
	mgr := &labservice.Manager{Store: st, Runner: fr}
	schedCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runLabMaintenanceScheduler(schedCtx, 10*time.Millisecond, nil, st, mgr)
	}()
	require.Eventually(t, func() bool {
		count := 0
		for _, call := range fr.calls {
			if call == "available" {
				count++
			}
		}
		return count >= 2
	}, 3*time.Second, 10*time.Millisecond)
	cancel()
	<-done
	// Zero interval returns immediately.
	runLabMaintenanceScheduler(ctx, 0, nil, st, mgr)
}

func TestRtwLabMaintenanceRecoversStuckStopAndZeroExpiryCreatingRows(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2030, 12, 19, 11, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-recover", Name: "Recover Lab", Client: "Client", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	fr := newRtwFakeLabRunner()
	mgr := &labservice.Manager{Store: st, Runner: fr, Now: func() time.Time { return now }}
	limits := json.RawMessage(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":900,"timeout_seconds":60}`)
	cleanupSpec := json.RawMessage(`{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`)

	// Row left stopping/requested when stop enqueue failed/was lost.
	require.NoError(t, st.CreateLabService(ctx, domain.LabService{
		ID: "svc-stuck-stop", EngagementID: "eng-recover", RunID: "run-stuck", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusStopping, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateRequested, LabProfile: domain.LabProfileIsolated,
		ContainerID: "ctr-stuck-stop", ApprovalID: "appr-stuck-stop",
		LimitsJSON: limits, CleanupSpecJSON: cleanupSpec, MetadataJSON: json.RawMessage(`{}`),
		CreatedAt: now.Add(-10 * time.Minute), UpdatedAt: now.Add(-10 * time.Minute),
	}))
	// Creating row with zero expires_at older than its start timeout grace.
	require.NoError(t, st.CreateLabService(ctx, domain.LabService{
		ID: "svc-zero-expiry", EngagementID: "eng-recover", RunID: "run-zero", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusCreating, Health: domain.LabServiceHealthUnknown,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		ContainerID: "ctr-zero-expiry", ApprovalID: "appr-zero-expiry",
		LimitsJSON: limits, CleanupSpecJSON: cleanupSpec, MetadataJSON: json.RawMessage(`{}`),
		CreatedAt: now.Add(-10 * time.Minute), UpdatedAt: now.Add(-10 * time.Minute),
	}))

	require.NoError(t, runLabMaintenanceOnce(ctx, st, mgr))
	for _, id := range []string{"svc-stuck-stop", "svc-zero-expiry"} {
		row, err := st.GetLabService(ctx, id)
		require.NoError(t, err)
		require.Equal(t, domain.LabServiceStatusCleaned, row.Status, id)
		require.Equal(t, domain.LabServiceCleanupStateDone, row.CleanupState, id)
	}
	countCalls := func(prefix string) int {
		count := 0
		for _, call := range fr.calls {
			if call == prefix {
				count++
			}
		}
		return count
	}
	require.Equal(t, 1, countCalls("stop_container:ctr-stuck-stop"))
	require.Equal(t, 1, countCalls("remove_container:ctr-stuck-stop"))
	require.Equal(t, 1, countCalls("stop_container:ctr-zero-expiry"))
	require.Equal(t, 1, countCalls("remove_container:ctr-zero-expiry"))

	// A second maintenance pass does not double-clean terminal rows.
	require.NoError(t, runLabMaintenanceOnce(ctx, st, mgr))
	require.Equal(t, 1, countCalls("stop_container:ctr-stuck-stop"))
	require.Equal(t, 1, countCalls("remove_container:ctr-stuck-stop"))
	require.Equal(t, 1, countCalls("stop_container:ctr-zero-expiry"))
	require.Equal(t, 1, countCalls("remove_container:ctr-zero-expiry"))
}

func TestAssistantCaptureModeResolverAppliesServerCeiling(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	defer st.Close()
	always := func() float64 { return 0 }

	full := assistantCaptureModeResolver(st, domain.TraceCaptureFull, 1, always)
	require.Equal(t, domain.TraceCaptureFull, full(ctx), "unset setting defaults to full (always-on)")
	require.NoError(t, st.PutSetting(ctx, domain.AssistantTraceCaptureModeSetting, "full", time.Now()))
	require.Equal(t, domain.TraceCaptureFull, full(ctx))
	require.Equal(t, domain.TraceCaptureMetadata, assistantCaptureModeResolver(st, domain.TraceCaptureMetadata, 1, always)(ctx))
	require.Equal(t, domain.TraceCaptureOff, assistantCaptureModeResolver(st, domain.TraceCaptureOff, 1, always)(ctx))
	require.Equal(t, domain.TraceCaptureOff, assistantCaptureModeResolver(st, domain.TraceCaptureFull, 0.5, func() float64 { return 0.9 })(ctx))
}

func TestWorkerEngineWiresU4ReportAndPOCServices(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Config{DataDir: dir, ReportTimeout: 30 * time.Second, POCReplayTimeout: 120 * time.Second}
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts")}
	sealer, err := secrets.New(bytes.Repeat([]byte{0x22}, 32))
	require.NoError(t, err)
	redactor, err := vault.BuildRedactor(ctx, st, sealer)
	require.NoError(t, err)
	verifySvc := &verify.Service{Store: st, MinLabReplays: 1}
	approvalSvc := &approval.Service{Store: st}
	agentSet := agents.NewSet(nil)
	router := &engine.StoreRouter{Store: st, Sealer: sealer}
	reportSvc, err := report.NewService(report.ServiceDeps{Store: st, Artifacts: artStore, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Narrator: report.NarrativeFunc((&engine.ReporterNarrator{Agents: agentSet, Router: router, Store: st}).Narrate), MaxTimeout: cfg.ReportTimeout})
	require.NoError(t, err)
	sb := sandbox.NewManager(nil, t.TempDir())
	pocSvc, err := poc.NewService(poc.ServiceDeps{Store: st, Artifacts: artStore, Verify: verifySvc, Redactor: redactor, Approvals: approvalSvc, Executor: &poc.SandboxExecutor{Sandbox: sb, Image: sb.SandboxImageRef()}, Scope: &poc.StoreScopeValidator{Store: st}, DefaultTimeout: cfg.POCReplayTimeout, SandboxImageRef: sb.SandboxImageRef()})
	require.NoError(t, err)
	eng := newWorkerEngine(cfg, engine.Config{
		Store: st, Reports: reportSvc, POCs: pocSvc,
		NodeHandlers: map[domain.NodeType]engine.NodeHandler{
			domain.NodeReportRender: &engine.ReportRenderHandler{Reports: reportSvc, Store: st},
		},
	}, nil)
	require.Same(t, reportSvc, eng.Reports)
	require.Same(t, pocSvc, eng.POCs)
	require.NotNil(t, eng.NodeHandlers[domain.NodeReportRender])
	require.NotNil(t, eng.POCs.Executor)
	require.NotNil(t, reportSvc.Narrator)
	require.IsType(t, &poc.SandboxExecutor{}, eng.POCs.Executor)
	src, err := os.ReadFile("main.go")
	require.NoError(t, err)
	require.Contains(t, string(src), "ReporterNarrator")
	require.Contains(t, string(src), "SandboxExecutor")
	require.Contains(t, string(src), "domain.NodeReportRender")
}

func TestBuildAtomicRunnerWiresProductionDependencies(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x71}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: time.Now}
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: time.Now}
	rec := attack.NewRecorder(st, time.Now)
	caps := &policy.CapTracker{Store: st, Now: time.Now}
	approvals := &approval.Service{Store: st, Now: time.Now}

	atomicsDir := filepath.Join(dir, "atomics")
	require.NoError(t, os.MkdirAll(filepath.Join(atomicsDir, "T1016"), 0o755))
	yaml := "technique_id: T1016\ndisplay_name: System Network Configuration Discovery\nsupported_platforms: [linux]\natomic_tests:\n  - name: Lab network discovery\n    supported_platforms: [linux]\n    executor:\n      name: sh\n      command: \"echo ok\"\n      cleanup_command: \"true\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(atomicsDir, "T1016", "T1016.yaml"), []byte(yaml), 0o600))

	sessions := emulation.SessionFunc(func(_ context.Context, _ emulation.SessionExecRequest) (emulation.SessionExecResult, error) {
		return emulation.SessionExecResult{}, nil
	})
	runner, err := buildAtomicRunner(st, rec, sessions, caps, approvals, vaultSvc, redactor, artStore, config.Config{AtomicCatalogDir: atomicsDir})
	require.NoError(t, err)
	require.Same(t, st, runner.Store)
	require.Same(t, rec, runner.Attack)
	require.Same(t, caps, runner.Caps)
	require.Same(t, approvals, runner.Approvals)
	require.Same(t, vaultSvc, runner.Vault)
	require.Same(t, redactor, runner.Redactor)
	require.Same(t, artStore, runner.Artifacts)
	require.NotNil(t, runner.Catalog)
	require.Equal(t, atomicsDir, runner.CatalogDir)
	require.Equal(t, []string{"T1016"}, runner.Catalog.TechniqueIDs())
	require.NotNil(t, runner.Sessions)
	require.NotNil(t, runner.Now)

	// Missing pinned catalog fails closed at construction.
	_, err = buildAtomicRunner(st, rec, sessions, caps, approvals, vaultSvc, redactor, artStore, config.Config{AtomicCatalogDir: filepath.Join(dir, "missing")})
	require.Error(t, err)
	require.Contains(t, err.Error(), "load pinned atomic catalog")
	// Missing redactor/vault/artifacts/approval/caps dependencies fail closed.
	_, err = buildAtomicRunner(st, rec, sessions, caps, approvals, vaultSvc, nil, artStore, config.Config{AtomicCatalogDir: atomicsDir})
	require.Error(t, err)
	require.Contains(t, err.Error(), "redactor")
	_, err = buildAtomicRunner(st, rec, sessions, caps, approvals, nil, redactor, artStore, config.Config{AtomicCatalogDir: atomicsDir})
	require.Error(t, err)
	require.Contains(t, err.Error(), "vault")
	_, err = buildAtomicRunner(st, rec, sessions, caps, approvals, vaultSvc, redactor, nil, config.Config{AtomicCatalogDir: atomicsDir})
	require.Error(t, err)
	require.Contains(t, err.Error(), "artifact store")
}

func TestRtwWiresNotificationsChainsAndChainAnalysis(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x6a}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor}
	engineClient, err := dind.New("http://127.0.0.1:1", nil)
	require.NoError(t, err)

	cfg := config.Config{
		DataDir: dir, PublicBaseURL: "https://pwnix.example", MinLabReplays: 2,
	}
	wiring, err := buildV2Wiring(st, engineClient, vaultSvc, redactor, cfg)
	require.NoError(t, err)
	require.NotNil(t, wiring.Notify)
	require.Same(t, st, wiring.Notify.Store)
	require.Same(t, sealer, wiring.Notify.Sealer)
	require.Same(t, redactor, wiring.Notify.Redactor)
	require.NotNil(t, wiring.Notify.HTTP)
	require.Equal(t, config.DefaultNotifyHTTPTimeout, wiring.Notify.HTTP.Timeout)
	require.Equal(t, notify.DefaultTelegramBaseURL, wiring.Notify.TelegramBaseURL)
	require.Equal(t, "https://pwnix.example", wiring.Notify.PublicBaseURL)
	require.NotNil(t, wiring.Notify.Now)

	require.NotNil(t, wiring.Chains)
	require.Same(t, st, wiring.Chains.Store)
	require.Same(t, wiring.Approvals, wiring.Chains.Approvals)
	require.Same(t, wiring.Verify, wiring.Chains.Findings)
	require.Same(t, redactor, wiring.Chains.Redactor)
	require.NotNil(t, wiring.Chains.Now)

	defaultWiring, err := buildV2Wiring(st, engineClient, vaultSvc, redactor, config.Config{DataDir: dir})
	require.NoError(t, err)
	require.Equal(t, notify.DefaultTelegramBaseURL, defaultWiring.Notify.TelegramBaseURL)
	require.Empty(t, defaultWiring.Notify.PublicBaseURL)

	eng := newWorkerEngine(cfg, engine.Config{Store: st, WorkerID: "rtw-notify-test"}, wiring)
	require.Same(t, wiring.Notify, eng.Notifier)
	require.Same(t, wiring.Chains, eng.Chains)
	require.Same(t, wiring.Chains, eng.ChainService)
	require.Same(t, wiring.Verify, eng.Verify)
	require.NotNil(t, wiring.Verify.OnFindingEvent)
	require.NotNil(t, wiring.Chains.OnChainEvent)

	// chain_analysis is registered on the shared experiment dispatcher and
	// dispatches to the chain handler (malformed input fails inside it rather
	// than as an unknown experiment kind).
	require.NotNil(t, eng.ExperimentKinds)
	err = eng.ExperimentKinds.Dispatch(ctx, engine.ExperimentKindChainAnalysis,
		&domain.Run{ID: "run-wire", EngagementID: "eng-wire"},
		&domain.Node{ID: "node-wire", Type: domain.NodeExperiment}, `{}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_analysis")
	require.NotContains(t, err.Error(), "unknown experiment kind")

	q := queue.NewSQLite(st.DB())
	wiring.Verify.OnFindingEvent(ctx, domain.Finding{
		ID: "finding-wire-1", EngagementID: "eng-wire-1", RunID: "run-wire-1",
		Severity: domain.SeverityMedium,
	}, domain.NotificationEventNewFinding)
	job, err := q.Claim(ctx, "wiring-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, engine.JobKindNotifyFinding, job.Kind)
	var payload map[string]string
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, "finding-wire-1", payload["finding_id"])
	require.Equal(t, domain.NotificationEventNewFinding, payload["event_kind"])
	require.Equal(t, "medium", payload["severity"])
	require.Equal(t, "finding:finding-wire-1:new_finding", payload["dedupe_key"])
	require.NoError(t, q.Complete(ctx, job.ID, "wiring-test"))

	wiring.Chains.OnChainEvent(ctx, domain.FindingChain{
		ID: "chain-wire-1", EngagementID: "eng-wire-1", RunID: "run-wire-1",
		ChainSeverity: domain.SeverityCritical,
	}, domain.NotificationEventChainUpgraded)
	job, err = q.Claim(ctx, "wiring-test", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, engine.JobKindNotifyFinding, job.Kind)
	payload = nil
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, "chain-wire-1", payload["chain_id"])
	require.Equal(t, domain.NotificationEventChainUpgraded, payload["event_kind"])
	require.Equal(t, "critical", payload["severity"])
	require.Equal(t, "chain:chain-wire-1:chain_upgraded:critical", payload["dedupe_key"])
	require.NoError(t, q.Complete(ctx, job.ID, "wiring-test"))

	// Non-escalating chain_verified callbacks are audit-only and never enqueue.
	wiring.Chains.OnChainEvent(ctx, domain.FindingChain{
		ID: "chain-wire-1", EngagementID: "eng-wire-1", RunID: "run-wire-1",
		ChainSeverity: domain.SeverityMedium,
	}, "chain_verified")
	job, err = q.Claim(ctx, "wiring-test", time.Minute)
	require.NoError(t, err)
	require.Nil(t, job)
}
