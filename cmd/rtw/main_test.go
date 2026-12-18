package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/cloudbroker"
	"rtresearch/internal/datatools"
	"rtresearch/internal/intel"
	"rtresearch/internal/kb"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/rtnet"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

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
