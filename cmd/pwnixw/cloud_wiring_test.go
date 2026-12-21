package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	cloudpkg "pwnix/internal/cloud"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/config"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
)

type cloudWiringGuard struct {
	mu        sync.Mutex
	snapshots []rtguard.PolicySnapshot
}

func (g *cloudWiringGuard) PushPolicy(_ context.Context, snap rtguard.PolicySnapshot) (int64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.snapshots = append(g.snapshots, snap)
	return snap.Version, nil
}

type cloudWiringRunner struct {
	mu    sync.Mutex
	specs []sandbox.CloudToolRunSpec
}

func (r *cloudWiringRunner) EnsureCloudNetwork(_ context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "pwnix-cloud-" + engagementID}, nil
}
func (r *cloudWiringRunner) RunCloudTool(_ context.Context, spec sandbox.CloudToolRunSpec) (sandbox.ToolRunResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.specs = append(r.specs, spec)
	return sandbox.ToolRunResult{ContainerID: "cid", ExitCode: 0, Stdout: []byte(`{"resources":[],"findings":[]}`)}, nil
}
func (r *cloudWiringRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.specs)
}

type cloudWiringSandbox struct{}

func (cloudWiringSandbox) ImageID(context.Context, string) (string, error) {
	return "sha256:cloud-wiring-image", nil
}
func (cloudWiringSandbox) EnsureEngagementNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{}, errors.New("not used")
}
func (cloudWiringSandbox) EnsureResearchNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{}, errors.New("not used")
}
func (cloudWiringSandbox) EnsureOfflineNetwork(context.Context, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{}, errors.New("not used")
}
func (cloudWiringSandbox) EnsureL3Network(context.Context, *store.Store, string, string) (sandbox.L3NetworkInfo, error) {
	return sandbox.L3NetworkInfo{}, errors.New("not used")
}
func (cloudWiringSandbox) ListL3Networks(context.Context) ([]sandbox.L3NetworkInfo, error) {
	return nil, nil
}
func (cloudWiringSandbox) RunTool(context.Context, sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	return sandbox.ToolRunResult{}, errors.New("not used")
}

func TestRtwProductionCloudWiringCapsFindingsAndCloudRuntime(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5b}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: func() time.Time { return now }}
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-prod-cloud", Name: "Prod wiring", Status: domain.EngagementActive,
		Environment: domain.EnvironmentLab, Profile: domain.EngagementProfileCloud,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: "eng-prod-cloud", ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, LabProfiles: []string{"lab-cloud"},
		CapsJSON: `{"max_cloud_resources":1}`, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`), LabCloudEnabled: true,
		CredentialTTLSeconds: 300, RateLimit: domain.DefaultCloudRatePolicy(), UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-cloud"}, UpdatedAt: now,
	}))
	attrs, _ := json.Marshal(map[string]any{
		"provider": "aws", "account_id": "123456789012", "regions": []string{"us-east-1"},
	})
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{
		ID: "asset-prod-cloud", EngagementID: "eng-prod-cloud", Kind: domain.AssetCloudResource,
		Name: "123456789012", AttributesJSON: string(attrs), CreatedAt: now, UpdatedAt: now,
	}))

	engineClient, err := dind.New("http://127.0.0.1:1", nil)
	require.NoError(t, err)
	cfg := config.Config{DataDir: dir}
	wiring, err := buildV2Wiring(st, engineClient, vaultSvc, redactor, cfg)
	require.NoError(t, err)
	broker := buildCloudBroker(st, sealer, false, vaultSvc)
	require.NotNil(t, broker.Vault, "production buildCloudBroker with vault must use vault mode")
	_, err = broker.MigrateLegacyCloudCredentials(ctx)
	require.NoError(t, err)
	readOnly := false
	cred, err := broker.AddCredential(ctx, cloudbroker.AddCredentialInput{
		EngagementID: "eng-prod-cloud", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", Regions: []string{"us-east-1"},
		CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
		SecretJSON:     json.RawMessage(`{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`),
		Label:          "prod wiring", ReadOnly: &readOnly,
	})
	require.NoError(t, err)

	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return now }}
	runner := &cloudWiringRunner{}
	guard := &cloudWiringGuard{}
	ex := &toolexec.Executor{
		Store: st, Artifacts: artStore, Sandbox: cloudWiringSandbox{}, Guard: guard,
		Now: func() time.Time { return now }, ProxySecret: func(string) string { return "proxy-secret-prod" },
		Redactor: redactor,
	}
	configureCloudExecutor(ex, broker, runner, st)
	findings := &cloudpkg.FindingsHook{
		Store: st, Verify: wiring.Verify, Attack: attack.NewRecorder(st, func() time.Time { return now }), Redactor: redactor,
		Caps: wiring.Caps, Now: func() time.Time { return now },
	}
	configureCloudV2Executor(ex, wiring.Caps, findings)
	require.Same(t, wiring.Caps, ex.Caps, "production wiring must attach shared V2 caps to toolexec.Executor")
	require.Same(t, findings, ex.CloudFindings)

	// newWorkerEngine must consume/pass v2Wiring.CloudRuntime into Runtimes.
	cloudRuntime := &cloudpkg.Runtime{
		Store: st, Broker: broker, Runner: runner, Guard: guard,
		Provider: wiring.Runtimes["dind"], Caps: wiring.Caps, Redactor: redactor,
		Now: func() time.Time { return now }, ProxySecret: func(string) string { return "proxy-secret-prod" },
	}
	wiring.CloudRuntime = cloudRuntime
	eng := newWorkerEngine(cfg, engine.Config{Store: st, WorkerID: "rtw-cloud-wiring"}, wiring)
	require.Same(t, cloudRuntime, eng.Runtimes[string(domain.SessionProviderCloud)],
		"newWorkerEngine must pass v2Wiring.CloudRuntime into engine Runtimes")

	// Exhaust the production cloud_resources cap and prove the executor built
	// through production wiring denies before any sandbox run.
	require.NoError(t, wiring.Caps.Increment(ctx, "eng-prod-cloud", "run-prod", domain.CapMetricCloudResource, 1))
	engRow, err := st.GetEngagement(ctx, "eng-prod-cloud")
	require.NoError(t, err)
	polRow, err := st.GetEngagementPolicy(ctx, "eng-prod-cloud")
	require.NoError(t, err)
	args := json.RawMessage(`{"cloud_account_id":"123456789012","credential_ref":"` + cred.ID + `","technique_id":"aws.defense-evasion.cloudtrail-stop","region":"us-east-1"}`)
	req := toolexec.ExecuteRequest{
		Engagement: *engRow, Policy: *polRow, RunID: "run-prod", NodeID: "node-prod",
		ToolName: "stratus_run", Args: args,
	}
	_, err = ex.Execute(ctx, req)
	var are *toolexec.ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	require.NoError(t, st.DecideApproval(ctx, are.ApprovalID, domain.ApprovalApproved, "ok", now))
	req.ApprovalID = are.ApprovalID
	_, err = ex.Execute(ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, toolexec.ErrDenied)
	require.Contains(t, err.Error(), "cloud resource cap failed")
	require.Zero(t, runner.count(), "cap denial must fail before sandbox execution")
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-prod", Kind: "cap_reached", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	require.Contains(t, events[0].PayloadJSON, `"metric":"cloud_resources"`)
}
