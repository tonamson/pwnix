package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/verify"
)

type integrationSandbox struct {
	imageID string
}

func (s *integrationSandbox) ImageID(context.Context, string) (string, error) {
	return s.imageID, nil
}
func (s *integrationSandbox) EnsureEngagementNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{}, errors.New("not used")
}
func (s *integrationSandbox) EnsureResearchNetwork(context.Context, string, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{}, errors.New("not used")
}
func (s *integrationSandbox) EnsureOfflineNetwork(context.Context, string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{}, errors.New("not used")
}
func (s *integrationSandbox) EnsureL3Network(context.Context, *store.Store, string, string) (sandbox.L3NetworkInfo, error) {
	return sandbox.L3NetworkInfo{}, errors.New("not used")
}
func (s *integrationSandbox) ListL3Networks(context.Context) ([]sandbox.L3NetworkInfo, error) {
	return nil, nil
}
func (s *integrationSandbox) RunTool(context.Context, sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	return sandbox.ToolRunResult{}, errors.New("not used")
}

func newExecutorCloudIntegrationFixture(t *testing.T, withFindings bool) (*cloudFixture, *fakeCloudRunner, *fakeCloudGuard, *toolexec.Executor, *artifacts.Store) {
	t.Helper()
	ctx := context.Background()
	f := newCloudFixture(t, false, "", "", "")
	require.NoError(t, f.st.UpsertCloudSettings(ctx, domain.CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		LabCloudEnabled:       true,
		CredentialTTLSeconds:  300,
		RateLimit:             domain.DefaultCloudRatePolicy(),
		UpdatedAt:             testNow,
	}))
	require.NoError(t, f.st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-cloud"}, UpdatedAt: testNow,
	}))
	runner := &fakeCloudRunner{
		result: sandbox.ToolRunResult{
			ContainerID: "cid-cloud-integration", ExitCode: 0,
			Stdout: []byte(`{"phase":"detonate","technique_id":"aws.defense-evasion.cloudtrail-stop","provider":"aws","account_ref":"123456789012","status":"success","resources":[{"id":"tg-1","type":"cloudtrail-trail","name":"acme-trail","region":"us-east-1"}],"findings":[{"id":"f-cloud","title":"Cloud trail stopped","severity":"high","status":"success","service":"cloudtrail","resource":"tg-1","description":"trail stopped"}]}`),
		},
	}
	guard := &fakeCloudGuard{}
	artStore := &artifacts.Store{Records: f.st, Dir: t.TempDir(), Now: func() time.Time { return testNow }}
	ex := &toolexec.Executor{
		Store: f.st, Artifacts: artStore, Sandbox: &integrationSandbox{imageID: "sha256:integration-image"},
		Guard: guard, CloudBroker: f.broker, CloudRunner: runner, CloudSettings: f.st,
		Now: func() time.Time { return testNow }, ProxySecret: func(string) string { return "proxy-secret-value" },
		Caps: f.caps,
	}
	if withFindings {
		ex.CloudFindings = &FindingsHook{
			Store: f.st, Verify: &verify.Service{Store: f.st, Now: func() time.Time { return testNow }},
			Attack:   attack.NewRecorder(f.st, func() time.Time { return testNow }),
			Redactor: f.vaultSvc.Redactor, Caps: f.caps, Now: func() time.Time { return testNow },
		}
	}
	return f, runner, guard, ex, artStore
}

func integrationStratusRequest(f *cloudFixture, approvalID string) toolexec.ExecuteRequest {
	eng, _ := f.st.GetEngagement(context.Background(), testEngagement)
	pol, _ := f.st.GetEngagementPolicy(context.Background(), testEngagement)
	return toolexec.ExecuteRequest{
		Engagement: *eng, Policy: *pol,
		RunID: "run-cloud-int", NodeID: "node-cloud-int", ToolName: "stratus_run",
		Args:       json.RawMessage(`{"cloud_account_id":"123456789012","credential_ref":"` + f.cred.ID + `","technique_id":"aws.defense-evasion.cloudtrail-stop","region":"us-east-1"}`),
		ApprovalID: approvalID,
	}
}

func TestExecutorCloudFindingsEndToEndWithRealStoreAndFakeSandbox(t *testing.T) {
	ctx := context.Background()
	f, runner, guard, ex, _ := newExecutorCloudIntegrationFixture(t, true)

	_, err := ex.Execute(ctx, integrationStratusRequest(f, ""))
	var are *toolexec.ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	require.Zero(t, runner.count())
	require.Empty(t, guard.snapshots, "approval preview must not push guard/run sandbox")
	require.NoError(t, f.st.DecideApproval(ctx, are.ApprovalID, domain.ApprovalApproved, "ok", testNow))

	res, err := ex.Execute(ctx, integrationStratusRequest(f, are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, 1, runner.count())

	// Fake runner captured the hardened spec including NodeID, proxy hosts and
	// the post-start proxy-url secret file.
	spec := runner.lastSpec()
	require.Equal(t, "node-cloud-int", spec.NodeID)
	require.Equal(t, []string{"sts.amazonaws.com"}, spec.ProxyHosts)
	require.NotEmpty(t, spec.CloudNetwork)
	proxyFound := false
	proxyURL := ""
	for _, sf := range spec.SecretFiles {
		if sf.Path == sandbox.CloudProxyURLFile {
			proxyFound = true
			proxyURL = string(sf.Data)
			require.Contains(t, proxyURL, "@rtguard:8080")
		}
	}
	require.True(t, proxyFound, "executor cloud spec must inject proxy-url secret file")
	require.NotEmpty(t, guard.snapshots)
	snap := guard.snapshots[len(guard.snapshots)-1]
	cloudGuard, ok := snap.Cloud[testEngagement]
	require.True(t, ok)
	require.Contains(t, proxyURL, cloudGuard.ProxySecret)
	require.Equal(t, []string{"sts.amazonaws.com"}, []string{cloudGuard.ScopeRules[0].Value})

	// Canonical findings/evidence/cloud_resources/attack_steps created.
	findings, err := f.st.ListFindingsByRun(ctx, "run-cloud-int")
	require.NoError(t, err)
	require.NotEmpty(t, findings)
	require.Equal(t, domain.FindingStatusCandidate, findings[0].Status, "cloud findings must never auto-verify")
	require.Contains(t, findings[0].AttackTechniqueIDsJSON, "T1537")
	evidence, err := f.st.ListEvidenceByFinding(ctx, findings[0].ID)
	require.NoError(t, err)
	require.NotEmpty(t, evidence)
	require.Equal(t, domain.EvidenceTrustUntrusted, evidence[0].Trust)
	require.NotEmpty(t, evidence[0].ArtifactID)
	resources, err := f.st.ListCloudResourcesByRun(ctx, "run-cloud-int")
	require.NoError(t, err)
	require.NotEmpty(t, resources)
	require.Equal(t, domain.CloudResourceStatusCreated, resources[0].Status)
	require.Contains(t, resources[0].TagsJSON, "rt-engagement")
	steps, err := f.st.ListAttackStepsByRun(ctx, "run-cloud-int")
	require.NoError(t, err)
	require.NotEmpty(t, steps)
	require.Contains(t, []string{"T1537", "T1530"}, steps[0].TechniqueID)

	// Executor precharged one cloud_resources slot; the hook must not double
	// count when ReservedCloudResources is propagated.
	var resourceCap int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT value FROM cap_counters WHERE engagement_id=? AND run_id='run-cloud-int' AND metric='cloud_resources'`, testEngagement).Scan(&resourceCap))
	require.Equal(t, 1, resourceCap)
	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=?`, f.cred.ID).Scan(&uses))
	require.Equal(t, 1, uses)
}

func TestExecutorCloudFindingsNilHookFailsClosed(t *testing.T) {
	ctx := context.Background()
	f, runner, _, ex, _ := newExecutorCloudIntegrationFixture(t, false)
	_, err := ex.Execute(ctx, integrationStratusRequest(f, ""))
	var are *toolexec.ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	require.NoError(t, f.st.DecideApproval(ctx, are.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	res, err := ex.Execute(ctx, integrationStratusRequest(f, are.ApprovalID))
	require.Error(t, err)
	require.Contains(t, err.Error(), "cloud findings recorder is not configured")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Equal(t, 1, runner.count())
	findings, ferr := f.st.ListFindingsByRun(ctx, "run-cloud-int")
	require.NoError(t, ferr)
	require.Empty(t, findings)
}
