package cloud

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
)

type fakeCloudRunner struct {
	mu          sync.Mutex
	networkName string
	networkErr  error
	result      sandbox.ToolRunResult
	runErr      error
	specs       []sandbox.CloudToolRunSpec
	netCalls    int
}

func (f *fakeCloudRunner) EnsureCloudNetwork(_ context.Context, engagementID, _ string) (sandbox.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	if f.networkErr != nil {
		return sandbox.NetworkInfo{}, f.networkErr
	}
	name := f.networkName
	if name == "" {
		name = "pwnix-cloud-" + engagementID
	}
	return sandbox.NetworkInfo{Name: name}, nil
}

func (f *fakeCloudRunner) RunCloudTool(_ context.Context, spec sandbox.CloudToolRunSpec) (sandbox.ToolRunResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, spec)
	return f.result, f.runErr
}

func (f *fakeCloudRunner) lastSpec() sandbox.CloudToolRunSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.specs[len(f.specs)-1]
}

func (f *fakeCloudRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.specs)
}

func cloudRunInput(credRef string, write bool) RunInput {
	return RunInput{
		EngagementID: testEngagement, RunID: "run-1", NodeID: "node-1", InvocationID: "inv-1",
		Tool: "prowler_scan", CredentialRef: credRef, CloudAccountID: testAccountID,
		Provider: domain.CloudProviderAWS, Region: testRegion, Write: write,
		ActionKey: "scan", ImageRef: "pwnix-cloud-tools:local", ImageDigest: "sha256:abc",
		NetworkMode: "cloud", ArgsJSON: []byte(`{"cloud_account_id":"123456789012"}`),
		Cmd:            []string{"/usr/local/bin/pwnix-prowler", "--provider", "aws"},
		MaxOutputBytes: 1024,
	}
}

func TestCloudRuntimeInjectsBrokerMaterialTransientlyAndRedacts(t *testing.T) {
	ctx := context.Background()
	f := newCloudFixture(t, true, "", "", "")
	runner := &fakeCloudRunner{
		result: sandbox.ToolRunResult{
			ContainerID: "cid-cloud-1", ExitCode: 0,
			Stdout: []byte("credentials: AKIAIOSFODNN7EXAMPLE " + testSecretKey),
			Stderr: []byte("secret_access_key = " + testSecretKey),
		},
	}
	rt := &Runtime{
		Store: f.st, Broker: f.broker, Runner: runner, Caps: f.caps,
		Now:         func() time.Time { return testNow },
		ProxySecret: func(string) string { return "proxy-secret-value" },
	}
	res, err := rt.Run(ctx, cloudRunInput(f.cred.ID, false))
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "cid-cloud-1", res.ContainerID)
	require.Equal(t, 1, runner.count())
	spec := runner.lastSpec()
	require.Equal(t, "pwnix-cloud-"+testEngagement, spec.CloudNetwork)
	require.Equal(t, "node-1", spec.NodeID)
	require.Equal(t, "rt", spec.Env["AWS_PROFILE"])
	require.Equal(t, "us-east-1", spec.Env["AWS_DEFAULT_REGION"])
	require.Equal(t, "/run/pwnix-cloud/credentials", spec.Env["AWS_SHARED_CREDENTIALS_FILE"])
	for k, v := range spec.Env {
		require.NotContains(t, v, testAccessKey, k)
		require.NotContains(t, v, testSecretKey, k)
	}
	require.Len(t, spec.SecretFiles, 2)
	for _, file := range spec.SecretFiles {
		require.Equal(t, int64(0o400), file.Mode)
		require.Equal(t, sandbox.SandboxFileUID, file.UID)
		require.Equal(t, sandbox.SandboxFileGID, file.GID)
	}
	require.NotContains(t, string(res.Stdout), testAccessKey)
	require.NotContains(t, string(res.Stdout), testSecretKey)
	require.NotContains(t, string(res.Stderr), testSecretKey)
	require.Contains(t, string(res.Stdout), "[REDACTED]")
	var uses int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_uses WHERE credential_id=? AND purpose='cloud_tool:prowler_scan'`, f.cred.ID).Scan(&uses))
	require.Equal(t, 1, uses)
	events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cloud_credential_used", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, testAccessKey)
	require.NotContains(t, events[0].PayloadJSON, testSecretKey)
	var actions int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT value FROM cap_counters WHERE engagement_id=? AND run_id='run-1' AND metric='actions'`, testEngagement).Scan(&actions))
	require.Equal(t, 1, actions)
}

func TestCloudRuntimeWriteApprovalFlowReplayTamperAndCaps(t *testing.T) {
	ctx := context.Background()
	f := newCloudFixture(t, false, `{"max_cloud_resources":1}`, "", "")
	runner := &fakeCloudRunner{result: sandbox.ToolRunResult{ContainerID: "cid-w", ExitCode: 0, Stdout: []byte("ok")}}
	rt := &Runtime{
		Store: f.st, Broker: f.broker, Runner: runner, Caps: f.caps,
		Now:         func() time.Time { return testNow },
		ProxySecret: func(string) string { return "proxy-secret-value" },
	}
	in := cloudRunInput(f.cred.ID, true)
	_, err := rt.Run(ctx, in)
	var step *cloudbroker.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, []string{"cloud_write"}, step.RequiredClasses)
	require.Zero(t, runner.count())
	require.NoError(t, f.st.DecideApproval(ctx, step.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	in.ApprovalID = step.ApprovalID
	in.ApprovalHash = step.ApprovalHash
	res, err := rt.Run(ctx, in)
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode)
	require.Equal(t, 1, runner.count())
	var resources int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT value FROM cap_counters WHERE engagement_id=? AND run_id='run-1' AND metric='cloud_resources'`, testEngagement).Scan(&resources))
	require.Equal(t, 1, resources)

	// Replay consumed approval fails and does not run.
	_, err = rt.Run(ctx, in)
	require.ErrorIs(t, err, store.ErrApprovalConsumed)
	require.Equal(t, 1, runner.count())

	// New write approval: tamper fails before consume/run.
	in2 := cloudRunInput(f.cred.ID, true)
	in2.InvocationID = "inv-2"
	_, err = rt.Run(ctx, in2)
	var step2 *cloudbroker.StepUpRequiredError
	require.ErrorAs(t, err, &step2)
	require.NoError(t, f.st.DecideApproval(ctx, step2.ApprovalID, domain.ApprovalApproved, "ok", testNow))
	in2.ApprovalID = step2.ApprovalID
	in2.ApprovalHash = "deadbeef"
	_, err = rt.Run(ctx, in2)
	require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
	require.Equal(t, 1, runner.count())

	// Correct hash now hits cloud_resources cap (limit 1) before side effect;
	// cap_reached event emitted and no container runs.
	in2.ApprovalHash = step2.ApprovalHash
	_, err = rt.Run(ctx, in2)
	require.ErrorIs(t, err, ErrCapDenied)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	require.Equal(t, 1, runner.count())
	events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cap_reached", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"metric":"cloud_resources"`)
	require.Contains(t, events[0].PayloadJSON, `"limit":1`)
}

func TestCloudRuntimeFailClosedMissingBrokerScopeAndCounterErrors(t *testing.T) {
	ctx := context.Background()
	f := newCloudFixture(t, true, "", "", "")
	runner := &fakeCloudRunner{}
	rt := &Runtime{Store: f.st, Runner: runner, Caps: f.caps, Now: func() time.Time { return testNow }, ProxySecret: func(string) string { return "proxy" }}
	// Missing broker fails closed.
	_, err := rt.Run(ctx, cloudRunInput(f.cred.ID, false))
	require.Error(t, err)
	require.Zero(t, runner.count())
	// Missing scope fails closed.
	rt.Broker = f.broker
	_, err = f.st.DB().ExecContext(ctx, `DELETE FROM assets WHERE engagement_id=?`, testEngagement)
	require.NoError(t, err)
	_, err = rt.Run(ctx, cloudRunInput(f.cred.ID, false))
	require.ErrorIs(t, err, cloudbroker.ErrCloudScopeDenied)
	require.Zero(t, runner.count())

	// Re-seed topology and verify counter error fails closed (nil tracker store).
	f2 := newCloudFixture(t, true, "", "", "")
	rt2 := &Runtime{
		Store: f2.st, Broker: f2.broker, Runner: runner,
		Caps: &policy.CapTracker{}, Now: func() time.Time { return testNow },
		ProxySecret: func(string) string { return "proxy" },
	}
	_, err = rt2.Run(ctx, cloudRunInput(f2.cred.ID, false))
	require.ErrorIs(t, err, ErrCapDenied)
	require.Zero(t, runner.count())

	// Usage caps (time_box_minutes/max_tokens/hosts/accounts) fail closed too.
	f3 := newCloudFixture(t, true, `{"time_box_minutes":1,"max_tokens":1,"max_hosts":1,"max_accounts":1}`, "", "")
	require.NoError(t, f3.caps.Increment(ctx, testEngagement, "run-time", domain.CapMetricTimeBox, 2))
	rt3 := &Runtime{
		Store: f3.st, Broker: f3.broker, Runner: runner, Caps: f3.caps,
		Now: func() time.Time { return testNow }, ProxySecret: func(string) string { return "proxy" },
	}
	inTime := cloudRunInput(f3.cred.ID, false)
	inTime.RunID = "run-time"
	_, err = rt3.Run(ctx, inTime)
	require.ErrorIs(t, err, ErrCapDenied)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	require.Zero(t, runner.count())
	events, err := f3.st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-time", Kind: "cap_reached", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"metric":"time_box_minutes"`)
	require.Contains(t, events[0].PayloadJSON, `"limit":1`)
}

type fakeRuntimeProvider struct {
	mu       sync.Mutex
	created  []runtime.WorkloadSpec
	cleaned  []runtime.WorkloadRef
	refs     []runtime.WorkloadRef
	execData []byte
}

func (f *fakeRuntimeProvider) Create(_ context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, spec)
	return runtime.WorkloadRef{ID: "cloud-ref-1", Kind: spec.Kind, EngagementID: spec.EngagementID, Labels: spec.Labels}, nil
}
func (f *fakeRuntimeProvider) Start(context.Context, runtime.WorkloadRef) error { return nil }
func (f *fakeRuntimeProvider) Exec(context.Context, runtime.WorkloadRef, []string, runtime.ExecOptions) (runtime.ExecResult, error) {
	return runtime.ExecResult{Stdout: append([]byte(nil), f.execData...)}, nil
}
func (f *fakeRuntimeProvider) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, nil
}
func (f *fakeRuntimeProvider) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return nil
}
func (f *fakeRuntimeProvider) Reset(context.Context, runtime.WorkloadRef, string) error { return nil }
func (f *fakeRuntimeProvider) Stop(context.Context, runtime.WorkloadRef, bool) error    { return nil }
func (f *fakeRuntimeProvider) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleaned = append(f.cleaned, ref)
	next := f.refs[:0]
	for _, r := range f.refs {
		if r.ID != ref.ID {
			next = append(next, r)
		}
	}
	f.refs = next
	return nil
}
func (f *fakeRuntimeProvider) Stats(context.Context, runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{}, nil
}
func (f *fakeRuntimeProvider) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadRef(nil), f.refs...), nil
}

func TestCloudRuntimeAdapterKindCloudExecCleanupReconcile(t *testing.T) {
	ctx := context.Background()
	fp := &fakeRuntimeProvider{
		refs:     []runtime.WorkloadRef{{ID: "cloud-ref-1", Kind: runtime.KindCloud, EngagementID: testEngagement}, {ID: "sess-1", Kind: runtime.KindSession, EngagementID: testEngagement}},
		execData: []byte("token=supersecretvalue"),
	}
	redactor := newTestRedactor("supersecretvalue")
	rt := &Runtime{Provider: fp, Redactor: redactor}
	ref, err := rt.CreateWorkload(ctx, runtime.WorkloadSpec{EngagementID: testEngagement, ImageRef: "pwnix-cloud-tools:local"})
	require.NoError(t, err)
	require.Len(t, fp.created, 1)
	require.Equal(t, runtime.KindCloud, fp.created[0].Kind)
	res, err := rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
	require.NoError(t, err)
	require.NotContains(t, string(res.Stdout), "supersecretvalue")
	require.Contains(t, string(res.Stdout), "[REDACTED]")
	reconciled, err := rt.Reconcile(ctx, testEngagement)
	require.NoError(t, err)
	require.Len(t, reconciled, 1)
	require.Equal(t, runtime.KindCloud, reconciled[0].Kind)
	require.NoError(t, rt.Cleanup(ctx, ref))
	require.Len(t, fp.cleaned, 1)
	reconciled, err = rt.Reconcile(ctx, testEngagement)
	require.NoError(t, err)
	require.Empty(t, reconciled)
	require.Error(t, rt.Cleanup(ctx, runtime.WorkloadRef{ID: "x", Kind: runtime.KindSession}))
}

var _ = errors.Is
