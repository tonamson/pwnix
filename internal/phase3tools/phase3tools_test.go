package phase3tools

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type fakeRunner struct {
	available   bool
	availReason string
	imageStatus map[string]labrunner.ImageStatus
	calls       []string
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{available: true, imageStatus: map[string]labrunner.ImageStatus{}}
}

func (f *fakeRunner) record(s string) { f.calls = append(f.calls, s) }
func (f *fakeRunner) Name() string    { return "fake-phase3-runner" }
func (f *fakeRunner) SupportsCapabilities(caps []string) error {
	return labrunner.ValidateCapabilities(caps)
}
func (f *fakeRunner) Available(context.Context) (labrunner.Availability, error) {
	f.record("available")
	return labrunner.Availability{Available: f.available, Reason: f.availReason}, nil
}
func (f *fakeRunner) EnsureImage(_ context.Context, ref string) (labrunner.ImageStatus, error) {
	f.record("ensure_image:" + ref)
	if st, ok := f.imageStatus[ref]; ok {
		return st, nil
	}
	return labrunner.ImageStatus{Available: true}, nil
}
func (f *fakeRunner) NetworkEnsure(_ context.Context, spec labrunner.NetworkSpec) (labrunner.NetworkInfo, error) {
	f.record("network_ensure:" + spec.Name)
	return labrunner.NetworkInfo{ID: "net-" + spec.Name, Name: spec.Name, Profile: spec.Profile, Internal: true}, nil
}
func (f *fakeRunner) NetworkRemove(_ context.Context, name string) error {
	f.record("network_remove:" + name)
	return nil
}
func (f *fakeRunner) VolumeEnsure(_ context.Context, spec labrunner.VolumeSpec) (string, error) {
	f.record("volume_ensure:" + spec.Name)
	return spec.Name, nil
}
func (f *fakeRunner) VolumeRemove(_ context.Context, name string) error {
	f.record("volume_remove:" + name)
	return nil
}
func (f *fakeRunner) CreateContainer(_ context.Context, spec labrunner.ContainerSpec) (string, error) {
	f.record("create_container:" + spec.ServiceName)
	return "ctr-1", nil
}
func (f *fakeRunner) StartContainer(_ context.Context, id string) error {
	f.record("start_container:" + id)
	return nil
}
func (f *fakeRunner) StopContainer(_ context.Context, id string, _ time.Duration) error {
	f.record("stop_container:" + id)
	return nil
}
func (f *fakeRunner) RemoveContainer(_ context.Context, id string, _ bool) error {
	f.record("remove_container:" + id)
	return nil
}
func (f *fakeRunner) InspectContainer(_ context.Context, id string) (labrunner.ContainerInfo, error) {
	f.record("inspect_container:" + id)
	return labrunner.ContainerInfo{ID: id, Running: true, Healthy: true, Health: "healthy"}, nil
}
func (f *fakeRunner) ContainerLogs(context.Context, string, int) ([]byte, error) {
	return []byte("ok\n"), nil
}
func (f *fakeRunner) ListOrphans(context.Context, string) (labrunner.OrphanSet, error) {
	return labrunner.OrphanSet{}, nil
}
func (f *fakeRunner) RunEphemeral(context.Context, labrunner.EphemeralSpec) (labrunner.ExecResult, error) {
	return labrunner.ExecResult{ExitCode: 0}, nil
}

type fakeJobs struct {
	startCalls     []string
	stopCalls      []string
	reconcileCalls []string
	err            error
}

func (f *fakeJobs) EnqueueLabServiceStart(_ context.Context, engagementID, serviceName, runID, nodeID, actorID, approvalID string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.startCalls = append(f.startCalls, strings.Join([]string{engagementID, serviceName, runID, nodeID, actorID, approvalID}, "|"))
	return "job-start-1", nil
}
func (f *fakeJobs) EnqueueLabServiceStop(_ context.Context, engagementID, serviceID, actorID string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.stopCalls = append(f.stopCalls, engagementID+"|"+serviceID+"|"+actorID)
	return "job-stop-1", nil
}
func (f *fakeJobs) EnqueueLabServiceReconcile(_ context.Context, engagementID, actorID string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.reconcileCalls = append(f.reconcileCalls, engagementID+"|"+actorID)
	return "job-reconcile-1", nil
}

type testEnv struct {
	ctx      context.Context
	store    *store.Store
	art      *artifacts.Store
	runner   *fakeRunner
	jobs     *fakeJobs
	manager  *labservice.Manager
	exec     *Executor
	eng      domain.Engagement
	specs    map[string]engine.InternalToolSpec
	clockNow time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-1", Name: "Engagement 1", Client: "Client", Status: domain.EngagementActive,
		ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ValidTo:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-isolated"}, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated"},
		EnabledServices:    []string{"sliver", "chisel", "ligolo-ng", "caldera"},
		UpdatedAt:          now,
	}))
	for _, rule := range []domain.ScopeRule{
		{ID: "allow-ip", EngagementID: "eng-1", Type: domain.ScopeIP, Value: "10.0.0.5", CreatedAt: now},
		{ID: "allow-cidr", EngagementID: "eng-1", Type: domain.ScopeCIDR, Value: "10.0.0.0/24", CreatedAt: now},
		{ID: "exclude-ip", EngagementID: "eng-1", Type: domain.ScopeExclude, Value: "10.0.0.9", CreatedAt: now},
	} {
		require.NoError(t, st.AddScopeRule(ctx, rule))
	}
	runner := newFakeRunner()
	manager := &labservice.Manager{Store: st, Runner: runner, Now: func() time.Time { return now }}
	art := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	jobs := &fakeJobs{}
	exec := &Executor{Store: st, Manager: manager, Artifacts: art, Jobs: jobs, Now: func() time.Time { return now }}
	specs := map[string]engine.InternalToolSpec{}
	for _, spec := range Specs(exec) {
		specs[spec.Name] = spec
	}
	return &testEnv{ctx: ctx, store: st, art: art, runner: runner, jobs: jobs, manager: manager, exec: exec, eng: eng, specs: specs, clockNow: now}
}

func seedService(t *testing.T, st *store.Store, id, serviceName, runID, status string, now time.Time) {
	t.Helper()
	require.NoError(t, st.CreateLabService(context.Background(), domain.LabService{
		ID: id, EngagementID: "eng-1", RunID: runID, NodeID: "node-1",
		ServiceName: serviceName, ImageRef: map[string]string{
			"sliver": "pwnix-lab-sliver:local", "chisel": "pwnix-lab-pivot:local", "ligolo-ng": "pwnix-lab-pivot:local",
			"caldera": "pwnix-lab-caldera:local",
		}[serviceName],
		Status:          domain.LabServiceStatus(status),
		Health:          domain.LabServiceHealthHealthy,
		CleanupState:    domain.LabServiceCleanupStateNone,
		LabProfile:      domain.LabProfileIsolated,
		ContainerID:     "ctr-" + id,
		ApprovalID:      "approval-" + id,
		LimitsJSON:      json.RawMessage(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":900,"timeout_seconds":60}`),
		CleanupSpecJSON: json.RawMessage(`{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`),
		MetadataJSON:    json.RawMessage(`{}`),
		CreatedAt:       now, UpdatedAt: now,
	}))
}

func allEvents(t *testing.T, st *store.Store) []domain.Event {
	t.Helper()
	events, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	return events
}

func eventsWithKind(events []domain.Event, kind string) []domain.Event {
	out := []domain.Event{}
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func TestSpecsSchemasRolesAndValidation(t *testing.T) {
	env := newTestEnv(t)
	require.Len(t, env.specs, 5)
	expected := map[string][]string{
		ToolLabServiceStart:     {"exploit"},
		ToolLabServiceStop:      {"exploit"},
		ToolLabServiceStatus:    {"exploit", "verifier"},
		ToolLabServiceAction:    {"exploit"},
		ToolLabServiceReconcile: {"exploit"},
	}
	for name, roles := range expected {
		spec, ok := env.specs[name]
		require.True(t, ok, name)
		require.Equal(t, roles, spec.Roles)
		require.NotEmpty(t, spec.Schema)
		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.Schema, &schema))
		require.Equal(t, false, schema["additionalProperties"])
		require.NotNil(t, spec.ValidateContext)
		require.NotNil(t, spec.SanitizeContext)
		require.NotNil(t, spec.PolicyMetaContext)
		require.NotNil(t, spec.ApprovalHashContext)
		require.NotNil(t, spec.ApprovalPreviewContext)
		require.NotNil(t, spec.Execute)
	}
	ctx := env.ctx
	// strict schema/argument validation
	for _, raw := range []string{
		`{"service":"sliver","run_id":"run-1","extra":true}`,
		`{"service":"unknown","run_id":"run-1"}`,
		`{"service":"sliver","run_id":"bad run"}`,
		`{"service":"sliver"}`,
	} {
		_, err := env.specs[ToolLabServiceStart].ValidateContext(ctx, json.RawMessage(raw))
		require.Error(t, err, raw)
	}
	canonical, err := env.specs[ToolLabServiceStart].ValidateContext(ctx, json.RawMessage(`{"run_id":"run-1","service":"sliver"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"service":"sliver","run_id":"run-1"}`, string(canonical))

	_, err = env.specs[ToolLabServiceAction].ValidateContext(ctx, json.RawMessage(`{"service_id":"svc-1","action":"start_listener","params":{"port":4444},"extra":1}`))
	require.Error(t, err)
	_, err = env.specs[ToolLabServiceAction].ValidateContext(ctx, json.RawMessage(`{"service_id":"svc-1","action":"start_listener","params":"nope"}`))
	require.Error(t, err)
	_, err = env.specs[ToolLabServiceAction].ValidateContext(ctx, json.RawMessage(`{"service_id":"svc-1","action":"Bad Action","params":{}}`))
	require.Error(t, err)
	_, err = env.specs[ToolLabServiceAction].ValidateContext(ctx, json.RawMessage(`{"service_id":"svc-1","action":"start_listener"}`))
	require.Error(t, err, "params required")
}

func TestSecretArgsRejectedInSanitize(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-sliver", "sliver", "run-1", "running", env.clockNow)
	canonical, err := env.specs[ToolLabServiceAction].ValidateContext(env.ctx, json.RawMessage(
		`{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"tcp","port":4444}}`))
	require.NoError(t, err)
	// A secret-like extra field is rejected by strict schema validation too.
	_, err = env.specs[ToolLabServiceAction].SanitizeContext(env.ctx, json.RawMessage(
		`{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"tcp","port":4444,"password":"hunter2"}}`), env.eng, nil, nil)
	require.Error(t, err)
	// Normal params sanitize cleanly.
	sanitized, err := env.specs[ToolLabServiceAction].SanitizeContext(env.ctx, canonical, env.eng, nil, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"tcp","port":4444}}`, string(sanitized))
}

func TestStartGatesAndEnqueue(t *testing.T) {
	t.Run("default lab settings deny without job", func(t *testing.T) {
		env := newTestEnv(t)
		require.NoError(t, env.store.UpsertLabSettings(env.ctx, domain.LabSettings{UpdatedAt: env.clockNow}))
		_, err := env.specs[ToolLabServiceStart].SanitizeContext(env.ctx,
			json.RawMessage(`{"service":"sliver","run_id":"run-1"}`), env.eng, nil, nil)
		require.Error(t, err)
		require.True(t, labservice.IsServiceUnavailable(err))
		require.Empty(t, env.jobs.startCalls)
	})
	t.Run("unavailable descriptor and ligolo fail before runner side effects", func(t *testing.T) {
		env := newTestEnv(t)
		for _, svc := range []string{"caldera", "ligolo-ng"} {
			_, err := env.specs[ToolLabServiceStart].SanitizeContext(env.ctx,
				json.RawMessage(`{"service":"`+svc+`","run_id":"run-1"}`), env.eng, nil, nil)
			require.Error(t, err, svc)
			require.True(t, labservice.IsServiceUnavailable(err), svc)
		}
		require.Empty(t, env.jobs.startCalls)
		require.Empty(t, env.runner.calls)
		_, err := env.specs[ToolLabServiceStart].Execute(env.ctx, engine.InternalToolRequest{
			EngagementID: "eng-1", RunID: "run-1", ToolName: ToolLabServiceStart,
			CanonicalArgs: `{"service":"ligolo-ng","run_id":"run-1"}`, ApprovalID: "appr-1",
		})
		require.Error(t, err)
		require.True(t, labservice.IsServiceUnavailable(err))
		require.Empty(t, env.jobs.startCalls)
	})
	t.Run("success enqueues start job", func(t *testing.T) {
		env := newTestEnv(t)
		_, err := env.specs[ToolLabServiceStart].SanitizeContext(env.ctx,
			json.RawMessage(`{"service":"sliver","run_id":"run-1"}`), env.eng, nil, nil)
		require.NoError(t, err)
		res, err := env.specs[ToolLabServiceStart].Execute(env.ctx, engine.InternalToolRequest{
			EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ToolName: ToolLabServiceStart,
			CanonicalArgs: `{"service":"sliver","run_id":"run-1"}`, ApprovalID: "appr-1",
		})
		require.NoError(t, err)
		require.Len(t, env.jobs.startCalls, 1)
		require.Equal(t, "eng-1|sliver|run-1|node-1|tool:lab_service_start|appr-1", env.jobs.startCalls[0])
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
		require.Equal(t, "queued", out["status"])
		require.Equal(t, "job-start-1", out["job_id"])
		// Run id mismatch denies before enqueue.
		_, err = env.specs[ToolLabServiceStart].Execute(env.ctx, engine.InternalToolRequest{
			EngagementID: "eng-1", RunID: "run-2", ToolName: ToolLabServiceStart,
			CanonicalArgs: `{"service":"sliver","run_id":"run-1"}`, ApprovalID: "appr-1",
		})
		require.Error(t, err)
		require.Len(t, env.jobs.startCalls, 1)
	})
}

func TestPolicyMetaApprovalPreviewAndHashBinding(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-sliver", "sliver", "run-1", "running", env.clockNow)
	ctx := env.ctx
	canonical, err := env.specs[ToolLabServiceAction].ValidateContext(ctx,
		json.RawMessage(`{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"tcp","port":4444}}`))
	require.NoError(t, err)
	meta, err := env.specs[ToolLabServiceAction].PolicyMetaContext(ctx, canonical)
	require.NoError(t, err)
	require.Equal(t, policy.PackPhase3, meta.Pack)
	require.Equal(t, policy.ClassPhase3, meta.Class)
	require.Equal(t, "lab-isolated", meta.LabProfile)
	require.True(t, meta.LabOnly)
	require.Equal(t, "c2_listener", meta.ApprovalClass)
	require.Equal(t, "high", meta.Risk)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "start_listener", meta.ActionKey)
	decision := policy.Evaluate(env.eng, domain.EngagementPolicy{
		EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-isolated"},
	}, meta, env.clockNow)
	require.Equal(t, policy.DecisionRequireApproval, decision.Kind)
	// Step-up approval classes always require approval even at low risk.
	metaLow := meta
	metaLow.Risk = "low"
	decisionLow := policy.Evaluate(env.eng, domain.EngagementPolicy{
		EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-isolated"},
	}, metaLow, env.clockNow)
	require.Equal(t, policy.DecisionRequireApproval, decisionLow.Kind)
	// Default deny: phase3 disabled / lab profile absent.
	decisionDeny := policy.Evaluate(env.eng, domain.EngagementPolicy{
		EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
	}, meta, env.clockNow)
	require.Equal(t, policy.DecisionDeny, decisionDeny.Kind)

	previewRaw, err := env.specs[ToolLabServiceAction].ApprovalPreviewContext(ctx, canonical, meta)
	require.NoError(t, err)
	var preview map[string]any
	require.NoError(t, json.Unmarshal(previewRaw, &preview))
	require.Equal(t, "sliver", preview["service"])
	require.Equal(t, "svc-sliver", preview["service_id"])
	require.Equal(t, "start_listener", preview["action"])
	require.Equal(t, "c2_listener", preview["approval_class"])
	require.Equal(t, "lab-isolated", preview["lab_profile"])
	require.Equal(t, "pwnix-lab-sliver:local", preview["image_ref"])
	require.NotEmpty(t, preview["descriptor_digest"])
	require.NotNil(t, preview["resolved_policy"])
	require.NotContains(t, string(previewRaw), "password")

	hash1, err := env.specs[ToolLabServiceAction].ApprovalHashContext(ctx, "eng-1", canonical, meta)
	require.NoError(t, err)
	canonical2, err := env.specs[ToolLabServiceAction].ValidateContext(ctx,
		json.RawMessage(`{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"http","port":4444}}`))
	require.NoError(t, err)
	meta2, err := env.specs[ToolLabServiceAction].PolicyMetaContext(ctx, canonical2)
	require.NoError(t, err)
	hash2, err := env.specs[ToolLabServiceAction].ApprovalHashContext(ctx, "eng-1", canonical2, meta2)
	require.NoError(t, err)
	require.NotEqual(t, hash1, hash2)

	// Descriptor digest binds descriptor fields.
	d, ok := labservice.LookupDescriptor("sliver")
	require.True(t, ok)
	digest1 := DescriptorDigest(d)
	d.Title += " changed"
	require.NotEqual(t, digest1, DescriptorDigest(d))
	// Meta changes (lab profile/lab-only/network) change the canonical hash.
	metaAlt := meta
	metaAlt.LabProfile = "lab-windows"
	hashAlt, err := env.specs[ToolLabServiceAction].ApprovalHashContext(ctx, "eng-1", canonical, metaAlt)
	require.NoError(t, err)
	require.NotEqual(t, hash1, hashAlt)
}

func TestStatusStopReconcileEnqueue(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-chisel", "chisel", "run-1", "running", env.clockNow)
	statusRes, err := env.specs[ToolLabServiceStatus].Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "run-1", ToolName: ToolLabServiceStatus,
		CanonicalArgs: `{"service_id":"svc-chisel"}`, ApprovalID: "appr-1",
	})
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(statusRes.Output), &out))
	require.Equal(t, "running", out["status"])
	require.Equal(t, "healthy", out["health"])
	require.Equal(t, "chisel", out["service_name"])
	require.Equal(t, "pwnix-lab-pivot:local", out["image_ref"])

	_, err = env.specs[ToolLabServiceStop].Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "run-1", ToolName: ToolLabServiceStop,
		CanonicalArgs: `{"service_id":"svc-chisel"}`, ApprovalID: "appr-2",
	})
	require.NoError(t, err)
	require.Len(t, env.jobs.stopCalls, 1)
	require.Equal(t, "eng-1|svc-chisel|tool:lab_service_stop", env.jobs.stopCalls[0])

	_, err = env.specs[ToolLabServiceReconcile].Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "", ToolName: ToolLabServiceReconcile,
		CanonicalArgs: `{"engagement_id":"eng-1"}`, ApprovalID: "appr-3",
	})
	require.NoError(t, err)
	require.Len(t, env.jobs.reconcileCalls, 1)
	require.Equal(t, "eng-1|tool:lab_service_reconcile", env.jobs.reconcileCalls[0])
	// Wrong engagement fails closed.
	_, err = env.specs[ToolLabServiceReconcile].Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", ToolName: ToolLabServiceReconcile,
		CanonicalArgs: `{"engagement_id":"eng-2"}`, ApprovalID: "appr-4",
	})
	require.Error(t, err)
	require.Len(t, env.jobs.reconcileCalls, 1)
}

func TestActionAllowlistRecordAndArtifact(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-sliver", "sliver", "run-1", "running", env.clockNow)
	ctx := env.ctx
	// Unknown action denied before record.
	_, err := env.specs[ToolLabServiceAction].SanitizeContext(ctx,
		json.RawMessage(`{"service_id":"svc-sliver","action":"socks_proxy","params":{}}`), env.eng, nil, nil)
	require.Error(t, err)
	// Invalid params denied.
	_, err = env.specs[ToolLabServiceAction].SanitizeContext(ctx,
		json.RawMessage(`{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"tcp","port":80}}`), env.eng, nil, nil)
	require.Error(t, err)
	actions, err := env.store.ListLabServiceActions(ctx, "svc-sliver")
	require.NoError(t, err)
	require.Empty(t, actions)

	res, err := env.specs[ToolLabServiceAction].Execute(ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ToolName: ToolLabServiceAction,
		CanonicalArgs: `{"service_id":"svc-sliver","action":"start_listener","params":{"protocol":"tcp","port":4444}}`,
		ApprovalID:    "appr-action-1",
	})
	require.NoError(t, err)
	require.Len(t, res.ArtifactIDs, 1)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, "start_listener", out["action"])
	require.Equal(t, "pending", out["status"])
	require.Equal(t, res.ArtifactIDs[0], out["output_artifact_id"])
	actions, err = env.store.ListLabServiceActions(ctx, "svc-sliver")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, "start_listener", actions[0].Action)
	require.Equal(t, domain.LabServiceActionStatusPending, actions[0].Status)
	require.Equal(t, res.ArtifactIDs[0], actions[0].OutputArtifactID)
	require.Equal(t, "appr-action-1", actions[0].ApprovalID)
	// Artifact is untrusted and has no secret material.
	art, err := env.store.GetArtifact(ctx, actions[0].OutputArtifactID)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, art.Trust)
	data, _, err := env.art.Read(ctx, art.ID, 64<<10)
	require.NoError(t, err)
	require.NotContains(t, string(data), "secret")
	evs := eventsWithKind(allEvents(t, env.store), "lab_service_action")
	require.NotEmpty(t, evs)
	require.NotEmpty(t, eventsWithKind(allEvents(t, env.store), "lab_service_denied"))
	require.NoError(t, env.store.VerifyEventChain(ctx))
}

func TestChiselPivotScopeAllowDenyExcludeAndAudit(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-chisel", "chisel", "run-1", "running", env.clockNow)
	ctx := env.ctx
	writeAction := func(remote string) json.RawMessage {
		return json.RawMessage(`{"service_id":"svc-chisel","action":"start_tunnel","params":{"remote":"` + remote + `"}}`)
	}
	// Out-of-scope target denied during sanitize before approval/container/side effects.
	raw := writeAction("10.0.0.42:445")
	canonical, err := env.specs[ToolLabServiceAction].ValidateContext(ctx, raw)
	require.NoError(t, err)
	_, err = env.specs[ToolLabServiceAction].SanitizeContext(ctx, canonical, env.eng, []domain.ScopeRule{
		{ID: "allow-ip", EngagementID: "eng-1", Type: domain.ScopeIP, Value: "10.0.0.5"},
	}, nil)
	require.ErrorIs(t, err, ErrScopeDenied)
	require.Empty(t, env.runner.calls, "out-of-scope pivot target must fail before any runner/image side effect")
	actions, err := env.store.ListLabServiceActions(ctx, "svc-chisel")
	require.NoError(t, err)
	require.Empty(t, actions)
	denied := eventsWithKind(allEvents(t, env.store), "pivot_scope_denied")
	require.NotEmpty(t, denied)
	require.Contains(t, denied[len(denied)-1].PayloadJSON, "start_tunnel")
	require.Contains(t, denied[len(denied)-1].PayloadJSON, "target")

	// Exclude wins over the covering CIDR allow rule.
	scopeRules, err := env.store.ListScopeRules(ctx, "eng-1")
	require.NoError(t, err)
	canonicalExcluded, err := env.specs[ToolLabServiceAction].ValidateContext(ctx, writeAction("10.0.0.9:445"))
	require.NoError(t, err)
	_, err = env.specs[ToolLabServiceAction].SanitizeContext(ctx, canonicalExcluded, env.eng, scopeRules, nil)
	require.ErrorIs(t, err, ErrScopeDenied)
	require.Empty(t, env.runner.calls)
	require.NotEmpty(t, eventsWithKind(allEvents(t, env.store), "pivot_scope_denied"))

	// Allowed explicit target records the action, emits requested audit event
	// and fixed no-SOCKS argv with server URL and explicit remote mapping.
	canonicalAllowed, err := env.specs[ToolLabServiceAction].ValidateContext(ctx, writeAction("10.0.0.5:445"))
	require.NoError(t, err)
	sanitized, err := env.specs[ToolLabServiceAction].SanitizeContext(ctx, canonicalAllowed, env.eng, scopeRules, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"service_id":"svc-chisel","action":"start_tunnel","params":{"remotes":["10.0.0.5:445"]}}`, string(sanitized))
	chiselMeta, err := env.specs[ToolLabServiceAction].PolicyMetaContext(ctx, sanitized)
	require.NoError(t, err)
	require.Equal(t, "pivot_tunnel", chiselMeta.ApprovalClass)
	require.Equal(t, "lab-isolated", chiselMeta.LabProfile)
	require.Equal(t, "lab_isolated", chiselMeta.NetworkMode)
	require.True(t, chiselMeta.RequiresApproval)
	chiselPreviewRaw, err := env.specs[ToolLabServiceAction].ApprovalPreviewContext(ctx, sanitized, chiselMeta)
	require.NoError(t, err)
	var chiselPreview map[string]any
	require.NoError(t, json.Unmarshal(chiselPreviewRaw, &chiselPreview))
	require.Equal(t, "no-socks", chiselPreview["mode"])
	require.Equal(t, []any{"10.0.0.5:445"}, chiselPreview["forwards"])
	require.Equal(t, float64(DefaultChiselListenPort), chiselPreview["listen_port"])
	require.Equal(t, "pivot_tunnel", chiselPreview["approval_class"])
	require.Equal(t, "pwnix-lab-pivot:local", chiselPreview["image_ref"])
	res, err := env.specs[ToolLabServiceAction].Execute(ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "run-1", ToolName: ToolLabServiceAction,
		CanonicalArgs: string(sanitized), ApprovalID: "appr-pivot-1",
	})
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, "10.0.0.5:445", out["remotes"].([]any)[0])
	argvRaw, _ := json.Marshal(out["argv"])
	argv := string(argvRaw)
	require.Contains(t, argv, "/usr/local/bin/chisel")
	require.Contains(t, argv, ChiselServerURL)
	require.Contains(t, argv, "18080:10.0.0.5:445")
	require.NotContains(t, argv, "socks")
	require.NotContains(t, argv, "--reverse")
	require.Equal(t, "no-socks", out["mode"])
	require.Equal(t, float64(DefaultChiselListenPort), out["listen_port"])
	require.Equal(t, "record_only_baseline", out["execution"])
	require.Equal(t, "pending", out["status"])

	requested := eventsWithKind(allEvents(t, env.store), "pivot_tunnel_requested")
	require.Len(t, requested, 1)
	require.Contains(t, requested[0].PayloadJSON, "10.0.0.5:445")
	require.Contains(t, requested[0].PayloadJSON, `"requested":true`)
	require.Contains(t, requested[0].PayloadJSON, `"status":"pending"`)
	require.NotContains(t, requested[0].PayloadJSON, "password")
	require.NotContains(t, requested[0].PayloadJSON, "secret")
	require.Empty(t, eventsWithKind(allEvents(t, env.store), "pivot_tunnel_started"))
	// BuildChiselClientArgv validates and rejects flag/prefix injection.
	_, err = BuildChiselClientArgv([]string{"--socks5"}, 18080)
	require.Error(t, err)
	_, err = BuildChiselClientArgv([]string{"R:10.0.0.5:445"}, 18080)
	require.Error(t, err)
	_, err = BuildChiselClientArgv(nil, 18080)
	require.Error(t, err)
	// Manager recorded pending action with strict input schema.
	actions, err = env.store.ListLabServiceActions(ctx, "svc-chisel")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.LabServiceActionStatusPending, actions[0].Status)
	require.NoError(t, env.store.VerifyEventChain(ctx))
}

func TestChiselStartTunnelListenPortPreservedAndArgvContract(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-chisel", "chisel", "run-1", "running", env.clockNow)
	ctx := env.ctx
	raw := json.RawMessage(`{"service_id":"svc-chisel","action":"start_tunnel","params":{"remote":"10.0.0.5:445","listen_port":18443}}`)
	canonical, err := env.specs[ToolLabServiceAction].ValidateContext(ctx, raw)
	require.NoError(t, err)
	scopeRules, err := env.store.ListScopeRules(ctx, "eng-1")
	require.NoError(t, err)
	sanitized, err := env.specs[ToolLabServiceAction].SanitizeContext(ctx, canonical, env.eng, scopeRules, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"service_id":"svc-chisel","action":"start_tunnel","params":{"remotes":["10.0.0.5:445"],"listen_port":18443}}`, string(sanitized))
	res, err := env.specs[ToolLabServiceAction].Execute(ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ToolName: ToolLabServiceAction,
		CanonicalArgs: string(sanitized), ApprovalID: "appr-pivot-port",
	})
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &out))
	require.Equal(t, float64(18443), out["listen_port"])
	argvRaw, _ := json.Marshal(out["argv"])
	require.Contains(t, string(argvRaw), "18443:10.0.0.5:445")
	require.Contains(t, string(argvRaw), ChiselServerURL)
	actions, err := env.store.ListLabServiceActions(ctx, "svc-chisel")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Contains(t, string(actions[0].InputJSON), `"listen_port":18443`)
	requested := eventsWithKind(allEvents(t, env.store), "pivot_tunnel_requested")
	require.Len(t, requested, 1)
	require.Contains(t, requested[0].PayloadJSON, `"listen_port":18443`)

	// Multiple remotes map to consecutive local listen ports.
	multi, err := BuildChiselClientArgv([]string{"10.0.0.5:445", "10.0.0.6:80"}, 18080)
	require.NoError(t, err)
	require.Contains(t, multi, "18080:10.0.0.5:445")
	require.Contains(t, multi, "18081:10.0.0.6:80")
	_, err = BuildChiselClientArgv([]string{"10.0.0.5:445"}, 22)
	require.Error(t, err)
	_, err = BuildChiselClientArgv([]string{"10.0.0.5:445", "10.0.0.6:80"}, 65535)
	require.Error(t, err)
}

func TestReconcileGateRequiresGlobalAndEngagementLabProfiles(t *testing.T) {
	reconcileArgs := json.RawMessage(`{"engagement_id":"eng-1"}`)
	req := engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "", ToolName: ToolLabServiceReconcile,
		CanonicalArgs: `{"engagement_id":"eng-1"}`, ApprovalID: "appr-reconcile",
	}
	t.Run("default empty global lab profiles deny sanitize/meta/execute", func(t *testing.T) {
		env := newTestEnv(t)
		require.NoError(t, env.store.UpsertLabSettings(env.ctx, domain.LabSettings{UpdatedAt: env.clockNow}))
		_, err := env.specs[ToolLabServiceReconcile].SanitizeContext(env.ctx, reconcileArgs, env.eng, nil, nil)
		require.Error(t, err)
		require.True(t, labservice.IsServiceUnavailable(err))
		_, err = env.specs[ToolLabServiceReconcile].PolicyMetaContext(env.ctx, reconcileArgs)
		require.Error(t, err)
		require.True(t, labservice.IsServiceUnavailable(err))
		_, err = env.specs[ToolLabServiceReconcile].Execute(env.ctx, req)
		require.Error(t, err)
		require.Empty(t, env.jobs.reconcileCalls)
	})
	t.Run("empty engagement lab profiles deny", func(t *testing.T) {
		env := newTestEnv(t)
		require.NoError(t, env.store.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
			Phase3Enabled: true, LabProfiles: nil, UpdatedAt: env.clockNow,
		}))
		_, err := env.specs[ToolLabServiceReconcile].SanitizeContext(env.ctx, reconcileArgs, env.eng, nil, nil)
		require.Error(t, err)
		require.True(t, labservice.IsServiceUnavailable(err))
		_, err = env.specs[ToolLabServiceReconcile].PolicyMetaContext(env.ctx, reconcileArgs)
		require.Error(t, err)
		_, err = env.specs[ToolLabServiceReconcile].Execute(env.ctx, req)
		require.Error(t, err)
		require.Empty(t, env.jobs.reconcileCalls)
	})
	t.Run("no shared profile denies", func(t *testing.T) {
		env := newTestEnv(t)
		require.NoError(t, env.store.UpsertLabSettings(env.ctx, domain.LabSettings{
			AllowedLabProfiles: []string{"lab-windows"}, UpdatedAt: env.clockNow,
		}))
		_, err := env.specs[ToolLabServiceReconcile].PolicyMetaContext(env.ctx, reconcileArgs)
		require.Error(t, err)
		require.True(t, labservice.IsServiceUnavailable(err))
	})
	t.Run("opt-in both scopes allows with LabProfile and LabOnly metadata", func(t *testing.T) {
		env := newTestEnv(t)
		meta, err := env.specs[ToolLabServiceReconcile].PolicyMetaContext(env.ctx, reconcileArgs)
		require.NoError(t, err)
		require.Equal(t, "lab-isolated", meta.LabProfile)
		require.True(t, meta.LabOnly)
		require.Equal(t, policy.PackPhase3, meta.Pack)
		require.Equal(t, policy.ClassPhase3, meta.Class)
		sanitized, err := env.specs[ToolLabServiceReconcile].SanitizeContext(env.ctx, reconcileArgs, env.eng, nil, nil)
		require.NoError(t, err)
		require.JSONEq(t, string(reconcileArgs), string(sanitized))
		_, err = env.specs[ToolLabServiceReconcile].Execute(env.ctx, req)
		require.NoError(t, err)
		require.Len(t, env.jobs.reconcileCalls, 1)
	})
}

func TestLigoloActionAndCleanupFailClosed(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-ligolo", "ligolo-ng", "run-1", "running", env.clockNow)
	_, err := env.specs[ToolLabServiceAction].Execute(env.ctx, engine.InternalToolRequest{
		EngagementID: "eng-1", RunID: "run-1", ToolName: ToolLabServiceAction,
		CanonicalArgs: `{"service_id":"svc-ligolo","action":"connect_agent","params":{"agent_addr":"10.0.0.5:11601"}}`,
		ApprovalID:    "appr-1",
	})
	require.Error(t, err)
	require.True(t, labservice.IsServiceUnavailable(err))
	require.Empty(t, env.runner.calls)

	// CleanupRun removes containers, volumes and networks with attestation.
	seedService(t, env.store, "svc-clean", "chisel", "run-clean", "running", env.clockNow)
	require.NoError(t, env.exec.CleanupRun(env.ctx, "run-clean"))
	require.Contains(t, env.runner.calls, "stop_container:ctr-svc-clean")
	require.Contains(t, env.runner.calls, "remove_container:ctr-svc-clean")
	foundVol, foundNet := false, false
	for _, c := range env.runner.calls {
		if strings.HasPrefix(c, "volume_remove:pwnix-lab-eng-1-chisel-") {
			foundVol = true
		}
		if strings.HasPrefix(c, "network_remove:pwnix-lab-eng-1-chisel-") {
			foundNet = true
		}
	}
	require.True(t, foundVol)
	require.True(t, foundNet)
	svc, err := env.store.GetLabService(env.ctx, "svc-clean")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, svc.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, svc.CleanupState)
	cleaned := eventsWithKind(allEvents(t, env.store), "lab_service_cleanup")
	require.NotEmpty(t, cleaned)
	require.Contains(t, cleaned[len(cleaned)-1].PayloadJSON, `"attestation":true`)
}

var _ = errors.Is

func TestLabServiceActionGateExtractsNestedPivotTargetsAndScopeCheck(t *testing.T) {
	env := newTestEnv(t)
	seedService(t, env.store, "svc-chisel", "chisel", "run-1", "running", env.clockNow)
	spec := env.specs[ToolLabServiceAction]
	eng, err := env.store.GetEngagement(env.ctx, "eng-1")
	require.NoError(t, err)
	pol, err := env.store.GetEngagementPolicy(env.ctx, "eng-1")
	require.NoError(t, err)
	rules, err := env.store.ListScopeRules(env.ctx, "eng-1")
	require.NoError(t, err)

	canonical, err := spec.ValidateContext(env.ctx, json.RawMessage(`{"service_id":"svc-chisel","action":"start_tunnel","params":{"remotes":["10.0.0.5:445"]}}`))
	require.NoError(t, err)
	gate := &engine.InternalToolGate{Store: env.store, Now: func() time.Time { return env.clockNow }}
	res, err := gate.Authorize(env.ctx, engine.InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: rules,
		RunID: "run-1", NodeID: "node-1", Role: "exploit", Args: canonical, Spec: spec,
	})
	require.NoError(t, err)
	require.True(t, res.Allowed, res.Reason)
	require.True(t, res.RequiresApproval)
	require.Equal(t, "10.0.0.5", res.TargetHost)
	require.Len(t, res.Targets, 1)
	require.Equal(t, "10.0.0.5", res.Targets[0].Host)
	require.Equal(t, 445, res.Targets[0].Port)
	require.Contains(t, res.ScopeCheckJSON, `"scope":"in_scope"`)
	require.Contains(t, res.ScopeCheckJSON, `"matched_rule_ids"`)

	// Out-of-scope nested pivot target is denied by the gate before any
	// approval, action record or runner side effect.
	outCanonical, err := spec.ValidateContext(env.ctx, json.RawMessage(`{"service_id":"svc-chisel","action":"start_tunnel","params":{"remote":"10.0.0.9:445"}}`))
	require.NoError(t, err)
	gate = &engine.InternalToolGate{Store: env.store, Now: func() time.Time { return env.clockNow }}
	res, err = gate.Authorize(env.ctx, engine.InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: rules,
		RunID: "run-1", NodeID: "node-1", Role: "exploit", Args: outCanonical, Spec: spec,
	})
	require.NoError(t, err)
	require.False(t, res.Allowed)
	require.Equal(t, engine.GateDecisionDeny, res.Decision)
	require.Equal(t, "scope_denied", res.ErrorCode)
	require.Empty(t, env.runner.calls, "out-of-scope nested pivot must have no side effects")
	actions, err := env.store.ListLabServiceActions(env.ctx, "svc-chisel")
	require.NoError(t, err)
	require.Empty(t, actions)
}
