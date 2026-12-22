package research

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
)

type fakeReplicaRuntime struct {
	mu             sync.Mutex
	providerName   string
	networkName    string
	networkErr     error
	networkCalls   []string
	createSpecs    []runtime.WorkloadSpec
	createErr      error
	startErr       error
	healthFail     bool
	stopErr        error
	cleanupErr     error
	stopCalls      int
	cleanupCalls   int
	execCalls      int
	statsCalls     int
	reconcileCalls int
	refs           map[string]runtime.WorkloadRef
	nextID         int
}

func newFakeReplicaRuntime(provider string) *fakeReplicaRuntime {
	if provider == "" {
		provider = "dind"
	}
	return &fakeReplicaRuntime{
		providerName: provider,
		networkName:  "pwnix-labnet-eng-u5-t9-seg",
		refs:         map[string]runtime.WorkloadRef{},
	}
}

func (f *fakeReplicaRuntime) ProviderName() string { return f.providerName }

func (f *fakeReplicaRuntime) EnsureLabNetwork(ctx context.Context, engagementID, labID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networkCalls = append(f.networkCalls, engagementID+":"+labID)
	if f.networkErr != nil {
		return "", f.networkErr
	}
	return f.networkName, nil
}

func (f *fakeReplicaRuntime) Create(ctx context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createSpecs = append(f.createSpecs, spec)
	if f.createErr != nil {
		return runtime.WorkloadRef{}, f.createErr
	}
	f.nextID++
	id := fmt.Sprintf("container-%d", f.nextID)
	if f.providerName == "qemu" {
		id = fmt.Sprintf("vm-%d", f.nextID)
	}
	ref := runtime.WorkloadRef{
		ID: id, Provider: f.providerName, EngagementID: spec.EngagementID,
		RunID: spec.RunID, NodeID: spec.NodeID, SessionID: spec.SessionID,
		Kind: spec.Kind, ImageRef: spec.ImageRef, Labels: spec.Labels,
		Running: false, ExpiresAt: time.Now().Add(spec.Limits.TTL),
		Timeout: spec.Limits.Timeout, Cleanup: spec.Cleanup,
		SecretBindings: spec.SecretBindings,
	}
	f.refs[id] = ref
	return ref, nil
}

func (f *fakeReplicaRuntime) Start(ctx context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	stored := f.refs[ref.ID]
	stored.Running = true
	f.refs[ref.ID] = stored
	return nil
}

func (f *fakeReplicaRuntime) Exec(ctx context.Context, ref runtime.WorkloadRef, cmd []string, opts runtime.ExecOptions) (runtime.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execCalls++
	if f.healthFail {
		return runtime.ExecResult{ExitCode: 1, Stderr: []byte("unhealthy")}, nil
	}
	return runtime.ExecResult{ExitCode: 0}, nil
}

func (f *fakeReplicaRuntime) Logs(ctx context.Context, ref runtime.WorkloadRef, limit int64) ([]byte, error) {
	return []byte("logs"), nil
}

func (f *fakeReplicaRuntime) Snapshot(ctx context.Context, ref runtime.WorkloadRef, name string) error {
	return runtime.ErrUnsupported
}

func (f *fakeReplicaRuntime) Reset(ctx context.Context, ref runtime.WorkloadRef, snapshot string) error {
	return runtime.ErrUnsupported
}

func (f *fakeReplicaRuntime) Stop(ctx context.Context, ref runtime.WorkloadRef, force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	if f.stopErr != nil {
		return f.stopErr
	}
	stored := f.refs[ref.ID]
	stored.Running = false
	f.refs[ref.ID] = stored
	return nil
}

func (f *fakeReplicaRuntime) Cleanup(ctx context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanupCalls++
	if f.cleanupErr != nil {
		return f.cleanupErr
	}
	delete(f.refs, ref.ID)
	return nil
}

func (f *fakeReplicaRuntime) Stats(ctx context.Context, ref runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statsCalls++
	stored, ok := f.refs[ref.ID]
	if !ok {
		return runtime.WorkloadStats{}, errors.New("runtime: workload not found")
	}
	return runtime.WorkloadStats{
		ID: stored.ID, Running: stored.Running, Labels: stored.Labels,
		Status: map[bool]string{true: "running", false: "exited"}[stored.Running],
	}, nil
}

func (f *fakeReplicaRuntime) Reconcile(ctx context.Context, engagementID string) ([]runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconcileCalls++
	out := []runtime.WorkloadRef{}
	for _, ref := range f.refs {
		if ref.EngagementID == engagementID {
			out = append(out, ref)
		}
	}
	return out, nil
}

func (f *fakeReplicaRuntime) calls() (network, create, start, exec, stop, cleanup, stats, reconcile int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.networkCalls), len(f.createSpecs), 0, f.execCalls, f.stopCalls, f.cleanupCalls, f.statsCalls, f.reconcileCalls
}

func (f *fakeReplicaRuntime) specs() []runtime.WorkloadSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadSpec(nil), f.createSpecs...)
}

type storeCleanupRegistrar struct {
	mu        sync.Mutex
	st        *store.Store
	recorded  []domain.CleanupAction
	completed []string
}

func (r *storeCleanupRegistrar) RegisterCleanup(ctx context.Context, a domain.CleanupAction) error {
	r.mu.Lock()
	r.recorded = append(r.recorded, a)
	r.mu.Unlock()
	return r.st.CreateCleanupAction(ctx, a)
}

func (r *storeCleanupRegistrar) CompleteCleanup(ctx context.Context, id string, status domain.CleanupStatus, attestationJSON string) error {
	r.mu.Lock()
	r.completed = append(r.completed, id)
	r.mu.Unlock()
	return nil
}

func replicaTestImageRef(name string) string {
	sum := sha256.Sum256([]byte("u5-replica-test-" + name))
	return name + "@sha256:" + fmt.Sprintf("%x", sum[:])
}

type replicaTestEnv struct {
	base       *task9Base
	runtime    *fakeReplicaRuntime
	cleanup    *storeCleanupRegistrar
	svc        *ReplicaService
	build      *BuildService
	assetID    string
	artifactID string
	imageRef   string
	profile    ReplicaProfile
}

func newReplicaTestEnv(t *testing.T, env domain.Environment, approvalMode domain.ApprovalMode, capsJSON, allowedCapsJSON string, runtimeProvider string) *replicaTestEnv {
	t.Helper()
	base := newTask9Base(t, env, approvalMode, capsJSON, "", "", allowedCapsJSON)
	rt := newFakeReplicaRuntime(runtimeProvider)
	cleanup := &storeCleanupRegistrar{st: base.st}
	imageRef := replicaTestImageRef("replica-go")
	artifact, err := base.arts.Put(base.ctx, base.runID, "research_source_build:src-replica-1:go_build",
		domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte("build ok\n"))
	require.NoError(t, err)
	meta, err := json.Marshal(map[string]any{
		"build": map[string]any{
			"profile": "go_build", "language": "go", "status": "build_ok",
			"exit_code": 0, "log_artifact_id": artifact.ID,
		},
	})
	require.NoError(t, err)
	asset := domain.SourceAsset{
		ID: "src-replica-1", EngagementID: base.engID, Kind: domain.SourceKindArchive,
		URI: "archive:replica.zip", License: "MIT", AuthorizationNote: "lab fixture",
		Status: domain.SourceStatusBuildOK, MetadataJSON: string(meta), RefCommit: "commit-abc123",
		CreatedAt: base.clock.Now(), UpdatedAt: base.clock.Now(),
	}
	require.NoError(t, base.st.CreateSourceAsset(base.ctx, asset))
	profile := ReplicaProfile{
		Name: "go_build", Language: "go", BuildProfile: "go_build",
		ImageEnv: "PWNIX_REPLICA_IMAGE_GO", Cmd: []string{"/work/server"},
		Port: 8080, ServiceName: "replica", HealthPath: "/health",
		HealthCmd:     []string{"/bin/sh", "-c", "true"},
		HealthTimeout: time.Second, HealthInterval: 5 * time.Millisecond,
		MemoryBytes: 128 << 20, NanoCPUs: 500_000_000, PidsLimit: 64,
		TTL: 5 * time.Minute,
	}
	build := &BuildService{Store: base.st, Artifacts: base.arts, Redactor: base.redactor, Now: base.clock.Now, Enabled: true, Profiles: DefaultBuildProfiles()}
	svc := &ReplicaService{
		Store: base.st, Runtime: rt, Source: &QueryService{Store: base.st, Artifacts: base.arts, Redactor: base.redactor, Now: base.clock.Now},
		Build: build, Artifacts: base.arts, Redactor: base.redactor, Cleanup: cleanup,
		Approvals: base.approvals, Caps: base.caps, Now: base.clock.Now,
		Profiles: map[string]ReplicaProfile{"go_build": profile},
		Getenv: func(key string) string {
			if key == "PWNIX_REPLICA_IMAGE_GO" {
				return imageRef
			}
			return ""
		},
	}
	return &replicaTestEnv{
		base: base, runtime: rt, cleanup: cleanup, svc: svc, build: build,
		assetID: asset.ID, artifactID: artifact.ID, imageRef: imageRef, profile: profile,
	}
}

func (e *replicaTestEnv) request(version, bindingID string, ttl time.Duration) ReplicaRequest {
	return ReplicaRequest{
		EngagementID: e.base.engID, RunID: e.base.runID, NodeID: "node-replica",
		SourceAssetID: e.assetID, BuildArtifactID: e.artifactID,
		Version: version, TargetBindingID: bindingID, TTL: ttl,
	}
}

func TestLabReplicaIsolationCleanupAndBindings(t *testing.T) {
	t.Run("provision_isolation_limits_binding_cleanup_and_idempotent_stop", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `["NET_RAW","NET_ADMIN"]`, "dind")
		ttl := 5 * time.Minute
		rep, err := env.svc.Provision(env.base.ctx, env.request("v1.2.3", "tb-replica-1", ttl))
		require.NoError(t, err)
		require.NotNil(t, rep)
		require.NotEmpty(t, rep.SessionID)
		require.NotEmpty(t, rep.BaseURLInternal)
		require.Equal(t, env.runtime.networkName, rep.SegmentID)
		require.Equal(t, "commit-abc123", rep.SourceCommit)
		require.Equal(t, "running", rep.Status)
		require.True(t, rep.ExpiresAt.Equal(env.base.clock.Now().Add(ttl)))

		// BaseURLInternal is server-side only and never JSON-exposed.
		raw, err := json.Marshal(rep)
		require.NoError(t, err)
		require.NotContains(t, string(raw), rep.BaseURLInternal)
		require.NotContains(t, string(raw), "base_url_internal")

		networkCalls, createCalls, _, execCalls, _, _, _, _ := env.runtime.calls()
		require.Equal(t, 1, networkCalls)
		require.Equal(t, 1, createCalls)
		require.GreaterOrEqual(t, execCalls, 1, "bounded healthcheck must run")
		require.Equal(t, env.base.engID+":", env.runtime.networkCalls[0][:len(env.base.engID)+1])
		require.NotEmpty(t, env.runtime.networkCalls[0][len(env.base.engID)+1:])

		specs := env.runtime.specs()
		require.Len(t, specs, 1)
		spec := specs[0]
		require.Equal(t, runtime.KindSession, spec.Kind)
		require.NotEmpty(t, spec.ContainerName, "replica must use a unique container name/DNS alias")
		require.Contains(t, rep.BaseURLInternal, "://"+spec.ContainerName+":")
		require.Equal(t, env.imageRef, spec.ImageRef)
		require.Equal(t, []string{"/work/server"}, spec.Cmd)
		require.Equal(t, domain.EnvironmentLab, spec.Environment)
		require.Len(t, spec.Networks, 1, "only the isolated lab network may be attached")
		require.Equal(t, env.runtime.networkName, spec.Networks[0].SegmentID)
		require.Empty(t, spec.Networks[0].IP)
		require.Empty(t, spec.SecretBindings)
		require.Equal(t, int64(128<<20), spec.Limits.MemoryBytes)
		require.Equal(t, int64(500_000_000), spec.Limits.NanoCPUs)
		require.Equal(t, 64, spec.Limits.PidsLimit)
		require.Equal(t, ttl, spec.Limits.TTL)
		require.Equal(t, ttl, spec.Cleanup.TTL)
		require.True(t, spec.Cleanup.Remove)
		require.Equal(t, "true", spec.Labels["research.replica"])
		require.Equal(t, env.assetID, spec.Labels["research.source_asset_id"])
		require.Equal(t, "v1.2.3", spec.Labels["research.version"])
		require.Equal(t, "tb-replica-1", spec.Labels["research.target_binding_id"])
		for k := range spec.Labels {
			require.False(t, strings.HasPrefix(k, "rt."), "caller labels must not use reserved rt. namespace")
		}

		// Caps actions/sessions consumed; no vms for dind.
		actions, err := env.base.st.GetCapCounter(env.base.ctx, env.base.engID, env.base.runID, domain.CapMetricActions)
		require.NoError(t, err)
		require.Equal(t, 1, actions)
		sessions, err := env.base.st.GetCapCounter(env.base.ctx, env.base.engID, env.base.runID, domain.CapMetricSessions)
		require.NoError(t, err)
		require.Equal(t, 1, sessions)
		vms, err := env.base.st.GetCapCounter(env.base.ctx, env.base.engID, env.base.runID, domain.CapMetricVMs)
		require.NoError(t, err)
		require.Zero(t, vms)

		// Session row persisted server-side with internal URL metadata.
		sess, err := env.base.st.GetSession(env.base.ctx, rep.SessionID)
		require.NoError(t, err)
		require.Equal(t, domain.SessionProviderDind, sess.Provider)
		require.Equal(t, domain.SessionKindService, sess.Kind)
		require.Equal(t, domain.SessionStatusRunning, sess.Status)
		require.NotEmpty(t, sess.ContainerID)
		require.Equal(t, env.runtime.networkName, sess.SegmentID)
		require.NotContains(t, sess.MetadataJSON, "base_url_internal")
		require.NotContains(t, sess.MetadataJSON, rep.BaseURLInternal)
		require.Contains(t, sess.MetadataJSON, spec.ContainerName)
		require.True(t, sess.ExpiresAt.Equal(rep.ExpiresAt))

		// Version <-> source target binding.
		bindings, err := env.base.st.ListTargetBindingsBySource(env.base.ctx, env.assetID)
		require.NoError(t, err)
		require.Len(t, bindings, 1)
		require.Equal(t, "tb-replica-1", bindings[0].ID)
		require.Equal(t, env.base.engID, bindings[0].EngagementID)
		require.Equal(t, env.assetID, bindings[0].SourceAssetID)
		require.Equal(t, "v1.2.3", bindings[0].Version)
		require.Equal(t, "commit-abc123", bindings[0].Ref)
		require.Equal(t, rep.BaseURLInternal, bindings[0].URL)

		// Cleanup action registered kind session pending.
		actionsList, err := env.base.st.ListCleanupActionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, err)
		require.Len(t, actionsList, 1)
		require.Equal(t, domain.CleanupKindSession, actionsList[0].Kind)
		require.Equal(t, rep.SessionID, actionsList[0].TargetRef)
		require.Equal(t, domain.CleanupStatusPending, actionsList[0].Status)

		events := env.base.eventPayloadsAnyActor("research_replica_provisioned")
		require.Len(t, events, 1)
		evRaw, _ := json.Marshal(events[0])
		require.NotContains(t, string(evRaw), rep.BaseURLInternal)
		require.Equal(t, rep.SessionID, events[0]["session_id"])
		require.Equal(t, env.assetID, events[0]["source_asset_id"])
		require.Equal(t, "v1.2.3", events[0]["version"])

		// Stop verifies cleanup, updates cleanup action, and is idempotent.
		require.NoError(t, env.svc.Stop(env.base.ctx, rep.SessionID))
		_, _, _, _, stopCalls, cleanupCalls, statsCalls, _ := env.runtime.calls()
		require.Equal(t, 1, stopCalls)
		require.Equal(t, 1, cleanupCalls)
		require.GreaterOrEqual(t, statsCalls, 1, "cleanup must be verified via Stats")
		sess, err = env.base.st.GetSession(env.base.ctx, rep.SessionID)
		require.NoError(t, err)
		require.Equal(t, domain.SessionStatusCleaned, sess.Status)
		action, err := env.base.st.GetCleanupAction(env.base.ctx, actionsList[0].ID)
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, action.Status)
		require.Contains(t, action.AttestationJSON, `"cleanup_verified":true`)
		require.NotEmpty(t, env.base.eventPayloadsAnyActor("research_replica_stopped"))

		require.NoError(t, env.svc.Stop(env.base.ctx, rep.SessionID))
		_, _, _, _, stopCalls2, cleanupCalls2, _, _ := env.runtime.calls()
		require.Equal(t, stopCalls, stopCalls2, "Stop must be idempotent")
		require.Equal(t, cleanupCalls, cleanupCalls2)

		// Binding remains after stop.
		bindings, err = env.base.st.ListTargetBindingsBySource(env.base.ctx, env.assetID)
		require.NoError(t, err)
		require.Len(t, bindings, 1)
	})

	t.Run("healthcheck_failure_cleans_up_and_errors", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		env.svc.Profiles["go_build"] = func() ReplicaProfile {
			p := env.profile
			p.HealthTimeout = 30 * time.Millisecond
			p.HealthInterval = 5 * time.Millisecond
			return p
		}()
		env.runtime.healthFail = true
		start := time.Now()
		rep, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-health-fail", 2*time.Minute))
		require.Error(t, err)
		require.Nil(t, rep)
		require.Less(t, time.Since(start), time.Second, "healthcheck must be bounded")
		_, _, _, _, stopCalls, cleanupCalls, _, _ := env.runtime.calls()
		require.GreaterOrEqual(t, stopCalls, 1)
		require.GreaterOrEqual(t, cleanupCalls, 1)
		// Session must not remain running; cleanup action must be finalized.
		sessions, err := env.base.st.ListSessionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, err)
		for _, sess := range sessions {
			require.NotEqual(t, domain.SessionStatusRunning, sess.Status)
		}
		cleanupActions, err := env.base.st.ListCleanupActionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, err)
		for _, a := range cleanupActions {
			require.Equal(t, domain.CleanupStatusDone, a.Status)
		}
	})

	t.Run("healthcheck_failure_with_cleanup_error_marks_retryable_not_verified", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		env.svc.Profiles["go_build"] = func() ReplicaProfile {
			p := env.profile
			p.HealthTimeout = 30 * time.Millisecond
			p.HealthInterval = 5 * time.Millisecond
			return p
		}()
		env.runtime.healthFail = true
		env.runtime.cleanupErr = errors.New("cleanup failed")
		_, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-cleanup-fail", 2*time.Minute))
		require.Error(t, err)
		cleanupActions, lerr := env.base.st.ListCleanupActionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, lerr)
		require.Len(t, cleanupActions, 1)
		require.NotEqual(t, domain.CleanupStatusDone, cleanupActions[0].Status)
		require.Equal(t, domain.CleanupStatusRunning, cleanupActions[0].Status, "unverified cleanup must stay retryable")
		require.Contains(t, cleanupActions[0].AttestationJSON, `"cleanup_verified":false`)
		require.Contains(t, cleanupActions[0].AttestationJSON, `"retryable":true`)
		require.NotContains(t, cleanupActions[0].AttestationJSON, `"cleanup_verified":true`)
	})

	t.Run("missing_build_artifact_image_and_unsafe_inputs_fail_no_live_fallback", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(e *replicaTestEnv)
			req    func(e *replicaTestEnv) ReplicaRequest
		}{
			{
				name: "build_failed_asset",
				mutate: func(e *replicaTestEnv) {
					_, err := e.base.st.DB().ExecContext(e.base.ctx, `UPDATE source_assets SET status='build_failed' WHERE id=?`, e.assetID)
					require.NoError(t, err)
				},
			},
			{
				name: "missing_build_artifact",
				mutate: func(e *replicaTestEnv) {
					_, err := e.base.st.DB().ExecContext(e.base.ctx, `UPDATE source_assets SET metadata_json=? WHERE id=?`,
						`{"build":{"profile":"go_build","language":"go","status":"build_ok","exit_code":0,"log_artifact_id":"missing-artifact"}}`, e.assetID)
					require.NoError(t, err)
				},
			},
			{
				name: "missing_image_env",
				mutate: func(e *replicaTestEnv) {
					e.svc.Getenv = func(string) string { return "" }
				},
			},
			{
				name: "unknown_profile",
				mutate: func(e *replicaTestEnv) {
					_, err := e.base.st.DB().ExecContext(e.base.ctx, `UPDATE source_assets SET metadata_json=? WHERE id=?`,
						`{"build":{"profile":"evil_profile","language":"go","status":"build_ok","exit_code":0,"log_artifact_id":"`+e.artifactID+`"}}`, e.assetID)
					require.NoError(t, err)
				},
			},
			{
				name:   "version_path_traversal",
				mutate: func(e *replicaTestEnv) {},
				req: func(e *replicaTestEnv) ReplicaRequest {
					return e.request("../../etc/passwd", "tb-bad", time.Minute)
				},
			},
			{
				name:   "build_artifact_path_traversal",
				mutate: func(e *replicaTestEnv) {},
				req: func(e *replicaTestEnv) ReplicaRequest {
					r := e.request("v1", "tb-bad2", time.Minute)
					r.BuildArtifactID = "../../etc/passwd"
					return r
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
					`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
				if tc.mutate != nil {
					tc.mutate(env)
				}
				req := env.request("v1", "tb-missing", time.Minute)
				if tc.req != nil {
					req = tc.req(env)
				}
				_, err := env.svc.Provision(env.base.ctx, req)
				require.Error(t, err)
				_, createCalls, _, _, _, _, _, _ := env.runtime.calls()
				require.Zero(t, createCalls, "unavailable build/image must never call runtime.Create")
				require.Zero(t, env.runtime.reconcileCalls)
			})
		}
		// Missing runtime fails explicitly.
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		env.svc.Runtime = nil
		_, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-noruntime", time.Minute))
		require.Error(t, err)
	})

	t.Run("capabilities_only_allowed_by_policy_and_lab", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `["NET_RAW","NET_ADMIN"]`, "dind")
		profile := env.profile
		profile.Capabilities = []string{"NET_RAW", "NET_ADMIN"}
		env.svc.Profiles["go_build"] = profile
		rep, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-caps", time.Minute))
		require.NoError(t, err)
		require.NotNil(t, rep)
		specs := env.runtime.specs()
		require.Len(t, specs, 1)
		require.Equal(t, []string{"NET_RAW", "NET_ADMIN"}, specs[0].Capabilities)
		require.Equal(t, []string{"NET_RAW", "NET_ADMIN"}, specs[0].AllowedCapabilities)

		// Policy without allowed capabilities rejects before runtime create.
		denied := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		deniedProfile := denied.profile
		deniedProfile.Capabilities = []string{"NET_RAW"}
		denied.svc.Profiles["go_build"] = deniedProfile
		_, err = denied.svc.Provision(denied.base.ctx, denied.request("v1", "tb-caps-deny", time.Minute))
		require.Error(t, err)
		_, createCalls, _, _, _, _, _, _ := denied.runtime.calls()
		require.Zero(t, createCalls)

		// Unknown capability fails closed.
		unknown := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `["NET_RAW"]`, "dind")
		up := unknown.profile
		up.Capabilities = []string{"SYS_ADMIN"}
		unknown.svc.Profiles["go_build"] = up
		_, err = unknown.svc.Provision(unknown.base.ctx, unknown.request("v1", "tb-caps-unknown", time.Minute))
		require.Error(t, err)
		_, createCalls, _, _, _, _, _, _ = unknown.runtime.calls()
		require.Zero(t, createCalls)

		// Production environment rejects capability request even if policy lists it.
		prod := newReplicaTestEnv(t, domain.EnvironmentProduction, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `["NET_RAW"]`, "dind")
		pp := prod.profile
		pp.Capabilities = []string{"NET_RAW"}
		prod.svc.Profiles["go_build"] = pp
		_, err = prod.svc.Provision(prod.base.ctx, prod.request("v1", "tb-caps-prod", time.Minute))
		require.Error(t, err)
		_, createCalls, _, _, _, _, _, _ = prod.runtime.calls()
		require.Zero(t, createCalls)
	})

	t.Run("sessions_and_vms_caps_and_step_up_approval", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":1,"max_vms":5}`, `[]`, "dind")
		_, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-cap-1", time.Minute))
		require.NoError(t, err)
		_, err = env.svc.Provision(env.base.ctx, env.request("v1", "tb-cap-2", time.Minute))
		require.ErrorIs(t, err, ErrCapReached)
		_, createCalls, _, _, _, _, _, _ := env.runtime.calls()
		require.Equal(t, 1, createCalls)
		foundSessionCap := false
		for _, p := range env.base.eventPayloads("cap_reached") {
			if p["metric"] == "sessions" {
				foundSessionCap = true
			}
		}
		require.True(t, foundSessionCap)

		vmEnv := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":1}`, `[]`, "qemu")
		vmProfile := vmEnv.profile
		vmProfile.Capabilities = nil
		vmProfile.HealthCmd = nil
		vmEnv.svc.Profiles["go_build"] = vmProfile
		vmRep, err := vmEnv.svc.Provision(vmEnv.base.ctx, vmEnv.request("v1", "tb-vm-1", time.Minute))
		require.NoError(t, err)
		require.NotNil(t, vmRep)
		vms, err := vmEnv.base.st.GetCapCounter(vmEnv.base.ctx, vmEnv.base.engID, vmEnv.base.runID, domain.CapMetricVMs)
		require.NoError(t, err)
		require.Equal(t, 1, vms)
		_, err = vmEnv.svc.Provision(vmEnv.base.ctx, vmEnv.request("v1", "tb-vm-2", time.Minute))
		require.ErrorIs(t, err, ErrCapReached)
		_, createCalls, _, _, _, _, _, _ = vmEnv.runtime.calls()
		require.Equal(t, 1, createCalls)
		foundVMCap := false
		for _, p := range vmEnv.base.eventPayloads("cap_reached") {
			if p["metric"] == "vms" {
				foundVMCap = true
			}
		}
		require.True(t, foundVMCap)
		specs := vmEnv.runtime.specs()
		require.Len(t, specs, 1)
		require.Equal(t, runtime.KindVM, specs[0].Kind)
		require.Empty(t, specs[0].Capabilities)

		strictEnv := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeStrict,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		req := strictEnv.request("v1", "", time.Minute)
		_, err = strictEnv.svc.Provision(strictEnv.base.ctx, req)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.Contains(t, step.RequiredClasses, "experiment_run")
		_, createCalls, _, _, _, _, _, _ = strictEnv.runtime.calls()
		require.Zero(t, createCalls)
		strictEnv.base.approve(step.ApprovalID, step.ApprovalHash)
		req.ApprovalID, req.ApprovalHash = step.ApprovalID, step.ApprovalHash
		rep, err := strictEnv.svc.Provision(strictEnv.base.ctx, req)
		require.NoError(t, err, "approval hash must be stable when TargetBindingID is omitted")
		require.NotNil(t, rep)
		bindings, berr := strictEnv.base.st.ListTargetBindingsBySource(strictEnv.base.ctx, strictEnv.assetID)
		require.NoError(t, berr)
		require.Len(t, bindings, 1)
		require.NotEmpty(t, bindings[0].ID)
		_, err = strictEnv.svc.Provision(strictEnv.base.ctx, req)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
	})

	t.Run("unique_container_names_and_base_urls", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		rep1, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-unique-1", time.Minute))
		require.NoError(t, err)
		rep2, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-unique-2", time.Minute))
		require.NoError(t, err)
		specs := env.runtime.specs()
		require.Len(t, specs, 2)
		require.NotEmpty(t, specs[0].ContainerName)
		require.NotEmpty(t, specs[1].ContainerName)
		require.NotEqual(t, specs[0].ContainerName, specs[1].ContainerName)
		require.NotEqual(t, rep1.BaseURLInternal, rep2.BaseURLInternal)
		require.Contains(t, rep1.BaseURLInternal, "://"+specs[0].ContainerName+":")
		require.Contains(t, rep2.BaseURLInternal, "://"+specs[1].ContainerName+":")
		bindings, err := env.base.st.ListTargetBindingsBySource(env.base.ctx, env.assetID)
		require.NoError(t, err)
		require.Len(t, bindings, 2)
		urls := map[string]bool{}
		for _, b := range bindings {
			urls[b.URL] = true
		}
		require.True(t, urls[rep1.BaseURLInternal])
		require.True(t, urls[rep2.BaseURLInternal])
	})

	t.Run("ttl_reconcile_and_expired_cleanup", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		rep, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-ttl", 5*time.Minute))
		require.NoError(t, err)
		active, err := env.svc.Reconcile(env.base.ctx, env.base.engID)
		require.NoError(t, err)
		require.Len(t, active, 1)
		require.Equal(t, rep.SessionID, active[0].SessionID)
		require.Equal(t, "running", active[0].Status)
		require.Equal(t, rep.BaseURLInternal, active[0].BaseURLInternal)
		_, _, _, _, _, _, _, reconcileCalls := env.runtime.calls()
		require.Equal(t, 1, reconcileCalls)

		env.base.clock.Advance(6 * time.Minute)
		active, err = env.svc.Reconcile(env.base.ctx, env.base.engID)
		require.NoError(t, err)
		require.Empty(t, active, "expired replica must be stopped and excluded")
		_, _, _, _, stopCalls, cleanupCalls, _, _ := env.runtime.calls()
		require.GreaterOrEqual(t, stopCalls, 1)
		require.GreaterOrEqual(t, cleanupCalls, 1)
		sess, err := env.base.st.GetSession(env.base.ctx, rep.SessionID)
		require.NoError(t, err)
		require.Equal(t, domain.SessionStatusCleaned, sess.Status)
		actionsList, err := env.base.st.ListCleanupActionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, err)
		require.NotEmpty(t, actionsList)
		require.Equal(t, domain.CleanupStatusDone, actionsList[0].Status)
	})

	t.Run("reconcile_cleans_stale_running_session_without_runtime_ref", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		rep, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-stale", 5*time.Minute))
		require.NoError(t, err)
		sess, err := env.base.st.GetSession(env.base.ctx, rep.SessionID)
		require.NoError(t, err)
		env.runtime.mu.Lock()
		delete(env.runtime.refs, sess.ContainerID)
		env.runtime.mu.Unlock()
		active, err := env.svc.Reconcile(env.base.ctx, env.base.engID)
		require.NoError(t, err)
		require.Empty(t, active)
		sess, err = env.base.st.GetSession(env.base.ctx, rep.SessionID)
		require.NoError(t, err)
		require.Equal(t, domain.SessionStatusCleaned, sess.Status)
		actions, err := env.base.st.ListCleanupActionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, err)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
	})

	t.Run("reconcile_continues_after_expired_cleanup_error", func(t *testing.T) {
		env := newReplicaTestEnv(t, domain.EnvironmentLab, domain.ApprovalModeRiskBased,
			`{"max_actions":20,"max_sessions":5,"max_vms":5}`, `[]`, "dind")
		_, err := env.svc.Provision(env.base.ctx, env.request("v1", "tb-exp-1", 5*time.Minute))
		require.NoError(t, err)
		_, err = env.svc.Provision(env.base.ctx, env.request("v1", "tb-exp-2", 5*time.Minute))
		require.NoError(t, err)
		env.base.clock.Advance(6 * time.Minute)
		env.runtime.stopErr = errors.New("runtime stop unavailable")
		active, err := env.svc.Reconcile(env.base.ctx, env.base.engID)
		require.Error(t, err)
		require.Empty(t, active)
		_, _, _, _, stopCalls, _, _, _ := env.runtime.calls()
		require.Equal(t, 2, stopCalls, "reconcile must attempt every expired replica")
		actions, lerr := env.base.st.ListCleanupActionsByRun(env.base.ctx, env.base.runID)
		require.NoError(t, lerr)
		require.Len(t, actions, 2)
		for _, a := range actions {
			require.NotEqual(t, domain.CleanupStatusDone, a.Status)
			require.Contains(t, a.AttestationJSON, `"cleanup_verified":false`)
		}
	})
}
