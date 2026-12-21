package attack

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type recordingAttackCleanupRuntime struct {
	refs []runtime.WorkloadRef
	exec [][]string
}

func (r *recordingAttackCleanupRuntime) Create(context.Context, runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	return runtime.WorkloadRef{}, runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Start(context.Context, runtime.WorkloadRef) error {
	return runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Exec(_ context.Context, _ runtime.WorkloadRef, argv []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
	r.exec = append(r.exec, append([]string(nil), argv...))
	return runtime.ExecResult{ExitCode: 0}, nil
}
func (r *recordingAttackCleanupRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Reset(context.Context, runtime.WorkloadRef, string) error {
	return runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Stop(context.Context, runtime.WorkloadRef, bool) error {
	return runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	r.refs = append(r.refs, ref)
	return nil
}
func (r *recordingAttackCleanupRuntime) Stats(context.Context, runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{}, runtime.ErrUnsupported
}
func (r *recordingAttackCleanupRuntime) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	return nil, nil
}

func TestCleanupExecutorsRejectCrossRunSessionBindings(t *testing.T) {
	st, ctx, now, _ := newCleanupTestFixture(t)
	rec := newPersistenceRecorder(st, now)
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-2", EngagementID: "eng-1", Goal: "other run", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-cross", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
		Status: domain.SessionStatusRunning, ImageRef: "alpine:3.22", ContainerID: "cid-cross",
		CleanupSpecJSON: "{}", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))

	// Command-kind session-scoped rollback rejects a same-engagement action from
	// another run before any runner invocation.
	runner := &fakeCleanupCommandRunner{}
	execs := &CleanupExecutors{
		Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
		CommandRunner: runner,
	}
	actionID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		TechniqueID: "T1070.004", Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		TargetRef: "session:sess-cross", CleanupKind: domain.CleanupKindFile,
		CommandJSON: `{"session_id":"sess-cross","argv":["rm","-f","/tmp/x"],"verify":{"type":"exit_zero"}}`,
	})
	require.NoError(t, err)
	action, err := st.GetCleanupAction(ctx, actionID)
	require.NoError(t, err)
	crossRun := *action
	crossRun.RunID = "run-2"
	_, _, err = execs.Execute(ctx, crossRun)
	require.Error(t, err)
	require.Contains(t, err.Error(), "belongs to run run-1")
	require.Zero(t, runner.count(), "cross-run rollback must not invoke command runner")

	// Even when the spec supplies an explicit allowed host scope, the
	// session_id run binding is still enforced before an injected runner.
	scopedCross := *action
	scopedCross.RunID = "run-2"
	scopedCross.TargetRef = "10.10.0.5"
	scopedCross.CommandJSON = `{"session_id":"sess-cross","scope_target":"10.10.0.5","argv":["rm","-f","/tmp/x"],"verify":{"type":"exit_zero"}}`
	_, _, err = execs.Execute(ctx, scopedCross)
	require.Error(t, err)
	require.Contains(t, err.Error(), "belongs to run run-1")
	require.Zero(t, runner.count(), "scoped cross-run rollback must not invoke command runner")

	// The default runtime command runner also enforces the run binding.
	rtCommand := &recordingAttackCleanupRuntime{}
	runtimeExecs := &CleanupExecutors{
		Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
		Runtimes: map[string]runtime.RuntimeProvider{"dind": rtCommand},
	}
	_, _, err = runtimeExecs.Execute(ctx, scopedCross)
	require.Error(t, err)
	require.Contains(t, err.Error(), "belongs to run run-1")
	require.Empty(t, rtCommand.exec)

	// Service-session branch rejects before the SessionStopper is called.
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-svc-cross", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindC2,
		Status: domain.SessionStatusRunning, ImageRef: "pwnix-lab-sliver:local", ContainerID: "cid-svc-cross",
		CleanupSpecJSON: "{}", MetadataJSON: `{"service_profile":"sliver"}`, CreatedAt: now, UpdatedAt: now,
	}))
	stopper := &fakeSessionStopper{}
	execs.SessionStopper = stopper
	svcAction := domain.CleanupAction{
		ID: "clean-svc-cross", EngagementID: "eng-1", RunID: "run-2", Kind: domain.CleanupKindSession,
		TargetRef: "session:sess-svc-cross", CommandJSON: `{"session_id":"sess-svc-cross"}`,
		Status: domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	_, _, err = execs.Execute(ctx, svcAction)
	require.Error(t, err)
	require.Contains(t, err.Error(), "belongs to run run-1")
	require.Empty(t, stopper.calls, "cross-run session must not invoke service stopper")

	// Runtime branch rejects before touching the runtime provider.
	rt := &recordingAttackCleanupRuntime{}
	execs.Runtimes = map[string]runtime.RuntimeProvider{"dind": rt}
	rtAction := *action
	rtAction.ID = "clean-rt-cross"
	rtAction.Kind = domain.CleanupKindSession
	rtAction.TargetRef = "session:sess-cross"
	rtAction.RunID = "run-2"
	rtAction.CommandJSON = `{"session_id":"sess-cross","container_id":"cid-cross","provider":"dind"}`
	_, _, err = execs.Execute(ctx, rtAction)
	require.Error(t, err)
	require.Contains(t, err.Error(), "belongs to run run-1")
	require.Empty(t, rt.refs)
}

func TestCleanupExecutorsQEMUSessionIdentityRetentionAndFailClosed(t *testing.T) {
	t.Run("remove false preserves overlay with complete ref", func(t *testing.T) {
		st, ctx, now, _ := newCleanupTestFixture(t)
		require.NoError(t, st.CreateSession(ctx, domain.Session{
			ID: "sess-qemu-retain", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-q",
			Provider: domain.SessionProviderQemu, Kind: domain.SessionKindShell,
			Status: domain.SessionStatusRunning, ImageRef: "base.qcow2", VMID: "qemu-vm-1",
			CleanupSpecJSON: `{"remove":false}`, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		rt := &recordingAttackCleanupRuntime{}
		execs := &CleanupExecutors{
			Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
			Runtimes: map[string]runtime.RuntimeProvider{"qemu": rt},
		}
		action := domain.CleanupAction{
			ID: "clean-qemu-retain", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
			TargetRef:   "session:sess-qemu-retain",
			CommandJSON: `{"session_id":"sess-qemu-retain","provider":"qemu","container_id":"qemu-vm-1","node_id":"node-q","image_ref":"base.qcow2","remove":false}`,
			Status:      domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		_, attJSON, err := execs.Execute(ctx, action)
		require.NoError(t, err)
		require.Len(t, rt.refs, 1)
		ref := rt.refs[0]
		require.Equal(t, "qemu-vm-1", ref.ID)
		require.Equal(t, runtime.KindVM, ref.Kind)
		require.False(t, ref.Cleanup.Remove, "remove:false retention must be preserved")
		require.Equal(t, "eng-1", ref.EngagementID)
		require.Equal(t, "run-1", ref.RunID)
		require.Equal(t, "node-q", ref.NodeID)
		require.Equal(t, "sess-qemu-retain", ref.SessionID)
		require.Equal(t, "base.qcow2", ref.ImageRef)
		require.Contains(t, attJSON, `"remove":false`)
		require.Contains(t, attJSON, `"verified":true`)
	})

	t.Run("remove true carries complete overlay identity", func(t *testing.T) {
		st, ctx, now, _ := newCleanupTestFixture(t)
		require.NoError(t, st.CreateSession(ctx, domain.Session{
			ID: "sess-qemu-remove", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-q",
			Provider: domain.SessionProviderQemu, Kind: domain.SessionKindShell,
			Status: domain.SessionStatusRunning, ImageRef: "base.qcow2", VMID: "qemu-vm-2",
			CleanupSpecJSON: `{"remove":true}`, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		rt := &recordingAttackCleanupRuntime{}
		execs := &CleanupExecutors{
			Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
			Runtimes: map[string]runtime.RuntimeProvider{"qemu": rt},
		}
		action := domain.CleanupAction{
			ID: "clean-qemu-remove", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
			TargetRef:   "session:sess-qemu-remove",
			CommandJSON: `{"session_id":"sess-qemu-remove","provider":"qemu","container_id":"qemu-vm-2","remove":true}`,
			Status:      domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		_, attJSON, err := execs.Execute(ctx, action)
		require.NoError(t, err)
		require.Len(t, rt.refs, 1)
		ref := rt.refs[0]
		require.Equal(t, runtime.KindVM, ref.Kind)
		require.True(t, ref.Cleanup.Remove)
		require.Equal(t, "eng-1", ref.EngagementID)
		require.Equal(t, "run-1", ref.RunID)
		require.Equal(t, "node-q", ref.NodeID)
		require.Equal(t, "sess-qemu-remove", ref.SessionID)
		require.Equal(t, "base.qcow2", ref.ImageRef)
		require.Contains(t, attJSON, `"remove":true`)
		require.Contains(t, attJSON, `"verified":true`)
	})

	t.Run("qemu remove true missing identity fails closed", func(t *testing.T) {
		st, ctx, now, _ := newCleanupTestFixture(t)
		require.NoError(t, st.CreateSession(ctx, domain.Session{
			ID: "sess-qemu-missing", EngagementID: "eng-1", RunID: "run-1", NodeID: "",
			Provider: domain.SessionProviderQemu, Kind: domain.SessionKindShell,
			Status: domain.SessionStatusRunning, ImageRef: "base.qcow2", VMID: "qemu-vm-3",
			CleanupSpecJSON: `{"remove":true}`, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		rt := &recordingAttackCleanupRuntime{}
		execs := &CleanupExecutors{
			Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
			Runtimes: map[string]runtime.RuntimeProvider{"qemu": rt},
		}
		action := domain.CleanupAction{
			ID: "clean-qemu-missing", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
			TargetRef:   "session:sess-qemu-missing",
			CommandJSON: `{"session_id":"sess-qemu-missing","provider":"qemu","container_id":"qemu-vm-3","remove":true}`,
			Status:      domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		_, _, err := execs.Execute(ctx, action)
		require.Error(t, err)
		require.Contains(t, err.Error(), "complete workload identity")
		require.Contains(t, err.Error(), "node_id")
		require.Empty(t, rt.refs, "incomplete QEMU identity must not call cleanup/remove")
	})

	t.Run("invalid remove type fails closed", func(t *testing.T) {
		st, ctx, now, _ := newCleanupTestFixture(t)
		execs := &CleanupExecutors{Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
		_, _, err := execs.Execute(ctx, domain.CleanupAction{
			ID: "clean-bad-remove", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
			TargetRef: "container:cid-1", CommandJSON: `{"container_id":"cid-1","remove":"false"}`,
			Status: domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "remove must be a boolean")
	})
}

func TestCleanupExecutorsServiceAttestationRequiresVerifiedAction(t *testing.T) {
	st, ctx, now, _ := newCleanupTestFixture(t)
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-svc-unverified", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindC2,
		Status: domain.SessionStatusRunning, ImageRef: "pwnix-lab-sliver:local", ContainerID: "cid-unverified",
		CleanupSpecJSON: "{}", MetadataJSON: `{"service_profile":"sliver"}`, CreatedAt: now, UpdatedAt: now,
	}))
	action := domain.CleanupAction{
		ID: "clean-svc-unverified", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
		TargetRef: "session:sess-svc-unverified", CommandJSON: `{"session_id":"sess-svc-unverified"}`,
		Status: domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCleanupAction(ctx, action))
	stopper := &fakeSessionStopper{onStop: func(ctx context.Context, sessionID string) error {
		sess, gerr := st.GetSession(ctx, sessionID)
		if gerr != nil {
			return gerr
		}
		sess.Status = domain.SessionStatusCleaned
		return st.UpdateSession(ctx, *sess)
	}}
	execs := &CleanupExecutors{
		Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
		SessionStopper: stopper,
	}
	_, _, err := execs.Execute(ctx, action)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not verified")
	require.Len(t, stopper.calls, 1)
}

func TestRecordPersistenceReleasesCapOnPostReservationFailure(t *testing.T) {
	st, ctx, now := newPersistenceTestStore(t)
	rec := newPersistenceRecorder(st, now)

	// Validation failure of the supplied cleanup action must happen before cap
	// reservation and leave the counter untouched.
	_, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CleanupKind:   domain.CleanupKindPersistence,
		CommandJSON:   `{"argv":["schtasks","/delete"],"verify":{"type":"exit_zero"}}`,
		CleanupAction: &domain.CleanupAction{EngagementID: "other-engagement"},
	})
	require.Error(t, err)
	hosts, err := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)
	require.NoError(t, err)
	require.Zero(t, hosts)

	// Store insertion failure after reservation (trigger aborts the atomic
	// cleanup/persistence insert) must release the reserved counter and leave no
	// rows.
	_, err = st.DB().ExecContext(ctx, `CREATE TRIGGER fail_persistence_insert BEFORE INSERT ON cleanup_actions BEGIN SELECT RAISE(ABORT,'cleanup insert failed'); END;`)
	require.NoError(t, err)
	_, err = rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CleanupKind: domain.CleanupKindPersistence,
		CommandJSON: `{"argv":["schtasks","/delete"],"verify":{"type":"exit_zero"}}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "cleanup insert failed")
	hosts, err = st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)
	require.NoError(t, err)
	require.Zero(t, hosts, "post-reservation failure must roll back the cap counter")
	actions, err := st.ListCleanupActionsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, actions)
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, items)
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "persistence_registered", Limit: 10})
	require.NoError(t, err)
	require.Empty(t, evs)
}

func TestAttackStepFieldsAndEvidenceRefsRedactExactSecrets(t *testing.T) {
	st, ctx, now := newPersistenceTestStore(t)
	rec := newPersistenceRecorder(st, now)
	rec.Redactor.AddSecret(persistenceTestSecret)

	err := rec.RecordEvasion(ctx, EvasionInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", SessionID: "sess-1",
		TechniqueID: "T1070", Target: "10.10.0.5", Outcome: OutcomeSuccess,
		Platform: "windows-" + persistenceTestSecret,
		EvidenceRefs: []string{
			"artifact-" + persistenceTestSecret,
			"note password=" + persistenceTestSecret,
		},
		DetectionGuidance: "monitor " + persistenceTestSecret,
	})
	require.NoError(t, err)
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	step := steps[0]
	require.NotContains(t, step.Platform, persistenceTestSecret)
	require.NotContains(t, step.EvidenceRefJSON, persistenceTestSecret)
	require.Contains(t, step.EvidenceRefJSON, "[REDACTED]")
	require.NotContains(t, step.Target, persistenceTestSecret)
	rules, err := st.ListDetectionRulesByTechnique(ctx, "T1070")
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	require.NotContains(t, rules[0].Description, persistenceTestSecret)

	// Service hook step records sanitize exact secrets in name, platform, target
	// and evidence refs through the single Recorder path.
	err = rec.RecordServiceStep(ctx, ServiceStepInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", SessionID: "sess-1",
		InvocationID: "inv-1", TechniqueID: "T1071",
		TechniqueName: "service " + persistenceTestSecret,
		Platform:      "linux-" + persistenceTestSecret,
		Target:        "seg-" + persistenceTestSecret,
		Outcome:       "success",
		EvidenceRefs:  []string{"artifact-" + persistenceTestSecret},
	})
	require.NoError(t, err)
	steps, err = st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 2)
	var serviceStep domain.AttackStep
	for _, candidate := range steps {
		if candidate.TechniqueID == "T1071" {
			serviceStep = candidate
		}
	}
	require.Equal(t, "T1071", serviceStep.TechniqueID)
	require.NotContains(t, serviceStep.TechniqueName, persistenceTestSecret)
	require.NotContains(t, serviceStep.Platform, persistenceTestSecret)
	require.NotContains(t, serviceStep.Target, persistenceTestSecret)
	require.NotContains(t, serviceStep.EvidenceRefJSON, persistenceTestSecret)
	require.Contains(t, serviceStep.TechniqueName, "[REDACTED]")
	require.NoError(t, st.VerifyEventChain(ctx))
}
