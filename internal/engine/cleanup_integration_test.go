package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/vault"
)

const cleanupIntegrationSecret = "IntegrationSecret987!"

type integrationCleanupRunner struct {
	mu       sync.Mutex
	requests []attack.CleanupCommandRequest
	fn       func(req attack.CleanupCommandRequest) (attack.CleanupCommandResult, error)
}

func (r *integrationCleanupRunner) RunCommand(ctx context.Context, req attack.CleanupCommandRequest) (attack.CleanupCommandResult, error) {
	r.mu.Lock()
	r.requests = append(r.requests, req)
	fn := r.fn
	r.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return attack.CleanupCommandResult{ExitCode: 0, Stdout: []byte("removed\n"), Verified: true}, nil
}

func (r *integrationCleanupRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

type integrationCleanupFixture struct {
	h      *harness
	run    domain.Run
	rec    *attack.Recorder
	execs  *attack.CleanupExecutors
	runner *integrationCleanupRunner
	art    *artifacts.Store
}

func newIntegrationCleanupFixture(t *testing.T) *integrationCleanupFixture {
	t.Helper()
	h := newHarness(t)
	h.seedEngagement()
	now := *h.now
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-cleanup-cidr", EngagementID: testEngagementID, Type: domain.ScopeCIDR,
		Value: "10.10.0.0/24", CreatedAt: now,
	}))
	run := domain.Run{
		ID: "run-cleanup-int-" + uuid.NewString(), EngagementID: testEngagementID,
		Goal: "cleanup integration", Origin: domain.OriginAPI, Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	clock := func() time.Time { return *h.now }
	rec := attack.NewRecorder(h.st, clock)
	rec.Caps = &policy.CapTracker{Store: h.st, Now: clock}
	rec.Redactor = vault.NewRedactor()
	rec.Redactor.AddSecret(cleanupIntegrationSecret)
	h.eng.Attack = rec
	art := &artifacts.Store{Records: h.st, Dir: t.TempDir(), Now: clock}
	runner := &integrationCleanupRunner{}
	execs := &attack.CleanupExecutors{
		Store: h.st, Redactor: rec.Redactor, Now: clock, Artifacts: art, CommandRunner: runner,
	}
	h.eng.Cleanup = &CleanupOrchestrator{Store: h.st, Now: clock}
	require.NoError(t, h.eng.Cleanup.RegisterCleanupExecutors(execs))
	return &integrationCleanupFixture{h: h, run: run, rec: rec, execs: execs, runner: runner, art: art}
}

func (f *integrationCleanupFixture) registerPersistence(t *testing.T, run domain.Run, technique, command string) string {
	t.Helper()
	id, err := f.rec.RecordPersistence(f.h.ctx, attack.PersistenceInput{
		EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-cleanup",
		TechniqueID: technique, Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CleanupKind: domain.CleanupKindPersistence,
		Description: "integration rollback for " + technique,
		CommandJSON: command,
	})
	require.NoError(t, err)
	require.NotEmpty(t, id)
	return id
}

func TestCleanupIntegrationPersistenceRollbackRetryEscalation(t *testing.T) {
	t.Run("success attestation chain idempotent and redacted", func(t *testing.T) {
		f := newIntegrationCleanupFixture(t)
		f.runner.fn = func(req attack.CleanupCommandRequest) (attack.CleanupCommandResult, error) {
			if req.Verify {
				return attack.CleanupCommandResult{
					ExitCode: 0, Stdout: []byte("no matching scheduled task\n"),
					Stderr: []byte("verify token=" + cleanupIntegrationSecret + "\n"), Verified: true,
				}, nil
			}
			return attack.CleanupCommandResult{
				ExitCode: 0, Stdout: []byte("deleted task password=" + cleanupIntegrationSecret + "\n"),
				Stderr: []byte("stderr " + cleanupIntegrationSecret + "\n"), Verified: true,
			}, nil
		}
		actionID := f.registerPersistence(t, f.run, "T1053.005",
			`{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"note":"token=`+cleanupIntegrationSecret+`","verify":{"type":"marker_absent","value":"RT-Lab-T1053"},"verify_argv":["schtasks","/query","/tn","RT-Lab-T1053"]}`)
		action, err := f.h.st.GetCleanupAction(f.h.ctx, actionID)
		require.NoError(t, err)
		require.NotContains(t, action.CommandJSON, cleanupIntegrationSecret)

		report, err := f.h.eng.Cleanup.RunForRun(f.h.ctx, f.run.ID)
		require.NoError(t, err)
		require.Len(t, report.Actions, 1)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.NotEmpty(t, report.Actions[0].ResultArtifactID)
		require.Contains(t, report.AttestationJSON, `"all_done":true`)
		require.NotContains(t, report.AttestationJSON, cleanupIntegrationSecret)
		require.NotContains(t, report.Actions[0].AttestationJSON, cleanupIntegrationSecret)
		require.Equal(t, 2, f.runner.count(), "execute + verify command")

		items, err := f.h.st.ListPersistenceItemsByRun(f.h.ctx, f.run.ID)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)
		require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)

		data, rec, err := f.art.Read(f.h.ctx, report.Actions[0].ResultArtifactID, 1<<20)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
		require.NotContains(t, string(data), cleanupIntegrationSecret)
		require.Contains(t, string(data), "[REDACTED]")

		hosts, err := f.h.st.GetCapCounter(f.h.ctx, testEngagementID, f.run.ID, domain.CapMetricHosts)
		require.NoError(t, err)
		require.Equal(t, 1, hosts)

		evs := f.h.events(f.run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_action"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.Equal(t, 1, eventCount(evs, "persistence_registered"))
		for _, ev := range evs {
			require.NotContains(t, ev.PayloadJSON, cleanupIntegrationSecret, "event %s leaked secret", ev.Kind)
		}
		require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))

		// Idempotent double-run: terminal action skipped, no duplicate calls/events.
		report2, err := f.h.eng.Cleanup.RunForRun(f.h.ctx, f.run.ID)
		require.NoError(t, err)
		require.Equal(t, report.AttestationJSON, report2.AttestationJSON)
		require.Equal(t, 2, f.runner.count())
		evs2 := f.h.events(f.run.ID)
		require.Equal(t, 1, eventCount(evs2, "cleanup_action"))
		require.Equal(t, 1, eventCount(evs2, "cleanup_attestation"))
		require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))
	})

	t.Run("retry once then success updates rollback done", func(t *testing.T) {
		f := newIntegrationCleanupFixture(t)
		attempt := 0
		f.runner.fn = func(req attack.CleanupCommandRequest) (attack.CleanupCommandResult, error) {
			attempt++
			if attempt == 1 {
				return attack.CleanupCommandResult{}, errors.New("transient cleanup failure password=" + cleanupIntegrationSecret)
			}
			return attack.CleanupCommandResult{ExitCode: 0, Stdout: []byte("removed\n"), Verified: true}, nil
		}
		actionID := f.registerPersistence(t, f.run, "T1547.001",
			`{"session_id":"sess-1","argv":["reg","delete","HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","/v","RT-Lab-T1547","/f"],"verify":{"type":"exit_zero"}}`)
		report, err := f.h.eng.Cleanup.RunForRun(f.h.ctx, f.run.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.Equal(t, 2, f.runner.count(), "first attempt fails, retry succeeds")
		items, err := f.h.st.ListPersistenceItemsByRun(f.h.ctx, f.run.ID)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.Equal(t, actionID, items[0].CleanupActionID)
		require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)
		evs := f.h.events(f.run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_action"))
		require.Equal(t, 0, eventCount(evs, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		for _, ev := range evs {
			require.NotContains(t, ev.PayloadJSON, cleanupIntegrationSecret)
		}
		require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))
	})

	t.Run("failure retries once escalates and attestation all_done false", func(t *testing.T) {
		f := newIntegrationCleanupFixture(t)
		f.runner.fn = func(req attack.CleanupCommandRequest) (attack.CleanupCommandResult, error) {
			return attack.CleanupCommandResult{}, errors.New("cleanup exploded password=" + cleanupIntegrationSecret)
		}
		f.registerPersistence(t, f.run, "T1136.001",
			`{"session_id":"sess-1","argv":["net","user","svc-lab","/delete"],"verify":{"type":"exit_zero"}}`)
		report, err := f.h.eng.Cleanup.RunForRun(f.h.ctx, f.run.ID)
		require.ErrorIs(t, err, ErrCleanupFailed)
		require.Len(t, report.Actions, 1)
		require.Equal(t, domain.CleanupStatusFailed, report.Actions[0].Status)
		require.Contains(t, report.AttestationJSON, `"all_done":false`)
		require.NotContains(t, report.AttestationJSON, cleanupIntegrationSecret)
		require.NotContains(t, report.Actions[0].AttestationJSON, cleanupIntegrationSecret)
		require.Equal(t, 2, f.runner.count())
		items, err := f.h.st.ListPersistenceItemsByRun(f.h.ctx, f.run.ID)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.Equal(t, domain.RollbackStatusFailed, items[0].RollbackStatus)
		evs := f.h.events(f.run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		foundFailed := false
		for _, ev := range evs {
			require.NotContains(t, ev.PayloadJSON, cleanupIntegrationSecret, "event %s leaked secret", ev.Kind)
			if ev.Kind == "cleanup_failed" {
				foundFailed = true
				payload := cleanupEventPayload(t, ev)
				require.Equal(t, true, payload["escalation"])
				require.Equal(t, float64(2), payload["attempts"])
			}
			if ev.Kind == "cleanup_attestation" {
				payload := cleanupEventPayload(t, ev)
				require.Equal(t, false, payload["all_done"])
			}
		}
		require.True(t, foundFailed)
		require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))
	})
}

func TestCleanupIntegrationOrphanPersistenceSweep(t *testing.T) {
	f := newIntegrationCleanupFixture(t)
	// Terminal run with (a) an orphan item without cleanup action and (b) a
	// pending persistence action that should be drained by the sweep.
	terminalRun := f.run
	require.NoError(t, f.h.st.UpdateRunStatus(f.h.ctx, terminalRun.ID, domain.RunCompleted, ""))
	require.NoError(t, f.h.st.CreatePersistenceItem(f.h.ctx, domain.PersistenceItem{
		ID: "persist-orphan-sweep", EngagementID: testEngagementID, RunID: terminalRun.ID,
		TechniqueID: "T1053.005", Target: "10.10.0.5", Description: "orphan without cleanup",
		RollbackStatus: domain.RollbackStatusPending, CleanupActionID: "",
	}))
	pendingActionID := f.registerPersistence(t, terminalRun, "T1053.005",
		`{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"exit_zero"}}`)
	// Active run with a pending action must be left alone by the sweep.
	activeRun := domain.Run{
		ID: "run-cleanup-int-active", EngagementID: testEngagementID, Goal: "active",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *f.h.now,
	}
	require.NoError(t, f.h.st.CreateRun(f.h.ctx, activeRun))
	activeActionID := f.registerPersistence(t, activeRun, "T1053.005",
		`{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"exit_zero"}}`)

	report, err := f.h.eng.SweepOrphanPersistence(f.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, report.ItemsEscalated, 1)
	require.GreaterOrEqual(t, report.ActionsDrained, 1)
	require.Equal(t, 1, f.runner.count(), "only the terminal run's pending action is drained")

	orphanItems, err := f.h.st.ListPersistenceItemsByRun(f.h.ctx, terminalRun.ID)
	require.NoError(t, err)
	byID := map[string]domain.PersistenceItem{}
	for _, item := range orphanItems {
		byID[item.ID] = item
	}
	require.Equal(t, domain.RollbackStatusFailed, byID["persist-orphan-sweep"].RollbackStatus)
	for _, item := range orphanItems {
		if item.CleanupActionID == pendingActionID {
			require.Equal(t, domain.RollbackStatusDone, item.RollbackStatus)
		}
	}
	pendingAction, err := f.h.st.GetCleanupAction(f.h.ctx, pendingActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, pendingAction.Status)
	activeAction, err := f.h.st.GetCleanupAction(f.h.ctx, activeActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusPending, activeAction.Status)
	activeItems, err := f.h.st.ListPersistenceItemsByRun(f.h.ctx, activeRun.ID)
	require.NoError(t, err)
	require.Len(t, activeItems, 1)
	require.Equal(t, domain.RollbackStatusPending, activeItems[0].RollbackStatus)

	// Attestation and escalation events are present and the chain is valid.
	evs := f.h.events(terminalRun.ID)
	require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
	foundOrphanEscalation := false
	for _, ev := range evs {
		if ev.Kind == "cleanup_failed" {
			var payload map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			if payload["persistence_item_id"] == "persist-orphan-sweep" {
				foundOrphanEscalation = true
				require.Equal(t, true, payload["escalation"])
			}
		}
	}
	require.True(t, foundOrphanEscalation)
	require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))

	// Second sweep is idempotent: terminal action stays done, active action
	// untouched, orphan escalation not duplicated.
	beforeCalls := f.runner.count()
	report2, err := f.h.eng.SweepOrphanPersistence(f.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Zero(t, report2.ActionsDrained)
	require.Zero(t, report2.ItemsEscalated)
	require.Equal(t, beforeCalls, f.runner.count())
	evs2 := f.h.events(terminalRun.ID)
	require.Equal(t, 1, eventCount(evs2, "cleanup_attestation"))
	require.Equal(t, 1, eventCount(evs2, "cleanup_failed"))
	require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))
}

func TestCleanupIntegrationU2AndU3RegistrationSameRecorder(t *testing.T) {
	f := newIntegrationCleanupFixture(t)
	// U2 direct hook path (as used by engine playbook_node.go).
	require.NoError(t, f.rec.RegisterCleanupForPersistence(f.h.ctx, domain.PersistenceItem{
		ID: "persist-u2-hook", EngagementID: testEngagementID, RunID: f.run.ID,
		TechniqueID: "T1053.005", Target: "10.10.0.5", Description: "U2 hook persistence",
		DetectionGuidance: "event 4698",
	}, domain.CleanupAction{
		ID: "clean-u2-hook", EngagementID: testEngagementID, RunID: f.run.ID,
		Kind: domain.CleanupKindPersistence, TargetRef: "10.10.0.5",
		CommandJSON: `{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"exit_zero"}}`,
	}))
	// U3 service hook path via RecordPersistence -> same RegisterCleanupForPersistence.
	u3ActionID := f.registerPersistence(t, f.run, "T1547.001",
		`{"session_id":"sess-1","argv":["reg","delete","HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","/v","RT-Lab-T1547","/f"],"verify":{"type":"exit_zero"}}`)
	items, err := f.h.st.ListPersistenceItemsByRun(f.h.ctx, f.run.ID)
	require.NoError(t, err)
	require.Len(t, items, 2)
	actions, err := f.h.st.ListCleanupActionsByRun(f.h.ctx, f.run.ID)
	require.NoError(t, err)
	require.Len(t, actions, 2)
	evs := f.h.events(f.run.ID)
	require.Equal(t, 2, eventCount(evs, "persistence_registered"))
	_ = u3ActionID
	require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))

	// Both actions drain through the same orchestrator/executors.
	report, err := f.h.eng.Cleanup.RunForRun(f.h.ctx, f.run.ID)
	require.NoError(t, err)
	require.Len(t, report.Actions, 2)
	for _, action := range report.Actions {
		require.Equal(t, domain.CleanupStatusDone, action.Status)
	}
	items, err = f.h.st.ListPersistenceItemsByRun(f.h.ctx, f.run.ID)
	require.NoError(t, err)
	for _, item := range items {
		require.Equal(t, domain.RollbackStatusDone, item.RollbackStatus)
	}
	require.NoError(t, f.h.st.VerifyEventChain(f.h.ctx))
}

type cleanupServiceRuntime struct {
	mu      sync.Mutex
	cleaned []string
	execs   [][]string
	stdout  []byte
}

func (r *cleanupServiceRuntime) Create(_ context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	return runtime.WorkloadRef{
		ID: "cid-cleanup-svc-1", Provider: "dind", EngagementID: spec.EngagementID,
		RunID: spec.RunID, NodeID: spec.NodeID, SessionID: spec.SessionID,
		Kind: spec.Kind, ImageRef: spec.ImageRef, SecretBindings: spec.SecretBindings,
	}, nil
}
func (r *cleanupServiceRuntime) Start(context.Context, runtime.WorkloadRef) error { return nil }
func (r *cleanupServiceRuntime) Exec(_ context.Context, _ runtime.WorkloadRef, argv []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.execs = append(r.execs, append([]string(nil), argv...))
	return runtime.ExecResult{ExitCode: 0, Stdout: append([]byte(nil), r.stdout...)}, nil
}
func (r *cleanupServiceRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, nil
}
func (r *cleanupServiceRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return nil
}
func (r *cleanupServiceRuntime) Reset(context.Context, runtime.WorkloadRef, string) error { return nil }
func (r *cleanupServiceRuntime) Stop(context.Context, runtime.WorkloadRef, bool) error    { return nil }
func (r *cleanupServiceRuntime) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleaned = append(r.cleaned, ref.ID)
	return nil
}
func (r *cleanupServiceRuntime) Stats(_ context.Context, ref runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{ID: ref.ID, Running: true, Status: "running", Health: "healthy"}, nil
}
func (r *cleanupServiceRuntime) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	return nil, nil
}

func TestCleanupIntegrationDefaultSessionExecutorServiceTeardown(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	clock := func() time.Time { return *h.now }
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		LabProfiles: []string{"lab-isolated"}, Phase3Enabled: true,
		AllowedCapabilitiesJSON: `["NET_RAW","NET_ADMIN"]`, UpdatedAt: *h.now,
	}))
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-cleanup-svc", EngagementID: testEngagementID, Name: "rt-lab-cleanup",
		Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3,
		AttributesJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
	run := domain.Run{
		ID: "run-cleanup-svc-teardown", EngagementID: testEngagementID, Goal: "service cleanup",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	sealer, err := secrets.New(key)
	require.NoError(t, err)
	vaultSvc := &vault.Service{Store: h.st, Sealer: sealer, Redactor: vault.NewRedactor(), Now: clock}
	approvalSvc := &approval.Service{Store: h.st, Now: clock}
	caps := &policy.CapTracker{Store: h.st, Now: clock}
	rt := &cleanupServiceRuntime{stdout: []byte("ok\n")}
	manager := &services.Manager{
		Store: h.st, Runtimes: map[string]runtime.RuntimeProvider{"dind": rt, "qemu": rt},
		Vault: vaultSvc, Redactor: vault.NewRedactor(), Caps: caps,
		Approvals: services.NewSharedApprovals(approvalSvc, clock),
		Registry:  services.BuiltinRegistry(), Now: clock, HealthTimeout: time.Second,
	}
	in := services.CreateInput{EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-1", Profile: "sliver", SegmentID: "seg-cleanup-svc"}
	_, err = manager.Create(h.ctx, in)
	var step *services.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, err = approvalSvc.Decide(h.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	in.ApprovalID, in.ApprovalHash = step.ApprovalID, step.ApprovalHash
	sess, err := manager.Create(h.ctx, in)
	require.NoError(t, err)
	require.NoError(t, manager.Start(h.ctx, sess.ID))

	h.eng.Cleanup = &CleanupOrchestrator{
		Store: h.st, Runtimes: map[string]runtime.RuntimeProvider{"dind": rt}, Services: manager, Now: clock,
	}
	report, err := h.eng.Cleanup.RunForRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, report.Actions, 1)
	require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
	require.Contains(t, report.Actions[0].AttestationJSON, `"executor":"session_service"`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"routes_cleaned":true`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"teardown_verified":true`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"sessions_cleared":true`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"agents_checked":true`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"provider":"dind"`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"container_id":"cid-cleanup-svc-1"`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"verified":true`)
	require.Contains(t, report.AttestationJSON, `"all_done":true`)
	stopped, err := h.st.GetSession(h.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, stopped.Status)
	rt.mu.Lock()
	cleaned := append([]string(nil), rt.cleaned...)
	rt.mu.Unlock()
	require.Equal(t, []string{"cid-cleanup-svc-1"}, cleaned)
	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "cleanup_action"))
	require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
