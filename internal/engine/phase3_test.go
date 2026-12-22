package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/toolexec"
)

type engineFakeLabRunner struct {
	available    bool
	imageStatus  map[string]labrunner.ImageStatus
	calls        []string
	orphans      labrunner.OrphanSet
	networks     map[string]bool
	volumes      map[string]bool
	containers   map[string]bool
	containerSeq int
	removeErr    error
	availableErr error
	ensureImgErr error
}

func newEngineFakeLabRunner() *engineFakeLabRunner {
	return &engineFakeLabRunner{
		available: true, imageStatus: map[string]labrunner.ImageStatus{},
		networks: map[string]bool{}, volumes: map[string]bool{}, containers: map[string]bool{},
	}
}

func (f *engineFakeLabRunner) record(s string) { f.calls = append(f.calls, s) }
func (f *engineFakeLabRunner) Name() string    { return "engine-fake-runner" }
func (f *engineFakeLabRunner) SupportsCapabilities(caps []string) error {
	return labrunner.ValidateCapabilities(caps)
}
func (f *engineFakeLabRunner) Available(context.Context) (labrunner.Availability, error) {
	f.record("available")
	if f.availableErr != nil {
		return labrunner.Availability{}, f.availableErr
	}
	return labrunner.Availability{Available: f.available}, nil
}
func (f *engineFakeLabRunner) EnsureImage(_ context.Context, ref string) (labrunner.ImageStatus, error) {
	f.record("ensure_image:" + ref)
	if f.ensureImgErr != nil {
		return labrunner.ImageStatus{}, f.ensureImgErr
	}
	if st, ok := f.imageStatus[ref]; ok {
		return st, nil
	}
	return labrunner.ImageStatus{Available: true}, nil
}
func (f *engineFakeLabRunner) NetworkEnsure(_ context.Context, spec labrunner.NetworkSpec) (labrunner.NetworkInfo, error) {
	f.record("network_ensure:" + spec.Name)
	f.networks[spec.Name] = true
	return labrunner.NetworkInfo{ID: "net-" + spec.Name, Name: spec.Name, Profile: spec.Profile, Internal: true}, nil
}
func (f *engineFakeLabRunner) NetworkRemove(_ context.Context, name string) error {
	f.record("network_remove:" + name)
	if f.removeErr != nil {
		return f.removeErr
	}
	delete(f.networks, name)
	return nil
}
func (f *engineFakeLabRunner) VolumeEnsure(_ context.Context, spec labrunner.VolumeSpec) (string, error) {
	f.record("volume_ensure:" + spec.Name)
	f.volumes[spec.Name] = true
	return spec.Name, nil
}
func (f *engineFakeLabRunner) VolumeRemove(_ context.Context, name string) error {
	f.record("volume_remove:" + name)
	if f.removeErr != nil {
		return f.removeErr
	}
	delete(f.volumes, name)
	return nil
}
func (f *engineFakeLabRunner) CreateContainer(_ context.Context, spec labrunner.ContainerSpec) (string, error) {
	f.record("create_container:" + spec.ServiceName)
	f.containerSeq++
	id := fmt.Sprintf("ctr-%d", f.containerSeq)
	f.containers[id] = true
	return id, nil
}
func (f *engineFakeLabRunner) StartContainer(_ context.Context, id string) error {
	f.record("start_container:" + id)
	return nil
}
func (f *engineFakeLabRunner) StopContainer(_ context.Context, id string, _ time.Duration) error {
	f.record("stop_container:" + id)
	return nil
}
func (f *engineFakeLabRunner) RemoveContainer(_ context.Context, id string, _ bool) error {
	f.record("remove_container:" + id)
	if f.removeErr != nil {
		return f.removeErr
	}
	delete(f.containers, id)
	return nil
}
func (f *engineFakeLabRunner) InspectContainer(_ context.Context, id string) (labrunner.ContainerInfo, error) {
	f.record("inspect_container:" + id)
	if !f.containers[id] {
		return labrunner.ContainerInfo{}, labrunner.ErrContainerNotFound
	}
	return labrunner.ContainerInfo{ID: id, Running: true, Healthy: true, Health: "healthy"}, nil
}
func (f *engineFakeLabRunner) ContainerLogs(context.Context, string, int) ([]byte, error) {
	return []byte("ok\n"), nil
}
func (f *engineFakeLabRunner) ListOrphans(context.Context, string) (labrunner.OrphanSet, error) {
	f.record("list_orphans")
	return f.orphans, nil
}
func (f *engineFakeLabRunner) RunEphemeral(context.Context, labrunner.EphemeralSpec) (labrunner.ExecResult, error) {
	return labrunner.ExecResult{ExitCode: 0}, nil
}

func seedLabEnablement(t *testing.T, h *harness) {
	t.Helper()
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-isolated"}, UpdatedAt: *h.now,
	}))
	require.NoError(t, h.st.UpsertLabSettings(h.ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated"},
		EnabledServices:    []string{"sliver", "chisel"},
		UpdatedAt:          *h.now,
	}))
}

func newEngineLabManager(h *harness) (*labservice.Manager, *engineFakeLabRunner) {
	fr := newEngineFakeLabRunner()
	mgr := &labservice.Manager{Store: h.st, Runner: fr, Now: func() time.Time { return *h.now }}
	return mgr, fr
}

func ensureLabRun(t *testing.T, h *harness, runID, engagementID string) {
	t.Helper()
	if _, err := h.st.GetRun(h.ctx, runID); err == nil {
		return
	}
	require.NoError(t, h.st.CreateRun(h.ctx, domain.Run{
		ID: runID, EngagementID: engagementID, Goal: "lab test",
		Origin: domain.OriginAPI, Status: domain.RunQueued,
		ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}))
}

func seedLabStartInvocation(t *testing.T, h *harness, invID, approvalID, runID, toolName, argsJSON string, status domain.ToolInvocationStatus) {
	t.Helper()
	require.NoError(t, h.st.CreateToolInvocation(h.ctx, domain.ToolInvocation{
		ID: invID, RunID: runID, NodeID: "node-1", ToolName: toolName,
		ArgsJSON: argsJSON, NormalizedArgvJSON: "[]", Status: status,
		Risk: "high", ScopeCheckJSON: `{}`, ApprovalID: approvalID,
		RateLimitSnapshotJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
}

func seedApprovedLabApproval(t *testing.T, h *harness, id, runID, service string) {
	t.Helper()
	ensureLabRun(t, h, runID, testEngagementID)
	seedLabStartInvocation(t, h, "inv-"+id, id, runID, LabServiceStartToolName,
		fmt.Sprintf(`{"service":%q,"run_id":%q}`, service, runID), domain.InvocationDone)
	require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
		ID: id, RunID: runID, NodeID: "node-1", ToolInvocationID: "inv-" + id,
		Description: "lab service start", Risk: "high", ProposedActionJSON: `{}`, InvocationHash: strings.Repeat("a", 64),
		Status: domain.ApprovalApproved, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute), DecidedAt: *h.now,
	}))
}

func TestLabServiceJobEnqueueDispatchAndFailureRecording(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedLabEnablement(t, h)
	mgr, fr := newEngineLabManager(h)
	h.eng.LabServices = mgr

	// Start job enqueue -> worker handler -> service running + resources.
	runID := "lab-run-1"
	seedApprovedLabApproval(t, h, "appr-start-1", runID, "sliver")
	jobID, err := h.eng.EnqueueLabServiceStart(h.ctx, testEngagementID, "sliver", runID, "node-1", "operator-1", "appr-start-1")
	require.NoError(t, err)
	job := h.claimJob("worker-1")
	require.Equal(t, jobID, job.ID)
	require.Equal(t, JobKindLabServiceStart, job.Kind)
	var payload LabServiceJobPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, testEngagementID, payload.EngagementID)
	require.Equal(t, "sliver", payload.ServiceName)
	require.Equal(t, runID, payload.RunID)
	require.Equal(t, "appr-start-1", payload.ApprovalID)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "worker-1"))
	require.Contains(t, fr.calls, "create_container:sliver")
	require.NotEmpty(t, fr.containers)
	services, err := h.st.ListLabServicesByRun(h.ctx, runID)
	require.NoError(t, err)
	require.Len(t, services, 1)
	require.Equal(t, domain.LabServiceStatusRunning, services[0].Status)
	serviceID := services[0].ID
	require.NotEmpty(t, engineTestEventsByKind(t, h, "lab_service_started"))

	// Stop job enqueue -> handler -> cleanup removes container/volume/network.
	stopJobID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, serviceID, "operator-1")
	require.NoError(t, err)
	stopJob := h.claimJob("worker-1")
	require.Equal(t, stopJobID, stopJob.ID)
	require.Equal(t, JobKindLabServiceStop, stopJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *stopJob))
	require.NoError(t, h.q.Complete(h.ctx, stopJob.ID, "worker-1"))
	cleaned, err := h.st.GetLabService(h.ctx, serviceID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.NotEmpty(t, engineTestEventsByKind(t, h, "lab_service_stopped"))
	cleanupEvents := engineTestEventsByKind(t, h, "lab_service_cleanup")
	require.NotEmpty(t, cleanupEvents)
	require.Contains(t, cleanupEvents[len(cleanupEvents)-1].PayloadJSON, `"attestation":true`)

	// Reconcile job removes orphans.
	fr.orphans = labrunner.OrphanSet{
		Containers: []string{"orphan-ctr"},
		Networks:   []string{"pwnix-lab-orphan-net"},
		Volumes:    []string{"pwnix-lab-orphan-vol"},
	}
	// Seed a service row so the maintenance engagement has lab services; already exists.
	reconcileJobID, err := h.eng.EnqueueLabServiceReconcile(h.ctx, testEngagementID, "operator-1")
	require.NoError(t, err)
	recJob := h.claimJob("worker-1")
	require.Equal(t, reconcileJobID, recJob.ID)
	require.Equal(t, JobKindLabServiceReconcile, recJob.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *recJob))
	require.NoError(t, h.q.Complete(h.ctx, recJob.ID, "worker-1"))
	require.Contains(t, fr.calls, "remove_container:orphan-ctr")
	require.Contains(t, fr.calls, "network_remove:pwnix-lab-orphan-net")
	require.Contains(t, fr.calls, "volume_remove:pwnix-lab-orphan-vol")

	// Invalid enqueue input fails closed.
	_, err = h.eng.EnqueueLabServiceStop(h.ctx, "", serviceID, "op")
	require.Error(t, err)
	_, err = h.eng.EnqueueLabServiceStart(h.ctx, testEngagementID, "sliver", "", "node", "op", "appr")
	require.Error(t, err)
	_, err = h.eng.EnqueueLabServiceReconcile(h.ctx, "", "op")
	require.Error(t, err)

	// Unapproved approval fails closed before manager side effects.
	require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
		ID: "appr-pending", RunID: "run-pending", NodeID: "node-1", ToolInvocationID: "inv-pending",
		Description: "pending", Risk: "high", ProposedActionJSON: `{}`, InvocationHash: strings.Repeat("b", 64),
		Status: domain.ApprovalPending, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute),
	}))
	_, err = h.eng.EnqueueLabServiceStart(h.ctx, testEngagementID, "sliver", "run-pending", "node-1", "op", "appr-pending")
	require.NoError(t, err)
	pendingJob := h.claimJob("worker-1")
	require.Error(t, h.eng.HandleJob(h.ctx, *pendingJob))
	require.NoError(t, h.q.Complete(h.ctx, pendingJob.ID, "worker-1"))
	require.NotEmpty(t, engineTestEventsByKind(t, h, "lab_service_job_failed"))

	// WorkerLoop records job failure for missing service and last_error.
	failJobID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, "svc-missing", "op")
	require.NoError(t, err)
	loopCtx, cancelLoop := context.WithCancel(h.ctx)
	loopDone := make(chan error, 1)
	loop := NewWorkerLoop(h.eng, slog.New(slog.NewTextHandler(io.Discard, nil)))
	loop.PollInterval = 5 * time.Millisecond
	go func() { loopDone <- loop.Run(loopCtx) }()
	require.Eventually(t, func() bool {
		var status, lastError string
		err := h.st.DB().QueryRowContext(h.ctx, `SELECT status, last_error FROM jobs WHERE id=?`, failJobID).Scan(&status, &lastError)
		return err == nil && status == "failed" && strings.Contains(lastError, "not found")
	}, 3*time.Second, 10*time.Millisecond)
	cancelLoop()
	require.NoError(t, <-loopDone)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestLabServiceJobRequiresManager(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	h.eng.LabServices = nil
	require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{
		Kind: JobKindLabServiceReconcile, Payload: []byte(`{"engagement_id":"eng-1"}`),
	}))
	require.NotEmpty(t, engineTestEventsByKind(t, h, "lab_service_job_failed"))
}

func TestLabServiceStartJobForgedBindingsAndIdempotency(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	seedLabEnablement(t, h)
	mgr, fr := newEngineLabManager(h)
	h.eng.LabServices = mgr

	runStartJob := func(engagementID, service, runID, approvalID string) error {
		t.Helper()
		_, err := h.eng.EnqueueLabServiceStart(h.ctx, engagementID, service, runID, "node-1", "operator-1", approvalID)
		require.NoError(t, err)
		job := h.claimJob("worker-1")
		handleErr := h.eng.HandleJob(h.ctx, *job)
		require.NoError(t, h.q.Complete(h.ctx, job.ID, "worker-1"))
		return handleErr
	}
	seedApproval := func(id, runID, toolName, argsJSON, invApprovalID string, status domain.ToolInvocationStatus, approvalStatus domain.ApprovalStatus) {
		t.Helper()
		seedLabStartInvocation(t, h, "inv-"+id, invApprovalID, runID, toolName, argsJSON, status)
		require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
			ID: id, RunID: runID, NodeID: "node-1", ToolInvocationID: "inv-" + id,
			Description: "lab service start", Risk: "high", ProposedActionJSON: `{}`, InvocationHash: strings.Repeat("c", 64),
			Status: approvalStatus, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute), DecidedAt: *h.now,
		}))
	}

	// Missing store fails closed instead of skipping approval checks.
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-2", Name: "Other", Client: "Client", Status: domain.EngagementActive,
		ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(time.Hour), CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
	ensureLabRun(t, h, "run-other", "eng-2")
	savedStore := h.eng.Store
	h.eng.Store = nil
	require.Error(t, h.eng.handleLabServiceStart(h.ctx, LabServiceJobPayload{
		EngagementID: testEngagementID, ServiceName: "sliver", RunID: "run-other", ApprovalID: "appr-any",
	}))
	h.eng.Store = savedStore
	require.Empty(t, fr.containers)

	// Forged approval linked to a non-start tool invocation is rejected.
	ensureLabRun(t, h, "run-forged", testEngagementID)
	seedApproval("appr-wrong-tool", "run-forged", "lab_service_stop", `{"service":"sliver","run_id":"run-forged"}`, "appr-wrong-tool", domain.InvocationDone, domain.ApprovalApproved)
	require.Error(t, runStartJob(testEngagementID, "sliver", "run-forged", "appr-wrong-tool"))
	require.Empty(t, fr.containers)

	// Invocation args must match payload service/run.
	ensureLabRun(t, h, "run-args", testEngagementID)
	seedApproval("appr-args", "run-args", LabServiceStartToolName, `{"service":"chisel","run_id":"run-args"}`, "appr-args", domain.InvocationDone, domain.ApprovalApproved)
	require.Error(t, runStartJob(testEngagementID, "sliver", "run-args", "appr-args"))
	require.Empty(t, fr.containers)

	// Invocation must have been consumed by an approved tool call (not NeedsApproval).
	ensureLabRun(t, h, "run-state", testEngagementID)
	seedApproval("appr-state", "run-state", LabServiceStartToolName, `{"service":"sliver","run_id":"run-state"}`, "appr-state", domain.InvocationNeedsApproval, domain.ApprovalApproved)
	require.Error(t, runStartJob(testEngagementID, "sliver", "run-state", "appr-state"))
	require.Empty(t, fr.containers)

	// Invocation must be bound to the same approval.
	ensureLabRun(t, h, "run-invlink", testEngagementID)
	seedApproval("appr-invlink", "run-invlink", LabServiceStartToolName, `{"service":"sliver","run_id":"run-invlink"}`, "appr-other", domain.InvocationDone, domain.ApprovalApproved)
	require.Error(t, runStartJob(testEngagementID, "sliver", "run-invlink", "appr-invlink"))
	require.Empty(t, fr.containers)

	// Run must belong to the payload engagement.
	ensureLabRun(t, h, "run-cross", testEngagementID)
	seedApproval("appr-cross", "run-cross", LabServiceStartToolName, `{"service":"sliver","run_id":"run-cross"}`, "appr-cross", domain.InvocationDone, domain.ApprovalApproved)
	require.Error(t, runStartJob("eng-2", "sliver", "run-cross", "appr-cross"))
	require.Empty(t, fr.containers)

	// Valid approved start succeeds once; replay/reclaim is idempotent (no
	// duplicate service rows or container creation).
	ensureLabRun(t, h, "run-good", testEngagementID)
	seedLabStartInvocation(t, h, "inv-appr-good", "appr-good", "run-good", LabServiceStartToolName, `{"service":"sliver","run_id":"run-good"}`, domain.InvocationDone)
	require.NoError(t, h.st.CreateApproval(h.ctx, domain.Approval{
		ID: "appr-good", RunID: "run-good", NodeID: "node-1", ToolInvocationID: "inv-appr-good",
		Description: "lab service start", Risk: "high", ProposedActionJSON: `{}`, InvocationHash: strings.Repeat("d", 64),
		Status: domain.ApprovalApproved, RequestedAt: *h.now, ExpiresAt: h.now.Add(15 * time.Minute), DecidedAt: *h.now,
	}))
	require.NoError(t, runStartJob(testEngagementID, "sliver", "run-good", "appr-good"))
	createBefore := 0
	for _, call := range fr.calls {
		if call == "create_container:sliver" {
			createBefore++
		}
	}
	require.Equal(t, 1, createBefore)
	require.NoError(t, runStartJob(testEngagementID, "sliver", "run-good", "appr-good"))
	services, err := h.st.ListLabServicesByRun(h.ctx, "run-good")
	require.NoError(t, err)
	require.Len(t, services, 1)
	require.Equal(t, "appr-good", services[0].ApprovalID)
	createAfter := 0
	for _, call := range fr.calls {
		if call == "create_container:sliver" {
			createAfter++
		}
	}
	require.Equal(t, 1, createAfter)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestLabServiceReconcileJobRequiresLabProfileOptIn(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	mgr, fr := newEngineLabManager(h)
	h.eng.LabServices = mgr
	// Default global lab settings (empty allowed profiles) deny even with
	// phase3_enabled on the engagement.
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		Phase3Enabled: true, LabProfiles: []string{"lab-isolated"}, UpdatedAt: *h.now,
	}))
	require.NoError(t, h.st.UpsertLabSettings(h.ctx, domain.LabSettings{UpdatedAt: *h.now}))
	_, err := h.eng.EnqueueLabServiceReconcile(h.ctx, testEngagementID, "op")
	require.NoError(t, err)
	job := h.claimJob("worker-1")
	require.Error(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "worker-1"))
	require.NotContains(t, fr.calls, "list_orphans")

	// Explicit global + engagement opt-in allows reconcile.
	seedLabEnablement(t, h)
	fr.orphans = labrunner.OrphanSet{Containers: []string{"orphan-ctr"}}
	_, err = h.eng.EnqueueLabServiceReconcile(h.ctx, testEngagementID, "op")
	require.NoError(t, err)
	job = h.claimJob("worker-1")
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	require.NoError(t, h.q.Complete(h.ctx, job.ID, "worker-1"))
	require.Contains(t, fr.calls, "remove_container:orphan-ctr")
}

type fakePhase3RuntimeHook struct {
	calls  []string
	err    error
	runIDs []string
}

func (f *fakePhase3RuntimeHook) CleanupRun(ctx context.Context, runID string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	f.calls = append(f.calls, "cleanup:"+runID)
	f.runIDs = append(f.runIDs, runID)
	return f.err
}

func TestPhase3CleanupOnRunTerminalPaths(t *testing.T) {
	t.Run("stop path calls Phase3Tools.CleanupRun and records event", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		hook := &fakePhase3RuntimeHook{}
		h.eng.Phase3Tools = hook
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "stop cleanup", "", "")
		require.NoError(t, err)
		require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
		require.Contains(t, hook.calls, "cleanup:"+run.ID)
		require.True(t, hasEventKind(h.events(run.ID), "lab_service_cleanup"))
		var payload map[string]any
		for _, ev := range h.events(run.ID) {
			if ev.Kind == "lab_service_cleanup" {
				require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
			}
		}
		require.Equal(t, "run_stopped", payload["trigger"])
		require.Equal(t, true, payload["ok"])
	})
	t.Run("fail path calls cleanup", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		hook := &fakePhase3RuntimeHook{}
		h.eng.Phase3Tools = hook
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "fail cleanup", "", "")
		require.NoError(t, err)
		err = h.eng.failRun(h.ctx, run, "", errors.New("boom"))
		require.Error(t, err)
		require.Contains(t, hook.calls, "cleanup:"+run.ID)
		var trigger string
		for _, ev := range h.events(run.ID) {
			if ev.Kind == "lab_service_cleanup" {
				var p map[string]any
				require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
				trigger, _ = p["trigger"].(string)
			}
		}
		require.Equal(t, "run_failed", trigger)
	})
	t.Run("finalize path calls cleanup", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		hook := &fakePhase3RuntimeHook{}
		h.eng.Phase3Tools = hook
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "finalize cleanup", "", "")
		require.NoError(t, err)
		require.NoError(t, h.eng.finalizeCompleted(h.ctx, run))
		require.Contains(t, hook.calls, "cleanup:"+run.ID)
		var trigger string
		for _, ev := range h.events(run.ID) {
			if ev.Kind == "lab_service_cleanup" {
				var p map[string]any
				require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &p))
				trigger, _ = p["trigger"].(string)
			}
		}
		require.Equal(t, "run_completed", trigger)
	})
	t.Run("cleanup failure is surfaced", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		hook := &fakePhase3RuntimeHook{err: errors.New("cleanup exploded")}
		h.eng.Phase3Tools = hook
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "cleanup failure", "", "")
		require.NoError(t, err)
		err = h.eng.StopRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cleanup exploded")
		stopped := h.requireRunStatus(run.ID, domain.RunStopped)
		require.Equal(t, domain.RunStopped, stopped.Status)
	})
	t.Run("manager cleanup removes service resources on stop", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		seedLabEnablement(t, h)
		mgr, fr := newEngineLabManager(h)
		h.eng.LabServices = mgr
		h.eng.Phase3Tools = nil
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "service cleanup", "", "")
		require.NoError(t, err)
		// Seed an active service row belonging to this run.
		require.NoError(t, h.st.CreateLabService(h.ctx, domain.LabService{
			ID: "svc-run-clean", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-1",
			ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
			Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
			CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
			ContainerID: "ctr-run-clean", ApprovalID: "appr",
			LimitsJSON:      json.RawMessage(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":900,"timeout_seconds":60}`),
			CleanupSpecJSON: json.RawMessage(`{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`),
			MetadataJSON:    json.RawMessage(`{}`),
			CreatedAt:       *h.now, UpdatedAt: *h.now,
		}))
		require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
		require.Contains(t, fr.calls, "stop_container:ctr-run-clean")
		require.Contains(t, fr.calls, "remove_container:ctr-run-clean")
		foundNet, foundVol := false, false
		for _, call := range fr.calls {
			if strings.HasPrefix(call, "network_remove:pwnix-lab-eng-1-sliver-") {
				foundNet = true
			}
			if strings.HasPrefix(call, "volume_remove:pwnix-lab-eng-1-sliver-") {
				foundVol = true
			}
		}
		require.True(t, foundNet)
		require.True(t, foundVol)
		svc, err := h.st.GetLabService(h.ctx, "svc-run-clean")
		require.NoError(t, err)
		require.Equal(t, domain.LabServiceStatusCleaned, svc.Status)
		require.NotEmpty(t, engineTestEventsByKind(t, h, "lab_service_stopped"))
		require.NotEmpty(t, engineTestEventsByKind(t, h, "lab_service_cleanup"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func engineTestEventsByKind(t *testing.T, h *harness, kind string) []domain.Event {
	t.Helper()
	events, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	out := []domain.Event{}
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func TestInternalToolContextHooksPreviewAndApprovalFlow(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	name := fmt.Sprintf("m7_ctx_hook_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: true, NetworkMode: "research",
		ApprovalClass: "research", ActionKey: "_default",
	}
	var gotRun, gotNode string
	var previewCalls, executeCalls int
	hashExtra := "v1"
	spec := InternalToolSpec{
		Name:              name,
		Description:       "context hook test tool",
		Roles:             []string{"recon", "analyst"},
		Schema:            json.RawMessage(internalToolTestSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       "research",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		ValidateContext: func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
			gotRun, gotNode = InternalToolRunInfo(ctx)
			return validateInternalTestArgs(raw)
		},
		SanitizeContext: func(ctx context.Context, canonical json.RawMessage, eng domain.Engagement, rules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
			return canonical, nil
		},
		PolicyMetaContext: func(ctx context.Context, raw json.RawMessage) (policy.ToolMeta, error) {
			return meta, nil
		},
		ApprovalHashContext: func(ctx context.Context, engagementID string, validatedArgs json.RawMessage, m policy.ToolMeta) (string, error) {
			return "ctx-extra-" + hashExtra, nil
		},
		ApprovalPreviewContext: func(ctx context.Context, raw json.RawMessage, m policy.ToolMeta) (json.RawMessage, error) {
			previewCalls++
			return json.RawMessage(`{"service":"sliver","action":"start_listener","approval_class":"c2_listener","lab_profile":"lab-isolated","descriptor_digest":"` + strings.Repeat("c", 64) + `","image_ref":"pwnix-lab-sliver:local","resolved_policy":{"risk":"high"}}`), nil
		},
		Execute: func(ctx context.Context, req InternalToolRequest) (InternalToolResult, error) {
			executeCalls++
			return InternalToolResult{Output: `{"ok":true}`}, nil
		},
	}
	require.NoError(t, RegisterInternalTool(spec))
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := internalToolCall(name, `{"note":"lab plan"}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.Equal(t, run.ID, gotRun)
	require.Equal(t, node.ID, gotNode)
	require.Equal(t, 1, previewCalls)
	require.Equal(t, 0, executeCalls)
	approval, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, name, proposed["tool"])
	require.Equal(t, "sliver", proposed["service"])
	require.Equal(t, "start_listener", proposed["action"])
	require.Equal(t, "c2_listener", proposed["approval_class"])
	require.Equal(t, "lab-isolated", proposed["lab_profile"])
	require.Equal(t, strings.Repeat("c", 64), proposed["descriptor_digest"])
	require.Equal(t, "pwnix-lab-sliver:local", proposed["image_ref"])
	require.NotNil(t, proposed["resolved_policy"])
	require.NotContains(t, approval.ProposedActionJSON, "supersecret")

	// Hash extra change invalidates the approval (tamper).
	require.NoError(t, h.st.DecideApproval(h.ctx, approval.ID, domain.ApprovalApproved, "", *h.now))
	hashExtra = "v2"
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "does not match")
	require.Equal(t, 0, executeCalls)

	// Fresh approval under v2 executes once; reuse is denied.
	hashExtra = "v2"
	outcome, err = h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	approval2, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, approval2.ID, domain.ApprovalApproved, "", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval2.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, 1, executeCalls)
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, approval2.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "already used")
	require.Equal(t, 1, executeCalls)

	// Expired approval is denied.
	hashExtra = "v3"
	run2, node2 := newInternalRunNode(h, agents.RoleRecon)
	outcome, err = h.eng.executeToolCall(h.ctx, run2, node2, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	approval3, err := h.st.GetApproval(h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, h.st.DecideApproval(h.ctx, approval3.ID, domain.ApprovalApproved, "", *h.now))
	*h.now = h.now.Add(20 * time.Minute)
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run2, node2, call, approval3.ID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status)
	require.Contains(t, outcome.Error, "expired")
	require.Equal(t, 1, executeCalls)
}

func TestInternalToolPreviewErrorFailsClosed(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	name := fmt.Sprintf("m7_preview_err_%d", internalToolTestSeq.Add(1))
	meta := policy.ToolMeta{
		Name: name, Pack: policy.PackCVEResearch, Class: policy.ClassInternal,
		Risk: "low", RequiresApproval: true, NetworkMode: "research",
		ApprovalClass: "research", ActionKey: "_default",
	}
	spec := InternalToolSpec{
		Name:              name,
		Description:       "preview error tool",
		Roles:             []string{"recon"},
		Schema:            json.RawMessage(internalToolTestSchema),
		GateMode:          GateModeGated,
		ApprovalKind:      domain.ApprovalKindToolInvocation,
		TargetExtractor:   NoTargetExtractor(),
		NetworkMode:       "research",
		CapMetric:         domain.CapMetricActions,
		PlannerSelectable: true,
		Validate:          validateInternalTestArgs,
		Sanitize:          sanitizeInternalTestArgs,
		PolicyMeta:        func(json.RawMessage) (policy.ToolMeta, error) { return meta, nil },
		ApprovalPreviewContext: func(context.Context, json.RawMessage, policy.ToolMeta) (json.RawMessage, error) {
			return nil, errors.New("preview unavailable")
		},
		Execute: func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{}`}, nil
		},
	}
	require.NoError(t, RegisterInternalTool(spec))
	run, node := newInternalRunNode(h, agents.RoleRecon)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"x"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, outcome.Status)
	approvals, err := h.st.ListApprovalsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
}

var _ = toolexec.ExecuteRequest{}

func TestEnqueueLabServiceStopDeduplicatesActiveJob(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)

	firstID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, "svc-dedupe", "operator-1")
	require.NoError(t, err)
	require.NotEmpty(t, firstID)
	secondID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, "svc-dedupe", "operator-2")
	require.NoError(t, err)
	require.Equal(t, firstID, secondID, "active stop job for the same service is reused")

	job := h.claimJob("worker-1")
	require.Equal(t, firstID, job.ID)
	require.Equal(t, JobKindLabServiceStop, job.Kind)
	next, err := h.q.Claim(h.ctx, "worker-1", 30*time.Second)
	require.NoError(t, err)
	require.Nil(t, next, "repeated stop must not enqueue a duplicate job")

	// A leased active job is still deduplicated.
	thirdID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, "svc-dedupe", "operator-3")
	require.NoError(t, err)
	require.Equal(t, firstID, thirdID)
	require.NoError(t, h.q.Complete(h.ctx, firstID, "worker-1"))

	// Once the active job completes, a new stop request queues fresh work.
	fourthID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, "svc-dedupe", "operator-4")
	require.NoError(t, err)
	require.NotEqual(t, firstID, fourthID)
	// Different service is not conflated with the active job.
	otherID, err := h.eng.EnqueueLabServiceStop(h.ctx, testEngagementID, "svc-other", "operator-1")
	require.NoError(t, err)
	require.NotEqual(t, fourthID, otherID)
}
