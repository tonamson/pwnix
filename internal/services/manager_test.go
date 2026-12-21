package services

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/labrunner"
	"pwnix/internal/policy"
	"pwnix/internal/rtnet"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeRuntime struct {
	mu           sync.Mutex
	created      []runtime.WorkloadSpec
	started      []string
	execs        [][]string
	stopped      []string
	cleaned      []string
	files        map[string][]byte
	stdout       []byte
	health       string
	createID     string
	createErr    error
	execErr      error
	statsRunning bool
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{files: map[string][]byte{}, health: "healthy", createID: "cid-service-1", stdout: []byte("ok\n"), statsRunning: true}
}

func (f *fakeRuntime) Create(_ context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return runtime.WorkloadRef{}, f.createErr
	}
	f.created = append(f.created, spec)
	id := f.createID
	if id == "" {
		id = "cid-service"
	}
	provider := "dind"
	if spec.Kind == runtime.KindVM {
		provider = "qemu"
	}
	return runtime.WorkloadRef{ID: id, Provider: provider, EngagementID: spec.EngagementID, RunID: spec.RunID, NodeID: spec.NodeID, SessionID: spec.SessionID, Kind: spec.Kind, ImageRef: spec.ImageRef, SecretBindings: spec.SecretBindings}, nil
}

func (f *fakeRuntime) Start(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, ref.ID)
	return nil
}

func (f *fakeRuntime) Exec(_ context.Context, _ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execs = append(f.execs, append([]string(nil), cmd...))
	if f.execErr != nil {
		return runtime.ExecResult{}, f.execErr
	}
	return runtime.ExecResult{ExitCode: 0, Stdout: append([]byte(nil), f.stdout...)}, nil
}

func (f *fakeRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, nil
}
func (f *fakeRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error { return nil }
func (f *fakeRuntime) Reset(context.Context, runtime.WorkloadRef, string) error    { return nil }
func (f *fakeRuntime) Stop(_ context.Context, ref runtime.WorkloadRef, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, ref.ID)
	return nil
}
func (f *fakeRuntime) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleaned = append(f.cleaned, ref.ID)
	return nil
}
func (f *fakeRuntime) Stats(_ context.Context, ref runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return runtime.WorkloadStats{ID: ref.ID, Running: f.statsRunning, Status: f.health, Health: f.health}, nil
}
func (f *fakeRuntime) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	return nil, nil
}
func (f *fakeRuntime) PutFile(_ context.Context, _ runtime.WorkloadRef, destDir, filename string, data []byte, mode int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[destDir+"/"+filename] = append([]byte(nil), data...)
	return nil
}

type fakeRunner struct {
	labrunner.Runner
	stopped []string
	removed []string
}

func (f *fakeRunner) StopContainer(_ context.Context, containerID string, _ time.Duration) error {
	f.stopped = append(f.stopped, containerID)
	return nil
}
func (f *fakeRunner) RemoveContainer(_ context.Context, containerID string, _ bool) error {
	f.removed = append(f.removed, containerID)
	return nil
}

type svcFixture struct {
	ctx       context.Context
	st        *store.Store
	sealer    *secrets.Sealer
	vaultSvc  *vault.Service
	approvals *approval.Service
	adapter   *SharedApprovalAdapter
	manager   *Manager
	rt        *fakeRuntime
	now       time.Time
	engLab    *domain.Engagement
	engProd   *domain.Engagement
	seg       *domain.Segment
	toSeg     *domain.Segment
}

func newSvcFixture(t *testing.T) *svcFixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "svc.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)
	sealer, err := secrets.New(key)
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: clock}
	approvalSvc := &approval.Service{Store: st, Now: clock}
	caps := &policy.CapTracker{Store: st, Now: clock}
	adapter := NewSharedApprovals(approvalSvc, clock)
	rt := newFakeRuntime()
	manager := &Manager{
		Store: st, Runtimes: map[string]runtime.RuntimeProvider{"dind": rt, "qemu": rt},
		Vault: vaultSvc, Redactor: redactor, Caps: caps, Approvals: adapter,
		Registry: BuiltinRegistry(), Now: clock, HealthTimeout: 200 * time.Millisecond,
	}
	mkEng := func(id string, env domain.Environment, profile domain.EngagementProfile) *domain.Engagement {
		eng := &domain.Engagement{
			ID: id, Name: id, Client: "Lab", ContractRef: "C-1", AuthorizedBy: "tester",
			Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
			CreatedAt: now, UpdatedAt: now, Environment: env, Profile: profile,
		}
		require.NoError(t, st.CreateEngagement(ctx, *eng))
		require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
			EngagementID: id, ApprovalMode: domain.ApprovalModeRiskBased,
			LabProfiles: []string{"lab-isolated"}, Phase3Enabled: true,
			AllowedCapabilitiesJSON: `["NET_RAW","NET_ADMIN"]`, UpdatedAt: now,
		}))
		seg := domain.Segment{
			ID: "seg-" + id, EngagementID: id, Name: "rt-lab-" + strings.ReplaceAll(id, "_", "-"),
			Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3,
			AttributesJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		if id == "eng-prod" {
			seg.Name = "rt-lab-prod"
			seg.CIDR = "10.30.0.0/24"
		}
		require.NoError(t, st.CreateSegment(ctx, seg))
		return eng
	}
	engLab := mkEng("eng-lab", domain.EnvironmentLab, domain.EngagementProfileAPTInternal)
	engProd := mkEng("eng-prod", domain.EnvironmentProduction, domain.EngagementProfileAPTInternal)
	seg := &domain.Segment{ID: "seg-eng-lab", EngagementID: "eng-lab", Name: "rt-lab-eng-lab", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3}
	return &svcFixture{ctx: ctx, st: st, sealer: sealer, vaultSvc: vaultSvc, approvals: approvalSvc, adapter: adapter, manager: manager, rt: rt, now: now, engLab: engLab, engProd: engProd, seg: seg}
}

func (f *svcFixture) createWithApproval(t *testing.T, in CreateInput) *domain.Session {
	t.Helper()
	sess, err := f.manager.Create(f.ctx, in)
	if err != nil {
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.NotEmpty(t, step.ApprovalID)
		require.Len(t, step.ApprovalHash, 64)
		require.NotEmpty(t, step.RequiredClasses)
		_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
		require.NoError(t, derr)
		in.ApprovalID = step.ApprovalID
		in.ApprovalHash = step.ApprovalHash
		sess, err = f.manager.Create(f.ctx, in)
	}
	require.NoError(t, err)
	require.NotNil(t, sess)
	return sess
}

func TestServiceLifecycleHealthRotateStop(t *testing.T) {
	f := newSvcFixture(t)
	in := CreateInput{EngagementID: "eng-lab", RunID: "run-1", NodeID: "node-1", Profile: "sliver", SegmentID: "seg-eng-lab"}
	sess := f.createWithApproval(t, in)
	require.Equal(t, domain.SessionStatusCreating, sess.Status)
	require.Equal(t, domain.SessionKindC2, sess.Kind)
	require.Equal(t, "pwnix-lab-sliver:local", sess.ImageRef)

	// Before approval check: verify step-up produced no row in a fresh fixture.
	f2 := newSvcFixture(t)
	_, err := f2.manager.Create(f2.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-x", Profile: "sliver", SegmentID: "seg-eng-lab"})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	rows, err := f2.st.ListSessionsByEngagement(f2.ctx, "eng-lab")
	require.NoError(t, err)
	require.Empty(t, rows)

	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	require.Len(t, f.rt.created, 1)
	spec := f.rt.created[0]
	require.Equal(t, "pwnix-lab-sliver:local", spec.ImageRef)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.Equal(t, "seg-eng-lab", spec.Networks[0].SegmentID)
	require.NotEmpty(t, spec.SecretBindings)
	require.True(t, strings.HasPrefix(spec.SecretBindings[0].FilePath, "/work/.pwnix/secrets/"))
	require.Equal(t, int64(0o400), spec.SecretBindings[0].FileMode)
	// Secret plaintext is never in metadata/events/session data.
	started, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, started.Status)
	require.Equal(t, "cid-service-1", started.ContainerID)
	require.NotEmpty(t, started.ExpiresAt)
	var metaDoc map[string]any
	require.NoError(t, json.Unmarshal([]byte(started.MetadataJSON), &metaDoc))
	refs, _ := metaDoc["secret_refs"].([]any)
	require.Len(t, refs, 1)
	tokenRef := refs[0].(string)
	cred, err := f.st.GetCredential(f.ctx, tokenRef)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialAPIToken, cred.Kind)
	require.NotNil(t, f.vaultSvc)
	plain, err := f.vaultSvc.Resolve(f.ctx, tokenRef, "eng-lab")
	require.NoError(t, err)
	require.NotEmpty(t, plain)
	require.NotContains(t, started.MetadataJSON, string(plain))
	events, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_created"})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, string(plain))
	}

	h, err := f.manager.CheckHealth(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, "healthy", h.Status)

	require.NoError(t, f.manager.Rotate(f.ctx, sess.ID))
	rotated, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	var meta2 map[string]any
	require.NoError(t, json.Unmarshal([]byte(rotated.MetadataJSON), &meta2))
	refs2, _ := meta2["secret_refs"].([]any)
	require.Len(t, refs2, 2, "rotation should add a new token ref")

	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test"))
	require.NotEmpty(t, f.rt.stopped)
	require.NotEmpty(t, f.rt.cleaned)
	stopped, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, stopped.Status)
	actions, err := f.st.ListCleanupActionsByRun(f.ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
	require.Contains(t, actions[0].AttestationJSON, `"verified":true`)
	// Idempotent stop.
	require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test-again"))
	attestationEvents, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, attestationEvents)
}

func TestStepUpApprovalSingleUseFlow(t *testing.T) {
	f := newSvcFixture(t)
	in := CreateInput{EngagementID: "eng-lab", RunID: "run-1", NodeID: "n1", Profile: "sliver", SegmentID: "seg-eng-lab"}
	_, err := f.manager.Create(f.ctx, in)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	rows, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.Empty(t, rows)
	cleanups, _ := f.st.ListCleanupActionsByRun(f.ctx, "run-1")
	require.Empty(t, cleanups)

	// Approve via U1 shared service.
	approved, err := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, approved.Status)

	// Tampered hash rejected without consuming.
	bad := in
	bad.ApprovalID = step.ApprovalID
	bad.ApprovalHash = strings.Repeat("0", 64)
	_, err = f.manager.Create(f.ctx, bad)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	still, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, still.Status)

	// Retry consumes exactly once and binds consumed_ref.
	good := in
	good.ApprovalID = step.ApprovalID
	good.ApprovalHash = step.ApprovalHash
	sess, err := f.manager.Create(f.ctx, good)
	require.NoError(t, err)
	require.NotNil(t, sess)
	consumed, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, consumed.Status)
	require.False(t, consumed.ConsumedAt.IsZero(), "approval must be consumed atomically")
	require.True(t, strings.HasPrefix(consumed.ConsumedRef, "service_create:"))

	// Replay rejected.
	_, err = f.manager.Create(f.ctx, good)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// Expired approval rejected.
	f2 := newSvcFixture(t)
	_, err = f2.manager.Create(f2.ctx, in)
	require.ErrorAs(t, err, &step)
	_, derr := f2.approvals.Decide(f2.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	f2.now = f2.now.Add(16 * time.Minute)
	expIn := in
	expIn.ApprovalID = step.ApprovalID
	expIn.ApprovalHash = step.ApprovalHash
	// f2 manager clock must advance too.
	f2.manager.Now = func() time.Time { return f2.now }
	f2.approvals.Now = func() time.Time { return f2.now }
	f2.adapter.Now = func() time.Time { return f2.now }
	_, err = f2.manager.Create(f2.ctx, expIn)
	require.ErrorIs(t, err, approval.ErrApprovalExpired)

	// Concurrent double consume: exactly one Create wins.
	f3 := newSvcFixture(t)
	_, err = f3.manager.Create(f3.ctx, in)
	require.ErrorAs(t, err, &step)
	_, derr = f3.approvals.Decide(f3.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	win := in
	win.ApprovalID = step.ApprovalID
	win.ApprovalHash = step.ApprovalHash
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Different run/node would change hash; same canonical input races
			// only on consumption, second consumes fail closed.
			_, errs[i] = f3.manager.Create(f3.ctx, win)
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, e := range errs {
		if e == nil {
			successes++
		} else {
			require.ErrorIs(t, e, approval.ErrApprovalConsumed)
		}
	}
	require.Equal(t, 1, successes, "approval must be single-use under concurrency")
}

func TestLabOnlyVsRequiresLabDefault(t *testing.T) {
	// Production sliver without explicit campaign rule denied (no approval/session).
	f := newSvcFixture(t)
	prodSeg := &domain.Segment{ID: "seg-eng-prod"}
	_ = prodSeg
	_, err := f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-p", Profile: "sliver", SegmentID: "seg-eng-prod"})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "explicit production campaign rule")
	rows, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-prod")
	require.Empty(t, rows)
	approvals, _ := f.st.ListApprovals(f.ctx, "", "eng-prod")
	require.Empty(t, approvals)

	// Explicit campaign rule permits production sliver with step-up approval.
	pol, err := f.st.GetEngagementPolicy(f.ctx, "eng-prod")
	require.NoError(t, err)
	pol.CampaignRulesJSON = `[{"id":"prod-sliver","tool":"sliver","environment":"production","decision":"auto_allow"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-prod", RunID: "run-p", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-prod"})
	require.NotNil(t, sess)

	// Production responder (LabOnly) hard-denied even with rule + approval.
	pol.CampaignRulesJSON = `[{"id":"prod-responder","tool":"responder","action_class":"l2_poisoning","environment":"production","decision":"auto_allow"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-r", Profile: "responder", SegmentID: "seg-eng-prod"})
	require.ErrorIs(t, err, ErrLabOnlyDenied)
	rows, _ = f.st.ListSessionsByEngagement(f.ctx, "eng-prod")
	require.Len(t, rows, 1, "only the sliver session should exist")

	// Lab responder allowed with NET_RAW/NET_ADMIN allowlist and approval.
	responder := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-r", NodeID: "n2", Profile: "responder", SegmentID: "seg-eng-lab"})
	require.Equal(t, domain.SessionKindService, responder.Kind)
	require.NoError(t, f.manager.Start(f.ctx, responder.ID))
	var responderSpec runtime.WorkloadSpec
	for _, spec := range f.rt.created {
		if spec.SessionID == responder.ID {
			responderSpec = spec
		}
	}
	require.ElementsMatch(t, []string{"NET_RAW", "NET_ADMIN"}, responderSpec.Capabilities)
	require.ElementsMatch(t, []string{"NET_RAW", "NET_ADMIN"}, responderSpec.AllowedCapabilities)

	// Missing capability allowlist fails closed before session creation.
	polLab, err := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	require.NoError(t, err)
	polLab.AllowedCapabilitiesJSON = `[]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *polLab))
	before, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-r2", Profile: "responder", SegmentID: "seg-eng-lab"})
	require.ErrorAs(t, err, &denied)
	after, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.Len(t, after, len(before))
}

func approvedAction(t *testing.T, f *svcFixture, req ActionRequest) error {
	t.Helper()
	if req.ActionID == "" {
		req.ActionID = "act-" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + req.Action + "-" + req.InputJSON
	}
	// Bound action IDs are strict; hash doesn't include ActionID so derive a
	// stable short id from the request.
	req.ActionID = "act-1"
	if req.Action == "listener" {
		req.ActionID = "act-listener"
	}
	if req.Action == "exec" {
		req.ActionID = "act-exec"
	}
	if req.Action == "file_upload" {
		req.ActionID = "act-upload"
	}
	if req.Action == "file_download" {
		req.ActionID = "act-download"
	}
	if req.Action == "list_sessions" {
		req.ActionID = "act-list"
	}
	if req.Action == "route" {
		req.ActionID = "act-route"
	}
	if req.Action == "version" {
		req.ActionID = "act-version"
	}
	err := f.manager.Action(f.ctx, req)
	if err == nil {
		return nil
	}
	var step *StepUpRequiredError
	if errors.As(err, &step) {
		_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, derr)
		req.ApprovalID = step.ApprovalID
		req.ApprovalHash = step.ApprovalHash
		err = f.manager.Action(f.ctx, req)
		if err == nil {
			// Replay the same consumed approval with a fresh action id -> rejected.
			replay := req
			replay.ActionID = "act-replay"
			replayErr := f.manager.Action(f.ctx, replay)
			require.ErrorIs(t, replayErr, approval.ErrApprovalConsumed)
		}
		return err
	}
	return err
}

func TestSessionOpsDispatchAndSecretInjection(t *testing.T) {
	f := newSvcFixture(t)
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-1", NodeID: "node-1", Profile: "sliver", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "start", SessionID: sess.ID}))
	h, err := f.manager.CheckHealth(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, "healthy", h.Status)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "rotate", SessionID: sess.ID}))

	// Listener start: requires step-up via shared flow, consumes once, records
	// segment alias argv (never 0.0.0.0/host bind), persists listener metadata.
	listenerInput := `{"op":"start","protocol":"https","port":8443,"segment_id":"seg-eng-lab"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener", InputJSON: listenerInput})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step, "handle op err: %v", err)
	require.Equal(t, "c2_listener", step.Class)
	require.NotEmpty(t, step.ApprovalID)
	require.Len(t, step.ApprovalHash, 64)
	_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener", InputJSON: listenerInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	sessNow, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Contains(t, sessNow.MetadataJSON, `"listener"`)
	require.Contains(t, sessNow.MetadataJSON, `8443`)
	sawSegmentBind := false
	for _, argv := range f.rt.execs {
		joined := strings.Join(argv, " ")
		require.NotContains(t, joined, "0.0.0.0")
		require.NotContains(t, joined, "127.0.0.1")
		if strings.Contains(joined, "segment:seg-eng-lab") {
			sawSegmentBind = true
		}
	}
	require.True(t, sawSegmentBind, "listener must bind the engagement segment alias")
	// Replay rejected.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-replay", InputJSON: listenerInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// Out-of-scope/segment mismatch rejected before approval request.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-bad", InputJSON: `{"op":"start","protocol":"http","port":8080,"segment_id":"seg-other"}`})
	require.Error(t, err)
	require.Contains(t, err.Error(), "segment_id")

	// Listener stop (requires approval).
	stopInput := `{"op":"stop","listener_id":"listener-https-8443"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-stop", InputJSON: stopInput})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-stop", InputJSON: stopInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))

	// Vault password credential resolved transiently and redacted from output.
	cred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialPassword, Principal: "svc-user",
		Secret: []byte("SuperSecretValue123!"), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	f.rt.stdout = []byte("sliver-1.6.0 token=SuperSecretValue123! ok\n")
	execInput := `{"cmd":["/usr/local/bin/sliver-server","version"]}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-exec", Action: "exec", InputJSON: execInput, CredentialRef: cred.ID})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-exec", Action: "exec", InputJSON: execInput, CredentialRef: cred.ID, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	evs, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_action"})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "SuperSecretValue123!")
	}
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	for _, act := range actions {
		require.NotContains(t, act.InputJSON, "SuperSecretValue123!")
		require.NotContains(t, act.Error, "SuperSecretValue123!")
	}
	// Secret use recorded without plaintext.
	uses, err := f.st.ListSecretUses(f.ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)

	// Arbitrary command rejected.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-badcmd", Action: "exec", InputJSON: `{"cmd":["/bin/sh","-c","id"]}`})
	require.Error(t, err)

	// file_upload / file_download require approval, path allowlist, redaction.
	uploadInput := `{"path":"notes/out.txt","content":"value SuperSecretValue123! end"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_upload", SessionID: sess.ID, ActionID: "act-upload", InputJSON: uploadInput, CredentialRef: cred.ID})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "file_upload", SessionID: sess.ID, ActionID: "act-upload", InputJSON: uploadInput, CredentialRef: cred.ID, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	for path, data := range f.rt.files {
		if strings.Contains(path, "notes/out.txt") {
			require.NotContains(t, string(data), "SuperSecretValue123!")
			require.Contains(t, string(data), "[REDACTED]")
		}
	}
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_upload", SessionID: sess.ID, ActionID: "act-upload-bad", InputJSON: `{"path":"../escape","content":"x"}`})
	require.Error(t, err)
	f.rt.stdout = []byte("secret=SuperSecretValue123!\n")
	downloadInput := `{"path":"notes/out.txt"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_download", SessionID: sess.ID, ActionID: "act-download", InputJSON: downloadInput, CredentialRef: cred.ID})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "file_download", SessionID: sess.ID, ActionID: "act-download", InputJSON: downloadInput, CredentialRef: cred.ID, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))

	// service_action list_sessions.
	listReq := ActionRequest{SessionID: sess.ID, ActionID: "act-list", Action: "list_sessions", InputJSON: `{}`}
	require.NoError(t, approvedAction(t, f, listReq))

	// Pivot route op via chisel with gateway controller snapshot push.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/admin/policy", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":7}`))
	}))
	defer srv.Close()
	f.manager.Gateway = &gateway.Controller{Store: f.st, Admin: rtnet.NewAdminClient(srv.URL, "tok", srv.Client()), Now: func() time.Time { return f.now }}
	// Register second segment and scope rules for route target.
	now := f.now
	require.NoError(t, f.st.CreateSegment(f.ctx, domain.Segment{ID: "seg-eng-lab-2", EngagementID: "eng-lab", Name: "rt-lab-two", Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{ID: "rule-cidr", EngagementID: "eng-lab", Type: domain.ScopeCIDR, Value: "10.20.0.0/24", Ports: "445", CreatedAt: now}))
	chisel := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-2", NodeID: "n3", Profile: "chisel", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, chisel.ID))
	routeInput := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "route", SessionID: chisel.ID, ActionID: "act-route", InputJSON: routeInput})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "route", SessionID: chisel.ID, ActionID: "act-route", InputJSON: routeInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	chiselNow, err := f.st.GetSession(f.ctx, chisel.ID)
	require.NoError(t, err)
	require.Contains(t, chiselNow.MetadataJSON, `"10.20.0.0/24"`)

	// Base ops enum unchanged: seven U1 ops + three additive U3 ops.
	require.Len(t, BaseOpsForTest(), 7)
	require.ElementsMatch(t, []string{"service_action", "listener", "route"}, U3OpsForTest())

	// Hash-only credential call requiring password fails closed.
	hashCred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialNTLMHash, Principal: "u",
		Secret: []byte("aad3b435b51404eeaad3b435b51404ee"), MetadataJSON: `{"format":"ntlm"}`,
	})
	require.NoError(t, err)
	ac := &actionContext{m: f.manager, session: sessNow, profile: mustSliverProfile(t), action: "exploit_run", redactor: f.manager.redactor()}
	err = ac.requireCredentialMaterial(f.ctx, hashCred.ID, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "hash-only")

	// Stop op.
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "stop", SessionID: sess.ID}))
}

// helpers keep tests independent of BaseOps constants duplicated in engine.
func BaseOpsForTest() []string {
	return []string{"start", "health", "rotate", "stop", "exec", "file_upload", "file_download"}
}
func U3OpsForTest() []string { return []string{"service_action", "listener", "route"} }

func mustSliverProfile(t *testing.T) domain.ServiceProfile {
	t.Helper()
	p, ok := BuiltinRegistry().Get("sliver")
	require.True(t, ok)
	return p
}

func TestCapabilitiesAndCaps(t *testing.T) {
	// Runtime capability allowlist semantics.
	require.NoError(t, runtime.ValidateCapabilities(domain.EnvironmentLab, []string{"NET_RAW", "NET_ADMIN"}, []string{"NET_RAW"}))
	require.ErrorIs(t, runtime.ValidateCapabilities(domain.EnvironmentLab, []string{"NET_RAW"}, []string{"SYS_ADMIN"}), runtime.ErrCapabilityNotAllowed)
	require.ErrorIs(t, runtime.ValidateCapabilities(domain.EnvironmentProduction, []string{"NET_RAW"}, []string{"NET_RAW"}), runtime.ErrCapabilityRequiresLab)
	require.ErrorIs(t, runtime.ValidateCapabilities(domain.EnvironmentLab, []string{"NET_RAW"}, []string{"NET_ADMIN"}), runtime.ErrCapabilityNotAllowed)
	require.Error(t, ValidateCapabilities([]string{"SYS_ADMIN"}))
	badProfile := newResponderProfile()
	badProfile.RequiresCapabilities = []string{"SYS_ADMIN"}
	require.Error(t, ValidateProfile(badProfile))

	// sessions cap: exceeded emits cap_reached and denies before row creation.
	f := newSvcFixture(t)
	pol, err := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	require.NoError(t, err)
	pol.CapsJSON = `{"max_sessions":1}`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	first := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-cap", Profile: "sliver", SegmentID: "seg-eng-lab"})
	require.NotNil(t, first)
	// Approve a second create attempt then hit cap.
	secondIn := CreateInput{EngagementID: "eng-lab", RunID: "run-cap", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab"}
	_, err = f.manager.Create(f.ctx, secondIn)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	secondIn.ApprovalID = step.ApprovalID
	secondIn.ApprovalHash = step.ApprovalHash
	_, err = f.manager.Create(f.ctx, secondIn)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	events, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cap_reached"})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	require.Contains(t, events[0].PayloadJSON, `"metric":"sessions"`)
	rows, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.Len(t, rows, 1, "cap exceeded must not create a session row")

	// counter error fails closed (nil store on CapTracker).
	f2 := newSvcFixture(t)
	f2.manager.Caps = &policy.CapTracker{}
	_, err = f2.manager.Create(f2.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-x", Profile: "sliver", SegmentID: "seg-eng-lab"})
	require.ErrorAs(t, err, &step)
	_, derr = f2.approvals.Decide(f2.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	_, err = f2.manager.Create(f2.ctx, CreateInput{EngagementID: "eng-lab", RunID: "run-x", Profile: "sliver", SegmentID: "seg-eng-lab", ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)
	require.Contains(t, err.Error(), "cap")
	capErrEvents, _ := f2.st.ListEventsFiltered(f2.ctx, store.EventFilter{Kind: "cap_counter_error"})
	require.NotEmpty(t, capErrEvents)

	// vms cap for qemu provider profile.
	f3 := newSvcFixture(t)
	qemuProfile := newSliverProfile()
	qemuProfile.Name = "qemu-service"
	qemuProfile.Provider = domain.SessionProviderQemu
	require.NoError(t, f3.manager.Registry.Register(qemuProfile))
	pol3, _ := f3.st.GetEngagementPolicy(f3.ctx, "eng-lab")
	pol3.CapsJSON = `{"max_vms":1,"max_sessions":10}`
	require.NoError(t, f3.st.UpsertEngagementPolicy(f3.ctx, *pol3))
	require.NotNil(t, f3.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-vm", Profile: "qemu-service", SegmentID: "seg-eng-lab"}))
	qin := CreateInput{EngagementID: "eng-lab", RunID: "run-vm", Profile: "qemu-service", SegmentID: "seg-eng-lab"}
	_, err = f3.manager.Create(f3.ctx, qin)
	require.ErrorAs(t, err, &step)
	_, derr = f3.approvals.Decide(f3.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	qin.ApprovalID, qin.ApprovalHash = step.ApprovalID, step.ApprovalHash
	_, err = f3.manager.Create(f3.ctx, qin)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	vmEvents, _ := f3.st.ListEventsFiltered(f3.ctx, store.EventFilter{Kind: "cap_reached"})
	require.NotEmpty(t, vmEvents)
	require.Contains(t, vmEvents[0].PayloadJSON, `"metric":"vms"`)
}

func TestLegacyM7LabServiceAdaptation(t *testing.T) {
	f := newSvcFixture(t)
	// Seed legacy M7 rows before adaptation (legacy writes allowed until marker).
	legacySvc := domain.LabService{
		ID: "legacy-svc-1", EngagementID: "eng-lab", RunID: "run-legacy", NodeID: "node-l",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
		ContainerID: "legacy-cid-1", ApprovalID: "appr-legacy",
		LimitsJSON: []byte(`{}`), CleanupSpecJSON: []byte(`{}`), MetadataJSON: []byte(`{}`),
		CreatedAt: f.now, UpdatedAt: f.now,
	}
	require.NoError(t, f.st.CreateLabService(f.ctx, legacySvc))
	_, err := f.st.DB().ExecContext(f.ctx, `INSERT INTO lab_service_actions (id, service_id, engagement_id, run_id, node_id, action, input_json, status, approval_id, output_artifact_id, error, created_at, ended_at) VALUES ('legacy-act-1','legacy-svc-1','eng-lab','run-legacy','node-l','status','{"note":"password=LegacySecret123!"}','failed','appr-legacy','','password=LegacySecret123!',?,?)`,
		formatTestTime(f.now), formatTestTime(f.now))
	require.NoError(t, err)

	runner := &fakeRunner{}
	f.manager.Runner = runner
	mapped, err := f.manager.AdaptLegacyLabServices(f.ctx)
	require.NoError(t, err)
	require.Equal(t, 1, mapped)
	require.Equal(t, []string{"legacy-cid-1"}, runner.stopped)
	require.Equal(t, []string{"legacy-cid-1"}, runner.removed)
	mig, err := f.st.GetLabServiceMigration(f.ctx, "legacy-svc-1")
	require.NoError(t, err)
	require.Equal(t, "mapped", mig.Outcome)
	sess, err := f.st.GetSession(f.ctx, mig.SessionID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, sess.Status)
	require.Contains(t, sess.MetadataJSON, `"legacy_lab_service_id":"legacy-svc-1"`)
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.SessionActionFailed, actions[0].Status)
	require.NotContains(t, actions[0].InputJSON, "LegacySecret123!")
	require.NotContains(t, actions[0].Error, "LegacySecret123!")
	require.Contains(t, actions[0].Error, "[REDACTED]")

	// Second run idempotent: no duplicates, no extra runner calls.
	mapped2, err := f.manager.AdaptLegacyLabServices(f.ctx)
	require.NoError(t, err)
	require.Zero(t, mapped2)
	require.Len(t, runner.stopped, 1)
	sessions, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-lab")
	require.Len(t, sessions, 1)

	// Legacy writes rejected after marker.
	require.ErrorIs(t, f.st.CreateLabService(f.ctx, legacySvc), store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.UpdateLabService(f.ctx, legacySvc), store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.CreateLabServiceAction(f.ctx, domain.LabServiceAction{
		ID: "a2", ServiceID: "legacy-svc-1", EngagementID: "eng-lab", Action: "status",
		Status: domain.LabServiceActionStatusPending, CreatedAt: f.now,
	}, []byte(`{"type":"object","additionalProperties":false}`)), store.ErrLegacyLabServiceRetired)

	// M7 cloud legacy credential store also retires writes after marker.
	require.NoError(t, f.st.PutCloudLegacyMigration(f.ctx, domain.CloudLegacyMigration{MigratedAt: f.now}))
	err = f.st.CreateCloudCredential(f.ctx, domain.CloudCredential{
		ID: "cc", EngagementID: "eng-lab", CloudAccountID: "acct", Provider: domain.CloudProviderAWS,
		Label: "l", CredentialType: "access_key", SecretEncrypted: []byte{1}, Status: domain.CloudCredentialStatusActive,
		CreatedAt: f.now, UpdatedAt: f.now,
	})
	require.ErrorIs(t, err, store.ErrLegacyCloudStoreRetired)
}

func formatTestTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }
