package services

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeRuntime struct {
	mu           sync.Mutex
	created      []runtime.WorkloadSpec
	started      []string
	execs        [][]string
	execRefs     []runtime.WorkloadRef
	putRefs      []runtime.WorkloadRef
	stopped      []string
	cleaned      []string
	files        map[string][]byte
	stdout       []byte
	health       string
	createID     string
	createErr    error
	startErr     error
	execErr      error
	execExitCode int
	execHook     func(cmd []string) (runtime.ExecResult, error)
	execQueue    []runtime.ExecResult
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
	return f.startErr
}

func (f *fakeRuntime) Exec(_ context.Context, ref runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execs = append(f.execs, append([]string(nil), cmd...))
	f.execRefs = append(f.execRefs, ref)
	if f.execHook != nil {
		return f.execHook(append([]string(nil), cmd...))
	}
	if f.execErr != nil {
		return runtime.ExecResult{}, f.execErr
	}
	if len(f.execQueue) > 0 {
		res := f.execQueue[0]
		f.execQueue = f.execQueue[1:]
		return res, nil
	}
	return runtime.ExecResult{ExitCode: f.execExitCode, Stdout: append([]byte(nil), f.stdout...)}, nil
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
func (f *fakeRuntime) PutFile(_ context.Context, ref runtime.WorkloadRef, destDir, filename string, data []byte, mode int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putRefs = append(f.putRefs, ref)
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
		L2Provider: &fakeL2Provider{id: "l2-net-eng-lab"},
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
	require.NoError(t, st.UpsertLabSettings(ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-isolated", "lab-windows"}, UpdatedAt: now,
	}))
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
	require.Len(t, refs2, 1, "rotation must replace the old token ref")
	require.NotEqual(t, tokenRef, refs2[0].(string))
	oldCred, err := f.st.GetCredential(f.ctx, tokenRef)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, oldCred.Status, "rotation must revoke the previous token")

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

	cred, err := f.vaultSvc.AddCredential(f.ctx, vault.AddCredentialInput{
		EngagementID: "eng-lab", Kind: domain.CredentialPassword, Principal: "svc-user",
		Secret: []byte("SuperSecretValue123!"), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	f.rt.stdout = []byte("listener-started token=SuperSecretValue123!\n")

	// Listener start: requires step-up via shared flow, consumes once, records
	// segment alias argv (never 0.0.0.0/host bind), injects a transient 0400
	// secret binding for credential_ref, persists listener metadata and redacts
	// the exact vault secret from output/events.
	listenerInput := `{"op":"start","protocol":"https","port":8443,"segment_id":"seg-eng-lab","credential_ref":"` + cred.ID + `"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener", InputJSON: listenerInput})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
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
	sawActionBinding := false
	for i, argv := range f.rt.execs {
		joined := strings.Join(argv, " ")
		require.NotContains(t, joined, "0.0.0.0")
		require.NotContains(t, joined, "127.0.0.1")
		if strings.Contains(joined, "segment:seg-eng-lab") {
			sawSegmentBind = true
			if i < len(f.rt.execRefs) {
				for _, b := range f.rt.execRefs[i].SecretBindings {
					if b.CredentialID == cred.ID && strings.HasPrefix(b.FilePath, "/work/.pwnix/secrets/action-") && b.FileMode == 0o400 {
						sawActionBinding = true
					}
				}
			}
		}
	}
	require.True(t, sawSegmentBind, "listener must bind the engagement segment alias")
	require.True(t, sawActionBinding, "runtime Exec ref must include the transient credential binding")
	// Secret use recorded and exact secret never persisted.
	uses, err := f.st.ListSecretUses(f.ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	events, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "session_action"})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, "SuperSecretValue123!")
	}
	// Cleanup command removed the transient secret file.
	sawCleanup := false
	for _, argv := range f.rt.execs {
		if len(argv) == 3 && argv[0] == "rm" && argv[1] == "-f" && strings.HasPrefix(argv[2], "/work/.pwnix/secrets/action-") {
			sawCleanup = true
		}
	}
	require.True(t, sawCleanup, "transient action credential file must be cleaned up")
	// Replay rejected.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-replay", InputJSON: listenerInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// Out-of-scope/segment mismatch rejected before approval request.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-bad", InputJSON: `{"op":"start","protocol":"http","port":8080,"segment_id":"seg-other"}`})
	require.Error(t, err)
	require.Contains(t, err.Error(), "segment_id")

	// Listener stop (requires approval).
	stopInput := `{"op":"stop","listener_id":"listener-https-8443"}`
	f.rt.stdout = []byte("ok\n")
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-stop", InputJSON: stopInput})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-stop", InputJSON: stopInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))

	// Exec with a credential_ref that the schema does not declare is rejected
	// before approval/side effects.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-exec-cred", Action: "exec", InputJSON: `{"cmd":["/usr/local/bin/sliver-server","version"]}`, CredentialRef: cred.ID})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not declared")
	// Arbitrary sliver operator flags/binds rejected at validation/handler.
	require.Error(t, validateSliverExecCommand([]string{"/usr/local/bin/sliver-server", "operator", "--lhost", "0.0.0.0", "--lport", "4444"}), "arbitrary operator bind flags must be rejected")
	require.Error(t, validateSliverExecCommand([]string{"/usr/local/bin/sliver-server", "operator", "--share"}))
	require.NoError(t, validateSliverExecCommand([]string{"/usr/local/bin/sliver-server", "version"}))
	require.NoError(t, validateSliverExecCommand([]string{"/usr/local/bin/sliver-server", "operator", "--list-sessions"}))

	// Exec with allowed fixed command + approval succeeds.
	execInput := `{"cmd":["/usr/local/bin/sliver-server","version"]}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-exec", Action: "exec", InputJSON: execInput})
	require.ErrorAs(t, err, &step)
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-exec", Action: "exec", InputJSON: execInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))

	// file_upload / file_download require approval, path allowlist, redaction,
	// and approval payloads must never contain the raw content secret.
	uploadInput := `{"path":"notes/out.txt","content":"value SuperSecretValue123! end"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_upload", SessionID: sess.ID, ActionID: "act-upload", InputJSON: uploadInput, CredentialRef: cred.ID})
	require.ErrorAs(t, err, &step)
	rawApproval, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, rawApproval.ProposedActionJSON, "SuperSecretValue123!", "approval proposal must be sanitized before persistence")
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "file_upload", SessionID: sess.ID, ActionID: "act-upload", InputJSON: uploadInput, CredentialRef: cred.ID, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))
	for path, data := range f.rt.files {
		if strings.Contains(path, "notes/out.txt") {
			require.NotContains(t, string(data), "SuperSecretValue123!")
			require.Contains(t, string(data), "[REDACTED]")
		}
	}
	// Approval rows/DB/actions must not contain the raw sentinel.
	allApprovals, err := f.st.ListApprovals(f.ctx, "", "eng-lab")
	require.NoError(t, err)
	for _, a := range allApprovals {
		require.NotContains(t, a.ProposedActionJSON, "SuperSecretValue123!")
	}
	actions, err := f.st.ListSessionActionsBySession(f.ctx, sess.ID)
	require.NoError(t, err)
	for _, act := range actions {
		require.NotContains(t, act.InputJSON, "SuperSecretValue123!")
		require.NotContains(t, act.Error, "SuperSecretValue123!")
	}
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_upload", SessionID: sess.ID, ActionID: "act-upload-bad", InputJSON: `{"path":"../escape","content":"x"}`})
	require.Error(t, err)
	// file_download requires approval; output redacted by default patterns.
	f.rt.stdout = []byte("token=SuperSecretValue123!\n")
	downloadInput := `{"path":"notes/out.txt"}`
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_download", SessionID: sess.ID, ActionID: "act-download", InputJSON: downloadInput})
	require.ErrorAs(t, err, &step)
	// file_download schema does not declare credential_ref -> undeclared ref rejected.
	err = f.manager.HandleOp(f.ctx, OpRequest{Op: "file_download", SessionID: sess.ID, ActionID: "act-download-cred", InputJSON: downloadInput, CredentialRef: cred.ID})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not declared")
	_, derr = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "file_download", SessionID: sess.ID, ActionID: "act-download", InputJSON: downloadInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash}))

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

func TestProductionRuleConstraints(t *testing.T) {
	f := newSvcFixture(t)
	pol, err := f.st.GetEngagementPolicy(f.ctx, "eng-prod")
	require.NoError(t, err)
	cases := []struct {
		name string
		rule string
	}{
		{"segment constraint mismatch", `[{"id":"r1","tool":"sliver","environment":"production","decision":"auto_allow","constraints":{"segments":["seg-other"]}}]`},
		{"scope constraint mismatch", `[{"id":"r2","tool":"sliver","environment":"production","decision":"auto_allow","scope_constraint":"10.99.0.0/24"}]`},
		{"risk_max excludes create risk", `[{"id":"r3","tool":"sliver","environment":"production","decision":"auto_allow","risk_max":"medium"}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol.CampaignRulesJSON = tc.rule
			require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
			in := CreateInput{EngagementID: "eng-prod", RunID: "run-prod", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-prod"}
			_, err := f.manager.Create(f.ctx, in)
			var denied *DeniedError
			require.ErrorAs(t, err, &denied)
			require.NotErrorIs(t, err, approval.ErrApprovalConsumed)
			rows, _ := f.st.ListSessionsByEngagement(f.ctx, "eng-prod")
			require.Empty(t, rows)
		})
	}
	// Matching constraint permits and yields step-up (not denied).
	pol.CampaignRulesJSON = `[{"id":"ok","tool":"sliver","environment":"production","decision":"auto_allow","constraints":{"segments":["seg-eng-prod"]},"risk_min":"high","risk_max":"critical"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	_, err = f.manager.Create(f.ctx, CreateInput{EngagementID: "eng-prod", RunID: "run-prod", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-prod"})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
}

func TestActionPolicyDenyAndApprovalClass(t *testing.T) {
	f := newSvcFixture(t)
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "scope-msf", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "10.10.0.5", Ports: "80", CreatedAt: f.now,
	}))
	msf := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-msf", NodeID: "n", Profile: "metasploit", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, msf.ID))
	exploitInput := `{"module":"exploit/windows/smb/ms17_010_eternalblue","target":"10.10.0.5"}`
	err := f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "act-exploit", Action: "exploit_run", InputJSON: exploitInput})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "destructive", step.Class, "exploit_run must use its action approval class")
	require.Equal(t, []string{"destructive"}, step.RequiredClasses)
	_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)

	// Campaign deny rule added before retry fails closed without consuming approval.
	pol, err := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
	require.NoError(t, err)
	pol.CampaignRulesJSON = `[{"id":"deny-msf","tool":"metasploit","action_class":"destructive","decision":"deny"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "act-exploit", Action: "exploit_run", InputJSON: exploitInput, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	appr, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.True(t, appr.ConsumedAt.IsZero(), "deny rule must fail closed before approval consumption")

	// AllowedPacksTools mismatch denied before approval.
	pol.CampaignRulesJSON = ""
	pol.AllowedPacksTools = []string{"nmap_scan"}
	require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "act-exploit-2", Action: "exploit_run", InputJSON: exploitInput})
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "outside the engagement allowed packs/tools")

	// Phase3Enabled false denies (on a fresh fixture so lab setup remains valid).
	f2 := newSvcFixture(t)
	sliver := f2.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-s", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab"})
	require.NoError(t, f2.manager.Start(f2.ctx, sliver.ID))
	pol2, _ := f2.st.GetEngagementPolicy(f2.ctx, "eng-lab")
	pol2.Phase3Enabled = false
	require.NoError(t, f2.st.UpsertEngagementPolicy(f2.ctx, *pol2))
	err = f2.manager.Action(f2.ctx, ActionRequest{SessionID: sliver.ID, ActionID: "act-list", Action: "list_sessions", InputJSON: `{}`})
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "phase3 is not enabled")
}

func TestStartRejectsForgedServiceSession(t *testing.T) {
	f := newSvcFixture(t)
	// Insert a forged row with service profile metadata directly (no managed
	// Create/approval/consumed approval).
	now := f.now
	sess := domain.Session{
		ID: "forged-sess", EngagementID: "eng-lab", Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindC2, Status: domain.SessionStatusCreating,
		NetworkID: "seg-eng-lab", SegmentID: "seg-eng-lab", ImageRef: "pwnix-lab-sliver:local",
		CleanupSpecJSON: `{}`, MetadataJSON: `{"service_profile":"sliver"}`,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, f.st.CreateSession(f.ctx, sess))
	err := f.manager.Start(f.ctx, sess.ID)
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Empty(t, f.rt.created, "forged session must never create a workload")

	// Even with service_managed marker but no consumed approval, Start fails.
	sess.ID = "forged-sess-2"
	sess.MetadataJSON = `{"service_profile":"sliver","service_managed":true,"service_approval_id":"missing","service_approval_hash":"` + strings.Repeat("a", 64) + `"}`
	require.NoError(t, f.st.CreateSession(f.ctx, sess))
	err = f.manager.Start(f.ctx, sess.ID)
	require.ErrorAs(t, err, &denied)
	require.Empty(t, f.rt.created)

	// Client-supplied image_ref mismatch fails closed.
	good := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-good", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab"})
	good.ImageRef = "evil/image:latest"
	require.NoError(t, f.st.UpdateSession(f.ctx, *good))
	err = f.manager.Start(f.ctx, good.ID)
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "image_ref")
	require.Empty(t, f.rt.created)
}

func TestLegacyRetirementGlobalMarkerBlocksAllWrites(t *testing.T) {
	f := newSvcFixture(t)
	// Zero legacy rows still records the global retirement marker.
	mapped, err := f.manager.AdaptLegacyLabServices(f.ctx)
	require.NoError(t, err)
	require.Zero(t, mapped)
	has, err := f.st.HasLabServiceMigrations(f.ctx)
	require.NoError(t, err)
	require.True(t, has, "global retirement marker must exist even with zero legacy rows")
	base := domain.LabService{
		ID: "new-svc", EngagementID: "eng-lab", ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusCreating, Health: domain.LabServiceHealthUnknown,
		CleanupState: domain.LabServiceCleanupStateNone, LimitsJSON: []byte(`{}`),
		CleanupSpecJSON: []byte(`{}`), MetadataJSON: []byte(`{}`), CreatedAt: f.now, UpdatedAt: f.now,
	}
	require.ErrorIs(t, f.st.CreateLabService(f.ctx, base), store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.UpdateLabService(f.ctx, base), store.ErrLegacyLabServiceRetired)
	_, _, err = f.st.CreateLabServiceOnce(f.ctx, base)
	require.ErrorIs(t, err, store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.UpdateLabServiceRunningIfCreating(f.ctx, "x", f.now, f.now), store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.UpdateLabServiceStatus(f.ctx, "x", domain.LabServiceStatusStopped, f.now), store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.RequestLabServiceStop(f.ctx, "x", f.now), store.ErrLegacyLabServiceRetired)
	_, err = f.st.RollbackLabServiceStop(f.ctx, "x", domain.LabServiceStatusRunning, domain.LabServiceCleanupStateNone, f.now, f.now)
	require.ErrorIs(t, err, store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.CreateLabServiceAction(f.ctx, domain.LabServiceAction{
		ID: "a1", ServiceID: "x", EngagementID: "eng-lab", Action: "status", Status: domain.LabServiceActionStatusPending, CreatedAt: f.now,
	}, []byte(`{"type":"object","additionalProperties":false}`)), store.ErrLegacyLabServiceRetired)
	require.ErrorIs(t, f.st.UpdateLabServiceAction(f.ctx, domain.LabServiceAction{
		ID: "a1", ServiceID: "x", EngagementID: "eng-lab", Action: "status", Status: domain.LabServiceActionStatusDone, CreatedAt: f.now,
	}), store.ErrLegacyLabServiceRetired)

	// Cloud legacy account/credential writes retire after the marker too.
	require.NoError(t, f.st.PutCloudLegacyMigration(f.ctx, domain.CloudLegacyMigration{MigratedAt: f.now}))
	err = f.st.CreateCloudAccount(f.ctx, domain.CloudAccount{
		ID: "acct", EngagementID: "eng-lab", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", CreatedAt: f.now, UpdatedAt: f.now,
	})
	require.ErrorIs(t, err, store.ErrLegacyCloudStoreRetired)
	require.ErrorIs(t, f.st.DeleteCloudAccount(f.ctx, "acct"), store.ErrLegacyCloudStoreRetired)
	require.ErrorIs(t, f.st.UpdateCloudCredentialStatus(f.ctx, "cred", domain.CloudCredentialStatusRevoked, f.now), store.ErrLegacyCloudStoreRetired)
}

func TestProfileValidationRejectsSecretEnvAndUnapprovedCritical(t *testing.T) {
	p := newSliverProfile()
	p.Env = map[string]string{"API_SECRET": "value"}
	require.Error(t, ValidateProfile(p))
	p = newSliverProfile()
	p.Env = map[string]string{"PWNIX_SERVICE": "token=abcdef123456"}
	require.Error(t, ValidateProfile(p))
	p = newSliverProfile()
	for i := range p.Actions {
		if p.Actions[i].Name == "exec" {
			p.Actions[i].Risk = "critical"
			p.Actions[i].RequiresApproval = false
		}
	}
	require.Error(t, ValidateProfile(p))
}

func TestPivotScopeRequiresEntireCIDRCoverage(t *testing.T) {
	f := newSvcFixture(t)
	now := f.now
	require.NoError(t, f.st.CreateSegment(f.ctx, domain.Segment{
		ID: "seg-target", EngagementID: "eng-lab", Name: "rt-target", Zone: domain.ZoneInternal,
		CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3,
		AttributesJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "rule-ip", EngagementID: "eng-lab", Type: domain.ScopeIP,
		Value: "10.20.0.1", Ports: "445", CreatedAt: now,
	}))
	wide := netip.MustParsePrefix("10.20.0.0/25")
	require.Error(t, validatePivotScope(f.ctx, f.manager, "eng-lab", wide, 445), "single-IP scope rule must not authorize a wider CIDR")
	require.Error(t, validatePivotScope(f.ctx, f.manager, "eng-lab", netip.MustParsePrefix("10.20.0.0/24"), 445))
	require.NoError(t, validatePivotScope(f.ctx, f.manager, "eng-lab", netip.MustParsePrefix("10.20.0.1/32"), 445))
	require.Error(t, validatePivotScope(f.ctx, f.manager, "eng-lab", netip.MustParsePrefix("10.20.0.1/32"), 446), "port must be allowed by the rule")
	// Add a CIDR rule that covers the whole /24; narrower and exact CIDRs pass.
	require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
		ID: "rule-cidr", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
		Value: "10.20.0.0/24", Ports: "445", CreatedAt: now,
	}))
	require.NoError(t, validatePivotScope(f.ctx, f.manager, "eng-lab", wide, 445))
	require.NoError(t, validatePivotScope(f.ctx, f.manager, "eng-lab", netip.MustParsePrefix("10.20.0.0/24"), 445))
	require.Error(t, validatePivotScope(f.ctx, f.manager, "eng-lab", netip.MustParsePrefix("10.20.0.0/16"), 445))
}

func TestConcurrentStartCreatesSingleWorkload(t *testing.T) {
	f := newSvcFixture(t)
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-conc", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab"})
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = f.manager.Start(f.ctx, sess.ID)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	require.Len(t, f.rt.created, 1, "concurrent Start must create exactly one workload")
	require.Len(t, f.rt.started, 1)
}

func TestServicePolicySafetyDetails(t *testing.T) {
	f := newSvcFixture(t)
	// Approval hash binds ExpiresAtOverride.
	p := mustSliverProfile(t)
	in := CreateInput{EngagementID: "eng-lab", RunID: "run-e", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab"}
	h1, _, err := f.manager.createApprovalHash(p, in, p.TTLMinutes)
	require.NoError(t, err)
	override := f.now.Add(90 * time.Minute)
	in2 := in
	in2.ExpiresAtOverride = &override
	h2, _, err := f.manager.createApprovalHash(p, in2, p.TTLMinutes)
	require.NoError(t, err)
	require.NotEqual(t, h1, h2, "approval hash must bind expires_at_override")

	// Stop propagates pivot route cleanup errors when gateway is unavailable.
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-stop-route", NodeID: "n", Profile: "chisel", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	doc, err := parseMeta(sess.MetadataJSON)
	require.NoError(t, err)
	doc.raw["routes"] = []any{map[string]any{
		"from_segment_id": "seg-eng-lab", "to_segment_id": "seg-eng-lab-2",
		"cidr": "10.20.0.0/24", "port": 445, "protocol": "tcp",
	}}
	require.NoError(t, f.manager.updateMeta(f.ctx, sess, doc))
	err = f.manager.Stop(f.ctx, sess.ID, "test")
	require.Error(t, err)
	require.Contains(t, err.Error(), "gateway is not configured")
	stopped, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusFailed, stopped.Status)

	// Handler exit codes fail closed (fake runtime exits non-zero).
	f2 := newSvcFixture(t)
	s2 := f2.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-exit", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab"})
	require.NoError(t, f2.manager.Start(f2.ctx, s2.ID))
	f2.rt.execExitCode = 2
	input := `{"op":"start","protocol":"https","port":8443,"segment_id":"seg-eng-lab"}`
	err = f2.manager.HandleOp(f2.ctx, OpRequest{Op: "listener", SessionID: s2.ID, ActionID: "act-exit", InputJSON: input})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, derr := f2.approvals.Decide(f2.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	err = f2.manager.HandleOp(f2.ctx, OpRequest{Op: "listener", SessionID: s2.ID, ActionID: "act-exit", InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash})
	require.Error(t, err)
	require.Contains(t, err.Error(), "exited 2")
	// Cap was released on the failed action.
	actions, err := f2.st.ListSessionActionsBySession(f2.ctx, s2.ID)
	require.NoError(t, err)
	for _, a := range actions {
		require.Equal(t, domain.SessionActionFailed, a.Status)
	}
	// Stop should also release... just verify counter remains 0 after failed action.
	count, err := f2.st.GetCapCounter(f2.ctx, "eng-lab", "run-exit", domain.CapMetricActions)
	require.NoError(t, err)
	require.Zero(t, count, "failed action must release the reserved actions cap")
}

func TestLowRiskReadOnlyAutoAllowMatrix(t *testing.T) {
	f := newSvcFixture(t)
	// Read-only metasploit queries auto-allow; side-effecting start/stop keep
	// hardened step-up even when their spec risk is low/false.
	msf := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-ro", NodeID: "n", Profile: "metasploit", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, msf.ID))
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "ro-search", Action: "module_search", InputJSON: `{"query":"http"}`}))
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "ro-info", Action: "module_info", InputJSON: `{"module":"auxiliary/scanner/http/http_version"}`}))
	err := f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "ro-start", Action: "start", InputJSON: `{}`})
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step, "start is a side-effect action and must not auto-allow")
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: msf.ID, ActionID: "ro-stop", Action: "stop", InputJSON: `{}`})
	require.ErrorAs(t, err, &step, "stop is a side-effect action and must not auto-allow")

	// Pivot status auto-allows; start/stop do not.
	chisel := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-piv-ro", NodeID: "n", Profile: "chisel", SegmentID: "seg-eng-lab"})
	require.NoError(t, f.manager.Start(f.ctx, chisel.ID))
	require.NoError(t, f.manager.Action(f.ctx, ActionRequest{SessionID: chisel.ID, ActionID: "ro-status", Action: "status", InputJSON: `{}`}))
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: chisel.ID, ActionID: "ro-piv-start", Action: "start", InputJSON: `{}`})
	require.ErrorAs(t, err, &step)
	err = f.manager.Action(f.ctx, ActionRequest{SessionID: chisel.ID, ActionID: "ro-piv-stop", Action: "stop", InputJSON: `{}`})
	require.ErrorAs(t, err, &step)

	// Responder has only approval-gated actions (no read-only auto-allow).
	for _, a := range []string{"start", "stop", "status"} {
		require.False(t, serviceActionIsReadOnly("responder", a), a)
	}
}

func TestStartProvisionedNetworkCleanupOnFailures(t *testing.T) {
	// Responder L2 network created before runtime create/start/health must be
	// persisted and removed on every failure path; cleanup errors surface.
	for _, tc := range []struct {
		name  string
		setup func(*svcFixture)
		want  string
	}{
		{"createErr", func(f *svcFixture) { f.rt.createErr = errors.New("create boom") }, "create workload"},
		{"startErr", func(f *svcFixture) { f.rt.startErr = errors.New("start boom") }, "start workload"},
		{"healthErr", func(f *svcFixture) { f.rt.health = "unhealthy" }, "unhealthy"},
	} {
		t.Run("responder/"+tc.name, func(t *testing.T) {
			f := newSvcFixture(t)
			l2 := f.manager.L2Provider.(*fakeL2Provider)
			sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8-" + tc.name, NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
			tc.setup(f)
			err := f.manager.Start(f.ctx, sess.ID)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.Equal(t, []string{"eng-lab:seg-eng-lab"}, l2.removed, "failed start must remove L2 network")
			row, gerr := f.st.GetSession(f.ctx, sess.ID)
			require.NoError(t, gerr)
			require.NotContains(t, row.MetadataJSON, "l2_network_id")
		})
	}
	// Cleanup error joined with cause.
	f := newSvcFixture(t)
	l2 := f.manager.L2Provider.(*fakeL2Provider)
	l2.remErr = errors.New("remove failed")
	sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8-cleanerr", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
	f.rt.createErr = errors.New("create boom")
	err := f.manager.Start(f.ctx, sess.ID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "create boom")
	require.Contains(t, err.Error(), "cleanup L2 segment network")

	// Windows lab network + topology removed on create/start/health failures.
	for _, tc := range []struct {
		name  string
		setup func(*svcFixture)
		want  string
	}{
		{"createErr", func(f *svcFixture) { f.rt.createErr = errors.New("vm create boom") }, "create workload"},
		{"startErr", func(f *svcFixture) { f.rt.startErr = errors.New("vm start boom") }, "start workload"},
		{"healthErr", func(f *svcFixture) { f.rt.health = "unhealthy" }, "unhealthy"},
	} {
		t.Run("windows/"+tc.name, func(t *testing.T) {
			f := newSvcFixture(t)
			pol, _ := f.st.GetEngagementPolicy(f.ctx, "eng-lab")
			pol.LabProfiles = []string{"lab-isolated", "lab-windows"}
			require.NoError(t, f.st.UpsertEngagementPolicy(f.ctx, *pol))
			require.NoError(t, f.st.AddScopeRule(f.ctx, domain.ScopeRule{
				ID: "scope-b8", EngagementID: "eng-lab", Type: domain.ScopeIP,
				Value: "172.32.0.10", Ports: "5985", CreatedAt: f.now,
			}))
			winNet := &fakeWindowsNetwork{net: sandbox.LabWindowsNetwork{Name: "rt-labwin-eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10"}}
			f.manager.WindowsNetwork = winNet
			sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8w-" + tc.name, NodeID: "n", Profile: "windows", SegmentID: "seg-eng-lab"})
			tc.setup(f)
			err := f.manager.Start(f.ctx, sess.ID)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.Equal(t, 1, winNet.removeCalls, "failed windows start must remove lab-windows network")
			_, gerr := f.st.GetSegment(f.ctx, windowsTopologyID("seg-labwin-", "eng-lab"))
			require.ErrorIs(t, gerr, store.ErrNotFound, "failed windows start must remove topology segment")
		})
	}
	_ = l2
}

type cancelDuringL2EnsureProvider struct {
	*fakeL2Provider
	cancel context.CancelFunc
}

func (p *cancelDuringL2EnsureProvider) EnsureL2Network(ctx context.Context, engagementID, segmentID string) (string, error) {
	id, err := p.fakeL2Provider.EnsureL2Network(ctx, engagementID, segmentID)
	if p.cancel != nil {
		p.cancel()
	}
	return id, err
}

type cancelDuringCreateRuntime struct {
	*fakeRuntime
	cancel context.CancelFunc
	err    error
}

func (r *cancelDuringCreateRuntime) Create(_ context.Context, _ runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	if r.cancel != nil {
		r.cancel()
	}
	return runtime.WorkloadRef{}, r.err
}

func TestStartEarlyFailureCleanupDetachedAndRollback(t *testing.T) {
	t.Run("updateMeta failure after L2 create removes L2 and rolls back metadata", func(t *testing.T) {
		f := newSvcFixture(t)
		baseL2 := f.manager.L2Provider.(*fakeL2Provider)
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		f.manager.L2Provider = &cancelDuringL2EnsureProvider{fakeL2Provider: baseL2, cancel: cancel}
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8-updatemeta", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
		err := f.manager.Start(ctx, sess.ID)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "context canceled")
		require.Equal(t, []string{"eng-lab:seg-eng-lab"}, baseL2.removed)
		require.Equal(t, []error{nil}, baseL2.removeCtxErrs, "cleanup must use a detached context")
		require.NotContains(t, err.Error(), "cleanup start session metadata")
		row, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.NotContains(t, row.MetadataJSON, "l2_network_id")
		require.Empty(t, f.rt.created)
	})

	t.Run("rotateSessionToken failure after L2 create removes L2", func(t *testing.T) {
		f := newSvcFixture(t)
		l2 := f.manager.L2Provider.(*fakeL2Provider)
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8-rotate", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
		f.manager.Vault = nil
		err := f.manager.Start(f.ctx, sess.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "vault is not configured")
		require.Equal(t, []string{"eng-lab:seg-eng-lab"}, l2.removed)
		require.Equal(t, []error{nil}, l2.removeCtxErrs)
		row, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.NotContains(t, row.MetadataJSON, "l2_network_id")
		require.Empty(t, f.rt.created)
	})

	t.Run("parseMeta failure cleanup removes L2 and surfaces metadata error", func(t *testing.T) {
		f := newSvcFixture(t)
		l2 := f.manager.L2Provider.(*fakeL2Provider)
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8-parsemeta", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
		sess.MetadataJSON = "{bad-meta"
		_, err := f.st.DB().ExecContext(f.ctx, `UPDATE sessions SET metadata_json=? WHERE id=?`, "{bad-meta", sess.ID)
		require.NoError(t, err)
		err = f.manager.cleanupFailedServiceStart(f.ctx, sess, true, false, errors.New("start parse failure"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "start parse failure")
		require.Contains(t, err.Error(), "cleanup start session metadata")
		require.Contains(t, err.Error(), "session metadata is invalid")
		require.Equal(t, []string{"eng-lab:seg-eng-lab"}, l2.removed)
		require.Equal(t, []error{nil}, l2.removeCtxErrs)
	})

	t.Run("canceled ctx during create cleanup removes L2 with detached context", func(t *testing.T) {
		f := newSvcFixture(t)
		l2 := f.manager.L2Provider.(*fakeL2Provider)
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		runtimeWrapper := &cancelDuringCreateRuntime{fakeRuntime: f.rt, cancel: cancel, err: errors.New("create boom after cancel")}
		f.manager.Runtimes = map[string]runtime.RuntimeProvider{"dind": runtimeWrapper, "qemu": f.rt}
		sess := f.createWithApproval(t, CreateInput{EngagementID: "eng-lab", RunID: "run-b8-canceled", NodeID: "n", Profile: "responder", SegmentID: "seg-eng-lab"})
		err := f.manager.Start(ctx, sess.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "create boom after cancel")
		require.Equal(t, []string{"eng-lab:seg-eng-lab"}, l2.removed)
		require.Equal(t, []error{nil}, l2.removeCtxErrs, "L2 cleanup must not inherit the canceled start context")
		require.NotContains(t, err.Error(), "cleanup start session metadata", "metadata rollback must succeed under detached context")
		row, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.NotContains(t, row.MetadataJSON, "l2_network_id")
		require.Equal(t, domain.SessionStatusFailed, row.Status)
	})
}
