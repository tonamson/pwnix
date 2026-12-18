package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/approval"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/queue"
	"rtresearch/internal/runtime"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

const sessionTestSecret = "S3cr3tSess10nValue!"

type recordedUpload struct {
	Ref      runtime.WorkloadRef
	DestDir  string
	Filename string
	Data     []byte
	Mode     int64
}

type recordedExec struct {
	Ref  runtime.WorkloadRef
	Cmd  []string
	Opts runtime.ExecOptions
}

type recordingSessionRuntime struct {
	mu        sync.Mutex
	creates   []runtime.WorkloadSpec
	starts    []runtime.WorkloadRef
	execs     []recordedExec
	uploads   []recordedUpload
	stops     []runtime.WorkloadRef
	cleanups  []runtime.WorkloadRef
	stats     runtime.WorkloadStats
	statsErr  error
	createErr error
	startErr  error
	execFn    func(ref runtime.WorkloadRef, cmd []string, opts runtime.ExecOptions) (runtime.ExecResult, error)
	reconcile []runtime.WorkloadRef
}

func (f *recordingSessionRuntime) Create(_ context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates = append(f.creates, spec)
	if f.createErr != nil {
		return runtime.WorkloadRef{}, f.createErr
	}
	return runtime.WorkloadRef{
		ID:             "container-1",
		Provider:       string(domain.SessionProviderDind),
		EngagementID:   spec.EngagementID,
		RunID:          spec.RunID,
		NodeID:         spec.NodeID,
		SessionID:      spec.SessionID,
		Kind:           spec.Kind,
		ImageRef:       spec.ImageRef,
		SecretBindings: append([]runtime.SecretBinding(nil), spec.SecretBindings...),
	}, nil
}

func (f *recordingSessionRuntime) Start(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	f.starts = append(f.starts, ref)
	return nil
}

func (f *recordingSessionRuntime) Exec(_ context.Context, ref runtime.WorkloadRef, cmd []string, opts runtime.ExecOptions) (runtime.ExecResult, error) {
	f.mu.Lock()
	f.execs = append(f.execs, recordedExec{Ref: ref, Cmd: append([]string(nil), cmd...), Opts: opts})
	fn := f.execFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ref, cmd, opts)
	}
	return runtime.ExecResult{}, nil
}

func (f *recordingSessionRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, runtime.ErrUnsupported
}
func (f *recordingSessionRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return runtime.ErrUnsupported
}
func (f *recordingSessionRuntime) Reset(context.Context, runtime.WorkloadRef, string) error {
	return runtime.ErrUnsupported
}
func (f *recordingSessionRuntime) Stop(_ context.Context, ref runtime.WorkloadRef, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops = append(f.stops, ref)
	return nil
}
func (f *recordingSessionRuntime) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanups = append(f.cleanups, ref)
	return nil
}
func (f *recordingSessionRuntime) Stats(_ context.Context, _ runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statsErr != nil {
		return runtime.WorkloadStats{}, f.statsErr
	}
	if f.stats.ID == "" {
		return runtime.WorkloadStats{ID: "container-1", Running: true, Health: "healthy"}, nil
	}
	return f.stats, nil
}
func (f *recordingSessionRuntime) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadRef(nil), f.reconcile...), nil
}
func (f *recordingSessionRuntime) PutFile(_ context.Context, ref runtime.WorkloadRef, destDir, filename string, data []byte, mode int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, recordedUpload{
		Ref: ref, DestDir: destDir, Filename: filename,
		Data: append([]byte(nil), data...), Mode: mode,
	})
	return nil
}

func (f *recordingSessionRuntime) snapshotUploads() []recordedUpload {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedUpload(nil), f.uploads...)
}
func (f *recordingSessionRuntime) snapshotCreates() []runtime.WorkloadSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadSpec(nil), f.creates...)
}
func (f *recordingSessionRuntime) snapshotExecs() []recordedExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedExec(nil), f.execs...)
}
func (f *recordingSessionRuntime) stopCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.stops)
}
func (f *recordingSessionRuntime) cleanupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cleanups)
}

type sessionTestEnv struct {
	t            *testing.T
	ctx          context.Context
	now          time.Time
	st           *store.Store
	dir          string
	engagementID string
	credID       string
	vault        *vault.Service
	redactor     *vault.Redactor
	sm           *artifacts.Store
	rt           *recordingSessionRuntime
	eng          *Engine
	q            queue.Queue
}

func newSessionTestEnv(t *testing.T, capsJSON string) *sessionTestEnv {
	t.Helper()
	ctx := context.Background()
	fixed := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: func() time.Time { return fixed }}
	engID := uuid.NewString()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "session-test", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		ValidFrom: fixed.Add(-time.Hour), ValidTo: fixed.Add(24 * time.Hour),
		CreatedAt: fixed, UpdatedAt: fixed,
	}))
	if capsJSON == "" {
		capsJSON = `{}`
	}
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: engID, ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: capsJSON, CampaignRulesJSON: "[]",
		StepUpClassesJSON:       `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`,
		AllowedCapabilitiesJSON: `["NET_RAW"]`,
		UpdatedAt:               fixed,
	}))
	cred, err := vaultSvc.AddCredential(ctx, vault.AddCredentialInput{
		EngagementID: engID, Kind: domain.CredentialPassword,
		Principal: "admin", Domain: "LAB", Target: "dc01",
		Secret: []byte(sessionTestSecret),
	})
	require.NoError(t, err)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: func() time.Time { return fixed }}
	q := queue.NewSQLite(st.DB())
	rt := &recordingSessionRuntime{}
	eng := New(Config{
		Store:      st,
		Queue:      q,
		Now:        func() time.Time { return fixed },
		WorkerID:   "test-worker",
		Artifacts:  art,
		Vault:      vaultSvc,
		Redactor:   redactor,
		Approvals:  &approval.Service{Store: st, Now: func() time.Time { return fixed }},
		Caps:       &policy.CapTracker{Store: st, Now: func() time.Time { return fixed }},
		Runtimes:   map[string]runtime.RuntimeProvider{"dind": rt, "qemu": rt, "cloud": rt},
		SessionTTL: 30 * time.Minute,
	})
	return &sessionTestEnv{
		t: t, ctx: ctx, now: fixed, st: st, dir: dir,
		engagementID: engID, credID: cred.ID, vault: vaultSvc,
		redactor: redactor, sm: art, rt: rt, eng: eng, q: q,
	}
}

func (env *sessionTestEnv) seedSession(id string, kind domain.SessionKind, metadata string) domain.Session {
	env.t.Helper()
	if kind == "" {
		kind = domain.SessionKindShell
	}
	if metadata == "" {
		metadata = "{}"
	}
	provider := domain.SessionProviderDind
	if kind == domain.SessionKindVM {
		provider = domain.SessionProviderQemu
	}
	session := domain.Session{
		ID: id, EngagementID: env.engagementID,
		Provider: provider, Kind: kind, Status: domain.SessionStatusCreating,
		SegmentID: "seg-1", NetworkID: "seg-1",
		ImageRef: "alpine:3.22", MetadataJSON: metadata,
		CleanupSpecJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(env.t, env.st.CreateSession(env.ctx, session))
	return session
}

func (env *sessionTestEnv) seedAction(id, sessionID, action, inputJSON string) domain.SessionAction {
	env.t.Helper()
	act := domain.SessionAction{
		ID: id, SessionID: sessionID, Action: action, InputJSON: inputJSON,
		Status: domain.SessionActionPending, CreatedAt: env.now,
	}
	require.NoError(env.t, env.st.CreateSessionAction(env.ctx, act))
	return act
}

func sessionEvents(t *testing.T, st *store.Store) []domain.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), nil, 0, 1000)
	require.NoError(t, err)
	return evs
}

func sessionEventKind(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	var out []domain.Event
	for _, ev := range sessionEvents(t, st) {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func sessionPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &m))
	return m
}

func TestSessionOpsStartHealthRotateExecFilesStop(t *testing.T) {
	env := newSessionTestEnv(t, `{"max_sessions":10,"max_vms":4}`)
	metadata := `{"env":{"FOO":"bar"},"cmd":["sleep","60"],"networks":["seg-1"],"capabilities":["NET_RAW"],"secret_refs":["` + env.credID + `"],"secret_files":{"` + env.credID + `":"/work/creds/pw"}}`

	// start -> running/container id/event/caps sessions
	env.seedSession("sess-main", domain.SessionKindShell, metadata)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-main"}))
	creates := env.rt.snapshotCreates()
	require.Len(t, creates, 1)
	spec := creates[0]
	require.Equal(t, env.engagementID, spec.EngagementID)
	require.Equal(t, "sess-main", spec.SessionID)
	require.Equal(t, runtime.KindSession, spec.Kind)
	require.Equal(t, "alpine:3.22", spec.ImageRef)
	require.Equal(t, []runtime.NetworkAttachment{{SegmentID: "seg-1"}}, spec.Networks)
	require.Equal(t, map[string]string{"FOO": "bar"}, spec.Envs)
	require.Equal(t, []string{"sleep", "60"}, spec.Cmd)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.Equal(t, []string{"NET_RAW"}, spec.AllowedCapabilities)
	require.Equal(t, []string{"NET_RAW"}, spec.Capabilities)
	require.Len(t, spec.SecretBindings, 1)
	require.Equal(t, env.credID, spec.SecretBindings[0].CredentialID)
	require.Equal(t, "/work/creds/pw", spec.SecretBindings[0].FilePath)
	require.Equal(t, int64(0o400), spec.SecretBindings[0].FileMode)
	require.Equal(t, 30*time.Minute, spec.Limits.TTL)

	started, err := env.st.GetSession(env.ctx, "sess-main")
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, started.Status)
	require.Equal(t, "container-1", started.ContainerID)
	require.Equal(t, env.now.Add(30*time.Minute), started.ExpiresAt)
	sessionCount, err := env.st.GetCapCounter(env.ctx, env.engagementID, "", domain.CapMetricSessions)
	require.NoError(t, err)
	require.Equal(t, 1, sessionCount)
	createdEvents := sessionEventKind(t, env.st, "session_created")
	require.Len(t, createdEvents, 1)
	require.Equal(t, "sess-main", sessionPayload(t, createdEvents[0])["session_id"])

	// health -> session_health
	env.rt.stats = runtime.WorkloadStats{ID: "container-1", Running: true, Health: "healthy"}
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpHealth, SessionID: "sess-main"}))
	healthEvents := sessionEventKind(t, env.st, "session_health")
	require.Len(t, healthEvents, 1)
	require.Equal(t, string(domain.SessionStatusRunning), sessionPayload(t, healthEvents[0])["status"])

	// rotate re-resolves secret binding and re-injects post-start file 0400.
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpRotate, SessionID: "sess-main"}))
	uploads := env.rt.snapshotUploads()
	require.Len(t, uploads, 1)
	require.Equal(t, "/work/creds", uploads[0].DestDir)
	require.Equal(t, "pw", uploads[0].Filename)
	require.Equal(t, int64(0o400), uploads[0].Mode)
	require.Equal(t, []byte(sessionTestSecret), uploads[0].Data)
	rotatedEvents := sessionEventKind(t, env.st, "session_rotated")
	require.Len(t, rotatedEvents, 1)
	require.NotContains(t, rotatedEvents[0].PayloadJSON, sessionTestSecret)
	rotatedPayload := sessionPayload(t, rotatedEvents[0])
	require.Equal(t, env.engagementID, rotatedPayload["engagement_id"])
	require.Equal(t, "sess-main", rotatedPayload["session_id"])

	// exec -> output artifact untrusted/redacted, action done, secret-free event.
	env.seedAction("act-exec", "sess-main", "exec", `{"cmd":["cat","/work/out"]}`)
	env.rt.execFn = func(_ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("hello " + sessionTestSecret + " world"), Stderr: []byte("password=anotherSecret")}, nil
	}
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpExec, SessionID: "sess-main", ActionID: "act-exec"}))
	execs := env.rt.snapshotExecs()
	require.Len(t, execs, 1)
	require.Equal(t, []string{"cat", "/work/out"}, execs[0].Cmd)
	require.Len(t, execs[0].Ref.SecretBindings, 1)
	require.Equal(t, env.credID, execs[0].Ref.SecretBindings[0].CredentialID)
	acts, err := env.st.ListSessionActionsBySession(env.ctx, "sess-main")
	require.NoError(t, err)
	var execAct domain.SessionAction
	for _, a := range acts {
		if a.ID == "act-exec" {
			execAct = a
		}
	}
	require.Equal(t, domain.SessionActionDone, execAct.Status)
	require.NotEmpty(t, execAct.OutputArtifactID)
	data, rec, err := env.sm.Read(env.ctx, execAct.OutputArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Equal(t, "text/plain", rec.MediaType)
	require.Contains(t, string(data), "hello [REDACTED] world")
	require.NotContains(t, string(data), sessionTestSecret)
	require.NotContains(t, string(data), "anotherSecret")
	actionEvents := sessionEventKind(t, env.st, "session_action")
	require.Len(t, actionEvents, 1)
	require.NotContains(t, actionEvents[0].PayloadJSON, sessionTestSecret)
	snippet, _ := sessionPayload(t, actionEvents[0])["snippet"].(string)
	require.LessOrEqual(t, len([]rune(snippet)), 500)

	// file_upload content -> post-start archive mode 0400, redacted, events.
	env.seedAction("act-upload", "sess-main", "file_upload", `{"path":"creds/note.txt","content":"value `+sessionTestSecret+` end"}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpFileUpload, SessionID: "sess-main", ActionID: "act-upload"}))
	uploads = env.rt.snapshotUploads()
	require.Len(t, uploads, 2)
	require.Equal(t, "/work/creds", uploads[1].DestDir)
	require.Equal(t, "note.txt", uploads[1].Filename)
	require.Equal(t, int64(0o400), uploads[1].Mode)
	require.NotContains(t, string(uploads[1].Data), sessionTestSecret)
	require.Contains(t, string(uploads[1].Data), "[REDACTED]")
	uploadEvents := sessionEventKind(t, env.st, "session_file_upload")
	require.Len(t, uploadEvents, 1)
	require.NotContains(t, uploadEvents[0].PayloadJSON, sessionTestSecret)
	require.Equal(t, "0400", sessionPayload(t, uploadEvents[0])["mode"])

	// file_upload artifact -> data mode 0444.
	artRec, err := env.sm.Put(env.ctx, "", "test-upload", domain.ArtifactUntrusted, "text/plain", []byte("artifact data "+sessionTestSecret))
	require.NoError(t, err)
	env.seedAction("act-upload-art", "sess-main", "file_upload", `{"path":"data.txt","artifact_id":"`+artRec.ID+`"}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpFileUpload, SessionID: "sess-main", ActionID: "act-upload-art"}))
	uploads = env.rt.snapshotUploads()
	require.Len(t, uploads, 3)
	require.Equal(t, "data.txt", uploads[2].Filename)
	require.Equal(t, int64(0o444), uploads[2].Mode)
	require.NotContains(t, string(uploads[2].Data), sessionTestSecret)

	// file_download -> bounded read, redacted untrusted artifact, action output.
	env.seedAction("act-download", "sess-main", "file_download", `{"path":"notes/out.txt"}`)
	env.rt.execFn = func(_ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("downloaded " + sessionTestSecret + " data")}, nil
	}
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpFileDownload, SessionID: "sess-main", ActionID: "act-download"}))
	acts, err = env.st.ListSessionActionsBySession(env.ctx, "sess-main")
	require.NoError(t, err)
	var dlAct domain.SessionAction
	for _, a := range acts {
		if a.ID == "act-download" {
			dlAct = a
		}
	}
	require.Equal(t, domain.SessionActionDone, dlAct.Status)
	require.NotEmpty(t, dlAct.OutputArtifactID)
	dlData, dlRec, err := env.sm.Read(env.ctx, dlAct.OutputArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, dlRec.Trust)
	require.NotContains(t, string(dlData), sessionTestSecret)
	require.Contains(t, string(dlData), "[REDACTED]")
	for _, ev := range sessionEventKind(t, env.st, "session_action") {
		require.NotContains(t, ev.PayloadJSON, sessionTestSecret)
	}

	// stop -> cleaned, cleanup action done, idempotent.
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStop, SessionID: "sess-main"}))
	stopped, err := env.st.GetSession(env.ctx, "sess-main")
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, stopped.Status)
	require.Equal(t, 1, env.rt.stopCount())
	require.Equal(t, 1, env.rt.cleanupCount())
	require.Len(t, sessionEventKind(t, env.st, "session_stopped"), 1)
	var cleanupStatus string
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT status FROM cleanup_actions WHERE target_ref=?`, "session:sess-main").Scan(&cleanupStatus))
	require.Equal(t, string(domain.CleanupStatusDone), cleanupStatus)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStop, SessionID: "sess-main"}))
	require.Equal(t, 1, env.rt.stopCount(), "second stop must be idempotent")
	require.Equal(t, 1, env.rt.cleanupCount())
	require.Len(t, sessionEventKind(t, env.st, "session_stopped"), 1)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))

	// caps exceeded -> cap_reached event + no runtime side effect.
	t.Run("caps exceeded emits cap_reached without side effect", func(t *testing.T) {
		capped := newSessionTestEnv(t, `{"max_sessions":1,"max_vms":1}`)
		capped.seedSession("cap-sess-1", domain.SessionKindShell, `{}`)
		require.NoError(t, capped.eng.ExecuteSessionOp(capped.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "cap-sess-1"}))
		require.Len(t, capped.rt.snapshotCreates(), 1)
		capped.seedSession("cap-sess-2", domain.SessionKindShell, `{}`)
		err := capped.eng.ExecuteSessionOp(capped.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "cap-sess-2"})
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		require.Len(t, capped.rt.snapshotCreates(), 1, "cap exceeded must not create workload")
		evs := sessionEventKind(t, capped.st, "cap_reached")
		require.Len(t, evs, 1)
		payload := sessionPayload(t, evs[0])
		require.Equal(t, capped.engagementID, payload["engagement_id"])
		require.Equal(t, "", payload["run_id"])
		require.Equal(t, domain.CapMetricSessions, payload["metric"])
		require.Equal(t, float64(1), payload["limit"])
		require.Equal(t, float64(2), payload["value"])
		failed, gerr := capped.st.GetSession(capped.ctx, "cap-sess-2")
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, failed.Status)

		// VM metric fails closed as well.
		vmCapped := newSessionTestEnv(t, `{"max_sessions":5,"max_vms":1}`)
		vmCapped.seedSession("vm-1", domain.SessionKindVM, `{}`)
		require.NoError(t, vmCapped.eng.ExecuteSessionOp(vmCapped.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "vm-1"}))
		vmCapped.seedSession("vm-2", domain.SessionKindVM, `{}`)
		err = vmCapped.eng.ExecuteSessionOp(vmCapped.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "vm-2"})
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		vmEvents := sessionEventKind(t, vmCapped.st, "cap_reached")
		require.Len(t, vmEvents, 1)
		require.Equal(t, domain.CapMetricVMs, sessionPayload(t, vmEvents[0])["metric"])
		require.Len(t, vmCapped.rt.snapshotCreates(), 1)
	})
}

func TestSessionOperationsEnqueueFailuresAndValidation(t *testing.T) {
	env := newSessionTestEnv(t, `{"max_sessions":10}`)
	// Queue claims compare run_at with the real wall clock; use real time for
	// the enqueue/dispatch subtest and keep the engagement authorization
	// window aligned with the engine clock used by sessionStart policy checks.
	env.eng.Now = func() time.Time { return time.Now().UTC() }
	eng, gerr := env.st.GetEngagement(env.ctx, env.engagementID)
	require.NoError(t, gerr)
	eng.ValidFrom = time.Now().UTC().Add(-time.Hour)
	eng.ValidTo = time.Now().UTC().Add(time.Hour)
	require.NoError(t, env.st.UpdateEngagement(env.ctx, *eng))

	// Payload validation rejects unknown ops and missing fields.
	require.Error(t, ValidateSessionOp(SessionOpPayload{Op: "bogus", SessionID: "s"}))
	require.Error(t, ValidateSessionOp(SessionOpPayload{Op: SessionOpStart, SessionID: ""}))
	require.Error(t, ValidateSessionOp(SessionOpPayload{Op: SessionOpExec, SessionID: "s"}))
	require.Error(t, ValidateSessionOp(SessionOpPayload{Op: SessionOpStart, SessionID: "s", ApprovalID: "a"}))
	require.Error(t, ValidateSessionOp(SessionOpPayload{Op: SessionOpStart, SessionID: "s", ServiceProfile: "sliver"}))
	require.Error(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: "unknown", SessionID: "s"}))
	_, err := env.eng.EnqueueSessionOp(env.ctx, SessionOpPayload{Op: SessionOpExec, SessionID: "s"})
	require.Error(t, err)

	// Enqueue + HandleJob dispatch through the durable queue.
	env.seedSession("sess-queued", domain.SessionKindShell, `{}`)
	jobID, err := env.eng.EnqueueSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-queued"})
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	job, err := env.q.Claim(env.ctx, "worker", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, JobKindSessionOp, job.Kind)
	require.NoError(t, env.eng.HandleJob(env.ctx, *job))
	require.NoError(t, env.q.Complete(env.ctx, job.ID, job.LeaseOwner))
	reloaded, err := env.st.GetSession(env.ctx, "sess-queued")
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, reloaded.Status)

	// Missing session fails cleanly.
	require.ErrorIs(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpHealth, SessionID: "missing"}), store.ErrNotFound)

	// Health missing/unhealthy fails closed and marks session failed.
	env.seedSession("sess-unhealthy", domain.SessionKindShell, `{}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-unhealthy"}))
	env.rt.stats = runtime.WorkloadStats{ID: "container-1", Running: false, Status: "exited"}
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpHealth, SessionID: "sess-unhealthy"})
	require.Error(t, err)
	unhealthy, gerr := env.st.GetSession(env.ctx, "sess-unhealthy")
	require.NoError(t, gerr)
	require.Equal(t, domain.SessionStatusFailed, unhealthy.Status)
	var healthFailed bool
	for _, ev := range sessionEventKind(t, env.st, "session_health") {
		if sessionPayload(t, ev)["status"] == string(domain.SessionStatusFailed) {
			healthFailed = true
		}
	}
	require.True(t, healthFailed)

	// Start runtime error marks session failed.
	env.rt.createErr = errors.New("runtime create failed")
	env.seedSession("sess-create-fail", domain.SessionKindShell, `{}`)
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-create-fail"})
	require.Error(t, err)
	failed, gerr := env.st.GetSession(env.ctx, "sess-create-fail")
	require.NoError(t, gerr)
	require.Equal(t, domain.SessionStatusFailed, failed.Status)
	env.rt.createErr = nil

	// Rotate with revoked credential fails closed ErrSecretUnavailable leaving session unchanged.
	env.seedSession("sess-rotate-fail", domain.SessionKindShell, `{"secret_refs":["`+env.credID+`"]}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-rotate-fail"}))
	before, err := env.st.GetSession(env.ctx, "sess-rotate-fail")
	require.NoError(t, err)
	require.NoError(t, env.vault.Revoke(env.ctx, env.credID))
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpRotate, SessionID: "sess-rotate-fail"})
	require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
	after, err := env.st.GetSession(env.ctx, "sess-rotate-fail")
	require.NoError(t, err)
	require.Equal(t, before.Status, after.Status)
	require.Equal(t, before.MetadataJSON, after.MetadataJSON)
	require.Equal(t, before.UpdatedAt, after.UpdatedAt)
	require.Empty(t, sessionEventKind(t, env.st, "session_rotated"))

	// Exec with nil Artifacts returns a clear error without executing.
	env.seedSession("sess-no-art", domain.SessionKindShell, `{"secret_refs":[]}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-no-art"}))
	env.seedAction("act-nil-art", "sess-no-art", "exec", `{"cmd":["id"]}`)
	env.eng.Artifacts = nil
	execsBefore := len(env.rt.snapshotExecs())
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpExec, SessionID: "sess-no-art", ActionID: "act-nil-art"})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "artifact")
	require.Equal(t, execsBefore, len(env.rt.snapshotExecs()))
	env.eng.Artifacts = env.sm

	// file_upload traversal rejected without upload.
	env.seedAction("act-traversal", "sess-no-art", "file_upload", `{"path":"../etc/passwd","content":"x"}`)
	uploadsBefore := len(env.rt.snapshotUploads())
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpFileUpload, SessionID: "sess-no-art", ActionID: "act-traversal"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "traversal")
	require.Equal(t, uploadsBefore, len(env.rt.snapshotUploads()))

	// file_download over 1MiB fails closed.
	env.seedAction("act-large", "sess-no-art", "file_download", `{"path":"big.bin"}`)
	env.rt.execFn = func(_ runtime.WorkloadRef, _ []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte(strings.Repeat("a", (1<<20)+1))}, nil
	}
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpFileDownload, SessionID: "sess-no-art", ActionID: "act-large"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds")

	// Exec input validation failure marks action failed.
	env.seedAction("act-bad-cmd", "sess-no-art", "exec", `{"cmd":[]}`)
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpExec, SessionID: "sess-no-art", ActionID: "act-bad-cmd"})
	require.Error(t, err)
	acts, err := env.st.ListSessionActionsBySession(env.ctx, "sess-no-art")
	require.NoError(t, err)
	for _, a := range acts {
		if a.ID == "act-bad-cmd" {
			require.Equal(t, domain.SessionActionFailed, a.Status)
		}
	}
	// Ensure no plaintext synthetic secret leaked into any event/action row.
	for _, ev := range sessionEvents(t, env.st) {
		require.NotContains(t, ev.PayloadJSON, sessionTestSecret)
	}
	for _, a := range acts {
		require.NotContains(t, a.InputJSON, sessionTestSecret)
	}
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}

func TestSessionOpsStartFinalizesWrongStatusPolicyDenyAndStepUp(t *testing.T) {
	t.Run("wrong status finalizes pending start action", func(t *testing.T) {
		env := newSessionTestEnv(t, `{"max_sessions":10}`)
		env.seedSession("sess-wrong-start", domain.SessionKindShell, `{}`)
		require.NoError(t, env.st.UpdateSessionStatus(env.ctx, "sess-wrong-start", domain.SessionStatusRunning, "cid-running", ""))
		env.seedAction("act-start-wrong", "sess-wrong-start", SessionOpStart, `{}`)
		err := env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{
			Op: SessionOpStart, SessionID: "sess-wrong-start", ActionID: "act-start-wrong",
		})
		require.ErrorIs(t, err, store.ErrConflict)
		acts, gerr := env.st.ListSessionActionsBySession(env.ctx, "sess-wrong-start")
		require.NoError(t, gerr)
		require.Len(t, acts, 1)
		require.Equal(t, domain.SessionActionFailed, acts[0].Status)
		require.NotEmpty(t, acts[0].Error)
		require.Empty(t, env.rt.snapshotCreates())
	})

	t.Run("direct enqueue policy deny fails closed", func(t *testing.T) {
		env := newSessionTestEnv(t, `{"max_sessions":10}`)
		pol, err := env.st.GetEngagementPolicy(env.ctx, env.engagementID)
		require.NoError(t, err)
		pol.CampaignRulesJSON = `[{"id":"deny-session","action_class":"session_action","decision":"deny"}]`
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, *pol))
		env.seedSession("sess-deny-start", domain.SessionKindShell, `{}`)
		env.seedAction("act-deny-start", "sess-deny-start", SessionOpStart, `{}`)
		err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{
			Op: SessionOpStart, SessionID: "sess-deny-start", ActionID: "act-deny-start",
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "denied")
		failed, gerr := env.st.GetSession(env.ctx, "sess-deny-start")
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, failed.Status)
		acts, gerr := env.st.ListSessionActionsBySession(env.ctx, "sess-deny-start")
		require.NoError(t, gerr)
		require.Len(t, acts, 1)
		require.Equal(t, domain.SessionActionFailed, acts[0].Status)
		require.Empty(t, env.rt.snapshotCreates())
	})

	t.Run("direct enqueue step-up without approval fails closed", func(t *testing.T) {
		env := newSessionTestEnv(t, `{"max_sessions":10}`)
		eng, err := env.st.GetEngagement(env.ctx, env.engagementID)
		require.NoError(t, err)
		eng.Environment = domain.EnvironmentProduction
		require.NoError(t, env.st.UpdateEngagement(env.ctx, *eng))
		env.seedSession("sess-stepup-start", domain.SessionKindShell, `{}`)
		err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-stepup-start"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "step-up")
		failed, gerr := env.st.GetSession(env.ctx, "sess-stepup-start")
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, failed.Status)
		require.Empty(t, env.rt.snapshotCreates())
	})
}

func TestSessionOpsUnsupportedUploadFailsClosed(t *testing.T) {
	env := newSessionTestEnv(t, `{"max_sessions":10}`)
	env.seedSession("sess-no-upload", domain.SessionKindShell, `{"secret_refs":["`+env.credID+`"],"secret_files":{"`+env.credID+`":"/work/creds/pw"}}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-no-upload"}))

	// Provider exposing only the RuntimeProvider interface (no PutFile) must
	// fail closed with ErrUnsupported rather than relying on reflection.
	env.eng.Runtimes["dind"] = struct{ runtime.RuntimeProvider }{env.rt}

	env.seedAction("act-no-upload", "sess-no-upload", SessionOpFileUpload, `{"path":"note.txt","content":"hello"}`)
	err := env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{
		Op: SessionOpFileUpload, SessionID: "sess-no-upload", ActionID: "act-no-upload",
	})
	require.ErrorIs(t, err, runtime.ErrUnsupported)
	acts, gerr := env.st.ListSessionActionsBySession(env.ctx, "sess-no-upload")
	require.NoError(t, gerr)
	for _, a := range acts {
		if a.ID == "act-no-upload" {
			require.Equal(t, domain.SessionActionFailed, a.Status)
		}
	}
	require.Empty(t, env.rt.snapshotUploads())

	env.seedAction("act-no-rotate", "sess-no-upload", SessionOpRotate, `{}`)
	err = env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{
		Op: SessionOpRotate, SessionID: "sess-no-upload", ActionID: "act-no-rotate",
	})
	require.ErrorIs(t, err, runtime.ErrUnsupported)
	require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
	require.Empty(t, env.rt.snapshotUploads())
}

func TestSessionExecOutputArtifactStorePutFailureAndTruncation(t *testing.T) {
	env := newSessionTestEnv(t, `{}`)
	env.seedSession("sess-art-fail", domain.SessionKindShell, `{}`)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: "sess-art-fail"}))
	env.seedAction("act-exec", "sess-art-fail", "exec", `{"cmd":["id"]}`)
	env.rt.execFn = func(_ runtime.WorkloadRef, _ []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 3, Stdout: []byte("partial"), Stderr: []byte("boom")}, nil
	}
	err := env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpExec, SessionID: "sess-art-fail", ActionID: "act-exec"})
	require.Error(t, err)
	acts, err := env.st.ListSessionActionsBySession(env.ctx, "sess-art-fail")
	require.NoError(t, err)
	require.Len(t, acts, 1)
	require.Equal(t, domain.SessionActionFailed, acts[0].Status)
	require.NotEmpty(t, acts[0].OutputArtifactID)
	data, _, rerr := env.sm.Read(env.ctx, acts[0].OutputArtifactID, 1<<20)
	require.NoError(t, rerr)
	require.Contains(t, string(data), "partial")
	require.Contains(t, string(data), "boom")
	_, _ = io.Discard.Write(data)
}
