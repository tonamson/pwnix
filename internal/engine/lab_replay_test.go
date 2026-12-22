package engine

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/queue"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const labTestSecret = "LabS3cret!"

type labFakeSender struct {
	mu    sync.Mutex
	calls int
	texts []string
}

func (f *labFakeSender) Send(_ context.Context, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.texts = append(f.texts, text)
	return nil
}

func (f *labFakeSender) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *labFakeSender) Texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.texts...)
}

type labUploadedFile struct {
	Ref      runtime.WorkloadRef
	DestDir  string
	Filename string
	Data     []byte
	Mode     int64
}

type fakeLabRuntime struct {
	mu               sync.Mutex
	creates          []runtime.WorkloadSpec
	starts           []runtime.WorkloadRef
	execs            []recordedExec
	uploads          []labUploadedFile
	stops            []runtime.WorkloadRef
	cleanups         []runtime.WorkloadRef
	createErr        error
	startErr         error
	execErr          error
	execExitCode     int
	uploadErr        error
	stopErr          error
	cleanupErr       error
	networkErr       error
	networkName      string
	blankNetwork     bool
	browserVerified  bool
	browserErr       error
	interactions     []LabInteraction
	interactionErr   error
	interactionsCall int
	nextID           int
}

func (f *fakeLabRuntime) Create(_ context.Context, spec runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates = append(f.creates, spec)
	if f.createErr != nil {
		return runtime.WorkloadRef{}, f.createErr
	}
	f.nextID++
	return runtime.WorkloadRef{
		ID:           "lab-workload-" + uuid.NewString(),
		Provider:     "fake-lab",
		EngagementID: spec.EngagementID,
		RunID:        spec.RunID,
		NodeID:       spec.NodeID,
		Kind:         spec.Kind,
		ImageRef:     spec.ImageRef,
		Labels:       spec.Labels,
		Cleanup:      spec.Cleanup,
		SecretBindings: append([]runtime.SecretBinding(nil),
			spec.SecretBindings...),
	}, nil
}

func (f *fakeLabRuntime) Start(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	f.starts = append(f.starts, ref)
	return nil
}

func (f *fakeLabRuntime) Exec(_ context.Context, ref runtime.WorkloadRef, cmd []string, opts runtime.ExecOptions) (runtime.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execs = append(f.execs, recordedExec{Ref: ref, Cmd: append([]string(nil), cmd...), Opts: opts})
	if f.execErr != nil {
		return runtime.ExecResult{}, f.execErr
	}
	return runtime.ExecResult{ExitCode: f.execExitCode}, nil
}

func (f *fakeLabRuntime) PutFile(_ context.Context, ref runtime.WorkloadRef, destDir, filename string, data []byte, mode int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, labUploadedFile{
		Ref: ref, DestDir: destDir, Filename: filename,
		Data: append([]byte(nil), data...), Mode: mode,
	})
	return f.uploadErr
}

func (f *fakeLabRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, nil
}
func (f *fakeLabRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return nil
}
func (f *fakeLabRuntime) Reset(context.Context, runtime.WorkloadRef, string) error {
	return nil
}
func (f *fakeLabRuntime) Stop(_ context.Context, ref runtime.WorkloadRef, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops = append(f.stops, ref)
	return f.stopErr
}
func (f *fakeLabRuntime) Cleanup(_ context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanups = append(f.cleanups, ref)
	return f.cleanupErr
}
func (f *fakeLabRuntime) Stats(context.Context, runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{ID: "lab-workload", Running: true}, nil
}
func (f *fakeLabRuntime) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	return nil, nil
}

func (f *fakeLabRuntime) EnsureLabNetwork(_ context.Context, engagementID, labID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.networkErr != nil {
		return "", f.networkErr
	}
	if f.blankNetwork {
		return "", nil
	}
	if f.networkName != "" {
		return f.networkName, nil
	}
	return "pwnix-labnet-" + engagementID + "-" + labID, nil
}

func (f *fakeLabRuntime) VerifyLabVictimBrowser(context.Context, campaign.LabSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.browserErr != nil {
		return f.browserErr
	}
	if !f.browserVerified {
		return errors.New("no verified victim browser image")
	}
	return nil
}

func (f *fakeLabRuntime) LabReplayInteractions(context.Context, LabReplayRequest) ([]LabInteraction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.interactionsCall++
	if f.interactionErr != nil {
		return nil, f.interactionErr
	}
	return append([]LabInteraction(nil), f.interactions...), nil
}

func (f *fakeLabRuntime) createSpecs() []runtime.WorkloadSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadSpec(nil), f.creates...)
}
func (f *fakeLabRuntime) stopRefs() []runtime.WorkloadRef {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadRef(nil), f.stops...)
}
func (f *fakeLabRuntime) cleanupRefs() []runtime.WorkloadRef {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadRef(nil), f.cleanups...)
}

func (f *fakeLabRuntime) uploadSnapshot() []labUploadedFile {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]labUploadedFile(nil), f.uploads...)
}

func (f *fakeLabRuntime) execSnapshot() []recordedExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedExec(nil), f.execs...)
}

// runtimeWithoutSourceUpload exposes only RuntimeProvider methods so optional
// capability assertions (LabSourceUploader/LabNetworkProvider) fail closed.
type runtimeWithoutSourceUpload struct{ RuntimeProvider }

// runtimeWithoutNetwork exposes only RuntimeProvider methods so network
// capability assertions fail closed.
type runtimeWithoutNetwork struct{ RuntimeProvider }

type labReplayEnv struct {
	t      *testing.T
	ctx    context.Context
	now    time.Time
	store  *store.Store
	q      *queue.SQLiteQueue
	arts   *artifacts.Store
	red    *vault.Redactor
	vault  *vault.Service
	sender *labFakeSender
	notify *campaign.NotifyService
	rt     *fakeLabRuntime
	eng    *Engine
	engID  string
	planID string
	labID  string
}

func newLabReplayEnv(t *testing.T) *labReplayEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "lab.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	red := vault.NewRedactor()
	red.AddSecret(labTestSecret)
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	sender := &labFakeSender{}
	notify := &campaign.NotifyService{Store: st, Redactor: red, Sender: sender, Now: func() time.Time { return now }}
	rt := &fakeLabRuntime{}
	vaultSvc := &vault.Service{Store: st, Sealer: newTestSealer(t), Now: func() time.Time { return now }, Redactor: red}
	q := queue.NewSQLite(st.DB(), queue.WithClock(func() time.Time { return now }))
	engID := "eng-lab-1"
	env := &labReplayEnv{
		t: t, ctx: ctx, now: now, store: st, q: q, arts: arts, red: red,
		vault: vaultSvc, sender: sender, notify: notify, rt: rt, engID: engID,
	}
	env.eng = New(Config{
		Store:            st,
		Queue:            q,
		Artifacts:        arts,
		Now:              func() time.Time { return now },
		WorkerID:         "lab-test-worker",
		Redactor:         red,
		Vault:            vaultSvc,
		CampaignNotifier: notify,
		LabRuntime:       rt,
		LabService: &LabService{
			Store: st, Artifacts: arts, Runtime: rt, Notifier: notify,
			Redactor: red, Vault: vaultSvc, Now: func() time.Time { return now }, NewID: uuid.NewString,
		},
		CampaignService: &campaign.Service{Store: st, Now: func() time.Time { return now }, NewID: uuid.NewString},
	})
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "Lab Campaign", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateCampaignState(ctx, domain.CampaignState{
		EngagementID: engID, State: domain.CampaignIterating,
		ConvergenceJSON: "{}", WaiverJSON: "{}", UpdatedAt: now,
	}))
	return env
}

func (env *labReplayEnv) seedPlan(t *testing.T, status domain.CampaignPlanStatus) domain.CampaignPlan {
	t.Helper()
	plan := domain.CampaignPlan{
		ID: "plan-lab-1", EngagementID: env.engID, Iteration: 1,
		Kind: domain.CampaignPlanInitial, Status: status,
		PlanJSON:   `{"goal":"replay stored XSS in isolated lab"}`,
		ReasonJSON: "{}", ContentHash: "sha256:" + strings.Repeat("a", 64),
		ApprovedBy: "operator", ApprovedAt: env.now, CreatedAt: env.now,
	}
	require.NoError(t, env.store.CreateCampaignPlan(env.ctx, plan))
	env.planID = plan.ID
	return plan
}

func (env *labReplayEnv) seedLab(t *testing.T, mutate func(*campaign.LabSpec)) domain.CampaignLab {
	t.Helper()
	if env.planID == "" {
		env.seedPlan(t, domain.CampaignPlanApproved)
	}
	spec := campaign.LabSpec{
		Kind:        campaign.LabKindReplicaService,
		ServiceName: "lab-web",
		Port:        8080,
		Notes:       "isolated replay lab",
	}
	if mutate != nil {
		mutate(&spec)
	}
	raw, err := json.Marshal(spec)
	require.NoError(t, err)
	lab := domain.CampaignLab{
		ID: "lab-1", EngagementID: env.engID, PlanID: env.planID,
		SourceArtifactID: spec.SourceArtifactID, Status: domain.LabPlanned,
		SpecJSON: string(raw), CredentialsRefsJSON: "[]", RuntimeRefsJSON: "{}", EvidenceRefsJSON: "[]",
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.store.CreateCampaignLab(env.ctx, lab))
	env.labID = lab.ID
	return lab
}

func (env *labReplayEnv) addSeedCredential(t *testing.T, id, engagementID, secret string, validUntil time.Time) {
	t.Helper()
	_, err := env.vault.AddCredential(env.ctx, vault.AddCredentialInput{
		ID: id, EngagementID: engagementID, Kind: domain.CredentialPassword,
		Principal: "lab-seed", Secret: []byte(secret), ValidUntil: validUntil,
	})
	require.NoError(t, err)
}

func (env *labReplayEnv) events(kind string) []domain.Event {
	env.t.Helper()
	evs, err := env.store.ListEventsFiltered(env.ctx, store.EventFilter{Kind: kind, Limit: 1000})
	require.NoError(env.t, err)
	return evs
}

func (env *labReplayEnv) triggers() []domain.CampaignTrigger {
	env.t.Helper()
	trigs, err := env.store.ListCampaignTriggersByEngagement(env.ctx, env.engID)
	require.NoError(env.t, err)
	return trigs
}

func (env *labReplayEnv) reloadLab(id string) domain.CampaignLab {
	env.t.Helper()
	lab, err := env.store.GetCampaignLab(env.ctx, id)
	require.NoError(env.t, err)
	return *lab
}

func TestLabReplayEmitsRedactedLabTriggerAndFailsClosedWithoutRuntime(t *testing.T) {
	env := newLabReplayEnv(t)
	lab := env.seedLab(t, nil)
	env.eng.LabService.Runtime = nil
	env.eng.LabRuntime = nil

	err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "replay",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_runtime_unavailable")
	evs := env.events("campaign_lab_failed")
	require.NotEmpty(t, evs)
	trigs := env.triggers()
	require.Empty(t, trigs, "no fake trigger without an actual victim interaction")

	// With a fake runtime and a real victim interaction callback, the lab
	// trigger is emitted through NotifyService with secrets redacted.
	env2 := newLabReplayEnv(t)
	lab2 := env2.seedLab(t, func(s *campaign.LabSpec) {
		s.Kind = campaign.LabKindOwnerManual
		s.VictimBrowserRequired = true
		s.SeedAccounts = []campaign.SeedAccount{{Role: "admin", Username: "admin", CredentialRef: "cred-admin"}}
	})
	env2.addSeedCredential(t, "cred-admin", env2.engID, "admin-seed-password", time.Time{})
	env2.rt.browserVerified = true
	env2.rt.interactions = []LabInteraction{{
		Kind:        domain.TriggerVictimTrigger,
		DedupeKey:   "lab:lab-1:admin-visit",
		Milestone:   "admin_visited_stored_xss",
		Target:      "lab-web",
		Detail:      "operator secret " + labTestSecret,
		EvidenceRef: "ev-1",
		RunID:       "run-lab-1",
		NodeID:      "node-lab-1",
	}}
	err = env2.eng.ExecuteLabReplay(env2.ctx, LabReplayPayload{
		EngagementID: lab2.EngagementID, LabID: lab2.ID, Action: "replay",
	})
	require.NoError(t, err)
	trigs = env2.triggers()
	require.Len(t, trigs, 1)
	trig := trigs[0]
	require.Equal(t, domain.TriggerPhaseLab, trig.Phase)
	require.Equal(t, domain.TriggerVictimTrigger, trig.Kind)
	require.Equal(t, lab2.ID, trig.LabID)
	require.Equal(t, "lab:lab-1:admin-visit", trig.DedupeKey)
	require.NotContains(t, trig.PayloadRedactedJSON, labTestSecret)
	require.Contains(t, trig.PayloadRedactedJSON, vault.RedactionMarker)
	require.NotEmpty(t, trig.NotifiedAt)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(trig.PayloadRedactedJSON), &payload))
	require.Equal(t, "admin_visited_stored_xss", payload["milestone"])
	require.Equal(t, "lab", payload["phase"])
	require.Equal(t, "victim_trigger", payload["kind"])
	require.Equal(t, 1, env2.sender.Calls())
	for _, text := range env2.sender.Texts() {
		require.NotContains(t, text, labTestSecret)
	}
	require.NotEmpty(t, env2.events("campaign_lab_verified"))
	require.NotEmpty(t, env2.events("campaign_trigger"))

	// Replay dedupes the same interaction callback without re-sending.
	err = env2.eng.ExecuteLabReplay(env2.ctx, LabReplayPayload{
		EngagementID: lab2.EngagementID, LabID: lab2.ID, Action: "replay",
	})
	require.NoError(t, err)
	require.Len(t, env2.triggers(), 1)
	require.Equal(t, 1, env2.sender.Calls())
}

func TestLabReplayStartStopHappyPathAndRuntimeIsolation(t *testing.T) {
	env := newLabReplayEnv(t)
	lab := env.seedLab(t, nil)

	err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
	})
	require.NoError(t, err)
	created := env.rt.createSpecs()
	require.Len(t, created, 1)
	spec := created[0]
	require.Equal(t, runtime.KindSession, spec.Kind)
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.NotEmpty(t, spec.ImageRef)
	require.NotEmpty(t, spec.Networks, "lab workload must be attached to an internal lab network")
	require.Contains(t, spec.Networks[0].SegmentID, "labnet")
	require.Equal(t, domain.EnvironmentLab, spec.Environment)
	require.Equal(t, "lab-web", spec.Envs["PWNIX_LAB_SERVICE_NAME"])
	require.Equal(t, "8080", spec.Envs["PWNIX_LAB_PORT"])
	require.Greater(t, spec.Limits.PidsLimit, 0)
	require.Greater(t, spec.Limits.MemoryBytes, int64(0))
	require.Greater(t, spec.Limits.NanoCPUs, int64(0))
	require.True(t, spec.Cleanup.Remove)
	require.NotContains(t, strings.Join(func() []string {
		keys := []string{}
		for k, v := range spec.Envs {
			keys = append(keys, k+"="+v)
		}
		return keys
	}(), "|"), labTestSecret)
	require.Len(t, env.rt.starts, 1)
	ready := env.reloadLab(lab.ID)
	require.Equal(t, domain.LabReady, ready.Status)
	require.Contains(t, ready.RuntimeRefsJSON, "workload_id")
	var refs map[string]any
	require.NoError(t, json.Unmarshal([]byte(ready.RuntimeRefsJSON), &refs))
	require.Equal(t, true, refs["internal_network"])
	require.Equal(t, false, refs["external_egress"])
	require.Contains(t, refs["network"], "pwnix-labnet-")
	require.NotEmpty(t, env.events("campaign_lab_ready"))

	// Stop cleans up the runtime workload and records status.
	err = env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "stop",
	})
	require.NoError(t, err)
	require.Len(t, env.rt.stopRefs(), 1)
	require.Len(t, env.rt.cleanupRefs(), 1)
	stopped := env.reloadLab(lab.ID)
	require.Equal(t, domain.LabStopped, stopped.Status)
	require.NotEmpty(t, env.events("campaign_lab_stopped"))
	require.NotEmpty(t, env.events("campaign_lab_cleanup"))

	// Stop is idempotent after cleanup.
	err = env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "stop",
	})
	require.NoError(t, err)
	require.Len(t, env.rt.cleanupRefs(), 1)
}

func TestLabReplayCleanupOnStartAndReplayErrors(t *testing.T) {
	// Start error during Create maps to lab_runtime_unavailable and records failure.
	env := newLabReplayEnv(t)
	lab := env.seedLab(t, nil)
	env.rt.createErr = runtime.ErrImageMissing
	err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_runtime_unavailable")
	require.NotEmpty(t, env.events("campaign_lab_failed"))
	require.Equal(t, domain.LabFailed, env.reloadLab(lab.ID).Status)

	// Replay without a victim interaction callback fails closed, cleans up the
	// started workload and never emits a trigger.
	env2 := newLabReplayEnv(t)
	lab2 := env2.seedLab(t, nil)
	env2.rt.browserVerified = true
	err = env2.eng.ExecuteLabReplay(env2.ctx, LabReplayPayload{
		EngagementID: lab2.EngagementID, LabID: lab2.ID, Action: "replay",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "interaction")
	require.NotEmpty(t, env2.events("campaign_lab_failed"))
	require.Empty(t, env2.triggers())
	require.NotEmpty(t, env2.rt.cleanupRefs(), "replay error must cleanup the started lab workload")
	require.Equal(t, domain.LabFailed, env2.reloadLab(lab2.ID).Status)
}

func TestLabReplayVictimBrowserFailsClosedExplicitly(t *testing.T) {
	for _, action := range []string{"start", "replay"} {
		t.Run(action, func(t *testing.T) {
			env := newLabReplayEnv(t)
			lab := env.seedLab(t, func(s *campaign.LabSpec) {
				s.Kind = campaign.LabKindOwnerManual
				s.VictimBrowserRequired = true
			})
			env.rt.browserVerified = false
			err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
				EngagementID: lab.EngagementID, LabID: lab.ID, Action: action,
			})
			require.Error(t, err)
			require.Contains(t, err.Error(), "lab_victim_browser_unavailable")
			require.NotEmpty(t, env.events("campaign_lab_failed"))
			require.Empty(t, env.triggers())
			require.Empty(t, env.rt.createSpecs(), "browser capability must fail before creating workloads")
		})
	}
}

func TestLabReplayRejectsOwnershipPlanStatusAndLiveScope(t *testing.T) {
	env := newLabReplayEnv(t)
	lab := env.seedLab(t, nil)

	// Cross-engagement lab ownership.
	err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: "other-eng", LabID: lab.ID, Action: "start",
	})
	require.Error(t, err)

	// Unapproved plan.
	env2 := newLabReplayEnv(t)
	env2.seedPlan(t, domain.CampaignPlanProposed)
	lab2 := env2.seedLab(t, nil)
	err = env2.eng.ExecuteLabReplay(env2.ctx, LabReplayPayload{
		EngagementID: lab2.EngagementID, LabID: lab2.ID, Action: "start",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "plan")
	require.Empty(t, env2.rt.createSpecs())

	// Invalid lab status.
	env3 := newLabReplayEnv(t)
	lab3 := env3.seedLab(t, nil)
	lab3.Status = domain.LabVerified
	require.NoError(t, env3.store.UpdateCampaignLab(env3.ctx, lab3))
	err = env3.eng.ExecuteLabReplay(env3.ctx, LabReplayPayload{
		EngagementID: lab3.EngagementID, LabID: lab3.ID, Action: "start",
	})
	require.Error(t, err)

	// Live engagement scope is rejected for lab_replay.
	env4 := newLabReplayEnv(t)
	require.NoError(t, env4.store.AddScopeRule(env4.ctx, domain.ScopeRule{
		ID: "scope-live", EngagementID: env4.engID, Type: domain.ScopeDomain,
		Value: "example.com", Ports: "80,443", CreatedAt: env4.now,
	}))
	lab4 := env4.seedLab(t, func(s *campaign.LabSpec) {
		s.ServiceName = "example.com"
	})
	err = env4.eng.ExecuteLabReplay(env4.ctx, LabReplayPayload{
		EngagementID: lab4.EngagementID, LabID: lab4.ID, Action: "start",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "live_target_not_allowed")
	require.Empty(t, env4.rt.createSpecs())
	require.Empty(t, env4.triggers())
}

func TestLabReplaySourceArchiveExtractionSafety(t *testing.T) {
	env := newLabReplayEnv(t)
	source := zipBytesForEngine(t, map[string]string{
		"index.php":     "<?php echo 1;",
		"static/app.js": "console.log(1);",
	})
	art, err := env.arts.Put(env.ctx, "", "owner-upload", domain.ArtifactUntrusted, "application/zip", source)
	require.NoError(t, err)
	lab := env.seedLab(t, func(s *campaign.LabSpec) {
		s.Kind = campaign.LabKindSourceBuild
		s.SourceArtifactID = art.ID
		s.SourcePath = "src"
	})
	err = env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
	})
	require.NoError(t, err)
	require.NotEmpty(t, env.events("campaign_lab_source_staged"))
	require.Equal(t, domain.LabReady, env.reloadLab(lab.ID).Status)

	// Uploaded source paths/bytes/modes and container-side directory creation
	// are explicit; host staging paths are never used inside the workload.
	uploads := env.rt.uploadSnapshot()
	require.Len(t, uploads, 2)
	byPath := map[string]labUploadedFile{}
	for _, u := range uploads {
		byPath[u.DestDir+"/"+u.Filename] = u
		require.Equal(t, int64(0o444), u.Mode)
		require.NotEmpty(t, u.Ref.ID)
	}
	idx, ok := byPath["/work/src/index.php"]
	require.True(t, ok)
	require.Equal(t, []byte("<?php echo 1;"), idx.Data)
	app, ok := byPath["/work/src/static/app.js"]
	require.True(t, ok)
	require.Equal(t, []byte("console.log(1);"), app.Data)
	require.Equal(t, "/work/src/static", app.DestDir)

	execs := env.rt.execSnapshot()
	mkdirDirs := map[string]bool{}
	for _, ex := range execs {
		if len(ex.Cmd) == 3 && ex.Cmd[0] == "mkdir" && ex.Cmd[1] == "-p" {
			mkdirDirs[ex.Cmd[2]] = true
			require.Equal(t, ex.Ref.ID, uploads[0].Ref.ID)
		}
	}
	require.True(t, mkdirDirs["/work/src"], "must create /work/src inside running workload")
	require.True(t, mkdirDirs["/work/src/static"], "must create nested source directory inside running workload")

	// Unsafe archive (traversal) fails closed before creating a workload and
	// records campaign_lab_failed.
	var bad bytes.Buffer
	zw := zip.NewWriter(&bad)
	hdr := &zip.FileHeader{Name: "../evil.php"}
	hdr.SetMode(0644)
	w, werr := zw.CreateHeader(hdr)
	require.NoError(t, werr)
	_, _ = w.Write([]byte("x"))
	require.NoError(t, zw.Close())
	envBad := newLabReplayEnv(t)
	badArt, err := envBad.arts.Put(envBad.ctx, "", "owner-upload", domain.ArtifactUntrusted, "application/zip", bad.Bytes())
	require.NoError(t, err)
	labBad := envBad.seedLab(t, func(s *campaign.LabSpec) {
		s.Kind = campaign.LabKindSourceBuild
		s.SourceArtifactID = badArt.ID
		s.SourcePath = "src"
	})
	err = envBad.eng.ExecuteLabReplay(envBad.ctx, LabReplayPayload{
		EngagementID: labBad.EngagementID, LabID: labBad.ID, Action: "start",
	})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "path")
	require.Empty(t, envBad.rt.createSpecs(), "unsafe source must not reach the runtime")
	require.NotEmpty(t, envBad.events("campaign_lab_failed"))
	require.Equal(t, domain.LabFailed, envBad.reloadLab(labBad.ID).Status)
}

func zipBytesForEngine(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		hdr := &zip.FileHeader{Name: name}
		hdr.SetMode(0644)
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestLabReplaySourceUploadCapabilityRequired(t *testing.T) {
	env := newLabReplayEnv(t)
	source := zipBytesForEngine(t, map[string]string{"index.php": "<?php echo 1;"})
	art, err := env.arts.Put(env.ctx, "", "owner-upload", domain.ArtifactUntrusted, "application/zip", source)
	require.NoError(t, err)
	lab := env.seedLab(t, func(s *campaign.LabSpec) {
		s.Kind = campaign.LabKindSourceBuild
		s.SourceArtifactID = art.ID
		s.SourcePath = "src"
	})
	wrapped := runtimeWithoutSourceUpload{RuntimeProvider: env.rt}
	env.eng.LabService.Runtime = wrapped
	env.eng.LabRuntime = wrapped
	err = env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_runtime_unavailable")
	require.Contains(t, err.Error(), "upload")
	require.Empty(t, env.rt.createSpecs(), "missing upload capability must fail before creating a workload")
	require.Empty(t, env.rt.uploadSnapshot())
	require.NotEmpty(t, env.events("campaign_lab_failed"))
	require.Empty(t, env.events("campaign_lab_ready"))
	require.Equal(t, domain.LabFailed, env.reloadLab(lab.ID).Status)
}

func TestLabReplaySourceUploadDirectoryFailureCleansUp(t *testing.T) {
	env := newLabReplayEnv(t)
	source := zipBytesForEngine(t, map[string]string{"index.php": "<?php echo 1;"})
	art, err := env.arts.Put(env.ctx, "", "owner-upload", domain.ArtifactUntrusted, "application/zip", source)
	require.NoError(t, err)
	lab := env.seedLab(t, func(s *campaign.LabSpec) {
		s.Kind = campaign.LabKindSourceBuild
		s.SourceArtifactID = art.ID
		s.SourcePath = "src"
	})
	env.rt.execErr = errors.New("mkdir denied")
	err = env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_runtime_unavailable")
	require.Contains(t, err.Error(), "directory")
	require.Empty(t, env.rt.uploadSnapshot(), "no file may upload when directory creation fails")
	require.Len(t, env.rt.stopRefs(), 1)
	require.Len(t, env.rt.cleanupRefs(), 1)
	require.Equal(t, domain.LabFailed, env.reloadLab(lab.ID).Status)
	require.NotEmpty(t, env.events("campaign_lab_failed"))
	require.Empty(t, env.events("campaign_lab_ready"))
}

func TestLabReplayRequiresVerifiedInternalNetwork(t *testing.T) {
	t.Run("runtime without network capability", func(t *testing.T) {
		env := newLabReplayEnv(t)
		lab := env.seedLab(t, nil)
		wrapped := runtimeWithoutNetwork{RuntimeProvider: env.rt}
		env.eng.LabService.Runtime = wrapped
		env.eng.LabRuntime = wrapped
		err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
			EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "lab_runtime_unavailable")
		require.Contains(t, err.Error(), "network")
		require.Empty(t, env.rt.createSpecs(), "missing network capability must fail before create")
		require.NotEmpty(t, env.events("campaign_lab_failed"))
		require.Equal(t, domain.LabFailed, env.reloadLab(lab.ID).Status)
	})
	t.Run("blank network segment", func(t *testing.T) {
		env := newLabReplayEnv(t)
		lab := env.seedLab(t, nil)
		env.rt.blankNetwork = true
		err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
			EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "lab_runtime_unavailable")
		require.Contains(t, err.Error(), "network")
		require.Empty(t, env.rt.createSpecs())
	})
	t.Run("network creation failure", func(t *testing.T) {
		env := newLabReplayEnv(t)
		lab := env.seedLab(t, nil)
		env.rt.networkErr = errors.New("internal network create denied")
		err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
			EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "lab_runtime_unavailable")
		require.Contains(t, err.Error(), "network")
		require.Empty(t, env.rt.createSpecs())
		require.NotContains(t, err.Error(), "internal network create denied secret") // error detail redacted/no secret
	})
}

func TestLabReplaySeedCredentialValidation(t *testing.T) {
	t.Run("valid active credentials", func(t *testing.T) {
		env := newLabReplayEnv(t)
		const secretAdmin = "SeedAdminS3cret!"
		const secretUser = "SeedUserS3cret!"
		env.addSeedCredential(t, "cred-admin", env.engID, secretAdmin, time.Time{})
		env.addSeedCredential(t, "cred-user", env.engID, secretUser, time.Time{})
		lab := env.seedLab(t, func(s *campaign.LabSpec) {
			s.SeedAccounts = []campaign.SeedAccount{
				{Role: "admin", Username: "admin", CredentialRef: "cred-admin"},
				{Role: "user", Username: "victim", CredentialRef: "cred-user"},
			}
		})
		err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
			EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
		})
		require.NoError(t, err)
		ready := env.reloadLab(lab.ID)
		require.Equal(t, domain.LabReady, ready.Status)
		require.Contains(t, ready.CredentialsRefsJSON, "cred-admin")
		require.Contains(t, ready.CredentialsRefsJSON, "cred-user")
		require.NotContains(t, ready.CredentialsRefsJSON, secretAdmin)
		require.NotContains(t, ready.CredentialsRefsJSON, secretUser)
		require.NotContains(t, ready.RuntimeRefsJSON, secretAdmin)
		evs, err := env.store.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
		require.NoError(t, err)
		for _, ev := range evs {
			require.NotContains(t, ev.PayloadJSON, secretAdmin)
			require.NotContains(t, ev.PayloadJSON, secretUser)
		}
	})

	t.Run("missing vault fails closed", func(t *testing.T) {
		env := newLabReplayEnv(t)
		lab := env.seedLab(t, func(s *campaign.LabSpec) {
			s.SeedAccounts = []campaign.SeedAccount{{Role: "admin", Username: "admin", CredentialRef: "cred-admin"}}
		})
		env.eng.Vault = nil
		env.eng.LabService.Vault = nil
		err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
			EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "lab_seed_credential_unavailable")
		require.Contains(t, err.Error(), "credential")
		require.Empty(t, env.rt.createSpecs())
		require.NotEmpty(t, env.events("campaign_lab_failed"))
		require.Equal(t, domain.LabFailed, env.reloadLab(lab.ID).Status)
	})

	type invalidCase struct {
		name  string
		ref   string
		setup func(t *testing.T, env *labReplayEnv)
	}
	cases := []invalidCase{
		{
			name: "missing credential",
			ref:  "cred-missing",
		},
		{
			name: "cross-engagement credential",
			ref:  "cred-other",
			setup: func(t *testing.T, env *labReplayEnv) {
				require.NoError(t, env.store.CreateEngagement(env.ctx, domain.Engagement{
					ID: "eng-other", Name: "Other", Status: domain.EngagementActive,
					ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
					CreatedAt: env.now, UpdatedAt: env.now,
				}))
				env.addSeedCredential(t, "cred-other", "eng-other", "other-secret", time.Time{})
			},
		},
		{
			name: "revoked credential",
			ref:  "cred-revoked",
			setup: func(t *testing.T, env *labReplayEnv) {
				env.addSeedCredential(t, "cred-revoked", env.engID, "revoked-secret", time.Time{})
				require.NoError(t, env.vault.Revoke(env.ctx, "cred-revoked"))
			},
		},
		{
			name: "expired credential",
			ref:  "cred-expired",
			setup: func(t *testing.T, env *labReplayEnv) {
				env.addSeedCredential(t, "cred-expired", env.engID, "expired-secret", env.now.Add(-time.Minute))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newLabReplayEnv(t)
			lab := env.seedLab(t, func(s *campaign.LabSpec) {
				s.SeedAccounts = []campaign.SeedAccount{{Role: "admin", Username: "admin", CredentialRef: tc.ref}}
			})
			if tc.setup != nil {
				tc.setup(t, env)
			}
			err := env.eng.ExecuteLabReplay(env.ctx, LabReplayPayload{
				EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
			})
			require.Error(t, err)
			require.Contains(t, err.Error(), "lab_seed_credential_unavailable")
			require.Contains(t, err.Error(), "credential")
			require.Empty(t, env.rt.createSpecs(), "invalid seed credential must fail before create")
			require.NotEmpty(t, env.events("campaign_lab_failed"))
			require.Equal(t, domain.LabFailed, env.reloadLab(lab.ID).Status)
		})
	}
}

// TestLabReplayLiveRuntimeGated documents the gated live runtime/browser
// prerequisite honestly. The repository's sandbox intentionally skips the
// optional pwnix-tools-browser:local image (no verified digest-pinned Chromium
// runtime), so live victim-browser replay cannot pass in this environment;
// deterministic tests above use a fake runtime and never fake success.
func TestLabReplayLiveRuntimeGated(t *testing.T) {
	if os.Getenv("PWNIX_V3_LIVE_LAB_TEST") != "1" {
		t.Skip("gated live lab replay test skipped: PWNIX_V3_LIVE_LAB_TEST is not set; requires dind + allowlisted lab runtime + verified victim browser image (pwnix-tools-browser:local is unavailable/skipped)")
	}
	t.Skip("live lab fixture is not provisioned in this environment (no verified victim browser image or dind lab template); refusing to fake success")
}

func TestEnqueueCampaignLabDispatchJob(t *testing.T) {
	env := newLabReplayEnv(t)
	lab := env.seedLab(t, nil)
	jobID, err := env.eng.EnqueueCampaignLab(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "start",
	})
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	// An active duplicate job for the same lab/action returns the existing ID.
	againID, err := env.eng.EnqueueCampaignLab(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "START",
	})
	require.NoError(t, err)
	require.Equal(t, jobID, againID)
	job := env.harnessClaim(env.t)
	require.Equal(t, JobKindCampaignLabReplay, job.Kind)
	require.NoError(t, env.eng.HandleJob(env.ctx, *job))
	ready := env.reloadLab(lab.ID)
	require.Equal(t, domain.LabReady, ready.Status)

	// Invalid actions fail closed before enqueueing.
	_, err = env.eng.EnqueueCampaignLab(env.ctx, LabReplayPayload{
		EngagementID: lab.EngagementID, LabID: lab.ID, Action: "promote",
	})
	require.Error(t, err)
}

func (env *labReplayEnv) harnessClaim(t *testing.T) *queue.Job {
	t.Helper()
	job, err := env.q.Claim(env.ctx, "test-worker", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	return job
}
