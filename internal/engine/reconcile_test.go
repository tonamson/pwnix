package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/runtime"
	"rtresearch/internal/store"
)

type reconcileFakeRuntime struct {
	mu           sync.Mutex
	refs         map[string][]runtime.WorkloadRef
	reconcileBy  []string
	cleaned      []runtime.WorkloadRef
	cleanupCtxs  []context.Context
	reconcileErr error
	cleanupErr   error
	onCleanup    func(ref runtime.WorkloadRef)
}

func newReconcileFakeRuntime() *reconcileFakeRuntime {
	return &reconcileFakeRuntime{refs: map[string][]runtime.WorkloadRef{}}
}

func (f *reconcileFakeRuntime) Reconcile(_ context.Context, engagementID string) ([]runtime.WorkloadRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconcileBy = append(f.reconcileBy, engagementID)
	if f.reconcileErr != nil {
		return nil, f.reconcileErr
	}
	return append([]runtime.WorkloadRef(nil), f.refs[engagementID]...), nil
}

func (f *reconcileFakeRuntime) Cleanup(ctx context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanupCtxs = append(f.cleanupCtxs, ctx)
	if f.onCleanup != nil {
		f.onCleanup(ref)
	}
	if f.cleanupErr != nil {
		return f.cleanupErr
	}
	f.cleaned = append(f.cleaned, ref)
	return nil
}

func (f *reconcileFakeRuntime) snapshot() (reconcile []string, cleaned []runtime.WorkloadRef) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reconcileBy...), append([]runtime.WorkloadRef(nil), f.cleaned...)
}

func (f *reconcileFakeRuntime) Create(context.Context, runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	return runtime.WorkloadRef{}, errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Start(context.Context, runtime.WorkloadRef) error {
	return errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Exec(context.Context, runtime.WorkloadRef, []string, runtime.ExecOptions) (runtime.ExecResult, error) {
	return runtime.ExecResult{}, errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Reset(context.Context, runtime.WorkloadRef, string) error {
	return errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Stop(context.Context, runtime.WorkloadRef, bool) error {
	return errors.New("not implemented")
}
func (f *reconcileFakeRuntime) Stats(context.Context, runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{}, errors.New("not implemented")
}

func openReconcileTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	return st
}

func seedReconcileEngagement(t *testing.T, st *store.Store, id string, status domain.EngagementStatus, now time.Time) {
	t.Helper()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: id, Status: status,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
}

func seedReconcileSession(t *testing.T, st *store.Store, id, engID string, status domain.SessionStatus, provider domain.SessionProvider, containerID, vmID string, now time.Time) {
	t.Helper()
	imageRef := "alpine:3.22"
	if provider == domain.SessionProviderQemu {
		imageRef = "windows.qcow2"
	}
	require.NoError(t, st.CreateSession(context.Background(), domain.Session{
		ID: id, EngagementID: engID, RunID: "", NodeID: "", Provider: provider,
		Kind: domain.SessionKindShell, Status: status, ImageRef: imageRef,
		ContainerID: containerID, VMID: vmID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
}

func decodeOrphanEvents(t *testing.T, st *store.Store, ctx context.Context) []map[string]any {
	t.Helper()
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "orphan_cleaned", Limit: 100})
	require.NoError(t, err)
	out := make([]map[string]any, 0, len(events))
	for _, ev := range events {
		require.Equal(t, domain.EventActorSystem, ev.ActorType)
		require.Equal(t, orphanReconcileActor, ev.ActorID)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		out = append(out, payload)
	}
	return out
}

func TestReconcileOrphansCleansOrphansAndPreservesNonTerminal(t *testing.T) {
	ctx := context.Background()
	st := openReconcileTestStore(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	seedReconcileEngagement(t, st, "eng-active", domain.EngagementActive, now)
	seedReconcileEngagement(t, st, "eng-active-2", domain.EngagementActive, now)
	seedReconcileEngagement(t, st, "eng-draft", domain.EngagementDraft, now)
	seedReconcileEngagement(t, st, "eng-archived", domain.EngagementArchived, now)

	// Non-terminal sessions protect their container/VM IDs.
	seedReconcileSession(t, st, "sess-creating", "eng-active", domain.SessionStatusCreating, domain.SessionProviderDind, "c-create", "", now)
	seedReconcileSession(t, st, "sess-running", "eng-active", domain.SessionStatusRunning, domain.SessionProviderDind, "c-run", "", now)
	seedReconcileSession(t, st, "sess-vm", "eng-active", domain.SessionStatusRunning, domain.SessionProviderQemu, "q-runner", "q-runner", now)
	// Terminal sessions are not protected: leaked containers are reclaimed.
	seedReconcileSession(t, st, "sess-stopped", "eng-active", domain.SessionStatusStopped, domain.SessionProviderDind, "c-stopped", "", now)
	seedReconcileSession(t, st, "sess-cleaned", "eng-active", domain.SessionStatusCleaned, domain.SessionProviderDind, "c-cleaned", "", now)
	seedReconcileSession(t, st, "sess-failed", "eng-active", domain.SessionStatusFailed, domain.SessionProviderDind, "c-failed", "", now)
	seedReconcileSession(t, st, "sess-other", "eng-active-2", domain.SessionStatusRunning, domain.SessionProviderDind, "c-other", "", now)

	dind := newReconcileFakeRuntime()
	dind.refs["eng-active"] = []runtime.WorkloadRef{
		{ID: "c-create", Provider: runtime.ProviderDind, EngagementID: "eng-active"},
		{ID: "c-run", Provider: runtime.ProviderDind, EngagementID: "eng-active"},
		{ID: "c-stopped", Provider: runtime.ProviderDind, EngagementID: "eng-active", SessionID: "sess-stopped"},
		{ID: "c-cleaned", Provider: runtime.ProviderDind, EngagementID: "eng-active"},
		{ID: "c-failed", Provider: runtime.ProviderDind, EngagementID: "eng-active"},
		{ID: "orphan-dind", Provider: runtime.ProviderDind, EngagementID: "eng-active", RunID: "run-1", NodeID: "node-1", SessionID: "sess-gone"},
		{ID: "  ", Provider: runtime.ProviderDind, EngagementID: "eng-active"},
	}
	dind.refs["eng-active-2"] = []runtime.WorkloadRef{
		{ID: "c-other", Provider: runtime.ProviderDind, EngagementID: "eng-active-2"},
		{ID: "orphan-dind-2", Provider: runtime.ProviderDind, EngagementID: "eng-active-2"},
	}
	qemu := newReconcileFakeRuntime()
	qemu.refs["eng-active"] = []runtime.WorkloadRef{
		{ID: "q-runner", Provider: runtime.ProviderQEMU, EngagementID: "eng-active"},
		{ID: "orphan-qemu", Provider: runtime.ProviderQEMU, EngagementID: "eng-active", RunID: "run-vm", NodeID: "node-vm", Labels: map[string]string{"rt.overlay": "vm-0123456789abcdef01234567.qcow2"}},
	}
	qemu.refs["eng-active-2"] = []runtime.WorkloadRef{}

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	runtimes := map[string]runtime.RuntimeProvider{
		runtime.ProviderDind: dind,
		runtime.ProviderQEMU: qemu,
	}

	require.NoError(t, ReconcileOrphans(ctx, st, runtimes, logger, now))

	// Only active engagements are reconciled.
	dindCalls, dindCleaned := dind.snapshot()
	qemuCalls, qemuCleaned := qemu.snapshot()
	require.Equal(t, []string{"eng-active", "eng-active-2"}, dindCalls)
	require.Equal(t, []string{"eng-active", "eng-active-2"}, qemuCalls)

	cleanedByKey := map[string]runtime.WorkloadRef{}
	for _, ref := range append(append([]runtime.WorkloadRef(nil), dindCleaned...), qemuCleaned...) {
		cleanedByKey[ref.Provider+"/"+ref.ID] = ref
	}
	require.Len(t, cleanedByKey, 6)
	for _, key := range []string{
		"dind/c-stopped", "dind/c-cleaned", "dind/c-failed", "dind/orphan-dind", "dind/orphan-dind-2", "qemu/orphan-qemu",
	} {
		ref, ok := cleanedByKey[key]
		require.True(t, ok, key)
		require.True(t, ref.Cleanup.Remove, "orphan cleanup must remove provider ephemeral disks: %s", key)
	}
	for _, preserved := range []string{"dind/c-create", "dind/c-run", "dind/c-other", "qemu/q-runner"} {
		require.NotContains(t, cleanedByKey, preserved)
	}

	events := decodeOrphanEvents(t, st, ctx)
	require.Len(t, events, 6)
	seen := map[string]bool{}
	for _, payload := range events {
		key := payload["provider"].(string) + "/" + payload["container_id"].(string)
		seen[key] = true
		require.NotEmpty(t, payload["engagement_id"])
	}
	for key := range cleanedByKey {
		require.True(t, seen[key], key)
	}
	var orphanEvent map[string]any
	for _, payload := range events {
		if payload["container_id"] == "orphan-dind" {
			orphanEvent = payload
		}
	}
	require.NotNil(t, orphanEvent)
	require.Equal(t, "eng-active", orphanEvent["engagement_id"])
	require.Equal(t, runtime.ProviderDind, orphanEvent["provider"])
	require.Equal(t, "run-1", orphanEvent["run_id"])
	require.Equal(t, "node-1", orphanEvent["node_id"])
	require.Equal(t, "sess-gone", orphanEvent["session_id"])
	require.NoError(t, st.VerifyEventChain(ctx))
	require.NotEmpty(t, logs.String())
}

func TestReconcileOrphansNoOrphansNoEvents(t *testing.T) {
	ctx := context.Background()
	st := openReconcileTestStore(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	seedReconcileEngagement(t, st, "eng-ok", domain.EngagementActive, now)
	seedReconcileSession(t, st, "sess-ok", "eng-ok", domain.SessionStatusRunning, domain.SessionProviderDind, "c-ok", "", now)

	dind := newReconcileFakeRuntime()
	dind.refs["eng-ok"] = []runtime.WorkloadRef{{ID: "c-ok", Provider: runtime.ProviderDind, EngagementID: "eng-ok"}}
	qemu := newReconcileFakeRuntime()

	require.NoError(t, ReconcileOrphans(ctx, st, map[string]runtime.RuntimeProvider{
		runtime.ProviderDind: dind,
		runtime.ProviderQEMU: qemu,
	}, nil, now))

	_, cleaned := dind.snapshot()
	require.Empty(t, cleaned)
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "orphan_cleaned", Limit: 10})
	require.NoError(t, err)
	require.Empty(t, events)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestReconcileOrphansUsesDetachedContextForCleanupAndEvent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st := openReconcileTestStore(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	seedReconcileEngagement(t, st, "eng-cancel", domain.EngagementActive, now)
	// Terminal session leaks a container; parent ctx is cancelled during
	// cleanup to prove cleanup and event append use detached contexts.
	seedReconcileSession(t, st, "sess-done", "eng-cancel", domain.SessionStatusStopped, domain.SessionProviderDind, "c-gone", "", now)

	dind := newReconcileFakeRuntime()
	dind.refs["eng-cancel"] = []runtime.WorkloadRef{{ID: "orphan-cancel", Provider: runtime.ProviderDind, EngagementID: "eng-cancel"}}
	var cleanupSawLiveCtx bool
	dind.onCleanup = func(runtime.WorkloadRef) {
		cancel()
		// cleanupCtx is created before cancel; once parent is cancelled,
		// WithoutCancel keeps it live. Check on next tick after cancellation.
		cleanupSawLiveCtx = dind.cleanupCtxs[len(dind.cleanupCtxs)-1].Err() == nil
	}

	require.NoError(t, ReconcileOrphans(ctx, st, map[string]runtime.RuntimeProvider{
		runtime.ProviderDind: dind,
	}, nil, now))

	// Because cleanup was invoked with the detached context, it stayed live
	// after parent cancellation and the audit event was still appended with a
	// detached context.
	require.True(t, cleanupSawLiveCtx)
	_, cleaned := dind.snapshot()
	require.Len(t, cleaned, 1)
	require.Equal(t, "orphan-cancel", cleaned[0].ID)
	require.True(t, ctx.Err() != nil)
	events, err := st.ListEventsFiltered(context.Background(), store.EventFilter{Kind: "orphan_cleaned", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NoError(t, st.VerifyEventChain(context.Background()))
}

func TestReconcileOrphansAggregatesErrorsAndContinues(t *testing.T) {
	t.Run("nil store", func(t *testing.T) {
		err := ReconcileOrphans(context.Background(), nil, nil, nil, time.Time{})
		require.Error(t, err)
	})

	t.Run("provider reconcile and cleanup errors are returned", func(t *testing.T) {
		ctx := context.Background()
		st := openReconcileTestStore(t)
		now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		seedReconcileEngagement(t, st, "eng-err", domain.EngagementActive, now)

		badList := newReconcileFakeRuntime()
		badList.reconcileErr = errors.New("list failed")
		badCleanup := newReconcileFakeRuntime()
		badCleanup.refs["eng-err"] = []runtime.WorkloadRef{{ID: "orphan-fail", Provider: "badcleanup", EngagementID: "eng-err"}}
		badCleanup.cleanupErr = errors.New("remove failed")
		good := newReconcileFakeRuntime()
		good.refs["eng-err"] = []runtime.WorkloadRef{{ID: "orphan-good", Provider: "good", EngagementID: "eng-err"}}

		var logs bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		err := ReconcileOrphans(ctx, st, map[string]runtime.RuntimeProvider{
			"badlist":    badList,
			"badcleanup": badCleanup,
			"good":       good,
		}, logger, now)
		require.Error(t, err)
		require.ErrorContains(t, err, "badlist")
		require.ErrorContains(t, err, "list failed")
		require.ErrorContains(t, err, "badcleanup")
		require.ErrorContains(t, err, "remove failed")

		_, goodCleaned := good.snapshot()
		require.Len(t, goodCleaned, 1)
		require.Equal(t, "orphan-good", goodCleaned[0].ID)

		events := decodeOrphanEvents(t, st, ctx)
		require.Len(t, events, 1)
		require.Equal(t, "orphan-good", events[0]["container_id"])
		require.Contains(t, logs.String(), "orphan cleanup failed")
		require.NoError(t, st.VerifyEventChain(ctx))
	})
}

func TestReconcileOrphansPreservesCreatingSessionLabeledWorkloads(t *testing.T) {
	ctx := context.Background()
	st := openReconcileTestStore(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	seedReconcileEngagement(t, st, "eng-creating", domain.EngagementActive, now)

	// A creating session may not have persisted ContainerID/VMID yet while its
	// workload already exists in the runtime and carries session labels.
	seedReconcileSession(t, st, "sess-creating", "eng-creating", domain.SessionStatusCreating, domain.SessionProviderDind, "", "", now)
	// Terminal sessions never protect labeled workloads; leaked containers are
	// still reconciled.
	seedReconcileSession(t, st, "sess-terminal", "eng-creating", domain.SessionStatusStopped, domain.SessionProviderDind, "", "", now)

	dind := newReconcileFakeRuntime()
	dind.refs["eng-creating"] = []runtime.WorkloadRef{
		{ID: "c-new", Provider: runtime.ProviderDind, EngagementID: "eng-creating", SessionID: "sess-creating"},
		{ID: "c-new-label-rt", Provider: runtime.ProviderDind, EngagementID: "eng-creating", Labels: map[string]string{runtime.LabelSession: "sess-creating"}},
		{ID: "c-new-label-session-id", Provider: runtime.ProviderDind, EngagementID: "eng-creating", Labels: map[string]string{"session_id": "sess-creating"}},
		{ID: "c-terminal", Provider: runtime.ProviderDind, EngagementID: "eng-creating", SessionID: "sess-terminal"},
		{ID: "c-terminal-label", Provider: runtime.ProviderDind, EngagementID: "eng-creating", Labels: map[string]string{runtime.LabelSession: "sess-terminal"}},
	}

	require.NoError(t, ReconcileOrphans(ctx, st, map[string]runtime.RuntimeProvider{
		runtime.ProviderDind: dind,
	}, nil, now))

	_, cleaned := dind.snapshot()
	require.Len(t, cleaned, 2)
	cleanedIDs := map[string]bool{}
	for _, ref := range cleaned {
		cleanedIDs[ref.ID] = true
	}
	require.NotContains(t, cleanedIDs, "c-new")
	require.NotContains(t, cleanedIDs, "c-new-label-rt")
	require.NotContains(t, cleanedIDs, "c-new-label-session-id")
	require.True(t, cleanedIDs["c-terminal"])
	require.True(t, cleanedIDs["c-terminal-label"])

	events := decodeOrphanEvents(t, st, ctx)
	require.Len(t, events, 2)
	eventIDs := map[string]bool{}
	for _, payload := range events {
		id, _ := payload["container_id"].(string)
		eventIDs[id] = true
	}
	require.False(t, eventIDs["c-new"])
	require.False(t, eventIDs["c-new-label-rt"])
	require.False(t, eventIDs["c-new-label-session-id"])
	require.True(t, eventIDs["c-terminal"])
	require.True(t, eventIDs["c-terminal-label"])
	require.NoError(t, st.VerifyEventChain(ctx))
}
