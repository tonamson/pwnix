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

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/runtime"
)

const cleanupTestSecret = "Sup3rSecret!"

type fakeCleanupExecutor struct {
	mu    sync.Mutex
	calls map[string]int
	order []string
	fn    func(ctx context.Context, action domain.CleanupAction) (string, string, error)
}

func (f *fakeCleanupExecutor) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[action.ID]++
	f.order = append(f.order, action.ID)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return "art-default", `{"verified":true}`, nil
	}
	return fn(ctx, action)
}

func (f *fakeCleanupExecutor) count(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[id]
}

type fakeCleanupRuntime struct {
	mu         sync.Mutex
	cleaned    []runtime.WorkloadRef
	cleanupErr error
}

func (f *fakeCleanupRuntime) Create(context.Context, runtime.WorkloadSpec) (runtime.WorkloadRef, error) {
	return runtime.WorkloadRef{}, runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Start(context.Context, runtime.WorkloadRef) error {
	return runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Exec(context.Context, runtime.WorkloadRef, []string, runtime.ExecOptions) (runtime.ExecResult, error) {
	return runtime.ExecResult{}, runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Logs(context.Context, runtime.WorkloadRef, int64) ([]byte, error) {
	return nil, runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Snapshot(context.Context, runtime.WorkloadRef, string) error {
	return runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Reset(context.Context, runtime.WorkloadRef, string) error {
	return runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Stop(context.Context, runtime.WorkloadRef, bool) error {
	return runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Cleanup(ctx context.Context, ref runtime.WorkloadRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleaned = append(f.cleaned, ref)
	return f.cleanupErr
}
func (f *fakeCleanupRuntime) Stats(context.Context, runtime.WorkloadRef) (runtime.WorkloadStats, error) {
	return runtime.WorkloadStats{}, runtime.ErrUnsupported
}
func (f *fakeCleanupRuntime) Reconcile(context.Context, string) ([]runtime.WorkloadRef, error) {
	return nil, nil
}

func (f *fakeCleanupRuntime) cleanedRefs() []runtime.WorkloadRef {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.WorkloadRef(nil), f.cleaned...)
}

func newCleanupOrchestratorHarness(t *testing.T) (*harness, domain.Run) {
	t.Helper()
	h := newHarness(t)
	h.seedEngagement()
	run := domain.Run{
		ID:               "run-cleanup-" + uuid.NewString(),
		EngagementID:     testEngagementID,
		Goal:             "cleanup orchestrator test",
		Origin:           domain.OriginAPI,
		Status:           domain.RunQueued,
		ModelRoutingJSON: "{}",
		CreatedAt:        *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	return h, run
}

func seedCleanupAction(t *testing.T, h *harness, action domain.CleanupAction) {
	t.Helper()
	if action.EngagementID == "" {
		action.EngagementID = testEngagementID
	}
	if action.Status == "" {
		action.Status = domain.CleanupStatusPending
	}
	if action.TargetRef == "" {
		action.TargetRef = "target:" + action.ID
	}
	if action.CommandJSON == "" {
		action.CommandJSON = "{}"
	}
	if action.CreatedAt.IsZero() {
		action.CreatedAt = *h.now
	}
	if action.UpdatedAt.IsZero() {
		action.UpdatedAt = *h.now
	}
	require.NoError(t, h.st.CreateCleanupAction(h.ctx, action))
}

func cleanupEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
	return payload
}

func TestCleanupOrchestratorRetriesOnceThenEscalates(t *testing.T) {
	h, run := newCleanupOrchestratorHarness(t)
	seedCleanupAction(t, h, domain.CleanupAction{
		ID: "clean-retry", RunID: run.ID, Kind: domain.CleanupKindPersistence, TargetRef: "host:dc01",
	})
	seedCleanupAction(t, h, domain.CleanupAction{
		ID: "clean-fail", RunID: run.ID, Kind: domain.CleanupKindAccount, TargetRef: "account:svc",
	})

	exec := &fakeCleanupExecutor{}
	retryAttempts := 0
	exec.fn = func(ctx context.Context, action domain.CleanupAction) (string, string, error) {
		switch action.ID {
		case "clean-retry":
			retryAttempts++
			if retryAttempts == 1 {
				return "", "", errors.New("transient cleanup error password=" + cleanupTestSecret)
			}
			return "art-clean-retry", `{"verified":true,"note":"password=` + cleanupTestSecret + `"}`, nil
		case "clean-fail":
			return "", "", errors.New("account cleanup exploded password=" + cleanupTestSecret)
		default:
			return "", "", errors.New("unknown action")
		}
	}
	orch := &CleanupOrchestrator{
		Store: h.st,
		Executors: map[domain.CleanupKind]CleanupExecutor{
			domain.CleanupKindPersistence: exec,
			domain.CleanupKindAccount:     exec,
		},
		Now: func() time.Time { return *h.now },
	}

	report, err := orch.RunForRun(h.ctx, run.ID)
	require.ErrorIs(t, err, ErrCleanupFailed)
	require.Equal(t, run.ID, report.RunID)
	require.Len(t, report.Actions, 2)
	require.NotContains(t, report.AttestationJSON, cleanupTestSecret)
	var att struct {
		RunID   string `json:"run_id"`
		AllDone bool   `json:"all_done"`
		Actions []struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Status string `json:"status"`
		} `json:"actions"`
	}
	require.NoError(t, json.Unmarshal([]byte(report.AttestationJSON), &att))
	require.Equal(t, run.ID, att.RunID)
	require.False(t, att.AllDone)
	require.Len(t, att.Actions, 2)
	statuses := map[string]string{}
	for _, item := range att.Actions {
		statuses[item.ID] = item.Status
	}
	require.Equal(t, string(domain.CleanupStatusDone), statuses["clean-retry"])
	require.Equal(t, string(domain.CleanupStatusFailed), statuses["clean-fail"])

	require.Equal(t, 2, exec.count("clean-retry"), "first action must fail once then succeed on retry")
	require.Equal(t, 2, exec.count("clean-fail"), "second action must be attempted exactly twice")

	retryGot, err := h.st.GetCleanupAction(h.ctx, "clean-retry")
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusDone, retryGot.Status)
	require.Equal(t, "art-clean-retry", retryGot.ResultArtifactID)
	require.Contains(t, retryGot.AttestationJSON, `"verified":true`)
	require.NotContains(t, retryGot.AttestationJSON, cleanupTestSecret)
	require.Contains(t, retryGot.AttestationJSON, "[REDACTED]")

	failGot, err := h.st.GetCleanupAction(h.ctx, "clean-fail")
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusFailed, failGot.Status)
	require.Empty(t, failGot.ResultArtifactID)
	require.Contains(t, failGot.AttestationJSON, `"attempts":2`)
	require.Contains(t, failGot.AttestationJSON, "[REDACTED]")
	require.NotContains(t, failGot.AttestationJSON, cleanupTestSecret)

	evs := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs, "cleanup_action"))
	require.Equal(t, 1, eventCount(evs, "cleanup_failed"))
	require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, cleanupTestSecret, "event %s leaked secret", ev.Kind)
		if ev.Kind == "cleanup_attestation" {
			payload := cleanupEventPayload(t, ev)
			require.Equal(t, run.ID, payload["run_id"])
			require.Equal(t, false, payload["all_done"])
			actions, ok := payload["actions"].([]any)
			require.True(t, ok)
			require.Len(t, actions, 2)
			for _, raw := range actions {
				item, ok := raw.(map[string]any)
				require.True(t, ok)
				require.Len(t, item, 3, "attestation rows must only contain id/kind/status")
				require.Contains(t, item, "id")
				require.Contains(t, item, "kind")
				require.Contains(t, item, "status")
			}
		}
	}
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	// Idempotent re-run: terminal actions are skipped, no duplicate events.
	report2, err2 := orch.RunForRun(h.ctx, run.ID)
	require.ErrorIs(t, err2, ErrCleanupFailed)
	require.Equal(t, report.AttestationJSON, report2.AttestationJSON)
	require.Equal(t, 2, exec.count("clean-retry"))
	require.Equal(t, 2, exec.count("clean-fail"))
	evs2 := h.events(run.ID)
	require.Equal(t, 1, eventCount(evs2, "cleanup_action"))
	require.Equal(t, 1, eventCount(evs2, "cleanup_failed"))
	require.Equal(t, 1, eventCount(evs2, "cleanup_attestation"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestCleanupOrchestratorAttestationAllDoneAndUnknownKind(t *testing.T) {
	t.Run("all actions done emits all_done true once", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-done", RunID: run.ID, Kind: domain.CleanupKindFile, TargetRef: "file:/tmp/x",
		})
		exec := &fakeCleanupExecutor{fn: func(ctx context.Context, action domain.CleanupAction) (string, string, error) {
			return "art-file", `{"verified":true}`, nil
		}}
		orch := &CleanupOrchestrator{
			Store: h.st,
			Executors: map[domain.CleanupKind]CleanupExecutor{
				domain.CleanupKindFile: exec,
			},
			Now: func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.NoError(t, err)
		var att map[string]any
		require.NoError(t, json.Unmarshal([]byte(report.AttestationJSON), &att))
		require.Equal(t, true, att["all_done"])
		require.Len(t, report.Actions, 1)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.Equal(t, "art-file", report.Actions[0].ResultArtifactID)
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_action"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		report2, err2 := orch.RunForRun(h.ctx, run.ID)
		require.NoError(t, err2)
		require.Equal(t, report.AttestationJSON, report2.AttestationJSON)
		require.Equal(t, 1, exec.count("clean-done"))
		evs2 := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs2, "cleanup_action"))
		require.Equal(t, 1, eventCount(evs2, "cleanup_attestation"))
	})

	t.Run("unknown kind fails closed with no fallback", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-dns", RunID: run.ID, Kind: domain.CleanupKindDNS, TargetRef: "dns:record",
		})
		orch := &CleanupOrchestrator{Store: h.st, Now: func() time.Time { return *h.now }}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.ErrorIs(t, err, ErrCleanupFailed)
		require.Len(t, report.Actions, 1)
		require.Equal(t, domain.CleanupStatusFailed, report.Actions[0].Status)
		require.Contains(t, report.AttestationJSON, `"all_done":false`)
		require.Contains(t, report.Actions[0].AttestationJSON, `"attempts":2`)
		require.Contains(t, report.Actions[0].AttestationJSON, "no executor registered for cleanup kind")
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})

	t.Run("default session executor calls runtime cleanup", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-session", RunID: run.ID, Kind: domain.CleanupKindSession,
			TargetRef: "session:sess-1", CommandJSON: `{"container_id":"cid-123","session_id":"sess-1","node_id":"node-1"}`,
		})
		rt := &fakeCleanupRuntime{}
		orch := &CleanupOrchestrator{
			Store:    h.st,
			Runtimes: map[string]runtime.RuntimeProvider{"dind": rt},
			Now:      func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, report.Actions, 1)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.Contains(t, report.AttestationJSON, `"all_done":true`)
		refs := rt.cleanedRefs()
		require.Len(t, refs, 1)
		require.Equal(t, "cid-123", refs[0].ID)
		require.Equal(t, "dind", refs[0].Provider)
		require.Equal(t, testEngagementID, refs[0].EngagementID)
		require.Equal(t, run.ID, refs[0].RunID)
		require.Equal(t, "sess-1", refs[0].SessionID)
		require.Equal(t, "node-1", refs[0].NodeID)
		require.Equal(t, runtime.KindSession, refs[0].Kind)
		require.True(t, refs[0].Cleanup.Remove)
		require.Contains(t, report.Actions[0].AttestationJSON, `"container_id":"cid-123"`)
		require.Contains(t, report.Actions[0].AttestationJSON, `"provider":"dind"`)
		require.Equal(t, 1, eventCount(h.events(run.ID), "cleanup_action"))
	})

	t.Run("default session executor resolves session row from target_ref", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		require.NoError(t, h.st.CreateSession(h.ctx, domain.Session{
			ID: "sess-row", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-row",
			Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
			Status: domain.SessionStatusRunning, ImageRef: "alpine:3.22", ContainerID: "cid-row",
			CleanupSpecJSON: "{}", MetadataJSON: "{}",
		}))
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-session-row", RunID: run.ID, Kind: domain.CleanupKindSession,
			TargetRef: "session:sess-row", CommandJSON: "{}",
		})
		rt := &fakeCleanupRuntime{}
		orch := &CleanupOrchestrator{
			Store:    h.st,
			Runtimes: map[string]runtime.RuntimeProvider{"dind": rt},
			Now:      func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		refs := rt.cleanedRefs()
		require.Len(t, refs, 1)
		require.Equal(t, "cid-row", refs[0].ID)
		require.Equal(t, "dind", refs[0].Provider)
		require.Equal(t, "sess-row", refs[0].SessionID)
		require.Equal(t, "node-row", refs[0].NodeID)
		require.Equal(t, "alpine:3.22", refs[0].ImageRef)
	})

	t.Run("default session executor fails closed without runtime and retries runtime errors", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-session-no-rt", RunID: run.ID, Kind: domain.CleanupKindSession,
			TargetRef: "session:sess-1", CommandJSON: `{"container_id":"cid-123"}`,
		})
		orch := &CleanupOrchestrator{Store: h.st, Now: func() time.Time { return *h.now }}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.ErrorIs(t, err, ErrCleanupFailed)
		require.Equal(t, domain.CleanupStatusFailed, report.Actions[0].Status)
		require.Contains(t, report.Actions[0].AttestationJSON, "no runtime provider configured")

		h2, run2 := newCleanupOrchestratorHarness(t)
		seedCleanupAction(t, h2, domain.CleanupAction{
			ID: "clean-session-rt-err", RunID: run2.ID, Kind: domain.CleanupKindSession,
			TargetRef: "session:sess-2", CommandJSON: `{"container_id":"cid-456"}`,
		})
		rt := &fakeCleanupRuntime{cleanupErr: errors.New("runtime cleanup failed password=" + cleanupTestSecret)}
		orch2 := &CleanupOrchestrator{
			Store:    h2.st,
			Runtimes: map[string]runtime.RuntimeProvider{"dind": rt},
			Now:      func() time.Time { return *h2.now },
		}
		report2, err2 := orch2.RunForRun(h2.ctx, run2.ID)
		require.ErrorIs(t, err2, ErrCleanupFailed)
		require.Len(t, rt.cleanedRefs(), 2, "default session cleanup must be retried once")
		require.Equal(t, domain.CleanupStatusFailed, report2.Actions[0].Status)
		require.NotContains(t, report2.Actions[0].AttestationJSON, cleanupTestSecret)
		require.NotContains(t, report2.AttestationJSON, cleanupTestSecret)
		for _, ev := range h2.events(run2.ID) {
			require.NotContains(t, ev.PayloadJSON, cleanupTestSecret)
		}
		require.NoError(t, h2.st.VerifyEventChain(h2.ctx))

		// Missing container_id metadata fails closed without calling any runtime.
		h3, run3 := newCleanupOrchestratorHarness(t)
		seedCleanupAction(t, h3, domain.CleanupAction{
			ID: "clean-session-no-meta", RunID: run3.ID, Kind: domain.CleanupKindSession,
			TargetRef: "session:sess-3", CommandJSON: `{}`,
		})
		rt3 := &fakeCleanupRuntime{}
		orch3 := &CleanupOrchestrator{
			Store:    h3.st,
			Runtimes: map[string]runtime.RuntimeProvider{"dind": rt3},
			Now:      func() time.Time { return *h3.now },
		}
		report3, err3 := orch3.RunForRun(h3.ctx, run3.ID)
		require.ErrorIs(t, err3, ErrCleanupFailed)
		require.Empty(t, rt3.cleanedRefs())
		require.Equal(t, domain.CleanupStatusFailed, report3.Actions[0].Status)
		require.Contains(t, report3.Actions[0].AttestationJSON, "requires container_id")
	})

	t.Run("nil store and empty run id fail clearly", func(t *testing.T) {
		orch := &CleanupOrchestrator{}
		report, err := orch.RunForRun(context.Background(), "run-x")
		require.Error(t, err)
		require.Contains(t, err.Error(), "store is not configured")
		require.Equal(t, "run-x", report.RunID)

		h, _ := newCleanupOrchestratorHarness(t)
		orch2 := &CleanupOrchestrator{Store: h.st}
		_, err = orch2.RunForRun(context.Background(), "   ")
		require.Error(t, err)
		require.Contains(t, err.Error(), "run_id is required")
	})
}

func newTerminalCleanupHarness(t *testing.T) (*harness, *fakeCleanupExecutor) {
	t.Helper()
	h := newHarness(t)
	h.seedAll(0)
	exec := &fakeCleanupExecutor{fn: func(ctx context.Context, action domain.CleanupAction) (string, string, error) {
		return "", "", errors.New("terminal cleanup failed password=" + cleanupTestSecret)
	}}
	h.eng.Cleanup = &CleanupOrchestrator{
		Store: h.st,
		Executors: map[domain.CleanupKind]CleanupExecutor{
			domain.CleanupKindPersistence: exec,
		},
		Now: func() time.Time { return *h.now },
	}
	return h, exec
}

func TestTerminalCleanupBestEffortFailureKeepsTerminalStatusAndNoDuplicate(t *testing.T) {
	t.Run("completed run", func(t *testing.T) {
		h, exec := newTerminalCleanupHarness(t)
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "complete cleanup", domain.OriginAPI, "")
		require.NoError(t, err)
		planNode := h.nodeByRole(run.ID, agents.RolePlanner)
		planNode.Status = domain.NodeDone
		planNode.OutputJSON = "{}"
		require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))
		require.NoError(t, h.st.CreateNode(h.ctx, domain.Node{
			ID: "report-" + run.ID, RunID: run.ID, Type: domain.NodeReport, AgentRole: agents.RoleReporter,
			Status: domain.NodeDone, Title: "Report", InputJSON: "{}", OutputJSON: "{}",
			CreatedAt: h.now.Add(time.Second), UpdatedAt: h.now.Add(time.Second),
		}))
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-complete", RunID: run.ID, Kind: domain.CleanupKindPersistence,
		})

		err = h.eng.ExecuteRun(h.ctx, run.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "cleanup")
		got, gerr := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.RunCompleted, got.Status)
		require.Equal(t, 2, exec.count("clean-complete"))
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		for _, ev := range evs {
			require.NotContains(t, ev.PayloadJSON, cleanupTestSecret)
		}
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		// Re-executing an already terminal run is a no-op with no duplicate cleanup.
		require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
		require.Equal(t, 2, exec.count("clean-complete"))
		evs2 := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs2, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs2, "cleanup_attestation"))
	})

	t.Run("stopped run", func(t *testing.T) {
		h, exec := newTerminalCleanupHarness(t)
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "stop cleanup", domain.OriginAPI, "")
		require.NoError(t, err)
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-stop", RunID: run.ID, Kind: domain.CleanupKindPersistence,
		})
		err = h.eng.StopRun(h.ctx, run.ID)
		require.Error(t, err)
		got, gerr := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.RunStopped, got.Status)
		require.Equal(t, 2, exec.count("clean-stop"))
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "run_stopped"))
		require.Equal(t, 1, eventCount(evs, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))

		require.NoError(t, h.eng.StopRun(h.ctx, run.ID))
		require.Equal(t, 2, exec.count("clean-stop"))
		evs2 := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs2, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs2, "cleanup_attestation"))
	})

	t.Run("failed run", func(t *testing.T) {
		h, exec := newTerminalCleanupHarness(t)
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "fail cleanup", domain.OriginAPI, "")
		require.NoError(t, err)
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-fail-run", RunID: run.ID, Kind: domain.CleanupKindPersistence,
		})
		err = h.eng.failRun(h.ctx, run, "", errors.New("boom"))
		require.Error(t, err)
		got, gerr := h.st.GetRun(h.ctx, run.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.RunFailed, got.Status)
		require.Equal(t, 2, exec.count("clean-fail-run"))
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_failed"))
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func TestCleanupOrchestratorTerminalMisconfiguredRecordsEvent(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	// A CleanupOrchestrator with no Store fails before emitting its own events;
	// the engine still records terminal cleanup failure and keeps the run state.
	h.eng.Cleanup = &CleanupOrchestrator{}
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "misconfigured cleanup", domain.OriginAPI, "")
	require.NoError(t, err)
	err = h.eng.StopRun(h.ctx, run.ID)
	require.Error(t, err)
	got, gerr := h.st.GetRun(h.ctx, run.ID)
	require.NoError(t, gerr)
	require.Equal(t, domain.RunStopped, got.Status)
	evs := h.events(run.ID)
	require.True(t, hasEventKind(evs, "cleanup_terminal_failed"))
	var payload map[string]any
	for _, ev := range evs {
		if ev.Kind == "cleanup_terminal_failed" {
			payload = cleanupEventPayload(t, ev)
		}
	}
	require.Equal(t, "run_stopped", payload["trigger"])
	require.Equal(t, false, payload["all_done"])
	require.Contains(t, payload["error"], "store is not configured")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
