package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/vault"
)

func createCleanupTestSession(t *testing.T, h *harness, sess domain.Session) {
	t.Helper()
	if sess.Status == "" {
		sess.Status = domain.SessionStatusRunning
	}
	if sess.CleanupSpecJSON == "" {
		sess.CleanupSpecJSON = "{}"
	}
	if sess.MetadataJSON == "" {
		sess.MetadataJSON = "{}"
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = *h.now
	}
	if sess.UpdatedAt.IsZero() {
		sess.UpdatedAt = *h.now
	}
	require.NoError(t, h.st.CreateSession(h.ctx, sess))
}

func TestRegisterCleanupExecutorsPreservesDefaultSessionSemantics(t *testing.T) {
	h, run := newCleanupOrchestratorHarness(t)
	createCleanupTestSession(t, h, domain.Session{
		ID: "sess-default", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-default",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
		ImageRef: "alpine:3.22", ContainerID: "cid-default",
	})
	seedCleanupAction(t, h, domain.CleanupAction{
		ID: "clean-default-session", RunID: run.ID, Kind: domain.CleanupKindSession,
		TargetRef: "session:sess-default", CommandJSON: "{}",
	})
	rt := &fakeCleanupRuntime{}
	orch := &CleanupOrchestrator{
		Store:    h.st,
		Runtimes: map[string]runtime.RuntimeProvider{"dind": rt},
		Now:      func() time.Time { return *h.now },
	}
	attackExecs := &attack.CleanupExecutors{
		Store: h.st, Redactor: vault.NewRedactor(), Now: func() time.Time { return *h.now },
	}
	require.NoError(t, orch.RegisterCleanupExecutors(attackExecs))
	_, overridden := orch.Executors[domain.CleanupKindSession]
	require.False(t, overridden, "attack registry must not override the built-in session executor")
	require.NotNil(t, orch.Executors[domain.CleanupKindPersistence])
	require.NotNil(t, orch.Executors[domain.CleanupKindFile])

	report, err := orch.RunForRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, report.Actions, 1)
	require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
	require.Contains(t, report.Actions[0].AttestationJSON, `"executor":"session_runtime"`)
	require.Contains(t, report.Actions[0].AttestationJSON, `"verified":true`)
	refs := rt.cleanedRefs()
	require.Len(t, refs, 1)
	ref := refs[0]
	require.Equal(t, "cid-default", ref.ID)
	require.Equal(t, runtime.KindSession, ref.Kind)
	require.True(t, ref.Cleanup.Remove)
	require.Equal(t, testEngagementID, ref.EngagementID)
	require.Equal(t, run.ID, ref.RunID)
	require.Equal(t, "node-default", ref.NodeID)
	require.Equal(t, "sess-default", ref.SessionID)
	require.Equal(t, "alpine:3.22", ref.ImageRef)
}

func TestCleanupOrchestratorQEMUSessionRetentionIdentityAndFailClosed(t *testing.T) {
	t.Run("remove false retains overlay with complete identity", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		createCleanupTestSession(t, h, domain.Session{
			ID: "sess-qemu-retain", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-q",
			Provider: domain.SessionProviderQemu, Kind: domain.SessionKindShell,
			ImageRef: "base.qcow2", VMID: "qemu-vm-retain",
		})
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-qemu-retain", RunID: run.ID, Kind: domain.CleanupKindSession,
			TargetRef:   "session:sess-qemu-retain",
			CommandJSON: `{"session_id":"sess-qemu-retain","provider":"qemu","container_id":"qemu-vm-retain","node_id":"node-q","image_ref":"base.qcow2","remove":false}`,
		})
		rt := &fakeCleanupRuntime{}
		orch := &CleanupOrchestrator{
			Store:    h.st,
			Runtimes: map[string]runtime.RuntimeProvider{"qemu": rt},
			Now:      func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.Contains(t, report.Actions[0].AttestationJSON, `"remove":false`)
		require.Contains(t, report.Actions[0].AttestationJSON, `"kind":"vm"`)
		require.Contains(t, report.Actions[0].AttestationJSON, `"verified":true`)
		refs := rt.cleanedRefs()
		require.Len(t, refs, 1)
		ref := refs[0]
		require.Equal(t, runtime.KindVM, ref.Kind)
		require.False(t, ref.Cleanup.Remove, "remove:false must preserve the QEMU overlay")
		require.Equal(t, testEngagementID, ref.EngagementID)
		require.Equal(t, run.ID, ref.RunID)
		require.Equal(t, "node-q", ref.NodeID)
		require.Equal(t, "sess-qemu-retain", ref.SessionID)
		require.Equal(t, "base.qcow2", ref.ImageRef)
	})

	t.Run("remove true carries complete overlay identity", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		createCleanupTestSession(t, h, domain.Session{
			ID: "sess-qemu-remove", EngagementID: testEngagementID, RunID: run.ID, NodeID: "node-q",
			Provider: domain.SessionProviderQemu, Kind: domain.SessionKindShell,
			ImageRef: "base.qcow2", VMID: "qemu-vm-remove",
		})
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-qemu-remove", RunID: run.ID, Kind: domain.CleanupKindSession,
			TargetRef:   "session:sess-qemu-remove",
			CommandJSON: `{"session_id":"sess-qemu-remove","provider":"qemu","container_id":"qemu-vm-remove","remove":true}`,
		})
		rt := &fakeCleanupRuntime{}
		orch := &CleanupOrchestrator{
			Store:    h.st,
			Runtimes: map[string]runtime.RuntimeProvider{"qemu": rt},
			Now:      func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, report.Actions[0].Status)
		require.Contains(t, report.Actions[0].AttestationJSON, `"remove":true`)
		require.Contains(t, report.Actions[0].AttestationJSON, `"kind":"vm"`)
		refs := rt.cleanedRefs()
		require.Len(t, refs, 1)
		ref := refs[0]
		require.Equal(t, runtime.KindVM, ref.Kind)
		require.True(t, ref.Cleanup.Remove)
		require.Equal(t, testEngagementID, ref.EngagementID)
		require.Equal(t, run.ID, ref.RunID)
		require.Equal(t, "node-q", ref.NodeID)
		require.Equal(t, "sess-qemu-remove", ref.SessionID)
		require.Equal(t, "base.qcow2", ref.ImageRef)
	})

	t.Run("missing overlay identity fails closed and is not verified", func(t *testing.T) {
		h, run := newCleanupOrchestratorHarness(t)
		createCleanupTestSession(t, h, domain.Session{
			ID: "sess-qemu-missing", EngagementID: testEngagementID, RunID: run.ID, NodeID: "",
			Provider: domain.SessionProviderQemu, Kind: domain.SessionKindShell,
			ImageRef: "base.qcow2", VMID: "qemu-vm-missing",
		})
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-qemu-missing", RunID: run.ID, Kind: domain.CleanupKindSession,
			TargetRef:   "session:sess-qemu-missing",
			CommandJSON: `{"session_id":"sess-qemu-missing","provider":"qemu","container_id":"qemu-vm-missing","remove":true}`,
		})
		rt := &fakeCleanupRuntime{}
		orch := &CleanupOrchestrator{
			Store:    h.st,
			Runtimes: map[string]runtime.RuntimeProvider{"qemu": rt},
			Now:      func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, run.ID)
		require.ErrorIs(t, err, ErrCleanupFailed)
		require.Equal(t, domain.CleanupStatusFailed, report.Actions[0].Status)
		require.Contains(t, report.Actions[0].AttestationJSON, "complete workload identity")
		require.Contains(t, report.Actions[0].AttestationJSON, "node_id")
		require.NotContains(t, report.Actions[0].AttestationJSON, `"verified":true`)
		require.Empty(t, rt.cleanedRefs(), "incomplete QEMU identity must not call Cleanup/remove")
		require.Contains(t, report.AttestationJSON, `"all_done":false`)
	})

	t.Run("cross-run session action rejected before runtime cleanup", func(t *testing.T) {
		h, runA := newCleanupOrchestratorHarness(t)
		runB := domain.Run{
			ID: "run-cleanup-cross-b", EngagementID: testEngagementID,
			Goal: "other", Origin: domain.OriginAPI, Status: domain.RunRunning,
			ModelRoutingJSON: "{}", CreatedAt: *h.now,
		}
		require.NoError(t, h.st.CreateRun(h.ctx, runB))
		createCleanupTestSession(t, h, domain.Session{
			ID: "sess-run-a", EngagementID: testEngagementID, RunID: runA.ID, NodeID: "node-a",
			Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell,
			ImageRef: "alpine:3.22", ContainerID: "cid-a",
		})
		seedCleanupAction(t, h, domain.CleanupAction{
			ID: "clean-cross-run", RunID: runB.ID, Kind: domain.CleanupKindSession,
			TargetRef: "session:sess-run-a", CommandJSON: `{"session_id":"sess-run-a","provider":"dind","container_id":"cid-a"}`,
		})
		rt := &fakeCleanupRuntime{}
		orch := &CleanupOrchestrator{
			Store:    h.st,
			Runtimes: map[string]runtime.RuntimeProvider{"dind": rt},
			Now:      func() time.Time { return *h.now },
		}
		report, err := orch.RunForRun(h.ctx, runB.ID)
		require.ErrorIs(t, err, ErrCleanupFailed)
		require.Equal(t, domain.CleanupStatusFailed, report.Actions[0].Status)
		require.Contains(t, report.Actions[0].AttestationJSON, "belongs to run")
		require.NotContains(t, report.Actions[0].AttestationJSON, `"verified":true`)
		require.Empty(t, rt.cleanedRefs())
	})
}

func TestSweepOrphanPersistenceLeavesActiveRunsAlone(t *testing.T) {
	h, activeRun := newCleanupOrchestratorHarness(t)
	require.Equal(t, domain.RunQueued, activeRun.Status)
	require.NoError(t, h.st.CreatePersistenceItem(h.ctx, domain.PersistenceItem{
		ID: "persist-active-orphan", EngagementID: testEngagementID, RunID: activeRun.ID,
		TechniqueID: "T1053.005", Target: "10.10.0.5", Description: "active orphan",
		RollbackStatus: domain.RollbackStatusPending, CleanupActionID: "",
	}))
	seedCleanupAction(t, h, domain.CleanupAction{
		ID: "clean-active-pending", RunID: activeRun.ID, Kind: domain.CleanupKindPersistence,
		TargetRef: "10.10.0.5",
	})
	h.eng.Cleanup = &CleanupOrchestrator{Store: h.st, Now: func() time.Time { return *h.now }}

	report, err := h.eng.SweepOrphanPersistence(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Zero(t, report.RunsProcessed)
	require.Zero(t, report.ItemsEscalated)
	require.Zero(t, report.ActionsDrained)
	items, err := h.st.ListPersistenceItemsByRun(h.ctx, activeRun.ID)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.RollbackStatusPending, items[0].RollbackStatus)
	action, err := h.st.GetCleanupAction(h.ctx, "clean-active-pending")
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusPending, action.Status)
	evs := h.events(activeRun.ID)
	require.Zero(t, eventCount(evs, "cleanup_failed"))
	require.Zero(t, eventCount(evs, "cleanup_attestation"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}
