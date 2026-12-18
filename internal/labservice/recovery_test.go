package labservice

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/labrunner"
)

func TestCleanupExpiredAndReconcileRecoverStoppingRowsIdempotently(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	// Simulate a stop transition committed by the API whose stop job was lost
	// or failed to enqueue: row is stopping/requested with live resources.
	stoppingRow, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "appr-recover-1",
	})
	require.NoError(t, err)
	require.NoError(t, st.RequestLabServiceStop(ctx, stoppingRow.ID, clk.t))
	row, err := st.GetLabService(ctx, stoppingRow.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, row.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, row.CleanupState)
	require.Contains(t, fr.containers, stoppingRow.ContainerID)

	require.NoError(t, m.CleanupExpired(ctx, clk.t))
	cleaned, err := st.GetLabService(ctx, stoppingRow.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.NotContains(t, fr.containers, stoppingRow.ContainerID)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.Equal(t, 1, fr.containerRemoveAttempts[stoppingRow.ContainerID])

	// Second maintenance pass is a no-op: no duplicate cleanup side effects.
	require.NoError(t, m.CleanupExpired(ctx, clk.t))
	require.Equal(t, 1, fr.containerRemoveAttempts[stoppingRow.ContainerID])

	// Reconcile itself also recovers stopping rows when invoked directly.
	reconcileRow, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-2", ServiceName: "sliver", ApprovalID: "appr-recover-2",
	})
	require.NoError(t, err)
	require.NoError(t, st.RequestLabServiceStop(ctx, reconcileRow.ID, clk.t))
	require.Contains(t, fr.containers, reconcileRow.ContainerID)
	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	cleaned, err = st.GetLabService(ctx, reconcileRow.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.NotContains(t, fr.containers, reconcileRow.ContainerID)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.Equal(t, 1, fr.containerRemoveAttempts[reconcileRow.ContainerID])

	// Idempotent second reconcile does not touch cleaned resources again.
	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	require.Equal(t, 1, fr.containerRemoveAttempts[reconcileRow.ContainerID])
}

func TestCleanupExpiredReapsStaleZeroExpiryCreatingRow(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	descriptor, ok := LookupDescriptor("sliver")
	require.True(t, ok)
	networks, volumes := ServiceResourceNames("eng-1", "sliver", "svc-zero", descriptor.NetworkProfile)
	require.Len(t, networks, 1)
	require.Len(t, volumes, 1)

	seed := func(id string, updatedAt time.Time) domain.LabService {
		svc := domain.LabService{
			ID: id, EngagementID: "eng-1", RunID: "run-zero", NodeID: "node-1",
			ServiceName: "sliver", ImageRef: "rt-lab-sliver:local",
			Status: domain.LabServiceStatusCreating, Health: domain.LabServiceHealthUnknown,
			CleanupState: domain.LabServiceCleanupStateNone, LabProfile: domain.LabProfileIsolated,
			ContainerID: "ctr-" + id, ApprovalID: "appr-" + id,
			CreatedAt: updatedAt, UpdatedAt: updatedAt,
		}
		require.NoError(t, st.CreateLabService(ctx, svc))
		fr.containers[svc.ContainerID] = &fakeCtr{Spec: labrunner.ContainerSpec{
			EngagementID: "eng-1", ServiceID: id, ServiceName: "sliver",
		}}
		return svc
	}

	// A stale creating row with no expires_at is force-cleaned.
	stale := seed("svc-zero-stale", clk.t.Add(-10*time.Minute))
	for _, n := range networks {
		fr.networks[n] = fakeNet{EngagementID: "eng-1"}
	}
	for _, v := range volumes {
		fr.volumes[v] = fakeVol{EngagementID: "eng-1"}
	}
	// A fresh creating row (still within its start timeout grace) is left alone
	// so maintenance never races an in-flight StartService.
	fresh := seed("svc-zero-fresh", clk.t.Add(-30*time.Second))

	require.NoError(t, m.CleanupExpired(ctx, clk.t))
	staleAfter, err := st.GetLabService(ctx, stale.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, staleAfter.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, staleAfter.CleanupState)
	require.NotContains(t, fr.containers, stale.ContainerID)
	require.Contains(t, fr.calls, "remove_container:"+stale.ContainerID)

	freshAfter, err := st.GetLabService(ctx, fresh.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCreating, freshAfter.Status)
	require.Equal(t, domain.LabServiceCleanupStateNone, freshAfter.CleanupState)
	require.Contains(t, fr.containers, fresh.ContainerID)

	// Once the start timeout plus safety margin elapses, the fresh row is
	// reaped too (zero expiry never stays stuck forever).
	require.NoError(t, m.CleanupExpired(ctx, clk.t.Add(3*time.Minute)))
	freshAfter, err = st.GetLabService(ctx, fresh.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, freshAfter.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, freshAfter.CleanupState)
	require.NotContains(t, fr.containers, fresh.ContainerID)
}
