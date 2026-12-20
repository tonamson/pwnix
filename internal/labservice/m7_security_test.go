package labservice

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
)

func TestSecurityM7ServiceTTLAutoStopAndPersistedState(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	row, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-ttl", NodeID: "node-1",
		ServiceName: "sliver", ApprovalID: "appr-ttl", ActorID: "operator",
	})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, row.Status)
	require.Equal(t, domain.LabServiceHealthHealthy, row.Health)
	require.Equal(t, domain.LabServiceCleanupStateNone, row.CleanupState)
	require.False(t, row.ExpiresAt.IsZero())
	require.Contains(t, fr.containers, row.ContainerID)
	require.NotEmpty(t, fr.networks)
	require.NotEmpty(t, fr.volumes)

	// Persisted status/health/availability are readable from the store (the
	// same rows rtd exposes without touching dind).
	persisted, err := m.Status(ctx, "eng-1", row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, persisted.Status)
	require.Equal(t, domain.LabServiceHealthHealthy, persisted.Health)
	runnerRow, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, fr.name)
	require.NoError(t, err)
	require.True(t, runnerRow.Available)
	imageRow, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, "pwnix-lab-sliver:local")
	require.NoError(t, err)
	require.True(t, imageRow.Available)

	// Before TTL expiry maintenance is a no-op.
	require.NoError(t, m.CleanupExpired(ctx, row.ExpiresAt.Add(-time.Second)))
	still, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, still.Status)
	require.Contains(t, fr.containers, row.ContainerID)

	// At TTL, maintenance auto-stops and removes container/volume/networks.
	clk.t = row.ExpiresAt
	require.NoError(t, m.CleanupExpired(ctx, clk.t))
	cleaned, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.Equal(t, domain.LabServiceHealthUnknown, cleaned.Health)
	require.NotContains(t, fr.containers, row.ContainerID)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.Contains(t, fr.calls, "remove_container:"+row.ContainerID)

	stopped := eventsByKind(t, st, "lab_service_stopped")
	require.NotEmpty(t, stopped)
	require.Contains(t, stopped[len(stopped)-1].PayloadJSON, `"reason":"ttl_expired"`)
	require.Contains(t, stopped[len(stopped)-1].PayloadJSON, `"attestation":true`)
	cleanupEvents := eventsByKind(t, st, "lab_service_cleanup")
	require.NotEmpty(t, cleanupEvents)
	require.Contains(t, cleanupEvents[len(cleanupEvents)-1].PayloadJSON, `"attestation":true`)

	// Repeated maintenance is idempotent and never re-runs cleanup side effects.
	removeAttempts := fr.containerRemoveAttempts[row.ContainerID]
	require.NoError(t, m.CleanupExpired(ctx, clk.t.Add(time.Minute)))
	require.Equal(t, removeAttempts, fr.containerRemoveAttempts[row.ContainerID])
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestSecurityM7ServiceCleanupFailureRetriesOnceThenEscalates(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	row, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-cleanup", ServiceName: "sliver", ApprovalID: "appr-cleanup",
	})
	require.NoError(t, err)
	// Fail both attempts (first + one retry); cleanup must not fake success.
	fr.containerRemoveFailures[row.ContainerID] = 2
	err = m.StopService(ctx, "eng-1", row.ID, "operator_stop")
	require.Error(t, err)
	require.Equal(t, 2, fr.containerRemoveAttempts[row.ContainerID], "cleanup must be retried exactly once")
	require.Contains(t, fr.containers, row.ContainerID)

	failed, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, failed.Status)
	require.Equal(t, domain.LabServiceCleanupStateFailed, failed.CleanupState)
	require.Equal(t, domain.LabServiceHealthUnknown, failed.Health)
	require.NotEmpty(t, failed.LastError)

	escalations := eventsByKind(t, st, "lab_service_cleanup_failed")
	require.Len(t, escalations, 1)
	require.Contains(t, escalations[0].PayloadJSON, `"escalation":true`)
	require.Contains(t, escalations[0].PayloadJSON, `"cleanup_state":"failed"`)
	require.Empty(t, eventsByKind(t, st, "lab_service_cleanup"),
		"failed cleanup must never emit a verified cleanup attestation")

	// A later cleanup attempt can still retry and converge.
	require.NoError(t, m.StopService(ctx, "eng-1", row.ID, "retry_after_escalation"))
	cleaned, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.NotContains(t, fr.containers, row.ContainerID)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Transient single failure succeeds on the retry (attempt count 2).
	row2, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-retry-once", ServiceName: "sliver", ApprovalID: "appr-retry-once",
	})
	require.NoError(t, err)
	fr.containerRemoveFailures[row2.ContainerID] = 1
	require.NoError(t, m.StopService(ctx, "eng-1", row2.ID, "operator_stop"))
	require.Equal(t, 2, fr.containerRemoveAttempts[row2.ContainerID])
	cleaned2, err := st.GetLabService(ctx, row2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned2.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned2.CleanupState)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestSecurityM7OrphanReconcilePreservesActiveAndRefreshesAvailability(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	active, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-active", ServiceName: "sliver", ApprovalID: "appr-active",
	})
	require.NoError(t, err)
	require.Contains(t, fr.containers, active.ContainerID)
	activeNetworks := append([]string(nil), keysOf(fr.networks)...)
	activeVolumes := append([]string(nil), keysOf(fr.volumes)...)

	// Untracked engine-labelled resources for the same engagement.
	fr.containers["orphan-ctr-1"] = &fakeCtr{Spec: labrunner.ContainerSpec{EngagementID: "eng-1"}}
	fr.networks["pwnix-lab-orphan-net-1"] = fakeNet{EngagementID: "eng-1"}
	fr.volumes["pwnix-lab-orphan-vol-1"] = fakeVol{EngagementID: "eng-1"}

	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	require.Contains(t, fr.containers, active.ContainerID, "active service container must be preserved")
	for _, n := range activeNetworks {
		require.Contains(t, fr.networks, n, "active service network %s must be preserved", n)
	}
	for _, v := range activeVolumes {
		require.Contains(t, fr.volumes, v, "active service volume %s must be preserved", v)
	}
	require.NotContains(t, fr.containers, "orphan-ctr-1")
	require.NotContains(t, fr.networks, "pwnix-lab-orphan-net-1")
	require.NotContains(t, fr.volumes, "pwnix-lab-orphan-vol-1")
	require.Contains(t, fr.calls, "remove_container:orphan-ctr-1")
	require.Contains(t, fr.calls, "network_remove:pwnix-lab-orphan-net-1")
	require.Contains(t, fr.calls, "volume_remove:pwnix-lab-orphan-vol-1")

	orphanEvents := eventsByKind(t, st, "lab_orphan_removed")
	require.Len(t, orphanEvents, 3)
	for _, ev := range orphanEvents {
		require.Contains(t, ev.PayloadJSON, `"removed":true`)
	}
	// Availability refreshed by reconcile for rtd reads.
	runnerRow, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, fr.name)
	require.NoError(t, err)
	require.True(t, runnerRow.Available)
	imageRow, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindImage, active.ImageRef)
	require.NoError(t, err)
	require.True(t, imageRow.Available)

	// Unavailable runner reason is persisted honestly (no fake availability).
	fr.available = false
	fr.availReason = "dind unreachable"
	require.NoError(t, m.UpdateAvailability(ctx))
	runnerRow, err = st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, fr.name)
	require.NoError(t, err)
	require.False(t, runnerRow.Available)
	require.Contains(t, runnerRow.Reason, "dind unreachable")

	// Missing runtime container for an active service is reconciled to failed
	// with verified cleanup attestation and an event.
	delete(fr.containers, active.ContainerID)
	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	missing, err := st.GetLabService(ctx, active.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, missing.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, missing.CleanupState)
	require.NotEmpty(t, eventsByKind(t, st, "lab_service_reconcile_missing"))
	require.NoError(t, st.VerifyEventChain(ctx))
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSecurityM7LigoloAndSkippedServicesFailClosedNoResources(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	// ligolo-ng requires a privileged network baseline; it must fail closed
	// before any container/network/volume or row side effect.
	_, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-ligolo", ServiceName: "ligolo-ng", ApprovalID: "appr-ligolo",
	})
	require.Error(t, err)
	require.True(t, IsServiceUnavailable(err))
	require.Contains(t, strings.ToLower(err.Error()), "privileged")
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	require.NotContains(t, fr.calls, "create_container:ligolo-ng")
	rows, err := st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, rows)

	// Skipped/unavailable descriptors fail closed with their exact documented
	// reason and never start a container or report fake availability.
	for _, name := range []string{"responder", "caldera", "mythic", "empire"} {
		d, ok := LookupDescriptor(name)
		require.True(t, ok, name)
		require.NotEmpty(t, d.UnavailableReason, name)
		_, err := m.StartService(ctx, StartInput{
			EngagementID: "eng-1", RunID: "run-" + name, ServiceName: name, ApprovalID: "appr-" + name,
		})
		require.Error(t, err, name)
		require.True(t, IsServiceUnavailable(err), name)
		require.Contains(t, err.Error(), strings.TrimSpace(d.UnavailableReason), name)
	}
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
	rows, err = st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, rows)

	// QEMU adapter is explicitly notconfigured; as the primary runner it can
	// never make a service appear available or create resources.
	stQ, clkQ := newTestStoreAndClock(t)
	enableAllLab(t, stQ, clkQ.t)
	qemu := labrunner.NewQEMURunnerAdapter()
	qm := &Manager{Store: stQ, Runner: qemu, Now: clkQ.Now}
	_, err = qm.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-qemu", ServiceName: "sliver", ApprovalID: "appr-qemu",
	})
	require.Error(t, err)
	require.True(t, IsServiceUnavailable(err))
	require.Contains(t, err.Error(), "qemu runtime not installed")
	require.NoError(t, qm.UpdateAvailability(ctx))
	qRunner, err := stQ.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "qemu")
	require.NoError(t, err)
	require.False(t, qRunner.Available)
	require.Contains(t, qRunner.Reason, "qemu runtime not installed")
	qRows, err := stQ.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, qRows)
}
