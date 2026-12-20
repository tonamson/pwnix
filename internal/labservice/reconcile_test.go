package labservice

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
)

func TestReconcileRemovesOrphansWithRetry(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)

	active, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1",
	})
	require.NoError(t, err)
	activeNet := active.NetworkName
	activeVol := ""
	for name := range fr.volumes {
		activeVol = name
	}
	require.NotEmpty(t, activeVol)

	// Untracked orphans for eng-1 and unrelated eng-2 resources.
	fr.containers["ctr-orphan"] = &fakeCtr{Spec: labrunner.ContainerSpec{EngagementID: "eng-1", ServiceName: "orphan"}}
	fr.networks["pwnix-lab-eng-1-orphan-net"] = fakeNet{EngagementID: "eng-1", Profile: labrunner.NetworkProfileIsolated}
	fr.volumes["pwnix-lab-eng-1-orphan-work"] = fakeVol{EngagementID: "eng-1"}
	fr.networkRemoveFailures["pwnix-lab-eng-1-orphan-net"] = 1
	fr.containers["ctr-eng2"] = &fakeCtr{Spec: labrunner.ContainerSpec{EngagementID: "eng-2", ServiceName: "other"}}
	fr.networks["pwnix-lab-eng-2-other-net"] = fakeNet{EngagementID: "eng-2", Profile: labrunner.NetworkProfileIsolated}
	fr.volumes["pwnix-lab-eng-2-other-work"] = fakeVol{EngagementID: "eng-2"}

	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	require.NotContains(t, fr.containers, "ctr-orphan")
	require.NotContains(t, fr.networks, "pwnix-lab-eng-1-orphan-net")
	require.NotContains(t, fr.volumes, "pwnix-lab-eng-1-orphan-work")
	require.Equal(t, 2, fr.networkRemoveAttempts["pwnix-lab-eng-1-orphan-net"])

	// Active service resources and other engagements are untouched.
	require.Contains(t, fr.containers, active.ContainerID)
	require.Contains(t, fr.networks, activeNet)
	require.Contains(t, fr.volumes, activeVol)
	require.Contains(t, fr.containers, "ctr-eng2")
	require.Contains(t, fr.networks, "pwnix-lab-eng-2-other-net")
	require.Contains(t, fr.volumes, "pwnix-lab-eng-2-other-work")

	removedEvents := eventsByKind(t, st, "lab_orphan_removed")
	require.NotEmpty(t, removedEvents)
	removedCount := 0
	for _, ev := range removedEvents {
		if strings.Contains(ev.PayloadJSON, `"removed":true`) {
			removedCount++
		}
	}
	require.Equal(t, 3, removedCount)
	summary := eventsByKind(t, st, "lab_service_reconcile")
	require.NotEmpty(t, summary)
	require.Contains(t, summary[len(summary)-1].PayloadJSON, `"missing_services":0`)

	// Availability refreshed.
	runnerAv, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "fake-runner")
	require.NoError(t, err)
	require.True(t, runnerAv.Available)
}

func TestReconcileOrphanRemovalFailureReturnsError(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	active, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	fr.volumes["pwnix-lab-eng-1-stuck-work"] = fakeVol{EngagementID: "eng-1"}
	fr.volumeRemoveFailures["pwnix-lab-eng-1-stuck-work"] = 2

	err = m.Reconcile(ctx, "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "pwnix-lab-eng-1-stuck-work")
	require.Contains(t, fr.volumes, "pwnix-lab-eng-1-stuck-work")
	require.Equal(t, 2, fr.volumeRemoveAttempts["pwnix-lab-eng-1-stuck-work"])
	// Active service untouched.
	require.Contains(t, fr.containers, active.ContainerID)
	require.Contains(t, fr.networks, active.NetworkName)
	// Failure event emitted with escalation.
	foundFailed := false
	for _, ev := range eventsByKind(t, st, "lab_orphan_removed") {
		if strings.Contains(ev.PayloadJSON, `"removed":false`) && strings.Contains(ev.PayloadJSON, `"escalation":true`) {
			foundFailed = true
		}
	}
	require.True(t, foundFailed)
	summary := eventsByKind(t, st, "lab_service_reconcile")
	require.Contains(t, summary[len(summary)-1].PayloadJSON, `"failures":1`)
}

func TestReconcileMarksMissingActiveRowFailedCleaned(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	svc, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	netName := svc.NetworkName
	volName := ""
	for name := range fr.volumes {
		volName = name
	}
	// Simulate runtime container vanished while networks/volumes remain.
	delete(fr.containers, svc.ContainerID)
	fr.containers["ctr-orphan"] = &fakeCtr{Spec: labrunner.ContainerSpec{EngagementID: "eng-1", ServiceName: "orphan"}}

	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	row, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, row.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, row.CleanupState)
	require.Equal(t, domain.LabServiceHealthUnknown, row.Health)
	require.False(t, row.StoppedAt.IsZero())
	require.Contains(t, row.LastError, "missing")
	require.NotContains(t, fr.containers, "ctr-orphan")
	require.NotContains(t, fr.networks, netName)
	require.NotContains(t, fr.volumes, volName)
	require.Len(t, eventsByKind(t, st, "lab_service_reconcile_missing"), 1)
	require.Empty(t, eventsByKind(t, st, "lab_service_cleanup_failed"))
}

func TestReconcileMissingRowCleanupFailureEscalates(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	svc, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	netName := svc.NetworkName
	delete(fr.containers, svc.ContainerID)
	fr.networkRemoveFailures[netName] = 2

	err = m.Reconcile(ctx, "eng-1")
	require.Error(t, err)
	row, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusFailed, row.Status)
	require.Equal(t, domain.LabServiceCleanupStateFailed, row.CleanupState)
	require.NotEmpty(t, row.LastError)
	require.NotContains(t, fr.containers, svc.ContainerID)
	require.Contains(t, fr.networks, netName)
	require.Equal(t, 2, fr.networkRemoveAttempts[netName])
	require.Len(t, eventsByKind(t, st, "lab_service_cleanup_failed"), 1)
	require.Contains(t, eventsByKind(t, st, "lab_service_cleanup_failed")[0].PayloadJSON, `"escalation":true`)
	require.Empty(t, eventsByKind(t, st, "lab_service_stopped"))
}

func TestReconcileInspectFailureKeepsActiveResources(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	svc, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "a1"})
	require.NoError(t, err)
	fr.failInspect = errors.New("inspect backend down")

	err = m.Reconcile(ctx, "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "inspect backend down")
	row, err := st.GetLabService(ctx, svc.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, row.Status)
	require.Contains(t, fr.containers, svc.ContainerID)
	require.Contains(t, fr.networks, svc.NetworkName)
}
