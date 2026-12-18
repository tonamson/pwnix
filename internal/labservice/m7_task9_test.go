package labservice

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/labrunner"
)

func TestChiselStartTunnelRemoteSchema(t *testing.T) {
	d, ok := LookupDescriptor("chisel")
	require.True(t, ok)
	tunnel, ok := d.LookupAction("start_tunnel")
	require.True(t, ok)
	valid := []string{
		`{"remote":"10.0.0.5:445"}`,
		`{"remotes":["10.0.0.5:445","10.0.0.6:80"]}`,
		`{"remote":"10.0.0.5:445","listen_port":18080}`,
	}
	for _, raw := range valid {
		require.NoError(t, domain.ValidateActionInputJSON(tunnel.InputSchema, []byte(raw)), raw)
	}
	invalid := []string{
		`{}`,
		`{"remotes":[]}`,
		`{"remotes":["10.0.0.5:445","--socks5"]}`,
		`{"remote":"../etc/passwd"}`,
		`{"remote":"10.0.0.5:445","extra":true}`,
		`{"remotes":["10.0.0.5:445"],"remotes2":["x:1"]}`,
	}
	for _, raw := range invalid {
		require.Error(t, domain.ValidateActionInputJSON(tunnel.InputSchema, []byte(raw)), raw)
	}
}

func TestManagerAuxRunnerAvailabilityAndCleanupAll(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	wine := newFakeLabRunner()
	wine.name = "wine"
	wine.available = false
	wine.availReason = "rt-lab-wine:local skipped"
	qemu := newFakeLabRunner()
	qemu.name = "qemu"
	qemu.available = false
	qemu.availReason = labrunner.QEMUNotConfiguredReason
	m.AuxRunners = []labrunner.Runner{wine, qemu}
	require.NoError(t, m.UpdateAvailability(ctx))
	for _, want := range []struct {
		name, reason string
	}{
		{"wine", "rt-lab-wine:local skipped"},
		{"qemu", labrunner.QEMUNotConfiguredReason},
	} {
		row, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, want.name)
		require.NoError(t, err, want.name)
		require.False(t, row.Available, want.name)
		require.Contains(t, row.Reason, want.reason)
	}
	primary, err := st.GetLabAvailability(ctx, domain.LabAvailabilityKindRunner, "fake-runner")
	require.NoError(t, err)
	require.True(t, primary.Available)

	enableAllLab(t, st, clk.t)
	row, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "appr-1"})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, row.Status)
	require.NoError(t, m.CleanupAll(ctx, "operator_kill"))
	cleaned, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusCleaned, cleaned.Status)
	require.Equal(t, domain.LabServiceCleanupStateDone, cleaned.CleanupState)
	require.Empty(t, fr.containers)
	require.Empty(t, fr.networks)
	require.Empty(t, fr.volumes)
}

func TestResolveEnabledLabProfileDefaultDenyAndAllowed(t *testing.T) {
	pol := &domain.EngagementPolicy{EngagementID: "eng-1", Phase3Enabled: true, LabProfiles: []string{"lab-isolated"}}
	for name, tc := range map[string]struct {
		settings *domain.LabSettings
		pol      *domain.EngagementPolicy
	}{
		"nil settings":       {nil, pol},
		"empty global":       {&domain.LabSettings{}, pol},
		"nil policy":         {&domain.LabSettings{AllowedLabProfiles: []string{"lab-isolated"}}, nil},
		"phase3 disabled":    {&domain.LabSettings{AllowedLabProfiles: []string{"lab-isolated"}}, &domain.EngagementPolicy{EngagementID: "eng-1", LabProfiles: []string{"lab-isolated"}}},
		"empty engagement":   {&domain.LabSettings{AllowedLabProfiles: []string{"lab-isolated"}}, &domain.EngagementPolicy{EngagementID: "eng-1", Phase3Enabled: true}},
		"no shared profile":  {&domain.LabSettings{AllowedLabProfiles: []string{"lab-windows"}}, pol},
		"invalid global":     {&domain.LabSettings{AllowedLabProfiles: []string{"lab-home"}}, pol},
		"invalid engagement": {&domain.LabSettings{AllowedLabProfiles: []string{"lab-isolated"}}, &domain.EngagementPolicy{EngagementID: "eng-1", Phase3Enabled: true, LabProfiles: []string{"lab-home"}}},
	} {
		_, err := ResolveEnabledLabProfile(tc.settings, tc.pol)
		require.Error(t, err, name)
		require.True(t, IsServiceUnavailable(err), name)
	}
	profile, err := ResolveEnabledLabProfile(
		&domain.LabSettings{AllowedLabProfiles: []string{"lab-windows", "lab-isolated"}},
		&domain.EngagementPolicy{EngagementID: "eng-1", Phase3Enabled: true, LabProfiles: []string{"lab-isolated", "lab-windows"}},
	)
	require.NoError(t, err)
	require.Equal(t, domain.LabProfileIsolated, profile)
}

func TestStartServiceIdempotentPerApproval(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	first, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ServiceName: "sliver", ApprovalID: "appr-once", ActorID: "op",
	})
	require.NoError(t, err)
	containers := len(fr.containers)
	calls := len(fr.calls)
	replay, err := m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", ServiceName: "sliver", ApprovalID: "appr-once", ActorID: "op",
	})
	require.NoError(t, err)
	require.Equal(t, first.ID, replay.ID)
	require.Equal(t, containers, len(fr.containers), "idempotent replay must not create a second container")
	require.Equal(t, calls, len(fr.calls), "idempotent replay must not perform container/network side effects")
	rows, err := st.ListLabServicesByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 1)

	// Same approval cannot be rebound to another run or service.
	_, err = m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-2", ServiceName: "sliver", ApprovalID: "appr-once",
	})
	require.Error(t, err)
	require.True(t, IsServiceUnavailable(err))
	require.Contains(t, err.Error(), "already bound")
	_, err = m.StartService(ctx, StartInput{
		EngagementID: "eng-1", RunID: "run-1", ServiceName: "chisel", ApprovalID: "appr-once",
	})
	require.Error(t, err)
	require.True(t, IsServiceUnavailable(err))
	require.Len(t, fr.containers, containers)
}

func TestReconcileRefreshesRunningServiceHealth(t *testing.T) {
	ctx := context.Background()
	m, st, fr, clk := newTestManager(t)
	enableAllLab(t, st, clk.t)
	row, err := m.StartService(ctx, StartInput{EngagementID: "eng-1", RunID: "run-1", ServiceName: "sliver", ApprovalID: "appr-1"})
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceHealthHealthy, row.Health)
	fr.forceHealth = "unhealthy"
	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	updated, err := st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, updated.Status)
	require.Equal(t, domain.LabServiceHealthUnhealthy, updated.Health)
	// Recovery updates health back to healthy.
	fr.forceHealth = "healthy"
	require.NoError(t, m.Reconcile(ctx, "eng-1"))
	updated, err = st.GetLabService(ctx, row.ID)
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceHealthHealthy, updated.Health)
	// Audit chain remains valid.
	require.NoError(t, st.VerifyEventChain(ctx))
	_ = json.Valid
	_ = strings.Contains
}
