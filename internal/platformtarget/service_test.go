package platformtarget_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platformtarget"
	"pwnix/internal/store"
)

func m10Engagement() domain.Engagement {
	now := time.Now().UTC()
	return domain.Engagement{
		ID: "eng-m10", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}
}

func validIdentityTarget() domain.AssignedPlatformTarget {
	return domain.AssignedPlatformTarget{
		ID: "tgt-identity", EngagementID: "eng-m10", Platform: "identity", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "https://login.assigned.example", AllowedHosts: []string{"login.assigned.example"},
		TenantID: "tenant-assigned", CredentialRef: "cred-identity", Status: "active",
		AssignedBy: "operator", AuthorizationNote: "assigned sandbox tenant",
	}
}

func TestPlatformTargetValidate(t *testing.T) {
	eng := m10Engagement()
	good := validIdentityTarget()
	require.NoError(t, platformtarget.Validate(good, eng))

	cases := []struct {
		name string
		mut  func(*domain.AssignedPlatformTarget)
	}{
		{"lab mode", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "lab" }},
		{"production mode", func(t *domain.AssignedPlatformTarget) { t.TargetMode = "production" }},
		{"no credential ref", func(t *domain.AssignedPlatformTarget) { t.CredentialRef = "" }},
		{"no auth note", func(t *domain.AssignedPlatformTarget) { t.AuthorizationNote = "" }},
		{"identity http", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "http://login.assigned.example" }},
		{"identity host not allowed", func(t *domain.AssignedPlatformTarget) { t.AllowedHosts = []string{"other.example"} }},
		{"identity userinfo", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://user:pass@login.assigned.example" }},
		{"identity query", func(t *domain.AssignedPlatformTarget) { t.Endpoint = "https://login.assigned.example?x=1" }},
		{"identity no tenant", func(t *domain.AssignedPlatformTarget) { t.TenantID = "" }},
		{"unknown platform", func(t *domain.AssignedPlatformTarget) { t.Platform = "ics" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.mut(&bad)
			require.Error(t, platformtarget.Validate(bad, eng))
		})
	}

	k8s := domain.AssignedPlatformTarget{
		ID: "tgt-k8s", EngagementID: "eng-m10", Platform: "kubernetes", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "https://k8s.assigned.example:6443", AllowedHosts: []string{"k8s.assigned.example"},
		ClusterFingerprint: "sha256:cluster", NamespaceAllowlist: []string{"assigned"},
		CredentialRef: "cred-k8s", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned cluster",
	}
	require.NoError(t, platformtarget.Validate(k8s, eng))
	k8s.NamespaceAllowlist = nil
	require.Error(t, platformtarget.Validate(k8s, eng))
	k8s.NamespaceAllowlist = []string{"assigned"}
	k8s.ClusterFingerprint = ""
	require.Error(t, platformtarget.Validate(k8s, eng))

	ep := domain.AssignedPlatformTarget{
		ID: "tgt-ep", EngagementID: "eng-m10", Platform: "endpoint", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "10.0.0.9:22", AllowedHosts: []string{"10.0.0.9"}, HostKeyFingerprint: "SHA256:host",
		CredentialRef: "cred-ep", Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned endpoint",
	}
	require.NoError(t, platformtarget.Validate(ep, eng))
	ep.HostKeyFingerprint = ""
	require.Error(t, platformtarget.Validate(ep, eng))
	ep.HostKeyFingerprint = "SHA256:host"
	ep.Endpoint = "10.0.0.10:22"
	require.Error(t, platformtarget.Validate(ep, eng))
	ep.Endpoint = "10.0.0.9:22/path"
	require.Error(t, platformtarget.Validate(ep, eng))

	inactive := eng
	inactive.Status = domain.EngagementArchived
	require.Error(t, platformtarget.Validate(good, inactive))
}

func TestPlatformTargetService(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "pt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.NoError(t, st.CreateEngagement(ctx, m10Engagement()))

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := &platformtarget.Service{Store: st, Now: func() time.Time { return now }}
	created, err := svc.Create(ctx, validIdentityTarget())
	require.NoError(t, err)
	require.Equal(t, "active", created.Status)

	dup := validIdentityTarget()
	dup.ID = "tgt-dup"
	_, err = svc.Create(ctx, dup)
	require.Error(t, err, "one active target per engagement/platform")

	active, err := svc.RequireActive(ctx, "eng-m10", "identity")
	require.NoError(t, err)
	require.Equal(t, created.ID, active.ID)
	_, err = svc.RequireActive(ctx, "eng-m10", "kubernetes")
	require.ErrorIs(t, err, platformtarget.ErrNoActiveTarget)

	disabled, err := svc.SetStatus(ctx, created.ID, "disabled")
	require.NoError(t, err)
	require.Equal(t, "disabled", disabled.Status)
	_, err = svc.RequireActive(ctx, "eng-m10", "identity")
	require.ErrorIs(t, err, platformtarget.ErrNoActiveTarget)

	back, err := svc.SetStatus(ctx, created.ID, "active")
	require.NoError(t, err)
	require.Equal(t, "active", back.Status)

	revoked, err := svc.SetStatus(ctx, created.ID, "revoked")
	require.NoError(t, err)
	require.Equal(t, "revoked", revoked.Status)
	_, err = svc.SetStatus(ctx, created.ID, "active")
	require.ErrorIs(t, err, platformtarget.ErrInvalidTransition, "no reactivation after revoked")

	bad := validIdentityTarget()
	bad.ID = "tgt-lab"
	bad.TargetMode = "lab"
	_, err = svc.Create(ctx, bad)
	require.Error(t, err)
}
