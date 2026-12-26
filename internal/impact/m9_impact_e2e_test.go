package impact_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/impact"
)

func TestM9ImpactE2ESecurity(t *testing.T) {
	// Destructive action on a server-kind target is denied even with approvals requested.
	env := newImpactEnv(t, impactOpts{collection: true, targetKind: domain.AssignedTargetServer})
	req := baseImpactRequest(env)
	req.Action = "canary_delete_restore"
	req.Destructive = true
	_, err := env.svc.Execute(context.Background(), req)
	require.ErrorIs(t, err, impact.ErrImpactDestructiveDenied)
	require.Equal(t, 0, env.session.callCount())

	// Preconditions false denies before any backup/command.
	env2 := newImpactEnv(t, impactOpts{})
	req2 := baseImpactRequest(env2)
	_, err = env2.svc.Execute(context.Background(), req2)
	require.ErrorIs(t, err, impact.ErrImpactPreconditions)
	require.Equal(t, 0, env2.session.callCount())

	// Wiper/DoS actions are not in the fixed allowlist.
	for _, bad := range []string{"wiper", "ransomware", "dos", "http_flood"} {
		_, ok := impact.LookupAction(bad)
		require.False(t, ok, bad)
	}
	// Path traversal/outside prefix rejected before backup.
	env3 := newImpactEnv(t, impactOpts{collection: true})
	req3 := baseImpactRequest(env3)
	req3.TargetPath = "/etc/passwd"
	_, err = env3.svc.Execute(context.Background(), req3)
	require.ErrorIs(t, err, impact.ErrImpactPathInvalid)
}
