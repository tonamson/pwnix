package partner

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/notify"
)

func TestPartnerNotificationService(t *testing.T) {
	env := newPartnerEnv(t)
	svc := NewPartnerNotificationService(env.st, func() time.Time { return env.now })
	// Non-partner engagement allows external delivery.
	allowed, err := svc.ExternalDeliveryAllowed(env.ctx, env.engID)
	require.NoError(t, err)
	require.True(t, allowed)

	_, err = env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	allowed, err = svc.ExternalDeliveryAllowed(env.ctx, env.engID)
	require.NoError(t, err)
	require.False(t, allowed)

	require.NoError(t, svc.CreateLocal(env.ctx, notify.LocalNotification{
		EngagementID: env.engID, Kind: "incident", Severity: "high", Summary: "finding=f1 event=new_finding",
	}))
	rows, err := svc.ListLocal(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "pending", rows[0].Status)
	require.NoError(t, svc.Acknowledge(env.ctx, rows[0].ID, "operator"))
	rows, err = svc.ListLocal(env.ctx, env.engID)
	require.NoError(t, err)
	require.Equal(t, "acknowledged", rows[0].Status)
	require.Equal(t, "operator", rows[0].AcknowledgedBy)

	require.Error(t, svc.CreateLocal(env.ctx, notify.LocalNotification{EngagementID: env.engID, Kind: "bad", Severity: "info"}))
}
