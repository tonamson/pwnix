package engine

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/notify"
	"pwnix/internal/store"
)

type recordingLocalNotifier struct{ rows []notify.LocalNotification }

func (r *recordingLocalNotifier) CreateLocal(_ context.Context, n notify.LocalNotification) error {
	r.rows = append(r.rows, n)
	return nil
}

type denyDeliveryPolicy struct {
	allowed bool
	err     error
	calls   int
}

func (d *denyDeliveryPolicy) ExternalDeliveryAllowed(context.Context, string) (bool, error) {
	d.calls++
	return d.allowed, d.err
}

func TestU8NotifySuppressedRealJob(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	local := &recordingLocalNotifier{}
	policy := &denyDeliveryPolicy{allowed: false}
	eng := &Engine{
		Store: st, Notifier: &notify.Service{Store: st}, NotifyPolicy: policy, LocalNotifications: local,
	}
	payload := NotifyFindingPayload{
		FindingID: "f1", EventKind: "new_finding", EngagementID: "eng-1", Severity: "high", DedupeKey: "finding:f1:new_finding",
	}
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, payload))
	require.Equal(t, 1, policy.calls)
	require.Len(t, local.rows, 1)
	require.Equal(t, "incident", local.rows[0].Kind)
	require.Equal(t, "eng-1", local.rows[0].EngagementID)
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{Kind: "notification_suppressed", Limit: 10})
	require.NoError(t, err)
	require.Len(t, evs, 1)

	// Policy error fails closed (still suppressed, local row created).
	policy.err = errors.New("policy unavailable")
	require.NoError(t, eng.ExecuteNotifyFinding(ctx, payload))
	require.Len(t, local.rows, 2)
}
