package trajectory

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/store"
)

func TestTrajectoryRewardEventSanitized(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	const sentinel = "192.0.2.55"
	sanitize := func(v string) string { return strings.ReplaceAll(v, sentinel, "[REDACTED-IP]") }

	err = st.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		return appendTrajectoryRewardedEventTx(ctx, conn, sanitize, "run-reward", "traj-"+sentinel, 2, 1.5, time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC))
	})
	require.NoError(t, err)

	events, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-reward", Kind: "trajectory_rewarded"})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, sentinel)
	require.Contains(t, events[0].PayloadJSON, "[REDACTED-IP]")
	// Direct event insert hash and the global chain verify.
	require.NoError(t, st.VerifyEventChain(ctx))

	// Dedupe compares sanitized payload: same input does not append twice.
	err = st.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		return appendTrajectoryRewardedEventTx(ctx, conn, sanitize, "run-reward", "traj-"+sentinel, 2, 1.5, time.Date(2026, 12, 27, 1, 1, 0, 0, time.UTC))
	})
	require.NoError(t, err)
	events, err = st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-reward", Kind: "trajectory_rewarded"})
	require.NoError(t, err)
	require.Len(t, events, 1)
}
