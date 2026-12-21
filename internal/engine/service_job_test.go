package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/queue"
	"pwnix/internal/services"
	"pwnix/internal/store"
)

func TestU3ServiceSessionOpValidationAndFailClosed(t *testing.T) {
	// U3 operations are additive: base U1 ops still reject extension fields.
	base := SessionOpPayload{Op: SessionOpStart, SessionID: "sess-1", Action: "listener"}
	require.Error(t, ValidateSessionOp(base), "base ops must reject U3 extension fields")
	require.NoError(t, ValidateSessionOp(SessionOpPayload{Op: SessionOpStart, SessionID: "sess-1"}))

	// Strict U3 validation.
	require.NoError(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpServiceAction, SessionID: "sess-1", Action: "list_sessions", InputJSON: `{}`}))
	require.NoError(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: "sess-1", InputJSON: `{"op":"start","protocol":"https","port":8443}`}))
	require.NoError(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpRoute, SessionID: "sess-1", InputJSON: `{"op":"add"}`}))
	require.Error(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpServiceAction, SessionID: "sess-1"}), "service_action requires action")
	require.Error(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: ""}))
	require.Error(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: "sess-1", InputJSON: `["not-object"]`}))
	require.Error(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: "sess-1", InputJSON: `{"op":"start"} trailing`}))
	require.Error(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: "sess-1", ApprovalID: "a"}))
	require.Error(t, ValidateU3SessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: "sess-1", Action: "bad action"}))
	require.Error(t, ValidateSessionOp(SessionOpPayload{Op: "unknown", SessionID: "sess-1"}))

	require.ElementsMatch(t, []string{"service_action", "listener", "route"}, U3SessionOps())
	require.True(t, IsU3SessionOp(SessionOpListener))
	require.False(t, IsU3SessionOp(SessionOpStart))
	require.Len(t, BaseSessionOps(), 7)

	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "eng-svc.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	eng := New(Config{Store: st, Queue: queue.NewSQLite(st.DB())})
	// Without a services manager, U3 ops fail closed on enqueue instead of
	// being accepted silently.
	_, err = eng.EnqueueSessionOp(context.Background(), SessionOpPayload{Op: SessionOpListener, SessionID: "sess-1", InputJSON: `{}`})
	require.Error(t, err)
	require.Contains(t, err.Error(), "service manager is not configured")

	// With a configured manager, unknown session fails at dispatch (not as an
	// unknown op rejection).
	eng.Services = &services.Manager{Store: st}
	require.NoError(t, eng.validateSessionOp(SessionOpPayload{Op: SessionOpListener, SessionID: "sess-missing", InputJSON: `{}`}))
	err = eng.ExecuteSessionOp(context.Background(), SessionOpPayload{Op: SessionOpListener, SessionID: "sess-missing", InputJSON: `{}`})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "unknown session op")
}
