package engine

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
)

func TestAgentTurnFailureText(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, "could not complete"},
		{"maxIter", errors.New("supervisor: exceeded max iterations (4)"), "tool-step limit"},
		{"topology", errors.New(`engine: tool target "127.0.0.1" is not verified in engagement topology`), "Network map"},
		{"empty", errors.New("supervisor: empty response at iteration 2 (stop=end)"), "empty response"},
		{"gateway", errors.New("supervisor: gateway call (iteration 1): boom"), "provider call failed"},
		{"other", errors.New("something odd happened"), "something odd happened"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Contains(t, agentTurnFailureText(tc.err), tc.want)
		})
	}
}

// TestExecuteSupervisorTurnAppendsFailureMessage guards the core fix: a failed
// supervisor turn must leave a visible message in the thread instead of going
// silent and letting the UI time out after ~90s.
func TestExecuteSupervisorTurnAppendsFailureMessage(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	createThreadWithOperatorMessage(t, h, "thread-fail", "msg-1", "please assess example.com")
	h.gw.script = func(_ gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{}, errors.New("provider exploded")
	}

	err := h.eng.ExecuteSupervisorTurn(h.ctx, "thread-fail", "msg-1")
	require.Error(t, err)

	msgs, err := h.st.ListSupervisorMessages(h.ctx, "thread-fail", 50)
	require.NoError(t, err)
	require.Len(t, msgs, 2, "operator message plus an appended failure message")
	last := msgs[len(msgs)-1]
	require.Equal(t, domain.SupervisorRoleSystem, last.Role)
	require.Contains(t, last.ContentJSON, "provider call failed")
}
