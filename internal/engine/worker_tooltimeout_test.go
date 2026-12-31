package engine

import (
	"context"
	"testing"
	"time"

	"pwnix/internal/agents"

	"github.com/stretchr/testify/require"
)

func TestIsHardToolTimeout(t *testing.T) {
	// Parent live, call timed out => hard tool timeout.
	callCtx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	require.True(t, isHardToolTimeout(context.Background(), callCtx))

	// Parent cancelled => real shutdown, not a tool hang.
	pctx, pcancel := context.WithCancel(context.Background())
	pcancel()
	cctx, ccancel := context.WithTimeout(pctx, time.Nanosecond)
	defer ccancel()
	time.Sleep(time.Millisecond)
	require.False(t, isHardToolTimeout(pctx, cctx))

	// Call still live => not a timeout.
	live, lcancel := context.WithCancel(context.Background())
	defer lcancel()
	require.False(t, isHardToolTimeout(context.Background(), live))
}

func TestHardTimeoutOutcome(t *testing.T) {
	e := &Engine{}
	o := e.hardTimeoutOutcome()
	require.Equal(t, agents.ToolStatusFailed, o.Status)
	require.Contains(t, o.Error, "hard timeout")
}
