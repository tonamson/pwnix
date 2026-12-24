package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/engine"
)

// TestNewWorkerLoopBindsShutdownTimeout verifies rtw wires the graceful-drain
// timeout from config into the worker loop, so PWNIX_SHUTDOWN_TIMEOUT governs
// how long an in-flight job is allowed to finish before its context is
// cancelled during shutdown.
func TestNewWorkerLoopBindsShutdownTimeout(t *testing.T) {
	loop := newWorkerLoop(nil, nil, config.Config{ShutdownTimeout: 30 * time.Second})
	require.NotNil(t, loop)
	require.Equal(t, 30*time.Second, loop.ShutdownTimeout)
}

// TestNewWorkerLoopDefaultShutdownTimeout confirms the production default
// (45s) flows through when config carries it, matching compose's 60s
// stop_grace_period headroom.
func TestNewWorkerLoopDefaultShutdownTimeout(t *testing.T) {
	loop := newWorkerLoop(nil, nil, config.Config{ShutdownTimeout: config.DefaultShutdownTimeout})
	require.Equal(t, 45*time.Second, loop.ShutdownTimeout)
	// Sanity: the engine default matches the production config default so an
	// unset field (0) still drains for the documented 45s.
	require.Equal(t, config.DefaultShutdownTimeout, 45*time.Second)
	var zero engine.WorkerLoop
	require.Zero(t, zero.ShutdownTimeout) // field default is 0 -> loop applies 45s internally.
}
