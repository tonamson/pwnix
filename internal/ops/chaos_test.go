package ops_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func TestChaosReportRequiresRecoveryEvidence(t *testing.T) {
	// A drill that killed a component but never proved recovery must not pass.
	rep := ops.NewChaosReport("kill-worker")
	rep.Killed = true
	rep.Finalize()
	require.False(t, rep.OK, "killed without recovery evidence must not pass")

	// Full destructive recovery evidence → OK.
	good := ops.NewChaosReport("kill-worker")
	good.Killed = true
	good.Restarted = true
	good.RecoveryVerified = true
	good.ReadinessOK = true
	good.ChainOK = true
	good.Finalize()
	require.True(t, good.OK, "killed+restarted with full recovery evidence must pass")

	// A skipped drill is never OK, even with evidence set.
	skipped := ops.NewChaosReport("restart-dind")
	skipped.Skipped = true
	skipped.RecoveryVerified = true
	skipped.ReadinessOK = true
	skipped.ChainOK = true
	skipped.Finalize()
	require.False(t, skipped.OK, "skipped drill must never be OK")
}
