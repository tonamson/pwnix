package ops_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func TestCapacityReportDeterministicSchema(t *testing.T) {
	rep, err := ops.RunCapacity(context.Background(), ops.CapacityOptions{
		Profile:    "quick",
		DataDir:    t.TempDir(),
		Iterations: 5,
	})
	require.NoError(t, err)
	require.Equal(t, "quick", rep.Profile)
	require.NotEmpty(t, rep.Metrics)
	require.NotEmpty(t, rep.Commit)
	require.NotEmpty(t, rep.Budgets)
}

func TestCapacityBudgetFailureIsReported(t *testing.T) {
	rep, err := ops.RunCapacity(context.Background(), ops.CapacityOptions{
		Profile:    "quick",
		DataDir:    t.TempDir(),
		Iterations: 5,
		Enforce:    true,
		// An impossible ceiling: any observed p99 (>= 0) exceeds -1ms.
		OverrideLimits: map[string]float64{"event_append": -1},
	})
	require.NoError(t, err)

	var found bool
	for _, b := range rep.Budgets {
		if b.Name == "event_append" {
			found = true
			require.False(t, b.OK)
			require.NotEmpty(t, b.Reason)
		}
	}
	require.True(t, found, "expected an event_append budget result")
}
