package engine

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStartRunBudgetOverride: an explicit per-run budget overrides the policy
// default; 0 (or omitted) falls back to the policy default.
func TestStartRunBudgetOverride(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.seedEngagement()
	h.seedPolicy(50000)

	run, err := h.eng.StartRun(ctx, testEngagementID, "goal", "", "", 123456)
	require.NoError(t, err)
	require.Equal(t, 123456, run.BudgetTokens)

	run2, err := h.eng.StartRun(ctx, testEngagementID, "goal", "", "", 0)
	require.NoError(t, err)
	require.Equal(t, 50000, run2.BudgetTokens)
}
