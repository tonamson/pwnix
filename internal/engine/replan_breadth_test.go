package engine

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// TestReplanInjectedForUnexploredSurface: with no pending findings but a surface
// discovered after the current plan, the run re-plans (auto-breadth) instead of
// converging to a report; with nothing left it converges.
func TestReplanInjectedForUnexploredSurface(t *testing.T) {
	h := newHarness(t)
	h.seedEngagement()
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "breadth", "", "")
	require.NoError(t, err)

	list := func() []domain.Node {
		nodes, err := h.st.ListNodesByRun(h.ctx, run.ID)
		require.NoError(t, err)
		return nodes
	}

	// No findings, no surfaces → converge (no replan).
	ok, err := h.eng.maybeAutoReplanForDepth(h.ctx, run, list())
	require.NoError(t, err)
	require.False(t, ok)

	// A surface discovered after the plan was made → breadth replan.
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: uuid.NewString(), EngagementID: testEngagementID, Kind: domain.AssetURL,
		Name: "https://target/new", Status: "discovered", Source: "recon",
		FirstSeen: *h.now, LastSeen: *h.now,
		CreatedAt: h.now.Add(time.Minute), UpdatedAt: h.now.Add(time.Minute),
	}))
	ok, err = h.eng.maybeAutoReplanForDepth(h.ctx, run, list())
	require.NoError(t, err)
	require.True(t, ok, "unexplored surface should trigger a breadth replan")
}
