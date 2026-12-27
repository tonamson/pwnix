package chaingraph

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVerifiedProgressHashDeterministic(t *testing.T) {
	_, err := VerifiedProgressHash(GraphView{})
	require.Error(t, err)
	view := GraphView{
		EngagementID: "eng-progress",
		Nodes: []ImpactNode{{
			ID: "node-1", EngagementID: "eng-progress", Kind: NodeKindFinding,
			RefID: "finding-1", Label: "finding", Verified: true,
		}},
		Edges: []ImpactEdge{},
	}
	h1, err := VerifiedProgressHash(view)
	require.NoError(t, err)
	require.Contains(t, h1, "sha256:")
	h2, err := VerifiedProgressHash(view)
	require.NoError(t, err)
	require.Equal(t, h1, h2)
	view.Nodes = append(view.Nodes, ImpactNode{
		ID: "node-2", EngagementID: "eng-progress", Kind: NodeKindImpactGoal,
		RefID: "goal-1", Label: "goal", Verified: true,
	})
	h3, err := VerifiedProgressHash(view)
	require.NoError(t, err)
	require.NotEqual(t, h1, h3)
}
