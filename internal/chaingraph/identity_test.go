package chaingraph

import (
	"testing"

	"pwnix/internal/domain"

	"github.com/stretchr/testify/require"
)

const idEng = "eng-identity"

func idNode(id string, kind NodeKind) ImpactNode {
	return ImpactNode{ID: id, EngagementID: idEng, Kind: kind, RefID: id, Label: id, Active: true, MetadataJSON: "{}"}
}

func idEdge(from, to string, kind EdgeKind) ImpactEdge {
	return ImpactEdge{
		ID: "edge:" + string(kind) + ":" + from + "->" + to, EngagementID: idEng,
		FromNodeID: from, ToNodeID: to, Kind: kind, MetadataJSON: "{}",
	}
}

func nodeByID(t *testing.T, v GraphView, id string) (ImpactNode, bool) {
	t.Helper()
	for _, n := range v.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return ImpactNode{}, false
}

func merge(a, b string) domain.NodeIdentityOverride {
	return domain.NodeIdentityOverride{ID: "ov-" + a + "-" + b, EngagementID: idEng, Kind: domain.NodeIdentityOverrideMerge, NodeA: a, NodeB: b}
}

func split(a string) domain.NodeIdentityOverride {
	return domain.NodeIdentityOverride{ID: "ov-split-" + a, EngagementID: idEng, Kind: domain.NodeIdentityOverrideSplit, NodeA: a}
}

// (a) merge of A,B -> one node, edges re-pointed, no dup.
func TestApplyIdentityOverrides_MergeRepointsAndDedups(t *testing.T) {
	view := GraphView{
		EngagementID: idEng,
		Nodes: []ImpactNode{
			idNode("host:x", NodeKindHost),
			idNode("identity:a", NodeKindIdentity),
			idNode("identity:b", NodeKindIdentity),
		},
		Edges: []ImpactEdge{
			idEdge("host:x", "identity:a", EdgeKindCanAccess),
			idEdge("host:x", "identity:b", EdgeKindCanAccess),
		},
	}
	out := ApplyIdentityOverrides(view, []domain.NodeIdentityOverride{merge("identity:a", "identity:b")})

	// identity:b collapses into survivor identity:a (smallest id in group).
	if _, ok := nodeByID(t, out, "identity:b"); ok {
		t.Fatalf("identity:b should be merged away, survivor is identity:a")
	}
	require.Len(t, out.Nodes, 2)
	// Both host:x edges now point at identity:a and dedupe to one.
	count := 0
	for _, e := range out.Edges {
		require.NotEqual(t, "identity:b", e.ToNodeID)
		if e.FromNodeID == "host:x" && e.ToNodeID == "identity:a" {
			count++
		}
	}
	require.Equal(t, 1, count, "re-pointed edges must dedupe")
}

// (b) merge where A already in another merge -> deterministic transitive union,
// no loop/double. Also a reversed duplicate pair must not re-process.
func TestApplyIdentityOverrides_TransitiveUnionNoLoop(t *testing.T) {
	view := GraphView{
		EngagementID: idEng,
		Nodes: []ImpactNode{
			idNode("identity:a", NodeKindIdentity),
			idNode("identity:b", NodeKindIdentity),
			idNode("identity:c", NodeKindIdentity),
		},
		Edges: []ImpactEdge{
			idEdge("identity:b", "identity:c", EdgeKindTrusts),
		},
	}
	out := ApplyIdentityOverrides(view, []domain.NodeIdentityOverride{
		merge("identity:a", "identity:b"),
		merge("identity:b", "identity:c"),
		merge("identity:c", "identity:a"), // reversed/redundant
	})
	// one surviving node for the whole {a,b,c} group
	require.Len(t, out.Nodes, 1)
	require.Equal(t, "identity:a", out.Nodes[0].ID)
	// the b->c edge became a self-loop on the survivor and is dropped.
	require.Len(t, out.Edges, 0)
}

// (c) split of a non-merged node -> no-op.
func TestApplyIdentityOverrides_SplitNonMergedNoOp(t *testing.T) {
	view := GraphView{
		EngagementID: idEng,
		Nodes:        []ImpactNode{idNode("identity:a", NodeKindIdentity)},
		Edges:        []ImpactEdge{},
	}
	out := ApplyIdentityOverrides(view, []domain.NodeIdentityOverride{split("identity:a")})
	require.Len(t, out.Nodes, 1)
	require.Equal(t, "identity:a", out.Nodes[0].ID)
}

// (d) override naming a pruned/absent node id -> skipped silently, no panic.
func TestApplyIdentityOverrides_StaleOverrideSkipped(t *testing.T) {
	view := GraphView{
		EngagementID: idEng,
		Nodes:        []ImpactNode{idNode("identity:a", NodeKindIdentity)},
		Edges:        []ImpactEdge{},
	}
	out := ApplyIdentityOverrides(view, []domain.NodeIdentityOverride{
		merge("identity:a", "identity:gone"),
		merge("identity:ghost", "identity:phantom"),
		split("identity:missing"),
	})
	require.Len(t, out.Nodes, 1)
	require.Equal(t, "identity:a", out.Nodes[0].ID)
}

// merge remaps GoalReach keys and CutBy ids; no dangling refs, cut never lost.
func TestApplyIdentityOverrides_RemapsGoalReach(t *testing.T) {
	view := GraphView{
		EngagementID: idEng,
		Nodes: []ImpactNode{
			idNode("impact_goal:a", NodeKindImpactGoal),
			idNode("impact_goal:b", NodeKindImpactGoal),
			idNode("finding:x", NodeKindFinding),
			idNode("finding:y", NodeKindFinding),
		},
		GoalReach: map[string]GoalReach{
			// two goal ids that will collapse to one survivor; one reachable,
			// one cut — the merged entry must stay cut (fail-closed).
			"impact_goal:a": {Reachable: true},
			"impact_goal:b": {Reachable: false, CutBy: []string{"finding:x", "finding:y"}},
		},
	}
	out := ApplyIdentityOverrides(view, []domain.NodeIdentityOverride{
		merge("impact_goal:a", "impact_goal:b"), // goal-node id collapse
		merge("finding:x", "finding:y"),         // CutBy id collapse
	})
	present := map[string]bool{}
	for _, n := range out.Nodes {
		present[n.ID] = true
	}
	require.Len(t, out.GoalReach, 1)
	gr, ok := out.GoalReach["impact_goal:a"]
	require.True(t, ok, "survivor goal id keyed")
	require.False(t, gr.Reachable, "key collision must not hide a cut")
	for _, c := range gr.CutBy {
		require.True(t, present[c], "CutBy id %q must name a surviving node", c)
	}
	require.Equal(t, []string{"finding:x"}, gr.CutBy, "two cut ids collapse+dedup to survivor")
}

// merge preserves fail-closed signals: verified finding, honeypot, conservative
// scope and max severity survive the union.
func TestApplyIdentityOverrides_MergePreservesSignals(t *testing.T) {
	verified := ImpactNode{
		ID: "finding:a", EngagementID: idEng, Kind: NodeKindFinding, RefID: "finding:a",
		Label: "a", Verified: true, Active: true, EvidenceRefs: []string{"ev-1"},
		MetadataJSON: `{"severity":"critical"}`, Honeypot: false, Scope: "",
	}
	other := ImpactNode{
		ID: "finding:b", EngagementID: idEng, Kind: NodeKindFinding, RefID: "finding:b",
		Label: "b", Verified: false, Active: true, EvidenceRefs: []string{"ev-2"},
		MetadataJSON: `{"severity":"low"}`, Honeypot: true, Scope: "out",
	}
	view := GraphView{EngagementID: idEng, Nodes: []ImpactNode{verified, other}}
	out := ApplyIdentityOverrides(view, []domain.NodeIdentityOverride{merge("finding:b", "finding:a")})

	require.Len(t, out.Nodes, 1)
	n := out.Nodes[0]
	require.Equal(t, "finding:a", n.ID, "survivor is smallest id")
	require.True(t, n.Verified, "verified signal must survive")
	require.True(t, n.Honeypot, "honeypot survives if either had it")
	require.Equal(t, "out", n.Scope, "most-conservative scope wins")
	require.Equal(t, `{"severity":"critical"}`, n.MetadataJSON, "max severity metadata kept")
	require.ElementsMatch(t, []string{"ev-1", "ev-2"}, n.EvidenceRefs, "evidence unioned")
}
