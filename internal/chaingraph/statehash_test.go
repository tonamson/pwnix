package chaingraph

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func sortNodesByID(nodes []ImpactNode) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
}

func sortEdgesByID(edges []ImpactEdge) {
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
}

func decimalString(n int) string { return strconv.Itoa(n) }

func uniqueSortedStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	sort.Strings(out)
	return out
}

func stateHashInputFromView(view GraphView) StateHashInput {
	in := StateHashInput{
		EngagementID: view.EngagementID,
		Nodes:        append([]ImpactNode(nil), view.Nodes...),
		Edges:        append([]ImpactEdge(nil), view.Edges...),
	}
	for _, n := range view.Nodes {
		if n.Verified {
			in.VerifiedImpactRefs = append(in.VerifiedImpactRefs, string(n.Kind)+":"+n.RefID)
		}
	}
	return in
}

func baseStateHashInput() StateHashInput {
	verifiedFinding := ImpactNode{
		ID: "finding:f1", EngagementID: "eng-a", Kind: NodeKindFinding, RefID: "f1",
		Label: "Verified finding", Verified: true, EvidenceRefs: []string{"ev-b", "ev-a"},
		MetadataJSON: `{"status":"verified"}`,
	}
	verifiedChain := ImpactNode{
		ID: "chain:c1", EngagementID: "eng-a", Kind: NodeKindChain, RefID: "c1",
		Label: "Verified chain", Verified: true, EvidenceRefs: []string{"ev-c"},
		MetadataJSON: `{"status":"verified"}`,
	}
	candidate := ImpactNode{
		ID: "finding:f2", EngagementID: "eng-a", Kind: NodeKindFinding, RefID: "f2",
		Label: "Candidate finding", Verified: false, EvidenceRefs: []string{"ev-d"},
		MetadataJSON: `{"status":"candidate"}`,
	}
	return StateHashInput{
		EngagementID: "eng-a",
		Nodes:        []ImpactNode{verifiedChain, candidate, verifiedFinding},
		Edges: []ImpactEdge{
			{
				ID: "edge:member", EngagementID: "eng-a", FromNodeID: "finding:f1", ToNodeID: "chain:c1",
				Kind: EdgeKindMemberOf, Verified: true, EvidenceRefs: []string{"ev-e", "ev-a"},
				MetadataJSON: `{"note":"membership"}`,
			},
			{
				ID: "edge:candidate", EngagementID: "eng-a", FromNodeID: "finding:f2", ToNodeID: "chain:c1",
				Kind: EdgeKindMemberOf, Verified: false, EvidenceRefs: []string{"ev-f"},
				MetadataJSON: `{"note":"candidate"}`,
			},
		},
		VerifiedImpactRefs: []string{"chain:c1", "finding:f1"},
	}
}

// manualStateHash computes the documented state hash preimage independently
// so regressions in field ordering/domain separation are caught.
func manualStateHash(in StateHashInput) string {
	writeLP := func(h interface{ Write([]byte) (int, error) }, tag, value string) {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(len(tag)))
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(tag))
		binary.BigEndian.PutUint64(buf[:], uint64(len(value)))
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(value))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(StateHashDomainSeparator))
	writeLP(h, "engagement_id", in.EngagementID)

	nodes := []ImpactNode{}
	for _, n := range in.Nodes {
		if n.Verified {
			nodes = append(nodes, n)
		}
	}
	sortNodesByID(nodes)
	writeLP(h, "verified_node_count", decimalString(len(nodes)))
	for _, n := range nodes {
		writeLP(h, "node_id", n.ID)
		writeLP(h, "node_kind", string(n.Kind))
		writeLP(h, "node_ref_id", n.RefID)
		writeLP(h, "node_verified", "true")
		refs := uniqueSortedStrings(n.EvidenceRefs)
		writeLP(h, "node_evidence_count", decimalString(len(refs)))
		for _, ref := range refs {
			writeLP(h, "node_evidence_ref", ref)
		}
	}

	edges := []ImpactEdge{}
	for _, e := range in.Edges {
		if e.Verified {
			edges = append(edges, e)
		}
	}
	sortEdgesByID(edges)
	writeLP(h, "verified_edge_count", decimalString(len(edges)))
	for _, e := range edges {
		writeLP(h, "edge_id", e.ID)
		writeLP(h, "edge_from", e.FromNodeID)
		writeLP(h, "edge_to", e.ToNodeID)
		writeLP(h, "edge_kind", string(e.Kind))
		writeLP(h, "edge_verified", "true")
		refs := uniqueSortedStrings(e.EvidenceRefs)
		writeLP(h, "edge_evidence_count", decimalString(len(refs)))
		for _, ref := range refs {
			writeLP(h, "edge_evidence_ref", ref)
		}
	}

	impactRefs := uniqueSortedStrings(in.VerifiedImpactRefs)
	writeLP(h, "verified_impact_ref_count", decimalString(len(impactRefs)))
	for _, ref := range impactRefs {
		writeLP(h, "verified_impact_ref", ref)
	}
	sum := h.Sum(nil)
	return "sha256:" + hex.EncodeToString(sum)
}

func TestStateHashIgnoresVolatileAndCandidateSpamChanges(t *testing.T) {
	base := baseStateHashInput()
	baseHash, err := CanonicalStateHash(base)
	require.NoError(t, err)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), baseHash)

	// Reordered input, changed labels, volatile metadata timestamps/random IDs
	// and duplicate evidence refs must not affect the canonical hash.
	volatile := base
	volatile.Nodes = append([]ImpactNode(nil), base.Nodes...)
	volatile.Edges = append([]ImpactEdge(nil), base.Edges...)
	volatile.Nodes[0].Label = "Chain label changed"
	volatile.Nodes[0].MetadataJSON = `{"updated_at":"2026-12-23T00:00:00Z","random_id":"rnd-1"}`
	volatile.Nodes[1].MetadataJSON = `{"updated_at":"2026-12-23T00:00:01Z","random_id":"rnd-2"}`
	volatile.Nodes[2].Label = "Finding label changed"
	volatile.Nodes[2].EvidenceRefs = []string{"ev-a", "ev-b"}
	volatile.Edges[0].MetadataJSON = `{"updated_at":"2026-12-23T00:00:02Z"}`
	volatile.Edges[1].MetadataJSON = `{"updated_at":"2026-12-23T00:00:03Z"}`
	volatile.Nodes[0], volatile.Nodes[2] = volatile.Nodes[2], volatile.Nodes[0]
	volatile.Edges[0], volatile.Edges[1] = volatile.Edges[1], volatile.Edges[0]
	volatile.VerifiedImpactRefs = []string{"finding:f1", "chain:c1"}
	volatileHash, err := CanonicalStateHash(volatile)
	require.NoError(t, err)
	require.Equal(t, baseHash, volatileHash)

	// Candidate-only node/edge additions (and candidate claim changes) do not
	// alter the verified-progress state hash.
	spam := base
	spam.Nodes = append(append([]ImpactNode(nil), base.Nodes...),
		ImpactNode{
			ID: "finding:spam-1", EngagementID: "eng-a", Kind: NodeKindFinding, RefID: "spam-1",
			Label: "LLM candidate 1", Verified: false, EvidenceRefs: []string{"ev-spam-1"},
			MetadataJSON: `{"updated_at":"2026-12-23T01:00:00Z"}`,
		},
		ImpactNode{
			ID: "chain:spam-1", EngagementID: "eng-a", Kind: NodeKindChain, RefID: "spam-1",
			Label: "LLM chain candidate", Verified: false, EvidenceRefs: []string{"ev-spam-2"},
			MetadataJSON: `{}`,
		},
	)
	spam.Edges = append(append([]ImpactEdge(nil), base.Edges...),
		ImpactEdge{
			ID: "edge:spam-1", EngagementID: "eng-a", FromNodeID: "finding:spam-1", ToNodeID: "chain:spam-1",
			Kind: EdgeKindMemberOf, Verified: false, EvidenceRefs: []string{"ev-spam-3"},
			MetadataJSON: `{"updated_at":"2026-12-23T01:00:00Z"}`,
		},
	)
	spamHash, err := CanonicalStateHash(spam)
	require.NoError(t, err)
	require.Equal(t, baseHash, spamHash)

	// A graph containing only candidates has the same verified-progress hash
	// regardless of candidate spam.
	candidateOnly := StateHashInput{
		EngagementID: "eng-a",
		Nodes: []ImpactNode{{
			ID: "finding:x1", EngagementID: "eng-a", Kind: NodeKindFinding, RefID: "x1",
			Label: "candidate", Verified: false, MetadataJSON: `{}`,
		}},
	}
	candidateOnlyHash, err := CanonicalStateHash(candidateOnly)
	require.NoError(t, err)
	candidateOnly.Nodes = append(candidateOnly.Nodes, ImpactNode{
		ID: "finding:x2", EngagementID: "eng-a", Kind: NodeKindFinding, RefID: "x2",
		Label: "more spam", Verified: false, MetadataJSON: `{"seq":2}`,
	})
	candidateOnlySpamHash, err := CanonicalStateHash(candidateOnly)
	require.NoError(t, err)
	require.Equal(t, candidateOnlyHash, candidateOnlySpamHash)
}

func TestStateHashSensitivityOrderAndPreimage(t *testing.T) {
	base := baseStateHashInput()
	baseHash, err := CanonicalStateHash(base)
	require.NoError(t, err)
	require.Equal(t, manualStateHash(base), baseHash, "preimage must match documented canonical encoding")

	// Order invariance for nodes, edges, evidence refs and verified refs.
	ordered := base
	ordered.Nodes = []ImpactNode{base.Nodes[2], base.Nodes[1], base.Nodes[0]}
	ordered.Edges = []ImpactEdge{base.Edges[1], base.Edges[0]}
	ordered.Nodes[0].EvidenceRefs = []string{"ev-a", "ev-b"}
	ordered.VerifiedImpactRefs = []string{"finding:f1", "chain:c1"}
	orderedHash, err := CanonicalStateHash(ordered)
	require.NoError(t, err)
	require.Equal(t, baseHash, orderedHash)

	mutate := func(name string, fn func(*StateHashInput)) {
		t.Helper()
		in := baseStateHashInput()
		in.Nodes = append([]ImpactNode(nil), base.Nodes...)
		in.Edges = append([]ImpactEdge(nil), base.Edges...)
		in.VerifiedImpactRefs = append([]string(nil), base.VerifiedImpactRefs...)
		if len(in.Nodes) > 0 {
			in.Nodes[0] = base.Nodes[0]
			in.Nodes[1] = base.Nodes[1]
			in.Nodes[2] = base.Nodes[2]
			in.Nodes[0].EvidenceRefs = append([]string(nil), base.Nodes[0].EvidenceRefs...)
			in.Nodes[1].EvidenceRefs = append([]string(nil), base.Nodes[1].EvidenceRefs...)
			in.Nodes[2].EvidenceRefs = append([]string(nil), base.Nodes[2].EvidenceRefs...)
		}
		if len(in.Edges) > 0 {
			in.Edges[0] = base.Edges[0]
			in.Edges[1] = base.Edges[1]
			in.Edges[0].EvidenceRefs = append([]string(nil), base.Edges[0].EvidenceRefs...)
			in.Edges[1].EvidenceRefs = append([]string(nil), base.Edges[1].EvidenceRefs...)
		}
		fn(&in)
		got, err := CanonicalStateHash(in)
		require.NoError(t, err, name)
		require.NotEqual(t, baseHash, got, "mutation %s must change the state hash", name)
	}

	mutate("engagement", func(in *StateHashInput) {
		in.EngagementID = "eng-b"
		for i := range in.Nodes {
			in.Nodes[i].EngagementID = "eng-b"
		}
		for i := range in.Edges {
			in.Edges[i].EngagementID = "eng-b"
		}
	})
	mutate("node_id", func(in *StateHashInput) {
		in.Nodes[2].ID = "finding:f1-renamed"
		in.Edges[0].FromNodeID = "finding:f1-renamed"
	})
	mutate("node_kind", func(in *StateHashInput) { in.Nodes[2].Kind = NodeKindChain })
	mutate("node_ref", func(in *StateHashInput) { in.Nodes[2].RefID = "f1-other" })
	mutate("node_evidence_ref", func(in *StateHashInput) { in.Nodes[2].EvidenceRefs = []string{"ev-a", "ev-z"} })
	mutate("node_verified_transition", func(in *StateHashInput) { in.Nodes[1].Verified = true })
	mutate("new_verified_node", func(in *StateHashInput) {
		in.Nodes = append(in.Nodes, ImpactNode{
			ID: "chain:c2", EngagementID: "eng-a", Kind: NodeKindChain, RefID: "c2",
			Verified: true, MetadataJSON: `{}`,
		})
	})
	mutate("edge_kind", func(in *StateHashInput) { in.Edges[0].Kind = EdgeKindRequires })
	mutate("edge_from", func(in *StateHashInput) { in.Edges[0].FromNodeID = "finding:f2" })
	mutate("edge_to", func(in *StateHashInput) { in.Edges[0].ToNodeID = "finding:f2" })
	mutate("edge_evidence_ref", func(in *StateHashInput) { in.Edges[0].EvidenceRefs = []string{"ev-a", "ev-z"} })
	mutate("edge_verified_transition", func(in *StateHashInput) { in.Edges[1].Verified = true })
	mutate("verified_impact_ref", func(in *StateHashInput) {
		in.VerifiedImpactRefs = append(in.VerifiedImpactRefs, "credential:cred-1")
	})
}

func TestStateHashEmptyGraphDeterministic(t *testing.T) {
	emptyA := StateHashInput{EngagementID: "eng-a", Nodes: []ImpactNode{}, Edges: []ImpactEdge{}}
	h1, err := CanonicalStateHash(emptyA)
	require.NoError(t, err)
	h2, err := CanonicalStateHash(emptyA)
	require.NoError(t, err)
	require.Equal(t, h1, h2)
	require.Equal(t, manualStateHash(emptyA), h1)

	emptyB := StateHashInput{EngagementID: "eng-b"}
	hB, err := CanonicalStateHash(emptyB)
	require.NoError(t, err)
	require.NotEqual(t, h1, hB)
}

func TestStateHashRejectsUnknownDuplicatesCrossEngagementAndMalformedInput(t *testing.T) {
	base := baseStateHashInput()

	cases := []struct {
		name   string
		wantIs error
		mutate func(*StateHashInput)
	}{
		{
			name:   "empty engagement",
			mutate: func(in *StateHashInput) { in.EngagementID = "" },
		},
		{
			name:   "padded engagement",
			mutate: func(in *StateHashInput) { in.EngagementID = " eng-a " },
		},
		{
			name:   "unknown node kind",
			mutate: func(in *StateHashInput) { in.Nodes[0].Kind = NodeKind("bogus_kind") },
		},
		{
			name:   "unknown candidate node kind",
			mutate: func(in *StateHashInput) { in.Nodes[1].Kind = NodeKind("bogus_kind") },
		},
		{
			name:   "unknown edge kind",
			mutate: func(in *StateHashInput) { in.Edges[0].Kind = EdgeKind("bogus_edge") },
		},
		{
			name:   "unknown candidate edge kind",
			mutate: func(in *StateHashInput) { in.Edges[1].Kind = EdgeKind("bogus_edge") },
		},
		{
			name:   "duplicate node id",
			mutate: func(in *StateHashInput) { in.Nodes = append(in.Nodes, in.Nodes[2]) },
		},
		{
			name:   "duplicate edge id",
			mutate: func(in *StateHashInput) { in.Edges = append(in.Edges, in.Edges[0]) },
		},
		{
			name: "empty node id",
			mutate: func(in *StateHashInput) {
				in.Nodes = append(in.Nodes, ImpactNode{EngagementID: "eng-a", Kind: NodeKindAsset})
			},
		},
		{
			name: "empty edge endpoint",
			mutate: func(in *StateHashInput) {
				in.Edges = append(in.Edges, ImpactEdge{ID: "edge:bad", EngagementID: "eng-a", Kind: EdgeKindPivotTo})
			},
		},
		{
			name: "edge unknown endpoint",
			mutate: func(in *StateHashInput) {
				in.Edges = append(in.Edges, ImpactEdge{
					ID: "edge:missing", EngagementID: "eng-a", FromNodeID: "finding:f1",
					ToNodeID: "asset:missing", Kind: EdgeKindImpacts,
				})
			},
		},
		{
			name: "self loop edge",
			mutate: func(in *StateHashInput) {
				in.Edges = append(in.Edges, ImpactEdge{
					ID: "edge:self", EngagementID: "eng-a", FromNodeID: "finding:f1",
					ToNodeID: "finding:f1", Kind: EdgeKindRequires,
				})
			},
		},
		{
			name:   "cross engagement node",
			wantIs: ErrCrossEngagement,
			mutate: func(in *StateHashInput) { in.Nodes[0].EngagementID = "eng-b" },
		},
		{
			name:   "empty node engagement",
			wantIs: ErrCrossEngagement,
			mutate: func(in *StateHashInput) { in.Nodes[0].EngagementID = "" },
		},
		{
			name:   "cross engagement edge",
			wantIs: ErrCrossEngagement,
			mutate: func(in *StateHashInput) { in.Edges[0].EngagementID = "eng-b" },
		},
		{
			name:   "empty edge engagement",
			wantIs: ErrCrossEngagement,
			mutate: func(in *StateHashInput) { in.Edges[0].EngagementID = "" },
		},
		{
			name: "invalid node evidence ref",
			mutate: func(in *StateHashInput) {
				in.Nodes[2].EvidenceRefs = []string{"ev with space"}
			},
		},
		{
			name: "invalid candidate evidence ref",
			mutate: func(in *StateHashInput) {
				in.Nodes[1].EvidenceRefs = []string{""}
			},
		},
		{
			name: "invalid verified impact ref",
			mutate: func(in *StateHashInput) {
				in.VerifiedImpactRefs = append(in.VerifiedImpactRefs, "bad ref")
			},
		},
		{
			name: "empty verified impact ref",
			mutate: func(in *StateHashInput) {
				in.VerifiedImpactRefs = append(in.VerifiedImpactRefs, "")
			},
		},
		{
			name: "malformed metadata json",
			mutate: func(in *StateHashInput) {
				in.Nodes[2].MetadataJSON = "{not-json"
			},
		},
		{
			name: "non object metadata json",
			mutate: func(in *StateHashInput) {
				in.Nodes[2].MetadataJSON = `["array"]`
			},
		},
		{
			name: "oversized metadata json",
			mutate: func(in *StateHashInput) {
				in.Nodes[2].MetadataJSON = `{"blob":"` + strings.Repeat("a", MaxImpactMetadataBytes) + `"}`
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Nodes = append([]ImpactNode(nil), base.Nodes...)
			in.Edges = append([]ImpactEdge(nil), base.Edges...)
			in.VerifiedImpactRefs = append([]string(nil), base.VerifiedImpactRefs...)
			for i := range in.Nodes {
				in.Nodes[i].EvidenceRefs = append([]string(nil), base.Nodes[i].EvidenceRefs...)
			}
			for i := range in.Edges {
				in.Edges[i].EvidenceRefs = append([]string(nil), base.Edges[i].EvidenceRefs...)
			}
			tc.mutate(&in)
			_, err := CanonicalStateHash(in)
			require.Error(t, err, tc.name)
			if tc.wantIs != nil {
				require.ErrorIs(t, err, tc.wantIs)
			}
			require.NotContains(t, err.Error(), "f1")
			require.NotContains(t, err.Error(), "ev-a")
		})
	}

	// Cross-engagement graph data rejects with the canonical sentinel.
	in := baseStateHashInput()
	in.Nodes[0].EngagementID = "eng-b"
	_, err := CanonicalStateHash(in)
	require.True(t, errors.Is(err, ErrCrossEngagement))
}
