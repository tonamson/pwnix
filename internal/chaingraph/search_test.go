package chaingraph

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testSeverityRank(sev string) int {
	switch sev {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return -1
}

func maxTestSeverity(members []Node) string {
	best := ""
	bestRank := -1
	for _, n := range members {
		if r := testSeverityRank(n.Severity); r > bestRank {
			bestRank = r
			best = n.Severity
		}
	}
	if best == "" {
		return "low"
	}
	return best
}

func hasEdgeKind(g Graph, from, to, kind string) bool {
	for _, e := range g.Edges {
		if e.Kind != kind {
			continue
		}
		if kind == EdgeTechniquePrecedes {
			if e.FromFindingID == from && e.ToFindingID == to {
				return true
			}
			continue
		}
		if (e.FromFindingID == from && e.ToFindingID == to) || (e.FromFindingID == to && e.ToFindingID == from) {
			return true
		}
	}
	return false
}

func candidateSortedKey(ids []string) string {
	cp := append([]string(nil), ids...)
	sort.Strings(cp)
	return strings.Join(cp, "\x00")
}

func TestChainGraphSearchBoundedAndDeterministic(t *testing.T) {
	g := loadGraphFixture(t, "search_graph.json")
	nodeByID := map[string]Node{}
	evidenceIDs := map[string]bool{}
	for _, n := range g.Nodes {
		nodeByID[n.FindingID] = n
		for _, ev := range n.EvidenceIDs {
			evidenceIDs[ev] = true
		}
	}

	candidates, err := Search(g, Options{})
	require.NoError(t, err)
	require.NotEmpty(t, candidates)
	again, err := Search(g, Options{})
	require.NoError(t, err)
	require.Equal(t, candidates, again, "search must be deterministic")

	seenMemberKeys := map[string]bool{}
	type rankRow struct {
		allVerified   bool
		severitySum   int
		explicitCount int
		sortedIDs     []string
	}
	rows := make([]rankRow, 0, len(candidates))
	for _, c := range candidates {
		require.GreaterOrEqual(t, len(c.MemberFindingIDs), 2)
		require.LessOrEqual(t, len(c.MemberFindingIDs), 3, "default MaxDepth=3 bounds chain length")
		require.NotEmpty(t, c.Title)
		require.NotEmpty(t, c.Rationale)
		require.Len(t, c.Steps, len(c.MemberFindingIDs))
		require.NotContains(t, c.Title, "Secret other engagement")

		seen := map[string]bool{}
		allVerified := true
		sevSum := 0
		explicit := 0
		hasAnchor := false
		members := make([]Node, 0, len(c.MemberFindingIDs))
		for i, id := range c.MemberFindingIDs {
			require.False(t, seen[id], "path must be simple: repeated %s", id)
			seen[id] = true
			n, ok := nodeByID[id]
			require.True(t, ok)
			members = append(members, n)
			sevSum += testSeverityRank(n.Severity)
			if n.Status != "verified" {
				allVerified = false
			}
			step := c.Steps[i]
			require.Equal(t, i+1, step.Order)
			require.Equal(t, id, step.FindingID)
			require.NotEmpty(t, step.Action)
			if step.Evidence != "" {
				for _, ev := range strings.Split(step.Evidence, ",") {
					require.True(t, evidenceIDs[ev], "step evidence must be an evidence ID: %q", ev)
				}
			}
			if i > 0 {
				prev := c.MemberFindingIDs[i-1]
				require.True(t,
					hasEdgeKind(g, prev, id, EdgeSharedAsset) ||
						hasEdgeKind(g, prev, id, EdgeTechniquePrecedes) ||
						hasEdgeKind(g, prev, id, EdgeSameCWE) ||
						hasEdgeKind(g, prev, id, EdgeExplicitEvidence),
					"path %s -> %s must follow a graph edge", prev, id)
				if hasEdgeKind(g, prev, id, EdgeExplicitEvidence) {
					explicit++
				}
			}
		}
		for i := 1; i < len(c.MemberFindingIDs); i++ {
			a, b := c.MemberFindingIDs[i-1], c.MemberFindingIDs[i]
			if hasEdgeKind(g, a, b, EdgeSharedAsset) || hasEdgeKind(g, a, b, EdgeExplicitEvidence) {
				hasAnchor = true
			}
		}
		require.True(t, hasAnchor, "candidate must contain a shared_asset or explicit_evidence edge")
		require.Equal(t, maxTestSeverity(members), c.ProposedSeverity, "severity never above max member severity")

		key := candidateSortedKey(c.MemberFindingIDs)
		require.False(t, seenMemberKeys[key], "candidates deduped by sorted member set")
		seenMemberKeys[key] = true
		rows = append(rows, rankRow{allVerified: allVerified, severitySum: sevSum, explicitCount: explicit, sortedIDs: append([]string(nil), c.MemberFindingIDs...)})
		sort.Strings(rows[len(rows)-1].sortedIDs)
	}
	require.NotEmpty(t, rows)
	// Candidate ranking: verified first, severity sum desc, explicit edge count desc, sorted member IDs asc.
	for i := 1; i < len(rows); i++ {
		prev, cur := rows[i-1], rows[i]
		if prev.allVerified != cur.allVerified {
			require.True(t, prev.allVerified, "verified candidates must sort before unverified")
			continue
		}
		if prev.severitySum != cur.severitySum {
			require.Greater(t, prev.severitySum, cur.severitySum)
			continue
		}
		if prev.explicitCount != cur.explicitCount {
			require.Greater(t, prev.explicitCount, cur.explicitCount)
			continue
		}
		require.LessOrEqual(t, strings.Join(prev.sortedIDs, "\x00"), strings.Join(cur.sortedIDs, "\x00"))
	}

	// Bounds: MaxMembers and MaxDepth both cap the number of path nodes.
	twoMember, err := Search(g, Options{MaxDepth: 5, MaxMembers: 2, MaxCandidates: 20})
	require.NoError(t, err)
	require.NotEmpty(t, twoMember)
	for _, c := range twoMember {
		require.Len(t, c.MemberFindingIDs, 2)
	}
	twoDepth, err := Search(g, Options{MaxDepth: 2, MaxMembers: 5, MaxCandidates: 20})
	require.NoError(t, err)
	require.NotEmpty(t, twoDepth)
	for _, c := range twoDepth {
		require.LessOrEqual(t, len(c.MemberFindingIDs), 2)
	}
	one, err := Search(g, Options{MaxDepth: 3, MaxMembers: 5, MaxCandidates: 1})
	require.NoError(t, err)
	require.Len(t, one, 1)
	require.Equal(t, candidates[0], one[0])

	// Empty graph returns an empty non-nil slice without error.
	empty, err := Search(Graph{}, Options{})
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
	single, err := Search(Graph{Nodes: []Node{{FindingID: "only", Severity: "low"}}}, Options{})
	require.NoError(t, err)
	require.Empty(t, single)

	// Invalid bounds fail closed.
	for _, opts := range []Options{
		{MaxDepth: 1}, {MaxDepth: 6}, {MaxMembers: 1}, {MaxMembers: 11},
		{MaxCandidates: -1}, {MaxCandidates: 21},
	} {
		_, err := Search(g, opts)
		require.Error(t, err, "invalid options %+v must fail closed", opts)
	}
}

func TestChainGraphSearchRequiresAnchorAndCapsCandidates(t *testing.T) {
	// same_cwe / technique_precedes alone cannot anchor a candidate.
	noAnchor := Graph{
		EngagementID: "eng", RunID: "run",
		Nodes: []Node{
			{FindingID: "a", Severity: "low", CWEIDs: []string{"CWE-79"}, TechniqueIDs: []string{"T1046"}},
			{FindingID: "b", Severity: "medium", CWEIDs: []string{"CWE-79"}, TechniqueIDs: []string{"T1530"}},
		},
		Edges: []Edge{
			{FromFindingID: "a", ToFindingID: "b", Kind: EdgeSameCWE},
			{FromFindingID: "a", ToFindingID: "b", Kind: EdgeTechniquePrecedes},
		},
	}
	out, err := Search(noAnchor, Options{})
	require.NoError(t, err)
	require.Empty(t, out)

	explicit := noAnchor
	explicit.Edges = append(explicit.Edges, Edge{FromFindingID: "a", ToFindingID: "b", Kind: EdgeExplicitEvidence})
	out, err = Search(explicit, Options{})
	require.NoError(t, err)
	require.Len(t, out, 1)
	require.Equal(t, []string{"a", "b"}, out[0].MemberFindingIDs)
	require.Equal(t, "medium", out[0].ProposedSeverity)

	// A dense shared-asset clique produces more candidates than MaxCandidates
	// and multiple orderings of the same member set; output stays deduped/capped.
	nodes := make([]Node, 0, 6)
	for _, id := range []string{"n1", "n2", "n3", "n4", "n5", "n6"} {
		nodes = append(nodes, Node{FindingID: id, Severity: "low", Status: "verified", AssetIDs: []string{"asset-x"}, EvidenceIDs: []string{"ev-" + id}})
	}
	var edges []Edge
	for i := 0; i < len(nodes); i++ {
		for j := i + 1; j < len(nodes); j++ {
			edges = append(edges, Edge{FromFindingID: nodes[i].FindingID, ToFindingID: nodes[j].FindingID, Kind: EdgeSharedAsset})
		}
	}
	clique := Graph{EngagementID: "eng", RunID: "run", Nodes: nodes, Edges: edges}
	all, err := Search(clique, Options{MaxDepth: 5, MaxMembers: 5, MaxCandidates: 20})
	require.NoError(t, err)
	require.Len(t, all, 20)
	keys := map[string]bool{}
	for _, c := range all {
		key := candidateSortedKey(c.MemberFindingIDs)
		require.False(t, keys[key], "duplicate member set %v", c.MemberFindingIDs)
		keys[key] = true
		require.LessOrEqual(t, len(c.MemberFindingIDs), 5)
	}
	capped, err := Search(clique, Options{MaxDepth: 5, MaxMembers: 5, MaxCandidates: 3})
	require.NoError(t, err)
	require.Len(t, capped, 3)
	require.Equal(t, all[:3], capped)

	// Verify no shared asset evidence leaks titles or asset IDs into step evidence.
	raw, err := json.Marshal(all)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "asset-x")
}

func TestChainGraphSearchDenseGraphBudgetFailsClosedDeterministically(t *testing.T) {
	// A 12-node shared-asset clique has a bounded node/edge count but exceeds
	// the path-expansion budget; Search must fail closed deterministically
	// instead of enumerating all simple paths.
	const n = 12
	nodes := make([]Node, 0, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("dense-%02d", i)
		nodes = append(nodes, Node{
			FindingID: id, Severity: "medium", Status: "verified",
			AssetIDs: []string{"asset-dense"}, EvidenceIDs: []string{"ev-" + id},
		})
	}
	var edges []Edge
	for i := 0; i < len(nodes); i++ {
		for j := i + 1; j < len(nodes); j++ {
			edges = append(edges, Edge{FromFindingID: nodes[i].FindingID, ToFindingID: nodes[j].FindingID, Kind: EdgeSharedAsset})
		}
	}
	dense := Graph{EngagementID: "eng", RunID: "run", Nodes: nodes, Edges: edges}
	_, err1 := Search(dense, Options{MaxDepth: 5, MaxMembers: 5, MaxCandidates: 20})
	require.Error(t, err1)
	require.ErrorIs(t, err1, ErrSearchBudgetExceeded)
	_, err2 := Search(dense, Options{MaxDepth: 5, MaxMembers: 5, MaxCandidates: 20})
	require.Error(t, err2)
	require.Equal(t, err1.Error(), err2.Error(), "budget failure must be deterministic")

	// Node-count cap fails closed even for an edgeless oversized graph.
	tooMany := make([]Node, 0, MaxSearchNodes+1)
	for i := 0; i < MaxSearchNodes+1; i++ {
		tooMany = append(tooMany, Node{FindingID: fmt.Sprintf("n-%03d", i), Severity: "low"})
	}
	_, err := Search(Graph{Nodes: tooMany}, Options{})
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrSearchBudgetExceeded))
}
