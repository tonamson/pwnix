package chaingraph

import (
	"encoding/json"
	"sort"

	"pwnix/internal/domain"
)

// ApplyIdentityOverrides is a PURE, deterministic presentation-layer regroup of
// an already-built GraphView. Operators manually override the auto-dedup
// heuristic: a merge collapses two node identities into one (re-pointing every
// edge to the survivor), a split is a view-layer no-op (see ceiling below).
//
// STATEHASH SAFETY: this never runs inside BuildImpactGraph and is invoked only
// by the map presentation endpoint. Every CanonicalStateHash / VerifiedProgress
// caller hashes the BuildImpactGraph output directly, so the override-applied
// view is provably outside the verified-state preimage.
//
// Merge is an UNORDERED, transitive union: (a,b)+(b,c) => one group {a,b,c};
// reversed/duplicate pairs fold in via union-find with no loop or double-merge.
// The surviving node id is the SMALLEST id in the group (lexicographic). An
// override naming an absent (pruned/never-existed) node id is skipped silently.
//
// ponytail: split is a no-op at the view layer. A real re-expansion to raw
// RefIDs needs the builder's pre-dedup source rows, which the collapsed view no
// longer carries; fabricating nodes here would invent signal. Non-merged split
// is correctly a no-op, and the un-representable "merged split" fail-closes to
// no-op rather than emit empty nodes. Upgrade path: thread pre-dedup ref groups
// into GraphView if true split re-expansion is ever needed.
func ApplyIdentityOverrides(view GraphView, overrides []domain.NodeIdentityOverride) GraphView {
	if len(overrides) == 0 {
		return view
	}
	present := make(map[string]bool, len(view.Nodes))
	for _, n := range view.Nodes {
		present[n.ID] = true
	}

	// Union-find over present merge pairs, in slice order for determinism.
	parent := map[string]string{}
	find := func(x string) string {
		for parent[x] != "" && parent[x] != x {
			parent[x] = parent[parent[x]] // path halving
			x = parent[x]
		}
		return x
	}
	ensure := func(x string) {
		if _, ok := parent[x]; !ok {
			parent[x] = x
		}
	}
	anyMerge := false
	for _, o := range overrides {
		if o.Kind != domain.NodeIdentityOverrideMerge {
			continue // split: view-layer no-op
		}
		if o.NodeA == o.NodeB || !present[o.NodeA] || !present[o.NodeB] {
			continue // stale / degenerate: skip silently
		}
		ensure(o.NodeA)
		ensure(o.NodeB)
		ra, rb := find(o.NodeA), find(o.NodeB)
		if ra == rb {
			continue
		}
		// Survivor = smaller root, keeps the group rooted at the smallest id.
		if rb < ra {
			ra, rb = rb, ra
		}
		parent[rb] = ra
		anyMerge = true
	}
	if !anyMerge {
		return view
	}

	// Final survivor id per node (smallest id in its group; identity otherwise).
	remap := make(map[string]string, len(view.Nodes))
	groups := map[string][]ImpactNode{}
	for _, n := range view.Nodes {
		s := n.ID
		if _, ok := parent[n.ID]; ok {
			s = find(n.ID)
		}
		remap[n.ID] = s
		groups[s] = append(groups[s], n)
	}

	// Union each group into its survivor node.
	nodes := make([]ImpactNode, 0, len(groups))
	for survivorID, members := range groups {
		nodes = append(nodes, unionNodes(survivorID, members))
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	// Re-point edges, drop self-loops, dedupe by new deterministic id.
	edgesByID := map[string]ImpactEdge{}
	for _, e := range view.Edges {
		from, to := remap[e.FromNodeID], remap[e.ToNodeID]
		if from == "" {
			from = e.FromNodeID
		}
		if to == "" {
			to = e.ToNodeID
		}
		if from == to {
			continue // self-loop created by the merge
		}
		e.FromNodeID, e.ToNodeID = from, to
		e.ID = "edge:" + string(e.Kind) + ":" + from + "->" + to
		if existing, ok := edgesByID[e.ID]; ok {
			mergedRefs := append(append([]string(nil), existing.EvidenceRefs...), e.EvidenceRefs...)
			if refs, err := validateAndNormalizeRefs(mergedRefs); err == nil {
				existing.EvidenceRefs = refs
			}
			existing.Verified = existing.Verified || e.Verified
			if (existing.MetadataJSON == "" || existing.MetadataJSON == "{}") && e.MetadataJSON != "" {
				existing.MetadataJSON = e.MetadataJSON
			}
			edgesByID[e.ID] = existing
			continue
		}
		edgesByID[e.ID] = e
	}
	edges := make([]ImpactEdge, 0, len(edgesByID))
	for _, e := range edgesByID {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })

	view.Nodes = nodes
	view.Edges = edges
	view.GoalReach = remapGoalReach(view.GoalReach, remap, nodes)
	return view
}

// remapGoalReach re-points GoalReach keys (goal-node ids) and CutBy entries
// (node ids) through the merge remap, dropping any id that no longer names a
// surviving node. On a key collision (two goal ids merge to one survivor) the
// union is fail-closed: Reachable only stays true if BOTH were reachable (if
// either says cut/unreached the merged entry does too), and CutBy is the
// deduped, sorted union — a cut is never hidden by the collapse.
func remapGoalReach(gr map[string]GoalReach, remap map[string]string, nodes []ImpactNode) map[string]GoalReach {
	if len(gr) == 0 {
		return gr
	}
	present := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		present[n.ID] = true
	}
	survivor := func(id string) (string, bool) {
		if s, ok := remap[id]; ok {
			id = s
		}
		return id, present[id]
	}
	out := make(map[string]GoalReach, len(gr))
	for goalID, v := range gr {
		sid, ok := survivor(goalID)
		if !ok {
			continue // goal node pruned/absent: drop, never emit a dangling id
		}
		cut := map[string]bool{}
		for _, c := range v.CutBy {
			if cs, ok := survivor(c); ok {
				cut[cs] = true
			}
		}
		merged := GoalReach{Reachable: v.Reachable}
		if existing, dup := out[sid]; dup {
			merged.Reachable = existing.Reachable && v.Reachable // fail-closed union
			for _, c := range existing.CutBy {
				cut[c] = true
			}
		}
		merged.CutBy = sortedSetKeys(cut)
		if len(merged.CutBy) == 0 {
			merged.CutBy = nil
		}
		out[sid] = merged
	}
	return out
}

// unionNodes folds every member into the survivor id, preserving fail-closed
// signals so a merge hides nothing: verified/active/honeypot OR in, scope stays
// most-conservative, evidence refs union, and the most-severe member's metadata
// + lifecycle are kept.
func unionNodes(survivorID string, members []ImpactNode) ImpactNode {
	// Dominant member drives identity-independent presentation fields
	// (metadata/severity, lifecycle): most severe, then verified, then active,
	// then smallest id. The survivor (smallest id) drives Kind/RefID/Label.
	var survivor, dominant ImpactNode
	var refs []string
	verified, active, honeypot := false, false, false
	scope := ""
	for i, m := range members {
		refs = append(refs, m.EvidenceRefs...)
		verified = verified || m.Verified
		active = active || m.Active
		honeypot = honeypot || m.Honeypot
		scope = moreConservativeScope(scope, m.Scope)
		if m.ID == survivorID {
			survivor = m
		}
		if i == 0 || dominatesNode(m, dominant) {
			dominant = m
		}
	}
	if survivor.ID == "" { // survivor must be a member; defensive
		survivor = dominant
	}
	out := survivor
	out.Verified = verified
	out.Active = active
	out.Honeypot = honeypot
	out.Scope = scope
	out.Lifecycle = dominant.Lifecycle
	out.MetadataJSON = dominant.MetadataJSON
	if normalized, err := validateAndNormalizeRefs(refs); err == nil {
		out.EvidenceRefs = normalized
	}
	if len(members) == 1 {
		return survivor
	}
	return out
}

// dominatesNode reports whether a should win over b for metadata/lifecycle:
// higher severity, then verified, then active, then smaller id (stable).
func dominatesNode(a, b ImpactNode) bool {
	ra, rb := metaSeverityRank(a.MetadataJSON), metaSeverityRank(b.MetadataJSON)
	if ra != rb {
		return ra > rb
	}
	if a.Verified != b.Verified {
		return a.Verified
	}
	if a.Active != b.Active {
		return a.Active
	}
	return a.ID < b.ID
}

func moreConservativeScope(a, b string) string {
	if scopeRank(b) > scopeRank(a) {
		return b
	}
	return a
}

// scopeRank: "out" (2) > "unknown" (1) > "" in-scope (0). Fail-closed.
func scopeRank(s string) int {
	switch s {
	case "out":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

// metaSeverityRank extracts "severity" from a node's metadata and ranks it via
// the package severityRank (unknown/empty -> -1, lowest).
func metaSeverityRank(metadataJSON string) int {
	if metadataJSON == "" {
		return -1
	}
	var m struct {
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal([]byte(metadataJSON), &m); err != nil {
		return -1
	}
	return severityRank(m.Severity)
}
