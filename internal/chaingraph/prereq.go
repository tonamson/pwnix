package chaingraph

import (
	"sort"
	"strings"

	"pwnix/internal/playbooks"
)

// Edge kinds derived for the same-engagement finding graph.
const (
	EdgeSharedAsset       = "shared_asset"
	EdgeTechniquePrecedes = "technique_precedes"
	EdgeSameCWE           = "same_cwe"
	EdgeExplicitEvidence  = "explicit_evidence"
)

// tacticOrder is the explicit MITRE ATT&CK Enterprise tactic sequence used by
// technique_precedes edges. playbooks/attack_ids.go supplies the per-technique
// tactic (hyphenated), never the order, so the ordering table lives here.
var tacticOrder = []string{
	"recon",
	"resource_development",
	"initial_access",
	"execution",
	"persistence",
	"privilege_escalation",
	"defense_evasion",
	"credential_access",
	"discovery",
	"lateral_movement",
	"collection",
	"command_and_control",
	"exfiltration",
	"impact",
}

var tacticRanks = func() map[string]int {
	out := make(map[string]int, len(tacticOrder))
	for i, tactic := range tacticOrder {
		out[tactic] = i
	}
	return out
}()

func normalizeTactic(tactic string) string {
	t := strings.ToLower(strings.TrimSpace(tactic))
	t = strings.ReplaceAll(t, "-", "_")
	t = strings.ReplaceAll(t, " ", "_")
	return t
}

// tacticRank returns the position of a tactic in tacticOrder. Hyphenated
// playbook tactic names ("credential-access") normalize to the table form
// ("credential_access"). Unknown tactics fail closed.
func tacticRank(tactic string) (int, bool) {
	rank, ok := tacticRanks[normalizeTactic(tactic)]
	return rank, ok
}

func techniqueRanks(ids []string) []int {
	seen := map[int]bool{}
	ranks := make([]int, 0, len(ids))
	for _, raw := range ids {
		tech, ok := playbooks.LookupTechnique(strings.TrimSpace(raw))
		if !ok {
			continue
		}
		rank, ok := tacticRank(tech.Tactic)
		if !ok || seen[rank] {
			continue
		}
		seen[rank] = true
		ranks = append(ranks, rank)
	}
	sort.Ints(ranks)
	return ranks
}

func idSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id != "" {
			out[id] = true
		}
	}
	return out
}

func intersects(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := idSet(a)
	for _, raw := range b {
		if id := strings.TrimSpace(raw); id != "" && set[id] {
			return true
		}
	}
	return false
}

func canonicalEdge(from, to, kind string) Edge {
	if kind != EdgeTechniquePrecedes && to < from {
		from, to = to, from
	}
	return Edge{FromFindingID: from, ToFindingID: to, Kind: kind}
}

func pairKey(a, b string) string {
	if b < a {
		a, b = b, a
	}
	return a + "\x00" + b
}

// deriveEdges deterministically derives all graph edges from node metadata and
// explicit evidence pairs (case_links evidence_for). Symmetric kinds use
// lexically ordered endpoints; technique_precedes is directed earlier->later.
func deriveEdges(nodes []Node, explicitPairs [][2]string) []Edge {
	sorted := append([]Node(nil), nodes...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].FindingID < sorted[j].FindingID
	})
	explicit := make(map[string]bool, len(explicitPairs))
	for _, pair := range explicitPairs {
		a, b := strings.TrimSpace(pair[0]), strings.TrimSpace(pair[1])
		if a != "" && b != "" && a != b {
			explicit[pairKey(a, b)] = true
		}
	}
	edgeSet := map[string]Edge{}
	add := func(from, to, kind string) {
		if from == "" || to == "" || from == to {
			return
		}
		e := canonicalEdge(from, to, kind)
		edgeSet[e.FromFindingID+"\x00"+e.ToFindingID+"\x00"+e.Kind] = e
	}
	for i := 0; i < len(sorted); i++ {
		a := sorted[i]
		if a.FindingID == "" {
			continue
		}
		ranksA := techniqueRanks(a.TechniqueIDs)
		for j := i + 1; j < len(sorted); j++ {
			b := sorted[j]
			if b.FindingID == "" || a.FindingID == b.FindingID {
				continue
			}
			if intersects(a.AssetIDs, b.AssetIDs) {
				add(a.FindingID, b.FindingID, EdgeSharedAsset)
			}
			if intersects(a.CWEIDs, b.CWEIDs) {
				add(a.FindingID, b.FindingID, EdgeSameCWE)
			}
			if intersects(a.EvidenceIDs, b.EvidenceIDs) || explicit[pairKey(a.FindingID, b.FindingID)] {
				add(a.FindingID, b.FindingID, EdgeExplicitEvidence)
			}
			ranksB := techniqueRanks(b.TechniqueIDs)
			for _, ra := range ranksA {
				for _, rb := range ranksB {
					if ra < rb {
						add(a.FindingID, b.FindingID, EdgeTechniquePrecedes)
					} else if rb < ra {
						add(b.FindingID, a.FindingID, EdgeTechniquePrecedes)
					}
				}
			}
		}
	}
	out := make([]Edge, 0, len(edgeSet))
	for _, e := range edgeSet {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FromFindingID != out[j].FromFindingID {
			return out[i].FromFindingID < out[j].FromFindingID
		}
		if out[i].ToFindingID != out[j].ToFindingID {
			return out[i].ToFindingID < out[j].ToFindingID
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}
