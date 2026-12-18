package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// RenderGraphJSON renders the clean graph section as deterministic,
// indented JSON. Mermaid source is regenerated from nodes/edges so the JSON
// and MMD outputs stay consistent.
func RenderGraphJSON(g GraphSection) ([]byte, error) {
	clean := cleanGraphSection(g.Nodes, g.Edges, g.SnapshotSeq)
	out := struct {
		SnapshotSeq int         `json:"snapshot_seq"`
		Nodes       []GraphNode `json:"nodes"`
		Edges       []GraphEdge `json:"edges"`
		Mermaid     string      `json:"mermaid"`
	}{
		SnapshotSeq: clean.SnapshotSeq,
		Nodes:       clean.Nodes,
		Edges:       clean.Edges,
		Mermaid:     RenderGraphMMD(clean),
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("report: render graph json: %w", err)
	}
	return append(b, '\n'), nil
}

// RenderGraphMMD renders a deterministic Mermaid flowchart TD diagram from
// the clean graph nodes/edges. Node IDs are sanitized to a safe [A-Za-z0-9_]
// alphabet and labels are escaped/quoted and length-capped.
func RenderGraphMMD(g GraphSection) string {
	nodes := append([]GraphNode(nil), g.Nodes...)
	sortGraphNodes(nodes)
	edges := append([]GraphEdge(nil), g.Edges...)
	sortGraphEdges(edges)

	var b strings.Builder
	b.WriteString("flowchart TD\n")
	if len(nodes) == 0 {
		b.WriteString("  %% no recorded graph nodes\n")
		return b.String()
	}
	idMap := make(map[string]string, len(nodes))
	usedIDs := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		base := "n_" + mermaidID(n.ID)
		if base == "n_" {
			base = "n_node"
		}
		id := base
		for suffix := 2; usedIDs[id]; suffix++ {
			id = fmt.Sprintf("%s_%d", base, suffix)
		}
		usedIDs[id] = true
		idMap[n.ID] = id
		label := n.Title
		if label == "" {
			label = n.ID
		}
		meta := strings.Trim(strings.Join([]string{n.Type, n.AgentRole, n.Status}, "/"), "/")
		if meta != "" {
			label = fmt.Sprintf("%s [%s]", label, meta)
		}
		b.WriteString(fmt.Sprintf("  %s[\"%s\"]\n", id, escapeMermaidLabel(label)))
	}
	for _, e := range edges {
		from, okFrom := idMap[e.From]
		to, okTo := idMap[e.To]
		if !okFrom || !okTo {
			continue
		}
		kind := escapeMermaidLabel(e.Kind)
		if kind == "" {
			kind = "edge"
		}
		b.WriteString(fmt.Sprintf("  %s -->|%s| %s\n", from, kind, to))
	}
	return b.String()
}

func mermaidID(s string) string {
	s = sanitizeInline(s, GraphIDRunes)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func escapeMermaidLabel(s string) string {
	s = sanitizeInline(s, GraphTitleRunes+80)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("'")
		case '`':
			continue
		case '\\':
			b.WriteString("\\\\")
		case '|':
			b.WriteString("/")
		case '[', ']', '{', '}', '(', ')':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func cleanGraphSection(nodes []GraphNode, edges []GraphEdge, seq int) GraphSection {
	seen := make(map[string]bool, len(nodes))
	cleanNodes := make([]GraphNode, 0, len(nodes))
	for _, n := range nodes {
		id := sanitizeInline(n.ID, GraphIDRunes)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		cleanNodes = append(cleanNodes, GraphNode{
			ID:        id,
			Type:      sanitizeInline(n.Type, 40),
			AgentRole: sanitizeInline(n.AgentRole, 60),
			Status:    sanitizeInline(n.Status, 40),
			Title:     sanitizeInline(n.Title, GraphTitleRunes),
		})
	}
	sortGraphNodes(cleanNodes)

	edgeSeen := make(map[string]bool, len(edges))
	cleanEdges := make([]GraphEdge, 0, len(edges))
	for _, e := range edges {
		from := sanitizeInline(e.From, GraphIDRunes)
		to := sanitizeInline(e.To, GraphIDRunes)
		if from == "" || to == "" || !seen[from] || !seen[to] {
			continue
		}
		kind := sanitizeInline(e.Kind, 40)
		if kind == "" {
			kind = "edge"
		}
		key := from + "\x00" + to + "\x00" + kind
		if edgeSeen[key] {
			continue
		}
		edgeSeen[key] = true
		cleanEdges = append(cleanEdges, GraphEdge{From: from, To: to, Kind: kind})
	}
	sortGraphEdges(cleanEdges)
	g := GraphSection{SnapshotSeq: seq, Nodes: cleanNodes, Edges: cleanEdges}
	g.Mermaid = RenderGraphMMD(g)
	return g
}

func nodeTypeOrder(t string) int {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "plan":
		return 0
	case "agent":
		return 1
	case "tool":
		return 2
	case "approval_gate":
		return 3
	case "report":
		return 4
	default:
		return 5
	}
}

func sortGraphNodes(nodes []GraphNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		oi, oj := nodeTypeOrder(nodes[i].Type), nodeTypeOrder(nodes[j].Type)
		if oi != oj {
			return oi < oj
		}
		if nodes[i].ID != nodes[j].ID {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].Title < nodes[j].Title
	})
}

func sortGraphEdges(edges []GraphEdge) {
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		return edges[i].Kind < edges[j].Kind
	})
}
