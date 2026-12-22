package chaingraph

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"pwnix/internal/agents"
)

// Search bounds and defaults.
const (
	MinDepth          = 2
	MaxDepthLimit     = 5
	DefaultMaxDepth   = 3
	MinMembers        = 2
	MaxMembersLimit   = 10
	DefaultMaxMembers = 5
	MinCandidates     = 1
	MaxCandidatesCap  = 20
	DefaultMaxCands   = 10

	// MaxSearchNodes, MaxSearchEdges and MaxSearchExpansions bound dense-graph
	// work independently of result bounds. Exceeding any of them fails closed
	// with ErrSearchBudgetExceeded before unbounded path enumeration.
	MaxSearchNodes      = 256
	MaxSearchEdges      = 4096
	MaxSearchExpansions = 10000
)

// ErrSearchBudgetExceeded is returned when a graph exceeds the deterministic
// node/edge/path-expansion budget. No partial candidates are returned.
var ErrSearchBudgetExceeded = errors.New("chaingraph: search budget exceeded")

// Options bounds the deterministic graph search. Zero values mean omitted
// (use defaults) for direct callers; explicit JSON zero/null values are
// rejected by the engine handler before reaching Search.
type Options struct {
	MaxDepth      int `json:"max_depth,omitempty"`
	MaxMembers    int `json:"max_members,omitempty"`
	MaxCandidates int `json:"max_candidates,omitempty"`
}

// Candidate is one bounded, evidence-anchored chain path. ProposedSeverity is
// always the maximum member finding severity (never LLM- or caller-supplied).
type Candidate struct {
	MemberFindingIDs []string           `json:"member_finding_ids"`
	Title            string             `json:"title"`
	Rationale        string             `json:"rationale"`
	ProposedSeverity string             `json:"proposed_severity"`
	Steps            []agents.ChainStep `json:"steps"`
}

func normalizeOptions(opts Options) (Options, error) {
	if opts.MaxDepth == 0 {
		opts.MaxDepth = DefaultMaxDepth
	}
	if opts.MaxMembers == 0 {
		opts.MaxMembers = DefaultMaxMembers
	}
	if opts.MaxCandidates == 0 {
		opts.MaxCandidates = DefaultMaxCands
	}
	if opts.MaxDepth < MinDepth || opts.MaxDepth > MaxDepthLimit {
		return Options{}, fmt.Errorf("chaingraph: max_depth must be between %d and %d", MinDepth, MaxDepthLimit)
	}
	if opts.MaxMembers < MinMembers || opts.MaxMembers > MaxMembersLimit {
		return Options{}, fmt.Errorf("chaingraph: max_members must be between %d and %d", MinMembers, MaxMembersLimit)
	}
	if opts.MaxCandidates < MinCandidates || opts.MaxCandidates > MaxCandidatesCap {
		return Options{}, fmt.Errorf("chaingraph: max_candidates must be between %d and %d", MinCandidates, MaxCandidatesCap)
	}
	return opts, nil
}

type adjacencyEdge struct {
	to   string
	kind string
}

type rankedCandidate struct {
	candidate     Candidate
	allVerified   bool
	severitySum   int
	explicitCount int
	sortedIDs     []string
	pathKey       string
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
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

func severityName(rank int) string {
	switch rank {
	case 0:
		return "info"
	case 1:
		return "low"
	case 2:
		return "medium"
	case 3:
		return "high"
	case 4:
		return "critical"
	}
	return ""
}

func truncateUTF8Bytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	b := []byte(s[:max])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return strings.TrimSpace(string(b))
}

func actionForEdgeKind(kind string) string {
	switch kind {
	case EdgeSharedAsset:
		return "pivot via shared_asset"
	case EdgeExplicitEvidence:
		return "chain via explicit_evidence"
	case EdgeTechniquePrecedes:
		return "escalate via technique_precedes"
	case EdgeSameCWE:
		return "correlate via same_cwe"
	default:
		return "continue chain"
	}
}

func sharedEvidenceIDs(a, b Node) []string {
	set := idSet(a.EvidenceIDs)
	out := make([]string, 0)
	for _, raw := range b.EvidenceIDs {
		if id := strings.TrimSpace(raw); id != "" && set[id] {
			out = append(out, id)
		}
	}
	return normalizeStringIDs(out)
}

func stepEvidence(path []string, kinds []string, index int, nodeByID map[string]Node) string {
	if index > 0 && index-1 < len(kinds) && kinds[index-1] == EdgeExplicitEvidence {
		shared := sharedEvidenceIDs(nodeByID[path[index-1]], nodeByID[path[index]])
		if len(shared) > 0 {
			return strings.Join(shared, ",")
		}
	}
	if index == 0 && len(path) > 1 && len(kinds) > 0 && kinds[0] == EdgeExplicitEvidence {
		shared := sharedEvidenceIDs(nodeByID[path[0]], nodeByID[path[1]])
		if len(shared) > 0 {
			return strings.Join(shared, ",")
		}
	}
	ids := normalizeStringIDs(nodeByID[path[index]].EvidenceIDs)
	return strings.Join(ids, ",")
}

func buildCandidate(path []string, kinds []string, nodeByID map[string]Node) (Candidate, rankedCandidate) {
	members := append([]string(nil), path...)
	allVerified := true
	severitySum := 0
	maxRank := -1
	explicitCount := 0
	for _, kind := range kinds {
		if kind == EdgeExplicitEvidence {
			explicitCount++
		}
	}
	titles := make([]string, 0, len(path))
	for _, id := range path {
		n := nodeByID[id]
		if strings.ToLower(strings.TrimSpace(n.Status)) != "verified" {
			allVerified = false
		}
		if rank := severityRank(n.Severity); rank > maxRank {
			maxRank = rank
		}
		if rank := severityRank(n.Severity); rank > 0 {
			severitySum += rank
		}
		title := strings.TrimSpace(n.Title)
		if title == "" {
			title = id
		}
		titles = append(titles, title)
	}
	if maxRank < 0 {
		maxRank = 0
	}
	proposed := severityName(maxRank)
	if proposed == "" {
		proposed = "low"
	}
	title := truncateUTF8Bytes("Graph chain: "+strings.Join(titles, " -> "), 255)
	rationale := fmt.Sprintf("same-engagement finding chain %s; edges: %s; explicit_edges=%d",
		strings.Join(path, " -> "), strings.Join(kinds, ","), explicitCount)
	rationale = truncateUTF8Bytes(rationale, 2000)

	steps := make([]agents.ChainStep, 0, len(path))
	for i, id := range path {
		kind := ""
		if i == 0 {
			if len(kinds) > 0 {
				kind = kinds[0]
			}
		} else {
			kind = kinds[i-1]
		}
		steps = append(steps, agents.ChainStep{
			Order:     i + 1,
			FindingID: id,
			Action:    actionForEdgeKind(kind),
			Evidence:  stepEvidence(path, kinds, i, nodeByID),
		})
	}
	candidate := Candidate{
		MemberFindingIDs: members,
		Title:            title,
		Rationale:        rationale,
		ProposedSeverity: proposed,
		Steps:            steps,
	}
	sortedIDs := append([]string(nil), members...)
	sort.Strings(sortedIDs)
	pathKey := strings.Join(path, "\x00") + "|" + strings.Join(kinds, "\x00")
	return candidate, rankedCandidate{
		candidate: candidate, allVerified: allVerified, severitySum: severitySum,
		explicitCount: explicitCount, sortedIDs: sortedIDs, pathKey: pathKey,
	}
}

func compareStringSlices(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

func validEdgeKind(kind string) bool {
	switch kind {
	case EdgeSharedAsset, EdgeTechniquePrecedes, EdgeSameCWE, EdgeExplicitEvidence:
		return true
	}
	return false
}

func pathHasAnchor(kinds []string) bool {
	for _, kind := range kinds {
		if kind == EdgeSharedAsset || kind == EdgeExplicitEvidence {
			return true
		}
	}
	return false
}

// Search finds bounded simple paths (2..min(MaxDepth, MaxMembers) findings)
// that contain at least one shared_asset or explicit_evidence edge. Results
// are deduped by sorted member set, ranked deterministically and capped at
// MaxCandidates. An empty graph returns an empty slice and nil error.
func Search(g Graph, opts Options) ([]Candidate, error) {
	opts, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}
	if len(g.Nodes) == 0 {
		return []Candidate{}, nil
	}
	nodeByID := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		id := strings.TrimSpace(n.FindingID)
		if id == "" {
			continue
		}
		if _, exists := nodeByID[id]; exists {
			continue
		}
		n.FindingID = id
		nodeByID[id] = n
	}
	if len(nodeByID) == 0 {
		return []Candidate{}, nil
	}
	if len(nodeByID) > MaxSearchNodes {
		return nil, fmt.Errorf("%w: graph has %d nodes (limit %d)", ErrSearchBudgetExceeded, len(nodeByID), MaxSearchNodes)
	}
	if len(g.Edges) > MaxSearchEdges {
		return nil, fmt.Errorf("%w: graph has %d edges (limit %d)", ErrSearchBudgetExceeded, len(g.Edges), MaxSearchEdges)
	}
	nodeIDs := make([]string, 0, len(nodeByID))
	for id := range nodeByID {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	adj := make(map[string]map[string]string, len(nodeByID))
	addAdj := func(from, to, kind string) {
		if _, ok := nodeByID[from]; !ok {
			return
		}
		if _, ok := nodeByID[to]; !ok || from == to {
			return
		}
		if adj[from] == nil {
			adj[from] = map[string]string{}
		}
		key := to + "\x00" + kind
		adj[from][key] = to + "\x00" + kind
	}
	for _, e := range g.Edges {
		if !validEdgeKind(e.Kind) {
			continue
		}
		from := strings.TrimSpace(e.FromFindingID)
		to := strings.TrimSpace(e.ToFindingID)
		if from == "" || to == "" || from == to {
			continue
		}
		if e.Kind == EdgeTechniquePrecedes {
			addAdj(from, to, e.Kind)
			continue
		}
		addAdj(from, to, e.Kind)
		addAdj(to, from, e.Kind)
	}
	neighbors := make(map[string][]adjacencyEdge, len(adj))
	for from, entries := range adj {
		list := make([]adjacencyEdge, 0, len(entries))
		for _, packed := range entries {
			parts := strings.SplitN(packed, "\x00", 2)
			if len(parts) != 2 {
				continue
			}
			list = append(list, adjacencyEdge{to: parts[0], kind: parts[1]})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].to != list[j].to {
				return list[i].to < list[j].to
			}
			return list[i].kind < list[j].kind
		})
		neighbors[from] = list
	}

	maxLen := opts.MaxDepth
	if opts.MaxMembers < maxLen {
		maxLen = opts.MaxMembers
	}
	if maxLen < MinMembers {
		return []Candidate{}, nil
	}

	ranked := make([]rankedCandidate, 0)
	path := make([]string, 0, maxLen)
	kinds := make([]string, 0, maxLen-1)
	visited := make(map[string]bool, maxLen)
	expansions := 0
	var budgetErr error
	var dfs func(cur string)
	dfs = func(cur string) {
		if budgetErr != nil {
			return
		}
		expansions++
		if expansions > MaxSearchExpansions {
			budgetErr = fmt.Errorf("%w: path expansion limit %d exceeded", ErrSearchBudgetExceeded, MaxSearchExpansions)
			return
		}
		if len(path) >= 2 && pathHasAnchor(kinds) {
			_, rc := buildCandidate(path, kinds, nodeByID)
			ranked = append(ranked, rc)
		}
		if len(path) >= maxLen {
			return
		}
		for _, edge := range neighbors[cur] {
			if visited[edge.to] {
				continue
			}
			visited[edge.to] = true
			path = append(path, edge.to)
			kinds = append(kinds, edge.kind)
			dfs(edge.to)
			kinds = kinds[:len(kinds)-1]
			path = path[:len(path)-1]
			visited[edge.to] = false
			if budgetErr != nil {
				return
			}
		}
	}
	for _, start := range nodeIDs {
		visited[start] = true
		path = append(path, start)
		dfs(start)
		path = path[:len(path)-1]
		visited[start] = false
		if budgetErr != nil {
			return nil, budgetErr
		}
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.allVerified != b.allVerified {
			return a.allVerified
		}
		if a.severitySum != b.severitySum {
			return a.severitySum > b.severitySum
		}
		if a.explicitCount != b.explicitCount {
			return a.explicitCount > b.explicitCount
		}
		if cmp := compareStringSlices(a.sortedIDs, b.sortedIDs); cmp != 0 {
			return cmp < 0
		}
		return a.pathKey < b.pathKey
	})

	seenKeys := map[string]bool{}
	out := make([]Candidate, 0, opts.MaxCandidates)
	for _, rc := range ranked {
		key := strings.Join(rc.sortedIDs, "\x00")
		if seenKeys[key] {
			continue
		}
		seenKeys[key] = true
		out = append(out, rc.candidate)
		if len(out) >= opts.MaxCandidates {
			break
		}
	}
	if out == nil {
		return []Candidate{}, nil
	}
	return out, nil
}
