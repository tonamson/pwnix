package chaingraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// ErrCrossEngagement is returned when graph construction observes a finding,
// evidence row, chain or case link outside the requested engagement/run scope.
// It is fail-closed and never includes cross-engagement titles/evidence.
var ErrCrossEngagement = errors.New("chaingraph: cross-engagement data")

// Node is one finding in the same-engagement chain graph. Only metadata and
// evidence IDs are carried; raw artifacts/secrets are never loaded.
type Node struct {
	FindingID    string   `json:"finding_id"`
	EngagementID string   `json:"engagement_id"`
	RunID        string   `json:"run_id"`
	Title        string   `json:"title"`
	Severity     string   `json:"severity"`
	Status       string   `json:"status"`
	AssetIDs     []string `json:"asset_ids"`
	TechniqueIDs []string `json:"technique_ids"`
	CWEIDs       []string `json:"cwe_ids"`
	CVEIDs       []string `json:"cve_ids"`
	EvidenceIDs  []string `json:"evidence_ids"`
}

// Edge links two finding nodes with one prerequisite/impact relation.
type Edge struct {
	FromFindingID string `json:"from_finding_id"`
	ToFindingID   string `json:"to_finding_id"`
	Kind          string `json:"kind"`
}

// Graph is the deterministic same-engagement finding graph.
type Graph struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Nodes        []Node `json:"nodes"`
	Edges        []Edge `json:"edges"`
}

type nodeBuild struct {
	node        Node
	evidenceSet map[string]bool
}

func crossEngagementError() error {
	return fmt.Errorf("%w: requested scope contains data outside engagement/run", ErrCrossEngagement)
}

func normalizeStringIDs(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func parseIDArray(raw, field string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []string{}, nil
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return nil, fmt.Errorf("chaingraph: invalid %s JSON array", field)
	}
	return normalizeStringIDs(values), nil
}

func sortedSetKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for id := range set {
		if strings.TrimSpace(id) != "" {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func evidenceRefLooksLikeID(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 256 {
		return false
	}
	if strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	return true
}

func parseEvidenceRefs(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []string{}, nil
	}
	var elements []json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &elements); err != nil {
		return nil, errors.New("invalid evidence_ref_json array")
	}
	refs := make([]string, 0, len(elements))
	for _, element := range elements {
		var asString string
		if err := json.Unmarshal(element, &asString); err == nil {
			if evidenceRefLooksLikeID(asString) {
				refs = append(refs, asString)
			}
			continue
		}
		var asObject map[string]any
		if err := json.Unmarshal(element, &asObject); err != nil {
			continue
		}
		for _, key := range []string{"evidence_id", "id"} {
			if s, ok := asObject[key].(string); ok && evidenceRefLooksLikeID(s) {
				refs = append(refs, s)
			}
		}
		if s, ok := asObject["evidence"].(string); ok && evidenceRefLooksLikeID(s) {
			refs = append(refs, s)
		}
		if arr, ok := asObject["evidence_ids"].([]any); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok && evidenceRefLooksLikeID(s) {
					refs = append(refs, s)
				}
			}
		}
	}
	return normalizeStringIDs(refs), nil
}

func caseItemExplicitFindingRefs(item domain.CaseItem) []string {
	trimmed := strings.TrimSpace(item.ContentJSON)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return nil
	}
	refs := make([]string, 0, 2)
	for _, key := range []string{"finding_id", "id"} {
		if s, ok := obj[key].(string); ok {
			if id := strings.TrimSpace(s); id != "" {
				refs = append(refs, id)
			}
		}
	}
	if arr, ok := obj["finding_ids"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok {
				if id := strings.TrimSpace(s); id != "" {
					refs = append(refs, id)
				}
			}
		}
	}
	return normalizeStringIDs(refs)
}

func caseItemFindingID(item domain.CaseItem, builds map[string]*nodeBuild) string {
	if _, ok := builds[item.ID]; ok {
		return item.ID
	}
	refs := caseItemExplicitFindingRefs(item)
	if len(refs) > 0 {
		for _, id := range refs {
			if _, exists := builds[id]; exists {
				return id
			}
		}
		// An explicit finding reference outside the scoped graph is never
		// replaced by a fuzzy title match; the caller checks ownership.
		return ""
	}
	trimmed := strings.TrimSpace(item.ContentJSON)
	var obj map[string]any
	if trimmed != "" && strings.HasPrefix(trimmed, "{") {
		_ = json.Unmarshal([]byte(trimmed), &obj)
	}
	// Legacy worker case items (kind=finding) carry the agent finding title
	// but no canonical finding id; match an unambiguous same-engagement title.
	var titleCandidates []string
	if t, ok := obj["title"].(string); ok {
		titleCandidates = append(titleCandidates, t)
	}
	titleCandidates = append(titleCandidates, item.Title)
	for _, rawTitle := range titleCandidates {
		key := strings.ToLower(strings.TrimSpace(rawTitle))
		if key == "" {
			continue
		}
		matched := ""
		count := 0
		for id, nb := range builds {
			if strings.ToLower(strings.TrimSpace(nb.node.Title)) == key {
				matched = id
				count++
			}
		}
		if count == 1 {
			return matched
		}
	}
	return ""
}

func loadExplicitEvidencePairs(ctx context.Context, st *store.Store, engagementID, runID string, builds map[string]*nodeBuild) ([][2]string, error) {
	var items []domain.CaseItem
	var err error
	if runID != "" {
		items, err = st.ListCaseItemsByRun(ctx, runID)
	} else {
		items, err = st.ListCaseItemsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return nil, fmt.Errorf("chaingraph: list case items: %w", err)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })

	runEngagement := map[string]string{}
	lookupRunEngagement := func(id string) (string, bool, error) {
		if eng, ok := runEngagement[id]; ok {
			return eng, eng != "", nil
		}
		run, rerr := st.GetRun(ctx, id)
		if errors.Is(rerr, store.ErrNotFound) {
			runEngagement[id] = ""
			return "", false, nil
		}
		if rerr != nil {
			return "", false, fmt.Errorf("chaingraph: load case item run: %w", rerr)
		}
		runEngagement[id] = run.EngagementID
		return run.EngagementID, true, nil
	}

	inScope := make(map[string]domain.CaseItem, len(items))
	for _, item := range items {
		if runID != "" && item.RunID != runID {
			return nil, crossEngagementError()
		}
		if item.RunID != "" {
			eng, found, rerr := lookupRunEngagement(item.RunID)
			if rerr != nil {
				return nil, rerr
			}
			if found && eng != engagementID {
				return nil, crossEngagementError()
			}
		}
		inScope[item.ID] = item
	}
	itemIDs := make([]string, 0, len(inScope))
	for id := range inScope {
		itemIDs = append(itemIDs, id)
	}
	sort.Strings(itemIDs)

	checkCaseItemScope := func(item domain.CaseItem, strictRun bool) (string, error) {
		if item.RunID != "" {
			eng, found, rerr := lookupRunEngagement(item.RunID)
			if rerr != nil {
				return "", rerr
			}
			if !found {
				if strictRun {
					return "", crossEngagementError()
				}
			} else if eng != engagementID {
				return "", crossEngagementError()
			}
		}
		mapped := caseItemFindingID(item, builds)
		if mapped != "" {
			return mapped, nil
		}
		for _, ref := range caseItemExplicitFindingRefs(item) {
			if _, inBuilds := builds[ref]; inBuilds {
				continue
			}
			f, ferr := st.GetFinding(ctx, ref)
			if errors.Is(ferr, store.ErrNotFound) {
				continue
			}
			if ferr != nil {
				return "", fmt.Errorf("chaingraph: verify case item finding scope: %w", ferr)
			}
			if f.EngagementID != engagementID {
				return "", crossEngagementError()
			}
		}
		return "", nil
	}

	resolveEndpoint := func(endpointID string) (string, error) {
		if _, ok := builds[endpointID]; ok {
			return endpointID, nil
		}
		if item, ok := inScope[endpointID]; ok {
			return checkCaseItemScope(item, false)
		}
		other, gerr := st.GetCaseItem(ctx, endpointID)
		if errors.Is(gerr, store.ErrNotFound) {
			return "", nil
		}
		if gerr != nil {
			return "", fmt.Errorf("chaingraph: load linked case item: %w", gerr)
		}
		return checkCaseItemScope(*other, true)
	}

	seenLinks := map[string]bool{}
	pairSet := map[string][2]string{}
	for _, itemID := range itemIDs {
		links, lerr := st.ListCaseLinks(ctx, itemID)
		if lerr != nil {
			return nil, fmt.Errorf("chaingraph: list case links: %w", lerr)
		}
		for _, link := range links {
			if link.Kind != domain.CaseLinkEvidenceFor || seenLinks[link.ID] {
				continue
			}
			seenLinks[link.ID] = true
			from, rerr := resolveEndpoint(link.FromCaseID)
			if rerr != nil {
				return nil, rerr
			}
			to, rerr := resolveEndpoint(link.ToCaseID)
			if rerr != nil {
				return nil, rerr
			}
			if from == "" || to == "" || from == to {
				continue
			}
			key := pairKey(from, to)
			if _, exists := pairSet[key]; !exists {
				a, b := from, to
				if b < a {
					a, b = b, a
				}
				pairSet[key] = [2]string{a, b}
			}
		}
	}
	pairs := make([][2]string, 0, len(pairSet))
	for _, pair := range pairSet {
		pairs = append(pairs, pair)
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i][0] != pairs[j][0] {
			return pairs[i][0] < pairs[j][0]
		}
		return pairs[i][1] < pairs[j][1]
	})
	return pairs, nil
}

// BuildGraph loads only findings of the requested engagement (and run when
// runID is non-empty), re-checks every loaded row's ownership, and derives the
// same-engagement prerequisite/impact graph. Any cross-engagement data aborts
// with ErrCrossEngagement. Only IDs and metadata are loaded (no raw artifacts
// or secrets).
func BuildGraph(ctx context.Context, st *store.Store, engagementID, runID string) (Graph, error) {
	if ctx == nil {
		return Graph{}, errors.New("chaingraph: context is required")
	}
	if st == nil {
		return Graph{}, errors.New("chaingraph: store is required")
	}
	engagementID = strings.TrimSpace(engagementID)
	runID = strings.TrimSpace(runID)
	if engagementID == "" {
		return Graph{}, errors.New("chaingraph: engagement_id is required")
	}
	if runID != "" {
		run, rerr := st.GetRun(ctx, runID)
		if errors.Is(rerr, store.ErrNotFound) {
			return Graph{}, errors.New("chaingraph: requested run was not found")
		}
		if rerr != nil {
			return Graph{}, fmt.Errorf("chaingraph: load requested run: %w", rerr)
		}
		if run.EngagementID != engagementID {
			return Graph{}, crossEngagementError()
		}
	}
	g := Graph{EngagementID: engagementID, RunID: runID, Nodes: []Node{}, Edges: []Edge{}}

	var findings []domain.Finding
	var err error
	if runID != "" {
		findings, err = st.ListFindingsByRun(ctx, runID)
	} else {
		findings, err = st.ListFindingsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return Graph{}, fmt.Errorf("chaingraph: list findings: %w", err)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })

	builds := make(map[string]*nodeBuild, len(findings))
	order := make([]string, 0, len(findings))
	for _, f := range findings {
		if f.EngagementID != engagementID {
			return Graph{}, crossEngagementError()
		}
		if runID != "" && f.RunID != runID {
			return Graph{}, crossEngagementError()
		}
		if strings.TrimSpace(f.ID) == "" {
			continue
		}
		if _, dup := builds[f.ID]; dup {
			continue
		}
		assets, aerr := parseIDArray(f.AffectedAssetIDsJSON, "affected_asset_ids_json")
		if aerr != nil {
			return Graph{}, aerr
		}
		techniques, terr := parseIDArray(f.AttackTechniqueIDsJSON, "attack_technique_ids_json")
		if terr != nil {
			return Graph{}, terr
		}
		cwes, cerr := parseIDArray(f.CWEIDsJSON, "cwe_ids_json")
		if cerr != nil {
			return Graph{}, cerr
		}
		cves, verr := parseIDArray(f.CVEIDsJSON, "cve_ids_json")
		if verr != nil {
			return Graph{}, verr
		}
		builds[f.ID] = &nodeBuild{
			node: Node{
				FindingID: f.ID, EngagementID: f.EngagementID, RunID: f.RunID,
				Title: f.Title, Severity: string(f.Severity), Status: string(f.Status),
				AssetIDs: assets, TechniqueIDs: techniques, CWEIDs: cwes, CVEIDs: cves,
			},
			evidenceSet: map[string]bool{},
		}
		order = append(order, f.ID)
	}
	sort.Strings(order)

	for _, id := range order {
		evs, eerr := st.ListEvidenceByFinding(ctx, id)
		if eerr != nil {
			return Graph{}, fmt.Errorf("chaingraph: list finding evidence: %w", eerr)
		}
		for _, ev := range evs {
			if ev.EngagementID != engagementID {
				return Graph{}, crossEngagementError()
			}
			if runID != "" && ev.RunID != "" && ev.RunID != runID {
				return Graph{}, crossEngagementError()
			}
			if strings.TrimSpace(ev.ID) != "" {
				builds[id].evidenceSet[ev.ID] = true
			}
		}
	}

	engagementEvidence, err := st.ListEvidenceByEngagement(ctx, engagementID)
	if err != nil {
		return Graph{}, fmt.Errorf("chaingraph: list engagement evidence: %w", err)
	}
	evidenceByID := make(map[string]domain.Evidence, len(engagementEvidence))
	for _, ev := range engagementEvidence {
		if ev.EngagementID != engagementID {
			return Graph{}, crossEngagementError()
		}
		if strings.TrimSpace(ev.ID) != "" {
			evidenceByID[ev.ID] = ev
		}
	}
	var outsideEvidence map[string]bool
	outsideEvidenceLoaded := false
	isOutsideEvidence := func(ref string) (bool, error) {
		if !outsideEvidenceLoaded {
			outsideEvidence = map[string]bool{}
			engagements, lerr := st.ListEngagements(ctx)
			if lerr != nil {
				return false, fmt.Errorf("chaingraph: list engagements for evidence scope: %w", lerr)
			}
			for _, eng := range engagements {
				if eng.ID == engagementID {
					continue
				}
				evs, eerr := st.ListEvidenceByEngagement(ctx, eng.ID)
				if eerr != nil {
					return false, fmt.Errorf("chaingraph: list evidence for engagement scope: %w", eerr)
				}
				for _, ev := range evs {
					if strings.TrimSpace(ev.ID) != "" {
						outsideEvidence[ev.ID] = true
					}
				}
			}
			outsideEvidenceLoaded = true
		}
		return outsideEvidence[ref], nil
	}

	var chains []domain.FindingChain
	if runID != "" {
		chains, err = st.ListFindingChainsByRun(ctx, runID)
	} else {
		chains, err = st.ListFindingChainsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return Graph{}, fmt.Errorf("chaingraph: list finding chains: %w", err)
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].ID < chains[j].ID })
	for _, chain := range chains {
		if chain.EngagementID != engagementID {
			return Graph{}, crossEngagementError()
		}
		if runID != "" && chain.RunID != runID {
			return Graph{}, crossEngagementError()
		}
		steps, serr := st.ListFindingChainSteps(ctx, chain.ID)
		if serr != nil {
			return Graph{}, fmt.Errorf("chaingraph: list finding chain steps: %w", serr)
		}
		for _, step := range steps {
			nb, ok := builds[step.FindingID]
			if !ok {
				f, ferr := st.GetFinding(ctx, step.FindingID)
				if errors.Is(ferr, store.ErrNotFound) {
					return Graph{}, errors.New("chaingraph: finding chain step references a missing finding")
				}
				if ferr != nil {
					return Graph{}, fmt.Errorf("chaingraph: load finding chain step finding: %w", ferr)
				}
				if f.EngagementID != engagementID || (runID != "" && f.RunID != runID) {
					return Graph{}, crossEngagementError()
				}
				return Graph{}, errors.New("chaingraph: finding chain step finding is outside the scoped graph")
			}
			refs, rerr := parseEvidenceRefs(step.EvidenceRefJSON)
			if rerr != nil {
				return Graph{}, fmt.Errorf("chaingraph: parse finding chain step evidence: %w", rerr)
			}
			for _, ref := range refs {
				ev, ok := evidenceByID[ref]
				if !ok {
					outside, oerr := isOutsideEvidence(ref)
					if oerr != nil {
						return Graph{}, oerr
					}
					if outside {
						return Graph{}, crossEngagementError()
					}
					// Non-evidence text or an unknown reference is ignored;
					// only validated in-scope evidence IDs are emitted.
					continue
				}
				if ev.EngagementID != engagementID || (runID != "" && ev.RunID != "" && ev.RunID != runID) {
					return Graph{}, crossEngagementError()
				}
				if strings.TrimSpace(ev.ID) != "" {
					nb.evidenceSet[ev.ID] = true
				}
			}
		}
	}

	explicitPairs, err := loadExplicitEvidencePairs(ctx, st, engagementID, runID, builds)
	if err != nil {
		return Graph{}, err
	}
	for _, id := range order {
		nb := builds[id]
		nb.node.EvidenceIDs = sortedSetKeys(nb.evidenceSet)
		g.Nodes = append(g.Nodes, nb.node)
	}
	g.Edges = deriveEdges(g.Nodes, explicitPairs)
	return g, nil
}
