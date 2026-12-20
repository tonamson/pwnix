package report

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// LedgerRunRef is the stored ground truth for one run included in an
// engagement rollup.
type LedgerRunRef struct {
	Goal               string
	Status             string
	VerifiedFindings   int
	UnverifiedFindings int
	RejectedFindings   int
	Exploits           int
	PersistenceEvents  int
}

// Ledger is the grounding ledger: the complete set of stored IDs, metadata,
// URLs, CVEs, graph nodes/edges and timestamps that a report may reference.
// Build it from the store with BuildLedger (run) or BuildEngagementLedger
// (rollup).
type Ledger struct {
	RunID            string
	EngagementID     string
	RunIDs           map[string]bool
	CaseItems        map[string]bool
	CaseKinds        map[string]domain.CaseKind
	FindingCases     map[string]bool
	Artifacts        map[string]bool
	ArtifactRuns     map[string]string
	ArtifactRecords  map[string]ArtifactRef
	Invocations      map[string]bool
	InvocationTools  map[string]string
	Events           map[int64]bool
	CaseRuns         map[string]string
	InvocationRuns   map[string]string
	EventRuns        map[int64]string
	Nodes            map[string]bool
	GraphNodes       map[string]GraphNode
	GraphEdges       map[string]GraphEdge
	GraphGroundKnown bool
	GraphSnapshotSeq int
	Citations        map[string]bool
	CitationRecords  map[string]Citation
	URLs             map[string]bool
	CVEs             map[string]bool
	POCs             map[string]bool
	POCRecords       map[string]POCRef
	POCBindings      map[string]map[string]bool
	CaseStatusKnown  bool
	ScopeKnown       bool
	Scope            ScopeSection
	RunRefs          map[string]LedgerRunRef
	VerifiedCases    map[string]bool
	UnverifiedCases  map[string]bool
	RejectedCases    map[string]bool
	Doc              *DocumentGround
}

// DocumentGround holds canonical U4 grounding metadata added by
// BuildDocument. Legacy M5 ledgers leave it nil.
type DocumentGround struct {
	Findings        map[string]DocumentFinding
	Evidence        map[string]domain.Evidence
	EvidenceRefs    map[string]EvidenceRef
	POCs            map[string]POCRef
	AttackSteps     map[string]AttackStep
	Cleanup         map[string]CleanupRecord
	Persistence     map[string]bool
	Indicators      map[string]bool
	Environment     string
	URLs            map[string]bool
	FindingVerified map[string]bool
	RequiredReplays map[string]int
	PassingReplays  map[string]int
	POCGated        map[string]bool
}

func newLedger() *Ledger {
	l := &Ledger{}
	l.normalize()
	return l
}

func (l *Ledger) normalize() {
	if l.RunIDs == nil {
		l.RunIDs = map[string]bool{}
	}
	if l.CaseItems == nil {
		l.CaseItems = map[string]bool{}
	}
	if l.CaseKinds == nil {
		l.CaseKinds = map[string]domain.CaseKind{}
	}
	if l.FindingCases == nil {
		l.FindingCases = map[string]bool{}
	}
	if l.Artifacts == nil {
		l.Artifacts = map[string]bool{}
	}
	if l.ArtifactRuns == nil {
		l.ArtifactRuns = map[string]string{}
	}
	if l.ArtifactRecords == nil {
		l.ArtifactRecords = map[string]ArtifactRef{}
	}
	if l.Invocations == nil {
		l.Invocations = map[string]bool{}
	}
	if l.InvocationTools == nil {
		l.InvocationTools = map[string]string{}
	}
	if l.Events == nil {
		l.Events = map[int64]bool{}
	}
	if l.CaseRuns == nil {
		l.CaseRuns = map[string]string{}
	}
	if l.InvocationRuns == nil {
		l.InvocationRuns = map[string]string{}
	}
	if l.EventRuns == nil {
		l.EventRuns = map[int64]string{}
	}
	if l.Nodes == nil {
		l.Nodes = map[string]bool{}
	}
	if l.GraphNodes == nil {
		l.GraphNodes = map[string]GraphNode{}
	}
	if l.GraphEdges == nil {
		l.GraphEdges = map[string]GraphEdge{}
	}
	if l.Citations == nil {
		l.Citations = map[string]bool{}
	}
	if l.CitationRecords == nil {
		l.CitationRecords = map[string]Citation{}
	}
	if l.URLs == nil {
		l.URLs = map[string]bool{}
	}
	if l.CVEs == nil {
		l.CVEs = map[string]bool{}
	}
	if l.POCs == nil {
		l.POCs = map[string]bool{}
	}
	if l.POCRecords == nil {
		l.POCRecords = map[string]POCRef{}
	}
	if l.POCBindings == nil {
		l.POCBindings = map[string]map[string]bool{}
	}
	if l.RunRefs == nil {
		l.RunRefs = map[string]LedgerRunRef{}
	}
	if l.VerifiedCases == nil {
		l.VerifiedCases = map[string]bool{}
	}
	if l.UnverifiedCases == nil {
		l.UnverifiedCases = map[string]bool{}
	}
	if l.RejectedCases == nil {
		l.RejectedCases = map[string]bool{}
	}
	if l.Doc != nil {
		if l.Doc.Findings == nil {
			l.Doc.Findings = map[string]DocumentFinding{}
		}
		if l.Doc.Evidence == nil {
			l.Doc.Evidence = map[string]domain.Evidence{}
		}
		if l.Doc.EvidenceRefs == nil {
			l.Doc.EvidenceRefs = map[string]EvidenceRef{}
		}
		if l.Doc.POCs == nil {
			l.Doc.POCs = map[string]POCRef{}
		}
		if l.Doc.AttackSteps == nil {
			l.Doc.AttackSteps = map[string]AttackStep{}
		}
		if l.Doc.Cleanup == nil {
			l.Doc.Cleanup = map[string]CleanupRecord{}
		}
		if l.Doc.Persistence == nil {
			l.Doc.Persistence = map[string]bool{}
		}
		if l.Doc.Indicators == nil {
			l.Doc.Indicators = map[string]bool{}
		}
		if l.Doc.URLs == nil {
			l.Doc.URLs = map[string]bool{}
		}
		if l.Doc.FindingVerified == nil {
			l.Doc.FindingVerified = map[string]bool{}
		}
		if l.Doc.RequiredReplays == nil {
			l.Doc.RequiredReplays = map[string]int{}
		}
		if l.Doc.PassingReplays == nil {
			l.Doc.PassingReplays = map[string]int{}
		}
		if l.Doc.POCGated == nil {
			l.Doc.POCGated = map[string]bool{}
		}
	}
}

func graphEdgeKey(from, to, kind string) string {
	return from + "\x00" + to + "\x00" + kind
}

func (l *Ledger) addCitation(c Citation) {
	if c.ID == "" {
		return
	}
	if _, exists := l.CitationRecords[c.ID]; !exists {
		l.CitationRecords[c.ID] = c
	}
	l.Citations[c.ID] = true
	if c.URL != "" {
		l.URLs[c.URL] = true
	}
	if c.CVEID != "" {
		l.CVEs[strings.ToUpper(c.CVEID)] = true
	}
}

// BuildLedger loads all grounding IDs and metadata for one run from the store.
func BuildLedger(ctx context.Context, st *store.Store, runID string) (*Ledger, error) {
	if st == nil {
		return nil, errors.New("report: store is required")
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, errors.New("report: run id is required")
	}
	run, err := st.GetRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger load run: %w", err)
	}
	eng, err := st.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger load engagement: %w", err)
	}
	l := newLedger()
	l.RunID = run.ID
	l.EngagementID = run.EngagementID
	l.RunIDs[run.ID] = true

	b := &builder{
		deps:       Deps{Store: st},
		ctx:        ctx,
		run:        run,
		engagement: eng,
		warnSeen:   map[string]bool{},
		arts:       map[string]domain.Artifact{},
		invByID:    map[string]domain.ToolInvocation{},
		invByNode:  map[string][]domain.ToolInvocation{},
		eventSeq:   map[int64]bool{},
		cveCits:    map[string][]Citation{},
		pocsByItem: map[string][]POCRef{},
		pocArtIDs:  map[string]bool{},
	}
	scope, err := b.buildScope()
	if err != nil {
		return nil, err
	}
	l.Scope = scope
	l.ScopeKnown = true

	items, err := st.ListCaseItemsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list case items: %w", err)
	}
	b.items = items
	cveSet := map[string]bool{}
	for _, item := range items {
		l.CaseItems[item.ID] = true
		l.CaseKinds[item.ID] = item.Kind
		l.CaseRuns[item.ID] = run.ID
		if item.Kind == domain.CaseFinding {
			l.FindingCases[item.ID] = true
			if item.Status == domain.CaseStatusRejected {
				l.RejectedCases[item.ID] = true
			} else if caseVerified(item) {
				l.VerifiedCases[item.ID] = true
			} else {
				l.UnverifiedCases[item.ID] = true
			}
		}
		if IsReportCaseItem(item) {
			continue
		}
		for _, cve := range extractCVEs(item.ContentJSON) {
			cveSet[cve] = true
			l.CVEs[cve] = true
		}
	}
	l.CaseStatusKnown = true

	arts, err := st.ListArtifactsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list artifacts: %w", err)
	}
	b.artList = arts
	for _, a := range arts {
		l.Artifacts[a.ID] = true
		l.ArtifactRuns[a.ID] = run.ID
		b.arts[a.ID] = a
		if c, ok := artifactCitation(a.ID, sanitizeInline(a.Provenance, 300), sanitizeInline(a.SHA256, 128), sanitizeInline(a.Trust, 40), a.CreatedAt); ok {
			l.addCitation(c)
		}
	}

	invs, err := st.ListToolInvocationsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list tool invocations: %w", err)
	}
	b.invocations = invs
	for _, inv := range invs {
		l.Invocations[inv.ID] = true
		l.InvocationTools[inv.ID] = inv.ToolName
		l.InvocationRuns[inv.ID] = run.ID
		b.invByID[inv.ID] = inv
		b.invByNode[inv.NodeID] = append(b.invByNode[inv.NodeID], inv)
	}

	srcNodes, srcEdges, seq, _ := loadGraphSource(ctx, st, runID)
	cleanGraph := cleanGraphSection(srcNodes, srcEdges, seq)
	l.GraphGroundKnown = true
	l.GraphSnapshotSeq = seq
	for _, n := range cleanGraph.Nodes {
		l.Nodes[n.ID] = true
		l.GraphNodes[n.ID] = n
	}
	for _, e := range cleanGraph.Edges {
		l.GraphEdges[graphEdgeKey(e.From, e.To, e.Kind)] = e
	}

	events, _, err := loadAllRunEvents(ctx, st, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list events: %w", err)
	}
	for _, ev := range events {
		l.Events[ev.Seq] = true
		l.EventRuns[ev.Seq] = run.ID
	}

	cveList := make([]string, 0, len(cveSet))
	for cve := range cveSet {
		cveList = append(cveList, cve)
	}
	sort.Strings(cveList)
	for _, cve := range cveList {
		cits, err := buildCVECitations(ctx, st, cve)
		if err != nil {
			return nil, fmt.Errorf("report: ledger load KB citations for %s: %w", cve, err)
		}
		for _, c := range cits {
			l.addCitation(c)
		}
	}

	addPOCBinding := func(p POCRef) {
		if l.POCBindings[p.ID] == nil {
			l.POCBindings[p.ID] = map[string]bool{}
		}
		l.POCBindings[p.ID][pocBindingKey(p)] = true
	}
	for id, p := range b.collectPOCRefs() {
		l.POCs[id] = true
		l.POCRecords[id] = p
		addPOCBinding(p)
	}
	for _, pocs := range b.pocsByItem {
		for _, p := range pocs {
			l.POCs[p.ID] = true
			if _, exists := l.POCRecords[p.ID]; !exists {
				l.POCRecords[p.ID] = p
			}
			addPOCBinding(p)
		}
	}
	toolOut := map[string]bool{}
	for _, inv := range invs {
		for _, id := range []string{inv.StdoutArtifactID, inv.StderrArtifactID} {
			if id != "" {
				if _, ok := b.arts[id]; ok {
					toolOut[id] = true
				}
			}
		}
	}
	for _, art := range arts {
		l.ArtifactRecords[art.ID] = ArtifactRef{
			ID:         art.ID,
			Kind:       artifactKind(art, b.pocArtIDs, toolOut),
			MediaType:  sanitizeInline(art.MediaType, 120),
			SHA256:     sanitizeInline(art.SHA256, 128),
			Size:       art.Size,
			Trust:      sanitizeInline(art.Trust, 40),
			Provenance: sanitizeInline(art.Provenance, 300),
			CreatedAt:  art.CreatedAt,
		}
	}
	return l, nil
}

// BuildEngagementLedger loads the union grounding IDs and metadata for all
// runs of an engagement (used to validate engagement rollups).
func BuildEngagementLedger(ctx context.Context, st *store.Store, engagementID string) (*Ledger, error) {
	if st == nil {
		return nil, errors.New("report: store is required")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, errors.New("report: engagement id is required")
	}
	eng, err := st.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger load engagement: %w", err)
	}
	runs, err := st.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list runs: %w", err)
	}
	out := newLedger()
	out.EngagementID = engagementID
	scopeBuilder := &builder{deps: Deps{Store: st}, ctx: ctx, engagement: eng, warnSeen: map[string]bool{}}
	scope, err := scopeBuilder.buildScope()
	if err != nil {
		return nil, err
	}
	out.Scope = scope
	out.ScopeKnown = true
	out.GraphGroundKnown = true
	out.GraphSnapshotSeq = 0

	for _, r := range runs {
		l, err := BuildLedger(ctx, st, r.ID)
		if err != nil {
			return nil, err
		}
		out.RunIDs[r.ID] = true
		for id := range l.CaseItems {
			out.CaseItems[id] = true
		}
		for id, kind := range l.CaseKinds {
			out.CaseKinds[id] = kind
		}
		for id := range l.FindingCases {
			out.FindingCases[id] = true
		}
		for id := range l.Artifacts {
			out.Artifacts[id] = true
		}
		for id, run := range l.ArtifactRuns {
			out.ArtifactRuns[id] = run
		}
		for id, rec := range l.ArtifactRecords {
			if _, exists := out.ArtifactRecords[id]; !exists {
				out.ArtifactRecords[id] = rec
			}
		}
		for id := range l.Invocations {
			out.Invocations[id] = true
		}
		for id, tool := range l.InvocationTools {
			out.InvocationTools[id] = tool
		}
		for seq := range l.Events {
			out.Events[seq] = true
		}
		for id, run := range l.CaseRuns {
			out.CaseRuns[id] = run
		}
		for id, run := range l.InvocationRuns {
			out.InvocationRuns[id] = run
		}
		for seq, run := range l.EventRuns {
			out.EventRuns[seq] = run
		}
		for id := range l.Nodes {
			out.Nodes[id] = true
		}
		for id, c := range l.CitationRecords {
			if _, exists := out.CitationRecords[id]; !exists {
				out.CitationRecords[id] = c
			}
		}
		for id := range l.Citations {
			out.Citations[id] = true
		}
		for u := range l.URLs {
			out.URLs[u] = true
		}
		for cve := range l.CVEs {
			out.CVEs[cve] = true
		}
		for id := range l.POCs {
			out.POCs[id] = true
		}
		for id, p := range l.POCRecords {
			if _, exists := out.POCRecords[id]; !exists {
				out.POCRecords[id] = p
			}
		}
		for id, bindings := range l.POCBindings {
			if out.POCBindings[id] == nil {
				out.POCBindings[id] = map[string]bool{}
			}
			for key := range bindings {
				out.POCBindings[id][key] = true
			}
		}
		for id := range l.VerifiedCases {
			out.VerifiedCases[id] = true
		}
		for id := range l.UnverifiedCases {
			out.UnverifiedCases[id] = true
		}
		for id := range l.RejectedCases {
			out.RejectedCases[id] = true
		}
		// Prefixed graph ground truth matches the rollup's collision-free IDs.
		prefix := "run_" + sanitizeInline(r.ID, 64) + "_"
		for id, n := range l.GraphNodes {
			newID := sanitizeInline(prefix+id, GraphIDRunes)
			node := n
			node.ID = newID
			out.Nodes[newID] = true
			out.GraphNodes[newID] = node
		}
		for _, e := range l.GraphEdges {
			from := sanitizeInline(prefix+e.From, GraphIDRunes)
			to := sanitizeInline(prefix+e.To, GraphIDRunes)
			kind := sanitizeInline(e.Kind, 40)
			if kind == "" {
				kind = "edge"
			}
			if _, okF := out.GraphNodes[from]; !okF {
				continue
			}
			if _, okT := out.GraphNodes[to]; !okT {
				continue
			}
			edge := GraphEdge{From: from, To: to, Kind: kind}
			out.GraphEdges[graphEdgeKey(from, to, kind)] = edge
		}
		m, err := BuildRunReport(ctx, Deps{Store: st}, r.ID)
		if err != nil {
			return nil, fmt.Errorf("report: ledger run %q: %w", r.ID, err)
		}
		out.RunRefs[r.ID] = LedgerRunRef{
			Goal:               m.Goal,
			Status:             m.Status,
			VerifiedFindings:   len(m.VerifiedFindings),
			UnverifiedFindings: len(m.UnverifiedFindings),
			RejectedFindings:   len(m.RejectedFindings),
			Exploits:           len(m.Exploits),
			PersistenceEvents:  len(m.PersistenceTimeline),
		}
	}
	out.CaseStatusKnown = len(runs) > 0
	return out, nil
}

func hasControlOrFormat(s string, allowNewline bool) bool {
	for _, r := range s {
		if allowNewline && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

func (l *Ledger) hasRun(id string) bool        { return l != nil && l.RunIDs[id] }
func (l *Ledger) hasCaseItem(id string) bool   { return l != nil && l.CaseItems[id] }
func (l *Ledger) hasArtifact(id string) bool   { return l != nil && l.Artifacts[id] }
func (l *Ledger) hasInvocation(id string) bool { return l != nil && l.Invocations[id] }
func (l *Ledger) hasEvent(seq int64) bool      { return l != nil && l.Events[seq] }
func (l *Ledger) hasCitation(id string) bool   { return l != nil && l.Citations[id] }
func (l *Ledger) hasURL(u string) bool         { return l != nil && l.URLs[u] }
func (l *Ledger) hasCVE(cve string) bool       { return l != nil && l.CVEs[strings.ToUpper(cve)] }
func (l *Ledger) hasPOC(id string) bool        { return l != nil && l.POCs[id] }

func evidenceOwnerRun(e EvidenceRef, l *Ledger) string {
	if l == nil {
		return ""
	}
	switch e.Kind {
	case "case_item":
		return l.CaseRuns[e.ID]
	case "artifact":
		if e.ArtifactID != "" {
			if owner := l.ArtifactRuns[e.ArtifactID]; owner != "" {
				return owner
			}
		}
		return l.ArtifactRuns[e.ID]
	case "invocation":
		if e.InvocationID != "" {
			if owner := l.InvocationRuns[e.InvocationID]; owner != "" {
				return owner
			}
		}
		return l.InvocationRuns[e.ID]
	case "event":
		if e.EventSeq != nil {
			return l.EventRuns[*e.EventSeq]
		}
	}
	return ""
}

type validator struct {
	errs []error
}

func (v *validator) addf(format string, args ...any) {
	v.errs = append(v.errs, fmt.Errorf(format, args...))
}

func (v *validator) text(path, s string, max int, allowNewline bool) {
	if hasControlOrFormat(s, allowNewline) {
		v.addf("%s contains control or format characters", path)
	}
	if utf8Len(s) > max {
		v.addf("%s exceeds %d runes (%d)", path, max, utf8Len(s))
	}
}

func citationMatches(c, rec Citation) bool {
	return c.ID == rec.ID && c.Kind == rec.Kind && c.Title == rec.Title && c.URL == rec.URL &&
		c.CVEID == rec.CVEID && c.FetchedAt.Equal(rec.FetchedAt) && c.SHA256 == rec.SHA256 &&
		c.LicenseNote == rec.LicenseNote && c.Trust == rec.Trust
}

func (v *validator) citation(path string, c Citation, l *Ledger) {
	if strings.TrimSpace(c.ID) == "" {
		v.addf("%s: citation id is required", path)
	}
	v.text(path+".id", c.ID, 300, false)
	v.text(path+".kind", c.Kind, 60, false)
	v.text(path+".title", c.Title, MaxTitleRunes, false)
	v.text(path+".license_note", c.LicenseNote, MaxShortRunes, false)
	v.text(path+".sha256", c.SHA256, 128, false)
	v.text(path+".trust", c.Trust, 40, false)
	if c.URL != "" {
		u, ok := safeHTTPURL(c.URL)
		if !ok {
			v.addf("%s: citation %q has invalid or non-http(s) URL", path, c.ID)
		} else if !l.hasURL(u) {
			v.addf("%s: citation %q URL is not grounded in stored references", path, c.ID)
		}
	} else if c.Kind != "cve" {
		v.addf("%s: citation %q requires a stored http(s) URL", path, c.ID)
	}
	if c.CVEID != "" {
		if !cvePattern.MatchString(c.CVEID) || strings.ToUpper(c.CVEID) != c.CVEID {
			v.addf("%s: citation has invalid CVE id %q", path, c.CVEID)
		} else if !l.hasCVE(c.CVEID) {
			v.addf("%s: citation CVE %q is not present in stored case/KB data", path, c.CVEID)
		}
	}
	if strings.TrimSpace(c.ID) != "" {
		rec, ok := l.CitationRecords[c.ID]
		if !ok {
			v.addf("%s: citation %q is not grounded in stored references", path, c.ID)
			return
		}
		if !citationMatches(c, rec) {
			if c.Kind != rec.Kind {
				v.addf("%s: citation %q kind %q does not match stored kind %q", path, c.ID, c.Kind, rec.Kind)
			}
			if c.Title != rec.Title {
				v.addf("%s: citation %q title does not match stored metadata", path, c.ID)
			}
			if c.URL != rec.URL {
				v.addf("%s: citation %q URL does not match stored metadata", path, c.ID)
			}
			if c.CVEID != rec.CVEID {
				v.addf("%s: citation %q CVE does not match stored metadata", path, c.ID)
			}
			if !c.FetchedAt.Equal(rec.FetchedAt) {
				v.addf("%s: citation %q fetched_at does not match stored metadata", path, c.ID)
			}
			if c.SHA256 != rec.SHA256 {
				v.addf("%s: citation %q sha256 does not match stored metadata", path, c.ID)
			}
			if c.LicenseNote != rec.LicenseNote {
				v.addf("%s: citation %q license does not match stored metadata", path, c.ID)
			}
			if c.Trust != rec.Trust {
				v.addf("%s: citation %q trust %q does not match stored trust %q", path, c.ID, c.Trust, rec.Trust)
			}
		}
	}
}

func pocBindingKey(p POCRef) string {
	return p.CaseItemID + "\x00" + p.InvocationID
}

// pocMatches binds the PoC to the stored PoC/artifact metadata. CaseItemID and
// InvocationID bindings are checked separately against the ledger's grounded
// PoC bindings.
func pocMatches(p, rec POCRef) bool {
	return p.ID == rec.ID && p.ArtifactID == rec.ArtifactID && p.Title == rec.Title &&
		p.Language == rec.Language && p.SHA256 == rec.SHA256 && p.Trust == rec.Trust &&
		p.ReplayRequirement == rec.ReplayRequirement
}

func (v *validator) poc(path string, p POCRef, l *Ledger) {
	if strings.TrimSpace(p.ID) == "" {
		v.addf("%s: PoC id is required", path)
	}
	v.text(path+".id", p.ID, 300, false)
	v.text(path+".title", p.Title, MaxTitleRunes, false)
	v.text(path+".language", p.Language, 60, false)
	v.text(path+".sha256", p.SHA256, 128, false)
	v.text(path+".trust", p.Trust, 40, false)
	v.text(path+".replay_requirement", p.ReplayRequirement, MaxShortRunes, false)
	if p.ArtifactID == "" && p.InvocationID == "" {
		v.addf("%s: PoC %q must reference a stored artifact or tool invocation", path, p.ID)
	}
	if p.ArtifactID != "" && !l.hasArtifact(p.ArtifactID) {
		v.addf("%s: PoC %q references unknown artifact %q", path, p.ID, p.ArtifactID)
	}
	if p.InvocationID != "" {
		if !l.hasInvocation(p.InvocationID) {
			v.addf("%s: PoC %q references unknown invocation %q", path, p.ID, p.InvocationID)
		} else if tool, ok := l.InvocationTools[p.InvocationID]; ok && tool != "poc_runner" {
			v.addf("%s: PoC %q invocation %q is not a poc_runner invocation", path, p.ID, p.InvocationID)
		}
	}
	if p.CaseItemID != "" && !l.hasCaseItem(p.CaseItemID) {
		v.addf("%s: PoC %q references unknown case item %q", path, p.ID, p.CaseItemID)
	}
	if !strings.Contains(p.ReplayRequirement, "poc_runner") || !strings.Contains(strings.ToLower(p.ReplayRequirement), "approval") {
		v.addf("%s: PoC %q must state poc_runner + approval replay requirement", path, p.ID)
	}
	if strings.TrimSpace(p.ID) != "" {
		rec, ok := l.POCRecords[p.ID]
		if !ok {
			v.addf("%s: PoC %q is not grounded in stored PoC references", path, p.ID)
			return
		}
		if bindings := l.POCBindings[p.ID]; len(bindings) > 0 {
			if !bindings[pocBindingKey(p)] {
				v.addf("%s: PoC %q case_item_id/invocation_id binding does not match stored PoC references", path, p.ID)
			}
		} else {
			if p.CaseItemID != rec.CaseItemID {
				v.addf("%s: PoC %q case_item_id %q does not match stored metadata %q", path, p.ID, p.CaseItemID, rec.CaseItemID)
			}
			if p.InvocationID != rec.InvocationID {
				v.addf("%s: PoC %q invocation_id %q does not match stored metadata %q", path, p.ID, p.InvocationID, rec.InvocationID)
			}
		}
		if !pocMatches(p, rec) {
			if p.Title != rec.Title {
				v.addf("%s: PoC %q title does not match stored metadata", path, p.ID)
			}
			if p.ArtifactID != rec.ArtifactID {
				v.addf("%s: PoC %q artifact does not match stored metadata", path, p.ID)
			}
			if p.SHA256 != rec.SHA256 {
				v.addf("%s: PoC %q sha256 does not match stored metadata", path, p.ID)
			}
			if p.Trust != rec.Trust {
				v.addf("%s: PoC %q trust does not match stored metadata", path, p.ID)
			}
			if p.Language != rec.Language {
				v.addf("%s: PoC %q language does not match stored metadata", path, p.ID)
			}
			if p.ReplayRequirement != rec.ReplayRequirement {
				v.addf("%s: PoC %q replay requirement does not match stored metadata", path, p.ID)
			}
		}
	}
}

func (v *validator) evidence(path string, e EvidenceRef, l *Ledger) {
	v.text(path+".kind", e.Kind, 40, false)
	v.text(path+".id", e.ID, 200, false)
	v.text(path+".excerpt", e.Excerpt, MaxExcerptRunes, false)
	switch e.Kind {
	case "case_item":
		if e.ID == "" || !l.hasCaseItem(e.ID) {
			v.addf("%s: evidence references unknown case item %q", path, e.ID)
		}
	case "artifact":
		artID := e.ArtifactID
		if artID == "" {
			artID = e.ID
		}
		if artID == "" || !l.hasArtifact(artID) {
			v.addf("%s: evidence references unknown artifact %q", path, artID)
		}
		if e.ID != "" && !l.hasArtifact(e.ID) {
			v.addf("%s: evidence id %q is not a stored artifact", path, e.ID)
		}
	case "invocation":
		invID := e.InvocationID
		if invID == "" {
			invID = e.ID
		}
		if invID == "" || !l.hasInvocation(invID) {
			v.addf("%s: evidence references unknown invocation %q", path, invID)
		}
		if e.ID != "" && !l.hasInvocation(e.ID) {
			v.addf("%s: evidence id %q is not a stored invocation", path, e.ID)
		}
	case "event":
		if e.EventSeq == nil {
			v.addf("%s: event evidence requires event_seq", path)
		} else {
			if !l.hasEvent(*e.EventSeq) {
				v.addf("%s: evidence references unknown event seq %d", path, *e.EventSeq)
			}
			if e.ID != strconv.FormatInt(*e.EventSeq, 10) {
				v.addf("%s: event evidence id %q does not match event_seq %d", path, e.ID, *e.EventSeq)
			}
		}
	default:
		v.addf("%s: unsupported evidence kind %q", path, e.Kind)
	}
}

func (v *validator) action(path string, a ActionRecord, l *Ledger, persistence bool) {
	v.text(path+".run_id", a.RunID, 120, false)
	v.text(path+".kind", a.Kind, 120, false)
	v.text(path+".actor", a.Actor, 60, false)
	v.text(path+".node_id", a.NodeID, 120, false)
	v.text(path+".tool_name", a.ToolName, MaxShortRunes, false)
	v.text(path+".invocation_id", a.InvocationID, 120, false)
	v.text(path+".status", a.Status, 60, false)
	v.text(path+".summary", a.Summary, MaxSummaryRunes, false)
	v.text(path+".cleanup", a.Cleanup, MaxSummaryRunes, false)
	v.text(path+".detection_guidance", a.DetectionGuidance, MaxSummaryRunes, false)
	if a.EventSeq < 0 {
		v.addf("%s: negative event_seq", path)
	}
	if a.EventSeq > 0 && !l.hasEvent(a.EventSeq) {
		v.addf("%s: references unknown event seq %d", path, a.EventSeq)
	}
	if a.InvocationID != "" && !l.hasInvocation(a.InvocationID) {
		v.addf("%s: references unknown invocation %q", path, a.InvocationID)
	}
	if a.CaseItemID != "" && !l.hasCaseItem(a.CaseItemID) {
		v.addf("%s: references unknown case item %q", path, a.CaseItemID)
	}
	if a.InvocationID == "" && a.EventSeq == 0 && a.CaseItemID == "" {
		v.addf("%s: action record has no stored source (invocation, event or case item)", path)
	}
	if l != nil {
		if l.RunID != "" {
			if a.RunID != "" && a.RunID != l.RunID {
				v.addf("%s: action run_id %q does not belong to ledger run %q", path, a.RunID, l.RunID)
			}
		} else {
			if a.RunID == "" {
				v.addf("%s: action run_id is required for an engagement rollup", path)
			} else if !l.hasRun(a.RunID) {
				v.addf("%s: action run_id %q is not a known engagement run", path, a.RunID)
			} else {
				if a.EventSeq > 0 {
					if owner, ok := l.EventRuns[a.EventSeq]; ok && owner != a.RunID {
						v.addf("%s: event seq %d belongs to run %q, not %q", path, a.EventSeq, owner, a.RunID)
					}
				}
				if a.InvocationID != "" {
					if owner, ok := l.InvocationRuns[a.InvocationID]; ok && owner != a.RunID {
						v.addf("%s: invocation %q belongs to run %q, not %q", path, a.InvocationID, owner, a.RunID)
					}
				}
				if a.CaseItemID != "" {
					if owner, ok := l.CaseRuns[a.CaseItemID]; ok && owner != a.RunID {
						v.addf("%s: case item %q belongs to run %q, not %q", path, a.CaseItemID, owner, a.RunID)
					}
				}
			}
		}
	}
	if l != nil && l.RunID != "" {
		if a.EventSeq > 0 {
			if owner, ok := l.EventRuns[a.EventSeq]; ok && owner != l.RunID {
				v.addf("%s: event seq %d belongs to run %q, not ledger run %q", path, a.EventSeq, owner, l.RunID)
			}
		}
		if a.InvocationID != "" {
			if owner, ok := l.InvocationRuns[a.InvocationID]; ok && owner != l.RunID {
				v.addf("%s: invocation %q belongs to run %q, not ledger run %q", path, a.InvocationID, owner, l.RunID)
			}
		}
		if a.CaseItemID != "" {
			if owner, ok := l.CaseRuns[a.CaseItemID]; ok && owner != l.RunID {
				v.addf("%s: case item %q belongs to run %q, not ledger run %q", path, a.CaseItemID, owner, l.RunID)
			}
		}
	}
	if len(a.ArtifactIDs) > 20 {
		v.addf("%s: too many artifact ids (%d)", path, len(a.ArtifactIDs))
	}
	for i, id := range a.ArtifactIDs {
		if !l.hasArtifact(id) {
			v.addf("%s.artifact_ids[%d]: unknown artifact %q", path, i, id)
		} else if l != nil {
			expectedRun := a.RunID
			if l.RunID != "" {
				expectedRun = l.RunID
			}
			if owner := l.ArtifactRuns[id]; owner != "" && expectedRun != "" && owner != expectedRun {
				v.addf("%s.artifact_ids[%d]: artifact %q belongs to run %q, not %q", path, i, id, owner, expectedRun)
			}
		}
	}
	if len(a.ATTACKTechniques) > MaxTechniques {
		v.addf("%s: too many ATT&CK techniques (%d)", path, len(a.ATTACKTechniques))
	}
	for i, t := range a.ATTACKTechniques {
		if !techniquePattern.MatchString(t) || strings.ToUpper(t) != t {
			v.addf("%s.attack_techniques[%d]: invalid technique id %q", path, i, t)
		}
	}
	if persistence && a.EventSeq == 0 && a.CaseItemID == "" && a.InvocationID == "" {
		v.addf("%s: persistence record is not grounded", path)
	}
}

func (v *validator) finding(path string, f Finding, l *Ledger, expectedStatus string, seen map[string]string) {
	if strings.TrimSpace(f.ID) == "" {
		v.addf("%s: finding id is required", path)
	} else {
		if !l.hasCaseItem(f.ID) {
			v.addf("%s: finding id %q is not a stored case item", path, f.ID)
		}
		if prev, exists := seen[f.ID]; exists {
			v.addf("%s: duplicate finding id %q (already in %s)", path, f.ID, prev)
		} else {
			seen[f.ID] = path
		}
	}
	v.text(path+".id", f.ID, 120, false)
	v.text(path+".run_id", f.RunID, 120, false)
	v.text(path+".title", f.Title, MaxTitleRunes, false)
	if strings.TrimSpace(f.Title) == "" {
		v.addf("%s: finding title is required", path)
	}
	v.text(path+".severity", f.Severity, MaxShortRunes, false)
	v.text(path+".affected_asset", f.AffectedAsset, MaxShortRunes, false)
	v.text(path+".summary", f.Summary, MaxSummaryRunes, false)
	v.text(path+".impact", f.Impact, MaxImpactRunes, false)
	v.text(path+".remediation", f.Remediation, MaxImpactRunes, false)
	v.text(path+".detection_guidance", f.DetectionGuidance, MaxSummaryRunes, false)
	v.text(path+".confidence", f.Confidence, MaxShortRunes, false)
	v.text(path+".provenance_agent", f.ProvenanceAgent, 80, false)
	v.text(path+".provenance_node", f.ProvenanceNode, 120, false)
	if expectedStatus != "" && f.VerificationStatus != expectedStatus {
		v.addf("%s: verification_status must be %q, got %q", path, expectedStatus, f.VerificationStatus)
	}
	if l != nil && l.CaseStatusKnown && f.ID != "" {
		if !l.FindingCases[f.ID] {
			v.addf("%s: finding %q is not a finding-kind case item", path, f.ID)
		}
		switch expectedStatus {
		case "verified":
			if !l.VerifiedCases[f.ID] {
				v.addf("%s: finding %q is not verified in stored case state", path, f.ID)
			}
		case "unverified":
			if !l.UnverifiedCases[f.ID] {
				v.addf("%s: finding %q is not an unverified stored case candidate", path, f.ID)
			}
		case "rejected":
			if !l.RejectedCases[f.ID] {
				v.addf("%s: finding %q is not rejected in stored case state", path, f.ID)
			}
		}
	}
	if l != nil {
		if l.RunID != "" {
			if f.RunID != "" && f.RunID != l.RunID {
				v.addf("%s: finding run_id %q does not belong to ledger run %q", path, f.RunID, l.RunID)
			}
			if f.ID != "" {
				if owner, ok := l.CaseRuns[f.ID]; ok && owner != l.RunID {
					v.addf("%s: finding %q belongs to run %q, not ledger run %q", path, f.ID, owner, l.RunID)
				}
			}
		} else {
			if f.RunID == "" {
				v.addf("%s: finding run_id is required for an engagement rollup", path)
			} else if !l.hasRun(f.RunID) {
				v.addf("%s: finding run_id %q is not a known engagement run", path, f.RunID)
			} else if owner, ok := l.CaseRuns[f.ID]; ok && owner != f.RunID {
				v.addf("%s: finding %q belongs to run %q, not claimed run %q", path, f.ID, owner, f.RunID)
			}
		}
	}
	if len(f.RelatedRunIDs) > MaxRollupRuns {
		v.addf("%s: too many related run ids (%d)", path, len(f.RelatedRunIDs))
	}
	relatedSeen := map[string]bool{}
	for i, rid := range f.RelatedRunIDs {
		p := fmt.Sprintf("%s.related_run_ids[%d]", path, i)
		v.text(p, rid, 120, false)
		if rid == "" {
			v.addf("%s: related run id is empty", p)
		}
		if relatedSeen[rid] {
			v.addf("%s: duplicate related run id %q", p, rid)
		}
		relatedSeen[rid] = true
		if f.RunID != "" && rid == f.RunID {
			v.addf("%s: related run id %q duplicates finding run_id", p, rid)
		}
		if l != nil && len(l.RunIDs) > 0 && !l.hasRun(rid) {
			v.addf("%s: related run id %q is not a known engagement run", p, rid)
		}
	}
	if len(f.ReproductionSteps) > MaxStepsPerFinding {
		v.addf("%s: too many reproduction steps (%d)", path, len(f.ReproductionSteps))
	}
	for i, step := range f.ReproductionSteps {
		v.text(fmt.Sprintf("%s.reproduction_steps[%d]", path, i), step, MaxExcerptRunes, false)
	}
	if len(f.Evidence) > MaxEvidencePerFinding {
		v.addf("%s: too many evidence refs (%d)", path, len(f.Evidence))
	}
	if len(f.Evidence) == 0 {
		v.addf("%s: finding must include grounded evidence", path)
	}
	for i, e := range f.Evidence {
		v.evidence(fmt.Sprintf("%s.evidence[%d]", path, i), e, l)
	}
	if l != nil {
		allowed := map[string]bool{}
		if l.RunID != "" {
			allowed[l.RunID] = true
		}
		if f.RunID != "" {
			allowed[f.RunID] = true
		}
		for _, rid := range f.RelatedRunIDs {
			if rid != "" {
				allowed[rid] = true
			}
		}
		contributors := map[string]bool{}
		if owner := l.CaseRuns[f.ID]; owner != "" {
			contributors[owner] = true
		}
		if f.POC != nil {
			if owner := l.CaseRuns[f.POC.CaseItemID]; owner != "" {
				contributors[owner] = true
			}
			if owner := l.InvocationRuns[f.POC.InvocationID]; owner != "" {
				contributors[owner] = true
			}
		}
		for i, e := range f.Evidence {
			owner := evidenceOwnerRun(e, l)
			if owner == "" {
				continue
			}
			contributors[owner] = true
			if !allowed[owner] {
				v.addf("%s.evidence[%d]: %s evidence belongs to run %q, not the finding's run or related runs", path, i, e.Kind, owner)
			}
		}
		if l.RunID == "" {
			for i, rid := range f.RelatedRunIDs {
				if rid != "" && l.hasRun(rid) && !contributors[rid] {
					v.addf("%s.related_run_ids[%d]: run %q does not contribute case or evidence to finding %q", path, i, rid, f.ID)
				}
			}
		}
	}
	if len(f.CVERefs) > MaxCitations {
		v.addf("%s: too many CVE refs (%d)", path, len(f.CVERefs))
	}
	for i, c := range f.CVERefs {
		v.citation(fmt.Sprintf("%s.cve_refs[%d]", path, i), c, l)
	}
	if len(f.ATTACKTechniques) > MaxTechniques {
		v.addf("%s: too many ATT&CK techniques (%d)", path, len(f.ATTACKTechniques))
	}
	for i, t := range f.ATTACKTechniques {
		if !techniquePattern.MatchString(t) || strings.ToUpper(t) != t {
			v.addf("%s.attack_techniques[%d]: invalid technique id %q", path, i, t)
		}
	}
	if f.POC != nil {
		v.poc(path+".poc", *f.POC, l)
	}
}

func validateStatsRules(v *validator, rules []string, path string) {
	if len(rules) > MaxPolicyListEntries {
		v.addf("%s: too many entries (%d)", path, len(rules))
	}
	for i, r := range rules {
		v.text(fmt.Sprintf("%s[%d]", path, i), r, MaxShortRunes, false)
	}
}

func validateScope(v *validator, s ScopeSection) {
	v.text("scope.engagement_name", s.EngagementName, MaxTitleRunes, false)
	v.text("scope.client", s.Client, MaxTitleRunes, false)
	v.text("scope.contract_ref", s.ContractRef, MaxTitleRunes, false)
	v.text("scope.authorized_by", s.AuthorizedBy, MaxTitleRunes, false)
	if len(s.ScopeRules) > MaxScopeRules {
		v.addf("scope.scope_rules: too many rules (%d)", len(s.ScopeRules))
	}
	for i, r := range s.ScopeRules {
		p := fmt.Sprintf("scope.scope_rules[%d]", i)
		v.text(p+".id", r.ID, 120, false)
		v.text(p+".type", string(r.Type), 40, false)
		v.text(p+".value", r.Value, 500, false)
		v.text(p+".ports", r.Ports, 120, false)
		v.text(p+".note", r.Note, MaxShortRunes, false)
	}
	v.text("scope.policy_summary.approval_mode", s.PolicySummary.ApprovalMode, 60, false)
	validateStatsRules(v, s.PolicySummary.PassiveSourcesEnabled, "scope.policy_summary.passive_sources_enabled")
	validateStatsRules(v, s.PolicySummary.AllowedPacksTools, "scope.policy_summary.allowed_packs_tools")
}

func validateScopeGround(v *validator, s ScopeSection, l *Ledger) {
	if l == nil || !l.ScopeKnown {
		return
	}
	want := l.Scope
	if s.EngagementName != want.EngagementName {
		v.addf("scope.engagement_name does not match stored engagement metadata")
	}
	if s.Client != want.Client {
		v.addf("scope.client does not match stored engagement metadata")
	}
	if s.ContractRef != want.ContractRef {
		v.addf("scope.contract_ref does not match stored engagement metadata")
	}
	if s.AuthorizedBy != want.AuthorizedBy {
		v.addf("scope.authorized_by does not match stored engagement metadata")
	}
	if !s.ValidFrom.Equal(want.ValidFrom) {
		v.addf("scope.valid_from does not match stored engagement metadata")
	}
	if !s.ValidTo.Equal(want.ValidTo) {
		v.addf("scope.valid_to does not match stored engagement metadata")
	}
	if !reflect.DeepEqual(s.ScopeRules, want.ScopeRules) {
		v.addf("scope.scope_rules does not match stored scope rules")
	}
	if s.PolicySummary.Present != want.PolicySummary.Present {
		v.addf("scope.policy_summary.present does not match stored policy")
	}
	if s.PolicySummary.ApprovalMode != want.PolicySummary.ApprovalMode {
		v.addf("scope.policy_summary.approval_mode does not match stored policy")
	}
	if !reflect.DeepEqual(s.PolicySummary.PassiveSourcesEnabled, want.PolicySummary.PassiveSourcesEnabled) {
		v.addf("scope.policy_summary.passive_sources_enabled does not match stored policy")
	}
	if !reflect.DeepEqual(s.PolicySummary.AllowedPacksTools, want.PolicySummary.AllowedPacksTools) {
		v.addf("scope.policy_summary.allowed_packs_tools does not match stored policy")
	}
	if s.PolicySummary.MaxRatePerMin != want.PolicySummary.MaxRatePerMin {
		v.addf("scope.policy_summary.max_rate_per_min does not match stored policy")
	}
	if s.PolicySummary.AutoWebResearch != want.PolicySummary.AutoWebResearch {
		v.addf("scope.policy_summary.auto_web_research does not match stored policy")
	}
	if s.PolicySummary.CVEWatchEnabled != want.PolicySummary.CVEWatchEnabled {
		v.addf("scope.policy_summary.cve_watch_enabled does not match stored policy")
	}
	if s.PolicySummary.DefaultBudgetTokens != want.PolicySummary.DefaultBudgetTokens {
		v.addf("scope.policy_summary.default_budget_tokens does not match stored policy")
	}
}

func validateGraph(v *validator, g GraphSection, l *Ledger) {
	if g.SnapshotSeq < 0 {
		v.addf("graph.snapshot_seq must be >= 0")
	}
	if l != nil && l.GraphGroundKnown && g.SnapshotSeq != l.GraphSnapshotSeq {
		v.addf("graph.snapshot_seq %d does not match grounded snapshot seq %d", g.SnapshotSeq, l.GraphSnapshotSeq)
	}
	if len(g.Nodes) > MaxGraphNodes {
		v.addf("graph.nodes exceeds %d (%d)", MaxGraphNodes, len(g.Nodes))
	}
	if len(g.Edges) > MaxGraphEdges {
		v.addf("graph.edges exceeds %d (%d)", MaxGraphEdges, len(g.Edges))
	}
	nodeIDs := map[string]bool{}
	for i, n := range g.Nodes {
		p := fmt.Sprintf("graph.nodes[%d]", i)
		if strings.TrimSpace(n.ID) == "" {
			v.addf("%s: id is required", p)
		} else if nodeIDs[n.ID] {
			v.addf("%s: duplicate node id %q", p, n.ID)
		}
		nodeIDs[n.ID] = true
		v.text(p+".id", n.ID, GraphIDRunes, false)
		v.text(p+".type", n.Type, 40, false)
		v.text(p+".agent_role", n.AgentRole, 60, false)
		v.text(p+".status", n.Status, 40, false)
		v.text(p+".title", n.Title, MaxTitleRunes, false)
		if l != nil && l.GraphGroundKnown {
			rec, ok := l.GraphNodes[n.ID]
			if !ok {
				v.addf("%s: node %q is not grounded in stored graph data", p, n.ID)
			} else {
				if n.Type != rec.Type {
					v.addf("%s: node %q type %q does not match stored type %q", p, n.ID, n.Type, rec.Type)
				}
				if n.AgentRole != rec.AgentRole {
					v.addf("%s: node %q agent_role %q does not match stored role %q", p, n.ID, n.AgentRole, rec.AgentRole)
				}
				if n.Status != rec.Status {
					v.addf("%s: node %q status %q does not match stored status %q", p, n.ID, n.Status, rec.Status)
				}
				if n.Title != rec.Title {
					v.addf("%s: node %q title does not match stored title", p, n.ID)
				}
			}
		}
	}
	for i, e := range g.Edges {
		p := fmt.Sprintf("graph.edges[%d]", i)
		if !nodeIDs[e.From] {
			v.addf("%s: from node %q does not exist", p, e.From)
		}
		if !nodeIDs[e.To] {
			v.addf("%s: to node %q does not exist", p, e.To)
		}
		if l != nil && l.GraphGroundKnown {
			if _, ok := l.GraphNodes[e.From]; !ok {
				v.addf("%s: from node %q is not grounded in stored graph data", p, e.From)
			}
			if _, ok := l.GraphNodes[e.To]; !ok {
				v.addf("%s: to node %q is not grounded in stored graph data", p, e.To)
			}
			if _, ok := l.GraphEdges[graphEdgeKey(e.From, e.To, e.Kind)]; !ok {
				v.addf("%s: edge %q -> %q (%q) is not grounded in stored graph edges", p, e.From, e.To, e.Kind)
			}
		}
		v.text(p+".kind", e.Kind, 40, false)
	}
	if strings.TrimSpace(g.Mermaid) == "" {
		v.addf("graph.mermaid is required")
	} else {
		if !strings.Contains(g.Mermaid, "flowchart") && !strings.Contains(g.Mermaid, "graph ") {
			v.addf("graph.mermaid is not a Mermaid flowchart")
		}
		if hasControlOrFormat(g.Mermaid, true) {
			v.addf("graph.mermaid contains control or format characters")
		}
		if strings.Contains(strings.ToLower(g.Mermaid), "<script") {
			v.addf("graph.mermaid contains unsafe markup")
		}
		if utf8Len(g.Mermaid) > 200000 {
			v.addf("graph.mermaid is too large")
		}
		want := RenderGraphMMD(GraphSection{Nodes: g.Nodes, Edges: g.Edges})
		if g.Mermaid != want {
			v.addf("graph.mermaid does not match deterministic rendering of graph nodes/edges")
		}
	}
}

func validateAppendix(v *validator, a AppendixSection, l *Ledger) {
	if len(a.Artifacts) > MaxArtifacts {
		v.addf("appendix.artifacts exceeds %d (%d)", MaxArtifacts, len(a.Artifacts))
	}
	artSeen := map[string]bool{}
	for i, art := range a.Artifacts {
		p := fmt.Sprintf("appendix.artifacts[%d]", i)
		if strings.TrimSpace(art.ID) == "" {
			v.addf("%s: id is required", p)
		} else if !l.hasArtifact(art.ID) {
			v.addf("%s: unknown artifact %q", p, art.ID)
		}
		if artSeen[art.ID] {
			v.addf("%s: duplicate artifact %q", p, art.ID)
		}
		artSeen[art.ID] = true
		v.text(p+".id", art.ID, 120, false)
		v.text(p+".kind", art.Kind, 60, false)
		v.text(p+".media_type", art.MediaType, 120, false)
		v.text(p+".sha256", art.SHA256, 128, false)
		v.text(p+".trust", art.Trust, 40, false)
		v.text(p+".provenance", art.Provenance, 300, false)
		if art.Size < 0 {
			v.addf("%s: negative size", p)
		}
		if rec, ok := l.ArtifactRecords[art.ID]; ok {
			if art.Kind != rec.Kind {
				v.addf("%s: kind %q does not match stored artifact kind %q", p, art.Kind, rec.Kind)
			}
			if art.MediaType != rec.MediaType {
				v.addf("%s: media_type does not match stored artifact metadata", p)
			}
			if art.SHA256 != rec.SHA256 {
				v.addf("%s: sha256 does not match stored artifact metadata", p)
			}
			if art.Size != rec.Size {
				v.addf("%s: size does not match stored artifact metadata", p)
			}
			if art.Trust != rec.Trust {
				v.addf("%s: trust does not match stored artifact metadata", p)
			}
			if art.Provenance != rec.Provenance {
				v.addf("%s: provenance does not match stored artifact metadata", p)
			}
			if !art.CreatedAt.Equal(rec.CreatedAt) {
				v.addf("%s: created_at does not match stored artifact metadata", p)
			}
		}
	}
	if len(a.PoCs) > MaxPOCs {
		v.addf("appendix.pocs exceeds %d (%d)", MaxPOCs, len(a.PoCs))
	}
	pocSeen := map[string]bool{}
	for i, p := range a.PoCs {
		path := fmt.Sprintf("appendix.pocs[%d]", i)
		if pocSeen[p.ID] {
			v.addf("%s: duplicate PoC id %q", path, p.ID)
		}
		pocSeen[p.ID] = true
		v.poc(path, p, l)
	}
	if len(a.References) > MaxCitations {
		v.addf("appendix.references exceeds %d (%d)", MaxCitations, len(a.References))
	}
	refSeen := map[string]bool{}
	for i, c := range a.References {
		path := fmt.Sprintf("appendix.references[%d]", i)
		if refSeen[c.ID] {
			v.addf("%s: duplicate citation id %q", path, c.ID)
		}
		refSeen[c.ID] = true
		v.citation(path, c, l)
	}
}

var (
	mdEntityPattern   = regexp.MustCompile(`(?i)&(?:#[0-9]+|#x[0-9a-f]+|[a-z][a-z0-9]+);`)
	markdownBareURLRe = regexp.MustCompile(`(?i)(?:https?://|www\.)`)
	mdLabelPattern    = regexp.MustCompile("(?i)(Case Item|Finding|Artifact|Invocation|PoC|Citation) ID: `([^`]+)`")
	mdLabelPatternVI  = regexp.MustCompile("(?i)(Mã case item|Mã artifact|Mã invocation|Mã PoC|Mã trích dẫn): `([^`]+)`")
	mdEventSeqPattern = regexp.MustCompile(`(?i)event[_ ]seq\s*[:=]\s*(\d+)`)
	uuidPattern       = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	narrativeURLRe    = regexp.MustCompile(`(?i)\b(?:https?://|www\.)`)
	narrativeMDLinkRe = regexp.MustCompile(`!?\[[^\]\n]*\]\s*(?:\([^)\n]*\)|\[[^\]\n]*\])`)
	// narrativeIDRe catches identifier-like tokens (artifact/case/finding/
	// invocation/PoC/citation IDs) and explicit ID labels that must never
	// appear in the plain-text narrative. Benign hyphenated words such as
	// "case-by-case" or "finding-related" are allowed; only tokens carrying
	// ID-like digits, underscores or hex hashes are rejected.
	narrativeIDRe      = regexp.MustCompile(`(?i)\b(?:artifact|case|finding|invocation|inv|poc|citation)[-_](?:[a-z0-9_-]*[0-9_][a-z0-9_-]*|[0-9a-f]{8,})\b|\bart[-_](?:\d+|[0-9a-f]{4,})\b`)
	narrativeIDLabel   = regexp.MustCompile(`(?i)\b(?:case item|artifact|invocation|poc|citation|event seq)\s*id\s*:`)
	narrativeHeadingRe = regexp.MustCompile(`(?m)^[ \t]{0,3}#{1,6}(?:[ \t]|$)`)
	narrativeListRe    = regexp.MustCompile(`(?m)^[ \t]*(?:[-+*][ \t]+|\d+[.)][ \t]+)`)
	narrativeQuoteRe   = regexp.MustCompile(`(?m)^[ \t]*>`)
	narrativeFenceRe   = regexp.MustCompile("(?m)^[ \t]*(?:```|~~~)")
	narrativeTableSep  = regexp.MustCompile(`(?m)^[ \t]*\|?[ \t]*:?-{3,}:?[ \t]*(?:\|[ \t]*:?-{3,}:?[ \t]*)+\|?[ \t]*$`)
	narrativeTableRow  = regexp.MustCompile(`(?m)^[^\n|]*\|[^\n|]*\|[^\n]*$`)
)

func collectUUIDs(s string, set map[string]bool) {
	for _, m := range uuidPattern.FindAllString(s, -1) {
		set[strings.ToLower(m)] = true
	}
}

func validateNarrative(v *validator, s string) {
	v.text("model.narrative", s, MaxNarrativeRunes, true)
	if strings.TrimSpace(s) == "" {
		return
	}
	if uuidPattern.MatchString(s) {
		v.addf("model.narrative must not contain raw UUIDs")
	}
	if narrativeURLRe.MatchString(s) {
		v.addf("model.narrative must not contain bare URLs")
	}
	if cvePattern.MatchString(s) {
		v.addf("model.narrative must not contain bare CVE identifiers")
	}
	if narrativeMDLinkRe.MatchString(s) {
		v.addf("model.narrative must not contain markdown link or image syntax")
	}
	if containsRawHTMLStart(s) {
		v.addf("model.narrative must not contain raw HTML")
	}
	if narrativeIDRe.MatchString(s) || narrativeIDLabel.MatchString(s) {
		v.addf("model.narrative must not contain identifiers")
	}
	if narrativeHeadingRe.MatchString(s) {
		v.addf("model.narrative must not contain markdown headings")
	}
	if narrativeListRe.MatchString(s) {
		v.addf("model.narrative must not contain markdown lists")
	}
	if narrativeQuoteRe.MatchString(s) {
		v.addf("model.narrative must not contain markdown blockquotes")
	}
	if narrativeFenceRe.MatchString(s) {
		v.addf("model.narrative must not contain fenced code blocks")
	}
	if narrativeTableSep.MatchString(s) || narrativeTableRow.MatchString(s) {
		v.addf("model.narrative must not contain markdown tables")
	}
}

// ValidateNarrative checks a Reporter narrative for forbidden constructs
// (raw UUIDs, URLs, CVE identifiers, identifiers, markdown links/images,
// headings, lists, blockquotes, fenced code, tables, raw HTML, control
// characters and size). It mirrors the narrative rules enforced by
// ValidateModel so callers can discard an unsafe narrative without failing
// deterministic report generation.
func ValidateNarrative(narrative string, args ...any) []error {
	v := &validator{}
	validateNarrative(v, narrative)
	if len(args) >= 3 {
		if doc, ok := args[0].(*Document); ok {
			if ledger, ok := args[1].(*Ledger); ok {
				if redactor, ok := args[2].(*vault.Redactor); ok {
					v.errs = append(v.errs, validateNarrativeGrounded(narrative, doc, ledger, redactor)...)
				}
			}
		}
	}
	return v.errs
}

// containsRawHTMLStart reports whether s contains a "<" that starts markup
// (tag, closing tag, comment, doctype or processing instruction). Plain
// comparisons such as "a < b" or "x < 5" are not markup.
func containsRawHTMLStart(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '<' || i+1 >= len(s) {
			continue
		}
		next := s[i+1]
		if next == '!' || next == '/' || next == '?' ||
			(next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z') {
			return true
		}
	}
	return false
}

type markdownGrounding struct {
	known        map[string]bool
	labelSets    map[string]map[string]bool
	eventSeqs    map[int64]bool
	allowedLinks map[string]bool
	proseUUIDs   map[string]bool
	proseSeqs    map[int64]bool
}

func newMarkdownGrounding() *markdownGrounding {
	return &markdownGrounding{
		known:        map[string]bool{},
		eventSeqs:    map[int64]bool{},
		allowedLinks: map[string]bool{},
		proseUUIDs:   map[string]bool{},
		proseSeqs:    map[int64]bool{},
		labelSets: map[string]map[string]bool{
			"case item":  {},
			"artifact":   {},
			"invocation": {},
			"poc":        {},
			"citation":   {},
		},
	}
}

func (g *markdownGrounding) add(s string) {
	if s == "" {
		return
	}
	g.known[s] = true
	collectUUIDs(s, g.known)
}

func (g *markdownGrounding) addURL(raw string) {
	if raw == "" {
		return
	}
	if target, ok := mdLinkTarget(raw); ok {
		g.allowedLinks[target] = true
	}
}

func (g *markdownGrounding) addEventSeq(seq int64) {
	if seq > 0 {
		g.eventSeqs[seq] = true
	}
}

func (g *markdownGrounding) addProse(s string) {
	if s == "" {
		return
	}
	collectUUIDs(s, g.proseUUIDs)
	for _, match := range mdEventSeqPattern.FindAllStringSubmatch(s, -1) {
		if seq, err := strconv.ParseInt(match[1], 10, 64); err == nil {
			g.proseSeqs[seq] = true
		}
	}
}

func (g *markdownGrounding) addProseList(list []string) {
	for _, s := range list {
		g.addProse(s)
	}
}

func (g *markdownGrounding) addScopeProse(s ScopeSection) {
	g.addProse(s.EngagementName)
	g.addProse(s.Client)
	g.addProse(s.ContractRef)
	g.addProse(s.AuthorizedBy)
	for _, r := range s.ScopeRules {
		g.addProse(r.ID)
		g.addProse(string(r.Type))
		g.addProse(r.Value)
		g.addProse(r.Ports)
		g.addProse(r.Note)
	}
	g.addProse(s.PolicySummary.ApprovalMode)
	g.addProseList(s.PolicySummary.PassiveSourcesEnabled)
	g.addProseList(s.PolicySummary.AllowedPacksTools)
}

func (g *markdownGrounding) addPOC(p POCRef) {
	g.add(p.ID)
	g.add(p.ArtifactID)
	g.add(p.InvocationID)
	g.add(p.CaseItemID)
	g.labelSets["poc"][p.ID] = true
	if p.ArtifactID != "" {
		g.labelSets["artifact"][p.ArtifactID] = true
	}
	if p.InvocationID != "" {
		g.labelSets["invocation"][p.InvocationID] = true
	}
	if p.CaseItemID != "" {
		g.labelSets["case item"][p.CaseItemID] = true
	}
	g.addProse(p.Title)
	g.addProse(p.Language)
	g.addProse(p.SHA256)
	g.addProse(p.Trust)
}

func (g *markdownGrounding) addFinding(f Finding, includeIDs bool) {
	if includeIDs {
		g.add(f.ID)
		if f.ID != "" {
			g.labelSets["case item"][f.ID] = true
		}
		for _, ev := range f.Evidence {
			g.add(ev.ID)
			g.add(ev.ArtifactID)
			g.add(ev.InvocationID)
			if ev.Kind == "case_item" && ev.ID != "" {
				g.labelSets["case item"][ev.ID] = true
			}
			if ev.ArtifactID != "" {
				g.labelSets["artifact"][ev.ArtifactID] = true
			}
			if ev.Kind == "artifact" && ev.ID != "" {
				g.labelSets["artifact"][ev.ID] = true
			}
			if ev.InvocationID != "" {
				g.labelSets["invocation"][ev.InvocationID] = true
			}
			if ev.Kind == "invocation" && ev.ID != "" {
				g.labelSets["invocation"][ev.ID] = true
			}
			if ev.EventSeq != nil {
				g.addEventSeq(*ev.EventSeq)
			}
		}
		for _, c := range f.CVERefs {
			g.add(c.ID)
			g.add(c.URL)
			g.addURL(c.URL)
			g.labelSets["citation"][c.ID] = true
		}
		if f.POC != nil {
			g.addPOC(*f.POC)
		}
	}
	g.addProse(f.Title)
	g.addProse(f.Severity)
	g.addProse(f.AffectedAsset)
	g.addProse(f.Summary)
	g.addProse(f.Impact)
	g.addProse(f.Remediation)
	g.addProse(f.DetectionGuidance)
	g.addProse(f.Confidence)
	g.addProse(f.ProvenanceAgent)
	g.addProse(f.ProvenanceNode)
	g.addProseList(f.ReproductionSteps)
	for _, ev := range f.Evidence {
		g.addProse(ev.Excerpt)
	}
	for _, c := range f.CVERefs {
		g.addProse(c.Title)
		g.addProse(c.LicenseNote)
	}
	if f.POC != nil {
		g.addProse(f.POC.Title)
	}
}

func (g *markdownGrounding) addActions(actions []ActionRecord) {
	for _, a := range actions {
		g.add(a.InvocationID)
		g.add(a.CaseItemID)
		g.add(a.RunID)
		g.addEventSeq(a.EventSeq)
		for _, id := range a.ArtifactIDs {
			g.add(id)
			g.labelSets["artifact"][id] = true
		}
		if a.InvocationID != "" {
			g.labelSets["invocation"][a.InvocationID] = true
		}
		if a.CaseItemID != "" {
			g.labelSets["case item"][a.CaseItemID] = true
		}
		g.addProse(a.Kind)
		g.addProse(a.Actor)
		g.addProse(a.NodeID)
		g.addProse(a.ToolName)
		g.addProse(a.Status)
		g.addProse(a.Summary)
		g.addProse(a.Cleanup)
		g.addProse(a.DetectionGuidance)
	}
}

func (g *markdownGrounding) addGraph(graph GraphSection) {
	for _, n := range graph.Nodes {
		g.add(n.ID)
		g.addProse(n.Title)
		g.addProse(n.Type)
		g.addProse(n.AgentRole)
		g.addProse(n.Status)
	}
	for _, e := range graph.Edges {
		g.addProse(e.Kind)
	}
}

func (g *markdownGrounding) addAppendix(a AppendixSection) {
	for _, art := range a.Artifacts {
		g.add(art.ID)
		g.labelSets["artifact"][art.ID] = true
		g.addProse(art.Kind)
		g.addProse(art.MediaType)
		g.addProse(art.SHA256)
		g.addProse(art.Trust)
		g.addProse(art.Provenance)
	}
	for _, p := range a.PoCs {
		g.addPOC(p)
	}
	for _, c := range a.References {
		g.add(c.ID)
		g.add(c.URL)
		g.addURL(c.URL)
		g.labelSets["citation"][c.ID] = true
		g.addProse(c.Title)
		g.addProse(c.LicenseNote)
		g.addProse(c.Trust)
	}
}

// modelKnownIDs gathers every structured ID, URL and event seq referenced by a
// model, plus untrusted prose identifiers that must not trigger false
// positives during markdown validation. Narrative is deliberately excluded so
// it can never whitelist arbitrary identifiers.
func modelKnownIDs(m *Model) *markdownGrounding {
	g := newMarkdownGrounding()
	g.add(m.RunID)
	g.add(m.EngagementID)
	g.addProse(m.Goal)
	g.addProse(m.Status)
	// Narrative is validated separately (and must not contain raw UUIDs, URLs,
	// CVEs or markup), but event-seq-like phrases in its prose must not trigger
	// markdown false positives.
	for _, match := range mdEventSeqPattern.FindAllStringSubmatch(m.Narrative, -1) {
		if seq, err := strconv.ParseInt(match[1], 10, 64); err == nil {
			g.proseSeqs[seq] = true
		}
	}
	g.addScopeProse(m.Scope)
	for _, r := range m.Scope.ScopeRules {
		g.add(r.ID)
	}
	for _, r := range m.Recon {
		g.addProse(r.Asset)
		g.addProse(r.Product)
		g.addProse(r.Version)
		g.addProse(r.CVEID)
		g.addProse(r.Confidence)
		g.addProse(r.Source)
		g.addProse(r.Summary)
		for _, id := range r.CitationIDs {
			g.add(id)
			g.labelSets["citation"][id] = true
		}
	}
	for _, list := range [][]Finding{m.VerifiedFindings, m.UnverifiedFindings, m.RejectedFindings, m.ImpactRemediation} {
		for _, f := range list {
			g.addFinding(f, true)
		}
	}
	g.addActions(m.Exploits)
	g.addActions(m.PersistenceTimeline)
	g.addGraph(m.Graph)
	g.addAppendix(m.Appendix)
	for _, w := range m.Warnings {
		g.addProse(w)
	}
	return g
}

func rollupKnownIDs(r *EngagementRollup) *markdownGrounding {
	g := newMarkdownGrounding()
	g.add(r.EngagementID)
	g.addScopeProse(r.Scope)
	for _, rr := range r.Scope.ScopeRules {
		g.add(rr.ID)
	}
	for _, run := range r.Runs {
		g.add(run.RunID)
		g.addProse(run.Goal)
		g.addProse(run.Status)
	}
	for _, list := range [][]Finding{r.VerifiedFindings, r.UnverifiedFindings, r.RejectedFindings, r.ImpactRemediation} {
		for _, f := range list {
			g.addFinding(f, true)
		}
	}
	g.addActions(r.Exploits)
	g.addActions(r.PersistenceTimeline)
	g.addGraph(r.Graph)
	g.addAppendix(r.Appendix)
	for _, w := range r.Warnings {
		g.addProse(w)
	}
	return g
}

type markdownLinkMaskSpan struct {
	start  int
	end    int
	target string
}

type markdownLinkScan struct {
	targets   []string
	maskSpans []markdownLinkMaskSpan
	malformed []string
}

type markdownFence struct {
	startLine int
	endLine   int
	info      string
	content   string
}

// extractMarkdownFences blanks out fenced code blocks while preserving line
// numbering and returns the parsed fences. It recognizes CommonMark-style
// backtick/tilde fences with up to three leading spaces.
func extractMarkdownFences(md string) (string, []markdownFence, []string) {
	lines := strings.Split(md, "\n")
	out := append([]string(nil), lines...)
	var fences []markdownFence
	var errs []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := line
		spaces := 0
		for spaces < len(trimmed) && spaces < 3 && trimmed[spaces] == ' ' {
			spaces++
		}
		trimmed = trimmed[spaces:]
		if len(trimmed) < 3 || (trimmed[0] != '`' && trimmed[0] != '~') {
			continue
		}
		ch := trimmed[0]
		n := 0
		for n < len(trimmed) && trimmed[n] == ch {
			n++
		}
		if n < 3 {
			continue
		}
		info := strings.TrimSpace(trimmed[n:])
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			closeLine := lines[j]
			cs := 0
			for cs < len(closeLine) && cs < 3 && closeLine[cs] == ' ' {
				cs++
			}
			rest := closeLine[cs:]
			m := 0
			for m < len(rest) && rest[m] == ch {
				m++
			}
			if m >= n && strings.TrimSpace(rest[m:]) == "" {
				end = j
				break
			}
		}
		if end == len(lines) {
			errs = append(errs, "markdown contains an unclosed fenced code block")
		}
		contentEnd := end
		if contentEnd > len(lines) {
			contentEnd = len(lines)
		}
		fences = append(fences, markdownFence{
			startLine: i,
			endLine:   end,
			info:      info,
			content:   strings.Join(lines[i+1:contentEnd], "\n"),
		})
		for k := i; k <= end && k < len(out); k++ {
			out[k] = ""
		}
		if end == len(lines) {
			break
		}
		i = end
	}
	return strings.Join(out, "\n"), fences, errs
}

// stripMarkdownInlineCode replaces inline code spans with spaces so inert code
// cannot contain live links, reference definitions or HTML. Inline code spans
// are paired strictly within a single line: blocking delimiters (headings,
// list items, blockquotes, paragraphs) are separate Markdown blocks, and an
// unmatched backtick is left literal so the rest of the line is still scanned
// and validated.
func stripMarkdownInlineCode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for lineStart := 0; ; {
		if lineStart > len(s) {
			break
		}
		rel := strings.IndexByte(s[lineStart:], '\n')
		if rel < 0 {
			b.WriteString(stripMarkdownInlineCodeLine(s[lineStart:]))
			break
		}
		b.WriteString(stripMarkdownInlineCodeLine(s[lineStart : lineStart+rel]))
		b.WriteByte('\n')
		lineStart += rel + 1
	}
	return b.String()
}

func stripMarkdownInlineCodeLine(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			b.WriteByte(c)
			b.WriteByte(line[i+1])
			i += 2
			continue
		}
		if c != '`' {
			b.WriteByte(c)
			i++
			continue
		}
		n := 0
		for i+n < len(line) && line[i+n] == '`' {
			n++
		}
		end := -1
		for j := i + n; j < len(line); {
			if line[j] != '`' {
				j++
				continue
			}
			m := 0
			for j+m < len(line) && line[j+m] == '`' {
				m++
			}
			if m == n {
				end = j + m
				break
			}
			j += m
		}
		if end < 0 {
			// Unmatched backtick run stays literal; keep scanning the line.
			b.WriteString(line[i : i+n])
			i += n
			continue
		}
		for k := i; k < end; k++ {
			b.WriteByte(' ')
		}
		i = end
	}
	return b.String()
}

func scanMarkdownLinks(md string) markdownLinkScan {
	var out markdownLinkScan
	for i := 0; i < len(md); {
		c := md[i]
		if c == '\\' {
			i += 2
			continue
		}
		if c == ']' && i+1 < len(md) && md[i+1] == '(' {
			start := i + 2
			depth := 1
			j := start
			for j < len(md) && md[j] != '\n' {
				if md[j] == '\\' {
					j += 2
					continue
				}
				if md[j] == '(' {
					depth++
				}
				if md[j] == ')' {
					depth--
					if depth == 0 {
						break
					}
				}
				j++
			}
			if j >= len(md) || md[j] != ')' {
				out.malformed = append(out.malformed, "markdown contains an unclosed inline link target")
				break
			}
			inner := strings.TrimSpace(md[start:j])
			if inner != "" {
				dest, msg := parseInlineLinkInner(inner)
				if msg != "" {
					out.malformed = append(out.malformed, msg)
				} else if dest != "" {
					out.targets = append(out.targets, dest)
					out.maskSpans = append(out.maskSpans, markdownLinkMaskSpan{
						start: i + 1, end: j + 1, target: dest,
					})
				}
			}
			i = j + 1
			continue
		}
		if c == ']' && i+1 < len(md) {
			if md[i+1] == ':' {
				out.malformed = append(out.malformed, "markdown reference definitions are not allowed")
			} else if md[i+1] == '[' {
				out.malformed = append(out.malformed, "markdown reference-style links are not allowed")
			}
			i++
			continue
		}
		if c == '[' && i+1 < len(md) && md[i+1] == ']' {
			if i+2 >= len(md) || md[i+2] != '(' {
				out.malformed = append(out.malformed, "markdown collapsed reference links are not allowed")
				i += 2
				continue
			}
			// Empty-label inline link: let the following "](...)" be parsed
			// and validated on the next iteration.
			i++
			continue
		}
		if c == '<' {
			if i+1 < len(md) {
				token, end, msg, recognized := scanMarkdownAngleAutolink(md, i)
				if msg != "" {
					// Unterminated or multiline tag/comment/doctype, tag-like
					// "<script" without ">", or non-autolink "<...>" is raw HTML.
					out.malformed = append(out.malformed, msg)
					i++
					continue
				}
				if recognized {
					// Candidate angle autolink; scheme and grounding are
					// validated later alongside inline link targets.
					out.targets = append(out.targets, token)
					out.maskSpans = append(out.maskSpans, markdownLinkMaskSpan{
						start: i, end: end, target: token,
					})
					i = end
					continue
				}
			}
			// Plain comparison operators such as "a < b" are not markup.
			i++
			continue
		}
		i++
	}
	return out
}

// scanMarkdownAngleAutolink inspects md[i] == '<'. It reports a recognized
// complete same-line candidate angle autolink token (with end exclusive),
// malformed raw HTML, or neither (a plain comparison operator).
func scanMarkdownAngleAutolink(md string, i int) (token string, end int, malformed string, recognized bool) {
	next := md[i+1]
	tagLike := next == '!' || next == '/' || next == '?' ||
		(next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z')
	if !tagLike {
		return "", 0, "", false
	}
	rel := strings.IndexByte(md[i+1:], '>')
	nl := strings.IndexByte(md[i+1:], '\n')
	if rel < 0 || (nl >= 0 && nl < rel) {
		return "", 0, "markdown contains raw HTML markup", false
	}
	j := i + 1 + rel
	token = md[i+1 : j]
	if strings.ContainsAny(token, " \t\r") || !strings.Contains(token, ":") {
		return "", 0, fmt.Sprintf("markdown contains raw HTML markup <%s>", token), false
	}
	return token, j + 1, "", true
}

func parseInlineLinkInner(inner string) (string, string) {
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return "", ""
	}
	var dest, rest string
	if inner[0] == '<' {
		end := strings.IndexByte(inner, '>')
		if end < 0 {
			return "", fmt.Sprintf("markdown inline link has a malformed angle destination %q", inner)
		}
		dest = inner[1:end]
		rest = strings.TrimSpace(inner[end+1:])
	} else {
		idx := strings.IndexAny(inner, " \t\r\n")
		if idx < 0 {
			dest = inner
		} else {
			dest = inner[:idx]
			rest = strings.TrimSpace(inner[idx:])
		}
	}
	if dest == "" {
		if rest == "" {
			return "", ""
		}
		return "", "markdown inline link is missing a destination"
	}
	if mdEntityPattern.MatchString(dest) {
		return "", fmt.Sprintf("markdown link target uses HTML entity encoding %q", dest)
	}
	if hasControlOrFormat(dest, false) || strings.ContainsAny(dest, " \t\r\n") {
		return "", fmt.Sprintf("markdown link target contains whitespace or control characters %q", dest)
	}
	if _, ok := safeHTTPURL(dest); !ok {
		return "", fmt.Sprintf("markdown link uses non-http(s) URL %q", dest)
	}
	if rest != "" {
		if msg := validateMarkdownLinkTitle(rest); msg != "" {
			return "", msg
		}
	}
	return dest, ""
}

func validateMarkdownLinkTitle(rest string) string {
	if rest == "" {
		return ""
	}
	var close byte
	switch rest[0] {
	case '"':
		close = '"'
	case '\'':
		close = '\''
	case '(':
		close = ')'
	default:
		return fmt.Sprintf("markdown inline link has unexpected trailing content %q", rest)
	}
	if len(rest) < 2 {
		return "markdown inline link has a malformed title"
	}
	closed := false
	for i := 1; i < len(rest); i++ {
		c := rest[i]
		if c == '\\' {
			i++
			continue
		}
		if c == '\n' || c == '\r' || c == '<' || c == '>' {
			return "markdown inline link title contains unsafe markup"
		}
		if c == close {
			if i != len(rest)-1 {
				return "markdown inline link has trailing content after title"
			}
			closed = true
		}
	}
	if !closed {
		return "markdown inline link has an unclosed or malformed title"
	}
	if hasControlOrFormat(rest[1:len(rest)-1], false) {
		return "markdown inline link title contains control or format characters"
	}
	return ""
}

func validateMarkdownLinkTargetSyntax(target string) string {
	target = strings.TrimSpace(target)
	if len(target) >= 2 && target[0] == '<' && target[len(target)-1] == '>' {
		target = strings.TrimSpace(target[1 : len(target)-1])
	}
	if target == "" {
		return ""
	}
	if mdEntityPattern.MatchString(target) {
		return fmt.Sprintf("markdown link target uses HTML entity encoding %q", target)
	}
	if hasControlOrFormat(target, false) || strings.ContainsAny(target, " \t\r\n") {
		return fmt.Sprintf("markdown link target contains whitespace or control characters %q", target)
	}
	if _, ok := safeHTTPURL(target); !ok {
		return fmt.Sprintf("markdown link uses non-http(s) URL %q", target)
	}
	return ""
}

func validateMarkdownLinksSyntax(v *validator, md string) {
	scan := scanMarkdownLinks(md)
	for _, msg := range scan.malformed {
		v.addf("%s", msg)
	}
	for _, raw := range scan.targets {
		if msg := validateMarkdownLinkTargetSyntax(raw); msg != "" {
			v.addf("%s", msg)
		}
	}
}

// maskMarkdownLinkConstructs blanks only link spans recognized by
// scanMarkdownLinks that are syntactically valid and grounded: complete angle
// autolinks and inline link/image parenthesized targets. Arbitrary "<...>"
// strings are never masked, so URLs wrapped in e.g. "<(...)>", "<*...*>" or
// "<~...~>" remain visible to bare-URL validation.
func maskMarkdownLinkConstructs(md string, g *markdownGrounding) string {
	b := []byte(md)
	for _, span := range scanMarkdownLinks(md).maskSpans {
		if validateMarkdownLinkTargetSyntax(span.target) != "" {
			continue
		}
		canonical, ok := mdLinkTarget(strings.TrimSpace(span.target))
		if !ok || g == nil || !g.allowedLinks[canonical] {
			continue
		}
		for k := span.start; k < span.end && k < len(b); k++ {
			b[k] = ' '
		}
	}
	return string(b)
}

// validateMarkdownBareURLs rejects bare http(s):// or www. URL tokens in
// visible Markdown prose (GFM autolinks). The renderer neutralizes prose URLs
// and emits grounded URLs only as validated inline link/angle constructs.
func validateMarkdownBareURLs(v *validator, md string, g *markdownGrounding) {
	visible := maskMarkdownLinkConstructs(md, g)
	if loc := markdownBareURLRe.FindStringIndex(visible); loc != nil {
		end := loc[0] + 40
		if end > len(visible) {
			end = len(visible)
		}
		snippet := strings.TrimSpace(strings.SplitN(visible[loc[0]:end], "\n", 2)[0])
		v.addf("markdown contains bare URL in visible text %q", snippet)
	}
}

func validateMarkdownLinkGrounding(v *validator, md string, g *markdownGrounding) {
	if g == nil {
		return
	}
	scan := scanMarkdownLinks(md)
	for _, raw := range scan.targets {
		target := strings.TrimSpace(raw)
		if len(target) >= 2 && target[0] == '<' && target[len(target)-1] == '>' {
			target = strings.TrimSpace(target[1 : len(target)-1])
		}
		if target == "" {
			continue
		}
		canonical, ok := mdLinkTarget(target)
		if !ok {
			continue
		}
		if !g.allowedLinks[canonical] {
			v.addf("markdown references ungrounded URL %q", target)
		}
	}
}

func validateMarkdownCommon(md, lang, expectedMermaid string) (*validator, []string, []string, string, bool) {
	v := &validator{}
	lang = strings.ToLower(strings.TrimSpace(lang))
	headings := SectionHeadings(lang)
	if len(headings) != 9 {
		v.addf("report: unsupported language %q", lang)
		return v, nil, headings, "", false
	}
	if strings.TrimSpace(md) == "" {
		v.addf("markdown is empty")
		return v, nil, headings, "", false
	}
	if len(md) > MaxMarkdownBytes {
		v.addf("markdown exceeds max size %d bytes (%d)", MaxMarkdownBytes, len(md))
	}
	if hasControlOrFormat(md, true) {
		v.addf("markdown contains control or format characters")
	}
	stripped, fences, fenceErrs := extractMarkdownFences(md)
	for _, msg := range fenceErrs {
		v.addf("%s", msg)
	}
	scanText := stripMarkdownInlineCode(stripped)
	validateMarkdownLinksSyntax(v, scanText)
	if len(fences) == 0 {
		v.addf("attack graph section must include a ```mermaid code block")
	} else if len(fences) > 1 {
		v.addf("markdown must contain exactly one fenced code block (the Mermaid graph), found %d", len(fences))
	}
	for _, fence := range fences {
		if fence.info != "mermaid" {
			v.addf("fenced code block must be the Mermaid graph block, got info %q", fence.info)
		}
		if strings.TrimRight(fence.content, "\n") != strings.TrimRight(expectedMermaid, "\n") {
			v.addf("mermaid code block content does not match deterministic graph rendering")
		}
	}

	lines := strings.Split(md, "\n")
	h2 := []string{}
	idx := map[string]int{}
	for i, line := range lines {
		if strings.HasPrefix(line, "## ") {
			name := strings.TrimPrefix(line, "## ")
			h2 = append(h2, name)
			if _, dup := idx[name]; !dup {
				idx[name] = i
			}
		}
	}
	if len(h2) != len(headings) {
		v.addf("markdown must contain exactly %d mandatory section headings, found %d", len(headings), len(h2))
	}
	for i, want := range headings {
		if i < len(h2) && h2[i] != want {
			v.addf("section heading %d is %q, expected %q (missing or reordered)", i+1, h2[i], want)
		}
	}
	for _, want := range headings {
		if _, ok := idx[want]; !ok {
			v.addf("missing mandatory section heading %q", want)
		}
	}
	sections := make([]string, len(headings))
	for i, h := range headings {
		start, ok := idx[h]
		if !ok {
			continue
		}
		end := len(lines)
		for j := start + 1; j < len(lines); j++ {
			if strings.HasPrefix(lines[j], "## ") {
				end = j
				break
			}
		}
		sections[i] = strings.Join(lines[start+1:end], "\n")
	}
	if len(fences) == 1 {
		startIdx, okGraph := idx[headings[7]]
		endIdx, okAppendix := idx[headings[8]]
		if !okGraph || !okAppendix || fences[0].startLine <= startIdx || fences[0].endLine >= endIdx {
			v.addf("mermaid code block must appear in the Attack Graph Snapshot section")
		}
	}
	if len(sections) < 9 || sections[5] == "" || sections[7] == "" {
		return v, sections, headings, scanText, false
	}
	return v, sections, headings, scanText, true
}

func validateMarkdownGating(v *validator, md, appendixHeading, appendixSec, findingsSec string, verified, unverified, rejected []Finding) {
	appendixPos := strings.Index(md, "## "+appendixHeading)
	preAppendix := md
	if appendixPos >= 0 {
		preAppendix = md[:appendixPos]
	}
	for _, f := range unverified {
		if f.ID == "" {
			continue
		}
		if strings.Contains(preAppendix, f.ID) {
			v.addf("unverified finding %q appears outside Appendix", f.ID)
		}
		if !strings.Contains(appendixSec, f.ID) {
			v.addf("unverified finding %q is missing from Appendix", f.ID)
		}
	}
	for _, f := range rejected {
		if f.ID == "" {
			continue
		}
		if strings.Contains(preAppendix, f.ID) {
			v.addf("rejected finding %q appears outside Appendix", f.ID)
		}
		if !strings.Contains(appendixSec, f.ID) {
			v.addf("rejected finding %q is missing from Appendix", f.ID)
		}
	}
	for _, f := range verified {
		if f.ID == "" {
			continue
		}
		if !strings.Contains(findingsSec, f.ID) {
			v.addf("verified finding %q is missing from Findings section", f.ID)
		}
	}
}

func validateMarkdownGrounding(v *validator, md, scanText string, g *markdownGrounding) {
	for _, match := range uuidPattern.FindAllString(md, -1) {
		lower := strings.ToLower(match)
		if g.known[lower] || g.proseUUIDs[lower] {
			continue
		}
		v.addf("markdown references unknown id %q", match)
	}
	validateMarkdownLinkGrounding(v, scanText, g)
	for _, match := range mdLabelPattern.FindAllStringSubmatch(md, -1) {
		kind := strings.ToLower(match[1])
		if kind == "finding" {
			kind = "case item"
		}
		id := match[2]
		set := g.labelSets[kind]
		if set == nil || !set[id] {
			v.addf("markdown references unknown %s id %q", kind, id)
		}
	}
	for _, match := range mdLabelPatternVI.FindAllStringSubmatch(md, -1) {
		kind := strings.ToLower(strings.TrimPrefix(match[1], "Mã "))
		switch kind {
		case "trích dẫn":
			kind = "citation"
		case "case item":
			kind = "case item"
		}
		id := match[2]
		set := g.labelSets[kind]
		if set == nil || !set[id] {
			v.addf("markdown references unknown %s id %q", kind, id)
		}
	}
	for _, match := range mdEventSeqPattern.FindAllStringSubmatch(md, -1) {
		seq, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil || (!g.eventSeqs[seq] && !g.proseSeqs[seq]) {
			v.addf("markdown references unknown event seq %s", match[1])
		}
	}
}

// ValidateModel validates a run report model against its grounding ledger.
func ValidateModel(m *Model, ledger Ledger) []error {
	if m == nil {
		return []error{errors.New("report: model is nil")}
	}
	l := &ledger
	l.normalize()
	v := &validator{}

	if m.Version != ModelVersion {
		v.addf("model.version must be %d, got %d", ModelVersion, m.Version)
	}
	if m.GeneratedAt.IsZero() {
		v.addf("model.generated_at is required")
	}
	if strings.TrimSpace(m.RunID) == "" {
		v.addf("model.run_id is required")
	}
	if strings.TrimSpace(m.EngagementID) == "" {
		v.addf("model.engagement_id is required")
	}
	if l.RunID != "" && m.RunID != l.RunID {
		v.addf("model.run_id %q does not match ledger run %q", m.RunID, l.RunID)
	}
	if l.EngagementID != "" && m.EngagementID != l.EngagementID {
		v.addf("model.engagement_id %q does not match ledger engagement %q", m.EngagementID, l.EngagementID)
	}
	v.text("model.run_id", m.RunID, 120, false)
	v.text("model.engagement_id", m.EngagementID, 120, false)
	v.text("model.goal", m.Goal, MaxSummaryRunes, false)
	v.text("model.status", m.Status, 60, false)
	validateNarrative(v, m.Narrative)
	validateScope(v, m.Scope)
	validateScopeGround(v, m.Scope, l)

	if len(m.Recon) > MaxReconItems {
		v.addf("recon exceeds %d items (%d)", MaxReconItems, len(m.Recon))
	}
	for i, r := range m.Recon {
		p := fmt.Sprintf("recon[%d]", i)
		v.text(p+".asset", r.Asset, MaxShortRunes, false)
		v.text(p+".product", r.Product, MaxShortRunes, false)
		v.text(p+".version", r.Version, MaxShortRunes, false)
		v.text(p+".cve_id", r.CVEID, 40, false)
		v.text(p+".confidence", r.Confidence, MaxShortRunes, false)
		v.text(p+".source", r.Source, 160, false)
		v.text(p+".summary", r.Summary, ReconSummaryRunes, false)
		if r.CVEID != "" {
			if !cvePattern.MatchString(r.CVEID) || strings.ToUpper(r.CVEID) != r.CVEID {
				v.addf("%s: invalid CVE id %q", p, r.CVEID)
			} else if !l.hasCVE(r.CVEID) {
				v.addf("%s: CVE %q is not present in stored case data", p, r.CVEID)
			}
			if r.Verified {
				v.addf("%s: CVE candidate %q must not be marked verified", p, r.CVEID)
			}
		}
		if len(r.CitationIDs) > MaxCitations {
			v.addf("%s: too many citation ids", p)
		}
		for j, cid := range r.CitationIDs {
			if !l.hasCitation(cid) {
				v.addf("%s.citation_ids[%d]: unknown citation %q", p, j, cid)
			}
		}
	}

	seen := map[string]string{}
	if len(m.VerifiedFindings) > MaxFindingsPerBucket {
		v.addf("verified_findings exceeds %d (%d)", MaxFindingsPerBucket, len(m.VerifiedFindings))
	}
	for i, f := range m.VerifiedFindings {
		v.finding(fmt.Sprintf("verified_findings[%d]", i), f, l, "verified", seen)
	}
	if len(m.UnverifiedFindings) > MaxFindingsPerBucket {
		v.addf("unverified_findings exceeds %d (%d)", MaxFindingsPerBucket, len(m.UnverifiedFindings))
	}
	for i, f := range m.UnverifiedFindings {
		v.finding(fmt.Sprintf("unverified_findings[%d]", i), f, l, "unverified", seen)
	}
	if len(m.RejectedFindings) > MaxFindingsPerBucket {
		v.addf("rejected_findings exceeds %d (%d)", MaxFindingsPerBucket, len(m.RejectedFindings))
	}
	for i, f := range m.RejectedFindings {
		v.finding(fmt.Sprintf("rejected_findings[%d]", i), f, l, "rejected", seen)
	}

	if len(m.Exploits) > MaxActionRecords {
		v.addf("exploits exceeds %d (%d)", MaxActionRecords, len(m.Exploits))
	}
	for i, a := range m.Exploits {
		v.action(fmt.Sprintf("exploits[%d]", i), a, l, false)
	}
	if len(m.PersistenceTimeline) > MaxPersistenceRecords {
		v.addf("persistence_timeline exceeds %d (%d)", MaxPersistenceRecords, len(m.PersistenceTimeline))
	}
	for i, a := range m.PersistenceTimeline {
		v.action(fmt.Sprintf("persistence_timeline[%d]", i), a, l, true)
	}
	if m.PersistenceNotPerformed && len(m.PersistenceTimeline) > 0 {
		v.addf("persistence_not_performed is true but timeline is non-empty")
	}
	if !m.PersistenceNotPerformed && len(m.PersistenceTimeline) == 0 {
		v.addf("persistence_not_performed is false but timeline is empty")
	}

	verifiedIDs := map[string]bool{}
	for _, f := range m.VerifiedFindings {
		verifiedIDs[f.ID] = true
	}
	unverifiedIDs := map[string]bool{}
	for _, f := range m.UnverifiedFindings {
		unverifiedIDs[f.ID] = true
	}
	rejectedIDs := map[string]bool{}
	for _, f := range m.RejectedFindings {
		rejectedIDs[f.ID] = true
	}
	if len(m.ImpactRemediation) > MaxFindingsPerBucket {
		v.addf("impact_remediation exceeds %d (%d)", MaxFindingsPerBucket, len(m.ImpactRemediation))
	}
	for i, f := range m.ImpactRemediation {
		p := fmt.Sprintf("impact_remediation[%d]", i)
		if !verifiedIDs[f.ID] {
			v.addf("%s: finding %q is not in verified_findings", p, f.ID)
		}
		if unverifiedIDs[f.ID] || rejectedIDs[f.ID] {
			v.addf("%s: unverified/rejected finding %q must not appear in impact section", p, f.ID)
		}
		v.text(p+".title", f.Title, MaxTitleRunes, false)
		v.text(p+".impact", f.Impact, MaxImpactRunes, false)
		v.text(p+".remediation", f.Remediation, MaxImpactRunes, false)
		v.text(p+".detection_guidance", f.DetectionGuidance, MaxSummaryRunes, false)
	}
	validateGraph(v, m.Graph, l)
	validateAppendix(v, m.Appendix, l)

	if len(m.Warnings) > MaxWarnings {
		v.addf("warnings exceeds %d entries (%d)", MaxWarnings, len(m.Warnings))
	}
	for i, w := range m.Warnings {
		v.text(fmt.Sprintf("warnings[%d]", i), w, 300, false)
	}
	return v.errs
}

func validateRollupRuns(v *validator, runs []RollupRunRef, l *Ledger) {
	if len(runs) > MaxRollupRuns {
		v.addf("rollup.runs exceeds %d (%d)", MaxRollupRuns, len(runs))
	}
	seen := map[string]bool{}
	for i, rr := range runs {
		p := fmt.Sprintf("rollup.runs[%d]", i)
		if strings.TrimSpace(rr.RunID) == "" {
			v.addf("%s: run_id is required", p)
		} else {
			if seen[rr.RunID] {
				v.addf("%s: duplicate run_id %q", p, rr.RunID)
			}
			seen[rr.RunID] = true
			if !l.hasRun(rr.RunID) {
				v.addf("%s: run_id %q is not a known engagement run", p, rr.RunID)
			}
		}
		v.text(p+".run_id", rr.RunID, 120, false)
		v.text(p+".goal", rr.Goal, MaxSummaryRunes, false)
		v.text(p+".status", rr.Status, 60, false)
		if rr.GeneratedAt.IsZero() {
			v.addf("%s: generated_at is required", p)
		}
		for name, val := range map[string]int{
			"verified_findings":   rr.VerifiedFindings,
			"unverified_findings": rr.UnverifiedFindings,
			"rejected_findings":   rr.RejectedFindings,
			"exploits":            rr.Exploits,
			"persistence_events":  rr.PersistenceEvents,
		} {
			if val < 0 {
				v.addf("%s.%s: count must be non-negative", p, name)
			}
		}
		if rr.VerifiedFindings > MaxFindingsPerBucket {
			v.addf("%s.verified_findings exceeds %d", p, MaxFindingsPerBucket)
		}
		if rr.UnverifiedFindings > MaxFindingsPerBucket {
			v.addf("%s.unverified_findings exceeds %d", p, MaxFindingsPerBucket)
		}
		if rr.RejectedFindings > MaxFindingsPerBucket {
			v.addf("%s.rejected_findings exceeds %d", p, MaxFindingsPerBucket)
		}
		if rr.Exploits > MaxActionRecords {
			v.addf("%s.exploits exceeds %d", p, MaxActionRecords)
		}
		if rr.PersistenceEvents > MaxPersistenceRecords {
			v.addf("%s.persistence_events exceeds %d", p, MaxPersistenceRecords)
		}
		if want, ok := l.RunRefs[rr.RunID]; ok {
			if rr.Goal != want.Goal {
				v.addf("%s: goal does not match stored run goal", p)
			}
			if rr.Status != want.Status {
				v.addf("%s: status does not match stored run status", p)
			}
			if rr.VerifiedFindings != want.VerifiedFindings || rr.UnverifiedFindings != want.UnverifiedFindings ||
				rr.RejectedFindings != want.RejectedFindings || rr.Exploits != want.Exploits ||
				rr.PersistenceEvents != want.PersistenceEvents {
				v.addf("%s: counts do not match stored run report counts", p)
			}
		}
	}
	if len(l.RunIDs) > MaxRollupRuns {
		if len(runs) != MaxRollupRuns {
			v.addf("rollup.runs must contain exactly %d runs when engagement has %d stored runs", MaxRollupRuns, len(l.RunIDs))
		}
	} else {
		for id := range l.RunIDs {
			if !seen[id] {
				v.addf("rollup.runs is missing stored engagement run %q", id)
			}
		}
	}
}

// ValidateRollup validates an engagement rollup model against its union
// grounding ledger.
func ValidateRollup(r *EngagementRollup, ledger Ledger) []error {
	if r == nil {
		return []error{errors.New("report: rollup is nil")}
	}
	l := &ledger
	l.normalize()
	v := &validator{}
	if r.Version != ModelVersion {
		v.addf("rollup.version must be %d, got %d", ModelVersion, r.Version)
	}
	if r.GeneratedAt.IsZero() {
		v.addf("rollup.generated_at is required")
	}
	if strings.TrimSpace(r.EngagementID) == "" {
		v.addf("rollup.engagement_id is required")
	}
	if l.EngagementID != "" && r.EngagementID != l.EngagementID {
		v.addf("rollup.engagement_id %q does not match ledger %q", r.EngagementID, l.EngagementID)
	}
	v.text("rollup.engagement_id", r.EngagementID, 120, false)
	validateScope(v, r.Scope)
	validateScopeGround(v, r.Scope, l)
	validateRollupRuns(v, r.Runs, l)

	seen := map[string]string{}
	if len(r.VerifiedFindings) > MaxFindingsPerBucket {
		v.addf("verified_findings exceeds %d (%d)", MaxFindingsPerBucket, len(r.VerifiedFindings))
	}
	for i, f := range r.VerifiedFindings {
		v.finding(fmt.Sprintf("verified_findings[%d]", i), f, l, "verified", seen)
	}
	if len(r.UnverifiedFindings) > MaxFindingsPerBucket {
		v.addf("unverified_findings exceeds %d (%d)", MaxFindingsPerBucket, len(r.UnverifiedFindings))
	}
	if len(r.RejectedFindings) > MaxFindingsPerBucket {
		v.addf("rejected_findings exceeds %d (%d)", MaxFindingsPerBucket, len(r.RejectedFindings))
	}
	for i, f := range r.UnverifiedFindings {
		v.finding(fmt.Sprintf("unverified_findings[%d]", i), f, l, "unverified", seen)
	}
	for i, f := range r.RejectedFindings {
		v.finding(fmt.Sprintf("rejected_findings[%d]", i), f, l, "rejected", seen)
	}
	if len(r.Exploits) > MaxActionRecords {
		v.addf("exploits exceeds %d (%d)", MaxActionRecords, len(r.Exploits))
	}
	for i, a := range r.Exploits {
		v.action(fmt.Sprintf("exploits[%d]", i), a, l, false)
	}
	if len(r.PersistenceTimeline) > MaxPersistenceRecords {
		v.addf("persistence_timeline exceeds %d (%d)", MaxPersistenceRecords, len(r.PersistenceTimeline))
	}
	for i, a := range r.PersistenceTimeline {
		v.action(fmt.Sprintf("persistence_timeline[%d]", i), a, l, true)
	}
	if r.PersistenceNotPerformed && len(r.PersistenceTimeline) > 0 {
		v.addf("persistence_not_performed is true but timeline is non-empty")
	}
	if !r.PersistenceNotPerformed && len(r.PersistenceTimeline) == 0 {
		v.addf("persistence_not_performed is false but timeline is empty")
	}
	verifiedIDs := map[string]bool{}
	for _, f := range r.VerifiedFindings {
		verifiedIDs[f.ID] = true
	}
	unverifiedIDs := map[string]bool{}
	for _, f := range r.UnverifiedFindings {
		unverifiedIDs[f.ID] = true
	}
	rejectedIDs := map[string]bool{}
	for _, f := range r.RejectedFindings {
		rejectedIDs[f.ID] = true
	}
	if len(r.ImpactRemediation) > MaxFindingsPerBucket {
		v.addf("impact_remediation exceeds %d (%d)", MaxFindingsPerBucket, len(r.ImpactRemediation))
	}
	for i, f := range r.ImpactRemediation {
		p := fmt.Sprintf("impact_remediation[%d]", i)
		if !verifiedIDs[f.ID] {
			v.addf("%s: finding %q is not in verified_findings", p, f.ID)
		}
		if unverifiedIDs[f.ID] || rejectedIDs[f.ID] {
			v.addf("%s: unverified/rejected finding %q must not appear in impact section", p, f.ID)
		}
		v.text(p+".title", f.Title, MaxTitleRunes, false)
		v.text(p+".impact", f.Impact, MaxImpactRunes, false)
		v.text(p+".remediation", f.Remediation, MaxImpactRunes, false)
		v.text(p+".detection_guidance", f.DetectionGuidance, MaxSummaryRunes, false)
	}
	validateGraph(v, r.Graph, l)
	validateAppendix(v, r.Appendix, l)
	if len(r.Warnings) > MaxWarnings {
		v.addf("warnings exceeds %d entries (%d)", MaxWarnings, len(r.Warnings))
	}
	for i, w := range r.Warnings {
		v.text(fmt.Sprintf("warnings[%d]", i), w, 300, false)
	}
	return v.errs
}

// ValidateMarkdown checks rendered markdown for structure, gating, escaping,
// grounding and size against the model and language.
func ValidateMarkdown(md string, m *Model, lang string) []error {
	if m == nil {
		return []error{errors.New("report: model is nil")}
	}
	expectedMermaid := strings.TrimRight(RenderGraphMMD(m.Graph), "\n")
	g := modelKnownIDs(m)
	v, sections, headings, scanText, ok := validateMarkdownCommon(md, lang, expectedMermaid)
	validateMarkdownBareURLs(v, scanText, g)
	if !ok {
		return v.errs
	}
	if m.PersistenceNotPerformed && !strings.Contains(sections[5], "not performed") {
		v.addf("persistence section must state \"not performed\"")
	}
	validateMarkdownGating(v, md, headings[8], sections[8], sections[3], m.VerifiedFindings, m.UnverifiedFindings, m.RejectedFindings)
	validateMarkdownGrounding(v, md, scanText, g)
	return v.errs
}

// ValidateRollupMarkdown checks rendered engagement rollup markdown for the
// same structure, gating, grounding and persistence guarantees as
// ValidateMarkdown, plus the rollup run table run IDs. An optional ledger can
// be supplied to additionally ground run IDs against the stored engagement.
func ValidateRollupMarkdown(md string, r *EngagementRollup, lang string, ledgers ...Ledger) []error {
	if r == nil {
		return []error{errors.New("report: rollup is nil")}
	}
	var l *Ledger
	if len(ledgers) > 0 {
		l = &ledgers[0]
		l.normalize()
	}
	expectedMermaid := strings.TrimRight(RenderGraphMMD(r.Graph), "\n")
	g := rollupKnownIDs(r)
	v, sections, headings, scanText, ok := validateMarkdownCommon(md, lang, expectedMermaid)
	validateMarkdownBareURLs(v, scanText, g)
	if !ok {
		return v.errs
	}
	if r.PersistenceNotPerformed && !strings.Contains(sections[5], "not performed") {
		v.addf("persistence section must state \"not performed\"")
	}
	validateMarkdownGating(v, md, headings[8], sections[8], sections[3], r.VerifiedFindings, r.UnverifiedFindings, r.RejectedFindings)
	execSection := sections[0]
	for _, rr := range r.Runs {
		code := mdCode(rr.RunID)
		if !strings.Contains(execSection, code) {
			v.addf("rollup markdown is missing run %q in Executive Summary", rr.RunID)
		}
		if l != nil && len(l.RunIDs) > 0 && !l.hasRun(rr.RunID) {
			v.addf("rollup markdown references unknown engagement run %q", rr.RunID)
		}
	}
	validateMarkdownGrounding(v, md, scanText, g)
	return v.errs
}
