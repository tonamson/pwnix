package report

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

// Ledger is the grounding ledger: the complete set of stored IDs, URLs,
// CVEs and timestamps that a report may reference. Build it from the store
// with BuildLedger (run) or BuildEngagementLedger (rollup).
type Ledger struct {
	RunID           string
	EngagementID    string
	CaseItems       map[string]bool
	Artifacts       map[string]bool
	Invocations     map[string]bool
	Events          map[int64]bool
	Nodes           map[string]bool
	Citations       map[string]bool
	URLs            map[string]bool
	CVEs            map[string]bool
	POCs            map[string]bool
	CaseStatusKnown bool
	VerifiedCases   map[string]bool
	UnverifiedCases map[string]bool
	RejectedCases   map[string]bool
}

func newLedger() *Ledger {
	return &Ledger{
		CaseItems:       map[string]bool{},
		Artifacts:       map[string]bool{},
		Invocations:     map[string]bool{},
		Events:          map[int64]bool{},
		Nodes:           map[string]bool{},
		Citations:       map[string]bool{},
		URLs:            map[string]bool{},
		CVEs:            map[string]bool{},
		POCs:            map[string]bool{},
		VerifiedCases:   map[string]bool{},
		UnverifiedCases: map[string]bool{},
		RejectedCases:   map[string]bool{},
	}
}

// BuildLedger loads all grounding IDs for one run from the store.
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
	l := newLedger()
	l.RunID = run.ID
	l.EngagementID = run.EngagementID

	items, err := st.ListCaseItemsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list case items: %w", err)
	}
	cveSet := map[string]bool{}
	for _, item := range items {
		l.CaseItems[item.ID] = true
		if item.Status == domain.CaseStatusRejected {
			l.RejectedCases[item.ID] = true
		} else if caseVerified(item) {
			l.VerifiedCases[item.ID] = true
		} else {
			l.UnverifiedCases[item.ID] = true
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
	for _, a := range arts {
		l.Artifacts[a.ID] = true
		if u, ok := safeHTTPURL(a.Provenance); ok {
			l.URLs[u] = true
			l.Citations["artifact:"+a.ID] = true
		}
	}

	invs, err := st.ListToolInvocationsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list tool invocations: %w", err)
	}
	for _, inv := range invs {
		l.Invocations[inv.ID] = true
		l.POCs["poc-inv:"+inv.ID] = true
	}

	nodes, err := st.ListNodesByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list nodes: %w", err)
	}
	for _, n := range nodes {
		l.Nodes[n.ID] = true
	}

	events, _, err := loadAllRunEvents(ctx, st, runID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list events: %w", err)
	}
	for _, ev := range events {
		l.Events[ev.Seq] = true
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
			l.Citations[c.ID] = true
			if c.URL != "" {
				l.URLs[c.URL] = true
			}
			if c.CVEID != "" {
				l.CVEs[strings.ToUpper(c.CVEID)] = true
			}
		}
	}
	return l, nil
}

// BuildEngagementLedger loads the union grounding IDs for all runs of an
// engagement (used to validate engagement rollups).
func BuildEngagementLedger(ctx context.Context, st *store.Store, engagementID string) (*Ledger, error) {
	if st == nil {
		return nil, errors.New("report: store is required")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, errors.New("report: engagement id is required")
	}
	if _, err := st.GetEngagement(ctx, engagementID); err != nil {
		return nil, fmt.Errorf("report: ledger load engagement: %w", err)
	}
	runs, err := st.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("report: ledger list runs: %w", err)
	}
	out := newLedger()
	out.EngagementID = engagementID
	for _, r := range runs {
		l, err := BuildLedger(ctx, st, r.ID)
		if err != nil {
			return nil, err
		}
		for id := range l.CaseItems {
			out.CaseItems[id] = true
		}
		for id := range l.Artifacts {
			out.Artifacts[id] = true
		}
		for id := range l.Invocations {
			out.Invocations[id] = true
		}
		for seq := range l.Events {
			out.Events[seq] = true
		}
		for id := range l.Nodes {
			out.Nodes[id] = true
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
		for id := range l.VerifiedCases {
			out.VerifiedCases[id] = true
		}
		for id := range l.UnverifiedCases {
			out.UnverifiedCases[id] = true
		}
		for id := range l.RejectedCases {
			out.RejectedCases[id] = true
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

func (l *Ledger) hasCaseItem(id string) bool { return l != nil && l.CaseItems[id] }
func (l *Ledger) hasArtifact(id string) bool { return l != nil && l.Artifacts[id] }
func (l *Ledger) hasInvocation(id string) bool {
	return l != nil && l.Invocations[id]
}
func (l *Ledger) hasEvent(seq int64) bool    { return l != nil && l.Events[seq] }
func (l *Ledger) hasCitation(id string) bool { return l != nil && l.Citations[id] }
func (l *Ledger) hasURL(u string) bool       { return l != nil && l.URLs[u] }
func (l *Ledger) hasCVE(cve string) bool     { return l != nil && l.CVEs[strings.ToUpper(cve)] }
func (l *Ledger) hasPOC(id string) bool      { return l != nil && l.POCs[id] }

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

func (v *validator) citation(path string, c Citation, l *Ledger) {
	if strings.TrimSpace(c.ID) == "" {
		v.addf("%s: citation id is required", path)
	} else if !l.hasCitation(c.ID) && !(c.Kind == "cve" && c.URL == "" && c.CVEID != "" && l.hasCVE(c.CVEID)) {
		v.addf("%s: citation %q is not grounded in stored references", path, c.ID)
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
	if p.InvocationID != "" && !l.hasInvocation(p.InvocationID) {
		v.addf("%s: PoC %q references unknown invocation %q", path, p.ID, p.InvocationID)
	}
	if p.CaseItemID != "" && !l.hasCaseItem(p.CaseItemID) {
		v.addf("%s: PoC %q references unknown case item %q", path, p.ID, p.CaseItemID)
	}
	if !strings.Contains(p.ReplayRequirement, "poc_runner") || !strings.Contains(strings.ToLower(p.ReplayRequirement), "approval") {
		v.addf("%s: PoC %q must state poc_runner + approval replay requirement", path, p.ID)
	}
	groundedID := false
	if p.ArtifactID != "" && p.ID == p.ArtifactID {
		groundedID = true
	}
	if p.ID != "" && l.hasPOC(p.ID) {
		groundedID = true
	}
	if p.ID != "" && l.hasArtifact(p.ID) {
		groundedID = true
	}
	if p.ID != "" && p.InvocationID != "" && strings.Contains(p.ID, p.InvocationID) {
		groundedID = true
	}
	if !groundedID {
		v.addf("%s: PoC %q id is not grounded", path, p.ID)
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
	if a.RunID != "" && l != nil && l.RunID != "" && a.RunID != l.RunID {
		v.addf("%s: action run_id %q does not belong to ledger run %q", path, a.RunID, l.RunID)
	}
	if len(a.ArtifactIDs) > 20 {
		v.addf("%s: too many artifact ids (%d)", path, len(a.ArtifactIDs))
	}
	for i, id := range a.ArtifactIDs {
		if !l.hasArtifact(id) {
			v.addf("%s.artifact_ids[%d]: unknown artifact %q", path, i, id)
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
	for i, rid := range f.RelatedRunIDs {
		v.text(fmt.Sprintf("%s.related_run_ids[%d]", path, i), rid, 120, false)
	}
}

func validateStatsRules(v *validator, rules []string, path string) {
	if len(rules) > 200 {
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
	if len(s.ScopeRules) > 200 {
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

func validateGraph(v *validator, g GraphSection) {
	if g.SnapshotSeq < 0 {
		v.addf("graph.snapshot_seq must be >= 0")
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
	}
	for i, e := range g.Edges {
		p := fmt.Sprintf("graph.edges[%d]", i)
		if !nodeIDs[e.From] {
			v.addf("%s: from node %q does not exist", p, e.From)
		}
		if !nodeIDs[e.To] {
			v.addf("%s: to node %q does not exist", p, e.To)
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
		if strings.Contains(strings.ToLower(g.Mermaid), "<script") || strings.Contains(strings.ToLower(g.Mermaid), "javascript:") {
			v.addf("graph.mermaid contains unsafe markup")
		}
		if utf8Len(g.Mermaid) > 200000 {
			v.addf("graph.mermaid is too large")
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

// ValidateModel validates a run report model against its grounding ledger.
func ValidateModel(m *Model, ledger Ledger) []error {
	v := &validator{}
	if m == nil {
		return []error{errors.New("report: model is nil")}
	}
	l := &ledger
	if l.CaseItems == nil {
		l.CaseItems = map[string]bool{}
	}
	if l.Artifacts == nil {
		l.Artifacts = map[string]bool{}
	}
	if l.Invocations == nil {
		l.Invocations = map[string]bool{}
	}
	if l.Events == nil {
		l.Events = map[int64]bool{}
	}
	if l.Nodes == nil {
		l.Nodes = map[string]bool{}
	}
	if l.Citations == nil {
		l.Citations = map[string]bool{}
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
	v.text("model.narrative", m.Narrative, MaxNarrativeRunes, true)
	validateScope(v, m.Scope)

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
	validateGraph(v, m.Graph)
	validateAppendix(v, m.Appendix, l)

	if len(m.Warnings) > 50 {
		v.addf("warnings exceeds 50 entries (%d)", len(m.Warnings))
	}
	for i, w := range m.Warnings {
		v.text(fmt.Sprintf("warnings[%d]", i), w, 300, false)
	}
	return v.errs
}

// ValidateRollup validates an engagement rollup model against its union
// grounding ledger.
func ValidateRollup(r *EngagementRollup, ledger Ledger) []error {
	v := &validator{}
	if r == nil {
		return []error{errors.New("report: rollup is nil")}
	}
	l := &ledger
	if l.CaseItems == nil {
		l.CaseItems = map[string]bool{}
	}
	if l.Artifacts == nil {
		l.Artifacts = map[string]bool{}
	}
	if l.Invocations == nil {
		l.Invocations = map[string]bool{}
	}
	if l.Events == nil {
		l.Events = map[int64]bool{}
	}
	if l.Nodes == nil {
		l.Nodes = map[string]bool{}
	}
	if l.Citations == nil {
		l.Citations = map[string]bool{}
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
	validateScope(v, r.Scope)
	seen := map[string]string{}
	for i, f := range r.VerifiedFindings {
		v.finding(fmt.Sprintf("verified_findings[%d]", i), f, l, "verified", seen)
	}
	for i, f := range r.UnverifiedFindings {
		v.finding(fmt.Sprintf("unverified_findings[%d]", i), f, l, "unverified", seen)
	}
	for i, f := range r.RejectedFindings {
		v.finding(fmt.Sprintf("rejected_findings[%d]", i), f, l, "rejected", seen)
	}
	for i, a := range r.Exploits {
		v.action(fmt.Sprintf("exploits[%d]", i), a, l, false)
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
	for i, f := range r.ImpactRemediation {
		p := fmt.Sprintf("impact_remediation[%d]", i)
		if !verifiedIDs[f.ID] {
			v.addf("%s: finding %q is not in verified_findings", p, f.ID)
		}
		v.text(p+".title", f.Title, MaxTitleRunes, false)
		v.text(p+".impact", f.Impact, MaxImpactRunes, false)
		v.text(p+".remediation", f.Remediation, MaxImpactRunes, false)
	}
	validateGraph(v, r.Graph)
	validateAppendix(v, r.Appendix, l)
	return v.errs
}

var (
	rawHTMLPattern    = regexp.MustCompile(`(?i)<\s*/?\s*[a-z][a-z0-9]*(?:\s[^>]*)?>`)
	mdLinkPattern     = regexp.MustCompile(`\]\(([^)\s]*)\)`)
	mdLabelPattern    = regexp.MustCompile("(?i)(Case Item|Finding|Artifact|Invocation|PoC|Citation) ID: `([^`]+)`")
	mdLabelPatternVI  = regexp.MustCompile("(?i)(Mã case item|Mã artifact|Mã invocation|Mã PoC|Mã trích dẫn): `([^`]+)`")
	mdEventSeqPattern = regexp.MustCompile(`(?i)event[_ ]seq\s*[:=]\s*(\d+)`)
	uuidPattern       = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	unsafeSchemeRe    = regexp.MustCompile(`(?i)\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html`)
)

func collectUUIDs(s string, set map[string]bool) {
	for _, m := range uuidPattern.FindAllString(s, -1) {
		set[strings.ToLower(m)] = true
	}
}

// modelKnownIDs gathers every ID, URL and event seq referenced by a model so
// markdown validation can reject unknown/fabricated identifiers.
func modelKnownIDs(m *Model) (known map[string]bool, labelSets map[string]map[string]bool, eventSeqs map[int64]bool, allowedLinkTargets map[string]bool) {
	known = map[string]bool{}
	eventSeqs = map[int64]bool{}
	allowedLinkTargets = map[string]bool{}
	labelSets = map[string]map[string]bool{
		"case item":  {},
		"artifact":   {},
		"invocation": {},
		"poc":        {},
		"citation":   {},
	}
	addURL := func(raw string) {
		if raw == "" {
			return
		}
		if target, ok := mdLinkTarget(raw); ok {
			allowedLinkTargets[target] = true
		}
	}
	addEventSeq := func(seq int64) {
		if seq > 0 {
			eventSeqs[seq] = true
		}
	}
	add := func(s string) {
		if s == "" {
			return
		}
		known[s] = true
		collectUUIDs(s, known)
	}
	add(m.RunID)
	add(m.EngagementID)
	for _, r := range m.Scope.ScopeRules {
		add(r.ID)
	}
	for _, r := range m.Recon {
		for _, id := range r.CitationIDs {
			add(id)
			labelSets["citation"][id] = true
		}
	}
	var addPOC func(POCRef)
	addFinding := func(f Finding) {
		add(f.ID)
		if f.ID != "" {
			labelSets["case item"][f.ID] = true
		}
		for _, ev := range f.Evidence {
			add(ev.ID)
			add(ev.ArtifactID)
			add(ev.InvocationID)
			if ev.Kind == "case_item" && ev.ID != "" {
				labelSets["case item"][ev.ID] = true
			}
			if ev.ArtifactID != "" {
				labelSets["artifact"][ev.ArtifactID] = true
			}
			if ev.Kind == "artifact" && ev.ID != "" {
				labelSets["artifact"][ev.ID] = true
			}
			if ev.InvocationID != "" {
				labelSets["invocation"][ev.InvocationID] = true
			}
			if ev.Kind == "invocation" && ev.ID != "" {
				labelSets["invocation"][ev.ID] = true
			}
		}
		for _, c := range f.CVERefs {
			add(c.ID)
			add(c.URL)
			addURL(c.URL)
			labelSets["citation"][c.ID] = true
		}
		if f.POC != nil {
			addPOC(*f.POC)
		}
		for _, ev := range f.Evidence {
			if ev.EventSeq != nil {
				addEventSeq(*ev.EventSeq)
			}
		}
	}
	addPOC = func(p POCRef) {
		add(p.ID)
		add(p.ArtifactID)
		add(p.InvocationID)
		add(p.CaseItemID)
		labelSets["poc"][p.ID] = true
		if p.ArtifactID != "" {
			labelSets["artifact"][p.ArtifactID] = true
		}
		if p.InvocationID != "" {
			labelSets["invocation"][p.InvocationID] = true
		}
		if p.CaseItemID != "" {
			labelSets["case item"][p.CaseItemID] = true
		}
	}
	for _, f := range m.VerifiedFindings {
		addFinding(f)
	}
	for _, f := range m.UnverifiedFindings {
		addFinding(f)
	}
	for _, f := range m.RejectedFindings {
		addFinding(f)
	}
	for _, f := range m.ImpactRemediation {
		addFinding(f)
	}
	for _, a := range append(append([]ActionRecord{}, m.Exploits...), m.PersistenceTimeline...) {
		add(a.InvocationID)
		add(a.CaseItemID)
		add(a.RunID)
		addEventSeq(a.EventSeq)
		for _, id := range a.ArtifactIDs {
			add(id)
			labelSets["artifact"][id] = true
		}
		if a.InvocationID != "" {
			labelSets["invocation"][a.InvocationID] = true
		}
		if a.CaseItemID != "" {
			labelSets["case item"][a.CaseItemID] = true
		}
	}
	for _, n := range m.Graph.Nodes {
		add(n.ID)
	}
	for _, art := range m.Appendix.Artifacts {
		add(art.ID)
		labelSets["artifact"][art.ID] = true
	}
	for _, p := range m.Appendix.PoCs {
		addPOC(p)
	}
	for _, c := range m.Appendix.References {
		add(c.ID)
		add(c.URL)
		addURL(c.URL)
		labelSets["citation"][c.ID] = true
	}
	for _, w := range m.Warnings {
		add(w)
	}
	add(m.Narrative)
	return known, labelSets, eventSeqs, allowedLinkTargets
}

// ValidateMarkdown checks rendered markdown for structure, gating, escaping,
// grounding and size against the model and language.
func ValidateMarkdown(md string, m *Model, lang string) []error {
	v := &validator{}
	if m == nil {
		return []error{errors.New("report: model is nil")}
	}
	lang = strings.ToLower(strings.TrimSpace(lang))
	headings := SectionHeadings(lang)
	if len(headings) != 9 {
		return []error{fmt.Errorf("report: unsupported language %q", lang)}
	}
	if strings.TrimSpace(md) == "" {
		v.addf("markdown is empty")
		return v.errs
	}
	if len(md) > MaxMarkdownBytes {
		v.addf("markdown exceeds max size %d bytes (%d)", MaxMarkdownBytes, len(md))
	}
	if hasControlOrFormat(md, true) {
		v.addf("markdown contains control or format characters")
	}
	lower := strings.ToLower(md)
	if rawHTMLPattern.MatchString(md) {
		v.addf("markdown contains raw HTML markup")
	}
	if unsafeSchemeRe.MatchString(md) {
		v.addf("markdown contains a disallowed URL scheme")
	}
	for _, match := range mdLinkPattern.FindAllStringSubmatch(md, -1) {
		target := strings.TrimSpace(match[1])
		if target == "" {
			continue
		}
		if _, ok := safeHTTPURL(target); !ok {
			v.addf("markdown link uses non-http(s) URL %q", target)
		}
	}

	// Headings must be exactly the 9 required headings in order, once each.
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
	if len(sections) < 9 || sections[5] == "" || sections[7] == "" {
		return v.errs
	}

	// Persistence marker.
	if m.PersistenceNotPerformed && !strings.Contains(sections[5], "not performed") {
		v.addf("persistence section must state \"not performed\"")
	}

	// Mermaid fenced block in Attack Graph Snapshot.
	if !strings.Contains(sections[7], "```mermaid") {
		v.addf("attack graph section must include a ```mermaid code block")
	} else if rest := sections[7][strings.Index(sections[7], "```mermaid")+len("```mermaid"):]; !strings.Contains(rest, "```") {
		v.addf("mermaid code block is not closed")
	}

	// Gating: unverified/rejected findings only in Appendix; verified findings
	// in main Findings section.
	appendixPos := strings.Index(md, "## "+headings[8])
	preAppendix := md
	appendixSec := sections[8]
	if appendixPos >= 0 {
		preAppendix = md[:appendixPos]
	}
	for _, f := range m.UnverifiedFindings {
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
	for _, f := range m.RejectedFindings {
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
	for _, f := range m.VerifiedFindings {
		if f.ID == "" {
			continue
		}
		if !strings.Contains(sections[3], f.ID) {
			v.addf("verified finding %q is missing from Findings section", f.ID)
		}
	}

	// ID grounding: UUIDs in markdown must belong to model IDs/URLs; labelled
	// IDs must exist in the corresponding model set; links and event seqs must
	// be grounded in the model.
	known, labelSets, eventSeqs, allowedLinkTargets := modelKnownIDs(m)
	for _, match := range uuidPattern.FindAllString(md, -1) {
		if !known[strings.ToLower(match)] {
			v.addf("markdown references unknown id %q", match)
		}
	}
	for _, match := range mdLinkPattern.FindAllStringSubmatch(md, -1) {
		target := strings.TrimSpace(match[1])
		if target == "" {
			continue
		}
		if _, ok := safeHTTPURL(target); !ok {
			continue
		}
		if !allowedLinkTargets[target] {
			v.addf("markdown references ungrounded URL %q", target)
		}
	}
	for _, match := range mdLabelPattern.FindAllStringSubmatch(md, -1) {
		kind := strings.ToLower(match[1])
		if kind == "finding" {
			kind = "case item"
		}
		id := match[2]
		set := labelSets[kind]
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
		set := labelSets[kind]
		if set == nil || !set[id] {
			v.addf("markdown references unknown %s id %q", kind, id)
		}
	}
	for _, match := range mdEventSeqPattern.FindAllStringSubmatch(md, -1) {
		seq, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil || !eventSeqs[seq] {
			v.addf("markdown references unknown event seq %s", match[1])
		}
	}
	_ = lower
	return v.errs
}

// ensure time import retained for ledger timestamp helpers.
var _ = time.Time{}
