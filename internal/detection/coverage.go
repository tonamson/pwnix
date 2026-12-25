package detection

import (
	"sort"
	"strings"
	"time"

	"pwnix/internal/report"
	"pwnix/internal/research"
)

// Coverage statuses for one technique.
const (
	StatusDetected        = "detected"
	StatusMissed          = "missed"
	StatusNoRule          = "no_rule"
	StatusNotExecuted     = "not_executed"
	StatusUnsupportedRule = "unsupported_rule"
)

// ExecutedTechnique is the input unit for coverage: one ATT&CK technique the
// runner attempted, with the telemetry sources collected for it. Executed is
// false when the atomic/endpoint/telemetry was unavailable; SkipReason records
// why. This type carries no live handles and performs no execution.
type ExecutedTechnique struct {
	TechniqueID      string
	Tactic           string
	Executed         bool
	TelemetrySources []string
	SkipReason       string
}

// TechniqueCoverage is the per-technique coverage outcome.
type TechniqueCoverage struct {
	TechniqueID      string   `json:"technique_id"`
	Tactic           string   `json:"tactic"`
	RuleIDs          []string `json:"rule_ids"`
	Executed         bool     `json:"executed"`
	TelemetrySources []string `json:"telemetry_sources"`
	Detected         bool     `json:"detected"`
	Status           string   `json:"status"`
	SkipReason       string   `json:"skip_reason,omitempty"`
}

// Summary is the full status breakdown; the counts sum to TotalTechniques.
type Summary struct {
	TotalTechniques int `json:"total_techniques"`
	Detected        int `json:"detected"`
	Missed          int `json:"missed"`
	NoRule          int `json:"no_rule"`
	NotExecuted     int `json:"not_executed"`
	UnsupportedRule int `json:"unsupported_rule"`
}

// CoverageReport is the deterministic coverage artifact for one run.
type CoverageReport struct {
	GeneratedAt  time.Time           `json:"generated_at"`
	EngagementID string              `json:"engagement_id"`
	RunID        string              `json:"run_id"`
	Techniques   []TechniqueCoverage `json:"techniques"`
	Summary      Summary             `json:"summary"`
}

// Metrics embeds the U5 benchmark conventions and adds coverage counters. It is
// the Task 11 coverage-runner result shape; it never duplicates the U5
// benchmark framework.
type Metrics struct {
	research.BenchmarkMetrics
	TechniquesRequested int     `json:"techniques_requested"`
	TechniquesExecuted  int     `json:"techniques_executed"`
	Detected            int     `json:"detected"`
	Missed              int     `json:"missed"`
	NoRule              int     `json:"no_rule"`
	NotExecuted         int     `json:"not_executed"`
	UnsupportedRule     int     `json:"unsupported_rule"`
	RulesLoaded         int     `json:"rules_loaded"`
	RulesMatched        int     `json:"rules_matched"`
	RulesUnsupported    int     `json:"rules_unsupported"`
	DetectionRate       float64 `json:"detection_rate"`
}

// Result is Task 11's coverage-runner result (distinct from the Sigma
// ingestion IngestResult type in ingest.go).
type Result struct {
	Report              CoverageReport
	Metrics             Metrics
	ReportArtifactID    string
	NavigatorArtifactID string
}

type techRules struct {
	supported   map[string]bool
	unsupported map[string]bool
}

// BuildCoverageReport maps executed techniques, loaded rules, and per-rule
// matches into a deterministic coverage report. matches is keyed by rule ID;
// a technique is detected only when a supported rule for it produced at least
// one match. No heuristic detection is applied.
func BuildCoverageReport(executed []ExecutedTechnique, rules []Rule, matches map[string][]Match) CoverageReport {
	byTech := map[string]*techRules{}
	for _, rule := range rules {
		ids, err := AttackTechniqueIDs(rule)
		if err != nil {
			continue
		}
		supported := Supported(rule) == nil
		for _, id := range ids {
			id = normalizeTechID(id)
			tr := byTech[id]
			if tr == nil {
				tr = &techRules{supported: map[string]bool{}, unsupported: map[string]bool{}}
				byTech[id] = tr
			}
			if supported {
				tr.supported[rule.ID] = true
			} else {
				tr.unsupported[rule.ID] = true
			}
		}
	}

	rep := CoverageReport{}
	seen := map[string]bool{}
	for _, te := range executed {
		id := normalizeTechID(te.TechniqueID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		tr := byTech[id]
		tc := TechniqueCoverage{
			TechniqueID:      id,
			Tactic:           strings.TrimSpace(te.Tactic),
			Executed:         te.Executed,
			TelemetrySources: sortedUnique(te.TelemetrySources),
			SkipReason:       strings.TrimSpace(te.SkipReason),
		}
		tc.RuleIDs = ruleIDSet(tr)

		switch {
		case !te.Executed:
			tc.Status = StatusNotExecuted
		case tr == nil || (len(tr.supported) == 0 && len(tr.unsupported) == 0):
			tc.Status = StatusNoRule
		case len(tr.supported) == 0:
			tc.Status = StatusUnsupportedRule
		default:
			if anyRuleMatched(tr.supported, matches) {
				tc.Status = StatusDetected
				tc.Detected = true
			} else {
				tc.Status = StatusMissed
			}
		}
		rep.Techniques = append(rep.Techniques, tc)
	}

	sort.Slice(rep.Techniques, func(i, j int) bool {
		return rep.Techniques[i].TechniqueID < rep.Techniques[j].TechniqueID
	})
	rep.Summary = summarize(rep.Techniques)
	return rep
}

// ComputeMetrics derives benchmark-style metrics from a coverage report plus the
// loaded rules and matches. base carries the U5 gated/status/skip conventions
// the caller already established (fixture, gated, status, skip reason).
func ComputeMetrics(r CoverageReport, rules []Rule, matches map[string][]Match, base research.BenchmarkMetrics) Metrics {
	m := Metrics{BenchmarkMetrics: base}
	m.TechniquesRequested = len(r.Techniques)
	for _, tc := range r.Techniques {
		if tc.Executed {
			m.TechniquesExecuted++
		}
	}
	m.Detected = r.Summary.Detected
	m.Missed = r.Summary.Missed
	m.NoRule = r.Summary.NoRule
	m.NotExecuted = r.Summary.NotExecuted
	m.UnsupportedRule = r.Summary.UnsupportedRule

	loaded := map[string]bool{}
	unsupported := map[string]bool{}
	for _, rule := range rules {
		if Supported(rule) == nil {
			loaded[rule.ID] = true
		} else {
			unsupported[rule.ID] = true
		}
	}
	m.RulesLoaded = len(loaded)
	m.RulesUnsupported = len(unsupported)
	matched := map[string]bool{}
	for ruleID, ms := range matches {
		if len(ms) > 0 && loaded[ruleID] {
			matched[ruleID] = true
		}
	}
	m.RulesMatched = len(matched)

	if denom := m.Detected + m.Missed; denom > 0 {
		m.DetectionRate = float64(m.Detected) / float64(denom)
	}
	return m
}

// BuildCoverageDocument builds a grounded report.Document holding only executed
// techniques, so the Navigator scores detected techniques 100 (success step)
// and every other executed technique 50 (recorded step). Not-executed
// techniques are excluded.
func BuildCoverageDocument(r CoverageReport) (*report.Document, error) {
	doc := &report.Document{
		Version:      1,
		GeneratedAt:  r.GeneratedAt,
		EngagementID: r.EngagementID,
		RunID:        r.RunID,
	}
	for _, tc := range r.Techniques {
		if !tc.Executed {
			continue
		}
		outcome := "recorded"
		if tc.Detected {
			outcome = "success"
		}
		doc.AttackSteps = append(doc.AttackSteps, report.AttackStep{
			ID:          "cov-" + tc.TechniqueID,
			RunID:       r.RunID,
			Timestamp:   r.GeneratedAt,
			Tactic:      tc.Tactic,
			TechniqueID: tc.TechniqueID,
			Outcome:     outcome,
			EvidenceRef: strings.Join(tc.RuleIDs, ","),
		})
	}
	return doc, nil
}

// BuildCoverageNavigator renders an ATT&CK Navigator layer from the coverage
// report by delegating to the single U4 layer builder. It never adds a second
// Navigator builder.
func BuildCoverageNavigator(r CoverageReport) ([]byte, error) {
	doc, err := BuildCoverageDocument(r)
	if err != nil {
		return nil, err
	}
	return report.BuildAttackNavigatorLayer(doc)
}

func summarize(techs []TechniqueCoverage) Summary {
	s := Summary{TotalTechniques: len(techs)}
	for _, tc := range techs {
		switch tc.Status {
		case StatusDetected:
			s.Detected++
		case StatusMissed:
			s.Missed++
		case StatusNoRule:
			s.NoRule++
		case StatusNotExecuted:
			s.NotExecuted++
		case StatusUnsupportedRule:
			s.UnsupportedRule++
		}
	}
	return s
}

func ruleIDSet(tr *techRules) []string {
	if tr == nil {
		return nil
	}
	set := map[string]bool{}
	for id := range tr.supported {
		set[id] = true
	}
	for id := range tr.unsupported {
		set[id] = true
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func anyRuleMatched(ruleIDs map[string]bool, matches map[string][]Match) bool {
	for id := range ruleIDs {
		if len(matches[id]) > 0 {
			return true
		}
	}
	return false
}

func normalizeTechID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func sortedUnique(in []string) []string {
	set := map[string]bool{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			set[s] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
