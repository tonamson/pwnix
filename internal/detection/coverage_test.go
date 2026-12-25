package detection

import (
	"encoding/json"
	"testing"
	"time"

	"pwnix/internal/research"
)

func ruleFor(t *testing.T, id, tech string, supported bool) Rule {
	t.Helper()
	cond := "selection"
	sel := "    CommandLine|contains: 'x'\n"
	if !supported {
		// |base64offset is not in the supported modifier set → unsupported.
		sel = "    CommandLine|base64offset|contains: 'x'\n"
	}
	yaml := "title: r" + id + "\nid: " + id + "\nlevel: low\n" +
		"logsource:\n  product: windows\ndetection:\n  selection:\n" + sel +
		"  condition: " + cond + "\ntags:\n  - attack." + tech + "\n"
	r, err := ParseSigma([]byte(yaml))
	if err != nil {
		t.Fatalf("ParseSigma(%s): %v", id, err)
	}
	return r
}

func TestCoverageReportStatuses(t *testing.T) {
	rules := []Rule{
		ruleFor(t, "aaaaaaaa-0000-0000-0000-000000000001", "t1059.001", true), // detected
		ruleFor(t, "aaaaaaaa-0000-0000-0000-000000000002", "t1003", true),     // missed
		ruleFor(t, "aaaaaaaa-0000-0000-0000-000000000003", "t1218", false),    // unsupported only
	}
	executed := []ExecutedTechnique{
		{TechniqueID: "T1059.001", Tactic: "execution", Executed: true, TelemetrySources: []string{"winlog"}},
		{TechniqueID: "T1003", Tactic: "credential-access", Executed: true, TelemetrySources: []string{"winlog"}},
		{TechniqueID: "T1218", Tactic: "defense-evasion", Executed: true},
		{TechniqueID: "T1555", Tactic: "credential-access", Executed: true}, // no rule
		{TechniqueID: "T1486", Tactic: "impact", Executed: false, SkipReason: "no atomic"},
	}
	matches := map[string][]Match{
		"aaaaaaaa-0000-0000-0000-000000000001": {{RuleID: "aaaaaaaa-0000-0000-0000-000000000001", EventIndex: 0}},
	}

	r := BuildCoverageReport(executed, rules, matches)
	if len(r.Techniques) != 5 {
		t.Fatalf("want 5 techniques, got %d", len(r.Techniques))
	}
	want := map[string]struct {
		status   string
		detected bool
	}{
		"T1059.001": {StatusDetected, true},
		"T1003":     {StatusMissed, false},
		"T1218":     {StatusUnsupportedRule, false},
		"T1555":     {StatusNoRule, false},
		"T1486":     {StatusNotExecuted, false},
	}
	for _, tc := range r.Techniques {
		w, ok := want[tc.TechniqueID]
		if !ok {
			t.Fatalf("unexpected technique %q", tc.TechniqueID)
		}
		if tc.Status != w.status || tc.Detected != w.detected {
			t.Fatalf("%s: status=%q detected=%v, want %q/%v", tc.TechniqueID, tc.Status, tc.Detected, w.status, w.detected)
		}
	}
	if r.Summary.TotalTechniques != 5 || r.Summary.Detected != 1 || r.Summary.Missed != 1 ||
		r.Summary.NoRule != 1 || r.Summary.NotExecuted != 1 || r.Summary.UnsupportedRule != 1 {
		t.Fatalf("summary wrong: %+v", r.Summary)
	}

	m := ComputeMetrics(r, rules, matches, research.BenchmarkMetrics{Fixture: "cov", Status: "ok"})
	if m.TechniquesRequested != 5 || m.TechniquesExecuted != 4 {
		t.Fatalf("metrics counts wrong: %+v", m)
	}
	if m.RulesLoaded != 2 || m.RulesUnsupported != 1 || m.RulesMatched != 1 {
		t.Fatalf("rule metrics wrong: loaded=%d unsupported=%d matched=%d", m.RulesLoaded, m.RulesUnsupported, m.RulesMatched)
	}
	if m.DetectionRate != 0.5 {
		t.Fatalf("detection rate want 0.5, got %v", m.DetectionRate)
	}
	if m.UnsupportedRule != 1 {
		t.Fatalf("metrics unsupported-rule want 1, got %d", m.UnsupportedRule)
	}
	// The status breakdown must reconcile to the requested total.
	if m.Detected+m.Missed+m.NoRule+m.NotExecuted+m.UnsupportedRule != m.TechniquesRequested {
		t.Fatalf("metric status breakdown does not sum to requested: %+v", m)
	}
	if m.Fixture != "cov" {
		t.Fatalf("benchmark base not embedded: %+v", m.BenchmarkMetrics)
	}
}

func TestCoverageNoDetectionWithoutMatch(t *testing.T) {
	rules := []Rule{ruleFor(t, "bbbbbbbb-0000-0000-0000-000000000001", "t1059", true)}
	executed := []ExecutedTechnique{{TechniqueID: "T1059", Executed: true}}
	r := BuildCoverageReport(executed, rules, map[string][]Match{})
	if r.Techniques[0].Detected || r.Techniques[0].Status != StatusMissed {
		t.Fatalf("no match must not be detected: %+v", r.Techniques[0])
	}
}

func TestCoverageNavigatorDeterministicExecutedOnly(t *testing.T) {
	r := CoverageReport{
		GeneratedAt:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		EngagementID: "eng-1",
		RunID:        "run-1",
		Techniques: []TechniqueCoverage{
			{TechniqueID: "T1003", Tactic: "credential-access", Executed: true, Detected: true, Status: StatusDetected, RuleIDs: []string{"r1"}},
			{TechniqueID: "T1059.001", Tactic: "execution", Executed: true, Status: StatusMissed},
			{TechniqueID: "T1486", Tactic: "impact", Executed: false, Status: StatusNotExecuted},
		},
	}
	b1, err := BuildCoverageNavigator(r)
	if err != nil {
		t.Fatalf("BuildCoverageNavigator: %v", err)
	}
	b2, _ := BuildCoverageNavigator(r)
	if string(b1) != string(b2) {
		t.Fatalf("navigator output not deterministic")
	}

	var layer struct {
		Techniques []struct {
			TechniqueID string `json:"techniqueID"`
			Score       int    `json:"score"`
		} `json:"techniques"`
	}
	if err := json.Unmarshal(b1, &layer); err != nil {
		t.Fatalf("navigator json invalid: %v", err)
	}
	scores := map[string]int{}
	for _, tech := range layer.Techniques {
		scores[tech.TechniqueID] = tech.Score
	}
	if _, present := scores["T1486"]; present {
		t.Fatalf("not-executed technique must be excluded from navigator")
	}
	if scores["T1003"] != 100 {
		t.Fatalf("detected technique must score 100, got %d", scores["T1003"])
	}
	if scores["T1059.001"] != 50 {
		t.Fatalf("missed technique must score 50, got %d", scores["T1059.001"])
	}
}
