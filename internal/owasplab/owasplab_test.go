package owasplab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestEmbeddedMapValidAndComplete(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	cats := Categories()
	if len(cats) != 10 {
		t.Fatalf("len(Categories()) = %d, want 10", len(cats))
	}
	wantIDs := []string{"A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"}
	seen := map[string]bool{}
	for i, c := range cats {
		if c.ID != wantIDs[i] {
			t.Errorf("category[%d].ID = %q, want %q", i, c.ID, wantIDs[i])
		}
		if seen[c.ID] {
			t.Errorf("duplicate category id %q", c.ID)
		}
		seen[c.ID] = true
		if len(c.Labs) == 0 {
			t.Errorf("%s has no lab entry", c.ID)
		}
		if len(c.ExistingTools) == 0 {
			t.Errorf("%s has no existing tools", c.ID)
		}
		if len(c.WorkflowSteps) == 0 || len(c.ExpectedEvidence) == 0 || len(c.AttckTechniques) == 0 {
			t.Errorf("%s missing workflow/evidence/attck fields", c.ID)
		}
		if c.ReportSection == "" || c.Summary == "" || c.Name == "" {
			t.Errorf("%s missing report section/name/summary", c.ID)
		}
		if c.TrainingCapture.Mode != "full" || len(c.TrainingCapture.Signals) == 0 || c.TrainingCapture.Redaction == "" {
			t.Errorf("%s missing/invalid training_capture", c.ID)
		}
		for _, l := range c.Labs {
			if _, ok := FindApp(l.App); !ok {
				t.Errorf("%s lab references unknown app %q", c.ID, l.App)
			}
			if l.Endpoint == "" || l.Challenge == "" || l.Hint == "" {
				t.Errorf("%s lab %+v missing fields", c.ID, l)
			}
		}
		for _, tr := range c.ExistingTools {
			if tr.Status != StatusExisting {
				t.Errorf("%s existing_tools[%s].status = %q", c.ID, tr.Name, tr.Status)
			}
		}
		for _, tr := range c.PlannedTools {
			if tr.Status != StatusPlanned {
				t.Errorf("%s planned_tools[%s].status = %q", c.ID, tr.Name, tr.Status)
			}
			if !strings.HasPrefix(tr.Source, "docs/superpowers/plans/") {
				t.Errorf("%s planned tool %s source = %q, want plan path", c.ID, tr.Name, tr.Source)
			}
		}
		for _, tr := range append(append([]ToolRef{}, c.ExistingTools...), c.PlannedTools...) {
			if tr.Status != StatusExisting && tr.Status != StatusPlanned {
				t.Errorf("unexpected tool status %q", tr.Status)
			}
		}
	}
	if len(seen) != 10 {
		t.Errorf("unique categories = %d, want 10", len(seen))
	}
	apps := Apps()
	if len(apps) != 5 {
		t.Fatalf("len(Apps()) = %d, want 5", len(apps))
	}
	for _, a := range apps {
		// lab-owasp10 apps are strictly digest-pinned; lab-bench apps
		// (DVWA/bWAPP) track :latest and are exempt from the pin.
		if a.Profile != ProfileName && a.Profile != BenchProfileName {
			t.Errorf("app %s profile = %q", a.Name, a.Profile)
		}
		if a.Profile == ProfileName && !strings.Contains(a.Image, "@sha256:") {
			t.Errorf("app %s image not digest-pinned: %q", a.Name, a.Image)
		}
		if !strings.HasPrefix(a.LocalhostURL, "http://127.0.0.1:") {
			t.Errorf("app %s localhost URL not localhost-only: %q", a.Name, a.LocalhostURL)
		}
		if len(a.DefaultAccounts) == 0 {
			t.Errorf("app %s missing default_accounts", a.Name)
		}
	}
}

func TestChainsCoverRequiredStages(t *testing.T) {
	chains := Chains()
	if len(chains) == 0 {
		t.Fatal("no chains")
	}
	var e2e *Chain
	for i := range chains {
		if chains[i].ID == "end_to_end_web_validation" {
			e2e = &chains[i]
			break
		}
	}
	if e2e == nil {
		t.Fatal("missing end_to_end_web_validation chain")
	}
	required := []string{"supervisor", "planner", "worker", "tool", "poc", "verify", "report", "graph", "training"}
	stageSet := map[string]int{}
	for _, s := range e2e.Steps {
		if s.Status != StatusExisting && s.Status != StatusPlanned {
			t.Errorf("step %d status = %q", s.Order, s.Status)
		}
		if s.Action == "" || s.Evidence == "" || s.TrainingCapture == "" || len(s.Tools) == 0 {
			t.Errorf("step %d missing fields", s.Order)
		}
		if _, ok := stageSet[s.Stage]; !ok {
			stageSet[s.Stage] = s.Order
		}
	}
	last := 0
	for _, stage := range required {
		order, ok := stageSet[stage]
		if !ok {
			t.Errorf("missing stage %q", stage)
			continue
		}
		if order <= last {
			t.Errorf("stage %q order %d is not after previous stage order %d", stage, order, last)
		}
		last = order
	}
	// Training chain must include both existing capture primitives and planned export.
	var sawTrainingPlanned bool
	for _, s := range e2e.Steps {
		if s.Stage == "training" && s.Status == StatusPlanned {
			sawTrainingPlanned = true
		}
	}
	if !sawTrainingPlanned {
		t.Error("training stage has no planned export/knowledge step (would overstate readiness)")
	}
}

func TestLookupAndDeepCopyIsolation(t *testing.T) {
	c, ok := FindCategory("a03")
	if !ok || c.ID != "A03" {
		t.Fatalf("Category(a03) = %+v, %v", c, ok)
	}
	c.Labs[0].Challenge = "mutated"
	if got, _ := FindCategory("A03"); got.Labs[0].Challenge == "mutated" {
		t.Error("FindCategory() returned shared slice; mutation leaked into embedded data")
	}
	if _, ok := FindCategory("A11"); ok {
		t.Error("FindCategory(A11) unexpectedly found")
	}
	if _, ok := FindCategory("bogus"); ok {
		t.Error("FindCategory(bogus) unexpectedly found")
	}

	for _, name := range []string{"juice-shop", "lab", "WebGoat", "lab-webgoat", "wrongsecrets", "lab-wrongsecrets"} {
		if _, ok := FindApp(name); !ok {
			t.Errorf("FindApp(%q) not found", name)
		}
	}
	if _, ok := FindApp("nope"); ok {
		t.Error("FindApp(nope) unexpectedly found")
	}
	a, _ := FindApp("webgoat")
	a.DefaultAccounts[0] = "mutated"
	if got, _ := FindApp("webgoat"); got.DefaultAccounts[0] == "mutated" {
		t.Error("FindApp() returned shared slice")
	}

	ch, ok := FindChain("end_to_end_web_validation")
	if !ok || ch.ID == "" {
		t.Fatalf("FindChain lookup failed: %+v", ch)
	}
	ch.Steps[0].Action = "mutated"
	if got, _ := FindChain("end_to_end_web_validation"); got.Steps[0].Action == "mutated" {
		t.Error("FindChain() returned shared slice")
	}
	if _, ok := FindChain("missing_chain"); ok {
		t.Error("FindChain(missing_chain) unexpectedly found")
	}
}

func TestValidateMapRejectsBadMaps(t *testing.T) {
	base := Get()
	cases := []struct {
		name string
		mut  func(*Map)
	}{
		{"unknown category id", func(m *Map) { m.Top10[0].ID = "A11" }},
		{"duplicate category id", func(m *Map) { m.Top10[1].ID = "A01" }},
		{"out of order categories", func(m *Map) { m.Top10[0], m.Top10[1] = m.Top10[1], m.Top10[0] }},
		{"missing category", func(m *Map) { m.Top10 = m.Top10[:9] }},
		{"missing category name", func(m *Map) { m.Top10[0].Name = "" }},
		{"missing category summary", func(m *Map) { m.Top10[0].Summary = " " }},
		{"no labs", func(m *Map) { m.Top10[0].Labs = nil }},
		{"lab missing app", func(m *Map) { m.Top10[0].Labs[0].App = "" }},
		{"lab unknown app", func(m *Map) { m.Top10[0].Labs[0].App = "nope" }},
		{"lab missing endpoint", func(m *Map) { m.Top10[0].Labs[0].Endpoint = "" }},
		{"lab missing challenge", func(m *Map) { m.Top10[0].Labs[0].Challenge = "" }},
		{"lab missing hint", func(m *Map) { m.Top10[0].Labs[0].Hint = "" }},
		{"no existing tools", func(m *Map) { m.Top10[0].ExistingTools = nil }},
		{"nil planned tools", func(m *Map) { m.Top10[0].PlannedTools = nil }},
		{"wrong existing status", func(m *Map) { m.Top10[0].ExistingTools[0].Status = StatusPlanned }},
		{"bad tool status", func(m *Map) { m.Top10[0].ExistingTools[0].Status = "maybe" }},
		{"planned tool without plan source", func(m *Map) {
			m.Top10[0].PlannedTools = []ToolRef{{Name: "future_tool", Status: StatusPlanned, Source: "internal/x.go", Note: "future tool"}}
		}},
		{"existing tool without internal source", func(m *Map) { m.Top10[0].ExistingTools[0].Source = "docs/superpowers/plans/x.md" }},
		{"missing tool note", func(m *Map) { m.Top10[0].ExistingTools[0].Note = "" }},
		{"duplicate tool name", func(m *Map) {
			m.Top10[0].PlannedTools = []ToolRef{{Name: m.Top10[0].ExistingTools[0].Name, Status: StatusPlanned, Source: "docs/superpowers/plans/2026-12-18-pwnix-m8-recon-readiness.md", Note: "duplicate tool"}}
		}},
		{"no workflow steps", func(m *Map) { m.Top10[0].WorkflowSteps = nil }},
		{"empty workflow step", func(m *Map) { m.Top10[0].WorkflowSteps[0] = " " }},
		{"no expected evidence", func(m *Map) { m.Top10[0].ExpectedEvidence = nil }},
		{"missing report section", func(m *Map) { m.Top10[0].ReportSection = "" }},
		{"no attck", func(m *Map) { m.Top10[0].AttckTechniques = nil }},
		{"bad attck id", func(m *Map) { m.Top10[0].AttckTechniques = []string{"1190"} }},
		{"bad capture mode", func(m *Map) { m.Top10[0].TrainingCapture.Mode = "metadata" }},
		{"missing capture signals", func(m *Map) { m.Top10[0].TrainingCapture.Signals = nil }},
		{"missing capture redaction", func(m *Map) { m.Top10[0].TrainingCapture.Redaction = "" }},
		{"missing generated date", func(m *Map) { m.Generated = "" }},
		{"whitespace generated date", func(m *Map) { m.Generated = "   " }},
		{"no apps", func(m *Map) { m.Apps = nil }},
		{"app missing field", func(m *Map) { m.Apps[0].LicenseNote = "" }},
		{"app not digest pinned", func(m *Map) { m.Apps[0].Image = "juice-shop:latest" }},
		{"app docker.io tag not digest pinned", func(m *Map) { m.Apps[0].Image = "docker.io/evil/unpinned:latest" }},
		{"app docker.io no tag not digest pinned", func(m *Map) { m.Apps[0].Image = "docker.io/evil/unpinned" }},
		{"app digest truncated", func(m *Map) { m.Apps[0].Image = "webgoat/webgoat@sha256:abcd" }},
		{"app digest wrong algorithm", func(m *Map) {
			m.Apps[0].Image = "webgoat/webgoat@sha512:" + strings.Repeat("a", 128)
		}},
		{"app public bind", func(m *Map) { m.Apps[0].LocalhostURL = "http://0.0.0.0:3000" }},
		{"app wrong profile", func(m *Map) { m.Apps[0].Profile = "lab" }},
		{"app missing default accounts", func(m *Map) { m.Apps[0].DefaultAccounts = nil }},
		{"duplicate app", func(m *Map) { m.Apps = append(m.Apps, m.Apps[0]) }},
		{"no chains", func(m *Map) { m.Chains = nil }},
		{"duplicate chain id", func(m *Map) { m.Chains = append(m.Chains, m.Chains[0]) }},
		{"chain missing name", func(m *Map) { m.Chains[0].Name = "" }},
		{"chain no steps", func(m *Map) { m.Chains[0].Steps = nil }},
		{"chain bad step status", func(m *Map) { m.Chains[0].Steps[0].Status = "later" }},
		{"chain bad step order", func(m *Map) { m.Chains[0].Steps[1].Order = 1 }},
		{"chain missing tools", func(m *Map) { m.Chains[0].Steps[0].Tools = nil }},
		{"chain missing evidence", func(m *Map) { m.Chains[0].Steps[0].Evidence = "" }},
		{"chain missing training capture", func(m *Map) { m.Chains[0].Steps[0].TrainingCapture = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneMapForTest(base)
			tc.mut(&m)
			if err := ValidateMap(m); err == nil {
				t.Fatalf("ValidateMap accepted invalid map mutation %q", tc.name)
			}
		})
	}
}

func TestValidateMapAcceptsPinnedDockerIOImage(t *testing.T) {
	m := Get()
	m.Apps[0].Image = "docker.io/library/nginx@sha256:" + strings.Repeat("0", 64)
	if err := ValidateMap(m); err != nil {
		t.Fatalf("ValidateMap rejected digest-pinned docker.io image: %v", err)
	}
}

func repoRootForTest(t *testing.T) string {
	t.Helper()
	search := func(start string) string {
		dir, err := filepath.Abs(start)
		if err != nil {
			return ""
		}
		for {
			if info, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && info.Mode().IsRegular() {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				return ""
			}
			dir = parent
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if root := search(wd); root != "" {
			return root
		}
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		if root := search(filepath.Dir(file)); root != "" {
			return root
		}
	}
	t.Fatal("could not locate repo root from test working directory or source path")
	return ""
}

func missingToolSources(root string, cats []Category) []string {
	var missing []string
	for _, c := range cats {
		tools := append(append([]ToolRef{}, c.ExistingTools...), c.PlannedTools...)
		for _, tr := range tools {
			p := filepath.Join(root, filepath.FromSlash(tr.Source))
			info, err := os.Stat(p)
			if err != nil {
				missing = append(missing, fmt.Sprintf("%s tool %q source %q: %v", c.ID, tr.Name, tr.Source, err))
				continue
			}
			if !info.Mode().IsRegular() {
				missing = append(missing, fmt.Sprintf("%s tool %q source %q is not a regular file", c.ID, tr.Name, tr.Source))
			}
		}
	}
	return missing
}

func TestToolSourcesExistInRepo(t *testing.T) {
	root := repoRootForTest(t)
	if missing := missingToolSources(root, Categories()); len(missing) > 0 {
		t.Fatalf("tool sources missing relative to repo root %s:\n%s", root, strings.Join(missing, "\n"))
	}
	mutated := Get()
	mutated.Top10[0].PlannedTools = []ToolRef{{Name: "future_tool", Status: StatusPlanned, Source: "docs/superpowers/plans/2099-01-01-nonexistent-plan.md", Note: "future tool"}}
	if missing := missingToolSources(root, mutated.Top10); len(missing) == 0 {
		t.Error("source existence check accepted a well-formed nonexistent plan path")
	}
}

func cloneMapForTest(m Map) Map {
	raw, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	var out Map
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}

func TestParseRejectsUnknownFieldsAndTrailing(t *testing.T) {
	if _, err := Parse(Data()); err != nil {
		t.Fatalf("Parse(Data()) = %v", err)
	}
	raw := []byte(string(Data())[:len(Data())-1] + `,"unexpected":true}`)
	if _, err := Parse(raw); err == nil {
		t.Error("Parse accepted unknown field")
	}
	if _, err := Parse(append(Data(), []byte(` {}`)...)); err == nil {
		t.Error("Parse accepted trailing JSON")
	}
}

func TestDocsMapJSONMatchesCanonical(t *testing.T) {
	docsPath := filepath.Join("..", "..", "docs", "guides", "owasp-top10-lab.map.json")
	raw, err := os.ReadFile(docsPath)
	if err != nil {
		t.Fatalf("read docs map copy: %v", err)
	}
	docsMap, err := Parse(raw)
	if err != nil {
		t.Fatalf("docs map copy invalid: %v", err)
	}
	canonical, err := Parse(Data())
	if err != nil {
		t.Fatalf("canonical map invalid: %v", err)
	}
	if !reflect.DeepEqual(docsMap, canonical) {
		t.Fatal("docs/guides/owasp-top10-lab.map.json drifted from internal/owasplab/labmap.json; copy the canonical file")
	}
}

func TestDocsGuideCoversMap(t *testing.T) {
	guidePath := filepath.Join("..", "..", "docs", "guides", "owasp-top10-lab.md")
	raw, err := os.ReadFile(guidePath)
	if err != nil {
		t.Fatalf("read guide: %v", err)
	}
	guide := string(raw)
	for _, c := range Categories() {
		if !strings.Contains(guide, c.ID) {
			t.Errorf("guide missing category %s", c.ID)
		}
	}
	for _, a := range Apps() {
		if !strings.Contains(guide, a.Name) || !strings.Contains(guide, a.Service) {
			t.Errorf("guide missing app %s / service %s", a.Name, a.Service)
		}
	}
	for _, needle := range []string{"lab-owasp10", "scripts/owasp-lab.sh", "trace_capture_mode", "rtlabmap", "owasp-top10-lab.map.json", "PWNIX_OWASP_WEBGOAT_IP", "PWNIX_OWASP_WRONGSECRETS_IP"} {
		if !strings.Contains(guide, needle) {
			t.Errorf("guide missing required reference %q", needle)
		}
	}
}

func TestRuntimeLabIPOverrides(t *testing.T) {
	t.Setenv("PWNIX_LAB_IP", "172.36.240.10")
	t.Setenv("PWNIX_OWASP_WEBGOAT_IP", "172.36.240.11")
	t.Setenv("PWNIX_OWASP_WRONGSECRETS_IP", "172.36.240.12")
	apps := Apps()
	want := map[string]string{
		"juice-shop":   "http://172.36.240.10:3000",
		"webgoat":      "http://172.36.240.11:8080/WebGoat/",
		"wrongsecrets": "http://172.36.240.12:8080/",
	}
	for _, a := range apps {
		// Only the lab-owasp10 apps take PWNIX_LAB_* IP overrides; bench apps
		// (DVWA/bWAPP) keep their fixed IPs and are not asserted here.
		if w, ok := want[a.Name]; ok && w != a.InternalURL {
			t.Errorf("%s internal_url=%q want %q", a.Name, a.InternalURL, w)
		}
	}
	if got, ok := FindApp("lab-webgoat"); !ok || got.InternalURL != want["webgoat"] {
		t.Fatalf("FindApp override failed: %+v ok=%v", got, ok)
	}
	q, err := QueryMap(Query{Mode: "app", Value: "juice-shop"})
	if err != nil {
		t.Fatal(err)
	}
	if got := q.(App).InternalURL; got != want["juice-shop"] {
		t.Fatalf("QueryMap override=%q", got)
	}
}
