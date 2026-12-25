package detection

import (
	"errors"
	"strings"
	"testing"
)

func mustRule(t *testing.T, yaml string) Rule {
	t.Helper()
	r, err := ParseSigma([]byte(yaml))
	if err != nil {
		t.Fatalf("ParseSigma: %v", err)
	}
	return r
}

const psRule = `title: PowerShell Download Cradle
id: 11111111-1111-1111-1111-111111111111
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - 'downloadstring'
      - 'iex'
  condition: selection
tags:
  - attack.t1059.001
`

func TestSigmaMatcherPositiveAndNegative(t *testing.T) {
	r := mustRule(t, psRule)
	m := &Matcher{}
	events := []Event{
		{Fields: map[string]string{"Image": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "CommandLine": "powershell -nop iex (New-Object Net.WebClient)"}},
		{Fields: map[string]string{"Image": `C:\Windows\System32\cmd.exe`, "CommandLine": "iex whatever"}},
		{Fields: map[string]string{"Image": `C:\Windows\powershell.exe`, "CommandLine": "Get-ChildItem"}},
	}
	matches, err := m.Match(r, events)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("want 1 match, got %d: %+v", len(matches), matches)
	}
	got := matches[0]
	if got.EventIndex != 0 {
		t.Fatalf("want event index 0, got %d", got.EventIndex)
	}
	if got.TechniqueID != "T1059.001" {
		t.Fatalf("want technique T1059.001, got %q", got.TechniqueID)
	}
	if got.RuleID != r.ID {
		t.Fatalf("want rule id %q, got %q", r.ID, got.RuleID)
	}
	if got.Fields["Image"] == "" || got.Fields["CommandLine"] == "" {
		t.Fatalf("want referenced fields captured, got %+v", got.Fields)
	}
}

func TestSigmaMatcherModifiers(t *testing.T) {
	cases := []struct {
		name  string
		field string
		value string
		event string
		want  bool
	}{
		{"startswith", "CommandLine|startswith", "net ", "net user add", true},
		{"startswith-miss", "CommandLine|startswith", "net ", "run net user", false},
		{"endswith", "Image|endswith", `\svchost.exe`, `C:\x\svchost.exe`, true},
		{"contains-ci", "CommandLine|contains", "MIMIKATZ", "run mimikatz now", true},
		{"equals", "EventID", "4688", "4688", true},
		{"equals-miss", "EventID", "4688", "4689", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "title: t\nid: 22222222-2222-2222-2222-222222222222\nlevel: low\n" +
				"logsource:\n  product: windows\ndetection:\n  selection:\n    " +
				tc.field + ": '" + tc.value + "'\n  condition: selection\ntags:\n  - attack.t1059\n"
			r := mustRule(t, yaml)
			field := strings.Split(tc.field, "|")[0]
			m := &Matcher{}
			matches, err := m.Match(r, []Event{{Fields: map[string]string{field: tc.event}}})
			if err != nil {
				t.Fatalf("Match: %v", err)
			}
			if got := len(matches) == 1; got != tc.want {
				t.Fatalf("want match=%v, got %d matches", tc.want, len(matches))
			}
		})
	}
}

func TestSigmaMatcherRegexModifier(t *testing.T) {
	yaml := "title: re\nid: 33333333-3333-3333-3333-333333333333\nlevel: low\n" +
		"logsource:\n  product: linux\ndetection:\n  selection:\n    CommandLine|re: 'curl\\s+-s\\s+http'\n" +
		"  condition: selection\ntags:\n  - attack.t1105\n"
	r := mustRule(t, yaml)
	m := &Matcher{}
	matches, err := m.Match(r, []Event{
		{Fields: map[string]string{"CommandLine": "curl -s http://x/y"}},
		{Fields: map[string]string{"CommandLine": "curl https://x"}},
	})
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if len(matches) != 1 || matches[0].EventIndex != 0 {
		t.Fatalf("regex matcher wrong: %+v", matches)
	}
}

func TestSigmaMatcherConditions(t *testing.T) {
	yaml := "title: cond\nid: 44444444-4444-4444-4444-444444444444\nlevel: low\n" +
		"logsource:\n  product: windows\ndetection:\n" +
		"  selection_img:\n    Image|endswith: '\\rundll32.exe'\n" +
		"  selection_cmd:\n    CommandLine|contains: 'javascript:'\n" +
		"  filter:\n    User|contains: 'SYSTEM'\n" +
		"  condition: (selection_img and selection_cmd) and not filter\ntags:\n  - attack.t1218.011\n"
	r := mustRule(t, yaml)
	m := &Matcher{}
	events := []Event{
		{Fields: map[string]string{"Image": `C:\x\rundll32.exe`, "CommandLine": "rundll32 javascript:alert", "User": "alice"}},
		{Fields: map[string]string{"Image": `C:\x\rundll32.exe`, "CommandLine": "rundll32 javascript:alert", "User": "NT AUTHORITY\\SYSTEM"}},
		{Fields: map[string]string{"Image": `C:\x\rundll32.exe`, "CommandLine": "rundll32 normal"}},
	}
	matches, err := m.Match(r, events)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if len(matches) != 1 || matches[0].EventIndex != 0 {
		t.Fatalf("condition eval wrong: %+v", matches)
	}
}

func TestSigmaMatcherQuantifiers(t *testing.T) {
	yaml := "title: quant\nid: 55555555-5555-5555-5555-555555555555\nlevel: low\n" +
		"logsource:\n  product: windows\ndetection:\n" +
		"  selection_a:\n    CommandLine|contains: 'whoami'\n" +
		"  selection_b:\n    CommandLine|contains: 'net group'\n" +
		"  condition: 1 of selection_*\ntags:\n  - attack.t1033\n"
	r := mustRule(t, yaml)
	m := &Matcher{}
	matches, err := m.Match(r, []Event{
		{Fields: map[string]string{"CommandLine": "whoami /all"}},
		{Fields: map[string]string{"CommandLine": "dir"}},
	})
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if len(matches) != 1 || matches[0].EventIndex != 0 {
		t.Fatalf("`1 of selection_*` wrong: %+v", matches)
	}

	yamlAll := strings.Replace(yaml, "condition: 1 of selection_*", "condition: all of them", 1)
	rAll := mustRule(t, yamlAll)
	matchesAll, err := (&Matcher{}).Match(rAll, []Event{
		{Fields: map[string]string{"CommandLine": "whoami && net group /domain"}},
		{Fields: map[string]string{"CommandLine": "whoami only"}},
	})
	if err != nil {
		t.Fatalf("Match all: %v", err)
	}
	if len(matchesAll) != 1 || matchesAll[0].EventIndex != 0 {
		t.Fatalf("`all of them` wrong: %+v", matchesAll)
	}
}

func TestSigmaMatcherExistsModifier(t *testing.T) {
	yaml := "title: exists\nid: 66666666-6666-6666-6666-666666666666\nlevel: low\n" +
		"logsource:\n  product: windows\ndetection:\n  selection:\n    ParentImage|exists: true\n" +
		"  condition: selection\ntags:\n  - attack.t1059\n"
	r := mustRule(t, yaml)
	m := &Matcher{}
	matches, err := m.Match(r, []Event{
		{Fields: map[string]string{"ParentImage": `C:\x\explorer.exe`}},
		{Fields: map[string]string{"Image": `C:\x\cmd.exe`}},
	})
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if len(matches) != 1 || matches[0].EventIndex != 0 {
		t.Fatalf("exists modifier wrong: %+v", matches)
	}
}

func TestSigmaMatcherUnsupported(t *testing.T) {
	// Unknown selection referenced in condition.
	yaml := "title: bad\nid: 77777777-7777-7777-7777-777777777777\nlevel: low\n" +
		"logsource:\n  product: windows\ndetection:\n  selection:\n    EventID: '1'\n" +
		"  condition: selection and nope\ntags:\n  - attack.t1059\n"
	r := mustRule(t, yaml)
	_, err := (&Matcher{}).Match(r, []Event{{Fields: map[string]string{"EventID": "1"}}})
	if !errors.Is(err, ErrUnsupportedSigma) {
		t.Fatalf("want ErrUnsupportedSigma for unknown selection, got %v", err)
	}
}

// FuzzSigmaMatcher asserts the bounded condition parser and selection evaluator
// never panic on an adversarial condition string: it must always return cleanly
// (a match result or an error), never crash. The seed corpus also runs under a
// normal `go test`, so CI exercises these inputs without -fuzz.
func FuzzSigmaMatcher(f *testing.F) {
	seeds := []string{
		"selection",
		"selection and filter",
		"selection or filter",
		"not selection",
		"not (selection or filter)",
		"1 of them",
		"all of them",
		"1 of selection_*",
		"all of selection_*",
		"((((",
		"))))",
		"1 of",
		"all of",
		"selection and and filter",
		"them of 1",
		"of them all",
		"1 1 1 of them",
		"selection )",
		"( selection",
		"and or not",
		"",
		"   ",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cond string) {
		rule := Rule{
			ID:        "fuzz-rule",
			Title:     "fuzz",
			Level:     "low",
			LogSource: map[string]any{"product": "windows"},
			Detection: map[string]any{
				"selection":   map[string]any{"CommandLine|contains": "x"},
				"filter":      map[string]any{"User|contains": "y"},
				"selection_a": map[string]any{"Image|endswith": "z"},
				"condition":   cond,
			},
			Tags: []string{"attack.t1059"},
		}
		events := []Event{
			{Fields: map[string]string{"CommandLine": "run x", "User": "y", "Image": "a\\z"}},
			{Fields: map[string]string{}},
		}
		// Must never panic; any error is acceptable.
		_, _ = (&Matcher{}).Match(rule, events)
	})
}

func TestSigmaMatcherNastyConditionsNoPanic(t *testing.T) {
	bodies := []string{
		"condition: (((selection",
		"condition: selection and and selection",
		"condition: 1 of",
		"condition: all of nothing_*",
		"condition: ) selection (",
	}
	for _, c := range bodies {
		yaml := "title: nasty\nid: 88888888-8888-8888-8888-888888888888\nlevel: low\n" +
			"logsource:\n  product: windows\ndetection:\n  selection:\n    EventID: '1'\n  " + c + "\ntags:\n  - attack.t1059\n"
		r, perr := ParseSigma([]byte(yaml))
		if perr != nil {
			continue // rejected at parse is acceptable
		}
		// Must return an error, never panic, never a bogus match.
		if _, err := (&Matcher{}).Match(r, []Event{{Fields: map[string]string{"EventID": "1"}}}); err == nil {
			t.Fatalf("nasty condition %q unexpectedly matched cleanly", c)
		}
	}
}
