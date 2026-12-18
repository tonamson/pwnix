package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"rtresearch/internal/owasplab"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestListHumanAndJSON(t *testing.T) {
	code, out, errOut := runCLI("list")
	if code != 0 {
		t.Fatalf("list exit=%d stderr=%s", code, errOut)
	}
	for _, needle := range []string{"A01", "A03", "A10", "juice-shop", "webgoat", "wrongsecrets", "end_to_end_web_validation", "lab-owasp10"} {
		if !strings.Contains(out, needle) {
			t.Errorf("list output missing %q", needle)
		}
	}
	code, out, errOut = runCLI("--list", "--json")
	if code != 0 {
		t.Fatalf("--list --json exit=%d stderr=%s", code, errOut)
	}
	var m owasplab.Map
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("list JSON invalid: %v", err)
	}
	if len(m.Top10) != 10 || len(m.Apps) != 3 || len(m.Chains) == 0 {
		t.Fatalf("unexpected map shape: top10=%d apps=%d chains=%d", len(m.Top10), len(m.Apps), len(m.Chains))
	}
	code2, out2, err2 := runCLI("--json", "list")
	if code2 != 0 || out2 != out {
		t.Errorf("--json list differs: code=%d stderr=%s", code2, err2)
	}
}

func TestCategoryQueries(t *testing.T) {
	code, out, errOut := runCLI("category", "A03")
	if code != 0 {
		t.Fatalf("category A03 exit=%d stderr=%s", code, errOut)
	}
	for _, needle := range []string{"A03:2021 - Injection", "sqlmap (planned)", "payload_lookup (existing)", "Workflow steps", "Expected evidence", "Training capture: mode=full"} {
		if !strings.Contains(out, needle) {
			t.Errorf("category output missing %q", needle)
		}
	}
	code, out, errOut = runCLI("--category", "a10", "--json")
	if code != 0 {
		t.Fatalf("--category a10 --json exit=%d stderr=%s", code, errOut)
	}
	var c owasplab.Category
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		t.Fatalf("category JSON invalid: %v", err)
	}
	if c.ID != "A10" || len(c.Labs) == 0 || len(c.AttckTechniques) == 0 {
		t.Fatalf("unexpected category: %+v", c)
	}
	code, _, errOut = runCLI("category", "A11")
	if code == 0 || !strings.Contains(errOut, "unknown category") {
		t.Errorf("category A11 code=%d stderr=%q", code, errOut)
	}
}

func TestAppAndChainQueries(t *testing.T) {
	code, out, errOut := runCLI("app", "webgoat")
	if code != 0 {
		t.Fatalf("app webgoat exit=%d stderr=%s", code, errOut)
	}
	for _, needle := range []string{"OWASP WebGoat", "lab-webgoat", "http://127.0.0.1:3101/WebGoat/", "/WebGoat/actuator/health", "No default account verified"} {
		if !strings.Contains(out, needle) {
			t.Errorf("app output missing %q", needle)
		}
	}
	code, out, errOut = runCLI("--app", "lab-wrongsecrets", "--json")
	if code != 0 {
		t.Fatalf("--app lab-wrongsecrets --json exit=%d stderr=%s", code, errOut)
	}
	var a owasplab.App
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatalf("app JSON invalid: %v", err)
	}
	if a.Name != "wrongsecrets" || a.Service != "lab-wrongsecrets" {
		t.Fatalf("unexpected app: %+v", a)
	}
	code, out, errOut = runCLI("chain", "end_to_end_web_validation")
	if code != 0 {
		t.Fatalf("chain exit=%d stderr=%s", code, errOut)
	}
	for _, stage := range []string{"[supervisor]", "[planner]", "[worker]", "[tool]", "[poc]", "[verify]", "[report]", "[graph]", "[training]"} {
		if !strings.Contains(out, stage) {
			t.Errorf("chain output missing stage %q", stage)
		}
	}
	code, out, errOut = runCLI("--chain", "scope_approval_negative_tests", "--json")
	if code != 0 {
		t.Fatalf("--chain JSON exit=%d stderr=%s", code, errOut)
	}
	var ch owasplab.Chain
	if err := json.Unmarshal([]byte(out), &ch); err != nil {
		t.Fatalf("chain JSON invalid: %v", err)
	}
	if ch.ID != "scope_approval_negative_tests" || len(ch.Steps) == 0 {
		t.Fatalf("unexpected chain: %+v", ch)
	}
}

func TestBadArgsAndHelp(t *testing.T) {
	bad := [][]string{
		{},
		{"--json"},
		{"bogus"},
		{"category"},
		{"category", "A03", "extra"},
		{"app"},
		{"app", "nope"},
		{"chain", "nope"},
		{"--category"},
		{"--category", "A03", "--list"},
		{"list", "--app", "webgoat"},
		{"--unknown"},
		{"help", "extra"},
		{"--category="},
	}
	for _, args := range bad {
		code, _, errOut := runCLI(args...)
		if code == 0 {
			t.Errorf("args %v unexpectedly succeeded", args)
		}
		if errOut == "" {
			t.Errorf("args %v produced no stderr error", args)
		}
	}
	for _, args := range [][]string{{"--help"}, {"help"}, {"-h"}} {
		code, out, errOut := runCLI(args...)
		if code != 0 || !strings.Contains(out, "Usage: rtlabmap") || errOut != "" {
			t.Errorf("args %v code=%d out=%q stderr=%q", args, code, out, errOut)
		}
	}
}
