package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"pwnix/internal/owasplab"
)

const cliHelperArgsEnv = "RTLABMAP_CLI_HELPER_ARGS"

// TestCLIHelperProcess is not a regular test: when cliHelperArgsEnv holds a
// JSON args array it runs the CLI and exits with its exact status so the parent
// test can observe process exit code 2 without `go run` wrapping failures as 1.
func TestCLIHelperProcess(t *testing.T) {
	raw, ok := os.LookupEnv(cliHelperArgsEnv)
	if !ok {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		fmt.Fprintf(os.Stderr, "decode helper args: %v\n", err)
		os.Exit(1)
	}
	os.Exit(run(args, os.Stdout, os.Stderr))
}

func runCLIProcess(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args %v: %v", args, err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCLIHelperProcess$")
	cmd.Env = append(os.Environ(), cliHelperArgsEnv+"="+string(raw))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run helper for args %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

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
	if len(m.Top10) != 10 || len(m.Chains) == 0 {
		t.Fatalf("unexpected map shape: top10=%d apps=%d chains=%d", len(m.Top10), len(m.Apps), len(m.Chains))
	}
	// The map carries every benchmarked lab (the three OWASP labs plus the
	// opt-in lab-bench targets), so assert the required three are present
	// instead of pinning the app count to the original trio.
	apps := map[string]bool{}
	for _, a := range m.Apps {
		apps[a.Name] = true
	}
	for _, want := range []string{"juice-shop", "webgoat", "wrongsecrets"} {
		if !apps[want] {
			t.Errorf("map missing app %q (have %v)", want, apps)
		}
	}
	if len(m.Apps) < 3 {
		t.Fatalf("map must carry at least the three OWASP labs, got %d", len(m.Apps))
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
	for _, needle := range []string{"A03:2021 - Injection", "sqlmap (existing)", "payload_lookup (existing)", "Workflow steps", "Expected evidence", "Training capture: mode=full"} {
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

func TestCLIProcessExitCodes(t *testing.T) {
	bad := [][]string{
		{},
		{"--json"},
		{"bogus"},
		{"category"},
		{"category", "A03", "extra"},
		{"category", "A11"},
		{"app"},
		{"app", "nope"},
		{"chain", "nope"},
		{"--category"},
		{"--category", "A03", "--list"},
		{"--category", "A11"},
		{"list", "--app", "webgoat"},
		{"--unknown"},
		{"help", "extra"},
		{"--category="},
	}
	for _, args := range bad {
		code, out, errOut := runCLIProcess(t, args...)
		if code != 2 {
			t.Errorf("args %v process exit = %d, want 2 (stderr=%q)", args, code, errOut)
		}
		if errOut == "" {
			t.Errorf("args %v produced no stderr error", args)
		}
		if out != "" {
			t.Errorf("args %v wrote to stdout on error: %q", args, out)
		}
	}
	for _, args := range [][]string{{"list"}, {"--list", "--json"}, {"category", "a03"}, {"app", "webgoat"}, {"help"}} {
		code, _, errOut := runCLIProcess(t, args...)
		if code != 0 {
			t.Errorf("args %v process exit = %d, want 0 (stderr=%q)", args, code, errOut)
		}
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
