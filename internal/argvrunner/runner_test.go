package argvrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	base := filepath.Base(os.Args[0])
	if strings.HasPrefix(base, "fakecmd") {
		os.Exit(fakeMain(os.Args[1:]))
	}
	if base == "sh" || base == "bash" {
		_ = os.WriteFile(".shell-invoked", []byte("shell"), 0o600)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeMain(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "printargs":
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(args[1:]); err != nil {
			return 1
		}
		return 0
	case "printenv":
		env := os.Environ()
		sort.Strings(env)
		for _, e := range env {
			fmt.Fprintln(os.Stdout, e)
		}
		return 0
	case "printcwd":
		wd, err := os.Getwd()
		if err != nil {
			return 1
		}
		fmt.Fprintln(os.Stdout, wd)
		return 0
	case "cat":
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			return 1
		}
		return 0
	case "writeout":
		n, _ := strconv.Atoi(args[1])
		return writeN(os.Stdout, 'A', n)
	case "writeerr":
		n, _ := strconv.Atoi(args[1])
		return writeN(os.Stderr, 'B', n)
	case "exit":
		n, _ := strconv.Atoi(args[1])
		return n
	case "sleep":
		ms, _ := strconv.Atoi(args[1])
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return 0
	case "sleepchild":
		pidfile := args[1]
		ms := args[2]
		exe, err := os.Executable()
		if err != nil {
			return 1
		}
		cmd := exec.Command(exe, "sleep", ms)
		cmd.Args[0] = "fakecmd"
		if err := cmd.Start(); err != nil {
			return 1
		}
		if err := os.WriteFile(pidfile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
			_ = cmd.Process.Kill()
			return 1
		}
		_ = cmd.Wait()
		return 0
	case "marker":
		if err := os.WriteFile(args[1], []byte("executed"), 0o600); err != nil {
			return 1
		}
		return 0
	}
	return 2
}

func writeN(w io.Writer, b byte, n int) int {
	buf := bytes.Repeat([]byte{b}, 4096)
	for n > 0 {
		chunk := len(buf)
		if chunk > n {
			chunk = n
		}
		if _, err := w.Write(buf[:chunk]); err != nil {
			return 1
		}
		n -= chunk
	}
	return 0
}

// JSON schema mirrors the canonical argvgate Plan wire format.
type testEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type testRedirect struct {
	Fd     int    `json:"fd"`
	Op     string `json:"op"`
	Target string `json:"target"`
}

type testCmdSeg struct {
	Argv      []string       `json:"argv"`
	Env       []testEnv      `json:"env"`
	Redirects []testRedirect `json:"redirects"`
}

type testCmd struct {
	Kind      string         `json:"kind"`
	Segments  []testCmdSeg   `json:"segments"`
	Ops       []string       `json:"ops"`
	Redirects []testRedirect `json:"redirects"`
}

type testPlanSegment struct {
	Index              int            `json:"index"`
	Name               string         `json:"name"`
	Executable         string         `json:"executable"`
	Argv               []string       `json:"argv"`
	Env                []testEnv      `json:"env"`
	Redirects          []testRedirect `json:"redirects"`
	Targets            []string       `json:"targets"`
	NetworkMode        string         `json:"network_mode"`
	Risk               string         `json:"risk"`
	ApprovalClass      string         `json:"approval_class"`
	RequiresApproval   bool           `json:"requires_approval"`
	RequiresCredential bool           `json:"requires_credential"`
	OutputParser       string         `json:"output_parser"`
	Classification     string         `json:"classification,omitempty"`
}

type testGateway struct {
	Target    string   `json:"target"`
	Ports     []int    `json:"ports"`
	Protocols []string `json:"protocols"`
}

type testScopeCheck struct {
	Target          string `json:"target"`
	Allowed         bool   `json:"allowed"`
	MatchedRuleID   string `json:"matched_rule_id,omitempty"`
	MatchedRuleKind string `json:"matched_rule_kind,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type testInputArtifact struct {
	ID     string `json:"artifact_id"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type testPlan struct {
	SchemaVersion    int                `json:"schema_version"`
	Tool             string             `json:"tool"`
	Command          testCmd            `json:"command"`
	Segments         []testPlanSegment  `json:"segments"`
	Targets          []string           `json:"targets"`
	NetworkMode      string             `json:"network_mode"`
	Gateway          *testGateway       `json:"gateway,omitempty"`
	TimeoutSeconds   int                `json:"timeout_seconds"`
	Image            string             `json:"image"`
	Risk             string             `json:"risk"`
	ApprovalClass    string             `json:"approval_class"`
	RequiresApproval bool               `json:"requires_approval"`
	Redirects        []testRedirect     `json:"redirects"`
	ScopeCheck       []testScopeCheck   `json:"scope_check"`
	ScopeRulesSHA256 string             `json:"scope_rules_sha256"`
	RateRulesSHA256  string             `json:"rate_rules_sha256"`
	OutputParser     string             `json:"output_parser"`
	InputArtifact    *testInputArtifact `json:"input_artifact,omitempty"`
}

type segSpec struct {
	name     string
	exec     string
	argv     []string
	env      []testEnv
	redirect *testRedirect
	network  string
}

func testHashHex() string { return strings.Repeat("a", 64) }

func buildPlan(t *testing.T, network string, timeout int, segs []segSpec, ops []string) testPlan {
	t.Helper()
	if network == "" {
		network = "offline"
	}
	if timeout == 0 {
		timeout = 5
	}
	cmdSegs := make([]testCmdSeg, 0, len(segs))
	planSegs := make([]testPlanSegment, 0, len(segs))
	allRedirects := []testRedirect{}
	for i, s := range segs {
		env := s.env
		if env == nil {
			env = []testEnv{}
		}
		redirects := []testRedirect{}
		if s.redirect != nil {
			redirects = append(redirects, *s.redirect)
			allRedirects = append(allRedirects, *s.redirect)
		}
		argv := s.argv
		cmdSegs = append(cmdSegs, testCmdSeg{Argv: argv, Env: env, Redirects: redirects})
		segNet := s.network
		if segNet == "" {
			segNet = network
		}
		planSegs = append(planSegs, testPlanSegment{
			Index:            i,
			Name:             s.name,
			Executable:       s.exec,
			Argv:             argv,
			Env:              env,
			Redirects:        redirects,
			Targets:          []string{},
			NetworkMode:      segNet,
			Risk:             "medium",
			ApprovalClass:    "recon",
			RequiresApproval: true,
			OutputParser:     "text",
		})
	}
	kind := "simple"
	if len(segs) > 1 {
		kind = "pipeline"
		for _, op := range ops {
			if op != "|" {
				kind = "sequence"
				break
			}
		}
	}
	if ops == nil {
		ops = []string{}
	}
	return testPlan{
		SchemaVersion: 1,
		Tool:          "gated_bash",
		Command: testCmd{
			Kind:      kind,
			Segments:  cmdSegs,
			Ops:       ops,
			Redirects: allRedirects,
		},
		Segments:         planSegs,
		Targets:          []string{},
		NetworkMode:      network,
		TimeoutSeconds:   timeout,
		Image:            "pwnix-sandbox-web:local",
		Risk:             "medium",
		ApprovalClass:    "recon",
		RequiresApproval: true,
		Redirects:        allRedirects,
		ScopeCheck:       []testScopeCheck{},
		ScopeRulesSHA256: testHashHex(),
		RateRulesSHA256:  strings.Repeat("b", 64),
		OutputParser:     "text",
	}
}

func simplePlan(t *testing.T, binDir, workDir string, argv ...string) testPlan {
	t.Helper()
	if len(argv) == 0 {
		argv = []string{"fakecmd", "printargs", "ok"}
	}
	return buildPlan(t, "offline", 5, []segSpec{{
		name: "fakecmd",
		exec: filepath.Join(binDir, "fakecmd"),
		argv: argv,
	}}, nil)
}

func installFake(t *testing.T, names ...string) (binDir string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	binDir = t.TempDir()
	if len(names) == 0 {
		names = []string{"fakecmd"}
	}
	for _, name := range names {
		if err := os.Symlink(exe, filepath.Join(binDir, name)); err != nil {
			t.Fatalf("symlink fake %s: %v", name, err)
		}
	}
	return binDir
}

func defaultOptions(t *testing.T, binDir string) *Options {
	t.Helper()
	return &Options{
		WorkDir:         t.TempDir(),
		OutDir:          filepath.Join(t.TempDir(), "out"),
		PathDirs:        []string{binDir},
		AllowedCommands: []string{"fakecmd"},
	}
}

func marshalPlan(t *testing.T, p testPlan) []byte {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal plan: %v", err)
	}
	return data
}

func writePlanBytes(t *testing.T, data []byte) (path, expected string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, data, 0o444); err != nil {
		t.Fatalf("write plan: %v", err)
	}
	sum := sha256.Sum256(data)
	return path, "sha256:" + hex.EncodeToString(sum[:])
}

func runPlan(t *testing.T, p testPlan, opts *Options) (code int, stdout, stderr string) {
	t.Helper()
	data := marshalPlan(t, p)
	path, expected := writePlanBytes(t, data)
	return runPlanFile(context.Background(), path, expected, opts)
}

func runPlanFile(ctx context.Context, path, expected string, opts *Options) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	code = RunFile(ctx, path, expected, &outBuf, &errBuf, opts)
	return code, outBuf.String(), errBuf.String()
}

func TestRunnerSimpleLiteralArgsNoShell(t *testing.T) {
	binDir := installFake(t, "fakecmd", "sh", "bash")
	opts := defaultOptions(t, binDir)
	literalArgs := []string{
		"printargs",
		"a b",
		"; id",
		"| id",
		"$(id)",
		"`id`",
		"&& id",
		"|| id",
		"${IFS}",
		"$IFS",
		"sh -c id",
		"x > /etc/passwd",
		"%0a",
		"back\\slash \"quote\" 'single'",
	}
	argv := append([]string{"fakecmd"}, literalArgs...)
	p := simplePlan(t, binDir, opts.WorkDir, argv...)
	code, stdout, stderr := runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var got []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &got); err != nil {
		t.Fatalf("unmarshal stdout %q: %v", stdout, err)
	}
	want := literalArgs[1:]
	if len(got) != len(want) {
		t.Fatalf("got %d args %q want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("arg %d = %q want %q", i, got[i], want[i])
		}
	}
	if _, err := os.Stat(filepath.Join(opts.WorkDir, ".shell-invoked")); !os.IsNotExist(err) {
		t.Fatalf("shell marker exists or stat error: %v", err)
	}
}

func TestRunnerCwdAndStdinDevNull(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printcwd")
	code, stdout, stderr := runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	// macOS puts the temp dir under /var, which is a symlink to /private/var,
	// so the child's getcwd() reports the resolved path. Compare resolved forms.
	wantCwd := opts.WorkDir
	if resolved, err := filepath.EvalSymlinks(wantCwd); err == nil {
		wantCwd = resolved
	}
	if strings.TrimSpace(stdout) != wantCwd {
		t.Fatalf("cwd=%q want %q", strings.TrimSpace(stdout), wantCwd)
	}
	p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "cat")
	code, stdout, stderr = runPlan(t, p, opts)
	if code != 0 || stdout != "" {
		t.Fatalf("cat /dev/null code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunnerSequenceShortCircuitAndStatus(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	marker := filepath.Join(opts.WorkDir, "should-not-exist")

	cases := []struct {
		name       string
		segs       []segSpec
		ops        []string
		wantCode   int
		wantStdout string
	}{
		{
			name: "and runs on zero",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "0"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "printargs", "yes"}},
			},
			ops:        []string{"&&"},
			wantCode:   0,
			wantStdout: "[\"yes\"]\n",
		},
		{
			name: "and skips on nonzero",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "1"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "marker", marker}},
			},
			ops:      []string{"&&"},
			wantCode: 1,
		},
		{
			name: "or runs on nonzero",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "1"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "printargs", "fallback"}},
			},
			ops:        []string{"||"},
			wantCode:   0,
			wantStdout: "[\"fallback\"]\n",
		},
		{
			name: "or skips on zero",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "0"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "marker", marker}},
			},
			ops:      []string{"||"},
			wantCode: 0,
		},
		{
			name: "seq always continues",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "2"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "printargs", "after"}},
			},
			ops:        []string{";"},
			wantCode:   0,
			wantStdout: "[\"after\"]\n",
		},
		{
			name: "seq returns last status",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "2"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "3"}},
			},
			ops:      []string{";"},
			wantCode: 3,
		},
		{
			name: "and or chain",
			segs: []segSpec{
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "1"}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "marker", marker}},
				{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "printargs", "yes"}},
			},
			ops:        []string{"&&", "||"},
			wantCode:   0,
			wantStdout: "[\"yes\"]\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := buildPlan(t, "offline", 5, tc.segs, tc.ops)
			code, stdout, stderr := runPlan(t, p, opts)
			if code != tc.wantCode {
				t.Fatalf("code=%d want %d stderr=%q", code, tc.wantCode, stderr)
			}
			if stdout != tc.wantStdout {
				t.Fatalf("stdout=%q want %q", stdout, tc.wantStdout)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("short-circuited command executed: %v", err)
			}
		})
	}
}

func TestRunnerPipelineDataFlowAndStatus(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	p := buildPlan(t, "offline", 5, []segSpec{
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "writeout", "5"}},
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "cat"}},
	}, []string{"|"})
	code, stdout, stderr := runPlan(t, p, opts)
	if code != 0 || stdout != "AAAAA" {
		t.Fatalf("pipeline code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	p = buildPlan(t, "offline", 5, []segSpec{
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "7"}},
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "cat"}},
	}, []string{"|"})
	code, _, stderr = runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("pipeline last status should be 0, got %d stderr=%q", code, stderr)
	}

	p = buildPlan(t, "offline", 5, []segSpec{
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "writeout", "1"}},
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "3"}},
	}, []string{"|"})
	code, _, stderr = runPlan(t, p, opts)
	if code != 3 {
		t.Fatalf("pipeline last exit=3 got %d stderr=%q", code, stderr)
	}
}

func TestRunnerRedirectCreateAppendDevNull(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := "/work/out/body.txt"
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printargs", "first")
	p.Command.Segments[0].Redirects = []testRedirect{{Fd: 1, Op: ">", Target: target}}
	p.Segments[0].Redirects = p.Command.Segments[0].Redirects
	p.Command.Redirects = p.Command.Segments[0].Redirects
	p.Redirects = p.Command.Segments[0].Redirects
	code, stdout, stderr := runPlan(t, p, opts)
	if code != 0 || stdout != "" {
		t.Fatalf("redirect code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	bodyPath := filepath.Join(opts.OutDir, "body.txt")
	data, err := os.ReadFile(bodyPath)
	if err != nil || string(data) != "[\"first\"]\n" {
		t.Fatalf("body=%q err=%v", data, err)
	}
	info, err := os.Stat(bodyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o want 0600", info.Mode().Perm())
	}

	p.Command.Segments[0].Redirects[0].Op = ">>"
	p.Segments[0].Redirects[0].Op = ">>"
	p.Command.Redirects[0].Op = ">>"
	p.Redirects[0].Op = ">>"
	p.Command.Segments[0].Argv = []string{"fakecmd", "printargs", "second"}
	p.Segments[0].Argv = p.Command.Segments[0].Argv
	code, _, stderr = runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("append code=%d stderr=%q", code, stderr)
	}
	data, err = os.ReadFile(bodyPath)
	if err != nil || string(data) != "[\"first\"]\n[\"second\"]\n" {
		t.Fatalf("append body=%q err=%v", data, err)
	}

	p.Command.Segments[0].Redirects[0].Op = ">"
	p.Segments[0].Redirects[0].Op = ">"
	p.Command.Redirects[0].Op = ">"
	p.Redirects[0].Op = ">"
	code, _, stderr = runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("truncate code=%d stderr=%q", code, stderr)
	}
	data, _ = os.ReadFile(bodyPath)
	if string(data) != "[\"second\"]\n" {
		t.Fatalf("truncate body=%q", data)
	}

	devnull := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printargs", "discard")
	devnull.Command.Segments[0].Redirects = []testRedirect{{Fd: 1, Op: ">", Target: "/dev/null"}}
	devnull.Segments[0].Redirects = devnull.Command.Segments[0].Redirects
	devnull.Command.Redirects = devnull.Command.Segments[0].Redirects
	devnull.Redirects = devnull.Command.Segments[0].Redirects
	code, stdout, stderr = runPlan(t, devnull, opts)
	if code != 0 || stdout != "" {
		t.Fatalf("devnull code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunnerRedirectRejectsSymlinkTargetAndParent(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("SAFE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(opts.OutDir, "body.txt")); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "marker")
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
	p.Command.Segments[0].Redirects = []testRedirect{{Fd: 1, Op: ">", Target: "/work/out/body.txt"}}
	p.Segments[0].Redirects = p.Command.Segments[0].Redirects
	p.Command.Redirects = p.Command.Segments[0].Redirects
	p.Redirects = p.Command.Segments[0].Redirects
	code, _, stderr := runPlan(t, p, opts)
	if code == 0 {
		t.Fatalf("symlink redirect accepted, stderr=%q", stderr)
	}
	if data, _ := os.ReadFile(victim); string(data) != "SAFE" {
		t.Fatalf("victim modified: %q", data)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("command executed after redirect failure: %v", err)
	}

	// Parent directory replaced by symlink.
	realOut := t.TempDir()
	linkOut := filepath.Join(t.TempDir(), "outlink")
	if err := os.Symlink(realOut, linkOut); err != nil {
		t.Fatal(err)
	}
	opts2 := &Options{WorkDir: t.TempDir(), OutDir: linkOut, PathDirs: []string{binDir}, AllowedCommands: []string{"fakecmd"}}
	p2 := simplePlan(t, binDir, opts2.WorkDir, "fakecmd", "printargs", "x")
	p2.Command.Segments[0].Redirects = []testRedirect{{Fd: 1, Op: ">", Target: "/work/out/body.txt"}}
	p2.Segments[0].Redirects = p2.Command.Segments[0].Redirects
	p2.Command.Redirects = p2.Command.Segments[0].Redirects
	p2.Redirects = p2.Command.Segments[0].Redirects
	code, _, _ = runPlan(t, p2, opts2)
	if code == 0 {
		t.Fatalf("symlink parent redirect accepted")
	}
	if _, err := os.Stat(filepath.Join(realOut, "body.txt")); !os.IsNotExist(err) {
		t.Fatalf("redirect wrote through symlink parent: %v", err)
	}
}

func TestRunnerEnvAllowlistAndProxy(t *testing.T) {
	binDir := installFake(t)
	envMap := map[string]string{
		"HTTP_PROXY":  "http://user:pass@rtguard:8080",
		"HTTPS_PROXY": "http://user:pass@rtguard:8080",
		"ALL_PROXY":   "http://user:pass@rtguard:8080",
		"NO_PROXY":    "",
		"LD_PRELOAD":  "/tmp/evil.so",
		"BASH_ENV":    "/tmp/evil.sh",
		"HOME":        "/root",
		"IFS":         "x",
		"SHELLOPTS":   "xtrace",
		"PS4":         "evil",
		"PATH":        "/tmp/evil",
	}
	opts := defaultOptions(t, binDir)
	opts.Getenv = func(k string) string { return envMap[k] }
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printenv")
	p.NetworkMode = "proxy"
	p.Segments[0].NetworkMode = "proxy"
	p.Command.Segments[0].Env = []testEnv{{Name: "LC_ALL", Value: "C"}}
	p.Segments[0].Env = p.Command.Segments[0].Env
	code, stdout, stderr := runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"PATH=" + FixedPath,
		"LC_ALL=C",
		"LANG=C",
		"HTTP_PROXY=http://user:pass@rtguard:8080",
		"HTTPS_PROXY=http://user:pass@rtguard:8080",
		"ALL_PROXY=http://user:pass@rtguard:8080",
	} {
		if !strings.Contains(stdout, want+"\n") {
			t.Fatalf("env output missing %q:\n%s", want, stdout)
		}
	}
	for _, bad := range []string{"LD_PRELOAD", "BASH_ENV", "HOME=", "IFS=", "SHELLOPTS", "PS4=", "PATH=/tmp/evil"} {
		if strings.Contains(stdout, bad) {
			t.Fatalf("env output leaked %q:\n%s", bad, stdout)
		}
	}

	// Offline plan must not receive proxy vars even if runner env has them.
	p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printenv")
	code, stdout, stderr = runPlan(t, p, opts)
	if code != 0 {
		t.Fatalf("offline code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "HTTP_PROXY") || strings.Contains(stdout, "HTTPS_PROXY") || strings.Contains(stdout, "ALL_PROXY") {
		t.Fatalf("offline env leaked proxy vars:\n%s", stdout)
	}

	// Invalid proxy URL fails closed before any child starts.
	marker := filepath.Join(t.TempDir(), "marker")
	opts.Getenv = func(k string) string {
		if k == "HTTP_PROXY" {
			return "http://bad host:8080"
		}
		return ""
	}
	p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
	p.NetworkMode = "proxy"
	p.Segments[0].NetworkMode = "proxy"
	code, _, stderr = runPlan(t, p, opts)
	if code == 0 {
		t.Fatalf("invalid proxy accepted")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("command executed despite invalid proxy: %v", err)
	}
	if strings.Contains(stderr, "bad host") {
		t.Fatalf("stderr leaked proxy value: %q", stderr)
	}

	// Proxy segment without validated proxy environment fails closed before
	// any child starts (defense-in-depth for gateway/offline containers).
	marker2 := filepath.Join(t.TempDir(), "marker-missing-proxy")
	opts.Getenv = func(k string) string { return "" }
	p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker2)
	p.NetworkMode = "proxy"
	p.Segments[0].NetworkMode = "proxy"
	code, _, stderr = runPlan(t, p, opts)
	if code != ExitUsage {
		t.Fatalf("missing proxy env code=%d want %d stderr=%q", code, ExitUsage, stderr)
	}
	if _, err := os.Stat(marker2); !os.IsNotExist(err) {
		t.Fatalf("command executed without proxy env: %v", err)
	}
}

func TestRunnerPlanValidationRejectsBeforeExec(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	marker := filepath.Join(t.TempDir(), "marker")
	base := func() testPlan {
		return simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
	}
	cases := []struct {
		name   string
		mutate func(*testPlan)
	}{
		{"schema version", func(p *testPlan) { p.SchemaVersion = 2 }},
		{"tool name", func(p *testPlan) { p.Tool = "bash" }},
		{"unknown kind", func(p *testPlan) { p.Command.Kind = "redirect" }},
		{"timeout zero", func(p *testPlan) { p.TimeoutSeconds = 0 }},
		{"timeout huge", func(p *testPlan) { p.TimeoutSeconds = 99999 }},
		{"network mode", func(p *testPlan) { p.NetworkMode = "cloud" }},
		{"segment count mismatch", func(p *testPlan) { p.Segments = nil }},
		{"index mismatch", func(p *testPlan) { p.Segments[0].Index = 1 }},
		{"name mismatch", func(p *testPlan) { p.Segments[0].Name = "other" }},
		{"argv mismatch", func(p *testPlan) { p.Segments[0].Argv = []string{"fakecmd", "exit", "0"} }},
		{"executable relative", func(p *testPlan) { p.Segments[0].Executable = "fakecmd" }},
		{"executable traversal", func(p *testPlan) { p.Segments[0].Executable = binDir + "/../" + filepath.Base(binDir) + "/fakecmd" }},
		{"executable outside path", func(p *testPlan) { p.Segments[0].Executable = "/usr/bin/fakecmd" }},
		{"env ld preload", func(p *testPlan) {
			e := []testEnv{{Name: "LD_PRELOAD", Value: "/tmp/x.so"}}
			p.Command.Segments[0].Env = e
			p.Segments[0].Env = e
		}},
		{"env bash env", func(p *testPlan) {
			e := []testEnv{{Name: "BASH_ENV", Value: "/tmp/x"}}
			p.Command.Segments[0].Env = e
			p.Segments[0].Env = e
		}},
		{"env path", func(p *testPlan) {
			e := []testEnv{{Name: "PATH", Value: "/tmp"}}
			p.Command.Segments[0].Env = e
			p.Segments[0].Env = e
		}},
		{"env bad value", func(p *testPlan) {
			e := []testEnv{{Name: "LC_ALL", Value: "POSIX"}}
			p.Command.Segments[0].Env = e
			p.Segments[0].Env = e
		}},
		{"redirect outside", func(p *testPlan) {
			r := []testRedirect{{Fd: 1, Op: ">", Target: "/etc/passwd"}}
			p.Command.Segments[0].Redirects = r
			p.Segments[0].Redirects = r
			p.Command.Redirects = r
			p.Redirects = r
		}},
		{"redirect traversal", func(p *testPlan) {
			r := []testRedirect{{Fd: 1, Op: ">", Target: "/work/out/../plan.json"}}
			p.Command.Segments[0].Redirects = r
			p.Segments[0].Redirects = r
			p.Command.Redirects = r
			p.Redirects = r
		}},
		{"redirect nested", func(p *testPlan) {
			r := []testRedirect{{Fd: 1, Op: ">", Target: "/work/out/sub/x"}}
			p.Command.Segments[0].Redirects = r
			p.Segments[0].Redirects = r
			p.Command.Redirects = r
			p.Redirects = r
		}},
		{"redirect plan path", func(p *testPlan) {
			r := []testRedirect{{Fd: 1, Op: ">", Target: "/work/plan.json"}}
			p.Command.Segments[0].Redirects = r
			p.Segments[0].Redirects = r
			p.Command.Redirects = r
			p.Redirects = r
		}},
		{"redirect fd", func(p *testPlan) {
			r := []testRedirect{{Fd: 2, Op: ">", Target: "/work/out/x"}}
			p.Command.Segments[0].Redirects = r
			p.Segments[0].Redirects = r
			p.Command.Redirects = r
			p.Redirects = r
		}},
		{"requires credential", func(p *testPlan) { p.Segments[0].RequiresCredential = true }},
		{"scope check denied", func(p *testPlan) {
			p.Targets = []string{"https://example.com"}
			p.ScopeCheck = []testScopeCheck{{Target: "https://example.com", Allowed: false}}
		}},
		{"bad scope hash", func(p *testPlan) { p.ScopeRulesSHA256 = "short" }},
		{"gateway missing metadata", func(p *testPlan) { p.NetworkMode = "gateway"; p.Segments[0].NetworkMode = "gateway" }},
		{"denied command name", func(p *testPlan) {
			p.Command.Segments[0].Argv = []string{"sh", "-c", "id"}
			p.Segments[0].Name = "sh"
			p.Segments[0].Executable = filepath.Join(binDir, "sh")
			p.Segments[0].Argv = p.Command.Segments[0].Argv
		}},
		{"control char in arg", func(p *testPlan) {
			argv := []string{"fakecmd", "printargs", "bad\nline"}
			p.Command.Segments[0].Argv = argv
			p.Segments[0].Argv = argv
		}},
		{"nul in arg", func(p *testPlan) {
			argv := []string{"fakecmd", "printargs", "bad\x00arg"}
			p.Command.Segments[0].Argv = argv
			p.Segments[0].Argv = argv
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			tc.mutate(&p)
			code, stdout, stderr := runPlan(t, p, opts)
			if code != ExitUsage {
				t.Fatalf("code=%d want %d stdout=%q stderr=%q", code, ExitUsage, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout=%q want empty", stdout)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("child executed for invalid plan: %v", err)
			}
		})
	}

	// Pipeline redirects are rejected.
	p := buildPlan(t, "offline", 5, []segSpec{
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "writeout", "1"}, redirect: &testRedirect{Fd: 1, Op: ">", Target: "/work/out/a"}},
		{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "cat"}},
	}, []string{"|"})
	if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
		t.Fatalf("pipeline redirect code=%d want %d", code, ExitUsage)
	}
}

func TestRunnerPlanFileStrictAndHash(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	marker := filepath.Join(t.TempDir(), "marker")
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
	data := marshalPlan(t, p)
	path, expected := writePlanBytes(t, data)

	// Hash mismatch rejects before any child.
	code, stdout, stderr := runPlanFile(context.Background(), path, "sha256:"+strings.Repeat("0", 64), opts)
	if code != ExitUsage || stdout != "" {
		t.Fatalf("hash mismatch code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child executed on hash mismatch: %v", err)
	}

	// Malformed JSON and trailing content.
	for _, raw := range []string{`{"schema_version":1,`, string(data) + `{}`, `null`, `[]`} {
		badPath, badHash := writePlanBytes(t, []byte(raw))
		if code, _, _ := runPlanFile(context.Background(), badPath, badHash, opts); code != ExitUsage {
			t.Fatalf("malformed plan %q code=%d want %d", raw, code, ExitUsage)
		}
	}

	// Unknown field and duplicate key rejected; no secret leaked.
	sentinel := "SECRET_SENTINEL_123"
	rawUnknown := strings.Replace(string(data), `"tool":"gated_bash"`, `"tool":"gated_bash","extra":"`+sentinel+`"`, 1)
	badPath, badHash := writePlanBytes(t, []byte(rawUnknown))
	code, stdout, stderr = runPlanFile(context.Background(), badPath, badHash, opts)
	if code != ExitUsage || stdout != "" {
		t.Fatalf("unknown field code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stderr, sentinel) {
		t.Fatalf("stderr leaked plan content: %q", stderr)
	}
	rawDup := strings.Replace(string(data), `"tool":"gated_bash"`, `"tool":"gated_bash","tool":"gated_bash"`, 1)
	badPath, badHash = writePlanBytes(t, []byte(rawDup))
	if code, _, _ := runPlanFile(context.Background(), badPath, badHash, opts); code != ExitUsage {
		t.Fatalf("duplicate key code=%d want %d", code, ExitUsage)
	}

	// Symlink plan file rejected even with correct hash.
	link := filepath.Join(t.TempDir(), "plan-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runPlanFile(context.Background(), link, expected, opts); code != ExitUsage {
		t.Fatalf("symlink plan code=%d want %d", code, ExitUsage)
	}
	// Directory rejected.
	if code, _, _ := runPlanFile(context.Background(), t.TempDir(), expected, opts); code != ExitUsage {
		t.Fatalf("directory plan code=%d want %d", code, ExitUsage)
	}
	// Oversized plan file rejected.
	big := append([]byte(`{"x":"`), bytes.Repeat([]byte("A"), MaxPlanBytes+10)...)
	big = append(big, []byte(`"}`)...)
	bigPath, bigHash := writePlanBytes(t, big)
	if code, _, _ := runPlanFile(context.Background(), bigPath, bigHash, opts); code != ExitUsage {
		t.Fatalf("oversized plan code=%d want %d", code, ExitUsage)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child executed for invalid plan file: %v", err)
	}
}

func TestRunnerMissingAndNonExecutableAndShadowing(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	opts.AllowedCommands = []string{"fakecmd", "missingcmd", "noexec"}

	p := simplePlan(t, binDir, opts.WorkDir, "missingcmd")
	p.Command.Segments[0].Argv = []string{"missingcmd"}
	p.Segments[0].Name = "missingcmd"
	p.Segments[0].Executable = filepath.Join(binDir, "missingcmd")
	p.Segments[0].Argv = p.Command.Segments[0].Argv
	code, stdout, stderr := runPlan(t, p, opts)
	if code != ExitNotFound || stdout != "" || strings.Contains(stderr, "missingcmd") {
		t.Fatalf("missing binary code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	noexec := filepath.Join(binDir, "noexec")
	if err := os.WriteFile(noexec, []byte("not executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	p = simplePlan(t, binDir, opts.WorkDir, "noexec")
	p.Command.Segments[0].Argv = []string{"noexec"}
	p.Segments[0].Name = "noexec"
	p.Segments[0].Executable = noexec
	p.Segments[0].Argv = p.Command.Segments[0].Argv
	code, _, _ = runPlan(t, p, opts)
	if code != ExitCannotExecute {
		t.Fatalf("non-executable code=%d want %d", code, ExitCannotExecute)
	}

	// Shadowing: plan executable differs from fixed PATH resolution.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin2 := t.TempDir()
	copyData, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(bin2, "fakecmd")
	if err := os.WriteFile(shadow, copyData, 0o755); err != nil {
		t.Fatal(err)
	}
	opts2 := &Options{WorkDir: t.TempDir(), OutDir: filepath.Join(t.TempDir(), "out"), PathDirs: []string{binDir, bin2}, AllowedCommands: []string{"fakecmd"}}
	p = simplePlan(t, binDir, opts2.WorkDir, "fakecmd", "printargs", "shadow")
	p.Segments[0].Executable = shadow
	code, stdout, stderr = runPlan(t, p, opts2)
	if code != ExitCannotExecute || stdout != "" {
		t.Fatalf("shadowed executable code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunnerTimeoutKillsProcessGroup(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	p := buildPlan(t, "offline", 1, []segSpec{{
		name: "fakecmd",
		exec: filepath.Join(binDir, "fakecmd"),
		argv: []string{"fakecmd", "sleepchild", pidFile, "5000"},
	}}, nil)
	start := time.Now()
	code, stdout, stderr := runPlan(t, p, opts)
	elapsed := time.Since(start)
	if code != ExitTimeout {
		t.Fatalf("timeout code=%d want %d stdout=%q stderr=%q", code, ExitTimeout, stdout, stderr)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
	pidData, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("pid file missing: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil {
		t.Fatalf("bad pid %q: %v", pidData, err)
	}
	if !waitProcessGone(pid, 2*time.Second) {
		t.Fatalf("child process %d still alive after timeout", pid)
	}
}

func waitProcessGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if processGoneOrZombie(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func processGoneOrZombie(pid int) bool {
	if pid <= 0 {
		return true
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return true
	}
	state := s[idx+2]
	return state == 'Z' || state == 'X'
}

func TestRunnerOutputCap(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	opts.MaxOutputBytes = 1024
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "writeout", "5000")
	code, stdout, stderr := runPlan(t, p, opts)
	if code != ExitOutputLimit {
		t.Fatalf("output cap code=%d want %d stdout=%d stderr=%q", code, ExitOutputLimit, len(stdout), stderr)
	}
	if len(stdout)+len(stderr) > opts.MaxOutputBytes {
		t.Fatalf("output exceeded cap: stdout=%d stderr=%d", len(stdout), len(stderr))
	}

	p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "writeerr", "5000")
	code, stdout, stderr = runPlan(t, p, opts)
	if code != ExitOutputLimit {
		t.Fatalf("stderr cap code=%d want %d", code, ExitOutputLimit)
	}
	if len(stdout)+len(stderr) > opts.MaxOutputBytes {
		t.Fatalf("stderr exceeded cap: stdout=%d stderr=%d", len(stdout), len(stderr))
	}
}

func TestRunnerMainUsageAndFixedPlanPath(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	var out, errBuf bytes.Buffer
	if code := Main(context.Background(), []string{"relative.json", "sha256:" + strings.Repeat("a", 64)}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("relative plan arg code=%d want %d", code, ExitUsage)
	}
	out.Reset()
	errBuf.Reset()
	if code := Main(context.Background(), []string{DefaultPlanPath, "not-a-hash"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("bad hash arg code=%d want %d", code, ExitUsage)
	}
	// Temp path is not the fixed production plan path and must be rejected by Main.
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printargs", "x")
	path, expected := writePlanBytes(t, marshalPlan(t, p))
	out.Reset()
	errBuf.Reset()
	if code := Main(context.Background(), []string{path, expected}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("non-fixed plan path code=%d want %d", code, ExitUsage)
	}
}
