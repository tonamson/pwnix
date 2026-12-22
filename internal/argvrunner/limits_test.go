package argvrunner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunnerPlanLimitsRejectBeforeExec(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	marker := filepath.Join(t.TempDir(), "marker")

	t.Run("segment limit", func(t *testing.T) {
		segs := make([]segSpec, 9)
		for i := range segs {
			argv := []string{"fakecmd", "exit", "0"}
			if i == 0 {
				argv = []string{"fakecmd", "marker", marker}
			}
			segs[i] = segSpec{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: argv}
		}
		ops := make([]string, 8)
		for i := range ops {
			ops[i] = ";"
		}
		p := buildPlan(t, "offline", 5, segs, ops)
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("segment limit code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("argv limit", func(t *testing.T) {
		argv := []string{"fakecmd", "marker", marker}
		for i := 0; i < 70; i++ {
			argv = append(argv, "x")
		}
		p := simplePlan(t, binDir, opts.WorkDir, argv...)
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("argv limit code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("arg length limit", func(t *testing.T) {
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker, strings.Repeat("a", 2049))
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("arg length code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("duplicate redirect targets", func(t *testing.T) {
		p := buildPlan(t, "offline", 5, []segSpec{
			{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "marker", marker}, redirect: &testRedirect{Fd: 1, Op: ">", Target: "/work/out/same.txt"}},
			{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "0"}, redirect: &testRedirect{Fd: 1, Op: ">", Target: "/work/out/same.txt"}},
		}, []string{";"})
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("duplicate redirect code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("null arrays", func(t *testing.T) {
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
		p.Redirects = nil
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("null redirects code=%d want %d", code, ExitUsage)
		}
		p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
		p.ScopeCheck = nil
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("null scope_check code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("duplicate env", func(t *testing.T) {
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
		env := []testEnv{{Name: "LC_ALL", Value: "C"}, {Name: "LC_ALL", Value: "C"}}
		p.Command.Segments[0].Env = env
		p.Segments[0].Env = env
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("duplicate env code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("gateway metadata", func(t *testing.T) {
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
		p.NetworkMode = "gateway"
		p.Segments[0].NetworkMode = "gateway"
		p.Gateway = &testGateway{Target: "10.20.30.40", Ports: []int{}, Protocols: []string{"tcp"}}
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("gateway empty ports code=%d want %d", code, ExitUsage)
		}
		p.Gateway = &testGateway{Target: "10.20.30.40", Ports: []int{8080}, Protocols: []string{"icmp"}}
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("gateway bad protocol code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("mixed proxy gateway rejected", func(t *testing.T) {
		p := buildPlan(t, "gateway", 5, []segSpec{
			{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "marker", marker}, network: "proxy"},
			{name: "fakecmd", exec: filepath.Join(binDir, "fakecmd"), argv: []string{"fakecmd", "exit", "0"}, network: "gateway"},
		}, []string{";"})
		p.Gateway = &testGateway{Target: "10.20.30.40", Ports: []int{8080}, Protocols: []string{"tcp"}}
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("mixed proxy/gateway code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("plan network mode mismatch rejected", func(t *testing.T) {
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
		p.Segments[0].NetworkMode = "proxy"
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("network mode mismatch code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("command outside runner allowlist rejected", func(t *testing.T) {
		strictOpts := defaultOptions(t, binDir)
		strictOpts.AllowedCommands = []string{"curl"}
		p := simplePlan(t, binDir, strictOpts.WorkDir, "fakecmd", "marker", marker)
		if code, _, _ := runPlan(t, p, strictOpts); code != ExitUsage {
			t.Fatalf("allowlist rejection code=%d want %d", code, ExitUsage)
		}
	})

	t.Run("input artifact binding validation", func(t *testing.T) {
		valid := &testInputArtifact{
			ID: "art_cert1", Name: "cert.pem",
			SHA256: strings.Repeat("c", 64), Size: 12,
		}
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printargs", "/work/input/cert.pem")
		p.InputArtifact = valid
		if code, _, stderr := runPlan(t, p, opts); code != 0 {
			t.Fatalf("valid input artifact binding rejected: code=%d stderr=%q", code, stderr)
		}
		// Mismatched path reference.
		p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker, "/work/input/other.pem")
		p.InputArtifact = valid
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("input path mismatch code=%d want %d", code, ExitUsage)
		}
		// Path reference without binding.
		p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker, "/work/input/cert.pem")
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("missing input binding code=%d want %d", code, ExitUsage)
		}
		// Binding without path reference.
		p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker)
		p.InputArtifact = valid
		if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
			t.Fatalf("unreferenced input binding code=%d want %d", code, ExitUsage)
		}
		// Unsafe name / bad sha / oversized.
		for _, mutate := range []func(*testInputArtifact){
			func(a *testInputArtifact) { a.Name = "../cert.pem" },
			func(a *testInputArtifact) { a.SHA256 = "short" },
			func(a *testInputArtifact) { a.Size = 1<<20 + 1 },
			func(a *testInputArtifact) { a.ID = "../art" },
		} {
			bad := *valid
			mutate(&bad)
			p = simplePlan(t, binDir, opts.WorkDir, "fakecmd", "marker", marker, "/work/input/cert.pem")
			p.InputArtifact = &bad
			if code, _, _ := runPlan(t, p, opts); code != ExitUsage {
				t.Fatalf("bad input binding accepted: %#v", bad)
			}
		}
	})

	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child executed for rejected plan: %v", err)
	}
}
