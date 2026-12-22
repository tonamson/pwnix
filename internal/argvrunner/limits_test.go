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

	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child executed for rejected plan: %v", err)
	}
}
