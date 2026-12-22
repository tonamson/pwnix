package argvrunner

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRunnerContextCancelKillsChildren(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	p := buildPlan(t, "offline", 5, []segSpec{{
		name: "fakecmd",
		exec: filepath.Join(binDir, "fakecmd"),
		argv: []string{"fakecmd", "sleepchild", pidFile, "5000"},
	}}, nil)
	data := marshalPlan(t, p)
	path, expected := writePlanBytes(t, data)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	code, stdout, stderr := runPlanFile(ctx, path, expected, opts)
	elapsed := time.Since(start)
	if code != ExitCanceled {
		t.Fatalf("cancel code=%d want %d stdout=%q stderr=%q", code, ExitCanceled, stdout, stderr)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("cancel took too long: %s", elapsed)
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
		t.Fatalf("child process %d still alive after cancel", pid)
	}
}
