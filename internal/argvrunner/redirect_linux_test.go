//go:build linux

package argvrunner

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRunnerRedirectRejectsFIFOWithoutBlocking(t *testing.T) {
	binDir := installFake(t)
	opts := defaultOptions(t, binDir)
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(opts.OutDir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printargs", "x")
	p.Command.Segments[0].Redirects = []testRedirect{{Fd: 1, Op: ">", Target: "/work/out/pipe"}}
	p.Segments[0].Redirects = p.Command.Segments[0].Redirects
	p.Command.Redirects = p.Command.Segments[0].Redirects
	p.Redirects = p.Command.Segments[0].Redirects
	path, expected := writePlanBytes(t, marshalPlan(t, p))
	type outcome struct {
		code int
		out  string
		err  string
	}
	ch := make(chan outcome, 1)
	go func() {
		code, stdout, stderr := runPlanFile(context.Background(), path, expected, opts)
		ch <- outcome{code: code, out: stdout, err: stderr}
	}()
	select {
	case res := <-ch:
		if res.code != ExitError {
			t.Fatalf("FIFO redirect code=%d want %d stdout=%q stderr=%q", res.code, ExitError, res.out, res.err)
		}
		if res.out != "" {
			t.Fatalf("FIFO redirect produced stdout %q", res.out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO redirect blocked")
	}
	info, err := os.Lstat(fifo)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO target was modified: mode=%v", info.Mode())
	}
}
