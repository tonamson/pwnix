package argvrunner

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestRunnerConcurrentInvocations(t *testing.T) {
	binDir := installFake(t)
	const workers = 4
	type job struct {
		path string
		hash string
		opts *Options
		want string
	}
	jobs := make([]job, workers)
	for i := 0; i < workers; i++ {
		opts := &Options{
			WorkDir:         t.TempDir(),
			OutDir:          filepath.Join(t.TempDir(), "out"),
			PathDirs:        []string{binDir},
			AllowedCommands: []string{"fakecmd"},
		}
		p := simplePlan(t, binDir, opts.WorkDir, "fakecmd", "printargs", fmt.Sprintf("worker-%d", i))
		path, expected := writePlanBytes(t, marshalPlan(t, p))
		jobs[i] = job{path: path, hash: expected, opts: opts, want: fmt.Sprintf("[\"worker-%d\"]\n", i)}
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			var out, errBuf bytes.Buffer
			code := RunFile(context.Background(), j.path, j.hash, &out, &errBuf, j.opts)
			if code != 0 || out.String() != j.want {
				errs <- fmt.Errorf("code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
				return
			}
			errs <- nil
		}(jobs[i])
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
