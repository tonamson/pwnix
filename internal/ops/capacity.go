package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/buildinfo"
	"pwnix/internal/domain"
	"pwnix/internal/queue"
	"pwnix/internal/retention"
	"pwnix/internal/store"
)

// CapacityOptions configures a capacity/load benchmark run. The benchmark runs
// entirely against a throwaway data directory seeded with synthetic non-secret
// fixtures; it never reads real engagement data.
type CapacityOptions struct {
	Profile     string // quick|full
	DataDir     string
	Concurrency int
	Iterations  int
	Enforce     bool
	// OverrideLimits replaces individual reference p99 ceilings (milliseconds)
	// keyed by metric name. It exists so tests can inject an impossible budget
	// and so operators can tighten a ceiling without a code change; a missing
	// key keeps the built-in default.
	OverrideLimits map[string]float64
}

// Percentiles summarizes per-operation latency (milliseconds) for one workload
// plus throughput and an error count. Errors>0 means some operations failed;
// the surviving samples still produce percentiles so a partial result is never
// reported as green.
type Percentiles struct {
	P50       float64 `json:"p50_ms"`
	P95       float64 `json:"p95_ms"`
	P99       float64 `json:"p99_ms"`
	OpsPerSec float64 `json:"ops_per_sec"`
	Errors    int     `json:"errors"`
}

// BudgetResult is one reference-budget comparison: Observed vs Limit (both
// milliseconds, p99). OK is false when the observed p99 exceeds the limit.
type BudgetResult struct {
	Name     string  `json:"name"`
	OK       bool    `json:"ok"`
	Observed float64 `json:"observed_ms"`
	Limit    float64 `json:"limit_ms"`
	Reason   string  `json:"reason,omitempty"`
}

// CapacityReport is the sanitized benchmark result. It carries measured numbers
// only — never invented values. A workload that could not run is recorded with
// Errors>0 and an explanatory entry in Limits, never a fake zero.
type CapacityReport struct {
	Profile  string                 `json:"profile"`
	Commit   string                 `json:"commit"`
	Arch     string                 `json:"arch"`
	Limits   map[string]string      `json:"limits"`
	Metrics  map[string]Percentiles `json:"metrics"`
	DBBytes  int64                  `json:"db_bytes"`
	WALBytes int64                  `json:"wal_bytes"`
	RSSBytes int64                  `json:"rss_bytes"`
	Budgets  []BudgetResult         `json:"budgets"`
}

// referenceBudgets are the default p99 ceilings in milliseconds for each
// workload. They are deliberately generous single-box developer-laptop numbers,
// not a production SLO; tighten per environment via OverrideLimits. ponytail:
// hardcoded sane defaults, override path is OverrideLimits.
var referenceBudgets = map[string]float64{
	"event_append":       50,
	"event_chain_verify": 500,
	"queue_cycle":        50,
	"artifact_rw":        100,
	"retention_plan":     2000,
}

// RunCapacity executes the capacity benchmark against a temporary store under
// opts.DataDir. Setup failures (cannot open the store) return an error;
// individual workload failures are recorded in the report, not returned.
func RunCapacity(ctx context.Context, opts CapacityOptions) (CapacityReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	profile := opts.Profile
	if profile == "" {
		profile = "quick"
	}
	iters := opts.Iterations
	if iters <= 0 {
		if profile == "full" {
			iters = 200
		} else {
			iters = 10
		}
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 1
	}

	rep := CapacityReport{
		Profile: profile,
		Commit:  buildinfo.Current().Commit,
		Arch:    runtime.GOARCH,
		Limits:  map[string]string{},
		Metrics: map[string]Percentiles{},
	}
	rep.Limits["rss_source"] = "runtime.MemStats.Sys (in-process Go heap+runtime; NOT a cgroup/container memory limit)"
	rep.Limits["container_limits"] = "unknown (run inside the gotool container to observe CPU/memory limits and image digest)"
	rep.Limits["profile"] = profile
	rep.Limits["iterations"] = fmt.Sprintf("%d", iters)
	rep.Limits["concurrency"] = fmt.Sprintf("%d", conc)

	dataDir := opts.DataDir
	if dataDir == "" {
		return rep, errors.New("ops: capacity data directory is required")
	}
	dbPath := filepath.Join(dataDir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return rep, fmt.Errorf("ops: open capacity store: %w", err)
	}
	defer st.Close()

	// Workload: event append (hash-chained) + one chain verification.
	rep.Metrics["event_append"] = runWorkload(ctx, iters, conc, rep.Limits, "event_append", func(ctx context.Context, i int) error {
		_, err := st.AppendEvent(ctx, domain.Event{
			Kind:        "cap.bench",
			ActorType:   domain.EventActorSystem,
			ActorID:     "capacity",
			PayloadJSON: fmt.Sprintf(`{"i":%d}`, i),
		})
		return err
	})
	rep.Metrics["event_chain_verify"] = runWorkload(ctx, 1, 1, rep.Limits, "event_chain_verify", func(ctx context.Context, _ int) error {
		return st.VerifyEventChain(ctx)
	})

	// Workload: queue enqueue/claim/complete cycle.
	q := queue.NewSQLite(st.DB())
	rep.Metrics["queue_cycle"] = runWorkload(ctx, iters, conc, rep.Limits, "queue_cycle", func(ctx context.Context, i int) error {
		owner := fmt.Sprintf("cap-%d", i)
		if _, err := q.Enqueue(ctx, "cap.bench", []byte(`{"n":1}`), time.Now()); err != nil {
			return err
		}
		job, err := q.Claim(ctx, owner, 30*time.Second)
		if err != nil {
			return err
		}
		if job == nil {
			return errors.New("claim returned no job")
		}
		return q.Complete(ctx, job.ID, owner)
	})

	// Workload: artifact write + read (content-addressed blob store).
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dataDir, "artifacts")}
	rep.Metrics["artifact_rw"] = runWorkload(ctx, iters, conc, rep.Limits, "artifact_rw", func(ctx context.Context, i int) error {
		// Unique synthetic non-secret payload so each op writes a new object.
		data := []byte(fmt.Sprintf("capacity-benchmark-fixture-%d-%d", i, time.Now().UnixNano()))
		art, err := artStore.Put(ctx, "", "capacity", "generated", "application/octet-stream", data)
		if err != nil {
			return err
		}
		_, _, err = artStore.Read(ctx, art.ID, int64(len(data))+16)
		return err
	})

	// Workload: retention dry-run plan.
	rep.Metrics["retention_plan"] = runWorkload(ctx, 1, 1, rep.Limits, "retention_plan", func(ctx context.Context, _ int) error {
		rsvc := &retention.Service{
			Store: st, Artifacts: artStore,
			DataDir: dataDir, LogDir: filepath.Join(dataDir, "logs"),
			BackupDir: filepath.Join(dataDir, "backups"), DatasetDir: filepath.Join(dataDir, "datasets"),
			TrajectoryBlobDir: filepath.Join(dataDir, "blobs"),
		}
		policy, err := retention.LoadPolicy(ctx, st)
		if err != nil {
			return err
		}
		plan, err := rsvc.Plan(ctx, policy)
		if err != nil {
			return err
		}
		if plan.Errors != 0 {
			return fmt.Errorf("retention dry-run reported %d errors", plan.Errors)
		}
		return nil
	})

	// Resource footprint: on-disk DB/WAL size and in-process RSS proxy.
	rep.DBBytes = fileSize(dbPath)
	rep.WALBytes = fileSize(dbPath + "-wal")
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	rep.RSSBytes = int64(ms.Sys)

	rep.Budgets = computeBudgets(rep.Metrics, opts.OverrideLimits)
	return rep, nil
}

// runWorkload runs totalOps = iterations*concurrency invocations of fn across
// concurrency goroutines, collecting per-op latency and failures. It never
// returns an error: failures surface as Errors>0 in the result and a note in
// limits. A workload with zero successful samples still reports Errors so it is
// never mistaken for a fast green run.
func runWorkload(ctx context.Context, iterations, concurrency int, limits map[string]string, name string, fn func(ctx context.Context, i int) error) Percentiles {
	if iterations <= 0 {
		iterations = 1
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	var (
		mu     sync.Mutex
		durs   []time.Duration
		errCnt int
		wg     sync.WaitGroup
	)
	start := time.Now()
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				op := worker*iterations + i
				t0 := time.Now()
				err := fn(ctx, op)
				d := time.Since(t0)
				mu.Lock()
				if err != nil {
					errCnt++
				} else {
					durs = append(durs, d)
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if errCnt > 0 {
		limits["skipped:"+name] = fmt.Sprintf("%d of %d operations failed (recorded as errors, not zeros)", errCnt, iterations*concurrency)
	}
	return percentilesFrom(durs, elapsed, errCnt)
}

func percentilesFrom(durs []time.Duration, elapsed time.Duration, errCnt int) Percentiles {
	p := Percentiles{Errors: errCnt}
	if len(durs) == 0 {
		return p
	}
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	ms := func(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }
	p.P50 = ms(durs[pctIndex(len(durs), 50)])
	p.P95 = ms(durs[pctIndex(len(durs), 95)])
	p.P99 = ms(durs[pctIndex(len(durs), 99)])
	if secs := elapsed.Seconds(); secs > 0 {
		p.OpsPerSec = float64(len(durs)) / secs
	}
	return p
}

// pctIndex returns the nearest-rank index (0-based) into a sorted slice of
// length n for percentile pct.
func pctIndex(n, pct int) int {
	if n <= 1 {
		return 0
	}
	idx := (pct*n + 99) / 100 // ceil(pct/100 * n)
	if idx < 1 {
		idx = 1
	}
	if idx > n {
		idx = n
	}
	return idx - 1
}

func computeBudgets(metrics map[string]Percentiles, override map[string]float64) []BudgetResult {
	names := make([]string, 0, len(referenceBudgets))
	for name := range referenceBudgets {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]BudgetResult, 0, len(names))
	for _, name := range names {
		limit := referenceBudgets[name]
		if override != nil {
			if v, ok := override[name]; ok {
				limit = v
			}
		}
		m, measured := metrics[name]
		br := BudgetResult{Name: name, Limit: limit, Observed: m.P99}
		switch {
		case !measured:
			br.OK = false
			br.Reason = "workload not measured"
		case m.Errors > 0:
			br.OK = false
			br.Reason = fmt.Sprintf("workload had %d errors", m.Errors)
		case m.P99 > limit:
			br.OK = false
			br.Reason = fmt.Sprintf("p99 %.2fms exceeds budget %.2fms", m.P99, limit)
		default:
			br.OK = true
		}
		out = append(out, br)
	}
	return out
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}
