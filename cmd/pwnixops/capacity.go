package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"pwnix/internal/ops"
)

// runCapacity implements the `capacity` subcommand: run the capacity/load
// benchmark against a throwaway data directory and emit a sanitized report
// (measured latencies, throughput, resource footprint and reference-budget
// results). With --enforce a failed budget exits exitEnvironment; by default
// budgets are computed but report-only. No secrets or real engagement data are
// read — the benchmark seeds its own synthetic fixtures.
func runCapacity(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("capacity", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profile := fs.String("profile", "quick", "benchmark profile: quick|full")
	concurrency := fs.Int("concurrency", 0, "concurrent workers per workload (0 = default 1)")
	iterations := fs.Int("iterations", 0, "operations per worker (0 = profile default)")
	enforce := fs.Bool("enforce", false, "fail (exit 3) when any workload exceeds its reference budget")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK
		}
		fmt.Fprintln(stderr, "pwnixops: invalid capacity arguments")
		return exitConfigError
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "pwnixops: unexpected positional arguments")
		return exitConfigError
	}
	if *profile != "quick" && *profile != "full" {
		fmt.Fprintln(stderr, "pwnixops: --profile must be quick or full")
		return exitConfigError
	}

	// Validate the operating environment the same way the other subcommands do,
	// but the benchmark never touches the live data directory: it runs against
	// its own throwaway scratch dir (the live dir is bind-mounted read-only).
	if _, err := loadConfigForMode(""); err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}

	scratch, err := os.MkdirTemp("", "pwnixops-capacity-*")
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: cannot create capacity scratch directory")
		return exitEnvironment
	}
	defer os.RemoveAll(scratch)

	rep, err := ops.RunCapacity(context.Background(), ops.CapacityOptions{
		Profile:     *profile,
		DataDir:     scratch,
		Concurrency: *concurrency,
		Iterations:  *iterations,
		Enforce:     *enforce,
	})
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: capacity benchmark failed")
		return exitEnvironment
	}

	if *jsonOut {
		if err := json.NewEncoder(stdout).Encode(rep); err != nil {
			fmt.Fprintln(stderr, "pwnixops: encode report")
			return exitEnvironment
		}
	} else {
		fmt.Fprintf(stdout, "capacity: profile=%s commit=%s arch=%s db_bytes=%d wal_bytes=%d rss_bytes=%d\n",
			rep.Profile, rep.Commit, rep.Arch, rep.DBBytes, rep.WALBytes, rep.RSSBytes)
		for name, m := range rep.Metrics {
			fmt.Fprintf(stdout, "  %-20s p50=%.2fms p95=%.2fms p99=%.2fms ops/s=%.1f errors=%d\n",
				name, m.P50, m.P95, m.P99, m.OpsPerSec, m.Errors)
		}
		for _, b := range rep.Budgets {
			status := "ok"
			if !b.OK {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "  budget %-20s %-4s observed=%.2fms limit=%.2fms %s\n",
				b.Name, status, b.Observed, b.Limit, b.Reason)
		}
	}

	if *enforce {
		for _, b := range rep.Budgets {
			if !b.OK {
				return exitEnvironment
			}
		}
	}
	return exitOK
}
