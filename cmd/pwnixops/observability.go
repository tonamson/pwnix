package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"pwnix/internal/config"
	"pwnix/internal/metrics"
	"pwnix/internal/ops"
	"pwnix/internal/store"
)

// runSLO implements `slo check`: evaluate the operator SLO objectives against a
// point-in-time operational snapshot. Objectives that need historical sampling
// a single snapshot cannot supply report insufficient_data — never a false
// pass. Exit 0 pass, 2 usage/config, 3 fail or insufficient data.
func runSLO(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("slo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sloPath := fs.String("slo", "ops/slo/production.json", "path to the SLO objectives file")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if code, ok := parseObsFlags(fs, args, stdout, stderr, "slo check"); !ok {
		return code
	}
	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}
	sloCfg, err := ops.LoadSLOConfig(*sloPath)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: invalid SLO config")
		return exitConfigError
	}
	ctx := context.Background()
	snap, err := snapshotForOps(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: failed to build operational snapshot")
		return exitEnvironment
	}
	rep := ops.EvaluateSLO(ops.SLOWindowFromSnapshot(snap, time.Now().UTC()), sloCfg)
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "slo status: %s (%d objectives)\n", rep.Status, len(rep.Objectives))
		for _, o := range rep.Objectives {
			fmt.Fprintf(stdout, "  %-28s %s\n", o.Name, o.Status)
		}
	}
	switch rep.Status {
	case ops.SLOStatusPass:
		return exitOK
	default:
		return exitEnvironment
	}
}

// runAlerts implements `alerts check`: validate that every rt_* metric
// referenced by the alert rules file exists in the live exposition. Needs no
// Prometheus binary. Exit 0 ok, 2 usage/config, 3 unknown metric referenced.
func runAlerts(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("alerts", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rulesPath := fs.String("rules", "ops/prometheus/production.rules.yml", "path to the alert rules file")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if code, ok := parseObsFlags(fs, args, stdout, stderr, "alerts check"); !ok {
		return code
	}
	data, err := os.ReadFile(*rulesPath)
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: cannot read alert rules file")
		return exitConfigError
	}
	rep, err := ops.ValidateAlertRules(string(data), metrics.MetricNames())
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: alert rule validation failed")
		return exitConfigError
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "alerts: %d metrics referenced, %d known, %d unknown\n", rep.Referenced, rep.KnownMetricUsed, len(rep.UnknownMetrics))
		for _, m := range rep.UnknownMetrics {
			fmt.Fprintf(stdout, "  unknown: %s\n", m)
		}
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}

// runLogs implements `logs verify`: check the log directory for an active log,
// rotated siblings, oversize files and a file-count budget. Exit 0 ok, 2
// usage/config, 3 verification failure.
func runLogs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	maxBytes := fs.Int64("max-bytes", 0, "per-file size budget in bytes (0 disables)")
	maxFiles := fs.Int("max-files", 0, "active+rotated file budget (0 disables)")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if code, ok := parseObsFlags(fs, args, stdout, stderr, "logs verify"); !ok {
		return code
	}
	cfg, err := loadConfigForMode("")
	if err != nil {
		fmt.Fprintf(stderr, "pwnixops: %s\n", safeConfigError(err))
		return exitEnvironment
	}
	logDir := cfg.LogDir
	if logDir == "" {
		logDir = ops.LogDirFor(cfg.DataDir)
	}
	rep, err := ops.VerifyLogs(ops.LogVerifyOptions{LogDir: logDir, MaxBytes: *maxBytes, MaxFiles: *maxFiles})
	if err != nil {
		fmt.Fprintln(stderr, "pwnixops: log verification failed")
		return exitEnvironment
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "logs: active=%t files=%d rotated=%d over_max_bytes=%d over_max_files=%t\n",
			rep.ActivePresent, rep.TotalFiles, rep.RotatedFiles, rep.OverMaxBytes, rep.OverMaxFiles)
	}
	if !rep.OK {
		return exitEnvironment
	}
	return exitOK
}

// parseObsFlags parses observability subcommand flags that take a required
// "check"/"verify" positional verb, returning (exitCode, ok). On ok=false the
// caller returns exitCode.
func parseObsFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, name string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK, false
		}
		fmt.Fprintf(stderr, "pwnixops: invalid %s arguments\n", name)
		return exitConfigError, false
	}
	// Accept an optional leading verb (check|verify) for ergonomics.
	rest := fs.Args()
	for _, a := range rest {
		if a != "check" && a != "verify" {
			fmt.Fprintf(stderr, "pwnixops: unexpected argument %q\n", a)
			return exitConfigError, false
		}
	}
	return exitOK, true
}

// snapshotForOps opens the store and builds a one-off operational snapshot.
func snapshotForOps(ctx context.Context, cfg config.Config) (metrics.Snapshot, error) {
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return metrics.Snapshot{}, err
	}
	defer st.Close()
	logDir := cfg.LogDir
	if logDir == "" {
		logDir = ops.LogDirFor(cfg.DataDir)
	}
	svc := &metrics.Service{
		Store:        st,
		DataDir:      cfg.DataDir,
		LogDir:       logDir,
		BackupDir:    filepath.Join(cfg.DataDir, "backups"),
		ArtifactsDir: filepath.Join(cfg.DataDir, "artifacts"),
		DatasetDir:   cfg.DatasetDir,
		Now:          time.Now,
	}
	return svc.Snapshot(ctx)
}
