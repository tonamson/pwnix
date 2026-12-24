// Command pwnixops is the production-operations operator CLI. Task 2 wires
// the minimal config-check dispatch; later production-hardening tasks add
// preflight, migration, drill, rekey, observability, capacity and integrity
// subcommands.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"pwnix/internal/config"
	"pwnix/internal/ops"
)

const (
	exitOK          = 0
	exitConfigError = 2
	exitEnvironment = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Pwnix production operations CLI

Usage: pwnixops <command> [flags]

Commands:
  config-check --mode local|production [--json]
      Validate configuration and local path safety without starting services.
      Exit codes: 0 valid, 2 invalid configuration/usage, 3 environment/path failure.
  preflight [--json] [--require-backup-fresh] [--mode local|production]
      Run read-only upgrade preflight checks (config, dirs, secret modes, DB
      integrity/schema/pending migrations, active runs/jobs, backup age, disk,
      pinned images, lab markers, event chain/evidence custody).
      Exit codes: 0 ok, 2 invalid configuration/usage, 3 environment/check failure.
  migrate-plan [--json]
      Print the read-only migration plan (current/target/pending/unknown).
      Exit codes: 0 known schema, 2 usage/config error, 3 unknown/newer/unavailable DB.
  migrate --confirm [--require-backup-fresh] [--json]
      Apply pending embedded migrations via store.Open only after read-only
      planning and preflight checks. Never runs down migrations.
  backup-drill (--passphrase-file <path>|--passphrase-stdin) [--work-dir <dir>] [--include-evidence] [--json]
      Create a U6 archive, verify it, restore to a throwaway dir and check
      schema/event-chain/artifact-hash/vault/U7-blob/ATEC-evidence/retention.
      Never touches the live data dir. Exit codes: 0 ok, 2 usage/config, 3 drill failure.
  dr-drill --confirm (--passphrase-file <path>|--passphrase-stdin) [--work-dir <dir>] [--json]
      Disaster-recovery drill: same restore-and-verify as backup-drill; the live
      container stop/volume-move/start/readiness is driven by scripts/ops-dr.sh.
      Exit codes: 0 ok, 2 usage/config, 3 drill failure.
  rekey (--dry-run | --confirm --new-key-file <path>) [--json]
      Rotate the master key: re-encrypt every registered sealed DB column,
      trajectory/dataset blob and ATEC evidence artifact, then swap the live
      key last. Fails closed on any unregistered sealed column. Run with
      services stopped and a fresh backup (scripts/rt-rotate-keys.sh).
      Exit codes: 0 ok, 2 usage/config, 3 rekey failure.
  slo check [--slo <path>] [--json]
      Evaluate SLO objectives against a point-in-time operational snapshot.
      Objectives needing historical sampling report insufficient_data (never a
      false pass). Exit codes: 0 pass, 2 usage/config, 3 fail/insufficient data.
  alerts check [--rules <path>] [--json]
      Validate that every rt_* metric referenced by the alert rules exists in
      the live Prometheus exposition (no Prometheus binary needed).
      Exit codes: 0 ok, 2 usage/config, 3 unknown metric referenced.
  logs verify [--max-bytes N] [--max-files N] [--json]
      Verify log rotation: active log present, rotated siblings, oversize files
      and file-count budget. Exit codes: 0 ok, 2 usage/config, 3 verify failure.
  verify-integrity [--json]
      Read-only data-integrity check: PRAGMA integrity_check/foreign_key_check,
      schema version, required tables, event hash chain, artifact/blob hashes
      and sampled ATEC evidence decryption. Never mutates data.
      Exit codes: 0 ok, 2 usage/config, 3 integrity failure.
  verify-retention [--json]
      Dry-run the U6 retention planner and assert it is reference-safe (every
      cited artifact/evidence/dataset/backup/log preserved). Never deletes.
      Exit codes: 0 ok, 2 usage/config, 3 planner error.
  capacity [--profile quick|full] [--concurrency N] [--iterations N] [--enforce] [--json]
      Run bounded capacity/performance benchmarks against a temp data dir with
      synthetic fixtures; report p50/p95/p99 + resource budgets. --enforce fails
      on a budget breach. Exit codes: 0 ok, 2 usage/config, 3 budget failure.
  sbom [--images a@sha256:..,b:tag] [--out PATH] [--json]
      Build a deterministic SBOM (Go/npm deps + pinned images) with a SHA256.
  release-check [--version V] [--commit C] [--scan-report PATH] [--sbom PATH] [--allowlist PATH] [--allow-missing-scan] [--json]
      Evaluate the release gate: SBOM, scan status, image pins, migration,
      backup/readiness, time-bounded vuln allowlist (expired entries fail).
      Exit codes: 0 ok, 2 usage/config, 3 gate failure.

Options:
  -h, --help    Show this help`)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitConfigError
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return exitOK
	case "config-check":
		return runConfigCheck(args[1:], stdout, stderr)
	case "preflight":
		return runPreflight(args[1:], stdout, stderr)
	case "migrate-plan":
		return runMigratePlan(args[1:], stdout, stderr)
	case "migrate":
		return runMigrate(args[1:], stdout, stderr)
	case "backup-drill":
		return runBackupDrill(args[1:], stdout, stderr)
	case "dr-drill":
		return runDRDrill(args[1:], stdout, stderr)
	case "rekey":
		return runRekey(args[1:], stdout, stderr)
	case "slo":
		return runSLO(args[1:], stdout, stderr)
	case "alerts":
		return runAlerts(args[1:], stdout, stderr)
	case "logs":
		return runLogs(args[1:], stdout, stderr)
	case "verify-integrity":
		return runVerifyIntegrity(args[1:], stdout, stderr)
	case "verify-retention":
		return runVerifyRetention(args[1:], stdout, stderr)
	case "capacity":
		return runCapacity(args[1:], stdout, stderr)
	case "release-check":
		return runReleaseCheck(args[1:], stdout, stderr)
	case "sbom":
		return runSBOM(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "pwnixops: unknown command %q\n", args[0])
		usage(stderr)
		return exitConfigError
	}
}

func runConfigCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	modeRaw := fs.String("mode", "", "deployment mode (local|production)")
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK
		}
		return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
			OK:     false,
			Checks: []ops.ConfigCheckItem{{Name: "usage", OK: false, Code: "invalid_arguments", Message: "invalid config-check arguments"}},
		}, exitConfigError)
	}
	if fs.NArg() != 0 {
		return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
			OK:     false,
			Checks: []ops.ConfigCheckItem{{Name: "usage", OK: false, Code: "invalid_arguments", Message: "unexpected positional arguments"}},
		}, exitConfigError)
	}
	mode := strings.ToLower(strings.TrimSpace(*modeRaw))
	if mode != "" && mode != string(config.DeploymentLocal) && mode != string(config.DeploymentProduction) {
		return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
			OK:     false,
			Mode:   mode,
			Checks: []ops.ConfigCheckItem{{Name: "config", OK: false, Code: "invalid_mode", Message: "deployment mode must be local or production"}},
		}, exitConfigError)
	}

	cfg, err := loadConfigForMode(mode)
	if err != nil {
		var pathErr *config.ProductionPathError
		if errors.As(err, &pathErr) {
			return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
				OK:   false,
				Mode: modeOrDefault(mode),
				Checks: []ops.ConfigCheckItem{{
					Name: pathErr.Check, OK: false, Code: "environment_invalid", Message: pathErr.Message,
				}},
			}, exitEnvironment)
		}
		return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
			OK:     false,
			Mode:   modeOrDefault(mode),
			Checks: []ops.ConfigCheckItem{{Name: "config", OK: false, Code: "config_invalid", Message: safeConfigError(err)}},
		}, exitConfigError)
	}
	if mode == "" {
		mode = string(cfg.DeploymentMode)
		if mode == "" {
			mode = string(config.DeploymentLocal)
		}
	}
	cfg.DeploymentMode = config.DeploymentMode(mode)
	if err := cfg.ValidateProduction(); err != nil {
		var pathErr *config.ProductionPathError
		if errors.As(err, &pathErr) {
			return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
				OK:   false,
				Mode: mode,
				Checks: []ops.ConfigCheckItem{{
					Name: pathErr.Check, OK: false, Code: "environment_invalid", Message: pathErr.Message,
				}},
			}, exitEnvironment)
		}
		return writeConfigCheck(stdout, stderr, *jsonOut, ops.ConfigCheckResult{
			OK:     false,
			Mode:   mode,
			Checks: []ops.ConfigCheckItem{{Name: "config", OK: false, Code: "config_invalid", Message: err.Error()}},
		}, exitConfigError)
	}

	result := ops.CheckConfigEnvironmentWithOptions(cfg, ops.ConfigCheckOptions{
		ReadOnlyProbe: os.Getenv("PWNIX_OPS_CONFIG_CHECK_RO") == "1",
	})
	result.Mode = mode
	checks := make([]ops.ConfigCheckItem, 0, len(result.Checks)+1)
	checks = append(checks, ops.ConfigCheckItem{Name: "config", OK: true})
	checks = append(checks, result.Checks...)
	result.Checks = checks
	if !result.OK {
		return writeConfigCheck(stdout, stderr, *jsonOut, result, exitEnvironment)
	}
	return writeConfigCheck(stdout, stderr, *jsonOut, result, exitOK)
}

func modeOrDefault(mode string) string {
	if mode == "" {
		return string(config.DeploymentLocal)
	}
	return mode
}

// loadConfigForMode applies an explicit --mode flag before config.Load so an
// operator can validate/check a mode that differs from PWNIX_DEPLOYMENT_MODE
// in the ambient environment (for example --mode local with a production env).
func loadConfigForMode(mode string) (config.Config, error) {
	if mode == "" {
		return config.Load()
	}
	prev, hadPrev := os.LookupEnv("PWNIX_DEPLOYMENT_MODE")
	if err := os.Setenv("PWNIX_DEPLOYMENT_MODE", mode); err != nil {
		return config.Config{}, fmt.Errorf("set PWNIX_DEPLOYMENT_MODE: %w", err)
	}
	defer func() {
		if hadPrev {
			_ = os.Setenv("PWNIX_DEPLOYMENT_MODE", prev)
		} else {
			_ = os.Unsetenv("PWNIX_DEPLOYMENT_MODE")
		}
	}()
	return config.Load()
}

var envKeyPattern = regexp.MustCompile(`PWNIX_[A-Z0-9_]+`)

// safeConfigError extracts only an environment variable name from a config
// load error. Values, paths and raw error chains are never echoed.
func safeConfigError(err error) string {
	if err == nil {
		return "configuration is invalid"
	}
	msg := err.Error()
	if len(msg) <= 256 && !strings.ContainsAny(msg, "/\\\r\n\t") && !strings.Contains(msg, "secret") {
		return msg
	}
	if key := envKeyPattern.FindString(msg); key != "" {
		return "invalid " + key
	}
	return "configuration is invalid"
}

func writeConfigCheck(stdout, stderr io.Writer, jsonOut bool, result ops.ConfigCheckResult, exitCode int) int {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(result)
		return exitCode
	}
	status := "ok"
	if !result.OK {
		status = "failed"
	}
	fmt.Fprintf(stdout, "config-check: %s (mode=%s)\n", status, result.Mode)
	for _, check := range result.Checks {
		line := fmt.Sprintf("  [%s] %s", map[bool]string{true: "ok", false: "fail"}[check.OK], check.Name)
		if check.Code != "" {
			line += " (" + check.Code + ")"
		}
		if check.Message != "" {
			line += ": " + check.Message
		}
		fmt.Fprintln(stdout, line)
	}
	_ = stderr
	return exitCode
}
