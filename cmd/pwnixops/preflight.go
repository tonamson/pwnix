package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"pwnix/internal/config"
	"pwnix/internal/ops"
)

func writePreflightReport(stdout io.Writer, jsonOut bool, report ops.PreflightReport) {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(report)
		return
	}
	status := "ok"
	if !report.OK {
		status = "failed"
	}
	fmt.Fprintf(stdout, "preflight: %s (schema_version=%d pending=%d)\n", status, report.SchemaVersion, report.Pending)
	for _, check := range report.Checks {
		fmt.Fprintf(stdout, "  [%s] %s: %s\n", check.Status, check.Name, check.Detail)
	}
}

func preflightUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: pwnixops preflight [--json] [--require-backup-fresh] [--mode local|production] [--repo-root DIR] [--help]

Runs read-only upgrade preflight checks and prints sanitized results. Never
prints paths, DSNs, keys, tokens or passphrases. --require-backup-fresh makes
a missing/stale backup archive a failing check. Exit codes: 0 ok,
2 invalid configuration/usage, 3 environment/check failure.`)
}

func preflightRepoRoot(flagValue string) string {
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("PWNIX_REPO_ROOT")); v != "" {
		return v
	}
	if _, err := os.Stat("go.mod"); err == nil {
		if _, err := os.Stat("compose.yaml"); err == nil {
			if cwd, err := os.Getwd(); err == nil {
				return cwd
			}
		}
	}
	return ""
}

func runPreflight(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	requireFresh := fs.Bool("require-backup-fresh", false, "fail when no fresh backup archive exists")
	modeRaw := fs.String("mode", "", "deployment mode (local|production)")
	repoRoot := fs.String("repo-root", "", "repository root for pinned-image verification")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			preflightUsage(stdout)
			return exitOK
		}
		writePreflightReport(stdout, *jsonOut, ops.PreflightReport{
			OK: false, Checks: []ops.Check{{Name: "usage", Status: "fail", Detail: "invalid preflight arguments"}},
		})
		return exitConfigError
	}
	if fs.NArg() != 0 {
		writePreflightReport(stdout, *jsonOut, ops.PreflightReport{
			OK: false, Checks: []ops.Check{{Name: "usage", Status: "fail", Detail: "unexpected positional arguments"}},
		})
		return exitConfigError
	}
	mode := strings.ToLower(strings.TrimSpace(*modeRaw))
	if mode != "" && mode != string(config.DeploymentLocal) && mode != string(config.DeploymentProduction) {
		writePreflightReport(stdout, *jsonOut, ops.PreflightReport{
			OK: false, Checks: []ops.Check{{Name: "config", Status: "fail", Detail: "deployment mode must be local or production"}},
		})
		return exitConfigError
	}
	cfg, err := loadConfigForMode(mode)
	if err != nil {
		var pathErr *config.ProductionPathError
		code := exitConfigError
		detail := safeConfigError(err)
		if errors.As(err, &pathErr) {
			code = exitEnvironment
			detail = pathErr.Message
		}
		writePreflightReport(stdout, *jsonOut, ops.PreflightReport{
			OK: false, Checks: []ops.Check{{Name: "config", Status: "fail", Detail: detail}},
		})
		return code
	}
	opts := ops.PreflightOptions{
		Config:             cfg,
		RequireBackupFresh: *requireFresh,
		LookupEnv:          os.LookupEnv,
		ReadOnlyProbe:      os.Getenv("PWNIX_OPS_PREFLIGHT_RO") == "1",
		RepoRoot:           preflightRepoRoot(*repoRoot),
	}
	report, perr := ops.Preflight(context.Background(), opts)
	exitCode := exitOK
	if perr != nil || !report.OK {
		exitCode = exitEnvironment
		if cfgErr := cfg.ValidateProduction(); cfgErr != nil {
			var pathErr *config.ProductionPathError
			if errors.As(cfgErr, &pathErr) {
				exitCode = exitEnvironment
			} else {
				exitCode = exitConfigError
			}
		}
	}
	writePreflightReport(stdout, *jsonOut, report)
	_ = stderr
	return exitCode
}
