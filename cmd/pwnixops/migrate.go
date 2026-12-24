package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"pwnix/internal/config"
	"pwnix/internal/ops"
	"pwnix/internal/store"
)

type migrateResult struct {
	OK            bool   `json:"ok"`
	CurrentBefore int64  `json:"current_before"`
	Target        int64  `json:"target"`
	CurrentAfter  int64  `json:"current_after"`
	PendingBefore int    `json:"pending_before"`
	Migrated      bool   `json:"migrated"`
	Unknown       bool   `json:"unknown"`
	Error         string `json:"error,omitempty"`
}

func migratePlanUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: pwnixops migrate-plan [--json] [--help]

Prints the read-only migration plan (current, target, pending, unknown) by
opening the SQLite database read-only and querying goose_db_version. Never runs
migrations. Exit codes: 0 known schema (pending migrations may be listed),
2 usage/config error, 3 unknown/newer schema or database unavailable.`)
}

func migrateUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: pwnixops migrate --confirm [--require-backup-fresh] [--json] [--help]

Applies pending embedded migrations (goose Up via store.Open) only after
read-only migration planning and preflight checks succeed. Requires --confirm;
never runs down migrations and never modifies migration files. Exit codes:
0 applied or already current, 2 usage/config/confirmation error,
3 preflight/environment/migration failure or unknown/newer schema.`)
}

func writeMigrationPlan(stdout io.Writer, jsonOut bool, plan ops.MigrationPlan) {
	if plan.Pending == nil {
		plan.Pending = []int64{}
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(plan)
		return
	}
	fmt.Fprintf(stdout, "migrate-plan: current=%d target=%d pending=%v unknown=%v\n", plan.Current, plan.Target, plan.Pending, plan.Unknown)
}

func writeMigrateResult(stdout io.Writer, jsonOut bool, result migrateResult) {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(result)
		return
	}
	if result.OK {
		fmt.Fprintf(stdout, "migrate: OK current_before=%d target=%d current_after=%d migrated=%v\n",
			result.CurrentBefore, result.Target, result.CurrentAfter, result.Migrated)
		return
	}
	fmt.Fprintf(stdout, "migrate: FAILED error=%s\n", result.Error)
}

func runMigratePlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("migrate-plan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			migratePlanUsage(stdout)
			return exitOK
		}
		fmt.Fprintln(stderr, "migrate-plan: invalid arguments")
		return exitConfigError
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "migrate-plan: unexpected positional arguments")
		return exitConfigError
	}
	cfg, err := loadConfigForMode("")
	if err != nil {
		var pathErr *config.ProductionPathError
		writeMigrationPlan(stdout, *jsonOut, ops.MigrationPlan{
			Target:  store.ExpectedSchemaVersion(),
			Pending: []int64{},
			Unknown: true,
		})
		if errors.As(err, &pathErr) {
			return exitEnvironment
		}
		return exitConfigError
	}
	ctx := context.Background()
	db, err := ops.OpenReadOnlyDB(ctx, cfg.DBPath)
	if err != nil {
		writeMigrationPlan(stdout, *jsonOut, ops.MigrationPlan{
			Target:  store.ExpectedSchemaVersion(),
			Pending: []int64{},
			Unknown: true,
		})
		return exitEnvironment
	}
	defer db.Close()
	plan, err := ops.PlanMigrations(ctx, db)
	if err != nil {
		plan.Unknown = true
		if plan.Pending == nil {
			plan.Pending = []int64{}
		}
		writeMigrationPlan(stdout, *jsonOut, plan)
		return exitEnvironment
	}
	writeMigrationPlan(stdout, *jsonOut, plan)
	if plan.Unknown || plan.Current > plan.Target {
		return exitEnvironment
	}
	return exitOK
}

func runMigrate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "emit sanitized JSON")
	confirm := fs.Bool("confirm", false, "confirm applying pending migrations")
	requireFresh := fs.Bool("require-backup-fresh", false, "require a fresh backup archive in preflight")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			migrateUsage(stdout)
			return exitOK
		}
		writeMigrateResult(stdout, *jsonOut, migrateResult{Error: "invalid_arguments"})
		return exitConfigError
	}
	if fs.NArg() != 0 {
		writeMigrateResult(stdout, *jsonOut, migrateResult{Error: "invalid_arguments"})
		return exitConfigError
	}
	if !*confirm {
		writeMigrateResult(stdout, *jsonOut, migrateResult{OK: false, Error: "confirmation_required"})
		_ = stderr
		return exitConfigError
	}
	cfg, err := loadConfigForMode("")
	if err != nil {
		var pathErr *config.ProductionPathError
		writeMigrateResult(stdout, *jsonOut, migrateResult{Error: "configuration_invalid"})
		if errors.As(err, &pathErr) {
			return exitEnvironment
		}
		return exitConfigError
	}
	ctx := context.Background()
	result := migrateResult{Target: store.ExpectedSchemaVersion(), Unknown: true}

	// 1. Read-only plan before any possible migration side effect.
	db, err := ops.OpenReadOnlyDB(ctx, cfg.DBPath)
	if err != nil {
		result.Error = "unknown_schema"
		writeMigrateResult(stdout, *jsonOut, result)
		return exitEnvironment
	}
	plan, planErr := ops.PlanMigrations(ctx, db)
	_ = db.Close()
	if planErr != nil {
		plan.Unknown = true
	}
	result.Target = plan.Target
	result.CurrentBefore = plan.Current
	result.PendingBefore = len(plan.Pending)
	if plan.Unknown || plan.Current > plan.Target {
		if plan.Current > plan.Target {
			result.Error = "newer_schema"
		} else {
			result.Error = "unknown_schema"
		}
		writeMigrateResult(stdout, *jsonOut, result)
		return exitEnvironment
	}
	if len(plan.Pending) == 0 {
		result.OK = true
		result.Unknown = false
		result.CurrentAfter = plan.Current
		result.Migrated = false
		writeMigrateResult(stdout, *jsonOut, result)
		return exitOK
	}

	// 2. Preflight checks before mutating the schema.
	preflightOpts := ops.PreflightOptions{
		Config:             cfg,
		RequireBackupFresh: *requireFresh,
		LookupEnv:          os.LookupEnv,
		ReadOnlyProbe:      os.Getenv("PWNIX_OPS_PREFLIGHT_RO") == "1",
		RepoRoot:           preflightRepoRoot(""),
	}
	rep, perr := ops.Preflight(ctx, preflightOpts)
	if perr != nil || !rep.OK {
		result.Error = "preflight_failed"
		writeMigrateResult(stdout, *jsonOut, result)
		exitCode := exitEnvironment
		if cfgErr := cfg.ValidateProduction(); cfgErr != nil {
			var pathErr *config.ProductionPathError
			if errors.As(cfgErr, &pathErr) {
				exitCode = exitEnvironment
			} else {
				exitCode = exitConfigError
			}
		}
		return exitCode
	}

	// 3. Apply pending migrations via store.Open (goose Up only).
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		result.Error = "migration_failed"
		writeMigrateResult(stdout, *jsonOut, result)
		return exitEnvironment
	}
	_ = st.Close()

	// 4. Verify final schema read-only.
	verifyDB, err := ops.OpenReadOnlyDB(ctx, cfg.DBPath)
	if err != nil {
		result.Error = "migration_verification_failed"
		writeMigrateResult(stdout, *jsonOut, result)
		return exitEnvironment
	}
	after, afterErr := ops.PlanMigrations(ctx, verifyDB)
	_ = verifyDB.Close()
	if afterErr != nil || after.Unknown || after.Current != after.Target || len(after.Pending) != 0 {
		result.Error = "migration_verification_failed"
		writeMigrateResult(stdout, *jsonOut, result)
		return exitEnvironment
	}
	result.OK = true
	result.Unknown = false
	result.CurrentAfter = after.Current
	result.Migrated = true
	writeMigrateResult(stdout, *jsonOut, result)
	return exitOK
}
