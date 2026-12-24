package ops

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/store"
)

// MigrationPlan is the read-only migration inspection result produced by
// PlanMigrations. Pending is always a non-nil slice. Unknown is true when the
// database schema cannot be classified safely (missing/corrupt version table,
// newer than this binary, or inconsistent applied versions); callers must
// fail closed without migrating when Unknown is true or Current > Target.
type MigrationPlan struct {
	Current int64   `json:"current"`
	Target  int64   `json:"target"`
	Pending []int64 `json:"pending"`
	Unknown bool    `json:"unknown"`
}

var (
	errReadOnlyDBNotConfigured = errors.New("ops: read-only database path is required")
	errReadOnlyDBUnavailable   = errors.New("ops: database is unavailable for read-only inspection")
	errMigrationPlanCanceled   = errors.New("ops: migration plan canceled")
	errMigrationPlanNoDB       = errors.New("ops: migration plan requires a database handle")
)

// OpenReadOnlyDB opens an existing SQLite database file read-only (mode=ro)
// without running migrations or creating the file. Errors are sanitized and
// never include paths, DSNs or SQL text.
func OpenReadOnlyDB(ctx context.Context, dbPath string) (*sql.DB, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, errReadOnlyDBUnavailable
	}
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return nil, errReadOnlyDBNotConfigured
	}
	info, err := os.Lstat(dbPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errReadOnlyDBUnavailable
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, errReadOnlyDBUnavailable
	}
	u := url.URL{Path: filepath.ToSlash(absPath)}
	dsn := "file:" + u.EscapedPath() + "?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, errReadOnlyDBUnavailable
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	pingCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		pingCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, errReadOnlyDBUnavailable
	}
	return db, nil
}

// PlanMigrations reads goose_db_version through the supplied raw database
// handle and computes the embedded target schema version, pending migration
// versions and unknown/newer-schema classification. It is strictly read-only:
// it never calls store.Open or runs migrations.
func PlanMigrations(ctx context.Context, db *sql.DB) (MigrationPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	versions := store.EmbeddedMigrationVersions()
	target := store.ExpectedSchemaVersion()
	plan := MigrationPlan{
		Target:  target,
		Pending: []int64{},
	}
	if target <= 0 || len(versions) == 0 {
		plan.Unknown = true
		return plan, nil
	}
	if err := ctx.Err(); err != nil {
		plan.Unknown = true
		return plan, errMigrationPlanCanceled
	}
	if db == nil {
		plan.Unknown = true
		return plan, errMigrationPlanNoDB
	}

	var current int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&current); err != nil {
		plan.Unknown = true
		return plan, nil
	}
	plan.Current = current
	if current > target {
		// Newer database schema than this binary understands: fail closed.
		plan.Unknown = true
		return plan, nil
	}

	rows, err := db.QueryContext(ctx, `SELECT version_id FROM goose_db_version WHERE is_applied=1`)
	if err != nil {
		plan.Unknown = true
		return plan, nil
	}
	applied := map[int64]bool{}
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			plan.Unknown = true
			return plan, nil
		}
		if v > 0 {
			applied[v] = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		plan.Unknown = true
		return plan, nil
	}
	_ = rows.Close()

	versionSet := make(map[int64]bool, len(versions))
	for _, v := range versions {
		versionSet[v] = true
	}
	for v := range applied {
		if !versionSet[v] || v > target {
			plan.Unknown = true
			return plan, nil
		}
	}
	if current > 0 && !versionSet[current] {
		plan.Unknown = true
		return plan, nil
	}

	pending := make([]int64, 0, len(versions))
	for _, v := range versions {
		if applied[v] {
			continue
		}
		if v < current {
			// A version below the recorded current version is missing from the
			// applied set: the schema is inconsistent/unknown, not a safe
			// pending migration state.
			plan.Unknown = true
			return plan, nil
		}
		if v > current {
			pending = append(pending, v)
		}
	}
	if current == target && !applied[target] {
		plan.Unknown = true
		return plan, nil
	}
	plan.Pending = pending
	return plan, nil
}
