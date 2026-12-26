package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const timeLayout = "2006-01-02T15:04:05.000000000Z"

type Store struct {
	db *sql.DB
	// eventMu serializes in-process hash-chain appends so concurrent callers
	// observe a single linear chain (cross-process safety comes from the
	// BEGIN IMMEDIATE transaction in AppendEvent).
	eventMu sync.Mutex
	// now is an optional clock used by store methods that stamp updated_at
	// without a caller-supplied timestamp. Tests may replace it; production
	// leaves it nil and uses time.Now.
	now func() time.Time
	// redactor is the optional defensive operator redaction floor used for
	// campaign rows and audit events. It is stored as an interface to avoid an
	// import cycle with vault (which imports store).
	redactorMu sync.RWMutex
	redactor   StringRedactor
	// TextSanitizer is an optional neutral text redaction hook (e.g. local IP
	// redaction) applied before persistence. Nil is a no-op.
	TextSanitizer func(string) string
}

func (s *Store) nowUTC() time.Time {
	if s.now == nil {
		return time.Now().UTC()
	}
	return s.now().UTC()
}

func Open(ctx context.Context, path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Pin migration execution to a single connection so PRAGMA statements in
	// NO TRANSACTION migrations (foreign_keys/legacy_alter_table) apply to the
	// same connection that executes the table rebuild statements. Normal
	// steady-state concurrency (4 connections) is restored after migrations.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	if err := validateMigrationSequence(migrationsFS, "migrations"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("validate migrations: %w", err)
	}
	goose.SetBaseFS(migrationsFS)
	if err := goose.SetDialect("sqlite3"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := verifyRequiredMigrationPredecessor(ctx, db, 19, 18); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(v string) time.Time {
	t, err := time.Parse(timeLayout, v)
	if err != nil || t.IsZero() {
		return time.Time{}
	}
	return t
}

// EmbeddedMigrationVersions returns the sorted positive migration versions
// embedded in the current binary. It is a pure read-only helper used by
// upgrade preflight and migration planning; it never opens or migrates a
// database.
func EmbeddedMigrationVersions() []int64 {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return []int64{}
	}
	versions := make([]int64, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		match := migrationFilenamePattern.FindStringSubmatch(entry.Name())
		if match == nil {
			continue
		}
		var version int64
		if _, err := fmt.Sscanf(match[1], "%d", &version); err != nil || version <= 0 {
			continue
		}
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	return versions
}

// VerifyEventChainReadOnly verifies the append-only event hash chain using a
// raw SQLite handle without running migrations or mutating the database. It
// is intended for upgrade preflight and restore verification.
func VerifyEventChainReadOnly(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("store: read-only database is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := verifyEventChainQuery(ctx, db)
	return err
}
