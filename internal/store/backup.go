package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pwnix/internal/secrets"
)

// Restore-safety sentinels. Restore validation returns these wrapped errors so
// callers can fail closed without matching unstable SQLite error text.
var (
	// ErrSchemaMismatch means the restored database schema (goose_db_version,
	// required tables) does not match the executing binary's embedded schema.
	ErrSchemaMismatch = errors.New("store: restored schema version mismatch")
	// ErrEncryptionKeyMismatch means sealed restored data could not be decrypted
	// with the restored master key.
	ErrEncryptionKeyMismatch = errors.New("store: restored encryption key mismatch")
	// ErrIntegrityCheckFailed means SQLite's integrity check did not return ok.
	ErrIntegrityCheckFailed = errors.New("store: database integrity check failed")
	// ErrEventChainInvalid means the restored audit event hash chain failed.
	ErrEventChainInvalid = errors.New("store: event chain invalid")
)

// RestoreValidation is the sanitized summary of read-only restored database
// validation. It contains no file paths or secret values.
type RestoreValidation struct {
	SchemaVersion                int64 `json:"schema_version"`
	ExpectedSchemaVersion        int64 `json:"expected_schema_version"`
	EventCount                   int   `json:"event_count"`
	ProviderKeysVerified         int   `json:"provider_keys_verified"`
	NotificationChannelsVerified int   `json:"notification_channels_verified"`
	// DatasetBlobsVerified is the number of U7 encrypted dataset blob samples
	// successfully decrypted during validation (0 or 1 per restored
	// blobs/objects or datasets/objects directory). It is a sample count, not
	// the total number of encrypted dataset blobs.
	DatasetBlobsVerified int `json:"dataset_blobs_verified"`
	RequiredTables       int `json:"required_tables"`
}

// requiredCoreTables are tables that must exist in any schema-compatible
// restored database. Schema version equality already proves the migration set
// matches; this set additionally catches stripped/rebuilt databases that keep
// goose_db_version but lost core phase tables.
var requiredCoreTables = []string{
	"provider_profiles",
	"settings",
	"engagements",
	"runs",
	"events",
	"artifacts",
	"case_items",
	"kb_cves",
	"report_runs",
	"report_exports",
	"poc_packages",
	"source_assets",
	"trajectories",
	"llm_calls",
	"knowledge_items",
	"dataset_exports",
	"notification_channels",
	"notification_deliveries",
	"finding_chains",
	"finding_chain_steps",
	"rtnet_audit_cursors",
	"cloud_accounts",
	"lab_services",
}

// ExpectedSchemaVersion returns the highest migration version embedded in the
// current binary's migration filesystem. It is the schema version a restored
// database must match before the binary opens it.
func ExpectedSchemaVersion() int64 {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return 0
	}
	var max int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		match := migrationFilenamePattern.FindStringSubmatch(entry.Name())
		if match == nil {
			continue
		}
		var version int64
		if _, err := fmt.Sscanf(match[1], "%d", &version); err != nil {
			continue
		}
		if version > max {
			max = version
		}
	}
	return max
}

func sqliteURI(path string, readOnly, immutable bool) string {
	u := url.URL{Path: filepath.ToSlash(path)}
	base := "file:" + u.EscapedPath()
	if readOnly {
		if immutable {
			return base + "?mode=ro&immutable=1"
		}
		return base + "?mode=ro"
	}
	return base + "?_pragma=busy_timeout(5000)"
}

// SnapshotDB writes a consistent standalone SQLite snapshot of the store's
// database to destPath using VACUUM INTO, then verifies the snapshot with
// PRAGMA integrity_check. destPath must not already exist; the resulting file
// is forced to mode 0600 and is removed on failure. Taking a snapshot of a
// live WAL-mode database may checkpoint its WAL; that is accepted and never
// runs migrations or modifies schema/data.
func (s *Store) SnapshotDB(ctx context.Context, destPath string) error {
	if s == nil || s.db == nil {
		return errors.New("store: snapshot requires an open store")
	}
	return snapshotDBFrom(ctx, s.db, destPath)
}

// SnapshotDBFile snapshots the SQLite database file at srcDBPath without
// running migrations against the source database. It is used by the backup
// CLI so taking a backup never mutates the live data directory schema.
// Reading a live WAL-mode source database to run VACUUM INTO may cause SQLite
// to checkpoint the source WAL; this is an accepted side effect (committed
// data remains visible and no schema/data is modified).
func SnapshotDBFile(ctx context.Context, srcDBPath, destPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(srcDBPath) == "" {
		return errors.New("store: source database path is required")
	}
	absSrc, err := filepath.Abs(srcDBPath)
	if err != nil {
		return fmt.Errorf("store: resolve source database path: %w", err)
	}
	info, err := os.Lstat(absSrc)
	if err != nil {
		return fmt.Errorf("store: stat source database: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("store: source database must be a regular file")
	}
	db, err := sql.Open("sqlite", sqliteURI(absSrc, false, false))
	if err != nil {
		return fmt.Errorf("store: open source database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("store: ping source database: %w", err)
	}
	return snapshotDBFrom(ctx, db, destPath)
}

func snapshotDBFrom(ctx context.Context, db *sql.DB, destPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(destPath) == "" || strings.ContainsRune(destPath, 0) {
		return errors.New("store: snapshot destination path is required")
	}
	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return fmt.Errorf("store: resolve snapshot path: %w", err)
	}
	if _, err := os.Lstat(absDest); err == nil {
		return errors.New("store: snapshot destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("store: inspect snapshot destination: %w", err)
	}
	parent := filepath.Dir(absDest)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("store: create snapshot directory: %w", err)
	}
	cleanupDest := func() { _ = os.Remove(absDest) }

	// Prefer a bound parameter when the SQLite driver accepts it. VACUUM INTO
	// takes a filename expression; fall back to a safely single-quote-escaped
	// literal for the validated temporary path (never user-controlled input in
	// the backup flow).
	_, err = db.ExecContext(ctx, `VACUUM INTO ?`, absDest)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			cleanupDest()
			return ctxErr
		}
		cleanupDest()
		quoted := `VACUUM INTO '` + strings.ReplaceAll(absDest, `'`, `''`) + `'`
		if _, err2 := db.ExecContext(ctx, quoted); err2 != nil {
			cleanupDest()
			return fmt.Errorf("store: snapshot database: %w", err2)
		}
	}
	if err := ctx.Err(); err != nil {
		cleanupDest()
		return err
	}
	if err := os.Chmod(absDest, 0o600); err != nil {
		cleanupDest()
		return fmt.Errorf("store: secure snapshot file: %w", err)
	}
	info, err := os.Stat(absDest)
	if err != nil {
		cleanupDest()
		return fmt.Errorf("store: stat snapshot: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		cleanupDest()
		return errors.New("store: snapshot output is not a non-empty regular file")
	}
	if err := checkSQLiteIntegrity(ctx, absDest); err != nil {
		cleanupDest()
		return err
	}
	if err := os.Chmod(absDest, 0o600); err != nil {
		cleanupDest()
		return fmt.Errorf("store: secure snapshot file: %w", err)
	}
	return nil
}

func checkSQLiteIntegrity(ctx context.Context, dbPath string) error {
	db, err := sql.Open("sqlite", sqliteURI(dbPath, true, true))
	if err != nil {
		return fmt.Errorf("%w: open snapshot: %v", ErrIntegrityCheckFailed, err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("%w: open snapshot: %v", ErrIntegrityCheckFailed, err)
	}
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return fmt.Errorf("%w: scan integrity result: %v", ErrIntegrityCheckFailed, err)
		}
		count++
		if result != "ok" {
			return fmt.Errorf("%w: integrity_check reported a problem", ErrIntegrityCheckFailed)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	if count != 1 {
		return fmt.Errorf("%w: unexpected integrity_check result count %d", ErrIntegrityCheckFailed, count)
	}
	return nil
}

// ValidateRestoredDB opens dbPath read-only (mode=ro immutable, no migrations)
// and validates schema compatibility, integrity, the audit event hash chain,
// and decryptability of sealed provider keys, U8 notification tokens and a U7
// encrypted dataset blob sample using masterKey. It never writes to dbPath or
// runs goose migrations.
func ValidateRestoredDB(ctx context.Context, dbPath string, masterKey []byte) (RestoreValidation, error) {
	var out RestoreValidation
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if len(masterKey) != 32 {
		return out, fmt.Errorf("%w: master key must be 32 bytes", ErrEncryptionKeyMismatch)
	}
	sealer, err := secrets.New(masterKey)
	if err != nil {
		return out, fmt.Errorf("%w: invalid master key", ErrEncryptionKeyMismatch)
	}
	if strings.TrimSpace(dbPath) == "" {
		return out, errors.New("store: restored database path is required")
	}
	absDB, err := filepath.Abs(dbPath)
	if err != nil {
		return out, fmt.Errorf("store: resolve restored database path: %w", err)
	}
	info, err := os.Stat(absDB)
	if err != nil {
		return out, fmt.Errorf("%w: stat restored database: %v", ErrIntegrityCheckFailed, err)
	}
	if !info.Mode().IsRegular() {
		return out, fmt.Errorf("%w: restored database is not a regular file", ErrIntegrityCheckFailed)
	}

	db, err := sql.Open("sqlite", sqliteURI(absDB, true, true))
	if err != nil {
		return out, fmt.Errorf("%w: open restored database: %v", ErrIntegrityCheckFailed, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return out, fmt.Errorf("%w: open restored database: %v", ErrIntegrityCheckFailed, err)
	}

	if err := checkSQLiteIntegrityDB(ctx, db); err != nil {
		return out, err
	}

	expected := ExpectedSchemaVersion()
	out.ExpectedSchemaVersion = expected
	if expected <= 0 {
		return out, fmt.Errorf("%w: embedded schema version is unavailable", ErrSchemaMismatch)
	}
	var maxVersion int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&maxVersion); err != nil {
		return out, fmt.Errorf("%w: goose_db_version is missing or unreadable", ErrSchemaMismatch)
	}
	if maxVersion != expected {
		return out, fmt.Errorf("%w: restored schema version %d, expected %d", ErrSchemaMismatch, maxVersion, expected)
	}
	var applied int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM goose_db_version WHERE version_id=? AND is_applied=1`, expected).Scan(&applied); err != nil {
		return out, fmt.Errorf("%w: goose_db_version is corrupt", ErrSchemaMismatch)
	}
	if applied == 0 {
		return out, fmt.Errorf("%w: latest schema version %d is not recorded as applied", ErrSchemaMismatch, expected)
	}
	out.SchemaVersion = maxVersion

	tableRows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		return out, fmt.Errorf("%w: read restored schema tables", ErrSchemaMismatch)
	}
	tables := map[string]bool{}
	for tableRows.Next() {
		var name string
		if err := tableRows.Scan(&name); err != nil {
			tableRows.Close()
			return out, fmt.Errorf("%w: read restored schema tables", ErrSchemaMismatch)
		}
		tables[name] = true
	}
	if err := tableRows.Err(); err != nil {
		tableRows.Close()
		return out, fmt.Errorf("%w: read restored schema tables", ErrSchemaMismatch)
	}
	_ = tableRows.Close()
	for _, required := range requiredCoreTables {
		if !tables[required] {
			return out, fmt.Errorf("%w: restored database is missing required table %s", ErrSchemaMismatch, required)
		}
	}
	out.RequiredTables = len(requiredCoreTables)

	eventCount, err := verifyEventChainQuery(ctx, db)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrEventChainInvalid, err)
	}
	out.EventCount = eventCount

	providerRows, err := db.QueryContext(ctx, `SELECT COALESCE(api_key_encrypted, x''), COALESCE(extra_headers_encrypted, x'') FROM provider_profiles ORDER BY id`)
	if err != nil {
		return out, fmt.Errorf("store: read restored provider profiles: %w", err)
	}
	for providerRows.Next() {
		var apiKey, extra []byte
		if err := providerRows.Scan(&apiKey, &extra); err != nil {
			providerRows.Close()
			return out, fmt.Errorf("store: scan restored provider profile: %w", err)
		}
		if len(apiKey) > 0 {
			if _, err := sealer.Open(apiKey); err != nil {
				providerRows.Close()
				return out, fmt.Errorf("%w: provider API key decryption failed", ErrEncryptionKeyMismatch)
			}
			out.ProviderKeysVerified++
		}
		if len(extra) > 0 {
			if _, err := sealer.Open(extra); err != nil {
				providerRows.Close()
				return out, fmt.Errorf("%w: provider extra headers decryption failed", ErrEncryptionKeyMismatch)
			}
			out.ProviderKeysVerified++
		}
	}
	if err := providerRows.Err(); err != nil {
		providerRows.Close()
		return out, fmt.Errorf("store: read restored provider profiles: %w", err)
	}
	_ = providerRows.Close()

	channelRows, err := db.QueryContext(ctx, `SELECT bot_token_encrypted FROM notification_channels ORDER BY id`)
	if err != nil {
		return out, fmt.Errorf("store: read restored notification channels: %w", err)
	}
	for channelRows.Next() {
		var sealed []byte
		if err := channelRows.Scan(&sealed); err != nil {
			channelRows.Close()
			return out, fmt.Errorf("store: scan restored notification channel: %w", err)
		}
		if len(sealed) == 0 {
			channelRows.Close()
			return out, fmt.Errorf("%w: notification channel token is empty", ErrEncryptionKeyMismatch)
		}
		if _, err := sealer.Open(sealed); err != nil {
			channelRows.Close()
			return out, fmt.Errorf("%w: notification channel token decryption failed", ErrEncryptionKeyMismatch)
		}
		out.NotificationChannelsVerified++
	}
	if err := channelRows.Err(); err != nil {
		channelRows.Close()
		return out, fmt.Errorf("store: read restored notification channels: %w", err)
	}
	_ = channelRows.Close()

	blobCount, err := validateRestoredDatasetBlobSample(ctx, filepath.Dir(absDB), sealer)
	if err != nil {
		return out, err
	}
	out.DatasetBlobsVerified = blobCount
	return out, nil
}

func checkSQLiteIntegrityDB(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return fmt.Errorf("%w: scan integrity result: %v", ErrIntegrityCheckFailed, err)
		}
		count++
		if result != "ok" {
			return fmt.Errorf("%w: integrity_check reported a problem", ErrIntegrityCheckFailed)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheckFailed, err)
	}
	if count != 1 {
		return fmt.Errorf("%w: unexpected integrity_check result count %d", ErrIntegrityCheckFailed, count)
	}
	return nil
}

func isLowerHex64(name string) bool {
	if len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validateRestoredDatasetBlobSample decrypts one U7 encrypted blob sample from
// sibling blobs/objects or datasets/objects directories (if any exist) using
// the restored sealer and verifies the plaintext hash matches the filename.
func validateRestoredDatasetBlobSample(ctx context.Context, restoredRoot string, sealer *secrets.Sealer) (int, error) {
	for _, rel := range []string{filepath.Join("blobs", "objects"), filepath.Join("datasets", "objects")} {
		dir := filepath.Join(restoredRoot, rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrInvalid) {
				continue
			}
			return 0, fmt.Errorf("store: read restored dataset blob directory: %w", err)
		}
		var names []string
		for _, entry := range entries {
			if entry.IsDir() || !isLowerHex64(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				return 0, fmt.Errorf("store: inspect restored dataset blob: %w", err)
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return 0, errors.New("store: restored dataset blob is not a regular file")
			}
			names = append(names, entry.Name())
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		raw, err := os.ReadFile(filepath.Join(dir, names[0]))
		if err != nil {
			return 0, fmt.Errorf("store: read restored dataset blob sample: %w", err)
		}
		const blobHeader = "RTENC1"
		if !bytes.HasPrefix(raw, []byte(blobHeader)) {
			return 0, fmt.Errorf("%w: restored dataset blob has an invalid header", ErrEncryptionKeyMismatch)
		}
		plain, err := sealer.Open(raw[len(blobHeader):])
		if err != nil {
			return 0, fmt.Errorf("%w: restored dataset blob decryption failed", ErrEncryptionKeyMismatch)
		}
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != names[0] {
			return 0, errors.New("store: restored dataset blob plaintext hash mismatch")
		}
		return 1, nil
	}
	return 0, nil
}
