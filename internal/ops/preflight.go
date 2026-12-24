package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/hardening"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const (
	// DefaultMaxBackupAge is the default freshness window for upgrade
	// preflight backup checks.
	DefaultMaxBackupAge = 24 * time.Hour
	// DefaultMinFreeBytes is the default minimum free disk headroom required
	// by upgrade preflight.
	DefaultMinFreeBytes int64 = 512 << 20

	checkStatusOK      = "ok"
	checkStatusWarn    = "warn"
	checkStatusFail    = "fail"
	checkStatusSkipped = "skipped"
)

var rtBackupArchiveRE = regexp.MustCompile(`^rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$`)

// Check is one sanitized preflight check result. Name and Detail never
// contain operator secrets, absolute paths, DSNs or raw error text.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// PreflightReport is the sanitized result of Preflight. OK is true only when
// every check is ok/warn/skipped (no fail status).
type PreflightReport struct {
	OK            bool    `json:"ok"`
	SchemaVersion int64   `json:"schema_version"`
	Pending       int     `json:"pending"`
	Checks        []Check `json:"checks"`
}

// ImagePinVerification carries a precomputed U6 pinned-image verification
// result when available (for example from scripts/verify-image-pins.sh). It
// contains only counts/status, never paths or refs.
type ImagePinVerification struct {
	Available  bool
	OK         bool
	Violations int
}

// PreflightOptions configures Preflight. Config supplies the resolved paths
// and deployment mode; lookup/clock/limits are injectable for deterministic
// tests. Preflight never reads secret file contents into report output.
type PreflightOptions struct {
	Config             config.Config
	Now                func() time.Time
	MaxBackupAge       time.Duration
	MinFreeBytes       int64
	RequireBackupFresh bool
	ReadOnlyProbe      bool
	RepoRoot           string
	PinVerification    *ImagePinVerification
	LookupEnv          func(string) (string, bool)
	BackupDir          string
	// ExpectedSchemaVersion optionally overrides store.ExpectedSchemaVersion()
	// for tests; zero uses the embedded migration version.
	ExpectedSchemaVersion int64
}

var errPreflightCanceled = errors.New("ops: preflight canceled")

// Preflight runs read-only upgrade safety checks and returns a sanitized
// report. Domain check failures are reflected in Report.OK/Checks with a nil
// error; only context cancellation returns a sanitized non-nil error.
func Preflight(ctx context.Context, opts PreflightOptions) (PreflightReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rep := PreflightReport{Checks: []Check{}}
	failed := false
	add := func(name, status, detail string) {
		if status == checkStatusFail {
			failed = true
		}
		rep.Checks = append(rep.Checks, Check{Name: name, Status: status, Detail: detail})
	}
	if err := ctx.Err(); err != nil {
		add("context", checkStatusFail, "preflight canceled")
		rep.OK = false
		return rep, errPreflightCanceled
	}

	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	maxBackupAge := opts.MaxBackupAge
	if maxBackupAge <= 0 {
		maxBackupAge = DefaultMaxBackupAge
	}
	minFreeBytes := opts.MinFreeBytes
	if minFreeBytes <= 0 {
		minFreeBytes = DefaultMinFreeBytes
	}
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	// 1. Production configuration validation.
	if err := opts.Config.ValidateProduction(); err != nil {
		add("config", checkStatusFail, sanitizeConfigDetail(err))
	} else {
		mode := opts.Config.DeploymentMode
		if mode == "" {
			mode = config.DeploymentLocal
		}
		add("config", checkStatusOK, fmt.Sprintf("configuration valid (%s)", mode))
	}

	// 2. Data/DB/log directory writability.
	probeOpts := ConfigCheckOptions{ReadOnlyProbe: opts.ReadOnlyProbe}
	if err := checkWritablePath("", opts.Config.DataDir, true, probeOpts); err != nil {
		add("data_dir", checkStatusFail, "data directory is not writable")
	} else {
		add("data_dir", checkStatusOK, "data directory is writable")
	}
	dbDir := ""
	if strings.TrimSpace(opts.Config.DBPath) != "" {
		dbDir = filepath.Dir(opts.Config.DBPath)
	}
	if err := checkWritablePath("", dbDir, true, probeOpts); err != nil {
		add("db_dir", checkStatusFail, "database directory is not writable")
	} else {
		add("db_dir", checkStatusOK, "database directory is writable")
	}
	if err := checkWritablePath("", opts.Config.LogDir, true, probeOpts); err != nil {
		add("log_dir", checkStatusFail, "log directory is not writable")
	} else {
		add("log_dir", checkStatusOK, "log directory is writable")
	}

	// 3. Token/master key readable with owner-only permissions.
	if err := checkPreflightMasterKey(opts.Config.MasterKeyPath); err != nil {
		add("master_key", checkStatusFail, "master key is missing, unreadable or has unsafe permissions")
	} else {
		add("master_key", checkStatusOK, "master key is readable with owner-only permissions")
	}
	if err := checkPreflightAuthToken(opts.Config.AuthTokenPath); err != nil {
		add("auth_token", checkStatusFail, "auth token is missing, unreadable or has unsafe permissions")
	} else {
		add("auth_token", checkStatusOK, "auth token is readable with owner-only permissions")
	}

	// 4. Read-only database inspection (raw sql.Open; never store.Open).
	db, dbErr := OpenReadOnlyDB(ctx, opts.Config.DBPath)
	var plan MigrationPlan
	if dbErr != nil {
		add("db_integrity", checkStatusFail, "database is unavailable for read-only inspection")
		plan = MigrationPlan{Target: expectedSchemaVersion(opts), Pending: []int64{}, Unknown: true}
	} else {
		defer db.Close()
		if err := checkDBQuickIntegrity(ctx, db); err != nil {
			add("db_integrity", checkStatusFail, "database quick_check failed")
		} else {
			add("db_integrity", checkStatusOK, "database quick_check ok")
		}
		plan = planPreflightMigrations(ctx, db, opts)
	}
	rep.SchemaVersion = plan.Current

	// 5. Schema version vs embedded goose version and pending migrations.
	switch {
	case plan.Target <= 0:
		add("schema_version", checkStatusFail, "embedded schema version is unavailable")
		add("migrations_pending", checkStatusFail, "pending migrations cannot be determined")
	case plan.Unknown || plan.Current > plan.Target:
		if plan.Current > plan.Target {
			add("schema_version", checkStatusFail, "database schema is newer than this binary")
		} else {
			add("schema_version", checkStatusFail, "database schema is unknown or unreadable")
		}
		add("migrations_pending", checkStatusFail, "pending migrations cannot be determined")
		rep.Pending = 0
	case plan.Current == plan.Target:
		add("schema_version", checkStatusOK, "database schema matches this binary")
		add("migrations_pending", checkStatusOK, "no pending migrations")
		rep.Pending = 0
	default:
		add("schema_version", checkStatusWarn, "database schema is older than this binary")
		rep.Pending = len(plan.Pending)
		if rep.Pending > 0 {
			add("migrations_pending", checkStatusWarn, fmt.Sprintf("pending migrations: %d", rep.Pending))
		} else {
			add("migrations_pending", checkStatusOK, "no pending migrations")
		}
	}

	// 6. Active runs and jobs (upgrade must abort while work is active).
	if db == nil {
		add("active_runs", checkStatusFail, "active runs cannot be inspected")
		add("active_jobs", checkStatusFail, "active jobs cannot be inspected")
	} else {
		if n, err := countActiveRows(ctx, db, `SELECT COUNT(*) FROM runs WHERE status IN ('queued','running','pausing','paused','stopping')`); err != nil {
			add("active_runs", checkStatusFail, "active runs cannot be inspected")
		} else if n > 0 {
			add("active_runs", checkStatusFail, fmt.Sprintf("active runs: %d", n))
		} else {
			add("active_runs", checkStatusOK, "no active runs")
		}
		if n, err := countActiveRows(ctx, db, `SELECT COUNT(*) FROM jobs WHERE status IN ('queued','leased')`); err != nil {
			add("active_jobs", checkStatusFail, "active jobs cannot be inspected")
		} else if n > 0 {
			add("active_jobs", checkStatusFail, fmt.Sprintf("active jobs: %d", n))
		} else {
			add("active_jobs", checkStatusOK, "no active jobs")
		}
	}

	// 7. Backup age.
	backupDir := strings.TrimSpace(opts.BackupDir)
	if backupDir == "" && strings.TrimSpace(opts.Config.DataDir) != "" {
		backupDir = filepath.Join(opts.Config.DataDir, "backups")
	}
	fresh, ageKnown, age := latestBackupAge(backupDir, now)
	switch {
	case !ageKnown:
		if opts.RequireBackupFresh {
			add("backup_age", checkStatusFail, "no fresh backup is available")
		} else {
			add("backup_age", checkStatusWarn, "no fresh backup is available")
		}
	case fresh && age <= maxBackupAge:
		add("backup_age", checkStatusOK, "latest backup is fresh")
	default:
		if opts.RequireBackupFresh {
			add("backup_age", checkStatusFail, "latest backup is older than the allowed age")
		} else {
			add("backup_age", checkStatusWarn, "latest backup is older than the allowed age")
		}
	}

	// 8. Disk free.
	if diskPath := existingDiskPath(opts.Config.DataDir); diskPath == "" {
		add("disk_free", checkStatusSkipped, "free disk space check is unavailable")
	} else if _, free, supported := diskUsage(diskPath); !supported {
		add("disk_free", checkStatusSkipped, "free disk space check is unavailable")
	} else if free < minFreeBytes {
		add("disk_free", checkStatusFail, "free disk space is below the minimum")
	} else {
		add("disk_free", checkStatusOK, "free disk space is sufficient")
	}

	// 9. U6 pinned-image verification result if available.
	switch {
	case opts.PinVerification != nil:
		if !opts.PinVerification.Available {
			add("pinned_images", checkStatusSkipped, "pinned-image verification result is unavailable")
		} else if !opts.PinVerification.OK {
			v := opts.PinVerification.Violations
			if v < 0 {
				v = 0
			}
			add("pinned_images", checkStatusFail, fmt.Sprintf("pinned-image verification found %d violation(s)", v))
		} else {
			add("pinned_images", checkStatusOK, "pinned-image verification passed")
		}
	case strings.TrimSpace(opts.RepoRoot) != "":
		violations, err := hardening.CheckImagePins(opts.RepoRoot)
		if err != nil {
			add("pinned_images", checkStatusFail, "pinned-image verification could not run")
		} else if len(violations) > 0 {
			add("pinned_images", checkStatusFail, fmt.Sprintf("pinned-image verification found %d violation(s)", len(violations)))
		} else {
			add("pinned_images", checkStatusOK, "pinned-image verification passed")
		}
	default:
		add("pinned_images", checkStatusSkipped, "pinned-image verification result is unavailable")
	}

	// 10. No lab profile markers.
	labMarkers, labInspectErr := inspectLabMarkers(ctx, db, opts.Config, lookupEnv)
	switch {
	case labInspectErr != nil:
		add("lab_markers", checkStatusFail, "lab profile markers could not be inspected")
	case labMarkers:
		add("lab_markers", checkStatusFail, "lab profile markers are enabled")
	default:
		add("lab_markers", checkStatusOK, "no lab profile markers")
	}

	// 11. Read-only audit event chain verification.
	if db == nil {
		add("event_chain", checkStatusFail, "event chain cannot be verified")
	} else if err := verifyPreflightEventChain(ctx, db, plan); err != nil {
		add("event_chain", checkStatusFail, "event chain verification failed")
	} else {
		add("event_chain", checkStatusOK, "event chain verified")
	}

	// 12. Read-only evidence custody/artifact-reference verification.
	if db == nil {
		add("evidence_custody", checkStatusFail, "evidence custody cannot be verified")
	} else if status, detail := verifyPreflightEvidence(ctx, db, plan); status != "" {
		add("evidence_custody", status, detail)
	}

	rep.OK = !failed
	return rep, nil
}

func expectedSchemaVersion(opts PreflightOptions) int64 {
	if opts.ExpectedSchemaVersion > 0 {
		return opts.ExpectedSchemaVersion
	}
	return store.ExpectedSchemaVersion()
}

func planPreflightMigrations(ctx context.Context, db *sql.DB, opts PreflightOptions) MigrationPlan {
	if opts.ExpectedSchemaVersion <= 0 || opts.ExpectedSchemaVersion == store.ExpectedSchemaVersion() {
		if plan, err := PlanMigrations(ctx, db); err == nil {
			return plan
		}
	}
	// Test-only override path: inspect goose_db_version without changing the
	// production target calculation in PlanMigrations.
	target := expectedSchemaVersion(opts)
	plan := MigrationPlan{Target: target, Pending: []int64{}, Unknown: true}
	var current int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&current); err != nil {
		return plan
	}
	plan.Current = current
	versions := store.EmbeddedMigrationVersions()
	if target <= 0 || len(versions) == 0 {
		return plan
	}
	var appliedCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM goose_db_version WHERE version_id=? AND is_applied=1`, target).Scan(&appliedCount); err != nil {
		return plan
	}
	if current > target {
		plan.Unknown = true
		return plan
	}
	if current == target {
		if appliedCount == 0 {
			plan.Unknown = true
			return plan
		}
		plan.Unknown = false
		plan.Pending = []int64{}
		return plan
	}
	plan.Unknown = false
	pending := []int64{}
	for _, v := range versions {
		if v > current && v <= target {
			pending = append(pending, v)
		}
	}
	plan.Pending = pending
	return plan
}

func checkDBQuickIntegrity(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA quick_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		count++
		if result != "ok" {
			return errors.New("quick_check not ok")
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count != 1 {
		return errors.New("quick_check unexpected result count")
	}
	return nil
}

func countActiveRows(ctx context.Context, db *sql.DB, query string) (int, error) {
	var n int
	if err := db.QueryRowContext(ctx, query).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func checkPreflightMasterKey(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return errors.New("master key path is not configured")
	}
	info, err := os.Lstat(p)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("master key is not a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o400 == 0 {
		return errors.New("master key permissions are unsafe")
	}
	key, err := os.ReadFile(p)
	if err != nil || len(key) != 32 {
		return errors.New("master key is unreadable or invalid")
	}
	if _, err := secrets.New(key); err != nil {
		return errors.New("master key is invalid")
	}
	return nil
}

func checkPreflightAuthToken(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return errors.New("auth token path is not configured")
	}
	info, err := os.Lstat(p)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("auth token is not a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o400 == 0 {
		return errors.New("auth token permissions are unsafe")
	}
	data, err := os.ReadFile(p)
	if err != nil || strings.TrimSpace(string(data)) == "" {
		return errors.New("auth token is unreadable or empty")
	}
	return nil
}

func latestBackupAge(dir string, now time.Time) (fresh bool, known bool, age time.Duration) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false, false, 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, false, 0
	}
	var newest time.Time
	for _, entry := range entries {
		name := entry.Name()
		if !rtBackupArchiveRE.MatchString(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() {
		return false, false, 0
	}
	age = now.Sub(newest)
	if age < 0 {
		age = 0
	}
	return true, true, age
}

func existingDiskPath(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	for {
		if _, err := os.Lstat(p); err == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return ""
		}
		p = parent
	}
}

func inspectLabMarkers(ctx context.Context, db *sql.DB, cfg config.Config, lookupEnv func(string) (string, bool)) (bool, error) {
	if cfg.AllowInsecureLabEndpoints {
		return true, nil
	}
	for _, key := range []string{"PWNIX_ENV", "PWNIX_TEST_MODE"} {
		if v, ok := lookupEnv(key); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "lab", "test", "1", "true", "yes", "on":
				return true, nil
			}
		}
	}
	if db == nil {
		return false, nil
	}
	exists, err := tableExists(ctx, db, "lab_settings")
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	var profilesJSON, servicesJSON string
	err = db.QueryRowContext(ctx, `SELECT allowed_lab_profiles_json, enabled_services_json FROM lab_settings WHERE id=1`).Scan(&profilesJSON, &servicesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, raw := range []string{profilesJSON, servicesJSON} {
		var values []string
		if err := json.Unmarshal([]byte(raw), &values); err != nil {
			return false, errors.New("invalid lab settings json")
		}
		if len(values) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func tableExists(ctx context.Context, db *sql.DB, table string) (bool, error) {
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func verifyPreflightEventChain(ctx context.Context, db *sql.DB, plan MigrationPlan) error {
	exists, err := tableExists(ctx, db, "events")
	if err != nil {
		return err
	}
	if !exists {
		// Very old pre-events schemas are still migratable; treat absence as
		// unverifiable only when the recorded schema is already at/above the
		// migrations that introduce events.
		if !plan.Unknown && plan.Current > 0 && plan.Current < 3 {
			return nil
		}
		return errors.New("event chain table unavailable")
	}
	return store.VerifyEventChainReadOnly(ctx, db)
}

func verifyPreflightEvidence(ctx context.Context, db *sql.DB, plan MigrationPlan) (status, detail string) {
	teExists, err := tableExists(ctx, db, "target_evidence")
	if err != nil {
		return checkStatusFail, "evidence custody verification failed"
	}
	if !teExists {
		if !plan.Unknown && plan.Current > 0 && plan.Current < 25 {
			return checkStatusSkipped, "evidence custody not present in current schema"
		}
		return checkStatusFail, "evidence custody verification failed"
	}
	captureRows, err := db.QueryContext(ctx, `SELECT id, artifact_id FROM target_evidence ORDER BY id`)
	if err != nil {
		return checkStatusFail, "evidence custody verification failed"
	}
	captures := map[string]bool{}
	for captureRows.Next() {
		var id, artifactID string
		if err := captureRows.Scan(&id, &artifactID); err != nil {
			_ = captureRows.Close()
			return checkStatusFail, "evidence custody verification failed"
		}
		captures[id] = true
	}
	if err := captureRows.Err(); err != nil {
		_ = captureRows.Close()
		return checkStatusFail, "evidence custody verification failed"
	}
	_ = captureRows.Close()

	var missingArtifacts int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM target_evidence te
		WHERE te.artifact_id <> '' AND NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.id = te.artifact_id)`).Scan(&missingArtifacts); err != nil {
		return checkStatusFail, "evidence custody verification failed"
	}
	if missingArtifacts > 0 {
		return checkStatusFail, "evidence custody verification failed"
	}

	custodyExists, err := tableExists(ctx, db, "evidence_custody_entries")
	if err != nil {
		return checkStatusFail, "evidence custody verification failed"
	}
	if !custodyExists {
		if !plan.Unknown && plan.Current > 0 && plan.Current < 26 {
			return checkStatusOK, "evidence custody verified (no custody ledger in current schema)"
		}
		return checkStatusFail, "evidence custody verification failed"
	}
	rows, err := db.QueryContext(ctx, `SELECT capture_id, hash_prev, hash, action, artifact_sha256, created_at
		FROM evidence_custody_entries ORDER BY capture_id, created_at, rowid`)
	if err != nil {
		return checkStatusFail, "evidence custody verification failed"
	}
	defer rows.Close()
	type chainState struct {
		prev     string
		lastTime time.Time
		entries  int
	}
	chains := map[string]*chainState{}
	entryCount := 0
	for rows.Next() {
		var captureID, hashPrev, hash, action, artifactSHA, createdAtRaw string
		if err := rows.Scan(&captureID, &hashPrev, &hash, &action, &artifactSHA, &createdAtRaw); err != nil {
			return checkStatusFail, "evidence custody verification failed"
		}
		if !captures[captureID] {
			return checkStatusFail, "evidence custody verification failed"
		}
		createdAt, err := time.Parse("2006-01-02T15:04:05.000000000Z", createdAtRaw)
		if err != nil || createdAt.IsZero() {
			return checkStatusFail, "evidence custody verification failed"
		}
		st := chains[captureID]
		if st == nil {
			st = &chainState{prev: domain.GenesisCustodyHash}
			chains[captureID] = st
		}
		if hashPrev != st.prev || (!st.lastTime.IsZero() && createdAt.Before(st.lastTime)) {
			return checkStatusFail, "evidence custody verification failed"
		}
		expected := domain.EvidenceCustodyHash(st.prev, domain.EvidenceCustodyAction(action), captureID, artifactSHA, createdAt)
		if hash != expected {
			return checkStatusFail, "evidence custody verification failed"
		}
		st.prev = hash
		st.lastTime = createdAt
		st.entries++
		entryCount++
	}
	if err := rows.Err(); err != nil {
		return checkStatusFail, "evidence custody verification failed"
	}
	if entryCount > 0 || len(captures) > 0 {
		return checkStatusOK, fmt.Sprintf("evidence custody verified (%d captures, %d entries)", len(captures), entryCount)
	}
	return checkStatusOK, "evidence custody verified"
}

func sanitizeConfigDetail(err error) string {
	if err == nil {
		return "configuration validation failed"
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" || len(msg) > 200 || strings.ContainsAny(msg, "/\\\r\n\t") || strings.Contains(strings.ToLower(msg), "secret") {
		return "configuration validation failed"
	}
	return msg
}
