// Package ops contains thin production-operations orchestration over the
// existing Pwnix store, config, secrets, backup and metrics packages.
package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pwnix/internal/config"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// Sanitized readiness failure reasons returned by GET /api/v1/readyz.
const (
	ReasonDBUnavailable     = "db_unavailable"
	ReasonSchemaMismatch    = "schema_mismatch"
	ReasonDataDirUnwritable = "data_dir_unwritable"
	ReasonKeyUnreadable     = "key_unreadable"
)

// ReadyReport is the sanitized readiness decision. It never contains paths,
// DSNs, table names or raw error text.
type ReadyReport struct {
	OK            bool
	Reason        string
	SchemaVersion int64
}

// ReadinessDeps identifies the local resources inspected by CheckReadiness.
// ExpectedSchemaVersion optionally overrides store.ExpectedSchemaVersion()
// (primarily for tests); zero uses the embedded migration version.
type ReadinessDeps struct {
	DBPath                string
	DataDir               string
	MasterKeyPath         string
	ExpectedSchemaVersion int64
}

// CheckReadiness opens and inspects the existing SQLite database read-only
// (never runs migrations) and checks that the data directory is writable and
// the master key is readable/valid. Dependency failures are reported in
// ReadyReport with a stable sanitized reason and a nil error.
func CheckReadiness(ctx context.Context, deps ReadinessDeps) (ReadyReport, error) {
	report := ReadyReport{OK: false}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		report.Reason = ReasonDBUnavailable
		return report, err
	}
	version, reason := inspectReadinessDB(ctx, deps.DBPath, deps.ExpectedSchemaVersion)
	report.SchemaVersion = version
	if reason != "" {
		report.Reason = reason
		return report, nil
	}
	if err := checkReadinessDataDir(deps.DataDir); err != nil {
		report.OK = false
		report.Reason = ReasonDataDirUnwritable
		return report, nil
	}
	if err := checkReadinessMasterKey(deps.MasterKeyPath); err != nil {
		report.OK = false
		report.Reason = ReasonKeyUnreadable
		return report, nil
	}
	report.OK = true
	report.Reason = ""
	return report, nil
}

func checkReadinessDataDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New("data dir is not configured")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("data dir is not a real directory")
	}
	if info.Mode().Perm()&0o222 == 0 {
		return errors.New("data dir is not writable")
	}
	f, err := os.CreateTemp(dir, ".pwnix-ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

func checkReadinessMasterKey(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("master key is not configured")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("master key is not a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o400 == 0 {
		return errors.New("master key permissions are unsafe")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(key) != 32 {
		return errors.New("master key length is invalid")
	}
	if _, err := secrets.New(key); err != nil {
		return err
	}
	return nil
}

func inspectReadinessDB(ctx context.Context, dbPath string, expectedOverride int64) (int64, string) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return 0, ReasonDBUnavailable
	}
	info, err := os.Lstat(dbPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, ReasonDBUnavailable
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return 0, ReasonDBUnavailable
	}
	u := url.URL{Path: filepath.ToSlash(absPath)}
	dsn := "file:" + u.EscapedPath() + "?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, ReasonDBUnavailable
	}
	db.SetMaxOpenConns(1)
	defer db.Close()

	queryCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		queryCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if err := db.PingContext(queryCtx); err != nil {
		if ctx.Err() != nil {
			return 0, ReasonDBUnavailable
		}
		return 0, ReasonDBUnavailable
	}
	expected := expectedOverride
	if expected <= 0 {
		expected = store.ExpectedSchemaVersion()
	}
	if expected <= 0 {
		return 0, ReasonSchemaMismatch
	}
	var maxVersion int64
	if err := db.QueryRowContext(queryCtx, `SELECT COALESCE(MAX(version_id),0) FROM goose_db_version`).Scan(&maxVersion); err != nil {
		if ctx.Err() != nil {
			return 0, ReasonDBUnavailable
		}
		return 0, ReasonSchemaMismatch
	}
	if maxVersion != expected {
		return maxVersion, ReasonSchemaMismatch
	}
	var applied int
	if err := db.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM goose_db_version WHERE version_id=? AND is_applied=1`, expected).Scan(&applied); err != nil || applied == 0 {
		return maxVersion, ReasonSchemaMismatch
	}
	return maxVersion, ""
}

// WorkerReadyState is the JSON content of the rtw readiness heartbeat file.
type WorkerReadyState struct {
	WorkerID    string    `json:"worker_id"`
	StartedAt   time.Time `json:"started_at"`
	HeartbeatAt time.Time `json:"heartbeat_at"`
	Version     string    `json:"version"`
}

// DefaultWorkerHeartbeatInterval is the rtw readiness heartbeat period.
const DefaultWorkerHeartbeatInterval = 15 * time.Second

// WriteWorkerReadyFile atomically writes the worker readiness heartbeat file
// (same-directory temp file, mode 0600, fsync, rename).
func WriteWorkerReadyFile(path string, state WorkerReadyState) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("ops: worker ready path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ops: create ready dir: %w", err)
	}
	state.StartedAt = state.StartedAt.UTC()
	state.HeartbeatAt = state.HeartbeatAt.UTC()
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("ops: encode worker ready state: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".rtw-ready-*")
	if err != nil {
		return fmt.Errorf("ops: create temp ready file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("ops: secure temp ready file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("ops: write temp ready file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("ops: sync temp ready file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("ops: close temp ready file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("ops: publish ready file: %w", err)
	}
	return nil
}

// RemoveWorkerReadyFile removes the worker readiness heartbeat file. Missing
// files are ignored for clean shutdown/idempotency.
func RemoveWorkerReadyFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WorkerHeartbeat periodically publishes the rtw readiness file after the
// worker loop starts and removes it when the context is canceled/stopped.
type WorkerHeartbeat struct {
	Path     string
	WorkerID string
	Version  string
	Interval time.Duration
	Now      func() time.Time

	mu        sync.Mutex
	startedAt time.Time
}

// NewWorkerHeartbeat constructs a heartbeat publisher. No file is written
// until Run observes the started signal.
func NewWorkerHeartbeat(path, workerID, version string) *WorkerHeartbeat {
	return &WorkerHeartbeat{
		Path:     path,
		WorkerID: workerID,
		Version:  version,
		Interval: DefaultWorkerHeartbeatInterval,
		Now:      time.Now,
	}
}

func (h *WorkerHeartbeat) interval() time.Duration {
	if h != nil && h.Interval > 0 {
		return h.Interval
	}
	return DefaultWorkerHeartbeatInterval
}

func (h *WorkerHeartbeat) now() time.Time {
	if h != nil && h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *WorkerHeartbeat) writeHeartbeat() error {
	if h == nil {
		return errors.New("ops: worker heartbeat is nil")
	}
	h.mu.Lock()
	startedAt := h.startedAt
	h.mu.Unlock()
	beat := h.now()
	if beat.Before(startedAt) {
		beat = startedAt
	}
	return WriteWorkerReadyFile(h.Path, WorkerReadyState{
		WorkerID:    h.WorkerID,
		StartedAt:   startedAt,
		HeartbeatAt: beat,
		Version:     h.Version,
	})
}

// Run waits for the started signal (closed only after the worker loop has
// started) before writing the first heartbeat, updates the file on Interval,
// and removes it when ctx is done. If ctx ends before started, no file is ever
// written.
func (h *WorkerHeartbeat) Run(ctx context.Context, started <-chan struct{}) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if h == nil || strings.TrimSpace(h.Path) == "" {
		return errors.New("ops: worker ready path is required")
	}
	select {
	case <-ctx.Done():
		return nil
	case <-started:
	}
	if ctx.Err() != nil {
		return nil
	}
	h.mu.Lock()
	h.startedAt = h.now()
	h.mu.Unlock()
	if err := h.writeHeartbeat(); err != nil {
		return err
	}
	ticker := time.NewTicker(h.interval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return RemoveWorkerReadyFile(h.Path)
		case <-ticker.C:
			if ctx.Err() != nil {
				return RemoveWorkerReadyFile(h.Path)
			}
			if err := h.writeHeartbeat(); err != nil {
				_ = RemoveWorkerReadyFile(h.Path)
				return err
			}
		}
	}
}

// ConfigCheckItem is one sanitized config/preflight check result.
type ConfigCheckItem struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// ConfigCheckResult is the sanitized JSON payload printed by
// pwnixops config-check --json. Check messages never contain paths, DSNs,
// secret values or raw errors.
type ConfigCheckResult struct {
	OK     bool              `json:"ok"`
	Mode   string            `json:"mode"`
	Checks []ConfigCheckItem `json:"checks"`
}

// ConfigCheckOptions controls optional config-check path probing behavior.
type ConfigCheckOptions struct {
	// ReadOnlyProbe skips creating temporary probe files. It is used when the
	// host data directory is bind-mounted read-only into the gotool check
	// container so permission bits and existing secret files are still
	// inspected without mutating the host path.
	ReadOnlyProbe bool
}

// CheckConfigEnvironment validates local path safety/writability without
// reading secret contents into output. It returns sanitized checks only.
func CheckConfigEnvironment(cfg config.Config) ConfigCheckResult {
	return CheckConfigEnvironmentWithOptions(cfg, ConfigCheckOptions{})
}

// CheckConfigEnvironmentWithOptions validates local path safety/writability
// using the given options.
func CheckConfigEnvironmentWithOptions(cfg config.Config, opts ConfigCheckOptions) ConfigCheckResult {
	mode := cfg.DeploymentMode
	if mode == "" {
		mode = config.DeploymentLocal
	}
	result := ConfigCheckResult{OK: true, Mode: string(mode)}
	add := func(name string, err error, code, message string) {
		item := ConfigCheckItem{Name: name, OK: err == nil}
		if err != nil {
			item.Code = code
			item.Message = message
			result.OK = false
		}
		result.Checks = append(result.Checks, item)
	}

	add("data_dir", checkWritablePath("", cfg.DataDir, true, opts), "data_dir_unwritable", "data directory is not writable")
	add("master_key_path", checkConfigSecretPath(cfg.MasterKeyPath, true, opts), "key_unreadable", "master key path is not safe/readable")
	add("auth_token_path", checkConfigSecretPath(cfg.AuthTokenPath, false, opts), "token_unreadable", "auth token path is not safe/readable")
	add("db_path", checkConfigPathEntry(cfg.DBPath, false, "db_unavailable", opts), "db_unavailable", "database path is not safe")
	add("log_dir", checkWritablePath("", cfg.LogDir, true, opts), "log_dir_unwritable", "log directory is not writable")
	add("ready_path", checkWritablePath(cfg.ReadyPath, filepath.Dir(cfg.ReadyPath), false, opts), "ready_path_unwritable", "worker ready path is not writable")
	return result
}

func checkWritablePath(path, fallbackDir string, wantDir bool, opts ConfigCheckOptions) error {
	target := strings.TrimSpace(path)
	if target == "" {
		target = strings.TrimSpace(fallbackDir)
	}
	if target == "" {
		return errors.New("path is not configured")
	}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("path must not be a symlink")
		}
		if wantDir && !info.IsDir() {
			return errors.New("path must be a directory")
		}
		if !wantDir && !info.Mode().IsRegular() {
			return errors.New("path must be a regular file")
		}
		probeDir := target
		if !wantDir {
			probeDir = filepath.Dir(target)
		}
		return probeWritableDir(probeDir, opts)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Path does not exist yet: verify the nearest existing ancestor directory
	// is a real, writable directory.
	dir := filepath.Dir(target)
	for {
		info, err := os.Lstat(dir)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return errors.New("parent path is not a real directory")
			}
			if info.Mode().Perm()&0o222 == 0 {
				return errors.New("parent directory is not writable")
			}
			return probeWritableDir(dir, opts)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return errors.New("no existing writable parent directory")
		}
		dir = parent
	}
}

func probeWritableDir(dir string, opts ConfigCheckOptions) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("not a real directory")
	}
	if info.Mode().Perm()&0o222 == 0 {
		return errors.New("directory is not writable")
	}
	if opts.ReadOnlyProbe {
		return nil
	}
	f, err := os.CreateTemp(dir, ".pwnix-config-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

func checkConfigPathEntry(pathValue string, wantDir bool, _ string, opts ConfigCheckOptions) error {
	pathValue = strings.TrimSpace(pathValue)
	if pathValue == "" {
		return errors.New("path is not configured")
	}
	info, err := os.Lstat(pathValue)
	if errors.Is(err, os.ErrNotExist) {
		return checkWritablePath("", filepath.Dir(pathValue), true, opts)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("path must not be a symlink")
	}
	if wantDir && !info.IsDir() {
		return errors.New("path must be a directory")
	}
	if !wantDir && !info.Mode().IsRegular() {
		return errors.New("path must be a regular file")
	}
	return nil
}

func checkConfigSecretPath(pathValue string, isMasterKey bool, opts ConfigCheckOptions) error {
	pathValue = strings.TrimSpace(pathValue)
	if pathValue == "" {
		return errors.New("path is not configured")
	}
	info, err := os.Lstat(pathValue)
	if errors.Is(err, os.ErrNotExist) {
		return checkWritablePath("", filepath.Dir(pathValue), true, opts)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("secret path must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o400 == 0 {
		return errors.New("secret file permissions are unsafe")
	}
	if isMasterKey {
		key, err := os.ReadFile(pathValue)
		if err != nil || len(key) != 32 {
			return errors.New("master key file is unreadable/invalid")
		}
		if _, err := secrets.New(key); err != nil {
			return err
		}
		return nil
	}
	data, err := os.ReadFile(pathValue)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return errors.New("auth token file is unreadable/empty")
	}
	return nil
}
