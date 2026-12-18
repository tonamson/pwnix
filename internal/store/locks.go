package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ErrResourceLockLost is returned by RenewResourceLocks when a key is no
// longer held by the caller (missing, expired, or owned by another node).
var ErrResourceLockLost = errors.New("store: resource lock lost")

const maxResourceLockKeyLen = 512

// normalizeResourceLockKeys validates and deduplicates lock keys while
// preserving their first-seen order. Empty input yields nil (no keys).
func normalizeResourceLockKeys(keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(keys))
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if err := validateResourceLockKey(key); err != nil {
			return nil, err
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out, nil
}

func validateResourceLockKey(key string) error {
	if key == "" || strings.TrimSpace(key) == "" {
		return errors.New("resource lock: key must be non-empty")
	}
	if len(key) > maxResourceLockKeyLen {
		return fmt.Errorf("resource lock: key exceeds %d bytes", maxResourceLockKeyLen)
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return errors.New("resource lock: key contains control characters")
		}
	}
	return nil
}

func normalizeResourceLockOwner(runID, nodeID string, requireRun bool) (string, string, error) {
	runID = strings.TrimSpace(runID)
	nodeID = strings.TrimSpace(nodeID)
	if requireRun && runID == "" {
		return "", "", errors.New("resource lock: run_id is required")
	}
	if nodeID == "" {
		return "", "", errors.New("resource lock: node_id is required")
	}
	if len(runID) > maxResourceLockKeyLen || len(nodeID) > maxResourceLockKeyLen {
		return "", "", errors.New("resource lock: owner id too long")
	}
	return runID, nodeID, nil
}

func validateResourceLockLease(ttl time.Duration, now time.Time) error {
	if ttl <= 0 {
		return fmt.Errorf("resource lock: ttl must be positive (got %s)", ttl)
	}
	if now.IsZero() {
		return errors.New("resource lock: now is required")
	}
	return nil
}

// AcquireResourceLocks atomically acquires every key for (runID, nodeID)
// until now+ttl. Expired locks are deleted first inside the same
// BEGIN IMMEDIATE transaction. If any key is currently held, the transaction
// is rolled back (no key is acquired and expired cleanup is not persisted),
// and the sorted conflicting keys are returned with ok=false and nil error.
// Empty keys is a no-op returning ok=true. ttl must be positive and now must
// be non-zero. runID is stored for observability; Renew/Release/ownership
// checks are scoped by nodeID only, relying on globally unique node IDs.
func (s *Store) AcquireResourceLocks(ctx context.Context, keys []string, runID, nodeID string, ttl time.Duration, now time.Time) (bool, []string, error) {
	if s == nil || s.db == nil {
		return false, nil, errors.New("store: not initialized")
	}
	if ctx == nil {
		return false, nil, errors.New("store: context is required")
	}
	if err := validateResourceLockLease(ttl, now); err != nil {
		return false, nil, err
	}
	runID, nodeID, err := normalizeResourceLockOwner(runID, nodeID, true)
	if err != nil {
		return false, nil, err
	}
	norm, err := normalizeResourceLockKeys(keys)
	if err != nil {
		return false, nil, err
	}
	if len(norm) == 0 {
		return true, nil, nil
	}

	now = now.UTC()
	nowStr := formatTime(now)
	expiresStr := formatTime(now.Add(ttl))

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, nil, fmt.Errorf("resource lock: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return false, nil, fmt.Errorf("resource lock: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	if _, err := conn.ExecContext(ctx, `DELETE FROM node_resource_locks WHERE lease_expires_at <= ?`, nowStr); err != nil {
		return false, nil, fmt.Errorf("resource lock: delete expired: %w", err)
	}

	conflicts := make([]string, 0)
	for _, key := range norm {
		var existing string
		err := conn.QueryRowContext(ctx, `SELECT resource_key FROM node_resource_locks WHERE resource_key=?`, key).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, nil, fmt.Errorf("resource lock: check %q: %w", key, err)
		}
		conflicts = append(conflicts, key)
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return false, conflicts, nil
	}

	for _, key := range norm {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO node_resource_locks (resource_key, run_id, node_id, lease_expires_at, updated_at) VALUES (?,?,?,?,?)`,
			key, runID, nodeID, expiresStr, nowStr); err != nil {
			return false, nil, fmt.Errorf("resource lock: insert %q: %w", key, mapConstraintErr(err))
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return false, nil, fmt.Errorf("resource lock: commit: %w", err)
	}
	committed = true
	return true, nil, nil
}

// RenewResourceLocks atomically extends all keys to now+ttl only when every
// key is still held by nodeID and has not expired (lease_expires_at > now).
// If any key is missing, expired, or owned by another node, no key is
// renewed and an error wrapping ErrResourceLockLost is returned. Empty keys
// is a no-op. ttl must be positive and now must be non-zero.
//
// Ownership is scoped by nodeID only (the plan's Renew/Release signatures do
// not carry runID). Production node IDs are fresh UUIDs, so node IDs are
// globally unique across runs; callers must not reuse a nodeID across runs.
func (s *Store) RenewResourceLocks(ctx context.Context, keys []string, nodeID string, ttl time.Duration, now time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if ctx == nil {
		return errors.New("store: context is required")
	}
	if err := validateResourceLockLease(ttl, now); err != nil {
		return err
	}
	_, nodeID, err := normalizeResourceLockOwner("", nodeID, false)
	if err != nil {
		return err
	}
	norm, err := normalizeResourceLockKeys(keys)
	if err != nil {
		return err
	}
	if len(norm) == 0 {
		return nil
	}

	now = now.UTC()
	nowStr := formatTime(now)
	expiresStr := formatTime(now.Add(ttl))

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("resource lock: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("resource lock: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	for _, key := range norm {
		var owner, rawExpires string
		err := conn.QueryRowContext(ctx, `SELECT node_id, lease_expires_at FROM node_resource_locks WHERE resource_key=?`, key).Scan(&owner, &rawExpires)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: key %q is not held", ErrResourceLockLost, key)
		}
		if err != nil {
			return fmt.Errorf("resource lock: load %q: %w", key, err)
		}
		if owner != nodeID {
			return fmt.Errorf("%w: key %q is owned by another node", ErrResourceLockLost, key)
		}
		expires := parseTime(rawExpires)
		if expires.IsZero() || !expires.After(now) {
			return fmt.Errorf("%w: key %q expired", ErrResourceLockLost, key)
		}
	}
	for _, key := range norm {
		res, err := conn.ExecContext(ctx,
			`UPDATE node_resource_locks SET lease_expires_at=?, updated_at=? WHERE resource_key=? AND node_id=?`,
			expiresStr, nowStr, key, nodeID)
		if err != nil {
			return fmt.Errorf("resource lock: renew %q: %w", key, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("resource lock: renew %q rows: %w", key, err)
		}
		if n == 0 {
			return fmt.Errorf("%w: key %q is no longer held", ErrResourceLockLost, key)
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("resource lock: commit: %w", err)
	}
	committed = true
	return nil
}

// ReleaseResourceLocks deletes the keys held by nodeID. Keys owned by another
// node (or already absent) are left untouched without error, making release
// owner-scoped and idempotent. Empty keys is a no-op.
//
// Ownership is scoped by nodeID only (no runID parameter); node IDs are
// expected to be globally unique UUIDs as generated by the engine.
func (s *Store) ReleaseResourceLocks(ctx context.Context, keys []string, nodeID string) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if ctx == nil {
		return errors.New("store: context is required")
	}
	_, nodeID, err := normalizeResourceLockOwner("", nodeID, false)
	if err != nil {
		return err
	}
	norm, err := normalizeResourceLockKeys(keys)
	if err != nil {
		return err
	}
	if len(norm) == 0 {
		return nil
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("resource lock: acquire conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("resource lock: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	for _, key := range norm {
		if _, err := conn.ExecContext(ctx, `DELETE FROM node_resource_locks WHERE resource_key=? AND node_id=?`, key, nodeID); err != nil {
			return fmt.Errorf("resource lock: release %q: %w", key, err)
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("resource lock: commit: %w", err)
	}
	committed = true
	return nil
}
