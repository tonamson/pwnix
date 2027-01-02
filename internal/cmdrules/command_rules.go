// Package cmdrules stores the dangerous-command rules and keeps the
// classifier loaded with them.
package cmdrules

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

var reloadMu sync.Mutex

const commandRulesSeededKey = "command_rules_seeded"

const insertCommandRule = `INSERT INTO command_rules (id, kind, pattern, category, scope, description, enabled) VALUES (?,?,?,?,?,?,?)`

// Seed fills a new database with the shipped rules, exactly once:
// rows the owner deletes later never come back.
func Seed(ctx context.Context, st *store.Store) error {
	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Claiming the marker first makes concurrent daemons seed only once.
	res, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) ON CONFLICT(key) DO NOTHING`,
		commandRulesSeededKey, "1", time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	for _, r := range toolcatalog.SeedRules() {
		if _, err := tx.ExecContext(ctx, insertCommandRule, r.ID, r.Kind, r.Pattern, r.Category, r.Scope, r.Description, r.Enabled); err != nil {
			return fmt.Errorf("seed command rule %s: %w", r.ID, err)
		}
	}
	return tx.Commit()
}

// List returns every rule, enabled or not.
func List(ctx context.Context, st *store.Store) ([]toolcatalog.Rule, error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT id, kind, pattern, category, scope, description, enabled FROM command_rules ORDER BY category, pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []toolcatalog.Rule{}
	for rows.Next() {
		var r toolcatalog.Rule
		if err := rows.Scan(&r.ID, &r.Kind, &r.Pattern, &r.Category, &r.Scope, &r.Description, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Create stores a new rule under a generated ID.
func Create(ctx context.Context, st *store.Store, r toolcatalog.Rule) (toolcatalog.Rule, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return r, err
	}
	r.ID = "cr-" + hex.EncodeToString(b)
	_, err := st.DB().ExecContext(ctx, insertCommandRule, r.ID, r.Kind, r.Pattern, r.Category, r.Scope, r.Description, r.Enabled)
	return r, err
}

// Update replaces a rule; store.ErrNotFound when the ID is unknown.
func Update(ctx context.Context, st *store.Store, r toolcatalog.Rule) (toolcatalog.Rule, error) {
	return r, mustAffect(ctx, st, `UPDATE command_rules SET kind=?, pattern=?, category=?, scope=?, description=?, enabled=? WHERE id=?`,
		r.Kind, r.Pattern, r.Category, r.Scope, r.Description, r.Enabled, r.ID)
}

// Delete removes a rule; store.ErrNotFound when the ID is unknown.
func Delete(ctx context.Context, st *store.Store, id string) error {
	return mustAffect(ctx, st, `DELETE FROM command_rules WHERE id=?`, id)
}

func mustAffect(ctx context.Context, st *store.Store, query string, args ...any) error {
	res, err := st.DB().ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return store.ErrNotFound
	}
	return err
}

// Reload makes the stored rules the active ones. On error the last
// loaded set stays in force.
func Reload(ctx context.Context, st *store.Store) error {
	// A ticker read must not overwrite the result of a newer API reload.
	reloadMu.Lock()
	defer reloadMu.Unlock()
	rules, err := List(ctx, st)
	if err != nil {
		return err
	}
	toolcatalog.SetRules(rules)
	return nil
}

// Watch seeds, loads, then reloads every 10 seconds until ctx ends,
// so a daemon picks up edits made through another process.
func Watch(ctx context.Context, st *store.Store, logger *slog.Logger) error {
	if err := errors.Join(Seed(ctx, st), Reload(ctx, st)); err != nil {
		return fmt.Errorf("load command rules: %w", err)
	}
	go func() {
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if err := Reload(ctx, st); err != nil && ctx.Err() == nil {
					logger.Warn("reload command rules; keeping last set", "error", err)
				}
			}
		}
	}()
	return nil
}
