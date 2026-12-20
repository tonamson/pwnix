package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// GetSetting returns the raw value stored for key in the generic settings
// table. Missing keys return ErrNotFound.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return value, nil
}

// PutSetting upserts a key/value pair in the generic settings table.
func (s *Store) PutSetting(ctx context.Context, key, value string, updatedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, formatTime(updatedAt))
	return err
}

// DeleteSetting removes a key from the generic settings table. Missing keys
// return ErrNotFound.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TraceCaptureModeSetting reads a global trace capture mode setting
// (domain.DefaultTraceCaptureModeSetting / AssistantTraceCaptureModeSetting).
// Missing keys default to full (capture is always-on); a stored value that is
// not a valid mode is an error so capture fails closed instead of guessing.
func (s *Store) TraceCaptureModeSetting(ctx context.Context, key string) (domain.TraceCaptureMode, error) {
	raw, err := s.GetSetting(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return domain.TraceCaptureFull, nil
	}
	if err != nil {
		return "", err
	}
	mode := domain.TraceCaptureMode(raw).Effective()
	if !mode.Valid() {
		return "", fmt.Errorf("setting %s has invalid trace capture mode %q", key, raw)
	}
	return mode, nil
}
