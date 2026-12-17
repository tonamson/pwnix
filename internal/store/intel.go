package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"rtresearch/internal/domain"
)

const intelSettingsCols = `enabled_sources_json, cache_ttl_sec, fresh_since_days, auto_web_research, watch_interval_hours, research_allowlist_json, default_quota_per_minute, updated_at`

func (s *Store) GetIntelSettings(ctx context.Context) (*domain.IntelSettings, error) {
	var st domain.IntelSettings
	var auto, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT `+intelSettingsCols+` FROM intel_settings WHERE id=1`).
		Scan(&st.EnabledSourcesJSON, &st.CacheTTLSec, &st.FreshSinceDays, &auto, &st.WatchIntervalHours,
			&st.ResearchAllowlistJSON, &st.DefaultQuotaPerMinute, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	st.AutoWebResearch = auto != "0" && auto != ""
	st.UpdatedAt = parseTime(updatedAt)
	return &st, nil
}

func (s *Store) UpsertIntelSettings(ctx context.Context, st domain.IntelSettings) error {
	if st.EnabledSourcesJSON == "" {
		st.EnabledSourcesJSON = "[]"
	}
	if st.ResearchAllowlistJSON == "" {
		st.ResearchAllowlistJSON = "[]"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO intel_settings (id, `+intelSettingsCols+`) VALUES (1,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  enabled_sources_json=excluded.enabled_sources_json,
		  cache_ttl_sec=excluded.cache_ttl_sec,
		  fresh_since_days=excluded.fresh_since_days,
		  auto_web_research=excluded.auto_web_research,
		  watch_interval_hours=excluded.watch_interval_hours,
		  research_allowlist_json=excluded.research_allowlist_json,
		  default_quota_per_minute=excluded.default_quota_per_minute,
		  updated_at=excluded.updated_at`,
		st.EnabledSourcesJSON, st.CacheTTLSec, st.FreshSinceDays, boolInt(st.AutoWebResearch),
		st.WatchIntervalHours, st.ResearchAllowlistJSON, st.DefaultQuotaPerMinute, formatTime(st.UpdatedAt))
	return err
}

const intelProviderCols = `id, kind, base_url, api_key_encrypted, enabled, config_json, created_at, updated_at`

func validateIntelProvider(p domain.IntelProvider) error {
	if !p.Kind.Valid() {
		return fmt.Errorf("invalid intel provider kind: %q", p.Kind)
	}
	return nil
}

func (s *Store) CreateIntelProvider(ctx context.Context, p domain.IntelProvider) error {
	if err := validateIntelProvider(p); err != nil {
		return err
	}
	if p.ConfigJSON == "" {
		p.ConfigJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO intel_providers (`+intelProviderCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		p.ID, string(p.Kind), p.BaseURL, p.APIKeyEncrypted, boolInt(p.Enabled), p.ConfigJSON,
		formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanIntelProvider(sc interface{ Scan(...any) error }) (domain.IntelProvider, error) {
	var p domain.IntelProvider
	var kind, configJSON, createdAt, updatedAt string
	var enabled int
	err := sc.Scan(&p.ID, &kind, &p.BaseURL, &p.APIKeyEncrypted, &enabled, &configJSON, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.Kind = domain.IntelProviderKind(kind)
	p.Enabled = enabled != 0
	p.ConfigJSON = configJSON
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetIntelProvider(ctx context.Context, id string) (*domain.IntelProvider, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+intelProviderCols+` FROM intel_providers WHERE id=?`, id)
	p, err := scanIntelProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListIntelProviders(ctx context.Context) ([]domain.IntelProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+intelProviderCols+` FROM intel_providers ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.IntelProvider{}
	for rows.Next() {
		p, err := scanIntelProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateIntelProvider updates a provider. An empty APIKeyEncrypted preserves
// the stored ciphertext so callers can edit settings without re-entering keys.
func (s *Store) UpdateIntelProvider(ctx context.Context, p domain.IntelProvider) error {
	if err := validateIntelProvider(p); err != nil {
		return err
	}
	if p.ConfigJSON == "" {
		p.ConfigJSON = "{}"
	}
	replaceKey := len(p.APIKeyEncrypted) > 0
	res, err := s.db.ExecContext(ctx, `UPDATE intel_providers SET kind=?, base_url=?,
		api_key_encrypted=CASE WHEN ? THEN ? ELSE api_key_encrypted END,
		enabled=?, config_json=?, updated_at=? WHERE id=?`,
		string(p.Kind), p.BaseURL, replaceKey, p.APIKeyEncrypted, boolInt(p.Enabled),
		p.ConfigJSON, formatTime(p.UpdatedAt), p.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteIntelProvider(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM intel_providers WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const intelCacheCols = `source, cache_key, payload_json, fetched_at, expires_at`

func (s *Store) PutIntelCache(ctx context.Context, e domain.IntelCacheEntry) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO intel_cache (`+intelCacheCols+`) VALUES (?,?,?,?,?)
		ON CONFLICT(source, cache_key) DO UPDATE SET
		  payload_json=excluded.payload_json,
		  fetched_at=excluded.fetched_at,
		  expires_at=excluded.expires_at`,
		e.Source, e.CacheKey, e.PayloadJSON, formatTime(e.FetchedAt), formatTime(e.ExpiresAt))
	return err
}

func (s *Store) GetIntelCache(ctx context.Context, source, cacheKey string) (*domain.IntelCacheEntry, error) {
	var e domain.IntelCacheEntry
	var fetchedAt, expiresAt string
	err := s.db.QueryRowContext(ctx, `SELECT `+intelCacheCols+` FROM intel_cache WHERE source=? AND cache_key=?`, source, cacheKey).
		Scan(&e.Source, &e.CacheKey, &e.PayloadJSON, &fetchedAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.FetchedAt = parseTime(fetchedAt)
	e.ExpiresAt = parseTime(expiresAt)
	return &e, nil
}

func (s *Store) DeleteExpiredIntelCache(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM intel_cache WHERE expires_at <= ?`, formatTime(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) IncrementIntelQuota(ctx context.Context, source string, windowStart time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `INSERT INTO intel_quota (source, window_start, count) VALUES (?,?,1)
		ON CONFLICT(source, window_start) DO UPDATE SET count = intel_quota.count + 1
		RETURNING count`, source, formatTime(windowStart)).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) GetIntelQuota(ctx context.Context, source string, windowStart time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT count FROM intel_quota WHERE source=? AND window_start=?`, source, formatTime(windowStart)).Scan(&count)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}
