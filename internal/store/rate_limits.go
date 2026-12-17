package store

import (
	"context"
	"database/sql"
	"errors"

	"rtresearch/internal/domain"
)

const rateLimitSettingsCols = `default_requests_per_minute, default_burst, default_max_concurrent, default_dns_queries_per_minute, default_max_requests_per_run_per_domain, updated_at, updated_by`

func (s *Store) GetRateLimitSettings(ctx context.Context) (*domain.RateLimitSettings, error) {
	var r domain.RateLimitSettings
	var updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT `+rateLimitSettingsCols+` FROM rate_limit_settings WHERE id=1`).
		Scan(&r.DefaultRequestsPerMinute, &r.DefaultBurst, &r.DefaultMaxConcurrent,
			&r.DefaultDNSQueriesPerMinute, &r.DefaultMaxRequestsPerRunPerDomain, &updatedAt, &r.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.UpdatedAt = parseTime(updatedAt)
	return &r, nil
}

func (s *Store) UpsertRateLimitSettings(ctx context.Context, r domain.RateLimitSettings) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO rate_limit_settings (id, `+rateLimitSettingsCols+`) VALUES (1,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  default_requests_per_minute=excluded.default_requests_per_minute,
		  default_burst=excluded.default_burst,
		  default_max_concurrent=excluded.default_max_concurrent,
		  default_dns_queries_per_minute=excluded.default_dns_queries_per_minute,
		  default_max_requests_per_run_per_domain=excluded.default_max_requests_per_run_per_domain,
		  updated_at=excluded.updated_at,
		  updated_by=excluded.updated_by`,
		r.DefaultRequestsPerMinute, r.DefaultBurst, r.DefaultMaxConcurrent,
		r.DefaultDNSQueriesPerMinute, r.DefaultMaxRequestsPerRunPerDomain,
		formatTime(r.UpdatedAt), r.UpdatedBy)
	return err
}

const rateLimitRuleCols = `id, pattern, requests_per_minute, burst, max_concurrent, dns_queries_per_minute, max_requests_per_run_per_domain, enabled, note, updated_at`

func (s *Store) CreateRateLimitRule(ctx context.Context, r domain.RateLimitRule) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO rate_limit_rules (`+rateLimitRuleCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Pattern, r.RequestsPerMinute, r.Burst, r.MaxConcurrent, r.DNSQueriesPerMinute,
		r.MaxRequestsPerRunPerDomain, boolInt(r.Enabled), r.Note, formatTime(r.UpdatedAt))
	return mapConstraintErr(err)
}

func scanRateLimitRule(sc interface{ Scan(...any) error }) (domain.RateLimitRule, error) {
	var r domain.RateLimitRule
	var enabled int
	var updatedAt string
	err := sc.Scan(&r.ID, &r.Pattern, &r.RequestsPerMinute, &r.Burst, &r.MaxConcurrent, &r.DNSQueriesPerMinute,
		&r.MaxRequestsPerRunPerDomain, &enabled, &r.Note, &updatedAt)
	if err != nil {
		return r, err
	}
	r.Enabled = enabled != 0
	r.UpdatedAt = parseTime(updatedAt)
	return r, nil
}

func (s *Store) ListRateLimitRules(ctx context.Context) ([]domain.RateLimitRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+rateLimitRuleCols+` FROM rate_limit_rules ORDER BY pattern, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.RateLimitRule{}
	for rows.Next() {
		r, err := scanRateLimitRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateRateLimitRule(ctx context.Context, r domain.RateLimitRule) error {
	res, err := s.db.ExecContext(ctx, `UPDATE rate_limit_rules SET pattern=?, requests_per_minute=?, burst=?, max_concurrent=?, dns_queries_per_minute=?, max_requests_per_run_per_domain=?, enabled=?, note=?, updated_at=? WHERE id=?`,
		r.Pattern, r.RequestsPerMinute, r.Burst, r.MaxConcurrent, r.DNSQueriesPerMinute,
		r.MaxRequestsPerRunPerDomain, boolInt(r.Enabled), r.Note, formatTime(r.UpdatedAt), r.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteRateLimitRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rate_limit_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
