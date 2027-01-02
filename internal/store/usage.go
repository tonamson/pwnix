package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// Usage grouping dimensions accepted by UsageBreakdown.
const (
	UsageGroupByModel     = "model"
	UsageGroupByProvider  = "provider"
	UsageGroupByAgentRole = "agent_role"
	UsageGroupByRun       = "run"
	UsageGroupByDay       = "day"
)

const (
	defaultUsageBreakdownLimit = 100
	maxUsageBreakdownLimit     = 500
)

// ErrInvalidUsageQuery is returned when usage aggregation filters or query
// parameters are invalid (unknown group_by, reversed time range, negative
// pagination values).
var ErrInvalidUsageQuery = errors.New("invalid usage query")

type UsageFilter struct {
	Model             string
	AgentRole         string
	ProviderProfileID string
	RunID             string
	Since             *time.Time
	Until             *time.Time
}

// UsageQuery selects a grouped usage breakdown. Limit 0 defaults to 100 and is
// capped at 500; Offset must be non-negative.
type UsageQuery struct {
	GroupBy string
	Filter  UsageFilter
	Limit   int
	Offset  int
}

// UsageMetrics holds additive token/request counters shared by breakdown
// buckets and totals. LatencyMS is the summed latency and AvgLatencyMS is the
// integer average latency per request.
type UsageMetrics struct {
	InputTokens       int64 `json:"input_tokens"`
	OutputTokens      int64 `json:"output_tokens"`
	CacheReadTokens   int64 `json:"cache_read_tokens"`
	CacheWriteTokens  int64 `json:"cache_write_tokens"`
	ReasoningTokens   int64 `json:"reasoning_tokens"`
	TotalTokens       int64 `json:"total_tokens"`
	Requests          int64 `json:"requests"`
	EstimatedRequests int64 `json:"estimated_requests"`
	LatencyMS         int64 `json:"latency_ms"`
	AvgLatencyMS      int64 `json:"avg_latency_ms"`
}

// UsageBucket is one group of usage records. Only the key fields for the
// requested group_by dimension are populated; empty strings are omitted from
// JSON.
type UsageBucket struct {
	Model             string `json:"model,omitempty"`
	ProviderProfileID string `json:"provider_profile_id,omitempty"`
	AgentRole         string `json:"agent_role,omitempty"`
	RunID             string `json:"run_id,omitempty"`
	Day               string `json:"day,omitempty"`
	UsageMetrics
}

// UsageTotals is the ungrouped sum of all matching usage records.
type UsageTotals struct {
	UsageMetrics
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) InsertUsage(ctx context.Context, u domain.UsageRecord) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO usage_records (run_id, node_id, agent_role, provider_profile_id, protocol, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, total_tokens, estimated, latency_ms, provider_request_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		nullString(u.RunID), nullString(u.NodeID), u.AgentRole, u.ProviderProfileID, string(u.Protocol), u.Model,
		u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens, u.ReasoningTokens, u.TotalTokens,
		boolInt(u.Estimated), u.LatencyMS, u.ProviderRequestID, formatTime(u.CreatedAt))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SumUsageTokensByRun returns the summed total_tokens of every usage record
// attributed to runID (0 when the run has no usage records).
func (s *Store) SumUsageTokensByRun(ctx context.Context, runID string) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(total_tokens),0) FROM usage_records WHERE run_id=?`, runID).Scan(&total)
	if err != nil {
		return 0, err
	}
	return total, nil
}

// SumUsageTokensByRunGroupedByRole returns the summed total_tokens of every
// usage record attributed to runID, grouped by agent_role. Rows with an empty
// agent_role are collapsed under the "" key. Returns an empty map when the
// run has no usage records.
func (s *Store) SumUsageTokensByRunGroupedByRole(ctx context.Context, runID string) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT COALESCE(agent_role,''), COALESCE(SUM(total_tokens),0) FROM usage_records WHERE run_id=? GROUP BY agent_role`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var role string
		var total int64
		if err := rows.Scan(&role, &total); err != nil {
			return nil, err
		}
		out[role] = total
	}
	return out, rows.Err()
}

// SumUsageTokensByAgentRole returns the summed total_tokens of all usage
// records attributed to agentRole.
func (s *Store) SumUsageTokensByAgentRole(ctx context.Context, agentRole string) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(total_tokens),0) FROM usage_records WHERE agent_role=?`, agentRole).Scan(&total)
	if err != nil {
		return 0, err
	}
	return total, nil
}

func validateUsageFilter(f UsageFilter) error {
	if f.Since != nil && f.Until != nil && f.Since.After(*f.Until) {
		return fmt.Errorf("%w: since must be before or equal to until", ErrInvalidUsageQuery)
	}
	return nil
}

func usageWhereClause(f UsageFilter) (string, []any) {
	q := ` WHERE 1=1`
	var args []any
	if f.Model != "" {
		q += ` AND model = ?`
		args = append(args, f.Model)
	}
	if f.AgentRole != "" {
		q += ` AND agent_role = ?`
		args = append(args, f.AgentRole)
	}
	if f.ProviderProfileID != "" {
		q += ` AND provider_profile_id = ?`
		args = append(args, f.ProviderProfileID)
	}
	if f.RunID != "" {
		q += ` AND run_id = ?`
		args = append(args, f.RunID)
	}
	if f.Since != nil {
		q += ` AND created_at >= ?`
		args = append(args, formatTime(*f.Since))
	}
	if f.Until != nil {
		q += ` AND created_at <= ?`
		args = append(args, formatTime(*f.Until))
	}
	return q, args
}

const usageMetricCols = `COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), COALESCE(SUM(reasoning_tokens),0), COALESCE(SUM(total_tokens),0), COUNT(*), COALESCE(SUM(estimated),0), COALESCE(SUM(latency_ms),0)`

func finalizeUsageMetrics(m *UsageMetrics) {
	if m.Requests > 0 {
		m.AvgLatencyMS = m.LatencyMS / m.Requests
	}
}

func usageGroupExpr(groupBy string) (string, error) {
	switch groupBy {
	case UsageGroupByModel:
		return `COALESCE(model, '')`, nil
	case UsageGroupByProvider:
		return `COALESCE(provider_profile_id, '')`, nil
	case UsageGroupByAgentRole:
		return `COALESCE(agent_role, '')`, nil
	case UsageGroupByRun:
		return `COALESCE(run_id, '')`, nil
	case UsageGroupByDay:
		// created_at is stored in the fixed UTC layout, so the date prefix is
		// the UTC calendar day.
		return `substr(created_at, 1, 10)`, nil
	default:
		return "", fmt.Errorf("%w: group_by must be one of model, provider, agent_role, run, day", ErrInvalidUsageQuery)
	}
}

// AggregateUsage returns the legacy model/provider/role aggregate used by the
// original stats endpoint.
func (s *Store) AggregateUsage(ctx context.Context, f UsageFilter) ([]domain.UsageAggregate, error) {
	if err := validateUsageFilter(f); err != nil {
		return nil, err
	}
	where, args := usageWhereClause(f)
	q := `SELECT model, provider_profile_id, agent_role, COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(total_tokens),0), COUNT(*) FROM usage_records` + where +
		` GROUP BY model, provider_profile_id, agent_role ORDER BY COALESCE(SUM(total_tokens),0) DESC, model ASC, provider_profile_id ASC, agent_role ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.UsageAggregate{}
	for rows.Next() {
		var a domain.UsageAggregate
		if err := rows.Scan(&a.Model, &a.ProviderProfileID, &a.AgentRole, &a.InputTokens, &a.OutputTokens, &a.TotalTokens, &a.Requests); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UsageBreakdown aggregates usage records by one of the whitelisted dimensions
// (model, provider, agent_role, run, day). Buckets are ordered by total_tokens
// descending and then the group key ascending for deterministic pagination.
func (s *Store) UsageBreakdown(ctx context.Context, q UsageQuery) ([]UsageBucket, error) {
	if err := validateUsageFilter(q.Filter); err != nil {
		return nil, err
	}
	keyExpr, err := usageGroupExpr(q.GroupBy)
	if err != nil {
		return nil, err
	}
	if q.Limit < 0 {
		return nil, fmt.Errorf("%w: limit must be >= 0", ErrInvalidUsageQuery)
	}
	if q.Offset < 0 {
		return nil, fmt.Errorf("%w: offset must be >= 0", ErrInvalidUsageQuery)
	}
	limit, offset := normalizeLimitOffset(q.Limit, q.Offset, defaultUsageBreakdownLimit, maxUsageBreakdownLimit)
	where, args := usageWhereClause(q.Filter)
	query := `SELECT ` + keyExpr + `, ` + usageMetricCols + ` FROM usage_records` + where +
		` GROUP BY ` + keyExpr + ` ORDER BY COALESCE(SUM(total_tokens),0) DESC, ` + keyExpr + ` ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UsageBucket{}
	for rows.Next() {
		var b UsageBucket
		var key string
		if err := rows.Scan(&key, &b.InputTokens, &b.OutputTokens, &b.CacheReadTokens, &b.CacheWriteTokens,
			&b.ReasoningTokens, &b.TotalTokens, &b.Requests, &b.EstimatedRequests, &b.LatencyMS); err != nil {
			return nil, err
		}
		finalizeUsageMetrics(&b.UsageMetrics)
		switch q.GroupBy {
		case UsageGroupByModel:
			b.Model = key
		case UsageGroupByProvider:
			b.ProviderProfileID = key
		case UsageGroupByAgentRole:
			b.AgentRole = key
		case UsageGroupByRun:
			b.RunID = key
		case UsageGroupByDay:
			b.Day = key
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// UsageTotal returns the summed metrics of all usage records matching f.
func (s *Store) UsageTotal(ctx context.Context, f UsageFilter) (UsageTotals, error) {
	var t UsageTotals
	if err := validateUsageFilter(f); err != nil {
		return t, err
	}
	where, args := usageWhereClause(f)
	row := s.db.QueryRowContext(ctx, `SELECT `+usageMetricCols+` FROM usage_records`+where, args...)
	if err := row.Scan(&t.InputTokens, &t.OutputTokens, &t.CacheReadTokens, &t.CacheWriteTokens,
		&t.ReasoningTokens, &t.TotalTokens, &t.Requests, &t.EstimatedRequests, &t.LatencyMS); err != nil {
		return t, err
	}
	finalizeUsageMetrics(&t.UsageMetrics)
	return t, nil
}
