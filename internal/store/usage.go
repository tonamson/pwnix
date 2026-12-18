package store

import (
	"context"
	"time"

	"rtresearch/internal/domain"
)

type UsageFilter struct {
	Model             string
	AgentRole         string
	ProviderProfileID string
	Since             *time.Time
	Until             *time.Time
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

func (s *Store) AggregateUsage(ctx context.Context, f UsageFilter) ([]domain.UsageAggregate, error) {
	q := `SELECT model, provider_profile_id, agent_role, COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(total_tokens),0), COUNT(*) FROM usage_records WHERE 1=1`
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
	if f.Since != nil {
		q += ` AND created_at >= ?`
		args = append(args, formatTime(*f.Since))
	}
	if f.Until != nil {
		q += ` AND created_at <= ?`
		args = append(args, formatTime(*f.Until))
	}
	q += ` GROUP BY model, provider_profile_id, agent_role ORDER BY COALESCE(SUM(total_tokens),0) DESC, model ASC`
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
