package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
)

const supervisorThreadCols = `id, engagement_id, title, created_at, updated_at`

func (s *Store) CreateSupervisorThread(ctx context.Context, t domain.SupervisorThread) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO supervisor_threads (`+supervisorThreadCols+`) VALUES (?,?,?,?,?)`,
		t.ID, t.EngagementID, s.redactString(t.Title), formatTime(t.CreatedAt), formatTime(t.UpdatedAt))
	return mapConstraintErr(err)
}

func scanSupervisorThread(sc interface{ Scan(...any) error }) (domain.SupervisorThread, error) {
	var t domain.SupervisorThread
	var createdAt, updatedAt string
	err := sc.Scan(&t.ID, &t.EngagementID, &t.Title, &createdAt, &updatedAt)
	if err != nil {
		return t, err
	}
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) GetSupervisorThread(ctx context.Context, id string) (*domain.SupervisorThread, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+supervisorThreadCols+` FROM supervisor_threads WHERE id=?`, id)
	t, err := scanSupervisorThread(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) ListSupervisorThreadsByEngagement(ctx context.Context, engagementID string) ([]domain.SupervisorThread, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+supervisorThreadCols+` FROM supervisor_threads WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SupervisorThread{}
	for rows.Next() {
		t, err := scanSupervisorThread(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

const supervisorMessageCols = `id, thread_id, role, content_json, agent_run_id, usage_record_id, created_at`

func (s *Store) AppendSupervisorMessage(ctx context.Context, m domain.SupervisorMessage) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO supervisor_messages (`+supervisorMessageCols+`) VALUES (?,?,?,?,?,?,?)`,
		m.ID, m.ThreadID, m.Role, m.ContentJSON, m.AgentRunID, m.UsageRecordID, formatTime(m.CreatedAt))
	return mapConstraintErr(err)
}

func scanSupervisorMessage(sc interface{ Scan(...any) error }) (domain.SupervisorMessage, error) {
	var m domain.SupervisorMessage
	var createdAt string
	err := sc.Scan(&m.ID, &m.ThreadID, &m.Role, &m.ContentJSON, &m.AgentRunID, &m.UsageRecordID, &createdAt)
	if err != nil {
		return m, err
	}
	m.CreatedAt = parseTime(createdAt)
	return m, nil
}

func (s *Store) ListSupervisorMessages(ctx context.Context, threadID string, limit int) ([]domain.SupervisorMessage, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+supervisorMessageCols+` FROM supervisor_messages WHERE thread_id=? ORDER BY created_at ASC, id ASC LIMIT ?`, threadID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.SupervisorMessage{}
	for rows.Next() {
		m, err := scanSupervisorMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// --- Agent threads & messages ---

const agentThreadCols = `id, run_id, node_id, taint, created_at, updated_at`

func (s *Store) CreateAgentThread(ctx context.Context, t domain.AgentThread) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_threads (`+agentThreadCols+`) VALUES (?,?,?,?,?,?)`,
		t.ID, t.RunID, t.NodeID, boolInt(t.Taint), formatTime(t.CreatedAt), formatTime(t.UpdatedAt))
	return mapConstraintErr(err)
}

func scanAgentThread(sc interface{ Scan(...any) error }) (domain.AgentThread, error) {
	var t domain.AgentThread
	var taint int
	var createdAt, updatedAt string
	err := sc.Scan(&t.ID, &t.RunID, &t.NodeID, &taint, &createdAt, &updatedAt)
	if err != nil {
		return t, err
	}
	t.Taint = taint != 0
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) getAgentThreadByRunNode(ctx context.Context, runID, nodeID string) (*domain.AgentThread, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+agentThreadCols+` FROM agent_threads WHERE run_id=? AND node_id=?`, runID, nodeID)
	t, err := scanAgentThread(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// GetOrCreateAgentThread returns the thread for (runID, nodeID), creating it
// with a fresh UUID when missing. It is idempotent under the UNIQUE(run_id,
// node_id) constraint, including concurrent callers.
func (s *Store) GetOrCreateAgentThread(ctx context.Context, runID, nodeID string) (*domain.AgentThread, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		th, err := s.getAgentThreadByRunNode(ctx, runID, nodeID)
		if err == nil {
			return th, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		now := time.Now().UTC()
		cand := domain.AgentThread{
			ID: uuid.NewString(), RunID: runID, NodeID: nodeID,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := s.CreateAgentThread(ctx, cand); err != nil {
			if errors.Is(err, ErrConflict) {
				continue
			}
			return nil, err
		}
		th, err = s.getAgentThreadByRunNode(ctx, runID, nodeID)
		if err == nil {
			return th, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: agent thread run=%s node=%s", ErrConflict, runID, nodeID)
}

const agentMessageCols = `id, thread_id, role, content_json, usage_record_id, created_at`

func (s *Store) AppendAgentMessage(ctx context.Context, m domain.AgentMessage) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_messages (`+agentMessageCols+`) VALUES (?,?,?,?,?,?)`,
		m.ID, m.ThreadID, m.Role, m.ContentJSON, m.UsageRecordID, formatTime(m.CreatedAt))
	return mapConstraintErr(err)
}

func scanAgentMessage(sc interface{ Scan(...any) error }) (domain.AgentMessage, error) {
	var m domain.AgentMessage
	var createdAt string
	err := sc.Scan(&m.ID, &m.ThreadID, &m.Role, &m.ContentJSON, &m.UsageRecordID, &createdAt)
	if err != nil {
		return m, err
	}
	m.CreatedAt = parseTime(createdAt)
	return m, nil
}

func (s *Store) ListAgentThreadsByRun(ctx context.Context, runID string) ([]domain.AgentThread, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentThreadCols+` FROM agent_threads WHERE run_id=? ORDER BY created_at ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AgentThread{}
	for rows.Next() {
		t, err := scanAgentThread(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) ListAgentMessages(ctx context.Context, threadID string) ([]domain.AgentMessage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentMessageCols+` FROM agent_messages WHERE thread_id=? ORDER BY created_at ASC, id ASC`, threadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AgentMessage{}
	for rows.Next() {
		m, err := scanAgentMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
