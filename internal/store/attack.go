package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// ATT&CK timeline and persistence persistence (V2 U1 Task 10).
// The store normalizes documented defaults (rollback_status pending, empty
// JSON columns, zero timestamps), validates through the domain rules, maps
// missing rows to ErrNotFound and duplicate keys to ErrConflict, and
// parameterizes every query.

const attackStepCols = `id, engagement_id, run_id, node_id, event_id, invocation_id, session_id, tactic, technique_id, technique_name, platform, target, outcome, timestamp, evidence_ref_json`

const persistenceItemCols = `id, engagement_id, run_id, technique_id, target, description, artifact_id, installed_at, cleanup_action_id, rollback_status, detection_guidance, created_at, updated_at`

func normalizeAttackStep(s domain.AttackStep) domain.AttackStep {
	if strings.TrimSpace(s.EvidenceRefJSON) == "" {
		s.EvidenceRefJSON = "[]"
	}
	if s.Timestamp.IsZero() {
		s.Timestamp = time.Now().UTC()
	} else {
		s.Timestamp = s.Timestamp.UTC()
	}
	return s
}

func normalizePersistenceItem(p domain.PersistenceItem) domain.PersistenceItem {
	if p.RollbackStatus == "" {
		p.RollbackStatus = domain.RollbackStatusPending
	}
	if !p.InstalledAt.IsZero() {
		p.InstalledAt = p.InstalledAt.UTC()
	}
	p.CreatedAt, p.UpdatedAt = normalizeCreatedUpdated(p.CreatedAt, p.UpdatedAt)
	return p
}

func (s *Store) CreateAttackStep(ctx context.Context, step domain.AttackStep) error {
	step = normalizeAttackStep(step)
	if err := step.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO attack_steps (`+attackStepCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		step.ID, step.EngagementID, step.RunID, step.NodeID, step.EventID, step.InvocationID,
		step.SessionID, step.Tactic, step.TechniqueID, step.TechniqueName, step.Platform,
		step.Target, step.Outcome, formatTime(step.Timestamp), step.EvidenceRefJSON)
	return mapConstraintErr(err)
}

func scanAttackStep(sc scanner) (domain.AttackStep, error) {
	var step domain.AttackStep
	var timestamp string
	if err := sc.Scan(&step.ID, &step.EngagementID, &step.RunID, &step.NodeID, &step.EventID,
		&step.InvocationID, &step.SessionID, &step.Tactic, &step.TechniqueID, &step.TechniqueName,
		&step.Platform, &step.Target, &step.Outcome, &timestamp, &step.EvidenceRefJSON); err != nil {
		return step, err
	}
	if !domain.ValidAttackTechniqueID(step.TechniqueID) {
		return domain.AttackStep{}, fmt.Errorf("stored attack step %s has invalid technique_id %q", step.ID, step.TechniqueID)
	}
	step.Timestamp = parseTime(timestamp)
	return step, nil
}

func (s *Store) listAttackSteps(ctx context.Context, where, arg string) ([]domain.AttackStep, error) {
	return s.listAttackStepsFiltered(ctx, where, arg, "", 0)
}

func (s *Store) listAttackStepsFiltered(ctx context.Context, where, arg, technique string, limit int) ([]domain.AttackStep, error) {
	return s.listAttackStepsFilteredAll(ctx, where, arg, technique, "", "", limit)
}

func (s *Store) listAttackStepsFilteredAll(ctx context.Context, where, arg, technique, tactic, outcome string, limit int) ([]domain.AttackStep, error) {
	if limit < 0 {
		return nil, fmt.Errorf("attack step limit must be non-negative")
	}
	q := `SELECT ` + attackStepCols + ` FROM attack_steps WHERE ` + where
	args := []any{arg}
	if technique != "" {
		q += ` AND technique_id=?`
		args = append(args, technique)
	}
	if tactic != "" {
		q += ` AND tactic=?`
		args = append(args, tactic)
	}
	if outcome != "" {
		q += ` AND outcome=?`
		args = append(args, outcome)
	}
	q += ` ORDER BY timestamp, id`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AttackStep{}
	for rows.Next() {
		step, err := scanAttackStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, step)
	}
	return out, rows.Err()
}

// ListAttackStepsByRun lists the attack timeline for a run ordered by
// timestamp then id.
func (s *Store) ListAttackStepsByRun(ctx context.Context, runID string) ([]domain.AttackStep, error) {
	return s.listAttackSteps(ctx, "run_id=?", runID)
}

// ListAttackStepsByRunFiltered lists a run's attack timeline with an optional
// technique filter and SQL LIMIT so bounded API queries never load every row.
func (s *Store) ListAttackStepsByRunFiltered(ctx context.Context, runID, technique string, limit int) ([]domain.AttackStep, error) {
	return s.listAttackStepsFiltered(ctx, "run_id=?", runID, technique, limit)
}

// ListAttackStepsByEngagement lists all attack steps for an engagement ordered
// by timestamp then id.
func (s *Store) ListAttackStepsByEngagement(ctx context.Context, engagementID string) ([]domain.AttackStep, error) {
	return s.listAttackSteps(ctx, "engagement_id=?", engagementID)
}

// ListAttackStepsByEngagementFiltered lists an engagement's attack timeline
// with an optional technique filter and SQL LIMIT.
func (s *Store) ListAttackStepsByEngagementFiltered(ctx context.Context, engagementID, technique string, limit int) ([]domain.AttackStep, error) {
	return s.listAttackStepsFiltered(ctx, "engagement_id=?", engagementID, technique, limit)
}

// ListAttackStepsByRunFilteredAll lists a run's attack steps filtered by
// optional technique, tactic and outcome with a bounded SQL LIMIT.
func (s *Store) ListAttackStepsByRunFilteredAll(ctx context.Context, runID, technique, tactic, outcome string, limit int) ([]domain.AttackStep, error) {
	return s.listAttackStepsFilteredAll(ctx, "run_id=?", runID, technique, tactic, outcome, limit)
}

// ListAttackStepsByEngagementFilteredAll lists an engagement's attack steps
// filtered by optional technique, tactic and outcome with a bounded SQL LIMIT.
func (s *Store) ListAttackStepsByEngagementFilteredAll(ctx context.Context, engagementID, technique, tactic, outcome string, limit int) ([]domain.AttackStep, error) {
	return s.listAttackStepsFilteredAll(ctx, "engagement_id=?", engagementID, technique, tactic, outcome, limit)
}

// ListAttackStepsForAssistant returns newest-first bounded attack steps for the
// global assistant. Empty engagement/run filters list the whole site.
func (s *Store) ListAttackStepsForAssistant(ctx context.Context, engagementID, runID, technique string, limit int) ([]domain.AttackStep, error) {
	limit = assistantLimit(limit, 20, 200)
	q := `SELECT ` + attackStepCols + ` FROM attack_steps WHERE 1=1`
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		q += ` AND engagement_id=?`
		args = append(args, engagementID)
	}
	if runID = strings.TrimSpace(runID); runID != "" {
		q += ` AND run_id=?`
		args = append(args, runID)
	}
	if technique = strings.TrimSpace(technique); technique != "" {
		q += ` AND technique_id=?`
		args = append(args, technique)
	}
	q += ` ORDER BY timestamp DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AttackStep{}
	for rows.Next() {
		step, err := scanAttackStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, step)
	}
	return out, rows.Err()
}

// --- Persistence items ---

func (s *Store) CreatePersistenceItem(ctx context.Context, item domain.PersistenceItem) error {
	item = normalizePersistenceItem(item)
	if err := item.Validate(); err != nil {
		return err
	}
	var cleanupActionID any
	if item.CleanupActionID != "" {
		cleanupActionID = item.CleanupActionID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO persistence_items (`+persistenceItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.EngagementID, item.RunID, item.TechniqueID, item.Target, item.Description,
		item.ArtifactID, formatOptionalTime(item.InstalledAt), cleanupActionID,
		string(item.RollbackStatus), item.DetectionGuidance,
		formatTime(item.CreatedAt), formatTime(item.UpdatedAt))
	return mapConstraintErr(err)
}

// CreatePersistenceItemWithCleanup inserts the pending cleanup action and the
// persistence item in one immediate transaction. Either both rows commit or
// neither does, so a persistence item can never be stored without cleanup (and
// an item failure cannot orphan a pending cleanup action).
func (s *Store) CreatePersistenceItemWithCleanup(ctx context.Context, item domain.PersistenceItem, action domain.CleanupAction) error {
	item = normalizePersistenceItem(item)
	action = normalizeCleanupActionCreate(action)
	if err := action.Validate(); err != nil {
		return err
	}
	if err := item.Validate(); err != nil {
		return err
	}
	var cleanupActionID any
	if item.CleanupActionID != "" {
		cleanupActionID = item.CleanupActionID
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `INSERT INTO cleanup_actions (`+cleanupActionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			action.ID, action.EngagementID, action.RunID, string(action.Kind), action.TargetRef,
			action.CommandJSON, string(action.Status), action.ResultArtifactID, action.AttestationJSON,
			formatTime(action.CreatedAt), formatTime(action.UpdatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO persistence_items (`+persistenceItemCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			item.ID, item.EngagementID, item.RunID, item.TechniqueID, item.Target, item.Description,
			item.ArtifactID, formatOptionalTime(item.InstalledAt), cleanupActionID,
			string(item.RollbackStatus), item.DetectionGuidance,
			formatTime(item.CreatedAt), formatTime(item.UpdatedAt)); err != nil {
			return mapConstraintErr(err)
		}
		return nil
	})
}

func scanPersistenceItem(sc scanner) (domain.PersistenceItem, error) {
	var item domain.PersistenceItem
	var installedAt, rollbackStatus, createdAt, updatedAt string
	var cleanupActionID sql.NullString
	if err := sc.Scan(&item.ID, &item.EngagementID, &item.RunID, &item.TechniqueID, &item.Target,
		&item.Description, &item.ArtifactID, &installedAt, &cleanupActionID, &rollbackStatus,
		&item.DetectionGuidance, &createdAt, &updatedAt); err != nil {
		return item, err
	}
	if cleanupActionID.Valid {
		item.CleanupActionID = cleanupActionID.String
	}
	item.RollbackStatus = domain.RollbackStatus(rollbackStatus)
	if !item.RollbackStatus.Valid() {
		return domain.PersistenceItem{}, fmt.Errorf("stored persistence item %s has invalid rollback_status %q", item.ID, rollbackStatus)
	}
	item.InstalledAt = parseOptionalTime(installedAt)
	item.CreatedAt = parseTime(createdAt)
	item.UpdatedAt = parseTime(updatedAt)
	return item, nil
}

func getPersistenceItemQ(ctx context.Context, q queryRower, id string) (*domain.PersistenceItem, error) {
	item, err := scanPersistenceItem(q.QueryRowContext(ctx, `SELECT `+persistenceItemCols+` FROM persistence_items WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// UpdatePersistenceRollbackStatus transitions a persistence item's rollback
// status, rejecting illegal transitions with ErrConflict. Staying in the same
// status is allowed (idempotent updated_at refresh).
func (s *Store) UpdatePersistenceRollbackStatus(ctx context.Context, id string, status domain.RollbackStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown persistence rollback_status %q", status)
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := getPersistenceItemQ(ctx, conn, id)
		if err != nil {
			return err
		}
		if !current.RollbackStatus.CanTransitionTo(status) {
			return fmt.Errorf("%w: persistence item %s cannot transition rollback_status from %s to %s",
				ErrConflict, id, current.RollbackStatus, status)
		}
		res, err := conn.ExecContext(ctx, `UPDATE persistence_items SET rollback_status=?, updated_at=? WHERE id=?`,
			string(status), formatTime(time.Now().UTC()), id)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ListPersistenceItemsByRun lists persistence items for a run ordered by
// created_at then id.
func (s *Store) ListPersistenceItemsByRun(ctx context.Context, runID string) ([]domain.PersistenceItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+persistenceItemCols+` FROM persistence_items WHERE run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.PersistenceItem{}
	for rows.Next() {
		item, err := scanPersistenceItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
