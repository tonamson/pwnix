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

// Trajectory persistence (V2 U7). Rows hold artifact references and metadata
// only; captured content lives in the encrypted blob store. The store
// normalizes JSON columns, enum defaults and zero timestamps before validating
// with the domain rules. Missing rows map to ErrNotFound.

const trajectoryCols = `id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source`

const llmCallCols = `id, trajectory_id, run_id, node_id, thread_id, engagement_id, agent_role, provider_profile_id, protocol, model, prompt_version, harness_version, attempt, request_hash, request_artifact_id, response_artifact_id, reasoning_artifact_id, tools_hash, sampling_params_json, usage_json, stop_reason, error, latency_ms, reasoning_available, kind, created_at`

const trajectoryStepCols = `id, trajectory_id, seq, kind, role, node_id, tool_name, tool_call_id, content_artifact_id, reasoning_artifact_id, usage_record_id, event_id, created_at`

const trajectoryRewardCols = `id, trajectory_id, source, metric, value, weight, details_json, created_at`

const datasetExportCols = `id, name, kind, filter_json, schema_version, manifest_artifact_id, row_count, hash, created_at`

func normalizeTrajectory(t domain.Trajectory) domain.Trajectory {
	t.Source = t.Source.Effective()
	t.Profile = t.Profile.Effective()
	t.Environment = t.Environment.Effective()
	if strings.TrimSpace(t.RewardJSON) == "" {
		t.RewardJSON = "{}"
	}
	t.CreatedAt, t.UpdatedAt = normalizeCreatedUpdated(t.CreatedAt, t.UpdatedAt)
	return t
}

func normalizeLLMCall(c domain.LLMCall) domain.LLMCall {
	if c.Kind == "" {
		c.Kind = domain.LLMCallKindChat
	}
	if strings.TrimSpace(c.SamplingParamsJSON) == "" {
		c.SamplingParamsJSON = "{}"
	}
	if strings.TrimSpace(c.UsageJSON) == "" {
		c.UsageJSON = "{}"
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	return c
}

func normalizeTrajectoryStep(st domain.TrajectoryStep) domain.TrajectoryStep {
	if st.CreatedAt.IsZero() {
		st.CreatedAt = time.Now().UTC()
	}
	return st
}

func normalizeTrajectoryReward(r domain.TrajectoryReward) domain.TrajectoryReward {
	if strings.TrimSpace(r.DetailsJSON) == "" {
		r.DetailsJSON = "{}"
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	return r
}

func normalizeDatasetExport(e domain.DatasetExport) domain.DatasetExport {
	if strings.TrimSpace(e.FilterJSON) == "" {
		e.FilterJSON = "{}"
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	return e
}

// --- Trajectories ---

func (s *Store) CreateTrajectory(ctx context.Context, t domain.Trajectory) error {
	t = normalizeTrajectory(t)
	if err := t.Validate(); err != nil {
		return err
	}
	// Assistant trajectories have no engagement: store NULL for the FK.
	var engagementID any = t.EngagementID
	if t.EngagementID == "" {
		engagementID = nil
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO trajectories (`+trajectoryCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, engagementID, t.RunID, t.ThreadID, string(t.Profile), string(t.Environment),
		t.TeacherModel, t.PromptVersion, t.HarnessVersion, t.Status, t.Outcome, t.RewardJSON,
		formatTime(t.CreatedAt), formatTime(t.UpdatedAt), string(t.Source))
	return mapConstraintErr(err)
}

func scanTrajectory(sc scanner) (domain.Trajectory, error) {
	var t domain.Trajectory
	var profile, environment, createdAt, updatedAt, source string
	var engagementID sql.NullString
	if err := sc.Scan(&t.ID, &engagementID, &t.RunID, &t.ThreadID, &profile, &environment,
		&t.TeacherModel, &t.PromptVersion, &t.HarnessVersion, &t.Status, &t.Outcome,
		&t.RewardJSON, &createdAt, &updatedAt, &source); err != nil {
		return t, err
	}
	t.EngagementID = engagementID.String
	t.Source = domain.TrajectorySource(source).Effective()
	t.Profile = domain.EngagementProfile(profile).Effective()
	if !t.Profile.Valid() {
		return domain.Trajectory{}, fmt.Errorf("stored trajectory %s has invalid profile %q", t.ID, profile)
	}
	t.Environment = domain.Environment(environment).Effective()
	if !t.Environment.Valid() {
		return domain.Trajectory{}, fmt.Errorf("stored trajectory %s has invalid environment %q", t.ID, environment)
	}
	t.CreatedAt = parseTime(createdAt)
	t.UpdatedAt = parseTime(updatedAt)
	return t, nil
}

func (s *Store) GetTrajectory(ctx context.Context, id string) (*domain.Trajectory, error) {
	t, err := scanTrajectory(s.db.QueryRowContext(ctx, `SELECT `+trajectoryCols+` FROM trajectories WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) ListTrajectoriesByRun(ctx context.Context, runID string) ([]domain.Trajectory, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+trajectoryCols+` FROM trajectories WHERE source='run' AND run_id=? ORDER BY created_at, id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Trajectory{}
	for rows.Next() {
		t, err := scanTrajectory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetChatTrajectory returns the single trajectory for a chat (source,
// thread_id) pair. Missing rows map to ErrNotFound.
func (s *Store) GetChatTrajectory(ctx context.Context, source domain.TrajectorySource, threadID string) (*domain.Trajectory, error) {
	t, err := scanTrajectory(s.db.QueryRowContext(ctx, `SELECT `+trajectoryCols+` FROM trajectories WHERE source=? AND thread_id=? ORDER BY created_at, id LIMIT 1`, string(source), threadID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateTrajectoryOutcome sets the run-derived status/outcome of a trajectory.
func (s *Store) UpdateTrajectoryOutcome(ctx context.Context, id, status, outcome string) error {
	if err := domain.ValidateTrajectoryOutcome(status, outcome); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE trajectories SET status=?, outcome=?, updated_at=? WHERE id=?`,
		status, outcome, formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- LLM calls ---

func (s *Store) CreateLLMCall(ctx context.Context, c domain.LLMCall) error {
	c = normalizeLLMCall(c)
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO llm_calls (`+llmCallCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.TrajectoryID, c.RunID, c.NodeID, c.ThreadID, c.EngagementID,
		c.AgentRole, c.ProviderProfileID, c.Protocol, c.Model, c.PromptVersion,
		c.HarnessVersion, c.Attempt, c.RequestHash, c.RequestArtifactID,
		c.ResponseArtifactID, c.ReasoningArtifactID, c.ToolsHash,
		c.SamplingParamsJSON, c.UsageJSON, c.StopReason, c.Error, c.LatencyMS,
		boolInt(c.ReasoningAvailable), string(c.Kind), formatTime(c.CreatedAt))
	return mapConstraintErr(err)
}

func scanLLMCall(sc scanner) (domain.LLMCall, error) {
	var c domain.LLMCall
	var kind, createdAt string
	var reasoningAvailable int
	if err := sc.Scan(&c.ID, &c.TrajectoryID, &c.RunID, &c.NodeID, &c.ThreadID,
		&c.EngagementID, &c.AgentRole, &c.ProviderProfileID, &c.Protocol, &c.Model,
		&c.PromptVersion, &c.HarnessVersion, &c.Attempt, &c.RequestHash,
		&c.RequestArtifactID, &c.ResponseArtifactID, &c.ReasoningArtifactID,
		&c.ToolsHash, &c.SamplingParamsJSON, &c.UsageJSON, &c.StopReason, &c.Error,
		&c.LatencyMS, &reasoningAvailable, &kind, &createdAt); err != nil {
		return c, err
	}
	c.Kind = domain.LLMCallKind(kind)
	if !c.Kind.Valid() {
		return domain.LLMCall{}, fmt.Errorf("stored llm call %s has invalid kind %q", c.ID, kind)
	}
	c.ReasoningAvailable = reasoningAvailable != 0
	c.CreatedAt = parseTime(createdAt)
	return c, nil
}

func (s *Store) ListLLMCallsByTrajectory(ctx context.Context, trajectoryID string) ([]domain.LLMCall, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+llmCallCols+` FROM llm_calls WHERE trajectory_id=? ORDER BY created_at, attempt, id`, trajectoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LLMCall{}
	for rows.Next() {
		c, err := scanLLMCall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- Trajectory steps ---

func (s *Store) CreateTrajectoryStep(ctx context.Context, st domain.TrajectoryStep) error {
	st = normalizeTrajectoryStep(st)
	if err := st.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO trajectory_steps (`+trajectoryStepCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		st.ID, st.TrajectoryID, st.Seq, string(st.Kind), st.Role, st.NodeID,
		st.ToolName, st.ToolCallID, st.ContentArtifactID, st.ReasoningArtifactID,
		st.UsageRecordID, st.EventID, formatTime(st.CreatedAt))
	return mapConstraintErr(err)
}

func scanTrajectoryStep(sc scanner) (domain.TrajectoryStep, error) {
	var st domain.TrajectoryStep
	var kind, createdAt string
	if err := sc.Scan(&st.ID, &st.TrajectoryID, &st.Seq, &kind, &st.Role, &st.NodeID,
		&st.ToolName, &st.ToolCallID, &st.ContentArtifactID, &st.ReasoningArtifactID,
		&st.UsageRecordID, &st.EventID, &createdAt); err != nil {
		return st, err
	}
	st.Kind = domain.TrajectoryStepKind(kind)
	if !st.Kind.Valid() {
		return domain.TrajectoryStep{}, fmt.Errorf("stored trajectory step %s has invalid kind %q", st.ID, kind)
	}
	st.CreatedAt = parseTime(createdAt)
	return st, nil
}

func (s *Store) ListTrajectorySteps(ctx context.Context, trajectoryID string) ([]domain.TrajectoryStep, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+trajectoryStepCols+` FROM trajectory_steps WHERE trajectory_id=? ORDER BY seq, id`, trajectoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.TrajectoryStep{}
	for rows.Next() {
		st, err := scanTrajectoryStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// --- Trajectory rewards ---

func (s *Store) CreateTrajectoryReward(ctx context.Context, r domain.TrajectoryReward) error {
	r = normalizeTrajectoryReward(r)
	if err := r.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO trajectory_rewards (`+trajectoryRewardCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		r.ID, r.TrajectoryID, string(r.Source), r.Metric, r.Value, r.Weight,
		r.DetailsJSON, formatTime(r.CreatedAt))
	return mapConstraintErr(err)
}

func scanTrajectoryReward(sc scanner) (domain.TrajectoryReward, error) {
	var r domain.TrajectoryReward
	var source, createdAt string
	if err := sc.Scan(&r.ID, &r.TrajectoryID, &source, &r.Metric, &r.Value, &r.Weight,
		&r.DetailsJSON, &createdAt); err != nil {
		return r, err
	}
	r.Source = domain.RewardSource(source)
	if !r.Source.Valid() {
		return domain.TrajectoryReward{}, fmt.Errorf("stored trajectory reward %s has invalid source %q", r.ID, source)
	}
	r.CreatedAt = parseTime(createdAt)
	return r, nil
}

func (s *Store) ListTrajectoryRewards(ctx context.Context, trajectoryID string) ([]domain.TrajectoryReward, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+trajectoryRewardCols+` FROM trajectory_rewards WHERE trajectory_id=? ORDER BY created_at, id`, trajectoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.TrajectoryReward{}
	for rows.Next() {
		r, err := scanTrajectoryReward(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Dataset exports ---

func (s *Store) CreateDatasetExport(ctx context.Context, e domain.DatasetExport) error {
	e = normalizeDatasetExport(e)
	if err := e.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO dataset_exports (`+datasetExportCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		e.ID, e.Name, string(e.Kind), e.FilterJSON, e.SchemaVersion,
		e.ManifestArtifactID, e.RowCount, e.Hash, formatTime(e.CreatedAt))
	return mapConstraintErr(err)
}

func scanDatasetExport(sc scanner) (domain.DatasetExport, error) {
	var e domain.DatasetExport
	var kind, createdAt string
	if err := sc.Scan(&e.ID, &e.Name, &kind, &e.FilterJSON, &e.SchemaVersion,
		&e.ManifestArtifactID, &e.RowCount, &e.Hash, &createdAt); err != nil {
		return e, err
	}
	e.Kind = domain.DatasetKind(kind)
	if !e.Kind.Valid() {
		return domain.DatasetExport{}, fmt.Errorf("stored dataset export %s has invalid kind %q", e.ID, kind)
	}
	e.CreatedAt = parseTime(createdAt)
	return e, nil
}

func (s *Store) ListDatasetExports(ctx context.Context) ([]domain.DatasetExport, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+datasetExportCols+` FROM dataset_exports ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.DatasetExport{}
	for rows.Next() {
		e, err := scanDatasetExport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
