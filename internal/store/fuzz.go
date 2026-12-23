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

// V2 U5 fuzz campaign/crash persistence. Campaign and crash status transitions
// are validated fail-closed and crash rows dedupe by (campaign_id, stack_hash).

const fuzzCampaignCols = `id, engagement_id, node_id, target_source_id, harness_artifact_id,
	engine, status, budget_json, corpus_artifact_id, coverage_json, error, started_at,
	ended_at, created_at, updated_at`

const fuzzCrashCols = `id, campaign_id, engagement_id, stack_hash, crash_input_artifact_id,
	minimized_input_artifact_id, triage_json, status, finding_id, created_at, updated_at`

func formatOptionalTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return formatTime(t.UTC())
}

func parseOptionalTimePtr(v string) *time.Time {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	t := parseTime(v)
	if t.IsZero() {
		return nil
	}
	return &t
}

func normalizeFuzzTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func normalizeFuzzCampaignForCreate(c domain.FuzzCampaign, now time.Time) domain.FuzzCampaign {
	if c.Status == "" {
		c.Status = domain.FuzzCampaignStatusQueued
	}
	if strings.TrimSpace(c.BudgetJSON) == "" {
		c.BudgetJSON = "{}"
	}
	if strings.TrimSpace(c.CoverageJSON) == "" {
		c.CoverageJSON = "{}"
	}
	c.StartedAt = normalizeFuzzTimePtr(c.StartedAt)
	c.EndedAt = normalizeFuzzTimePtr(c.EndedAt)
	c.CreatedAt, c.UpdatedAt = normalizeResearchTimes(c.CreatedAt, c.UpdatedAt, now)
	return c
}

func scanFuzzCampaign(sc scanner) (domain.FuzzCampaign, error) {
	var c domain.FuzzCampaign
	var engine, status, startedAt, endedAt, createdAt, updatedAt string
	if err := sc.Scan(&c.ID, &c.EngagementID, &c.NodeID, &c.TargetSourceID, &c.HarnessArtifactID,
		&engine, &status, &c.BudgetJSON, &c.CorpusArtifactID, &c.CoverageJSON, &c.Error,
		&startedAt, &endedAt, &createdAt, &updatedAt); err != nil {
		return c, err
	}
	c.Engine = domain.FuzzEngine(engine)
	if !c.Engine.Valid() {
		return domain.FuzzCampaign{}, fmt.Errorf("stored fuzz campaign %s has invalid engine %q", c.ID, engine)
	}
	c.Status = domain.FuzzCampaignStatus(status)
	if !c.Status.Valid() {
		return domain.FuzzCampaign{}, fmt.Errorf("stored fuzz campaign %s has invalid status %q", c.ID, status)
	}
	c.StartedAt = parseOptionalTimePtr(startedAt)
	c.EndedAt = parseOptionalTimePtr(endedAt)
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) CreateFuzzCampaign(ctx context.Context, campaign domain.FuzzCampaign) error {
	campaign = normalizeFuzzCampaignForCreate(campaign, s.nowUTC())
	if err := campaign.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO fuzz_campaigns (`+fuzzCampaignCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		campaign.ID, campaign.EngagementID, campaign.NodeID, campaign.TargetSourceID,
		campaign.HarnessArtifactID, string(campaign.Engine), string(campaign.Status),
		campaign.BudgetJSON, campaign.CorpusArtifactID, campaign.CoverageJSON, campaign.Error,
		formatOptionalTimePtr(campaign.StartedAt), formatOptionalTimePtr(campaign.EndedAt),
		formatTime(campaign.CreatedAt), formatTime(campaign.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetFuzzCampaign(ctx context.Context, id string) (*domain.FuzzCampaign, error) {
	c, err := scanFuzzCampaign(s.db.QueryRowContext(ctx, `SELECT `+fuzzCampaignCols+` FROM fuzz_campaigns WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListFuzzCampaignsByEngagement(ctx context.Context, engagementID string) ([]domain.FuzzCampaign, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+fuzzCampaignCols+` FROM fuzz_campaigns WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FuzzCampaign{}
	for rows.Next() {
		c, err := scanFuzzCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateFuzzCampaign validates the requested status transition and updates
// mutable campaign fields. Empty optional fields preserve the stored values,
// and the created_at/engagement_id stay immutable.
func (s *Store) UpdateFuzzCampaign(ctx context.Context, campaign domain.FuzzCampaign) error {
	if strings.TrimSpace(campaign.ID) == "" {
		return fmt.Errorf("fuzz campaign id is required")
	}
	if campaign.Engine != "" && !campaign.Engine.Valid() {
		return fmt.Errorf("unknown fuzz engine %q", campaign.Engine)
	}
	if campaign.Status != "" && !campaign.Status.Valid() {
		return fmt.Errorf("unknown fuzz campaign status %q", campaign.Status)
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanFuzzCampaign(conn.QueryRowContext(ctx,
			`SELECT `+fuzzCampaignCols+` FROM fuzz_campaigns WHERE id=?`, campaign.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		next := existing
		if campaign.Engine != "" {
			next.Engine = campaign.Engine
		}
		if campaign.Status != "" {
			if !existing.Status.CanTransitionTo(campaign.Status) {
				return fmt.Errorf("%w: invalid fuzz campaign status transition %s -> %s",
					ErrConflict, existing.Status, campaign.Status)
			}
			next.Status = campaign.Status
		}
		if campaign.NodeID != "" {
			next.NodeID = campaign.NodeID
		}
		if campaign.TargetSourceID != "" {
			next.TargetSourceID = campaign.TargetSourceID
		}
		if campaign.HarnessArtifactID != "" {
			next.HarnessArtifactID = campaign.HarnessArtifactID
		}
		if strings.TrimSpace(campaign.BudgetJSON) != "" {
			next.BudgetJSON = campaign.BudgetJSON
		}
		if campaign.CorpusArtifactID != "" {
			next.CorpusArtifactID = campaign.CorpusArtifactID
		}
		if strings.TrimSpace(campaign.CoverageJSON) != "" {
			next.CoverageJSON = campaign.CoverageJSON
		}
		if campaign.Error != "" {
			next.Error = campaign.Error
		}
		if campaign.StartedAt != nil {
			next.StartedAt = normalizeFuzzTimePtr(campaign.StartedAt)
		}
		if campaign.EndedAt != nil {
			next.EndedAt = normalizeFuzzTimePtr(campaign.EndedAt)
		}
		if campaign.UpdatedAt.IsZero() {
			next.UpdatedAt = s.nowUTC()
		} else {
			next.UpdatedAt = campaign.UpdatedAt.UTC()
		}
		_, err = conn.ExecContext(ctx, `UPDATE fuzz_campaigns SET node_id=?, target_source_id=?,
			harness_artifact_id=?, engine=?, status=?, budget_json=?, corpus_artifact_id=?,
			coverage_json=?, error=?, started_at=?, ended_at=?, updated_at=? WHERE id=?`,
			next.NodeID, next.TargetSourceID, next.HarnessArtifactID, string(next.Engine),
			string(next.Status), next.BudgetJSON, next.CorpusArtifactID, next.CoverageJSON,
			next.Error, formatOptionalTimePtr(next.StartedAt), formatOptionalTimePtr(next.EndedAt),
			formatTime(next.UpdatedAt), next.ID)
		return mapConstraintErr(err)
	})
}

func normalizeFuzzCrashForCreate(c domain.FuzzCrash, now time.Time) domain.FuzzCrash {
	if c.Status == "" {
		c.Status = domain.FuzzCrashStatusNew
	}
	if strings.TrimSpace(c.TriageJSON) == "" {
		c.TriageJSON = "{}"
	}
	c.CreatedAt, c.UpdatedAt = normalizeResearchTimes(c.CreatedAt, c.UpdatedAt, now)
	return c
}

func scanFuzzCrash(sc scanner) (domain.FuzzCrash, error) {
	var c domain.FuzzCrash
	var status, createdAt, updatedAt string
	if err := sc.Scan(&c.ID, &c.CampaignID, &c.EngagementID, &c.StackHash,
		&c.CrashInputArtifactID, &c.MinimizedInputArtifactID, &c.TriageJSON, &status,
		&c.FindingID, &createdAt, &updatedAt); err != nil {
		return c, err
	}
	c.Status = domain.FuzzCrashStatus(status)
	if !c.Status.Valid() {
		return domain.FuzzCrash{}, fmt.Errorf("stored fuzz crash %s has invalid status %q", c.ID, status)
	}
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func (s *Store) CreateFuzzCrash(ctx context.Context, crash domain.FuzzCrash) error {
	crash = normalizeFuzzCrashForCreate(crash, s.nowUTC())
	if err := crash.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO fuzz_crashes (`+fuzzCrashCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		crash.ID, crash.CampaignID, crash.EngagementID, crash.StackHash,
		crash.CrashInputArtifactID, crash.MinimizedInputArtifactID, crash.TriageJSON,
		string(crash.Status), crash.FindingID, formatTime(crash.CreatedAt), formatTime(crash.UpdatedAt))
	return mapConstraintErr(err)
}

// UpsertFuzzCrashByStackHash inserts a new crash or returns the existing row
// for the same (campaign_id, stack_hash). The bool result is true only when a
// new row was created; duplicates are never overwritten.
func (s *Store) UpsertFuzzCrashByStackHash(ctx context.Context, crash domain.FuzzCrash) (domain.FuzzCrash, bool, error) {
	crash = normalizeFuzzCrashForCreate(crash, s.nowUTC())
	if err := crash.Validate(); err != nil {
		return domain.FuzzCrash{}, false, err
	}
	var result domain.FuzzCrash
	created := false
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanFuzzCrash(conn.QueryRowContext(ctx,
			`SELECT `+fuzzCrashCols+` FROM fuzz_crashes WHERE campaign_id=? AND stack_hash=?`,
			crash.CampaignID, crash.StackHash))
		if err == nil {
			result = existing
			created = false
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO fuzz_crashes (`+fuzzCrashCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			crash.ID, crash.CampaignID, crash.EngagementID, crash.StackHash,
			crash.CrashInputArtifactID, crash.MinimizedInputArtifactID, crash.TriageJSON,
			string(crash.Status), crash.FindingID, formatTime(crash.CreatedAt), formatTime(crash.UpdatedAt))
		if err != nil {
			mapped := mapConstraintErr(err)
			if errors.Is(mapped, ErrConflict) {
				existing, qerr := scanFuzzCrash(conn.QueryRowContext(ctx,
					`SELECT `+fuzzCrashCols+` FROM fuzz_crashes WHERE campaign_id=? AND stack_hash=?`,
					crash.CampaignID, crash.StackHash))
				if qerr == nil {
					result = existing
					created = false
					return nil
				}
			}
			return mapped
		}
		result = crash
		created = true
		return nil
	})
	if err != nil {
		return domain.FuzzCrash{}, false, err
	}
	return result, created, nil
}

// GetFuzzCrash loads one fuzz crash by id.
func (s *Store) GetFuzzCrash(ctx context.Context, id string) (*domain.FuzzCrash, error) {
	c, err := scanFuzzCrash(s.db.QueryRowContext(ctx, `SELECT `+fuzzCrashCols+` FROM fuzz_crashes WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) ListFuzzCrashesByCampaign(ctx context.Context, campaignID string) ([]domain.FuzzCrash, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+fuzzCrashCols+` FROM fuzz_crashes WHERE campaign_id=? ORDER BY created_at, id`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FuzzCrash{}
	for rows.Next() {
		c, err := scanFuzzCrash(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateFuzzCrash validates the requested crash status transition and updates
// mutable crash fields. Empty optional fields preserve stored values;
// campaign_id/engagement_id/stack_hash stay immutable.
func (s *Store) UpdateFuzzCrash(ctx context.Context, crash domain.FuzzCrash) error {
	if strings.TrimSpace(crash.ID) == "" {
		return fmt.Errorf("fuzz crash id is required")
	}
	if crash.Status != "" && !crash.Status.Valid() {
		return fmt.Errorf("unknown fuzz crash status %q", crash.Status)
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanFuzzCrash(conn.QueryRowContext(ctx,
			`SELECT `+fuzzCrashCols+` FROM fuzz_crashes WHERE id=?`, crash.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		next := existing
		if crash.Status != "" {
			if !existing.Status.CanTransitionTo(crash.Status) {
				return fmt.Errorf("%w: invalid fuzz crash status transition %s -> %s",
					ErrConflict, existing.Status, crash.Status)
			}
			next.Status = crash.Status
		}
		if crash.CrashInputArtifactID != "" {
			next.CrashInputArtifactID = crash.CrashInputArtifactID
		}
		if crash.MinimizedInputArtifactID != "" {
			next.MinimizedInputArtifactID = crash.MinimizedInputArtifactID
		}
		if strings.TrimSpace(crash.TriageJSON) != "" {
			next.TriageJSON = crash.TriageJSON
		}
		if crash.FindingID != "" {
			next.FindingID = crash.FindingID
		}
		if crash.UpdatedAt.IsZero() {
			next.UpdatedAt = s.nowUTC()
		} else {
			next.UpdatedAt = crash.UpdatedAt.UTC()
		}
		_, err = conn.ExecContext(ctx, `UPDATE fuzz_crashes SET crash_input_artifact_id=?,
			minimized_input_artifact_id=?, triage_json=?, status=?, finding_id=?, updated_at=? WHERE id=?`,
			next.CrashInputArtifactID, next.MinimizedInputArtifactID, next.TriageJSON,
			string(next.Status), next.FindingID, formatTime(next.UpdatedAt), next.ID)
		return mapConstraintErr(err)
	})
}
