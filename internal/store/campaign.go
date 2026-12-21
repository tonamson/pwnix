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

// Campaign Concierge store CRUD (V3 Task 1).
//
// All methods validate through domain before writing. Duplicate primary keys
// and unique constraints map to ErrConflict; missing rows map to ErrNotFound.
// Optional timestamps are persisted as "" when zero and required timestamps
// are stamped with the store clock. JSON columns are normalized to their
// documented defaults ("[]" / "{}") before validation.

const (
	campaignStateCols = `engagement_id, state, current_brief_id, current_plan_id, convergence_json, waiver_json, updated_at`

	campaignBriefCols = `id, engagement_id, version, status, brief_json, scope_json, impact_goals_json, target_snapshot_hash, confirmation_text, content_hash, created_by, approved_by, approved_at, created_at`

	campaignPlanCols = `id, engagement_id, brief_id, iteration, run_id, kind, status, plan_json, reason_json, content_hash, approved_by, approved_at, created_at`

	campaignCoverageCols = `id, engagement_id, run_id, node_id, kind, dedupe_key, title, status, source, evidence_refs_json, finding_ids_json, reason, metadata_json, created_at, updated_at`

	campaignLabCols = `id, engagement_id, plan_id, source_artifact_id, status, spec_json, credentials_refs_json, runtime_refs_json, evidence_refs_json, created_at, updated_at`

	campaignTriggerCols = `id, engagement_id, phase, kind, run_id, node_id, lab_id, dedupe_key, payload_redacted_json, created_at, notified_at, notify_error`

	campaignScopeProposalCols = `id, engagement_id, status, delta_json, attestation_text, created_at, approved_at, approved_by`
)

func campaignJSONOr(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func formatCampaignOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

func requireCampaignStoreID(field, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return nil
}

// --- Campaign states ---

func (s *Store) CreateCampaignState(ctx context.Context, state domain.CampaignState) error {
	state.ConvergenceJSON = campaignJSONOr(state.ConvergenceJSON, "{}")
	state.WaiverJSON = campaignJSONOr(state.WaiverJSON, "{}")
	state = s.redactCampaignState(state)
	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = s.nowUTC()
	}
	if err := state.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO campaign_states (`+campaignStateCols+`) VALUES (?,?,?,?,?,?,?)`,
		state.EngagementID, string(state.State), state.CurrentBriefID, state.CurrentPlanID,
		state.ConvergenceJSON, state.WaiverJSON, formatTime(state.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCampaignState(sc scanner) (domain.CampaignState, error) {
	var state domain.CampaignState
	var rawState, updatedAt string
	if err := sc.Scan(&state.EngagementID, &rawState, &state.CurrentBriefID, &state.CurrentPlanID,
		&state.ConvergenceJSON, &state.WaiverJSON, &updatedAt); err != nil {
		return state, err
	}
	state.State = domain.CampaignStatus(rawState)
	if !state.State.Valid() {
		return domain.CampaignState{}, fmt.Errorf("stored campaign state for %s is invalid %q", state.EngagementID, rawState)
	}
	state.UpdatedAt = parseTime(updatedAt)
	return state, nil
}

func (s *Store) GetCampaignState(ctx context.Context, engagementID string) (*domain.CampaignState, error) {
	state, err := scanCampaignState(s.db.QueryRowContext(ctx,
		`SELECT `+campaignStateCols+` FROM campaign_states WHERE engagement_id=?`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &state, nil
}

func (s *Store) UpdateCampaignState(ctx context.Context, state domain.CampaignState) error {
	state.ConvergenceJSON = campaignJSONOr(state.ConvergenceJSON, "{}")
	state.WaiverJSON = campaignJSONOr(state.WaiverJSON, "{}")
	state = s.redactCampaignState(state)
	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = s.nowUTC()
	}
	if err := state.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_states SET state=?, current_brief_id=?, current_plan_id=?, convergence_json=?, waiver_json=?, updated_at=? WHERE engagement_id=?`,
		string(state.State), state.CurrentBriefID, state.CurrentPlanID,
		state.ConvergenceJSON, state.WaiverJSON, formatTime(state.UpdatedAt), state.EngagementID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CampaignReviewUpdateResult reports the state observed and written by
// ApplyCampaignReviewState.
type CampaignReviewUpdateResult struct {
	PreviousState  domain.CampaignStatus
	State          domain.CampaignStatus
	TransitionedTo domain.CampaignStatus
	UpdatedAt      time.Time
}

// ApplyCampaignReviewState atomically stores a campaign review convergence
// snapshot and applies iterating<->converged transitions against the current
// stored state inside one BEGIN IMMEDIATE transaction. Only state,
// convergence_json and updated_at are written: concurrent changes to
// waiver_json, current_brief_id and current_plan_id are preserved.
func (s *Store) ApplyCampaignReviewState(ctx context.Context, engagementID, convergenceJSON string, auditPassed bool, now time.Time) (CampaignReviewUpdateResult, error) {
	var result CampaignReviewUpdateResult
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return result, fmt.Errorf("campaign state engagement_id is required")
	}
	convergenceJSON = s.redactJSONDocument(campaignJSONOr(convergenceJSON, "{}"))
	if now.IsZero() {
		now = s.nowUTC()
	}
	now = now.UTC()
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var state domain.CampaignState
		var rawState, updatedAt string
		err := conn.QueryRowContext(ctx,
			`SELECT `+campaignStateCols+` FROM campaign_states WHERE engagement_id=?`, engagementID).
			Scan(&state.EngagementID, &rawState, &state.CurrentBriefID, &state.CurrentPlanID,
				&state.ConvergenceJSON, &state.WaiverJSON, &updatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		state.State = domain.CampaignStatus(rawState)
		if !state.State.Valid() {
			return fmt.Errorf("stored campaign state for %s is invalid %q", state.EngagementID, rawState)
		}
		state.UpdatedAt = parseTime(updatedAt)
		previous := state.State
		next := previous
		transitioned := domain.CampaignStatus("")
		if previous == domain.CampaignIterating && auditPassed {
			next = domain.CampaignConverged
			transitioned = next
		} else if previous == domain.CampaignConverged && !auditPassed {
			next = domain.CampaignIterating
			transitioned = next
		}
		updated := state
		updated.State = next
		updated.ConvergenceJSON = convergenceJSON
		updated.UpdatedAt = now
		if err := updated.Validate(); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE campaign_states SET state=?, convergence_json=?, updated_at=? WHERE engagement_id=?`,
			string(next), convergenceJSON, formatTime(now), engagementID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		result = CampaignReviewUpdateResult{
			PreviousState:  previous,
			State:          next,
			TransitionedTo: transitioned,
			UpdatedAt:      now,
		}
		return nil
	})
	if err != nil {
		return CampaignReviewUpdateResult{}, err
	}
	return result, nil
}

// --- Campaign briefs ---

func (s *Store) CreateCampaignBrief(ctx context.Context, brief domain.CampaignBrief) error {
	if err := requireCampaignStoreID("campaign brief id", brief.ID); err != nil {
		return err
	}
	brief.ScopeJSON = campaignJSONOr(brief.ScopeJSON, "[]")
	brief.ImpactGoalsJSON = campaignJSONOr(brief.ImpactGoalsJSON, "[]")
	brief = s.redactCampaignBrief(brief)
	if brief.CreatedAt.IsZero() {
		brief.CreatedAt = s.nowUTC()
	}
	if err := brief.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO campaign_briefs (`+campaignBriefCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		brief.ID, brief.EngagementID, brief.Version, string(brief.Status), brief.BriefJSON,
		brief.ScopeJSON, brief.ImpactGoalsJSON, brief.TargetSnapshotHash, brief.ConfirmationText,
		brief.ContentHash, brief.CreatedBy, brief.ApprovedBy, formatCampaignOptionalTime(brief.ApprovedAt),
		formatTime(brief.CreatedAt))
	return mapConstraintErr(err)
}

func scanCampaignBrief(sc scanner) (domain.CampaignBrief, error) {
	var brief domain.CampaignBrief
	var status, approvedAt, createdAt string
	if err := sc.Scan(&brief.ID, &brief.EngagementID, &brief.Version, &status, &brief.BriefJSON,
		&brief.ScopeJSON, &brief.ImpactGoalsJSON, &brief.TargetSnapshotHash, &brief.ConfirmationText,
		&brief.ContentHash, &brief.CreatedBy, &brief.ApprovedBy, &approvedAt, &createdAt); err != nil {
		return brief, err
	}
	brief.Status = domain.CampaignBriefStatus(status)
	if !brief.Status.Valid() {
		return domain.CampaignBrief{}, fmt.Errorf("stored campaign brief %s has invalid status %q", brief.ID, status)
	}
	brief.ApprovedAt = parseOptionalTime(approvedAt)
	brief.CreatedAt = parseTime(createdAt)
	return brief, nil
}

func (s *Store) GetCampaignBrief(ctx context.Context, id string) (*domain.CampaignBrief, error) {
	brief, err := scanCampaignBrief(s.db.QueryRowContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &brief, nil
}

func (s *Store) GetLatestCampaignBrief(ctx context.Context, engagementID string) (*domain.CampaignBrief, error) {
	brief, err := scanCampaignBrief(s.db.QueryRowContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE engagement_id=? ORDER BY version DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &brief, nil
}

func (s *Store) GetLatestApprovedCampaignBrief(ctx context.Context, engagementID string) (*domain.CampaignBrief, error) {
	brief, err := scanCampaignBrief(s.db.QueryRowContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE engagement_id=? AND status='approved' ORDER BY version DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &brief, nil
}

func (s *Store) ListCampaignBriefs(ctx context.Context, engagementID string) ([]domain.CampaignBrief, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+campaignBriefCols+` FROM campaign_briefs WHERE engagement_id=? ORDER BY version ASC, created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CampaignBrief{}
	for rows.Next() {
		brief, err := scanCampaignBrief(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, brief)
	}
	return out, rows.Err()
}

// UpdateCampaignBriefStatus updates the lifecycle status and approval metadata.
// An optional confirmationText argument updates confirmation_text atomically.
func (s *Store) UpdateCampaignBriefStatus(ctx context.Context, id string, status domain.CampaignBriefStatus, approvedBy string, approvedAt time.Time, confirmationText ...string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown campaign brief status %q", status)
	}
	if len(confirmationText) > 1 {
		return fmt.Errorf("campaign brief status update accepts at most one confirmation_text")
	}
	approvedBy = s.redactString(approvedBy)
	query := `UPDATE campaign_briefs SET status=?, approved_by=?, approved_at=?`
	args := []any{string(status), approvedBy, formatCampaignOptionalTime(approvedAt)}
	if len(confirmationText) == 1 {
		query += `, confirmation_text=?`
		args = append(args, s.redactString(confirmationText[0]))
	}
	query += ` WHERE id=?`
	args = append(args, id)
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Campaign plans ---

func (s *Store) CreateCampaignPlan(ctx context.Context, plan domain.CampaignPlan) error {
	if err := requireCampaignStoreID("campaign plan id", plan.ID); err != nil {
		return err
	}
	plan.ReasonJSON = campaignJSONOr(plan.ReasonJSON, "{}")
	plan = s.redactCampaignPlan(plan)
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = s.nowUTC()
	}
	if err := plan.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO campaign_plans (`+campaignPlanCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		plan.ID, plan.EngagementID, plan.BriefID, plan.Iteration, plan.RunID, string(plan.Kind),
		string(plan.Status), plan.PlanJSON, plan.ReasonJSON, plan.ContentHash, plan.ApprovedBy,
		formatCampaignOptionalTime(plan.ApprovedAt), formatTime(plan.CreatedAt))
	return mapConstraintErr(err)
}

func scanCampaignPlan(sc scanner) (domain.CampaignPlan, error) {
	var plan domain.CampaignPlan
	var kind, status, approvedAt, createdAt string
	if err := sc.Scan(&plan.ID, &plan.EngagementID, &plan.BriefID, &plan.Iteration, &plan.RunID,
		&kind, &status, &plan.PlanJSON, &plan.ReasonJSON, &plan.ContentHash, &plan.ApprovedBy,
		&approvedAt, &createdAt); err != nil {
		return plan, err
	}
	plan.Kind = domain.CampaignPlanKind(kind)
	if !plan.Kind.Valid() {
		return domain.CampaignPlan{}, fmt.Errorf("stored campaign plan %s has invalid kind %q", plan.ID, kind)
	}
	plan.Status = domain.CampaignPlanStatus(status)
	if !plan.Status.Valid() {
		return domain.CampaignPlan{}, fmt.Errorf("stored campaign plan %s has invalid status %q", plan.ID, status)
	}
	plan.ApprovedAt = parseOptionalTime(approvedAt)
	plan.CreatedAt = parseTime(createdAt)
	return plan, nil
}

func (s *Store) GetCampaignPlan(ctx context.Context, id string) (*domain.CampaignPlan, error) {
	plan, err := scanCampaignPlan(s.db.QueryRowContext(ctx,
		`SELECT `+campaignPlanCols+` FROM campaign_plans WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

func (s *Store) GetLatestCampaignPlan(ctx context.Context, engagementID string) (*domain.CampaignPlan, error) {
	plan, err := scanCampaignPlan(s.db.QueryRowContext(ctx,
		`SELECT `+campaignPlanCols+` FROM campaign_plans WHERE engagement_id=? ORDER BY iteration DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

func (s *Store) GetLatestApprovedCampaignPlan(ctx context.Context, engagementID string) (*domain.CampaignPlan, error) {
	plan, err := scanCampaignPlan(s.db.QueryRowContext(ctx,
		`SELECT `+campaignPlanCols+` FROM campaign_plans WHERE engagement_id=? AND status='approved' ORDER BY iteration DESC, created_at DESC, id DESC LIMIT 1`, engagementID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

func (s *Store) ListCampaignPlansByEngagement(ctx context.Context, engagementID string) ([]domain.CampaignPlan, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+campaignPlanCols+` FROM campaign_plans WHERE engagement_id=? ORDER BY iteration ASC, created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CampaignPlan{}
	for rows.Next() {
		plan, err := scanCampaignPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, plan)
	}
	return out, rows.Err()
}

// UpdateCampaignPlanStatus updates lifecycle status and approval metadata. An
// optional runID argument links the plan to its run atomically.
func (s *Store) UpdateCampaignPlanStatus(ctx context.Context, id string, status domain.CampaignPlanStatus, approvedBy string, approvedAt time.Time, runID ...string) error {
	if !status.Valid() {
		return fmt.Errorf("unknown campaign plan status %q", status)
	}
	if len(runID) > 1 {
		return fmt.Errorf("campaign plan status update accepts at most one run_id")
	}
	approvedBy = s.redactString(approvedBy)
	query := `UPDATE campaign_plans SET status=?, approved_by=?, approved_at=?`
	args := []any{string(status), approvedBy, formatCampaignOptionalTime(approvedAt)}
	if len(runID) == 1 {
		query += `, run_id=?`
		args = append(args, runID[0])
	}
	query += ` WHERE id=?`
	args = append(args, id)
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateCampaignPlan replaces the mutable fields of a plan while preserving
// created_at.
func (s *Store) UpdateCampaignPlan(ctx context.Context, plan domain.CampaignPlan) error {
	plan.ReasonJSON = campaignJSONOr(plan.ReasonJSON, "{}")
	plan = s.redactCampaignPlan(plan)
	if err := plan.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_plans SET brief_id=?, iteration=?, run_id=?, kind=?, status=?, plan_json=?, reason_json=?, content_hash=?, approved_by=?, approved_at=? WHERE id=?`,
		plan.BriefID, plan.Iteration, plan.RunID, string(plan.Kind), string(plan.Status),
		plan.PlanJSON, plan.ReasonJSON, plan.ContentHash, plan.ApprovedBy,
		formatCampaignOptionalTime(plan.ApprovedAt), plan.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Campaign coverage items ---

func normalizeCampaignCoverageForUpsert(item domain.CampaignCoverageItem, now time.Time) domain.CampaignCoverageItem {
	item.EvidenceRefsJSON = campaignJSONOr(item.EvidenceRefsJSON, "[]")
	item.FindingIDsJSON = campaignJSONOr(item.FindingIDsJSON, "[]")
	item.MetadataJSON = campaignJSONOr(item.MetadataJSON, "{}")
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = item.CreatedAt
	}
	return item
}

// UpsertCampaignCoverageItem inserts a coverage item or updates the existing
// row matched by (engagement_id, kind, dedupe_key). On conflict the existing
// row identity (id), created_at, status, reason, evidence_refs_json and
// finding_ids_json are preserved so repeated/untrusted ingestion cannot reset
// verification state or detach evidence. Title, source, optional run/node and
// non-default metadata are refreshed.
func (s *Store) UpsertCampaignCoverageItem(ctx context.Context, item domain.CampaignCoverageItem) error {
	if err := requireCampaignStoreID("campaign coverage id", item.ID); err != nil {
		return err
	}
	item = s.redactCampaignCoverageItem(item)
	item = normalizeCampaignCoverageForUpsert(item, s.nowUTC())
	if err := item.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO campaign_coverage_items (`+campaignCoverageCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id, kind, dedupe_key) DO UPDATE SET
		  title=excluded.title,
		  source=excluded.source,
		  run_id=CASE WHEN excluded.run_id <> '' THEN excluded.run_id ELSE campaign_coverage_items.run_id END,
		  node_id=CASE WHEN excluded.node_id <> '' THEN excluded.node_id ELSE campaign_coverage_items.node_id END,
		  metadata_json=CASE WHEN excluded.metadata_json <> '{}' THEN excluded.metadata_json ELSE campaign_coverage_items.metadata_json END,
		  updated_at=CASE WHEN excluded.updated_at > campaign_coverage_items.updated_at THEN excluded.updated_at ELSE campaign_coverage_items.updated_at END`,
		item.ID, item.EngagementID, item.RunID, item.NodeID, string(item.Kind), item.DedupeKey,
		item.Title, string(item.Status), item.Source, item.EvidenceRefsJSON, item.FindingIDsJSON,
		item.Reason, item.MetadataJSON, formatTime(item.CreatedAt), formatTime(item.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCampaignCoverageItem(sc scanner) (domain.CampaignCoverageItem, error) {
	var item domain.CampaignCoverageItem
	var kind, status, createdAt, updatedAt string
	if err := sc.Scan(&item.ID, &item.EngagementID, &item.RunID, &item.NodeID, &kind,
		&item.DedupeKey, &item.Title, &status, &item.Source, &item.EvidenceRefsJSON,
		&item.FindingIDsJSON, &item.Reason, &item.MetadataJSON, &createdAt, &updatedAt); err != nil {
		return item, err
	}
	item.Kind = domain.CoverageKind(kind)
	if !item.Kind.Valid() {
		return domain.CampaignCoverageItem{}, fmt.Errorf("stored coverage item %s has invalid kind %q", item.ID, kind)
	}
	item.Status = domain.CoverageStatus(status)
	if !item.Status.Valid() {
		return domain.CampaignCoverageItem{}, fmt.Errorf("stored coverage item %s has invalid status %q", item.ID, status)
	}
	item.CreatedAt = parseTime(createdAt)
	item.UpdatedAt = parseTime(updatedAt)
	return item, nil
}

func (s *Store) GetCampaignCoverageItem(ctx context.Context, id string) (*domain.CampaignCoverageItem, error) {
	item, err := scanCampaignCoverageItem(s.db.QueryRowContext(ctx,
		`SELECT `+campaignCoverageCols+` FROM campaign_coverage_items WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) GetCampaignCoverageItemByDedupe(ctx context.Context, engagementID string, kind domain.CoverageKind, dedupeKey string) (*domain.CampaignCoverageItem, error) {
	item, err := scanCampaignCoverageItem(s.db.QueryRowContext(ctx,
		`SELECT `+campaignCoverageCols+` FROM campaign_coverage_items WHERE engagement_id=? AND kind=? AND dedupe_key=?`,
		engagementID, string(kind), dedupeKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// GetCampaignCoverageItemByKey is an additive string-kind alias for
// GetCampaignCoverageItemByDedupe used by V5 crypto coverage integration.
func (s *Store) GetCampaignCoverageItemByKey(ctx context.Context, engagementID, kind, dedupeKey string) (*domain.CampaignCoverageItem, error) {
	return s.GetCampaignCoverageItemByDedupe(ctx, engagementID, domain.CoverageKind(kind), dedupeKey)
}

func (s *Store) ListCampaignCoverageItems(ctx context.Context, engagementID string) ([]domain.CampaignCoverageItem, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+campaignCoverageCols+` FROM campaign_coverage_items WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CampaignCoverageItem{}
	for rows.Next() {
		item, err := scanCampaignCoverageItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// UpdateCampaignCoverageItemStatus updates status/reason and stamps updated_at.
func (s *Store) UpdateCampaignCoverageItemStatus(ctx context.Context, id string, status domain.CoverageStatus, reason string) error {
	reason = s.redactString(reason)
	if err := domain.ValidateCoverageStatusReason(status, reason); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_coverage_items SET status=?, reason=?, updated_at=? WHERE id=?`,
		string(status), reason, formatTime(s.nowUTC()), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateCampaignCoverageItem replaces the mutable fields of a coverage item
// while preserving created_at and the dedupe identity (engagement_id, kind,
// dedupe_key).
func (s *Store) UpdateCampaignCoverageItem(ctx context.Context, item domain.CampaignCoverageItem) error {
	if err := requireCampaignStoreID("campaign coverage id", item.ID); err != nil {
		return err
	}
	item.EvidenceRefsJSON = campaignJSONOr(item.EvidenceRefsJSON, "[]")
	item.FindingIDsJSON = campaignJSONOr(item.FindingIDsJSON, "[]")
	item.MetadataJSON = campaignJSONOr(item.MetadataJSON, "{}")
	item = s.redactCampaignCoverageItem(item)
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = s.nowUTC()
	}
	if err := item.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_coverage_items SET run_id=?, node_id=?, title=?, status=?, source=?, evidence_refs_json=?, finding_ids_json=?, reason=?, metadata_json=?, updated_at=? WHERE id=?`,
		item.RunID, item.NodeID, item.Title, string(item.Status), item.Source,
		item.EvidenceRefsJSON, item.FindingIDsJSON, item.Reason, item.MetadataJSON,
		formatTime(item.UpdatedAt), item.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteCampaignCoverageItem removes one coverage item by id. It is used to
// roll back coverage candidates created by a failed/canceled engine job before
// the job reaches a terminal analysis state.
func (s *Store) DeleteCampaignCoverageItem(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("campaign coverage id is required")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM campaign_coverage_items WHERE id=?`, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CountCampaignCoverageItems(ctx context.Context, engagementID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM campaign_coverage_items WHERE engagement_id=?`, engagementID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) CountCampaignCoverageItemsByRun(ctx context.Context, engagementID, runID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM campaign_coverage_items WHERE engagement_id=? AND run_id=?`, engagementID, runID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// --- Campaign labs ---

func normalizeCampaignLabCreate(lab domain.CampaignLab, now time.Time) domain.CampaignLab {
	lab.CredentialsRefsJSON = campaignJSONOr(lab.CredentialsRefsJSON, "[]")
	lab.RuntimeRefsJSON = campaignJSONOr(lab.RuntimeRefsJSON, "{}")
	lab.EvidenceRefsJSON = campaignJSONOr(lab.EvidenceRefsJSON, "[]")
	if lab.CreatedAt.IsZero() {
		lab.CreatedAt = now
	}
	if lab.UpdatedAt.IsZero() {
		lab.UpdatedAt = lab.CreatedAt
	}
	return lab
}

func normalizeCampaignLabUpdate(lab domain.CampaignLab, now time.Time) domain.CampaignLab {
	lab.CredentialsRefsJSON = campaignJSONOr(lab.CredentialsRefsJSON, "[]")
	lab.RuntimeRefsJSON = campaignJSONOr(lab.RuntimeRefsJSON, "{}")
	lab.EvidenceRefsJSON = campaignJSONOr(lab.EvidenceRefsJSON, "[]")
	if lab.UpdatedAt.IsZero() {
		lab.UpdatedAt = now
	}
	return lab
}

func (s *Store) CreateCampaignLab(ctx context.Context, lab domain.CampaignLab) error {
	if err := requireCampaignStoreID("campaign lab id", lab.ID); err != nil {
		return err
	}
	lab = s.redactCampaignLab(lab)
	lab = normalizeCampaignLabCreate(lab, s.nowUTC())
	if err := lab.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO campaign_labs (`+campaignLabCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		lab.ID, lab.EngagementID, lab.PlanID, lab.SourceArtifactID, string(lab.Status), lab.SpecJSON,
		lab.CredentialsRefsJSON, lab.RuntimeRefsJSON, lab.EvidenceRefsJSON,
		formatTime(lab.CreatedAt), formatTime(lab.UpdatedAt))
	return mapConstraintErr(err)
}

func scanCampaignLab(sc scanner) (domain.CampaignLab, error) {
	var lab domain.CampaignLab
	var status, createdAt, updatedAt string
	if err := sc.Scan(&lab.ID, &lab.EngagementID, &lab.PlanID, &lab.SourceArtifactID, &status,
		&lab.SpecJSON, &lab.CredentialsRefsJSON, &lab.RuntimeRefsJSON, &lab.EvidenceRefsJSON,
		&createdAt, &updatedAt); err != nil {
		return lab, err
	}
	lab.Status = domain.LabStatus(status)
	if !lab.Status.Valid() {
		return domain.CampaignLab{}, fmt.Errorf("stored campaign lab %s has invalid status %q", lab.ID, status)
	}
	lab.CreatedAt = parseTime(createdAt)
	lab.UpdatedAt = parseTime(updatedAt)
	return lab, nil
}

func (s *Store) GetCampaignLab(ctx context.Context, id string) (*domain.CampaignLab, error) {
	lab, err := scanCampaignLab(s.db.QueryRowContext(ctx,
		`SELECT `+campaignLabCols+` FROM campaign_labs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &lab, nil
}

func (s *Store) ListCampaignLabsByEngagement(ctx context.Context, engagementID string) ([]domain.CampaignLab, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+campaignLabCols+` FROM campaign_labs WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CampaignLab{}
	for rows.Next() {
		lab, err := scanCampaignLab(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, lab)
	}
	return out, rows.Err()
}

// UpdateCampaignLab replaces the mutable fields of a lab while preserving
// created_at.
func (s *Store) UpdateCampaignLab(ctx context.Context, lab domain.CampaignLab) error {
	lab = s.redactCampaignLab(lab)
	lab = normalizeCampaignLabUpdate(lab, s.nowUTC())
	if err := lab.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_labs SET plan_id=?, source_artifact_id=?, status=?, spec_json=?, credentials_refs_json=?, runtime_refs_json=?, evidence_refs_json=?, updated_at=? WHERE id=?`,
		lab.PlanID, lab.SourceArtifactID, string(lab.Status), lab.SpecJSON,
		lab.CredentialsRefsJSON, lab.RuntimeRefsJSON, lab.EvidenceRefsJSON,
		formatTime(lab.UpdatedAt), lab.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Campaign triggers ---

func (s *Store) CreateCampaignTrigger(ctx context.Context, trig domain.CampaignTrigger) error {
	trig.PayloadRedactedJSON = campaignJSONOr(trig.PayloadRedactedJSON, "{}")
	trig = s.redactCampaignTrigger(trig)
	if trig.CreatedAt.IsZero() {
		trig.CreatedAt = s.nowUTC()
	}
	if err := trig.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO campaign_triggers (`+campaignTriggerCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id, dedupe_key) DO NOTHING`,
		trig.ID, trig.EngagementID, string(trig.Phase), string(trig.Kind), trig.RunID, trig.NodeID,
		trig.LabID, trig.DedupeKey, trig.PayloadRedactedJSON, formatTime(trig.CreatedAt),
		formatCampaignOptionalTime(trig.NotifiedAt), trig.NotifyError)
	return mapConstraintErr(err)
}

func scanCampaignTrigger(sc scanner) (domain.CampaignTrigger, error) {
	var trig domain.CampaignTrigger
	var phase, kind, createdAt, notifiedAt string
	if err := sc.Scan(&trig.ID, &trig.EngagementID, &phase, &kind, &trig.RunID, &trig.NodeID,
		&trig.LabID, &trig.DedupeKey, &trig.PayloadRedactedJSON, &createdAt, &notifiedAt, &trig.NotifyError); err != nil {
		return trig, err
	}
	trig.Phase = domain.TriggerPhase(phase)
	if !trig.Phase.Valid() {
		return domain.CampaignTrigger{}, fmt.Errorf("stored campaign trigger %s has invalid phase %q", trig.ID, phase)
	}
	trig.Kind = domain.TriggerKind(kind)
	if !trig.Kind.Valid() {
		return domain.CampaignTrigger{}, fmt.Errorf("stored campaign trigger %s has invalid kind %q", trig.ID, kind)
	}
	trig.CreatedAt = parseTime(createdAt)
	trig.NotifiedAt = parseOptionalTime(notifiedAt)
	return trig, nil
}

func (s *Store) GetCampaignTrigger(ctx context.Context, id string) (*domain.CampaignTrigger, error) {
	trig, err := scanCampaignTrigger(s.db.QueryRowContext(ctx,
		`SELECT `+campaignTriggerCols+` FROM campaign_triggers WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &trig, nil
}

func (s *Store) GetCampaignTriggerByDedupe(ctx context.Context, engagementID, dedupeKey string) (*domain.CampaignTrigger, error) {
	trig, err := scanCampaignTrigger(s.db.QueryRowContext(ctx,
		`SELECT `+campaignTriggerCols+` FROM campaign_triggers WHERE engagement_id=? AND dedupe_key=?`, engagementID, dedupeKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &trig, nil
}

func (s *Store) ListCampaignTriggersByEngagement(ctx context.Context, engagementID string) ([]domain.CampaignTrigger, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+campaignTriggerCols+` FROM campaign_triggers WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CampaignTrigger{}
	for rows.Next() {
		trig, err := scanCampaignTrigger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, trig)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCampaignTriggerNotification(ctx context.Context, id string, notifiedAt time.Time, notifyError string) error {
	notifyError = s.redactString(notifyError)
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_triggers SET notified_at=?, notify_error=? WHERE id=?`,
		formatCampaignOptionalTime(notifiedAt), notifyError, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Campaign scope proposals ---

func (s *Store) CreateCampaignScopeProposal(ctx context.Context, proposal domain.CampaignScopeProposal) error {
	if err := requireCampaignStoreID("campaign scope proposal id", proposal.ID); err != nil {
		return err
	}
	proposal = s.redactCampaignScopeProposal(proposal)
	if proposal.CreatedAt.IsZero() {
		proposal.CreatedAt = s.nowUTC()
	}
	if err := proposal.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO campaign_scope_proposals (`+campaignScopeProposalCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		proposal.ID, proposal.EngagementID, string(proposal.Status), proposal.DeltaJSON,
		proposal.AttestationText, formatTime(proposal.CreatedAt),
		formatCampaignOptionalTime(proposal.ApprovedAt), proposal.ApprovedBy)
	return mapConstraintErr(err)
}

func scanCampaignScopeProposal(sc scanner) (domain.CampaignScopeProposal, error) {
	var proposal domain.CampaignScopeProposal
	var status, createdAt, approvedAt string
	if err := sc.Scan(&proposal.ID, &proposal.EngagementID, &status, &proposal.DeltaJSON,
		&proposal.AttestationText, &createdAt, &approvedAt, &proposal.ApprovedBy); err != nil {
		return proposal, err
	}
	proposal.Status = domain.ScopeProposalStatus(status)
	if !proposal.Status.Valid() {
		return domain.CampaignScopeProposal{}, fmt.Errorf("stored campaign scope proposal %s has invalid status %q", proposal.ID, status)
	}
	proposal.CreatedAt = parseTime(createdAt)
	proposal.ApprovedAt = parseOptionalTime(approvedAt)
	return proposal, nil
}

func (s *Store) GetCampaignScopeProposal(ctx context.Context, id string) (*domain.CampaignScopeProposal, error) {
	proposal, err := scanCampaignScopeProposal(s.db.QueryRowContext(ctx,
		`SELECT `+campaignScopeProposalCols+` FROM campaign_scope_proposals WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &proposal, nil
}

func (s *Store) ListCampaignScopeProposalsByEngagement(ctx context.Context, engagementID string) ([]domain.CampaignScopeProposal, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+campaignScopeProposalCols+` FROM campaign_scope_proposals WHERE engagement_id=? ORDER BY created_at ASC, id ASC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CampaignScopeProposal{}
	for rows.Next() {
		proposal, err := scanCampaignScopeProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, proposal)
	}
	return out, rows.Err()
}

// ListCampaignScopeProposals is an alias for
// ListCampaignScopeProposalsByEngagement.
func (s *Store) ListCampaignScopeProposals(ctx context.Context, engagementID string) ([]domain.CampaignScopeProposal, error) {
	return s.ListCampaignScopeProposalsByEngagement(ctx, engagementID)
}

func (s *Store) UpdateCampaignScopeProposalStatus(ctx context.Context, id string, status domain.ScopeProposalStatus, approvedBy string, approvedAt time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("unknown scope proposal status %q", status)
	}
	approvedBy = s.redactString(approvedBy)
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_scope_proposals SET status=?, approved_by=?, approved_at=? WHERE id=?`,
		string(status), approvedBy, formatCampaignOptionalTime(approvedAt), id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateCampaignScopeProposal replaces the mutable fields of a proposal while
// preserving created_at.
func (s *Store) UpdateCampaignScopeProposal(ctx context.Context, proposal domain.CampaignScopeProposal) error {
	proposal = s.redactCampaignScopeProposal(proposal)
	if err := proposal.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE campaign_scope_proposals SET status=?, delta_json=?, attestation_text=?, approved_at=?, approved_by=? WHERE id=?`,
		string(proposal.Status), proposal.DeltaJSON, proposal.AttestationText,
		formatCampaignOptionalTime(proposal.ApprovedAt), proposal.ApprovedBy, proposal.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
