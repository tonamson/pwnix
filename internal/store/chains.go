package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
)

// Finding chain and chain step persistence (V2 U8 Task 1).
//
// Chains are scoped to an engagement (FK cascade on engagement deletion) and
// start as candidates. UpdateFindingChainStatus enforces fail-closed status
// transitions and requires verification artifact, approval ID and verification
// record before a chain can be marked verified. Steps cascade with their chain.

const findingChainCols = `id, engagement_id, run_id, title, status, chain_severity, proposed_severity, summary, prerequisites_json, steps_json, impact, remediation, verification_record_json, verification_artifact_id, approval_id, provenance_agent, provenance_node, created_at, updated_at`

const findingChainStepCols = `id, chain_id, seq, finding_id, step_role, description, evidence_ref_json`

// ErrFindingChainNotCandidate is returned when CreateFindingChain is called
// with a non-candidate status. Verified/rejected chains must be created as
// candidates and transitioned through UpdateFindingChainStatus.
var ErrFindingChainNotCandidate = errors.New("finding chain must be created with candidate status")

func (s *Store) normalizeFindingChainForCreate(c domain.FindingChain) domain.FindingChain {
	if c.Status == "" {
		c.Status = domain.FindingChainStatusCandidate
	}
	if c.ChainSeverity == "" {
		c.ChainSeverity = domain.SeverityLow
	}
	if strings.TrimSpace(c.PrerequisitesJSON) == "" {
		c.PrerequisitesJSON = "[]"
	}
	if strings.TrimSpace(c.StepsJSON) == "" {
		c.StepsJSON = "[]"
	}
	if strings.TrimSpace(c.VerificationRecordJSON) == "" {
		c.VerificationRecordJSON = "{}"
	}
	now := s.nowUTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	} else {
		c.CreatedAt = c.CreatedAt.UTC()
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = c.CreatedAt
	} else {
		c.UpdatedAt = c.UpdatedAt.UTC()
	}
	return c
}

func scanFindingChain(sc scanner) (domain.FindingChain, error) {
	var c domain.FindingChain
	var status, chainSeverity, proposedSeverity, createdAt, updatedAt string
	if err := sc.Scan(&c.ID, &c.EngagementID, &c.RunID, &c.Title, &status, &chainSeverity,
		&proposedSeverity, &c.Summary, &c.PrerequisitesJSON, &c.StepsJSON, &c.Impact,
		&c.Remediation, &c.VerificationRecordJSON, &c.VerificationArtifactID,
		&c.ApprovalID, &c.ProvenanceAgent, &c.ProvenanceNode, &createdAt, &updatedAt); err != nil {
		return c, err
	}
	c.Status = status
	if !domain.ValidFindingChainStatus(c.Status) {
		return domain.FindingChain{}, fmt.Errorf("stored finding chain %s has invalid status %q", c.ID, status)
	}
	c.ChainSeverity = domain.Severity(chainSeverity)
	if !c.ChainSeverity.Valid() {
		return domain.FindingChain{}, fmt.Errorf("stored finding chain %s has invalid chain_severity %q", c.ID, chainSeverity)
	}
	c.ProposedSeverity = domain.Severity(proposedSeverity)
	if c.ProposedSeverity != "" && !c.ProposedSeverity.Valid() {
		return domain.FindingChain{}, fmt.Errorf("stored finding chain %s has invalid proposed_severity %q", c.ID, proposedSeverity)
	}
	c.CreatedAt = parseTime(createdAt)
	c.UpdatedAt = parseTime(updatedAt)
	return c, nil
}

func getFindingChainQ(ctx context.Context, q queryRower, id string) (*domain.FindingChain, error) {
	c, err := scanFindingChain(q.QueryRowContext(ctx, `SELECT `+findingChainCols+` FROM finding_chains WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) CreateFindingChain(ctx context.Context, c domain.FindingChain) error {
	c = s.normalizeFindingChainForCreate(c)
	if c.Status != domain.FindingChainStatusCandidate {
		if !domain.ValidFindingChainStatus(c.Status) {
			return fmt.Errorf("unknown finding chain status %q", c.Status)
		}
		return fmt.Errorf("%w: %w: finding chain %s must be created as candidate (got %s)",
			ErrConflict, ErrFindingChainNotCandidate, c.ID, c.Status)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO finding_chains (`+findingChainCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.EngagementID, c.RunID, c.Title, c.Status, string(c.ChainSeverity),
		string(c.ProposedSeverity), c.Summary, c.PrerequisitesJSON, c.StepsJSON,
		c.Impact, c.Remediation, c.VerificationRecordJSON, c.VerificationArtifactID,
		c.ApprovalID, c.ProvenanceAgent, c.ProvenanceNode,
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetFindingChain(ctx context.Context, id string) (*domain.FindingChain, error) {
	return getFindingChainQ(ctx, s.db, id)
}

func (s *Store) listFindingChains(ctx context.Context, where, arg string) ([]domain.FindingChain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingChainCols+` FROM finding_chains WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FindingChain{}
	for rows.Next() {
		c, err := scanFindingChain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListFindingChainsByRun(ctx context.Context, runID string) ([]domain.FindingChain, error) {
	return s.listFindingChains(ctx, "run_id=?", runID)
}

func (s *Store) ListFindingChainsByEngagement(ctx context.Context, engagementID string) ([]domain.FindingChain, error) {
	return s.listFindingChains(ctx, "engagement_id=?", engagementID)
}

func findingChainSeverityRank(sev domain.Severity) int {
	switch sev {
	case domain.SeverityInfo:
		return 0
	case domain.SeverityLow:
		return 1
	case domain.SeverityMedium:
		return 2
	case domain.SeverityHigh:
		return 3
	case domain.SeverityCritical:
		return 4
	}
	return -1
}

// UpdateFindingChainStatus updates status, chain_severity, verification record
// and verification artifact/approval references. Transitions are fail-closed:
// candidate may become verified or rejected, while verified and rejected are
// terminal (same-status idempotent updates are allowed). Effective values for
// omitted fields are taken from the stored chain; a verified chain requires a
// non-empty verification artifact ID, approval ID and JSON object verification
// record (never "{}") and its severity may not be downgraded. Explicit input
// overrides stored fields, while omitted/empty values preserve them so required
// verified fields can never be cleared. Provided engagement/run IDs must match
// the stored ownership. A missing row maps to ErrNotFound and an illegal
// transition/ownership mismatch maps to ErrConflict.
func (s *Store) UpdateFindingChainStatus(ctx context.Context, c domain.FindingChain) error {
	return s.updateFindingChainStatus(ctx, c, "")
}

// UpdateFindingChainStatusCAS is UpdateFindingChainStatus with an additional
// compare-and-swap guard on the stored status inside the BEGIN IMMEDIATE
// transaction. Concurrent candidate->verified/rejected transitions fail closed
// with ErrConflict instead of both succeeding.
func (s *Store) UpdateFindingChainStatusCAS(ctx context.Context, c domain.FindingChain, expectedStatus string) error {
	if !domain.ValidFindingChainStatus(expectedStatus) {
		return fmt.Errorf("unknown expected finding chain status %q", expectedStatus)
	}
	return s.updateFindingChainStatus(ctx, c, expectedStatus)
}

func (s *Store) updateFindingChainStatus(ctx context.Context, c domain.FindingChain, expectedStatus string) error {
	if err := validateNotifyStoreID("finding chain id", c.ID); err != nil {
		return err
	}
	if !domain.ValidFindingChainStatus(c.Status) {
		return fmt.Errorf("unknown finding chain status %q", c.Status)
	}
	if c.ChainSeverity != "" && !c.ChainSeverity.Valid() {
		return fmt.Errorf("unknown finding chain severity %q", c.ChainSeverity)
	}
	if c.EngagementID != "" {
		if err := validateNotifyStoreID("finding chain engagement_id", c.EngagementID); err != nil {
			return err
		}
	}
	if c.RunID != "" {
		if err := validateNotifyStoreID("finding chain run_id", c.RunID); err != nil {
			return err
		}
	}
	if c.VerificationArtifactID != "" {
		if err := validateNotifyStoreID("finding chain verification_artifact_id", c.VerificationArtifactID); err != nil {
			return err
		}
	}
	if c.ApprovalID != "" {
		if err := validateNotifyStoreID("finding chain approval_id", c.ApprovalID); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.VerificationRecordJSON) != "" {
		if err := validateFindingJSONColumn("finding chain verification_record_json", c.VerificationRecordJSON, "object"); err != nil {
			return err
		}
	}

	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := getFindingChainQ(ctx, conn, c.ID)
		if err != nil {
			return err
		}
		if c.EngagementID != "" && c.EngagementID != current.EngagementID {
			return fmt.Errorf("%w: finding chain %s engagement mismatch", ErrConflict, c.ID)
		}
		if c.RunID != "" && c.RunID != current.RunID {
			return fmt.Errorf("%w: finding chain %s run mismatch", ErrConflict, c.ID)
		}
		if expectedStatus != "" && current.Status != expectedStatus {
			return fmt.Errorf("%w: finding chain %s status is %s, expected %s",
				ErrConflict, c.ID, current.Status, expectedStatus)
		}
		if !domain.FindingChainStatusCanTransition(current.Status, c.Status) {
			return fmt.Errorf("%w: finding chain %s cannot transition from %s to %s",
				ErrConflict, c.ID, current.Status, c.Status)
		}

		severity := c.ChainSeverity
		if severity == "" {
			severity = current.ChainSeverity
		}
		if !severity.Valid() {
			return fmt.Errorf("unknown finding chain severity %q", severity)
		}
		record := c.VerificationRecordJSON
		if strings.TrimSpace(record) == "" {
			record = current.VerificationRecordJSON
		}
		artifact := c.VerificationArtifactID
		if strings.TrimSpace(artifact) == "" {
			artifact = current.VerificationArtifactID
		}
		approval := c.ApprovalID
		if strings.TrimSpace(approval) == "" {
			approval = current.ApprovalID
		}
		if c.Status == domain.FindingChainStatusVerified {
			if strings.TrimSpace(artifact) == "" {
				return fmt.Errorf("finding chain verification_artifact_id is required when verified")
			}
			if strings.TrimSpace(approval) == "" {
				return fmt.Errorf("finding chain approval_id is required when verified")
			}
			trimmedRecord := strings.TrimSpace(record)
			if trimmedRecord == "" || trimmedRecord == "{}" {
				return fmt.Errorf("finding chain verification_record_json is required when verified")
			}
			if err := validateFindingJSONColumn("finding chain verification_record_json", record, "object"); err != nil {
				return err
			}
			if current.Status == domain.FindingChainStatusVerified &&
				findingChainSeverityRank(severity) < findingChainSeverityRank(current.ChainSeverity) {
				return fmt.Errorf("%w: finding chain %s verified severity cannot be downgraded", ErrConflict, c.ID)
			}
		}
		updatedAt := c.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = s.nowUTC()
		} else {
			updatedAt = updatedAt.UTC()
		}
		res, err := conn.ExecContext(ctx, `UPDATE finding_chains SET status=?, chain_severity=?, verification_record_json=?, verification_artifact_id=?, approval_id=?, updated_at=? WHERE id=?`,
			c.Status, string(severity), record, artifact, approval, formatTime(updatedAt), c.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) AddFindingChainStep(ctx context.Context, step domain.FindingChainStep) error {
	if strings.TrimSpace(step.EvidenceRefJSON) == "" {
		step.EvidenceRefJSON = "[]"
	}
	if err := step.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO finding_chain_steps (`+findingChainStepCols+`) VALUES (?,?,?,?,?,?,?)`,
		step.ID, step.ChainID, step.Seq, step.FindingID, step.StepRole,
		step.Description, step.EvidenceRefJSON)
	return mapConstraintErr(err)
}

// ListFindingChainSteps returns steps ordered by seq then id.
func (s *Store) ListFindingChainSteps(ctx context.Context, chainID string) ([]domain.FindingChainStep, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingChainStepCols+` FROM finding_chain_steps WHERE chain_id=? ORDER BY seq, id`, chainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FindingChainStep{}
	for rows.Next() {
		var step domain.FindingChainStep
		if err := rows.Scan(&step.ID, &step.ChainID, &step.Seq, &step.FindingID,
			&step.StepRole, &step.Description, &step.EvidenceRefJSON); err != nil {
			return nil, err
		}
		out = append(out, step)
	}
	return out, rows.Err()
}

// ListFindingsByIDs returns canonical findings matching the provided IDs,
// deduplicating input IDs and ordering deterministically by created_at then id.
// Unknown and blank IDs are ignored.
func (s *Store) ListFindingsByIDs(ctx context.Context, ids []string) ([]domain.Finding, error) {
	seen := make(map[string]struct{}, len(ids))
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	out := []domain.Finding{}
	if len(unique) == 0 {
		return out, nil
	}
	if len(unique) > 1000 {
		return nil, fmt.Errorf("too many finding ids: %d", len(unique))
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(unique)), ",")
	args := make([]any, len(unique))
	for i, id := range unique {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingsCols+` FROM findings WHERE id IN (`+placeholders+`) ORDER BY created_at, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
