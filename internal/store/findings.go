package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// Canonical finding/evidence/PoC persistence (V2 U1 Task 9).
//
// The store normalizes documented defaults (candidate/standard/draft,
// untrusted trust, empty JSON columns) and timestamps before validating with
// the domain rules. Missing rows map to ErrNotFound and duplicate primary keys
// map to ErrConflict. All queries are parameterized.

const (
	findingsCols = `id, engagement_id, run_id, node_id, title, severity, vuln_class, status, cwe_ids_json, cve_ids_json, attack_technique_ids_json, affected_asset_ids_json, summary, impact, remediation, confidence, provenance_agent, provenance_node, verification_policy, verification_record_json, metadata_json, created_at, updated_at`

	evidenceCols = `id, engagement_id, run_id, finding_id, kind, title, artifact_id, sha256, provenance_json, trust, citation, created_at`

	pocCols = `id, finding_id, title, language, script_artifact_id, readme_artifact_id, entrypoint, args_json, expected_check_json, status, verification_hash, last_run_json, license_note, created_at, updated_at`

	pocRunCols = `id, poc_id, finding_id, run_id, invocation_id, mode, result, evidence_id, verification_hash, started_at, ended_at`
)

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type execContexter interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// pocVerificationHash is the canonical replay identity hash:
// sha256(pocID + scriptArtifactID + expectedCheckJSON). It is intentionally
// identical to verify.VerificationHash (cross-package test asserts equality).
func pocVerificationHash(pocID, scriptArtifactID, expectedCheckJSON string) string {
	sum := sha256.Sum256([]byte(pocID + scriptArtifactID + expectedCheckJSON))
	return hex.EncodeToString(sum[:])
}

func normalizeFinding(f domain.Finding) domain.Finding {
	if f.Status == "" {
		f.Status = domain.FindingStatusCandidate
	}
	f.VerificationPolicy = domain.EffectiveVerificationPolicy(f.VerificationPolicy)
	if strings.TrimSpace(f.CWEIDsJSON) == "" {
		f.CWEIDsJSON = "[]"
	}
	if strings.TrimSpace(f.CVEIDsJSON) == "" {
		f.CVEIDsJSON = "[]"
	}
	if strings.TrimSpace(f.AttackTechniqueIDsJSON) == "" {
		f.AttackTechniqueIDsJSON = "[]"
	}
	if strings.TrimSpace(f.AffectedAssetIDsJSON) == "" {
		f.AffectedAssetIDsJSON = "[]"
	}
	if strings.TrimSpace(f.VerificationRecordJSON) == "" {
		f.VerificationRecordJSON = "{}"
	}
	if strings.TrimSpace(f.MetadataJSON) == "" {
		f.MetadataJSON = "{}"
	}
	f.CreatedAt, f.UpdatedAt = normalizeCreatedUpdated(f.CreatedAt, f.UpdatedAt)
	return f
}

func normalizeEvidence(e domain.Evidence) domain.Evidence {
	if e.Trust == "" {
		e.Trust = domain.EvidenceTrustUntrusted
	}
	if strings.TrimSpace(e.ProvenanceJSON) == "" {
		e.ProvenanceJSON = "{}"
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	return e
}

func normalizePOCForCreate(p domain.POC) domain.POC {
	if p.Status == "" {
		p.Status = domain.POCStatusDraft
	}
	if strings.TrimSpace(p.ArgsJSON) == "" {
		p.ArgsJSON = "[]"
	}
	if strings.TrimSpace(p.ExpectedCheckJSON) == "" {
		p.ExpectedCheckJSON = "{}"
	}
	if strings.TrimSpace(p.LastRunJSON) == "" {
		p.LastRunJSON = "{}"
	}
	p.CreatedAt, p.UpdatedAt = normalizeCreatedUpdated(p.CreatedAt, p.UpdatedAt)
	return p
}

func normalizePOCForUpdate(p domain.POC) domain.POC {
	if p.Status == "" {
		p.Status = domain.POCStatusDraft
	}
	if strings.TrimSpace(p.ArgsJSON) == "" {
		p.ArgsJSON = "[]"
	}
	if strings.TrimSpace(p.ExpectedCheckJSON) == "" {
		p.ExpectedCheckJSON = "{}"
	}
	if strings.TrimSpace(p.LastRunJSON) == "" {
		p.LastRunJSON = "{}"
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Now().UTC()
	}
	return p
}

// --- Findings ---

func (s *Store) CreateFinding(ctx context.Context, f domain.Finding) error {
	f = normalizeFinding(f)
	if err := f.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO findings (`+findingsCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, f.EngagementID, f.RunID, f.NodeID, f.Title, string(f.Severity), f.VulnClass,
		string(f.Status), f.CWEIDsJSON, f.CVEIDsJSON, f.AttackTechniqueIDsJSON, f.AffectedAssetIDsJSON,
		f.Summary, f.Impact, f.Remediation, f.Confidence, f.ProvenanceAgent, f.ProvenanceNode,
		string(f.VerificationPolicy), f.VerificationRecordJSON, f.MetadataJSON,
		formatTime(f.CreatedAt), formatTime(f.UpdatedAt))
	return mapConstraintErr(err)
}

func scanFinding(sc scanner) (domain.Finding, error) {
	var f domain.Finding
	var severity, status, policy, createdAt, updatedAt string
	if err := sc.Scan(&f.ID, &f.EngagementID, &f.RunID, &f.NodeID, &f.Title, &severity, &f.VulnClass,
		&status, &f.CWEIDsJSON, &f.CVEIDsJSON, &f.AttackTechniqueIDsJSON, &f.AffectedAssetIDsJSON,
		&f.Summary, &f.Impact, &f.Remediation, &f.Confidence, &f.ProvenanceAgent, &f.ProvenanceNode,
		&policy, &f.VerificationRecordJSON, &f.MetadataJSON, &createdAt, &updatedAt); err != nil {
		return f, err
	}
	f.Severity = domain.Severity(severity)
	if !f.Severity.Valid() {
		return domain.Finding{}, fmt.Errorf("stored finding %s has invalid severity %q", f.ID, severity)
	}
	f.Status = domain.FindingStatus(status)
	if !f.Status.Valid() {
		return domain.Finding{}, fmt.Errorf("stored finding %s has invalid status %q", f.ID, status)
	}
	f.VerificationPolicy = domain.EffectiveVerificationPolicy(policy)
	if !domain.ValidVerificationPolicy(f.VerificationPolicy) {
		return domain.Finding{}, fmt.Errorf("stored finding %s has invalid verification_policy %q", f.ID, policy)
	}
	f.CreatedAt = parseTime(createdAt)
	f.UpdatedAt = parseTime(updatedAt)
	return f, nil
}

func getFindingQ(ctx context.Context, q queryRower, id string) (*domain.Finding, error) {
	f, err := scanFinding(q.QueryRowContext(ctx, `SELECT `+findingsCols+` FROM findings WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) GetFinding(ctx context.Context, id string) (*domain.Finding, error) {
	return getFindingQ(ctx, s.db, id)
}

// GetFindingTx loads a finding using an existing transaction connection.
func (s *Store) GetFindingTx(ctx context.Context, conn *sql.Conn, id string) (*domain.Finding, error) {
	return getFindingQ(ctx, conn, id)
}

func (s *Store) listFindings(ctx context.Context, where, arg string) ([]domain.Finding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingsCols+` FROM findings WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListFindingsByRun lists findings for a run ordered by created_at then id.
func (s *Store) ListFindingsByRun(ctx context.Context, runID string) ([]domain.Finding, error) {
	return s.listFindings(ctx, "run_id=?", runID)
}

// ListFindingsByEngagement lists findings for an engagement ordered by
// created_at then id.
func (s *Store) ListFindingsByEngagement(ctx context.Context, engagementID string) ([]domain.Finding, error) {
	return s.listFindings(ctx, "engagement_id=?", engagementID)
}

// UpdateFindingStatus updates a finding status. A rejected finding is
// terminal: transitioning out of rejected returns ErrConflict. Staying in the
// same non-rejected status updates updated_at (idempotent).
func (s *Store) UpdateFindingStatus(ctx context.Context, id string, status domain.FindingStatus) error {
	if !status.Valid() {
		return fmt.Errorf("unknown finding status %q", status)
	}
	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		current, err := s.GetFindingTx(ctx, conn, id)
		if err != nil {
			return err
		}
		if !current.Status.CanTransitionTo(status) && !(current.Status == status && status == domain.FindingStatusRejected) {
			return fmt.Errorf("%w: finding %s cannot transition from %s to %s", ErrConflict, id, current.Status, status)
		}
		return s.UpdateFindingStatusTx(ctx, conn, id, status, time.Now().UTC())
	})
}

// UpdateFindingStatusTx updates status/updated_at inside an existing
// transaction connection. Callers enforce lifecycle transitions.
func (s *Store) UpdateFindingStatusTx(ctx context.Context, conn *sql.Conn, id string, status domain.FindingStatus, updatedAt time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("unknown finding status %q", status)
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	res, err := conn.ExecContext(ctx, `UPDATE findings SET status=?, updated_at=? WHERE id=?`,
		string(status), formatTime(updatedAt), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateFindingRemediation updates the advisory remediation text on an
// existing finding after validating the full finding record. It is used by the
// U5 research verification/candidate-report path so the technical_writeup
// report includes the grounded fix suggestion.
func (s *Store) UpdateFindingRemediation(ctx context.Context, id, remediation string, updatedAt time.Time) error {
	finding, err := s.GetFinding(ctx, id)
	if err != nil {
		return err
	}
	finding.Remediation = remediation
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	finding.UpdatedAt = updatedAt
	if err := finding.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET remediation=?, updated_at=? WHERE id=?`,
		finding.Remediation, formatTime(updatedAt), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateFindingMetadata replaces findings.metadata_json after validating it is
// a bounded JSON object. Traffic evidence binding metadata (IDs, hashes and
// masked previews only) is persisted through this method; raw evidence is
// never placed in metadata.
func (s *Store) UpdateFindingMetadata(ctx context.Context, id, metadataJSON string, updatedAt time.Time) error {
	if strings.TrimSpace(metadataJSON) == "" {
		metadataJSON = "{}"
	}
	if err := validateFindingJSONColumn("metadata_json", metadataJSON, "object"); err != nil {
		return err
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET metadata_json=?, updated_at=? WHERE id=?`,
		metadataJSON, formatTime(updatedAt), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteFinding removes a finding row. It is used only to compensate a failed
// finding-creation flow (for example when traffic evidence binding fails)
// before any dependent evidence rows are attached; dependent pocs cascade and
// evidence.finding_id is set NULL by the schema. Callers must clean up any
// evidence rows they created first.
func (s *Store) DeleteFinding(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM findings WHERE id=?`, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateFindingVerificationTx updates status, verification_record_json and
// updated_at inside an existing transaction connection.
func (s *Store) UpdateFindingVerificationTx(ctx context.Context, conn *sql.Conn, id string, status domain.FindingStatus, verificationRecordJSON string, updatedAt time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("unknown finding status %q", status)
	}
	if strings.TrimSpace(verificationRecordJSON) == "" {
		verificationRecordJSON = "{}"
	}
	if err := validateFindingJSONColumn("verification_record_json", verificationRecordJSON, "object"); err != nil {
		return err
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	res, err := conn.ExecContext(ctx, `UPDATE findings SET status=?, verification_record_json=?, updated_at=? WHERE id=?`,
		string(status), verificationRecordJSON, formatTime(updatedAt), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func validateFindingJSONColumn(field, raw, want string) error {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 64*1024 {
		return fmt.Errorf("%s exceeds %d bytes", field, 64*1024)
	}
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return fmt.Errorf("%s is not valid JSON", field)
	}
	switch want {
	case "object":
		if trimmed[0] != '{' {
			return fmt.Errorf("%s must be a JSON object", field)
		}
	case "array":
		if trimmed[0] != '[' {
			return fmt.Errorf("%s must be a JSON array", field)
		}
	}
	return nil
}

// --- Finding retest outcomes (Lát 2) ---

const findingRetestOutcomeCols = `id, finding_id, run_id, engagement_id, outcome, at`

// CreateFindingRetestOutcome appends one retest outcome to the finding's
// append-only log. Duplicate ids map to ErrConflict; an unknown finding_id FK
// maps through mapConstraintErr.
func (s *Store) CreateFindingRetestOutcome(ctx context.Context, o domain.FindingRetestOutcome) error {
	if !o.Outcome.Valid() {
		return fmt.Errorf("unknown finding retest outcome %q", o.Outcome)
	}
	if o.At.IsZero() {
		o.At = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO finding_retest_outcomes (`+findingRetestOutcomeCols+`) VALUES (?,?,?,?,?,?)`,
		o.ID, o.FindingID, o.RunID, o.EngagementID, string(o.Outcome), formatTime(o.At))
	return mapConstraintErr(err)
}

func scanFindingRetestOutcome(sc scanner) (domain.FindingRetestOutcome, error) {
	var o domain.FindingRetestOutcome
	var outcome, at string
	if err := sc.Scan(&o.ID, &o.FindingID, &o.RunID, &o.EngagementID, &outcome, &at); err != nil {
		return o, err
	}
	o.Outcome = domain.RetestOutcome(outcome)
	if !o.Outcome.Valid() {
		return domain.FindingRetestOutcome{}, fmt.Errorf("stored finding retest outcome %s has invalid outcome %q", o.ID, outcome)
	}
	o.At = parseTime(at)
	return o, nil
}

// ListFindingRetestOutcomesByFinding lists a finding's retest outcomes ordered
// by at ascending (then id for determinism on equal timestamps).
func (s *Store) ListFindingRetestOutcomesByFinding(ctx context.Context, findingID string) ([]domain.FindingRetestOutcome, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingRetestOutcomeCols+` FROM finding_retest_outcomes WHERE finding_id=? ORDER BY at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.FindingRetestOutcome{}
	for rows.Next() {
		o, err := scanFindingRetestOutcome(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// --- Evidence ---

func (s *Store) CreateEvidence(ctx context.Context, e domain.Evidence) error {
	e = normalizeEvidence(e)
	if err := e.Validate(); err != nil {
		return err
	}
	var findingID any
	if e.FindingID != "" {
		findingID = e.FindingID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO evidence (`+evidenceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.EngagementID, e.RunID, findingID, string(e.Kind), e.Title, e.ArtifactID,
		e.SHA256, e.ProvenanceJSON, string(e.Trust), e.Citation, formatTime(e.CreatedAt))
	return mapConstraintErr(err)
}

func scanEvidence(sc scanner) (domain.Evidence, error) {
	var e domain.Evidence
	var findingID sql.NullString
	var kind, trust, createdAt string
	if err := sc.Scan(&e.ID, &e.EngagementID, &e.RunID, &findingID, &kind, &e.Title, &e.ArtifactID,
		&e.SHA256, &e.ProvenanceJSON, &trust, &e.Citation, &createdAt); err != nil {
		return e, err
	}
	if findingID.Valid {
		e.FindingID = findingID.String
	}
	e.Kind = domain.EvidenceKind(kind)
	if !e.Kind.Valid() {
		return domain.Evidence{}, fmt.Errorf("stored evidence %s has invalid kind %q", e.ID, kind)
	}
	e.Trust = domain.EvidenceTrust(trust)
	if !e.Trust.Valid() {
		return domain.Evidence{}, fmt.Errorf("stored evidence %s has invalid trust %q", e.ID, trust)
	}
	e.CreatedAt = parseTime(createdAt)
	return e, nil
}

func (s *Store) listEvidence(ctx context.Context, where, arg string) ([]domain.Evidence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+evidenceCols+` FROM evidence WHERE `+where+` ORDER BY created_at, id`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Evidence{}
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListEvidenceByFinding lists evidence linked to a finding.
func (s *Store) ListEvidenceByFinding(ctx context.Context, findingID string) ([]domain.Evidence, error) {
	return s.listEvidence(ctx, "finding_id=?", findingID)
}

// ListEvidenceByRun lists evidence recorded for a run.
func (s *Store) ListEvidenceByRun(ctx context.Context, runID string) ([]domain.Evidence, error) {
	return s.listEvidence(ctx, "run_id=?", runID)
}

// --- POCs ---

func (s *Store) CreatePOC(ctx context.Context, p domain.POC) error {
	p = normalizePOCForCreate(p)
	if err := p.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO pocs (`+pocCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.FindingID, p.Title, string(p.Language), p.ScriptArtifactID, p.ReadmeArtifactID,
		p.Entrypoint, p.ArgsJSON, p.ExpectedCheckJSON, string(p.Status), p.VerificationHash,
		p.LastRunJSON, p.LicenseNote, formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return mapConstraintErr(err)
}

func scanPOC(sc scanner) (domain.POC, error) {
	var p domain.POC
	var language, status, createdAt, updatedAt string
	if err := sc.Scan(&p.ID, &p.FindingID, &p.Title, &language, &p.ScriptArtifactID, &p.ReadmeArtifactID,
		&p.Entrypoint, &p.ArgsJSON, &p.ExpectedCheckJSON, &status, &p.VerificationHash,
		&p.LastRunJSON, &p.LicenseNote, &createdAt, &updatedAt); err != nil {
		return p, err
	}
	p.Language = domain.POCLanguage(language)
	if !p.Language.Valid() {
		return domain.POC{}, fmt.Errorf("stored poc %s has invalid language %q", p.ID, language)
	}
	p.Status = domain.POCStatus(status)
	if !p.Status.Valid() {
		return domain.POC{}, fmt.Errorf("stored poc %s has invalid status %q", p.ID, status)
	}
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func getPOCQ(ctx context.Context, q queryRower, id string) (*domain.POC, error) {
	p, err := scanPOC(q.QueryRowContext(ctx, `SELECT `+pocCols+` FROM pocs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) GetPOC(ctx context.Context, id string) (*domain.POC, error) {
	return getPOCQ(ctx, s.db, id)
}

// GetPOCTx loads a POC using an existing transaction connection.
func (s *Store) GetPOCTx(ctx context.Context, conn *sql.Conn, id string) (*domain.POC, error) {
	return getPOCQ(ctx, conn, id)
}

// ListPOCsByFinding lists POCs for a finding ordered by created_at then id.
func (s *Store) ListPOCsByFinding(ctx context.Context, findingID string) ([]domain.POC, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+pocCols+` FROM pocs WHERE finding_id=? ORDER BY created_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.POC{}
	for rows.Next() {
		p, err := scanPOC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func updatePOCWith(ctx context.Context, ex execContexter, p domain.POC) error {
	p = normalizePOCForUpdate(p)
	if err := p.Validate(); err != nil {
		return err
	}
	res, err := ex.ExecContext(ctx, `UPDATE pocs SET finding_id=?, title=?, language=?, script_artifact_id=?, readme_artifact_id=?, entrypoint=?, args_json=?, expected_check_json=?, status=?, verification_hash=?, last_run_json=?, license_note=?, updated_at=? WHERE id=?`,
		p.FindingID, p.Title, string(p.Language), p.ScriptArtifactID, p.ReadmeArtifactID,
		p.Entrypoint, p.ArgsJSON, p.ExpectedCheckJSON, string(p.Status), p.VerificationHash,
		p.LastRunJSON, p.LicenseNote, formatTime(p.UpdatedAt), p.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdatePOC replaces the mutable fields of an existing PoC.
func (s *Store) UpdatePOC(ctx context.Context, p domain.POC) error {
	return updatePOCWith(ctx, s.db, p)
}

// UpdatePOCTx replaces the mutable fields of an existing PoC using an
// existing transaction connection.
func (s *Store) UpdatePOCTx(ctx context.Context, conn *sql.Conn, p domain.POC) error {
	return updatePOCWith(ctx, conn, p)
}

// --- POC runs ---

func scanPOCRun(sc scanner) (domain.POCRun, error) {
	var r domain.POCRun
	var mode, result, startedAt, endedAt string
	if err := sc.Scan(&r.ID, &r.POCID, &r.FindingID, &r.RunID, &r.InvocationID,
		&mode, &result, &r.EvidenceID, &r.VerificationHash, &startedAt, &endedAt); err != nil {
		return r, err
	}
	r.Mode = domain.POCRunMode(mode)
	if !r.Mode.Valid() {
		return domain.POCRun{}, fmt.Errorf("stored poc run %s has invalid mode %q", r.ID, mode)
	}
	r.Result = domain.POCRunResult(result)
	if !r.Result.Valid() {
		return domain.POCRun{}, fmt.Errorf("stored poc run %s has invalid result %q", r.ID, result)
	}
	r.StartedAt = parseOptionalTime(startedAt)
	r.EndedAt = parseOptionalTime(endedAt)
	return r, nil
}

func insertPOCRun(ctx context.Context, ex execContexter, run domain.POCRun) error {
	_, err := ex.ExecContext(ctx, `INSERT INTO poc_runs (`+pocRunCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		run.ID, run.POCID, run.FindingID, run.RunID, run.InvocationID,
		string(run.Mode), string(run.Result), run.EvidenceID, run.VerificationHash,
		formatOptionalTime(run.StartedAt), formatOptionalTime(run.EndedAt))
	return mapConstraintErr(err)
}

// preparePOCRun validates the run against its POC row and fills the canonical
// replay identity hash. The run's finding must match the POC's finding.
func preparePOCRun(ctx context.Context, q queryRower, run domain.POCRun) (domain.POCRun, error) {
	poc, err := getPOCQ(ctx, q, run.POCID)
	if err != nil {
		return domain.POCRun{}, err
	}
	if run.FindingID != poc.FindingID {
		return domain.POCRun{}, fmt.Errorf("poc run finding_id %s does not match poc finding_id %s", run.FindingID, poc.FindingID)
	}
	run.VerificationHash = pocVerificationHash(poc.ID, poc.ScriptArtifactID, poc.ExpectedCheckJSON)
	if err := run.Validate(); err != nil {
		return domain.POCRun{}, err
	}
	return run, nil
}

// CreatePOCRun inserts a replay run. The canonical verification_hash is always
// derived from the POC row at insert time, and the run's finding_id must match
// the POC's finding_id.
func (s *Store) CreatePOCRun(ctx context.Context, run domain.POCRun) error {
	prepared, err := preparePOCRun(ctx, s.db, run)
	if err != nil {
		return err
	}
	return insertPOCRun(ctx, s.db, prepared)
}

// CreatePOCRunTx inserts a replay run on an existing transaction connection
// and returns the run with its canonical verification_hash populated.
func (s *Store) CreatePOCRunTx(ctx context.Context, conn *sql.Conn, run domain.POCRun) (domain.POCRun, error) {
	prepared, err := preparePOCRun(ctx, conn, run)
	if err != nil {
		return domain.POCRun{}, err
	}
	if err := insertPOCRun(ctx, conn, prepared); err != nil {
		return domain.POCRun{}, err
	}
	return prepared, nil
}

// GetPOCRun returns a single replay run.
func (s *Store) GetPOCRun(ctx context.Context, id string) (*domain.POCRun, error) {
	r, err := scanPOCRun(s.db.QueryRowContext(ctx, `SELECT `+pocRunCols+` FROM poc_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListPOCRunByFinding lists replay runs for a finding ordered by started_at
// then id.
func (s *Store) ListPOCRunByFinding(ctx context.Context, findingID string) ([]domain.POCRun, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+pocRunCols+` FROM poc_runs WHERE finding_id=? ORDER BY started_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.POCRun{}
	for rows.Next() {
		r, err := scanPOCRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListPOCRunByFindingTx lists replay runs for a finding using an existing
// transaction connection so verification can atomically validate and consume
// matching runs without racing concurrent writers.
func (s *Store) ListPOCRunByFindingTx(ctx context.Context, conn *sql.Conn, findingID string) ([]domain.POCRun, error) {
	rows, err := conn.QueryContext(ctx, `SELECT `+pocRunCols+` FROM poc_runs WHERE finding_id=? ORDER BY started_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.POCRun{}
	for rows.Next() {
		r, err := scanPOCRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountMatchingLabReplicaPasses counts passing lab_replica poc_runs that match
// the canonical replay identity (poc id + script artifact id + expected check
// JSON). An optional engagement ID further restricts the count to that
// engagement; runs whose finding does not match the POC's finding never count.
func (s *Store) CountMatchingLabReplicaPasses(ctx context.Context, pocID, scriptArtifactID, expectedCheckJSON string, engagementIDs ...string) (int, error) {
	return countMatchingLabReplicaPassesQ(ctx, s.db, pocID, scriptArtifactID, expectedCheckJSON, engagementIDs...)
}

// CountMatchingLabReplicaPassesTx counts matching passes using an existing
// transaction connection so it observes uncommitted runs in the same tx.
func (s *Store) CountMatchingLabReplicaPassesTx(ctx context.Context, conn *sql.Conn, pocID, scriptArtifactID, expectedCheckJSON string, engagementIDs ...string) (int, error) {
	return countMatchingLabReplicaPassesQ(ctx, conn, pocID, scriptArtifactID, expectedCheckJSON, engagementIDs...)
}

func countMatchingLabReplicaPassesQ(ctx context.Context, q queryRower, pocID, scriptArtifactID, expectedCheckJSON string, engagementIDs ...string) (int, error) {
	hash := pocVerificationHash(pocID, scriptArtifactID, expectedCheckJSON)
	query := `SELECT COUNT(*)
		FROM poc_runs r
		JOIN pocs p ON p.id = r.poc_id
		JOIN findings f ON f.id = r.finding_id
		WHERE r.poc_id = ?
		  AND p.finding_id = r.finding_id
		  AND r.mode = 'lab_replica'
		  AND r.result = 'pass'
		  AND r.verification_hash = ?
		  AND r.verification_hash <> ''`
	args := []any{pocID, hash}
	if len(engagementIDs) > 0 && strings.TrimSpace(engagementIDs[0]) != "" {
		query += ` AND f.engagement_id = ?`
		args = append(args, engagementIDs[0])
	}
	var count int
	if err := q.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// --- Immediate transaction and event helpers for verification services ---

// WithImmediateTx runs fn inside a BEGIN IMMEDIATE SQLite transaction on a
// dedicated connection, committing on nil and rolling back on error. Immediate
// acquisition serializes writers across connections and processes.
func (s *Store) WithImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	if s == nil || s.db == nil {
		return errors.New("store: not initialized")
	}
	if ctx == nil {
		return errors.New("store: context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store tx: acquire conn: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("store tx: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("store tx: commit: %w", err)
	}
	committed = true
	return nil
}

// AppendEventTx appends an event on conn continuing the global hash chain.
// Callers must hold an immediate write transaction so the chain stays linear
// with Store.AppendEvent.
func (s *Store) AppendEventTx(ctx context.Context, conn *sql.Conn, ev domain.Event) (domain.Event, error) {
	ev.PayloadJSON = s.redactJSONDocument(ev.PayloadJSON)
	prevHash, err := readLastEventHash(ctx, conn)
	if err != nil {
		return domain.Event{}, err
	}
	return s.insertEventTx(ctx, conn, ev, prevHash)
}
