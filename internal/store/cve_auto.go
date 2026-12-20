package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
)

// CVE auto-research/verification persistence (D1b Task 1). All SQL is
// parameterized; timestamps are UTC in the shared store layout; duplicate
// constraints map to ErrConflict and missing rows to ErrNotFound.

const (
	autoVerifySettingsCols = `id, enabled, auto_promote, research_provider_profile_id, research_model,
	verifier_provider_profile_id, verifier_model, research_prompt_version, verify_prompt_version,
	max_output_tokens, token_budget_per_run, max_backlog, batch_size, max_attempts,
	min_verifier_confidence, min_verifier_score, max_unsupported_claims, max_contradictions,
	verifier_independence_required, evidence_ttl_hours, paused, last_run_at, updated_at, updated_by`

	autoEvidenceCols = `id, cve_id, source_key, url, url_hash, title, media_type, artifact_id,
	raw_sha256, text_sha256, text_bytes, truncated, stale, http_status, license_note,
	warnings_json, provenance_json, fetched_at, expires_at, created_at, updated_at`

	researchRunCols = `id, batch_id, cve_id, trigger, status, requested_by,
	research_provider_profile_id, research_model, research_prompt_version,
	research_schema_version, prompt_sha256, skill_hashes_json, evidence_manifest_hash,
	evidence_ids_json, doc_id, doc_version, doc_content_hash, claims_json, warnings_json,
	usage_record_ids_json, tokens_input, tokens_output, attempts, error, started_at,
	completed_at, created_at, updated_at`

	verificationCols = `id, cve_id, research_run_id, doc_id, doc_version, doc_content_hash,
	evidence_manifest_hash, verifier_provider_profile_id, verifier_model,
	verifier_prompt_version, verifier_schema_version, prompt_sha256, skill_hashes_json,
	independence, verdict, gate_passed, gate_policy_version, gate_config_hash,
	gate_reasons_json, verifier_confidence, verifier_score, claims_total, claims_supported,
	claims_unsupported, claims_contradicted, claims_unclear, verdict_json, promoted,
	promotion_error, promoted_at, usage_record_ids_json, tokens_input, tokens_output,
	attempts, warnings_json, error, created_at, updated_at, completed_at`

	autoVerifyStateCols = `cve_id, stage, attempts, next_retry_at, last_error,
	last_research_run_id, last_verification_id, doc_id, doc_version, doc_content_hash,
	evidence_manifest_hash, warning_codes_json, warning_count, last_attempted_at,
	created_at, updated_at`

	autoListDefaultLimit = 20
	autoListMaxLimit     = 50
	autoListMaxOffset    = 10000

	autoDeleteExpiredDefault = 100
	autoDeleteExpiredMax     = 1000

	autoCandidateDefaultLimit = 50
	autoCandidateMaxLimit     = 500

	autoStoreMaxModelLen = 200
	autoStoreMaxErrorLen = 2048
)

func autoPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func autoPage(limit, offset int) (int, int, error) {
	if limit <= 0 {
		limit = autoListDefaultLimit
	}
	if limit > autoListMaxLimit {
		limit = autoListMaxLimit
	}
	if offset < 0 {
		return 0, 0, fmt.Errorf("pagination offset must be non-negative")
	}
	if offset > autoListMaxOffset {
		offset = autoListMaxOffset
	}
	return limit, offset, nil
}

func validateAutoStoreText(field, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range v {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

// --- Auto-verify settings ---

func scanAutoVerifySettings(sc scanner) (domain.AutoVerifySettings, error) {
	var s domain.AutoVerifySettings
	var enabled, autoPromote, paused int
	var independence, lastRun, updated string
	if err := sc.Scan(&s.ID, &enabled, &autoPromote, &s.ResearchProviderProfileID,
		&s.ResearchModel, &s.VerifierProviderProfileID, &s.VerifierModel,
		&s.ResearchPromptVersion, &s.VerifyPromptVersion, &s.MaxOutputTokens,
		&s.TokenBudgetPerRun, &s.MaxBacklog, &s.BatchSize, &s.MaxAttempts,
		&s.MinVerifierConfidence, &s.MinVerifierScore, &s.MaxUnsupportedClaims,
		&s.MaxContradictions, &independence, &s.EvidenceTTLHours, &paused, &lastRun,
		&updated, &s.UpdatedBy); err != nil {
		return s, err
	}
	s.Enabled = enabled != 0
	s.AutoPromote = autoPromote != 0
	s.Paused = paused != 0
	s.VerifierIndependenceRequired = domain.VerifierIndependencePolicy(independence)
	s.LastRunAt = parseTime(lastRun)
	s.UpdatedAt = parseTime(updated)
	return s, nil
}

// GetAutoVerifySettings returns the singleton row normalized with documented
// defaults; a missing row also returns defaults.
func (s *Store) GetAutoVerifySettings(ctx context.Context) (*domain.AutoVerifySettings, error) {
	row, err := scanAutoVerifySettings(s.db.QueryRowContext(ctx,
		`SELECT `+autoVerifySettingsCols+` FROM cve_auto_verify_settings WHERE id=1`))
	if errors.Is(err, sql.ErrNoRows) {
		def := domain.DefaultAutoVerifySettings()
		return &def, nil
	}
	if err != nil {
		return nil, err
	}
	normalized := domain.NormalizeAutoVerifySettings(row)
	return &normalized, nil
}

// UpsertAutoVerifySettings writes editable settings. Paused and last_run_at are
// runtime state preserved by editable upserts; use SetAutoVerifyPaused and
// UpdateAutoVerifyLastRun for those.
func (s *Store) UpsertAutoVerifySettings(ctx context.Context, settings domain.AutoVerifySettings) error {
	settings = domain.NormalizeAutoVerifySettings(settings)
	settings.ID = 1
	if strings.TrimSpace(settings.UpdatedBy) == "" {
		settings.UpdatedBy = "operator"
	}
	if settings.UpdatedAt.IsZero() {
		settings.UpdatedAt = s.nowUTC()
	} else {
		settings.UpdatedAt = settings.UpdatedAt.UTC()
	}
	if !settings.LastRunAt.IsZero() {
		settings.LastRunAt = settings.LastRunAt.UTC()
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_auto_verify_settings
		(id, enabled, auto_promote, research_provider_profile_id, research_model,
		 verifier_provider_profile_id, verifier_model, research_prompt_version,
		 verify_prompt_version, max_output_tokens, token_budget_per_run, max_backlog,
		 batch_size, max_attempts, min_verifier_confidence, min_verifier_score,
		 max_unsupported_claims, max_contradictions, verifier_independence_required,
		 evidence_ttl_hours, last_run_at, updated_at, updated_by)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			enabled=excluded.enabled, auto_promote=excluded.auto_promote,
			research_provider_profile_id=excluded.research_provider_profile_id,
			research_model=excluded.research_model,
			verifier_provider_profile_id=excluded.verifier_provider_profile_id,
			verifier_model=excluded.verifier_model,
			research_prompt_version=excluded.research_prompt_version,
			verify_prompt_version=excluded.verify_prompt_version,
			max_output_tokens=excluded.max_output_tokens,
			token_budget_per_run=excluded.token_budget_per_run,
			max_backlog=excluded.max_backlog, batch_size=excluded.batch_size,
			max_attempts=excluded.max_attempts,
			min_verifier_confidence=excluded.min_verifier_confidence,
			min_verifier_score=excluded.min_verifier_score,
			max_unsupported_claims=excluded.max_unsupported_claims,
			max_contradictions=excluded.max_contradictions,
			verifier_independence_required=excluded.verifier_independence_required,
			evidence_ttl_hours=excluded.evidence_ttl_hours,
			last_run_at=CASE WHEN excluded.last_run_at<>'' THEN excluded.last_run_at ELSE last_run_at END,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		settings.ID, boolInt(settings.Enabled), boolInt(settings.AutoPromote),
		settings.ResearchProviderProfileID, settings.ResearchModel,
		settings.VerifierProviderProfileID, settings.VerifierModel,
		settings.ResearchPromptVersion, settings.VerifyPromptVersion,
		settings.MaxOutputTokens, settings.TokenBudgetPerRun, settings.MaxBacklog,
		settings.BatchSize, settings.MaxAttempts, settings.MinVerifierConfidence,
		settings.MinVerifierScore, settings.MaxUnsupportedClaims, settings.MaxContradictions,
		string(settings.VerifierIndependenceRequired), settings.EvidenceTTLHours,
		formatOptionalTime(settings.LastRunAt), formatTime(settings.UpdatedAt),
		settings.UpdatedBy)
	return mapConstraintErr(err)
}

// SetAutoVerifyPaused updates only the pause flag and metadata.
func (s *Store) SetAutoVerifyPaused(ctx context.Context, paused bool, updatedAt time.Time, updatedBy string) error {
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	} else {
		updatedAt = updatedAt.UTC()
	}
	if strings.TrimSpace(updatedBy) == "" {
		updatedBy = "operator"
	}
	if err := validateAutoStoreText("auto verify settings updated_by", updatedBy, autoStoreMaxModelLen); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_auto_verify_settings (id, paused, updated_at, updated_by)
		VALUES (1,?,?,?)
		ON CONFLICT(id) DO UPDATE SET paused=excluded.paused,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		boolInt(paused), formatTime(updatedAt), updatedBy)
	return mapConstraintErr(err)
}

// UpdateAutoVerifyLastRun records the token-budget anchor.
func (s *Store) UpdateAutoVerifyLastRun(ctx context.Context, at time.Time) error {
	if at.IsZero() {
		return fmt.Errorf("auto verify settings last_run_at is required")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE cve_auto_verify_settings SET last_run_at=? WHERE id=1`,
		formatTime(at))
	return mapConstraintErr(err)
}

// --- Auto evidence ---

func normalizeAutoEvidence(ev domain.AutoEvidence, now time.Time) domain.AutoEvidence {
	ev.CVEID = normalizeCVEID(ev.CVEID)
	ev.WarningsJSON = defaultJSON(ev.WarningsJSON, "[]")
	ev.ProvenanceJSON = defaultJSON(ev.ProvenanceJSON, "{}")
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = now
	} else {
		ev.CreatedAt = ev.CreatedAt.UTC()
	}
	if ev.UpdatedAt.IsZero() {
		ev.UpdatedAt = now
	} else {
		ev.UpdatedAt = ev.UpdatedAt.UTC()
	}
	if !ev.FetchedAt.IsZero() {
		ev.FetchedAt = ev.FetchedAt.UTC()
	}
	if !ev.ExpiresAt.IsZero() {
		ev.ExpiresAt = ev.ExpiresAt.UTC()
	}
	return ev
}

func scanAutoEvidence(sc scanner) (domain.AutoEvidence, error) {
	var e domain.AutoEvidence
	var truncated, stale int
	var fetched, expires, created, updated string
	if err := sc.Scan(&e.ID, &e.CVEID, &e.SourceKey, &e.URL, &e.URLHash, &e.Title,
		&e.MediaType, &e.ArtifactID, &e.RawSHA256, &e.TextSHA256, &e.TextBytes,
		&truncated, &stale, &e.HTTPStatus, &e.LicenseNote, &e.WarningsJSON,
		&e.ProvenanceJSON, &fetched, &expires, &created, &updated); err != nil {
		return e, err
	}
	e.Truncated = truncated != 0
	e.Stale = stale != 0
	e.FetchedAt = parseTime(fetched)
	e.ExpiresAt = parseTime(expires)
	e.CreatedAt = parseTime(created)
	e.UpdatedAt = parseTime(updated)
	return e, nil
}

// UpsertAutoEvidence inserts or updates metadata keyed by (cve_id, url_hash),
// preserving the existing evidence ID and created_at on conflict.
func (s *Store) UpsertAutoEvidence(ctx context.Context, ev domain.AutoEvidence) error {
	ev = normalizeAutoEvidence(ev, s.nowUTC())
	if err := ev.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_auto_evidence (`+autoEvidenceCols+`)
		VALUES (`+autoPlaceholders(21)+`)
		ON CONFLICT(cve_id, url_hash) DO UPDATE SET
			source_key=excluded.source_key, url=excluded.url, title=excluded.title,
			media_type=excluded.media_type, artifact_id=excluded.artifact_id,
			raw_sha256=excluded.raw_sha256, text_sha256=excluded.text_sha256,
			text_bytes=excluded.text_bytes, truncated=excluded.truncated,
			stale=excluded.stale, http_status=excluded.http_status,
			license_note=excluded.license_note, warnings_json=excluded.warnings_json,
			provenance_json=excluded.provenance_json, fetched_at=excluded.fetched_at,
			expires_at=excluded.expires_at, updated_at=excluded.updated_at`,
		ev.ID, ev.CVEID, ev.SourceKey, ev.URL, ev.URLHash, ev.Title, ev.MediaType,
		ev.ArtifactID, ev.RawSHA256, ev.TextSHA256, ev.TextBytes, boolInt(ev.Truncated),
		boolInt(ev.Stale), ev.HTTPStatus, ev.LicenseNote, ev.WarningsJSON,
		ev.ProvenanceJSON, formatOptionalTime(ev.FetchedAt), formatOptionalTime(ev.ExpiresAt),
		formatTime(ev.CreatedAt), formatTime(ev.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetAutoEvidenceByURLHash(ctx context.Context, cveID, urlHash string) (*domain.AutoEvidence, error) {
	ev, err := scanAutoEvidence(s.db.QueryRowContext(ctx,
		`SELECT `+autoEvidenceCols+` FROM cve_auto_evidence WHERE cve_id=? AND url_hash=?`,
		normalizeCVEID(cveID), urlHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *Store) ListAutoEvidenceByCVE(ctx context.Context, cveID string) ([]domain.AutoEvidence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+autoEvidenceCols+`
		FROM cve_auto_evidence WHERE cve_id=? ORDER BY created_at, id`, normalizeCVEID(cveID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AutoEvidence{}
	for rows.Next() {
		ev, err := scanAutoEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// DeleteExpiredAutoEvidence deletes up to limit expired evidence rows and then
// removes unreferenced artifact metadata for the deleted rows' artifacts.
func (s *Store) DeleteExpiredAutoEvidence(ctx context.Context, now time.Time, limit int) (int, error) {
	if now.IsZero() {
		return 0, fmt.Errorf("auto evidence cleanup time is required")
	}
	if limit <= 0 {
		limit = autoDeleteExpiredDefault
	}
	if limit > autoDeleteExpiredMax {
		limit = autoDeleteExpiredMax
	}
	deleted := 0
	artifacts := []string{}
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		rows, err := conn.QueryContext(ctx, `SELECT id, artifact_id FROM cve_auto_evidence
			WHERE expires_at<>'' AND expires_at<=? ORDER BY expires_at, id LIMIT ?`,
			formatTime(now), limit)
		if err != nil {
			return err
		}
		ids := []string{}
		seenArtifacts := map[string]bool{}
		for rows.Next() {
			var id, artifactID string
			if err := rows.Scan(&id, &artifactID); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			if artifactID != "" && !seenArtifacts[artifactID] {
				seenArtifacts[artifactID] = true
				artifacts = append(artifacts, artifactID)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := conn.ExecContext(ctx, `DELETE FROM cve_auto_evidence WHERE id=?`, id); err != nil {
				return mapConstraintErr(err)
			}
		}
		deleted = len(ids)
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, artifactID := range artifacts {
		var remaining int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_auto_evidence WHERE artifact_id=?`,
			artifactID).Scan(&remaining); err != nil {
			return deleted, err
		}
		if remaining > 0 {
			continue
		}
		if _, err := s.DeleteArtifactIfUnreferenced(ctx, artifactID); err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

// --- Research runs ---

func normalizeResearchRun(r domain.ResearchRun, now time.Time) domain.ResearchRun {
	if r.ID == "" {
		r.ID = "cres_" + uuid.NewString()
	}
	r.CVEID = normalizeCVEID(r.CVEID)
	if r.Trigger == "" {
		r.Trigger = domain.DistillTriggerManual
	}
	if r.Status == "" {
		r.Status = domain.ResearchRunQueued
	}
	if strings.TrimSpace(r.RequestedBy) == "" {
		r.RequestedBy = "operator"
	}
	r.SkillHashesJSON = defaultJSON(r.SkillHashesJSON, "[]")
	r.EvidenceIDsJSON = defaultJSON(r.EvidenceIDsJSON, "[]")
	r.ClaimsJSON = defaultJSON(r.ClaimsJSON, "[]")
	r.WarningsJSON = defaultJSON(r.WarningsJSON, "[]")
	r.UsageRecordIDsJSON = defaultJSON(r.UsageRecordIDsJSON, "[]")
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	} else {
		r.CreatedAt = r.CreatedAt.UTC()
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	} else {
		r.UpdatedAt = r.UpdatedAt.UTC()
	}
	if !r.StartedAt.IsZero() {
		r.StartedAt = r.StartedAt.UTC()
	}
	if !r.CompletedAt.IsZero() {
		r.CompletedAt = r.CompletedAt.UTC()
	}
	return r
}

func scanResearchRun(sc scanner) (domain.ResearchRun, error) {
	var r domain.ResearchRun
	var trigger, status, started, completed, created, updated string
	if err := sc.Scan(&r.ID, &r.BatchID, &r.CVEID, &trigger, &status, &r.RequestedBy,
		&r.ResearchProviderProfileID, &r.ResearchModel, &r.ResearchPromptVersion,
		&r.ResearchSchemaVersion, &r.PromptSHA256, &r.SkillHashesJSON,
		&r.EvidenceManifestHash, &r.EvidenceIDsJSON, &r.DocID, &r.DocVersion,
		&r.DocContentHash, &r.ClaimsJSON, &r.WarningsJSON, &r.UsageRecordIDsJSON,
		&r.TokensInput, &r.TokensOutput, &r.Attempts, &r.Error, &started, &completed,
		&created, &updated); err != nil {
		return r, err
	}
	r.Trigger = domain.DistillTrigger(trigger)
	if !r.Trigger.Valid() {
		return domain.ResearchRun{}, fmt.Errorf("stored research run %s has invalid trigger %q", r.ID, trigger)
	}
	r.Status = domain.ResearchRunStatus(status)
	if !r.Status.Valid() {
		return domain.ResearchRun{}, fmt.Errorf("stored research run %s has invalid status %q", r.ID, status)
	}
	r.StartedAt = parseTime(started)
	r.CompletedAt = parseTime(completed)
	r.CreatedAt = parseTime(created)
	r.UpdatedAt = parseTime(updated)
	return r, nil
}

func (s *Store) CreateResearchRun(ctx context.Context, run domain.ResearchRun) error {
	run = normalizeResearchRun(run, s.nowUTC())
	if err := run.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_research_runs (`+researchRunCols+`)
		VALUES (`+autoPlaceholders(28)+`)`,
		run.ID, run.BatchID, run.CVEID, string(run.Trigger), string(run.Status),
		run.RequestedBy, run.ResearchProviderProfileID, run.ResearchModel,
		run.ResearchPromptVersion, run.ResearchSchemaVersion, run.PromptSHA256,
		run.SkillHashesJSON, run.EvidenceManifestHash, run.EvidenceIDsJSON, run.DocID,
		run.DocVersion, run.DocContentHash, run.ClaimsJSON, run.WarningsJSON,
		run.UsageRecordIDsJSON, run.TokensInput, run.TokensOutput, run.Attempts, run.Error,
		formatOptionalTime(run.StartedAt), formatOptionalTime(run.CompletedAt),
		formatTime(run.CreatedAt), formatTime(run.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) UpdateResearchRun(ctx context.Context, run domain.ResearchRun) error {
	if run.CreatedAt.IsZero() {
		var created string
		err := s.db.QueryRowContext(ctx, `SELECT created_at FROM cve_research_runs WHERE id=?`, run.ID).Scan(&created)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		run.CreatedAt = parseTime(created)
	}
	run = normalizeResearchRun(run, s.nowUTC())
	if err := run.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cve_research_runs SET
		batch_id=?, cve_id=?, trigger=?, status=?, requested_by=?,
		research_provider_profile_id=?, research_model=?, research_prompt_version=?,
		research_schema_version=?, prompt_sha256=?, skill_hashes_json=?,
		evidence_manifest_hash=?, evidence_ids_json=?, doc_id=?, doc_version=?,
		doc_content_hash=?, claims_json=?, warnings_json=?, usage_record_ids_json=?,
		tokens_input=?, tokens_output=?, attempts=?, error=?, started_at=?,
		completed_at=?, created_at=?, updated_at=? WHERE id=?`,
		run.BatchID, run.CVEID, string(run.Trigger), string(run.Status), run.RequestedBy,
		run.ResearchProviderProfileID, run.ResearchModel, run.ResearchPromptVersion,
		run.ResearchSchemaVersion, run.PromptSHA256, run.SkillHashesJSON,
		run.EvidenceManifestHash, run.EvidenceIDsJSON, run.DocID, run.DocVersion,
		run.DocContentHash, run.ClaimsJSON, run.WarningsJSON, run.UsageRecordIDsJSON,
		run.TokensInput, run.TokensOutput, run.Attempts, run.Error,
		formatOptionalTime(run.StartedAt), formatOptionalTime(run.CompletedAt),
		formatTime(run.CreatedAt), formatTime(run.UpdatedAt), run.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetResearchRun(ctx context.Context, id string) (*domain.ResearchRun, error) {
	run, err := scanResearchRun(s.db.QueryRowContext(ctx,
		`SELECT `+researchRunCols+` FROM cve_research_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &run, nil
}

func (s *Store) ListResearchRuns(ctx context.Context, batchID, cveID, status string, limit, offset int) ([]domain.ResearchRun, int, error) {
	limit, offset, err := autoPage(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	where := []string{"1=1"}
	args := []any{}
	if batchID != "" {
		where = append(where, "batch_id=?")
		args = append(args, batchID)
	}
	if cveID != "" {
		where = append(where, "cve_id=?")
		args = append(args, normalizeCVEID(cveID))
	}
	if status != "" {
		st := domain.ResearchRunStatus(status)
		if !st.Valid() {
			return nil, 0, fmt.Errorf("invalid research run status filter %q", status)
		}
		where = append(where, "status=?")
		args = append(args, status)
	}
	clause := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_research_runs WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+researchRunCols+` FROM cve_research_runs
		WHERE `+clause+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.ResearchRun{}
	for rows.Next() {
		run, err := scanResearchRun(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, run)
	}
	return out, total, rows.Err()
}

// --- Verifications ---

func normalizeVerification(v domain.Verification, now time.Time) domain.Verification {
	if v.ID == "" {
		v.ID = "ver_" + uuid.NewString()
	}
	v.CVEID = normalizeCVEID(v.CVEID)
	if v.Verdict == "" {
		v.Verdict = domain.VerificationVerdictInconclusive
	}
	v.SkillHashesJSON = defaultJSON(v.SkillHashesJSON, "[]")
	v.GateReasonsJSON = defaultJSON(v.GateReasonsJSON, "[]")
	v.VerdictJSON = defaultJSON(v.VerdictJSON, "{}")
	v.UsageRecordIDsJSON = defaultJSON(v.UsageRecordIDsJSON, "[]")
	v.WarningsJSON = defaultJSON(v.WarningsJSON, "[]")
	if v.CreatedAt.IsZero() {
		v.CreatedAt = now
	} else {
		v.CreatedAt = v.CreatedAt.UTC()
	}
	if v.UpdatedAt.IsZero() {
		v.UpdatedAt = now
	} else {
		v.UpdatedAt = v.UpdatedAt.UTC()
	}
	if !v.CompletedAt.IsZero() {
		v.CompletedAt = v.CompletedAt.UTC()
	}
	if !v.PromotedAt.IsZero() {
		v.PromotedAt = v.PromotedAt.UTC()
	}
	return v
}

func scanVerification(sc scanner) (domain.Verification, error) {
	var v domain.Verification
	var independence, verdict string
	var gatePassed, promoted int
	var promotedAt, created, updated, completed string
	if err := sc.Scan(&v.ID, &v.CVEID, &v.ResearchRunID, &v.DocID, &v.DocVersion,
		&v.DocContentHash, &v.EvidenceManifestHash, &v.VerifierProviderProfileID,
		&v.VerifierModel, &v.VerifierPromptVersion, &v.VerifierSchemaVersion,
		&v.PromptSHA256, &v.SkillHashesJSON, &independence, &verdict, &gatePassed,
		&v.GatePolicyVersion, &v.GateConfigHash, &v.GateReasonsJSON, &v.VerifierConfidence,
		&v.VerifierScore, &v.ClaimsTotal, &v.ClaimsSupported, &v.ClaimsUnsupported,
		&v.ClaimsContradicted, &v.ClaimsUnclear, &v.VerdictJSON, &promoted,
		&v.PromotionError, &promotedAt, &v.UsageRecordIDsJSON, &v.TokensInput,
		&v.TokensOutput, &v.Attempts, &v.WarningsJSON, &v.Error, &created, &updated,
		&completed); err != nil {
		return v, err
	}
	v.Independence = domain.VerifierIndependence(independence)
	if v.Independence != "" && !v.Independence.Valid() {
		return domain.Verification{}, fmt.Errorf("stored verification %s has invalid independence %q", v.ID, independence)
	}
	v.Verdict = domain.VerificationVerdict(verdict)
	if !v.Verdict.Valid() {
		return domain.Verification{}, fmt.Errorf("stored verification %s has invalid verdict %q", v.ID, verdict)
	}
	v.GatePassed = gatePassed != 0
	v.Promoted = promoted != 0
	v.PromotedAt = parseTime(promotedAt)
	v.CreatedAt = parseTime(created)
	v.UpdatedAt = parseTime(updated)
	v.CompletedAt = parseTime(completed)
	return v, nil
}

func (s *Store) CreateVerification(ctx context.Context, v domain.Verification) error {
	v = normalizeVerification(v, s.nowUTC())
	if err := v.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_verifications (`+verificationCols+`)
		VALUES (`+autoPlaceholders(39)+`)`,
		v.ID, v.CVEID, v.ResearchRunID, v.DocID, v.DocVersion, v.DocContentHash,
		v.EvidenceManifestHash, v.VerifierProviderProfileID, v.VerifierModel,
		v.VerifierPromptVersion, v.VerifierSchemaVersion, v.PromptSHA256,
		v.SkillHashesJSON, string(v.Independence), string(v.Verdict), boolInt(v.GatePassed),
		v.GatePolicyVersion, v.GateConfigHash, v.GateReasonsJSON, v.VerifierConfidence,
		v.VerifierScore, v.ClaimsTotal, v.ClaimsSupported, v.ClaimsUnsupported,
		v.ClaimsContradicted, v.ClaimsUnclear, v.VerdictJSON, boolInt(v.Promoted),
		v.PromotionError, formatOptionalTime(v.PromotedAt), v.UsageRecordIDsJSON,
		v.TokensInput, v.TokensOutput, v.Attempts, v.WarningsJSON, v.Error,
		formatTime(v.CreatedAt), formatTime(v.UpdatedAt), formatOptionalTime(v.CompletedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetVerification(ctx context.Context, id string) (*domain.Verification, error) {
	v, err := scanVerification(s.db.QueryRowContext(ctx,
		`SELECT `+verificationCols+` FROM cve_verifications WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Store) GetLatestVerificationByCVE(ctx context.Context, cveID string) (*domain.Verification, error) {
	v, err := scanVerification(s.db.QueryRowContext(ctx,
		`SELECT `+verificationCols+` FROM cve_verifications WHERE cve_id=?
		 ORDER BY created_at DESC, rowid DESC LIMIT 1`, normalizeCVEID(cveID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Store) ListVerifications(ctx context.Context, cveID, verdict string, limit, offset int) ([]domain.Verification, int, error) {
	limit, offset, err := autoPage(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	where := []string{"1=1"}
	args := []any{}
	if cveID != "" {
		where = append(where, "cve_id=?")
		args = append(args, normalizeCVEID(cveID))
	}
	if verdict != "" {
		if !domain.VerificationVerdict(verdict).Valid() {
			return nil, 0, fmt.Errorf("invalid verification verdict filter %q", verdict)
		}
		where = append(where, "verdict=?")
		args = append(args, verdict)
	}
	clause := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_verifications WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+verificationCols+` FROM cve_verifications
		WHERE `+clause+` ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.Verification{}
	for rows.Next() {
		v, err := scanVerification(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// MarkVerificationPromoted updates only promotion fields; content/provenance
// and updated_at remain immutable.
func (s *Store) MarkVerificationPromoted(ctx context.Context, id string, promoted bool, promotionError string, now time.Time) error {
	if err := validateAutoStoreText("verification promotion_error", promotionError, autoStoreMaxErrorLen); err != nil {
		return err
	}
	promotedAt := ""
	if promoted {
		if now.IsZero() {
			now = s.nowUTC()
		}
		promotedAt = formatTime(now)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cve_verifications
		SET promoted=?, promotion_error=?, promoted_at=? WHERE id=?`,
		boolInt(promoted), promotionError, promotedAt, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Auto-verify states ---

func normalizeAutoVerifyState(st domain.AutoVerifyState) domain.AutoVerifyState {
	st.CVEID = normalizeCVEID(st.CVEID)
	if st.Stage == "" {
		st.Stage = domain.AutoVerifyStageIdle
	}
	st.WarningCodesJSON = defaultJSON(st.WarningCodesJSON, "[]")
	return st
}

func scanAutoVerifyState(sc scanner) (domain.AutoVerifyState, error) {
	var st domain.AutoVerifyState
	var stage, nextRetry, lastAttempted, created, updated string
	if err := sc.Scan(&st.CVEID, &stage, &st.Attempts, &nextRetry, &st.LastError,
		&st.LastResearchRunID, &st.LastVerificationID, &st.DocID, &st.DocVersion,
		&st.DocContentHash, &st.EvidenceManifestHash, &st.WarningCodesJSON,
		&st.WarningCount, &lastAttempted, &created, &updated); err != nil {
		return st, err
	}
	st.Stage = domain.AutoVerifyStage(stage)
	if !st.Stage.Valid() {
		return domain.AutoVerifyState{}, fmt.Errorf("stored auto verify state for %s has invalid stage %q", st.CVEID, stage)
	}
	st.NextRetryAt = parseTime(nextRetry)
	st.LastAttemptedAt = parseTime(lastAttempted)
	st.CreatedAt = parseTime(created)
	st.UpdatedAt = parseTime(updated)
	return st, nil
}

func (s *Store) GetAutoVerifyState(ctx context.Context, cveID string) (*domain.AutoVerifyState, error) {
	st, err := scanAutoVerifyState(s.db.QueryRowContext(ctx,
		`SELECT `+autoVerifyStateCols+` FROM cve_auto_states WHERE cve_id=?`, normalizeCVEID(cveID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Store) UpsertAutoVerifyState(ctx context.Context, st domain.AutoVerifyState) error {
	st = normalizeAutoVerifyState(st)
	now := s.nowUTC()
	if st.CreatedAt.IsZero() {
		var existingCreated string
		err := s.db.QueryRowContext(ctx, `SELECT created_at FROM cve_auto_states WHERE cve_id=?`, st.CVEID).Scan(&existingCreated)
		switch {
		case err == nil:
			st.CreatedAt = parseTime(existingCreated)
			if st.CreatedAt.IsZero() {
				st.CreatedAt = now
			}
		case errors.Is(err, sql.ErrNoRows):
			st.CreatedAt = now
		default:
			return err
		}
	} else {
		st.CreatedAt = st.CreatedAt.UTC()
	}
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = now
	} else {
		st.UpdatedAt = st.UpdatedAt.UTC()
	}
	if !st.NextRetryAt.IsZero() {
		st.NextRetryAt = st.NextRetryAt.UTC()
	}
	if !st.LastAttemptedAt.IsZero() {
		st.LastAttemptedAt = st.LastAttemptedAt.UTC()
	}
	if err := st.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_auto_states (`+autoVerifyStateCols+`)
		VALUES (`+autoPlaceholders(16)+`)
		ON CONFLICT(cve_id) DO UPDATE SET
			stage=excluded.stage, attempts=excluded.attempts,
			next_retry_at=excluded.next_retry_at, last_error=excluded.last_error,
			last_research_run_id=excluded.last_research_run_id,
			last_verification_id=excluded.last_verification_id,
			doc_id=excluded.doc_id, doc_version=excluded.doc_version,
			doc_content_hash=excluded.doc_content_hash,
			evidence_manifest_hash=excluded.evidence_manifest_hash,
			warning_codes_json=excluded.warning_codes_json,
			warning_count=excluded.warning_count,
			last_attempted_at=excluded.last_attempted_at,
			updated_at=excluded.updated_at`,
		st.CVEID, string(st.Stage), st.Attempts, formatOptionalTime(st.NextRetryAt),
		st.LastError, st.LastResearchRunID, st.LastVerificationID, st.DocID,
		st.DocVersion, st.DocContentHash, st.EvidenceManifestHash, st.WarningCodesJSON,
		st.WarningCount, formatOptionalTime(st.LastAttemptedAt), formatTime(st.CreatedAt),
		formatTime(st.UpdatedAt))
	return mapConstraintErr(err)
}

// TransitionAutoVerifyState applies a compare-and-swap stage transition from
// one of the expected stages to the target stage. The patch fields are written
// as the new state (CVEID/stage/created_at are enforced/preserved); it returns
// false without modifying the row when no state row is in an expected stage.
func (s *Store) TransitionAutoVerifyState(ctx context.Context, cveID string, from []domain.AutoVerifyStage, to domain.AutoVerifyStage, patch domain.AutoVerifyState) (bool, error) {
	cveID = normalizeCVEID(cveID)
	if !to.Valid() {
		return false, fmt.Errorf("auto verify state target stage %q is invalid", to)
	}
	for _, f := range from {
		if !f.Valid() {
			return false, fmt.Errorf("auto verify state from stage %q is invalid", f)
		}
	}
	probe := normalizeAutoVerifyState(patch)
	probe.CVEID = cveID
	probe.Stage = to
	if !probe.CreatedAt.IsZero() {
		probe.CreatedAt = probe.CreatedAt.UTC()
	}
	if !probe.UpdatedAt.IsZero() {
		probe.UpdatedAt = probe.UpdatedAt.UTC()
	}
	if !probe.NextRetryAt.IsZero() {
		probe.NextRetryAt = probe.NextRetryAt.UTC()
	}
	if !probe.LastAttemptedAt.IsZero() {
		probe.LastAttemptedAt = probe.LastAttemptedAt.UTC()
	}
	if err := probe.Validate(); err != nil {
		return false, err
	}
	if len(from) == 0 {
		return false, nil
	}
	transformed := false
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		var existingStage, existingCreated string
		err := conn.QueryRowContext(ctx, `SELECT stage, created_at FROM cve_auto_states WHERE cve_id=?`, cveID).
			Scan(&existingStage, &existingCreated)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		allowed := false
		for _, f := range from {
			if string(f) == existingStage {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil
		}
		next := normalizeAutoVerifyState(patch)
		next.CVEID = cveID
		next.Stage = to
		next.CreatedAt = parseTime(existingCreated)
		if next.CreatedAt.IsZero() {
			next.CreatedAt = s.nowUTC()
		}
		if next.UpdatedAt.IsZero() {
			next.UpdatedAt = s.nowUTC()
		} else {
			next.UpdatedAt = next.UpdatedAt.UTC()
		}
		if !next.NextRetryAt.IsZero() {
			next.NextRetryAt = next.NextRetryAt.UTC()
		}
		if !next.LastAttemptedAt.IsZero() {
			next.LastAttemptedAt = next.LastAttemptedAt.UTC()
		}
		if err := next.Validate(); err != nil {
			return err
		}
		args := []any{
			next.CVEID, string(next.Stage), next.Attempts, formatOptionalTime(next.NextRetryAt),
			next.LastError, next.LastResearchRunID, next.LastVerificationID, next.DocID,
			next.DocVersion, next.DocContentHash, next.EvidenceManifestHash,
			next.WarningCodesJSON, next.WarningCount, formatOptionalTime(next.LastAttemptedAt),
			formatTime(next.CreatedAt), formatTime(next.UpdatedAt), cveID,
		}
		for _, f := range from {
			args = append(args, string(f))
		}
		res, err := conn.ExecContext(ctx, `UPDATE cve_auto_states SET
			cve_id=?, stage=?, attempts=?, next_retry_at=?, last_error=?,
			last_research_run_id=?, last_verification_id=?, doc_id=?, doc_version=?,
			doc_content_hash=?, evidence_manifest_hash=?, warning_codes_json=?,
			warning_count=?, last_attempted_at=?, created_at=?, updated_at=?
			WHERE cve_id=? AND stage IN (`+autoPlaceholders(len(from))+`)`, args...)
		if err != nil {
			return mapConstraintErr(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		transformed = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return transformed, nil
}

// ListAutoResearchCandidateCVEs returns eligible ready KB CVEs in fair keyset
// order over (COALESCE(last_attempted_at,”), cve_id), excluding verified docs,
// active research/verify jobs, non-retry-due backoff states, and terminal
// rejected/inconclusive/verification_passed/running states.
func (s *Store) ListAutoResearchCandidateCVEs(ctx context.Context, now time.Time, after domain.AutoResearchCursor, limit int) ([]domain.AutoResearchCandidate, domain.AutoResearchCursor, bool, error) {
	if limit <= 0 {
		limit = autoCandidateDefaultLimit
	}
	if limit > autoCandidateMaxLimit {
		limit = autoCandidateMaxLimit
	}
	nowUTC := now.UTC()
	query := `SELECT c.cve_id, COALESCE(s.last_attempted_at,''), COALESCE(s.stage,'idle')
		FROM kb_cves c
		LEFT JOIN cve_auto_states s ON s.cve_id=c.cve_id
		LEFT JOIN cve_distill_docs d ON d.cve_id=c.cve_id
		WHERE c.status='ready'
		  AND (d.trust IS NULL OR d.trust<>'verified' OR s.stage='promotion_pending')
		  AND NOT EXISTS (
			SELECT 1 FROM jobs j
			WHERE j.kind IN ('cve_research','cve_verify')
			  AND j.status IN ('queued','leased')
			  AND CASE WHEN json_valid(CAST(j.payload AS TEXT))
			           THEN UPPER(CAST(json_extract(CAST(j.payload AS TEXT),'$.cve_id') AS TEXT))
			      END = c.cve_id
		  )
		  AND (s.cve_id IS NULL OR s.stage IN ('idle','research_ready','verify_queued',
			'promotion_pending','research_failed','blocked','needs_review','stale'))
		  AND (s.cve_id IS NULL OR s.stage NOT IN ('research_failed','blocked','needs_review','promotion_pending')
			OR s.next_retry_at='' OR s.next_retry_at<=?)`
	args := []any{formatTime(nowUTC)}
	if after.Valid {
		key := ""
		if !after.LastAttemptedAt.IsZero() {
			key = formatTime(after.LastAttemptedAt.UTC())
		}
		query += ` AND (COALESCE(s.last_attempted_at,'') > ? OR (COALESCE(s.last_attempted_at,'') = ? AND c.cve_id > ?))`
		args = append(args, key, key, after.CVEID)
	}
	query += ` ORDER BY COALESCE(s.last_attempted_at,'') ASC, c.cve_id ASC LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, domain.AutoResearchCursor{}, false, err
	}
	defer rows.Close()
	out := []domain.AutoResearchCandidate{}
	for rows.Next() {
		var cveID, lastKey, stage string
		if err := rows.Scan(&cveID, &lastKey, &stage); err != nil {
			return nil, domain.AutoResearchCursor{}, false, err
		}
		stg := domain.AutoVerifyStage(stage)
		action := ""
		switch stg {
		case domain.AutoVerifyStageResearchReady, domain.AutoVerifyStageVerifyQueued:
			action = "verify"
		case domain.AutoVerifyStagePromotionPending:
			action = "retry_promotion"
		case domain.AutoVerifyStageResearchFailed, domain.AutoVerifyStageBlocked,
			domain.AutoVerifyStageNeedsReview, domain.AutoVerifyStageStale,
			domain.AutoVerifyStageIdle:
			action = "research"
		default:
			continue
		}
		out = append(out, domain.AutoResearchCandidate{
			CVEID: cveID, Action: action, Stage: stg, LastAttemptedAt: parseTime(lastKey),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, domain.AutoResearchCursor{}, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	cursor := domain.AutoResearchCursor{}
	if len(out) > 0 {
		last := out[len(out)-1]
		cursor = domain.AutoResearchCursor{
			LastAttemptedAt: last.LastAttemptedAt, CVEID: last.CVEID, Valid: true,
		}
	}
	return out, cursor, hasMore, nil
}

// ListAutoResearchReopenCandidateStates returns terminal verification-outcome
// states (rejected/inconclusive/verification_passed) in the same fair keyset
// order over (COALESCE(last_attempted_at,”), cve_id). The scheduler applies a
// deterministic evidence/config staleness check before reopening any of them.
func (s *Store) ListAutoResearchReopenCandidateStates(ctx context.Context, now time.Time, after domain.AutoResearchCursor, limit int) ([]domain.AutoResearchCandidate, domain.AutoResearchCursor, bool, error) {
	if limit <= 0 {
		limit = autoCandidateDefaultLimit
	}
	if limit > autoCandidateMaxLimit {
		limit = autoCandidateMaxLimit
	}
	nowUTC := now.UTC()
	query := `SELECT c.cve_id, COALESCE(s.last_attempted_at,''), s.stage
		FROM kb_cves c
		JOIN cve_auto_states s ON s.cve_id=c.cve_id
		JOIN cve_distill_docs d ON d.cve_id=c.cve_id
		WHERE c.status='ready'
		  AND d.status='ready'
		  AND (d.trust IS NULL OR d.trust<>'verified')
		  AND s.stage IN ('rejected','inconclusive','verification_passed')
		  AND NOT EXISTS (
			SELECT 1 FROM jobs j
			WHERE j.kind IN ('cve_research','cve_verify')
			  AND j.status IN ('queued','leased')
			  AND CASE WHEN json_valid(CAST(j.payload AS TEXT))
			           THEN UPPER(CAST(json_extract(CAST(j.payload AS TEXT),'$.cve_id') AS TEXT))
			      END = c.cve_id
		  )
		  AND (s.next_retry_at='' OR s.next_retry_at<=?)`
	args := []any{formatTime(nowUTC)}
	if after.Valid {
		key := ""
		if !after.LastAttemptedAt.IsZero() {
			key = formatTime(after.LastAttemptedAt.UTC())
		}
		query += ` AND (COALESCE(s.last_attempted_at,'') > ? OR (COALESCE(s.last_attempted_at,'') = ? AND c.cve_id > ?))`
		args = append(args, key, key, after.CVEID)
	}
	query += ` ORDER BY COALESCE(s.last_attempted_at,'') ASC, c.cve_id ASC LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, domain.AutoResearchCursor{}, false, err
	}
	defer rows.Close()
	out := []domain.AutoResearchCandidate{}
	for rows.Next() {
		var cveID, lastKey, stage string
		if err := rows.Scan(&cveID, &lastKey, &stage); err != nil {
			return nil, domain.AutoResearchCursor{}, false, err
		}
		stg := domain.AutoVerifyStage(stage)
		if !stg.Valid() {
			continue
		}
		out = append(out, domain.AutoResearchCandidate{
			CVEID: cveID, Action: "research", Stage: stg,
			LastAttemptedAt: parseTime(lastKey),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, domain.AutoResearchCursor{}, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	cursor := domain.AutoResearchCursor{}
	if len(out) > 0 {
		last := out[len(out)-1]
		cursor = domain.AutoResearchCursor{
			LastAttemptedAt: last.LastAttemptedAt, CVEID: last.CVEID, Valid: true,
		}
	}
	return out, cursor, hasMore, nil
}

// CountAutoVerifyStages returns counts for every valid stage (zeros included).
func (s *Store) CountAutoVerifyStages(ctx context.Context) (map[domain.AutoVerifyStage]int, error) {
	out := map[domain.AutoVerifyStage]int{
		domain.AutoVerifyStageIdle:               0,
		domain.AutoVerifyStageResearchQueued:     0,
		domain.AutoVerifyStageResearchRunning:    0,
		domain.AutoVerifyStageResearchFailed:     0,
		domain.AutoVerifyStageResearchReady:      0,
		domain.AutoVerifyStageVerifyQueued:       0,
		domain.AutoVerifyStageVerifyRunning:      0,
		domain.AutoVerifyStagePromotionPending:   0,
		domain.AutoVerifyStageVerificationPassed: 0,
		domain.AutoVerifyStageVerifiedAI:         0,
		domain.AutoVerifyStageRejected:           0,
		domain.AutoVerifyStageInconclusive:       0,
		domain.AutoVerifyStageNeedsReview:        0,
		domain.AutoVerifyStageBlocked:            0,
		domain.AutoVerifyStageStale:              0,
	}
	rows, err := s.db.QueryContext(ctx, `SELECT stage, COUNT(*) FROM cve_auto_states GROUP BY stage`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var stage string
		var count int
		if err := rows.Scan(&stage, &count); err != nil {
			return nil, err
		}
		stg := domain.AutoVerifyStage(stage)
		if stg.Valid() {
			out[stg] = count
		}
	}
	return out, rows.Err()
}
