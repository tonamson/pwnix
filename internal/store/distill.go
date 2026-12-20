package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
)

// CVE knowledge distiller persistence (V2 D1). Docs and ideas are written
// through transactions that also flip the linked U7 knowledge item visibility
// and let the external-content FTS triggers index the persisted columns.

const (
	distillDefaultListLimit = 20
	distillMaxListLimit     = 50
	distillSearchDefault    = 10
	distillSearchMax        = 20
	distillSearchMaxOffset  = 10000
	distillCandidateMax     = 100
	distillBackoffStep      = 15 * time.Minute
	distillBackoffCap       = 6 * time.Hour
)

const distillSettingsCols = `id, enabled, provider_profile_id, model, prompt_version,
	max_output_tokens, token_budget_per_run, max_backlog, batch_size, max_attempts,
	paused, last_run_at, updated_at, updated_by`

const distillDocCols = `id, cve_id, status, version, source_hash, model, prompt_version,
	schema_version, provider_profile_id, trust, license_note, content_hash, knowledge_item_id,
	title, vuln_class, cwe_json, capec_json, root_cause, affected_component, preconditions_json,
	attack_primitive, data_flow, exploitation_methodology_json, methodology_text,
	constraints_json, failure_modes_json, detection, remediation, references_json,
	future_target_hypotheses_json, unresolved_gaps_json, sources_json, provenance_json, doc_json,
	confidence, attempts, last_error, last_run_id, created_at, updated_at, completed_at,
	verified_by, verified_at`

const distillIdeaCols = `id, doc_id, cve_id, vuln_class, title, pattern_type,
	applies_when_json, applies_when_text, target_clues_json, target_clues_text,
	source_code_signals_json, source_code_signals_text, grep_heuristics_json,
	grep_heuristics_text, attack_hypothesis, suggested_probes_json, citations_json, tools_json,
	tools_csv, tools_text, cwe_json, cwe_csv, cwe_text, capec_json, capec_csv, capec_text,
	attack_technique_ids_json, attack_technique_ids_csv, attack_techniques_text,
	confidence, trust, content_hash, knowledge_item_id, provenance_json,
	created_at, updated_at, verified_by, verified_at`

const distillRunCols = `id, trigger, status, requested_by, model, prompt_version, cve_ids_json,
	docs_compiled, docs_skipped, docs_failed, tokens_input, tokens_output, error, started_at,
	completed_at, created_at, updated_at`

func normalizeDistillDoc(d domain.DistillDoc, now time.Time) domain.DistillDoc {
	d.CVEID = normalizeCVEID(d.CVEID)
	if d.Status == "" {
		d.Status = domain.DistillStatusPending
	}
	if d.Version == 0 {
		d.Version = 1
	}
	if d.Trust == "" {
		d.Trust = domain.KnowledgeTrustDerived
	}
	if d.EffectiveTrust() != domain.KnowledgeTrustVerified {
		d.VerifiedBy = ""
		d.VerifiedAt = time.Time{}
	}
	if strings.TrimSpace(d.SchemaVersion) == "" {
		d.SchemaVersion = domain.DistillSchemaVersion
	}
	d.CWEJSON = defaultJSON(d.CWEJSON, "[]")
	d.CAPECJSON = defaultJSON(d.CAPECJSON, "[]")
	d.PreconditionsJSON = defaultJSON(d.PreconditionsJSON, "[]")
	d.ExploitationMethodologyJSON = defaultJSON(d.ExploitationMethodologyJSON, "[]")
	d.ConstraintsJSON = defaultJSON(d.ConstraintsJSON, "[]")
	d.FailureModesJSON = defaultJSON(d.FailureModesJSON, "[]")
	d.ReferencesJSON = defaultJSON(d.ReferencesJSON, "[]")
	d.FutureTargetHypothesesJSON = defaultJSON(d.FutureTargetHypothesesJSON, "[]")
	d.UnresolvedGapsJSON = defaultJSON(d.UnresolvedGapsJSON, "[]")
	d.SourcesJSON = defaultJSON(d.SourcesJSON, "[]")
	d.ProvenanceJSON = defaultJSON(d.ProvenanceJSON, "{}")
	d.DocJSON = defaultJSON(d.DocJSON, "{}")
	d.MethodologyText = strings.Join(distillArray(d.ExploitationMethodologyJSON), "\n")
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	} else {
		d.CreatedAt = d.CreatedAt.UTC()
	}
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = d.CreatedAt
	} else {
		d.UpdatedAt = d.UpdatedAt.UTC()
	}
	if !d.CompletedAt.IsZero() {
		d.CompletedAt = d.CompletedAt.UTC()
	}
	if !d.VerifiedAt.IsZero() {
		d.VerifiedAt = d.VerifiedAt.UTC()
	}
	return d
}

func normalizeAttackIdea(i domain.AttackIdea, doc domain.DistillDoc, now time.Time) domain.AttackIdea {
	if i.ID == "" {
		i.ID = "idea_" + uuid.NewString()
	}
	i.DocID = doc.ID
	i.CVEID = doc.CVEID
	if strings.TrimSpace(i.VulnClass) == "" {
		i.VulnClass = doc.VulnClass
	}
	if i.Trust == "" {
		i.Trust = domain.KnowledgeTrustDerived
	}
	if i.EffectiveTrust() != domain.KnowledgeTrustVerified {
		i.VerifiedBy = ""
		i.VerifiedAt = time.Time{}
	}
	if !i.VerifiedAt.IsZero() {
		i.VerifiedAt = i.VerifiedAt.UTC()
	}
	i.AppliesWhenJSON = defaultJSON(i.AppliesWhenJSON, "[]")
	i.TargetCluesJSON = defaultJSON(i.TargetCluesJSON, "[]")
	i.SourceCodeSignalsJSON = defaultJSON(i.SourceCodeSignalsJSON, "[]")
	i.GrepHeuristicsJSON = defaultJSON(i.GrepHeuristicsJSON, "[]")
	i.SuggestedProbesJSON = defaultJSON(i.SuggestedProbesJSON, "[]")
	i.CitationsJSON = defaultJSON(i.CitationsJSON, "[]")
	i.ToolsJSON = defaultJSON(i.ToolsJSON, "[]")
	i.CWEJSON = defaultJSON(i.CWEJSON, "[]")
	i.CAPECJSON = defaultJSON(i.CAPECJSON, "[]")
	i.AttackTechniqueIDsJSON = defaultJSON(i.AttackTechniqueIDsJSON, "[]")
	i.ProvenanceJSON = defaultJSON(i.ProvenanceJSON, "{}")
	deriveIdeaArrays(&i)
	if i.CreatedAt.IsZero() {
		i.CreatedAt = now
	} else {
		i.CreatedAt = i.CreatedAt.UTC()
	}
	if i.UpdatedAt.IsZero() {
		i.UpdatedAt = i.CreatedAt
	} else {
		i.UpdatedAt = i.UpdatedAt.UTC()
	}
	return i
}

// deriveIdeaArrays overwrites every flattened text/CSV column from its JSON
// source. Empty arrays produce empty strings, so a caller-supplied flattened
// value can never become a hidden filter or FTS match.
func deriveIdeaArrays(i *domain.AttackIdea) {
	i.AppliesWhenText = strings.Join(distillArray(i.AppliesWhenJSON), "\n")
	i.TargetCluesText = strings.Join(distillArray(i.TargetCluesJSON), "\n")
	i.SourceCodeSignalsText = strings.Join(distillArray(i.SourceCodeSignalsJSON), "\n")
	i.GrepHeuristicsText = strings.Join(distillArray(i.GrepHeuristicsJSON), "\n")
	tools := distillArray(i.ToolsJSON)
	i.ToolsCSV = distillCSV(tools, false)
	i.ToolsText = strings.Join(tools, "\n")
	cwe := distillArray(i.CWEJSON)
	i.CWECSV = distillCSV(cwe, true)
	i.CWEText = strings.Join(cwe, "\n")
	capec := distillArray(i.CAPECJSON)
	i.CAPECCSV = distillCSV(capec, true)
	i.CAPECText = strings.Join(capec, "\n")
	attacks := distillArray(i.AttackTechniqueIDsJSON)
	i.AttackTechniqueIDsCSV = distillCSV(attacks, true)
	i.AttackTechniquesText = strings.Join(attacks, "\n")
}

func distillArray(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		out = append(out, v)
	}
	return out
}

func distillCSV(values []string, upper bool) string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if upper {
			v = strings.ToUpper(v)
		}
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return ""
	}
	return "," + strings.Join(out, ",") + ","
}

func scanDistillSettings(sc scanner) (domain.DistillSettings, error) {
	var s domain.DistillSettings
	var enabled, paused int
	var lastRun, updated string
	if err := sc.Scan(&s.ID, &enabled, &s.ProviderProfileID, &s.Model, &s.PromptVersion,
		&s.MaxOutputTokens, &s.TokenBudgetPerRun, &s.MaxBacklog, &s.BatchSize,
		&s.MaxAttempts, &paused, &lastRun, &updated, &s.UpdatedBy); err != nil {
		return s, err
	}
	s.Enabled = enabled != 0
	s.Paused = paused != 0
	s.LastRunAt = parseTime(lastRun)
	s.UpdatedAt = parseTime(updated)
	return s, nil
}

// GetDistillSettings returns the singleton settings row, normalized with
// documented defaults.
func (s *Store) GetDistillSettings(ctx context.Context) (*domain.DistillSettings, error) {
	row, err := scanDistillSettings(s.db.QueryRowContext(ctx,
		`SELECT `+distillSettingsCols+` FROM cve_distill_settings WHERE id=1`))
	if errors.Is(err, sql.ErrNoRows) {
		def := domain.DefaultDistillSettings()
		return &def, nil
	}
	if err != nil {
		return nil, err
	}
	normalized := domain.NormalizeDistillSettings(row)
	return &normalized, nil
}

// UpsertDistillSettings writes the operator-editable singleton settings.
// Paused is runtime state and is never written here; last_run_at is preserved
// when the input is zero. Use SetDistillSettingsPaused /
// UpdateDistillSettingsLastRun for those two fields.
func (s *Store) UpsertDistillSettings(ctx context.Context, settings domain.DistillSettings) error {
	settings = domain.NormalizeDistillSettings(settings)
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
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_distill_settings
		(id, enabled, provider_profile_id, model, prompt_version, max_output_tokens,
		 token_budget_per_run, max_backlog, batch_size, max_attempts, last_run_at,
		 updated_at, updated_by)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,
			provider_profile_id=excluded.provider_profile_id, model=excluded.model,
			prompt_version=excluded.prompt_version, max_output_tokens=excluded.max_output_tokens,
			token_budget_per_run=excluded.token_budget_per_run, max_backlog=excluded.max_backlog,
			batch_size=excluded.batch_size, max_attempts=excluded.max_attempts,
			last_run_at=CASE WHEN excluded.last_run_at<>'' THEN excluded.last_run_at ELSE last_run_at END,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		settings.ID, boolInt(settings.Enabled), settings.ProviderProfileID, settings.Model,
		settings.PromptVersion, settings.MaxOutputTokens, settings.TokenBudgetPerRun,
		settings.MaxBacklog, settings.BatchSize, settings.MaxAttempts,
		formatOptionalTime(settings.LastRunAt), formatTime(settings.UpdatedAt), settings.UpdatedBy)
	return mapConstraintErr(err)
}

// SetDistillSettingsPaused updates only the pause flag and audit metadata so
// pause/resume never clobbers editable settings or the last-run anchor.
func (s *Store) SetDistillSettingsPaused(ctx context.Context, paused bool, updatedAt time.Time, updatedBy string) error {
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	if strings.TrimSpace(updatedBy) == "" {
		updatedBy = "operator"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_distill_settings (id, paused, updated_at, updated_by)
		VALUES (1,?,?,?)
		ON CONFLICT(id) DO UPDATE SET paused=excluded.paused,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		boolInt(paused), formatTime(updatedAt), updatedBy)
	return mapConstraintErr(err)
}

// UpdateDistillSettingsLastRun records the token-budget anchor without
// touching editable settings or the pause flag.
func (s *Store) UpdateDistillSettingsLastRun(ctx context.Context, at time.Time) error {
	if at.IsZero() {
		return fmt.Errorf("distill settings last_run_at is required")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE cve_distill_settings SET last_run_at=? WHERE id=1`,
		formatTime(at))
	return mapConstraintErr(err)
}

func scanDistillDoc(sc scanner) (domain.DistillDoc, error) {
	var d domain.DistillDoc
	var status, trust string
	var created, updated, completed, verifiedAt string
	if err := sc.Scan(&d.ID, &d.CVEID, &status, &d.Version, &d.SourceHash, &d.Model,
		&d.PromptVersion, &d.SchemaVersion, &d.ProviderProfileID, &trust, &d.LicenseNote,
		&d.ContentHash, &d.KnowledgeItemID, &d.Title, &d.VulnClass, &d.CWEJSON, &d.CAPECJSON,
		&d.RootCause, &d.AffectedComponent, &d.PreconditionsJSON, &d.AttackPrimitive,
		&d.DataFlow, &d.ExploitationMethodologyJSON, &d.MethodologyText, &d.ConstraintsJSON,
		&d.FailureModesJSON, &d.Detection, &d.Remediation, &d.ReferencesJSON,
		&d.FutureTargetHypothesesJSON, &d.UnresolvedGapsJSON, &d.SourcesJSON,
		&d.ProvenanceJSON, &d.DocJSON, &d.Confidence, &d.Attempts, &d.LastError,
		&d.LastRunID, &created, &updated, &completed, &d.VerifiedBy, &verifiedAt); err != nil {
		return d, err
	}
	d.Status = domain.DistillStatus(status)
	if !d.Status.Valid() {
		return domain.DistillDoc{}, fmt.Errorf("stored distill doc %s has invalid status %q", d.ID, status)
	}
	d.Trust = domain.KnowledgeTrust(trust).Effective()
	if !d.Trust.Valid() {
		return domain.DistillDoc{}, fmt.Errorf("stored distill doc %s has invalid trust %q", d.ID, trust)
	}
	d.CreatedAt = parseTime(created)
	d.UpdatedAt = parseTime(updated)
	d.CompletedAt = parseTime(completed)
	d.VerifiedAt = parseTime(verifiedAt)
	return d, nil
}

func scanAttackIdea(sc scanner) (domain.AttackIdea, error) {
	var i domain.AttackIdea
	var trust, created, updated, verifiedAt string
	if err := sc.Scan(&i.ID, &i.DocID, &i.CVEID, &i.VulnClass, &i.Title, &i.PatternType,
		&i.AppliesWhenJSON, &i.AppliesWhenText, &i.TargetCluesJSON, &i.TargetCluesText,
		&i.SourceCodeSignalsJSON, &i.SourceCodeSignalsText, &i.GrepHeuristicsJSON,
		&i.GrepHeuristicsText, &i.AttackHypothesis, &i.SuggestedProbesJSON, &i.CitationsJSON,
		&i.ToolsJSON, &i.ToolsCSV, &i.ToolsText, &i.CWEJSON, &i.CWECSV, &i.CWEText, &i.CAPECJSON,
		&i.CAPECCSV, &i.CAPECText, &i.AttackTechniqueIDsJSON, &i.AttackTechniqueIDsCSV,
		&i.AttackTechniquesText, &i.Confidence, &trust, &i.ContentHash,
		&i.KnowledgeItemID, &i.ProvenanceJSON, &created, &updated, &i.VerifiedBy, &verifiedAt); err != nil {
		return i, err
	}
	i.Trust = domain.KnowledgeTrust(trust).Effective()
	if !i.Trust.Valid() {
		return domain.AttackIdea{}, fmt.Errorf("stored attack idea %s has invalid trust %q", i.ID, trust)
	}
	i.CreatedAt = parseTime(created)
	i.UpdatedAt = parseTime(updated)
	i.VerifiedAt = parseTime(verifiedAt)
	return i, nil
}

// GetDistillDocByCVE returns the document for a CVE with its ideas.
func (s *Store) GetDistillDocByCVE(ctx context.Context, cveID string) (*domain.DistillDoc, error) {
	cveID = normalizeCVEID(cveID)
	d, err := scanDistillDoc(s.db.QueryRowContext(ctx,
		`SELECT `+distillDocCols+` FROM cve_distill_docs WHERE cve_id=?`, cveID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ideas, err := s.ListAttackIdeasByDoc(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	d.Ideas = ideas
	return &d, nil
}

// GetDistillDocByID returns a document by row ID.
func (s *Store) GetDistillDocByID(ctx context.Context, id string) (*domain.DistillDoc, error) {
	d, err := scanDistillDoc(s.db.QueryRowContext(ctx,
		`SELECT `+distillDocCols+` FROM cve_distill_docs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ideas, err := s.ListAttackIdeasByDoc(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	d.Ideas = ideas
	return &d, nil
}

// GetDistillDoc returns a document by row ID.
func (s *Store) GetDistillDoc(ctx context.Context, id string) (*domain.DistillDoc, error) {
	return s.GetDistillDocByID(ctx, id)
}

// DistillDocIdeas returns the ideas for one document (newest-stable order).
func (s *Store) DistillDocIdeas(ctx context.Context, docID string) ([]domain.AttackIdea, error) {
	return s.ListAttackIdeasByDoc(ctx, docID)
}

// ListAttackIdeasByDoc returns the ideas for one document in insertion order.
func (s *Store) ListAttackIdeasByDoc(ctx context.Context, docID string) ([]domain.AttackIdea, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+distillIdeaCols+`
		FROM cve_attack_ideas WHERE doc_id=? ORDER BY created_at, id`, docID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AttackIdea{}
	for rows.Next() {
		idea, err := scanAttackIdea(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, idea)
	}
	return out, rows.Err()
}

// GetAttackIdea returns one idea by ID.
func (s *Store) GetAttackIdea(ctx context.Context, id string) (*domain.AttackIdea, error) {
	idea, err := scanAttackIdea(s.db.QueryRowContext(ctx,
		`SELECT `+distillIdeaCols+` FROM cve_attack_ideas WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &idea, nil
}

// ListDistillDocs returns a filtered page of documents and the total count.
func (s *Store) ListDistillDocs(ctx context.Context, filter domain.DistillDocFilter) ([]domain.DistillDoc, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if filter.Status != "" {
		if !filter.Status.Valid() {
			return nil, 0, fmt.Errorf("invalid distill doc status filter %q", filter.Status)
		}
		where = append(where, "status=?")
		args = append(args, string(filter.Status))
	}
	if filter.Trust != "" {
		trust := filter.Trust.Effective()
		if !trust.Valid() {
			return nil, 0, fmt.Errorf("invalid distill doc trust filter %q", filter.Trust)
		}
		where = append(where, "trust=?")
		args = append(args, string(trust))
	}
	if filter.CVEID != "" {
		where = append(where, "cve_id=?")
		args = append(args, normalizeCVEID(filter.CVEID))
	}
	limit, offset, err := distillPage(filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, err
	}
	clause := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_distill_docs WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+distillDocCols+` FROM cve_distill_docs
		WHERE `+clause+` ORDER BY updated_at DESC, id LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.DistillDoc{}
	for rows.Next() {
		doc, err := scanDistillDoc(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, doc)
	}
	return out, total, rows.Err()
}

// ListDistillDocsByStatus is the scheduler-oriented convenience wrapper.
func (s *Store) ListDistillDocsByStatus(ctx context.Context, status domain.DistillStatus, limit int) ([]domain.DistillDoc, error) {
	if !status.Valid() {
		return nil, fmt.Errorf("invalid distill doc status %q", status)
	}
	docs, _, err := s.ListDistillDocs(ctx, domain.DistillDocFilter{Status: status, Limit: limit})
	return docs, err
}

// CountDistillDocsByStatus returns counts for every valid status (zeros
// included).
func (s *Store) CountDistillDocsByStatus(ctx context.Context) (map[domain.DistillStatus]int, error) {
	out := map[domain.DistillStatus]int{
		domain.DistillStatusPending:     0,
		domain.DistillStatusRunning:     0,
		domain.DistillStatusReady:       0,
		domain.DistillStatusNeedsReview: 0,
		domain.DistillStatusFailed:      0,
		domain.DistillStatusStale:       0,
	}
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM cve_distill_docs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		if domain.DistillStatus(status).Valid() {
			out[domain.DistillStatus(status)] = count
		}
	}
	return out, rows.Err()
}

// distillDocStateOnly clears unpersisted content before state validation so a
// caller cannot fail a state upsert with title/JSON/hash/model values that the
// state write never stores.
func distillDocStateOnly(d domain.DistillDoc) domain.DistillDoc {
	d.SourceHash = ""
	d.Model = ""
	d.PromptVersion = ""
	d.ProviderProfileID = ""
	d.SchemaVersion = domain.DistillSchemaVersion
	d.Trust = domain.KnowledgeTrustDerived
	d.VerifiedBy = ""
	d.VerifiedAt = time.Time{}
	d.LicenseNote = ""
	d.ContentHash = ""
	d.Title = ""
	d.VulnClass = ""
	d.CWEJSON = "[]"
	d.CAPECJSON = "[]"
	d.RootCause = ""
	d.AffectedComponent = ""
	d.PreconditionsJSON = "[]"
	d.AttackPrimitive = ""
	d.DataFlow = ""
	d.ExploitationMethodologyJSON = "[]"
	d.MethodologyText = ""
	d.ConstraintsJSON = "[]"
	d.FailureModesJSON = "[]"
	d.Detection = ""
	d.Remediation = ""
	d.ReferencesJSON = "[]"
	d.FutureTargetHypothesesJSON = "[]"
	d.UnresolvedGapsJSON = "[]"
	d.SourcesJSON = "[]"
	d.ProvenanceJSON = "{}"
	d.DocJSON = "{}"
	d.Confidence = 0
	return d
}

// UpdateDistillDocState creates a state-only placeholder row or updates only
// state fields (status/attempts/error/completed/knowledge IDs). It never writes
// a ready doc: ready rows must go through PublishDistillDoc so ideas, lake
// visibility and FTS publish atomically. State updates preserve the existing
// document identity, version and content metadata.
func (s *Store) UpdateDistillDocState(ctx context.Context, doc domain.DistillDoc) error {
	doc.CVEID = normalizeCVEID(doc.CVEID)
	if doc.Status == "" {
		doc.Status = domain.DistillStatusPending
	}
	if !doc.Status.Valid() {
		return fmt.Errorf("invalid distill doc status %q", doc.Status)
	}
	if doc.Status == domain.DistillStatusReady {
		return fmt.Errorf("distill doc state cannot set status ready; use PublishDistillDoc")
	}
	if doc.ID == "" {
		doc.ID = "kdoc_" + uuid.NewString()
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	if doc.Trust == "" {
		doc.Trust = domain.KnowledgeTrustDerived
	}
	if strings.TrimSpace(doc.SchemaVersion) == "" {
		doc.SchemaVersion = domain.DistillSchemaVersion
	}
	now := s.nowUTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var existingID, existingCreated string
	var existingVersion int
	err = tx.QueryRowContext(ctx, `SELECT id, version, created_at FROM cve_distill_docs WHERE cve_id=?`, doc.CVEID).
		Scan(&existingID, &existingVersion, &existingCreated)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		doc.Version = 1
		if doc.CreatedAt.IsZero() {
			doc.CreatedAt = now
		}
		if doc.UpdatedAt.IsZero() {
			doc.UpdatedAt = now
		}
		stateDoc := distillDocStateOnly(doc)
		if err := stateDoc.Validate(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO cve_distill_docs
			(id, cve_id, status, version, attempts, last_error, last_run_id, knowledge_item_id,
			 created_at, updated_at, completed_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			doc.ID, doc.CVEID, string(doc.Status), doc.Version, doc.Attempts, doc.LastError,
			doc.LastRunID, doc.KnowledgeItemID, formatTime(doc.CreatedAt),
			formatTime(doc.UpdatedAt), formatOptionalTime(doc.CompletedAt))
		if err != nil {
			return mapConstraintErr(err)
		}
	case err != nil:
		return err
	default:
		doc.ID = existingID
		doc.Version = existingVersion
		doc.CreatedAt = parseTime(existingCreated)
		if doc.CreatedAt.IsZero() {
			doc.CreatedAt = now
		}
		doc.UpdatedAt = now
		stateDoc := distillDocStateOnly(doc)
		if err := stateDoc.Validate(); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE cve_distill_docs SET status=?, attempts=?,
			last_error=?, last_run_id=?,
			knowledge_item_id=CASE WHEN ?<>'' THEN ? ELSE knowledge_item_id END,
			completed_at=?, updated_at=? WHERE id=?`,
			string(doc.Status), doc.Attempts, doc.LastError, doc.LastRunID,
			doc.KnowledgeItemID, doc.KnowledgeItemID, formatOptionalTime(doc.CompletedAt),
			formatTime(doc.UpdatedAt), doc.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: distill doc %s state update affected %d rows", ErrConflict, doc.ID, n)
		}
	}
	return tx.Commit()
}

// PublishDistillDoc atomically upserts a ready document, replaces its ideas,
// and flips every linked knowledge item to published. Any statement failure
// rolls the whole publish back, including the visibility flips.
func (s *Store) PublishDistillDoc(ctx context.Context, doc domain.DistillDoc, ideas []domain.AttackIdea) error {
	if doc.Status == "" {
		doc.Status = domain.DistillStatusReady
	}
	now := s.nowUTC()
	doc = normalizeDistillDoc(doc, now)
	incomingID := doc.ID
	if doc.ID == "" {
		doc.ID = "kdoc_" + uuid.NewString()
	}
	if doc.Status != domain.DistillStatusReady {
		return fmt.Errorf("publish requires a ready doc")
	}
	if doc.CompletedAt.IsZero() {
		doc.CompletedAt = now
	}
	if len(ideas) == 0 && len(doc.Ideas) > 0 {
		ideas = doc.Ideas
	}
	normalizedIdeas := make([]domain.AttackIdea, 0, len(ideas))
	ideaLakeIDs := make(map[string]string, len(ideas)+1)
	if lakeID := strings.TrimSpace(doc.KnowledgeItemID); lakeID != "" {
		ideaLakeIDs[lakeID] = doc.ID
	}
	for _, idea := range ideas {
		idea = normalizeAttackIdea(idea, doc, now)
		lakeID := strings.TrimSpace(idea.KnowledgeItemID)
		if lakeID == "" {
			return fmt.Errorf("publish: idea %s has no knowledge item id", idea.ID)
		}
		if strings.TrimSpace(idea.ContentHash) == "" {
			return fmt.Errorf("publish: idea %s has no content hash", idea.ID)
		}
		if prev, ok := ideaLakeIDs[lakeID]; ok {
			return fmt.Errorf("publish: %s and %s share knowledge item %s", prev, idea.ID, lakeID)
		}
		ideaLakeIDs[lakeID] = idea.ID
		normalizedIdeas = append(normalizedIdeas, idea)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var existingID, existingCreated, existingContentHash string
	var existingVersion int
	err = tx.QueryRowContext(ctx, `SELECT id, version, created_at, content_hash FROM cve_distill_docs WHERE cve_id=?`, doc.CVEID).
		Scan(&existingID, &existingVersion, &existingCreated, &existingContentHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		doc.Version = 1
	case err != nil:
		return err
	default:
		if incomingID != "" && incomingID != existingID {
			return fmt.Errorf("%w: publish doc id %s does not match existing %s", ErrConflict, incomingID, existingID)
		}
		doc.ID = existingID
		for idx := range normalizedIdeas {
			normalizedIdeas[idx].DocID = doc.ID
		}
		if existingContentHash != "" {
			doc.Version = existingVersion + 1
		} else {
			doc.Version = existingVersion
		}
		doc.CreatedAt = parseTime(existingCreated)
		if doc.CreatedAt.IsZero() {
			doc.CreatedAt = now
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM cve_attack_ideas WHERE doc_id=? OR cve_id=?`, existingID, doc.CVEID); err != nil {
			return err
		}
		doc.UpdatedAt = now
		if err := doc.Validate(); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE cve_distill_docs SET id=?, status=?, version=?,
			source_hash=?, model=?, prompt_version=?, schema_version=?, provider_profile_id=?,
			trust=?, license_note=?, content_hash=?, knowledge_item_id=?, title=?, vuln_class=?,
			cwe_json=?, capec_json=?, root_cause=?, affected_component=?, preconditions_json=?,
			attack_primitive=?, data_flow=?, exploitation_methodology_json=?, methodology_text=?,
			constraints_json=?, failure_modes_json=?, detection=?, remediation=?, references_json=?,
			future_target_hypotheses_json=?, unresolved_gaps_json=?, sources_json=?,
			provenance_json=?, doc_json=?, confidence=?, attempts=?, last_error=?, last_run_id=?,
			created_at=?, updated_at=?, completed_at=?, verified_by=?, verified_at=? WHERE id=?`,
			doc.ID, string(doc.Status), doc.Version, doc.SourceHash, doc.Model, doc.PromptVersion,
			doc.SchemaVersion, doc.ProviderProfileID, string(doc.Trust), doc.LicenseNote,
			doc.ContentHash, doc.KnowledgeItemID, doc.Title, doc.VulnClass, doc.CWEJSON,
			doc.CAPECJSON, doc.RootCause, doc.AffectedComponent, doc.PreconditionsJSON,
			doc.AttackPrimitive, doc.DataFlow, doc.ExploitationMethodologyJSON, doc.MethodologyText,
			doc.ConstraintsJSON, doc.FailureModesJSON, doc.Detection, doc.Remediation,
			doc.ReferencesJSON, doc.FutureTargetHypothesesJSON, doc.UnresolvedGapsJSON,
			doc.SourcesJSON, doc.ProvenanceJSON, doc.DocJSON, doc.Confidence, doc.Attempts,
			doc.LastError, doc.LastRunID, formatTime(doc.CreatedAt), formatTime(doc.UpdatedAt),
			formatTime(doc.CompletedAt), doc.VerifiedBy, formatOptionalTime(doc.VerifiedAt), existingID)
		if err != nil {
			return mapConstraintErr(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: distill doc %s publish affected %d rows", ErrConflict, doc.ID, n)
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		doc.UpdatedAt = now
		if err := doc.Validate(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cve_distill_docs (`+distillDocCols+`)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			doc.ID, doc.CVEID, string(doc.Status), doc.Version, doc.SourceHash, doc.Model,
			doc.PromptVersion, doc.SchemaVersion, doc.ProviderProfileID, string(doc.Trust),
			doc.LicenseNote, doc.ContentHash, doc.KnowledgeItemID, doc.Title, doc.VulnClass,
			doc.CWEJSON, doc.CAPECJSON, doc.RootCause, doc.AffectedComponent, doc.PreconditionsJSON,
			doc.AttackPrimitive, doc.DataFlow, doc.ExploitationMethodologyJSON, doc.MethodologyText,
			doc.ConstraintsJSON, doc.FailureModesJSON, doc.Detection, doc.Remediation,
			doc.ReferencesJSON, doc.FutureTargetHypothesesJSON, doc.UnresolvedGapsJSON,
			doc.SourcesJSON, doc.ProvenanceJSON, doc.DocJSON, doc.Confidence, doc.Attempts,
			doc.LastError, doc.LastRunID, formatTime(doc.CreatedAt), formatTime(doc.UpdatedAt),
			formatTime(doc.CompletedAt), doc.VerifiedBy, formatOptionalTime(doc.VerifiedAt)); err != nil {
			return mapConstraintErr(err)
		}
	}
	for _, idea := range normalizedIdeas {
		if err := idea.Validate(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cve_attack_ideas (`+distillIdeaCols+`)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			idea.ID, idea.DocID, idea.CVEID, idea.VulnClass, idea.Title, idea.PatternType,
			idea.AppliesWhenJSON, idea.AppliesWhenText, idea.TargetCluesJSON, idea.TargetCluesText,
			idea.SourceCodeSignalsJSON, idea.SourceCodeSignalsText, idea.GrepHeuristicsJSON,
			idea.GrepHeuristicsText, idea.AttackHypothesis, idea.SuggestedProbesJSON,
			idea.CitationsJSON, idea.ToolsJSON, idea.ToolsCSV, idea.ToolsText, idea.CWEJSON, idea.CWECSV,
			idea.CWEText, idea.CAPECJSON, idea.CAPECCSV, idea.CAPECText,
			idea.AttackTechniqueIDsJSON, idea.AttackTechniqueIDsCSV, idea.AttackTechniquesText,
			idea.Confidence, string(idea.Trust), idea.ContentHash,
			idea.KnowledgeItemID, idea.ProvenanceJSON, formatTime(idea.CreatedAt),
			formatTime(idea.UpdatedAt), idea.VerifiedBy, formatOptionalTime(idea.VerifiedAt)); err != nil {
			return mapConstraintErr(err)
		}
	}
	ids := make([]string, 0, len(normalizedIdeas)+1)
	seen := map[string]bool{}
	for _, id := range append([]string{doc.KnowledgeItemID}, ideaKnowledgeItemIDs(normalizedIdeas)...) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, `UPDATE knowledge_items SET visibility='published', updated_at=?
			WHERE id=? AND visibility IN ('published','provisional')`, formatTime(now), id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("publish: knowledge item %s was not flipped to published", id)
		}
	}
	return tx.Commit()
}

func ideaKnowledgeItemIDs(ideas []domain.AttackIdea) []string {
	out := make([]string, 0, len(ideas))
	for _, idea := range ideas {
		out = append(out, idea.KnowledgeItemID)
	}
	return out
}

// DeleteDistillDoc removes a document (ideas cascade; FTS triggers fire) and
// reports ErrNotFound when the CVE has no document.
func (s *Store) DeleteDistillDoc(ctx context.Context, cveID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cve_distill_docs WHERE cve_id=?`, normalizeCVEID(cveID))
	if err != nil {
		return err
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

// DeleteDistillDocByID removes a document by ID.
func (s *Store) DeleteDistillDocByID(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cve_distill_docs WHERE id=?`, id)
	if err != nil {
		return err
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

func scanDistillRun(sc scanner) (domain.DistillRun, error) {
	var r domain.DistillRun
	var trigger, status, created, started, completed, updated string
	if err := sc.Scan(&r.ID, &trigger, &status, &r.RequestedBy, &r.Model, &r.PromptVersion,
		&r.CVEIDsJSON, &r.DocsCompiled, &r.DocsSkipped, &r.DocsFailed, &r.TokensInput,
		&r.TokensOutput, &r.Error, &started, &completed, &created, &updated); err != nil {
		return r, err
	}
	r.Trigger = domain.DistillTrigger(trigger)
	if !r.Trigger.Valid() {
		return domain.DistillRun{}, fmt.Errorf("stored distill run %s has invalid trigger %q", r.ID, trigger)
	}
	r.Status = domain.DistillRunStatus(status)
	if !r.Status.Valid() {
		return domain.DistillRun{}, fmt.Errorf("stored distill run %s has invalid status %q", r.ID, status)
	}
	r.CreatedAt = parseTime(created)
	r.StartedAt = parseTime(started)
	r.CompletedAt = parseTime(completed)
	r.UpdatedAt = parseTime(updated)
	return r, nil
}

func normalizeDistillRun(r domain.DistillRun, now time.Time) domain.DistillRun {
	if r.ID == "" {
		r.ID = "drun_" + uuid.NewString()
	}
	if r.Trigger == "" {
		r.Trigger = domain.DistillTriggerManual
	}
	if r.Status == "" {
		r.Status = domain.DistillRunQueued
	}
	if strings.TrimSpace(r.RequestedBy) == "" {
		r.RequestedBy = "operator"
	}
	r.CVEIDsJSON = defaultJSON(r.CVEIDsJSON, "[]")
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

// CreateDistillRun inserts a compile run row.
func (s *Store) CreateDistillRun(ctx context.Context, run domain.DistillRun) error {
	run = normalizeDistillRun(run, s.nowUTC())
	if err := run.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cve_distill_runs (`+distillRunCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		run.ID, string(run.Trigger), string(run.Status), run.RequestedBy, run.Model,
		run.PromptVersion, run.CVEIDsJSON, run.DocsCompiled, run.DocsSkipped, run.DocsFailed,
		run.TokensInput, run.TokensOutput, run.Error, formatOptionalTime(run.StartedAt),
		formatOptionalTime(run.CompletedAt), formatTime(run.CreatedAt), formatTime(run.UpdatedAt))
	return mapConstraintErr(err)
}

// UpdateDistillRun updates an existing compile run.
func (s *Store) UpdateDistillRun(ctx context.Context, run domain.DistillRun) error {
	if run.CreatedAt.IsZero() {
		var created string
		err := s.db.QueryRowContext(ctx, `SELECT created_at FROM cve_distill_runs WHERE id=?`, run.ID).Scan(&created)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		run.CreatedAt = parseTime(created)
	}
	run = normalizeDistillRun(run, s.nowUTC())
	if run.CreatedAt.IsZero() {
		run.CreatedAt = s.nowUTC()
	}
	if err := run.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cve_distill_runs SET trigger=?, status=?,
		requested_by=?, model=?, prompt_version=?, cve_ids_json=?, docs_compiled=?,
		docs_skipped=?, docs_failed=?, tokens_input=?, tokens_output=?, error=?, started_at=?,
		completed_at=?, created_at=?, updated_at=? WHERE id=?`,
		string(run.Trigger), string(run.Status), run.RequestedBy, run.Model,
		run.PromptVersion, run.CVEIDsJSON, run.DocsCompiled, run.DocsSkipped, run.DocsFailed,
		run.TokensInput, run.TokensOutput, run.Error, formatOptionalTime(run.StartedAt),
		formatOptionalTime(run.CompletedAt), formatTime(run.CreatedAt), formatTime(run.UpdatedAt), run.ID)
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

// GetDistillRun returns a compile run by ID.
func (s *Store) GetDistillRun(ctx context.Context, id string) (*domain.DistillRun, error) {
	run, err := scanDistillRun(s.db.QueryRowContext(ctx,
		`SELECT `+distillRunCols+` FROM cve_distill_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// ListDistillRuns returns recent runs and the total count.
func (s *Store) ListDistillRuns(ctx context.Context, limit, offset int) ([]domain.DistillRun, int, error) {
	limit, offset, err := distillPage(limit, offset)
	if err != nil {
		return nil, 0, err
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_distill_runs`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+distillRunCols+` FROM cve_distill_runs
		ORDER BY created_at DESC, id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []domain.DistillRun{}
	for rows.Next() {
		run, err := scanDistillRun(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, run)
	}
	return out, total, rows.Err()
}

// ListDistillCandidateCVEs returns ready KB CVEs that need a compile: no doc,
// stale docs, a retired prompt version, or failed/needs_review docs whose
// backoff has elapsed.
func (s *Store) ListDistillCandidateCVEs(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = distillDefaultListLimit
	}
	if limit > distillCandidateMax {
		limit = distillCandidateMax
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.cve_id, c.updated_at, d.status, d.attempts,
		d.updated_at, d.prompt_version, d.source_hash
		FROM kb_cves c LEFT JOIN cve_distill_docs d ON d.cve_id=c.cve_id
		WHERE c.status='ready'
		ORDER BY c.updated_at DESC, c.cve_id LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.nowUTC()
	out := []string{}
	for rows.Next() {
		var cveID, kbUpdated string
		var docStatus, docUpdated, promptVersion, sourceHash sql.NullString
		var attempts sql.NullInt64
		if err := rows.Scan(&cveID, &kbUpdated, &docStatus, &attempts, &docUpdated,
			&promptVersion, &sourceHash); err != nil {
			return nil, err
		}
		due := false
		switch domain.DistillStatus(docStatus.String) {
		case "":
			due = true
		case domain.DistillStatusStale:
			due = true
		case domain.DistillStatusReady:
			due = sourceHash.String == ""
		case domain.DistillStatusFailed, domain.DistillStatusNeedsReview:
			updated := parseTime(docUpdated.String)
			if updated.IsZero() {
				due = true
			} else {
				backoff := time.Duration(attempts.Int64) * distillBackoffStep
				if backoff < distillBackoffStep {
					backoff = distillBackoffStep
				}
				if backoff > distillBackoffCap {
					backoff = distillBackoffCap
				}
				due = !updated.Add(backoff).After(now)
			}
		case domain.DistillStatusPending, domain.DistillStatusRunning:
			// A queued/running placeholder with no live job is stale state
			// left by a crash/canceled worker; let the scheduler retry it
			// after the first backoff step. Active jobs are skipped by the
			// scheduler before enqueue.
			updated := parseTime(docUpdated.String)
			if updated.IsZero() {
				due = true
			} else {
				backoff := time.Duration(attempts.Int64) * distillBackoffStep
				if backoff < distillBackoffStep {
					backoff = distillBackoffStep
				}
				if backoff > distillBackoffCap {
					backoff = distillBackoffCap
				}
				due = !updated.Add(backoff).After(now)
			}
		}
		if !due && docStatus.String != "" && promptVersion.String != "" && promptVersion.String != domain.DistillPromptVersionV1 {
			due = true
		}
		if due {
			out = append(out, cveID)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, rows.Err()
}

// KBTTPTechniqueIDs returns the bounded local ATT&CK catalog for distiller
// prompt construction.
func (s *Store) KBTTPTechniqueIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT technique_id FROM kb_ttps
		WHERE technique_id<>'' ORDER BY technique_id LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DistillCorpusStats returns doc/idea/queue counters plus the last run.
func (s *Store) DistillCorpusStats(ctx context.Context) (domain.DistillCorpusStats, error) {
	var stats domain.DistillCorpusStats
	statuses, err := s.CountDistillDocsByStatus(ctx)
	if err != nil {
		return stats, err
	}
	stats.Pending = statuses[domain.DistillStatusPending]
	stats.Running = statuses[domain.DistillStatusRunning]
	stats.Ready = statuses[domain.DistillStatusReady]
	stats.Stale = statuses[domain.DistillStatusStale]
	stats.Failed = statuses[domain.DistillStatusFailed]
	stats.NeedsReview = statuses[domain.DistillStatusNeedsReview]
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs
		WHERE kind='cve_distill' AND status IN ('queued','leased')`).Scan(&stats.QueueActive); err != nil {
		return stats, err
	}
	runs, _, err := s.ListDistillRuns(ctx, 1, 0)
	if err != nil {
		return stats, err
	}
	if len(runs) > 0 {
		stats.LastRun = &runs[0]
	}
	return stats, nil
}

// buildDistillFTSQuery bounds free corpus text to the same 16-term, fully
// quoted prefix form as the U2/KB search.
func buildDistillFTSQuery(raw string) string {
	return buildKBFTSQuery(raw)
}

// SearchAttackIdeas ranks ready/stale corpus ideas. Free text is bounded to 16
// fully quoted terms by buildDistillFTSQuery and always passed to MATCH as one
// bound parameter.
func (s *Store) SearchAttackIdeas(ctx context.Context, q domain.AttackIdeaQuery) ([]domain.AttackIdeaHit, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = distillSearchDefault
	}
	if limit > distillSearchMax {
		limit = distillSearchMax
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	if offset > distillSearchMaxOffset {
		offset = distillSearchMaxOffset
	}
	text := strings.TrimSpace(strings.Join(append([]string{q.Query, q.TargetContext}, q.Stack...), " "))
	fts := buildDistillFTSQuery(text)
	where := []string{"d.status IN ('ready','stale')", "d.trust <> 'untrusted'", "i.trust <> 'untrusted'"}
	args := []any{}
	exact := 0
	if v := strings.TrimSpace(q.CVEID); v != "" {
		where = append(where, "i.cve_id=?")
		args = append(args, normalizeCVEID(v))
		exact++
	}
	if v := strings.TrimSpace(q.VulnClass); v != "" {
		where = append(where, "lower(trim(i.vuln_class))=?")
		args = append(args, strings.ToLower(v))
		exact++
	}
	if v := strings.TrimSpace(q.PatternType); v != "" {
		where = append(where, "lower(trim(i.pattern_type))=?")
		args = append(args, strings.ToLower(v))
		exact++
	}
	if v := strings.TrimSpace(q.CWE); v != "" {
		cwe := strings.ToUpper(v)
		if !strings.HasPrefix(cwe, "CWE-") {
			cwe = "CWE-" + cwe
		}
		if cwe != "CWE-" {
			where = append(where, "instr(i.cwe_csv, ?)>0")
			args = append(args, ","+cwe+",")
			exact++
		}
	}
	if v := strings.TrimSpace(q.Tool); v != "" {
		where = append(where, "instr(i.tools_csv, ?)>0")
		args = append(args, ","+v+",")
		exact++
	}
	if v := strings.TrimSpace(q.Tactic); v != "" {
		rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT technique_id FROM kb_ttps
			WHERE tactic=? AND technique_id<>'' ORDER BY technique_id LIMIT 100`, v)
		if err != nil {
			return nil, err
		}
		ids := []string{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		if len(ids) == 0 {
			return []domain.AttackIdeaHit{}, nil
		}
		or := make([]string, 0, len(ids))
		for _, id := range ids {
			or = append(or, "instr(i.attack_technique_ids_csv, ?)>0")
			args = append(args, ","+id+",")
		}
		where = append(where, "("+strings.Join(or, " OR ")+")")
		exact++
	}
	if fts == "" && exact == 0 {
		return []domain.AttackIdeaHit{}, nil
	}
	join := ""
	rankExpr := "0.0"
	order := "i.confidence DESC, i.updated_at DESC, i.id"
	if fts != "" {
		join = " JOIN cve_attack_ideas_fts f ON f.rowid=i.rowid"
		where = append(where, "cve_attack_ideas_fts MATCH ?")
		args = append(args, fts)
		rankExpr = "bm25(cve_attack_ideas_fts)"
		order = "bm25(cve_attack_ideas_fts), i.confidence DESC, i.updated_at DESC, i.id"
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+prefixedCols("i", distillIdeaCols)+`,
		d.version, d.provenance_json, d.content_hash, `+rankExpr+` AS rank
		FROM cve_attack_ideas i JOIN cve_distill_docs d ON d.id=i.doc_id`+join+`
		WHERE `+strings.Join(where, " AND ")+` ORDER BY `+order+` LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AttackIdeaHit{}
	for rows.Next() {
		hit, err := scanAttackIdeaWithExtras(rows)
		if err != nil {
			return nil, err
		}
		hit.Applicability = domain.DistillApplicability(hit.Idea.Confidence, exact, fts != "")
		out = append(out, hit)
	}
	return out, rows.Err()
}

func scanAttackIdeaWithExtras(sc scanner) (domain.AttackIdeaHit, error) {
	var hit domain.AttackIdeaHit
	// scanAttackIdea consumes the idea columns; the extras must be scanned in
	// the same Scan call, so this duplicates the column list with the trailing
	// doc fields.
	var i domain.AttackIdea
	var trust, created, updated, verifiedAt string
	var rank float64
	if err := sc.Scan(&i.ID, &i.DocID, &i.CVEID, &i.VulnClass, &i.Title, &i.PatternType,
		&i.AppliesWhenJSON, &i.AppliesWhenText, &i.TargetCluesJSON, &i.TargetCluesText,
		&i.SourceCodeSignalsJSON, &i.SourceCodeSignalsText, &i.GrepHeuristicsJSON,
		&i.GrepHeuristicsText, &i.AttackHypothesis, &i.SuggestedProbesJSON, &i.CitationsJSON,
		&i.ToolsJSON, &i.ToolsCSV, &i.ToolsText, &i.CWEJSON, &i.CWECSV, &i.CWEText, &i.CAPECJSON,
		&i.CAPECCSV, &i.CAPECText, &i.AttackTechniqueIDsJSON, &i.AttackTechniqueIDsCSV,
		&i.AttackTechniquesText, &i.Confidence, &trust, &i.ContentHash,
		&i.KnowledgeItemID, &i.ProvenanceJSON, &created, &updated, &i.VerifiedBy, &verifiedAt,
		&hit.DocVersion, &hit.DocProvenanceJSON, &hit.DocContentHash, &rank); err != nil {
		return hit, err
	}
	i.Trust = domain.KnowledgeTrust(trust).Effective()
	if !i.Trust.Valid() {
		return hit, fmt.Errorf("stored attack idea %s has invalid trust %q", i.ID, trust)
	}
	i.CreatedAt = parseTime(created)
	i.UpdatedAt = parseTime(updated)
	i.VerifiedAt = parseTime(verifiedAt)
	hit.Idea = i
	hit.Score = -rank
	hit.Applicability = domain.DistillApplicability(i.Confidence, 0, false)
	return hit, nil
}

func prefixedCols(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for idx, part := range parts {
		parts[idx] = prefix + "." + strings.TrimSpace(part)
	}
	return strings.Join(parts, ", ")
}

func distillPage(limit, offset int) (int, int, error) {
	if limit <= 0 {
		limit = distillDefaultListLimit
	}
	if limit > distillMaxListLimit {
		limit = distillMaxListLimit
	}
	if offset < 0 {
		return 0, 0, fmt.Errorf("distill pagination offset must be non-negative")
	}
	if offset > 10000 {
		offset = 10000
	}
	return limit, offset, nil
}
