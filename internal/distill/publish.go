package distill

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const (
	distillSQLTimeLayout         = "2006-01-02T15:04:05.000000000Z"
	distillMaxErrorBytes         = 2048
	distillMaxMethodology        = 20 * 1024
	distillMaxDocJSONBytes       = 512 * 1024
	distillCleanupTimeout        = 5 * time.Second
	distillMaxPromoteNote        = 500
	distillMinPromoteNote        = 10
	distillTrustPromotedEvt      = "cve_distill_trust_promoted"
	distillDeletedEvt            = "cve_distill_deleted"
	distillCleanupFailedEvt      = "cve_distill_cleanup_failed"
	researchProvenanceExtraLimit = 16 * 1024
	researchPublishLicenseNote   = "Fetched public advisory evidence; individual source license notes apply."
)

type distillProvenance struct {
	ProviderProfileID     string          `json:"provider_profile_id"`
	Model                 string          `json:"model"`
	PromptVersion         string          `json:"prompt_version"`
	SchemaVersion         string          `json:"schema_version"`
	SourceHash            string          `json:"source_hash"`
	ContentHash           string          `json:"content_hash"`
	SourceCount           int             `json:"source_count"`
	ReferenceCount        int             `json:"reference_count"`
	TechniqueIDs          []string        `json:"technique_ids,omitempty"`
	ProbeTools            []string        `json:"probe_tools,omitempty"`
	Warnings              []string        `json:"warnings,omitempty"`
	SupersededTrust       string          `json:"superseded_trust,omitempty"`
	SupersededVersion     int             `json:"superseded_version,omitempty"`
	SupersededContentHash string          `json:"superseded_content_hash,omitempty"`
	AutoVerify            json.RawMessage `json:"auto_verify,omitempty"`
}

// ResearchPublishInput is the bounded input for publishing one validated
// research result as a D1 derived document. ProvenanceExtraJSON is a bounded
// JSON object merged into auto_verify.research; only stable IDs/hashes/arrays
// are accepted. Warnings persist structured details on run/evidence rows while
// provenance records only sorted unique warning_codes and warning_count.
type ResearchPublishInput struct {
	CVEID               string
	SourceHash          string
	ProviderProfileID   string
	Model               string
	PromptVersion       string
	RunID               string
	Output              agents.DistillerOutput
	ProvenanceExtraJSON string
	Warnings            []domain.AutoWarning
}

type researchSourceHashProvenance struct {
	SourceKey  string `json:"source_key"`
	URLHash    string `json:"url_hash"`
	RawSHA256  string `json:"raw_sha256"`
	TextSHA256 string `json:"text_sha256"`
}

type researchCatalogHashesProvenance struct {
	TechniqueCatalogHash string `json:"technique_catalog_hash"`
	ProbeToolsHash       string `json:"probe_tools_hash"`
}

type distillOutputHashPayload struct {
	CVEID             string                 `json:"cve_id"`
	SourceHash        string                 `json:"source_hash"`
	Model             string                 `json:"model"`
	PromptVersion     string                 `json:"prompt_version"`
	SchemaVersion     string                 `json:"schema_version"`
	ProviderProfileID string                 `json:"provider_profile_id"`
	Output            agents.DistillerOutput `json:"output"`
}

type distillIdeaHashPayload struct {
	CVEID             string               `json:"cve_id"`
	SourceHash        string               `json:"source_hash"`
	Model             string               `json:"model"`
	PromptVersion     string               `json:"prompt_version"`
	SchemaVersion     string               `json:"schema_version"`
	ProviderProfileID string               `json:"provider_profile_id"`
	Idea              agents.DistillerIdea `json:"idea"`
}

type distillTrustEventPayload struct {
	CVEID            string   `json:"cve_id"`
	DocID            string   `json:"doc_id"`
	Version          int      `json:"version"`
	ContentHash      string   `json:"content_hash"`
	KnowledgeItemIDs []string `json:"knowledge_item_ids"`
	From             string   `json:"from"`
	To               string   `json:"to"`
}

type distillDeletedEventPayload struct {
	CVEID       string `json:"cve_id"`
	DocID       string `json:"doc_id"`
	Version     int    `json:"version"`
	ContentHash string `json:"content_hash"`
}

type distillCleanupFailedEventPayload struct {
	CVEID            string   `json:"cve_id"`
	DocID            string   `json:"doc_id"`
	Version          int      `json:"version"`
	Phase            string   `json:"phase"`
	KnowledgeItemIDs []string `json:"knowledge_item_ids"`
	Error            string   `json:"error"`
}

// sanitizeDistillerOutput applies the capture sanitizer plus the operator
// redactor to every model-produced field. A nil redactor fails closed.
func (s *Service) sanitizeDistillerOutput(out agents.DistillerOutput, apiKey string, headers map[string]string) (agents.DistillerOutput, error) {
	var zero agents.DistillerOutput
	if s.Redactor == nil {
		return zero, trajectory.ErrRedactorRequired
	}
	redactor := s.Redactor.Clone()
	if apiKey != "" {
		redactor.AddSecret(apiKey)
	}
	for _, value := range headers {
		if value != "" {
			redactor.AddSecret(value)
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return zero, fmt.Errorf("distill: encode model output: %w", err)
	}
	clean, err := trajectory.SanitizeForCapture(redactor, raw)
	if err != nil {
		return zero, fmt.Errorf("distill: sanitize model output: %w", err)
	}
	var parsed agents.DistillerOutput
	if err := json.Unmarshal(clean, &parsed); err != nil {
		return zero, fmt.Errorf("distill: sanitized model output is not valid JSON")
	}
	return parsed, nil
}

func sanitizeErrorText(redactor *vault.Redactor, apiKey string, headers map[string]string, err error) string {
	if err == nil {
		return ""
	}
	if redactor == nil {
		return "distiller error"
	}
	clone := redactor.Clone()
	if apiKey != "" {
		clone.AddSecret(apiKey)
	}
	for _, value := range headers {
		if value != "" {
			clone.AddSecret(value)
		}
	}
	clean, cleanErr := trajectory.SanitizeForCapture(clone, []byte(err.Error()))
	if cleanErr != nil {
		return "distiller error"
	}
	bounded, _ := truncateBytesWithFlag(strings.TrimSpace(string(clean)), distillMaxErrorBytes)
	if bounded == "" {
		return "distiller error"
	}
	return bounded
}

func (s *Service) buildPublishedDoc(existing *domain.DistillDoc, settings domain.DistillSettings, bundle SourceBundle, out agents.DistillerOutput, runID string) (domain.DistillDoc, []domain.AttackIdea, error) {
	return s.buildPublishedDocWithAutoVerify(existing, settings, bundle, out, runID, nil)
}

func (s *Service) buildPublishedDocWithAutoVerify(existing *domain.DistillDoc, settings domain.DistillSettings, bundle SourceBundle, out agents.DistillerOutput, runID string, autoVerify json.RawMessage) (domain.DistillDoc, []domain.AttackIdea, error) {
	now := s.nowUTC()
	docID := ""
	if existing != nil {
		docID = existing.ID
	}
	if docID == "" {
		docID = "kdoc_" + uuid.NewString()
	}
	version := 1
	attempts := 1
	if existing != nil {
		if existing.Version > 0 {
			version = existing.Version
		}
		if existing.ContentHash != "" {
			version = existing.Version + 1
		}
		attempts = existing.Attempts + 1
	}
	if version < 1 {
		version = 1
	}

	contentHash, err := computeOutputHash(bundle.CVEID, bundle.SourceHash, settings, out)
	if err != nil {
		return domain.DistillDoc{}, nil, err
	}
	provenance := distillProvenance{
		ProviderProfileID: settings.ProviderProfileID,
		Model:             settings.Model,
		PromptVersion:     settings.PromptVersion,
		SchemaVersion:     domain.DistillSchemaVersion,
		SourceHash:        bundle.SourceHash,
		ContentHash:       contentHash,
		SourceCount:       len(bundle.Sources),
		ReferenceCount:    len(bundle.References),
		Warnings:          bundle.Warnings,
		AutoVerify:        autoVerify,
	}
	for _, technique := range bundle.TechniqueCatalog {
		provenance.TechniqueIDs = append(provenance.TechniqueIDs, technique.ID)
	}
	provenance.ProbeTools = append(provenance.ProbeTools, bundle.ProbeTools...)
	if existing != nil && existing.EffectiveTrust() == domain.KnowledgeTrustVerified {
		provenance.SupersededTrust = string(domain.KnowledgeTrustVerified)
		provenance.SupersededVersion = existing.Version
		provenance.SupersededContentHash = existing.ContentHash
	}
	provenanceJSON, err := json.Marshal(provenance)
	if err != nil {
		return domain.DistillDoc{}, nil, fmt.Errorf("distill: encode provenance: %w", err)
	}
	if len(provenanceJSON) > 64*1024 {
		return domain.DistillDoc{}, nil, errors.New("distill: provenance exceeds 64 KiB")
	}

	sourcesJSON, err := json.Marshal(hashSources(bundle.Sources))
	if err != nil {
		return domain.DistillDoc{}, nil, fmt.Errorf("distill: encode sources: %w", err)
	}
	docJSON, err := json.Marshal(out)
	if err != nil {
		return domain.DistillDoc{}, nil, fmt.Errorf("distill: encode document snapshot: %w", err)
	}
	if len(docJSON) > distillMaxDocJSONBytes {
		return domain.DistillDoc{}, nil, errors.New("distill: document snapshot exceeds 512 KiB")
	}
	methodology := strings.Join(out.ExploitationMethodology, "\n")
	methodology, _ = truncateBytesWithFlag(methodology, distillMaxMethodology)

	referencesJSON, err := json.Marshal(out.References)
	if err != nil {
		return domain.DistillDoc{}, nil, fmt.Errorf("distill: encode references: %w", err)
	}
	doc := domain.DistillDoc{
		ID:                          docID,
		CVEID:                       bundle.CVEID,
		Status:                      domain.DistillStatusReady,
		Version:                     version,
		SourceHash:                  bundle.SourceHash,
		Model:                       settings.Model,
		PromptVersion:               settings.PromptVersion,
		SchemaVersion:               domain.DistillSchemaVersion,
		ProviderProfileID:           settings.ProviderProfileID,
		Trust:                       domain.KnowledgeTrustDerived,
		LicenseNote:                 bundle.LicenseNote,
		ContentHash:                 contentHash,
		Title:                       out.Title,
		VulnClass:                   out.VulnClass,
		CWEJSON:                     mustJSONArray(out.CWE),
		CAPECJSON:                   mustJSONArray(out.CAPEC),
		RootCause:                   out.RootCause,
		AffectedComponent:           out.AffectedComponent,
		PreconditionsJSON:           mustJSONArray(out.Preconditions),
		AttackPrimitive:             out.AttackPrimitive,
		DataFlow:                    out.DataFlow,
		ExploitationMethodologyJSON: mustJSONArray(out.ExploitationMethodology),
		MethodologyText:             methodology,
		ConstraintsJSON:             mustJSONArray(out.Constraints),
		FailureModesJSON:            mustJSONArray(out.FailureModes),
		Detection:                   out.Detection,
		Remediation:                 out.Remediation,
		ReferencesJSON:              string(referencesJSON),
		FutureTargetHypothesesJSON:  mustJSONArray(out.FutureTargetHypotheses),
		UnresolvedGapsJSON:          mustJSONArray(out.UnresolvedGaps),
		SourcesJSON:                 string(sourcesJSON),
		ProvenanceJSON:              string(provenanceJSON),
		DocJSON:                     string(docJSON),
		Confidence:                  out.Confidence,
		Attempts:                    attempts,
		LastRunID:                   docRunID(runID),
		CreatedAt:                   now,
		UpdatedAt:                   now,
	}
	ideas := make([]domain.AttackIdea, 0, len(out.AttackIdeas))
	for _, sourceIdea := range out.AttackIdeas {
		hash, err := computeIdeaHash(bundle.CVEID, bundle.SourceHash, settings, sourceIdea)
		if err != nil {
			return domain.DistillDoc{}, nil, err
		}
		idea := domain.AttackIdea{
			ID:                     "idea_" + uuid.NewString(),
			DocID:                  doc.ID,
			CVEID:                  bundle.CVEID,
			VulnClass:              out.VulnClass,
			Title:                  sourceIdea.Title,
			PatternType:            sourceIdea.PatternType,
			AppliesWhenJSON:        mustJSONArray(sourceIdea.AppliesWhen),
			TargetCluesJSON:        mustJSONArray(sourceIdea.TargetClues),
			SourceCodeSignalsJSON:  mustJSONArray(sourceIdea.SourceCodeSignals),
			GrepHeuristicsJSON:     mustJSONArray(sourceIdea.GrepHeuristics),
			AttackHypothesis:       sourceIdea.AttackHypothesis,
			SuggestedProbesJSON:    mustJSONArray(sourceIdea.SuggestedProbes),
			CitationsJSON:          mustJSONArray(sourceIdea.Citations),
			ToolsJSON:              mustJSONArray(sourceIdea.Tools),
			CWEJSON:                mustJSONArray(sourceIdea.CWE),
			CAPECJSON:              mustJSONArray(sourceIdea.CAPEC),
			AttackTechniqueIDsJSON: mustJSONArray(sourceIdea.AttackTechniqueIDs),
			Confidence:             sourceIdea.Confidence,
			Trust:                  domain.KnowledgeTrustDerived,
			ContentHash:            hash,
			ProvenanceJSON:         string(provenanceJSON),
			CreatedAt:              now,
			UpdatedAt:              now,
		}
		deriveIdeaValidationFields(&idea)
		ideas = append(ideas, idea)
	}
	doc.Ideas = ideas
	return doc, ideas, nil
}

func computeOutputHash(cveID, sourceHash string, settings domain.DistillSettings, out agents.DistillerOutput) (string, error) {
	raw, err := json.Marshal(distillOutputHashPayload{
		CVEID:             cveID,
		SourceHash:        sourceHash,
		Model:             settings.Model,
		PromptVersion:     settings.PromptVersion,
		SchemaVersion:     domain.DistillSchemaVersion,
		ProviderProfileID: settings.ProviderProfileID,
		Output:            out,
	})
	if err != nil {
		return "", fmt.Errorf("distill: encode content hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func computeIdeaHash(cveID, sourceHash string, settings domain.DistillSettings, idea agents.DistillerIdea) (string, error) {
	raw, err := json.Marshal(distillIdeaHashPayload{
		CVEID:             cveID,
		SourceHash:        sourceHash,
		Model:             settings.Model,
		PromptVersion:     settings.PromptVersion,
		SchemaVersion:     domain.DistillSchemaVersion,
		ProviderProfileID: settings.ProviderProfileID,
		Idea:              idea,
	})
	if err != nil {
		return "", fmt.Errorf("distill: encode idea hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func mustJSONArray(value any) string {
	raw, err := json.Marshal(value)
	if err != nil || string(raw) == "null" {
		return "[]"
	}
	return string(raw)
}

// deriveIdeaValidationFields mirrors the store's flattened idea columns so the
// domain validator and the lake ingest see the same CSV/text values. The store
// derives them again on write.
func deriveIdeaValidationFields(idea *domain.AttackIdea) {
	appliesWhen := decodeIdeaStrings(idea.AppliesWhenJSON)
	targetClues := decodeIdeaStrings(idea.TargetCluesJSON)
	signals := decodeIdeaStrings(idea.SourceCodeSignalsJSON)
	grep := decodeIdeaStrings(idea.GrepHeuristicsJSON)
	tools := decodeIdeaStrings(idea.ToolsJSON)
	cwe := decodeIdeaStrings(idea.CWEJSON)
	capec := decodeIdeaStrings(idea.CAPECJSON)
	attackIDs := decodeIdeaStrings(idea.AttackTechniqueIDsJSON)
	idea.AppliesWhenText = strings.Join(appliesWhen, "\n")
	idea.TargetCluesText = strings.Join(targetClues, "\n")
	idea.SourceCodeSignalsText = strings.Join(signals, "\n")
	idea.GrepHeuristicsText = strings.Join(grep, "\n")
	idea.ToolsCSV = distillCSVValue(tools, false)
	idea.ToolsText = strings.Join(tools, "\n")
	idea.CWECSV = distillCSVValue(cwe, true)
	idea.CWEText = strings.Join(cwe, "\n")
	idea.CAPECCSV = distillCSVValue(capec, true)
	idea.CAPECText = strings.Join(capec, "\n")
	idea.AttackTechniqueIDsCSV = distillCSVValue(attackIDs, true)
	idea.AttackTechniquesText = strings.Join(attackIDs, "\n")
}

func decodeIdeaStrings(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" || raw == "[]" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func distillCSVValue(values []string, upper bool) string {
	if len(values) == 0 {
		return ""
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if upper {
			value = strings.ToUpper(value)
		}
		out = append(out, value)
	}
	return "," + strings.Join(out, ",") + ","
}

// recordCompileFailure records a failed attempt without clobbering a
// concurrent/newer publish. A previously ready/stale document keeps its
// status, content and visibility; only a first-time placeholder (or an
// already failed/needs_review row) is updated via a compare-and-set.
func (s *Service) recordCompileFailure(ctx context.Context, existing *domain.DistillDoc, cveID string, status domain.DistillStatus, safeError, runID string) (string, int, domain.DistillStatus, error) {
	attempts := 1
	if existing != nil {
		attempts = existing.Attempts + 1
	}
	if safeError == "" {
		safeError = "distiller error"
	}
	safeError, _ = truncateBytesWithFlag(safeError, distillMaxErrorBytes)
	// A failed recompile must not hide a previously publishable corpus
	// document. Leave ready/stale content (including verified) untouched and
	// let the job/run record own the failure.
	if existing != nil && existing.ContentHash != "" && existing.Status.Visible() {
		if current, err := s.currentDistillState(ctx, cveID); err == nil {
			return current.ID, current.Version, current.Status, nil
		}
		return existing.ID, existing.Version, existing.Status, nil
	}
	if existing == nil {
		return s.insertFailureStateIfAbsent(ctx, cveID, status, safeError, runID)
	}
	return s.updateFailureStateIfCurrent(ctx, existing, cveID, status, safeError, runID, attempts)
}

func (s *Service) insertFailureStateIfAbsent(ctx context.Context, cveID string, status domain.DistillStatus, safeError, runID string) (string, int, domain.DistillStatus, error) {
	docID := "kdoc_" + uuid.NewString()
	version := 1
	finalStatus := status
	now := s.nowUTC().Format(distillSQLTimeLayout)
	err := s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `INSERT INTO cve_distill_docs
			(id, cve_id, status, version, attempts, last_error, last_run_id, created_at, updated_at)
			SELECT ?,?,?,?,?,?,?,?,?
			WHERE NOT EXISTS (SELECT 1 FROM cve_distill_docs WHERE cve_id=?)`,
			docID, cveID, string(status), version, 1, safeError, runID, now, now, cveID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			snap, err := queryDistillStateTx(ctx, conn, cveID)
			if err == nil {
				docID, version, finalStatus = snap.ID, snap.Version, snap.Status
			}
		}
		return nil
	})
	if err != nil {
		return docID, version, status, fmt.Errorf("distill: record failure state: %w", err)
	}
	return docID, version, finalStatus, nil
}

func (s *Service) updateFailureStateIfCurrent(ctx context.Context, existing *domain.DistillDoc, cveID string, status domain.DistillStatus, safeError, runID string, attempts int) (string, int, domain.DistillStatus, error) {
	finalID := existing.ID
	finalVersion := existing.Version
	finalStatus := status
	now := s.nowUTC().Format(distillSQLTimeLayout)
	err := s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `UPDATE cve_distill_docs SET status=?, attempts=?,
			last_error=?, last_run_id=CASE WHEN ?<>'' THEN ? ELSE last_run_id END,
			updated_at=?, completed_at=''
			WHERE id=? AND cve_id=? AND version=? AND content_hash=? AND status=?`,
			string(status), attempts, safeError, runID, runID, now,
			existing.ID, cveID, existing.Version, existing.ContentHash, string(existing.Status))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			// Another compile published or changed this document; never
			// overwrite the winner with a stale failure state.
			snap, err := queryDistillStateTx(ctx, conn, cveID)
			if err == nil {
				finalID, finalVersion, finalStatus = snap.ID, snap.Version, snap.Status
			}
			return nil
		}
		return nil
	})
	if err != nil {
		return finalID, finalVersion, status, fmt.Errorf("distill: record failure state: %w", err)
	}
	return finalID, finalVersion, finalStatus, nil
}

func (s *Service) currentDistillState(ctx context.Context, cveID string) (distillStateSnapshot, error) {
	var snap distillStateSnapshot
	var status string
	if err := s.Store.DB().QueryRowContext(ctx, `SELECT id, version, status FROM cve_distill_docs WHERE cve_id=?`, cveID).
		Scan(&snap.ID, &snap.Version, &status); err != nil {
		return snap, err
	}
	snap.Status = domain.DistillStatus(status)
	return snap, nil
}

type distillStateSnapshot struct {
	ID      string
	Version int
	Status  domain.DistillStatus
}

func queryDistillStateTx(ctx context.Context, conn *sql.Conn, cveID string) (distillStateSnapshot, error) {
	var snap distillStateSnapshot
	var status string
	if err := conn.QueryRowContext(ctx, `SELECT id, version, status FROM cve_distill_docs WHERE cve_id=?`, cveID).
		Scan(&snap.ID, &snap.Version, &status); err != nil {
		return snap, err
	}
	snap.Status = domain.DistillStatus(status)
	return snap, nil
}

func (s *Service) cleanupNewLakeItems(doc domain.DistillDoc, ideas []domain.AttackIdea) {
	if s == nil || s.Lake == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), distillCleanupTimeout)
	defer cancel()
	_ = s.Lake.DeleteLakeItems(ctx, doc, ideas)
}

func (s *Service) cleanupSupersededLakeItems(previous *domain.DistillDoc) {
	if s == nil || s.Lake == nil || previous == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), distillCleanupTimeout)
	defer cancel()
	if err := s.Lake.DeleteLakeItems(ctx, *previous, previous.Ideas); err != nil {
		_ = s.appendDistillEvent(ctx, distillCleanupFailedEvt, distillCleanupFailedEventPayload{
			CVEID:            previous.CVEID,
			DocID:            previous.ID,
			Version:          previous.Version,
			Phase:            "superseded_lake_cleanup",
			KnowledgeItemIDs: docKnowledgeItemIDs(*previous),
			Error:            sanitizeErrorText(s.Redactor, "", nil, err),
		})
	}
}

// PromoteTrust moves a ready document, its ideas and their lake rows to
// verified. Trust is monotonic; staging requires a 10-500 character note.
func (s *Service) PromoteTrust(ctx context.Context, cveID, note string) (domain.DistillDoc, error) {
	var zero domain.DistillDoc
	if s == nil || s.Store == nil || s.Lake == nil {
		return zero, ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cveID = normalizeDistillCVE(cveID)
	if !distillCVEPattern.MatchString(cveID) {
		return zero, fmt.Errorf("%w: %s", ErrDistillCVENotFound, cveID)
	}
	note = strings.TrimSpace(note)
	if runes := len([]rune(note)); runes < distillMinPromoteNote || runes > distillMaxPromoteNote {
		return zero, fmt.Errorf("distill: promotion note must be between %d and %d characters", distillMinPromoteNote, distillMaxPromoteNote)
	}
	release, err := s.acquireCompileLock(ctx, cveID)
	if err != nil {
		return zero, err
	}
	defer release()
	doc, err := s.Store.GetDistillDocByCVE(ctx, cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %w", ErrDistillCVENotFound, err)
		}
		return zero, err
	}
	if doc.Status != domain.DistillStatusReady {
		return *doc, fmt.Errorf("distill: promotion requires a ready document (status %s)", doc.Status)
	}
	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		return *doc, fmt.Errorf("distill: document %s is already verified", doc.CVEID)
	}
	if doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
		return *doc, fmt.Errorf("distill: promotion requires derived trust (current %s)", doc.EffectiveTrust())
	}
	if err := s.Lake.PromoteLakeTrust(ctx, *doc, doc.Ideas, note); err != nil {
		return *doc, err
	}
	now := s.nowUTC()
	if err := s.promoteTrustAtomic(ctx, doc, now); err != nil {
		return *doc, err
	}
	doc.Trust = domain.KnowledgeTrustVerified
	doc.UpdatedAt = now
	for idx := range doc.Ideas {
		doc.Ideas[idx].Trust = domain.KnowledgeTrustVerified
		doc.Ideas[idx].UpdatedAt = now
	}
	return *doc, nil
}

func (s *Service) promoteTrustAtomic(ctx context.Context, doc *domain.DistillDoc, now time.Time) error {
	// The corpus store exposes state/publish but not a trust-only update; this
	// immediate transaction promotes the doc, its ideas and the audit event
	// together without touching content, version, visibility or FTS text.
	err := s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		formatted := now.Format(distillSQLTimeLayout)
		res, err := conn.ExecContext(ctx, `UPDATE cve_distill_docs SET trust=?, updated_at=?
			WHERE id=? AND version=? AND content_hash=? AND status=? AND trust=?`,
			string(domain.KnowledgeTrustVerified), formatted, doc.ID, doc.Version, doc.ContentHash,
			string(domain.DistillStatusReady), string(domain.KnowledgeTrustDerived))
		if err != nil {
			return fmt.Errorf("distill: promote document trust: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: document changed before promotion", ErrDistillPublishConflict)
		}
		if _, err := conn.ExecContext(ctx, `UPDATE cve_attack_ideas SET trust=?, updated_at=?
			WHERE doc_id=? AND trust=?`, string(domain.KnowledgeTrustVerified), formatted,
			doc.ID, string(domain.KnowledgeTrustDerived)); err != nil {
			return fmt.Errorf("distill: promote idea trust: %w", err)
		}
		raw, err := json.Marshal(distillTrustEventPayload{
			CVEID:            doc.CVEID,
			DocID:            doc.ID,
			Version:          doc.Version,
			ContentHash:      doc.ContentHash,
			KnowledgeItemIDs: docKnowledgeItemIDs(*doc),
			From:             string(domain.KnowledgeTrustDerived),
			To:               string(domain.KnowledgeTrustVerified),
		})
		if err != nil {
			return fmt.Errorf("distill: encode trust audit event: %w", err)
		}
		if _, err := s.Store.AppendEventTx(ctx, conn, domain.Event{
			Ts:          now,
			Kind:        distillTrustPromotedEvt,
			ActorType:   domain.EventActorSystem,
			ActorID:     "distiller",
			PayloadJSON: string(raw),
		}); err != nil {
			return fmt.Errorf("distill: append trust audit event: %w", err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("distill: promote trust: %w", err)
	}
	return nil
}

// DeleteDoc removes the corpus document, ideas, FTS rows and lake items. The
// content-addressed lake blobs are retained for retention.
func (s *Service) DeleteDoc(ctx context.Context, cveID string) error {
	if s == nil || s.Store == nil || s.Lake == nil {
		return ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cveID = normalizeDistillCVE(cveID)
	if !distillCVEPattern.MatchString(cveID) {
		return fmt.Errorf("%w: %s", ErrDistillCVENotFound, cveID)
	}
	release, err := s.acquireCompileLock(ctx, cveID)
	if err != nil {
		return err
	}
	defer release()
	doc, err := s.Store.GetDistillDocByCVE(ctx, cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w", ErrDistillCVENotFound, err)
		}
		return err
	}
	if err := s.Lake.DeleteLakeItems(ctx, *doc, doc.Ideas); err != nil {
		return err
	}
	return s.deleteDocAtomic(ctx, doc)
}

func (s *Service) deleteDocAtomic(ctx context.Context, doc *domain.DistillDoc) error {
	now := s.nowUTC()
	err := s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `DELETE FROM cve_distill_docs
			WHERE cve_id=? AND id=? AND version=? AND content_hash=?`,
			doc.CVEID, doc.ID, doc.Version, doc.ContentHash)
		if err != nil {
			return fmt.Errorf("distill: delete document: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: document changed before deletion", ErrDistillPublishConflict)
		}
		raw, err := json.Marshal(distillDeletedEventPayload{
			CVEID:       doc.CVEID,
			DocID:       doc.ID,
			Version:     doc.Version,
			ContentHash: doc.ContentHash,
		})
		if err != nil {
			return fmt.Errorf("distill: encode delete audit event: %w", err)
		}
		if _, err := s.Store.AppendEventTx(ctx, conn, domain.Event{
			Ts:          now,
			Kind:        distillDeletedEvt,
			ActorType:   domain.EventActorSystem,
			ActorID:     "distiller",
			PayloadJSON: string(raw),
		}); err != nil {
			return fmt.Errorf("distill: append delete audit event: %w", err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("distill: delete document: %w", err)
	}
	return nil
}

func docKnowledgeItemIDs(doc domain.DistillDoc) []string {
	ids := make([]string, 0, len(doc.Ideas)+1)
	seen := make(map[string]bool, len(doc.Ideas)+1)
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	add(doc.KnowledgeItemID)
	for _, idea := range doc.Ideas {
		add(idea.KnowledgeItemID)
	}
	return ids
}

func (s *Service) appendDistillEvent(ctx context.Context, kind string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("distill: encode audit event: %w", err)
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		Ts:          s.nowUTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     "distiller",
		PayloadJSON: string(raw),
	})
	if err != nil {
		return fmt.Errorf("distill: append audit event: %w", err)
	}
	return nil
}

func validResearchRunIDToken(id string) bool {
	if len(id) <= len("cres_") || len(id) > 128 || !strings.HasPrefix(id, "cres_") {
		return false
	}
	for _, r := range id[len("cres_"):] {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func validResearchSourceKey(key string) bool {
	if len(key) == 0 || len(key) > 64 || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		ch := key[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
			continue
		}
		return false
	}
	return true
}

func validResearchSchemaVersion(v string) bool {
	if len(v) == 0 || len(v) > 128 || v[0] < 'a' || v[0] > 'z' {
		return false
	}
	for i := 1; i < len(v); i++ {
		ch := v[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
			continue
		}
		return false
	}
	return true
}

func decodeStrictResearchProvenance(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func parseResearchProvenanceExtra(raw string) (map[string]json.RawMessage, error) {
	extra := map[string]json.RawMessage{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return extra, nil
	}
	if len(trimmed) > researchProvenanceExtraLimit {
		return nil, fmt.Errorf("distill: research provenance extra exceeds %d bytes", researchProvenanceExtraLimit)
	}
	if trimmed[0] != '{' || !json.Valid([]byte(trimmed)) {
		return nil, errors.New("distill: research provenance extra must be a JSON object")
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return nil, errors.New("distill: research provenance extra must be a JSON object")
	}
	for key, value := range decoded {
		switch key {
		case "research_run_id":
			var v string
			if err := json.Unmarshal(value, &v); err != nil || !validResearchRunIDToken(v) {
				return nil, errors.New("distill: research provenance research_run_id is invalid")
			}
		case "evidence_manifest_hash", "prompt_sha256":
			var v string
			if err := json.Unmarshal(value, &v); err != nil || !validSHA256(v) {
				return nil, fmt.Errorf("distill: research provenance %s must be 64 lowercase hex characters", key)
			}
		case "research_schema_version":
			var v string
			if err := json.Unmarshal(value, &v); err != nil || !validResearchSchemaVersion(v) {
				return nil, errors.New("distill: research provenance research_schema_version is invalid")
			}
		case "skill_hashes":
			rawTrimmed := strings.TrimSpace(string(value))
			if len(rawTrimmed) == 0 || rawTrimmed[0] != '[' {
				return nil, errors.New("distill: research provenance skill_hashes must be an array")
			}
			var hashes []string
			if err := json.Unmarshal(value, &hashes); err != nil {
				return nil, errors.New("distill: research provenance skill_hashes must be an array of hashes")
			}
			if len(hashes) > 32 {
				return nil, errors.New("distill: research provenance skill_hashes exceeds 32 items")
			}
			for _, h := range hashes {
				if !validSHA256(h) {
					return nil, errors.New("distill: research provenance skill_hashes items must be 64 lowercase hex characters")
				}
			}
		case "source_hashes":
			rawTrimmed := strings.TrimSpace(string(value))
			if len(rawTrimmed) == 0 || rawTrimmed[0] != '[' {
				return nil, errors.New("distill: research provenance source_hashes must be an array")
			}
			var entries []researchSourceHashProvenance
			if err := decodeStrictResearchProvenance(value, &entries); err != nil {
				return nil, errors.New("distill: research provenance source_hashes must contain only bounded hash entries")
			}
			if len(entries) > 20 {
				return nil, errors.New("distill: research provenance source_hashes exceeds 20 items")
			}
			for _, entry := range entries {
				if !validResearchSourceKey(entry.SourceKey) || !validSHA256(entry.URLHash) ||
					!validSHA256(entry.RawSHA256) || !validSHA256(entry.TextSHA256) {
					return nil, errors.New("distill: research provenance source_hashes entry is invalid")
				}
			}
		case "catalog_hashes":
			var hashes researchCatalogHashesProvenance
			if err := decodeStrictResearchProvenance(value, &hashes); err != nil {
				return nil, errors.New("distill: research provenance catalog_hashes is invalid")
			}
			if !validSHA256(hashes.TechniqueCatalogHash) || !validSHA256(hashes.ProbeToolsHash) {
				return nil, errors.New("distill: research provenance catalog_hashes values must be 64 lowercase hex characters")
			}
		default:
			return nil, fmt.Errorf("distill: unsupported research provenance key %q", key)
		}
		extra[key] = append(json.RawMessage(nil), value...)
	}
	return extra, nil
}

func validateResearchPublishWarnings(warnings []domain.AutoWarning) error {
	if len(warnings) > 64 {
		return fmt.Errorf("distill: research warnings exceed 64 items")
	}
	for i, w := range warnings {
		if err := w.Validate(); err != nil {
			return fmt.Errorf("distill: invalid research warning %d: %w", i, err)
		}
	}
	return nil
}

func researchDistillerRequest(cveID string, out agents.DistillerOutput) agents.DistillerRequest {
	sources := make([]agents.DistillerSource, 0, len(out.References))
	seenSources := map[string]bool{}
	addSource := func(url, title, artifactID, sha, kind string) {
		url = strings.TrimSpace(url)
		artifactID = strings.TrimSpace(artifactID)
		sha = strings.ToLower(strings.TrimSpace(sha))
		title = strings.TrimSpace(title)
		if title == "" {
			title = "Research reference"
		}
		key := url + "\x00" + artifactID + "\x00" + sha
		if url == "" || seenSources[key] {
			return
		}
		seenSources[key] = true
		sources = append(sources, agents.DistillerSource{
			URL: url, Title: title, Kind: kind, ArtifactID: artifactID, SHA256: sha,
		})
	}
	for _, ref := range out.References {
		addSource(ref.URL, ref.Title, ref.ArtifactID, ref.SHA256, "research_reference")
	}
	for _, idea := range out.AttackIdeas {
		for _, citation := range idea.Citations {
			addSource(citation.URL, citation.Title, citation.ArtifactID, citation.SHA256, "research_citation")
		}
	}
	techniques := []agents.DistillerTechnique{}
	seenTechniques := map[string]bool{}
	tools := []string{}
	seenTools := map[string]bool{}
	for _, idea := range out.AttackIdeas {
		for _, id := range idea.AttackTechniqueIDs {
			id = strings.TrimSpace(id)
			if id == "" || seenTechniques[id] {
				continue
			}
			seenTechniques[id] = true
			techniques = append(techniques, agents.DistillerTechnique{ID: id, Name: id})
		}
		for _, tool := range idea.Tools {
			tool = strings.TrimSpace(tool)
			if tool == "" || seenTools[tool] {
				continue
			}
			seenTools[tool] = true
			tools = append(tools, tool)
		}
		for _, probe := range idea.SuggestedProbes {
			tool := strings.TrimSpace(probe.Tool)
			if tool == "" || seenTools[tool] {
				continue
			}
			seenTools[tool] = true
			tools = append(tools, tool)
		}
	}
	return agents.DistillerRequest{
		CVEID:            cveID,
		Sources:          sources,
		TechniqueCatalog: techniques,
		ProbeTools:       tools,
	}
}

func researchSourceBundle(cveID, sourceHash string, out agents.DistillerOutput) SourceBundle {
	request := researchDistillerRequest(cveID, out)
	references := make([]string, 0, len(out.References))
	seen := map[string]bool{}
	for _, ref := range out.References {
		u := strings.TrimSpace(ref.URL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		references = append(references, u)
	}
	return SourceBundle{
		CVEID:            cveID,
		Sources:          request.Sources,
		References:       references,
		TechniqueCatalog: request.TechniqueCatalog,
		ProbeTools:       request.ProbeTools,
		SourceHash:       sourceHash,
		LicenseNote:      researchPublishLicenseNote,
	}
}

func buildResearchAutoVerifyProvenance(extra map[string]json.RawMessage, warnings []domain.AutoWarning) (json.RawMessage, error) {
	block := make(map[string]json.RawMessage, len(extra)+2)
	for k, v := range extra {
		block[k] = append(json.RawMessage(nil), v...)
	}
	codesJSON, err := json.Marshal(domain.WarningCodes(warnings))
	if err != nil {
		return nil, fmt.Errorf("distill: encode research warning codes: %w", err)
	}
	countJSON, err := json.Marshal(len(warnings))
	if err != nil {
		return nil, fmt.Errorf("distill: encode research warning count: %w", err)
	}
	block["warning_codes"] = codesJSON
	block["warning_count"] = countJSON
	rawBlock, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("distill: encode research provenance block: %w", err)
	}
	outer, err := json.Marshal(map[string]json.RawMessage{"research": json.RawMessage(rawBlock)})
	if err != nil {
		return nil, fmt.Errorf("distill: encode auto_verify provenance: %w", err)
	}
	return outer, nil
}

// PublishResearch publishes one validated research result as a D1 derived
// document. It reuses the D1 build/hash/lake/publish transaction boundary,
// records superseded trust when replacing a verified document, and stores only
// stable IDs/hashes/warning codes in provenance. Callers that share a D1
// Service instance own the per-CVE lock through AcquireCVELock.
func (s *Service) PublishResearch(ctx context.Context, in ResearchPublishInput) (domain.DistillDoc, []domain.AttackIdea, error) {
	var zero domain.DistillDoc
	if s == nil || s.Store == nil || s.Lake == nil || s.Redactor == nil {
		return zero, nil, ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	cveID := normalizeDistillCVE(in.CVEID)
	if !distillCVEPattern.MatchString(cveID) {
		return zero, nil, fmt.Errorf("%w: %s", ErrDistillCVENotFound, cveID)
	}
	sourceHash := strings.TrimSpace(in.SourceHash)
	if !validSHA256(sourceHash) {
		return zero, nil, errors.New("distill: research source hash must be 64 lowercase hex characters")
	}
	providerID := strings.TrimSpace(in.ProviderProfileID)
	model := strings.TrimSpace(in.Model)
	promptVersion := strings.TrimSpace(in.PromptVersion)
	if providerID == "" || len(providerID) > 200 {
		return zero, nil, errors.New("distill: research provider_profile_id is required")
	}
	if model == "" || len(model) > 200 {
		return zero, nil, errors.New("distill: research model is required")
	}
	if promptVersion == "" || len(promptVersion) > 200 {
		return zero, nil, errors.New("distill: research prompt_version is required")
	}
	runID := strings.TrimSpace(in.RunID)
	if err := validateRunID(runID); err != nil {
		return zero, nil, err
	}
	if err := validateResearchPublishWarnings(in.Warnings); err != nil {
		return zero, nil, err
	}
	extra, err := parseResearchProvenanceExtra(in.ProvenanceExtraJSON)
	if err != nil {
		return zero, nil, err
	}
	if raw, ok := extra["research_run_id"]; ok {
		var extraRunID string
		if err := json.Unmarshal(raw, &extraRunID); err == nil && runID != "" && extraRunID != runID {
			return zero, nil, errors.New("distill: research provenance run id does not match input run id")
		}
	}
	if raw, ok := extra["evidence_manifest_hash"]; ok {
		var extraManifest string
		if err := json.Unmarshal(raw, &extraManifest); err == nil && extraManifest != sourceHash {
			return zero, nil, errors.New("distill: research provenance evidence_manifest_hash does not match source hash")
		}
	}
	sanitizedOut, err := s.sanitizeDistillerOutput(in.Output, "", nil)
	if err != nil {
		return zero, nil, fmt.Errorf("distill: sanitize research output: %w", err)
	}
	normalizedOut, _, err := agents.ValidateDistillerOutput(sanitizedOut, researchDistillerRequest(cveID, sanitizedOut))
	if err != nil {
		return zero, nil, fmt.Errorf("distill: validate research output: %w", err)
	}
	autoVerify, err := buildResearchAutoVerifyProvenance(extra, in.Warnings)
	if err != nil {
		return zero, nil, err
	}

	var existing *domain.DistillDoc
	existingDoc, err := s.Store.GetDistillDocByCVE(ctx, cveID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zero, nil, fmt.Errorf("distill: load existing document: %w", err)
	}
	if existingDoc != nil {
		existing = existingDoc
	}
	settings := domain.DistillSettings{
		ProviderProfileID: providerID,
		Model:             model,
		PromptVersion:     promptVersion,
	}
	bundle := researchSourceBundle(cveID, sourceHash, normalizedOut)
	doc, ideas, err := s.buildPublishedDocWithAutoVerify(existing, settings, bundle, normalizedOut, runID, autoVerify)
	if err != nil {
		return zero, nil, err
	}
	docItemID, ideaItemIDs, err := s.Lake.IngestDocAndIdeas(ctx, doc, ideas)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return zero, nil, ctxErr
		}
		return zero, nil, fmt.Errorf("distill: ingest research document: %w", err)
	}
	doc.KnowledgeItemID = docItemID
	for idx := range ideas {
		if id := strings.TrimSpace(ideaItemIDs[ideas[idx].ID]); id != "" {
			ideas[idx].KnowledgeItemID = id
		}
	}
	doc.Ideas = ideas
	if err := s.Store.PublishDistillDoc(ctx, doc, ideas); err != nil {
		s.cleanupNewLakeItems(doc, ideas)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return zero, nil, ctxErr
		}
		return zero, nil, fmt.Errorf("%w: %w", ErrDistillPublishConflict, err)
	}
	if existing != nil {
		s.cleanupSupersededLakeItems(existing)
	}
	if persisted, err := s.Store.GetDistillDocByCVE(ctx, cveID); err == nil && persisted != nil {
		return *persisted, persisted.Ideas, nil
	}
	return doc, ideas, nil
}
