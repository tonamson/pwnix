package distill

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/trajectory"
	"rtresearch/internal/vault"
)

const (
	distillSQLTimeLayout    = "2006-01-02T15:04:05.000000000Z"
	distillMaxErrorBytes    = 2048
	distillMaxMethodology   = 20 * 1024
	distillMaxDocJSONBytes  = 512 * 1024
	distillCleanupTimeout   = 5 * time.Second
	distillMaxPromoteNote   = 500
	distillMinPromoteNote   = 10
	distillTrustPromotedEvt = "cve_distill_trust_promoted"
	distillDeletedEvt       = "cve_distill_deleted"
)

type distillProvenance struct {
	ProviderProfileID     string   `json:"provider_profile_id"`
	Model                 string   `json:"model"`
	PromptVersion         string   `json:"prompt_version"`
	SchemaVersion         string   `json:"schema_version"`
	SourceHash            string   `json:"source_hash"`
	ContentHash           string   `json:"content_hash"`
	SourceCount           int      `json:"source_count"`
	ReferenceCount        int      `json:"reference_count"`
	TechniqueIDs          []string `json:"technique_ids,omitempty"`
	ProbeTools            []string `json:"probe_tools,omitempty"`
	Warnings              []string `json:"warnings,omitempty"`
	SupersededTrust       string   `json:"superseded_trust,omitempty"`
	SupersededVersion     int      `json:"superseded_version,omitempty"`
	SupersededContentHash string   `json:"superseded_content_hash,omitempty"`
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

// recordCompileFailure persists the failed attempt while keeping any prior
// document content/version in the row. The status becomes failed or
// needs_review so the scheduler can retry and the old corpus version is not
// served as the current result.
func (s *Service) recordCompileFailure(ctx context.Context, existing *domain.DistillDoc, cveID string, status domain.DistillStatus, safeError, runID string) (string, int, domain.DistillStatus, error) {
	attempts := 1
	docID := ""
	version := 1
	if existing != nil {
		docID = existing.ID
		if existing.Version > 0 {
			version = existing.Version
		}
		attempts = existing.Attempts + 1
	}
	if docID == "" {
		docID = "kdoc_" + uuid.NewString()
	}
	if safeError == "" {
		safeError = "distiller error"
	}
	safeError, _ = truncateBytesWithFlag(safeError, distillMaxErrorBytes)
	state := domain.DistillDoc{
		ID:            docID,
		CVEID:         cveID,
		Status:        status,
		Version:       version,
		SchemaVersion: domain.DistillSchemaVersion,
		Trust:         domain.KnowledgeTrustDerived,
		Attempts:      attempts,
		LastError:     safeError,
		LastRunID:     runID,
	}
	if err := s.Store.UpdateDistillDocState(ctx, state); err != nil {
		return docID, version, status, fmt.Errorf("distill: record failure state: %w", err)
	}
	return docID, version, status, nil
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
	_ = s.Lake.DeleteLakeItems(ctx, *previous, previous.Ideas)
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
	if err := s.promoteTrustRows(ctx, doc, now); err != nil {
		return *doc, err
	}
	doc.Trust = domain.KnowledgeTrustVerified
	doc.UpdatedAt = now
	for idx := range doc.Ideas {
		doc.Ideas[idx].Trust = domain.KnowledgeTrustVerified
		doc.Ideas[idx].UpdatedAt = now
	}
	if err := s.appendDistillEvent(ctx, distillTrustPromotedEvt, distillTrustEventPayload{
		CVEID:            doc.CVEID,
		DocID:            doc.ID,
		Version:          doc.Version,
		ContentHash:      doc.ContentHash,
		KnowledgeItemIDs: docKnowledgeItemIDs(*doc),
		From:             string(domain.KnowledgeTrustDerived),
		To:               string(domain.KnowledgeTrustVerified),
	}); err != nil {
		return *doc, err
	}
	return *doc, nil
}

func (s *Service) promoteTrustRows(ctx context.Context, doc *domain.DistillDoc, now time.Time) error {
	// The corpus store exposes state/publish but not a trust-only update; this
	// transaction promotes the doc and its ideas together without touching
	// content, version, visibility or FTS text.
	tx, err := s.Store.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("distill: promote trust: %w", err)
	}
	defer tx.Rollback()
	formatted := now.Format(distillSQLTimeLayout)
	res, err := tx.ExecContext(ctx, `UPDATE cve_distill_docs SET trust=?, updated_at=?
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
	if _, err := tx.ExecContext(ctx, `UPDATE cve_attack_ideas SET trust=?, updated_at=?
		WHERE doc_id=? AND trust=?`, string(domain.KnowledgeTrustVerified), formatted,
		doc.ID, string(domain.KnowledgeTrustDerived)); err != nil {
		return fmt.Errorf("distill: promote idea trust: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("distill: promote trust commit: %w", err)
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
	if err := s.Store.DeleteDistillDoc(ctx, cveID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w", ErrDistillCVENotFound, err)
		}
		return err
	}
	return s.appendDistillEvent(ctx, distillDeletedEvt, distillDeletedEventPayload{
		CVEID:       doc.CVEID,
		DocID:       doc.ID,
		Version:     doc.Version,
		ContentHash: doc.ContentHash,
	})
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
