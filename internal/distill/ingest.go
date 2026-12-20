// Package distill implements the V2 D1 CVE knowledge distiller. This file
// owns the boundary between a compiled distill document/attack ideas and the
// U7 knowledge lake: provisional ingest, cleanup, trust promotion and the
// canonical retrieval text written to the encrypted content blob.
package distill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/knowledge"
	"pwnix/internal/store"
)

const (
	lakeMediaType = "text/markdown"
	lakeTitleMax  = 255
)

// LakeIngestor writes distiller artifacts to the knowledge lake. Knowledge is
// required. Now is reserved for deterministic callers/tests; the underlying
// knowledge.Service owns row timestamps.
type LakeIngestor struct {
	Knowledge *knowledge.Service
	Now       func() time.Time

	promoteMu sync.Mutex
}

func (s *LakeIngestor) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *LakeIngestor) check() error {
	if s == nil || s.Knowledge == nil {
		return errors.New("distill: knowledge service is required")
	}
	if s.Knowledge.Store == nil {
		return errors.New("distill: knowledge store is required")
	}
	return nil
}

// IngestDocAndIdeas ingests one derived document and its attack ideas as
// provisional knowledge items and returns their lake IDs. Every row is
// ingested through knowledge.Service.Ingest, so content/metadata are redacted
// and bounded before persistence. On a later failure, rows created by this
// call are deleted again (blobs are content-addressed and retained); a failed
// call therefore cannot leave a partially ingested corpus visible.
func (s *LakeIngestor) IngestDocAndIdeas(ctx context.Context, doc domain.DistillDoc, ideas []domain.AttackIdea) (docItemID string, ideaItemIDs map[string]string, err error) {
	if err := s.check(); err != nil {
		return "", nil, err
	}
	if ctx == nil {
		return "", nil, errors.New("distill: context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(doc.ProvenanceJSON) == "" {
		return "", nil, errors.New("distill: document provenance is required")
	}
	if strings.TrimSpace(doc.LicenseNote) == "" {
		return "", nil, errors.New("distill: document license note is required")
	}
	doc = normalizeDistillDocForLake(doc)
	validationDoc := doc
	if validationDoc.Status == domain.DistillStatusReady {
		// Ingest happens before the publish transaction, so a ready payload is
		// valid input even though its knowledge_item_id is not assigned yet.
		validationDoc.Status = domain.DistillStatusRunning
	}
	if err := validationDoc.Validate(); err != nil {
		return "", nil, fmt.Errorf("distill: invalid document: %w", err)
	}
	if strings.TrimSpace(doc.Title) == "" {
		return "", nil, errors.New("distill: document title is required")
	}
	docContent, docProvenance, err := lakeDocPayload(doc)
	if err != nil {
		return "", nil, err
	}

	prepared := make([]domain.AttackIdea, 0, len(ideas))
	seen := make(map[string]bool, len(ideas))
	for _, idea := range ideas {
		idea = normalizeAttackIdeaForLake(idea, doc)
		if err := idea.Validate(); err != nil {
			return "", nil, fmt.Errorf("distill: invalid attack idea: %w", err)
		}
		if idea.DocID != doc.ID || idea.CVEID != doc.CVEID {
			return "", nil, fmt.Errorf("distill: attack idea %s does not belong to %s", idea.ID, doc.ID)
		}
		if seen[idea.ID] {
			return "", nil, fmt.Errorf("distill: duplicate attack idea id %s", idea.ID)
		}
		seen[idea.ID] = true
		prepared = append(prepared, idea)
	}

	created := make([]string, 0, len(prepared)+1)
	fail := func(cause error) (string, map[string]string, error) {
		cleanupErr := s.deleteCreated(ctx, created)
		if cleanupErr != nil {
			return "", nil, errors.Join(cause, cleanupErr)
		}
		return "", nil, cause
	}

	docItem, err := s.Knowledge.Ingest(ctx, knowledge.IngestInput{
		Kind:           domain.KnowledgeKindKBCVE,
		Title:          lakeDocTitle(doc),
		Content:        docContent,
		MediaType:      lakeMediaType,
		ProvenanceJSON: docProvenance,
		LicenseNote:    doc.LicenseNote,
		Trust:          domain.KnowledgeTrustDerived,
		SourceRef:      fmt.Sprintf("cve_distill:%s:v%d", doc.CVEID, doc.Version),
		Version:        doc.Version,
		Visibility:     domain.KnowledgeVisibilityProvisional,
	})
	if err != nil {
		return fail(fmt.Errorf("distill: ingest document: %w", err))
	}
	docItemID = docItem.ID
	created = append(created, docItemID)

	ideaItemIDs = make(map[string]string, len(prepared))
	for _, idea := range prepared {
		content, provenance, err := lakeIdeaPayload(doc, idea)
		if err != nil {
			return fail(fmt.Errorf("distill: prepare attack idea %s: %w", idea.ID, err))
		}
		item, err := s.Knowledge.Ingest(ctx, knowledge.IngestInput{
			Kind:           domain.KnowledgeKindTechniqueNote,
			Title:          lakeIdeaTitle(idea),
			Content:        content,
			MediaType:      lakeMediaType,
			ProvenanceJSON: provenance,
			LicenseNote:    doc.LicenseNote,
			Trust:          domain.KnowledgeTrustDerived,
			SourceRef:      "attack_idea:" + idea.ID,
			Version:        doc.Version,
			Visibility:     domain.KnowledgeVisibilityProvisional,
		})
		if err != nil {
			return fail(fmt.Errorf("distill: ingest attack idea %s: %w", idea.ID, err))
		}
		ideaItemIDs[idea.ID] = item.ID
		created = append(created, item.ID)
	}
	return docItemID, ideaItemIDs, nil
}

// DeleteLakeItems deletes the lake rows linked from a document and its ideas.
// Missing rows are ignored, so retries and crash cleanup are idempotent. The
// encrypted content blobs are intentionally retained.
func (s *LakeIngestor) DeleteLakeItems(ctx context.Context, doc domain.DistillDoc, ideas []domain.AttackIdea) error {
	if err := s.check(); err != nil {
		return err
	}
	if ctx == nil {
		return errors.New("distill: context is required")
	}
	ids := make([]string, 0, len(ideas)+1)
	if id := strings.TrimSpace(doc.KnowledgeItemID); id != "" {
		ids = append(ids, id)
	}
	for _, idea := range ideas {
		if id := strings.TrimSpace(idea.KnowledgeItemID); id != "" {
			ids = append(ids, id)
		}
	}
	var errs []error
	for _, id := range uniqueStrings(ids) {
		if err := s.Knowledge.Delete(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			errs = append(errs, fmt.Errorf("distill: delete lake item %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// SweepProvisionalOrphans deletes provisional lake rows created before the
// cutoff, oldest first, and returns how many were deleted and audited. It is
// the audited hard-crash recovery path for Task 4: each row is removed through
// knowledge.Service.Delete, which emits an ID-only knowledge_item_deleted
// event. Deletion is best effort; errors are joined after the remaining rows
// are attempted. A zero cutoff is rejected.
func (s *LakeIngestor) SweepProvisionalOrphans(ctx context.Context, olderThan time.Time, limit int) (int, error) {
	if err := s.check(); err != nil {
		return 0, err
	}
	if ctx == nil {
		return 0, errors.New("distill: context is required")
	}
	if olderThan.IsZero() {
		return 0, errors.New("distill: provisional sweep cutoff is required")
	}
	ids, err := s.Knowledge.Store.ListProvisionalKnowledgeItemIDsBefore(ctx, olderThan, limit)
	if err != nil {
		return 0, fmt.Errorf("distill: list provisional orphans: %w", err)
	}
	deleted := 0
	var errs []error
	for _, id := range ids {
		if err := s.Knowledge.Delete(ctx, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			errs = append(errs, fmt.Errorf("distill: sweep provisional orphan %s: %w", id, err))
			continue
		}
		deleted++
	}
	return deleted, errors.Join(errs...)
}

// LakePromotion carries the bounded verification provenance written to each
// promoted lake row. VerifiedBy is operator or ai_verifier; VerificationID is
// set only for ai_verifier; VerifiedAt defaults to the ingestor clock when zero.
type LakePromotion struct {
	VerifiedBy     domain.VerifiedBy
	VerificationID string
	VerifiedAt     time.Time
}

// PromoteLakeTrust promotes the linked document/idea rows from derived to
// verified using the D1-compatible operator provenance wrapper around
// PromoteLakeTrustWithProvenance.
func (s *LakeIngestor) PromoteLakeTrust(ctx context.Context, doc domain.DistillDoc, ideas []domain.AttackIdea, note string) error {
	return s.PromoteLakeTrustWithProvenance(ctx, doc, ideas, note, LakePromotion{VerifiedBy: domain.VerifiedByOperator})
}

func validLakeVerificationID(id string) bool {
	if len(id) <= len("ver_") || len(id) > 128 || !strings.HasPrefix(id, "ver_") {
		return false
	}
	for _, r := range id[len("ver_"):] {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func validateLakePromotion(promo LakePromotion, now time.Time) (LakePromotion, error) {
	promo.VerificationID = strings.TrimSpace(promo.VerificationID)
	switch promo.VerifiedBy {
	case domain.VerifiedByOperator:
		if promo.VerificationID != "" {
			return LakePromotion{}, errors.New("distill: operator lake provenance must not carry a verification id")
		}
	case domain.VerifiedByAIVerifier:
		if !validLakeVerificationID(promo.VerificationID) {
			return LakePromotion{}, errors.New("distill: ai_verifier lake provenance requires a ver_* verification id")
		}
	default:
		return LakePromotion{}, fmt.Errorf("distill: lake provenance verified_by %q is invalid", promo.VerifiedBy)
	}
	if promo.VerifiedAt.IsZero() {
		promo.VerifiedAt = now
	}
	promo.VerifiedAt = promo.VerifiedAt.UTC()
	return promo, nil
}

type lakeProvenanceFields struct {
	hasVerifiedBy   bool
	verifiedBy      string
	hasVerification bool
	verificationID  string
	hasVerifiedAt   bool
	verifiedAt      string
}

func readLakeProvenanceFields(raw string) (lakeProvenanceFields, error) {
	var fields lakeProvenanceFields
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return fields, nil
	}
	if trimmed[0] != '{' || !json.Valid([]byte(trimmed)) {
		return fields, errors.New("distill: lake item provenance is not a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return fields, errors.New("distill: lake item provenance is not a JSON object")
	}
	if value, ok := obj["verified_by"]; ok {
		fields.hasVerifiedBy = true
		if err := json.Unmarshal(value, &fields.verifiedBy); err != nil {
			return fields, errors.New("distill: lake item verified_by provenance is invalid")
		}
	}
	if value, ok := obj["verification_id"]; ok {
		fields.hasVerification = true
		if err := json.Unmarshal(value, &fields.verificationID); err != nil {
			return fields, errors.New("distill: lake item verification_id provenance is invalid")
		}
	}
	if value, ok := obj["verified_at"]; ok {
		fields.hasVerifiedAt = true
		if err := json.Unmarshal(value, &fields.verifiedAt); err != nil {
			return fields, errors.New("distill: lake item verified_at provenance is invalid")
		}
	}
	return fields, nil
}

func lakeProvenanceMatches(fields lakeProvenanceFields, promo LakePromotion) bool {
	if !fields.hasVerifiedBy || fields.verifiedBy != string(promo.VerifiedBy) {
		return false
	}
	if !fields.hasVerifiedAt || strings.TrimSpace(fields.verifiedAt) == "" {
		return false
	}
	if promo.VerifiedBy == domain.VerifiedByAIVerifier {
		return fields.hasVerification && fields.verificationID == promo.VerificationID
	}
	return !fields.hasVerification || fields.verificationID == ""
}

func lakeProvenanceConflicts(fields lakeProvenanceFields, promo LakePromotion) bool {
	if fields.hasVerifiedBy && fields.verifiedBy != "" && fields.verifiedBy != string(promo.VerifiedBy) {
		return true
	}
	if fields.hasVerification && fields.verificationID != "" {
		if promo.VerifiedBy == domain.VerifiedByAIVerifier {
			return fields.verificationID != promo.VerificationID
		}
		return true
	}
	return false
}

// PromoteLakeTrustWithProvenance promotes the linked document/idea rows from
// derived to verified. Every linked row must already be published (provisional
// rows are not promotable). Each row update is atomic in the lake store and
// merges the bounded operator/ai provenance patch into provenance_json while
// keeping FTS provenance metadata consistent. Already verified rows with
// matching provenance are skipped without an event; already verified rows with
// missing provenance are repaired idempotently without a duplicate trust event
// and without overwriting conflicting provenance. The note is required and is
// never written to audit events or provenance.
func (s *LakeIngestor) PromoteLakeTrustWithProvenance(ctx context.Context, doc domain.DistillDoc, ideas []domain.AttackIdea, note string, promo LakePromotion) error {
	if err := s.check(); err != nil {
		return err
	}
	if ctx == nil {
		return errors.New("distill: context is required")
	}
	if strings.TrimSpace(note) == "" {
		return errors.New("distill: promotion note is required")
	}
	now := s.nowUTC()
	promo, err := validateLakePromotion(promo, now)
	if err != nil {
		return err
	}
	// Serialize whole promotion/repair validation and row updates so two
	// concurrent promotions (for example operator vs AI on paths that hold
	// different outer locks) cannot leave a mixed-provenance corpus.
	s.promoteMu.Lock()
	defer s.promoteMu.Unlock()
	ids := make([]string, 0, len(ideas)+1)
	if id := strings.TrimSpace(doc.KnowledgeItemID); id != "" {
		ids = append(ids, id)
	}
	for _, idea := range ideas {
		if id := strings.TrimSpace(idea.KnowledgeItemID); id != "" {
			ids = append(ids, id)
		}
	}
	ids = uniqueStrings(ids)
	if len(ids) == 0 {
		return nil
	}

	// Validate the whole set before mutating anything: a missing, still
	// provisional or conflicting row must not produce a partially promoted
	// corpus.
	type lakeAction struct {
		item   domain.KnowledgeItem
		update bool // false means repair provenance in place
	}
	actions := make([]lakeAction, 0, len(ids))
	for _, id := range ids {
		item, err := s.Knowledge.Store.GetKnowledgeItem(ctx, id)
		if err != nil {
			return fmt.Errorf("distill: read lake item %s: %w", id, err)
		}
		if item.Visibility != domain.KnowledgeVisibilityPublished {
			return fmt.Errorf("distill: lake item %s is not published", id)
		}
		if item.Trust == domain.KnowledgeTrustVerified {
			fields, err := readLakeProvenanceFields(item.ProvenanceJSON)
			if err != nil {
				return fmt.Errorf("distill: lake item %s provenance: %w", id, err)
			}
			if lakeProvenanceMatches(fields, promo) {
				continue
			}
			if lakeProvenanceConflicts(fields, promo) {
				return fmt.Errorf("distill: lake item %s has conflicting verified provenance", id)
			}
			actions = append(actions, lakeAction{item: *item})
			continue
		}
		actions = append(actions, lakeAction{item: *item, update: true})
	}
	patch := knowledge.TrustProvenancePatch{
		VerifiedBy:     promo.VerifiedBy,
		VerificationID: promo.VerificationID,
		VerifiedAt:     promo.VerifiedAt,
	}
	var errs []error
	for _, action := range actions {
		if action.update {
			if _, err := s.Knowledge.UpdateTrustWithProvenance(ctx, action.item.ID, domain.KnowledgeTrustVerified, note, patch); err != nil {
				errs = append(errs, fmt.Errorf("distill: promote lake item %s: %w", action.item.ID, err))
			}
			continue
		}
		if _, err := s.Knowledge.EnsureVerifiedProvenance(ctx, action.item.ID, patch); err != nil {
			errs = append(errs, fmt.Errorf("distill: repair lake item %s provenance: %w", action.item.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *LakeIngestor) deleteCreated(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var errs []error
	for _, id := range ids {
		if err := s.Knowledge.Delete(cleanupCtx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			errs = append(errs, fmt.Errorf("distill: rollback lake item %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func normalizeDistillDocForLake(doc domain.DistillDoc) domain.DistillDoc {
	if doc.Version == 0 {
		doc.Version = 1
	}
	if doc.Status == "" {
		doc.Status = domain.DistillStatusPending
	}
	return doc
}

func normalizeAttackIdeaForLake(idea domain.AttackIdea, doc domain.DistillDoc) domain.AttackIdea {
	if strings.TrimSpace(idea.DocID) == "" {
		idea.DocID = doc.ID
	}
	if strings.TrimSpace(idea.CVEID) == "" {
		idea.CVEID = doc.CVEID
	}
	if idea.Trust == "" {
		idea.Trust = domain.KnowledgeTrustDerived
	}
	return idea
}

func lakeDocTitle(doc domain.DistillDoc) string {
	prefix := doc.CVEID + ": "
	suffix := fmt.Sprintf(" (distilled knowledge v%d)", doc.Version)
	title := strings.TrimSpace(doc.Title)
	if max := lakeTitleMax - len(prefix) - len(suffix); max > 0 {
		title = truncateUTF8(title, max)
	}
	return prefix + title + suffix
}

func lakeIdeaTitle(idea domain.AttackIdea) string {
	return truncateUTF8(strings.TrimSpace(idea.Title), lakeTitleMax)
}

func truncateUTF8(v string, max int) string {
	if max <= 0 || len(v) <= max {
		return v
	}
	for max > 0 && !utf8.RuneStart(v[max]) {
		max--
	}
	return v[:max]
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func lakeProvenance(doc domain.DistillDoc, idea *domain.AttackIdea) (string, error) {
	raw := strings.TrimSpace(doc.ProvenanceJSON)
	if raw == "" {
		return "", errors.New("distill: document provenance is required")
	}
	if !json.Valid([]byte(raw)) || raw[0] != '{' {
		return "", errors.New("distill: document provenance must be a JSON object")
	}
	base := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(raw), &base); err != nil {
		return "", fmt.Errorf("distill: decode document provenance: %w", err)
	}
	set := func(key, value string) {
		encoded, _ := json.Marshal(value)
		base[key] = encoded
	}
	set("cve_id", doc.CVEID)
	set("doc_id", doc.ID)
	if idea != nil {
		set("idea_id", idea.ID)
		set("content_hash", idea.ContentHash)
	} else {
		set("content_hash", doc.ContentHash)
	}
	set("source_hash", doc.SourceHash)
	out, err := json.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("distill: encode lake provenance: %w", err)
	}
	if len(out) > 64*1024 {
		return "", errors.New("distill: merged provenance exceeds 64 KiB")
	}
	return string(out), nil
}

func lakeDocPayload(doc domain.DistillDoc) ([]byte, string, error) {
	provenance, err := lakeProvenance(doc, nil)
	if err != nil {
		return nil, "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: %s (distilled knowledge v%d)\n\n", doc.CVEID, doc.Title, doc.Version)
	fmt.Fprintf(&b, "- CVE: %s\n", doc.CVEID)
	fmt.Fprintf(&b, "- Document: %s\n", doc.ID)
	fmt.Fprintf(&b, "- Schema: %s\n", doc.SchemaVersion)
	fmt.Fprintf(&b, "- Prompt: %s\n", doc.PromptVersion)
	fmt.Fprintf(&b, "- Model: %s\n", doc.Model)
	fmt.Fprintf(&b, "- Provider profile: %s\n", doc.ProviderProfileID)
	fmt.Fprintf(&b, "- Trust: %s\n", domain.KnowledgeTrustDerived)
	fmt.Fprintf(&b, "- Confidence: %.4f\n", doc.Confidence)
	if doc.VulnClass != "" {
		fmt.Fprintf(&b, "- Vulnerability class: %s\n", doc.VulnClass)
	}
	fmt.Fprintf(&b, "- Source hash: %s\n", doc.SourceHash)
	fmt.Fprintf(&b, "- Content hash: %s\n", doc.ContentHash)
	fmt.Fprintf(&b, "- License: %s\n\n", doc.LicenseNote)
	writeTextSection(&b, "Root cause", doc.RootCause)
	writeTextSection(&b, "Affected component", doc.AffectedComponent)
	writeTextSection(&b, "Attack primitive", doc.AttackPrimitive)
	writeTextSection(&b, "Data flow", doc.DataFlow)
	writeListSection(&b, "Preconditions", doc.PreconditionsJSON, "")
	writeListSection(&b, "Exploitation methodology", doc.ExploitationMethodologyJSON, doc.MethodologyText)
	writeListSection(&b, "Constraints", doc.ConstraintsJSON, "")
	writeListSection(&b, "Failure modes", doc.FailureModesJSON, "")
	writeTextSection(&b, "Detection", doc.Detection)
	writeTextSection(&b, "Remediation", doc.Remediation)
	writeListSection(&b, "Future target hypotheses", doc.FutureTargetHypothesesJSON, "")
	writeListSection(&b, "Unresolved gaps", doc.UnresolvedGapsJSON, "")
	writeListSection(&b, "CWE", doc.CWEJSON, "")
	writeListSection(&b, "CAPEC", doc.CAPECJSON, "")
	writeJSONSection(&b, "References", doc.ReferencesJSON)
	writeJSONSection(&b, "Sources", doc.SourcesJSON)
	writeJSONSection(&b, "Structured document snapshot", doc.DocJSON)
	return []byte(b.String()), provenance, nil
}

func lakeIdeaPayload(doc domain.DistillDoc, idea domain.AttackIdea) ([]byte, string, error) {
	provenance, err := lakeProvenance(doc, &idea)
	if err != nil {
		return nil, "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Attack idea: %s\n\n", idea.Title)
	fmt.Fprintf(&b, "- Idea: %s\n", idea.ID)
	fmt.Fprintf(&b, "- CVE: %s\n", idea.CVEID)
	fmt.Fprintf(&b, "- Document: %s\n", idea.DocID)
	fmt.Fprintf(&b, "- Vulnerability class: %s\n", idea.VulnClass)
	fmt.Fprintf(&b, "- Pattern type: %s\n", idea.PatternType)
	fmt.Fprintf(&b, "- Trust: %s\n", domain.KnowledgeTrustDerived)
	fmt.Fprintf(&b, "- Confidence: %.4f\n", idea.Confidence)
	fmt.Fprintf(&b, "- Content hash: %s\n\n", idea.ContentHash)
	writeTextSection(&b, "Attack hypothesis", idea.AttackHypothesis)
	writeListSection(&b, "Applies when", idea.AppliesWhenJSON, idea.AppliesWhenText)
	writeListSection(&b, "Target clues", idea.TargetCluesJSON, idea.TargetCluesText)
	writeListSection(&b, "Source code signals", idea.SourceCodeSignalsJSON, idea.SourceCodeSignalsText)
	writeListSection(&b, "Grep heuristics", idea.GrepHeuristicsJSON, idea.GrepHeuristicsText)
	writeProbeSection(&b, idea.SuggestedProbesJSON)
	writeCitationSection(&b, idea.CitationsJSON)
	writeListSection(&b, "Tools", idea.ToolsJSON, idea.ToolsCSV)
	writeListSection(&b, "CWE", idea.CWEJSON, idea.CWECSV)
	writeListSection(&b, "CAPEC", idea.CAPECJSON, idea.CAPECCSV)
	writeListSection(&b, "ATT&CK techniques", idea.AttackTechniqueIDsJSON, idea.AttackTechniqueIDsCSV)
	writeJSONSection(&b, "Provenance", idea.ProvenanceJSON)
	return []byte(b.String()), provenance, nil
}

func writeTextSection(b *strings.Builder, heading, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	fmt.Fprintf(b, "## %s\n\n%s\n\n", heading, value)
}

func writeListSection(b *strings.Builder, heading, rawJSON, fallback string) {
	values, err := decodeStringList(rawJSON)
	if err != nil || len(values) == 0 {
		if strings.TrimSpace(fallback) != "" {
			writeTextSection(b, heading, fallback)
		}
		return
	}
	fmt.Fprintf(b, "## %s\n\n", heading)
	for _, value := range values {
		fmt.Fprintf(b, "- %s\n", value)
	}
	b.WriteString("\n")
}

func writeJSONSection(b *strings.Builder, heading, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" || raw == "[]" {
		return
	}
	fmt.Fprintf(b, "## %s\n\n```json\n%s\n```\n\n", heading, raw)
}

type lakeReference struct {
	Title      string `json:"title"`
	URL        string `json:"url"`
	ArtifactID string `json:"artifact_id,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

type lakeProbe struct {
	Tool           string `json:"tool"`
	Intent         string `json:"intent"`
	ExpectedSignal string `json:"expected_signal"`
	Risk           string `json:"risk"`
}

func writeCitationSection(b *strings.Builder, raw string) {
	references, err := decodeReferences(raw)
	if err != nil || len(references) == 0 {
		writeJSONSection(b, "Citations", raw)
		return
	}
	b.WriteString("## Citations\n\n")
	for _, ref := range references {
		fmt.Fprintf(b, "- %s", ref.Title)
		if ref.URL != "" {
			fmt.Fprintf(b, ": %s", ref.URL)
		}
		if ref.ArtifactID != "" {
			fmt.Fprintf(b, " (artifact %s)", ref.ArtifactID)
		}
		if ref.SHA256 != "" {
			fmt.Fprintf(b, " (sha256 %s)", ref.SHA256)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func writeProbeSection(b *strings.Builder, raw string) {
	probes, err := decodeProbes(raw)
	if err != nil || len(probes) == 0 {
		writeJSONSection(b, "Suggested probes", raw)
		return
	}
	b.WriteString("## Suggested probes\n\n")
	for _, probe := range probes {
		fmt.Fprintf(b, "- %s: %s", probe.Tool, probe.Intent)
		if probe.ExpectedSignal != "" {
			fmt.Fprintf(b, " (expected signal: %s)", probe.ExpectedSignal)
		}
		if probe.Risk != "" {
			fmt.Fprintf(b, " (risk: %s)", probe.Risk)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func decodeStringList(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeReferences(raw string) ([]lakeReference, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var out []lakeReference
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeProbes(raw string) ([]lakeProbe, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var out []lakeProbe
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}
