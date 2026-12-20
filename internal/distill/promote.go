package distill

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
)

const (
	distillAIPromotionInternalNote = "Independent CVE verifier passed the deterministic verification gate with exact document and evidence bindings."
	aiVerificationProvenanceMax    = 16 * 1024
)

var aiVerificationProvenanceKeys = map[string]bool{
	"id":                           true,
	"verdict":                      true,
	"gate_passed":                  true,
	"gate_policy_version":          true,
	"gate_config_hash":             true,
	"verifier_provider_profile_id": true,
	"verifier_model":               true,
	"verifier_prompt_version":      true,
	"verifier_schema_version":      true,
	"prompt_sha256":                true,
	"skill_hashes":                 true,
	"independence":                 true,
	"evidence_manifest_hash":       true,
	"confidence":                   true,
	"score":                        true,
	"warning_codes":                true,
	"warning_count":                true,
	"verified_by":                  true,
	"verified_at":                  true,
}

func validPromotionVerificationID(id string) bool {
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

func validatePromotionProvenanceString(field, value string, max int) error {
	if len(value) > max {
		return fmt.Errorf("distill: verification provenance %s exceeds %d bytes", field, max)
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return fmt.Errorf("distill: verification provenance %s contains control characters", field)
		}
	}
	return nil
}

func (s *Service) buildVerificationProvenanceBlock(in domain.VerifiedPromotion, now time.Time) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(in.ProvenanceJSON)
	if trimmed == "" {
		return nil, errors.New("distill: ai verification provenance is required")
	}
	if len(trimmed) > aiVerificationProvenanceMax {
		return nil, fmt.Errorf("distill: ai verification provenance exceeds %d bytes", aiVerificationProvenanceMax)
	}
	if s.Redactor == nil {
		return nil, trajectory.ErrRedactorRequired
	}
	clean, err := trajectory.SanitizeForCapture(s.Redactor, []byte(trimmed))
	if err != nil {
		return nil, fmt.Errorf("distill: redact verification provenance: %w", err)
	}
	clean = []byte(strings.TrimSpace(string(clean)))
	if len(clean) == 0 || clean[0] != '{' || !json.Valid(clean) {
		return nil, errors.New("distill: ai verification provenance must be a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(clean, &obj); err != nil || obj == nil {
		return nil, errors.New("distill: ai verification provenance must be a JSON object")
	}
	if len(obj) == 1 {
		if nested, ok := obj["verification"]; ok {
			var inner map[string]json.RawMessage
			if err := json.Unmarshal(nested, &inner); err != nil || inner == nil {
				return nil, errors.New("distill: ai verification provenance block must be a JSON object")
			}
			obj = inner
		}
	}
	for key := range obj {
		if !aiVerificationProvenanceKeys[key] {
			return nil, fmt.Errorf("distill: unsupported verification provenance key %q", key)
		}
	}

	decodeString := func(key string, max int) (string, bool, error) {
		raw, ok := obj[key]
		if !ok {
			return "", false, nil
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", false, fmt.Errorf("distill: verification provenance %s must be a string", key)
		}
		if err := validatePromotionProvenanceString(key, value, max); err != nil {
			return "", false, err
		}
		return value, true, nil
	}
	decodeHash := func(key string, requiredMatch string) error {
		value, ok, err := decodeString(key, 128)
		if err != nil || !ok {
			return err
		}
		if !validSHA256(value) {
			return fmt.Errorf("distill: verification provenance %s must be 64 lowercase hex characters", key)
		}
		if requiredMatch != "" && value != requiredMatch {
			return fmt.Errorf("distill: verification provenance %s does not match promotion binding", key)
		}
		return nil
	}
	decodeStringArray := func(key string, maxItems int, itemCheck func(string) bool) error {
		raw, ok := obj[key]
		if !ok {
			return nil
		}
		if trimmed := strings.TrimSpace(string(raw)); trimmed == "" || trimmed[0] != '[' {
			return fmt.Errorf("distill: verification provenance %s must be an array", key)
		}
		var values []string
		if err := json.Unmarshal(raw, &values); err != nil {
			return fmt.Errorf("distill: verification provenance %s must be an array of strings", key)
		}
		if len(values) > maxItems {
			return fmt.Errorf("distill: verification provenance %s exceeds %d items", key, maxItems)
		}
		for _, value := range values {
			if err := validatePromotionProvenanceString(key, value, 128); err != nil {
				return err
			}
			if !itemCheck(value) {
				return fmt.Errorf("distill: verification provenance %s item is invalid", key)
			}
		}
		return nil
	}

	// The verification ID is mandatory and must match the promotion binding.
	idRaw, ok := obj["id"]
	if !ok {
		return nil, errors.New("distill: verification provenance id is required")
	}
	var provenanceID string
	if err := json.Unmarshal(idRaw, &provenanceID); err != nil || provenanceID != in.VerificationID {
		return nil, errors.New("distill: verification provenance id does not match verification_id")
	}
	if verdict, ok, err := decodeString("verdict", 32); err != nil {
		return nil, err
	} else if ok && !domain.VerificationVerdict(verdict).Valid() {
		return nil, errors.New("distill: verification provenance verdict is invalid")
	}
	if raw, ok := obj["gate_passed"]; ok {
		var passed bool
		if err := json.Unmarshal(raw, &passed); err != nil {
			return nil, errors.New("distill: verification provenance gate_passed must be a boolean")
		}
	}
	if raw, ok := obj["gate_policy_version"]; ok {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, errors.New("distill: verification provenance gate_policy_version must be a string")
		}
		if err := validatePromotionProvenanceString("gate_policy_version", value, 128); err != nil {
			return nil, err
		}
	}
	for _, key := range []string{"gate_config_hash", "prompt_sha256", "evidence_manifest_hash"} {
		match := ""
		if key == "evidence_manifest_hash" {
			match = in.EvidenceManifestHash
		}
		if err := decodeHash(key, match); err != nil {
			return nil, err
		}
	}
	for _, field := range []struct {
		key string
		max int
	}{
		{"verifier_provider_profile_id", 200},
		{"verifier_model", 200},
		{"verifier_prompt_version", 128},
		{"verifier_schema_version", 128},
		{"independence", 64},
	} {
		value, ok, err := decodeString(field.key, field.max)
		if err != nil {
			return nil, err
		}
		if ok && field.key == "independence" && value != "" && !domain.VerifierIndependence(value).Valid() {
			return nil, errors.New("distill: verification provenance independence is invalid")
		}
	}
	if err := decodeStringArray("skill_hashes", 32, validSHA256); err != nil {
		return nil, err
	}
	if err := decodeStringArray("warning_codes", 64, func(code string) bool {
		return domain.AutoWarningCode(code).Valid()
	}); err != nil {
		return nil, err
	}
	for _, key := range []string{"confidence", "score"} {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		var value float64
		if err := json.Unmarshal(raw, &value); err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 1 {
			return nil, fmt.Errorf("distill: verification provenance %s must be between 0 and 1", key)
		}
	}
	if raw, ok := obj["warning_count"]; ok {
		var count int
		if err := json.Unmarshal(raw, &count); err != nil || count < 0 {
			return nil, errors.New("distill: verification provenance warning_count must be non-negative")
		}
	}
	if value, ok, err := decodeString("verified_by", 32); err != nil {
		return nil, err
	} else if ok && value != string(domain.VerifiedByAIVerifier) {
		return nil, errors.New("distill: verification provenance verified_by must be ai_verifier")
	}
	if value, ok, err := decodeString("verified_at", 64); err != nil {
		return nil, err
	} else if ok {
		if _, parseErr := time.Parse(time.RFC3339Nano, value); parseErr != nil {
			return nil, errors.New("distill: verification provenance verified_at is invalid")
		}
	}

	// Fill only canonical, truthful fields that the promotion contract already
	// supplies; unknown/free-form fields were rejected above.
	set := func(key string, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		obj[key] = raw
		return nil
	}
	if _, ok := obj["verified_by"]; !ok {
		if err := set("verified_by", string(domain.VerifiedByAIVerifier)); err != nil {
			return nil, err
		}
	}
	if _, ok := obj["verified_at"]; !ok {
		if err := set("verified_at", now.UTC().Format(time.RFC3339Nano)); err != nil {
			return nil, err
		}
	}
	if _, ok := obj["evidence_manifest_hash"]; !ok {
		if err := set("evidence_manifest_hash", in.EvidenceManifestHash); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("distill: encode verification provenance: %w", err)
	}
	if len(raw) > aiVerificationProvenanceMax {
		return nil, fmt.Errorf("distill: normalized verification provenance exceeds %d bytes", aiVerificationProvenanceMax)
	}
	return raw, nil
}

func mergeVerificationProvenanceBlock(existing string, block json.RawMessage) (string, error) {
	base := map[string]json.RawMessage{}
	trimmed := strings.TrimSpace(existing)
	if trimmed != "" && trimmed != "{}" {
		if trimmed[0] != '{' || !json.Valid([]byte(trimmed)) {
			return "", errors.New("distill: document provenance must be a JSON object")
		}
		if err := json.Unmarshal([]byte(trimmed), &base); err != nil {
			return "", errors.New("distill: document provenance must be a JSON object")
		}
	}
	base["verification"] = append(json.RawMessage(nil), block...)
	raw, err := json.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("distill: encode promoted provenance: %w", err)
	}
	if len(raw) > 64*1024 {
		return "", errors.New("distill: promoted provenance exceeds 64 KiB")
	}
	return string(raw), nil
}

// PromoteAIVerified is the single AIPromoter implementation satisfying
// cveauto.AIPromoter. It requires ai_verifier (or empty, filled to ai_verifier)
// provenance, a ver_* verification ID and bounded verification provenance, then
// delegates to PromoteVerified with a fixed internal lake note.
func (s *Service) PromoteAIVerified(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
	if in.VerifiedBy != "" && in.VerifiedBy != domain.VerifiedByAIVerifier {
		return domain.DistillDoc{}, fmt.Errorf("distill: ai promotion requires verified_by ai_verifier (got %q)", in.VerifiedBy)
	}
	in.VerifiedBy = domain.VerifiedByAIVerifier
	// cveauto Verify/RetryPromotion already hold the shared per-CVE lock via
	// Service.AcquireCVELock and mark the context with WithCVELockHeld, so the
	// nested promotion call does not self-deadlock while direct callers still
	// serialize through the shared lock.
	return s.PromoteVerified(ctx, in)
}

// PromoteVerified promotes one ready derived document, its ideas and linked
// lake rows to verified with explicit operator or ai_verifier provenance. Lake
// rows are promoted first with merged provenance; then one immediate SQLite
// transaction CAS-updates the document and ideas, merges bounded AI
// verification provenance and appends one trust audit event containing only
// IDs, hashes, statuses and stable codes. No note, content or free-form
// warning text is written to provenance or events.
func (s *Service) PromoteVerified(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
	return s.promoteVerified(ctx, in, true)
}

func (s *Service) promoteVerified(ctx context.Context, in domain.VerifiedPromotion, takeLock bool) (domain.DistillDoc, error) {
	var zero domain.DistillDoc
	if s == nil || s.Store == nil || s.Lake == nil {
		return zero, ErrDistillerUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	cveID := normalizeDistillCVE(in.CVEID)
	if !distillCVEPattern.MatchString(cveID) {
		return zero, fmt.Errorf("%w: %s", ErrDistillCVENotFound, cveID)
	}
	in.CVEID = cveID
	now := in.Now
	if now.IsZero() {
		now = s.nowUTC()
	}
	now = now.UTC()
	in.Now = now

	switch in.VerifiedBy {
	case domain.VerifiedByOperator:
		if strings.TrimSpace(in.VerificationID) != "" {
			return zero, errors.New("distill: operator promotion must not carry a verification id")
		}
		if trimmed := strings.TrimSpace(in.ProvenanceJSON); trimmed != "" && trimmed != "{}" {
			return zero, errors.New("distill: operator promotion does not accept verification provenance")
		}
		note := strings.TrimSpace(in.Note)
		if runes := len([]rune(note)); runes < distillMinPromoteNote || runes > distillMaxPromoteNote {
			return zero, fmt.Errorf("distill: promotion note must be between %d and %d characters", distillMinPromoteNote, distillMaxPromoteNote)
		}
		in.Note = note
	case domain.VerifiedByAIVerifier:
		in.VerificationID = strings.TrimSpace(in.VerificationID)
		if !validPromotionVerificationID(in.VerificationID) {
			return zero, errors.New("distill: ai promotion requires a ver_* verification id")
		}
	default:
		return zero, fmt.Errorf("distill: invalid promotion verified_by %q", in.VerifiedBy)
	}

	if takeLock && !cveLockHeldByContext(ctx, s, cveID) {
		release, err := s.acquireCompileLock(ctx, cveID)
		if err != nil {
			return zero, err
		}
		defer release()
	}

	loaded, err := s.Store.GetDistillDocByCVE(ctx, cveID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: %w", ErrDistillCVENotFound, err)
		}
		return zero, err
	}
	doc := *loaded
	if doc.Status != domain.DistillStatusReady {
		return doc, fmt.Errorf("distill: promotion requires a ready document (status %s)", doc.Status)
	}
	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		return doc, fmt.Errorf("distill: document %s is already verified", doc.CVEID)
	}
	if doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
		return doc, fmt.Errorf("distill: promotion requires derived trust (current %s)", doc.EffectiveTrust())
	}

	bindingMismatch := func() bool {
		if in.VerifiedBy != domain.VerifiedByAIVerifier {
			if in.DocID != "" && in.DocID != doc.ID {
				return true
			}
			if in.DocVersion != 0 && in.DocVersion != doc.Version {
				return true
			}
			if in.DocContentHash != "" && in.DocContentHash != doc.ContentHash {
				return true
			}
			if in.EvidenceManifestHash != "" && in.EvidenceManifestHash != doc.SourceHash {
				return true
			}
			return false
		}
		return in.DocID != doc.ID || in.DocVersion != doc.Version ||
			in.DocContentHash != doc.ContentHash || in.EvidenceManifestHash != doc.SourceHash
	}
	if bindingMismatch() {
		return doc, fmt.Errorf("%w: document changed before promotion", ErrDistillPublishConflict)
	}
	if in.VerifiedBy == domain.VerifiedByAIVerifier {
		if !validSHA256(doc.ContentHash) || !validSHA256(doc.SourceHash) {
			return doc, fmt.Errorf("%w: document binding hashes are invalid", ErrDistillPublishConflict)
		}
	}

	var verificationBlock json.RawMessage
	docProvenance := doc.ProvenanceJSON
	ideaProvenances := make([]string, len(doc.Ideas))
	for idx, idea := range doc.Ideas {
		ideaProvenances[idx] = idea.ProvenanceJSON
	}
	if in.VerifiedBy == domain.VerifiedByAIVerifier {
		verificationBlock, err = s.buildVerificationProvenanceBlock(in, now)
		if err != nil {
			return doc, err
		}
		docProvenance, err = mergeVerificationProvenanceBlock(doc.ProvenanceJSON, verificationBlock)
		if err != nil {
			return doc, err
		}
		for idx, idea := range doc.Ideas {
			merged, mergeErr := mergeVerificationProvenanceBlock(idea.ProvenanceJSON, verificationBlock)
			if mergeErr != nil {
				return doc, mergeErr
			}
			ideaProvenances[idx] = merged
		}
	}

	lakeNote := in.Note
	if in.VerifiedBy == domain.VerifiedByAIVerifier {
		lakeNote = distillAIPromotionInternalNote
	}
	lakePromotion := LakePromotion{
		VerifiedBy:     in.VerifiedBy,
		VerificationID: in.VerificationID,
		VerifiedAt:     now,
	}
	if in.VerifiedBy == domain.VerifiedByOperator {
		lakePromotion.VerificationID = ""
	}
	if err := s.Lake.PromoteLakeTrustWithProvenance(ctx, doc, doc.Ideas, lakeNote, lakePromotion); err != nil {
		return doc, err
	}
	if err := s.promoteVerifiedAtomic(ctx, doc, now, in, docProvenance, ideaProvenances); err != nil {
		return doc, err
	}

	doc.Trust = domain.KnowledgeTrustVerified
	doc.VerifiedBy = string(in.VerifiedBy)
	doc.VerifiedAt = now
	doc.UpdatedAt = now
	doc.ProvenanceJSON = docProvenance
	for idx := range doc.Ideas {
		doc.Ideas[idx].Trust = domain.KnowledgeTrustVerified
		doc.Ideas[idx].VerifiedBy = string(in.VerifiedBy)
		doc.Ideas[idx].VerifiedAt = now
		doc.Ideas[idx].UpdatedAt = now
		if in.VerifiedBy == domain.VerifiedByAIVerifier {
			doc.Ideas[idx].ProvenanceJSON = ideaProvenances[idx]
		}
	}
	return doc, nil
}

func (s *Service) promoteVerifiedAtomic(ctx context.Context, doc domain.DistillDoc, now time.Time, in domain.VerifiedPromotion, docProvenance string, ideaProvenances []string) error {
	err := s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		formatted := now.UTC().Format(distillSQLTimeLayout)
		res, err := conn.ExecContext(ctx, `UPDATE cve_distill_docs
			SET trust=?, verified_by=?, verified_at=?, provenance_json=?, updated_at=?
			WHERE id=? AND version=? AND content_hash=? AND status=? AND trust=?`,
			string(domain.KnowledgeTrustVerified), string(in.VerifiedBy), formatted, docProvenance, formatted,
			doc.ID, doc.Version, doc.ContentHash, string(domain.DistillStatusReady), string(domain.KnowledgeTrustDerived))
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
		for idx, idea := range doc.Ideas {
			provenance := idea.ProvenanceJSON
			if in.VerifiedBy == domain.VerifiedByAIVerifier && idx < len(ideaProvenances) {
				provenance = ideaProvenances[idx]
			}
			res, err := conn.ExecContext(ctx, `UPDATE cve_attack_ideas
				SET trust=?, verified_by=?, verified_at=?, provenance_json=?, updated_at=?
				WHERE id=? AND doc_id=? AND trust=?`,
				string(domain.KnowledgeTrustVerified), string(in.VerifiedBy), formatted, provenance, formatted,
				idea.ID, doc.ID, string(domain.KnowledgeTrustDerived))
			if err != nil {
				return fmt.Errorf("distill: promote idea trust: %w", err)
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return fmt.Errorf("%w: attack idea changed before promotion", ErrDistillPublishConflict)
			}
		}
		payload := distillTrustEventPayload{
			CVEID:            doc.CVEID,
			DocID:            doc.ID,
			Version:          doc.Version,
			ContentHash:      doc.ContentHash,
			KnowledgeItemIDs: docKnowledgeItemIDs(doc),
			From:             string(domain.KnowledgeTrustDerived),
			To:               string(domain.KnowledgeTrustVerified),
			VerifiedBy:       string(in.VerifiedBy),
		}
		if in.VerifiedBy == domain.VerifiedByAIVerifier {
			payload.VerificationID = in.VerificationID
			payload.EvidenceManifestHash = doc.SourceHash
		}
		raw, err := json.Marshal(payload)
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
