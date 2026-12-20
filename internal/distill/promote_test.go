package distill

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func compilePromotionDoc(t *testing.T, h *compileHarness, cveID string) domain.DistillDoc {
	t.Helper()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE(cveID)
	h.gateway.setResult(gateResult(t, compileOutput(cveID, source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 701))
	_, err := h.svc.Compile(context.Background(), cveID, CompileOptions{})
	require.NoError(t, err)
	doc := h.doc(cveID)
	require.NotNil(t, doc)
	require.Len(t, doc.Ideas, 1)
	return *doc
}

func aiPromotionFor(t *testing.T, h *compileHarness, cveID, verificationID string, warnings []string) domain.VerifiedPromotion {
	t.Helper()
	doc := h.doc(cveID)
	require.NotNil(t, doc)
	if warnings == nil {
		warnings = []string{}
	}
	prov := map[string]any{
		"id":                           verificationID,
		"verdict":                      "verified",
		"gate_passed":                  true,
		"gate_policy_version":          "cve_verify_gate_v1",
		"gate_config_hash":             strings.Repeat("1", 64),
		"verifier_provider_profile_id": "profile-main",
		"verifier_model":               "model-a",
		"verifier_prompt_version":      "cve_verify_v1",
		"verifier_schema_version":      "cve_verify_v1",
		"prompt_sha256":                strings.Repeat("2", 64),
		"skill_hashes":                 []string{},
		"independence":                 "same_model_separate_call",
		"evidence_manifest_hash":       doc.SourceHash,
		"confidence":                   0.95,
		"score":                        1.0,
		"warning_codes":                warnings,
		"warning_count":                len(warnings),
		"verified_by":                  string(domain.VerifiedByAIVerifier),
		"verified_at":                  h.now.UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(prov)
	require.NoError(t, err)
	return domain.VerifiedPromotion{
		CVEID:                cveID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: doc.SourceHash,
		VerificationID:       verificationID,
		VerifiedBy:           domain.VerifiedByAIVerifier,
		ProvenanceJSON:       string(raw),
		Note:                 "internal ai verifier promotion note that must never be audited",
		Now:                  h.now,
	}
}

func docPromotionEvents(t *testing.T, h *compileHarness) []map[string]any {
	t.Helper()
	rows, err := h.st.DB().Query(`SELECT payload_json FROM events WHERE kind=? ORDER BY seq`, distillTrustPromotedEvt)
	require.NoError(t, err)
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var raw string
		require.NoError(t, rows.Scan(&raw))
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &payload))
		out = append(out, payload)
	}
	require.NoError(t, rows.Err())
	return out
}

func lakeTrustEvents(t *testing.T, h *compileHarness) []map[string]any {
	t.Helper()
	rows, err := h.st.DB().Query(`SELECT payload_json FROM events WHERE kind='knowledge_item_trust_changed' ORDER BY seq`)
	require.NoError(t, err)
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var raw string
		require.NoError(t, rows.Scan(&raw))
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &payload))
		out = append(out, payload)
	}
	require.NoError(t, rows.Err())
	return out
}

func lakeProvenanceMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &prov))
	return prov
}

func TestPromoteAIVerifiedRecordsProvenanceAndAudit(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1801"
	before := compilePromotionDoc(t, h, cveID)
	beforeIdea := before.Ideas[0]
	verID := "ver_" + uuid.NewString()
	promo := aiPromotionFor(t, h, cveID, verID, []string{"http_status"})
	promo.VerifiedBy = "" // PromoteAIVerified fills the canonical AI provenance.

	promoted, err := h.svc.PromoteAIVerified(ctx, promo)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), promoted.VerifiedBy)
	require.True(t, promoted.VerifiedAt.Equal(h.now))
	require.Equal(t, before.ContentHash, promoted.ContentHash, "promotion must not change content hash")
	require.Equal(t, before.DocJSON, promoted.DocJSON, "promotion must not change tool/document snapshot")
	require.Len(t, promoted.Ideas, 1)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Ideas[0].Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), promoted.Ideas[0].VerifiedBy)
	require.True(t, promoted.Ideas[0].VerifiedAt.Equal(h.now))
	require.Equal(t, beforeIdea.ContentHash, promoted.Ideas[0].ContentHash)

	persisted := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, persisted.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), persisted.VerifiedBy)
	require.True(t, persisted.VerifiedAt.Equal(h.now))
	require.Equal(t, before.ContentHash, persisted.ContentHash)
	require.Equal(t, beforeIdea.ContentHash, persisted.Ideas[0].ContentHash)

	var docProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(persisted.ProvenanceJSON), &docProv))
	require.Equal(t, "profile-main", docProv["provider_profile_id"])
	require.Equal(t, before.SourceHash, docProv["source_hash"])
	verification, ok := docProv["verification"].(map[string]any)
	require.True(t, ok, "doc provenance gains a bounded verification block")
	require.Equal(t, verID, verification["id"])
	require.Equal(t, "verified", verification["verdict"])
	require.Equal(t, true, verification["gate_passed"])
	require.Equal(t, before.SourceHash, verification["evidence_manifest_hash"])
	require.Equal(t, []any{"http_status"}, verification["warning_codes"])
	require.Equal(t, float64(1), verification["warning_count"])
	require.Equal(t, "ai_verifier", verification["verified_by"])
	require.NotEmpty(t, verification["verified_at"])
	require.NotContains(t, persisted.ProvenanceJSON, promo.Note)
	require.NotContains(t, persisted.ProvenanceJSON, "\"note\"")
	require.NotContains(t, persisted.ProvenanceJSON, "warnings")

	var ideaProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(persisted.Ideas[0].ProvenanceJSON), &ideaProv))
	ideaVerification, ok := ideaProv["verification"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, verID, ideaVerification["id"])
	require.NotContains(t, persisted.Ideas[0].ProvenanceJSON, promo.Note)

	// Lake rows carry truthful operator/AI provenance and stay FTS-synced.
	for _, lakeID := range []string{persisted.KnowledgeItemID, persisted.Ideas[0].KnowledgeItemID} {
		lakeItem, err := h.st.GetKnowledgeItem(ctx, lakeID)
		require.NoError(t, err)
		require.Equal(t, domain.KnowledgeTrustVerified, lakeItem.Trust)
		prov := lakeProvenanceMap(t, lakeItem.ProvenanceJSON)
		require.Equal(t, "ai_verifier", prov["verified_by"])
		require.Equal(t, verID, prov["verification_id"])
		require.NotEmpty(t, prov["verified_at"])
		require.Contains(t, prov, "content_hash")
		require.Contains(t, prov, "source_hash")
		require.NotContains(t, lakeItem.ProvenanceJSON, promo.Note)
		var ftsProv string
		require.NoError(t, h.st.DB().QueryRow(`SELECT provenance_json FROM knowledge_items_fts
			WHERE rowid=(SELECT rowid FROM knowledge_items WHERE id=?)`, lakeID).Scan(&ftsProv))
		require.Equal(t, lakeItem.ProvenanceJSON, ftsProv, "FTS provenance metadata must stay consistent")
	}

	docEvents := docPromotionEvents(t, h)
	require.Len(t, docEvents, 1)
	event := docEvents[0]
	require.Equal(t, cveID, event["cve_id"])
	require.Equal(t, persisted.ID, event["doc_id"])
	require.Equal(t, float64(persisted.Version), event["version"])
	require.Equal(t, persisted.ContentHash, event["content_hash"])
	require.Equal(t, "derived", event["from"])
	require.Equal(t, "verified", event["to"])
	require.Equal(t, "ai_verifier", event["verified_by"])
	require.Equal(t, verID, event["verification_id"])
	require.Equal(t, persisted.SourceHash, event["evidence_manifest_hash"])
	require.Contains(t, event, "knowledge_item_ids")
	eventRaw, err := json.Marshal(event)
	require.NoError(t, err)
	require.NotContains(t, string(eventRaw), promo.Note)
	require.NotContains(t, string(eventRaw), "Example Server unauthenticated command injection")
	require.NotContains(t, string(eventRaw), "warning")
	require.Equal(t, 1, h.eventCount(distillTrustPromotedEvt))

	lakeEvents := lakeTrustEvents(t, h)
	require.Len(t, lakeEvents, 2, "one lake trust event for the document and one for the idea")
	for _, ev := range lakeEvents {
		require.Equal(t, "derived", ev["from"])
		require.Equal(t, "verified", ev["to"])
		require.Equal(t, "ai_verifier", ev["verified_by"])
		require.Equal(t, verID, ev["verification_id"])
		require.Contains(t, ev, "id")
		require.Len(t, ev, 5, "lake trust events contain only IDs/statuses/provenance IDs")
		raw, err := json.Marshal(ev)
		require.NoError(t, err)
		require.NotContains(t, string(raw), promo.Note)
		require.NotContains(t, string(raw), "Example Server")
	}
	require.Equal(t, 1, h.attackHits("shell"))
}

func TestPromoteVerifiedRejectsInvalidProvenanceAndStaleBindings(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1802"
	doc := compilePromotionDoc(t, h, cveID)
	verID := "ver_" + uuid.NewString()
	base := aiPromotionFor(t, h, cveID, verID, nil)

	badCases := []struct {
		name string
		mut  func(*domain.VerifiedPromotion)
	}{
		{"empty verified_by with PromoteVerified", func(p *domain.VerifiedPromotion) { p.VerifiedBy = "" }},
		{"invalid verified_by", func(p *domain.VerifiedPromotion) { p.VerifiedBy = "superuser" }},
		{"ai missing verification id", func(p *domain.VerifiedPromotion) { p.VerificationID = "" }},
		{"ai malformed verification id", func(p *domain.VerifiedPromotion) { p.VerificationID = "bad-id" }},
		{"ai missing provenance", func(p *domain.VerifiedPromotion) { p.ProvenanceJSON = "" }},
		{"ai provenance not object", func(p *domain.VerifiedPromotion) { p.ProvenanceJSON = "[]" }},
		{"ai provenance unknown key", func(p *domain.VerifiedPromotion) {
			p.ProvenanceJSON = `{"id":"` + verID + `","warnings":["free form detail"]}`
		}},
		{"ai provenance mismatched id", func(p *domain.VerifiedPromotion) {
			p.ProvenanceJSON = strings.ReplaceAll(base.ProvenanceJSON, verID, "ver_"+uuid.NewString())
		}},
		{"ai provenance mismatched manifest", func(p *domain.VerifiedPromotion) {
			p.ProvenanceJSON = strings.ReplaceAll(base.ProvenanceJSON, doc.SourceHash, strings.Repeat("9", 64))
		}},
		{"ai notification style note injection rejected", func(p *domain.VerifiedPromotion) {
			p.ProvenanceJSON = strings.ReplaceAll(base.ProvenanceJSON, `"verdict":"verified"`, `"verdict":"verified","note":"x"`)
		}},
		{"wrong doc id", func(p *domain.VerifiedPromotion) { p.DocID = "kdoc_other" }},
		{"wrong doc version", func(p *domain.VerifiedPromotion) { p.DocVersion = 2 }},
		{"wrong content hash", func(p *domain.VerifiedPromotion) { p.DocContentHash = strings.Repeat("8", 64) }},
		{"wrong evidence manifest", func(p *domain.VerifiedPromotion) { p.EvidenceManifestHash = strings.Repeat("7", 64) }},
		{"non-ai provenance", func(p *domain.VerifiedPromotion) {
			p.ProvenanceJSON = `{"id":"` + verID + `","verdict":"verified","verified_by":"operator"}`
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			promo := base
			tc.mut(&promo)
			_, err := h.svc.PromoteVerified(ctx, promo)
			require.Error(t, err)
			current := h.doc(cveID)
			require.Equal(t, domain.KnowledgeTrustDerived, current.Trust)
			require.Empty(t, current.VerifiedBy)
			for _, lakeID := range []string{current.KnowledgeItemID, current.Ideas[0].KnowledgeItemID} {
				lake, gerr := h.st.GetKnowledgeItem(ctx, lakeID)
				require.NoError(t, gerr)
				require.Equal(t, domain.KnowledgeTrustDerived, lake.Trust)
				require.NotContains(t, lake.ProvenanceJSON, "verified_by")
			}
			require.Zero(t, len(docPromotionEvents(t, h)))
			require.Zero(t, len(lakeTrustEvents(t, h)))
		})
	}

	// Operator promotion rejects a verification ID.
	_, err := h.svc.PromoteVerified(ctx, domain.VerifiedPromotion{
		CVEID: cveID, DocID: doc.ID, DocVersion: doc.Version, DocContentHash: doc.ContentHash,
		EvidenceManifestHash: doc.SourceHash, VerificationID: verID, VerifiedBy: domain.VerifiedByOperator,
		Note: "operator note with verification id", Now: h.now,
	})
	require.Error(t, err)

	// Nil lake fails closed for AI promotion.
	noLake := *h.svc
	noLake.Lake = nil
	_, err = noLake.PromoteAIVerified(ctx, base)
	require.ErrorIs(t, err, ErrDistillerUnavailable)

	// The valid promotion still works after all failed attempts.
	promoted, err := h.svc.PromoteAIVerified(ctx, base)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), promoted.VerifiedBy)
	require.Len(t, docPromotionEvents(t, h), 1)
	require.Len(t, lakeTrustEvents(t, h), 2)
}

func TestPromoteVerifiedStaleDocConflictNoLakeMutation(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1803"
	compilePromotionDoc(t, h, cveID)
	verID := "ver_" + uuid.NewString()
	promo := aiPromotionFor(t, h, cveID, verID, nil)

	// Recompile to a newer derived version; the old binding is stale.
	source := h.seedFullCVE(cveID)
	h.gateway.setResult(gateResult(t, compileOutput(cveID, source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 702))
	_, err := h.svc.Compile(ctx, cveID, CompileOptions{Force: true})
	require.NoError(t, err)
	current := h.doc(cveID)
	require.Equal(t, 2, current.Version)

	_, err = h.svc.PromoteAIVerified(ctx, promo)
	require.ErrorIs(t, err, ErrDistillPublishConflict)
	after := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustDerived, after.Trust)
	require.Empty(t, after.VerifiedBy)
	lake, gerr := h.st.GetKnowledgeItem(ctx, after.KnowledgeItemID)
	require.NoError(t, gerr)
	require.Equal(t, domain.KnowledgeTrustDerived, lake.Trust)
	require.Zero(t, len(docPromotionEvents(t, h)))
	require.Zero(t, len(lakeTrustEvents(t, h)))
}

func TestOperatorPromoteProvenanceBoundsAndConflict(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1804"
	doc := compilePromotionDoc(t, h, cveID)

	_, err := h.svc.PromoteTrust(ctx, cveID, "short")
	require.Error(t, err)
	_, err = h.svc.PromoteTrust(ctx, cveID, strings.Repeat("é", 501))
	require.ErrorContains(t, err, "between 10 and 500 characters")
	unchanged := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustDerived, unchanged.Trust)
	require.Zero(t, len(docPromotionEvents(t, h)))

	promoted, err := h.svc.PromoteTrust(ctx, cveID, strings.Repeat("é", 500))
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)
	require.Equal(t, string(domain.VerifiedByOperator), promoted.VerifiedBy)
	require.True(t, promoted.VerifiedAt.Equal(h.now))
	require.Equal(t, string(domain.VerifiedByOperator), promoted.Ideas[0].VerifiedBy)
	require.True(t, promoted.Ideas[0].VerifiedAt.Equal(h.now))
	var docProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(promoted.ProvenanceJSON), &docProv))
	_, hasVerification := docProv["verification"]
	require.False(t, hasVerification, "operator promotion does not add an AI verification block")

	for _, lakeID := range []string{doc.KnowledgeItemID, doc.Ideas[0].KnowledgeItemID} {
		lake, gerr := h.st.GetKnowledgeItem(ctx, lakeID)
		require.NoError(t, gerr)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		prov := lakeProvenanceMap(t, lake.ProvenanceJSON)
		require.Equal(t, "operator", prov["verified_by"])
		require.NotEmpty(t, prov["verified_at"])
		_, hasID := prov["verification_id"]
		require.False(t, hasID, "operator lake provenance has no verification id")
		require.NotContains(t, lake.ProvenanceJSON, strings.Repeat("é", 10))
	}

	events := docPromotionEvents(t, h)
	require.Len(t, events, 1)
	require.Equal(t, "operator", events[0]["verified_by"])
	_, hasID := events[0]["verification_id"]
	require.False(t, hasID)
	_, hasManifest := events[0]["evidence_manifest_hash"]
	require.False(t, hasManifest)
	require.NotContains(t, mustJSON(t, events[0]), "é")

	lakeEvents := lakeTrustEvents(t, h)
	require.Len(t, lakeEvents, 2)
	for _, ev := range lakeEvents {
		require.Equal(t, "operator", ev["verified_by"])
		_, hasID := ev["verification_id"]
		require.False(t, hasID)
		require.Len(t, ev, 4, "operator lake trust events carry id/from/to/verified_by only")
		require.NotContains(t, mustJSON(t, ev), "é")
	}

	// Already verified docs keep D1 conflict semantics and provenance.
	_, err = h.svc.PromoteTrust(ctx, cveID, "verified by lab replay on the target")
	require.ErrorContains(t, err, "already verified")
	_, err = h.svc.PromoteVerified(ctx, domain.VerifiedPromotion{
		CVEID: cveID, VerifiedBy: domain.VerifiedByOperator, Note: "verified by lab replay on target",
	})
	require.ErrorContains(t, err, "already verified")
	after := h.doc(cveID)
	require.Equal(t, string(domain.VerifiedByOperator), after.VerifiedBy)
	require.Len(t, docPromotionEvents(t, h), 1)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

func TestPromotionBoundaryLakeFirstThenRepair(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1805"
	compilePromotionDoc(t, h, cveID)
	verID := "ver_" + uuid.NewString()
	promo := aiPromotionFor(t, h, cveID, verID, []string{"http_status"})

	_, err := h.st.DB().Exec(`CREATE TRIGGER fail_promotion_event BEFORE INSERT ON events
		WHEN NEW.kind='cve_distill_trust_promoted'
		BEGIN SELECT RAISE(ABORT, 'forced trust audit failure'); END`)
	require.NoError(t, err)
	_, err = h.svc.PromoteAIVerified(ctx, promo)
	require.Error(t, err)

	afterFailure := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustDerived, afterFailure.Trust)
	require.Empty(t, afterFailure.VerifiedBy)
	require.True(t, afterFailure.VerifiedAt.IsZero())
	require.Equal(t, domain.KnowledgeTrustDerived, afterFailure.Ideas[0].Trust)
	require.Empty(t, afterFailure.Ideas[0].VerifiedBy)
	require.Zero(t, len(docPromotionEvents(t, h)))

	// Lake rows were promoted first and keep their provenance while the doc
	// transaction rolls back.
	for _, lakeID := range []string{afterFailure.KnowledgeItemID, afterFailure.Ideas[0].KnowledgeItemID} {
		lake, gerr := h.st.GetKnowledgeItem(ctx, lakeID)
		require.NoError(t, gerr)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		prov := lakeProvenanceMap(t, lake.ProvenanceJSON)
		require.Equal(t, "ai_verifier", prov["verified_by"])
		require.Equal(t, verID, prov["verification_id"])
	}
	require.Len(t, lakeTrustEvents(t, h), 2)

	_, err = h.st.DB().Exec(`DROP TRIGGER fail_promotion_event`)
	require.NoError(t, err)
	repaired, err := h.svc.PromoteAIVerified(ctx, promo)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, repaired.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), repaired.VerifiedBy)
	require.Equal(t, domain.KnowledgeTrustVerified, repaired.Ideas[0].Trust)
	require.Len(t, docPromotionEvents(t, h), 1)
	require.Len(t, lakeTrustEvents(t, h), 2, "already verified lake rows must not emit duplicate trust events")
}

func TestPromotionBoundaryRepairsVerifiedLakeRowsMissingProvenance(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1806"
	doc := compilePromotionDoc(t, h, cveID)
	docLake, err := h.st.GetKnowledgeItem(ctx, doc.KnowledgeItemID)
	require.NoError(t, err)
	ideaLake, err := h.st.GetKnowledgeItem(ctx, doc.Ideas[0].KnowledgeItemID)
	require.NoError(t, err)

	// Simulate legacy/partial lake rows that are verified but carry only the
	// original lake provenance (no verified_by/verification_id/verified_at).
	for _, id := range []string{doc.KnowledgeItemID, doc.Ideas[0].KnowledgeItemID} {
		legacy := `{"legacy_key":"keep-me","content_hash":"` + strings.Repeat("a", 64) + `"}`
		_, err := h.st.DB().Exec(`UPDATE knowledge_items SET trust='verified', provenance_json=? WHERE id=?`, legacy, id)
		require.NoError(t, err)
		_, err = h.st.DB().Exec(`UPDATE knowledge_items_fts SET provenance_json=?
			WHERE rowid=(SELECT rowid FROM knowledge_items WHERE id=?)`, legacy, id)
		require.NoError(t, err)
	}
	require.Equal(t, domain.KnowledgeTrustDerived, h.doc(cveID).Trust)

	verID := "ver_" + uuid.NewString()
	promo := aiPromotionFor(t, h, cveID, verID, nil)
	promoted, err := h.svc.PromoteAIVerified(ctx, promo)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), promoted.VerifiedBy)
	require.Len(t, docPromotionEvents(t, h), 1)
	require.Zero(t, len(lakeTrustEvents(t, h)), "repairing already verified provenance must not emit duplicate trust events")

	for _, item := range []*domain.KnowledgeItem{docLake, ideaLake} {
		repaired, gerr := h.st.GetKnowledgeItem(ctx, item.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.KnowledgeTrustVerified, repaired.Trust)
		prov := lakeProvenanceMap(t, repaired.ProvenanceJSON)
		require.Equal(t, "keep-me", prov["legacy_key"])
		require.Equal(t, "ai_verifier", prov["verified_by"])
		require.Equal(t, verID, prov["verification_id"])
		require.NotEmpty(t, prov["verified_at"])
		var ftsProv string
		require.NoError(t, h.st.DB().QueryRow(`SELECT provenance_json FROM knowledge_items_fts
			WHERE rowid=(SELECT rowid FROM knowledge_items WHERE id=?)`, item.ID).Scan(&ftsProv))
		require.Equal(t, repaired.ProvenanceJSON, ftsProv)
	}
}

func TestPromotionBoundaryRejectsAlreadyVerifiedProvenanceMismatch(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1807"
	doc := compilePromotionDoc(t, h, cveID)
	// Manually mark a lake row verified with operator provenance while the
	// document is still derived: an AI promotion must not overwrite it.
	operatorProv := `{"verified_by":"operator","verified_at":"2026-12-19T12:00:00Z"}`
	_, err := h.st.DB().Exec(`UPDATE knowledge_items SET trust='verified', provenance_json=? WHERE id=?`, operatorProv, doc.KnowledgeItemID)
	require.NoError(t, err)

	verID := "ver_" + uuid.NewString()
	promo := aiPromotionFor(t, h, cveID, verID, nil)
	_, err = h.svc.PromoteAIVerified(ctx, promo)
	require.Error(t, err)
	after := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustDerived, after.Trust)
	lake, gerr := h.st.GetKnowledgeItem(ctx, doc.KnowledgeItemID)
	require.NoError(t, gerr)
	prov := lakeProvenanceMap(t, lake.ProvenanceJSON)
	require.Equal(t, "operator", prov["verified_by"], "AI promotion must not overwrite operator provenance")
	_, hasID := prov["verification_id"]
	require.False(t, hasID)
	require.Zero(t, len(docPromotionEvents(t, h)))
}

func TestPromotionBoundaryConcurrentOperatorAndAI(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-1808"
	compilePromotionDoc(t, h, cveID)
	verID := "ver_" + uuid.NewString()
	promo := aiPromotionFor(t, h, cveID, verID, nil)

	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan string, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		if _, err := h.svc.PromoteTrust(ctx, cveID, "verified by lab replay on the target"); err == nil {
			results <- "operator"
		} else {
			results <- "operator_failed"
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		if _, err := h.svc.PromoteAIVerified(ctx, promo); err == nil {
			results <- "ai"
		} else {
			results <- "ai_failed"
		}
	}()
	close(start)
	wg.Wait()
	close(results)
	var winners []string
	for r := range results {
		if !strings.HasSuffix(r, "_failed") {
			winners = append(winners, r)
		}
	}
	require.Len(t, winners, 1, "exactly one promotion must win the CAS race")
	winner := winners[0]

	doc := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)
	expectedBy := "operator"
	if winner == "ai" {
		expectedBy = "ai_verifier"
	}
	require.Equal(t, expectedBy, doc.VerifiedBy)
	require.Equal(t, expectedBy, doc.Ideas[0].VerifiedBy)
	require.Len(t, docPromotionEvents(t, h), 1)
	require.Len(t, lakeTrustEvents(t, h), 2)
	for _, lakeID := range []string{doc.KnowledgeItemID, doc.Ideas[0].KnowledgeItemID} {
		lake, err := h.st.GetKnowledgeItem(ctx, lakeID)
		require.NoError(t, err)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		prov := lakeProvenanceMap(t, lake.ProvenanceJSON)
		require.Equal(t, expectedBy, prov["verified_by"])
		if winner == "ai" {
			require.Equal(t, verID, prov["verification_id"])
		} else {
			_, hasID := prov["verification_id"]
			require.False(t, hasID)
		}
	}
	// Once one path owns verified trust, neither promotion can downgrade or
	// overwrite it.
	_, err := h.svc.PromoteTrust(ctx, cveID, "second operator promotion attempt")
	require.Error(t, err)
	_, err = h.svc.PromoteAIVerified(ctx, promo)
	require.Error(t, err)
	after := h.doc(cveID)
	require.Equal(t, expectedBy, after.VerifiedBy)
	if winner == "ai" {
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(after.ProvenanceJSON), &prov))
		block, ok := prov["verification"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, verID, block["id"])
	}
	require.Len(t, docPromotionEvents(t, h), 1)
}

func TestPromotionBoundaryLakeProvenanceValidation(t *testing.T) {
	h := newLakeHarness(t)
	ctx := context.Background()
	doc := testDistillDoc(1)
	idea := testAttackIdea(doc, 1)
	docID, ideaIDs, err := h.lake.IngestDocAndIdeas(ctx, doc, []domain.AttackIdea{idea})
	require.NoError(t, err)
	doc.KnowledgeItemID = docID
	idea.KnowledgeItemID = ideaIDs[idea.ID]
	ideas := []domain.AttackIdea{idea}
	verID := "ver_" + uuid.NewString()

	// Provisional rows fail closed before any provenance update.
	err = h.lake.PromoteLakeTrustWithProvenance(ctx, doc, ideas, "ai promotion note", LakePromotion{
		VerifiedBy: domain.VerifiedByAIVerifier, VerificationID: verID, VerifiedAt: h.now,
	})
	require.ErrorContains(t, err, "not published")
	publishIDs(t, h.lake, docID, ideaIDs)

	// Invalid promotion provenance fails closed.
	for _, promo := range []LakePromotion{
		{},
		{VerifiedBy: domain.VerifiedByAIVerifier, VerificationID: "bad"},
		{VerifiedBy: domain.VerifiedByOperator, VerificationID: verID},
	} {
		err = h.lake.PromoteLakeTrustWithProvenance(ctx, doc, ideas, "promotion note", promo)
		require.Error(t, err)
	}
	require.NoError(t, h.lake.PromoteLakeTrustWithProvenance(ctx, doc, ideas, "operator promotion note", LakePromotion{
		VerifiedBy: domain.VerifiedByOperator, VerifiedAt: h.now,
	}))
	lakeDoc, err := h.st.GetKnowledgeItem(ctx, docID)
	require.NoError(t, err)
	prov := lakeProvenanceMap(t, lakeDoc.ProvenanceJSON)
	require.Equal(t, "operator", prov["verified_by"])
	require.NotEmpty(t, prov["verified_at"])
	_, hasID := prov["verification_id"]
	require.False(t, hasID)
	events, err := h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	count := 0
	for _, ev := range events {
		if ev.Kind == "knowledge_item_trust_changed" {
			count++
		}
	}
	require.Equal(t, 2, count)
	// Idempotent retry keeps the same provenance and adds no events.
	require.NoError(t, h.lake.PromoteLakeTrustWithProvenance(ctx, doc, ideas, "retry note", LakePromotion{
		VerifiedBy: domain.VerifiedByOperator, VerifiedAt: h.now.Add(time.Hour),
	}))
	retried, err := h.st.GetKnowledgeItem(ctx, docID)
	require.NoError(t, err)
	require.Equal(t, lakeDoc.ProvenanceJSON, retried.ProvenanceJSON)
	events, err = h.st.ListEvents(ctx, nil, 0, 100)
	require.NoError(t, err)
	count = 0
	for _, ev := range events {
		if ev.Kind == "knowledge_item_trust_changed" {
			count++
		}
	}
	require.Equal(t, 2, count)
}
