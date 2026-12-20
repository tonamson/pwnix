package cveauto

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// countingRealPromoter delegates to the real distill.Service AIPromoter while
// recording call counts for repair assertions.
type countingRealPromoter struct {
	mu    sync.Mutex
	calls int
	inner AIPromoter
}

func (p *countingRealPromoter) PromoteAIVerified(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return p.inner.PromoteAIVerified(ctx, in)
}

func (p *countingRealPromoter) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func lakeTrustEventPayloads(t *testing.T, h *researchHarness) []map[string]any {
	t.Helper()
	raws := h.eventPayloadsForKind("knowledge_item_trust_changed")
	out := make([]map[string]any, 0, len(raws))
	for _, raw := range raws {
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &payload))
		out = append(out, payload)
	}
	return out
}

func TestPromotionBoundaryRealPromoterRepairsAfterDocTxFailure(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8201"
	fix := researchForVerify(t, h, cveID, "cres_real_promo_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	h.svc.Promoter = h.distiller
	verID := "ver_" + uuid.NewString()

	_, err := h.st.DB().Exec(`CREATE TRIGGER fail_real_promotion_event BEFORE INSERT ON events
		WHEN NEW.kind='cve_distill_trust_promoted'
		BEGIN SELECT RAISE(ABORT, 'forced doc trust audit failure'); END`)
	require.NoError(t, err)

	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPromotionPending)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, 2, h.gw.callCount(), "one research call and one verifier call")

	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.NotEmpty(t, row.PromotionError)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)

	doc := h.docFor(cveID)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust)
	require.Empty(t, doc.VerifiedBy)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Ideas[0].Trust)
	require.Empty(t, doc.Ideas[0].VerifiedBy)
	require.Equal(t, 0, len(h.eventPayloadsForKind("cve_distill_trust_promoted")))

	// Lake rows were promoted and provenanced before the failed doc tx.
	for _, lakeID := range []string{doc.KnowledgeItemID, doc.Ideas[0].KnowledgeItemID} {
		lake, lerr := h.st.GetKnowledgeItem(h.ctx, lakeID)
		require.NoError(t, lerr)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(lake.ProvenanceJSON), &prov))
		require.Equal(t, "ai_verifier", prov["verified_by"])
		require.Equal(t, verID, prov["verification_id"])
		require.NotEmpty(t, prov["verified_at"])
	}
	lakeEvents := lakeTrustEventPayloads(t, h)
	require.Len(t, lakeEvents, 2)
	for _, ev := range lakeEvents {
		require.Equal(t, "ai_verifier", ev["verified_by"])
		require.Equal(t, verID, ev["verification_id"])
		require.Len(t, ev, 5)
	}

	_, err = h.st.DB().Exec(`DROP TRIGGER fail_real_promotion_event`)
	require.NoError(t, err)
	repaired, err := h.svc.RetryPromotion(h.ctx, verID)
	require.NoError(t, err)
	require.True(t, repaired.GatePassed)
	require.True(t, repaired.Promoted)
	require.Equal(t, 2, h.gw.callCount(), "retry promotion must not call the verifier model")
	row, gerr = h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.Promoted)
	require.False(t, row.PromotedAt.IsZero())
	require.Empty(t, row.PromotionError)
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, h.stateFor(cveID).Stage)
	require.Equal(t, verID, h.stateFor(cveID).LastVerificationID)

	promoted := h.docFor(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), promoted.VerifiedBy)
	require.False(t, promoted.VerifiedAt.IsZero())
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Ideas[0].Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), promoted.Ideas[0].VerifiedBy)
	var docProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(promoted.ProvenanceJSON), &docProv))
	verBlock, ok := docProv["verification"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, verID, verBlock["id"])
	require.Equal(t, "ai_verifier", verBlock["verified_by"])
	require.Equal(t, 1, len(h.eventPayloadsForKind("cve_distill_trust_promoted")))
	require.Len(t, lakeTrustEventPayloads(t, h), 2, "repair skips already verified lake rows with matching provenance")
	for _, lakeID := range []string{promoted.KnowledgeItemID, promoted.Ideas[0].KnowledgeItemID} {
		lake, lerr := h.st.GetKnowledgeItem(h.ctx, lakeID)
		require.NoError(t, lerr)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(lake.ProvenanceJSON), &prov))
		require.Equal(t, "ai_verifier", prov["verified_by"])
		require.Equal(t, verID, prov["verification_id"])
	}
}

func TestPromotionRepairIdempotentAfterMarkPromotedFailure(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8202"
	fix := researchForVerify(t, h, cveID, "cres_real_promo_markfail_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	promoter := &countingRealPromoter{inner: h.distiller}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()

	_, err := h.st.DB().Exec(`CREATE TRIGGER fail_mark_promoted_real BEFORE UPDATE ON cve_verifications
		WHEN NEW.promoted = 1
		BEGIN SELECT RAISE(ABORT, 'forced mark promoted failure'); END`)
	require.NoError(t, err)

	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPromotionPending)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, 1, promoter.callCount(), "real promoter ran once")
	require.Equal(t, 2, h.gw.callCount())

	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)

	// The real promoter succeeded before MarkVerificationPromoted failed:
	// doc/ideas/lake are verified with exactly one promotion event and one
	// lake trust event per row.
	doc := h.docFor(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), doc.VerifiedBy)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Ideas[0].Trust)
	require.Equal(t, 1, len(h.eventPayloadsForKind("cve_distill_trust_promoted")))
	require.Len(t, lakeTrustEventPayloads(t, h), 2)

	_, err = h.st.DB().Exec(`DROP TRIGGER fail_mark_promoted_real`)
	require.NoError(t, err)
	repaired, err := h.svc.RetryPromotion(h.ctx, verID)
	require.NoError(t, err)
	require.True(t, repaired.GatePassed)
	require.True(t, repaired.Promoted)
	require.Equal(t, 1, promoter.callCount(), "same-verification repair must not call the promoter again")
	require.Equal(t, 2, h.gw.callCount(), "repair must not call the verifier model")
	require.Equal(t, 1, len(h.eventPayloadsForKind("cve_distill_trust_promoted")), "repair must not append a second promotion event")
	require.Len(t, lakeTrustEventPayloads(t, h), 2, "repair must not append duplicate lake trust events")

	row, gerr = h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.Promoted)
	require.False(t, row.PromotedAt.IsZero())
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, h.stateFor(cveID).Stage)
	after := h.docFor(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, after.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), after.VerifiedBy)
}

func TestPromotionBoundaryRealPromoterRepairsLakeProvenanceWithoutDuplicateEvent(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8203"
	fix := researchForVerify(t, h, cveID, "cres_real_promo_lake_repair_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	h.svc.Promoter = h.distiller
	doc := h.docFor(cveID)
	require.NotNil(t, doc)

	// Simulate already-verified legacy lake rows missing verification
	// provenance while the document itself is still derived.
	for _, lakeID := range []string{doc.KnowledgeItemID, doc.Ideas[0].KnowledgeItemID} {
		legacy := `{"legacy_key":"preserve","verified_at":""}`
		_, err := h.st.DB().Exec(`UPDATE knowledge_items SET trust='verified', provenance_json=? WHERE id=?`, legacy, lakeID)
		require.NoError(t, err)
	}
	require.Zero(t, len(h.eventPayloadsForKind("knowledge_item_trust_changed")))

	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.True(t, result.GatePassed)
	require.True(t, result.Promoted)
	require.Equal(t, 2, h.gw.callCount())
	require.Equal(t, 1, len(h.eventPayloadsForKind("cve_distill_trust_promoted")))
	require.Zero(t, len(h.eventPayloadsForKind("knowledge_item_trust_changed")), "repairing lake provenance must not emit duplicate trust events")
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, h.stateFor(cveID).Stage)
	for _, lakeID := range []string{doc.KnowledgeItemID, doc.Ideas[0].KnowledgeItemID} {
		lake, lerr := h.st.GetKnowledgeItem(h.ctx, lakeID)
		require.NoError(t, lerr)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(lake.ProvenanceJSON), &prov))
		require.Equal(t, "preserve", prov["legacy_key"])
		require.Equal(t, "ai_verifier", prov["verified_by"])
		require.Equal(t, verID, prov["verification_id"])
		require.NotEmpty(t, prov["verified_at"])
	}
}

func TestPromotionBoundaryOperatorOverrideOfAIRejectedDerived(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8204"
	fix := researchForVerify(t, h, cveID, "cres_real_promo_rejected_1")
	verOut := validVerificationOutput(t, fix.doc, fix.bundle, fix.claims)
	verOut.Verdict = "rejected"
	setVerificationGateway(t, h, verOut)
	h.svc.Promoter = h.distiller
	verID := "ver_" + uuid.NewString()

	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.False(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, domain.AutoVerifyStageRejected, h.stateFor(cveID).Stage)
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.False(t, row.GatePassed)
	require.Equal(t, domain.VerificationVerdictRejected, row.Verdict)
	doc := h.docFor(cveID)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust)

	overridden, err := h.distiller.PromoteTrust(h.ctx, cveID, "operator override after AI verification rejection")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, overridden.Trust)
	require.Equal(t, string(domain.VerifiedByOperator), overridden.VerifiedBy)
	require.False(t, overridden.VerifiedAt.IsZero())
	require.Equal(t, string(domain.VerifiedByOperator), overridden.Ideas[0].VerifiedBy)
	require.Len(t, lakeTrustEventPayloads(t, h), 2, "operator promotion writes one lake trust event per row")

	var docProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(overridden.ProvenanceJSON), &docProv))
	_, hasVerificationBlock := docProv["verification"]
	require.False(t, hasVerificationBlock, "operator override must not claim AI verification provenance")
	for _, lakeID := range []string{overridden.KnowledgeItemID, overridden.Ideas[0].KnowledgeItemID} {
		lake, lerr := h.st.GetKnowledgeItem(h.ctx, lakeID)
		require.NoError(t, lerr)
		require.Equal(t, domain.KnowledgeTrustVerified, lake.Trust)
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(lake.ProvenanceJSON), &prov))
		require.Equal(t, "operator", prov["verified_by"])
		require.NotContains(t, lake.ProvenanceJSON, verID)
		_, hasID := prov["verification_id"]
		require.False(t, hasID)
	}
	docEvents := h.eventPayloadsForKind("cve_distill_trust_promoted")
	require.Len(t, docEvents, 1)
	var event map[string]any
	require.NoError(t, json.Unmarshal([]byte(docEvents[0]), &event))
	require.Equal(t, "operator", event["verified_by"])
	_, hasEventID := event["verification_id"]
	require.False(t, hasEventID)
	require.NotContains(t, docEvents[0], verID)

	// Verification history remains immutable and distinguishable.
	history, total, lerr := h.st.ListVerifications(h.ctx, cveID, "", 10, 0)
	require.NoError(t, lerr)
	require.Equal(t, 1, total)
	require.Equal(t, verID, history[0].ID)
	require.Equal(t, domain.VerificationVerdictRejected, history[0].Verdict)
	require.False(t, history[0].GatePassed)
}
