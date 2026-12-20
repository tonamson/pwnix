package cveauto

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/intel"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
)

type fakeAIPromoter struct {
	mu    sync.Mutex
	calls []domain.VerifiedPromotion
	fn    func(context.Context, domain.VerifiedPromotion) (domain.DistillDoc, error)
}

func (p *fakeAIPromoter) PromoteAIVerified(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
	p.mu.Lock()
	p.calls = append(p.calls, in)
	fn := p.fn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, in)
	}
	return domain.DistillDoc{}, nil
}

func (p *fakeAIPromoter) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

func (p *fakeAIPromoter) callAt(index int) domain.VerifiedPromotion {
	p.mu.Lock()
	defer p.mu.Unlock()
	if index < 0 || index >= len(p.calls) {
		return domain.VerifiedPromotion{}
	}
	return p.calls[index]
}

func verificationClaimsFromRun(t *testing.T, run *domain.ResearchRun) []agents.ResearchClaim {
	t.Helper()
	var claims []agents.ResearchClaim
	require.NoError(t, json.Unmarshal([]byte(run.ClaimsJSON), &claims))
	require.NotEmpty(t, claims)
	return claims
}

func validVerificationOutput(t *testing.T, doc *domain.DistillDoc, bundle EvidenceBundle, claims []agents.ResearchClaim) agents.VerificationOutput {
	t.Helper()
	ev := bundle.Evidence[0]
	title := ev.Title
	if strings.TrimSpace(title) == "" {
		title = "Authoritative advisory"
	}
	fallbackCitation := agents.DistillerCitation{
		Title:      title,
		URL:        ev.URL,
		ArtifactID: ev.ArtifactID,
		SHA256:     ev.SHA256,
	}
	verificationClaims := make([]agents.VerificationClaim, 0, len(claims))
	for _, claim := range claims {
		citations := claim.Citations
		if len(citations) == 0 {
			citations = []agents.DistillerCitation{fallbackCitation}
		}
		evidenceIDs := claim.EvidenceIDs
		if len(evidenceIDs) == 0 {
			evidenceIDs = []string{ev.ID}
		}
		verificationClaims = append(verificationClaims, agents.VerificationClaim{
			ClaimID:     claim.ClaimID,
			Verdict:     "supported",
			Explanation: "The supplied evidence supports this claim.",
			EvidenceIDs: append([]string(nil), evidenceIDs...),
			Citations:   append([]agents.DistillerCitation(nil), citations...),
			Confidence:  0.9,
		})
	}
	return agents.VerificationOutput{
		SchemaVersion:        agents.CVEVerifySchemaVersion,
		CVEID:                doc.CVEID,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: doc.SourceHash,
		Verdict:              "verified",
		Confidence:           0.95,
		Claims:               verificationClaims,
		Contradictions:       []string{},
		Hallucinations:       []string{},
		CitationErrors:       []string{},
		CatalogErrors:        []string{},
		Notes:                []string{},
	}
}

func setVerificationGateway(t *testing.T, h *researchHarness, out agents.VerificationOutput) {
	t.Helper()
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	h.setGatewayRaw(string(raw))
}

type researchedFixture struct {
	doc    *domain.DistillDoc
	bundle EvidenceBundle
	run    *domain.ResearchRun
	claims []agents.ResearchClaim
}

func researchForVerify(t *testing.T, h *researchHarness, cveID, runID string) researchedFixture {
	t.Helper()
	h.setupBasic(cveID)
	bundle := h.collectBundle(cveID, FetchOptions{})
	h.setGatewayOutput(validResearchOutput(cveID, bundle))
	_, err := h.svc.Research(h.ctx, cveID, ResearchOptions{RunID: runID})
	require.NoError(t, err)
	doc := h.docFor(cveID)
	require.NotNil(t, doc)
	run := h.runByID(runID)
	return researchedFixture{
		doc:    doc,
		bundle: bundle,
		run:    run,
		claims: verificationClaimsFromRun(t, run),
	}
}

func (h *researchHarness) verificationCount() int {
	h.t.Helper()
	var count int
	require.NoError(h.t, h.st.DB().QueryRow(`SELECT COUNT(*) FROM cve_verifications`).Scan(&count))
	return count
}

func (h *researchHarness) setAutoPromote(v bool) {
	h.t.Helper()
	st, err := h.st.GetAutoVerifySettings(h.ctx)
	require.NoError(h.t, err)
	st.AutoPromote = v
	st.UpdatedAt = h.nowFn()
	st.UpdatedBy = "operator"
	require.NoError(h.t, h.st.UpsertAutoVerifySettings(h.ctx, *st))
}

func (h *researchHarness) setMaxAttempts(v int) {
	h.t.Helper()
	st, err := h.st.GetAutoVerifySettings(h.ctx)
	require.NoError(h.t, err)
	st.MaxAttempts = v
	st.UpdatedAt = h.nowFn()
	st.UpdatedBy = "operator"
	require.NoError(h.t, h.st.UpsertAutoVerifySettings(h.ctx, *st))
}

func (h *researchHarness) eventPayloadsForKind(kind string) []string {
	h.t.Helper()
	rows, err := h.st.DB().Query(`SELECT payload_json FROM events WHERE kind=? ORDER BY seq`, kind)
	require.NoError(h.t, err)
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var payload string
		require.NoError(h.t, rows.Scan(&payload))
		out = append(out, payload)
	}
	require.NoError(h.t, rows.Err())
	return out
}

func (h *researchHarness) eventCount() int {
	h.t.Helper()
	var count int
	require.NoError(h.t, h.st.DB().QueryRow(`SELECT COUNT(*) FROM events`).Scan(&count))
	return count
}

func (h *researchHarness) assertNoVerificationSecrets(t *testing.T, secrets ...string) {
	t.Helper()
	rows, err := h.st.DB().Query(`SELECT warnings_json, verdict_json, error, promotion_error, gate_reasons_json FROM cve_verifications`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var warningsJSON, verdictJSON, errText, promoErr, reasonsJSON string
		require.NoError(t, rows.Scan(&warningsJSON, &verdictJSON, &errText, &promoErr, &reasonsJSON))
		for _, secret := range secrets {
			require.NotContains(t, warningsJSON, secret)
			require.NotContains(t, verdictJSON, secret)
			require.NotContains(t, errText, secret)
			require.NotContains(t, promoErr, secret)
			require.NotContains(t, reasonsJSON, secret)
		}
	}
	require.NoError(t, rows.Err())
}

func TestVerifyIndependentPromptAndPromotion(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8101"

	var nonceMu sync.Mutex
	var nonceCount int
	h.agentsSet.Nonce = func() string {
		nonceMu.Lock()
		defer nonceMu.Unlock()
		nonceCount++
		if nonceCount == 1 {
			return "nonce-research-1"
		}
		return "nonce-verify-2"
	}

	fix := researchForVerify(t, h, cveID, "cres_verify_basic_1")
	verOut := validVerificationOutput(t, fix.doc, fix.bundle, fix.claims)
	setVerificationGateway(t, h, verOut)

	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{
		Trigger:        domain.DistillTriggerManual,
		VerificationID: verID,
	})
	require.NoError(t, err)
	require.Equal(t, cveID, result.CVEID)
	require.Equal(t, verID, result.VerificationID)
	require.Equal(t, fix.doc.ID, result.DocID)
	require.Equal(t, fix.doc.Version, result.DocVersion)
	require.Equal(t, fix.doc.ContentHash, result.DocContentHash)
	require.Equal(t, fix.run.EvidenceManifestHash, result.EvidenceManifestHash)
	require.Equal(t, domain.VerificationVerdictVerified, result.Verdict)
	require.True(t, result.GatePassed)
	require.True(t, result.Promoted)
	require.False(t, result.Skipped)
	require.Empty(t, result.Reasons)
	require.InDelta(t, 0.95, result.Confidence, 0.0001)
	require.InDelta(t, 1.0, result.Score, 0.0001)

	require.Equal(t, 2, h.gw.callCount(), "one research call and one independent verifier call")
	call := h.gw.callAt(1)
	require.Equal(t, agents.RoleCVEVerifier, call.AgentRole)
	require.Equal(t, agents.CVEVerifyPromptVersion, call.PromptVersion)
	require.Equal(t, verID, call.RunID)
	require.Equal(t, "model-a", call.Req.Model)
	require.Nil(t, call.Req.Tools)
	require.Len(t, call.Req.Messages, 1, "verifier gets a fresh single-turn prompt, never the research transcript")
	require.Equal(t, researchTestAPIKey, call.Creds.APIKey)
	require.Contains(t, call.Req.System, "CVE Verifier")
	require.NotContains(t, call.Req.System, "CVE Researcher")
	require.NotContains(t, call.Req.System, researchTestAPIKey)
	userText := rawTextMessageForResearchTest(call)
	require.Contains(t, userText, "<<<UNTRUSTED:nonce-verify-2:document>>>")
	require.Contains(t, userText, "<<<UNTRUSTED:nonce-verify-2:claims>>>")
	require.Contains(t, userText, "<<<UNTRUSTED:nonce-verify-2:evidence_0>>>")
	require.Contains(t, userText, "<<<UNTRUSTED:nonce-verify-2:technique_catalog>>>")
	require.Contains(t, userText, "<<<UNTRUSTED:nonce-verify-2:probe_tools>>>")
	require.NotContains(t, userText, "nonce-research-1")
	require.NotContains(t, userText, researchTestAPIKey)
	require.NotContains(t, userText, researchTestExtraHeader)

	roleTokens, err := h.st.SumUsageTokensByAgentRole(h.ctx, agents.RoleCVEVerifier)
	require.NoError(t, err)
	require.Equal(t, int64(21), roleTokens)
	require.Len(t, result.UsageRecordIDs, 1)

	row, err := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, err)
	require.Equal(t, verID, row.ID)
	require.Equal(t, fix.run.ID, row.ResearchRunID)
	require.Equal(t, fix.doc.ID, row.DocID)
	require.Equal(t, fix.doc.Version, row.DocVersion)
	require.Equal(t, fix.doc.ContentHash, row.DocContentHash)
	require.Equal(t, fix.run.EvidenceManifestHash, row.EvidenceManifestHash)
	require.Equal(t, "profile-research", row.VerifierProviderProfileID)
	require.Equal(t, "model-a", row.VerifierModel)
	require.Equal(t, agents.CVEVerifyPromptVersion, row.VerifierPromptVersion)
	require.Equal(t, agents.CVEVerifySchemaVersion, row.VerifierSchemaVersion)
	require.Equal(t, agents.CVEVerifyPromptHash(), row.PromptSHA256)
	require.Equal(t, domain.VerifierIndependenceSameModelSeparateCall, row.Independence)
	require.Equal(t, domain.VerificationVerdictVerified, row.Verdict)
	require.True(t, row.GatePassed)
	require.Equal(t, GatePolicyVersion, row.GatePolicyVersion)
	require.True(t, isLowerHexSHA256(row.GateConfigHash))
	require.Equal(t, "[]", row.GateReasonsJSON)
	require.InDelta(t, 0.95, row.VerifierConfidence, 0.0001)
	require.InDelta(t, 1.0, row.VerifierScore, 0.0001)
	require.Equal(t, 3, row.ClaimsTotal)
	require.Equal(t, 3, row.ClaimsSupported)
	require.True(t, row.Promoted)
	require.False(t, row.PromotedAt.IsZero())
	require.Empty(t, row.PromotionError)
	require.Equal(t, 1, row.Attempts)
	require.Equal(t, int64(13), row.TokensInput)
	require.Equal(t, int64(8), row.TokensOutput)
	require.NoError(t, row.Validate())
	var verdictSummary map[string]any
	require.NoError(t, json.Unmarshal([]byte(row.VerdictJSON), &verdictSummary))
	require.Equal(t, "verified", verdictSummary["verdict"])
	require.NotContains(t, row.VerdictJSON, "The supplied evidence supports this claim.")

	state := h.stateFor(cveID)
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, state.Stage)
	require.Equal(t, "cres_verify_basic_1", state.LastResearchRunID)
	require.Equal(t, verID, state.LastVerificationID)
	require.Equal(t, fix.doc.ID, state.DocID)
	require.Equal(t, fix.doc.Version, state.DocVersion)
	require.Equal(t, fix.doc.ContentHash, state.DocContentHash)
	require.Equal(t, fix.run.EvidenceManifestHash, state.EvidenceManifestHash)
	require.Equal(t, "[]", state.WarningCodesJSON)
	require.Zero(t, state.WarningCount)
	require.Empty(t, state.LastError)

	require.Equal(t, 1, promoter.callCount())
	promo := promoter.callAt(0)
	require.Equal(t, cveID, promo.CVEID)
	require.Equal(t, fix.doc.ID, promo.DocID)
	require.Equal(t, fix.doc.Version, promo.DocVersion)
	require.Equal(t, fix.doc.ContentHash, promo.DocContentHash)
	require.Equal(t, fix.run.EvidenceManifestHash, promo.EvidenceManifestHash)
	require.Equal(t, verID, promo.VerificationID)
	require.Equal(t, domain.VerifiedByAIVerifier, promo.VerifiedBy)
	require.NotEmpty(t, promo.Note)
	require.False(t, promo.Now.IsZero())
	var promoProv map[string]any
	require.NoError(t, json.Unmarshal([]byte(promo.ProvenanceJSON), &promoProv))
	require.Equal(t, verID, promoProv["id"])
	require.Equal(t, "verified", promoProv["verdict"])
	require.Equal(t, true, promoProv["gate_passed"])
	require.Equal(t, "ai_verifier", promoProv["verified_by"])
	require.Equal(t, []any{}, promoProv["skill_hashes"])
	require.Equal(t, []any{}, promoProv["warning_codes"])
	require.Equal(t, float64(0), promoProv["warning_count"])
	require.Equal(t, fix.run.EvidenceManifestHash, promoProv["evidence_manifest_hash"])

	payloads := h.eventPayloadsForKind("cve_verify_run")
	require.Len(t, payloads, 1)
	require.Contains(t, payloads[0], verID)
	require.Contains(t, payloads[0], `"gate_passed":true`)
	require.Contains(t, payloads[0], `"promoted":true`)
	require.Contains(t, payloads[0], `"reason_codes":[]`)
	require.Contains(t, payloads[0], `"warning_codes":[]`)
	require.NotContains(t, payloads[0], "The supplied evidence supports this claim.")
}

func TestVerifyGeneratedVerificationID(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8102"
	fix := researchForVerify(t, h, cveID, "cres_verify_gen_1")
	h.setAutoPromote(false)
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{})
	require.NoError(t, err)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.False(t, result.Skipped)
	require.True(t, verificationIDPattern.MatchString(result.VerificationID), "generated id %q", result.VerificationID)
	row, err := h.st.GetVerification(h.ctx, result.VerificationID)
	require.NoError(t, err)
	require.Equal(t, result.VerificationID, row.ID)
	state := h.stateFor(cveID)
	require.Equal(t, domain.AutoVerifyStageVerificationPassed, state.Stage)
	require.Equal(t, result.VerificationID, state.LastVerificationID)
	require.False(t, row.Promoted)
	require.True(t, row.PromotedAt.IsZero())
	require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)
}

func TestVerifyInvalidOutputAfterRetriesRecordsErrorNoPromote(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8103"
	researchForVerify(t, h, cveID, "cres_verify_invalid_1")
	h.setMaxAttempts(2)
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	h.setGatewayRaw(`{"schema_version":"cve_verify_v1","cve_id":`)
	verID := "ver_" + uuid.NewString()

	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, agents.ErrCVEVerifyNeedsReview)
	require.Equal(t, verID, result.VerificationID)
	require.Equal(t, domain.VerificationVerdictError, result.Verdict)
	require.False(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, 3, h.gw.callCount(), "one research call plus two verifier attempts")
	require.Zero(t, promoter.callCount())
	require.Equal(t, 1, h.verificationCount())

	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.Equal(t, domain.VerificationVerdictError, row.Verdict)
	require.False(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.NotEmpty(t, row.Error)
	require.NotContains(t, row.Error, researchTestAPIKey)
	require.NotContains(t, row.Error, researchTestExtraHeader)
	require.Equal(t, 2, row.Attempts)
	require.Equal(t, int64(26), row.TokensInput)
	require.Equal(t, int64(16), row.TokensOutput)
	require.Len(t, result.UsageRecordIDs, 2)
	require.Contains(t, row.GateReasonsJSON, "verifier_verdict_not_verified")
	require.True(t, json.Valid([]byte(row.VerdictJSON)))
	require.True(t, strings.HasPrefix(strings.TrimSpace(row.VerdictJSON), "{"))
	require.NoError(t, row.Validate())

	state := h.stateFor(cveID)
	require.Equal(t, domain.AutoVerifyStageNeedsReview, state.Stage)
	require.Equal(t, verID, state.LastVerificationID)
	require.Equal(t, "[]", state.WarningCodesJSON)
	require.Zero(t, state.WarningCount)
	require.NotContains(t, state.LastError, "schema")
	require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)
}

func TestVerifyCacheSkipNoSecondCall(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8104"
	fix := researchForVerify(t, h, cveID, "cres_verify_cache_1")
	verOut := validVerificationOutput(t, fix.doc, fix.bundle, fix.claims)
	verOut.Verdict = "rejected"
	setVerificationGateway(t, h, verOut)
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	first, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.False(t, first.GatePassed)
	require.False(t, first.Promoted)
	require.Equal(t, domain.VerificationVerdictRejected, first.Verdict)
	require.Equal(t, 2, h.gw.callCount())
	require.Equal(t, domain.AutoVerifyStageRejected, h.stateFor(cveID).Stage)
	require.Equal(t, 1, h.verificationCount())
	eventCount := h.eventCount()

	second, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{})
	require.NoError(t, err)
	require.True(t, second.Skipped)
	require.False(t, second.GatePassed)
	require.False(t, second.Promoted)
	require.Equal(t, verID, second.VerificationID)
	require.Contains(t, second.Reasons, "previous_verdict")
	require.Equal(t, 2, h.gw.callCount(), "cache skip must not call the verifier again")
	require.Equal(t, 1, h.verificationCount())
	require.Equal(t, eventCount, h.eventCount(), "cache skip must not append another verify event")
	require.Zero(t, promoter.callCount())
}

func TestVerifyAutoPromoteOffGatePassedNotPromoted(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8105"
	fix := researchForVerify(t, h, cveID, "cres_verify_autooff_1")
	h.setAutoPromote(false)
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.False(t, result.Skipped)
	require.Equal(t, 2, h.gw.callCount())
	require.Zero(t, promoter.callCount())
	row, err := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, err)
	require.True(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.Equal(t, domain.AutoVerifyStageVerificationPassed, h.stateFor(cveID).Stage)
	require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)

	second, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{})
	require.NoError(t, err)
	require.True(t, second.Skipped)
	require.Equal(t, verID, second.VerificationID)
	require.Contains(t, second.Reasons, "previous_verdict")
	require.Equal(t, 2, h.gw.callCount())
}

func TestVerifyStaleEvidenceNoVerifierCall(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8106"
	researchForVerify(t, h, cveID, "cres_verify_stale_1")
	h.adapter.setNVDFn(func(context.Context, intel.NVDQuery, string) ([]intel.CVERecord, int, error) {
		return nil, 0, errors.New("must not refetch during verification")
	})
	h.advance(200 * time.Hour)
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	_, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{})
	require.ErrorIs(t, err, ErrEvidenceStale)
	require.Equal(t, 1, h.gw.callCount(), "stale evidence must fail before any verifier model call")
	require.Zero(t, promoter.callCount())
	require.Zero(t, h.verificationCount())
	state := h.stateFor(cveID)
	require.Equal(t, domain.AutoVerifyStageStale, state.Stage)
	require.NotEmpty(t, state.LastError)
	require.Equal(t, "[]", state.WarningCodesJSON)
	require.Zero(t, state.WarningCount)
	require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)
}

func TestVerifyChangedDocBindingMismatchNoVerifierOrPromotion(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8107"
	fix := researchForVerify(t, h, cveID, "cres_verify_bind_1")
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	baseBinding := VerificationBinding{
		DocID:                fix.doc.ID,
		DocVersion:           fix.doc.Version,
		DocContentHash:       fix.doc.ContentHash,
		EvidenceManifestHash: fix.run.EvidenceManifestHash,
	}
	cases := []struct {
		name    string
		binding VerificationBinding
	}{
		{"partial doc id", VerificationBinding{DocVersion: 1, DocContentHash: baseBinding.DocContentHash, EvidenceManifestHash: baseBinding.EvidenceManifestHash}},
		{"zero version", VerificationBinding{DocID: baseBinding.DocID, DocContentHash: baseBinding.DocContentHash, EvidenceManifestHash: baseBinding.EvidenceManifestHash}},
		{"bad manifest hash", VerificationBinding{DocID: baseBinding.DocID, DocVersion: 1, DocContentHash: baseBinding.DocContentHash, EvidenceManifestHash: "not-a-hash"}},
		{"wrong doc id", func() VerificationBinding { b := baseBinding; b.DocID = "kdoc_wrong"; return b }()},
		{"wrong version", func() VerificationBinding { b := baseBinding; b.DocVersion = 2; return b }()},
		{"wrong content hash", func() VerificationBinding { b := baseBinding; b.DocContentHash = strings.Repeat("1", 64); return b }()},
		{"wrong manifest", func() VerificationBinding {
			b := baseBinding
			b.EvidenceManifestHash = strings.Repeat("2", 64)
			return b
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binding := tc.binding
			result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{Expected: &binding})
			require.ErrorIs(t, err, ErrVerificationBindingMismatch)
			require.False(t, result.GatePassed)
			require.False(t, result.Promoted)
			require.Equal(t, 1, h.gw.callCount(), "binding mismatch must not call the verifier")
			require.Zero(t, promoter.callCount())
			require.Zero(t, h.verificationCount())
			require.Equal(t, domain.AutoVerifyStageBlocked, h.stateFor(cveID).Stage)
			require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)
		})
	}

	// The exact binding passes preflight and reaches the verifier.
	h.setMaxAttempts(1)
	h.setGatewayRaw("not-json")
	binding := baseBinding
	_, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{Expected: &binding})
	require.Error(t, err)
	require.Equal(t, 2, h.gw.callCount())
	require.Equal(t, 1, h.verificationCount())
}

func TestVerifyPromoterFailureRetryRepairsWithoutSecondVerifierCall(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8108"
	fix := researchForVerify(t, h, cveID, "cres_verify_promofail_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	promoter := &fakeAIPromoter{}
	promoter.fn = func(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
		promoter.mu.Lock()
		n := len(promoter.calls)
		promoter.mu.Unlock()
		if n == 1 {
			return domain.DistillDoc{}, errors.New("promotion failed with " + researchTestAPIKey)
		}
		return domain.DistillDoc{}, nil
	}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()

	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPromotionPending)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, 2, h.gw.callCount())
	require.Equal(t, 1, promoter.callCount())
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.NotEmpty(t, row.PromotionError)
	require.NotContains(t, row.PromotionError, researchTestAPIKey)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)
	require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)

	repaired, err := h.svc.RetryPromotion(h.ctx, verID)
	require.NoError(t, err)
	require.True(t, repaired.GatePassed)
	require.True(t, repaired.Promoted)
	require.Equal(t, 2, h.gw.callCount(), "RetryPromotion must not call the verifier model")
	require.Equal(t, 2, promoter.callCount())
	row, gerr = h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.Promoted)
	require.False(t, row.PromotedAt.IsZero())
	require.Empty(t, row.PromotionError)
	state := h.stateFor(cveID)
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, state.Stage)
	require.Equal(t, verID, state.LastVerificationID)

	// Already-promoted retry is an idempotent no-op.
	eventCount := h.eventCount()
	again, err := h.svc.RetryPromotion(h.ctx, verID)
	require.NoError(t, err)
	require.True(t, again.Promoted)
	require.Equal(t, 2, promoter.callCount())
	require.Equal(t, 2, h.gw.callCount())
	require.Equal(t, eventCount, h.eventCount())
}

func TestVerifyPromotionPendingCacheRepairsWithoutSecondVerifierCall(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8109"
	fix := researchForVerify(t, h, cveID, "cres_verify_promocache_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	promoter := &fakeAIPromoter{}
	promoter.fn = func(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
		promoter.mu.Lock()
		n := len(promoter.calls)
		promoter.mu.Unlock()
		if n == 1 {
			return domain.DistillDoc{}, errors.New("transient promotion failure")
		}
		return domain.DistillDoc{}, nil
	}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	_, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.ErrorIs(t, err, ErrPromotionPending)
	require.Equal(t, 2, h.gw.callCount())
	require.Equal(t, 1, promoter.callCount())

	repaired, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{})
	require.NoError(t, err)
	require.True(t, repaired.Promoted)
	require.True(t, repaired.GatePassed)
	require.Equal(t, verID, repaired.VerificationID)
	require.Equal(t, 2, h.gw.callCount(), "cache repair must not call the verifier model")
	require.Equal(t, 2, promoter.callCount())
	require.Equal(t, 1, h.verificationCount())
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, h.stateFor(cveID).Stage)
}

func TestVerifyPromoterNilFailsClosed(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8110"
	fix := researchForVerify(t, h, cveID, "cres_verify_nilpromo_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	h.svc.Promoter = nil
	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrAutoVerifyUnavailable)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)
	require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)
}

func TestVerifyMarkPromotedFailureRetryUsesSameVerifiedDocProvenance(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8111"
	fix := researchForVerify(t, h, cveID, "cres_verify_markfail_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	promoter := &fakeAIPromoter{}
	promoter.fn = func(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
		doc := h.docFor(cveID)
		require.NotNil(t, doc)
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(doc.ProvenanceJSON), &prov))
		prov["verification"] = map[string]any{
			"id":                     in.VerificationID,
			"verdict":                "verified",
			"gate_passed":            true,
			"evidence_manifest_hash": in.EvidenceManifestHash,
			"verified_by":            "ai_verifier",
		}
		rawProv, err := json.Marshal(prov)
		require.NoError(t, err)
		now := h.nowFn().UTC().Format("2006-01-02T15:04:05.000000000Z")
		res, err := h.st.DB().Exec(`UPDATE cve_distill_docs SET trust=?, verified_by=?, verified_at=?, updated_at=?, provenance_json=?
			WHERE id=? AND version=? AND content_hash=?`,
			string(domain.KnowledgeTrustVerified), string(domain.VerifiedByAIVerifier), now, now, string(rawProv),
			doc.ID, doc.Version, doc.ContentHash)
		require.NoError(t, err)
		n, err := res.RowsAffected()
		require.NoError(t, err)
		require.Equal(t, int64(1), n)
		return *doc, nil
	}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	_, err := h.st.DB().Exec(`CREATE TRIGGER fail_mark_verification_promoted
		BEFORE UPDATE ON cve_verifications WHEN NEW.promoted = 1
		BEGIN SELECT RAISE(ABORT, 'forced mark promoted failure'); END`)
	require.NoError(t, err)

	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPromotionPending)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, 1, promoter.callCount())
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.False(t, row.Promoted)
	require.True(t, row.GatePassed)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)
	doc := h.docFor(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)
	require.Equal(t, string(domain.VerifiedByAIVerifier), doc.VerifiedBy)
	require.Equal(t, verID, docVerificationProvenanceID(doc.ProvenanceJSON))

	_, err = h.st.DB().Exec(`DROP TRIGGER fail_mark_verification_promoted`)
	require.NoError(t, err)
	repaired, err := h.svc.RetryPromotion(h.ctx, verID)
	require.NoError(t, err)
	require.True(t, repaired.GatePassed)
	require.True(t, repaired.Promoted)
	require.Equal(t, 1, promoter.callCount(), "same-verification repair must not call the promoter again")
	require.Equal(t, 2, h.gw.callCount())
	row, gerr = h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.Promoted)
	require.False(t, row.PromotedAt.IsZero())
	require.Equal(t, domain.AutoVerifyStageVerifiedAI, h.stateFor(cveID).Stage)
}

func TestVerifyConflictWithOperatorOrDifferentVerificationSkipsWithoutOverwrite(t *testing.T) {
	t.Run("operator verified", func(t *testing.T) {
		h := newResearchHarness(t)
		cveID := "CVE-2026-8112"
		fix := researchForVerify(t, h, cveID, "cres_verify_conflict_op_1")
		h.setAutoPromote(false)
		setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
		verID := "ver_" + uuid.NewString()
		result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
		require.NoError(t, err)
		require.True(t, result.GatePassed)
		require.False(t, result.Promoted)
		_, err = h.distiller.PromoteTrust(h.ctx, cveID, "verified by operator review")
		require.NoError(t, err)
		verified := h.docFor(cveID)
		require.Equal(t, domain.VerifiedByOperator, verified.EffectiveVerifiedBy())

		promoter := &fakeAIPromoter{}
		h.svc.Promoter = promoter
		eventCount := h.eventCount()
		retry, err := h.svc.RetryPromotion(h.ctx, verID)
		require.NoError(t, err)
		require.True(t, retry.Skipped)
		require.False(t, retry.Promoted)
		require.Contains(t, retry.Reasons, "verification_superseded")
		require.Zero(t, promoter.callCount())
		require.Equal(t, eventCount, h.eventCount())
		doc := h.docFor(cveID)
		require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)
		require.Equal(t, domain.VerifiedByOperator, doc.EffectiveVerifiedBy())
		require.Equal(t, fix.doc.ContentHash, doc.ContentHash)
		row, gerr := h.st.GetVerification(h.ctx, verID)
		require.NoError(t, gerr)
		require.False(t, row.Promoted)
		require.Equal(t, "verification_superseded", row.PromotionError)
		state := h.stateFor(cveID)
		require.NotEqual(t, domain.AutoVerifyStageVerifiedAI, state.Stage)
		require.Equal(t, "[]", state.WarningCodesJSON)
		require.Zero(t, state.WarningCount)
	})

	t.Run("different AI verification provenance", func(t *testing.T) {
		h := newResearchHarness(t)
		cveID := "CVE-2026-8113"
		fix := researchForVerify(t, h, cveID, "cres_verify_conflict_ai_1")
		h.setAutoPromote(false)
		setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
		verID := "ver_" + uuid.NewString()
		result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
		require.NoError(t, err)
		require.True(t, result.GatePassed)

		otherVer := "ver_" + uuid.NewString()
		doc := h.docFor(cveID)
		var prov map[string]any
		require.NoError(t, json.Unmarshal([]byte(doc.ProvenanceJSON), &prov))
		prov["verification"] = map[string]any{"id": otherVer, "gate_passed": true}
		rawProv, err := json.Marshal(prov)
		require.NoError(t, err)
		now := h.nowFn().UTC().Format("2006-01-02T15:04:05.000000000Z")
		_, err = h.st.DB().Exec(`UPDATE cve_distill_docs SET trust=?, verified_by=?, verified_at=?, updated_at=?, provenance_json=?
			WHERE id=?`, string(domain.KnowledgeTrustVerified), string(domain.VerifiedByAIVerifier), now, now, string(rawProv), doc.ID)
		require.NoError(t, err)

		promoter := &fakeAIPromoter{}
		h.svc.Promoter = promoter
		retry, err := h.svc.RetryPromotion(h.ctx, verID)
		require.NoError(t, err)
		require.True(t, retry.Skipped)
		require.False(t, retry.Promoted)
		require.Zero(t, promoter.callCount())
		after := h.docFor(cveID)
		require.Equal(t, string(domain.VerifiedByAIVerifier), after.VerifiedBy)
		require.Equal(t, otherVer, docVerificationProvenanceID(after.ProvenanceJSON))
		row, gerr := h.st.GetVerification(h.ctx, verID)
		require.NoError(t, gerr)
		require.False(t, row.Promoted)
		require.Equal(t, "verification_superseded", row.PromotionError)
	})

	t.Run("doc changed to newer version", func(t *testing.T) {
		h := newResearchHarness(t)
		cveID := "CVE-2026-8114"
		fix := researchForVerify(t, h, cveID, "cres_verify_conflict_doc_1")
		h.setAutoPromote(false)
		setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
		verID := "ver_" + uuid.NewString()
		_, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
		require.NoError(t, err)

		mutated := validResearchOutput(cveID, fix.bundle)
		mutated.Title = "Newer research version"
		h.setGatewayOutput(mutated)
		forced, err := h.svc.Research(h.ctx, cveID, ResearchOptions{RunID: "cres_verify_conflict_doc_force", Force: true})
		require.NoError(t, err)
		require.Equal(t, 2, forced.DocVersion)

		promoter := &fakeAIPromoter{}
		h.svc.Promoter = promoter
		retry, err := h.svc.RetryPromotion(h.ctx, verID)
		require.NoError(t, err)
		require.True(t, retry.Skipped)
		require.False(t, retry.Promoted)
		require.Zero(t, promoter.callCount())
		doc := h.docFor(cveID)
		require.Equal(t, 2, doc.Version)
		require.Equal(t, "Newer research version", doc.Title)
		require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust)
		row, gerr := h.st.GetVerification(h.ctx, verID)
		require.NoError(t, gerr)
		require.False(t, row.Promoted)
		require.Equal(t, "verification_superseded", row.PromotionError)
	})
}

func TestVerifyVerifiedDocSkipsWithoutModelCall(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8115"
	fix := researchForVerify(t, h, cveID, "cres_verify_skip_1")
	_, err := h.distiller.PromoteTrust(h.ctx, cveID, "verified by operator review")
	require.NoError(t, err)
	callsBefore := h.gw.callCount()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: "ver_" + uuid.NewString()})
	require.NoError(t, err)
	require.True(t, result.Skipped)
	require.Contains(t, result.Reasons, "verified_operator", "operator promotion records operator provenance")
	require.Equal(t, fix.doc.ID, result.DocID)
	require.Equal(t, fix.doc.Version, result.DocVersion)
	require.Equal(t, fix.doc.ContentHash, result.DocContentHash)
	require.Equal(t, callsBefore, h.gw.callCount())
	require.Zero(t, h.verificationCount())

	now := h.nowFn().UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err = h.st.DB().Exec(`UPDATE cve_distill_docs SET verified_by=?, verified_at=? WHERE id=?`,
		string(domain.VerifiedByOperator), now, fix.doc.ID)
	require.NoError(t, err)
	result, err = h.svc.Verify(h.ctx, cveID, VerifyOptions{})
	require.NoError(t, err)
	require.True(t, result.Skipped)
	require.Contains(t, result.Reasons, "verified_operator")
	require.Equal(t, callsBefore, h.gw.callCount())

	// AI-verified doc reports verified_ai.
	h2 := newResearchHarness(t)
	aiCVE := "CVE-2026-8116"
	aiFix := researchForVerify(t, h2, aiCVE, "cres_verify_skip_ai_1")
	now = h2.nowFn().UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err = h2.st.DB().Exec(`UPDATE cve_distill_docs SET trust=?, verified_by=?, verified_at=?, updated_at=? WHERE id=?`,
		string(domain.KnowledgeTrustVerified), string(domain.VerifiedByAIVerifier), now, now, aiFix.doc.ID)
	require.NoError(t, err)
	callsBefore = h2.gw.callCount()
	result, err = h2.svc.Verify(h2.ctx, aiCVE, VerifyOptions{})
	require.NoError(t, err)
	require.True(t, result.Skipped)
	require.Contains(t, result.Reasons, "verified_ai")
	require.Equal(t, callsBefore, h2.gw.callCount())
}

func TestVerifyNilRedactorFailsClosed(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8117"
	researchForVerify(t, h, cveID, "cres_verify_noredact_1")
	h.svc.Redactor = nil
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	_, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.Error(t, err)
	require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
	require.Equal(t, 1, h.gw.callCount(), "nil redactor must fail before any verifier call")
	require.Zero(t, promoter.callCount())
	require.Zero(t, h.verificationCount())
}

func TestVerifyStateWarningsCodesOnlyAndNoDetailInEvents(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8118"
	h.setupBasic(cveID)
	detail := "RAW_VERIFY_WARNING_DETAIL_SHOULD_NOT_LEAK"
	h.adapter.setEPSSFn(func(context.Context, []string) ([]intel.EPSSEntry, error) {
		return nil, errors.New("epss failure " + detail)
	})
	h.adapter.setKEVFn(func(context.Context) ([]intel.KEVEntry, error) {
		return nil, &intel.HTTPError{StatusCode: 403, URL: "https://www.cisa.gov/kev"}
	})
	bundle := h.collectBundle(cveID, FetchOptions{})
	require.NotEmpty(t, bundle.Warnings)
	h.setGatewayOutput(validResearchOutput(cveID, bundle))
	_, err := h.svc.Research(h.ctx, cveID, ResearchOptions{RunID: "cres_verify_warn_1"})
	require.NoError(t, err)
	doc := h.docFor(cveID)
	run := h.runByID("cres_verify_warn_1")
	claims := verificationClaimsFromRun(t, run)
	h.setAutoPromote(false)
	setVerificationGateway(t, h, validVerificationOutput(t, doc, bundle, claims))

	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.True(t, result.GatePassed)
	require.Equal(t, []string{"http_status", "source_unavailable"}, domain.WarningCodes(result.Warnings))
	require.GreaterOrEqual(t, len(result.Warnings), 2)

	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.Contains(t, row.WarningsJSON, detail, "structured warning details belong in verification row storage")
	require.NotContains(t, row.Error, detail)
	require.NotContains(t, row.VerdictJSON, detail)
	state := h.stateFor(cveID)
	require.Equal(t, `["http_status","source_unavailable"]`, state.WarningCodesJSON)
	require.Equal(t, len(result.Warnings), state.WarningCount)
	require.NotContains(t, state.WarningCodesJSON, detail)
	require.NotContains(t, state.LastError, detail)
	require.NoError(t, state.Validate())

	payloads := h.eventPayloadsForKind("cve_verify_run")
	require.Len(t, payloads, 1)
	require.Contains(t, payloads[0], `"warning_codes":["http_status","source_unavailable"]`)
	require.Contains(t, payloads[0], `"warning_count":`)
	require.NotContains(t, payloads[0], detail)
	require.NotContains(t, payloads[0], "detail")
	for _, payload := range h.eventPayloads() {
		require.NotContains(t, payload, detail)
	}
}

func TestVerifyNoSecretsPersistedAndNoFreeFormEvents(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8119"
	fix := researchForVerify(t, h, cveID, "cres_verify_secret_1")
	h.setAutoPromote(false)
	verOut := validVerificationOutput(t, fix.doc, fix.bundle, fix.claims)
	verOut.Claims[0].Explanation = "Explanation mentions " + researchTestAPIKey + " and " + researchTestExtraHeader + "."
	verOut.Notes = []string{"Note mentions " + researchTestAPIKey + "."}
	setVerificationGateway(t, h, verOut)
	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.True(t, result.GatePassed)

	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.NotContains(t, row.VerdictJSON, researchTestAPIKey)
	require.NotContains(t, row.VerdictJSON, researchTestExtraHeader)
	require.NotContains(t, row.WarningsJSON, researchTestAPIKey)
	require.NotContains(t, row.Error, researchTestAPIKey)
	require.NotContains(t, row.PromotionError, researchTestAPIKey)
	h.assertNoVerificationSecrets(t, researchTestAPIKey, researchTestExtraHeader)
	for _, payload := range h.eventPayloadsForKind("cve_verify_run") {
		require.NotContains(t, payload, researchTestAPIKey)
		require.NotContains(t, payload, researchTestExtraHeader)
		require.NotContains(t, payload, "warnings")
		require.NotContains(t, payload, "error")
		require.NotContains(t, payload, "detail")
	}
	state := h.stateFor(cveID)
	require.NotContains(t, state.LastError, researchTestAPIKey)
	require.NotContains(t, state.WarningCodesJSON, researchTestAPIKey)
	h.assertNoSecretPersisted(t, researchTestAPIKey, researchTestExtraHeader)
}

func TestVerifyRetryPromotionRequiresGatePassed(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8120"
	fix := researchForVerify(t, h, cveID, "cres_verify_retry_reject_1")
	verOut := validVerificationOutput(t, fix.doc, fix.bundle, fix.claims)
	verOut.Verdict = "rejected"
	h.setGatewayRaw(func() string {
		raw, _ := json.Marshal(verOut)
		return string(raw)
	}())
	verID := "ver_" + uuid.NewString()
	_, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	promoter := &fakeAIPromoter{}
	h.svc.Promoter = promoter
	_, err = h.svc.RetryPromotion(h.ctx, verID)
	require.Error(t, err)
	require.Zero(t, promoter.callCount())
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.False(t, row.Promoted)
}

func TestVerifyServiceUnavailableAndInvalidInputs(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8121"
	researchForVerify(t, h, cveID, "cres_verify_invalid_input_1")

	empty := &Service{}
	_, err := empty.Verify(h.ctx, cveID, VerifyOptions{})
	require.ErrorIs(t, err, ErrAutoVerifyUnavailable)
	_, err = empty.RetryPromotion(h.ctx, "ver_"+uuid.NewString())
	require.ErrorIs(t, err, ErrAutoVerifyUnavailable)

	_, err = h.svc.Verify(h.ctx, "not-a-cve", VerifyOptions{})
	require.ErrorIs(t, err, ErrCVEKnowledgeNotFound)
	_, err = h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: "ver_not-a-uuid"})
	require.ErrorIs(t, err, ErrInvalidSettings)
	_, err = h.svc.Verify(h.ctx, cveID, VerifyOptions{Trigger: "bogus"})
	require.ErrorIs(t, err, ErrInvalidSettings)
	_, err = h.svc.RetryPromotion(h.ctx, "ver_"+uuid.NewString())
	require.ErrorIs(t, err, store.ErrNotFound)

	// Missing KB/CVE document with valid settings fails closed before any model call.
	missingCVE := "CVE-2026-8122"
	h.setGatewayError(errors.New("must not be called"))
	h.adapter.setCVEListFn(func(context.Context, []string) ([]intel.CVERecord, error) {
		return nil, errors.New("must not fetch during verification")
	})
	_, err = h.svc.Verify(h.ctx, missingCVE, VerifyOptions{})
	require.ErrorIs(t, err, ErrVerificationNotReady)
	require.Equal(t, 1, h.gw.callCount())
}

func TestVerifyIndependenceComputedFromBoundResearchRun(t *testing.T) {
	t.Run("run and verifier same model cannot pass distinct-model policy", func(t *testing.T) {
		h := newResearchHarness(t)
		cveID := "CVE-2026-8130"
		fix := researchForVerify(t, h, cveID, "cres_indep_run_a_1")
		st, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		st.Enabled = false
		st.ResearchModel = "model-b"
		st.VerifierModel = "model-a"
		st.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctModel
		st.UpdatedAt = h.nowFn()
		st.UpdatedBy = "operator"
		require.NoError(t, h.st.UpsertAutoVerifySettings(h.ctx, *st))
		setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
		promoter := &fakeAIPromoter{}
		h.svc.Promoter = promoter
		verID := "ver_" + uuid.NewString()

		result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
		require.NoError(t, err)
		require.False(t, result.GatePassed)
		require.False(t, result.Promoted)
		require.Contains(t, result.Reasons, "independence_policy_unsatisfied")
		require.Zero(t, promoter.callCount())
		row, gerr := h.st.GetVerification(h.ctx, verID)
		require.NoError(t, gerr)
		require.Equal(t, domain.VerifierIndependenceSameModelSeparateCall, row.Independence)
		require.False(t, row.GatePassed)
		require.False(t, row.Promoted)
		require.Contains(t, row.GateReasonsJSON, "independence_policy_unsatisfied")
		require.Equal(t, domain.AutoVerifyStageRejected, h.stateFor(cveID).Stage)
		require.Equal(t, domain.KnowledgeTrustDerived, h.docFor(cveID).Trust)
	})

	t.Run("run independence distinct model passes despite current settings same model", func(t *testing.T) {
		h := newResearchHarness(t)
		cveID := "CVE-2026-8131"
		fix := researchForVerify(t, h, cveID, "cres_indep_run_b_1")
		st, err := h.st.GetAutoVerifySettings(h.ctx)
		require.NoError(t, err)
		st.Enabled = false
		st.ResearchModel = "model-b"
		st.VerifierModel = ""
		st.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctModel
		st.UpdatedAt = h.nowFn()
		st.UpdatedBy = "operator"
		require.NoError(t, h.st.UpsertAutoVerifySettings(h.ctx, *st))
		setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
		promoter := &fakeAIPromoter{}
		h.svc.Promoter = promoter
		verID := "ver_" + uuid.NewString()

		result, err := h.svc.Verify(h.ctx, cveID, VerifyOptions{VerificationID: verID})
		require.NoError(t, err)
		require.True(t, result.GatePassed)
		require.True(t, result.Promoted)
		require.Equal(t, 1, promoter.callCount())
		row, gerr := h.st.GetVerification(h.ctx, verID)
		require.NoError(t, gerr)
		require.Equal(t, domain.VerifierIndependenceDistinctModel, row.Independence)
		require.True(t, row.GatePassed)
		require.True(t, row.Promoted)
		require.Equal(t, domain.AutoVerifyStageVerifiedAI, h.stateFor(cveID).Stage)
		require.Equal(t, "model-b", h.gw.callAt(1).Req.Model)
	})
}

func TestVerifyPromoterFailureBookkeepingSurvivesCanceledContext(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8132"
	fix := researchForVerify(t, h, cveID, "cres_cancel_promo_fail_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	cancelCtx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	promoter := &fakeAIPromoter{}
	promoter.fn = func(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
		cancel()
		return domain.DistillDoc{}, errors.New("promotion failed after cancellation with " + researchTestAPIKey)
	}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()

	result, err := h.svc.Verify(cancelCtx, cveID, VerifyOptions{VerificationID: verID})
	require.ErrorIs(t, err, ErrPromotionPending)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	require.Equal(t, 1, promoter.callCount())
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.True(t, row.GatePassed)
	require.False(t, row.Promoted)
	require.NotEmpty(t, row.PromotionError)
	require.NotContains(t, row.PromotionError, researchTestAPIKey)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)
	require.Len(t, h.eventPayloadsForKind("cve_verify_run"), 1)
}

func TestVerifyMarkPromotedFailureBookkeepingSurvivesCanceledContext(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8133"
	fix := researchForVerify(t, h, cveID, "cres_cancel_mark_fail_1")
	setVerificationGateway(t, h, validVerificationOutput(t, fix.doc, fix.bundle, fix.claims))
	cancelCtx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	promoter := &fakeAIPromoter{}
	promoter.fn = func(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error) {
		cancel()
		return domain.DistillDoc{}, nil
	}
	h.svc.Promoter = promoter
	verID := "ver_" + uuid.NewString()
	_, err := h.st.DB().Exec(`CREATE TRIGGER fail_mark_promoted_cancel
		BEFORE UPDATE ON cve_verifications WHEN NEW.promoted = 1
		BEGIN SELECT RAISE(ABORT, 'forced mark promoted failure'); END`)
	require.NoError(t, err)

	result, err := h.svc.Verify(cancelCtx, cveID, VerifyOptions{VerificationID: verID})
	require.ErrorIs(t, err, ErrPromotionPending)
	require.True(t, result.GatePassed)
	require.False(t, result.Promoted)
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.False(t, row.Promoted)
	require.NotEmpty(t, row.PromotionError)
	require.Equal(t, domain.AutoVerifyStagePromotionPending, h.stateFor(cveID).Stage)
	require.Len(t, h.eventPayloadsForKind("cve_verify_run"), 1)
}

func TestVerifyGateFailBookkeepingSurvivesCanceledContext(t *testing.T) {
	h := newResearchHarness(t)
	cveID := "CVE-2026-8134"
	fix := researchForVerify(t, h, cveID, "cres_cancel_gate_fail_1")
	verOut := validVerificationOutput(t, fix.doc, fix.bundle, fix.claims)
	verOut.Verdict = "rejected"
	raw, err := json.Marshal(verOut)
	require.NoError(t, err)
	cancelCtx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	h.gw.setFn(func(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
		usageID, uerr := h.st.InsertUsage(ctx, domain.UsageRecord{
			RunID:             req.RunID,
			AgentRole:         req.AgentRole,
			ProviderProfileID: req.Profile.ID,
			Protocol:          req.Profile.Protocol,
			Model:             req.Req.Model,
			InputTokens:       13,
			OutputTokens:      8,
			TotalTokens:       21,
			CreatedAt:         h.nowFn(),
		})
		if uerr != nil {
			return gateway.CallResult{}, uerr
		}
		cancel()
		return gateway.CallResult{Text: string(raw), UsageRecordID: usageID, StopReason: "stop"}, nil
	})
	verID := "ver_" + uuid.NewString()
	result, err := h.svc.Verify(cancelCtx, cveID, VerifyOptions{VerificationID: verID})
	require.NoError(t, err)
	require.False(t, result.GatePassed)
	require.Equal(t, domain.VerificationVerdictRejected, result.Verdict)
	row, gerr := h.st.GetVerification(h.ctx, verID)
	require.NoError(t, gerr)
	require.False(t, row.GatePassed)
	require.Equal(t, domain.AutoVerifyStageRejected, h.stateFor(cveID).Stage)
	require.Len(t, h.eventPayloadsForKind("cve_verify_run"), 1)
}
