package cveauto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
)

// Independent verification sentinels. Callers map these with errors.Is.
var (
	ErrEvidenceStale               = errors.New("cveauto: evidence is stale or missing")
	ErrVerificationBindingMismatch = errors.New("cveauto: verify job binding does not match current document/evidence")
	ErrPromotionPending            = errors.New("cveauto: promotion pending repair")
)

// AIPromoter is the single promotion boundary implemented by the D1 distill
// service in Task 7. cveauto never implements promotion itself.
type AIPromoter interface {
	PromoteAIVerified(ctx context.Context, in domain.VerifiedPromotion) (domain.DistillDoc, error)
}

// VerificationBinding is the immutable doc/evidence binding carried by a
// verify job. Every field must match current ready state.
type VerificationBinding struct {
	DocID                string
	DocVersion           int
	DocContentHash       string
	EvidenceManifestHash string
}

// VerifyOptions controls one independent verification attempt.
type VerifyOptions struct {
	Trigger        domain.DistillTrigger
	VerificationID string // optional preallocated ver_<uuid>; empty generates one
	Expected       *VerificationBinding
	Force          bool
}

// VerifyResult is the bounded outcome of one verification attempt.
type VerifyResult struct {
	CVEID                string
	VerificationID       string
	DocID                string
	DocVersion           int
	DocContentHash       string
	EvidenceManifestHash string
	Verdict              domain.VerificationVerdict
	GatePassed           bool
	Promoted             bool
	Skipped              bool
	Reasons              []string
	Confidence           float64
	Score                float64
	Warnings             []domain.AutoWarning
	UsageRecordIDs       []int64
}

const aiPromotionInternalNote = "Independent CVE verifier passed the deterministic verification gate with exact document and evidence bindings."

var verificationIDPattern = regexp.MustCompile(`^ver_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validVerificationIDStrict(id string) bool {
	return verificationIDPattern.MatchString(id)
}

func validVerificationIDToken(id string) bool {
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

func validKdocID(id string) bool {
	if len(id) <= len("kdoc_") || len(id) > 128 || !strings.HasPrefix(id, "kdoc_") {
		return false
	}
	for _, r := range id[len("kdoc_"):] {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func verificationBindingComplete(b VerificationBinding) bool {
	return validKdocID(b.DocID) &&
		b.DocVersion >= 1 &&
		isLowerHexSHA256(b.DocContentHash) &&
		isLowerHexSHA256(b.EvidenceManifestHash)
}

func latestRunForVerifiedDoc(runs []domain.ResearchRun, doc *domain.DistillDoc) *domain.ResearchRun {
	if doc == nil {
		return nil
	}
	for i := range runs {
		run := runs[i]
		if run.Status == domain.ResearchRunCompleted &&
			strings.EqualFold(run.CVEID, doc.CVEID) &&
			run.DocID == doc.ID &&
			run.DocVersion == doc.Version &&
			run.DocContentHash == doc.ContentHash &&
			isLowerHexSHA256(run.EvidenceManifestHash) {
			return &runs[i]
		}
	}
	return nil
}

func verificationBindingMatches(b VerificationBinding, doc *domain.DistillDoc, runs []domain.ResearchRun) bool {
	if doc == nil || !verificationBindingComplete(b) {
		return false
	}
	if b.DocID != doc.ID || b.DocVersion != doc.Version ||
		b.DocContentHash != doc.ContentHash || b.EvidenceManifestHash != doc.SourceHash {
		return false
	}
	run := latestRunForVerifiedDoc(runs, doc)
	return run != nil && run.EvidenceManifestHash == b.EvidenceManifestHash
}

func parseResearchRunClaims(raw string) ([]agents.ResearchClaim, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '[' {
		return nil, errors.New("research claims ledger is missing")
	}
	var claims []agents.ResearchClaim
	if err := json.Unmarshal([]byte(trimmed), &claims); err != nil {
		return nil, errors.New("research claims ledger is invalid")
	}
	if len(claims) == 0 || len(claims) > 60 {
		return nil, errors.New("research claims ledger count is invalid")
	}
	return claims, nil
}

func (s *Service) loadVerifierFreshEvidence(ctx context.Context, cveID string, run *domain.ResearchRun, now time.Time) ([]domain.AutoEvidence, []agents.ResearchEvidence, []domain.AutoWarning, error) {
	trimmedIDs := strings.TrimSpace(run.EvidenceIDsJSON)
	if trimmedIDs == "" || trimmedIDs[0] != '[' {
		return nil, nil, nil, fmt.Errorf("%w: research run evidence ids missing", ErrEvidenceStale)
	}
	var ids []string
	if err := json.Unmarshal([]byte(trimmedIDs), &ids); err != nil || len(ids) == 0 || len(ids) > researchMaxEvidenceIDs {
		return nil, nil, nil, fmt.Errorf("%w: research run evidence ids invalid", ErrEvidenceStale)
	}
	allRows, err := s.Store.ListAutoEvidenceByCVE(ctx, cveID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cveauto: load evidence rows: %w", err)
	}
	byID := make(map[string]domain.AutoEvidence, len(allRows))
	for _, row := range allRows {
		byID[row.ID] = row
	}
	warnings := normalizeResearchWarnings(parseWarnings(run.WarningsJSON))
	rows := make([]domain.AutoEvidence, 0, len(ids))
	evidence := make([]agents.ResearchEvidence, 0, len(ids))
	seen := map[string]bool{}
	freshPrimary := false
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		row, ok := byID[id]
		if !ok {
			return nil, nil, nil, fmt.Errorf("%w: cited evidence row missing", ErrEvidenceStale)
		}
		if row.CVEID != cveID || row.Validate() != nil {
			return nil, nil, nil, fmt.Errorf("%w: cited evidence row invalid", ErrEvidenceStale)
		}
		if !gateEvidenceFresh(row, now) {
			return nil, nil, nil, fmt.Errorf("%w: cited evidence row is stale or expired", ErrEvidenceStale)
		}
		if s.Artifacts == nil {
			return nil, nil, nil, ErrAutoVerifyUnavailable
		}
		data, rec, aerr := s.Artifacts.Read(ctx, row.ArtifactID, int64(MaxEvidenceTextBytes)+1)
		if aerr != nil || rec == nil || len(data) > MaxEvidenceTextBytes ||
			rec.SHA256 != row.TextSHA256 || sha256HexBytes(data) != row.TextSHA256 {
			return nil, nil, nil, fmt.Errorf("%w: cited evidence artifact missing or hash mismatch", ErrEvidenceStale)
		}
		rows = append(rows, row)
		evidence = append(evidence, agents.ResearchEvidence{
			ID:         row.ID,
			SourceKey:  row.SourceKey,
			URL:        row.URL,
			Title:      row.Title,
			Kind:       row.SourceKey,
			ArtifactID: row.ArtifactID,
			SHA256:     row.TextSHA256,
			RawSHA256:  row.RawSHA256,
			Text:       string(data),
			Truncated:  row.Truncated,
			Stale:      row.Stale,
		})
		warnings = appendWarnUnique(warnings, parseWarnings(row.WarningsJSON)...)
		if policy, ok := SourcePolicyFor(row.SourceKey); ok && policy.Primary && gateEvidenceFresh(row, now) {
			freshPrimary = true
		}
	}
	if len(rows) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: no evidence rows available", ErrEvidenceStale)
	}
	if !freshPrimary {
		return nil, nil, nil, fmt.Errorf("%w: no fresh primary evidence for %s", ErrPrimarySourceUnavailable, cveID)
	}
	warnings = normalizeResearchWarnings(warnings)
	return rows, evidence, warnings, nil
}

func privacySafeWarningCodes(warnings []domain.AutoWarning) []string {
	codes := domain.WarningCodes(warnings)
	if codes == nil {
		return []string{}
	}
	return codes
}

func (s *Service) upsertVerifyState(ctx context.Context, cveID string, existing *domain.AutoVerifyState, stage domain.AutoVerifyStage, doc *domain.DistillDoc, run *domain.ResearchRun, verificationID, lastError string, warnings *[]domain.AutoWarning, now time.Time) error {
	var state domain.AutoVerifyState
	if existing != nil {
		state = *existing
	}
	state.CVEID = cveID
	state.Stage = stage
	if existing != nil {
		state.Attempts = existing.Attempts + 1
	} else {
		state.Attempts = 1
	}
	state.LastError = lastError
	state.NextRetryAt = time.Time{}
	if run != nil {
		state.LastResearchRunID = run.ID
		state.EvidenceManifestHash = run.EvidenceManifestHash
	}
	if verificationID != "" {
		state.LastVerificationID = verificationID
	}
	if doc != nil {
		state.DocID = doc.ID
		state.DocVersion = doc.Version
		state.DocContentHash = doc.ContentHash
		if run == nil && isLowerHexSHA256(doc.SourceHash) {
			state.EvidenceManifestHash = doc.SourceHash
		}
	}
	if warnings != nil {
		ws := normalizeResearchWarnings(*warnings)
		state.WarningCodesJSON = researchWarningCodesJSON(ws)
		state.WarningCount = len(ws)
	} else if strings.TrimSpace(state.WarningCodesJSON) == "" {
		state.WarningCodesJSON = "[]"
		state.WarningCount = 0
	}
	state.LastAttemptedAt = now
	state.UpdatedAt = now
	if state.CreatedAt.IsZero() {
		state.CreatedAt = now
	}
	if state.UpdatedAt.Before(state.CreatedAt) {
		state.UpdatedAt = state.CreatedAt
	}
	if state.LastAttemptedAt.Before(state.CreatedAt) {
		state.LastAttemptedAt = state.CreatedAt
	}
	return s.Store.UpsertAutoVerifyState(ctx, state)
}

func (s *Service) failVerifyPreflight(ctx context.Context, cveID string, existing *domain.AutoVerifyState, doc *domain.DistillDoc, run *domain.ResearchRun, verificationID string, stage domain.AutoVerifyStage, reason string, now time.Time) {
	_ = s.upsertVerifyState(ctx, cveID, existing, stage, doc, run, verificationID, reason, nil, now)
}

func (s *Service) findMatchingVerification(ctx context.Context, cveID string, doc *domain.DistillDoc, run *domain.ResearchRun, eff EffectiveAutoVerifyConfig, gateConfigHash string) (*domain.Verification, error) {
	offset := 0
	for {
		rows, total, err := s.Store.ListVerifications(ctx, cveID, "", 50, offset)
		if err != nil {
			return nil, err
		}
		for i := range rows {
			v := rows[i]
			if v.CVEID != cveID || v.DocID != doc.ID || v.DocVersion != doc.Version ||
				v.DocContentHash != doc.ContentHash || v.EvidenceManifestHash != run.EvidenceManifestHash ||
				v.VerifierProviderProfileID != eff.VerifierProviderProfileID ||
				v.VerifierModel != eff.VerifierModel ||
				v.VerifierPromptVersion != eff.VerifyPromptVersion ||
				v.VerifierSchemaVersion != agents.CVEVerifySchemaVersion ||
				v.PromptSHA256 != agents.CVEVerifyPromptHash() ||
				strings.TrimSpace(v.SkillHashesJSON) != "[]" &&
					strings.TrimSpace(v.SkillHashesJSON) != "" ||
				v.Independence != eff.Independence ||
				v.GatePolicyVersion != GatePolicyVersion ||
				v.GateConfigHash != gateConfigHash {
				continue
			}
			vc := v
			return &vc, nil
		}
		offset += len(rows)
		if len(rows) == 0 || offset >= total {
			break
		}
	}
	return nil, nil
}

func parseUsageIDsJSON(raw string) []int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []int64{}
	}
	var ids []int64
	if err := json.Unmarshal([]byte(trimmed), &ids); err != nil {
		return []int64{}
	}
	return normalizeUsageRecordIDs(ids)
}

func parseStringArrayJSON(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return []string{}
	}
	if values == nil {
		return []string{}
	}
	return values
}

func fillVerifyResultFromVerification(result *VerifyResult, v *domain.Verification) {
	if result == nil || v == nil {
		return
	}
	result.CVEID = v.CVEID
	result.VerificationID = v.ID
	result.DocID = v.DocID
	result.DocVersion = v.DocVersion
	result.DocContentHash = v.DocContentHash
	result.EvidenceManifestHash = v.EvidenceManifestHash
	result.Verdict = v.Verdict
	result.GatePassed = v.GatePassed
	result.Promoted = v.Promoted
	result.Confidence = v.VerifierConfidence
	result.Score = v.VerifierScore
	result.Warnings = normalizeResearchWarnings(parseWarnings(v.WarningsJSON))
	result.UsageRecordIDs = parseUsageIDsJSON(v.UsageRecordIDsJSON)
}

func verificationVerifiedReason(doc *domain.DistillDoc) string {
	if doc == nil {
		return "verified"
	}
	switch doc.VerifiedBy {
	case string(domain.VerifiedByAIVerifier):
		return "verified_ai"
	case string(domain.VerifiedByOperator):
		return "verified_operator"
	default:
		return "verified"
	}
}

type verificationClaimSummary struct {
	ClaimID       string  `json:"claim_id"`
	Verdict       string  `json:"verdict"`
	Confidence    float64 `json:"confidence,omitempty"`
	EvidenceCount int     `json:"evidence_count"`
	CitationCount int     `json:"citation_count"`
}

type verificationVerdictSummary struct {
	SchemaVersion      string                     `json:"schema_version"`
	CVEID              string                     `json:"cve_id"`
	Verdict            string                     `json:"verdict"`
	Confidence         float64                    `json:"confidence"`
	ClaimsTotal        int                        `json:"claims_total"`
	ClaimsSupported    int                        `json:"claims_supported"`
	ClaimsUnsupported  int                        `json:"claims_unsupported"`
	ClaimsContradicted int                        `json:"claims_contradicted"`
	ClaimsUnclear      int                        `json:"claims_unclear"`
	Claims             []verificationClaimSummary `json:"claims"`
	ContradictionCount int                        `json:"contradiction_count"`
	HallucinationCount int                        `json:"hallucination_count"`
	CitationErrorCount int                        `json:"citation_error_count"`
	CatalogErrorCount  int                        `json:"catalog_error_count"`
}

func buildVerificationVerdictSummaryJSON(out agents.VerificationOutput, counts GateResult) string {
	claims := make([]verificationClaimSummary, 0, len(out.Claims))
	for _, claim := range out.Claims {
		claims = append(claims, verificationClaimSummary{
			ClaimID:       strings.TrimSpace(claim.ClaimID),
			Verdict:       strings.ToLower(strings.TrimSpace(claim.Verdict)),
			Confidence:    claim.Confidence,
			EvidenceCount: len(claim.EvidenceIDs),
			CitationCount: len(claim.Citations),
		})
	}
	summary := verificationVerdictSummary{
		SchemaVersion:      agents.CVEVerifySchemaVersion,
		CVEID:              strings.ToUpper(strings.TrimSpace(out.CVEID)),
		Verdict:            strings.ToLower(strings.TrimSpace(out.Verdict)),
		Confidence:         out.Confidence,
		ClaimsTotal:        counts.ClaimsTotal,
		ClaimsSupported:    counts.ClaimsSupported,
		ClaimsUnsupported:  counts.ClaimsUnsupported,
		ClaimsContradicted: counts.ClaimsContradicted,
		ClaimsUnclear:      counts.ClaimsUnclear,
		Claims:             claims,
		ContradictionCount: len(out.Contradictions),
		HallucinationCount: len(out.Hallucinations),
		CitationErrorCount: len(out.CitationErrors),
		CatalogErrorCount:  len(out.CatalogErrors),
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func buildVerificationErrorVerdictSummaryJSON(cveID, docHash, manifestHash string) string {
	summary := map[string]any{
		"schema_version":         agents.CVEVerifySchemaVersion,
		"cve_id":                 cveID,
		"doc_content_hash":       docHash,
		"evidence_manifest_hash": manifestHash,
		"verdict":                string(domain.VerificationVerdictError),
		"claims_total":           0,
		"claims_supported":       0,
		"claims_unsupported":     0,
		"claims_contradicted":    0,
		"claims_unclear":         0,
		"contradiction_count":    0,
		"hallucination_count":    0,
		"citation_error_count":   0,
		"catalog_error_count":    0,
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func normalizeStringCodes(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range in {
		code := strings.TrimSpace(raw)
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	return out
}

func marshalStringCodes(in []string) string {
	values := normalizeStringCodes(in)
	// Keep deterministic output order without importing sort in multiple places.
	for i := 0; i < len(values); i++ {
		for j := i + 1; j < len(values); j++ {
			if values[j] < values[i] {
				values[i], values[j] = values[j], values[i]
			}
		}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func (s *Service) sanitizeAndValidateVerificationOutput(out agents.VerificationOutput, req agents.VerificationRequest, creds providers.Credentials) (agents.VerificationOutput, []string, error) {
	var zero agents.VerificationOutput
	redactor := s.redactorWithCreds(creds)
	if redactor == nil {
		return zero, nil, trajectory.ErrRedactorRequired
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return zero, nil, fmt.Errorf("cveauto: encode verification output: %w", err)
	}
	clean, err := trajectory.SanitizeForCapture(redactor, raw)
	if err != nil {
		return zero, nil, fmt.Errorf("cveauto: sanitize verification output: %w", err)
	}
	var sanitized agents.VerificationOutput
	if err := json.Unmarshal(clean, &sanitized); err != nil {
		return zero, nil, errors.New("cveauto: sanitized verification output is not valid JSON")
	}
	return agents.ValidateVerificationOutput(sanitized, req)
}

type verifyRunEventPayload struct {
	CVEID                string   `json:"cve_id"`
	VerificationID       string   `json:"verification_id"`
	ResearchRunID        string   `json:"research_run_id,omitempty"`
	DocID                string   `json:"doc_id"`
	DocVersion           int      `json:"doc_version"`
	DocContentHash       string   `json:"doc_content_hash"`
	EvidenceManifestHash string   `json:"evidence_manifest_hash"`
	Verdict              string   `json:"verdict"`
	GatePassed           bool     `json:"gate_passed"`
	Promoted             bool     `json:"promoted"`
	ClaimsTotal          int      `json:"claims_total"`
	ClaimsSupported      int      `json:"claims_supported"`
	ClaimsUnsupported    int      `json:"claims_unsupported"`
	ClaimsContradicted   int      `json:"claims_contradicted"`
	ClaimsUnclear        int      `json:"claims_unclear"`
	VerifierConfidence   float64  `json:"verifier_confidence"`
	VerifierScore        float64  `json:"verifier_score"`
	ReasonCodes          []string `json:"reason_codes"`
	WarningCodes         []string `json:"warning_codes"`
	WarningCount         int      `json:"warning_count"`
}

func (s *Service) emitVerifyRunEvent(ctx context.Context, ev verifyRunEventPayload, verificationID string, now time.Time) error {
	ev.ReasonCodes = normalizeStringCodes(ev.ReasonCodes)
	if ev.WarningCodes == nil {
		ev.WarningCodes = []string{}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	runID := verificationID
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       &runID,
		Ts:          now,
		Kind:        "cve_verify_run",
		ActorType:   domain.EventActorSystem,
		ActorID:     "cve_verifier",
		PayloadJSON: string(raw),
	})
	return err
}

func (s *Service) usageTotals(ctx context.Context, ids []int64) (int64, int64) {
	acctCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.usageTokens(acctCtx, ids)
}

func (s *Service) safeVerifyErrorText(creds providers.Credentials, err error) string {
	text := strings.TrimSpace(s.safeErrorText(creds, err))
	if text == "" {
		return "verification error"
	}
	return text
}

// verifyWriteContext detaches terminal verification bookkeeping from caller
// cancellation with a short timeout so a canceled job cannot leave promoted
// flags, promotion errors, state or events partially written.
func verifyWriteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
}

func (s *Service) recordVerificationFailure(ctx context.Context, cveID string, existing *domain.AutoVerifyState, doc *domain.DistillDoc, run *domain.ResearchRun, verificationID string, eff EffectiveAutoVerifyConfig, gateCfg GateConfig, creds providers.Credentials, cause error, warnings []domain.AutoWarning, usageIDs []int64, attempts int, now time.Time) (VerifyResult, string, error) {
	warnings = normalizeResearchWarnings(warnings)
	usageIDs = normalizeUsageRecordIDs(usageIDs)
	tokensIn, tokensOut := s.usageTotals(ctx, usageIDs)
	safe := s.safeVerifyErrorText(creds, cause)
	warningsJSON, werr := marshalWarnings(warnings)
	if werr != nil {
		warningsJSON = "[]"
	}
	verification := domain.Verification{
		ID:                        verificationID,
		CVEID:                     cveID,
		ResearchRunID:             run.ID,
		DocID:                     doc.ID,
		DocVersion:                doc.Version,
		DocContentHash:            doc.ContentHash,
		EvidenceManifestHash:      run.EvidenceManifestHash,
		VerifierProviderProfileID: eff.VerifierProviderProfileID,
		VerifierModel:             eff.VerifierModel,
		VerifierPromptVersion:     eff.VerifyPromptVersion,
		VerifierSchemaVersion:     agents.CVEVerifySchemaVersion,
		PromptSHA256:              agents.CVEVerifyPromptHash(),
		SkillHashesJSON:           "[]",
		Independence:              eff.Independence,
		Verdict:                   domain.VerificationVerdictError,
		GatePassed:                false,
		GatePolicyVersion:         GatePolicyVersion,
		GateConfigHash:            GateConfigHash(gateCfg),
		GateReasonsJSON:           `["verifier_verdict_not_verified"]`,
		VerifierConfidence:        0,
		VerifierScore:             0,
		ClaimsTotal:               0,
		ClaimsSupported:           0,
		ClaimsUnsupported:         0,
		ClaimsContradicted:        0,
		ClaimsUnclear:             0,
		VerdictJSON:               buildVerificationErrorVerdictSummaryJSON(cveID, doc.ContentHash, run.EvidenceManifestHash),
		Promoted:                  false,
		PromotionError:            "",
		UsageRecordIDsJSON:        researchUsageIDsJSON(usageIDs),
		TokensInput:               tokensIn,
		TokensOutput:              tokensOut,
		Attempts:                  attempts,
		WarningsJSON:              warningsJSON,
		Error:                     safe,
		CreatedAt:                 now,
		UpdatedAt:                 now,
		CompletedAt:               now,
	}
	writeCtx, cancelWrite := verifyWriteContext(ctx)
	defer cancelWrite()
	if err := s.Store.CreateVerification(writeCtx, verification); err != nil {
		return VerifyResult{}, safe, fmt.Errorf("cveauto: record verification error: %w", err)
	}
	_ = s.upsertVerifyState(writeCtx, cveID, existing, domain.AutoVerifyStageNeedsReview, doc, run, verificationID, "verifier_verdict_not_verified", &warnings, now)
	payload := verifyRunEventPayload{
		CVEID:                cveID,
		VerificationID:       verificationID,
		ResearchRunID:        run.ID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		Verdict:              string(domain.VerificationVerdictError),
		GatePassed:           false,
		Promoted:             false,
		ClaimsTotal:          0,
		ClaimsSupported:      0,
		ClaimsUnsupported:    0,
		ClaimsContradicted:   0,
		ClaimsUnclear:        0,
		VerifierConfidence:   0,
		VerifierScore:        0,
		ReasonCodes:          []string{"verifier_verdict_not_verified"},
		WarningCodes:         privacySafeWarningCodes(warnings),
		WarningCount:         len(warnings),
	}
	_ = s.emitVerifyRunEvent(writeCtx, payload, verificationID, now)
	result := VerifyResult{
		CVEID:                cveID,
		VerificationID:       verificationID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		Verdict:              domain.VerificationVerdictError,
		GatePassed:           false,
		Promoted:             false,
		Skipped:              false,
		Reasons:              []string{"verifier_verdict_not_verified"},
		Confidence:           0,
		Score:                0,
		Warnings:             warnings,
		UsageRecordIDs:       usageIDs,
	}
	return result, safe, nil
}

type verificationProvenancePayload struct {
	ID                        string    `json:"id"`
	Verdict                   string    `json:"verdict"`
	GatePassed                bool      `json:"gate_passed"`
	GatePolicyVersion         string    `json:"gate_policy_version"`
	GateConfigHash            string    `json:"gate_config_hash"`
	VerifierProviderProfileID string    `json:"verifier_provider_profile_id"`
	VerifierModel             string    `json:"verifier_model"`
	VerifierPromptVersion     string    `json:"verifier_prompt_version"`
	VerifierSchemaVersion     string    `json:"verifier_schema_version"`
	PromptSHA256              string    `json:"prompt_sha256"`
	SkillHashes               []string  `json:"skill_hashes"`
	Independence              string    `json:"independence"`
	EvidenceManifestHash      string    `json:"evidence_manifest_hash"`
	Confidence                float64   `json:"confidence"`
	Score                     float64   `json:"score"`
	WarningCodes              []string  `json:"warning_codes"`
	WarningCount              int       `json:"warning_count"`
	VerifiedBy                string    `json:"verified_by"`
	VerifiedAt                time.Time `json:"verified_at"`
}

func buildVerificationProvenanceJSON(v domain.Verification, warnings []domain.AutoWarning, now time.Time) (string, error) {
	warnings = normalizeResearchWarnings(warnings)
	payload := verificationProvenancePayload{
		ID:                        v.ID,
		Verdict:                   string(v.Verdict),
		GatePassed:                v.GatePassed,
		GatePolicyVersion:         v.GatePolicyVersion,
		GateConfigHash:            v.GateConfigHash,
		VerifierProviderProfileID: v.VerifierProviderProfileID,
		VerifierModel:             v.VerifierModel,
		VerifierPromptVersion:     v.VerifierPromptVersion,
		VerifierSchemaVersion:     v.VerifierSchemaVersion,
		PromptSHA256:              v.PromptSHA256,
		SkillHashes:               []string{},
		Independence:              string(v.Independence),
		EvidenceManifestHash:      v.EvidenceManifestHash,
		Confidence:                v.VerifierConfidence,
		Score:                     v.VerifierScore,
		WarningCodes:              privacySafeWarningCodes(warnings),
		WarningCount:              len(warnings),
		VerifiedBy:                string(domain.VerifiedByAIVerifier),
		VerifiedAt:                now.UTC(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func docVerificationProvenanceID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return ""
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return ""
	}
	extract := func(rawBlock json.RawMessage) string {
		var block struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawBlock, &block); err != nil {
			return ""
		}
		return strings.TrimSpace(block.ID)
	}
	if block, ok := obj["verification"]; ok {
		if id := extract(block); id != "" {
			return id
		}
	}
	if block, ok := obj["auto_verify"]; ok {
		var nested map[string]json.RawMessage
		if json.Unmarshal(block, &nested) == nil {
			if vblock, ok := nested["verification"]; ok {
				if id := extract(vblock); id != "" {
					return id
				}
			}
		}
	}
	for _, key := range []string{"id", "verification_id"} {
		if raw, ok := obj[key]; ok {
			var id string
			if json.Unmarshal(raw, &id) == nil && strings.TrimSpace(id) != "" {
				return strings.TrimSpace(id)
			}
		}
	}
	return ""
}

func (s *Service) markPromotionSkipped(ctx context.Context, v *domain.Verification, doc *domain.DistillDoc, existing *domain.AutoVerifyState, now time.Time, code string, warnings []domain.AutoWarning, bindingMatched bool) (VerifyResult, error) {
	writeCtx, cancelWrite := verifyWriteContext(ctx)
	defer cancelWrite()
	if err := s.Store.MarkVerificationPromoted(writeCtx, v.ID, false, code, now); err != nil {
		return VerifyResult{}, fmt.Errorf("cveauto: mark verification skipped: %w", err)
	}
	stage := domain.AutoVerifyStageVerificationPassed
	if existing != nil && existing.Stage.Valid() {
		stage = existing.Stage
	}
	var docForState *domain.DistillDoc
	if bindingMatched {
		docForState = doc
	}
	_ = s.upsertVerifyState(writeCtx, v.CVEID, existing, stage, docForState, nil, v.ID, code, &warnings, now)
	result := VerifyResult{}
	fillVerifyResultFromVerification(&result, v)
	result.Warnings = warnings
	result.Skipped = true
	result.Promoted = false
	result.GatePassed = v.GatePassed
	result.Reasons = []string{code}
	return result, nil
}

func (s *Service) retryPromotionLocked(ctx context.Context, v *domain.Verification) (VerifyResult, error) {
	result := VerifyResult{}
	fillVerifyResultFromVerification(&result, v)
	warnings := normalizeResearchWarnings(parseWarnings(v.WarningsJSON))
	result.Warnings = warnings
	now := s.nowUTC()
	writeCtx, cancelWrite := verifyWriteContext(ctx)
	defer cancelWrite()

	var existing *domain.AutoVerifyState
	if st, err := s.Store.GetAutoVerifyState(ctx, v.CVEID); err == nil && st != nil {
		existing = st
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load verify state: %w", err)
	}
	docPtr, derr := s.Store.GetDistillDocByCVE(ctx, v.CVEID)
	if derr != nil && !errors.Is(derr, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load document: %w", derr)
	}
	var doc *domain.DistillDoc
	if docPtr != nil {
		doc = docPtr
	}
	bindingMatched := doc != nil && doc.ID == v.DocID && doc.Version == v.DocVersion &&
		doc.ContentHash == v.DocContentHash && doc.SourceHash == v.EvidenceManifestHash
	if !bindingMatched {
		return s.markPromotionSkipped(ctx, v, doc, existing, now, "verification_superseded", warnings, false)
	}

	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		if doc.EffectiveVerifiedBy() == domain.VerifiedByAIVerifier &&
			docVerificationProvenanceID(doc.ProvenanceJSON) == v.ID {
			if err := s.Store.MarkVerificationPromoted(writeCtx, v.ID, true, "", now); err != nil {
				safe := s.safeVerifyErrorText(providers.Credentials{}, err)
				_ = s.upsertVerifyState(writeCtx, v.CVEID, existing, domain.AutoVerifyStagePromotionPending, doc, nil, v.ID, "promotion_mark_failed", &warnings, now)
				return result, fmt.Errorf("%w: %s", ErrPromotionPending, safe)
			}
			if err := s.upsertVerifyState(writeCtx, v.CVEID, existing, domain.AutoVerifyStageVerifiedAI, doc, nil, v.ID, "", &warnings, now); err != nil {
				return result, errors.New(s.safeVerifyErrorText(providers.Credentials{}, err))
			}
			result.Promoted = true
			result.GatePassed = true
			result.Skipped = false
			result.Verdict = v.Verdict
			return result, nil
		}
		return s.markPromotionSkipped(ctx, v, doc, existing, now, "verification_superseded", warnings, true)
	}
	if doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
		return s.markPromotionSkipped(ctx, v, doc, existing, now, "verification_superseded", warnings, true)
	}

	if s.Promoter == nil {
		_ = s.Store.MarkVerificationPromoted(writeCtx, v.ID, false, "promoter_unavailable", now)
		_ = s.upsertVerifyState(writeCtx, v.CVEID, existing, domain.AutoVerifyStagePromotionPending, doc, nil, v.ID, "promoter_unavailable", &warnings, now)
		result.Promoted = false
		result.GatePassed = true
		return result, fmt.Errorf("%w: promoter unavailable", ErrAutoVerifyUnavailable)
	}

	provJSON, perr := buildVerificationProvenanceJSON(*v, warnings, now)
	if perr != nil {
		return result, errors.New("cveauto: encode verification provenance")
	}
	promo := domain.VerifiedPromotion{
		CVEID:                v.CVEID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: v.EvidenceManifestHash,
		VerificationID:       v.ID,
		VerifiedBy:           domain.VerifiedByAIVerifier,
		ProvenanceJSON:       provJSON,
		Note:                 aiPromotionInternalNote,
		Now:                  now,
	}
	if _, err := s.Promoter.PromoteAIVerified(ctx, promo); err != nil {
		safe := s.safeVerifyErrorText(providers.Credentials{}, err)
		_ = s.Store.MarkVerificationPromoted(writeCtx, v.ID, false, safe, now)
		_ = s.upsertVerifyState(writeCtx, v.CVEID, existing, domain.AutoVerifyStagePromotionPending, doc, nil, v.ID, "promotion_pending", &warnings, now)
		result.Promoted = false
		result.GatePassed = true
		return result, fmt.Errorf("%w: %s", ErrPromotionPending, safe)
	}
	if err := s.Store.MarkVerificationPromoted(writeCtx, v.ID, true, "", now); err != nil {
		safe := s.safeVerifyErrorText(providers.Credentials{}, err)
		_ = s.Store.MarkVerificationPromoted(writeCtx, v.ID, false, "promotion_mark_failed", now)
		_ = s.upsertVerifyState(writeCtx, v.CVEID, existing, domain.AutoVerifyStagePromotionPending, doc, nil, v.ID, "promotion_mark_failed", &warnings, now)
		result.Promoted = false
		result.GatePassed = true
		return result, fmt.Errorf("%w: %s", ErrPromotionPending, safe)
	}
	if err := s.upsertVerifyState(writeCtx, v.CVEID, existing, domain.AutoVerifyStageVerifiedAI, doc, nil, v.ID, "", &warnings, now); err != nil {
		return result, errors.New(s.safeVerifyErrorText(providers.Credentials{}, err))
	}
	result.Promoted = true
	result.GatePassed = true
	result.Skipped = false
	result.Verdict = v.Verdict
	return result, nil
}

// RetryPromotion repairs a gate-passed verification whose promotion failed or
// was interrupted. It never calls the verifier model and never overwrites a
// document verified by an operator or by a different verification.
func (s *Service) RetryPromotion(ctx context.Context, verificationID string) (VerifyResult, error) {
	var result VerifyResult
	if s == nil || s.Store == nil {
		return result, ErrAutoVerifyUnavailable
	}
	if s.Redactor == nil {
		return result, fmt.Errorf("%w: %w", ErrAutoVerifyUnavailable, trajectory.ErrRedactorRequired)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	id := strings.TrimSpace(verificationID)
	if !validVerificationIDToken(id) {
		return result, fmt.Errorf("%w: invalid verification_id", ErrInvalidSettings)
	}
	v, err := s.Store.GetVerification(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return result, err
		}
		return result, fmt.Errorf("cveauto: load verification: %w", err)
	}
	fillVerifyResultFromVerification(&result, v)
	if v.Promoted {
		result.Skipped = true
		result.Reasons = []string{"already_promoted"}
		return result, nil
	}
	if !v.GatePassed {
		return result, fmt.Errorf("%w: verification gate did not pass", ErrVerificationNotReady)
	}
	release, err := s.acquireCVELock(ctx, v.CVEID)
	if err != nil {
		return result, err
	}
	defer release()
	ctx = s.markCVELockHeld(ctx, v.CVEID)
	return s.retryPromotionLocked(ctx, v)
}

// Verify runs the independent verifier pass, deterministic gate and optional
// promotion repair path for one ready derived CVE document.
func (s *Service) Verify(ctx context.Context, cveID string, opts VerifyOptions) (VerifyResult, error) {
	var result VerifyResult
	if s == nil || s.Store == nil || s.Agents == nil || s.Agents.Gateway == nil || s.Artifacts == nil {
		return result, ErrAutoVerifyUnavailable
	}
	if s.Redactor == nil {
		return result, fmt.Errorf("%w: %w", ErrAutoVerifyUnavailable, trajectory.ErrRedactorRequired)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	result.CVEID = cveID
	if !cveIDPattern.MatchString(cveID) {
		return result, fmt.Errorf("%w: invalid cve_id", ErrCVEKnowledgeNotFound)
	}
	trigger := opts.Trigger
	if trigger == "" {
		trigger = domain.DistillTriggerManual
	}
	if !trigger.Valid() {
		return result, fmt.Errorf("%w: invalid trigger %q", ErrInvalidSettings, trigger)
	}
	verificationID := strings.TrimSpace(opts.VerificationID)
	if verificationID != "" && !validVerificationIDStrict(verificationID) {
		return result, fmt.Errorf("%w: invalid verification_id", ErrInvalidSettings)
	}

	settingsPtr, err := s.Store.GetAutoVerifySettings(ctx)
	if err != nil || settingsPtr == nil {
		return result, fmt.Errorf("%w: load settings", ErrAutoVerifyUnavailable)
	}
	settings := domain.NormalizeAutoVerifySettings(*settingsPtr)
	eff, err := s.resolveSettingsForVerify(ctx, settings)
	if err != nil {
		return result, err
	}

	release, err := s.acquireCVELock(ctx, cveID)
	if err != nil {
		return result, err
	}
	defer release()
	ctx = s.markCVELockHeld(ctx, cveID)

	now := s.nowUTC()
	var existingState *domain.AutoVerifyState
	if st, serr := s.Store.GetAutoVerifyState(ctx, cveID); serr == nil && st != nil {
		existingState = st
	} else if serr != nil && !errors.Is(serr, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load verify state: %w", serr)
	}

	docPtr, derr := s.Store.GetDistillDocByCVE(ctx, cveID)
	if derr != nil && !errors.Is(derr, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load document: %w", derr)
	}
	var doc *domain.DistillDoc
	if docPtr != nil {
		doc = docPtr
		result.DocID = doc.ID
		result.DocVersion = doc.Version
		result.DocContentHash = doc.ContentHash
	}
	completedRuns, _, err := s.Store.ListResearchRuns(ctx, "", cveID, string(domain.ResearchRunCompleted), 50, 0)
	if err != nil {
		return result, fmt.Errorf("cveauto: load research runs: %w", err)
	}

	if opts.Expected != nil {
		b := *opts.Expected
		if doc == nil || !verificationBindingComplete(b) || !verificationBindingMatches(b, doc, completedRuns) {
			result.VerificationID = verificationID
			result.Reasons = []string{"doc_hash_mismatch"}
			s.failVerifyPreflight(ctx, cveID, existingState, doc, nil, verificationID, domain.AutoVerifyStageBlocked, "verification_binding_mismatch", now)
			return result, ErrVerificationBindingMismatch
		}
	}
	if doc == nil {
		return result, fmt.Errorf("%w: document not found", ErrVerificationNotReady)
	}
	if doc.Status != domain.DistillStatusReady {
		return result, fmt.Errorf("%w: document status %s", ErrVerificationNotReady, doc.Status)
	}
	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		result.VerificationID = verificationID
		result.Skipped = true
		result.Reasons = []string{verificationVerifiedReason(doc)}
		if isLowerHexSHA256(doc.SourceHash) {
			result.EvidenceManifestHash = doc.SourceHash
		}
		return result, nil
	}
	if doc.EffectiveTrust() != domain.KnowledgeTrustDerived {
		return result, fmt.Errorf("%w: document trust %s", ErrVerificationNotReady, doc.EffectiveTrust())
	}

	run := latestRunForVerifiedDoc(completedRuns, doc)
	if run == nil || !isLowerHexSHA256(doc.SourceHash) || run.EvidenceManifestHash != doc.SourceHash {
		result.Reasons = []string{"evidence_stale"}
		s.failVerifyPreflight(ctx, cveID, existingState, doc, run, "", domain.AutoVerifyStageStale, "evidence_stale", now)
		return result, fmt.Errorf("%w: matching completed research run unavailable", ErrEvidenceStale)
	}
	result.EvidenceManifestHash = run.EvidenceManifestHash
	// Verifier independence is a property of the actual bound research run
	// versus the effective verifier model, never just current settings.
	eff.Independence = domain.ComputeVerifierIndependence(
		run.ResearchProviderProfileID, run.ResearchModel,
		eff.VerifierProviderProfileID, eff.VerifierModel,
	)
	if opts.Expected != nil {
		b := *opts.Expected
		if b.EvidenceManifestHash != run.EvidenceManifestHash || b.DocID != doc.ID ||
			b.DocVersion != doc.Version || b.DocContentHash != doc.ContentHash {
			result.VerificationID = verificationID
			result.Reasons = []string{"doc_hash_mismatch"}
			s.failVerifyPreflight(ctx, cveID, existingState, doc, run, verificationID, domain.AutoVerifyStageBlocked, "verification_binding_mismatch", now)
			return result, ErrVerificationBindingMismatch
		}
	}

	claims, err := parseResearchRunClaims(run.ClaimsJSON)
	if err != nil {
		result.Reasons = []string{"evidence_stale"}
		s.failVerifyPreflight(ctx, cveID, existingState, doc, run, verificationID, domain.AutoVerifyStageStale, "evidence_stale", now)
		return result, fmt.Errorf("%w: research claims ledger unavailable", ErrEvidenceStale)
	}
	evidenceRows, verifierEvidence, warnings, err := s.loadVerifierFreshEvidence(ctx, cveID, run, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrPrimarySourceUnavailable):
			result.Reasons = []string{"primary_source_missing"}
			s.failVerifyPreflight(ctx, cveID, existingState, doc, run, verificationID, domain.AutoVerifyStageBlocked, "primary_source_missing", now)
		case errors.Is(err, ErrEvidenceStale):
			result.Reasons = []string{"evidence_stale"}
			s.failVerifyPreflight(ctx, cveID, existingState, doc, run, verificationID, domain.AutoVerifyStageStale, "evidence_stale", now)
		}
		return result, err
	}
	techniques, probeTools, err := s.loadResearchCatalogs(ctx)
	if err != nil {
		return result, errors.New(s.safeVerifyErrorText(providers.Credentials{}, err))
	}

	gateCfg := GateConfigFromSettings(settings)
	gateHash := GateConfigHash(gateCfg)
	cached, err := s.findMatchingVerification(ctx, cveID, doc, run, eff, gateHash)
	if err != nil {
		return result, fmt.Errorf("cveauto: load cached verification: %w", err)
	}
	if cached != nil {
		fillVerifyResultFromVerification(&result, cached)
		if cached.Promoted {
			result.Skipped = true
			result.Reasons = []string{"previous_verdict"}
			return result, nil
		}
		if cached.GatePassed && gateCfg.AutoPromote {
			return s.retryPromotionLocked(ctx, cached)
		}
		if !opts.Force {
			result.Skipped = true
			result.Reasons = []string{"previous_verdict"}
			return result, nil
		}
	}

	if verificationID == "" {
		verificationID = "ver_" + uuid.NewString()
	}
	result.VerificationID = verificationID
	if existing, gerr := s.Store.GetVerification(ctx, verificationID); gerr == nil && existing != nil {
		return result, fmt.Errorf("%w: verification_id already exists", ErrInvalidSettings)
	} else if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
		return result, fmt.Errorf("cveauto: load verification id: %w", gerr)
	}

	profile, err := s.Store.GetProviderProfile(ctx, eff.VerifierProviderProfileID)
	if err != nil || profile == nil {
		return result, fmt.Errorf("%w: verifier provider profile unavailable", ErrInvalidSettings)
	}
	creds, err := s.decryptProviderCredentials(profile)
	if err != nil {
		return result, err
	}
	var d1Out agents.DistillerOutput
	if err := json.Unmarshal([]byte(doc.DocJSON), &d1Out); err != nil {
		return result, fmt.Errorf("%w: invalid document snapshot", ErrVerificationNotReady)
	}

	call := agents.CallContext{
		Profile:       *profile,
		Creds:         creds,
		RunID:         verificationID,
		AgentRole:     agents.RoleCVEVerifier,
		Model:         eff.VerifierModel,
		MaxTokens:     settings.MaxOutputTokens,
		MaxAttempts:   settings.MaxAttempts,
		PromptVersion: eff.VerifyPromptVersion,
	}
	usageIDs := []int64{}
	attempts := []agents.DistillerAttempt{}
	req := agents.VerificationRequest{
		Call:                 call,
		CVEID:                cveID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		Document:             d1Out,
		Claims:               claims,
		Evidence:             verifierEvidence,
		TechniqueCatalog:     techniques,
		ProbeTools:           probeTools,
		MaxAttempts:          settings.MaxAttempts,
		MaxTokens:            settings.MaxOutputTokens,
		OnAttempt: func(a agents.DistillerAttempt) {
			attempts = append(attempts, a)
		},
		OnUsage: func(id int64) {
			if id != 0 {
				usageIDs = append(usageIDs, id)
			}
		},
	}
	out, verifyErr := s.Agents.VerifyResearch(ctx, req)
	if verifyErr != nil {
		failureNow := s.nowUTC()
		failRes, safe, perr := s.recordVerificationFailure(ctx, cveID, existingState, doc, run, verificationID, eff, gateCfg, creds, verifyErr, warnings, usageIDs, len(attempts), failureNow)
		if perr != nil {
			return failRes, perr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return failRes, ctxErr
		}
		if errors.Is(verifyErr, agents.ErrCVEVerifyNeedsReview) {
			return failRes, fmt.Errorf("%w: %s", agents.ErrCVEVerifyNeedsReview, safe)
		}
		return failRes, errors.New(safe)
	}

	validated, _, valErr := s.sanitizeAndValidateVerificationOutput(out, req, creds)
	if valErr != nil {
		failureNow := s.nowUTC()
		failRes, safe, perr := s.recordVerificationFailure(ctx, cveID, existingState, doc, run, verificationID, eff, gateCfg, creds, valErr, warnings, usageIDs, len(attempts), failureNow)
		if perr != nil {
			return failRes, perr
		}
		return failRes, fmt.Errorf("%w: %s", agents.ErrCVEVerifyNeedsReview, safe)
	}

	gateNow := s.nowUTC()
	gateRes, gateErr := EvaluateGate(GateInput{
		CVEID:            cveID,
		Doc:              *doc,
		Ideas:            doc.Ideas,
		ResearchRun:      *run,
		Evidence:         evidenceRows,
		ResearchClaims:   claims,
		Verification:     validated,
		Independence:     eff.Independence,
		TechniqueCatalog: techniques,
		ProbeTools:       probeTools,
		Config:           gateCfg,
		Now:              gateNow,
	})
	if gateErr != nil {
		failureNow := s.nowUTC()
		failRes, safe, perr := s.recordVerificationFailure(ctx, cveID, existingState, doc, run, verificationID, eff, gateCfg, creds, gateErr, warnings, usageIDs, len(attempts), failureNow)
		if perr != nil {
			return failRes, perr
		}
		return failRes, errors.New(safe)
	}
	allWarnings := normalizeResearchWarnings(append(warnings, gateRes.Warnings...))
	warningsJSON, werr := marshalWarnings(allWarnings)
	if werr != nil {
		return result, errors.New("cveauto: encode verification warnings")
	}
	usageIDs = normalizeUsageRecordIDs(usageIDs)
	tokensIn, tokensOut := s.usageTotals(ctx, usageIDs)
	verdict := domain.VerificationVerdict(strings.ToLower(strings.TrimSpace(validated.Verdict)))
	if !verdict.Valid() || verdict == domain.VerificationVerdictError {
		verdict = domain.VerificationVerdictInconclusive
	}
	gateReasonsJSON := marshalStringCodes(gateRes.Reasons)
	verification := domain.Verification{
		ID:                        verificationID,
		CVEID:                     cveID,
		ResearchRunID:             run.ID,
		DocID:                     doc.ID,
		DocVersion:                doc.Version,
		DocContentHash:            doc.ContentHash,
		EvidenceManifestHash:      run.EvidenceManifestHash,
		VerifierProviderProfileID: eff.VerifierProviderProfileID,
		VerifierModel:             eff.VerifierModel,
		VerifierPromptVersion:     eff.VerifyPromptVersion,
		VerifierSchemaVersion:     agents.CVEVerifySchemaVersion,
		PromptSHA256:              agents.CVEVerifyPromptHash(),
		SkillHashesJSON:           "[]",
		Independence:              eff.Independence,
		Verdict:                   verdict,
		GatePassed:                gateRes.Passed,
		GatePolicyVersion:         GatePolicyVersion,
		GateConfigHash:            gateRes.GateConfigHash,
		GateReasonsJSON:           gateReasonsJSON,
		VerifierConfidence:        validated.Confidence,
		VerifierScore:             gateRes.Score,
		ClaimsTotal:               gateRes.ClaimsTotal,
		ClaimsSupported:           gateRes.ClaimsSupported,
		ClaimsUnsupported:         gateRes.ClaimsUnsupported,
		ClaimsContradicted:        gateRes.ClaimsContradicted,
		ClaimsUnclear:             gateRes.ClaimsUnclear,
		VerdictJSON:               buildVerificationVerdictSummaryJSON(validated, gateRes),
		Promoted:                  false,
		PromotionError:            "",
		UsageRecordIDsJSON:        researchUsageIDsJSON(usageIDs),
		TokensInput:               tokensIn,
		TokensOutput:              tokensOut,
		Attempts:                  len(attempts),
		WarningsJSON:              warningsJSON,
		Error:                     "",
		CreatedAt:                 gateNow,
		UpdatedAt:                 gateNow,
		CompletedAt:               gateNow,
	}
	writeCtx, cancelWrite := verifyWriteContext(ctx)
	defer cancelWrite()
	if err := s.Store.CreateVerification(writeCtx, verification); err != nil {
		return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: record verification: %w", err)))
	}

	result.CVEID = cveID
	result.VerificationID = verificationID
	result.DocID = doc.ID
	result.DocVersion = doc.Version
	result.DocContentHash = doc.ContentHash
	result.EvidenceManifestHash = run.EvidenceManifestHash
	result.Verdict = verdict
	result.GatePassed = gateRes.Passed
	result.Promoted = false
	result.Reasons = normalizeStringCodes(gateRes.Reasons)
	result.Confidence = validated.Confidence
	result.Score = gateRes.Score
	result.Warnings = allWarnings
	result.UsageRecordIDs = usageIDs

	eventPayload := verifyRunEventPayload{
		CVEID:                cveID,
		VerificationID:       verificationID,
		ResearchRunID:        run.ID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		Verdict:              string(verdict),
		GatePassed:           gateRes.Passed,
		Promoted:             false,
		ClaimsTotal:          gateRes.ClaimsTotal,
		ClaimsSupported:      gateRes.ClaimsSupported,
		ClaimsUnsupported:    gateRes.ClaimsUnsupported,
		ClaimsContradicted:   gateRes.ClaimsContradicted,
		ClaimsUnclear:        gateRes.ClaimsUnclear,
		VerifierConfidence:   validated.Confidence,
		VerifierScore:        gateRes.Score,
		ReasonCodes:          normalizeStringCodes(gateRes.Reasons),
		WarningCodes:         privacySafeWarningCodes(allWarnings),
		WarningCount:         len(allWarnings),
	}

	if !gateRes.Passed {
		stage := domain.AutoVerifyStageRejected
		if verdict == domain.VerificationVerdictInconclusive {
			stage = domain.AutoVerifyStageInconclusive
		}
		if err := s.upsertVerifyState(writeCtx, cveID, existingState, stage, doc, run, verificationID, "", &allWarnings, gateNow); err != nil {
			return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: record verify state: %w", err)))
		}
		if err := s.emitVerifyRunEvent(writeCtx, eventPayload, verificationID, gateNow); err != nil {
			return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: append verify event: %w", err)))
		}
		return result, nil
	}

	if !gateCfg.AutoPromote {
		if err := s.upsertVerifyState(writeCtx, cveID, existingState, domain.AutoVerifyStageVerificationPassed, doc, run, verificationID, "", &allWarnings, gateNow); err != nil {
			return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: record verify state: %w", err)))
		}
		if err := s.emitVerifyRunEvent(writeCtx, eventPayload, verificationID, gateNow); err != nil {
			return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: append verify event: %w", err)))
		}
		return result, nil
	}

	if s.Promoter == nil {
		if err := s.Store.MarkVerificationPromoted(writeCtx, verificationID, false, "promoter_unavailable", gateNow); err != nil {
			return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: mark verification unavailable: %w", err)))
		}
		_ = s.upsertVerifyState(writeCtx, cveID, existingState, domain.AutoVerifyStagePromotionPending, doc, run, verificationID, "promoter_unavailable", &allWarnings, gateNow)
		_ = s.emitVerifyRunEvent(writeCtx, eventPayload, verificationID, gateNow)
		return result, fmt.Errorf("%w: promoter unavailable", ErrAutoVerifyUnavailable)
	}

	provJSON, perr := buildVerificationProvenanceJSON(verification, allWarnings, gateNow)
	if perr != nil {
		return result, errors.New("cveauto: encode verification provenance")
	}
	promo := domain.VerifiedPromotion{
		CVEID:                cveID,
		DocID:                doc.ID,
		DocVersion:           doc.Version,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: run.EvidenceManifestHash,
		VerificationID:       verificationID,
		VerifiedBy:           domain.VerifiedByAIVerifier,
		ProvenanceJSON:       provJSON,
		Note:                 aiPromotionInternalNote,
		Now:                  gateNow,
	}
	if _, err := s.Promoter.PromoteAIVerified(ctx, promo); err != nil {
		safe := s.safeVerifyErrorText(creds, err)
		if merr := s.Store.MarkVerificationPromoted(writeCtx, verificationID, false, safe, gateNow); merr != nil {
			return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: record promotion failure: %w", merr)))
		}
		_ = s.upsertVerifyState(writeCtx, cveID, existingState, domain.AutoVerifyStagePromotionPending, doc, run, verificationID, "promotion_pending", &allWarnings, gateNow)
		_ = s.emitVerifyRunEvent(writeCtx, eventPayload, verificationID, gateNow)
		return result, fmt.Errorf("%w: %s", ErrPromotionPending, safe)
	}
	if err := s.Store.MarkVerificationPromoted(writeCtx, verificationID, true, "", gateNow); err != nil {
		safe := s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: mark verification promoted: %w", err))
		_ = s.Store.MarkVerificationPromoted(writeCtx, verificationID, false, "promotion_mark_failed", gateNow)
		_ = s.upsertVerifyState(writeCtx, cveID, existingState, domain.AutoVerifyStagePromotionPending, doc, run, verificationID, "promotion_mark_failed", &allWarnings, gateNow)
		_ = s.emitVerifyRunEvent(writeCtx, eventPayload, verificationID, gateNow)
		return result, fmt.Errorf("%w: %s", ErrPromotionPending, safe)
	}
	if err := s.upsertVerifyState(writeCtx, cveID, existingState, domain.AutoVerifyStageVerifiedAI, doc, run, verificationID, "", &allWarnings, gateNow); err != nil {
		return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: record verify state: %w", err)))
	}
	result.Promoted = true
	eventPayload.Promoted = true
	if err := s.emitVerifyRunEvent(writeCtx, eventPayload, verificationID, gateNow); err != nil {
		return result, errors.New(s.safeVerifyErrorText(creds, fmt.Errorf("cveauto: append verify event: %w", err)))
	}
	return result, nil
}
