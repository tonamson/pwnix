package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// V2 U8 Task 7 finding chain API.
//
// Manual chains are created as candidates through verify.ChainService so
// member ownership, step coverage and evidence-bounded severity stay enforced
// in one place. Verification step-up creates/reuses a pending U1 shared
// approval (poc_replay or research_action for research-origin chains) and the
// retry consumes it atomically inside VerifyChain. No approval routes or
// tables are added here.

type findingChainResponse struct {
	domain.FindingChain
	Steps []domain.FindingChainStep `json:"steps"`
}

type findingChainCreateRequest struct {
	Title            string             `json:"title"`
	MemberFindingIDs []string           `json:"member_finding_ids"`
	Steps            []agents.ChainStep `json:"steps"`
	Prerequisites    []string           `json:"prerequisites"`
	ProposedSeverity string             `json:"proposed_severity"`
	Summary          string             `json:"summary"`
	Impact           string             `json:"impact"`
	Remediation      string             `json:"remediation"`
}

type chainVerifyRequest struct {
	MemberFindingIDs        []string                 `json:"member_finding_ids"`
	ReplayPasses            []verify.ChainReplayPass `json:"replay_passes"`
	Mode                    domain.POCRunMode        `json:"mode"`
	EvidenceIDs             []string                 `json:"evidence_ids"`
	ReproductionArtifactIDs []string                 `json:"reproduction_artifact_ids"`
	DemonstratedImpact      string                   `json:"demonstrated_impact"`
	DemonstratedSeverity    string                   `json:"demonstrated_severity"`
	VerifiedBy              string                   `json:"verified_by"`
	ApprovalID              string                   `json:"approval_id"`
	ApprovalHash            string                   `json:"approval_hash"`
}

type chainRejectRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) requireChains(w http.ResponseWriter) bool {
	if s.deps.Chains == nil || s.deps.Chains.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "chain service is not configured")
		return false
	}
	return true
}

func (s *Server) chainStore() *store.Store {
	if s.deps.Chains != nil && s.deps.Chains.Store != nil {
		return s.deps.Chains.Store
	}
	return s.deps.Store
}

func redactChainJSONField(raw string, r *vault.Redactor) string {
	if raw == "" || r == nil {
		return raw
	}
	if r.RedactString(raw) == raw {
		return raw
	}
	if safe, err := redactJSONWith(raw, r); err == nil {
		return safe
	}
	return r.RedactString(raw)
}

func (s *Server) chainResponseFrom(chain domain.FindingChain, steps []domain.FindingChainStep) findingChainResponse {
	red := s.vaultRedactor()
	out := chain
	out.Title = red.RedactString(out.Title)
	out.Summary = red.RedactString(out.Summary)
	out.Impact = red.RedactString(out.Impact)
	out.Remediation = red.RedactString(out.Remediation)
	out.ProvenanceAgent = red.RedactString(out.ProvenanceAgent)
	out.ProvenanceNode = red.RedactString(out.ProvenanceNode)
	out.PrerequisitesJSON = redactChainJSONField(out.PrerequisitesJSON, red)
	out.StepsJSON = redactChainJSONField(out.StepsJSON, red)
	out.VerificationRecordJSON = redactChainJSONField(out.VerificationRecordJSON, red)
	cleanSteps := make([]domain.FindingChainStep, 0, len(steps))
	for _, step := range steps {
		cp := step
		cp.StepRole = red.RedactString(cp.StepRole)
		cp.Description = red.RedactString(cp.Description)
		cp.EvidenceRefJSON = redactChainJSONField(cp.EvidenceRefJSON, red)
		cleanSteps = append(cleanSteps, cp)
	}
	return findingChainResponse{FindingChain: out, Steps: cleanSteps}
}

func (s *Server) loadChainResponse(ctx context.Context, chain domain.FindingChain) (findingChainResponse, error) {
	steps, err := s.chainStore().ListFindingChainSteps(ctx, chain.ID)
	if err != nil {
		return findingChainResponse{}, err
	}
	return s.chainResponseFrom(chain, steps), nil
}

func (s *Server) sanitizeChainText(raw string, maxRunes int) string {
	red := s.vaultRedactor()
	text := strings.ToValidUTF8(raw, "")
	text = red.RedactString(text)
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		runes := []rune(out)
		if len(runes) > maxRunes {
			out = strings.TrimSpace(string(runes[:maxRunes]))
		}
	}
	return out
}

func normalizeChainIDsAPI(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func chainMemberIDsFromStepsAPI(steps []domain.FindingChainStep) []string {
	ids := make([]string, 0, len(steps))
	for _, step := range steps {
		ids = append(ids, step.FindingID)
	}
	return normalizeChainIDsAPI(ids)
}

func writeChainErr(w http.ResponseWriter, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, approval.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
	case errors.Is(err, approval.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "conflict", "approval has expired")
	case errors.Is(err, approval.ErrApprovalHashMismatch):
		writeError(w, http.StatusBadRequest, "approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, approval.ErrApprovalInvalid):
		writeError(w, http.StatusConflict, "conflict", "approval is invalid or not approved")
	case errors.Is(err, verify.ErrChainAlreadyVerified):
		writeError(w, http.StatusConflict, "conflict", "chain is already verified")
	case errors.Is(err, verify.ErrChainAlreadyRejected):
		writeError(w, http.StatusConflict, "conflict", "chain is already rejected")
	case errors.Is(err, verify.ErrChainReplayFailed):
		writeError(w, http.StatusConflict, "chain_replay_failed", "chain replay pass failed")
	case errors.Is(err, verify.ErrChainReplayInsufficient):
		writeError(w, http.StatusConflict, "chain_replay_insufficient", "chain replay passes are insufficient")
	case errors.Is(err, verify.ErrChainMemberNotVerified):
		writeError(w, http.StatusConflict, "chain_member_not_verified", "chain member finding is not verified")
	case errors.Is(err, verify.ErrChainMemberNotFound):
		writeError(w, http.StatusBadRequest, "bad_request", "one or more chain member findings are invalid for this chain")
	case errors.Is(err, verify.ErrChainInvalid):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid chain request")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "conflict")
	case errors.Is(err, verify.ErrChainNotVerified):
		writeError(w, http.StatusBadRequest, "bad_request", "chain verification failed")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) listRunChains(w http.ResponseWriter, r *http.Request) {
	if !s.requireChains(w) {
		return
	}
	runID := strings.TrimSpace(chi.URLParam(r, "id"))
	st := s.chainStore()
	if _, err := st.GetRun(r.Context(), runID); err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	chains, err := st.ListFindingChainsByRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]findingChainResponse, 0, len(chains))
	for _, chain := range chains {
		resp, err := s.loadChainResponse(r.Context(), chain)
		if err != nil {
			writeChainErr(w, err, "chain not found")
			return
		}
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listFindingChains(w http.ResponseWriter, r *http.Request) {
	if !s.requireChains(w) {
		return
	}
	findingID := strings.TrimSpace(chi.URLParam(r, "id"))
	st := s.chainStore()
	finding, err := st.GetFinding(r.Context(), findingID)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	chains, err := st.ListFindingChainsByEngagement(r.Context(), finding.EngagementID)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	out := make([]findingChainResponse, 0)
	for _, chain := range chains {
		if chain.EngagementID != finding.EngagementID {
			continue
		}
		steps, err := st.ListFindingChainSteps(r.Context(), chain.ID)
		if err != nil {
			writeChainErr(w, err, "chain not found")
			return
		}
		member := false
		for _, step := range steps {
			if step.FindingID == finding.ID {
				member = true
				break
			}
		}
		if !member {
			continue
		}
		out = append(out, s.chainResponseFrom(chain, steps))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createFindingChain(w http.ResponseWriter, r *http.Request) {
	if !s.requireChains(w) {
		return
	}
	findingID := strings.TrimSpace(chi.URLParam(r, "id"))
	st := s.chainStore()
	finding, err := st.GetFinding(r.Context(), findingID)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	var req findingChainCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.sanitizeAPIError(err))
		return
	}
	if strings.TrimSpace(finding.RunID) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "finding is not associated with a run")
		return
	}
	memberIDs := req.MemberFindingIDs
	if len(memberIDs) == 0 {
		memberIDs = []string{finding.ID}
	} else {
		anchored := false
		for _, memberID := range memberIDs {
			if strings.TrimSpace(memberID) == finding.ID {
				anchored = true
				break
			}
		}
		if !anchored {
			writeError(w, http.StatusBadRequest, "bad_request", "member_finding_ids must include the path finding")
			return
		}
	}
	proposal := agents.ChainProposal{
		Title:            req.Title,
		MemberFindingIDs: memberIDs,
		Steps:            req.Steps,
		Prerequisites:    req.Prerequisites,
		ProposedSeverity: req.ProposedSeverity,
		Summary:          req.Summary,
		Impact:           req.Impact,
		Remediation:      req.Remediation,
	}
	created, err := s.deps.Chains.ProposeChain(r.Context(), finding.RunID, finding.EngagementID, "api", proposal, memberIDs)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	resp, err := s.loadChainResponse(r.Context(), *created)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) chainApprovalPayload(chain *domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, input verify.ChainVerificationInput) (string, string, error) {
	binding := verify.NewChainApprovalBinding(chain, memberIDs, kind, input, s.deps.Chains.Redactor)
	raw, err := binding.CanonicalJSON()
	if err != nil {
		return "", "", err
	}
	hash, err := binding.Hash()
	if err != nil {
		return "", "", err
	}
	return raw, hash, nil
}

func chainApprovalMatchesProposedAction(raw, expectedRaw string) bool {
	binding, err := verify.ParseChainApprovalBinding(raw)
	if err != nil {
		return false
	}
	canonical, err := binding.CanonicalJSON()
	return err == nil && canonical == expectedRaw
}

func (s *Server) ensureChainVerificationApproval(ctx context.Context, chain *domain.FindingChain, kind domain.ApprovalKind, proposedRaw, hash string) (*domain.Approval, error) {
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		return nil, errApprovalServiceUnavailable
	}
	now := s.deps.Now().UTC()
	_ = svc.Store.ExpireApprovals(ctx, now)
	if pending, err := svc.Store.ListApprovals(ctx, domain.ApprovalPending, chain.EngagementID); err == nil {
		for i := range pending {
			a := pending[i]
			if a.ApprovalKind == kind && a.InvocationHash == hash &&
				a.EngagementID == chain.EngagementID && a.RunID == chain.RunID &&
				chainApprovalMatchesProposedAction(a.ProposedActionJSON, proposedRaw) {
				cp := a
				return &cp, nil
			}
		}
	}
	created, err := svc.Request(ctx, approval.RequestInput{
		EngagementID:       chain.EngagementID,
		ApprovalKind:       kind,
		RunID:              chain.RunID,
		NodeID:             strings.TrimSpace(chain.ProvenanceNode),
		Description:        "Verify finding chain: " + s.sanitizeChainText(chain.Title, 120),
		Risk:               "high",
		ProposedActionJSON: proposedRaw,
		InvocationHash:     hash,
		RequestedAt:        now,
		ExpiresAt:          now.Add(approval.DefaultExpiry(kind)),
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func (s *Server) verifyChain(w http.ResponseWriter, r *http.Request) {
	if !s.requireChains(w) {
		return
	}
	chainID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req chainVerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.sanitizeAPIError(err))
		return
	}
	st := s.chainStore()
	chain, err := st.GetFindingChain(r.Context(), chainID)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	switch chain.Status {
	case domain.FindingChainStatusCandidate:
	case domain.FindingChainStatusVerified:
		writeError(w, http.StatusConflict, "conflict", "chain is already verified")
		return
	case domain.FindingChainStatusRejected:
		writeError(w, http.StatusConflict, "conflict", "chain is rejected")
		return
	default:
		writeError(w, http.StatusConflict, "conflict", "chain status is invalid")
		return
	}
	steps, err := st.ListFindingChainSteps(r.Context(), chain.ID)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	memberIDs := chainMemberIDsFromStepsAPI(steps)
	if len(memberIDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "chain has no member findings")
		return
	}
	findings, err := st.ListFindingsByIDs(r.Context(), memberIDs)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	researchOrigin := false
	for _, finding := range findings {
		if domain.EffectiveVerificationPolicy(finding.VerificationPolicy) == domain.VerificationPolicyResearchRepro {
			researchOrigin = true
			break
		}
	}
	requiredKind := domain.ApprovalKindPocReplay
	if researchOrigin {
		requiredKind = domain.ApprovalKindResearchAction
	}
	mode := req.Mode
	if mode == "" {
		mode = domain.POCRunModeLabReplica
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	input := verify.ChainVerificationInput{
		FindingIDs:              req.MemberFindingIDs,
		ReplayPasses:            req.ReplayPasses,
		Mode:                    mode,
		EvidenceIDs:             req.EvidenceIDs,
		ReproductionArtifactIDs: req.ReproductionArtifactIDs,
		DemonstratedImpact:      req.DemonstratedImpact,
		DemonstratedSeverity:    req.DemonstratedSeverity,
		VerifiedBy:              req.VerifiedBy,
		ApprovalID:              approvalID,
		ApprovalHash:            approvalHash,
		ResearchOrigin:          researchOrigin,
	}
	expectedRaw, expectedHash, err := s.chainApprovalPayload(chain, memberIDs, requiredKind, input)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid chain verification request")
		return
	}
	if approvalID == "" || approvalHash == "" {
		appr, err := s.ensureChainVerificationApproval(r.Context(), chain, requiredKind, expectedRaw, expectedHash)
		if err != nil {
			if errors.Is(err, errApprovalServiceUnavailable) {
				writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
				return
			}
			writeApprovalErr(w, err)
			return
		}
		writeStepUpRequired(w, appr, []string{string(requiredKind)}, "chain verification requires shared approval")
		return
	}
	now := s.deps.Now().UTC()
	approvalRow, approvalLookupErr := st.GetApproval(r.Context(), approvalID)
	if approvalLookupErr == nil && approvalRow != nil {
		if !approvalRow.ConsumedAt.IsZero() || strings.TrimSpace(approvalRow.ConsumedRef) != "" {
			writeApprovalErr(w, approval.ErrApprovalConsumed)
			return
		}
		if approvalRow.ApprovalKind != requiredKind ||
			approvalRow.EngagementID != chain.EngagementID ||
			approvalRow.RunID != chain.RunID {
			writeApprovalErr(w, approval.ErrApprovalInvalid)
			return
		}
		// Every retry must match the canonical chain/run/body binding and the
		// server-computed hash; never skip validation or trust a foreign hash.
		if approvalRow.InvocationHash == "" ||
			subtle.ConstantTimeCompare([]byte(approvalRow.InvocationHash), []byte(expectedHash)) != 1 ||
			subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 ||
			!chainApprovalMatchesProposedAction(approvalRow.ProposedActionJSON, expectedRaw) {
			writeError(w, http.StatusBadRequest, "approval_hash_mismatch", "approval hash mismatch")
			return
		}
		if approvalRow.Status == domain.ApprovalPending &&
			(approvalRow.ExpiresAt.IsZero() || approvalRow.ExpiresAt.After(now)) {
			writeStepUpRequired(w, approvalRow, []string{string(requiredKind)}, "chain verification approval is pending")
			return
		}
	}
	verified, err := s.deps.Chains.VerifyChain(r.Context(), chain.ID, input)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	resp, err := s.loadChainResponse(r.Context(), *verified)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) rejectChain(w http.ResponseWriter, r *http.Request) {
	if !s.requireChains(w) {
		return
	}
	chainID := strings.TrimSpace(chi.URLParam(r, "id"))
	var req chainRejectRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.sanitizeAPIError(err))
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "reason is required")
		return
	}
	if err := s.deps.Chains.RejectChain(r.Context(), chainID, req.Reason); err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	st := s.chainStore()
	updated, err := st.GetFindingChain(r.Context(), chainID)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	resp, err := s.loadChainResponse(r.Context(), *updated)
	if err != nil {
		writeChainErr(w, err, "chain not found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
