package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// V2 U8 Task 5 engine chain integration: worker report chain persistence,
// candidate rejection events, shared-approval step-up for verification and
// notification dispatch through the Task 3 notify_finding hook.

// ChainVerificationRequest is the engine-facing verification request. When
// ApprovalID/ApprovalHash are omitted (or point at a pending approval), the
// engine returns *ChainStepUpRequiredError with a server-created pending
// poc_replay/research_action approval; retrying with the approved ID/hash
// consumes it atomically inside verify.ChainService.VerifyChain.
type ChainVerificationRequest struct {
	ChainID                 string
	FindingIDs              []string
	ReplayPasses            []verify.ChainReplayPass
	Mode                    domain.POCRunMode
	EvidenceIDs             []string
	ReproductionArtifactIDs []string
	DemonstratedImpact      string
	DemonstratedSeverity    string
	VerifiedBy              string
	ApprovalID              string
	ApprovalHash            string
	ResearchOrigin          bool
	NodeID                  string
}

// ChainStepUpRequiredError mirrors the shared 409 step_up_required contract
// for chain verification. Retrying with ApprovalID and ApprovalHash after the
// operator approves the shared approval consumes it atomically.
type ChainStepUpRequiredError struct {
	ApprovalID      string
	ApprovalHash    string
	RequiredClasses []string
	Reason          string
}

func (e *ChainStepUpRequiredError) Error() string {
	if e == nil {
		return ""
	}
	classes := strings.Join(e.RequiredClasses, ",")
	if classes == "" {
		return "engine: chain verification step_up_required"
	}
	return "engine: chain verification step_up_required for class " + classes
}

type chainApprovalBinding struct {
	Kind                    string   `json:"kind"`
	EngagementID            string   `json:"engagement_id"`
	RunID                   string   `json:"run_id"`
	ChainID                 string   `json:"chain_id"`
	MemberFindingIDs        []string `json:"member_finding_ids"`
	Mode                    string   `json:"mode"`
	DemonstratedImpact      string   `json:"demonstrated_impact"`
	DemonstratedSeverity    string   `json:"demonstrated_severity"`
	ReplayPOCRunIDs         []string `json:"replay_poc_run_ids,omitempty"`
	EvidenceIDs             []string `json:"evidence_ids,omitempty"`
	ReproductionArtifactIDs []string `json:"reproduction_artifact_ids,omitempty"`
}

func sanitizeEngineChainTextWithRedactor(red *vault.Redactor, raw string, maxRunes int) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	s := strings.ToValidUTF8(raw, "")
	s = red.RedactString(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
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

func (e *Engine) sanitizeChainText(raw string, maxRunes int) string {
	return sanitizeEngineChainTextWithRedactor(e.effectiveRedactor(), raw, maxRunes)
}

func normalizeEngineChainTitle(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeEngineChainIDs(ids []string) []string {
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

func stepFindingIDs(steps []domain.FindingChainStep) []string {
	ids := make([]string, 0, len(steps))
	for _, step := range steps {
		ids = append(ids, step.FindingID)
	}
	return ids
}

// effectiveChainService returns the configured ChainService with missing
// dependencies filled from the Engine and the chain notification callback
// wired when no custom callback was supplied.
func (e *Engine) effectiveChainService() *verify.ChainService {
	if e == nil {
		return nil
	}
	var svc verify.ChainService
	switch {
	case e.Chains != nil:
		svc = *e.Chains
	case e.ChainService != nil:
		svc = *e.ChainService
	}
	if svc.Store == nil {
		svc.Store = e.Store
	}
	if svc.Now == nil {
		svc.Now = e.now
	}
	if svc.Approvals == nil {
		svc.Approvals = e.effectiveApprovals()
	}
	if svc.Findings == nil {
		if e.Verify != nil {
			f := *e.Verify
			if f.Store == nil {
				f.Store = e.Store
			}
			if f.Now == nil {
				f.Now = e.now
			}
			svc.Findings = &f
		} else if e.Store != nil {
			svc.Findings = &verify.Service{Store: e.Store, Now: e.now}
		}
	}
	if svc.OnChainEvent == nil {
		svc.OnChainEvent = e.onChainEvent
	}
	if svc.Redactor == nil {
		svc.Redactor = e.effectiveRedactor()
	}
	return &svc
}

// onChainEvent dispatches chain_created/chain_upgraded through the existing
// best-effort notify_finding enqueue path with dedupe
// chain:<id>:<eventKind>:<severity>. Allowed Task 3 chain notification event
// kinds are domain.NotificationEventChainCreated and
// domain.NotificationEventChainUpgraded only; the chain_verified
// (non-escalation) callback is audit-only and intentionally dropped here
// because Task 3 notify payload validation rejects unknown chain event kinds.
func (e *Engine) onChainEvent(ctx context.Context, chain domain.FindingChain, eventKind string) {
	if e == nil || e.Queue == nil {
		return
	}
	switch eventKind {
	case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
	default:
		return
	}
	payload := NotifyFindingPayload{
		ChainID:      chain.ID,
		EventKind:    eventKind,
		EngagementID: chain.EngagementID,
		RunID:        chain.RunID,
		Severity:     string(chain.ChainSeverity),
		DedupeKey:    "chain:" + chain.ID + ":" + eventKind + ":" + string(chain.ChainSeverity),
	}
	_, _ = e.EnqueueNotificationBestEffort(ctx, payload)
}

func (e *Engine) ProposeChain(ctx context.Context, runID, engagementID, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error) {
	svc := e.effectiveChainService()
	if svc == nil {
		return nil, errors.New("engine: chain service is not configured")
	}
	return svc.ProposeChain(ctx, runID, engagementID, nodeID, proposal, memberFindingIDs)
}

func (e *Engine) VerifyChain(ctx context.Context, chainID string, input verify.ChainVerificationInput) (*domain.FindingChain, error) {
	svc := e.effectiveChainService()
	if svc == nil {
		return nil, errors.New("engine: chain service is not configured")
	}
	return svc.VerifyChain(ctx, chainID, input)
}

func (e *Engine) RejectChain(ctx context.Context, chainID, reason string) error {
	svc := e.effectiveChainService()
	if svc == nil {
		return errors.New("engine: chain service is not configured")
	}
	return svc.RejectChain(ctx, chainID, reason)
}

func resolveEngineChainMembers(proposal agents.ChainProposal, byID, byTitle map[string]domain.Finding) ([]string, []string) {
	memberSet := map[string]struct{}{}
	unresolved := []string{}
	for _, rawID := range proposal.MemberFindingIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if f, ok := byID[id]; ok {
			memberSet[f.ID] = struct{}{}
		} else {
			unresolved = append(unresolved, "id:"+id)
		}
	}
	for _, rawTitle := range proposal.MemberFindingTitles {
		title := strings.TrimSpace(rawTitle)
		if title == "" {
			continue
		}
		if f, ok := byTitle[normalizeEngineChainTitle(title)]; ok {
			memberSet[f.ID] = struct{}{}
		} else {
			unresolved = append(unresolved, "title:"+title)
		}
	}
	ids := make([]string, 0, len(memberSet))
	for id := range memberSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sort.Strings(unresolved)
	return ids, unresolved
}

func (e *Engine) appendChainRejectedEvent(ctx context.Context, run *domain.Run, node *domain.Node, proposal agents.ChainProposal, reason string, unresolved []string, cause error) {
	if e == nil || e.Store == nil || run == nil || node == nil {
		return
	}
	payload := map[string]any{
		"engagement_id": run.EngagementID,
		"run_id":        run.ID,
		"node_id":       node.ID,
		"title":         e.sanitizeChainText(proposal.Title, 255),
		"reason":        reason,
	}
	if len(unresolved) > 0 {
		clean := make([]string, 0, len(unresolved))
		for _, item := range unresolved {
			clean = append(clean, e.sanitizeChainText(item, 200))
		}
		payload["unresolved_members"] = clean
	}
	if cause != nil {
		safe := cause.Error()
		if red := e.effectiveRedactor(); red != nil {
			safe = red.RedactString(safe)
		}
		payload["error"] = e.sanitizeChainText(safe, 500)
	}
	_ = e.appendEvent(ctx, &run.ID, node.ID, verify.EventFindingChainRejected, domain.EventActorSystem, "chain_service", payload)
}

// persistReportChains resolves worker-proposed chain members against the
// run's canonical findings and persists candidate chains through
// ChainService.ProposeChain. Every failure is recorded as a
// finding_chain_rejected event and never fails the worker node.
func (e *Engine) persistReportChains(ctx context.Context, run *domain.Run, node *domain.Node, proposals []agents.ChainProposal) {
	if e == nil || e.Store == nil || run == nil || node == nil || len(proposals) == 0 {
		return
	}
	svc := e.effectiveChainService()
	if svc == nil {
		return
	}
	runFindings, err := e.Store.ListFindingsByRun(ctx, run.ID)
	if err != nil {
		for _, proposal := range proposals {
			e.appendChainRejectedEvent(ctx, run, node, proposal, "load_run_findings_failed", nil, err)
		}
		return
	}
	byID := make(map[string]domain.Finding, len(runFindings))
	byTitle := make(map[string]domain.Finding, len(runFindings))
	for _, f := range runFindings {
		if f.EngagementID != run.EngagementID {
			continue
		}
		byID[f.ID] = f
		if key := normalizeEngineChainTitle(f.Title); key != "" {
			if _, exists := byTitle[key]; !exists {
				byTitle[key] = f
			}
		}
	}
	for _, proposal := range proposals {
		memberIDs, unresolved := resolveEngineChainMembers(proposal, byID, byTitle)
		if len(unresolved) > 0 || len(memberIDs) == 0 {
			if len(unresolved) == 0 {
				unresolved = []string{"no_members"}
			}
			e.appendChainRejectedEvent(ctx, run, node, proposal, "unresolved_member", unresolved, nil)
			continue
		}
		if _, err := svc.ProposeChain(ctx, run.ID, run.EngagementID, node.ID, proposal, memberIDs); err != nil {
			reason := "proposal_rejected"
			if errors.Is(err, verify.ErrChainMemberNotFound) {
				reason = "member_not_found"
			}
			e.appendChainRejectedEvent(ctx, run, node, proposal, reason, nil, err)
		}
	}
}

func (e *Engine) deriveChainReplayPasses(ctx context.Context, memberIDs []string) []verify.ChainReplayPass {
	out := []verify.ChainReplayPass{}
	if e == nil || e.Store == nil {
		return out
	}
	for _, findingID := range memberIDs {
		runs, err := e.Store.ListPOCRunByFinding(ctx, findingID)
		if err != nil {
			continue
		}
		artifactByEvidence := map[string]string{}
		if evs, err := e.Store.ListEvidenceByFinding(ctx, findingID); err == nil {
			for _, ev := range evs {
				artifactByEvidence[ev.ID] = ev.ArtifactID
			}
		}
		for _, r := range runs {
			// Derive only passing lab_replica replay runs. Historical failed or
			// error attempts (and in_scope_target runs) do not block a later
			// passing lab_replica replay; VerifyChain still enforces sufficient
			// per-member passes and rejects failed lab passes supplied explicitly.
			if r.Mode != domain.POCRunModeLabReplica || r.Result != domain.POCRunResultPass {
				continue
			}
			artifactID := artifactByEvidence[r.EvidenceID]
			if artifactID == "" {
				artifactID = r.EvidenceID
			}
			if artifactID == "" {
				continue
			}
			out = append(out, verify.ChainReplayPass{
				POCRunID: r.ID, ArtifactID: artifactID, FindingID: r.FindingID,
				Passed: true, Mode: r.Mode,
			})
		}
	}
	return out
}

func (e *Engine) ensureChainVerificationApproval(ctx context.Context, chain *domain.FindingChain, memberIDs []string, kind domain.ApprovalKind, req ChainVerificationRequest, mode domain.POCRunMode, passes []verify.ChainReplayPass) (*domain.Approval, error) {
	apprSvc := e.effectiveApprovals()
	if apprSvc == nil || apprSvc.Store == nil {
		return nil, errors.New("engine: approval service is not configured")
	}
	passIDs := make([]string, 0, len(passes))
	for _, p := range passes {
		if id := strings.TrimSpace(p.POCRunID); id != "" {
			passIDs = append(passIDs, id)
		}
	}
	binding := chainApprovalBinding{
		Kind:                    string(kind),
		EngagementID:            chain.EngagementID,
		RunID:                   chain.RunID,
		ChainID:                 chain.ID,
		MemberFindingIDs:        normalizeEngineChainIDs(memberIDs),
		Mode:                    string(mode),
		DemonstratedImpact:      e.sanitizeChainText(req.DemonstratedImpact, 2000),
		DemonstratedSeverity:    strings.TrimSpace(req.DemonstratedSeverity),
		ReplayPOCRunIDs:         passIDs,
		EvidenceIDs:             normalizeEngineChainIDs(req.EvidenceIDs),
		ReproductionArtifactIDs: normalizeEngineChainIDs(req.ReproductionArtifactIDs),
	}
	proposedRaw, err := policy.CanonicalApprovalJSON(binding)
	if err != nil {
		return nil, fmt.Errorf("engine: encode chain approval payload: %w", err)
	}
	hash, err := policy.CanonicalApprovalHash(string(kind), binding)
	if err != nil {
		return nil, fmt.Errorf("engine: compute chain approval hash: %w", err)
	}
	if existing, err := e.Store.ListApprovals(ctx, domain.ApprovalPending, chain.EngagementID); err == nil {
		for i := range existing {
			a := existing[i]
			if a.ApprovalKind == kind && a.InvocationHash == hash &&
				a.EngagementID == chain.EngagementID && a.RunID == chain.RunID {
				return &a, nil
			}
		}
	}
	now := e.now()
	description := "Verify finding chain: " + e.sanitizeChainText(chain.Title, 120)
	created, err := apprSvc.Request(ctx, approval.RequestInput{
		EngagementID: chain.EngagementID, ApprovalKind: kind,
		RunID: chain.RunID, NodeID: strings.TrimSpace(req.NodeID),
		Description: description, Risk: "high",
		ProposedActionJSON: string(proposedRaw), InvocationHash: hash,
		RequestedAt: now, ExpiresAt: now.Add(approval.DefaultExpiry(kind)),
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// RequestChainVerification drives the shared-approval step-up flow and then
// verifies the chain with the supplied or derived U4/U5 replay passes.
func (e *Engine) RequestChainVerification(ctx context.Context, req ChainVerificationRequest) (*domain.FindingChain, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("engine: store is not configured")
	}
	if ctx == nil {
		return nil, errors.New("engine: context is required")
	}
	chainID := strings.TrimSpace(req.ChainID)
	if chainID == "" {
		return nil, errors.New("engine: chain_id is required")
	}
	chain, err := e.Store.GetFindingChain(ctx, chainID)
	if err != nil {
		return nil, err
	}
	if chain.Status == domain.FindingChainStatusVerified {
		return nil, fmt.Errorf("%w: chain %s is already verified", verify.ErrChainAlreadyVerified, chain.ID)
	}
	if chain.Status == domain.FindingChainStatusRejected {
		return nil, fmt.Errorf("%w: chain %s is rejected", verify.ErrChainNotVerified, chain.ID)
	}
	steps, err := e.Store.ListFindingChainSteps(ctx, chain.ID)
	if err != nil {
		return nil, err
	}
	memberIDs := normalizeEngineChainIDs(stepFindingIDs(steps))
	findings, err := e.Store.ListFindingsByIDs(ctx, memberIDs)
	if err != nil {
		return nil, err
	}
	researchOrigin := req.ResearchOrigin
	for _, f := range findings {
		if domain.EffectiveVerificationPolicy(f.VerificationPolicy) == domain.VerificationPolicyResearchRepro {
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
	passes := req.ReplayPasses
	if len(passes) == 0 {
		passes = e.deriveChainReplayPasses(ctx, memberIDs)
	}
	if strings.TrimSpace(req.ApprovalID) == "" || strings.TrimSpace(req.ApprovalHash) == "" {
		appr, err := e.ensureChainVerificationApproval(ctx, chain, memberIDs, requiredKind, req, mode, passes)
		if err != nil {
			return nil, err
		}
		return nil, &ChainStepUpRequiredError{
			ApprovalID: appr.ID, ApprovalHash: appr.InvocationHash,
			RequiredClasses: []string{string(requiredKind)},
			Reason:          "chain verification requires shared approval",
		}
	}
	if pending, err := e.Store.GetApproval(ctx, strings.TrimSpace(req.ApprovalID)); err == nil && pending != nil &&
		pending.Status == domain.ApprovalPending && pending.ApprovalKind == requiredKind &&
		(pending.EngagementID == "" || pending.EngagementID == chain.EngagementID) {
		hash := pending.InvocationHash
		if hash == "" {
			hash = strings.TrimSpace(req.ApprovalHash)
		}
		return nil, &ChainStepUpRequiredError{
			ApprovalID: pending.ID, ApprovalHash: hash,
			RequiredClasses: []string{string(requiredKind)},
			Reason:          "chain verification approval is pending",
		}
	}
	input := verify.ChainVerificationInput{
		FindingIDs:              req.FindingIDs,
		ReplayPasses:            passes,
		Mode:                    mode,
		EvidenceIDs:             req.EvidenceIDs,
		ReproductionArtifactIDs: req.ReproductionArtifactIDs,
		DemonstratedImpact:      req.DemonstratedImpact,
		DemonstratedSeverity:    req.DemonstratedSeverity,
		VerifiedBy:              req.VerifiedBy,
		ApprovalID:              strings.TrimSpace(req.ApprovalID),
		ApprovalHash:            strings.TrimSpace(req.ApprovalHash),
		ResearchOrigin:          researchOrigin,
	}
	return e.effectiveChainService().VerifyChain(ctx, chain.ID, input)
}
