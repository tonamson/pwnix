package impactplanner

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

// Autonomous Impact Maximization Task A6: chain/severity/impact integration.
//
// The planner observes verified chain/impact state only through the canonical
// A2 ImpactScore (backed by the A1 impact graph and U8 verified FindingChain
// records). It never verifies or escalates a chain itself: candidate chain
// proposals flow through verify.ChainService.ProposeChain and the operator/
// verifier gate remains verify.ChainService.VerifyChain (all member findings
// verified, end-to-end lab_replica replay, demonstrated impact/severity and a
// consumed shared approval). No second chain table, state machine or
// verification service is introduced here.

// ChainProposer is the candidate-only subset of the existing U8
// verify.ChainService used by the planner chain_analysis action. ProposeChain
// persists candidate chains only; it cannot verify or escalate severity.
type ChainProposer interface {
	ProposeChain(ctx context.Context, runID, engagementID, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error)
}

// ChainAnalysisRequest is the normalized planner-facing request for one
// bounded U8 chain_analysis action. Bounds are validated against
// chaingraph.Min/Max; omitted (zero) values use chaingraph defaults.
type ChainAnalysisRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	CampaignID    string
	Goal          string
	StepID        string
	PlanHash      string
	StateHash     string
	MaxDepth      int
	MaxMembers    int
	MaxCandidates int
}

// ChainAnalysisOutcome is the candidate-only outcome of one chain_analysis
// action. ChainIDs must reference candidate chains persisted by the existing
// verify.ChainService.ProposeChain; the outcome never grants verified status,
// severity escalation or approval authority.
type ChainAnalysisOutcome struct {
	Candidates   int
	Proposed     int
	Skipped      int
	Duplicate    int
	ChainIDs     []string
	ResultHash   string
	EvidenceRefs []string
}

// ChainAnalysisRunner executes a bounded chain_analysis action candidate-only
// via the existing U8 graph search and ChainService.ProposeChain. Engine
// wiring may supply an adapter over its ChainAnalysisHandler; the planner never
// calls VerifyChain itself.
type ChainAnalysisRunner interface {
	RunChainAnalysis(ctx context.Context, req ChainAnalysisRequest) (ChainAnalysisOutcome, error)
}

// CandidateChainAnalysisRunner is the default candidate-only runner: it builds
// the canonical same-engagement U8 finding graph, runs bounded Search and
// persists candidate chains through the injected ChainProposer (the existing
// verify.ChainService). It never creates approvals and never verifies/escalates.
type CandidateChainAnalysisRunner struct {
	Store    *store.Store
	Proposer ChainProposer
}

func validateChainAnalysisRunnerBounds(depth, members, candidates int) error {
	if depth != 0 && (depth < chaingraph.MinDepth || depth > chaingraph.MaxDepthLimit) {
		return fmt.Errorf("%w: chain_analysis max_depth must be between %d and %d", ErrPlanRejected, chaingraph.MinDepth, chaingraph.MaxDepthLimit)
	}
	if members != 0 && (members < chaingraph.MinMembers || members > chaingraph.MaxMembersLimit) {
		return fmt.Errorf("%w: chain_analysis max_members must be between %d and %d", ErrPlanRejected, chaingraph.MinMembers, chaingraph.MaxMembersLimit)
	}
	if candidates != 0 && (candidates < chaingraph.MinCandidates || candidates > chaingraph.MaxCandidatesCap) {
		return fmt.Errorf("%w: chain_analysis max_candidates must be between %d and %d", ErrPlanRejected, chaingraph.MinCandidates, chaingraph.MaxCandidatesCap)
	}
	return nil
}

func (r CandidateChainAnalysisRunner) RunChainAnalysis(ctx context.Context, req ChainAnalysisRequest) (ChainAnalysisOutcome, error) {
	var outcome ChainAnalysisOutcome
	if ctx == nil {
		return outcome, fmt.Errorf("%w: context is required", ErrPlanRejected)
	}
	if r.Store == nil || r.Proposer == nil {
		return outcome, fmt.Errorf("%w: chain analysis runner is not configured", ErrPlannerNotConfigured)
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	if engagementID == "" || runID == "" {
		return outcome, fmt.Errorf("%w: chain_analysis requires engagement_id and run_id", ErrInvalidRunRequest)
	}
	if err := validateChainAnalysisRunnerBounds(req.MaxDepth, req.MaxMembers, req.MaxCandidates); err != nil {
		return outcome, err
	}
	graph, err := chaingraph.BuildGraph(ctx, r.Store, engagementID, runID)
	if err != nil {
		if errors.Is(err, chaingraph.ErrCrossEngagement) {
			return outcome, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return outcome, fmt.Errorf("impactplanner: chain_analysis build graph: %w", err)
	}
	candidates, err := chaingraph.Search(graph, chaingraph.Options{
		MaxDepth: req.MaxDepth, MaxMembers: req.MaxMembers, MaxCandidates: req.MaxCandidates,
	})
	if err != nil {
		return outcome, fmt.Errorf("impactplanner: chain_analysis search: %w", err)
	}
	existing, err := r.Store.ListFindingChainsByRun(ctx, runID)
	if err != nil {
		return outcome, fmt.Errorf("impactplanner: chain_analysis list existing chains: %w", err)
	}
	seenChains := make(map[string]bool, len(existing)+len(candidates))
	for _, chain := range existing {
		if chain.EngagementID != engagementID {
			return outcome, fmt.Errorf("%w: existing chain scope mismatch", ErrCrossEngagement)
		}
		seenChains[chain.ID] = true
	}
	proposed, skipped, duplicate := 0, 0, 0
	chainIDs := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if len(candidate.MemberFindingIDs) == 0 {
			skipped++
			continue
		}
		proposal := agents.ChainProposal{
			Title:            candidate.Title,
			MemberFindingIDs: append([]string(nil), candidate.MemberFindingIDs...),
			Steps:            append([]agents.ChainStep(nil), candidate.Steps...),
			ProposedSeverity: candidate.ProposedSeverity,
			Summary:          candidate.Rationale,
			Impact:           "Candidate chain composed from same-engagement finding graph; verification pending.",
		}
		if strings.TrimSpace(candidate.Rationale) != "" {
			proposal.Prerequisites = []string{candidate.Rationale}
		}
		chain, perr := r.Proposer.ProposeChain(ctx, runID, engagementID, strings.TrimSpace(req.NodeID), proposal, candidate.MemberFindingIDs)
		if perr != nil {
			if errors.Is(perr, verify.ErrChainMemberNotFound) || errors.Is(perr, verify.ErrChainInvalid) {
				skipped++
				continue
			}
			if ctx.Err() != nil {
				return outcome, ctx.Err()
			}
			return outcome, fmt.Errorf("impactplanner: chain_analysis propose candidate: %w", perr)
		}
		if chain == nil {
			return outcome, fmt.Errorf("%w: chain_analysis proposer returned no candidate chain", ErrPlanRejected)
		}
		if chain.EngagementID != engagementID {
			return outcome, fmt.Errorf("%w: chain_analysis candidate scope mismatch", ErrCrossEngagement)
		}
		if chain.Status != domain.FindingChainStatusCandidate {
			return outcome, fmt.Errorf("%w: chain_analysis may only propose candidate chains", ErrPlanRejected)
		}
		if seenChains[chain.ID] {
			duplicate++
		} else {
			seenChains[chain.ID] = true
			proposed++
		}
		chainIDs = append(chainIDs, chain.ID)
	}
	sort.Strings(chainIDs)
	// Normalize unique chain IDs (duplicate proposals/deduped returns cite the
	// same canonical candidate chain ID once).
	uniqueIDs := make([]string, 0, len(chainIDs))
	for _, id := range chainIDs {
		if len(uniqueIDs) == 0 || uniqueIDs[len(uniqueIDs)-1] != id {
			uniqueIDs = append(uniqueIDs, id)
		}
	}
	outcome = ChainAnalysisOutcome{
		Candidates: len(candidates), Proposed: proposed, Skipped: skipped,
		Duplicate: duplicate, ChainIDs: uniqueIDs,
	}
	return outcome, nil
}

// ChainProgress is the planner-facing verified/candidate impact read-model
// derived exclusively from the canonical A2 ImpactScore. Candidate chains
// contribute to CandidateImpact only and are never listed in VerifiedChains or
// VerifiedImpactRefs.
type ChainProgress struct {
	VerifiedImpactRefs []string
	VerifiedChains     []string
	CandidateChains    []string
	VerifiedImpact     float64
	CandidateImpact    float64
}

func chainProgressFromScore(score campaign.ImpactScore) ChainProgress {
	progress := ChainProgress{
		VerifiedImpactRefs: []string{},
		VerifiedChains:     []string{},
		CandidateChains:    []string{},
		VerifiedImpact:     score.VerifiedImpact,
		CandidateImpact:    score.CandidateImpact,
	}
	refSet := map[string]bool{}
	seenVerifiedChains := map[string]bool{}
	seenCandidateChains := map[string]bool{}
	for _, comp := range score.Components {
		if comp.RefID == "" {
			continue
		}
		if comp.Verified {
			if !refSet[comp.RefID] {
				refSet[comp.RefID] = true
				progress.VerifiedImpactRefs = append(progress.VerifiedImpactRefs, comp.RefID)
			}
			if comp.Kind == "chain" && !seenVerifiedChains[comp.RefID] {
				seenVerifiedChains[comp.RefID] = true
				progress.VerifiedChains = append(progress.VerifiedChains, comp.RefID)
			}
		} else if comp.Kind == "chain" && !seenCandidateChains[comp.RefID] {
			seenCandidateChains[comp.RefID] = true
			progress.CandidateChains = append(progress.CandidateChains, comp.RefID)
		}
	}
	sort.Strings(progress.VerifiedImpactRefs)
	sort.Strings(progress.VerifiedChains)
	sort.Strings(progress.CandidateChains)
	return progress
}

// ChainProgress returns the verified/candidate chain and verified impact
// read-model for engagementID. It is read-only: it computes the canonical A2
// score, never writes verified state, never verifies chains and never emits
// events. Cross-engagement data fails closed with the generic
// ErrCrossEngagement error and never echoes foreign IDs or secrets.
func (p *Planner) ChainProgress(ctx context.Context, engagementID string) (ChainProgress, error) {
	if p == nil || p.store == nil {
		return ChainProgress{}, ErrPlannerNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" || !validSafeID(p.redactor, engagementID) {
		return ChainProgress{}, fmt.Errorf("%w: engagement_id is required", ErrInvalidRunRequest)
	}
	if p.coverage == nil {
		return ChainProgress{}, ErrPlannerNotConfigured
	}
	score, err := p.coverage.ComputeImpactScore(ctx, engagementID, campaign.ImpactValueModel{})
	if err != nil {
		if errors.Is(err, campaign.ErrImpactScoreCrossEngagement) || errors.Is(err, chaingraph.ErrCrossEngagement) {
			return ChainProgress{}, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return ChainProgress{}, fmt.Errorf("impactplanner: compute chain progress: %w", err)
	}
	return chainProgressFromScore(score), nil
}

func parseChainAnalysisRequest(req ActionRequest) (ChainAnalysisRequest, error) {
	if err := validateChainAnalysisParams(req.Params); err != nil {
		return ChainAnalysisRequest{}, err
	}
	parseOptional := func(key string) (int, error) {
		raw, ok := req.Params[key]
		if !ok {
			return 0, nil
		}
		value, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return 0, fmt.Errorf("%w: %s must be an integer", ErrPlanRejected, key)
		}
		return value, nil
	}
	depth, err := parseOptional("max_depth")
	if err != nil {
		return ChainAnalysisRequest{}, err
	}
	members, err := parseOptional("max_members")
	if err != nil {
		return ChainAnalysisRequest{}, err
	}
	candidates, err := parseOptional("max_candidates")
	if err != nil {
		return ChainAnalysisRequest{}, err
	}
	if err := validateChainAnalysisRunnerBounds(depth, members, candidates); err != nil {
		return ChainAnalysisRequest{}, err
	}
	return ChainAnalysisRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		CampaignID: req.CampaignID, Goal: req.Goal, StepID: req.StepID,
		PlanHash: req.PlanHash, StateHash: req.StateHash,
		MaxDepth: depth, MaxMembers: members, MaxCandidates: candidates,
	}, nil
}

func (p *Planner) runChainAnalysisAction(ctx context.Context, req ActionRequest) (ActionResult, error) {
	analysisReq, err := parseChainAnalysisRequest(req)
	if err != nil {
		return ActionResult{}, err
	}
	if p.chainAnalysis == nil {
		return ActionResult{}, fmt.Errorf("%w: chain analysis runner is not configured", ErrPlannerNotConfigured)
	}
	outcome, err := p.chainAnalysis.RunChainAnalysis(ctx, analysisReq)
	if err != nil {
		return ActionResult{Status: "failed"}, err
	}
	if outcome.Candidates < 0 || outcome.Proposed < 0 || outcome.Skipped < 0 || outcome.Duplicate < 0 {
		return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome contains negative counts", ErrPlanRejected)
	}
	if outcome.Candidates > chaingraph.MaxCandidatesCap {
		return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome exceeds candidate bound", ErrPlanRejected)
	}
	if outcome.Proposed+outcome.Skipped+outcome.Duplicate != outcome.Candidates {
		return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome counts are inconsistent", ErrPlanRejected)
	}
	chainIDs := normalizeStringSetSorted(outcome.ChainIDs)
	for _, chainID := range chainIDs {
		if !validSafeID(p.redactor, chainID) {
			return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome has invalid chain id", ErrPlanRejected)
		}
		chain, gerr := p.store.GetFindingChain(ctx, chainID)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome references unknown chain", ErrPlanRejected)
			}
			return ActionResult{}, fmt.Errorf("impactplanner: validate chain_analysis outcome: %w", gerr)
		}
		if chain.EngagementID != req.EngagementID {
			return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome references a foreign chain", ErrCrossEngagement)
		}
		if chain.Status != domain.FindingChainStatusCandidate {
			return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome must only reference candidate chains", ErrPlanRejected)
		}
	}
	if outcome.Proposed > 0 && len(chainIDs) == 0 {
		return ActionResult{}, fmt.Errorf("%w: chain_analysis proposed count requires candidate chain refs", ErrPlanRejected)
	}
	evidenceRefs := normalizeStringSetSorted(outcome.EvidenceRefs)
	for _, ref := range evidenceRefs {
		if !validSafeID(p.redactor, ref) {
			return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome has invalid evidence ref", ErrPlanRejected)
		}
	}
	resultHash := strings.TrimSpace(outcome.ResultHash)
	if resultHash != "" {
		if !validSafeHash(p.redactor, resultHash) {
			return ActionResult{}, fmt.Errorf("%w: chain_analysis outcome has invalid result hash", ErrPlanRejected)
		}
	} else {
		resultHash = sha256Ref("rt-impact-chain-analysis-v1",
			req.EngagementID, req.RunID,
			strconv.Itoa(outcome.Candidates), strconv.Itoa(outcome.Proposed),
			strconv.Itoa(outcome.Skipped), strconv.Itoa(outcome.Duplicate),
			strings.Join(chainIDs, ","))
	}
	return ActionResult{ResultHash: resultHash, EvidenceRefs: evidenceRefs, Status: "ok"}, nil
}

func summaryWithSnapshot(campaignID string, iterations int, snap *stateSnapshot, reason string) RunSummary {
	summary := RunSummary{
		CampaignID: campaignID, Iterations: iterations, StopReason: reason,
		VerifiedImpactRefs: []string{}, VerifiedChains: []string{}, CandidateChains: []string{},
	}
	if snap != nil {
		summary.VerifiedImpact = snap.Score.VerifiedImpact
		summary.CandidateImpact = snap.Score.CandidateImpact
		summary.VerifiedImpactRefs = append(summary.VerifiedImpactRefs, snap.ChainProgress.VerifiedImpactRefs...)
		summary.VerifiedChains = append(summary.VerifiedChains, snap.ChainProgress.VerifiedChains...)
		summary.CandidateChains = append(summary.CandidateChains, snap.ChainProgress.CandidateChains...)
	}
	return summary
}
