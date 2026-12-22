package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

const (
	// ExperimentKindChainAnalysis is the experiment node kind registered on
	// the shared U2 ExperimentNodeDispatcher (Task 9 wiring).
	ExperimentKindChainAnalysis = "chain_analysis"
	// EventChainAnalysisCompleted is emitted with only
	// {candidates, proposed, skipped, duplicate}.
	EventChainAnalysisCompleted = "chain_analysis_completed"
)

// ChainAnalysisHandler executes a bounded deterministic chain_analysis
// experiment node: strict input validation, one actions-cap consumption per
// analysis, same-engagement graph build/search, dedupe against existing run
// chains, and candidate-only persistence via verify.ChainService.ProposeChain.
// It never calls an LLM/sandbox, never consumes approvals and never verifies a
// chain or raises severity above the max member finding severity.
type ChainAnalysisHandler struct {
	Store  *store.Store
	Chains *verify.ChainService
	Now    func() time.Time
	// Caps optionally overrides the U1 CapTracker (Caps preferred, then
	// CapTracker, then a Store-backed tracker with default U1 caps).
	Caps       *policy.CapTracker
	CapTracker *policy.CapTracker

	// proposeChainFn is a test seam for the member-not-found/rejection path;
	// production always uses Chains.ProposeChain.
	proposeChainFn func(ctx context.Context, runID, engagementID, nodeID string, proposal agents.ChainProposal, memberFindingIDs []string) (*domain.FindingChain, error)
}

// optionalChainAnalysisInt distinguishes an omitted bound (Set=false, use
// default) from an explicit JSON null or integer (both fail closed unless the
// explicit integer is within the documented bounds).
type optionalChainAnalysisInt struct {
	Set   bool
	Value int
}

func (o *optionalChainAnalysisInt) UnmarshalJSON(data []byte) error {
	if strings.TrimSpace(string(data)) == "null" {
		return errors.New("null is not allowed")
	}
	var value int
	if err := json.Unmarshal(data, &value); err != nil {
		return fmt.Errorf("expected integer: %w", err)
	}
	o.Set = true
	o.Value = value
	return nil
}

type chainAnalysisInput struct {
	Kind          string                   `json:"kind,omitempty"`
	RunID         string                   `json:"run_id"`
	EngagementID  string                   `json:"engagement_id"`
	MaxDepth      optionalChainAnalysisInt `json:"max_depth"`
	MaxMembers    optionalChainAnalysisInt `json:"max_members"`
	MaxCandidates optionalChainAnalysisInt `json:"max_candidates"`
}

func (h *ChainAnalysisHandler) nowUTC() time.Time {
	if h != nil && h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *ChainAnalysisHandler) effectiveCapTracker() *policy.CapTracker {
	if h == nil {
		return nil
	}
	if h.Caps != nil {
		return h.Caps
	}
	if h.CapTracker != nil {
		return h.CapTracker
	}
	if h.Store != nil {
		return &policy.CapTracker{Store: h.Store, Now: h.nowUTC}
	}
	return nil
}

func (h *ChainAnalysisHandler) appendEvent(ctx context.Context, run *domain.Run, node *domain.Node, kind string, payload map[string]any) error {
	if h == nil || h.Store == nil || run == nil || node == nil {
		return errors.New("engine: chain_analysis event context is not configured")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("engine: encode %s event payload: %w", kind, err)
	}
	runID := run.ID
	_, err = h.Store.AppendEvent(ctx, domain.Event{
		RunID: &runID, Ts: h.nowUTC(), Kind: kind,
		ActorType: domain.EventActorSystem, ActorID: "chain_analysis",
		NodeID: node.ID, PayloadJSON: string(raw),
	})
	if err != nil {
		return fmt.Errorf("engine: append %s event: %w", kind, err)
	}
	return nil
}

func (h *ChainAnalysisHandler) appendChainRejectedEvent(ctx context.Context, run *domain.Run, node *domain.Node, proposal agents.ChainProposal, reason string, memberIDs []string, cause error) {
	if h == nil || h.Store == nil || run == nil || node == nil {
		return
	}
	payload := map[string]any{
		"engagement_id":      run.EngagementID,
		"run_id":             run.ID,
		"node_id":            node.ID,
		"title":              sanitizeEngineChainTextWithRedactor(nil, proposal.Title, 255),
		"reason":             reason,
		"member_finding_ids": normalizeEngineChainIDs(memberIDs),
	}
	if cause != nil {
		payload["error"] = sanitizeEngineChainTextWithRedactor(nil, cause.Error(), 500)
	}
	_ = h.appendEvent(ctx, run, node, verify.EventFindingChainRejected, payload)
}

func (h *ChainAnalysisHandler) propose(ctx context.Context, run *domain.Run, node *domain.Node, proposal agents.ChainProposal, memberIDs []string) (*domain.FindingChain, error) {
	if h.proposeChainFn != nil {
		return h.proposeChainFn(ctx, run.ID, run.EngagementID, node.ID, proposal, memberIDs)
	}
	return h.Chains.ProposeChain(ctx, run.ID, run.EngagementID, node.ID, proposal, memberIDs)
}

func chainAnalysisMemberKey(ids []string) string {
	return strings.Join(normalizeEngineChainIDs(ids), "\x00")
}

func (h *ChainAnalysisHandler) consumeAnalysisCap(ctx context.Context, run *domain.Run, node *domain.Node) error {
	tracker := h.effectiveCapTracker()
	if tracker == nil {
		return nil
	}
	if err := tracker.IncrementAndCheck(ctx, run.EngagementID, run.ID, domain.CapMetricActions, 1); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			var capErr *policy.CapExceededError
			if !errors.As(err, &capErr) || capErr == nil {
				capErr = &policy.CapExceededError{Metric: domain.CapMetricActions}
			}
			_ = h.appendEvent(ctx, run, node, "cap_reached", map[string]any{
				"engagement_id": run.EngagementID,
				"run_id":        run.ID,
				"node_id":       node.ID,
				"metric":        capErr.Metric,
				"limit":         capErr.Limit,
				"value":         capErr.Value,
			})
			return fmt.Errorf("engine: chain_analysis cap reached: %w", err)
		}
		safe := sanitizeEngineChainTextWithRedactor(nil, err.Error(), 500)
		_ = h.appendEvent(ctx, run, node, "cap_counter_error", map[string]any{
			"engagement_id": run.EngagementID,
			"run_id":        run.ID,
			"node_id":       node.ID,
			"metric":        domain.CapMetricActions,
			"error":         safe,
		})
		return fmt.Errorf("engine: chain_analysis cap check failed: %s", safe)
	}
	return nil
}

// ExecuteExperiment implements the shared ExperimentKindHandler interface
// (U2 ExperimentNodeDispatcher). Malformed/mismatched input fails closed
// before any cap consumption, graph search or persistence.
func (h *ChainAnalysisHandler) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	if ctx == nil {
		return errors.New("engine: chain_analysis requires context")
	}
	if h == nil || h.Store == nil {
		return errors.New("engine: chain_analysis store is not configured")
	}
	if h.Chains == nil && h.proposeChainFn == nil {
		return errors.New("engine: chain_analysis chain service is not configured")
	}
	if run == nil || node == nil {
		return errors.New("engine: chain_analysis requires run and node")
	}
	if strings.TrimSpace(run.ID) == "" || strings.TrimSpace(run.EngagementID) == "" {
		return errors.New("engine: chain_analysis requires run id and engagement id")
	}

	dec := json.NewDecoder(strings.NewReader(inputJSON))
	dec.DisallowUnknownFields()
	var in chainAnalysisInput
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("engine: decode chain_analysis input: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("engine: chain_analysis input has trailing JSON")
		}
		return fmt.Errorf("engine: decode chain_analysis trailing input: %w", err)
	}
	if in.Kind != "" && in.Kind != ExperimentKindChainAnalysis {
		return fmt.Errorf("engine: chain_analysis handler received kind %q", in.Kind)
	}
	runID := strings.TrimSpace(in.RunID)
	engagementID := strings.TrimSpace(in.EngagementID)
	if runID == "" || engagementID == "" {
		return errors.New("engine: chain_analysis requires run_id and engagement_id")
	}
	if runID != run.ID || engagementID != run.EngagementID {
		return errors.New("engine: chain_analysis input run_id/engagement_id does not match run scope")
	}
	opts := chaingraph.Options{}
	if in.MaxDepth.Set {
		if in.MaxDepth.Value < chaingraph.MinDepth || in.MaxDepth.Value > chaingraph.MaxDepthLimit {
			return fmt.Errorf("engine: chain_analysis max_depth must be between %d and %d", chaingraph.MinDepth, chaingraph.MaxDepthLimit)
		}
		opts.MaxDepth = in.MaxDepth.Value
	}
	if in.MaxMembers.Set {
		if in.MaxMembers.Value < chaingraph.MinMembers || in.MaxMembers.Value > chaingraph.MaxMembersLimit {
			return fmt.Errorf("engine: chain_analysis max_members must be between %d and %d", chaingraph.MinMembers, chaingraph.MaxMembersLimit)
		}
		opts.MaxMembers = in.MaxMembers.Value
	}
	if in.MaxCandidates.Set {
		if in.MaxCandidates.Value < chaingraph.MinCandidates || in.MaxCandidates.Value > chaingraph.MaxCandidatesCap {
			return fmt.Errorf("engine: chain_analysis max_candidates must be between %d and %d", chaingraph.MinCandidates, chaingraph.MaxCandidatesCap)
		}
		opts.MaxCandidates = in.MaxCandidates.Value
	}

	// Consume the U1 actions cap exactly once per analysis before any graph
	// build, search or persistence; cap failure leaves no proposal behind.
	if err := h.consumeAnalysisCap(ctx, run, node); err != nil {
		return err
	}

	graph, err := chaingraph.BuildGraph(ctx, h.Store, run.EngagementID, run.ID)
	if err != nil {
		return fmt.Errorf("engine: chain_analysis build graph: %w", err)
	}
	candidates, err := chaingraph.Search(graph, opts)
	if err != nil {
		return fmt.Errorf("engine: chain_analysis search: %w", err)
	}

	existing, err := h.Store.ListFindingChainsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: chain_analysis list existing chains: %w", err)
	}
	existingKeys := make(map[string]bool, len(existing))
	for _, chain := range existing {
		if chain.EngagementID != run.EngagementID {
			return fmt.Errorf("engine: chain_analysis existing chain scope: %w", chaingraph.ErrCrossEngagement)
		}
		steps, serr := h.Store.ListFindingChainSteps(ctx, chain.ID)
		if serr != nil {
			return fmt.Errorf("engine: chain_analysis list existing chain steps: %w", serr)
		}
		stepIDs := make([]string, 0, len(steps))
		for _, step := range steps {
			stepIDs = append(stepIDs, step.FindingID)
		}
		if key := chainAnalysisMemberKey(stepIDs); key != "" {
			existingKeys[key] = true
		}
	}

	proposed, skipped, duplicate := 0, 0, 0
	for _, candidate := range candidates {
		key := chainAnalysisMemberKey(candidate.MemberFindingIDs)
		if key == "" {
			skipped++
			continue
		}
		if existingKeys[key] {
			duplicate++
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
		if _, perr := h.propose(ctx, run, node, proposal, candidate.MemberFindingIDs); perr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(perr, verify.ErrChainMemberNotFound) {
				h.appendChainRejectedEvent(ctx, run, node, proposal, "member_not_found", candidate.MemberFindingIDs, perr)
				skipped++
				continue
			}
			if errors.Is(perr, verify.ErrChainInvalid) {
				h.appendChainRejectedEvent(ctx, run, node, proposal, "proposal_rejected", candidate.MemberFindingIDs, perr)
				skipped++
				continue
			}
			return fmt.Errorf("engine: chain_analysis propose chain: %w", perr)
		}
		existingKeys[key] = true
		proposed++
	}

	payload := map[string]any{
		"candidates": len(candidates),
		"proposed":   proposed,
		"skipped":    skipped,
		"duplicate":  duplicate,
	}
	if err := h.appendEvent(ctx, run, node, EventChainAnalysisCompleted, payload); err != nil {
		return err
	}
	return nil
}
