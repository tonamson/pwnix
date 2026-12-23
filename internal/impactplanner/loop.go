package impactplanner

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

var (
	errNoAvailableActions = errors.New("impactplanner: no available actions")
)

const stopReasonPostActionError = "planner_post_action_error"

func chooseGoal(requested []string, snap *stateSnapshot, iterationIndex int) (string, bool) {
	if len(requested) == 0 {
		return "", true
	}
	open := make([]string, 0, len(requested))
	for _, goal := range requested {
		if snap.Gaps[goal] {
			open = append(open, goal)
		}
	}
	if len(open) == 0 {
		return "", true
	}
	return open[iterationIndex%len(open)], false
}

func (p *Planner) stopReason(ctx context.Context, active *activeCampaign) string {
	if active != nil {
		if reason := active.reason(); reason != "" {
			return reason
		}
	}
	if ctx != nil && ctx.Err() != nil {
		return StopReasonStopped
	}
	return ""
}

// RunGoal starts or resumes the bounded plan/execute/observe/re-plan loop for
// one campaign (campaignID = runID) and an operator-confirmed goal subset.
func (p *Planner) RunGoal(ctx context.Context, req RunGoalRequest) (summary RunSummary, err error) {
	if p == nil || p.store == nil {
		return summary, ErrPlannerNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.EngagementID == "" || req.RunID == "" {
		return summary, fmt.Errorf("%w: engagement_id and run_id are required", ErrInvalidRunRequest)
	}
	if req.NodeID != "" && !validSafeID(p.redactor, req.NodeID) {
		return summary, fmt.Errorf("%w: invalid node id", ErrInvalidRunRequest)
	}
	if _, gerr := p.store.GetEngagement(ctx, req.EngagementID); gerr != nil {
		if errors.Is(gerr, store.ErrNotFound) {
			return summary, fmt.Errorf("%w: engagement not found", ErrInvalidRunRequest)
		}
		return summary, fmt.Errorf("impactplanner: load engagement: %w", gerr)
	}
	run, gerr := p.store.GetRun(ctx, req.RunID)
	if gerr != nil {
		if errors.Is(gerr, store.ErrNotFound) {
			return summary, fmt.Errorf("%w: run not found", ErrRunMismatch)
		}
		return summary, fmt.Errorf("impactplanner: load run: %w", gerr)
	}
	if run.EngagementID != req.EngagementID {
		return summary, fmt.Errorf("%w: run engagement mismatch", ErrCrossEngagement)
	}
	if req.NodeID != "" {
		node, nerr := p.store.GetNode(ctx, req.NodeID)
		if nerr != nil {
			if errors.Is(nerr, store.ErrNotFound) {
				return summary, fmt.Errorf("%w: node not found", ErrRunMismatch)
			}
			return summary, fmt.Errorf("impactplanner: load node: %w", nerr)
		}
		if node.RunID != req.RunID {
			return summary, fmt.Errorf("%w: node belongs to another run", ErrCrossEngagement)
		}
	}
	providedApproval, err := p.loadApprovalForRequest(ctx, req)
	if err != nil {
		return summary, err
	}
	confirmed, confirmedList, err := p.confirmedGoals(ctx, req.EngagementID)
	if err != nil {
		return summary, err
	}
	requested, err := normalizeRequestedGoals(req.Goals, confirmed, confirmedList)
	if err != nil {
		return summary, err
	}

	campaignID := req.RunID
	if !p.claimCampaign(campaignID) {
		return summary, fmt.Errorf("%w: campaign is already running", ErrCampaignBusy)
	}
	defer p.releaseCampaignClaim(campaignID)
	lock := p.campaignLock(campaignID)
	lock.Lock()
	defer lock.Unlock()

	state, _, err := p.deriveLedger(ctx, req.EngagementID, req.RunID, campaignID)
	if err != nil {
		return summary, err
	}
	if len(state.goalSet) > 0 && !sameStringSlices(state.goalSet, requested) {
		return summary, fmt.Errorf("%w: requested goals differ from campaign ledger goal set", ErrGoalSetChanged)
	}
	if len(state.goalSet) == 0 {
		state.goalSet = requested
	}
	if state.budgetConfig != nil {
		persisted, cfgErr := normalizePlannerConfig(*state.budgetConfig)
		if cfgErr != nil || persisted != *state.budgetConfig {
			return summary, fmt.Errorf("%w: invalid durable budget config", ErrLedgerCorrupt)
		}
		if p.cfg != persisted {
			effective, werr := p.WithConfig(persisted)
			if werr != nil {
				return summary, werr
			}
			p = effective
		}
	}
	snap, err := p.buildSnapshot(ctx, req.EngagementID)
	if err != nil {
		return summary, err
	}
	state.reconcileCurrentState(snap.StateHash)

	if state.terminalStop != nil {
		return p.finishFromTerminal(ctx, req, campaignID, state, snap, *state.terminalStop)
	}

	runNonce, err := newRunNonce()
	if err != nil {
		return summary, err
	}
	providedApprovalUsed := false
	runCtx, cancel := context.WithCancel(ctx)
	active := &activeCampaign{cancel: cancel, done: make(chan struct{})}
	p.setActiveCampaign(campaignID, active)
	defer func() {
		cancel()
		if summary.StopReason == StopReasonApprovalWait && state.terminalStop == nil {
			reason := active.reason()
			if reason == "" && ctx.Err() != nil {
				reason = StopReasonStopped
			}
			if reason != "" {
				summary, err = p.finishTerminal(context.WithoutCancel(ctx), req, campaignID, state, snap, reason)
			}
		}
		active.mu.Lock()
		active.summary = summary
		active.err = err
		active.mu.Unlock()
		close(active.done)
		p.clearActiveCampaign(campaignID, active)
	}()

	if reason := p.stopReason(runCtx, active); reason != "" {
		return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
	}

	for {
		if reason := p.stopReason(runCtx, active); reason != "" {
			return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
		}
		stop, berr := p.checkBudgetPre(runCtx, req.EngagementID, req.RunID, state)
		if berr != nil {
			return summary, berr
		}
		if stop != "" {
			return p.finishTerminal(ctx, req, campaignID, state, snap, stop)
		}
		goal, complete := chooseGoal(requested, snap, state.iterationsUsed)
		if complete {
			return p.finishTerminal(ctx, req, campaignID, state, snap, StopReasonGoalsComplete)
		}
		iterStart := p.nowUTC()
		plan, planStop, perr := p.planNext(runCtx, req, campaignID, goal, runNonce, iterStart, snap, state)
		if perr != nil {
			return summary, perr
		}
		if planStop != "" {
			return p.finishTerminal(ctx, req, campaignID, state, snap, planStop)
		}
		if reason := p.stopReason(runCtx, active); reason != "" {
			return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
		}
		if err := p.validatePlan(runCtx, req.EngagementID, goal, &plan, snap, confirmed, runNonce); err != nil {
			return summary, err
		}

		for stepIndex := range plan.Steps {
			step := plan.Steps[stepIndex]
			if reason := p.stopReason(runCtx, active); reason != "" {
				return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
			}
			stop, berr := p.checkBudgetPre(runCtx, req.EngagementID, req.RunID, state)
			if berr != nil {
				return summary, berr
			}
			if stop != "" {
				return p.finishTerminal(ctx, req, campaignID, state, snap, stop)
			}
			planningElapsedMS := p.nowUTC().Sub(iterStart).Milliseconds()
			if planningElapsedMS < 0 {
				planningElapsedMS = 0
			}
			if state.activeElapsedMS+planningElapsedMS >= p.cfg.MaxWallClockSeconds*1000 {
				return p.finishTerminal(ctx, req, campaignID, state, snap, StopReasonBudgetExhausted)
			}
			entry, gerr := p.registry.Get(runCtx, req.EngagementID, step.ActionID)
			if gerr != nil {
				return summary, fmt.Errorf("%w: %w", ErrPlanRejected, gerr)
			}
			if entry.OperatorOnly || !entry.PlannerSelectable {
				return summary, fmt.Errorf("%w: action %s is not planner-selectable", ErrPlanRejected, step.ActionID)
			}
			actionKey := actionKeyFor(snap.StateHash, entry, step.Params)
			if state.blockedActionKeys[actionKey] || state.attemptsByActionKey[actionKey] >= 2 {
				return p.finishTerminal(ctx, req, campaignID, state, snap, StopReasonStalled)
			}
			iterID := deterministicIterationID(campaignID, state.iterationsUsed+1, plan.Hash, snap.StateHash)

			var approvalID, approvalHash, approvalKind string
			var approvalWaitDelta int64
			var actionApr *domain.Approval
			var actionLegacy bool
			var expectedApprovalRef string
			if entry.RequiresApproval {
				resolution, aerr := p.resolveActionApproval(
					runCtx, req, campaignID, plan.Goal, entry, step,
					plan.Hash, snap.StateHash, actionKey, providedApproval, providedApprovalUsed,
				)
				if aerr != nil {
					return summary, aerr
				}
				actionApr = resolution.Approval
				actionLegacy = resolution.LegacyOnly
				if providedApproval != nil && !providedApprovalUsed && actionApr.ID == providedApproval.ID {
					providedApprovalUsed = true
				}
				if actionApr.Status == domain.ApprovalPending || resolution.RequireCredentials {
					return p.pauseForApproval(ctx, runCtx, active, req, campaignID, state, snap, plan.Goal, actionApr, resolution.Info)
				}
				approvalWaitDelta = p.approvalWaitDelta(actionApr, state, p.nowUTC())
				expectedApprovalRef = "impact_action:" + iterID
				approvalID = actionApr.ID
				approvalHash = resolution.Info.ApprovalHash
				approvalKind = string(actionApr.ApprovalKind)
			} else if providedApproval != nil && !providedApprovalUsed && providedApproval.Status == domain.ApprovalPending &&
				isLegacyUnboundActionApproval(providedApproval) {
				// Legacy direct-call compatibility only: an unbound pending
				// fixture pauses the loop as before. Bound action approvals are
				// only meaningful for the gated action whose canonical binding
				// matches; non-gated steps never pause or consume them.
				meta := actionApprovalInfo{
					ActionID:              step.ActionID,
					ApprovalHash:          strings.TrimSpace(providedApproval.InvocationHash),
					ApprovalKind:          string(providedApproval.ApprovalKind),
					RequiredApprovalClass: string(providedApproval.ApprovalKind),
				}
				return p.pauseForApproval(ctx, runCtx, active, req, campaignID, state, snap, plan.Goal, providedApproval, meta)
			}

			reservedCaps, cerr := p.consumeActionCaps(runCtx, req.EngagementID, req.RunID, entry, p.nowUTC())
			if cerr != nil {
				if errors.Is(cerr, policy.ErrCapExceeded) {
					return p.finishTerminal(ctx, req, campaignID, state, snap, StopReasonBudgetExhausted)
				}
				return summary, cerr
			}
			if entry.RequiresApproval && actionApr != nil {
				consumeErr := error(nil)
				if actionLegacy || strings.TrimSpace(actionApr.InvocationHash) == "" {
					if actionApr.ConsumedAt.IsZero() && strings.TrimSpace(actionApr.ConsumedRef) == "" {
						if _, cerr := p.store.ConsumeApprovalForRef(runCtx, actionApr.ID, expectedApprovalRef, p.nowUTC()); cerr != nil {
							consumeErr = fmt.Errorf("%w: %w", ErrApprovalInvalid, cerr)
						}
					} else if actionApr.ConsumedRef != expectedApprovalRef {
						consumeErr = fmt.Errorf("%w: approval already consumed", ErrApprovalInvalid)
					}
				} else {
					if _, cerr := p.approvals.Consume(runCtx, actionApr.ID, approvalHash, "impactplanner", expectedApprovalRef); cerr != nil {
						consumeErr = fmt.Errorf("%w: %w", ErrApprovalInvalid, cerr)
					}
				}
				if consumeErr != nil {
					if relErr := p.releaseActionCaps(ctx, req.EngagementID, req.RunID, reservedCaps, p.nowUTC()); relErr != nil {
						return summary, errors.Join(consumeErr, relErr)
					}
					return summary, consumeErr
				}
			}

			actionReq := ActionRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
				CampaignID: campaignID, Goal: plan.Goal, ActionID: step.ActionID, StepID: step.ID,
				PlanHash: plan.Hash, StateHash: snap.StateHash,
				Params:     cloneStringMap(step.Params),
				ApprovalID: approvalID, ApprovalHash: approvalHash, ApprovalKind: approvalKind,
			}
			actCtx := runCtx
			cancelAct := func() {}
			remainingWallMS := p.cfg.MaxWallClockSeconds*1000 - state.activeElapsedMS - planningElapsedMS
			if remainingWallMS > 0 {
				actCtx, cancelAct = context.WithTimeout(runCtx, time.Duration(remainingWallMS)*time.Millisecond)
			}
			var res ActionResult
			var execErr error
			if p.chainAnalysis != nil && entry.ID == "chain_analysis" && entry.PlannerSelectable && !entry.OperatorOnly {
				res, execErr = p.runChainAnalysisAction(actCtx, actionReq)
			} else {
				res, execErr = p.executor.Execute(actCtx, actionReq)
			}
			cancelAct()
			elapsedMS := p.nowUTC().Sub(iterStart).Milliseconds()
			if elapsedMS < 0 {
				elapsedMS = 0
			}
			status := "ok"
			failed := false
			if execErr != nil || strings.EqualFold(strings.TrimSpace(res.Status), "failed") {
				status = "failed"
				failed = true
			}
			if runCtx.Err() != nil || active.reason() != "" {
				status = "canceled"
				failed = true
			}
			if res.TokensUsed < 0 {
				return p.finishPostActionError(ctx, req, campaignID, state, snap, fmt.Errorf("%w: negative action token usage", ErrPlanRejected))
			}
			snapCtx := runCtx
			cancelSnap := func() {}
			if runCtx.Err() != nil {
				snapCtx, cancelSnap = context.WithTimeout(context.WithoutCancel(runCtx), 10*time.Second)
			}
			afterSnap, serr := p.buildSnapshot(snapCtx, req.EngagementID)
			cancelSnap()
			if serr != nil {
				return p.finishPostActionError(ctx, req, campaignID, state, snap, serr)
			}
			evidenceRefs, refErr := p.validateActionResultRefs(runCtx, req.EngagementID, afterSnap, res.EvidenceRefs)
			if refErr != nil {
				return p.finishPostActionError(ctx, req, campaignID, state, snap, refErr)
			}
			resultHash := strings.TrimSpace(res.ResultHash)
			if resultHash == "" {
				resultHash = sha256Ref("rt-impact-action-result-v1", step.ActionID, actionKey, status, strings.Join(evidenceRefs, ","))
			} else if !validSafeHash(p.redactor, resultHash) {
				return p.finishPostActionError(ctx, req, campaignID, state, snap, fmt.Errorf("%w: invalid action result hash", ErrPlanRejected))
			}
			delta := afterSnap.Score.VerifiedImpact - snap.Score.VerifiedImpact
			progressDelta := formatProgressDelta(delta)
			tokenCapExceeded := false
			if res.TokensUsed > 0 {
				if terr := p.consumePolicyTokens(runCtx, req.EngagementID, req.RunID, res.TokensUsed); terr != nil {
					if errors.Is(terr, policy.ErrCapExceeded) {
						tokenCapExceeded = true
					} else {
						return p.finishPostActionError(ctx, req, campaignID, state, snap, fmt.Errorf("impactplanner: record action tokens: %w", terr))
					}
				}
			}
			rec := ledgerRecord{
				RecordType: recordTypeIteration, IterationID: iterID, Goal: plan.Goal,
				StateHashBefore: snap.StateHash, StateHashAfter: afterSnap.StateHash,
				PlanHash: plan.Hash, PlanSource: plan.Source, ActionID: step.ActionID,
				ActionKey: actionKey, ActionStatus: status, ResultHash: resultHash,
				ProgressDelta: progressDelta, EvidenceRefs: evidenceRefs,
				ActiveElapsedMS: elapsedMS, ApprovalID: approvalID, ApprovalHash: approvalHash,
				ApprovalKind: approvalKind, ApprovalWaitMS: approvalWaitDelta,
				TokensUsed: res.TokensUsed,
			}
			if err := p.commitRecord(runCtx, req, campaignID, state, rec); err != nil {
				return p.finishPostActionError(ctx, req, campaignID, state, snap, err)
			}
			snap = afterSnap
			iterStart = p.nowUTC()
			if reason := p.stopReason(runCtx, active); reason != "" {
				return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
			}
			if tokenCapExceeded {
				return p.finishTerminal(ctx, req, campaignID, state, snap, StopReasonBudgetExhausted)
			}
			if failed {
				break
			}
		}
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (p *Planner) planNext(ctx context.Context, req RunGoalRequest, campaignID, goal, nonce string, iterStart time.Time, snap *stateSnapshot, state *ledgerState) (Plan, string, error) {
	allowed := map[string]bool{}
	for _, g := range state.goalSet {
		allowed[g] = true
	}
	if p.llm != nil {
		for attempts := 0; attempts < p.cfg.MaxLLMCallsPerIteration; attempts++ {
			if state.llmCallsByGoal[goal] >= p.cfg.MaxLLMCallsPerGoal ||
				state.llmCallsCampaign >= p.cfg.MaxLLMCallsPerCampaign {
				break
			}
			if state.tokensUsed >= p.cfg.MaxTokens {
				return Plan{}, StopReasonBudgetExhausted, nil
			}
			planningElapsedMS := p.nowUTC().Sub(iterStart).Milliseconds()
			if planningElapsedMS < 0 {
				planningElapsedMS = 0
			}
			remainingWallMS := p.cfg.MaxWallClockSeconds*1000 - state.activeElapsedMS - planningElapsedMS
			if remainingWallMS <= 0 {
				return Plan{}, StopReasonBudgetExhausted, nil
			}
			callCtx, cancelCall := llmCallContext(ctx, remainingWallMS)
			llmReq := p.buildLLMRequest(req, campaignID, goal, snap.StateHash, nonce, snap)
			resp, callErr := p.llm.Complete(callCtx, llmReq)
			cancelCall()
			attemptNumber := attempts + 1
			content := resp.Content
			proposalHash := ""
			if content != "" {
				proposalHash = llmProposalHash(content)
			}
			if resp.TokensUsed < 0 {
				rec := ledgerRecord{
					RecordType: recordTypeLLMReject, Goal: goal,
					StateHashBefore: snap.StateHash, StateHashAfter: snap.StateHash,
					PlanSource: planSourceLLM, StopReason: "llm_invalid_tokens",
					LLMCalled: true, LLMCallsDelta: 1, LLMTokensUsed: 0,
					LLMProposalHash: proposalHash, LLMCallsIteration: attemptNumber,
				}
				if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
					return Plan{}, "", err
				}
				return Plan{}, "", fmt.Errorf("%w: negative LLM token usage", ErrPlanRejected)
			}
			tokens := resp.TokensUsed
			reject := func(reason string) (bool, error) {
				rec := ledgerRecord{
					RecordType: recordTypeLLMReject, Goal: goal,
					StateHashBefore: snap.StateHash, StateHashAfter: snap.StateHash,
					PlanSource: planSourceLLM, StopReason: reason,
					LLMCalled: true, LLMCallsDelta: 1, LLMTokensUsed: tokens,
					LLMProposalHash: proposalHash, LLMCallsIteration: attemptNumber,
				}
				if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
					return false, err
				}
				if tokens > 0 {
					if terr := p.consumePolicyTokens(ctx, req.EngagementID, req.RunID, tokens); terr != nil {
						if errors.Is(terr, policy.ErrCapExceeded) {
							return true, nil
						}
						return false, fmt.Errorf("impactplanner: record llm tokens: %w", terr)
					}
				}
				return state.tokensUsed >= p.cfg.MaxTokens, nil
			}
			if callErr != nil {
				stopBudget, rerr := reject("llm_call_failed")
				if rerr != nil {
					return Plan{}, "", rerr
				}
				if stopBudget {
					return Plan{}, StopReasonBudgetExhausted, nil
				}
				if ctx.Err() != nil {
					return Plan{}, StopReasonStopped, nil
				}
				continue
			}
			if proposalHash != "" && state.seenLLMProposalHashes[proposalHash] {
				stopBudget, rerr := reject("llm_repeated_proposal")
				if rerr != nil {
					return Plan{}, "", rerr
				}
				if stopBudget {
					return Plan{}, StopReasonBudgetExhausted, nil
				}
				break
			}
			plan, perr := parseLLMPlan(content, goal)
			if perr == nil {
				perr = p.validatePlan(ctx, req.EngagementID, goal, &plan, snap, allowed, nonce)
			}
			if perr != nil {
				stopBudget, rerr := reject("llm_proposal_rejected")
				if rerr != nil {
					return Plan{}, "", rerr
				}
				if stopBudget {
					return Plan{}, StopReasonBudgetExhausted, nil
				}
				continue
			}
			if plan.Hash != "" && state.seenLLMPlanHashes[plan.Hash] {
				stopBudget, rerr := reject("llm_repeated_proposal")
				if rerr != nil {
					return Plan{}, "", rerr
				}
				if stopBudget {
					return Plan{}, StopReasonBudgetExhausted, nil
				}
				break
			}
			blocked := false
			for _, step := range plan.Steps {
				entry, gerr := p.registry.Get(ctx, req.EngagementID, step.ActionID)
				if gerr != nil {
					blocked = true
					break
				}
				key := actionKeyFor(snap.StateHash, entry, step.Params)
				if state.blockedActionKeys[key] || state.attemptsByActionKey[key] >= 2 {
					blocked = true
					break
				}
			}
			if blocked {
				stopBudget, rerr := reject("llm_repeated_action")
				if rerr != nil {
					return Plan{}, "", rerr
				}
				if stopBudget {
					return Plan{}, StopReasonBudgetExhausted, nil
				}
				break
			}
			rec := ledgerRecord{
				RecordType: recordTypeLLMCall, Goal: goal,
				StateHashBefore: snap.StateHash, StateHashAfter: snap.StateHash,
				PlanHash: plan.Hash, PlanSource: planSourceLLM,
				StopReason: "llm_proposal_accepted", LLMCalled: true,
				LLMCallsDelta: 1, LLMTokensUsed: tokens,
				LLMProposalHash: proposalHash, LLMCallsIteration: attemptNumber,
			}
			if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
				return Plan{}, "", err
			}
			if tokens > 0 {
				if terr := p.consumePolicyTokens(ctx, req.EngagementID, req.RunID, tokens); terr != nil {
					if errors.Is(terr, policy.ErrCapExceeded) {
						return Plan{}, StopReasonBudgetExhausted, nil
					}
					return Plan{}, "", fmt.Errorf("impactplanner: record llm tokens: %w", terr)
				}
			}
			if state.tokensUsed >= p.cfg.MaxTokens {
				return Plan{}, StopReasonBudgetExhausted, nil
			}
			return plan, "", nil
		}
	}
	plan, derr := p.deterministicPlan(ctx, req.EngagementID, goal, snap, state)
	if derr != nil {
		if errors.Is(derr, errNoAvailableActions) {
			return Plan{}, StopReasonNoAvailableActions, nil
		}
		if errors.Is(derr, ErrCampaignStalled) {
			return Plan{}, StopReasonStalled, nil
		}
		return Plan{}, "", derr
	}
	if err := p.validatePlan(ctx, req.EngagementID, goal, &plan, snap, allowed, nonce); err != nil {
		return Plan{}, "", err
	}
	return plan, "", nil
}

func (p *Planner) deterministicPlan(ctx context.Context, engagementID, goal string, snap *stateSnapshot, state *ledgerState) (Plan, error) {
	if len(snap.Available) == 0 {
		return Plan{}, errNoAvailableActions
	}
	candidates := append([]ActionEntry(nil), snap.Available...)
	sort.SliceStable(candidates, func(i, j int) bool {
		ui := actionUtility(candidates[i])
		uj := actionUtility(candidates[j])
		if ui != uj {
			return ui > uj
		}
		return candidates[i].ID < candidates[j].ID
	})
	anyConsidered := false
	for _, entry := range candidates {
		if entry.OperatorOnly || !entry.PlannerSelectable {
			continue
		}
		anyConsidered = true
		params := map[string]string{}
		key := actionKeyFor(snap.StateHash, entry, params)
		if state.blockedActionKeys[key] || state.attemptsByActionKey[key] >= 2 {
			continue
		}
		if actionUtility(entry) < p.cfg.UtilityThreshold {
			continue
		}
		stepID := "det-" + entry.ID
		if len(stepID) > 128 {
			stepID = "det-" + strings.TrimPrefix(sha256Ref("rt-impact-step-id-v1", entry.ID), "sha256:")[:24]
		}
		step := PlanStep{
			ID: stepID, ActionID: entry.ID, Params: params,
			Rationale: "deterministic planner selected " + entry.ID + " for operator-confirmed goal " + goal,
		}
		for _, eff := range entry.Effects {
			if eff.Kind != "" {
				step.ExpectedEffects = append(step.ExpectedEffects, eff.Kind)
			}
		}
		step.ExpectedEffects = normalizeStringSetSorted(step.ExpectedEffects)
		if nodeID := snap.GoalNodes[goal]; nodeID != "" {
			step.CitedNodeIDs = []string{nodeID}
		}
		plan := Plan{Goal: goal, Steps: []PlanStep{step}, Source: planSourceDeterministic}
		hash, err := computePlanHash(plan)
		if err != nil {
			return Plan{}, err
		}
		plan.Hash = hash
		return plan, nil
	}
	if !anyConsidered {
		return Plan{}, errNoAvailableActions
	}
	return Plan{}, ErrCampaignStalled
}

func (p *Planner) pauseForApproval(ctx context.Context, runCtx context.Context, active *activeCampaign, req RunGoalRequest, campaignID string, state *ledgerState, snap *stateSnapshot, goal string, apr *domain.Approval, meta ...actionApprovalInfo) (RunSummary, error) {
	if reason := p.stopReason(runCtx, active); reason != "" {
		return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
	}
	info := actionApprovalInfo{}
	if len(meta) > 0 {
		info = meta[0]
	}
	var approvalID string
	var delta int64
	if apr != nil {
		approvalID = apr.ID
		delta = p.approvalWaitDelta(apr, state, p.nowUTC())
		if strings.TrimSpace(info.ApprovalHash) == "" {
			info.ApprovalHash = strings.TrimSpace(apr.InvocationHash)
		}
		if strings.TrimSpace(info.ApprovalKind) == "" {
			info.ApprovalKind = string(apr.ApprovalKind)
		}
	}
	if strings.TrimSpace(info.RequiredApprovalClass) == "" && strings.TrimSpace(info.ApprovalKind) != "" {
		info.RequiredApprovalClass = strings.TrimSpace(info.ApprovalKind)
	}
	summary := summaryWithSnapshot(campaignID, state.iterationsUsed, snap, StopReasonApprovalWait)
	if approvalID != "" {
		summary.PendingApprovalID = approvalID
		summary.PendingApprovalHash = info.ApprovalHash
		summary.PendingApprovalKind = info.ApprovalKind
		summary.PendingApprovalActionID = info.ActionID
		summary.RequiredApprovalClass = info.RequiredApprovalClass
	}
	if state.lastRecord != nil && state.lastRecord.RecordType == recordTypePause &&
		state.lastRecord.StopReason == StopReasonApprovalWait &&
		state.lastRecord.ApprovalID == approvalID && delta == 0 {
		if reason := p.stopReason(runCtx, active); reason != "" {
			return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
		}
		return summary, nil
	}
	rec := ledgerRecord{
		RecordType: recordTypePause, Goal: goal, ActionID: info.ActionID,
		StateHashBefore: snap.StateHash, StateHashAfter: snap.StateHash,
		StopReason: StopReasonApprovalWait, ApprovalID: approvalID,
		ApprovalHash: info.ApprovalHash, ApprovalKind: info.ApprovalKind,
		RequiredApprovalClass: info.RequiredApprovalClass, ApprovalWaitMS: delta,
	}
	if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
		return summary, err
	}
	if reason := p.stopReason(runCtx, active); reason != "" {
		return p.finishTerminal(ctx, req, campaignID, state, snap, reason)
	}
	return summary, nil
}

func (p *Planner) loadApprovalForRequest(ctx context.Context, req RunGoalRequest) (*domain.Approval, error) {
	if strings.TrimSpace(req.ApprovalID) == "" {
		return nil, nil
	}
	apr, err := p.store.GetApproval(ctx, req.ApprovalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: approval not found", ErrApprovalInvalid)
		}
		return nil, fmt.Errorf("impactplanner: load approval: %w", err)
	}
	if apr.EngagementID != req.EngagementID {
		return nil, fmt.Errorf("%w: approval engagement mismatch", ErrCrossEngagement)
	}
	if apr.RunID != "" && apr.RunID != req.RunID {
		return nil, fmt.Errorf("%w: approval run mismatch", ErrApprovalInvalid)
	}
	if apr.NodeID != "" && req.NodeID != "" && apr.NodeID != req.NodeID {
		return nil, fmt.Errorf("%w: approval node mismatch", ErrApprovalInvalid)
	}
	now := p.nowUTC()
	switch apr.Status {
	case domain.ApprovalPending:
		if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(now) {
			return nil, fmt.Errorf("%w: %w: approval expired", ErrApprovalInvalid, approval.ErrApprovalExpired)
		}
		return apr, nil
	case domain.ApprovalApproved:
		if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(now) {
			return nil, fmt.Errorf("%w: %w: approval expired", ErrApprovalInvalid, approval.ErrApprovalExpired)
		}
		if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
			return nil, fmt.Errorf("%w: %w: approval already consumed", ErrApprovalInvalid, approval.ErrApprovalConsumed)
		}
		return apr, nil
	case domain.ApprovalDenied:
		return nil, fmt.Errorf("%w: approval is not approved", ErrApprovalInvalid)
	case domain.ApprovalExpired:
		return nil, fmt.Errorf("%w: %w: approval is expired", ErrApprovalInvalid, approval.ErrApprovalExpired)
	default:
		return nil, fmt.Errorf("%w: invalid approval status", ErrApprovalInvalid)
	}
}

func approvalWaitTargetMS(apr *domain.Approval, now time.Time) int64 {
	if apr == nil || apr.RequestedAt.IsZero() {
		return 0
	}
	end := now
	switch apr.Status {
	case domain.ApprovalPending:
		if !apr.ExpiresAt.IsZero() && end.After(apr.ExpiresAt) {
			end = apr.ExpiresAt
		}
	case domain.ApprovalApproved, domain.ApprovalDenied:
		if !apr.DecidedAt.IsZero() {
			end = apr.DecidedAt
		}
	case domain.ApprovalExpired:
		if !apr.ExpiresAt.IsZero() {
			end = apr.ExpiresAt
		}
	}
	if end.Before(apr.RequestedAt) {
		return 0
	}
	return end.Sub(apr.RequestedAt).Milliseconds()
}

func (p *Planner) approvalWaitDelta(apr *domain.Approval, state *ledgerState, now time.Time) int64 {
	target := approvalWaitTargetMS(apr, now)
	recorded := int64(0)
	if state != nil && state.approvalWaitByID != nil {
		recorded = state.approvalWaitByID[apr.ID]
	}
	if target <= recorded {
		return 0
	}
	return target - recorded
}

func (p *Planner) validateActionResultRefs(ctx context.Context, engagementID string, snap *stateSnapshot, refs []string) ([]string, error) {
	if len(refs) == 0 {
		return []string{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	} else if ctx.Err() != nil {
		ctx = context.WithoutCancel(ctx)
	}
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, raw := range refs {
		ref := strings.TrimSpace(raw)
		if p.redactor != nil && p.redactor.RedactString(ref) != ref {
			return nil, fmt.Errorf("%w: evidence ref contains secret material", ErrPlanContainsSecret)
		}
		if !validSafeID(p.redactor, ref) {
			return nil, fmt.Errorf("%w: invalid evidence ref", ErrPlanRejected)
		}
		if !snap.LocalEvidence[ref] {
			foreign, err := p.isForeignID(ctx, engagementID, ref, true)
			if err != nil {
				return nil, err
			}
			if foreign {
				return nil, fmt.Errorf("%w: evidence ref belongs to another engagement", ErrCrossEngagement)
			}
			return nil, fmt.Errorf("%w: evidence ref is not in engagement scope", ErrPlanRejected)
		}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	sort.Strings(out)
	return out, nil
}

func sanitizeReason(red interface{ RedactString(string) string }, raw, fallback string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		text = fallback
	}
	if red != nil {
		text = red.RedactString(text)
	}
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r < 0x20 || r == 0x7f || !utf8.ValidRune(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	text = strings.TrimSpace(b.String())
	if text == "" {
		text = fallback
	}
	if len(text) > 128 {
		text = strings.TrimSpace(text[:128])
	}
	if text == "" {
		text = fallback
	}
	return text
}

func (p *Planner) runCleanup(ctx context.Context, engagementID, runID string) CleanupAttestation {
	if p == nil || p.cleanup == nil {
		return CleanupAttestation{}
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	res, err := p.cleanup.RunCleanup(cleanupCtx, engagementID, runID)
	ref := strings.TrimSpace(res.AttestationRef)
	if p.redactor != nil && p.redactor.RedactString(ref) != ref {
		return CleanupAttestation{Complete: false, Pending: res.Pending}
	}
	if !validSafeID(p.redactor, ref) {
		ref = ""
	}
	if err != nil || !res.Complete || res.Pending > 0 || ref == "" {
		return CleanupAttestation{AttestationRef: ref, Complete: false, Pending: res.Pending}
	}
	return CleanupAttestation{AttestationRef: ref, Complete: true}
}

func (p *Planner) finishTerminal(ctx context.Context, req RunGoalRequest, campaignID string, state *ledgerState, snap *stateSnapshot, reason string) (RunSummary, error) {
	reason = sanitizeReason(p.redactor, reason, StopReasonStopped)
	cleanup := p.runCleanup(ctx, req.EngagementID, req.RunID)
	rec := ledgerRecord{
		RecordType:      recordTypeStop,
		StateHashBefore: snap.StateHash, StateHashAfter: snap.StateHash,
		StopReason: reason, CleanupAttestationRef: cleanup.AttestationRef,
		CleanupComplete: cleanup.Complete,
	}
	if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
		failedSummary := summaryWithSnapshot(campaignID, state.iterationsUsed, snap, reason)
		failedSummary.CleanupAttestationRef = cleanup.AttestationRef
		return failedSummary, err
	}
	summary := summaryWithSnapshot(campaignID, state.iterationsUsed, snap, reason)
	summary.CleanupAttestationRef = cleanup.AttestationRef
	if !cleanup.Complete {
		return summary, fmt.Errorf("%w: cleanup did not complete", ErrCleanupPending)
	}
	return summary, nil
}

func (p *Planner) finishPostActionError(ctx context.Context, req RunGoalRequest, campaignID string, state *ledgerState, snap *stateSnapshot, cause error) (RunSummary, error) {
	if cause == nil {
		cause = errors.New("impactplanner: post-action error")
	}
	summary, cleanupErr := p.finishTerminal(ctx, req, campaignID, state, snap, stopReasonPostActionError)
	if cleanupErr != nil {
		return summary, errors.Join(cause, cleanupErr)
	}
	return summary, cause
}

func (p *Planner) finishFromTerminal(ctx context.Context, req RunGoalRequest, campaignID string, state *ledgerState, snap *stateSnapshot, terminal ledgerRecord) (RunSummary, error) {
	summary := summaryWithSnapshot(campaignID, state.iterationsUsed, snap, terminal.StopReason)
	summary.CleanupAttestationRef = terminal.CleanupAttestationRef
	if terminal.CleanupComplete && terminal.CleanupAttestationRef != "" {
		return summary, nil
	}
	cleanup := p.runCleanup(ctx, req.EngagementID, req.RunID)
	if cleanup.AttestationRef != "" {
		summary.CleanupAttestationRef = cleanup.AttestationRef
	}
	if !cleanup.Complete {
		return summary, fmt.Errorf("%w: cleanup did not complete", ErrCleanupPending)
	}
	rec := ledgerRecord{
		RecordType:      recordTypeStop,
		StateHashBefore: snap.StateHash, StateHashAfter: snap.StateHash,
		StopReason: terminal.StopReason, CleanupAttestationRef: cleanup.AttestationRef,
		CleanupComplete: true,
	}
	if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
		return summary, err
	}
	return summary, nil
}

// Stop cancels an in-flight campaign (kill switch), persists a durable stop
// record and invokes the cleanup orchestrator. It returns only after a durable
// terminal stop + cleanup attestation is recorded (or returns an error), so a
// pause/approval race can never return false success.
func (p *Planner) Stop(ctx context.Context, campaignID, reason string) error {
	if p == nil || p.store == nil {
		return ErrPlannerNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	campaignID = strings.TrimSpace(campaignID)
	if campaignID == "" {
		return fmt.Errorf("%w: campaign_id is required", ErrInvalidRunRequest)
	}
	reason = sanitizeReason(p.redactor, reason, StopReasonStopped)
	active := p.activeCampaign(campaignID)
	if active != nil {
		active.requestStop(reason)
		select {
		case <-active.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		_, runErr := active.result()
		// Always verify/ensure the durable terminal stop + cleanup attestation;
		// RunGoal may have returned a non-terminal approval_wait pause just as
		// the stop raced in.
		if stopErr := p.stopDirect(ctx, campaignID, reason); stopErr != nil {
			return stopErr
		}
		if runErr != nil && !errors.Is(runErr, ErrCleanupPending) {
			return runErr
		}
		return nil
	}
	return p.stopDirect(ctx, campaignID, reason)
}

func (p *Planner) stopDirect(ctx context.Context, campaignID, reason string) error {
	lock := p.campaignLock(campaignID)
	lock.Lock()
	defer lock.Unlock()
	run, err := p.store.GetRun(ctx, campaignID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: run not found", ErrRunMismatch)
		}
		return fmt.Errorf("impactplanner: load run for stop: %w", err)
	}
	engagementID := run.EngagementID
	state, _, err := p.deriveLedger(ctx, engagementID, campaignID, campaignID)
	if err != nil {
		return err
	}
	req := RunGoalRequest{EngagementID: engagementID, RunID: campaignID}
	if state.terminalStop != nil {
		if state.terminalStop.CleanupComplete && state.terminalStop.CleanupAttestationRef != "" {
			return nil
		}
		cleanup := p.runCleanup(ctx, engagementID, campaignID)
		if !cleanup.Complete {
			return fmt.Errorf("%w: cleanup did not complete", ErrCleanupPending)
		}
		rec := ledgerRecord{
			RecordType:      recordTypeStop,
			StateHashBefore: state.lastStateHash, StateHashAfter: state.lastStateHash,
			StopReason:            state.terminalStop.StopReason,
			CleanupAttestationRef: cleanup.AttestationRef, CleanupComplete: true,
		}
		if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
			return err
		}
		return nil
	}
	cleanup := p.runCleanup(ctx, engagementID, campaignID)
	rec := ledgerRecord{
		RecordType:      recordTypeStop,
		StateHashBefore: state.lastStateHash, StateHashAfter: state.lastStateHash,
		StopReason: reason, CleanupAttestationRef: cleanup.AttestationRef,
		CleanupComplete: cleanup.Complete,
	}
	if err := p.commitRecord(ctx, req, campaignID, state, rec); err != nil {
		return err
	}
	if !cleanup.Complete {
		return fmt.Errorf("%w: cleanup did not complete", ErrCleanupPending)
	}
	return nil
}
