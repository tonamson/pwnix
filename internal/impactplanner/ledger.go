package impactplanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	recordTypeIteration = "iteration"
	recordTypePause     = "pause"
	recordTypeStop      = "stop"
	recordTypeLLMCall   = "llm_call"
	recordTypeLLMReject = "llm_reject"
)

type ledgerRecord struct {
	SchemaVersion         string         `json:"schema_version"`
	RecordType            string         `json:"record_type"`
	IterationID           string         `json:"iteration_id,omitempty"`
	CampaignID            string         `json:"campaign_id"`
	EngagementID          string         `json:"engagement_id"`
	RunID                 string         `json:"run_id,omitempty"`
	NodeID                string         `json:"node_id,omitempty"`
	Goal                  string         `json:"goal,omitempty"`
	GoalSet               []string       `json:"goal_set,omitempty"`
	StateHashBefore       string         `json:"state_hash_before,omitempty"`
	StateHashAfter        string         `json:"state_hash_after,omitempty"`
	PlanHash              string         `json:"plan_hash,omitempty"`
	PlanSource            string         `json:"plan_source,omitempty"`
	ActionID              string         `json:"action_id,omitempty"`
	ActionKey             string         `json:"action_key,omitempty"`
	ActionStatus          string         `json:"action_status,omitempty"`
	ResultHash            string         `json:"result_hash,omitempty"`
	ProgressDelta         string         `json:"progress_delta,omitempty"`
	EvidenceRefs          []string       `json:"evidence_refs,omitempty"`
	BudgetAfter           BudgetAfter    `json:"budget_after"`
	StopReason            string         `json:"stop_reason,omitempty"`
	CleanupAttestationRef string         `json:"cleanup_attestation_ref,omitempty"`
	CleanupComplete       bool           `json:"cleanup_complete"`
	ApprovalID            string         `json:"approval_id,omitempty"`
	ApprovalHash          string         `json:"approval_hash,omitempty"`
	ApprovalKind          string         `json:"approval_kind,omitempty"`
	RequiredApprovalClass string         `json:"required_approval_class,omitempty"`
	ActiveElapsedMS       int64          `json:"active_elapsed_ms,omitempty"`
	ApprovalWaitMS        int64          `json:"approval_wait_ms,omitempty"`
	TokensUsed            int64          `json:"tokens_used,omitempty"`
	LLMCalled             bool           `json:"llm_called,omitempty"`
	LLMCallsDelta         int            `json:"llm_calls_delta,omitempty"`
	LLMTokensUsed         int64          `json:"llm_tokens_used,omitempty"`
	LLMProposalHash       string         `json:"llm_proposal_hash,omitempty"`
	LLMCallsIteration     int            `json:"llm_calls_iteration,omitempty"`
	BudgetConfig          *PlannerConfig `json:"budget_config,omitempty"`
}

type ledgerState struct {
	iterationsUsed        int
	actionsUsed           int
	activeElapsedMS       int64
	approvalWaitMS        int64
	tokensUsed            int64
	llmCallsCampaign      int
	llmCallsByGoal        map[string]int
	approvalWaitByID      map[string]int64
	noProgress            int
	seenStates            map[string]bool
	stateSeq              []string
	transitionKeys        []string
	attemptsByActionKey   map[string]int
	blockedActionKeys     map[string]bool
	seenActionResult      map[string]bool
	seenIterationIDs      map[string]bool
	seenLLMProposalHashes map[string]bool
	seenLLMPlanHashes     map[string]bool
	goalSet               []string
	budgetConfig          *PlannerConfig
	nodeID                string
	lastStateHash         string
	lastRecord            *ledgerRecord
	terminalStop          *ledgerRecord
}

func newLedgerState() *ledgerState {
	return &ledgerState{
		llmCallsByGoal:        map[string]int{},
		approvalWaitByID:      map[string]int64{},
		seenStates:            map[string]bool{},
		attemptsByActionKey:   map[string]int{},
		blockedActionKeys:     map[string]bool{},
		seenActionResult:      map[string]bool{},
		seenIterationIDs:      map[string]bool{},
		seenLLMProposalHashes: map[string]bool{},
		seenLLMPlanHashes:     map[string]bool{},
	}
}

func (s *ledgerState) clone() *ledgerState {
	if s == nil {
		return newLedgerState()
	}
	c := *s
	c.llmCallsByGoal = make(map[string]int, len(s.llmCallsByGoal))
	for k, v := range s.llmCallsByGoal {
		c.llmCallsByGoal[k] = v
	}
	c.approvalWaitByID = make(map[string]int64, len(s.approvalWaitByID))
	for k, v := range s.approvalWaitByID {
		c.approvalWaitByID[k] = v
	}
	c.seenStates = make(map[string]bool, len(s.seenStates))
	for k, v := range s.seenStates {
		c.seenStates[k] = v
	}
	c.attemptsByActionKey = make(map[string]int, len(s.attemptsByActionKey))
	for k, v := range s.attemptsByActionKey {
		c.attemptsByActionKey[k] = v
	}
	c.blockedActionKeys = make(map[string]bool, len(s.blockedActionKeys))
	for k, v := range s.blockedActionKeys {
		c.blockedActionKeys[k] = v
	}
	c.seenActionResult = make(map[string]bool, len(s.seenActionResult))
	for k, v := range s.seenActionResult {
		c.seenActionResult[k] = v
	}
	c.seenIterationIDs = make(map[string]bool, len(s.seenIterationIDs))
	for k, v := range s.seenIterationIDs {
		c.seenIterationIDs[k] = v
	}
	c.seenLLMProposalHashes = make(map[string]bool, len(s.seenLLMProposalHashes))
	for k, v := range s.seenLLMProposalHashes {
		c.seenLLMProposalHashes[k] = v
	}
	c.seenLLMPlanHashes = make(map[string]bool, len(s.seenLLMPlanHashes))
	for k, v := range s.seenLLMPlanHashes {
		c.seenLLMPlanHashes[k] = v
	}
	c.stateSeq = append([]string(nil), s.stateSeq...)
	c.transitionKeys = append([]string(nil), s.transitionKeys...)
	c.goalSet = append([]string(nil), s.goalSet...)
	if s.budgetConfig != nil {
		cfg := *s.budgetConfig
		c.budgetConfig = &cfg
	}
	if s.lastRecord != nil {
		rec := *s.lastRecord
		c.lastRecord = &rec
	}
	if s.terminalStop != nil {
		rec := *s.terminalStop
		c.terminalStop = &rec
	}
	return &c
}

func (s *ledgerState) applyRecord(rec ledgerRecord) error {
	if rec.RecordType == "" {
		return fmt.Errorf("%w: missing record type", ErrLedgerCorrupt)
	}
	if rec.NodeID != "" {
		s.nodeID = rec.NodeID
	}
	if rec.BudgetConfig != nil {
		normalized, err := normalizePlannerConfig(*rec.BudgetConfig)
		if err != nil || normalized != *rec.BudgetConfig {
			return fmt.Errorf("%w: invalid durable budget config", ErrLedgerCorrupt)
		}
		if s.budgetConfig == nil {
			cfg := normalized
			s.budgetConfig = &cfg
		} else if *s.budgetConfig != normalized {
			return fmt.Errorf("%w: campaign budget changed in ledger", ErrLedgerCorrupt)
		}
	}
	if len(rec.GoalSet) > 0 {
		goalSet := normalizeStringSetSorted(rec.GoalSet)
		if len(s.goalSet) == 0 {
			s.goalSet = goalSet
		} else if !sameStringSlices(s.goalSet, goalSet) {
			return fmt.Errorf("%w: campaign goal set changed in ledger", ErrLedgerCorrupt)
		}
	}
	if rec.ActiveElapsedMS < 0 || rec.ApprovalWaitMS < 0 || rec.TokensUsed < 0 || rec.LLMTokensUsed < 0 || rec.LLMCallsDelta < 0 {
		return fmt.Errorf("%w: negative accounting field", ErrLedgerCorrupt)
	}
	s.activeElapsedMS += rec.ActiveElapsedMS
	s.approvalWaitMS += rec.ApprovalWaitMS
	s.tokensUsed += rec.TokensUsed + rec.LLMTokensUsed
	if rec.LLMCallsDelta > 0 {
		s.llmCallsCampaign += rec.LLMCallsDelta
		if rec.Goal != "" {
			s.llmCallsByGoal[rec.Goal] += rec.LLMCallsDelta
		}
	}
	if rec.ApprovalID != "" && rec.ApprovalWaitMS > 0 {
		s.approvalWaitByID[rec.ApprovalID] += rec.ApprovalWaitMS
	}
	if rec.LLMProposalHash != "" {
		s.seenLLMProposalHashes[rec.LLMProposalHash] = true
	}
	if rec.PlanSource == planSourceLLM && rec.PlanHash != "" {
		s.seenLLMPlanHashes[rec.PlanHash] = true
	}

	switch rec.RecordType {
	case recordTypeIteration:
		if rec.IterationID != "" {
			if s.seenIterationIDs[rec.IterationID] {
				return fmt.Errorf("%w: duplicate iteration id", ErrLedgerCorrupt)
			}
			s.seenIterationIDs[rec.IterationID] = true
		}
		s.iterationsUsed++
		if rec.ActionID != "" {
			s.actionsUsed++
		}
		if len(s.stateSeq) == 0 {
			if rec.StateHashBefore != "" {
				s.seenStates[rec.StateHashBefore] = true
				s.stateSeq = append(s.stateSeq, rec.StateHashBefore)
			}
		} else if rec.StateHashBefore != "" && s.stateSeq[len(s.stateSeq)-1] != rec.StateHashBefore {
			if !s.seenStates[rec.StateHashBefore] {
				s.seenStates[rec.StateHashBefore] = true
				s.noProgress = 0
			}
			s.stateSeq = append(s.stateSeq, rec.StateHashBefore)
		}
		before := rec.StateHashBefore
		after := rec.StateHashAfter
		if after != "" && after != before {
			cycleIdx := -1
			for i := 0; i < len(s.stateSeq)-1; i++ {
				if s.stateSeq[i] == after {
					cycleIdx = i
					break
				}
			}
			if cycleIdx >= 0 {
				for k := cycleIdx; k < len(s.transitionKeys); k++ {
					if s.transitionKeys[k] != "" {
						s.blockedActionKeys[s.transitionKeys[k]] = true
					}
				}
				if rec.ActionKey != "" {
					s.blockedActionKeys[rec.ActionKey] = true
				}
			}
		}
		progress := after != "" && after != before && !s.seenStates[after]
		if progress {
			s.noProgress = 0
		} else {
			s.noProgress++
		}
		if after != "" {
			s.seenStates[after] = true
			s.stateSeq = append(s.stateSeq, after)
			s.lastStateHash = after
		}
		if rec.ActionKey != "" {
			s.transitionKeys = append(s.transitionKeys, rec.ActionKey)
			s.attemptsByActionKey[rec.ActionKey]++
		}
		if rec.ActionID != "" && rec.ResultHash != "" {
			resultKey := rec.ActionID + "\x00" + rec.ResultHash
			if s.seenActionResult[resultKey] && !progress {
				if rec.ActionKey != "" {
					s.blockedActionKeys[rec.ActionKey] = true
				}
			}
			s.seenActionResult[resultKey] = true
		}
	case recordTypePause, recordTypeLLMCall, recordTypeLLMReject:
		// Non-terminal audit/accounting records.
	case recordTypeStop:
		copyRec := rec
		s.terminalStop = &copyRec
	default:
		return fmt.Errorf("%w: unknown record type", ErrLedgerCorrupt)
	}
	copyRec := rec
	s.lastRecord = &copyRec
	return nil
}

func (s *ledgerState) reconcileCurrentState(currentHash string) {
	if currentHash == "" {
		return
	}
	if len(s.stateSeq) == 0 {
		s.seenStates[currentHash] = true
		s.stateSeq = append(s.stateSeq, currentHash)
		s.lastStateHash = currentHash
		return
	}
	last := s.stateSeq[len(s.stateSeq)-1]
	if last != currentHash {
		if !s.seenStates[currentHash] {
			// New verified state observed across restart/downtime resets the
			// no-progress counter; candidate-only changes never change hash.
			s.noProgress = 0
			s.seenStates[currentHash] = true
			s.stateSeq = append(s.stateSeq, currentHash)
		}
		s.lastStateHash = currentHash
	}
}

func iterationFromRecord(rec ledgerRecord, createdAt time.Time) (Iteration, error) {
	budgetRaw, err := canonicalJSON(rec.BudgetAfter)
	if err != nil {
		return Iteration{}, err
	}
	return Iteration{
		ID: rec.IterationID, CampaignID: rec.CampaignID, Goal: rec.Goal,
		StateHashBefore: rec.StateHashBefore, StateHashAfter: rec.StateHashAfter,
		PlanHash: rec.PlanHash, ActionID: rec.ActionID, ResultHash: rec.ResultHash,
		ProgressDelta: rec.ProgressDelta, BudgetAfterJSON: string(budgetRaw),
		StopReason: rec.StopReason, EvidenceRefs: append([]string{}, rec.EvidenceRefs...),
		CreatedAt: createdAt,
	}, nil
}

const ledgerEventPageSize = 10000

func (p *Planner) listLedgerEvents(ctx context.Context, filter store.EventFilter) ([]domain.Event, error) {
	var all []domain.Event
	after := filter.AfterSeq
	for {
		page := filter
		page.AfterSeq = after
		page.Limit = ledgerEventPageSize
		events, err := p.store.ListEventsFiltered(ctx, page)
		if err != nil {
			return nil, err
		}
		if len(events) == 0 {
			break
		}
		all = append(all, events...)
		lastSeq := events[len(events)-1].Seq
		if lastSeq <= after {
			return nil, fmt.Errorf("%w: event pagination did not advance", ErrLedgerCorrupt)
		}
		after = lastSeq
		if len(events) < ledgerEventPageSize {
			break
		}
	}
	return all, nil
}

func (p *Planner) deriveLedger(ctx context.Context, engagementID, runID, campaignID string) (*ledgerState, []Iteration, error) {
	events, err := p.listLedgerEvents(ctx, store.EventFilter{
		RunID: runID, Kind: EventKindImpactPlannerIteration, ActorID: campaignID,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("impactplanner: load ledger events: %w", err)
	}
	state := newLedgerState()
	iterations := make([]Iteration, 0)
	for _, ev := range events {
		var rec ledgerRecord
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &rec); err != nil {
			return nil, nil, fmt.Errorf("%w: invalid ledger payload", ErrLedgerCorrupt)
		}
		if rec.SchemaVersion != LedgerSchemaVersion || rec.CampaignID != campaignID {
			return nil, nil, fmt.Errorf("%w: ledger schema/campaign mismatch", ErrLedgerCorrupt)
		}
		if rec.EngagementID != engagementID {
			return nil, nil, fmt.Errorf("%w: ledger engagement mismatch", ErrCrossEngagement)
		}
		if rec.RunID != "" && rec.RunID != runID {
			return nil, nil, fmt.Errorf("%w: ledger run mismatch", ErrLedgerCorrupt)
		}
		if len(rec.GoalSet) > 0 && len(state.goalSet) > 0 && !sameStringSlices(state.goalSet, normalizeStringSetSorted(rec.GoalSet)) {
			return nil, nil, fmt.Errorf("%w: ledger goal set changed", ErrGoalSetChanged)
		}
		if rec.RecordType == recordTypeIteration {
			it, err := iterationFromRecord(rec, ev.Ts)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: encode iteration budget", ErrLedgerCorrupt)
			}
			iterations = append(iterations, it)
		}
		if err := state.applyRecord(rec); err != nil {
			return nil, nil, err
		}
	}
	return state, iterations, nil
}

// ListIterations returns the durable iteration ledger (iteration records only,
// not stop/pause/LLM audit records) for campaignID in append order.
func (p *Planner) ListIterations(ctx context.Context, campaignID string) ([]Iteration, error) {
	if p == nil || p.store == nil {
		return nil, ErrPlannerNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	events, err := p.listLedgerEvents(ctx, store.EventFilter{
		Kind: EventKindImpactPlannerIteration, ActorID: campaignID,
	})
	if err != nil {
		return nil, fmt.Errorf("impactplanner: list iterations: %w", err)
	}
	out := make([]Iteration, 0)
	for _, ev := range events {
		var rec ledgerRecord
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &rec); err != nil {
			return nil, fmt.Errorf("%w: invalid ledger payload", ErrLedgerCorrupt)
		}
		if rec.SchemaVersion != LedgerSchemaVersion || rec.CampaignID != campaignID {
			return nil, fmt.Errorf("%w: ledger schema/campaign mismatch", ErrLedgerCorrupt)
		}
		if rec.RecordType != recordTypeIteration {
			continue
		}
		it, err := iterationFromRecord(rec, ev.Ts)
		if err != nil {
			return nil, fmt.Errorf("%w: encode iteration budget", ErrLedgerCorrupt)
		}
		out = append(out, it)
	}
	return out, nil
}

func (p *Planner) commitRecord(ctx context.Context, req RunGoalRequest, campaignID string, state *ledgerState, rec ledgerRecord) error {
	rec.SchemaVersion = LedgerSchemaVersion
	rec.CampaignID = campaignID
	rec.EngagementID = req.EngagementID
	rec.RunID = req.RunID
	rec.NodeID = req.NodeID
	if len(rec.GoalSet) == 0 {
		rec.GoalSet = append([]string(nil), state.goalSet...)
	}
	rec.EvidenceRefs = normalizeStringSetSorted(rec.EvidenceRefs)
	budgetCfg := p.cfg
	if state.budgetConfig != nil {
		budgetCfg = *state.budgetConfig
	}
	rec.BudgetConfig = &budgetCfg
	next := state.clone()
	if err := next.applyRecord(rec); err != nil {
		return err
	}
	rec.BudgetAfter = p.budgetAfterWithConfig(next, budgetCfg, rec.Goal, rec.LLMCallsIteration)
	if _, err := p.persistRecord(ctx, req, campaignID, rec); err != nil {
		return err
	}
	*state = *next
	return nil
}

func (p *Planner) persistRecord(ctx context.Context, req RunGoalRequest, campaignID string, rec ledgerRecord) (domain.Event, error) {
	raw, err := canonicalJSON(rec)
	if err != nil {
		return domain.Event{}, fmt.Errorf("impactplanner: encode ledger record: %w", err)
	}
	payload := string(raw)
	if p.redactor != nil && p.redactor.RedactString(payload) != payload {
		return domain.Event{}, fmt.Errorf("%w: ledger payload contains secret material", ErrPlanContainsSecret)
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	var runIDPtr *string
	if req.RunID != "" {
		runID := req.RunID
		runIDPtr = &runID
	}
	p.appendMu.Lock()
	defer p.appendMu.Unlock()
	ev, err := p.store.AppendEvent(writeCtx, domain.Event{
		RunID: runIDPtr, Ts: p.nowUTC(), Kind: EventKindImpactPlannerIteration,
		ActorType: domain.EventActorSystem, ActorID: campaignID, NodeID: req.NodeID,
		PayloadJSON: payload,
	})
	if err != nil {
		return domain.Event{}, fmt.Errorf("impactplanner: append ledger event: %w", err)
	}
	if err := p.saveCheckpoint(writeCtx, req, campaignID, rec); err != nil {
		return domain.Event{}, err
	}
	return ev, nil
}

func (p *Planner) saveCheckpoint(ctx context.Context, req RunGoalRequest, campaignID string, rec ledgerRecord) error {
	if req.RunID == "" {
		return nil
	}
	existing, err := p.store.ListCheckpointsByRun(ctx, req.RunID)
	if err != nil {
		return fmt.Errorf("impactplanner: list checkpoints: %w", err)
	}
	seq := len(existing) + 1
	checkpointBudget := p.cfg
	if rec.BudgetConfig != nil {
		checkpointBudget = *rec.BudgetConfig
	}
	stateDoc := map[string]any{
		"phase":                   "impact_planner",
		"campaign_id":             campaignID,
		"engagement_id":           req.EngagementID,
		"run_id":                  req.RunID,
		"node_id":                 req.NodeID,
		"record_type":             rec.RecordType,
		"iteration_id":            rec.IterationID,
		"goal":                    rec.Goal,
		"goal_set":                rec.GoalSet,
		"state_hash_after":        rec.StateHashAfter,
		"plan_hash":               rec.PlanHash,
		"action_id":               rec.ActionID,
		"result_hash":             rec.ResultHash,
		"progress_delta":          rec.ProgressDelta,
		"budget_after":            rec.BudgetAfter,
		"budget_config":           checkpointBudget,
		"stop_reason":             rec.StopReason,
		"approval_id":             rec.ApprovalID,
		"approval_hash":           rec.ApprovalHash,
		"approval_kind":           rec.ApprovalKind,
		"required_approval_class": rec.RequiredApprovalClass,
		"cleanup_attestation_ref": rec.CleanupAttestationRef,
		"cleanup_complete":        rec.CleanupComplete,
		"llm_calls_delta":         rec.LLMCallsDelta,
	}
	raw, err := canonicalJSON(stateDoc)
	if err != nil {
		return fmt.Errorf("impactplanner: encode checkpoint: %w", err)
	}
	stateJSON := string(raw)
	if p.redactor != nil && p.redactor.RedactString(stateJSON) != stateJSON {
		return fmt.Errorf("%w: checkpoint contains secret material", ErrPlanContainsSecret)
	}
	cp := domain.Checkpoint{
		ID:    "cp-impact-" + strings.TrimPrefix(sha256Ref("rt-impact-checkpoint-id-v1", campaignID, strconv.Itoa(seq)), "sha256:")[:24],
		RunID: req.RunID, Seq: seq, StateJSON: stateJSON, CreatedAt: p.nowUTC(),
	}
	if err := p.store.SaveCheckpoint(ctx, cp); err != nil {
		return fmt.Errorf("impactplanner: save checkpoint: %w", err)
	}
	run, err := p.store.GetRun(ctx, req.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: run not found", ErrRunMismatch)
		}
		return fmt.Errorf("impactplanner: load run for checkpoint: %w", err)
	}
	run.CheckpointID = cp.ID
	if err := p.store.UpdateRun(ctx, *run); err != nil {
		return fmt.Errorf("impactplanner: update run checkpoint id: %w", err)
	}
	return nil
}

func deterministicIterationID(campaignID string, iterationNumber int, planHash, stateHash string) string {
	ref := sha256Ref("rt-impact-iteration-id-v1", campaignID, strconv.Itoa(iterationNumber), planHash, stateHash)
	return "iter_" + strings.TrimPrefix(ref, "sha256:")[:24]
}
