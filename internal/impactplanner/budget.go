package impactplanner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
)

const (
	defaultMaxIterations           = 20
	defaultMaxActions              = 40
	defaultMaxNoProgress           = 5
	defaultMaxLLMCallsPerIteration = 1
	defaultMaxLLMCallsPerGoal      = 4
	defaultMaxLLMCallsPerCampaign  = 8
	defaultMaxWallClockSeconds     = 600
	defaultMaxTokens               = 20000
)

func normalizePlannerConfig(cfg PlannerConfig) (PlannerConfig, error) {
	if cfg.MaxIterations < 0 || cfg.MaxActions < 0 || cfg.MaxNoProgress < 0 ||
		cfg.MaxLLMCallsPerIteration < 0 || cfg.MaxLLMCallsPerGoal < 0 || cfg.MaxLLMCallsPerCampaign < 0 ||
		cfg.MaxWallClockSeconds < 0 || cfg.MaxTokens < 0 {
		return PlannerConfig{}, fmt.Errorf("%w: negative limits are not allowed", ErrInvalidPlannerConfig)
	}
	if math.IsNaN(cfg.UtilityThreshold) || math.IsInf(cfg.UtilityThreshold, 0) || cfg.UtilityThreshold < 0 {
		return PlannerConfig{}, fmt.Errorf("%w: utility threshold must be finite and non-negative", ErrInvalidPlannerConfig)
	}
	if cfg.MaxIterations == 0 {
		cfg.MaxIterations = defaultMaxIterations
	}
	if cfg.MaxActions == 0 {
		cfg.MaxActions = defaultMaxActions
	}
	if cfg.MaxNoProgress == 0 {
		cfg.MaxNoProgress = defaultMaxNoProgress
	}
	if cfg.MaxLLMCallsPerIteration == 0 {
		cfg.MaxLLMCallsPerIteration = defaultMaxLLMCallsPerIteration
	}
	if cfg.MaxLLMCallsPerGoal == 0 {
		cfg.MaxLLMCallsPerGoal = defaultMaxLLMCallsPerGoal
	}
	if cfg.MaxLLMCallsPerCampaign == 0 {
		cfg.MaxLLMCallsPerCampaign = defaultMaxLLMCallsPerCampaign
	}
	if cfg.MaxWallClockSeconds == 0 {
		cfg.MaxWallClockSeconds = defaultMaxWallClockSeconds
	}
	if cfg.MaxTokens == 0 {
		cfg.MaxTokens = defaultMaxTokens
	}
	return cfg, nil
}

// BudgetAfter is the deterministic remaining-budget snapshot stored in every
// ledger record and exposed as Iteration.BudgetAfterJSON.
type BudgetAfter struct {
	IterationsUsed             int   `json:"iterations_used"`
	IterationsRemaining        int   `json:"iterations_remaining"`
	ActionsUsed                int   `json:"actions_used"`
	ActionsRemaining           int   `json:"actions_remaining"`
	NoProgress                 int   `json:"no_progress"`
	MaxNoProgress              int   `json:"max_no_progress"`
	ActiveElapsedMS            int64 `json:"active_elapsed_ms"`
	WallClockRemainingMS       int64 `json:"wall_clock_remaining_ms"`
	ApprovalWaitMS             int64 `json:"approval_wait_ms"`
	TokensUsed                 int64 `json:"tokens_used"`
	TokensRemaining            int64 `json:"tokens_remaining"`
	LLMCallsCampaign           int   `json:"llm_calls_campaign"`
	LLMCallsCampaignRemaining  int   `json:"llm_calls_campaign_remaining"`
	LLMCallsGoal               int   `json:"llm_calls_goal"`
	LLMCallsGoalRemaining      int   `json:"llm_calls_goal_remaining"`
	LLMCallsIteration          int   `json:"llm_calls_iteration"`
	LLMCallsIterationRemaining int   `json:"llm_calls_iteration_remaining"`
}

func clampRemainingInt(limit, used int) int {
	if used >= limit {
		return 0
	}
	return limit - used
}

func clampRemainingInt64(limit, used int64) int64 {
	if used >= limit {
		return 0
	}
	return limit - used
}

func (p *Planner) budgetAfter(state *ledgerState, goal string, iterLLMCalls int) BudgetAfter {
	return p.budgetAfterWithConfig(state, p.cfg, goal, iterLLMCalls)
}

func (p *Planner) budgetAfterWithConfig(state *ledgerState, cfg PlannerConfig, goal string, iterLLMCalls int) BudgetAfter {
	goalCalls := 0
	if state != nil && state.llmCallsByGoal != nil {
		goalCalls = state.llmCallsByGoal[goal]
	}
	wallLimitMS := cfg.MaxWallClockSeconds * 1000
	return BudgetAfter{
		IterationsUsed:             state.iterationsUsed,
		IterationsRemaining:        clampRemainingInt(cfg.MaxIterations, state.iterationsUsed),
		ActionsUsed:                state.actionsUsed,
		ActionsRemaining:           clampRemainingInt(cfg.MaxActions, state.actionsUsed),
		NoProgress:                 state.noProgress,
		MaxNoProgress:              cfg.MaxNoProgress,
		ActiveElapsedMS:            state.activeElapsedMS,
		WallClockRemainingMS:       clampRemainingInt64(wallLimitMS, state.activeElapsedMS),
		ApprovalWaitMS:             state.approvalWaitMS,
		TokensUsed:                 state.tokensUsed,
		TokensRemaining:            clampRemainingInt64(cfg.MaxTokens, state.tokensUsed),
		LLMCallsCampaign:           state.llmCallsCampaign,
		LLMCallsCampaignRemaining:  clampRemainingInt(cfg.MaxLLMCallsPerCampaign, state.llmCallsCampaign),
		LLMCallsGoal:               goalCalls,
		LLMCallsGoalRemaining:      clampRemainingInt(cfg.MaxLLMCallsPerGoal, goalCalls),
		LLMCallsIteration:          iterLLMCalls,
		LLMCallsIterationRemaining: clampRemainingInt(cfg.MaxLLMCallsPerIteration, iterLLMCalls),
	}
}

// checkBudgetPre enforces the aggregate planner budget and engagement caps
// before any planning/action side effect. It returns a fixed stop reason when
// exhausted or an error when cap/policy loading fails closed.
func (p *Planner) checkBudgetPre(ctx context.Context, engagementID, runID string, state *ledgerState) (string, error) {
	cfg := p.cfg
	if state.noProgress >= cfg.MaxNoProgress {
		return StopReasonStalled, nil
	}
	if state.iterationsUsed >= cfg.MaxIterations ||
		state.actionsUsed >= cfg.MaxActions ||
		state.activeElapsedMS >= cfg.MaxWallClockSeconds*1000 ||
		state.tokensUsed >= cfg.MaxTokens {
		return StopReasonBudgetExhausted, nil
	}
	caps, err := p.caps.EffectiveCaps(ctx, engagementID)
	if err != nil {
		return "", fmt.Errorf("impactplanner: load effective caps: %w", err)
	}
	if caps.TimeBoxMinutes > 0 && state.activeElapsedMS >= int64(caps.TimeBoxMinutes)*60*1000 {
		return StopReasonBudgetExhausted, nil
	}
	if caps.MaxTokens > 0 && state.tokensUsed >= int64(caps.MaxTokens) {
		return StopReasonBudgetExhausted, nil
	}
	if err := p.caps.Check(ctx, engagementID, runID); err != nil {
		var capErr *policy.CapExceededError
		if errors.As(err, &capErr) {
			return StopReasonBudgetExhausted, nil
		}
		return "", fmt.Errorf("impactplanner: check caps: %w", err)
	}
	return "", nil
}

// consumeActionCaps atomically reserves the action counter plus any declared
// action caps before a side effect. If a later metric fails, earlier
// reservations are rolled back so budget exhaustion has no side effect. On
// success the reserved metric names are returned so a later pre-execution gate
// failure (approval consumption) can release them.
func (p *Planner) consumeActionCaps(ctx context.Context, engagementID, runID string, entry ActionEntry, now time.Time) ([]string, error) {
	metricSet := map[string]bool{domain.CapMetricActions: true}
	for _, raw := range entry.Caps {
		metric := raw
		if !domain.ValidCapMetric(metric) {
			return nil, fmt.Errorf("%w: action %q declares unknown cap metric", ErrInvalidActionEntry, entry.ID)
		}
		if metric == domain.CapMetricTimeBox || metric == domain.CapMetricTokens {
			continue
		}
		metricSet[metric] = true
	}
	metrics := make([]string, 0, len(metricSet))
	for metric := range metricSet {
		metrics = append(metrics, metric)
	}
	sort.Strings(metrics)
	capCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	reserved := make([]string, 0, len(metrics))
	for _, metric := range metrics {
		if err := p.caps.IncrementAndCheck(capCtx, engagementID, runID, metric, 1); err != nil {
			for _, done := range reserved {
				_ = p.store.ReleaseCapCounter(capCtx, engagementID, runID, done, 1, now)
			}
			if errors.Is(err, policy.ErrCapExceeded) {
				return nil, err
			}
			return nil, fmt.Errorf("impactplanner: reserve cap %s: %w", metric, err)
		}
		reserved = append(reserved, metric)
	}
	return reserved, nil
}

func (p *Planner) releaseActionCaps(ctx context.Context, engagementID, runID string, metrics []string, now time.Time) error {
	if len(metrics) == 0 {
		return nil
	}
	capCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var errs []error
	for _, metric := range metrics {
		if err := p.store.ReleaseCapCounter(capCtx, engagementID, runID, metric, 1, now); err != nil {
			errs = append(errs, fmt.Errorf("impactplanner: release cap %s: %w", metric, err))
		}
	}
	return errors.Join(errs...)
}

func (p *Planner) consumePolicyTokens(ctx context.Context, engagementID, runID string, tokens int64) error {
	if tokens <= 0 {
		return nil
	}
	if tokens > 1<<30 {
		tokens = 1 << 30
	}
	tokenCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return p.caps.IncrementAndCheck(tokenCtx, engagementID, runID, domain.CapMetricTokens, int(tokens))
}
