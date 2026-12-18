package rlenv

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"rtresearch/internal/domain"
	"rtresearch/internal/trajectory"
)

// Reward computes the episode's verified rewards through trajectory.Assembler
// with DefaultRewardWeights and returns the sum of Value*Weight. ComputeRewards
// is idempotent and atomically replaces trajectory_rewards for the run, so
// repeated Reward calls do not duplicate rows or reward events. A configured
// episode with no verified facts yields (0, empty rewards, nil).
func (e *Env) Reward(ctx context.Context, episodeID string) (float64, []domain.TrajectoryReward, error) {
	if ctx == nil {
		return 0, nil, errors.New("rlenv: context is required")
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, fmt.Errorf("rlenv: reward: %w", err)
	}
	if e == nil {
		return 0, nil, errors.New("rlenv: env is nil")
	}

	e.mu.Lock()
	ep, ok := e.active[episodeID]
	e.mu.Unlock()
	if !ok {
		return 0, nil, fmt.Errorf("%w: %q", ErrUnknownEpisode, episodeID)
	}
	if e.Rewards == nil {
		return 0, nil, errors.New("rlenv: reward assembler is not configured")
	}

	rewards, err := e.Rewards.ComputeRewards(ctx, ep.runID, trajectory.DefaultRewardWeights())
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return 0, nil, fmt.Errorf("rlenv: compute rewards: %w", err)
		}
		msg := sanitizeEnvText("compute rewards: "+err.Error(), maxErrorBytes)
		return 0, nil, errors.New("rlenv: " + msg)
	}
	return sumRewards(rewards), rewards, nil
}

// sumRewards returns the weighted total of trajectory rewards.
func sumRewards(rewards []domain.TrajectoryReward) float64 {
	var total float64
	for _, r := range rewards {
		total += r.Value * r.Weight
	}
	return total
}

// Close removes the episode from the active in-memory map. Closing an unknown
// or already closed episode is a no-op. The lab/run rows are left untouched so
// callers can still assemble/export the completed trajectory.
func (e *Env) Close(episodeID string) {
	if e == nil || strings.TrimSpace(episodeID) == "" {
		return
	}
	e.mu.Lock()
	delete(e.active, episodeID)
	e.mu.Unlock()
}
