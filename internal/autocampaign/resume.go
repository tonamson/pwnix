package autocampaign

import (
	"context"
	"errors"
	"fmt"
)

// Resume reloads durable state and continues a paused, planned or
// crash-interrupted campaign with optimistic concurrency claim protection.
func (e *Engine) Resume(ctx context.Context, campaignID string) (State, error) {
	if e == nil || e.Store == nil || e.Planner == nil || e.Executor == nil {
		return State{}, errors.New("autocampaign: engine is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state, err := LoadState(ctx, e.Store, campaignID)
	if err != nil {
		return State{}, err
	}
	switch state.Status {
	case StatusPaused, StatusRunning, StatusPlanned:
	case StatusStopped:
		return state, ErrKillSwitch
	case StatusCompleted:
		return state, nil
	case StatusFailed:
		return state, fmt.Errorf("%w: failed campaign cannot resume", ErrInvalidState)
	default:
		return state, errors.New("autocampaign: unknown campaign status")
	}
	now := e.now()
	claimed, err := e.Store.ResumeAPTCampaign(ctx, campaignID, state.UpdatedAt, now)
	if err != nil {
		return state, err
	}
	if !claimed {
		fresh, lerr := LoadState(ctx, e.Store, campaignID)
		if lerr == nil {
			state = fresh
		}
		return state, ErrCampaignBusy
	}
	state.Status = StatusRunning
	state.UpdatedAt = now
	if state.StartedAt.IsZero() {
		state.StartedAt = now
	}
	state.Budget.normalize(now)
	e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_resumed", map[string]any{
		"campaign_id": state.CampaignID, "status": StatusRunning,
		"completed_steps": len(state.CompletedCandidates()),
	})
	return e.runClaimed(ctx, &state)
}
