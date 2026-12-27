package autocampaign

import (
	"context"
)

// Pause marks a running/planned campaign paused; the next step boundary stops
// promptly with ErrPaused.
func (e *Engine) Pause(ctx context.Context, campaignID string) (State, error) {
	if e == nil || e.Store == nil {
		return State{}, ErrInvalidState
	}
	state, err := LoadState(ctx, e.Store, campaignID)
	if err != nil {
		return State{}, err
	}
	switch state.Status {
	case StatusCompleted, StatusStopped, StatusFailed:
		return state, ErrKillSwitch
	}
	if err := e.setStatus(ctx, &state, StatusPaused); err != nil {
		return State{}, err
	}
	e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_paused", map[string]any{"campaign_id": state.CampaignID, "status": StatusPaused})
	return state, nil
}

// Stop activates the kill switch: campaign status becomes stopped and the
// running engine loop checks / stops at the next step boundary.
func (e *Engine) Stop(ctx context.Context, campaignID, reason string) (State, error) {
	if e == nil || e.Store == nil {
		return State{}, ErrInvalidState
	}
	state, err := LoadState(ctx, e.Store, campaignID)
	if err != nil {
		return State{}, err
	}
	if state.Status == StatusCompleted {
		return state, nil
	}
	if state.Status != StatusStopped {
		if err := e.setStatus(ctx, &state, StatusStopped); err != nil {
			return State{}, err
		}
	}
	safeReason := e.sanitizeReason(reason)
	e.appendEvent(ctx, state.CampaignID, state.RunID, "m12_campaign_stopped", map[string]any{
		"campaign_id": state.CampaignID, "status": StatusStopped, "reason": safeReason,
	})
	if e.Reports != nil {
		_ = e.Reports.TriggerCampaignReport(ctx, ReportRequest{
			CampaignID: state.CampaignID, EngagementID: state.EngagementID, RunID: state.RunID,
			Status: StatusStopped, Reason: safeReason,
		})
	}
	return state, nil
}

func (e *Engine) checkKill(ctx context.Context, state *State) error {
	row, err := e.Store.GetAPTCampaign(ctx, state.CampaignID)
	if err != nil {
		return err
	}
	switch row.Status {
	case StatusStopped:
		state.Status = StatusStopped
		state.EndedAt = row.StoppedAt
		return ErrKillSwitch
	case StatusPaused:
		state.Status = StatusPaused
		return ErrPaused
	}
	return nil
}
