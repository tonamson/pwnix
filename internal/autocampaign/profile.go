package autocampaign

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
)

var ErrInvalidProfile = errors.New("autocampaign: invalid confirmed profile")
var ErrProfileDenied = errors.New("autocampaign: action denied by autonomous profile")
var ErrTwoKeyRequired = errors.New("autocampaign: destructive action requires two-key approval")
var ErrBudgetExhausted = errors.New("autocampaign: budget exhausted")
var ErrKillSwitch = errors.New("autocampaign: campaign stopped by kill switch")
var ErrPaused = errors.New("autocampaign: campaign paused")
var ErrNoProgress = errors.New("autocampaign: no-progress stall detected")
var ErrInvalidState = errors.New("autocampaign: invalid campaign state")
var ErrCampaignBusy = errors.New("autocampaign: campaign is already claimed or running")

// ConfirmedProfile binds an operator-confirmed AutonomousAPTProfile to the
// operator identity/time. It is never accepted from agent/model output.
type ConfirmedProfile struct {
	Profile     domain.AutonomousAPTProfile `json:"profile"`
	ConfirmedBy string                      `json:"confirmed_by"`
	ConfirmedAt time.Time                   `json:"confirmed_at"`
}

func NewConfirmedProfile(profile domain.AutonomousAPTProfile, confirmedBy string, at time.Time) (ConfirmedProfile, error) {
	if err := profile.Validate(); err != nil {
		return ConfirmedProfile{}, fmt.Errorf("%w: %v", ErrInvalidProfile, err)
	}
	if strings.TrimSpace(confirmedBy) != "operator" {
		return ConfirmedProfile{}, fmt.Errorf("%w: operator confirmation is required", ErrInvalidProfile)
	}
	if at.IsZero() {
		return ConfirmedProfile{}, fmt.Errorf("%w: confirmed_at is required", ErrInvalidProfile)
	}
	return ConfirmedProfile{Profile: profile, ConfirmedBy: "operator", ConfirmedAt: at.UTC()}, nil
}

func (c ConfirmedProfile) Validate() error {
	if _, err := NewConfirmedProfile(c.Profile, c.ConfirmedBy, c.ConfirmedAt); err != nil {
		return err
	}
	return nil
}
