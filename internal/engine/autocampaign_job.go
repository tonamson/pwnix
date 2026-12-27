package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/autocampaign"
	"pwnix/internal/domain"
)

// JobKindAutoCampaign is the queue job kind for M12 autonomous APT campaign
// operations (start/run/resume/pause/stop).
const JobKindAutoCampaign = "apt_autocampaign"

const maxAutoCampaignJobPayloadBytes = 64 << 10

// AutoCampaignRunner is the engine boundary for the M12 autonomous campaign
// engine. Production wires *autocampaign.Engine; nil fails jobs closed.
type AutoCampaignRunner interface {
	Create(ctx context.Context, req autocampaign.CampaignRequest) (autocampaign.State, error)
	Run(ctx context.Context, campaignID string) (autocampaign.State, error)
	Resume(ctx context.Context, campaignID string) (autocampaign.State, error)
	Pause(ctx context.Context, campaignID string) (autocampaign.State, error)
	Stop(ctx context.Context, campaignID, reason string) (autocampaign.State, error)
}

// AutoCampaignJobPayload is the strict bounded queue payload for
// apt_autocampaign jobs. The profile is only accepted for operator-confirmed
// start operations (confirmed_by must be operator + RFC3339 confirmed_at).
type AutoCampaignJobPayload struct {
	Operation    string          `json:"operation"`
	CampaignID   string          `json:"campaign_id,omitempty"`
	EngagementID string          `json:"engagement_id,omitempty"`
	RunID        string          `json:"run_id,omitempty"`
	ProfileJSON  json.RawMessage `json:"profile_json,omitempty"`
	ConfirmedBy  string          `json:"confirmed_by,omitempty"`
	ConfirmedAt  string          `json:"confirmed_at,omitempty"`
	Reason       string          `json:"reason,omitempty"`
}

func decodeAutoCampaignJobPayload(raw []byte) (AutoCampaignJobPayload, error) {
	var p AutoCampaignJobPayload
	if len(bytes.TrimSpace(raw)) == 0 || len(raw) > maxAutoCampaignJobPayloadBytes {
		return p, errors.New("engine: apt_autocampaign payload required and bounded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("engine: decode apt_autocampaign payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return p, errors.New("engine: apt_autocampaign payload has trailing content")
	}
	p.Operation = strings.ToLower(strings.TrimSpace(p.Operation))
	p.CampaignID = strings.TrimSpace(p.CampaignID)
	p.EngagementID = strings.TrimSpace(p.EngagementID)
	p.RunID = strings.TrimSpace(p.RunID)
	p.ConfirmedBy = strings.TrimSpace(p.ConfirmedBy)
	p.ConfirmedAt = strings.TrimSpace(p.ConfirmedAt)
	p.Reason = strings.TrimSpace(p.Reason)
	if err := validateAutoCampaignPayload(&p); err != nil {
		return p, err
	}
	return p, nil
}

func validateAutoCampaignPayload(p *AutoCampaignJobPayload) error {
	if p == nil {
		return errors.New("engine: apt_autocampaign payload is nil")
	}
	if len(p.Reason) > 512 {
		return errors.New("engine: apt_autocampaign reason exceeds bound")
	}
	switch p.Operation {
	case "start":
		if p.EngagementID == "" || p.RunID == "" {
			return errors.New("engine: apt_autocampaign start requires engagement_id and run_id")
		}
		if len(p.ProfileJSON) == 0 || len(p.ProfileJSON) > 64<<10 {
			return errors.New("engine: apt_autocampaign start requires bounded profile_json")
		}
		if p.ConfirmedBy != "operator" {
			return errors.New("engine: apt_autocampaign start requires operator-confirmed profile")
		}
		confirmedAt, err := time.Parse(time.RFC3339, p.ConfirmedAt)
		if err != nil {
			return errors.New("engine: apt_autocampaign start confirmed_at must be RFC3339")
		}
		profile, err := domain.DecodeAutonomousAPTProfile(p.ProfileJSON)
		if err != nil {
			return fmt.Errorf("engine: apt_autocampaign profile: %w", err)
		}
		if _, err := autocampaign.NewConfirmedProfile(profile, p.ConfirmedBy, confirmedAt); err != nil {
			return err
		}
	case "run", "resume", "pause", "stop":
		if p.CampaignID == "" {
			return errors.New("engine: apt_autocampaign operation requires campaign_id")
		}
		if len(p.ProfileJSON) > 0 {
			return errors.New("engine: apt_autocampaign profile_json only allowed on start")
		}
	default:
		return fmt.Errorf("engine: apt_autocampaign unsupported operation %q", p.Operation)
	}
	return nil
}

// EnqueueAutoCampaign validates and enqueues one apt_autocampaign job.
func (e *Engine) EnqueueAutoCampaign(ctx context.Context, payload AutoCampaignJobPayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	p := payload
	p.Operation = strings.ToLower(strings.TrimSpace(p.Operation))
	p.CampaignID = strings.TrimSpace(p.CampaignID)
	p.EngagementID = strings.TrimSpace(p.EngagementID)
	p.RunID = strings.TrimSpace(p.RunID)
	p.ConfirmedBy = strings.TrimSpace(p.ConfirmedBy)
	p.ConfirmedAt = strings.TrimSpace(p.ConfirmedAt)
	p.Reason = strings.TrimSpace(p.Reason)
	if err := validateAutoCampaignPayload(&p); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("engine: encode apt_autocampaign payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindAutoCampaign, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue apt_autocampaign job: %w", err)
	}
	return id, nil
}

// ExecuteAutoCampaignJob executes one strict apt_autocampaign payload against
// the configured runner. Missing runner fails closed.
func (e *Engine) ExecuteAutoCampaignJob(ctx context.Context, payload AutoCampaignJobPayload) (autocampaign.State, error) {
	if e == nil {
		return autocampaign.State{}, errors.New("engine: engine is not configured")
	}
	if e.AutoCampaign == nil {
		return autocampaign.State{}, errors.New("engine: autonomous campaign runner is not configured")
	}
	p := payload
	if err := validateAutoCampaignPayload(&p); err != nil {
		return autocampaign.State{}, err
	}
	switch p.Operation {
	case "start":
		profile, err := domain.DecodeAutonomousAPTProfile(p.ProfileJSON)
		if err != nil {
			return autocampaign.State{}, fmt.Errorf("engine: apt_autocampaign profile: %w", err)
		}
		confirmedAt, err := time.Parse(time.RFC3339, p.ConfirmedAt)
		if err != nil {
			return autocampaign.State{}, errors.New("engine: apt_autocampaign confirmed_at must be RFC3339")
		}
		confirmed, err := autocampaign.NewConfirmedProfile(profile, p.ConfirmedBy, confirmedAt)
		if err != nil {
			return autocampaign.State{}, err
		}
		state, err := e.AutoCampaign.Create(ctx, autocampaign.CampaignRequest{
			CampaignID: p.CampaignID, EngagementID: p.EngagementID,
			RunID: p.RunID, Confirmed: confirmed,
		})
		if err != nil {
			return state, err
		}
		return e.AutoCampaign.Run(ctx, state.CampaignID)
	case "run":
		return e.AutoCampaign.Run(ctx, p.CampaignID)
	case "resume":
		return e.AutoCampaign.Resume(ctx, p.CampaignID)
	case "pause":
		return e.AutoCampaign.Pause(ctx, p.CampaignID)
	case "stop":
		return e.AutoCampaign.Stop(ctx, p.CampaignID, p.Reason)
	default:
		return autocampaign.State{}, fmt.Errorf("engine: apt_autocampaign unsupported operation %q", p.Operation)
	}
}
