package oasttools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"rtresearch/internal/oast"
)

// Service adapts the OAST control-plane service to structured internal-tool
// JSON output. It never calls a sandbox and never includes the OAST token,
// secret key, or private key in output.
type Service struct {
	OAST *oast.Service
}

type registerResult struct {
	Status        string          `json:"status"`
	Action        string          `json:"action"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	ServerHost    string          `json:"server_host,omitempty"`
	Nonce         string          `json:"nonce,omitempty"`
	CallbackHost  string          `json:"callback_host,omitempty"`
	Untrusted     bool            `json:"untrusted"`
	Reason        string          `json:"reason,omitempty"`
	Citations     []oast.Citation `json:"citations,omitempty"`
}

type pollResult struct {
	Status        string             `json:"status"`
	Action        string             `json:"action"`
	CorrelationID string             `json:"correlation_id,omitempty"`
	Untrusted     bool               `json:"untrusted"`
	Interactions  []oast.Interaction `json:"interactions,omitempty"`
	Count         int                `json:"count"`
	Truncated     bool               `json:"truncated,omitempty"`
	Citations     []oast.Citation    `json:"citations,omitempty"`
	Reason        string             `json:"reason,omitempty"`
}

func encodeResult(v any) (string, error) {
	var buf []byte
	var err error
	buf, err = json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("oasttools: encode result failed: %w", err)
	}
	return string(buf), nil
}

func failureStatus(err error) (status string, reason string) {
	switch {
	case errors.Is(err, oast.ErrDisabled):
		return "oast_disabled", "disabled"
	case errors.Is(err, oast.ErrAllowlistDenied):
		return "oast_allowlist_denied", "allowlist_denied"
	case errors.Is(err, oast.ErrUnavailable):
		return "oast_unavailable", "unavailable"
	case errors.Is(err, oast.ErrValidation):
		return "oast_unavailable", "invalid_settings"
	default:
		return "oast_unavailable", "unavailable"
	}
}

// Execute runs action=register or action=poll and returns structured JSON.
// Disabled/unavailable/allowlist-denied conditions are returned as structured
// statuses (oast_disabled, oast_unavailable, oast_allowlist_denied) without
// leaking internal/untrusted error text or secrets.
func (s *Service) Execute(ctx context.Context, engagementID string, args Args) (string, error) {
	action := args.Action
	if s == nil || s.OAST == nil {
		if action == "poll" {
			return encodeResult(pollResult{
				Status:        "oast_unavailable",
				Action:        action,
				CorrelationID: args.CorrelationID,
				Untrusted:     true,
				Count:         0,
				Reason:        "not_configured",
			})
		}
		return encodeResult(registerResult{
			Status: "oast_unavailable",
			Action: action,
			Reason: "not_configured",
		})
	}
	switch action {
	case "register":
		reg, err := s.OAST.RegisterSession(ctx, engagementID)
		if err != nil {
			status, reason := failureStatus(err)
			return encodeResult(registerResult{
				Status: status,
				Action: action,
				Reason: reason,
			})
		}
		return encodeResult(registerResult{
			Status:        "oast_registered",
			Action:        action,
			CorrelationID: reg.CorrelationID,
			ServerHost:    reg.ServerHost,
			Nonce:         reg.Nonce,
			CallbackHost:  reg.CallbackHost,
			Untrusted:     false,
			Citations: []oast.Citation{{
				Source:        "interactsh",
				CorrelationID: reg.CorrelationID,
				ServerHost:    reg.ServerHost,
			}},
		})
	case "poll":
		interactions, err := s.OAST.Poll(ctx, args.CorrelationID)
		if err != nil {
			status, reason := failureStatus(err)
			return encodeResult(pollResult{
				Status:        status,
				Action:        action,
				CorrelationID: args.CorrelationID,
				Untrusted:     true,
				Count:         0,
				Reason:        reason,
			})
		}
		if interactions == nil {
			interactions = []oast.Interaction{}
		}
		serverHost := s.OAST.ServerHostFor(args.CorrelationID)
		return encodeResult(pollResult{
			Status:        "oast_polled",
			Action:        action,
			CorrelationID: args.CorrelationID,
			Untrusted:     true,
			Interactions:  interactions,
			Count:         len(interactions),
			Truncated:     len(interactions) >= oast.MaxInteractions,
			Citations: []oast.Citation{{
				Source:        "interactsh",
				CorrelationID: args.CorrelationID,
				ServerHost:    serverHost,
			}},
		})
	default:
		return "", fmt.Errorf("oasttools: unsupported action %q", action)
	}
}
