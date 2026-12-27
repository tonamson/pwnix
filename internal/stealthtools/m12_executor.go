package stealthtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"pwnix/internal/stealth"
)

// M12ToolRequest is one M12 stealth_action tool execution.
type M12ToolRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	CanonicalArgs string
	ApprovalID    string
}

type M12ToolResult struct {
	Output      string
	ArtifactIDs []string
}

// M12Executor validates strict fixed-allowlist args, resolves the campaign
// profile, runs the stealth service and returns strict metrics JSON.
type M12Executor struct {
	Service  *stealth.Service
	Profiles M12ProfileResolver
}

func (e *M12Executor) Execute(ctx context.Context, req M12ToolRequest) (M12ToolResult, error) {
	if e == nil || e.Service == nil || e.Profiles == nil {
		return M12ToolResult{}, errors.New("stealth_action: service or profile resolver is not configured")
	}
	canonical, err := ValidateStealthActionArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return M12ToolResult{}, err
	}
	args, err := DecodeStealthActionArgs(canonical)
	if err != nil {
		return M12ToolResult{}, err
	}
	profile, err := e.Profiles.ResolveProfile(ctx, req.EngagementID)
	if err != nil {
		return M12ToolResult{}, err
	}
	approve := func(ctx context.Context, _ stealth.ApprovalRequest) error {
		if req.ApprovalID == "" {
			return stealth.ErrApprovalRequired
		}
		return nil
	}
	result, err := e.Service.Run(ctx, stealth.Request{
		EngagementID: req.EngagementID, RunID: req.RunID, TargetID: args.TargetID,
		SessionID: args.SessionID, Platform: args.Platform, Action: stealth.Action(args.Action),
		Restore: args.Restore, ApprovalID: req.ApprovalID,
	}, profile, approve)
	if err != nil {
		return M12ToolResult{}, err
	}
	out, err := json.Marshal(result.Metrics)
	if err != nil {
		return M12ToolResult{}, err
	}
	if _, err := ParseStealthMetrics(out); err != nil {
		return M12ToolResult{}, err
	}
	ids := []string{}
	if result.AttestationArtifactID != "" {
		ids = append(ids, result.AttestationArtifactID)
	}
	return M12ToolResult{Output: string(out), ArtifactIDs: ids}, nil
}

// ParseStealthMetrics strictly parses bounded M12 stealth action metrics.
func ParseStealthMetrics(raw []byte) (stealth.Metrics, error) {
	var m stealth.Metrics
	if len(raw) == 0 || len(raw) > 8<<10 {
		return m, errors.New("stealth_action metrics: empty or exceeds bound")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("stealth_action metrics: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return m, errors.New("stealth_action metrics: unexpected trailing content")
	}
	if err := m.Validate(); err != nil {
		return m, err
	}
	return m, nil
}
