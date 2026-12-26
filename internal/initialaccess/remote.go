package initialaccess

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RemoteRequest is one bounded remote-service credential check request.
type RemoteRequest struct {
	EngagementID   string
	RunID          string
	NodeID         string
	TargetID       string
	EndpointRef    string
	Action         string
	UsernameListID string
	PasswordListID string
	MaxAttempts    int
	RatePerSecond  int
	ApprovalID     string
	ApprovalHash   string
}

// RemoteResult is the bounded outcome of a remote-service check. It never
// contains a password.
type RemoteResult struct {
	Action      string
	EndpointRef string
	Attempts    int
	Success     bool
	Username    string
	ApprovalID  string
}

// ExecuteRemoteAccessCheck runs bounded curated credential attempts against
// the assigned endpoint. It pins the endpoint fingerprint, requires single-use
// approval, enforces rate 1/s and max 20 attempts, stops at first success and
// records only target/endpoint/action/attempts/success/username.
func (s *Service) ExecuteRemoteAccessCheck(ctx context.Context, req RemoteRequest) (RemoteResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Approvals == nil || s.Targets == nil {
		return RemoteResult{}, errors.New("initialaccess: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.EndpointRef = strings.TrimSpace(req.EndpointRef)
	req.Action = strings.TrimSpace(req.Action)
	for field, value := range map[string]string{
		"engagement_id": req.EngagementID, "run_id": req.RunID,
		"target_id": req.TargetID, "endpoint_ref": req.EndpointRef,
	} {
		if err := validateID(field, value); err != nil {
			return RemoteResult{}, err
		}
	}
	if req.NodeID != "" {
		if err := validateID("node_id", req.NodeID); err != nil {
			return RemoteResult{}, err
		}
	}
	switch req.Action {
	case "ssh", "smb", "winrm":
	case "rdp":
		return RemoteResult{}, ErrRDPClientUnavailable
	default:
		return RemoteResult{}, fmt.Errorf("%w: %q", ErrRemoteUnsupportedAction, req.Action)
	}
	if req.UsernameListID != "users-small" || req.PasswordListID != "passwords-small" {
		return RemoteResult{}, errors.New("initialaccess: only users-small/passwords-small curated lists are allowed")
	}
	maxAttempts := req.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = 5
	}
	if maxAttempts < 1 || maxAttempts > 20 {
		return RemoteResult{}, errors.New("initialaccess: max_attempts must be between 1 and 20")
	}
	rate := req.RatePerSecond
	if rate == 0 {
		rate = 1
	}
	if rate != 1 {
		return RemoteResult{}, errors.New("initialaccess: rate_per_second must be 1")
	}

	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return RemoteResult{}, err
	}
	if err := RequireAssignedTarget(resolved); err != nil {
		return RemoteResult{}, err
	}
	ep, err := s.Targets.Endpoint(ctx, resolved, req.EndpointRef)
	if err != nil {
		return RemoteResult{}, err
	}
	if ep.Protocol != req.Action {
		return RemoteResult{}, fmt.Errorf("%w: endpoint protocol %q does not match action %q", ErrServiceInvalid, ep.Protocol, req.Action)
	}

	payload := approvalPayload{
		ApprovalClass: "initial_access", EngagementID: req.EngagementID, TargetID: req.TargetID,
		Action: "remote_access_check",
		Params: map[string]any{
			"endpoint_ref": req.EndpointRef, "action": req.Action,
			"username_list_id": req.UsernameListID, "password_list_id": req.PasswordListID,
			"max_attempts": maxAttempts, "rate_per_second": rate,
		},
	}
	hash, err := approvalHashFor(payload)
	if err != nil {
		return RemoteResult{}, err
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		created, err := s.requestApproval(ctx, req.EngagementID, req.RunID, req.NodeID, req.TargetID,
			"remote_access_check: bounded curated credential check against assigned endpoint", payload, hash)
		if err != nil {
			return RemoteResult{}, fmt.Errorf("initialaccess: create approval: %w", err)
		}
		return RemoteResult{}, &StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: hash, Approval: created}
	}
	consumed, err := s.validateAndConsume(ctx, req.EngagementID, req.RunID, "remote_access_check", approvalID, req.ApprovalHash, hash)
	if err != nil {
		return RemoteResult{}, err
	}
	if s.Remote == nil || s.Lists == nil {
		return RemoteResult{}, errors.New("initialaccess: remote transport or credential lists are not configured")
	}
	users, err := s.Lists.Users(req.UsernameListID)
	if err != nil {
		return RemoteResult{}, err
	}
	passwords, err := s.Lists.Passwords(req.PasswordListID)
	if err != nil {
		return RemoteResult{}, err
	}
	if len(users) == 0 || len(passwords) == 0 {
		return RemoteResult{}, errors.New("initialaccess: curated credential lists are empty")
	}

	result := RemoteResult{Action: req.Action, EndpointRef: req.EndpointRef, ApprovalID: consumed.ID}
	type attempt struct{ user, pass string }
	var plan []attempt
	for _, u := range users {
		for _, p := range passwords {
			plan = append(plan, attempt{user: u, pass: p})
			if len(plan) >= maxAttempts {
				break
			}
		}
		if len(plan) >= maxAttempts {
			break
		}
	}
	for i, a := range plan {
		if i > 0 {
			s.sleep(time.Second / time.Duration(rate))
		}
		result.Attempts++
		ok, err := s.Remote.Attempt(ctx, RemoteAttemptRequest{
			Action: req.Action, Endpoint: ep, Username: a.user, Password: a.pass,
		})
		if err != nil {
			// Never surface secrets in errors; continue bounded attempts.
			continue
		}
		if ok {
			result.Success = true
			result.Username = a.user
			break
		}
	}
	_ = s.appendEvent(ctx, req.EngagementID, req.RunID, req.NodeID, "initial_access_remote_check", map[string]any{
		"target_id": req.TargetID, "endpoint_ref": req.EndpointRef, "action": req.Action,
		"attempts": result.Attempts, "success": result.Success, "username": result.Username,
		"approval_id": consumed.ID,
	})
	return result, nil
}
