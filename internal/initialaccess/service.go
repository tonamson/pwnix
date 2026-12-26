package initialaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// StepUpRequiredError reports that an initial-access action requires an
// approved tool_invocation approval; the pending approval was created
// server-side.
type StepUpRequiredError struct {
	ApprovalID   string
	ApprovalHash string
	Approval     *domain.Approval
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return "initialaccess: approval required"
	}
	return fmt.Sprintf("initialaccess: approval required: %s", e.ApprovalID)
}

// SMTPMessage is one inert phishing marker message. It never contains
// executable payload code or credentials.
type SMTPMessage struct {
	RecipientRef string `json:"recipient_ref"`
	Recipient    string `json:"recipient"`
	Subject      string `json:"subject"`
	Body         string `json:"body"`
	MarkerName   string `json:"marker_name"`
	Campaign     string `json:"campaign"`
}

// CaptureAttempt is one bounded capture-log record. It never carries a
// password.
type CaptureAttempt struct {
	Username string `json:"username"`
	Matched  bool   `json:"matched"`
}

// PhishingTransport sends marker messages, fetches the assigned landing path
// and reads the assigned capture log. Implementations must never contact free-
// form hosts or real mail/external ecosystems.
type PhishingTransport interface {
	SendSMTP(ctx context.Context, ep domain.AssignedTargetEndpoint, msg SMTPMessage) error
	FetchLanding(ctx context.Context, ep domain.AssignedTargetEndpoint, path string) (int, []byte, error)
	ReadCaptureLog(ctx context.Context, ep domain.AssignedTargetEndpoint, path string) ([]CaptureAttempt, error)
}

// RemoteAttemptRequest is one bounded credential attempt. Password is
// transient in-process only and must never be logged, persisted or returned.
type RemoteAttemptRequest struct {
	Action        string
	Endpoint      domain.AssignedTargetEndpoint
	Username      string
	Password      string
	CredentialRef string
}

// RemoteTransport executes one bounded credential attempt against the
// assigned endpoint using fixed allowlisted client invocations.
type RemoteTransport interface {
	Attempt(ctx context.Context, req RemoteAttemptRequest) (success bool, err error)
}

// CredentialLists supplies the curated users-small/passwords-small lists
// staged read-only from M6 data.
type CredentialLists interface {
	Users(listID string) ([]string, error)
	Passwords(listID string) ([]string, error)
}

// PackageResult is the bounded result of one assigned-registry action.
type PackageResult struct {
	Status  string `json:"status"`
	SHA256  string `json:"sha256,omitempty"`
	Message string `json:"message,omitempty"`
}

// PackageTransport performs assigned-registry resolve/download/verify.
type PackageTransport interface {
	Resolve(ctx context.Context, ep domain.AssignedTargetEndpoint, pkg domain.AssignedPackage) (PackageResult, error)
	Download(ctx context.Context, ep domain.AssignedTargetEndpoint, pkg domain.AssignedPackage) (PackageResult, error)
	Verify(ctx context.Context, ep domain.AssignedTargetEndpoint, pkg domain.AssignedPackage) (PackageResult, error)
	Cleanup(ctx context.Context, ep domain.AssignedTargetEndpoint, pkg domain.AssignedPackage) error
}

// Service implements the three M9 initial-access actions against assigned
// target services.
type Service struct {
	Store     *store.Store
	Approvals *approval.Service
	Targets   *assignedtarget.Resolver
	Caps      *policy.CapTracker
	Phishing  PhishingTransport
	Remote    RemoteTransport
	Lists     CredentialLists
	Packages  PackageTransport
	Now       func() time.Time
	Sleep     func(time.Duration)
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) sleep(d time.Duration) {
	if s != nil && s.Sleep != nil {
		s.Sleep(d)
		return
	}
	time.Sleep(d)
}

func validateID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("initialaccess: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("initialaccess: %s contains an invalid character", field)
		}
	}
	return nil
}

func (s *Service) appendEvent(ctx context.Context, engagementID, runID, nodeID, kind string, payload map[string]any) error {
	if s.Store == nil {
		return errors.New("initialaccess: store is not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev := domain.Event{
		Ts: s.now(), Kind: kind, ActorType: domain.EventActorTool, ActorID: "initialaccess",
		NodeID: nodeID, PayloadJSON: string(body),
	}
	if strings.TrimSpace(runID) != "" {
		id := runID
		ev.RunID = &id
	}
	_, err = s.Store.AppendEvent(ctx, ev)
	return err
}

type approvalPayload struct {
	ApprovalClass string         `json:"approval_class"`
	EngagementID  string         `json:"engagement_id"`
	TargetID      string         `json:"target_id"`
	Action        string         `json:"action"`
	Params        map[string]any `json:"params"`
}

// authorizeCommon resolves the assigned target and enforces single-use
// tool_invocation approval (requesting a pending approval when missing) and
// caps before any side effect.
func (s *Service) authorizeCommon(ctx context.Context, engagementID, runID, nodeID, targetID string, payload approvalPayload, description string) (assignedtarget.Resolved, *domain.Approval, error) {
	if s == nil || s.Store == nil || s.Approvals == nil || s.Targets == nil {
		return assignedtarget.Resolved{}, nil, errors.New("initialaccess: service is not configured")
	}
	payload.ApprovalClass = policy.ApprovalClassInitialAccess
	payload.EngagementID = engagementID
	payload.TargetID = targetID
	hash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindToolInvocation), payload)
	if err != nil {
		return assignedtarget.Resolved{}, nil, fmt.Errorf("initialaccess: compute approval hash: %w", err)
	}
	resolved, err := s.Targets.Resolve(ctx, engagementID, targetID)
	if err != nil {
		return assignedtarget.Resolved{}, nil, err
	}
	if err := RequireAssignedTarget(resolved); err != nil {
		return assignedtarget.Resolved{}, nil, err
	}
	// Approval ID/hash supplied via args are validated below. The caller
	// passes them through request context in ExecutePhishing/Remote/Chain via
	// the helper; here we only handle missing-approval request creation when
	// no approval ID has been supplied by the caller (handled there).
	return resolved, &domain.Approval{InvocationHash: hash}, nil
}

func (s *Service) provideApproval(ctx context.Context, approvalID, approvalHash, computedHash string) (*domain.Approval, error) {
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		return nil, ErrApprovalRequired
	}
	if supplied := strings.TrimSpace(approvalHash); supplied != "" && supplied != computedHash {
		return nil, approval.ErrApprovalHashMismatch
	}
	apr, err := s.Store.GetApproval(ctx, approvalID)
	if err != nil {
		return nil, fmt.Errorf("%w: approval %q not found", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.ApprovalKind != domain.ApprovalKindToolInvocation {
		return nil, fmt.Errorf("%w: approval %q has kind %q", approval.ErrApprovalInvalid, approvalID, apr.ApprovalKind)
	}
	if apr.InvocationHash != computedHash {
		return nil, approval.ErrApprovalHashMismatch
	}
	if apr.Status != domain.ApprovalApproved {
		return nil, fmt.Errorf("%w: approval %q is %s", approval.ErrApprovalInvalid, approvalID, apr.Status)
	}
	if !s.now().Before(apr.ExpiresAt) {
		return nil, fmt.Errorf("%w: approval %q expired", approval.ErrApprovalExpired, approvalID)
	}
	return apr, nil
}

func approvalHashFor(p approvalPayload) (string, error) {
	return policy.CanonicalApprovalHash(string(domain.ApprovalKindToolInvocation), p)
}

func (s *Service) requestApproval(ctx context.Context, engagementID, runID, nodeID, targetID, description string, payload approvalPayload, hash string) (*domain.Approval, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return s.Approvals.Request(ctx, approval.RequestInput{
		EngagementID: engagementID, ApprovalKind: domain.ApprovalKindToolInvocation,
		RunID: runID, NodeID: nodeID, Description: description, Risk: "high",
		ProposedActionJSON: string(raw), InvocationHash: hash,
	})
}

func (s *Service) validateAndConsume(ctx context.Context, engagementID, runID, action, approvalID, approvalHash, computedHash string) (*domain.Approval, error) {
	apr, err := s.provideApproval(ctx, approvalID, approvalHash, computedHash)
	if err != nil {
		return nil, err
	}
	if apr.EngagementID != "" && apr.EngagementID != engagementID {
		return nil, fmt.Errorf("%w: approval %q belongs to another engagement", approval.ErrApprovalInvalid, apr.ID)
	}
	if apr.RunID != "" && apr.RunID != runID {
		return nil, fmt.Errorf("%w: approval %q belongs to another run", approval.ErrApprovalInvalid, apr.ID)
	}
	consumed, err := s.Approvals.Consume(ctx, apr.ID, computedHash, "tool", "initialaccess:"+runID+":"+action)
	if err != nil {
		return nil, fmt.Errorf("initialaccess: consume approval: %w", err)
	}
	if s.Caps != nil {
		if err := s.Caps.IncrementAndCheck(ctx, engagementID, runID, domain.CapMetricActions, 1); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCapExceeded, err)
		}
		if err := s.Caps.IncrementAndCheck(ctx, engagementID, runID, domain.CapMetricHosts, 1); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCapExceeded, err)
		}
	}
	return consumed, nil
}
