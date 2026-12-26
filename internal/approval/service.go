// Package approval implements the shared V2 approval request/decide/consume
// workflow reused by U2-U5/U8. Approvals are single-use and bound to a
// canonical invocation hash; replaying a consumed approval fails closed.
package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	// DefaultActionApprovalTTL is the default expiry for single-action
	// approvals (tool_invocation, session_action, cloud_action,
	// service_action, poc_replay, research_action, report_export).
	DefaultActionApprovalTTL = 15 * time.Minute
	// DefaultBatchApprovalTTL is the default expiry for batch/phase approvals.
	DefaultBatchApprovalTTL = 60 * time.Minute
)

// Shared sentinel aliases so callers can match errors from either package.
var (
	ErrApprovalConsumed     = store.ErrApprovalConsumed
	ErrApprovalExpired      = store.ErrApprovalExpired
	ErrApprovalInvalid      = store.ErrApprovalInvalid
	ErrApprovalHashMismatch = store.ErrApprovalHashMismatch
)

// RequestInput describes a pending approval to create. ID, RequestedAt, and
// ExpiresAt are generated when empty. ApprovalKind defaults to
// tool_invocation; expiry defaults to 15m for action approvals and 60m for
// batch/phase approvals.
type RequestInput struct {
	ID                 string
	EngagementID       string
	ApprovalKind       domain.ApprovalKind
	RunID              string
	NodeID             string
	ToolInvocationID   string
	SessionID          string
	SessionActionID    string
	PlanNodeIDsJSON    string
	BlastRadiusJSON    string
	CleanupPlanJSON    string
	Description        string
	Risk               string
	ProposedActionJSON string
	InvocationHash     string
	RequestedAt        time.Time
	ExpiresAt          time.Time
}

// Service is the shared approval workflow service.
type Service struct {
	Store *store.Store
	Now   func() time.Time
	// Sanitizer is an optional neutral text redaction hook applied to request
	// and decision text before persistence/return.
	Sanitizer func(string) string
}

func (s *Service) sanitize(v string) string {
	if s == nil || s.Sanitizer == nil {
		return v
	}
	return s.Sanitizer(v)
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) requireStore() (*store.Store, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("approval service: store is not configured")
	}
	return s.Store, nil
}

// DefaultExpiry returns the documented default approval TTL for kind:
// 60m for batch/phase and 15m for all action kinds.
func DefaultExpiry(kind domain.ApprovalKind) time.Duration {
	switch kind {
	case domain.ApprovalKindBatch, domain.ApprovalKindPhase:
		return DefaultBatchApprovalTTL
	default:
		return DefaultActionApprovalTTL
	}
}

// Request creates a pending approval. It generates a UUID, request timestamp,
// and default expiry unless provided, defaults ApprovalKind to tool_invocation,
// and normalizes empty JSON payload fields to their documented defaults.
func (s *Service) Request(ctx context.Context, input RequestInput) (*domain.Approval, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	now := s.now()
	kind := input.ApprovalKind
	if kind == "" {
		kind = domain.ApprovalKindToolInvocation
	}
	if !kind.Valid() {
		return nil, fmt.Errorf("%w: invalid approval kind %q", store.ErrApprovalInvalid, kind)
	}
	requestedAt := input.RequestedAt
	if requestedAt.IsZero() {
		requestedAt = now
	} else {
		requestedAt = requestedAt.UTC()
	}
	expiresAt := input.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = now.Add(DefaultExpiry(kind))
	} else {
		expiresAt = expiresAt.UTC()
	}
	id := strings.TrimSpace(input.ID)
	if id == "" {
		id = uuid.NewString()
	}
	proposed := input.ProposedActionJSON
	input.Description = s.sanitize(input.Description)
	input.PlanNodeIDsJSON = s.sanitize(input.PlanNodeIDsJSON)
	input.BlastRadiusJSON = s.sanitize(input.BlastRadiusJSON)
	input.CleanupPlanJSON = s.sanitize(input.CleanupPlanJSON)
	proposed = s.sanitize(proposed)
	if proposed == "" {
		proposed = "{}"
	}
	planNodeIDs := input.PlanNodeIDsJSON
	if planNodeIDs == "" {
		planNodeIDs = "[]"
	}
	blastRadius := input.BlastRadiusJSON
	if blastRadius == "" {
		blastRadius = "{}"
	}
	cleanupPlan := input.CleanupPlanJSON
	if cleanupPlan == "" {
		cleanupPlan = "{}"
	}
	a := domain.Approval{
		ID:                 id,
		EngagementID:       input.EngagementID,
		ApprovalKind:       kind,
		RunID:              input.RunID,
		NodeID:             input.NodeID,
		ToolInvocationID:   input.ToolInvocationID,
		SessionID:          input.SessionID,
		SessionActionID:    input.SessionActionID,
		PlanNodeIDsJSON:    planNodeIDs,
		BlastRadiusJSON:    blastRadius,
		CleanupPlanJSON:    cleanupPlan,
		Description:        input.Description,
		Risk:               input.Risk,
		ProposedActionJSON: proposed,
		InvocationHash:     input.InvocationHash,
		Status:             domain.ApprovalPending,
		RequestedAt:        requestedAt,
		ExpiresAt:          expiresAt,
	}
	if err := st.RequestApproval(ctx, a); err != nil {
		return nil, err
	}
	return st.GetApproval(ctx, a.ID)
}

// Decide approves or denies a pending approval after sweeping expired rows.
// Expired approvals return ErrApprovalExpired, non-pending approvals return
// store.ErrConflict, and missing approvals return store.ErrNotFound.
func (s *Service) Decide(ctx context.Context, id string, target domain.ApprovalStatus, reason string) (*domain.Approval, error) {
	reason = s.sanitize(reason)
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	if target != domain.ApprovalApproved && target != domain.ApprovalDenied {
		return nil, fmt.Errorf("%w: invalid decision status %q", store.ErrConflict, target)
	}
	now := s.now()
	if err := st.ExpireApprovals(ctx, now); err != nil {
		return nil, fmt.Errorf("approval decide: expire sweep: %w", err)
	}
	current, err := st.GetApproval(ctx, id)
	if err != nil {
		return nil, err
	}
	switch current.Status {
	case domain.ApprovalExpired:
		return nil, fmt.Errorf("%w: approval %s has expired", store.ErrApprovalExpired, id)
	case domain.ApprovalPending:
	default:
		return nil, fmt.Errorf("%w: approval %s is already %s", store.ErrConflict, id, current.Status)
	}
	if !current.ExpiresAt.IsZero() && !current.ExpiresAt.After(now) {
		return nil, fmt.Errorf("%w: approval %s has expired", store.ErrApprovalExpired, id)
	}
	if err := st.DecideApproval(ctx, id, target, strings.TrimSpace(reason), now); err != nil {
		return nil, err
	}
	return st.GetApproval(ctx, id)
}

// Consume atomically validates and consumes an approved approval. The caller
// must present the exact canonical approval hash. Replays return
// ErrApprovalConsumed; expired approvals return ErrApprovalExpired; wrong
// hashes return ErrApprovalHashMismatch without consuming; pending/denied/
// missing rows return ErrApprovalInvalid.
func (s *Service) Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	return st.ConsumeApproval(ctx, id, approvalHash, actorKind, ref, s.now())
}

// List returns approvals optionally filtered by status (empty = all) and
// engagement ID (empty = all engagements).
func (s *Service) List(ctx context.Context, status domain.ApprovalStatus, engagementID string) ([]domain.Approval, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	return st.ListApprovals(ctx, status, engagementID)
}
