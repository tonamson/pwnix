package platformtarget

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

// Service manages operator-assigned M10 platform targets.
type Service struct {
	Store *store.Store
	Now   func() time.Time
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) Create(ctx context.Context, t domain.AssignedPlatformTarget) (*domain.AssignedPlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("platformtarget: store is not configured")
	}
	if strings.TrimSpace(t.ID) == "" {
		t.ID = uuid.NewString()
	}
	if t.TargetMode == "" {
		t.TargetMode = domain.TargetModeAssignedSandbox
	}
	if strings.TrimSpace(t.Status) == "" {
		t.Status = "active"
	}
	eng, err := s.Store.GetEngagement(ctx, t.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("%w: load engagement: %v", ErrInvalidTarget, err)
	}
	if err := Validate(t, *eng); err != nil {
		return nil, err
	}
	existing, err := s.Store.ListAssignedPlatformTargets(ctx, t.EngagementID)
	if err != nil {
		return nil, err
	}
	for _, row := range existing {
		if row.Platform == t.Platform && row.Status == "active" {
			return nil, fmt.Errorf("%w: engagement already has an active %s target", ErrInvalidTarget, t.Platform)
		}
	}
	now := s.now()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = now
	}
	if err := s.Store.CreateAssignedPlatformTarget(ctx, t); err != nil {
		return nil, err
	}
	return s.Store.GetAssignedPlatformTarget(ctx, t.ID)
}

func (s *Service) Get(ctx context.Context, id string) (*domain.AssignedPlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("platformtarget: store is not configured")
	}
	return s.Store.GetAssignedPlatformTarget(ctx, strings.TrimSpace(id))
}

func (s *Service) List(ctx context.Context, engagementID string) ([]domain.AssignedPlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("platformtarget: store is not configured")
	}
	return s.Store.ListAssignedPlatformTargets(ctx, engagementID)
}

func (s *Service) SetStatus(ctx context.Context, id, status string) (*domain.AssignedPlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("platformtarget: store is not configured")
	}
	status = strings.TrimSpace(status)
	switch status {
	case "active", "disabled", "revoked":
	default:
		return nil, fmt.Errorf("%w: unsupported status %q", ErrInvalidTarget, status)
	}
	current, err := s.Store.GetAssignedPlatformTarget(ctx, id)
	if err != nil {
		return nil, err
	}
	if !domain.CanTransitionAssignedTargetStatus(current.Status, status) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current.Status, status)
	}
	if status == "active" {
		existing, lerr := s.Store.ListAssignedPlatformTargets(ctx, current.EngagementID)
		if lerr != nil {
			return nil, lerr
		}
		for _, row := range existing {
			if row.ID != current.ID && row.Platform == current.Platform && row.Status == "active" {
				return nil, fmt.Errorf("%w: engagement already has an active %s target", ErrInvalidTarget, current.Platform)
			}
		}
	}
	if err := s.Store.UpdateAssignedPlatformTargetStatus(ctx, id, status); err != nil {
		return nil, err
	}
	return s.Store.GetAssignedPlatformTarget(ctx, id)
}

// UpdateCredentialRef updates the vault credential reference bound to a target.
func (s *Service) UpdateCredentialRef(ctx context.Context, id, credentialRef string) (*domain.AssignedPlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("platformtarget: store is not configured")
	}
	if strings.TrimSpace(credentialRef) == "" {
		return nil, fmt.Errorf("%w: credential_ref is required", ErrInvalidTarget)
	}
	if err := s.Store.UpdateAssignedPlatformTargetCredentialRef(ctx, id, credentialRef); err != nil {
		return nil, err
	}
	return s.Store.GetAssignedPlatformTarget(ctx, id)
}

// RequireActive resolves the single active assigned target for the platform.
func (s *Service) RequireActive(ctx context.Context, engagementID, platform string) (*domain.AssignedPlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("platformtarget: store is not configured")
	}
	rows, err := s.Store.ListAssignedPlatformTargets(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	var active *domain.AssignedPlatformTarget
	for i := range rows {
		if rows[i].Platform == platform && rows[i].Status == "active" {
			if active != nil {
				return nil, fmt.Errorf("%w: multiple active %s targets", ErrNoActiveTarget, platform)
			}
			row := rows[i]
			active = &row
		}
	}
	if active == nil {
		return nil, fmt.Errorf("%w: %s", ErrNoActiveTarget, platform)
	}
	return active, nil
}
