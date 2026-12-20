package platformapp

import (
	"context"
	"errors"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// TargetService validates and persists authorized platform targets. Creation
// requires an explicit authorization note and authorizer, an existing
// engagement, an authorized device when bound, and a validated same-engagement
// app artifact when bound (enforced by the store).
type TargetService struct {
	Store *store.Store
}

func (s *TargetService) Create(ctx context.Context, t domain.PlatformTarget) (domain.PlatformTarget, error) {
	var zero domain.PlatformTarget
	if s == nil || s.Store == nil {
		return zero, platform.Errorf(platform.CodeDeviceNotAuthorized, "target service is not configured")
	}
	if !t.TargetKind.Valid() {
		return zero, platform.Errorf(platform.CodeUnsupportedTargetKind,
			"platform target kind %q is not supported", t.TargetKind)
	}
	if strings.TrimSpace(t.AuthorizationNote) == "" || strings.TrimSpace(t.AuthorizedBy) == "" {
		return zero, platform.Errorf(platform.CodeDeviceNotAuthorized,
			"platform target requires authorization_note and authorized_by")
	}
	if t.Status == "" {
		t.Status = domain.PlatformTargetAuthorized
	}
	if strings.TrimSpace(t.MetadataJSON) == "" {
		t.MetadataJSON = "{}"
	}
	if !t.CreatedAt.IsZero() {
		t.CreatedAt = t.CreatedAt.UTC()
	}
	if !t.UpdatedAt.IsZero() {
		t.UpdatedAt = t.UpdatedAt.UTC()
	}
	if err := t.Validate(); err != nil {
		return zero, err
	}
	if _, err := s.Store.GetEngagement(ctx, t.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, platform.Errorf(platform.CodeDeviceNotAuthorized,
				"engagement %q is not authorized for platform targets", t.EngagementID)
		}
		return zero, err
	}
	if t.DeviceID != "" {
		dev, err := s.Store.GetMobileDevice(ctx, t.DeviceID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return zero, platform.Errorf(platform.CodeDeviceNotAuthorized,
					"device %q is not authorized", t.DeviceID)
			}
			return zero, err
		}
		if dev.EngagementID != t.EngagementID {
			return zero, platform.Errorf(platform.CodeDeviceNotAuthorized,
				"device %q belongs to another engagement", t.DeviceID)
		}
		if dev.Status != domain.MobileDeviceAuthorized && dev.Status != domain.MobileDeviceActive {
			return zero, platform.Errorf(platform.CodeDeviceNotAuthorized,
				"device %q status %s is not authorized", t.DeviceID, dev.Status)
		}
	}
	if err := s.Store.CreatePlatformTarget(ctx, t); err != nil {
		return zero, err
	}
	saved, err := s.Store.GetPlatformTarget(ctx, t.ID)
	if err != nil {
		return zero, err
	}
	return *saved, nil
}

func (s *TargetService) List(ctx context.Context, engagementID string) ([]domain.PlatformTarget, error) {
	if s == nil || s.Store == nil {
		return nil, platform.Errorf(platform.CodeDeviceNotAuthorized, "target service is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, platform.Errorf(platform.CodeScopeDenied, "engagement_id is required")
	}
	return s.Store.ListPlatformTargets(ctx, engagementID)
}
