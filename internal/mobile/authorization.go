package mobile

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/platformtarget"
	"pwnix/internal/store"
)

var (
	ErrNotAuthorized        = errors.New("mobile: not authorized")
	ErrInvalidAuthorization = errors.New("mobile: invalid authorization")
	ErrInvalidTransition    = errors.New("mobile: invalid status transition")
)

var sha256LowerHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// AuthorizeAppInput is the operator input to authorize one provided app
// artifact for static analysis. The artifact must already be a validated,
// untrusted app_artifact row (V4 canonical artifact lifecycle).
type AuthorizeAppInput struct {
	ID                string
	EngagementID      string
	ArtifactID        string
	Platform          string
	PackageID         string
	BundleID          string
	SHA256            string
	SourceNote        string
	AuthorizedBy      string
	AuthorizationNote string
}

// AuthorizeDeviceInput is the operator input to onboard one assigned mobile
// device endpoint. The V4 canonical mobile_devices row is reused; DeviceKind
// is stored in its Profile column and AttributesJSON in metadata_json.
type AuthorizeDeviceInput struct {
	ID                string
	EngagementID      string
	Platform          string
	DeviceKind        string
	Endpoint          string
	ADBSerial         string
	DeviceUDID        string
	AuthorizedBy      string
	AuthorizationNote string
	AttributesJSON    string
}

// AuthorizationService manages M10 mobile device and app authorizations on
// the canonical V4 mobile_devices/mobile_app_authorizations tables.
type AuthorizationService struct {
	Store *store.Store
	Now   func() time.Time
}

func (s *AuthorizationService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *AuthorizationService) AuthorizeApp(ctx context.Context, in AuthorizeAppInput) (*domain.MobileAppAuthorization, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("mobile: store is not configured")
	}
	a := domain.MobileAppAuthorization{
		ID:                strings.TrimSpace(in.ID),
		EngagementID:      strings.TrimSpace(in.EngagementID),
		ArtifactID:        strings.TrimSpace(in.ArtifactID),
		Platform:          strings.TrimSpace(in.Platform),
		PackageID:         strings.TrimSpace(in.PackageID),
		BundleID:          strings.TrimSpace(in.BundleID),
		SHA256:            strings.TrimSpace(in.SHA256),
		Status:            domain.MobileAppAuthorizationActive,
		AuthorizedBy:      strings.TrimSpace(in.AuthorizedBy),
		AuthorizationNote: strings.TrimSpace(in.AuthorizationNote),
	}
	if a.ID == "" {
		a.ID = uuid.NewString()
	}
	if a.Platform != "android" && a.Platform != "ios" {
		return nil, fmt.Errorf("%w: unsupported platform %q", ErrInvalidAuthorization, a.Platform)
	}
	if !sha256LowerHex.MatchString(a.SHA256) {
		return nil, fmt.Errorf("%w: sha256 must be 64 lowercase hex characters", ErrInvalidAuthorization)
	}
	if a.Platform == "android" && a.PackageID == "" {
		return nil, fmt.Errorf("%w: android app requires package_id", ErrInvalidAuthorization)
	}
	if a.Platform == "ios" && a.BundleID == "" {
		return nil, fmt.Errorf("%w: ios app requires bundle_id", ErrInvalidAuthorization)
	}
	if a.AuthorizedBy == "" || a.AuthorizationNote == "" {
		return nil, fmt.Errorf("%w: authorized_by and authorization_note are required", ErrInvalidAuthorization)
	}
	appArtifact, err := s.Store.GetAppArtifact(ctx, a.ArtifactID)
	if err != nil {
		return nil, fmt.Errorf("%w: app artifact: %v", ErrInvalidAuthorization, err)
	}
	if appArtifact.EngagementID != a.EngagementID {
		return nil, fmt.Errorf("%w: app artifact belongs to another engagement", ErrInvalidAuthorization)
	}
	if appArtifact.Status != domain.AppArtifactValidated {
		return nil, fmt.Errorf("%w: app artifact status %s is not validated", ErrInvalidAuthorization, appArtifact.Status)
	}
	if appArtifact.Trust != string(domain.ArtifactUntrusted) {
		return nil, fmt.Errorf("%w: app artifact trust %q must be untrusted", ErrInvalidAuthorization, appArtifact.Trust)
	}
	if !strings.EqualFold(appArtifact.SHA256, a.SHA256) {
		return nil, fmt.Errorf("%w: sha256 does not match app artifact", ErrInvalidAuthorization)
	}
	now := s.now()
	a.CreatedAt, a.UpdatedAt = now, now
	if err := s.Store.CreateMobileAppAuthorization(ctx, a); err != nil {
		return nil, err
	}
	return s.Store.GetMobileAppAuthorization(ctx, a.ID)
}

func (s *AuthorizationService) RequireAuthorizedApp(ctx context.Context, engagementID, artifactID, sha256 string) (*domain.MobileAppAuthorization, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("mobile: store is not configured")
	}
	if !sha256LowerHex.MatchString(strings.TrimSpace(sha256)) {
		return nil, fmt.Errorf("%w: sha256 must be 64 lowercase hex characters", ErrNotAuthorized)
	}
	rows, err := s.Store.ListMobileAppAuthorizations(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		row := rows[i]
		if row.ArtifactID != artifactID || !strings.EqualFold(row.SHA256, sha256) {
			continue
		}
		if row.Status != domain.MobileAppAuthorizationActive {
			continue
		}
		return &row, nil
	}
	return nil, fmt.Errorf("%w: app artifact %s is not authorized for engagement %s", ErrNotAuthorized, artifactID, engagementID)
}

func (s *AuthorizationService) SetAppStatus(ctx context.Context, id string, status domain.MobileAppAuthorizationStatus) (*domain.MobileAppAuthorization, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("mobile: store is not configured")
	}
	current, err := s.Store.GetMobileAppAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	if !CanTransitionAppStatus(current.Status, status) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current.Status, status)
	}
	if err := s.Store.UpdateMobileAppAuthorizationStatus(ctx, id, status); err != nil {
		return nil, err
	}
	return s.Store.GetMobileAppAuthorization(ctx, id)
}

// CanTransitionAppStatus enforces active -> revoked|expired; revoked and
// expired are terminal (no reactivation).
func CanTransitionAppStatus(from, to domain.MobileAppAuthorizationStatus) bool {
	if from != domain.MobileAppAuthorizationActive {
		return false
	}
	return to == domain.MobileAppAuthorizationRevoked || to == domain.MobileAppAuthorizationExpired
}

func (s *AuthorizationService) AuthorizeDevice(ctx context.Context, in AuthorizeDeviceInput) (*domain.MobileDevice, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("mobile: store is not configured")
	}
	d := domain.MobileDevice{
		ID:                strings.TrimSpace(in.ID),
		EngagementID:      strings.TrimSpace(in.EngagementID),
		Platform:          strings.TrimSpace(in.Platform),
		Profile:           strings.TrimSpace(in.DeviceKind),
		Endpoint:          strings.TrimSpace(in.Endpoint),
		ADBSerial:         strings.TrimSpace(in.ADBSerial),
		DeviceUDID:        strings.TrimSpace(in.DeviceUDID),
		Status:            domain.MobileDeviceAuthorized,
		AuthorizedBy:      strings.TrimSpace(in.AuthorizedBy),
		AuthorizationNote: strings.TrimSpace(in.AuthorizationNote),
		MetadataJSON:      strings.TrimSpace(in.AttributesJSON),
	}
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	if d.Platform != "android" && d.Platform != "ios" {
		return nil, fmt.Errorf("%w: unsupported platform %q", ErrInvalidAuthorization, d.Platform)
	}
	switch d.Profile {
	case "physical", "emulator", "simulator":
	default:
		return nil, fmt.Errorf("%w: unsupported device kind %q", ErrInvalidAuthorization, d.Profile)
	}
	if _, _, err := platformtarget.ParseHostPort(d.Endpoint); err != nil {
		return nil, fmt.Errorf("%w: device endpoint: %v", ErrInvalidAuthorization, err)
	}
	if d.ADBSerial == "" && d.DeviceUDID == "" {
		return nil, fmt.Errorf("%w: device requires adb_serial or device_udid", ErrInvalidAuthorization)
	}
	if d.MetadataJSON == "" {
		d.MetadataJSON = "{}"
	}
	now := s.now()
	d.CreatedAt, d.UpdatedAt = now, now
	if err := s.Store.CreateMobileDevice(ctx, d); err != nil {
		return nil, err
	}
	return s.Store.GetMobileDevice(ctx, d.ID)
}

func (s *AuthorizationService) RequireActiveDevice(ctx context.Context, engagementID, deviceID string) (*domain.MobileDevice, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("mobile: store is not configured")
	}
	d, err := s.Store.GetMobileDevice(ctx, strings.TrimSpace(deviceID))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotAuthorized, err)
	}
	if d.EngagementID != engagementID || d.Status != domain.MobileDeviceActive {
		return nil, fmt.Errorf("%w: device %s is not active for engagement %s", ErrNotAuthorized, deviceID, engagementID)
	}
	return d, nil
}

// SetDeviceStatus enforces authorized -> active/revoked, active -> offline/revoked,
// offline -> active/revoked; revoked is terminal. offline is the operator-stop
// state on the canonical V4 device lifecycle.
func (s *AuthorizationService) SetDeviceStatus(ctx context.Context, id string, status domain.MobileDeviceStatus) (*domain.MobileDevice, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("mobile: store is not configured")
	}
	current, err := s.Store.GetMobileDevice(ctx, id)
	if err != nil {
		return nil, err
	}
	if !CanTransitionDeviceStatus(current.Status, status) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current.Status, status)
	}
	if err := s.Store.UpdateMobileDeviceStatus(ctx, id, status); err != nil {
		return nil, err
	}
	return s.Store.GetMobileDevice(ctx, id)
}

func CanTransitionDeviceStatus(from, to domain.MobileDeviceStatus) bool {
	switch from {
	case domain.MobileDeviceAuthorized:
		return to == domain.MobileDeviceActive || to == domain.MobileDeviceRevoked
	case domain.MobileDeviceActive:
		return to == domain.MobileDeviceOffline || to == domain.MobileDeviceRevoked
	case domain.MobileDeviceOffline:
		return to == domain.MobileDeviceActive || to == domain.MobileDeviceRevoked
	case domain.MobileDeviceRevoked:
		return false
	}
	return false
}
