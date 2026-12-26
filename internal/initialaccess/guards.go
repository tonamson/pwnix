// Package initialaccess implements the M9 initial-access tools against
// operator-assigned target services only: phishing through assigned
// SMTP/landing/capture services with inert markers and operator-seeded demo
// users, remote-service credential checks with curated bounded attempts, and
// assigned package-registry resolution/download/verify. There is no free-form
// host/email/URL/package input and no third-party ecosystem contact.
package initialaccess

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
)

// Sentinel errors.
var (
	ErrInitialAccessTargetRequired = errors.New("initialaccess: active assigned target authorization is required")
	ErrServiceInvalid              = errors.New("initialaccess: assigned target service is invalid or missing")
	ErrRecipientInvalid            = errors.New("initialaccess: assigned recipient ref is invalid")
	ErrPackageInvalid              = errors.New("initialaccess: assigned package ref/version is invalid")
	ErrDemoUserInvalid             = errors.New("initialaccess: assigned demo user ref is invalid")
	ErrApprovalRequired            = errors.New("initialaccess: approval required")
	ErrCapExceeded                 = errors.New("initialaccess: cap exceeded")
	ErrRDPClientUnavailable        = errors.New("initialaccess: rdp_client unavailable")
	ErrPhishingServiceUnavailable  = errors.New("initialaccess: phishing service unavailable")
	ErrPackageRegistryUnavailable  = errors.New("initialaccess: package registry unavailable")
	ErrRemoteUnsupportedAction     = errors.New("initialaccess: unsupported remote access action")
	ErrCleanupFailed               = errors.New("initialaccess: cleanup failed")
)

// RequireAssignedTarget requires an active authorized assigned target with a
// valid authorization record.
func RequireAssignedTarget(t assignedtarget.Resolved) error {
	if strings.TrimSpace(t.Target.ID) == "" || strings.TrimSpace(t.Target.AuthorizationRef) == "" {
		return ErrInitialAccessTargetRequired
	}
	if t.Engagement.ID == "" || !t.Engagement.Authorized(time.Now().UTC()) {
		return ErrInitialAccessTargetRequired
	}
	return nil
}

// ValidateService resolves an assigned target service by ref and verifies its
// kind matches.
func ValidateService(t domain.AssignedTarget, serviceRef, kind string) (domain.AssignedTargetService, error) {
	serviceRef = strings.TrimSpace(serviceRef)
	if serviceRef == "" {
		return domain.AssignedTargetService{}, fmt.Errorf("%w: service_ref is required", ErrServiceInvalid)
	}
	svc, ok := t.Service(serviceRef)
	if !ok {
		return domain.AssignedTargetService{}, fmt.Errorf("%w: service %q", ErrServiceInvalid, serviceRef)
	}
	if kind != "" && svc.Kind != kind {
		return domain.AssignedTargetService{}, fmt.Errorf("%w: service %q has kind %q, want %q", ErrServiceInvalid, serviceRef, svc.Kind, kind)
	}
	if _, ok := t.Endpoint(svc.EndpointRef); !ok {
		return domain.AssignedTargetService{}, fmt.Errorf("%w: service %q endpoint %q does not resolve", ErrServiceInvalid, serviceRef, svc.EndpointRef)
	}
	return svc, nil
}

// ValidateRecipient resolves an operator-assigned recipient ref.
func ValidateRecipient(t domain.AssignedTarget, recipientRef string) (domain.AssignedRecipient, error) {
	recipientRef = strings.TrimSpace(recipientRef)
	if recipientRef == "" {
		return domain.AssignedRecipient{}, fmt.Errorf("%w: recipient_ref is required", ErrRecipientInvalid)
	}
	rec, ok := t.Recipient(recipientRef)
	if !ok {
		return domain.AssignedRecipient{}, fmt.Errorf("%w: recipient %q", ErrRecipientInvalid, recipientRef)
	}
	return rec, nil
}

// ValidatePackage resolves an assigned package ref from the target descriptor
// and rejects an unknown package_ref or a version_ref that does not equal the
// assigned package version.
func ValidatePackage(t domain.AssignedTarget, registryServiceRef, packageRef, versionRef string) (domain.AssignedPackage, error) {
	svc, err := ValidateService(t, registryServiceRef, "package_registry")
	if err != nil {
		return domain.AssignedPackage{}, fmt.Errorf("%w: %v", ErrPackageRegistryUnavailable, err)
	}
	packageRef = strings.TrimSpace(packageRef)
	versionRef = strings.TrimSpace(versionRef)
	if packageRef == "" {
		return domain.AssignedPackage{}, fmt.Errorf("%w: package_ref is required", ErrPackageInvalid)
	}
	pkg, ok := t.Package(packageRef)
	if !ok {
		return domain.AssignedPackage{}, fmt.Errorf("%w: package %q", ErrPackageInvalid, packageRef)
	}
	if versionRef != pkg.Version {
		return domain.AssignedPackage{}, fmt.Errorf("%w: version_ref does not match assigned package version", ErrPackageInvalid)
	}
	if len(svc.PackageRefs) > 0 {
		found := false
		for _, ref := range svc.PackageRefs {
			if ref == packageRef {
				found = true
				break
			}
		}
		if !found {
			return domain.AssignedPackage{}, fmt.Errorf("%w: package %q is not bound to registry service %q", ErrPackageInvalid, packageRef, registryServiceRef)
		}
	}
	return pkg, nil
}

// ValidateDemoUser resolves an operator-seeded demo user ref.
func ValidateDemoUser(t domain.AssignedTarget, demoUserRef string) (domain.AssignedDemoUser, error) {
	demoUserRef = strings.TrimSpace(demoUserRef)
	if demoUserRef == "" {
		return domain.AssignedDemoUser{}, fmt.Errorf("%w: demo_user_ref is required", ErrDemoUserInvalid)
	}
	du, ok := t.DemoUser(demoUserRef)
	if !ok {
		return domain.AssignedDemoUser{}, fmt.Errorf("%w: demo user %q", ErrDemoUserInvalid, demoUserRef)
	}
	return du, nil
}
