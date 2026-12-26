package domain

import (
	"fmt"
	"strings"
	"time"
)

// MobileDevice is one operator-authorized mobile device for dynamic analysis.
type MobileDevice struct {
	ID                string
	EngagementID      string
	Platform          string
	DeviceKind        string
	Endpoint          string
	ADBSerial         string
	DeviceUDID        string
	AuthorizedBy      string
	AuthorizationNote string
	Status            string
	AttributesJSON    string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (d MobileDevice) Validate() error {
	if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.EngagementID) == "" {
		return fmt.Errorf("domain: mobile device id and engagement_id are required")
	}
	if d.Platform != "android" && d.Platform != "ios" {
		return fmt.Errorf("domain: unsupported mobile platform %q", d.Platform)
	}
	if d.DeviceKind != "physical" && d.DeviceKind != "emulator" && d.DeviceKind != "simulator" {
		return fmt.Errorf("domain: unsupported device kind %q", d.DeviceKind)
	}
	if strings.TrimSpace(d.AuthorizedBy) == "" || strings.TrimSpace(d.AuthorizationNote) == "" {
		return fmt.Errorf("domain: mobile device authorization is required")
	}
	switch d.Status {
	case "authorized", "active", "stopped", "revoked":
	default:
		return fmt.Errorf("domain: unsupported mobile device status %q", d.Status)
	}
	return nil
}

// MobileAppAuthorization is one operator-provided/authorized app artifact row.
type MobileAppAuthorization struct {
	ID                string
	EngagementID      string
	ArtifactID        string
	Platform          string
	PackageID         string
	BundleID          string
	SHA256            string
	SourceNote        string
	AuthorizationNote string
	Status            string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (a MobileAppAuthorization) Validate() error {
	if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.EngagementID) == "" || strings.TrimSpace(a.ArtifactID) == "" {
		return fmt.Errorf("domain: mobile app authorization id, engagement_id and artifact_id are required")
	}
	if a.Platform != "android" && a.Platform != "ios" {
		return fmt.Errorf("domain: unsupported mobile platform %q", a.Platform)
	}
	if strings.TrimSpace(a.AuthorizationNote) == "" {
		return fmt.Errorf("domain: mobile app authorization note is required")
	}
	if len(strings.TrimSpace(a.SHA256)) != 64 {
		return fmt.Errorf("domain: mobile app authorization sha256 must be 64 hex characters")
	}
	switch a.Status {
	case "authorized", "analyzed", "revoked":
	default:
		return fmt.Errorf("domain: unsupported mobile app status %q", a.Status)
	}
	return nil
}
