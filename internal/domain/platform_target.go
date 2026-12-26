package domain

import (
	"fmt"
	"strings"
	"time"
)

// PlatformTarget is one operator-assigned M10 platform target (identity,
// kubernetes or endpoint).
type PlatformTarget struct {
	ID                 string
	EngagementID       string
	Platform           string
	TargetMode         TargetMode
	ProviderKind       string
	TenantID           string
	Endpoint           string
	AllowedHosts       []string
	ClusterFingerprint string
	HostKeyFingerprint string
	NamespaceAllowlist []string
	LabelAllowlist     map[string]string
	CredentialRef      string
	Status             string
	AssignedBy         string
	AuthorizationNote  string
	AttributesJSON     string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

func (t PlatformTarget) Validate() error {
	if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.EngagementID) == "" {
		return fmt.Errorf("domain: platform target id and engagement_id are required")
	}
	switch t.Platform {
	case "identity", "kubernetes", "endpoint":
	default:
		return fmt.Errorf("domain: unsupported platform target %q", t.Platform)
	}
	if err := ValidateTargetMode(t.TargetMode, strings.TrimSpace(t.AssignedBy) != "" && strings.TrimSpace(t.AuthorizationNote) != ""); err != nil {
		return err
	}
	switch t.Status {
	case "active", "disabled", "revoked":
	default:
		return fmt.Errorf("domain: unsupported platform target status %q", t.Status)
	}
	return nil
}
