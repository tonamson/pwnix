package domain

import (
	"fmt"
	"strings"
	"time"
)

// M10 platform expansion domain types. V4 already owns PlatformTarget,
// MobileDevice and MobileAppAuthorization for app/desktop targets; these
// assigned-sandbox registry types deliberately use distinct names and tables
// (m10_*) so the V4 contracts stay intact.

// AssignedPlatformTarget is one operator-assigned M10 platform target
// (identity, kubernetes or endpoint) in assigned_sandbox mode.
type AssignedPlatformTarget struct {
	ID                 string            `json:"id"`
	EngagementID       string            `json:"engagement_id"`
	Platform           string            `json:"platform"` // identity | kubernetes | endpoint
	TargetMode         TargetMode        `json:"target_mode"`
	ProviderKind       string            `json:"provider_kind"`
	TenantID           string            `json:"tenant_id"`
	Endpoint           string            `json:"endpoint"`
	AllowedHosts       []string          `json:"allowed_hosts"`
	ClusterFingerprint string            `json:"cluster_fingerprint"`
	HostKeyFingerprint string            `json:"host_key_fingerprint"`
	NamespaceAllowlist []string          `json:"namespace_allowlist"`
	LabelAllowlist     map[string]string `json:"label_allowlist"`
	CredentialRef      string            `json:"credential_ref"`
	Status             string            `json:"status"` // active | disabled | revoked
	AssignedBy         string            `json:"assigned_by"`
	AuthorizationNote  string            `json:"authorization_note"`
	AttributesJSON     string            `json:"attributes_json"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

func (t AssignedPlatformTarget) Validate() error {
	if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.EngagementID) == "" {
		return fmt.Errorf("domain: assigned platform target id and engagement_id are required")
	}
	switch t.Platform {
	case "identity", "kubernetes", "endpoint":
	default:
		return fmt.Errorf("domain: unsupported assigned platform target %q", t.Platform)
	}
	if err := ValidateTargetMode(t.TargetMode, strings.TrimSpace(t.AssignedBy) != "" && strings.TrimSpace(t.AuthorizationNote) != ""); err != nil {
		return err
	}
	switch t.Status {
	case "active", "disabled", "revoked":
	default:
		return fmt.Errorf("domain: unsupported assigned platform target status %q", t.Status)
	}
	return nil
}

// CanTransitionAssignedTargetStatus enforces active<->disabled -> revoked.
// Revoked is terminal.
func CanTransitionAssignedTargetStatus(from, to string) bool {
	switch from {
	case "active":
		return to == "disabled" || to == "revoked"
	case "disabled":
		return to == "active" || to == "revoked"
	case "revoked":
		return false
	}
	return false
}
