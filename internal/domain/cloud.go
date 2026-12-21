package domain

import (
	"fmt"
	"strings"
	"time"
)

// CloudResource statuses (V2 U3).
const (
	CloudResourceStatusDiscovered = "discovered"
	CloudResourceStatusCreated    = "created"
	CloudResourceStatusDeleted    = "deleted"
	CloudResourceStatusOrphaned   = "orphaned"
)

// CloudResource is one discovered or created cloud resource tracked for the
// engagement so cleanup can delete and attest only tagged resources.
type CloudResource struct {
	ID              string    `json:"id"`
	EngagementID    string    `json:"engagement_id"`
	RunID           string    `json:"run_id"`
	Provider        string    `json:"provider"`
	Account         string    `json:"account"`
	Region          string    `json:"region"`
	ResourceID      string    `json:"resource_id"`
	ARN             string    `json:"arn"`
	Kind            string    `json:"kind"`
	Name            string    `json:"name"`
	TagsJSON        string    `json:"tags_json"`
	Status          string    `json:"status"`
	CleanupActionID string    `json:"cleanup_action_id"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (r CloudResource) Validate() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.EngagementID) == "" || strings.TrimSpace(r.ResourceID) == "" {
		return fmt.Errorf("cloud resource id, engagement_id and resource_id are required")
	}
	if strings.TrimSpace(r.Provider) == "" {
		return fmt.Errorf("cloud resource provider is required")
	}
	switch r.Status {
	case CloudResourceStatusDiscovered, CloudResourceStatusCreated, CloudResourceStatusDeleted, CloudResourceStatusOrphaned:
	default:
		return fmt.Errorf("unknown cloud resource status %q", r.Status)
	}
	return nil
}

// CloudAccountScope maps one vault credential_ref to a scoped cloud
// account/provider/regions/projects/scopes/read-only policy.
type CloudAccountScope struct {
	CredentialRef           string    `json:"credential_ref"`
	EngagementID            string    `json:"engagement_id"`
	Provider                string    `json:"provider"`
	AccountID               string    `json:"account_id"`
	RegionsJSON             string    `json:"regions_json"`
	ProjectsJSON            string    `json:"projects_json"`
	ScopesJSON              string    `json:"scopes_json"`
	ReadOnly                bool      `json:"read_only"`
	LegacyCloudAccountID    string    `json:"legacy_cloud_account_id"`
	LegacyCloudCredentialID string    `json:"legacy_cloud_credential_id"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// CloudLegacyMigration is the singleton marker row recording the M7 legacy
// cloud credential migration outcome.
type CloudLegacyMigration struct {
	MigratedAt          time.Time `json:"migrated_at"`
	MigratedAccounts    int       `json:"migrated_accounts"`
	MigratedCredentials int       `json:"migrated_credentials"`
	MigratedUses        int       `json:"migrated_uses"`
}

// RTNetSegmentPolicy is one persisted per-(engagement, segment) L3 policy.
type RTNetSegmentPolicy struct {
	EngagementID string    `json:"engagement_id"`
	SegmentID    string    `json:"segment_id"`
	PolicyKey    string    `json:"policy_key"`
	PolicyJSON   string    `json:"policy_json"`
	Version      int64     `json:"version"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// LabServiceMigration records one M7 legacy lab service mapped to a U1
// session (or cleaned) exactly once.
type LabServiceMigration struct {
	LegacyServiceID string    `json:"legacy_service_id"`
	SessionID       string    `json:"session_id"`
	Outcome         string    `json:"outcome"`
	MigratedAt      time.Time `json:"migrated_at"`
}
