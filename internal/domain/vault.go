package domain

import (
	"fmt"
	"time"
)

// Vault domain types (V2 U1): credentials, loot items and secret uses.
//
// Credential.SecretEncrypted and LootItem.SecretEncrypted carry AES-256-GCM
// ciphertext only; they are json:"-" so accidental serialization never exposes
// even the sealed bytes. Plaintext secrets never appear in a domain value.
// Validation reuses the generic field validators from topology.go.

type CredentialKind string

const (
	CredentialPassword          CredentialKind = "password"
	CredentialNTLMHash          CredentialKind = "ntlm_hash"
	CredentialAESKey            CredentialKind = "aes_key"
	CredentialKerberosTGT       CredentialKind = "kerberos_tgt"
	CredentialKerberosTGS       CredentialKind = "kerberos_tgs"
	CredentialCCache            CredentialKind = "ccache"
	CredentialKeytab            CredentialKind = "keytab"
	CredentialCertificate       CredentialKind = "certificate"
	CredentialSSHKey            CredentialKind = "ssh_key"
	CredentialAPIToken          CredentialKind = "api_token"
	CredentialCloudAccessKey    CredentialKind = "cloud_access_key"
	CredentialCloudSessionToken CredentialKind = "cloud_session_token"
	// CredentialCloud is the canonical U3 vault credential kind for cloud
	// provider credentials referenced by cloud_account_scopes.
	CredentialCloud CredentialKind = "cloud"
)

func (k CredentialKind) Valid() bool {
	switch k {
	case CredentialPassword, CredentialNTLMHash, CredentialAESKey,
		CredentialKerberosTGT, CredentialKerberosTGS, CredentialCCache,
		CredentialKeytab, CredentialCertificate, CredentialSSHKey,
		CredentialAPIToken, CredentialCloudAccessKey, CredentialCloudSessionToken,
		CredentialCloud:
		return true
	}
	return false
}

type CredentialStatus string

const (
	CredentialStatusActive  CredentialStatus = "active"
	CredentialStatusExpired CredentialStatus = "expired"
	CredentialStatusRevoked CredentialStatus = "revoked"
)

func (s CredentialStatus) Valid() bool {
	switch s {
	case CredentialStatusActive, CredentialStatusExpired, CredentialStatusRevoked:
		return true
	}
	return false
}

// Credential is one stored identity secret for an engagement. ValidUntil is
// optional: the zero time means "no expiry".
type Credential struct {
	ID                     string           `json:"id"`
	EngagementID           string           `json:"engagement_id"`
	Kind                   CredentialKind   `json:"kind"`
	Principal              string           `json:"principal"`
	Domain                 string           `json:"domain"`
	Target                 string           `json:"target"`
	SecretEncrypted        []byte           `json:"-"`
	MetadataJSON           string           `json:"metadata_json"`
	ProvenanceInvocationID string           `json:"provenance_invocation_id"`
	ProvenanceArtifactID   string           `json:"provenance_artifact_id"`
	SourceHost             string           `json:"source_host"`
	Confidence             float64          `json:"confidence"`
	ValidUntil             time.Time        `json:"valid_until,omitempty"`
	Status                 CredentialStatus `json:"status"`
	CreatedAt              time.Time        `json:"created_at"`
	UpdatedAt              time.Time        `json:"updated_at"`
}

func (c Credential) Validate() error {
	if err := validateTopologyID("credential id", c.ID); err != nil {
		return err
	}
	if err := validateTopologyID("credential engagement_id", c.EngagementID); err != nil {
		return err
	}
	if !c.Kind.Valid() {
		return fmt.Errorf("unknown credential kind %q", c.Kind)
	}
	if !c.Status.Valid() {
		return fmt.Errorf("unknown credential status %q", c.Status)
	}
	if len(c.SecretEncrypted) == 0 {
		return fmt.Errorf("credential secret_encrypted is required")
	}
	if c.Confidence < 0 || c.Confidence > 1 {
		return fmt.Errorf("credential confidence %v is outside 0-1", c.Confidence)
	}
	for field, value := range map[string]string{
		"credential principal":                c.Principal,
		"credential domain":                   c.Domain,
		"credential target":                   c.Target,
		"credential provenance_invocation_id": c.ProvenanceInvocationID,
		"credential provenance_artifact_id":   c.ProvenanceArtifactID,
		"credential source_host":              c.SourceHost,
	} {
		if value == "" {
			continue
		}
		if field == "credential provenance_invocation_id" || field == "credential provenance_artifact_id" {
			if err := validateTopologyID(field, value); err != nil {
				return err
			}
			continue
		}
		if err := validateTopologyText(field, value); err != nil {
			return err
		}
	}
	return validateTopologyJSON("credential metadata_json", c.MetadataJSON, "object")
}

// LootItem is a non-credential discovery (files, hashes, notes, ...). It may
// carry an optional sealed secret. HasSecret/SecretMasked are read-model fields
// populated by the vault service; they are never persisted.
type LootItem struct {
	ID                     string    `json:"id"`
	EngagementID           string    `json:"engagement_id"`
	Kind                   string    `json:"kind"`
	Title                  string    `json:"title"`
	AssetID                string    `json:"asset_id"`
	ArtifactID             string    `json:"artifact_id"`
	ProvenanceInvocationID string    `json:"provenance_invocation_id"`
	MetadataJSON           string    `json:"metadata_json"`
	SecretKind             string    `json:"secret_kind"`
	HasSecret              bool      `json:"has_secret"`
	SecretMasked           string    `json:"secret_masked"`
	SecretEncrypted        []byte    `json:"-"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

func (l LootItem) Validate() error {
	if err := validateTopologyID("loot id", l.ID); err != nil {
		return err
	}
	if err := validateTopologyID("loot engagement_id", l.EngagementID); err != nil {
		return err
	}
	if err := validateTopologyName("loot kind", l.Kind); err != nil {
		return err
	}
	if err := validateTopologyName("loot title", l.Title); err != nil {
		return err
	}
	for field, value := range map[string]string{
		"loot asset_id":                 l.AssetID,
		"loot artifact_id":              l.ArtifactID,
		"loot provenance_invocation_id": l.ProvenanceInvocationID,
	} {
		if value == "" {
			continue
		}
		if err := validateTopologyID(field, value); err != nil {
			return err
		}
	}
	if l.SecretKind != "" {
		if err := validateTopologyText("loot secret_kind", l.SecretKind); err != nil {
			return err
		}
	}
	return validateTopologyJSON("loot metadata_json", l.MetadataJSON, "object")
}

// SecretUse is the audit record of one credential consumption.
type SecretUse struct {
	ID           string    `json:"id"`
	CredentialID string    `json:"credential_id"`
	EngagementID string    `json:"engagement_id"`
	RunID        string    `json:"run_id"`
	NodeID       string    `json:"node_id"`
	SessionID    string    `json:"session_id"`
	InvocationID string    `json:"invocation_id"`
	Purpose      string    `json:"purpose"`
	UsedAt       time.Time `json:"used_at"`
}

func (u SecretUse) Validate() error {
	if err := validateTopologyID("secret use id", u.ID); err != nil {
		return err
	}
	if err := validateTopologyID("secret use credential_id", u.CredentialID); err != nil {
		return err
	}
	if err := validateTopologyID("secret use engagement_id", u.EngagementID); err != nil {
		return err
	}
	for field, value := range map[string]string{
		"secret use run_id":        u.RunID,
		"secret use node_id":       u.NodeID,
		"secret use session_id":    u.SessionID,
		"secret use invocation_id": u.InvocationID,
		"secret use purpose":       u.Purpose,
	} {
		if value == "" {
			continue
		}
		if field == "secret use purpose" {
			if err := validateTopologyText(field, value); err != nil {
				return err
			}
			continue
		}
		if err := validateTopologyID(field, value); err != nil {
			return err
		}
	}
	if u.UsedAt.IsZero() {
		return fmt.Errorf("secret use used_at is required")
	}
	return nil
}
