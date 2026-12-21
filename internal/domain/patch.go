package domain

import (
	"fmt"
	"strings"
	"time"
)

// V2 U5 kb_patches domain types sharing U2 provenance/license/trust conventions.
// PatchRecord is the single kb_patches record type (no alias type).

type PatchTrust string

const (
	PatchTrustUntrusted PatchTrust = "untrusted"
	PatchTrustCurated   PatchTrust = "curated"
	PatchTrustVerified  PatchTrust = "verified"
)

// DefaultPatchTrust is the fail-closed default for patch records.
const DefaultPatchTrust = PatchTrustUntrusted

func (t PatchTrust) Valid() bool {
	switch t {
	case PatchTrustUntrusted, PatchTrustCurated, PatchTrustVerified:
		return true
	}
	return false
}

// Effective returns the default trust for an omitted value.
func (t PatchTrust) Effective() PatchTrust {
	if t == "" {
		return DefaultPatchTrust
	}
	return t
}

type PatchRecord struct {
	ID             string     `json:"id"`
	CVEID          string     `json:"cve_id"`
	Source         string     `json:"source"`
	Title          string     `json:"title"`
	RepoURL        string     `json:"repo_url"`
	License        string     `json:"license"`
	LicenseNote    string     `json:"license_note"`
	Trust          PatchTrust `json:"trust"`
	PatchRef       string     `json:"patch_ref"`
	DiffSHA256     string     `json:"diff_sha256"`
	DiffArtifactID string     `json:"diff_artifact_id"`
	ProvenanceJSON string     `json:"provenance_json"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

func (p PatchRecord) Validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("patch record id is required")
	}
	if !p.Trust.Valid() {
		return fmt.Errorf("unknown patch trust %q", p.Trust)
	}
	return nil
}

type PatchSearchHit struct {
	PatchRecord
	Snippet string  `json:"snippet"`
	Score   float64 `json:"score"`
}
