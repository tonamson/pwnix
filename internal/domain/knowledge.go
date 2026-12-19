package domain

import (
	"fmt"
	"strings"
	"time"
)

// Knowledge lake domain types (V2 U7). Knowledge items are global (not tied to
// one engagement); their content is referenced as an encrypted artifact and
// only sanitized text is handed to the store for FTS indexing.

const maxKnowledgeContentLen = 1 << 20 // 1 MiB of sanitized, indexable text.

// KnowledgeKind is the source category of a knowledge item.
type KnowledgeKind string

const (
	KnowledgeKindKBCVE         KnowledgeKind = "kb_cve"
	KnowledgeKindKBTTP         KnowledgeKind = "kb_ttp"
	KnowledgeKindPlaybook      KnowledgeKind = "playbook"
	KnowledgeKindWriteup       KnowledgeKind = "writeup"
	KnowledgeKindReportExample KnowledgeKind = "report_example"
	KnowledgeKindSourceDoc     KnowledgeKind = "source_doc"
	KnowledgeKindIntelSnapshot KnowledgeKind = "intel_snapshot"
	KnowledgeKindTechniqueNote KnowledgeKind = "technique_note"
	KnowledgeKindOperatorNote  KnowledgeKind = "operator_note"
)

func (k KnowledgeKind) Valid() bool {
	switch k {
	case KnowledgeKindKBCVE, KnowledgeKindKBTTP, KnowledgeKindPlaybook,
		KnowledgeKindWriteup, KnowledgeKindReportExample, KnowledgeKindSourceDoc,
		KnowledgeKindIntelSnapshot, KnowledgeKindTechniqueNote, KnowledgeKindOperatorNote:
		return true
	}
	return false
}

// KnowledgeTrust is the trust level of a knowledge item. External content is
// untrusted until a verifier promotes it.
type KnowledgeTrust string

const (
	KnowledgeTrustUntrusted KnowledgeTrust = "untrusted"
	KnowledgeTrustDerived   KnowledgeTrust = "derived"
	KnowledgeTrustVerified  KnowledgeTrust = "verified"
)

func (t KnowledgeTrust) Valid() bool {
	switch t {
	case KnowledgeTrustUntrusted, KnowledgeTrustDerived, KnowledgeTrustVerified:
		return true
	}
	return false
}

// Effective normalizes the zero value to untrusted (fail closed).
func (t KnowledgeTrust) Effective() KnowledgeTrust {
	if t == "" {
		return KnowledgeTrustUntrusted
	}
	return t
}

// Rank orders trust levels for monotonic promotion. Unknown levels rank -1.
func (t KnowledgeTrust) Rank() int {
	switch t.Effective() {
	case KnowledgeTrustUntrusted:
		return 0
	case KnowledgeTrustDerived:
		return 1
	case KnowledgeTrustVerified:
		return 2
	}
	return -1
}

// Knowledge visibility markers (V2 D1). Distiller-created lake items stay
// provisional until the publish transaction flips them; provisional items are
// not searchable, readable or exportable through the default lake reads.
const (
	KnowledgeVisibilityPublished   = "published"
	KnowledgeVisibilityProvisional = "provisional"
)

// NormalizeKnowledgeVisibility maps the zero value to published and trims
// case/whitespace. Unknown values are returned unchanged for validation.
func NormalizeKnowledgeVisibility(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return KnowledgeVisibilityPublished
	}
	return v
}

// KnowledgeVisibilityValid reports whether v is a supported visibility marker.
func KnowledgeVisibilityValid(v string) bool {
	switch NormalizeKnowledgeVisibility(v) {
	case KnowledgeVisibilityPublished, KnowledgeVisibilityProvisional:
		return true
	}
	return false
}

// KnowledgeItem is one entry of the knowledge lake. ContentArtifactID
// references the encrypted content blob; Content is sanitized index text that
// is written only to knowledge_items_fts and never persisted in
// knowledge_items itself.
type KnowledgeItem struct {
	ID                string         `json:"id"`
	Kind              KnowledgeKind  `json:"kind"`
	Title             string         `json:"title"`
	ContentArtifactID string         `json:"content_artifact_id"`
	SHA256            string         `json:"sha256"`
	ProvenanceJSON    string         `json:"provenance_json"`
	LicenseNote       string         `json:"license_note"`
	Trust             KnowledgeTrust `json:"trust"`
	SourceRef         string         `json:"source_ref"`
	Version           int            `json:"version"`
	Visibility        string         `json:"visibility"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	Content           string         `json:"-"`
}

func (k KnowledgeItem) Validate() error {
	if err := validateTrajectoryID("knowledge item id", k.ID); err != nil {
		return err
	}
	if !k.Kind.Valid() {
		return fmt.Errorf("unknown knowledge item kind %q", k.Kind)
	}
	if err := validateTrajectoryName("knowledge item title", k.Title); err != nil {
		return err
	}
	if err := validateArtifactRef("knowledge item content_artifact_id", k.ContentArtifactID); err != nil {
		return err
	}
	if err := validateKnowledgeSHA256(k.SHA256); err != nil {
		return err
	}
	if err := validateTrajectoryJSON("knowledge item provenance_json", k.ProvenanceJSON, "object"); err != nil {
		return err
	}
	if err := validateTrajectoryText("knowledge item license_note", k.LicenseNote); err != nil {
		return err
	}
	if trust := k.Trust.Effective(); !trust.Valid() {
		return fmt.Errorf("unknown knowledge item trust %q", trust)
	}
	if k.SourceRef != "" {
		if err := validateTrajectoryText("knowledge item source_ref", k.SourceRef); err != nil {
			return err
		}
	}
	if k.Version < 1 {
		return fmt.Errorf("knowledge item version must be >= 1")
	}
	if !KnowledgeVisibilityValid(k.Visibility) {
		return fmt.Errorf("unknown knowledge item visibility %q", k.Visibility)
	}
	return validateTrajectoryString("knowledge item content", k.Content, maxKnowledgeContentLen)
}

// validateKnowledgeSHA256 accepts an empty hash or a 64-char hex sha256.
func validateKnowledgeSHA256(v string) error {
	if v == "" {
		return nil
	}
	if len(v) != 64 {
		return fmt.Errorf("knowledge item sha256 must be 64 hex characters")
	}
	if strings.Trim(v, "0123456789abcdefABCDEF") != "" {
		return fmt.Errorf("knowledge item sha256 must be hex")
	}
	return nil
}
