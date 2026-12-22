package domain

import "time"

// KBStatus is the curation lifecycle status of a knowledge-base CVE entry.
type KBStatus string

const (
	KBStatusPending     KBStatus = "pending"
	KBStatusReady       KBStatus = "ready"
	KBStatusNeedsReview KBStatus = "needs_review"
	KBStatusStale       KBStatus = "stale"
)

func (s KBStatus) Valid() bool {
	switch s {
	case KBStatusPending, KBStatusReady, KBStatusNeedsReview, KBStatusStale:
		return true
	}
	return false
}

// CVEEntry is an additive alias for the primary KB CVE record used by U5
// research KB lookups and candidate reports.
type CVEEntry = KBCVE

// KBCVE is the primary knowledge-base record for a canonical CVE ID.
// UpdatedAt is the record/CVE last-modified timestamp (the brief's feed
// "updated" and row "updated" fields collapse into one column); PublishedAt is
// the upstream disclosure time and LastCheckedAt is curation freshness.
type KBCVE struct {
	ID                    string    `json:"id"`
	CVEID                 string    `json:"cve_id"`
	Title                 string    `json:"title"`
	Summary               string    `json:"summary"`
	Description           string    `json:"description"`
	CVSSScore             float64   `json:"cvss_score"`
	CVSSVector            string    `json:"cvss_vector"`
	Severity              string    `json:"severity"`
	CISAKEV               bool      `json:"cisa_kev"`
	EPSSScore             float64   `json:"epss_score"`
	PublishedAt           time.Time `json:"published_at"`
	UpdatedAt             time.Time `json:"updated_at"`
	Status                KBStatus  `json:"status"`
	Confidence            float64   `json:"confidence"`
	ContentHash           string    `json:"content_hash"`
	LastCheckedAt         time.Time `json:"last_checked_at"`
	CreatedAt             time.Time `json:"created_at"`
	VulnClass             string    `json:"vuln_class"`
	TagsJSON              string    `json:"tags_json"`
	PrerequisitesJSON     string    `json:"prerequisites_json"`
	ExploitationStepsJSON string    `json:"exploitation_steps_json"`
	POCSummary            string    `json:"poc_summary"`
	Detection             string    `json:"detection"`
	Remediation           string    `json:"remediation"`
	ReferencesJSON        string    `json:"references_json"`
	HasPOC                bool      `json:"has_poc"`
	HasWriteup            bool      `json:"has_writeup"`
	SourcePrimary         string    `json:"source_primary"`
}

// KBProduct is an affected vendor/product record with version/CPE metadata.
type KBProduct struct {
	ID             string `json:"id"`
	CVEID          string `json:"cve_id"`
	Vendor         string `json:"vendor"`
	Product        string `json:"product"`
	VersionsJSON   string `json:"versions_json"`
	CPEEntriesJSON string `json:"cpe_entries_json"`
	Source         string `json:"source"`
}

// KBSource records provenance for a fetched/observed source. Trust is always
// expected to be untrusted for externally fetched KB content.
type KBSource struct {
	ID          string    `json:"id"`
	CVEID       string    `json:"cve_id"`
	Kind        string    `json:"kind"`
	URL         string    `json:"url"`
	Title       string    `json:"title"`
	FetchedAt   time.Time `json:"fetched_at"`
	ArtifactID  string    `json:"artifact_id"`
	SHA256      string    `json:"sha256"`
	LicenseNote string    `json:"license_note"`
	Trust       string    `json:"trust"`
}

// KBWriteup is a text-only writeup artifact summary linked to a KB entry.
type KBWriteup struct {
	ID                 string    `json:"id"`
	CVEID              string    `json:"cve_id"`
	SourceID           string    `json:"source_id"`
	Title              string    `json:"title"`
	Summary            string    `json:"summary"`
	Language           string    `json:"language"`
	ExtractedStepsJSON string    `json:"extracted_steps_json"`
	ArtifactID         string    `json:"artifact_id"`
	SHA256             string    `json:"sha256"`
	CreatedAt          time.Time `json:"created_at"`
}

// KBPOC is a text-only proof-of-concept reference stored as an untrusted
// artifact. It is never executed by the curator.
type KBPOC struct {
	ID          string    `json:"id"`
	CVEID       string    `json:"cve_id"`
	SourceID    string    `json:"source_id"`
	RepoURL     string    `json:"repo_url"`
	FileURL     string    `json:"file_url"`
	Language    string    `json:"language"`
	ArtifactID  string    `json:"artifact_id"`
	SHA256      string    `json:"sha256"`
	LicenseNote string    `json:"license_note"`
	Summary     string    `json:"summary"`
	CreatedAt   time.Time `json:"created_at"`
}
