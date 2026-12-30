// Package report builds deterministic, grounded run and engagement reports
// from stored run data (case items, tool invocations, artifacts, events,
// graph snapshots, scope/policy and KB references). The builder never
// fabricates actions, citations or findings, never executes PoC content, and
// never copies raw tool arguments into the report.
package report

import (
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// ModelVersion is the schema version of the structured report model.
const ModelVersion = 1

// ReplayRequirement is attached to every PoC reference. Reports never execute
// or replay PoC content; replay is only allowed through poc_runner with an
// operator approval.
const ReplayRequirement = "poc_runner approval required; report generation never executes PoC content"

// Bounds applied by the builder and enforced by the validator. Lists and
// strings are deterministically truncated to these limits.
const (
	MaxFindingsPerBucket   = 50
	MaxReconItems          = 100
	MaxActionRecords       = 100
	MaxPersistenceRecords  = 50
	MaxEvidencePerFinding  = 20
	MaxStepsPerFinding     = 10
	MaxArtifacts           = 100
	MaxPOCs                = 50
	MaxCitations           = 100
	MaxGraphNodes          = 100
	MaxGraphEdges          = 200
	MaxScopeRules          = 200
	MaxPolicyListEntries   = 200
	MaxRollupRuns          = 500
	MaxWarnings            = 50
	MaxTechniques          = 20
	MaxTitleRunes          = 200
	MaxSummaryRunes        = 1000
	MaxImpactRunes         = 2000
	MaxExcerptRunes        = 500
	MaxShortRunes          = 200
	MaxNarrativeRunes      = 4000
	MaxURLRunes            = 2048
	MaxMarkdownBytes       = 4 << 20
	MaxLedgerEvents        = 100000
	ToolSummaryRunes       = 400
	ReconSummaryRunes      = 500
	GraphTitleRunes        = 120
	GraphIDRunes           = 160
	PersistenceSummaryRuns = 500
)

// Model is the language-neutral structured report for one run.
type Model struct {
	Version                 int             `json:"version"`
	GeneratedAt             time.Time       `json:"generated_at"`
	RunID                   string          `json:"run_id"`
	EngagementID            string          `json:"engagement_id"`
	Goal                    string          `json:"goal"`
	Status                  string          `json:"status"`
	Scope                   ScopeSection    `json:"scope"`
	Recon                   []ReconItem     `json:"recon"`
	VerifiedFindings        []Finding       `json:"verified_findings"`
	UnverifiedFindings      []Finding       `json:"unverified_findings"`
	RejectedFindings        []Finding       `json:"rejected_findings"`
	Exploits                []ActionRecord  `json:"exploits"`
	PersistenceTimeline     []ActionRecord  `json:"persistence_timeline"`
	PersistenceNotPerformed bool            `json:"persistence_not_performed"`
	ImpactRemediation       []Finding       `json:"impact_remediation"`
	Graph                   GraphSection    `json:"graph"`
	Appendix                AppendixSection `json:"appendix"`
	Narrative               string          `json:"narrative,omitempty"`
	Warnings                []string        `json:"warnings,omitempty"`
}

// EngagementRollup is the language-neutral structured report for an
// engagement, aggregating every run deterministically.
type EngagementRollup struct {
	Version                 int             `json:"version"`
	GeneratedAt             time.Time       `json:"generated_at"`
	EngagementID            string          `json:"engagement_id"`
	Scope                   ScopeSection    `json:"scope"`
	Runs                    []RollupRunRef  `json:"runs"`
	VerifiedFindings        []Finding       `json:"verified_findings"`
	UnverifiedFindings      []Finding       `json:"unverified_findings"`
	RejectedFindings        []Finding       `json:"rejected_findings"`
	Exploits                []ActionRecord  `json:"exploits"`
	PersistenceTimeline     []ActionRecord  `json:"persistence_timeline"`
	PersistenceNotPerformed bool            `json:"persistence_not_performed"`
	ImpactRemediation       []Finding       `json:"impact_remediation"`
	Graph                   GraphSection    `json:"graph"`
	Appendix                AppendixSection `json:"appendix"`
	Warnings                []string        `json:"warnings,omitempty"`
}

// RollupRunRef summarizes one run included in an engagement rollup.
type RollupRunRef struct {
	RunID              string    `json:"run_id"`
	Goal               string    `json:"goal"`
	Status             string    `json:"status"`
	GeneratedAt        time.Time `json:"generated_at"`
	VerifiedFindings   int       `json:"verified_findings"`
	UnverifiedFindings int       `json:"unverified_findings"`
	RejectedFindings   int       `json:"rejected_findings"`
	Exploits           int       `json:"exploits"`
	PersistenceEvents  int       `json:"persistence_events"`
}

// ScopeSection captures engagement authorization, scope rules and the policy
// snapshot that governed the run.
type ScopeSection struct {
	EngagementName string             `json:"engagement_name"`
	Client         string             `json:"client"`
	ContractRef    string             `json:"contract_ref"`
	AuthorizedBy   string             `json:"authorized_by"`
	ValidFrom      time.Time          `json:"valid_from"`
	ValidTo        time.Time          `json:"valid_to"`
	ScopeRules     []domain.ScopeRule `json:"scope_rules"`
	PolicySummary  PolicySummary      `json:"policy_summary"`
}

// PolicySummary is the stored engagement policy snapshot shown in reports.
type PolicySummary struct {
	ApprovalMode          string   `json:"approval_mode"`
	PassiveSourcesEnabled []string `json:"passive_sources_enabled"`
	AllowedPacksTools     []string `json:"allowed_packs_tools"`
	MaxRatePerMin         int      `json:"max_rate_per_min"`
	AutoWebResearch       bool     `json:"auto_web_research"`
	CVEWatchEnabled       bool     `json:"cve_watch_enabled"`
	DefaultBudgetTokens   int      `json:"default_budget_tokens"`
	Present               bool     `json:"present"`
}

// ReconItem is one observed asset/technology or clearly labeled CVE candidate.
type ReconItem struct {
	Asset       string   `json:"asset"`
	Product     string   `json:"product"`
	Version     string   `json:"version"`
	CVEID       string   `json:"cve_id"`
	Confidence  string   `json:"confidence"`
	Source      string   `json:"source"`
	Verified    bool     `json:"verified"`
	CitationIDs []string `json:"citation_ids"`
	Summary     string   `json:"summary,omitempty"`
}

// Finding models a verified, unverified or rejected finding. ID is the
// originating case item ID.
type Finding struct {
	ID                 string        `json:"id"`
	RunID              string        `json:"run_id,omitempty"`
	RelatedRunIDs      []string      `json:"related_run_ids,omitempty"`
	Title              string        `json:"title"`
	Severity           string        `json:"severity"`
	AffectedAsset      string        `json:"affected_asset"`
	Summary            string        `json:"summary"`
	ReproductionSteps  []string      `json:"reproduction_steps"`
	Evidence           []EvidenceRef `json:"evidence"`
	Impact             string        `json:"impact"`
	Remediation        string        `json:"remediation"`
	DetectionGuidance  string        `json:"detection_guidance,omitempty"`
	CVERefs            []Citation    `json:"cve_refs"`
	ATTACKTechniques   []string      `json:"attack_techniques"`
	POC                *POCRef       `json:"poc,omitempty"`
	VerificationStatus string        `json:"verification_status"`
	Confidence         string        `json:"confidence"`
	ProvenanceAgent    string        `json:"provenance_agent"`
	ProvenanceNode     string        `json:"provenance_node"`
	// DuplicateCount is how many other candidate findings of the same vuln
	// class + affected asset were collapsed into this one during triage. 0
	// (omitted) means it is unique. The best of a duplicate group is kept
	// (verified over unverified, higher severity, higher confidence).
	DuplicateCount int `json:"duplicate_count,omitempty"`
}

// EvidenceRef grounds an evidence item in a stored case item, artifact, tool
// invocation or event sequence number.
type EvidenceRef struct {
	Kind         string `json:"kind"`
	ID           string `json:"id"`
	ArtifactID   string `json:"artifact_id,omitempty"`
	InvocationID string `json:"invocation_id,omitempty"`
	EventSeq     *int64 `json:"event_seq,omitempty"`
	Excerpt      string `json:"excerpt,omitempty"`
}

// ActionRecord is one actual tool execution or evidenced persistence/evasion
// action. InvocationID/EventSeq/CaseItemID point to the stored source record.
type ActionRecord struct {
	RunID             string    `json:"run_id,omitempty"`
	EventSeq          int64     `json:"event_seq,omitempty"`
	CaseItemID        string    `json:"case_item_id,omitempty"`
	Timestamp         time.Time `json:"timestamp"`
	Kind              string    `json:"kind"`
	Actor             string    `json:"actor"`
	NodeID            string    `json:"node_id"`
	ToolName          string    `json:"tool_name"`
	InvocationID      string    `json:"invocation_id"`
	Status            string    `json:"status"`
	Summary           string    `json:"summary"`
	ArtifactIDs       []string  `json:"artifact_ids"`
	ATTACKTechniques  []string  `json:"attack_techniques"`
	Cleanup           string    `json:"cleanup"`
	DetectionGuidance string    `json:"detection_guidance"`
	// U4 additive grounding fields for persistence rows derived from U1
	// attack_steps/persistence_items. Empty for legacy M5 actions.
	AttackStepID string `json:"attack_step_id,omitempty"`
	SourceID     string `json:"source_id,omitempty"`
}

// Citation is a grounded reference to a stored KB source, KB PoC, CVE entry
// or artifact provenance URL.
type Citation struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Title       string    `json:"title"`
	URL         string    `json:"url"`
	CVEID       string    `json:"cve_id"`
	FetchedAt   time.Time `json:"fetched_at"`
	SHA256      string    `json:"sha256"`
	LicenseNote string    `json:"license_note"`
	Trust       string    `json:"trust"`
}

// ArtifactRef is stored artifact metadata (never file content).
type ArtifactRef struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	MediaType  string    `json:"media_type"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	Trust      string    `json:"trust"`
	Provenance string    `json:"provenance"`
	CreatedAt  time.Time `json:"created_at"`
}

// POCRef references a stored PoC artifact or poc_runner invocation. The
// report never embeds or executes PoC content.
type POCRef struct {
	ID                string `json:"id"`
	ArtifactID        string `json:"artifact_id,omitempty"`
	Title             string `json:"title"`
	Language          string `json:"language"`
	SHA256            string `json:"sha256"`
	Trust             string `json:"trust"`
	ReplayRequirement string `json:"replay_requirement"`
	CaseItemID        string `json:"case_item_id,omitempty"`
	InvocationID      string `json:"invocation_id,omitempty"`
	// Entrypoint is the additive U4 packaged PoC entrypoint filename.
	Entrypoint string `json:"entrypoint,omitempty"`
}

// GraphSection is the clean presentation graph plus Mermaid source.
type GraphSection struct {
	SnapshotSeq int         `json:"snapshot_seq"`
	Nodes       []GraphNode `json:"nodes"`
	Edges       []GraphEdge `json:"edges"`
	Mermaid     string      `json:"mermaid"`
}

// GraphNode is a node in the clean report graph.
type GraphNode struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	AgentRole string `json:"agent_role"`
	Status    string `json:"status"`
	Title     string `json:"title"`
}

// GraphEdge is a directed edge in the clean report graph.
type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// AppendixSection holds evidence metadata, PoC references and citations.
type AppendixSection struct {
	Artifacts  []ArtifactRef `json:"artifacts"`
	PoCs       []POCRef      `json:"pocs"`
	References []Citation    `json:"references"`
}

// DeriveSummary returns a short deterministic report summary derived from the
// grounded model counts and persistence status. It never includes untrusted
// prose or identifiers.
func DeriveSummary(m *Model) string {
	if m == nil {
		return ""
	}
	persistence := "present"
	if m.PersistenceNotPerformed {
		persistence = "not performed"
	}
	s := fmt.Sprintf("%d verified, %d unverified, %d rejected findings; %d actions; persistence: %s",
		len(m.VerifiedFindings), len(m.UnverifiedFindings), len(m.RejectedFindings),
		len(m.Exploits), persistence)
	return truncateRunes(s, 300)
}
