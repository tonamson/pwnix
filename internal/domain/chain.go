package domain

import (
	"fmt"
	"strings"
	"time"
)

// Finding chain/step domain types (V2 U8 Task 1).
//
// A chain starts as candidate and can only become verified or rejected from
// candidate; verified and rejected are terminal. Verified chains require the
// verification artifact, approval reference and verification record so the
// evidence-backed escalation contract is enforced at the model boundary.

const (
	FindingChainStatusCandidate = "candidate"
	FindingChainStatusVerified  = "verified"
	FindingChainStatusRejected  = "rejected"
)

func ValidFindingChainStatus(status string) bool {
	switch status {
	case FindingChainStatusCandidate, FindingChainStatusVerified, FindingChainStatusRejected:
		return true
	}
	return false
}

// FindingChainStatusCanTransition reports whether a chain may move from one
// status to another. Same-status updates are idempotent; verified and rejected
// chains are terminal and cannot be downgraded or reopened.
func FindingChainStatusCanTransition(from, to string) bool {
	if !ValidFindingChainStatus(from) || !ValidFindingChainStatus(to) {
		return false
	}
	if from == to {
		return true
	}
	return from == FindingChainStatusCandidate &&
		(to == FindingChainStatusVerified || to == FindingChainStatusRejected)
}

type FindingChain struct {
	ID                     string    `json:"id"`
	EngagementID           string    `json:"engagement_id"`
	RunID                  string    `json:"run_id"`
	Title                  string    `json:"title"`
	Status                 string    `json:"status"`
	ChainSeverity          Severity  `json:"chain_severity"`
	ProposedSeverity       Severity  `json:"proposed_severity"`
	Summary                string    `json:"summary"`
	PrerequisitesJSON      string    `json:"prerequisites_json"`
	StepsJSON              string    `json:"steps_json"`
	Impact                 string    `json:"impact"`
	Remediation            string    `json:"remediation"`
	VerificationRecordJSON string    `json:"verification_record_json"`
	VerificationArtifactID string    `json:"verification_artifact_id"`
	ApprovalID             string    `json:"approval_id"`
	ProvenanceAgent        string    `json:"provenance_agent"`
	ProvenanceNode         string    `json:"provenance_node"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

func (c FindingChain) Validate() error {
	if err := validateTopologyID("finding chain id", c.ID); err != nil {
		return err
	}
	if err := validateTopologyID("finding chain engagement_id", c.EngagementID); err != nil {
		return err
	}
	if c.RunID != "" {
		if err := validateTopologyID("finding chain run_id", c.RunID); err != nil {
			return err
		}
	}
	if err := validateFindingName("finding chain title", c.Title); err != nil {
		return err
	}
	if !ValidFindingChainStatus(c.Status) {
		return fmt.Errorf("unknown finding chain status %q", c.Status)
	}
	if !c.ChainSeverity.Valid() {
		return fmt.Errorf("unknown finding chain severity %q", c.ChainSeverity)
	}
	if c.ProposedSeverity != "" && !c.ProposedSeverity.Valid() {
		return fmt.Errorf("unknown finding chain proposed_severity %q", c.ProposedSeverity)
	}
	for field, v := range map[string]string{
		"finding chain summary":          c.Summary,
		"finding chain impact":           c.Impact,
		"finding chain remediation":      c.Remediation,
		"finding chain provenance_agent": c.ProvenanceAgent,
		"finding chain provenance_node":  c.ProvenanceNode,
	} {
		if err := validateFindingText(field, v); err != nil {
			return err
		}
	}
	if err := validateTopologyJSON("finding chain prerequisites_json", c.PrerequisitesJSON, "array"); err != nil {
		return err
	}
	if err := validateTopologyJSON("finding chain steps_json", c.StepsJSON, "array"); err != nil {
		return err
	}
	if err := validateTopologyJSON("finding chain verification_record_json", c.VerificationRecordJSON, "object"); err != nil {
		return err
	}
	if c.VerificationArtifactID != "" {
		if err := validateTopologyID("finding chain verification_artifact_id", c.VerificationArtifactID); err != nil {
			return err
		}
	}
	if c.ApprovalID != "" {
		if err := validateTopologyID("finding chain approval_id", c.ApprovalID); err != nil {
			return err
		}
	}
	if c.Status == FindingChainStatusVerified {
		if strings.TrimSpace(c.VerificationArtifactID) == "" {
			return fmt.Errorf("finding chain verification_artifact_id is required when verified")
		}
		if strings.TrimSpace(c.ApprovalID) == "" {
			return fmt.Errorf("finding chain approval_id is required when verified")
		}
		if trimmed := strings.TrimSpace(c.VerificationRecordJSON); trimmed == "" || trimmed == "{}" {
			return fmt.Errorf("finding chain verification_record_json is required when verified")
		}
	}
	return nil
}

// FindingChainStep links one member finding to a chain at an ordered step.
type FindingChainStep struct {
	ID              string `json:"id"`
	ChainID         string `json:"chain_id"`
	Seq             int    `json:"seq"`
	FindingID       string `json:"finding_id"`
	StepRole        string `json:"step_role"`
	Description     string `json:"description"`
	EvidenceRefJSON string `json:"evidence_ref_json"`
}

func (s FindingChainStep) Validate() error {
	if err := validateTopologyID("finding chain step id", s.ID); err != nil {
		return err
	}
	if err := validateTopologyID("finding chain step chain_id", s.ChainID); err != nil {
		return err
	}
	if s.Seq <= 0 {
		return fmt.Errorf("finding chain step seq must be positive")
	}
	if err := validateTopologyID("finding chain step finding_id", s.FindingID); err != nil {
		return err
	}
	if err := validateFindingText("finding chain step step_role", s.StepRole); err != nil {
		return err
	}
	if err := validateFindingText("finding chain step description", s.Description); err != nil {
		return err
	}
	return validateTopologyJSON("finding chain step evidence_ref_json", s.EvidenceRefJSON, "array")
}
