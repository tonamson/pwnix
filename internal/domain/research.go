package domain

import (
	"fmt"
	"time"
)

// Research/source base domain types owned by U1 Task 10: case links between
// hypothesis/evidence case items and the experiment record. Later research
// tasks extend this file additively without replacing CaseLink/Experiment.

// CaseLinkKind identifies the relationship between two case items.
type CaseLinkKind string

const (
	CaseLinkHypothesisParent     CaseLinkKind = "hypothesis_parent"
	CaseLinkHypothesisExperiment CaseLinkKind = "hypothesis_experiment"
	CaseLinkEvidenceFor          CaseLinkKind = "evidence_for"
)

func (k CaseLinkKind) Valid() bool {
	switch k {
	case CaseLinkHypothesisParent, CaseLinkHypothesisExperiment, CaseLinkEvidenceFor:
		return true
	}
	return false
}

// CaseLink links two case items (hypothesis parent/child, hypothesis↔evidence
// or hypothesis↔experiment representation). Both endpoints are case_items
// rows and are removed with their case items (ON DELETE CASCADE).
type CaseLink struct {
	ID         string       `json:"id"`
	FromCaseID string       `json:"from_case_id"`
	ToCaseID   string       `json:"to_case_id"`
	Kind       CaseLinkKind `json:"kind"`
	CreatedAt  time.Time    `json:"created_at"`
}

func (l CaseLink) Validate() error {
	if err := validateAttackID("case link id", l.ID); err != nil {
		return err
	}
	if err := validateAttackID("case link from_case_id", l.FromCaseID); err != nil {
		return err
	}
	if err := validateAttackID("case link to_case_id", l.ToCaseID); err != nil {
		return err
	}
	if l.FromCaseID == l.ToCaseID {
		return fmt.Errorf("case link from_case_id and to_case_id must differ")
	}
	if !l.Kind.Valid() {
		return fmt.Errorf("unknown case link kind %q", l.Kind)
	}
	return nil
}

// ExperimentStatus is the lifecycle of a research experiment. Pending is the
// documented default; completed, failed and rejected are terminal.
type ExperimentStatus string

const (
	ExperimentStatusPending   ExperimentStatus = "pending"
	ExperimentStatusRunning   ExperimentStatus = "running"
	ExperimentStatusCompleted ExperimentStatus = "completed"
	ExperimentStatusFailed    ExperimentStatus = "failed"
	ExperimentStatusRejected  ExperimentStatus = "rejected"
)

func (s ExperimentStatus) Valid() bool {
	switch s {
	case ExperimentStatusPending, ExperimentStatusRunning, ExperimentStatusCompleted,
		ExperimentStatusFailed, ExperimentStatusRejected:
		return true
	}
	return false
}

func (s ExperimentStatus) Terminal() bool {
	return s == ExperimentStatusCompleted || s == ExperimentStatusFailed || s == ExperimentStatusRejected
}

var experimentTransitions = map[ExperimentStatus][]ExperimentStatus{
	ExperimentStatusPending:   {ExperimentStatusRunning, ExperimentStatusCompleted, ExperimentStatusFailed, ExperimentStatusRejected},
	ExperimentStatusRunning:   {ExperimentStatusCompleted, ExperimentStatusFailed, ExperimentStatusRejected},
	ExperimentStatusCompleted: {},
	ExperimentStatusFailed:    {},
	ExperimentStatusRejected:  {},
}

// CanTransitionTo reports whether next is a legal experiment status change.
// Staying in the same status is allowed (idempotent result updates).
func (s ExperimentStatus) CanTransitionTo(next ExperimentStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range experimentTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// Experiment is one bounded hypothesis experiment executed by a run node.
type Experiment struct {
	ID              string           `json:"id"`
	RunID           string           `json:"run_id"`
	NodeID          string           `json:"node_id"`
	HypothesisID    string           `json:"hypothesis_id"`
	SetupJSON       string           `json:"setup_json"`
	ResultJSON      string           `json:"result_json"`
	EvidenceIDsJSON string           `json:"evidence_ids_json"`
	Status          ExperimentStatus `json:"status"`
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
}

func (e Experiment) Validate() error {
	if err := validateAttackID("experiment id", e.ID); err != nil {
		return err
	}
	if err := validateAttackID("experiment run_id", e.RunID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"experiment node_id":       e.NodeID,
		"experiment hypothesis_id": e.HypothesisID,
	} {
		if err := validateOptionalAttackID(field, v); err != nil {
			return err
		}
	}
	if !e.Status.Valid() {
		return fmt.Errorf("unknown experiment status %q", e.Status)
	}
	if err := validateAttackJSON("experiment setup_json", e.SetupJSON, "object"); err != nil {
		return err
	}
	if err := validateAttackJSON("experiment result_json", e.ResultJSON, "object"); err != nil {
		return err
	}
	return validateAttackJSON("experiment evidence_ids_json", e.EvidenceIDsJSON, "array")
}
