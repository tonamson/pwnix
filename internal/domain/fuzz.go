package domain

import (
	"fmt"
	"strings"
	"time"
)

// V2 U5 fuzz campaign/crash domain types.

type FuzzEngine string

const (
	FuzzEngineLibFuzzer FuzzEngine = "libfuzzer"
	FuzzEngineAFLPP     FuzzEngine = "aflpp"
	FuzzEngineJazzer    FuzzEngine = "jazzer"
	FuzzEngineAtheris   FuzzEngine = "atheris"
	FuzzEngineGoFuzz    FuzzEngine = "go_fuzz"
)

func (e FuzzEngine) Valid() bool {
	switch e {
	case FuzzEngineLibFuzzer, FuzzEngineAFLPP, FuzzEngineJazzer, FuzzEngineAtheris, FuzzEngineGoFuzz:
		return true
	}
	return false
}

type FuzzCampaignStatus string

const (
	FuzzCampaignStatusQueued         FuzzCampaignStatus = "queued"
	FuzzCampaignStatusRunning        FuzzCampaignStatus = "running"
	FuzzCampaignStatusCompleted      FuzzCampaignStatus = "completed"
	FuzzCampaignStatusFailed         FuzzCampaignStatus = "failed"
	FuzzCampaignStatusBudgetExceeded FuzzCampaignStatus = "budget_exceeded"
	FuzzCampaignStatusUnavailable    FuzzCampaignStatus = "unavailable"
	FuzzCampaignStatusStopped        FuzzCampaignStatus = "stopped"
)

func (s FuzzCampaignStatus) Valid() bool {
	switch s {
	case FuzzCampaignStatusQueued, FuzzCampaignStatusRunning, FuzzCampaignStatusCompleted,
		FuzzCampaignStatusFailed, FuzzCampaignStatusBudgetExceeded,
		FuzzCampaignStatusUnavailable, FuzzCampaignStatusStopped:
		return true
	}
	return false
}

var fuzzCampaignTransitions = map[FuzzCampaignStatus][]FuzzCampaignStatus{
	FuzzCampaignStatusQueued: {
		FuzzCampaignStatusRunning, FuzzCampaignStatusCompleted, FuzzCampaignStatusFailed,
		FuzzCampaignStatusBudgetExceeded, FuzzCampaignStatusUnavailable, FuzzCampaignStatusStopped,
	},
	FuzzCampaignStatusRunning: {
		FuzzCampaignStatusCompleted, FuzzCampaignStatusFailed,
		FuzzCampaignStatusBudgetExceeded, FuzzCampaignStatusStopped,
	},
	FuzzCampaignStatusCompleted:      {},
	FuzzCampaignStatusFailed:         {},
	FuzzCampaignStatusBudgetExceeded: {},
	FuzzCampaignStatusUnavailable:    {},
	FuzzCampaignStatusStopped:        {},
}

// CanTransitionTo reports whether next is a legal fuzz campaign status change;
// remaining in the same status is idempotent.
func (s FuzzCampaignStatus) CanTransitionTo(next FuzzCampaignStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range fuzzCampaignTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

type FuzzCampaign struct {
	ID                string             `json:"id"`
	EngagementID      string             `json:"engagement_id"`
	NodeID            string             `json:"node_id"`
	TargetSourceID    string             `json:"target_source_id"`
	HarnessArtifactID string             `json:"harness_artifact_id"`
	Engine            FuzzEngine         `json:"engine"`
	Status            FuzzCampaignStatus `json:"status"`
	BudgetJSON        string             `json:"budget_json"`
	CorpusArtifactID  string             `json:"corpus_artifact_id"`
	CoverageJSON      string             `json:"coverage_json"`
	Error             string             `json:"error"`
	StartedAt         *time.Time         `json:"started_at,omitempty"`
	EndedAt           *time.Time         `json:"ended_at,omitempty"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
}

func (c FuzzCampaign) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("fuzz campaign id is required")
	}
	if strings.TrimSpace(c.EngagementID) == "" {
		return fmt.Errorf("fuzz campaign engagement_id is required")
	}
	if !c.Engine.Valid() {
		return fmt.Errorf("unknown fuzz engine %q", c.Engine)
	}
	if !c.Status.Valid() {
		return fmt.Errorf("unknown fuzz campaign status %q", c.Status)
	}
	return nil
}

type FuzzCrashStatus string

const (
	FuzzCrashStatusNew              FuzzCrashStatus = "new"
	FuzzCrashStatusTriaged          FuzzCrashStatus = "triaged"
	FuzzCrashStatusDuplicate        FuzzCrashStatus = "duplicate"
	FuzzCrashStatusConvertedFinding FuzzCrashStatus = "converted_finding"
	FuzzCrashStatusRejected         FuzzCrashStatus = "rejected"
)

func (s FuzzCrashStatus) Valid() bool {
	switch s {
	case FuzzCrashStatusNew, FuzzCrashStatusTriaged, FuzzCrashStatusDuplicate,
		FuzzCrashStatusConvertedFinding, FuzzCrashStatusRejected:
		return true
	}
	return false
}

var fuzzCrashTransitions = map[FuzzCrashStatus][]FuzzCrashStatus{
	FuzzCrashStatusNew: {
		FuzzCrashStatusTriaged, FuzzCrashStatusDuplicate,
		FuzzCrashStatusConvertedFinding, FuzzCrashStatusRejected,
	},
	FuzzCrashStatusTriaged: {
		FuzzCrashStatusDuplicate, FuzzCrashStatusConvertedFinding, FuzzCrashStatusRejected,
	},
	FuzzCrashStatusDuplicate:        {},
	FuzzCrashStatusConvertedFinding: {},
	FuzzCrashStatusRejected:         {},
}

// CanTransitionTo reports whether next is a legal fuzz crash status change;
// remaining in the same status is idempotent.
func (s FuzzCrashStatus) CanTransitionTo(next FuzzCrashStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range fuzzCrashTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

type FuzzCrash struct {
	ID                       string          `json:"id"`
	CampaignID               string          `json:"campaign_id"`
	EngagementID             string          `json:"engagement_id"`
	StackHash                string          `json:"stack_hash"`
	CrashInputArtifactID     string          `json:"crash_input_artifact_id"`
	MinimizedInputArtifactID string          `json:"minimized_input_artifact_id"`
	TriageJSON               string          `json:"triage_json"`
	Status                   FuzzCrashStatus `json:"status"`
	FindingID                string          `json:"finding_id"`
	CreatedAt                time.Time       `json:"created_at"`
	UpdatedAt                time.Time       `json:"updated_at"`
}

func (c FuzzCrash) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("fuzz crash id is required")
	}
	if strings.TrimSpace(c.CampaignID) == "" {
		return fmt.Errorf("fuzz crash campaign_id is required")
	}
	if strings.TrimSpace(c.EngagementID) == "" {
		return fmt.Errorf("fuzz crash engagement_id is required")
	}
	if strings.TrimSpace(c.StackHash) == "" {
		return fmt.Errorf("fuzz crash stack_hash is required")
	}
	if !c.Status.Valid() {
		return fmt.Errorf("unknown fuzz crash status %q", c.Status)
	}
	return nil
}
