package domain

import (
	"fmt"
	"strings"
	"time"
)

// V2 U5 self-hosted OAST session/interaction domain types. TokenEncrypted holds
// sealed token bytes only; raw tokens are never stored in plaintext.

type OASTStatus string

const (
	OASTStatusStarting OASTStatus = "starting"
	OASTStatusRunning  OASTStatus = "running"
	OASTStatusStopped  OASTStatus = "stopped"
	OASTStatusFailed   OASTStatus = "failed"
)

func (s OASTStatus) Valid() bool {
	switch s {
	case OASTStatusStarting, OASTStatusRunning, OASTStatusStopped, OASTStatusFailed:
		return true
	}
	return false
}

var oastTransitions = map[OASTStatus][]OASTStatus{
	OASTStatusStarting: {OASTStatusRunning, OASTStatusStopped, OASTStatusFailed},
	OASTStatusRunning:  {OASTStatusStopped, OASTStatusFailed},
	OASTStatusStopped:  {},
	OASTStatusFailed:   {},
}

// CanTransitionTo reports whether next is a legal OAST session status change;
// remaining in the same status is idempotent.
func (s OASTStatus) CanTransitionTo(next OASTStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range oastTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

type OASTSession struct {
	ID                string     `json:"id"`
	EngagementID      string     `json:"engagement_id"`
	RunID             string     `json:"run_id"`
	NodeID            string     `json:"node_id"`
	ServerURL         string     `json:"server_url"`
	ClientID          string     `json:"client_id"`
	CorrelationDomain string     `json:"correlation_domain"`
	Status            OASTStatus `json:"status"`
	ArtifactID        string     `json:"artifact_id"`
	TokenEncrypted    []byte     `json:"-"`
	TTLSeconds        int        `json:"ttl_seconds"`
	ExpiresAt         time.Time  `json:"expires_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

func (s OASTSession) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("oast session id is required")
	}
	if strings.TrimSpace(s.EngagementID) == "" {
		return fmt.Errorf("oast session engagement_id is required")
	}
	if !s.Status.Valid() {
		return fmt.Errorf("unknown oast session status %q", s.Status)
	}
	if s.TTLSeconds < 0 {
		return fmt.Errorf("oast session ttl_seconds must be non-negative")
	}
	return nil
}

type OASTInteraction struct {
	ID                  string    `json:"id"`
	SessionID           string    `json:"session_id"`
	CorrelationID       string    `json:"correlation_id"`
	Protocol            string    `json:"protocol"`
	RemoteAddr          string    `json:"remote_addr"`
	RawArtifactID       string    `json:"raw_artifact_id"`
	RawSHA256           string    `json:"raw_sha256"`
	MatchedExperimentID string    `json:"matched_experiment_id"`
	CreatedAt           time.Time `json:"created_at"`
}

func (i OASTInteraction) Validate() error {
	if strings.TrimSpace(i.ID) == "" {
		return fmt.Errorf("oast interaction id is required")
	}
	if strings.TrimSpace(i.SessionID) == "" {
		return fmt.Errorf("oast interaction session_id is required")
	}
	return nil
}
