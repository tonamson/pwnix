package domain

import (
	"fmt"
	"time"
)

type EngagementStatus string

const (
	EngagementDraft    EngagementStatus = "draft"
	EngagementActive   EngagementStatus = "active"
	EngagementArchived EngagementStatus = "archived"
)

func (s EngagementStatus) Valid() bool {
	switch s {
	case EngagementDraft, EngagementActive, EngagementArchived:
		return true
	}
	return false
}

type Engagement struct {
	ID           string
	Name         string
	Client       string
	ContractRef  string
	AuthorizedBy string
	Notes        string
	ValidFrom    time.Time
	ValidTo      time.Time
	Status       EngagementStatus
	CreatedAt    time.Time
	UpdatedAt    time.Time
	// Profile and Environment are V2 fields. Their zero values normalize to
	// web/production in read and write paths (see Normalize), so pre-V2 rows
	// and older callers keep their existing behavior.
	Profile     EngagementProfile `json:"profile,omitempty"`
	Environment Environment       `json:"environment,omitempty"`
	// TraceCaptureMode is the V2 U7 per-engagement capture override. Its zero
	// value is treated as off by Validate and normalized by the store.
	TraceCaptureMode TraceCaptureMode `json:"trace_capture_mode,omitempty"`
}

// Normalize fills the zero Profile/Environment with their documented defaults
// (web/production). Non-zero values are left unchanged for Validate to check.
func (e Engagement) Normalize() Engagement {
	e.Profile = e.Profile.Effective()
	e.Environment = e.Environment.Effective()
	return e
}

// Validate checks the normalized profile/environment/trace-capture enums.
func (e Engagement) Validate() error {
	if p := e.Profile.Effective(); !p.Valid() {
		return fmt.Errorf("unknown engagement profile %q", p)
	}
	if env := e.Environment.Effective(); !env.Valid() {
		return fmt.Errorf("unknown engagement environment %q", env)
	}
	if m := e.TraceCaptureMode.Effective(); !m.Valid() {
		return fmt.Errorf("unknown engagement trace capture mode %q", m)
	}
	return nil
}

// Authorized reports whether the engagement is active and now falls within
// its validity window. Zero ValidFrom/ValidTo mean unbounded on that side.
func (e Engagement) Authorized(now time.Time) bool {
	if e.Status != EngagementActive {
		return false
	}
	if !e.ValidFrom.IsZero() && now.Before(e.ValidFrom) {
		return false
	}
	if !e.ValidTo.IsZero() && now.After(e.ValidTo) {
		return false
	}
	return true
}

type ScopeRuleType string

const (
	ScopeDomain   ScopeRuleType = "domain"
	ScopeWildcard ScopeRuleType = "wildcard"
	ScopeURL      ScopeRuleType = "url"
	ScopeIP       ScopeRuleType = "ip"
	ScopeCIDR     ScopeRuleType = "cidr"
	ScopePort     ScopeRuleType = "port"
	ScopeExclude  ScopeRuleType = "exclude"
)

func (t ScopeRuleType) Valid() bool {
	switch t {
	case ScopeDomain, ScopeWildcard, ScopeURL, ScopeIP, ScopeCIDR, ScopePort, ScopeExclude:
		return true
	}
	return false
}

type ScopeRule struct {
	ID           string
	EngagementID string
	Type         ScopeRuleType
	Value        string
	Ports        string
	Note         string
	CreatedAt    time.Time
}

type ApprovalMode string

const (
	ApprovalModeRiskBased ApprovalMode = "risk_based"
	ApprovalModeStrict    ApprovalMode = "strict"
)

func (m ApprovalMode) Valid() bool {
	switch m {
	case ApprovalModeRiskBased, ApprovalModeStrict:
		return true
	}
	return false
}

type EngagementPolicy struct {
	EngagementID              string
	ApprovalMode              ApprovalMode
	PassiveSourcesEnabled     []string
	AllowedPacksTools         []string
	MaxRatePerMin             int
	AutoWebResearch           bool
	CVEWatchEnabled           bool
	DefaultBudgetTokens       int
	L3GatewayEnabled          bool
	L3MaxPacketsPerSecond     int
	L3MaxPacketBurst          int
	L3MaxConnectionsPerMinute int
	L3MaxConnectionBurst      int
	L3MaxConcurrent           int
	L3DNSQueriesPerMinute     int
	L3DNSBurst                int
	CloudEnabled              bool
	Phase3Enabled             bool
	LabProfiles               []string
	UpdatedAt                 time.Time
}
