package domain

import "time"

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
