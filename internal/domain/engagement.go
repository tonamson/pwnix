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
	// value normalizes to full (capture is always-on); operators can still set
	// an explicit off/metadata override.
	TraceCaptureMode TraceCaptureMode `json:"trace_capture_mode,omitempty"`
	// TestType records the testing style chosen at creation: blackbox (external
	// target only) or whitebox (source handed over). Zero value is blackbox.
	TestType TestType `json:"test_type,omitempty"`
	// SourceRef is the git repo URL / source path handed over for a whitebox
	// test. Empty for blackbox.
	SourceRef string `json:"source_ref,omitempty"`
}

// TestType is the testing style for an engagement.
type TestType string

const (
	TestBlackbox TestType = "blackbox"
	TestWhitebox TestType = "whitebox"
)

// Effective returns the test type, defaulting the zero value to blackbox.
func (t TestType) Effective() TestType {
	if t == "" {
		return TestBlackbox
	}
	return t
}

// Valid reports whether the effective test type is a known value.
func (t TestType) Valid() bool {
	switch t.Effective() {
	case TestBlackbox, TestWhitebox:
		return true
	default:
		return false
	}
}

// Normalize fills the zero Profile/Environment with their documented defaults
// (web/production). Non-zero values are left unchanged for Validate to check.
func (e Engagement) Normalize() Engagement {
	e.Profile = e.Profile.Effective()
	e.Environment = e.Environment.Effective()
	e.TestType = e.TestType.Effective()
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
	if !e.TestType.Valid() {
		return fmt.Errorf("unknown engagement test type %q", e.TestType)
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
	EngagementID          string
	ApprovalMode          ApprovalMode
	PassiveSourcesEnabled []string
	AllowedPacksTools     []string
	MaxRatePerMin         int
	AutoWebResearch       bool
	// AutoApproveLowRisk, when true, lets the engine auto-approve tool
	// invocations that would otherwise require owner approval but are low-risk
	// and carry no dangerous approval class. Default false. Medium/high/critical
	// risk and every dangerous approval class always require explicit owner
	// approval regardless of this flag (see policy.AutoApproveEligible).
	AutoApproveLowRisk bool
	// AutoApproveHTTPFetch is the trusted-lab auto-approve switch. When true, the
	// engine auto-approves read-only http_fetch (medium risk) AND the curated
	// active recon/exploit toolset (httpx, katana, gau, ffuf, nuclei, sqlmap,
	// nikto_scan, nmap_scan) so autonomous lab runs can enumerate and exploit the
	// in-scope target without stalling every call on owner approval. Default
	// false. Scope is still enforced independently by the sandbox proxy (in-scope
	// targets only), crypto-transfer and dangerous approval classes still require
	// explicit owner approval, and every auto-approval is recorded for audit
	// (see policy.AutoApproveHTTPFetchEligible and policy.AutoApproveLabToolEligible).
	AutoApproveHTTPFetch      bool
	CVEWatchEnabled           bool
	DefaultBudgetTokens       int
	// PerRoleBudgetTokens caps the summed LLM total_tokens per agent role per
	// run. When a role's usage reaches the cap the scheduler pauses the run
	// with reason role_cap_reached:<role>. Zero disables the guard.
	PerRoleBudgetTokens       int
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
	// V2 campaign policy (U1 Task 7). Empty JSON strings are treated as the
	// documented defaults by policy evaluation (no rules, default caps/default
	// step-up classes, no allowed capabilities).
	CampaignRulesJSON       string
	CapsJSON                string
	StepUpClassesJSON       string
	AllowedCapabilitiesJSON string
	// AssignedTargetsJSON is the additive M9 operator-assigned target
	// descriptor JSON (array of assigned targets; empty for engagements that
	// never use M9). Validated by ValidateAssignedTargetsJSON.
	AssignedTargetsJSON string `json:"assigned_targets_json,omitempty"`
}

// Caps is the effective blast-radius budget for an engagement/run. A zero
// TimeBoxMinutes or MaxTokens means unlimited; all other caps are finite and
// default to the documented values in DefaultCaps.
type Caps struct {
	MaxHosts          int `json:"max_hosts"`
	MaxAccounts       int `json:"max_accounts"`
	MaxSessions       int `json:"max_sessions"`
	MaxVMs            int `json:"max_vms"`
	MaxCloudResources int `json:"max_cloud_resources"`
	MaxActions        int `json:"max_actions"`
	TimeBoxMinutes    int `json:"time_box_minutes"`
	MaxTokens         int `json:"max_tokens"`
}

// DefaultCaps returns the §3.11 binding cap defaults.
func DefaultCaps() Caps {
	return Caps{
		MaxHosts:          50,
		MaxAccounts:       20,
		MaxSessions:       10,
		MaxVMs:            4,
		MaxCloudResources: 50,
		MaxActions:        500,
		TimeBoxMinutes:    0,
		MaxTokens:         0,
	}
}

// DefaultStepUpClasses returns the §3.11 binding default classes that require
// explicit step-up approval. A fresh slice is returned so callers cannot
// mutate shared state.
func DefaultStepUpClasses() []string {
	return []string{
		"c2_listener",
		"credential_dump",
		"persistence",
		"destructive",
		"cloud_write",
		"l2_poisoning",
		"pivot_tunnel",
		// M9 attack coverage step-up defaults (collection stays per-invocation).
		"exfiltration",
		"defense_impairment",
		"impact",
		"initial_access",
		// M10 platform step-up defaults (mobile_static stays requires_approval).
		"identity_cloud",
		"kubernetes_access",
		"endpoint_access",
		"mobile_dynamic",
	}
}

// ValidateAssignedTargets validates the additive assigned_targets_json policy
// value (empty is allowed for engagements that never use M9).
func (p EngagementPolicy) ValidateAssignedTargets() error {
	return ValidateAssignedTargetsJSON([]byte(p.AssignedTargetsJSON))
}

// Cap counter metric names (stored in cap_counters.metric).
const (
	CapMetricActions       = "actions"
	CapMetricHosts         = "hosts"
	CapMetricAccounts      = "accounts"
	CapMetricSessions      = "sessions"
	CapMetricVMs           = "vms"
	CapMetricCloudResource = "cloud_resources"
	CapMetricTimeBox       = "time_box_minutes"
	CapMetricTokens        = "max_tokens"
)

// ValidCapMetric reports whether metric is one of the supported cap counters.
func ValidCapMetric(metric string) bool {
	switch metric {
	case CapMetricActions, CapMetricHosts, CapMetricAccounts, CapMetricSessions,
		CapMetricVMs, CapMetricCloudResource, CapMetricTimeBox, CapMetricTokens:
		return true
	}
	return false
}
