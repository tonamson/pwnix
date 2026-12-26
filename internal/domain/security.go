package domain

import "time"

type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalExpired  ApprovalStatus = "expired"
)

func (s ApprovalStatus) Valid() bool {
	switch s {
	case ApprovalPending, ApprovalApproved, ApprovalDenied, ApprovalExpired:
		return true
	}
	return false
}

// ApprovalKind identifies the shared approval workflow action being approved.
// U1 implements request/decide/consume for every kind; U2-U5/U8 reuse them
// through the shared approval service rather than adding approval tables.
type ApprovalKind string

const (
	ApprovalKindToolInvocation ApprovalKind = "tool_invocation"
	ApprovalKindSessionAction  ApprovalKind = "session_action"
	ApprovalKindBatch          ApprovalKind = "batch"
	ApprovalKindPhase          ApprovalKind = "phase"
	ApprovalKindCloudAction    ApprovalKind = "cloud_action"
	ApprovalKindServiceAction  ApprovalKind = "service_action"
	ApprovalKindPocReplay      ApprovalKind = "poc_replay"
	ApprovalKindResearchAction ApprovalKind = "research_action"
	ApprovalKindReportExport   ApprovalKind = "report_export"
	// ApprovalKindImpactConfirmation was absent on main@622b614; V5 owns the
	// shared impact_confirmation kind and M9 reuses this exact constant.
	ApprovalKindImpactConfirmation ApprovalKind = "impact_confirmation"
	// M11 partner/anonymized egress approval kinds (V5 owns asset movement).
	ApprovalKindPartnerOperation ApprovalKind = "partner_operation"
	ApprovalKindAnonymityConfig  ApprovalKind = "anonymity_config"
)

func (k ApprovalKind) Valid() bool {
	switch k {
	case ApprovalKindToolInvocation, ApprovalKindSessionAction, ApprovalKindBatch,
		ApprovalKindPhase, ApprovalKindCloudAction, ApprovalKindServiceAction,
		ApprovalKindPocReplay, ApprovalKindResearchAction, ApprovalKindReportExport,
		ApprovalKindImpactConfirmation, ApprovalKindPartnerOperation, ApprovalKindAnonymityConfig:
		return true
	}
	return false
}

type Approval struct {
	ID                 string
	EngagementID       string
	ApprovalKind       ApprovalKind
	RunID              string
	NodeID             string
	ToolInvocationID   string
	SessionID          string
	SessionActionID    string
	PlanNodeIDsJSON    string
	BlastRadiusJSON    string
	CleanupPlanJSON    string
	Description        string
	Risk               string
	ProposedActionJSON string
	InvocationHash     string
	Status             ApprovalStatus
	Reason             string
	RequestedAt        time.Time
	ExpiresAt          time.Time
	DecidedAt          time.Time
	ConsumedAt         time.Time
	ConsumedRef        string
}

type RateLimitSettings struct {
	DefaultRequestsPerMinute          int
	DefaultBurst                      int
	DefaultMaxConcurrent              int
	DefaultDNSQueriesPerMinute        int
	DefaultMaxRequestsPerRunPerDomain int
	DefaultL3PacketsPerSecond         int
	DefaultL3PacketBurst              int
	DefaultL3ConnectionsPerMinute     int
	DefaultL3ConnectionBurst          int
	DefaultL3MaxConcurrent            int
	DefaultL3DNSQueriesPerMinute      int
	DefaultL3DNSBurst                 int
	UpdatedAt                         time.Time
	UpdatedBy                         string
}

type RateLimitRule struct {
	ID                         string
	Pattern                    string
	RequestsPerMinute          int
	Burst                      int
	MaxConcurrent              int
	DNSQueriesPerMinute        int
	MaxRequestsPerRunPerDomain int
	Enabled                    bool
	Note                       string
	UpdatedAt                  time.Time
}
