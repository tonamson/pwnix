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

type Approval struct {
	ID                 string
	RunID              string
	NodeID             string
	ToolInvocationID   string
	Description        string
	Risk               string
	ProposedActionJSON string
	InvocationHash     string
	Status             ApprovalStatus
	Reason             string
	RequestedAt        time.Time
	ExpiresAt          time.Time
	DecidedAt          time.Time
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
