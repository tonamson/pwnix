package domain

import "time"

// ValidWorkerRole reports whether role is a canonical running worker role.
// It is shared by agents, plan validation and campaign plan-update validation
// so every surface accepts and rejects the same role set.
func ValidWorkerRole(role string) bool {
	switch role {
	case "recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst",
		"code_analyst", "vuln_researcher", "exploit_dev", "poc_verifier",
		"apt_operator", "exploit_researcher":
		return true
	}
	return false
}

// Supervisor conversation message roles.
const (
	SupervisorRoleOperator   = "operator"
	SupervisorRoleSupervisor = "supervisor"
	SupervisorRoleSystem     = "system"
)

type SupervisorThread struct {
	ID           string
	EngagementID string
	Title        string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type SupervisorMessage struct {
	ID            string
	ThreadID      string
	Role          string
	ContentJSON   string
	AgentRunID    string
	UsageRecordID string
	CreatedAt     time.Time
}

type CaseKind string

const (
	CaseObservation CaseKind = "observation"
	CaseHypothesis  CaseKind = "hypothesis"
	CaseFinding     CaseKind = "finding"
	CaseQuestion    CaseKind = "question"
	CaseNote        CaseKind = "note"
)

func (k CaseKind) Valid() bool {
	switch k {
	case CaseObservation, CaseHypothesis, CaseFinding, CaseQuestion, CaseNote:
		return true
	}
	return false
}

type CaseTrust string

const (
	CaseTrustUntrusted CaseTrust = "untrusted"
	CaseTrustDerived   CaseTrust = "derived"
	CaseTrustVerified  CaseTrust = "verified"
)

func (t CaseTrust) Valid() bool {
	switch t {
	case CaseTrustUntrusted, CaseTrustDerived, CaseTrustVerified:
		return true
	}
	return false
}

type CaseStatus string

const (
	CaseStatusOpen     CaseStatus = "open"
	CaseStatusVerified CaseStatus = "verified"
	CaseStatusRejected CaseStatus = "rejected"
	CaseStatusClosed   CaseStatus = "closed"
)

func (s CaseStatus) Valid() bool {
	switch s {
	case CaseStatusOpen, CaseStatusVerified, CaseStatusRejected, CaseStatusClosed:
		return true
	}
	return false
}

type CaseItem struct {
	ID               string
	RunID            string
	Kind             CaseKind
	Trust            CaseTrust
	Status           CaseStatus
	Title            string
	ContentJSON      string
	ProvenanceAgent  string
	ProvenanceNode   string
	ProvenanceSource string
	ArtifactRefsJSON string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

type AgentThread struct {
	ID        string
	RunID     string
	NodeID    string
	Taint     bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

type AgentMessage struct {
	ID            string
	ThreadID      string
	Role          string
	ContentJSON   string
	UsageRecordID string
	CreatedAt     time.Time
}
