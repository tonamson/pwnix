package domain

import "time"

type RunStatus string

const (
	RunQueued    RunStatus = "queued"
	RunRunning   RunStatus = "running"
	RunPausing   RunStatus = "pausing"
	RunPaused    RunStatus = "paused"
	RunStopping  RunStatus = "stopping"
	RunStopped   RunStatus = "stopped"
	RunCompleted RunStatus = "completed"
	RunFailed    RunStatus = "failed"
)

func (s RunStatus) Valid() bool {
	switch s {
	case RunQueued, RunRunning, RunPausing, RunPaused, RunStopping, RunStopped, RunCompleted, RunFailed:
		return true
	}
	return false
}

// Run origin values are untyped string constants so they can be assigned
// directly to the Run.Origin string field or converted to a named type.
const (
	OriginAPI        = "api"
	OriginSupervisor = "supervisor"
)

type Run struct {
	ID                      string
	EngagementID            string
	Goal                    string
	Origin                  string
	Status                  RunStatus
	PauseRequested          bool
	StopRequested           bool
	CheckpointID            string
	BudgetTokens            int
	ModelRoutingJSON        string
	Error                   string
	ExecutionOwner          string
	ExecutionLeaseExpiresAt time.Time
	CreatedAt               time.Time
	StartedAt               time.Time
	EndedAt                 time.Time
}

type NodeType string

const (
	NodePlan         NodeType = "plan"
	NodeAgent        NodeType = "agent"
	NodeTool         NodeType = "tool"
	NodeApprovalGate NodeType = "approval_gate"
	NodeReport       NodeType = "report"
)

func (t NodeType) Valid() bool {
	switch t {
	case NodePlan, NodeAgent, NodeTool, NodeApprovalGate, NodeReport:
		return true
	}
	return false
}

type NodeStatus string

const (
	NodePending         NodeStatus = "pending"
	NodeReady           NodeStatus = "ready"
	NodeRunning         NodeStatus = "running"
	NodeWaitingApproval NodeStatus = "waiting_approval"
	NodePaused          NodeStatus = "paused"
	NodeDone            NodeStatus = "done"
	NodeFailed          NodeStatus = "failed"
	NodeSkipped         NodeStatus = "skipped"
	NodeCancelled       NodeStatus = "cancelled"
)

func (s NodeStatus) Valid() bool {
	switch s {
	case NodePending, NodeReady, NodeRunning, NodeWaitingApproval, NodePaused,
		NodeDone, NodeFailed, NodeSkipped, NodeCancelled:
		return true
	}
	return false
}

type Node struct {
	ID         string
	RunID      string
	Type       NodeType
	AgentRole  string
	Status     NodeStatus
	Title      string
	InputJSON  string
	OutputJSON string
	Attempts   int
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

type EdgeKind string

// Edge kinds are untyped string constants so they assign directly to the
// NodeEdge.Kind string field or convert to EdgeKind.
const (
	EdgeDependsOn = "depends_on"
	EdgeHandoff   = "handoff"
	EdgeEvidence  = "evidence"
)

func (k EdgeKind) Valid() bool {
	switch k {
	case EdgeDependsOn, EdgeHandoff, EdgeEvidence:
		return true
	}
	return false
}

type NodeEdge struct {
	FromNode string
	ToNode   string
	Kind     string
}

type GraphSnapshot struct {
	ID         string
	RunID      string
	Seq        int
	Label      string
	NodesJSON  string
	EdgesJSON  string
	ArtifactID string
	CreatedAt  time.Time
}

type Checkpoint struct {
	ID        string
	RunID     string
	Seq       int
	StateJSON string
	CreatedAt time.Time
}
