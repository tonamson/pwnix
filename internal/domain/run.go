package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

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
	// V2 long-running/research node types. Session/VM/experiment/report_render
	// execute through registered NodeHandlers; verification exercises the
	// VerificationRunner and cleanup drains run cleanup actions.
	NodeSession      NodeType = "session"
	NodeVM           NodeType = "vm"
	NodeExperiment   NodeType = "experiment"
	NodeVerification NodeType = "verification"
	NodeCleanup      NodeType = "cleanup"
	NodeReportRender NodeType = "report_render"
)

func (t NodeType) Valid() bool {
	switch t {
	case NodePlan, NodeAgent, NodeTool, NodeApprovalGate, NodeReport,
		NodeSession, NodeVM, NodeExperiment, NodeVerification, NodeCleanup, NodeReportRender:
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

// MaxNodeResources is the maximum number of resource keys a node may declare
// in InputJSON.resources.
const MaxNodeResources = 32

const maxNodeResourceKeyLen = 512

// ParseNodeResources parses the optional `resources` string array from a
// node's InputJSON. Missing/empty InputJSON or a missing resources field
// yields a non-nil empty slice. Resources are trimmed, must be non-empty,
// free of control characters, at most 512 bytes, and the raw declared list
// may not exceed MaxNodeResources entries. Duplicates are removed and the
// result is sorted lexicographically so lock ordering and tests are
// deterministic. Malformed JSON or a non-string-array value is an error.
func ParseNodeResources(node Node) ([]string, error) {
	raw := strings.TrimSpace(node.InputJSON)
	if raw == "" {
		return []string{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("node resources: input JSON must be an object: %w", err)
	}
	if obj == nil {
		return nil, errors.New("node resources: input JSON must be an object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("node resources: input JSON has unexpected trailing data")
		}
		return nil, fmt.Errorf("node resources: unexpected trailing JSON: %w", err)
	}
	rawResources, ok := obj["resources"]
	if !ok {
		return []string{}, nil
	}
	trimmedRaw := strings.TrimSpace(string(rawResources))
	if trimmedRaw == "null" {
		return nil, errors.New("node resources: resources must be an array of strings")
	}
	var declared []string
	if err := json.Unmarshal(rawResources, &declared); err != nil {
		return nil, fmt.Errorf("node resources: resources must be an array of strings: %w", err)
	}
	if declared == nil {
		declared = []string{}
	}
	if len(declared) > MaxNodeResources {
		return nil, fmt.Errorf("node resources: %d resources exceeds maximum %d", len(declared), MaxNodeResources)
	}
	seen := make(map[string]struct{}, len(declared))
	out := make([]string, 0, len(declared))
	for _, key := range declared {
		key = strings.TrimSpace(key)
		if key == "" {
			return nil, errors.New("node resources: resource key must be non-empty")
		}
		if len(key) > maxNodeResourceKeyLen {
			return nil, fmt.Errorf("node resources: resource key exceeds %d bytes", maxNodeResourceKeyLen)
		}
		for _, r := range key {
			if r < 0x20 || r == 0x7f {
				return nil, errors.New("node resources: resource key contains control characters")
			}
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	sort.Strings(out)
	return out, nil
}

type Checkpoint struct {
	ID        string
	RunID     string
	Seq       int
	StateJSON string
	CreatedAt time.Time
}
