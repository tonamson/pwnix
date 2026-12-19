package domain

import "time"

type EventActorType string

// Event actor types are untyped string constants so they assign directly to
// the Event.ActorType string field or convert to EventActorType.
const (
	EventActorOperator   = "operator"
	EventActorAssistant  = "assistant"
	EventActorSupervisor = "supervisor"
	EventActorAgent      = "agent"
	EventActorTool       = "tool"
	EventActorSystem     = "system"
	EventActorWorker     = "worker"
	EventActorCurator    = "curator"
)

func (t EventActorType) Valid() bool {
	switch t {
	case EventActorOperator, EventActorAssistant, EventActorSupervisor, EventActorAgent, EventActorTool,
		EventActorSystem, EventActorWorker, EventActorCurator:
		return true
	}
	return false
}

type EventKind string

// Canonical event kinds emitted on the run/audit timeline. Kinds remain
// free-form strings in storage so new emitters do not require a migration.
const (
	EventRunCreated       = "run.created"
	EventRunStatus        = "run.status"
	EventRunPaused        = "run.paused"
	EventRunResumed       = "run.resumed"
	EventRunStopped       = "run.stopped"
	EventPlanUpdated      = "plan.updated"
	EventNodeStatus       = "node.status"
	EventToolCall         = "tool.call"
	EventToolResult       = "tool.result"
	EventApproval         = "approval"
	EventSupervisorTurn   = "supervisor.turn"
	EventWorkerReport     = "worker.report"
	EventCaseItem         = "case.item"
	EventGraphSnapshot    = "graph.snapshot"
	EventCheckpoint       = "checkpoint"
	EventProviderCall     = "provider.call"
	EventRateLimit        = "rate_limit"
	EventCVECandidate     = "cve.candidate"
	EventKnowledgeBaseHit = "kb.hit"
)

type Event struct {
	Seq         int64     `json:"seq"`
	RunID       *string   `json:"run_id,omitempty"`
	Ts          time.Time `json:"ts"`
	Kind        string    `json:"kind"`
	ActorType   string    `json:"actor_type"`
	ActorID     string    `json:"actor_id"`
	NodeID      string    `json:"node_id"`
	PayloadJSON string    `json:"payload_json"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
}
