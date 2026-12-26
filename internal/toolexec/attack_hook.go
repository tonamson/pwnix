package toolexec

import "context"

// AttackStepInput is the bounded, non-secret post-run ATT&CK step input.
type AttackStepInput struct {
	EngagementID        string
	RunID               string
	NodeID              string
	InvocationID        string
	Tool                string
	Action              string
	ScriptID            string
	Scenario            string
	TechniqueIDs        []string
	Target              string
	Outcome             string
	EvidenceArtifactIDs []string
}

// AttackStepHook records mapped ATT&CK steps after a successful run.
type AttackStepHook func(ctx context.Context, in AttackStepInput) error
