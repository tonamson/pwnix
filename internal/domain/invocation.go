package domain

import "time"

type ToolInvocationStatus string

const (
	InvocationQueued        ToolInvocationStatus = "queued"
	InvocationNeedsApproval ToolInvocationStatus = "needs_approval"
	InvocationApproved      ToolInvocationStatus = "approved"
	InvocationDenied        ToolInvocationStatus = "denied"
	InvocationRunning       ToolInvocationStatus = "running"
	InvocationDone          ToolInvocationStatus = "done"
	InvocationFailed        ToolInvocationStatus = "failed"
	InvocationInterrupted   ToolInvocationStatus = "interrupted"
)

func (s ToolInvocationStatus) Valid() bool {
	switch s {
	case InvocationQueued, InvocationNeedsApproval, InvocationApproved, InvocationDenied,
		InvocationRunning, InvocationDone, InvocationFailed, InvocationInterrupted:
		return true
	}
	return false
}

type ToolInvocation struct {
	ID                    string
	RunID                 string
	NodeID                string
	ToolName              string
	ArgsJSON              string
	NormalizedArgvJSON    string
	Status                ToolInvocationStatus
	ContainerID           string
	ExitCode              int
	StdoutArtifactID      string
	StderrArtifactID      string
	DurationMS            int
	ScopeCheckJSON        string
	Risk                  string
	ApprovalID            string
	RateLimitSnapshotJSON string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type ArtifactTrust string

// Trust values are untyped string constants so they can be assigned directly
// to the Artifact.Trust string field or converted to ArtifactTrust.
const (
	ArtifactTrusted   = "trusted"
	ArtifactUntrusted = "untrusted"
	ArtifactGenerated = "generated"
)

func (t ArtifactTrust) Valid() bool {
	switch t {
	case ArtifactTrusted, ArtifactUntrusted, ArtifactGenerated:
		return true
	}
	return false
}

type Artifact struct {
	ID         string
	RunID      string
	Path       string
	MediaType  string
	Size       int64
	SHA256     string
	Provenance string
	Trust      string
	CreatedAt  time.Time
}
