// Package toolctx carries server-held execution context proof from the
// engine's internal-tool dispatcher to control-plane executors. Values are
// attached only in-process (never decoded from model JSON arguments).
package toolctx

import (
	"context"
	"strings"
)

// ApprovalGrant is the server-held bridge proof derived from an approved
// shared approval row validated by the engine.
type ApprovalGrant struct {
	ApprovalID   string
	ApprovalHash string
	Kind         string
	RunID        string
	NodeID       string
}

// EngineExecution records that an internal tool call was dispatched by the
// engine after its worker action-cap reservation and optional approval-bridge
// claim. It is immutable for the duration of one call.
type EngineExecution struct {
	RunID           string
	NodeID          string
	ActionsReserved bool
	Approval        *ApprovalGrant
}

type engineExecutionKey struct{}

// WithEngineExecution attaches engine execution proof to ctx.
func WithEngineExecution(ctx context.Context, exec EngineExecution) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, engineExecutionKey{}, exec)
}

// EngineExecutionFrom returns the engine execution proof attached to ctx.
func EngineExecutionFrom(ctx context.Context) (EngineExecution, bool) {
	if ctx == nil {
		return EngineExecution{}, false
	}
	exec, ok := ctx.Value(engineExecutionKey{}).(EngineExecution)
	if !ok {
		return EngineExecution{}, false
	}
	return exec, true
}

// MatchesRunNode reports whether ctx carries engine execution proof for the
// exact run/node pair.
func MatchesRunNode(ctx context.Context, runID, nodeID string) bool {
	exec, ok := EngineExecutionFrom(ctx)
	if !ok {
		return false
	}
	return strings.TrimSpace(exec.RunID) == strings.TrimSpace(runID) &&
		strings.TrimSpace(exec.NodeID) == strings.TrimSpace(nodeID)
}

// ActionsReservedFor reports whether the engine already charged the tool-call
// action cap for this exact run/node.
func ActionsReservedFor(ctx context.Context, runID, nodeID string) bool {
	exec, ok := EngineExecutionFrom(ctx)
	if !ok || !exec.ActionsReserved {
		return false
	}
	return strings.TrimSpace(exec.RunID) == strings.TrimSpace(runID) &&
		strings.TrimSpace(exec.NodeID) == strings.TrimSpace(nodeID)
}

// ToolInvocationApprovalFor returns the validated tool_invocation bridge
// grant for this exact run/node, if any.
func ToolInvocationApprovalFor(ctx context.Context, runID, nodeID string) (ApprovalGrant, bool) {
	exec, ok := EngineExecutionFrom(ctx)
	if !ok || exec.Approval == nil {
		return ApprovalGrant{}, false
	}
	if strings.TrimSpace(exec.RunID) != strings.TrimSpace(runID) ||
		strings.TrimSpace(exec.NodeID) != strings.TrimSpace(nodeID) {
		return ApprovalGrant{}, false
	}
	grant := *exec.Approval
	if strings.TrimSpace(grant.Kind) != "tool_invocation" ||
		strings.TrimSpace(grant.ApprovalID) == "" ||
		strings.TrimSpace(grant.ApprovalHash) == "" {
		return ApprovalGrant{}, false
	}
	return grant, true
}

// PocReplayApprovalFor returns the validated poc_replay bridge grant for this
// exact run/node, if any.
func PocReplayApprovalFor(ctx context.Context, runID, nodeID string) (ApprovalGrant, bool) {
	exec, ok := EngineExecutionFrom(ctx)
	if !ok || exec.Approval == nil {
		return ApprovalGrant{}, false
	}
	if strings.TrimSpace(exec.RunID) != strings.TrimSpace(runID) ||
		strings.TrimSpace(exec.NodeID) != strings.TrimSpace(nodeID) {
		return ApprovalGrant{}, false
	}
	grant := *exec.Approval
	if strings.TrimSpace(grant.Kind) != "poc_replay" ||
		strings.TrimSpace(grant.ApprovalID) == "" ||
		strings.TrimSpace(grant.ApprovalHash) == "" {
		return ApprovalGrant{}, false
	}
	return grant, true
}
