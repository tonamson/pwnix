package research

import (
	"context"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/toolctx"
)

// hasToolInvocationApproval reports whether ctx carries server-held engine
// execution proof whose tool_invocation bridge grant matches an actually
// persisted, approved, consumed approval row linked to a live tool invocation
// for the same engagement/run/node. Research services use this only to avoid
// creating/consuming a duplicate internal research_action approval for a call
// already approved by the engine's shared approval bridge; policy deny, scope,
// caps, availability and cleanup checks still apply. A forged context marker
// without the persisted bridge approval/invocation fails closed.
func hasToolInvocationApproval(ctx context.Context, st *store.Store, engID, runID, nodeID string) bool {
	if st == nil {
		return false
	}
	runID = strings.TrimSpace(runID)
	nodeID = strings.TrimSpace(nodeID)
	grant, ok := toolctx.ToolInvocationApprovalFor(ctx, runID, nodeID)
	if !ok {
		return false
	}
	apr, err := st.GetApproval(ctx, grant.ApprovalID)
	if err != nil || apr == nil {
		return false
	}
	if apr.ApprovalKind != domain.ApprovalKindToolInvocation || apr.Status != domain.ApprovalApproved {
		return false
	}
	if strings.TrimSpace(apr.EngagementID) != strings.TrimSpace(engID) ||
		strings.TrimSpace(apr.RunID) != runID ||
		(nodeID != "" && strings.TrimSpace(apr.NodeID) != nodeID) {
		return false
	}
	if apr.InvocationHash != grant.ApprovalHash || strings.TrimSpace(apr.InvocationHash) == "" {
		return false
	}
	if apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ToolInvocationID) == "" ||
		strings.TrimSpace(apr.ConsumedRef) != "invocation:"+strings.TrimSpace(apr.ToolInvocationID) {
		return false
	}
	inv, err := st.GetToolInvocation(ctx, apr.ToolInvocationID)
	if err != nil || inv == nil {
		return false
	}
	if strings.TrimSpace(inv.RunID) != runID || strings.TrimSpace(inv.NodeID) != nodeID {
		return false
	}
	switch inv.Status {
	case domain.InvocationApproved, domain.InvocationRunning, domain.InvocationDone:
		return true
	default:
		return false
	}
}

// hasInvalidEngineApprovalMarker reports that ctx carries a server-held
// execution marker with an approval grant that failed persisted approval /
// invocation validation. Callers fail closed rather than falling back to a
// looser non-tool path for a forged marker.
func hasInvalidEngineApprovalMarker(ctx context.Context) bool {
	exec, ok := toolctx.EngineExecutionFrom(ctx)
	if !ok || exec.Approval == nil {
		return false
	}
	return true
}
