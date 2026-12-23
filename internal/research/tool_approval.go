package research

import "context"

type toolInvocationApprovalKey struct{}

// WithToolInvocationApproval marks ctx as execution authorized by the engine's
// shared tool_invocation approval bridge. Research agent tools run their
// approval/policy gate before invoking a service; the service must not create
// or consume a second research_action approval for the same already-approved
// call. Scope, deny decisions, caps, availability and cleanup still apply.
func WithToolInvocationApproval(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, toolInvocationApprovalKey{}, true)
}

// HasToolInvocationApproval reports whether ctx carries the server-held
// engine tool_invocation approval marker.
func HasToolInvocationApproval(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(toolInvocationApprovalKey{}).(bool)
	return v
}
