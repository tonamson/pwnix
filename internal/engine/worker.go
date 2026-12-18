package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/toolexec"
)

const maxInternalToolOutputBytes = inteltools.MaxOutputBytes

type internalProposedAction struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
}

type workerNodeInput struct {
	Instructions    string   `json:"instructions"`
	SuccessCriteria string   `json:"success_criteria"`
	ToolIntent      []string `json:"tool_intent,omitempty"`
	ExpectedOutput  string   `json:"expected_output,omitempty"`
}

type workerStateToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type workerNodeState struct {
	Phase      string               `json:"phase,omitempty"`
	ApprovalID string               `json:"approval_id,omitempty"`
	ToolCall   *workerStateToolCall `json:"tool_call,omitempty"`
	Nonce      string               `json:"nonce,omitempty"`
}

func toolSpecsForRole(role string) []providers.ToolSpec {
	manifests := toolcatalog.List()
	specs := make([]providers.ToolSpec, 0, len(manifests))
	for _, m := range manifests {
		allowed := false
		for _, r := range m.AllowedRoles {
			if r == role {
				allowed = true
				break
			}
		}
		if !allowed {
			continue
		}
		var schema json.RawMessage
		if len(m.InputSchema) > 0 {
			schema = append(json.RawMessage(nil), m.InputSchema...)
		}
		specs = append(specs, providers.ToolSpec{
			Name:        m.Name,
			Description: m.Description,
			InputSchema: schema,
		})
	}
	specs = append(specs, InternalToolSpecsForRole(role)...)
	return specs
}

func (e *Engine) loadToolContext(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID string) (toolexec.ExecuteRequest, error) {
	var req toolexec.ExecuteRequest
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		return req, fmt.Errorf("engine: load engagement for tool call: %w", err)
	}
	pol, err := e.loadPolicy(ctx, eng.ID)
	if err != nil {
		return req, err
	}
	scopeRules, err := e.Store.ListScopeRules(ctx, eng.ID)
	if err != nil {
		return req, fmt.Errorf("engine: load scope rules: %w", err)
	}
	rateRules, err := e.Store.ListRateLimitRules(ctx)
	if err != nil {
		return req, fmt.Errorf("engine: load rate limit rules: %w", err)
	}
	var rateSettings domain.RateLimitSettings
	rs, err := e.Store.GetRateLimitSettings(ctx)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return req, fmt.Errorf("engine: load rate limit settings: %w", err)
		}
	} else if rs != nil {
		rateSettings = *rs
	}
	return toolexec.ExecuteRequest{
		Engagement:   *eng,
		Policy:       pol,
		ScopeRules:   scopeRules,
		RateRules:    rateRules,
		RateSettings: rateSettings,
		RunID:        run.ID,
		NodeID:       node.ID,
		ToolName:     call.Name,
		Args:         json.RawMessage(call.Arguments),
		ApprovalID:   approvalID,
	}, nil
}

func (e *Engine) isInternalTool(name string) bool {
	if e != nil && e.InternalTools != nil && e.InternalTools.IsInternalTool(name) {
		return true
	}
	if e != nil && e.KBTools != nil && e.KBTools.IsInternalTool(name) {
		return true
	}
	return isInternalToolName(name)
}

// sanitizeInternalCallArgs validates and returns the canonical sanitized args
// string for an internal tool call. It fails closed: callers must reject/deny
// or use a safe placeholder rather than persisting raw or partially redacted
// args when validation/sanitization fails.
func (e *Engine) sanitizeInternalCallArgs(ctx context.Context, engagementID, toolName, rawArgs string) (string, error) {
	spec, ok := lookupInternalTool(toolName)
	if !ok {
		return "", fmt.Errorf("engine: unknown internal tool %q", toolName)
	}
	toolCtx := withInternalToolExecutors(ctx, e)
	canonical, err := internalToolValidateArgsContext(toolCtx, spec, json.RawMessage(rawArgs))
	if err != nil {
		return "", err
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return "", err
	}
	scopeRules, err := e.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return "", err
	}
	sanitized, err := internalToolSanitizeArgsContext(toolCtx, spec, canonical, *eng, scopeRules, nil)
	if err != nil {
		return "", err
	}
	if _, err := internalToolValidateArgsContext(toolCtx, spec, sanitized); err != nil {
		return "", err
	}
	return string(sanitized), nil
}

// sanitizeInternalToolCallMessage replaces internal tool call arguments in an
// assistant tool_call message with their sanitized canonical form before the
// message is persisted or sent back to a model. On sanitization failure the
// arguments are replaced with an empty object placeholder (never raw args).
func (e *Engine) sanitizeInternalToolCallMessage(ctx context.Context, run *domain.Run, msg providers.Message) providers.Message {
	if msg.Role != providers.RoleAssistant || run == nil {
		return msg
	}
	needs := false
	for _, p := range msg.Content {
		if p.Type == "tool_call" && isInternalToolName(p.ToolName) {
			needs = true
			break
		}
	}
	if !needs {
		return msg
	}
	cp := msg
	cp.Content = append([]providers.ContentPart(nil), msg.Content...)
	for i := range cp.Content {
		p := &cp.Content[i]
		if p.Type == "tool_call" && isInternalToolName(p.ToolName) {
			if args, err := e.sanitizeInternalCallArgs(ctx, run.EngagementID, p.ToolName, p.Arguments); err == nil {
				p.Arguments = args
			} else {
				p.Arguments = "{}"
			}
		}
	}
	return cp
}

// safeInternalHistoryArgs returns canonical sanitized args for internal tool
// call history; non-internal calls are returned unchanged. Any sanitization or
// validation failure yields "{}" so raw secrets are never echoed to the model.
func (e *Engine) safeInternalHistoryArgs(ctx context.Context, run *domain.Run, call providers.ToolCall) string {
	if run == nil || !isInternalToolName(call.Name) {
		return call.Arguments
	}
	sanitized, err := e.sanitizeInternalCallArgs(ctx, run.EngagementID, call.Name, call.Arguments)
	if err != nil {
		return "{}"
	}
	return sanitized
}

func internalErrorOutput(toolName, message string) string {
	b, err := json.Marshal(map[string]any{
		"tool":   toolName,
		"status": agents.ToolStatusFailed,
		"error":  message,
	})
	if err != nil {
		return ""
	}
	return string(b)
}

func (e *Engine) appendInternalToolResult(ctx context.Context, runID, nodeID, toolName, status, invocationID, approvalID, errText string) error {
	payload := map[string]any{
		"node_id":       nodeID,
		"tool_name":     toolName,
		"status":        status,
		"invocation_id": invocationID,
		"approval_id":   approvalID,
	}
	if strings.TrimSpace(errText) != "" {
		payload["error"] = truncateRunes(errText, maxEventTextRunes)
	}
	return e.appendEvent(ctx, &runID, nodeID, "tool_result", domain.EventActorTool, toolName, payload)
}

func (e *Engine) executeInternalToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, nonce, approvalID string, approved bool) (agents.ToolCallOutcome, error) {
	_ = nonce
	var outcome agents.ToolCallOutcome
	outcome.SanitizedArguments = "{}"
	spec, ok := lookupInternalTool(call.Name)
	if !ok {
		return outcome, fmt.Errorf("engine: unknown internal tool %q", call.Name)
	}
	toolCtx := withInternalToolCallInfo(withInternalToolExecutors(ctx, e), run.ID, node.ID)
	callPayload := map[string]any{
		"node_id":   node.ID,
		"tool_name": call.Name,
	}
	if approved {
		callPayload["approval_id"] = approvalID
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_call", domain.EventActorTool, call.Name, callPayload); err != nil {
		return outcome, err
	}
	finish := func(invocationID, errText string) (agents.ToolCallOutcome, error) {
		aid := approvalID
		if outcome.ApprovalID != "" {
			aid = outcome.ApprovalID
		}
		if err := e.appendInternalToolResult(ctx, run.ID, node.ID, call.Name, outcome.Status, invocationID, aid, errText); err != nil {
			return outcome, err
		}
		return outcome, nil
	}
	deny := func(msg string) (agents.ToolCallOutcome, error) {
		msg = inteltools.RedactText(msg)
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = msg
		return finish("", msg)
	}
	fail := func(msg string) (agents.ToolCallOutcome, error) {
		msg = inteltools.RedactText(msg)
		outcome.Status = agents.ToolStatusFailed
		outcome.Error = msg
		outcome.Output = internalErrorOutput(call.Name, msg)
		return finish("", msg)
	}

	if !internalToolAllowsRole(spec.Roles, node.AgentRole) {
		outcome.SanitizedArguments = e.safeInternalHistoryArgs(ctx, run, call)
		return deny(fmt.Sprintf("tool %q is not allowed for role %q", call.Name, node.AgentRole))
	}
	canonicalArgs, verr := internalToolValidateArgsContext(toolCtx, spec, json.RawMessage(call.Arguments))
	if verr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid arguments for %s: %v", call.Name, verr))
	}
	eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		return outcome, fmt.Errorf("engine: load engagement for internal tool call: %w", err)
	}
	pol, err := e.loadPolicy(ctx, eng.ID)
	if err != nil {
		return outcome, err
	}
	scopeRules, err := e.Store.ListScopeRules(ctx, eng.ID)
	if err != nil {
		return outcome, fmt.Errorf("engine: load scope rules for internal tool call: %w", err)
	}
	canonicalArgs, serr := internalToolSanitizeArgsContext(toolCtx, spec, canonicalArgs, *eng, scopeRules, nil)
	if serr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid arguments for %s: %v", call.Name, serr))
	}
	// Re-validate the sanitized canonical args so any call that can be
	// approved also passes re-validation on resume (secrets can expand up to
	// maxLength constraints). Raw input was already validated above.
	if validatedArgs, verr := internalToolValidateArgsContext(toolCtx, spec, canonicalArgs); verr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid arguments for %s after sanitization: %v", call.Name, verr))
	} else {
		canonicalArgs = validatedArgs
	}
	outcome.SanitizedArguments = string(canonicalArgs)
	meta, merr := internalToolPolicyMetaContext(toolCtx, spec, canonicalArgs)
	if merr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid tool policy metadata for %s: %v", call.Name, merr))
	}
	now := e.now()
	decision := policy.Evaluate(*eng, pol, meta, now)
	switch decision.Kind {
	case policy.DecisionDeny:
		return deny(decision.Reason)
	case policy.DecisionAllow, policy.DecisionRequireApproval:
	default:
		return deny(fmt.Sprintf("unknown policy decision %q", decision.Kind))
	}

	if approved {
		inv, denial, aerr := e.claimInternalApprovedInvocation(toolCtx, run, node, spec, meta, call.Name, string(canonicalArgs), approvalID, now)
		if aerr != nil {
			return outcome, aerr
		}
		if denial != "" {
			return deny(denial)
		}
		return e.runInternalToolExecution(toolCtx, run, node, spec, call.Name, string(canonicalArgs), inv, approvalID, &outcome, finish)
	}

	if decision.Kind == policy.DecisionRequireApproval {
		hash, herr := computeInternalApprovalHashContext(toolCtx, spec, run.EngagementID, call.Name, canonicalArgs, meta)
		if herr != nil {
			return fail(fmt.Sprintf("approval hash for %s failed: %v", call.Name, herr))
		}
		invID := uuid.NewString()
		newApprovalID := uuid.NewString()
		proposedJSON, merr := internalToolProposedActionJSON(toolCtx, spec, call.Name, canonicalArgs, meta)
		if merr != nil {
			return fail(fmt.Sprintf("approval preview for %s failed: %v", call.Name, merr))
		}
		inv := domain.ToolInvocation{
			ID:                    invID,
			RunID:                 run.ID,
			NodeID:                node.ID,
			ToolName:              call.Name,
			ArgsJSON:              string(canonicalArgs),
			NormalizedArgvJSON:    "[]",
			Status:                domain.InvocationNeedsApproval,
			Risk:                  meta.Risk,
			ScopeCheckJSON:        `{"allowed":true,"reason":"internal tool handled in control plane; sandbox scope rules not applied"}`,
			ApprovalID:            newApprovalID,
			RateLimitSnapshotJSON: "{}",
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
			return outcome, fmt.Errorf("engine: create internal tool invocation: %w", err)
		}
		approval := domain.Approval{
			ID:                 newApprovalID,
			RunID:              run.ID,
			NodeID:             node.ID,
			ToolInvocationID:   invID,
			Description:        fmt.Sprintf("%s tool %s: %s", meta.Risk, spec.Name, spec.Description),
			Risk:               meta.Risk,
			ProposedActionJSON: string(proposedJSON),
			InvocationHash:     hash,
			Status:             domain.ApprovalPending,
			RequestedAt:        now,
			ExpiresAt:          now.Add(toolexec.ApprovalTTL),
		}
		if err := e.Store.CreateApproval(ctx, approval); err != nil {
			inv.Status = domain.InvocationFailed
			inv.UpdatedAt = e.now()
			_ = e.Store.UpdateToolInvocation(ctx, inv)
			return outcome, fmt.Errorf("engine: create internal tool approval: %w", err)
		}
		outcome.Status = agents.ToolStatusNeedsApproval
		outcome.ApprovalID = newApprovalID
		return finish(invID, "")
	}

	inv := domain.ToolInvocation{
		ID:                    uuid.NewString(),
		RunID:                 run.ID,
		NodeID:                node.ID,
		ToolName:              call.Name,
		ArgsJSON:              string(canonicalArgs),
		NormalizedArgvJSON:    "[]",
		Status:                domain.InvocationApproved,
		Risk:                  meta.Risk,
		ScopeCheckJSON:        `{"allowed":true,"reason":"internal tool handled in control plane; sandbox scope rules not applied"}`,
		RateLimitSnapshotJSON: "{}",
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
		return outcome, fmt.Errorf("engine: create internal tool invocation: %w", err)
	}
	return e.runInternalToolExecution(ctx, run, node, spec, call.Name, string(canonicalArgs), inv, approvalID, &outcome, finish)
}

func (e *Engine) claimInternalApprovedInvocation(ctx context.Context, run *domain.Run, node *domain.Node, spec InternalToolSpec, meta policy.ToolMeta, toolName, canonicalArgs, approvalID string, now time.Time) (domain.ToolInvocation, string, error) {
	var zero domain.ToolInvocation
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		return zero, "approval id is required for an approved internal tool call", nil
	}
	approval, err := e.Store.GetApproval(ctx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, fmt.Sprintf("approval %q not found", approvalID), nil
	}
	if err != nil {
		return zero, "", fmt.Errorf("engine: load approval: %w", err)
	}
	if approval.Status != domain.ApprovalApproved {
		if approval.Status == domain.ApprovalExpired {
			return zero, fmt.Sprintf("approval %q expired", approvalID), nil
		}
		return zero, fmt.Sprintf("approval %q is %s", approvalID, approval.Status), nil
	}
	if approval.RunID != run.ID {
		return zero, fmt.Sprintf("approval %q belongs to run %q", approvalID, approval.RunID), nil
	}
	if approval.NodeID != node.ID {
		return zero, fmt.Sprintf("approval %q belongs to node %q", approvalID, approval.NodeID), nil
	}
	expectedHash, hashErr := computeInternalApprovalHashContext(ctx, spec, run.EngagementID, toolName, json.RawMessage(canonicalArgs), meta)
	if hashErr != nil {
		return zero, fmt.Sprintf("approval %q hash validation failed", approvalID), nil
	}
	if approval.InvocationHash != expectedHash {
		return zero, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
	}
	if !now.Before(approval.ExpiresAt) {
		return zero, fmt.Sprintf("approval %q expired", approvalID), nil
	}
	if strings.TrimSpace(approval.ToolInvocationID) == "" {
		return zero, fmt.Sprintf("approval %q has no linked invocation", approvalID), nil
	}
	invPtr, err := e.Store.GetToolInvocation(ctx, approval.ToolInvocationID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, fmt.Sprintf("approval %q linked invocation not found", approvalID), nil
	}
	if err != nil {
		return zero, "", fmt.Errorf("engine: load linked invocation: %w", err)
	}
	inv := *invPtr
	if inv.RunID != run.ID || inv.NodeID != node.ID {
		return zero, "linked invocation does not belong to this run/node", nil
	}
	if inv.ToolName != toolName {
		return zero, "linked invocation tool does not match approval", nil
	}
	if inv.ApprovalID != "" && inv.ApprovalID != approval.ID {
		return zero, "linked invocation is linked to another approval", nil
	}
	if inv.Status != domain.InvocationNeedsApproval {
		return zero, fmt.Sprintf("approval %q was already used or invocation is %s", approvalID, inv.Status), nil
	}
	claimed, err := e.Store.ClaimToolInvocation(ctx, inv.ID, domain.InvocationNeedsApproval, domain.InvocationApproved, now)
	if err != nil {
		return zero, "", fmt.Errorf("engine: claim internal invocation approved: %w", err)
	}
	if !claimed {
		return zero, fmt.Sprintf("approval %q invocation was already claimed", approvalID), nil
	}
	inv.Status = domain.InvocationApproved
	inv.UpdatedAt = now
	return inv, "", nil
}

func (e *Engine) runInternalToolExecution(
	ctx context.Context,
	run *domain.Run,
	node *domain.Node,
	spec InternalToolSpec,
	toolName, canonicalArgs string,
	inv domain.ToolInvocation,
	approvalID string,
	outcome *agents.ToolCallOutcome,
	finish func(invocationID, errText string) (agents.ToolCallOutcome, error),
) (agents.ToolCallOutcome, error) {
	started := e.now()
	inv.Status = domain.InvocationRunning
	inv.UpdatedAt = started
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return *outcome, fmt.Errorf("engine: mark internal tool invocation running: %w", err)
	}
	res, execErr := e.executeRegisteredInternalTool(ctx, spec, InternalToolRequest{
		EngagementID:  run.EngagementID,
		RunID:         run.ID,
		NodeID:        node.ID,
		ToolName:      toolName,
		CanonicalArgs: canonicalArgs,
		ApprovalID:    approvalID,
	})
	output := res.Output
	artifactIDs := res.ArtifactIDs
	ended := e.now()
	inv.UpdatedAt = ended
	if d := ended.Sub(started); d > 0 {
		inv.DurationMS = int(d / time.Millisecond)
	}
	if execErr != nil {
		msg := inteltools.RedactText(execErr.Error())
		if strings.TrimSpace(msg) == "" {
			msg = "internal tool failed"
		}
		inv.Status = domain.InvocationFailed
		if uerr := e.Store.UpdateToolInvocation(ctx, inv); uerr != nil {
			return *outcome, fmt.Errorf("engine: update failed internal tool invocation: %w", uerr)
		}
		outcome.Status = agents.ToolStatusFailed
		outcome.Error = msg
		outcome.Output = internalErrorOutput(toolName, msg)
		return finish(inv.ID, msg)
	}
	inv.Status = domain.InvocationDone
	if len(artifactIDs) > 0 {
		inv.StdoutArtifactID = artifactIDs[0]
	}
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return *outcome, fmt.Errorf("engine: update internal tool invocation: %w", err)
	}
	outcome.Status = agents.ToolStatusDone
	outcome.Output = inteltools.RedactAndCap(output, maxInternalToolOutputBytes)
	outcome.ArtifactIDs = append([]string(nil), artifactIDs...)
	if err := e.appendObservedTechFromInternalTool(ctx, run.ID, node.ID, toolName, canonicalArgs); err != nil {
		return *outcome, err
	}
	return finish(inv.ID, "")
}

func (e *Engine) executeToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, nonce, approvalID string) (agents.ToolCallOutcome, error) {
	_ = nonce
	var outcome agents.ToolCallOutcome
	if err := e.guardBoundary(ctx, run.ID); err != nil {
		return outcome, err
	}
	if e.isInternalTool(call.Name) {
		return e.executeInternalToolCall(ctx, run, node, call, nonce, approvalID, false)
	}
	if e.Tools == nil {
		return outcome, errors.New("engine: tool runner is not configured")
	}
	req, err := e.loadToolContext(ctx, run, node, call, approvalID)
	if err != nil {
		return outcome, err
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_call", domain.EventActorTool, call.Name, map[string]any{
		"node_id":   node.ID,
		"tool_name": call.Name,
	}); err != nil {
		return outcome, err
	}
	res, execErr := e.Tools.Execute(ctx, req)
	if execErr != nil {
		var apprErr *toolexec.ApprovalRequiredError
		switch {
		case errors.As(execErr, &apprErr):
			outcome.Status = agents.ToolStatusNeedsApproval
			outcome.ApprovalID = apprErr.ApprovalID
		case errors.Is(execErr, toolexec.ErrDenied), errors.Is(execErr, toolexec.ErrScopeDenied):
			outcome.Status = agents.ToolStatusDenied
			outcome.Error = execErr.Error()
		case errors.Is(execErr, toolexec.ErrApprovalInvalid):
			outcome.Status = agents.ToolStatusDenied
			outcome.Error = execErr.Error()
		default:
			outcome.Status = agents.ToolStatusFailed
			outcome.Error = execErr.Error()
			outcome.Output = res.Output
		}
	} else {
		if res.Invocation.Status == "" || res.Invocation.Status == domain.InvocationDone {
			outcome.Status = agents.ToolStatusDone
		} else {
			outcome.Status = agents.ToolStatusFailed
			if res.Output == "" {
				outcome.Error = fmt.Sprintf("tool invocation status %s", res.Invocation.Status)
			}
		}
		outcome.Output = res.Output
		for _, art := range res.Artifacts {
			if art.ID != "" {
				outcome.ArtifactIDs = append(outcome.ArtifactIDs, art.ID)
			}
		}
	}
	payload := map[string]any{
		"node_id":       node.ID,
		"tool_name":     call.Name,
		"status":        outcome.Status,
		"invocation_id": res.Invocation.ID,
		"approval_id":   outcome.ApprovalID,
	}
	if execErr != nil {
		payload["error"] = truncateRunes(execErr.Error(), maxEventTextRunes)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, call.Name, payload); err != nil {
		return outcome, err
	}
	return outcome, nil
}

func (e *Engine) executeApprovedToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID string) (agents.ToolCallOutcome, error) {
	var outcome agents.ToolCallOutcome
	if err := e.guardBoundary(ctx, run.ID); err != nil {
		return outcome, err
	}
	if e.isInternalTool(call.Name) {
		return e.executeInternalToolCall(ctx, run, node, call, "", approvalID, true)
	}
	if e.Tools == nil {
		return outcome, errors.New("engine: tool runner is not configured")
	}
	req, err := e.loadToolContext(ctx, run, node, call, approvalID)
	if err != nil {
		return outcome, err
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_call", domain.EventActorTool, call.Name, map[string]any{
		"node_id":     node.ID,
		"tool_name":   call.Name,
		"approval_id": approvalID,
	}); err != nil {
		return outcome, err
	}
	res, execErr := e.Tools.Execute(ctx, req)
	if execErr != nil {
		var apprErr *toolexec.ApprovalRequiredError
		switch {
		case errors.As(execErr, &apprErr):
			return outcome, fmt.Errorf("engine: approved tool %q unexpectedly requires approval again: %w", call.Name, execErr)
		case errors.Is(execErr, toolexec.ErrApprovalInvalid):
			return outcome, fmt.Errorf("engine: approval %q is invalid: %w", approvalID, execErr)
		case errors.Is(execErr, toolexec.ErrDenied), errors.Is(execErr, toolexec.ErrScopeDenied):
			outcome.Status = agents.ToolStatusDenied
			outcome.Error = execErr.Error()
		default:
			outcome.Status = agents.ToolStatusFailed
			outcome.Error = execErr.Error()
			outcome.Output = res.Output
		}
	} else {
		if res.Invocation.Status == "" || res.Invocation.Status == domain.InvocationDone {
			outcome.Status = agents.ToolStatusDone
		} else {
			outcome.Status = agents.ToolStatusFailed
			if res.Output == "" {
				outcome.Error = fmt.Sprintf("tool invocation status %s", res.Invocation.Status)
			}
		}
		outcome.Output = res.Output
		for _, art := range res.Artifacts {
			if art.ID != "" {
				outcome.ArtifactIDs = append(outcome.ArtifactIDs, art.ID)
			}
		}
	}
	payload := map[string]any{
		"node_id":       node.ID,
		"tool_name":     call.Name,
		"status":        outcome.Status,
		"invocation_id": res.Invocation.ID,
		"approval_id":   approvalID,
	}
	if execErr != nil {
		payload["error"] = truncateRunes(execErr.Error(), maxEventTextRunes)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, call.Name, payload); err != nil {
		return outcome, err
	}
	return outcome, nil
}

// toolResultMessageFromOutcome mirrors the agents worker tool_result message
// format so persisted manual results are indistinguishable from live ones.
func toolResultMessageFromOutcome(call providers.ToolCall, outcome agents.ToolCallOutcome, nonce string) providers.Message {
	var content string
	isError := false
	switch outcome.Status {
	case agents.ToolStatusDenied:
		msg := outcome.Error
		if strings.TrimSpace(msg) == "" {
			msg = "tool call denied by policy or operator"
		}
		content = agents.WrapUntrusted(nonce, "tool_result", msg)
		isError = true
	case agents.ToolStatusFailed:
		msg := outcome.Error
		if strings.TrimSpace(msg) == "" {
			msg = "tool call failed"
		}
		if strings.TrimSpace(outcome.Output) != "" {
			msg += "\n" + outcome.Output
		}
		content = agents.WrapUntrusted(nonce, "tool_result", msg)
		isError = true
	default:
		content = outcome.Output
		if outcome.Error != "" {
			if content != "" {
				content = "error: " + outcome.Error + "\n" + content
			} else {
				content = "error: " + outcome.Error
			}
		}
		if len(outcome.ArtifactIDs) > 0 {
			content += "\n[artifact_ids: " + strings.Join(outcome.ArtifactIDs, ", ") + "]"
		}
		content = agents.WrapUntrusted(nonce, "tool_result", content)
		isError = outcome.Error != ""
	}
	return providers.Message{Role: providers.RoleTool, Content: []providers.ContentPart{{
		Type:       "tool_result",
		ToolCallID: call.ID,
		ToolName:   call.Name,
		Output:     content,
		IsError:    isError,
	}}}
}

func nextDanglingToolCall(messages []providers.Message) (providers.ToolCall, bool) {
	resolved := map[string]bool{}
	for _, m := range messages {
		for _, p := range m.Content {
			if p.Type == "tool_result" {
				resolved[p.ToolCallID] = true
			}
		}
	}
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != providers.RoleAssistant {
			continue
		}
		hasCall := false
		for _, p := range m.Content {
			if p.Type != "tool_call" {
				continue
			}
			hasCall = true
			if !resolved[p.ToolCallID] {
				return providers.ToolCall{ID: p.ToolCallID, Name: p.ToolName, Arguments: p.Arguments}, true
			}
		}
		if hasCall {
			return providers.ToolCall{}, false
		}
	}
	return providers.ToolCall{}, false
}

func (e *Engine) saveAwaitingApproval(ctx context.Context, engagementID string, node *domain.Node, call providers.ToolCall, approvalID, nonce string) error {
	args := call.Arguments
	if isInternalToolName(call.Name) {
		sanitized, err := e.sanitizeInternalCallArgs(ctx, engagementID, call.Name, call.Arguments)
		if err != nil {
			return fmt.Errorf("engine: sanitize internal tool args for awaiting approval: %w", err)
		}
		args = sanitized
	}
	st := workerNodeState{
		Phase:      "awaiting_approval",
		ApprovalID: approvalID,
		ToolCall: &workerStateToolCall{
			ID:        call.ID,
			Name:      call.Name,
			Arguments: args,
		},
		Nonce: nonce,
	}
	b, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("engine: encode awaiting approval state: %w", err)
	}
	node.Status = domain.NodeWaitingApproval
	node.OutputJSON = string(b)
	node.UpdatedAt = e.now()
	if err := e.Store.UpdateNode(ctx, *node); err != nil {
		return fmt.Errorf("engine: persist awaiting approval node: %w", err)
	}
	return nil
}

// pauseForApprovalLocked pauses the run for an approval request with the
// caller holding stateMu. It reports whether this call transitioned the run
// to stopped (so cleanupPhase3Run can run after stateMu is released).
func (e *Engine) pauseForApprovalLocked(ctx context.Context, run *domain.Run, nodeID, approvalID, toolName string) (bool, error) {
	fresh, err := e.reloadRun(ctx, run)
	if err != nil {
		return false, err
	}
	run = fresh
	if run.Status == domain.RunStopped {
		return false, errStopped
	}
	if run.StopRequested {
		stoppedNow, err := e.markStoppedLocked(ctx, run)
		if err != nil {
			return false, err
		}
		return stoppedNow, errStopped
	}
	if run.Status == domain.RunCompleted || run.Status == domain.RunFailed {
		return false, fmt.Errorf("engine: run %s is %s and cannot pause for approval", run.ID, run.Status)
	}
	if err := e.resetRunningNodes(ctx, run.ID, domain.NodeReady); err != nil {
		return false, err
	}
	if run.Status != domain.RunPaused {
		run.Status = domain.RunPaused
		if err := e.Store.UpdateRun(ctx, *run); err != nil {
			return false, fmt.Errorf("engine: update run paused for approval: %w", err)
		}
	}
	if err := e.appendEvent(ctx, &run.ID, nodeID, "approval_requested", domain.EventActorSystem, "", map[string]any{
		"node_id":     nodeID,
		"approval_id": approvalID,
		"tool_name":   toolName,
	}); err != nil {
		return false, err
	}
	if err := e.saveCheckpointLocked(ctx, run, "awaiting_approval", map[string]any{
		"node_id":              nodeID,
		"approval_id":          approvalID,
		"pending_approval_id":  approvalID,
		"pending_approval_ids": []string{approvalID},
	}); err != nil {
		return false, err
	}
	if err := e.appendEvent(ctx, &run.ID, nodeID, "run_paused", domain.EventActorSystem, "", map[string]any{
		"run_id":      run.ID,
		"reason":      "approval_required",
		"node_id":     nodeID,
		"approval_id": approvalID,
	}); err != nil {
		return false, err
	}
	return false, errPaused
}

func (e *Engine) pauseForApproval(ctx context.Context, run *domain.Run, nodeID, approvalID, toolName string) error {
	if isParallelNodeContext(ctx) {
		// Parallel node goroutines must not mutate run state while sibling
		// nodes may still be executing. The scheduler drains siblings first and
		// then applies pauseForApprovalLocked under stateMu.
		return &parallelApprovalPause{nodeID: nodeID, approvalID: approvalID, toolName: toolName}
	}
	var stoppedNow bool
	var err error
	func() {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		stoppedNow, err = e.pauseForApprovalLocked(ctx, run, nodeID, approvalID, toolName)
	}()
	if err != nil && !stoppedNow {
		return err
	}
	if stoppedNow {
		if cerr := e.cleanupPhase3Run(ctx, run.ID, "run_stopped"); cerr != nil {
			return cerr
		}
	}
	return err
}

// executeWorkerNode runs one worker agent node from durable state, including
// approval resume, dangling tool-call resolution, tool callback execution and
// AgentReport -> case item persistence.
func (e *Engine) executeWorkerNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if !agents.ValidWorkerRole(node.AgentRole) {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: invalid worker role %q", node.AgentRole))
	}
	if err := e.guardBoundary(ctx, run.ID); err != nil {
		return err
	}
	var state workerNodeState
	if trimmed := strings.TrimSpace(node.OutputJSON); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &state); err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: decode node state: %w", err))
		}
	}
	awaiting := node.Status == domain.NodeWaitingApproval || state.Phase == "awaiting_approval"

	thread, err := e.Store.GetOrCreateAgentThread(ctx, run.ID, node.ID)
	if err != nil {
		return fmt.Errorf("engine: get agent thread: %w", err)
	}
	rawMessages, err := e.Store.ListAgentMessages(ctx, thread.ID)
	if err != nil {
		return fmt.Errorf("engine: list agent messages: %w", err)
	}
	messages := make([]providers.Message, 0, len(rawMessages))
	var lastMsgTime time.Time
	for _, m := range rawMessages {
		var pm providers.Message
		if err := json.Unmarshal([]byte(m.ContentJSON), &pm); err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: decode agent message %s: %w", m.ID, err))
		}
		if pm.Role == "" {
			pm.Role = providers.Role(m.Role)
		}
		messages = append(messages, pm)
		if m.CreatedAt.After(lastMsgTime) {
			lastMsgTime = m.CreatedAt
		}
	}
	nonce := e.newNonce()
	if awaiting && strings.TrimSpace(state.Nonce) != "" {
		nonce = state.Nonce
	}

	appendPersisted := func(mctx context.Context, msg providers.Message) error {
		msg = e.sanitizeInternalToolCallMessage(mctx, run, msg)
		b, err := json.Marshal(msg)
		if err != nil {
			return fmt.Errorf("engine: encode agent message: %w", err)
		}
		ts := e.now()
		if !lastMsgTime.IsZero() && !ts.After(lastMsgTime) {
			ts = lastMsgTime.Add(time.Nanosecond)
		}
		am := domain.AgentMessage{
			ID:          uuid.NewString(),
			ThreadID:    thread.ID,
			Role:        string(msg.Role),
			ContentJSON: string(b),
			CreatedAt:   ts,
		}
		if err := e.Store.AppendAgentMessage(mctx, am); err != nil {
			return fmt.Errorf("engine: persist agent message: %w", err)
		}
		lastMsgTime = ts
		messages = append(messages, msg)
		return nil
	}

	startAttempt := func() error {
		node.Status = domain.NodeRunning
		node.Attempts++
		node.UpdatedAt = e.now()
		if err := e.Store.UpdateNode(ctx, *node); err != nil {
			return fmt.Errorf("engine: update node running: %w", err)
		}
		return e.appendEvent(ctx, &run.ID, node.ID, "node_started", domain.EventActorSystem, "", map[string]any{
			"node_id":    node.ID,
			"type":       string(node.Type),
			"agent_role": node.AgentRole,
			"title":      node.Title,
		})
	}

	if awaiting {
		if strings.TrimSpace(state.ApprovalID) == "" || state.ToolCall == nil {
			return e.failNode(ctx, run, node.ID, errors.New("engine: awaiting-approval node is missing approval state"))
		}
		approval, err := e.Store.GetApproval(ctx, state.ApprovalID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: approval %q not found", state.ApprovalID))
			}
			return fmt.Errorf("engine: load approval: %w", err)
		}
		call := providers.ToolCall{ID: state.ToolCall.ID, Name: state.ToolCall.Name, Arguments: state.ToolCall.Arguments}
		switch approval.Status {
		case domain.ApprovalPending:
			if node.Status != domain.NodeWaitingApproval {
				node.Status = domain.NodeWaitingApproval
				node.UpdatedAt = e.now()
				if err := e.Store.UpdateNode(ctx, *node); err != nil {
					return fmt.Errorf("engine: restore waiting approval node: %w", err)
				}
			}
			if isParallelNodeContext(ctx) {
				return &parallelPauseSignal{reason: "approval_pending"}
			}
			if err := e.markPaused(ctx, run, "approval_pending"); err != nil {
				return err
			}
			return errPaused
		case domain.ApprovalApproved:
			if err := startAttempt(); err != nil {
				return err
			}
			outcome, err := e.executeApprovedToolCall(ctx, run, node, call, approval.ID)
			if err != nil {
				if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return e.failNode(ctx, run, node.ID, err)
			}
			if err := appendPersisted(ctx, toolResultMessageFromOutcome(call, outcome, nonce)); err != nil {
				return err
			}
			node.OutputJSON = "{}"
			node.UpdatedAt = e.now()
			if err := e.Store.UpdateNode(ctx, *node); err != nil {
				return fmt.Errorf("engine: clear awaiting approval state: %w", err)
			}
			state = workerNodeState{}
			awaiting = false
		case domain.ApprovalDenied, domain.ApprovalExpired:
			if err := startAttempt(); err != nil {
				return err
			}
			reason := strings.TrimSpace(approval.Reason)
			if reason == "" {
				if approval.Status == domain.ApprovalExpired {
					reason = "approval expired"
				} else {
					reason = "approval denied by operator"
				}
			}
			msg := providers.Message{Role: providers.RoleTool, Content: []providers.ContentPart{{
				Type:       "tool_result",
				ToolCallID: call.ID,
				ToolName:   call.Name,
				Output:     agents.WrapUntrusted(nonce, "tool_denied", reason),
				IsError:    true,
			}}}
			if err := appendPersisted(ctx, msg); err != nil {
				return err
			}
			node.OutputJSON = "{}"
			node.UpdatedAt = e.now()
			if err := e.Store.UpdateNode(ctx, *node); err != nil {
				return fmt.Errorf("engine: clear awaiting approval state: %w", err)
			}
			state = workerNodeState{}
			awaiting = false
		default:
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: approval %q has unsupported status %q", approval.ID, approval.Status))
		}
	} else {
		if err := startAttempt(); err != nil {
			return err
		}
	}

	// Resolve tool calls left dangling by a prior pause/approval interruption.
	for {
		call, ok := nextDanglingToolCall(messages)
		if !ok {
			break
		}
		outcome, err := e.executeToolCall(ctx, run, node, call, nonce, "")
		if err != nil {
			if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return e.failNode(ctx, run, node.ID, err)
		}
		if outcome.Status == agents.ToolStatusNeedsApproval {
			if strings.TrimSpace(outcome.ApprovalID) == "" {
				return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: tool %q requires approval but no approval id was returned", call.Name))
			}
			if err := e.saveAwaitingApproval(ctx, run.EngagementID, node, call, outcome.ApprovalID, nonce); err != nil {
				return err
			}
			return e.pauseForApproval(ctx, run, node.ID, outcome.ApprovalID, call.Name)
		}
		if err := appendPersisted(ctx, toolResultMessageFromOutcome(call, outcome, nonce)); err != nil {
			return err
		}
	}

	if e.Router == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: router is not configured"))
	}
	if e.Agents == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: agents are not configured"))
	}
	route, err := e.Router.Route(ctx, *run, node.AgentRole)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	var input workerNodeInput
	if trimmed := strings.TrimSpace(node.InputJSON); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &input); err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: decode node input: %w", err))
		}
	}
	instructions := strings.TrimSpace(input.Instructions)
	if instructions == "" {
		instructions = node.Title
	}
	caseItems, err := e.Store.ListCaseItemsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: list case items: %w", err)
	}
	caseJSON, err := json.Marshal(caseItems)
	if err != nil {
		return fmt.Errorf("engine: encode case digest: %w", err)
	}
	var initial []providers.Message
	if len(messages) > 0 {
		initial = messages
	}
	req := agents.WorkerRequest{
		Call: agents.CallContext{
			Profile:   route.Profile,
			Creds:     route.Creds,
			RunID:     run.ID,
			NodeID:    node.ID,
			AgentRole: node.AgentRole,
			Model:     route.Model,
		},
		RunID:           run.ID,
		NodeID:          node.ID,
		Role:            node.AgentRole,
		Goal:            run.Goal,
		Instructions:    instructions,
		SuccessCriteria: strings.TrimSpace(input.SuccessCriteria),
		CaseDigest:      string(caseJSON),
		UntrustedDigest: "",
		ToolSpecs:       toolSpecsForRole(node.AgentRole),
		Nonce:           nonce,
		InitialMessages: initial,
		MaxIterations:   8,
		ExecuteTool: func(callCtx context.Context, call providers.ToolCall) (agents.ToolCallOutcome, error) {
			return e.executeToolCall(callCtx, run, node, call, nonce, "")
		},
		SanitizeToolCallArguments: func(callCtx context.Context, call providers.ToolCall) (string, error) {
			return e.safeInternalHistoryArgs(callCtx, run, call), nil
		},
		OnMessage: func(mctx context.Context, msg providers.Message) error {
			return appendPersisted(mctx, msg)
		},
	}
	set := e.agentSet(run)
	res, err := set.RunWorker(ctx, req)
	if err != nil {
		var pending *agents.ToolApprovalPendingError
		if errors.As(err, &pending) {
			if strings.TrimSpace(pending.ApprovalID) == "" {
				return e.failNode(ctx, run, node.ID, errors.New("engine: tool approval pending without approval id"))
			}
			if serr := e.saveAwaitingApproval(ctx, run.EngagementID, node, pending.ToolCall, pending.ApprovalID, nonce); serr != nil {
				return serr
			}
			return e.pauseForApproval(ctx, run, node.ID, pending.ApprovalID, pending.ToolCall.Name)
		}
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}

	report := res.Report
	outputJSON, err := json.Marshal(report)
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("encode agent report output: %w", err))
	}
	now := e.now()
	items, err := e.caseItemsFromReport(ctx, run.ID, node, report)
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("build case items: %w", err))
	}
	node.Status = domain.NodeDone
	node.OutputJSON = string(outputJSON)
	node.UpdatedAt = now
	if err := e.Store.CompleteAgentNode(ctx, node.ID, string(outputJSON), items, now); err != nil {
		return fmt.Errorf("engine: complete worker node transactionally: %w", err)
	}
	nodeDonePayload := map[string]any{
		"node_id":      node.ID,
		"role":         node.AgentRole,
		"title":        node.Title,
		"summary":      truncateRunes(report.Summary, maxEventTextRunes),
		"observations": len(report.Observations),
		"hypotheses":   len(report.Hypotheses),
		"findings":     len(report.Findings),
	}
	if observedTech := sanitizeObservedTech(agentObservedTechSpecs(report.ObservedTech)); len(observedTech) > 0 {
		nodeDonePayload["observed_tech"] = observedTech
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_done", domain.EventActorSystem, "", nodeDonePayload); err != nil {
		return err
	}
	return e.saveCheckpoint(ctx, run, "node_done", map[string]any{"node_id": node.ID})
}

func (e *Engine) caseItemsFromReport(ctx context.Context, runID string, node *domain.Node, report agents.AgentReport) ([]domain.CaseItem, error) {
	existing, err := e.Store.ListCaseItemsByRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	var lastTime time.Time
	for _, it := range existing {
		if it.CreatedAt.After(lastTime) {
			lastTime = it.CreatedAt
		}
	}
	nextTime := func() time.Time {
		ts := e.now()
		if !lastTime.IsZero() && !ts.After(lastTime) {
			ts = lastTime.Add(time.Nanosecond)
		}
		lastTime = ts
		return ts
	}
	artifactsJSON := "[]"
	if len(report.Artifacts) > 0 {
		b, err := json.Marshal(report.Artifacts)
		if err != nil {
			return nil, err
		}
		artifactsJSON = string(b)
	}
	items := []domain.CaseItem{}
	makeItem := func(kind domain.CaseKind, title, contentJSON string) domain.CaseItem {
		ts := nextTime()
		return domain.CaseItem{
			ID:               uuid.NewString(),
			RunID:            runID,
			Kind:             kind,
			Trust:            domain.CaseTrustDerived,
			Status:           domain.CaseStatusOpen,
			Title:            title,
			ContentJSON:      contentJSON,
			ProvenanceAgent:  node.AgentRole,
			ProvenanceNode:   node.ID,
			ProvenanceSource: "agent_report",
			ArtifactRefsJSON: artifactsJSON,
			CreatedAt:        ts,
			UpdatedAt:        ts,
		}
	}
	for _, obs := range report.Observations {
		obs = strings.TrimSpace(obs)
		if obs == "" {
			continue
		}
		content, err := json.Marshal(map[string]any{"text": obs, "role": node.AgentRole, "node_id": node.ID})
		if err != nil {
			return nil, err
		}
		items = append(items, makeItem(domain.CaseObservation, truncateRunes(obs, 120), string(content)))
	}
	for _, hyp := range report.Hypotheses {
		hyp = strings.TrimSpace(hyp)
		if hyp == "" {
			continue
		}
		content, err := json.Marshal(map[string]any{"text": hyp, "role": node.AgentRole, "node_id": node.ID})
		if err != nil {
			return nil, err
		}
		items = append(items, makeItem(domain.CaseHypothesis, truncateRunes(hyp, 120), string(content)))
	}
	for _, finding := range report.Findings {
		title := strings.TrimSpace(finding.Title)
		if title == "" {
			title = "Finding"
		}
		content, err := json.Marshal(finding)
		if err != nil {
			return nil, err
		}
		items = append(items, makeItem(domain.CaseFinding, truncateRunes(title, 120), string(content)))
	}
	if observedTech := sanitizeObservedTech(agentObservedTechSpecs(report.ObservedTech)); len(observedTech) > 0 {
		content, err := json.Marshal(map[string]any{
			"text":          "structured observed technologies",
			"role":          node.AgentRole,
			"node_id":       node.ID,
			"observed_tech": observedTech,
		})
		if err != nil {
			return nil, err
		}
		items = append(items, makeItem(domain.CaseObservation, "Observed technologies", string(content)))
	}
	return items, nil
}

func agentObservedTechSpecs(in []agents.AgentObservedTech) []intel.TechSpec {
	out := make([]intel.TechSpec, 0, len(in))
	for _, ot := range in {
		out = append(out, intel.TechSpec{Name: ot.Name, Vendor: ot.Vendor, Version: ot.Version})
	}
	return out
}
