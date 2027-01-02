package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/approvalhash"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/researchtools"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/toolexec"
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
	// PlaybookNode marks a node created from a compiled playbook plan. It makes
	// AllowedTools authoritative even when the list is empty (verifier nodes).
	PlaybookNode        bool              `json:"playbook_node,omitempty"`
	AllowedTools        []string          `json:"allowed_tools_json,omitempty"`
	PlaybookContext     map[string]string `json:"playbook_context_json,omitempty"`
	PlaybookID          string            `json:"playbook_id,omitempty"`
	PlaybookRunID       string            `json:"playbook_run_id,omitempty"`
	PlaybookName        string            `json:"playbook_name,omitempty"`
	PlaybookVersion     string            `json:"playbook_version,omitempty"`
	PlaybookLicense     string            `json:"playbook_license,omitempty"`
	PlaybookLicenseNote string            `json:"playbook_license_note,omitempty"`
}

type workerStateToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type workerNodeState struct {
	Phase      string `json:"phase,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
	// ApprovalHash is the canonical/single-use approval binding saved with the
	// awaiting-approval node state. HashCanonical marks hashes computed/filled
	// by the engine that must be re-verified on resume. ApprovalEventPending
	// marks parallel waiting nodes whose approval_requested event/checkpoint is
	// emitted by the scheduler at pause/drain time.
	ApprovalHash         string               `json:"approval_hash,omitempty"`
	HashCanonical        bool                 `json:"hash_canonical,omitempty"`
	ApprovalEventPending bool                 `json:"approval_event_pending,omitempty"`
	ToolCall             *workerStateToolCall `json:"tool_call,omitempty"`
	Nonce                string               `json:"nonce,omitempty"`
}

// manifestToolAllowsRole enforces a sandbox manifest's allowed_roles at
// worker dispatch time so a hallucinated or injected tool call from a role
// that was never offered the tool (planner/reporter/supervisor or the wrong
// worker role) is denied before any approval, policy or sandbox work. Unknown
// tool names return true here so the executor/registry keeps its own
// fail-closed unknown-tool denial.
func manifestToolAllowsRole(toolName, role string) bool {
	m, ok := toolcatalog.Get(toolName)
	if !ok {
		return true
	}
	for _, r := range m.AllowedRoles {
		if r == role {
			return true
		}
	}
	return false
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
	// U5 researchtools.ToolSpecsForRole is included explicitly (deduped by
	// name) so the model-visible surface always matches the registered specs
	// even if a caller constructs an engine before package-init registration.
	seenSpecs := make(map[string]bool, len(specs))
	for _, existing := range specs {
		seenSpecs[existing.Name] = true
	}
	for _, rs := range researchtools.ToolSpecsForRole(role) {
		if seenSpecs[rs.Name] {
			continue
		}
		seenSpecs[rs.Name] = true
		specs = append(specs, rs)
	}
	if role == agents.RoleREAAnalyst {
		// V4 role dispatch: enforce the hard deny-list on every model-visible
		// spec (manifests + registered internal tools) so live/exploit/shell/
		// payment/evidence-capture tools are never exposed to rea_analyst.
		filtered := specs[:0]
		for _, spec := range specs {
			if reaAnalystToolDenied(spec.Name) {
				continue
			}
			filtered = append(filtered, spec)
		}
		specs = filtered
	}
	return specs
}

// isOutOfScopeTargetErr reports whether err came from toolCallTargetAndSegment
// refusing a target: either the target is not in the engagement topology +
// authorized scope, or multiple targets span different segments. Both are the
// model's fault (bad target choice), not a hard engine failure — surface them
// to the agent as a denied tool result so it can pick a different target.
func isOutOfScopeTargetErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "not verified in engagement topology") ||
		strings.Contains(msg, "targets span multiple segments")
}

// outOfScopeTargetOutcome builds the denied outcome returned in place of the
// hard error at both loadToolContext call sites.
func (e *Engine) outOfScopeTargetOutcome(err error) agents.ToolCallOutcome {
	var outcome agents.ToolCallOutcome
	outcome.Status = agents.ToolStatusDenied
	outcome.Error = err.Error()
	outcome.ErrorCode = "target_not_in_scope"
	outcome.Hint = "call the tool against an in-scope, verified target — see the brief's authorized scope"
	outcome.Retryable = false
	outcome.SanitizedArguments = "{}"
	NormalizeToolOutcome(&outcome, e.effectiveRedactor())
	return outcome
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
	targetHost, segmentID, err := e.toolCallTargetAndSegment(ctx, eng.ID, call.Arguments)
	if err != nil {
		return req, err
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
		TargetHost:   targetHost,
		SegmentID:    segmentID,
		// checkToolCaps already incremented actions for this attempt.
		CapsActionsReserved: e.effectiveCapTracker() != nil,
	}, nil
}

// toolCallTargetAndSegment derives TargetHost and SegmentID for policy v2 and
// approval hashing from the validated-shape call arguments and verified
// engagement topology. Only target/dc/hostname and every targets entry are
// host targets; the AD/logical domain field is not a host asset and is used
// only as a fallback when no host target is present. SegmentID is never taken
// from model-supplied args: it is resolved only from matching engagement
// assets. Every host target must resolve to an asset in one verified segment
// (non-empty SegmentID) or the tool call fails closed, so segment-scoped
// campaign rules cannot be bypassed with an empty segment.
func (e *Engine) toolCallTargetAndSegment(ctx context.Context, engagementID, rawArgs string) (string, string, error) {
	var hosts []string
	logicalDomain := ""
	// rawByHost keeps the original (scheme/port-bearing) target strings for each
	// normalized host, so the scope fallback can match URL scope rules exactly.
	rawByHost := map[string][]string{}
	record := func(s string) {
		if host := normalizeToolTargetHost(s); host != "" {
			hosts = appendUniqueTarget(hosts, host)
			rawByHost[host] = append(rawByHost[host], strings.TrimSpace(s))
		}
	}
	if args, ok := decodeJSONUseNumber(rawArgs); ok {
		if obj, ok := args.(map[string]any); ok {
			for _, key := range []string{"target", "dc", "hostname"} {
				if s, ok := obj[key].(string); ok {
					record(s)
				}
			}
			if arr, ok := obj["targets"].([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok {
						record(s)
					}
				}
			}
			if len(hosts) == 0 {
				if s, ok := obj["domain"].(string); ok {
					logicalDomain = strings.TrimSpace(s)
				}
			}
		}
	}
	if len(hosts) == 0 {
		if logicalDomain == "" {
			return "", "", nil
		}
		if e == nil || e.Store == nil {
			return logicalDomain, "", nil
		}
		// A logical AD domain can still name a verified topology asset (for
		// example the DC asset's hostname). Resolve its segment so per-segment
		// gateway policy and approval bindings stay segment-scoped instead of
		// silently running with an empty segment.
		assets, err := e.Store.ListAssetsByEngagement(ctx, engagementID)
		if err != nil {
			return "", "", fmt.Errorf("engine: load engagement assets for logical target verification: %w", err)
		}
		segment := ""
		matched := false
		for _, a := range assets {
			if !(assertTargetEqual(a.Hostname, logicalDomain) || assertTargetEqual(a.Name, logicalDomain)) {
				continue
			}
			next := strings.TrimSpace(a.SegmentID)
			if next == "" {
				continue
			}
			if matched && next != segment {
				return "", "", fmt.Errorf("engine: logical target %q maps to conflicting engagement segments", logicalDomain)
			}
			segment = next
			matched = true
		}
		if matched {
			return logicalDomain, segment, nil
		}
		return logicalDomain, "", nil
	}
	if e == nil || e.Store == nil {
		return "", "", fmt.Errorf("engine: cannot verify tool target %q without engagement topology", hosts[0])
	}
	assets, err := e.Store.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return "", "", fmt.Errorf("engine: load engagement assets for tool target verification: %w", err)
	}
	// A verified host asset may legitimately carry no segment: the manual
	// Network-map add path accepts segment-less assets, and simple web
	// engagements never define segments. An empty segment is only unsafe when
	// the engagement defines segments, because then a segment-scoped campaign
	// rule could be bypassed with an empty segment. So fall back to allowing an
	// unsegmented-but-verified target only when no segments exist at all.
	segmentsExist := false
	segments, serr := e.Store.ListSegmentsByEngagement(ctx, engagementID)
	if serr != nil {
		return "", "", fmt.Errorf("engine: load engagement segments for tool target verification: %w", serr)
	}
	segmentsExist = len(segments) > 0
	// scopeMatcher is compiled lazily only when a target is missing from the
	// topology, to fall back to the engagement's authorized scope.
	var scopeMatcher *scope.Matcher
	scopeChecked := false
	inAuthorizedScope := func(host string) (bool, error) {
		if !scopeChecked {
			scopeChecked = true
			rules, lerr := e.Store.ListScopeRules(ctx, engagementID)
			if lerr != nil {
				return false, fmt.Errorf("engine: load scope rules for tool target verification: %w", lerr)
			}
			if len(rules) > 0 {
				m, cerr := scope.Compile(rules)
				if cerr != nil {
					return false, fmt.Errorf("engine: compile scope for tool target verification: %w", cerr)
				}
				scopeMatcher = m
			}
		}
		if scopeMatcher == nil {
			return false, nil
		}
		// Match the original target strings so URL scope rules (which carry a
		// port/path and are intentionally ignored by host-level checks) are
		// honored exactly, same as the main scope gate.
		for _, raw := range rawByHost[host] {
			if scopeTargetAllowed(scopeMatcher, raw) {
				return true, nil
			}
		}
		return scopeMatcher.CheckHostAnyPort(host).Allowed, nil
	}
	common := ""
	for _, candidate := range hosts {
		segment, matched, err := resolveTargetSegment(assets, candidate)
		if err != nil {
			return "", "", err
		}
		if !matched {
			// Not in the topology yet. Recon populates the topology, but recon's
			// own first tool call targets the scope host and would deadlock here.
			// Fall back to the engagement's authorized scope: a host the operator
			// put in scope is verified. Only when no segments are defined, so a
			// segment-scoped campaign rule cannot be bypassed with an empty
			// segment; segmented engagements stay fail-closed and must map the
			// target to a segment in the Network map.
			if segmentsExist {
				return "", "", fmt.Errorf("engine: tool target %q is not verified in engagement topology", candidate)
			}
			allowed, serr := inAuthorizedScope(candidate)
			if serr != nil {
				return "", "", serr
			}
			if !allowed {
				return "", "", fmt.Errorf("engine: tool target %q is not verified in engagement topology", candidate)
			}
			continue
		}
		if segment == "" {
			if segmentsExist {
				// Segments are defined but this target is not assigned to one:
				// stay fail-closed so segment-scoped rules cannot be bypassed.
				return "", "", fmt.Errorf("engine: tool target %q is not verified in engagement topology", candidate)
			}
			// Unsegmented engagement: the verified target binds to no segment.
			continue
		}
		if common == "" {
			common = segment
			continue
		}
		if segment != common {
			return "", "", fmt.Errorf("engine: tool targets span multiple segments (%q and %q); refusing", common, segment)
		}
	}
	return hosts[0], common, nil
}

// normalizeToolTargetHost accepts either a bare host/IP or an http(s) URL and
// returns the host used for topology lookup and policy binding. Non-URL values
// are returned trimmed unchanged so hostname/domain semantics stay intact.
func normalizeToolTargetHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return s
	}
	if host := strings.TrimSpace(u.Hostname()); host != "" {
		return host
	}
	return s
}

func appendUniqueTarget(targets []string, target string) []string {
	for _, existing := range targets {
		if assertTargetEqual(existing, target) {
			return targets
		}
	}
	return append(targets, target)
}

func resolveTargetSegment(assets []domain.Asset, target string) (string, bool, error) {
	segment := ""
	matched := false
	for _, a := range assets {
		if !(assertTargetEqual(a.IP, target) || assertTargetEqual(a.Hostname, target) || assertTargetEqual(a.Name, target)) {
			continue
		}
		next := strings.TrimSpace(a.SegmentID)
		if matched && next != segment {
			return "", false, fmt.Errorf("engine: tool target %q maps to conflicting engagement segments", target)
		}
		segment = next
		matched = true
	}
	return segment, matched, nil
}

func assertTargetEqual(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	return a != "" && b != "" && strings.EqualFold(a, b)
}

func cryptoWorkerBindingError(reason string) error {
	return &RolePolicyError{
		Role:   "crypto_proof",
		Code:   RolePolicyCodeToolNotAllowedForRole,
		Reason: reason,
	}
}

// verifyPersistedCryptoLabContext validates the persisted campaign_labs record
// referenced by a lab-sourced proof: same engagement, ready/running/verified,
// explicit isolated internal network, no external egress, lab environment and
// matching run binding. It is the engine-side equivalent of the cryptotools
// persisted lab context check so lab_replay cannot run without verified lab
// context.
func (e *Engine) verifyPersistedCryptoLabContext(ctx context.Context, proof *domain.CryptoProofRun, nodeRunID string) bool {
	if e == nil || e.Store == nil || proof == nil {
		return false
	}
	if proof.SourceKind != domain.SourceLab || strings.TrimSpace(proof.SourceRef) == "" {
		return false
	}
	lab, err := e.Store.GetCampaignLab(ctx, proof.SourceRef)
	if err != nil || lab == nil {
		return false
	}
	if err := lab.Validate(); err != nil {
		return false
	}
	if lab.EngagementID != proof.EngagementID {
		return false
	}
	switch lab.Status {
	case domain.LabReady, domain.LabRunning, domain.LabVerified:
	default:
		return false
	}
	if _, err := campaign.ParseLabSpec(lab.SpecJSON); err != nil {
		return false
	}
	refs := map[string]any{}
	if strings.TrimSpace(lab.RuntimeRefsJSON) != "" {
		if err := json.Unmarshal([]byte(lab.RuntimeRefsJSON), &refs); err != nil {
			return false
		}
	}
	if internal, ok := refs["internal_network"].(bool); !ok || !internal {
		return false
	}
	if egress, ok := refs["external_egress"].(bool); !ok || egress {
		return false
	}
	if env, ok := refs["environment"].(string); !ok || strings.TrimSpace(env) != "lab" {
		return false
	}
	network, ok := refs["network"].(string)
	network = strings.TrimSpace(network)
	if !ok || network == "" || len(network) > 128 || strings.ContainsAny(network, " \t\r\n/\\") {
		return false
	}
	lower := strings.ToLower(network)
	for _, bad := range []string{"public", "default", "host", "bridge", "nat", "egress", "external"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	labels, ok := refs["labels"].(map[string]any)
	if !ok || labels == nil {
		return false
	}
	if iso, ok := labels["lab.isolation"].(string); !ok || iso != "internal" {
		return false
	}
	boundRun := ""
	if raw, exists := refs["run_id"]; exists {
		s, ok := raw.(string)
		if !ok {
			return false
		}
		boundRun = strings.TrimSpace(s)
	}
	planRun := ""
	if strings.TrimSpace(lab.PlanID) != "" {
		plan, perr := e.Store.GetCampaignPlan(ctx, lab.PlanID)
		if perr != nil {
			return false
		}
		if plan.EngagementID != proof.EngagementID {
			return false
		}
		planRun = strings.TrimSpace(plan.RunID)
	}
	if boundRun != "" && planRun != "" && boundRun != planRun {
		return false
	}
	if boundRun == "" {
		boundRun = planRun
	}
	if strings.TrimSpace(nodeRunID) == "" || boundRun == "" || boundRun != strings.TrimSpace(nodeRunID) {
		return false
	}
	return true
}

// validateCryptoProofWorkerRole is the V5 crypto_proof worker role/lab gate
// hook. Every crypto_proof job must be bound to a real worker node/run in the
// same engagement. lab_replay is restricted to isolated lab_local proofs with
// verified lab context (provider or persisted campaign_labs isolation record);
// verify requires the verifier role; rea_analyst requires a configured REA
// provider; LLM roles never gain approve/execute/verify authority.
func (e *Engine) validateCryptoProofWorkerRole(ctx context.Context, proof *domain.CryptoProofRun, action string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if proof == nil {
		return cryptoWorkerBindingError("crypto proof run is required for worker role gate")
	}
	nodeID := strings.TrimSpace(proof.NodeID)
	if nodeID == "" {
		return cryptoWorkerBindingError("crypto_proof job requires a bound worker node_id")
	}
	node, err := e.Store.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return cryptoWorkerBindingError("crypto_proof worker node was not found")
		}
		return fmt.Errorf("engine: load crypto proof worker node: %w", err)
	}
	if node == nil {
		return cryptoWorkerBindingError("crypto_proof worker node was not found")
	}
	nodeRunID := strings.TrimSpace(node.RunID)
	if nodeRunID == "" {
		return cryptoWorkerBindingError("crypto_proof worker node has no run binding")
	}
	if proofRunID := strings.TrimSpace(proof.RunID); proofRunID != "" && proofRunID != nodeRunID {
		return cryptoWorkerBindingError("crypto_proof run_id does not match worker node run")
	}
	run, err := e.Store.GetRun(ctx, nodeRunID)
	if err != nil || run == nil {
		return cryptoWorkerBindingError("crypto_proof worker run was not found")
	}
	if run.EngagementID != proof.EngagementID {
		return cryptoWorkerBindingError("crypto_proof worker run engagement mismatch")
	}
	rc := e.workerRoleContexts(ctx, run, node)
	hasLabContext := rc.HasLabContext
	if node.AgentRole == agents.RoleLabReplay && !hasLabContext {
		hasLabContext = e.verifyPersistedCryptoLabContext(ctx, proof, nodeRunID)
	}
	return CryptoProofRoleGateWithContext(node.AgentRole, impactproof.Network(proof.Network), action, hasLabContext, rc.HasREAProvider)
}

func (e *Engine) isInternalTool(name string) bool {
	if e != nil && e.InternalTools != nil && e.InternalTools.IsInternalTool(name) {
		return true
	}
	if e != nil && e.KBTools != nil && e.KBTools.IsInternalTool(name) {
		return true
	}
	if e != nil && e.ResearchTools != nil && e.ResearchTools.IsInternalTool(name) {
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
	sanitized, err := internalToolSanitizeArgsContext(toolCtx, spec, canonical, *eng, scopeRules, e.effectiveRedactor())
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
		payload["error"] = truncateRunes(redactOutcomeText(e.effectiveRedactor(), errText), maxEventTextRunes)
	}
	return e.appendEvent(ctx, &runID, nodeID, "tool_result", domain.EventActorTool, toolName, payload)
}

// autoApproveEligible reports whether an invocation that would otherwise pause
// for owner approval may instead be auto-approved by the engine: the engagement
// has opted into AutoApproveLowRisk AND the tool is low-risk with no dangerous
// approval class (policy.AutoApproveEligible fails closed). A missing policy row
// or any load error disables auto-approve (fail safe toward owner approval).
func (e *Engine) autoApproveEligible(ctx context.Context, run *domain.Run, meta policy.ToolMeta) bool {
	if run == nil {
		return false
	}
	lowRisk := policy.AutoApproveEligible(meta)
	httpFetch := policy.AutoApproveHTTPFetchEligible(meta)
	labTool := policy.AutoApproveLabToolEligible(meta)
	if !lowRisk && !httpFetch && !labTool {
		return false
	}
	pol, err := e.Store.GetEngagementPolicy(ctx, run.EngagementID)
	if err != nil || pol == nil {
		return false
	}
	// The trusted-lab flag (AutoApproveHTTPFetch) covers both read-only
	// http_fetch and the curated active recon/exploit toolset, so autonomous
	// lab runs can scan and exploit the in-scope target without pausing.
	return (lowRisk && pol.AutoApproveLowRisk) || ((httpFetch || labTool) && pol.AutoApproveHTTPFetch)
}

// sandboxApprovalToolMeta reconstructs the policy metadata of a sandbox tool
// invocation from its pending approval so the trusted-lab auto-approve check can
// evaluate it. Risk, class and approval class come from the proposed action,
// falling back to the approval's own risk.
func sandboxApprovalToolMeta(toolName string, appr *domain.Approval) (policy.ToolMeta, bool) {
	if appr == nil {
		return policy.ToolMeta{}, false
	}
	var pa struct {
		Risk          string `json:"risk"`
		Class         string `json:"class"`
		ApprovalClass string `json:"approval_class"`
	}
	_ = json.Unmarshal([]byte(appr.ProposedActionJSON), &pa)
	risk := strings.TrimSpace(pa.Risk)
	if risk == "" {
		risk = appr.Risk
	}
	return policy.ToolMeta{
		Name:          toolName,
		Risk:          risk,
		Class:         policy.ToolClass(strings.TrimSpace(pa.Class)),
		ApprovalClass: strings.TrimSpace(pa.ApprovalClass),
	}, true
}

// autoApproveSandboxTool decides a freshly created sandbox-tool approval as
// approved when the engagement opted into the trusted-lab AutoApproveHTTPFetch
// flag and the tool is either read-only http_fetch or a member of the curated
// active recon/exploit toolset (policy.AutoApproveLabToolEligible: http_request,
// httpx, katana, gau, ffuf, nuclei, sqlmap, nikto_scan, nmap_scan), then points req at that
// approval so the caller can re-execute without pausing for the owner. Scope
// stays enforced by the sandbox proxy (in-scope targets only); this only lifts
// the per-call approval pause so autonomous lab runs can actually scan/exploit.
// The approval record is still created and decided (approved) with an
// auto-approve audit reason, exactly like an owner approval. Returns true only
// when it actually decided the approval.
func (e *Engine) autoApproveSandboxTool(ctx context.Context, run *domain.Run, req *toolexec.ExecuteRequest, call providers.ToolCall, appr *domain.Approval) bool {
	if run == nil || appr == nil || req == nil {
		return false
	}
	meta, ok := sandboxApprovalToolMeta(call.Name, appr)
	if !ok {
		return false
	}
	httpFetch := policy.AutoApproveHTTPFetchEligible(meta)
	labTool := policy.AutoApproveLabToolEligible(meta)
	if !httpFetch && !labTool {
		return false
	}
	pol, err := e.Store.GetEngagementPolicy(ctx, run.EngagementID)
	if err != nil || pol == nil || !pol.AutoApproveHTTPFetch {
		return false
	}
	kind := "http_fetch"
	if labTool && !httpFetch {
		kind = "active tool " + strings.TrimSpace(call.Name)
	}
	svc := e.effectiveApprovals()
	if svc == nil {
		return false
	}
	reason := fmt.Sprintf("auto-approved by engagement policy: trusted-lab %s (%s)", kind, meta.Risk)
	if _, derr := svc.Decide(ctx, appr.ID, domain.ApprovalApproved, reason); derr != nil {
		return false
	}
	req.ApprovalID = appr.ID
	return true
}

// workerMaxIterationsForRole bounds an agent node's assistant turns. Recon and
// planning converge in a few turns, but exploit and verifier do iterative
// multi-payload work across several vulnerability classes and need more turns to
// finish and emit a report — a flat cap of 8 truncated them mid-exploitation and
// failed the run before verification. A node that hits the cap fails hard (no
// auto-resume), so the cap is the real ceiling for one node's work.
//
// trustedLab raises the cap for trusted-lab engagements (auto_approve_http_fetch
// on): auth-gated labs (DVWA/WebGoat) must log in + solve a lesson + author a
// PoC + verify in one node, which overruns the production caps (22/28) and fails
// before any finding. Production caps are unchanged. Both stay under
// agents.maxWorkerTotalIterations (40) so the cross-resume budget still governs.
func workerMaxIterationsForRole(role string, trustedLab bool) int {
	// Trusted lab: effectively uncapped per node. Red-team depth must not die on
	// a fixed turn count — a node digs until it finishes or a genuine loop guard
	// (identical/unchanged-output) stops it, bounded only by the raised lab
	// budget ceiling and the operator token budget. Clamped to the lab total
	// ceiling at the worker anyway.
	if trustedLab {
		return workerLabNodeIterations
	}
	switch role {
	case agents.RoleExploit, agents.RoleVerifier:
		return 22
	case agents.RoleRecon:
		// Full-toolset recon runs nmap/httpx/katana/ffuf/nikto plus many
		// http_fetch calls and authors a PoC per finding; the old cap of 16
		// truncated it mid-enumeration once the active scanners were unlocked.
		return 28
	default:
		return 10
	}
}

// workerLabNodeIterations is the per-node turn budget for trusted-lab runs. Set
// at the lab cross-resume ceiling so one node invocation can use the whole lab
// budget; the real stops are the lab budget ceiling and the loop guards.
const workerLabNodeIterations = 200

func (e *Engine) executeInternalToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, nonce, approvalID string, approved bool) (agents.ToolCallOutcome, error) {
	_ = nonce
	var outcome agents.ToolCallOutcome
	outcome.SanitizedArguments = "{}"
	outcome.Trust = ToolResultTrustUntrusted
	if err := ctx.Err(); err != nil {
		return outcome, err
	}
	if operatorOnlyAgentToolDenied(call.Name) {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "operator-only action is not agent-callable"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	spec, ok := lookupInternalTool(call.Name)
	if !ok {
		return outcome, fmt.Errorf("engine: unknown internal tool %q", call.Name)
	}
	if e.PartnerEgress != nil {
		networkMode := strings.TrimSpace(spec.NetworkMode)
		if networkMode == "" {
			networkMode = "local"
		}
		if perr := e.PartnerEgress.AllowInternalTool(ctx, run.EngagementID, call.Name, networkMode); perr != nil {
			outcome.Status = agents.ToolStatusDenied
			outcome.Error = redactOutcomeText(e.effectiveRedactor(), perr.Error())
			outcome.ErrorCode = "egress_denied"
			_ = e.appendEvent(ctx, &run.ID, node.ID, "tool_call_denied", domain.EventActorSystem, call.Name, map[string]any{
				"node_id": node.ID, "tool_name": call.Name, "reason": outcome.Error,
			})
			return outcome, nil
		}
	}
	if spec.OperatorOnly {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "operator-only action is not agent-callable"
		outcome.ErrorCode = "operator_only"
		outcome.Hint = "operator-only actions require the operator API"
		return outcome, nil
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
	provenanceArgs := "{}"
	provenanceLinked := false
	finish := func(invocationID, errText string) (agents.ToolCallOutcome, error) {
		// One bounded/redacted/artifact-backed finalization for every outcome
		// status (success, failure, denied, needs_approval).
		if ferr := e.finalizeToolResultProtocol(ctx, run.ID, call.Name, &outcome); ferr != nil {
			outcome.Hint = redactOutcomeText(e.effectiveRedactor(), strings.TrimSpace(outcome.Hint+"; truncated result artifact storage failed"))
		}
		exitCode := 0
		if outcome.Status != agents.ToolStatusDone {
			exitCode = 1
		}
		linked, perr := e.recordToolResultProvenance(ctx, run.ID, node.ID, call.Name, invocationID, provenanceArgs, exitCode, outcome.ArtifactIDs, &outcome)
		if perr != nil {
			outcome.Hint = redactOutcomeText(e.effectiveRedactor(), strings.TrimSpace(outcome.Hint+"; tool result provenance storage failed"))
		} else {
			provenanceLinked = linked
		}
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		aid := approvalID
		if outcome.ApprovalID != "" {
			aid = outcome.ApprovalID
		}
		e.recordToolMetrics(ctx, run, node, call.Name, invocationID, &outcome, provenanceLinked)
		if err := e.appendInternalToolResult(ctx, run.ID, node.ID, call.Name, outcome.Status, invocationID, aid, errText); err != nil {
			return outcome, err
		}
		return outcome, nil
	}
	deny := func(msg string) (agents.ToolCallOutcome, error) {
		msg = redactOutcomeText(e.effectiveRedactor(), msg)
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = msg
		return finish("", msg)
	}
	fail := func(msg string) (agents.ToolCallOutcome, error) {
		msg = redactOutcomeText(e.effectiveRedactor(), msg)
		outcome.Status = agents.ToolStatusFailed
		outcome.Error = msg
		outcome.Output = internalErrorOutput(call.Name, msg)
		return finish("", msg)
	}

	if err := e.validateSpecialistToolCall(ctx, run, node, call); err != nil {
		outcome.SanitizedArguments = "{}"
		return deny(err.Error())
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
	rateRules, err := e.Store.ListRateLimitRules(ctx)
	if err != nil {
		return outcome, fmt.Errorf("engine: load rate limit rules for internal tool call: %w", err)
	}
	var rateSettings domain.RateLimitSettings
	if rs, rerr := e.Store.GetRateLimitSettings(ctx); rerr != nil {
		if !errors.Is(rerr, store.ErrNotFound) {
			return outcome, fmt.Errorf("engine: load rate limit settings for internal tool call: %w", rerr)
		}
	} else if rs != nil {
		rateSettings = *rs
	}
	canonicalArgs, serr := internalToolSanitizeArgsContext(toolCtx, spec, canonicalArgs, *eng, scopeRules, e.effectiveRedactor())
	if serr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid arguments for %s: %v", call.Name, serr))
	}
	if validatedArgs, verr := internalToolValidateArgsContext(toolCtx, spec, canonicalArgs); verr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid arguments for %s after sanitization: %v", call.Name, verr))
	} else {
		canonicalArgs = validatedArgs
	}
	outcome.SanitizedArguments = string(canonicalArgs)
	provenanceArgs = string(canonicalArgs)
	meta, merr := internalToolPolicyMetaContext(toolCtx, spec, canonicalArgs)
	if merr != nil {
		outcome.SanitizedArguments = "{}"
		return fail(fmt.Sprintf("invalid tool policy metadata for %s: %v", call.Name, merr))
	}
	now := e.now()
	gateReq := InternalToolGateRequest{
		Engagement:        *eng,
		Policy:            pol,
		ScopeRules:        scopeRules,
		RateRules:         rateRules,
		RateSettings:      rateSettings,
		RunID:             run.ID,
		NodeID:            node.ID,
		Role:              node.AgentRole,
		Args:              canonicalArgs,
		Spec:              spec,
		Meta:              meta,
		ActionsReserved:   true,
		ForceEffectChecks: approved,
	}
	gateRes, gateErr := e.internalToolGate().Authorize(toolCtx, gateReq)
	if gateErr != nil {
		return fail(fmt.Sprintf("internal tool gate for %s failed: %v", call.Name, gateErr))
	}
	if gateRes.Meta.Name != "" {
		meta = gateRes.Meta
	}
	if !gateRes.Allowed {
		outcome.ErrorCode = gateRes.ErrorCode
		outcome.Retryable = gateRes.Retryable
		outcome.Hint = gateRes.Hint
		return deny(gateRes.Reason)
	}

	if approved {
		plan, perr := buildInternalToolApprovalPlan(toolCtx, spec, gateReq, canonicalArgs, meta)
		if perr != nil {
			return fail(perr.Error())
		}
		inv, grant, denial, aerr := e.claimInternalApprovedInvocation(toolCtx, run, node, spec, meta, call.Name, string(canonicalArgs), approvalID, plan, now)
		if aerr != nil {
			return outcome, aerr
		}
		if denial != "" {
			return deny(denial)
		}
		execCtx := toolCtx
		if grant != nil {
			execCtx = WithApprovalGrant(execCtx, *grant)
		}
		return e.runInternalToolExecution(execCtx, run, node, spec, call.Name, string(canonicalArgs), inv, approvalID, grant, gateRes.CredentialRefs, &outcome, finish)
	}

	if gateRes.RequiresApproval || gateRes.Decision == GateDecisionRequireApproval {
		plan, perr := buildInternalToolApprovalPlan(toolCtx, spec, gateReq, canonicalArgs, meta)
		if perr != nil {
			return fail(perr.Error())
		}
		// Auto-approve: when the engagement has opted into AutoApproveLowRisk and
		// this invocation is low-risk with no dangerous approval class, the engine
		// approves it without pausing for the owner. A full approval record is
		// still created and decided (approved) with an auto-approve audit reason,
		// then consumed through the normal approved-execution path, so the audit
		// trail is identical to an owner approval. policy.AutoApproveEligible fails
		// closed, so dangerous classes and medium+ risk never reach here.
		if e.autoApproveEligible(ctx, run, meta) {
			autoInvID := uuid.NewString()
			autoApprovalID := uuid.NewString()
			autoInv := domain.ToolInvocation{
				ID:                    autoInvID,
				RunID:                 run.ID,
				NodeID:                node.ID,
				ToolName:              call.Name,
				ArgsJSON:              string(canonicalArgs),
				NormalizedArgvJSON:    "[]",
				Status:                domain.InvocationNeedsApproval,
				Risk:                  meta.Risk,
				ScopeCheckJSON:        gateRes.ScopeCheckJSON,
				ApprovalID:            autoApprovalID,
				RateLimitSnapshotJSON: gateRes.RateLimitSnapshotJSON,
				CreatedAt:             now,
				UpdatedAt:             now,
			}
			if autoInv.ScopeCheckJSON == "" {
				autoInv.ScopeCheckJSON = `{"allowed":true,"reason":"internal tool handled in control plane; sandbox scope rules not applied"}`
			}
			if autoInv.RateLimitSnapshotJSON == "" {
				autoInv.RateLimitSnapshotJSON = "{}"
			}
			if err := e.Store.CreateToolInvocation(ctx, autoInv); err != nil {
				return outcome, fmt.Errorf("engine: create auto-approved tool invocation: %w", err)
			}
			svc := e.effectiveApprovals()
			if svc == nil {
				autoInv.Status = domain.InvocationFailed
				autoInv.UpdatedAt = e.now()
				_ = e.Store.UpdateToolInvocation(ctx, autoInv)
				return outcome, errors.New("engine: approval service is not configured")
			}
			if _, rerr := svc.Request(ctx, approval.RequestInput{
				ID:                 autoApprovalID,
				EngagementID:       run.EngagementID,
				ApprovalKind:       plan.Kind,
				RunID:              run.ID,
				NodeID:             node.ID,
				ToolInvocationID:   autoInvID,
				Description:        fmt.Sprintf("%s tool %s: %s", meta.Risk, spec.Name, spec.Description),
				Risk:               meta.Risk,
				ProposedActionJSON: string(plan.ProposedActionJSON),
				InvocationHash:     plan.Hash,
				RequestedAt:        now,
				ExpiresAt:          now.Add(approval.DefaultExpiry(plan.Kind)),
			}); rerr != nil {
				autoInv.Status = domain.InvocationFailed
				autoInv.UpdatedAt = e.now()
				_ = e.Store.UpdateToolInvocation(ctx, autoInv)
				return outcome, fmt.Errorf("engine: create auto-approve approval: %w", rerr)
			}
			autoReason := fmt.Sprintf("auto-approved by engagement policy: low-risk %s tool %s", meta.Risk, spec.Name)
			if _, derr := svc.Decide(ctx, autoApprovalID, domain.ApprovalApproved, autoReason); derr != nil {
				autoInv.Status = domain.InvocationFailed
				autoInv.UpdatedAt = e.now()
				_ = e.Store.UpdateToolInvocation(ctx, autoInv)
				return outcome, fmt.Errorf("engine: auto-approve decide: %w", derr)
			}
			claimed, grant, denial, aerr := e.claimInternalApprovedInvocation(toolCtx, run, node, spec, meta, call.Name, string(canonicalArgs), autoApprovalID, plan, now)
			if aerr != nil {
				return outcome, aerr
			}
			if denial != "" {
				return deny(denial)
			}
			execCtx := toolCtx
			if grant != nil {
				execCtx = WithApprovalGrant(execCtx, *grant)
			}
			return e.runInternalToolExecution(execCtx, run, node, spec, call.Name, string(canonicalArgs), claimed, autoApprovalID, grant, gateRes.CredentialRefs, &outcome, finish)
		}
		if existing, lerr := e.Store.ListApprovalsByRun(ctx, run.ID); lerr != nil {
			return outcome, fmt.Errorf("engine: list approvals for reuse: %w", lerr)
		} else {
			for i := range existing {
				a := existing[i]
				if a.Status != domain.ApprovalPending || a.NodeID != node.ID || a.InvocationHash != plan.Hash || a.ApprovalKind != plan.Kind || strings.TrimSpace(a.ToolInvocationID) == "" {
					continue
				}
				invPtr, ierr := e.Store.GetToolInvocation(ctx, a.ToolInvocationID)
				if ierr != nil || invPtr == nil || invPtr.Status != domain.InvocationNeedsApproval {
					continue
				}
				if invPtr.RunID == run.ID && invPtr.NodeID == node.ID && invPtr.ToolName == call.Name && invPtr.ArgsJSON == string(canonicalArgs) {
					outcome.Status = agents.ToolStatusNeedsApproval
					outcome.ApprovalID = a.ID
					outcome.ApprovalRequired = true
					outcome.ApprovalKind = string(plan.Kind)
					outcome.ApprovalHash = plan.Hash
					return finish(invPtr.ID, "")
				}
			}
		}
		invID := uuid.NewString()
		newApprovalID := uuid.NewString()
		inv := domain.ToolInvocation{
			ID:                    invID,
			RunID:                 run.ID,
			NodeID:                node.ID,
			ToolName:              call.Name,
			ArgsJSON:              string(canonicalArgs),
			NormalizedArgvJSON:    "[]",
			Status:                domain.InvocationNeedsApproval,
			Risk:                  meta.Risk,
			ScopeCheckJSON:        gateRes.ScopeCheckJSON,
			ApprovalID:            newApprovalID,
			RateLimitSnapshotJSON: gateRes.RateLimitSnapshotJSON,
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		if inv.ScopeCheckJSON == "" {
			inv.ScopeCheckJSON = `{"allowed":true,"reason":"internal tool handled in control plane; sandbox scope rules not applied"}`
		}
		if inv.RateLimitSnapshotJSON == "" {
			inv.RateLimitSnapshotJSON = "{}"
		}
		if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
			return outcome, fmt.Errorf("engine: create internal tool invocation: %w", err)
		}
		svc := e.effectiveApprovals()
		if svc == nil {
			inv.Status = domain.InvocationFailed
			inv.UpdatedAt = e.now()
			_ = e.Store.UpdateToolInvocation(ctx, inv)
			return outcome, errors.New("engine: approval service is not configured")
		}
		created, rerr := svc.Request(ctx, approval.RequestInput{
			ID:                 newApprovalID,
			EngagementID:       run.EngagementID,
			ApprovalKind:       plan.Kind,
			RunID:              run.ID,
			NodeID:             node.ID,
			ToolInvocationID:   invID,
			Description:        fmt.Sprintf("%s tool %s: %s", meta.Risk, spec.Name, spec.Description),
			Risk:               meta.Risk,
			ProposedActionJSON: string(plan.ProposedActionJSON),
			InvocationHash:     plan.Hash,
			RequestedAt:        now,
			ExpiresAt:          now.Add(approval.DefaultExpiry(plan.Kind)),
		})
		if rerr != nil {
			inv.Status = domain.InvocationFailed
			inv.UpdatedAt = e.now()
			_ = e.Store.UpdateToolInvocation(ctx, inv)
			return outcome, fmt.Errorf("engine: create internal tool approval: %w", rerr)
		}
		outcome.Status = agents.ToolStatusNeedsApproval
		outcome.ApprovalID = created.ID
		outcome.ApprovalRequired = true
		outcome.ApprovalKind = string(plan.Kind)
		outcome.ApprovalHash = plan.Hash
		return finish(invID, "")
	}

	dupDenied, dupKey := e.toolLoopGuardDenies(toolCtx, run, node, call.Name, string(canonicalArgs))
	if dupDenied {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "duplicate tool call on unchanged state"
		outcome.ErrorCode = "duplicate_tool_call"
		outcome.Retryable = false
		outcome.Hint = "change arguments or wait for durable state to change"
		return finish("", outcome.Error)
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
		ScopeCheckJSON:        gateRes.ScopeCheckJSON,
		RateLimitSnapshotJSON: gateRes.RateLimitSnapshotJSON,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if inv.ScopeCheckJSON == "" {
		inv.ScopeCheckJSON = `{"allowed":true,"reason":"internal tool handled in control plane; sandbox scope rules not applied"}`
	}
	if inv.RateLimitSnapshotJSON == "" {
		inv.RateLimitSnapshotJSON = "{}"
	}
	if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
		return outcome, fmt.Errorf("engine: create internal tool invocation: %w", err)
	}
	resOutcome, execErr := e.runInternalToolExecution(toolCtx, run, node, spec, call.Name, string(canonicalArgs), inv, approvalID, nil, gateRes.CredentialRefs, &outcome, finish)
	if execErr == nil && (resOutcome.Status == agents.ToolStatusDone || resOutcome.Status == agents.ToolStatusFailed) {
		e.toolLoopGuardRecord(dupKey)
	}
	return resOutcome, execErr
}

func (e *Engine) claimInternalApprovedInvocation(
	ctx context.Context,
	run *domain.Run,
	node *domain.Node,
	spec InternalToolSpec,
	meta policy.ToolMeta,
	toolName, canonicalArgs, approvalID string,
	plan internalToolApprovalPlan,
	now time.Time,
) (domain.ToolInvocation, *ApprovalGrant, string, error) {
	var zero domain.ToolInvocation
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		return zero, nil, "approval id is required for an approved internal tool call", nil
	}
	apr, err := e.Store.GetApproval(ctx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, nil, fmt.Sprintf("approval %q not found", approvalID), nil
	}
	if err != nil {
		return zero, nil, "", fmt.Errorf("engine: load approval: %w", err)
	}
	if apr.Status != domain.ApprovalApproved {
		if apr.Status == domain.ApprovalExpired {
			return zero, nil, fmt.Sprintf("approval %q expired", approvalID), nil
		}
		return zero, nil, fmt.Sprintf("approval %q is %s", approvalID, apr.Status), nil
	}
	if apr.ApprovalKind != plan.Kind {
		return zero, nil, fmt.Sprintf("approval %q kind %s does not match invocation", approvalID, apr.ApprovalKind), nil
	}
	if apr.EngagementID != run.EngagementID {
		return zero, nil, fmt.Sprintf("approval %q belongs to another engagement", approvalID), nil
	}
	if apr.RunID != run.ID {
		return zero, nil, fmt.Sprintf("approval %q belongs to run %q", approvalID, apr.RunID), nil
	}
	if apr.NodeID != node.ID {
		return zero, nil, fmt.Sprintf("approval %q belongs to node %q", approvalID, apr.NodeID), nil
	}
	if expectedHash, hashCanonical := expectedInternalApprovalHashFromContext(ctx); strings.TrimSpace(expectedHash) != "" {
		if apr.InvocationHash != expectedHash || (hashCanonical && expectedHash != plan.Hash) {
			return zero, nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
		}
	}
	if apr.InvocationHash != plan.Hash {
		return zero, nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
	}
	if !now.Before(apr.ExpiresAt) {
		return zero, nil, fmt.Sprintf("approval %q expired", approvalID), nil
	}
	if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
		return zero, nil, fmt.Sprintf("approval %q was already used or consumed", approvalID), nil
	}
	if strings.TrimSpace(apr.ToolInvocationID) == "" {
		return zero, nil, fmt.Sprintf("approval %q has no linked invocation", approvalID), nil
	}
	invPtr, err := e.Store.GetToolInvocation(ctx, apr.ToolInvocationID)
	if errors.Is(err, store.ErrNotFound) {
		return zero, nil, fmt.Sprintf("approval %q linked invocation not found", approvalID), nil
	}
	if err != nil {
		return zero, nil, "", fmt.Errorf("engine: load linked invocation: %w", err)
	}
	inv := *invPtr
	if inv.RunID != run.ID || inv.NodeID != node.ID {
		return zero, nil, "linked invocation does not belong to this run/node", nil
	}
	if inv.ToolName != toolName || inv.ArgsJSON != canonicalArgs {
		return zero, nil, "linked invocation does not match approval tool/args", nil
	}
	if inv.ApprovalID != "" && inv.ApprovalID != apr.ID {
		return zero, nil, "linked invocation is linked to another approval", nil
	}
	if inv.Status != domain.InvocationNeedsApproval {
		return zero, nil, fmt.Sprintf("approval %q was already used or invocation is %s", approvalID, inv.Status), nil
	}
	if plan.Consumer == ApprovalConsumerEngine {
		svc := e.effectiveApprovals()
		if svc == nil {
			return zero, nil, "", errors.New("engine: approval service is not configured")
		}
		if _, cerr := svc.Consume(ctx, apr.ID, plan.Hash, "engine", "invocation:"+inv.ID); cerr != nil {
			switch {
			case errors.Is(cerr, approval.ErrApprovalConsumed):
				return zero, nil, fmt.Sprintf("approval %q was already used or consumed", approvalID), nil
			case errors.Is(cerr, approval.ErrApprovalExpired):
				return zero, nil, fmt.Sprintf("approval %q expired", approvalID), nil
			case errors.Is(cerr, approval.ErrApprovalHashMismatch):
				return zero, nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
			case errors.Is(cerr, approval.ErrApprovalInvalid):
				return zero, nil, fmt.Sprintf("approval %q is invalid", approvalID), nil
			default:
				return zero, nil, "", fmt.Errorf("engine: consume approval %q: %w", apr.ID, cerr)
			}
		}
	}
	claimed, err := e.Store.ClaimToolInvocation(ctx, inv.ID, domain.InvocationNeedsApproval, domain.InvocationApproved, now)
	if err != nil {
		return zero, nil, "", fmt.Errorf("engine: claim internal invocation approved: %w", err)
	}
	if !claimed {
		return zero, nil, fmt.Sprintf("approval %q invocation was already claimed", approvalID), nil
	}
	inv.Status = domain.InvocationApproved
	inv.UpdatedAt = now
	grant := approvalGrantFor(apr, plan.Kind, plan.Hash, run.ID, node.ID)
	return inv, grant, "", nil
}

func (e *Engine) runInternalToolExecution(
	ctx context.Context,
	run *domain.Run,
	node *domain.Node,
	spec InternalToolSpec,
	toolName, canonicalArgs string,
	inv domain.ToolInvocation,
	approvalID string,
	grant *ApprovalGrant,
	credentialRefs []string,
	outcome *agents.ToolCallOutcome,
	finish func(invocationID, errText string) (agents.ToolCallOutcome, error),
) (agents.ToolCallOutcome, error) {
	started := e.now()
	inv.Status = domain.InvocationRunning
	inv.UpdatedAt = started
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return *outcome, fmt.Errorf("engine: mark internal tool invocation running: %w", err)
	}
	execCtx := ctx
	if grant != nil {
		execCtx = WithApprovalGrant(execCtx, *grant)
	}
	res, execErr := e.executeRegisteredInternalTool(execCtx, spec, InternalToolRequest{
		EngagementID:    run.EngagementID,
		RunID:           run.ID,
		NodeID:          node.ID,
		Role:            node.AgentRole,
		ToolName:        toolName,
		CanonicalArgs:   canonicalArgs,
		ApprovalID:      approvalID,
		ApprovalGrant:   grant,
		CredentialRefs:  append([]string(nil), credentialRefs...),
		ActionsReserved: e.effectiveCapTracker() != nil,
	})
	output := res.Output
	artifactIDs := res.ArtifactIDs
	ended := e.now()
	inv.UpdatedAt = ended
	if d := ended.Sub(started); d > 0 {
		inv.DurationMS = int(d / time.Millisecond)
	}
	if execErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			inv.Status = domain.InvocationInterrupted
			inv.UpdatedAt = e.now()
			_ = e.Store.UpdateToolInvocation(context.WithoutCancel(ctx), inv)
			msg := redactOutcomeText(e.effectiveRedactor(), cerr.Error())
			if execErr != nil {
				raw := strings.TrimSpace(execErr.Error())
				if raw != "" && raw != cerr.Error() {
					msg = strings.TrimSpace(msg + ": " + redactOutcomeText(e.effectiveRedactor(), raw))
				}
			}
			outcome.Status = agents.ToolStatusFailed
			outcome.Error = msg
			outcome.ErrorCode = "canceled"
			outcome.Retryable = false
			outcome.Hint = "tool execution was canceled"
			outcome.Output = internalErrorOutput(toolName, msg)
			if ferr := e.finalizeToolResultProtocol(context.WithoutCancel(ctx), run.ID, toolName, outcome); ferr != nil {
				outcome.Hint = redactOutcomeText(e.effectiveRedactor(), strings.TrimSpace(outcome.Hint+"; truncated result artifact storage failed"))
			}
			NormalizeToolOutcome(outcome, e.effectiveRedactor())
			return *outcome, cerr
		}
		msg := redactOutcomeText(e.effectiveRedactor(), execErr.Error())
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
	if err := e.finalizeInternalToolSuccess(ctx, run.ID, toolName, res, outcome); err != nil {
		msg := redactOutcomeText(e.effectiveRedactor(), err.Error())
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		_ = e.Store.UpdateToolInvocation(ctx, inv)
		outcome.Status = agents.ToolStatusFailed
		outcome.Error = msg
		outcome.Output = internalErrorOutput(toolName, msg)
		return finish(inv.ID, msg)
	}
	if len(outcome.ArtifactIDs) > 0 {
		inv.StdoutArtifactID = outcome.ArtifactIDs[0]
	}
	if err := e.appendObservedTechFromInternalTool(ctx, run.ID, node.ID, toolName, canonicalArgs); err != nil {
		return *outcome, err
	}
	if err := e.emitLiveOASTCampaignTriggers(ctx, run, node, toolName, canonicalArgs, output); err != nil {
		return *outcome, err
	}
	return finish(inv.ID, "")
}

// toolCallHardTimeout is the per-tool-call liveness backstop: no single tool
// call may block a worker longer than this, regardless of the tool's own
// timeouts (or lack of one). Generous on purpose — it catches genuine hangs
// (dead socket, wedged sandbox), not normal long-running scans/exploits. A
// package var so tests can shorten it.
var toolCallHardTimeout = 10 * time.Minute

// isHardToolTimeout reports that a tool call blew the hard per-call timeout
// while the parent run context is still live — i.e. the call wedged, the run
// did not. A cancelled/expired parent is a real shutdown, not a tool hang.
func isHardToolTimeout(parentCtx, callCtx context.Context) bool {
	return parentCtx.Err() == nil && callCtx.Err() == context.DeadlineExceeded
}

// hardTimeoutOutcome is the failed tool result surfaced when a call is cut off by
// the hard timeout, so the agent sees a failed tool and re-plans instead of the
// worker loop wedging (the node is not failed).
func (e *Engine) hardTimeoutOutcome() agents.ToolCallOutcome {
	var o agents.ToolCallOutcome
	o.Status = agents.ToolStatusFailed
	o.Error = "tool call exceeded hard timeout"
	o.SanitizedArguments = "{}"
	NormalizeToolOutcome(&o, e.effectiveRedactor())
	return o
}

func (e *Engine) executeToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, nonce, approvalID string) (agents.ToolCallOutcome, error) {
	_ = nonce
	var outcome agents.ToolCallOutcome
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		return outcome, err
	}
	if operatorOnlyAgentToolDenied(call.Name) {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "operator-only action is not agent-callable"
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	if spec, ok := LookupInternalTool(call.Name); ok && spec.OperatorOnly {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "operator-only action is not agent-callable"
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	if err := e.validateSpecialistToolCall(ctx, run, node, call); err != nil {
		return e.denySpecialistRoleTool(ctx, run, node, call.Name, err)
	}
	if err := e.enforceResearchRoleToolPolicy(ctx, run, node, call); err != nil {
		return e.denySpecialistRoleTool(ctx, run, node, call.Name, err)
	}
	if _, internal := LookupInternalTool(call.Name); !internal && !manifestToolAllowsRole(call.Name, node.AgentRole) {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = fmt.Sprintf("tool %q is not allowed for role %q", call.Name, node.AgentRole)
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	input, err := decodeWorkerNodeInput(node)
	if err != nil {
		return outcome, err
	}
	nodePolicy := playbookPolicy(input)
	if nodePolicy.Enforce && !nodePolicy.Allowed[call.Name] {
		return e.denyPlaybookTool(ctx, run, node, call.Name, "tool is not in the playbook node allowlist")
	}
	if err := e.checkToolCaps(ctx, run, node.ID); err != nil {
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
		if isOutOfScopeTargetErr(err) {
			return e.outOfScopeTargetOutcome(err), nil
		}
		return outcome, err
	}
	if err := e.reserveToolAttributionCaps(ctx, run, node, call.Arguments); err != nil {
		return outcome, err
	}
	manifest, args, resolved, policyErr := resolveInvocationPolicy(call)
	if policyErr == nil {
		missing, cerr := e.cleanupPlanMissing(ctx, run, node, call.Name, nodePolicy, resolved.ActionClass)
		if cerr != nil {
			return outcome, cerr
		}
		if missing {
			return e.denyPlaybookTool(ctx, run, node, call.Name, "cleanup_plan_missing: persistence/destructive action has no declared cleanup plan")
		}
	}
	guardDenied, guardKey := e.toolLoopGuardDenies(ctx, run, node, call.Name, canonicalToolCallArgs(call.Arguments))
	if guardDenied {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "duplicate tool call on unchanged state"
		outcome.ErrorCode = "duplicate_tool_call"
		outcome.Retryable = false
		outcome.Hint = "change arguments or wait for durable state to change"
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		eventTool := e.auditToolName(call.Name)
		if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_call", domain.EventActorTool, eventTool, map[string]any{
			"node_id":   node.ID,
			"tool_name": eventTool,
		}); err != nil {
			return outcome, err
		}
		payload := map[string]any{
			"node_id":    node.ID,
			"tool_name":  eventTool,
			"status":     outcome.Status,
			"error_code": outcome.ErrorCode,
		}
		e.recordToolMetrics(ctx, run, node, call.Name, "", &outcome, false)
		if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, eventTool, payload); err != nil {
			return outcome, err
		}
		return outcome, nil
	}
	eventTool := e.auditToolName(call.Name)
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_call", domain.EventActorTool, eventTool, map[string]any{
		"node_id":   node.ID,
		"tool_name": eventTool,
	}); err != nil {
		return outcome, err
	}
	res, execErr := e.Tools.Execute(ctx, req)
	if execErr != nil && ctx.Err() != nil {
		return outcome, ctx.Err()
	}
	// Trusted-lab auto-approve for http_fetch: when a sandbox tool pauses for
	// owner approval and the engagement opted in, decide the approval approved
	// and re-execute so the run does not stall on a per-request approval. The
	// approval record is still created and decided for audit. For any other
	// tool, or when not opted in, this is a no-op and the normal owner-approval
	// pause below takes over.
	if execErr != nil {
		var apprErr *toolexec.ApprovalRequiredError
		if errors.As(execErr, &apprErr) {
			hint := apprErr.Approval
			ensured, eerr := e.ensurePendingToolApproval(ctx, run, node, call, apprErr.ApprovalID, &hint)
			if eerr != nil {
				return outcome, eerr
			}
			if e.autoApproveSandboxTool(ctx, run, &req, call, ensured.Approval) {
				res, execErr = e.Tools.Execute(ctx, req)
				if execErr != nil && ctx.Err() != nil {
					return outcome, ctx.Err()
				}
			}
		}
	}
	if execErr != nil {
		var apprErr *toolexec.ApprovalRequiredError
		switch {
		case errors.As(execErr, &apprErr):
			hint := apprErr.Approval
			ensured, eerr := e.ensurePendingToolApproval(ctx, run, node, call, apprErr.ApprovalID, &hint)
			if eerr != nil {
				return outcome, eerr
			}
			outcome.Status = agents.ToolStatusNeedsApproval
			outcome.ApprovalID = ensured.Approval.ID
		case errors.Is(execErr, toolexec.ErrDenied), errors.Is(execErr, toolexec.ErrScopeDenied), errors.Is(execErr, toolexec.ErrCapReached):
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
	e.applyManifestToolResultProtocol(ctx, run.ID, call.Name, &outcome)
	provenanceLinked := e.recordManifestToolResultProvenance(ctx, run, node, call.Name, res.Invocation, call.Arguments, &outcome)
	if outcome.Status == agents.ToolStatusDone || outcome.Status == agents.ToolStatusFailed {
		e.toolLoopGuardRecord(guardKey)
	}
	payload := map[string]any{
		"node_id":       node.ID,
		"tool_name":     eventTool,
		"status":        outcome.Status,
		"invocation_id": res.Invocation.ID,
		"approval_id":   outcome.ApprovalID,
	}
	if outcome.ErrorCode != "" {
		payload["error_code"] = outcome.ErrorCode
	}
	if execErr != nil {
		payload["error"] = truncateRunes(redactOutcomeText(e.effectiveRedactor(), execErr.Error()), maxEventTextRunes)
	}
	e.recordToolMetrics(ctx, run, node, call.Name, res.Invocation.ID, &outcome, provenanceLinked)
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, eventTool, payload); err != nil {
		return outcome, err
	}
	if policyErr == nil && e.Attack != nil && outcome.Status != agents.ToolStatusNeedsApproval {
		status := "failed"
		switch outcome.Status {
		case agents.ToolStatusDone:
			status = "done"
		case agents.ToolStatusDenied:
			status = "denied"
		}
		if herr := e.recordToolAttackHook(ctx, run, node, manifest, args, resolved, res.Invocation, outcome.ArtifactIDs, status, nodePolicy); herr != nil {
			return outcome, herr
		}
	}
	if execErr == nil && outcome.Status == agents.ToolStatusDone && isReconTopologyTool(call.Name) {
		e.ingestReconTopology(ctx, run, node, call.Name, res.Output)
	}
	return outcome, nil
}

func (e *Engine) executeApprovedToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID string) (agents.ToolCallOutcome, error) {
	return e.executeApprovedToolCallWithState(ctx, run, node, call, approvalID, "", false)
}

func (e *Engine) executeApprovedToolCallWithState(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID, expectedHash string, hashCanonical bool) (agents.ToolCallOutcome, error) {
	var outcome agents.ToolCallOutcome
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		return outcome, err
	}
	if operatorOnlyAgentToolDenied(call.Name) {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "operator-only action is not agent-callable"
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	if spec, ok := LookupInternalTool(call.Name); ok && spec.OperatorOnly {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = "operator-only action is not agent-callable"
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	if err := e.validateSpecialistToolCall(ctx, run, node, call); err != nil {
		return e.denySpecialistRoleTool(ctx, run, node, call.Name, err)
	}
	if err := e.enforceResearchRoleToolPolicy(ctx, run, node, call); err != nil {
		return e.denySpecialistRoleTool(ctx, run, node, call.Name, err)
	}
	if _, internal := LookupInternalTool(call.Name); !internal && !manifestToolAllowsRole(call.Name, node.AgentRole) {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = fmt.Sprintf("tool %q is not allowed for role %q", call.Name, node.AgentRole)
		outcome.SanitizedArguments = "{}"
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	input, err := decodeWorkerNodeInput(node)
	if err != nil {
		return outcome, err
	}
	nodePolicy := playbookPolicy(input)
	if nodePolicy.Enforce && !nodePolicy.Allowed[call.Name] {
		return e.denyPlaybookTool(ctx, run, node, call.Name, "tool is not in the playbook node allowlist")
	}
	if err := e.checkToolCaps(ctx, run, node.ID); err != nil {
		return outcome, err
	}
	if e.isInternalTool(call.Name) {
		toolCtx := ctx
		if strings.TrimSpace(expectedHash) != "" || hashCanonical {
			toolCtx = withExpectedInternalApprovalHash(ctx, expectedHash, hashCanonical)
		}
		return e.executeInternalToolCall(toolCtx, run, node, call, "", approvalID, true)
	}
	if e.Tools == nil {
		return outcome, errors.New("engine: tool runner is not configured")
	}
	// Resolve engagement topology and policy context before consuming the
	// approval: a topology/policy error must not burn a still-valid approval.
	// The request (TargetHost/SegmentID) is bound to the same call the approval
	// hash verification below covers.
	req, err := e.loadToolContext(ctx, run, node, call, approvalID)
	if err != nil {
		if isOutOfScopeTargetErr(err) {
			return e.outOfScopeTargetOutcome(err), nil
		}
		return outcome, err
	}
	if err := e.reserveToolAttributionCaps(ctx, run, node, call.Arguments); err != nil {
		return outcome, err
	}
	manifest, args, resolved, policyErr := resolveInvocationPolicy(call)
	if policyErr == nil {
		missing, cerr := e.cleanupPlanMissing(ctx, run, node, call.Name, nodePolicy, resolved.ActionClass)
		if cerr != nil {
			return outcome, cerr
		}
		if missing {
			return e.denyPlaybookTool(ctx, run, node, call.Name, "cleanup_plan_missing: persistence/destructive action has no declared cleanup plan")
		}
	}
	approval, denial, aerr := e.validateAndConsumeExternalApproval(ctx, run, node, call, approvalID, expectedHash, hashCanonical)
	if aerr != nil {
		return outcome, aerr
	}
	if denial != "" {
		outcome.Status = agents.ToolStatusDenied
		outcome.Error = denial
		NormalizeToolOutcome(&outcome, e.effectiveRedactor())
		return outcome, nil
	}
	req.ApprovalID = approval.ID
	eventTool := e.auditToolName(call.Name)
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_call", domain.EventActorTool, eventTool, map[string]any{
		"node_id":     node.ID,
		"tool_name":   eventTool,
		"approval_id": approval.ID,
	}); err != nil {
		return outcome, err
	}
	res, execErr := e.Tools.Execute(ctx, req)
	if execErr != nil && ctx.Err() != nil {
		return outcome, ctx.Err()
	}
	if execErr != nil {
		var apprErr *toolexec.ApprovalRequiredError
		switch {
		case errors.As(execErr, &apprErr):
			return outcome, fmt.Errorf("engine: approved tool %q unexpectedly requires approval again: %w", call.Name, execErr)
		case errors.Is(execErr, toolexec.ErrApprovalInvalid):
			return outcome, fmt.Errorf("engine: approval %q is invalid: %w", approval.ID, execErr)
		case errors.Is(execErr, toolexec.ErrDenied), errors.Is(execErr, toolexec.ErrScopeDenied), errors.Is(execErr, toolexec.ErrCapReached):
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
	e.applyManifestToolResultProtocol(ctx, run.ID, call.Name, &outcome)
	provenanceLinked := e.recordManifestToolResultProvenance(ctx, run, node, call.Name, res.Invocation, call.Arguments, &outcome)
	payload := map[string]any{
		"node_id":       node.ID,
		"tool_name":     eventTool,
		"status":        outcome.Status,
		"invocation_id": res.Invocation.ID,
		"approval_id":   approval.ID,
	}
	if outcome.ErrorCode != "" {
		payload["error_code"] = outcome.ErrorCode
	}
	if execErr != nil {
		payload["error"] = truncateRunes(redactOutcomeText(e.effectiveRedactor(), execErr.Error()), maxEventTextRunes)
	}
	e.recordToolMetrics(ctx, run, node, call.Name, res.Invocation.ID, &outcome, provenanceLinked)
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, eventTool, payload); err != nil {
		return outcome, err
	}
	if policyErr == nil && e.Attack != nil && outcome.Status != agents.ToolStatusNeedsApproval {
		status := "failed"
		switch outcome.Status {
		case agents.ToolStatusDone:
			status = "done"
		case agents.ToolStatusDenied:
			status = "denied"
		}
		if herr := e.recordToolAttackHook(ctx, run, node, manifest, args, resolved, res.Invocation, outcome.ArtifactIDs, status, nodePolicy); herr != nil {
			return outcome, herr
		}
	}
	if execErr == nil && outcome.Status == agents.ToolStatusDone && isReconTopologyTool(call.Name) {
		e.ingestReconTopology(ctx, run, node, call.Name, res.Output)
	}
	return outcome, nil
}

// toolResultMessageFromOutcome mirrors the agents worker tool_result message
// format so persisted manual results are indistinguishable from live ones.
func toolResultMessageFromOutcome(call providers.ToolCall, outcome agents.ToolCallOutcome, nonce string) providers.Message {
	content, isError := renderToolResultContent(outcome)
	return providers.Message{Role: providers.RoleTool, Content: []providers.ContentPart{{
		Type:       "tool_result",
		ToolCallID: call.ID,
		ToolName:   call.Name,
		Output:     agents.WrapUntrusted(nonce, "tool_result", content),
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

// toolClassNonRetryable reports whether an action/approval class may produce a
// target or control-plane side effect that must not be retried automatically
// after an interruption (write, persistence, destructive, remote execution,
// cloud write, etc.).
func toolClassNonRetryable(class string) bool {
	class = strings.ToLower(strings.TrimSpace(class))
	if class == "" {
		return false
	}
	if class == "exploit" || class == policy.ApprovalClassCryptoTransfer {
		return true
	}
	return policy.IsDangerousApprovalClass(class)
}

// toolCallWriteOrPersistence classifies a dangling tool call using the same
// tool-catalog/internal metadata the executor uses. Unknown read-only calls
// return false; malformed internal metadata fails closed as non-retryable.
func (e *Engine) toolCallWriteOrPersistence(ctx context.Context, call providers.ToolCall) bool {
	name := strings.TrimSpace(call.Name)
	if spec, ok := LookupInternalTool(name); ok {
		canonical := json.RawMessage(canonicalToolCallArgs(call.Arguments))
		meta, err := internalToolPolicyMetaContext(ctx, spec, canonical)
		if err != nil {
			return true
		}
		if toolClassNonRetryable(meta.ApprovalClass) {
			return true
		}
		if cls, ok := meta.ActionClasses[meta.ActionKey]; ok && toolClassNonRetryable(cls) {
			return true
		}
		if cls, ok := meta.ActionClasses["_default"]; ok && toolClassNonRetryable(cls) {
			return true
		}
		return false
	}
	manifest, ok := toolcatalog.Get(name)
	if !ok {
		return false
	}
	args := map[string]any{}
	if trimmed := strings.TrimSpace(call.Arguments); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &args); err != nil {
			return toolClassNonRetryable(manifest.ApprovalClass)
		}
	}
	if action, ok := args["action"].(string); ok && strings.TrimSpace(action) != "" {
		if cls, ok := manifest.ActionClasses[strings.TrimSpace(action)]; ok && toolClassNonRetryable(cls) {
			return true
		}
	}
	if cls, ok := manifest.ActionClasses["_default"]; ok && toolClassNonRetryable(cls) {
		return true
	}
	legacyHighRisk := func(risk string) bool {
		switch strings.ToLower(strings.TrimSpace(risk)) {
		case "high", "critical":
			return true
		}
		return false
	}
	resolved, err := toolcatalog.ActionPolicyForManifest(manifest, args)
	if err != nil {
		return toolClassNonRetryable(manifest.ApprovalClass) || legacyHighRisk(manifest.Risk)
	}
	if toolClassNonRetryable(resolved.ActionClass) || toolClassNonRetryable(resolved.ApprovalClass) {
		return true
	}
	// Fail closed for legacy execution-capable manifests (for example
	// arbitrary-script runners) that predate approval metadata: high/critical
	// risk without any resolved class must not be auto-retried after an
	// interruption, while medium/low read manifests (http_fetch, scanners)
	// retain their retry behavior.
	return resolved.ActionClass == "" && resolved.ApprovalClass == "" && legacyHighRisk(manifest.Risk)
}

// danglingWriteActionInterrupted reports whether call is a write/persistence
// action matching a durable interrupted invocation for this run/node. Such a
// call may have partially executed before the crash and must not be replayed
// automatically.
func (e *Engine) danglingWriteActionInterrupted(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall) (bool, error) {
	if e == nil || e.Store == nil || run == nil || node == nil {
		return false, nil
	}
	if !e.toolCallWriteOrPersistence(ctx, call) {
		return false, nil
	}
	invs, err := e.Store.ListToolInvocationsByRun(ctx, run.ID)
	if err != nil {
		return false, fmt.Errorf("engine: list tool invocations for recovery: %w", err)
	}
	wantTool := strings.TrimSpace(call.Name)
	for i := range invs {
		inv := invs[i]
		if inv.NodeID != node.ID || inv.ToolName != wantTool {
			continue
		}
		switch inv.Status {
		case domain.InvocationInterrupted, domain.InvocationRunning, domain.InvocationApproved:
			return true, nil
		}
	}
	return false, nil
}

type approvalAwaitMeta struct {
	Hash         string
	Canonical    bool
	EventPending bool
}

func (e *Engine) saveAwaitingApproval(ctx context.Context, engagementID string, node *domain.Node, call providers.ToolCall, approvalID, nonce string) error {
	return e.saveAwaitingApprovalWithMeta(ctx, engagementID, node, call, approvalID, nonce, approvalAwaitMeta{})
}

func (e *Engine) saveAwaitingApprovalWithMeta(ctx context.Context, engagementID string, node *domain.Node, call providers.ToolCall, approvalID, nonce string, meta approvalAwaitMeta) error {
	args := call.Arguments
	if isInternalToolName(call.Name) {
		sanitized, err := e.sanitizeInternalCallArgs(ctx, engagementID, call.Name, call.Arguments)
		if err != nil {
			return fmt.Errorf("engine: sanitize internal tool args for awaiting approval: %w", err)
		}
		args = sanitized
	}
	st := workerNodeState{
		Phase:                "awaiting_approval",
		ApprovalID:           approvalID,
		ApprovalHash:         meta.Hash,
		HashCanonical:        meta.Canonical,
		ApprovalEventPending: meta.EventPending,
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

type approvalWaitInfo struct {
	NodeID       string
	ApprovalID   string
	ApprovalHash string
	ToolName     string
}

func approvalAwaitInfoFromNode(node domain.Node) (workerNodeState, approvalWaitInfo, bool) {
	var st workerNodeState
	if strings.TrimSpace(node.OutputJSON) == "" {
		return st, approvalWaitInfo{}, false
	}
	if err := json.Unmarshal([]byte(node.OutputJSON), &st); err != nil {
		return st, approvalWaitInfo{}, false
	}
	if st.Phase != "awaiting_approval" || strings.TrimSpace(st.ApprovalID) == "" {
		return st, approvalWaitInfo{}, false
	}
	info := approvalWaitInfo{NodeID: node.ID, ApprovalID: st.ApprovalID, ApprovalHash: st.ApprovalHash}
	if st.ToolCall != nil {
		info.ToolName = st.ToolCall.Name
	}
	return st, info, true
}

func approvalCheckpointExtra(infos []approvalWaitInfo) map[string]any {
	extra := map[string]any{"reason": "approval_required"}
	ids := make([]string, 0, len(infos))
	for _, info := range infos {
		ids = append(ids, info.ApprovalID)
	}
	if len(infos) > 0 {
		first := infos[0]
		extra["node_id"] = first.NodeID
		extra["approval_id"] = first.ApprovalID
		extra["approval_hash"] = first.ApprovalHash
		extra["pending_approval_id"] = first.ApprovalID
		extra["pending_approval_ids"] = ids
	}
	return extra
}

func (e *Engine) appendApprovalRequestedEvent(ctx context.Context, runID string, info approvalWaitInfo) error {
	return e.appendEvent(ctx, &runID, info.NodeID, "approval_requested", domain.EventActorSystem, "", map[string]any{
		"run_id":        runID,
		"node_id":       info.NodeID,
		"approval_id":   info.ApprovalID,
		"approval_hash": info.ApprovalHash,
		"tool_name":     info.ToolName,
	})
}

// emitPendingApprovalEventsLocked emits deferred approval_requested events for
// parallel waiting nodes and returns every waiting approval state. The caller
// holds stateMu (or is the sole serial writer).
func (e *Engine) emitPendingApprovalEventsLocked(ctx context.Context, runID string) ([]approvalWaitInfo, error) {
	nodes, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("engine: list nodes for approval events: %w", err)
	}
	infos := make([]approvalWaitInfo, 0)
	for i := range nodes {
		node := nodes[i]
		if node.Status != domain.NodeWaitingApproval {
			continue
		}
		st, info, ok := approvalAwaitInfoFromNode(node)
		if !ok {
			continue
		}
		infos = append(infos, info)
		if !st.ApprovalEventPending {
			continue
		}
		if err := e.appendApprovalRequestedEvent(ctx, runID, info); err != nil {
			return nil, err
		}
		st.ApprovalEventPending = false
		b, merr := json.Marshal(st)
		if merr != nil {
			return nil, fmt.Errorf("engine: encode approval state: %w", merr)
		}
		node.OutputJSON = string(b)
		node.UpdatedAt = e.now()
		if err := e.Store.UpdateNode(ctx, node); err != nil {
			return nil, fmt.Errorf("engine: persist approval event state: %w", err)
		}
	}
	return infos, nil
}

func (e *Engine) emitPendingApprovalEventsWithCheckpoint(ctx context.Context, run *domain.Run) error {
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	infos, err := e.emitPendingApprovalEventsLocked(ctx, run.ID)
	if err != nil {
		return err
	}
	if len(infos) == 0 {
		return nil
	}
	return e.saveCheckpointLocked(ctx, run, "awaiting_approval", approvalCheckpointExtra(infos))
}

type ensuredToolApproval struct {
	Approval  *domain.Approval
	Hash      string
	Canonical bool
}

func effectivePolicyBindingJSON(pol domain.EngagementPolicy) (string, error) {
	binding := map[string]any{
		"approval_mode":             string(pol.ApprovalMode),
		"campaign_rules_json":       pol.CampaignRulesJSON,
		"caps_json":                 pol.CapsJSON,
		"step_up_classes_json":      pol.StepUpClassesJSON,
		"allowed_capabilities_json": pol.AllowedCapabilitiesJSON,
		"allowed_packs_tools":       pol.AllowedPacksTools,
		"passive_sources_enabled":   pol.PassiveSourcesEnabled,
		"auto_web_research":         pol.AutoWebResearch,
		"cve_watch_enabled":         pol.CVEWatchEnabled,
		"max_rate_per_min":          pol.MaxRatePerMin,
		"l3_gateway_enabled":        pol.L3GatewayEnabled,
		"cloud_enabled":             pol.CloudEnabled,
		"phase3_enabled":            pol.Phase3Enabled,
		"lab_profiles":              pol.LabProfiles,
	}
	b, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func proposedString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func proposedBool(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		switch t := v.(type) {
		case bool:
			return t
		case string:
			return strings.EqualFold(strings.TrimSpace(t), "true")
		}
	}
	return false
}

func decodeJSONUseNumber(raw string) (any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

func canonicalJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func proposedActionHasToolRunnerBinding(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	v, ok := decodeJSONUseNumber(raw)
	if !ok {
		return false
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return false
	}
	// toolexec.requestApproval always embeds these fields in its proposed
	// action preview; engine-created minimal previews do not.
	for _, k := range []string{"scope_rule_count", "sandbox_limits", "normalized_argv"} {
		if _, exists := obj[k]; exists {
			return true
		}
	}
	return false
}

func proposedActionMatchesCall(raw string, call providers.ToolCall) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	v, ok := decodeJSONUseNumber(raw)
	if !ok {
		return false
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if rawTool, exists := obj["tool"]; exists {
		tool, _ := rawTool.(string)
		if tool != call.Name {
			return false
		}
	}
	if rawArgs, exists := obj["args"]; exists {
		callArgs, ok := decodeJSONUseNumber(call.Arguments)
		if !ok {
			return false
		}
		if canonicalJSONString(rawArgs) != canonicalJSONString(callArgs) {
			return false
		}
	}
	return true
}

// computeEngineToolApprovalHash computes the shared canonical approval hash
// (policy.CanonicalApprovalHash via approvalhash.Compute) binding engagement,
// effective action class/policy, validated args, preview image digest/network
// mode and the current engagement policy configuration.
func (e *Engine) computeEngineToolApprovalHash(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, apr *domain.Approval) (string, error) {
	if run == nil {
		return "", errors.New("engine: run is nil for approval hash")
	}
	pol, err := e.loadPolicy(ctx, run.EngagementID)
	if err != nil {
		return "", err
	}
	policyJSON, err := effectivePolicyBindingJSON(pol)
	if err != nil {
		return "", err
	}
	proposed := map[string]any{}
	rawProposed := ""
	risk := "medium"
	if apr != nil {
		// The approval service masks sensitive text (e.g. IPs) in the stored
		// ProposedActionJSON. Hash over the sanitized form so the value computed
		// at request time (over the raw proposal) matches the value recomputed on
		// resume (over the stored, sanitized proposal). The sanitizer is
		// idempotent, so applying it to an already-sanitized proposal is a no-op.
		rawProposed = strings.TrimSpace(apr.ProposedActionJSON)
		if e.Store != nil {
			rawProposed = strings.TrimSpace(e.Store.SanitizeText(rawProposed))
		}
		if apr.Risk != "" {
			risk = apr.Risk
		}
		if rawProposed != "" {
			if v, ok := decodeJSONUseNumber(rawProposed); ok {
				if obj, ok := v.(map[string]any); ok && obj != nil {
					proposed = obj
				}
			}
		}
	}
	if r := proposedString(proposed, "risk"); r != "" {
		risk = r
	}
	effective := toolcatalog.EffectivePolicy{
		ApprovalClass:    proposedString(proposed, "approval_class", "approvalClass"),
		ActionKey:        proposedString(proposed, "action_key", "actionKey"),
		Risk:             risk,
		Class:            proposedString(proposed, "class"),
		LabProfile:       proposedString(proposed, "lab_profile", "labProfile"),
		LabOnly:          proposedBool(proposed, "lab_only"),
		NetworkMode:      proposedString(proposed, "network_mode", "networkMode"),
		RequiresApproval: true,
	}
	if _, ok := proposed["requires_approval"]; ok {
		effective.RequiresApproval = proposedBool(proposed, "requires_approval")
	}
	if effective.ActionKey == "" {
		effective.ActionKey = "_default"
	}
	imageRef := proposedString(proposed, "image_ref", "image")
	imageDigest := proposedString(proposed, "image_id", "image_digest", "imageDigest")
	networkMode := proposedString(proposed, "network_mode", "networkMode")
	l3Raw := json.RawMessage(nil)
	if v, ok := proposed["l3_policy"]; ok {
		if b, merr := json.Marshal(v); merr == nil {
			l3Raw = json.RawMessage(b)
		}
	}
	credScope := proposedString(proposed, "credential_ref", "credential_scope")
	accountScope := proposedString(proposed, "cloud_account_id", "account_scope")
	actionRefs := []string(nil)
	if act := proposedString(proposed, "action"); act != "" {
		actionRefs = []string{act}
	} else if argsObj, ok := decodeJSONUseNumber(call.Arguments); ok {
		if m, ok := argsObj.(map[string]any); ok {
			if act := proposedString(m, "action"); act != "" {
				actionRefs = []string{act}
			}
		}
	}
	previewCanon := ""
	if rawProposed != "" {
		previewCanon = canonicalJSONString(proposed)
	}
	callArgs := json.RawMessage(call.Arguments)
	if strings.TrimSpace(call.Arguments) == "" {
		callArgs = json.RawMessage(`{}`)
	}
	return approvalhash.Compute(approvalhash.Binding{
		EngagementID:    run.EngagementID,
		ToolName:        call.Name,
		ValidatedArgs:   callArgs,
		EffectivePolicy: effective,
		ImageRef:        imageRef,
		ImageDigest:     imageDigest,
		NetworkMode:     networkMode,
		L3PolicyJSON:    l3Raw,
		CredentialScope: credScope,
		AccountScope:    accountScope,
		ActionRefs:      actionRefs,
		Extra: map[string]string{
			"policy_binding":  policyJSON,
			"proposed_action": previewCanon,
			"node_id":         node.ID,
		},
	})
}

// ensurePendingToolApproval creates or reuses a pending tool_invocation
// approval through the shared approval.Service with a canonical hash. An
// existing pending row with a non-empty issuer hash is preserved (legacy/M6-M7
// toolrunner bindings); an empty hash is filled with the canonical hash.
func (e *Engine) ensurePendingToolApproval(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID string, hint *domain.Approval) (*ensuredToolApproval, error) {
	svc := e.effectiveApprovals()
	if svc == nil {
		return nil, errors.New("engine: approval service is not configured")
	}
	approvalID = strings.TrimSpace(approvalID)
	now := e.now()
	if approvalID != "" {
		existing, err := e.Store.GetApproval(ctx, approvalID)
		if err == nil {
			if existing.Status != domain.ApprovalPending {
				return nil, fmt.Errorf("%w: approval %s is %s", approval.ErrApprovalInvalid, existing.ID, existing.Status)
			}
			if existing.RunID != "" && existing.RunID != run.ID {
				return nil, fmt.Errorf("%w: approval %s belongs to run %s", approval.ErrApprovalInvalid, existing.ID, existing.RunID)
			}
			if existing.NodeID != "" && existing.NodeID != node.ID {
				return nil, fmt.Errorf("%w: approval %s belongs to node %s", approval.ErrApprovalInvalid, existing.ID, existing.NodeID)
			}
			hash := strings.TrimSpace(existing.InvocationHash)
			canonical := false
			computed, cerr := e.computeEngineToolApprovalHash(ctx, run, node, call, existing)
			switch {
			case cerr != nil:
				if hash == "" {
					return nil, fmt.Errorf("engine: compute approval hash: %w", cerr)
				}
			case hash == "":
				if err := e.Store.SetPendingApprovalInvocationHash(ctx, existing.ID, computed); err != nil {
					return nil, fmt.Errorf("engine: fill approval hash: %w", err)
				}
				existing.InvocationHash = computed
				hash = computed
				canonical = true
			case hash == computed:
				canonical = true
			}
			if hash == "" {
				return nil, fmt.Errorf("engine: approval %s has no invocation hash", existing.ID)
			}
			return &ensuredToolApproval{Approval: existing, Hash: hash, Canonical: canonical}, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("engine: load approval: %w", err)
		}
	}
	candidate := domain.Approval{Risk: "medium"}
	if hint != nil {
		candidate = *hint
		if candidate.Risk == "" {
			candidate.Risk = "medium"
		}
	}
	if strings.TrimSpace(candidate.ProposedActionJSON) == "" {
		args := json.RawMessage(call.Arguments)
		if strings.TrimSpace(call.Arguments) == "" {
			args = json.RawMessage(`{}`)
		}
		b, merr := json.Marshal(map[string]any{"tool": call.Name, "args": args})
		if merr != nil {
			return nil, fmt.Errorf("engine: encode approval preview: %w", merr)
		}
		candidate.ProposedActionJSON = string(b)
	}
	hash, err := e.computeEngineToolApprovalHash(ctx, run, node, call, &candidate)
	if err != nil {
		return nil, fmt.Errorf("engine: compute approval hash: %w", err)
	}
	if existingList, lerr := e.Store.ListApprovalsByRun(ctx, run.ID); lerr != nil {
		return nil, fmt.Errorf("engine: list approvals for reuse: %w", lerr)
	} else {
		for i := range existingList {
			a := existingList[i]
			if a.Status != domain.ApprovalPending || a.NodeID != node.ID || a.InvocationHash != hash {
				continue
			}
			if a.ApprovalKind != "" && a.ApprovalKind != domain.ApprovalKindToolInvocation {
				continue
			}
			aprCopy := a
			return &ensuredToolApproval{Approval: &aprCopy, Hash: hash, Canonical: true}, nil
		}
	}
	id := approvalID
	if id == "" {
		id = uuid.NewString()
	}
	desc := strings.TrimSpace(candidate.Description)
	if desc == "" {
		desc = fmt.Sprintf("%s tool %s requires approval", candidate.Risk, call.Name)
	}
	created, rerr := svc.Request(ctx, approval.RequestInput{
		ID:                 id,
		EngagementID:       run.EngagementID,
		ApprovalKind:       domain.ApprovalKindToolInvocation,
		RunID:              run.ID,
		NodeID:             node.ID,
		ToolInvocationID:   candidate.ToolInvocationID,
		Description:        desc,
		Risk:               candidate.Risk,
		ProposedActionJSON: candidate.ProposedActionJSON,
		InvocationHash:     hash,
		RequestedAt:        now,
		ExpiresAt:          now.Add(approval.DefaultActionApprovalTTL),
	})
	if rerr != nil {
		return nil, fmt.Errorf("engine: request approval: %w", rerr)
	}
	return &ensuredToolApproval{Approval: created, Hash: hash, Canonical: true}, nil
}

func approvalWaitForNode(node *domain.Node) approvalWaitInfo {
	_, info, _ := approvalAwaitInfoFromNode(*node)
	return info
}

func (e *Engine) waitForApproval(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID, nonce string) error {
	approvalID = strings.TrimSpace(approvalID)
	hash := ""
	canonical := false
	if e.isInternalTool(call.Name) {
		apr, err := e.Store.GetApproval(ctx, approvalID)
		if err != nil {
			return fmt.Errorf("engine: load internal tool approval: %w", err)
		}
		if apr.Status != domain.ApprovalPending {
			return fmt.Errorf("engine: internal tool approval %s is %s", apr.ID, apr.Status)
		}
		hash = apr.InvocationHash
	} else {
		ensured, err := e.ensurePendingToolApproval(ctx, run, node, call, approvalID, nil)
		if err != nil {
			return err
		}
		if ensured.Approval == nil {
			return errors.New("engine: approval request returned no pending approval")
		}
		approvalID = ensured.Approval.ID
		hash = ensured.Hash
		canonical = ensured.Canonical
	}
	parallel := isParallelNodeContext(ctx)
	if !parallel {
		fresh, err := e.Store.GetRun(ctx, run.ID)
		if err != nil {
			return err
		}
		if fresh.Status == domain.RunStopped {
			return errStopped
		}
		if fresh.StopRequested {
			if err := e.markStopped(ctx, fresh); err != nil {
				return err
			}
			return errStopped
		}
	}
	if err := e.saveAwaitingApprovalWithMeta(ctx, run.EngagementID, node, call, approvalID, nonce, approvalAwaitMeta{
		Hash:         hash,
		Canonical:    canonical,
		EventPending: parallel,
	}); err != nil {
		return err
	}
	if parallel {
		return &parallelApprovalPause{nodeID: node.ID, approvalID: approvalID, approvalHash: hash, toolName: call.Name}
	}
	info := approvalWaitForNode(node)
	if err := e.appendApprovalRequestedEvent(ctx, run.ID, info); err != nil {
		return err
	}
	if err := e.saveCheckpoint(ctx, run, "awaiting_approval", approvalCheckpointExtra([]approvalWaitInfo{info})); err != nil {
		return err
	}
	return errWaitingApproval
}

// pauseForApprovalsLocked marks the run paused with reason approval_required
// after all ready/running work is done (caller holds stateMu). Waiting nodes
// remain waiting_approval; checkpoint phase stays awaiting_approval.
func (e *Engine) pauseForApprovalsLocked(ctx context.Context, run *domain.Run) (bool, error) {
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
	infos, err := e.emitPendingApprovalEventsLocked(ctx, run.ID)
	if err != nil {
		return false, err
	}
	if run.Status != domain.RunPaused {
		run.Status = domain.RunPaused
		if err := e.Store.UpdateRun(ctx, *run); err != nil {
			return false, fmt.Errorf("engine: update run paused for approval: %w", err)
		}
	}
	if err := e.saveCheckpointLocked(ctx, run, "awaiting_approval", approvalCheckpointExtra(infos)); err != nil {
		return false, err
	}
	payload := map[string]any{
		"run_id": run.ID,
		"reason": "approval_required",
	}
	if len(infos) > 0 {
		payload["node_id"] = infos[0].NodeID
		payload["approval_id"] = infos[0].ApprovalID
		payload["approval_hash"] = infos[0].ApprovalHash
	}
	if err := e.appendEvent(ctx, &run.ID, "", "run_paused", domain.EventActorSystem, "", payload); err != nil {
		return false, err
	}
	return false, nil
}

func (e *Engine) pauseForApprovals(ctx context.Context, run *domain.Run) error {
	var stoppedNow bool
	var err error
	func() {
		if e != nil {
			e.stateMu.Lock()
			defer e.stateMu.Unlock()
		}
		stoppedNow, err = e.pauseForApprovalsLocked(ctx, run)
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

func (e *Engine) validateAndConsumeExternalApproval(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall, approvalID, expectedHash string, hashCanonical bool) (*domain.Approval, string, error) {
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		return nil, "approval id is required", nil
	}
	apr, err := e.Store.GetApproval(ctx, approvalID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Sprintf("approval %q not found", approvalID), nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("engine: load approval: %w", err)
	}
	if apr.Status != domain.ApprovalApproved {
		if apr.Status == domain.ApprovalExpired {
			return nil, fmt.Sprintf("approval %q expired", approvalID), nil
		}
		return nil, fmt.Sprintf("approval %q is %s", approvalID, apr.Status), nil
	}
	if apr.RunID != "" && apr.RunID != run.ID {
		return nil, fmt.Sprintf("approval %q belongs to run %q", approvalID, apr.RunID), nil
	}
	if apr.NodeID != "" && apr.NodeID != node.ID {
		return nil, fmt.Sprintf("approval %q belongs to node %q", approvalID, apr.NodeID), nil
	}
	now := e.now()
	if !apr.ExpiresAt.IsZero() && !now.Before(apr.ExpiresAt) {
		return nil, fmt.Sprintf("approval %q expired", approvalID), nil
	}
	// The stored ProposedActionJSON is sanitized at rest (e.g. target IPs are
	// masked to [REDACTED-IP] by the approval service), while the replayed call
	// carries the real arguments. Compare like-for-like by applying the same
	// text sanitizer to the call before matching, so an in-scope IP target does
	// not spuriously fail the value check. The per-call integrity guarantee is
	// still enforced by the invocation-hash binding below and, for tool-runner
	// approvals, re-verified against the real arguments inside toolexec.
	matchCall := call
	if e.Store != nil {
		matchCall.Arguments = e.Store.SanitizeText(call.Arguments)
	}
	if !proposedActionMatchesCall(apr.ProposedActionJSON, matchCall) {
		return nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
	}
	expected := strings.TrimSpace(expectedHash)
	if expected != "" && hashCanonical {
		computed, cerr := e.computeEngineToolApprovalHash(ctx, run, node, call, apr)
		if cerr != nil {
			return nil, "", fmt.Errorf("engine: compute approval hash: %w", cerr)
		}
		if computed != expected {
			return nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
		}
	}
	if expected == "" {
		computed, cerr := e.computeEngineToolApprovalHash(ctx, run, node, call, apr)
		if cerr != nil {
			return nil, "", fmt.Errorf("engine: compute approval hash: %w", cerr)
		}
		if computed == apr.InvocationHash {
			expected = computed
		} else {
			if !proposedActionHasToolRunnerBinding(apr.ProposedActionJSON) {
				return nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
			}
			expected = apr.InvocationHash
		}
	}
	if expected == "" {
		return nil, fmt.Sprintf("approval %q has no invocation hash", approvalID), nil
	}
	svc := e.effectiveApprovals()
	if svc == nil {
		return nil, "", errors.New("engine: approval service is not configured")
	}
	refID := strings.TrimSpace(apr.ToolInvocationID)
	if refID == "" {
		refID = apr.ID
	}
	if _, cerr := svc.Consume(ctx, apr.ID, expected, "engine", "invocation:"+refID); cerr != nil {
		switch {
		case errors.Is(cerr, approval.ErrApprovalConsumed):
			return nil, fmt.Sprintf("approval %q was already used or consumed", approvalID), nil
		case errors.Is(cerr, approval.ErrApprovalExpired):
			return nil, fmt.Sprintf("approval %q expired", approvalID), nil
		case errors.Is(cerr, approval.ErrApprovalHashMismatch):
			return nil, fmt.Sprintf("approval %q does not match invocation", approvalID), nil
		case errors.Is(cerr, approval.ErrApprovalInvalid):
			return nil, fmt.Sprintf("approval %q is invalid", approvalID), nil
		default:
			return nil, "", fmt.Errorf("engine: consume approval %q: %w", apr.ID, cerr)
		}
	}
	return apr, "", nil
}

// executeWorkerNode runs one worker agent node from durable state, including
// approval resume, dangling tool-call resolution, tool callback execution and
// AgentReport -> case item persistence.
func (e *Engine) executeWorkerNode(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if err := e.validateNodeRoleContext(ctx, run, node); err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	if err := e.guardBoundary(ctx, run.ID, node.ID); err != nil {
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	var state workerNodeState
	if trimmed := strings.TrimSpace(node.OutputJSON); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &state); err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: decode node state: %w", err))
		}
	}
	awaiting := node.Status == domain.NodeWaitingApproval || state.Phase == "awaiting_approval"
	input, err := decodeWorkerNodeInput(node)
	if err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	if !awaiting {
		if err := e.markPlaybookRunNodeStatus(ctx, run, input, domain.PlaybookRunRunning, ""); err != nil {
			return e.failNode(ctx, run, node.ID, err)
		}
	}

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
		if err := e.Store.ExpireApprovals(ctx, e.now()); err != nil {
			return fmt.Errorf("engine: expire approvals: %w", err)
		}
		apr, err := e.Store.GetApproval(ctx, state.ApprovalID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: approval %q not found", state.ApprovalID))
			}
			return fmt.Errorf("engine: load approval: %w", err)
		}
		call := providers.ToolCall{ID: state.ToolCall.ID, Name: state.ToolCall.Name, Arguments: state.ToolCall.Arguments}
		switch apr.Status {
		case domain.ApprovalPending:
			if node.Status != domain.NodeWaitingApproval {
				node.Status = domain.NodeWaitingApproval
				node.UpdatedAt = e.now()
				if err := e.Store.UpdateNode(ctx, *node); err != nil {
					return fmt.Errorf("engine: restore waiting approval node: %w", err)
				}
			}
			if isParallelNodeContext(ctx) {
				return &parallelApprovalPause{nodeID: node.ID, approvalID: apr.ID, approvalHash: state.ApprovalHash, toolName: call.Name}
			}
			return errWaitingApproval
		case domain.ApprovalApproved:
			if err := startAttempt(); err != nil {
				return err
			}
			outcome, err := e.executeApprovedToolCallWithState(ctx, run, node, call, apr.ID, state.ApprovalHash, state.HashCanonical)
			if err != nil {
				if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return e.failNode(ctx, run, node.ID, err)
			}
			// ponytail: if the approved resume could not consume the approval
			// (value/hash mismatch, already-used, etc.), fail the node with the
			// denial text instead of silently clearing state and letting the
			// worker LLM re-request approval — that oscillated run <-> paused
			// forever with the same stuck approval_id in node.OutputJSON.
			if outcome.Status == agents.ToolStatusDenied {
				denial := strings.ToLower(outcome.Error)
				// An approval that lapsed while the run waited, or that a
				// competing resume already consumed, is a "ask again" case, not
				// a hard node failure (a failed node fails the whole run).
				if !strings.Contains(denial, "expired") && !strings.Contains(denial, "already used or consumed") {
					denialErr := fmt.Errorf("engine: approved tool %q denied on resume: %s", call.Name, strings.TrimSpace(outcome.Error))
					node.OutputJSON = "{}"
					node.UpdatedAt = e.now()
					if uerr := e.Store.UpdateNode(ctx, *node); uerr != nil {
						return fmt.Errorf("engine: clear awaiting approval state: %w", uerr)
					}
					return e.failNode(ctx, run, node.ID, denialErr)
				}
				// The approval lapsed while the run sat paused (operator pause,
				// watchdog pause): not a hard failure. Feed the denial back to
				// the worker so it asks for a fresh approval, exactly like the
				// ApprovalExpired branch below.
				if strings.Contains(denial, "expired") {
					outcome.ErrorCode = "approval_expired"
				} else {
					outcome.ErrorCode = "approval_consumed"
				}
				if outcome.Hint == "" {
					outcome.Hint = "request a fresh approval"
				}
				NormalizeToolOutcome(&outcome, e.effectiveRedactor())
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
			reason := strings.TrimSpace(apr.Reason)
			if reason == "" {
				if apr.Status == domain.ApprovalExpired {
					reason = "approval expired"
				} else {
					reason = "approval denied by operator"
				}
			}
			deniedOutcome := agents.ToolCallOutcome{
				Status:             agents.ToolStatusDenied,
				Error:              reason,
				SanitizedArguments: "{}",
			}
			if apr.Status == domain.ApprovalExpired {
				deniedOutcome.ErrorCode = "approval_expired"
				deniedOutcome.Hint = "request a fresh approval"
			} else {
				deniedOutcome.ErrorCode = "approval_denied"
				deniedOutcome.Hint = "operator denied the approval request"
			}
			NormalizeToolOutcome(&deniedOutcome, e.effectiveRedactor())
			content, isError := renderToolResultContent(deniedOutcome)
			msg := providers.Message{Role: providers.RoleTool, Content: []providers.ContentPart{{
				Type:       "tool_result",
				ToolCallID: call.ID,
				ToolName:   call.Name,
				Output:     agents.WrapUntrusted(nonce, "tool_denied", content),
				IsError:    isError,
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
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: approval %q has unsupported status %q", apr.ID, apr.Status))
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
		blocked, berr := e.danglingWriteActionInterrupted(ctx, run, node, call)
		if berr != nil {
			return e.failNode(ctx, run, node.ID, berr)
		}
		if blocked {
			outcome := agents.ToolCallOutcome{
				Status:    agents.ToolStatusFailed,
				Error:     "tool call was interrupted before completion; write/persistence action is not retried automatically",
				ErrorCode: "interrupted_not_retried",
				Retryable: false,
				Hint:      "verify no partial side effects before requesting the action again",
			}
			NormalizeToolOutcome(&outcome, e.effectiveRedactor())
			eventTool := e.auditToolName(call.Name)
			if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, eventTool, map[string]any{
				"node_id":    node.ID,
				"tool_name":  eventTool,
				"status":     outcome.Status,
				"error_code": outcome.ErrorCode,
			}); err != nil {
				return err
			}
			if err := appendPersisted(ctx, toolResultMessageFromOutcome(call, outcome, nonce)); err != nil {
				return err
			}
			continue
		}
		outcome, err := e.executeToolCall(ctx, run, node, call, nonce, "")
		if err != nil {
			if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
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
			return e.waitForApproval(ctx, run, node, call, outcome.ApprovalID, nonce)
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
	instructions := strings.TrimSpace(input.Instructions)
	if instructions == "" {
		instructions = node.Title
	}
	instructions = playbookInstructions(instructions, input)
	caseItems, err := e.Store.ListCaseItemsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: list case items: %w", err)
	}
	caseJSON, err := json.Marshal(caseItems)
	if err != nil {
		return fmt.Errorf("engine: encode case digest: %w", err)
	}
	pol, err := e.loadPolicy(ctx, run.EngagementID)
	if err != nil {
		return e.failNode(ctx, run, node.ID, err)
	}
	var initial []providers.Message
	if len(messages) > 0 {
		initial = messages
	}
	knownFindingTitles := []string{}
	seenKnownTitle := map[string]bool{}
	addKnownTitle := func(raw string) {
		title := strings.TrimSpace(raw)
		key := strings.ToLower(title)
		if title == "" || seenKnownTitle[key] {
			return
		}
		seenKnownTitle[key] = true
		knownFindingTitles = append(knownFindingTitles, title)
	}
	if runFindings, ferr := e.Store.ListFindingsByRun(ctx, run.ID); ferr != nil {
		return fmt.Errorf("engine: load run findings for worker: %w", ferr)
	} else {
		for _, f := range runFindings {
			addKnownTitle(f.Title)
		}
	}
	if caseItems, cerr := e.Store.ListCaseItemsByRun(ctx, run.ID); cerr != nil {
		return fmt.Errorf("engine: load run case findings for worker: %w", cerr)
	} else {
		for _, item := range caseItems {
			if item.Kind == domain.CaseFinding {
				addKnownTitle(item.Title)
			}
		}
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
		EngagementID:       run.EngagementID,
		RunID:              run.ID,
		NodeID:             node.ID,
		Role:               node.AgentRole,
		Goal:               run.Goal,
		Instructions:       instructions,
		SuccessCriteria:    strings.TrimSpace(input.SuccessCriteria),
		CaseDigest:         string(caseJSON),
		UntrustedDigest:    "",
		ToolSpecs:          toolSpecsForNode(node.AgentRole, input, pol),
		ToolGuidance:       e.roleToolGuidanceFor(ctx, run.EngagementID, node.AgentRole),
		KnownFindingTitles: knownFindingTitles,
		AllowReportRepair:  true,
		Nonce:              nonce,
		InitialMessages:    initial,
		MaxIterations:      workerMaxIterationsForRole(node.AgentRole, pol.AutoApproveHTTPFetch),
		TrustedLab:         pol.AutoApproveHTTPFetch,
		ExecuteTool: func(callCtx context.Context, call providers.ToolCall) (agents.ToolCallOutcome, error) {
			tctx, cancel := context.WithTimeout(callCtx, toolCallHardTimeout)
			defer cancel()
			outcome, err := e.executeToolCall(tctx, run, node, call, nonce, "")
			if err != nil && isHardToolTimeout(callCtx, tctx) {
				return e.hardTimeoutOutcome(), nil
			}
			return outcome, err
		},
		SanitizeToolCallArguments: func(callCtx context.Context, call providers.ToolCall) (string, error) {
			return e.safeInternalHistoryArgs(callCtx, run, call), nil
		},
		OnMessage: func(mctx context.Context, msg providers.Message) error {
			return appendPersisted(mctx, msg)
		},
	}
	set := e.agentSet(run, node.ID)
	res, err := set.RunWorker(ctx, req)
	if err != nil {
		var pending *agents.ToolApprovalPendingError
		if errors.As(err, &pending) {
			if strings.TrimSpace(pending.ApprovalID) == "" {
				return e.failNode(ctx, run, node.ID, errors.New("engine: tool approval pending without approval id"))
			}
			return e.waitForApproval(ctx, run, node, pending.ToolCall, pending.ApprovalID, nonce)
		}
		if errors.Is(err, errPaused) || errors.Is(err, errStopped) || errors.Is(err, errWaitingApproval) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A worker that hit a turn/budget valve is re-plannable, not fatal: mark
		// the node terminal and let the scheduler re-plan or converge.
		if errors.Is(err, agents.ErrWorkerBudgetExhausted) {
			return e.exhaustNode(ctx, run, node, err)
		}
		return e.failNode(ctx, run, node.ID, err)
	}

	if res.TrapDetected {
		signals := append([]string(nil), res.TrapSignals...)
		_ = e.appendEvent(ctx, &run.ID, node.ID, "prompt_injection_trap_detected", domain.EventActorSystem, "", map[string]any{
			"node_id": node.ID,
			"role":    node.AgentRole,
			"reason":  truncateRunes(res.TrapReason, 120),
			"signals": signals,
		})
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
	canonical, err := e.prepareReportCanonical(ctx, run, node, report, items)
	if err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("promote report findings: %w", err))
	}
	node.Status = domain.NodeDone
	node.OutputJSON = string(outputJSON)
	node.UpdatedAt = now
	if err := e.Store.CompleteAgentNodeWithCanonical(ctx, node.ID, string(outputJSON), items, canonical.Findings, canonical.Evidence, canonical.POCs, now); err != nil {
		return fmt.Errorf("engine: complete worker node transactionally: %w", err)
	}
	// Trusted-lab: deterministically replay each new http PoC against the live
	// target so a passing replay promotes the candidate finding to verified.
	e.enqueueTrustedLabPOCReplays(ctx, run, node, canonical.POCs)
	nodeDonePayload := map[string]any{
		"node_id":      node.ID,
		"role":         node.AgentRole,
		"title":        node.Title,
		"summary":      truncateRunes(report.Summary, maxEventTextRunes),
		"observations": len(report.Observations),
		"hypotheses":   len(report.Hypotheses),
		"findings":     len(report.Findings),
		"chains":       len(report.Chains),
	}
	if observedTech := sanitizeObservedTech(agentObservedTechSpecs(report.ObservedTech)); len(observedTech) > 0 {
		nodeDonePayload["observed_tech"] = observedTech
	}
	if res.TrapDetected {
		nodeDonePayload["trap_detected"] = true
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "node_done", domain.EventActorSystem, "", nodeDonePayload); err != nil {
		return err
	}
	if len(report.Chains) > 0 {
		e.persistReportChains(ctx, run, node, report.Chains)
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
