package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

// Structured specialist role policy error codes. Callers can inspect
// RolePolicyError.Code (or match the stable code substring in Error()) to
// distinguish capability gates from live-target denials.
const (
	RolePolicyCodeLabContextRequired     = "lab_context_required"
	RolePolicyCodeREAProviderUnavailable = "rea_provider_unavailable"
	RolePolicyCodeLiveTargetNotAllowed   = "live_target_not_allowed"
	RolePolicyCodeToolNotAllowedForRole  = "tool_not_allowed_for_role"
	RolePolicyCodeInvalidWorkerRole      = "invalid_worker_role"
)

// RolePolicyError is the structured error returned by specialist role and
// capability gates. Error() always includes the stable Code string.
type RolePolicyError struct {
	Role   string
	Code   string
	Reason string
}

func (e *RolePolicyError) Error() string {
	if e == nil {
		return "engine: specialist role policy error"
	}
	if e.Reason == "" {
		return fmt.Sprintf("engine: role %s: %s", e.Role, e.Code)
	}
	return fmt.Sprintf("engine: role %s: %s: %s", e.Role, e.Code, e.Reason)
}

// WorkerRoleContext carries the runtime capability contexts required by the
// specialist worker roles. Task 7/8 wire actual lab/REA contexts; the zero
// value fails closed for both specialist roles.
type WorkerRoleContext struct {
	HasLabContext  bool
	HasREAProvider bool
}

// WorkerRoleContextProvider resolves specialist capability contexts for a run
// node. Returning the zero value fails closed.
type WorkerRoleContextProvider interface {
	RoleCapabilityContext(ctx context.Context, run *domain.Run, node *domain.Node) WorkerRoleContext
}

func isSpecialistRole(role string) bool {
	return role == agents.RoleLabReplay || role == agents.RoleREAAnalyst
}

// AgentRoleAllowedForNode applies the specialist capability gates for a node
// role. lab_replay fails closed with lab_context_required without lab context;
// rea_analyst fails closed with rea_provider_unavailable without a configured
// REA provider. Existing non-specialist roles are unaffected.
func AgentRoleAllowedForNode(role string, hasLabContext, hasREAProvider bool) error {
	switch role {
	case agents.RoleLabReplay:
		if !hasLabContext {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeLabContextRequired,
				Reason: "lab_replay requires an isolated lab context",
			}
		}
		return nil
	case agents.RoleREAAnalyst:
		if !hasREAProvider {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeREAProviderUnavailable,
				Reason: "rea_analyst requires a configured REA provider/artifact context",
			}
		}
		return nil
	case agents.RoleSupervisor, agents.RolePlanner, agents.RoleRecon, agents.RoleAnalyst,
		agents.RoleExploit, agents.RoleVerifier, agents.RoleReporter, agents.RoleCurator,
		agents.RoleDistiller, agents.RoleAssistant,
		agents.RoleCodeAnalyst, agents.RoleVulnResearcher, agents.RoleExploitDev, agents.RolePOCVerifier,
		agents.RoleAPTOperator, agents.RoleExploitResearcher, agents.RoleAutonomousSupervisor:
		return nil
	default:
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeInvalidWorkerRole,
			Reason: "invalid worker role",
		}
	}
}

func workerRoleAllowed(role string, hasLabContext, hasREAProvider bool) error {
	if !agents.ValidWorkerRole(role) {
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeInvalidWorkerRole,
			Reason: "invalid worker role",
		}
	}
	return AgentRoleAllowedForNode(role, hasLabContext, hasREAProvider)
}

func validateNodeRole(role string, hasLabContext, hasREAProvider bool) error {
	return workerRoleAllowed(role, hasLabContext, hasREAProvider)
}

func (e *Engine) workerRoleContexts(ctx context.Context, run *domain.Run, node *domain.Node) WorkerRoleContext {
	if e == nil || e.WorkerRoleContexts == nil || run == nil || node == nil {
		return WorkerRoleContext{}
	}
	return e.WorkerRoleContexts.RoleCapabilityContext(ctx, run, node)
}

func (e *Engine) validateNodeRoleContext(ctx context.Context, run *domain.Run, node *domain.Node) error {
	if node == nil {
		return &RolePolicyError{Code: RolePolicyCodeInvalidWorkerRole, Reason: "node is nil"}
	}
	rc := e.workerRoleContexts(ctx, run, node)
	return validateNodeRole(node.AgentRole, rc.HasLabContext, rc.HasREAProvider)
}

// AgentRoleAllowsLiveTarget reports whether a role may operate against live
// engagement target scope/network. Both specialist roles always return false.
func AgentRoleAllowsLiveTarget(role string) bool {
	return !isSpecialistRole(role)
}

// ValidateSpecialistRoleTarget rejects specialist role operations that target
// live engagement host/scope/network.
func ValidateSpecialistRoleTarget(role, targetHost string, isLiveScope bool) error {
	if !isSpecialistRole(role) {
		return nil
	}
	if strings.TrimSpace(targetHost) != "" && isLiveScope {
		return liveTargetPolicyError(role, fmt.Sprintf("target %q belongs to live engagement scope", targetHost))
	}
	return nil
}

func liveTargetPolicyError(role, detail string) error {
	reason := "live target host/scope/network access is forbidden for specialist roles"
	if strings.TrimSpace(detail) != "" {
		reason = detail + "; " + reason
	}
	return &RolePolicyError{Role: role, Code: RolePolicyCodeLiveTargetNotAllowed, Reason: reason}
}

// Specialist role tool allowlists. Both roles are intentionally narrow and
// fail closed for any live target/engagement tool.
var labReplayAllowedInternalTools = map[string]struct{}{
	"lab_service_start":     {},
	"lab_service_stop":      {},
	"lab_service_status":    {},
	"lab_service_action":    {},
	"lab_service_reconcile": {},
	"campaign_lab_start":    {},
	"campaign_lab_replay":   {},
	"campaign_lab_stop":     {},
	"lab_replay_start":      {},
	"lab_replay_replay":     {},
	"lab_replay_stop":       {},
	"platform_lab_plan":     {},
}

var reaAnalystAllowedInternalTools = map[string]struct{}{
	"rea_analyze_artifact":  {},
	"rea_query_evidence":    {},
	"app_capability_status": {},
	"coverage_import":       {},
	"evidence_import":       {},
}

// reaAnalystDeniedTools are hard-denied for the rea_analyst role even if a
// future manifest or internal-tool registration accidentally lists the role.
// The role is offline/artifact-only: it never executes dynamic/live target,
// exploit, shell, payment, lab or evidence-capture tools; evidence capture
// belongs to exploit/verifier with approval.
var reaAnalystDeniedTools = map[string]struct{}{
	"adb_action":                {},
	"frida_action":              {},
	"objection_action":          {},
	"android_ui_action":         {},
	"mitm_capture":              {},
	"iap_server_replay":         {},
	"platform_evidence_capture": {},
	"evidence_capture":          {},
	"capture_evidence":          {},
	"target_evidence_capture":   {},
	"platform_impact_proof":     {},
	"platform_lab_plan":         {},
	"poc_runner":                {},
	"http_fetch":                {},
	"web_fetch":                 {},
	"web_search":                {},
	"kb_search":                 {},
	"interactsh_poll":           {},
	"metasploit_run":            {},
	"winrm_powershell":          {},
	"impacket_action":           {},
	"pacu_action":               {},
}

func reaAnalystToolDenied(name string) bool {
	if _, denied := reaAnalystDeniedTools[name]; denied {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, marker := range []string{
		"adb_", "adb_action", "frida_", "frida_action", "objection", "android_ui_",
		"mitm", "lab_service_", "campaign_lab_", "lab_replay_", "evidence_capture",
		"capture_evidence", "target_evidence_capture", "exploit", "shell",
		"live_target", "live_payment", "payment", "poc_runner", "iap_server_replay",
		"platform_impact_proof", "platform_capture", "platform_lab", "platform_evidence",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ToolAllowed reports whether toolName is allowed by the static role policy for
// role. Specialist roles only allow their lab/REA/evidence/coverage internal
// tools and lab/offline manifests explicitly restricted to that specialist
// role. Existing worker roles keep their catalog/internal-tool allowlists.
func (e *Engine) ToolAllowed(role, toolName string) bool {
	role = strings.TrimSpace(role)
	toolName = strings.TrimSpace(toolName)
	if role == "" || toolName == "" {
		return false
	}
	switch role {
	case agents.RoleLabReplay:
		if _, ok := labReplayAllowedInternalTools[toolName]; ok {
			return true
		}
		if spec, ok := LookupInternalTool(toolName); ok && internalToolAllowsRole(spec.Roles, role) {
			return true
		}
		if m, ok := toolcatalog.Get(toolName); ok {
			return specialistManifestAllowed(role, m)
		}
		return false
	case agents.RoleREAAnalyst:
		if reaAnalystToolDenied(toolName) {
			return false
		}
		if _, ok := reaAnalystAllowedInternalTools[toolName]; ok {
			return true
		}
		if spec, ok := LookupInternalTool(toolName); ok && internalToolAllowsRole(spec.Roles, role) {
			return true
		}
		if m, ok := toolcatalog.Get(toolName); ok {
			return specialistManifestAllowed(role, m)
		}
		return false
	default:
		if spec, ok := LookupInternalTool(toolName); ok {
			return internalToolAllowsRole(spec.Roles, role)
		}
		if m, ok := toolcatalog.Get(toolName); ok {
			return roleInList(m.AllowedRoles, role)
		}
		return false
	}
}

func roleInList(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func specialistManifestAllowed(role string, m toolcatalog.Manifest) bool {
	if !roleInList(m.AllowedRoles, role) {
		return false
	}
	switch role {
	case agents.RoleLabReplay:
		return manifestLabScoped(m)
	case agents.RoleREAAnalyst:
		switch strings.TrimSpace(m.NetworkMode) {
		case "offline", "none", "local", "lab_isolated", "lab_windows", "cloud_lab":
			return true
		}
		return false
	default:
		return false
	}
}

func manifestLabScoped(m toolcatalog.Manifest) bool {
	if !m.LabOnly && strings.TrimSpace(m.LabProfile) == "" {
		return false
	}
	switch strings.TrimSpace(m.NetworkMode) {
	case "offline", "none", "lab_isolated", "lab_windows", "cloud_lab":
		return true
	}
	return false
}

func manifestUsesLiveNetwork(m toolcatalog.Manifest) bool {
	switch strings.TrimSpace(m.NetworkMode) {
	case "none", "offline", "lab_isolated", "lab_windows", "cloud_lab":
		return false
	default:
		return true
	}
}

func internalToolMetaUsesLiveNetwork(meta policy.ToolMeta) bool {
	switch strings.TrimSpace(meta.NetworkMode) {
	case "none", "offline", "local", "lab_isolated", "lab_windows", "cloud_lab":
		return false
	default:
		return true
	}
}

// researchRolePolicyApplies reports whether the static role matrix for U5
// research/report roles must be enforced at the execute path. Existing worker
// roles keep their historical executor behavior.
func researchRolePolicyApplies(role string) bool {
	switch role {
	case agents.RoleCodeAnalyst, agents.RoleVulnResearcher, agents.RoleExploitDev, agents.RolePOCVerifier:
		return true
	}
	return false
}

func orchestrationResearchBoundaryRole(role string) bool {
	switch role {
	case agents.RoleSupervisor, agents.RolePlanner, agents.RoleReporter, agents.RoleCurator:
		return true
	}
	return false
}

// enforceResearchRoleToolPolicy denies cross-role tool calls before any
// sandbox/runner/internal executor is invoked. Research roles only see their
// role-allowlisted tools; orchestration/report roles never receive research or
// sandbox tools (while retaining their own already-registered orchestration
// tool allowlists).
func (e *Engine) enforceResearchRoleToolPolicy(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall) error {
	if node == nil {
		return nil
	}
	role := strings.TrimSpace(node.AgentRole)
	toolName := strings.TrimSpace(call.Name)
	researchRole := researchRolePolicyApplies(role)
	boundaryRole := orchestrationResearchBoundaryRole(role) && toolName != ""
	if !researchRole && !boundaryRole {
		return nil
	}
	if toolName == "" {
		return &RolePolicyError{Role: role, Code: RolePolicyCodeToolNotAllowedForRole, Reason: "tool name is required"}
	}
	if !e.ToolAllowed(role, toolName) {
		return &RolePolicyError{Role: role, Code: RolePolicyCodeToolNotAllowedForRole,
			Reason: fmt.Sprintf("tool %q is not allowed for role %q", toolName, role)}
	}
	// Research exploit/verifier roles may invoke approval-gated poc_runner only
	// against isolated lab replica engagement context, never production/live.
	if researchRole && toolName == "poc_runner" {
		if e == nil || e.Store == nil || run == nil {
			return &RolePolicyError{Role: role, Code: RolePolicyCodeToolNotAllowedForRole,
				Reason: "poc_runner for research roles requires lab replica engagement context"}
		}
		eng, err := e.Store.GetEngagement(ctx, run.EngagementID)
		if err != nil || eng == nil || eng.Environment.Effective() != domain.EnvironmentLab {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return &RolePolicyError{Role: role, Code: RolePolicyCodeToolNotAllowedForRole,
				Reason: "poc_runner for research roles is restricted to isolated lab replicas"}
		}
	}
	return nil
}

// validateSpecialistToolCall enforces the specialist capability gate, role
// allowlist, lab/artifact-only network scope, and live-target scope rejection
// before any tool executor is invoked. Non-specialist roles are unaffected.
func (e *Engine) validateSpecialistToolCall(ctx context.Context, run *domain.Run, node *domain.Node, call providers.ToolCall) error {
	if node == nil || !isSpecialistRole(node.AgentRole) {
		return nil
	}
	role := node.AgentRole
	rc := e.workerRoleContexts(ctx, run, node)
	if err := validateNodeRole(role, rc.HasLabContext, rc.HasREAProvider); err != nil {
		return err
	}
	toolName := strings.TrimSpace(call.Name)
	if toolName == "" {
		return &RolePolicyError{Role: role, Code: RolePolicyCodeToolNotAllowedForRole, Reason: "tool name is required"}
	}
	manifest, hasManifest := toolcatalog.Get(toolName)
	spec, hasSpec := LookupInternalTool(toolName)
	if !e.ToolAllowed(role, toolName) {
		if hasManifest && manifestUsesLiveNetwork(manifest) {
			return liveTargetPolicyError(role, fmt.Sprintf("tool %q targets the live engagement network", toolName))
		}
		if hasSpec {
			if meta, err := internalToolPolicyMeta(spec, json.RawMessage(call.Arguments)); err == nil && internalToolMetaUsesLiveNetwork(meta) {
				return liveTargetPolicyError(role, fmt.Sprintf("tool %q is not lab/artifact-scoped", toolName))
			}
		}
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeToolNotAllowedForRole,
			Reason: fmt.Sprintf("tool %q is not allowed for specialist role", toolName),
		}
	}
	if hasManifest {
		if manifestUsesLiveNetwork(manifest) || !specialistManifestAllowed(role, manifest) {
			return liveTargetPolicyError(role, fmt.Sprintf("tool %q targets the live engagement network", toolName))
		}
	}
	if hasSpec {
		if meta, err := internalToolPolicyMeta(spec, json.RawMessage(call.Arguments)); err == nil && internalToolMetaUsesLiveNetwork(meta) {
			return liveTargetPolicyError(role, fmt.Sprintf("tool %q targets the live engagement network", toolName))
		}
	}
	live, err := e.toolCallTargetsLiveScope(ctx, run.EngagementID, call.Arguments)
	if err != nil {
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeLiveTargetNotAllowed,
			Reason: "unable to verify specialist target against live engagement scope",
		}
	}
	if live {
		return liveTargetPolicyError(role, fmt.Sprintf("tool %q targets live engagement scope", toolName))
	}
	return nil
}

// toolCallTargetsLiveScope reports whether tool arguments mention a host/URL
// that maps to a live engagement asset or scope rule.
func (e *Engine) toolCallTargetsLiveScope(ctx context.Context, engagementID, rawArgs string) (bool, error) {
	targets := extractToolCallTargets(rawArgs)
	if len(targets) == 0 {
		return false, nil
	}
	if e == nil || e.Store == nil {
		return false, errors.New("engine: store is not configured")
	}
	assets, err := e.Store.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return false, fmt.Errorf("engine: list assets for specialist scope check: %w", err)
	}
	scopeRules, err := e.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return false, fmt.Errorf("engine: list scope rules for specialist scope check: %w", err)
	}
	var matcher *scope.Matcher
	if len(scopeRules) > 0 {
		matcher, err = scope.Compile(scopeRules)
		if err != nil {
			return false, fmt.Errorf("engine: compile scope rules for specialist scope check: %w", err)
		}
	}
	for _, raw := range targets {
		host := normalizeTargetCandidate(raw)
		for _, asset := range assets {
			for _, candidate := range []string{asset.IP, asset.Hostname, asset.Name} {
				if host != "" && strings.EqualFold(host, normalizeTargetCandidate(candidate)) {
					return true, nil
				}
			}
		}
		if matcher == nil {
			continue
		}
		if strings.Contains(raw, "://") {
			if matcher.CheckURL(raw).Allowed {
				return true, nil
			}
			continue
		}
		if matcher.CheckURL("http://"+raw+"/").Allowed || matcher.CheckURL("https://"+raw+"/").Allowed {
			return true, nil
		}
		if host != "" {
			for _, port := range []int{80, 443} {
				if matcher.CheckHost(host, port).Allowed {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func extractToolCallTargets(rawArgs string) []string {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil
	}
	var out []string
	collectToolCallTargets(value, 0, &out)
	return out
}

func collectToolCallTargets(value any, depth int, out *[]string) {
	if depth > 8 {
		return
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return
	}
	for key, raw := range obj {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "target", "host", "hostname", "dc", "domain", "url", "endpoint", "base_url":
			switch v := raw.(type) {
			case string:
				if s := strings.TrimSpace(v); s != "" {
					*out = append(*out, s)
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						*out = append(*out, strings.TrimSpace(s))
					}
				}
			}
		case "targets", "urls", "hosts", "domains":
			if arr, ok := raw.([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						*out = append(*out, strings.TrimSpace(s))
					}
				}
			}
		default:
			collectToolCallTargets(raw, depth+1, out)
		}
	}
}

func normalizeTargetCandidate(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func (e *Engine) denySpecialistRoleTool(ctx context.Context, run *domain.Run, node *domain.Node, toolName string, cause error) (agents.ToolCallOutcome, error) {
	var outcome agents.ToolCallOutcome
	reason := redactOutcomeText(e.effectiveRedactor(), cause.Error())
	eventTool := e.auditToolName(toolName)
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_denied", domain.EventActorSystem, "", map[string]any{
		"node_id":   node.ID,
		"tool_name": eventTool,
		"reason":    truncateRunes(reason, maxEventTextRunes),
	}); err != nil {
		return outcome, err
	}
	outcome.Status = agents.ToolStatusDenied
	outcome.Error = reason
	outcome.SanitizedArguments = "{}"
	NormalizeToolOutcome(&outcome, e.effectiveRedactor())
	e.recordToolMetrics(ctx, run, node, toolName, "", &outcome, false)
	if err := e.appendEvent(ctx, &run.ID, node.ID, "tool_result", domain.EventActorTool, eventTool, map[string]any{
		"node_id":   node.ID,
		"tool_name": eventTool,
		"status":    agents.ToolStatusDenied,
		"error":     truncateRunes(reason, maxEventTextRunes),
	}); err != nil {
		return outcome, err
	}
	return outcome, nil
}
