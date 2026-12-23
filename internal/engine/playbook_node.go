package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/argvgate"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/providers"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

// compiledPlanApply carries the deterministic compiled-plan wiring into
// applyPlan: compiled node-ID aliases and the per-node ATT&CK context.
type compiledPlanApply struct {
	Aliases          map[string]string
	TechniqueContext []map[string]string
	Meta             compiledPlanInput
}

// decodeCompiledPlanInput reports whether a plan node carries a compiled
// playbook plan. A missing/null compiled_plan is the legacy planner path.
func decodeCompiledPlanInput(node *domain.Node) (compiledPlanInput, bool, error) {
	var input compiledPlanInput
	if node == nil {
		return input, false, nil
	}
	raw := strings.TrimSpace(node.InputJSON)
	if raw == "" || raw == "{}" {
		return input, false, nil
	}
	var probe struct {
		CompiledPlan json.RawMessage `json:"compiled_plan"`
	}
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return input, false, fmt.Errorf("engine: decode node input: %w", err)
	}
	if len(probe.CompiledPlan) == 0 || strings.EqualFold(strings.TrimSpace(string(probe.CompiledPlan)), "null") {
		return input, false, nil
	}
	if err := json.Unmarshal([]byte(raw), &input); err != nil {
		return input, false, fmt.Errorf("engine: decode compiled playbook plan input: %w", err)
	}
	return input, true, nil
}

// executeCompiledPlanNode materializes a compiled playbook plan without any
// Planner/LLM call. Compiled refs are resolved through the deterministic
// TechniqueContext node_id -> plan-node alias map, never by title.
func (e *Engine) executeCompiledPlanNode(ctx context.Context, run *domain.Run, node *domain.Node, input compiledPlanInput) error {
	if e == nil || e.Playbooks == nil {
		return e.failNode(ctx, run, node.ID, errors.New("engine: playbook service is not configured"))
	}
	var plan agents.PlanResult
	if err := json.Unmarshal(input.CompiledPlan, &plan); err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: decode compiled plan: %w", err))
	}
	if err := agents.ValidatePlan(plan); err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: invalid compiled plan: %w", err))
	}
	if err := validatePlanToolIntents(plan); err != nil {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: invalid compiled plan: %w", err))
	}
	if len(input.TechniqueContext) != len(plan.AddNodes) {
		return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: compiled plan technique context has %d entries for %d nodes", len(input.TechniqueContext), len(plan.AddNodes)))
	}
	aliases := make(map[string]string, len(plan.AddNodes))
	for i, n := range plan.AddNodes {
		nodeID := strings.TrimSpace(input.TechniqueContext[i]["node_id"])
		if nodeID == "" {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: compiled plan node %d has no node_id in technique context", i))
		}
		if _, dup := aliases[nodeID]; dup {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: duplicate compiled node_id %q", nodeID))
		}
		aliases[nodeID] = strings.TrimSpace(n.Title)
	}
	if strings.TrimSpace(input.PlaybookRunID) != "" {
		if err := e.Playbooks.MarkRunStatus(ctx, input.PlaybookRunID, run.ID, string(domain.PlaybookRunRunning), ""); err != nil {
			return e.failNode(ctx, run, node.ID, fmt.Errorf("engine: mark playbook run running: %w", err))
		}
	}
	if err := e.markNodeRunning(ctx, run, node); err != nil {
		return err
	}
	now := e.now()
	created, cancelled, err := e.applyPlan(ctx, run, node, plan, string(input.CompiledPlan), now, &compiledPlanApply{
		Aliases:          aliases,
		TechniqueContext: input.TechniqueContext,
		Meta:             input,
	})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return e.failNode(ctx, run, node.ID, err)
	}
	nodeIDs := make([]string, 0, len(created))
	titles := make([]string, 0, len(created))
	for _, c := range created {
		nodeIDs = append(nodeIDs, c.NodeID)
		titles = append(titles, c.Title)
	}
	if err := e.appendEvent(ctx, &run.ID, node.ID, "plan_created", domain.EventActorSystem, "", map[string]any{
		"plan_node_id":       node.ID,
		"node_ids":           nodeIDs,
		"titles":             titles,
		"rationale":          truncateRunes(plan.Rationale, maxEventTextRunes),
		"cancelled_node_ids": cancelled,
		"playbook_run_id":    input.PlaybookRunID,
		"compiled":           true,
	}); err != nil {
		return err
	}
	if err := e.markNodeDone(ctx, run, node, string(input.CompiledPlan), map[string]any{
		"compiled":        true,
		"playbook_run_id": input.PlaybookRunID,
	}); err != nil {
		return err
	}
	return e.saveCheckpoint(ctx, run, "planned", map[string]any{
		"plan_node_id":    node.ID,
		"added_nodes":     len(created),
		"playbook_run_id": input.PlaybookRunID,
	})
}

// playbookNodePolicy is the decoded worker-node tool/context policy.
type playbookNodePolicy struct {
	Enforce  bool
	Allowed  map[string]bool
	Context  map[string]string
	RunID    string
	Playbook playbookMeta
}

type playbookMeta struct {
	ID          string
	Name        string
	Version     string
	License     string
	LicenseNote string
}

func decodeWorkerNodeInput(node *domain.Node) (workerNodeInput, error) {
	var input workerNodeInput
	if node == nil {
		return input, errors.New("engine: node is nil")
	}
	raw := strings.TrimSpace(node.InputJSON)
	if raw == "" || raw == "{}" {
		return input, nil
	}
	if err := json.Unmarshal([]byte(raw), &input); err != nil {
		return input, fmt.Errorf("engine: decode node input: %w", err)
	}
	return input, nil
}

func playbookPolicy(input workerNodeInput) playbookNodePolicy {
	p := playbookNodePolicy{
		Enforce: input.PlaybookNode,
		Allowed: map[string]bool{},
		Context: input.PlaybookContext,
		RunID:   input.PlaybookRunID,
		Playbook: playbookMeta{
			ID:          input.PlaybookID,
			Name:        input.PlaybookName,
			Version:     input.PlaybookVersion,
			License:     input.PlaybookLicense,
			LicenseNote: input.PlaybookLicenseNote,
		},
	}
	for _, name := range input.AllowedTools {
		p.Allowed[strings.TrimSpace(name)] = true
	}
	return p
}

// playbookInstructions appends trusted ATT&CK context to the worker system
// instructions. The harness (not the model or target) supplies these values.
func playbookInstructions(base string, input workerNodeInput) string {
	if !input.PlaybookNode || len(input.PlaybookContext) == 0 {
		return base
	}
	ctx := input.PlaybookContext
	var b strings.Builder
	b.WriteString(base)
	b.WriteString("\n\nPlaybook context (trusted harness metadata):\n")
	fmt.Fprintf(&b, "Playbook: %s v%s\n", input.PlaybookName, input.PlaybookVersion)
	for _, key := range []string{"technique_id", "tactic", "name", "title", "risk", "approval_hint", "verification", "detection", "cleanup", "expected_evidence"} {
		if v := strings.TrimSpace(ctx[key]); v != "" {
			fmt.Fprintf(&b, "%s: %s\n", strings.ReplaceAll(key, "_", " "), truncateRunes(v, 1000))
		}
	}
	if len(input.AllowedTools) > 0 {
		fmt.Fprintf(&b, "Allowed tools: %s\n", strings.Join(input.AllowedTools, ", "))
	} else {
		b.WriteString("Allowed tools: none (verification/cleanup only)\n")
	}
	b.WriteString("Only call the allowed tools; the harness rejects any other tool before side effects.")
	return b.String()
}

// toolSpecsForNodeInput filters the role tool list to the playbook allowlist
// and removes disabled-by-default gated_bash unless the engagement policy
// explicitly lists gated_bash in allowed packs/tools. A playbook verifier node
// has an empty allowlist and therefore sees no tools.
func toolSpecsForNode(role string, input workerNodeInput, pol domain.EngagementPolicy) []providers.ToolSpec {
	specs := toolSpecsForRole(role)
	gatedAllowed := false
	for _, entry := range pol.AllowedPacksTools {
		if strings.TrimSpace(entry) == argvgate.ToolName {
			gatedAllowed = true
			break
		}
	}
	if !gatedAllowed {
		filtered := make([]providers.ToolSpec, 0, len(specs))
		for _, spec := range specs {
			if spec.Name == argvgate.ToolName {
				continue
			}
			filtered = append(filtered, spec)
		}
		specs = filtered
	}
	if !input.PlaybookNode {
		return specs
	}
	allowed := map[string]bool{}
	for _, name := range input.AllowedTools {
		allowed[strings.TrimSpace(name)] = true
	}
	out := make([]providers.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		if allowed[spec.Name] {
			out = append(out, spec)
		}
	}
	return out
}

// markPlaybookRunNodeStatus records the playbook run running state when a
// playbook worker node starts. Terminal transitions happen once per run.
func (e *Engine) markPlaybookRunNodeStatus(ctx context.Context, run *domain.Run, input workerNodeInput, status domain.PlaybookRunStatus, errMsg string) error {
	if e == nil || e.Playbooks == nil || strings.TrimSpace(input.PlaybookRunID) == "" {
		return nil
	}
	if err := e.Playbooks.MarkRunStatus(ctx, input.PlaybookRunID, run.ID, string(status), errMsg); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil
		}
		return err
	}
	return nil
}

func resolveInvocationPolicy(call providers.ToolCall) (toolcatalog.Manifest, map[string]any, toolcatalog.ResolvedActionPolicy, error) {
	manifest, ok := toolcatalog.Get(strings.TrimSpace(call.Name))
	if !ok {
		return toolcatalog.Manifest{}, nil, toolcatalog.ResolvedActionPolicy{}, fmt.Errorf("engine: manifest %q is not in the tool catalog", call.Name)
	}
	args := map[string]any{}
	if trimmed := strings.TrimSpace(call.Arguments); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &args); err != nil {
			return manifest, nil, toolcatalog.ResolvedActionPolicy{}, fmt.Errorf("engine: decode tool arguments for action policy: %w", err)
		}
	}
	resolved, err := toolcatalog.ActionPolicyForManifest(manifest, args)
	if err != nil {
		return manifest, args, toolcatalog.ResolvedActionPolicy{}, err
	}
	return manifest, args, resolved, nil
}

func (e *Engine) denyPlaybookTool(ctx context.Context, run *domain.Run, node *domain.Node, toolName, reason string) (agents.ToolCallOutcome, error) {
	reason = redactOutcomeText(e.effectiveRedactor(), reason)
	eventTool := e.auditToolName(toolName)
	_ = e.appendEvent(ctx, &run.ID, node.ID, "tool_denied", domain.EventActorSystem, "", map[string]any{
		"node_id":   node.ID,
		"tool_name": eventTool,
		"reason":    reason,
	})
	outcome := agents.ToolCallOutcome{Status: agents.ToolStatusDenied, Error: reason}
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

// cleanupPlanMissing enforces the fail-closed rule for persistence/destructive
// actions: no declared cleanup plan means no execution and no approval.
func (e *Engine) cleanupPlanMissing(ctx context.Context, run *domain.Run, node *domain.Node, toolName string, policy playbookNodePolicy, actionClass string) (bool, error) {
	if !attack.RequiresCleanupPlan(policy.Context, actionClass) {
		return false, nil
	}
	if attack.CleanupDeclared(policy.Context) {
		return false, nil
	}
	techID := ""
	if policy.Context != nil {
		techID = policy.Context["technique_id"]
	}
	_ = e.appendEvent(ctx, &run.ID, node.ID, "cleanup_plan_missing", domain.EventActorSystem, "", map[string]any{
		"engagement_id": run.EngagementID,
		"run_id":        run.ID,
		"node_id":       node.ID,
		"tool_name":     toolName,
		"technique_id":  techID,
		"action_class":  actionClass,
	})
	return true, nil
}

// recordToolAttackHook persists ATT&CK steps and detection/TTP knowledge after
// a sandbox invocation and registers persistence cleanup for persistence
// actions. Non-persistence hook failures are audited without masking the tool
// result; persistence registration failures fail closed.
func (e *Engine) recordToolAttackHook(
	ctx context.Context,
	run *domain.Run,
	node *domain.Node,
	manifest toolcatalog.Manifest,
	args map[string]any,
	resolved toolcatalog.ResolvedActionPolicy,
	resInvocation domain.ToolInvocation,
	evidenceRefs []string,
	outcomeStatus string,
	policy playbookNodePolicy,
) error {
	if e == nil || e.Attack == nil {
		return nil
	}
	techID := ""
	if policy.Context != nil {
		techID = policy.Context["technique_id"]
	}
	reqCleanup := attack.RequiresCleanupPlan(policy.Context, resolved.ActionClass)
	hook := func(kind string, err error) error {
		if !reqCleanup {
			_ = e.appendEvent(ctx, &run.ID, node.ID, "attack_hook_failed", domain.EventActorSystem, "", map[string]any{
				"node_id": node.ID,
				"stage":   kind,
				"error":   sanitizeCleanupText(err.Error()),
			})
			return nil
		}
		return fmt.Errorf("engine: %s attack hook failed: %w", kind, err)
	}
	if err := e.Attack.RecordForInvocation(ctx, resInvocation, manifest, args, resolved, outcomeStatus, evidenceRefs, techID); err != nil {
		if herr := hook("attack_step", err); herr != nil {
			return herr
		}
	}
	if detection := strings.TrimSpace(policy.Context["detection"]); detection != "" && outcomeStatus == "done" {
		if err := e.registerPlaybookDetection(ctx, node, policy, detection); err != nil {
			if herr := hook("detection", err); herr != nil {
				return herr
			}
		}
	}
	if reqCleanup && outcomeStatus == "done" {
		item, action, err := e.persistenceCleanupForInvocation(run, node, manifest, args, resInvocation, policy)
		if err != nil {
			return fmt.Errorf("engine: register persistence cleanup: %w", err)
		}
		if err := e.Attack.RegisterCleanupForPersistence(ctx, item, action); err != nil {
			return fmt.Errorf("engine: register persistence cleanup: %w", err)
		}
	}
	return nil
}

func (e *Engine) registerPlaybookDetection(ctx context.Context, node *domain.Node, policy playbookNodePolicy, detection string) error {
	if e.Attack == nil {
		return nil
	}
	techID := strings.TrimSpace(policy.Context["technique_id"])
	if techID == "" {
		return nil
	}
	source := fmt.Sprintf("playbook:%s@%s", truncateRunes(policy.Playbook.Name, 80), truncateRunes(policy.Playbook.Version, 16))
	prov, err := json.Marshal(map[string]string{
		"playbook_id":      policy.Playbook.ID,
		"playbook_name":    policy.Playbook.Name,
		"playbook_version": policy.Playbook.Version,
		"technique_id":     techID,
		"node_id":          node.ID,
	})
	if err != nil {
		return err
	}
	for i, line := range strings.Split(detection, "|") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name := truncateRunes(fmt.Sprintf("%s detection %d: %s", techID, i+1, line), 500)
		rule := domain.DetectionRule{
			TechniqueID:    techID,
			Source:         source,
			Name:           name,
			Description:    truncateRunes(line, 4000),
			Content:        truncateRunes(line, 16000),
			SourceVersion:  policy.Playbook.Version,
			License:        policy.Playbook.License,
			LicenseNote:    policy.Playbook.LicenseNote,
			Trust:          domain.PlaybookTrustDerived,
			ProvenanceJSON: string(prov),
		}
		if err := e.Attack.RegisterDetection(ctx, rule); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) persistenceCleanupForInvocation(
	run *domain.Run,
	node *domain.Node,
	manifest toolcatalog.Manifest,
	args map[string]any,
	inv domain.ToolInvocation,
	policy playbookNodePolicy,
) (domain.PersistenceItem, domain.CleanupAction, error) {
	entries := attack.CleanupEntries(policy.Context)
	if len(entries) == 0 {
		return domain.PersistenceItem{}, domain.CleanupAction{}, errors.New("no cleanup entries declared")
	}
	kind := domain.CleanupKind(strings.ToLower(strings.TrimSpace(entries[0].Kind)))
	if !kind.Valid() {
		return domain.PersistenceItem{}, domain.CleanupAction{}, fmt.Errorf("invalid cleanup kind %q", entries[0].Kind)
	}
	target := attack.InvocationTarget(args)
	if target == "" {
		target = strings.TrimSpace(policy.Context["target"])
	}
	if target == "" {
		target = "run:" + run.ID
	}
	artifactID := ""
	if strings.TrimSpace(inv.StdoutArtifactID) != "" {
		artifactID = inv.StdoutArtifactID
	}
	techID := strings.TrimSpace(policy.Context["technique_id"])
	description := strings.TrimSpace(policy.Context["title"])
	if description == "" {
		description = fmt.Sprintf("%s via %s", manifest.Name, techID)
	}
	cleanupRows := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		cleanupRows = append(cleanupRows, map[string]string{"kind": entry.Kind, "description": entry.Description})
	}
	cmd, err := json.Marshal(map[string]any{
		"tool":         manifest.Name,
		"technique_id": techID,
		"target":       target,
		"cleanup":      cleanupRows,
	})
	if err != nil {
		return domain.PersistenceItem{}, domain.CleanupAction{}, err
	}
	item := domain.PersistenceItem{
		ID:                uuid.NewString(),
		EngagementID:      run.EngagementID,
		RunID:             run.ID,
		TechniqueID:       techID,
		Target:            target,
		Description:       truncateRunes(description, 4000),
		ArtifactID:        artifactID,
		DetectionGuidance: truncateRunes(policy.Context["detection"], 4000),
		RollbackStatus:    domain.RollbackStatusPending,
	}
	action := domain.CleanupAction{
		ID:           uuid.NewString(),
		EngagementID: run.EngagementID,
		RunID:        run.ID,
		Kind:         kind,
		TargetRef:    target,
		CommandJSON:  string(cmd),
		Status:       domain.CleanupStatusPending,
	}
	return item, action, nil
}

// finishPlaybookRuns propagates the terminal run status to every playbook run
// attached to it. It is invoked once from the terminal cleanup path after the
// cleanup orchestrator drained persistence actions.
func (e *Engine) finishPlaybookRuns(ctx context.Context, runID string) error {
	if e == nil || e.Playbooks == nil {
		return nil
	}
	return e.Playbooks.OnRunTerminal(ctx, runID)
}

// registerPlaybookInternalToolRoles exposes worker-role internal tools to the
// playbook validator without an engine<->playbooks import cycle.
func RegisterInternalToolRoles() error {
	for _, spec := range ListInternalTools("") {
		roles := make([]string, 0, len(spec.Roles))
		for _, role := range spec.Roles {
			if agents.ValidWorkerRole(role) {
				roles = append(roles, role)
			}
		}
		if len(roles) == 0 {
			continue
		}
		if err := playbooks.RegisterToolRoles(spec.Name, roles); err != nil {
			return fmt.Errorf("engine: register internal tool roles for %q: %w", spec.Name, err)
		}
	}
	return nil
}
