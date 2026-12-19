package playbooks

import (
	"encoding/json"
	"fmt"
	"strings"

	"rtresearch/internal/agents"
)

// CompiledPlaybook is the deterministic engine plan plus the per-node ATT&CK
// context the engine stores as playbook_context_json.
type CompiledPlaybook struct {
	Plan             agents.PlanResult
	TechniqueContext []map[string]string
}

// Compile renders a validated spec/params pair into an engine plan.
func Compile(spec PlaybookSpec, params map[string]string, playbookID string) (agents.PlanResult, error) {
	compiled, err := CompileWithContext(spec, params, playbookID)
	if err != nil {
		return agents.PlanResult{}, err
	}
	return compiled.Plan, nil
}

// CompileWithContext is Compile plus the per-node ATT&CK context.
func CompileWithContext(spec PlaybookSpec, params map[string]string, playbookID string) (CompiledPlaybook, error) {
	if err := ValidateSpec(spec); err != nil {
		return CompiledPlaybook{}, err
	}
	if err := ValidateParams(spec, params); err != nil {
		return CompiledPlaybook{}, err
	}
	idPart := sanitizeNodeIDPart(playbookID)
	if idPart == "" {
		idPart = sanitizeNodeIDPart(spec.Name)
	}
	if idPart == "" {
		idPart = "playbook"
	}

	plan := agents.PlanResult{
		Rationale: fmt.Sprintf("Compiled playbook %s v%s (%d techniques, profile=%s, environment=%s).",
			spec.Name, spec.Version, len(spec.Techniques), spec.Profile, spec.Environment),
		AddNodes: make([]agents.PlanNode, 0, len(spec.Techniques)+1),
		Edges:    []agents.PlanEdge{},
	}
	contexts := make([]map[string]string, 0, len(spec.Techniques)+1)
	nodeIDs := make([]string, len(spec.Techniques))

	for i, tech := range spec.Techniques {
		renderedTech, err := renderTechniqueText(i, tech, params)
		if err != nil {
			return CompiledPlaybook{}, err
		}
		nodeID := fmt.Sprintf("pb-%s-t%d", idPart, i)
		nodeIDs[i] = nodeID
		inputsJSON, err := renderInputsJSON(i, tech.Inputs, params)
		if err != nil {
			return CompiledPlaybook{}, err
		}
		deps := make([]string, 0, 1)
		if len(tech.DependsOn) > 0 {
			for _, dep := range tech.DependsOn {
				deps = append(deps, nodeIDs[dep])
			}
		} else if i > 0 {
			deps = append(deps, nodeIDs[i-1])
		}
		instructions := buildTechniqueInstructions(spec, renderedTech, inputsJSON, deps)
		plan.AddNodes = append(plan.AddNodes, agents.PlanNode{
			Title:            fmt.Sprintf("%s %s", tech.ID, tech.Name),
			AgentRole:        tech.NodeRole,
			Instructions:     instructions,
			ToolIntent:       append([]string(nil), tech.ToolAllowlist...),
			ExpectedOutput:   strings.Join(renderedTech.ExpectedEvidence, "; "),
			SuccessCriteria:  renderedTech.Verification,
			DependsOnNodeIDs: deps,
		})
		for _, dep := range deps {
			plan.Edges = append(plan.Edges, agents.PlanEdge{From: dep, To: nodeID, Kind: "depends_on"})
		}
		ctx, err := renderedTechniqueContext(spec, i, params)
		if err != nil {
			return CompiledPlaybook{}, err
		}
		ctx["node_id"] = nodeID
		contexts = append(contexts, ctx)
	}

	verifyID := fmt.Sprintf("pb-%s-verify-cleanup", idPart)
	lastNode := ""
	if len(nodeIDs) > 0 {
		lastNode = nodeIDs[len(nodeIDs)-1]
	}
	verifyDeps := []string{}
	if lastNode != "" {
		verifyDeps = append(verifyDeps, lastNode)
		plan.Edges = append(plan.Edges, agents.PlanEdge{From: lastNode, To: verifyID, Kind: "depends_on"})
	}
	verifyInstructions, err := buildVerifyInstructions(spec, params)
	if err != nil {
		return CompiledPlaybook{}, err
	}
	plan.AddNodes = append(plan.AddNodes, agents.PlanNode{
		Title:            fmt.Sprintf("Verify evidence and cleanup (%s)", spec.Name),
		AgentRole:        agents.RoleVerifier,
		Instructions:     verifyInstructions,
		ToolIntent:       []string{},
		ExpectedOutput:   "verification summary and cleanup attestation reference",
		SuccessCriteria:  "All technique evidence/verification recorded; all registered cleanup actions done with attestation; no secret leakage",
		DependsOnNodeIDs: verifyDeps,
	})
	verifyCtx, err := buildVerifyContext(spec, verifyID, params)
	if err != nil {
		return CompiledPlaybook{}, err
	}
	contexts = append(contexts, verifyCtx)

	return CompiledPlaybook{Plan: plan, TechniqueContext: contexts}, nil
}

// RecordTechniqueContext returns the structured ATT&CK context for one
// technique index. It returns nil for an out-of-range index.
func RecordTechniqueContext(spec PlaybookSpec, idx int) map[string]string {
	if idx < 0 || idx >= len(spec.Techniques) {
		return nil
	}
	t := spec.Techniques[idx]
	return map[string]string{
		"technique_id":          t.ID,
		"tactic":                t.Tactic,
		"name":                  t.Name,
		"title":                 t.Title,
		"node_role":             t.NodeRole,
		"risk":                  t.Risk,
		"approval_hint":         t.ApprovalHint,
		"step_up_classes":       strings.Join(t.StepUpClasses, ","),
		"verification":          t.Verification,
		"detection":             strings.Join(t.Detection, " | "),
		"cleanup":               joinCleanup(t.Cleanup),
		"expected_evidence":     strings.Join(t.ExpectedEvidence, "; "),
		"tool_allowlist":        strings.Join(t.ToolAllowlist, ", "),
		"requires_credentials":  strings.Join(t.RequiresCredentials, ", "),
		"requires_capabilities": strings.Join(t.RequiresCapabilities, ", "),
	}
}

func buildTechniqueInstructions(spec PlaybookSpec, t PlaybookTechnique, inputsJSON string, deps []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ATT&CK: %s (%s) %s\n", t.ID, t.Tactic, t.Name)
	fmt.Fprintf(&b, "Playbook: %s v%s (profile=%s environment=%s)\n", spec.Name, spec.Version, spec.Profile, spec.Environment)
	fmt.Fprintf(&b, "Risk: %s\n", t.Risk)
	fmt.Fprintf(&b, "Approval: %s", t.ApprovalHint)
	if len(t.StepUpClasses) > 0 {
		fmt.Fprintf(&b, " (step_up_classes: %s)", strings.Join(t.StepUpClasses, ", "))
	}
	b.WriteString("\n")
	if len(t.RequiresCapabilities) > 0 {
		fmt.Fprintf(&b, "Requires capabilities: %s\n", strings.Join(t.RequiresCapabilities, ", "))
	}
	if len(t.RequiresCredentials) > 0 {
		fmt.Fprintf(&b, "Requires credential params: %s\n", strings.Join(t.RequiresCredentials, ", "))
	}
	b.WriteString("Instructions:\n")
	b.WriteString(strings.TrimSpace(t.Instructions))
	b.WriteString("\n")
	if len(t.Preconditions) > 0 {
		b.WriteString("Preconditions:\n")
		for _, p := range t.Preconditions {
			fmt.Fprintf(&b, "- %s\n", p)
		}
	}
	fmt.Fprintf(&b, "Inputs JSON: %s\n", inputsJSON)
	fmt.Fprintf(&b, "Tool allowlist: %s\n", strings.Join(t.ToolAllowlist, ", "))
	if len(t.ExpectedEvidence) > 0 {
		b.WriteString("Expected evidence:\n")
		for _, e := range t.ExpectedEvidence {
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	fmt.Fprintf(&b, "Verification: %s\n", t.Verification)
	if len(t.Detection) > 0 {
		b.WriteString("Detection guidance:\n")
		for _, d := range t.Detection {
			fmt.Fprintf(&b, "- %s\n", d)
		}
	}
	if len(t.Cleanup) > 0 {
		b.WriteString("Cleanup:\n")
		for _, c := range t.Cleanup {
			fmt.Fprintf(&b, "- [%s] %s\n", c.Kind, c.Description)
		}
	}
	if len(deps) > 0 {
		fmt.Fprintf(&b, "Depends on: %s\n", strings.Join(deps, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderTechniqueText(idx int, t PlaybookTechnique, params map[string]string) (PlaybookTechnique, error) {
	field := fmt.Sprintf("techniques[%d]", idx)
	var err error
	t.Instructions, err = renderTemplate(field+" instructions", t.Instructions, params)
	if err != nil {
		return t, err
	}
	t.Verification, err = renderTemplate(field+" verification", t.Verification, params)
	if err != nil {
		return t, err
	}
	if t.Preconditions, err = renderStringList(field+" preconditions", t.Preconditions, params); err != nil {
		return t, err
	}
	if t.ExpectedEvidence, err = renderStringList(field+" expected_evidence", t.ExpectedEvidence, params); err != nil {
		return t, err
	}
	if t.Detection, err = renderStringList(field+" detection", t.Detection, params); err != nil {
		return t, err
	}
	cleanup := make([]PlaybookCleanupEntry, len(t.Cleanup))
	for i, c := range t.Cleanup {
		desc, err := renderTemplate(fmt.Sprintf("%s cleanup[%d]", field, i), c.Description, params)
		if err != nil {
			return t, err
		}
		c.Description = desc
		cleanup[i] = c
	}
	t.Cleanup = cleanup
	return t, nil
}

func renderedTechniqueContext(spec PlaybookSpec, idx int, params map[string]string) (map[string]string, error) {
	ctx := RecordTechniqueContext(spec, idx)
	if ctx == nil {
		return nil, fmt.Errorf("technique index %d out of range", idx)
	}
	for key, value := range ctx {
		rendered, err := renderTemplate("technique_context."+key, value, params)
		if err != nil {
			return nil, err
		}
		ctx[key] = rendered
	}
	return ctx, nil
}

func renderStringList(field string, values []string, params map[string]string) ([]string, error) {
	out := make([]string, len(values))
	for i, v := range values {
		rendered, err := renderTemplate(fmt.Sprintf("%s[%d]", field, i), v, params)
		if err != nil {
			return nil, err
		}
		out[i] = rendered
	}
	return out, nil
}

func buildVerifyInstructions(spec PlaybookSpec, params map[string]string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "Final verification and cleanup checklist for %s v%s (profile=%s environment=%s).\n", spec.Name, spec.Version, spec.Profile, spec.Environment)
	b.WriteString("Do not execute new offensive actions in this node. Verify evidence and cleanup only.\n")
	b.WriteString("Technique verification:\n")
	for _, t := range spec.Techniques {
		verification, err := renderTemplate("verify_cleanup verification", t.Verification, params)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "- %s %s: %s\n", t.ID, t.Name, verification)
	}
	b.WriteString("Technique cleanup obligations:\n")
	found := false
	for _, t := range spec.Techniques {
		for _, c := range t.Cleanup {
			found = true
			desc, err := renderTemplate("verify_cleanup cleanup", c.Description, params)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", c.Kind, desc, t.ID, t.Name)
		}
	}
	if !found {
		b.WriteString("- none declared; confirm no persistence or staged artifacts remain\n")
	}
	if len(spec.Cleanup) > 0 {
		b.WriteString("Playbook cleanup obligations:\n")
		for _, c := range spec.Cleanup {
			rendered, err := renderTemplate("verify_cleanup cleanup", c, params)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "- %s\n", rendered)
		}
	}
	if len(spec.StopConditions) > 0 {
		b.WriteString("Stop conditions:\n")
		for _, c := range spec.StopConditions {
			rendered, err := renderTemplate("verify_cleanup stop_condition", c, params)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "- %s\n", rendered)
		}
	}
	tools := uniqueStrings(spec.Techniques)
	fmt.Fprintf(&b, "Tools used: %s\n", strings.Join(tools, ", "))
	return strings.TrimRight(b.String(), "\n"), nil
}

func buildVerifyContext(spec PlaybookSpec, nodeID string, params map[string]string) (map[string]string, error) {
	var ids, cleanup []string
	for _, t := range spec.Techniques {
		ids = append(ids, t.ID)
		for _, c := range t.Cleanup {
			desc, err := renderTemplate("verify_cleanup cleanup", c.Description, params)
			if err != nil {
				return nil, err
			}
			cleanup = append(cleanup, fmt.Sprintf("[%s] %s (%s)", c.Kind, desc, t.ID))
		}
	}
	for _, c := range spec.Cleanup {
		rendered, err := renderTemplate("verify_cleanup cleanup", c, params)
		if err != nil {
			return nil, err
		}
		cleanup = append(cleanup, rendered)
	}
	return map[string]string{
		"node_id":       nodeID,
		"kind":          "verify_cleanup",
		"technique_ids": strings.Join(ids, ","),
		"verification":  "recorded per technique; final verification node",
		"cleanup":       strings.Join(cleanup, "; "),
	}, nil
}

func joinCleanup(entries []PlaybookCleanupEntry) string {
	parts := make([]string, 0, len(entries))
	for _, c := range entries {
		parts = append(parts, fmt.Sprintf("%s: %s", c.Kind, c.Description))
	}
	return strings.Join(parts, "; ")
}

func uniqueStrings(techniques []PlaybookTechnique) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range techniques {
		for _, name := range t.ToolAllowlist {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

func sanitizeNodeIDPart(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	lastDash := false
	for _, r := range v {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 64 {
		out = strings.Trim(out[:64], "-")
	}
	return out
}

func renderInputsJSON(idx int, inputs map[string]any, params map[string]string) (string, error) {
	rendered := make(map[string]any, len(inputs))
	for key, raw := range inputs {
		v, err := renderInputValue(fmt.Sprintf("techniques[%d] inputs[%s]", idx, key), raw, params)
		if err != nil {
			return "", err
		}
		rendered[key] = v
	}
	data, err := json.Marshal(rendered)
	if err != nil {
		return "", fmt.Errorf("techniques[%d]: encode rendered inputs: %w", idx, err)
	}
	return string(data), nil
}

func renderInputValue(field string, raw any, params map[string]string) (any, error) {
	switch v := raw.(type) {
	case string:
		if !strings.Contains(v, "{{") {
			return v, nil
		}
		return renderTemplate(field, v, params)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			rendered, err := renderInputValue(fmt.Sprintf("%s[%d]", field, i), item, params)
			if err != nil {
				return nil, err
			}
			out[i] = rendered
		}
		return out, nil
	default:
		return raw, nil
	}
}
