package agents

import (
	"strings"
	"testing"
)

func TestValidatePlanToolsRejectsUnknownAndWrongRole(t *testing.T) {
	tools := []PlannerToolAvailability{
		{Name: "subfinder", Roles: []string{RoleRecon}},
		{Name: "osint_lookup", Roles: []string{RoleRecon, RoleAnalyst}},
		{Name: "poc_runner", Roles: []string{RoleExploitDev, RolePOCVerifier}},
	}

	// Valid: recon node calling subfinder + osint_lookup.
	ok := PlanResult{AddNodes: []PlanNode{{
		Title: "recon", AgentRole: RoleRecon, Instructions: "x",
		ToolIntent: []string{"subfinder", "osint_lookup", ""},
	}}}
	if err := ValidatePlanTools(ok, tools); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}

	// Unknown tool.
	unknown := PlanResult{AddNodes: []PlanNode{{
		Title: "n", AgentRole: RoleRecon, Instructions: "x",
		ToolIntent: []string{"cve_bin_scan"},
	}}}
	if err := ValidatePlanTools(unknown, tools); err == nil {
		t.Fatal("expected unknown tool to be rejected")
	}

	// Known tool, wrong role (osint_lookup not allowed for exploit_dev).
	wrongRole := PlanResult{AddNodes: []PlanNode{{
		Title: "n", AgentRole: RoleExploitDev, Instructions: "x",
		ToolIntent: []string{"osint_lookup"},
	}}}
	if err := ValidatePlanTools(wrongRole, tools); err == nil {
		t.Fatal("expected wrong-role tool to be rejected")
	}

	// Duplicate intents are idempotent.
	dup := PlanResult{AddNodes: []PlanNode{{
		Title: "n", AgentRole: RoleRecon, Instructions: "x",
		ToolIntent: []string{"subfinder", "subfinder"},
	}}}
	if err := ValidatePlanTools(dup, tools); err != nil {
		t.Fatalf("duplicate intents rejected: %v", err)
	}

	// Empty inventory rejects any non-empty tool_intent (fail closed).
	if err := ValidatePlanTools(ok, nil); err == nil {
		t.Fatal("expected empty inventory to reject non-empty tool_intent")
	}
	// ...but an empty-intent-only plan is fine with an empty inventory.
	noTools := PlanResult{AddNodes: []PlanNode{{
		Title: "n", AgentRole: RoleRecon, Instructions: "x", ToolIntent: nil,
	}}}
	if err := ValidatePlanTools(noTools, nil); err != nil {
		t.Fatalf("empty-intent plan rejected on empty inventory: %v", err)
	}
}

func TestSanitizePlanToolsDropsBadIntentsKeepsNode(t *testing.T) {
	tools := []PlannerToolAvailability{
		{Name: "subfinder", Roles: []string{RoleRecon}},
		{Name: "osint_lookup", Roles: []string{RoleRecon, RoleAnalyst}},
		{Name: "coverage_validate", Roles: []string{RoleExploit, RoleVerifier}},
	}
	// analyst node mis-assigned coverage_validate (wrong role) + a hallucinated
	// tool, plus one valid intent. Node must survive with only the valid intent.
	plan := PlanResult{AddNodes: []PlanNode{{
		Title: "analyst-coverage", AgentRole: RoleAnalyst, Instructions: "x",
		ToolIntent: []string{"osint_lookup", "coverage_validate", "cve_bin_scan", ""},
	}}}
	dropped := SanitizePlanTools(&plan, tools)
	got := plan.AddNodes[0].ToolIntent
	if len(got) != 1 || got[0] != "osint_lookup" {
		t.Fatalf("want [osint_lookup], got %v", got)
	}
	if len(dropped) != 2 {
		t.Fatalf("want 2 dropped (coverage_validate wrong-role, cve_bin_scan unknown), got %v", dropped)
	}
	// After sanitize the plan must pass strict validation.
	if err := ValidatePlanTools(plan, tools); err != nil {
		t.Fatalf("sanitized plan still invalid: %v", err)
	}
	// Fail-closed: nil inventory drops every non-empty intent, node survives empty.
	plan2 := PlanResult{AddNodes: []PlanNode{{
		Title: "n", AgentRole: RoleRecon, ToolIntent: []string{"subfinder"},
	}}}
	if dropped := SanitizePlanTools(&plan2, nil); len(dropped) != 1 {
		t.Fatalf("nil inventory: want 1 dropped, got %v", dropped)
	}
	if len(plan2.AddNodes[0].ToolIntent) != 0 {
		t.Fatalf("nil inventory: node intents not cleared: %v", plan2.AddNodes[0].ToolIntent)
	}
}

func TestPlannerAvailableToolsSectionRendered(t *testing.T) {
	tools := []PlannerToolAvailability{
		{Name: "subfinder", Roles: []string{RoleRecon}},
		{Name: "osint_lookup", Roles: []string{RoleAnalyst, RoleRecon}},
	}
	msg := buildPlannerUserMessage(PlannerRequest{Goal: "g", AvailableTools: tools}, "nonce")
	if !strings.Contains(msg, "Available tools") {
		t.Fatal("prompt missing available tools section")
	}
	if !strings.Contains(msg, "intent-only") && !strings.Contains(msg, "hints only") {
		t.Fatal("prompt must state tool names are intent-only")
	}
	if !strings.Contains(msg, "MUST appear on the line for that node's agent_role") {
		t.Fatal("prompt must require tool_intent names to match the node agent_role")
	}
	for _, name := range []string{"subfinder", "osint_lookup", RoleRecon, RoleAnalyst} {
		if !strings.Contains(msg, name) {
			t.Fatalf("prompt missing %q", name)
		}
	}

	// Empty inventory => explicit no-tools line, no stale names.
	empty := buildPlannerUserMessage(PlannerRequest{Goal: "g"}, "nonce")
	if !strings.Contains(empty, "no tools available") {
		t.Fatal("empty inventory must render explicit no-tools line")
	}
	if strings.Contains(empty, "cve_bin_scan") {
		t.Fatal("prompt must never contain stale cve_bin_scan")
	}
}
