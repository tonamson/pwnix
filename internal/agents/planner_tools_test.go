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
