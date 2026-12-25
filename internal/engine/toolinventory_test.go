package engine

import (
	"reflect"
	"sort"
	"testing"

	"pwnix/internal/agents"
)

func TestToolInventoryForPlanner(t *testing.T) {
	if err := EnsureInternalToolsRegistered(); err != nil {
		t.Fatalf("register internal tools: %v", err)
	}
	inv := toolInventoryForPlanner()
	if len(inv) == 0 {
		t.Fatal("planner inventory is empty")
	}

	// Deterministic: sorted by name, no duplicate tool names, roles sorted.
	byName := make(map[string][]string, len(inv))
	for i, tool := range inv {
		if i > 0 && inv[i-1].Name >= tool.Name {
			t.Fatalf("inventory not sorted/deduped at %d: %q then %q", i, inv[i-1].Name, tool.Name)
		}
		if !sort.StringsAreSorted(tool.Roles) {
			t.Fatalf("roles for %q not sorted: %v", tool.Name, tool.Roles)
		}
		byName[tool.Name] = tool.Roles
	}

	// Idempotent / deterministic across calls.
	if !reflect.DeepEqual(inv, toolInventoryForPlanner()) {
		t.Fatal("inventory not deterministic across calls")
	}

	// osint_lookup (M8 internal tool) is advertised to recon and analyst only.
	roles, ok := byName["osint_lookup"]
	if !ok {
		t.Fatal("osint_lookup missing from planner inventory")
	}
	has := func(rs []string, r string) bool {
		for _, x := range rs {
			if x == r {
				return true
			}
		}
		return false
	}
	if !has(roles, agents.RoleRecon) || !has(roles, agents.RoleAnalyst) {
		t.Fatalf("osint_lookup roles = %v, want recon+analyst", roles)
	}

	// Supervisor-only run_playbook must never appear in the worker inventory.
	if _, bad := byName[agents.ToolRunPlaybook]; bad {
		t.Fatalf("run_playbook must not be in planner (worker) inventory")
	}

	// Every advertised tool resolves to at least one callable spec for one of
	// its listed roles, and names/roles are non-empty.
	for _, tool := range inv {
		if tool.Name == "" || len(tool.Roles) == 0 {
			t.Fatalf("advertised tool has empty name/roles: %+v", tool)
		}
		found := false
		for _, role := range tool.Roles {
			for _, spec := range toolSpecsForRole(role) {
				if spec.Name == tool.Name {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			t.Fatalf("advertised tool %q resolves to no callable spec", tool.Name)
		}
	}
}
