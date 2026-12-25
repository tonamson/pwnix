package engine

import (
	"sort"

	"pwnix/internal/agents"
)

// toolInventoryForPlanner builds the authoritative planner tool inventory from
// the live tool catalog and the shared internal-tool registry, grouped by the
// worker roles allowed to call each tool. The source of truth is
// toolSpecsForRole(role) for every role in agents.WorkerRoles(), so the planner
// inventory always matches exactly what a worker can actually call: catalog
// manifests (incl. the M8 recon pack) plus registered internal tools
// (M6 payload_lookup/interactsh_poll, M7 lab_service_*, U5 research tools,
// M8 osint_lookup). Supervisor-only tools such as run_playbook are never
// returned by toolSpecsForRole for a worker role and so are excluded here.
//
// The result is deterministic: tools sorted by name, each tool's roles sorted.
func toolInventoryForPlanner() []agents.PlannerToolAvailability {
	byName := make(map[string]map[string]bool)
	for _, role := range agents.WorkerRoles() {
		for _, spec := range toolSpecsForRole(role) {
			roles := byName[spec.Name]
			if roles == nil {
				roles = make(map[string]bool)
				byName[spec.Name] = roles
			}
			roles[role] = true
		}
	}
	out := make([]agents.PlannerToolAvailability, 0, len(byName))
	for name, roles := range byName {
		rs := make([]string, 0, len(roles))
		for r := range roles {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		out = append(out, agents.PlannerToolAvailability{Name: name, Roles: rs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
