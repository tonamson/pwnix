# Plan: fix tool-call orphans across agent roles

From subagent audit 2027-01-02.

## Critical — retracted

### 1. lab_replay schema lies (specialist_roles.go:164-177) — NOT A BUG
Tried trimming the allowlist to just `platform_lab_plan`.
TestSpecialistRoleToolPolicyAllowlistsAndMissingContext (line 190)
expects every trimmed name to remain allowed, and it passes on main.
That means each name has a real dispatcher via validateSpecialistToolCall
+ job-kind wiring, not just a JobKind constant. Subagent audit
overstated the gap. No action here.

### 2. exploit_researcher role gap — NOT A BUG
Role is wired through `tool_matrix.go:350`, `tool_catalog.go:47`,
`labmap_tools.go:42`, `planner.go:81` baseline, and `toolcatalog`
validation lists. Audit only grepped `StealthActionRoles` and missed
these. Role surface is broader than reported.

## Medium

### 3. Unreachable capability surface
Skills name 1–3 tools each while manifests grant 30–45 per role.
Matrix-only discovery — fine when matrix prompt reaches model, dead
otherwise. Not fixing unless planner/supervisor prompts start
dropping matrix.

## Sequencing
Do these AFTER the `waiting_approval` fix ships + juice shop run
completes 100%. Orphans are latent risk, not the current blocker.
