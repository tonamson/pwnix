# Command Guard DB Rules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dangerous-command rules are stored in SQLite, edited on `settings/command-guard`, and enforced by `pwnixd` and `pwnixw` without restart.

**Architecture:** `internal/toolcatalog` keeps an in-memory rule set, filled from an embedded seed until a database set is loaded. The store seeds the table once from that same file; daemons reload on a ticker and the API reloads after each write.

**Tech Stack:** Go, SQLite (goose migrations), chi, Next.js.

**Spec:** `docs/superpowers/specs/2027-01-02-command-guard-db-design.md`

## Global Constraints

- `kind`: `command` | `prefix` | `contains`. `category`: `destructive` | `persistence`. `scope`: `local` | `all`.
- Seeded rows can be disabled or deleted; a deleted row is never re-seeded.
- If rules cannot be read, keep the last loaded set.
- Logic rules stay in code and are read-only in the UI.
- `PWNIX_EXTRA_DESTRUCTIVE_PATTERNS` and `PWNIX_OWNER_AUTHORIZED_DESTRUCTIVE` keep working, in both daemons.
- No commit or `build.sh` run until the owner asks.
- Go runs only in Docker: `docker compose -f compose.yaml --profile dev run --rm gotool go test <pkgs>`.

## Review Focus

1. A one-letter or empty `contains` pattern with scope `all` blocks every request: reject patterns shorter than 3 characters.
2. A URL-encoded payload (`drop%20table`, `drop+table`) must be blocked like the plain one.
3. Ordinary target traffic (`format=json`, `q=halt`, `UNION SELECT`) must pass: word rules for host tools stay `local`.
4. `SELECT ... WHERE x='delete from'` style text may block; the deny message names the matched rule so the owner can disable it.
5. Owner deletes every row, restarts: the table stays empty.

---

### Task 1: Rule set in toolcatalog

**Files:**
- Create: `internal/toolcatalog/command_rules_seed.json`
- Modify: `internal/toolcatalog/command_rules.go`, `command_policy.go`, `command_policy_describe.go`
- Test: `internal/toolcatalog/command_rules_test.go`

**Interfaces (Produces):**
- `type Rule struct { ID, Kind, Pattern, Category, Scope, Description string; Enabled bool }`
- `SeedRules() []Rule`, `SetRules([]Rule)`, `ValidateRule(Rule) error`
- `ClassifyCommand(s string) string` unchanged
- `MatchTargetPayload(s string) (pattern string, blocked bool)`: rules with scope `all`, on raw and URL-decoded text

- [ ] Tests: `TestSeedRules` (every seed row valid and classifies its own pattern); `TestSetRulesReplaces` (disabled row and removed row no longer match); `TestMatchTargetPayload` (`1'; DROP TABLE users--`, `drop%20table`, `delete from users` blocked; `delete from users where id=1`, `UNION SELECT 1`, `format=json`, `q=halt` pass); `TestValidateRule` (`ab` contains rejected).
- [ ] Run, expect FAIL (undefined).
- [ ] Move every word, prefix and substring row of `command_rules.go` into the seed and add the spec's new rows; keep only logic rules in Go, including new "delete from / update set without where" (scope `all`).
- [ ] Run `./internal/toolcatalog ./internal/argvgate`, expect PASS.

### Task 2: Store and reload

**Files:**
- Create: `internal/store/migrations/00044_command_rules.sql`, `internal/store/command_rules.go`, `internal/store/command_rules_test.go`
- Modify: `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`

**Interfaces (Consumes):** `toolcatalog.Rule`, `SeedRules`, `SetRules`.
**Interfaces (Produces):**
- `(*Store) ListCommandRules(ctx) ([]toolcatalog.Rule, error)`, `CreateCommandRule(ctx, Rule) (Rule, error)`, `UpdateCommandRule(ctx, Rule) (Rule, error)`, `DeleteCommandRule(ctx, id string) error`
- `(*Store) SeedCommandRules(ctx) error` (once; marker in settings `command_rules_seeded`)
- `(*Store) ReloadCommandRules(ctx) error`

- [ ] Tests: `TestCommandRulesSeedOnce` (delete all, seed again, list is empty); `TestCommandRulesCRUD`; `TestReloadKeepsLastSetOnError` (closed db, previous rule still matches).
- [ ] Run, expect FAIL.
- [ ] Implement; both daemons seed and reload after `store.Open`, then reload every 10 s until context ends. Move the env-variable loading to a shared `toolcatalog.LoadEnvOverrides()` called by both.
- [ ] Run `./internal/store ./cmd/...`, expect PASS.

### Task 3: Gate and API

**Files:**
- Modify: `internal/engine/tool_gate.go`, `internal/argvgate/validate.go`, `internal/api/command_guard.go`, `internal/api/server.go`, `internal/api/u6_security_test.go`
- Test: `internal/engine/tool_gate_test.go`, `internal/api/command_guard_test.go`

**Interfaces (Produces):** `GET|POST /api/v1/settings/command-guard`, `PUT|DELETE /api/v1/settings/command-guard/{id}`; GET returns `{rules: Rule[], locked: CommandGuardEntry[], owner_authorized: CommandGuardEntry[]}`.

- [ ] Tests: target-directed tool with `'; DROP TABLE x--` is denied and the reason names `drop table`; `UNION SELECT` is allowed; owner-authorized pattern still allows; create, disable, delete each change the gate result immediately; invalid rule returns 400; all four routes are in the security matrix and reject no token.
- [ ] Run, expect FAIL.
- [ ] Implement; non-local tools use `MatchTargetPayload`; each write audits `command_rule_created|updated|deleted` via `appendPOCAudit`, then reloads.
- [ ] Run `./internal/engine ./internal/api ./internal/argvgate`, expect PASS.

### Task 4: Settings page

**Files:**
- Modify: `web/components/CommandGuardClient.tsx`, `web/messages/vi.json`, `web/messages/en.json`, `web/lib/apiPaths.mjs` if the page's paths are inventoried there
- Test: `web/tests/command-guard.test.mjs`

- [ ] Test: component calls POST, PUT and DELETE; both message files hold the same new keys.
- [ ] Run `npm test` in `web/`, expect FAIL.
- [ ] Add form (kind, pattern, category, scope, description), enable toggle, edit, delete with confirm; locked rows show a lock badge and no actions. Reuse `@/components/ui`.
- [ ] Run `npm test` and `npx tsc --noEmit -p .`; only the 2 pre-existing failures remain.
