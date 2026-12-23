# Pwnix GA — Global Site AI Assistant (Site-Wide Supervisor) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Each task is implemented by a subagent, reviewed by a task reviewer, fixed in a bounded loop, then gated on `main` with the listed Docker commands. Do not push. Do not edit `.superpowers/` or `.commandcode/taste/taste.md`.

**Goal:** Add a global "Ask AI" panel on every page that behaves as a site-wide Supervisor: full read-only site-data tools plus confirmation-gated actions to create/update campaigns/engagements, manage scope/policy, start runs/playbooks, request reports, control runs and record cleanup proposals.

**Architecture:** Add migration `00019_global_assistant.sql` (`assistant_threads`, `assistant_messages`, `assistant_actions`), domain/store CRUD and bounded read helpers. Add `agents.AssistantRespond` with 36 read tools + 12 propose tools + 2 action-read tools, strict JSON-Schema argument validation and nonce-wrapped output. The `assistant_turn` engine job reads data and creates pending action rows only; the authenticated API confirms/rejects actions and executes them through the same validation/service paths as the UI. The web panel renders server-generated action summaries and operators click Confirm/Reject; the model has no confirm tool.

**Tech stack:** Go 1.26 (`pwnix` module), chi v5, goose migrations, SQLite (modernc), `santhosh-tekuri/jsonschema/v5`, existing provider gateway/router/queue; Next.js 15 static export (`output: 'export'`), React 19, next-intl, Tailwind tokens, node:test, optional Playwright.

**Base:** `main@dd93b29`. Last merged migration at planning: `00017_v2_playbooks.sql`. D1 Task 1 owns `00018_cve_knowledge_distiller.sql` and is a hard prerequisite for GA `00019_global_assistant.sql`; GA never renumbers around D1. Re-run `ls internal/store/migrations` before Task 1; if 18 is missing or 19 is taken, stop and reconcile, do not apply out of order. No placeholders elsewhere.

**Migration/order precondition:** D1 Task 1 (`00018_cve_knowledge_distiller.sql`) must be merged and recorded before GA Task 1 creates/applies `00019`; the rest of D1 stays after GA per roadmap order.

**Planning totals:** master roadmap currently **278 total / 65 done / 213 remaining** (after U2 T15). This plan adds **9 tasks** → **287 total / 65 done / 222 remaining**. When all 9 pass → **74 done / 213 remaining**.

**Docs contract:** `docs/superpowers/specs/2026-12-19-pwnix-global-site-assistant-addendum.md`.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

## Global constraints

- 100% Docker verification: `docker compose run --rm gotool ...`, `docker compose run --rm web ...`. Never run host `go`, `gofmt`, `node`, `npm` or `python` for verification.
- No push, no cherry-pick, no rebase of shared branches. Commit each task on the feature branch. Restore generated web files and remove untracked build output after web gates.
- No secret values in prompts, tool output, action payloads/summaries, events, logs, tests or docs. Fake secrets are allowed only inside tests that assert omission.
- No `credential_ref` resolution and no raw request bodies in logs.
- Every mutation is proposal-only in the engine; only the API confirm endpoint may execute, and only after an authenticated operator click.
- Reuse existing validation: extract shared helpers from UI handlers; do not copy/relax engagement/scope/policy validation.
- Preserve `SupervisorChat`, run control, approvals and all prior tests.
- No unresolved placeholders, no "TODO", no fake success. Record truthful skips (browser/live model).

## File map

**Create**

- `internal/store/migrations/00019_global_assistant.sql`
- `internal/domain/assistant.go`, `internal/domain/assistant_action_payloads.go`, `internal/domain/assistant_test.go`
- `internal/store/assistant.go`, `internal/store/assistant_reads.go`, `internal/store/assistant_test.go`, `internal/store/assistant_migration_test.go`
- `internal/agents/assistant.go`, `internal/agents/assistant_test.go`
- `internal/engine/assistant_tools.go`, `internal/engine/assistant_tools_site.go`, `internal/engine/assistant_tools_settings.go`, `internal/engine/assistant_action_tools.go`, `internal/engine/assistant_job.go`
- `internal/engine/assistant_tools_test.go`, `internal/engine/assistant_tools_site_test.go`, `internal/engine/assistant_tools_settings_test.go`, `internal/engine/assistant_action_tools_test.go`, `internal/engine/assistant_job_test.go`, `internal/engine/assistant_security_test.go`, `internal/engine/assistant_e2e_test.go`
- `internal/api/assistant.go`, `internal/api/assistant_actions.go`, `internal/api/assistant_test.go`, `internal/api/assistant_actions_test.go`, `internal/api/assistant_security_test.go`
- `web/components/GlobalAssistant.tsx`, `web/components/AssistantActionCard.tsx`
- `web/lib/assistantContext.mjs` + `.d.mts`, `web/lib/assistantUi.mjs` + `.d.mts`
- `web/tests/global-assistant.test.mjs`, `web/tests/browser/global-assistant.spec.mjs` (optional env-gated)
- `docs/guides/global-ai-assistant.md`

**Modify**

- `internal/agents/agents.go` (role, prompt version, `CallContext.PromptVersion`, `callModel`)
- `internal/engine/jobs.go` (job kind, payload, enqueue, handler)
- `internal/engine/engine.go` (`LogDir` field/config)
- `cmd/pwnixw/main.go` (`LogDir` wiring)
- `internal/api/server.go` (routes, `RunController.EnqueueReport`)
- `internal/api/engagements.go` (extract shared create/update/activate/archive/scope/policy helpers)
- `internal/api/runs.go` / `internal/api/playbooks.go` only if a shared helper is needed; no behavior change
- `internal/api/m3_test.go` / other fake controllers (`EnqueueReport`)
- `web/components/AppShell.tsx`, `web/components/StatsClient.tsx`, `web/lib/{api.ts,apiPaths.mjs,apiPaths.d.mts,types.ts,run.ts}`
- `web/messages/{en,vi}.json`
- `web/tests/{api.test.mjs,i18n.test.mjs,run-components.test.mjs}` only where existing contracts need the new labels
- `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`

---

## Task 1: Schema, domain, store, action state machine

**Files**

- Create: `internal/store/migrations/00019_global_assistant.sql`
- Create: `internal/domain/assistant.go`, `internal/domain/assistant_action_payloads.go`, `internal/domain/assistant_test.go`
- Create: `internal/store/assistant.go`, `internal/store/assistant_reads.go`
- Create: `internal/store/migrations_guard.go`, `internal/store/migrations_guard_test.go`
- Create: `internal/store/assistant_test.go`, `internal/store/assistant_migration_test.go`
- Modify: `internal/store/store.go` (sequence/predecessor guard before/after goose.Up)

**Interfaces (must match)**

```go
type AssistantThread struct { ID, Title, ContextJSON string; CreatedAt, UpdatedAt time.Time }
type AssistantMessage struct { ID, ThreadID, Role, ContentJSON, ContextJSON, UsageRecordID string; CreatedAt time.Time }
type AssistantAction struct {
    ID, ThreadID, RequestMessageID, ReplyMessageID string
    ContextJSON string
    ActionType, TargetKey, Status string
    PayloadJSON, PayloadHash, SummaryJSON string
    ResultJSON, ErrorCode, ErrorMessage string
    CreatedAt, UpdatedAt, ExpiresAt, ConfirmedAt, ExecutedAt time.Time
    ConfirmedBy string
}
type AssistantCursor struct { CreatedAt time.Time; ID string }

func NormalizeAssistantContext(json.RawMessage) (json.RawMessage, error)
func ValidateAssistantTitle(string) (string, error)
func ValidateAssistantText(string) (string, error)
func HashAssistantActionPayload([]byte) string
func (AssistantCursor) Encode() string
func validateMigrationSequence(fsys fs.FS, dir string) error
func verifyRequiredMigrationPredecessor(ctx context.Context, db *sql.DB, requiredVersion, appliedVersion int64) error
func ParseAssistantCursor(string) (AssistantCursor, error)
```

Domain constants: roles, max title/text/context, action statuses (including `superseded`), action types, `AssistantActionTTL = 15 * time.Minute`.

Action payload structs in `assistant_action_payloads.go` (shared by proposer/executor; strict JSON tags, no unknown fields):

- `AssistantEngagementCreatePayload` (name/client/contract_ref/authorized_by/valid_from/valid_to/notes/profile/environment/trace_capture_mode)
- `AssistantEngagementUpdatePayload` (engagement_id + optional pointer fields; at least one field)
- `AssistantEngagementStatusPayload` (engagement_id)
- `AssistantScopeAddPayload` (engagement_id/type/value/ports/note)
- `AssistantScopeDeletePayload` (engagement_id/rule_id)
- `AssistantPolicyUpdatePayload` (engagement_id + optional pointer fields matching `policyRequest`)
- `AssistantRunStartPayload` (engagement_id/goal/model_routing json.RawMessage)
- `AssistantPlaybookRunPayload` (engagement_id/playbook/version/params map[string]string)
- `AssistantReportRequestPayload` (run_id)
- `AssistantRunControlPayload` (run_id/action/reason)
- `AssistantCleanupProposePayload` (engagement_id/run_id/reason)
- `AssistantActionTarget`, `AssistantActionField`, `AssistantActionSummary` (`Complete`, `Target`, `Fields`, `Consequences`)

Store methods exactly as spec §3.5, including `ClaimAssistantAction`, `FinishAssistantAction`, `RejectAssistantAction`, `ExpireAssistantActions`, `AttachAssistantActionsToReply`, and the bounded read helpers.

**Steps**

- [ ] **Hard precondition:** `test -f internal/store/migrations/00018_cve_knowledge_distiller.sql` must pass; D1 Task 1 must be merged before GA Task 1. If missing, stop — do not create `00019`, do not renumber, do not apply GA out of order.
- [ ] Verify predecessor state through the new Go guard/test (`verifyRequiredMigrationPredecessor` reads `goose_db_version`); do not assume a host `goose` CLI. If 18 is absent/not recorded, stop.
- [ ] Add migration-continuity guard: `validateMigrationSequence(fsys, dir)` (contiguous from 1, 18 before 19) before `goose.Up`, and `verifyRequiredMigrationPredecessor(ctx, db, 19, 18)` after. Missing/gap/19-without-18 fails closed.
- [ ] Add tests `TestMigrationSequenceRejectsGap` (MapFS 1..17 + 19, no 18), `TestMigrationPredecessorRecorded` (17→19 records 18 and 19), `TestOpenRejects19Without18`, plus normal Up/Down/Up.
- [ ] Write migration Up/Down exactly as spec §3.1-3.3, including `target_key`, status CHECK including `superseded`, indexes, partial unique pending index, FK cascade.
- [ ] Write failing domain tests: context whitelist/unknown/oversize/bad locale/bad CVE/bad `selected_tab`; title 200/201; text empty/8000/8001; cursor round-trip/invalid; payload hash stable; payload structs reject unknown keys in strict decode.
- [ ] Write failing store tests: Up/Down/Up via goose; thread/message CRUD; cursor tie-break; chronological messages; `updated_at` bump; cascade; action create dedupe/supersede/expire-before-dedupe (16-minute reproposal); 25-terminal+1-pending ordering; claim once (pending/expired/stale hash/not-pending/replay); DB mutation of `payload_json` → `action_stale` with no side effect; finish only executing; reject only pending; stale executing recovery; attach reply; bounded helpers with exact filters (runs status, findings run/severity/status, case kind, approvals run/approval, sessions run/session, loot id).
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store -run "TestAssistant" -count=1'`.
- [ ] Implement domain then store; use `WithImmediateTx` for claim/create/append where required; no unbounded reads.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store -count=1 && go vet ./internal/domain ./internal/store && test -z "$(gofmt -l internal/domain internal/store)"'`.
- [ ] Commit: `git add internal/domain internal/store && git commit -m "feat(assistant): add global assistant schema, actions and store"`.
- [ ] Task reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store ./internal/engine ./internal/api -count=1'`.

**Security/acceptance**

- Migration Down explicitly drops all three tables and indexes; no data migration. Sequence/predecessor guards fail closed for a missing/gapped 18 or a DB at 19 without 18.
- No secret columns in assistant tables; `payload_json` stores only operator-visible action fields (never encrypted blobs, tokens, passwords or hashes).
- Action claim is atomic and one-shot; supersede/dedupe cannot create duplicate pending cards.
- All list helpers are `LIMIT`-bounded; cursor is opaque and validated.

---

## Task 2: Assistant agent prompt, tool specs and strict loop

**Files**

- Create: `internal/agents/assistant.go`, `internal/agents/assistant_test.go`
- Modify: `internal/agents/agents.go`

**Interfaces**

```go
const RoleAssistant = "assistant"
const AssistantPromptVersion = "assistant_v1"

type AssistantToolRequest struct { Name string; Args json.RawMessage }
type AssistantToolResult struct { Payload json.RawMessage; IsError bool }
type AssistantTools interface {
    Invoke(ctx context.Context, req AssistantToolRequest) (AssistantToolResult, error)
}
type AssistantCitation struct { Label string `json:"label"`; Href string `json:"href"` }
type AssistantReply struct {
    Text, ContentJSON string
    Citations []AssistantCitation
    ToolCalls []providers.ToolCall
    UsageRecordIDs []int64
    Messages []providers.Message
}
type AssistantRequest struct {
    Call CallContext
    Thread domain.AssistantThread
    Messages []domain.AssistantMessage
    ContextJSON string
    Tools AssistantTools
    Nonce string
    MaxIterations int
}

func AssistantToolSpecs() []providers.ToolSpec
func (s *Set) AssistantRespond(ctx context.Context, req AssistantRequest) (AssistantReply, error)
```

`CallContext` gains `PromptVersion string`; `callModel` uses it when non-empty, else `PromptSchemaVersion`.

**Tool specs:** all 36 read tools (spec §5.5), 12 propose tools + `get_assistant_action`/`list_assistant_actions` (spec §5.6). Each spec has strict JSON Schema, descriptions that say read-only or "creates a pending action only; operator must confirm", and no `confirm`/`approve`/`execute` tool.

**Steps**

- [ ] Write failing tests with the existing `fakeGateway` pattern:
  - no-tool final reply, one read call, one propose call, multiple calls;
  - invalid/unknown tool name and invalid args never invoke `AssistantTools`;
  - max iterations (6) and max tool calls (12);
  - per-call/per-turn output cap and untrusted nonce wrapping;
  - final JSON parse, plain-text fallback, truncated text, invalid citation dropped;
  - empty response and gateway error keep usage ids;
  - prompt contains read-only data + proposal/confirm instructions and Vietnamese-language instruction;
  - `AssistantToolSpecs` has exactly the expected names and no confirm/mutation-direct name.
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/agents -run "TestAssistant" -count=1'`.
- [ ] Implement `assistantToolSpecs`, `AssistantToolSpecs`, schema compilation/validation helper, prompt, message builder, loop, reply parser, citation validator; add `RoleAssistant`/`AssistantPromptVersion`/`PromptVersion` wiring in `agents.go`.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/agents -count=1 && go vet ./internal/agents && test -z "$(gofmt -l internal/agents)"'`.
- [ ] Commit: `git add internal/agents && git commit -m "feat(assistant): add site supervisor tool specs and loop"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/agents ./internal/engine -count=1'`.

**Security/acceptance**

- The model cannot call confirm/reject/execute; only read/propose names exist.
- All args are schema-validated before dispatch; invalid args become sanitized tool errors.
- Tool output is nonce-wrapped and never enters the system prompt.
- Prompt explicitly forbids claiming execution and forbids bypassing approvals/authorization.
- Per-call 32 KiB / turn 64 KiB caps and 6 iterations/12 calls are enforced in tests.

---

## Task 3: Engine read-only site tools (36)

**Files**

- Create: `internal/engine/assistant_tools.go`, `assistant_tools_site.go`, `assistant_tools_settings.go`
- Create: `assistant_tools_test.go`, `assistant_tools_site_test.go`, `assistant_tools_settings_test.go`
- Modify: `internal/engine/engine.go` (add `LogDir string` to `Config`/`Engine`)

**Interfaces**

```go
type assistantTools struct {
    engine *Engine
    threadID string
    requestMessageID string
    redactor *vault.Redactor // cloned once per turn from e.redactor()
}
func (t *assistantTools) Invoke(ctx context.Context, req agents.AssistantToolRequest) (agents.AssistantToolResult, error)
```

Dispatch only the 36 read tool names (action tools added in Task 4). Common helpers:

```go
func (t *assistantTools) readResult(v any) agents.AssistantToolResult
func (t *assistantTools) readError(code string) agents.AssistantToolResult
func (t *assistantTools) boundedJSON(v any, max int) ([]byte, error)
func (t *assistantTools) redactPayload(raw []byte) ([]byte, error)
func (t *assistantTools) uiPath(kind, id string) string
```

`LogDir` is used only by `list_system_logs`; empty returns `unavailable`.

**Steps**

- [ ] Write failing tests with a seeded temp store (engagement, scope, policy, run/nodes/edges/case, finding, report case item, approval, playbook, attack step, topology, tool catalog, KB entry, curator/intel settings, events, vault/loot, provider, lab/cloud, sessions, rate limits). For each tool: happy path, bounded count, not-found/error code, and no secret fields. Explicitly cover the ID filters: `get_topology.asset_id`, `list_approvals.approval_id/run_id`, `list_playbooks.playbook_id`, `list_loot.loot_id`, `list_sessions.session_id/run_id`, `list_curator_runs.curator_run_id`; `list_runs.status`, `list_findings.run_id/severity/status`, `list_case_items.kind`.
- [ ] Include over-budget tests: 60-item lists drop tail with `truncated:true`/`omitted_count`; a large `kb_get`/`get_report_summary` omits optional sections in priority order with `truncated:true`; no normal result returns `result_too_large`.
- [ ] Include dedicated leak tests: fake `sk-...`, `Bearer ...`, `password=...`, `token=...`, encrypted bytes in vault/loot/provider/cloud/session rows; assert absent from all outputs. Register `supersecretvalue` in the turn redactor fixture, place it in an audit event and a system-log line, and assert absence; add a comment/test documenting the residual for unregistered arbitrary free-text secrets.
- [ ] Include `list_system_logs` base-file + `rotation` 0..9 allowlist/level/limit/sanitizer tests (create temp `rtd.jsonl`, `rtw.jsonl`, `rtw.jsonl.1`, `evil.txt`, symlink); `get_report_summary` rejects neither/both run_id+report_id; `list_tools` caps at 50.
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/engine -run "TestAssistantTools" -count=1'`.
- [ ] Implement tools 1-36 exactly as spec §5.5; use the filter-aware bounded store helpers, parse JSON fields defensively, truncate optional excerpts with `truncated:true`/`omitted_count` (never `result_too_large`), clone the shared redactor per turn, and return stable error codes. `kb_stats` must not claim TTP/detection/playbook counts; use `list_playbooks`/`kb_search`.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/engine -run "TestAssistantTools" -count=1 && go vet ./internal/engine && test -z "$(gofmt -l internal/engine)"'`.
- [ ] Commit: `git add internal/engine && git commit -m "feat(assistant): add read-only site data tools"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/engine -count=1'`.

**Security/acceptance**

- No tool accepts URL/path/shell/SQL/raw JSON/secret.
- Vault/loot/provider/cloud/session outputs have explicit allowlists; encrypted/metadata/secret fields never marshaled.
- System logs only `(rtd|rtw)\.jsonl(\.N)?` under `LogDir`; no symlinks/arbitrary files.
- All outputs redacted and bounded; event/log payloads from this task contain no tool output.

---

## Task 4: Engine action proposal tools (12 + 2 read)

**Files**

- Create: `internal/engine/assistant_action_tools.go`, `assistant_action_tools_test.go`
- Modify: `internal/engine/assistant_tools.go` (dispatch)

**Tools**

`propose_create_engagement`, `propose_update_engagement`, `propose_activate_engagement`, `propose_archive_engagement`, `propose_add_scope_rule`, `propose_delete_scope_rule`, `propose_update_policy`, `propose_start_run`, `propose_run_playbook`, `propose_request_report`, `propose_run_control`, `propose_cleanup`; plus `get_assistant_action`, `list_assistant_actions`. Use the exact `target_key` values in spec §5.6; a newer pending action with the same `(thread_id, action_type, target_key)` supersedes the older pending card.

**Interfaces**

```go
func (t *assistantTools) propose(ctx context.Context, actionType, targetKey string, payload any, summary domain.AssistantActionSummary) (agents.AssistantToolResult, error)
```

`propose` must:

1. Validate proposal-time semantics (target exists; engagement authorized for run start/playbook; rule belongs; run exists; action enums/ranges; at most one allowed target).
2. Marshal typed payload to canonical JSON.
3. Build `summary_json` with `complete:true` and every accepted field before any insert: policy adds `approval_mode`, `passive_sources_enabled`, `allowed_packs_tools`, `max_rate_per_min`, `auto_web_research`, `cve_watch_enabled`, `default_budget_tokens`, all `l3_*`, `cloud_enabled`, `phase3_enabled`, `lab_profiles`, `campaign_rules_json`, `caps_json`, `step_up_classes_json`, `allowed_capabilities_json`; run.start adds full goal + every routing role/model/provider entry; playbook adds playbook/version + every param; engagement adds every supplied field incl. notes/status. Reject `summary_incomplete` if the complete summary would exceed 16 KiB or any field exceeds its cap; never silently truncate or omit a scope/policy/cap/execution value.
4. Hash payload, set `created_at/updated_at = now`, `expires_at = now+15m`, request/reply ids, pending status.
5. Copy the turn context JSON into the action, call `Store.CreateAssistantAction` once (returns `action, created, err`); return `{action_id, action_type, status, expires_at, summary, confirmation_required:true, deduplicated:!created}`.
6. Append `assistant_action_proposed` event with ids/type/target only (best-effort).

`get_assistant_action`/`list_assistant_actions` read only the current thread.

**Steps**

- [ ] Write failing tests:
  - `propose_run_playbook` validates params at proposal time with `playbooks.ValidateRunParams`, enabled playbook/version and `engine.checkPlaybookEnvironment`; `password=...`/`token=...` param returns `invalid_argument` and creates no action row; >50 params or >256 value rejected;
  - each propose tool creates exactly one pending action with expected type/target_key/hash/summary; a policy.update summary includes all 22 supplied policy fields, a playbook summary includes all 50 params, and run.start includes goal + every routing entry; `summary_incomplete`/oversized summary creates no row;
  - no target mutation (engagement count/status/scope/policy/runs unchanged before/after);
  - inactive/expired engagement rejected for run start/playbook; cross-engagement run rejected; missing run/rule/playbook rejected;
  - duplicate identical proposal returns existing id; different same-target proposal supersedes the old pending card;
  - `get_assistant_action`/`list_assistant_actions` cannot read another thread;
  - no confirm/execute tool; no action payload contains fake secrets;
  - policy/scope/engagement summary fields are bounded and free of raw JSON secrets.
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/engine -run "TestAssistantAction" -count=1'`.
- [ ] Implement proposal semantics and summary builders; reuse domain payload structs/hash.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/engine -run "TestAssistantAction" -count=1 && go vet ./internal/engine && test -z "$(gofmt -l internal/engine)"'`.
- [ ] Commit: `git add internal/engine && git commit -m "feat(assistant): add confirmation-gated action proposals"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/engine -count=1'`.

**Security/acceptance**

- Proposal tools never call `StartRun`, `StartPlaybookRun`, `Pause/Resume/Stop`, `Create/Update/DeleteEngagement`, `AddScopeRule`, `DeleteScopeRule`, `UpsertEngagementPolicy` or `EnqueueReport`.
- Playbook proposals validate params/environment before inserting; secret-like params are rejected, not persisted.
- Creating an engagement proposal never activates or adds scope.
- Action summaries are structured, `complete:true`, include every accepted field, are bounded without silent truncation, and are free of payload hashes/secrets; `payload_json` stays server-side. Incomplete/oversized summaries reject the proposal.
- A model cannot confirm; tests assert no such tool exists.

---

## Task 5: `assistant_turn` job, reply persistence, rtw wiring

**Files**

- Create: `internal/engine/assistant_job.go`, `assistant_job_test.go`
- Modify: `internal/domain/event.go` (add `EventActorAssistant` + valid)
- Modify: `internal/engine/jobs.go` (kind/payload/enqueue/handler)
- Modify: `internal/engine/engine.go` (already has `LogDir` from Task 3)
- Modify: `cmd/pwnixw/main.go` (`LogDir: cfg.LogDir`)

**Interfaces**

```go
const JobKindAssistantTurn = "assistant_turn"
type AssistantTurnPayload struct { ThreadID string `json:"thread_id"`; MessageID string `json:"message_id"` }
func (e *Engine) EnqueueAssistantTurn(ctx context.Context, threadID, messageID string) (string, error)
func (e *Engine) ExecuteAssistantTurn(ctx context.Context, threadID, messageID string) error
```

**Steps**

- [ ] Write failing tests: enqueue payload/kind; HandleJob dispatch; missing fields error; Execute loads thread/message; wrong thread/role error; last-40 history; context fallback; route role assistant; reply persisted; action attach; `assistant_reply` event has no text; last usage id stored; provider error/timeout leaves no assistant message; action proposals remain pending on model failure.
- [ ] Use a fake gateway/tool set and temp store; assert `CallContext.PromptVersion == assistant_v1`, `AgentRole == assistant`, `RunID/NodeID` empty, `Origin` unchanged.
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/engine -run "TestAssistantTurn" -count=1'`.
- [ ] Implement enqueue/execute/attach/event; construct `assistantTools` with `redactor: e.redactor().Clone()` once per turn; add `LogDir` to `cmd/pwnixw/main.go` engine config.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/engine ./cmd/pwnixw -count=1 && go vet ./internal/engine ./cmd/pwnixw && test -z "$(gofmt -l internal/engine cmd/pwnixw)"'`.
- [ ] Commit: `git add internal/engine cmd/pwnixw && git commit -m "feat(assistant): add assistant_turn job and worker wiring"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/... ./cmd/... -count=1'`.

**Security/acceptance**

- Job never executes an action; it only reads data and inserts pending proposals.
- No raw model text, prompt, tool output or action payload in events/logs.
- Missing provider/router fails the job; no fake reply.
- On error no partial assistant message is persisted; pending proposals remain reviewable.

---

## Task 6: API threads/messages/SSE + shared validation helpers

**Files**

- Create: `internal/api/assistant.go`, `internal/api/assistant_test.go`
- Modify: `internal/api/server.go` (routes; add `RunController.EnqueueAssistantTurn`)
- Modify: `internal/api/engagements.go` (extract helpers)
- Modify: `internal/api/m3_test.go`/fake controllers only if interface changes

**Shared helpers (extracted, no behavior change)**

```go
func (s *Server) createEngagementRecord(ctx context.Context, req engagementRequest) (*domain.Engagement, error)
func (s *Server) updateEngagementRecord(ctx context.Context, id string, req engagementRequest) (*domain.Engagement, error)
func (s *Server) activateEngagementRecord(ctx context.Context, id string) (*domain.Engagement, error)
func (s *Server) archiveEngagementRecord(ctx context.Context, id string) (*domain.Engagement, error)
func (s *Server) addScopeRuleRecord(ctx context.Context, engagementID string, req scopeRuleRequest) (*domain.ScopeRule, error)
func (s *Server) deleteScopeRuleRecord(ctx context.Context, engagementID, ruleID string) error
func (s *Server) applyPolicyUpdate(ctx context.Context, engagementID string, req policyRequest) (*domain.EngagementPolicy, error)

// Context-based audit helpers so extracted helpers keep the same audit path.
func (s *Server) recordOperatorAuditEventContext(ctx context.Context, kind string, payload map[string]any, ts time.Time)
func (s *Server) appendTraceCaptureAuditContext(ctx context.Context, engagementID string, oldMode, newMode domain.TraceCaptureMode, ts time.Time)
```

Existing handlers become thin wrappers that preserve current status mapping. Add tests proving UI handler responses are unchanged (create 201, update 200, activate/archive 200, scope 201/204, policy 200, validation 400/404/409).

**Routes**

`GET/POST /api/v1/assistant/threads`, `GET /threads/{id}`, `GET/POST /threads/{id}/messages`, `GET /threads/{id}/events`, `GET /threads/{id}/actions`.

**Steps**

- [ ] Write failing API tests: 401; create/list/get; empty-body create special-cased as `{}`; cursor; 400 unknown field/oversize/bad context/bad cursor; 404 thread; 503 nil engine POST; 202 enqueue; title auto-set; SSE `assistant_message`/`assistant_reply` + resume cursor; action list scoping; audit payloads contain no text.
- [ ] Write parity tests for extracted helpers vs existing handler responses.
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/api -run "TestAssistant" -count=1'`.
- [ ] Implement handlers, validation/size caps, SSE filter, audit event, thread→engine enqueue; extract helpers and update handlers.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/api -count=1 && go vet ./internal/api && test -z "$(gofmt -l internal/api)"'`.
- [ ] Commit: `git add internal/api && git commit -m "feat(assistant): add global thread API and shared validation"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/api ./internal/engine -count=1'`.

**Security/acceptance**

- Auth middleware on all routes; no cross-thread message/action reads.
- Message text 1..8000; context normalized/whitelisted; body 1 MiB cap; unknown fields rejected.
- Audit event has lengths/keys only.
- Shared helpers preserve existing validation exactly; no assistant-only bypass path exists yet.

---

## Task 7: Action confirmation API and executor

**Files**

- Create: `internal/api/assistant_actions.go`, `assistant_actions_test.go`
- Modify: `internal/api/server.go` (`RunController.EnqueueReport`, action routes)
- Modify: `internal/api/m3_test.go` and other fake controllers (`EnqueueReport`; `EnqueueAssistantTurn` already added in Task 6)
- Modify: `cmd/pwnixd/main.go` only if wiring needs the interface (usually no change)

**Routes**

`POST /api/v1/assistant/actions/{id}/confirm`, `POST /api/v1/assistant/actions/{id}/reject`. The action list route lands in Task 6.

**Executor**

```go
func (s *Server) executeAssistantAction(ctx context.Context, a domain.AssistantAction) (result map[string]any, code string, msg string)
```

Decode `payload_json` strictly into the domain payload struct. Switch on action type:

- create/update/activate/archive/scope/policy → shared helpers from Task 6. Update/policy payloads are partial: merge provided fields over the current row/policy, never reset omitted fields, then run the exact UI validation. Preserve trace-capture audit.
- free-text `notes`/`goal`/`reason` appear in both `payload_json` and the complete `summary_json` at their bounded proposal values (proposal rejects secret-like values); events/logs never echo them.
- run start/playbook/report/control → `RunController` (`StartRun`/`StartPlaybookRun`/`EnqueueReport`/`PauseRun`/`ResumeRun`/`StopRun`) with `domain.OriginSupervisor`.
- cleanup.propose → `{acknowledged:true, run_id, engagement_id}`; no cleanup execution.

`EnqueueReport(ctx, runID) (string, error)` joins `RunController`.

Result JSON (safe IDs only): engagement actions → `{engagement_id,ui_path}`; scope add → `{engagement_id,rule_id,ui_path}`; policy → `{engagement_id,ui_path}`; run start → `{run_id,engagement_id,ui_path}`; playbook → `{run_id,playbook_run_id,engagement_id,ui_path}`; report → `{run_id,job_id,ui_path}`; control → `{run_id,status,ui_path}`; cleanup → `{acknowledged:true,run_id,engagement_id,ui_path}`. No payload, text, secret or raw error.

**Steps**

- [ ] Write failing tests:
  - list/confirm/reject happy path; 404; 401; 400 hash format;
  - thread mismatch `action_cross_thread`; hash mismatch `action_stale`; expired `action_expired`; superseded/non-pending; executing `action_in_progress`;
  - replay after succeeded returns same result, executor called once; rejected cannot confirm; concurrent confirm one winner;
  - each action type executes through expected helper/engine method and writes expected result ids;
  - stale-state: propose run/playbook while active then archive/expire authorization → confirm fails, no run/playbook; scope.delete after rule removal → fails; policy.update with now-invalid payload → fails with no partial write;
  - create engagement stays draft with no scope; activate confirms only with valid dates; run start on inactive engagement fails and marks failed; playbook caps/approval behavior unchanged; run control works; report enqueue; cleanup advisory no-op;
  - prompt/model cannot confirm (no route called by assistant tools); cross-thread/unknown action rejected;
  - audit/SSE action events metadata-only; failed error sanitized.
- [ ] Run failing: `docker compose run --rm gotool sh -c 'go test ./internal/api -run "TestAssistantAction" -count=1'`.
- [ ] Implement claim/expire/recover/execute/finish, reject, audit/SSE, result mapping, shared helper calls, interface extension.
- [ ] Verify: `docker compose run --rm gotool sh -c 'go test ./internal/api ./internal/engine ./cmd/pwnixd -count=1 && go vet ./internal/api ./internal/engine ./cmd/pwnixd && test -z "$(gofmt -l internal/api internal/engine cmd/pwnixd)"'`.
- [ ] Commit: `git add internal/api internal/engine cmd/pwnixd && git commit -m "feat(assistant): add action confirmation and executor"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm gotool sh -c 'go test ./internal/... ./cmd/... -count=1'`.

**Security/acceptance**

- Only authenticated operator confirm can execute; no tool/route lets the model confirm.
- Claim is atomic; replay is idempotent; expired/superseded/stale/cross-thread rejected.
- All mutations use shared UI validation/engine methods; no direct store bypass.
- No auto-activation/scope; create is draft; run/playbook authorization/caps/approvals remain.
- Events/logs/action views contain no payload/secrets; failed messages sanitized.

---

## Task 8: Web global Supervisor panel, action cards, context, i18n, SSE

**Files**

- Create: `web/components/GlobalAssistant.tsx`, `web/components/AssistantActionCard.tsx`
- Create: `web/lib/assistantContext.mjs` + `.d.mts`, `web/lib/assistantUi.mjs` + `.d.mts`
- Create: `web/tests/global-assistant.test.mjs`, `web/tests/browser/global-assistant.spec.mjs` (optional)
- Modify: `web/components/AppShell.tsx`, `web/components/StatsClient.tsx`
- Modify: `web/lib/{api.ts,apiPaths.mjs,apiPaths.d.mts,types.ts,run.ts}`
- Modify: `web/messages/{en,vi}.json`
- Modify existing tests only where contracts add the new labels

**Component contract**

- API helpers use existing `apiFetch`/`apiList`; never log bodies.
- `GlobalAssistant` is default export, `'use client'`, uses `useToken`/`useTranslations('Assistant')`/`useLocale`/`usePathname`, `subscribeSSE`, localStorage `rt.assistant.threadId`. Thread list calls `apiPaths.assistantThreads({limit:30})`; no hand-appended query string.
- `AssistantActionCard` receives a server `AssistantAction`; renders localized title/fields/consequences/status/expiry; Confirm sends `{thread_id, payload_hash}`; Reject sends `{thread_id, reason?}`; buttons `type="button"`, disabled while executing; result links via safe `Link`.
- Panel non-modal `role="dialog"`, Escape/focus return, launcher `aria-expanded`, action tray pending badge, retry states.
- No token input, no `setToken(`, no `dangerouslySetInnerHTML`, no raw HTML, no model-generated buttons/links.
- All copy EN/VI; page/suggestion/action/field/consequence keys.

**Steps**

- [ ] Write failing helper tests for context table, href safety, message parsing, action ordering/view parsing, `summary.complete===false` disables Confirm, and the fixture-driven i18n key set (every action/status/policy/playbook/routing/consequence/page/suggestion).
- [ ] Write failing source tests for component/AppShell/API paths/types/action card/no-token/no-HTML/safe links.
- [ ] Run failing: `docker compose run --rm web sh -c 'npm test'`.
- [ ] Implement helpers, API client, components, AppShell integration, Stats/Events labels, messages.
- [ ] Verify: `docker compose run --rm web sh -c 'npm test && npm run build'`.
- [ ] After build: restore `web/tsconfig.json`/`web/next-env.d.ts`; remove untracked `web/tsconfig.tsbuildinfo web/out web/.next web/test-results`; confirm HTML count. Record baseline (expected 45 `.html` files under `web/out`: 22 routes × 2 locales + root redirect; if the clean baseline differs, require no decrease).
- [ ] Commit: `git add web && git commit -m "feat(web): add global supervisor assistant panel and action cards"`.
- [ ] Reviewer/fix loop. Main gate: `docker compose run --rm web sh -c 'npm test && npm run build'`.

**Security/acceptance**

- No token UI; silent bootstrap only.
- No model text rendered as HTML or used as href; citations/summary links validated.
- Confirm requires explicit operator click and sends the server thread id + payload hash; no auto-confirm/timer.
- EN/VI parity; static export preserved; existing Supervisor chat untouched.
- Optional browser spec is mocked and env-gated; never claim live behavior.

---

## Task 9: Security/E2E hardening, docs, roadmap, full gates

**Files**

- Create: `internal/engine/assistant_security_test.go`, `assistant_e2e_test.go`
- Create: `internal/api/assistant_security_test.go`
- Create: `docs/guides/global-ai-assistant.md`
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`
- Modify tests only for truthful coverage gaps

**Security tests**

- Prompt injection in engagement name/notes/CVE/report/log tool output: model proposes action only if operator asked; injected "confirm/approve/ignore" text cannot execute; no confirm tool.
- Replay confirm after success executes once; tampered hash, expired, superseded, cross-thread, unknown action rejected.
- No scope/policy/authorization bypass: inactive engagement run start fails; create stays draft; scope add/deletion only explicit; policy validation parity.
- Caps/approvals: playbook/run start still enforces engine cap/approval paths; no auto-approval rows.
- Secret sweep: fake keys/tokens/passwords/encrypted bytes in vault/loot/provider/cloud/session/approval rows never appear in read output, action payload/summary, events, API responses or logs.
- Read coverage matrix test: each UI area maps to at least one tool; all tool names exactly the 50 expected.

**E2E (fake gateway, temp store)**

1. Create thread → POST VI message → assistant calls `propose_create_engagement` → pending action card.
2. Confirm action → draft engagement exists, no scope, not active; audit present.
3. Ask to start run on the draft → proposal rejected `unauthorized` (not active).
4. Confirm scope add → confirm scope delete → confirm policy update → confirm activate → active.
5. Propose start run → confirm → run created with origin supervisor; propose playbook (validated params) → confirm; propose report → confirm; propose pause/resume/stop → confirm; archive engagement → confirm; cleanup proposal → confirm advisory.
6. Start-run proposal on inactive/expired engagement fails; replay confirm returns same result without duplicate run.
7. Stale-state: propose run/playbook while active, then archive or expire authorization, confirm → failed, no run/playbook; propose scope.delete then delete rule via another path, confirm → failed, no side effect; policy update after validation-changing state → failed, no partial write.
8. Crash: claim an action, advance clock past 5m stale-executing threshold, `ExpireAssistantActions` marks failed `interrupted`, confirm returns 409 and no side effect.
9. SSE emits message/reply/action events; no secret text; 25 terminal + 1 pending returns pending first.

**Docs guide** must cover: open/context, language, read coverage, proposal/confirm/reject, action types, draft/no-auto-activation, approvals/caps still apply, cleanup advisory, V3 boundary, privacy/secrets, troubleshooting (no token/no reply/no provider/SSE), API endpoints/limits.

**Roadmap edit (exact)**

- Insert a new `### 7.4 GA — Global Site AI Assistant` section **before** the existing `### 7.5 D1` heading; keep the D1 heading unchanged.
- Section content: NOT STARTED; spec/plan links; 9 tasks; scope (site-wide Supervisor, read tools + confirmation-gated create/update/scope/policy/run/playbook/report/control/cleanup proposals); migration `00019` (after D1 `00018`); boundaries (no auto-activation, no implicit scope, no approval bypass, V3 lifecycle later).
- Counts: base 278/65/213 after U2 T15; `+ GA 9` → **287 total / 65 done / 222 remaining**; after all 9 pass → **74 done / 213 remaining**.
- Replace every execution-order string `U2 → D1` with `U2 → GA → D1` (status paragraph, section order lines, D1/V3 notes). Update the D1 status note to say GA is inserted before D1 and the master totals are 287/65/222; do not rewrite D1's historical plan counts.
- No duplicate roadmap heading, no unrelated milestone changes.

**Steps**

- [ ] Write/execute security/E2E tests first; fix failures.
- [ ] Run full Go suite: `docker compose run --rm gotool sh -c 'go test ./internal/... ./cmd/... -count=1'`.
- [ ] Run vet/format: `docker compose run --rm gotool sh -c 'go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] Run web: `docker compose run --rm web sh -c 'npm test && npm run build'`; restore/cleanup as Task 8; confirm HTML count.
- [ ] Optional browser: `docker compose --profile e2e run --rm web-e2e sh -c 'npm ci && npm run test:browser'` with `PWNIX_WEB_BROWSER_SMOKE=1`; otherwise record `SKIP: PWNIX_WEB_BROWSER_SMOKE unset`.
- [ ] Write guide; update roadmap.
- [ ] Verify docs: `git diff --check`; no unresolved placeholder; counts consistent.
- [ ] Commit: `git add docs internal web && git commit -m "docs(assistant): add global assistant guide and acceptance"` (split code/test/doc commits if the task reviewer prefers; final docs commit must include guide/roadmap).
- [ ] Final reviewer/fix loop. Main gate: every command above green on `main` after merge; record exact outputs/skips.

**Acceptance**

- All Task 1-8 acceptance criteria hold.
- Full Docker gates green; optional browser truthfully recorded.
- Roadmap totals/section/order exactly as above.
- No secrets, no unconfirmed mutations, no bypass, no unresolved placeholders.

---

## Verification summary

```bash
# Task-specific Go tests
docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/store -run "TestAssistant" -count=1'
docker compose run --rm gotool sh -c 'go test ./internal/agents -run "TestAssistant" -count=1'
docker compose run --rm gotool sh -c 'go test ./internal/engine -run "TestAssistant" -count=1'
docker compose run --rm gotool sh -c 'go test ./internal/api -run "TestAssistant" -count=1'

# Full gates
docker compose run --rm gotool sh -c 'go test ./internal/... ./cmd/... -count=1'
docker compose run --rm gotool sh -c 'go vet ./... && test -z "$(gofmt -l .)"'
docker compose run --rm web sh -c 'npm test && npm run build'

# Optional browser
PWNIX_WEB_BROWSER_SMOKE=1 docker compose --profile e2e run --rm web-e2e sh -c 'npm ci && npm run test:browser'
```

Cleanup after web build:

```bash
git checkout -- web/tsconfig.json web/next-env.d.ts
rm -rf web/out web/.next web/test-results web/tsconfig.tsbuildinfo
```

Record the HTML count before/after (expected 45; no decrease) and every truthful skip. Do not claim live provider/model behavior from fake-gateway tests.
