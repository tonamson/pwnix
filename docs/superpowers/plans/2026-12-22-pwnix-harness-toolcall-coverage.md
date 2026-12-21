# Pwnix Harness Tool-Call Coverage & Control Addendum

> **Status: PLANNED — addendum beyond the 299-task baseline (Tasks H1–H10 = 10 tasks, 0 done / 10 remaining; combined with Autonomous Max A1–A8: 317 tracked tasks / 167 done / 150 remaining). Execute after U3 Task 13, U5 Tasks 3–13, U8 Tasks 1–9, ARTEX P2 (runner/manifest) and in parallel with Autonomous Max A1–A8 where independent; before U6/Production Hardening acceptance.**
>
> **Constraint:** authorized pentest/red-team harness only. All tool calls flow through existing policy/scope/approval/caps/rate/ATEC/redaction/cleanup invariants; no secrets in schemas/results/events/traces; no ARTEX code/deps. Do not duplicate existing registries (`toolcatalog`, M6 `InternalToolSpec`, U3/U4/U5/U8/V4/V5 surfaces); add adapters/registration and close coverage gaps.

## 1. Why this addendum (current tool-call audit)

Current LLM tool-call surface is strong for manifest-pinned tools (M6/manifests), supervisor orchestration, GA assistant read/propose tools, REA/V4 internal tools, and V5 crypto request/status; but **not yet enough for autonomous maximum impact**:

| Capability | Current state | Gap |
|---|---|---|
| Tool discovery/catalog | `toolSpecsForRole` returns manifests + internal tools per role; no agent-facing filtered catalog | Agents cannot query allowed tools/policy/approval hints per engagement; discovery/role drift |
| U3 sessions/C2/pivot/cloud/cleanup actions | API/UI + playbooks/manifests; no dedicated agent tool-call bridge for session ops/service actions/listeners/routes/cloud resources/cleanup attestation | Autonomous agent cannot invoke U3 service/session/cloud actions under policy/approval pause/caps via tool calls |
| U5 research tools | Task 3 implements source_* specs; Task 11 registers engine tools (in progress) | Not merged; no source/build/static/patch/variant/fuzz/crash/hypothesis/differential/OAST/replica/verify tools yet |
| U8 chains | Task 1 store started; Tasks 2–9 pending | No chain propose/list/get/analyze/verify tools for agents/planner |
| U4/V4/V5 tool coverage | Manifest tools, REA tools, V5 request/status supervisor tools; some operator-only | Audit missing worker-facing safe tools (report/PoC status/request, V4 platform, V5 preview/key info) while keeping operator-only actions unexposed |
| Flexible gated bash | P2 plan approved; Tasks 1–3 in progress; runner/manifest Tasks 4–6 pending; allowlist curl+openssl | Runner not done; allowlist narrow; no operator-approved rule-pack extension mechanism |
| Tool result protocol | Existing worker loop, nonce wrapping, approval pause for manifests/internal tools | No uniform structured result envelope/error taxonomy/retry hints; duplicate-call/loop guard in worker loop; uniform artifact/evidence binding; output caps/truncation metadata |
| Operator-only action protection | Some operator-only endpoints/tools exist | Need declarative registry matrix enforcing `OperatorOnly`/`PlannerSelectable=false` across tools/registry/planner (ties to A3) |

## 2. Non-negotiable invariants

- **Uniform gates:** every H tool call uses existing `policy.Evaluate`/V2 policy, scope matcher, approval workflow (request -> operator approve -> single-use consume; in-run `needs_approval` pause/resume), caps (`action`/hosts/accounts/sessions/vms/cloud_resources/time_box/tokens), rate limits, L3/gateway/network mode, credential staging (`credential_ref` only), ATEC/redaction, cleanup/rollback, audit events.
- **Operator-only matrix:** approvals/decisions/confirmations, scope/brief/plan confirm actions, V5 approve/execute/destination/mainnet/waiver, destructive/two-key/critical-only actions, provider/key settings, raw evidence access are **never** agent tool-callable; declarative `OperatorOnly/PlannerSelectable` metadata + tests (including planner/LLM attempting them).
- **Structured result envelope (untrusted data):** `{"trust":"untrusted","status":"ok|denied|needs_approval|failed|unavailable","error_code":"...","retryable":bool,"hint":"...","output":...,"truncated":bool,"artifact_refs":[...],"evidence_refs":[...],"approval":{...}}`; bounded output (≤64KiB default, explicit artifact for larger), per-run nonce wrapping; no secrets/raw operator values; errors redact.
- **Loop protection in worker tool loop:** max tool turns/calls per node, duplicate identical tool+canonical args call detection (reject repeated unchanged calls after bounded retries), per-call timeout, error retry classification (only retryable codes), no infinite tool loop; budget/caps fail-closed; approval wait counts separately; kill/stop cancels.
- **Idempotency & evidence binding:** tool invocation ID/canonical args hash persisted; retry of approved action uses existing invocation/approval binding; result artifact bound to run/node/tool/invocation hash; findings/evidence created from results link sealed evidence/artifact hashes (P1 traffic/evidence mechanisms); no raw target/operator secret leaks.
- **Strict schemas & role allowlists:** JSON schema `additionalProperties:false`, bounded lengths/enums; role allowlist per tool; unknown tool/arg/out-of-scope denied before side effects; tests per role/negative auth.
- **Truthful capability:** missing tool/image/lab returns `unavailable` with reason (never fake success); live/gated skips exact reasons; context tar refresh only if embedded roots change; no migration by default (next free at execution if proven necessary; never edit applied migrations).
- **No duplicate registries/routes/tables:** reuse `internal/engine/internal_tools.go` `InternalToolSpec`, `toolcatalog`, U3/U5/U8/V4/V5 packages; H tools register via central registry with metadata; adapters only.

## 3. Tasks (implementation-ready)

### Task H1: Filtered tool catalog & discovery tool

**Files:** Create `internal/engine/tool_catalog.go`, `internal/engine/tool_catalog_test.go`; modify `internal/agents/{supervisor.go,worker.go,assistant.go}` prompts/tool exposure only if needed; reuse `toolSpecsForRole`/`InternalToolSpecsForRole`/`toolcatalog.List`.

**Interfaces:**
```go
type ToolCatalogEntry struct { Name, Description, Source, RoleListJSON string; InputSchema json.RawMessage; Risk, ApprovalClass string; RequiresApproval bool; PlannerSelectable, OperatorOnly bool; Modes []string; Available bool; UnavailableReason string }
func AvailableToolCatalog(ctx context.Context, st *store.Store, engagementID, role string) ([]ToolCatalogEntry, error)
```
- Internal read-only tool `list_available_tools` (allowed roles: supervisor/planner/recon/analyst/exploit/verifier/code_analyst/vuln_researcher/exploit_dev? per role allowlist; strict schema `{engagement_id}`); returns policy/role-filtered tool list (manifest + internal + U3/U5/U8/V4/V5 registered adapters) without secrets, marks operator-only/unavailable; no side effects. Also helper for UI/tool catalog.
- Tests: role allowlist/denied roles, unknown engagement/out-of-scope, operator-only omitted/marked, unavailable tool reason, schema completeness parity with `InternalToolSpecsForRole`, no secret; `go test ./internal/engine ./internal/agents`.

### Task H2: U3 session/service/pivot/cloud/cleanup agent tools

**Files:** Create `internal/engine/u3_action_tools.go`, `internal/engine/u3_action_tools_test.go`; modify `internal/engine/worker.go`/`internal_tools.go` registration (no duplicate registry); reuse U3 `services.Manager`/API handlers/cloudbroker/attack cleanup.

**Tools (strict schema, role allowlists, policy/approval/caps):**
- `service_profiles_list` (read): engagement/role-filtered profiles/actions/capabilities.
- `session_create` (write/approval per profile step-up, 409-style needs_approval envelope): engagement_id, service_profile, kind/image_ref/segment_id optional, approval_id/hash; delegates services.Manager create path.
- `session_action` (governed): session_id + op enum `start|health|rotate|stop|exec|file_upload|file_download|service_action|listener|route`, action/input/credential_ref/approval_id/hash; delegates API/manager; file upload/download bounded artifact refs; pause/needs_approval; replay/expired/tamper rejected.
- `session_stop` (idempotent, cleanup attestation), `session_rotate` (approval policy), `session_actions_list` (redacted bounded).
- `pivot_route_add`/`pivot_route_remove` (scope/CIDR/L3), `cloud_resources_list` (read), `cleanup_attestation_get` (read run cleanup/persistence/ATT&CK refs).
- Never expose operator-only approve/scope/plan/mainnet confirmations; no raw secrets/service tokens; all results envelope + nonce-wrapped; caps `actions`/`sessions`/`cloud_resources`; ATEC refs only; tests real temp store/services/cloudbroker/httptest + role/scope/approval/replay/cap/redaction/loop-safe.
- **Depends:** U3 Task 12/13 merged (API/manager stable); register in central tool registry with `OperatorOnly=false` only for safe/approved actions.

### Task H3: U5 research tool registration & role wiring

**Files:** Modify `internal/engine/internal_tools.go`/`worker.go`/new `internal/engine/research_tools.go`, tests `internal/engine/research_tools_test.go`; consume `internal/researchtools` specs/executor (U5 Task 3), U5 Tasks 4–12 services.

- Register U5 `source_search/source_read/source_symbol/source_callgraph/source_routes/source_sbom/source_secret_scan/source_diff/source_patch_variant` plus build/static/patch/variant/fuzz/crash/hypothesis/differential/OAST/replica/verify tools as they land; exact role allowlists (`code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier` as appropriate; supervisor/planner/reporter/curator restrictions); strict schemas/args sanitization via shared registry; approval classes/share U1 for `research_action`/`fuzz_run`/`oast_listener`/`experiment_run`/`live_verification`; caps (`actions`/`hosts`/`accounts`/`sessions`/`vms`/`cloud_resources`/time_box/tokens); unavailable image/tool returns typed status/reason; untrusted output nonce/trust envelope; no secrets.
- Tests: role allowlist/unknown tool/args rejection; source scope engagement match; fuzz campaign approval/caps; research verification policy integration (research_repro ≥2 lab_replica, in_scope never verifies research); no duplicate registry; real temp store/artifacts/fake experiment.
- **Depends:** U5 Task 3 (specs) + U5 Tasks 4–12.

### Task H4: U8 chain/gadget tool-call coverage

**Files:** Create `internal/engine/chain_tools.go`/tests; reuse U8 `internal/chaingraph`, `verify.ChainService`, U8 APIs/Task 7.

- Tools: `chain_list/get` (read, same-engagement bounded), `chain_analysis_run` (experiment/action governed, bounded depth 2–5/≤10 members/≤20 candidates, candidate-only), `chain_propose` (LLM proposal strict schema cites existing finding/evidence IDs; candidate only; never verifies/escalates), `chain_verify_request` (request/approval-governed verification, consumes shared approval; delegates U8 verification gate), never expose direct verified/severity mutation/operator confirmation.
- Rules: candidate ≠ verified; severity escalation evidence-gated; cross-engagement rejected; untrusted/redacted output; caps/approval; tests real store/verify fakes (no duplicate state machine).
- **Depends:** U8 Tasks 1–7.

### Task H5: U4/V4/V5 tool coverage & operator-only matrix

**Files:** Create `internal/engine/tool_matrix.go`/tests or extend `internal/engine/internal_tools.go`; audit/modify U4/V4/V5 internal tools registration; tests `internal/engine/tool_matrix_test.go`.

- Audit every manifest/internal tool/registered action across U4 report/PoC, V4 REA/platform, V5 cryptotools/impactproof; identify missing safe worker-facing tool calls: e.g. `report_status/get` (safe read; report request already supervisor), `poc_package_status`/`poc_replay_request` (approval-governed, never operator-only execute), V4 platform/REA read/analyze tools as merged, V5 `crypto_proof_preview`/`crypto_key_inspect` safe reads + proposal request/status (already); operator-only actions (`approve_crypto_proof`, `execute_crypto_proof`, destination/mainnet/settings/waiver) must never be exposed.
- Declarative `ToolMatrix` metadata (`OperatorOnly`, `PlannerSelectable`, approval kind, role allowlist, capabilities) consumed by H1/A3; tests assert every operator-only route/tool has no agent spec and planner/LLM attempt denied before side effect; no secret in schemas/results; cross-engagement denied.

### Task H6: Tool-call protocol hardening, structured errors & worker loop guard

**Files:** Modify `internal/engine/{worker.go,internal_tools.go,tool_result.go?}`, `internal/agents/worker.go`; tests `internal/engine/tool_protocol_test.go`, `internal/agents/worker_loop_test.go`.

- Uniform result envelope + error taxonomy (`invalid_args`, `denied`, `scope_denied`, `needs_approval`, `approval_invalid`, `cap_reached`, `unavailable`, `timeout`, `tool_error`, `internal_error`; retryable bool; hint safe); bounded output ≤64KiB default + artifact ref for larger; per-run nonce wrap; no secrets.
- Worker loop: max tool turns/calls per node; duplicate identical canonical tool call guard (same tool+args on unchanged state → reject/return hint after bounded retry); timeout per call; only retryable errors retried; approval pause/resume preserves invocation/approval hash; kill/stop cancels; no silent truncation; tests duplicate-loop stops, prompt-injection result, secret redaction, approval resume, cap pause.

### Task H7: Tool result evidence binding & artifact refs

**Files:** Modify `internal/engine/worker.go`/`internal/tools/*` result handling, `internal/evidence/*` or `internal/artifacts` integration; tests `internal/engine/tool_evidence_test.go` (or reuse P1 evidence binding).

- Every tool result artifact stored with provenance `{run_id,node_id,tool_name,invocation_id,canonical_args_hash,exit_code,sha256}`; tool outputs that create findings link sealed evidence/artifact SHA-256; raw target evidence via existing ATEC class/exemption only; operator-class secrets never stored; findings link evidence refs not raw bytes; tests tamper/missing evidence fail closed, no raw secret in DB/events/logs/artifacts.

### Task H8: Gated bash rule-pack extension (operator-approved)

**Files:** Modify P2 `internal/argvgate/registry.go`/rules if needed + operator config/CLI script; tests `internal/argvgate/rulepack_test.go`; docs.

- After P2 runner/manifest merged: implement operator-configured rule-pack allowlist (strict schema, startup validation, default remains curl+openssl; rule pack cannot override operator-only/forbidden commands; each rule includes validator/target extractor/risk/approval/network/redirect rules + bypass tests). Proposed initial safe pack for operator approval: `rg`/`grep` (bounded `/work` paths), `jq`, `file`, `sha256sum`, `head`/`tail`, `sed` read-only (no in-place), `dig`? (network rule/scope), `whois`? Each rule needs tests; no interpreters `-c`/`-e`, no `bash/sh`, no `xargs/find -exec/sudo/env`, no writes outside `/work/out`. If operator has not approved additional commands, ship mechanism + default pack unchanged + docs; tests verify unapproved command remains denied.

### Task H9: Role prompts/tool-choice guidance & coverage evaluation

**Files:** Modify agent prompt builders/skills to include compact tool catalog/usage rules; tests; coverage test ensuring every A3 Action Registry entry maps to an agent-callable tool or explicit operator-only/unavailable; benchmark metrics (tool success/error rate, loop stops, approval pauses, evidence-bound results).

- Generate concise per-role tool guidance from registry (no huge prompt bloat); ensure planner/worker know approval flow, untrusted outputs, no operator-only attempts; coverage test prevents registry/tool drift; docs.

### Task H10: Full gates, independent review, docs/acceptance

- Docker-only gates: targeted engine/agents/tool packages; full Go gate `go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1` once (truthful ok/no-test/flake reruns/skips); `gotool-race` focused tool loop/concurrency; web tests/build if UI touched; `git diff --check`; clean status; context tar + IAP tests if embedded roots change; no migration edits (latest at execution; next free re-check).
- Independent security review 2 rounds max (no secret/raw leaks, scope/approval/caps/ATEC/cleanup preserved, operator-only matrix, loop guard, tool result untrusted); fix blockers; docs `docs/guides/harness-tool-calls.md`, runbook; acceptance report with actual commands/counts/skips/limitations; update roadmap/ledger counts only after review/gates/merge.

## 4. Counts / tracking

- H1–H10 = 10 tasks outside 299 baseline (0 done / 10 remaining).
- Combined with baseline + A1–A8: 299 + 8 + 10 = **317 tasks / 167 done / 150 remaining** (ARTEX P2 6 tasks tracked separately; P3 optional).
- Migration rule: no migration by default; if H work proves a needed durable field/table, stop and request explicit approval for one named migration at execution next free (never edit applied migrations; one allocator lock).
