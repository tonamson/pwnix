# Pwnix Harness Tool-Call Coverage & Control Addendum

> **Status: IN PROGRESS — H1–H10 COMPLETE & reviewer APPROVED; addendum beyond the 299-task baseline (Tasks H1–H10 = 10 tasks, 10 done / 0 remaining; combined tracked scope 317 tasks (299 baseline + 8 A + 10 H) / 207 done / 110 remaining). Execute after U8 Tasks 1–9, U5 Tasks 4–12 + Task 11, ARTEX P2 Tasks 1–6 (as each H task's dependency matrix in §2 requires), before Autonomous Max A1–A8/U6/Production Hardening acceptance. H1–H10 supply the tool matrix, agent-callable tools, approval bridge, result protocol and evidence binding that A3/A4 consume.**
>
> **Constraint:** authorized pentest/red-team harness only. All tool calls flow through existing policy/scope/approval/caps/rate/L3/ATEC/redaction/cleanup invariants; no secrets in schemas/results/events/traces; no ARTEX code/deps. Never duplicate existing registries/routes/tables/types (`toolcatalog`, M6 `InternalToolSpec`, existing `/api/v1/tools`, GA `list_tools`, U3/U4/U5/U8/V4/V5 surfaces); extend/adapt them. Never edit applied migrations; one allocator at a time; no migration by default (explicit approval if a durable field/table is proven necessary).

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

## 1. Tool-call audit (current main baseline `4d637ae` + later U8/P2 merges)

| Surface | Actual current mechanism | Gap for maximum-impact autonomy |
|---|---|---|
| Worker LLM tools | `toolSpecsForRole(role)` = `toolcatalog.List()` filtered by `AllowedRoles` + `InternalToolSpecsForRole(role)`; dispatch via engine internal-tool execution / `toolexec` manifest path | Internal-tool path does **not** run full scope/target/rate/L3/EvalV2 scanning gates (scope check hardcoded "sandbox scope rules not applied"); no tool catalog metadata/operator-only matrix; new domains lack tools |
| Supervisor | Fixed `SupervisorToolSpecs` (orchestration/read/propose-only tools: start run, run playbook, findings/topology/list, request report, propose run control/cleanup/brief/scope/plan, review/convergence, request_crypto_proof/crypto_proof_status) | No U3 session/service/pivot/cloud/cleanup action tools; no U5 research read tools beyond knowledge; no chain read tools; proposal-only surfaces must remain non-planner-executing |
| GA Assistant | `AssistantToolSpecs` (36 read + 12 propose + 2 action-read; includes global `list_tools`); `/api/v1/tools` is a separate HTTP API listing (not an assistant tool spec) | Already has global discovery; H1 reuses `/api/v1/tools` listing logic and `list_tools` where appropriate; worker/supervisor role/engagement-scoped catalog needs metadata reuse not a duplicate global tool |
| Planner | Planner passes nil tool specs (`internal/agents/planner.go`); planning is structured model output, not tool calls | Needs compact tool/action catalog context from H1/H5 matrix (no new planner tool dispatch assumed) |
| U3 sessions/services/cloud/cleanup | API/UI (Task 12) + playbooks/manifests; `services.Manager` methods and async `session_op` jobs | No agent-callable tool bridge for session/service/pivot/cloud/cleanup; approval model is `service_action` vs engine `tool_invocation`; API handlers HTTP-coupled |
| U4 report/PoC | Manifest `poc_runner`, `report_render` node, supervisor request_report, U4 APIs | Missing worker-facing safe status/request tools; operator-only PoC approval/execute must stay out |
| U5 research | Task 3 merged (`internal/researchtools/{specs.go,executor.go}` source_* specs/executor); Task 11 **not started**; Task 4 in progress | Source_* not registered to engine until Task 11; build/static/patch/variant/fuzz/crash/hypothesis/differential/OAST/replica/verify tools/schemas/roles/approval not defined |
| U8 chains | Plan Tasks 1–9 (Task 1 in progress); Task 4 explicitly no new `chain_propose` internal tool; worker `AgentReport.chains` persisted by Task 5; Task 6 `chain_analysis` experiment node kind (no planner tool) | Must not add duplicate proposal/extend-registry path; chain read/status exposure and experiment wiring need precise integration |
| V4/V5 tools | V4 REA internal tools/platform manifests; V5 six crypto tools (`crypto_key_scan`, `crypto_wallet_inspect`, `crypto_sweep_plan`, `crypto_sweep_execute`, `crypto_sweep_verify`, `crypto_capability_probe`) + supervisor request/status | `crypto_sweep_execute` is accepted agent-callable critical approval-gated tool (role exploit) with two-key approvals in args, not OperatorOnly; needs PlannerSelectable=false matrix, not hiding; V4/V5 coverage audit needed |
| ARTEX P2 gated bash | Plan approved; Tasks 1–3 core in progress; runner/manifest Tasks 4–6 pending; default allowlist curl+openssl | Runner/manifest not merged; rule-pack extension must be compiled code rules + operator enablement only (no config-defined validators/catch-all) |
| Internal tool execution gates | Manifest path has scope/target/segment/rate/L3/credential/EvalV2; internal path lacks | Need shared internal-tool gate adapter + single approval bridge (below) before exposing action tools |
| Tool-call result protocol/loop | Worker max iterations exists; outcomes `done|failed|needs_approval|denied`; nonce wrapping; sequential multiple calls | No uniform structured error envelope/retryability/truncation/artifact refs; no duplicate canonical-call guard; no uniform tool-result artifact/evidence provenance; no tool metrics/catalog parity test |

## 2. Dependency / parallel matrix (one canonical order)

Execution order: `... U5 → U8 (1–9) → TOOLCALL (H1–H10) → AUTONOMOUS-MAX (A1–A8) → U6 → Production Hardening ...` (H1–H10 before A1–A8; A1 may start once U8 Task 6 `internal/chaingraph` exists; A3 additionally depends on H5).

| Task | Depends on | Can run in parallel with |
|---|---|---|
| H1 ToolMatrix + filtered catalog | current main; U3 Task 12 merged contract; existing `/api/v1/tools` + GA `list_tools` | U8 U5 (read-only integration; re-register later as tools land) |
| H2 U3 action tools | U3 Task 12 contract merged; H1 matrix; H6 gate/approval bridge (implement bridge interface first in H6 or shared in H1) | U5/U8/P2 |
| H3 U5 additional research tools | U5 Tasks 4–12 + Task 11 (source_* registry merged); U5-owned `researchtools`; H1/H6 | U8/P2 |
| H4 U8 chain integration | U8 Tasks 1–7 (Task 9 for rtw wiring if needed); H1/H6 | U5/P2 |
| H5 U4/V4/V5 audit + operator-only matrix | H1 ToolMatrix; U4/V4/V5 merged (yes) | H2/H3/H4 |
| H6 Internal-tool gate adapter + approval bridge + result/loop protocol | H1 matrix; existing engine approval/tool_invocation; U3/U5/U8 approval kinds understood | H5 |
| H7 Tool-result evidence/artifact provenance | H6; existing artifacts/invocation/evidence (P1 traffic binding is NOT a generic provenance store) | H2/H3/H4 |
| H8 gated-bash rule-pack extension | ARTEX P2 Tasks 1–6 merged (runner/manifest/fuzz/review); operator approval recorded | H2–H7 |
| H9 role tool-choice guidance + coverage tests + metrics | H1–H7; existing registries; A3 adds its own ActionRegistry↔ToolMatrix parity test (H9 does not depend on A3) | H8 |
| H10 gates/review/docs/acceptance | H1–H9 | — |

Do not claim H3 before U5 Task 11, H4 before U8, H8 before P2; H2 depends on U3 Task 12 contract (merged), **not** U3 Task 13.

## 3. Non-negotiable invariants

- **Uniform gates via shared internal-tool gate adapter (H6):** every internal tool call (existing + H2/H3/H4) runs declared gate pipeline before side effects: target/segment extraction from validated args (spec-declared extractor; fail closed if network/pivot/cloud tool has no extractor), scope matcher, `policy.EvaluateV2` / research action policy, rate limits, caps, network/L3/gateway mode, credential staging (`credential_ref` ONLY, never raw), audit/cleanup hooks. Manifest tools keep existing `toolexec` gates; shared adapter must not weaken them. Tests prove out-of-scope target/internal tool denied before side effect.
- **Single approval/resume bridge, no model-supplied approval IDs:** extend `InternalToolSpec` with explicit `ApprovalBinding`/`ApprovalKind` + `BuildApprovalPayload` so the engine requests/records the correct shared approval kind (`tool_invocation` for normal internal tools, `service_action` for U3 manager actions, `research_action` for research actions, `poc_replay` for chain verification) and links the ToolInvocation; on resume engine validates approval status/kind/hash/expiry/run/node and passes a server-held `ApprovalGrant` (context/struct field, never JSON args) to the spec/service; underlying service/verifier consumes that same approval once via `approval.Service` (no second approval creation/consumption). Model JSON schemas for new tools must not accept `approval_id`/`approval_hash` as model-supplied args; tests request→approve→resume→consume→replay/expired/tamper/non-burn. Existing accepted V5 `crypto_sweep_execute` contract (approval args required by V5 tests) is preserved untouched and marked `PlannerSelectable=false` in matrix.
- **Operator-only/PlannerSelectable matrix (H1/H5):** concrete `ToolMatrix` covers manifests, internal tools, supervisor tools, assistant tools, U3 actions, U4 report/PoC, U5 research, U8 chains, V4/V5, P2 gated-bash. Operator-only/never agent-callable: approval decisions, scope/brief/plan/engagement confirmations, destination registration/settings, mainnet enablement/settings, waivers, provider/auth/secret settings, raw evidence reads. `crypto_sweep_execute`: agent-callable (role exploit) critical approval-gated, `OperatorOnly=false`, `PlannerSelectable=false` (preserve V5 tests). Destructive/critical/two-key actions generally `PlannerSelectable=false`. Tests every operator-only route/tool has no agent spec and planner/LLM attempt denied before side effects.
- **Structured untrusted result envelope + backward compatibility (H6):** existing outcome statuses `done|failed|needs_approval|denied` remain authoritative; extend result payload with `trust:"untrusted"`, `error_code`, `retryable`, `hint`, `truncated`, `artifact_refs`, `evidence_refs`, `approval_required` metadata mapped from existing outcome; bounded output ≤64KiB default with artifact ref for larger; per-run nonce wrapper; no secrets/raw operator values. Duplicate canonical tool+args call guard applies only to repeated identical calls on unchanged state (must not block approval resume or legitimate changed-state retry); worker max-iteration/kill/timeout/approval accounting preserved; multiple calls per turn execute sequentially with preflight approval accounting.
- **Tool result provenance/evidence (H7):** `artifacts.Store.Put` provenance is a string; encode structured JSON `ToolResultProvenance{RunID,NodeID,ToolName,InvocationID,CanonicalArgsHash,ExitCode,SHA256}` into provenance string and existing `domain.ToolInvocation` fields (no migration); shared writer for manifest+internal tools; findings/evidence link sealed artifact/evidence hashes via existing evidence service (target evidence ATEC classes/exemptions; operator-class absent); tests tamper/missing hash fail closed; if a new column is proven unavoidable stop and request explicit migration approval.
- **Strict schemas/roles:** `additionalProperties:false`, bounded lengths/enums; exact role lists from `toolcatalog.validRoles`/`agents.Role*` and U5 Task 11 additions (`code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`, etc. as defined by U5); unknown tool/arg/role/scope denied; no role widening without tests.
- **Truthful capability/skips:** missing image/tool/lab returns unavailable/skip with exact reason; no fake success; live-gated skips honest; no migration by default; context tar refresh only if embedded roots change.
- **No ARTEX code/deps.**

## 4. Tasks (implementation-ready)

### Task H1: Concrete ToolMatrix + filtered catalog (reuse existing surfaces)

**Status: DONE & reviewer APPROVED — merged `main` `3e03eec` (branch `task/h1-toolmatrix` commit `681c07b`, rebased on `2427f87`; reviewer `ses_d61d22954ffeyfV3QoFh5rvyIt` APPROVED no blockers). Concrete ToolMatrix/ToolSource/adapters (manifests, gated_bash, internal, supervisor, assistant, V4/V5/U5/U3/U4/U8), availability policy/action policy/image probe, worker `list_available_tools` strict schema/role allowlist/context role/engagement scope/operator-only filter/untrusted bounded output, API `/api/v1/tools` additive metadata, no duplicate global tool; tests/full branch gate pass; non-blocking notes: production image probe nil until wired, action override conservative, U3 lab_service conservative unavailable, proposal approval_class metadata-only.**


**Files:** Create `internal/engine/tool_matrix.go`, `internal/engine/tool_catalog.go`, `internal/engine/tool_matrix_test.go`, `internal/engine/tool_catalog_test.go`; modify `internal/api/tools.go` additively (reuse `/api/v1/tools` fields); modify `internal/agents/assistant.go` only if `list_tools` output enriched; supervisor tool addition only if needed in `SupervisorToolSpecs` + dispatch.

**Interfaces:**
```go
type ToolSource string // manifest, internal, supervisor, assistant, u3, u4, u5, u8, v4, v5, gated_bash
type ToolMatrixEntry struct {
    Name, Source, Description string
    InputSchema json.RawMessage
    Roles []string
    Risk, ApprovalClass string
    RequiresApproval, OperatorOnly, PlannerSelectable bool
    Capabilities []string
    CapMetric string // optional caps metric
    Available bool
    UnavailableReason string
}
type ToolMatrix struct { /* immutable registry built from adapters */ }
func BuildToolMatrix(st *store.Store, engagement *domain.Engagement, policy domain.EngagementPolicy, role string, now time.Time, imageProbe func(context.Context, string) error) ([]ToolMatrixEntry, error)
```
- Reuse: `toolcatalog.List()` + `toolSpecsForRole`; `InternalToolSpecsForRole`; `agents.SupervisorToolSpecs()`; `agents.AssistantToolSpecs()`; existing `/api/v1/tools` listing logic; U3/U4/U5/U8/V4/V5 source adapters registered via explicit `ToolMatrixSource` interface (extensible for later tools, no duplicate names). Worker internal read tool `list_available_tools` (registered via internal registry, roles: worker roles only; exact allowlist from `validRoles` including `recon`, `analyst`, `exploit`, `verifier`, `lab_replay`, `rea_analyst`, `reporter`, `curator`, `code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier` — subject to U5 Task11/role registry; specialist roles remain restricted). Supervisor gets `list_available_tools` only if added to `SupervisorToolSpecs` + dispatch; Assistant keeps/reuses `list_tools` (do not add duplicate global tool); Planner receives matrix summary via prompt context (no planner tool dispatch). Available/policy computed from actual engagement validity/allowed packs/lab/cloud flags, `toolcatalog.ActionPolicyForManifest`, image availability; marks operator-only/unavailable with reason; no secrets; tests parity for every surface, specialist role restrictions, operator-only marks, no duplicate registration, API/GA reuse.

### Task H2: U3 session/service/cleanup/cloud tools (governed, no API coupling)

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `711295e` (branch `task/h2-u3-action-tools`: `592be69`+`7f793e2`+`35f9d11`, rebased on `e898fbd`; reviewer `ses_d5fb02e0effezakkyjZumsyZib` rounds 1–2 blockers fixed: same-engagement cross-segment route allowed while foreign/multi-seg other tools denied, unowned/foreign artifacts rejected, single actions cap charge + caps before approval consume/rollback, service upload job payload refs/hash only, generic upload hash verify + bind artifact_sha256, strict nested schema/profile EvaluateToolV2/cleanup ownership/direct bindings/tests; supervisor targeted pass). 7 governed U3 tools (service_profiles_list/session_create/session_action unified ops/session_get/session_actions_list/cloud_resources_list/cleanup_attestation_get) shared registry + H6 gate/approval bridge/single-consume/caps/artifact refs + BuildCleanupAttestation; targeted/packages/IAP/build/full gate pass; no migration/ARTEX changes.**


**Files:** Create `internal/engine/u3_action_tools.go`, `internal/engine/u3_action_tools_test.go`; modify `internal/engine/internal_tools.go`/worker gate wiring; export minimal reusable helper from `internal/engine/cleanup.go` (`BuildCleanupAttestation` / read query method) if needed; no duplicate registry/routes.

**Tools (strict schema, launch via services.Manager/engine session job service directly, never HTTP handlers):**
- `service_profiles_list` (read; engagement/role-filtered profiles/actions/capabilities).
- `session_create` (engagement_id, service_profile, kind/image_ref/segment_id; approval via ApprovalBridge/service_action flow when profile policy step-up; never model-supplied approval IDs).
- `session_action` unified op enum `start|health|rotate|stop|exec|file_upload|file_download|service_action|listener|route` (no separate `session_stop`/`session_rotate`/`pivot_route_add` tools; route covered by op `route`); async `session_op` jobs return job id/status; file upload/download artifact refs bounded; replay/expired/tamper rejected; stop idempotent.
- `session_get`/`session_actions_list` (read, redacted bounded).
- `cloud_resources_list` (read, engagement/status/provider filter, no secrets); `cleanup_attestation_get` (read run cleanup/persistence/ATT&CK refs) via exported engine/store helper, not API handler.
- Gate: ApprovalBridge + H6 internal gate adapter (scope/target/segment, EvaluateV2/research action policy, rate, caps `actions/sessions/cloud_resources`, network/L3/gateway, credentials); ATEC refs only; tests real temp store/services/cloudbroker/fake runtime + approval request→approve→resume→consume→replay/expired/tamper/non-burn; role/scope/cap/secret/loop tests.
- **Depends:** U3 Task 12 contract merged (not Task 13); H1/H6.

### Task H3: U5 additional research tools (extend U5-owned `researchtools`, do not re-register source_*)

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `a1bacfc` (branch `task/h3-research-tools`: `89467dd`+`b1e9ebe`, rebased on `a416f91`; reviewer `ses_d5e896299ffeKLm5Te1ZdA0E0r` blockers fixed: research_verify_submit real approved replay via poc.Service.ResolveReplayPayload/Replay + poc_replay server grant, no hardcoded pass, research_repro gate >=2 lab_replica/in_scope never research; caps pre-reserve/rollback single action charge via trusted toolctx no partial side effects/OAST token leak, notes marker bound grant, nested approval rejection, nil deps, OAST short mask, roles, metadata). 11 additional governed research tools + engine adapter, source_* role matrix unchanged; context tar 215 refreshed; targeted/packages/IAP/build/full gate pass; no migration/ARTEX changes.**


**Files:** Modify U5-owned `internal/researchtools/{specs.go,executor.go}` + tests (coordinate after U5 Task 11 merge), create `internal/engine/research_tools_adapter.go`/tests if engine bridge needed; no duplicate `RegisterInternalTool` for source_* (Task 11 owns source_* registration). Extend `researchtools.Default` with service interfaces (Build/Static/Patch/Variant/Fuzz/Crash/Experiment/OAST/Replica/Verify) nil-safe fail-closed; exact tool specs are registered via U5 shared registry after Task 11; all new tools use ApprovalBridge/`tool_invocation` for agent calls (no model-supplied approval IDs), `research_action` only for non-tool engine jobs; U5 Task 11 source_* role matrix preserved (code_analyst/vuln_researcher/exploit_dev allowed; supervisor/planner/reporter/curator/poc_verifier denied for source_*). Caps via research Caps (`actions|hosts|accounts|sessions|vms|cloud_resources|time_box_minutes|max_tokens`), unavailable image/tool typed status/reason, untrusted nonce envelope, no secrets.

**Exact additional tools (schema keys strict `additionalProperties:false`; bounded IDs/strings/lists):**

| Tool | Schema (required + optional) | Roles allowed | Approval / caps |
|---|---|---|---|
| `research_source_build` | req `engagement_id, source_asset_id`; opt `profile(enum go_build|go_test|c_compile|python_compile), timeout_s(1..600), network_mode(enum none|internal_mirror)` | `code_analyst`, `vuln_researcher`, `exploit_dev` | tool_invocation (policy step-up when required); caps `actions` |
| `research_static_scan` | req `engagement_id, source_asset_id`; opt `analyzer(enum builtin|semgrep|codeql), ruleset(≤128)` | `code_analyst`, `vuln_researcher`, `exploit_dev` | tool_invocation; caps `actions` |
| `research_patch_search` | req `engagement_id, query(1..256)`; opt `cve_id(pattern CVE-...), limit(1..20)` | `code_analyst`, `vuln_researcher`, `exploit_dev` | read-only tool_invocation no approval unless policy; caps none |
| `research_variant_analyze` | req `engagement_id, source_asset_id, patch_id` | `code_analyst`, `vuln_researcher`, `exploit_dev` | tool_invocation; caps `actions` |
| `research_fuzz_run` | req `engagement_id, source_asset_id, harness_artifact_id, engine(enum libfuzzer|aflpp|jazzer|atheris|go_fuzz)`; opt `budget_json(≤8192), timeout_s(1..600)` | `vuln_researcher`, `exploit_dev` | tool_invocation (engine maps research_action grant for job); caps `actions` + `time_box_minutes` + `max_tokens` |
| `research_crash_triage` | req `engagement_id, campaign_id, crash_id` | `vuln_researcher`, `exploit_dev`, `poc_verifier` | tool_invocation; caps `actions` |
| `research_experiment_run` | req `engagement_id, kind(enum hypothesis|differential|oast|replica|generic)`; opt `source_asset_id, hypothesis_id, target_ref, budget_json(≤8192)` | `vuln_researcher`, `exploit_dev` | tool_invocation; caps `actions` + `hosts`/`sessions`/`vms` per kind + `time_box_minutes` + `max_tokens` |
| `research_oast_session` | req `engagement_id, op(enum start|stop|status)`; opt `session_id, ttl_s(60..3600)` | `recon`, `vuln_researcher`, `exploit_dev` | tool_invocation; caps `sessions` + `actions`; never returns token/secret |
| `research_oast_interactions` | req `engagement_id, session_id`; opt `limit(1..50)` | `recon`, `vuln_researcher`, `exploit_dev` | read-only; redacted/masked |
| `research_verify_submit` | req `engagement_id, finding_id, poc_artifact_id`; opt `lab_replay(bool)` | `poc_verifier` only | tool_invocation; delegates `verify.Service` policy (standard ≥1 lab_replica; research_repro ≥2; in_scope never verifies research); caps `actions` |
| `research_candidate_report` | req `engagement_id, kind(enum cve_candidate|kev_candidate)`; opt `limit(1..20)` | `vuln_researcher`, `poc_verifier`, `reporter` | read-only; no secrets |

- Per-tool tests in `internal/researchtools` + engine integration: strict schema/unknown field/role allowlist denial (including source_* denials unchanged), engagement scope, approval pause/resume/single-consume/replay/expired/tamper, cap metrics/events, unavailable image reason, untrusted envelope/output cap, secret redaction, verification policy (research_repro ≥2 lab_replica, in_scope never research, U8 chain untouched), nil deps fail closed; no duplicate registration.
- **Depends:** U5 Tasks 4–12 + Task 11 merged (not Task 13); H1/H6.

### Task H4: U8 chain integration (no duplicate proposal/analysis tools)

**Status: DONE & reviewer APPROVED — merged `main` `8de69d4` (branch `task/h4-chain-read-tools` commit `2388eca`, rebased on `0bb1ea0`; reviewer `ses_d5e2cd3a2ffeFdda7rYVWYEadS` APPROVED no blockers). Read-only `chain_list`/`chain_get` once shared registry strict schema/10-role allowlist/same-engagement-bounded redacted untrusted envelopes/no raw evidence/secrets/side effects; no chain_propose/chain_verify/chain_reject/chain_analysis_run tools; existing AgentReport.chains persistence/shared approval single-consume and chain_analysis experiment bounds verified; U8 ToolMatrix/API additive mapping; H6 gate audit/H5 exclusions preserved; targeted/packages/build/full gate pass; no migration/context/ARTEX changes.**


**Files:** Create `internal/engine/chain_read_tools.go`/`chain_read_tools_test.go` only for safe read/status exposure if U8 Task 7 API lacks read access for agents; modify engine wiring only as needed; reuse `internal/chaingraph`, `verify.ChainService`, U8 Task 4 `AgentReport.chains` persistence, Task 5 `VerifyChain`, Task 6 `chain_analysis` experiment handler, Task 7 API.

- **Do not add `chain_propose` or `chain_analysis_run` internal/planner tools** (U8 Task 4 explicitly forbids new `chain_propose`; Task 6 is experiment node kind, no planner tool). H4 ensures: (a) worker `AgentReport.chains` persists candidates through existing engine/U8 Task 5 path under same gates; (b) `chain_analysis` experiment node runs via existing experiment dispatcher with U8 exact bounds depth 2–5/≤10 members/≤20 candidates and same-engagement isolation; (c) read-only agent tool(s) `chain_get`/`chain_list` via existing store/ChainService (strict schema, same-engagement, bounded, no raw evidence/secrets, untrusted envelope) if needed; (d) verification/severity escalation/approval remains U8 Task 5/7 API + shared approval (`poc_replay`/`research_action` via ApprovalBridge when engine-triggered), never agent-mutated verified state.
- Tests: no duplicate proposal path/registry; candidate never escalates without evidence/approval/replay; cross-engagement denied; experiment handler bounds; read tools redacted/bounded; no new approval kind.
- **Depends:** U8 Tasks 1–7 (Task 9 wiring if rtw), not just Task 1–6.

### Task H5: U4/V4/V5 coverage audit + declarative operator-only matrix

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `463b4e4` (branch `task/h5-toolmatrix-audit`: `fb14be3`+fix `f069ff2`, rebased on `6c5faa2`; reviewer `ses_d614ea62effeBYJsDgfAYtoxAg` blocker fixed: exhaustive operator-only route matrix 161 routes/135 non-GET + router audit 282 total/138 non-GET/135 operator-only/3 allowlist, planner tool_intent operator-only reject, PoC FindingID recheck). U4 safe read tools `report_status`/`poc_package_status`, V5 six-tool parity preserved (`crypto_sweep_execute` OperatorOnly=false/PlannerSelectable=false/RequiresApproval=true/critical/exploit), operator-only denial normal+approved before side effects; targeted/package/build/full suite pass; no migration/context/ARTEX changes.**


**Files:** Modify `internal/engine/tool_matrix.go` adapters/source registration as needed; create `internal/engine/tool_matrix_audit_test.go`; audit existing U4/V4/V5 tool registrations (no behavior changes except missing safe tools specified below if needed); tests.

- Use H1 `ToolMatrix` concrete type/registry (no second ToolMatrix). Audit exact current names: U4 report/PoC (`report_render`/request_report/poc_runner/status APIs), V4 REA internal tools/platform manifests, V5 six `crypto_*` tools + supervisor `request_crypto_proof`/`crypto_proof_status`; list supervisor/assistant/V3 proposal tools; verify every agent-callable tool has roles/schema/risk/approval/operator flags; add missing safe worker read tools only if concrete gap (e.g. safe report status/PoC package status reads) with strict schema/roles; never add operator-only action tools.
- Operator-only/PlannerSelectable rules: operator-only = approvals/confirmations/scope/brief/plan/engagement confirmations/destination registration/mainnet enablement/settings/waiver/provider-auth settings/raw evidence; V5 `crypto_sweep_execute` explicitly `OperatorOnly=false` (existing role exploit, critical, RequiresApproval=true, two-key args) and `PlannerSelectable=false`; destructive/critical/two-key generally PlannerSelectable=false. Tests every operator-only API/tool has no agent spec; planner/LLM attempt denied before side effect; existing V5 crypto tests unchanged/pass; no duplicate tools.
- **Depends:** H1; U4/V4/V5 merged.

### Task H6: Internal-tool gate adapter, approval bridge, result protocol & worker loop guard

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `3788360` (branch `task/h6-tool-gate`: `df62b15`+`80e5832`+`5a07c66`, rebased on `7714e0b`; reviewer `ses_d60772607ffe1YGsI925h3Yrhn` rounds 1–2 blockers fixed: exact vault redaction across args/output/artifacts/errors/messages/events/DB, single bounded 64KiB artifact-backed finalizer incl failure/cancel/manifest, audit hook every decision, real scope_ref/analysis/pivot TargetExtractors fail-closed incl REA excluded/missing/foreign scope_ref, readonly args rejection, denied envelope, nil guards; supervisor targeted verification pass). InternalToolGate registry audit + ApprovalBridge 4 kinds server-held single-consume + tool result protocol/loop guard; context tar 214 unchanged valid; targeted/packages/phase3/IAP/build/full gate pass; no migration/ARTEX changes.**


**Files:** Create `internal/engine/tool_protocol.go`, `internal/engine/tool_gate.go`, `internal/engine/tool_approval_bridge.go`, tests `tool_protocol_test.go`, `tool_gate_test.go`, `tool_approval_bridge_test.go`; modify `internal/engine/{worker.go,internal_tools.go}`, `internal/agents/worker.go` compatibility mapping.

**Interfaces:**
```go
type InternalToolGate struct { /* scope matcher, policy, rate, caps, network, credential, audit deps */ }
type InternalToolGateRequest struct { Engagement domain.Engagement; Policy domain.EngagementPolicy; ScopeRules []domain.ScopeRule; RateRules []domain.RateLimitRule; RunID, NodeID, Role string; Args json.RawMessage; Spec InternalToolSpec }
func (g *InternalToolGate) Authorize(ctx context.Context, req InternalToolGateRequest) (GateResult, error)
type ApprovalBinding struct { Kind string; BuildPayload func(ctx context.Context, req InternalToolGateRequest, canonicalArgs json.RawMessage) (json.RawMessage, error) }
type ApprovalGrant struct { ApprovalID, ApprovalHash, Kind, RunID, NodeID string; /* server-held only */ }
```
- `InternalToolSpec` additive fields: `ApprovalKind`, `ApprovalPayloadBuilder`, `TargetExtractor`, `NetworkMode`, `CapMetric`, `OperatorOnly`, `PlannerSelectable`, `GateMode` (`readonly_local|gated`). H6 explicitly audits **all existing registered internal specs** (including `web_search`/`web_fetch` in `internal/inteltools/specs.go`, OAST/data/KB/REA/internal domain tools): every spec must declare `GateMode`, and any tool with network/target/side effects (`network`/`side_effect`) must declare `TargetExtractor`/`NetworkMode`/`CapMetric` and run full gate (scope matcher, EvaluateV2, rate, caps, L3 where applicable); only explicitly listed read-only local tools may use `readonly_local` with audit rationale and negative tests; an audit test enumerates `internalToolsRegistry` and fails on undeclared gate metadata/network tool missing extractor; no undeclared bypass. ApprovalBridge flows request→approval→engine pause/resume→grant passed in Go request struct/context (never JSON args)→service/verifier consumes same approval once; tests service_action/research_action/poc_replay/tool_invocation kinds, replay/expired/tamper/non-burn, wrong run/node, out-of-scope web_fetch/internal tool denied before side effect.
- Result protocol: extend existing `ToolCallOutcome` mapping (`done|failed|needs_approval|denied` preserved) with envelope fields `trust/error_code/retryable/hint/truncated/artifact_refs/evidence_refs/approval`; bounded output ≤64KiB default + artifact refs; nonce wrap; duplicate canonical `(tool, canonical args, state hash)` guard only after retry budget and not across approval resume/changed state; existing worker max iterations preserved; sequential multi-call preflight approval accounting; kill/stop cancels; tests loop/duplicate/approval-resume/retry-classification/prompt-injection/secret redaction.
- **Depends:** H1; existing engine.

### Task H7: Tool-result artifact/evidence provenance

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `ee4e68d` (branch `task/h7-tool-provenance`: `97aadae`+fix `0a93add`, rebased on `938a332`; reviewer `ses_d5e462a56ffe3CJdB87HL22G2Z` blockers fixed: ProvenanceArtifactID mandatory + VerifyToolResultProvenance + stored terminal ToolInvocation match, run engagement/finding.RunID ownership validation, record fail-closed missing artifact safe hint, purge/custody checks, secret-shaped identifiers rejected). Structured ToolResultProvenance artifact JSON (`RunID/NodeID/ToolName/InvocationID/CanonicalArgsHash/ExitCode/SHA256`), legacy manifest `tool:<name>`/`tool:<name>:out:<file>` strings unchanged, evidence linker sealed ATEC target/hash/class/foreign reject, no P1 misuse; targeted/packages/build/full gate pass; context tar unchanged; no migration/ARTEX changes.**


**Files:** Create `internal/engine/tool_result_provenance.go`, tests `tool_result_provenance_test.go`; integrate `internal/artifacts`, `internal/domain/invocation.go` existing fields, `internal/evidence`; no new `internal/tools` package.

- **Preserve existing manifest artifact provenance contract:** existing manifest output artifacts MUST keep exact provenance strings `tool:<toolName>` and `tool:<toolName>:out:<file>` (existing tests/consumers in `internal/toolexec`/`internal/engine` unchanged). Structured `ToolResultProvenance` (`RunID/NodeID/ToolName/InvocationID/CanonicalArgsHash/ExitCode/SHA256`) is written to a dedicated result/provenance artifact (e.g. `tool-result-provenance` artifact linked by artifact ID) and/or existing `domain.ToolInvocation` fields; internal-tool results may store structured JSON provenance only where no existing contract exists; shared writer links provenance artifact/ref without replacing manifest `tool:` strings. No migration by default; tests assert legacy `tool:` provenance strings/tests/report consumers unchanged, provenance artifact round-trip, tamper/missing hash fail closed, no raw secrets in artifacts/DB/events, findings/evidence link sealed artifact/evidence hashes via existing `evidence.Service` ATEC (P1 traffic binding is request/response-specific, not generic); raw target evidence only scoped ATEC; operator-class secrets never.
- If schema/migration truly required: stop and request explicit approval for one named migration at execution (Up/Down/guard/next-free); default no migration.
- **Depends:** H6; P1/evidence.

### Task H8: Gated-bash compiled rule-pack extension (operator-enabled, no config validators)

**Status: DONE & reviewer APPROVED — merged `main` `2fd8c27` (branch `task/h8-argv-rulepack` commit `7ea99c8`, rebased on `6803493`; reviewer `ses_d617a342affeGPHWcphTD3yx1n` APPROVED no blockers). Compiled built-in rule pack (only curl GET/HEAD strict + openssl x509/s_client strict; Go-code validators/extractors; no new unapproved commands), name-only `PWNIX_ARGVGATE_ENABLED_RULES` config validated at startup fail-closed, `cmd/pwnixw` wiring, docs; targeted/package/build/full suite + git checks pass; no migration/context/ARTEX changes.**


**Files:** Modify P2 `internal/argvgate/{registry.go,rules.go}` + tests `internal/argvgate/rulepack_test.go`; operator config enablement file/schema in `internal/config` if needed; docs; depends on P2 Tasks 1–6 fully merged.

- Only **code-defined compiled rules** (Go validators/target extractors per rule); operator config may select/enable built-in rule names only (strict startup validation, unknown/disabled rejects), never supplies validators/command strings/catch-all. Default remains curl (GET/HEAD strict) + openssl (`x509`/`s_client` strict); additional rule pack requires explicit operator approval recorded in P2 plan/ledger and tests. Proposed future rules must be individually specified with exact flag allowlists/path bounds before addition; do not ship placeholder `dig?`/`whois?`; must exclude executing flags (`rg --pre/--hostname-bin`), jq `-f/--slurpfile/--argfile/env/$ENV`, sed `e/w/r` and in-place, `file -m/-f`, `dig -f`, arbitrary reads outside `/work`/`/work/input` read-only; no interpreters/shell/xargs/find -exec/sudo/env; writes only `/work/out`; network commands need scope/L3/rule target extraction; tests deny bypasses and unapproved commands.
- **Depends:** P2 Tasks 1–6 merged + operator approval gate recorded (check P2 plan line 279).

### Task H9: Role tool-choice guidance, coverage tests, metrics

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `631f660` (branch `task/h9-tool-guidance`: `188d3ad`+fix `cc45767`, rebased on `847a297`; reviewer `ses_d5ce6b04dffeBpjqQzE087vplY` blocker fixed: safeToolMetricLabel uses effective vault redactor for tool/role/outcome/error/approval labels, model-supplied tool audit names masked, snapshot/events/sink/aggregation never retain exact secrets; notes end-to-end wiring tests/sink/aggregate bounds/matrix fallback/planner summary filtering). Compact deterministic per-role guidance from H1 ToolMatrix (worker/supervisor/assistant/planner summary only no dispatch), coverage tests registries↔matrix no drift/duplicates/operator-only/secret metadata, tool_metric events + bounded ToolMetrics/AggregateToolMetrics/sink for A7/U6 consumption; context tar 216 refreshed; targeted/packages/IAP/build/full gate pass; no migration/ARTEX/API/web changes.**


**Files:** Modify agent prompt/skills builders (exact files from `internal/agents/{worker.go,planner.go,supervisor.go,assistant.go}`/skills), create `internal/engine/tool_coverage_test.go`, metrics fields/events in `internal/engine` (no duplicate A7 scorecard; A7 consumes these metrics); tests.

- Generate compact per-role tool/action guidance from H1 ToolMatrix (no huge prompt bloat): approval pause flow, untrusted output, operator-only forbidden, unavailable/skip; worker/supervisor/assistant/planner context as appropriate (planner receives summary context, not tool dispatch). Coverage tests compare registries↔ToolMatrix for existing tools across worker (`toolSpecsForRole`), `SupervisorToolSpecs`, `AssistantToolSpecs`, U3/U4/U5/U8/V4/V5 adapters; A3 later adds ActionRegistry↔ToolMatrix parity (H9 test doesn't depend on A3). Define tool metrics (success/error/approval pause/loop stop/evidence-bound result) consumed by A7/U6; tests no drift/secret.
- **Depends:** H1–H7.

### Task H10: Full gates, independent review, docs/acceptance

**Status: DONE & reviewer APPROVED — merged `main` `6583eea` (branch `task/h10-acceptance`: `14683e9`+`9dfe324`, rebased on `3565062`; reviewer `ses_d5c576180ffeepvwYb2tJ5Xfzl` APPROVED no blockers). Docs-only: `docs/guides/harness-tool-calls.md`, `docs/runbooks/harness-tool-calls.md`, acceptance report `docs/superpowers/reports/2026-12-23-pwnix-harness-toolcall-acceptance.md` with actual gates (targeted/fresh full 94 ok/6 no-test/0 fail, focused API route audit 324/159/156/3, IAP pass, gotool-race image absent honest skip, no web changes, context tar 216 deterministic byte-equal), H1–H10 evidence hashes, checklist/residuals/A7-U6 handoff; no runtime code/test/migration/context/ARTEX changes.**

- Docker-only: targeted engine/agents/researchtools/argvgate; full Go gate `go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1` once (honest ok/no-test/skips/flake reruns); `gotool-race` focused tool loop/gate/approval concurrency; web tests/build if UI/API touched; `git diff --check`; clean status; context tar + IAP only if embedded roots change; no migration edits by default; update Autonomous plan §1/§2/§7 + roadmap §18/§19 + goal prompt counts/order after actual merges only.
- Independent security review 2 rounds max (scope/policy/approval bridge/caps/ATEC/redaction/cleanup, operator-only matrix, loop guard, tool result untrusted, no secrets/ARTEX); fix blockers; docs `docs/guides/harness-tool-calls.md`, runbook; acceptance report actual commands/counts/skips/limitations; counts only after review/gates/merge.

## 5. Counts / tracking

- H1–H10 = 10 tasks outside 299 baseline (10 done / 0 remaining COMPLETE; H1 `3e03eec`, H2 `711295e`, H3 `a1bacfc`, H4 `8de69d4`, H5 `463b4e4`, H6 `3788360`, H7 `ee4e68d`, H8 `2fd8c27`, H9 `631f660`, H10 `6583eea`).
- Combined tracked scope: 299 baseline + 8 A + 10 H = **317 tasks / 207 done / 110 remaining** (ARTEX P2 6 tasks separate; P3 optional).
- Execution order: `... U5 → U8 (1–9) → H1–H10 → A1–A8 → U6 → Production Hardening ...`; A3 depends on H5; A1 may start once U8 Task 6 `internal/chaingraph` contract lands.
