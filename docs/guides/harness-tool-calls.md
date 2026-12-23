# Harness Tool-Call Coverage and Control (H1-H10)

This guide documents the complete governed tool-call harness added by the
Tool-Call Coverage and Control addendum: the shared tool matrix and filtered
catalog, agent-callable U3/U5/U8 tools, the internal-tool gate adapter, the
single approval bridge, the structured untrusted result protocol, tool-result
provenance and evidence binding, the compiled gated-bash rule pack, role tool
guidance, and bounded tool metrics.

All surfaces are for authorized penetration-testing and red-team lab harnesses
only. Tool calls stay under the existing engagement authorization, scope,
policy, approval, rate-limit, cap, L3/gateway, credential-staging, ATEC and
cleanup invariants. The harness never adds a second tool registry, a second
approval kind, a second scorecard or a shadow execution path.

Related documents:

- `docs/guides/gated-bash-tool.md` - argv parser, rule details and staging contract
- `docs/runbooks/harness-tool-calls.md` - operator operations, approvals, incidents and troubleshooting
- `docs/superpowers/reports/2026-12-23-pwnix-harness-toolcall-acceptance.md` - H1-H10 acceptance evidence
- `docs/superpowers/plans/2026-12-22-pwnix-harness-toolcall-coverage.md` - addendum plan and invariants

## 1. Architecture at a glance

```text
existing registries / surfaces
  toolcatalog manifests          (manifest, gated_bash)
  engine internal tool registry (internal, U3, U4, U5, U8, V4, V5)
  agents.SupervisorToolSpecs     (supervisor)
  agents.AssistantToolSpecs      (assistant)
            |
            v
H1 ToolMatrix (immutable sources, policy/role/availability filtering)
  |-- worker catalog tool: list_available_tools
  |-- API /api/v1/tools additive metadata (reuses same matrix)
  |-- planner prompt context: bounded summary (no tool dispatch)
  |-- H9 role guidance (worker/supervisor/assistant; operator-only omitted)
  |-- H9 coverage tests (registries <-> matrix, no drift/duplicates)
            |
            v
internal tool execution path
  H6 InternalToolGate -> H6 ApprovalBridge -> execute (service/engine)
            |
            v
H6 result protocol (64 KiB bounded untrusted envelope, artifacts, nonce)
            |
            v
H7 provenance artifact + evidence link (sealed ATEC target evidence only)
            |
            v
H9 tool_metric events / snapshot / optional sink (A7/U6 consumption)
```

Existing manifest execution and `toolexec` gates are unchanged. Internal tools
and manifest tools share the result finalizer, provenance writer and evidence
linker without weakening manifest scope/policy/approval/caps behavior.

## 2. ToolMatrix and filtered catalog (H1)

`internal/engine/tool_matrix.go` defines the concrete `ToolMatrix`,
`ToolMatrixEntry`, `ToolSource` and `ToolMatrixSource` adapter contract. The
default immutable matrix is composed from one adapter per surface:

| Source | Underlying registry |
|---|---|
| `manifest` | embedded `toolcatalog` manifests (excluding `gated_bash`) |
| `gated_bash` | disabled-by-default `gated_bash` manifest |
| `internal` | engine internal tools not owned by a domain adapter |
| `u3` | H2 service/session/cleanup/cloud tools |
| `u4` | U4 safe read tools (`report_status`, `poc_package_status`) |
| `u5` | U5 `source_*` + H3 additional research tools |
| `u8` | H4 chain read tools |
| `v4` | V4 REA/platform tools |
| `v5` | V5 crypto tools and supervisor crypto surfaces |
| `supervisor` | `agents.SupervisorToolSpecs()` |
| `assistant` | `agents.AssistantToolSpecs()` |

Each `ToolMatrixEntry` carries: `name`, `source`, `description`,
`input_schema`, `roles`, `risk`, `approval_class`, `requires_approval`,
`operator_only`, `planner_selectable`, `capabilities`, `cap_metric`,
`available` and `unavailable_reason`. It contains static metadata only - never
engagement secrets, arguments, credentials, raw evidence or operator values.

Key behavior:

- `NewToolMatrix` fails closed on nil, source-less or duplicate-source adapters;
  duplicate source+name entries fail the build.
- `BuildToolMatrix` normalizes, deep-copies and deterministically sorts entries.
  Passing an empty role returns the full role-independent matrix; a role
  filters to role-allowed entries (specialist restrictions for
  `rea_analyst`/`lab_replay` are preserved).
- Availability uses the engagement authorization window, `policy.Evaluate`
  (lab/cloud/capability/allowlist rules), manifest/action policy metadata and
  an optional image probe. Unavailable entries keep an exact, safe reason; probe
  error text is never echoed. A nil probe is safe and means no image probe was
  requested.
- `operator_only` is always `operator_only=true => planner_selectable=false`.
  Operator-only rows are excluded from worker/planner views and fail-closed if
  ever requested as a tool.

Filtered worker catalog:

- `list_available_tools` is a read-only local internal tool registered through
  the shared engine registry; it does not duplicate assistant `list_tools` or
  the HTTP `/api/v1/tools` endpoint.
- Roles: `recon`, `analyst`, `exploit`, `verifier`, `lab_replay`,
  `rea_analyst`, `reporter`, `curator`, `code_analyst`, `vuln_researcher`,
  `exploit_dev`, `poc_verifier`.
- Strict schema: only `engagement_id` (bounded ID pattern,
  `additionalProperties=false`). It verifies request/engagement match,
  authorized engagement state and loaded policy, then returns the role-filtered
  and operator-only-filtered matrix with bounded redacted output.
- Supervisor/assistant tool specs are unchanged; supervisor/assistant roles
  continue to use their existing registries. Assistant keeps its global
  `list_tools`.
- The planner receives only a compact trusted summary
  (`FormatToolMatrixSummary`: planner-selectable, non-operator-only,
  names/static flags, <= 4 KiB, secret-redacted). The planner never receives
  tool dispatch specs or operator-only names.
- `internal/api/tools.go` adds the same matrix metadata additively to
  `/api/v1/tools` (`source`, `operator_only`, `planner_selectable`,
  `capabilities`, `cap_metric`, `available`, `unavailable_reason`); existing
  fields and ordering remain compatible, and operator-only actions are never
  exposed as agent tools.

## 3. Operator-only matrix and route audit (H5)

`internal/operatorsurface/operator_only.go` is the declarative operator-only
surface matrix (deep-copied and reached through `engine.OperatorOnlyMatrix`,
`engine.OperatorOnlyAPIRoute`, `engine.IsOperatorOnlyAction`). It classifies
surfaces into: approval decision, engagement confirmation, engagement control,
scope control, brief confirmation, plan confirmation, destination
registration, mainnet settings, waiver, provider/auth settings, raw evidence
read, operator settings, operator action, PoC execution and report export.

Rules:

- Never agent-callable / never planner-selectable: approval decisions,
  confirmations (engagement/scope/brief/plan), scope/policy mutations,
  destination registration, mainnet/crypto settings, waivers,
  provider/auth/secret settings, raw evidence/artifact reads, report exports,
  PoC execution/replay submission, operator thread/message/feedback routes and
  other operator settings/actions.
- Operator-only names and aliases are rejected in registry/matrix checks,
  planner `tool_intent` validation, direct normal/approved tool calls, and
  `/api/v1/tools`.
- V5 `crypto_sweep_execute` stays agent-callable under its existing accepted
  V5 contract: `operator_only=false`, `planner_selectable=false`,
  `requires_approval=true`, critical risk, exploit role, two-key args. It is
  not hidden and not widened.
- Destructive/critical/two-key/proposal-only entries are generally
  `planner_selectable=false`.
- `TestOperatorOnlyAPIRoutesDeclaredAndUnexposedToAgentTools` walks the real
  chi router and fails closed on any non-GET mutation that is neither declared
  operator-only nor explicitly allowlisted with a documented reason. The
  documented allowlist is exactly auth login/logout and `POST /api/v1/reports`
  (agent-callable report workflow). The current H10 focused run logs:
  `API route audit: total=324 reads=165 nonGET=159 operatorOnly=156 allowlisted=3`.
  The audit covers all matrix/registry surfaces and `/api/v1/tools` metadata,
  with denial-before-side-effect tests.

## 4. Governed U3 tools (H2)

Seven tools in `internal/engine/u3_action_tools.go` run in the engine and call
`services.Manager` / durable engine session jobs directly (never HTTP handler
coupling):

| Tool | Kind | Roles | Notes |
|---|---|---|---|
| `service_profiles_list` | read-only | `recon`, `analyst`, `exploit`, `verifier` | Engagement/role-filtered profiles, allowed actions, capabilities, availability/reason |
| `session_create` | mutation | `exploit` | Profile/kind/image_ref/segment; `service_action` approval; session op job |
| `session_action` | mutation | `exploit` | Unified `op`: `start`, `health`, `rotate`, `stop`, `exec`, `file_upload`, `file_download`, `service_action`, `listener`, `route`; no separate stop/rotate/pivot tools |
| `session_get` | read-only | `recon`, `analyst`, `exploit`, `verifier` | Redacted bounded session metadata |
| `session_actions_list` | read-only | `recon`, `analyst`, `exploit`, `verifier` | Bounded redacted session action metadata |
| `cloud_resources_list` | read-only | `recon`, `analyst`, `exploit`, `verifier` | Engagement/provider/status filter; no cloud credentials/secrets |
| `cleanup_attestation_get` | read-only | `recon`, `analyst`, `exploit`, `verifier` | Shared `BuildCleanupAttestation` output, cleanup actions, persistence rollback, ATT&CK/evidence refs |

Security and governance:

- Strict nested schemas (`additionalProperties=false`, bounded IDs, enums,
  depth/length checks); no `approval_id`/`approval_hash` model args.
- Mutations use the shared `service_action` approval kind via
  `ApprovalBinding` with a service-specific canonical payload/hash and
  `ApprovalConsumerService`; the underlying manager consumes the same approval
  exactly once from the server-held grant. No second approval is created.
- Target extraction binds segment/session/route pairs to the engagement and
  rejects foreign, unowned, multi-segment-conflicting or cross-engagement
  targets; the same-engagement cross-segment route case is explicitly allowed
  while unrelated multi-segment targets deny. `session_create` checks policy,
  profile, LabOnly/capabilities and caps before approval consume; single
  actions caps are charged once with rollback on pre-side-effect failure.
- File upload/download uses run-owned artifact refs and hash/size verification
  (no raw file bytes in results); generic uploads verify hash and bind
  `artifact_sha256` in approval binding. Stop is idempotent. Output is redacted,
  bounded and never contains credentials/tokens.

## 5. Additional research tools and U5 roles (H3)

`internal/researchtools` remains the single owner of research specs/executor;
H3 adds 11 governed tools (`additional_specs.go`, `additional_exec.go`,
`verify_replay.go`) and the engine adapter (`research_tools_adapter.go`). The
U5 `source_*` tools and role matrix are unchanged:

- `source_*` roles: `code_analyst`, `vuln_researcher`, `exploit_dev`;
  supervisor/planner/reporter/curator/poc_verifier are denied.
- Additional tools:

| Tool | Roles | Approval / caps |
|---|---|---|
| `research_source_build` | `code_analyst`, `vuln_researcher`, `exploit_dev` | `tool_invocation` (policy step-up when required); `actions` |
| `research_static_scan` | same three | `tool_invocation`; `actions` |
| `research_patch_search` | same three | read-only; no approval unless policy; no caps |
| `research_variant_analyze` | same three | `tool_invocation`; `actions` |
| `research_fuzz_run` | `vuln_researcher`, `exploit_dev` | `tool_invocation`; `actions`, `time_box_minutes`, `max_tokens` |
| `research_crash_triage` | `vuln_researcher`, `exploit_dev`, `poc_verifier` | `tool_invocation`; `actions` |
| `research_experiment_run` | `vuln_researcher`, `exploit_dev` | `tool_invocation`; `actions` + kind-specific caps + `time_box_minutes`/`max_tokens` |
| `research_oast_session` | `recon`, `vuln_researcher`, `exploit_dev` | `tool_invocation`; `sessions`, `actions`; never returns token/secret |
| `research_oast_interactions` | `recon`, `vuln_researcher`, `exploit_dev` | read-only; bounded/masked |
| `research_verify_submit` | `poc_verifier` only | `poc_replay` via `ApprovalConsumerService`; real replay/verify path; `actions` |
| `research_candidate_report` | `vuln_researcher`, `poc_verifier`, `reporter` | read-only; no secrets |

Notable boundaries:

- `research_verify_submit` resolves a real PoC replay approval payload/hash
  through `poc.Service`, consumes the server-held `poc_replay` grant once in
  replay, and delegates evidence to the shared verifier. Standard findings
  require at least one matching `lab_replica` pass; `research_repro` requires at
  least two; `in_scope_target` passes never verify research findings; U8 chain
  verification is untouched.
- Caps are pre-reserved/rolled back fail-closed for single action charges; no
  partial side effects on failure. OAST opaque short IDs are masked, not
  leaked. Unavailable images/tools/analyzers return typed unavailable/skip with
  exact reason. Nil service/store dependencies fail closed.

## 6. U8 chain read tools (H4)

`internal/engine/chain_read_tools.go` registers only read-only local tools:

- `chain_list`: `engagement_id` required; optional `run_id`, `finding_id`,
  `status` (`candidate|verified|rejected`), `limit` 1..50 (default 20).
- `chain_get`: `engagement_id`, `chain_id`.

Roles (10): `recon`, `analyst`, `exploit`, `verifier`, `reporter`, `curator`,
`code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`.

Boundaries:

- No `chain_propose`, `chain_verify`, `chain_reject` or `chain_analysis_run`
  agent/planner tools. Candidate chain proposals remain worker
  `AgentReport.chains` persistence through the existing U8 Task 4/5 path;
  `chain_analysis` remains the U8 experiment node kind with its existing bounds
  (depth 2..5, <= 10 members, <= 20 candidates) and same-engagement isolation.
- Read output is same-engagement, bounded, redacted and untrusted; raw
  evidence bytes, artifacts, OAST tokens, credentials and secrets are never
  returned. Evidence IDs are filtered against same-engagement IDs and capped.
- Verification/severity escalation remains U8 Task 5/7 operator/shared
  approval plus experiment/verify service paths; agent reads never escalate
  verified state.

## 7. Internal-tool gate adapter (H6)

Every registered `InternalToolSpec` must declare gate metadata. The H6 audit
(`TestInternalToolGateAuditRegistryMetadata`) enumerates all internal tools
(including intel/web research, KB, ATT&CK KB, OAST data, REA/platform, U3, U4,
U5/source/research, U8, V4, V5 and worker catalog tools), rejects undeclared
gate modes and network/side-effect tools missing target/network/cap
declarations, and ensures no undeclared bypass.

`InternalToolSpec` extends with `GateMode`, `ApprovalKind`,
`ApprovalBinding`/`BuildApprovalPayload`, `TargetExtractor`, `NetworkMode`,
`CapMetric`, `OperatorOnly`, `PlannerSelectable`. Gate modes:

- `readonly_local`: only an explicit audited list (control-plane/local
  metadata reads such as `list_available_tools`, `report_status`,
  `poc_package_status`, KB/ATT&CK/REA metadata reads, research/OAST metadata
  reads, U3 read tools, `chain_list`/`chain_get`). Must use `local`/`offline`/
  `none` network mode, declare no target extractor and still apply authorization,
  policy/approval and credential/raw-secret rejection.
- `gated`: mandatory full pipeline before any side effect.

`InternalToolGate.Authorize` fail-closed pipeline:

1. Reject invalid metadata, missing `TargetExtractor` for gated tools,
   operator-only names and unauthorized/expired engagement windows.
2. Stage credentials: only `credential_ref` matching the strict bounded ID
   pattern is accepted; raw secret keys (password/token/key/secret/etc.) are
   denied for all tools. Approval args (`approval_id`/`approval_hash`) are
   rejected in schemas/args for all tools except the frozen accepted V5
   `crypto_sweep_execute` contract.
3. Extract targets with the spec-declared extractor (real `scope_ref`,
   REA analysis scope binding, session/segment/pivot route resolvers). Unknown,
   foreign, excluded, missing, multi-segment-conflicting or out-of-scope
   targets deny before approval/side effects. External research egress targets
   must not resolve into engagement scope. Empty scope fails closed.
4. Check network/L3 mode (local/offline/none/research/proxy/gateway/lab/
   cloud modes) against validated targets/segments and gateway policy.
5. Apply `policy.Evaluate`, canonical research action policy
   (`EvaluateResearchAction`), and `policy.EvaluateV2` campaign/step-up rules.
   Require approval when policy or metadata demands it; pre-approval pauses do
   not perform caps/rate side effects (except worker action reservation release
   for H3 pre-side-effect pause).
6. On effect execution/resume check caps (`actions`/`sessions`/
   `cloud_resources`/research caps, single-charge/check-only semantics) and rate
   limits before allow. Caps/rate/deny errors return structured gate codes.
7. Invoke the audit hook for **every** decision path; an audit hook error fails
   closed. Audit metadata contains redacted reasons/codes and no raw secrets.

Manifest tools keep their existing `toolexec` scope/target/segment/rate/L3/
credential gates; the shared adapter does not weaken them.

## 8. Single shared approval bridge (H6)

`internal/engine/tool_approval_bridge.go` provides one bridge over the existing
shared approval workflow. Supported kinds are exactly:

- `tool_invocation` (normal internal tools; engine consumes once)
- `service_action` (U3 manager actions and other service-consumed actions)
- `research_action` (engine/job research approval path)
- `poc_replay` (`research_verify_submit` and PoC replay; PoC service consumes)

Contract:

- `ApprovalBinding` declares `Kind`, optional `BuildPayload`, optional
  `ComputeHash`, and `Consumer` (`engine` or `service`). The canonical payload
  is stored as the approval's `ProposedActionJSON` and hashed with
  `policy.CanonicalApprovalHash` or the service-specific hash. No new approval
  table/kind is introduced.
- The engine links the existing `ToolInvocation`, sets the approval's run/node,
  kind and hash, and returns `needs_approval` with approval metadata. The model
  never supplies approval IDs or hashes.
- After operator approve, resume path validates approval status, kind, hash,
  run, node, expiry and unconsumed state. It passes a server-held
  `ApprovalGrant` via Go request struct/context (no JSON tags), never model
  args.
- Consumer semantics: engine-consumed `tool_invocation` is consumed once by
  the engine; service-consumed kinds are consumed exactly once inside the
  underlying service/verifier via the same approval service (no second approval
  creation/consumption). Replay, expired, tampered payload/hash, wrong
  run/node/kind are rejected before side effects and do not burn the approval
  on validation failure. A consumed approval can never re-execute.

## 9. Structured untrusted tool result protocol (H6)

Existing outcome statuses remain authoritative and backward compatible:
`done | failed | needs_approval | denied`.

Additive structured fields on `ToolCallOutcome` / envelope
(`ToolResultEnvelope`): `status`, `trust` (always `untrusted`), `error_code`,
`retryable`, `hint`, `truncated`, `artifact_refs`, `evidence_refs`,
`approval_required`, `approval_id`, `approval_kind`, `approval_hash` (approval
metadata only when relevant).

- Output/Error/Hint are redacted (static JSON-aware redaction plus exact
  operator/vault redactor) and bounded to **64 KiB** (`DefaultToolResultMaxBytes`)
  by one shared finalizer for internal and manifest tools, success/failure/
  denied/approval/cancel paths. Oversized fields are stored as untrusted
  `tool_result:<tool>` artifacts when an artifact store is configured and their
  IDs are referenced; without storage they remain bounded with
  `truncated=true` and no refs (nil-safe).
- Result messages wrap tool output in the per-run/per-call nonce delimiters
  (`<<<UNTRUSTED:<nonce>:tool_result>>> ... <<<END:<nonce>>>`) and append the
  structured envelope; tool output is data, never instructions or authorization.
- `ClassifyToolError` maps failures to stable error codes (`operator_only`,
  `role_denied`, `scope_denied`, `policy_denied`, `approval_required`,
  `approval_pending`, `approval_expired`, `approval_consumed`,
  `approval_invalid`, `cap_exceeded`, `rate_limited`, `timeout`,
  `invalid_args`, `duplicate_tool_call`, `unavailable`, `tool_error`, etc.),
  retryability (`rate_limited`/`timeout`/transient errors retryable; policy/
  role/scope/approval/validation non-retryable) and bounded safe hints. Secrets
  never enter codes/hints.
- Duplicate canonical call guard keys `(engine, run, node, tool,
  canonical-args-hash, durable-state-hash)` and allows one retry beyond the
  first attempt on unchanged state. It does not block approval resume or
  changed durable state (run/node/engagement/policy/case/findings/artifacts),
  so legitimate retries/resumes work.
- Worker loop accounting is preserved: max iterations, kill/stop/cancel and
  timeout behavior remain; multiple tool calls in one turn execute sequentially
  with preflight approval accounting; approval pauses persist and resume
  without double-charging action caps. The duplicate guard maps to
  `duplicate_tool_call` with `loop_stop` metrics.

## 10. Tool-result provenance and evidence binding (H7)

`internal/engine/tool_result_provenance.go` is the shared writer for manifest
and internal tool results. Existing manifest artifact provenance strings remain
byte-identical: `tool:<toolName>` and `tool:<toolName>:out:<file>` are never
rewritten.

- A dedicated artifact with media type
  `application/vnd.pwnix.tool-result-provenance+json` (untrusted trust class)
  holds structured JSON:
  `run_id`, `node_id`, `tool_name`, `invocation_id`,
  `canonical_args_hash` (`sha256:<hex>` over canonical args), `exit_code`,
  `sha256` (referenced result artifact hash).
- `WriteToolResultProvenance` requires an existing result artifact in the same
  run whose bytes actually hash to the recorded SHA-256; missing/tampered/
  mismatched artifact or hash fails closed with generic errors. Only IDs and
  hashes are stored - raw args, output and secrets never enter provenance
  artifacts or strings.
- `LoadToolResultProvenance` verifies artifact metadata, provenance string
  equality, content hash, JSON structure, size and that a matching hashed result
  artifact still exists. `VerifyToolResultProvenance` compares expected
  metadata to stored provenance and rejects tamper/missing/mismatch. The
  engine hook links the provenance artifact ID into `artifact_refs`, and
  manifest/internal result artifacts stay intact.
- `LinkToolResultEvidence` uses the existing `evidence.Service.Verify.AddEvidence`
  path (never P1 request/response traffic binding). It requires valid
  provenance + artifact verification, same-engagement finding/run/capture,
  terminal matching `ToolInvocation` (run/node/tool/exit code/args hash),
  active custody, sealed `target_evidence` ATEC class only, matching sealed
  artifact hashes and non-operator class. Raw/unsealed artifacts, operator
  secrets, lab-seed/foreign captures, missing hashes and purged custody are
  rejected fail-closed. Provenance JSON stores capture IDs/hashes and metadata
  only.

No migration was added; existing `domain.ToolInvocation` and artifact fields
were sufficient.

## 11. Gated-bash compiled rule pack (H8)

`internal/argvgate` keeps only compiled Go-coded built-in rules. The compiled
pack currently contains exactly `curl` (strict read-only GET/HEAD subset) and
`openssl` (strict `x509`/`s_client` subset), each with its own compiled
validator, target extractor, flag allowlist, path bounds, network mode and
approval metadata. Configuration can never supply validators, argv, command
strings, regex DSLs, catch-alls or placeholder commands.

- Optional operator selection: `PWNIX_ARGVGATE_ENABLED_RULES` is a strict
  comma-separated list of compiled built-in rule names (for example `curl` or
  `curl,openssl`). Empty/unset uses the compiled default (curl + openssl).
- Unknown, disabled, duplicate, empty-entry, whitespace-only, malformed,
  wildcard, command-string, path or validator-like tokens fail startup/config
  load closed and are not echoed in errors; registry construction validates
  again. `cmd/pwnixw` wires the operator selection into the runner gate.
- Selection cannot add commands or widen any rule. It is not a global enable
  switch: `gated_bash` must still be explicitly listed in the engagement
  policy's `allowed_packs_tools` (exact `gated_bash` entry), and every call
  still requires explicit operator approval and full scope/policy/caps/rate/L3/
  staging gates. See `docs/guides/gated-bash-tool.md` for exact flags and input
  artifact staging.

## 12. Role guidance, coverage tests and metrics (H9)

- Agent prompt builders receive compact, deterministic, bounded role
  guidance from the H1 ToolMatrix: static rules (strict schemas/roles, untrusted
  results, approval pause/resume, operator-only forbidden, honest
  unavailable/skip) plus a sorted role-visible tool list with
  risk/approval/availability/reason. Limits: 8 KiB role guidance, 6 KiB planner
  summary. Descriptions, schemas, arguments, raw evidence, secrets and
  operator-only rows are omitted. Worker nodes, supervisor turns and assistant
  turns inject role guidance; the planner receives only the bounded
  planner-selectable matrix summary context (no tool dispatch specs).
- Matrix build failures fall back to fixed static guidance (never widened
  authority or raw error text). Agent guidance text is sanitized (control chars,
  delimiter markers, bounded UTF-8 truncation).
- `TestToolCoverageRegistriesMirrorToolMatrixAndGuidance` checks every existing
  registry surface against the ToolMatrix and role guidance: no drift, no
  duplicate names, strict `additionalProperties=false` schemas, complete
  metadata/approval flags, no operator-only leakage and no secret notes leakage.
  A3 `impactplanner` has its own ActionRegistry parity tests; H9 does not depend
  on A3.
- Tool metrics: every final outcome records bounded `tool_metric` events
  (schema `tool_metrics_v1`) and counters: `tool_success`, `tool_error`,
  `tool_approval_pause`, `tool_loop_stop`, `tool_evidence_bound`,
  `tool_truncated`, `tool_artifact`. `Engine.ToolMetrics()` returns a
  bounded aggregate snapshot (by tool + error code); `AggregateToolMetrics`
  derives the same bounded snapshot from durable `tool_metric` events; an
  optional low-cardinality `ToolMetricSink` (`ToolMetric(metric, tool,
  outcome, error_code, retryable)`) is caller-provided for U6/A7 integration.
  Labels/refs are validated/redacted through the effective vault redactor, tool
  names/roles/outcomes/error codes/approval labels are length-bounded and
  bucket-capped, and raw args/output/evidence/secrets are never recorded.
  `ToolMetrics` is additive telemetry: the A7 `impactmax.Scorecard` remains the
  separate ledger-derived impact scorecard and is not duplicated. A7/U6 can
  consume `ToolMetrics`/`AggregateToolMetrics`/sink events without adding a
  second metrics store.

## 13. Security invariants and limitations

Invariants verified across H1-H10:

- No duplicate tool registry/route/table/type; no second approval kind or
  second ToolMatrix; no migration and no ARTEX code/dependencies.
- Strict schemas (`additionalProperties=false`), exact role allowlists, bounded
  enums/lengths and unknown field/tool/role/scope denials.
- Operator-only surfaces are never exposed to agents/planner; denials happen
  before side effects (normal and approved attempts).
- All internal calls run explicit gate metadata + pipeline; manifest gates are
  not weakened; audit hook invoked on every decision and fails closed.
- Approval IDs/hashes are server-held, never model-supplied (except frozen V5
  contract), single-consume, replay/expired/tamper/wrong run/node denied.
- No secrets/raw credentials/raw evidence in tools, args, results, artifacts,
  provenance, evidence links, events, metrics or prompts; credential refs use
  bounded IDs only; credentials stay `credential_ref`.
- Tool output is untrusted and nonce-delimited; bounded 64 KiB with
  artifact refs; provenance/evidence linking is hash-verified and ATEC-scoped.
- Honest capability reporting: missing images/tools/labs/analyzers/runners
  return unavailable/skip with exact reasons; no fake success; no live lab/race
  claims where not actually executed.

Known limitations / honest skips:

- Image availability probes are optional and nil by default until wired by the
  runtime; availability still reflects policy/allowlist/authorization honestly
  and an explicit probe failure yields `image unavailable: <ref>` without
  echoed error details.
- H2/H3/H4 read tools intentionally omit raw evidence/artifacts/credentials;
  operators use existing scoped APIs for authorized raw reads.
- `research_verify_submit` requires real configured PoC/replay services; nil
  deps fail closed rather than simulate pass.
- The compiled gated-bash pack contains only `curl` and `openssl`; no new
  commands are available until individually specified, approved and tested.
- Tool metrics are in-memory/event-derived counters; durable aggregation reads
  `tool_metric` events through the existing store/event APIs and has no
  dedicated table or dashboard.
- No web/UI changes are part of H1-H10; `/api/v1/tools` metadata is additive
  and covered by Go API tests.
- H9/H10 do not modify lab images, compose services, migrations, embedded IAP
  context or ARTEX; live sandbox/race images depend on operator availability
  and are reported as skipped when absent.
