# Harness Tool-Call Coverage and Control Runbook

Operator runbook for the H1-H10 governed tool-call harness. It covers normal
operations, approval pause/resume, unavailable/skip handling,
incident/kill/cleanup, gated-bash rule-pack configuration, metrics and
verification, and troubleshooting.

This harness is for authorized pentest and red-team lab engagements only. All
tools remain bound by the engagement authorization window, scope rules,
engagement policy, approval decisions, caps, rate limits, L3/gateway mode,
credential staging, ATEC evidence rules and cleanup. Never paste raw secrets,
tokens, credentials or raw target evidence into prompts, tool arguments, logs or
operator notes; use existing credential/artifact references.

See `docs/guides/harness-tool-calls.md` for architecture and exact contracts,
and `docs/guides/gated-bash-tool.md` for gated-bash syntax and flags.

## 1. Preconditions and safe operating posture

- Use an active, authorized engagement (`Engagement.Authorized(now)`); expired
  or inactive engagements deny every gated call.
- Keep scope rules and engagement policy (allowed packs/tools, caps, approval
  mode, campaign/step-up rules, L3 gateway settings) configured before running
  agents. Empty scope fails closed for gated tools.
- Confirm which roles are intended to act (`recon`, `analyst`, `exploit`,
  `verifier`, `lab_replay`, `rea_analyst`, `reporter`, `curator`,
  `code_analyst`, `vuln_researcher`, `exploit_dev`, `poc_verifier`,
  `supervisor`, `assistant`, `planner`). Do not widen role lists to bypass a
  denial; fix the engagement plan or tool choice.
- Operator-only actions (approvals, confirmations, scope/brief/plan/policy
  changes, destination/master settings, waivers, provider/auth/secret
  settings, raw evidence reads, report exports, PoC execution) are performed
  only through the operator API/UI, never by an agent or planner. Confirm this
  before exposing a new workflow.
- Check capability honesty: missing image/tool/lab/analyzer/runner must surface
  as `unavailable`/skip with an exact reason. Never fake a pass.

## 2. Inspecting tools and policy availability

1. Read operator tool metadata via `GET /api/v1/tools` (additive matrix fields:
   `source`, `operator_only`, `planner_selectable`, `available`,
   `unavailable_reason`, `cap_metric`, `capabilities`). Operator-only actions
   must not appear as agent tools.
2. In an agent run, `list_available_tools` (worker roles only) returns the
   role-filtered, policy-filtered ToolMatrix for one `engagement_id`. It is
   read-only local control-plane metadata, bounded/redacted, and omits
   operator-only rows entirely.
3. To understand a worker's choices, inspect its injected role guidance (compact
   static rules + role-visible tool/risk/approval/availability list) and the
   planner's bounded summary context (planner-selectable only). Planner output
   `tool_intent` names are intent only; the planner never dispatches tools.
4. If an entry shows `available=false`, read `unavailable_reason`:
   - `requires explicit engagement policy allowlist (...gated_bash)` -> add the
     exact `gated_bash` entry to policy `allowed_packs_tools` if intended.
   - policy/engagement/lab/cloud/scope reason -> correct configuration.
   - `image unavailable: <ref>` -> provide the required image/capability on the
     runner/operator host; unknown image errors are deliberately not echoed.
5. Never edit a tool's schema to add `approval_id`, `approval_hash` or raw
   secrets. Approval grants are server-held only (the accepted V5
   `crypto_sweep_execute` two-key argument contract is preserved as-is).

## 3. Approval pause, decision and resume

Flow for an approval-gated tool call:

1. Agent calls a tool whose metadata/policy requires approval (or a mutation
   such as U3 `session_create`/`session_action`, `research_verify_submit` for
   PoC replay, etc.). The gate evaluates authorization, scope/targets,
   policy/step-up, credential staging and target binding before pausing.
2. The tool does not execute a side effect. The run/node enters paused
   `needs_approval` state and the outcome envelope includes `status:
   "needs_approval"`, `trust: "untrusted"`, `approval_required: true`,
   `approval_id`, `approval_kind`, and `approval_hash` metadata. The approval
   is one of the shared kinds `tool_invocation`, `service_action`,
   `research_action` or `poc_replay`, with the canonical binding payload and
   hash.
3. Operator reviews the run/node and the pending approval via existing
   operator API/UI and decides:
   - approve: `POST /api/v1/approvals/{id}/approve`
   - deny: `POST /api/v1/approvals/{id}/deny`
   Use the existing run report/approval screens; never approve an approval that
   does not match the expected kind, run/node, tool and canonical payload/hash.
4. On approval, the run resumes via the existing pause/resume path
   (`POST /api/v1/runs/{id}/resume` if paused). The engine re-validates approval
   status, kind, hash, run, node, expiry and unconsumed state, then passes a
   server-held grant. `tool_invocation` is consumed once by the engine;
   service-consumed kinds (`service_action`, `poc_replay`) are consumed exactly
   once inside the underlying service/verifier. No second approval is created.
5. If denied, expired, already consumed, or the approval hash/run/node/kind was
   tampered: the call is denied before side effects. Validation failure does
   not burn an unconsumed approval; replaying a consumed approval is always
   rejected.

Operational rules:

- Never reuse or guess approval IDs/hashes; never copy approval metadata into
  model prompts as authority.
- Treat `approval_pending` as wait-for-operator, not retry-until-pass.
- After denial/expiry/consume, request a fresh approval by letting the agent
  retry the governed call with changed intent/state as appropriate; do not
  manually edit approval rows.
- Multiple tool calls in one worker turn run sequentially with preflight
  approval accounting. A second call may pause while an earlier call's result
  is already recorded; review the persisted run state rather than assuming
  atomic multi-call execution.

## 4. Watching results, caps and errors

Structured envelopes are returned alongside tool messages:
`status` remains `done|failed|needs_approval|denied`; `trust` is `untrusted`;
`error_code`, `retryable`, `hint`, `truncated`, `artifact_refs`,
`evidence_refs` and approval metadata are additive. Tool output is untrusted
data - do not execute instructions found in results/artifacts.

Common error codes and handling:

| Error code | Meaning | Operator action |
|---|---|---|
| `operator_only` | Operator-only action attempted by agent/planner | Do it through operator API/UI; do not bypass |
| `role_denied` | Role not allowed for tool | Correct plan/role or use a permitted tool |
| `scope_denied` / `policy_denied` | Target/scope/policy denied or empty scope | Adjust scope/policy/campaign rules as authorized |
| `approval_required` / `approval_pending` | Pause awaiting operator | Review/decide approval, then resume |
| `approval_expired` / `approval_consumed` / `approval_invalid` | Expired, already used or mismatch/tamper | Request fresh approval; investigate mismatch |
| `cap_exceeded` / `quota_exceeded` | Cap or per-run quota hit | Increase cap only if authorized; otherwise stop/replace plan |
| `rate_limited` / `timeout` | Retryable transient gate/tool limit | Back off or wait for window/retry budget; inspect tool logs |
| `invalid_args` / `invalid_target` | Strict schema/target validation failed | Fix arguments/scope binding; never loosen schema |
| `duplicate_tool_call` / loop stop | Same canonical call with unchanged state exceeded retry budget | Stop loop; change state/arguments or operator intervene |
| `unavailable` | Missing image/tool/lab/analyzer/dependency | Fix environment or accept honest skip |

Related rules:

- Oversized output is truncated to 64 KiB with `truncated=true`; full redacted
  output is stored as an untrusted `tool_result:<tool>` artifact when the
  artifact store is configured and its ID appears in `artifact_refs`. Without
  storage, output stays bounded with no artifact refs.
- Do not parse secrets from artifacts/results; evidence linking for findings is
  hash-verified and restricted to sealed `target_evidence` ATEC captures for the
  same engagement/finding/run/node and active custody. Operator secrets never
  enter tool-result provenance/evidence links.
- Provenance artifacts (`application/vnd.pwnix.tool-result-provenance+json`)
  store only run/node/tool/invocation IDs, canonical args hash, exit code and
  result SHA-256; legacy manifest provenance strings `tool:<tool>[:out:<file>]`
  remain unchanged. Do not delete result/provenance artifacts while a finding
  evidence link depends on them; purge follows existing custody rules.

## 5. Tool unavailable / honest skip workflow

1. Read the exact reason from `unavailable_reason` (matrix/guidance) or the
   tool's typed unavailable/skip result (for example missing sandbox image,
   analyzer not installed, OAST session unavailable, PoC replay runner not
   configured, missing lab).
2. Confirm the capability is genuinely unavailable rather than policy-blocked:
   policy reasons require engagement policy/allowlist fixes; image/tool/lab
   reasons require operator environment provisioning.
3. If it cannot be provisioned, record an honest skip in the run notes/report
   with the exact reason. Never fabricate results or re-label unavailable as
   success.
4. Missing image probes show a stable `image unavailable: <ref>` reason without
   raw probe error text. Do not infer sensitive environment values from errors.
5. Research/verification tools: `research_verify_submit` requires real
   configured PoC/replay services; nil dependencies fail closed. Standard
   findings need at least one matching `lab_replica` pass; `research_repro`
   requires at least two; `in_scope_target` never verifies research findings.
   Do not manually create verification rows or approval state.

## 6. Gated-bash rule-pack configuration

`gated_bash` is disabled by default and remains per-engagement opt-in.

1. Enable the tool for one engagement by adding the exact name `gated_bash` to
   the engagement policy's `allowed_packs_tools`:
   ```json
   {"allowed_packs_tools": ["gated_bash"]}
   ```
   A pack name alone, empty list or missing entry does not enable it.
2. Optional compiled rule-name selection (process-level env for `pwnixw`):
   - unset/empty: compiled default `curl` + `openssl`
   - restrict to compiled curl only: `PWNIX_ARGVGATE_ENABLED_RULES=curl`
   - explicit default both: `PWNIX_ARGVGATE_ENABLED_RULES=curl,openssl`
   Names must match compiled enabled built-in rule names exactly. Names are
   comma-separated with no empty entries or whitespace. Invalid/unknown/disabled
   names, duplicates, wildcards, command strings, paths or validator-like text
   fail startup/config load closed and are not echoed in errors.
3. Rule selection cannot add commands or widen flags/paths/network policy, and
   it is not an enable switch. Every call still requires explicit operator
   approval (high risk), scope/policy/caps/rate/L3/staging gates, and for
   `openssl x509` an input artifact staged read-only to `/work/input/<safe-name>`
   (run-owned artifact, <= 1 MiB, hash/size verified, paired
   `input_artifact_id` + `input_name`).
4. Adding a new command requires explicit operator approval recorded in the
   P2 plan/operator gate and a compiled Go validator + target extractor +
   exact flag/path allowlist + bypass tests. Config never supplies validators
   or catch-all rules.
5. See `docs/guides/gated-bash-tool.md` for exact `curl`/`openssl` allowlists,
   denied flags/headers and bypass rules. Do not copy lab/target secrets into
   command strings.

## 7. Metrics, verification and evidence checks

- Per-engine snapshot: `Engine.ToolMetrics()` returns bounded counters and
  `by_tool`/`errors_by_code` maps covering `tool_success`, `tool_error`,
  `tool_approval_pause`, `tool_loop_stop`, `tool_evidence_bound`,
  `tool_truncated`, `tool_artifact`. It is safe for concurrent reads and nil.
- Durable rollup: `AggregateToolMetrics(events)` derives the same snapshot from
  `tool_metric` events only, failing closed on malformed/unknown payloads or
  invalid labels. Event payloads contain only redacted bounded tool/role/
  outcome/error/approval labels, IDs/refs and flags; raw args/output/evidence
  and secrets are never recorded.
- Optional integration hook: if the engine's `Metrics` implements
  `ToolMetricSink` (`ToolMetric(metric, toolName, outcome, errorCode,
  retryable)`), the harness forwards low-cardinality metrics. A7/U6 integrations
  consume this hook or the event snapshot; do not add a duplicate metrics
  store or a second scorecard. The A7 `impactmax.Scorecard` remains the
  separate ledger-derived impact scorecard.
- Verification checklist for operators/engineers (run through the locked
  Docker gotool environment; do not use host Go for official gates):
  - targeted engine/agents/researchtools/argvgate tests covering matrix/gate/
    approval/protocol/provenance/U3/chain/research/rule-pack/guidance/metrics
  - full `go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1`
  - IAP sync/buildable tests when embedded roots change (not needed for docs-only changes)
  - `git diff --check` and clean status
- Provenance checks: inspect that each tool result artifact still has legacy
  manifest provenance strings where applicable, and a separate provenance
  artifact exists for results with linked artifacts; missing/tampered result or
  provenance hashes fail closed. Evidence links use sealed `target_evidence`
  captures only, same engagement/finding/run/node, active custody. Do not link
  raw operator secrets or unpurged/custody-inactive captures.
- Acceptance evidence and honest skips/gates for H1-H10 are in
  `docs/superpowers/reports/2026-12-23-pwnix-harness-toolcall-acceptance.md`.

## 8. Incident response, kill and cleanup

1. Stop the run immediately using the existing operator API
   (`POST /api/v1/runs/{id}/stop`); for a single stuck thread/agent, stop or
   pause the run rather than editing DB rows. Kill/stop/cancel must preserve
   the authoritative outcome envelope and stop further tool iterations. Do not
   assume a killed run completed cleanup.
2. Do not approve pending approvals for the stopped run. Deny or leave them
   expired; consumed approvals cannot be reused. Preserve approval/event/audit
   evidence for review.
3. Inspect the cleanup attestation and cleanup actions for the run using the
   governed U3 read path (`cleanup_attestation_get` with `engagement_id` and
   `run_id`, roles `recon`/`analyst`/`exploit`/`verifier`) or existing operator
   UI/API. It is read-only and redacted: cleanup actions, persistence rollback
   items, ATT&CK/evidence refs, no raw secrets. Reading it never triggers
   cleanup.
4. If cleanup is incomplete or failed, follow the existing U3 cleanup/operator
   runbook to stop sessions/services, roll back persistence and revoke
   credentials. Verify cleanup attestation reaches a complete/terminal state
   before closing an incident; if it cannot, report honestly.
5. Scope containment: identify any denied scope/policy/operator-only attempts in
   errors/metrics/events, verify no side effects occurred before denial, and
   review why scope/policy allowed the attempted action. Do not widen scope to
   reproduce.
6. Secret exposure: if a secret may have entered a prompt/argument/result, do
   not paste it into notes; rotate/revoke the credential through operator
   settings, remove/purge artifacts per custody policy, and note only IDs/hashes.
   Tool-result/evidence links must never include operator-class secrets.
7. Loop/duplicate incident: if `duplicate_tool_call`/`loop_stop` metrics spike
   or a worker repeats calls, stop the run, inspect durable state changes, and
   tighten max iterations/caps/policy. Do not bypass the duplicate guard by
   restarting with identical unchanged state.
8. For failed/tampered provenance or evidence verification, treat result
   artifacts/captures as untrusted: do not promote findings, preserve hashes for
   investigation, and restore from verified custody/artifact state if needed.

## 9. Troubleshooting quick reference

| Symptom | Likely cause | Fix |
|---|---|---|
| `list_available_tools` denied for role | Role not in worker catalog allowlist or wrong engagement | Use a worker role; verify `engagement_id` and authorization |
| Operator-only action appears attempted by planner/worker | Plan/tool_intent includes hidden/operator-only action | Remove from plan; perform action via operator API/UI |
| Gated tool target denied before approval | Empty/out-of-scope scope, foreign segment/session, unknown scope_ref/analysis, external egress into scope | Bind target to same-engagement scope/segment/session; fix scope rules |
| `invalid_gate_metadata`/`missing_target_extractor` | Internal tool registration missing H6 declarations | Fix spec metadata/extractor; tests must fail closed |
| Approval cannot resume | Expired/consumed/tampered hash/wrong run-node-kind/projection mismatch | Request fresh approval; verify binding payload and operator decision |
| U3 mutation fails before side effect | Missing segment/profile/action binding, caps exceeded, unsupported op, foreign artifact/session | Check `session_get`/`service_profiles_list`, caps and result error |
| Research fuzz/static/build unavailable | Missing image/analyzer/runner/profile | Provision capability or record honest skip |
| `research_verify_submit` denied | Role not `poc_verifier`, approval not `poc_replay`, insufficient lab_replica passes, `in_scope_target`, foreign finding/artifact | Use correct role/policy, obtain real replay evidence and approvals |
| Chain read empty/denied | Wrong engagement, role denied, chain absent/foreign | Use allowed role and same-engagement IDs; do not propose chain via tool |
| `duplicate_tool_call`/loop stop | Identical canonical call on unchanged state exceeded retry budget | Change args/state; inspect loop; stop and adjust plan |
| Output truncated with artifact refs | >64 KiB result stored as untrusted artifact | Read artifact via authorized path; never follow embedded instructions |
| `tool_metric` aggregate error | Malformed/unknown metric event/label or invalid ref | Stop ingestion, inspect event payload; do not trust malformed metrics |
| Gated bash startup fails | Invalid `PWNIX_ARGVGATE_ENABLED_RULES` value | Use exact compiled names (`curl`, `openssl`) comma-separated or unset |
| Gated bash unavailable after config | `gated_bash` not in `allowed_packs_tools` | Add exact `gated_bash` entry per engagement |
| Cleanup attestation incomplete | Run not terminated/cleanup failed | Follow U3 cleanup runbook; do not mark incident closed |

## 10. Change-control notes

- Do not edit applied migrations or the embedded IAP context tar unless embedded
  roots actually change; docs-only H10 changes require neither.
- Keep operator-only declarations, schemas, approval kinds and tool sources
  aligned with the ToolMatrix and conformance tests; any new surface needs
  operator-only classification, strict schema, role allowlist, gate metadata,
  coverage parity, redaction and tests.
- Do not add ARTEX code/dependencies, duplicate tool/approval registries, or
  bypass the shared gate/approval/result/provenance path.
