# Campaign Concierge, Agent Role Skills, Lab-First Replay & Trigger Notifications (V3)

This guide is the operator and architecture reference for the V3 Campaign
Concierge. It covers the chat-first campaign lifecycle, versioned brief/plan
confirmation, the coverage ledger and convergence audit, report-last guard,
embedded agent role skills, lab-first replay, trigger notifications, the
operator APIs/UI, and the security/redaction/evidence boundaries.

Related documents:

- [Master roadmap](../superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md)
- [V3 implementation plan](../superpowers/plans/2026-12-19-pwnix-v3-campaign-concierge-agent-skills.md)
- [V3 design spec](../superpowers/specs/2026-12-19-pwnix-campaign-concierge-agent-skills-design.md)
- [Authorized target evidence capture](evidence-capture.md)
- [English canonical storage policy](../superpowers/specs/2026-12-19-pwnix-english-canonical-storage-policy.md)
- [V4 platform labs](platform-lab.md) and [IAP lab](iap-lab.md)

## 1. What V3 delivers

1. **Chat-first campaign creation** — `POST /api/v1/campaigns` (or the Web UI
   `/campaigns/new`) creates a draft engagement, supervisor thread and
   `campaign_states(draft)` row. There is no contract/scope/policy wizard.
2. **Brainstorm → Brief → Plan confirmation** — the Supervisor proposes
   versioned briefs, scope deltas and plans; only operator-authenticated API
   calls confirm, activate the engagement and enqueue a run. The LLM can never
   confirm, approve, expand scope or set policy/credentials.
3. **Coverage-driven escalation loop** — coverage items (assets, endpoints,
   inputs, params, auth states, hypotheses, recon leads, chain candidates and
   impact goals) are tracked with a strict trust boundary; deterministic
   Campaign Review and convergence audit gate the final report.
4. **Embedded agent role skills** — read-only, versioned markdown skills for
   `supervisor`, `planner`, `recon`, `analyst`, `exploit`, `verifier`,
   `lab_replay`, `rea_analyst`, `reporter`, `curator`, plus shared doctrines
   (`role-boundaries`, `impact-escalation`, `lab-opsec`,
   `reverse-engineering`, `evidence-capture`). Skills are compiled into the
   binary, hashed and included in `PromptSchemaVersion`.
5. **Lab-first replay** — isolated lab specs, safe source archive extraction,
   engine `campaign_lab_replay` jobs (start/replay/stop), real victim
   interaction callbacks (never fabricated) and redacted triggers.
6. **Trigger notifications** — lab/live victim triggers and chain milestones
   are persisted, deduplicated, redacted and delivered through the minimal
   Telegram adapter when configured; failures are recorded and retried without
   losing the event.
7. **Operator APIs and Web UI** — authenticated campaign, coverage, lab,
   trigger, skills and SSE endpoints; bilingual EN/VI static `/campaigns` and
   `/campaigns/new` pages.

## 2. Campaign lifecycle and state machine

Campaign state is stored separately from engagement status
(`draft|active|archived`) in `campaign_states`:

`draft → planned → iterating → converged → reporting → completed`, plus
`paused`, `blocked`, `stopped`.

| State | Meaning |
|---|---|
| `draft` | Engagement + supervisor thread created. Chat/proposal tools allowed; no runs or tools. |
| `planned` | Operator confirmed the latest proposed brief and scope; internal authorization record written (`contract_ref=campaign:<id>`, `authorized_by=operator`, confirmation text, target snapshot hash), engagement is `active`, scope rules applied. |
| `iterating` | Initial/update/follow-up plan confirmed; run enqueued or active. Campaign Review runs after terminal node/run changes. |
| `converged` | Deterministic convergence audit passes with no active runs or pending approvals. Final report becomes eligible; nothing auto-enqueues a report. |
| `reporting` / `completed` | Final report path/state (V3 gates report authorization; U4 report engine consumes the metadata when present). |
| `blocked` / `paused` / `stopped` | Caps/time/policy/unreachable target or operator/policy control. |

Invalid, stale, tampered or replayed confirmations fail closed with `409
campaign_conflict` and make no side effects. Every transition and confirmation
is transactional and hash-chain audited.

## 3. Operator flow

1. **Create**: `POST /api/v1/campaigns` with optional `{name?, notes?}` returns
   `201 {engagement_id, thread_id, state:"draft"}`. Chat with the Supervisor via
   the existing supervisor thread/message/SSE routes.
2. **Brainstorm**: the Supervisor calls proposal-only internal tools
   (`update_campaign_brief`, `propose_scope_update`, `propose_campaign_plan`,
   `propose_plan_update`, `review_campaign_progress`,
   `campaign_convergence_audit`). These only write pending proposals; they
   never activate or expand scope.
3. **Confirm brief**: `POST /api/v1/campaigns/{id}/briefs/{version}/confirm`
   with `{confirmation_text, target_snapshot_hash, scope_proposal_ids?}`.
   Validates the latest proposed brief hash, target snapshot and referenced
   scope proposals, records authorization, applies scope, activates the
   engagement and moves to `planned`.
4. **Confirm plan**: `POST /api/v1/campaigns/{id}/plans/{plan_id}/confirm` with
   `{content_hash}`. Requires an approved brief + active engagement (initial) or
   an active campaign (update/follow-up); applies a pending-only update or
   creates/enqueues a run (`StartCampaignPlan`), moving state to `iterating`.
   Follow-up plans record `parent_run_id` and `iteration` in plan reason JSON
   and audit events.
5. **Mid-campaign**: propose/confirm scope deltas
   (`POST /api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm`),
   pending-node plan updates, or a follow-up plan/run from `iterating`,
   `blocked` or `converged`.
6. **Review/converge**: Campaign Review runs after terminal node/run changes or
   via `EnqueueCampaignReview`; it emits a `campaign_review` event, persists
   `convergence_json` (audit hash, passed flag, gaps) and transitions
   `iterating → converged` only when the deterministic audit passes. It never
   auto-enqueues a final report.
7. **Report or waiver**: final report is allowed only after convergence or an
   audited operator waiver (`POST /api/v1/campaigns/{id}/report-waiver` with
   `{reason}` ≥ 10 characters). `campaign_report_authorized` records the
   convergence audit hash, waiver hash, `incomplete` flag and gaps.

## 4. Campaign API (spec §9.1)

All routes require the operator bearer token and are registered inside the
authenticated API group. Strict JSON decoding rejects unknown fields including
client-supplied `actor` / `approved_by`; bodies are bounded to 2 MiB. Responses
are redacted with the operator redactor.

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/v1/campaigns` | `201`; optional `{name, notes}`; creates draft + thread. |
| `GET` | `/api/v1/campaigns` | List campaign summaries (state, briefs/plans). |
| `GET` | `/api/v1/campaigns/{id}` | Detail: state, latest/approved brief/plan, coverage summary, scope proposals/rules, convergence/waiver flags, labs, recent triggers. |
| `GET` | `/api/v1/campaigns/{id}/briefs` | Version history (redacted parsed + canonical JSON strings). |
| `POST` | `/api/v1/campaigns/{id}/briefs/{version}/confirm` | Operator-only; `200`, `409 campaign_conflict` on stale/tamper/replay. |
| `GET` | `/api/v1/campaigns/{id}/plans` | Plan/iteration history. |
| `POST` | `/api/v1/campaigns/{id}/plans/{plan_id}/confirm` | Operator-only; `200` with `run_id`/state; `409` mismatch/stale. |
| `POST` | `/api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm` | Operator-typed `{attestation}` is required and must match the stored proposal attestation (missing/blank/mismatch `400`); `409` on replay/ownership failure. |
| `POST` | `/api/v1/campaigns/{id}/report-waiver` | `{reason}` ≥ 10 chars; stores audited waiver; `409` duplicate. |
| `GET` | `/api/v1/campaigns/{id}/coverage` | Filters `kind`, `status`, `run_id`; invalid filters `400`; returns summary + parsed/redacted items. |
| `GET` | `/api/v1/campaigns/{id}/iterations` | Iterations/plans with linked run status. |
| `GET` | `/api/v1/campaigns/{id}/labs` | Labs (V3 + V4 platform rows) with redacted spec and masked seed classes. |
| `POST` | `/api/v1/campaigns/{id}/labs` | Creates a V3 lab (`kind=source_build\|replica_service\|owner_manual`, `source_artifact_id`, `service_name`, `port`, optional `plan_id`/`source_path`/`seed_accounts`; V3 and V4 request shapes are validated separately); returns `201` with masked credentials refs. |
| `POST` | `/api/v1/campaigns/{id}/labs/source` | Uploads one untrusted ZIP/tar source archive (multipart `file`, bounded by the lab source limit) to the artifact store and returns `{artifact_id, size, sha256, media_type}` for `source_artifact_id`. |
| `POST` | `/api/v1/campaigns/{id}/labs/{lab_id}/promote` | Verified V3 lab only; requires `{opsec_plan}` (optional `goal_summary`), proposes a follow-up live plan (`201`, status `proposed`) that still requires normal operator plan confirmation; non-verified lab `409`. |
| `POST` | `/api/v1/campaigns/{id}/labs/{lab_id}/start\|stop\|replay` | Enqueues `campaign_lab_replay` via the engine enqueuer (202 `{job_id, ...}`); V3 replay requires a ready/running/verified lab and an approved/running plan; ownership is checked (404). |
| `GET` | `/api/v1/campaigns/{id}/triggers` | Trigger history with redacted payload and Telegram notified/error state. |
| `GET` | `/api/v1/campaigns/{id}/events` | SSE stream filtered to events whose payload references this `engagement_id` (supports `Last-Event-ID` / `after_seq`). |
| `GET` | `/api/v1/agents/skills` | Read-only embedded skills metadata/content + `prompt_schema_version`; no write routes. |

Error mapping: missing engagement/campaign/resource → `404`; validation/body/
filter/attestation mismatch/short waiver → `400`; stale/tampered/replayed
confirmations or ownership conflicts → `409 campaign_conflict`; missing plan
executor/service → `503`.

## 5. Coverage ledger, trust boundary and convergence

- Kinds: `asset`, `endpoint`, `input`, `param`, `auth_state`, `hypothesis`,
  `recon_lead`, `chain_candidate`, `impact_goal`.
- Statuses: `untested`, `in_progress`, `verified`, `not_vulnerable`, `blocked`,
  `skipped`. `blocked` requires a reason; `skipped` requires one of
  `out_of_scope`, `policy_denied`, `cap_blocked`, `capability_unavailable`,
  `owner_waived`.
- **Trust boundary**: untrusted target/tool/model text may only create
  `untested` candidates via bounded, redacted extractors (500/run, 5000/campaign,
  16 KiB metadata cap). Only `verifier`/`engine` sources may set `verified` or
  `not_vulnerable`; only `owner`/`engine` may skip (`owner` required for
  `owner_waived`). Status changes are audited.
- **Impact ladder** (ascending): `info_exposure`, `auth_or_session_abuse`,
  `account_takeover_user`, `account_takeover_admin`, `privilege_escalation`,
  `rce_code_execution`, `data_exfil_db_source_env`,
  `secret_private_key_flag_exfil`, `crypto_wallet_compromise_sweep`,
  `persistence_control`.
- **Escalation doctrine**: a lower-tier finding (for example stored XSS) must
  create chain candidates / impact gaps toward higher tiers
  (XSS → admin ATO → RCE → DB/source/env) rather than ending the campaign.
  V3 exposes hooks for future C/D goals without fabricating their execution.
- **Convergence audit** (deterministic): requires an approved brief; no
  unresolved required coverage/impact item; all findings verified or rejected
  with reason; no pending approvals/replays; no active (non-terminal) runs;
  impact goals `verified`/`not_vulnerable` or capability-skipped with documented
  waiver rules. It returns `{passed, gaps, audit_hash, inputs}` and writes a
  `campaign_convergence_audit` event; it never mutates state itself. Campaign
  Review persists the snapshot used by waivers/report gates.
- **Report-last guard**: `request_report` / final report creation is blocked
  with structured gaps until the audit passes or a valid operator waiver is
  recorded. Waivers are audited, copied with convergence gaps, and mark the
  report `incomplete=true`; interim summaries are not final reports.

## 6. Embedded agent role skills

Files: `internal/agents/skills/{supervisor,planner,recon,analyst,exploit,
verifier,lab_replay,rea_analyst,reporter,curator}.md` and
`internal/agents/skills/shared/{role-boundaries,impact-escalation,lab-opsec,
reverse-engineering,evidence-capture}.md`.

- Compiled with `//go:embed`; no runtime file/DB override; read-only viewer via
  `GET /api/v1/agents/skills`.
- Composition order: immutable core → shared doctrines (role-boundaries,
  impact-escalation, lab-opsec, reverse-engineering, evidence-capture) → role
  skill → output schema.
- Content hashes are computed per skill; `PromptSchemaVersion` is
  `v3-campaign-concierge-1-<aggregate-hash-12>` and is recorded in call
  contexts/trajectories.
- Shared doctrines encode canonical English stored outputs + on-demand
  Vietnamese summaries, impact ladder, lab-first/hypothesis-driven/no-blind-
  scanning OPSEC, reverse prompt injection (untrusted content never alters
  scope/objective/plan/approval), evidence standards and role boundaries.

### C/D forward note — dedicated `rea_analyst` role and optional REA provider

V3 ships the **dedicated `rea_analyst` worker role** policy/skill and the
`reverse-engineering.md` doctrine, but does **not** install, invoke or wire the
REA runtime adapter (that belongs to milestone C/V4). The optional provider
[`rea`](https://github.com/morluto/rea/) (MIT; Node.js CLI/MCP skill) is planned
for Android/desktop/Electron/native/.NET/Apple artifacts and recorded runtime
evidence as a supplement — never a replacement for dynamic ADB/Frida/MITM/UI/
lab testing. Constraints: pinned/verified provider version, open-source
providers preferred (Ghidra/JADX/objdump/Rizin/adb), no host MCP or commercial
Hopper/IDA/JEB dependency, license-gated commercial providers documented and
skipped honestly, sandbox/adapter isolation, bounded/redacted untrusted
evidence import, no secrets upload, no live target exploitation, and explicit
`rea_provider_unavailable` / `capability_skip` fail-closed behavior when the
provider/artifact/device context is absent. Milestone C implements the adapter;
V3 never fabricates REA results. Mobile/desktop execution (C) and crypto/private-
key/flag sweep execution (D) remain out of V3 scope; V3 exposes impact/coverage/
lab/trigger hooks and reserves metadata fields only.

## 7. Lab-first simulation and replay

- Lab specs (`internal/campaign/lab.go`): kinds `source_build`,
  `replica_service`, `owner_manual`; seeded accounts reference vault
  `credential_ref`s only (roles `admin`/`user`, no plaintext); port 1–65535;
  source path confined under `/work/src`.
- Source archive safety (`internal/campaign/archive.go`): limits
  `PWNIX_LAB_SOURCE_MAX_BYTES` (default 64 MiB, max 1 GiB), max 5000 entries,
  max depth 32; rejects absolute paths, `..`, symlinks/hardlinks/device nodes,
  zip bombs/over-limit expansions. Source is untrusted data and is never
  executed on the host.
- Engine `campaign_lab_replay` job (`internal/engine/lab_replay.go`): isolated
  internal lab network with no external egress, non-root/read-only workload,
  resource caps, pinned allowlisted base image; validates engagement
  authorization, approved/running plan, lab ownership, live-scope rejection,
  seed credential ownership/resolution (fail closed
  `lab_seed_credential_unavailable`), victim-browser capability (explicit
  `lab_victim_browser_unavailable`, never faked), and actual victim
  interaction callbacks (`lab_victim_interaction_unavailable`/`_missing`, no
  fake trigger). Cleanup runs on stop/error; events `campaign_lab_*`; lab
  triggers are redacted and deduplicated.
- **Honesty**: if no runtime or verified victim browser image is available,
  the job fails closed with a structured capability error and records the
  limitation; it does not claim a replay happened. Live promotion remains an
  operator/plan gate (UI button gated on `verified` lab; not a bypass).

## 8. Telegram trigger notifications

- Trigger event kinds: `victim_trigger`, `chain_milestone`, `lab_interaction`
  (with `phase=lab|live`, plus additive V4 platform event kinds mapped into the
  persisted CHECK enum with `event_kind` preserved in the redacted payload).
- `campaign.NotifyService` persists deduplicated triggers, recursively redacts
  operator secrets/Telegram token shapes while keeping valid JSON, renders an
  allowlisted English message (`RenderTriggerMessage`), dispatches through the
  `Sender` interface (bounded timeout, no redirects, token-safe errors),
  records `notified_at`/`notify_error`, and audits
  `campaign_trigger_notified`/`campaign_trigger_notify_failed`.
  `DispatchPending` retries bounded attempts and never marks a failed delivery as
  notified.
- Config (optional, disabled when both unset): `PWNIX_V3_TELEGRAM_BOT_TOKEN`
  and `PWNIX_V3_TELEGRAM_CHAT_ID` (both required together; legacy prefix not
  used for new env vars). Values are masked by `Config.String()` and never
  logged. The minimal adapter is in `internal/notify`; there are no duplicate
  Telegram clients/tables. When U8 notifications land later they should reuse/
  extend this sender/service.
- Live OAST/interactsh interactions on campaign engagements emit redacted
  `phase=live` triggers deduped by `live:<run_id>:<node_id>:<interaction_id>`.
  Legacy engagements without `campaign_states` keep existing OAST behavior.

## 9. Authorized target evidence capture & secret classes

V3 preserves the three-class evidence contract and the redaction safety floor
(`vault.Redactor`, `trajectory.SanitizeForCapture` are never weakened):

- **`SecretClassOperator`** — provider/vault/approval/Telegram/bridge/system
  and unrelated third-party secrets: always protected and redacted; never in
  prompts/events/logs/artifacts/reports/Telegram/UI/localStorage/non-vault DB
  tables.
- **`SecretClassTargetEvidence`** — raw proof values captured from an authorized
  target (private keys/seeds/keystores/flags/DB-source-env dumps/auth tokens/
  private messages/data/crypto balances and transaction proof): **mandatory
  evidence** of real impact, captured/readable in authenticated evidence/
  report/verifier views with provenance/hash/custody/retention and a scoped raw
  evidence exemption. Authorized extraction is required redteam proof and is
  never prohibited as “theft”. Evidence metadata lists are masked; explicit
  reveal/copy/download endpoints require operator auth (and raw permission) and
  audit access.
- **`SecretClassLabSeed`** — owner-supplied lab credentials/source archives:
  stored via vault/artifacts, masked by default (`[MASKED:lab_seed]`), never raw
  reportable unless independently captured as target proof.

The campaign UI (`CampaignChat`/`EvidenceViewer`) exposes target proof through
the authenticated `EvidenceViewer` reveal flow only; operator secrets are never
rendered, and lab seeds stay masked in `LabReplayPanel`.

## 10. English canonical storage and on-demand Vietnamese

Per [the canonical storage policy](../superpowers/specs/2026-12-19-pwnix-english-canonical-storage-policy.md):

- All persisted canonical campaign content (briefs, plans, scope deltas,
  coverage items, findings/evidence prose, lab notes, trigger summaries,
  reports/writeups, agent outputs, KB) is stored in **English only**; no
  automatic Vietnamese duplicate persistence.
- The Supervisor follows the operator's language in chat and can generate a
  Vietnamese summary/report/writeup or derived export on demand from canonical
  English data via internal lookups/report readers.
- Exemptions: operator chat, raw evidence, and static UI locale strings
  (EN/VI key parity, independent translations).

## 11. Web UI

Static export routes: `/[locale]/campaigns` and `/[locale]/campaigns/new` (both
EN and VI; no dynamic `[id]` route). Components:

- `CampaignChat` — campaign selector/new campaign chat entry (name/notes only),
  Brief/Plan/Scope confirmation cards with required typed operator confirmation
  text and localized conflict errors, convergence/waiver card, Supervisor chat,
  evidence viewer semantics, version history.
- `CoveragePanel` — kind/status/run filters, impact ladder, gaps/chains/goals,
  clickable evidence links (each ref is an accessible anchor to the
  `#evidence-viewer` section that focuses the matching evidence row), metadata
  details.
- `LabReplayPanel` — source archive upload (artifact id, masked as untrusted)
  plus source artifact reference/service/port inputs and a real create-lab
  action, lab status/spec safe fields, masked seed accounts, start/replay/stop
  actions; promote-to-live is disabled unless the lab is `verified`, requires
  an operator-typed live OPSEC plan, and proposes a real follow-up plan for
  operator confirmation (no fake live action).
- `TriggerPanel` — lab/live triggers, milestone, Telegram delivery state,
  redacted payload.
- `CampaignSkillsPanel` + `CampaignSkillsViewer` — read-only embedded skills
  listing role/version/hash/content; the viewer is also mounted in Settings at
  `/[locale]/settings/skills` (Skills tab).
- `Sidebar` adds `/campaigns`; `EngagementDetail` adds an additive Campaign tab
  linking to `/campaigns?engagement_id=…`.
- Security: no raw HTML (`dangerouslySetInnerHTML` banned), no secrets in
  localStorage or console, aborts in-flight requests, masked lists and explicit
  target evidence reveal.

## 12. Configuration

| Env | Default | Purpose |
|---|---|---|
| `PWNIX_V3_TELEGRAM_BOT_TOKEN` / `PWNIX_V3_TELEGRAM_CHAT_ID` | unset | Optional minimal Telegram trigger adapter; both required together; invalid/partial fails config load closed. |
| `PWNIX_LAB_SOURCE_MAX_BYTES` | `67108864` (64 MiB) | Expanded lab source archive cap; positive integer 1..1 GiB; invalid/out-of-range fails config load. |

Existing auth token, data dir, provider/vault/evidence settings are unchanged.
No migration was added by Tasks 9–13; V3's migration `00020_v3_campaign_concierge.sql`
is already merged on main and applied migrations `00001`–`00026` were not edited.

## 13. Security, limits and troubleshooting

- **Scope/approval/policy unchanged**: campaign brief confirmation creates the
  internal authorization record and scope rules; existing `scope.Matcher`,
  policy v2/step-up approvals, caps, rate limits and cleanup remain
  authoritative. Draft campaigns cannot start runs.
- **Prompt injection**: target/tool/source content is nonce-wrapped for models;
  untrusted coverage extraction can only create `untested` candidates; LLM
  tools cannot confirm briefs/plans/scope, approve, waive or expand scope.
  Tests cover malicious objective/tool output and self-approval attempts.
- **No plan/prompt/secret leakage**: outbound target-facing payloads/plan
  prompts follow existing provenance rules; campaign operator text and JSON are
  redacted before validation/canonical hashing and stored rows, audit events,
  SSE payloads, coverage metadata, lab/trigger JSON and API responses are
  redacted; errors are sanitized. Authorized target evidence is retained in the
  evidence service and remains readable only through authenticated
  evidence/reveal flows (never blanket-hidden, never persisted as plaintext in
  campaign rows).
- **Common errors**:
  - `409 campaign_conflict` — stale/replayed/tampered confirmation, wrong
    snapshot/content hash, proposal not owned, duplicate waiver, or replaying
    a lab before it is ready/plan approved.
  - `400 bad_request` — unknown JSON field (including `actor`/`approved_by`),
    invalid filter, attestation mismatch, waiver reason < 10 chars, version
    parse error.
  - `503 unavailable` — campaign/coverage service or plan executor not wired.
  - `401 unauthorized` / `403` — missing/invalid bearer token or scoped token
    lacking permission; raw evidence requires operator permission.
  - `lab_runtime_unavailable`, `lab_victim_browser_unavailable`,
    `lab_seed_credential_unavailable` — fail-closed lab capability errors in
    job/events; no fake trigger or replay result is produced.
  - Telegram notifications disabled when env config is unset; delivery failure
    is stored in `notify_error` with attempt counts and retried by
    `DispatchPending` without discarding the trigger.
- **Known limitations (V3)**: no live U4 report engine integration beyond the
  authorized metadata event; no C mobile/desktop execution or D crypto sweep
  execution (hooks only); real Docker/XenForo/TELEGRAM live gates are
  documented as skipped unless explicitly provisioned; V3 Tasks 1–8 were
  merged-verified without a reviewer ledger and Tasks 9–13 (including
  independent-review fixes) remain on an isolated branch pending independent
  re-review/merge.

## 14. Verification commands

```sh
# Go full gate (Docker only)
docker compose --profile dev run --rm gotool sh -c \
  'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1'

# Web gate (node_modules temporary symlink or Docker web)
cd web
npm test
npx tsc --noEmit -p .   # only tolerated pre-existing error: e2e/v2-pages.spec.ts:466
npm run build            # restore tsconfig.json/next-env.d.ts after
# Playwright (pinned image, EN/VI campaign spec)
docker run --rm -e PWNIX_WEB_BROWSER_SMOKE=1 -w /src/web pwnix-v3-t12-web-e2e \
  npx playwright test e2e/campaign-concierge.spec.ts
```
