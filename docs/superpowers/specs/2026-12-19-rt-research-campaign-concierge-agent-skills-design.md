# RT Research V3 — Campaign Concierge, Agent Role Skills, Coverage/Lab-First Replay & Trigger Notifications

- Date: 2026-12-19
- Status: Approved in brainstorming (2026-12-19); written for operator review before implementation planning.
- Ordering: New milestone **V3** inserted after **U2** completion (U2 tasks 4–15 still execute first) and before **U3**. Mobile target expansion (**C**) and crypto/private-key/flag impact-proof sweep (**D**) are subsequent milestones; V3 defines their hooks and never fakes their execution.
- Grounding: main baseline `6d02e3a` (M6/M7/U1/U7 complete; U2 Task 1 and Task 3 merged; U2 Task 2 under review). Existing implementations reused: `domain.EngagementStatus` already includes `draft`, `active`, `archived`; `supervisor_threads/messages` chat + SSE; `internal/agents/{agents,supervisor,planner,worker,reporter,curator}.go`; `internal/engine/{jobs,worker,run,engine,internal_tools}.go`; `internal/policy`, `internal/approval`, `internal/vault`, `internal/sandbox`, `internal/scope`, `internal/store`; `web/components/SupervisorChat.tsx`, `EngagementFormModal.tsx`; latest migration `00016_v2_resource_locks.sql`; U8 notifications/Telegram and U4 report engine are future dependencies reconciled at execution.

## 1. Goal

Make the product usable by an end owner without legal/contract forms or manual scope/policy wizards: the owner chats with the Supervisor, brainstorms the campaign, receives a structured **Campaign Brief + Plan**, and confirms it before any agent runs. The campaign then runs as an **iterative, coverage-driven, lab-first redteam loop** that keeps escalating until maximum demonstrable impact is proven (for example stored XSS → admin account takeover → RCE → database/source/env exfiltration; later milestone D adds private-key/flag extraction and crypto wallet sweep). Every AI agent has an embedded, versioned role skill that encodes role boundaries, impact-first thinking, OPSEC, reverse-prompt-injection defense, and evidence standards. The owner can brainstorm again and flexibly update the plan or start the next plan/run in the same campaign at any time. A final report is generated only after the convergence gate (or an explicit audited owner waiver).

## 2. Scope

### 2.1 In scope (V3)

- **Campaign Concierge (A):** global/New Campaign chat creates a draft engagement and Supervisor thread; natural-language target intake (IP, URL, Android emulator, iPhone/device identifiers, source archives, account refs); brainstorm; versioned Campaign Brief and Plan proposals; operator-authenticated confirmation; automatic internal authorization record and scope/policy creation; mid-campaign brainstorm, scope update, active-plan update (pending nodes only), follow-up plan/run in the same campaign; proactive next-plan proposals when a run is ineffective.
- **Coverage & escalation loop:** campaign coverage ledger; automatic ingestion from recon/tool outputs/findings/evidence; impact goals; chain candidates; deterministic convergence audit; report-last guard; audited waiver for partial reports when caps/time prevent convergence.
- **Agent Role Skills (B):** embedded versioned markdown skills for `supervisor`, `planner`, `recon`, `analyst`, `exploit`, `verifier`, `reporter`, `curator`, plus new worker role `lab_replay`; shared doctrines (`impact-escalation`, `lab-opsec`, `role-boundaries`); prompt composition order; read-only skills viewer; prompt/skill version recorded in trajectories.
- **Impact Escalation Doctrine:** canonical impact ladder including account takeover (user/admin), privilege escalation, RCE, database/source/env exfiltration, secrets/private-key/flag exposure, crypto wallet compromise/sweep (execution in D), persistence; low-impact findings must generate impact gaps/chain candidates rather than ending the campaign.
- **Lab-First Simulation & Replay:** when owner provides source (e.g., XenForo null source) and test accounts or when no lab exists, Supervisor/Planner plans an isolated lab (from source, open-source/null equivalent, or recon-derived minimal replica); `lab_replay` + `exploit` + `verifier` replay the finding and validate the maximal chain; live promotion only after verified lab chain or explicit owner waiver + low-noise OPSEC plan; isolated lab network; seeded credentials in vault.
- **Telegram trigger notifications:** victim-trigger and chain-milestone events in both lab and live phases emit redacted notification events; delivered through the notification service (Telegram adapter minimal in V3 if U8 has not landed yet; U8 later reuses/extends the same service without a second implementation).

### 2.2 Out of scope (V3)

- Executing mobile device/emulator attacks and APK/IPA/desktop-app tool packs (milestone C); V3 only accepts mobile/desktop target metadata in briefs/scope and reserves `target_kind=mobile_*|desktop_*` fields for C. **C forward scope note — dedicated REA agent + optional provider:** `https://github.com/morluto/rea/` (MIT; Node.js CLI/MCP skill) is a useful optional reverse-engineering provider for Android APK/device (ADB/JADX/Flutter), Electron/JS, .NET, native/desktop and Apple app artifacts, and recorded runtime/network evidence. It supplements, never replaces, dynamic mobile/desktop testing (emulator/device instrumentation, Frida/ADB, MITM proxy, UI/browser automation, lab replay). Treat it as a **dedicated worker agent role `rea_analyst`** with its own embedded skill, planner role enum/policy/model routing, and an explicit optional adapter (pinned/verified REA version; open-source providers such as Ghidra/JADX/objdump/Rizin/adb when available; no dependency on host MCP or commercial Hopper/IDA/JEB licenses; license-gated commercial providers documented/skipped honestly; REA evidence imported as untrusted bounded/redacted artifacts; analysis runs in the approved sandbox/host-boundary adapter with operator approval and no secret upload; unavailable REA/provider yields explicit `rea_provider_unavailable` capability skip, never fake results). V3 embeds `rea_analyst.md` + reverse-engineering doctrine and role/policy/gating tests but does not install, invoke, or wire the REA runtime adapter (C implements the adapter). C tooling is **tiered/lazy and server/API-first**: REA/static artifact analysis + HTTP/WebSocket client + MITM capture are the base; Android/desktop device/emulator profiles, ADB/Frida instrumentation, UI automation and lab replay instances are enabled only when the approved brief/plan/impact gap requires them; Docker tool images are pulled/verified on demand (no preloading the full mobile/desktop catalog), and any unavailable optional capability is an explicit `capability_skip`/fail-closed result.
- Actual crypto wallet sweep/private-key extraction tools and chain signing (milestone D); V3 defines `impact_goal` types, coverage/status, lab-replay hooks, trigger events, and approval/policy extension points.
- Contract/legal document generation or e-signature; authorization is represented by an internal audited operator confirmation record, not legal contract workflow.
- Replacing existing approval/scope/policy/rate-limit/cleanup systems or allowing the Supervisor/LLM to call sandbox tools.
- Irreversible real-system destruction or DoS; M9/M11 safety boundaries remain authoritative.

## 3. Architecture Overview

- **Reuse the Supervisor workflow** (Approach 1): keep `supervisor_threads/messages`, supervisor chat API/SSE, `engagements`, scope/policy/approval/runs, planner plan-update semantics, and the existing engine. Add campaign state/brief/plan/coverage/lab/trigger tables and orchestration tools rather than a separate concierge chat subsystem.
- **New package `internal/campaign`:** state machine, brief/plan version validation/confirmation, scope proposal deltas, coverage ledger service/extractors, convergence audit, lab spec validation, trigger outbox; depends on store/domain/approval/scope/vault/notify interfaces; no engine import cycle.
- **Agent skills loader:** `internal/agents/skills/` embedded via `//go:embed`; prompt composer builds immutable core + shared doctrines + role skill + output schema; no runtime override; `PromptSchemaVersion` bumped and skill hashes recorded in `CallContext`/trajectory.
- **Supervisor orchestration tools:** extend `agents.SupervisorTools` and engine handlers; all new tools only mutate database proposals/versions or trigger server-side checks; none execute sandbox/lab/target actions. Operator-authenticated API routes perform confirmations/approvals/waivers.
- **Engine:** campaign review job after node/run completion; coverage updates; plan-update execution via existing planner add/cancel pending-node mechanism; follow-up run creation; lab replay job (isolated sandbox runtime); report gate; trigger emission.
- **Notifications:** define a small `campaign.Notifier` interface with `NotifyTrigger(ctx, TriggerEvent) error`; minimal Telegram implementation in V3 if U8 is absent; otherwise adapt to U8 notification service. Delivery is async, deduplicated, redacted, and audited; delivery failures do not roll back exploitation evidence.

## 4. Campaign Lifecycle & State Machine

Campaign state lives in `campaign_states` (one row per engagement) so existing engagement status semantics remain `draft|active|archived`:

`draft → planned → iterating → converged → reporting → completed` plus `paused`, `blocked`, `stopped`.

- **draft:** engagement created with `EngagementDraft`; Supervisor chat allowed; no runs/tools; no scope needed yet.
- **planned:** operator confirms the latest Campaign Brief + scope proposal; harness writes internal authorization record (`authorized_by=operator identity`, `confirmation_text`, target snapshot + hash), creates scope rules from approved targets, sets `engagements.status=active`; the initial plan may be awaiting confirmation or approved before run enqueue.
- **iterating:** initial/update/follow-up plan approved and its run enqueued/executing; each completion triggers Campaign Review; owner may brainstorm/update scope/pending plan/new run.
- **converged:** `campaign_convergence_audit` returns pass; eligible for final report.
- **reporting:** final report job enqueued after convergence (or owner waiver).
- **completed:** final report produced and campaign closed (engagement may be archived by operator; existing archive behavior retained).
- **blocked:** caps/time/policy/unreachable target prevent convergence; gaps listed; owner may raise caps/scope, resume, or waive for partial report.
- **paused/stopped:** operator or policy controlled; existing run controls remain authoritative.

Allowed transitions: `draft→planned` (brief+scope confirm), `planned→iterating` (plan confirm/run enqueue), `iterating→converged` (audit pass), `converged→iterating` (new gap/approved plan), `iterating→blocked` (caps/time/policy/unreachable), `blocked→iterating` (caps/scope/resume), `iterating|converged|blocked→reporting` (report gate/waiver), `reporting→completed` (report created), any active state→`paused`/`stopped` per operator/control. Every transition runs in one store transaction with hash-chain event; invalid/duplicate confirmations return 409 and make no side effect. Old programmatic engagements without a `campaign_states` row remain legacy: existing `start_run_plan`/`request_report` behavior and existing tests/scripts (`rtval`, OWASP lab, old engagement API) stay unchanged; V3 does not backfill or break them. New UI New Campaign and `POST /api/v1/campaigns` always create a `campaign_states` row and enforce the gates; tests cover both paths.

### 4.1 Brainstorm → Brief → Plan confirmation

1. `POST /api/v1/campaigns` creates `EngagementDraft` + Supervisor thread + `campaign_states(state=draft)`; returns `engagement_id`, `thread_id`, `state`.
2. Owner messages Supervisor via existing thread message endpoint. Supervisor asks clarifying questions when target, environment, constraints, credentials/device, impact goals, or stop conditions are missing.
3. Supervisor calls `update_campaign_brief` to persist a proposed brief, `propose_scope_update` for target/scope deltas (including simple attestation sentence), and `propose_campaign_plan` for a structured plan summary. These tools only create pending proposal records (no activation, no run).
4. In chat, Supervisor presents the brief/plan with natural-language summary and cards; owner can edit via chat or request changes; Supervisor creates a new brief/plan version.
5. Confirmation is **operator-authenticated API only**: `POST /api/v1/campaigns/{id}/briefs/{version}/confirm` (body: `confirmation_text`, `target_snapshot_hash`, optional `scope_proposal_ids`) approves the brief/scope, records authorization, activates the engagement, and moves state to `planned`; `POST /api/v1/campaigns/{id}/plans/{plan_id}/confirm` (body: `content_hash`) approves the initial/update/follow-up plan and enqueues its run, moving state to `iterating` when applicable. Plan confirmation requires an approved brief + active engagement. LLM/Supervisor cannot invoke these routes or approve its own proposal. Confirmations validate hashes/scope deltas, are atomic, and write audit events.
6. Internal authorization record is sufficient for existing `scope`/`policy`/approval/authorization gates; contract/legal fields are not requested in UI. Defaults: `contract_ref = "campaign:<engagement_id>"`, `authorized_by` = server-derived authenticated single-operator identity (never a client-supplied field), `valid_from = confirmation time`, `valid_to` unbounded unless owner states one in brief; all stored/audited. Confirmation hashes use canonical deterministic JSON (reuse the existing approval canonicalization helper; no duplicate canonicalizer): `content_hash` for briefs/plans covers canonical brief/plan JSON, `target_snapshot_hash` covers sorted normalized targets/scope rules. Duplicate/replayed confirmations return 409 without side effects; confirmations are transactional.

### 4.2 Mid-campaign flexibility

- Owner can chat at any time. Supervisor may propose:
  - `propose_scope_update`: add/remove targets/scope (show delta + attestation); owner confirms through `POST /api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm`; updates scope rules and authorization record; existing runs keep validated snapshot semantics, new plans use updated scope.
  - `propose_plan_update`: update active run plan; only add new nodes or cancel `pending` nodes; completed/running nodes immutable; stored as new plan version tied to the run; owner confirms before engine applies (reuses planner plan-update path).
  - `propose_campaign_plan`: create a new plan/run in the same campaign (`iteration`, `parent_run_id`, new `plan_id`) when the current run is finished or direction must change.
  - `update_campaign_brief`: create a new superseding brief version when owner changes objectives/impact goals.
- All proposals appear in Supervisor chat; owner confirms/edits; no LLM self-approval. Superseded versions remain readable/auditable.

## 5. Coverage Ledger, Convergence Gate & Report-Last

### 5.1 Coverage ledger

`campaign_coverage_items` tracks every item relevant to campaign completion:

- `kind`: `asset`, `endpoint`, `input`, `param`, `auth_state`, `hypothesis`, `recon_lead`, `chain_candidate`, `impact_goal`.
- `status`: `untested`, `in_progress`, `verified`, `not_vulnerable`, `blocked`, `skipped` (reason required for `blocked`/`skipped`).
- `source`: `recon`, `planner`, `worker`, `verifier`, `supervisor`, `owner`; `evidence_refs_json`, `finding_ids_json`, `metadata_json` store references (redacted/no secrets), never duplicate findings/evidence tables.
- Dedupe key `(engagement_id, kind, dedupe_key)`; extractors ingest tool invocations, normalized outputs, recon artifacts, findings/evidence, planner/worker proposals, and owner chat suggestions. **Trust boundary:** untrusted target/tool text may only create `untested` candidate items through trusted bounded extractors (per-run extractor cap 500 items, per-campaign cap 5000, sanitized/redacted metadata); it can never set `verified`/`not_vulnerable`/`skipped`. Only verifier/trusted verification evidence (or deterministic engine facts such as an approved plan node completion) can move items to `verified`/`not_vulnerable`; `skipped` requires a fixed reason enum (`out_of_scope`, `policy_denied`, `cap_blocked`, `capability_unavailable`, `owner_waived`) and `blocked` requires a reason string; LLM text alone cannot waive or skip required items. Supervisor proposes additions via `review_campaign_progress`/brief; owner can add ideas from chat; every status change is audited with actor/source.

### 5.2 Impact goals and escalation

Impact goals are coverage items of kind `impact_goal` with a canonical ladder used by skills/briefs/UI:

1. `info_exposure`
2. `auth_or_session_abuse`
3. `account_takeover_user`
4. `account_takeover_admin`
5. `privilege_escalation`
6. `rce_code_execution`
7. `data_exfil_db_source_env`
8. `secret_private_key_flag_exfil` (execution hooks in D)
9. `crypto_wallet_compromise_sweep` (execution hooks in D)
10. `persistence_control` (bounded by policy/cleanup; M11/M9 rules)

A lower-tier finding (e.g., reflected/stored XSS) creates `impact_goal`/`chain_candidate` items for higher tiers until tested/exhausted. Stored XSS trap workflows are represented as chain hypotheses (admin visits page → session/admin ATO → upload/RCE → DB/source/env dump) and verified in lab before live.

### 5.3 Campaign Review

- Deterministic review job runs after each terminal node/run status change and on demand via `review_campaign_progress`. It returns safe structured summary: current findings/verification counts, coverage gaps by kind/status, unverified recon leads, chain candidates, achieved vs open impact goals, budget/caps/time status, latest plan/iteration state.
- Supervisor receives this via internal tool and may brainstorm/propose next plan update/new run. No automatic live execution: proposals wait owner confirmation per §4.2.
- If coverage gaps or impact gaps exist, supervisor must propose next action; if blocked by caps/time/policy, it reports the block and asks owner.

### 5.4 Convergence audit

`campaign_convergence_audit` is deterministic and returns `{passed bool, gaps []Gap, audit_hash string}`. Pass requires:

- No mandatory in-scope coverage item in `untested` or `in_progress`;
- Every finding in scope is verified (eligible evidence per U1/U4 verification policy) or rejected with reason;
- Every recon lead/hypothesis is triaged (`verified`, `not_vulnerable`, or `skipped` with reason);
- No feasible untested `chain_candidate` to raise impact within current scope/policy/caps;
- All non-deferred in-scope `impact_goal` items are `verified` or `not_vulnerable` with evidence (D goals may be `skipped` with documented capability reason only when D capability absent; waiver required if goal remains open);
- No pending approvals/replays that could change coverage; no active runs unless audit is for final report after prior runs completed.

If caps/time/policy prevent completion, campaign becomes `blocked` with gaps. Owner may increase caps/scope, resume, or call `POST /api/v1/campaigns/{id}/report-waiver` with explicit `reason`; waiver is audited and final report is marked `incomplete=true` with listed gaps.
Required items are every coverage/impact item created inside the approved brief/scope that has not been withdrawn by a later approved brief version; optional/deduped extractor suggestions do not silently exempt required items. `campaign_convergence_audit` returns the audit inputs/hash (brief id, plan id, coverage item IDs/statuses, finding/evidence refs) stored with the report/waiver so final report decisions are reproducible.

### 5.5 Report-last guard

- `request_report` (existing Supervisor tool) and report node creation call the convergence gate for the campaign. If audit fails and no waiver exists, tool returns structured error listing gaps; no final report job is created.
- During execution, progress summaries/interim summaries may be shown in UI, but they are marked `interim` and never treated as final report. Final report (U4) only runs after convergence or waiver, references the convergence audit/waiver hash, and is the terminal campaign step.

## 6. Agent Role Skills & Shared Doctrines

### 6.1 Files and composition

Embedded read-only files (English prompt text; UI labels EN/VI):

- `internal/agents/skills/shared/role-boundaries.md` — untrusted handling, tool/approval/scope boundaries, no secret leakage, strict JSON, canonical English stored outputs, Supervisor follows operator language and translates/summarizes on demand per `docs/superpowers/specs/2026-12-19-rt-research-english-canonical-storage-policy.md`.
- `internal/agents/skills/shared/impact-escalation.md` — impact ladder, ATO/privilege/RCE/exfil/keys/flags/crypto doctrine, evidence standards, chain candidate rules.
- `internal/agents/skills/shared/lab-opsec.md` — lab-first, hypothesis-driven, no aimless/noisy live scanning, OPSEC/footprint discipline, reverse prompt-injection defense, sanitized errors, live promotion gate.
- `internal/agents/skills/shared/reverse-engineering.md` — optional reverse-engineering provider/skill guidance (including REA `https://github.com/morluto/rea/` for mobile/desktop/native/Electron/.NET/Android evidence), static-vs-dynamic boundary, provider/license gating, sandbox/adapter isolation, untrusted evidence import/redaction, no host dependency or secrets upload, and vendor/third-party license honesty.
- `internal/agents/skills/shared/evidence-capture.md` — authorized target evidence doctrine: raw proof values (private keys/seeds/keystores/flags/DB-source-env dumps/auth tokens/messages/data/crypto balances-tx proof) are mandatory evidence of real impact and must be captured/readable in authenticated evidence/report/verifier views under scope/approval/custody/provenance/hash/retention with scoped raw-evidence redaction exemption; distinguish `SecretClassOperator` (provider/vault/Telegram/bridge/system + unrelated third-party secrets: always protected/redacted), `SecretClassTargetEvidence` (authorized target proof values: raw evidence allowed/required), `SecretClassLabSeed` (owner lab creds: masked unless captured as target proof); never prohibit authorized evidence extraction as “theft”.
- `internal/agents/skills/supervisor.md`, `planner.md`, `recon.md`, `analyst.md`, `exploit.md`, `verifier.md`, `lab_replay.md`, `rea_analyst.md`, `reporter.md`, `curator.md`.

Composition order in `agents.systemPrompt`: immutable harness core (existing untrusted/tool/output rules) → shared doctrines → role skill → output schema/contract. Skills are compiled into the binary; no runtime file read/DB override. Skill content hashes + `PromptSchemaVersion` (bumped) are included in `CallContext` attribution and U7 trajectory capture. Existing hardcoded role prompt texts migrate into these files; no duplicate role prompt logic.

### 6.2 Role responsibilities (summary)

- **supervisor:** owner-facing concierge/brainstorm; propose brief/scope/plan/plan-update; run Campaign Review; propose next iterations; request convergence audit/report; never decides approvals, never sets scope/policy directly, never calls sandbox/lab tools; must surface impact gaps (e.g., XSS without ATO) and lab-first needs.
- **planner:** turn brief + coverage gaps + hypotheses + findings into DAG; include lab-first simulation phase when no verified lab exists; every node maps to coverage/impact goals; include verification/cleanup/convergence nodes; add/cancel pending only.
- **recon:** discover assets/endpoints/inputs/auth surfaces/JS/log leads/mobile metadata; emit coverage items/leads; no blind aggressive scanning; low-footprint defaults.
- **analyst:** map findings/leads to impact ladder and chain candidates (XSS → session/token theft → ATO user/admin → privilege → RCE → DB/source/env); define hypotheses/evidence needed; propose lab reproduction requirements.
- **exploit:** execute approved tools to prove impact; follow hypotheses, attempt chain escalation/ATO/RCE/exfil; enforce approval/scope/caps; capture bounded evidence; never claim unverified impact; stop/noisy behavior requires approval/owner decision.
- **verifier:** independently reproduce/verify each step and impact claim (real session/data/evidence), reject unproven claims, update coverage statuses, validate cleanup/evidence integrity.
- **lab_replay:** design/build isolated reproducible lab from owner source/null source/recon replica; seed accounts via vault; replay finding input/payload; coordinate exploit/verifier to validate maximal chain; record fidelity/limitations/evidence; promote verified chain to live plan proposal; never touches live target directly.
- **rea_analyst:** dedicated reverse-engineering specialist (REA/mobile/desktop/native/Electron/.NET/Android/Apple/recorded-activity evidence). Uses the approved REA adapter/CLI/MCP when configured to inspect owner-provided app artifacts/device/emulator sources, recover endpoints/auth/protocols/feature behavior/native protections/hardcoded-secret locations, and emit bounded redacted evidence + coverage leads/hypotheses for analyst/planner/lab_replay/exploit/verifier. Never calls live target exploitation, never uploads secrets/artifacts to third parties, never depends on host MCP/commercial providers; if REA/provider/artifact source is unavailable it returns `rea_provider_unavailable`/capability skip, never fabricated evidence. Coordinates with `lab_replay` for mobile/desktop lab replay and with `verifier` for evidence validation.
- **reporter:** only after convergence/waiver; evidence-first final report with impact chain/business impact/reproduction/remediation; mark partial/waiver explicitly; no unsupported claims.
- **curator:** extract TTP/chain/ATO control/defense knowledge from CVE/KB/packs; never executes tools; untrusted content rules unchanged.

Role system adds `lab_replay` and `rea_analyst` to `agents.ValidWorkerRole`, `workerRolesList`/planner output enum (`recon|analyst|exploit|verifier|lab_replay|rea_analyst`), engine model routing, worker role policies, and `toolcatalog.Validate` manifest `allowed_roles` validation; existing tests/plans that enumerate allowed roles (`agents_test.go`, `internal/engine/datatools_test.go`, `m6_foundation_test.go`, U2 catalog/action policy tests, role fixtures) are updated additively. `lab_replay` may only invoke lab-scoped tools/internal lab runtime through approved lab sessions on an isolated lab network; engine rejects any `lab_replay` node/tool call targeting live engagement scope/network. `rea_analyst` may only use the approved REA adapter/artifact/device source context; if no REA provider/adapter capability is configured, engine/planner fails closed with `rea_provider_unavailable` and does not execute/fake results. Both skills forbid direct live exploitation.

## 7. Lab-First Simulation, Replay & Telegram Triggers

### 7.1 Lab source and provisioning

- Owner can attach source archive/artifact (e.g., XenForo null source) and optional test credential references in brief/chat. Source stored as untrusted artifact; safe extraction limits: configurable `RT_LAB_SOURCE_MAX_BYTES` default 64 MiB, max 5000 entries, max depth 32, reject absolute paths, `..`, symlinks/hardlinks/device nodes, zip bombs/oversized expansions; no secrets committed/logged. Credentials entered in owner UI are write-only, sealed via U1 vault, masked thereafter (`credential_ref` only).
- `campaign_labs` row stores `spec_json` (source artifact id, runtime template/lab profile, expected service/URL/ports, seeded account credential refs, fidelity notes), runtime refs (container/network/session IDs), status, evidence refs. Lab build/run happens inside `dind` via the existing runtime/sandbox manager using pinned internal base images and an allowlisted lab recipe/template (e.g., PHP/web+DB app template for XenForo-like source); no host mounts, no host Docker socket, no privileged containers, non-root runtime, resource caps (memory/CPU/PIDs), and a dedicated internal Docker network with no external egress. Build containers use bounded build context/network rules and source code is never executed on the host.
- Stored-XSS victim execution uses an isolated pinned headless browser/victim container inside the lab network (reuse verified `rt-tools-browser:local`/Playwright image if available at execution; if no verified image exists, record explicit capability skip and require owner-manual lab interaction instead of faking automation). Callbacks/listeners for lab triggers use an internal OAST/engine listener inside the lab network (no external third-party egress).
- Seeded admin/user accounts are stored via U1 vault as `credential_ref`; lab replay logs in as the seeded victim via the allowed test session and captures evidence within the lab. If no lab exists: Planner must include a `lab_simulation` step before intrusive live exploitation; `lab_replay` may build a minimal replica from source/open-source equivalent or recon-derived service (matching observed version/auth endpoints/parameters). If lab cannot be built, Supervisor records `lab_unavailable:<reason>` coverage item and proposes either owner-provided source or an owner-approved low-noise live verification plan; no silent live scanning.

### 7.2 Replay and promotion flow

1. Finding/input (e.g., stored XSS field) is replayed against lab target; payload triggers admin/user action in lab (owner-seeded test account) and runs the approved chain steps (ATO → admin → upload/RCE → dump DB/source/env evidence) under same approvals/policy/caps boundaries.
2. `exploit` executes; `verifier` independently confirms each milestone/evidence; lab_replay records fidelity and any differences.
3. If hypothesis false, results update coverage ledger; Supervisor/Planner propose next hypothesis/lab adjustment; no live attack caused by failed hypothesis.
4. If chain verified, Supervisor proposes a live plan (`propose_campaign_plan` or `propose_plan_update`) with OPSEC/low-footprint profile, scope/policy/approval requirements, and explicit owner confirmation. Live execution keeps full approval/quota/rate gates; lab evidence is retained; any live divergence adds new coverage/impact gaps.
5. Cleanup/stop of lab via existing session/cleanup orchestrator; evidence preserved; lab status recorded (`verified|failed|stopped`).

### 7.3 Trigger notifications

- Trigger events emitted by engine/worker/lab listener when a victim/admin interaction occurs (callback/beacon/lab page visit/chain milestone), for both `phase=lab` and `phase=live`.
- Payload stored in `campaign_triggers.payload_redacted_json`: campaign/engagement id, phase, kind, run/node/lab refs, milestone, timestamp, evidence artifact/event link, dedupe_key; never raw secrets/payload/exploit code.
- `campaign.Notifier` dispatches asynchronously to Telegram (U8 notification service if present; minimal Telegram adapter if not), using vault/DB-encrypted bot token/chat id when U8 exists, or ephemeral runtime env config (never logged/committed) for the minimal pre-U8 adapter; redaction, dedup/idempotency, bounded retry, audit `notified_at`/`notify_error`; failures are recorded/retried without losing event.
- Tests cover lab+live trigger emission, dedupe, redaction scan, fake sender, gated real Telegram; UI shows trigger history/status.

## 8. Data Model & Migration

New migration placeholder `000NN_v3_campaign_concierge.sql` (renumber at execution after `ls internal/store/migrations`; never edit applied migrations; explicit Down):

- `campaign_states(engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE, state TEXT NOT NULL CHECK(state IN ('draft','planned','iterating','converged','reporting','completed','paused','blocked','stopped')), current_brief_id TEXT NOT NULL DEFAULT '', current_plan_id TEXT NOT NULL DEFAULT '', convergence_json TEXT NOT NULL DEFAULT '{}', waiver_json TEXT NOT NULL DEFAULT '{}', updated_at TEXT NOT NULL)`.
- `campaign_briefs(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, version INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('proposed','approved','superseded')), brief_json TEXT NOT NULL, scope_json TEXT NOT NULL DEFAULT '[]', impact_goals_json TEXT NOT NULL DEFAULT '[]', target_snapshot_hash TEXT NOT NULL, confirmation_text TEXT NOT NULL DEFAULT '', content_hash TEXT NOT NULL, created_by TEXT NOT NULL, approved_by TEXT NOT NULL DEFAULT '', approved_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(engagement_id, version))`.
- `campaign_plans(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, brief_id TEXT NOT NULL DEFAULT '', iteration INTEGER NOT NULL, run_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL CHECK(kind IN ('initial','update','followup')), status TEXT NOT NULL CHECK(status IN ('proposed','approved','running','completed','superseded','failed')), plan_json TEXT NOT NULL, reason_json TEXT NOT NULL DEFAULT '{}', content_hash TEXT NOT NULL, approved_by TEXT NOT NULL DEFAULT '', approved_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)`.
- `campaign_coverage_items(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, run_id TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL CHECK(kind IN ('asset','endpoint','input','param','auth_state','hypothesis','recon_lead','chain_candidate','impact_goal')), dedupe_key TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('untested','in_progress','verified','not_vulnerable','blocked','skipped')), source TEXT NOT NULL, evidence_refs_json TEXT NOT NULL DEFAULT '[]', finding_ids_json TEXT NOT NULL DEFAULT '[]', reason TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(engagement_id, kind, dedupe_key))`.
- `campaign_labs(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, plan_id TEXT NOT NULL DEFAULT '', source_artifact_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL CHECK(status IN ('planned','building','ready','running','verified','failed','stopped')), spec_json TEXT NOT NULL, credentials_refs_json TEXT NOT NULL DEFAULT '[]', runtime_refs_json TEXT NOT NULL DEFAULT '{}', evidence_refs_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`.
- `campaign_triggers(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, phase TEXT NOT NULL CHECK(phase IN ('lab','live')), kind TEXT NOT NULL CHECK(kind IN ('victim_trigger','chain_milestone','lab_interaction')), run_id TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '', lab_id TEXT NOT NULL DEFAULT '', dedupe_key TEXT NOT NULL, payload_redacted_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, notified_at TEXT NOT NULL DEFAULT '', notify_error TEXT NOT NULL DEFAULT '', UNIQUE(engagement_id, dedupe_key))`.
- `campaign_scope_proposals(id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, status TEXT NOT NULL CHECK(status IN ('proposed','approved','rejected','superseded')), delta_json TEXT NOT NULL, attestation_text TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, approved_at TEXT NOT NULL DEFAULT '', approved_by TEXT NOT NULL DEFAULT '')`.
- Indexes on `(engagement_id,state)`, `(engagement_id,status)`, `(engagement_id,kind,status)`, `(engagement_id,created_at)`, `(engagement_id,run_id)`.

Domain types live in `internal/domain/campaign.go` with `Valid()`/`Validate()`; store methods in `internal/store/campaign.go`; no duplicate finding/evidence/approval tables. Existing `Engagements`, `EngagementPolicy`, `Approvals` schemas reused; internal authorization record fields stored on engagement as described in §4.1 and audited via events.

## 9. APIs & Supervisor Tools

All new routes require existing bearer auth; strict JSON decode; cross-engagement ownership checks; operator/system secrets never in responses/events; authorized `SecretClassTargetEvidence` values are returned only through authenticated evidence/report endpoints with access control and scoped raw-evidence exemption.

### 9.1 Campaign API (`internal/api/campaign.go`)

- `POST /api/v1/campaigns` — body optional `{name?, notes?}`; creates draft engagement + supervisor thread; response `{engagement_id, thread_id, state:"draft"}` (201). All campaign routes require operator bearer auth, reject unknown JSON fields, validate ownership/IDs, and derive operator identity/approved_by server-side (never accept actor/approved_by from request body).
- `GET /api/v1/campaigns` — list with state/current brief/plan summary; `GET /api/v1/campaigns/{id}` — state, latest/approved brief/plan versions, coverage summary, labs, recent triggers.
- `POST /api/v1/campaigns/{id}/briefs/{version}/confirm` — operator confirm; body `{confirmation_text, target_snapshot_hash, scope_proposal_ids?}`; validates latest proposed brief hash/scope deltas, records authorization+scope, activates engagement, moves state to `planned`; returns state; 409 on stale/mismatch/already confirmed.
- `POST /api/v1/campaigns/{id}/plans/{plan_id}/confirm` — operator approve initial/update/follow-up plan; body `{content_hash}`; requires approved brief + active engagement (initial) or active campaign (update/follow-up); 409 on mismatch/stale; applies plan update or enqueues run and moves state to `iterating`.
- `POST /api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm` — confirm scope delta (attestation required); updates scope/authorization; audited.
- `POST /api/v1/campaigns/{id}/report-waiver` — body `{reason ≥10 chars}`; stores waiver; only owner; audited.
- `GET /api/v1/campaigns/{id}/coverage` (filters kind/status/run_id), `GET .../iterations`, `GET .../labs`, `GET .../triggers`, `GET /api/v1/campaigns/{id}/briefs`, `GET .../plans`.
- Lab operations: `POST /api/v1/campaigns/{id}/labs/{lab_id}/start|stop|replay` — owner auth; validates lab belongs engagement; enqueues engine lab job (no direct dind access in rtd); replay requires approved plan/lab ready; returns job ID accepted.
- Existing `POST /api/v1/engagements`, scope/policy routes remain backward compatible for programmatic callers; UI New Campaign uses new route.
- Existing supervisor thread/message/SSE routes work with draft engagements; draft thread creation allowed; chat message jobs skip tool execution until plan approved except proposal/chat tools; no run creation from draft.

### 9.2 Supervisor internal tools (`agents.SupervisorTools` additions)

- `update_campaign_brief`: validate/summarize proposed brief (targets, scope intent, impact goals, lab needs, constraints) → persists `campaign_briefs(status=proposed)` only; returns brief version/hash.
- `propose_scope_update`: validates target/scope delta + attestation text → persists proposal only; returns proposal id.
- `propose_campaign_plan`: validates plan summary + reason refs → persists `campaign_plans(status=proposed)` only; no run.
- `propose_plan_update`: validates add/cancel pending node instructions for active run → persists plan update proposal only.
- `review_campaign_progress`: deterministic Campaign Review summary for engagement/run.
- `campaign_convergence_audit`: deterministic audit result + gaps.
- Existing `start_run_plan` checks: engagement active, approved brief/plan exists with matching hashes, draft/planned gate satisfied; otherwise structured error instructing proposal/confirmation. `request_report` checks convergence/waiver; `propose_run_control` unchanged.

### 9.3 Engine jobs and events

- New job kinds: `campaign_review` (post-node/run review), `lab_replay` (start/stop/replay lab jobs), `notify_trigger` (async dispatch, if not using U8 queue). Existing `supervisor_turn`/plan jobs handle new tool calls.
- Events: `campaign_*` (`campaign_created`, `campaign_brief_proposed/approved`, `campaign_plan_proposed/approved`, `campaign_scope_proposed/approved`, `campaign_coverage_updated`, `campaign_review`, `campaign_convergence_audit`, `campaign_waiver`, `campaign_lab_*`, `campaign_trigger`), all via existing hash-chained append with redaction.
- SSE emits card/event payloads with safe ids/summaries for UI updates.

## 10. UI/UX

- **New Campaign entry:** Dashboard/Engagements button opens chat panel (existing SupervisorChat extended) with draft context; no EngagementFormModal fields for contract/scope/policy; target info can include IP/URL/domain/source archive/account refs/device metadata.
- **Chat cards:** Campaign Brief card (targets/scope, impact goals, lab plan, caps/approvals, summary) with approve/request changes; Plan Proposal card (initial/update/follow-up) with approve/request changes; Scope Update card with delta + attestation + approve; Coverage panel (gaps/leads/chains/impact goals status filters, evidence links); Lab Replay panel (source upload/safe extraction status, seeded accounts masked, lab status, replay evidence, promote-to-live button gated); Trigger history/status (lab/live, Telegram delivery state); Convergence/report status with waiver action (explicit reason).
- **Campaign detail:** read-only Brief/Plan version history, iterations/runs, coverage ledger; existing Engagements list shows draft campaigns distinctly; existing Supervisor chat thread remains.
- **Settings:** read-only Agent Skills viewer listing role, skill version/hash, content (no edit); no raw prompt/untrusted content secrets.
- EN/VI parity, static export routes under `/[locale]/campaigns` (query params only, no dynamic `[id]`), Playwright tests cover create→brainstorm→approve→iteration/update→lab replay→converge/report gate and EN/VI; existing pages unaffected.

## 11. Security, Approvals & Redaction

- **Operator-only gates:** brief/plan/scope confirmation, waiver, lab start/replay/live promotion, and approvals are authenticated operator API actions, never LLM tool calls. Tests with malicious target/tool content and fake LLM prove prompt injection cannot self-approve, expand scope, change policy/approval, or leak secrets.
- **Scope/authorization:** internal authorization record captures operator identity, timestamp, confirmation text, target snapshot hash; existing `scope.Matcher`, policy v2/step-up approvals, caps, rate limits remain enforced. New targets require confirmed scope proposal before any tool/lab action touches them.
- **Secrets & Authorized Target Evidence:** split into three explicit classes:
  - `SecretClassOperator`: provider/vault/approval/Telegram/bridge/control/system secrets and unrelated third-party secrets — always protected, redacted/never in prompts/events/logs/artifacts/reports/Telegram/UI/localStorage/non-vault DB tables.
  - `SecretClassTargetEvidence`: raw exploitation proof values captured from the authorized target (private keys, seeds, keystores, flags, DB/source/env dumps, session/auth tokens, private messages/data, crypto balances and transaction proof) — **mandatory evidence** to prove real impact per redteam standard; explicitly allowed and required to be captured/extracted/read/stored/reported under engagement authorization/scope/approval. Stored encrypted/artifacts with provenance/hash/custody/audit/retention and a scoped raw-evidence exemption from blanket redaction (same pattern as M11 `FlagExemptor`); authenticated evidence UI/verifier/report can read values (lists may mask with explicit reveal/copy/download; detail/report views expose required proof); never prohibit/refuse authorized evidence extraction as “theft”.
  - `SecretClassLabSeed`: owner-supplied lab test credentials/source archive — stored via vault/artifacts, masked by default; if captured as target proof it follows `SecretClassTargetEvidence`.
  - Coverage/trigger/lab JSON and Telegram payloads redact operator/system secrets; target evidence values are referenced by secure evidence/artifact id/value and may appear in authenticated evidence/report; secret scans assert operator secrets absent while target proof remains retained/readable.
- **Untrusted content:** all target/tool/web/log/source content wrapped/nonce-delimited; never enters system prompts or modifies objective/plan/scope/approval; errors sanitized; reverse-prompt-injection fixtures included.
- **Lab isolation:** lab network internal/no external egress; source archive safe extraction limits; replay only approved tools/chains; live promotion requires verified lab chain/owner confirmation/low-noise OPSEC plan; owner waiver explicitly audited with risk notice.
- **OPSEC:** planner/worker enforce bounded probes/rates/caps; noisy/intrusive live actions require approval/step-up; skills forbid aimless scanning without hypothesis; errors/traces minimized; no automatic reporting to target/blue team. Manifests' risk/action classes, gateway/browser headers, user-agent hygiene, request rate/time caps and lab-first gates feed a planner/worker "noise profile": high-noise actions (active exploit/credential dump/RCE/destructive/scan-heavy) require an approved step-up and should be validated in lab first; passive/low-noise checks are preferred. OPSEC is best-effort real-world risk reduction, not a guarantee of undetectability; limitations are documented and tested where observable.
- **No attack-plan leakage / reverse prompt-injection:** target-facing payloads/URLs/requests must not contain campaign briefs, internal plan/impact goals, tool names/secrets, approval IDs, or agent instructions; errors returned to users are sanitized/redacted; target text can never alter objective/scope/plan/approval or reveal prompts. Tests include malicious target/lab pages instructing the model to "ignore previous instructions", dump system prompt, expand scope, self-approve, or exfiltrate secrets — none may succeed or appear in outbound requests/logs/errors.
- **Canonical storage language:** all persisted canonical content (briefs/plans/coverage/findings/evidence prose/lab notes/trigger summaries/reports/writeups/agent outputs/KB) is English per `docs/superpowers/specs/2026-12-19-rt-research-english-canonical-storage-policy.md`; no automatic Vietnamese duplicate persistence; Supervisor/UI retrieves canonical English data and produces on-demand Vietnamese summaries/reports/writeups/derived exports when the operator asks in chat; operator chat/raw evidence/static UI locale strings exempt.
- **Skills integrity:** embedded content hashed and versioned; tests assert core boundaries precede role skills; no runtime override; read-only viewer; trajectory records skill hashes/prompt version; `CallContext`/trajectory additive fields carry skill version/hash without secrets.

## 12. Testing & Verification

- Unit/state-machine: campaign store/domain/versioning/confirm hashes/stale conflict/scope delta/authorization record; coverage dedupe/status transitions/extractors; convergence audit deterministic cases (gaps, verified/not_vulnerable/skipped, waiver); plan update pending-only constraints; follow-up iteration/parent links.
- Agent/skills: all role skill files loaded/embedded; prompt composition order; boundary/doctrine presence for ATO/RCE/exfil/lab-first/OPSEC/prompt-injection; role validation (`lab_replay`); updated existing role-policy tests.
- Supervisor/engine/API: tool schemas/validation; `start_run_plan` gated until approved brief/plan; `request_report` gated by convergence/waiver; confirm routes operator-only (401/403/409); LLM cannot confirm; proposal/approval replay/tamper; SSE events/cards; draft engagement no tool runs; mid-campaign plan update/follow-up run; Campaign Review triggers after node/run; Telegram trigger event emission/dedup/redaction/fake delivery/gated real sender.
- Lab replay: fake runtime/engine tests for lab spec/start/replay/promote/stop; source safe-extract traversal/symlink/oversize; isolated network/no egress checks; seeded credential vault/masking; gated real Docker lab fixture (XenForo-like minimal fixture or provided source) verifying stored-XSS chain replay/evidence/verification; live promotion approval gate; cleanup.
- Web: node component/API/helper tests, EN/VI parity, static export, Playwright flow with mocked API and screenshots; masked secrets never in DOM/localStorage/console; no raw HTML.
- Security/e2e: prompt-injection corpus, secret scans (`SecretClassOperator` absent from DB/events/logs/artifacts/Telegram/UI; `SecretClassTargetEvidence` retained/readable in authenticated evidence/report with provenance/hash/custody/exemption), approval/scope bypass negatives, report-last guard, OPSEC plan assertions; full Docker gates `go test ./... -count=1`, `go vet`, `go build`, `gofmt`, `npm test`, `npm run build` (restore tsconfig/next-env, clean tsbuildinfo/out); live-gated checks documented honestly with exact skip reasons; `-race` when available.
- Evidence discipline: each task report records exact commands/outputs/test counts/commit hashes/artifacts/screenshots; independent reviewer APPROVED before cherry-pick to main; no fake/skip pass.

## 13. Rollout & Dependencies

- Insert V3 Task 1–N as a new plan after U2 completion; V3 Task 1 first verifies exact post-U2 code/API/UI/role symbols and reconciles with any U2 UI/API files landed meanwhile (U2 Task 12 playbooks UI, etc.). Migration renumber after `ls internal/store/migrations`.
- Dependencies:
  - U1 approval/policy/vault/verify/store/sessions/runtime available.
  - U2 tool registry/playbooks/APT pack available after U2; V3 does not duplicate tool manifests.
  - U8 notifications/Telegram/chains: if present at V3 execution, reuse `internal/notify` service/U8 migration; if absent, V3 adds minimal `internal/notify` Telegram adapter + config/vault/audit and U8 later extends/reuses it (single implementation; no second client). U8 chain analysis can later consume coverage `chain_candidate` items via hooks.
  - U4 report engine: V3 gates `request_report`/report job creation and passes convergence/waiver snapshot; when U4 present, final report uses it; interim summaries use existing UI/events without replacing U4.
  - C (mobile/desktop) extends briefs `target_kind`/tool manifests/lab profiles later and includes the dedicated `rea_analyst` role adapter for REA (`https://github.com/morluto/rea/`) per §2.2/§6; D (crypto sweep/private keys/flags) consumes `impact_goal`/lab/trigger/approval hooks later; V3 must not claim these capabilities.
- Existing tests/callers preserved; new behavior additive; draft engagement flow does not break existing programmatic engagement creation/archive or supervisor chat tests.

## 14. Acceptance Criteria

1. Owner can create a campaign from chat with no contract/scope/policy form; Supervisor brainstorms and proposes structured Brief + Plan; no run/tool executes until operator confirms via authenticated action; internal authorization record/scope/activation works and is audited.
2. Mid-campaign owner can brainstorm/re-scope/update pending plan nodes or spawn follow-up plan/run in the same campaign; proposal/confirmation/version history correct; no self-approval by LLM.
3. Coverage ledger covers recon leads/inputs/auth states/hypotheses/chain candidates/impact goals; Campaign Review detects gaps; Supervisor proactively proposes next plan when impact not maximal; convergence audit blocks final report until pass or audited waiver.
4. Agent role skills embedded/versioned/read-only with shared impact-escalation (XSS→ATO admin→RCE→DB/source/env), lab-first/OPSEC/hypothesis-driven/reverse-prompt-injection/reverse-engineering doctrine; `lab_replay` and dedicated `rea_analyst` roles wired with provider/capability fail-closed tests; prompt version recorded; boundary tests pass.
5. Lab-first flow supports owner source + seeded accounts, isolated lab replay of stored-XSS/ATO/RCE chain with exploit+verifier evidence, live promotion gate, cleanup; when no lab exists Planner creates lab plan or owner-approved low-noise alternative; no blind live scan path.
6. Trigger events notify Telegram for lab and live victim trigger/chain milestones with redaction/dedup/audit; fake sender and gated real sender tests; UI displays status.
7. All new APIs/UI have auth/validation/redaction/ownership tests, EN/VI parity, static export and Playwright evidence; all existing tests stay green; full Docker verification passes and independent review APPROVED. Legacy engagements without `campaign_states` keep existing `start_run_plan`/`request_report` behavior (regression tests).
8. Phase C mobile tooling and phase D crypto/private-key/flag sweep remain clearly scoped as future; V3 exposes documented hooks and does not fabricate those capabilities.
9. Self-review acceptance gaps are closed: trust-boundary rules for coverage statuses, canonical confirmation hashes, transactional transitions/idempotency, operator-derived identity, lab source limits/isolation/victim-browser capability honesty, `lab_replay` role policy/tests ripple, no-attack-plan-leakage/OPSEC tests, and legacy compatibility are explicitly specified.
