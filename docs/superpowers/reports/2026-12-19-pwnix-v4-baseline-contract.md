# Pwnix V4 Task 1 — Baseline Contract and Reconciliation Matrix

- Date: 2026-12-20 (report path/date anchor from the V4 plan: 2026-12-19)
- Worktree/branch: `/Volumes/Code/Opensource/rt-research-wt-v4-t1` on `task/v4-t1`
- Base: `main@16909f7` (`chore: update goal prompt for merged work; drop tracked tsbuildinfo`)
- Scope: V4 Task 1 only (`internal/v4contract/{contract.go,contract_test.go}` and this report)
- Verdict: **PASS** — the V3 backend contract consumed by V4 is present on `main@16909f7`; `CheckV3` returns nil against a real migrated temp SQLite store; pin contract is exact and fail-closed. V3 Tasks 9–13 (campaign API routes/UI/Playwright/docs and `campaign_review` job) are still absent on `main` and are recorded below as reconciliation gaps, not invented.

## 1. Baseline snapshot

| Field | Recorded actual value | Notes |
|---|---|---|
| `LatestMigration` | `00024_engagement_test_type.sql` | Max applied migration in `internal/store/migrations` at execution |
| `V4Migration` | `00025_v4_mobile_desktop.sql` | Next free number; assigned to V4 Task 2, not created in Task 1 |
| `Tables` | `campaign_states`, `campaign_briefs`, `campaign_plans`, `campaign_coverage_items`, `campaign_labs`, `campaign_triggers` | Verified through `sqlite_master` (`type='table'`) on a goose-migrated temp DB |
| `Roles` | `recon`, `analyst`, `exploit`, `verifier`, `lab_replay`, `rea_analyst` | Verified through `agents.ValidWorkerRole` |
| `Skills` | `core`, `shared/role-boundaries`, `shared/impact-escalation`, `shared/lab-opsec`, `shared/reverse-engineering`, `shared/evidence-capture`, `rea_analyst` | Verified through `agents.EmbeddedSkills`, `agents.RoleSkill`, `agents.ComposeSystemPrompt` |
| `Routes` | Existing `/api/v1/...` route anchors consumed by V4 (see §4) | Actual route anchors only; planned V3 `/api/v1/campaigns/...` routes are absent |
| REA pin | `rea-agents@7.1.0` | Task 3 owns verified npm integrity/image build digest |
| Node pin | `24.22.1` | Exact; `latest`/empty/mismatch rejected |
| Image pin | `pwnix-tools-rea:local` | Image not built in Task 1; digest verification deferred to Task 3 |

`CurrentBaseline()` returns fresh slice copies of these values so callers cannot mutate the contract.

## 2. Contract gate implementation

`internal/v4contract/contract.go`:

- `Baseline{LatestMigration, V4Migration, Tables, Roles, Skills, Routes}` and `CurrentBaseline() Baseline`.
- `Pins{REAVersion, NodeVersion, ImageRef}` and `ValidatePins(Pins) error`.
- `CheckV3(ctx context.Context, st *store.Store) error`.
- Local error type `Error{Code, Symbol, Detail}` plus `Code(err error) string` and stable constants:
  - `v3_contract_missing`
  - `rea_version_unverified`
  - `rea_node_unsupported`
- `CheckV3` checks, in order:
  1. Every `Baseline.Tables` entry exists in `sqlite_master`; missing table returns exactly `v3_contract_missing: <table>`.
  2. Every `Baseline.Roles` entry passes `agents.ValidWorkerRole`; `agents.RoleREAAnalyst` must equal `rea_analyst`.
  3. `agents.RoleSkill("rea_analyst")` loads, `agents.EmbeddedSkills` exposes each shared doctrine and the role skill, and `agents.ComposeSystemPrompt("rea_analyst", core, schema)` places the immutable core first, shared doctrines in order, the role skill next and schema last.
  4. V3 symbols/methods exist for campaign service/official planning, coverage/review/convergence, lab spec/replay, trigger notifier, specialist role constants, supervisor campaign tools and store campaign persistence methods (verified via function values/reflect method checks). Missing symbol returns `v3_contract_missing: <symbol>`.
  5. `Baseline.Routes` entries are non-empty unique `/api/v1/` conventions.
- `ValidatePins`:
  - REA must be exactly `7.1.0`; empty/`latest`/mismatch returns `rea_version_unverified`.
  - Node must be exactly `24.22.1`; empty/`latest`/mismatch returns `rea_node_unsupported`.
  - ImageRef must be exactly `pwnix-tools-rea:local`; empty/`latest` tag/mismatch returns `rea_version_unverified`.
- No `internal/platform` files were created in Task 1. Task 2 owns the canonical platform code set; `v4contract.Code`/`v4contract.Error` is the Task 1-local `platform.Code` equivalent used by the plan test adaptation (§8).

## 3. Migration mapping

Migrations present on `main@16909f7` (24 contiguous files, verified by `store.Open`/goose):

| Migration | Owner / purpose | Notes |
|---|---|---|
| `00001_init.sql` – `00008_m7_cloud_phase3.sql` | Base harness, M2–M7 schema | Applied; not modified |
| `00009_v2_topology.sql` – `00017_v2_playbooks.sql` | V2 U1/U2/U7/U8 schema (topology, vault, trajectory/knowledge, sessions, policy/approvals, findings, attack/cleanup, locks, playbooks) | Applied; not modified |
| `00018_cve_knowledge_distiller.sql` | D1 CVE distiller | Applied; predecessor required by 00019 |
| `00019_global_assistant.sql` | GA global assistant | Applied; hard predecessor check `19 requires 18` |
| `00020_v3_campaign_concierge.sql` | V3 Task 1 | Creates `campaign_states`, `campaign_briefs`, `campaign_plans`, `campaign_coverage_items`, `campaign_labs`, `campaign_triggers`, `campaign_scope_proposals` plus indexes/checks |
| `00021_cve_auto_verify.sql` | D1b Task 1 | Creates `cve_auto_verify_settings`, `cve_auto_evidence`, `cve_research_runs`, `cve_verifications`, `cve_auto_states`; additive provenance updates |
| `00022_trajectory_chat_sources.sql` | Chat training capture | Rebuilds `trajectories`, `trajectory_steps`, `trajectory_rewards` to support supervisor/assistant/run sources |
| `00023_chat_feedback.sql` | Chat feedback | Creates `chat_feedback` |
| `00024_engagement_test_type.sql` | Simple campaign form | Adds `engagements.test_type` (`blackbox` default) and `source_ref` |
| **`00025_v4_mobile_desktop.sql`** | **V4 Task 2 (next free)** | **Not created in Task 1**; renumber at execution if upstream adds newer migrations; never edit applied migrations |

Migration guard facts (`internal/store/migrations_guard.go`): `store.Open` validates a contiguous `NNNNN_name.sql` sequence before goose Up, fails closed on gaps/duplicates, and requires migration 00019 to have predecessor 00018 recorded.

## 4. V3 reconciliation matrix — actual symbols/APIs on `main@16909f7`

| Area | Plan/spec reference | Actual on `main@16909f7` | V4 consumption / note |
|---|---|---|---|
| Campaign tables | `campaign_*` tables from V3 | `00020_v3_campaign_concierge.sql`: 6 required tables + `campaign_scope_proposals`; all FKs cascade to `engagements` | V4 extends coverage/goals/lab spec; never duplicates tables |
| Campaign domain | Briefs/plans/coverage/labs/triggers | `internal/domain/campaign.go`: `CampaignState`, `CampaignBrief`, `CampaignPlan`, `CampaignCoverageItem`, `CampaignLab`, `CampaignTrigger`, `CampaignScopeProposal`; enums with `Valid()` and campaign state machine `CampaignStatus.CanTransitionTo` | Use actual domain types |
| Coverage status enum | V4 spec §10 text says `untested|tested|vulnerable|not_vulnerable|blocked|skipped` | Actual V3 `domain.CoverageStatus`: `untested`, `in_progress`, `verified`, `not_vulnerable`, `blocked`, `skipped`; skipped requires fixed `CoverageSkipReason` (`out_of_scope`, `policy_denied`, `cap_blocked`, `capability_unavailable`, `owner_waived`) | V4 Task 12 must map platform goal coverage to these actual V3 statuses/skip reasons; do not invent parallel enum |
| Impact ladder | V3 ten canonical impact goals | `campaign.ImpactGoalLadder()` / `ValidImpactGoal`: `info_exposure`, `auth_or_session_abuse`, `account_takeover_user`, `account_takeover_admin`, `privilege_escalation`, `rce_code_execution`, `data_exfil_db_source_env`, `secret_private_key_flag_exfil`, `crypto_wallet_compromise_sweep`, `persistence_control` | V4 adds nine platform goal IDs/anchors without renumbering V3 ladder; `business_impact` anchor is not currently in V3 ladder (Task 12 handles flagged business goals) |
| Canonical hashing | Campaign brief/plan hashes | `campaign.CanonicalCampaignHash`, `CampaignHashDomainSeparator = "rt-campaign-v1\x00"` (intentional kept internal id), `BriefContentHash`, `PlanContentHash`, `TargetSnapshotHash` | Reuse canonical hash helpers; do not change domain separator |
| Campaign service | V3 confirmations/plans | `campaign.Service`: `CreateDraft`, `ProposeBrief`, `ConfirmBrief`, `ProposeScopeUpdate`, `ConfirmScopeProposal`, `ProposePlan`, `ConfirmPlan`, `WaiveReport`, `HasCampaignState`; `PlanExecutor`, `ErrPlanExecutorUnavailable` | V4 consumes; no second campaign service |
| Coverage/review | V3 coverage ledger/review/convergence | `campaign.CoverageService`: `AddCandidate`, `UpdateStatus`, `ExtractFromToolInvocation`, `Review`, `ConvergenceAudit`; types `CoverageCandidate`, `CampaignReview`, `ConvergenceAudit`, `ConvergenceGap`; convergence audit event `campaign_convergence_audit` | V4 Task 12 extends these additively |
| Lab spec | V3 `lab_replay` lab spec | `campaign.LabSpec`, `SeedAccount`, `ParseLabSpec`, `ValidateLabSpec`, `MarshalLabSpec`, `ValidLabKind`; kinds `source_build`, `replica_service`, `owner_manual`; `LabSourceRoot="/work/src"`; source limits 64 MiB default/1 GiB max/5000 entries/depth 32; `ExtractLabSourceArchive` | V4 Task 13 adds platform lab kinds (mobile/desktop/iap/xenforo) to existing lab path; no second runner |
| Lab replay job/engine | V4 plan Task 13 refers to `CampaignLabReplayPayload` | Actual payload type is `engine.LabReplayPayload{EngagementID, LabID, PlanID, Action}`; `engine.JobKindCampaignLabReplay = "campaign_lab_replay"`; dispatch in `internal/engine/jobs.go`; `Engine.EnqueueCampaignLab`, `Engine.ExecuteLabReplay`, `LabService`, `LabInteractionSource`, `LabVictimBrowserProvider`, `LabNetworkProvider`, `LabSourceUploader`; lab events `campaign_lab_starting|ready|replay_started|verified|stopped|failed|cleanup|source_staged|capability_skip` | **Reconciled name:** Task 13 must extend `engine.LabReplayPayload` (not `CampaignLabReplayPayload`) with `LabKind`/`PlatformSpecJSON`; dispatch is in `internal/engine/jobs.go`, not `worker.go` |
| Trigger/notify | V3 trigger notifications + V4 Telegram summary | `campaign.Notifier` interface; `campaign.NotifyService{Store, Redactor, Sender, Now, MaxAttempts}` implements it with `NotifyTrigger`, `Enqueue`, `DispatchPending`; `Sender`; `RenderTriggerMessage`; events `campaign_trigger_notified`, `campaign_trigger_notify_failed`; `domain.TriggerPhase` (`lab|live`), `TriggerKind` (`victim_trigger|chain_milestone|lab_interaction`); engine `Notifier campaign.Notifier` field and lab-to-trigger helpers in `internal/engine/campaign_triggers.go` | **Reconciled name:** there is no `internal/campaign/trigger` package; triggers live in `internal/domain/campaign.go`, `internal/campaign/notify.go`, `internal/engine/campaign_triggers.go`. `internal/notify` is the minimal Telegram sender (`TelegramSender`, `NewTelegramSenderFromEnv`, `TelegramConfig`); no second notifier. V4 platform lab trigger events must fit existing trigger enums or be added additively in Task 13 |
| Role enum | V3 introduced `lab_replay` + `rea_analyst` | `agents.RoleRecon="recon"`, `RoleAnalyst="analyst"`, `RoleExploit="exploit"`, `RoleVerifier="verifier"`, `RoleLabReplay="lab_replay"`, `RoleREAAnalyst="rea_analyst"`; `ValidWorkerRole` accepts exactly those six; `workerRolesList()` = `recon|analyst|exploit|verifier|lab_replay|rea_analyst` | Verified by contract test; V4 never redefines roles |
| Skill loader | Immutable core + shared doctrines + role skill | `agents.RoleSkill(role) (Skill, error)`, `agents.EmbeddedSkills() map[string]Skill` (deep copy), `agents.ComposeSystemPrompt(role, core, outputSchema) (string, Skill, error)`, `PromptSchemaVersion = "v3-campaign-concierge-1-"+allSkillsHash()[:12]`; allowlist has 10 roles including `rea_analyst`; embedded files include `rea_analyst.md`, `lab_replay.md`, `shared/{role-boundaries,impact-escalation,lab-opsec,reverse-engineering,evidence-capture}.md` | V4 Task 6 extends `rea_analyst.md` doctrine only; no second skill loader |
| Worker prompt/role gate | `rea_analyst` routing and fail-closed | `internal/agents/worker.go` `workerSystemPrompt` composes embedded skill for `RoleLabReplay`/`RoleREAAnalyst`; `internal/engine/specialist_roles.go` `AgentRoleAllowedForNode` returns `lab_context_required` for lab_replay and `rea_provider_unavailable` for rea_analyst when context absent; `WorkerRoleContextProvider` interface | V4 Task 3 supplies REA provider context; role remains fail-closed |
| Supervisor campaign tools | V3 proposal-only campaign tools | `agents.ToolUpdateCampaignBrief`, `ToolProposeScopeUpdate`, `ToolProposeCampaignPlan`, `ToolProposePlanUpdate`, `ToolReviewCampaignProgress`, `ToolCampaignConvergenceAudit`; `SupervisorToolSpecs()` | V4 adds proposal-only platform tools additively |
| Engine jobs | V4 Task 13 reuses V3 replay job | `JobKindCampaignLabReplay` exists and dispatches to `ExecuteLabReplay`; **no `campaign_review` job** (`internal/engine/campaign_review.go` absent; V3 Task 9 not merged) | Task 13 reuses lab replay job; V4 must not assume `campaign_review` |
| V3 API routes | V3 plan Task 10: `/api/v1/campaigns...`, `/api/v1/agents/skills` | **Absent** on `main@16909f7` (no `internal/api/campaign.go`; grep finds no `/api/v1/campaigns` or `/api/v1/agents/skills` registration) | V4 Task 14 must register its own spec §13.1 routes additively and cannot rely on V3 lab action routes existing; coordinate V3 Task 10 or add minimal additive route support without changing behavior contracts (see §7) |
| V3 web UI | V3 plan Task 11 campaign UI | **Absent**; no campaign pages/components on main | V4 Task 15 adds `/settings/platforms` and additive campaign panels |
| V3 tests/docs | V3 plan Tasks 12/13 | **Absent** on main (merged-verified Tasks 1–8 only per roadmap) | V4 Task 16 records reconciliation status truthfully |

## 5. Route and settings-tab inventory (actual on `main@16909f7`)

### 5.1 API conventions (`internal/api/server.go`, chi router)

Authenticated routes are behind `deps.Auth.Middleware` under `/api/v1`. Existing route groups:

- Public/auth: `GET /api/v1/health`, `POST /api/v1/auth/bootstrap`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`.
- Core resources: `/api/v1/providers`, `/api/v1/stats/{usage,overview}`, `/api/v1/engagements` (scope-rules, playbook-runs, attack-steps, policy, policy/campaign, topology, assets, segments, credentials, cloud, lab, threads, runs, cve-watch/run, report, report/export), `/api/v1/supervisor/threads`, `/api/v1/assistant`, `/api/v1/runs`, `/api/v1/playbooks`, `GET /api/v1/reports`.
- Settings groups: `/api/v1/settings/rate-limits`, `/api/v1/settings/cloud`, `/api/v1/settings/lab`, `/api/v1/settings/cve-research`, `/api/v1/settings/training-capture`, `/api/v1/settings/oast`, `/api/v1/settings/cve-knowledge-distiller`, `/api/v1/settings/cve-auto-verify`.
- CVE/distiller/curator/KB: `/api/v1/cve-auto-verify`, `/api/v1/cve-distill`, `/api/v1/curator`, `/api/v1/kb`.
- Security/evidence-adjacent: `/api/v1/approvals`, `POST /api/v1/credentials/{id}/revoke`, `/api/v1/loot`, `/api/v1/sessions`, `/api/v1/findings` (`/{id}/evidence`), `GET /api/v1/tools`, `/api/v1/logs/*`, `/api/v1/artifacts` (`/{id}`, `/{id}/content`).

`Baseline.Routes` records the existing route anchors V4 consumes:

- `/api/v1/engagements/{id}/policy/campaign`
- `/api/v1/engagements/{id}/lab/services`
- `/api/v1/engagements/{id}/lab/services/{serviceID}/actions`
- `/api/v1/approvals`
- `/api/v1/artifacts/{id}`
- `/api/v1/artifacts/{id}/content`
- `/api/v1/findings/{id}/evidence`
- `/api/v1/settings/lab`
- `/api/v1/settings/rate-limits`
- `/api/v1/settings/oast`

(Existing stop route `POST /api/v1/engagements/{id}/lab/services/{serviceID}/stop` also exists; it is U1 lab-services stop, not V3 campaign lab replay.)

Not present yet (V4 Task 14 will add per spec §13.1): `/api/v1/settings/rea`, `/api/v1/settings/capabilities`, `/api/v1/settings/tool-profiles`, `/api/v1/app-artifacts`, `/api/v1/campaigns/{id}/app-targets|devices|app-authorizations|rea-analyses|labs|mitm-sessions|evidence|impact-proofs`, `/api/v1/rea-analyses/{id}`, `/api/v1/mitm-sessions/{id}/stop`, `/api/v1/iap/*`, `/api/v1/evidence/*`.

### 5.2 Settings UI tabs (`web/app/[locale]/settings/layout.tsx`)

Actual `TABS` order and labels:

| Order | Href | Message key (EN label) |
|---|---|---|
| 1 | `/settings/general` | `tabGeneral` — General |
| 2 | `/settings/rate-limits` | `tabRateLimits` — Rate limits |
| 3 | `/settings/cve-research` | `tabCveResearch` — CVE Research |
| 4 | `/settings/tools` | `tabTools` — Tools |
| 5 | `/settings/cloud` | `tabCloud` — Cloud |
| 6 | `/settings/lab` | `tabLab` — Lab |

Existing page directories: `general`, `rate-limits`, `cve-research`, `tools`, `cloud`, `lab`. No `/settings/platforms` yet (V4 Task 15 adds it and must keep EN/VI key parity; `web/messages/{en,vi}.json` currently have the six tab keys).

## 6. M10 / M11 consumption points recorded by Task 1 gate

Per V4 spec §17 and master roadmap M10/M11 sections:

- **M10 Mobile workstream reconciliation (M10 Task 1 gate):**
  - Must consume V4 tables: `platform_targets`, `mobile_devices`, `mobile_app_authorizations`, `capability_registry`, `tool_profiles` (created by V4 Task 2 migration `00025`), not recreate them.
  - Must consume V4 packages/artifacts: `internal/mobiletools`, `internal/reaadapter`, `internal/sandbox/mobiletools.go`, tool manifests `apk_static`, `ipa_static`, `adb_action`, `frida_action`, `objection_action`, and V4 lazy images/profiles.
  - M10 adds only assigned-target mode semantics, ATT&CK mappings, assigned-device authorization extensions and M10-specific policies; any `internal/mobile` authorization/path helpers must be thin extensions calling V4 target/device tables.
  - **M10 lab rule:** V4 platform labs are campaign-scoped lab fixtures (`campaign_labs` + platform spec JSON), not `platform_targets` and not M10 lab target modes.
  - If a V4 artifact is absent at M10 Task 1, M10 stops rather than duplicating it.
- **M11 reconciliation:**
  - Tor/partner honeypot egress is unchanged.
  - `FlagExemptor` becomes a consumer of V4 `EvidenceExemptor` and `SecretClassTargetEvidence`; raw flag capture uses the V4 encrypted evidence store/custody/audit (`target_evidence`, `evidence_access_log`, plus `impact_proofs` where applicable).
  - V4 adds no Tor or second flag store. If M11 lands first, M11 Task 1 adapts to V4; if V4 lands first, M11 wires the interface.
- **Other consumers (recorded for downstream tasks):**
  - V3: V4 extends `campaign_*` coverage/goals/lab spec/triggers only; V3 `lab_replay` job gains `lab_kind` dispatch; V3 notify service handles V4 events summary-only. No second campaign/coverage/lab/notifier/create skill system.
  - V5: consumes `target_evidence`, `impact_proofs`, `SecretClassTargetEvidence`, `EvidenceExemptor`; V4 never claims crypto sweep/transfer.
  - U4: consumes `EvidenceAppendixSource`/`EvidenceExemptor`; V4 uses a fake report integration test until U4 lands.
  - U8: reuses V3 notification delivery; V4 adds event kinds only.
- **Task 16 verification hook:** `TestV4M10M11Reconciliation` must prove no duplicate V4/M10/M11 tables/manifests/stores and assert these consumption contracts once Tasks 2–15 land.

## 7. Deviations, adaptations and reconciliation findings

1. **Task 1 compile adaptation — `platform.Code`:** The plan snippet called `platform.Code(...)` from `internal/platform`, which V4 Task 2 creates. Task 1 compiles independently by defining local `v4contract.Error`/`v4contract.Code` and asserting `v4contract.Code(err) == "rea_version_unverified"`. No `internal/platform` production files were preempted. Task 2 can consume/alias these codes; the plan snippet remains behaviorally equivalent.
2. **Store test helper:** `newTestStore` in `internal/store/providers_test.go` is unexported to package `store`, so `internal/v4contract/contract_test.go` defines a local `newTestStore` that calls the same real `store.Open` + goose migration path on `t.TempDir()/rt.db`. No mocks or fake DB are used.
3. **V3 Tasks 9–13 absent on main:** V3 Tasks 1–8 are merged (`00020`, `internal/campaign/*`, domain/store/agents/skills/engine lab replay/notify). There are no `/api/v1/campaigns...` routes, no `/api/v1/agents/skills`, no `campaign_review` job, no campaign web UI, and no V3 Playwright/docs/acceptance report on `main@16909f7`. `CheckV3` therefore verifies the V3 **backend** contract V4 consumes (tables, roles, skills/loader, campaign/coverage/lab/notify engine symbols and store methods, route convention entries) and returns nil; it does not claim V3 is CLOSED. V4 Task 14 must add its spec §13.1 routes additively and must not assume V3 lab action routes exist; coordinate V3 Task 10 or add minimal additive route support without changing behavior contracts.
4. **`engine.LabReplayPayload` naming:** Plan Task 13 says `CampaignLabReplayPayload`; actual V3 symbol is `engine.LabReplayPayload` and dispatch occurs in `internal/engine/jobs.go` (`JobKindCampaignLabReplay`). Task 13 should update its references to the actual symbol.
5. **No `internal/campaign/trigger` package:** Plan Task 13 mentions additive changes there; actual trigger domain lives in `internal/domain/campaign.go`, notifier in `internal/campaign/notify.go`, engine trigger mapping in `internal/engine/campaign_triggers.go`, and Telegram delivery in `internal/notify` (`TelegramSender`). Task 13 should extend these actual locations and existing `TriggerPhase`/`TriggerKind` enums additively.
6. **Coverage enum/skip reason reconciliation:** V4 spec §10 wording lists `tested|vulnerable`; V3 actual statuses are `untested|in_progress|verified|not_vulnerable|blocked|skipped` with fixed skip reasons (`out_of_scope`, `policy_denied`, `cap_blocked`, `capability_unavailable`, `owner_waived`). Task 12 must use actual V3 values; capability skip maps to `skipped` + the matching fixed reason (e.g. `capability_unavailable`).
7. **Pin scope in Task 1:** `Pins` has only `REAVersion`, `NodeVersion`, `ImageRef` per plan. NPM integrity (`sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==`), base image digest (`sha256:<verified-at-implementation>`) and built image digest are recorded baseline pins from spec §5.2 but are **not verified/built** in Task 1; Task 3 owns npm/image verification and extends pins with integrity/digest fields. `ValidatePins` rejects `latest`/empty/mismatch now; `rea_version_unverified` for REA/image, `rea_node_unsupported` for Node.
8. **Docker vs host Go truth:** All Task 1 Go commands were run on the host (`go version go1.26.0 darwin/arm64`) per the updated `docs/superpowers/COMPLETION-GOAL-PROMPT.md` gates that allow host Go. `compose.yaml` defines `gotool` under `profiles: ["dev"]`; `docker compose config --services` default lists `dind`, `rtd`, `rtw`. No Docker `gotool` container or `gotool-dind` live run was executed for Task 1. No `gotool-race` service exists in `compose.yaml`; `RACE_SKIP: gotool-race service absent` (no race coverage claimed).
9. **Route verification limitation:** `CheckV3` has only `(ctx, *store.Store)` and cannot inspect chi router registration; it validates the baseline route-convention list (non-empty, unique `/api/v1/` paths) and verifies the service/store/engine symbols those routes depend on. Actual HTTP handler registration remains covered by `internal/api` tests in Task 14.
10. **`Baseline.Skills` actual keys:** "core" is the immutable prompt core verified through `ComposeSystemPrompt`; actual embedded shared doctrines are five (`shared/role-boundaries` plus the four V4 spec doctrines) — all recorded and checked.

## 8. Test evidence

Environment: host `go1.26.0 darwin/arm64`; temp SQLite via `store.Open` goose migrations to version 24 (00001–00024).

Fail-first step:

```
$ go test ./internal/v4contract -run TestV4BaselineContract -count=1
pwnix/internal/v4contract: no non-test Go files in /Volumes/Code/Opensource/rt-research-wt-v4-t1/internal/v4contract
FAIL	pwnix/internal/v4contract [build failed]
```

After implementation:

```
$ go test ./internal/v4contract -v -count=1
=== RUN   TestV4BaselineContract
...
--- PASS: TestV4BaselineContract (0.08s)
=== RUN   TestBaselineValues
--- PASS: TestBaselineValues (0.00s)
=== RUN   TestCheckV3MissingTableError
--- PASS: TestCheckV3MissingTableError (0.06s)
=== RUN   TestValidatePinsRejectsUnpinnedValues
--- PASS: TestValidatePinsRejectsUnpinnedValues (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/rea_latest (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/rea_empty (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/rea_mismatch (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/node_latest (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/node_mismatch (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/image_latest (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/image_empty (0.00s)
    --- PASS: TestValidatePinsRejectsUnpinnedValues/image_mismatch (0.00s)
PASS
ok  	pwnix/internal/v4contract	1.018s
```

Test count: 4 top-level tests, 12 including 8 subtests, all pass, 0 skipped.

Required package gate:

```
$ go test ./internal/v4contract ./internal/agents ./internal/campaign ./internal/store -count=1
ok  	pwnix/internal/v4contract	0.832s
ok  	pwnix/internal/agents	1.480s
ok  	pwnix/internal/campaign	7.308s
ok  	pwnix/internal/store	18.986s
```

JSON-accounted counts for that command: 406 top-level tests (1016 including subtests), 0 fail, 0 skip; packages: `v4contract` 4/4, `agents` 122 top-level (513 incl. subtests), `campaign` 59 top-level (220 incl. subtests), `store` 221 top-level (271 incl. subtests), all pass.

Other gates:

```
$ go vet ./...
(no output, exit 0)

$ test -z "$(gofmt -l .)"
(no output, exit 0)

$ git diff --check
(no output, exit 0)
```

`RACE_SKIP: gotool-race service absent` — `compose.yaml` has no `gotool-race` service; no race test was run.

## 9. Limitations and handoff

- Task 1 intentionally creates no V4 migration, domain/store/platform/REA adapter/evidence/mobile/desktop/MITM/IAP code, routes, UI or docs beyond this baseline contract and report; Task 2 starts with `00025_v4_mobile_desktop.sql` and `internal/platform`.
- V3 Tasks 9–13 remain missing as recorded in §7; V4 Task 14/15/16 must not assume V3 campaign API/UI/review job deliverables exist on main.
- Image digest/npm integrity/REA doctor verification remain Task 3 (and live-gated checks in Task 16). No live REA/provider/device check was claimed in Task 1.
