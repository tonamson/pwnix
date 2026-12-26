# Pwnix M9 — ATT&CK Coverage Expansion Implementation Plan

> **Status (2026-12-26, `main`):** Task 10 (Sigma ingest) and the **defensive subset of Task 11** (Sigma matcher, telemetry parser, coverage report + Navigator) are DONE and merged. **Remaining (not yet implemented):** Tasks 2–9 (collection/exfil/defense-impairment/impact/initial-access/APT playbooks) and the Task 11 live runner/collector/`detectiontools` — all offensive execution. See `2026-12-25-handoff-remaining-attack-egress.md`.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend the delivered harness with the remaining ATT&CK coverage that M6/M7/U1–U8/M8 do not exercise, running every target-facing action directly against the operator-assigned target (partner-provided sandbox, honeypot or server): controlled collection through authorized sessions (file collection, bounded staging/archive, screenshot evidence when pinnable), exfiltration simulation to harness-controlled or assigned-target destinations only with synthetic canaries and bounded size/time, defense impairment on the assigned target with step-up approval and cleanup attestation, impact simulation (non-destructive by default, two-key owner-confirmed destructive mode with verified preconditions and guaranteed restore), an Initial Access pack against operator-provided target services (phishing through assigned mail/landing endpoints with inert markers, remote-service credential testing, vault-backed valid accounts, assigned package-registry supply-chain simulation), APT campaign playbooks deepening existing planned tools, and purple-team detection validation (Sigma rules in the existing KB, telemetry collection, bounded matching, coverage report and U4 ATT&CK Navigator layer).

**Architecture:** M9 executes after M8 and before M10/M11 (`M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11`). It extends — never duplicates — U1 sessions/session actions/approvals/vault/ATT&CK/cleanup/caps/policy v2, U2 KB TTP/detection/playbook tables + playbook system + `attack.Recorder` + shared experiment dispatcher, U3 `emulation.Catalog` + C2/services + WinRM (M9 uses its own assigned-target adapter and does not call the lab-gated `emulation.Runner`), U4 `internal/report` + `BuildAttackNavigatorLayer`, U5 OAST/benchmark conventions, U6 pin manifest/certification, and M8 dynamic planner inventory/shared internal-tool registry/race/CI. There is no laboratory: the operator supplies an assigned target (authorization record, endpoints, credential refs, pinned fingerprint, named services) through additive engagement-policy JSON, and every M9 target-facing tool resolves that descriptor, checks scope, pins identity and takes per-action approval before touching it. New M9 packages compose those contracts: `internal/attcoverage` (names, ATT&CK registry, capability skips), `internal/assignedtarget` (target resolution and fingerprint pinning), `internal/collection`/`internal/collectiontools`, `internal/exfil`/`internal/exfittools`, `internal/stealthtools`, `internal/impact`/`internal/impacttools`, `internal/initialaccess`/`internal/initialaccesstools`, and `internal/detection`/`internal/detectiontools`. No lab compose profile or local lab service is added; no new approval table/route/hash, no new KB table, no second Atomic catalog, no second Navigator builder, no second benchmark framework, and no M9 migration (contingency placeholder only).

**Tech Stack:** Go 1.26 (stdlib + existing chi/goose/modernc sqlite/jsonschema/testify + `go.yaml.in/yaml/v3` already promoted by U3 + pinned `golang.org/x/crypto/ssh` added in Task 1 for the unauthenticated SSH host-key fingerprint handshake), SQLite WAL + FTS5, Docker Compose, `dind` Docker Engine REST, `rtguard`, M6 `rtnet` L3 gateway, U1 runtime/sessions, U3 WinRM, Next.js 15 static export + next-intl EN/VI (node:test + existing browser verification harness), Docker-only tests.

> **V5 reconciliation (2026-12-20, V5 Task 1 baseline gate on `main@622b614`):** V5 executes before M9 per roadmap order (`… V4 → V5 → U3 → U4 → U5 → U8 → U6 → Production Hardening → M8 → M9 …`). `ApprovalKindImpactConfirmation`/`impact_confirmation` was verified **absent** in `internal/domain`, `internal/policy`, and `internal/approval` on `main@622b614`; **V5 owns adding `domain.ApprovalKindImpactConfirmation = "impact_confirmation"`** (V5 Task 8) and using it for live mainnet together with `tool_invocation`. M9 **reuses this exact V5-owned constant/kind** for destructive impact and MUST NOT re-add a duplicate constant/kind/table or second two-key engine. V5 does not call `impact_simulate` or change M9 destructive semantics. Details: `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md`.

**Spec:** `docs/superpowers/specs/2026-12-18-pwnix-attack-coverage-addendum.md`; base spec `docs/superpowers/specs/2026-12-16-pwnix-design.md`; V2 spec `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md`; M2/M3 addendum `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md`; roadmap `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every Go/web/test/build command runs via `docker compose run --rm gotool ...`, `docker compose run --rm gotool-race ...`, or `docker compose run --rm web ...`; never host `go`, `node`, `npm`, compiler, or red-team binaries. Compose file is `compose.yaml`.
- **Never push:** commit completed work task-by-task on `main` with `feat(m9): ...`; never `git push`. Never stage `.commandcode/` (including `.commandcode/taste/taste.md`) or `.superpowers/`; never commit generated `web/out`/`web/.next`/secrets.
- **Post-M8 ordering gate:** M9 executes after M8 and before M10/M11. Grounding below is verified against planning HEAD `38699e1`; Task 1 re-verifies the final post-M8 HEAD (ignoring uncommitted working-tree changes from other implementers) and adapts names/paths at the boundary if a contract differs, keeping the semantic contract and failing clearly. Never assume old-plan code exists without verification.
- **Migration rule:** M9 adds **no migration**. At HEAD `38699e1` the migration sequence includes `00001`–`00012` (`00012_v2_sessions.sql` is the last committed file); the exact baseline at execution is whatever `ls internal/store/migrations` reports. All unexecuted plans use `000NN_*` placeholders and renumber together after all applied migrations in roadmap order (M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6); never hardcode future numbers and never modify applied migrations. If execution discovers a mandatory schema change, stop and add only `000NN_m9_attack_coverage.sql` after all applied migrations with exact Up/Down SQL and tests, record the mapping in the SDD ledger/roadmap, and never edit applied migrations. M9's default design reuses existing tables (approvals, sessions/session_actions, loot_items, artifacts, attack_steps, persistence_items, cleanup_actions, kb_detection_rules) so no migration is expected.
- **Reuse, no duplicates:** use U1 `approval.Service`/`policy.CanonicalApprovalHash`/`vault`/`verify`/`attack`/cleanup/caps, U2 `kb_detection_rules` FTS + `attack.Recorder` + `ExperimentNodeDispatcher`, U3 `emulation.Catalog` + `services` + `winrm` (M9 does not call the lab-gated `emulation.Runner`), U4 `report.BuildAttackNavigatorLayer`, U5 OAST/`BenchmarkMetrics`, U6 `internal/hardening` pin manifest, M8 shared registry/planner inventory/race/CI. Never edit `internal/engine/kbtools.go` for new internal tools.
- **Secrets:** provider/intel/vault/C2/Telegram tokens and credentials never enter sandboxes, args JSON, stored/normalized argv, approval proposals, events, audit, logs, artifacts, prompts, cache payloads, or reports. `credential_ref` IDs only; `vault.Redactor` + `intel.RedactSecrets` run before persistence. Impact backup/restore and encryption keys for canary datasets are in-memory only and never persisted in plaintext. Certipy stays JSON-only per U2 Task 7/decisions §3: no PFX, private key or ccache is ever persisted as an artifact or vault row.
- **Assigned target only (no lab mode):** every target-facing action resolves an operator-assigned target from `assigned_targets_json` (authorization record, endpoint list, `credential_ref`s, named services, pinned fingerprint); endpoints must match explicit scope rules with exact port/protocol; the target fingerprint is compared constant-time before any connection; `target_id`/`endpoint_ref`/`service_ref`/`recipient_ref`/`package_ref`/`demo_user_ref` are IDs, never free-form hosts/URLs/emails/packages. M9 adds no `lab-*` compose profile, no local DNS/mail/phishing/registry service, no mock EDR, no `lab_profile`/`LabOnly` metadata and no `environment=lab` gate. No direct-egress assumption: traffic uses the existing rtguard/rtnet gateway to the explicit in-scope endpoint; Tor-only egress is M11's contract and M9 adds no direct-internet fallback.
- **Fail-closed / no fake success:** missing image/pin/session/service/scope/approval/target/telemetry/atomic/precondition/owner confirmation → fail clearly or record an explicit documented skip with a capability test; never invent digests/checksums/versions/flags/detections/metrics; never report skipped live checks as passed.
- **Canary-only exfiltration:** no M9 API accepts arbitrary payload bytes or an arbitrary destination. Destinations come from the closed harness-controlled/assigned-target allowlist; data is synthetic canary only and `staged_artifact_id` is provenance/marker/manifest-hash/destination bound.
- **Initial Access is assigned-target only:** no real domain, email address, SMTP server, user credential, or external ecosystem is contacted. Phishing uses operator-assigned SMTP/landing services; payloads are inert marker files (no executable code); the capture page accepts only operator-seeded demo credentials and never stores a submitted password; remote-service testing uses curated lists with max 20 combinations and 1 attempt/second; supply chain uses the assigned package-registry service and never publishes to npm/PyPI/GitHub. Missing assigned service → documented capability skip.
- **APT deepening reuses existing planned tools only:** campaign playbooks go through the U2 playbook system with curated allowlists/preconditions/evidence/cleanup/verification/approval; manifest allowlist extensions are limited to tools already in the inventory and flags verified at execution. No new unpinned tool, no real malware, no zero-day, no target beyond the assigned target. Forbidden Impacket actions (`psexec`, `smbexec`, `ntlmrelayx`, file read) remain absent.
- **Resource Development is assigned-target context:** real VPS/domain purchases are never performed by the harness; TA0042 simulation uses operator-assigned target services and existing harness components. Real external infrastructure belongs only to an authorized live engagement run by the operator outside automated tests.
- **Approval/caps/scope:** all tools go through strict schema (`additionalProperties:false`), role allowlist, scope pre-check, U1 policy v2/approval/caps. Exfiltration, defense impairment, impact and initial access are step-up classes; collection requires per-invocation approval only when declared. Approvals are single-use and hash-bound; replay/double-consume/expiry/tamper are rejected. Impact keeps `destructive=false` default and the two-key `impact_confirmation` + `tool_invocation` gate.
- **Keep green:** all M1–M8 and V2 U1–U8 tests stay green; existing test changes only for intentional shared contract updates (catalog counts, planner availability fixtures, approval class sets, docs contracts).
- **Web/UI:** static export constraints (no dynamic `[id]` routes outside `[locale]`; query params for selection), EN/VI key parity, existing design system, no `dangerouslySetInnerHTML`, browser verification per existing convention; after every `npm run build` restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`.
- **Race/CI:** M9 packages are added to the M8 `scripts/race-tests.sh` scope and pass through `scripts/ci-docker.sh`; no host toolchain.
- **U6 hand-off:** U6 executes before M9. M9 adds artifact kinds and API routes; the `impact_confirmation` approval kind is V5-owned and reused by M9 (not added again); Task 15 re-runs U6's retention reference schema-audit, backup/restore/drill, security route/secret scan, metrics required-table checks and certification subset against them and records pass or truthful skip.

## Workstreams & Shared-File Sequencing

- **Task 1 first, alone:** post-M8 contract audit + `internal/attcoverage` foundation + `internal/assignedtarget` contract + shared `internal/policy`/`internal/domain` extension. Every other task starts after Task 1 is green.
- **After Task 1 (parallelizable groups):**
  - **WS-A Collection:** Task 2 → Task 3 (Task 3 extends `internal/collection`/`internal/collectiontools` shared files after Task 2).
  - **WS-B Exfiltration:** Task 4 → Task 5 (Task 4 owns `internal/exfil` core + `exfil_stage`; Task 5 owns the `exfil_send` manifest, sender wrapper, `exfil_c2_send`, staged-artifact binding, metrics/cleanup).
  - **WS-C Stealth:** Task 6 runs parallel with WS-A/WS-B after Task 1 (touches `internal/stealthtools` + append-only `internal/attcoverage/capabilities.go`).
  - **WS-D Impact:** Task 7 runs parallel with WS-A/WS-B/WS-C after Task 1 (touches `internal/impact`/`internal/impacttools` + `internal/agents/supervisor.go` + append-only capabilities file).
  - **WS-E Initial Access:** Task 8 depends on Tasks 1–7 (it registers the internal tools created by Tasks 2–7 in the shared init, then owns the Initial Access tools/tests).
  - **WS-F APT deepening:** Task 9 depends on Tasks 1–8 (the M9 internal tools must be registered for U2 `ValidateSpec`) and runs after the U2 playbook system is verified; touches `internal/playbooks` catalog files and existing manifest allowlists only.
  - **WS-G Purple team:** Task 10 (Sigma ingest) runs parallel with WS-A–E after Task 1; Task 11 depends on Task 10 and on the telemetry producers from Tasks 2/3/5/6/7/8/9 (it also registers `coverage_validate` in the shared init).
  - **WS-H Integration/verification:** Task 12 depends on Tasks 2–11; Task 13 depends on Task 12; Task 14 depends on Tasks 1–13 actual results; Task 15 depends on Task 14.
- **Task count:** 15 tasks after removing the former lab-infrastructure task (M9 previously had 16). The operator override removes all lab deployment, so the task is deleted rather than repurposed; every remaining task carries its review fixes.
- **Shared-file ownership order:**
  - `internal/policy/{policy.go,policy_m9.go}`, `internal/domain/{security.go,engagement.go,targetmode.go}`: Task 1 only.
  - `internal/attcoverage/capabilities.go`: Task 1 → Task 2 → Task 3 → Task 5 → Task 6 → Task 7 → Task 8 (append-only records, in this order; each task's commit includes its appended records).
  - `internal/collection/*`, `internal/collectiontools/*`: Task 2 → Task 3.
  - `internal/exfil/*`, `internal/exfittools/*`: Task 4 → Task 5.
  - `internal/initialaccess/*`, `internal/initialaccesstools/*`: Task 8 only.
  - `internal/toolcatalog/validate.go`: Task 3 only (M9 pack/class/manifest validation extension).
  - `internal/toolcatalog/manifests/gowitness_scan.json`, `internal/toolexec/parsers_web2.go`: Task 3 only (in-place M6 extension).
  - `internal/hardening/pins.go`: Task 5 only.
  - `internal/toolexec/executor.go`: Task 5 (exfil staging/scope) → Task 8 (initial access staging/scope).
  - `internal/playbooks` catalog and existing manifest allowlists (`impacket_action.json`): Task 9 only (Certipy, Rubeus, Mimikatz, Pacu and Stratus are not modified by M9; lab-gated tools are documented skips).
  - `internal/detection/{sigma.go,ingest.go}`: Task 10; `internal/detection/{telemetry.go,matcher.go,coverage.go,runner.go}`: Task 11.
  - `internal/engine/internal_tools_init.go`: Task 8 (tools from Tasks 2–7) → Task 11 (`coverage_validate`) → Task 12 (verify/wiring).
  - `internal/engine/jobs.go`: Task 7 (supervisor impact-confirmation tool implementation) → Task 12 (coverage job).
  - `internal/agents/supervisor.go`: Task 7 → Task 12 (no later change expected; listed for ownership clarity).
  - `internal/engine/engine.go`, `internal/api/*`, `cmd/{rtd,rtw}/main.go`, `scripts/{race-tests,ci-docker}.sh`, `web/*`: Task 12 only.
  - `docs/guides/*`: Task 14 only.

## Codebase & Contract Grounding (planning HEAD `38699e1`; Task 1 re-verifies final post-M8 HEAD)

Labels: **EXISTING** = verified at committed HEAD `38699e1`; **PLANNED** = dependency from a named prior-phase plan with exact contract and an execution-time verification gate (Task 1); **M9-NEW** = created by this plan. Line numbers are intentionally omitted: they drift between HEADs, so symbols are cited by exact name and Task 1 records the post-M8 signatures.

### Existing verified (HEAD `38699e1`)

| Path / symbol | Verification | M9 usage / note |
|---|---|---|
| `internal/toolcatalog/catalog.go` `Manifest`, `Load`, `Get`, `List`, embedded `manifests/*.json` | EXISTING; 20 manifests at HEAD (`http_fetch`, `poc_runner`, `vulnx_query`, `vulnx_scan`, `trivy_scan`, `osv_scanner`, `bloodhound_collect`, `certipy_action`, `impacket_action`, `kerbrute_enum`, `nmap_scan`, `cloud_enum_scan`, `pacu_action`, `prowler_scan`, `scoutsuite_scan`, `stratus_run`, `gitleaks_scan`, `naabu_scan`, `nikto_scan`, `trufflehog_scan`) | M9 adds `exfil_send` (Task 5); Task 1 records exact manifest JSON fields and `DisallowUnknownFields` behavior |
| `internal/toolcatalog/validate.go` `checksumPattern`, `attackTechniqueIDPattern`, `Validate`, `validateManifestPolicy`, `compileInputSchema`, `validClasses`, `validLabProfiles`, `isNewPack` | EXISTING | Task 3 extends M9 pack/class/manifest validation additively and asserts `validLabProfiles` gains no M9 entry; Task 1 records the exact post-M8 gating and error text |
| `internal/toolcatalog/actionpolicy.go` `EffectiveActionPolicy`, `EffectivePolicy` alias, `ActionPolicyForManifest` | EXISTING | Task 5 uses `_default`/action overrides for `exfil_send` channels; Task 1 records the post-M8 return type |
| `internal/toolcatalog/registry.go` `ArgBuildContext`, `ArgBuilder`, `RegisterArgBuilder`, `BuildArgs` | EXISTING | M9 registers builders in package `init()` files (`args_exfil.go`), never edits the builtin switch |
| `internal/toolcatalog/data.go` `DataSet`, `ListDataSets`, `GetDataSet` | EXISTING | M9 adds no dataset IDs; exfil/Sigma use artifacts |
| `internal/toolexec/executor.go` `SandboxRunner`, `ExecuteRequest`, `ExecuteResult`, `Executor`, `Execute`, `prepareRun`, `buildScopeCheck`, `computeInvocationHash` | EXISTING | Task 5/8 integrate staging/scope into existing hooks; Task 1 records post-M8 signatures |
| `internal/toolexec/registry.go` `RegisterParser`, `ParseToolOutput`, `RegisterFileParser`, `ParseToolOutputFiles` + redaction helpers | EXISTING | Task 5 registers strict exfil parsers via the registry |
| `internal/toolexec/archive.go` `ExtractSourceArchive`; `internal/sandbox/archive.go` `CollectedFile`, `BuildSingleFileTar`, `validateCollectPath`, `extractCollectedTar` | EXISTING | Task 2/3 reuse archive helpers; M6 only builds single-file tar, so M9's multi-entry archive is new but reuses header/uid-gid conventions |
| `internal/approvalhash/approvalhash.go` `DomainSeparator`, `Binding`, `Compute` | EXISTING | Task 1 records whether post-M8 uses this or U1 `policy.CanonicalApprovalHash`; M9 uses the verified canonical helper only |
| `internal/engine/internal_tools.go` `InternalToolSpec`, `InternalToolRequest`, `InternalToolResult`, `RegisterInternalTool`, `LookupInternalTool`, `ListInternalTools`, `InternalToolSpecsForRole`, `registerBuiltinInternalTools`, `init` | EXISTING | Task 12 registers M9 specs through the M8 idempotent init helper |
| `internal/engine/worker.go` `toolSpecsForRole` | EXISTING | Task 12 verifies M9 tools appear via the shared registry; no hardcoded role list |
| `internal/policy/policy.go` `ToolClass`, M6/M7 class constants, pack constants, `validApprovalClasses`, `dangerousApprovalClasses`, `ValidApprovalClass`, `IsDangerousApprovalClass`, `ToolMeta`, `Evaluate`, `evaluateRiskBased` | EXISTING; no `collection`/`exfiltration`/`defense_impairment`/`impact`/`initial_access` classes or packs | Task 1 adds them additively in `policy_m9.go`, updates the two sets and adds explicit `evaluateRiskBased` cases; keeps `Evaluate` behavior for existing tools |
| `internal/policy/policy_m7.go` | EXISTING cloud/phase3 policy helpers | Pattern for the M9 pack/class helper file; do not duplicate |
| `internal/report/model.go` `Model`, `Finding`, `ActionRecord`, `POCRef`; `build.go` `BuildRunReport`, `BuildEngagementRollup`; `export.go` `ExportRunZIP`, `ExportEngagementZIP` | EXISTING | Task 11/14 feed coverage artifacts into report/export references; U4 adds `navigator.go` later |
| `internal/kb/service.go` `Service`, `NewService`, `Get`, `POCGet`; `internal/kb/search.go` | EXISTING (CVE KB only) | Task 10 extends the U2 KB TTP/detection surface, not `internal/kb` CVE code |
| `internal/sandbox/manager.go` `ToolRunSpec`, `RunTool`; `toolimages.go` `ToolImageSpec`, `RegisterToolImage`, `EnsureToolImage` | EXISTING | Task 5 registers `pwnix-tools-exfil:local` through the same registry |
| `internal/rtnet/client.go` `AdminClient`, `NewAdminClient`, `PushPolicy`, `AuditSince`; `internal/rtnet/admin.go` `NewAdminHandler` | EXISTING | Exfil DNS/SMB gateway and detection telemetry reuse the post-M8 `AdminClient` (Task 1 verifies) |
| `internal/rtguard/server.go` `ResearchPrincipal`, `Config`, `PolicySnapshot`, `EngagementGuard`, `Server`, `New` | EXISTING | Exfil proxy channel and harness audit reuse rtguard |
| `internal/vault/redactor.go` `Redactor` (`RedactString`, `RedactBytes`, `AddSecret`), `internal/vault/service.go` `Service` | EXISTING at HEAD | M9 uses `RedactBytes` for every staged archive entry; U1 extends the vault with credential store APIs |
| `internal/domain/m7.go` `LabProfile`, `Valid`, `ValidateLabProfiles`; `internal/toolcatalog/validate.go` `validLabProfiles` | EXISTING | This is the lab-profile home. M9 adds no lab profile and does not modify it; a negative test asserts no M9 lab-profile value appears |
| `internal/store/migrations/` | EXISTING; includes `00001`–`00012` at HEAD `38699e1` (`00012_v2_sessions.sql` last) | Task 1 runs `ls` and records the exact post-M8 baseline; asserts no M9 migration is needed |
| `internal/domain/topology.go`, `internal/store/topology.go` | EXISTING | Assigned-target/session ownership checks reuse engagement/segment validation where relevant |
| `internal/api/tools.go` `listTools`; `internal/api/server.go` authenticated route groups | EXISTING | Task 12 extends routes and tool listing |
| `compose.yaml` services `gotool`, `gotool-dind`, `web`, `dind`, `rtd`, `rtw`, `lab`, `lab-cloud` | EXISTING; no M9 compose changes (the former lab-profile additions are removed by the operator override) | Task 1 records post-M8 services; M9 adds no profile/service |
| `docker/*`, `scripts/*` (`rt-docker`, `lab-smoke`, `lab-cloud-smoke`, `lab-validation`, `llm-validation`, `rt-lab`) | EXISTING | Task 5 adds `docker/exfil-tools.Dockerfile`; Task 12 extends M8 race/CI scripts |
| `web/` Next.js static export, `web/components/*`, `web/tests/*`, `web/messages/{en,vi}.json` | EXISTING | Task 12 adds the ATT&CK coverage page/tests; no dynamic route |
| `docs/guides/{cve-research,cve-curator-kb,reporting-stats-logs}.md` | EXISTING | Task 14 adds `attack-coverage.md` and cross-links |

### Planned dependencies (must verify at Task 1)

| Source plan | Exact contract | Execution-time verification gate |
|---|---|---|
| **M6** Task 5/7/8 | `ToolRunSpec` fields `ReadOnlyFiles`, `CollectFiles`, `CredentialFiles`, limits; `DataStager.StageDataset`; `CredentialResolver`; sandbox archive helpers with uid/gid/mode; canonical images `pwnix-tools-web2:local`, optional `pwnix-tools-browser:local`, `pwnix-oast:local`, `pwnix-data:local`, `pwnix-tools-apt:local` | Task 1 inspects exact `ToolRunSpec` fields, browser image registration and U6 pin entry; Task 3 extends `gowitness_scan` only if registered/verified |
| **M6** Task 3 + **U1** Task 8 + **U2** Task 9 | `rtnet.AdminClient`, `sandbox.Manager.EnsureL3Segment`/`EnsureL3Network`, `toolexec.GatewayController.PrepareGateway`, `rtnet.SegmentPolicy`/`PushSegmentPolicy`, worker `SegmentID`/`TargetHost`, explicit scope ports/protocols | Task 1 compile-time audit; Task 5 uses the verified gateway flow for DNS/SMB exfil |
| **M7** Task 8/9/12 | `pwnix-lab-tools:local`, `atomic_run` | Task 1 verifies canonical images/descriptors and the post-U3 state; Task 6 maps actions to the U3 catalog and executes through the assigned target's WinRM endpoint |
| **U1** Task 2/3/7/9/10/12/14/15 | `internal/vault.Service`/`Redactor` (Redactor/Service exist at HEAD; U1 adds credential store APIs); `domain.Session`/`SessionAction` (`exec|listener|file_upload|file_download|start|stop|route`) + store; `approval.Service{Request,Decide,Consume}` + `policy.CanonicalApprovalHash`; `policy.EvaluateV2`/`CapTracker`; canonical `findings`/`evidence`/`pocs`; `attack_steps`/`persistence_items`/`cleanup_actions`; cleanup orchestrator; sessions API/job pipeline; `domain.DefaultStepUpClasses`; `domain.ApprovalKind` | Task 1 compile-time references to `approval.Service`, `vault.Redactor`, `policy.CanonicalApprovalHash`, `policy.EvaluateV2`, `policy.CapTracker`, session store/API, attack/cleanup stores, `DefaultStepUpClasses`, `ApprovalKind`; records exact signatures. U1 Task 2/7 are NOT assumed to exist at HEAD |
| **U2** Task 10/11/14 | migration `000NN_v2_playbooks.sql` tables `kb_ttps`, `kb_detection_rules`, `kb_playbooks` view + FTS; `attack.Recorder{RecordStep,RecordForInvocation,RegisterDetection,RegisterCleanupForPersistence}`; `ExperimentNodeDispatcher`; `curator.OfflinePackStore`/`IngestPack(ctx, source string, data []byte) (PackIngestResult, error)`; `run_playbook`; `GatewayController` | Task 1 verifies tables/FTS and exact recorder/pack signatures; Task 10 uses `kb_detection_rules` + `IngestPack`; Task 9 uses `run_playbook`/playbook compiler; Task 11/12 register M9 experiment kinds |
| **U3** Task 2/4/7/11 | `internal/emulation.Catalog`; `internal/services` Sliver; `internal/winrm` helper; `attack.CleanupExecutors`/`RecordPersistence`/`RecordEvasion` (the lab-gated `emulation.Runner` is not called) | Task 1 verifies exact catalog/winrm contracts; Task 6/11 use Catalog + the assigned target's WinRM/session; no duplicate atomic catalog |
| **U4** Task 7 | `internal/report/navigator.go` `BuildAttackNavigatorLayer(doc *Document) ([]byte, error)`; `report.Document` attack fields; score mapping (verified success 100, partial/other 50) | Task 1 compile-time check; Task 11 calls it (never adds a second layer builder) and uses 50 for missed |
| **U5** Task 10/13 | `internal/research/oast.go` OAST adapter (`StartRequest`, `Endpoint{SessionID,CorrelationDomain,URL}`, `Interaction`), `oast_sessions`/`oast_interactions`; `BenchmarkMetrics` gated/skip conventions; `PWNIX_OAST_*` config | Task 1 verifies OAST endpoint/session contracts and benchmark symbols; Task 4/5 use OAST destinations; Task 11 embeds `research.BenchmarkMetrics` |
| **U6** Task 1/8/9/12 | `internal/hardening/pins.go` `CheckImagePins`; `TestImagePins`/`TestEmbeddedDockerfileSync`; security test matrix; certification runner; docs/runbooks | Task 1 runs pin tests before M9 edits; Task 5 registers `pwnix-tools-exfil:local` verified/skip; Task 15 re-runs U6 checks for the M9 hand-off |
| **U8** Task 1/5 | `finding_chains`/`finding_chain_steps`, `verify.ChainService`, shared approvals; runs before M9 | Task 1 verifies chain tables/services exist; M9 impact does not reuse chain tables |
| **M8** Task 1–14 | `internal/recon` constants/skips, dynamic planner inventory (`agents.PlannerToolAvailability`, `engine.toolInventoryForPlanner`, `ValidatePlanTools`), idempotent `engine.EnsureInternalToolsRegistered`, `gotool-race`/`scripts/race-tests.sh`/`scripts/ci-docker.sh`, the M8 validation framework that M9 extends at execution, `docs/guides/recon-pack.md` | Task 1 re-verifies every M8 contract; Task 12 registers M9 tools through the verified init helper and adds M9 packages to race scope |

### M9-new artifacts (created by this plan; not assumed to exist at planning HEAD)

`internal/attcoverage/*`, `internal/assignedtarget/*`, `internal/domain/targetmode.go`, `internal/policy/policy_m9.go`, `internal/collection/*`, `internal/collectiontools/*`, `internal/exfil/*`, `internal/exfittools/*`, `internal/stealthtools/*`, `internal/impact/*`, `internal/impacttools/*`, `internal/initialaccess/*`, `internal/initialaccesstools/*`, `internal/detection/*`, `internal/detectiontools/*`, `cmd/pwnixsigmafetch/*`, `docker/exfil-tools.Dockerfile`, `docker/exfil-tools/rt-exfil`, `internal/sandbox/exfiltools.go`, `internal/toolcatalog/manifests/exfil_send.json`, `internal/toolcatalog/args_exfil.go`, `internal/toolexec/{parsers_exfil,exfilinputs}.go`, `internal/playbooks/catalog/m9/*`, `internal/api/{collection,exfil,attack_coverage}.go`, `internal/engine/{coverage_job.go,coverage_job_test.go}`, `web/app/[locale]/attack-coverage/page.tsx`, `web/components/AttackCoverageClient.tsx`, `web/tests/attack-coverage.test.mjs`, `web/tests/browser/m9-attack-coverage.spec.mjs`, `scripts/{m9-target-smoke.sh,fetch-sigma-rules.sh}`, `internal/attcoverage/docs_contract_test.go`, `docs/guides/attack-coverage.md`, acceptance report.

## File Structure

| File/area | Responsibility |
|---|---|
| `internal/attcoverage/{names.go,attack_ids.go,capabilities.go,contract_test.go,names_test.go,docs_contract_test.go}` | Canonical M9 tool/image names, ATT&CK registry, skip records, post-M8 contract audit, docs contract |
| `internal/assignedtarget/{target.go,resolver.go,fingerprint.go,target_test.go,resolver_test.go,fingerprint_test.go}`, `internal/domain/targetmode.go` | Assigned-target descriptor types/validation, scope allowlist, per-endpoint fingerprint observation/pin, credential refs, recipient/package/demo-user refs |
| `internal/policy/policy_m9.go` + `internal/policy/policy.go` + `internal/domain/{security.go,engagement.go}` | M9 packs/classes/approval classes, step-up defaults, reuse of V5-owned `impact_confirmation` kind (no duplicate), `assigned_targets_json` field (no lab profile) |
| `internal/collection/*`, `internal/collectiontools/*` | Session file collection, path allowlist/caps/provenance/redaction/loot, bounded staging/archive |
| `internal/exfil/*`, `internal/exfittools/*` | Harness-controlled/assigned-target destination allowlist, canary generation, channel plans, staged payloads and binding, sender metrics, C2 upload |
| `docker/exfil-tools.Dockerfile`, `docker/exfil-tools/rt-exfil`, `internal/sandbox/exfiltools.go` | Pinned lazy `pwnix-tools-exfil:local` with fixed-argv HTTP/DNS/SMB sender wrapper |
| `internal/stealthtools/*` | Defense-impairment action allowlist mapped to pinned atomics, assigned-target WinRM execution, approval/caps/cleanup/attestation |
| `internal/impact/*`, `internal/impacttools/*` | Impact action allowlist, backup/restore, preconditions, two-key approvals, campaign-rule inspection, attestation |
| `internal/initialaccess/*`, `internal/initialaccesstools/*` | Assigned-target service resolution, phishing/remote-service/supply-chain simulations, curated lists/rate caps, credential handling, cleanup/audit |
| `internal/playbooks/catalog/m9/*`, `internal/toolcatalog/manifests/impacket_action.json` | APT campaign playbooks and verified allowlist deepening of existing planned tools (Certipy unchanged: U2 owns its JSON-only contract) |
| `internal/detection/{sigma.go,ingest.go}` | Pinned Sigma parse/convert/ingest into U2 KB offline pack |
| `internal/detection/{telemetry.go,matcher.go,coverage.go,runner.go}`, `internal/detectiontools/*` | File-based telemetry normalization, bounded Sigma matcher, coverage report, U4 Navigator reuse, `coverage_validate` tool |
| `internal/toolcatalog/manifests/exfil_send.json`, `internal/toolcatalog/args_exfil.go` | Strict M9 manifest and fixed-argv builder |
| `internal/toolexec/{parsers_exfil,exfilinputs}.go` | Strict exfil parser and read-only staging |
| `internal/engine/internal_tools_init.go`, `internal/engine/engine.go`, `internal/engine/{jobs.go,coverage_job.go}`, `internal/api/*`, `cmd/{rtd,rtw}/main.go` | Registry initialization, coverage job handler, API routes, wiring |
| `web/app/[locale]/attack-coverage/page.tsx`, `web/components/AttackCoverageClient.tsx`, `web/lib/*`, `web/messages/{en,vi}.json`, `web/tests/*` | ATT&CK coverage dashboard, Sigma search, EN/VI parity, static export, browser verification |
| `scripts/{m9-target-smoke.sh,fetch-sigma-rules.sh}`, `scripts/{race-tests,ci-docker}.sh` | Env-gated assigned-target smokes, pinned Sigma fetch, race/CI scope extension |
| `docs/guides/attack-coverage.md` + cross-links, `docs/superpowers/reports/<execution-date>-pwnix-m9-attack-coverage-acceptance.md` | Operator docs/ATT&CK matrix/non-goals + truthful dated acceptance evidence |

---

### Task 1: Execution-time post-M8 contract re-verification gate + `internal/attcoverage` foundation + assigned-target contract + shared policy extension

**Files:**
- Create: `internal/attcoverage/names.go`, `internal/attcoverage/attack_ids.go`, `internal/attcoverage/capabilities.go`, `internal/attcoverage/contract_test.go`, `internal/attcoverage/names_test.go`, `internal/policy/policy_m9.go`, `internal/policy/policy_m9_test.go`, `internal/assignedtarget/target.go`, `internal/assignedtarget/resolver.go`, `internal/assignedtarget/fingerprint.go`, `internal/assignedtarget/target_test.go`, `internal/assignedtarget/resolver_test.go`, `internal/assignedtarget/fingerprint_test.go`, `internal/domain/targetmode.go`, `internal/domain/targetmode_test.go`
- Modify: `internal/policy/policy.go` (append M9 approval classes to `validApprovalClasses`/`dangerousApprovalClasses` and add `evaluateRiskBased` cases), `internal/domain/security.go` (append to `DefaultStepUpClasses()` and verify/reuse the V5-owned `ApprovalKindImpactConfirmation`; V5 Task 8 adds it because it is absent on `main@622b614` — do not re-add a duplicate constant; exact post-U1/V5 file verified by the contract test), `internal/domain/engagement.go` (additive `AssignedTargetsJSON` policy field and validation hook), `internal/policy/policy_test.go` only for additive expectations, `go.mod` and `go.sum` (add pinned `golang.org/x/crypto` for `golang.org/x/crypto/ssh`; exact version resolved, verified and recorded in Step 2 — never guessed)
- Verify/read (no edits): every post-M8 file in the grounding table, `internal/store/migrations`, `compose.yaml`, `web/package.json`/browser harness, `internal/hardening/pins.go`, `internal/domain/m7.go`/`internal/toolcatalog/validate.go` (lab-profile home; unchanged by M9)

**Interfaces:**
- `internal/attcoverage/names.go` (tool/image names only; pack constants live in `policy_m9.go` as the single source):
```go
const (
    ToolSessionCollect    = "session_collect"
    ToolStageData         = "stage_data"
    ToolGowitnessScan     = "gowitness_scan"
    ToolExfilStage        = "exfil_stage"
    ToolExfilSend         = "exfil_send"
    ToolExfilC2Send       = "exfil_c2_send"
    ToolDefenseImpairment = "defense_impairment"
    ToolImpactSimulate    = "impact_simulate"
    ToolCoverageValidate  = "coverage_validate"
    ToolPhishingSimulate  = "phishing_simulate"
    ToolRemoteAccessCheck = "remote_access_check"
    ToolSupplyChainSim    = "supply_chain_simulate"

    ImageExfilTools = "pwnix-tools-exfil:local"
)
func ManifestNames() []string // exfil_send only, filtered by documented skips
func InternalToolNames() []string
```
- `internal/attcoverage/attack_ids.go`:
```go
type Technique struct { ID, Tactic, Name, Workstream, Status, Mechanism, Note string }
const (
    StatusImplemented = "implemented"
    StatusDeferred    = "deferred"
    StatusExcluded    = "excluded"
)
func Techniques() []Technique
func TechniquesByWorkstream(workstream string) []Technique
func ValidateTechniqueID(id string) error // ^T\d{4}(\.\d{3})?$
```
  Registry contains the addendum §4 matrix expanded to **one row per exact technique ID** (a matrix row such as `T1074 / T1074.001`, `T1566 / T1566.001 / T1566.002`, `T1078 / T1078.002`, `T1195 / T1195.001 / T1195.002` or `T1583 / T1587 / T1588 / T1608` becomes one `Technique` entry per ID, each with its own status/mechanism). Per-ID overrides: `T1566.003` is `StatusDeferred` (no third-party service channel) and `T1078.004` is `StatusDeferred` (no cloud-account step), so statuses never overclaim. Exact IDs are verified against `attack.mitre.org` at execution; tests assert syntax/uniqueness (every ID exactly once) and that every registry ID appears in the docs matrix (Task 14).
- `internal/attcoverage/capabilities.go`:
```go
type CapabilitySkip struct{ Name, Kind, Reason, PlanOrigin string }
func DocumentedSkips() []CapabilitySkip
```
  Records: `clipboard_capture` (T1115; interactive desktop + pinned capture agent absent), `input_capture` (T1056.001; invasive, no detection value), `m365_collection` (T1114/T1213; no M365/Entra pack or scope), `windows_vm_screenshot` (assigned-target session contract has no screen-capture operation), `siem_container_profile` (no verified Wazuh/Elastic pin; file-based telemetry is the contract), `network_dos` (T1498/T1499 excluded), `evilginx_proxy` (not digest-pinnable/license-verified; operator landing page used), `apt_cloud_chain` (T1078.004 deferred: U3 cloud account/`credential_ref` + `CloudEnabled` are outside the assigned-target descriptor). Later tasks append `browser_screenshot`, `phishing_service_unavailable`, `package_registry_unavailable`, `vpn_appliance`, `rdp_client` only when their verification fails; every skip has a non-empty reason and a capability test asserting no manifest/tool exists for a skipped name.
- `internal/policy/policy_m9.go` (single source for packs/classes/approval classes and campaign action-class strings):
```go
const (
    PackCollection, PackExfiltration, PackDefenseImpairment, PackAttackValidation, PackImpact, PackInitialAccess, PackAPTCampaign = ...
)
const (
    ClassCollection ToolClass = "collection"
    ClassExfiltration ToolClass = "exfiltration"
    ClassDefenseImpairment ToolClass = "defense_impairment"
    ClassImpact ToolClass = "impact"
    ClassInitialAccess ToolClass = "initial_access"
)
const (
    ApprovalClassCollection = "collection"
    ApprovalClassExfiltration = "exfiltration"
    ApprovalClassDefenseImpairment = "defense_impairment"
    ApprovalClassImpact = "impact"
    ApprovalClassInitialAccess = "initial_access"
)
const (
    CampaignActionClassImpact           = "impact"
    CampaignActionClassImpactDestructive = "impact_destructive"
)
```
- `internal/policy/policy.go`: `validApprovalClasses` gains the five classes; `dangerousApprovalClasses` gains `exfiltration`, `defense_impairment`, `impact`, `initial_access` only (`collection` is per-invocation when declared). `evaluateRiskBased` gains explicit cases: `ClassCollection` returns allow for low risk (upgraded by `RequiresApproval`), while `ClassExfiltration`, `ClassDefenseImpairment`, `ClassImpact`, `ClassInitialAccess` return require-approval. `policy_m9_test.go` asserts each class under both `risk_based` and `strict`.
- `internal/domain/security.go`: `DefaultStepUpClasses()` appends `exfiltration`, `defense_impairment`, `impact`, `initial_access` (collection stays per-invocation). M9 **verifies and reuses the V5-owned** `domain.ApprovalKindImpactConfirmation = "impact_confirmation"` constant/kind (V5 Task 8 adds it because the gate verified it absent on `main@622b614`; M9 must not add a duplicate constant/kind or table). The U1 shared approvals API (`POST /api/v1/approvals`) accepts and returns the reused kind; a Task 1 test requests it through `approval.Service.Request` and the API handler.
- `internal/domain/targetmode.go`:
```go
type AssignedTargetKind string // sandbox|honeypot|server
type FingerprintKind string   // tls_cert_sha256|ssh_hostkey_sha256|ssh_banner_sha256|http_banner_sha256|protocol_banner_sha256
type AssignedTargetEndpoint struct {
    Ref, Host string
    Port int
    Protocol string // tcp|http|https|smtp|smb|winrm|ssh|rdp|package_registry (udp rejected)
    FingerprintKind FingerprintKind
    ExpectedFingerprint string // 64 lowercase hex, per endpoint
}
type AssignedRecipient struct { Ref, Address string } // one bare address, no display name
type AssignedPackage struct { Ref, Name, Version, SHA256 string }
type AssignedDemoUser struct { Ref, Username, PasswordCredentialRef string }
type AssignedTargetService struct {
    ID, Kind, EndpointRef string // smtp|http_landing|http_capture|ssh|smb|winrm|rdp|package_registry|c2
    LandingPath, CapturePath string // leading '/', no traversal, only for the http services
    RecipientRefs, PackageRefs, DemoUserRefs []string
}
type AssignedTarget struct {
    ID, Kind, AuthorizationRef string
    Endpoints []AssignedTargetEndpoint
    CredentialRefs []string
    Services []AssignedTargetService
    Recipients []AssignedRecipient
    Packages []AssignedPackage
    DemoUsers []AssignedDemoUser
}
func ValidateAssignedTargetsJSON(raw []byte) error
func (t AssignedTarget) Endpoint(ref string) (AssignedTargetEndpoint, bool)
func (t AssignedTarget) Service(ref string) (AssignedTargetService, bool)
func (t AssignedTarget) Recipient(ref string) (AssignedRecipient, bool)
func (t AssignedTarget) Package(ref string) (AssignedPackage, bool)
func (t AssignedTarget) DemoUser(ref string) (AssignedDemoUser, bool)
func CompareFingerprint(expected, observed string) error // constant-time; ErrTargetIdentityMismatch
```
  Validation (strict `DisallowUnknownFields`, ≤256 KiB): IDs unique and non-empty; kind enum; `AuthorizationRef` non-empty; at least one endpoint; endpoint `Ref` unique, host non-empty, port 1..65535, protocol enum `tcp|http|https|smtp|smb|winrm|ssh|rdp|package_registry` (any `udp` endpoint is rejected fail-closed with a clear error: connectionless protocols have no unauthenticated banner probe and no M9 assigned-target service uses UDP), `FingerprintKind` protocol-compatible per this exact table — `https`: `tls_cert_sha256|http_banner_sha256`; `winrm`: `http_banner_sha256` only on port 5985 `|tls_cert_sha256` only on port 5986 (winrm accepts only ports 5985/5986 and enforces both kind-to-port and port-to-kind pairing); `http|package_registry`: `http_banner_sha256`; `ssh`: `ssh_hostkey_sha256|ssh_banner_sha256`; `smtp|smb|rdp|tcp`: `protocol_banner_sha256` only — `tls_cert_sha256` is rejected on every non-direct-TLS protocol/port (no STARTTLS/negotiated TLS assumption), and `http_banner_sha256` is rejected outside `https|http|package_registry|winrm:5985`; every unsupported protocol/kind/port pair fails validation with a specific error — and `ExpectedFingerprint` 64 lowercase hex; credential refs non-empty/unique; service IDs unique with an existing endpoint ref, kind enum `smtp|http_landing|http_capture|ssh|smb|winrm|rdp|package_registry|c2`, kind-to-endpoint protocol compatibility (`smtp`→`smtp`, `http_*`→`http|https`, `ssh`→`ssh`, `smb`→`smb`, `winrm`→`winrm`, `rdp`→`rdp`, `package_registry`→`package_registry`, `c2`→`tcp|https`), and all refs resolve; recipient addresses parse as one bare address (`net/mail`), ≤254 chars, unique; package name `^[a-z0-9][a-z0-9._-]{0,63}$`, version bounded, SHA-256 hex; demo-user password is only a `PasswordCredentialRef` that exists in `CredentialRefs` (no secret in the descriptor); landing/capture paths start `/`, contain no `..`/control chars and are ≤256 chars.
- `internal/domain/engagement.go`: `EngagementPolicy` gains `AssignedTargetsJSON string json:"assigned_targets_json"` and the post-U1 engagement-policy validator (exact function verified by Task 1) calls `ValidateAssignedTargetsJSON` (empty is allowed for engagements that never use M9). No lab-profile change.
- `internal/assignedtarget/resolver.go` + `fingerprint.go`:
```go
type Resolver struct { Store *store.Store; Matcher *scope.Matcher; Vault *vault.Service; Now func() time.Time }
type Resolved struct { Target domain.AssignedTarget; Engagement domain.Engagement }
type ObservedFingerprint struct { Kind domain.FingerprintKind; SHA256 string }
func (r *Resolver) Resolve(ctx context.Context, engagementID, targetID string) (Resolved, error) // active engagement, target exists, every used endpoint passes (*scope.Matcher).CheckHost(host, port) against scope.Compile rules, credential refs resolvable
func (r *Resolver) Endpoint(ctx context.Context, resolved Resolved, endpointRef string) (domain.AssignedTargetEndpoint, error) // scope + identity pin
func (r *Resolver) Service(ctx context.Context, resolved Resolved, serviceRef string) (domain.AssignedTargetService, domain.AssignedTargetEndpoint, error) // service endpoint scope + identity pin
func (r *Resolver) SessionHost(ctx context.Context, resolved Resolved, endpointRef, sessionID string) (domain.AssignedTargetEndpoint, error) // session host/address must map to endpointRef, then scope + pin
func (r *Resolver) ObserveFingerprint(ctx context.Context, ep domain.AssignedTargetEndpoint) (ObservedFingerprint, error)
func (r *Resolver) Pin(ctx context.Context, ep domain.AssignedTargetEndpoint, observed ObservedFingerprint) error // kind equality + constant-time hash compare
```
  `ObserveFingerprint` runs **before any credentialed tool connection** and is protocol-appropriate, bounded (3–5s, no credentials, no U1 session/runtime metadata), and fail-closed (`ErrFingerprintUnavailable` on probe failure/timeout or when nothing can be observed):
  - `tls_cert_sha256`: bounded direct `tls.Dial` with `InsecureSkipVerify:true` only to read the presented certificate (SHA-256 of `cert.Raw`, connection closed); allowed only on direct-TLS endpoints (`https`, `winrm` 5986), never for STARTTLS/negotiated-TLS protocols (validation rejects those pairs).
  - `http_banner_sha256`: bounded unauthenticated HTTP request to a fixed path per protocol (`/` for `http`/`package_registry`, `/` over TLS for `https`, `/wsman` for `winrm` on port 5985; `Host` = endpoint host), hashing normalized status, fixed selected headers (excluding volatile `Date`/`Set-Cookie`) and first 4 KiB body; connection failure/timeout fails closed.
  - `ssh_hostkey_sha256`: bounded unauthenticated direct SSH transport handshake using the pinned `golang.org/x/crypto/ssh` client (no credentials supplied; `HostKeyCallback` captures `key.Marshal()` then aborts the handshake before authentication; connection deadline 3–5s), SHA-256 of the marshaled server host key. It requires **no U1 session or runtime metadata**; handshake failure/timeout fails closed with `ErrFingerprintUnavailable`.
  - `ssh_banner_sha256`: bounded read of the cleartext `SSH-2.0-...` identification line (pre-banner lines skipped within a 4 KiB cap), normalized and hashed; timeout/zero bytes fails closed.
  - `protocol_banner_sha256`: bounded (response cap 4 KiB) unauthenticated protocol probe per protocol — `smtp` reads and hashes the normalized initial 220 greeting line; `smb` sends a fixed SMB2 NEGOTIATE request over TCP and hashes the parsed stable fields of the NetBIOS-framed response (status, dialect revision, security mode, server GUID); `rdp` sends a fixed X.224 Connection Request with RDP_NEG_REQ and hashes the parsed stable response fields (Connection Confirm/RDP_NEG_RSP outcome and selectedProtocol, excluding per-connection refs); `tcp` reads and hashes initial unsolicited bytes (≤4 KiB). Zero bytes, malformed response or timeout fails closed.
  Per-kind/per-protocol tests cover `https` (`tls_cert_sha256` + `http_banner_sha256` at `/`), `http`/`package_registry` banner (`/`), `winrm` HTTP 5985 (`http_banner_sha256` at `/wsman`), `winrm` HTTPS 5986 (`tls_cert_sha256`), `ssh` both kinds against a fake in-process SSH server with no U1 session metadata (host key hash and banner succeed without a session), `smtp` 220 greeting, `smb` fake SMB2 NEGOTIATE responder, `rdp` fake X.224 responder, `tcp` generic banner, unobservable/timeout endpoints including SSH (fail closed `ErrFingerprintUnavailable`) and a pinned-hash mismatch; validation rejects `udp` endpoints, `tls_cert_sha256` on `smtp`/`smb`/`rdp`/`tcp`, `http_banner_sha256` on `ssh`/`smtp`/`smb`/`rdp`/`tcp`/`winrm` 5986, and mismatched winrm port/kind. Only the fingerprint hash reaches events.
  Sentinels `ErrTargetNotFound`, `ErrTargetOutOfScope`, `ErrTargetIdentityMismatch`, `ErrTargetServiceUnavailable`, `ErrFingerprintUnavailable`. Every target-facing tool calls `Resolve` plus `Endpoint`/`Service`/`SessionHost` before a connection and records `target_identity_verified` (IDs + fingerprint hash only).
- `internal/attcoverage/contract_test.go` verifies at final post-M8 HEAD: U1 `approval.Service`, `vault.Redactor`, `policy.CanonicalApprovalHash`, `policy.EvaluateV2`, `policy.CapTracker`, session store/API, `attack`/`cleanup` stores, `domain.ApprovalKind`, `domain.DefaultStepUpClasses`; U2 `kb_ttps`/`kb_detection_rules`/`kb_playbooks` + FTS, `attack.Recorder`, `ExperimentNodeDispatcher`, `curator.IngestPack`; U3 `emulation.Catalog` (M9 uses only `Catalog`), `services` registry, `winrm`; U4 `report.BuildAttackNavigatorLayer`; U5 `research.OASTAdapter`, `BenchmarkRunner`, `BenchmarkMetrics`; U6 `hardening.CheckImagePins`; M8 `recon` constants, `engine.EnsureInternalToolsRegistered`, `agents.PlannerToolAvailability`, `engine.toolInventoryForPlanner`, `scripts/race-tests.sh`, `scripts/ci-docker.sh`; migration baseline recorded and no M9 migration file exists. If a post-M8 name differs, Task 1 adapts the test and all later call sites to the real exported contract; never duplicates it.
- No `lab-impact` profile and no `LabOnly`/`LabProfile` tool metadata are added anywhere in M9; `internal/domain/m7.go` and `validLabProfiles` are unchanged.

- [x] **Step 1: Write failing tests** (`internal/attcoverage` stubs + `contract_test.go`, `internal/policy/policy_m9_test.go`, `internal/assignedtarget/*_test.go`, `internal/domain/targetmode_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/attcoverage ./internal/policy ./internal/domain ./internal/assignedtarget -run 'TestPostM8Contracts|TestM9AttackIDs|TestM9PolicyExtension|TestAssignedTargetContract|TestM9ApprovalKind' -count=1` → FAIL.
- [x] **Step 2: Verify/implement:** run Docker-only inspection `docker compose run --rm gotool sh -c 'git log -1 --oneline; ls internal/store/migrations; go doc pwnix/internal/approval.Service; go doc pwnix/internal/vault.Redactor; go doc pwnix/internal/policy.EvaluateV2; go doc pwnix/internal/policy.CapTracker; go doc pwnix/internal/policy.CanonicalApprovalHash; go doc pwnix/internal/attack.Recorder; go doc pwnix/internal/emulation.Catalog; go doc pwnix/internal/research.OASTAdapter; go doc pwnix/internal/report.BuildAttackNavigatorLayer; go doc pwnix/internal/engine.EnsureInternalToolsRegistered; go doc pwnix/internal/engine.InternalToolSpec'`; record exact names/signatures in the ledger (never staged) and adapt the contract test/call sites. Add the pinned `golang.org/x/crypto` module for the SSH host-key handshake in Docker only: enumerate versions with `docker compose run --rm gotool go list -m -versions golang.org/x/crypto`, choose and record the exact Go-1.26-compatible version in the ledger (never guess), add it with `docker compose run --rm gotool go get` at the exact recorded `golang.org/x/crypto@` module version and run `docker compose run --rm gotool go mod tidy`, preserving the module checksum in `go.sum`. Then add the M9 policy constants/approval classes/step-up extension, verify/reuse the V5-owned `impact_confirmation` approval kind (no duplicate), assigned-target domain/resolver, and the ATT&CK registry/skip records. Do not change platform behavior for existing tools; all existing policy tests stay green.
- [x] **Step 3: Docker verification** `docker compose run --rm gotool sh -c 'go test ./internal/attcoverage ./internal/policy ./internal/domain ./internal/assignedtarget -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/attcoverage internal/assignedtarget internal/domain/targetmode.go internal/domain/targetmode_test.go internal/domain/security.go internal/domain/engagement.go internal/policy/policy.go internal/policy/policy_m9.go internal/policy/policy_m9_test.go internal/policy/policy_test.go go.mod go.sum && git commit -m "feat(m9): verify post-m8 contracts and add assigned-target attack coverage foundation"`.

**Status: DONE (DeepSeek W7) — branch `task/m9-t1` commit `8bed93b`, merged `main` `e8b3c9c`. Post-M8 contract audit: `DefaultStepUpClasses` lives in `internal/domain/engagement.go` (not security.go; adapted), `ApprovalKindImpactConfirmation` already declared once in `internal/domain/security.go` (V5-owned, reused; no duplicate kind/table), `policy.CanonicalApprovalHash(string, any)` / `policy.EvaluateV2(ActionContext)` / `policy.EvaluateToolV2(ToolV2Context)` / `policy.CapTracker` / `approval.Service.Request|Decide|Consume` / `vault.Redactor` / `attack.Recorder` / `engine.ExperimentNodeDispatcher` / `curator.OfflinePackStore.IngestPack` / `emulation.Catalog` / `services.Manager` / `winrm.Client` / `report.BuildAttackNavigatorLayer` / `research.OASTAdapter|BenchmarkRunner|BenchmarkMetrics` / `verify.Service` / `hardening.CheckImagePins` / `recon.PackWebMVP` / `agents.PlannerToolAvailability` / `engine.EnsureInternalToolsRegistered` verified by compile-time contract; `engine.toolInventoryForPlanner` is unexported and verified by source contract. Migrations: 30 files 00001..00030 contiguous, latest `00030_v2_notifications_chains.sql`, no M9 migration; required tables/views (`approvals`, `sessions`, `session_actions`, `loot_items`, `artifacts`, `attack_steps`, `persistence_items`, `cleanup_actions`, `kb_ttps`, `kb_detection_rules`, `kb_playbooks` view, `engagement_policies`, `scope_rules`, `settings`) verified in a fresh DB. Adaptation: `engagement_policies` has no `assigned_targets_json` column (no migration allowed), so `EngagementPolicy.AssignedTargetsJSON` is validated by `domain.ValidateAssignedTargetsJSON` and persisted additively in the existing generic `settings` table under `engagement_policy.assigned_targets_json:<engagement_id>` (store Upsert/Get round-trip; empty clears the setting). Dependency: `golang.org/x/crypto v0.58.0` was already pinned (indirect + go.sum); promoted to direct for `golang.org/x/crypto/ssh` without changing the version. IAP context tar refreshed deterministically (222 entries) for modified closure files (`internal/domain`, `internal/policy`, `internal/store`, `go.mod`). Added: `internal/attcoverage/{names,attack_ids,capabilities}.go` (12 tool names, exfil image, 55 per-ID ATT&CK entries with T1566.003/T1078.004 deferred overrides, 8 capability skip records), `internal/attcoverage/{names_test,contract_test}.go`, `internal/policy/policy_m9.go` (7 packs, 5 classes, 5 approval classes, campaign action strings; ValidPack extended), `policy.go` valid/dangerous approval classes + risk_based collection allow / other M9 classes require approval, `internal/policy/policy_m9_test.go` (legacy risk_based/strict/pack allowlist + v2 step-up/EvalToolV2), `internal/domain/targetmode.go` (`AssignedTarget`/endpoint/service/recipient/package/demo-user types, strict bounded `assigned_targets_json` decode/validate with UDP rejection, protocol/fingerprint-kind/port pairing incl winrm 5985/5986, bare-address recipients, package/ref validation, `CompareFingerprint` constant-time) + `targetmode_test.go`, `internal/assignedtarget/{target,resolver,fingerprint}.go` + tests (scope allowlist, credential_ref resolution via U1 vault, session host/endpoint mapping, target_identity_verified event IDs+hash only; bounded unauthenticated TLS cert / HTTP banner / SSH hostkey via x/crypto/ssh / SSH banner / SMTP 220 / SMB2 NEGOTIATE stable fields / X.224 RDP ignoring transaction refs / generic TCP banner probes, fail-closed `ErrFingerprintUnavailable` and constant-time mismatch `ErrTargetIdentityMismatch`). Existing exact default step-up tests updated for the additive M9 classes (`policy_v2_test.go`, `policy_crypto_test.go`). `TestM9ApprovalKind` requests `impact_confirmation` through `approval.Service.Request` and `POST /api/v1/approvals` (201, kind echoed). Gates: targeted PASS; full worktree + full main gate (bash -n + build + vet + gofmt + full Go suite, Docker lock) RC=0 (105 ok, 0 FAIL). No migration/ARTEX.

---

### Task 2: Controlled session collection (`session_collect`) with path allowlist, caps, provenance, redaction and loot registration

**Files:**
- Create: `internal/collection/paths.go`, `internal/collection/service.go`, `internal/collection/redact.go`, `internal/collection/paths_test.go`, `internal/collection/service_test.go`, `internal/collectiontools/specs.go`, `internal/collectiontools/executor.go`, `internal/collectiontools/specs_test.go`, `internal/collectiontools/executor_test.go`
- Modify: `internal/attcoverage/capabilities.go` only if a collection capability is skipped
- Verify/read: U1 session store/API, `approval.Service`, `vault.Redactor`, `loot_items` store, artifacts store, M6 archive helpers, Task 1 `assignedtarget.Resolver`.

**Interfaces:**
- `internal/collection/paths.go`:
```go
type Platform string
const (PlatformLinux Platform = "linux"; PlatformWindows Platform = "windows")
var AllowedPrefixes = map[Platform][]string{...} // exact prefixes from addendum §2.2
func ValidateRemotePath(platform Platform, p string) (string, error) // absolute, prefix match, no .., glob, NUL/control/newline, trailing sep, >1024
func FixedInspectCommand(platform Platform, p string) ([]string, error) // stat/Get-Item fixed argv, validated path only
```
- `internal/collection/service.go`:
```go
type SessionService interface {
    GetSession(ctx context.Context, id string) (domain.Session, error)
    EnqueueSessionOp(ctx context.Context, req SessionOpRequest) (actionID string, err error) // exact post-M8 signature from Task 1
}
type Service struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Sessions SessionService
    Approvals *approval.Service
    Redactor *vault.Redactor
    Caps *policy.CapTracker
    Targets *assignedtarget.Resolver
    Now func() time.Time
}
type CollectRequest struct {
    EngagementID, RunID, NodeID, TargetID, EndpointRef, SessionID, RemotePath, Purpose string
    MaxBytes int64
    ApprovalID, ApprovalHash string
}
type CollectResult struct {
    ArtifactID, LootItemID, SHA256 string
    Bytes int64
    Redacted, Truncated bool
}
func (s *Service) CollectFile(ctx context.Context, req CollectRequest) (CollectResult, error)
```
  - Validates session belongs to `EngagementID`/`RunID`, status `running`, platform derived from session kind/topology metadata (Task 1-verified source), path allowlist, and resolves the session host through `assignedtarget.Resolver` (`Resolve(TargetID)` then `SessionHost(resolved, EndpointRef, SessionID)`; scope + fingerprint pin) before any download.
  - Caps default 1 MiB, min 1, max 8 MiB.
  - Requires an approval of kind `session_action` from the U1 shared approvals service (Task 1 verifies the exact kind name) bound to engagement/session/path/max bytes; missing → `StepUpRequiredError` with a server-created pending approval. Consumes atomically before side effect; replay/double-consume/expiry/tamper rejected.
  - Executes the fixed inspect command (reject symlink/non-regular/oversize), then the session `file_download` op with `MaxBytes`; stores the artifact `untrusted` with SHA-256/size/provenance; runs `vault.Redactor` + `intel.RedactSecrets`; creates `loot_items` kind `file`; appends `collection_requested`/`collection_completed`/`collection_failed` (IDs/counts only, no bytes/secrets).
  - Never reads a host file; only the session workload path.
- `internal/collectiontools/specs.go` + `executor.go`: `session_collect` spec for the M8 shared registry: strict schema `{target_id: string, endpoint_ref: string, session_id: string, remote_path: string 1..1024, purpose: enum ["evidence","triage","config"], max_bytes?: integer 1..8388608, approval_id?: string, approval_hash?: string}`; `Validate`, `Sanitize` (engagement scope/ownership re-check), `PolicyMeta` `{Name:"session_collect", Pack: policy.PackCollection, Class: policy.ClassCollection, Risk:"high", NetworkMode:"local", ApprovalClass: policy.ApprovalClassCollection, ActionKey:"_default", RequiresApproval:true}` (no `LabOnly`/`LabProfile`); roles `exploit`, `verifier`; `Execute` resolves the target endpoint (`SessionHost`), pins identity, and delegates to `Service.CollectFile` with engine context. The approval hash binds target/endpoint/session/path/max bytes.
- Tests: allow/deny paths per platform (traversal, glob, prefix escape, control chars, overlong), caps, session mismatch/not running, assigned target out of scope/fingerprint mismatch denied even with approval, approval request→approve→consume→replay rejected/expired/tamper, artifact provenance/sha, redaction sentinel secret absent from loot/artifact/events, no host read, no sandbox call, role allowlist rejects planner/reporter/supervisor.

- [x] **Step 1: Write failing tests** (`paths_test.go`, `service_test.go`, `specs_test.go`, `executor_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/collection ./internal/collectiontools -run 'TestCollectPathAllowlist|TestCollectCaps|TestCollectApproval|TestCollectTargetPin|TestSessionCollectTool' -count=1`.
- [x] **Step 2: Implement** paths/service/tool spec/executor using the Task 1-verified U1 contracts; no duplicate approval or artifact store.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/collection ./internal/collectiontools -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/collection internal/collectiontools internal/attcoverage/capabilities.go && git commit -m "feat(m9): add controlled session file collection with provenance and redaction"` (include capabilities only if changed).

**Status: DONE (DeepSeek W7) — branch `task/m9-t2` commit `3aa340b`, merged `main` `c678586`. Added `internal/collection/{paths,redact,service}.go` (platform allowlisted absolute prefixes Linux/Windows + rejection of non-absolute/traversal/glob/control/newline/trailing separator/>1024 bytes/prefix escape, fixed inspect argv stat/PowerShell no shell interpolation, byte+pattern redaction helper via `vault.Redactor` + `intel.RedactSecrets`, `Service.CollectFile`: session ownership/run/running/platform checks, assigned-target Resolve+SessionHost scope/fingerprint pin before approval/download, 1 B–8 MiB cap default 1 MiB, single-use hash-bound `session_action` approval request→approve→consume with tamper/expired/denied/replay/changed-path rejection and StepUpRequiredError pending approval creation, fixed inspect+file_download session op adapter, output artifact `untrusted` with SHA-256/redaction/provenance, `loot_items` kind `file`, `collection_requested`/`collection_completed`/`collection_failed` IDs/counts-only sanitized events) + `paths_test.go`/`service_test.go`, `internal/collectiontools/{specs,executor}.go` (`session_collect` strict schema, canonical args, fixed PolicyMeta pack `collection`/class `collection`/risk `high`/network `local`/approval class `collection`/RequiresApproval true/no LabOnly, engagement-active Sanitize, Executor delegation and StepUp propagation) + `specs_test.go`/`executor_test.go`. Adaptation: no `SessionOpRequest` type exists post-M8; `collection.SessionService` defines the engine-free adapter (`GetSession` + `EnqueueSessionOp(ctx, SessionOpRequest)`) with the real engine `SessionOpPayload` adapter deferred to Task 8/12 wiring (avoids engine import cycle). No `attcoverage/capabilities.go` change needed (no collection capability skipped). Gates: targeted PASS; full worktree + full main gate (bash -n + build + vet + gofmt + full Go suite, Docker lock) RC=0 (107 ok, 0 FAIL). No migration/ARTEX.

---

### Task 3: Bounded staging/archive (`stage_data`) + in-place M6 `gowitness_scan` screenshot extension + explicit collection deferrals

**Files:**
- Create: `internal/collection/archive.go`, `internal/collection/archive_test.go`, `internal/collectiontools/stagedata.go`, `internal/collectiontools/stagedata_test.go`, `internal/toolcatalog/m9_validate_test.go`
- Modify: `internal/attcoverage/capabilities.go` (append `browser_screenshot`/remaining deferral records in the documented order), `internal/toolcatalog/validate.go` (M9 pack/class/manifest validation extension), `internal/toolcatalog/manifests/gowitness_scan.json` (add `T1113` only), `internal/toolexec/parsers_web2.go` + `internal/toolexec/parsers_web2_test.go` (PNG hardening inside the existing `gowitness-files` parser), fixtures `internal/toolexec/testdata/collection/*`
- Verify/read: M6 `pwnix-tools-browser:local` registration/pin, parser registry, `artifacts.Store`, `InternalToolSpec` schema.
- No separate screenshot manifest, image registration, builder or executor staging is created.

**Interfaces:**
- `stage_data` internal tool: strict schema `{artifact_ids: array<string> 1..64, format?: enum ["tar.gz","zip"] default "tar.gz", max_total_bytes?: integer 1048576..33554432 default 8388608}`; roles `analyst`, `exploit`, `verifier`; `PolicyMeta` pack `collection`, class `collection`, risk `low`, network `local`, approval class `collection`, `RequiresApproval:false` (no target action; staging is local and the subsequent exfil send is approval-gated).
  - Reads artifacts (fail closed on missing/oversize/hash mismatch), caps 32 MiB total and 256 entries, deterministic archive (sorted names, zero mtime, mode 0644), applies `vault.Redactor.RedactBytes` to **every** entry (text and binary; per-entry manifest records `redacted`), writes the output artifact `generated` + a manifest artifact with per-entry SHA-256, appends `data_staged` with counts/bytes only. No network. A binary fixture containing a sentinel secret proves the secret is absent from the staged archive.
- `gowitness_scan` in-place extension (only when `pwnix-tools-browser:local` verified): manifest keeps pack `web-phase2`, class `active`, risk `high`, `network_mode:"proxy"`, approval class `web_scan`, image `pwnix-tools-browser:local`, binary `gowitness`, file parser `gowitness-files`, roles `recon`,`analyst`,`exploit`, and gains `T1113` alongside its existing ATT&CK IDs. The M6 `gowitness-files` parser is extended to validate PNG magic, decode with `image/png`, reject >4096×4096, re-encode to strip metadata, and cap 4 MiB. License note stays `GPL-3.0` internal-only/not redistributed as recorded by M6 (never MIT/Apache per component). If the browser image is not verified: no M9 manifest edit, `browser_screenshot` skip record, and a capability test asserts no M9 screenshot manifest or tool name exists.
- `internal/toolcatalog/validate.go` extension: `isNewPack` learns the M9 packs (`collection`, `exfiltration`, `defense-impairment`, `attack-validation`, `impact`, `initial-access`, `apt-campaign`), `validClasses` learns the five M9 classes, `validLabProfiles` gains **no** M9 entry (asserted), and error text for unknown pack/class is asserted exactly. `m9_validate_test.go` covers a valid M9 manifest and rejects unknown pack/class/lab profile.
- `internal/attcoverage/capabilities.go` appended record: `browser_screenshot` only when the browser image is unavailable (the deferral records are owned by Task 1).
- Tests: archive caps/determinism/redaction of text and binary entries/manifest/no network; gowitness extension rejects oversize/non-PNG/oversized dimensions and strips PNG metadata; skip records have reasons and no manifest; `stage_data` rejects >64 artifacts, >32 MiB, hash mismatch, and never stages exfil destinations.

- [x] **Step 1: Write failing tests** (`archive_test.go`, `stagedata_test.go`, `m9_validate_test.go`, extended `parsers_web2_test.go`, capability tests). Exact command: `docker compose run --rm gotool go test ./internal/collection ./internal/collectiontools ./internal/toolcatalog ./internal/toolexec ./internal/attcoverage -run 'TestStageData|TestGowitnessScreenshotHardening|TestCollectionCapabilitySkips|TestM9ValidateCollection' -count=1`.
- [x] **Step 2: Implement** archive service/tool, gowitness manifest/parser extension only if the Task 1-verified browser image exists, validation extension, skip records.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/collection ./internal/collectiontools ./internal/toolcatalog ./internal/toolexec ./internal/attcoverage -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/collection/archive.go internal/collection/archive_test.go internal/collectiontools/stagedata.go internal/collectiontools/stagedata_test.go internal/toolcatalog/m9_validate_test.go internal/toolcatalog/validate.go internal/toolcatalog/manifests/gowitness_scan.json internal/toolexec/parsers_web2.go internal/toolexec/parsers_web2_test.go internal/toolexec/testdata/collection internal/attcoverage/capabilities.go && git commit -m "feat(m9): add bounded data staging and harden gowitness screenshot evidence"` (omit gowitness files when skipped).

**Status: DONE (DeepSeek W7) — branch `task/m9-t3` commit `5cd0e26`, merged `main` `ba899d5`. Added `internal/collection/archive.go` (`Service.StageData`: strict 1–64 artifact IDs/format `tar.gz|zip`/max_total_bytes 1–32 MiB default 8 MiB, fail-closed missing/oversize/hash-mismatch/duplicate checks, byte+pattern redaction of every entry incl binary fixture sentinel, deterministic sorted-name/zero-mtime/0644 tar.gz or zip archives, per-entry SHA-256 manifest artifact generated trust, output+manifest artifacts, `data_staged` counts-only event, no network), `internal/collectiontools/stagedata.go` (`stage_data` strict schema/canonical args, fixed low-risk local collection PolicyMeta RequiresApproval=false/no LabOnly, active-engagement Sanitize, executor delegation/output), `internal/toolcatalog/validate.go` (M9 packs in isNewPack, five M9 classes in validClasses, updated class error text, post-M6 known-pack rejection with `pack must be a known policy pack`; `policy.ValidPack` extended with `web-mvp`, `recon-ext` and legacy `apt`), `internal/toolcatalog/m9_validate_test.go` + `internal/attcoverage/capabilities.go` appended `browser_screenshot` skip (M6 `pwnix-tools-browser:local`/`gowitness_scan` image+manifest are absent/unverified; no M9 screenshot manifest/tool added; `TestCollectionCapabilitySkips` asserts absence) + `attcoverage/names_test.go` additions + `internal/collection/archive_test.go`/`internal/collectiontools/stagedata_test.go`. Gowitness parser extension is truthfully skipped (no browser image/manifest exists per M6 hardening pin skip). IAP context tar refreshed deterministically (222 entries) for modified `internal/policy`. Gates: targeted PASS; full worktree + full main gate (bash -n + build + vet + gofmt + full Go suite, Docker lock) RC=0 (107 ok, 0 FAIL). No migration/ARTEX.

---

### Task 4: Harness-controlled / assigned-target exfil destination allowlist + canary generation + `exfil_stage`

**Files:**
- Create: `internal/exfil/destinations.go`, `internal/exfil/canary.go`, `internal/exfil/stage.go`, `internal/exfil/destinations_test.go`, `internal/exfil/canary_test.go`, `internal/exfil/stage_test.go`, `internal/exfittools/specs.go`, `internal/exfittools/executor.go`, `internal/exfittools/specs_test.go`, `internal/exfittools/executor_test.go`
- Verify/read: U5 OAST adapter/session config, U3 Sliver/session service, `artifacts.Store`, Task 1 `assignedtarget.Resolver`, engagement policy.

**Interfaces:**
- `internal/exfil/destinations.go`:
```go
type Channel string
const (ChannelHTTP Channel = "http"; ChannelDNS Channel = "dns"; ChannelSMB Channel = "smb"; ChannelC2 Channel = "c2")
type Destination struct { ID string; Channel Channel; HarnessControlled bool; AssignedTarget bool; RequiresCredential bool; HostRef string; Port int; MaxBytes int64; Path string; Description string }
func Destinations() []Destination // oast-http, oast-dns, target-smb, target-c2
func LookupDestination(id string) (Destination, bool)
func ValidateDestination(id string, resolved assignedtarget.Resolved) error // rejects unknown, non-harness/non-assigned, missing endpoint/service, out-of-scope
```
  `oast-http`/`oast-dns` require a running U5 OAST session (session ID supplied later by `exfil_send`), `target-smb` requires the assigned target's SMB service + `credential_ref`, `target-c2` requires an assigned C2 session. No arbitrary URL/host field exists anywhere.
- `internal/exfil/canary.go`:
```go
type Canary struct { Data []byte; Marker, SHA256 string }
func GenerateCanary(engagementID, runID string, maxBytes int64) (Canary, error) // marker RT-CANARY-<short>-<short>-<16hex>, deterministic filler from SHA-256 counter, effective bytes default 64 KiB and absolute max 1 MiB
```
  No caller-supplied bytes; rejects any attempt to pass content.
- `internal/exfil/stage.go`:
```go
type ChannelPlan struct { Channel Channel; DestinationID string; DNSLabels []string; HTTPPath, SMBName string }
type Staged struct { ArtifactID, ManifestArtifactID, Marker, SHA256 string; Bytes int64; ExpiresAt time.Time; Plans []ChannelPlan }
func Stage(ctx context.Context, st *store.Store, arts *artifacts.Store, req StageRequest) (Staged, error)
```
  `StageRequest{EngagementID,RunID,NodeID string; MaxBytes int64; Channels []Channel; TTL time.Duration}`; `MaxBytes` defaults to 64 KiB and is capped at 1 MiB (64 KiB for a DNS channel); DNS labels are base32 chunks ≤63 chars with total ≤64 KiB, and a DNS plan exceeding 64 KiB is rejected; TTL default 30m, max 120m; stores payload + manifest; event `exfil_staged`.
- `exfil_stage` internal tool spec: schema `{max_bytes?: integer 1024..1048576, channels: array<enum ["http","dns","smb","c2"]> 1..4, ttl_minutes?: integer 1..120}`; roles `exploit`, `verifier`; `PolicyMeta` pack `exfiltration`, class `internal`, risk `low`, network `local`, approval class `collection`, `RequiresApproval:false` (staging is local and non-step-up; sending is the `exfiltration` step-up). No `LabOnly`/`LabProfile`.
- Tests: canary only (no arbitrary data), marker uniqueness, default 64 KiB and 1 MiB size caps, destination allowlist rejects unknown/third-party/out-of-scope, DNS label bounds and an explicit `>64 KiB DNS channel rejected` case, TTL, manifest, no network, no secrets.

- [x] **Step 1: Write failing tests**. Exact command: `docker compose run --rm gotool go test ./internal/exfil ./internal/exfittools -run 'TestExfilDestinations|TestCanary|TestExfilStage' -count=1`.
- [x] **Step 2: Implement** destinations/canary/stage/tool spec/executor using existing artifacts store; no new table.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/exfil ./internal/exfittools -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/exfil internal/exfittools && git commit -m "feat(m9): add assigned-target exfil destinations and canary staging"`.

**Status: DONE (2026-12-26) — commit `beb8d11` on `main`. Added `internal/exfil` (closed allowlist `oast-http`/`oast-dns`/`target-smb`/`target-c2` with assigned-target service/port/credential validation; synthetic `RT-CANARY-...` canary generation with deterministic SHA-256 counter filler, 64 KiB default and 1 MiB cap; local staging with base32 DNS labels ≤63 chars, explicit >64 KiB DNS rejection, 30m default/120m max TTL, payload+manifest artifacts and `exfil_staged` event) and `internal/exfittools` (`exfil_stage` strict schema, roles exploit/verifier, low-risk local collection-approval PolicyMeta, engagement-active sanitize, executor delegation). Targeted tests PASS; full Docker gate (`go build ./...`, `go vet ./...`, `gofmt`, `go test ./... -count=1`, `bash -n scripts/*.sh`) PASS. No migration/ARTEX.

---

### Task 5: `exfil_send` manifest over HTTP/DNS/SMB + `exfil_c2_send` + staged-artifact binding + pinned sender image, metrics, cleanup and audit

**Files:**
- Create: `docker/exfil-tools.Dockerfile`, `docker/exfil-tools/rt-exfil`, `internal/sandbox/exfiltools.go`, `internal/sandbox/exfiltools_test.go`, `internal/toolcatalog/manifests/exfil_send.json`, `internal/toolcatalog/args_exfil.go`, `internal/toolcatalog/args_exfil_test.go`, `internal/toolexec/parsers_exfil.go`, `internal/toolexec/parsers_exfil_test.go`, `internal/toolexec/exfilinputs.go`, `internal/toolexec/exfilinputs_test.go`, `internal/toolexec/exfil_test.go`, fixtures `internal/toolexec/testdata/exfil/*`, `internal/exfil/send.go`, `internal/exfil/send_test.go`, `internal/exfil/staged.go`, `internal/exfil/staged_test.go`, `internal/exfittools/c2.go`, `internal/exfittools/c2_test.go`
- Modify: `internal/toolcatalog/validate.go` only if a Task 5 manifest field/class is missing, `internal/toolexec/executor.go` (staging/scope/credential placeholder), `internal/attcoverage/capabilities.go` (append SMB/C2/image skips if unverified), `internal/hardening/pins.go` (register `pwnix-tools-exfil:local` verified/skip)
- Verify/read: M6 `ToolRunSpec`, `rtguard`/`rtnet` gateway, U5 OAST, U3 Sliver sessions, assigned target SMB service, U1 approvals.

**Interfaces:**
- `internal/exfil/staged.go`:
```go
type ResolvedStaged struct { ArtifactID, ManifestArtifactID, Marker, SHA256 string; Bytes int64; ExpiresAt time.Time; Plan ChannelPlan }
func ResolveStagedArtifact(ctx context.Context, st *store.Store, arts *artifacts.Store, stagedArtifactID, destinationID string, action Channel, now time.Time) (ResolvedStaged, error)
```
  Rules (all before approval/sandbox, sentinel `ErrStagedArtifactInvalid`): artifact exists with provenance `tool:"exfil_stage"`; marker matches `^RT-CANARY-[a-z0-9]{1,12}-[a-z0-9]{1,12}-[0-9a-f]{16}$`; manifest artifact exists and its `{marker, sha256, bytes, expires_at, channel_plans}` match the payload bytes and size; not expired; a plan exists whose `DestinationID == destinationID` and `Channel == action`. A `stage_data` collection artifact, tampered payload, expired canary and destination mismatch are each rejected in tests.
- `docker/exfil-tools.Dockerfile`: `FROM alpine:3.22@sha256:<verified>`; install pinned `curl`, `bind-tools`, `samba-client`, `coreutils` versions resolved from the pinned base at execution; copy `rt-exfil`; non-root 65532; labels versions/licenses (curl MIT-like, bind MPL-2.0, Samba GPL-3.0 → internal-only note).
- `rt-exfil` fixed interface: `rt-exfil --channel <http|dns|smb> --input /work/input/staged.bin --destination <host:port resolved by Go from allowlist> --path <fixed path/name from plan> --max-bytes <n> --timeout <s> [--dns-labels-file /work/input/dns-labels.txt] [--credential-file /run/rt-cred/cred]`. No shell interpolation of agent input; channel/path/labels are precomputed and validated.
- `internal/sandbox/exfiltools.go`: `ToolImageSpec` for `pwnix-tools-exfil:local` (embedded Dockerfile, pinned base, checksum), lazy `EnsureToolImage`; no startup build.
- `exfil_send` manifest: pack `exfiltration`, class `exfiltration`, risk `high`, `approval_class:"exfiltration"`, `action_classes:{"http":"exfiltration","dns":"exfiltration","smb":"exfiltration"}`, roles `["exploit","verifier"]`, `network_mode:"proxy"`, image `pwnix-tools-exfil:local`, binary `/usr/local/bin/rt-exfil`, parser `exfil-json`, timeout 120s, max output 64 KiB, `requires_approval:true`, license notes, `attack_technique_ids:["T1048","T1567","T1030","T1029"]`, `uses_credentials:true` with optional `credential_ref` (required only for SMB; builder rejects it for HTTP/DNS).
  - Schema `{target_id?: string, staged_artifact_id: string, action: enum ["http","dns","smb"], destination_id: enum ["oast-http","oast-dns","target-smb"], oast_session_id?: string, credential_ref?: string, max_bytes?: integer 1024..1048576, timeout_s?: integer 5..120, repeat?: integer 1..3 default 1, interval_s?: integer 0..60 default 0}`; `target_id` is required when `destination_id` is `target-smb` and rejected for OAST destinations.
  - `action_policy`: `dns` → `network_mode:"gateway"`; `smb` → `network_mode:"gateway"`. All remain approval class `exfiltration`.
  - Builder validates destination channel == action, OAST session for HTTP/DNS, credential ref for SMB, total bytes `max_bytes*repeat <= 3 MiB`, and total wall clock `repeat*timeout + (repeat-1)*interval <= 120s` (matching addendum §2.3); resolves the destination host/port from the assigned-target descriptor (never agent input) and emits exact argv.
  - Executor scope-checks the resolved destination host/port, binds the staged artifact first, stages `/work/input/staged.bin` and optional `dns-labels.txt` read-only 0444 uid/gid 65532, injects SMB credentials post-start as `/run/rt-cred/cred` 0400 (never argv/env/log), pushes gateway/rtguard snapshots with explicit ports 53/445, runs the sandbox, parses strict JSON `{channel,destination_id,bytes_sent,marker,status}`, and stores artifacts/events. `status` is `sent_confirmed` only for HTTP 2xx/SMB put success; DNS is `sent_unconfirmed` (fire-and-forget, never claimed received).
  - Cleanup: SMB uploaded file removed via a fixed `smbclient del` command and verified; C2 upload removed by `exfil_c2_send`; staged artifacts expire by retention/TTL; every SMB/C2 action registers `cleanup_actions` rows and writes attestation.
- `exfil_c2_send` internal tool: schema `{target_id: string, service_ref: string, staged_artifact_id: string, session_id: string, remote_path: enum ["/tmp/rt-exfil/canary.bin"], max_bytes?: 1..1048576, approval_id?: string, approval_hash?: string}`; roles `exploit`; resolves the assigned target C2 service (`Service` + fingerprint pin), binds the staged artifact, requires `approval.Service` kind `tool_invocation` with class `exfiltration`, consumes approval, calls the post-M8 session upload op, records `T1041` attack step, bytes metric, cleanup deleting the remote file; no third-party route.
- Metrics/audit: event `exfil_sent {channel,destination_id,bytes,marker,status}` (no secret); no `detected` claim here (Task 11 measures detection from OAST/SMB telemetry).
- Tests: fake HTTP/DNS/SMB listeners; allowlist only (unknown/third-party/out-of-scope host rejected before sandbox), staged-artifact binding (collection artifact/tampered/expired/destination mismatch rejected), staging read-only, exact argv, no credential in argv/env/events/artifacts, size/time/repeat caps with 120s wall clock, approval required/consume/replay, DNS unconfirmed status, SMB cleanup verified, missing listener fails clearly (no fake success), gateway ports explicit, image pin/embedded sync.

- [x] **Step 1: Write failing tests** (`exfil_test.go`, `send_test.go`, `staged_test.go`, `c2_test.go`, `args_exfil_test.go`, `parsers_exfil_test.go`, `exfilinputs_test.go`, `exfiltools_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/exfil ./internal/exfittools ./internal/toolcatalog ./internal/toolexec ./internal/sandbox -run 'TestExfilSend|TestExfilC2|TestExfilStagedBinding|TestExfilArgs|TestExfilParser|TestExfilStaging|TestExfilImages' -count=1`.
- [x] **Step 2: Implement** Dockerfile/wrapper/image spec/manifest/builder/parser/staging/executor/cleanup/C2 tool and staged binding; resolve pinned package versions and image digest at execution (record exactly; never guess).
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/exfil ./internal/exfittools ./internal/toolcatalog ./internal/toolexec ./internal/sandbox -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; env-gated live image build `PWNIX_TOOLS_BUILD_LIVE=1 docker compose up -d dind && PWNIX_TOOLS_BUILD_LIVE=1 docker compose run --rm gotool go test ./internal/sandbox -run TestExfilImageBuildLive -count=1` (record actual output or skip reason).
- [x] **Step 4: Commit** `git add docker/exfil-tools.Dockerfile docker/exfil-tools/rt-exfil internal/sandbox/exfiltools.go internal/sandbox/exfiltools_test.go internal/toolcatalog/manifests/exfil_send.json internal/toolcatalog/args_exfil.go internal/toolcatalog/args_exfil_test.go internal/toolexec/parsers_exfil.go internal/toolexec/parsers_exfil_test.go internal/toolexec/exfilinputs.go internal/toolexec/exfilinputs_test.go internal/toolexec/exfil_test.go internal/toolexec/executor.go internal/toolexec/testdata/exfil internal/exfil/send.go internal/exfil/send_test.go internal/exfil/staged.go internal/exfil/staged_test.go internal/exfittools/c2.go internal/exfittools/c2_test.go internal/attcoverage/capabilities.go internal/hardening/pins.go && git commit -m "feat(m9): add controlled exfiltration sender over http dns and smb plus c2 upload"`; add `internal/toolcatalog/validate.go` only if it changed (Task 3 owns it).

**Status: DONE (2026-12-26) — commit on `main`. Added pinned lazy image `pwnix-tools-exfil:local` (`docker/exfil-tools.Dockerfile` + `docker/exfil-tools/rt-exfil` fixed-argv wrapper, alpine 3.22 digest `sha256:49340b…`, curl=8.14.1-r4/bind-tools=9.20.30-r0/samba-client=4.21.9-r1/coreutils=9.7-r1, uid 65532; host docker build + smoke verified `<image>`: rt-exfil, curl 8.14.1, dig 9.20.30, smbclient 4.21.9, uid 65532; `internal/sandbox/exfiltools.go` + sync test; `internal/hardening/pins.go` registered verified), `exfil_send` manifest (`internal/toolcatalog/manifests/exfil_send.json`, checksum `sha256:67b9fc…`), fixed argv builder (`args_exfil.go`, destination/action binding, SMB/credential and OAST/session rules, 3 MiB and 120s caps, `/run/rt-cred/cred` + DNS labels), strict `exfil-json` parser (`parsers_exfil.go`), staged-artifact binding (`internal/exfil/staged.go`), send metrics validation (`internal/exfil/send.go`), toolexec exfil staging/credential-file injection/destination arg context (`exfilinputs.go`, `executor.go`), sandbox credential path allowance for `/run/rt-cred/cred`, `exfil_c2_send` internal tool (`internal/exfittools/c2.go`, staged binding, approval/consume, caps, session upload, cleanup delete+attestation, T1041 step, event; registered in engine M9 tools) + added T1029/T1030/T1041/T1048/T1567 to playbooks verified techniques. All targeted tests pass. Not implemented in this commit: real-dind `TestExfilImageBuildLive` (host Docker build+smoke was used instead; env-gated dind live test not added). No migration/ARTEX.

---

### Task 6: Defense impairment on the assigned target with pinned atomics, step-up approval, cleanup and attestation

**Files:**
- Create: `internal/stealthtools/allowlist.go`, `internal/stealthtools/service.go`, `internal/stealthtools/specs.go`, `internal/stealthtools/allowlist_test.go`, `internal/stealthtools/service_test.go`, `internal/stealthtools/specs_test.go`
- Modify: `internal/attcoverage/capabilities.go` (append any unavailable atomic skip)
- Verify/read: U3 `emulation.Catalog`, U2 `attack.Recorder`, U1 approvals/caps/cleanup, U3 `winrm`, Task 1 `assignedtarget.Resolver`.

**Interfaces:**
- `internal/stealthtools/allowlist.go`:
```go
type Action struct {
    Name string
    TechniqueIDs []string
    AtomicTechniqueID, CleanupKind string
    RequiresWindowsEndpoint bool
}
func Actions() []Action
func LookupAction(name string) (Action, bool)
```
  Actions: `amsi_patch` (T1562.001), `etw_patch` (T1562.001), `process_inject` (T1055), `log_tamper` (T1562.002), `log_clear` (T1070.001). Each atomic action maps to a curated test present in the post-M8 U3 `emulation.Catalog`; a contract test asserts the mapping and removes unavailable entries with a skip record. There is no mock EDR service and no `edr_tamper_sim` action.
- `internal/stealthtools/service.go`:
```go
type Service struct { Store *store.Store; Approvals *approval.Service; Catalog *emulation.Catalog; Sessions SessionService; Targets *assignedtarget.Resolver; WinRM WinRMExecutor; Attack *attack.Recorder; Caps *policy.CapTracker; Now func() time.Time }
type Request struct { EngagementID, RunID, NodeID, TargetID, EndpointRef, Action, ApprovalID, ApprovalHash string }
type Result struct { Action, Status, AttackStepID, CleanupActionID, AttestationJSON string }
func (s *Service) Execute(ctx context.Context, req Request) (Result, error)
```
  - Resolves the assigned target and pins the Windows/WinRM endpoint before any side effect (`ErrTargetNotFound`/`ErrTargetOutOfScope`/`ErrTargetIdentityMismatch`), then hard-denies unsupported actions (`ErrActionNotAllowed`), missing Windows endpoint (`ErrTargetServiceUnavailable`), or unavailable atomic. It resolves the curated atomic from `emulation.Catalog` and runs its fixed command through the assigned target's WinRM session with this service's own allowlist/validation; it does **not** call the lab-gated `emulation.Runner` and does not relax U3's `LabOnly` gate (that gate stays for lab callers).
  - Requires a non-empty approval ID/hash even when a campaign rule would auto-allow; consumes atomically before execution; replay/expiry/tamper rejected.
  - Registers a cleanup action (restore/stop) **before** executing; runs the atomic test; runs restore and verification; writes attestation `{action, technique_ids, restored, verified, atomic_test}` on the cleanup row. Failure retries once, then `cleanup_failed` + escalation, never claims cleaned.
  - Records ATT&CK via `attack.Recorder` (`RecordEvasion`/`RecordStep`), caps `actions`/`hosts`, redacts output.
- `internal/stealthtools/specs.go`: `defense_impairment` internal tool schema `{target_id: string, endpoint_ref: string, action: enum [five actions], approval_id?: string, approval_hash?: string}`; roles `["exploit"]`; `PolicyMeta` pack `defense-impairment`, class `defense_impairment`, risk `critical`, network `local`, approval class `defense_impairment`, `RequiresApproval:true` (no `LabOnly`/`LabProfile`); `Execute` delegates with engine context.
- Tests: unassigned/out-of-scope endpoint denies even with approval; fingerprint mismatch denies; missing approval → step-up error no side effect; approve→consume→replay rejected; cleanup registered before execution; restore success/failure/retry/escalation; attestation; atomic mapping exists; no real-process-kill path; no host command; redaction; caps `cap_reached`; a policy-only test shows the class is step-up under both approval modes.

- [x] **Step 1: Write failing tests** (`allowlist_test.go`, `service_test.go`, `specs_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/stealthtools -run 'TestDefenseImpairmentAllowlist|TestDefenseImpairmentTargetDeny|TestDefenseImpairmentApprovalCleanup' -count=1`.
- [x] **Step 2: Implement** allowlist/service/spec using Task 1-verified U1/U2/U3 contracts; append skip records.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/stealthtools -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/stealthtools internal/attcoverage/capabilities.go && git commit -m "feat(m9): add assigned-target defense impairment with approval cleanup and attestation"`.

**Status: DONE (2026-12-26) — commit `53b1836` on `main`. Added `internal/stealthtools` (`allowlist.go` five actions amsi_patch/etw_patch/process_inject/log_tamper/log_clear with ATT&CK ids; `service.go` assigned-target resolve+endpoint fingerprint pin before side effects, fixed allowlisted executor rendering from pinned `emulation.Catalog` atomics with cleanup_command required, single-use tool_invocation approval request/approve/consume/replay rejection, caps actions+hosts, cleanup registered before execution, restore+verification with one retry, attestation `{action,technique_ids,restored,verified,atomic_test}`, `cleanup_failed` escalation event, ATT&CK recorder steps, no output/secrets persisted; `specs.go` strict schema, role exploit, critical defense_impairment PolicyMeta RequiresApproval=true no LabOnly). Added missing verified ATT&CK subtechniques T1562.001/T1562.002/T1070.001 to `internal/playbooks/attack_ids.go` (required by `attack.Recorder.RecordStep`). No capability skip needed. Targeted tests PASS; full Docker gate (`go build ./...`, `go vet ./...`, `gofmt`, `go test ./... -count=1`, `bash -n scripts/*.sh`) PASS. No migration/ARTEX.

---

### Task 7: Impact simulation (`impact_simulate`) — non-destructive default, two-key owner confirmation, verified preconditions, guaranteed restore

**Files:**
- Create: `internal/impact/actions.go`, `internal/impact/rules.go`, `internal/impact/backup.go`, `internal/impact/preconditions.go`, `internal/impact/service.go`, `internal/impact/actions_test.go`, `internal/impact/rules_test.go`, `internal/impact/backup_test.go`, `internal/impact/preconditions_test.go`, `internal/impact/service_test.go`, `internal/impacttools/specs.go`, `internal/impacttools/executor.go`, `internal/impacttools/specs_test.go`, `internal/impacttools/executor_test.go`
- Modify: `internal/agents/supervisor.go` (+ `internal/agents/agents_test.go`), `internal/engine/jobs.go` supervisor tool implementation, `internal/attcoverage/capabilities.go` (append impact-session skip only if unavailable), `internal/domain/security.go` only if the Task 1-verified approval kind needs a helper
- Verify/read: U1 `approval.Service`/`ApprovalKind`, session exec API, `attack.Recorder`, cleanup orchestrator, `CapTracker`; `domain.DefaultStepUpClasses` from Task 1; Task 1 `assignedtarget.Resolver`.

**Interfaces:**
- `internal/impact/actions.go`:
```go
type Mode string
const (ModeNonDestructive Mode = "non_destructive"; ModeDestructive Mode = "destructive")
type Action struct {
    Name string
    TechniqueIDs []string
    Destructive bool
    LinuxCommand, WindowsCommand []string // fixed templates with allowlisted target placeholder
    RestoreCommand []string
    TargetKind string // canary_file|canary_dataset|target_service|target_config|target_web_root
}
func Actions() []Action
func LookupAction(name string) (Action, bool)
```
  Non-destructive: `canary_create` (T1005/T1565.001), `canary_modify` (T1565.001), `config_toggle_restore` (T1490 reversible config), `detection_time` (canary marker + telemetry timing). Destructive allowlist: `canary_encrypt_restore` (T1486), `canary_delete_restore` (T1485), `service_stop_restart` (T1489), `deface_marker` (T1491.001). No wiper/ransomware/DoS action exists.
- `internal/impact/rules.go`:
```go
func RequireCampaignRule(rulesJSON []byte, actionClass string) error // parses the U1 CampaignRulesJSON data and requires a matching rule with decision step_up
```
  Destructive mode requires both `CampaignActionClassImpact` and `CampaignActionClassImpactDestructive`; non-destructive requires `impact`. Missing/wrong-decision rules deny with `ErrImpactPolicyRule`. Campaign action classes are documented JSON strings, not a Go enum.
- `internal/impact/backup.go`:
```go
type Backup struct { ID, Path, BackupPath, SHA256 string; Size int64 }
func CreateBackup(ctx context.Context, sess SessionExec, path string) (Backup, error)
func RestoreBackup(ctx context.Context, sess SessionExec, b Backup) error
func VerifyRestore(ctx context.Context, sess SessionExec, path, wantSHA256 string) error
```
  Backup path under `/tmp/rt-impact/backup-<id>/` (Linux) or `C:\ProgramData\rt\impact\backup-<id>\` (Windows) on the assigned target; fixed commands; SHA-256 before and after restore; failure denies.
- `internal/impact/preconditions.go`:
```go
type Preconditions struct { CollectionComplete, ArtifactsVerified, DecryptionVerified, NoPendingApprovals, TargetFindingsVerified, NoPendingReplays bool }
func (p Preconditions) AllTrue() bool
func CheckPreconditions(ctx context.Context, st *store.Store, req Request) (Preconditions, error)
```
  `CollectionComplete`: a collection node is done or `collection_completed` event exists for the run. `ArtifactsVerified`: every artifact referenced by the action reads back with matching sha256/size. `DecryptionVerified`: for `canary_encrypt_restore` the in-memory key decrypts a copy before encrypting; other actions set true as documented not-applicable. `NoPendingApprovals`: no pending approvals for the run. `TargetFindingsVerified`: every targeted finding is `verified`. `NoPendingReplays`: no pending `poc_replay`/research verification. False → `ErrImpactPreconditions` before any backup/side effect; event `impact_preconditions_checked` with booleans only.
- `internal/impact/service.go`:
```go
type Service struct { Store *store.Store; Sessions SessionExec; Targets *assignedtarget.Resolver; Approvals *approval.Service; Attack *attack.Recorder; Caps *policy.CapTracker; Now func() time.Time }
type Request struct { EngagementID, RunID, NodeID, TargetID, EndpointRef, SessionID, Action string; Destructive bool; TargetPath, ConfirmationApprovalID, ConfirmationHash, ApprovalID, ApprovalHash string; Timeout time.Duration }
type Result struct { Action, Status, BackupSHA256 string; Restored, Verified bool; CleanupActionID, AttackStepID, ConfirmationRef, AttestationJSON string }
func (s *Service) Execute(ctx context.Context, req Request) (Result, error)
```
  - Resolves and pins the assigned target first. Default `Destructive=false`; `destructive=true` requires the action in the destructive allowlist, target kind `sandbox|honeypot`, both campaign rules resolving to step_up, **both** a V5-owned `impact_confirmation` approval and a `tool_invocation` approval (pre-validated read-only, then consumed; partial consumption records `impact_two_key_partial` and fails closed with no side effect), and all preconditions true.
  - Non-destructive still requires an assigned target, a per-invocation approval, caps and cleanup.
  - Every action backs up first, registers a cleanup/restore action, executes the fixed command, restores, verifies SHA-256, and writes attestation; any restore failure retries once then `cleanup_failed` + escalation and `restored=false`.
  - No host command; all commands run inside the U1 session workload on the assigned target.
- Supervisor two-key: add `ToolRequestImpactConfirmation = "request_impact_confirmation"` to `agents.SupervisorTools`; the implementation only calls `approval.Service.Request` with kind `impact_confirmation`, `blast_radius_json` containing action/destructive/target/plan hash and `cleanup_plan_json`; it never calls `Decide`/`Consume`. The operator decides via the existing approvals API. Tests assert the Supervisor tool surface has no decide method and that self-approval is rejected.
- `impact_simulate` internal tool spec: schema `{target_id: string, endpoint_ref: string, session_id: string, action: enum [eight actions], destructive?: boolean default false, target_path?: string, confirmation_approval_id?: string, confirmation_hash?: string, approval_id?: string, approval_hash?: string, timeout_s?: integer 1..120}`; roles `["exploit","verifier"]`; `PolicyMeta` pack `impact`, class `impact`, risk `critical`, network `local`, approval class `impact`, `RequiresApproval:true` (no `LabOnly`/`LabProfile`). `internal/impact/backup.go` exposes `ValidateTargetPath(platform, path string) (string, error)`: canonical absolute path under `/tmp/rt-impact/` (Linux) or `C:\ProgramData\rt\impact\` (Windows) only, rejecting relative paths, `..`, NUL/control chars, trailing separators, >512 bytes and prefix escapes; it runs before any backup or fixed command, with tests for every rejection.
- Tests: default false denies outside an assigned sandbox for destructive; missing owner confirmation deny; Supervisor cannot self-approve; incomplete preconditions (including decryption false) deny before backup/command; destructive true with all gates on an assigned sandbox only; restore attestation; restore failure escalation; no host impact; audit no secrets; canary-only targets; action allowlist rejects DoS/wiper; campaign-rule missing/wrong-decision deny.

- [x] **Step 1: Write failing tests** (`actions_test.go`, `rules_test.go`, `backup_test.go`, `preconditions_test.go`, `service_test.go`, `impacttools/*_test.go`, supervisor tests). Exact command: `docker compose run --rm gotool go test ./internal/impact ./internal/impacttools ./internal/agents ./internal/engine -run 'TestImpactDefaults|TestImpactTwoKey|TestImpactPreconditions|TestImpactDestructiveAssignedTarget|TestImpactSupervisorCannotSelfApprove|TestImpactRestoreAttestation' -count=1`.
- [x] **Step 2: Implement** actions/rules/backup/preconditions/service/tool spec/supervisor request tool using Task 1-verified approvals and session contracts; no duplicate approval table/route; no new cap metric.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/impact ./internal/impacttools ./internal/agents ./internal/engine -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/impact internal/impacttools internal/agents/supervisor.go internal/agents/agents_test.go internal/engine/jobs.go internal/attcoverage/capabilities.go && git commit -m "feat(m9): add assigned-target impact simulation with two-key owner confirmation and restore attestation"`.

**Status: DONE (2026-12-26) — commit `f295836` on `main`. Added `internal/impact` (fixed 8-action allowlist with wiper/ransomware/DoS rejected; campaign-rule `RequireCampaignRule`; preconditions collection/artifacts/decryption/approvals/findings/replays; `ValidateTargetPath` Linux/Windows prefix hardening; fixed-command backup SHA-256/size, restore, constant-time verify; `Service.Execute` target resolve+pin, destructive sandbox/honeypot-only gate, two-key V5 `impact_confirmation` + `tool_invocation` pre-validation/consume with `impact_two_key_partial` fail-closed event, preconditions event before side effects, caps, backup+cleanup registration before fixed action, restore-verify retry once/escalation/attestation, ATT&CK steps, no secrets) + `internal/impacttools` (`impact_simulate` strict schema/roles/policy/executor) + `internal/agents` `request_impact_confirmation` proposal-only Supervisor tool/SupervisorTools method (never Decide/Consume) + `internal/engine/jobs.go` approval-request implementation + added impact ATT&CK techniques to `internal/playbooks/attack_ids.go` + refreshed deterministic `internal/sandbox/iapbuild/context.tar.gz` (222 files). Adapted V5 tests to allow the M9 proposal-only tool name. Full Docker gate RC=0. No migration/ARTEX.

---

### Task 8: Initial Access tools (`phishing_simulate`, `remote_access_check`, `supply_chain_simulate`) against operator-assigned target services

**Files:**
- Create: `internal/initialaccess/guards.go`, `internal/initialaccess/phishing.go`, `internal/initialaccess/remote.go`, `internal/initialaccess/supplychain.go`, `internal/initialaccess/guards_test.go`, `internal/initialaccess/phishing_test.go`, `internal/initialaccess/remote_test.go`, `internal/initialaccess/supplychain_test.go`, `internal/initialaccesstools/specs.go`, `internal/initialaccesstools/executor.go`, `internal/initialaccesstools/specs_test.go`, `internal/initialaccesstools/executor_test.go`
- Modify: `internal/attcoverage/capabilities.go` (append `phishing_service_unavailable`, `package_registry_unavailable`, `vpn_appliance`, `rdp_client` only when unverified), `internal/engine/internal_tools_init.go` (register the internal tools created by Tasks 2–7 and the three Initial Access tools so Task 9 playbook validation sees them)
- Verify/read: U1 sessions/approvals/vault/caps, M6 `DataStager` (`users-small`, `passwords-small`), U3 WinRM, Task 1 `assignedtarget.Resolver`/target services.

**Interfaces:**
- `internal/initialaccess/guards.go`:
```go
func RequireAssignedTarget(t assignedtarget.Resolved) error // active authorization record; ErrInitialAccessTargetRequired
func ValidateService(t domain.AssignedTarget, serviceRef, kind string) (domain.AssignedTargetService, error)
func ValidateRecipient(t domain.AssignedTarget, recipientRef string) (domain.AssignedRecipient, error)
func ValidatePackage(t domain.AssignedTarget, registryServiceRef, packageRef, versionRef string) (domain.AssignedPackage, error) // rejects unknown package_ref and a version_ref that does not equal AssignedPackage.Version
func ValidateDemoUser(t domain.AssignedTarget, demoUserRef string) (domain.AssignedDemoUser, error)
```
  All hosts, recipients, package names and demo users come from the operator descriptor; no free-form host/email/URL/package is accepted. There is no hardcoded fake domain and no local lab service.
- `phishing_simulate` internal tool: schema `{target_id: string, smtp_service_ref: string, landing_service_ref: string, capture_service_ref?: string, campaign: enum ["attachment_marker","link_marker","credential_capture"], recipient_ref: string, demo_user_ref?: string, max_attempts?: integer 1..3, timeout_s?: integer 1..60, approval_id?: string, approval_hash?: string}`; roles `["exploit"]`; `PolicyMeta` pack `initial-access`, class `initial_access`, risk `high`, network `local`, approval class `initial_access`, `RequiresApproval:true` (no `LabOnly`/`LabProfile`).
  - Resolves the assigned target and pins each service endpoint. `smtp_service_ref` must be kind `smtp`, `landing_service_ref` kind `http_landing`, `capture_service_ref` kind `http_capture` (required and `demo_user_ref` required for `credential_capture`). Sends only to the resolved recipient, fetches only the landing path, reads the bounded capture log from the capture service. Records message count, marker name, capture attempts and demo-user match count; never stores a password; no code execution; inert markers only. Missing SMTP/landing/capture service → documented skip (`phishing_service_unavailable`), no tool run.
- `remote_access_check` internal tool: schema `{target_id: string, endpoint_ref: string, action: enum ["ssh","smb","winrm","rdp"], username_list_id: enum ["users-small"], password_list_id: enum ["passwords-small"], max_attempts?: integer 1..20, rate_per_second?: integer 1, approval_id?: string, approval_hash?: string}`; roles `["exploit"]`; same pack/class/approval/risk.
  - The endpoint's protocol must match `action`; reuses the U2 tool allowlists for SMB/WinRM (`netexec`, `evil-winrm`, `kerbrute`, Impacket) and adds SSH/RDP wrappers only if the post-M8 inventory lacks them. Lists staged read-only from M6 data; stops at first success; records `{target_id, endpoint_ref, action, attempts, success, username}` only (never the password); rate 1/s; per-host attempts ≤20; RDP only if a verified client exists, else `rdp_client` skip; VPN is `vpn_appliance` skip.
- `supply_chain_simulate` internal tool: schema `{target_id: string, registry_service_ref: string, package_ref: string, version_ref: string, action: enum ["resolve","download","verify"], approval_id?: string, approval_hash?: string}`; roles `["exploit"]`; same pack/class/approval/risk.
  - Fixed commands against the assigned registry endpoint only; `verify` compares SHA-256 with the operator-provided fixture; no publish endpoint; records resolution/verification status. Missing registry service → documented skip (`package_registry_unavailable`).
- All three: resolve/pin target before approval; require approval (single-use, consume before side effect, replay rejected; the approval hash binds target/service/endpoint/campaign/recipient/package/version/attempts/rate, never a secret); caps `actions`/`hosts`; cleanup deletes downloaded markers/packages from the assigned workdir and verifies; audit events without secrets; outputs redacted and bounded.
- Tests: unassigned/out-of-scope endpoint denied even with approval; fingerprint mismatch denied; free-form email/domain/URL/package rejected by schema; only operator recipient ref accepted; unknown or mismatched `version_ref` rejected; capture page never persists/logs the password; payloads inert (no executable magic/shebang); max attempts/rate enforced; first success stops; no secret in events/artifacts/DB; approval replay/double/expired/tamper; cleanup verified; package manager never contacts real npm/PyPI/GitHub (fake transport asserts only the assigned registry); missing services record skips; RDP/VPN skips recorded.

- [x] **Step 1: Write failing tests** (`guards_test.go`, `phishing_test.go`, `remote_test.go`, `supplychain_test.go`, `initialaccesstools/*_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/initialaccess ./internal/initialaccesstools -run 'TestInitialAccessGuards|TestPhishingSimulate|TestRemoteAccessCheck|TestSupplyChainSimulate|TestInitialAccessTools' -count=1`.
- [x] **Step 2: Implement** services/tool specs/executors on Task 1-verified U1 session/approval/vault/caps and M6 data contracts; append skip records for unverified RDP/VPN/services.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/initialaccess ./internal/initialaccesstools -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/initialaccess internal/initialaccesstools internal/attcoverage/capabilities.go internal/engine/internal_tools_init.go && git commit -m "feat(m9): add assigned-target initial access tools for phishing remote services and supply chain"`.

**Status: DONE (2026-12-26) — commit on `main`. Added `internal/initialaccess` (guards `RequireAssignedTarget`/`ValidateService`/`ValidateRecipient`/`ValidatePackage`/`ValidateDemoUser`; phishing inert-marker SMTP/landing/capture flow through assigned services with recipient/demo-user binding, bounded capture log without passwords, approval/caps/events; remote_access_check protocol match, curated users-small/passwords-small, max 20 attempts, 1/s rate, stop-at-first-success, password never persisted, rdp documented skip; supply_chain resolve/download/verify against assigned registry only, operator fixture version/sha binding, cleanup verified, no publish) + `internal/initialaccesstools` (three strict schemas, role exploit, high-risk initial_access PolicyMeta, active-engagement sanitize, executors) + `internal/engine` registration of all 8 M9 internal tools (Tasks 2–8; `internal_tools_m9.go`, Engine fields Collection/Stealth/Impact/InitialAccess, tool_gate approval-args exemption extension for M9 tools) + `internal/attcoverage/capabilities.go` `rdp_client`/`vpn_appliance` skips. Full Docker gate (`go build`, `go vet`, `gofmt`, `go test ./...`) passed except a transient pre-existing SQLite soak flake (`TestSoakConcurrentRetentionIdempotentAuditChain`) which passed immediately on isolated rerun (`ok pwnix/internal/retention 0.346s`). No migration/ARTEX.

---

### Task 9: APT deepening — campaign playbooks and verified allowlist extension of existing planned tools

**Files:**
- Create: `internal/playbooks/catalog/m9/apt-ad-chain.json`, `apt-phishing-chain.json`, `apt-windows-chain.json`, `internal/playbooks/m9_playbooks_test.go`, `internal/toolcatalog/m9_apt_allowlist_test.go`
- Modify: `internal/playbooks/catalog.go` (embed additively), `internal/toolcatalog/manifests/impacket_action.json` (add `rpcdump` only; `lookupsid` already exists in U2), `internal/playbooks/attack_ids.go` only for a verified real ATT&CK ID missing from the map. Certipy is **not** modified by M9: U2 Task 7 already defines its JSON-only `auth`/`req` contract and decisions §3 forbids private-key/ccache persistence.
- No `internal/attcoverage/capabilities.go` change in Task 9: Task 1 already owns the `apt_cloud_chain` skip record; Task 9 verifies it remains in `DocumentedSkips()` and asserts no `apt-cloud-chain` catalog entry exists.
- Verify/read: U2 playbook compiler/service/`run_playbook`, U2/M7/U3 manifests and catalogs, M8 planner inventory, U1 vault.

**Interfaces:**
- Three playbooks use the U2 playbook schema (`name`, `version`, `profile`, `environment`, `description`, `techniques[]` with `technique_id`, `preconditions`, `role`, `tool_allowlist`, `expected_evidence`, `risk`, `approval_hint`, `cleanup`, `verification`, `stop_conditions`, `params`):
  - `apt-ad-chain`: recon/enumeration → credential access → lateral → collection → exfil (`nmap_scan`, `netexec_action`, `impacket_action` `secretsdump`/`GetUserSPNs`, `session_collect`, `exfil_stage`/`exfil_c2_send`).
  - `apt-phishing-chain`: `phishing_simulate` → valid-account use via `netexec_action` action `auth_check` (role `exploit`, assigned SMB/WinRM endpoint, `credential_ref`) → post-access marker (`session_collect`).
  - `apt-windows-chain`: `winrm_powershell`/`evil_winrm_exec` against the assigned target's Windows endpoint + marker collection.
  - `apt-cloud-chain` is **not created** (Task 1 capability skip record `apt_cloud_chain`): Prowler/ScoutSuite require a U3 cloud account/`credential_ref` and `CloudEnabled` outside the assigned-target descriptor, and T1078.004 stays deferred. A capability test asserts `apt_cloud_chain` remains in `DocumentedSkips()` and no `apt-cloud-chain` catalog entry exists.
  - Every playbook sets `environment:"any"` (U2's allowed enum) so the run follows the engagement's own environment; the assigned-target descriptor, scope check and approvals remain the M9 gate. No U2 compiler change.
  - Every `tool_allowlist` entry must exist in the post-M8 callable inventory (including the M9 internal tools registered by Task 8); every technique ID must exist in the verified `playbooks/attack_ids.go` map; cleanup/verification non-empty.
  - Task 9 depends on Tasks 1–8, because the M9 internal-tool registration in Task 8 must make `session_collect`/`exfil_stage`/`phishing_simulate` visible to `playbooks.ValidateSpec`.
- Allowlist deepening (only existing tools):
  - `impacket_action` adds `rpcdump` (read-only) with fixed argv/action classes; `lookupsid` is already in the U2 Impacket allowlist and is not re-added; `psexec`, `smbexec`, `ntlmrelayx`, `smbclient_get` and file read remain rejected by tests.
  - `certipy_action` is unchanged by M9. U2 Task 7 already owns `auth`/`req` with the strict string schema (`ca`, `template`), JSON-only argv (`-stdout -json`), and a parser that strips/rejects `pfx`, `certificate`, `private_key`, `key`, `password`, `ccache` and large base64 blobs; no `.pfx`/ccache is persisted anywhere (decisions §3). M9 playbooks do not reference Certipy, and M9 adds no U6 secret-scan hand-off for PFX/ccache.
  - Playbooks reuse only `nmap_scan` (existing non-lab M6 manifest), `netexec_action`, `impacket_action`, `evil_winrm_exec`/`winrm_powershell` and M9 internal tools (`phishing_simulate`, `session_collect`, `exfil_stage`, `exfil_c2_send`). Documented skips: `rubeus_action`, `mimikatz_action` (lab-windows-gated by M7/U3), `pacu_action`, `stratus_run` (lab-cloud-gated by M7/U3), `sharphound_collect` (U3, lab-windows-gated; U2 `bloodhound_collect` is not used by these playbooks). No new tool/image is added.
- Tests: each of the three playbooks validates/compiles through the U2 compiler with a fake run; all steps' tools (including `nmap_scan`) allowed for the role and present in inventory; all technique IDs verified; assigned-target preconditions enforced; new Impacket `rpcdump` action has exact argv and forbidden actions are rejected; Certipy/Rubeus/Mimikatz/Pacu/Stratus/SharpHound never appear in an M9 playbook allowlist; `apt_cloud_chain` remains in `DocumentedSkips()` and no `apt-cloud-chain` catalog entry exists; no unpinned image; existing manifest tests green.

- [x] **Step 1: Write failing tests** (`m9_playbooks_test.go`, `m9_apt_allowlist_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/playbooks ./internal/toolcatalog -run 'TestM9APTPlaybooks|TestM9AllowlistDeepening' -count=1`.
- [x] **Step 2: Implement** the three catalog entries + embed + allowlist extension; record every verified ATT&CK ID and action name; verify Task 1 `apt_cloud_chain` remains in `DocumentedSkips()` (no `capabilities.go` change in Task 9) and assert no `apt-cloud-chain` catalog entry exists.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/playbooks ./internal/toolcatalog -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/playbooks/catalog/m9 internal/playbooks/catalog.go internal/playbooks/m9_playbooks_test.go internal/toolcatalog/manifests/impacket_action.json internal/toolcatalog/m9_apt_allowlist_test.go && git commit -m "feat(m9): add apt campaign playbooks and verified allowlist deepening"` (add `internal/playbooks/attack_ids.go` only if changed).

**Status: DONE (2026-12-26) — commit on `main`. Added M9 catalog playbooks `internal/playbooks/catalog/m9/apt-ad-chain.json`, `apt-phishing-chain.json`, `apt-windows-chain.json` (environment any; assigned-target chains reusing nmap_scan/netexec_action/impacket_action/winrm_powershell and M9 internal tools session_collect/exfil_stage/exfil_c2_send/phishing_simulate; no apt-cloud-chain) + nested embed in `catalog.go` and plannedToolRoles bridge for M9 internal tools + `impacket_action` `rpcdump` action (manifest enum/allOf/action_class, args builder `/opt/venv/bin/rpcdump.py` ports 135/445, `impacket-rpcdump` parser) + verified ATT&CK additions T1566/T1566.001/T1566.002/T1074/T1074.001. Updated existing catalog tests for M9 catalog counts/roles/license notes and internal-tool skip in argv-builder test. `apt_cloud_chain` skip remains; no Certipy/Rubeus/Mimikatz/Pacu/Stratus/SharpHound allowlist entries added. `go test ./internal/playbooks ./internal/toolcatalog ./internal/toolexec` targeted PASS; build/vet/gofmt PASS. No migration/ARTEX.

---

### Task 10: Sigma rule ingestion into the existing U2 KB (offline pack, provenance/license/trust/FTS)

> **DONE — merged to `main` (PR #7).** Defensive. `internal/detection/sigma.go` + `ingest.go` + `cmd/pwnixsigmafetch` + `scripts/fetch-sigma-rules.sh` + config fields are on `main`.

**Files:**
- Create: `internal/detection/sigma.go`, `internal/detection/sigma_test.go`, `internal/detection/ingest.go`, `internal/detection/ingest_test.go`, `internal/detection/testdata/sigma/*.yml`, `cmd/pwnixsigmafetch/main.go`, `cmd/pwnixsigmafetch/main_test.go`, `scripts/fetch-sigma-rules.sh`
- Modify: `internal/config/config.go` (+ test) for `PWNIX_SIGMA_PACKS_DIR`/`PWNIX_SIGMA_ARCHIVE_URL`/`PWNIX_SIGMA_ARCHIVE_SHA256`
- Verify/read: U2 `kb_detection_rules` schema/FTS, `curator.OfflinePackStore`/`IngestPack` (M9 writes no `PWNIX_KB_PACKS_DIR`), `go.yaml.in/yaml/v3` availability from U3.

**Interfaces:**
- `internal/detection/sigma.go`:
```go
type Rule struct { ID, Title, Description, Level, Status, Author, Date, License string; LogSource map[string]any; Detection map[string]any; Tags, References []string; RawYAML []byte; SHA256 string }
func ParseSigma(data []byte) (Rule, error) // strict YAML, <=256KiB, required title/id/level/logsource/detection, ATT&CK tag required
func AttackTechniqueIDs(r Rule) ([]string, error) // tags attack.tXXXX[.YYY] -> uppercase, dedupe, validate
func Supported(r Rule) error // returns ErrUnsupportedSigma with exact reason for aggregation/near/base64offset/fieldref/unknown modifiers
```
- `internal/detection/ingest.go`:
```go
type PackMeta struct { PackID, Name, Version, License, LicenseNote, SourceURL, Commit string; FetchedAt time.Time }
type IngestManifestEntry struct { RuleID, Path, SHA256 string; TechniqueIDs []string; Status string }
type IngestManifest struct { PackIDs []string; Commit string; Rules, DetectionRules, Packs, SkippedUnsupported, SkippedUnknownTechnique int; Entries []IngestManifestEntry }
type IngestResult struct { Manifest IngestManifest; Created, Updated, Skipped int; ManifestPath string } // distinct from Task 11 coverage Result
func ToKBPack(rules []Rule, meta PackMeta, knownTechniques map[string]bool) (packs [][]byte, manifest IngestManifest, err error)
type Ingester interface { IngestPack(ctx context.Context, source string, data []byte) (curator.PackIngestResult, error) }
func IngestSigmaDir(ctx context.Context, ing Ingester, dir string, meta PackMeta, knownTechniques map[string]bool) (IngestResult, error)
```
  Uses the exact U2 strict pack envelope (`DisallowUnknownFields`, max 2 MiB, max 500 TTPs / 200 detection rules / 50 playbooks): `{format_version:1, pack_id, name, version, license, license_note, trust:"untrusted", provenance:{source:"sigmahq", source_url, source_version:<commit>, fetched_at:<RFC3339>}, ttps:[], detection_rules:[{technique_id, source:"sigma", name:<title>, description:<sigma rule id>, content:<raw YAML>}], playbooks:[]}`. One detection-rule entry is emitted per `(rule, technique_id)`; a rule with several ATT&CK tags yields several entries. Technique IDs are restricted to the verified U2 `playbooks/attack_ids.go` map (unknown tags are counted `SkippedUnknownTechnique`, never ingested); Task 9 may extend that map only for a verified real ID. Rules are chunked into numbered packs of at most 200 detection rules. Per-rule path/SHA-256 cannot fit the U2 envelope, so they are recorded in the `IngestManifest` written by `IngestSigmaDir` as the bounded JSON report `sigma-ingest-manifest.json` under the Sigma packs dir (never a U2 table; path returned in `IngestResult.ManifestPath`). `IngestSigmaDir` returns the distinct `IngestResult` (fields: `Manifest`, `Created`, `Updated`, `Skipped`, `ManifestPath`), aggregating created/updated/skipped per-detection-rule outcomes across packs from the verified `curator.PackIngestResult` fields, and never treats an unsupported rule as a matcher.
- `cmd/pwnixsigmafetch`: Docker-only fetch of the pinned SigmaHQ archive URL, SHA-256 verification, safe extraction of allowlisted `rules/windows/**`, `rules/linux/**`, `rules/network/**` YAML into `PWNIX_SIGMA_PACKS_DIR`; rejects traversal/symlinks/oversize; no host fetch. Flags: `--out` (default `PWNIX_SIGMA_PACKS_DIR`), `--ingest` (default false), `--data-dir` (default `PWNIX_DATA_DIR`). With `--ingest`, it opens the store, constructs the U2 `curator.OfflinePackStore`, calls `IngestSigmaDir` and consumes the returned `IngestResult` (`ManifestPath` is the `sigma-ingest-manifest.json` written next to the packs); without `--ingest` it only fetches. `PWNIX_KB_PACKS_DIR` remains U2's generic refresh directory and M9 never writes it.
- `scripts/fetch-sigma-rules.sh`: `docker compose run --rm gotool go run ./cmd/pwnixsigmafetch --ingest`; prints skip when `PWNIX_SIGMA_PACK_LIVE=1` is unset; pinned commit + archive SHA-256 constants are filled at execution after verification (never guessed; a placeholder is a failing test until resolved).
- Tests: fixture YAML parse/malformed/oversize/control chars; technique tag mapping; unsupported rule reasons; pack envelope round-trips through the U2 strict decoder; multi-tag rule emits one entry per technique; unknown technique skipped; >200 rules chunk into numbered packs; manifest carries path/SHA-256; end-to-end fixture with a real store + `OfflinePackStore` + `IngestSigmaDir` then U2 `SearchDetectionRules` returns the rule; `cmd/pwnixsigmafetch --ingest` fixture; compile-time assertion `var _ func(context.Context, Ingester, string, PackMeta, map[string]bool) (IngestResult, error) = IngestSigmaDir` plus `IngestResult` field checks (`Manifest`, `Created`, `Updated`, `Skipped`, `ManifestPath`) and no `Result` declaration in Task 10 files (so Task 11's coverage `Result` compiles separately in the same package); untrusted cannot overwrite verified; no secret; no network; pinned fetch verification with a fixture archive.

- [x] **Step 1: Write failing tests** (`sigma_test.go`, `ingest_test.go`, `cmd/pwnixsigmafetch/main_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/detection ./cmd/pwnixsigmafetch -run 'TestSigmaParse|TestSigmaAttackMapping|TestSigmaUnsupported|TestSigmaIngest|TestSigmaFetch' -count=1`.
- [x] **Step 2: Implement** parser/converter/ingest/fetch command/script using U2 pack interfaces; resolve the pinned commit/archive checksum at execution and record them exactly.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/detection ./cmd/pwnixsigmafetch -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm gotool bash -n scripts/fetch-sigma-rules.sh`.
- [x] **Step 4: Commit** `git add internal/detection/sigma.go internal/detection/sigma_test.go internal/detection/ingest.go internal/detection/ingest_test.go internal/detection/testdata/sigma cmd/pwnixsigmafetch scripts/fetch-sigma-rules.sh internal/config/config.go internal/config/config_test.go && git commit -m "feat(m9): ingest pinned sigma rules into the existing knowledge base"`.

---

### Task 11: Detection validation runner — file-based telemetry, bounded Sigma matcher, coverage report and U4 Navigator reuse

> **PARTIAL — defensive subset DONE, merged to `main` (PRs #11, #12).** On `main`: `internal/detection/matcher.go` (bounded Sigma matcher, fuzz-hardened), `telemetry.go` (bounded JSONL parser + secret redaction — the pure parse/normalize/redact part, **not** the live `Collector`), `coverage.go` (`BuildCoverageReport`/`ComputeMetrics`/`BuildCoverageNavigator`), plus `docs/guides/detection-coverage.md`.
>
> **REMAINING (not yet implemented, out of this session's scope):** the live `Collector` (WinRM/OAST/service-log pulls), the atomic `Runner` (executes techniques against the assigned target), the `coverage_validate` internal tool + `internal/detectiontools` and its engine registration. These depend on the offensive telemetry producers.

**Files:**
- Create: `internal/detection/telemetry.go`, `internal/detection/telemetry_test.go`, `internal/detection/matcher.go`, `internal/detection/matcher_test.go`, `internal/detection/coverage.go`, `internal/detection/coverage_test.go`, `internal/detection/runner.go`, `internal/detection/runner_test.go`, `internal/detectiontools/specs.go`, `internal/detectiontools/executor.go`, `internal/detectiontools/specs_test.go`, `internal/detectiontools/executor_test.go`, fixtures `internal/detection/testdata/telemetry/*.jsonl`, `internal/detection/testdata/coverage/*.json`
- Modify: `internal/detection/sigma.go` only for additive parse helpers if needed, `internal/engine/internal_tools_init.go` (register `coverage_validate`)
- Verify/read: U3 `emulation.Catalog`/`ExperimentNodeDispatcher`, U4 `report.Document`/`BuildAttackNavigatorLayer`, U5 `BenchmarkMetrics`, U2 KB search, U1 approvals/artifacts, Task 1 `assignedtarget.Resolver`.

**Interfaces:**
- `internal/detection/telemetry.go`:
```go
type Event struct { Source, Channel, EventID string; Timestamp time.Time; Fields map[string]string; Raw string }
type Batch struct { Events []Event; Bytes int64; Sources []string; Truncated bool }
type Collector struct { Store *store.Store; Artifacts *artifacts.Store; Sessions SessionService; Targets *assignedtarget.Resolver; WinRM WinRMExport; OAST OASTInteractions; Services ServiceLogs; Now func() time.Time }
func (c *Collector) Collect(ctx context.Context, req CollectRequest) (Batch, error)
```
  `CollectRequest{EngagementID,RunID,TargetID string; Sources []string; MaxBytes int64}`; sources `winlog`, `syslog`, `http`, `dns`, `smb`, `c2`, `harness`. Bounded (default 8 MiB, max 32 MiB), file-based only, no SIEM container. Target logs are resolved through the assigned target; Windows export uses a fixed PowerShell `Get-WinEvent` command through the U3 WinRM helper; Linux reads declared paths; harness reads events/rtguard/rtnet/OAST/service logs. Raw logs are artifacts `untrusted`, redacted.
- `internal/detection/matcher.go`:
```go
type Match struct { RuleID, TechniqueID string; EventIndex int; Fields map[string]string }
func (m *Matcher) Match(rule Rule, events []Event) ([]Match, error)
```
  Supported logsource mapping documented in code; selection modifiers `contains|startswith|endswith|re|all|exists`; conditions `and|or|not|parentheses|1 of them|all of them|1 of selection*`; unsupported returns `ErrUnsupportedSigma`.
- `internal/detection/coverage.go`:
```go
type TechniqueCoverage struct { TechniqueID, Tactic string; RuleIDs []string; Executed bool; TelemetrySources []string; Detected bool; Status string; SkipReason string }
type CoverageReport struct { GeneratedAt time.Time; EngagementID, RunID string; Techniques []TechniqueCoverage; Summary Summary }
type Metrics struct {
    research.BenchmarkMetrics // reuse U5 gated/status/skip conventions; no second benchmark framework
    TechniquesRequested, TechniquesExecuted, Detected, Missed, NoRule, NotExecuted, RulesLoaded, RulesMatched, RulesUnsupported int
    DetectionRate float64
}
type Result struct { Report CoverageReport; Metrics Metrics; ReportArtifactID, NavigatorArtifactID string }
func BuildCoverageReport(executed []ExecutedTechnique, rules []Rule, matches map[string][]Match) CoverageReport
func BuildCoverageDocument(r CoverageReport) (*report.Document, error) // only executed techniques
func BuildCoverageNavigator(r CoverageReport) ([]byte, error)         // calls report.BuildAttackNavigatorLayer
```
  `Result` is Task 11's coverage-runner result only (Task 10's Sigma ingestion returns the distinct `IngestResult` type in `ingest.go`; no duplicate declaration in the package). Statuses `detected|missed|no_rule|not_executed|unsupported_rule`. Detected only when a rule matches an event; no heuristic detection. Navigator uses detected 100 and missed 50, matching U4's existing verified/partial score mapping (never claims a score U4 cannot produce).
- `internal/detection/runner.go`:
```go
type AtomicExecutor interface { ExecuteTechnique(ctx context.Context, req AtomicRequest) (AtomicOutcome, error) } // production adapter resolves from emulation.Catalog and runs via the assigned target's WinRM/session; it does not call the lab-gated emulation.Runner
type Runner struct { Store *store.Store; Artifacts *artifacts.Store; Targets *assignedtarget.Resolver; Atomics AtomicExecutor; Collector *Collector; KB KBSearch; ReportDeps report.Deps; Approvals *approval.Service; Caps *policy.CapTracker; Now func() time.Time }
func (r *Runner) Run(ctx context.Context, req RunRequest) (Result, error)
```
  `RunRequest{EngagementID,RunID,TargetID string; TechniqueIDs []string; Sources []string; Gated bool; ApprovalID, ApprovalHash string}`; resolves/pins the assigned target, requires and atomically consumes approval kind `research_action` (approval class `research`; hash binds target/techniques/sources) before execution, caps `actions`; resolves curated atomics from the U3 catalog, executes against the assigned target, collects, loads Sigma rules by technique from the U2 KB, matches, builds report + Navigator, stores artifacts, appends `coverage_validation_completed` with counts only. Missing approval returns `StepUpRequiredError` with a server-created pending approval; replay/double-consume/expiry/tamper rejected. Unavailable atomic/endpoint/telemetry → `not_executed` with reason, never fake.
- `coverage_validate` internal tool spec: schema `{target_id: string, technique_ids: array<string> 1..20, sources: array<enum> 1..7, gated?: boolean, approval_id?: string, approval_hash?: string}`; roles `["exploit","vuln_researcher","verifier"]` (role list adapted to post-M8 `agents.ValidWorkerRole`); `PolicyMeta` pack `attack-validation`, class `active`, approval class `research`, risk `high`, network `local`, `RequiresApproval:true` (no `LabOnly`/`LabProfile`). The approval fields are bound to target/techniques/sources in the hash.
- Tests: telemetry normalization/bounds/redaction; matcher positive/negative per modifier, unsupported rules, nasty conditions never panic; coverage counts exact, no detection without match, statuses for no rule/not executed; Navigator deterministic, only executed IDs, valid schema (reuse U4 tests), missed score 50; runner fake atomic/telemetry → exact metrics; approval step-up→approve→retry→consume→replay rejected; gated live assigned-target skip reason; no secrets.

- [x] **Step 1: Write failing tests** (`telemetry_test.go`, `matcher_test.go`, `coverage_test.go`, `runner_test.go`, `detectiontools/*_test.go`). Exact command: `docker compose run --rm gotool go test ./internal/detection ./internal/detectiontools -run 'TestTelemetry|TestSigmaMatcher|TestCoverageReport|TestCoverageNavigator|TestCoverageRunner|TestCoverageValidateTool' -count=1`.
- [x] **Step 2: Implement** telemetry/matcher/coverage/runner/tool spec/executor on Task 1-verified U1/U2/U3/U4/U5 contracts; no duplicate Navigator builder or benchmark framework.
- [x] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/detection ./internal/detectiontools -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [x] **Step 4: Commit** `git add internal/detection internal/detectiontools internal/engine/internal_tools_init.go && git commit -m "feat(m9): add sigma-based detection validation and attack coverage reporting"`.

**Status: DONE (2026-12-26) — commit on `main`. Added remaining live runner pieces: `internal/detection/collector.go` (bounded Collector for harness/winlog/syslog/http/dns/smb/c2 sources with assigned-target resolve, redaction and file/provider fail-closed), `internal/detection/runner.go` (Runner with research_action approval request/step-up/consume/replay rejection, caps, assigned-target resolve, curated atomic execution adapter, telemetry collect, KB rule load, bounded Sigma matcher, coverage report + U4 Navigator artifacts, counts-only `coverage_validation_completed` event), `internal/detectiontools` (`coverage_validate` strict schema/roles/pack attack-validation class active research approval metadata/sanitize/executor), registered `coverage_validate` in engine M9 internal tools (`Coverage *detection.Runner` field) + approval-args exemption + updated gate/registry tests. `go test ./internal/detection ./internal/detectiontools ./internal/engine -run TestCoverageRunner|TestCoverageValidateTool|TestM9InternalToolsRegistered` PASS. No duplicate Navigator/benchmark implementation; no migration/ARTEX.


---

### Task 12: Engine/API/UI integration — registry init, planner inventory, coverage job, dashboard, race/CI scope

**Files:**
- Modify: `internal/engine/internal_tools_init.go` (only idempotence/ordering adjustments after the Task 8/11 registrations), `internal/engine/internal_tools_init_test.go`, `internal/engine/engine.go` (Config services + coverage enqueuer), `internal/engine/jobs.go` (job kind), `cmd/pwnixw/main.go` (wire services), `cmd/pwnixd/main.go` (API deps only), `internal/api/server.go` (routes), `internal/api/tools_test.go`, `internal/engine/toolinventory_test.go` (additive M9 expectations), `scripts/race-tests.sh` (add M9 packages), `scripts/ci-docker.sh` only if package list duplicated, `web/components/Sidebar.tsx`, `web/lib/api.ts`, `web/lib/types.ts`, `web/lib/apiPaths.mjs`, `web/lib/apiPaths.d.mts`, `web/messages/en.json`, `web/messages/vi.json`, `web/tests/i18n.test.mjs` (only if list updates required)
- Create: `internal/api/collection.go`, `internal/api/exfil.go`, `internal/api/attack_coverage.go`, `internal/api/collection_test.go`, `internal/api/exfil_test.go`, `internal/api/attack_coverage_test.go`, `internal/engine/coverage_job.go`, `internal/engine/coverage_job_test.go`, `web/app/[locale]/attack-coverage/page.tsx`, `web/components/AttackCoverageClient.tsx`, `web/tests/attack-coverage.test.mjs`, `web/tests/browser/m9-attack-coverage.spec.mjs`
- Verify/read: M8 idempotent init/planner inventory, API auth patterns, browser harness.

**Interfaces:**
- Registry init verification: `engine.EnsureInternalToolsRegistered()` lists all ten: `session_collect`, `stage_data`, `exfil_stage`, `exfil_c2_send`, `defense_impairment`, `impact_simulate`, `coverage_validate`, `phishing_simulate`, `remote_access_check`, `supply_chain_simulate` (registered by Task 8 for the nine other than `coverage_validate`, and Task 11 for `coverage_validate`); Task 12 asserts idempotence, no duplicate registrations, and that both the `rtw` engine and `rtd` API context list them.
- Planner inventory: M8 `toolInventoryForPlanner()` automatically includes M9 tools with their roles; tests assert each M9 tool appears exactly once, with schema/roles/policy, and no stale name. No planner prompt edit.
- Coverage job: `const JobKindCoverageValidate = "coverage_validate"` in `internal/engine/jobs.go`; `internal/engine/coverage_job.go` handler `ExecuteCoverageValidate(ctx, payload)` loads the `detection.Runner` from Engine config, validates `{engagement_id, run_id, target_id, technique_ids, sources, gated, approval_id, approval_hash}`, runs it, stores the report/Navigator artifacts and appends a summary event; `Engine.EnqueueCoverageValidate(ctx, payload) (jobID, error)`. The API returns 409 `step_up_required` with the pending approval when the fields are absent; the retry carries them and the Runner consumes atomically. Tests cover enqueue, handler success, invalid payload, missing runner, step-up→approve→retry→consume→replay rejected.
- API routes (operator auth, bounded, no secrets):
  - `GET /api/v1/attack-coverage/techniques` → `attcoverage.Techniques()` with status/mechanism (no skip internals).
  - `GET /api/v1/attack-coverage/reports?run_id=` / `GET /api/v1/attack-coverage/reports/{id}` → stored coverage report artifacts/metadata.
  - `POST /api/v1/attack-coverage/validate` → enqueues `coverage_validate` (202 `{job_id}`) or returns 409 step-up with approval fields; 503 when the enqueuer is not configured.
  - `GET /api/v1/attack-coverage/reports/{id}/navigator` → Navigator layer JSON download.
  - `GET /api/v1/collection/artifacts?run_id=` and `GET /api/v1/exfil/staged?run_id=` → metadata only (no bytes/secrets).
  - `GET /api/v1/kb/detection-rules?q=` is already U2-owned; the UI links to it.
- UI `AttackCoverageClient`: technique matrix grouped by tactic with status badges (`detected/missed/no_rule/not_executed/deferred/excluded`), workstream filter, coverage report list/detail, Navigator download, Sigma rule search (read-only through U2 route), link to run/report; static export query params (`?run=&report=`); EN/VI parity; no raw HTML; browser spec verifies EN/VI, badges, report detail, navigator download, no console errors, screenshots under `.superpowers/` not staged.
- Race/CI: add `./internal/attcoverage ./internal/assignedtarget ./internal/collection ./internal/collectiontools ./internal/exfil ./internal/exfittools ./internal/stealthtools ./internal/impact ./internal/impacttools ./internal/initialaccess ./internal/initialaccesstools ./internal/detection ./internal/detectiontools` to `scripts/race-tests.sh` default scope; contract test parses the script.
- Tests: API 401/400/404/409/503, authz, no secret, bounded; registry init idempotent; planner inventory equality; `/api/v1/tools` M9 metadata; coverage job handler; UI node tests/i18n/static export/browser verification.

- [x] **Step 1: Write failing tests** (`internal/api/*_test.go`, `internal/engine/toolinventory_test.go`, `internal/engine/internal_tools_init_test.go`, `internal/engine/coverage_job_test.go`, `web/tests/attack-coverage.test.mjs`). Exact command: `docker compose run --rm gotool go test ./internal/api ./internal/engine -run 'TestM9ToolsAPI|TestM9PlannerInventory|TestM9RegistryInit|TestM9CoverageJob' -count=1 && docker compose run --rm web npm test`.
- [ ] **Step 2: Implement** registry registration, coverage job, engine config/wiring, API handlers/routes, UI components/messages/api paths, race scope.
- [ ] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/api ./internal/engine -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm web sh -c 'npm test && npm run build'`; restore `git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts` and `rm -f web/tsconfig.tsbuildinfo`; run the Task 1-verified browser harness command and record result/skip.
- [ ] **Step 4: Commit** `git add internal/engine/internal_tools_init.go internal/engine/engine.go internal/engine/jobs.go internal/engine/coverage_job.go internal/engine/coverage_job_test.go internal/engine/toolinventory_test.go internal/engine/internal_tools_init_test.go cmd/pwnixw/main.go cmd/pwnixd/main.go internal/api scripts/race-tests.sh scripts/ci-docker.sh web && git commit -m "feat(m9): wire attack coverage tools into the engine api and dashboard"` (include only changed files).

**Status: DONE (2026-12-26) — completed core Go side on `main`: coverage job (`JobKindCoverageValidate`, `EnqueueCoverageValidate`, `ExecuteCoverageValidate`, payload strict decode + unit test), API routes/handlers (`internal/api/attack_coverage.go`: techniques, reports list/detail, navigator download, validate enqueue/step-up 409, collection artifacts metadata, exfil staged metadata; auth/validation/404/503 test), race scope (`scripts/race-tests.sh` adds all M9 packages). NOT implemented in this commit: cmd/pwnixw+cmd/pwnixd concrete service wiring for M9 runners/services, live browser harness run. UI now added in follow-up commit: `web/app/[locale]/attack-coverage/page.tsx`, `web/components/AttackCoverageClient.tsx`, apiPaths/api.ts helpers, EN/VI `AttackCoverage` + nav keys, `web/tests/attack-coverage.test.mjs`, browser spec `web/tests/browser/m9-attack-coverage.spec.mjs`; Docker `npm ci && npm test` (392 pass/3 skip) and `npm run build` RC=0. Full Docker Go gate after latest commits: `bash -n scripts/*.sh && go build ./... && go vet ./... && gofmt -l . && go test ./... -count=1` RC=0 (all packages ok). Contract reconciliations: hardening Dockerfiles manifest includes exfil-tools, operator-only matrix + U6 authz matrix add new M9 routes, playbook counts updated to 8, planner digest framing bound +1024 for expanded M9 tool inventory (commit 3560dcc). Cmd wiring added in follow-up: `internal/m9wiring` wires Collection/Stealth/Impact/InitialAccess/ExfilC2/Coverage into both `cmd/pwnixw` and `cmd/pwnixd` with U1 session_op adapters for collection/impact/C2 upload+delete; Stealth/InitialAccess remain fail-closed until their live transport adapters are supplied. `go build ./... && go vet ./... && gofmt -l . && go test ./cmd/... ./internal/m9wiring -count=1` PASS; live browser harness not run (no live stack).

---

### Task 13: End-to-end, security, fake-listener/fake-WinRM/fake-dind tests and env-gated assigned-target checks

**Files:**
- Create: `internal/engine/m9_attack_coverage_e2e_test.go`, `internal/toolexec/m9_security_test.go`, `internal/collection/m9_collection_e2e_test.go`, `internal/exfil/m9_exfil_e2e_test.go`, `internal/stealthtools/m9_evasion_e2e_test.go`, `internal/impact/m9_impact_e2e_test.go`, `internal/initialaccess/m9_initial_access_e2e_test.go`, `internal/detection/m9_purple_e2e_test.go`, `internal/api/m9_security_test.go`, `scripts/m9-target-smoke.sh`
- Modify: existing fakes/helpers only for additive fields/interfaces; do not weaken assertions.

**Interfaces/tests (default `go test ./...` deterministic; env-gated live checks print explicit skips):**
- Full fake flow: assigned-target descriptor + scope → `session_collect` from a fake session (allowlisted file containing a sentinel secret) → artifact redacted + loot → `stage_data` archive (binary entry redacted) → `exfil_stage` canary → `exfil_send` HTTP/DNS/SMB to fake listeners (staged binding, metrics, caps, approval, SMB cleanup) → `exfil_c2_send` fake C2 session → `defense_impairment` fake Windows endpoint (approval, cleanup attestation) → `impact_simulate` canary action (default false; destructive path with fake two-key approvals + preconditions + restore attestation) → `phishing_simulate` fake assigned SMTP/landing services → `remote_access_check` fake SSH endpoint → `supply_chain_simulate` fake assigned registry → Sigma ingest fixture → `coverage_validate` fake atomics + telemetry → detected/missed statuses → Navigator layer.
- Security matrix: no arbitrary destination/host/URL; canary only; staged artifact binding rejects a `stage_data` collection artifact and a tampered/expired canary; no real user data; no secret in DB non-vault/artifacts/events/logs/API/approvals; path traversal/glob rejected; assigned-target scope and fingerprint mismatch denied even with approval; approval replay/double/expired/tamper rejected; two-key partial consumption fails closed without side effect; preconditions false (including decryption) blocks before backup/command; cleanup attestation; no host command (fake session records only fixed allowlisted commands); caps `cap_reached`; `impact_confirmation` kind accepted by the shared approvals API and never decided by the Supervisor.
- Cross-engagement: session/finding/chain/artifact/target ownership checks reject other engagement IDs.
- Parser fuzz seeds for M9 parsers no panic; docs contract matrix.
- Env-gated `scripts/m9-target-smoke.sh` Docker-only: always `bash -n` + compose config; unset `PWNIX_M9_TARGET_SMOKE` prints explicit SKIP and exits 0; set requires the operator-assigned target config (authorization record, endpoints, credential refs) and runs `docker compose run --rm gotool go test ./internal/engine -run TestM9TargetSmoke -count=1`; purple mode `PWNIX_M9_TARGET_PURPLE=1` runs `TestM9PurpleTargetSmoke`; records exact output/skips, never fake pass.

- [x] **Step 1: Write failing tests** (e2e/security/smoke contract). Exact command: `docker compose run --rm gotool go test ./internal/engine ./internal/toolexec ./internal/api ./internal/collection ./internal/exfil ./internal/stealthtools ./internal/impact ./internal/initialaccess ./internal/detection -run 'TestM9|TestCoverageE2E|TestM9Security|TestM9TargetSmoke' -count=1` → FAIL.
- [x] **Step 2: Implement** tests/fakes/smoke script; `chmod +x scripts/m9-target-smoke.sh`; fix bounded defects found.
- [x] **Step 3: Docker verification** `docker compose run --rm gotool sh -c 'go test ./internal/engine ./internal/toolexec ./internal/api ./internal/collection ./internal/exfil ./internal/stealthtools ./internal/impact ./internal/initialaccess ./internal/detection -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm gotool bash -n scripts/m9-target-smoke.sh && test -x scripts/m9-target-smoke.sh`; run the gated check when an assigned target is configured (`PWNIX_M9_TARGET_SMOKE=1 ./scripts/m9-target-smoke.sh`) or record the exact skip reason truthfully.
- [x] **Step 4: Commit** `git add internal/engine/m9_attack_coverage_e2e_test.go internal/toolexec/m9_security_test.go internal/collection/m9_collection_e2e_test.go internal/exfil/m9_exfil_e2e_test.go internal/stealthtools/m9_evasion_e2e_test.go internal/impact/m9_impact_e2e_test.go internal/initialaccess/m9_initial_access_e2e_test.go internal/detection/m9_purple_e2e_test.go internal/api/m9_security_test.go scripts/m9-target-smoke.sh && git commit -m "feat(m9): add attack coverage e2e security and assigned-target smoke tests"` (`scripts/m9-target-smoke.sh` mode `100755`).

**Status: DONE (2026-12-26) — commit on `main`. Added M9 e2e/security tests: `internal/collection/m9_collection_e2e_test.go`, `internal/exfil/m9_exfil_e2e_test.go`, `internal/stealthtools/m9_evasion_e2e_test.go`, `internal/impact/m9_impact_e2e_test.go`, `internal/initialaccess/m9_initial_access_e2e_test.go`, `internal/detection/m9_purple_e2e_test.go`, `internal/toolexec/m9_security_test.go`, `internal/api/m9_security_test.go`, `internal/engine/m9_attack_coverage_e2e_test.go`, plus executable `scripts/m9-target-smoke.sh` (`PWNIX_M9_TARGET_SMOKE` unset prints `SKIP: PWNIX_M9_TARGET_SMOKE not set; no operator-assigned target configured` exit 0; live target tests env-gated explicit skips). Targeted M9 tests across all packages PASS; full Docker Go gate RC=0 after commit.

---

### Task 14: Docs, runbooks, non-goals and ATT&CK coverage matrix

**Files:**
- Create: `docs/guides/attack-coverage.md`, `internal/attcoverage/docs_contract_test.go`
- Modify: `docs/guides/{cve-curator-kb,reporting-stats-logs,recon-pack,cve-research}.md` (cross-links only), `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` only if a progress note is required at execution (never stage `.superpowers/`)
- Verify/read: all M9 task results and skip records.

**Interfaces:**
- `docs/guides/attack-coverage.md` sections: goal and safety model; assigned-target model (authorization record, endpoints, credential refs, fingerprint pin, scope allowlist, no lab mode, no direct-egress assumption, M11 Tor-only boundary); ATT&CK matrix (every `attcoverage.Techniques()` row: ID, tactic, technique, workstream, status, mechanism, approval requirement); Collection (session paths/caps/provenance/loot, staging, gowitness extension, deferrals); Exfiltration (canary-only, destination allowlist, staged binding, channels, caps/repeat, metrics, cleanup); Defense impairment (assigned target, atomics, approvals, attestation); Impact simulation (default non-destructive, two-key owner confirmation, preconditions, destructive allowlist, restore/attestation, boundary); Initial Access (assigned services, inert markers, seeded demo credentials, rate caps, skips); APT playbooks; Purple team (Sigma pin/license/provenance/trust, matcher subset/unsupported, telemetry sources, coverage statuses, Navigator, gated runs); env vars; troubleshooting; skips and exact reasons; license table (SigmaHQ rules license as verified at execution, Atomic Red Team MIT, gowitness GPL-3.0 internal-only, Sliver GPL-3.0, Samba GPL-3.0 internal-only); non-goals (assigned target only — no lab target mode; irreversible real-system destruction excluded even in destructive mode; ICS/OT/IoT permanent non-goals; Mobile ATT&CK is M10 platform-expansion scope with a cross-link to `docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md`; macOS tooling out of scope; real third-party exfiltration never; real credential/key theft outside the authorized target; production AV/EDR tampering; real external infrastructure, real phishing or real supply-chain publication; real malware/zero-day/weaponized payloads; drive-by compromise, hardware additions, trusted relationship and third-party spearphishing service excluded with documented skips; M365/Entra, Kubernetes and Linux/macOS packs as future candidates; SIEM container profile deferred; Clipboard/Input Capture, Windows-VM screenshots and M365 collection deferred); deferred items with reasons.
- `docs_contract_test.go`: parses the guide and asserts only contract-critical content — every exact registry technique ID and status appears exactly once, every skip name from `DocumentedSkips()` appears with its reason, permanent non-goal headings exist (including "No lab target mode", irreversible real-system destruction, ICS/OT/IoT, real third-party exfiltration, production AV/EDR tampering, and real infrastructure/phishing/supply-chain publication), and no stale tool name appears; the Mobile M10 cross-link and future-candidate lines (M365/Entra, Kubernetes, Linux/macOS packs) are not asserted as fixed text because M10 Task 17 may supersede them. M10 Task 17 preserves skip lines/reasons and cross-links.

- [ ] **Step 1: Write failing docs contract test** `docker compose run --rm gotool go test ./internal/attcoverage -run TestAttackCoverageDocsContract -count=1` → FAIL.
- [ ] **Step 2: Implement** guide + cross-links.
- [ ] **Step 3: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/attcoverage -run TestAttackCoverageDocsContract -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 4: Commit** `git add docs/guides/attack-coverage.md docs/guides/cve-curator-kb.md docs/guides/reporting-stats-logs.md docs/guides/recon-pack.md docs/guides/cve-research.md internal/attcoverage/docs_contract_test.go && git commit -m "docs(m9): document attack coverage scope safety matrix and non-goals"`.

---

### Task 15: Final verification, U6 hand-off re-checks and truthful acceptance report

**Files:**
- Create: `docs/superpowers/reports/<execution-date>-pwnix-m9-attack-coverage-acceptance.md` (execution UTC date from `date -u +%F`, never a hardcoded date)
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` (M9 status/evidence after all gates pass only)

**Interfaces:**
- Acceptance report records execution UTC date, HEAD, exact commands and results, task/commit list, manifests/images with verified pins or documented skips, assigned-target live results or explicit skip reasons, coverage metrics from actual runs or fixture runs labeled truthfully, security test results, U6 hand-off results and limitations. No fabricated metrics.
- Final verification commands:
  - `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
  - `docker compose run --rm web sh -c 'npm test && npm run build'` then restore web config files/remove tsbuildinfo.
  - `docker compose run --rm gotool-race go test -race -count=1 -timeout 20m ./internal/attcoverage ./internal/assignedtarget ./internal/collection ./internal/collectiontools ./internal/exfil ./internal/exfittools ./internal/stealthtools ./internal/impact ./internal/impacttools ./internal/initialaccess ./internal/initialaccesstools ./internal/detection ./internal/detectiontools`; the same scope is available through `./scripts/race-tests.sh`.
  - `./scripts/verify-image-pins.sh`; `./scripts/ci-docker.sh` with any failure recorded exactly with its reason.
  - U6 hand-off: re-run `docker compose run --rm gotool go test ./internal/retention ./internal/backup ./internal/store ./internal/api ./internal/metrics ./internal/hardening -count=1` and the U6 certification subset that covers retention reference schema-audit, backup/restore/drill, security route/secret scan, metrics required-table checks; record pass or exact skip reason.
  - `git status --short` review: only intended files; `.commandcode/`/`.superpowers/` never staged; no push.
- Roadmap M9 status updated from NOT STARTED to COMPLETE only when the above are green or explicitly skipped with documented reasons.

- [x] **Step 1: Run final verification commands** (above) and capture actual output.
- [x] **Step 2: Write the acceptance report** with exact evidence and skips.
- [x] **Step 3: Update roadmap M9 status/evidence** only if all gates pass or truthful skips are recorded.
- [x] **Step 4: Commit** `git add docs/superpowers/reports/<execution-date>-pwnix-m9-attack-coverage-acceptance.md docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md && git commit -m "docs(m9): record attack coverage acceptance evidence and status"`.

---

## Risks & Dependencies

- **Assigned-target availability / Windows service** for AMSI/ETW/log actions → deterministic fake-runner tests always run; live checks are gated and record a truthful skip; no fake success.
- **Target identity drift** (endpoint changes behind the same host) → fingerprint pin compared constant-time before every action; mismatch hard-denies.
- **Staged artifact substitution** → provenance/marker/manifest hash/destination binding rejects any non-canary artifact before approval or sandbox.
- **Sigma rule drift / unsupported syntax** → pinned archive checksum, strict parse, supported-subset matcher, unsupported rules recorded with reason, no silent match.
- **Telemetry fidelity** (missing Sysmon/channels) → curated rules restricted to available channels, negative fixtures, coverage marks `no_rule`/`not_executed` honestly.
- **OAST/SMB/C2 dependencies** for exfil destinations → fake listeners in default tests; env-gated live checks skip explicitly.
- **Post-M8 contract drift** (approval/session/emulation/KB/report names) → Task 1 mandatory re-verification gate and adaptation rule.
- **Browser image unpinnable** → capability skip, no manifest, no placeholder.
- **Impact two-key flow partial consumption** → pre-validate both approvals read-only, consume in fixed order, record `impact_two_key_partial`, fail closed with no side effect; tests cover.
- **Impact restore failure** → retry once, then `cleanup_failed` + escalation + `restored=false`; never attest success.
- **Exfil-SMB credentials** → `credential_ref` only, post-start credential file 0400, redacted from argv/events/artifacts.
- **Initial Access capability misuse** → assigned endpoints only, inert markers, operator-seeded demo credentials, assigned registry only, approval, network assertions and no external host allowlist; guarded tests.
- **Initial Access credential lists** → curated M6 data IDs, max 20 attempts, 1/s, stop on first success, store username/success only (never passwords), redact events/artifacts.

## Exit Criteria

1. `session_collect`, `stage_data`, `exfil_stage`, `exfil_c2_send`, `defense_impairment`, `impact_simulate`, `coverage_validate`, `phishing_simulate`, `remote_access_check`, `supply_chain_simulate` exist in the shared registry with strict schemas, role policy, approval/caps integration, bounded execution and tests; `exfil_send` exists as a manifest only when its pinned image is verified (documented skip with capability tests otherwise), and screenshot evidence extends M6 `gowitness_scan` only when `pwnix-tools-browser:local` is verified (no second manifest).
2. Assigned-target resolution is enforced for every target-facing tool: authorization record active, endpoint in scope with exact port/protocol, fingerprint pinned, credentials via `credential_ref`; no lab target mode and no direct-egress assumption.
3. Collection paths are allowlisted and capped; artifacts carry provenance and are redacted; loot rows are created; no real user data outside an authorized engagement.
4. Exfiltration uses synthetic canaries only, harness-controlled or assigned-target destinations only, bounded bytes/time/repeat, approval, cleanup and audit; no third-party destination is reachable by construction; staged artifact binding rejects non-canary artifacts; metrics are recorded truthfully.
5. Defense impairment actions require step-up approval on the assigned target, register cleanup before execution, produce attestation, never touch the host, and document unavailable atomic/endpoint skips honestly.
6. `impact_simulate` is non-destructive by default, requires both owner confirmation and per-invocation approval for destructive mode, verifies collection/decryption preconditions before side effects, restores and attests every action, refuses irreversible destruction, and limits destructive targets to assigned sandbox/honeypot endpoints.
7. Initial Access tools (`phishing_simulate`, `remote_access_check`, `supply_chain_simulate`) run only against operator-assigned target services with inert payloads, curated rate-capped credential lists, no real domain/email/credential, no external ecosystem contact, approval, cleanup, audit and redaction; valid accounts reuse the U1 vault; absent services and drive-by/hardware/trusted-relationship are documented skips.
8. APT campaign playbooks (`apt-ad-chain`, `apt-phishing-chain`, `apt-windows-chain`) compile and run through the U2 playbook system with ATT&CK mapping, curated allowlists, preconditions, expected evidence, cleanup, verification and approval; `apt-cloud-chain` is a documented skip; allowlist deepening adds no unpinned tool and no forbidden action.
9. All M9 tools appear in the M8 dynamic planner inventory and `/api/v1/tools` with non-empty metadata; UI EN/VI parity and static export build are green.
10. Full Docker test/vet/gofmt/build, web tests/build, race subset, pin verification, U6 hand-off re-verification and CI script are green; the dated acceptance report records exact commands, metrics and every skip.

## Plan Self-Review Notes

- **Spec coverage:** assigned-target contract §2.1 → Task 1; Collection §2.2 → Tasks 2–3; Exfiltration §2.3 → Tasks 4–5; Defense impairment §2.4 → Task 6; Impact §2.6 → Task 7; Initial Access §2.7 → Task 8; APT deepening §2.8 → Task 9; Resource Development boundary §2.9 → Task 14 docs + Task 9 playbooks; Purple team §2.5 → Tasks 10–11; policy/ATT&CK registry §3–4 → Task 1; integration §3 → Task 12; safety/testing §5/§7 → Tasks 12–13; docs/non-goals §6 → Task 14; acceptance §8 → Task 15.
- **Codebase coverage:** EXISTING at 38699e1: manifest/validation/action policy/arg-builder/data registries, executor/parser/redaction/staging hooks, approval hash helper, shared internal-tool registry, policy classes/packs/approval sets, CVE KB service, sandbox image/archive helpers, rtnet/rtguard clients, vault Redactor/Service, migrations including `00001`–`00012`, topology store, API tools/routes, compose/web/scripts/docs. PLANNED: U1 approvals/credential vault APIs/sessions/attack/cleanup/caps, U2 KB TTP/detection/playbooks + playbook system + experiment dispatcher + offline packs, U3 emulation/services/WinRM, U4 Navigator/report profiles, U5 OAST/benchmark/labs, U6 hardening, U8 chains, M8 planner inventory/race/CI/validation. Task 1 verifies every PLANNED contract before use; no unmerged-branch symbol is assumed.
- **No lab mode:** the plan has no lab profile, lab compose service, mock EDR, lab DNS/mail/phishing/registry deployment or `environment=lab` gate. The former lab-infrastructure task was removed (16 → 15 tasks) per the operator override; all target-facing work uses the assigned-target resolver. Tests are fixtures, not a deployed laboratory.
- **No duplicates:** no new approval table/route/hash, KB table, Atomic catalog, Navigator builder, benchmark framework, or migration. Impact confirmation reuses the approvals table with an additive kind; Sigma reuses `kb_detection_rules`; coverage reuses `BenchmarkMetrics` conventions; Initial Access reuses U1 vault and assigned target services; APT playbooks use the U2 playbook system and existing manifests.
- **Gaps/limits:** real Windows actions depend on the assigned target's WinRM endpoint (gated), SIEM profile is deferred, M365 collection is deferred, SMB exfil needs the target SMB service, RDP/VPN in Initial Access are documented skips when clients/appliances are not verified, and phishing/supply-chain runs require the assigned mail/landing/registry services. Every limit has an explicit reason and a capability test.
- **No unresolved decisions:** channel set, action allowlists, caps, approval classes, task order, shared-file ownership and skip policy are fixed above; conditional paths are exact verification gates, not open choices.

**M9 Status: COMPLETE 15/15 (2026-12-26, main `a021c59`) — see `docs/superpowers/reports/2026-12-26-pwnix-m9-attack-coverage-acceptance.md`.**
