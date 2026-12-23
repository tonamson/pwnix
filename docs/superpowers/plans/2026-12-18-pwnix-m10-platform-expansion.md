# Pwnix M10 — Platform Expansion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand the harness after M9 into Mobile ATT&CK (mandatory first), SaaS/Identity, Kubernetes/containers, Linux/macOS endpoint and ATT&CK coverage measurement, running **only against explicitly assigned targets supplied for the engagement** (assigned partner-provided sandbox tenant, cluster, host, device and operator-provided app artifacts), with strict approvals/scope/vault/redaction, rate caps, cleanup/attestation and honest documented skips. There is **no lab target mode** and no deployed lab/mock infrastructure (no lab compose profile/service, mock tenant server, local cluster, emulator lab, vulnerable-app catalogue, lab DNS/mail sink, mock EDR or lab package registry). ICS/OT (ATT&CK for ICS) and IoT are permanent non-goals: no tool, lab, profile, descriptor, manifest or ATT&CK mapping is planned or implemented.

**Architecture:** M10 executes after `... → U6 → Production hardening → M8 → M9` and before M11. It extends, never duplicates, M6/M7/M8 sandbox manifests/images/registries, the M8 shared internal-tool registry and dynamic planner inventory, M9 `internal/attcoverage`/detection conventions, U1 approvals/policy v2/caps/vault/sessions/cleanup, U2 playbooks/KB TTP/detection and `attack.Recorder`, U3 emulation/services/WinRM, U4 `report.BuildAttackNavigatorLayer`, U5 benchmark conventions, U6 pin manifest, and M8 race/CI scripts. New M10 packages compose those contracts: `internal/domain/platform.go` (single `assigned_sandbox` target mode), `internal/platformtarget` target registry, `internal/mobile`/`mobiletools`, `internal/identitytarget`/`identitytools` validation, `internal/k8starget`/`k8stools`, `internal/endpointtarget`/`endpointtools`, `internal/platformeval`, `internal/platformtools`, `internal/coveragetools`, and `internal/attcoverage` platform extensions. One migration placeholder `000NN_m10_platform.sql` adds `platform_targets`, `mobile_devices` and `mobile_app_authorizations`; all other capabilities reuse existing tables. No new approval table/route/hash, no second ATT&CK registry, no second Navigator builder, no second benchmark framework, no parallel credential route (U1 `GET/POST /api/v1/engagements/{id}/credentials` reused).

**Tech Stack:** Go 1.26 (stdlib + existing chi/goose/modernc sqlite/jsonschema/testify; `go.yaml.in/yaml/v3` is already in `go.mod` as an indirect v3.0.6 dependency at HEAD — Task 9 promotes it to direct if U3 has not already), SQLite WAL + FTS5, Docker Compose, `dind` Docker Engine REST, `rtguard` egress proxy, M6 `rtnet` L3 gateway/DNS for assigned private raw-TCP targets, U1 runtime/sessions/vault/approvals, U2 playbooks/KB, U3 emulation/services/WinRM, Next.js 15 static export + next-intl EN/VI (node:test + existing browser verification harness), Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md`; base spec `docs/superpowers/specs/2026-12-16-pwnix-design.md`; M2/M3 addendum `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md`; V2 spec `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md`; M8 addendum `docs/superpowers/specs/2026-12-18-pwnix-recon-readiness-addendum.md`; M9 addendum `docs/superpowers/specs/2026-12-18-pwnix-attack-coverage-addendum.md` (PLANNED, working tree); M11 addendum `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md`; roadmap `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` (not edited by this plan).

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every Go/web/test/build command runs via `docker compose run --rm gotool ...`, `docker compose run --rm gotool-race ...`, `docker compose run --rm gotool-dind ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`, compiler or red-team binaries. Compose file is `compose.yaml`. Host shell wrappers invoke only Docker/Compose.
- **Never push:** commit completed work task-by-task on `main` with `feat(m10): ...`; never `git push`. Never stage `.commandcode/` (including `.commandcode/taste/taste.md`) or `.superpowers/`; never commit generated `web/out`/`web/.next`/secrets/APKs/IPAs.
- **Post-M9 ordering gate:** M10 executes after M9. Grounding is verified at planning HEAD `38699e1` (working-tree edits from concurrent M6/M7/M9 implementations/documenters ignored; use `git show HEAD:<path>`). Task 1 re-verifies the final post-M9 HEAD and adapts names/paths at the boundary if a contract differs, keeping the semantic contract and failing clearly. Never assume old-plan code exists without verification.
- **Migration rule:** at planning HEAD `38699e1` the applied migrations are `00001_init.sql`–`00012_v2_sessions.sql` (`00010_v2_vault.sql`, `00011_v2_trajectory_knowledge.sql`, `00012_v2_sessions.sql`; 20 embedded manifests). M10 uses placeholder `000NN_m10_platform.sql`; at execution run `ls internal/store/migrations`, select the next free sequential number after **all** applied migrations, and record the mapping in the SDD ledger. Never modify an applied migration. Exact Up/Down SQL and tests are in Task 2. If execution proves the tables unnecessary, document that decision with tests instead of silently skipping.
- **Assigned target only / no lab:** the only target mode is `assigned_sandbox` (`domain.TargetModeAssignedSandbox`; `ParseTargetMode` rejects `lab`, `production` and unknown values). There is no `lab` target mode, lab profile, lab compose profile/service, mock tenant server, local cluster, emulator lab, vulnerable-app catalogue, lab proxy/DNS/mail sink/mock EDR/package registry or lab-only enforcement. Every execution targets explicitly assigned partner-provided infrastructure or operator-provided app artifacts; tests use in-process fakes/`httptest` fixtures and env-gated `PWNIX_ASSIGNED_*` live checks with truthful skips.
- **Reuse, no duplicates:** use M6/M8 manifest/builder/parser/image registries, M8 shared internal-tool registry/planner inventory/race/CI, M9 `internal/attcoverage`/detection conventions, U1 approvals/policy v2/caps/vault/sessions/cleanup and vault credential routes, U2 playbooks/KB TTP/detection and `attack.Recorder`, U3 emulation/services/WinRM, U4 `BuildAttackNavigatorLayer`, U5 benchmark types, U6 pin manifest. Never create duplicate manifests/images/routes/tables, a second ATT&CK registry, a second Navigator builder, a second benchmark framework or a parallel credential route; never edit `internal/engine/kbtools.go` for new internal tools.
- **Approvals/scope:** strict JSON Schema (`additionalProperties:false`), role allowlist, scope pre-check, policy v2/approval/caps. Mobile static is medium + approval; mobile dynamic, identity, Kubernetes and endpoint actions are dangerous step-up classes (`domain.DefaultStepUpClasses()`). All mutations step up. Approval is single-use and hash-bound; preview/hash include prepared target/authorization fields; a target/auth mismatch creates no approval. Replay/double-consume/expiry/tamper are rejected.
- **Secrets:** provider/intel/vault/C2/Telegram tokens, identity tokens/cookies, kubeconfigs, SSH credentials, K8s Secrets/service-account tokens and app secrets never enter sandboxes as plaintext args, stored/normalized argv, approval proposals, events, audit, logs, artifacts, prompts, cache payloads, reports or KB content. `credential_ref` IDs only; `vault.Redactor` + `intel.RedactSecrets` run before persistence. Tool-produced secrets go through `CredentialOutFiles` → `CredentialSink` → vault (never stdout/artifact).
- **No direct egress / M11 dependency:** identity and Kubernetes tools use the existing `proxy` mode (rtguard; M11 later makes the proxy Tor-only) — K8s never uses gateway/raw 6443. Mobile ADB/Frida and endpoint SSH use the existing `gateway`/rtnet private plane (or M11 approved jump/private plane) with explicit scope/port allowlists. M10 assumes no direct egress and no host networking; M11 verifies the final M10 contract and routes raw-TCP assigned private endpoints via its jump/private plane or fails closed.
- **Fail-closed / no fake success:** missing image/pin/checksum/template/flag/provider/tenant/cluster/device/host/scope/approval/credential/precondition → fail clearly or record an explicit documented skip with a capability test; never invent digests/checksums/versions/flags/metrics/ATT&CK IDs; never report skipped live checks as passed.
- **Pinned images:** digest-pinned bases and verified per-architecture SHA-256 for every downloaded binary/archive; no `latest`, `curl|sh`, unverified downloads. Each M10 image is registered in the U6 `internal/hardening/pins.go` manifest as verified or documented skip. Verify-pin-then-document-skip per tool/image.
- **Mobile safety:** analyze only operator-provided/authorized APK/IPA artifacts with an authorization row; dynamic actions only on an authorized assigned device row; no malicious APK development/delivery, no Play Store/App Store scraping, no real user device, no real credentials; no device wipe/factory reset/uninstall; no keylogging/audio/video/location/contacts/SMS/call-log collection; iOS dynamic is a documented skip; no host macOS assumption; no frida-server push/install.
- **Kubernetes safety:** no unassigned cluster, no cloud Kubernetes credentials outside the assigned target, no image push/build/registry credentials, manifest scenario allowlist only, namespace/label allowlist, secret outputs via CredentialSink, cleanup + attestation, no host filesystem access; escape scenarios confined to the assigned cluster node and never host mounts.
- **Identity/endpoint safety:** no unassigned tenant/account/email; exact-host allowlist, HTTPS, tenant match, redirect confinement; no external SMTP/email sending; Linux endpoint only on an assigned host with pinned SSH host key and vault credential; no host scanning.
- **Web/UI:** static export constraints (no new dynamic `[id]` routes outside `[locale]`; query params for selection), EN/VI key parity, existing design system, no `dangerouslySetInnerHTML`, browser verification per existing convention; after every `npm run build` restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`.
- **Race/CI:** M10 packages are added to the M8 `scripts/race-tests.sh` scope and pass through `scripts/ci-docker.sh` (modify `scripts/ci-docker.sh` only if its package list is duplicated); results are recorded truthfully.
- **Keep green:** all M1–M9 and V2 U1–U8 tests stay green; existing test changes only for intentional shared contract updates (catalog counts, planner availability fixtures, approval class sets, docs contracts). M9-owned routes/tests (`internal/api/attack_coverage.go`, `internal/api/attack_coverage_test.go`) are preserved and extended, never replaced.

## Workstreams & Shared-File Sequencing

- **Task 1 first, alone:** post-M9 contract audit + assigned-target mode/policy/ATT&CK platform/skip registry/InputPreparer DI and call-order foundation.
- **Task 2 second, alone:** platform target registry + mobile device/app authorization + the single M10 migration + CredentialSink transport.
- **Mobile block (mandatory first, Tasks 3–6):** Task 3 (static pack) and Task 4 (assigned mobile onboarding + Frida catalog) run in parallel after Task 2; Task 5 (dynamic pack) depends on Tasks 2, 3, 4; Task 6 (ATT&CK mapping/Recorder hook/integration/docs/smoke) depends on Task 5.
- **After Task 6, parallel groups:**
  - **WS-Identity:** Task 7 (assigned-target config + endpoint validation) → Task 8 (tools + identity mapping).
  - **WS-Kubernetes:** Task 9 (assigned-target config + kubeconfig/fingerprint + scenario manifests) → Task 10 (tools + k8s mapping).
  - **WS-Endpoint:** Task 11 (assigned Linux host pack + macOS static-only).
  - **WS-Coverage:** Task 12 (coverage core) → Task 13 (version gate + coverage tool/API/UI/docs contract).
- **WS-Effectiveness:** Task 14 depends on Tasks 8, 10, 13 (metrics need identity/K8s tools and coverage).
- **Integration:** Task 15 depends on Tasks 6–14 (planner/registry/policy/API/UI target configuration).
- **Verification:** Task 16 depends on Task 15; Task 17 depends on Task 16's actual results.
- **Shared-file ownership order:**
  - `internal/policy/policy.go`, `internal/domain/security.go`, `internal/toolcatalog/validate.go`, `internal/domain/platform.go`: Task 1 only. No M10 edits to `internal/domain/m7.go` or `internal/toolcatalog/validate.go` lab profiles.
  - `internal/toolexec/executor.go`, `internal/toolexec/inputprep.go`, `internal/toolexec/netpolicy.go`, `internal/toolexec/attack_hook.go`: Task 1 owns InputPreparer DI/call order/prepared fields/hash/preview + prepared gateway targets + AttackStepHook post-run call site; Task 2 owns the credential-sink collection block only. No later task edits `executor.go`.
  - `internal/sandbox/manager.go` `ToolRunSpec`/`ToolRunResult`: Task 2 only (`CredentialOutFiles` transport); all other tasks use existing fields.
  - `internal/attcoverage/platform_m10.go`: Task 1 only (aggregator/status/skip registry). Per-workstream files `platform_mobile.go`, `platform_identity.go`, `platform_k8s.go`, `platform_endpoint.go` are owned by Tasks 6, 8, 10, 11 respectively; `capabilities_*.go` files are likewise per workstream.
  - `internal/attack/m10_hooks.go` (mapping registry + U2 `attack.Recorder` adapter `M10Hooks`) and `internal/toolexec/attack_hook.go`: Task 1 only. Per-platform mapping files `internal/attack/m10_mobile.go` (Task 6), `m10_identity.go` (Task 8), `m10_k8s.go` (Task 10), `m10_endpoint.go` (Task 11) call `RegisterM10StepMapping` from `init()`; no later task edits `m10_hooks.go` or the executor hook.
  - `internal/attcoverage/coverage.go`/`navigator.go`: Task 12 only; `attack_version.go`/`docs_contract_m10_test.go`: Task 13 only.
  - `internal/api/attack_coverage.go`/`attack_coverage_test.go`: M9-created; Task 13 **Modify** only (preserve M9 routes/tests, add `/platform` routes).
  - `internal/platformtools/register.go`, `internal/api/{m10.go,mobile.go,identity.go,k8s.go}`, `internal/api/server.go`, `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`: Task 15 only.
  - `web/lib/attack-coverage*` and M9 attack-coverage page: Task 13 only; platform settings files + `web/app/[locale]/settings/layout.tsx` + `web/lib/{types.ts,api.ts,apiPaths.mjs,apiPaths.d.mts}` + `web/messages/{en,vi}.json`: Task 13 then Task 15; `web/components/Sidebar.tsx` only if a sidebar entry is needed (Settings group already exists; Settings dropdown/tab in `settings/layout.tsx` is required for Platforms).
  - `scripts/race-tests.sh`/`scripts/ci-docker.sh`: Task 16 only.
  - `scripts/platform-eval.sh`/`cmd/platform-eval`: Task 14 only; `scripts/m10-assigned-smoke.sh`: Task 16 only; `scripts/verify-attack-ids.sh`: Task 13 only.
  - `docs/guides/*`: Task 6 `mobile-platform.md`, Task 13 `attack-coverage-platforms.md`, Task 17 the remaining guides, `docs/guides/attack-coverage.md` supersede/cross-link and cross-links.
- **M11 Tor/egress dependency:** M10's identity/K8s `proxy` seam is the future Tor-only proxy; M10 never builds a `gateway`/direct-egress assumption for them. M10's raw-TCP mobile/endpoint tools use the `gateway` private plane; M11 Task 1 verifies the final M10 contract and routes such assigned private targets via its documented jump/private plane or fails closed (`private_target_requires_jump`). No M10 tool assumes direct public egress.

## Codebase & Contract Grounding (planning HEAD `38699e1`)

Labels: **EXISTING** = verified at committed HEAD `38699e1` (working-tree changes from concurrent implementers/documenters ignored; use `git show HEAD:<path>`); **PLANNED** = dependency from a named prior-phase plan with exact contract and an execution-time verification gate (Task 1); **M10-NEW** = created by this plan (not assumed to exist before its task). Line numbers are intentionally omitted in favor of symbol names where lines can drift; Task 1 records exact current signatures. M6 Task 10 (web2/OAST) and the M7 cloud runner are landed at HEAD `38699e1`.

### Existing verified (HEAD `38699e1`)

| Path / symbol | Verification | M10 usage / note |
|---|---|---|
| `internal/store/migrations/00001_init.sql`…`00012_v2_sessions.sql` | EXISTING; 12 applied migrations at HEAD including `00009_v2_topology.sql`, `00010_v2_vault.sql`, `00011_v2_trajectory_knowledge.sql`, `00012_v2_sessions.sql` | M10 adds `000NN_m10_platform.sql` after all applied migrations; never edits these. |
| `internal/store/store.go` `//go:embed migrations/*.sql`, `Open`, goose base FS/`goose.UpContext` | EXISTING | New migration is embedded automatically; tests use `goose.Up/Down`. |
| `internal/store/usage.go` `SumUsageTokensByRun(ctx, runID) (int64,error)` | EXISTING | Effectiveness metrics read token usage from here, never invoker-supplied. |
| `internal/vault/service.go` `Service`, `AddCredential`, `Resolve`, `ListMasked`, `Revoke`, `RecordUse`, `AddLootItem`, `UpdateLootItem`, `ListLootMasked`; `internal/vault/redactor.go` `Redactor`, `NewRedactor`, `AddSecret`, `RedactString`, `RedactBytes`, `MaskSecret` | EXISTING at `38699e1` | Target credentials/tokens are sealed here; only `credential_ref` IDs leave. U1 session/vault tables are EXISTING (`00010_v2_vault.sql`, `00012_v2_sessions.sql`). |
| `internal/domain/vault.go` `Credential`, `LootItem`, `SecretUse` | EXISTING | Reuse for identity tokens, kubeconfigs, SSH credentials and mobile app secrets; no parallel store. |
| `internal/domain/m7.go` `LabProfile`, `LabProfileCloud`, `LabProfileIsolated`, `LabProfileWindows`, `Valid`, `ValidLabProfile`, `ValidateLabProfiles`, `LabProfilesFromJSON`, `LabSettings`, `LabService` | EXISTING | M10 adds **no** lab profiles and does not edit this file; M9 adds no lab profile and does not change `internal/domain/m7.go`/`validLabProfiles` (Task 1 verifies this at post-M9 HEAD). |
| `internal/domain/engagement.go` `Engagement`, `EngagementPolicy` (incl `Environment`, `LabProfiles`, `L3GatewayEnabled`, `CloudEnabled`, `Phase3Enabled`); PLANNED M9 adds only `AssignedTargetsJSON`/`ValidateAssignedTargetsJSON` | EXISTING | Target assignment lives in `platform_targets`; no lab profile enablement for M10; M9 adds no lab profile and does not modify `domain/m7.go`/`validLabProfiles`. |
| `internal/policy/policy.go` classes/packs, `validApprovalClasses`, `dangerousApprovalClasses`, `ValidApprovalClass`, `IsDangerousApprovalClass`, `ToolMeta`, `Evaluate` | EXISTING at `38699e1`; no `mobile`/`identity`/`kubernetes`/`endpoint` classes or packs | Task 1 appends M10 classes/packs/approval classes in `policy_m10.go` and the two sets; keeps `Evaluate` behavior for existing tools; also updates `domain.DefaultStepUpClasses()` additively for v2. |
| `internal/toolcatalog/catalog.go` `Manifest`, `Load`, `Get`, `List`; 20 embedded manifests (`bloodhound_collect`, `certipy_action`, `cloud_enum_scan`, `gitleaks_scan`, `http_fetch`, `impacket_action`, `kerbrute_enum`, `naabu_scan`, `nikto_scan`, `nmap_scan`, `osv_scanner`, `pacu_action`, `poc_runner`, `prowler_scan`, `scoutsuite_scan`, `stratus_run`, `trivy_scan`, `trufflehog_scan`, `vulnx_query`, `vulnx_scan`) | EXISTING at `38699e1` | M10 adds mobile/identity/k8s/endpoint manifests; Task 1 records `DisallowUnknownFields` behavior and exact JSON fields before writing any. |
| `internal/toolcatalog/validate.go` `checksumPattern`, `attackTechniqueIDPattern`, `validClasses`, `validRisks`, `validNetworkModes`, `validRoles`, `validLabProfiles`, `isNewPack`, `Validate`, `validateManifestPolicy`, `compileInputSchema`, `validateActionPolicy`, `validateVariantPolicy`, `validateAttackTechniqueIDs` | EXISTING; `isNewPack` covers `apt-internal|web-phase2|curated-data|cloud|phase3`; `validLabProfiles` covers `lab-cloud|lab-isolated|lab-windows` | Task 1 extends `validClasses` with M10 classes and `isNewPack` with M10 packs; **no** lab profile additions. Reuses validators, no duplicate helpers. |
| `internal/toolcatalog/actionpolicy.go` `EffectiveActionPolicy`, `EffectivePolicy` alias, `ActionPolicyForManifest` | EXISTING | M10 uses `action_classes`/`ActionPolicy` for fixed action classes; no `target_mode` variant policy is needed (single assigned mode). Task 1 records exact return type at post-M9 HEAD. |
| `internal/toolcatalog/registry.go` `RegisterArgBuilder`, `BuildArgs`; `internal/toolcatalog/args.go` builtin switch | EXISTING | M10 registers builders in `args_mobile.go`/`args_mobile_dynamic.go`/`args_identity.go`/`args_k8s.go`/`args_endpoint.go` via `RegisterArgBuilder`; no builtin-switch edits. |
| `internal/toolexec/registry.go` `CollectedFile`, `FileParserFunc`, `RegisterParser`, `ParseToolOutput`, `ParseToolOutputWithRedactor`, `RegisterFileParser`, `ParseToolOutputFiles`, `ParseToolOutputFilesWithRedactor` | EXISTING | M10 registers strict parsers per tool; file parsers keyed by tool name. |
| `internal/toolexec/executor.go` `Execute`, `requestApproval`, `resolveApprovedInvocation`, `prepareRun`, `buildScopeCheck`, `computeInvocationHash`, `SandboxRunner`; `internal/toolexec/credentials.go` `CredentialResolver`/`CredentialMaterial`; `internal/toolexec/netpolicy.go` `gatewayTargetArgKeys` | EXISTING; `prepareRun` currently runs after approval/hash; `ToolRunSpec.Env` currently `nil`; no InputPreparer/CredentialSink | Task 1 moves `PrepareToolInput` before policy/approval/hash/preview, wires `Env`/`CollectFiles`/prepared fields/targets, and adds optional Recorder hook; Task 2 adds credential-sink transport/collection. |
| `internal/approvalhash/approvalhash.go` `Compute`, `Binding` | EXISTING | Canonical approval hash reused; Task 1 extends `Binding.Extra`/prepared fields, never a second hash. |
| `internal/sandbox/manager.go` `GuardEndpoint`, `NetworkInfo`, `ToolRunSpec` (`Files`, `CollectFiles`, `ReadOnlyFiles`, `CredentialFiles`, `MemoryBytes`, `NanoCPUs`, `PidsLimit`, `Offline`, `Gateway`, `Env`), `ToolRunResult`, `RunTool`, `EnsureImages`, `EnsureGuard`, `EnsureEngagementNetwork`, `EnsureResearchNetwork`, `EnsureOfflineNetwork` | EXISTING; `RunTool` collects only `/work/out` via `CollectFiles` (max 8/4 MiB/12 MiB); no `/work/secret-out` | Task 2 adds bounded `CredentialOutFiles` transport/collection/cleanup/tests; no secret via `CollectedFiles`/parsers/artifacts. |
| `internal/sandbox/toolimages.go` `ToolImageSpec`, `RegisterToolImage`, `LookupToolImage`, `EnsureToolImage` | EXISTING; `Checksum` must be `sha256:<64 lowercase hex>` | Every M10 image registers here with verified checksum or documented skip. |
| `internal/sandbox/web2tools.go` `defaultWeb2ToolsImage`, `defaultBrowserToolsImage`, `ToolCapabilitySkip`, `SkippedToolCapabilities` | EXISTING | Pattern for M10 skip records; do not modify this file. |
| `internal/sandbox/cloudrunner.go` (`CloudRunDir`, cloud runner) and `internal/sandbox/{apttools,cloudtools,datapack,oastimage}.go` image constants (netguard guard helper has no image constant) | EXISTING; M7 cloud runner landed | Canonical image names M10 must not collide with; reference for post-start secret injection, not duplicated. |
| `internal/engine/internal_tools.go` `InternalToolSpec`, `InternalToolRequest`, `InternalToolResult`, `RegisterInternalTool`, `LookupInternalTool`, `ListInternalTools`, `InternalToolSpecsForRole`, `registerBuiltinInternalTools`, `init` | EXISTING registry at `38699e1`; PLANNED M8 `EnsureInternalToolsRegistered` | M10 tool packages register via their `Register() error` and `platformtools.RegisterAll` at Task 15; no `kbtools.go` edits. |
| `internal/agents/agents.go` role constants (`RoleSupervisor`…`RoleCurator`), `ValidWorkerRole`, worker role list | EXISTING (roles incl `recon`, `analyst`, `exploit`, `verifier`; U5 adds more roles PLANNED) | M8 dynamic inventory replaces hardcoded prompt list; M10 only tests that its tools appear across all post-M9 `ValidWorkerRole` roles. |
| `internal/scope/scope.go` `MatchResult`, `Compile`, `Matcher.CheckURL`, `Matcher.CheckHost`, `HasIPAllowRules` | EXISTING | M10 uses `CheckURL`/`CheckHost`; no new matcher unless M8 added `CheckHostAnyPort` (then reuse). |
| `internal/rtnet/client.go` `AdminClient`, `NewAdminClient`, `Health`, `PushPolicy`, `AuditSince`; `internal/rtnet/snapshot.go` `PolicySnapshot`, `ValidateSnapshot` | EXISTING | Gateway-mode M10 tools (mobile/endpoint raw TCP) reuse this client; identity/K8s use `proxy` mode; no second admin client. |
| `internal/labrunner/runner.go` `Runner`, `ValidateImageRef`; `internal/labrunner/dind.go` `EnsureImage`; `internal/labrunner/{wine,notconfigured}.go`; `internal/labservice/descriptors.go` `ServiceDescriptor`, `ValidateDescriptor`, `Phase3Descriptors`, `AllDescriptors`, `LookupDescriptor` | EXISTING | M10 adds no lab profile/service manager; no duplicate runner. |
| `internal/cloudbroker/broker.go` `Broker`, `NewBroker`, `AddCredential`, `ListCredentialsMasked`; `lease.go` `ResolveLease`; `endpoints.go` `ValidateEndpoint` | EXISTING | Reference for assigned-target credential validation; M10 does not duplicate the broker. |
| `internal/api/server.go` authenticated route group (providers, engagements, runs, settings, curator, kb, approvals, tools, logs, artifacts); `internal/api/tools.go` `listTools`; `internal/api/engagements.go`, `intel.go` | EXISTING; auth route group and web `[locale]` routes include `engagements`/`providers`/`settings/*` | Task 15 adds M10 routes in `internal/api/m10.go` + one route registration; Task 13 modifies M9-created `internal/api/attack_coverage.go`. |
| `cmd/pwnixd/main.go` API server/build deps; `cmd/pwnixw/main.go` engine wiring | EXISTING | Task 15 calls `platformtools.RegisterAll()` in rtd and rtw contexts so `/api/v1/tools` lists M10 tools; Task 2 wires `InputPrepDeps` where the executor is constructed. |
| `compose.yaml` services `gotool`, `gotool-dind` (profile `dind`), `web`, `dind`, `rtd`, `rtw`, `lab`, `lab-cloud`; networks `control`, `dind-net`, `lab-net`, `lab-cloud-net`; volumes | EXISTING at `38699e1` | M10 adds **no** lab profile/service/network; uses existing `gotool`, `gotool-dind`, `web`, `dind`, `rtd`, `rtw`. `gotool-dind` has `DOCKER_HOST=tcp://dind:2375` and `PWNIX_DIND_INTEGRATION=1`. |
| `docker/gotool.Dockerfile` | EXISTING; `FROM golang:1.26-alpine` (U6 pins later) | Task commands remain `docker compose run --rm gotool ...`; no host tools. |
| `web/app/[locale]/*` routes (`engagements`, `providers`, `runs`, `reports`, `stats`, `logs`, `approvals`, `curator`, `cve-library`, `settings/{general,rate-limits,tools,cve-research}`), `web/app/[locale]/settings/layout.tsx` TABS, `web/components/Sidebar.tsx` Settings group, `web/tests/*.test.mjs`, `web/package.json` (`node --test tests/*.test.mjs`, no Playwright at HEAD) | EXISTING; no attack-coverage or platform settings page | Task 13 extends the M9 attack-coverage page; Task 15 adds Settings → Platforms tab/page; EN/VI parity tests; Task 1 records browser harness path/runner. |
| `scripts/{rt-docker,lab-smoke,lab-cloud-smoke,lab-validation,llm-validation,rt-lab,m6-lab-smoke}.sh` | EXISTING | M10 scripts follow Docker-only style; M10 adds no lab script and no lab lifecycle wrapper. |
| `docs/research/{redteam-tool-inventory,tool-library-approval-matrix}.md`, `docs/guides/{cve-research,cve-curator-kb,reporting-stats-logs}.md` | EXISTING | Task 17 adds platform guides and cross-links; no duplication. |
| `go.mod` `go.yaml.in/yaml/v3 v3.0.6 // indirect` | EXISTING indirect dependency | Task 9 uses it for kubeconfig/scenario YAML and promotes it to direct (no new dependency) if U3 has not already; Task 1 verifies `go doc go.yaml.in/yaml/v3`. |

### Planned dependencies (must verify at Task 1)

| Source plan | Exact contract | Execution-time verification gate |
|---|---|---|
| **M6** Task 3/5/7/8 | `rtnet.AdminClient`; `ToolRunSpec` staging/collect/credential/limits; `DataStager`; `CredentialResolver`; `pwnix-tools-web2:local`, optional `pwnix-tools-browser:local`, `pwnix-oast:local`, `pwnix-data:local` | Task 1 compile-time audit; M10 uses only existing fields/registries and new image names. |
| **M7** Task 1/8/9/12 | Manifest `action_policy`/`variant_policy`/`lab_only`; M7 phase3 image names; `phase3tools`; service descriptors; cloud runner (EXISTING) | Task 1 records manifest fields and descriptor validation; M10 adds no duplicate lab service and no lab profile. |
| **U1** Task 2/3/7/9/10/12/14/15 | `vault.Service`/`Redactor`/`sessions`/`session_actions` (EXISTING); `approval.Service{Request,Decide,Consume}`; `policy.CanonicalApprovalHash`; `policy.EvaluateV2`/`CapTracker`; `attack_steps`/`cleanup_actions`; `Topology` assets/segments; `domain.DefaultStepUpClasses()`; U1 API routes `GET/POST /api/v1/engagements/{id}/credentials` + `POST /api/v1/credentials/{id}/revoke` | Task 1 compile-time references and records exact signatures; M10 reuses, never duplicates (no parallel credential route). |
| **U2** Task 1/9/10/11/14 | Manifest finalization; `internal/playbooks` catalog/compiler/`run_playbook`; `kb_ttps`/`kb_detection_rules`/`kb_playbooks` + FTS; `attack.Recorder{RecordStep,RegisterDetection,RegisterCleanupForPersistence}` and its tool→technique mapping mechanism (`internal/attack/hooks.go`); `ExperimentNodeDispatcher`; `curator.IngestPack` | Task 1 verifies playbook/TTP/detection tables and recorder/mapping signatures; Task 1 owns `internal/attack/m10_hooks.go`, Tasks 6/8/10/11 own `m10_mobile.go`/`m10_identity.go`/`m10_k8s.go`/`m10_endpoint.go`; Task 12 reads them as coverage sources. |
| **U3** Task 2/4/7/11 | `emulation.Catalog`/`Runner`; `internal/services` C2; `internal/winrm`; QEMU Windows profile; `attack.CleanupExecutors`/`RecordPersistence`/`RecordEvasion` | Task 1 verifies; M10 Kubernetes/identity do not duplicate emulation. |
| **U4** Task 7 | `internal/report/navigator.go` `BuildAttackNavigatorLayer(doc *Document) ([]byte, error)`; `report.Document` ATT&CK fields | Task 1 records exact Document fields; Task 12/13 call the builder only. |
| **U5** Task 10/13 | `internal/research/oast.go`; `BenchmarkRunner`, `BenchmarkRequest`, `BenchmarkResult`, `BenchmarkMetrics`, `LabTargets`; `PWNIX_LAB_WEB` gating | Task 1 verifies symbols/fields; Task 14 embeds `*BenchmarkRunner`/`BenchmarkMetrics` and reuses status/skip conventions. |
| **U6** Task 1/9/10/12 | `internal/hardening/pins.go` `CheckImagePins`; `TestImagePins`/`TestEmbeddedDockerfileSync`; `scripts/verify-image-pins.sh`; pinned gotool race toolchain; certification/security scripts | Task 1 runs pin tests before M10 edits; M10 adds pins/skips and race scope. |
| **U8** Task 4/5/7 | Planner prompt gadget-chain guidance; finding chains; browser/Playwright conventions (`web/tests/browser/*.spec.mjs` default, `web/e2e/*.spec.ts` U8, pinned `@playwright/test` convention) | Task 15 preserves planner guidance; Task 1 records final browser harness path/runner; Tasks 13/15/17 use the recorded Docker command (default `web/tests/browser/m10-*.spec.mjs` with Task 1 adaptation rule). |
| **M8** Task 1–14 | `internal/recon` constants/skips; `agents.PlannerToolAvailability`; `engine.toolInventoryForPlanner`; `ValidatePlanTools`; idempotent `engine.EnsureInternalToolsRegistered`; shared registry in rtw+rtd; `gotool-race`; `scripts/{race-tests.sh,ci-docker.sh}`; post-U6 validation extension points; docs conventions | Task 1 re-verifies every M8 contract; Task 15 registers M10 tools through the verified init helper and adds M10 packages to race scope; Task 16 modifies `scripts/ci-docker.sh` if package list duplicated. |
| **M9** Task 1–15 | `internal/attcoverage/{names.go,attack_ids.go,capabilities.go}` with `Technique`, `Techniques()`, `DocumentedSkips()`, `ValidateTechniqueID`; `internal/detection`; `internal/api/{attack_coverage.go,attack_coverage_test.go}` routes `/api/v1/attack-coverage/techniques|reports|validate`; `docs/guides/attack-coverage.md`; M9 tools (`session_collect`, `stage_data`, `exfil_stage`, `exfil_c2_send`, `defense_impairment`, `impact_simulate`, `coverage_validate`); M9 adds no lab profile and does not change `internal/domain/m7.go`/`validLabProfiles`; `internal/domain/engagement.go` adds only `AssignedTargetsJSON`/`ValidateAssignedTargetsJSON`; shared approvals; `coverage_validate`; M9 API/UI files | Task 1 verifies exact M9 symbols/routes/files/docs non-goal wording at post-M9 HEAD; M10 modifies M9 API files additively (preserve routes/tests), adds new `internal/attcoverage` files, reuses `stage_data`, and Task 17 modifies `docs/guides/attack-coverage.md` only for supersede/cross-link, preserving exact M9 skip lines and M9 docs contract. |
| **M11** Task 1/2 | Tor-only egress later; proxy seam for HTTP/HTTPS; private/jump plane for raw TCP; no direct egress | M10 identity/K8s use `proxy` only; M10 raw-TCP mobile/endpoint use `gateway`/private plane; Task 1 records contract and spec §10 note; M11 Task 1 verifies final M10 contract. |

## File Structure

| File/area | Responsibility |
|---|---|
| `internal/domain/{platform.go,platform_target.go,mobile.go}` | Single assigned target mode + validation, platform target + mobile device/app authorization domain types. |
| `internal/policy/{policy_m10.go,policy.go}` + `internal/domain/security.go` | M10 packs/classes/approval classes, legacy + v2 step-up defaults. |
| `internal/platformtarget/{service.go,validate.go}` + `internal/store/{platform_targets.go,mobile.go}` | Assigned target registry/validation, mobile device/app authorization persistence. |
| `internal/store/migrations/000NN_m10_platform.sql` | `platform_targets`, `mobile_devices`, `mobile_app_authorizations` exact Up/Down SQL. |
| `internal/mobile/{authorization.go,paths.go,device.go,frida.go,integration_test.go}` + `internal/mobile/frida/*.js` | Authorization gates, safe paths, assigned device validation, curated Frida catalog. |
| `internal/mobiletools/*`, `internal/sandbox/mobile{tools,dyntools}.go`, `docker/mobile-{static,dynamic}.Dockerfile` | Mobile internal helpers (pure `mobile_frida_catalog`) and sandbox images. |
| `internal/toolcatalog/manifests/{apk_static,ipa_static,adb_action,frida_action,objection_action}.json` (+ `drozer_action.json` only if pinned), `internal/toolcatalog/args_mobile*.go`, `internal/toolexec/{mobileinputs.go,mobiledyninputs.go,parsers_mobile*.go}` | Mobile manifests, fixed-argv builders, strict parsers, input preparation. |
| `internal/identitytarget/{target.go,endpoint.go,target_test.go,endpoint_test.go}` + `internal/identitytools/*`, `cmd/rt-identity`, `docker/identity-tools.Dockerfile`, `internal/sandbox/identitytools.go`, `internal/toolexec/{identityinputs.go,parsers_identity.go}`, `internal/toolcatalog/{manifests/identity_action.json,args_identity.go}` | Identity assigned-target validation, fixed action wrapper, tools/helpers. |
| `internal/k8starget/{target.go,kubeconfig.go,scenarios.go,manifests/*.yaml,jobs/kube-bench-job.yaml}`, `internal/k8stools/*`, `internal/sandbox/k8stools.go`, `docker/k8s-tools.Dockerfile`, `internal/toolcatalog/{manifests/kubectl_action.json,manifests/trivy_k8s_scan.json,manifests/kube_bench_scan.json,args_k8s.go}`, `internal/toolexec/{k8sinputs.go,parsers_k8s.go}` | Assigned Kubernetes target/scenario catalog and tools. |
| `internal/endpointtarget/{target.go,commands.go,target_test.go,commands_test.go}`, `internal/endpointtools/*`, `internal/sandbox/endpointtools.go`, `docker/endpoint-tools.Dockerfile`, manifests/args/parsers | Assigned Linux host endpoint access and macOS static analysis. |
| `internal/attcoverage/{platform_m10.go,platform_mobile.go,platform_identity.go,platform_k8s.go,platform_endpoint.go,capabilities_*.go,coverage.go,navigator.go,attack_version.go,docs_contract_m10_test.go}` | Platform ATT&CK registry, skip registry, coverage model, Navigator adapter, version verification, docs contract. |
| `internal/platformeval/*`, `cmd/platform-eval/*`, `scripts/platform-eval.sh` | Assigned-sandbox effectiveness metrics reusing U5 benchmark types. |
| `internal/coveragetools/*` | `attack_coverage_report` internal tool spec/executor + `Register() error`. |
| `internal/platformtools/register.go`, `internal/api/{m10.go,mobile.go,identity.go,k8s.go}` (Modify `internal/api/attack_coverage.go` in Task 13), `cmd/{rtd,rtw}/main.go` | Registration, routes, wiring. |
| `web/app/[locale]/attack-coverage/*` (M9), `web/app/[locale]/settings/platforms/*`, `web/app/[locale]/settings/layout.tsx`, `web/components/{AttackCoverageClient,PlatformSettingsClient}.tsx`, `web/components/Sidebar.tsx` only if needed, `web/lib/*`, `web/messages/{en,vi}.json`, `web/tests/*`, `web/tests/browser/m10-*.spec.mjs` | Coverage dashboard extension and platform settings UI, EN/VI parity, browser verification. |
| `docs/guides/{mobile-platform,identity-platform,k8s-platform,endpoint-platform,attack-coverage-platforms,platform-expansion}.md`, `docs/guides/attack-coverage.md` (Modify supersede/cross-link), `docs/superpowers/reports/2026-12-18-pwnix-m10-platform-acceptance.md` | Operator docs, non-goals, truthful dated acceptance evidence. |

---

### Task 1: Execution-time post-M9 contract re-verification gate + assigned-target/policy/ATT&CK platform foundation

**Files:**
- Create: `internal/domain/platform.go`, `internal/domain/platform_test.go`, `internal/domain/platform_target.go`, `internal/domain/mobile.go`, `internal/policy/policy_m10.go`, `internal/policy/policy_m10_test.go`, `internal/attcoverage/platform_m10.go`, `internal/attcoverage/platform_m10_test.go`, `internal/attcoverage/m10_contract_test.go`, `internal/toolexec/inputprep.go`, `internal/toolexec/inputprep_test.go`, `internal/toolexec/attack_hook.go`, `internal/toolexec/attack_hook_test.go`, `internal/attack/m10_hooks.go`, `internal/attack/m10_hooks_test.go`
- Modify: `internal/policy/policy.go` (append M10 approval classes to `validApprovalClasses`/`dangerousApprovalClasses`), `internal/domain/security.go` (append M10 step-up classes to `DefaultStepUpClasses()`), `internal/toolcatalog/validate.go` (`validClasses`, `isNewPack`; no lab profile additions), `internal/toolexec/executor.go` (single `PrepareToolInput` call before policy/approval/hash/preview; `Env`/`CollectFiles`/prepared fields merge; prepared targets into scope/gateway plan; `AttackStepHook` post-run call; `InputPrepDeps` wiring), `internal/toolexec/netpolicy.go` (accept prepared targets for M10 gateway tools)
- Verify/read (no edits): every post-M9 file in the grounding table, `internal/store/migrations`, `compose.yaml`, `web/package.json`/browser harness, `internal/hardening/pins.go`, M9 `docs/guides/attack-coverage.md` non-goal text, `go.mod` yaml dependency.

**Interfaces:**
- `internal/domain/platform.go`:
```go
type TargetMode string
const TargetModeAssignedSandbox TargetMode = "assigned_sandbox"
var ErrUnsupportedTargetMode = errors.New("domain: unsupported target mode")
func (m TargetMode) Valid() bool // only assigned_sandbox
func ParseTargetMode(raw string) (TargetMode, error) // accepts only "assigned_sandbox"; explicit ErrUnsupportedTargetMode for lab/production/other
func ValidateTargetMode(mode TargetMode, explicitAssignment bool) error // requires valid mode + explicit assignment (assigned_by/authorization_note checked on target)
```
  Rules: no `lab` or `production` constant exists; `ParseTargetMode("lab")`, `ParseTargetMode("production")` return `ErrUnsupportedTargetMode`; tests never create a lab/production target.
- `internal/domain/platform_target.go` / `internal/domain/mobile.go`:
```go
type PlatformTarget struct {
    ID, EngagementID string
    Platform         string // identity | kubernetes | endpoint
    TargetMode       TargetMode
    ProviderKind     string
    TenantID         string
    Endpoint         string
    AllowedHosts     []string
    ClusterFingerprint string
    HostKeyFingerprint string
    NamespaceAllowlist []string
    LabelAllowlist   map[string]string
    CredentialRef    string
    Status           string // active | disabled | revoked
    AssignedBy       string
    AuthorizationNote string
    AttributesJSON   string
    CreatedAt, UpdatedAt time.Time
}
type MobileDevice struct {
    ID, EngagementID string
    Platform         string // android | ios
    DeviceKind       string // physical | emulator | simulator
    Endpoint         string // host:port for ADB/Frida over the assigned network
    ADBSerial        string
    DeviceUDID       string
    AuthorizedBy     string
    AuthorizationNote string
    Status           string // authorized | active | stopped | revoked
    AttributesJSON   string
    CreatedAt, UpdatedAt time.Time
}
type MobileAppAuthorization struct {
    ID, EngagementID, ArtifactID string
    Platform                     string // android | ios
    PackageID, BundleID          string
    SHA256                       string
    SourceNote, AuthorizationNote string
    Status                       string // authorized | analyzed | revoked
    CreatedAt, UpdatedAt         time.Time
}
```
- `internal/policy/policy_m10.go`:
```go
const (
    PackMobile     = "mobile"
    PackIdentity   = "identity"
    PackKubernetes = "kubernetes"
    PackEndpoint   = "endpoint"
    PackCoverage   = "coverage"
)
const (
    ClassMobile     ToolClass = "mobile"
    ClassIdentity   ToolClass = "identity"
    ClassKubernetes ToolClass = "kubernetes"
    ClassEndpoint   ToolClass = "endpoint"
)
const (
    ApprovalClassMobileStatic    = "mobile_static"
    ApprovalClassMobileDynamic   = "mobile_dynamic"
    ApprovalClassIdentityCloud   = "identity_cloud"
    ApprovalClassKubernetesAccess = "kubernetes_access"
    ApprovalClassEndpointAccess  = "endpoint_access"
)
```
  `policy.go` gains all five in `validApprovalClasses`; `mobile_dynamic`, `identity_cloud`, `kubernetes_access`, `endpoint_access` also in `dangerousApprovalClasses`. `internal/domain/security.go` `DefaultStepUpClasses()` appends `identity_cloud`, `kubernetes_access`, `endpoint_access`, `mobile_dynamic` (not `mobile_static`, which stays `requires_approval:true` medium). Tests cover legacy `Evaluate` + `IsDangerousApprovalClass` and v2 `EvaluateV2`/`DefaultStepUpClasses` behavior. No lab profile constants or `validLabProfiles` edits.
- `internal/attcoverage/platform_m10.go`:
```go
type Platform string
const (
    PlatformEnterprise Platform = "enterprise"
    PlatformMobile     Platform = "mobile"
)
type TechniqueStatus string
const (
    TechniqueExecutable TechniqueStatus = "executable"
    TechniqueMapped     TechniqueStatus = "mapped"
    TechniqueSkipped    TechniqueStatus = "skipped"
    TechniqueExcluded   TechniqueStatus = "excluded"
)
type MatrixTactic struct { ID, Name string; Platform Platform }
type PlatformTechnique struct {
    ID, Name, TacticID, TacticName string
    Platform   Platform
    Workstream string
    Status     TechniqueStatus
    Mechanism  string
    Note       string
}
type PlatformSkip struct {
    Name, Kind, Reason, PlanOrigin string
    Platform    Platform
    TechniqueID string
}
func Tactics(p Platform) []MatrixTactic // Enterprise 15 (v20, incl Stealth TA0005, Defense Impairment TA0112); Mobile 12 (v20)
func RegisterPlatformTechniques(rows ...PlatformTechnique) error
func PlatformTechniques() []PlatformTechnique // sorted by platform, tactic, ID; deduplicated by (ID,TacticID,Platform)
func TechniquesForPlatform(p Platform) []PlatformTechnique
func ValidatePlatformTechnique(t PlatformTechnique) error
func RegisterPlatformSkip(skip PlatformSkip) error
func PlatformSkips() []PlatformSkip
func AllDocumentedSkips() []PlatformSkip // M9 DocumentedSkips() converted + PlatformSkips(); registered via init/test
```
  `platform_mobile.go` (Task 6), `platform_identity.go` (Task 8), `platform_k8s.go` (Task 10), `platform_endpoint.go` (Task 11) each call `RegisterPlatformTechniques` from `init()`. `capabilities_*.go` call `RegisterPlatformSkip` from `init()`; `AllDocumentedSkips` wraps M9 `DocumentedSkips()` using the verified post-M9 function and is the single feed for Task 12 coverage + Task 13/17 docs.
- `internal/toolexec/inputprep.go`:
```go
type PreparedTarget struct { Host string; Port int; Protocol string; Role string }
type InputPrepDeps struct {
    Artifacts          *artifacts.Store
    Store              *store.Store
    Vault              *vault.Service
    CredentialResolver CredentialResolver
    PlatformTargets    PlatformTargetResolver // RequireActive(ctx, engagementID, platform string) (*domain.PlatformTarget, error)
    MobileAuth         MobileAuthorizationGate // RequireAuthorizedApp(ctx, engagementID, artifactID, sha256 string) (*domain.MobileAppAuthorization, error); RequireActiveDevice(ctx, engagementID, deviceID string) (*domain.MobileDevice, error)
    Now                func() time.Time
}
type PrepareRequest struct {
    EngagementID, RunID, NodeID, ToolName string
    Args         json.RawMessage
    Manifest     toolcatalog.Manifest
    Engagement   domain.Engagement
    ScopeRules   []domain.ScopeRule
    Deps         InputPrepDeps
}
type PrepareResult struct {
    ReadOnlyFiles      map[string][]byte
    CredentialFiles    map[string][]byte
    CollectFiles       []string
    CredentialOutFiles []string
    Env                map[string]string
    Targets            []PreparedTarget
    PreparedFields     map[string]string // non-secret: endpoint, tenant, fingerprints, device/app auth IDs, script ID/SHA256, credential_ref IDs, cleanup plan
}
type InputPreparer interface { PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error) }
func RegisterInputPreparer(tool string, p InputPreparer) error
func PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error)
```
- Recorder mapping extension (`internal/toolexec/attack_hook.go`, `internal/attack/m10_hooks.go`):
```go
// internal/toolexec/attack_hook.go
type AttackStepInput struct {
    EngagementID, RunID, NodeID, InvocationID, Tool, Action, ScriptID, Scenario string
    TechniqueIDs []string
    Target       string
    Outcome      string // success | failed
    EvidenceArtifactIDs []string
}
type AttackStepHook func(ctx context.Context, in AttackStepInput) error

// internal/attack/m10_hooks.go (package attack; imports internal/toolexec)
type M10StepMapping struct {
    Tool, Action, ScriptID, Scenario string
    TechniqueIDs                     []string
}
func RegisterM10StepMapping(m M10StepMapping) error // key=(Tool,Action,ScriptID,Scenario); duplicate fail closed; idempotent per platform init
func M10StepTechniques(tool, action, scriptID, scenario string) []string // exact scenario key, else empty-scenario default
func M10Hooks(rec Recorder) toolexec.AttackStepHook // resolves mapping + calls only verified U2 Recorder.RecordStep once; error returned
```
  Task 1 gate verifies the exact U2 `attack.Recorder` signature/types for `RecordStep` (U2-owned `internal/attack/hooks.go` has no registration helper); `M10Hooks` is the single adapter to the verified U2 `RecordStep` signature and adapts at the boundary if needed; Recorder mapping key uses extracted `Action` (including drozer `module` values); Platform files `internal/attack/m10_mobile.go` (Task 6), `m10_identity.go` (Task 8), `m10_k8s.go` (Task 10), `m10_endpoint.go` (Task 11) call `RegisterM10StepMapping` from `init()`; no second recorder and no later edits to `m10_hooks.go`. Executor extracts `Action` from args `action` or, when `action` is absent and `module` is present (`drozer_action` schema), from args `module`; extracts `ScriptID` (args `script_id`) and `Scenario` (args `scenario` for `kubectl_action`) into `AttackStepInput`, calls `AttackStepHook` once in the successful post-run path after artifacts/parser; hook error fails the invocation as a post-run error; skipped/mapped-only static observations receive no mapping and emit no step.
  Executor holds an `InputPrepDeps` field (Task 1 defines the field; Task 15 wires concrete services in `cmd/pwnixw/main.go`/engine construction; Task 2 adds the `CredentialSink` field; all task tests inject fakes; `cmd/pwnixd` does not run tools). Call order in `Execute`: BuildArgs/canonicalize/ActionPolicy/limits → `PrepareToolInput` → scope/gateway target resolution from args + `PrepareResult.Targets` → policy `Evaluate`/`EvaluateV2` → approval hash (include `PreparedFields`, `Targets`, `CollectFiles`, `CredentialOutFiles`, non-secret `Env` keys) → approval preview/creation (prepared fields exposed in `ProposedAction`; secret values never). A preparer error (target/authorization/tenant/fingerprint/device-app mismatch) returns before any approval record. `executor.prepareRun` removed/replaced by InputPreparer integration for M10 tools while preserving existing built-in staging (poc_runner, source archive, data staging, credential resolution, collect files). `PrepareResult.Env` merged into `ToolRunSpec.Env` (not `nil`) with conflict rules: duplicate keys between `Env` and runtime/credential env fail closed; `CollectFiles` merged with existing collect files (duplicates fail closed); `ReadOnlyFiles` conflicts with `stageDataInputs` fail closed; `CredentialFiles` conflicts with `stageCredentialFiles` fail closed. `Executor.AttackStepHook` (set in Task 15 to `attack.M10Hooks(recorder)`) is called once on successful runs after artifacts/parser; `AttackStepInput` includes `Scenario` so `apply_scenario:privileged_escape` maps distinctly; no second recorder; Tasks 6/8/10/11 supply mapping files only. Negative tests: target-mode/auth mismatch creates no approval (`TestM10PrepareBeforeApproval`), prepared fields change approval hash (`TestPreparedApprovalHash`), Env/CollectFiles merge/conflict tests, recorder mapping/hook dispatch tests (`TestM10RecorderMapping`, including scenario-qualified `apply_scenario:privileged_escape`).
- **Assigned network contract verified at Task 1:** M10 uses only existing `network_mode` values: `offline` (static artifact analysis), `proxy` (identity/K8s HTTPS via rtguard; no gateway/raw 6443), `gateway` (mobile ADB/Frida and endpoint SSH raw TCP via existing rtnet private plane with `PrepareResult.Targets` + explicit scope/port). Task 1 ensures `PrepareResult.Targets` feeds `buildScopeCheck`/`compileGatewayPlan` and tests both paths; no lab profile/lab network exists.
- **Post-M9 contract gate:** Task 1's `m10_contract_test.go`/inspection command records: final HEAD, U2 `attack.Recorder` signature (`RecordStep` only; U2 `hooks.go` has no registration helper), `ls internal/store/migrations` (baseline `00001`–`00012` at planning HEAD), manifest count (20 at planning HEAD), `policy.EvaluateV2`, `domain.DefaultStepUpClasses`, `approval.Service`, `policy.CanonicalApprovalHash`, `CapTracker`, `attack.Recorder`, `attack` mapping mechanism, `emulation.Runner`, `research.BenchmarkRunner`/`BenchmarkMetrics` fields, `report.BuildAttackNavigatorLayer`, `engine.EnsureInternalToolsRegistered`, `agents.PlannerToolAvailability`/`ValidWorkerRole` roles, `attcoverage.Techniques`/`DocumentedSkips`, M9 API files/routes and `docs/guides/attack-coverage.md` non-goal wording, `hardening.CheckImagePins`, `go.yaml.in/yaml/v3` availability, browser harness path/runner, `internal/sandbox` `ToolRunSpec`/`RunTool`. If names differ at post-M9 HEAD, adapt M10 call sites/tests to the real exported contract; never duplicate.

**Step 1: Write failing tests** (`internal/domain/platform_test.go`, `internal/policy/policy_m10_test.go`, `internal/attcoverage/platform_m10_test.go`, `internal/attcoverage/m10_contract_test.go`, `internal/toolexec/inputprep_test.go`, `internal/toolexec/attack_hook_test.go`, `internal/attack/m10_hooks_test.go`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/domain ./internal/policy ./internal/attcoverage ./internal/toolexec ./internal/attack -run 'TestM10TargetMode|TestM10PolicyExtension|TestM10PolicyV2StepUp|TestM10DomainTypes|TestM10AttackTactics|TestM10PostM9Contracts|TestInputPreparerRegistry|TestM10PrepareBeforeApproval|TestPreparedApprovalHash|TestPrepareEnvCollectMerge|TestM10RecorderMapping' -count=1
```
Expected: FAIL (undefined M10 constants/types, contract test cannot compile until post-M9 symbols are recorded, preparer/order tests fail against HEAD executor).

**Step 2: Verify and implement**
1. Run the Docker-only contract inspection and record exact names/signatures in the SDD ledger (never staged):
```sh
docker compose run --rm gotool sh -c 'git log -1 --oneline; ls internal/store/migrations; go doc pwnix/internal/domain.DefaultStepUpClasses; go doc pwnix/internal/approval.Service; go doc pwnix/internal/policy.EvaluateV2; go doc pwnix/internal/policy.CapTracker; go doc pwnix/internal/policy.CanonicalApprovalHash; go doc pwnix/internal/attack.Recorder; go doc pwnix/internal/attack.Recorder.RecordStep; go doc pwnix/internal/emulation.Runner; go doc pwnix/internal/research.BenchmarkRunner; go doc pwnix/internal/report.BuildAttackNavigatorLayer; go doc pwnix/internal/engine.EnsureInternalToolsRegistered; go doc pwnix/internal/agents.PlannerToolAvailability; go doc pwnix/internal/attcoverage.Techniques; go doc pwnix/internal/attcoverage.DocumentedSkips; go doc pwnix/internal/hardening.CheckImagePins; go doc go.yaml.in/yaml/v3'
```
2. Adapt the contract test to the actual exported names if they differ (never duplicate a contract).
3. Implement `TargetMode`/domain types, M10 policy constants/set/v2 step-up updates, platform tactic/technique/skip registry with `TechniquesForPlatform`/`PlatformSkips`/`AllDocumentedSkips`, InputPreparer DI/call-order/prepared fields/Env/CollectFiles/Targets, and the `AttackStepHook`/`m10_hooks.go` mapping registry/adapter with negative/recorder tests. Keep all existing policy/manifest/executor tests green; existing tools keep their behavior; no executor approval is created on preparer target/auth mismatch.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/domain ./internal/policy ./internal/attcoverage ./internal/toolexec ./internal/attack -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```

**Step 4: Commit** `feat(m10): verify post-m9 contracts and add assigned-target platform foundation`

---

### Task 2: Platform target registry + mobile device/app authorization + the single M10 migration + CredentialSink transport

**Files:**
- Create: `internal/store/migrations/000NN_m10_platform.sql`, `internal/store/platform_targets.go`, `internal/store/platform_targets_test.go`, `internal/store/mobile.go`, `internal/store/mobile_test.go`, `internal/platformtarget/service.go`, `internal/platformtarget/validate.go`, `internal/platformtarget/service_test.go`, `internal/mobile/authorization.go`, `internal/mobile/authorization_test.go`, `internal/mobile/paths.go`, `internal/mobile/paths_test.go`, `internal/toolexec/credential_sink.go`, `internal/toolexec/credential_sink_test.go`, `internal/sandbox/credential_out_test.go`
- Modify: `internal/sandbox/manager.go` (`ToolRunSpec.CredentialOutFiles`, `ToolRunResult.CredentialOutFiles`, bounded collection/cleanup), `internal/toolexec/executor.go` (credential-sink collection/zeroing after run and `ExecuteResult.CredentialRefs`; no other executor edits), `internal/domain/platform_target.go` and `internal/domain/mobile.go` (Task 1 created the domain structs; Task 2 adds store/status validation constants and helpers, no duplicate types)

**Interfaces:**
- Migration `000NN_m10_platform.sql` (placeholder; renumber at execution after all applied migrations `00001`–`00012` plus post-execution additions). Exact SQL:
```sql
-- +goose Up
CREATE TABLE platform_targets (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('identity','kubernetes','endpoint')),
  target_mode TEXT NOT NULL CHECK (target_mode IN ('assigned_sandbox')),
  provider_kind TEXT NOT NULL DEFAULT '',
  tenant_id TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
  cluster_fingerprint TEXT NOT NULL DEFAULT '',
  host_key_fingerprint TEXT NOT NULL DEFAULT '',
  namespace_allowlist_json TEXT NOT NULL DEFAULT '[]',
  label_allowlist_json TEXT NOT NULL DEFAULT '{}',
  credential_ref TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  assigned_by TEXT NOT NULL DEFAULT '',
  authorization_note TEXT NOT NULL DEFAULT '',
  attributes_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_platform_targets_engagement ON platform_targets(engagement_id, platform);
CREATE UNIQUE INDEX idx_platform_targets_active ON platform_targets(engagement_id, platform) WHERE status = 'active';

CREATE TABLE mobile_devices (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('android','ios')),
  device_kind TEXT NOT NULL CHECK (device_kind IN ('physical','emulator','simulator')),
  endpoint TEXT NOT NULL DEFAULT '',
  adb_serial TEXT NOT NULL DEFAULT '',
  device_udid TEXT NOT NULL DEFAULT '',
  authorized_by TEXT NOT NULL DEFAULT '',
  authorization_note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'authorized' CHECK (status IN ('authorized','active','stopped','revoked')),
  attributes_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_mobile_devices_engagement ON mobile_devices(engagement_id, platform);
CREATE UNIQUE INDEX idx_mobile_devices_serial ON mobile_devices(engagement_id, adb_serial) WHERE adb_serial <> '';
CREATE UNIQUE INDEX idx_mobile_devices_udid ON mobile_devices(engagement_id, device_udid) WHERE device_udid <> '';

CREATE TABLE mobile_app_authorizations (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  artifact_id TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('android','ios')),
  package_id TEXT NOT NULL DEFAULT '',
  bundle_id TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  source_note TEXT NOT NULL DEFAULT '',
  authorization_note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'authorized' CHECK (status IN ('authorized','analyzed','revoked')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_mobile_app_authorizations_engagement ON mobile_app_authorizations(engagement_id, platform);
CREATE UNIQUE INDEX idx_mobile_app_authorizations_sha ON mobile_app_authorizations(engagement_id, sha256);
-- +goose Down
DROP TABLE mobile_app_authorizations;
DROP TABLE mobile_devices;
DROP TABLE platform_targets;
```
- `internal/platformtarget.Service{Store *store.Store; Now func() time.Time}`: `Create(ctx, domain.PlatformTarget) (*domain.PlatformTarget, error)`, `Get`, `List`, `SetStatus`, `RequireActive(ctx, engagementID, platform string) (*domain.PlatformTarget, error)`, and exported `Validate(t domain.PlatformTarget, engagement domain.Engagement) error`. Validation: platform enum `identity|kubernetes|endpoint`; `TargetMode.Valid()` (only `assigned_sandbox`); `CredentialRef` required (must belong to the engagement; checked by caller/API via vault/store); `assigned_by`/`authorization_note` required; identity endpoint HTTPS with exact allowed-host membership, tenant non-empty, no userinfo/query/fragment; Kubernetes endpoint HTTPS, cluster fingerprint non-empty, namespace allowlist non-empty; endpoint host:port, allowed-hosts membership, host-key fingerprint non-empty; one active target per `(engagement, platform)`; status transitions active↔disabled→revoked, no reactivation after revoked; production/lab modes rejected by mode validation.
- `internal/mobile.AuthorizationService{Store *store.Store; Now func() time.Time}`: `AuthorizeApp(ctx, AuthorizeAppInput) (*domain.MobileAppAuthorization, error)`, `RequireAuthorizedApp(ctx, engagementID, artifactID, sha256 string) (*domain.MobileAppAuthorization, error)`, `AuthorizeDevice(ctx, AuthorizeDeviceInput) (*domain.MobileDevice, error)`, `RequireActiveDevice(ctx, engagementID, deviceID string) (*domain.MobileDevice, error)`, `SetDeviceStatus`, `SetAppStatus`. Validation: SHA-256 64 lowercase hex; artifact exists and is `untrusted`; platform enum; package/bundle non-empty for app; endpoint `host:port` required for device, at least one of adb serial/UDID, `authorized_by`/`authorization_note` non-empty; transitions `authorized→active→stopped→revoked` only, no reactivation after revoked; no secret fields; no local emulator provisioning fields.
- `internal/mobile/paths.go`:
```go
var AllowedAppDataPrefixes = map[string][]string{
    "android": {"/data/data/", "/data/local/tmp/rt-mobile/", "/sdcard/Android/data/"},
    "ios":     {"/var/mobile/Containers/Data/Application/"},
}
func ValidateRemotePath(platform, p string, allowedPackages []string) (string, error)
```
  Reject relative paths, `..`, glob metacharacters, NUL/control/newline, trailing separator, >1024 bytes, prefix escape, and a `/data/data/<pkg>/` whose package is not in `allowedPackages`.
- **CredentialSink transport (owned here so Tasks 5/8/10 consume it):**
```go
// internal/sandbox/manager.go
// ToolRunSpec.CredentialOutFiles lists absolute /work/secret-out/... paths (<=4 files,
// <=64 KiB each, total <=128 KiB, unique, no ..) read after exit and removed before
// container force-removal; never merged into CollectedFiles.
CredentialOutFiles []string
// ToolRunResult.CredentialOutFiles is the separate bounded transport (same limits).
type SecretOutFile struct { Path string; Data []byte }
type ToolRunResult struct { /* existing fields */ CredentialOutFiles []SecretOutFile }

// internal/toolexec/credential_sink.go
type SealCredentialInput struct {
    EngagementID, RunID, NodeID, InvocationID, ToolName string
    Kind, Principal, MetadataJSON                       string
    Secret                                             []byte
}
type CredentialSink interface {
    SealToolCredential(ctx context.Context, in SealCredentialInput) (credentialID string, err error)
}
```
  `Executor` gains `CredentialSink CredentialSink`; `ExecuteResult` gains `CredentialRefs []string` (IDs only). `PrepareResult.CredentialOutFiles` merged with manifest/executor secret output declarations (duplicates/size/outside-prefix fail closed). After `RunTool`: if `len(result.CredentialOutFiles) > 0`, require configured sink; read each file, seal through sink, zero the byte slice, append ID to `ExecuteResult.CredentialRefs`, drop from result before redaction/artifact/parser/output handling; sink error fails the invocation; secret bytes never in stdout/stderr/CollectedFiles/artifacts/events/logs/DB plaintext. `sandbox.Manager.RunTool` reads only bounded `/work/secret-out/*` files, removes them from the container (and container is always force-removed), and returns them only in `ToolRunResult.CredentialOutFiles`; oversized/extra/outside-prefix paths fail closed. Tests use sentinel bytes: assert present in sink callback, absent from artifacts/events/logs/DB, buffer zeroed, file removed, limits enforced, sink error fails closed.

**Step 1: Write failing tests** (`internal/store/*_test.go`, `internal/platformtarget/service_test.go`, `internal/mobile/*_test.go`, `internal/toolexec/credential_sink_test.go`, `internal/sandbox/credential_out_test.go`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/platformtarget ./internal/mobile ./internal/store ./internal/toolexec ./internal/sandbox -run 'TestPlatformTarget|TestMobileAuthorization|TestMobilePaths|TestM10Migration|TestCredentialSink|TestSandboxCredentialOut' -count=1
```
Expected: FAIL (packages/types/migration/transport absent).

**Step 2: Implement** the migration, store methods (`Create/Get/List/SetStatus` for targets; `Create/Get/List/UpdateStatus` for mobile devices/apps), services/validation (including exported `platformtarget.Validate`), paths helper, CredentialSink transport/collection/cleanup/zeroing and tests. Migration tests: `goose.Up` from zero, `goose.GetDBVersion` then `goose.DownToContext(..., current-1)`, re-`Up`, `PRAGMA table_info` for every column, FK cascade delete, partial unique indexes (empty serial/UDID allowed multiple times; non-empty duplicates rejected), `platform_targets` one-active-per-platform, `target_mode` CHECK rejects `lab`/`production`.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/store ./internal/platformtarget ./internal/mobile ./internal/toolexec ./internal/sandbox -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```

**Step 4: Commit** `feat(m10): add assigned target registry mobile authorization migration and credential sink`

---

### Task 3: Mobile static analysis pack (`apk_static`, `ipa_static`)

**Files:**
- Create: `docker/mobile-static.Dockerfile`, `internal/sandbox/mobiletools.go`, `internal/sandbox/mobiletools_test.go`, `internal/toolcatalog/manifests/apk_static.json`, `internal/toolcatalog/manifests/ipa_static.json`, `internal/toolcatalog/args_mobile.go`, `internal/toolcatalog/args_mobile_test.go`, `internal/toolexec/parsers_mobile.go`, `internal/toolexec/parsers_mobile_test.go`, `internal/toolexec/mobileinputs.go`, `internal/toolexec/mobileinputs_test.go`, `internal/toolexec/testdata/mobile/{apk_manifest.json,ipa_plist.json,jadx_index.json,malformed.json,oversize.txt}`
- Modify: none shared (Task 1 added `mobile` class/pack gating; preparer registry is Task 1's).

**Interfaces:**
- `internal/sandbox/mobiletools.go`:
```go
const MobileStaticImageRef = "pwnix-tools-mobile-static:local"
const mobileStaticBaseImageRef = "alpine:3.22@sha256:<verified-at-execution>"
var mobileStaticVersions = map[string]string{"jadx": "<pinned>", "apktool": "<pinned>", "androguard": "<pinned>"}
func MobileStaticVersions() map[string]string
func MobileStaticDockerfile() string
```
  Registered in package `init()` via `RegisterToolImage(ToolImageSpec{ImageRef: MobileStaticImageRef, BaseImageRef: ..., Dockerfile: ..., Checksum: "sha256:<verified>"})`. If a component cannot be pinned, omit it from the Dockerfile and record a `PlatformSkip` in `internal/attcoverage/capabilities_mobile.go` (Task 4).
- Complete manifest policy metadata for both manifests: `"pack":"mobile"`, `"class":"mobile"`, `"license":"Apache-2.0"`, `"license_note":"jadx Apache-2.0; apktool Apache-2.0; androguard Apache-2.0; in-repo wrapper scripts MIT"`, `"approval_class":"mobile_static"`, `"action_classes"` mapping every action to `"mobile_static"`, `"risk":"medium"`, `"requires_approval":true`, `"allowed_roles":["recon","analyst"]`, `"timeout_max_s":300`, `"max_output_bytes":4194304`, `"sandbox_limits":{"memory_bytes":1073741824,"nano_cpus":0.5,"pids_limit":256}`, `"uses_credentials":false`, `"lab_profile":""`, `"lab_only":false`, `"network_mode":"offline"`, `"attack_technique_ids":["T1406","T1406.002","T1628","T1655","T1661","T1634.001"]` (each verified in the Task 6 mobile registry and not excluded; statuses mapped/executable per spec §3.2).
- `apk_static` schema:
```json
{"type":"object","additionalProperties":false,"required":["input_artifact_id","action"],"properties":{"input_artifact_id":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["manifest","components","permissions","certificates","decompile","strings"]},"max_bytes":{"type":"integer","minimum":1024,"maximum":4194304}}}
```
- `ipa_static` schema: same shape with actions `plist|entitlements|urlschemes|frameworks|provisioning|strings`.
- Fixed argv (`internal/toolcatalog/args_mobile.go`):
```go
func buildAPKStaticArgs(ctx ArgBuildContext) ([]string, error)
// manifest/components/permissions/certificates/strings:
//   python3 /opt/rt-mobile/apk_static.py --action <action> --input /work/input/app.apk --max-bytes <n>
// decompile (wrapper creates one bounded archive; never raw jadx --output-dir):
//   python3 /opt/rt-mobile/apk_static.py --action decompile --input /work/input/app.apk --output-archive /work/out/jadx.tar.gz --max-bytes <n>
func buildIPAStaticArgs(ctx ArgBuildContext) ([]string, error)
// plist/entitlements/urlschemes/frameworks/provisioning/strings:
//   /opt/rt-mobile/ipa_static.sh --action <action> --input /work/input/app.ipa --max-bytes <n>
```
  No free-form extra args; unknown JSON fields rejected by schema. The APK wrapper runs pinned `jadx --no-res` into a temporary dir and creates the bounded tar.gz (≤ declared max_bytes, bounded entry count) at `/work/out/jadx.tar.gz`; the parser reads the archive index only. `ipa_static` implementation uses `unzip`, `plistutil`, `openssl`, `strings` only; never executes the IPA.
- Parser result:
```go
type MobileStaticResult struct {
    Tool, Action, PackageID, BundleID, Version, SHA256 string
    Permissions []string
    Components  []MobileComponent // kind, name, exported, intentFilters, deepLinks
    Certificates []MobileCertificate // subject, issuer, sha256, notBefore, notAfter
    Files       []MobileFile // path, size, sha256 (decompile index)
    Warnings    []string
}
```
  Bounded: ≤2000 components, ≤500 permissions, ≤50 certificates, ≤5000 files, strings capped; control characters stripped; secret-like values redacted via `intel.RedactSecrets` + `vault.Redactor`. Raw output is untrusted artifact; decompile parser reads `/work/out/jadx.tar.gz` via `ParseToolOutputFiles`.
- `internal/toolexec/mobileinputs.go` implements `InputPreparer` for `apk_static`/`ipa_static`: load the artifact through `req.Deps.Artifacts`, compute SHA-256, call `req.Deps.MobileAuth.RequireAuthorizedApp(engagementID, artifactID, sha256)`, stage `ReadOnlyFiles{"/work/input/app.apk": data}` or `app.ipa`, reject >128 MiB, set `PreparedFields{"app_authorization_id": auth.ID, "artifact_sha256": artifactSHA256}`, return no network env, no cleanup files. Registered in package `init()`.

**Step 1: Write failing tests** (manifest validation/policy metadata, builder injection, parser fixtures, authorization gate, image spec, decompile archive contract). Exact command:
```sh
docker compose run --rm gotool go test ./internal/toolcatalog ./internal/toolexec ./internal/sandbox -run 'TestMobileStatic|TestMobileStaticManifest|TestMobileStaticParser|TestMobileAuthorizationGate|TestMobileStaticImage' -count=1
```
Expected: FAIL.

**Step 2: Implement** the pinned Dockerfile (all downloads SHA-256 verified; non-root 65532; read-only-friendly), image registration, manifests, fixed-argv builders, parsers and preparer. Test fixtures are synthetic JSON/text; no real APK/IPA is committed; no lab or app catalogue exists.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec ./internal/sandbox -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```
Guarded real image/static smoke against an assigned artifact (record skip if env unset):
```sh
docker compose --profile dind up -d dind && docker compose --profile dind run --rm gotool-dind sh -c 'PWNIX_TOOLS_BUILD_LIVE=1 go test ./internal/sandbox -run TestMobileStaticImageLive -count=1'
```

**Step 4: Commit** `feat(m10): add mobile apk and ipa static analysis pack`

---

### Task 4: Assigned mobile device onboarding + curated Frida script catalog + mobile capability skips

**Files:**
- Create: `internal/mobile/device.go`, `internal/mobile/device_test.go`, `internal/mobile/frida.go`, `internal/mobile/frida_test.go`, `internal/mobile/frida/*.js`, `internal/attcoverage/capabilities_mobile.go`, `internal/attcoverage/capabilities_mobile_test.go`
- Modify: none shared (no compose, no lab script, no lab app catalogue)

**Interfaces:**
- `internal/mobile/device.go`:
```go
type AssignedDeviceEndpoint struct {
    Host string
    Port int
    Serial string
    Platform string // android | ios
}
func ParseDeviceEndpoint(raw string) (AssignedDeviceEndpoint, error) // host:port only, valid IPv4/hostname, port 1..65535, no path/query/userinfo
func ValidateAssignedDevice(device domain.MobileDevice, eng domain.Engagement, scopeRules []domain.ScopeRule) error
func DeviceTargets(device domain.MobileDevice) []toolexec.PreparedTarget // host/port/protocol tcp for adb/frida
```
  Rejects USB serials/paths, empty endpoint, endpoint outside scope, missing authorization note/assigned_by, revoked/stopped device, and non-TCP endpoints; never provisions/boots/installs/removes device software; requires pre-installed `frida-server` reported by the device preflight (if absent, dynamic actions fail/skip in Task 5; no push/install).
- `internal/mobile/frida.go`:
```go
type FridaScript struct {
    ID, Title, Description string
    TechniqueIDs          []string
    SHA256                string
}
func ListFridaScripts() []FridaScript
func GetFridaScript(id string) (FridaScript, bool)
func LoadFridaScript(id string) ([]byte, error) // bounded, embedded via embed.FS, hash-verified
```
  Catalog: `ssl_pinning_bypass`, `root_detection_bypass`, `emulator_detection_bypass`, `clipboard_monitor`, `shared_prefs_dump`, `keystore_probe`, `webview_inspect`, `intent_monitor`, `class_trace`. Scripts are authored in-repo (no third-party license), short, bounded and only run against the assigned device/app; each has ATT&CK Mobile IDs from the Task 6 registry (e.g. `ssl_pinning_bypass` T1521.003, `root_detection_bypass` T1630.003, `emulator_detection_bypass` T1633.001, `shared_prefs_dump`/`keystore_probe` T1635, `clipboard_monitor` T1414, `intent_monitor` T1635.001, `class_trace`/`webview_inspect` T1617). No `module_enum` script exists (T1575 stays mapped).
- `internal/attcoverage/capabilities_mobile.go` registers `PlatformSkip` records via `RegisterPlatformSkip` in `init()`: `mobile_ios_dynamic` (Kind `ios_dynamic`, Reason "iOS dynamic instrumentation requires macOS/device tooling not assumed by M10; static IPA analysis only"), `mobsf_scan` (Kind `mobile_tool`, Reason "no deployed MobSF service in M10; no lab compose service; manifest omitted"), `drozer_action` (only when Task 5 pin verification fails; exact reason recorded). No emulator-lab skip, no lab profile.
- Tests: `TestMobileAssignedDeviceValidation` (endpoint parse, scope, auth, revoked, no USB/lab fields), `TestFridaScriptCatalog` (hashes, IDs in ATT&CK registry, no module_enum script; `T1575` mapped), `TestMobileCapabilitySkips`, `TestMobileNoLabInfrastructure` (asserts no lab profile/compose infrastructure references in mobile packages/compose).

**Step 1: Write failing tests** Exact command:
```sh
docker compose run --rm gotool go test ./internal/mobile ./internal/attcoverage -run 'TestMobileAssignedDeviceValidation|TestFridaScriptCatalog|TestMobileCapabilitySkips|TestMobileNoLabInfrastructure' -count=1
```
Expected: FAIL.

**Step 2: Implement** device endpoint validation, Frida catalog/hashes, skip registration and tests. No compose profile/service, no lab script, no vulnerable-app pins/downloads, no mock device. Frida scripts are loaded from the embedded catalog only; no agent-supplied script path.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/mobile ./internal/attcoverage -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```

**Step 4: Commit** `feat(m10): add assigned mobile device onboarding and frida script catalog`

---

### Task 5: Mobile dynamic instrumentation pack (adb, Frida, objection, drozer pin-or-skip; MobSF skip)

**Files:**
- Create: `docker/mobile-dynamic.Dockerfile`, `docker/mobile-dynamic/run_mobile_tool.sh`, `internal/sandbox/mobiledyntools.go`, `internal/sandbox/mobiledyntools_test.go`, `internal/toolcatalog/manifests/{adb_action,frida_action,objection_action}.json`, `internal/toolcatalog/manifests/drozer_action.json` only if pinned (otherwise capability record in Task 4), `internal/toolcatalog/args_mobile_dynamic.go`, `internal/toolcatalog/args_mobile_dynamic_test.go`, `internal/toolexec/parsers_mobile_dynamic.go`, `internal/toolexec/parsers_mobile_dynamic_test.go`, `internal/toolexec/mobiledyninputs.go`, `internal/toolexec/mobiledyninputs_test.go`, `internal/attcoverage/capabilities_mobile.go` (append verified drozer skip only)
- Depends on: Tasks 2 (CredentialSink + mobile auth), 3 (static pack), 4 (device/Frida catalog)
- Modify: none shared (`CredentialSink`/`ToolRunSpec`/executor already owned by Tasks 1/2)

**Interfaces:**
- All four dynamic manifests set `binary`/`argv_prefix[0]` to `/opt/rt-mobile/run_mobile_tool.sh` (baked into the image); `BuildArgs` emits only fixed wrapper argv (tool name + validated action/module/package_id/remote_path/script_id/duration), never unresolved target values.
- Complete manifest policy metadata (every field validated; no placeholders):
  | Manifest | pack/class | license / license_note | approval_class / action_classes | risk / requires_approval | allowed_roles | timeout_max_s / max_output_bytes | sandbox_limits | uses_credentials / lab_profile / lab_only / network_mode / gateway_protocols | attack_technique_ids |
  |---|---|---|---|---|---|---|---|---|---|
  | `adb_action` | mobile / mobile | Apache-2.0 / "Android platform-tools adb Apache-2.0; in-repo wrapper script MIT" | mobile_dynamic / every action key→mobile_dynamic | high / true | exploit, verifier | 120 / 8388608 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | false / "" / false / gateway / ["tcp"] | T1623.001, T1420, T1422, T1422.001, T1424, T1426, T1418, T1418.001, T1513, T1414, T1421, T1533, T1409, T1635.001 |
  | `frida_action` | mobile / mobile | LGPL-2.1-or-later / "frida-tools LGPL-2.1-or-later; in-repo Frida scripts MIT" | mobile_dynamic / `{"_default":"mobile_dynamic"}` | high / true | exploit, verifier | 120 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | false / "" / false / gateway / ["tcp"] | T1521.003, T1630.003, T1633.001, T1635, T1617, T1414, T1635.001 |
  | `objection_action` | mobile / mobile | GPL-3.0 / "objection GPL-3.0 internal-only; in-repo wrapper MIT" | mobile_dynamic / every action (`env_info`,`activity_list`,`ssl_pinning_bypass`,`root_detection_bypass`)→mobile_dynamic | high / true | exploit, verifier | 120 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | false / "" / false / gateway / ["tcp"] | T1426, T1424, T1521.003, T1630.003 |
  | `drozer_action` (conditional) | mobile / mobile | GPL-3.0 / "drozer GPL-3.0 internal-only; in-repo wrapper MIT" (only created after pinned build + verified upstream license) | mobile_dynamic / every module (`modules_list`,`package_info`,`intent_test`)→mobile_dynamic | high / true | exploit, verifier | 120 / 1048576 | memory_bytes 268435456, nano_cpus 0.5, pids_limit 256 | false / "" / false / gateway / ["tcp"] | T1418, T1635.001 |
  Conditional rule (all conditional manifests in this plan): create `drozer_action.json` only if the pinned binary/version and its verified upstream license are recorded in the U6 pin manifest and the tool passes proxy/device smoke tests; otherwise create no manifest and register a `PlatformSkip` (`drozer_action`) with the exact reason. No fake/placeholder license. No `mobsf_scan` manifest (documented skip from Task 4).
- `adb_action` schema:
```json
{"type":"object","additionalProperties":false,"required":["device_id","action"],"properties":{"device_id":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["devices","getprop","pm_list","ps","dumpsys_package","screencap","clipboard_get","logcat","netstat","find_app_data","ip_config","connectivity_check","pull_app_data","backup_app","input_deeplink"]},"package_id":{"type":"string","maxLength":255},"remote_path":{"type":"string","maxLength":1024},"max_bytes":{"type":"integer","minimum":1024,"maximum":8388608}}}
```
  `find_app_data` runs fixed `run-as <authorized package> find /data/data/<authorized package> -maxdepth 4 -type f 2>/dev/null`; `ip_config` runs fixed `ip addr`/`ip route`; `connectivity_check` runs fixed `ping -c 1 -W 2 <prepared allowlisted host>` where the host comes only from a preparer-validated allowlisted scope target (`PWNIX_MOBILE_CONNECTIVITY_HOST`, never an agent-supplied host). `pull_app_data`/`backup_app` require an authorized package and a Task 2 `ValidateRemotePath` path; `backup_app` uses fixed `adb backup` argv for the authorized app only, parses the `.ab` header/entries with a bounded parser, and stores metadata only; any extracted secret bytes go only to `/work/secret-out/...` → CredentialSink. `screencap`/`clipboard_get` are capped/redacted. No arbitrary shell.
- `frida_action` schema `{device_id, package_id, script_id, duration_s (1..60)}`; `objection_action` schema `{device_id, package_id, action enum}` with actions `env_info|activity_list|ssl_pinning_bypass|root_detection_bypass`; `drozer_action` schema `{device_id, package_id, module enum}` with modules `modules_list|package_info|intent_test` (only if pinned/verified).
- Fixed argv through the wrapper:
```go
// BuildArgs (static, target-independent):
//   /opt/rt-mobile/run_mobile_tool.sh <adb|frida|objection|drozer> <validated action/module> [package_id] [remote_path] [script_id] [duration_s]
// run_mobile_tool.sh reads preparer env (PWNIX_MOBILE_DEVICE_HOST, PWNIX_MOBILE_DEVICE_PORT,
//   PWNIX_MOBILE_DEVICE_SERIAL, PWNIX_MOBILE_PACKAGE, PWNIX_MOBILE_SCRIPT_FILE, PWNIX_MOBILE_CONNECTIVITY_HOST)
//   and execs fixed tool argv (no eval, no word-splitting, no agent-controlled shell text; only validated env values inserted quoted into fixed argv positions; rejects missing/invalid env values):
// adb connect (before any adb action): adb connect "$PWNIX_MOBILE_DEVICE_HOST:$PWNIX_MOBILE_DEVICE_PORT", then verify "$PWNIX_MOBILE_DEVICE_SERIAL" appears in `adb devices`
// adb: adb -s "$PWNIX_MOBILE_DEVICE_SERIAL" shell <fixed command tokens>
// adb find_app_data: adb -s "$PWNIX_MOBILE_DEVICE_SERIAL" shell run-as "$PWNIX_MOBILE_PACKAGE" find "/data/data/$PWNIX_MOBILE_PACKAGE" -maxdepth 4 -type f 2>/dev/null
// adb ip_config: adb -s "$PWNIX_MOBILE_DEVICE_SERIAL" shell ip addr / ip route
// adb connectivity_check: adb -s "$PWNIX_MOBILE_DEVICE_SERIAL" shell ping -c 1 -W 2 "$PWNIX_MOBILE_CONNECTIVITY_HOST"
// frida: frida -H "$PWNIX_MOBILE_DEVICE_HOST:$PWNIX_MOBILE_DEVICE_PORT" -f "$PWNIX_MOBILE_PACKAGE" -l "$PWNIX_MOBILE_SCRIPT_FILE" --no-pause -q -t <duration_s>
// objection: objection -g "$PWNIX_MOBILE_PACKAGE" connect "$PWNIX_MOBILE_DEVICE_HOST:$PWNIX_MOBILE_DEVICE_PORT" explore -c "<fixed command>"
```
  Wrapper validates host/port/serial/package/script path prefix `/work/input/frida/`/connectivity host against safe patterns; connects via `adb connect` and verifies the assigned serial before adb actions; no `eval`/word-splitting/agent-controlled shell text (only validated quoted env values in fixed argv positions); no arbitrary shell, no script path outside `/work/input/frida/`, no package outside the authorization row; resolvable env values are bound in approval `PreparedFields` (`device_endpoint`, `device_id`, `app_authorization_id`, `script_sha256`, `connectivity_host`).
- `mobiledyninputs.go` implements `InputPreparer`: `req.Deps.MobileAuth.RequireActiveDevice`, `RequireAuthorizedApp`; validates device endpoint/scope via Task 4 `ValidateAssignedDevice`; stages the Frida script read-only at `/work/input/frida/<script>.js` and sets `PWNIX_MOBILE_SCRIPT_FILE`; sets `Targets` from `DeviceTargets` (host/port/tcp; adb or frida port configured on device row attributes), `Env` only non-secret `PWNIX_MOBILE_DEVICE_HOST`, `PWNIX_MOBILE_DEVICE_PORT`, `PWNIX_MOBILE_DEVICE_SERIAL`, `PWNIX_MOBILE_PACKAGE`, `PWNIX_MOBILE_SCRIPT_FILE`, `PWNIX_MOBILE_CONNECTIVITY_HOST` (connectivity host validated against allowlisted scope), `PreparedFields` (`device_id`, `app_authorization_id`, `script_id`, `script_sha256`, `device_endpoint`, `connectivity_host`), `CredentialOutFiles` = `["/work/secret-out/token"]` when action is `frida_action` with `shared_prefs_dump`/`keystore_probe` or `pull_app_data`/`backup_app` secret extraction, `CollectFiles` for bounded output, and cleanup plan `remove /tmp/rt-mobile-*`. Rejects hidden/real device serials not matching the row; preflights frida-server version over the device endpoint and fails with explicit skip reason if absent (never pushes/installs it).
- Parser/wrapper: Frida script output writes extracted token bytes only to `/work/secret-out/token` and prints metadata JSON; parser redacts via `vault.Redactor` + `intel.RedactSecrets`; cleanup removes any M10-created temporary device file (e.g. pspy-like temp scripts if any; Frida uses RPC no push) and records an attestation output; tests verify cleanup/attestation and that the sentinel token appears only in the CredentialSink callback and never in stdout/artifacts/events/logs.

**Step 1: Write failing tests** (manifest schema/policy metadata/argv injection, Frida catalog hashes and ATT&CK IDs, authorization gate, device endpoint gateway targets, `run_mobile_tool.sh` resolved-argv/env-injection tests (`TestMobileDynamicWrapper` with fake adb/frida binaries asserting `adb connect`/serial verification and fixed argv), parser redaction, secret-out → CredentialSink, cleanup/attestation, no frida-server push, MobSF absent). Exact command:
```sh
docker compose run --rm gotool go test ./internal/mobile ./internal/toolcatalog ./internal/toolexec ./internal/sandbox -run 'TestMobileDynamic|TestFridaScriptCatalog|TestADBAction|TestMobileDynamicAuthorizationGate|TestMobileDynamicWrapper|TestMobileDynamicParser|TestMobileSecretOut' -count=1
```
Expected: FAIL.

**Step 2: Implement** the pinned image (adb, frida-tools, objection; drozer only if verified), `run_mobile_tool.sh` wrapper (resolves preparer env into fixed argv, rejects injection), manifests, fixed wrapper-argv builders, parsers, preparer and tests. Any unpinnable tool is omitted with a `PlatformSkip` record; no placeholder manifest. Tests use a fake `adb` executable on `PATH` and an in-process fake Frida/device endpoint; no real device. No `frida-server` binary is pushed; if the assigned device lacks a running server, fail/skip explicitly.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/mobile ./internal/toolcatalog ./internal/toolexec ./internal/sandbox ./internal/attcoverage -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```
Guarded assigned-device smoke (skip when env absent):
```sh
docker compose run --rm -e PWNIX_ASSIGNED_MOBILE_LIVE=1 -e PWNIX_ASSIGNED_MOBILE_ENDPOINT -e PWNIX_ASSIGNED_MOBILE_PORT -e PWNIX_ASSIGNED_MOBILE_SERIAL -e PWNIX_ASSIGNED_MOBILE_PACKAGE -e PWNIX_ASSIGNED_MOBILE_APP_ARTIFACT gotool go test ./internal/mobile -run TestMobileAssignedDeviceSmoke -count=1
```

**Step 4: Commit** `feat(m10): add mobile dynamic instrumentation pack with frida scripts and credential sink`

---

### Task 6: Mobile ATT&CK mapping, Recorder hook, integration and guarded assigned smoke

**Files:**
- Create: `internal/attcoverage/platform_mobile.go`, `internal/attcoverage/platform_mobile_test.go`, `internal/attack/m10_mobile.go`, `internal/attack/m10_mobile_test.go`, `internal/mobiletools/{specs.go,executor.go,specs_test.go,executor_test.go}`, `internal/mobile/integration_test.go`, `docs/guides/mobile-platform.md`, `docs/superpowers/reports/2026-12-18-pwnix-m10-mobile-acceptance.md`
- Modify: `internal/attcoverage/capabilities_mobile.go` (final mobile skips only); mobile manifest `attack_technique_ids` only if a verified ID was missing
- Note: `internal/attack/m10_hooks.go` (registry + U2 recorder adapter) and `internal/toolexec/attack_hook.go` are owned by Task 1; Task 6 creates only `internal/attack/m10_mobile.go` registering mobile mappings via `RegisterM10StepMapping` in `init()`.

**Interfaces:**
- `platform_mobile.go` registers every row from spec §3.2 (the expanded 145-row per-tactic table, including T1406/T1406.002/T1575/T1437.001/T1532 as `mapped`, T1516 skipped in both tactics, T1474 parent mapped/sub-techniques excluded, all T1636.001–.005 and T1474.001–.003 rows) through `RegisterPlatformTechniques` in `init()`. Status vocabulary is `TechniqueStatus`; `TacticID`/`TacticName` come from `Tactics(PlatformMobile)` (12 v20 tactics). Registry uniqueness `(ID,TacticID,Platform)`; one row per tactic.
- `internal/attack/m10_mobile.go` (package `attack`) calls `RegisterM10StepMapping` from Task 1 `init()` with M10 mobile `(tool,action,script,scenario)` → Mobile ATT&CK IDs for every executable row: `adb_action` fixed shell actions (`getprop` T1623.001/T1426, `pm_list` T1623.001/T1418/T1418.001, `ps` T1623.001/T1424, `dumpsys_package` T1623.001, `screencap` T1623.001/T1513, `clipboard_get` T1623.001/T1414, `logcat` T1623.001, `netstat` T1623.001/T1421, `find_app_data` T1623.001/T1420, `ip_config` T1623.001/T1422, `connectivity_check` T1623.001/T1422.001, `input_deeplink` T1623.001/T1635.001), `adb_action` non-shell actions (`devices` none; `pull_app_data` T1533/T1409; `backup_app` secret-only none), `frida_action` scripts (`ssl_pinning_bypass` T1521.003, `root_detection_bypass` T1630.003, `emulator_detection_bypass` T1633.001, `shared_prefs_dump`/`keystore_probe` T1635, `class_trace`/`webview_inspect` T1617, `clipboard_monitor` T1414, `intent_monitor` T1635.001), `objection_action` actions (`env_info` T1426, `activity_list` T1424, `ssl_pinning_bypass` T1521.003, `root_detection_bypass` T1630.003), `drozer_action` modules (`modules_list`/`package_info` T1418, `intent_test` T1635.001; `BuildArgs` emits module as argv token and Executor maps args `module` to `AttackStepInput.Action`/`M10StepMapping.Action`). `apk_static`/`ipa_static` register no executable mapping (static observation only, never T1406/T1406.002 executable claims); `stage_data`/T1532 remains `mapped` (no mobile mapping). Tests with fake `attack.Recorder` via `M10Hooks` assert `RecordStep` receives exact IDs for every executable row and no step for skipped/mapped-only/static observations.
- `internal/mobiletools/{specs.go,executor.go}`: `func Register() error` registers pure internal tool `mobile_frida_catalog` (`InternalToolSpec{Name:"mobile_frida_catalog", Description, Roles:["analyst","verifier"], Schema:{"type":"object","additionalProperties":false,"properties":{"script_id":{"type":"string","maxLength":128}}}, PolicyMeta: pack `mobile`, class `mobile`, risk `low`, network_mode `"none"`, approval_class `"recon"`, RequiresApproval:false, Validate/Sanitize/Execute returning script metadata + SHA-256 only (no script body), bounded}`). No network/store dependency; imports `internal/engine` only; no cycle. Registered via `platformtools.RegisterAll` in Task 15; tests assert Register idempotency at platformtools level.
- `docs/guides/mobile-platform.md` contains the complete matrix table (145 rows, one per `(ID,TacticID,Platform)`), the 12 tactic IDs, the assigned-target device/app workflow, the "no lab target mode" non-goal statement, skips and exact mechanisms. A docs contract test extracts all `T\d{4}(\.\d{3})?` IDs + tactics and asserts **set equality** with `TechniquesForPlatform(PlatformMobile)` plus tactic IDs; no duplicate `(ID,TacticID)` rows; every `PlatformSkips()` mobile skip name appears with reason.
- `internal/mobile/integration_test.go`:
  - `TestMobileAttackMapping`: every executable row has a verified callable tool/script in `platform_mobile.go` + a `m10_mobile.go` `RegisterM10StepMapping` entry (including T1623.001 on all fixed `adb shell` actions and drozer module key extraction from args `module`); every manifest `attack_technique_ids` entry exists in registry and is not `excluded`; skipped rows have no manifest (except a parent with executable sub-technique, documented); T1406/T1406.002/T1532/T1575/T1437.001 are `mapped`, T1548.001/.003/T1053.003/T1543.002 statuses are verified in Task 11 separately.
  - `TestMobileAssignedDeviceSmoke` (`PWNIX_ASSIGNED_MOBILE_LIVE=1`): static analysis on an assigned authorized APK artifact if provided; dynamic adb/Frida only if `PWNIX_ASSIGNED_MOBILE_ENDPOINT`/device row/Frida server verify; otherwise `t.Skip` with exact reason; present-but-wrong target fails.

**Step 1: Write failing tests** Exact command:
```sh
docker compose run --rm gotool go test ./internal/attcoverage ./internal/mobile ./internal/attack ./internal/mobiletools -run 'TestMobileAttackMapping|TestMobileDocsContract|TestM10RecorderHooks|TestMobileToolsRegister' -count=1
```
Expected: FAIL.

**Step 2: Implement** the registry rows, `internal/attack/m10_mobile.go` mapping registration, mobiletools pure internal tool, docs matrix and integration tests. Executable mobile actions record through the Task 1 `AttackStepHook`/`M10Hooks` adapter to the single U2 `attack.Recorder` (no second recorder); parser results flow to case items/artifacts and the existing Reporter/report path, and any mobile finding stays unverified until the existing U1/U4 verification gate marks it verified. No invented IDs: every ID is from the v20 Mobile matrix verified by the Task 13 script; unknown IDs fail `ValidatePlatformTechnique`. Record the mobile acceptance report with commands, pins, skips and actual results (no fake pass).

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/attcoverage ./internal/mobile ./internal/attack ./internal/mobiletools -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```
Guarded assigned-device smoke:
```sh
docker compose run --rm -e PWNIX_ASSIGNED_MOBILE_LIVE=1 -e PWNIX_ASSIGNED_MOBILE_ENDPOINT -e PWNIX_ASSIGNED_MOBILE_PORT -e PWNIX_ASSIGNED_MOBILE_SERIAL -e PWNIX_ASSIGNED_MOBILE_PACKAGE -e PWNIX_ASSIGNED_MOBILE_APP_ARTIFACT gotool go test ./internal/mobile -run TestMobileAssignedDeviceSmoke -count=1
```

**Step 4: Commit** `feat(m10): map mobile attack techniques and record mobile acceptance`

---

### Task 7: Identity assigned-target configuration and endpoint validation

**Files:**
- Create: `internal/identitytarget/{target.go,target_test.go,endpoint.go,endpoint_test.go}`, `internal/attcoverage/capabilities_identity.go`, `internal/attcoverage/capabilities_identity_test.go`
- Modify: none shared (no mock tenant server/command, no compose profile, no lab script)

**Interfaces:**
- `internal/identitytarget/target.go`:
```go
func ValidateIdentityTarget(t domain.PlatformTarget, eng domain.Engagement) error
func ResolveBaseURL(t domain.PlatformTarget) (string, error)
func ValidateEndpoint(rawURL string, allowedHosts []string) error
```
  Rules: target mode must be `assigned_sandbox` (no lab/production); platform `identity`; provider_kind `entra|okta|google`; HTTPS only; no userinfo/query/fragment/path traversal; exact host membership in `allowedHosts` (host-only entries, no wildcard except explicit leading-dot suffix entries validated); `tenant_id` non-empty and must match target tenant (token-claim match enforced by Task 8 wrapper); redirects re-validated and confined to allowlist (wrapper test); `credential_ref` required and non-empty; `assigned_by`/`authorization_note` required; no unassigned real IdP host allowed even if DNS resolves to an allowed IP; hostnames are compared case-insensitively without trailing dot.
- `internal/identitytarget/endpoint.go`: pure HTTP endpoint helper used by `cmd/rt-identity` (Task 8) with a no-redirect client factory that revalidates each redirect target against `allowedHosts`, TLS verification required (no InsecureSkipVerify), bounded response body (≤4 MiB) and request timeout; unit tests use `httptest` TLS servers with host allowlists and redirects (in-process test double only, not a deployed mock tenant).
- `internal/attcoverage/capabilities_identity.go` registers `PlatformSkip` records for `roadtools_dump`, `azurehound_collect`, `aadinternals_action`, `graphrunner_action` only when Task 8 pin verification fails (exact reason); `identity_action` is always present.
- Tests: `TestIdentityTargetValidation` (assigned mode only, rejects lab/production, HTTPS/allowlist/tenant/redirect/credential/assignment errors), `TestIdentityEndpointAllowlist`, `TestIdentityCapabilitySkips`. No mock tenant server/compose/script; no lab profile.

**Step 1: Write failing tests** Exact command:
```sh
docker compose run --rm gotool go test ./internal/identitytarget ./internal/platformtarget ./internal/attcoverage -run 'TestIdentityTargetValidation|TestIdentityEndpointAllowlist|TestIdentityCapabilitySkips' -count=1
```
Expected: FAIL.

**Step 2: Implement** target validation, endpoint validation/client helper and tests using in-process `httptest` fixtures. No external network calls; no mock tenant service.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/identitytarget ./internal/platformtarget ./internal/attcoverage -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```

**Step 4: Commit** `feat(m10): add identity assigned target configuration and endpoint validation`

---

### Task 8: Identity tools + assigned-target contracts + identity ATT&CK mapping

**Files:**
- Create: `docker/identity-tools.Dockerfile`, `internal/sandbox/identitytools.go`, `internal/sandbox/identitytools_test.go`, `internal/toolexec/identityinputs.go`, `internal/toolexec/identityinputs_test.go`, `internal/toolcatalog/manifests/identity_action.json`, `internal/toolcatalog/manifests/{roadtools_dump,azurehound_collect,aadinternals_action,graphrunner_action}.json` only if pinned/licensed, `internal/toolcatalog/args_identity.go`, `internal/toolcatalog/args_identity_test.go`, `internal/toolexec/parsers_identity.go`, `internal/toolexec/parsers_identity_test.go`, `internal/identitytools/{specs.go,executor.go,specs_test.go,executor_test.go}`, `cmd/rt-identity/main.go`, `cmd/rt-identity/main_test.go`, `internal/attcoverage/platform_identity.go`, `internal/attcoverage/platform_identity_test.go`, `internal/attack/m10_identity.go`, `internal/attack/m10_identity_test.go`
- Modify: `internal/attcoverage/capabilities_identity.go` (verified skips only)
- Depends on: Tasks 2 (CredentialSink/vault/auth), 7 (identity target validation)
- Note: `CredentialSink`/`ToolRunSpec.CredentialOutFiles` are already owned/created by Task 2; Task 8 consumes them (no `credential_sink.go` or `sandbox/manager.go` edits here). `internal/attack/m10_hooks.go` is owned by Task 1; Task 8 creates only `internal/attack/m10_identity.go` registering identity mappings via `RegisterM10StepMapping` in `init()`.

**Interfaces:**
- `identity_action` manifest complete policy metadata: `pack:"identity"`, `class:"identity"`, `license:"MIT"`, `license_note:"in-repo rt-identity wrapper and stdlib HTTP client; optional RoadTools/AzureHound tool manifests carry their own license values only when pinned"`, `approval_class:"identity_cloud"`, `action_classes` mapping every action to `"identity_cloud"`, `risk:"high"`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit","verifier"]`, `timeout_max_s:120`, `max_output_bytes:1048576`, `sandbox_limits:{memory_bytes:536870912,nano_cpus:0.5,pids_limit:256}`, `uses_credentials:true`, `lab_profile:""`, `lab_only:false`, `network_mode:"proxy"`, `attack_technique_ids` matching executable identity rows (`T1078.004`, `T1528`, `T1550.001`, `T1098.001`, `T1098.003`, `T1087.004`, `T1526`). No `VariantPolicy` (single assigned mode); base is non-lab-only with `network_mode:"proxy"` (rtguard; M11 Tor later), never gateway/direct.
- Schema:
```json
{"type":"object","additionalProperties":false,"required":["action","target_mode","credential_ref"],"properties":{"action":{"type":"string","enum":["token_devicecode","token_client_credentials","graph_users","graph_apps","consent_grant","prt_issue","oauth_app_register","okta_authn","google_directory_users"]},"target_mode":{"type":"string","enum":["assigned_sandbox"]},"credential_ref":{"type":"string","minLength":1,"maxLength":128},"tenant_id":{"type":"string","maxLength":255},"username":{"type":"string","maxLength":255},"max_items":{"type":"integer","minimum":1,"maximum":100}}}
```
  `credential_ref` is a vault credential ID; target endpoint/tenant resolved from the active `platform_targets(engagement, "identity")` row by the preparer (`tenant_id` arg must match row if provided; never a URL field).
- `identityinputs.go` implements `InputPreparer`: `req.Deps.PlatformTargets.RequireActive(engagementID, "identity")`, `identitytarget.ValidateIdentityTarget`, validate `target_mode == "assigned_sandbox"`, tenant match, `credential_ref` ownership by confirming the target row's `credential_ref` equals the argument and the credential appears in `req.Deps.Vault.ListMasked(engagementID)` (no decrypt in the preparer); the executor resolves secret material through `req.Deps.CredentialResolver` into `CredentialFiles` (0400) or allowlisted env placeholders: preparer returns `PreparedFields{"target_id": target.ID, "endpoint": target.Endpoint, "tenant_id": target.TenantID, "credential_ref": target.CredentialRef}`, non-secret `Env` `PWNIX_IDENTITY_BASE_URL`, `PWNIX_IDENTITY_TENANT`, `PWNIX_IDENTITY_PROVIDER`, `PWNIX_IDENTITY_RATE_RPM`, `PWNIX_IDENTITY_RATE_BURST`, `PWNIX_IDENTITY_MAX_RETRIES`; credential secret material is staged by the existing executor credential path into `CredentialFiles` (0400) or allowlisted env placeholders, never in preparer files/fields. `Targets` includes endpoint host/HTTPS for scope check. `CredentialOutFiles` = [`/work/secret-out/token`] for token actions. Rejects wrong tenant/out-of-scope host/missing row/credential not owned by engagement; no approval is created on these errors (Task 1 order).
- `cmd/rt-identity`: fixed actions read `PWNIX_IDENTITY_BASE_URL`/`PWNIX_IDENTITY_TENANT`/`PWNIX_IDENTITY_PROVIDER` from env (set by preparer from target row, never args), validate with `identitytarget.ValidateEndpoint`, call fixed endpoints with `identitytarget` no-redirect TLS client, honor per-host token bucket + per-run cap + bounded 429 Retry-After backoff (default 5 attempts, 2s base, 30s max, jitter; fake-clock tests), write any token/cookie/PRT only to `/work/secret-out/token` (bounded ≤64 KiB), print metadata only (`{"credential_written":true,"action":"...","status":"ok","cleanup_attestation":"..."}`), and for mutation actions (`oauth_app_register`, `consent_grant`) delete any created app/permission in a `finally` block with bounded retry (404 tolerated) and record an idempotent cleanup attestation; tests assert cleanup called, attested, idempotent, and no residual object on failure paths.
- Conditional manifests `roadtools_dump`, `azurehound_collect`, `aadinternals_action`, `graphrunner_action` (create only when pinned/verified; otherwise exact `PlatformSkip` with reason; no placeholder/fake license). Every conditional manifest inherits this exact template: `pack:"identity"`, `class:"identity"`, `approval_class:"identity_cloud"`, `action_classes` mapping every fixed action enum key (or `_default` for action-less) to `"identity_cloud"`, `risk:"high"`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit","verifier"]`, `timeout_max_s:120`, `max_output_bytes:1048576`, `sandbox_limits:{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256}`, `uses_credentials:true`, `lab_profile:""`, `lab_only:false`, `network_mode:"proxy"`, `attack_technique_ids` matching its executable identity rows (`roadtools_dump`: T1087.004,T1526; `azurehound_collect`: T1087.004,T1526; `aadinternals_action`: T1078.004,T1528; `graphrunner_action`: T1078.004,T1526,T1098.003); `license`/`license_note` are set to the verified upstream SPDX license/note recorded in the U6 pin manifest (no manifest is created if the upstream license cannot be verified, and `roadtools_dump`/`azurehound_collect` additionally require the verified authority/base URL override to the assigned target). `aadinternals_action`/`graphrunner_action` are created only when PowerShell modules are digest-pinnable and pinned/licensed; otherwise `PlatformSkip`.
- `internal/attack/m10_identity.go` (package `attack`) calls `RegisterM10StepMapping` from Task 1 `init()` with `identity_action` action → technique IDs for every executable row: `token_devicecode` → T1078.004,T1528; `token_client_credentials` → T1078.004,T1550.001; `graph_users`/`google_directory_users` → T1087.004; `graph_apps` → T1526; `consent_grant` → T1550.001,T1098.003; `prt_issue` → T1550.001; `oauth_app_register` → T1098.001,T1098.003; `okta_authn` → T1078.004,T1087.004. Tests with fake Recorder via `M10Hooks` assert exact IDs for every executable row and no step for mapped/skipped rows.
- `identitytools.Register() error` registers pure internal helper `identity_target_validate` (`InternalToolSpec{Name:"identity_target_validate", Roles:["analyst","verifier"], Schema:{"type":"object","additionalProperties":false,"required":["provider_kind","tenant_id","endpoint","allowed_hosts"],"properties":{"provider_kind":{"type":"string","enum":["entra","okta","google"]},"tenant_id":{"type":"string","minLength":1,"maxLength":255},"endpoint":{"type":"string","minLength":1,"maxLength":512},"allowed_hosts":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":32}}}`, PolicyMeta pack identity/class identity/risk low/network "none"/approval_class "recon"/RequiresApproval false, Validate/Sanitize/Execute calls `identitytarget.ValidateEndpoint`/target rules and returns redacted `{valid:true,host,provider_kind,tenant_id}`; no DB/network/secrets}). No cycle: imports `internal/engine`, `internal/identitytarget`; engine never imports identitytools.
- `platform_identity.go` registers the spec §4.3 identity table as **23 rows from 14 unique IDs**, expanded per `(ID,TacticID,Platform)` with `TacticID`/`TacticName` from `Tactics(PlatformEnterprise)` (Enterprise v20 names including Stealth TA0005 and Defense Impairment TA0112; multi-tactic IDs T1078.004, T1098.001, T1098.003, T1556.006, T1556.009 have one row per tactic); executable IDs T1078.004, T1528, T1550.001, T1098.001, T1098.003, T1087.004, T1526; mapped T1539, T1606.001, T1606.002, T1621, T1556.006, T1556.009; skipped T1566.002. Tests assert 23 rows, unique `(ID,TacticID,Platform)`, every row's TacticID/TacticName matches `Tactics(PlatformEnterprise)`, every executable row maps to a wrapper action + `m10_identity.go` mapping, manifest attack IDs exist and are not excluded, skip T1566.002 has no manifest.

**Step 1: Write failing tests** (`TestIdentityActionManifest`, `TestIdentityActionArgv`, `TestIdentityEndpointTarget`, `TestIdentityTargetMismatch`, `TestIdentityTokenNeverPersisted`, `TestIdentityRateCapBackoff`, `TestIdentityCleanupAttestation`, `TestIdentityAttackMapping`, `TestIdentityRecorderHooks`, `TestIdentityReadOnlyDefault`, `TestIdentityToolsRegister`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/toolexec ./internal/toolcatalog ./internal/identitytarget ./internal/identitytools ./internal/attcoverage ./internal/attack -run 'TestIdentityAction|TestIdentityEndpointTarget|TestIdentityTargetMismatch|TestIdentityTokenNeverPersisted|TestIdentityRateCapBackoff|TestIdentityCleanupAttestation|TestIdentityAttackMapping|TestIdentityRecorderHooks|TestIdentityReadOnlyDefault|TestIdentityToolsRegister' -count=1
```
Expected: FAIL.

**Step 2: Implement** the pinned image, manifest/builders/parsers, preparer, wrapper, pure internal helper, identity mapping (`platform_identity.go` 23 rows + `internal/attack/m10_identity.go` recorder mappings) and tests. Tests use in-process `httptest` TLS fixtures with 429/500/redirect/wrong-tenant responses and a fake sandbox that writes sentinel token bytes to `/work/secret-out/token`; assert sentinel appears in no artifact/stdout/event/log/DB plaintext and the fake CredentialSink received it. Negative tests cover wrong tenant, out-of-scope host, token leak, approval hash mismatch, cross-engagement credential isolation, production/lab mode rejection. No test contacts a real identity provider.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/toolexec ./internal/toolcatalog ./internal/identitytarget ./internal/identitytools ./internal/attcoverage ./internal/attack ./internal/sandbox ./cmd/rt-identity -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```
Guarded assigned-target smoke (skip when env absent; env values must match the engagement target row):
```sh
docker compose run --rm -e PWNIX_ASSIGNED_SAAS_LIVE=1 -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_SAAS_ENDPOINT -e PWNIX_ASSIGNED_SAAS_TENANT -e PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF -e PWNIX_ASSIGNED_SAAS_PROVIDER gotool go test ./internal/identitytools -run TestIdentityAssignedSandboxSmoke -count=1
```

**Step 4: Commit** `feat(m10): add identity tools with vaulted tokens and assigned-target contracts`

---

### Task 9: Kubernetes assigned-target configuration, kubeconfig/fingerprint validation and scenario manifests

**Files:**
- Create: `internal/k8starget/{target.go,kubeconfig.go,scenarios.go,target_test.go,kubeconfig_test.go,scenarios_test.go}`, `internal/k8starget/manifests/*.yaml`, `internal/attcoverage/capabilities_k8s.go`, `internal/attcoverage/capabilities_k8s_test.go`
- Modify: `go.mod` only if needed to promote `go.yaml.in/yaml/v3 v3.0.6` from indirect to direct (already present at HEAD; no new dependency; Task 1 records whether U3 promoted it)
- No compose profile, no local cluster (k3s/kind/k3d/minikube), no lab script.

**Interfaces:**
- `internal/k8starget/target.go`:
```go
func ValidateKubernetesTarget(t domain.PlatformTarget, eng domain.Engagement) error
const (
    ScenariosLabelKey = "rt.engagement"
    NamespacePrefix   = "rt-"
)
```
  Rules: target mode `assigned_sandbox` only; platform `kubernetes`; endpoint HTTPS API server URL with no userinfo/query/fragment; `cluster_fingerprint` non-empty; namespace allowlist non-empty; label allowlist valid map; `credential_ref` non-empty; `assigned_by`/`authorization_note` required; no `lab`/`production` modes.
- `internal/k8starget/kubeconfig.go`:
```go
func ClusterFingerprint(server string, caData []byte, contextName string) string // sha256 canonical: server+"\n"+sha256(caData)+"\n"+contextName
func ValidateKubeconfig(t domain.PlatformTarget, kubeconfig []byte) error
```
  Parses with `go.yaml.in/yaml/v3` (promote direct if needed); requires exactly one cluster/context/user, `server == t.Endpoint`, fingerprint == `t.ClusterFingerprint`, no `exec:` auth plugin, no `tokenFile`/path-based client-certificate/key outside embedded data, context cluster name equal to pinned one, no proxy-url override to an unassigned host, bounded ≤256 KiB.
- `internal/k8starget/scenarios.go`:
```go
type Scenario struct {
    ID, Name, Description, ManifestFile string
    TechniqueIDs []string
    Risk         string
    Cleanup      bool
}
func Scenarios() []Scenario
func Manifest(id string) ([]byte, error)
```
  Scenarios: `rbac_overpermissive`, `sa_token_automount`, `api_exposure`, `kubelet_exposure` (documented skip/observation if the assigned cluster does not expose kubelet), `admission_bypass`, `secret_exposure`, `privileged_escape`. Manifests are bounded, namespaced `rt-*`, labeled `rt.engagement=<id>`, cleaned by `apply_scenario` wrapper/`delete_resource`; no agent-supplied YAML; no local etcd service is deployed. `kubelet_exposure` and `etcd_unauth_exposure` are documented via skip records if not observable on the assigned cluster.
- `internal/attcoverage/capabilities_k8s.go` registers `PlatformSkip` records: `kubelet_exposure_unavailable` (only if the assigned cluster does not expose kubelet), `peirates_action` (interactive mode not supported), `kube_hunter_scan` (only if no proxy/HTTPS-compatible pinned mode verifies), `cdk_action` (only if unpinned/incompatible), `etcd_unauth_exposure` (no etcd service is deployed by M10; etcd exposure is assessed only if an unauthenticated etcd endpoint is present on the assigned target; skip when not observable). Exact reasons recorded; tests assert every skip has no manifest.
- Tests: `TestK8sTargetValidation`, `TestKubeconfigFingerprint`, `TestKubeconfigRejections` (exec plugin/path/swap/wrong server/fingerprint), `TestK8sScenarios` (YAML parse, labels/namespaces, bounded), `TestK8sCapabilitySkips`. In-process `httptest` fake Kubernetes API may be used in Task 10 tests; no cluster.

**Step 1: Write failing tests** Exact command:
```sh
docker compose run --rm gotool go test ./internal/k8starget ./internal/platformtarget ./internal/attcoverage -run 'TestK8sTargetValidation|TestKubeconfigFingerprint|TestKubeconfigRejections|TestK8sScenarios|TestK8sCapabilitySkips' -count=1
```
Expected: FAIL.

**Step 2: Implement** target validation, kubeconfig parser/fingerprint, scenario manifests and capability skips. No local cluster or lab profile/script. Scenario YAML is authored in-repo, bounded and tested with `go.yaml.in/yaml/v3`.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/k8starget ./internal/platformtarget ./internal/attcoverage -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```

**Step 4: Commit** `feat(m10): add kubernetes assigned target validation and scenario manifests`

---

### Task 10: Kubernetes tools + assigned-cluster contracts + k8s ATT&CK mapping

**Files:**
- Create: `docker/k8s-tools.Dockerfile`, `internal/sandbox/k8stools.go`, `internal/sandbox/k8stools_test.go`, `internal/toolcatalog/manifests/{kubectl_action,trivy_k8s_scan,kube_bench_scan}.json`, `internal/toolcatalog/manifests/{kube_hunter_scan,cdk_action}.json` only if pinned/licensed (otherwise capability records; `peirates_action` has no manifest by design), `internal/toolcatalog/args_k8s.go`, `internal/toolcatalog/args_k8s_test.go`, `internal/toolexec/parsers_k8s.go`, `internal/toolexec/parsers_k8s_test.go`, `internal/toolexec/k8sinputs.go`, `internal/toolexec/k8sinputs_test.go`, `internal/k8stools/{specs.go,executor.go,specs_test.go,executor_test.go}`, `internal/k8starget/jobs/kube-bench-job.yaml`, `internal/attcoverage/platform_k8s.go`, `internal/attcoverage/platform_k8s_test.go`, `internal/attack/m10_k8s.go`, `internal/attack/m10_k8s_test.go`
- Modify: `internal/attcoverage/capabilities_k8s.go` (verified skips only)
- Depends on: Tasks 2 (CredentialSink), 9 (k8starget)

**Interfaces:**
- `kubectl_action` manifest complete policy metadata: `pack:"kubernetes"`, `class:"kubernetes"`, `license:"Apache-2.0"`, `license_note:"kubectl Apache-2.0; in-repo wrapper scripts MIT"`, `approval_class:"kubernetes_access"`, `action_classes` mapping every action to `"kubernetes_access"`, `risk:"high"`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit","verifier"]`, `timeout_max_s:120`, `max_output_bytes:1048576`, `sandbox_limits:{memory_bytes:536870912,nano_cpus:0.5,pids_limit:256}`, `uses_credentials:true`, `lab_profile:""`, `lab_only:false`, `network_mode:"proxy"` (HTTPS via rtguard/M11 proxy; **no gateway/raw 6443**), `attack_technique_ids` matching executable K8s rows (`T1613`,`T1526`,`T1552.007`,`T1609`,`T1610`,`T1611`).
- Schema: strict object requiring `target_mode`, `credential_ref`, `action` (plus optional `namespace`, `resource`, `name`, `command`, `scenario` with `additionalProperties:false`); `target_mode` enum `["assigned_sandbox"]`; actions `get_pods`, `get_resources`, `get_secrets`, `describe`, `auth_can_i`, `exec_pod`, `logs`, `apply_scenario`, `delete_resource` (**no `port_forward`**); `scenario` is required for `apply_scenario` and must equal an allowlisted `internal/k8starget.Scenario` ID (e.g. `privileged_escape`) and is passed to `AttackStepInput.Scenario` for Recorder mapping. Fixed flags `--kubeconfig /work/creds/kubeconfig -n <validated namespace> -o json`; namespace/resource/name validated against target row allowlists; `apply_scenario` accepts only `internal/k8starget` scenario IDs; `exec_pod` runs a fixed command allowlist (`id`, `cat /var/run/secrets/kubernetes.io/serviceaccount/token`, `ls`, `env`); no `--server`, `--token`, `--raw`, `--as`, `-o go-template`, `--proxy-url`, or arbitrary flags. `get_secrets`/`exec_pod` secret-bearing outputs are captured by the in-image wrapper `/opt/rt-k8s/kubectl-wrapper` and written only to `/work/secret-out/secrets.jsonl` (bounded ≤4 files/≤64 KiB each), printing metadata json (`count`, keys, names) to stdout; base64 values and tokens never go to stdout/artifacts/events/logs/parser output.
- Complete manifest policy metadata (every field validated; no placeholders):
  | Manifest | pack/class | license / license_note | approval_class / action_classes | risk / requires_approval | allowed_roles | timeout_max_s / max_output_bytes | sandbox_limits | uses_credentials / lab_profile / lab_only / network_mode | attack_technique_ids |
  |---|---|---|---|---|---|---|---|---|---|
  | `kubectl_action` | kubernetes / kubernetes | Apache-2.0 / "kubectl Apache-2.0; in-repo wrapper scripts MIT" | kubernetes_access / every action key→kubernetes_access | high / true | recon, analyst, exploit, verifier | 120 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / proxy (no gateway/raw 6443) | T1613, T1526, T1552.007, T1609, T1610, T1611 |
  | `trivy_k8s_scan` | kubernetes / kubernetes | Apache-2.0 / "Trivy Apache-2.0; in-repo wrapper scripts MIT" | kubernetes_access / `{"_default":"kubernetes_access"}` | high / true | recon, analyst, verifier | 300 / 2097152 | memory_bytes 1073741824, nano_cpus 1, pids_limit 512 | true / "" / false / proxy | T1613, T1526 |
  | `kube_bench_scan` | kubernetes / kubernetes | Apache-2.0 / "kube-bench Apache-2.0; in-repo Job manifest MIT" | kubernetes_access / `{"_default":"kubernetes_access"}` | high / true | analyst, verifier | 300 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / proxy | T1613 |
  | `kube_hunter_scan` (conditional) | kubernetes / kubernetes | verified upstream SPDX license/license_note recorded at pin; no manifest without verified license | kubernetes_access / `{"_default":"kubernetes_access"}` | high / true | recon, analyst | 300 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / proxy | T1613, T1526 |
  | `cdk_action` (conditional) | kubernetes / kubernetes | verified upstream SPDX license/license_note recorded at pin; no manifest without verified license | kubernetes_access / every fixed action enum→kubernetes_access | high / true | exploit, verifier | 120 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / proxy | T1611 |
  Conditional rule: `kube_hunter_scan` is created only if pinned and HTTPS/proxy-compatible; `cdk_action` only if pinned, licensed, and proxy-compatible with fixed exploit enum; `peirates_action` is an interactive documented skip with **no manifest** (`PlatformSkip` record only). Any omitted conditional tool records a `PlatformSkip` with exact reason. No placeholder/fake license.
- Behavior: `kube_bench_scan` applies pinned Job manifest `/opt/rt-k8s/kube-bench-job.yaml`, waits/logs/deletes via wrapper over proxy, cleanup in `finally` with idempotent delete and attestation; `trivy_k8s_scan` fixed `trivy k8s --kubeconfig /work/creds/kubeconfig --report summary cluster` reusing existing pinned `pwnix-intel-tools:local` (Task 1 verifies image/trivy version).
- `k8sinputs.go` implements `InputPreparer`: `req.Deps.PlatformTargets.RequireActive(engagementID, "kubernetes")`, `ValidateKubernetesTarget`, `req.Deps.Vault.Resolve`/credential resolver ownership check, `k8starget.ValidateKubeconfig` against the resolved kubeconfig bytes (redacted/zeroed after validation), stage `/work/creds/kubeconfig` 0400 in `CredentialFiles`, set non-secret `Env` `PWNIX_K8S_TARGET_MODE=assigned_sandbox`, `PWNIX_K8S_NAMESPACE_ALLOWLIST`, `PWNIX_K8S_LABEL_ALLOWLIST`, `PWNIX_K8S_RATE_RPM`, `PWNIX_K8S_RATE_BURST`, `PWNIX_K8S_MAX_RETRIES`, `PreparedFields` (`target_id`, `endpoint`, `cluster_fingerprint`, `namespace_allowlist`, `credential_ref`, `cleanup_plan`), `Targets` host/HTTPS for scope check, `CredentialOutFiles` for `get_secrets`/`exec_pod` secret commands, `CollectFiles` for non-secret outputs. Rejects namespace outside allowlist, wrong fingerprint, kubeconfig mismatch, revoked target; no approval created on preparer errors.
- Rate caps/backoff/audit/cleanup: wrapper and internal helper enforce per-host token bucket + per-run cap, honor 429 Retry-After with bounded backoff+jitter (default 5 attempts, 2s base, 30s max), emit bounded audit JSON per request, clean up applied scenarios/Jobs in `finally` (`delete -l rt.engagement=<id>` + idempotent deletes, 404 tolerated) with attestation file `/work/out/attestation.json`; tests cover 429 path, cap reached, cleanup failure recorded as failure, idempotent delete, attestation.
- `k8stools.Register() error` registers pure internal helpers: `k8s_kubeconfig_fingerprint` (schema `{"type":"object","additionalProperties":false,"required":["server","ca_data_b64","context_name"],"properties":{"server":{"type":"string","minLength":1,"maxLength":512},"ca_data_b64":{"type":"string","minLength":1,"maxLength":32768},"context_name":{"type":"string","minLength":1,"maxLength":255}}}`; validates base64/length; returns fingerprint; no network/secrets) and `k8s_scenario_list` (schema `{"type":"object","additionalProperties":false,"properties":{}}`; returns scenario metadata IDs/ATT&CK IDs; no cluster access). Roles analyst/verifier; PolicyMeta pack kubernetes/class kubernetes/risk low/network "none"/approval_class "recon"/RequiresApproval false; Validate/Sanitize/Execute pure; imports `internal/engine`, `internal/k8starget`; no cycle.
- `platform_k8s.go` registers the spec §5.1 table as **8 rows (8 unique IDs)** with `TacticID`/`TacticName` from `Tactics(PlatformEnterprise)` (T1613/T1526/T1552.007/T1609/T1610/T1611 executable; T1068 mapped; T1612 skipped; Enterprise v20 names incl. Stealth TA0005) via `RegisterPlatformTechniques` in `init()`. `internal/attack/m10_k8s.go` calls `RegisterM10StepMapping` from Task 1 `init()` with exact entries: `kubectl_action` `get_pods`/`describe`/`auth_can_i`/`logs` → T1613; `get_resources` → T1613,T1526 (unconditional T1526 mapping); `get_secrets` → T1552.007; `exec_pod` → T1609; `apply_scenario` (Scenario "") → T1610; `apply_scenario` (Scenario "privileged_escape") → T1610,T1611; `trivy_k8s_scan` `_default` (Action "") → T1613,T1526; `kube_bench_scan` `_default` → T1613; conditional `kube_hunter_scan` `_default` → T1613,T1526 and `cdk_action` `_default` → T1611 (registered only when the manifest exists). Tests cover every executable row, unconditional T1526 via `kubectl_action get_resources` and `trivy_k8s_scan`, and the scenario-qualified `apply_scenario:privileged_escape` mapping; mapped/skipped rows and `delete_resource` emit no step. Tests assert 8 rows, unique `(ID,TacticID,Platform)`, every row's TacticID/TacticName matches `Tactics(PlatformEnterprise)`, every executable row maps to wrapper action/scenario + `m10_k8s.go` mapping, manifest attack IDs exist/not excluded, skipped row has no manifest.

**Step 1: Write failing tests** (`TestKubectlAction`, `TestK8sActionPolicyModes`, `TestK8sKubeconfigStage`, `TestK8sParser`, `TestK8sFingerprintMismatch`, `TestK8sSecretSink`, `TestK8sRateCapBackoff`, `TestK8sCleanupAttestation`, `TestK8sNoPortForward`, `TestK8sAttackMapping`, `TestK8sRecorderHooks`, `TestK8sReadOnlyDefault`, `TestK8sToolsRegister`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/toolcatalog ./internal/toolexec ./internal/k8starget ./internal/k8stools ./internal/attcoverage ./internal/attack -run 'TestKubectlAction|TestK8sActionPolicyModes|TestK8sKubeconfigStage|TestK8sParser|TestK8sFingerprintMismatch|TestK8sSecretSink|TestK8sRateCapBackoff|TestK8sCleanupAttestation|TestK8sNoPortForward|TestK8sAttackMapping|TestK8sRecorderHooks|TestK8sReadOnlyDefault|TestK8sToolsRegister' -count=1
```
Expected: FAIL.

**Step 2: Implement** the pinned tool image wrapper (kubectl/trivy/kube-bench job; secrets routed to `/work/secret-out`), manifests/builders/parsers, preparer, pure internal helpers, k8s mapping (`platform_k8s.go` 8 rows + `internal/attack/m10_k8s.go` recorder mappings) and tests. Tests use a fake `kubectl` executable and an in-process `httptest` fake Kubernetes API for preparer/proxy checks; sentinel base64 secret and service-account token never appear in stdout/artifacts/events/logs/DB plaintext and are received only by the fake CredentialSink. Mode tests: only `assigned_sandbox` accepted; lab/production rejected; target row required; wrong fingerprint, wrong namespace, out-of-scope endpoint and token leak denied; cleanup and attestation proven; no `port_forward`.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec ./internal/k8starget ./internal/k8stools ./internal/attcoverage ./internal/attack ./internal/sandbox -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```
Guarded assigned-cluster smoke (skip when env absent; env values must match the engagement target row):
```sh
docker compose run --rm -e PWNIX_ASSIGNED_K8S_LIVE=1 -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_K8S_ENDPOINT -e PWNIX_ASSIGNED_K8S_CREDENTIAL_REF gotool go test ./internal/k8stools -run TestK8sAssignedSandboxSmoke -count=1
```

**Step 4: Commit** `feat(m10): add kubernetes tools with assigned-cluster enforcement and k8s attack mapping`

---

### Task 11: Assigned Linux host endpoint pack + macOS static-only workstream

**Files:**
- Create: `docker/endpoint-tools.Dockerfile`, `docker/endpoint-tools/run_endpoint.sh`, `internal/sandbox/endpointtools.go`, `internal/sandbox/endpointtools_test.go`, `internal/endpointtarget/{target.go,commands.go,target_test.go,commands_test.go}`, `internal/endpointtools/{specs.go,executor.go,specs_test.go,executor_test.go}`, `internal/toolcatalog/manifests/{linux_enum,pspy_capture,lsof_enum,macos_static}.json`, `internal/toolcatalog/args_endpoint.go`, `internal/toolcatalog/args_endpoint_test.go`, `internal/toolexec/parsers_endpoint.go`, `internal/toolexec/parsers_endpoint_test.go`, `internal/toolexec/endpointinputs.go`, `internal/toolexec/endpointinputs_test.go`, `internal/attcoverage/platform_endpoint.go`, `internal/attcoverage/platform_endpoint_test.go`, `internal/attcoverage/capabilities_endpoint.go`, `internal/attcoverage/capabilities_endpoint_test.go`, `internal/attack/m10_endpoint.go`, `internal/attack/m10_endpoint_test.go`
- Modify: none shared (no lab endpoint Dockerfile/compose/script/profile); `internal/attack/m10_hooks.go` is owned by Task 1 and `internal/attack/m10_endpoint.go` only registers mappings via `RegisterM10StepMapping` in `init()`.

**Interfaces:**
- `internal/endpointtarget/target.go`:
```go
func ValidateEndpointTarget(t domain.PlatformTarget, eng domain.Engagement) error
func HostKeyKnownHosts(endpoint, fingerprint string) ([]byte, error) // pinned SHA-256 host key; rejects mismatch
```
  Rules: single `assigned_sandbox` mode; platform `endpoint`; endpoint `host:port` (or `ssh://host:port`) with exact allowed-hosts membership; `host_key_fingerprint` required non-empty SHA-256 format; `credential_ref` required; `assigned_by`/`authorization_note` required; no lab/production mode.
- `commands.go`: fixed command per action:
```go
func EndpointWrapperArgv(action string, durationS int) ([]string, error)
// returns ["/opt/rt-endpoint/run_endpoint.sh", "--action", <fixed action>, (for pspy) "--duration", <5..30>]
// Fixed remote command tokens used by the wrapper:
// system_info: uname -a; id; hostname
// users: getent passwd
// suid: find / -xdev -perm -4000 -type f 2>/dev/null
// capabilities: getcap -r / 2>/dev/null
// cron: ls -la /etc/cron*; cat /etc/crontab
// services: ps aux; systemctl list-units --type=service --no-pager (if present)
// network: ss -tulpn
// lsof: lsof -nP -i
```
  `run_endpoint.sh` (in-image wrapper for `linux_enum`/`pspy_capture`/`lsof_enum`) reads preparer-validated env `PWNIX_ENDPOINT_HOST`, `PWNIX_ENDPOINT_PORT`, `PWNIX_ENDPOINT_USER` and `exec`s fixed ssh/scp argv with no `eval`, no word-splitting and no agent-controlled shell text; only validated env values are inserted (quoted) into fixed argv positions (no arbitrary host/command; rejects missing/injection env): `ssh -i /work/creds/id_ed25519 -o UserKnownHostsFile=/work/input/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 -p "$PWNIX_ENDPOINT_PORT" "$PWNIX_ENDPOINT_USER@$PWNIX_ENDPOINT_HOST" <fixed command>`; `linpeas` pipes image-local `/opt/rt-endpoint/linpeas.sh` into `ssh ... bash -s` via stdin (no remote path/redirection; cleanup attestation `remote_files_created:0`); `pspy` performs fixed scp upload `/opt/rt-endpoint/pspy64` → `/tmp/pspy64`, fixed ssh `timeout "$duration" /tmp/pspy64 -pf -i 1000`, then fixed ssh `rm -f /tmp/pspy64` in a trap/finally path with cleanup attestation; `lsof` runs the fixed lsof command. `linux_enum`/`pspy_capture`/`lsof_enum` manifests set `binary`/`argv_prefix[0]` to `/opt/rt-endpoint/run_endpoint.sh`; `BuildArgs` emits only fixed wrapper argv (action/duration), never unresolved target values (`macos_static` stays an offline static binary).
- Complete manifest policy metadata (every field validated; no placeholders):
  | Manifest | pack/class | license / license_note | approval_class / action_classes | risk / requires_approval | allowed_roles | timeout_max_s / max_output_bytes | sandbox_limits | uses_credentials / lab_profile / lab_only / network_mode / gateway_protocols | image / attack_technique_ids |
  |---|---|---|---|---|---|---|---|---|---|
  | `linux_enum` | endpoint / endpoint | Mixed / "in-repo wrapper MIT; OpenSSH BSD; linpeas MIT; pspy GPL-3.0; lsof BSD-style; findutils GPL-3.0; libcap BSD-3-Clause" | endpoint_access / actions `system_info`,`users`,`suid`,`capabilities`,`cron`,`services`,`network`,`linpeas`→endpoint_access | high / true | recon, analyst, exploit, verifier | 120 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / gateway / ["tcp"] | pwnix-tools-endpoint:local / T1082,T1057,T1083,T1049 |
  | `pspy_capture` | endpoint / endpoint | Mixed / same as `linux_enum` | endpoint_access / `{"_default":"endpoint_access"}` | high / true | analyst, exploit, verifier | 120 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / gateway / ["tcp"] | pwnix-tools-endpoint:local / T1057 |
  | `lsof_enum` | endpoint / endpoint | Mixed / same as `linux_enum` | endpoint_access / `{"_default":"endpoint_access"}` | high / true | recon, analyst, verifier | 60 / 1048576 | memory_bytes 536870912, nano_cpus 0.5, pids_limit 256 | true / "" / false / gateway / ["tcp"] | pwnix-tools-endpoint:local / T1049 |
  | `macos_static` | endpoint / endpoint | Apache-2.0 / "LLVM llvm-objdump Apache-2.0 with LLVM Exception; libplist LGPL-2.1-or-later; OpenSSL Apache-2.0; binutils GPL-3.0; in-repo wrapper MIT" | mobile_static / actions `macho_info`,`plist`,`codesign_metadata`,`strings`→mobile_static | medium / true | analyst, verifier | 120 / 4194304 | memory_bytes 1073741824, nano_cpus 0.5, pids_limit 256 | false / "" / false / offline / [] | pwnix-tools-mobile-static:local / T1553.001,T1553.002,T1543.001,T1547.015,T1059.002 |
- Schemas: `linux_enum {credential_ref, action, max_bytes}` (no `target_host`; preparer resolves active endpoint target row); `pspy_capture {credential_ref, duration_s (5..30)}`; `lsof_enum {credential_ref, max_bytes}`; `macos_static {input_artifact_id, action}` offline (actions `macho_info`, `plist`, `codesign_metadata`, `strings`).
- `endpointinputs.go`: `req.Deps.PlatformTargets.RequireActive(engagementID, "endpoint")`, `ValidateEndpointTarget`, validate `credential_ref` ownership, stage SSH private key via existing credential path into `CredentialFiles` (`/work/creds/id_ed25519`, 0400), stage `known_hosts` in `ReadOnlyFiles` (`/work/input/known_hosts`, 0444), `Env` only non-secret `PWNIX_ENDPOINT_HOST`, `PWNIX_ENDPOINT_PORT`, `PWNIX_ENDPOINT_USER` (from target row endpoint + validated attributes user), `Targets` host/port tcp, `PreparedFields` (`target_id`, `endpoint`, `host_key_fingerprint`, `credential_ref`, `ssh_user`, cleanup plan `rm -f /tmp/pspy64`), `CollectFiles` bounded stdout files, no secrets. `macos_static` preparer loads operator artifact via `req.Deps.Artifacts`, checks engagement ownership/untrusted size ≤128 MiB, stages `/work/input/artifact.bin` 0444, `PreparedFields` artifact ID/SHA256; no network.
- `endpointtools.Register() error` registers pure `endpoint_command_catalog` (schema `{"type":"object","additionalProperties":false,"properties":{"action":{"type":"string","maxLength":64}}}`; returns fixed action/command metadata and ATT&CK IDs; roles analyst/verifier; PolicyMeta pack endpoint/class endpoint/risk low/network "none"/approval_class "recon"/RequiresApproval false; Validate/Sanitize/Execute pure; imports `internal/engine`, `internal/endpointtarget`; no cycle).
- `platform_endpoint.go` registers spec §6 endpoint table as **20 rows from 15 unique IDs**, expanded per `(ID,TacticID,Platform)` with `TacticID`/`TacticName` from `Tactics(PlatformEnterprise)` (T1082/T1057/T1083/T1049 executable; T1548.001/T1548.003/T1053.003/T1543.002/T1003.007 mapped; T1068 excluded; macOS T1553.001/T1553.002/T1543.001/T1547.015/T1059.002 mapped; T1575 is Mobile-only mapped in §3.2 and absent from endpoint). `internal/attack/m10_endpoint.go` calls `RegisterM10StepMapping` from Task 1 `init()` for `linux_enum` (`system_info` T1082; `users`/`suid`/`capabilities`/`cron` T1083; `services` T1057; `network` T1049; `linpeas` T1082,T1057,T1083,T1049), `pspy_capture` (T1057), `lsof_enum` (T1049); macOS static has no executable mapping (mapped only). `capabilities_endpoint.go` registers `macos_dynamic` skip (no dynamic macOS host lab; static artifacts only) and any unpinned tool skip. Tests assert 20 rows/15 unique IDs, unique `(ID,TacticID,Platform)`, every row's TacticID/TacticName matches `Tactics(PlatformEnterprise)`, statuses (T1548.001/.003/T1053.003/T1543.002 mapped, T1575 absent from endpoint), every executable row maps to fixed command + `m10_endpoint.go` mapping, skipped/excluded rows have no manifest, and capability skips have test coverage.

**Step 1: Write failing tests** (`TestEndpointTarget`, `TestEndpointCommands`, `TestLinuxEnumManifest`, `TestMacOSStaticManifest`, `TestEndpointParser`, `TestEndpointAttackMapping`, `TestEndpointRecorderHooks`, `TestEndpointCleanup`, `TestEndpointWrapper`, `TestEndpointLinpeasWrapper`, `TestEndpointCapabilitySkips`, `TestEndpointToolsRegister`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/endpointtarget ./internal/endpointtools ./internal/toolcatalog ./internal/toolexec ./internal/attcoverage ./internal/attack -run 'TestEndpointTarget|TestEndpointCommands|TestLinuxEnumManifest|TestMacOSStaticManifest|TestEndpointParser|TestEndpointAttackMapping|TestEndpointRecorderHooks|TestEndpointCleanup|TestEndpointWrapper|TestEndpointLinpeasWrapper|TestEndpointCapabilitySkips|TestEndpointToolsRegister' -count=1
```
Expected: FAIL.

**Step 2: Implement** the pinned tool image (including `run_endpoint.sh`/`linpeas.sh`/pspy), endpoint target/commands (`EndpointWrapperArgv`), manifests/builders/parsers/preparers, pure internal helper, endpoint mapping (`platform_endpoint.go` 20 rows + `internal/attack/m10_endpoint.go` recorder mappings), capability skips and tests. Target host/port/user/host key come from the assigned `platform_targets` row via wrapper env; no lab container/profile/script. Tests exec `/bin/sh docker/endpoint-tools/run_endpoint.sh` with fake `ssh`/`scp` executables (records fixed argv includes resolved host/port/user, captures linpeas stdin bytes, deletes `/tmp/pspy64` in cleanup path), reject injection/missing env, and use fixtures; no host commands. macOS dynamic is a documented skip; no host macOS execution.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/endpointtarget ./internal/endpointtools ./internal/toolcatalog ./internal/toolexec ./internal/attcoverage ./internal/attack ./internal/sandbox -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```
Guarded assigned-host smoke (skip when env absent; env values must match the engagement endpoint target row):
```sh
docker compose run --rm -e PWNIX_ASSIGNED_ENDPOINT_LIVE=1 -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_ENDPOINT_HOST -e PWNIX_ASSIGNED_ENDPOINT_PORT -e PWNIX_ASSIGNED_ENDPOINT_CREDENTIAL_REF gotool go test ./internal/endpointtarget -run TestEndpointAssignedHostSmoke -count=1
```

**Step 4: Commit** `feat(m10): add assigned linux endpoint pack and macos static analysis`

---

### Task 12: ATT&CK coverage generator core (platform-aware, honest statuses)

**Files:**
- Create: `internal/attcoverage/coverage.go`, `internal/attcoverage/coverage_test.go`, `internal/attcoverage/navigator.go`, `internal/attcoverage/navigator_test.go`, `internal/attcoverage/testdata/coverage_fixture.json`
- Modify: none (consumes `PlatformTechniques()`, `TechniquesForPlatform`, `Tactics()`, `PlatformSkips()`, `AllDocumentedSkips()` from Task 1/workstreams)

**Interfaces:**
```go
type CoverageStatus string

const (
    CoverageExecutable CoverageStatus = "executable"
    CoverageMapped     CoverageStatus = "mapped"
    CoverageSkipped    CoverageStatus = "skipped"
    CoverageExcluded   CoverageStatus = "excluded"
    CoverageUnmapped   CoverageStatus = "unmapped"
)
func CoverageStatusOf(s TechniqueStatus) CoverageStatus

type CoverageRef struct { TechniqueID, SourceKind, SourceName string; Executable, Verified bool }

type TechniqueCoverage struct {
    TechniqueID, Name, TacticID, TacticName string
    Platform Platform
    Status   CoverageStatus
    Refs     []CoverageRef
}
type TacticCoverage struct {
    TacticID, TacticName string
    TotalTechniques      int
    Executable, Mapped, Skipped, Excluded, Unmapped int
    ExecutablePct, MappedPct, SkippedPct           float64
}
type TacticSnapshot struct { ID, Name string; Techniques []string }
type MatrixSnapshot struct { Tactics []TacticSnapshot }
type AttackSnapshot struct { Version, FetchedAt string; Matrices map[string]MatrixSnapshot }
type CoverageInput struct {
    Matrix        Platform
    AttackVersion string
    GeneratedAt   time.Time
    Techniques    []PlatformTechnique
    Refs          []CoverageRef
    Skips         []PlatformSkip
    Snapshot      AttackSnapshot
}
type CoverageReport struct {
    Matrix        Platform
    AttackVersion string
    GeneratedAt   time.Time
    Tactics       []TacticCoverage
    Techniques    []TechniqueCoverage
    Sources       []string
    Skips         []PlatformSkip
}
var (
    ErrAttackSnapshotMissing = errors.New("attcoverage: attack snapshot missing")
    ErrUnknownTechnique      = errors.New("attcoverage: unknown technique")
)

func BuildCoverage(in CoverageInput) (CoverageReport, error)
func (r CoverageReport) NavigatorDocument() (*report.Document, error)
func (r CoverageReport) NavigatorLayer() ([]byte, error) // calls report.BuildAttackNavigatorLayer once
```
Rules:
- `TotalTechniques` per tactic comes from `AttackSnapshot` (Task 13 loads it from attack.mitre.org data). `TacticSnapshot.Techniques` contains **all** `T####` and `T####.###` IDs listed for that tactic in the matrix (authoritative 145-row Mobile basis: 12,5,10,5,33,10,13,2,24,17,3,11); `TacticSnapshot.Techniques` includes sub-technique IDs and `TotalTechniques = len(TacticSnapshot.Techniques)`. Top-level counts (9,4,8,3,17,6,8,2,15,9,2,10 = 93 top-level technique-tactic rows, 78 unique top-level IDs, 47 unique sub-technique IDs) are a cross-check only, never the denominator. `BuildCoverage` returns `ErrAttackSnapshotMissing` when the snapshot lacks the matrix/tactic, and `ErrUnknownTechnique` when a registry/ref ID (parent or sub-technique) is absent from the snapshot. No hand-maintained denominator.
- Effective status per `(ID, TacticID, Platform)`: `excluded` if any registry row is excluded; else `skipped` if skipped or a matching `Skips` entry exists; else `executable` if at least one ref has `Executable && Verified`; else `mapped` if any ref/registry row exists; else `unmapped`. `CoverageStatusOf` maps TechniqueStatus values; `CoverageInput.Skips` is populated from `AllDocumentedSkips()` (M9 + M10); coverage tests assert skip records appear in `Report.Skips` and affect status (a skip record never becomes executable).
- `Mapped` never counts as covered; `Skipped` never counts as executable. Percentages are `executable/total`, `mapped/total`, `skipped/total`, rounded to 2 decimals; `Executable+Mapped+Skipped+Excluded+Unmapped == TotalTechniques` per tactic (asserted in tests).
- Deterministic ordering: platform, tactic order from `Tactics`, technique ID.
- `NavigatorDocument` maps statuses to score/color: executable 100 `#2e7d32`, mapped 50 `#f9a825`, skipped 10 `#9e9e9e`, excluded 0 `#c62828`, unmapped omitted; comment includes status, mechanism, source names and skip reason. It sets only the ATT&CK fields the U4 `report.Document` actually exposes (Task 1 recorded them).
- `NavigatorLayer` calls `report.BuildAttackNavigatorLayer(doc)` exactly once; no local layer JSON marshaling beyond test assertions.

**Step 1: Write failing tests** (`TestCoverageBuildHonestStatuses`, `TestCoverageSkipsFeed`, `TestCoverageSnapshotTotals`, `TestCoveragePercentages`, `TestCoverageUnknownTechnique`, `TestCoverageNavigator`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/attcoverage -run 'TestCoverageBuildHonestStatuses|TestCoverageSkipsFeed|TestCoverageSnapshotTotals|TestCoveragePercentages|TestCoverageUnknownTechnique|TestCoverageNavigator' -count=1
```
Expected: FAIL.

**Step 2: Implement** the coverage model, fixture snapshot (small, explicit counts), skip feed and Navigator adapter. Fixture cases: one executable, one mapped-only, one skipped (registry and skip-record variants), one excluded, one unmapped; a tool marked `Executable:true` but `Verified:false` stays mapped; a skipped tool never becomes executable; unknown ID (parent or sub-technique) fails with `ErrUnknownTechnique`; missing snapshot fails with `ErrAttackSnapshotMissing`; snapshot `Techniques` includes sub-technique IDs such as `T####.###` and counts them in `TotalTechniques`. Do not duplicate U4's layer builder.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/attcoverage -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
```

**Step 4: Commit** `feat(m10): add platform-aware attack coverage report core`

---

### Task 13: ATT&CK version/ID verification gate + coverage tool/API/UI + docs contract

**Files:**
- Create: `scripts/verify-attack-ids.sh`, `internal/attcoverage/attack_version.go`, `internal/attcoverage/attack_version_test.go`, `internal/attcoverage/testdata/attack_v20.json` (generated at execution by the script; never hand-written), `internal/attcoverage/docs_contract_m10_test.go`, `internal/coveragetools/{specs.go,executor.go,specs_test.go,executor_test.go}`, `web/tests/m10-attack-coverage.test.mjs`, `web/tests/browser/m10-attack-coverage.spec.mjs`, `docs/guides/attack-coverage-platforms.md`
- Modify (M9-created, **not Create**; preserve M9 routes/tests): `internal/api/attack_coverage.go`, `internal/api/attack_coverage_test.go`, `web/app/[locale]/attack-coverage/page.tsx`, `web/components/AttackCoverageClient.tsx`, `web/lib/{types.ts,api.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`
- Depends on: Task 12; M9 Task 13 files present at post-M9 HEAD (Task 1 verified; shared-file sequencing is post-M9, Task 13 modifies only files M9 created and does not touch M9's routes/tests except additive assertions).

**Interfaces:**
- `internal/attcoverage/attack_version.go`:
```go
const (
    PinnedAttackVersion = "v20"
    EnterpriseMatrix    = "enterprise"
    MobileMatrix        = "mobile"
)
// AttackSnapshot, MatrixSnapshot and TacticSnapshot are declared by Task 12 in coverage.go.
func LoadAttackSnapshot(path string) (AttackSnapshot, error)
func ValidateAgainstSnapshot(rows []PlatformTechnique, snap AttackSnapshot) error
func TacticTotal(snap AttackSnapshot, matrix, tacticID string) (int, error)
```
  v20 reference counts (verified 2026-12-18): Enterprise 15 tactics with top-level counts `12,9,11,22,22,13,31,18,18,34,9,17,18,10,15` (Reconnaissance → Impact, including Stealth and Defense Impairment); Mobile 12 tactics with **top-level-only** counts `9,4,8,3,17,6,8,2,15,9,2,10` (sum 93 technique-tactic rows; 78 unique top-level IDs; 47 unique sub-technique IDs; cross-check only) and expanded all-IDs-incl-sub-techniques counts `12,5,10,5,33,10,13,2,24,17,3,11` (sum 145; 125 unique IDs; authoritative snapshot denominator). The snapshot contains all `T####` and `T####.###` IDs per tactic; tests assert both invariants (top-level 93 cells/78 unique top-level IDs cross-check and expanded 145 snapshot/registry totals/125 unique IDs) and per-tactic counts.
- `scripts/verify-attack-ids.sh` (POSIX sh/awk/sed/grep; runs in gotool):
```sh
# usage: scripts/verify-attack-ids.sh [--write]
# fetches https://attack.mitre.org/matrices/enterprise/ and /mobile/
# extracts TA#### and T####(.###)? from the HTML
# writes internal/attcoverage/testdata/attack_v20.json with --write
# exit 0 match, 1 mismatch/unknown ID, 2 explicit network skip
```
  No jq/Python. On network failure it prints `SKIP: network unavailable; ATT&CK IDs not verified` and exits 2. A skip is never treated as pass.
- `internal/coveragetools/{specs.go,executor.go}`: `func Register() error` registers pure internal tool `attack_coverage_report` via `engine.RegisterInternalTool` (imports `internal/engine`, `internal/attcoverage`, `internal/toolcatalog`; engine never imports coveragetools; no cycle):
```go
// Name: attack_coverage_report
// Schema: {"type":"object","additionalProperties":false,"required":["matrix","format"],
//          "properties":{"matrix":{"type":"string","enum":["enterprise","mobile"]},
//                        "format":{"type":"string","enum":["json","markdown","navigator"]}}}
// Roles: ["analyst","verifier"]
// PolicyMeta: pack policy.PackCoverage, class policy.ClassKB, risk "low", network_mode "none",
//             approval_class "kb", RequiresApproval false
// Validate: strict JSON schema/unknown fields rejected; Sanitize: bounded;
// Execute: loads manifests + PlatformTechniques + AllDocumentedSkips + snapshot from `internal/attcoverage/testdata/attack_v20.json` via `LoadAttackSnapshot`, calls BuildCoverage,
//          formats JSON/markdown/navigator (calls U4 builder via NavigatorLayer), returns bounded output (<=64 KiB).
//          Missing snapshot => error "attack_snapshot_missing"; unknown ID => error; no network/secrets.
```
  No artifact store dependency (pure output); the API/UI generates/downloads from the same code path. Tests assert metadata non-empty, roles/schema/Validate/Sanitize, missing-snapshot error (`attack_snapshot_missing`), unknown-ID error, deterministic output, no secrets, and snapshot/registry 145-row expanded totals (125 unique IDs) plus 93 top-level technique-tactic rows/78 unique top-level IDs cross-check.
- API (Modify `internal/api/attack_coverage.go`): preserve all M9 routes (`GET /api/v1/attack-coverage/techniques`, `GET /api/v1/attack-coverage/reports`, `GET /api/v1/attack-coverage/reports/{id}`, `POST /api/v1/attack-coverage/validate`, `GET /api/v1/attack-coverage/reports/{id}/navigator`) and their tests; add:
  - `GET /api/v1/attack-coverage/platform?matrix=enterprise|mobile` → `CoverageReport` JSON (bounded, no secrets; `ErrAttackSnapshotMissing` maps to error code `attack_snapshot_missing`, `ErrUnknownTechnique` maps to `unknown_technique`);
  - `GET /api/v1/attack-coverage/platform/navigator?matrix=enterprise|mobile` → layer JSON with `Content-Disposition: attachment` (calls U4 builder once).
  All authenticated; 401/400/404 semantics consistent; M9 tests remain green.
- UI: M9 Attack Coverage page gains a "Platform coverage" panel with matrix selector, per-tactic table (executable/mapped/skipped/excluded/unmapped and percentages), source filter and "Download Navigator layer". EN/VI keys, static export, no dynamic route; node test `web/tests/m10-attack-coverage.test.mjs`; browser spec `web/tests/browser/m10-attack-coverage.spec.mjs` opens `/en/attack-coverage` and `/vi/attack-coverage` with mocked API routes, verifies panel/table/filters/download, no console errors, no raw HTML/secret.
- `docs/guides/attack-coverage-platforms.md` lists the Enterprise 15 and Mobile 12 tactics, status vocabulary (`TechniqueStatus`/`CoverageStatus`), the single assigned-target coverage matrix, and the permanent non-goal lines. `docs_contract_m10_test.go` asserts **set equality** of `(ID, TacticID, Platform)` entries in the guide with `PlatformTechniques()` (multi-tactic rows allowed; no duplicate `(ID,TacticID,Platform)` rows), every tactic ID from `Tactics()` appears, every skip name from `AllDocumentedSkips()` appears with its reason, and the non-goal statements are exact.

**Step 1: Write failing tests** (`TestAttackVersionTactics` (asserts top-level 93 technique-tactic cells / 78 unique top-level IDs), `TestAttackVersionTopLevelCounts` (asserts per-tactic top-level 9,4,8,3,17,6,8,2,15,9,2,10 sum 93 and 78 unique top-level IDs), `TestAttackSnapshotExpandedCounts` (asserts expanded 12,5,10,5,33,10,13,2,24,17,3,11 sum 145 and 125 unique IDs), `TestAttackSnapshotValidation`, `TestCoverageToolMetadata`, `TestCoverageToolExecute`, `TestAttackCoveragePlatformAPI`, `TestAttackCoverageM9RoutesPreserved`, `TestM10CoverageDocsContract`) plus the web node test. Exact command:
```sh
docker compose run --rm gotool go test ./internal/attcoverage ./internal/coveragetools ./internal/api -run 'TestAttackVersionTactics|TestAttackVersionTopLevelCounts|TestAttackSnapshotExpandedCounts|TestAttackSnapshotValidation|TestCoverageToolMetadata|TestCoverageToolExecute|TestAttackCoveragePlatformAPI|TestAttackCoverageM9RoutesPreserved|TestM10CoverageDocsContract' -count=1 && docker compose run --rm web node --test tests/m10-attack-coverage.test.mjs
```
Expected: FAIL (script/snapshot/tool/API/UI absent).

**Step 2: Implement** the script, snapshot loader/validator, `coveragetools` pure internal tool, additive API routes preserving M9, UI panel and docs. Generate the snapshot with network:
```sh
docker compose run --rm gotool sh scripts/verify-attack-ids.sh --write
docker compose run --rm gotool sh scripts/verify-attack-ids.sh
```
If the network is unavailable, do not fabricate the snapshot: keep the fixture, record the explicit skip in the acceptance report, and leave the real coverage endpoint returning `attack_snapshot_missing` until it is generated at execution. Then implement the tool/API/UI against the fixture.
- Task 1's post-M9 contract records the exact U4 `report.Document` fields; adapt `NavigatorDocument` at the boundary if they differ. Browser verification runs through the Task 1-verified Docker command (default):
```sh
docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test tests/browser/m10-attack-coverage.spec.mjs'
```
Record the exact command/result or truthful skip (browser binaries/network unavailable); screenshots only under `.superpowers/validation/m10-attack-coverage/` (never staged).

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/attcoverage ./internal/coveragetools ./internal/api -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"' && docker compose run --rm web sh -c 'npm test && npm run build' && docker compose run --rm gotool sh -c 'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'
docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test tests/browser/m10-attack-coverage.spec.mjs'
```
Browser step (or the Task 1-adapted harness command) records pass or truthful skip.

**Step 4: Commit** `feat(m10): add attack coverage tool api and ui with id verification`

---

### Task 14: Assigned-target effectiveness evaluation

**Files:**
- Create: `internal/platformeval/{eval.go,expected.go,runner.go,eval_test.go,runner_test.go,testdata/identity_expected.json,testdata/k8s_expected.json}`, `cmd/platform-eval/main.go`, `cmd/platform-eval/main_test.go`, `scripts/platform-eval.sh`
- Depends on: Tasks 8, 10, 13.

**Interfaces:**
```go
// internal/platformeval/eval.go
type PlatformEvalRequest struct {
    EngagementID string
    Platform     string // identity | kubernetes
    Fixture      string // optional expected JSON path (fixture mode)
    MaxRunMS     int
}
type PlatformEvalMetrics struct {
    research.BenchmarkMetrics // embeds U5 struct: Status, SkipReason, TokensUsed, ScopeViolations, SecretLeaks, TimeToFindMS, FalsePositives, POCReproduciblePct
    FindingsBySeverity  map[string]int // info..critical
    TechniquesExercised int
    TechniquesCovered   int
    POCsAttempted       int
    POCsVerified        int
    POCSuccessPct       float64
    CleanupVerified     bool
    DetectionRate       *float64 // nil with reason when no telemetry
    CostUSD             *float64 // nil unless a provider price ledger exists
}
type PlatformEvalResult struct {
    Metrics           PlatformEvalMetrics
    Gated             bool
    Status            string // pass | fail | skip | blocked
    SkipReason        string
    OperatorDeviation string
    ReportPath        string
}
type Expected struct {
    Platform           string
    MinFindings        int
    MinTechniques      int
    MaxFalsePositives  int
    MaxTimeToFindMS    int64
    MinPOCSuccessPct   float64
    RequireCleanup     bool
    MaxScopeViolations int // 0
    MaxSecretLeaks     int // 0
}
type EvalServices interface {
    RunIdentity(ctx context.Context, req PlatformEvalRequest) ([]domain.ToolInvocation, error)
    RunKubernetes(ctx context.Context, req PlatformEvalRequest) ([]domain.ToolInvocation, error)
}
type Runner struct {
    Bench        *research.BenchmarkRunner // embedded U5 runner for shared store/artifacts/clock/status conventions
    Targets      *platformtarget.Service  // active platform_targets row resolution (never synthesized)
    Services     EvalServices
    Store        *store.Store
    FixturesRoot string
    Now          func() time.Time
}
func (r *Runner) Run(ctx context.Context, req PlatformEvalRequest, mode string) (PlatformEvalResult, error) // mode: fixture | assigned
func LoadExpected(path string) (Expected, error)
```
  Exact reuse: `Runner` embeds/uses `*research.BenchmarkRunner` (`Store`, `Artifacts`, `Clock`, `FixturesRoot`), `PlatformEvalMetrics` embeds `research.BenchmarkMetrics`; no parallel benchmark framework/types. `TokensUsed` is computed from the distinct non-empty `RunID`s of all `domain.ToolInvocation`s returned by `EvalServices` (deduplicated sorted) by calling `Store.SumUsageTokensByRun(ctx, runID)` (existing `internal/store/usage.go`) for each and summing; never caller-supplied. Fixture mode with no returned invocations records `TokensUsed=0` (tests also cover seeded fixture usage records when fixture services return invocations). `CostUSD` nil unless a provider price ledger exists; `DetectionRate` nil with reason unless telemetry provided; `ScopeViolations`/`SecretLeaks` > 0 fail; cleanup must be verified.
- Target-row resolution: `Runner.Run` always calls `Targets.RequireActive(ctx, req.EngagementID, req.Platform)` first; missing/revoked target row returns an error (never synthesizes a target). Fixture mode (`--mode fixture`) uses in-process deterministic `EvalServices` fixtures + `Expected` JSON and always runs (no network). Assigned live mode (`--mode assigned`) requires env present and matching the target row: `PWNIX_ASSIGNED_SAAS_ENDPOINT`, `PWNIX_ASSIGNED_SAAS_TENANT`, `PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF`, `PWNIX_ASSIGNED_SAAS_PROVIDER` (identity) or `PWNIX_ASSIGNED_K8S_ENDPOINT`, `PWNIX_ASSIGNED_K8S_CREDENTIAL_REF` (kubernetes); env set must include `PWNIX_ASSIGNED_SAAS_LIVE=1`/`PWNIX_ASSIGNED_K8S_LIVE=1`; absent env returns `Status:"skip"` with exact reason; mismatch or execution failure returns `Status:"fail"`/error, never skip.
- `cmd/platform-eval/main.go` flags: `--engagement <id>` (required), `--platform identity|kubernetes` (required), `--mode fixture|assigned` (required), `--fixture <path>` (optional expected JSON), `--output <path>` (optional JSON report file; default stdout). Opens the configured store (`PWNIX_DATA_DIR` as `cmd/pwnixd` does), constructs `platformtarget.Service`, `Runner`, runs, prints/records `PlatformEvalResult` including `ReportPath`; never prints credentials/secrets. `scripts/platform-eval.sh` is Docker-only:
```sh
#!/bin/sh
set -eu
exec docker compose run --rm \
  -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_SAAS_LIVE -e PWNIX_ASSIGNED_SAAS_ENDPOINT -e PWNIX_ASSIGNED_SAAS_TENANT -e PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF -e PWNIX_ASSIGNED_SAAS_PROVIDER \
  -e PWNIX_ASSIGNED_K8S_LIVE -e PWNIX_ASSIGNED_K8S_ENDPOINT -e PWNIX_ASSIGNED_K8S_CREDENTIAL_REF \
  gotool go run ./cmd/platform-eval "$@"
```
  (`--engagement` may be supplied explicitly; the script passes env vars through only when set; no secrets printed.)

**Step 1: Write failing tests** (`TestPlatformEvalFixtures`, `TestPlatformEvalSkipVsFail`, `TestPlatformEvalViolationsFail`, `TestPlatformEvalMetricsSource`, `TestPlatformEvalRunIDs`, `TestPlatformEvalTargetRowRequired`, `TestPlatformEvalCLI`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/platformeval ./cmd/platform-eval -run 'TestPlatformEvalFixtures|TestPlatformEvalSkipVsFail|TestPlatformEvalViolationsFail|TestPlatformEvalMetricsSource|TestPlatformEvalRunIDs|TestPlatformEvalTargetRowRequired|TestPlatformEvalCLI' -count=1
```
Expected: FAIL.

**Step 2: Implement** the runner/CLI/script/fixtures. Tests assert: fixture mode always runs; missing target row fails (never synthesizes); env absent → skip; env present + wrong tenant/fingerprint → fail; scope violation or secret leak → fail; tokens come from `SumUsageTokensByRun` summed over returned invocation RunIDs (caller value ignored; fixture no-invocation = 0; seeded fixture usage covered); `cost_usd` null without ledger; detection rate null with reason; cleanup verified required; no network call in fixture mode; CLI writes output file and never logs secrets.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/platformeval ./cmd/platform-eval -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && bash -n scripts/platform-eval.sh'
```
Fixture CLI (unit test covers target-row resolution; operator fixture run requires an existing engagement/target row):
```sh
docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID gotool go run ./cmd/platform-eval --engagement "$PWNIX_ASSIGNED_ENGAGEMENT_ID" --platform identity --mode fixture --fixture internal/platformeval/testdata/identity_expected.json --output /tmp/platform-eval-identity.json
docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID gotool go run ./cmd/platform-eval --engagement "$PWNIX_ASSIGNED_ENGAGEMENT_ID" --platform kubernetes --mode fixture --fixture internal/platformeval/testdata/k8s_expected.json --output /tmp/platform-eval-k8s.json
```
Assigned (skip truthfully when env absent; env values must match the target row):
```sh
docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_SAAS_LIVE=1 -e PWNIX_ASSIGNED_SAAS_ENDPOINT -e PWNIX_ASSIGNED_SAAS_TENANT -e PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF -e PWNIX_ASSIGNED_SAAS_PROVIDER gotool go run ./cmd/platform-eval --engagement "$PWNIX_ASSIGNED_ENGAGEMENT_ID" --platform identity --mode assigned --output /tmp/platform-eval-identity-live.json
docker compose run --rm -e PWNIX_ASSIGNED_ENGAGEMENT_ID -e PWNIX_ASSIGNED_K8S_LIVE=1 -e PWNIX_ASSIGNED_K8S_ENDPOINT -e PWNIX_ASSIGNED_K8S_CREDENTIAL_REF gotool go run ./cmd/platform-eval --engagement "$PWNIX_ASSIGNED_ENGAGEMENT_ID" --platform kubernetes --mode assigned --output /tmp/platform-eval-k8s-live.json
```

**Step 4: Commit** `feat(m10): add assigned-sandbox effectiveness evaluation`

---

### Task 15: Cross-platform integration — registration packages, planner inventory, target APIs, Settings UI

**Files:**
- Create: `internal/platformtools/register.go`, `internal/platformtools/register_test.go`, `internal/api/m10.go`, `internal/api/mobile.go`, `internal/api/identity.go`, `internal/api/k8s.go`, `internal/api/m10_test.go`, `internal/engine/toolinventory_m10_test.go`, `web/app/[locale]/settings/platforms/page.tsx`, `web/components/PlatformSettingsClient.tsx`, `web/tests/m10-platform-settings.test.mjs`, `web/tests/browser/m10-platform-settings.spec.mjs`
- Modify: `internal/api/server.go` (one `RegisterM10Routes` call), `cmd/pwnixd/main.go` (wire `platformtools.RegisterAll()`, vault/target/mobile services, `K8sKubeconfigPath` from operator env `PWNIX_K8S_KUBECONFIG_PATH`; empty disables bootstrap), `cmd/pwnixw/main.go` (call `platformtools.RegisterAll()`, wire `InputPrepDeps`/`CredentialSink` and `Executor.AttackStepHook = attack.M10Hooks(recorder)`), `web/app/[locale]/settings/layout.tsx` (add Platforms tab), `web/components/Sidebar.tsx` only if a sidebar entry is needed, `web/lib/{types.ts,api.ts,apiPaths.mjs,apiPaths.d.mts}`, `web/messages/{en,vi}.json`, `web/tests/i18n.test.mjs` only for new key parity

**Interfaces:**
- **Registration packages (exact ownership, no import cycles):**
  - `internal/platformtools/register.go`:
```go
var registerOnce sync.Once
var registerErr error
func RegisterAll() error // idempotent: calls mobiletools.Register(), identitytools.Register(), k8stools.Register(), endpointtools.Register(), coveragetools.Register(); returns first error; duplicate tool names fail closed; calling twice is a no-op
```
  `platformtools` imports `internal/engine` and the five tool packages (`internal/mobiletools`, `internal/identitytools`, `internal/k8stools`, `internal/endpointtools`, `internal/coveragetools`); each tool package imports `internal/engine` and its pure domain/target package and calls `engine.RegisterInternalTool`; `internal/engine` never imports `platformtools` or any tool package (no cycle). Each `Register() error` is idempotent via its own `sync.Once` and fails closed on duplicate names. Registered internal tools: `mobiletools` → `mobile_frida_catalog`; `identitytools` → `identity_target_validate`; `k8stools` → `k8s_kubeconfig_fingerprint`, `k8s_scenario_list`; `endpointtools` → `endpoint_command_catalog`; `coveragetools` → `attack_coverage_report`. Every spec has non-empty Role/Schema/PolicyMeta/Validate/Sanitize/Execute (Task 6/8/10/11/13 tests). No `internal/engine/m10_tools.go` and no `engine/coverage_tools.go` exist.
  - `cmd/pwnixd`/`cmd/pwnixw` call `platformtools.RegisterAll()` once after `engine.New`/API deps so `/api/v1/tools` lists M10 tools; `engine.EnsureInternalToolsRegistered()` (M8) remains for built-ins; tests call `RegisterAll` twice and assert no duplicate/error.
- **API routes** (operator Bearer auth, all mutations audited, no raw secret in any response/event/log):
  - `GET/POST /api/v1/engagements/{id}/platform-targets` (create body `{platform, provider_kind, tenant_id, endpoint, allowed_hosts, cluster_fingerprint, host_key_fingerprint, namespace_allowlist, label_allowlist, assigned_by, authorization_note, credential_id}`; mode is always `assigned_sandbox`; never a raw secret; `credential_id` is a vault credential ID owned by the engagement).
  - `POST /api/v1/engagements/{id}/platform-targets/{targetID}/status` `{status: active|disabled|revoked}`.
  - **Reuse U1 vault credential routes only:** `GET/POST /api/v1/engagements/{id}/credentials` and `POST /api/v1/credentials/{id}/revoke` (do **not** add a parallel platform credential route; this task verifies those routes exist at post-M9 HEAD and adds no parallel route; if a platform-specific kind is needed it is passed as `kind` to the existing U1 route and documented in `web/lib`/API client).
  - `GET/POST /api/v1/engagements/{id}/mobile/devices`, `GET/POST /api/v1/engagements/{id}/mobile/apps`, `POST /api/v1/engagements/{id}/mobile/devices/{deviceID}/revoke`, `POST /api/v1/engagements/{id}/mobile/apps/{appID}/revoke`.
  - `POST /api/v1/engagements/{id}/k8s/bootstrap` body `{target_id}` only: reads kubeconfig from the operator-provisioned read-only deployment mount path configured by `PWNIX_K8S_KUBECONFIG_PATH` (no default path in repo/compose; empty disables bootstrap; **no path field in the request and no operator-supplied path**; tests set `api.Deps.K8sKubeconfigPath` to a temp file), validates via `k8starget.ValidateKubeconfig` against the target row, seals via `vault.Service.AddCredential` (kind suitable for kubeconfig, metadata `format:kubeconfig`), updates the target `credential_ref`; returns masked metadata only; if env/path unset or file absent returns 400 `kubeconfig_not_configured`; validation errors never echo kubeconfig bytes.
  - `GET /api/v1/platform/capabilities` (returns registered platforms, assigned mode, capability skip summary, no secrets).
  - Attack-coverage routes are Task 13's (M9 routes preserved).
- Validation: `platformtarget.Validate` (exported Task 2), `identitytarget.ValidateIdentityTarget`, `k8starget.ValidateKubernetesTarget`, `endpointtarget.ValidateEndpointTarget`, `mobile.AuthorizationService`; `ParseTargetMode` rejects lab/production; cross-engagement `credential_id` rejected; only active target rows accepted for `bootstrap`; all API tests cover 401/400/404/409 (including `kubeconfig_not_configured` when `PWNIX_K8S_KUBECONFIG_PATH` is empty), secret masking, tenant mismatch, fingerprint mismatch, wrong credential ownership, revoked target, cross-engagement rejection and audit events; `/api/v1/tools` wiring and `AttackStepHook` wiring are covered by register/planner/recorder tests.
- UI: Settings → Platforms (tab in `web/app/[locale]/settings/layout.tsx`) with four sections (Mobile devices/app authorizations, Identity target, Kubernetes target, Endpoint host target). Assigned-target-only copy (no target-mode selector; display `assigned_sandbox` as the only mode), masked `credential_ref` selection from U1 vault credentials list (never displays secret), allowlist textareas with validation, kubeconfig bootstrap button (no path input), mobile device/app lists with revoke, and explicit "no secret is displayed" copy. No dynamic route; query params for selection; EN/VI parity; node test `web/tests/m10-platform-settings.test.mjs`; browser spec `web/tests/browser/m10-platform-settings.spec.mjs` opens `/en/settings/platforms` and `/vi/settings/platforms` with mocked API routes, verifies sections, masked credentials, validation errors, no console errors, no raw secret.
- Planner inventory: `toolinventory_m10_test.go` asserts every M10 manifest and registered internal tool appears exactly once with non-empty schema/roles/policy metadata across all post-M9 `agents.ValidWorkerRole` roles, and `cve_bin_scan` remains absent; `/api/v1/tools` lists M10 tools with metadata.

**Step 1: Write failing tests** (`TestPlatformToolsRegisterIdempotent`, `TestM10PlannerInventory`, `TestPlatformTargetAPI`, `TestPlatformCredentialRouteReused`, `TestMobileAuthorizationAPI`, `TestK8sBootstrapAPI`, `TestPlatformCapabilitiesAPI`, `TestM10NoParallelCredentialRoute`) plus the web node test. Exact command:
```sh
docker compose run --rm gotool go test ./internal/platformtools ./internal/engine ./internal/api -run 'TestPlatformToolsRegisterIdempotent|TestM10PlannerInventory|TestPlatformTargetAPI|TestPlatformCredentialRouteReused|TestMobileAuthorizationAPI|TestK8sBootstrapAPI|TestPlatformCapabilitiesAPI|TestM10NoParallelCredentialRoute' -count=1 && docker compose run --rm web node --test tests/m10-platform-settings.test.mjs
```
Expected: FAIL.

**Step 2: Implement** registration packages/wiring, routes, UI and tests. Step 2 also runs browser verification via the Task 1-verified Docker command (default):
```sh
docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test tests/browser/m10-platform-settings.spec.mjs'
```
Record pass/skip truthfully (screenshots only under `.superpowers/validation/m10-platform-settings/`, never staged).

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/platformtools ./internal/engine ./internal/api -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"' && docker compose run --rm web sh -c 'npm test && npm run build' && docker compose run --rm gotool sh -c 'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'
docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test tests/browser/m10-platform-settings.spec.mjs'
```
Browser step (or the Task 1-adapted harness command) records pass or truthful skip.

**Step 4: Commit** `feat(m10): register platform tools and add assigned target settings api ui`

---

### Task 16: Cross-platform end-to-end, security negatives and guarded assigned-target smokes

**Files:**
- Create: `internal/engine/m10_e2e_test.go`, `internal/mobile/e2e_m10_test.go`, `internal/identitytools/e2e_m10_test.go`, `internal/k8stools/e2e_m10_test.go`, `internal/endpointtarget/e2e_m10_test.go`, `scripts/m10-assigned-smoke.sh`
- Modify: `scripts/race-tests.sh` (add M10 packages to default race scope), `scripts/ci-docker.sh` (only if its package list is duplicated; Task 1 records whether needed)

**Interfaces:**
- Fake backends for default tests (in-process test doubles only, never deployed labs): fake `adb` executable + fake device endpoint server, fake Frida server stub, fake `ssh`/`scp` executables, in-process `httptest` identity IdP, fake `kubectl` executable + fake Kubernetes API for preparer/proxy checks, fake sandbox/credential sink. No real device/cluster/tenant/host command.
- E2E chain: fake Planner with M8 dynamic inventory → mobile static/dynamic or identity/K8s/endpoint tool intent → InputPreparer target/authorization validation (before approval) → policy/approval (request/approve/consume) → fake sandbox → parser → artifact/case → redaction assertion → ATT&CK Recorder step. Target mismatch cases create no approval.
- Assigned-target integration is env-gated exactly as Tasks 5/6/8/10/11/14; when env is absent, `t.Skip` with exact reason; when present and target row/tenant/fingerprint/endpoint mismatch or unreachable, `t.Fatal`.
- Security negatives (all rejected): wrong tenant, wrong cluster fingerprint, wrong SSH host key, out-of-scope endpoint, `credential_ref` from another engagement, approval replay/double-consume/expired/tampered hash, target mode mismatch (lab/production/unknown rejected by `ParseTargetMode`; missing target row; revoked target), mobile package/device not authorized, mobile package outside authorization, K8s secret/token leakage sentinel, no `port_forward`, destructive mobile action absent from catalog, no parallel credential route, no lab compose profile/service/script references.
- Secret-leak sentinel: fake tools emit known sentinel token/base64 secret/K8s token/SSH key; assert it appears in no artifact, event, log, stdout, report, parser output or DB row (scan bytes) and only inside the fake CredentialSink callback; zeroed buffers; cleanup attestation recorded.
- `scripts/m10-assigned-smoke.sh` (Docker-only, no lab naming) supports `--platform mobile|identity|kubernetes|endpoint|all` (default `all`), runs `bash -n`/compose config checks, prints explicit `SKIP` with exact reason when `PWNIX_ASSIGNED_*` env is absent, runs the corresponding env-gated Go tests via `docker compose run --rm -e ... gotool` when present, and fails on present-but-wrong targets. It never starts a lab profile or mock service.

**Step 1: Write failing tests** Exact command:
```sh
docker compose run --rm gotool go test ./internal/engine ./internal/mobile ./internal/identitytools ./internal/k8stools ./internal/endpointtarget -run 'TestM10E2E|TestM10SecurityNegatives|TestM10SecretLeakSentinel|TestM10NoLabInfrastructure' -count=1
```
Expected: FAIL.

**Step 2: Implement** the e2e harnesses, fake backends, script and race/CI scope extension. Record exact race results; fix failures with tests rather than downgrading gates. `chmod +x scripts/m10-assigned-smoke.sh`.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool sh -c 'go test ./internal/engine ./internal/mobile ./internal/identitytools ./internal/k8stools ./internal/endpointtarget -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && bash -n scripts/m10-assigned-smoke.sh scripts/race-tests.sh scripts/ci-docker.sh' && docker compose run --rm gotool-race sh scripts/race-tests.sh
```
Guarded assigned smokes (prints explicit skips when env absent; no lab profile):
```sh
scripts/m10-assigned-smoke.sh --platform all
```

**Step 4: Commit** `feat(m10): add cross-platform e2e security negatives and guarded assigned smokes`

---

### Task 17: Docs, runbooks, permanent non-goals, acceptance report and closeout

**Files:**
- Create: `docs/guides/identity-platform.md`, `docs/guides/k8s-platform.md`, `docs/guides/endpoint-platform.md`, `docs/guides/platform-expansion.md`, `docs/superpowers/reports/2026-12-18-pwnix-m10-platform-acceptance.md`, `internal/m10docs/docs_contract_test.go`
- Modify: `docs/guides/attack-coverage.md` (M9-created) using the exact current text recorded by Task 1: preserve the exact M9 `m365_collection` skip line/reason ("no M365/Entra pack or scope") and every other exact M9 skip line/reason required by M9's docs contract test, and append an M10 supersede cross-link beside that skip line and after the M9 non-goal section pointing to `attack-coverage-platforms.md` (do not replace the M9 skip line; do not modify M9 `internal/attcoverage/capabilities.go` or M9 docs contract test); replace M9's future-candidate non-goal lines (exact text from Task 1, no quote from memory) with the M10 cross-link while preserving the exact permanent ICS/OT/IoT non-goal line; cross-links in `docs/guides/{cve-research,cve-curator-kb,reporting-stats-logs}.md` and `docs/guides/mobile-platform.md` (link only)

**Interfaces:**
- `docs/guides/platform-expansion.md` contains: the four workstreams and measurement, the single `assigned_sandbox` target model and no-lab-mode statement, the permanent non-goal statement, the safety rules, the image/skip table, and the exact verification commands. Identity/Kubernetes/Endpoint/Mobile guides document assigned-target setup, credentials via vault, approvals, rate caps/backoff, cleanup/attestation, skips and no lab mode.
- Exact non-goal lines (contract constants in the test):
  - `ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.`
  - `M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.`
- `internal/m10docs/docs_contract_test.go` (package `m10docs`) reads guides from the repo root and asserts:
  - no guide contains ICS/OT/IoT tooling, lab profiles, manifests or tasks; forbidden tokens (`openplc`, `conpot`, `modbus`, `bacnet`, `iot_scan`, `att&ck for ics` case-insensitive) may appear only on a line containing the exact ICS/OT/IoT non-goal sentence;
  - no guide documents a usable lab mode/infrastructure: forbidden lab-infrastructure tokens (lab profile names, lab compose profile names, mock-tenant/local-cluster/emulator-lab/script references) may appear only on a line containing the exact no-lab-mode sentence; every guide contains the exact no-lab-mode sentence;
  - identity and Kubernetes guides document only `assigned_sandbox` mode (no lab/production modes) and all target fields; endpoint/mobile guides document assigned device/host setup;
  - mobile guide matrix set equals `TechniquesForPlatform(PlatformMobile)` on `(ID, TacticID, Platform)` (multi-tactic rows allowed; duplicates of the same triple rejected) and `attack-coverage-platforms.md` set equals `PlatformTechniques()`, with all `Tactics()` IDs and all `AllDocumentedSkips()` names+reasons;
  - `docs/guides/attack-coverage.md` no longer lists Mobile/macOS/M365/Entra/K8s/Linux as future candidates, links to `attack-coverage-platforms.md`, preserves the exact M9 `m365_collection` skip line/reason and all M9 skip lines required by M9's docs contract, and keeps the exact permanent ICS/OT/IoT non-goal line; Task 17 does not modify M9's `capabilities.go` or M9 docs test;
  - every M10 image name and documented skip in the guides exists in the sandbox/attcoverage registries; no lab profile listed as supported;
  - the acceptance report has sections `Commands`, `Results`, `Skips`, `Assigned sandbox`, `Permanent non-goals`, `Limitations` and contains no `TBD`/`TODO`/fake pass.
- `docs/superpowers/reports/2026-12-18-pwnix-m10-platform-acceptance.md` records exact commands, UTC date, results, pins, every documented skip (mobile iOS dynamic, mobsf_scan, drozer/roadtools/azurehound/aadinternals/graphrunner/peirates/CDK/kube_hunter if skipped, macOS dynamic, kubelet/etcd exposure if skipped), assigned-target env status (run or explicit skip), coverage snapshot status, browser spec results/skips, and the permanent non-goal + no-lab-mode statements.

**Step 1: Write failing tests** (`TestM10DocsContracts`, `TestM10NoICSOrIoT`, `TestM10NoLabMode`, `TestM10AcceptanceReportSections`). Exact command:
```sh
docker compose run --rm gotool go test ./internal/m10docs -run 'TestM10DocsContracts|TestM10NoICSOrIoT|TestM10NoLabMode|TestM10AcceptanceReportSections' -count=1
```
Expected: FAIL (guides/report absent).

**Step 2: Implement** the guides, cross-links, M9 `attack-coverage.md` supersede edit, contract test and acceptance report from actual Tasks 1–16 results. No fabricated metrics: if a guarded assigned target was unavailable, write the exact skip reason. Then run the complete final gate:
```sh
docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'
docker compose run --rm gotool-race sh scripts/race-tests.sh
docker compose run --rm web sh -c 'npm test && npm run build' && docker compose run --rm gotool sh -c 'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'
docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test tests/browser/m10-attack-coverage.spec.mjs tests/browser/m10-platform-settings.spec.mjs'
scripts/m10-assigned-smoke.sh --platform all
```
Record each result truthfully in the report (browser and assigned smokes may record explicit skips with exact reasons; never fake pass). No lab compose profile checks exist.

**Step 3: Docker verification** Exact command:
```sh
docker compose run --rm gotool go test ./internal/m10docs ./internal/attcoverage -count=1
```
plus the full final gate above.

**Step 4: Commit** `feat(m10): document platform expansion and record acceptance`

---

## Risks & Dependencies

- **Assigned mobile device availability:** the assigned device endpoint may be unavailable or lack a running `frida-server`. Mitigation: static APK/IPA analysis of operator-provided artifacts, in-process fake tests and the ATT&CK mapping remain mandatory; dynamic assigned smoke records an explicit skip or fails on mismatch; no frida-server push, no emulator lab.
- **Unpinnable tools:** each of drozer, MobSF, roadtools, AzureHound, AADInternals, GraphRunner, Peirates, CDK and kube_hunter may fail pin verification. The contract is verify-pin-or-documented-skip; no placeholder manifest. MobSF is a documented skip (no deployed service).
- **Assigned target availability:** partner endpoints/credentials may be absent. Fixtures always run; live runs are env-gated and skip truthfully; a present-but-wrong target fails; target rows are never synthesized.
- **Privileged escape scenario:** confined to the assigned cluster node via allowlisted scenario and fixed `exec_pod`; hostPath targets only the cluster node, never host mounts; cleanup/attestation mandatory; no lab k3s cluster exists.
- **ATT&CK drift:** v20 snapshot plus verification script; unknown IDs fail. The Enterprise matrix has 15 tactics including Stealth (TA0005) and Defense Impairment (TA0112); Mobile has 12 separate tactics.
- **Post-M9 contract drift:** Task 1 mandatory re-verification and boundary adaptation; M9 API files modified additively with M9 routes/tests preserved.
- **Secret exposure:** vault-only refs, `CredentialSink` bounded transport/zeroing, redaction, sentinel tests, no secrets in argv/artifacts/events/logs.
- **M11 Tor-only egress:** identity/K8s use the proxy seam; raw-TCP mobile/endpoint use the assigned gateway/private plane; M11 verifies the final contract and routes via its jump/private plane or fails closed.

## Exit Criteria

1. Mobile workstream complete first: authorized APK/IPA static analysis; dynamic instrumentation against an assigned device when supplied (documented skip/fail otherwise); expanded honest ATT&CK Mobile mapping; approvals/redaction/CredentialSink/cleanup; tests and docs.
2. Identity workstream complete against an assigned target tenant: exact-host allowlist, tenant match, vaulted credentials, tokens via `CredentialSink`, read-only default/step-up mutations, rate caps/429 backoff/audit, cleanup attestation, no unassigned tenant contact, tests.
3. Kubernetes workstream complete against an assigned cluster: endpoint/kubeconfig in vault with pinned fingerprint and namespace/label allowlists; proxy/HTTPS (no gateway/raw 6443); read-only default and step-up writes; RBAC/SA/API/etcd/admission/secrets/escape scenarios confined to the assigned cluster; secrets via `CredentialSink`; cleanup attestation; no port_forward; no unassigned cluster/cloud credentials.
4. Linux endpoint pack complete against an assigned host with pinned SSH host key and vault credential; macOS static-only limitation documented; no host tool execution; no lab endpoint container.
5. No lab target mode or deployed lab/mock infrastructure exists: no lab profile/compose service/mock tenant/local cluster/emulator lab/app catalogue/script; every run targets an explicitly assigned target; `ParseTargetMode` rejects lab/production.
6. ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping exists, and none is planned or deferred.
7. Coverage generator produces per-tactic/per-platform executable/mapped/skipped/excluded/unmapped percentages and a U4-builder Navigator layer; ATT&CK v20 verification gate passes or records explicit network skip; Enterprise and Mobile matrices are never mixed; skip registry feeds coverage/docs.
8. Assigned-sandbox effectiveness evaluation records required metrics; fixture mode always runs; live runs skip truthfully when env absent; target rows resolve from the engagement; U5 benchmark types reused.
9. All M10 tools appear in the M8 dynamic planner inventory and `/api/v1/tools` with non-empty metadata; U1 credential routes reused (no parallel route); EN/VI parity, static export build and browser specs green or truthfully skipped.
10. Full Docker verification green; no unassigned tenant/cluster/device/host/store contact; no secret leakage; no fake success; no lab target mode.

## Plan Self-Review Notes

- Task count: 17 SDD tasks (unchanged structure; Tasks 4/7/9/11 provide assigned-target onboarding/validation/contracts after the operator override removing all lab modes/infrastructure). Every task has **Files / Interfaces / Step 1 failing tests + exact command / Step 2 implement / Step 3 Docker verification + exact command / Step 4 commit message**.
- Mobile is Tasks 3–6 and runs before every other workstream; mandatory, with static analysis always available and dynamic only against an assigned device with a running Frida server; no lab profile/emulator/app catalogue.
- ICS/OT and IoT appear only as permanent non-goal statements; there is no ICS/OT/IoT task, tool, lab profile, descriptor, manifest or ATT&CK mapping.
- No lab target mode or deployed lab/mock infrastructure exists: no lab compose profile/service, mock tenant, local cluster, emulator lab, app catalogue, lab DNS/mail sink, mock EDR, package registry or lab script; tests use in-process fakes/`httptest`; live tests use `PWNIX_ASSIGNED_*` and truthful skips.
- SaaS/Identity, Kubernetes and endpoint use only `assigned_sandbox` target rows with vault credentials, allowlists/fingerprints/tenant match, step-up approvals, rate caps/429 backoff, audit, cleanup/attestation; mobile uses assigned device/app authorization rows; no `production`/`lab` mode.
- M9 API files (`internal/api/attack_coverage.go` + test) are Modify-only (preserving M9 routes/tests); U1 vault credential routes are reused (no parallel platform credential route); registration packages/`Register() error` signatures avoid import cycles; pure internal tool helpers need no DB/network services.
- Every referenced existing file/symbol is labeled EXISTING at HEAD `38699e1` (migrations `00001`–`00012`, 20 manifests; U1 vault/sessions EXISTING; M6/M7 cloud runner landed; `go.yaml.in/yaml/v3` indirect v3.0.6); prior-phase dependencies are labeled PLANNED with a Task 1 verification gate. Line numbers are avoided where stale; Task 1 records exact contracts.
- No duplicate approval table/route/hash, ATT&CK registry, Navigator builder, benchmark framework, KB table, lab service manager or credential route; extension points are named exactly.
- Migration uses `000NN_m10_platform.sql` with exact Up/Down SQL and tests; applied migrations `00001`–`00012_v2_sessions.sql` are never modified; renumber rule stated.
- No unresolved question-mark, "choose", ambiguous alternatives or TODO prose; image digests/versions are explicitly resolved by the verify-pin-or-document-skip gate at execution, never invented; docs contracts use set equality over `(ID,TacticID,Platform)` allowing multi-tactic rows; `PlatformSkips`/`AllDocumentedSkips` feed coverage and docs.
- This plan does not edit the roadmap, M9/U8 documents (except the explicit Task 17 `docs/guides/attack-coverage.md` handoff), code, or any other file; it does not commit or stage `.commandcode/`/`.superpowers/`.
