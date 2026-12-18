# RT Research V2 U3 - C2, Emulation, Pivoting & Cloud Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the V2 U3 capabilities on top of U1 (foundation) and U2 (APT pack/playbooks): isolated lab session services for C2/emulation/pivoting (Sliver, MITRE Caldera, Atomic Red Team, Metasploit, Responder, chisel, ligolo-ng); Windows-native execution (Rubeus, Mimikatz, SharpHound) via the QEMU Windows runner; cloud credential broker + cloud pack (Prowler, ScoutSuite, Pacu, Stratus Red Team, cloud_enum) + cloud runtime/lab-cloud; persistence/evasion/cleanup tracking with ATT&CK evidence and verified teardown; policy/step-up approvals, APIs/UI touchpoints, security/e2e tests and operator runbooks.

**Architecture:** Reuse the single offensive pipeline: scope → policy v2/step-up → runtime/network guard (dind + QEMU + rtnet L3/L2) → artifacts/evidence → ATT&CK/cleanup/audit. New `internal/services` manages long-lived service profiles on U1 sessions/runtime/cleanup orchestrator (health, TTL, rotation, teardown, isolated lab-only enforcement). New `internal/winrm` + `internal/services/windows.go` transport approved Windows-native tool runs to the U1 QEMU Windows VM (never host fallback). New `internal/cloudbroker` resolves vault cloud credentials into transient provider config files and new cloud manifests/parsers run pinned cloud tools via the cloud runtime; `cloud_resources` + cleanup executors delete/tag-verify resources with attestation. `internal/emulation` loads pinned Atomic Red Team/Stratus catalogs and converts approved runs into ATT&CK steps + cleanup. U2's `internal/attack` grows persistence/evasion/cleanup rollback executors; all existing approval/cap/vault/redaction/L3 gateway enforcement applies unchanged.

**Tech Stack:** Go 1.26 (stdlib + existing deps), Docker/dind REST via `internal/dind`, QEMU runner from U1, SQLite WAL/goose/modernc, embedded JSON manifests/playbooks + pinned image constants, httptest fakes for cloud/service APIs, Next.js/React UI, Docker-only tests, LocalStack compose lab (gated).

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md` (§3.3–§3.7, §3.9, §3.11, §4.2–§4.5, §5.1, §5.4, §8, §9.1, §10 U3 exit criteria); addendum `2026-12-17-rt-research-training-knowledge-addendum.md` (§2 knowledge ingest, optional hook).

**Depends on U1 and U2 outputs:** U1 topology/segments/topology store, vault/redaction/`secret_uses`, sessions/session_actions store, `runtime.RuntimeProvider` (`DindRuntime`, `QEMURuntime`, `KindCloud`), policy v2/`CapTracker`, rtnet L3 gateway + L2 `EnsureL2Segment`, cleanup orchestrator/`CleanupAction`, ATT&CK/persistence/cleanup store, `Engine.EnqueueSessionOp`/session job pipeline, QEMU Windows profile, V2 APIs. U2 manifest/schema/parser/credential-injection pipeline (`action_classes`, `credential` injection, `policy.EvaluateToolV2`, parser registry, `parse-then-redact` secret extraction), playbook schema/catalog/compiler/engine playbook runs, `internal/attack.Recorder`, L3 gateway controller, lab validation scripts. If U1/U2 implementations differ, adapt U3 integration tasks at the boundary — do not fork the pipeline.

## Global Constraints

- 100% Docker: every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`, docker-in-docker on host. Compose file is `compose.yaml`.
- No host Docker socket; all workloads (tool containers, service containers, QEMU VMs inside runner containers, cloud tool containers) run inside `dind`/QEMU; no host network/PID/IPC, no host path mount, no port publication to host for services (admin/API ports bound only on internal engagement networks). No host fallback when KVM/image/Windows VM/WinRM/LocalStack is unavailable — fail node with clear error.
- Go 1.26, module `rtresearch`, `CGO_ENABLED=0`; SQLite WAL via `modernc.org/sqlite`; goose migrations (`-- +goose Up/Down`); UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; AES-256-GCM secrets never logged/returned raw.
- **Migrations numbering:** latest applied migration today is `00006_m4_kb.sql`. U1/U2 plans use placeholder/planned numbers and M6/M7 may add migrations before V2 executes; **at execution time list `internal/store/migrations`, choose next free sequential numbers, and renumber U1/U2/U3 blocks together**. U3 owns one migration block (`000NN_v2_cloud.sql`: `cloud_resources`); never modify migrations `00001`–`00006` or already-applied U1/U2/M6/M7 migrations. Record final mapping in the SDD ledger/roadmap notes.
- Secrets (provider/intel/cloud keys, auth tokens, service admin tokens, credential/loot plaintext, hashes, tickets, keytabs, certificates, C2 operator config, listener bootstrap keys) never enter args JSON, normalized argv, events, prompts, artifacts, logs, reports, API responses, or approvals. Only `creds_ref`/secret IDs + non-secret metadata appear; broker/service resolves at execution time, injects transient env/config files removed with ephemeral containers/Windows temp cleanup, records `secret_uses`, redacts before persistence; rotate/revoke via vault.
- Untrusted content (tool/service output, Windows output, cloud API/JSON, Atomic/Stratus data, KB/playbook notes) nonce-wrapped in prompts, never in system prompts; sanitize/truncate; artifacts untrusted.
- Fail-closed: missing policy/scope/network snapshot, guard/rtnet unavailable, missing vault/credential/rotation failure, missing capability (L3/L2/WinRM/QEMU Windows/cloud scope/account/region), missing image/VM/KVM, or unapproved step-up class → deny/fail with clear error + audit event; never silently fallback.
- Bounded/allowlisted actions only: every service profile declares allowed actions, fixed commands/scripts, TTLs, health checks, cleanup specs and capabilities; every manifest has strict schema (`additionalProperties:false`), fixed action allowlist, timeouts/output caps, target scope checks, fixed curated technique/module/wordlists. No arbitrary shell/module/technique flags from the agent.
- Isolated lab profiles: C2/emulation/poisoning services (Sliver, Caldera, Metasploit, Responder, Atomic destructive/persistence atoms) default to `environment=lab` only; production requires explicit operator campaign rule allowing + step-up + caps (default deny/step-up). Responder requires U1 L2 macvlan lab-only network; C2 listeners/pivots never bind public/host ports.
- Existing M1–M5 + U1/U2 tests stay green; new behavior opt-in via profiles/cloud pack/playbook actions. No fake success: live dind/cloud/Windows/KVM checks are gated by explicit `RT_*_LIVE=1` env flags; default tests use fixtures/fakes; skipped live checks must be reported as skipped, never passed.
- User request: commit completed work per task, do **not** push. Never stage `.commandcode/taste/taste.md` or `.superpowers/`.
- Coordination with M7 (`docs/superpowers/plans/2026-12-17-rt-research-m7-cloud-phase3.md`): M7 defines a baseline cloud/phase-3 pack (`internal/cloudbroker`, `internal/labservice`, `internal/labrunner`, `internal/cloudtools`, `internal/phase3tools`, overlapping manifests `prowler_scan/scoutsuite_scan/pacu_action/stratus_run/cloud_enum_scan/metasploit_run/atomic_run/rubeus_action/mimikatz_action`, `lab-cloud` profile/`scripts/lab-cloud-smoke.sh`, migration `00007_m7_cloud_phase3.sql`). U3 is the binding V2 implementation: if M7 already landed overlapping cloud manifests/images/service pieces before U3 executes, extend them to the U3 contract (credential broker, policy v2/step-up, L3/L2 scope, cleanup attestation, secret extraction) instead of adding duplicates or parallel tables; if U1/U3 execute first, map M7 onto U3/U1 interfaces per its own adaptation note. Never duplicate manifest names, images, package names, or migrations. Hashcat/Mythic/Empire/host GPU tools remain out of U3 scope (documented as deferred/optional per M7 plan, no new U3 manifests).

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/service.go`, `internal/domain/cloud.go` | Service profile/session metadata, cloud resource types/enums |
| `internal/services/registry.go`, `manager.go`, `sliver.go`, `caldera.go`, `metasploit.go`, `responder.go`, `pivot.go`, `windows.go` | Service profiles lifecycle/health/rotation/TTL/teardown + per-service action handlers |
| `internal/emulation/atomic.go`, `catalog.go`, `stratus.go` | Pinned Atomic Red Team + Stratus technique catalogs/allowlists + execution mapping |
| `internal/winrm/client.go`, `transport.go` | WinRM execution/file-transfer client to QEMU Windows VM via approved tools/creds (no host fallback) |
| `docker/{sliver,caldera,metasploit,responder,pivot,windows-tools,atomic}.Dockerfile`, `internal/sandbox/phasetools.go` | Pinned phase-3/Windows images + lazy in-dind builds |
| `internal/cloudbroker/broker.go`, `scope.go`, `material.go` | Cloud credential scope/materialization/audit/rotation/revocation |
| `internal/toolcatalog/manifests/{rubeus_action,mimikatz_action,sharphound_collect,prowler_scan,scoutsuite_scan,pacu_action,stratus_run,cloud_enum_scan}.json`, `internal/toolcatalog/{windows_args.go,cloud_args.go}`, `internal/toolexec/{windows_parsers.go,cloud_parsers.go,cloud.go}` | Windows-native + cloud manifests/builders/parsers/parsers integration |
| `internal/store/migrations/000NN_v2_cloud.sql`, `internal/store/cloud.go` | `cloud_resources` schema + CRUD |
| `internal/cloud/runtime.go`, `cleanup.go`, `findings.go` | Cloud runtime (`KindCloud`), tag-enforced cleanup/attestation, cloud findings→canonical findings/evidence |
| `internal/attack/persistence.go`, `cleanup_executors.go`, `hooks_services.go` | Persistence/evasion/cleanup rollback executors + unattended service/cloud hooks |
| `internal/engine/service_job.go`, `scheduler.go`, `worker.go`, `jobs.go`, `engine.go` | Service ops jobs, service-aware nodes, cleanup integration |
| `internal/api/services.go`, `cloud.go`, `attack.go` (extend), `server.go` | Service/session/cloud-resource/cleanup/attack APIs |
| `web/app/[locale]/sessions/page.tsx`, `cloud/page.tsx`, `components/{SessionsClient,CloudClient,CleanupPanel}.tsx`, `messages/*` | Sessions/C2, Cloud, Cleanup/ATT&CK UI EN/VI |
| `compose.yaml`, `scripts/rt-lab-cloud.sh`, `scripts/rt-lab-windows.sh`, `scripts/lab-cloud-smoke.sh` | LocalStack lab-cloud profile, Windows VM lab helper, gated smoke |
| `internal/services/*_test.go`, `internal/cloudbroker/*_test.go`, `internal/cloud/*_test.go`, `internal/engine/service_*_test.go`, `internal/api/v3_*_test.go` | Fake service/cloud/runtime fixtures, lifecycle/e2e/security tests |
| `docs/guides/v2-c2-emulation-pivot-cloud.md`, `docs/runbooks/lab-cloud.md`, `docs/runbooks/windows-lab.md` | Operator guides/runbooks |

---

### Task 1: Service profile framework — lifecycle, health, rotation, TTL & teardown

**Files:**
- Create: `internal/domain/service.go`, `internal/services/registry.go`, `internal/services/manager.go`, `internal/services/manager_test.go`, `internal/engine/service_job.go`, `internal/engine/service_job_test.go`
- Modify: `internal/engine/jobs.go`, `internal/engine/engine.go`, `internal/engine/session_job.go` (extend `SessionOpPayload` ops), `cmd/rtw/main.go`, `internal/config/config.go` (service TTL/reconcile defaults if needed)

**Interfaces:**
- `domain.ServiceProfile{Name, Kind ("service"|"c2"|"pivot"), ImageRef, Cmd []string, Env map[string]string (non-secret), HealthCheckJSON, TTLMinutes int, RequiresLab bool, RequiresCapabilities []string, StepUpClass string, AllowedActions []string, RotationJSON, LicenseNote string}`; `domain.ServiceHealth{Status (healthy|unhealthy|starting), CheckedAt, Detail}`; `domain.Session` metadata JSON stores `{"service_profile":...,"health":...,"ports":[..],"rotation":...,"listener":...}` (uses U1 sessions table; no new migration in this task).
- `services.Registry` with built-in profile declarations for `sliver`, `caldera`, `metasploit`, `responder`, `chisel`, `ligolo-ng` (images/binary/action/step-up metadata; image builds in Task 2; registry validation only in this task): `Get(name)`, `List()`, `ValidateProfile`.
- `services.Manager{Store *store.Store; Runtimes map[string]runtime.RuntimeProvider; Vault *vault.Service; Redactor *vault.Redactor; Cleanup *engine.CleanupOrchestrator? (interface CleanupRegistrar)}`:
  - `Create(ctx, CreateInput{EngagementID, RunID, NodeID, Profile, SegmentID, ExpiresAtOverride?}) (*domain.Session, error)` — validates profile; policy via `policy.EvaluateToolV2`/`ActionContext` action class = profile step-up class (e.g. `c2_listener`, `pivot_tunnel`, `l2_poisoning`): if `step_up`/`deny`, return typed `StepUpRequiredError{Class, Reason}` (API maps 409) and no session row; enforces `RequiresLab` → engagement environment `lab` required else deny; creates `domain.Session{Provider:"dind"|"qemu", Kind: profile.Kind, Status:"creating", ImageRef, SegmentID, NetworkID, CleanupSpecJSON, MetadataJSON, ExpiresAt}` and a `cleanup_actions` row (kind `session`, target `session:<id>`, status pending) via U1 store; audit event `session_created` (no secrets).
  - `Start(ctx, sessionID) error` via runtime Create/Start on engagement segment network/L3 gateway; wait health (bounded poll, timeout) then status running; create/rotate service admin/listener token into vault (metadata references `secret_ref`) and inject transiently via `runtime.SecretBinding`; start TTL expiry; health failure marks `failed` + runs cleanup + event.
  - `CheckHealth(ctx, sessionID) (domain.ServiceHealth, error)` via runtime `Exec` probe or HTTP to internal address within dind network only (never host).
  - `Rotate(ctx, sessionID) error` — generate new listener/admin token via crypto/rand, add/update vault credential (or revoke previous + add), update session metadata secret ref, restart service with new secret binding, audit `service_rotated` (no secret).
  - `Stop(ctx, sessionID, reason string) error` — runtime Stop/Cleanup, remove network attachments/routes, mark cleanup action done + `cleanup_attestation` event, mark session cleaned/stopped, audit; idempotent.
  - `Reconcile(ctx, now) (ServiceReport, error)` — expire TTL sessions, fail/cleanup orphan containers via runtime Reconcile + sessions table, retry cleanup once; called from U1 rtw reconcile loop every interval.
  - Engine `SessionOpPayload` extended ops `start|health|rotate|stop` (existing `create`/`exec`/`stop` preserved); `EnqueueSessionOp` routes service profiles through `services.Manager`; service actions are queued jobs in rtw (the only dind-capable process). Per-action approval for sensitive ops (`rotate`/`start` for c2/pivot) uses U1 approvals.
- Config: `RT_SERVICE_TTL` default 60m (respect U1 `SessionTTL`), `RT_SERVICE_HEALTH_INTERVAL` default 30s; tests parsing.

- [ ] **Step 1: Write failing tests**
```go
func TestServiceLifecycleHealthRotateStop(t *testing.T) {
    // real store + fake runtime recording Create/Start/Exec/Stop/Cleanup; fake clock
    // Create sliver in lab -> session row creating + cleanup action pending; Create in production -> StepUpRequired/deny (requires lab)
    // Start -> health ok -> running + expires_at + secret_uses/audit event; Rotate -> old secret revoked, new vault cred, restart; Stop -> cleaned + cleanup action done + attestation event
}
func TestServiceTTLExpiryAndErrorCleanup(t *testing.T) {
    // advance clock past TTL -> Reconcile stops+cleans session; health failure -> status failed + cleanup action done/failed escalation; no orphan runtime refs
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/services ./internal/engine -run 'TestServiceLifecycle|TestServiceTTL' -count=1` → FAIL.
- [ ] **Step 3: Implement** domain/service framework/registry/manager + engine job ops/reconcile wiring/config; use U1 `runtime.SecretBinding`, vault, cleanup store/orchestrator, audit events; no secret in metadata/events.
- [ ] **Step 4: Run focused tests + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/service.go internal/services internal/engine/service_job.go internal/engine/service_job_test.go internal/engine/jobs.go internal/engine/engine.go internal/engine/session_job.go internal/config cmd/rtw/main.go && git commit -m "feat(v2-u3): add session service lifecycle, health, rotation and teardown framework"`

---

### Task 2: Pinned phase-3, Windows-native and Atomic images (lazy in-dind builds)

**Files:**
- Create: `docker/sliver.Dockerfile`, `docker/caldera.Dockerfile`, `docker/metasploit.Dockerfile`, `docker/responder.Dockerfile`, `docker/pivot.Dockerfile`, `docker/windows-tools.Dockerfile`, `docker/atomic.Dockerfile`, `internal/sandbox/phasetools.go`, `internal/sandbox/phasetools_test.go`
- Modify: `internal/sandbox/manager.go` (route image refs to embedded Dockerfiles), `docs/guides/v2-c2-emulation-pivot-cloud.md` (image/version/license table seed)

**Interfaces:**
- Pinned images (each pinned base by digest + concrete release version + SHA-256 verified at build; **exact versions and checksums must be fetched/verified during implementation — never invent hashes**; record final versions/digests in Dockerfile comments + guide):
  - `rt-sliver:local` (`sliver-server`/`sliver-client` pinned release; GPL-3.0 separate image); `rt-caldera:local` (MITRE Caldera pinned release; Apache-2.0); `rt-metasploit:local` (Metasploit Framework pinned release/commit; custom license note); `rt-responder:local` (Responder pinned commit/release; GPL-3.0); `rt-pivot:local` (chisel + ligolo-ng pinned binaries + proxy/agent binaries; MIT/GPL-3.0 license notes); `rt-windows-tools:local` (Rubeus, Mimikatz, SharpHound pinned release binaries/scripts with SHA-256; used only as transfer source to QEMU Windows guest, binaries never executed in Linux container); `rt-atomic:local` (Atomic Red Team pinned repo commit subset + Stratus Red Team technique catalogs metadata; no remote downloads at runtime).
- `sandbox.Manager.EnsureToolImage` routes the 7 refs to embedded Dockerfile+asset build contexts (tar upload inside dind, pull pinned base by digest); lazy: nothing built unless profile/manifest requested; `RT_PHASE3_IMAGE_LIVE=1` gates live build test. Image build must fail closed if checksum/base pull fails; no `latest`.
- Tests: embedded constants match repo Dockerfiles (same pattern as U2/M2b); every image has digest-pinned FROM, non-empty version pin, SHA-256 verification, license label/comment, runs as non-root where applicable; fake dind routing/cache tests; gated live build test prints verified versions.

- [ ] **Step 1: Write failing tests** (`internal/sandbox/phasetools_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/sandbox -run 'TestPhaseToolImages|TestEnsureToolImageRoutesPhase' -count=1` → FAIL.
- [ ] **Step 3: Implement** Dockerfiles + embedded constants + manager routing; document license/version table; run gated live build if Docker allows and record actual versions/checksums (honest result; if skipped say skipped).
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add docker/sliver.Dockerfile docker/caldera.Dockerfile docker/metasploit.Dockerfile docker/responder.Dockerfile docker/pivot.Dockerfile docker/windows-tools.Dockerfile docker/atomic.Dockerfile internal/sandbox/phasetools.go internal/sandbox/phasetools_test.go internal/sandbox/manager.go && git commit -m "feat(v2-u3): add pinned C2, emulation, pivot and Windows tool images"`

---

### Task 3: Sliver C2 service profile + approved actions

**Files:**
- Create: `internal/services/sliver.go`, `internal/services/sliver_test.go`
- Modify: `internal/services/registry.go` (wire image/actions/health/cleanup spec), `internal/domain/service.go` (listener/action metadata)

**Interfaces:**
- `sliver` profile: `Kind:"c2"`, image `rt-sliver:local`, `RequiresLab:true` (production allowed only with explicit campaign rule + step-up; default deny), `StepUpClass:"c2_listener"`, capability `l3_gateway`/isolated engagement segment; TTL default 60m; no host ports; admin RPC bound only on engagement network; operator config/bootstrap secret generated and sealed in vault via U1 vault (referenced by `secret_ref`, injected transiently); health check via `sliver-server` admin HTTP/TCP within dind network.
- Actions (via U1 `session_actions` + approval; action input strict schema, no freeform):
  - `listener` start/stop: `{op:"start|stop", protocol:"mtls|http|https|dns", port:int (1024..65535), segment_id?:string (must be engagement segment in scope)}` — port allowed by segment scope rules/rate caps; step-up `c2_listener`; binds only on engagement segment alias; cannot bind 0.0.0.0/host; audit `session_action` + `attack_step` (ATT&CK T1071 Application Layer Protocol / T1571 Non-Standard Port mapped in hooks).
  - `exec` (existing U1 action, constrained): allowed commands via profile allowlist (e.g. `list sessions`, `list listeners`, `version`, `help`) and implant/session operations only on lab scope; output artifact untrusted + redacted; approval per action.
  - `file_upload`/`file_download` restricted lab-only + approval + size cap (use U1 action semantics); `stop` kills listeners/implants and tears down service.
- Sliver CLI/RPC adapter: run deterministic commands via `runtime.Exec` inside service container (no shell pipeline), timeout/output cap, redaction; parse sessions/listeners output to normalized JSON; never persist implant secrets/bootstrap keys in logs/artifacts.
- Cleanup: stop service registers cleanup action (kind session) + cleanup spec kills all sessions/listeners/containers; `Stop` verifies container removed and no residual listeners via health/reconcile; attestation.
- Tests fake runtime/admin: lifecycle, listener start requires step-up in lab + denied production default, host/public bind rejected, out-of-scope segment rejected, secrets redacted from action output/artifacts/events, teardown removes listener+container+attestation.

- [ ] **Step 1: Write failing tests** (`internal/services/sliver_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/services -run TestSliver -count=1` → FAIL.
- [ ] **Step 3: Implement** profile/actions/parsers/cleanup/audit mapping; register profile.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/services/sliver.go internal/services/sliver_test.go internal/services/registry.go internal/domain/service.go && git commit -m "feat(v2-u3): add Sliver C2 service profile and approved actions"`

---

### Task 4: MITRE Caldera service + Atomic Red Team catalog/runner

**Files:**
- Create: `internal/services/caldera.go`, `internal/services/caldera_test.go`, `internal/emulation/atomic.go`, `internal/emulation/atomic_test.go`, `internal/emulation/testdata/atomics/*.yaml|json`
- Modify: `internal/services/registry.go`, `internal/toolexec/parsers.go`? (no sandbox manifest required for atomic runner — internal approved session action), `internal/engine/worker.go`/`internal/attack` hooks for atomic ATT&CK mapping

**Interfaces:**
- Caldera profile: `Kind:"c2"`, `RequiresLab:true`, `StepUpClass:"c2_listener"`, image `rt-caldera:local`, API key generated/sealed in vault, API bound inside engagement network only; actions allowlisted `start_operation`, `stop_operation`, `list_agents`, `list_abilities` with strict schemas: `start_operation` `{adversary_id?: string (curated allowlist), ability_ids: string[] (≤20, only technique IDs present in pinned catalog), planner: "atomic"|"batch" (allowlist), group: "red" (lab)}`; operation results parsed → `attack_steps` via `internal/attack.Recorder`; cleanup stops operations/agents + container + attestation; approval + step-up per operation/action; no arbitrary adversary/ability/planner strings; lab-only.
- `emulation` Atomic:
  - `atomic.Catalog` loads pinned YAML/JSON from image/assets (`/opt/rt-atomic/atomics`) parsed strictly (YAML via `go.yaml.in/yaml/v3` promoted to direct dependency if needed, or pinned JSON conversion in image build; choose YAML with yaml.v3 and run `go mod tidy` in Docker — allowed; tests strict parse). Schema: technique_id, display_name, supported platforms, atomic tests `{name, executor:{name (allowlist: sh|bash|powershell|command_prompt), command, cleanup_command?, elevation_required}, input_arguments}`; reject/disable atoms with `download`/`url`/external binary fetches at parse/load; cap command lengths; technique ID regex validated.
  - `atomic.Runner{Store, Attack, Sessions, Policy, Registry, Now}`: `Run(ctx, RunInput{EngagementID, RunID, NodeID, SessionID/ActionID, TechniqueID, AtomicIndex, Inputs map[string]string})` — validates technique/index in catalog, inputs only declared keys with strict string pattern/no shell interpolation outside declared placeholders (atomic substitution uses safe literal quoting), requires lab environment for destructive/persistence/evasion tactic atoms (tactic derived from technique map; `RequiresLab`), policy step-up for `destructive`/`persistence` classes, executes via U1 session service action `exec` in lab host/Windows session with per-command approval, records `attack_steps` (technique/tactic/target/outcome/evidence), registers `cleanup_actions` from `cleanup_command` (if missing for destructive/persistence → deny), output artifacts untrusted/redacted, never executes arbitrary agent-supplied commands.
  - API/engine integration: internal approved action/tool `atomic_run`? Expose via playbook technique/engine worker tool allowlist: implement as internal tool `atomic_run` (like kb tools) in engine dispatch restricted to playbook nodes/roles exploit/verifier, with policy/approval; tests in engine? Keep runner unit + engine hook test in Task 11/13; add internal tool spec in `internal/emulation` and register in engine worker `internalTools`? Simpler: playbook `atomic-runner` technique uses node handler in engine playbook integration (U2 Task 11 supports `NodeHandlers` for node types; add `atomic` technique execution via `session`/`experiment` node handler registered by rtw). Document interface and test direct `Runner.Run` + engine node handler in `internal/engine` later Task 11/13. Include `engine` wiring here: register node handler `experiment`? U1 has experiment node type; use `experiment` node with input `{kind:"atomic", technique_id,...}` dispatched to runner.
- Cleanup: after atomic run, cleanup command via session action; cleanup action row done/failed; teardown session as needed.

- [ ] **Step 1: Write failing tests**
```go
func TestAtomicCatalogRejectsDownloadsAndUnknownTechniques(t *testing.T) {
    // fixture with download_uri -> rejected; unknown TID rejected; valid recon + persistence fixture loads with cleanup_command
}
func TestAtomicRunnerRequiresApprovalCleanupAndRecordsAttackStep(t *testing.T) {
    // fake session executor + policy: persistence atom without cleanup_command denied; with cleanup -> attack_steps row + cleanup_action(pending->done after cleanup exec)
    // input substitution has no shell injection; out-of-scope target rejected; lab-only for destructive atom
}
func TestCalderaOperationAllowlist(t *testing.T) { /* unknown ability/planner/adversary rejected; operation maps attack_steps; teardown cleans */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/emulation ./internal/services -run 'TestAtomic|TestCaldera' -count=1` → FAIL.
- [ ] **Step 3: Implement** Caldera profile/actions/parse + Atomic catalog/runner + engine experiment node handler wiring + helpers; dependencies (yaml.v3) updated via Docker `go mod tidy` if used.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/services/caldera.go internal/services/caldera_test.go internal/services/registry.go internal/emulation internal/engine && git commit -m "feat(v2-u3): add Caldera service and Atomic Red Team catalog/runner"`

---

### Task 5: Metasploit + Responder lab services (isolated profiles)

**Files:**
- Create: `internal/services/metasploit.go`, `internal/services/metasploit_test.go`, `internal/services/responder.go`, `internal/services/responder_test.go`
- Modify: `internal/services/registry.go`, `internal/sandbox` L2 integration tests (use U1 `EnsureL2Segment`), `internal/share`? no

**Interfaces:**
- Metasploit profile: `Kind:"c2"`/`service`, `RequiresLab:true` default (production requires explicit operator campaign rule + step-up; docs), `StepUpClass:"c2_listener"` for RPC start, `destructive`/`credential_access` per module action; image `rt-metasploit:local`; msfrpcd bound internal engagement network only, RPC token sealed in vault; actions strict schema:
  - `module_search` `{query regex/string ≤128}` read-only;
  - `module_info` `{module:string from allowlist}`;
  - `module_check` `{module:string allowlist, target:string in scope, options: map[string]string (only allowlisted option keys for module, no payload/driver arbitrary)}`;
  - `exploit_run` `{module:string allowlist, target:string in scope, options: allowlisted keys, payload?: string in curated lab payload allowlist, run_as_job?: bool}` — requires `destructive`/high step-up approval; module allowlist from pinned policy/curated list in profile metadata (`exploit/multi/...` narrow list documented); target scope checked; sessions/jobs parsed; output artifacts untrusted; teardown kills jobs/sessions/container + cleanup attestation; credentials extracted? module creds from vault injection; no arbitrary console commands.
- Responder profile: `Kind:"service"`, `RequiresLab:true`, `RequiresCapabilities:["l2_network","lab_environment"]`, `StepUpClass:"l2_poisoning"`, image `rt-responder:local`; uses U1 `sandbox.Manager.EnsureL2Segment` (macvlan/isolated bridge, no default gateway) and attaches container with required minimal caps (NET_RAW/NET_ADMIN only if required by Responder; document; no host network); actions `start|stop|status` only; captures logs; parser for NTLMv2/NTLMv1 hashes (`user::domain:...` / `user:::...`) extracts to vault `kind:"ntlm_hash"` metadata `{format:"netntlmv2"|"netntlm", source:"responder"}` with provenance, redacts secret strings from logs/artifacts/events; teardown stop + cleanup action + verification no listeners/residual network; production denied.
- Tests fake runtime/L2 logs: Metasploit allowlist rejects unknown module/option/payload/console command; out-of-scope target rejected; step-up enforced; Responder production denied/missing L2 capability fails closed; hash extraction vault+redaction; teardown idempotent + attestation; secrets never in DB non-vault/events/artifacts.

- [ ] **Step 1: Write failing tests** (`metasploit_test.go`, `responder_test.go`).
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** both profiles/actions/parsers/cleanup/audit; register profiles; add U1 API? later Task 12.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/services/metasploit.go internal/services/metasploit_test.go internal/services/responder.go internal/services/responder_test.go internal/services/registry.go && git commit -m "feat(v2-u3): add Metasploit and Responder isolated lab services"`

---

### Task 6: Pivoting/tunneling services (chisel + ligolo-ng) with scope and L3/L2 enforcement

**Files:**
- Create: `internal/services/pivot.go`, `internal/services/pivot_test.go`
- Modify: `internal/services/registry.go`, `internal/services/manager.go` (multi-segment attachment), `internal/rtnet`/`internal/toolexec/gateway.go` integration helper (reuse U2 gateway controller), `cmd/rtw/main.go`

**Interfaces:**
- `chisel` profile: `Kind:"pivot"`, image `rt-pivot:local`, capabilities `l3_gateway`, `StepUpClass:"pivot_tunnel"`, RequiresLab false but production requires step-up (default); chisel server bound only on an engagement segment internal IP (no host/public); actions strict:
  - `route` `{op:"add|remove", from_segment_id:string, to_segment_id:string, cidr:string (must be inside to-segment CIDR and match engagement scope rules), port?:int, protocol?: "tcp|udp|any"}` — validates topology segments exist in engagement, cidr ⊆ segment CIDR, scope rules allow cidr/target, exclude wins; updates pivot metadata routes + pushes U1/U2 rtnet snapshot(s) with allow rules per segment; **fail-closed** if rtnet snapshot cannot be pushed or segment missing; route action step-up `pivot_tunnel` + approval; audit `pivot_route_added` + network_flow events; no default route (`0.0.0.0/0` or segment-wide unless explicit scope rule matches CIDR and policy permits? deny 0.0.0.0/0 always).
  - `start|stop|status` for tunnel/proxy; client/agent bootstrap credentials/tokens sealed in vault transient injection; logs artifact redacted.
- `ligolo-ng` profile: same route semantics + TUN interface; container gets minimal `NET_ADMIN` inside isolated dind network (document; no host network), requires explicit capability; lab default/production step-up; actions `start`/`stop`/`route`; same scope validation; proxy/agent binaries from image; cleanup removes routes/interfaces/container + attestation.
- Scope enforcement layers: (1) policy/approval (`pivot_tunnel` step-up); (2) L3 gateway rtnet snapshot includes allow rules only for validated CIDRs/ports; ingress/egress/pivot each validated against scope; (3) pivot route table rejects out-of-scope; route removal/stop verifies snapshot updated removing allow rules and network flow audit; tests verify no route remains after teardown.
- Tests fake runtime/rtnet admin server: route add in-scope accepted + snapshot pushed with exact CIDR/port allow + exclude; out-of-scope CIDR/0.0.0.0/0/segment mismatch denied; missing snapshot push failure rolls back route + no running tunnel; production step-up required; teardown removes routes + snapshot update + cleanup attestation; ligolo cap/NET_ADMIN only in isolated lab.

- [ ] **Step 1: Write failing tests** (`pivot_test.go`).
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** profiles/actions/route manager/snapshot integration/cleanup/audit; register; wiring.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/services/pivot.go internal/services/pivot_test.go internal/services/registry.go internal/services/manager.go internal/toolexec/gateway.go cmd/rtw/main.go && git commit -m "feat(v2-u3): add chisel and ligolo-ng pivot services with scope enforcement"`

---

### Task 7: Windows-native tools (Rubeus, Mimikatz, SharpHound) via QEMU Windows VM

**Files:**
- Create: `internal/winrm/client.go`, `internal/winrm/transport.go`, `internal/winrm/client_test.go`, `internal/services/windows.go`, `internal/services/windows_test.go`, `internal/toolcatalog/manifests/{rubeus_action,mimikatz_action,sharphound_collect}.json`, `internal/toolcatalog/windows_args.go`, `internal/toolexec/windows_parsers.go`, `internal/toolexec/testdata/apt/{rubeus_kerberoast.txt,rubeus_asktgt.txt,mimikatz_sekurlsa.txt,mimikatz_dcsync.txt,sharphound_summary.txt}`, `internal/toolexec/windows_test.go`
- Modify: `internal/toolcatalog/args.go` (register builders), `internal/toolexec/parsers.go` (register parsers), `internal/credinject` (Windows remote creds via wrapper/tool transport), `scripts/rt-lab-windows.sh` (from U2; validate uploaded qcow2 checksum/metadata; no host fallback), `compose.yaml` if helper env needed, `docs/runbooks/windows-lab.md`

**Interfaces:**
- Windows execution transport: `winrm.Client` runs approved actions against QEMU Windows VM only, using the `rt-windows-tools:local` binary source + WinRM via existing linux tool container path (`evil-winrm`/`winrm_powershell` from U2) or dedicated helper; target host/IP must be a topology asset for the engagement's `qemu-windows` VM/session (segment/asset record) and in scope; requires capability `qemu_windows`/`winrm`; uses `creds_ref` resolved transiently (password/hash), no secret in argv/artifacts; uploads fixed binary from image under `C:\ProgramData\rt\<sha256>\` (approved tool path) and executes fixed allowlisted command line; captures stdout bounded + optional bounded file download (SharpHound zip/json) as untrusted artifact; **fail-closed** if no QEMU Windows VM image/runner/WinRM reachable; never executes `.exe` via Wine on Linux (documented; Wine only for simple .NET utility if explicitly supported later). QEMU VM lifecycle uses U1 QEMURuntime snapshot reset before/after verification/replay; cleanup removes temp files (`C:\ProgramData\rt`) via cleanup action/rollback command.
- Manifests (pack `apt`, platform `windows`, image `rt-windows-tools:local`, network_mode `gateway`/session-mediated, risk `high`, requires_approval true, allowed_roles recon/analyst/exploit/verifier, secret_extractors):
  - `rubeus_action`: `action` enum `asktgt|kerberoast|asreproast|s4u|ptt|tgtdeleg|dump`; args `{action, target (host/IP), creds_ref?, domain?, username?, user?: string, service?: string, ticket_ref?: string (vault cred ref for ptt), timeout_s?}`; argv fixed per action using wrapper reading creds file (password/hash/aes), output parsed; extracted Kerberos tickets/hashes → vault (`kerberos_tgt`/`kerberos_tgs`/`ntlm_hash`) + redaction; action classes `kerberos_abuse`/`credential_dump` (high/step-up).
  - `mimikatz_action`: `action` enum `sekurlsa_logonpasswords|lsadump_sam|lsadump_dcsync|dpapi|kerberos_tickets`; args `{action, target, creds_ref? (for dcsync), domain?}`; no arbitrary command; `credential_dump` step-up, lab-only default; parser extracts NTLM hashes/AES keys/plaintext passwords/tickets → vault with provenance, redacts artifact/events/output.
  - `sharphound_collect`: args `{domain, dc?, creds_ref, collection: enum ["Default","All","DCOnly","Session","ACL","Group","Trusts","Container"], zip?:false? keep JSON/zip bounded}`; output zip/JSON artifact untrusted + parsed summary (`sharphound-summary`: collected object counts/errors); action class `ad_graph` high/step-up.
- Tests fixtures per tool: parsers normalize + extract secrets into vault + redact; action allowlist rejects unknown/arbitrary commands; missing QEMU/Windows capability fails closed with clear error (no fake run); path traversal/size caps on downloads; scope target validation; secrets never in args/argv/events/artifacts outside vault encrypted blob; cleanup temp file action attested; gated live QEMU Windows test `RT_LAB_WINDOWS_LIVE=1` skipped otherwise.

- [ ] **Step 1: Write failing tests** (`internal/winrm/client_test.go`, `internal/services/windows_test.go`, `internal/toolexec/windows_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/winrm ./internal/services ./internal/toolexec -run 'TestWindows|TestRubeus|TestMimikatz|TestSharpHound' -count=1` → FAIL.
- [ ] **Step 3: Implement** winrm client/transport, windows service, manifests/builders/parsers/secret extraction, cleanup rollback, docs runbook; live gated check if VM available.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/winrm internal/services/windows.go internal/services/windows_test.go internal/toolcatalog/manifests/rubeus_action.json internal/toolcatalog/manifests/mimikatz_action.json internal/toolcatalog/manifests/sharphound_collect.json internal/toolcatalog/windows_args.go internal/toolcatalog/args.go internal/toolexec/windows_parsers.go internal/toolexec/windows_test.go internal/toolexec/parsers.go internal/toolexec/testdata/apt scripts/rt-lab-windows.sh docs/runbooks/windows-lab.md compose.yaml && git commit -m "feat(v2-u3): add Windows-native Rubeus/Mimikatz/SharpHound over QEMU Windows"`

---

### Task 8: Cloud credential broker — scoped materialization, audit, rotation/revocation

**Files:**
- Create: `internal/cloudbroker/broker.go`, `internal/cloudbroker/scope.go`, `internal/cloudbroker/material.go`, `internal/cloudbroker/broker_test.go`, `internal/cloudbroker/scope_test.go`
- Modify: `internal/credinject/creds.go` (reuse/redaction helpers), `internal/toolexec/executor.go` (cloud pack branch wiring hook — manifests in Task 9), `cmd/rtw/main.go`, `internal/domain/vault.go`? (no schema change; cloud credential kinds already exist)

**Interfaces:**
- `cloudbroker.Broker{Store *store.Store; Vault *vault.Service; Redactor *vault.Redactor; Now func() time.Time}`:
  - `ResolveScope(ctx, engagementID, credID, provider string) (Scope, error)` — derives allowed provider/accounts/regions/projects/read-only/allowed actions from (a) engagement topology assets of kind `cloud_resource`/segments/attributes, (b) credential `metadata_json` (`provider`, `account_id`, `regions`, `projects`, `scopes`, `read_only`), (c) engagement campaign policy `scope_constraint`/rules; intersection only; missing/ambiguous scope or provider mismatch → fail-closed `ErrCloudScopeDenied`; credential must be active/not expired/same engagement.
  - `Materialize(ctx, MaterializeInput{EngagementID, RunID, NodeID, InvocationID, CredentialID, Provider, Write bool, Region/Account optional}) (CloudMaterial, error)` — enforces `Write` requires policy `EvaluateToolV2` action class `cloud_write` + approved step-up; writes provider credential files into `/work/.rt/cloud/` (`AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `AWS_PROFILE=rt`, `AWS_DEFAULT_REGION`, Azure `AZURE_CONFIG_DIR` + auth file, GCP `GOOGLE_APPLICATION_CREDENTIALS`); env values contain only paths/region/profile/account non-secret; returns `CloudMaterial{Files map[string][]byte, Env map[string]string, Redactor *vault.Redactor, Scope Scope}`; records `secret_uses` (`purpose:"cloud_tool:<tool>"`, invocation id), audit event `cloud_credential_used` payload `{credential_id,provider,account,scopes,read_only}` no secret; revocation check on every call; `Revoke(ctx, credID)` via vault + event; rotation helper `Rotate` updates vault credential + returns version metadata; secrets never logged/errors redacted.
  - Cloud scope validation helper `ValidateTargets(policy.ScopeRules, assets, targets)` for accounts/regions/endpoints; LocalStack/fake endpoint override only allowed for `environment=lab` via policy/topology metadata.
- `toolexec` cloud branch: when manifest pack `cloud` or args has `cloud_creds_ref`, call broker.Materialize (after approval; credential ID included in invocation hash; step-up class cloud_write when `write:true`), inject Files/Env into ephemeral tool container (`ToolRunSpec`), redact outputs/artifacts, record secret use; missing broker/scope fails closed; broker failure never leaves container running.
- Tests: credential encrypted at rest + material only in Files not args/env values/events/artifacts; read-only default rejects write without step-up approval; scope intersection rejects out-of-account/region/provider; revoked/expired/other-engagement fails closed; LocalStack endpoint only lab; secret use rows/audit; rotation updates credential and invalidates prior approval hash (bind to credential id + updated_at/version metadata); no seal key/provider key leakage.

- [ ] **Step 1: Write failing tests** (`broker_test.go`, `scope_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/cloudbroker -count=1` → FAIL.
- **Step 3:** Implement broker/scope/material + toolexec wiring + rtw config; tests.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/cloudbroker internal/toolexec/executor.go internal/credinject cmd/rtw/main.go && git commit -m "feat(v2-u3): add scoped cloud credential broker with audit and rotation"`

---

### Task 9: Cloud tool images + manifests, allowlists, parsers + fixtures

**Files:**
- Create: `docker/cloud-tools.Dockerfile`, `docker/cloud-scoutsuite.Dockerfile`, `internal/sandbox/cloudtools.go`, `internal/sandbox/cloudtools_test.go`, `internal/toolcatalog/manifests/{prowler_scan,scoutsuite_scan,pacu_action,stratus_run,cloud_enum_scan}.json`, `internal/toolcatalog/cloud_args.go`, `internal/toolexec/cloud_parsers.go`, `internal/toolexec/cloud_test.go`, `internal/toolexec/testdata/cloud/*.json`
- Modify: `internal/toolcatalog/args.go`, `internal/toolexec/parsers.go`, `internal/sandbox/manager.go` (route cloud image refs), `docs/guides/v2-c2-emulation-pivot-cloud.md` (ceil/version/license table)

**Interfaces:**
- Images: `rt-cloud-tools:local` (Prowler, Pacu, Stratus Red Team, cloud_enum; pinned base digest + pinned Python packages with hashes/binary SHA-256; versions printed at build; license notes) and `rt-cloud-scoutsuite:local` (ScoutSuite GPL-2.0 separate image); lazy in-dind builds; tests embedded/repo equality/pins + gated live build `RT_CLOUD_IMAGE_LIVE=1`.
- Manifests (pack `cloud`, class `active`/`passive`, `network_mode` `gateway`/profile egress to provider/LocalStack allowlist, `allowed_roles` recon/analyst/exploit/verifier, risk medium/high, secrets via `cloud_creds_ref` broker):
  - `prowler_scan`: `{provider:"aws|azure|gcp", cloud_creds_ref, checks?: string[] (≤50 IDs validated pattern), services?: string[] (curated catalog), region/account?: string (must match resolved scope), output_format? fixed json-ocsf/json, timeout_s?}`; read-only; argv fixed; parser `prowler-json`: normalize findings `{id,title,severity,status,resource,region,account,service,description,remediation,evidence_ref}`; raw artifact untrusted redacted.
  - `scoutsuite_scan`: `{provider, cloud_creds_ref, region/account?, report_format: json, timeout_s?}`; read-only; parser `scoutsuite-json`: ruleset findings summary normalized; separate image.
  - `pacu_action`: `{action: enum (explicit allowlist, e.g. "whoami","list_services","enum_iam","enum_s3","enum_ec2","enum_lambda","privesc_scan") , cloud_creds_ref, region?, account?, args?: strict small object per action (no arbitrary commands)}`; `write:false` default; any action mutating/creating sessions or resources (`s3_download?`, `awscli`?) excluded or requires `write:true` + `cloud_write` step-up; argv fixed per action; parser `pacu-json/text` normalized + redaction; Pacu session dir inside ephemeral container removed.
  - `stratus_run`: `{technique_id: string (must exist in pinned Stratus catalog allowlist), provider: "aws" (lab localstack/aws), cloud_creds_ref, cleanup?: bool default true (always cleanup supported techniques; techniques without cleanup require explicit cleanup plan/deny), timeout_s?}`; requires `write:true` + step-up `cloud_write`; wrapper tags resources via env/config `RT_ENGAGEMENT_TAG=rt-engagement=<engagement>` where supported and forces `--cleanup` mode when `cleanup:true`; parser `stratus-json/text`: technique id, started/cleanup result, created resource IDs/tags; records `attack_steps` cloud techniques + cloud_resources created; lab default for destructive techniques; raw artifacts untrusted.
  - `cloud_enum_scan`: `{keyword: string (regex/domain/bucket prefix, length caps), sources?: enum ["s3","azure","gcp"] subset, timeout_s?}`; no credentials; egress via research/engagement proxy allowlist; parser `cloud_enum-json`: discovered bucket/container/blob names + URLs normalized (no secrets); risk medium/approval per policy.
- Parsers/fixtures per tool; secret redaction (cloud keys never in output/artifacts); output caps; scope validation (provider/account/region/endpoint must be within broker Scope; out-of-scope target/region denied pre-approval); action/flag allowlist tests; fixtures tests.
- Tests: manifests validate; builders reject unknown flags/techniques/actions/traversal; parsers parse fixtures and normalize findings; scope out-of-account/region denied; write action vs read-only step-up; no cloud key/secret in args/normalized argv/events/artifacts/parsed outputs; `stratus_run` unknown technique rejected; cloud_enum keyword injection rejected.

- [ ] **Step 1: Write failing tests** (`cloudtools_test.go`, `cloud_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/sandbox ./internal/toolexec -run 'TestCloudToolImages|TestCloudManifest|TestParseCloud' -count=1` → FAIL.
- **Step 3:** Implement Dockerfiles/embedded constants/manager routing, manifests/builders/parsers/fixtures, toolcatalog/toolexec registrations; run gated image build if possible and record versions.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add docker/cloud-tools.Dockerfile docker/cloud-scoutsuite.Dockerfile internal/sandbox/cloudtools.go internal/sandbox/cloudtools_test.go internal/sandbox/manager.go internal/toolcatalog/manifests/prowler_scan.json internal/toolcatalog/manifests/scoutsuite_scan.json internal/toolcatalog/manifests/pacu_action.json internal/toolcatalog/manifests/stratus_run.json internal/toolcatalog/manifests/cloud_enum_scan.json internal/toolcatalog/cloud_args.go internal/toolcatalog/args.go internal/toolexec/cloud_parsers.go internal/toolexec/cloud_test.go internal/toolexec/parsers.go internal/toolexec/testdata/cloud && git commit -m "feat(v2-u3): add pinned cloud pack manifests, parsers and fixtures"`

---

### Task 10: Cloud runtime + lab-cloud + `cloud_resources` cleanup/attestation + cloud playbook

**Files:**
- Create: `internal/domain/cloud.go`, `internal/store/migrations/000NN_v2_cloud.sql`, `internal/store/cloud.go`, `internal/store/v2_cloud_test.go`, `internal/cloud/runtime.go`, `internal/cloud/cleanup.go`, `internal/cloud/findings.go`, tests `internal/cloud/*_test.go`, `compose.yaml` (`lab-cloud` profile), `scripts/rt-lab-cloud.sh`, `scripts/lab-cloud-smoke.sh`, `internal/playbooks/catalog/cloud-audit-emulation.json`, `docs/runbooks/lab-cloud.md`
- Modify: `internal/engine/cleanup.go` / `cmd/rtw/main.go` (register cloud cleanup executor + cloud runtime), `internal/playbooks` tests (catalog load), `internal/sandbox`/`internal/runtime` wiring as needed

**Interfaces:**
- Migration `000NN_v2_cloud.sql` (renumber per Global Constraints): `cloud_resources(id TEXT PK, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE, run_id TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL, account TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL, arn TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', tags_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'discovered', cleanup_action_id TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(engagement_id, provider, account, resource_id))` + indexes `(engagement_id)`, `(run_id)`, `(status)`; goose Down.
- Domain/store: `CloudResource{ID, EngagementID, RunID, Provider, Account, Region, ResourceID, ARN, Kind, Name, TagsJSON, Status (discovered|created|deleted|orphaned), CleanupActionID, FirstSeen, LastSeen, CreatedAt, UpdatedAt}`; CRUD `UpsertCloudResource`, `GetCloudResource`, `ListCloudResourcesByEngagement/Run`, `UpdateCloudResourceStatus`, `LinkCloudResourceCleanup`, `ListResourcesByTag(ctx, engagementID, provider, account, tagKey, tagValue)`; tests round-trip/unique upsert/cascade/index/cleanup link.
- `internal/cloud`:
  - `Runtime` (adapter over U1 `runtime.DindRuntime`/RuntimeProvider) for `KindCloud`: prepares cloud tool container on engagement segment/proxy/L3 gateway + cloud provider egress allowlist (production: pinned provider API hosts; lab: LocalStack endpoint via engagement topology attribute `cloud_endpoint` only when environment lab), broker material files/env injected transiently, labels `rt.engagement`, `rt.run`, `rt.node`, `rt.kind=cloud`; Exec returns redacted result; Cleanup removes container + verifies; Reconcile via labels.
  - `CleanupExecutor` registered in U1 `CleanupOrchestrator` for `CleanupKindCloudResource`: uses cloud tool container/broker with write scope (policy permits deleting resources tagged `rt-engagement=<engagement>` created/tracked by run; resource must have tag or recorded created status; untagged/out-of-scope resource → fail closed + attest error, never delete unrelated resources); lists provider resources by tag, deletes, verifies absence, updates `cloud_resources.status=deleted`, returns result artifact + attestation JSON `{provider,account,checked,deleted,failed,verified_at}`; retries once then failed + `cleanup_failed` escalation event per U1 semantics; idempotent; `ListTaggedOrphan` for reconcile.
  - Cloud findings hook: after cloud parser normalization, create canonical `findings` (status candidate, severity mapping, `attack_technique_ids_json` from cloud technique map e.g. T1526/T1078.004/T1530/T1537; affected asset ids resolved from topology cloud_resource assets or provider/account) + `evidence` (artifact ref, trust untrusted, provenance) via U1 `verify.Service`/store; never auto-verify (verification gate stays U1/U4); record `attack_steps` for Stratus/Pacu write actions via `internal/attack`; source findings include remediation/detection.
  - `lab-cloud`: compose profile `lab-cloud` with pinned LocalStack image (digest) on `lab-cloud-net` (`172.34.10.0/24` configurable), no host/control/dind-net attachment by default; `scripts/rt-lab-cloud.sh` (`up|down|status|smoke`, respects subnet, optional `RT_LAB_CLOUD_ATTACH_DIND=1` lab-only host attach helper documented); `scripts/lab-cloud-smoke.sh` syntax/config checks always + live `RT_LAB_CLOUD_LIVE=1` brings up LocalStack, seeds S3 bucket/IAM user via aws cli in cloud-tools or localstack init hooks, validates tagged resource cleanup; cleans up unless `RT_KEEP_LAB_CLOUD=1`; gated tests.
- Cloud playbook `cloud-audit-emulation.json` (U2 schema): techniques mapped to ATT&CK cloud (e.g. T1526 Cloud Service Discovery via prowler/cloud_enum, T1078.004 Valid Accounts: Cloud via pacu enum, T1537/T1530 via stratus_run lab-only) with `environment` ruled; tool_allowlist cloud manifests; cleanup/detection instructions; params provider/account/region/cloud_creds_ref (runtime param; never embedded secret). Playbook catalog test validates it; engine e2e in Task 13.
- Tests: store migration; fake provider HTTP tests (fake S3/IAM/cloud provider endpoints via httptest) for Prowler/Stratus/Pacu fixtures→findings/cloud_resources/ATT&CK steps; cleanup deletes only tagged resources, refuses untagged/out-of-scope, verifies deletion + attestation, retry/escalation; cloud runtime injects broker files only transient and fail-closed missing scope; LocalStack smoke gated; no secrets in logs/artifacts/events.

- [ ] **Step 1: Write failing tests** (`internal/store/v2_cloud_test.go`, `internal/cloud/*_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store ./internal/cloud -run 'TestCloudResource|TestCloudRuntime|TestCloudCleanup|TestCloudFindings' -count=1` → FAIL.
- [ ] **Step 3: Implement** migration/domain/store, cloud runtime/cleanup/findings, lab-cloud compose/scripts/runbook, cloud playbook; wire rtw cleanup/pipe; verify compose config + script syntax; run gated live smoke if possible and record honestly.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/cloud.go internal/store/migrations/000NN_v2_cloud.sql internal/store/cloud.go internal/store/v2_cloud_test.go internal/cloud compose.yaml scripts/rt-lab-cloud.sh scripts/lab-cloud-smoke.sh internal/playbooks/catalog/cloud-audit-emulation.json internal/engine/cleanup.go cmd/rtw/main.go docs/runbooks/lab-cloud.md && git commit -m "feat(v2-u3): add cloud runtime, lab-cloud and tagged cleanup attestation"`

---

### Task 11: Persistence/evasion/cleanup rollback executors + ATT&CK integration

**Files:**
- Create: `internal/attack/persistence.go`, `internal/attack/cleanup_executors.go`, `internal/attack/hooks_services.go`, tests `internal/attack/persistence_test.go`, `internal/attack/cleanup_executors_test.go`, `internal/engine/cleanup_integration_test.go`
- Modify: `internal/attack/recorder.go` (extend), `internal/engine/cleanup.go`, `internal/engine/scheduler.go`/`service_job.go` (register hooks), `internal/services/{sliver,caldera,metasploit}.go` (record c2/listener ATT&CK steps), `cmd/rtw/main.go` (wire executors/runner)

**Interfaces:**
- `attack.PersistenceRecorder`:
  - `RecordPersistence(ctx, domain.PersistenceItem, cleanupSpec) error` — validates technique ID, target/scope, cleanup spec required; creates `persistence_items` row `rollback_status=pending`, registers `cleanup_actions` (kind `persistence`/`account`/`cloud_resource`/`file`/`dns`/`other` with `command_json` rollback spec + target ref), detection guidance stored; returns cleanup action ID; fail-closed if rollback spec missing/unknown kind; audit event `persistence_registered` (no secrets).
  - `RecordEvasion(ctx, step)` — records ATT&CK defense-evasion technique step with detection guidance/evidence refs; no destructive cleanup requirement unless state changed.
- `attack.CleanupExecutors` registry implementing U1 `CleanupExecutor` interface for all `domain.CleanupKind` values:
  - `session`: stops/cleans service/session via services manager/runtime (existing U1 default session executor extended to service routes/pivot teardown).
  - `persistence`: executes rollback spec via approved session action (Linux/Windows session exec runner or tool transport) with scope validation + redaction; verifies rollback marker/check; marks `persistence_items.rollback_status=done/failed`; retries once then failed + escalation event.
  - `account`: deletes/disables created accounts via session/cloud broker scoped command; verifies absence.
  - `cloud_resource`: delegates cloud cleanup executor (Task 10).
  - `file`/`dns`: removes created file/DNS record via session/cloud scoped action + verify; `other`: explicit command spec allowlist executor or fails with clear error (never silently skip).
  - All executors: idempotent, bounded timeout, audit `cleanup_action` result with redacted output artifact, no secrets in attestation; failure path matches U1 (retry 1 → failed + `cleanup_failed` event; final `cleanup_attestation` `{all_done:false, actions:[...]}`).
- Service hooks: Sliver/Pivot/Metasploit listener/route/session actions record ATT&CK steps (e.g. T1071, T1571, T1572 Protocol Tunneling, T1570 Lateral Tool Transfer, T1219 Remote Access Software; use valid MITRE IDs) via `attack.Recorder`; C2 service teardown registers cleanup and verifies no lingering listeners/sessions/agents (Caldera operation stop, Metasploit job kill, Sliver kill); cleanup failure escalates and appears in report/attestation.
- Detection guidance: store `kb_detection_rules`/persistence detection guidance via U2 KB tables/store or attack metadata (reuse U2 `kb_detection_rules`; no new migration); report/API surfaces them (Task 12).
- Tests: fake session/Windows/cloud executors: persistence rollback success/failure/retry/escalation; rollback_status transitions; account/cloud/file/dns cleanup verified; idempotent double-run; orphan persistence sweep; cleanup attestation event chain valid; C2/teardown cleanup coverage; no secrets in cleanup command JSON/output/attestation; fail-closed unknown kind/missing spec.

- [ ] **Step 1: Write failing tests** (`persistence_test.go`, `cleanup_executors_test.go`, `cleanup_integration_test.go`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/attack ./internal/engine -run 'TestPersistence|TestCleanupExecutor|TestCleanupIntegration' -count=1` → FAIL.
- **Step 3:** Implement recorders/executors/hooks + wiring; tests.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/attack internal/engine/cleanup.go internal/engine/cleanup_integration_test.go internal/engine/scheduler.go internal/engine/service_job.go internal/services/sliver.go internal/services/caldera.go internal/services/metasploit.go cmd/rtw/main.go && git commit -m "feat(v2-u3): add persistence, evasion and cleanup rollback executors"`

---

### Task 12: API/UI touchpoints — sessions/C2, cloud resources, cleanup & attack timeline

**Files:**
- Create: `internal/api/services.go`, `internal/api/cloud.go`, tests `internal/api/v3_services_cloud_test.go`, `web/app/[locale]/sessions/page.tsx`, `web/app/[locale]/cloud/page.tsx`, `web/components/SessionsClient.tsx`, `web/components/CloudClient.tsx`, `web/components/CleanupPanel.tsx`, message additions `web/messages/en.json`, `web/messages/vi.json`
- Modify: `internal/api/server.go`, `internal/api/v2_sessions.go` (U1 file: extend session create/body for `service_profile`, actions start/stop/rotate/health/route), `web/components/Sidebar.tsx`, `web/components/RunView.tsx` (cleanup/attack section link), `web/lib/api.ts`, `internal/api` test fakes (`RunController`/session controller methods)

**Interfaces:**
- API (auth Bearer; mutations audited; secret masking invariant):
  - `GET /api/v1/service-profiles` → list `{name,kind,image_ref,requires_lab,requires_capabilities,step_up_class,allowed_actions,ttl_minutes,license_note}`.
  - Extend `POST /api/v1/sessions` body `{engagement_id, service_profile?, kind?, image_ref?, segment_id?}`: when `service_profile` set, call services manager create path; policy step-up → `409 step_up_required` with class/reason (no row); lab-only violation → 409/403 structured reason; enqueue start job; returns 202 session + job.
  - `POST /api/v1/sessions/{id}/actions` extended action allowlist `start|stop|rotate|health|listener|route|exec` per profile; strict body; policy/step-up check; approval for step-up classes; list actions/logs artifacts (redacted).
  - `POST /api/v1/sessions/{id}/stop` / `rotate` (idempotent stop; rotate requires approval policy per step-up).
  - `GET /api/v1/engagements/{id}/cloud-resources?status=&provider=` (list from store; no secret); `GET /api/v1/engagements/{id}/cloud-credentials`? use U1 credentials masked list (filter kind cloud_*); `POST /api/v1/runs/{id}/cleanup` trigger cleanup orchestrator? existing run stop/kill-switch covers; add `GET /api/v1/runs/{id}/cleanup` → cleanup actions + attestation JSON; `GET /api/v1/runs/{id}/persistence` (list persistence items with rollback status/detection guidance); `GET /api/v1/runs/{id}/attack-steps` (U2 Task 12 already adds; extend filters/tactics).
  - Never return raw secrets/service tokens/cloud keys; credential IDs/metadata masked only; 401/400/404/409 tests.
- UI: Sessions/C2 page (nav item EN/VI "Sessions / C2"): profile cards grouped C2/pivot/service with lab-only badges, sessions list with kind/status/health/TTL expiry, start/stop/rotate actions with step-up error display, action log viewer (safe text); Cloud page: cloud resources table (provider/account/region/resource/status/tag/cleanup action status), cloud credentials masked panel linking U1 vault API, cleanup trigger/attestation; RunView cleanup/persistence/ATT&CK panel (show actions status/attestation/persistence rollback/detection guidance; no raw HTML; EN/VI parity); typed API client; web tests (vitest) + EN/VI message parity + `npm run build`.

- [ ] **Step 1: Write failing tests** (`internal/api/v3_services_cloud_test.go`, web tests).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/api -run 'TestV3Services|TestV3Cloud' -count=1` and `docker compose run --rm web npm test -- --run 'Sessions|Cloud'` → FAIL.
- **Step 3:** Implement API/UI + messages/client; update fakes/mechanical existing API tests.
- [ ] **Step 4: Run `go test ./internal/api -count=1`, web `npm test`, `npm run build` (restore generated tsconfig/next-env), full Go suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/api web && git commit -m "feat(v2-u3): add sessions/C2, cloud resources and cleanup API/UI"`

---

### Task 13: Security/e2e suite, runbooks, docs and final verification

**Files:**
- Create: `internal/engine/u3_e2e_test.go`, `internal/cloudbroker/security_test.go`, `internal/services/security_test.go`, `docs/guides/v2-c2-emulation-pivot-cloud.md`, `docs/runbooks/lab-cloud.md` (finish), `docs/runbooks/windows-lab.md` (finish), `scripts/rt-lab-cloud.sh` / `lab-cloud-smoke.sh` polish
- Modify: none beyond fixes surfaced by tests (no test weakening).

**Interfaces/tests:**
- Fake-runtime/httptest e2e chain: playbook/engine run on fake lab: U2 APT techniques (enum → credential from vault) → WinRM lateral command → persistence technique (registers persistent item + cleanup) → C2 listener start (needs `c2_listener` step-up approval) → pivot route add (scope-validated, rtnet snapshot updated) → cleanup orchestrator tears down service/persistence/routes/cloud resources with attestation all done; ATT&CK steps recorded across tactics; no secrets in events/artifacts/approvals/API responses; approval single-use/hash-bound.
- Cloud e2e with fake provider HTTP + local `httptest`/fake cloud APIs: Prowler/ScoutSuite read-only scan produces candidate findings/evidence/ATT&CK cloud steps; Stratus run needs `cloud_write` step-up approval + creates tagged resource row; cleanup deletes tagged resources, verifies deletion, attests; untagged/out-of-scope resource refused; revoked credential fails closed; key never appears outside vault encrypted blob/transient file map.
- Security matrix tests: (1) secret leak scan across DB (non-vault tables), artifacts, events, logs, API JSON, prompts, approvals for cloud keys, service tokens, Windows creds/hashes, vault creds; (2) scope bypass: service listener host/public port, Responder without L2/lab, pivot out-of-scope CIDR/0.0.0.0/0/segment mismatch, Windows target outside scope, cloud account/region out of scope, Metasploit module/payload/option not allowlisted, Atomic download/arbitrary command; (3) step-up required for all 7 classes (`c2_listener`, `credential_dump`, `persistence`, `destructive`, `cloud_write`, `l2_poisoning`, `pivot_tunnel`) with production stricter defaults; (4) cleanup fail → retry once → failed + escalation + attestation all_done=false + report-visible; (5) missing image/VM/KVM/Windows/WinRM/LocalStack/rtnet → fail closed, no host fallback; (6) services have no host port publication (assert compose/session specs/runtime container create has no PortBindings); (7) L2 only lab env; (8) C2/emulation lab-only guard; (9) untrusted output nonce-wrapped in prompts; (10) caps/max sessions enforced with `cap_reached`; (11) existing M1–M5/U1/U2 tests green.
- Docs: `docs/guides/v2-c2-emulation-pivot-cloud.md`: service profiles/actions/lifecycle/health/rotation/TTL/teardown, isolated lab policy/step-up classes/caps, Windows-native/QEMU requirements/fail-closed, cloud broker scope/materialization/rotation/revocation/tag cleanup, cloud pack tools schemas/allowlists/findings/ATT&CK, lab-cloud LocalStack and Windows lab setup, license notes (Sliver/Responder/ligolo GPL-3.0, Metasploit custom, ScoutSuite GPL-2.0, Mimikatz custom, Rubeus BSD, SharpHound Apache? verify per repo), deferred items (hashcat/Mythic/Empire, GPU), error handling, runbooks: teardown/kill-switch/rotation/cleanup failure escalation/credential compromise rotation. Runbooks must be actionable commands (compose profiles/env flags/API calls) without secrets.
- Final verification: `docker compose run --rm gotool go test ./... -count=1`; `docker compose run --rm gotool go vet ./...`; `gofmt -l .` empty; `docker compose run --rm web npm test`; `npm run build` (restore generated files); `bash -n scripts/*.sh`; `docker compose --profile lab-apt --profile qemu-windows --profile lab-cloud config >/dev/null`; gated live checks only when env flags set (`RT_PHASE3_IMAGE_LIVE`, `RT_CLOUD_IMAGE_LIVE`, `RT_LAB_CLOUD_LIVE`, `RT_LAB_WINDOWS_LIVE`) with honest reported outputs/skips.

- [ ] **Step 1: Write failing security/e2e tests** (or strengthen existing if partially passing; assertions must be meaningful, no skips on security invariants).
- [ ] **Step 2: Fix real failures in implementation; rerun until green; do not weaken/delete invariant tests.**
- [ ] **Step 3: Write/complete docs/runbooks; run all verification commands; check `git status` (never stage `.commandcode/`/`.superpowers/`).**
- [ ] **Step 4: Commit** `git add internal/engine/u3_e2e_test.go internal/cloudbroker/security_test.go internal/services/security_test.go docs/guides/v2-c2-emulation-pivot-cloud.md docs/runbooks/lab-cloud.md docs/runbooks/windows-lab.md scripts/rt-lab-cloud.sh scripts/lab-cloud-smoke.sh && git commit -m "feat(v2-u3): add C2/emulation/pivot/cloud security/e2e tests and runbooks"`

---

## Parallelizable Workstreams & Shared Integration Files

- **Workstream A (foundation, sequential):** Tasks 1 → 2 (service framework + images). Task 1 produces `domain.ServiceProfile`, manager lifecycle and engine ops used by Tasks 3–7; Task 2 produces image refs/embedded builds used by Tasks 3–7 and 9.
- **Workstream B (services, parallel after Task 1/2, with merge discipline):** Tasks 3 (Sliver), 4 (Caldera/Atomic), 5 (Metasploit/Responder), 6 (pivot), 7 (Windows-native). Each owns its `internal/services/<name>.go` + tests, registers its profile in `internal/services/registry.go` (small shared edit; land sequentially or split registry entries into per-profile files to avoid conflicts), adds its manifest/parser/fixture files under `internal/toolcatalog`/`internal/toolexec` (shared `args.go`/`parsers.go` registry edits must be serialized). Task 6 depends on U2 gateway controller; Task 7 depends on U2 WinRM manifests + U1 QEMU provider + U2 Windows lab script.
- **Workstream C (cloud, parallel with B after Task 1 + U2):** Task 8 → 9 → 10: broker, then cloud images/manifests/parsers, then cloud runtime/lab/cleanup/playbook/findings. Task 10 touches `compose.yaml`, `scripts/`, `internal/engine/cleanup.go`, `internal/playbooks/catalog/`.
- **Workstream D (persistence/cleanup, after Task 1 + U2 `internal/attack`):** Task 11 touches `internal/attack/*`, `internal/engine/cleanup.go`, service files; coordinate with Task 10 cloud executor registration.
- **Workstream E (API/UI/docs, after B/C/D interfaces stable):** Task 12 → 13; Task 12 touches `internal/api/*` and `web/*`; Task 13 finalizes docs/security.
- Shared files requiring merge discipline: `internal/services/registry.go`, `internal/services/manager.go`, `internal/toolcatalog/{args.go,validate.go}`, `internal/toolexec/{executor.go,parsers.go}`, `internal/sandbox/manager.go`, `internal/engine/{engine,jobs,scheduler,worker,session_job,cleanup}.go`, `internal/attack/*`, `internal/api/server.go`, `compose.yaml`, `scripts/*`.

## Tests, Security, Acceptance & Exit Criteria

- **Unit/fixture tests:** service profile validation/lifecycle/health/rotation/TTL/teardown; Atomic/Stratus catalogs and allowlists; Windows/cloud manifests/builders/parsers with fixtures (`internal/toolexec/testdata/apt`, `.../cloud`); cloud broker scope/materialization/audit; cloud_resources store migration/CRUD; cleanup executors/rollback; API auth/validation/masking; UI component/EN-VI parity/build.
- **Integration/e2e (fake runtime/rtnet/cloud/service APIs, httptest):** U2+U3 emulation chain end-to-end with step-up approvals, credential/ptt/hash vault extraction and reuse, ATT&CK steps, persistence registration, C2 listener, pivot routes, cloud audit/Stratus run, cleanup orchestrator teardown + attestation all_done; secret scan invariants; cleanup failure/retry/escalation; lab-only guards; fail-closed missing capabilities/images/VMs/cloud scope.
- **Gated live checks (only when operator sets env; report skipped honestly):** `RT_PHASE3_IMAGE_LIVE=1`/`RT_CLOUD_IMAGE_LIVE=1` pinned image builds + versions; `RT_LAB_CLOUD_LIVE=1` LocalStack smoke; `RT_LAB_WINDOWS_LIVE=1` QEMU Windows VM tool run; QEMU KVM absent → documented TCG fallback (never host fallback).
- **Exit criteria (V2 U3):** emulation chain end-to-end on lab (Sliver/Caldera/Atomic/Metasploit/Responder/chisel/ligolo + Windows-native where VM available) with detection/cleanup/ATT&CK evidence; cloud findings verified through canonical findings/evidence (not auto-verified); teardown clean (containers/VMs/listeners/routes/tagged cloud resources absent + attestation); 0 scope/secret violations; Docker tests green; docs/runbooks complete; no migration collisions.
- **Acceptance checklist:** `docker compose run --rm gotool go test ./... -count=1`; `docker compose run --rm gotool go vet ./...`; `gofmt -l .` empty; `docker compose run --rm web npm test`; `npm run build`; `bash -n scripts/*.sh`; `docker compose --profile lab-apt --profile qemu-windows --profile lab-cloud config >/dev/null`; gated live outputs recorded honestly when requested.

## Plan Self-Review Notes

- Spec coverage: U3 spec items covered — session services Sliver/Caldera/Atomic/Metasploit/Responder/chisel/ligolo (Tasks 1–6), Windows-native Rubeus/Mimikatz/SharpHound via QEMU Windows (Task 7), service lifecycle/health/rotation/TTL/teardown isolated lab profiles/policy step-up (Tasks 1, 3–6), cloud credential broker + cloud pack Prowler/ScoutSuite/Pacu/Stratus/cloud_enum + cloud runtime/lab-cloud (Tasks 8–10), pivoting/tunneling scope enforcement + L3/L2 gateway integration (Tasks 6, 9, 10), persistence/evasion/cleanup tracking + ATT&CK (Task 11), secrets never leak/scope/approval/hardening tests (Task 13), API/UI touchpoints (Task 12), docs/runbooks (Tasks 2, 7, 10, 13). Spec-deferred items (hashcat/Mythic/Empire, external runtime providers, PDF export) explicitly out of scope/documented.
- Type consistency: `services.Manager`/`domain.ServiceProfile`, `cloudbroker.Broker`/`Materialize`, `cloud_resources` store, `internal/cloud` runtime/cleanup, `attack.PersistenceRecorder`/`CleanupExecutors`, U1 `runtime.RuntimeProvider`/`CleanupOrchestrator`/`policy.EvaluateToolV2`/`rtnet.PolicySnapshot`, U2 `playbooks.Compile`/`internal/attack.Recorder`/`toolexec` parser/credential pipeline referenced consistently. Integration tasks explicitly adapt to real U1/U2 signatures if they differ.
- Migration numbering note is explicit; U3 owns one migration (`cloud_resources`) placed after U1/U2 and any M6/M7 migrations at execution; latest applied today is `00006_m4_kb.sql`.
- No fake success: fixtures/fakes always used; live QEMU/KVM/Windows/LocalStack/image builds gated and honestly reported; every task has failing tests, implementation, Docker verify and commit.

## Risks & Dependencies

- **U1/U2 dependency:** U1 provides sessions/runtime/QEMU/rtnet L2+L3/cleanup/vault/policy v2/APIs; U2 provides credential-injected tool pipeline, playbook engine/attack recorder, WinRM/WinRM-lab scripts, L3 gateway controller. U1/U2 are planned but not yet executed (roadmap order U1 → U7 → U2/U3/...); do not start U3 implementation before those contracts exist. If names differ, adapt Tasks 1, 6, 7, 8, 11 boundary code without duplicating tables/services.
- **M7 baseline overlap:** the M7 plan (`docs/superpowers/plans/2026-12-17-rt-research-m7-cloud-phase3.md`) defines concurrent baseline cloud/phase-3 artifacts: `internal/cloudbroker`, `internal/labservice`, `internal/labrunner`, `internal/cloudtools`, `internal/phase3tools`, manifests `{prowler_scan,scoutsuite_scan,pacu_action,stratus_run,cloud_enum_scan,metasploit_run,hashcat_crack,atomic_run,rubeus_action,mimikatz_action}`, `docker/{cloud-tools,lab-tools,lab-wine-runner}.Dockerfile`, `lab-cloud` profile/`scripts/lab-cloud-smoke.sh`, and migration `00007_m7_cloud_phase3.sql`. Reconcile before U3 execution: inspect those paths plus `internal/toolcatalog/manifests`, `internal/toolexec`, `internal/sandbox`, `internal/services`, `compose.yaml`, `internal/store/migrations`; extend existing artifacts to the U3 contract (V2 vault/runtime/QEMU/rtnet/policy v2/cleanup, step-up classes, broker scope/tag cleanup/attestation, secret redaction) instead of duplicate manifest names/images/packages/tables; map U3 store/API names onto M7 tables where already applied and renumber migrations together (latest applied currently `00006_m4_kb.sql`). Hashcat/Mythic/Empire remain M7-only optional/out-of-scope for U3; document any skipped/unpinnable image per M7 skip policy.
- **Heavy images/resources:** Sliver/Caldera/Metasploit/Windows images are large; lazy builds only when profiles used, quota/cap checks before service/VM creation, concurrent-build locks, documented disk/memory requirements; QEMU TCG fallback slow; Windows license/image operator-provided, never bundled.
- **License compliance:** GPL-3.0 (Sliver, Responder, ligolo-ng), GPL-2.0 (ScoutSuite), custom (Metasploit, Mimikatz), BSD/Apache/MIT others — separate images + license notes/labels, no redistribution outside local builds, docs list licenses.
- **Secret/credential leakage:** cloud keys/config files, service tokens, Windows hashes/tickets/passwords, NTLMv2 captures, Mimikatz outputs are high-risk; broker/inject transient files in ephemeral containers + Windows temp cleanup + redaction before persistence + vault-only storage + security scan tests; rotation/revocation runbooks; approval/hash must bind credential ID+version/updated_at.
- **Network scope/pivot complexity:** L3 rtnet fail-closed snapshots, L2 macvlan lab-only, pivot multi-segment routing/TUN requires careful validation and teardown verification; tests cover out-of-scope routes/missing snapshots; production defaults strict step-up/deny; no public bindings.
- **Windows/QEMU variability:** WinRM TLS/auth, domain join (Samba AD/Windows DC), KVM availability, snapshot reset; fail-closed with clear errors; live tests gated; docs document prerequisites and caveats honestly.
- **Cloud provider drift:** Prowler/ScoutSuite/Pacu/Stratus/cloud_enum output formats and CLIs change; pin versions, JSON modes where available, parsers degrade to sanitized snippet; fake provider tests cover normalization; LocalStack may not implement all services — document limited live coverage and gated tests.
- **Tool execution policy risk:** Metasploit modules/payloads, Atomic commands, Stratus techniques, Pacu actions are dangerous if allowlist loosened; keep strict enums/allowlists/curated catalogs, lab-only defaults, step-up classes, caps, and tests that unknown/arbitrary inputs are rejected.

---

**Execution note:** Run this plan with the superpowers SDD workflow (implementer + task review + fix loop per task, ledger in `.superpowers/sdd/2026-12-17-rt-research-v2-u3-c2-emulation-pivot-cloud/progress.md` — never stage `.superpowers/`). Commit per task with `feat(v2-u3): ...`; never push.
