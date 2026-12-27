# Pwnix M12 — L4/L5 Autonomous APT Implementation Plan

- Date: 2026-12-25
- Status: **COMPLETE 15/15** — Tasks 1–15 DONE/merged on `main` (2026-12-27). Acceptance report: `docs/superpowers/reports/2026-12-25-pwnix-m12-l4-l5-acceptance.md`; operator guide/runbook: `docs/guides/autonomous-apt-l4-l5.md`, `docs/runbooks/autonomous-apt-l4-l5.md`. Live target/Tor/dind smoke env-gated truthful skips recorded in the acceptance report; all unit/E2E/focused/Docker gates recorded there.
- Spec: `docs/superpowers/specs/2026-12-25-pwnix-l4-l5-autonomous-apt-addendum.md`
- Direction report: `docs/superpowers/reports/2026-12-25-pwnix-l4-l5-autonomous-apt-operator-directive.md`
- Prerequisite: **M11 Tor-only egress completed** (or at minimum M11 fail-closed Tor-only egress guard + U6 re-certification) and current baseline tasks reconciled on `main`. Re-verify post-M11 HEAD contracts at Task 1; do not assume symbols from this planning snapshot.
- Recommended order: `... M9 → M10 → M11 → M12 (T1–T15) → OWASP Phase 2 → UI/UX Overhaul` (so final UI/UX covers M12 pages and OWASP validation includes M12 surfaces).
- Baseline at planning: 231/299 done, 68 remaining; combined 317/249/68. M12 adds 15 tasks tracked separately; if included: 332 total / 249 done / 83 remaining.

## Global constraints

- Docker-only: every Go/web/test/build command runs via `docker compose run --rm gotool|gotool-race|web ...` or docker-run fallback with persistent cache volumes (`rt-research-go-mod`, `rt-research-go-build`); serialize with `.superpowers/sdd/supervisor/docker_lock.sh`. Never host go/node/npm for final gates, never `-e GOCACHE=/tmp/go-build`.
- Task protocol: isolated worktree `/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>` from latest `origin/main`; TDD; targeted tests; full worktree gate; commit with plan message; fetch/rebase; merge `--no-ff main`; full main gate (`bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m`); update plan checkboxes/Status + `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS + roadmap; commit/push `origin/main` after every task; cleanup worktree/branch/volumes.
- Migrations: latest applied at planning `00030_v2_notifications_chains.sql`; next free `00031` unless advanced. Re-check `ls internal/store/migrations` at execution; never edit applied migrations; one allocator at a time; goose Up/Down + guard tests. Placeholder `000NN_m12_apt_l4l5.sql` renumbered at execution. Prefer reusing existing tables.
- Mandatory Tor-only Internet target egress: every C2/implant/exfil/research/telemetry Internet path goes through the shared Tor-only guard; direct dial/resolver/IPv6/system DNS forbidden; Tor failure → structured `tor_unavailable`, no direct fallback; real IP never persisted. Tests must prove direct dialers/resolvers are never called.
- IAP context tar: if any IAP closure file changes (`internal/agents, approval, artifacts, domain, evidence, gateway, iaplab, l3policy, platform, policy, providers, rtnet, scope, secrets, store, vault, verify`, `go.mod`, `go.sum`, `docker/lab-iap/*`), refresh `internal/sandbox/iapbuild/context.tar.gz` deterministically (sorted, GNU tar, uid/gid 0, mtime 0, gzip mtime 0, no `_test.go`) and run `go test ./internal/sandbox -run TestIAP -count=1`.
- Security test rule: never weaken existing approval/scope/redaction/egress/cleanup tests. M12 extends policy for explicit `autonomous_apt` profiles; non-M12 M9/M10/M11 behavior remains intact.
- Truthful skips only; live checks env-gated (`PWNIX_M12_LIVE=1`, assigned target only) and recorded with exact skip reason when unavailable.
- No ARTEX code/deps.
- Reuse/no duplicates: U1 approval/vault/sessions/cleanup, U3 services/emulation/WinRM, U5 research/OAST, V3 campaign/agent skills, V5 evidence, H1–H10 tool matrix/result protocol, A1–A8 autonomous impact/chaingraph, M9 assignedtarget/collection/impact/detection/attcoverage, M10 platform targets, M11 Tor guard — extend these, never duplicate registries/approval kinds/ATT&CK registry/Navigator builder/report engine.

## Task 1: Post-M11 contract re-verification + domain/policy/schema foundation

**Files:**
- Create: `internal/domain/aptl4l5.go` (+ tests), `internal/policy/policy_m12.go` (+ tests), `internal/store/migrations/000NN_m12_apt_l4l5.sql` (+ migration tests), `internal/store/m12.go` (+ tests), `internal/attcoverage/m12_names.go` (+ tests)
- Modify: `internal/policy/policy.go` (append M12 packs/classes/approval classes), `internal/domain/security.go` (`DefaultStepUpClasses()` additively or campaign auto-approval mapping), `internal/domain/engagement.go` (additive `AutonomousAPTProfileJSON` validation, no lab profile), `internal/attcoverage/capabilities.go` (new skip records only for genuinely unavailable atomics/images), `internal/toolcatalog/validate.go` if new pack/class allowlist requires it.

**Interfaces (final names verified at execution):**
- `type AutonomousAPTProfile struct { Goal string; AllowedActionClasses []string; TargetIDs []string; Budgets CampaignBudget; Destructive bool; TwoKeyRequired bool; ExfilDestinationIDs []string; RetentionHours int; ReportConfig ReportConfig; KillSwitch bool }` with strict Validate/JSON decode bounded.
- `CampaignBudget { MaxDurationSeconds, MaxActions, MaxTokens, MaxBytes, MaxHosts int64 }` with fail-closed clamps.
- Policy constants: `PackAutonomousAPT`, classes `persistence`, `stealth_evasion`, `real_exfiltration`, `implant_c2`, `autonomous_campaign`, `exploit_research`, and matching approval classes; risk mapping; auto-approval rule evaluation against profile.
- Migration placeholder tables (only if reuse insufficient): `apt_implants`, `apt_implant_sessions`, `apt_persistence_records`, `apt_exfil_jobs`, `apt_exfil_chunks`, `apt_stealth_actions`, `apt_campaigns`, `apt_campaign_steps`, `apt_vuln_runs`, `apt_exploit_candidates`, `apt_exploit_attempts`, `apt_telemetry_sources`; FK to engagement/run/target/artifact/approval where applicable; CHECK constraints for enums/hex/bounds.

**Tests:** strict decode/validation, policy pack/class/approval mapping, profile validation (empty goal, unknown class, out-of-range budgets, bad target IDs, destructive/two-key semantics), migration Up/Down/CHECK/FK, no duplicate approval kind/table, no lab profile added, IAP sync if closure changed.

**Verify:** `docker compose run --rm gotool go test ./internal/domain ./internal/policy ./internal/store ./internal/attcoverage -count=1`; plan Step 2 records exact post-M11 symbols/signatures in ledger (never staged).

**Commit:** `feat(m12): add L4/L5 autonomous APT domain, policy and schema foundation`

**Task 1 result (2026-12-27):** DONE — `internal/domain/aptl4l5.go`, `internal/policy/policy_m12.go`, `internal/store/migrations/00033_m12_apt_l4l5.sql`, `internal/store/m12.go`, `internal/attcoverage/m12_names.go` + tests; `internal/store/retention.go` artifact/non-artifact JSON registry and `internal/attcoverage/contract_test.go` migration count updated; IAP context refreshed.

---

## Task 2: Persistent implant agent core and secure protocol

**Files:**
- Create: `internal/implant/{agent,protocol,crypto,config,reconnect,enroll}.go` + tests, `docker/implant-builder.Dockerfile`, `docker/implant/agent.go`, `internal/sandbox/implantbuilder.go` (+ tests), `internal/hardening/pins*.go` additive image pin.
- Extend: `internal/artifacts` / `internal/vault` integration for sealed config/keys.

**Scope:**
- Cross-platform Go agent binaries (linux/amd64, linux/arm64, windows/amd64, darwin/amd64, darwin/arm64) built deterministically from pinned builder image; SHA-256 recorded; no secrets embedded.
- Protocol: enrollment token, X25519 key exchange/ephemeral session keys, AEAD (AES-256-GCM or ChaCha20-Poly1305), per-message sequence/replay window, heartbeat, command/result envelopes bounded & strict JSON, chunked file transfer, session resume after reconnect.
- Connection: configured C2 endpoint/journal only; no direct Internet path from agent; reconnect with exponential backoff + jitter; fallback endpoint list; operator uninstall command.
- Tests use in-process fake listeners/agents; assert no plaintext secret/config in logs/artifacts; protocol fuzz/replay/oversize/malformed rejection.

**Verify:** `go test ./internal/implant ./internal/sandbox -count=1`; build pinned image in Docker; `gofmt`/vet.

**Commit:** `feat(m12): add persistent implant agent core and secure protocol`

**Task 2 result (2026-12-27):** DONE — `internal/implant/{crypto,config,enroll,protocol,reconnect,agent}.go` + tests (X25519/AES-256-GCM envelope protocol, replay window, strict bounded JSON, enrollment token single-use, chunk SHA-256 transfer, exponential backoff+jitter fallback, sealed config, in-process fake transport end-to-end); pinned `docker/implant-builder.Dockerfile` + `docker/implant/agent.go` + `internal/sandbox/implantbuilder.go` (multi-platform deterministic build, SHA256SUMS, lazy registry, embedded context tar); `internal/hardening/pins.go` canonical image pin + embedded Dockerfile sync.

---

## Task 3: Tor-only C2 relay, listener and session registry

**Files:**
- Create: `internal/c2relay/{relay,listener,sessions,dispatch,fallback}.go` + tests, `internal/c2relaytor/...` or reuse `internal/tor` client/control, `docker/c2relay.Dockerfile` if needed, API handlers later in Task 13.
- Modify: `internal/sandbox` / `internal/rtguard` wiring additive for Onion Service or operator-assigned relay; reuse M11 `internal/egresspolicy`; agent registry tables from Task 1.

**Scope:**
- Tor-only listener/relay: Onion Service (preferred) or operator-assigned relay endpoint; all routing through shared Tor egress guard; fail closed `tor_unavailable` if Tor unavailable; no direct listener fallback.
- Session registry: implant enrollment, authentication, session metadata, reconnect detection, command queue/dispatch, result/artifact ingestion, liveness; operator/AI can address sessions by ID only.
- Fallback transports: HTTPS-over-Tor, DNS-over-Tor, SMB (assigned target) — each routed through Tor guard where Internet-facing; sentinel tests prove direct dialer/resolver never called.
- Tests: fake Tor transport/server (no real network), tor_unavailable fail closed, replay/auth failures, duplicate session handling, bounded queues, disconnect/reconnect.

**Verify:** targeted tests + existing M11 Tor sentinel tests + full gate at task level.

**Commit:** `feat(m12): add Tor-only C2 relay and implant session registry`

**Task 3 result (2026-12-27):** DONE — `internal/c2relay/{relay,listener,sessions,dispatch,fallback}.go` + tests: Tor-only EgressGate fail-closed `tor_unavailable`, onion-service/assigned-relay config validation, enrollment/session registry with duplicate/session/queue/chunk bounds, authenticated replay-protected heartbeat/resume/result/chunk/command dispatch, liveness/disconnect/reconnect/close key zeroing, HTTPS/DNS-over-Tor + assigned-SMB fallback router with direct-dial/resolver sentinel and source scan; `implant.DecodeResume` exported.

---

## Task 4: Persistent backdoor modules with reconnect and self-heal

**Files:**
- Create: `internal/persistence/{persistence,linux,windows,darwin,registry,selfheal}.go` + tests.
- Extend: `internal/attack` persistence/cleanup recording, `internal/store/m12.go`, agent command handlers (install/verify/remove/self-heal).

**Scope:**
- Linux: systemd user/system unit, cron `@reboot`/user crontab, init scripts fallback; Windows: scheduled task, Windows service, WMI event subscription, registry Run/Service; macOS: launchd LaunchAgent/Daemon.
- Install/verify/remove idempotent; persistent across reboot; automatic reinstall on tamper/removal if self-heal enabled; optional TTL/cleanup action; durable record + event; no plaintext secret in persistence definition (fetch config from encrypted location or sealed file with restricted permissions).
- Tests via fake target/executors with fixed command allowlists (no real host commands in unit tests); assert install/remove/verify commands, no host execution, cleanup record, restart simulation/reconnect.

**Verify:** `go test ./internal/persistence ./internal/implant ./internal/attack -count=1`.

**Commit:** `feat(m12): add cross-platform persistent backdoor modules with self-heal`

**Task 4 result (2026-12-27):** DONE — `internal/persistence/{persistence,registry,linux,windows,darwin,selfheal}.go` + tests: fixed-allowlist plans for 12 methods (systemd user/system, cron user/system, init script, Windows scheduled task/service/WMI/registry Run/service, launchd agent/daemon), sealed config path only, strict spec decode/no secret fields, fake Target Executor with no host exec/source scan, durable `apt_persistence_records` + metadata-only events, idempotent install/verify/remove, attack `RecordM12Persistence` cleanup-action integration, self-heal reinstall after reboot/tamper and TTL cleanup; `internal/store/m12.go` persistence record CRUD; IAP context refreshed.

---

## Task 5: Real data collection, exfil staging, encryption and chunk manifests

**Files:**
- Create: `internal/exfil/{real,encrypt,chunk,manifest,keys}.go` + tests; `internal/exfilreal/...` if a separate leaf avoids cycles; extend `internal/collection` session-collect allowlist/approval path to operator-selected real paths for M12; `internal/vault` key/custody helpers additive.

**Scope:**
- Collect real files/data from assigned target/session (operator-selected paths or allowlisted campaign paths); support directories with caps and file-type filters; preserve metadata/hashes; no free-form host.
- Encrypt every staged data blob with AEAD using per-job key sealed in vault/secrets; compressed chunks; chunk manifest `{path, offset, length, sha256, encrypted_sha256, key_id}`; resumable job state; SHA-256 verification; expiration/retention; operator-only decrypt path; audit events (metadata only; no plaintext bytes in logs/events).
- Keep M9 canary staging intact for detection validation; M12 tools require profile authorization.
- Tests: real temp file collection fixture, encrypt/decrypt round-trip, tamper/mismatch reject, chunking/resume, caps/oversize, ciphertext-at-rest check, key never in events/logs/artifacts plaintext, audit.

**Verify:** `go test ./internal/exfil ./internal/collection ./internal/vault -count=1`.

**Commit:** `feat(m12): add real data collection, encrypted staging and chunk manifests`

**Task 5 result (2026-12-27):** DONE — `internal/exfil/{keys,encrypt,chunk,real,manifest,job}.go` + tests: operator-selected temp-dir collection with caps/extensions/symlink rejection, compressed AES-256-GCM per-job blobs, vault sealed per-job key envelope (`internal/vault/exfilkeys.go`), encrypted chunking + resumable chunk validation, chunk manifest with exact `{path, offset, length, sha256, encrypted_sha256, key_id}` fields, resumable job staging (`Stage`/`ResumeStage`), operator-only decrypt path, metadata-only audit events, tamper/hash rejects, expiration/retention purge; collection M12 real-path policy/approval payload (`internal/collection/m12_real.go`) preserving M9 canary path; store exfil job/chunk progress methods; IAP context refreshed.

---

## Task 6: Stealth exfiltration transports and pacing profiles

**Files:**
- Create: `internal/exfil/{transport_http,transport_dns,transport_smb,transport_c2,stealth}.go` + tests; manifests/parsers for real exfil sender if a wrapper image is used; `internal/toolcatalog/manifests/exfil_real_send.json` (+ args builder, parser) if containerized; pinned image if needed.
- Extend: `internal/toolexec` parser registry/staging; `internal/exfittools` if shared; rtguard/rtnet allowlist for assigned destinations only (Tor-only if Internet-facing).

**Scope:**
- Real exfil transfers over HTTP/HTTPS (HTTP/2 + uTLS-like profile via pinned wrapper; no plaintext), DNS (base32 labels sized/encoded), SMB share (assigned target with `credential_ref`), C2 relay/implant channel; chunked, encrypted, resumable.
- Stealth profile knobs (bounded): per-chunk delay, jitter min/max, chunk size min/max, padding bytes, ordered/randomized chunk order, concurrency (default 1), cover-traffic/decoy request option, connection reuse, backoff/retry; overall job budget and bytes cap.
- Destination IDs resolved from operator profile; never free-form URL/host; approval via campaign profile/auto-approval; cleanup/retention per config.
- Parser strict JSON metrics `{channel, destination_id, bytes_sent, chunks, status, marker?}` (no secret); failure/timeout preserves resumability; Tor-only egress sentinel tests; fake listeners tests.
- Tests: fake HTTP/HTTPS/DNS/SMB/C2 listeners; verify decrypt+reassemble from capture; pacing/jitter bounds; cap enforcement; wrong destination/mismatch reject; no direct dialer; header/TLS profile config; no secret in logs/argv.

**Verify:** `go test ./internal/exfil ./internal/exfittools ./internal/toolexec -count=1`; `go build ./...`.

**Commit:** `feat(m12): add stealth real-data exfiltration transports and pacing profiles`

**Task 6 result (2026-12-27):** DONE — `internal/exfil/{stealth,transport_http,transport_dns,transport_smb,transport_c2}.go` + tests: operator DestinationProfile ID-only resolution with https .onion/assigned-SMB/c2 validation, StealthProfile bounded pacing/jitter/padding/order(ordered|randomized)/concurrency/cover-traffic/reuse/backoff/caps, Tor-only EgressGuard fail-closed on every transport, HTTP header/TLS profile request spec, DNS base32 label encoding/decoding, SMB assigned-host credential_ref, C2 session packet, Strict TransferFrame + RealTransferMetrics parser; retry/backoff partial-completion resume and capture decrypt/reassemble tests; no direct network/exec source scan.

---

## Task 7: Defense evasion / stealth action pack

**Files:**
- Create: `internal/stealth/{actions,service,restore}.go` + tests, `internal/stealthtools/{specs,executor}.go` + tests; extend `internal/emulation.Catalog` atomics if required (fixed allowlist only); possible pinned tools image for Windows atomics; manifest for any containerized action.

**Scope:**
- Fixed allowlisted actions: `amsi_patch`, `etw_patch`, `process_inject`, `log_tamper`, `log_clear`, `hook_evasion`, `in_memory_exec`, `obfuscate_loader` (final list verified/atomic-backed at execution); no arbitrary process kill/host command.
- Runs through assigned target WinRM/session/implant; step-up/auto-approval per campaign profile; restore/cleanup optional or required by profile; attestation/evidence; redaction.
- Tests: fake target/executor; action mapping to catalog; unsupported action fail closed; approval/profile enforcement; restore/cleanup attempt; no real host command in tests; parsers bounded.

**Verify:** `go test ./internal/stealth ./internal/stealthtools ./internal/emulation -count=1`.

**Commit:** `feat(m12): add defense evasion and in-memory execution action pack`

**Task 7 result (2026-12-27):** DONE — `internal/stealth/{actions,restore,service}.go` + tests: fixed 8-action catalog (`amsi_patch`,`etw_patch`,`process_inject`,`log_tamper`,`log_clear`,`hook_evasion`,`in_memory_exec`,`obfuscate_loader`) mapped to verified ATT&CK techniques, platform restrictions, fixed restore plans, campaign profile action allowlist/auto-approval/step-up approval, optional/required restore with fail-closed errors, redacted attestation artifact/events and durable `apt_stealth_actions` row; `internal/stealthtools/{m12_specs,m12_executor}.go` + tests additive to M9 defense_impairment: strict `stealth_action` args/schema/policy meta/approval builder, strict bounded metrics parser, profile-resolver executor with no engine import cycle; no-host-exec source scan.

---

## Task 8: Autonomous campaign engine (goal loop, auto-approval, resume, kill switch)

**Files:**
- Create: `internal/autocampaign/{profile,engine,planner,state,resume,killswitch,budget}.go` + tests; `internal/engine/autocampaign_job.go` + tests.
- Modify: `internal/campaign`/`internal/chaingraph` additive hooks; `internal/policy` auto-approval evaluation; `internal/approval` only if profile-consumption contract needs no new table (reuse existing approval/decision eval); `internal/queue`/worker job wiring.

**Scope:**
- Durable campaign run from an operator-confirmed `AutonomousAPTProfile`: state machine over chaingraph (goal → plan → act → verify → update → replan); planner consumes H1–H10 tool matrix/registry; executor dispatches approved-within-profile actions; verifier gates findings/impact; memory/progress persisted; crash/restart resume; no-progress detection.
- Auto-approval: actions within profile allowed action classes + scope + budgets proceed without per-action human; outside profile/scope fail closed with explicit event; optional two-key mode for destructive remainder; operator kill switch/pause/resume/stop endpoints; budgets enforced across steps/time/tokens/bytes/hosts.
- Trigger report on stop/completion; record events per step/outcome/evidence.
- Tests: fake agents/tools; multi-step chain converges; profile exclusion denies; budget exhaustion stops; resume after simulated crash; kill switch stops promptly; no-progress stall; audit chain; no secret leakage; concurrency claim serialization.

**Verify:** `go test ./internal/autocampaign ./internal/campaign ./internal/engine -count=1`.

**Commit:** `feat(m12): add autonomous APT campaign engine with profile auto-approval and kill switch`

**Task 8 result (2026-12-27):** DONE — `internal/autocampaign/{profile,budget,planner,state,resume,killswitch,engine}.go` + tests: operator-confirmed profile validation, persistent `apt_campaigns`/`apt_campaign_steps` state machine (goal→plan→act→verify→update/replan), H1–H10 candidate source/planner boundary, policy `AutonomousAPTAutoApproval` per-class/target checks and destructive two-key approver, budgets across actions/time/tokens/bytes/hosts with fail-closed stop, durable per-campaign optimistic concurrency claims + crash/cancel resume without re-running completed steps or double-charging budget, kill switch/pause/resume, no-progress stall detection, report triggers, redacted metadata events, audit chain; `internal/engine/autocampaign_job.go` + tests: strict bounded `apt_autocampaign` queue payload (start/run/resume/pause/stop), queue enqueue/dispatch wiring via `Config.AutoCampaign`, real-engine start integration; additive `internal/chaingraph.VerifiedProgressHash` and `internal/campaign` profile allow hooks; focused `go test ./internal/autocampaign ./internal/campaign ./internal/chaingraph ./internal/engine -count=1` RC=0.

---

## Task 9: L4/L5 agent roles, skills, planner/worker inventory and tool registration

**Files:**
- Create: `internal/agents/skills/{apt_operator,exploit_researcher,autonomous_supervisor}.md` (+ tests), compat skill entries; update `internal/agents/{planner,worker,supervisor,assistant}.go` role/skill wiring; `internal/engine/{internal_tools_init,internal_tools_m12,worker}.go`; `internal/toolcatalog` new manifests/args builders.
- Update: embedded planner skill references, H1–H10 tool matrix, `/api/v1/tools` metadata, M8 planner inventory availability tests; add new tools from Tasks 2–8 to registry with strict schemas, roles, PolicyMeta (pack/class/risk/network/approval), sanitize/execute.

**Scope:**
- Register M12 internal tools/manifests; role allowlists; tools fail closed when engagement not in `autonomous_apt` profile; planner can discover via filtered catalog; supervisor/assistant can propose/operate per existing safety model (autonomous campaign engine executes per profile; assistant remains read/proposal for direct mutations unless operator opens campaign controls).
- Skills describe L4/L5 workflow (persistence, real exfil, stealth, autonomous loop, exploit research) and required evidence/cleanup/report; no stale tool references.
- Tests: tool matrix coverage/spec tests; roles allow/deny; profile enforcement; planner skill has no stale names; schema strictness.

**Verify:** `go test ./internal/agents ./internal/engine ./internal/toolcatalog ./internal/toolexec -count=1`.

**Commit:** `feat(m12): register L4/L5 tools, agent roles and planner inventory`

**Task 9 result (2026-12-27):** DONE — L4/L5 roles & skills: `internal/agents/skills/{apt_operator,exploit_researcher,autonomous_supervisor}.md` embedded/validated, `agents.RoleAPTOperator`/`RoleExploitResearcher` added to worker roles + `domain.ValidWorkerRole` + planner schema/skill enum, `RoleAutonomousSupervisor` skill role, role allowlists updated across tool matrix/available-tools/specialist role gate; M12 tool registration: `stealth_action` registered as gated `autonomous_apt`/`stealth_evasion` internal tool with strict schema/policy metadata/sanitize/approval kind and fail-closed M12 service/profile-resolver executor, roles include `apt_operator`/`exploit_researcher`; `policy.ValidPack` + toolcatalog M12 pack/class/role validation (`policy.ValidateM12ToolManifest`) and tests; focused `go test ./internal/agents ./internal/engine ./internal/toolcatalog ./internal/toolexec -count=1` RC=0.

---

## Task 10: L5 autonomous vulnerability research orchestrator

**Files:**
- Create: `internal/vulnresearch/{service,plan,harness,loop,state}.go` + tests; engine job wiring.
- Reuse: `internal/research` U5 index/build/fuzz/crash/minimize/variant/differential/PoC verify/OAST; no duplicate U5 contracts; extend only where verified absent.

**Scope:**
- Given authorized target/source asset and goal, loop: ingest/index → identify attack surface/sinks → synthesize harness (go_fuzz/libfuzzer/aflpp/jazzer/atheris) → run bounded fuzz campaigns in dind/QEMU → triage/dedup/minimize crashes → root-cause/exploitability classification → variant/differential/patch-diff hypotheses → hand candidate to Task 11; persist state, budgets, artifacts, events, evidence; resume/replan.
- All source/artifact untrusted handling, redaction, bounded sizes, pinned images, network-none or Tor-only as applicable.
- Tests: seeded fixture source with known bug → harness + crash found/deduped/classified deterministically (fixtures/fake sandbox); budget/timeout/cancel; no fake crash; no host exec; resume; attestation/events.

**Verify:** `go test ./internal/vulnresearch ./internal/research -count=1`.

**Commit:** `feat(m12): add L5 autonomous vulnerability research orchestrator`

**Task 10 result (2026-12-27):** DONE — `internal/vulnresearch/{state,plan,harness,loop,service}.go` + tests + `testdata/vuln.c`: durable `apt_vuln_runs` state artifact resume, bounded/redacted source snapshot validation, deterministic sink analysis, engine/language-paired harness synthesis for go_fuzz/libfuzzer/aflpp/jazzer/atheris with forbidden-capability validation, isolated Sandbox boundary for bounded fuzz + minimize, crash dedup by normalized stack/fault hash, non-reproducing/invalid crash rejection (no fake crashes), deterministic root-cause/CWE/exploitability classification, variant/differential/patch-diff hypotheses, hardened candidate handoff rows/artifacts, budget/timeout/cancel/resume tests, metadata-only event chain and no-host-exec/network source scan; `internal/engine/vulnresearch_job.go` + tests: strict bounded `apt_vulnresearch` queue payload (start/run/resume/stop/status), `Config.VulnResearch` wiring and real-service start integration; store `apt_vuln_runs`/candidate CRUD additively; focused `go test ./internal/vulnresearch ./internal/research -count=1` RC=0.

---

## Task 11: L5 exploit/PoC synthesis and verification

**Files:**
- Create: `internal/exploitgen/{generate,verify,mitigations,templates,reliability}.go` + tests; sandbox/replica image hooks; engine job.

**Scope:**
- Crash/primitive → PoC/exploit candidate generation (template + environment checks: ASLR/NX/PIE/CET/CFG; format-string/heap/stack/ROP strategies where applicable; bounded by target platform/arch); verify in sandbox/replica; reliability measurement over bounded attempts; record artifacts/commands/hashes; fallback/journal to operator review queue when synthesis/verification fails; no invented success.
- Tests: seeded vulnerable fixture (or synthetic crash primitive) → generated PoC/exploit verifies in local sandbox and records evidence; mitigation detection; failure/negative cases; no host execution; bounded attempts.

**Verify:** `go test ./internal/exploitgen ./internal/vulnresearch ./internal/research -count=1`.

**Commit:** `feat(m12): add L5 exploit and PoC generation with verification`

**Task 11 result (2026-12-27):** DONE — `internal/exploitgen/{mitigations,reliability,templates,generate,verify}.go` + tests + seeded `testdata/vuln.c`: deterministic mitigation detection/strategy adaptation (ASLR/NX/PIE/CET/CFG/canary, stack→ROP under NX, hardened review gate), fixed no-shell templates/commands for format-string/heap/stack/ROP/UAF/other crash primitives bounded by platform/arch/payload size, generated payload/spec artifacts and `apt_exploit_candidates` row, bounded max-attempt sandbox verification with attempt rows/artifacts, reliability measurement (verified/partial/failed), metadata-only events, redaction, operator review-queue journal/artifacts/events for failed/partial/hardened cases, fail-closed bounds/no-host-exec source scan; `internal/engine/exploitgen_job.go` + tests: strict bounded `apt_exploitgen` queue payload and `Config.ExploitGen` wiring; focused `go test ./internal/exploitgen ./internal/vulnresearch ./internal/research -count=1` RC=0.

---

## Task 12: Custom payload/stager builder and in-memory execution

**Files:**
- Create: `internal/payload/{builder,profiles,encoders,stager}.go` + tests; `docker/payload-builder.Dockerfile`; pinned build output hashes; integrate with `internal/implant`, `internal/stealth`.
- Extend: `internal/sandbox` pinned image registry; `internal/journal`/evidence.

**Scope:**
- Payload/stager profiles: implant variant builds, encoders/obfuscation profiles, in-memory loader/stager with configurable C2 endpoints via sealed configs; no hardcoded secrets; reproducible build with hash; operator-profile selection; only built in pinned builder container.
- Tests: build fixture/profile deterministically; hashes stable; config sealed/redacted; stager handshake against fake C2; profile validation/caps; no plaintext credentials in output/artifacts/logs.

**Verify:** `go test ./internal/payload ./internal/implant -count=1`; build in Docker.

**Commit:** `feat(m12): add custom payload and stager builder with in-memory execution profiles`

**Task 12 result (2026-12-27):** DONE — `internal/payload/{profiles,encoders,builder,stager}.go` (+store_service.go) + tests: bounded profile/variety/platform/arch/encoder/obfuscation validation (loader profiles limited to stealth-compatible `in_memory_exec`/`obfuscate_loader`), deterministic encoders (none/base64/hex/xor_rolling) and obfuscation profiles, sealed implant config via `implant.SealConfig`/`OpenConfig`, deterministic output header/parse/hash + stable builds, artifact-backed metadata-only storage/events, stager handshake via implant `Agent.Enroll` against fake Tor-only C2 enrollment server (single-use runtime token never embedded/logged), redaction/no-host-exec scan; `docker/payload/main.go` + pinned `docker/payload-builder.Dockerfile` (5 target platforms, deterministic flags, uid 65532), `internal/sandbox/payloadbuilder.go` pinned image registry + embedded build context + sync test, hardening pins/index updates; host Docker build `pwnix-payload-builder:local` RC=0 (image sha256:0c33198a6750be8fbc60fce9c5dff472f36336eb5f27f12448a3bf608115986c; per-target SHA256SUMS recorded in build log); focused `go test ./internal/payload ./internal/implant ./internal/sandbox ./internal/hardening -count=1` RC=0.

---

## Task 13: API, UI, notifications, report and telemetry integration

**Files:**
- Create: `internal/api/{m12_implants,m12_exfil,m12_campaign}.go` + tests; `web/app/[locale]/implants/page.tsx`, `web/app/[locale]/autonomous-apt/page.tsx`, `web/components/{ImplantClient,AutonomousAPTClient}.tsx`, `web/tests/*`, `web/messages/{en,vi}.json`; `internal/notify` additive events; report extensions (`internal/report/m12.go`) for exfil manifest/persistence inventory/exploit research/autonomous campaign sections; `internal/telemetrybridge/{telemetry}.go` + tests.
- Modify: `internal/api/server.go` routes; `internal/report` additive `BuildDocument` sections (reuse U4 engine/Navigator); `internal/attcoverage` matrix/docs.

**Scope:**
- APIs (authenticated, strict JSON, bounded): start/pause/resume/stop campaign, view status/steps, implants/sessions/persistence, exfil jobs/chunks/decrypt authorization, stealth actions, vulnresearch/exploit candidates, kill switch, telemetry sources; no raw secret exposure.
- UI: dashboards for L4/L5 state, campaign graph/timeline, implant/session list, exfil job progress, kill switch, reports; EN/VI parity; safe markdown; static export.
- Report: exfil manifest (hashes/metadata, raw data link gated), persistence inventory, stealth actions, exploit research results, campaign summary + ATT&CK Navigator layer via existing report builder.
- Telemetry bridge: optional operator-configured target logs/SIEM/EDR export (file/local or Tor-only endpoint) normalized into M9 detection format for stealth/detection scoring; fail closed if unavailable.
- Tests: handler auth/strict/bounds, UI tests (node:test) + build, report sections, integration with events/artifacts.

**Verify:** Go targeted tests; Docker web test + build; restore web configs/cleanup generated files.

**Commit:** `feat(m12): add L4/L5 APIs, UI, reports and telemetry bridge`

**Task 13 result (2026-12-27):** DONE — API `internal/api/m12.go` + route wiring/tests: authenticated strict/bounded M12 campaign start/list/status/pause/resume/stop/kill, implants/sessions (session key hash omitted), persistence, exfil jobs/chunks/operator-confirmed decrypt, stealth actions, vuln research/exploit candidate enqueue/status, telemetry source create/toggle/collect; operator-only matrix + U6 security route matrix updated; telemetry bridge `internal/telemetrybridge/telemetry.go` + tests (file/local and Tor-only `.onion` endpoint with egress guard fail-closed, M9 detection JSONL normalize + redaction, bounds/no direct network); report additive `internal/report/m12.go` + BuildDocument option/section (campaign/exfil manifest metadata gated raw/exfil chunk hashes/persistence/stealth/exploit research/ATT&CK techniques + Navigator layer); notify M12 event kinds/titles; web pages/clients `implants` + `autonomous-apt` with EN/VI messages, API path helpers/types and node test; Docker web `npm test` 402 pass/0 fail and `npm run build` RC=0 (web configs restored); Go focused `go test ./internal/api ./internal/report ./internal/telemetrybridge ./internal/notify -count=1` RC=0.

---

## Task 14: Live/assigned-target E2E, stealth/detection validation, soak and security regression

**Files:**
- Create: `internal/engine/m12_e2e_test.go`, `internal/implant/e2e_m12_test.go`, `internal/autocampaign/e2e_m12_test.go`, `scripts/m12-live-smoke.sh`, fixtures under `internal/.../testdata/`.
- Extend: `scripts/race-tests.sh`, `scripts/ci-docker.sh` if needed.

**Scope:**
- Env-gated live smoke (`PWNIX_M12_LIVE=1`, assigned target only): implant install/reconnect across target/container restart, C2 relay over Tor, real exfil encrypted/chunked with manifest verification, stealth profile metrics, persistence install/remove/verify, autonomous campaign end-to-end, seeded zero-day fixture → exploit verified, report generation, kill switch; explicit truthful SKIP when env/target absent.
- Detection/stealth validation: Sigma/telemetry scoring; verify no real IP leak; Tor kill/failure fail-closed; scope/out-of-profile denial; no secrets/plaintext in logs/DB/artifacts; cleanup/purge; soak/resume/crash recovery (bounded).
- Full gates: Go suite, race scope, web tests/build (if UI), shellcheck/bash -n.

**Verify:** targeted + full gate; run smoke if assigned target configured otherwise record skip.

**Commit:** `test(m12): add L4/L5 e2e, live smoke, soak and security regression`

**Task 14 result (2026-12-27):** DONE — `internal/implant/e2e_m12_test.go` full in-process implant lifecycle (enroll/heartbeat/command/chunk/resume/uninstall/restart, secret/plaintext log checks), `internal/autocampaign/e2e_m12_test.go` multi-step profile auto-approval + destructive two-key + verification + report + audit chain, `internal/engine/m12_e2e_test.go` M12 store/report-section/telemetry/kill-switch integration; env-gated `TestM12LiveSmoke*` hooks explicit truthful SKIP when `PWNIX_M12_LIVE!=1`; `scripts/m12-live-smoke.sh` syntax + explicit SKIP when live env absent (requires target/session/profile and Docker when enabled); `scripts/race-tests.sh` default focused package set extended with M12 packages; focused tests RC=0; bash -n + live smoke SKIP output recorded.

---

## Task 15: Docs, guides, acceptance report and final reconciliation

**Files:**
- Create: `docs/guides/autonomous-apt-l4-l5.md`, applicable runbooks (`docs/runbooks/...`); acceptance report `docs/superpowers/reports/2026-12-25-pwnix-m12-l4-l5-acceptance.md` (or execution-date filename).
- Modify: `docs/superpowers/plans/2026-12-25-pwnix-l4-l5-autonomous-apt.md` checkboxes/Status, `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` §20 counts/status, `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS (baseline/combined/M12 counts, next tasks, blocked), related cross-links (M9/M11 docs non-goal supersession note for M12 mode only), docs contract tests.

**Scope:**
- Full operator guide/runbook for L4/L5 (profiles, authorization, kill switch, keys/decrypt custody, cleanup, troubleshooting, limitations), acceptance evidence with exact commands/results/skips, final main gate, cleanup worktrees/volumes, push `origin/main`.

**Commit:** `docs(m12): complete L4/L5 acceptance, docs and roadmap updates`

**Task 15 result (2026-12-27):** DONE — operator guide `docs/guides/autonomous-apt-l4-l5.md`, runbook `docs/runbooks/autonomous-apt-l4-l5.md`, acceptance report `docs/superpowers/reports/2026-12-25-pwnix-m12-l4-l5-acceptance.md`; M9/M11 guide cross-links/supersession notes for M12 mode only; master roadmap §20 M12 status/counts and COMPLETION-GOAL status updated; plan status COMPLETE 15/15; final clean-worktree Go and ci/race/web gate evidence recorded in acceptance report (truthful skips for live target/Tor/dind).

---

## M12 completion definition

- All T1–T15 merged on `main`, each with real gate evidence and independent review; full main gate RC=0.
- L4 and L5 capabilities operational against an operator-authorized assigned target; all live checks env-gated and honestly reported.
- No regression in baseline security/redaction/scope/egress/cleanup tests; Tor-only egress enforced; no fake success/claim without evidence.
- Baseline counts updated separately (M12 15/15 done when completed); no unapproved migration left untracked.
