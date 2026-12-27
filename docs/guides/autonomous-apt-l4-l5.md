# Pwnix M12 — L4/L5 Autonomous APT Operator Guide

## Purpose and scope
M12 adds an explicit, operator-confirmed **L4/L5 autonomous APT mode** that extends the existing M9 assigned-target, M11 Tor-only egress, V3 campaign, U5 research and V5 evidence/approval foundations. It is never a lab profile and never a default behavior: every L4/L5 capability requires an active engagement and an operator-confirmed `autonomous_apt` profile with explicit action classes, targets, budgets, retention, report config and `kill_switch: true`.

The non-goals in the M9 guide (`docs/guides/attack-coverage.md`) and M11 guide (`docs/guides/anonymized-egress.md`) remain in force for all non-M12 modes. The M12 mode supersedes them only for capabilities explicitly authorized in a validated `AutonomousAPTProfile` under the same assigned-target, scope, approval, Tor-only egress, redaction and cleanup boundaries.

## Authorization and profile
An `AutonomousAPTProfile` is an operator-confirmed JSON record stored with the campaign:
- `goal`: bounded non-control text (max 2000 bytes).
- `allowed_action_classes`: subset of `persistence`, `stealth_evasion`, `real_exfiltration`, `implant_c2`, `autonomous_campaign`, `exploit_research`.
- `target_ids`: explicit assigned target IDs (non-empty, unique; no lab engagements).
- `budgets`: `max_duration_seconds` 1–86400, `max_actions` 1–100000, `max_tokens` 0–10000000, `max_bytes` 0–1 GiB, `max_hosts` 1–10000.
- `destructive`: when true, `two_key_required` must also be true; destructive actions always require the two-key path and are never auto-approved.
- `exfil_destination_ids`: required when `real_exfiltration` is allowed.
- `retention_hours` 1–8760; `report_config` (`language` en/vi, bounded profiles); `kill_switch` must be true.

Profiles are accepted only from authenticated operator API/queue transport with `confirmed_by: operator` and RFC3339 `confirmed_at`; studio/model output is never treated as authorization. Actions outside profile scope/class/target fail closed with an explicit denial event.

## L4 capabilities
- **Persistence** (`internal/persistence`): fixed-allowlist systemd user/system, cron, init, Windows scheduled task/service/WMI/registry Run/Service, launchd agent/daemon; sealed config refs only; install/verify/remove idempotent; optional self-heal/TTL; cleanup record integration.
- **Defense evasion / in-memory execution** (`internal/stealth`, `stealth_action` internal tool): fixed 8 actions (`amsi_patch`, `etw_patch`, `process_inject`, `log_tamper`, `log_clear`, `hook_evasion`, `in_memory_exec`, `obfuscate_loader`) mapped to verified ATT&CK techniques; platform restrictions; fixed restore plans; optional/required restore; attestation artifact and durable `apt_stealth_actions` row.
- **Real collection/exfiltration** (`internal/exfil`): operator-selected real files/directories with caps/extension filters/symlink rejection; compressed AES-256-GCM per-job chunks; vault-sealed per-job keys; chunk manifest `{path, offset, length, sha256, encrypted_sha256, key_id}`; resumable staging; destination-ID-only HTTP/DNS/SMB/C2 transports through shared Tor egress guard; stealth pacing/jitter/padding/order/retry; error/timeout preserves resumability.
- **Implant/C2** (`internal/implant`, `internal/c2relay`): deterministic cross-platform agent build via pinned builder image; enrollment with single-use token and X25519/AES-256-GCM envelopes, replay window, heartbeat, chunked transfer, reconnect/backoff/fallback; Tor-only relay/session registry with fail-closed `tor_unavailable`; no direct listener fallback.
- **Autonomous campaign engine** (`internal/autocampaign`): durable plan→act→verify→update/replan loop; operator-confirmed profile auto-approval; destructive two-key approver; budgets across actions/time/tokens/bytes/hosts; durable per-campaign optimistic concurrency claim; crash/cancel resume without re-running completed steps or double-charging budget; pause/resume/stop/kill switch; no-progress stall detection; report trigger; redacted metadata events and audit chain.
- **Payload/stager builder** (`internal/payload`): fixed profiles (implant/stager/loader), platform/arch validation, deterministic encoders/obfuscation, sealed non-secret config via implant sealer, reproducible build hashes, pinned `pwnix-payload-builder:local` image building 5 target platforms with SHA256SUMS; stager handshake against Tor-only fake C2 using runtime single-use token (never embedded/logged).

## L5 capabilities
- **Vulnerability research** (`internal/vulnresearch`): authorized source/target bounded snapshot; deterministic sink analysis; harness synthesis for `go_fuzz`, `libfuzzer`, `aflpp`, `jazzer`, `atheris` with engine/language validation and forbidden-capability checks; isolated sandbox boundary for bounded fuzz/minimize; crash dedup by normalized stack/fault hash; invalid/non-reproducing crashes are ignored (never fake); root-cause/CWE/exploitability classification; variant/differential/patch-diff hypotheses; candidate handoff; durable state artifact resume; budgets/timeouts/cancel; metadata-only events.
- **Exploit/PoC synthesis and verification** (`internal/exploitgen`): mitigation detection/strategy adaptation (ASLR/NX/PIE/CET/CFG/canary; stack→ROP under NX; hardened review gate); fixed no-shell templates/commands for format-string/heap/stack/ROP/UAF/other primitives; bounded attempts; reliability measurement (verified/partial/failed); attempt rows/artifacts; operator review-queue journal/artifacts/events for failed/partial/hardened cases; never invents success.
- **Telemetry bridge** (`internal/telemetrybridge`): operator-configured file/local exports or Tor-only `.onion` endpoints normalized into M9 `detection.ParseTelemetryJSONL` format; egress guard fail-closed; bounded/redacted.

## API and UI
Authenticated M12 APIs are under `/api/v1/engagements/{id}/m12/*` and `/api/v1/m12/*`:
- `GET/POST /api/v1/engagements/{id}/m12/campaigns` (list/start campaign), `GET /api/v1/m12/campaigns/{id}` (status/steps), `POST /api/v1/m12/campaigns/{id}/{pause|resume|stop|kill}`.
- `GET /api/v1/engagements/{id}/m12/{implants|implant-sessions|persistence|exfil-jobs|stealth-actions|vuln-runs|telemetry-sources}`.
- `GET /api/v1/m12/exfil-jobs/{id}/chunks`, `POST /api/v1/m12/exfil-jobs/{id}/decrypt` (operator-only, `{"confirm":true}` required; fails closed if decrypt service not wired).
- `POST /api/v1/engagements/{id}/m12/{vulnresearch|exploit-candidates}`; `GET /api/v1/m12/vuln-runs/{id}/candidates`.
- `POST/PUT /api/v1/engagements/{id}/m12/telemetry-sources...` and `POST .../collect`.

All non-GET M12 routes are classified in the operator-only matrix and U6 security route matrix; auth is required; bodies are strict JSON bounded; session key hashes and raw exfil links are never returned.

Web pages: the M12 `/[locale]/implants` and `/[locale]/autonomous-apt` pages were removed from the web navigation on 2026-12-27 because the production daemons do not wire the M12 campaign/vulnresearch/exploitgen/telemetry/exfil runtimes end-to-end; the authenticated API contract above remains available. Re-add web pages only when the runtime and data path are wired.

Reports: `internal/report/m12.go` adds a bounded `M12` section containing campaign steps, exfil manifest metadata/chunk hashes with raw data link gated, persistence inventory, stealth actions, vulnerability runs/candidates, ATT&CK technique list and a Navigator layer helper.

## Kill switch and emergency stop
1. Use `POST /api/v1/m12/campaigns/{id}/kill` (or stop) or the Autonomous APT UI **Kill switch** button.
2. The stop job marks the campaign stopped immediately; the engine checks at the next step boundary and stops promptly, preserving durable state and triggering the campaign report path.
3. A stopped campaign cannot be resumed (`ErrKillSwitch`); create a new operator-confirmed campaign if authorized.
4. For host/replica compromise or scope uncertainty, stop the campaign, stop related sessions/implant channels, run cleanup/restore plans, and preserve artifacts/evidence for review.

## Keys, exfil decrypt and custody
- Exfil per-job keys are generated in memory and sealed in `internal/vault` (`ExfilKeyEnvelope`); raw keys are never logged, emitted in events or stored in plaintext artifacts.
- Decryption is operator-only: `JobService.DecryptOperator(ctx, jobID, "operator")` via the confirmed API route; it requires completed status and manifest hash verification, and returns bounded decrypted files.
- Keys/configs use the configured secrets sealer/master key; rotate/protect the master key per existing custody docs (`docs/guides/evidence-custody.md`). Purge expired jobs via retention (`PurgeExpired`) and clear chunk artifacts on abort.
- Implant enrollment tokens and session keys are runtime-only; payload/sealed configs contain no hardcoded credentials. Sealed configs are stored as artifacts, never plaintext in build output.

## Cleanup and restore
- Stealth actions use fixed restore plans; required/optional restore failures fail closed (`ErrRestoreFailed`/`ErrRestoreNotAvailable`).
- Persistence install/remove/verify is idempotent; cleanup actions are recorded in the attack recorder; use self-heal only within operator profile TTL and remove modules before engagement closure.
- Exfil chunks are encrypted at rest; aborting/purging clears artifact references and removes staged data per retention.
- Sandbox/replica runs are ephemeral; no host mounts, no host docker socket, no host network.

## Troubleshooting
- `tor_unavailable`: Tor guard/egress unavailable; M12 fails closed with no direct fallback. Restore Tor and retry; check no real IP leak.
- `ErrBudgetExhausted`/`budget_exhausted`: campaign stopped by actions/duration/tokens/bytes/hosts budget; inspect budget JSON/events and operator profile.
- `ErrProfileDenied`/`m12_campaign_denied`: action class/target/destructive two-key missing from profile; deny event recorded; do not bypass.
- `ErrApprovalRequired`: step-up approval missing/denied for `stealth_action` or destructive action; obtain operator approval via shared approval flow.
- `ErrRestoreFailed`: inspect attestation/artifact and manually verify target state; campaign/action marked failed.
- `ErrSandboxUnavailable`/`ErrMinimizeFailed`: isolated sandbox/replica unavailable or minimizer rejected; check service wiring/pinned image; no success is fabricated.
- Telemetry `invalid_request`/`tor_unavailable`: config strictness/onion endpoint/egress guard; fix operator config or Tor before retry.
- `decrypt_failed`: job not completed, manifest tamper, missing key/sealer, or non-operator actor; verify custody/status before retry.

## Limitations and truthful skips
- Live assigned-target smoke requires `PWNIX_M12_LIVE=1` plus operator-provisioned target/session/profile and Tor relay; otherwise tests and `scripts/m12-live-smoke.sh` print explicit truthful SKIP.
- Unit/E2E tests use fake targets/sandboxes/transports and never execute host commands or real network.
- Pinned builder image builds are deterministic and tested; live target installation/reconnect, real C2 Tor circuit, and real exfil delivery are only exercised in an operator-authorized live engagement.
- No claim of production AV/EDR evasion beyond fixed allowlisted attested actions, and no claim of exploit success beyond verified sandbox/replica evidence.
- Host-level race/web/CI gate results for this delivery are recorded in the acceptance report (`docs/superpowers/reports/2026-12-25-pwnix-m12-l4-l5-acceptance.md`); any environmental skip is listed honestly.
