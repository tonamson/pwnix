# Incident Response and Safety SOP

> See [production-readiness](production-readiness.md) for the consolidated production operations hub (bootstrap, backup/DR, observability, capacity, chaos, SBOM/release, offline, integrity).

This is the operator procedure for keeping Pwnix testing within authorization
and for containing, preserving evidence from, rotating credentials after, and
reviewing a safety or security incident. It describes real commands, APIs and
scripts in this repository. Use it together with the
[Security model](security-model.md),
[Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md),
[Secrets rotation](secrets-rotation.md) and
[Troubleshooting](troubleshooting.md).

> **Authorized use only.** Every engagement must have a valid written
> authorization/contract, an active engagement inside its validity window, and
> explicit scope rules. Stop work when authorization is missing, expired,
> ambiguous, or a target falls outside scope. Never record real secrets,
> tokens, passphrases or target credentials in tickets, chat, screenshots,
> logs or incident notes; use IDs/placeholders only.

> **Mandatory Tor-only Internet target egress policy.** The operator policy
> in [`../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`](../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md)
> requires every request to an Internet target/victim to use the Tor proxy
> chain and to fail closed with `tor_unavailable` when Tor is unavailable.
> The code audit
> [`../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`](../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)
> records that Tor is **not yet implemented or wired** and existing egress
> paths are direct and **not policy-compliant**. Until M11 lands and is
> verified, do not send Internet-target traffic through Pwnix; operate only
> in explicitly approved private/internal lab segments. Treat any accidental
> Internet/out-of-scope egress as a reportable incident under §3.1.

## 1. Pre-engagement authorization verification

Complete this checklist **before** starting any run, session, lab service,
cloud action or scan. Record checklist completion in the engagement notes
without secrets.

1. **Authorization document and engagement state**
   - Confirm the signed contract/authorization ref and authorizing person are
     recorded (`contract_ref`, `authorized_by`) and that the engagement exists:
     `GET /api/v1/engagements/{id}` (response includes `status`, `valid_from`,
     `valid_to`, `profile`, `environment`, `test_type`, `source_ref`).
   - Verify `status` is `active` and the current UTC time is inside
     `valid_from`..`valid_to` (blank bounds mean unbounded). Activate only
     when appropriate: `POST /api/v1/engagements/{id}/activate`. `rtd`/
     `rtw` enforce `domain.Engagement.Authorized` on run start and related
     gates (failure: `engagement_not_authorized` / `ErrEngagementNotAuthorized`).
   - Confirm profile (`web`, `apt_internal`, `cloud`, `research`), environment
     (`lab` or `production`) and test type match the authorization.
2. **Scope rules**
   - Read `GET /api/v1/engagements/{id}/scope-rules`; confirm allow rules
     cover exactly the authorized hosts/URLs/CIDRs/ports and any exclude
     rules are present. Excludes always win.
   - Check targets against scope (domain, wildcard `*.example`, URL
     host/scheme/port/path, IP/CIDR; userinfo/opaque URLs rejected). Never
     authorize production/live targets casually; prefer lab fixtures.
   - Verify no accidental wildcard-too-broad, missing port restriction or
     out-of-scope third-party host is present.
3. **Policy, approvals, step-up, caps and feature opt-in**
   - Read `GET /api/v1/engagements/{id}/policy` and campaign policy
     `GET /api/v1/engagements/{id}/policy/campaign`: approval mode
     (`risk_based`/`strict`), allowed tools/packs, approval classes,
     step-up classes and caps (hosts/accounts/sessions/VMs/cloud
     resources/actions/time box/tokens). Unset/malformed policy fails closed.
   - Verify cloud/lab/phase3/Windows features are opt-in and no default
     enablement exists (`GET /api/v1/settings/cloud`, `/api/v1/settings/lab`,
     `/api/v1/settings/tool-profiles`, `/api/v1/settings/capabilities` as
     applicable).
   - Approval queue: `GET /api/v1/approvals?engagement_id={id}` (status filters
     accepted). Approvals are single-use, expiring and hash-bound; never
     reuse a consumed approval or bypass step-up. Step-up default classes
     include `c2_listener`, `credential_dump`, `persistence`, `destructive`,
     `cloud_write`, `l2_poisoning`, `pivot_tunnel` (plus crypto transfer
     classes when V5 is present).
4. **Environment isolation and egress posture**
   - `lab` environments use local fixtures/lab profiles only; verify no lab
     ports are exposed beyond `127.0.0.1` and tear labs down after use.
   - Confirm the Tor-only egress rule in the policy callout above unless
     every target is an explicitly classified private/internal lab segment. For Internet
     targets, **no compliant path exists in current code**; do not proceed.
   - Do not share the operator token, mount the host Docker socket into
     `rtd`/`rtw`, publish `dind` port `2375`, or expose `127.0.0.1:8787`.
5. **Operational prerequisites**
   - `./scripts/pwnix-docker.sh status`; `curl -fsS http://127.0.0.1:8787/api/v1/health`
     returns `{"status":"ok"}`; `./scripts/pwnix-docker.sh metrics` succeeds
     and `events.chain_ok` is true; recent logs look normal.
   - Confirm a recent verified backup exists and passphrase custody is clear
     (§5); confirm `/data` permissions are private (`master.key` and
     `auth.token` mode `0600`).
   - Confirm the engagement's `trace_capture_mode`/notification channels match
     data-handling policy (capture may retain sensitive text; avoid routing
     engagement data to unapproved channels).

## 2. Runtime safety checks and kill switch

### 2.1 Routine safety checks while operating

- Use the UI (`/en/system` or `/vi/system`) or
  `./scripts/pwnix-docker.sh metrics` to watch `events.chain_ok`, active
  runs/jobs, approvals, queue/worker health, `storage` usage and phase
  counters. Any `chain_ok=false` or unexpected failing counters is an
  incident signal (§3.5).
- Review `GET /api/v1/runs/{id}` / `GET /api/v1/runs/{id}/events` and
  `GET /api/v1/logs/events` (returns `data` and `verify.ok`) periodically for
  unexpected scope denials, approvals, stop/pause events or cleanup failures.
- Keep `PWNIX_LAB_*_LIVE` gates off unless a lab run is explicitly intended.
  Never expose lab profiles or `127.0.0.1:8787` to untrusted networks.

### 2.2 Kill switch / emergency stop sequence

Use the narrowest action that stops the hazard, then widen. Stop writes and
contain before debugging. Where an endpoint requires an approval/step-up,
follow the returned pending approval flow (`POST /api/v1/approvals/{id}/approve`
after reviewing, then retry the request with the returned `approval_id` and
`approval_hash`); never fabricate an approval.

1. **Stop the active run(s)** (works for normal runs; cleanup runs on terminal
   paths):
   ```bash
   # List runs, then stop/pause the affected run via authenticated API/UI.
   GET  /api/v1/runs
   POST /api/v1/runs/{id}/stop      # terminal; emits stop_requested/run_stopped + cleanup
   # Pause instead of stop while investigating a non-urgent issue:
   POST /api/v1/runs/{id}/pause     # emits pause_requested + checkpoint
   POST /api/v1/runs/{id}/resume    # only after review
   ```
   Verify cleanup attestation for the run:
   ```bash
   GET /api/v1/runs/{id}/cleanup
   GET /api/v1/runs/{id}/cleanup-actions
   ```
   `cleanup` reports `all_done`, counts (`pending`, `running`, `done`,
   `failed`, `skipped`), action summaries and `attestation`. Do not declare
   cleanup complete while `all_done` is false or any action is `pending`/
   `running`/`failed`.
2. **Stop sessions/services/workloads**
   - Session: `POST /api/v1/sessions/{id}/stop` (optional
     `{"approval_id":"...","approval_hash":"..."}` if policy returns step-up;
     returns `202` and enqueues a session stop job; idempotent for managed
     cleaned sessions). Session rotate/actions remain available only under
     policy: `POST /api/v1/sessions/{id}/rotate`,
     `POST /api/v1/sessions/{id}/actions`; inspect logs with
     `GET /api/v1/sessions/{id}/logs`.
   - Lab service: `POST /api/v1/engagements/{id}/lab/services/{serviceID}/stop`
     transitions to `stopping`, enqueues `lab_service_stop` and audits
     `lab_service_stopped_by_operator`; verify via
     `GET /api/v1/engagements/{id}/lab/services`. Repeating stop while
     `stopping` is idempotent; terminal failed rows require reconcile/retry.
     To deny new starts immediately, disable lab settings (for example
     `PUT /api/v1/settings/lab` with
     `{"allowed_lab_profiles":[],"enabled_services":[],"confirm":true}` (see
     `GET /api/v1/settings/lab` and [Phase 3 lab](phase3-lab.md)).
   - Research/fuzz/OAST/replay:
     `POST /api/v1/fuzz-campaigns/{id}/stop`,
     `POST /api/v1/research/replicas/{id}/stop`,
     `POST /api/v1/research/oast/sessions/{id}/stop`,
     `POST /api/v1/impact-campaigns/{id}/stop`,
     `POST /api/v1/mitm-sessions/{id}/stop`,
     `POST /api/v1/campaigns/{id}/labs/{lab_id}/stop`.
   - Curator/CVE schedulers (stop new curation/research work):
     `POST /api/v1/curator/pause`, `POST /api/v1/curator/stop`,
     `POST /api/v1/cve-auto-verify/pause`, `POST /api/v1/cve-distill/pause`.
     Inspect `GET /api/v1/curator/status`, `GET /api/v1/cve-auto-verify/status`,
     `GET /api/v1/cve-distill/status`. Resume only after review.
3. **Stop local lab profiles** (each helper stops only its own profile):
   ```bash
   ./scripts/pwnix-lab-cloud.sh kill-switch   # or: down
   ./scripts/pwnix-lab-windows.sh kill-switch # emergency stop of qemu-windows only
   ./scripts/pwnix-lab-web.sh down
   ./scripts/owasp-lab.sh down
   ./scripts/pwnix-lab-apt.sh down
   ./scripts/pwnix-lab.sh down
   ```
   For other profile-based labs use the same narrow helper if present; do not
   run a global `docker compose down` while other work must remain running.
4. **Stop the control plane**
   - Stop `rtd`/`rtw` (keeps dind and data):
     `docker compose -p pwnix stop rtd rtw`.
   - Or stop/remove the project containers and networks while keeping the
     host data directory and named volumes:
     `./scripts/pwnix-docker.sh down` (stops/removes project containers/
     networks; host `./data` and named volumes `dind-data` etc. are kept).
   - Only if a full project teardown (containers, networks, named volumes,
     build cache/images) is intended after evidence is secure:
     `./scripts/pwnix-docker.sh clean --yes` (host bind data dir `./data` is
     still preserved; named volumes such as `dind-data` are removed unless
     `--keep-data` is passed; omit `--yes` to be prompted). Never use
     `clean --system` during an incident unless you explicitly intend a
     machine-wide Docker prune of all projects.
   - Prefer stopping `rtw` only after run cleanup completes; if `rtw` must be
     stopped mid-cleanup, restart it later so startup/periodic reconcile can
     sweep labelled lab orphans.
5. **Verify no leftover dind workloads/networks/volumes** (while `dind` is
   running):
   ```bash
   docker compose -p pwnix exec dind docker ps -a
   docker compose -p pwnix exec dind docker network ls
   docker compose -p pwnix exec dind docker volume ls
   # Optional label-focused views for workload resources:
   docker compose -p pwnix exec dind docker ps -a --filter 'label=rt.engagement'
   docker compose -p pwnix exec dind docker network ls --filter 'label=rt.engagement'
   docker compose -p pwnix exec dind docker volume ls --filter 'label=rt.engagement'
   ```
   Expect no leftover ephemeral tool/lab/cloud/session containers or
   per-engagement networks. Prefer application cleanup/reconcile (run stop,
   lab service stop, `rtw` restart/maintenance, or approved
   `lab_service_reconcile`/`lab_service_stop` tool calls) over manual `docker`
   mutation. If a manual dind cleanup is unavoidable, inspect the resource,
   confirm it carries the engagement label/expected name, preserve its
   inspect output as evidence, then remove only that container/network/volume
   by exact ID/name. Never remove `dind-data` or host data, and never touch
   non-labelled/host resources.
6. **Preserve evidence before destructive cleanup**
   - Stop writes where practical; export audit and logs (see §4.2) before
     retention, cleanup or restore. Do not delete audit events, rotate away
     evidence logs, or remove `.restore-old-*` before verification.
7. **Record the incident timeline**
   - Note UTC timestamps, operator, affected engagement/run/session IDs,
     endpoints/commands run, observed errors/counters, actions taken and
     evidence hashes/paths. Never paste secrets or raw target data into the
     incident ticket.

## 3. Incident categories and procedures

### 3.1 Scope violation or accidental out-of-scope / Internet egress

**Examples:** target outside approved scope rules, wrong host/port, lab
fixture reachable from untrusted network, or any request to an Internet
target/victim that bypassed the mandatory Tor-only policy (including direct
DNS/dial from `rtguard`/`rtnet`/tools/probes/OAST/notifications).

1. **Contain immediately:** stop the active run(s) (§2.2 step 1); pause/stop
   curator and schedulers; disable lab profiles; stop `rtw` if needed to halt
   traffic. Do not retry the action, do not try direct/alternative egress,
   and do not enable a Tor bypass. If a Tor path is unavailable/not wired,
   fail closed and stop; current code has no `tor_unavailable` gate, so treat
   any attempted Internet request as an actual policy breach.
2. **Preserve evidence:** export audit JSONL and system logs (§4.2), capture
   the run events, approval/tool invocation IDs, scope rules and policy
   snapshot, and record the target/URL/port at a metadata level without
   copying credentials or sensitive target data into the ticket.
3. **Assess:** determine whether any third-party/out-of-scope system was
   contacted, what data left the host, whether the operator real IP could be
   exposed (policy violation), and which engagement/authorization boundary
   was crossed. Do not minimize or bury this because egress code is
   incomplete; the policy audit
   ([`../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`](../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md))
   documents the known gap.
4. **Contain the deployment:** if exposure came from host networking/lab
   ports, stop the affected lab/profile and remove only its published ports
   or untrusted network attachment; verify loopback-only binding and
   `control`/`dind-net` isolation. If credentials/token were sent out, rotate
   them (§3.3/§3.4).
5. **Notify/escalate:** inform the engagement owner/authorizer and internal
   security/legal contact promptly (template §6). If a real third-party was
   contacted or data exposed, follow contractual/legal notification
   obligations; preserve evidence for review.
6. **Review:** confirm the corrective actions (scope fix, lab teardown,
   policy training, disabling Internet-target work until Tor is wired) and
   record residual risk.

### 3.2 Suspected target disruption or destructive action

1. **Contain:** stop the run (`POST /api/v1/runs/{id}/stop`), pause any
   related playbooks/labs, stop lab services/sessions; do not launch more
   tools against the target.
2. **Preserve:** run events, approvals/consumed hashes, tool invocations,
   artifacts, cleanup actions/attestation, logs, metrics snapshot and audit
   export. Do not delete artifacts or cleanup failure rows; they are audit
   evidence.
3. **Assess cleanup:** check `GET /api/v1/runs/{id}/cleanup` (`all_done`),
   `cleanup-actions`, lab service rows and dind leftovers (§2.2 step 5). If
   cleanup is pending/failed, retry via the normal path (rerun cleanup,
   periodic/startup reconcile, approved stop/reconcile tools) and record the
   failure; do not fabricate a cleanup attestation.
4. **Notify:** inform the engagement owner/authorizer (and target contact if
   required by the rules of engagement) with factual scope/time/ID details;
   do not send secrets or unnecessary target data. Follow legal/contract
   notification requirements.
5. **Review:** inspect why the action was allowed (scope/policy/approval/
   caps), revoke/rotate any credentials used, tighten scope/caps/step-up,
   verify backups before any restore or destructive remediation.

### 3.3 Secret exposure or leak (logs, artifacts, reports, backups, datasets, notifications)

**Examples:** a provider/intel key, vault/cloud credential, operator token,
U8 Telegram bot token, passphrase, master key, U7 blob plaintext or target
secret appears in API JSON, logs, reports/exports, backups, dataset exports,
notifications/deliveries, metrics or committed files.

1. **Contain:** stop the affected run(s)/channels/processes; if a channel or
   export path is leaking, disable/delete only the affected non-audit
   resource after preserving evidence; remove any host/network exposure.
2. **Preserve:** copy logs, audit export, affected artifact/report/dataset
   metadata and the affected backup/archive to a private evidence location
   (mode `0600`, directory `0700`). Keep the leaked secret itself out of
   tickets/notes; refer to it by credential/channel ID and type only.
3. **Identify the secret and blast radius:** use `GET /api/v1/engagements/{id}/credentials`
   (masked), `GET /api/v1/engagements/{id}/cloud/credentials` (masked),
   provider/intel listings (masked), notification channel listing (masked),
   usage/events metadata and logs with redaction conventions. Assume any
   secret that appeared in plaintext is compromised even if an API masks it
   afterward.
4. **Rotate/revoke** using [Secrets rotation](secrets-rotation.md) and §3.4
   below: operator token (`./scripts/pwnix-docker.sh rotate-token --yes`),
   provider keys (`PUT /api/v1/providers/{id}`), intel keys
   (`PUT /api/v1/settings/cve-research/providers/{id}`), vault credentials
   (`POST /api/v1/engagements/{id}/credentials` +
   `POST /api/v1/credentials/{id}/revoke`), cloud credentials
   (`POST /api/v1/engagements/{id}/cloud/credentials` +
   `POST /api/v1/engagements/{id}/cloud/credentials/{credID}/revoke`), U8 bot
   token (BotFather `/revoke` + `PUT /api/v1/settings/notifications/{id}`),
   OAST token (`PUT /api/v1/settings/oast`). If `master.key`/data dir or an
   encrypted backup leaked, follow the new-data-directory master-key
   procedure; assume all sealed data/U7 blobs are compromised.
5. **Clean downstream artifacts/notifications:** remove/rotate exposed
   exports, notification deliveries (if a bot token leaked, revoke it at
   Telegram before deleting anything), rotate backup passphrase and recreate
   archives if the passphrase leaked. Keep an evidence copy for investigation
   before deleting leaked copies outside audit records.
6. **Verify:** confirm old credentials fail, new masked resources work,
   `events.chain_ok=true`, new backups verify/drill, no sentinel/secret
   remains in responses/logs/reports/datasets.
7. **Notify/review:** escalate per policy; record incident IDs/actions only;
   add a regression test or control improvement if the leak was caused by a
   code gap.

### 3.4 Lost/stolen operator token, master key or Telegram bot token

1. **Contain:** stop the stack/lab exposure (`./scripts/pwnix-docker.sh down`
   if host/dind compromise is possible); remove any untrusted network access
   to `127.0.0.1:8787` or lab ports.
2. **Operator token/cookie stolen or leaked:**
   - Immediately run `./scripts/pwnix-docker.sh rotate-token --yes` (stops
     `rtd`/`rtw`, removes `/data/auth.token` as the container service user,
     starts `rtd` to generate a new token; old tokens/cookies/sessions are
     invalid). If `rtw` was running it remains stopped; restart with
     `./scripts/pwnix-docker.sh up` after checking.
   - Retrieve the new token only when needed via `./scripts/pwnix-docker.sh
     token`; reload browser tabs and update API clients. Never paste it.
   - Review audit events/logs for unauthorized actions since compromise.
3. **Telegram bot token stolen/leaked:**
   - Revoke at BotFather (`/revoke` or token regeneration), then update every
     channel with a replacement via `PUT /api/v1/settings/notifications/{id}`
     (or create new channel, delete old after cutover); test with
     `POST /api/v1/settings/notifications/{id}/test`; inspect deliveries for
     unexpected sends. Delete/disable old channel if no longer needed.
4. **Master key lost/corrupted/compromised:**
   - If lost/corrupted without a matching backup, sealed secrets and U7 blobs
     are unrecoverable; create a fresh data directory and re-enter
     credentials/re-ingest data per [Secrets rotation](secrets-rotation.md)
     §4. Do **not** swap or delete `/data/master.key` in place; that makes
     existing ciphertext unreadable while old blobs remain.
   - If compromised, stop the stack, preserve evidence, create a new data
     directory with a new `master.key`, re-enter secrets, rotate upstream
     keys/credentials, create/drill new backups with a new passphrase, and
     retire the old data directory only after verification and retention
     approval. Treat any backup containing the old key+passphrase as
     compromised.
5. **Notify/review:** notify engagement owner/internal security; review
   audit/usage; check backups/archives; add rotation follow-up.

### 3.5 Corrupted DB or audit chain verification failure

**Signals:** `GET /api/v1/logs/events` returns `verify.ok=false` or error;
metrics `events.chain_ok=false` / `chain_error`; `goose_db_version` or
SQLite integrity errors; missing tables after crash; refused restore schema
mismatch.

1. **Contain:** stop `rtd` and `rtw` (`docker compose -p pwnix stop rtd rtw`)
   so no writes continue to a suspect DB. Do not run repair tools that mutate
   live `rt.db`, do not edit `events`, and do not hand-edit
   `goose_db_version` or `sqlite_master`.
2. **Preserve:** copy the entire data directory (or snapshot/evidence copy)
   including `rt.db`, WAL/SHM/journal files, `master.key`, `auth.token`,
   logs, artifacts and backups to a private evidence location. Export audit
   events if the API is still running read-only; otherwise preserve the DB
   copy untouched for read-only forensic inspection.
3. **Diagnose from a copy:** check logs, metrics, recent changes/upgrades,
   disk full/corruption, concurrent stacks sharing `./data` (prohibited).
   `store.VerifyEventChain` checks sequence continuity/prev-hash/hash over all
   events; a failure must be treated as tampering or corruption until proven
   otherwise.
4. **Recover:** back up the current suspect state first if not already done,
   then restore a verified backup with a matching binary/archive schema
   ([Backup, restore and retention §6](backup-restore-retention.md#6-restore-procedure)).
   Restore refuses running/paused/restarting services; stop `rtd`/`rtw`,
   verify archive first, restore with `--force` (preserves conflicting
   entries under `.restore-old-<UTC>/`), start, verify `metrics`,
   `events.chain_ok`, `/api/v1/health`, `/system`, logs and data.
5. **If no valid backup exists:** stop and escalate; do not fabricate a clean
   chain or delete audit rows. Preserve evidence and rebuild only with
   incident-owner approval, documenting data loss.
6. **Notify/review:** report chain failure/tampering suspicion to the
   engagement owner/security; preserve old evidence until review closes.

### 3.6 Backup, restore or drill failure

1. **Contain:** do not delete archives, `.restore-old-*`, data directories or
   passphrase files. Do not retry restore in place while services run.
2. **Preserve:** capture the exact error output (redacted; never include
   passphrase), archive metadata/hash, command/exit status and services
   status (`./scripts/pwnix-docker.sh status`, `docker compose -p pwnix ps -a`).
3. **Verify the archive and passphrase:** with wrapper passphrase file
   (`PWNIX_BACKUP_PASSPHRASE_FILE`, mode `0600`/`0400`, not in args/env):
   ```bash
   PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup.pass \
     ./scripts/pwnix-backup.sh verify /data/backups/<archive>.rtbak --json
   PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup.pass \
     ./scripts/pwnix-backup.sh drill --json
   ```
   Common causes: wrong/lost passphrase, corrupted/tampered archive, weak
   passphrase (<12 bytes rejected), archive schema mismatch after upgrade,
   tampered artifact/blob, or unmatched master key. Schema mismatch is
   expected if a newer binary tries to restore an older backup: use the
   matching binary for the restored schema (operator runbook rollback).
4. **Recover safely:** confirm services stopped; let restore fail closed
   without mutation; if a previous restore failed mid-swap, restore code
   rolls back where possible and preserves old entries; verify no staging dir
   remains and `.restore-old-*` is retained until verification. Before any
   further destructive recovery, create and verify a fresh backup of the
   current state if possible (§5). Restore a verified archive only; start and
   verify (`health`, `metrics`, `events.chain_ok`, `/system`, logs, keys/
   notifications/U7 sample access).
5. **If unrecoverable:** escalate; preserve all evidence; do not overwrite
   the only archives. If the passphrase is lost, there is no recovery path.
6. **Review:** run a successful drill after resolution; fix backup cadence,
   passphrase custody or schema/upgrade procedure.

### 3.7 Runaway resource usage or disk exhaustion

**Signals:** metrics `storage.disk_free_bytes` low, `storage.data_dir_bytes`/
logs/backups/dataset blobs growing, active runs/jobs stuck, container/
network leak, host sluggishness.

1. **Contain:** stop runaway run(s) (`POST /api/v1/runs/{id}/stop`), pause/
   stop curator and auto schedulers, stop lab/cloud workloads via their
   APIs/scripts (§2.2), stop `rtw` if jobs cannot be stopped cleanly.
2. **Preserve evidence first:** export audit/logs and record counters; do not
   delete audit events, active DB/WAL files or unknown `/data` files.
3. **Reclaim safely:**
   - Inspect disk/usage in UI `/system` or `./scripts/pwnix-docker.sh metrics`.
   - Preview retention, then apply within policy:
     ```bash
     ./scripts/pwnix-backup.sh retention --dry-run --json
     ./scripts/pwnix-backup.sh retention --apply --json
     ```
     Retention never prunes audit `events`, `rtnet_audit_cursors`, active
     artifacts, protected/audit rows or referenced blobs; it appends a
     chained audit event and must leave `VerifyEventChain` passing. Prefer
     `/api/v1/settings/retention` / `/api/v1/retention/run` if managing via UI.
   - Clean only intended project resources via the helper
     (`./scripts/pwnix-docker.sh clean --yes --keep-data` keeps host `./data`
     and named volumes; `down` keeps data/volumes). Back up before cleanup.
   - For lab containers/networks in dind, prefer helpers/reconcile/label-
     confirmed cleanup (§2.2 step 5). Do not run host `docker system prune -af
     --volumes` or `clean --system` unless you explicitly intend to wipe all
     unused Docker data on the machine.
4. **Verify:** disk free recovers; `events.chain_ok=true`; no leftover
   labelled dind resources; metrics stable; retention report shows only
   counts/timestamps, no paths/secrets.
5. **Review:** tune caps/retention/limits, verify cleanup attestations and
   investigate runaway loops as potential bugs.

## 4. Containment, evidence preservation, rotation, restore and escalation

### 4.1 Order of operations

1. **Contain** (stop the smallest affected run/lab/channel/service; widen to
   stack only when needed).
2. **Preserve** evidence (write-protect copies, audit export, logs,
   artifacts/backups; never mutate audit events/DB chain).
3. **Assess** scope, affected credentials/data and legal/contractual duties.
4. **Rotate/revoke** compromised secrets upstream and locally.
5. **Restore/recover** only from verified backups; back up first and verify
   after restore.
6. **Notify/escalate** using verified out-of-band contacts (§6).
7. **Review** and document lessons/actions without secrets.

### 4.2 Evidence preservation checklist

- **Audit events:** do not delete or modify `events`. Export JSONL with the
  authenticated API (record headers `X-Audit-Verify-Ok`, `X-Audit-Truncated`,
  `X-Audit-Exported`; the endpoint appends a sanitized `audit_log_exported`
  event):
  ```bash
  curl -fsS -D /tmp/incident-audit.headers \
    -H "Authorization: Bearer <operator-token>" \
    "http://127.0.0.1:8787/api/v1/logs/audit/export" \
    -o /tmp/incident-audit.jsonl
  # Or filter with run_id/kind/actor_type/actor_id/since/until/after_seq/limit.
  ```
  Store the output outside the repo with mode `0600`; it may contain
  sensitive engagement metadata (redacted of known secrets, still handle as
  confidential). Check `verify.ok` via `GET /api/v1/logs/events` too.
- **System logs:** `GET /api/v1/logs/system` and
  `GET /api/v1/logs/system/export?file=<name>` (bounded 16 MiB export;
  allowlisted files only), plus `./scripts/pwnix-docker.sh logs rtd rtw dind`
  / `docker compose -p pwnix logs`. Keep copies private (`0600`).
- **Run-specific evidence:** `GET /api/v1/runs/{id}`, `/events`, `/nodes`,
  `/findings`, `/chains`, `/cleanup`, `/cleanup-actions`, artifacts/reports
  (avoid exporting secrets; exports are redacted but still confidential).
- **DB/filesystem copy:** stop writers first, then copy `/data` (including
  `master.key`, `auth.token`, `rt.db`, WAL/SHM/journal, artifacts, reports,
  logs, datasets, blobs, backups) to an encrypted/private location. Never
  edit the original DB or event rows.
- **Dind state:** before teardown capture `docker compose -p pwnix exec dind
  docker ps -a`, `network ls`, `volume ls`; inspect suspicious resources
  including labels; preserve output.
- **Containers/host:** record `./scripts/pwnix-docker.sh status` and compose
  logs; do not run untrusted code/backups/PoC packages on the host.
- Keep evidence until incident review and legal/retention requirements are
  satisfied; restrict access.

### 4.3 Rotate and restore quick reference

- Operator token: `./scripts/pwnix-docker.sh rotate-token --yes` then
  `./scripts/pwnix-docker.sh up` if needed; see
  [Secrets rotation §2 and §6](secrets-rotation.md#6-emergency-rotation-after-a-leak).
- Provider/intel keys, vault/cloud credentials, U8 bot token, OAST token:
  [Secrets rotation §3](secrets-rotation.md).
- Master key / data dir / backup passphrase:
  [Secrets rotation §4–§5](secrets-rotation.md).
- Restore from verified backup: stop `rtd`/`rtw`, verify/drill, restore with
  `--force`, start, verify; see
  [Backup, restore and retention §6](backup-restore-retention.md#6-restore-procedure)
  and [Operator runbook §7 rollback](operator-runbook.md#7-rollback).

### 4.4 Post-incident review and closure

- Reconstruct the UTC timeline from the preserved audit export, run/system
  logs and operator notes; record affected engagement/run/session IDs,
  approvals, scope/policy versions, commands and evidence paths.
- Confirm root cause and corrective actions: scope/policy/caps/approval
  changes, credential rotation/revocation evidence, restore/drill results,
  lab/dind cleanup verification, containment of exposed ports/tokens/data.
- Confirm no prohibited changes occurred in evidence (audit chain still
  verifies after any restore; old evidence retained per policy).
- Update the risk register, operator runbooks/tests and emergency contacts;
  record any remaining residual risk or skipped/gated check honestly.
- Close only after the incident owner/authorizer confirms evidence retention
  and any legal/contractual notifications are complete. Keep only
  non-secret metadata in the incident ticket.

## 5. Data handling, retention and cleanup

- **Back up before destructive recovery or cleanup.** Create, verify and
  drill a backup; export an off-host copy where possible:
  ```bash
  PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup.pass \
    ./scripts/pwnix-backup.sh create --json
  ./scripts/pwnix-backup.sh export <archive-name> ~/private/<archive-name>
  PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup.pass \
    ./scripts/pwnix-backup.sh verify /data/backups/<archive-name> --json
  PWNIX_BACKUP_PASSPHRASE_FILE=~/.config/pwnix/backup.pass \
    ./scripts/pwnix-backup.sh drill --json
  ```
  Passphrase file must be a regular non-symlink file mode `0600`/`0400`, kept
  outside `/data`; never pass the passphrase as an argument, in container
  env, or in notes. Losing the passphrase makes the archive unrecoverable.
- **Preview retention before applying:** default is dry-run; apply only after
  preview and evidence preservation:
  ```bash
  ./scripts/pwnix-backup.sh retention --dry-run --json
  ./scripts/pwnix-backup.sh retention --apply --json
  ```
  Policy lives in Settings → Retention or `GET/PUT /api/v1/settings/retention`
  and is queued with `POST /api/v1/retention/run`. `0` disables the
  corresponding cleanup. Never prune audit events or edit the chain.
- **Cleanup staged/old data:** remove `.restore-old-<UTC>/` only after a
  restore has been verified and the old data is no longer needed (it can
  contain old secrets). Remove lab profiles after use; keep backups
  off-host/encrypted with passphrase separate.
- **Dataset/report handling:** U7 datasets/exports and reports may contain
  sensitive engagement content even when redacted; store/transmit per
  engagement data-handling policy, never commit them. Delete superseded
  exports per retention/engagement policy, preserving audit records.
- **Incident notes:** store only IDs, timestamps, actions, verification
  results and non-secret metadata. Redact before sharing evidence outside the
  incident team.

## 6. Emergency contacts template

Fill in before operations and keep with the engagement record. Use verified
out-of-band channels; do not send secrets or confidential evidence through
unapproved channels.

| Role | Name / team | Contact (out-of-band) | When to contact |
|---|---|---|---|
| Engagement owner / authorizer | `<name>` | `<phone/email/signal>` | Authorization issue, scope violation, target disruption, data exposure. |
| Internal security incident lead | `<name>` | `<contact>` | Any suspected secret leak, token theft, chain failure, host/dind compromise, Tor egress breach. |
| Platform / on-call operator | `<name>` | `<contact>` | Stack/dind/backup failure, runaway resources, emergency teardown. |
| Legal / privacy | `<name>` | `<contact>` | Third-party/out-of-scope contact, personal data exposure, notification obligations. |
| Target contact (if contracted) | `<name>` | `<contact>` | Confirmed target disruption or contractual notification requirement. |
| Backup passphrase custodian | `<name/role>` | `<contact>` | Restore/drill or passphrase rotation (never transmit passphrase in ticket). |

## 7. Prohibited actions

- Never delete or modify audit `events`, edit `rt.db` rows/event hashes,
  hand-edit `goose_db_version`, bypass `VerifyEventChain`, or hide a chain
  failure.
- Never run untrusted code, PoC packages, archives or fetched source on the
  host; use the sandbox/lab workflows and never mount the host Docker socket
  into `rtd`/`rtw`.
- Never bypass scope, policy, approval/step-up, caps, redaction or
  containment controls; never reuse a consumed approval.
- Never fall back to direct Internet egress or a non-Tor path; do not treat
  scope/SSRF/rate checks as Tor enforcement. Do not retry an Internet request
  directly when Tor is unavailable (and currently do not send Internet-target
  traffic at all).
- Never paste tokens, keys, passphrases, cookies or target secrets into
  commands, args, env dumps, tickets, chat, docs, screenshots or commit
  messages. Never store passphrases under `/data`.
- Never expose `127.0.0.1:8787`, `dind:2375`, lab profiles or dataset/report
  exports to untrusted networks; do not publish dind's port or mount host
  paths into sandboxes.
- Never delete `/data`, `.restore-old-*`, backups or evidence before a
  verified backup/restore and incident review; do not run `clean --system` or
  host-wide `docker system prune` casually.
- Never claim skipped/gated checks passed; record `skipped` with the exact
  reason (for example vulnerability scan `scanner_unavailable`, live lab not
  enabled) and residual risk.
- Never restore without stopping `rtd`/`rtw`; never swap/delete `master.key`
  in place; never overwrite the only backup archive.
- Never use host Go/Node toolchains or ad-hoc direct-egress workarounds to
  bypass the supported Docker-only procedures.
