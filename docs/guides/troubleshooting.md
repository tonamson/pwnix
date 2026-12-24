# Troubleshooting

Quick-reference diagnosis for common Pwnix failures. Run commands from the
repository root. `./scripts/pwnix-docker.sh` and `./scripts/pwnix-backup.sh`
pin `COMPOSE_PROJECT_NAME=pwnix` by default (some lab/certification scripts
also export it); generic `docker compose` and scripts that do not export it
(for example `scripts/verify-image-pins.sh`, `scripts/repro-build-check.sh`,
`scripts/race-tests.sh`, `scripts/resolve-image-pins.sh`) follow an exported
`COMPOSE_PROJECT_NAME` or the checkout/worktree directory name. Use
`docker compose -p pwnix` (or export `COMPOSE_PROJECT_NAME=pwnix`) so raw
compose commands and non-pinning scripts target the same stack/volumes as the
pinned wrappers; use another project name consistently only if you chose one
deliberately.

Related: [Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md),
[Digest pinning](digest-pinning.md),
[Secrets rotation](secrets-rotation.md),
[Reporting, stats and logs](reporting-stats-logs.md),
[L3 gateway](l3-gateway.md) and
[Training data pipeline](training-data-pipeline.md).

## First-response checks

```bash
./scripts/pwnix-docker.sh status
./scripts/pwnix-docker.sh logs rtd
./scripts/pwnix-docker.sh logs rtw
./scripts/pwnix-docker.sh logs dind
curl -fsS http://127.0.0.1:8787/api/v1/health
./scripts/pwnix-docker.sh metrics
```

Also check the UI: `/en/system` (or `/vi/system`) for operational metrics and
on-chain status, `/en/logs` (or `/vi/logs`) for audit/system logs, and
`docker compose -p pwnix ps -a` for exited/unhealthy containers. Never paste
tokens or secrets into diagnostic output.

## 1. `dind` not ready, healthcheck failing or port conflicts

**Symptoms:** `rtd` or `rtw` not started, `docker compose -p pwnix up --wait`
hangs, `dind` unhealthy/restarting, `rtw` exits early, or port binding errors.

- `dind` runs `docker:29-dind` with `privileged: true` and
  `DOCKER_TLS_CERTDIR=""`; its healthcheck is `docker info` (5s interval, 3s
  timeout, 20 retries). `rtw` only starts after `dind` is healthy.
  - Check `./scripts/pwnix-docker.sh logs dind` for daemon startup, storage
    or permission errors.
  - Verify the host Docker daemon is running and allows privileged containers.
    If the host Docker VM is out of disk/RAM, dind startup or image builds can
    fail; free space or increase Docker resources, then restart.
  - If `dind` is stuck, `./scripts/pwnix-docker.sh down` (keeps data) and
    `./scripts/pwnix-docker.sh up`; do not delete the host data directory to
    fix dind.
- **Port 8787 conflict:** `rtd` maps `127.0.0.1:8787:8787` (fixed in
  `compose.yaml`). Check what is listening on the host (`lsof -nP
  -iTCP:8787 -sTCP:LISTEN` on macOS/Linux) and stop the conflicting local
  service or run the stack from an isolated environment. Do not expose 8787 on
  `0.0.0.0` to fix a conflict.
- **Lab port conflicts:** defaults are `127.0.0.1:3000` (Juice Shop),
  `3101` (WebGoat), `3102` (WrongSecrets), `18090` (IAP). Override with
  `PWNIX_LAB_HOST_PORT`, `PWNIX_OWASP_WEBGOAT_HOST_PORT`,
  `PWNIX_OWASP_WRONGSECRETS_HOST_PORT`, `PWNIX_IAP_HOST_PORT` (the helper
  scripts print the effective URLs). Restart the affected lab service after
  changing the variable.
- **Healthcheck failing (`rtd` unhealthy):** Compose checks
  `wget http://127.0.0.1:8787/api/v1/health`. If the container is running but
  unhealthy, check `logs rtd` for config validation errors (invalid env values
  fail startup), data directory permissions (containers run as UID 65532;
  the `/data` bind must be writable), port/listener errors, or fatal
  migration/store failures. `rtd` health does not require auth. `rtw` has no
  compose healthcheck; verify it via `logs rtw`, metrics/job counters and a
  small run rather than `docker compose -p pwnix ps` health alone.

## 2. Lab subnet or IPAM conflicts

**Symptoms:** `docker compose -p pwnix --profile lab up` fails creating `lab-net` or
container IPs (`address already in use`, subnet overlap, IPAM error).

The `lab-net` default is `172.31.240.0/24` with static IPs. If another Docker
stack/host route uses it, override the subnet **together with all static IPs
in the same subnet**:

```bash
export PWNIX_LAB_SUBNET=172.31.241.0/24
export PWNIX_LAB_IP=172.31.241.10
export PWNIX_OWASP_WEBGOAT_IP=172.31.241.11
export PWNIX_OWASP_WRONGSECRETS_IP=172.31.241.12
./scripts/owasp-lab.sh up   # or: docker compose -p pwnix --profile lab up -d --wait lab
```

Mismatched subnet/IP values fail compose validation or container creation.
Other lab networks have their own overrides:

- `lab-web-net`: `PWNIX_LAB_WEB_SUBNET` (default `172.35.10.0/24`) with
  `PWNIX_LAB_WEB_IP`, `PWNIX_LAB_WEB_WEBGOAT_IP`,
  `PWNIX_LAB_WEB_OWASP_BENCHMARK_IP`, `PWNIX_LAB_WEB_DVWA_IP`.
- `lab-cloud-net`: `PWNIX_LAB_CLOUD_SUBNET` (default `172.34.10.0/24`).
- `lab-apt-net`: `PWNIX_LAB_APT_SUBNET` / `PWNIX_LAB_APT_IP` (defaults
  `172.33.10.0/24` / `172.33.10.10`).
- `lab-research-net`: `PWNIX_LAB_RESEARCH_SUBNET` (default `172.36.10.0/24`)
  plus the research fixture IP variables.
- `crypto-lab-net`: fixed `172.34.240.0/24` internal network.

Lab targets are validation-only; tear down unused lab containers and never
publish lab ports beyond loopback.

## 3. `401`/auth, token or cookie problems

**Symptoms:** API returns `401 unauthorized`, UI data pages fail, old browser
tabs stop working, or cookie login fails.

- Confirm `rtd` is running and `/data/auth.token` exists inside it:
  ```bash
  ./scripts/pwnix-docker.sh token
  ```
  The token must be at least 32 characters (generated as 64 hex chars); a
  truncated/corrupt file makes `rtd` fail on startup. Do not replace it with a
  short/guessable value; use `rotate-token`.
- API auth accepts either `Authorization: Bearer <token>` or the `rt_token`
  cookie (set by `POST /api/v1/auth/login` with `{"token":"..."}`). Missing,
  wrong, or stale tokens return `401 unauthorized`. Check for accidental
  whitespace/newlines, shell expansion mistakes, or using the old token after
  rotation.
- Browser: the UI auto-bootstraps the same-origin token via
  `POST /api/v1/auth/bootstrap` and stores it in `localStorage` (`rt_token`).
  After `rotate-token`, reload the page to refresh the stored token (old
  tokens/cookies/sessions are invalid). Cross-origin access to bootstrap is
  rejected; access the UI through `http://127.0.0.1:8787`, not a different
  origin/host, and do not put it behind an untrusted proxy.
- Clear stale cookie state with `POST /api/v1/auth/logout` (authenticated) or
  remove the `rt_token` cookie in the browser and reload.
- `403 forbidden` on a protected route is different from `401`: it indicates
  an authenticated actor lacking a required scoped permission (for example
  evidence raw read or crypto permissions). The primary operator token has
  all permissions; scoped tokens are default-deny.
- If the token may be compromised, rotate immediately and follow
  [Secrets rotation § emergency rotation](secrets-rotation.md#6-emergency-rotation-after-a-leak).

## 4. SQLite busy, WAL files and recovery

- The store uses SQLite WAL mode with `busy_timeout(5000)` and foreign keys.
  Transient `database is locked`/busy errors under concurrent jobs usually
  clear within the 5s busy timeout; retry after checking for runaway duplicate
  workers/stacks.
- Do **not** run two stacks/workers against the same host data directory
  (`./data`) simultaneously, and do not copy/delete `rt.db-wal`/`rt.db-shm`/
  `rt.db-journal` while `rtd`/`rtw` are running. Use one compose project name
  per stack and separate data directories.
- A live backup uses `VACUUM INTO` and may checkpoint the source WAL; that is
  expected and does not modify schema/data. Restore requires `rtd`/`rtw`
  stopped.
- **Recovery:** if the DB is corrupt or cannot open, stop `rtd`/`rtw`, preserve
  the data directory for investigation, and restore a verified backup with
  the matching binary/archive schema (see
  [Backup, restore and retention](backup-restore-retention.md#6-restore-procedure)).
  Do not manually edit SQLite files or `goose_db_version`.
- For diagnostics on a stopped stack/copy, inspect a **copy** of the DB with
  SQLite tooling rather than mutating live files. If `events.chain_ok` is
  false, follow §7.

## 5. Disk growth: artifacts, logs, backups, dataset blobs

**Symptoms:** `storage.data_dir_bytes`/`disk_free_bytes` trending down,
uploads/exports failing, retention not freeing space, or Docker disk pressure.

- Inspect metrics (`./scripts/pwnix-docker.sh metrics` and `/system`) for
  `storage.artifacts_bytes`, `storage.logs_bytes`, `storage.backups_bytes`,
  `storage.dataset_blobs_bytes`, `storage.db_bytes`, `storage.wal_bytes`, and
  `storage.disk_free_bytes`. Logs also show `PWNIX_LOG_MAX_MB`/
  `PWNIX_LOG_MAX_FILES` rotation, and backups/artifacts accumulate until
  retention runs.
- Configure and run retention from **Settings → Retention**
  (`/settings/retention`) or the API/CLI. Preview first:
  ```bash
  ./scripts/pwnix-backup.sh retention --dry-run --json
  ./scripts/pwnix-backup.sh retention --apply --json
  ```
  Defaults: artifact/orphan + U7 blob cleanup after 30 days
  (`artifacts_orphan_days`), keep newest 7 backups (`backup_keep_count`),
  delete backups older than 30 days (`backup_max_age_days`), delete rotated
  logs older than 30 days (`logs_max_age_days`). KB pending and report pruning
  are disabled by default (`0`). A value of `0` disables that cleanup.
- Safe cleanup never deletes artifacts/blobs still referenced anywhere in the
  phase tables/audit/reports/etc.; shared files persist until the last
  reference is removed. Do not manually delete files inside `artifacts/` or
  `datasets/objects/`/`blobs/objects/` while the stack is running — it can
  break references/hashes. Use retention or export/cleanup APIs.
- Backups themselves consume space in `/data/backups/`; export important
  archives off-host and let retention prune, or delete superseded archives
  after verifying newer ones. Logs rotate but only the active file plus
  `PWNIX_LOG_MAX_FILES-1` rotations are kept; retention removes old rotations.
- If Docker VM disk is full from images/build cache, see §11 (cleanup).
- `PWNIX_RETENTION_TICK_SECONDS` default is 3600; `0` disables periodic
  schedules. If `schedule_enabled` is false or rtw isn't running, apply
  manually.

## 6. Backup/restore errors

Use `./scripts/pwnix-backup.sh` commands and see
[Backup, restore and retention](backup-restore-retention.md). Common failures:

| Symptom / error | Cause and action |
|---|---|
| Wrong passphrase / `archive integrity check failed` / chunk authentication | Passphrase mismatch or corrupted/tampered archive. Verify the exact passphrase (trailing CR/LF is trimmed) with `verify`/`drill`. There is no passphrase recovery; use another archive or recover the passphrase from your secret manager. |
| Tampered, truncated or invalid archive | Archive bytes changed/corrupted or format invalid (`invalid archive`, `corrupt tar stream`, hash/size mismatch, unexpected/missing entry, path traversal/symlink rejection). Do not restore; restore from another verified copy/off-host backup. |
| `/data/backups` archive missing / empty on export | Wrong basename or archive not present; `export` requires a basename matching `^rt-backup-[0-9TZ-]+\.rtbak$` and reads `/data/backups/<name>`. Check `./scripts/pwnix-backup.sh list`; verify file mode/size. |
| Non-empty restore target (`restore target has managed entries`) | Restoring into `/data` with existing managed entries requires `--force`. Back up current data first; `--force` preserves old entries under `/data/.restore-old-<UTC>/`. Without `--force`, move/rename the target or use `--force` after review. |
| Restore refuses while services run (`restore requires rtd and rtw to be stopped`) | The wrapper sees active running/paused/restarting `rtd`/`rtw` in its compose project (default `pwnix`). Run `docker compose -p pwnix stop rtd rtw` (and ensure no paused/restarting state), then retry. If you started the stack under another compose project without `-p pwnix`/`COMPOSE_PROJECT_NAME=pwnix`, stop that project instead and keep the project consistent. There is no override. |
| `restore archive database schema version X, expected Y` or `restored schema version mismatch` | Archive DB schema is older/newer than the executing binary's embedded schema. Restore is fail-closed without migration. Use the binary/image version matching the archive schema; do not hand-edit `goose_db_version`. After upgrading, keep old images to restore old backups. |
| `master key must be 32 bytes` / `invalid master key` / `provider API key decryption failed` / `notification channel token decryption failed` / `restored dataset blob decryption failed` (`encryption key mismatch`) | The restored `master.key` does not match sealed data in the archive, or sealed ciphertext is corrupt/tampered. Restore from an intact archive that includes its matching `master.key`; never swap `master.key` alone. See [Secrets rotation § master key](secrets-rotation.md#4-master-key-facts-safe-rotation-and-limitations). |
| `event chain invalid` on restore/drill | Restored database's audit hash chain does not verify (tampering/corruption/bad backup). Do not restore over live data; use an earlier verified backup and investigate. |
| Passphrase file rejected (`must be 0600 or 0400`, symlink/empty/too large) | Fix permissions on a regular non-symlink host file (`chmod 600`), ensure it contains a ≥12-byte passphrase, and pass via `PWNIX_BACKUP_PASSPHRASE_FILE` (wrapper) or stdin. Never put the passphrase in args/env or under `/data`. |
| Restore leaves `/data/.restore-old-<UTC>` | Expected with `--force`. Verify restored stack/health/chain first, then remove the old directory (it can contain old secrets). |
| Backup fails on symlink/non-regular file in managed data | Backup refuses symlinks/special files in `/data` managed roots. Remove or relocate the offending symlink/non-regular entry outside `/data` after confirming it is not required; do not make `/data` a symlink. |
| Disk full during create/restore | Free disk space on the Docker VM; ensure at least enough space for archive + staging copy. `--no-logs` reduces archive size; export off-host and prune old archives. |

If a restore fails partway, the staged directory is cleaned up and the swap
rolls back where possible; inspect logs and do not delete `/data` contents
until you know which state is active. Keep a copy of the failing archive for
forensics if tampering is suspected.

## 7. `metrics` shows `chain_ok` false (audit chain verification failure)

**Symptoms:** `/api/v1/metrics/operational` shows
`events.chain_ok=false` with `events.chain_error`; `GET /api/v1/logs/events`
returns `verify.ok=false`; audit export header `X-Audit-Verify-Ok: false`.
This means stored audit events failed hash-chain/continuity verification.

Actions (do not attempt to repair or rewrite the chain by editing the DB):

1. **Preserve evidence:** stop normal mutations if possible (pause/stop runs
   and curator jobs, stop `rtw`, and stop `rtd` before copying data). Copy the
   data directory (or at least `rt.db`, WAL/SHM, logs, audit export) to a
   protected incident location. Export audit JSONL even though status is false
   (`GET /api/v1/logs/audit/export` returns `200` with
   `X-Audit-Verify-Ok: false` and appends an `audit_log_exported` event).
2. **Determine scope:** inspect whether the DB was modified outside Pwnix,
   restored from mismatched data, hit by disk corruption, or had partial
   backup/restore/manual edits. Check `events.total`/`last_seq` and logs.
3. **Restore verified state:** with `rtd`/`rtw` stopped, restore the most
   recent backup whose audit chain verifies (prefer one from before the
   suspected tampering/corruption) using the matching binary/schema; validate
   with `drill` or restore summary (`event_count`) and verify
   `events.chain_ok=true` after start. If no verifiable backup exists, treat
   the data as untrusted and rebuild a fresh data directory while preserving
   evidence.
4. **Follow incident handling:** if tampering or compromise is suspected,
   rotate credentials ([Secrets rotation § emergency rotation](secrets-rotation.md#6-emergency-rotation-after-a-leak)),
   review the audit export, and document findings without editing the chain.
   Never delete `events`, rewrite hashes, or disable verification to “fix”
   `chain_ok`.

## 8. Image pulls, pinned builds and offline environments

- **Pin verification fails:** run `./scripts/verify-image-pins.sh` and read
  the first violation. Fix Dockerfile/compose/embedded/script references to
  the exact verified digest; never invent a digest or add a nonexistent skip.
  Use `./scripts/resolve-image-pins.sh` (read-only, needs Docker+registry) to
  resolve real digests and compare with committed pins. See
  [Digest pinning](digest-pinning.md).
- **Image pull/build fails in offline/air-gapped environment:** pinned bases
  must exist in the Docker daemon cache (or an internal registry mirror serving
  the same digests). Pre-pull the exact pinned images and `docker save`/
  `docker load` them, or use `docker compose -p pwnix build` after loading; do not
  retag/pin to an unpinned tag to get a build through. `repro-build-check.sh`
  Go builds use `GOPROXY=off` and need the Go module cache populated in the
  `go-mod` volume; web build needs npm cache/node_modules.
- **Lazy canonical image build fails inside dind:** canonical tool/runtime
  images are built lazily in dind when first used. Verify
  `./scripts/pwnix-docker.sh logs dind`/`rtw`, and check the tool/image status
  in events/UI. Skipped optional images (`pwnix-tools-browser:local`,
  `pwnix-lab-caldera:local`, `pwnix-lab-mythic:local`,
  `pwnix-lab-empire:local`) are unavailable by design and fail closed; do not
  expect them to run. Images marked build-not-verified in Task 1 must be
  built/verified before relying on them.
- **Registry access policy:** Docker image resolution/pulls use the host
  Docker daemon's network directly, not Pwnix target-egress code; use trusted
  networks/caches. Do not confuse supply-chain pulls with the mandatory
  Tor-only Internet target egress policy (Tor egress is not yet wired in
  production code; see the [operator runbook](operator-runbook.md#mandatory-tor-only-internet-target-egress-policy)).

## 9. Web build, static embedding and `tsconfig` restore

**Symptoms:** UI changes not visible in `rtd`, `npm run build` fails, or
`git status` shows modified `web/tsconfig.json`/`web/next-env.d.ts`/
generated outputs.

- `rtd` serves the Next.js static export baked into the image by
  `docker/pwnixd.Dockerfile` (web build stage → `web/out` → embedded
  `cmd/pwnixd/webdist`). Editing `web/` while only running the old image does
  not change the served UI. Rebuild `rtd` after web changes:
  ```bash
  docker compose -p pwnix build rtd
  ./scripts/pwnix-docker.sh up
  ```
  (or `./scripts/pwnix-docker.sh deploy`).
- The web build writes generated `web/out`, `web/.next`, `web/test-results`,
  and may rewrite `web/tsconfig.json`/`web/next-env.d.ts` and create
  `web/tsconfig.tsbuildinfo`. After any manual `npm run build`, restore tracked
  config files and remove generated outputs:
  ```bash
  docker compose -p pwnix run --rm gotool sh -c \
    'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'
  rm -rf web/out web/.next web/test-results
  ```
  Never commit generated `web/out`/`web/.next`/`tsbuildinfo`. The
  `repro-build-check.sh --web` and `run-certification.sh` web steps snapshot
  and restore `web/tsconfig.json`/`web/next-env.d.ts` via traps/snapshots;
  still check `git status` after interrupted runs.
- On a fresh checkout, install web dependencies into the named volume before
  running `./scripts/pwnix-docker.sh test` or web builds:
  `docker compose -p pwnix run --rm web npm ci` (or run certification, which runs
  `npm ci --no-audit --no-fund`).
- If web source-contract tests fail reading `../../docs`/`../../internal`,
  run them through `run-certification.sh` (it mounts the repo root at `/src`
  for the web step) or mount the repo root explicitly; the plain compose `web`
  service mounts only `./web`.
- Next.js export requires static-export-compatible routes (no dynamic route
  segments outside `[locale]` and no query-param-dependent server rendering);
  follow existing page patterns and EN/VI message key parity. The web static
  export is not bit-for-bit reproducible across clean builds (documented
  limitation in [Digest pinning](digest-pinning.md#9-reproducible-build-scope-and-recorded-results)).
- If the UI shows API unavailable/errors, check `rtd` health, token state
  (§3), browser console/network against loopback, and `logs rtd`; static HTML
  still loads even if the API is down.

## 10. Where logs are and how to read them

- Service JSONL logs: `PWNIX_LOG_DIR` default `/data/logs` in containers
  (`rtd.jsonl`, `rtw.jsonl` and rotations `.1..`); env override must be
  absolute. Rotation limits: `PWNIX_LOG_MAX_MB` (1..1000, default 10),
  `PWNIX_LOG_MAX_FILES` (1..50, default 5 including active). UI `/logs`; API
  `GET /api/v1/logs/system` (`file`, `limit` 1..500, `level`) and
  `GET /api/v1/logs/system/export?file=<name>` (16 MiB cap).
- Compose/container stdout: `./scripts/pwnix-docker.sh logs` (defaults to
  `rtd rtw dind`), or `docker compose -p pwnix logs <service>`.
- Audit events: `GET /api/v1/logs/events` (filters `run_id`, `kind`,
  `actor_type`, `actor_id`, `since`, `until`, `after_seq`, `limit`) returns
  `data` + `verify {ok,error}`. Export JSONL at `GET /api/v1/logs/audit/export`
  with the same filters (limit up to 10000) and headers
  `X-Audit-Verify-Ok`, `X-Audit-Truncated`, `X-Audit-Exported`. See
  [Reporting, stats and logs](reporting-stats-logs.md#logs-audit-and-system-logs).
- Secrets/tokens/passphrases are redacted and should never appear in logs; if
  you see one, stop, preserve evidence, and follow
  [Secrets rotation § emergency rotation](secrets-rotation.md#6-emergency-rotation-after-a-leak).

## 11. Docker resource cleanup

```bash
./scripts/pwnix-docker.sh clean --yes
./scripts/pwnix-docker.sh clean --yes --keep-data
./scripts/pwnix-docker.sh fresh --keep-data
```

- `clean` removes compose containers/networks, project named volumes unless
  `--keep-data`, locally built project images and build cache/dangling images.
  It **always preserves the host bind data directory** (`./data` or
  `PWNIX_HOST_DATA_DIR`), but you should still back up first.
- `clean --system` runs global `docker system prune -af --volumes` which can
  delete unused images/volumes/containers from **all** projects on the host.
  Use only with explicit intent.
- `down` stops/removes containers and networks and keeps data/volumes.
  `fresh` combines clean (preserving host data) + no-cache rebuild + up.
- If Docker VM disk is full, removing unused images/build cache can help; also
  prune old `/data/backups` archives via retention/export and clear lab
  containers you no longer need. Never delete `/data` to reclaim Docker space
  without a verified off-host backup.

## 12. Verifying image pins and the security inventory

```bash
./scripts/verify-image-pins.sh
./scripts/resolve-image-pins.sh       # read-only; needs Docker + registry access
./scripts/security-scan.sh            # offline inventories + pin verification
./scripts/security-scan.sh --vuln     # requires PWNIX_ENABLE_VULN_SCAN=1
```

- `verify-image-pins.sh` must pass before building/releasing images. It runs
  `internal/hardening` tests in the pinned `gotool` container (manifest,
  compose/Dockerfile/embedded/script completeness, embedded sync, package
  pins).
- `resolve-image-pins.sh` is an inspection helper only; it never edits files.
  It exits non-zero if Docker is unavailable or a resolved digest differs from
  a committed pin.
- `security-scan.sh` writes gitignored reports under `security-reports/`
  (`summary.json`, Go/npm/image inventories, pin verification log, mode
  `0700` directory/`0600` files). Default mode is offline inventory, not a CVE
  scan. `--vuln` requires `PWNIX_ENABLE_VULN_SCAN=1`; even then it records
  `skipped` because no digest-pinned scanner service/profile exists and there
  is no verified Tor-routed vulnerability DB fetch path. It never claims zero
  vulnerabilities; residual CVE risk remains unassessed.

## 13. Egress policy fault

If you observe any Pwnix process attempting direct Internet target/victim
traffic (HTTP/HTTPS, TCP/UDP, DNS, browser, OAST, notifications to Internet,
scanners, repo fetch, or crypto RPC), stop immediately and treat it as a
policy failure. The mandatory Tor-only egress policy
([spec](../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md)) and
its code audit
([audit](../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)) state
that Tor egress is not yet implemented/wired and existing paths are direct;
until M11 is implemented and verified, restrict Pwnix to explicitly allowed
private/internal lab segments. Do not add direct-egress fallbacks or network
workarounds; report the issue through your authorized engagement process.
