# Operator Runbook

> See [production-readiness](production-readiness.md) for the consolidated production operations hub (bootstrap, backup/DR, observability, capacity, chaos, SBOM/release, offline, integrity).
>
> Recon pack tooling, race (`scripts/race-tests.sh`), CI (`scripts/ci-docker.sh`) and eval harness: see the [recon pack guide](recon-pack.md).

Operational guide for deploying, operating, upgrading and maintaining Pwnix.
All commands run from the repository root. `./scripts/pwnix-docker.sh` and
`./scripts/pwnix-backup.sh` pin `COMPOSE_PROJECT_NAME=pwnix` by default (some
lab/certification helpers also export it), while generic `docker compose`
commands and scripts that do not export it (for example
`scripts/verify-image-pins.sh`, `scripts/repro-build-check.sh`,
`scripts/race-tests.sh`, `scripts/resolve-image-pins.sh`) follow an exported
`COMPOSE_PROJECT_NAME` or derive the project from the checkout/worktree
directory name. Use `docker compose -p pwnix ...` (or
`export COMPOSE_PROJECT_NAME=pwnix`) for raw compose and those scripts when
mixing them with the default stack; if you intentionally choose another project
name, use it consistently.

Related guides: [Backup, restore and retention](backup-restore-retention.md),
[Digest pinning](digest-pinning.md), [Secrets rotation](secrets-rotation.md),
[Security model](security-model.md),
[Incident response and safety SOP](incident-safety-sop.md),
[Security test matrix](security-test-matrix.md),
[Troubleshooting](troubleshooting.md),
[Reporting, stats and logs](reporting-stats-logs.md),
[L3 gateway](l3-gateway.md) and [Training data pipeline](training-data-pipeline.md).

## 1. Prerequisites and ports

- Docker Engine with Compose v2 and a running Docker daemon. The `dind` service
  runs Docker-in-Docker and requires the host Docker to permit a privileged
  container.
- Enough resources for the images you build/pull, Go/npm caches, SQLite data,
  artifacts/blobs and any optional lab images. Keep free disk space headroom on
  the Docker VM disk; `./scripts/pwnix-docker.sh status` and the operational
  metrics storage section show usage.
- Default host ports (all bound to `127.0.0.1` only):
  - `8787` — `rtd` web UI/API (`http://127.0.0.1:8787`); fixed in
    `compose.yaml`, not env-overridable.
  - `3000` — optional `lab` Juice Shop (`PWNIX_LAB_HOST_PORT`, default 3000).
  - `3101` — optional `lab-webgoat` (`PWNIX_OWASP_WEBGOAT_HOST_PORT`).
  - `3102` — optional `lab-wrongsecrets`
    (`PWNIX_OWASP_WRONGSECRETS_HOST_PORT`).
  - `18090` — optional `lab-iap` fixture (`PWNIX_IAP_HOST_PORT`).
- Host data directory: `./data` by default, override `PWNIX_HOST_DATA_DIR` (or
  `RT_HOST_DATA_DIR`). It is bind-mounted at `/data` in both `rtd` and `rtw`.
  Keep it private; it contains `rt.db`, `master.key`, `auth.token`,
  `artifacts/`, `reports/`, `logs/`, `datasets/`, `blobs/` and `backups/`.
- Optional lab profiles may require additional host port/subnet overrides; see
  section 2 and [Troubleshooting](troubleshooting.md).

### Mandatory Tor-only Internet target egress policy

The operator-approved policy in
[`../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`](../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md)
requires every Pwnix request to an Internet target or victim to go through the
Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the shared `rtguard`/Tor egress
guard) and to fail closed with structured `tor_unavailable` when Tor is
unavailable or unhealthy. Direct dialers/resolvers, host networking, IPv6
bypasses and real-IP fallbacks are forbidden; only explicitly
operator-classified private/internal lab segments are exempt.

The code audit
[`../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`](../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)
records that Tor egress is **not yet implemented/wired** in production code and
that existing outbound paths are direct, so they are not policy-compliant.
Until the M11 Tor implementation and fail-closed gates are verified, do not
send Internet-target/victim traffic through Pwnix; restrict operation to
isolated private labs/fixtures allowed by the policy. Docker image
registry pulls/build dependency fetches use the host Docker/network stack and
are not routed by Pwnix target-egress code; treat them as operator supply-chain
activity and use trusted networks or pre-pulled/pre-loaded caches.

## 2. Compose services, profiles, volumes and trust boundaries

### Default stack (no profile)

| Service | Purpose | Notes |
|---|---|---|
| `dind` | Docker-in-Docker engine | Image `docker:29-dind@sha256:...`; `privileged: true`; `DOCKER_TLS_CERTDIR=""`; listens on `dind-net` at `tcp://dind:2375`; healthcheck `docker info`; volume `dind-data:/var/lib/docker`; networks `dind-net`, `lab-net`. |
| `rtd` | Control-plane API + embedded static UI + `rtbackup` | Built from `docker/pwnixd.Dockerfile`; exposes `127.0.0.1:8787:8787`; `/data` bind mount; network `control`; healthcheck `wget http://127.0.0.1:8787/api/v1/health`. |
| `rtw` | Worker/engine + labs/tool orchestration | Built from `docker/pwnixw.Dockerfile`; `/data` bind mount; `DOCKER_HOST=tcp://dind:2375`; networks `control`, `dind-net`, `lab-v4-iap`; `depends_on` `dind` healthy; **no compose healthcheck** (verify with logs/metrics). |

`dind` is a privileged trust boundary. It is the only place sandbox/runner
containers should execute; do not mount the host Docker socket into `rtd`/`rtw`
or publish dind's `2375` port. The `dind-net` TCP API has no TLS in this local
compose design, so keep all networks private and do not attach untrusted host
networks.

### Profiles present in `compose.yaml`

| Profile | Services | Purpose / isolation |
|---|---|---|
| `dev` | `gotool`, `web` | Go build/test and Node test/build containers; `gotool` mounts repo at `/src` and `go-mod` and attaches to `control`, `lab-v4-iap`, `lab-v4-xenforo`; `web` mounts `./web` and `web-node-modules` on `control`. |
| `race` | `gotool-race` | CGO race-detector test runner (`CGO_ENABLED=1`). |
| `dind` | `gotool-dind` | Go tool container attached to `dind-net` for gated dind integration tests. |
| `e2e` | `web-e2e` | Playwright browser image runner; works against built static export with mocked API routes. |
| `lab` | `lab` (Juice Shop) | Loopback-published `127.0.0.1:3000`; deliberately vulnerable; ordinary bridge `lab-net` with static IPs (not `internal: true`; dind also joins `lab-net`). |
| `lab-owasp10` | `lab`, `lab-webgoat`, `lab-wrongsecrets` | OWASP Top 10 validation lab; loopback ports 3000/3101/3102 on ordinary bridge `lab-net` (not `internal: true`). |
| `lab-web` | `lab`, `lab-webgoat`, `lab-web-owasp-benchmark`, `lab-web-dvwa` | Web validation fixtures; benchmark/DVWA expose only inside `lab-web-net` (internal, no host ports). |
| `lab-research` | `lab-research-c`, `lab-research-go`, `lab-research-py`, `lab-research-fuzz` | U5 benchmark/fuzz fixture targets; internal `lab-research-net`, no host ports. |
| `lab-cloud` | `lab-cloud`, `lab-cloud-localstack` | Provider mock (`alpine` HTTP on 4566) and LocalStack 4.0.3; internal `lab-cloud-net`, no host ports. |
| `lab-apt` | `samba-ad`, `member` | Hybrid APT lab; ordinary bridge `lab-apt-net` with static IPs (not `internal: true`), no published host ports; requires operator-supplied lab passwords (fails closed when unset). |
| `qemu-windows` | `qemu-windows` | Optional QEMU Windows helper service; requires operator-provisioned image/volume. |
| `lab-v4-android` | `mobile-lab` | V4 mobile lab fixture; internal network only. |
| `lab-v4-iap` | `lab-iap` | Game/IAP fixture; loopback `127.0.0.1:18090`; internal `lab-v4-iap` plus loopback bridge `lab-v4-iap-loopback` (IP masquerade disabled). `rtw` is also attached to the `lab-v4-iap` network (reaching `http://lab-iap:8080` by default via `PWNIX_IAP_ENDPOINT`). |
| `lab-v4-xenforo` | `lab-xenforo` | XenForo-style fixture; internal only. |
| `lab-v4-xenforo-apk` | `lab-xenforo-apk` | Build-only Android WebView fixture (`network_mode: none`). |
| `crypto-lab` | `crypto-lab-evm`, `crypto-lab-solana`, `crypto-lab-bitcoin`, `crypto-lab-fixture` | V5 lazy local chain lab; internal `crypto-lab-net`, no host ports. |
| `crypto-tools` | `crypto-tools-evm`, `crypto-tools-solana`, `crypto-tools-bitcoin` | V5 chain tooling images; internal `crypto-lab-net`, no host ports. |

There is **no `scan` profile and no scanner service** in `compose.yaml`. The
optional vulnerability scan path in `./scripts/security-scan.sh --vuln`
currently records an honest skip (see
[Digest pinning § optional vulnerability scan](digest-pinning.md#10-optional-vulnerability-scan)).
Lab profiles are validation-only and deliberately vulnerable; never expose
their ports to the Internet or run them on an untrusted network.

Named volumes: `dind-data` (dind Docker state), `go-mod` (Go module cache),
`web-node-modules`, `npm-cache`, `pwnix-lab-vm-images` (host-side QEMU helper
volume). The host bind data directory is separate from these volumes.

### Global LLM system-prompt suffix

`rtw` appends an optional global system-prompt suffix to every LLM provider
call made through the gateway (all agents, all provider profiles, and all three
protocols: `openai_chat`, `anthropic_messages`, `openai_responses`). It is a
repo/provider-layer setting, independent of any IDE or agent client config.
Configuration comes from:

- `PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE` — path inside `rtw` to a UTF-8 text
  file. Compose mounts `./config/llm-system-prompt-suffix.md` read-only at
  `/etc/pwnix/llm-system-prompt-suffix.md` by default (override the host file
  with `PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_HOST_FILE`). Set this variable to an
  empty string to disable the file.
- `PWNIX_LLM_SYSTEM_PROMPT_SUFFIX` — optional inline text appended after the
  file content (separated by a blank line).

The suffix is appended after the agent's own system prompt before dispatch,
is bounded to 1 MiB, and fails config load closed on missing, unreadable,
directory, oversized, or NUL-byte input. Redacted config dumps show only
`[SET:<bytes> bytes]`. Provider capability probes (`rtd` `/api/v1/providers`
probe) do not receive the suffix.

The current default and the operator override are editable in the web UI at
**Settings → General → Global AI system prompt** (`GET`/`PUT`/`DELETE`
`/api/v1/settings/llm-prompt`). Saving a custom suffix stores it in the shared
SQLite settings table and `rtw` uses it on the next provider call without a
restart. **Reset to default** removes the override and returns to the config
file/inline default. Both `rtd` and `rtw` mount the same config file so the
UI reports the actual default loaded by the worker.

### Provider reasoning defaults

Text calls default to thinking enabled at `high`: `openai_chat` sends
`chat_template_kwargs: {"thinking": true}` with `reasoning_effort: "high"`, and
`openai_responses` sends `reasoning: {"effort": "high"}`. Append a variant
suffix to the provider profile `default_model` to override per model:
`#off` disables thinking, `#high` selects high, `#max` selects max. The suffix
is stripped before the model id is sent upstream. Anthropic/Claude adapter
wiring should use the same `high` default.

## 3. Deploy, lifecycle and status

```bash
./scripts/pwnix-docker.sh deploy   # build rtd/rtw, then start dind rtd rtw and wait
./scripts/pwnix-docker.sh up       # start existing images without rebuilding
./scripts/pwnix-docker.sh status   # docker compose -p pwnix ps
./scripts/pwnix-docker.sh logs     # follow logs for rtd rtw dind
./scripts/pwnix-docker.sh logs rtd # follow one service
./scripts/pwnix-docker.sh down     # stop/remove containers and networks, keep data
./scripts/pwnix-docker.sh build rtd rtw  # rebuild selected services
./scripts/pwnix-docker.sh fresh    # clean project resources, rebuild --no-cache, up
./scripts/pwnix-docker.sh fresh --keep-data  # keep compose named volumes
```

`up` runs `docker compose up -d --remove-orphans --wait dind rtd rtw` with the
project pinned to `pwnix`; it prints `http://127.0.0.1:8787/en/providers`.
`build` runs `docker builder prune -f --filter until=24h` (build cache older
than 24h) and `docker image prune -f` (all dangling images, regardless of age);
it never removes running containers or tagged project images. `fresh` removes
project resources first (see cleanup warnings in section 8).

## 4. Token, login and cookie management

- The operator token is stored at `/data/auth.token` in `rtd`/`rtw` (host:
  `<data dir>/auth.token`), file mode `0600`. Only `rtd` calls
  `api.LoadOrCreateToken` at startup: it generates a 64-hex-character token if
  missing, re-applies `0600`, and fails startup for existing tokens shorter
  than 32 characters. `rtw` does not read or validate `/data/auth.token` (both
  containers mount `/data`; backups include the token file).
- Print it only when needed:
  ```bash
  ./scripts/pwnix-docker.sh token
  ```
  The command requires `rtd` to be running. Do not paste the token into
  tickets, logs, screenshots, chat or committed files.
- The local web UI automatically calls same-origin
  `POST /api/v1/auth/bootstrap` to obtain the token and stores it in browser
  `localStorage` (`rt_token`); no manual token dialog is required in the
  current UI. The bootstrap route rejects cross-origin requests.
- API authentication accepts either `Authorization: Bearer <token>` or the
  `rt_token` cookie. `POST /api/v1/auth/login` with JSON
  `{"token":"<operator-token>"}` sets an `HttpOnly`, `SameSite=Strict`, path `/`
  cookie (`rt_token`); `POST /api/v1/auth/logout` (authenticated) clears it.
  The cookie has no `Secure` attribute because the default compose deployment
  serves plain HTTP on loopback; keep it loopback-only (use a trusted local TLS
  proxy if you need TLS, and do not expose 8787).
- Public routes are only `GET /api/v1/health`, `POST /api/v1/auth/bootstrap`
  (same-origin guarded) and `POST /api/v1/auth/login`. All other `/api/v1/*`
  routes require a valid bearer token or cookie; invalid/missing auth returns
  `401 unauthorized`.
- Rotate the token:
  ```bash
  ./scripts/pwnix-docker.sh rotate-token          # asks for confirmation
  ./scripts/pwnix-docker.sh rotate-token --yes    # non-interactive confirmation
  ```
  Rotation stops running `rtd`/`rtw` (unpausing paused services first), removes
  `/data/auth.token` as the container service user, starts `rtd` to generate a
  new token, and invalidates all previous tokens, cookies and sessions. If
  `rtw` was running it is left stopped; restart the stack with
  `./scripts/pwnix-docker.sh up`. Retrieve the new token with `token`.
- If a token leaks: rotate immediately, inspect/export audit events
  (`GET /api/v1/logs/events`, `GET /api/v1/logs/audit/export`) and follow
  [Secrets rotation](secrets-rotation.md#6-emergency-rotation-after-a-leak).

## 5. Health, metrics and observability

- Public liveness endpoint:
  ```bash
  curl -fsS http://127.0.0.1:8787/api/v1/health
  ```
  It returns `{"status":"ok"}`. Compose healthchecks use this endpoint for
  `rtd` and `docker info` for `dind`; `rtw` has no compose healthcheck.
- Read-only authenticated operational metrics:
  ```bash
  ./scripts/pwnix-docker.sh metrics
  ```
  This runs an authenticated `GET /api/v1/metrics/operational` using the token
  read from the container (never printed) and outputs the JSON snapshot. Direct
  API calls require `Authorization: Bearer <token>` (or the `rt_token` cookie);
  any query string is rejected with `400`.
- System UI: `/en/system` or `/vi/system` renders the read-only operational
  dashboard with manual refresh and an optional 10-second auto-refresh. It
  shows run/job/worker/approval/usage/KB/curator/report/research/capture/
  notification/L3/cloud-lab counters, security counters, event totals, event
  chain verification status (`chain_ok`), and storage sizes/counts. No mutating
  controls are present on the System page.
- Key metrics to watch: `events.chain_ok` (must be true), `workers.expired_leases`,
  `jobs` by status/failures, `approvals`, `capture.dataset_blobs`,
  `storage.data_dir_bytes`, `storage.disk_free_bytes`, `storage.logs_bytes`,
  `storage.backups_bytes`, `storage.dataset_blobs_bytes`, plus phase-specific
  counters. See [Reporting, stats and logs](reporting-stats-logs.md) for report/
  stats/logs APIs and UI details.
- Logs: `rtd` writes `rtd.jsonl` and `rtw` writes `rtw.jsonl` under
  `PWNIX_LOG_DIR` (default `/data/logs` inside the containers), rotating by
  `PWNIX_LOG_MAX_MB` (default 10 MiB) and `PWNIX_LOG_MAX_FILES` (default 5
  total files). Compose logs: `./scripts/pwnix-docker.sh logs`. UI: `/en/logs`
  or `/vi/logs`; API: `GET /api/v1/logs/system` (allowlisted files/bounded tail)
  and `GET /api/v1/logs/system/export?file=<name>` (bounded export, 16 MiB cap).
- Audit chain: append-only `events` are hash-chained. Verify and inspect with
  `GET /api/v1/logs/events` (returns `{data, verify:{ok,error}}`) and export with
  `GET /api/v1/logs/audit/export` (JSONL, appends a sanitized
  `audit_log_exported` event after the query; headers include
  `X-Audit-Verify-Ok`, `X-Audit-Truncated`, `X-Audit-Exported`). If
  `chain_ok`/`verify.ok` is false, follow
  [Troubleshooting § metrics chain_ok false](troubleshooting.md#7-metrics-shows-chainok-false-audit-chain-verification-failure).

## 6. Upgrading

1. **Back up first** and keep a copy off-host:
   ```bash
   ./scripts/pwnix-backup.sh create
   ./scripts/pwnix-backup.sh export <archive-name> ~/private/<archive-name>
   ```
   Use a passphrase file mode `0600`/`0400` via
   `PWNIX_BACKUP_PASSPHRASE_FILE`, or enter the passphrase interactively. See
   [Backup, restore and retention](backup-restore-retention.md).
2. **Review and verify image pins** for the new revision:
   ```bash
   ./scripts/resolve-image-pins.sh   # read-only; needs Docker + registry access
   ./scripts/verify-image-pins.sh    # must pass before building
   ```
   Compare resolved digests with committed references; never hand-edit digests
   to guessed values. See [Digest pinning](digest-pinning.md).
3. **Build and start**:
   ```bash
   ./scripts/pwnix-docker.sh build rtd rtw
   ./scripts/pwnix-docker.sh up
   # or simply: ./scripts/pwnix-docker.sh deploy
   ```
   `rtd` and `rtw` open the SQLite store with embedded goose migrations that run
   automatically on open (`store.Open` validates migration ordering then applies
   pending migrations). There is no separate manual migration command. A newer
   binary migrates the live database forward.
4. **Verify** after startup:
   - `curl -fsS http://127.0.0.1:8787/api/v1/health`
   - `/en/system` or `/vi/system` loads and `events.chain_ok` is `true`
   - `./scripts/pwnix-docker.sh metrics` succeeds and shows expected counters
   - `./scripts/pwnix-docker.sh logs rtd rtw` has no startup errors
   - logs/audit chain: `GET /api/v1/logs/events` shows `verify.ok=true`; export
     audit JSONL if needed for the change record
   - retention policy/UI settings survived and expected backups exist
   - UI/API smoke checks for the changed surface.
5. **Note on backup/schema compatibility:** after the new binary migrates the
   database to a newer schema, restoring a pre-upgrade backup with the new
   binary fails closed with a schema version mismatch (by design; no silent
   migration on restore). Keep the previous binary/images if you need to roll
   back to an older backup.

## 7. Rollback

The stack must be stopped before restore. The restore script refuses if `rtd`
or `rtw` is running, paused or restarting.

1. Stop services:
   ```bash
   docker compose -p pwnix stop rtd rtw
   ```
   `rtw` must be stopped as well; leave `dind` running or stop it separately if
   desired. Use `-p pwnix` (or export `COMPOSE_PROJECT_NAME=pwnix`) so you stop
   the same project the backup wrapper targets.
2. Ensure the chosen archive is available under `/data/backups/` (for example
   copy an off-host exported `.rtbak` into the host data dir with mode `0600`).
   Restore with `--force` to move conflicting managed entries aside:
   ```bash
   ./scripts/pwnix-backup.sh restore /data/backups/<archive>.rtbak --force
   ```
   `--force` moves existing managed entries to
   `/data/.restore-old-<UTC>/` (with `.1`, `.2`, ... suffix if needed) before
   installing the restored files. Without `--force`, restore fails if managed
   entries exist. The wrapper prints the plain `rtbackup` restore summary:
   `restore ok: files=<N> bytes=<N> schema=<N> events=<N> preserved_old=<N>`.
   The extra JSON fields (`provider_keys_verified`,
   `notification_channels_verified`, `dataset_blobs_verified`,
   `old_entries_preserved`) are available only from a direct
   `rtbackup restore --json`; `pwnix-backup.sh restore` accepts only `--force`.
3. If the rollback crosses a schema/upgrade boundary, run the **matching old
   binary/image** for the restored database schema. Rebuild from the previous
   revision (or load/retag the previously saved local images for
   `pwnix-rtd`/`pwnix-rtw`) and verify its pinned images before starting.
   Image/digest rollback means restoring the previous commit's pin manifest
   and Dockerfiles and building/loading those exact images; do not run a newer
   binary against an older restored schema.
4. Start and verify:
   ```bash
   docker compose -p pwnix up -d --wait dind rtd rtw
   curl -fsS http://127.0.0.1:8787/api/v1/health
   ./scripts/pwnix-docker.sh metrics
   ```
   Check `events.chain_ok`, logs, UI and audit chain verification. After you
   have verified the restored data, remove the preserved old entries
   (`/data/.restore-old-*`) from the container/host; they can contain secrets.
   Do not delete them before verification succeeds.

See [Backup, restore and retention](backup-restore-retention.md#6-restore-procedure)
for validation details and `.restore-old-*` cleanup guidance.

## 8. Backup, restore and retention quick reference

```bash
./scripts/pwnix-backup.sh create [--out /data/backups/<name>.rtbak] [--no-logs] [--json]
./scripts/pwnix-backup.sh list
./scripts/pwnix-backup.sh export <archive-name> [dest]
./scripts/pwnix-backup.sh verify /data/backups/<name>.rtbak [--json]
./scripts/pwnix-backup.sh drill [--work-dir /tmp/...|/data/...] [--json]
./scripts/pwnix-backup.sh retention [--dry-run|--apply] [--json]
./scripts/pwnix-backup.sh restore /data/backups/<name>.rtbak [--force]
```

The policy is configured in **Settings → Retention**
(`/en/settings/retention`, `/vi/settings/retention`) or via
`GET/PUT /api/v1/settings/retention` and queued with
`POST /api/v1/retention/run`; the periodic scheduler runs in `rtw` every
`PWNIX_RETENTION_TICK_SECONDS` (default 3600; `0` disables ticks). Defaults:
artifact/orphan days 30, keep newest 7 backups, max backup age 30 days, rotated
log age 30 days, KB pending cleanup disabled (0), report pruning disabled (0),
schedule enabled. Zero disables the corresponding cleanup. Always preview
before applying; see
[Backup, restore and retention](backup-restore-retention.md).

## 9. Resource cleanup warnings

```bash
./scripts/pwnix-docker.sh clean [--yes] [--keep-data] [--system]
./scripts/pwnix-docker.sh fresh [--keep-data]
```

- `clean` removes compose containers, networks and project named volumes
  (`dind-data`, `go-mod`, `web-node-modules`, `npm-cache`, and compose-declared
  volumes) unless `--keep-data`; removes locally built project images
  (`pwnix-rtd`, `pwnix-rtw`, `pwnix-gotool`); runs builder prune and dangling
  image prune. **The host bind data directory (`./data` or
  `PWNIX_HOST_DATA_DIR`) is always preserved**, but still back it up before
  cleanup.
- `clean --system` additionally runs `docker system prune -af --volumes`, which
  removes **all** unused Docker images, volumes, containers and build cache on
  the machine, including other projects. Use only when you intend a machine-wide
  prune.
- `fresh` runs `clean --yes` (or `clean --yes --keep-data` with
  `--keep-data`), rebuilds `rtd`/`rtw` with `--no-cache`, then starts the stack.
- `down` removes containers/networks and keeps data and named volumes.
- Stop lab profiles individually (for example `./scripts/owasp-lab.sh down`
  or `docker compose -p pwnix --profile lab stop lab`) rather than global `down` when
  other work is running.

## 10. Escalation

For failures, see [Troubleshooting](troubleshooting.md). For credential
compromise, see [Secrets rotation](secrets-rotation.md). For first-response
containment, evidence handling, restore/escalation steps and prohibited
actions, follow the
[Incident response and safety SOP](incident-safety-sop.md); verify required
checks against the [Security test matrix](security-test-matrix.md). For chain
verification failure or suspected tampering, stop writes, preserve the data
directory/audit export, and restore from a verified backup; do not edit the
database or event chain.
