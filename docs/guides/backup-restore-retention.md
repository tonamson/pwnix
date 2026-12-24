# Backup, Restore and Retention

This guide covers encrypted `.rtbak` backups, restore validation/drills, and
the U6 retention policy with reference-checked safe cleanup. It matches
`internal/backup`, `internal/store/backup.go`, `internal/retention`,
`cmd/pwnixbackup` and the wrapper scripts in `scripts/`.

Related: [Operator runbook](operator-runbook.md),
[Secrets rotation](secrets-rotation.md),
[Troubleshooting](troubleshooting.md),
[Training data pipeline (U7)](training-data-pipeline.md),
[Notifications and gadget chains (U8)](notifications-and-gadget-chains.md)
and [CVE curator and knowledge base](cve-curator-kb.md).

**Compose project name:** `scripts/pwnix-backup.sh` pins
`COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-pwnix}` by default, and its
restore guard inspects `rtd`/`rtw` in that project. Raw `docker compose`
commands in this guide use `-p pwnix` so they target the same stack/volumes.
Bare `docker compose` from another checkout/worktree derives a different
project name from the directory and can miss running services (letting restore
proceed while another stack writes `/data`) or target the wrong containers;
export `COMPOSE_PROJECT_NAME=pwnix` or pass `-p pwnix` consistently. Scripts
that do not pin a project (for example `verify-image-pins.sh`,
`repro-build-check.sh`, `race-tests.sh`) follow `COMPOSE_PROJECT_NAME` or the
checkout directory name as well.

## 1. What is backed up and what is excluded

The backup is created from the live `PWNIX_DATA_DIR` (`/data` in the compose
stack) by `rtbackup create`. Managed archive entries are:

| Entry | Details |
|---|---|
| `rt.db` | Consistent SQLite snapshot via `VACUUM INTO` (with integrity check), taken without running migrations on the source. It contains all database tables, including provider/intel keys, vault credentials (including cloud credentials sealed under `credentials.secret_encrypted` with scope metadata in `cloud_account_scopes`), U4 report/PoC metadata, U5 research metadata, U7 trajectory/knowledge/dataset metadata, U8 `notification_channels` (including `bot_token_encrypted`), notification deliveries/chains and append-only audit events. |
| `master.key` | The 32-byte raw master key, archived so the restored data can decrypt sealed secrets and U7 blobs. It is inside the encrypted archive only. |
| `auth.token` | Operator auth token file contents (validated non-empty). |
| `artifacts/` | Regular files under `artifacts/` (report exports, PoC packages, KB/research/evidence artifacts). 64-hex-named content files are validated against their content SHA-256; mismatches fail creation. |
| `reports/` | Regular files under `reports/` (any managed report files), byte-preserved. |
| `logs/` | `rtd.jsonl`/`rtw.jsonl` and their rotated files matching `(rtd|rtw).jsonl.*` when logs are included (default `--include-logs=true`; `--no-logs`/`--include-logs=false` excludes them). |
| `datasets/objects/<64hex>` | Reserved U7 dataset-blob path under `PWNIX_DATASET_DIR` (default `<data dir>/datasets`). U6 backup/restore validation/retention/metrics scan, archive and validate it when present, but no non-test production writer currently populates this directory (`cmd/pwnixexport` writes its encrypted manifest blob under `PWNIX_TRAJECTORY_BLOB_DIR/objects` and dataset JSONL/manifest outputs under the dataset directory). Other regular files under the dataset dir (except the `objects` directory itself, which is handled specially) are also archived. |
| `blobs/objects/<64hex>` | U7 encrypted trajectory/capture blobs from `PWNIX_TRAJECTORY_BLOB_DIR` (default `<data dir>/blobs`). Other regular files under the blob root are also archived. |
| Any other managed regular file/dir | Other regular files/directories under the data dir, except the excluded names below. |

Explicitly **excluded / rejected**:

- `rt.db-wal`, `rt.db-shm`, `rt.db-journal` (the snapshot is a standalone DB
  file; WAL/SHM are not archived).
- `backups/` (never recursively archived), `tmp/`, `.tmp`.
- Temporary/staging names (`.restore-*`, `.rtbackup-*`, `.artifact-*`,
  `.blob-*`, `.master.key-*`, `.rt.db-*`) and `.restore-old-*` directories.
- Symlinks, non-regular files, and paths that are not clean relative paths;
  creation fails closed instead of following them.
- Passphrases and operator credentials never go into the archive or command
  arguments. Do not place a passphrase file under `/data`: other managed files
  under the data directory can be archived.

The archive is always encrypted. **Losing the passphrase makes the archive
unrecoverable**; Pwnix has no passphrase recovery or escrow.

## 2. Encryption format and passphrase management

Archive format (`RTBAKV1`):

- Fixed header: magic `RTBAKV1`, 32-byte random salt, 4-byte PBKDF2 iteration
  count, 4-byte chunk size, 12-byte base nonce.
- Key derivation: PBKDF2-HMAC-SHA256, default 210000 iterations
  (`--kdf-iterations` range 10000..10000000), 32-byte key.
- Encryption: AES-256-GCM in length-prefixed chunks (default 1 MiB; header
  chunk size validated 1024..16 MiB). Each chunk nonce is derived from the
  base nonce plus the chunk index; AAD binds the header, chunk index and
  final-chunk flag.
- Plaintext stream: gzip(tar). It contains `manifest.json` (manifest schema
  version 1; `tool_version` `pwnix-rtbackup/1`; database schema version;
  entries with path/size/SHA-256/kind; total bytes) plus the managed entries.
- Size caps: 2 GiB per entry, 16 GiB total archive payload, 16 MiB manifest,
  200000 entries. Archive files are written atomically and published with
  mode `0600`; backups are never compressed/encrypted with `master.key`
  instead of the passphrase.

Passphrase rules and handling:

- Minimum 12 bytes/characters; maximum 1 MiB; trailing CR/LF is trimmed by
  `rtbackup`. Empty/missing/too-short passphrases fail closed.
- The wrapper `scripts/pwnix-backup.sh` accepts a passphrase only by:
  - interactive prompt twice with no echo (must match and be at least 12
    characters), or
  - the host file named by `PWNIX_BACKUP_PASSPHRASE_FILE`: an absolute or
    caller-relative regular non-symlink file, non-empty, at most 1 MiB, with
    mode `0600` or `0400`.
- The wrapper unsets passphrase environment variables before invoking Docker
  and streams the passphrase to `rtbackup` over stdin
  (`--passphrase-stdin`). Passphrases are never accepted as command-line
  values, never placed in container env, and are redacted from error messages.
- Manual `rtbackup` accepts `--passphrase-file <host/container path>` or
  `--passphrase-stdin` (or `PWNIX_BACKUP_PASSPHRASE_FILE` if invoked directly).
  Prefer stdin redirected from a mode-0600 host file so the secret never
  appears in argv:

  ```bash
  docker compose -p pwnix run --rm --no-deps -T --entrypoint rtbackup rtd \
    verify /data/backups/<archive>.rtbak --passphrase-stdin \
    < ~/.config/pwnix/backup.pass
  ```

- Store the passphrase in a password manager or a separate mode-0600 file,
  **separate from the backups and outside `/data`**. Never commit it, email it,
  put it in shell history, or pass it in `docker compose`/`rtbackup` args.
- Create a new passphrase file safely if needed:
  ```bash
  umask 077
  printf '%s\n' '<dummy-passphrase-placeholder>' > ~/.config/pwnix/backup.pass
  chmod 600 ~/.config/pwnix/backup.pass
  # Replace the dummy placeholder with a real random passphrase from your
  # password manager. Do not use the placeholder.
  ```

## 3. Wrapper commands: `scripts/pwnix-backup.sh`

All commands run Docker via compose and operate on `/data` and
`/data/backups` inside the `rtd` image. `scripts/pwnix-docker.sh backup` is an
alias for `create`, and `scripts/pwnix-docker.sh restore` is an alias for
`restore`.

```text
usage: ./scripts/pwnix-backup.sh <command> [args]

create [--out <container-path>] [--no-logs] [--json]
  Create an archive (default /data/backups/rt-backup-<UTC>.rtbak).
  --out must be an absolute safe path under /data ending in .rtbak.

export <archive-name> [dest]
  Copy /data/backups/<archive-name> to a host file with mode 0600.
  archive-name must match ^rt-backup-[0-9TZ-]+\.rtbak$ (basename only).
  Default dest: <repo>/backups/<archive-name>; a relative dest resolves
  against the caller's current directory.

list
  List rt-backup-*.rtbak archives in /data/backups with byte sizes.

verify <archive-path-in-container> [--json]
  Verify archive encryption, manifest, entry hashes/sizes and paths.

restore <archive-path-in-container> [--force]
  Restore into /data. Requires rtd and rtw to be stopped (script refuses
  running, paused or restarting services; there is no override).
  --force preserves conflicting managed entries under .restore-old-<UTC>/
  before restoring.

drill [--work-dir <container-path>] [--json]
  Create + verify + restore a fresh backup into temporary directories
  (does not modify the live data dir).

retention [--dry-run|--apply] [--json]
  Run the stored retention policy. Default is --dry-run; --apply deletes.
```

Details and defaults:

- `create` defaults to `/data/backups/rt-backup-<YYYYMMDDTHHMMSSZ>.rtbak`.
  `--out` is validated as an absolute safe path under `/data/` ending in
  `.rtbak`; existing files are not overwritten by the wrapper (`rtbackup
  create --force` exists for manual use but `pwnix-backup.sh create` does not
  pass it). `--no-logs` maps to `--include-logs=false`. `--json` prints a
  sanitized JSON summary and adds the archive path field.
- `list` only lists regular `rt-backup-*.rtbak` files in `/data/backups`; it
  works even if `rtd` is not running (uses `compose run --rm --no-deps rtd`).
- `export` validates the archive basename with
  `^rt-backup-[0-9TZ-]+\.rtbak$`, writes through a temp file with mode `0600`,
  refuses a directory destination, and fails if the archive is empty/missing.
  The default destination is `<repo>/backups/<archive-name>` (gitignored).
- `verify` requires the archive path to be an absolute safe path under
  `/data/`; it does not require `rtd`/`rtw` to be running. It verifies archive
  authentication/manifest/hashes/paths; full database/key checks happen during
  restore/drill.
- `restore` checks for running/paused/restarting `rtd` or `rtw` services and
  refuses with instructions to stop them. It does **not** stop services for
  you.
- `drill` `--work-dir` must be under `/tmp/` or `/data/` with safe path
  components; default is `/tmp/rt-drill-<UTC>`. Temporary drill directories are
  removed on exit.
- `retention` cannot combine `--dry-run` and `--apply`; omitted mode is
  dry-run. It runs `rtbackup retention --data-dir /data`.

## 4. Manual `rtbackup` CLI

`rtbackup` is baked into the `rtd` and `rtw` images
(`docker/pwnixd.Dockerfile`, `docker/pwnixw.Dockerfile`). Global `--json` may
appear before or after the subcommand. Help:

```bash
docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd --help
docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd help create
docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd help verify
docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd help restore
docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd help drill
docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd help retention
```

Subcommands and flags:

```text
rtbackup create --data-dir DIR [--out FILE | --backup-dir DIR] [--force]
               [--include-logs=true|false] [--kdf-iterations N]
               [--passphrase-file FILE | --passphrase-stdin] [--json]

rtbackup verify <archive> [--passphrase-file FILE | --passphrase-stdin] [--json]

rtbackup restore <archive> --data-dir DIR [--force]
                  [--passphrase-file FILE | --passphrase-stdin] [--json]

rtbackup drill --data-dir DIR [--work-dir DIR]
               [--passphrase-file FILE | --passphrase-stdin] [--json]

rtbackup retention --data-dir DIR [--dry-run | --apply]
                   [--backup-dir DIR] [--log-dir DIR] [--dataset-dir DIR]
                   [--trajectory-blob-dir DIR] [--json]
```

- `create --out` and `--backup-dir` are alternatives; with neither, the
  default is `<data-dir>/backups/rt-backup-<UTC>.rtbak`. `--force` replaces an
  existing regular archive atomically via a temp file; it refuses non-regular
  targets. `--include-logs` defaults true. `--kdf-iterations` defaults to
  210000 (must be 10000..10000000). The CLI's passphrase-file validation
  requires a regular non-symlink file with mode `0600`/`0400` (or
  `--passphrase-stdin`); passphrase values are rejected as args and redacted
  from errors.
- `verify` prints/returns `files`, `total_bytes`, `schema_version`,
  `db_schema_version`, `tool_version`, `created_at` on success (`--json`
  includes `ok:true`, `action:"verify"`).
- `restore --force` moves conflicting managed entries to
  `.restore-old-<UTC>` (`.1`, `.2`, ... if collision) before swapping in
  staged entries. Direct CLI restore does not check running services itself;
  stop `rtd`/`rtw` yourself (the wrapper enforces this).
- `drill` defaults `--work-dir` to the container's system temp directory if
  omitted; it creates, verifies and restores an archive into temp dirs,
  validates restored DB/event chain/secrets/blob samples, and removes the temp
  tree. It does not change the live data dir.
- `retention` defaults to dry-run when `--apply` is absent. It opens the
  store, loads the stored retention policy (documented defaults if absent) and
  runs the same reference-checked service as the API/worker. `--backup-dir`,
  `--log-dir`, `--dataset-dir` and `--trajectory-blob-dir` default to
  `<data-dir>/backups`, `<data-dir>/logs`, `<data-dir>/datasets` and
  `PWNIX_TRAJECTORY_BLOB_DIR` or `<data-dir>/blobs`.

Examples (passphrase piped on stdin; never put the passphrase in args):

```bash
docker compose -p pwnix run --rm --no-deps -T --entrypoint rtbackup rtd \
  create --data-dir /data --out /data/backups/rt-backup-<UTC>.rtbak \
  --passphrase-stdin < ~/.config/pwnix/backup.pass

docker compose -p pwnix run --rm --no-deps -T --entrypoint rtbackup rtd \
  verify /data/backups/rt-backup-<UTC>.rtbak --passphrase-stdin \
  < ~/.config/pwnix/backup.pass

docker compose -p pwnix stop rtd rtw
docker compose -p pwnix run --rm --no-deps -T --entrypoint rtbackup rtd \
  restore /data/backups/rt-backup-<UTC>.rtbak --data-dir /data --force \
  --passphrase-stdin < ~/.config/pwnix/backup.pass
docker compose -p pwnix up -d --wait dind rtd rtw

docker compose -p pwnix run --rm --no-deps -T --entrypoint rtbackup rtd \
  drill --data-dir /data --work-dir /tmp/rt-drill-manual \
  --passphrase-stdin < ~/.config/pwnix/backup.pass

docker compose -p pwnix run --rm --no-deps --entrypoint rtbackup rtd \
  retention --data-dir /data --dry-run --json
```

Add `--json` to direct `rtbackup` invocations (`create`, `verify`, `restore`,
`drill`, `retention`) for sanitized JSON output. The `pwnix-backup.sh` wrapper
supports `--json` on `create`, `verify`, `drill` and `retention`, but **not**
on `restore` (which accepts only `--force`).

## 5. Restore validation

Before any swap into `/data`, restore validates the archive and restored
database read-only. It fails closed on any mismatch and does not call
`store.Open` or run migrations on the restored DB. Validation includes:

1. **Archive integrity/format:** `RTBAKV1` header validation (KDF iteration
   and chunk-size bounds), AES-256-GCM authentication of every chunk, AAD/header
   binding, final-chunk flag, complete stream, no trailing data, chunk caps.
2. **Manifest and entries:** strict manifest JSON (manifest schema version 1,
   required database schema version, created_at, tool version), unique clean
   relative paths with no traversal/absolute/backslash/reserved paths, no
   temp/staging paths, required entries `rt.db`, `master.key`, `auth.token`,
   entry kind/path consistency, SHA-256 and size validation for every entry,
   symlink/hardlink/special entry rejection, manifest total bytes/entry cap.
3. **Master key and auth token:** `master.key` must be a regular 32-byte file
   staged with safe permissions; `auth.token` must be a regular non-empty file
   staged with mode `0600`.
4. **Schema compatibility (fail closed):** the manifest's
   `db_schema_version` must equal the executing binary's embedded
   `store.ExpectedSchemaVersion()` (current migration series is `00030`).
   Older or newer schema versions are rejected **without migration** before the
   store is opened. Additionally, restored SQLite `goose_db_version` must have
   the expected max version and the expected version recorded as applied, and
   all required core phase tables must exist (catches stripped/rebuilt DBs).
   `PRAGMA integrity_check` must pass.
5. **Event hash chain:** all restored audit events must pass sequential
   continuity and hash-chain verification (`events` chain). A broken/tampered
   chain fails restore.
6. **Sealed-data decrypt validation:**
   - provider profile API keys and extra headers decrypt with the restored
     `master.key`;
   - notification channel bot tokens decrypt with the restored master key and
     are non-empty;
   - restored U7 encrypted blob samples (`blobs/objects` and the reserved
     `datasets/objects` path, if present) decrypt with the restored master
     key (restore validation decrypts a sample from the first existing
     `blobs/objects` or `datasets/objects` directory; `drill` samples up to
     one per directory; each sample is plaintext-hash verified, not every
     blob). `datasets/objects` is reserved/scanned/validated because no
     non-test production writer currently populates it.
   Wrong/mismatched master key, corrupted ciphertext or tampered blob headers
   fail with an encryption-key-mismatch error.

Restore output differs between plain CLI/wrapper and direct JSON:

- Plain output (direct `rtbackup restore` and `scripts/pwnix-backup.sh
  restore`, which accepts only `--force` and has no `--json` flag) prints:
  `restore ok: files=<N> bytes=<N> schema=<N> events=<N> preserved_old=<N>`.
- Direct `rtbackup restore ... --json` prints a JSON object with `ok`,
  `action`, `files`, `total_bytes`, `schema_version`, `event_count`,
  `provider_keys_verified`, `notification_channels_verified`,
  `dataset_blobs_verified` and `old_entries_preserved`. The extra verification
  fields (`provider_keys_verified`, `notification_channels_verified`,
  `dataset_blobs_verified`, `old_entries_preserved`) are JSON-only and are not
  printed by the plain wrapper output.

## 6. Restore procedure

1. **Stop the control plane** (`rtd` and `rtw`; `dind` may remain):
   ```bash
   docker compose -p pwnix stop rtd rtw
   ```
   Confirm with `./scripts/pwnix-docker.sh status` (or
   `docker compose -p pwnix ps -a`). The wrapper refuses if any `rtd`/`rtw`
   service is running, paused or restarting. Stop any lab workloads that may
   still be running first if they depend on the data.
2. **Stage the archive** in `/data/backups/` (if restoring an off-host export,
   copy it back with mode `0600`; ensure it is a regular file).
3. **Restore** using `--force` when managed data already exists:
   ```bash
   ./scripts/pwnix-backup.sh restore /data/backups/<archive>.rtbak --force
   ```
   - Without `--force`, restore fails with a target-exists error listing the
     conflicting managed entries (`rt.db`, `master.key`, `auth.token`,
     `artifacts`, `reports`, `logs`, `datasets`, `blobs`, etc.).
   - With `--force`, existing conflicts are moved to
     `/data/.restore-old-<UTC>/` (or `.1`, ... on collision) before the staged
     entries are renamed into place. If the swap fails, it rolls back moved
     entries where possible.
   - Staging happens inside `/data` (same filesystem). Restore never leaves
     staging directories after completion/failure.
   - The wrapper prints the plain summary
     `restore ok: files=<N> bytes=<N> schema=<N> events=<N> preserved_old=<N>`
     (it does not accept `--json`; use direct `rtbackup restore --json` if you
     need the JSON verification fields).
4. **Start and verify**:
   ```bash
   docker compose -p pwnix up -d --wait dind rtd rtw
   curl -fsS http://127.0.0.1:8787/api/v1/health
   ./scripts/pwnix-docker.sh metrics
   ./scripts/pwnix-docker.sh token
   ```
   The wrapper's final hint prints `docker compose up -d --wait dind rtd rtw`;
   run that with `-p pwnix` (or exported `COMPOSE_PROJECT_NAME=pwnix`) from
   another checkout/worktree. Check `/en/system` (`events.chain_ok=true`),
   logs, retention settings and representative data/UI pages. Verify the
   restored `auth.token` matches what you expect (use `token`; never share it).
   If you restored an archive from an older schema/version, use the matching
   binary as described in the
   [operator runbook rollback section](operator-runbook.md#7-rollback).
5. **Retain then remove `.restore-old-*`:** keep
   `/data/.restore-old-<UTC>/` until you have verified the restore and no
   longer need the previous data. Then remove it (it can contain old secrets):
   ```bash
   docker compose -p pwnix run --rm --no-deps --entrypoint rm rtd \
     -rf /data/.restore-old-<UTC>
   ```
   Or remove the host path if running under your host UID. Never delete it
   before verification succeeds.

`drill` runs the same create/verify/restore/validation path into temporary
directories without touching live `/data`, so use it to validate backups and
passphrases before relying on a restore.

## 7. Backup and drill cadence

- Create an encrypted backup before every upgrade, config change, data
  migration or destructive operation, and on a regular schedule appropriate to
  your engagement volume.
- Export each important backup off-host with `export` (mode `0600`) and store
  it on a separate encrypted volume/host; do not keep the only copy in
  `/data/backups` on the same machine. Keep the passphrase separate from
  backup media.
- Run `./scripts/pwnix-backup.sh drill` (or `rtbackup drill`) after changing
  backups/passphrases, after upgrades, and periodically (for example monthly)
  to prove the passphrase, archive and full restore validation path work. A
  drill validates archive integrity, schema compatibility, event chain, sealed
  provider/U8 secrets and U7 blob decryption samples.
- Periodically `verify` older archives and test off-host copy restore paths.
- Retire old archives according to your retention policy and off-host storage
  policy. Do not delete all old archives immediately after a single new backup
  until the new backup has been verified/drilled.

## 8. Retention policy and safe cleanup

Retention is configured by the operator (stored under settings key
`retention_policy`) and executed by the API/worker job or CLI. It adds no
schema and deletes only through existing tables/managed directories; the
`rtbackup retention` CLI opens the store with the current binary (so normal
embedded migrations may apply on open, just like other binaries). The
periodic scheduler runs in `rtw` when `PWNIX_RETENTION_TICK_SECONDS` (default
3600, `0` disables ticks) and the stored `schedule_enabled` flag is true; each
tick checks the flag and enqueues an apply (`dry_run=false`) retention job,
coalescing with an active lease/queued job of the same mode. A manual
`POST /api/v1/retention/run` or CLI `--apply` works even when
`schedule_enabled` is false.

### Policy fields, defaults, ranges and zero-disables

All seven fields are required on PUT; read-only response metadata
(`updated_at`, `updated_by`, `last_run`) is rejected in requests. Day values
are non-negative integers up to 3650; `backup_keep_count` is 0..100. A zero
value disables the corresponding cleanup.

| Field | Default | Range | Meaning / 0 behavior |
|---|---|---|---|
| `artifacts_orphan_days` | `30` | 0..3650 | Delete old unreferenced artifact metadata rows and their physical files, old unreferenced 64-hex files in `artifacts/`, and old unreferenced encrypted blob files in `<dataset dir>/objects` (reserved path; no current non-test production writer) and `<trajectory blob dir>/objects` (`blobs/objects`). `0` disables all of these artifact/orphan/blob cleanups. |
| `backup_keep_count` | `7` | 0..100 | Keep the newest N regular `rt-backup-*.rtbak` files in the backup directory (by mtime, name tiebreak); older ones are deleted. `0` disables count-based pruning. |
| `backup_max_age_days` | `30` | 0..3650 | Delete `rt-backup-*.rtbak` files older than the cutoff. `0` disables age-based backup pruning. |
| `logs_max_age_days` | `30` | 0..3650 | Delete rotated logs matching `^(rtd|rtw)\.jsonl\.[1-9][0-9]*$` older than cutoff; active `rtd.jsonl`/`rtw.jsonl` are never touched. `0` disables. |
| `kb_pending_days` | `0` | 0..3650 | When >0, delete old KB entries whose status is `pending` (not `ready`/`needs_review`/`stale`) and clean their unreferenced artifacts. `0` disables. |
| `report_days` | `0` | 0..3650 | When >0, prune old report-kind case items and old `report_runs`/`report_exports` rows older than cutoff except the latest report per run. `0` disables. Non-report case items/findings/evidence/PoC packages are never pruned. |
| `schedule_enabled` | `true` | bool | Controls only the periodic worker scheduler; manual runs still work when false. |

Each cleanup category is bounded per run (default max 1000 candidates). The
report/dry-run/audit payloads contain only counts/timestamps/dry-run flag, no
paths, filenames, hashes or secrets.

### Settings API and UI

- `GET /api/v1/settings/retention` → current policy plus `updated_at`,
  `updated_by`, and `last_run` (JSON `null` before any run, otherwise the
  sanitized last-run summary). Absent stored policy returns documented defaults.
- `PUT /api/v1/settings/retention` → strict full policy body (all seven fields,
  unknown/read-only/partial fields rejected with 400), persists and appends an
  audit event `retention_settings_updated` with changed field names only.
- `POST /api/v1/retention/run` → optional strict body `{"dry_run":true|false}`;
  an empty body or omitted `dry_run` means **apply** (`dry_run=false`), while
  `{"dry_run":true}` previews. Returns `202` with
  `{job_id,status:"queued",dry_run}` and appends `retention_run_requested`.
  Active queued/leased retention jobs with the same `dry_run` are coalesced.
  Returns `503` if the enqueuer is not configured; invalid body returns `400`.
- UI: **Settings → Retention** (`/en/settings/retention`,
  `/vi/settings/retention`) edits the seven fields with range hints, supports
  Preview (dry-run `true`) and Run cleanup (apply `false`), and shows the last
  run summary. The System dashboard (`/system`) is read-only.
- CLI: `./scripts/pwnix-backup.sh retention [--dry-run|--apply] [--json]` (default
  dry-run), or `rtbackup retention ...` directly. CLI dry-run mutates nothing
  and appends no event. Apply runs from the API/worker/CLI append a chained
  `retention_completed` event via the store; API dry-run jobs also append a
  sanitized `retention_completed` summary event, while the CLI dry-run does
  not.

### Safe cleanup invariants

Retention is designed to avoid deleting live/shared data:

- **Complete artifact-reference registry:** before deleting any artifact row
  or physical file/blob, the service checks an explicit registry of every
  artifact-referencing table/column across M1–M7, V2 U1–U5, U7, U8 and V4/V5
  (schema-audit tests fail if a new artifact-bearing column/JSON field is not
  registered or explicitly classified as non-artifact). Shared artifacts whose
  content/path is still referenced by any row are preserved; dangling/missing
  references are treated as referenced (fail-safe). Physical files are removed
  only when zero metadata rows and zero U7 blob references remain, and only
  when the resolved path is strictly inside the managed directory (symlinks,
  non-regular files, temp/staging names and path escapes are skipped/refused).
- **U7 blobs:** encrypted trajectory/capture `objects/<64hex>` files under
  `blobs/objects` (and the reserved `datasets/objects` path when present) are
  only deleted when unreferenced and older than `artifacts_orphan_days`; blobs
  referenced by U7 tables or artifact metadata are preserved. Shared blobs are
  preserved until the last reference is gone. No non-test production writer
  currently populates `datasets/objects`; `cmd/pwnixexport` writes its
  manifest blob under `blobs/objects`.
- **Shared artifacts:** two artifact rows or an artifact plus a KB/session/
  report/etc. row sharing SHA-256/path prevent physical deletion until all
  references are gone.
- **Audit immutability:** audit `events`, `rtnet_audit_cursors`, runs,
  checkpoints, active artifacts, credentials, notification channels/tokens,
  notification deliveries, finding chains/steps, non-report case items,
  findings, evidence and `poc_packages` are never pruned by retention.
  Deletion of KB/report rows happens inside one database transaction, with
  physical file deletions only after commit; apply leaves `VerifyEventChain`
  passing and appends the chained `retention_completed` event.
- **Backup/log safety:** only regular files with strict allowlisted names in
  the configured backup/log directories are considered; symlinks and active log
  files are never touched.
- **Dry-run parity:** `Plan`/dry-run runs the same database changes inside a
  transaction that is rolled back and performs no filesystem deletions, so its
  counters match an apply on the same state.

### Directory configuration notes

The container defaults are `/data/datasets`, `/data/blobs`, `/data/logs` and
`/data/backups` (matching `compose.yaml` env passthrough for `rtw`). If you
override `PWNIX_DATASET_DIR`, `PWNIX_TRAJECTORY_BLOB_DIR` or `PWNIX_LOG_DIR`,
they must be absolute and visible inside the container (under `/data` or a
mounted path). `scripts/pwnix-backup.sh` runs through `rtd`, whose compose
environment does not define those three variables; to back up or retain
non-default directories, pass matching env vars to the `rtd` run (for example
`docker compose -p pwnix run --rm -e PWNIX_DATASET_DIR=/data/... ...`) or use the
manual `rtbackup` flags. Prefer keeping all managed data under `/data`.

## 9. Off-host storage guidance

- Export completed archives with
  `./scripts/pwnix-backup.sh export <archive-name> <dest>` (mode `0600`).
- Copy exported archives to a separate encrypted volume/host or trusted backup
  system; verify at least one off-host copy and keep multiple generations
  within your retention window.
- Keep the backup passphrase in a separate secret manager from the archive
  storage. Encrypt the storage volume at rest in addition to the archive
  encryption.
- Never commit archives, passphrases, or decrypted data; never attach them to
  tickets/chat. Restrict retrieval of backups to authorized operators.
- To restore from an off-host copy, place the `.rtbak` back under
  `/data/backups/` as a regular `0600` file (or mount it read-only under
  `/data/` and use a safe `/data/...` path) and follow the restore procedure.
