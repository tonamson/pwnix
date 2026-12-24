# Upgrade, Preflight, Migration Plan and Restore-Based Rollback

This guide covers production-hardening Task 4: read-only upgrade preflight,
read-only migration planning, safe `pwnixops migrate`, and the encrypted
backup/restore rollback workflow. It builds on the U6 backup format/scripts
and does not create a second backup format, pin list or retention policy.

Related guides: [Backup, restore and retention](backup-restore-retention.md),
[Operator runbook](operator-runbook.md),
[Digest pinning](digest-pinning.md),
[Secrets rotation](secrets-rotation.md),
[Troubleshooting](troubleshooting.md) and
[Certification](certification.md).

**Actual names:** the operator CLI is `cmd/pwnixops` (binary `pwnixops`;
some planning text calls the same binary `rtops`). The U6 backup CLI is
`rtbackup` (`cmd/pwnixbackup`) and its wrapper is
`scripts/pwnix-backup.sh`. `pwnixops` is built into the `rtd` image alongside
`rtbackup` so migrations and post-restore verification run in one container
against `/data`.

**Compose project name:** `scripts/pwnix-upgrade.sh`,
`scripts/pwnix-rollback.sh`, `scripts/pwnix-backup.sh` and
`scripts/pwnix-docker.sh` default `COMPOSE_PROJECT_NAME=pwnix` and honor an
explicit value. `pwnix-upgrade.sh` and `pwnix-rollback.sh` use
`docker compose -p "$PROJECT"` for their own calls and pass the project via
`COMPOSE_PROJECT_NAME` to `scripts/pwnix-backup.sh`. Use the same project name
consistently (especially for disposable drills such as
`COMPOSE_PROJECT_NAME=rt-ops-upgrade-test`).

**No new migration:** Task 4 adds no schema change. The latest migration is
still `00030_v2_notifications_chains.sql`; the next free number is `00031`.
Applied migrations are never edited and no down migrations are used.

**Mandatory Tor-only Internet target egress:** these operational scripts do
no target/Internet traffic. Pwnix still has no Tor implementation and
production/Internet-target sign-off remains blocked until M11 lands and
re-certification passes; see the operator runbook's Tor-only policy section.
Use this workflow for private/internal lab and fixture deployments only until
then.

## 1. `pwnixops preflight`

Run from the repo root or inside the `rtd` container:

```bash
pwnixops preflight --json
# or from the repo root without installing the binary:
docker compose -p pwnix run --rm --no-deps --entrypoint pwnixops rtd preflight --json
```

Flags:

- `--json`: emit one sanitized `PreflightReport` object (`ok`,
  `schema_version`, `pending`, `checks`). No paths, DSNs, keys, tokens,
  passphrases, SQL text or raw errors are emitted.
- `--require-backup-fresh`: make a missing/stale encrypted backup archive a
  failing `backup_age` check (default is a non-fatal `warn`).
- `--mode local|production`: validate the selected deployment mode before
  loading config (same behavior as `ops-config-check.sh --mode`).
- `--repo-root DIR` (or `PWNIX_REPO_ROOT`): run the U6
  `hardening.CheckImagePins` check against a repository root when available.
  In a container without repo sources the `pinned_images` check is truthfully
  `skipped`; run `scripts/verify-image-pins.sh` separately when operating a
  built image.
- `--help`.

Exit codes: `0` all checks pass (warnings/skips allowed), `2` invalid
configuration/usage, `3` environment/check failure.

Checks (statuses are `ok`, `warn`, `fail`, `skipped`):

| Check | Meaning |
|---|---|
| `config` | `Config.ValidateProduction` (local mode is a no-op; production enforces single-operator ack, no insecure lab endpoints, non-debug logs, loopback/TLS HTTP address, safe paths). |
| `data_dir`, `db_dir`, `log_dir` | Real non-symlink writable directories (probe unless `PWNIX_OPS_PREFLIGHT_RO=1`). |
| `master_key`, `auth_token` | Existing regular non-symlink files with mode `0600` or `0400` (owner-readable, no group/other permission bits), readable; master key is 32 bytes and valid for `secrets.New`; token is non-empty. Contents are never printed. |
| `db_integrity` | `PRAGMA quick_check` on a raw read-only SQLite connection (`ops.OpenReadOnlyDB`, never `store.Open`). |
| `schema_version` | Current goose version compared with the embedded target (`store.ExpectedSchemaVersion`). Newer or unknown/inconsistent schema fails closed. Older known schema is a `warn` (pending upgrade). |
| `migrations_pending` | Pending embedded migration versions from the read-only plan (`warn` when pending, `fail` when schema is unknown/newer). |
| `active_runs`, `active_jobs` | Fails when any run is `queued/running/pausing/paused/stopping` or any job is `queued/leased`; upgrades abort on active work. |
| `backup_age` | Newest regular `rt-backup-*.rtbak` in `<DataDir>/backups` (or `BackupDir`) compared with the default 24h window (`warn` by default, `fail` with `--require-backup-fresh`). |
| `disk_free` | Free space on the data directory filesystem (minimum 512 MiB; `skipped` where the platform probe is unsupported). |
| `pinned_images` | U6 pin verification result from `hardening.CheckImagePins` or a precomputed result (`skipped` when unavailable). |
| `lab_markers` | Fails on `PWNIX_ENV=lab|test`, `PWNIX_TEST_MODE` truthy, `AllowInsecureLabEndpoints`, or non-empty `lab_settings.allowed_lab_profiles_json`/`enabled_services_json`. |
| `event_chain` | Read-only verification of the append-only `events` hash chain (`store.VerifyEventChainReadOnly`). |
| `evidence_custody` | Read-only V4/V5 check: `target_evidence` artifact references exist in `artifacts`, and every existing per-capture custody chain hashes/links monotonically (`domain.EvidenceCustodyHash`). |

Preflight is strictly read-only against the database: it selects only
`goose_db_version`, `settings`/counters, `lab_settings`, `runs`, `jobs`,
`events` and evidence metadata through a `mode=ro` handle, and does not run
migrations.
The optional directory write probe creates/removes a temporary file only when
the directory is writable.

## 2. `pwnixops migrate-plan`

```bash
pwnixops migrate-plan --json
# example from repo root:
docker compose -p pwnix run --rm --no-deps --entrypoint pwnixops rtd migrate-plan --json
```

Prints `{current, target, pending, unknown}` (with `pending` always a JSON
array). It opens the database read-only and queries `goose_db_version`; it
never calls `store.Open` and never applies migrations.

- Known up-to-date schema: exit `0`, `unknown=false`, `pending=[]`.
- Known older schema: exit `0`, `unknown=false`, `pending=[...]` (read-only
  plan; no migration performed).
- Unknown/corrupt/missing version table, inconsistent applied versions, or
  newer schema (`current > target`): `unknown=true`, exit `3`.
- Invalid usage/configuration: exit `2`.

## 3. `pwnixops migrate`

```bash
pwnixops migrate --confirm --require-backup-fresh --json
```

`migrate` is the only Task 4 command that can mutate the schema. It:

1. Requires `--confirm` (otherwise exit `2`, `confirmation_required`).
2. Computes the read-only migration plan first; unknown/newer schema or an
   unavailable database exits `3` without mutation (`newer_schema` /
   `unknown_schema`).
3. Returns `migrated=false` idempotently when `pending` is empty (no
   `store.Open`).
4. Runs `Preflight` (with `--require-backup-fresh` when passed) before any
   mutation; a failed preflight exits `3` (`preflight_failed`) without
   calling `store.Open`.
5. Applies pending embedded migrations with `store.Open` (goose Up only; the
   existing migration sequence/predecessor guard runs). No migration files
   are edited and no down migrations exist.
6. Re-opens the database read-only to verify `current == target`,
   `pending == []`, `unknown == false`; otherwise exits `3`
   (`migration_verification_failed`). Output is sanitized JSON
   (`current_before`, `target`, `current_after`, `pending_before`,
   `migrated`, `unknown`, `error` code only).

`migrate-plan` and `preflight` never mutate the schema; only `migrate` does
after the checks above.

Standalone `pwnixops migrate` requires services to be stopped by the operator
first (it does not stop containers itself). Use `scripts/pwnix-upgrade.sh` for
the coordinated stop/migrate/start flow. Preflight observes active runs/jobs at
check time only; avoid writes or starting new work between preflight and the
service stop, because a run/job created in that window is not re-checked by
`migrate` itself.

## 4. Upgrade script

```bash
./scripts/pwnix-upgrade.sh --help
./scripts/pwnix-upgrade.sh \
  --backup-passphrase-file /secure/path/backup.pass \
  --confirm
```

Required flags: `--backup-passphrase-file PATH` and (for non-interactive use)
`--confirm`. The passphrase file rules match U6: caller-relative or absolute
path, regular non-symlink file, mode `0600` or `0400`, non-empty, at most
1 MiB. The passphrase contents are never read/passed in script arguments or
container env: the path is handed only to `scripts/pwnix-backup.sh`, which
validates it and streams the bytes to `rtbackup --passphrase-stdin`.

Sequence (strict mode, cleanup traps, `COMPOSE_PROJECT_NAME`/`-p`):

1. Read-only `pwnixops preflight --json` (structural checks; no mutation).
2. Create a fresh encrypted U6 archive with
   `scripts/pwnix-backup.sh create --json` (RTBAKV1 format; no changes to U6
   scripts/format). The archive path is parsed and validated under
   `/data/backups/rt-backup-*.rtbak`.
3. Re-run `pwnixops preflight --require-backup-fresh --json` so the upgrade
   only proceeds with a fresh backup and no active work. *Adaptation from the
   plan wording:* the `--require-backup-fresh` check runs after the backup is
   created, because a first upgrade cannot have a fresh backup before the
   upgrade backup exists; the structural preflight still runs first.
4. Set mutation state, stop `rtw`, then stop `rtd` (stopping the API as well
   as the worker avoids old code serving a migrating schema).
5. Run `pwnixops migrate --confirm --require-backup-fresh --json` in one
   `rtd` container (`--entrypoint pwnixops`, no host Go).
6. Start `dind rtd rtw` with `docker compose up -d --remove-orphans --wait`,
   verify `GET /api/v1/readyz` (`{"status":"ok"}`), run `preflight --json`
   (DB integrity, schema, chain, evidence custody) and `migrate-plan --json`
   requiring `current == target`, `pending=[]`, `unknown=false`.
7. Any failure after mutation begins invokes `scripts/pwnix-rollback.sh` with
   the same passphrase file and created archive path, via an exit trap and
   explicit failure handling. Failures before mutation (preflight/backup)
   never restore or touch data.

The upgrade script does not build or pull images itself: rebuild/deploy the
new release images appropriately before running it, and keep the previous
release image available for an old-schema rollback (see limitations).

## 5. Rollback script

```bash
./scripts/pwnix-rollback.sh --help
./scripts/pwnix-rollback.sh \
  --backup-passphrase-file /secure/path/backup.pass \
  --confirm
# optional explicit archive (container path):
./scripts/pwnix-rollback.sh \
  --backup-passphrase-file /secure/path/backup.pass \
  --archive /data/backups/rt-backup-<UTC>.rtbak \
  --confirm
```

Rollback is restore-based only; **no down migrations are run**. Sequence:

1. Select the explicit `--archive` (validated under `/data/backups/`) or the
   latest `rt-backup-*.rtbak` reported by `scripts/pwnix-backup.sh list`.
2. Compute the archive SHA-256 inside the `rtd` image (`sha256sum`) and print
   the archive basename and `backup sha256: <hex>` as the rollback record
   (capture this output in the change/audit record; no passphrase is printed).
3. Stop `rtw` and `rtd` (U6 `restore` refuses while they are running/paused/
   restarting).
4. Verify the archive with `scripts/pwnix-backup.sh verify <archive> --json`.
   Note: rollback stops services before archive verification so U6 restore is
   not blocked by a running service; if verification fails, live data is
   unchanged and services remain stopped for operator recovery.
5. Restore with `scripts/pwnix-backup.sh restore <archive> --force`. U6
   restore validates archive/encryption, schema/DB integrity, event hash
   chain, sealed key/channel decryption and dataset blob sample in a staging
   area before swapping; conflicting managed entries are preserved under
   `.restore-old-<UTC>/` by U6 and this script never deletes those directories.
6. Start `dind rtd rtw` with `--wait`, check `/api/v1/readyz`, run
   `pwnixops preflight --json` (DB quick_check, schema, event chain, evidence
   custody) and `pwnixops migrate-plan --json` requiring current schema
   (`current==target`, `pending=[]`, `unknown=false`).
7. Print the final verified line including archive basename and SHA-256.

Failure behavior is fail-closed: if verification/restore fails, live data is
left as staged/restored by U6 (U6 validation happens before swap) and services
remain stopped with an explicit error; the operator can retry or inspect
`.restore-old-*` and backups manually. Never delete `.restore-old-*` during
recovery.

## 6. Limitations and truthful scope

- **No down migrations:** rollback restores the encrypted pre-upgrade archive;
  it never reverses individual goose migrations. Restoring replaces managed
  data with the backup snapshot (post-backup writes since the backup are not
  in the archive; `.restore-old-*` preserves conflicting managed entries).
- **Archive/schema compatibility:** U6 `backup.Restore` requires the archive
  DB schema version to equal the executing binary's embedded schema
  (`store.ExpectedSchemaVersion`). If an upgrade changes the application image
  to a newer schema, roll back using the previous release image's
  `rtbackup`/`rtd` (same project/volume) so its embedded schema matches the
  archive; then restore/start the previous release. Rollback within the same
  schema version works with the current image.
- **ATEC/Task 6 not yet done:** `evidence_custody` in preflight verifies V4/V5
  `target_evidence` custody chains and artifact references read-only. It does
  not decrypt every evidence artifact or implement Task 6 classification/
  custody/exemption/purge rules; Task 6/13 extend evidence verification. U6
  restore validates DB integrity/schema/event chain, provider keys,
  notification channels and a dataset blob sample, not all evidence blobs.
- **Pinned images:** `pinned_images` is `skipped` inside built containers
  without repository sources. Run `scripts/verify-image-pins.sh` in the repo
  (gotool) or pass `--repo-root`/`PWNIX_REPO_ROOT` when repository sources are
  available.
- **Tor-only egress:** Task 4 performs no target/Internet traffic and does not
  implement Tor. Production/Internet-target use remains blocked by M11.
- **Drill environment caveat:** in this environment a pre-existing `rtw`
  atomic-catalog guard (`T1016/T1016.yaml contains forbidden download/URL
  reference "http://"`) makes `rtw` exit during startup. The disposable drill
  verified preflight, encrypted backup, migration orchestration, automatic
  rollback invocation, archive SHA-256/verify and U6 restore
  (`restore ok ... preserved_old=4`), but full `up --wait` readiness and
  post-restore service verification could not complete until that pre-existing
  `rtw` guard is fixed. Restore success is distinct from service readiness.
- **Preflight-to-stop window:** active runs/jobs are checked at preflight time.
  The upgrade script stops `rtw` then `rtd` immediately after the fresh-backup
  preflight, but an operator API call or worker job started between the check
  and stop is not re-checked; avoid concurrent writes during an upgrade.
- **Disposable drill:** use an isolated project and temporary mode-0600
  passphrase file, for example:
  ```bash
  COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-docker.sh fresh
  COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-upgrade.sh \
    --backup-passphrase-file "$PWD/.superpowers/test-backup.pass" --confirm
  COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-rollback.sh \
    --backup-passphrase-file "$PWD/.superpowers/test-backup.pass" --confirm
  ```
  The disposable stack requires rebuilding `rtd` so the new `pwnixops`
  binary is present in the image. Clean up with
  `COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-docker.sh down`
  (add `clean --yes` only for a genuinely disposable project); never use a
  real data directory for the drill.
