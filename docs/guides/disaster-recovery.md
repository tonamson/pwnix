# Disaster recovery

Pwnix state is a single content-addressed data directory: the SQLite database
(`rt.db`), the sealing `master.key`, the `auth.token`, content-addressed
`artifacts/`, U7 encrypted dataset `blobs/`, rotated `logs/` and `backups/`.
A U6 encrypted archive (AES-256-GCM, passphrase-derived key) captures all of it
consistently. Recovery is: restore the archive into a data directory and start
the stack.

This runbook never prints secrets. Passphrases are read from a mode-600 file and
streamed on stdin; the master key and tokens never appear in argv, logs or
reports.

## 1. Routine backup drill (non-destructive)

Run regularly to prove the latest backup is restorable end to end. It reads the
live data directory read-only, builds an archive, restores it to a throwaway
directory inside the container and verifies schema, event chain, artifact
hashes, vault/provider decryption, U7 dataset blobs, ATEC evidence ciphertext
and a retention dry-run. The live data directory is never modified.

```bash
printf '%s' "$BACKUP_PASSPHRASE" > /run/pwnix.pass && chmod 600 /run/pwnix.pass
./scripts/ops-backup-drill.sh --passphrase-file /run/pwnix.pass --json
shred -u /run/pwnix.pass
```

A healthy report has `"ok": true` with `restored_db`, `chain_ok`, `artifacts_ok`,
`blobs_ok`, `vault_ok`, `evidence_ok` and `retention_safe` all true, and an
`archive_sha256`. `rpo_nanos`/`rto_nanos` record how long the archive and the
restore+verify took. Any `limitations` entry explains a check that could not run
(for example no ATEC evidence present). Investigate any `ok: false` before
relying on the backup.

## 2. Disaster-recovery drill (`ops-dr.sh`, non-destructive)

`ops-dr.sh --confirm` runs the same restore-and-verify as the Go `dr-drill`. It
is **non-destructive**: it never stops the stack or moves the live volume. Use it
to rehearse recovery verification without risking live data.

```bash
./scripts/ops-dr.sh --confirm --passphrase-file /run/pwnix.pass --json
```

The report carries a `limitation` noting that the live stop/volume-move/start
cycle is the manual procedure below, so a green `dr-drill` is never mistaken for
a full failover.

## 3. Full failover (destructive — disposable project only)

Rehearse the destructive cycle against a **disposable** compose project, never
the production project. Move the live volume aside (do not delete it) so you can
roll back.

```bash
export COMPOSE_PROJECT_NAME=rt-ops-dr-test          # disposable, not 'pwnix'
./scripts/pwnix-docker.sh fresh                     # bring up a throwaway stack

# 1. Stop services (keep the volume).
docker compose -p "$COMPOSE_PROJECT_NAME" stop rtd rtw

# 2. Move the live data aside (rename, never delete).
mv "$PWNIX_HOST_DATA_DIR" "${PWNIX_HOST_DATA_DIR}.pre-dr"

# 3. Restore the archive into a fresh data directory.
mkdir -p "$PWNIX_HOST_DATA_DIR" && chmod 700 "$PWNIX_HOST_DATA_DIR"
rtbackup restore "$ARCHIVE" --data-dir "$PWNIX_HOST_DATA_DIR" \
  --passphrase-file /run/pwnix.pass

# 4. Start and wait for readiness + integrity.
docker compose -p "$COMPOSE_PROJECT_NAME" up -d --wait rtd rtw
curl -fsS http://127.0.0.1:8787/api/v1/readyz
./scripts/ops-dr.sh --confirm --passphrase-file /run/pwnix.pass --json

# 5. Roll back the drill: restore the original volume or remove the disposable project.
docker compose -p "$COMPOSE_PROJECT_NAME" down -v --remove-orphans
mv "${PWNIX_HOST_DATA_DIR}.pre-dr" "$PWNIX_HOST_DATA_DIR"
```

### Recovery objectives

- **RPO** (data loss window) = backup cadence. Daily archives ⇒ ≤ 24 h RPO.
  The drill's `rpo_nanos` is the time to produce a consistent archive, not the
  policy window.
- **RTO** (time to restore) ≈ the drill's `rto_nanos` plus container start and
  readiness. Restore is bounded by archive size and disk throughput.

### If the drill fails

Treat a failing drill as an incident (see `incident-safety-sop.md`): do not
overwrite the last known-good archive, keep the moved-aside volume, and
re-verify the archive with `rtbackup verify` before any restore. A
`vault_ok: false` or `evidence_ok: false` means the restored `master.key` does
not match the sealed data — stop and investigate key custody before proceeding.
