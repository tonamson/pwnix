# Data integrity, audit chain and retention verification

Pwnix verifies the integrity of its own state defensively and read-only. No
command here deletes or mutates data.

## What is checked

`pwnixops verify-integrity` (and the scheduled `integrity_check` job) runs:

- `PRAGMA integrity_check` and `PRAGMA foreign_key_check`
- schema version vs the embedded migration set
- required tables present
- event hash chain (`VerifyEventChain`)
- artifact content hashes (content-addressed; mismatch fails)
- U7 dataset/trajectory blob hashes (sampled; `RTENC1` + plaintext sha)
- ATEC target-evidence decryption (sampled; ciphertext+plaintext sha match)

`OK` is true only when every check passes. Errors are sanitized (check names /
row counts only — never paths, payloads or secrets). Large artifact walks are
bounded and `truncated` is reported.

## CLI

```bash
pwnixops verify-integrity --json     # exit 0 ok, 3 integrity failure
pwnixops verify-retention --json     # dry-run reference-safe retention plan
scripts/ops-integrity.sh --check all --json
```

The wrapper bind-mounts the live data dir **read-only**.

## Scheduled integrity job

The rtw worker enqueues a coalesced `integrity_check` job every
`PWNIX_INTEGRITY_TICK_SECONDS` (default 86400; `0` disables). The job writes a
sanitized `integrity_check_completed` event, never deletes data, is coalesced so
ticks do not pile up, and does not block worker shutdown. A failed verification
is surfaced as an event + job error (alert), not a data mutation.

## Retention verification

`verify-retention` runs the U6 retention planner in dry-run mode and asserts it
is reference-safe: every cited artifact/evidence/dataset/backup/log is preserved
(`skipped_referenced` counts the preserved candidates). It never deletes.

## Evidence purge

Target-evidence purge is performed by the ATEC evidence service
(`evidence.Service.Purge`) only after retention/legal-hold release, with approval
and audit; it deletes the sealed artifact, marks custody `purged` and keeps the
hash/audit chain. Operator secrets are never touched. See the evidence custody
guide.
