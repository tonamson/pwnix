# Authorized Target Evidence Capture (ATEC) — custody guide

This guide explains how Pwnix captures, encrypts, controls and exports
**target evidence** — raw proof extracted from an authorized target during an
engagement (for example an extracted secret used to prove impact) — and how it
is kept separate from **operator secrets** (Pwnix's own provider keys, vault
credentials, auth tokens), which are never evidence and are always redacted.

ATEC is a defensive custody system: it exists so that proof of impact can be
retained, audited and disclosed under authorization, while operator secrets and
unrelated third-party data are never stored in the clear and never leaked into
reports, datasets, notifications or logs.

## Secret classes

Every captured value carries a `secret_class`:

| Class | Meaning | Default handling |
|-------|---------|------------------|
| `operator` | Pwnix's own credentials | Always redacted. Never storable as evidence. |
| `target_evidence` | Authorized proof from the target | Retained encrypted; raw readable under scope. |
| `lab_seed` | Known lab/CTF value | Masked by default; promotable to proof with provenance. |

An unknown or unset class defaults to `operator` (fail safe: redact, never
store). An operator secret can never be reclassified as target evidence.

## Capture authorization

A capture is accepted only when all of the following hold:

- an **active engagement** covers the capture (`valid_from`/`valid_to`, status
  active) and the node/scope is in the engagement's authorized scope;
- an **authorization reference** is supplied (`authorization_ref`);
- any required **collection/exfil approval** is present (`approval_id`) when the
  engagement or policy demands it;
- for real mainnet value movement, the V5/M9 movement gate is satisfied;
- the data is not unrelated third-party or out-of-scope content.

If any check fails, capture is refused and no raw bytes are written or logged.

## Encryption and custody

Target evidence is sealed with AES-256-GCM via the master key
(`secrets.Sealer`) into a content-addressed artifact
(`application/vnd.rt.target-evidence+json`, mode `0600`). The `evidence` row
stores only the **plaintext SHA-256**, plaintext size, artifact SHA-256 and a
`provenance_json` record — never the raw value. Provenance captures:
`secret_class`, `source_class`, `capture_id`, `authorization_ref`, `purpose`,
`captured_by`, `captured_at`, `value_encoding`, `plaintext_sha256`,
`plaintext_size`, `artifact_sha256`, `custody`, `retention_until`,
`legal_hold`, `access_scope`, `finding_id`, `run_id`, `node_id`.

## Raw access and audit

Raw proof is read only through `evidence.Service.OpenRaw`, which requires:

- an **operator, verifier or report** actor (automation/LLM/worker actors are
  never granted raw access, even with an exemption);
- a declared **purpose** (`ui_reveal`, `verifier`, `report`, `export`); and
- an **active exemption** granting the matching scope for that capture's hash.

Every raw read — allowed or denied — appends an audit row
(`target_evidence_captured|viewed|exported|purged`) carrying IDs, class, hash
and size only; raw values never enter the audit, request hash or reason.

## Exemption (redact-except)

Base redaction runs first; the exemptor then restores the exact registered
target values while leaving operator secrets redacted
(`ScopedExemptor.RedactExcept(engagementID, text)`). The registry is scoped per
engagement and loaded from the store; purge removes a value from it. This is the
single exemption contract reused by reports, dataset export and M11 flag
exemption — there is no second exemption or storage type.

## Where proof appears (and where it never does)

- **Reports (U4):** ZIP exports include authorized raw proof in the evidence
  appendix via the exemptor; `RedactPII` still applies to unrelated PII, not to
  target proof. Telegram/notifications carry only IDs and hashes.
- **Datasets (`rtexport`):** by default exports carry refs and hashes only. With
  `-include-target-evidence -engagement <id>`, raw proof that holds an active
  **export** exemption is preserved in the dataset; operator secrets are still
  redacted. The manifest records `target_evidence_rows` and
  `operator_secret_redactions`. Captures without an export exemption are skipped
  (left redacted), never failing the export.
- **UI:** the engagement Evidence viewer shows class, custody, retention and
  provenance with hashes; raw proof is shown only on an explicit reveal, which
  is audited. Raw values never appear in list previews.
- **Never:** operator secrets in any of the above; raw values in logs, events,
  notifications, FTS/knowledge indexes or audit rows.

## Retention and purge

Retention never prunes protected evidence/artifact/blob rows automatically.
Purge is explicit (`evidence.Service.Purge`, or `rtops` retention tooling): it
removes the raw ciphertext and the registry entry, flips custody to `purged`,
retains the SHA-256 for provenance, and writes a `target_evidence_purged` audit
row. A capture under `legal_hold` is not purged.

## Operator checklist

1. Capture only under an active engagement with an authorization reference.
2. Classify honestly: operator secrets are never evidence.
3. Grant an export/report exemption only for proof you are authorized to
   disclose, scoped to the engagement.
4. Reveal raw proof only when needed; every reveal is audited.
5. Purge on engagement close or when retention expires; keep the hash for the
   record.

## Master-key rotation (rekey)

All of the above — ATEC evidence artifacts, sealed DB columns (provider/intel
keys, cloud/vault/loot credentials, OAST tokens, notification bot tokens) and
trajectory/dataset blobs — are sealed with the master key. Rotating that key
re-encrypts every one of them:

- Run with **services stopped** and a **fresh backup** taken first.
- `scripts/rt-rotate-keys.sh --master-key --dry-run` previews the counts and
  verifies everything decrypts with the current key.
- `scripts/rt-rotate-keys.sh --master-key --confirm` re-encrypts all sealed
  columns, all blobs (re-sealed in place; blobs are plaintext-addressed so ids
  are unchanged) and all ATEC evidence (a new ciphertext artifact is written and
  the capture + its exemptions are rebound to it, updating `ciphertext_sha256`
  and `key_version`; `plaintext_sha256` and the custody hash chain are
  unchanged), then swaps the live `master.key` as the final step.
- Rotation **fails closed** if any `*_encrypted` column is not in the rekey
  registry (`internal/ops/sealed_registry.go`); a contract test enforces that a
  new sealed column cannot ship without a registry entry.
- On any failure the old key is still live and new-key data may be unreadable —
  **restore the pre-rotation backup**. After rotation, run a backup drill to
  confirm ATEC ciphertext decrypts under the new key.

Token rotation (operator API token) stays in `scripts/pwnix-docker.sh
rotate-token` (old token → 401, new token → 200). Backup-passphrase rotation
creates a new archive and a restore-verify; retire the old archive explicitly.

## Related

- Disaster recovery / backup drills verify ATEC ciphertext decrypts on restore:
  `docs/guides/disaster-recovery.md`.
- Incident handling for custody or audit-chain issues:
  `docs/guides/incident-safety-sop.md`.
