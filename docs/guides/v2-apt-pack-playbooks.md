# V2 APT Pack & Playbooks

This guide covers the ATT&CK playbook layer and its local KB surfaces. The KB
pack workflow is fully offline: packs are operator-supplied JSON documents, read
only from a configured local directory, validated in full, and ingested into
SQLite. No pack ingest path performs network access.

## KB pack ingest

A pack is a strict JSON document. Unknown fields, trailing JSON, control
characters, secret-like literals, unknown ATT&CK technique IDs, unknown
playbook references, and documents over 2 MiB are rejected.

```json
{
  "format_version": 1,
  "pack_id": "apt-ttp-demo",
  "name": "APT TTP demo pack",
  "version": "1",
  "license": "Apache-2.0",
  "license_note": "ATT&CK references are CC BY 4.0.",
  "trust": "untrusted",
  "provenance": {
    "source": "mitre-attack",
    "source_url": "https://attack.mitre.org/techniques/T1046/",
    "source_version": "v15",
    "fetched_at": "2026-12-18T00:00:00Z"
  },
  "ttps": [
    {
      "technique_id": "T1046",
      "tactic": "discovery",
      "platform": "linux",
      "name": "Network Service Discovery",
      "description": "Reference description for an authorized lab.",
      "detection_refs": ["sigma-network-service-scan"],
      "playbook_ids": ["kb-apt-ttp-demo"]
    }
  ],
  "detection_rules": [
    {
      "technique_id": "T1046",
      "source": "sigma",
      "name": "Network Service Scan Detection",
      "description": "Detects repeated connection attempts.",
      "content": "title: Network Service Scan Detection\nstatus: experimental\n"
    }
  ],
  "playbooks": [
    {
      "name": "kb-apt-ttp-demo",
      "version": "1",
      "profile": "apt",
      "description": "Read-only ATT&CK discovery demo for an authorized lab.",
      "environment": "lab",
      "license": "Apache-2.0",
      "license_note": "ATT&CK references are CC BY 4.0; tool licenses apply.",
      "params": [],
      "techniques": [
        {
          "id": "T1046",
          "tactic": "discovery",
          "name": "Network Service Discovery",
          "node_role": "recon",
          "title": "Enumerate exposed lab services",
          "instructions": "Use nmap_scan against the authorized lab target only.",
          "tool_allowlist": ["nmap_scan"],
          "requires_capabilities": ["lab_environment"],
          "requires_credentials": [],
          "preconditions": ["Authorized lab target"],
          "inputs": {"target": "10.0.0.5", "ports": "80,443"},
          "expected_evidence": ["Service inventory"],
          "risk": "low",
          "approval_hint": "none",
          "step_up_classes": [],
          "cleanup": [],
          "detection": ["Monitor for port scanning"],
          "verification": "Confirm inventory matches expected lab services",
          "depends_on": []
        }
      ],
      "stop_conditions": ["Target unreachable"],
      "cleanup": []
    }
  ]
}
```

Schema limits: 500 TTPs, 200 detection rules, and 50 playbooks per pack. A
TTP is keyed by `(technique_id, platform)`; a detection rule by
`(technique_id, source, name)`; a playbook by `(name, version)`.

### Trust and enablement

- Pack trust is limited to `untrusted` or `derived`; `verified` is operator-only.
- A lower-trust pack never overwrites verified content. Detection rules and TTPs
  additionally refuse to downgrade `derived` rows to `untrusted`.
- Pack playbooks are inserted disabled. An operator must enable a reviewed
  playbook explicitly; later packs never overwrite an enabled or verified
  playbook.
- Content hashes cover canonical English fields. Re-ingesting the same pack is
  idempotent; unchanged playbooks are counted as skipped.

## Ingest API

`POST /api/v1/kb/packs/ingest` accepts `{"source": "...", "pack": {...}}` with
bearer auth. The body is capped at 2 MiB. Success returns per-kind
created/updated/skipped counts plus pack provenance. Audit event
`kb_pack_ingested` records the pack ID/version/license and counts; it never
contains pack text.

```sh
curl -sS -X POST http://127.0.0.1:8787/api/v1/kb/packs/ingest \
  -H "Authorization: Bearer $RT_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @pack-request.json
```

## Offline refresh

Set `RT_KB_PACKS_DIR` to an absolute local directory; relative values are
rejected at startup. `kb_pack_refresh` jobs read that directory only; request
payloads cannot choose another path. In Docker, mount the same directory into
both `rtd` (API validation) and `rtw` (job execution).

- Files are processed in sorted filename order.
- Filenames must match `^[a-z0-9][a-z0-9._-]{0,127}\.json$`.
- Subdirectories are ignored; symlinks and other non-regular files are rejected.
- Files over 2 MiB are rejected; non-`.json` files are ignored.
- An unset or missing directory, or an invalid pack, fails the job closed.
- An existing but empty directory completes successfully with 0 files.

`POST /api/v1/kb/packs/refresh` enqueues the job on the shared queue and returns
`202` with the job ID. It returns `400` when the configured directory is unset
or unavailable, and `503` when the refresh engine is not wired. The audit event
is `kb_pack_refresh_requested`; the worker emits `kb_pack_refresh` with counts
and status. A valid fixture lives at
`internal/curator/testdata/packs/apt-ttp-v1.json`.

## KB search

All three routes require bearer auth:

- `GET /api/v1/kb/ttps?q=&limit=`
- `GET /api/v1/kb/detection-rules?q=&limit=`
- `GET /api/v1/kb/playbooks?q=&limit=&profile=apt|web|cloud|research`

`q` is capped at 256 characters; `limit` defaults to 20 and is capped at 100.
Results carry `trust`, `untrusted`, `license`, `license_note`, `provenance`,
and a `citation` block. Playbook results expose metadata only, never the
executable spec. Free text is sanitized (control/format characters and HTML tags
removed) and bounded before it is returned.

FTS5 queries are built from quoted terms only. The sanitizer strips FTS
operators (`AND`/`OR`/`NOT`/`NEAR`), punctuation-based syntax, prefix markers,
control characters, and NUL; it caps input at 256 runes, 32 terms, and 64 runes
per term. Empty or syntax-only queries fall back to a bounded match-all/LIKE
selection instead of reaching the FTS parser as syntax. Hostile input such as
quotes, unbalanced parentheses, `NEAR/3`, `*`, `-term`, or a 5,000-character
string never produces a SQLite FTS syntax error.
