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

## Lab validation (Samba AD, GOAD, QEMU Windows)

The APT playbook layer is validated on an isolated hybrid lab. The detailed
runbook is [docs/runbooks/apt-lab.md](../runbooks/apt-lab.md); this section is
the short operator contract.

### Samba AD (`lab-apt` profile)

```sh
scripts/lab-apt-validate.sh                 # always checks only
RT_LAB_APT_LIVE=1 scripts/lab-apt-validate.sh
```

- Always: `bash -n` for the lab scripts, compose config for default /
  `lab-apt` / `qemu-windows`, profile and network isolation assertions, and the
  `RT_SAMBA_SEED_FIXTURES` default `"0"` contract.
- Live: starts only `samba-ad` + `member`, checks LDAP namingContexts
  (`DC=lab,DC=rt`), ports 88/389/445, `kinit` and SMB listing from `member`,
  then stops/removes only those services and the `lab-apt-net` network unless
  `RT_KEEP_LAB_APT=1`. The optional `RT_LAB_APT_ATTACH_DIND=1` helper attaches
  the running `dind` container for gateway reachability and detaches it only if
  it attached it.
- `SKIP` lines always name the reason. Exit `0` means pass or a documented
  no-env skip; `1` means FAIL; `2` means an explicit gate was set but a
  prerequisite is missing (never a pass claim).

### Fixtures (opt-in, changes lab state)

`RT_SAMBA_SEED_FIXTURES=1` seeds `svc_sql` (SPN
`MSSQLSvc/svc_sql.<realm>:1433`), `alice`, `bob`, `rt_operator` (Domain Admins)
and the `RT-Lab-Operators`/`RT-Lab-SQL` groups. Passwords come only from
`RT_SAMBA_ADMIN_PASSWORD` and `RT_SAMBA_USER_PASSWORD`; neither has a default,
and seeding without the user password fails with a clear error. The validator
exports `RT_SAMBA_SEED_FIXTURES=1` only for its gated playbook invocation. Seed
restart idempotency (including Samba's whitespace-prefixed `spn list` output)
is exercised by an always-check self-test.

### Gated playbook suite

`RT_LAB_APT_LIVE=1 RT_LAB_APT_PLAYBOOKS=1 RT_SAMBA_SEED_FIXTURES=1
RT_SAMBA_USER_PASSWORD=... RT_SAMBA_ADMIN_PASSWORD=... scripts/lab-apt-validate.sh` runs
`TestLabAPTPlaybookE2ELive` via `docker compose run --rm gotool`. The test
skips with `RT_LAB_APT_LIVE and RT_LAB_APT_PLAYBOOKS not set; live lab
playbook suite not run` unless both gates are set. It covers:

- pass run with catalog sync, lab scope (`<dc>/24`, ports 88/389/445), vault
  credential, `ad-enumeration`, ATT&CK steps/evidence artifacts, detection
  registration, cleanup attestation and no secret leakage;
- wrong credential: the run and playbook run terminate `failed`, the
  credential-free nmap step may still succeed with evidence, and the
  credential-backed technique is recorded as failed with no evidence;
- persistence cleanup: three cleanup actions done, rollback done, attestation
  `all_done=true`, no orphan rows;
- production cleanup executor gap: an empty executor map escalates honestly
  (`cleanup_failed`, `all_done=false`).

Tool execution is fixture-backed by default. `RT_LAB_APT_REAL_DIND=1` requires
a reachable real dind endpoint and lab DC ports; the validator runs the test in
a dedicated gotool container attached to both `lab-apt-net` and `dind-net` and
fails with `lab dependency unavailable` instead of skipping when either side is
absent. The test does not start sandbox tools itself: production `rtw` owns
dind/rtnet provisioning and a test must not mutate shared dind. Production
`rtw` also has no non-session cleanup executor yet (Task 11 residual risk);
live persistence cleanup will attest `cleanup_failed` until U3 registers
rollback executors.

### GOAD and QEMU Windows

GOAD is external: `RT_LAB_GOAD_DIR` must point at an operator-supplied
checkout and `RT_LAB_GOAD_LIVE=1` gates `up`/`down` in a dedicated
`rt-lab-goad` compose project. Nothing is bundled and no compose profile is
added.

QEMU Windows U2 scope is preflight only:
`scripts/rt-lab-windows.sh validate` checks the `qemu-windows` compose contract
(profile-gated, `network_mode: none`, not on `control`/`dind-net`) and the
operator-provided `windows.qcow2` + `windows.qcow2.sha256` inside the Docker
volume (the exact `windows.qcow2` entry is computed and compared; metadata is
printed). The same preflight runs before `up`. `up`/`down` require
`RT_LAB_WINDOWS_LIVE=1`. Windows images and licenses are operator-supplied;
the helper image is digest-pinned. KVM is used only when the host and U3
provider wire `/dev/kvm`; otherwise QEMU runs TCG (slow). Guest
boot/WinRM/domain join/snapshot reset are U3 work.
