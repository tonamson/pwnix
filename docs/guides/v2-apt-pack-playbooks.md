# V2 APT Pack & Playbooks

This guide is the operator and maintainer contract for the V2 APT pack,
playbook/ATT&CK layer, L3 gateway, shared approvals/caps and local KB surfaces.
The tool layer extends the shipped M6 executor instead of adding a parallel
runtime. All live lab work is opt-in; default tests and default compose commands
never start lab services.

See also:

- [APT lab runbook](../runbooks/apt-lab.md) for Samba AD, GOAD, QEMU Windows,
  gated suites and cleanup.
- [L3 scope gateway](l3-gateway.md) for the rtnet/nftables/DNS enforcement
  model.
- [Tool packs](tool-packs.md) for the M6 baseline manifests and images.
- [CVE curator/KB](cve-curator-kb.md) for the curator pipeline that feeds the
  KB.

## Architecture

| Layer | Code | Responsibility |
|---|---|---|
| Manifests/argv | `internal/toolcatalog` | Strict schemas, per-tool argv builders, action/port maps, image checksums, parsers, ATT&CK mapping |
| Executor | `internal/toolexec` | Scope/policy pre-checks, vault credential injection, L3 prepare/push/drain, sandbox run, artifact redaction, single-use approval consumption |
| Gateway | `internal/l3policy`, `internal/rtnet`, `internal/sandbox` | Per-segment allow/exclude/DNS/rate policy, rtnet admin push, test/net audit, nftables source-prefix isolation |
| Policy/approvals/caps | `internal/policy`, `internal/approval`, `internal/approvalhash` | V2 campaign/step-up decisions, canonical approval hashes, atomic single-use consumption, cap counters |
| Playbooks | `internal/playbooks` | Strict spec schema, verified ATT&CK map, catalog, deterministic compiler, run preparation/status |
| Engine hooks | `internal/engine` | Compiled-plan materialization, per-node allowlists, caps at dispatch, ATT&CK steps, detection registration, persistence cleanup, experiment dispatcher |
| Supervisor | `internal/agents`, `internal/engine` | `run_playbook`, read-only topology/findings summaries, cleanup proposals |
| KB/curator | `internal/kb`, `internal/curator`, `internal/store` | Offline pack ingest/refresh, trust guards, sanitized FTS search |

## M6 adaptation map

The U2 work extends the existing M6 path; it does not create conflicting tool
names or a new image registry.

| M6 surface | U2 change | Compatibility rule |
|---|---|---|
| Manifest names | `netexec_action` added; the existing six APT manifests extended in place | Existing names, roles and parser names are never renamed |
| Images | All `apt-internal` manifests use the canonical `pwnix-tools-apt:local` | Unknown/new APT image names are rejected by catalog validation |
| Image pin | Dockerfile checksum bound into every manifest (`sha256:ff45fc03…e861`) | Image or Dockerfile edits require refreshing the checksum and live build test |
| Registries/argv | New per-tool fixed builders; no shell execution | Unknown fields, literal flags and unsupported actions fail before approval |
| Schemas | Strict `additionalProperties:false`; action/protocol conditionals where needed | Existing M6 schemas remain accepted by the legacy executor path |
| Rate fields | Existing global rate settings plus per-engagement L3 overrides | M6 scope/rate fields keep their meaning; L3 caps only clamp downward |
| rtnet source prefix | Existing nftables `rt_a_<hash>` counters/source-prefix rules | U2 pushes per-segment policies through the same admin API; no new nft table |
| Segment isolation | Per-segment prepare/push; other engagements preserved | Full-snapshot rebuild must not drop unrelated engagement policies |

`internal/toolcatalog/apt_catalog_test.go` asserts the canonical image set,
checksum and manifest extension rules; `internal/engine/playbook_e2e_test.go`
exercises the current catalog through the real executor.

### Legacy schema reconciliation

The U2 schemas replace generic M6-era inputs with typed, per-tool fields. There
is no alias resolver: a legacy field is either modeled explicitly or rejected.

| Tool | Legacy/generic input | U2 canonical input | Rejected |
|---|---|---|---|
| `nmap_scan` | `nse`, free-form flags | `scripts_ids` (fixed allowlist), `ports`, `timing`, `max_rate` | `nse`, `flags`, `raw_args` |
| `netexec_action` | literal `password`/hash flags | `credential_ref` + `auth_kind` | literal password/hash fields, `flags`, `extra_args` |
| `impacket_action` | literal credential on argv | `credential_ref` (+ `auth_kind`, `key_credential_ref`) | `flags`, `argv`, literal password/hash fields |
| `kerbrute_enum` | arbitrary wordlist path | curated `wordlist_id` / `users_wordlist_id` / `passwords_wordlist_id` | traversal/other wordlist paths, `threads`, `flags` |
| `certipy_action` | raw PFX/ccache material | `cert_password_credential_ref` + fixed staged PFX helper | `pfx`, `ccache`, `private_key`, literal password fields |
| `winrm_powershell` | raw process args | one bounded `script` | `args`, `command`, `flags`, `argv` |
| `bloodhound_collect` | output path/flags | `collection: Default/All`, `zip` bool | `zip_path`, `output`, `flags` |

`additionalProperties:false`, per-field validators and the fixed builders enforce
these rules before approval.

## APT tool contracts

All APT tools run in `network_mode: gateway`, require approval, and run as UID
65532 with a read-only root filesystem. Explicit destination ports are required
by scope; fixed-port manifests additionally restrict the effective port set.

| Manifest | Actions / purpose | Required gateway ports | Output cap | License note |
|---|---|---|---|---|
| `nmap_scan` | Connect scan only (`-sT`), optional curated NSE IDs | Caller `ports` (max 128 chars/32 ports) | 1 MiB | NPSL; internal-only |
| `netexec_action` | `smb`: `enum_shares`, `enum_users`, `enum_pass_pol`, `auth_check`; `ldap`: `enum_users`, `enum_groups`, `enum_computers`, `enum_pass_pol`, `auth_check`; `winrm`: `auth_check`, `winrm_exec`; `mssql`/`ssh`: `auth_check` | Action-derived (SMB 445, LDAP 389, WinRM 5985, etc.) | 2 MiB | BSD-2-Clause |
| `impacket_action` | `secretsdump`, `GetNPUsers`, `GetUserSPNs`, `smbclient_ls`, `wmiexec`, `lookupsid` | 135/445, 88, 88/389/445, 445, 135/445, 135/445 | 4 MiB | Apache-2.0 (modified); internal-only |
| `bloodhound_collect` | BloodHound.py `Default`/`All` collection | 88 tcp+udp, 389 tcp, 445 tcp | 2 MiB | MIT |
| `certipy_action` | `find`, `enum_ca`, `auth` (`auth` through the fixed PFX helper) | `find`/`enum_ca`: 389/636 tcp; `auth`: 88 tcp+udp, 389/636 tcp | 1 MiB | MIT |
| `kerbrute_enum` | `userenum`, `passwordspray` through the fixed wrapper | 88 tcp+udp | 1 MiB | Apache-2.0 |
| `winrm_powershell` | One bounded PowerShell script | 5985 tcp | 1 MiB | pywinrm MIT + RT wrapper |

Exact fixed argv shapes (runtime placeholders resolve only inside the
container):

```text
nmap:      /usr/bin/nmap -n -Pn -sT --reason -T<2-4> --max-retries 2 --host-timeout 30s -oX -
           [-sV --version-light] [--script <allowlisted ids>] [--top-ports N | -p <ports>]
           [--max-rate N] -- <targets...>
netexec:   /opt/venv/bin/nxc <protocol> <target> --timeout N --threads N --no-progress
           [-u user] [-d domain] [-p {{PWNIX_CRED_PASSWORD}} | -H {{PWNIX_CRED_NTHASH}}]
           [--shares|--users|--groups|--pass-pol|--computers] [-x <command>]
impacket:  /usr/local/bin/impacket-secretsdump [-just-dc] -dc-ip <target>
           [domain/user:password@target | -hashes :hash domain/user@target | -k -no-pass domain/user@target]
           -hashes / -k variants are only used for the allowlisted actions that support them
bloodhound:/usr/local/bin/bloodhound-collect -d <domain> -c <Default|All>
           -u {{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}} -p {{PWNIX_CRED_PASSWORD}} -op /work/out/bh
           [-dc <hostname>] [--zip]
certipy:   /opt/venv/bin/certipy find   (find and enum_ca share this fixed invocation) -u user@domain -p password -target <ipv4> -dc-ip <ipv4>
           -json -output /work/out/certipy [-vulnerable]
           auth: /opt/rt/bin/pwnix-certipy-auth.py --target <ipv4> --pfx /work/.rt/cert.pfx
                 --cred-file /work/.rt/cred.json --json
kerbrute:  /opt/rt/bin/pwnix-kerbrute-run.sh <userenum|passwordspray> --domain <domain> --dc <host|ip>
           --rate <1-50> --users /work/data/users-small
           [--passwords /work/data/passwords-small]
winrm:     /opt/rt/bin/pwnix-winrm-ps.py --host <host|ip> --user {{PWNIX_CRED_USER}}
           --password {{PWNIX_CRED_PASSWORD}} --port 5985 --script-b64 <base64 script>
```

Deliberate exclusions and limits:

- Impacket actions not in the allowlist (`psexec`, `smbexec`, `atexec`,
  `ntlmrelayx`, SAMR/LSA dumps, etc.) are rejected; there is no generic flag
  passthrough.
- `GetNPUsers` is AS-REP roasting and must run without `credential_ref`; a
  credential with `auth_kind != ccache` is rejected.
- `GetUserSPNs`/`secretsdump`/`wmiexec`/`lookupsid` support password, NT-hash
  or ccache only where the builder declares it. `smbclient_ls` rejects ccache.
- Certipy certificate authentication never persists a ccache or private key:
  the PFX is staged under `/work/.rt` for the invocation only, and
  `cert_password_credential_ref` is resolved/staged, never written to the DB.
- Kerbrute is limited to the curated `users-small`/`passwords-small` datasets
  and the wrapper's bounded rate; arbitrary wordlists, threads or extra flags
  are rejected.
- Nmap NSE scripts are a fixed allowlist; `scripts_ids` outside it are
  rejected. Literal flags, extra JSON fields, shell metacharacters and
  path-traversal tokens fail before approval.

## Credentials, vault and reuse

- Tool args carry only `credential_ref` IDs. Placeholders
  `{{PWNIX_CRED_USER}}`, `{{PWNIX_CRED_DOMAIN}}`, `{{PWNIX_CRED_PASSWORD}}`,
  `{{PWNIX_CRED_NTHASH}}` and `{{PWNIX_PROXY_URL}}` are substituted at execution
  time and redacted from stored argv, logs, events, errors, artifacts and
  normalized output.
- The executor resolves through the U1 vault-backed injector when wired. If
  the vault/resolver is missing, or the credential is missing, revoked,
  expired, belongs to another engagement, or has an unsupported kind, the
  invocation fails closed with `credential_unavailable` before a container is
  created.
- Hash-only credentials cannot satisfy password builders and vice versa;
  unsupported credential kinds fail closed.
- Every use writes a `secret_uses` audit row (IDs/run/node/purpose only). The
  plaintext exists only in the encrypted vault column (`secret_encrypted`) and
  in runtime argv/credential files inside the disposable container.
- `impacket_action` secretsdump/GetUserSPNs/GetNPUsers parsers extract
  discovered hashes/tickets into the vault with provenance. A later invocation
  can reference the returned credential ID (`credential_ref`, plus
  `auth_kind:nthash` for NTLM hashes) without ever passing plaintext through
  model/tool args.

## Policy, approvals and caps

- `EvaluateToolV2` combines engagement status/validity, environment/profile,
  allowed packs/tools, lab profiles, campaign rules and step-up classes.
  Malformed policy JSON, unknown modes/classes and lab-only tools outside an
  enabled lab profile deny before execution.
- Approval precedence is deny > step-up > auto-allow. The default step-up
  classes (`c2_listener`, `credential_dump`, `persistence`, `destructive`,
  `cloud_write`, `l2_poisoning`, `pivot_tunnel`) are a floor; configured
  classes extend them. High/critical/unknown risk requires step-up.
- Approvals are shared across U1-U5: `POST /api/v1/approvals` requests a
  pending row, `POST /api/v1/approvals/{id}/approve|deny` decides it, and
  execution consumes it atomically exactly once. The hash binds engagement,
  tool, validated args, resolved action policy, action refs, image ref/digest,
  network mode, L3 policy, credential/account scope, scope rules and extras.
  Replay, expiry, tampering, wrong run/node or hash mismatch fail closed and do
  not execute. The HTTP request/decide/consume/replay path is covered by
  `internal/api/v2_approvals_test.go` and the service race/atomicity path by
  `internal/approval/service_test.go`; Task 15's fake-dind e2e drives the same
  shared service through engine dispatch rather than duplicating HTTP plumbing.
- `caps_json` keys: `max_actions`, `max_hosts`, `max_accounts`, `max_sessions`,
  `max_vms`, `max_cloud_resources`, `time_box_minutes`, `max_tokens`. Counters
  are durable and fail closed on store errors. A reached cap emits
  `cap_reached`, pauses the run and prevents the guarded side effect; tool
  dispatch also accounts explicit hosts and `credential_ref` accounts.

## L3 per-segment gateway

- Gateway manifests prepare the exact per-segment policy before approval so
  the canonical approval hash binds segment name/ID/CIDR, allow/exclude, DNS
  allowlist and effective rate caps. The policy is pushed to rtnet only after
  approval and credential/image resolution succeed.
- Explicit ports are mandatory. Scope ports must cover the manifest/action
  ports; fixed-port manifests (`kerbrute_enum`, `winrm_powershell`,
  `bloodhound_collect`) restrict the effective set to their required ports and
  protocols. Missing scope ports, unresolvable FQDNs/domains, excluded targets
  or a mismatched segment fail before any container.
- `rtnet` health/admin failure during prepare or push denies the invocation
  before/instead of the sandbox. Post-tool audit read failure marks the
  invocation failed and keeps artifacts, but the approval is already consumed
  (tools had side effects; this is not replayable).
- Audit events and the per-engagement cursor are persisted atomically. A
  restart resumes from the stored cursor; duplicate/stale sequence entries are
  ignored. Pushes for one segment serialize, and snapshot updates preserve
  other engagements/segments.
- Logical AD domain targets that match a verified topology asset
  (`hostname`/`name`) inherit that asset's segment, so domain-scoped gateway
  rules cannot silently run with an empty segment.

## Playbooks

Playbook specs are strict JSON (max 256 KiB). Unknown fields are rejected.
`name` and `version` are stable identifiers; `profile` is
`web|apt|cloud|research`; `environment` is `lab|production|any`.

Technique fields include `id`/`tactic`/`name` (verified ATT&CK), `node_role`
(worker roles only), `title`, `instructions`, `tool_allowlist`,
`requires_capabilities`, `requires_credentials`, `preconditions`, `inputs`,
`expected_evidence`, `risk`, `approval_hint`, `step_up_classes`, `cleanup`,
`detection`, `verification` and `depends_on`. Inputs support only
`string`/`ip`/`credential_ref`/`cloud_account_id`/`cloud_credential_ref`
params, must use `{{param}}` placeholders, and reject literal secrets/passwords
and literal credential IDs.

The embedded catalog currently ships:

| Playbook | Environment | Techniques |
|---|---|---|
| `ad-enumeration` | lab | T1046, T1087.002, T1069.002 (LDAP), T1482, T1615 |
| `ad-credential-access` | lab | T1558.003, T1558.004, T1003.006, T1649 |
| `ad-lateral-movement-lab` | lab | T1021.006, T1047, T1059.001, T1021.002 |
| `ad-persistence-cleanup-lab` | lab | T1053.005, T1136.001, T1547.001 |

`Service.SyncCatalog` inserts/updates catalog rows idempotently. Operator
enablement is preserved; changed content drops `verified` trust back to
`derived` until re-verified. Starting a run re-checks the engagement
environment, enabled playbook, required params, caps and compile output.

`CompileWithContext` renders techniques into deterministic plan nodes (with
explicit `depends_on` edges or serial dependency by default) and appends one
final `verifier` node `Verify evidence and cleanup (<playbook>)` with no
tools. The verifier/reporter cannot start new offensive actions; cleanup is
drained by the orchestrator at run terminal. Adding a playbook: add a validated
JSON spec under `internal/playbooks/catalog/`, use only verified ATT&CK IDs and
allowlisted tools/roles, keep inputs as placeholders, declare cleanup for
persistence/destructive techniques, and run
`go test ./internal/playbooks ./internal/engine`.

### Verified ATT&CK IDs

Only these IDs are accepted by the validator, compiler and attack hooks:

`T1046`, `T1087.002`, `T1069.002`, `T1482`, `T1615`, `T1558.003`,
`T1558.004`, `T1003.006`, `T1649`, `T1021.006`, `T1047`, `T1059.001`,
`T1021.002`, `T1053.005`, `T1136.001`, `T1547.001`. Unknown or unverified IDs
fail closed; tactic/name mismatches also fail.

## ATT&CK, detection, persistence and cleanup hooks

- After an executed invocation the engine records ATT&CK steps (technique,
  tactic, platform, target, outcome, evidence refs) and emits
  `attack_step_recorded`. Failures are audited for non-persistence actions;
  persistence/cleanup failures fail closed.
- Playbook detection lines are registered as derived detection rules with
  playbook provenance/license and `playbook:<name>@<version>` source.
- Persistence/destructive actions require a declared cleanup plan before
  execution. No cleanup entries means `cleanup_plan_missing`, no approval and
  no container.
- `attack.Recorder.RegisterCleanupForPersistence` writes the pending cleanup
  action first and then the persistence item linked to it, atomically. A
  persistence item cannot exist without its cleanup action.
- On terminal run cleanup, `CleanupOrchestrator` retries each action once,
  marks failures, emits `cleanup_action`/`cleanup_failed`, and appends
  `cleanup_attestation` with `all_done` and per-action status. Re-running is
  safe; done/failed/skipped actions are terminal.
- U3/U5 experiments use the additive
  `engine.ExperimentNodeDispatcher.Register(kind, handler)` contract. U2
  registers no concrete kind; unknown kinds fail closed. Handlers own side
  effects; the engine owns node status/events. This keeps U3 atomic and U5
  differential/OAST/replica work from editing each other's engine code.

## Supervisor tools and approval rules

The supervisor can call only code-validated orchestration tools:

- `run_playbook{engagement_id, playbook, params}` creates an enabled playbook
  run through the normal path. It never executes sandbox tools directly; each
  node still passes policy, caps and approval gates.
- `get_topology{engagement_id}` returns a sanitized topology summary.
- `list_findings{engagement_id, run_id?}` returns finding IDs/titles/severity/
  status/technique IDs, not raw evidence or secrets.
- `propose_cleanup{engagement_id, run_id, reason}` records an event only;
  cleanup requires operator confirmation and is never performed by the tool.
  Cross-engagement runs/items are rejected.

Worker roles never see these tools. `run_playbook` is registered with the
supervisor role only and its internal `Execute` path fails closed if called as
a worker tool. Supervisor/planner/reporter/verifier role tool lists never
include sandbox/session/poc tools.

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
          "inputs": {"targets": ["10.0.0.5"], "ports": "80,443"},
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

Schema limits: 500 TTPs, 200 detection rules and 50 playbooks per pack. A TTP
is keyed by `(technique_id, platform)`, a detection rule by
`(technique_id, source, name)` and a playbook by `(name, version)`.

### Trust and enablement

- Pack trust is limited to `untrusted` or `derived`; `verified` is operator-only.
- A lower-trust pack never overwrites verified content. Detection rules and TTPs
  additionally refuse to downgrade `derived` rows to `untrusted`.
- Pack playbooks are inserted disabled. An operator must enable a reviewed
  playbook explicitly; later packs never overwrite an enabled or verified
  playbook.
- Content hashes cover canonical English fields. Re-ingesting the same pack is
  idempotent; unchanged playbooks are counted as skipped.

## Ingest and refresh APIs

`POST /api/v1/kb/packs/ingest` accepts `{"source": "...", "pack": {...}}` with
bearer auth. The body is capped at 2 MiB. Success returns per-kind
created/updated/skipped counts plus pack provenance. Audit event
`kb_pack_ingested` records the pack ID/version/license and counts; it never
contains pack text.

```sh
curl -sS -X POST http://127.0.0.1:8787/api/v1/kb/packs/ingest \
  -H "Authorization: Bearer $PWNIX_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @pack-request.json
```

Set `PWNIX_KB_PACKS_DIR` to an absolute local directory; relative values are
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
or unavailable, and `503` when the refresh engine is not wired. A valid fixture
lives at `internal/curator/testdata/packs/apt-ttp-v1.json`.

## KB search

All three routes require bearer auth:

- `GET /api/v1/kb/ttps?q=&limit=`
- `GET /api/v1/kb/detection-rules?q=&limit=`
- `GET /api/v1/kb/playbooks?q=&limit=&profile=apt|web|cloud|research`

`q` is capped at 256 characters; `limit` defaults to 20 and is capped at 100.
Results carry `trust`, `untrusted`, `license`, `license_note`, `provenance`
and a `citation` block. Playbook results expose metadata only, never the
executable spec. Free text is sanitized (control/format characters and HTML
tags removed) and bounded before it is returned.

FTS5 queries are built from quoted terms only. The sanitizer strips FTS
operators (`AND`/`OR`/`NOT`/`NEAR`), punctuation-based syntax, prefix markers,
control characters and NUL; it caps input at 256 runes, 32 terms and 64 runes
per term. Empty or syntax-only queries fall back to a bounded match-all/LIKE
selection instead of reaching the FTS parser as syntax. Hostile input such as
quotes, unbalanced parentheses, `NEAR/3`, `*`, `-term` or a 5,000-character
string never produces a SQLite FTS syntax error. `internal/toolexec` Task 15
security tests exercise the store corpus across TTP/detection/playbook/CVE
surfaces.

## APIs and UI

Playbook/ATT&CK API surface (all bearer-auth):

- `GET /api/v1/playbooks`, `GET /api/v1/playbooks/{id}`,
  `PUT /api/v1/playbooks/{id}/enabled`
- `GET /api/v1/runs/{id}/playbook-runs`, `GET /api/v1/runs/{id}/attack-steps`,
  `GET /api/v1/runs/{id}/persistence`,
  `GET /api/v1/runs/{id}/cleanup-actions`
- engagement-level `GET /api/v1/engagements/{id}/attack-steps`
- `POST /api/v1/approvals` and approve/deny routes; `GET /api/v1/approvals`
- KB pack ingest/refresh and TTP/detection/playbook search routes above

The web app has a `/playbooks` catalog page and a run ATT&CK/playbook timeline.
`web/next.config.ts` uses `output: 'export'`; no server actions or route
handlers are required. EN/VI message keys are present for playbooks and attack
timeline labels. Task 15 verified `npm test` and the static `npm run build`; the
browser/Playwright smoke (compose `e2e` profile) was not run in this task, so no
browser pass is claimed.

## Lab validation

The detailed runbook is [docs/runbooks/apt-lab.md](../runbooks/apt-lab.md);
this section is the short operator contract.

### Samba AD (`lab-apt` profile)

```sh
scripts/lab-apt-validate.sh                 # always checks only
PWNIX_LAB_APT_LIVE=1 \
PWNIX_SAMBA_ADMIN_PASSWORD=... \
scripts/lab-apt-validate.sh
```

- Always: `bash -n` for the lab scripts, compose config for default /
  `lab-apt` / `qemu-windows`, profile and network isolation assertions, and the
  `PWNIX_SAMBA_SEED_FIXTURES` default `"0"` contract.
- Live: starts only `samba-ad` + `member`, checks LDAP namingContexts
  (`DC=lab,DC=rt` for the default realm), ports 88/389/445, `kinit` and SMB
  listing from `member`, then stops/removes only those services and the
  `lab-apt-net` network unless `PWNIX_KEEP_LAB_APT=1`. The optional
  `PWNIX_LAB_APT_ATTACH_DIND=1` helper attaches the running `dind` container for
  gateway reachability and detaches it only if it attached it.
- `SKIP` lines always name the reason. Exit `0` means pass or a documented
  no-env skip; `1` means FAIL; `2` means an explicit gate was set but a
  prerequisite is missing (never a pass claim). `lab-apt-smoke.sh` now rejects
  `PWNIX_SAMBA_SEED_FIXTURES=1` without `PWNIX_SAMBA_USER_PASSWORD` before starting
  the lab, so the documented exit `2` happens without a partial bring-up.

### Fixtures (opt-in, changes lab state)

`PWNIX_SAMBA_SEED_FIXTURES=1` seeds `svc_sql` (SPN
`MSSQLSvc/svc_sql.<realm>:1433`), `alice`, `bob`, `rt_operator` (Domain Admins)
and the `RT-Lab-Operators`/`RT-Lab-SQL` groups. Passwords come only from
`PWNIX_SAMBA_ADMIN_PASSWORD` and `PWNIX_SAMBA_USER_PASSWORD`; neither has a default,
and seeding without the user password fails with a clear error. The validator
exports `PWNIX_SAMBA_SEED_FIXTURES=1` only for its gated playbook invocation. Seed
restart idempotency (including Samba's whitespace-prefixed `spn list` output)
is exercised by an always-run self-test.

### Gated playbook suite

`PWNIX_LAB_APT_LIVE=1 PWNIX_LAB_APT_PLAYBOOKS=1 PWNIX_SAMBA_SEED_FIXTURES=1
PWNIX_SAMBA_USER_PASSWORD=... PWNIX_SAMBA_ADMIN_PASSWORD=... scripts/lab-apt-validate.sh`
runs `TestLabAPTPlaybookE2ELive` via `docker compose run --rm gotool`. The test
skips with `PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set; live lab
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

Tool execution is fixture-backed by default. `PWNIX_LAB_APT_REAL_DIND=1` requires
a reachable real dind endpoint and lab DC ports; the validator runs the test in
a dedicated gotool container attached to both `lab-apt-net` and `dind-net` and
fails with `lab dependency unavailable` instead of skipping when either side is
absent. The test does not start sandbox tools itself: production `rtw` owns
dind/rtnet provisioning and a test must not mutate shared dind. Production
U3 Task 11 wires production `rtw` non-session cleanup executors
(`persistence`, `account`, `file`, `dns`, `other`, with cloud delegated to Task
10 and session left to the built-in default executor); cleanup still fails
closed with `cleanup_failed` when a rollback spec, session runner, scope or
verification is unavailable.

Task 15 additionally ships a fake-dind/rtnet/runtime suite
(`internal/engine/playbook_e2e_test.go`) that runs the real engine, playbook
service, ATT&CK recorder, vault, approvals, cleanup orchestrator and KB ingest
without Docker. It covers step-up pause/approve/resume, single-use replay
rejection, per-segment push/audit cursor, parser-extracted credential reuse,
caps stopping before the sandbox, terminal cleanup attestation and supervisor
visibility.

### GOAD and QEMU Windows

GOAD is external: `PWNIX_LAB_GOAD_DIR` must point at an operator-supplied
checkout and `PWNIX_LAB_GOAD_LIVE=1` gates `up`/`down` in a dedicated
`pwnix-lab-goad` compose project. Nothing is bundled and no compose profile is
added.

QEMU Windows U2 scope is preflight only:
`scripts/pwnix-lab-windows.sh validate` checks the `qemu-windows` compose contract
(profile-gated, `network_mode: none`, not on `control`/`dind-net`) and the
operator-provided `windows.qcow2` + `windows.qcow2.sha256` inside the Docker
volume (the exact `windows.qcow2` entry is computed and compared; metadata is
printed). The same preflight runs before `up`. `up`/`down` require
`PWNIX_LAB_WINDOWS_LIVE=1`. Windows images and licenses are operator-supplied;
the helper image is digest-pinned. KVM is used only when the host and U3
provider wire `/dev/kvm`; otherwise QEMU runs TCG (slow). Guest
boot/WinRM/domain join/snapshot reset are U3 work.

## Environment flags

| Flag | Default | Effect |
|---|---|---|
| `PWNIX_APT_IMAGE_LIVE` | unset | Gated real-dind build/smoke of `pwnix-tools-apt:local` (`TestAPTToolImagesBuildLive`); never fakes a build |
| `PWNIX_LAB_APT_LIVE` | unset | Enables live Samba AD lab checks/playbook E2E |
| `PWNIX_LAB_APT_PLAYBOOKS` | unset | Second gate for the live playbook suite; requires `PWNIX_LAB_APT_LIVE=1` |
| `PWNIX_LAB_APT_REAL_DIND` | unset | Requires real dind+DC reachability (fails `lab dependency unavailable`, never skips) |
| `PWNIX_SAMBA_SEED_FIXTURES` | `0` | Seeds lab fixtures; requires `PWNIX_SAMBA_USER_PASSWORD` |
| `PWNIX_SAMBA_USER_PASSWORD` | unset | Lab-only fixture password (never baked/defaulted) |
| `PWNIX_SAMBA_ADMIN_PASSWORD` | unset | Lab-only Administrator password; required for live startup |
| `PWNIX_LAB_GOAD_DIR` | unset | Operator-supplied GOAD checkout for `pwnix-lab-goad` |
| `PWNIX_LAB_GOAD_LIVE` | unset | Gates GOAD `up`/`down` |
| `PWNIX_LAB_WINDOWS_LIVE` | unset | Gates QEMU Windows `up`/`down` |
| `PWNIX_KB_PACKS_DIR` | unset | Absolute offline KB pack directory |
| `PWNIX_HOST_DATA_DIR` | `./data` | Host bind for `rtd`/`rtw` `/data`; contains `rt.db`, `master.key`, artifacts and auth token. Keep private and include in backups (`scripts/pwnix-backup.sh`) |

## Fail-closed error contract

| Condition | Result |
|---|---|
| Out-of-scope/domain failure/missing port | `scope denied` before approval and container |
| Unknown action/field/flag/traversal | schema/builder error before approval |
| Missing/revoked/expired/cross-engagement/unsupported credential | `credential_unavailable`, no container |
| Approval pending/denied/expired/tampered/replayed | approval error, no execution |
| Persistence/destructive without cleanup | `cleanup_plan_missing`, no approval/container |
| L3 disabled/missing segment/rtnet unhealthy/push failure | `denied`/invocation failed before container |
| Cap exceeded | `cap_reached`, run paused, guarded action not executed |
| Cap counter/store error | `cap_counter_error`, fail closed |
| Playbook lab guard/unknown ATT&CK/unknown tool | start/compile rejected |
| Unknown experiment kind | dispatcher error, node fails closed |
| KB pack secret/unknown reference/oversize | pack rejected; no partial ingest |

## License notes (finalized)

| Component | License | Handling |
|---|---|---|
| Nmap | Nmap Public Source License (NPSL) | Internal-only; image not redistributed by default; notice at `/opt/rt/licenses/nmap` |
| NetExec | BSD-2-Clause | Bundled notice |
| Impacket | Apache-2.0 (modified) / Fortra internal-only terms | Not redistributed; LICENSE bundled in the image at `/usr/share/licenses/pwnix-tools-apt/impacket-LICENSE.txt` |
| BloodHound.py | MIT | Notice at `/opt/rt/licenses/bloodhound` |
| Certipy | MIT | Notice at `/opt/rt/licenses/certipy` |
| Kerbrute | Apache-2.0 | Notice at `/opt/rt/licenses/kerbrute` |
| evil-winrm | LGPL-3.0-only | Installed for the image inventory but not exposed as a manifest; no wrapper; internal-only notice |
| pywinrm | MIT | RT wrapper; notice under `/opt/rt/licenses` |

## Limitations and residual risks

- Certipy ccache/private keys are never stored. Certificate authentication
  requires a staged PFX/cert password credential; there is no ccache-based
  Certipy action.
- GOAD is external and operator-supplied; no lab topology is bundled.
- Windows-native binary execution, QEMU guest boot/WinRM/domain join/snapshot
  reset and cloud/lab phase-3 capabilities are U3/U5 work; U2 ships preflight
  contracts only.
- The gated live playbook suite is fixture-backed by default and was not run in
  this task (no live lab). Real dind/tool orchestration remains owned by
  production `rtw`.
- Production `rtw` now wires U3 persistence/account/file/dns/other cleanup
  executors; real cleanup still escalates honestly (`cleanup_failed`,
  `all_done=false`) when a rollback spec has no runnable session command
  runner, scope/verification fails, or a delegate is missing.
- Fake-dind e2e tests prove engine/service/approval/audit/cursor wiring, not
  real container/nftables behavior. The real L3 gateway remains covered by
  `TestL3GatewayLabSmoke` (`PWNIX_M6_LAB_SMOKE=1`); `scripts/lab-apt-validate.sh`
  validates the lab services/profile contract, not rtnet nftables behavior.
- `-race` was not run in Task 15 (container timing); no race-clean claim is
  made.
