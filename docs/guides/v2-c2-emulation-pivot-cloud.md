# V2 U3 — C2, Emulation, Pivoting & Cloud Operator Guide

This guide is the operator reference for the V2 U3 capabilities delivered on
top of the M6/M7 baseline, U1 foundation and U2 APT pack/playbooks: isolated
lab service profiles (Sliver, Caldera, Metasploit, Responder, chisel,
ligolo-ng), Windows-native execution through the QEMU Windows VM/WinRM helper
(Rubeus, Mimikatz, SharpHound), Atomic Red Team emulation, the vault-backed
cloud credential broker, the cloud tool pack (Prowler, ScoutSuite, Pacu,
Stratus Red Team, cloud_enum), persistence/evasion/cleanup tracking with
ATT&CK/audit evidence, operator APIs/UI, security/e2e tests and runbooks.

Everything is **default-denied and fail-closed**. The shared pipeline is:
scope → policy v2/step-up (single-use approval) → runtime/network guard
(dind/QEMU, rtnet/rtguard/L2) → artifacts/evidence → ATT&CK/cleanup/audit.
Services never publish host or public ports, bind host paths/sockets, or fall
back to host execution/tools/cloud credentials.

Related references:

- [APT/internal, web and curated tool packs](tool-packs.md)
- [Phase 3 lab baseline](phase3-lab.md)
- [Cloud pack guide](cloud-pack.md)
- [L3 scope gateway](l3-gateway.md)
- [Cloud lab runbook](../runbooks/lab-cloud.md)
- [Windows-native lab runbook](../runbooks/windows-lab.md)

## Isolated lab policy, step-up classes and caps

Enablement gates (all required before a service/emulation/cloud side effect):

1. Engagement is active and inside its authorized validity window.
2. Engagement policy has `phase3_enabled=true` (services/emulation) and/or
   `cloud_enabled=true` (cloud tools/broker); `lab_profiles` contains the
   profile's required lab profile (`lab-isolated`, `lab-windows`, `lab-cloud`).
3. Global lab settings `allowed_lab_profiles` allow `lab-isolated`/
   `lab-windows`/`lab-cloud` where applicable.
4. `allowed_packs_tools` is empty or includes the pack (`apt-internal`,
   `phase3`, `cloud`) or exact tool name.
5. Scope rules/topology match (exact targets/segments/ports for routes,
   WinRM assets and cloud endpoints/accounts/regions).
6. Runtime capability allowlist, image/VM/KVM/network providers and vault
   credential material are available (otherwise fail closed with a clear
   error and audit event; never host fallback).
7. Step-up approvals are requested/approved/consumed exactly once through the
   shared U1 approval service; caps are checked and incremented before side
   effects.

### Step-up classes (all seven are mandatory defaults)

| Class | Default requirement | Typical U3 actions |
|---|---|---|
| `c2_listener` | always step-up, lab and production | Sliver create/listener/exec/rotation, Caldera operations, Metasploit service load, Atomic discovery/exploit atoms |
| `credential_dump` | always step-up | Windows `mimikatz_action` (`credential_dump`), Windows service rotation; `rubeus_action` actions use `kerberos_abuse`/`credential_dump`; `sharphound_collect` uses `ad_graph` |
| `persistence` | always step-up, LabOnly for Atomic persistence/evasion atoms | Atomic persistence/defense-evasion atoms, persistence cleanup obligations |
| `destructive` | always step-up, LabOnly for destructive atoms | Metasploit `exploit_run`, Atomic impact atoms |
| `cloud_write` | always step-up, `lab-cloud` only | Stratus Red Team, mutating Pacu actions, cloud credential materialization for writes |
| `l2_poisoning` | always step-up, LabOnly | Responder start/stop/status |
| `pivot_tunnel` | always step-up | chisel/ligolo-ng route/rotation and tunnel actions |

Production is stricter: medium-risk actions auto-allow in `environment=lab`
but require step-up in production; high/critical always step-up; `strict`
approval mode forces step-up for every action; explicit deny campaign rules
always win over allow/step-up rules.

### `LabOnly` vs `RequiresLabDefault`

| Profile/tool | `LabOnly` (hard deny outside lab) | `RequiresLabDefault` (production needs explicit campaign rule + step-up) |
|---|---|---|
| `responder` | yes | yes (redundant guard) |
| `ligolo-ng` | yes | yes (redundant guard) |
| Atomic persistence/defense-evasion/impact atoms | yes | yes |
| Windows-native manifests (`rubeus_action`, `mimikatz_action`, `sharphound_collect`) | yes (`lab-windows` only) | yes |
| `stratus_run`, mutating `pacu_action` | yes (`lab-cloud` only) | yes |
| `sliver`, `caldera`, `metasploit`, `chisel`, `windows` service | no | yes |
| Atomic discovery atom | no | yes |
| `prowler_scan`, `scoutsuite_scan`, read-only `pacu_action`, `cloud_enum_scan` | no | no (still require approval/scope/credential rules) |

`LabOnly` violations return `ErrLabOnlyDenied` (HTTP 403/409 structured
reason) before approvals, caps, rows or containers. `RequiresLabDefault`
production violations deny without an explicit matching campaign rule;
with an explicit rule the action still requires step-up approval (production
`campaign_rules_json` field must match tool/action class/environment and any
constraints/scope).

### Caps (U1 `CapTracker`)

Before side effects the engine/services/cloud paths check and increment the
durable counters. On `policy.ErrCapExceeded` the path appends a
`cap_reached` event `{engagement_id, run_id, node_id, metric, limit}` and
denies/pauses without side effects; counter read/write errors emit
`cap_counter_error` and fail closed (never proceed). Defaults:
`max_hosts=50`, `max_accounts=20`, `max_sessions=10`, `max_vms=4`,
`max_cloud_resources=50`, `max_actions=500`; `time_box_minutes`/`max_tokens`
default unlimited (0) and are enforced at dispatch/tool boundaries.

Metrics by path: `sessions`/`vms` on service/VM session creation, `actions` on
service actions/Atomic runs/tool calls/cloud runs, `hosts`/`accounts` on
persistence records, tool target/credential attribution and created cloud
resources, `cloud_resources` on cloud resource tracking/write detonation.

### Runtime capability allowlist (`NET_RAW`, `NET_ADMIN`, lab-only)

`WorkloadSpec.Capabilities` accepts only `NET_RAW` and `NET_ADMIN`; both are
allowed only when `environment=lab` **and** the engagement policy
`allowed_capabilities_json` contains them. `DindRuntime` maps them to Docker
`CapAdd`; QEMU/other runtimes reject unsupported capabilities. `responder`
declares `NET_RAW` + `NET_ADMIN`, `ligolo-ng` declares `NET_ADMIN`; missing,
duplicated, unknown or non-lab capabilities fail closed before session/action
rows or containers are created. No `SYS_ADMIN` or privileged mode is ever
allowed.

## Service profiles and actions

All profiles are registered in `internal/services/registry.go` (strict schemas,
`additionalProperties:false`, fixed allowlists) and execute on long-lived
sessions over U1 `sessions`/`session_actions`.

| Profile | Kind | Image | Provider | TTL | Flags / caps | Step-up | Allowed actions |
|---|---|---|---|---|---|---|---|
| `sliver` | `c2` | `pwnix-lab-sliver:local` | dind | 60m | RequiresLabDefault | `c2_listener` | `start`, `health`, `rotate`, `stop`, `exec`, `file_upload`, `file_download`, `listener`, `list_sessions`, `version` |
| `caldera` | `c2` | `pwnix-lab-caldera:local` (image skipped; contract/fake-runtime only) | dind | 60m | RequiresLabDefault | `c2_listener` | `start`, `health`, `rotate`, `stop`, `start_operation`, `stop_operation`, `list_agents`, `list_abilities` |
| `metasploit` | `c2` | `pwnix-lab-tools:local` | dind | 60m | RequiresLabDefault | profile `c2_listener`; `module_check` → `credential_access`; `exploit_run` → `destructive` | `start`, `health`, `rotate`, `stop`, `module_search`, `module_info`, `module_check`, `exploit_run` |
| `responder` | `service` | `pwnix-lab-tools:local` | dind | 30m | LabOnly, RequiresLabDefault, caps `NET_RAW`,`NET_ADMIN` | `l2_poisoning` | `start`, `stop`, `status` |
| `chisel` | `pivot` | `pwnix-lab-pivot:local` | dind | 60m | RequiresLabDefault | `pivot_tunnel` | `start`, `stop`, `status`, `rotate`, `route` |
| `ligolo-ng` | `pivot` | `pwnix-lab-pivot:local` | dind | 60m | LabOnly, RequiresLabDefault, cap `NET_ADMIN` | `pivot_tunnel` | `start`, `stop`, `status`, `rotate`, `route` |
| `windows` | `service` | `windows.qcow2` | qemu | 60m | RequiresLabDefault, `lab-windows` | `credential_dump` | `start`, `health`, `rotate`, `stop`, `status` |

Profile-specific bounds:

- **Sliver:** listener input is strict (`op` start/stop, protocol
  `mtls|http|https|dns`, port `1024..65535`, optional `segment_id` must match
  the session segment; `credential_ref` if declared). The fixed listener argv
  binds only `segment:<segment_id>` (never `0.0.0.0`/host/public port); listener
  start records ATT&CK T1071/T1571. Exec commands are allowlisted; uploads use
  clean relative paths, bounded content and `PutFile` (never argv), redacted
  and artefact-recorded; downloads are bounded and redacted.
- **Caldera:** adversary/ability IDs are fixed enum allowlists, planner
  `atomic|batch`, group `red`. The image is a documented skip (see below), so
  real starts fail closed; profile/action contracts are tested with fakes.
- **Metasploit:** only curated modules/payloads/options from
  `internal/phase3` are accepted; arbitrary modules, payloads, options,
  console commands and out-of-scope targets are rejected before approvals.
  `module_check` maps to `credential_access`; `exploit_run` is `critical`
  (`destructive`) and requires step-up. Hash-only credentials fail closed
  where a password is required.
- **Responder:** requires `environment=lab`, the L2 segment provider
  (`EnsureL2Segment`/`EnsureL2Network`) and both capabilities. Start probes
  `rt-responder --status` and is idempotent (never double-binds); it starts the
  pinned real upstream wrapper in `pwnix-lab-tools:local` (path is writable
  `/work`, non-root, no host network). Extracted NTLMv1/NTLMv2 hashes are
  sealed in the vault (`source=responder`) and redacted from output/actions/
  events. Teardown removes the L2 network and attests residual removal.
- **chisel / ligolo-ng:** routes require `op` add/remove, matching
  `from_segment_id == session segment`, in-engagement `to_segment_id`, CIDR
  inside the target segment CIDR and covered by explicit engagement scope
  rules, explicit `port 1..65535`, and `protocol tcp|udp|any` (`any` lowers to
  explicit tcp+udp allow rules, never `Port:"any"`). `0.0.0.0/0`/`::/0`,
  default routes, missing ports, segment mismatches and out-of-scope CIDRs are
  rejected before approval. Routes are pushed as complete merged per-segment
  snapshots preserving other segments/engagements, audited and removed on
  stop/teardown. `ligolo-ng` fails closed without `NET_ADMIN`, outside lab, or
  without a privileged network/TUN baseline (no privileged container, host
  TUN/network or fallback).
- **windows:** service-profile lifecycle for the QEMU Windows VM; see the
  Windows-native section below.

### Lifecycle, health, rotation, TTL and teardown

- **Create:** validates profile/policy/lab gates/capabilities/segment,
  requests step-up if needed (no row/container before approval), consumes the
  approval atomically with `consumed_ref=service_create:<session_id>`,
  increments `sessions` (and `vms` for QEMU) caps, creates the U1 session row
  and a pending `session` cleanup action. Replay/expired/tampered approvals
  are rejected.
- **Start:** re-validates policy, requires the bound consumed creation
  approval, injects a freshly rotated sealed service token via vault
  `SecretBindings` (metadata stores only `token_ref`), provisions
  L2/lab-windows network resources when applicable, creates/starts the
  hardened workload, waits for health, persists status/health and records
  `session_started`. Early failures clean up partially provisioned networks
  and mark the session failed.
- **Health:** `CheckHealth` probes runtime stats/health, persists
  `ServiceHealth` metadata (`healthy|unhealthy|starting`, checked_at, bounded
  redacted detail) and emits `session_health`.
- **Rotation:** `Rotate`/action `rotate` creates a new `crypto/rand` token
  credential in the vault (`kind=api_token`, principal `service:<profile>`),
  updates metadata to the new `token_ref`/file path, revokes the previous
  token ref and records `session_rotated`. Policy step-up (for example strict
  mode or production rules) uses the shared single-use approval flow; no
  plaintext token appears in metadata/arguments/events/responses.
- **TTL/reconcile:** sessions carry `expires_at` from the profile TTL (or
  `ServiceTTL` override). `Reconcile` stops expired running/creating service
  sessions, cleans orphan containers through `labrunner.Runner`, retries
  cleanup once and reports errors.
- **Stop/teardown:** removes pivot routes first (gateway snapshot update and
  `network_flow` removal event), performs C2 teardown verification
  (Sliver listener stop + no lingering sessions, Caldera operation stop + no
  lingering agents, Metasploit job kill + no lingering jobs), stops/removes the
  runtime workload with one retry, removes L2/lab-windows networks and
  Windows topology, marks the session cleaned and writes a redacted
  attestation; `cleanup_failed` escalation is emitted on failure. Stop is
  idempotent; already-cleaned sessions do nothing.

## Session ops and secret injection

U1 base ops and U3 additive ops form the strict ten-op enum:
`start`, `health`, `rotate`, `stop`, `exec`, `file_upload`, `file_download`,
`service_action`, `listener`, `route`.

- Payload: `SessionOpPayload{Op, SessionID, ActionID, ApprovalID,
  ApprovalHash, ServiceProfile, Action, InputJSON, CredentialRef}` validated
  strictly (unknown ops/fields/whitespace/trailing JSON rejected). Base U1 ops
  reject U3 extension fields; U3 ops require a configured `services.Manager`.
- Dispatch: enqueued as job kind `session_op`; base ops execute in
  `internal/engine/session_job.go`, U3 ops in
  `internal/engine/service_job.go` via `services.Manager.HandleOp` →
  `Action`. The API consumes approvals atomically for U3 ops with
  `consumed_ref=session_action:<action_id>` before enqueue and the worker
  verifies the pre-consumed binding; duplicate dispatch/terminal actions fail
  closed.
- Secret injection: payloads carry only vault `credential_ref` IDs. At
  execution the vault resolves material into transient `SecretBindings` files
  (mode `0400`, uid/gid `65532`) or allowlisted runtime paths; action-scoped
  secret files are removed (`rm -f`) after the action and container cleanup
  removes workload files. `secret_uses` records credential use. Hash-only
  material fails closed where a password is required. Outputs/artifacts/
  action errors/events are redacted before persistence; raw secrets never
  enter args JSON, normalized argv (stored), events, prompts, artifacts, logs,
  reports, API responses or approvals.

## Windows-native execution (QEMU Windows VM + WinRM)

Windows-native tools `rubeus_action` (Rubeus), `mimikatz_action` (Mimikatz)
and `sharphound_collect` (SharpHound) execute **only** inside the isolated QEMU
Windows lab VM on `rt-labwin-<engagementID>`. There is no host Wine or host
WinRM fallback.

Requirements:

- Operator-supplied base image `windows.qcow2` + `windows.qcow2.sha256` in
  the Docker volume `pwnix-lab-vm-images` (never bundled/redistributed).
- `pwnix-qemu-runner:local` in dind (from `docker/qemu-runner.Dockerfile`) and
  the canonical `pwnix-lab-wine:local` transfer/WinRM helper image built
  lazily in dind from `docker/lab-wine-runner.Dockerfile` (pinned Python base,
  pywinrm 0.5.0 hash-locked, pinned Rubeus 1.6.4 / Mimikatz 2.2.0 /
  SharpHound 2.18.0 binaries fetched and SHA-256 verified at build time).
- Engagement `environment=lab`, `phase3_enabled=true`, policy lab profile
  `lab-windows`, global lab settings allowing `lab-windows`, and a password
  `credential_ref` for WinRM guest transport (hash-only fails with
  `winrm: hash-only credential material cannot be used`).
- KVM is optional; without `/dev/kvm` QEMU runs TCG slowly. Missing KVM/image/
  runner/VM/WinRM/network/helper fails closed with a clear error; no host
  fallback.

Network/topology:

- `sandbox.Manager.EnsureLabWindowsNetwork(ctx, engagementID)` creates/reuses
  the internal dind network `rt-labwin-<engagementID>` with a deterministic
  non-overlapping subnet, no masquerade, internal-only and labels
  `rt.engagement`/`rt.profile=lab-windows`. No host ports are published.
- `services.EnsureWindowsVMTopology` registers segment
  `lab-windows-<engagementID>` (CIDR = allocated subnet) and VM asset stored
  as kind `host` (migration CHECK) with attributes `kind:"vm"`, provider
  `qemu`, profile `qemu-windows`, address `RunnerIP`, port/`winrm_port` 5985
  and `vm_session_id`. Registration requires an existing operator-defined
  exact scope rule for `RunnerIP:5985` and fails closed instead of widening
  scope.
- QEMU args include `-netdev user,id=n0,hostfwd=tcp:0.0.0.0:5985-:5985`
  **inside the runner container only** and `-device virtio-net-pci,netdev=n0`;
  the runner is attached only to `rt-labwin-<engagementID>`, never the host.
- `internal/winrm` is an internal transport helper (no agent manifest): it
  validates the registered qemu-windows asset, segment/network, scope, global
  lab settings, policy and lab environment before driving the short-lived
  `pwnix-lab-wine:local` helper container. The helper is a real pywinrm
  WSMan Send/Receive implementation: uploads pinned `/opt/rt-windows-tools/
  <sha>/<binary>` in bounded chunks, runs fixed allowlisted commands, downloads
  bounded outputs, always removes the remote temp dir and verifies removal;
  cleanup failures fail closed.

Approvals/secrets/failure:

- Manifests are strict (`lab_profile=lab-windows`, `lab_only=true`,
  `requires_capabilities=["winrm","qemu_windows"]`, fixed action/collection
  allowlists). Step-up classes: `kerberos_abuse`/`credential_dump`/`ad_graph`;
  approvals bind target/engagement/run/node/session, asset ID, segment CIDR,
  scope-rules hash, image ref/digest, pinned binary SHA-256, reset snapshot
  and optional distinct `winrm_credential_ref` (target `credential_ref` vs
  WinRM transport credential). Tampered/expired/consumed approvals are
  rejected without burning valid rows; actions caps fail closed before
  transport.
- Extracted passwords/NTLM/Kerberos material is sealed into the vault with
  provenance and redacted from output/events/artifacts; only vault refs are
  returned. After a run reset the VM to the clean snapshot through
  `WindowsRunner.ResetWindowsVMForEngagement(ctx, engagementID, sessionID,
  snapshot)` (binds snapshot and engagement; cross-engagement sessions reject)
  and stop/remove the VM session.

## Cloud credential broker (vault-backed)

Authoritative store is U1 `vault.Service` with `credentials.kind=cloud` plus
`cloud_account_scopes`; raw keys exist only in the encrypted vault blob and
the transient material file map at execution time. There are no parallel
long-term credential tables.

- **M7 legacy migration:** `cloudbroker.MigrateLegacyCloudCredentials` /
  `Broker.MigrateLegacyCloudCredentials` maps M7 `cloud_accounts`,
  `cloud_credentials` and `cloud_credential_uses` transactionally into vault
  `credential_ref` credentials + `cloud_account_scopes` + migrated
  `secret_uses` (purpose `legacy:*`) and records the singleton
  `cloud_legacy_migration` marker. It is idempotent (second run
  `AlreadyMigrated=true`, no duplicates). After migration legacy writes return
  `store.ErrLegacyCloudStoreRetired`; M7 account routes stay compatible while
  legacy credential tables are retired read-only. Migrated credentials work
  with `credential_ref`.
- **Scope resolution:** `ResolveScope`/`PreviewScope` intersect engagement
  topology `cloud_resource` assets (provider/account/regions/projects/scopes/
  optional `cloud_endpoint`), vault credential metadata + scope row
  (read-only flag), cloud settings endpoint allowlist/rate/credential TTL, and
  engagement policy/campaign rules. Missing/ambiguous topology, provider or
  account mismatch, cross-engagement credential/scope, region outside scope,
  disabled account, revoked/expired credential, read-only write attempt and
  unallowlisted endpoint all fail closed before decrypt/use. Preview/scope
  output never includes secrets.
- **Endpoints and double opt-in:** official provider endpoints are allowed by
  default; custom/explicit allowlist entries are validated. HTTP/private/
  loopback/metadata endpoints require **all**: engagement
  `environment=lab`, `cloud_settings.lab_cloud_enabled=true`,
  `cloud_settings.allow_insecure_lab_endpoints=true`, deployment
  `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true`, explicit `endpoint_allowlist`
  entry, engagement policy `lab_profiles` includes `lab-cloud`, and topology
  asset `cloud_endpoint` (endpoint allowlist is loopback-fake only for
  cleanup). Non-allowlisted/public endpoints are denied.
- **Materialization/approval:** read-only preview never decrypts or records a
  use. `Materialize` validates scope, approval fields and single-use
  `cloud_action`/`cloud_write` approval (binds engagement/run/node/tool/action
  key/args/write flag/lab profile/lab-only/credential ref/version/updated_at/
  account/region/endpoint/image digest/network/segment/rate policy), consumes
  atomically, resolves the vault secret, builds transient files (mode `0400`,
  uid/gid `65532`, no secret in env/argv/create body), records `secret_uses`
  and a redacted `cloud_credential_used` event, and zeroes material on `Zero()`
  and all failure paths. Replayed/expired/tampered/wrong-run/node/kind
  approvals fail closed; invalid attempts are checked before consume.
- **Rotation/revocation:** `Rotate`/`RotateWithSecret` bumps credential
  version/updated_at (invalidating prior approval hashes) and keeps ownership
  scoped to engagement; `Revoke` revokes via vault + audit and makes subsequent
  preview/materialize fail closed. Revocation is exposed through the preserved
  M7 route `POST /api/v1/engagements/{id}/cloud/credentials/{credID}/revoke`.
- **Cleanup:** `cloud.CleanupExecutor` implements `CleanupKindCloudResource`,
  requires a read-write scope, validates target scope/topology, deletes only
  resources tagged `rt-engagement=<engagement>` or recorded as created/
  orphaned for the engagement/provider/account, refuses untagged/untracked or
  other-engagement resources before deleting anything, verifies absence,
  updates `cloud_resources.status=deleted` with cleanup action link, and
  returns a redacted attestation artifact `{provider,account,checked,deleted,
  failed,verified_at}`. Cleanup provider is an explicit `ProviderClient`
  contract; production has no authenticated AWS/Azure/GCP client and fails
  closed (no real provider cleanup claimed), while loopback-only
  `HTTPProviderClient` is for fake-provider tests. `ListTaggedOrphan` is
  metadata-only (no decrypt/`secret_uses`).

## Cloud tool pack

All five manifests are strict (`additionalProperties:false`, bounded output/
timeouts, curated allowlists) and ship in the canonical images:

| Manifest | Tool / image | Version | License | Schema/allowlist summary |
|---|---|---|---|---|
| `prowler_scan` | Prowler in `pwnix-cloud-tools:local` | 5.55.0 | Apache-2.0 | `cloud_account_id`, `credential_ref`; curated 30 services enum, check regex `^[a-z0-9_-]{1,64}$` max 50, severity enum, allowed regions, timeout ≤1800s; read-only `cloud_read` |
| `scoutsuite_scan` | ScoutSuite in separate `pwnix-cloud-scoutsuite:local` | 5.14.0 | GPL-2.0-only | `cloud_account_id`, `credential_ref`, allowed region, timeout ≤1800s; read-only `cloud_read`; optional separate GPL image |
| `pacu_action` | Pacu in `pwnix-cloud-tools:local` | 1.7.0 | BSD-3-Clause | `cloud_account_id`, `credential_ref`, action enum (7 read actions → `cloud_read`/medium; 3 mutating actions → `cloud_write`/high, `lab-cloud`, `lab_only`), region/timeout; fixed wrapper argv |
| `stratus_run` | Stratus Red Team in `pwnix-cloud-tools:local` | 2.39.0 | Apache-2.0 | `cloud_account_id`, `credential_ref`, 12 curated technique enum IDs (provider-validated), region; always `--cleanup`; `cloud_write`, `lab-cloud`, `lab_only`; `cleanup:false` rejected |
| `cloud_enum_scan` | cloud_enum in `pwnix-cloud-tools:local` | 0.9 (commit `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19`) | MIT | credential-free `keyword` regex `^[a-z0-9][a-z0-9-]{1,62}$`, timeout; `network_mode=research` restricted to the fixed 10-host public cloud-storage `research_hosts` allowlist; non-allowlisted hosts/endpoints rejected |

Findings/evidence/ATT&CK:

- Cloud findings are normalized to **candidate** canonical findings
  (`status=candidate`) with **untrusted** evidence linked to bounded redacted
  artifact IDs. They are **never auto-verified**; verification remains the
  U1/U4 verification gate only.
- Read-only scans (`prowler_scan`, `scoutsuite_scan`, `cloud_enum_scan`)
  annotate findings with ATT&CK cloud technique IDs (for example T1526/T1530)
  and create discovered/tracked resources without write steps; write
  detonations (`stratus_run`, mutating `pacu_action`) record `attack_steps`
  (for example T1537/T1530/T1078.004, platform `cloud`) and tag created
  `cloud_resources` with `rt-engagement=<engagement>` while enforcing
  `cloud_resources`/`hosts`/`accounts`/`actions` caps. Missing findings hook,
  malformed/unknown output, cap errors or secret-like output fail closed;
  parsers redact secret patterns and reject trailing/noisy JSON with a bounded
  sanitized fallback.
- Production `toolexec` cloud execution routes through `cloud.Runtime` +
  `cloud.FindingsHook`, pushing the rtguard cloud scope/allowlist/proxy policy
  and injecting broker material transiently; missing guard/broker/runner/hook
  fails closed.

## API/UI touchpoints preserved

M7 routes remain compatible and backed by the vault broker/`services.Manager`:
`GET/PUT /api/v1/settings/cloud`, `GET/PUT /api/v1/settings/lab`,
`GET/POST/DELETE /api/v1/engagements/{id}/cloud/accounts`,
`GET/POST .../cloud/credentials`, `POST .../cloud/credentials/{id}/revoke`,
`GET /api/v1/engagements/{id}/lab/services`, `POST .../services/{id}/stop`,
`GET .../services/{id}/actions`.

U3 additive routes:

- `GET /api/v1/service-profiles`, `GET/POST /api/v1/sessions`,
  `GET /api/v1/sessions/{id}`, `POST /api/v1/sessions/{id}/{actions,stop,rotate}`,
  `GET /api/v1/sessions/{id}/actions`, `GET /api/v1/sessions/{id}/logs`.
- `GET /api/v1/engagements/{id}/cloud-resources` (status/provider filters),
  `GET /api/v1/engagements/{id}/cloud-credentials` (masked vault cloud-kind
  list alias).
- Run views: `GET /api/v1/runs/{id}/cleanup`, `.../cleanup-actions`,
  `.../persistence`, `.../attack-steps` (tactic/technique/outcome filters),
  plus engagement attack steps.
- Approvals use the U1 shared endpoints `POST /api/v1/approvals`,
  `POST /api/v1/approvals/{id}/decide` (`.../approve`, `.../deny`),
  `GET /api/v1/approvals`; step-up responses are HTTP 409
  `step_up_required` with `approval_id`, `approval_hash`,
  `required_classes`, `reason` and perform no side effect.

UI static-export pages: `/en|vi/sessions` (Sessions / C2), `/en|vi/cloud`
(cloud resources/credentials/cleanup attestation), Settings → Cloud/Lab and
RunView cleanup/persistence/ATT&CK panels. EN/VI message parity is enforced by
web tests; pages render safe text only (no raw HTML), and secrets are masked
(`****`) in all API/UI responses.

## Mock vs live guidance and setup

Normal Go/web tests use in-process fakes, httptest fake providers/guards,
fake runtimes and temp SQLite stores; **no live cloud/provider/network, no
real dind image build and no browser/E2E live service** runs by default.

Gated live checks require explicit env flags and are reported truthfully
(`t.Skip`/script SKIP with exact reason, never a fake pass):

| Gate | Purpose |
|---|---|
| `PWNIX_TOOLS_BUILD_LIVE=1` | Build/verify pinned dind tool images (`pwnix-lab-tools`, `pwnix-lab-sliver`, `pwnix-lab-pivot`, `pwnix-lab-wine`, `pwnix-cloud-tools`, `pwnix-cloud-scoutsuite`) |
| `PWNIX_LAB_CLOUD_LIVE=1` + `PWNIX_LAB_CLOUD_LOCALSTACK=1` (+ `PWNIX_M7_LAB_SMOKE=1`) | Isolated lab-cloud mock/LocalStack reachability, seeding and vault materialization smoke |
| `PWNIX_LAB_WINDOWS_LIVE=1` | Real QEMU Windows VM boot/WinRM Rubeus/Mimikatz/SharpHound run (requires operator `windows.qcow2` + runner/helper images) |
| `PWNIX_DIND_LAB=1` | Real-dind cloud broker post-start secret injection smoke |
| `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true` | Deployment-level opt-in for explicit HTTP/private/loopback lab cloud endpoints |

### Lab-cloud LocalStack/mock setup

Use [docs/runbooks/lab-cloud.md](../runbooks/lab-cloud.md). Summary:

```sh
scripts/pwnix-lab-cloud.sh up          # starts lab-cloud-localstack on internal lab-cloud-net (no host ports)
scripts/pwnix-lab-cloud.sh status      # asserts no published ports/host bind mounts
PWNIX_LAB_CLOUD_LIVE=1 PWNIX_LAB_CLOUD_LOCALSTACK=1 scripts/pwnix-lab-cloud.sh smoke
scripts/pwnix-lab-cloud.sh down        # or kill-switch
```

`compose --profile lab-cloud` provides the M7 static mock `lab-cloud` and the
pinned `localstack/localstack:4.0.3` service (`lab-cloud-localstack`) on
`lab-cloud-net` (`internal: true`, default `172.34.10.0/24`, no host
ports/mounts, uid/gid 1000, cap_drop ALL). The optional attach of dind to
`lab-cloud-net` is off by default and only happens with
`PWNIX_LAB_CLOUD_ATTACH_DIND=1` or the smoke script's temporary attach (which
disconnects on teardown unless `PWNIX_KEEP_LAB_CLOUD=1`). The smoke validates
the mock, seeds dummy S3/IAM resources via `awslocal`, checks LocalStack health
from dind and runs the gated Go vault materialization smoke. Real provider
cleanup remains unsupported/fail-closed; fake-provider cleanup attestation is
unit-tested.

Required cloud endpoint gates for lab endpoints: engagement lab environment,
`cloud_settings.lab_cloud_enabled=true` and
`allow_insecure_lab_endpoints=true`, deployment
`PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true`, explicit endpoint allowlist entry,
engagement policy lab profile `lab-cloud`, and topology cloud_resource asset
with `cloud_endpoint`.

### Windows lab setup

Use [docs/runbooks/windows-lab.md](../runbooks/windows-lab.md). Summary:
provision `windows.qcow2` + `windows.qcow2.sha256` into the
`pwnix-lab-vm-images` volume, keep `pwnix-qemu-runner:local` available in
dind, run `scripts/pwnix-lab-windows.sh validate`, then use the U3 APIs/UI
with `PWNIX_LAB_WINDOWS_LIVE=1` only when running real live VM checks.
`scripts/pwnix-lab-windows.sh kill-switch` stops/removes only the
`qemu-windows` compose container without touching the VM volume or running a
global compose down.

## Verified license inventory

Versions are pinned in the embedded lazy Dockerfiles and asserted by tests;
licenses are recorded in manifests/service profiles/image labels. Internal-only
GPL/CC images/tools are not redistributed outside local builds.

| Component | Version / pin | Upstream LICENSE source | License | Notes |
|---|---|---|---|---|
| Sliver | 1.6.0 | `BishopFox/sliver` LICENSE | GPL-3.0 | `pwnix-lab-sliver:local`; internal-only, not redistributed; implant compilation not verified/available |
| MITRE Caldera | 5.0.0 | `apache/caldera` LICENSE | Apache-2.0 | `pwnix-lab-caldera:local` skipped (archive lacks required submodules/unpinned deps); contract/fake-runtime only |
| Metasploit Framework | 6.5.15 | `rapid7/metasploit-framework` LICENSE | BSD-3-Clause | `pwnix-lab-tools:local`; third-party components excluded per upstream copyright file; internal-only |
| Responder | 3.2.2.0 (commit `fb29fe25db9135a9487c961783254b56a20f58ac`) | `lgandx/Responder` LICENSE | GPL-3.0-only | `pwnix-lab-tools:local`; bounded non-root wrapper; internal-only, not redistributed |
| chisel | 1.10.1 | `jpillora/chisel` LICENSE | MIT | `pwnix-lab-pivot:local` |
| ligolo-ng | 0.9.3 | `nicocha30/ligolo-ng` LICENSE | GPL-3.0 | `pwnix-lab-pivot:local`; binaries included but baseline fails closed without privileged TUN/network; internal-only |
| Atomic Red Team | commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` | `redcanaryco/atomic-red-team` LICENSE | MIT | `pwnix-lab-tools:local` curated Linux subset T1016/T1033/T1049/T1057/T1082/T1083 |
| Stratus Red Team | 2.39.0 | `DataDog/stratus-red-team` LICENSE | Apache-2.0 | `pwnix-cloud-tools:local` |
| Prowler | 5.55.0 | `prowler-cloud/prowler` LICENSE | Apache-2.0 | `pwnix-cloud-tools:local` |
| ScoutSuite | 5.14.0 | `nccgroup/ScoutSuite` LICENSE | GPL-2.0-only | separate optional `pwnix-cloud-scoutsuite:local`; internal-only, not redistributed |
| Pacu | 1.7.0 | `RhinoSecurityLabs/pacu` LICENSE | BSD-3-Clause | `pwnix-cloud-tools:local` |
| cloud_enum | 0.9 (commit `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19`) | `initstring/cloud_enum` LICENSE | MIT | `pwnix-cloud-tools:local` |
| Rubeus | 1.6.4 | `GhostPack/Rubeus` LICENSE | BSD-3-Clause | binary in `pwnix-lab-wine:local` WinRM helper/tool transfer image; internal-only |
| Mimikatz | 2.2.0-20220919 trunk x64 | `gentilkiwi/mimikatz` LICENSE/README | CC BY 4.0 | binary in `pwnix-lab-wine:local`; internal-only, not redistributed |
| SharpHound | 2.18.0 (SpecterOps/SharpHound 2.X) | `SpecterOps/SharpHound` LICENSE | GPL-3.0 | binary in `pwnix-lab-wine:local`; internal-only, not redistributed |
| Mythic | 3.4 (optional/deferred) | `its-a-feature/Mythic` LICENSE | BSD-3-Clause | optional M7 descriptor/image deferred (multi-container Postgres/RabbitMQ/Hasura stack not verified as single hardened image) |
| Empire | 7.1.0 (optional/deferred) | `BC-SECURITY/Empire` LICENSE | BSD-3-Clause | optional M7 descriptor/image deferred (unpinned multi-GB PowerShell/Mono/JDK runtime closure not verified) |

## Skip notes, deferred items and error handling

Documented skips (fail closed, no fake success):

| Item | Exact reason / behavior |
|---|---|
| `pwnix-lab-caldera:local` / `caldera` real image | Pinned Caldera 5.0.0 archive excludes required submodules and dependency closure is not reproducibly verified; image unregistered, profile contract validated with fakes, real start fails closed |
| `pwnix-lab-mythic:local` / `mythic` | Multi-container stack/full installer flow not verified as a single hardened image; optional descriptor/image deferred/unavailable |
| `pwnix-lab-empire:local` / `empire` | Unpinned multi-GB PowerShell/Mono/JDK installer closure not verified reproducibly; optional descriptor/image deferred/unavailable |
| `hashcat_crack` | No pinned CPU-only hashcat build verified on pinned Alpine 3.22 (no OpenCL/CPU smoke); omitted from images/manifests/lazy registry and fails closed |
| `evil_winrm_exec` | Pinned evil-winrm 4.1 has no non-interactive command flag; manifest intentionally omitted/fail-closed; use `winrm_powershell` |
| Atomic `atomic_run.windows_wine` / legacy Wine path | `pwnix-lab-wine:local` is the WinRM helper/tool-transfer image (no Wine runtime); legacy variant fails closed explicitly; Windows execution uses `WindowsRunner`/QEMU/WinRM |
| Real cloud provider cleanup API | Production has no authenticated AWS/Azure/GCP `ProviderClient`; cleanup fails closed as unsupported. Fake loopback `HTTPProviderClient` is tests-only; no live provider cleanup claimed |
| Live LocalStack/provider smoke | Gated by env flags; unset prints SKIP with reason. The live Go test validates LocalStack health + vault materialization only, not tagged cleanup |
| Live Windows VM boot/WinRM | Gated by `PWNIX_LAB_WINDOWS_LIVE=1` + operator-supplied `windows.qcow2`; unset skips with reason |
| Live dind image builds | Gated by `PWNIX_TOOLS_BUILD_LIVE=1`; unset skips with reason |
| OAST callback routing | Remains U5; U3 lab-cloud scripts add no host ports or OAST callback exposure |

Error handling/fail-closed summary:

- Missing policy/scope/topology/network snapshot, disabled phase3/cloud,
  absent/wrong lab profile, lab-only violation in production, missing
  capability, capability outside lab/allowlist, policy deny, unknown service/
  action/profile, malformed or extra args, out-of-scope target/CIDR/segment/
  port, unregistered/mismatched qemu-windows asset, unallowlisted cloud
  account/region/endpoint, unavailable image/VM/KVM/runner/helper/WinRM/
  LocalStack/rtnet/guard/broker, revoked/expired/hash-only credential,
  missing counter tracker/store, unconsumed/consumed/expired/tampered approval
  → deny/fail with a clear sanitized error, audit event where applicable, zero
  side effects and no host fallback.
- Cleanup failures retry once, then mark the action failed, emit
  `cleanup_failed` with escalation and produce `cleanup_attestation` with
  `all_done:false` (visible in API/report/UI); successful teardown produces
  `all_done:true` with redacted per-action status rows and verified absence of
  containers/VMs/listeners/routes/tagged cloud resources.
- Secrets never appear outside the vault encrypted blob/transient file map;
  redaction covers exact vault secrets and common patterns across args,
  outputs, artifacts, events, logs, approvals and API/UI responses.
