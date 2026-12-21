# Phase 3 Lab Guide (Services, Ephemeral Tools, Pivoting, Wine/QEMU Seams)

M7 Phase 3 adds **lab-only** C2/emulation/pivoting services, ephemeral
Metasploit/Atomic Red Team tools, a Windows/Wine runner seam and an explicit
`notconfigured` QEMU adapter. Everything is **default-denied** and fails
closed: global lab settings, engagement policy, matching lab profile,
per-invocation approval/step-up, scope checks, runner/image availability and
cleanup must all pass. The baseline intentionally skips tools/images that could
not be reproducibly pinned and smoke-verified; skipped tools have no manifest,
wrapper or lazy image registration and return explicit unavailable errors.

See also:

- [Cloud Pack guide](cloud-pack.md) for the Cloud pack, `lab-cloud` profile
  double opt-in, credential broker and the optional `lab-cloud` mock/smoke
  script.
- [APT/Internal, Web Phase 2 and Curated Data Tool Packs](tool-packs.md) for
  the M6 manifest/builder/parser/approval conventions and evidence handling.
- [L3 Scope Gateway guide](l3-gateway.md) for the separate `rtnet` gateway
  profile used by M6 connect-mode tools (Phase 3 uses internal lab networks or
  rtguard cloud profiles, not `rtnet`).
- [Tool library approval matrix](../research/tool-library-approval-matrix.md)
  §3.4 for the original Phase 3 research selection.

## Shipped scope, images, and skip policy

**Final shipped state (as committed):**

| Area | Planned | Shipped / verified | Skipped / unavailable |
|---|---|---|---|
| Ephemeral manifests | 5 | **5 available**: `metasploit_run`, `atomic_run` (Linux; legacy `windows_wine` variant fails closed), `rubeus_action` (BSD-3-Clause), `mimikatz_action` (CC-BY-4.0), `sharphound_collect` (GPL-3.0) | `hashcat_crack` (omitted; no manifest) |
| Service descriptors | 7 | **3 start-capable**: `sliver`, `chisel` (record-only pending baseline), `responder` (real upstream wrapper) | `caldera`, `mythic`, `empire` unavailable descriptors; `ligolo-ng` fails closed (privileged network/TUN unavailable) |
| Lazy lab images registered | 7 canonical images | `pwnix-lab-tools:local`, `pwnix-lab-sliver:local`, `pwnix-lab-pivot:local`, `pwnix-lab-wine:local` (U3 Windows WinRM helper/tool transfer image) | `pwnix-lab-caldera:local`, `pwnix-lab-mythic:local`, `pwnix-lab-empire:local` omitted; hashcat omitted |
| Runner adapters | dind, Wine, QEMU | DindRunner (services + ephemeral), WineRunner (enforces canonical/override image and isolated internal network; legacy Wine runtime fails closed), WindowsRunner/WinRM helper (QEMU Windows VM) | QEMU `notconfigured` adapter (never available; host fallback forbidden) |

**Skip policy (exact):** *keep a manifest/descriptor/image only if the pinned
image build and version/help/hardened smoke are verified in dind; otherwise
remove it from the Dockerfile, omit manifest/descriptor/image registration as
appropriate, record the exact reason, and fail closed with a capability/skip
test; never substitute a host binary or fake checksum.* Machine-readable skip
metadata: `phase3.SkippedManifests()` (`hashcat_crack`),
`phase3.HashcatUnavailableReason`,
`phase3.CalderaUnavailableReason`,
`phase3.MythicUnavailableReason`, `phase3.EmpireUnavailableReason`,
`sandbox.LabToolCapabilitySkips()`, `sandbox.LabImageCapabilitySkips()` and
descriptor `UnavailableReason` fields; sync tests assert these stay identical
to the API/UI availability/reason payload.

Verified images in the local shared dind (observed read-only at M7 Task 12;
Task 8 forced-rebuilt the tools/sliver images after the final fix commit):

| Image | Contents / labels | Local dind image ID / size | Live verification |
|---|---|---|---|
| `pwnix-lab-tools:local` | Atomic Red Team pinned commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`; Metasploit Framework `6.5.15` (204 runtime gems from pinned `Gemfile.lock`; internal-only); Responder 3.2.2.0 real upstream wrapper `/usr/local/bin/rt-responder`; wrappers `/usr/local/bin/pwnix-atomic`, `/usr/local/bin/pwnix-msf`; hashcat omitted | Not re-measured after the U3 Responder wrapper change (historical M7 digest `sha256:511c95c0c...` superseded; rebuild with `PWNIX_TOOLS_BUILD_LIVE=1`) | Historical Task 8 live forced rebuild + hardened smoke PASS 147.38s (pre-U3 Responder wrapper; U3 wrapper behavior covered by locked Docker Python wrapper tests below) |
| `pwnix-lab-sliver:local` | Sliver `1.6.0` (GPL-3.0 internal-only); `/usr/local/bin/sliver-server`; passwd home `/tmp`, `ENV HOME=/tmp` | `sha256:7e75a115f8290936faf926f93f92426fb606acd84edaadb3f12ba1d723c93ef8` (`370,419,230` bytes) | Task 8 live rebuild + hardened daemon smoke PASS (`sliver-server daemon` stayed alive ~20.76s beyond first-run extraction under uid 65532, read-only rootfs, tmpfs `/tmp` 768m, `/work` 256m, cap-drop ALL, 1GiB memory) |
| `pwnix-lab-pivot:local` | chisel `1.10.1` (MIT); ligolo-ng `0.9.3` proxy/agent (GPL-3.0 internal-only); no TUN/privileged baseline | `sha256:e92cafe09b59614fb75d71e745f8d099f1819cb97fe6518b53d411a34e8aa439` (`64,934,191` bytes) | Task 8 live rebuild/version smoke PASS |

Local dind also contains `pwnix-cloud-tools:local` and
`pwnix-cloud-scoutsuite:local` and the U3 `pwnix-lab-wine:local` WinRM helper/tool transfer image
(see [Cloud Pack guide](cloud-pack.md)); heavy C2 service images are intentionally absent. See
[Cloud Pack guide](cloud-pack.md) for task-11/task-12 live smoke status: the
guarded `PWNIX_TOOLS_BUILD_LIVE=1`, `PWNIX_M7_LAB_SMOKE=1` and
`PWNIX_LAB_CLOUD_LIVE=1` checks were **not executed** in Tasks 11/12 (env unset;
explicit `t.Skip`/script SKIP reasons recorded; no fake pass). No live
service start or live dind smoke was run in Task 12; this guide's runtime
claims rest on Task 8's live image rebuild/smoke plus Task 7/9/11 fake
runner/dind/real SQLite store tests.

### Skipped tools and descriptors (exact reasons)

| Skipped item | License (verified/pinned metadata) | Exact reason / fail-closed behavior |
|---|---|---|
| `hashcat_crack` / `rt-hashcat` | MIT (`hashcat/hashcat` `docs/license.txt`) | `hashcat_crack omitted: no pinned CPU-only hashcat build verified on the pinned Alpine 3.22 image (hashcat is absent from Alpine 3.22 repositories and no verified OpenCL CPU runtime/build smoke passed); no manifest, image wrapper or lazy image registration until verified`. Manifest absent (`toolcatalog.Get` false), policy mapping/parser kept fixture-logic only. |
| `rubeus_action` / `pwnix-lab-wine:local` | BSD-3-Clause (`GhostPack/Rubeus` LICENSE) | U3 implemented manifest/wrapper/binary staging in the `pwnix-lab-wine:local` WinRM helper/tool transfer image; routes through `WindowsRunner` over WinRM/QEMU (no Wine fallback). |
| `mimikatz_action` / `pwnix-lab-wine:local` | CC-BY-4.0 (`gentilkiwi/mimikatz` README) | U3 implemented manifest/wrapper/binary staging in the `pwnix-lab-wine:local` WinRM helper/tool transfer image; routes through `WindowsRunner` over WinRM/QEMU (no Wine fallback). |
| `pwnix-lab-wine:local` (U3 WinRM helper/tool transfer image; legacy Wine license note LGPL-2.1-or-later for the uncompiled Wine runner) | `Wine` LGPL-2.1-or-later + Rubeus BSD-3-Clause + Mimikatz CC-BY-4.0 + SharpHound GPL-3.0 + pywinrm MIT | Registered in `internal/sandbox/labwine.go`; packages `rt-winrm-helper` and pinned tool binaries. The old Wine container path for `atomic_run.windows_wine` fails closed explicitly; real Windows-native manifests route through `WindowsRunner`/WinRM/QEMU. |
| `responder` / `rt-responder` | GPL-3.0-only (`lgandx/Responder` LICENSE; pinned version 3.2.2.0 commit `fb29fe25db9135a9487c961783254b56a20f58ac`) | Implemented: wrapper validates `-I eth0|eth1`/`-w`/`-A`, copies the pinned upstream tree to writable `/work`, executes the real `Responder.py`, and service start is idempotent without a second bind. Descriptor `responder` is available with L2 profile/capabilities (`isolated_l2`, `NET_RAW`, `NET_ADMIN`). |
| `pwnix-lab-caldera:local` / `caldera` | Apache-2.0 (`apache/caldera` LICENSE) | `pwnix-lab-caldera:local skipped: the pinned Apache Caldera 5.0.0 archive excludes required git submodules (plugins/stockpile, sandcat assets) and its unpinned pip dependency/submodule closure was not verified for a hardened single image in the M7 baseline; descriptor remains optional/unavailable and fails closed`. Descriptor `caldera` `UnavailableReason` set, image unregistered. |
| `pwnix-lab-mythic:local` / `mythic` | BSD-3-Clause (`its-a-feature/Mythic` LICENSE) | `pwnix-lab-mythic:local skipped: Mythic v3.4 requires a multi-container Postgres/RabbitMQ/Hasura stack and full installer flow; no single digest-pinned hardened image could be verified in the M7 baseline; optional descriptor remains unavailable and fails closed`. Optional descriptor `mythic` unavailable, image unregistered. |
| `pwnix-lab-empire:local` / `empire` | BSD-3-Clause (`BC-SECURITY/Empire` LICENSE) | `pwnix-lab-empire:local skipped: BC-SECURITY/Empire 7.1.0 build requires an unpinned multi-GB PowerShell/Mono/JDK/runtime installer closure that could not be verified reproducibly in the M7 baseline; optional descriptor remains unavailable and fails closed`. Optional descriptor `empire` unavailable, image unregistered. |
| `ligolo-ng` (privileged TUN baseline) | GPL-3.0 (`nicocha30/ligolo-ng` LICENSE) | Image `pwnix-lab-pivot:local` ships `ligolo-proxy`/`ligolo-agent`, but the descriptor has `RequiresPrivilegedNetwork:true` and start/actions fail closed with `ErrServiceUnavailable` ("requires a privileged network/TUN; baseline lab runner is unavailable") before any runner/job/container side effect. No privileged containers, host TUN, host network or fallback are ever created. |

## Exact verified licenses, versions, and checksums

Base image for all three shipped Phase 3 images:
`alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`.

| Tool / descriptor / manifest | Upstream | Version / pin / checksums | License | Verified status / notes |
|---|---|---|---|---|
| `metasploit_run` (Metasploit Framework) | `rapid7/metasploit-framework` | `6.5.15`; source tarball SHA-256 `536d3b2b521ccb7316274fa6cdecae3b2d7216f536bb687dea195daa8fd75bed`; LICENSE SHA-256 `3188f34049114e64d1f9e40fc352c730507380bcbaf5b57686a8d55fb9e7b572`; 204 runtime gems pinned by `Gemfile.lock` (version-pinned; upstream lock has no per-gem checksums) | BSD-3-Clause | Built/smoke-verified in `pwnix-lab-tools:local`; third-party components per upstream LICENSE; internal-only/not redistributed |
| `atomic_run` (Atomic Red Team) | `redcanaryco/atomic-red-team` | commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`; tarball SHA-256 `05a3da3ea9ba4225d92983ba8066ef74f391bb4e6f3059e578b9b9f539d9bec7`; LICENSE.txt SHA-256 `65af6027045d23175366eab50e460ab3ee7790e591cb84cc32c78ac63a4c90e1` | MIT | Built/smoke-verified in `pwnix-lab-tools:local`; curated Linux subset (T1016/T1033/T1049/T1057/T1082/T1083); internal-only/not redistributed |
| `sliver` (Sliver C2) | `BishopFox/sliver` | `1.6.0`; linux-amd64 SHA-256 `1fcc81e36387421ffe639e1059c6a07f31de434635a431131e7bc984b41d7b6a`, linux-arm64 SHA-256 `49edeff25ccdb71533af194294e6ce5e4ec167ccf1d688ef9e586555cae0d724`; LICENSE SHA-256 `8b1ba204bb69a0ade2bfcf65ef294a920f6bb361b317dba43c7ef29d96332b9b` | GPL-3.0 | Built/smoke-verified in `pwnix-lab-sliver:local` incl hardened daemon start; GPL internal-only/not redistributed; implant compilation not verified/available (tmpfs `noexec`) |
| `chisel` (service `chisel`) | `jpillora/chisel` | `1.10.1`; linux-amd64 SHA-256 `0525aa3c5d457f2a4075e66221d5125d434bedf15006d3271c213f5cd6ff2230`, linux-arm64 SHA-256 `f55beb68fb99b69903df1adcff4197fbfdb82cb0ee596848c0f055dc219da983`; LICENSE SHA-256 `445b61eeea1445c155ad63e1c47b1abfa80a922f2f133577f19c12bf9582c0ff` | MIT | Built/smoke-verified in `pwnix-lab-pivot:local`; actions record-only pending baseline |
| `ligolo-ng` (service `ligolo-ng`) | `nicocha30/ligolo-ng` | `0.9.3`; proxy amd64 SHA-256 `751ba2694dc001ad4c3ea5fba8445cb5c5cc54638f592cf7d073d6aefa8a2a9a`, arm64 SHA-256 `01a5971507d78072b3b1a204bdd80218e547a75e3d5372d1f23bbd12e9e0f6c8`; agent amd64 SHA-256 `4d764f993075582784005a3abf51f281cdb87a774cb3a794672d09af9481c4b6`, arm64 SHA-256 `a11cb8d26d97e89626e314799088cd5bbd67844dac990bfa5ad5ee01b9efe682`; LICENSE SHA-256 `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986` | GPL-3.0 | Binaries built/smoke-verified in `pwnix-lab-pivot:local`, but service fail-closed (privileged network/TUN baseline unavailable); GPL internal-only/not redistributed |
| `responder` | `lgandx/Responder` | `3.2.2.0` commit `fb29fe25db9135a9487c961783254b56a20f58ac`; tarball SHA-256 `9c3bd347018652d1ab3f4552d798018586a2d406198808b108b2e7c783904a54`; LICENSE SHA-256 `8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903` | GPL-3.0-only | Implemented real upstream wrapper in `pwnix-lab-tools:local`; descriptor available |
| `pwnix-lab-wine:local` (U3 WinRM helper/tool transfer image) | `Wine` (`winehq.org`, legacy note) | Registered U3 Dockerfile with pinned tool staging | LGPL-2.1-or-later | U3 Windows-native WinRM helper/tool image; real execution via `WindowsRunner`/WinRM/QEMU, no Wine fallback |
| `hashcat_crack` | `hashcat/hashcat` | No pinned CPU-only build verified | MIT | Skipped/omitted manifest; `hashcat/hashcat` `docs/license.txt` |
| `rubeus_action` | `GhostPack/Rubeus` | `1.6.4` pinned via SharpCollection commit; default spec checksum available | BSD-3-Clause | Implemented Windows-native manifest; `GhostPack/Rubeus` LICENSE |
| `mimikatz_action` | `gentilkiwi/mimikatz` | `2.2.0-20220919` trunk x64 pinned checksum | CC-BY-4.0 | Implemented Windows-native manifest; `gentilkiwi/mimikatz` README "CC BY 4.0" |
| `caldera` (descriptor only) | `apache/caldera` | `5.0.0`; archive SHA-256 `a4e122f6862ea3cb7e856889a4a2b68ce297f74189fd845b0a51c02e1fa8c716` | Apache-2.0 | Skipped/omitted image; descriptor unavailable |
| `mythic` (descriptor only) | `its-a-feature/Mythic` | `3.4` | BSD-3-Clause | Skipped/omitted image; optional descriptor unavailable |
| `empire` (descriptor only) | `BC-SECURITY/Empire` | `7.1.0` | BSD-3-Clause | Skipped/omitted image; optional descriptor unavailable |

GPL/CC/internal-only notes: `sliver` (GPL-3.0), `ligolo-ng` (GPL-3.0) and
`responder` (GPL-3.0-only) are internal-only and not redistributed; Sliver and
ligolo-ng binaries are isolated in their canonical separate service images,
and Responder is shipped only inside the isolated `pwnix-lab-tools:local`
service image for lab-only L2 use. Metasploit Framework (BSD-3-Clause)
includes third-party components per its upstream LICENSE; Atomic Red Team is
MIT; chisel is MIT. Skipped `wine` (LGPL-2.1-or-later), `rubeus` (BSD-3-Clause),
`mimikatz` (CC-BY-4.0) and `hashcat` (MIT) are recorded for metadata/planning
only; their manifests/images are omitted. `caldera`/`mythic`/`empire` are
Apache-2.0/BSD-3-Clause but unavailable descriptors with exact skip reasons.
The manifest and API/UI `license_note` fields name the upstream repository and
license. No fake checksums are shipped; Metasploit Ruby gems are
version-pinned only where upstream provides no per-gem checksums.

## Enablement, lab profiles, and approval classes

Three lab profiles exist (strict enum):

- `lab-cloud`: isolated mock cloud providers only (see
  [Cloud Pack guide](cloud-pack.md)); never use against production cloud
  accounts.
- `lab-isolated`: internal per-engagement lab networks with no masquerade,
  no gateway/default route and no host target routing; used by Phase 3
  ephemeral tools and services.
- `lab-windows`: Windows-native tooling via the injected WinRM helper and QEMU
  Windows VM on isolated internal networks; `WindowsRunner` routes manifests,
  and uncompiled Wine variants fail closed without a host fallback.

**Default state:** global `lab_settings.allowed_lab_profiles=[]`,
`enabled_services=[]`; fresh engagement policy `phase3_enabled=false`,
`lab_profiles=[]`, `cloud_enabled=false`. No M7 tool/service is enabled by
default.

### Global lab settings API/UI

`Settings → Lab` (`/en/settings/lab`, `/vi/settings/lab`) or authenticated
REST:

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/v1/settings/lab` | Read persisted settings + descriptor catalog + persisted availability/runners/images/skipped tools (no dind calls) |
| `PUT` | `/api/v1/settings/lab` | Strict payload `{"allowed_lab_profiles":[...],"enabled_services":[...],"confirm":true}` |
| `GET` | `/api/v1/engagements/{id}/lab/services` | List engagement lab service metadata (bounded `limit`/`offset`, no secrets) |
| `POST` | `/api/v1/engagements/{id}/lab/services/{serviceID}/stop` | Request operator stop/cleanup (202 + job ID; works even when run is paused/stopped) |
| `GET` | `/api/v1/engagements/{id}/lab/services/{serviceID}/actions` | Allowlisted action metadata + recorded action metadata |
| `GET`/`PUT` | `/api/v1/engagements/{id}/policy` | Engagement opt-ins (`phase3_enabled`, `lab_profiles`, `cloud_enabled`, plus V2 fields) |

`PUT /api/v1/settings/lab` rules: both arrays required (non-null), profiles
validated against the three-profile enum (duplicates rejected), known
descriptor names only (duplicates/unknown/>64 rejected), and **`confirm:true`
is required whenever either list is non-empty** (400 without it); disabling
everything (`[]`/`[]`) needs no confirmation. Audit event
`lab_settings_updated` records profiles/services/counts/confirm only (no
secrets). UI requires a danger `ConfirmDialog` before enabling; the Settings →
Lab engagement opt-in editor builds the complete policy payload via
`policyUpdatePayloadFrom` preserving every other policy field (including
`campaign_rules_json`, `caps_json`, `step_up_classes_json`,
`allowed_capabilities_json`, L3 fields, budgets and `cloud_enabled`).

Engagement policy must set `phase3_enabled=true` **and** include the matching
profile in `lab_profiles` (and be active/authorized); `allowed_packs_tools`
must include pack `phase3` or the exact tool name. Global lab settings must
also include the descriptor's profile (and for service start, the service
name in `enabled_services`). Missing persisted `lab_availability` rows for
runner/image report **unavailable/unknown** (fail closed; rtd never probes
dind).

### Approval classes and step-up

| Tool/service action | Approval class | Risk | Notes |
|---|---|---|---|
| Ephemeral `metasploit_run`, `atomic_run` | `exploit` | `high` | `lab_only:true`, `requires_approval:true`, `lab-isolated` (`atomic_run` Windows variant `lab-windows`) |
| Service `sliver` / `caldera` / `mythic` / `empire` | `c2_listener` | descriptor `high`; action low/medium/high | Dangerous class → always approval; unavailable descriptors fail closed |
| Service `chisel`, `ligolo-ng` | `pivot_tunnel` | high/medium/low actions | Dangerous class → always approval; chisel scope enforced pre-approval; ligolo fail closed |
| Service `responder` | `l2_poisoning` | high/medium/low | Dangerous class → always approval; unavailable descriptor fail closed |
| Internal tools: start/stop/action, reconcile | descriptor class (start/stop/action); `exploit` for reconcile | start `high`, stop `medium`, status `low`, action per descriptor, reconcile `medium` | All Phase 3 internal tools set `requires_approval:true`; roles `exploit` (status also `verifier`) |

`critical` risk and dangerous classes (`credential_access`, `credential_dump`,
`remote_exec`, `adcs_abuse`, `kerberos_abuse`, `ad_graph`, `cloud_write`,
`c2_listener`, `persistence`, `destructive`, `l2_poisoning`, `pivot_tunnel`)
always require explicit per-invocation approval and never auto-allow under
`strict` or `risk_based`. The engagement policy's default V2 step-up classes
are `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`
(preserved by Settings → Lab; `step_up_classes_json`/capability fields are
round-tripped by the policy API). Internal tool approvals use the canonical
approval hash binding validated args, effective policy, service/action refs,
descriptor digest (`DescriptorDigest`), image ref/digest, lab profile,
`lab_only`, network mode; previews include service/action/approval class/lab
profile/resolved policy/descriptor digest/image ref and chisel
forwards/`mode:no-socks`/`listen_port`. Approvals expire after 15 minutes and
are single-use; start jobs re-verify the linked approved/consumed
`lab_service_start` invocation, canonical `{service,run_id}` args, run
ownership and engagement before provisioning; one approval binds at most one
service (idempotent replay, rebinding denied).

## Service catalog, lifecycle, TTL, cleanup, and reconcile

### Descriptors

| Service | Availability / license | Image / version | Profile / approval / network | Limits (Mem / CPU / Pids / TTL / timeout) | Max/engagement | Allowlisted actions |
|---|---|---|---|---|---|---|
| `sliver` | Available; GPL-3.0 internal-only | `pwnix-lab-sliver:local` 1.6.0 | `lab-isolated` / `c2_listener` / `isolated` | 1 GiB / 0.5 / 256 / 30m / 60s | 2 | `start_listener` (`protocol` tcp\|http\|mtls, `port` 1024..65535, high), `stop_listener` (`listener_id`, medium), `list_sessions` (low) |
| `chisel` | Available (record-only baseline); MIT | `pwnix-lab-pivot:local` 1.10.1 | `lab-isolated` / `pivot_tunnel` / `multi` (2 segments) | 512 MiB / 0.5 / 256 / 15m / 60s | 2 | `start_tunnel` (`remote` or `remotes` up to 16, optional `listen_port` 1024..65535; scope-checked), `stop_tunnel` (`tunnel_id`), `status` |
| `ligolo-ng` | Fail-closed (privileged network required); GPL-3.0 internal-only | `pwnix-lab-pivot:local` 0.9.3 | `lab-isolated` / `pivot_tunnel` / `multi` | 512 MiB / 0.5 / 256 / 15m / 60s | 1 | `connect_agent` (`agent_addr`), `status` (both unavailable) |
| `responder` | Available real upstream wrapper; GPL-3.0-only | `pwnix-lab-tools:local` metadata 3.2.2.0 | `lab-isolated` / `l2_poisoning` / `isolated_l2` (`NET_RAW`,`NET_ADMIN`) | 512 MiB / 0.5 / 256 / 15m / 60s | 1 | `start_poisoning`, `stop_poisoning`, `status` |
| `caldera` | Unavailable (`UnavailableReason`); Apache-2.0 | `pwnix-lab-caldera:local` metadata 5.0.0 | `lab-isolated` / `c2_listener` / `isolated` | 512 MiB / 0.5 / 256 / 30m / 60s | 1 | `list_agents`, `list_abilities`, `run_ability`, `stop_operation` (unavailable) |
| `mythic` | Unavailable optional; BSD-3-Clause | `pwnix-lab-mythic:local` metadata 3.4 | `lab-isolated` / `c2_listener` / `isolated` | 512 MiB / 0.5 / 256 / 30m / 60s | 1 | `list_callbacks`, `issue_task` (unavailable) |
| `empire` | Unavailable optional; BSD-3-Clause | `pwnix-lab-empire:local` metadata 7.1.0 | `lab-isolated` / `c2_listener` / `isolated` | 512 MiB / 0.5 / 256 / 30m / 60s | 1 | `list_agents`, `run_module` (unavailable) |

Maximum active services per engagement is `4` by default
(`DefaultMaxServicesPerEngagement = 4`), plus per-service
`MaxInstancesPerEngagement` and `max_instances_per_engagement` 1..16 bounds.
All descriptors require `LabOnly:true`, `ProductionAllowable:false`, strict
action input schemas (`additionalProperties:false`, no raw HTML/paths/secrets)
and a cleanup spec defaulting to
`{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`.
Descriptor names, action names, version, license and unavailable reason are
validated on startup (`ValidateDescriptors`, panics on invalid built-ins).

Service resource naming is deterministic per engagement/service/ID
(`pwnix-lab-<engagement>-<service>-<id>-net` or `-seg0`/`-seg1`/`-l2`, plus a
`-work` volume), labelled for orphan reconcile; service containers use hardened
settings (uid `65532:65532`, read-only rootfs, `labrunner.DefaultTmpfs()`
tmpfs `/tmp` `rw,noexec,nosuid,nodev,size=768m` + `/work`
`rw,noexec,nosuid,nodev,size=256m`, named service volumes mounted under
`/work/volumes/<name>`, cap-drop ALL, no-new-privileges, no published
ports/host bind mounts/host socket/privileged).
`isolated`/`isolated_l2` networks are internal bridges with IP masquerade
disabled and gateway mode `none` for IPv4/IPv6. `multi` creates two isolated
segments. Network capabilities are allowlisted strictly to `NET_RAW` and
`NET_ADMIN` (declared by the available Responder service descriptor for its
isolated L2 profile; `DindRunner.SupportsCapabilities` validates the allowlist
and rejects unsafe caps/non-internal networks; privileged mode is never
allowed).

### Internal service tools and queue/runtime behavior

Five Phase 3 internal tools are registered in the shared M6 engine registry
(`engine.InternalToolSpec`) with strict schemas, roles, approval/step-up and
fail-closed gates:

- `lab_service_start({service, run_id})` — roles `exploit`. Queues
  `lab_service_start` job only after approval; validates descriptor gates,
  availability, limits, one approval per service, then Manager creates
  networks/volume/container, starts it, waits health up to descriptor timeout,
  sets expiry `now+TTL`, updates availability and emits `lab_service_started`.
  Start failure cleans up (retried once), marks row failed/cleanup state,
  records `lab_service_failed` and escalation `lab_service_cleanup_failed` if
  cleanup fails.
- `lab_service_stop({service_id})` — roles `exploit`. Only enqueues a
  deduplicated `lab_service_stop` job; the rtw job handler
  (`handleLabServiceStop`) asynchronously runs Manager `StopService` cleanup
  and emits attestation events.
- `lab_service_status({service_id})` — roles `exploit`/`verifier`, risk low.
  Returns persisted metadata/status/health only (no secrets/dind calls).
- `lab_service_action({service_id, action, params})` — roles `exploit`.
  Validates allowlisted descriptor action/params and rejects secret-like
  args; baseline records actions as pending in `lab_service_actions`
  (untrusted/redacted output artifact + `lab_service_action` event) because no
  in-container exec/remote wrapper exists in M7 baseline. Chisel `start_tunnel`
  is special-cased below.
- `lab_service_reconcile({engagement_id})` — roles `exploit`. Requires explicit
  non-empty global + engagement lab profile opt-in
  (`labservice.ResolveEnabledLabProfile`) and queues a reconcile job; denied
  otherwise at sanitize/policy/execute/job handler.

Runtime split: `rtd` serves API/UI and, for operator stop, only enqueues a
`lab_service_stop` job through `LabCommander` into the shared SQLite queue;
`rtd` never talks to dind or lab runners and reads only persisted
`lab_availability`/`lab_services` state. `rtw` owns dind/guard/runners, claims
queue jobs, executes provisioning/cleanup, persists availability/status/health
for rtd, runs startup maintenance and a periodic scheduler
(`PWNIX_LAB_RECONCILE_SECONDS`, default 60; `0` disables only the periodic loop,
startup maintenance still runs). Maintenance (`runLabMaintenanceOnce`) calls
`UpdateAvailability`, `CleanupExpired`, then `Reconcile` for every engagement
(including engagements with no service rows so untracked orphans are swept).
Startup reconcile failure logs a warning but does not fake availability.

### TTL, cleanup retries, reconcile, and events

- **TTL cleanup** (`CleanupExpired`): stops active services whose `expires_at`
  is at or before now (now is at/after `expires_at`), drives `stopping` rows
  to completion even if stop enqueue failed/was lost, and reaps stale
  zero-expiry `creating`/active rows after a grace period (`creatingRecoveryMargin`
  1m + descriptor timeout).
- **Cleanup** (`StopService` → `cleanupResources`): stops (10s graceful) and
  force-removes container, removes volume(s), then removes network(s) with a
  30s per-attempt timeout. Cleanup attempts total 2 (one retry). Verified
  cleanup sets `status=cleaned`, `cleanup_state=done`, clears `last_error` and
  emits `lab_service_stopped` + `lab_service_cleanup` attestation events
  (reason, container_removed, networks, volumes). If cleanup still fails:
  `status=failed`, `cleanup_state=failed`, health unknown, `last_error`
  bounded, emits `lab_service_cleanup_failed` with `escalation:true`, and no
  `lab_service_stopped` attestation is claimed. The failed row is terminal for
  the operator stop API (409; UI **Retry stop** is shown only while
  `Stopping`): remediate dind and use periodic/startup reconcile (orphan sweep
  of leftover `rt.m7.*` resources, which leaves the terminal failed row as
  audit) or an approved `lab_service_stop` tool call (its rtw job handler
  retries `StopService`).
- **Run cleanup**: engine terminal paths (`failStartRun`, `markStopped`,
  `failRun`, `finalizeCompleted` / scheduler stop) invoke
  `cleanupPhase3Run` with a detached 30s bounded context, calling
  `Phase3Tools.CleanupRun`/`labservice.Manager.CleanupForRun` and emitting a
  run-scoped `lab_service_cleanup` event (`trigger/ok/error/scope=run`).
  `cleanupPhase3Run` is also exposed via `Engine.CleanupRun` as
  `operator_cleanup`.
- **Reconcile**: `labservice.Manager.Reconcile` recovers `stopping` rows,
  removes untracked engine-labelled orphan containers, volumes and networks
  for the engagement (one retry per resource), preserves active service
  resources, marks active rows whose container is missing/non-running as
  failed with cleanup attestation, refreshes health and availability, and
  emits events; inspect errors fail closed without deleting possibly live
  resources.
- **Operator stop API**: `POST .../lab/services/{serviceID}/stop` atomically
  transitions `creating|running → stopping` with `cleanup_state=requested`,
  audits `lab_service_stopped_by_operator` (IDs/service/status/job only),
  enqueues `lab_service_stop` and returns `202 {"job_id":"...","status":"stopping"}`.
  Repeated stop on an already-`stopping` row is idempotent (202 + idempotent
  job); terminal services return 409; unknown/wrong engagement 404; missing
  commander 503; fresh-transition enqueue failure rolls back via guarded CAS
  (503) or, if rollback loses a race, maintenance/reconcile recovers the
  `stopping` row. It works while the run is paused/stopped.
- **Kill switch / emergency cleanup runbook**:
  1. Disable global lab profiles/services via `Settings → Lab` (confirm) or
     `PUT /api/v1/settings/lab` with `{"allowed_lab_profiles":[],"enabled_services":[]}`.
     This immediately denies new starts/actions/reconcile; it does **not**
     stop already-running containers by itself.
  2. For a single service: click **Stop service** in `Settings → Lab` (or
     `POST /api/v1/engagements/{id}/lab/services/{serviceID}/stop`), confirm;
     verify row moves to `Stopping`/`Requested` then `Cleaned`/`Done` and the
     toast shows the queued job ID. **Retry stop** (idempotent) is available
     while the row is `Stopping` (for example lost/queued stop); if cleanup
     ends `Failed` with `cleanup_state=failed`, the row is terminal and the
     operator stop API returns 409 — remediate dind, then use
     periodic/startup reconcile (orphan sweep of leftover `rt.m7.*` resources,
     leaving the terminal failed row as audit) or an approved
     `lab_service_stop` tool call (its rtw job handler retries `StopService`).
  3. For a run: use the run **Stop** kill-switch action (confirm); run
     terminal hooks clean up all Phase 3 services/containers owned by that
     run and emit run-scoped `lab_service_cleanup`. Works even if rtw's
     scheduler is disabled.
  4. Global sweep: allow `rtw` startup maintenance or wait for the periodic
     reconcile (`PWNIX_LAB_RECONCILE_SECONDS` default 60), or restart `rtw`
     (SIGTERM/SIGINT triggers `CleanupAll(..., "operator_kill")` with a
     detached 30s context). An operator-approved `lab_service_reconcile` tool
     call also sweeps orphans. If `rtw` dies hard, the next startup reconcile
     removes labelled orphan containers/volumes/networks; escalate using
     `docker`/dind inspection of resources labelled `rt.m7.*` only if needed,
     never touching non-lab containers.
  5. Inspect `GET .../lab/services` and `/api/v1/logs/events` for
     `lab_service_cleanup_failed` (`escalation:true`) and remediate dind
     availability; the operator stop API returns 409 on terminal `Failed`
     rows, so use periodic/startup reconcile (orphan sweep of leftover
     `rt.m7.*` resources, leaving the failed row as audit) or an approved
     `lab_service_stop` tool call (its rtw job handler retries `StopService`).
     Missing availability rows show unavailable/unknown and deny new starts.

### Ephemeral tools (Metasploit and Atomic Red Team)

Both shipped manifests require global lab profile + engagement
`phase3_enabled` + matching `lab_profiles`, scope check of target host/URL
against engagement allow/exclude rules (exclude wins; loopback, link-local,
metadata, unspecified and shell/control chars rejected) before approval,
`lab_only:true`, image allowlist + skip metadata, runner/image availability,
hardened internal lab network (`pwnix-lab-ephem-iso-<engagement>` or
`pwnix-lab-ephem-win-<engagement>`, internal bridge, masquerade false, gateway
mode none, no host ports/mounts/socket/privileged), size/temp caps and strict
parser/redaction. No arbitrary flags/modules/options; strict secret-like arg
rejection; credentialed Phase 3 actions fail closed because no credential
resolver is wired in M7 baseline (`ErrCredentialResolverUnavailable`).

| Manifest | License / version | Image / profile / network | Approval / risk | Exact schema / allowlist | Parser & output |
|---|---|---|---|---|---|
| `metasploit_run` | BSD-3-Clause; Metasploit Framework 6.5.15 internal-only | `pwnix-lab-tools:local`; `lab-isolated`; `lab_isolated` | `exploit` / high; roles `exploit`; timeout ≤300s; max output 256 KiB | required `module_id` enum (5 curated auxiliary scanners: `auxiliary/scanner/http/http_version`, `auxiliary/scanner/smb/smb_version`, `auxiliary/scanner/ssh/ssh_version`, `auxiliary/scanner/ftp/ftp_version`, `auxiliary/scanner/portscan/tcp`), required `target` (1..255 validated host/URL), optional `options` strict subset `PORTS`/`RPORT`/`SSL`/`THREADS` 1..16/`TIMEOUT` 1..60/`VERBOSE`, `timeout_s` 1..300 | Fixed wrapper `/usr/local/bin/pwnix-msf` generates a resource script (no shell/payload/listener/post-ex), runs msfconsole, emits JSON; bounded `--list-jobs`/`--kill-jobs` maintenance flags use fixed msfconsole resource commands and fail closed when job JSON/kill output is unavailable; `metasploit-json` parser (bounded 4 MiB, redacts tickets/hashes/passwords/keys) |
| `atomic_run` | MIT; Atomic Red Team pinned commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` | `linux`: `pwnix-lab-tools:local`, `lab-isolated`, `lab_isolated`; `windows_wine`: resolves `pwnix-lab-wine:local`, `lab-windows`, `lab_windows` (skipped → fail closed) | `exploit` / high; roles `exploit`; timeout ≤300s; max output 256 KiB | required `technique_id` enum (`T1016`,`T1033`,`T1049`,`T1057`,`T1082`,`T1083` pinned atomic test GUIDs), required `target_profile` enum (`linux`,`windows_wine`), optional `timeout_s` 1..300 | Fixed wrapper `/usr/local/bin/pwnix-atomic` runs only pinned test GUID YAML executor command; `atomic-json` parser |

Skipped ephemeral manifests: `hashcat_crack` (MIT, no verified pinned
CPU-only build) — exact reason in the skipped table above. `toolcatalog.Get`
is false for hashcat; `rubeus_action` (BSD-3-Clause), `mimikatz_action`
(CC-BY-4.0) and `sharphound_collect` (GPL-3.0) are present Windows-native
manifests routed through `WindowsRunner`/WinRM/QEMU. `phase3.SkippedManifests()`
drives the API/UI skipped list with license notes.

### Wine and QEMU seams (future U3 mapping)

- **Windows-native / Wine seam**: U3 Windows-native manifests (`rubeus_action`
  BSD-3-Clause, `mimikatz_action` CC-BY-4.0, `sharphound_collect` GPL-3.0)
  route through `WindowsRunner` + `internal/winrm.Client` + the injected
  `RuntimeTransport` helper in `pwnix-lab-wine:local` against the registered
  QEMU Windows lab VM; the old `atomic_run.windows_wine` Wine container variant
  fails closed explicitly because that image is the WinRM helper/tool transfer
  image without Wine. `PWNIX_LAB_WINE_IMAGE` remains validated as a local-only
  override for legacy `WineRunner` callers.
- **QEMU**: `labrunner.QEMURunnerAdapter` is the explicit baseline
  `notconfigured` adapter: all lifecycle methods and `RunEphemeral` return
  `ErrRunnerUnavailable` with `QEMUNotConfiguredReason = "qemu runtime not
  installed (V2 U1 runtime adapter)"`, `Available` is always false
  ("qemu runtime not installed"). `toolexec` detects QEMU image refs and
  returns the explicit unavailable error without any host fallback; config
  validates `PWNIX_LAB_QEMU_IMAGE` as a local image ref when set. Future U3
  replaces/wraps this adapter with the U1 runtime QEMU provider — no fake VM
  runtime is claimed in M7.

### Pivoting (chisel and ligolo-ng): honest baseline

- **chisel** `start_tunnel` (service `chisel`, profile required `lab-isolated`,
  approval `pivot_tunnel`): schema accepts explicit `remote` or `remotes[]`
  host:port entries (up to 16, no flags/shell chars) and optional `listen_port`
  1024..65535 (default `18080`). Before approval and before any
  runner/image/container/approval side effect, every target is validated
  (reject loopback/link-local/metadata/unspecified/shell chars) and checked
  against engagement scope rules via `scope.Compile`/host matcher (exclude
  wins; out-of-scope/empty scope denies and emits `pivot_scope_denied`). The
  sanitized/preview/output/artifact/event shape preserves `listen_port`,
  forwards, mode `no-socks`, fixed server URL
  `http://127.0.0.1:8080`, and builds fixed client argv
  `/usr/local/bin/chisel client --no-color --max-retry-count 1 http://127.0.0.1:8080 <localPort>:<targetHost>:<targetPort> ...`
  (no SOCKS/reverse/shell flags). **Honest limitation:** the M7 baseline has
  no in-container exec/remote wrapper for service actions, so `start_tunnel`
  is **record-only pending**: it records a pending `lab_service_actions` row
  + redacted untrusted output artifact + `pivot_tunnel_requested` event
  (`status=pending`, `requested=true`, `execution=record_only_baseline`,
  `mode=no-socks`) and **never claims `pivot_tunnel_started` or spawns a
  tunnel process**. `stop_tunnel`/`status` likewise record pending actions.
  Network access for phase3 service containers is isolated (`multi` creates
  two internal segments, no host route).
- **ligolo-ng** descriptor requires privileged network/TUN
  (`RequiresPrivilegedNetwork:true`); start/actions fail closed with
  `ErrServiceUnavailable` before runner/job/container creation; no privileged
  container is created and there is no fallback to host TUN/network.
  `pwnix-lab-pivot:local` ships ligolo binaries and license but no host TUN
  device/privileged mode is configured.
- No live pivot/tunnel process was executed in any test; scope/argv/event
  behavior is verified by Go tests/fakes.

## Resource limits, capabilities, and environment

Unified bounds (shared across manifests, descriptors and runners):

| Limit | Default | Bounds | Behavior |
|---|---|---|---|
| Memory | `512 MiB` | `64 MiB..4 GiB` | Out-of-range rejected; effective limits exposed in approval/events |
| CPU (`nano_cpus`) | `0.5` | `0.05..2.0` | Out-of-range rejected |
| PIDs | `256` | schema `32..2048`; executor rejects `<32`/`>2048`, clamps `>1024` to `1024` | Effective default `256`, cap `1024` |
| Service TTL | per descriptor (`sliver`/`caldera`/`mythic`/`empire` 30m; `chisel`/`ligolo-ng`/`responder` 15m) | descriptor `60s..7200s` | `CleanupExpired` stops at expiry; maintenance interval `PWNIX_LAB_RECONCILE_SECONDS` default 60 |
| Service timeout / health wait | per descriptor 60s | `1s..3600s` | Health polling until timeout; failure cleans up |
| Ephemeral timeout | manifest max (300s) or request | `1..timeout_max_s` | Container wait timeout kills and force-removes container/volume |
| Output | manifest max (256 KiB Phase 3 ephemeral); runner default 1 MiB (`labrunner.DefaultLogLimitBytes`) when manifest `MaxOutputBytes` is unset | runner caps output | Bounded logs, redacted, collected files capped (max 8 files, 4 MiB each, 12 MiB total) |

Capabilities: only `NET_RAW` and `NET_ADMIN` are allowlisted
(`labrunner.CapabilityNetRaw`, `CapabilityNetAdmin`), declared by the
Responder descriptor for its `isolated_l2` profile (descriptor is available;
start/actions remain approval-gated); the runner validates capabilities and
rejects every non-allowlisted cap, non-internal network and privileged mode.
All other lab containers add no capabilities
(`cap-drop ALL`, `no-new-privileges`). The shared `isolated_l2` network
disables IP masquerade (`enable_ip_masquerade=false`) and gateway mode
(`gateway_mode_ipv4/ipv6=none`). Future extension notes: responder-like L2
tooling needs a non-root/read-only-compatible implementation; Windows-native
tools need a verified Wine/QEMU image and credential resolver; privileged
pivots need a separately approved capability/network adapter; new descriptors
must extend the validated descriptor/allowlist tables and keep GPL/CC images
separate/internal-only.

Environment variables:

| Variable | Default / effect |
|---|---|
| `PWNIX_LAB_RECONCILE_SECONDS` | TTL cleanup/orphan reconcile interval in seconds, default `60`; `0` disables periodic scheduler (startup maintenance still runs). |
| `PWNIX_LAB_WINE_IMAGE` | Optional local image ref override for WineRunner, default `pwnix-lab-wine:local`; validated as a local ref; override image must still be present/registered, no host fallback. |
| `PWNIX_LAB_QEMU_IMAGE` | Optional local image ref override validated when set; QEMU adapter remains `notconfigured`. |
| `PWNIX_M7_LAB_SMOKE=1` | Guarded real-dind smoke env (`TestCloudSecretInjectionRealDind`, `TestM7LabCloudSmoke`, `TestM7RunnerLiveSmoke`); unset prints explicit `t.Skip` reason. |
| `PWNIX_TOOLS_BUILD_LIVE=1` | Guarded live dind build/label verification (`TestCloudToolsLiveBuild`, `TestM7LabImageLiveBuild`, `TestM7RunnerLiveBuildPrereqs`); unset prints `t.Skip` reason. |
| `PWNIX_LAB_CLOUD_LIVE=1` / `PWNIX_KEEP_LAB_CLOUD=1` | Optional lab-cloud mock smoke enable/keep-running flags in `scripts/lab-cloud-smoke.sh` (see Cloud guide). |
| `PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=1` | Deployment opt-in for HTTP/private lab-cloud endpoints, default false. |
| `PWNIX_LAB_CLOUD_ENDPOINT` | Endpoint consumed by `TestM7LabCloudSmoke` when gated live; set by the smoke script. |

`scripts/lab-cloud-smoke.sh` usage (always syntax/compose checks; live mode
double-gated; `attach_lab_cloud_to_dind` explicit helper; isolated
`lab-cloud-net` internal default; trap detaches/stops unless
`PWNIX_KEEP_LAB_CLOUD=1`) is documented in the
[Cloud Pack guide](cloud-pack.md#lab-cloud-mock--localstack-setup-and-smoke-helper).
With `PWNIX_M7_LAB_SMOKE=1` the script also runs `TestM7LabCloudSmoke` and
`TestM7RunnerLiveSmoke` via `gotool-dind`; unset prints SKIP for the Go dind
smokes. `PWNIX_LAB_CLOUD_LIVE=1` without docker/dind fails nonzero.

## Security invariants and tests

Security invariants enforced in code and covered by M7 test suites (fake
dind/runner, real SQLite store/artifacts, no live cloud):

- **Default deny:** fresh global lab/cloud settings and engagement policy deny
  every Phase 3 tool/service; `critical`/dangerous classes never auto-allow;
  missing availability rows fail closed; policy/lab-profile/global gates run
  before approval and again before execution/provisioning.
- **No host access/fallback:** lab/cloud containers run only inside dind;
  non-root `65532:65532`, read-only rootfs, cap-drop ALL, no-new-privileges,
  tmpfs `noexec/nosuid/nodev`, no host socket/network/PID/IPC/home mounts, no
  published ports, internal/isolated networks or dedicated cloud network
  only, QEMU `notconfigured` error, skipped images fail closed.
- **Scope:** ephemeral targets and chisel forwards are scope-checked with
  exclude-wins before approval/container; loopback/link-local/metadata and
  shell/control chars rejected; out-of-scope pivot emits `pivot_scope_denied`;
  ligolo privileged baseline never creates containers.
- **Approvals:** canonical hashes bind effective policy, args, service/action
  refs, descriptor digest, image ref/digest, lab profile, network mode and
  (for cloud) credential/account/rate/scope context; tampered, expired, reused,
  wrong-run/node or forged start-job rows are rejected; one approval binds at
  most one service with idempotent replay and cross-engagement rebinding
  denied.
- **Secrets/redaction:** no secrets in args/argv/events/artifacts/approval
  previews/API responses/HTTP request logs/DB plaintext; cloud credentials are
  encrypted at rest and injected post-start only; phase3 credential resolver is
  nil baseline (fail closed) while redaction covers resolved credential values
  when a resolver is wired; action outputs are untrusted/redacted.
- **Cleanup:** TTL auto-stop, run terminal cleanup, operator stop job
  claim/cleanup by rtw, cleanup retry once then escalation, orphan reconcile
  with preserved active resources, persisted availability no fake success.
- **API/UI:** all M7 routes require auth (401), validate ownership/status
  (400/404/409/503), never log credential request bodies/tokens, mask
  credentials `****`; EN/VI message parity, typed paths/types, no raw HTML;
  Settings → Lab UI requires confirmation before enabling and for stop,
  shows stopping/retry states and exact unavailable reasons.

## U3 reconciliation mapping (binding contract; M7 is baseline)

Roadmap order is M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6. When U3
executes, it must reconcile M7's standalone baseline onto U1 vault/runtime
without duplicate long-term stores, tables, images, manifests or package
names:

- **Cloud credential storage:** M7 `cloudbroker.Broker` uses the narrow
  `CredentialBackend` (`internal/cloudbroker/store_backend.go`) over
  `cloud_accounts`, `cloud_credentials`, `cloud_credential_uses` encrypted with
  `secrets.Sealer`; standalone sealed store, no `internal/vault` package in
  M7. U3 adds `internal/cloudbroker/vault_adapter.go` + U3 migration
  (`000NN_v2_cloud.sql`): import `cloud_accounts` into U1 vault cloud-scope
  metadata (provider, provider account ID, regions, labels, enabled,
  `m7_cloud_account_id`); decrypt `cloud_credentials` with the M7 sealer and
  recreate as U1 vault credential kind `"cloud"` preserving M7 credential ID
  as stable `credential_ref` with metadata `{provider, cloud_account_id,
  credential_type, label, regions, m7_source_id}` re-encrypted via U1 vault
  (preserve status/revoked_at/timestamps); import `cloud_credential_uses` into
  U1 `secret_uses` (`purpose:"cloud_tool:<tool>"`, invocation/run refs + cloud
  metadata) and keep M7 table as read-only audit history referenced by
  credential ID — never two writable credential stores.
  `cloud_settings.endpoint_allowlist_json`, `credential_ttl_seconds` and
  `cloud_rate_limit_json` remain the cloud scope/settings source with identical
  validation bounds; M7 tables become read-only/retired after migration tests
  pass (migration marker recorded in SDD ledger/roadmap). Broker public methods
  `PreviewScope`/`ResolveLease`/account/credential management delegate to
  `vault.Service` through `CredentialBackend`; `credential_ref` IDs remain
  stable so manifests/approvals/UI do not change. Required U3 tests: idempotent
  import (second run no duplicates), decrypted roundtrip equals M7 value while
  DB bytes never contain plaintext at rest, revoked/disabled preserved, stable
  `credential_ref` works in `prowler_scan`/`pacu_action`, preview stays
  decrypt-free/use-free, resolve/use recorded in U1 `secret_uses`/audit, M7
  tables no longer written after switch, failure rolls back fail-closed with
  no partial vault credentials.
- **Lab runner/service lifecycle:** U3 `internal/services` + U1
  runtime/sessions/QEMU replace/adapt M7 `internal/labservice`/`internal/labrunner`
  where overlapping: map M7 `lab_services`/`lab_service_actions` onto U1
  sessions/session_actions and retire M7 service tables after import tests pass
  (no parallel tables). M7 `labrunner.Runner` provides the full
  network/volume/image/container/logs/inspect/orphan lifecycle specifically so
  U3 reuses it; `QEMURunnerAdapter` is replaced/wrapped by the U3 runtime QEMU
  provider; `rubeus_action`/`mimikatz_action` Wine manifests map to U3
  Windows-native/QEMU semantics preserving manifest names, `credential_ref`,
  `ActionPolicyForManifest`, and canonical `pwnix-lab-wine:local`/`pwnix-lab-tools:local`
  images (still skipped until verified); Responder/chisel/ligolo descriptors
  extend with U3 capability policy (`NET_RAW`/`NET_ADMIN` lab-only) and cleanup
  orchestrator attestation. Canonical image names `pwnix-cloud-tools:local`,
  `pwnix-cloud-scoutsuite:local` (kept separate/optional), and `pwnix-lab-*` are
  preserved and never duplicated. U3 adaptation tests must keep existing M7
  security tests green, validate M7 manifests with U3
  `ActionPolicyForManifest`/`credential_ref`, deny stale table reads, and
  assert no duplicate service/cloud tables or routes.

## Verification record

Historical Task 8 live dind rebuild/smoke (linux/arm64; after final fix
commit, `gotool-dind`, `PWNIX_TOOLS_BUILD_LIVE=1`):

```
--- PASS: TestM7LabImageLiveBuild (147.38s)
    --- PASS: TestM7LabImageLiveBuild/pwnix-lab-tools:local (104.28s)
    --- PASS: TestM7LabImageLiveBuild/pwnix-lab-sliver:local (22.21s)
    --- PASS: TestM7LabImageLiveBuild/pwnix-lab-pivot:local (0.13s)
    --- PASS: TestM7LabImageLiveBuild/sliver-daemon-hardened (20.76s)
```

Unset live env skip (exact printed reasons from Task 11 verification; Task 12
re-verified the same skip paths without rebuilding images):

```
reason: PWNIX_M7_LAB_SMOKE not set; real dind cloud secret injection smoke skipped
reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build of pwnix-cloud-tools:local and pwnix-cloud-scoutsuite:local skipped
reason: PWNIX_M7_LAB_SMOKE not set; live lab-cloud dind smoke skipped
reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build and version/license label verification of Phase 3 lab images skipped
reason: PWNIX_M7_LAB_SMOKE not set; real-dind secret injection visibility/mode and service lifecycle smoke skipped (run via scripts/lab-cloud-smoke.sh with PWNIX_LAB_CLOUD_LIVE=1 PWNIX_M7_LAB_SMOKE=1)
reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build verification (pwnix-cloud-tools, pwnix-cloud-scoutsuite, pwnix-lab-tools, pwnix-lab-sliver, pwnix-lab-pivot) skipped; covered by sandbox TestCloudToolsLiveBuild and TestM7LabImageLiveBuild
```

Guard `PWNIX_M7_LAB_SMOKE=1` with dependency absent fails clearly (Task 11:
`TestM7RunnerLiveSmoke` FAIL — dind unreachable at `dind:2375`, not a silent
pass). Live build/smoke env flags were **not** enabled in Task 11 or Task 12;
all hardening/lifecycle/cleanup/pivot/security claims run through default
fake-dind/fake-runner/real-store tests. Default script run:

```
[lab-cloud-smoke] PASS: compose config valid (--profile lab-cloud)
[lab-cloud-smoke] SKIP: PWNIX_LAB_CLOUD_LIVE not set; live lab-cloud smoke skipped (syntax/compose checks ran)
```

Task 12 final Docker-only verification (worktree; shared cached `pwnix`
volumes; stack services untouched):

```
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool sh -c \
  'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm web sh -c 'npm test && npm run build'
docker compose --profile lab-cloud config >/dev/null
bash -n scripts/lab-cloud-smoke.sh
PWNIX_LAB_CLOUD_LIVE= scripts/lab-cloud-smoke.sh
```

Results: Go exit 0 (all packages `ok`; every package printed `ok`, only
`internal/kbtools [no test files]`; `go vet`, `go build`, `gofmt` clean). Web
exit 0: `tests 126`, `pass 126`, `fail 0`, `skipped 0`; Next.js 15.5.31
static export 38 pages including EN/VI `settings/lab` and `settings/cloud`;
`web/tsconfig.json` + `web/next-env.d.ts` restored and
`web/tsconfig.tsbuildinfo`/`web/out`/`web/.next` removed. Compose lab-cloud
config exit 0; `bash -n scripts/lab-cloud-smoke.sh` exit 0; default script
exit 0 with the PASS/SKIP lines above. `test -f docs/guides/cloud-pack.md &&
test -f docs/guides/phase3-lab.md` printed `DOCS_EXIST_OK`.

Exact unset guarded-test output re-captured in Task 12 (all skipped, none
silently passed):

```
=== RUN   TestCloudSecretInjectionRealDind
    cloudrunner_test.go:518: reason: PWNIX_M7_LAB_SMOKE not set; real dind cloud secret injection smoke skipped
--- SKIP: TestCloudSecretInjectionRealDind (0.00s)
=== RUN   TestM7LabCloudSmokeScriptSyntaxHelpAndGates
--- PASS: TestM7LabCloudSmokeScriptSyntaxHelpAndGates (0.01s)
=== RUN   TestCloudToolsLiveBuild
    m7_images_test.go:631: reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build of pwnix-cloud-tools:local and pwnix-cloud-scoutsuite:local skipped
--- SKIP: TestCloudToolsLiveBuild (0.00s)
=== RUN   TestM7LabCloudSmoke
    m7_images_test.go:706: reason: PWNIX_M7_LAB_SMOKE not set; live lab-cloud dind smoke skipped
--- SKIP: TestM7LabCloudSmoke (0.00s)
=== RUN   TestM7LabImageLiveBuild
    m7_images_test.go:787: reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build and version/license label verification of Phase 3 lab images skipped
--- SKIP: TestM7LabImageLiveBuild (0.00s)
=== RUN   TestM7RunnerLiveSmoke
    m7_runner_test.go:349: reason: PWNIX_M7_LAB_SMOKE not set; real-dind secret injection visibility/mode and service lifecycle smoke skipped (run via scripts/lab-cloud-smoke.sh with PWNIX_LAB_CLOUD_LIVE=1 PWNIX_M7_LAB_SMOKE=1)
--- SKIP: TestM7RunnerLiveSmoke (0.00s)
=== RUN   TestM7RunnerLiveBuildPrereqs
    m7_runner_test.go:485: reason: PWNIX_TOOLS_BUILD_LIVE not set; live dind build verification (pwnix-cloud-tools, pwnix-cloud-scoutsuite, pwnix-lab-tools, pwnix-lab-sliver, pwnix-lab-pivot) skipped; covered by sandbox TestCloudToolsLiveBuild and TestM7LabImageLiveBuild
--- SKIP: TestM7RunnerLiveBuildPrereqs (0.00s)
```

Live `PWNIX_TOOLS_BUILD_LIVE=1`, `PWNIX_M7_LAB_SMOKE=1`, `PWNIX_LAB_CLOUD_LIVE=1`
runs were not executed in Task 12; no live service/container cleanup was
smoked, and optional `docker compose build rtd rtw` was not run (docs/test
change only). Historical M7 Task 12 read-only dind inspection confirmed
`pwnix-lab-tools:local` (`511c95c0cf2f`, pre-U3 Responder wrapper),
`pwnix-lab-sliver:local` (`7e75a115f829`) and `pwnix-lab-pivot:local`
(`e92cafe09b59`) labels/versions/licenses, no Responder in the old M7 image,
and both cloud images present. The U3 `pwnix-lab-tools:local` Responder
wrapper and `pwnix-lab-wine:local` helper image require a fresh
`PWNIX_TOOLS_BUILD_LIVE=1` rebuild before recording new digests.

U3 Python wrapper/helper gate (run in the locked Docker `gotool` image; not a
fake pass):

```
python3 docker/lab-tools/test_wrappers.py
python3 docker/windows-tools/test_rt_winrm_helper.py
```

Browser/Playwright evidence from Tasks 10/11 exists under the SDD ledger
`browser/` directory (`m7-en-cloud.png`, `m7-en-lab-before-stop.png`,
`m7-en-lab-stop-confirm.png`, `m7-en-lab-stopped.png`, `m7-vi-lab.png`,
`m7-vi-cloud.png`, plus Task 10 `en-*/vi-*` and `fix-*` captures); it is a
one-off Chromium run against the fresh static export with mocked API routes
(EN/VI Settings → Cloud/Lab navigation, security warnings, masked credentials,
confirm enable, stop confirmation/202 stopping state, 0 console errors). Task
10 also ran a one-off live rtd HTTP smoke (health/auth 401/settings/policy V2
round-trip). No live browser tool or live rtd/rtw/dind stack browser session
was available/attached, so the browser evidence remains static-mock (with the
one-off rtd API smoke noted); no real lab service/container start was smoked
in Task 10/11/12. Worktree build artifacts/configs restored; one-off `--rm`
containers exited; unrelated running stacks were not touched.

Docs contract: `internal/api/m7_security_test.go` now fails if either guide is
missing, if any shipped/skipped manifest/descriptor/tool license pair is not
documented on the same line/row, if skip reasons or required env/helper strings
are missing, or if docs drift from the verified license metadata.
