# V2 U3 — C2, Emulation, Pivoting & Cloud Operator Guide (seed)

This guide records the pinned image/tool versions, verified licenses and
documented capability skips for the U3 service images. Pins are enforced by
`internal/sandbox` lazy-in-dind builders (`EnsureToolImage`); manifests and
service profiles reference canonical image names only. Nothing is built at
startup: images are built lazily inside dind on first authorized use.

## Canonical images and verified licenses

| Image | Tools / versions | License | Lazy builder | Notes |
| --- | --- | --- | --- | --- |
| `pwnix-lab-tools:local` | Metasploit Framework 6.5.15, Atomic Red Team commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` | BSD-3-Clause (Metasploit), MIT (Atomic) | yes | Curated 6-technique Linux Atomic subset (T1016, T1033, T1049, T1057, T1082, T1083) baked at `/opt/pwnix-atomic/atomics/<technique>/<technique>.yaml` (also `/opt/atomic-red-team/atomics`), image runs `chmod -R a+rX /opt/pwnix-atomic` so uid 65532 can read it. No host ports/privileged mode. |
| `pwnix-lab-sliver:local` | Sliver 1.6.0 (linux amd64/arm64 release binaries + license SHA-256 pinned) | GPL-3.0 (internal-only, not redistributed) | yes | Runs as uid 65532 with `/work` volume; admin listeners bound only on the engagement segment alias. |
| `pwnix-lab-pivot:local` | chisel 1.10.1, ligolo-ng 0.9.3 | MIT (chisel), GPL-3.0 (ligolo-ng) | yes | No host TUN device, host network or privileged mode. Ligolo-ng descriptor requires privileged network/TUN and fails closed in this baseline. |
| `pwnix-cloud-tools:local` | Prowler 5.55.0, Pacu 1.7.0, Stratus Red Team 2.39.0, cloud_enum 0.9 commit `21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19` | Apache-2.0, BSD-3-Clause, Apache-2.0, MIT | yes | ScoutSuite intentionally excluded to keep GPL code in a separate image. |
| `pwnix-cloud-scoutsuite:local` | ScoutSuite 5.14.0 | GPL-2.0-only (internal-only, not redistributed) | yes | Optional separate image; lazy built only when `scoutsuite_scan` is used. |

Every Dockerfile uses digest-pinned base images and verifies release
archives/licenses with pinned SHA-256 values at build time. Embedded constants
in `internal/sandbox` are byte-synced with `docker/` by tests.

## Documented skips (fail closed, no fake success)

| Artifact | Exact reason |
| --- | --- |
| `pwnix-lab-wine:local` (`rubeus_action`, `mimikatz_action`, Windows Atomic profile) | GhostPack/Rubeus 1.6.4 publishes only source archives (no prebuilt Rubeus.exe binary/checksum), and a verified Wine runtime able to execute the x64 Mimikatz 2.2.0 trunk PE binaries could not be built/smoke-tested on the arm64 dind baseline. No Dockerfile, lazy registration, manifest or `windows-tools` asset bundle is provided until verified. |
| `pwnix-lab-caldera:local` | The pinned Apache Caldera 5.0.0 archive excludes required git submodules (plugins/stockpile, sandcat assets) and its unpinned pip dependency/submodule closure was not verified for a hardened single image. Service descriptors remain unavailable and fail closed; the service action profile is validate-only against fake/offline runtimes until a pinned image exists. |
| `pwnix-lab-mythic:local` | Mythic v3.4 requires a multi-container Postgres/RabbitMQ/Hasura stack and full installer flow; no single digest-pinned hardened image verified. Optional descriptor unavailable. |
| `pwnix-lab-empire:local` | BC-SECURITY/Empire 7.1.0 build requires an unpinned multi-GB PowerShell/Mono/JDK/runtime installer closure that could not be verified reproducibly. Optional descriptor unavailable. |
| Responder (`responder` service profile) | Upstream Responder.py exits unless run as root and opens log handlers under root-owned `/opt/responder/logs` at import; incompatible with hardened uid 65532 + read-only rootfs + no added capabilities. Omitted from `pwnix-lab-tools:local` and manifest catalog. |
| `hashcat_crack` | No pinned CPU-only hashcat build verified on the pinned Alpine 3.22 image; hashcat absent from repositories and no CPU OpenCL smoke passed. Omitted from image/manifests/lazy registry. |

## Services and emulation controls

- All C2/pivot/host services are gated by U1 shared approvals (single-use,
  canonical hash bound, `consumed_ref`), capability allowlists (`NET_RAW`,
  `NET_ADMIN` lab-only), policy `LabOnly`/`RequiresLabDefault` separation and
  engagement caps (`sessions`, `actions`, ...). No service publishes host or
  public ports; listeners/API endpoints bind only the engagement segment
  network alias.
- Secrets (service admin/listener tokens, API keys) are generated with
  `crypto/rand`, sealed in the U1 vault and injected at execution via
  `runtime.SecretBindings`; metadata/events/artifacts store only
  `credential_ref` IDs and redacted output.
- Atomic Red Team atoms are loaded strictly from the pinned YAML/JSON catalog
  baked into both `pwnix-lab-tools:local` and the `rtw` worker image at
  `/opt/pwnix-atomic/atomics` (override with absolute `PWNIX_ATOMIC_DIR`). The
  loader recursively walks nested `<technique>/<technique>.yaml` directories
  with bounded depth/file count/bytes, deterministic ordering, symlink
  rejection and root confinement. The pinned image subset contains the six
  Linux discovery techniques T1016, T1033, T1049, T1057, T1082 and T1083;
  persistence/execution test fixtures under `internal/emulation/testdata` are
  test-only and are not baked into images. Downloads/URLs/external fetches,
  unknown techniques, arbitrary executors, undeclared inputs and shell-injection
  inputs fail closed. Destructive, persistence and evasion atoms are hard
  lab-only and require a pinned `cleanup_command` before any approval is
  requested. Cleanup registration/execution is attempted even when the main
  command, artifact store or attack recorder fails, with fail-closed error
  aggregation and cleanup status attestation. Runs record ATT&CK steps,
  untrusted/redacted artifacts and persistence cleanup actions with
  attestation.

## Live image build gate

Real dind builds are opt-in only with `PWNIX_TOOLS_BUILD_LIVE=1` (test
`TestM7LabImageLiveBuild`, `TestCloudToolsLiveBuild`); default test runs skip
these with an explicit reason. Live checks print verified versions and fail on
label/version/license mismatches; they never report skipped checks as passed.
Sharing the `pwnix-lab-tools:local` image requires verifying the `PWNIX_TOOLS_BUILD_LIVE=1` build on the target architecture.

## Cloud Credential Broker (Vault-Backed)

- Authoritative store: U1 `vault.Service` credentials kind `cloud` with
  `cloud_account_scopes` (provider/account/regions/projects/scopes/read-only).
  `cloud_accounts`, `cloud_credentials` and `cloud_credential_uses` are M7
  legacy inputs migrated transactionally once by
  `cloudbroker.MigrateLegacyCloudCredentials` and then retired read-only
  (`store.ErrLegacyCloudStoreRetired`).
- `ResolveScope` intersects topology `cloud_resource` assets, vault metadata +
  scope row, and engagement campaign policy (including engagement scope-rule
  validation against the resolved endpoint); missing/ambiguous scope, provider
  mismatch, revoked/expired credentials, read-only write attempts, and
  unallowlisted endpoints fail closed.
- `ScopePreview` exposes `read_only`, `allowed_actions`, `projects` and
  `scopes`; read-only scopes fail closed for `Write:true` at `PreviewScope`,
  `ResolveLease` and `Materialize` before decrypt/use. The production toolexec
  cloud path classifies mutating intent per tool/manifest/args (Pacu curated
  action read/write map, Stratus always `cloud_write`) and denies read-only
  credentials before approval or sandbox execution.
- `ValidateMaterialize`/`Materialize` record `secret_uses` and
  `cloud_credential_used` audit events with no secret material. Writes require
  single-use `cloud_action`/`cloud_write` approval via the U1 shared approval
  store; the canonical payload binds engagement/run/node, effective lab policy,
  scope/credential version and args; approval fields/lifecycle are validated
  before `ConsumeApproval` so invalid/expired/consumed/wrong-run/node/kind
  approvals are never burned. Replay/tamper/expired approvals fail. `Rotate`
  bumps version/updated_at (invalidating prior approval hashes); `Revoke`
  revokes via vault + audit; both enforce engagement/scope ownership.
- M7 account routes remain usable in vault mode (both `rtw` and `rtd` build
  the vault-backed broker and run the idempotent legacy migration at startup):
  account metadata uses `cloud_accounts` via vault-account paths while legacy
  credential tables stay retired (`ErrLegacyCloudStoreRetired`);
  `ListAccounts` merges vault scopes and account metadata; delete revokes
  scoped credentials and removes scopes.
- Credential material is transient: mode 0400 files under `/run/pwnix-cloud`
  uploaded post-start; env contains only allowlisted non-secret paths/region/
  profile values (`AWS_PROFILE=rt`, `AWS_DEFAULT_REGION`, etc.).

## Cloud Tool Pack (Pinned Manifests / Parsers)

| Manifest | Image (digest-pinned base) | Version | License | Status |
|---|---|---|---|---|
| `prowler_scan` | `pwnix-cloud-tools:local` (alpine 3.22@sha256:49340b34...) | 5.55.0 | Apache-2.0 | Shipped |
| `scoutsuite_scan` | `pwnix-cloud-scoutsuite:local` (alpine 3.22@sha256:49340b34...) | 5.14.0 | GPL-2.0-only | Shipped separate internal-only |
| `pacu_action` | `pwnix-cloud-tools:local` | 1.7.0 | BSD-3-Clause | Shipped; reads `cloud_read`, mutating actions lab-cloud |
| `stratus_run` | `pwnix-cloud-tools:local` | 2.39.0 | Apache-2.0 | Shipped; lab-cloud, always `--cleanup` |
| `cloud_enum_scan` | `pwnix-cloud-tools:local` | 0.9 | MIT | Shipped; credential-free OSINT |

Manifests use `action_classes`, strict `additionalProperties:false` schemas,
fixed curated action/technique allowlists, unified sandbox limits, and no
legacy cloud-reference field variants. Stratus `cleanup:false` is rejected.
Parsers (`prowler-json`, `scoutsuite-json`, `pacu-json`, `stratus-json`,
`cloud-enum-json`) redact secrets, bound sizes/snippets, reject trailing/noisy
JSON with sanitized fallback, and collect `/work/out` output for Prowler/
ScoutSuite.

## Cloud Runtime, Findings, Cleanup and Playbook

- `internal/cloud.Runtime` validates broker scope/approval (all approval
  binding fields prevalidated before consume), enforces caps
  (`cloud_resources`, `actions`, usage check; `cap_reached` + fail-closed counter
  errors), pushes the rtguard cloud scope/allowlist snapshot, injects broker
  material plus the `proxy-url` secret file and ProxyHosts metadata transiently
  through the M7 cloud runner, redacts output, and implements the U1
  `KindCloud` runtime lifecycle/reconcile; production `rtw` wires it as
  `Runtimes["cloud"]` and fails closed on missing guard/broker/runner.
- Production `toolexec.Executor` wires shared V2 `Caps` + `CloudFindings`;
  `executeCloud` records canonical candidate findings, untrusted evidence,
  `cloud_resources` and (write) ATT&CK steps through
  `cloud.FindingsHook.RecordCloudFindings` and fails closed when the hook is
  absent. `CloudToolRunSpec` carries `NodeID` for `rt.node` labels.
- `internal/cloud.CleanupExecutor` implements `CleanupKindCloudResource`,
  deletes only tagged/tracked resources by exact ID/ARN, verifies absence,
  updates status `deleted` with `CleanupActionID`, redacts persisted resource
  fields/tags, and returns a redacted attestation artifact. Provider backend is
  an explicit authenticated `ProviderClient` contract; production wiring has no
  real AWS/Azure/GCP implementation and fails closed, while
  `HTTPProviderClient` is loopback fake-provider only. `ListTaggedOrphan` is
  metadata-only (no decrypt/`secret_uses`).
- Playbook `cloud-audit-emulation` maps T1526/T1078.004/T1530/T1537 with
  cloud tool allowlists, cleanup/detection guidance, and runtime
  `provider/account/region/credential_ref` parameters (vault IDs only).
- Lab-cloud runbook: [lab-cloud.md](../runbooks/lab-cloud.md).

## Skips / Limitations

- Live LocalStack smoke and live dind tool builds remain gated by
  `PWNIX_LAB_CLOUD_LIVE=1`, `PWNIX_LAB_CLOUD_LOCALSTACK=1`,
  `PWNIX_M7_LAB_SMOKE=1`, `PWNIX_TOOLS_BUILD_LIVE=1`; unset tests print
  explicit `t.Skip` reasons and are never reported as passed. The live Go test
  validates LocalStack health + vault materialization only; real provider
  cleanup remains unsupported/fail-closed (fake-provider cleanup attestation is
  unit-tested).
- Normal Go tests use httptest fake providers and in-process fixtures; no live
  AWS/Azure/GCP calls are made.
