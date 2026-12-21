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
