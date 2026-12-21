# APT lab runbook (Samba AD, GOAD, QEMU Windows)

This runbook covers the V2 U2 lab validation layer for the APT pack and
ATT&CK playbooks. It is written for an isolated lab host. Every live step is
opt-in; default `go test` and default compose commands never start lab
services.

## Safety boundaries

- The default compose stack stays `dind`/`rtd`/`rtw`. The APT lab services are
  profile-gated (`lab-apt` and `qemu-windows`) and are never attached to
  `control` or `dind-net`.
- No helper runs a global `docker compose down`. Only the profile services and
  their network are stopped/removed by the lab scripts.
- Do not run the live flows on a shared Docker daemon that also hosts
  unrelated `pwnix-*` workloads unless you have verified the subnet and
  container names. The scripts pin `COMPOSE_PROJECT_NAME=pwnix` by
  default, matching the main stack.
- Lab credentials are lab-only. Do not reuse them outside the lab and do not
  expose the `lab-apt` profile to an untrusted network.

## Prerequisites

- Docker Engine/Desktop with compose v2.
- `bash` on the operator host (the scripts are bash; the `gotool` image itself
  intentionally has no bash).
- Enough RAM/disk for Samba AD plus any GOAD/QEMU lab you add. GOAD can need
  16-32 GB RAM and 100+ GB disk; QEMU Windows images are large and TCG boots
  are slow.
- For the gated Go suite, the repo's `gotool` image (built by compose) and Go
  modules cache.

## Samba AD lab

Services (profile `lab-apt`):

| Service | Address | Ports | Notes |
|---|---|---|---|
| `samba-ad` | `172.33.10.10` (default) | 88, 389, 445 | Samba AD DC, realm `LAB.RT`, domain `LAB` |
| `member` | dynamic on `lab-apt-net` | n/a | Alpine client: `ldapsearch`, `smbclient`, `kinit`, `cifs-utils`, `python3` |

### Basic commands

```sh
# Start/stop only the lab-apt services (waits for health)
scripts/pwnix-lab-apt.sh up
scripts/pwnix-lab-apt.sh status
scripts/pwnix-lab-apt.sh down

# Base smoke: syntax + compose always, live only with PWNIX_LAB_APT_LIVE=1
scripts/lab-apt-smoke.sh
PWNIX_LAB_APT_LIVE=1 PWNIX_SAMBA_ADMIN_PASSWORD=... scripts/lab-apt-smoke.sh

# Full validation (always checks; live requires the admin password)
scripts/lab-apt-validate.sh
PWNIX_LAB_APT_LIVE=1 PWNIX_SAMBA_ADMIN_PASSWORD=... scripts/lab-apt-validate.sh
```

`lab-apt-validate.sh` always checks:

- `bash -n` for the five lab scripts;
- `docker compose config` for default, `lab-apt` and `qemu-windows`;
- `lab-apt`/`qemu-windows` are profile-gated and isolated from
  `control`/`dind-net`;
- `qemu-windows` keeps `network_mode: none`;
- `PWNIX_SAMBA_SEED_FIXTURES` defaults to `"0"` and the fixture user password has
  no baked-in default;
- GOAD and QEMU Windows helpers fail closed without an operator checkout or
  image volume.

### Unit and fixture suite (no lab services)

These run in the ordinary `gotool` container and never start lab services:

```sh
# Task 15 security matrix across every APT manifest.
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool \
  go test ./internal/toolexec -run TestAPTSecurity -count=1

# Fake-dind/rtnet/runtime playbook e2e: real engine, store, approvals, vault,
# attack/cleanup hooks and KB ingest; no containers.
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool \
  go test ./internal/engine -run TestPlaybookE2E -count=1

# Playbook validator/compiler/catalog (includes catalog inputs -> real builder).
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool \
  go test ./internal/playbooks -count=1
```

The Task 15 e2e suite covers approval pause/approve/resume, single-use replay,
per-segment gateway push and audit cursor resume, parser-extracted credential
reuse via `credential_ref`, caps stopping before the sandbox, terminal cleanup
attestation, KB pack ingest/sanitized search and supervisor tool visibility.

### Gated APT image build/smoke

The image build test talks to dind and must run on the `gotool-dind` service
(attached to `dind-net`), not on the default `gotool` service:

```sh
PWNIX_APT_IMAGE_LIVE=1 COMPOSE_PROJECT_NAME=pwnix \
  docker compose --profile dind run --rm gotool-dind \
  go test ./internal/sandbox -run TestAPTToolImagesBuildLive -count=1
```

It builds `pwnix-tools-apt:local` into dind, asserts UID 65532, the pinned Nmap
7.97 and eight NSE scripts, NetExec 1.5.1, Certipy 5.1.0 auth flags, evil-winrm
4.1, helper `--help`/syntax, the US-ASCII license inventory, and the absence of
secret echo in helper error JSON. Without `PWNIX_APT_IMAGE_LIVE=1` it logs
`SKIP: PWNIX_APT_IMAGE_LIVE not set; real dind APT image build not requested` and
exits 0. It never fakes a pin or a build.


### Env overrides

| Variable | Default | Meaning |
|---|---|---|
| `PWNIX_LAB_APT_SUBNET` | `172.33.10.0/24` | `lab-apt-net` subnet |
| `PWNIX_LAB_APT_IP` | `172.33.10.10` | `samba-ad` static IP |
| `PWNIX_SAMBA_REALM` | `LAB.RT` | Kerberos realm |
| `PWNIX_SAMBA_DOMAIN` | `LAB` | NetBIOS domain |
| `PWNIX_SAMBA_ADMIN_PASSWORD` | unset | required admin/DC password (no default; startup fails clearly) |
| `PWNIX_SAMBA_USER_PASSWORD` | unset | fixture user password; required when seeding |
| `PWNIX_SAMBA_SEED_FIXTURES` | `"0"` | seed fixtures only when `"1"` |
| `PWNIX_KEEP_LAB_APT` | unset | keep containers/network/images after validation |
| `PWNIX_LAB_APT_ATTACH_DIND` | unset | idempotently connect running `dind` to `lab-apt-net` for gateway reachability |

Change `PWNIX_LAB_APT_SUBNET` and `PWNIX_LAB_APT_IP` together when the default
subnet is already allocated.

### Deterministic fixtures (opt-in, changes lab state)

With `PWNIX_SAMBA_SEED_FIXTURES=1` and `PWNIX_SAMBA_USER_PASSWORD` set, the DC
entrypoint seeds:

- `svc_sql` with SPN `MSSQLSvc/svc_sql.<realm-lowercase>:1433`;
- `alice`, `bob`;
- `rt_operator`, added to `Domain Admins` using
  `PWNIX_SAMBA_ADMIN_PASSWORD`;
- groups `RT-Lab-Operators` (`alice`, `bob`) and `RT-Lab-SQL` (`svc_sql`).

The seed is idempotent: a second container startup detects existing users,
groups and the SPN (the validator's seed self-test runs the entrypoint twice
against a fake `samba-tool` that prints Samba's leading-whitespace SPN output
and rejects duplicates). If seeding is requested without
`PWNIX_SAMBA_USER_PASSWORD`, the DC container fails with a clear error instead of
inventing a password. `samba-tool user create` still receives the password as
lab-only argv inside the disposable DC container; never run this profile on a
host where process argv is shared with untrusted users.
`lab-apt-validate.sh` explicitly exports `PWNIX_SAMBA_SEED_FIXTURES=1` only for
the gated playbook invocation and documents the state change.

### Live validation details

With `PWNIX_LAB_APT_LIVE=1`, the validator:

1. starts only `samba-ad`/`member` and waits for health;
2. checks LDAP `namingContexts` contains the DN derived from
   `PWNIX_SAMBA_REALM` (default `LAB.RT` -> `DC=lab,DC=rt`);
3. checks TCP 88/389/445 from `member`;
4. when seeded, checks `kinit alice@<realm>` and an authenticated SMB share
   listing from `member`; otherwise checks an Administrator listing;
5. optionally attaches/detaches `dind` only when
   `PWNIX_LAB_APT_ATTACH_DIND=1` (trusted host orchestration; the script records
   whether it attached and detaches only in that case);
6. removes the lab services/network and unused project images unless
   `PWNIX_KEEP_LAB_APT=1`. Volumes and the main stack are untouched. A dind
   attachment made by the script is always detached during cleanup, even when
   `PWNIX_KEEP_LAB_APT=1` keeps the lab services.

Exit codes:

- `0`: pass, or a documented skip when the live env flag is unset;
- `1`: FAIL (a live check or always check failed);
- `2`: an explicit gate was set but a prerequisite is missing (for example
  `PWNIX_LAB_APT_PLAYBOOKS=1` without `PWNIX_LAB_APT_LIVE=1`); this is never reported
  as a pass.

### Samba AD smoke

```sh
scripts/lab-apt-smoke.sh                     # syntax + compose only
PWNIX_LAB_APT_LIVE=1 \
PWNIX_SAMBA_ADMIN_PASSWORD=... \
scripts/lab-apt-smoke.sh
```

With seeding enabled, add `PWNIX_SAMBA_SEED_FIXTURES=1
PWNIX_SAMBA_USER_PASSWORD=...`. The smoke preflights the seed password **before**
starting the lab and exits `2` when it is missing (no partial bring-up). It
checks LDAP namingContexts, TCP 88/389/445 from the member, and, when seeded,
`kinit alice@<realm>` plus an authenticated SMB listing. The default
(non-seeded) path checks the Administrator listing. Cleanup removes only
`lab-apt` services/network and unused project images unless
`PWNIX_KEEP_LAB_APT=1`; it never runs a global `docker compose down`.

## Gated playbook suite

```sh
PWNIX_LAB_APT_LIVE=1 \
PWNIX_LAB_APT_PLAYBOOKS=1 \
PWNIX_SAMBA_SEED_FIXTURES=1 \
PWNIX_SAMBA_USER_PASSWORD='<lab fixture password>' \
PWNIX_SAMBA_ADMIN_PASSWORD='<lab admin password>' \
PWNIX_SAMBA_REALM=LAB.RT PWNIX_SAMBA_DOMAIN=LAB \
  scripts/lab-apt-validate.sh
```

The validator runs:

```sh
docker compose run --rm gotool \
  go test ./internal/engine -run TestLabAPTPlaybookE2ELive -count=1
```

The Go test skips with
`PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set; live lab playbook suite not run`
unless both gates are set. When gated it requires
`PWNIX_SAMBA_SEED_FIXTURES=1` and `PWNIX_SAMBA_USER_PASSWORD`; missing prerequisites
fail as `lab dependency unavailable: ...` (never a skip/pass).

Subtests:

1. **Pass run**: syncs the embedded catalog, creates a lab APT engagement
   profile/scope (`<dc>/24`, explicit ports 88/389/445), seeds a vault
   credential, runs `ad-enumeration`, and asserts a completed run/playbook,
   ATT&CK steps with evidence artifact refs, detection guidance, cleanup
   attestation `all_done=true`, and no credential plaintext in events,
   evidence refs or artifacts.
2. **Wrong credential**: uses a deliberately wrong vault credential. Credential
   backed tools fail closed; only the credential-free nmap step may succeed and
   produce an artifact. No successful credential-backed ATT&CK step and no
   secret leak is allowed.
3. **Persistence cleanup**: runs `ad-persistence-cleanup-lab` with a test
   cleanup executor for `persistence` and `account`, and asserts three cleanup
   actions done, rollback done, `cleanup_attestation` with all actions done,
   and no non-terminal orphans.
4. **Production executor gap**: runs the same persistence playbook without
   kind executors and asserts the orchestrator escalates honestly
   (`cleanup_failed`, `all_done=false`) instead of pretending cleanup worked.

### Fixture mode vs real dind

By default the gated Go suite uses fixture tool execution while the engine,
playbook catalog, vault, ATT&CK hooks, artifacts and cleanup orchestrator are
real. The credential fixture resolves via the vault and fails when the stored
secret does not match the env password.

`PWNIX_LAB_APT_REAL_DIND=1` makes the test require a reachable dind endpoint and
the lab DC ports 88/389/445. The validator starts a dedicated `gotool`
container attached to both `lab-apt-net` and `dind-net` (it cannot use
`docker compose run` for two networks), passes `PWNIX_DIND_HOST`, and fails with
`lab dependency unavailable` instead of skipping when either side is missing.
Real sandbox tool orchestration is intentionally **not** started from the
test: production `rtw` owns dind/rtnet provisioning, and a test must not mutate
a shared running dind. The mode therefore proves the real dependencies are
reachable while tool execution remains fixture-backed.

### Production cleanup executors (U3 Task 11)

Production `rtw` now wires U3 `attack.CleanupExecutors` for non-session
cleanup kinds (`persistence`, `account`, `file`, `dns`, `other`); cloud
resource cleanup delegates to the U3 Task 10 cloud executor, and the built-in
session cleanup executor remains authoritative (including QEMU KindVM
overlay removal and `remove:false` retention plus rich service teardown
attestations). Cleanup still fails closed and escalates honestly
(`cleanup_failed`, `all_done=false`) when a rollback spec has no runnable
session command runner, scope/verification fails, or a delegate is missing.
The gated suite proves both paths: an injected executor drains to done, and a
production-shaped empty executor map escalates honestly.

## External GOAD (not bundled)

GOAD is never vendored or added as a compose profile. Clone/provision it
separately and point `PWNIX_LAB_GOAD_DIR` at the checkout:

```sh
PWNIX_LAB_GOAD_DIR=/srv/labs/GOAD scripts/pwnix-lab-goad.sh status
PWNIX_LAB_GOAD_DIR=/srv/labs/GOAD PWNIX_LAB_GOAD_LIVE=1 scripts/pwnix-lab-goad.sh up
PWNIX_LAB_GOAD_DIR=/srv/labs/GOAD PWNIX_LAB_GOAD_LIVE=1 scripts/pwnix-lab-goad.sh down
```

- The path must be absolute, a real directory (not a symlink), never `/` or
  `$HOME`, and contain a compose file in the root or `./docker`.
- `up`/`down` use the dedicated project `PWNIX_LAB_GOAD_PROJECT` (default
  `pwnix-lab-goad`) and never touch the pwnix compose project.
- Supply an isolated subnet (for example `172.34.10.0/24`) that does not
  overlap `lab-net` (`172.31.240.0/24`), `lab-apt-net` (`172.33.10.0/24`),
  `dind-net`, or the host LAN. The repo does not create that network.
- Without `PWNIX_LAB_GOAD_LIVE=1`, `up`/`down` print a SKIP and exit 0; `status`
  is read-only.

## QEMU Windows (U2 preflight, U3 provisioning)

U2 only validates the compose contract and the operator-provided base image.
U3 extends `scripts/pwnix-lab-windows.sh` with guest boot, WinRM enablement,
hostname/domain join and snapshot reset.

```sh
# 1. Provision the base image into the Docker volume (never a host path):
#    docker volume create pwnix_pwnix-lab-vm-images
#    copy windows.qcow2 and windows.qcow2.sha256 into the volume
scripts/pwnix-lab-windows.sh validate
PWNIX_LAB_WINDOWS_LIVE=1 scripts/pwnix-lab-windows.sh up
PWNIX_LAB_WINDOWS_LIVE=1 scripts/pwnix-lab-windows.sh down
```

- Volume: `PWNIX_LAB_VM_VOLUME` (default
  `<COMPOSE_PROJECT_NAME>_pwnix-lab-vm-images`).
- Required files: `windows.qcow2` plus `windows.qcow2.sha256` with an explicit
  `windows.qcow2` entry; the helper computes the image digest and compares it
  to that entry (a checksum line for any other filename is rejected). Optional
  `windows.meta.json` (source/license/build) is printed but never uploaded.
- `up` runs the same image/checksum preflight before booting.
- Host-path fallback is refused (`PWNIX_LAB_WINDOWS_HOST_PATH`).
- The Windows license/image is operator-supplied; the repo never
  redistributes images or keys.
- The preflight helper defaults to the digest-pinned Alpine base used by the
  repo images; override `PWNIX_LAB_WINDOWS_PREFLIGHT_IMAGE` only with another
  digest-pinned image.
- `qemu-windows` is profile-gated, `network_mode: none`, and not on
  `control`/`dind-net`.
- KVM is used when `/dev/kvm` exists **and** the U3 provider wires the device
  into the service. The U2 skeleton has no KVM device, so it runs TCG
  (software emulation) with much slower boots.
- `up`/`down` require `PWNIX_LAB_WINDOWS_LIVE=1`; `validate` never starts a VM.
- Snapshot/reset contract (U3): create a snapshot through the U1 QEMU runtime
  provider, keep the base `windows.qcow2` immutable in the volume, and reset
  by discarding the overlay before the next run.

### U3 provisioning contract (documentation only in U2)

U2 does not boot the guest. U3 extends this script and the U1 QEMU runtime with:

- **WinRM enablement** (inside the guest, once): run an elevated PowerShell
  session with `Enable-PSRemoting -Force -SkipNetworkProfileCheck`, ensure the
  `WinRM` service is `Automatic`, and allow TCP 5985 (HTTP lab-only) or 5986
  (TLS) on the private profile. Do not expose WinRM beyond the isolated lab
  network.
- **Hostname/domain join** (inside the guest): `Rename-Computer -NewName
  RT-WIN-LAB -Restart`, then `Add-Computer -DomainName LAB.RT -Credential
  (Get-Credential) -Restart` using a lab-only account. Validate with
  `nltest /dsgetdc:LAB.RT` and `whoami /fqdn` after reboot.
- **Snapshot/reset** (host/provider side): before each playbook run, create a
  qcow2 overlay backed by the immutable base
  (`qemu-img create -f qcow2 -b /data/windows.qcow2 -F qcow2
  /data/windows-overlay.qcow2`), boot the overlay only, and reset by deleting
  the overlay and creating a fresh one. Through the U1 runtime, use the QEMU
  provider `Snapshot` then `Reset` only after the runner is stopped/quiesced;
  `Reset` requires a prior snapshot and never mutates the base image.
- **Provisioning** must remain idempotent and bounded: no host-path fallback,
  no Windows image/license redistribution, and no global compose operations.

## Cleanup and teardown

```sh
scripts/pwnix-lab-apt.sh down          # samba-ad/member + lab-apt-net only
scripts/pwnix-lab-goad.sh down         # only when PWNIX_LAB_GOAD_LIVE=1 was used
PWNIX_LAB_WINDOWS_LIVE=1 scripts/pwnix-lab-windows.sh down
```

`PWNIX_KEEP_LAB_APT=1` keeps the lab services for inspection; run the `down`
command explicitly afterwards. These helpers do not remove `dind-data`,
`pwnix-data`, the operator VM-image volume or any main-stack service. If a dind
attachment was made by `lab-apt-validate.sh`, it is detached even when keeping
the lab. Never use `docker compose down -v` on the main project as lab cleanup.

## Evidence capture

For a live validation, keep:

- the exact command and env flags with secrets redacted;
- `lab-apt-validate.log` / `lab-apt-smoke.log` including every `SKIP`/`FAIL`
  line and the final `RESULT:` line;
- `docker compose --profile lab-apt --profile qemu-windows config` output;
- `docker compose --profile lab-apt logs --no-color samba-ad member`;
- the gated `go test` output and run/playbook IDs;
- the `git rev-parse HEAD` under test.

Do not attach `master.key`, `auth.token`, database files, credential plaintext,
or command lines containing lab passwords. `scripts/pwnix-backup.sh backup` is for
operator backup, not for sharing evidence; its archive contains secrets and
must stay private.

## Skip log interpretation

- `SKIP: PWNIX_LAB_APT_LIVE not set` -> always checks passed, no live claim; exit 0.
- `SKIP: PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set ...` -> the gated
  playbook suite did not run; exit 0 when live was not requested.
- `RESULT: SKIP (...)` with exit `2` -> a requested gate was missing a
  prerequisite; not a pass.
- `SKIP: PWNIX_APT_IMAGE_LIVE not set` -> the real image build test did not run;
  never cite it as a built image.
- `lab dependency unavailable` / `FAIL` -> a requested live dependency or check
  failed; copy the line and the surrounding log into the report.

## Troubleshooting

- `SKIP: PWNIX_LAB_APT_LIVE not set`: expected on default runs; only always checks
  ran. This is not a pass claim for the live lab.
- `RESULT: SKIP (...); no pass claim` with exit `2`: an explicit gate was set
  but a prerequisite (env, Docker, seed password) is missing.
- `container name is already in use`: a previous live run left services
  behind. Run `scripts/pwnix-lab-apt.sh down`, then retry.
- `address already in use` / subnet overlap: change
  `PWNIX_LAB_APT_SUBNET` and `PWNIX_LAB_APT_IP` together.
- `kinit` fails: verify the DC is healthy and the fixtures were seeded with the
  current password; rerun with `PWNIX_KEEP_LAB_APT=1` and inspect `samba-ad`
  logs.
- QEMU checksum fails: re-copy the operator image and checksum into the
  volume; do not bypass the check.
