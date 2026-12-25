# Digest Pinning and Reproducible Builds

> M8 recon images (`pwnix-tools-web`/`-web-gpl`/`-pcap`) verified pins and skips are listed in the [recon pack guide](recon-pack.md).

Pwnix pins every external container image by registry-confirmed digest and
verifies that pins, embedded Dockerfiles, compose references and script image
references stay complete. Pinning is enforced fail-closed by
`internal/hardening/pins.go` (`CheckImagePins`, `DefaultPinManifest`) and the
tests in `internal/hardening/pins_test.go`.

Related: [Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md),
[Secrets rotation](secrets-rotation.md) and
[Troubleshooting](troubleshooting.md).

## 1. Why digests

Image tags are mutable. A tag such as `alpine:3.22` or `golang:1.26-alpine`
can be repointed by upstream, silently changing base packages or build
behavior. A `@sha256:<64 lowercase hex>` digest pins the exact registry
manifest (for multi-arch images, the manifest list). Pwnix requires digest
pins for every external image reference in:

- every `FROM` line in every repo Dockerfile (`docker/*.Dockerfile`,
  `docker/*/*.Dockerfile`, `docker/lab-xenforo/Dockerfile`), except `FROM
  scratch` and earlier stage aliases;
- every external `image:` in `compose.yaml` (services with `build:` use local
  images and their Dockerfile bases are checked instead);
- embedded Dockerfile/base-image constants in non-test Go source under
  `internal/sandbox/` and `internal/runtime/`;
- `docker run`/`create`/`pull`/`--image` references in `scripts/*.sh`.

All occurrences of the same repository/tag must use the same verified digest.
Local canonical names (`pwnix-*:local`, `rtguard:local`, `rtnet:local`) are
allowed for locally built/lazy images and must be registered in the manifest
(verified or explicit documented skip).

## 2. Verified pin table

The following digests are the committed entries in
`DefaultPinManifest.Images` (`internal/hardening/pins.go`). They were resolved
and confirmed on **2026-12-23** using `docker buildx imagetools inspect`
(digest-qualified source recorded in `ImagePin.Source` as
`docker buildx imagetools inspect <repo>@<digest>`). The Task 1 notes record
these as registry-confirmed manifest digests; exact per-image platform lists
were not separately recorded, so re-run `imagetools inspect` before relying on
a new architecture or platform.

| Image reference (`repo:tag@digest`) | Resolved | Platform | Source |
|---|---|---|---|
| `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `docker:29-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `solanalabs/solana:v1.18.26@sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `bitcoin/bitcoin:28.0@sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `localstack/localstack:4.0.3@sha256:17c2f79ca4e1f804eb912291a19713d4134806325ef0d21d4c1053161dfa72d0` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `gradle:8.9-jdk17@sha256:682c0245826af1e6f5f7b95306cc7039d3d8d8e8de06b1a330e6f9015ee757a0` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `jeroenwillemsen/wrongsecrets@sha256:5ab30e8d472d7d12ba06bee7a94ea641248b9070373abca2c552391d8e1aaa94` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `owasp/benchmark@sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |
| `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | 2026-12-23 | registry manifest digest (re-inspect for platform list) | `docker buildx imagetools inspect` |

How the verified pins are used:

- `alpine:3.22` — runtime/tool/lab base for the runtime stages of `rtd`,
  `rtw` and `pwnixguard`, and for `pwnixnet`, `intel-tools`, `apt-tools`,
  `web2-tools`, `oast`, `data-pack`, `cloud-tools`, `cloud-scoutsuite`,
  `lab-tools`, `lab-services/sliver`, `lab-services/pivot`,
  `lab-research-fixtures`, `qemu-runner`, `lab-apt-member`, and the `lab-cloud`
  mock.
- `golang:1.26-alpine` — Go build stages for `gotool`, `gotool-race`, `rtd`,
  `rtw`, `pwnixguard`, `lab-iap`, `lab-xenforo` and `crypto-lab-target`; the
  `pwnixnet` binary is built in the `docker/pwnixw.Dockerfile` Go build stage
  and copied into the alpine-based `pwnixnet` runtime image.
- `node:24-alpine` — `rtd` web static-export build stage.
- `node:24.22.1-bookworm-slim` — `desktop-tools`, `rea-tools`, `mobile-lab`.
- `debian:bookworm-slim` — `android-tools`, `lab-iap`, `lab-samba-ad`,
  `lab-xenforo-apk`, `crypto-lab-target` runtime.
- `python:3.12-slim-bookworm` — `mitm`, `lab-wine-runner`.
- `docker:29-dind` — `dind` service.
- `mcr.microsoft.com/playwright:v1.66.1-noble` — `web-e2e` (matches
  `@playwright/test` 1.66.1) and the desktop browser image reference
  (`DesktopToolsBrowserImageRef`).
- `gradle:8.9-jdk17` — `lab-xenforo-apk` optional Android SDK lane.
- `ghcr.io/foundry-rs/foundry:v1.4.1`, `solanalabs/solana:v1.18.26`,
  `bitcoin/bitcoin:28.0` — V5 crypto tool and lab images.
- `localstack/localstack:4.0.3` — optional `lab-cloud-localstack` profile.
- `bkimminich/juice-shop`, `webgoat/webgoat`,
  `jeroenwillemsen/wrongsecrets`, `owasp/benchmark`, `vulnerables/web-dvwa` —
  local validation lab images (loopback/internal network only).

There is **no scan image** in the pin manifest because no scan service/profile
exists in `compose.yaml` and no digest-pinned scanner image was verified.

## 3. Canonical local tool/service images and documented skips

Local canonical images are listed in `DefaultPinManifest.Canonical` and
`DefaultPinManifest.Skips`. They are distinct from the verified external base
image table above: a canonical skip means a live dind build was not verified in
Task 1 (or the optional image is unavailable), not that its base/image pins are
unverified. The scanner still verifies the Dockerfile base digest, embedded
Dockerfile sync, package pins and manifest registration for images with
sources.

### Build-not-verified in Task 1 (33 local images; pinned bases/sources, lazy build)

Reason recorded for all: `build_not_verified_in_task1` — the Dockerfile/base
digest and embedded sync are verified by `CheckImagePins`, but no live dind
build was run in U6 Task 1, so live availability remains unverified until an
explicit/lazy build is run and verified.

- `rtguard:local` (embedded `guardDockerfile`), `pwnix-sandbox-web:local`
  (embedded `sandboxDockerfile`)
- `pwnix-intel-tools:local`, `pwnix-tools-apt:local`,
  `pwnix-tools-web2:local`, `pwnix-oast:local`, `pwnix-data:local`,
  `pwnix-cloud-tools:local`, `pwnix-cloud-scoutsuite:local`
  - Note: `pwnix-cloud-scoutsuite:local` is a **build-not-verified skip**
    (Dockerfile/base/package pins and sync are verified), not an unavailable
    descriptor. Verify a live build before relying on it.
- `pwnix-lab-tools:local`, `pwnix-lab-wine:local`,
  `pwnix-lab-sliver:local`, `pwnix-lab-pivot:local`, `rtnet:local`,
  `pwnix-tools-rea:local`, `pwnix-mitm:local`, `pwnix-android-tools:local`,
  `pwnix-mobile-lab:local`, `pwnix-desktop-tools:local`, `pwnix-lab-iap:local`
- `pwnix-qemu-runner:local`, `pwnix-crypto-lab-target:local`,
  `pwnix-tools-crypto-evm:local`, `pwnix-tools-crypto-solana:local`,
  `pwnix-tools-crypto-btc:local`
- `pwnix-lab-xenforo:local`, `pwnix-lab-xenforo-apk:local`,
  `pwnix-lab-web-owasp-benchmark:local`, `pwnix-lab-web-dvwa:local`
- `pwnix-lab-research-c:local`, `pwnix-lab-research-go:local`,
  `pwnix-lab-research-py:local`, `pwnix-lab-research-fuzz:local`

### Optional unavailable images (4 local images; fail closed)

| Image | Reason (from manifest) | Capability test |
|---|---|---|
| `pwnix-tools-browser:local` | No digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke (Chromium requires `--no-sandbox`); image is not registered and has no manifest or parser. | `TestWeb2ToolImageCapabilitiesAndSkips` |
| `pwnix-lab-caldera:local` | Pinned Apache Caldera 5.0.0 archive excludes required git submodules (`plugins/stockpile`, sandcat assets) and the unpinned pip/submodule closure was not verified for a hardened single image; optional descriptor remains unavailable and fails closed. | `TestLabToolCapabilitiesAndSkips` |
| `pwnix-lab-mythic:local` | Mythic v3.4 requires a multi-container Postgres/RabbitMQ/Hasura stack and full installer flow; no single digest-pinned hardened image could be verified; optional descriptor fails closed. | `TestLabToolCapabilitiesAndSkips` |
| `pwnix-lab-empire:local` | BC-SECURITY/Empire 7.1.0 build requires an unpinned multi-GB PowerShell/Mono/JDK/runtime installer closure that could not be verified reproducibly; optional descriptor fails closed. | `TestLabToolCapabilitiesAndSkips` |

Total skip entries: 37 (33 build-not-verified + 4 unavailable). Exact manifest
entries and capability tests are in `internal/hardening/pins.go`; do not
represent a skipped build as a verified build.

## 4. APK package pins and pinned tool binary checksums

All `apk add` package tokens in repo Dockerfiles must be exact-pinned
(`name=version`). `CheckImagePins` fails on literal unpinned packages and on
shell-expanded/`$VAR` package tokens unless documented honestly per token in
`PackageLimitations` (the current manifest has none; every present token is
pinned). `DefaultPinManifest.PackagePins` explicitly records these verified
pins (and the scanner checks each token exists in its Dockerfile):

| Dockerfile | Package pins |
|---|---|
| `docker/gotool.Dockerfile` | `git=2.56.1-r0`, `ca-certificates=20261020-r0`, `python3=3.14.11-r0`, `bash=5.3.9-r2`, `gcc=15.2.0-r9`, `musl-dev=1.2.6-r7` |
| `docker/gotool-race.Dockerfile` | `gcc=15.2.0-r9`, `musl-dev=1.2.6-r7`, `git=2.56.1-r0`, `ca-certificates=20261020-r0`, `python3=3.14.11-r0` |
| `docker/pwnixd.Dockerfile` | `ca-certificates=20261020-r0` |
| `docker/pwnixguard.Dockerfile` | `ca-certificates=20261020-r0` |
| `docker/pwnixw.Dockerfile` | `ca-certificates=20261020-r0` |
| `docker/pwnixnet.Dockerfile` | `nftables=1.1.3-r0`, `ca-certificates=20261020-r0` |
| `docker/qemu-runner.Dockerfile` | `qemu-system-x86_64=10.0.0-r1`, `qemu-img=10.0.0-r1` |
| `docker/lab-apt-member.Dockerfile` | `samba-client=4.21.9-r1`, `openldap-clients=2.6.8-r0`, `krb5=1.21.3-r0`, `cifs-utils=7.3-r1`, `python3=3.12.16-r0` |

`DefaultPinManifest.PackagePins` records the entries in the table above. In
addition, Dockerfiles contain further literal exact-version apk tokens that the
scanner validates without requiring every token to be duplicated in
`PackagePins` (for example the `docker/pwnixw.Dockerfile` build stage uses
`tar=1.35-r3` and `wget=1.25.0-r1`; `docker/apt-tools.Dockerfile`,
`docker/web2-tools.Dockerfile`, `docker/cloud-tools.Dockerfile`,
`docker/cloud-scoutsuite.Dockerfile`, `docker/lab-tools.Dockerfile`,
`docker/lab-services/*.Dockerfile`, `docker/data-pack.Dockerfile`,
`docker/oast.Dockerfile`, `docker/android-tools.Dockerfile` and
`docker/mobile-lab.Dockerfile` also carry literal exact pins). Package versions
were verified against the pinned base images (for example Alpine 3.25.1 for
`golang:1.26-alpine` and Alpine 3.22.8 for `alpine:3.22` in Task 1 notes).
Re-verify with the pinned base (`apk policy`/`apk add --simulate`) before
changing versions; never guess.

**Pinned tool binaries/checksums:** tool-pack Dockerfiles download pinned
upstream release versions/commits and verify SHA-256 checksums per architecture
before installing (for example `intel-tools` OSV-Scanner 2.8.0, Trivy 0.77.0,
vulnx 2.1.2; `web2-tools` naabu/dalfox/interactsh-client/gobuster/amass/proxify/
gitleaks/trufflehog/WhatWeb/nikto; `oast` interactsh-server 1.4.1;
`lab-tools`/`lab-services/*`; `cloud-tools`; `android-tools`; `mobile-lab`).
The checksum constants are in each Dockerfile and are checked with `sha256sum
-c` during build. Tool catalog manifests for these images also bind a
`checksum` (SHA-256 of the pinned Dockerfile recipe) as recipe provenance;
runtime approvals additionally bind the resolved Docker `ImageID` so a
different local image with the same tag cannot satisfy an approval. If you
change a tool Dockerfile or embedded constant, update the embedded sync and
the affected manifest `checksum` values as required by the owning tool-pack
tests.

## 5. Embedded Dockerfile sync

Several sandbox/lab Dockerfiles are embedded as Go raw-string constants so the
worker can build them lazily inside dind. `TestEmbeddedDockerfileSync` requires
the embedded constant to be byte-equal to the repository Dockerfile for every
manifest entry with a repo Dockerfile:

- `docker/intel-tools.Dockerfile` ↔ `intelToolsDockerfile`
  (`internal/sandbox/inteltools.go`)
- `docker/apt-tools.Dockerfile` ↔ `aptToolsDockerfile` (`apttools.go`)
- `docker/web2-tools.Dockerfile` ↔ `web2ToolsDockerfile` (`web2tools.go`)
- `docker/oast.Dockerfile` ↔ `oastDockerfile` (`oastimage.go`)
- `docker/data-pack.Dockerfile` ↔ `dataPackDockerfile` (`datapack.go`)
- `docker/cloud-tools.Dockerfile` ↔ `cloudToolsDockerfile` (`cloudtools.go`)
- `docker/cloud-scoutsuite.Dockerfile` ↔ `cloudScoutsuiteDockerfile`
  (`cloudtools.go`)
- `docker/lab-tools.Dockerfile` ↔ `labToolsDockerfile` (`labtools.go`)
- `docker/lab-services/sliver.Dockerfile` ↔ `labSliverDockerfile`
  (`labtools.go`)
- `docker/lab-services/pivot.Dockerfile` ↔ `labPivotDockerfile`
  (`labtools.go`)
- `docker/lab-wine-runner.Dockerfile` ↔ `labWineDockerfile` (`labwine.go`)
- `docker/android-tools.Dockerfile` ↔ `androidToolsDockerfile`
  (`mobiletools.go`)
- `docker/mobile-lab.Dockerfile` ↔ `mobileLabDockerfile` (`mobiletools.go`)
- `docker/desktop-tools.Dockerfile` ↔ `desktopToolsDockerfile`
  (`desktoptools.go`)
- `docker/rea-tools.Dockerfile` ↔ `reaToolsDockerfile` (`reatools.go`)
- `docker/lab-iap/Dockerfile` ↔ `iapLabDockerfile` (`iaptools.go`)
- `docker/pwnixnet.Dockerfile` ↔ `rtnetDockerfile` (`netguard.go`)
- `docker/mitm/Dockerfile` ↔ `mitmDockerfile` (`mitmtools.go`)

`internal/sandbox/manager.go` also embeds `guardDockerfile` and
`sandboxDockerfile` (no separate repo Dockerfile; their base image digest is
checked against the manifest) and base-image constants such as
`baseImageRef`, `intelToolsBaseImageRef`, `aptToolsBaseImageRef`,
`cloudToolsBaseImageRef`, `cloudScoutsuiteBaseImageRef`,
`MITMToolsBaseImageRef`, `MITMBaseImageDigest`, `labWineBaseImageRef`,
`AndroidToolsBaseImageRef`, `MobileLabBaseImageRef`, `dataPackBaseImageRef`,
`desktopToolsBaseImageRef`/`DesktopToolsBrowserImageRef`, `oastBaseImageRef`,
`labToolsBaseImageRef`, `labSliverBaseImageRef`, `labPivotBaseImageRef`,
`REAToolsBaseImageRef`, `IAPLabBaseImageRef`/`IAPLabBuildImageRef`,
`web2ToolsBaseImageRef` must match the verified digests (the `rtnet` embedded
Dockerfile's `FROM alpine:3.22@...` is checked directly). If you edit an
embedded Dockerfile or its repo counterpart, sync both
in the same change; do not leave them divergent.

## 6. Pin manifest completeness rule

`CheckImagePins(repoRoot)` (and `verify-image-pins.sh`) fails if:

- any discovered repo Dockerfile, external compose image, embedded
  Dockerfile/base/image constant, script image reference, or canonical local
  image referenced by catalog manifests is absent from the pin manifest;
- an external reference is not `@sha256:<64 lowercase hex>`, or the same
  repository/tag uses different digests across files;
- a manifest entry references a nonexistent Dockerfile/path/image, is
  duplicated, or has invalid metadata (missing verification date/source,
  digest-qualified source required, missing skip reason/capability test);
- a Dockerfile has an unpinned literal apk package or an unregistered,
  un-documented shell-expansion package token;
- an embedded Dockerfile is out of sync with its repo Dockerfile or an
  embedded base constant differs from the verified digest.

Excluded from scanning: `.git`, `web/node_modules`, `web/.next`, `web/out`,
docs, `_test.go` fixtures, `.superpowers`, `.commandcode`. Do not try to
“fix” a violation by adding a fake digest or unreferenced skip entry.

## 7. Resolving and updating pins

Resolve digests with the registry before editing anything:

```bash
# Read-only repository audit/resolver: discovers refs, resolves with
# docker buildx imagetools inspect (fallback docker pull + RepoDigests),
# compares with committed pins, prints skip candidates; never edits files.
./scripts/resolve-image-pins.sh

# Direct registry inspection for one tag:
docker buildx imagetools inspect <repo>:<tag>

# Fallback if buildx inspection is unavailable:
docker pull <repo>:<tag>
docker image inspect --format '{{json .RepoDigests}}' <repo>:<tag>
```

`resolve-image-pins.sh` requires a reachable Docker daemon and registry
access; it exits non-zero if a ref cannot be resolved or a committed digest
differs. It is a read-only inspection tool, not a pin editor.

Update workflow when intentionally moving a pin:

1. Resolve the new digest from the registry (prefer `imagetools inspect` to
   capture the manifest-list digest; record the source/date). Never guess or
   copy a digest from an untrusted page.
2. Update `DefaultPinManifest.Images` in `internal/hardening/pins.go` with the
   new `Digest`, `VerifiedAt` date and digest-qualified `Source` containing
   `docker buildx imagetools inspect ` and `@<digest>`.
3. Update every reference in Dockerfiles, `compose.yaml`, embedded Go
   Dockerfiles/base constants, and scripts to the same digest. Re-sync
   embedded Dockerfiles if their contents changed. Update any tool manifest
   `checksum` values affected by Dockerfile edits.
4. Re-verify package pins from the pinned base and update `PackagePins` if
   versions change (use exact verified versions only).
5. Run with the same compose project as the stack (these scripts do not pin a
   project name themselves; export `COMPOSE_PROJECT_NAME=pwnix` first, or
   prefix each command with it, so `gotool`/`web` match the `pwnix` project;
   otherwise they use the checkout/worktree directory name):
   ```bash
   export COMPOSE_PROJECT_NAME=pwnix
   ./scripts/verify-image-pins.sh
   ./scripts/repro-build-check.sh            # deterministic Go + compose build
   ./scripts/repro-build-check.sh --web      # if web build changed; restores configs
   ./scripts/security-scan.sh                # offline inventory + pin verification
   ```
   `verify-image-pins.sh` runs `internal/hardening` tests
   (`TestImagePins|TestEmbeddedDockerfileSync`) inside the pinned `gotool`
   container and prints a PASS/FAIL summary. `repro-build-check.sh` builds all
   `cmd/*` twice with deterministic flags, compares SHA-256, and runs
   `docker compose build rtd rtw` against the pinned bases (with `--web`, it
   also builds the Next.js static export twice in the web container and
   restores original `web/tsconfig.json`/`web/next-env.d.ts` bytes via a trap,
   removing `web/tsconfig.tsbuildinfo`).
6. Commit the pin changes together with the verification evidence in the
   commit message; never push.

## 8. Local/offline build behavior

- Pwnix does not pull images at runtime for external bases beyond normal
  Docker build/pull behavior. Once a digest-pinned base or external image is
  present in the local Docker daemon cache, `docker compose -p pwnix build`/
  lazy dind builds reuse it without network access.
- For offline/air-gapped builds, pre-pull the exact pinned images on a
  connected host and transfer them (`docker save` / `docker load`) to the
  build host/daemon, or point Docker at an internal registry mirror that serves
  the same digests. Keep the digest references unchanged.
- `scripts/repro-build-check.sh` runs Go builds with `GOPROXY=off` inside the
  `gotool` container from a temporary copy without `.git`; it requires module
  dependencies already present in the Go module cache volume. Compose build
  step runs against cached pinned bases (or needs registry access if missing).
- Canonical lazy images (for example intel-tools, apt-tools, web2-tools,
  cloud-tools, lab tools) are built inside dind on first authorized use or
  explicit build; if unavailable/unbuildable the tool fails closed and emits
  an unavailable/skip status rather than silently pulling an unpinned image.
- Image registry access is host Docker supply-chain activity, not Pwnix
  target egress. Use trusted networks/caches; the mandatory Tor-only policy
  for Internet target traffic is unaffected (and Tor egress is not yet wired,
  see the [operator runbook](operator-runbook.md#mandatory-tor-only-internet-target-egress-policy)).

## 9. Reproducible build scope and recorded results

- **Go binaries:** all `cmd/*` binaries are built with `CGO_ENABLED=0
  GOFLAGS`-equivalent flags `go build -trimpath -buildvcs=false
  -ldflags="-buildid="` (repro-build-check uses separate clean build caches,
  `GOPROXY=off`, a copy without `.git`). Task 1 recorded: all 9 `cmd/*` Go
  builds present at that baseline were byte-identical across two clean builds
  (`repro-build-check.sh` PASS) and the pinned `docker compose -p pwnix build
  gotool rtd rtw` passed with pinned bases. `cmd/pwnixbackup` was added in U6
  Task 2 and is included by the script's `cmd/*` loop on every subsequent run.
- **Web static export:** `scripts/repro-build-check.sh --web` builds the
  Next.js static export twice and compares `web/out` file SHA-256 hashes, then
  restores original `web/tsconfig.json`/`web/next-env.d.ts` bytes and removes
  `web/tsconfig.tsbuildinfo`. Task 1 recorded a **documented limitation**:
  the two clean Next.js builds produced differing `web/out` file hashes (139
  differing file-hash lines in the Task 1 note); no determinism claim is made
  for the web export, and web build config is not edited to chase determinism.
  Re-run `--web` to see current differing files; it reports LIMITATION with
  the differing list rather than claiming PASS.
- `scripts/run-certification.sh --quick|--full` runs the hardening gates
  including `verify-image-pins.sh`, `repro-build-check.sh` (Go always; web with
  `--full`), the pinned compose build of `gotool rtd rtw`, Go tests/vet/gofmt,
  race tests, web tests/build, soak suite, security scan, backup/drill checks
  and DoD checks. Use `--out DIR` outside the repository; `--with-vuln-scan` is
  opt-in only.

## 10. Optional vulnerability scan

The Task 1/2 feature scope had an optional scan profile, but the current
repository has **no `scan` profile/service** in `compose.yaml` and no
digest-pinned scanner image in the pin manifest.

`./scripts/security-scan.sh` (default mode) is an offline inventory and does
not require network access:

- Go module inventory in `gotool` (`GOPROXY=off go list -m -e all`);
- web lockfile dependency inventory (`npm ls --all --json --package-lock-only`
  in the pinned `node:24-alpine` image with read-only web mount and
  `--network none`);
- offline pinned image reference inventory from Dockerfiles, compose, embedded
  Go constants and scripts;
- `./scripts/verify-image-pins.sh`;
- reports written under gitignored `security-reports/` (`summary.json`,
  inventories, logs; directory `0700`, files `0600`).

`./scripts/security-scan.sh --vuln` requires `PWNIX_ENABLE_VULN_SCAN=1`. Even
with opt-in, it records an honest `skipped` status: no digest-pinned scanner
service exists and the mandatory Tor-only egress policy has no verified
Tor-routed vulnerability-database fetch path. It never dials the Internet
directly and never claims zero vulnerabilities. Residual CVE risk remains
unassessed by this check; dependency/image inventories are not a vulnerability
scan.
