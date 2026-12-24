# Offline / Air-Gapped Operation

Pwnix can be installed and run on a host with **no internet access**. You build
a self-contained bundle on a connected machine, transfer it, and install it on
the air-gapped host. No registry pulls, package downloads, or external calls
happen during install or run.

Key escrow is handled **separately** from the bundle — the operator master key
is never packaged (see [Key material](#key-material-is-not-in-the-bundle)).

## Build the bundle (connected host)

```bash
PWNIX_VERSION=1.0.0 ./scripts/offline-bundle.sh --out ./offline-bundle --version 1.0.0
```

This:

1. Verifies all U6 image pins (`scripts/verify-image-pins.sh`); refuses to
   bundle if any digest is wrong.
2. `docker save`s the production images (`rt-research-rtd:$PWNIX_VERSION`,
   `rt-research-rtw:$PWNIX_VERSION`), the dind engine image, and the pinned
   tool/lab images into `images/`.
3. Copies `compose.yaml`, `compose.offline.yaml`, the operator docs, and any
   SBOM/checksums into `files/`.
4. Writes `bundle-manifest.json` (image refs/digests/tags, version, commit,
   and a SHA256 for every bundled file).
5. **Excludes** `master.key`, `auth.token`, `*.passphrase`, `*.secret`, `*.key`,
   `*.pem` and `.env*` — these are deleted before hashing even if copied by
   mistake. The manifest's `Validate()` (`internal/ops`) rejects any manifest
   that lists one, so a secret cannot ride along.

Transfer the whole `offline-bundle/` directory to the air-gapped host by
whatever approved physical medium you use.

## Install (air-gapped host)

```bash
./scripts/offline-install.sh --bundle ./offline-bundle --confirm
```

`--confirm` is required. This:

1. Re-hashes every file against `bundle-manifest.json` and rejects any mismatch
   or any secret that slipped into the manifest.
2. `docker load`s the host images (rtd, rtw, dind).
3. Starts the dind engine and loads the tool images **into dind** so inner
   sandbox containers run without a registry.
4. Starts the stack with the offline override — no build, no pull:
   ```bash
   docker compose -f compose.yaml -f compose.offline.yaml up -d \
     --no-build --wait dind rtd rtw
   ```
5. Verifies the rtd/rtw images are the loaded offline tags and that
   `GET /api/v1/readyz` passes.

The override (`compose.offline.yaml`) pins rtd/rtw to the prebuilt
`rt-research-rtd`/`rt-research-rtw` tags with `pull_policy: never`, keeping the
base loopback bindings, healthchecks and security settings unchanged.

## Key material is NOT in the bundle

The bundle never contains the operator master key or auth token. Before
starting the stack, place the master key at the configured data dir
(`PWNIX_HOST_DATA_DIR`, default `./data`) using your own key-escrow process.
Distribute and store it out of band — never alongside the bundle. See
[secrets rotation](secrets-rotation.md) and
[backup/restore/retention](backup-restore-retention.md).

## What is degraded or disabled offline

Air-gapped operation turns off everything that needs the network. These are
**disabled on purpose**, and the operator should treat them as unavailable:

- **CVE feed / enrichment** — no live CVE feed updates or online lookups. Only
  the knowledge-base packs present on disk are used; they go stale until you
  import a refreshed pack from a connected machine.
- **Package / dependency downloads** — no `apt`/`pip`/`go`/registry fetches at
  runtime. Only images and tools baked into the bundle are available.
- **External LLM** — any feature calling a hosted LLM endpoint is unavailable.
  Configure a local model or expect LLM-dependent steps to be skipped.
- **OAST / out-of-band interaction** — no external OAST collector; techniques
  that rely on callbacks to an internet host will not observe interactions.
- **Internet egress from targets/sandboxes** — inner sandbox containers have no
  route to the internet; techniques requiring external egress will fail or
  report no result.

### Readiness truthfully

Core readiness and config checks are **local** and are **not affected** by being
offline — they validate the database, schema, data directory, master key/token
paths, log and ready paths (`internal/ops/readiness.go`). So `/api/v1/readyz`
and `ops-config-check.sh` behave the same offline.

What changes is **feature availability**, not core readiness. Where the UI or a
report surfaces a network-dependent capability, it reports it as
degraded/disabled rather than silently succeeding. Do not interpret a passing
`readyz` as "all features available" on an air-gapped host — the items listed
above remain off.

## Related

- [Deployment boundaries](deployment-boundaries.md)
- [Digest pinning](digest-pinning.md)
- [Disaster recovery](disaster-recovery.md)
- [Security disclosure policy](security-disclosure.md)
