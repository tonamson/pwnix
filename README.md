# Pwnix

Pwnix is a self-hosted, single-operator red-team and bug-bounty harness for
**authorized** security testing. It combines engagement authorization and scope
policy, approval gates, sandboxed tool execution inside Docker-in-Docker (dind),
evidence/report generation, and the V2 APT/research capability set:

- V2 U1–U5: APT lab/foundation (Samba AD, QEMU seam, vault, sessions),
  APT pack and playbooks, C2/emulation/pivot/cloud labs, the universal
  report/PoC engine, and zero-day research (source ingest, build sandbox,
  static analysis, fuzzing, differential experiments, self-hosted OAST, and
  benchmarks).
- V3/V4/V5 add-ons: campaign concierge/impact planner, mobile/desktop/game/IAP
  and XenForo labs, REA analysis, and crypto impact proof labs.
- V2 U7/U8: trajectory capture, knowledge lake and dataset export; Telegram
  notifications and gadget-chain composition.
- U6 hardening: digest-pinned images, reproducible Go builds, encrypted
  backup/restore/drill, retention policy and safe cleanup, operational metrics
  and System UI, soak/chaos/security scans, and certification runners.

Some capabilities are optional or lazy: images, live labs, external providers,
QEMU/KVM and vulnerability-database scans may be skipped or unavailable. Pwnix
reports those states explicitly and fails closed rather than fabricating
success. See the guides below for exact supported behavior and limits.

## Safety and authorization warning

- **Only test systems you own or are explicitly authorized in writing to test.**
  Every engagement must be active and within its scope rules, authorization
  window and engagement policy. Never use Pwnix against out-of-scope or
  third-party systems.
- Lab targets and lab profiles are deliberately vulnerable and bound to
  `127.0.0.1` or internal Docker networks only. Never expose lab ports to a
  public or untrusted network; tear down lab profiles after validation.
- Treat target output, fetched web/KB content, uploaded sources, tool output,
  model output and notifications as untrusted data. Do not run untrusted code
  on the host; use the provided sandboxed/lab workflows.
- Never commit real credentials, tokens, keys, data directories, dataset blobs,
  backups or evidence. Use dummy placeholders in notes, tickets and examples.
- Automated testing can disrupt targets. Respect authorization limits, rules
  of engagement, provider terms, licenses and applicable law.

## Mandatory Tor-only Internet target egress policy

Operator-approved policy (`docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`)
requires **every** Pwnix request to an Internet target or victim to use the
Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the shared `rtguard`/Tor egress
guard), with fail-closed `tor_unavailable` behavior when Tor is unavailable or
unhealthy. Direct Internet egress, direct DNS, IPv6 bypasses and real-IP
fallback are forbidden. Explicitly operator-classified private/internal lab
segments are the only exception.

**Current status is documented honestly in the code audit**
(`docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`): the Tor
egress implementation is not yet wired in production code, and existing
outbound paths are direct and are **not** policy-compliant. Until the M11 Tor
infrastructure and fail-closed gates are implemented and audited, do not use
Pwnix for Internet-target or victim traffic; use it only with isolated private
labs/fixtures that are explicitly within the operator's private-segment
exception. Existing scope/SSRF/rate/approval controls are not a substitute for
Tor enforcement.

## Quick start (Docker)

Prerequisites: Docker Engine with Compose v2, a working Docker daemon that can
run a privileged `dind` service, and enough disk/RAM for images, build caches
and any lab images you enable. Pwnix runs Go/web tests, builds and operational
scripts through Docker; host Go/Node toolchains are not required.

```bash
# Build rtd/rtw and start dind + rtd + rtw, waiting until healthy.
./scripts/pwnix-docker.sh deploy

# Print the operator token stored in /data/auth.token inside the stack.
./scripts/pwnix-docker.sh token

# Open the local UI (loopback only).
# http://127.0.0.1:8787/en  (or /vi, /en/providers)
```

`./scripts/pwnix-docker.sh` and `./scripts/pwnix-backup.sh` pin the compose
project to `pwnix` by default (several lab/certification helpers also export
`COMPOSE_PROJECT_NAME=pwnix`). Other scripts do not pin a project—for example
`scripts/verify-image-pins.sh`, `scripts/repro-build-check.sh`,
`scripts/race-tests.sh` and `scripts/resolve-image-pins.sh`—and follow an
exported `COMPOSE_PROJECT_NAME` or the checkout/worktree directory name. Raw
`docker compose` commands also follow `COMPOSE_PROJECT_NAME` or the directory
name. To mix raw compose or those scripts with the default stack, export
`COMPOSE_PROJECT_NAME=pwnix` (or use `docker compose -p pwnix ...`)
consistently; if you deliberately use another project name, use it everywhere.

The data directory is mounted at `/data` in `rtd` and `rtw` (host default
`./data`, override with `PWNIX_HOST_DATA_DIR`). It contains `rt.db`,
`master.key`, `auth.token`, `artifacts/`, `reports/`, `logs/`, `datasets/`,
`blobs/` and `backups/`. Keep it private (`0700` directories, `0600` secret
files) and back it up before upgrades or destructive maintenance.

The local UI automatically bootstraps the same-origin operator token; API
clients use `Authorization: Bearer <token>` or the `rt_token` cookie set by
`POST /api/v1/auth/login`. Never share the token or expose `127.0.0.1:8787` to
an untrusted network. See the operator runbook for token rotation, cookies and
upgrade/rollback procedures.

Optional profiles and local tests:

```bash
# Dev profile: gotool (Go tests/build) and web (Node tests/build).
# On a fresh web volume, install dependencies once:
docker compose -p pwnix run --rm web npm ci

# Run Go + web tests in containers.
./scripts/pwnix-docker.sh test

# Optional local validation lab (Juice Shop, loopback only).
docker compose -p pwnix --profile lab up -d --wait lab
# or the OWASP Top 10 three-target lab:
./scripts/owasp-lab.sh up

# Docker-only certification gates (default quick; writes outside the repo).
./scripts/run-certification.sh --quick --out /tmp/pwnix-certification
```

`./scripts/run-certification.sh` supports `--full`, `--skip-web-build`,
`--skip-race`, `--with-vuln-scan` and `--out DIR` (output directory must be
outside the repository). Gated live-lab checks require `PWNIX_CERT_LIVE_LAB=1`;
otherwise they are recorded as skipped with the exact reason. The optional
vulnerability scan requires `PWNIX_ENABLE_VULN_SCAN=1`, but currently records
an honest skip because no digest-pinned scanner service exists and the Tor-only
egress policy has no verified Tor-routed vulnerability DB path.

## Image pinning note

All external image references in Dockerfiles, `compose.yaml`, embedded sandbox
Dockerfile constants and scripts are pinned by registry-confirmed
`@sha256:<digest>` references verified on 2026-12-23. The authoritative pin
manifest is `internal/hardening/pins.go`. Verify pins with:

```bash
./scripts/verify-image-pins.sh
```

Some optional/canonical local tool images are documented skips (no live dind
build verified in Task 1) and four optional images are unavailable and fail
closed. See [docs/guides/digest-pinning.md](docs/guides/digest-pinning.md) for
the verified table, skip entries, update workflow and reproducible-build
results (Go binaries reproducible; web static export has a documented
determinism limitation).

## Documentation index

New operator and hardening guides:

- [Operator runbook](docs/guides/operator-runbook.md) — deploy, profiles,
  tokens, health, upgrade/rollback, cleanup and observability.
- [Backup, restore and retention](docs/guides/backup-restore-retention.md) —
  encrypted `.rtbak` archives, restore validation, drills, retention policy
  and safe cleanup invariants.
- [Digest pinning and reproducible builds](docs/guides/digest-pinning.md) —
  verified pin table, skips, embedded Dockerfile sync and pin-update workflow.
- [Secrets rotation](docs/guides/secrets-rotation.md) — secret inventory,
  rotation procedures, emergency rotation and master-key limitations.
- [Security model and threat model](docs/guides/security-model.md) —
  protected assets, trust boundaries/data flows, controls mapped to code/tests,
  STRIDE-style threats, residual risks and Tor-only egress policy status.
- [Incident response and safety SOP](docs/guides/incident-safety-sop.md) —
  pre-engagement authorization checks, kill switch, incident categories,
  evidence preservation, rotation/restore, escalation and prohibited actions.
- [Security test matrix](docs/guides/security-test-matrix.md) — requirement to
  exact test/script mapping, soak/chaos suite, V2 §12 DoD rows, run commands,
  pass criteria and honest gated/skipped policy.
- [Certification checklist](docs/guides/certification.md) — V2 §12 DoD, U6
  exit criteria, evidence pointers/commands/expected results/status, truthful
  skipped/gated items and the explicit Tor-only egress sign-off blocker.
- [Troubleshooting](docs/guides/troubleshooting.md) — common failure modes and
  exact diagnostic commands.

Feature and subsystem guides:

- [Reporting, stats and logs](docs/guides/reporting-stats-logs.md)
- [Universal report / PoC engine (V2 U4)](docs/guides/universal-report-poc-engine.md)
- [Evidence capture](docs/guides/evidence-capture.md)
- [CVE research](docs/guides/cve-research.md)
- [CVE curator and knowledge base](docs/guides/cve-curator-kb.md)
- [CVE knowledge distiller](docs/guides/cve-knowledge-distiller.md)
- [CVE auto-verification](docs/guides/cve-auto-verification.md)
- [Zero-day research](docs/guides/zero-day-research.md)
- [Research benchmarks](docs/guides/research-benchmarks.md)
- [Autonomous impact planner](docs/guides/autonomous-impact-planner.md)
- [Campaign concierge](docs/guides/campaign-concierge.md)
- [Global AI assistant](docs/guides/global-ai-assistant.md)
- [Harness tool calls](docs/guides/harness-tool-calls.md)
- [Tool packs](docs/guides/tool-packs.md)
- [Gated Bash tool](docs/guides/gated-bash-tool.md)
- [V2 APT pack and playbooks](docs/guides/v2-apt-pack-playbooks.md)
- [V2 C2 emulation, pivot and cloud](docs/guides/v2-c2-emulation-pivot-cloud.md)
- [Cloud pack](docs/guides/cloud-pack.md)
- [Phase 3 lab](docs/guides/phase3-lab.md)
- [OWASP Top 10 lab](docs/guides/owasp-top10-lab.md)
- [Platform lab (V4 mobile/desktop/game/IAP/XenForo)](docs/guides/platform-lab.md)
- [IAP lab](docs/guides/iap-lab.md)
- [L3 gateway](docs/guides/l3-gateway.md)
- [Training data pipeline (V2 U7)](docs/guides/training-data-pipeline.md)
- [Notifications and gadget chains (V2 U8)](docs/guides/notifications-and-gadget-chains.md)
- [Crypto impact proof (V5)](docs/guides/crypto-impact-proof.md)

Runbooks and related documents:

- [APT lab runbook](docs/runbooks/apt-lab.md)
- [Windows lab runbook](docs/runbooks/windows-lab.md)
- [Lab cloud runbook](docs/runbooks/lab-cloud.md)
- [Campaign concierge runbook](docs/runbooks/campaign-concierge.md)
- [Harness tool calls runbook](docs/runbooks/harness-tool-calls.md)
- [Impact campaign runbook](docs/runbooks/impact-campaign.md)
- [Crypto impact proof runbook](docs/runbooks/crypto-impact-proof.md)
- [V2 upgrade design](docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md)
- [Tor-only egress policy](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md)
- [Tor-only egress code audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)

## License and usage caveat

This repository does not contain a project-level license file. Use of Pwnix is
limited to authorized security testing and research in compliance with
applicable law and the terms of any engagement or platform. Bundled tools,
container images and fixtures carry their own licenses and notices (for example
GPL/AGPL/NPSL/BSD/MIT/Apache-2.0 components); review the relevant Dockerfiles
and `docs/guides/tool-packs.md` before redistributing images or binaries. The
software is provided without warranty; operators are responsible for scope,
authorization, data handling, secret custody, backups and cleanup.
