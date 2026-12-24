<div align="center">

<img src="web/public/brand/icon-512.png" alt="Pwnix logo" width="112" height="112" />

# Pwnix

**Self-hosted, single-operator red-team & bug-bounty harness for _authorized_ security testing.**

Engagement authorization and scope policy · approval gates · sandboxed tool execution in Docker-in-Docker · evidence & report generation · APT/zero-day research suite.

[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Runtime](https://img.shields.io/badge/runtime-Docker%20Compose%20v2-2496ED?logo=docker&logoColor=white)](compose.yaml)
[![Bind](https://img.shields.io/badge/bind-127.0.0.1%20loopback--only-success)](#security--authorization)
[![Posture](https://img.shields.io/badge/posture-fail--closed-critical)](#security--authorization)
[![Use](https://img.shields.io/badge/use-authorized%20testing%20only-red)](#security--authorization)

</div>

> [!WARNING]
> **Only test systems you own or are explicitly authorized in writing to test.** Pwnix generates and runs offensive security tooling. Misuse against out-of-scope or third-party systems is prohibited and may be illegal. Read [Security & authorization](#security--authorization) before running anything.

---

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start-docker)
- [Configuration](#configuration)
- [Security & authorization](#security--authorization)
- [Tor-only egress policy (status)](#tor-only-egress-policy-status)
- [Testing & certification](#testing--certification)
- [Documentation](#documentation)
- [License](#license)

---

## Overview

Pwnix is a self-hosted harness that an authorized operator drives to plan, execute, and document security tests against in-scope targets and deliberately vulnerable labs. Every offensive action is bound to an active engagement, a scope policy, and an approval gate; tools execute in sandboxed Docker-in-Docker containers rather than on the host.

Capabilities are **optional and lazy by design**: images, live labs, external providers, QEMU/KVM, and vulnerability-database scans may be skipped or unavailable. Pwnix reports those states explicitly and **fails closed** rather than fabricating success.

## Features

| Area | What it provides |
|------|------------------|
| **Authorization & scope** | Per-engagement authorization windows, fail-closed scope matcher, approval gates with single-use, domain-bound hashes |
| **Sandboxed execution** | Argv-only tool execution in dind; `CapDrop:[ALL]`, `no-new-privileges`, non-root, read-only rootfs, no bind mounts, no privileged containers |
| **APT / research suite** | APT lab & playbooks, C2/emulation/pivot/cloud labs, universal report/PoC engine, zero-day research (source ingest, build sandbox, static analysis, fuzzing, differential experiments, self-hosted OAST, benchmarks) |
| **Add-on packs** | Campaign concierge & impact planner, mobile/desktop/game/IAP & XenForo labs, REA analysis, crypto impact-proof labs |
| **Pipelines & notify** | Trajectory capture, knowledge lake & dataset export, Telegram notifications, gadget-chain composition |
| **Hardening (U6)** | Digest-pinned images, reproducible Go builds, encrypted backup/restore/drill, retention & safe cleanup, operational metrics & System UI, soak/chaos/security scans, certification runners |

## Architecture

```
            ┌─────────────────────────────────────────────┐
  operator  │  rtd (cmd/pwnixd) — HTTP API + static web UI │
  (browser/ │  • host-guard (loopback-only) + auth middleware
   CLI) ───▶│  • engagement / scope / approval / policy     │
            │  • artifacts, reports, evidence, vault        │
            └───────────────┬─────────────────────────────┘
                            │ job queue (rt.db)
            ┌───────────────▼─────────────────────────────┐
            │  rtw (cmd/pwnixw) — worker                    │
            │  • sandboxed tool execution via dind          │
            └───────────────┬─────────────────────────────┘
                            │ docker API
            ┌───────────────▼─────────────────────────────┐
            │  dind — hardened containers (cap-drop,        │
            │  non-root, read-only rootfs, no bind mounts)  │
            └─────────────────────────────────────────────┘
```

- **rtd** (`cmd/pwnixd`) — the control plane: HTTP API at `127.0.0.1:8787`, embedded web UI, authorization/scope/approval/policy enforcement, persistence, artifacts and evidence.
- **rtw** (`cmd/pwnixw`) — the worker that owns job execution and drives sandboxed tools.
- **dind** — Docker-in-Docker runtime that isolates every tool and lab target from the host.

Go/web toolchains run inside containers; a host Go/Node install is **not** required.

## Quick start (Docker)

**Prerequisites:** Docker Engine with Compose v2, a daemon that can run a privileged `dind` service, and enough disk/RAM for images, build caches, and any labs you enable.

```bash
# Build rtd/rtw and start dind + rtd + rtw, waiting until healthy.
./scripts/pwnix-docker.sh deploy

# Print the operator token (stored at /data/auth.token inside the stack).
./scripts/pwnix-docker.sh token

# Open the local UI (loopback only):
#   http://127.0.0.1:8787/en   (also /vi, /en/providers)
```

The local UI auto-bootstraps the same-origin operator token on loopback. API clients authenticate with `Authorization: Bearer <token>` or the `rt_token` cookie from `POST /api/v1/auth/login`.

> [!IMPORTANT]
> Never share the operator token or expose `127.0.0.1:8787` to an untrusted network. The bootstrap endpoint serves a full-permission token to **loopback callers only** and the daemon rejects non-allow-listed `Host` headers (DNS-rebinding defense). See the [operator runbook](docs/guides/operator-runbook.md) for token rotation and upgrade/rollback.

### Compose project name

`./scripts/pwnix-docker.sh` and `./scripts/pwnix-backup.sh` pin the compose project to `pwnix`. Other helpers (`verify-image-pins.sh`, `repro-build-check.sh`, `race-tests.sh`, `resolve-image-pins.sh`) and raw `docker compose` follow `COMPOSE_PROJECT_NAME` or the directory name. To mix them with the default stack, export `COMPOSE_PROJECT_NAME=pwnix` (or use `docker compose -p pwnix …`) consistently.

### Data directory

Mounted at `/data` in `rtd`/`rtw` (host default `./data`, override with `PWNIX_HOST_DATA_DIR`). Holds `rt.db`, `master.key`, `auth.token`, `artifacts/`, `reports/`, `logs/`, `datasets/`, `blobs/`, `backups/`. Keep it private (`0700` dirs, `0600` secret files) and back it up before upgrades or destructive maintenance.

## Configuration

Set via environment variables (trusted inputs; do not expose to untrusted callers).

| Variable | Default | Purpose |
|----------|---------|---------|
| `PWNIX_HTTP_ADDR` | `127.0.0.1:8787` | API/UI bind address. Keep loopback unless you fully understand the exposure. |
| `PWNIX_ALLOWED_HOSTS` | _(none)_ | Comma-separated extra `Host` hostnames the daemon accepts, for reverse-proxy / remote deployments. Loopback (`127.0.0.1`, `::1`, `localhost`) is always allowed. |
| `PWNIX_HOST_DATA_DIR` | `./data` | Host path mounted at `/data`. |
| `PWNIX_CERT_LIVE_LAB` | `0` | `1` enables gated live-lab certification checks. |
| `PWNIX_ENABLE_VULN_SCAN` | `0` | `1` enables the optional vulnerability scan (currently an honest skip — see below). |

## Security & authorization

> [!CAUTION]
> Pwnix is for **authorized** security testing only. The operator is responsible for scope, authorization, data handling, secret custody, backups, and cleanup.

- **Authorized targets only.** Every engagement must be active and within its scope rules, authorization window, and policy. Never run Pwnix against out-of-scope or third-party systems.
- **Labs are loopback-bound.** Lab targets/profiles are deliberately vulnerable and bound to `127.0.0.1` or internal Docker networks. Never expose lab ports publicly; tear down labs after validation.
- **Treat all external data as untrusted** — target output, fetched web/KB content, uploaded sources, tool output, model output, notifications. Do not run untrusted code on the host; use the sandboxed/lab workflows.
- **Never commit secrets** — real credentials, tokens, keys, data directories, dataset blobs, backups, or evidence. Use placeholders in notes, tickets, and examples.
- **Automated testing can disrupt targets.** Respect authorization limits, rules of engagement, provider terms, licenses, and applicable law.

See the [security model & threat model](docs/guides/security-model.md) and [incident response & safety SOP](docs/guides/incident-safety-sop.md) for protected assets, trust boundaries, controls mapped to code/tests, and the kill switch.

## Tor-only egress policy (status)

Operator policy ([spec](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md)) requires **every** request to an Internet target/victim to use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the shared `rtguard`/Tor egress guard), failing closed with `tor_unavailable` when Tor is down. Direct egress, direct DNS, IPv6 bypass, and real-IP fallback are forbidden; explicitly operator-classified private/internal lab segments are the only exception.

> [!WARNING]
> **Honestly documented status** ([audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)): Tor egress is **not yet wired** in production code, and existing outbound paths are direct and **not** policy-compliant. Until the M11 Tor infrastructure and fail-closed gates are implemented and audited, **do not** use Pwnix for Internet-target or victim traffic — only isolated private labs/fixtures within the operator's private-segment exception. Existing scope/SSRF/rate/approval controls are not a substitute for Tor enforcement.

## Testing & certification

```bash
# Run Go + web tests in containers.
./scripts/pwnix-docker.sh test

# On a fresh web volume, install deps once:
docker compose -p pwnix run --rm web npm ci

# Optional local validation lab (Juice Shop, loopback only):
docker compose -p pwnix --profile lab up -d --wait lab
# or the OWASP Top 10 three-target lab:
./scripts/owasp-lab.sh up

# Docker-only certification gates (quick; writes outside the repo):
./scripts/run-certification.sh --quick --out /tmp/pwnix-certification
```

`run-certification.sh` supports `--full`, `--skip-web-build`, `--skip-race`, `--with-vuln-scan`, and `--out DIR` (must be outside the repo). Gated live-lab checks need `PWNIX_CERT_LIVE_LAB=1`; otherwise they record an honest skip with the exact reason. The vulnerability scan needs `PWNIX_ENABLE_VULN_SCAN=1` but currently records a skip (no digest-pinned scanner service, and no Tor-routed vuln-DB path yet).

### Image pinning

All external image references (Dockerfiles, `compose.yaml`, embedded sandbox Dockerfile constants, scripts) are pinned by registry-confirmed `@sha256:<digest>` (verified 2026-12-23); the authoritative manifest is `internal/hardening/pins.go`.

```bash
./scripts/verify-image-pins.sh
```

Some optional tool images are documented skips, and four optional images are unavailable and fail closed. See [digest pinning & reproducible builds](docs/guides/digest-pinning.md) (Go binaries reproducible; web static export has a documented determinism limitation).

## Documentation

**Operator & hardening**
- [Operator runbook](docs/guides/operator-runbook.md) — deploy, profiles, tokens, health, upgrade/rollback, cleanup, observability
- [Backup, restore & retention](docs/guides/backup-restore-retention.md)
- [Digest pinning & reproducible builds](docs/guides/digest-pinning.md)
- [Secrets rotation](docs/guides/secrets-rotation.md)
- [Security model & threat model](docs/guides/security-model.md)
- [Incident response & safety SOP](docs/guides/incident-safety-sop.md)
- [Security test matrix](docs/guides/security-test-matrix.md)
- [Certification checklist](docs/guides/certification.md)
- [Troubleshooting](docs/guides/troubleshooting.md)

**Features & subsystems**
- [Reporting, stats & logs](docs/guides/reporting-stats-logs.md) · [Universal report/PoC engine](docs/guides/universal-report-poc-engine.md) · [Evidence capture](docs/guides/evidence-capture.md)
- CVE: [research](docs/guides/cve-research.md) · [curator & KB](docs/guides/cve-curator-kb.md) · [knowledge distiller](docs/guides/cve-knowledge-distiller.md) · [auto-verification](docs/guides/cve-auto-verification.md)
- [Zero-day research](docs/guides/zero-day-research.md) · [Research benchmarks](docs/guides/research-benchmarks.md) · [Autonomous impact planner](docs/guides/autonomous-impact-planner.md)
- [Campaign concierge](docs/guides/campaign-concierge.md) · [Global AI assistant](docs/guides/global-ai-assistant.md)
- [Harness tool calls](docs/guides/harness-tool-calls.md) · [Tool packs](docs/guides/tool-packs.md) · [Gated Bash tool](docs/guides/gated-bash-tool.md)
- Labs: [V2 APT pack & playbooks](docs/guides/v2-apt-pack-playbooks.md) · [C2/emulation/pivot/cloud](docs/guides/v2-c2-emulation-pivot-cloud.md) · [Cloud pack](docs/guides/cloud-pack.md) · [Phase 3 lab](docs/guides/phase3-lab.md) · [OWASP Top 10 lab](docs/guides/owasp-top10-lab.md) · [Platform lab](docs/guides/platform-lab.md) · [IAP lab](docs/guides/iap-lab.md) · [L3 gateway](docs/guides/l3-gateway.md)
- [Training data pipeline](docs/guides/training-data-pipeline.md) · [Notifications & gadget chains](docs/guides/notifications-and-gadget-chains.md) · [Crypto impact proof](docs/guides/crypto-impact-proof.md)

**Runbooks**
- [APT lab](docs/runbooks/apt-lab.md) · [Windows lab](docs/runbooks/windows-lab.md) · [Lab cloud](docs/runbooks/lab-cloud.md) · [Campaign concierge](docs/runbooks/campaign-concierge.md) · [Harness tool calls](docs/runbooks/harness-tool-calls.md) · [Impact campaign](docs/runbooks/impact-campaign.md) · [Crypto impact proof](docs/runbooks/crypto-impact-proof.md)
- Specs: [V2 upgrade design](docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md) · [Tor-only egress policy](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md) · [Tor egress audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)

## License

This repository contains **no project-level license file**. Use of Pwnix is limited to authorized security testing and research in compliance with applicable law and the terms of any engagement or platform.

Bundled tools, container images, and fixtures carry their own licenses (e.g. GPL/AGPL/NPSL/BSD/MIT/Apache-2.0); review the relevant Dockerfiles and [tool packs](docs/guides/tool-packs.md) before redistributing images or binaries. The software is provided **without warranty**; operators are responsible for scope, authorization, data handling, secret custody, backups, and cleanup.
