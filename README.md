<div align="center">

<img src="web/public/brand/icon-512.png" alt="Pwnix" width="96" height="96" />

# Pwnix

Self-hosted red-team &amp; bug-bounty harness for **authorized** security testing.

<sub>scope policy · approval gates · sandboxed execution · evidence &amp; reports · APT / zero-day research</sub>

<br/>

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose%20v2-2496ED?logo=docker&logoColor=white)
![Bind](https://img.shields.io/badge/bind-loopback--only-2ea44f)
![Posture](https://img.shields.io/badge/posture-fail--closed-d73a49)

<br/>

**English** · [Tiếng Việt](README.vi.md)

</div>

> [!WARNING]
> **Only test systems you own or are authorized in writing to test.** Pwnix generates and runs offensive tooling; misuse against out-of-scope systems is prohibited and may be illegal.

<br/>

## Overview

An authorized operator drives Pwnix to plan, run, and document security tests against in-scope targets and deliberately vulnerable labs. Every offensive action is bound to an **active engagement, a scope policy, and an approval gate**, and executes in **sandboxed Docker-in-Docker** containers — never on the host.

Optional capabilities (images, live labs, external providers, QEMU/KVM, vuln scans) are reported explicitly and **fail closed** rather than faking success.

<br/>

## Features

| Area | What it provides |
|------|------------------|
| **Authorization** | Engagement windows · fail-closed scope matcher · single-use, domain-bound approval gates |
| **Sandboxing** | Argv-only execution in dind · cap-drop ALL · no-new-privileges · non-root · read-only rootfs · no bind mounts |
| **Research suite** | APT labs & playbooks · C2/emulation/pivot/cloud · universal report/PoC engine · zero-day research (ingest, build sandbox, static analysis, fuzzing, OAST, benchmarks) |
| **Add-on packs** | Campaign concierge & impact planner · mobile/desktop/game/IAP & XenForo labs · crypto impact-proof labs |
| **Ops & hardening** | Digest-pinned images · reproducible builds · encrypted backup/restore · retention & safe cleanup · metrics & System UI · soak/chaos/security scans |

<br/>

## Architecture

| Component | Role |
|-----------|------|
| **rtd** · `cmd/pwnixd` | Control plane — HTTP API + web UI on `127.0.0.1:8787`, authorization/scope/approval/policy, artifacts, evidence, vault |
| **rtw** · `cmd/pwnixw` | Worker — owns job execution, drives sandboxed tools |
| **dind** | Hardened Docker-in-Docker runtime isolating every tool and lab target from the host |

Go and web toolchains run inside containers — no host Go/Node install required.

<br/>

## Quick start

> **Requires** Docker Engine with Compose v2 and a daemon that can run a privileged `dind` service.

```bash
./scripts/pwnix-docker.sh deploy   # build + start dind + rtd + rtw, wait until healthy
```

Then open **http://127.0.0.1:8787/en** (loopback only) — that's it. The UI auto-bootstraps the operator token on loopback; no manual token step.

> **API clients** (optional): print the token with `./scripts/pwnix-docker.sh token` and send `Authorization: Bearer <token>`, or use the `rt_token` cookie from `POST /api/v1/auth/login`.

> [!IMPORTANT]
> Never expose `127.0.0.1:8787` to an untrusted network. The bootstrap endpoint serves its full-permission token to **loopback callers only**, and the daemon rejects non-allow-listed `Host` headers (DNS-rebinding defense).

<br/>

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `PWNIX_HTTP_ADDR` | `127.0.0.1:8787` | API/UI bind address |
| `PWNIX_ALLOWED_HOSTS` | — | Extra `Host` hostnames to accept (reverse-proxy / remote); loopback always allowed |
| `PWNIX_HOST_DATA_DIR` | `./data` | Host path mounted at `/data` (`rt.db`, `master.key`, `auth.token`, artifacts, reports, backups…) |

Keep the data directory private (`0700` dirs, `0600` secrets) and back it up before upgrades.

<br/>

## Security &amp; authorization

- **Authorized targets only** — active engagement, within scope rules and authorization window.
- **Labs are loopback-bound** and deliberately vulnerable; never expose them, tear them down after use.
- **All external data is untrusted** — target/tool/model output, fetched content, uploads. Never run untrusted code on the host.
- **Never commit secrets** — credentials, keys, data dirs, backups, evidence.

See the [security model](docs/guides/security-model.md) and [incident response SOP](docs/guides/incident-safety-sop.md).

> [!CAUTION]
> **Tor-only egress is policy but not yet wired** ([audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)). Until the M11 Tor gates land, **do not** route Internet-target or victim traffic through Pwnix — use only isolated private labs. [Policy spec](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md).

<br/>

## Testing

```bash
./scripts/pwnix-docker.sh test                              # Go + web tests in containers
./scripts/owasp-lab.sh up                                   # optional OWASP Top 10 lab (loopback)
./scripts/run-certification.sh --quick --out /tmp/pwnix-cert  # certification gates
./scripts/verify-image-pins.sh                              # verify @sha256 image pins
```

Image pins are authoritative in `internal/hardening/pins.go`. Gated live-lab checks need `PWNIX_CERT_LIVE_LAB=1`; unavailable items record an honest skip.

<br/>

## Documentation

<details>
<summary><b>Operator &amp; hardening</b></summary><br/>

- [Operator runbook](docs/guides/operator-runbook.md)
- [Backup, restore &amp; retention](docs/guides/backup-restore-retention.md)
- [Digest pinning &amp; reproducible builds](docs/guides/digest-pinning.md)
- [Secrets rotation](docs/guides/secrets-rotation.md)
- [Security model &amp; threat model](docs/guides/security-model.md)
- [Incident response &amp; safety SOP](docs/guides/incident-safety-sop.md)
- [Security test matrix](docs/guides/security-test-matrix.md)
- [Certification checklist](docs/guides/certification.md)
- [Troubleshooting](docs/guides/troubleshooting.md)

</details>

<details>
<summary><b>Features &amp; subsystems</b></summary><br/>

- [Reporting, stats &amp; logs](docs/guides/reporting-stats-logs.md) · [Universal report/PoC engine](docs/guides/universal-report-poc-engine.md) · [Evidence capture](docs/guides/evidence-capture.md)
- CVE: [research](docs/guides/cve-research.md) · [curator &amp; KB](docs/guides/cve-curator-kb.md) · [knowledge distiller](docs/guides/cve-knowledge-distiller.md) · [auto-verification](docs/guides/cve-auto-verification.md)
- [Zero-day research](docs/guides/zero-day-research.md) · [Benchmarks](docs/guides/research-benchmarks.md) · [Autonomous impact planner](docs/guides/autonomous-impact-planner.md)
- [Campaign concierge](docs/guides/campaign-concierge.md) · [Global AI assistant](docs/guides/global-ai-assistant.md)
- [Harness tool calls](docs/guides/harness-tool-calls.md) · [Tool packs](docs/guides/tool-packs.md) · [Gated Bash tool](docs/guides/gated-bash-tool.md)

</details>

<details>
<summary><b>Labs &amp; runbooks</b></summary><br/>

- Guides: [APT pack &amp; playbooks](docs/guides/v2-apt-pack-playbooks.md) · [C2/emulation/pivot/cloud](docs/guides/v2-c2-emulation-pivot-cloud.md) · [Cloud pack](docs/guides/cloud-pack.md) · [Phase 3](docs/guides/phase3-lab.md) · [OWASP Top 10](docs/guides/owasp-top10-lab.md) · [Platform lab](docs/guides/platform-lab.md) · [IAP lab](docs/guides/iap-lab.md) · [L3 gateway](docs/guides/l3-gateway.md) · [Crypto impact proof](docs/guides/crypto-impact-proof.md)
- Runbooks: [APT lab](docs/runbooks/apt-lab.md) · [Windows lab](docs/runbooks/windows-lab.md) · [Lab cloud](docs/runbooks/lab-cloud.md) · [Impact campaign](docs/runbooks/impact-campaign.md)

</details>

<br/>

## License

No project-level license file. Use is limited to **authorized** security testing in compliance with applicable law and any engagement terms. Bundled tools and images carry their own licenses — review the relevant Dockerfiles and [tool packs](docs/guides/tool-packs.md) before redistributing. Provided **without warranty**; the operator owns scope, authorization, secret custody, backups, and cleanup.
