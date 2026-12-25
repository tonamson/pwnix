<div align="center">

<img src="web/public/brand/icon-512.png" alt="Pwnix" width="96" height="96" />

# Pwnix

**AI red-team agent harness** for _authorized_ bug-bounty, penetration testing &amp; APT emulation.

<sub>You chat with a Supervisor agent — it plans, runs sandboxed tools, verifies findings against real evidence, and writes the report.</sub>

<br/>

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Next.js](https://img.shields.io/badge/UI-Next.js%20%C2%B7%20EN%2FVI-000000?logo=nextdotjs&logoColor=white)
![Runtime](https://img.shields.io/badge/runtime-100%25%20Docker-2496ED?logo=docker&logoColor=white)
![Posture](https://img.shields.io/badge/posture-fail--closed-d73a49)

<br/>

[English](README.md) · [Tiếng Việt](README.vi.md)

</div>

> [!WARNING]
> **Only test systems you own or are authorized in writing to test.** Pwnix is an offensive-security automation harness for contract bug-bounty / pentest engagements. Misuse against out-of-scope or third-party systems is prohibited and may be illegal.

<br/>

## What it is

Pwnix is a **single-operator, self-hosted harness that drives AI agents through a security engagement** — recon, CVE lookup, exploitation, verification, impact, and reporting — with every action bound to an authorized scope, gated by approvals, and executed in isolated Docker-in-Docker sandboxes. The operator never installs tools on the host: **everything builds and runs in containers.**

It is built for people who hunt and prove vulnerabilities:

- **Bug-bounty hunters & pentesters** — turn "test `https://app.example.com`" into a planned, evidenced run with a submission-ready writeup + reproducible PoC (EN/VI), mapped to MITRE ATT&CK.
- **Red teams & APT emulation** — multi-step campaigns (recon → foothold → pivot → impact) with cleanup/rollback and detection notes derived from real actions.
- **Vulnerability researchers** — a zero-day research pipeline (source ingest, build sandbox, static analysis, fuzzing, differential testing, self-hosted OAST) and an offline CVE knowledge base.

<br/>

## How it works

```
  Operator ──chat──▶  Supervisor  ──▶  Planner  ──▶  Worker agents          ──▶  Reporter
            │         (validates      (builds a      recon · analyst ·            (verified
            │          scope + auth,   step DAG)     exploit · verifier            findings →
            │          starts a run)                 run role-based tool calls)     writeup + PoC
            │                                                                       + clean graph)
            │                              every tool call ▼
            │               schema → scope matcher → risk policy → approval gate
            │                        → ephemeral sandbox container (dind)
            │                        → egress via rtguard (scope + per-domain rate limit)
            │                        → parse untrusted output → evidence / graph
            ▼
   interactive run graph (pan/zoom/minimap) · SSE timeline · pause / resume / kill switch · token/cost stats
```

1. **Chat.** The operator messages the **Supervisor**; it validates the engagement is active, the target is in scope, and authorization is valid — otherwise it refuses. Valid → it starts a run.
2. **Plan.** The **Planner** turns the goal into a detailed step DAG (role, tool intent, success criteria, dependencies), shown live in chat and the graph.
3. **Execute.** **Worker agents** (`recon`, `analyst`, `exploit`, `verifier`) run their tool calls. Each call passes schema validation → scope matcher → risk policy → approval (if needed) → an **ephemeral container in dind**, egressing only through **rtguard** (scope + rate limit). Output is treated as untrusted and parsed into evidence, case items, and the graph.
4. **Verify.** Findings are **candidate until a verifier reproduces them** and binds sealed evidence + a reproducible PoC. The LLM never self-certifies a finding.
5. **Report.** The **Reporter** synthesizes what was found / exploited / maintained, with a clean presentation graph, and the operator exports it.

> **Anti-hallucination by design:** candidate ≠ verified; every finding binds evidence and artifact hashes; deterministic cross-checks reject wrong target/URL/line/exit/hash; capability gaps are reported as honest skips, never faked.

<br/>

## Capabilities

| Area | What it does |
|------|--------------|
| **Agent orchestration** | Supervisor chat → Planner DAG → role workers → Reporter, over a provider gateway (Anthropic Messages · OpenAI Responses/Codex · OpenAI Chat); interactive run graph (pan/zoom/minimap), pause/resume, crash recovery, kill switch, per-model/agent/run token & cost stats |
| **Recon & CVE intel** | Tech fingerprint → CVE lookup (`tech_to_cve`, `cve_search`, `cve_fresh`, `cve_enrich`, advisory search), controlled web research, CLI scanners (`vulnx`, `cve-bin-tool`, `trivy`, `osv-scanner`) |
| **CVE knowledge base** | A background **Curator** agent ingests fresh CVEs with write-ups/PoCs into a local SQLite FTS5 KB; agents query it offline first (`kb_search`, `kb_get`, `kb_tech_lookup`, `kb_recent`, `kb_related`, `kb_poc_get`) |
| **Exploitation & labs** | APT pack & playbooks · C2 / emulation / pivot / cloud · Phase 3 (Windows-native) · OWASP Top 10 lab · platform labs (mobile / desktop / game / IAP / XenForo) — targets run loopback-only |
| **Autonomous impact** | Bounded impact campaigns toward operator-fixed goals, with a **campaign-wide budget**, progress that advances only on verified evidence, stall/loop guards, and `campaign_budget_exhausted` / kill-switch fail-closed |
| **Crypto impact proof** | On-chain impact-proof labs (Bitcoin / EVM / Solana) with verified, evidence-bound proof records |
| **Zero-day research** | Source ingest, sandboxed build, static analysis, fuzzing, differential experiments, self-hosted OAST, reproducible benchmarks |
| **Reporting & evidence** | Universal report / PoC engine, evidence capture with sealed hashes, hash-chained audit timeline, MITRE ATT&CK mapping, cleanup & detection notes |
| **Training data** | Trajectory capture → knowledge lake → dataset export (always-on capture with a redaction safety floor) |
| **Notifications** | Telegram notifications and gadget-chain composition |

<br/>

## Safety model

Every offensive action is bound by controls that **fail closed** — they are never weakened:

- **Authorization & scope** — engagement must be active and in its authorization window; a fail-closed scope matcher (exclude wins) gates every target; out-of-scope requests are refused before any run.
- **Approval gates** — risk-based by default (passive auto, medium/high always reviewed) or strict; approvals are single-use and bound by a domain-separated hash over the exact validated action (argv, image digest, egress), so an approved request cannot be mutated before execution.
- **Sandbox** — tools run as argv-only processes in ephemeral dind containers: `CapDrop:[ALL]`, `no-new-privileges`, non-root, read-only rootfs, **no bind mounts, no privileged containers, host docker.sock never mounted.**
- **Egress guard** — `rtguard` is the sandbox's only route out: scope check, anti DNS-rebinding/SSRF, a shared **per-domain rate limit** (anti-ban/anti-detection), and audited requests.
- **Secrets** — AES-256-GCM sealing, per-engagement credential isolation, redaction floor across logs/artifacts/reports (PEM/keys/tokens). Never commit real credentials, keys, data dirs, backups, or evidence.
- **Untrusted by default** — target/tool/model output, fetched content, and uploads are all untrusted; never run untrusted code on the host.

See the [security model](docs/guides/security-model.md) and [incident response SOP](docs/guides/incident-safety-sop.md).

<br/>

## Project status

Pwnix is delivered against a tracked roadmap (`docs/superpowers/`). **Shipped and certified** through the V2 hardening milestone:

- ✅ Foundation & engine (M1–M7), APT/research suite **V2 U1–U8**, campaign concierge **V3**, platform labs **V4**, crypto impact **V5**, harness tool-call coverage **H1–H10**, autonomous impact maximization **A1–A8**, hardening & certification **U6**.
- 🚧 In progress / planned: Production Hardening, recon-readiness (M8), attack-coverage (M9), platform expansion (M10), anonymized egress (M11), OWASP Phase 2, UI/UX overhaul.

> [!CAUTION]
> **Mandatory Tor-only Internet egress is policy but not yet wired** ([audit](docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md)). Until the **M11** Tor gates land and re-certify, Internet-target traffic **fails closed** and Pwnix is signed off for **isolated private labs / fixtures only** — do not route real target or victim traffic through it. [Policy](docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md).

<br/>

## Architecture

| Component | Role |
|-----------|------|
| **rtd** · `cmd/pwnixd` | Control plane — HTTP API + SSE + embedded web UI on `127.0.0.1:8787`; engagements, scope, approvals, artifacts, evidence. No LLM, no Docker, no docker.sock. |
| **rtw** · `cmd/pwnixw` | Worker — claims jobs, runs the agent DAG, calls the provider gateway, drives sandbox containers, runs CVE intel & the Curator. |
| **rtguard** | Scope/egress guard **inside dind** — the sandbox's only egress: scope check, anti-rebinding/SSRF, per-domain rate limit, audit. |
| **dind** | Docker-in-Docker daemon — the only place sandbox/tool images and tool containers run; isolated from the host. |

SQLite (WAL, pure-Go) on a named volume is the shared state; the web UI is a static export embedded into `rtd`. Go and web toolchains run inside containers — **no host Go/Node/tool install required.**

<br/>

## Quick start

> **Requires** Docker Engine with Compose v2 and a daemon that can run a privileged `dind` service.

```bash
./scripts/pwnix-docker.sh deploy   # build + start dind + rtd + rtw, wait until healthy
```

Then open **http://127.0.0.1:8787/en** (loopback only; also `/vi`) — that's it. The UI auto-bootstraps the operator token on loopback; no manual token step. Create an engagement, open its Supervisor chat, and ask it to test an in-scope target.

> **API clients** (optional): print the token with `./scripts/pwnix-docker.sh token` and send `Authorization: Bearer <token>`, or use the `rt_token` cookie from `POST /api/v1/auth/login`.

> [!IMPORTANT]
> Never expose `127.0.0.1:8787` to an untrusted network. The bootstrap endpoint serves its full-permission token to **loopback callers only**, and the daemon rejects non-allow-listed `Host` headers (DNS-rebinding defense).

### Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `PWNIX_HTTP_ADDR` | `127.0.0.1:8787` | API/UI bind address |
| `PWNIX_ALLOWED_HOSTS` | — | Extra `Host` hostnames to accept (reverse-proxy / remote); loopback always allowed |
| `PWNIX_HOST_DATA_DIR` | `./data` | Host path mounted at `/data` (`rt.db`, `master.key`, `auth.token`, artifacts, reports, backups…) |

Keep the data directory private (`0700` dirs, `0600` secrets) and back it up with `scripts/pwnix-backup.sh` before upgrades.

### Testing

```bash
./scripts/pwnix-docker.sh test                                # Go + web tests in containers
./scripts/owasp-lab.sh up                                     # optional OWASP Top 10 lab (loopback)
./scripts/run-certification.sh --quick --out /tmp/pwnix-cert  # certification gates
./scripts/verify-image-pins.sh                                # verify @sha256 image pins
```

<br/>

## Documentation

<details>
<summary><b>Operator &amp; hardening</b></summary><br/>

- [Operator runbook](docs/guides/operator-runbook.md) · [Backup, restore &amp; retention](docs/guides/backup-restore-retention.md) · [Digest pinning &amp; reproducible builds](docs/guides/digest-pinning.md) · [Secrets rotation](docs/guides/secrets-rotation.md)
- [Security model &amp; threat model](docs/guides/security-model.md) · [Incident response &amp; safety SOP](docs/guides/incident-safety-sop.md) · [Security test matrix](docs/guides/security-test-matrix.md) · [Certification checklist](docs/guides/certification.md) · [Troubleshooting](docs/guides/troubleshooting.md)

</details>

<details>
<summary><b>Recon, CVE &amp; research</b></summary><br/>

- [CVE research](docs/guides/cve-research.md) · [CVE curator &amp; KB](docs/guides/cve-curator-kb.md) · [CVE knowledge distiller](docs/guides/cve-knowledge-distiller.md) · [CVE auto-verification](docs/guides/cve-auto-verification.md)
- [Zero-day research](docs/guides/zero-day-research.md) · [Research benchmarks](docs/guides/research-benchmarks.md) · [Tool packs](docs/guides/tool-packs.md) · [Recon pack](docs/guides/recon-pack.md) · [Gated Bash tool](docs/guides/gated-bash-tool.md) · [Harness tool calls](docs/guides/harness-tool-calls.md)

</details>

<details>
<summary><b>Exploitation, labs &amp; impact</b></summary><br/>

- [V2 APT pack &amp; playbooks](docs/guides/v2-apt-pack-playbooks.md) · [C2/emulation/pivot/cloud](docs/guides/v2-c2-emulation-pivot-cloud.md) · [Cloud pack](docs/guides/cloud-pack.md) · [Phase 3 lab](docs/guides/phase3-lab.md) · [OWASP Top 10 lab](docs/guides/owasp-top10-lab.md) · [Platform lab](docs/guides/platform-lab.md) · [IAP lab](docs/guides/iap-lab.md) · [L3 gateway](docs/guides/l3-gateway.md)
- [Autonomous impact planner](docs/guides/autonomous-impact-planner.md) · [Crypto impact proof](docs/guides/crypto-impact-proof.md) · [Campaign concierge](docs/guides/campaign-concierge.md)

</details>

<details>
<summary><b>Reporting, data &amp; runbooks</b></summary><br/>

- [Universal report / PoC engine](docs/guides/universal-report-poc-engine.md) · [Evidence capture](docs/guides/evidence-capture.md) · [Reporting, stats &amp; logs](docs/guides/reporting-stats-logs.md) · [Global AI assistant](docs/guides/global-ai-assistant.md)
- [Training data pipeline](docs/guides/training-data-pipeline.md) · [Notifications &amp; gadget chains](docs/guides/notifications-and-gadget-chains.md)
- Runbooks: [APT lab](docs/runbooks/apt-lab.md) · [Windows lab](docs/runbooks/windows-lab.md) · [Lab cloud](docs/runbooks/lab-cloud.md) · [Impact campaign](docs/runbooks/impact-campaign.md) · [Crypto impact proof](docs/runbooks/crypto-impact-proof.md)
- Design &amp; roadmap: [design spec](docs/superpowers/specs/2026-12-16-pwnix-design.md) · [master roadmap](docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md)

</details>

<br/>

## License

Pwnix is **source-available** under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may use, study, modify, and share it for **noncommercial** purposes — personal use, research, education, experimentation, and testing. **Any commercial or business use** — including copying, reselling, redistributing, or hosting Pwnix (or works based on it) for commercial purposes — **requires the prior written permission of the copyright holder** (GitHub: `soutechnology`). Contact the copyright holder to arrange a commercial license.

Use is additionally limited to **authorized** security testing and research in compliance with applicable law and any engagement terms. Bundled tools, container images, and fixtures carry their own licenses (GPL/AGPL/NPSL/BSD/MIT/Apache-2.0) — review the relevant Dockerfiles and [tool packs](docs/guides/tool-packs.md) before redistributing. Provided **without warranty**; the operator owns scope, authorization, secret custody, backups, and cleanup.
