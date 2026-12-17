# RT Research - M2/M3 Delivery Addendum & Completion Roadmap

Date: 2026-12-17
Status: Active implementation addendum to `2026-12-16-rt-research-design.md`.
Goal: complete the repo (spec -> code -> OWASP-lab LLM validation -> professional UI redesign).

This addendum is binding for M2/M3 implementation. Where it refines the base spec, the refinement below wins.

## 1. Delivery order

1. **M2**: engagements/scope, policy/approval, `dind` sandbox, `rtguard` egress guard, rate limits, core Web wrapper tools, functional M2 UI pages.
2. **Lab target**: OWASP Juice Shop in its own compose profile/container; wire it into the scope-guarded path.
3. **M3**: durable engine/worker loop, provider gateway call loop (retry + usage recording), Supervisor chat, Planner/worker agents, Reporter, graph/SSE API, functional run UI.
4. **LLM validation**: run an end-to-end LLM-driven engagement against the OWASP lab; independently verify findings.
5. **Professional UI redesign**: complete navigation, design system, EN/VI, safe rendering, browser verification.
6. **Remaining spec milestones**: M2 CVE Research pack + M4 (CVE Curator/KB), M5 (reports/stats/logs/hardening), M6 (APT/Web phase 2), M7 (Cloud/Phase 3).

Executable plans:
- `docs/superpowers/plans/2026-12-17-rt-research-m2-scope-sandbox-tools.md`
- `docs/superpowers/plans/2026-12-17-rt-research-m3-engine-ui.md`

## 2. Binding architecture decisions for M2/M3

- **Docker Engine access**: `internal/dind` is a narrow Docker Engine REST client over stdlib `net/http` using `DOCKER_HOST` (default `tcp://dind:2375`). It supports ping, image inspect/pull/build, network create/remove/connect, container create/start/wait/logs/kill/remove, and archive copy into a container. No host Docker socket anywhere.
- **Sandbox placement**: every sandbox tool container runs inside `dind`; `rtw` manages it through `internal/dind`.
- **rtguard**: long-lived container inside `dind`, created by `rtw` from an image built inside `dind`. It listens on `:8080` (HTTP proxy / CONNECT) and `:18080` (admin API requiring a per-guard admin token). The admin port is bound on `dind-net` only (reachable by `rtw` as `http://dind:18080`), never published on the host. Policy snapshots are pushed by `rtw`; missing snapshot or engagement credentials fails closed (deny-all).
- **Engagement network**: one `internal=true` inner Docker network per engagement. `rtguard` attaches to it with alias `rtguard`; sandbox containers attach only to it and receive `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` with per-engagement credentials (`engagementID:proxySecret`). `rtguard` also attaches to an inner non-internal network (`rt-egress`), so sandbox egress exists only through the proxy.
- **Lab target**: OWASP Juice Shop runs as compose service `lab` under profile `lab`, pinned tag/digest, on `lab-net` (`172.31.240.0/24`) with static IPv4 `172.31.240.10`; host publish restricted to `127.0.0.1:3000`. `dind` is attached to `lab-net` so inner `rtguard` can route to `172.31.240.10` after scope validation. `lab` is never attached to `control` or `dind-net`.
- **Scope/IP guard**: scope allows explicit host/domain/wildcard/URL/IP/CIDR/port rules; `exclude` wins; empty rules fail closed. In `rtguard`, hostnames are resolved; private/loopback/link-local/metadata IPs are allowed only when an explicit IP/CIDR/scope allow rule covers them; outbound dial uses the validated IP (resolve-then-connect, no rebinding).
- **Tool execution (M2 core)**: Go wrapper tools execute as fixed-argv processes in the `rt-sandbox-web` image inside `dind`. `rtw` image embeds assets under `/opt/rt-assets` (`rtguard`, `rt-fetch`); `rtw` builds `rtguard:local` and `rt-sandbox-web:local` inside `dind` from in-memory tar build contexts (no host source mount).
  - `http_fetch`: GET/HEAD in-scope URL, byte cap, output JSON from `/usr/local/bin/rt-fetch`; raw body stored as `untrusted` artifact, sanitized snippet returned. Risk medium, approval per policy.
  - `poc_runner`: run an existing script artifact with `python3` or `bash` in an ephemeral container (script copied to `/work/poc`, fixed argv, <=10 args, timeout <=120s); output stored untrusted. Risk high, approval per policy.
  - Additional Web MVP CLI tool images/manifests (subfinder, dnsx, httpx, katana, gau, ffuf, nuclei, sqlmap) are added as callable only when their image builds exist; no placeholder manifests.
- **Internal tools** (no sandbox/network): `case_add`, `case_search`, `artifact_read` (plus M3 supervision/planning/report tools).
- **Approvals**: `risk_based` auto-allows low internal tools and low passive tools when passive sources are enabled; medium/high always require approval; `strict` requires approval for every tool. `invocation_hash = sha256(tool + canonical args + sorted scope snapshot + image ref)`, expires after 15 minutes, single use per invocation. Denials return structured reasons.
- **Rate limits**: shared token buckets in `rtguard` (defaults 5 req/min, burst 2, concurrency 1; wait up to 30s then 429 + Retry-After). Rule precedence: exact host > longest domain suffix > wildcard > default; bucket keyed by matched rule so subdomains share a bucket; engagement overrides may only lower globals; per-run-per-domain quota supported. Settings live in SQLite and are pushed via policy snapshots.
- **Provider gateway loop (M3)**: wraps existing adapters with max-attempt retry using `IsRetryableStatus`, `ParseRetryAfter` (capped), exponential backoff with jitter; collects text/tool-call/usage events; records each request to `usage_records`. Provider keys never enter sandbox, prompts, artifacts, or logs.
- **Untrusted content**: tool output/web content/case items are untrusted; prompts wrap them in per-run nonce delimiters, sanitize/truncate before prompting; system prompts never contain untrusted data.
- **IDs/timestamps/secrets**: UUID string IDs; UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; AES-256-GCM at rest; API keys masked, never returned raw.

## 3. LLM validation contract

- Provider: user-supplied local OpenAI-compatible endpoint `http://host.docker.internal:20128/v1`, model `cmd/deepseek/deepseek-v4.1-flash`, configured via the UI/API as an `openai_chat` provider profile.
- Validation script:
  1. Start compose stack + lab profile; wait healthy; verify lab reachable.
  2. Configure provider profile (if not already present), active engagement with valid dates, scope rule allowing `172.31.240.10` port `3000`, risk_based policy, and a temporary high rate rule for the lab IP (e.g. 120 rpm, burst 10, concurrency 2).
  3. Start a run via the Supervisor chat path with goal: test `http://172.31.240.10:3000` for OWASP Top 10 issues. Operator/API approval loop approves required tool calls with audit; wait for completion/report.
  4. Independently reproduce every claimed finding against the lab (curl/poc marker endpoint); record false positives and misses in an evaluation report. No success claim without independent verification.
- Acceptance: system completes the flow; the report states honestly what the LLM found, proved, missed, and whether scope-guard/approval/rate-limit behaved correctly.

## 4. Professional UI redesign acceptance criteria

- Complete navigation: Dashboard, Engagements (scope/policy + Supervisor chat), Runs/Graph, Providers, Approvals inbox, Reports, Stats, Logs, Settings (General, Rate Limits, Tools, CVE Research), CVE Library/Curator once M4 lands.
- Consistent design system (Tailwind/shadcn-style components), responsive layout, accessible controls, dark/light, loading/empty/error states, typed API client, persisted token/locale, EN/VI key parity test.
- Safe rendering: no raw HTML from untrusted content; artifacts `text/plain` with CSP sandbox; no secrets rendered raw.
- Browser verification (screenshots/Playwright or HTTP assertions) and container static export build both pass; existing container tests green.
