# Pwnix — Global Mandatory Tor-Only Internet Target Egress Policy

- Date: 2026-12-24
- Status: Operator-approved mandatory global invariant (supersedes any opt-in or anonymous-only wording in earlier plans/specs). Applies to every plan, task, engagement, role, tool, job, API, UI flow, addendum, and future work.
- Related: `docs/superpowers/plans/2026-12-18-pwnix-m11-anonymized-egress.md`, `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md`, `docs/superpowers/COMPLETION-GOAL-PROMPT.md`, `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.

## Rule

Every request from Pwnix to an **Internet target or victim** MUST use the Tor proxy chain. This is a mandatory anonymity condition, not an opt-in mode and not limited to partner/anonymous engagements:

- Applies to HTTP/HTTPS, raw TCP, UDP, DNS, browser/headless, scanners, recon/web tools, cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notification/webhook calls that reach an Internet target, exploit/PoC replay, and any future feature or add-on.
- All Internet target traffic MUST go through the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor) via the single shared egress guard (`rtguard`/Tor). Direct dialers/resolvers, IPv6, system DNS, host networking, and any proxy/route bypassing Tor are forbidden.
- Target hostname resolution MUST use Tor DNSPort (never system resolver); anonymous tool/session workloads use loopback-only DNS and fail closed on direct DNS.
- **Tor loss/failure is fail-closed:** if Tor is unavailable, not bootstrapped, unhealthy, control/SOCKS/DNS fails, circuit fails, or the egress guard cannot verify the Tor path, the operation MUST fail immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal). It MUST NOT retry, fallback, or send the request using the real IP/direct connection.
- The operator's real IP MUST never enter logs, events, artifacts, approvals, reports, prompts, or the database. Only a Tor exit fingerprint hash may be recorded.
- Local/private lab segments explicitly marked internal/private in operator policy are outside this Internet rule; any target that resolves to or is classified as a public/Internet address forces Tor. There is no implicit direct path for opt-in/anonymous flags or legacy modes.
- If a task/plan touches Internet target egress and Tor egress infrastructure is not wired yet, the path MUST fail closed (`tor_unavailable`/unavailable) until Tor is wired — never send direct. M11 provides the final Tor infrastructure/enforcement and Task 1/4/13 audit all earlier M6–M10/U3/U5 egress paths; U6/Production Hardening/M8/M9/M10/M11/OWASP/UIUX certification must include Tor-only egress and real-IP-leak audit gates.

## Acceptance evidence (mandatory)

- Sentinel tests prove the direct dialer/resolver is never called for every Internet target path (tools, internal tools, sessions, scanners, browser, OAST, repo/OSINT/cloud/partner adapters, PoC/replay, notifications).
- A Tor-unavailable/kill-switch test proves requests fail closed (`tor_unavailable`) with no direct connection attempt and no real-IP retry.
- Real-IP redaction/leak tests scan logs, events, artifacts, approvals, reports, prompts, DB and UI; Tor exit fingerprint hash only.
- Kill switch (nftables default drop except Tor uid/loopback/established), IPv6 blocked, DNS via Tor DNSPort, per-engagement circuit isolation, and Tor-only bounded retries with terminal exhaustion are tested.
- Independent review and Docker gates verify the rule; any honest skip (no Tor image/control/live network) is recorded explicitly, never faked; skipped Tor verification cannot be claimed as pass for Internet egress acceptance.

## Non-goals

Perfect anonymity or invisibility; bypassing the rule for "test"/"lab" flags when the target is Internet; direct IP fallback; real third-party targets outside scope/authorization; operator raw flag custody changes (V5/M11). Tor hides real identity/IP disclosure, though an Internet target can still see that a Tor exit is used.
