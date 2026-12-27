# Pwnix Roadmap Reconciliation & Remaining Work

> **Purpose:** record what is actually built on `main` versus what genuinely
> remains, so the remaining (not-yet-implemented) work is clearly visible. This
> is a factual status inventory, not an implementation spec: for the design of
> any remaining item, see its own plan file in this directory.
>
> **As of:** `main` @ `18c138b`, 2026-12-25.
>
> **Method:** per-plan audit of whether each plan's **new** deliverable packages
> exist on `main` (direct filesystem check of `internal/*` / `cmd/*` and the web
> layer), not the plan-file checkboxes — the `- [ ]` boxes in the plan documents
> were not kept in sync after implementation and under-report completion.

## 1. Summary

The **non-attack surface of the roadmap is effectively complete** on `main`:
foundation, engine/API/UI, CVE research/verification/curator/KB, knowledge
distiller, universal report/PoC engine, ATT&CK Navigator, reports/stats/logs,
hardening & certification (U6), production hardening (`internal/ops`,
`cmd/pwnixops`, `internal/evidence`), recon readiness (M8), notifications/chains
(U8), campaign concierge (V3), the global site assistant, and the web UI
(41+ pages, shared `web/lib` helper modules, unit + Playwright suites) are all
present.

Every package that is **genuinely missing** on `main` belongs to the
**offensive-execution or anonymized-egress** tracks. There is no remaining
non-attack code to build. **V5 crypto impact proof was verified complete on
2026-12-27** (canonical packages `internal/impactproof`/`internal/cryptoproof`/
`internal/cryptotools`; additive `internal/cryptoimpact` facade/tests added);
the stale `internal/cryptoimpact` missing-package row above is superseded.

## 2. Built on `main` (verified present)

| Area | Evidence |
|------|----------|
| Detection & ATT&CK coverage (defensive) | `internal/detection` (sigma parse/ingest, telemetry parser, bounded matcher, coverage + Navigator), `internal/report/navigator.go` |
| CVE research / auto-verification / curator / KB | `internal/agents/cve_research.go`, `cve_verify.go`, `internal/api/cve_auto.go`, `distill.go`, `cve_library.go`, `internal/curator` |
| Knowledge distiller | `internal/knowledge`, `web/lib/distiller*.mjs` |
| Reports / PoC / export | `internal/report`, `internal/evidence` (incl. `PurposeUIReveal` evidence access) |
| Production hardening & ops | `internal/ops` (readiness, drill, preflight, rekey, sbom, slo, capacity, integrity…), `cmd/pwnixops` (config-check, preflight, backup-drill, dr-drill, rekey, slo-check, …) |
| Recon readiness (M8) | `internal/recon`, race/CI scripts |
| Web UI | `web/app` (41+ pages), `web/lib/*.mjs`, `web/tests/*.test.mjs` — **note:** an end-user UI simplification/clean-up pass (per `2026-12-19-pwnix-ui-ux-overhaul.md`) is **in progress in a separate thread** and not yet complete; the pages and backend contracts exist, the visual/UX simplification is ongoing |

### Delivered this session (defensive, merged to `main`)

- Sigma rule ingestion into the U2 KB (T10).
- Detection-coverage defensive subset: bounded Sigma matcher, telemetry parser
  with secret redaction, coverage report + Navigator builder (`internal/detection`).
- CI restructure: race suite off the PR gate, sharded, nightly + main-push only.
- Sigma condition-parser fuzz test + `docs/guides/detection-coverage.md`.

## 3. Remaining work — offensive execution & anonymized egress (not yet implemented)

These are the packages that do **not** exist on `main`. They are the
operational attack-tooling and operator-anonymity tracks and are **out of scope
for this Claude session** (not built here, and no implementation instructions for
them are produced here). They are listed for visibility only; design detail lives
in each plan file.

| Plan | Missing packages (verified) | Nature |
|------|------------------------------|--------|
| `2026-12-18-pwnix-m9-attack-coverage` (Tasks 2–9, 11-runner) | `internal/exfil`, `internal/exfiltools`, `internal/stealthtools`, `internal/impact`, `internal/impacttools`, `internal/detectiontools` | Exfiltration, defense-impairment, impact actions, C2, live detection runner |
| `2026-12-18-pwnix-m10-platform-expansion` | `internal/platformtarget`, `internal/mobile`, `internal/identitytarget`, `internal/identitytools`, `internal/k8starget`, `internal/k8stools`, `internal/endpointtarget`, `internal/endpointtools`, `internal/platformeval`, `internal/platformtools`, `internal/coveragetools` | Mobile/SaaS/K8s/endpoint attack tooling against assigned targets (`internal/mobiletools` partial) |
| `2026-12-18-pwnix-m11-anonymized-egress` | Tor egress / anonymizing proxy chain packages | Operator anti-attribution (real IP excluded from all records) |
| `2026-12-19-pwnix-v5-impact-crypto-sweep` | **COMPLETE 14/14 — reconciled 2026-12-27**: canonical `internal/impactproof`, `internal/cryptoproof` (+ subpackages), `internal/cryptotools`, `internal/evidence`, migration `00026_v5_crypto_impact.sql`; additive compatibility entrypoint `internal/cryptoimpact` added with tests (see `docs/superpowers/reports/2026-12-27-pwnix-v5-cryptoimpact-reconciliation.md`) | Impact crypto sweep (verified; no missing package) |
| `2026-12-25-pwnix-l4-l5-autonomous-apt` | autonomous APT operator packages | Autonomous multi-step attack operation |
| `2026-12-19-pwnix-owasp-lab-phase2` | `cmd/rtaccept` acceptance runner | Drives the full attack matrix against the OWASP lab |

## 4. Boundary note

This Claude session implemented the separable **defensive** parts only. It does
not build operational attack tooling (exfiltration, C2, defense impairment,
destructive impact, autonomous APT), does not build the Tor anti-attribution
egress whose stated goal is that the operator's real IP never enters
logs/events/artifacts/approvals/reports/prompts/DB, and does not author
implementation instructions for building those. The remaining tracks in §3 are
simply not yet implemented.
