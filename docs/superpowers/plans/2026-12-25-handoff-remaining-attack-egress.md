# Pwnix Roadmap Reconciliation & Remaining Work

> **Purpose:** record what is actually built on `main` versus what genuinely
> remains, so the remaining (not-yet-implemented) work is clearly visible. This
> is a factual status inventory, not an implementation spec: for the design of
> any remaining item, see its own plan file in this directory.
>
> **As of:** `main` @ `18c138b`, 2026-12-25; **updated 2026-12-27** after the
> remaining tracks were implemented and acceptance reports were published.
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

## 3. Remaining work — offensive execution & anonymized egress (status updated 2026-12-27)

The 2026-12-25 audit listed the tracks below as missing. They were subsequently
implemented and merged/published in the workspace; no package from this table is
still missing on the current tree. Acceptance reports remain truthful about
live/environment-gated skips.

| Plan | Current status | Evidence / residual notes |
|------|----------------|---------------------------|
| `2026-12-18-pwnix-m9-attack-coverage` | **COMPLETE 15/15** | `docs/superpowers/reports/2026-12-26-pwnix-m9-attack-coverage-acceptance.md`; live assigned-target smoke and full race/ci-docker were truthful skips in that session |
| `2026-12-18-pwnix-m10-platform-expansion` | **COMPLETE 17/17** | `docs/superpowers/reports/2026-12-26-pwnix-m10-platform-acceptance.md` + `2026-12-26-pwnix-m10-mobile-acceptance.md`; assigned live smokes/image builds/ATT&CK snapshot/browser E2E truthful skips; no lab target mode |
| `2026-12-18-pwnix-m11-anonymized-egress` | **IMPLEMENTED 14/14 (truthful partial acceptance)** | `docs/superpowers/reports/2026-12-27-pwnix-m11-partner-egress-acceptance.md`; live/Tor/partner smokes and full ci/race skipped in that environment |
| `2026-12-19-pwnix-v5-impact-crypto-sweep` | **COMPLETE 14/14 — reconciled 2026-12-27** | `docs/superpowers/reports/2026-12-27-pwnix-v5-cryptoimpact-reconciliation.md`; canonical `internal/impactproof`/`cryptoproof`/`cryptotools` + additive `internal/cryptoimpact` |
| `2026-12-25-pwnix-l4-l5-autonomous-apt` (M12) | **COMPLETE 15/15** | `docs/superpowers/reports/2026-12-25-pwnix-m12-l4-l5-acceptance.md`; live assigned-target/real Tor/real dind builder checks env-gated truthful skips |
| `2026-12-19-pwnix-owasp-lab-phase2` | **IMPLEMENTATION COMPLETE 12/12; full live matrix NOT GREEN** | `docs/superpowers/reports/2026-12-27-owasp-phase2.md`; quick real-provider local lab path passes; full A01–A10 matrix needs real provider output/sentinel/category proof |

## 4. Boundary note

The original 2026-12-25 audit was limited to defensive-only work; the remaining
tracks were later implemented by the operator-directed agent sessions with the
operator's authorization and truthful acceptance reports listed above. The
control-plane safety invariants (scope, approval, caps, ATEC, redaction,
cleanup, truthful skips) remain unchanged.
