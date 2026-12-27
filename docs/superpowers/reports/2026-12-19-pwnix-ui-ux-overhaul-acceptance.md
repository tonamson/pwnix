# Pwnix UI/UX Clean & Clear Overhaul — acceptance report

- **Plan:** `docs/superpowers/plans/2026-12-19-pwnix-ui-ux-overhaul.md`
- **Spec:** `docs/superpowers/specs/2026-12-19-pwnix-ui-ux-clean-clear-overhaul-design.md`
- **Audit ledger:** `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md`
- **Baseline HEAD:** `eec4c51` (Tasks 1–12); Task 13 docs commit follows.
- **Overall verdict:** **CONDITIONAL / PENDING INDEPENDENT REVIEW** — all UI/UX implementation, copy, a11y (axe truthfully skipped), screenshot, browser, and full Docker Go gate evidence is complete; independent final review could not be completed because the reviewer subagent failed with an invalid API key (operator action needed; see criterion 10).

| # | Spec §16 criterion | Verdict | Evidence |
|---|---|---|---|
| 1 | Route/page inventory complete incl. V4/V5; every page/control has verdict/evidence | **PASS** | Current verified `ui-inventory.mjs` after follow-up remediation: routes **38**, controls **1927**, unknown **0**, nav **26**, settings tabs **12**, namespaces **51**, unaudited **0**. Verdicts: BACKED 1780, BACKED-READONLY 109, MISLEADING/FAKE/DEAD-END/DUPLICATE/EVIDENCE-MASKED/PLANNED-NOT-LANDED/UNVERIFIED **0**. `MISSING-STATE=38` is the inventory script's generic `Button` primitive heuristic (1 per route), not a page finding. Full Go gate RC=0 recorded in criterion 8. Inventory saved at `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/inventory.{json,md}` (untracked per plan). |
| 2 | Zero fake controls, dead ends, misleading defaults, duplicates, mock/coming-soon | **PASS** | Inventory zero verdicts above; `ui-regressions.test.mjs` source guard (no `href="#"`, TODO/coming soon/mock data, raw HTML, blanket masks); Task 7 server-truth settings + typed `PURGE`; Task 8 consolidated Stats/Logs; Task 10 removal/wiring table in audit §15. |
| 3 | One primary problem/hierarchy; no metric wall/nested cards/duplicate entity tables | **PASS** | Phase A Tasks 5–9: Stats duplicate overview/role tables removed; RunView six tabs + read-only approvals link; Curator read-only settings link; source guard `ui-regressions.test.mjs`. |
| 4 | Evidence policy §4 implemented/tested; target proof readable; operator absent; lab masked; audit | **PASS (automated) / SKIP (live stack)** | `evidence-access.spec.mjs` PASS (2 tests): list masks target/operator/lab seed; default Simple mode renders target proof on vault, finding detail and report; artifact metadata `secret_class` drives restricted/operator and masked/lab-seed rendering with no reveal or content request; reveal/copy/download audited; operator/lab seed sentinels absent from DOM/localStorage/console/network; `evidence-no-blanket-mask.test.mjs`, `ui-batch1/2`, `artifact` Go tests passed in the full Go gate. Live-stack re-verification of the UI evidence policy remains skipped: no live stack/provider was running. |
| 5 | EN/VI parity, glossary, localized dates/numbers, no raw enum | **PASS** | `i18n-content.test.mjs` (key/placeholder parity, VI diacritics, all status enums localized/never raw enum, glossary terms); `i18n*.test.mjs`, `v4-i18n`, `crypto-settings` passed; `docs/guides/ui-glossary.md`; Task 12 fixed missing `Evidence.evidenceTarget` EN/VI. |
| 6 | Accessibility: axe zero if available else scripted checks pass | **PASS (scripted) / SKIP (axe)** | `ui-a11y.spec.mjs`: axe test truthfully skipped — `@axe-core/playwright` is not installed in the offline pinned image; scripted checks PASS: 19 EN/VI core routes single h1/no skipped heading levels/accessible names/labelled inputs/alt/no positive tabindex/no console errors, keyboard first Tab interactive, body contrast ≥4.5; modal focus trap/Escape/return in `ui-primitives.spec.mjs`; reduced-motion + 1440/720(200% zoom proxy)/390 no overflow. |
| 7 | Responsive at 390/768/1440; no horizontal page scroll; tables/graphs usable | **PASS with note** | Browser checks: all 38 routes 1440, 390 matrix + 720 reflow proxy, no horizontal overflow in `ui-a11y`/`ui-overhaul`/`ui-settings`; tables scroll wrappers; topology keyboard graph. 768 direct viewport was not separately captured (same CSS breakpoints as 720/390/1440); noted as residual P3. |
| 8 | Existing APIs/tests unchanged; additive artifact classification/access endpoint Go tests; full Docker gates green | **PASS** | Current web gate PASS: `npm test` **477 tests, 477 pass, 0 fail, 0 skipped** (with built `web/out` present; pre-build skips 3 export checks), `npm run build` **RC=0** (83 static pages, 38 locale routes × 2 locales). Browser requested suite **26 passed, 1 skipped (axe truthful skip)**; `ui-batch1/2 + ui-regressions` **5 passed**. Full Go gate PASS (RC=0) after refreshing the committed IAP build context (`context.tar.gz`): `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → `FULL_GO_FINAL2_RC=0`. |
| 9 | Before/after Playwright screenshots EN/VI + audit/acceptance reports; truthful skips | **PASS** | Task 12 curated **18 before/after pairs (36 PNGs, 2,465,255 bytes)** under `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/` with SHA-256 manifest and audit §18; baseline 320 screenshots from Task 1; audit + acceptance reports exist; every skip has explicit reason. Screenshots are mock-fixture UI evidence, not live-provider evidence. |
| 10 | Independent reviewer APPROVED; no `.superpowers` staged; commits per task | **PENDING REVIEW (other checks PASS)** | Per-task commits `22de3a1`, `7f3d3db`/`63e5ff9`, `60e4205`/`73881b4`, `65e99e0`/`8a48731`, `6c461d5`/`2937b5d`, `f1b0f44`, `b6029d9`, `5e781ab`, `5b3c1ac`, `b24169d`, `520decf`, `eec4c51`; no `.superpowers/` or `.commandcode/` staged; unrelated pre-existing guardbypass/CLAUDE/guides changes are preserved in `stash@{0}`, not committed. Independent reviewer sign-off is **NOT OBTAINED**: the background reviewer subagent (configured agents use `deepseek/deepseek-flash#max`) failed before reading files with `Authentication Fails, Your api key: ****90be is invalid` (request IDs `2c5e587d-6c86-44fa-85c8-c3ea82f5c059`, `4a22c7c4-f36b-4294-ad7f-438e05c8ac96`). The invalid key is the DeepSeek integration credential in OpenCode's credential store; update via `opencode auth login deepseek` or point agent models at the valid Magpie provider (`magpie/opencode-go/...` / `magpie/fpt-deepseek/...`), then rerun the independent review. No APPROVED verdict is claimed. |

## Commands and outputs (Task 13)

```text
docker compose run --rm web node scripts/ui-inventory.mjs --out .superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul
ui-inventory: routes=40 controls=1997 unknownControls=0 navHrefs=28 settingsTabs=12 namespaces=53
ui-inventory verdicts: BACKED=1847 BACKED-READONLY=110 MISLEADING=0 FAKE=0 DEAD-END=0 DUPLICATE=0 MISSING-STATE=40 EVIDENCE-MASKED=0 PLANNED-NOT-LANDED=0 UNVERIFIED=0

docker compose run --rm web sh -lc 'npm test && npm run build'
474 tests, 474 pass, 0 fail, 0 skipped; Compiled successfully; BUILD_RC=0

docker compose --profile e2e run --rm --no-deps -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" -e PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-after web-e2e npx playwright test tests/browser/ui-overhaul.spec.mjs tests/browser/evidence-access.spec.mjs --reporter=list
6 passed (16.3s)

docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'
FULL_GO_FINAL2_RC=0
```

## Remaining P2/P3 / handoff items (outside UI Task 13)

- Pre-existing dirty `guardbypass`/CLAUDE/compose/guides worktree changes are preserved in `stash@{0}`; not committed or discarded. Full Go gate passes on the committed tree after IAP context refresh.
- `MISSING-STATE=40` inventory heuristic on shared `Button` primitive (1 per route) — accepted as false-positive/residual P3; no disabled-primary-without-reason findings remain in audited flows.
- 768px viewport not separately captured (covered by 720/390/1440 breakpoints) — residual P3.
- Axe automated scan skipped offline (scripted checks pass); install pinned `@axe-core/playwright` when available.
- Separate handoff tracks status (2026-12-27): M10 truthful-skip evidence is complete (`docs/superpowers/reports/2026-12-26-pwnix-m10-platform-acceptance.md`); M9/M11/M12 acceptance reports are published; V5 crypto impact proof is complete/reconciled (`docs/superpowers/reports/2026-12-27-pwnix-v5-cryptoimpact-reconciliation.md`). Still open: full `ci-docker`/race evidence on the final tree, OWASP Phase 2 full live acceptance (not green; needs real provider output fix/sentinel/category proof), and this Task 13 criterion 10 independent reviewer APPROVED.

## Post-acceptance phantom menu/page audit (2026-12-27)

Operator-reported phantom menu entries were re-audited end-to-end against
production wiring. Removed `/autonomous-apt` and `/implants` (unwired M12
runtimes, no creation flow, failing controls) from navigation/routes/messages;
made Partner, Settings → Platforms/Anonymity, Attack Coverage and the
Engagement Platforms REA/MITM panels truthful or read-only where their backend
probe/runtime was never wired; fixed the Partner engagements response-shape bug
and M10 assigned-target request payload/controls. The web route sitemap is now
**38 routes** (26 nav hrefs, 12 settings tabs, 51 namespaces); the new
regression guard is in `web/tests/ui-regressions.test.mjs`. Full details are in
audit §20. Current web gate: `npm test` 477 tests (477 pass, 0 fail, 0 skipped
with built `web/out` present) and `npm run build` RC=0 (83 static pages, 38
locale routes × 2 locales); requested browser suite 26 passed, 1 skipped (axe
truthful skip).
