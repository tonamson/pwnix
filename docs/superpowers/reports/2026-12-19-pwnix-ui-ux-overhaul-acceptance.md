# Pwnix UI/UX Clean & Clear Overhaul — acceptance report

- **Plan:** `docs/superpowers/plans/2026-12-19-pwnix-ui-ux-overhaul.md`
- **Spec:** `docs/superpowers/specs/2026-12-19-pwnix-ui-ux-clean-clear-overhaul-design.md`
- **Audit ledger:** `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md`
- **Baseline HEAD:** `eec4c51` (Tasks 1–12); Task 13 docs commit follows.
- **Overall verdict:** **CONDITIONAL / NOT FULLY GREEN** — all UI/UX implementation, copy, a11y (axe truthfully skipped), screenshot, and browser evidence is complete; the full Go gate fails on pre-existing uncommitted `guardbypass` worktree changes unrelated to UI, and independent final review could not be completed because the reviewer subagent failed with an invalid API key (operator action needed; see criteria 8 and 10).

| # | Spec §16 criterion | Verdict | Evidence |
|---|---|---|---|
| 1 | Route/page inventory complete incl. V4/V5; every page/control has verdict/evidence | **PASS** | `ui-inventory.mjs` after Task 12: routes **40**, controls **1997**, unknown **0**, nav **28**, settings tabs **12**, namespaces **53**, unaudited **0**. Verdicts: BACKED 1847, BACKED-READONLY 110, MISLEADING/FAKE/DEAD-END/DUPLICATE/EVIDENCE-MASKED/PLANNED-NOT-LANDED/UNVERIFIED **0**. `MISSING-STATE=40` is the inventory script's generic `Button` primitive heuristic (1 per route), not a page finding. Inventory saved at `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/inventory.{json,md}` (untracked per plan). |
| 2 | Zero fake controls, dead ends, misleading defaults, duplicates, mock/coming-soon | **PASS** | Inventory zero verdicts above; `ui-regressions.test.mjs` source guard (no `href="#"`, TODO/coming soon/mock data, raw HTML, blanket masks); Task 7 server-truth settings + typed `PURGE`; Task 8 consolidated Stats/Logs; Task 10 removal/wiring table in audit §15. |
| 3 | One primary problem/hierarchy; no metric wall/nested cards/duplicate entity tables | **PASS** | Phase A Tasks 5–9: Stats duplicate overview/role tables removed; RunView six tabs + read-only approvals link; Curator read-only settings link; source guard `ui-regressions.test.mjs`. |
| 4 | Evidence policy §4 implemented/tested; target proof readable; operator absent; lab masked; audit | **PASS (automated) / SKIP (live stack)** | `evidence-access.spec.mjs` PASS (3.3s): list masks target/operator/lab seed; reveal/copy/download audited; operator/lab seed never revealed; sentinel absent from DOM/localStorage; `evidence-no-blanket-mask.test.mjs`, `ui-batch1/2`, `artifact` Go tests passed in Go gate (the only Go failure was `internal/sandbox` IAP sync). Live-stack re-verification skipped: no live stack/provider running in this session. |
| 5 | EN/VI parity, glossary, localized dates/numbers, no raw enum | **PASS** | `i18n-content.test.mjs` (key/placeholder parity, VI diacritics, all status enums localized/never raw enum, glossary terms); `i18n*.test.mjs`, `v4-i18n`, `crypto-settings` passed; `docs/guides/ui-glossary.md`; Task 12 fixed missing `Evidence.evidenceTarget` EN/VI. |
| 6 | Accessibility: axe zero if available else scripted checks pass | **PASS (scripted) / SKIP (axe)** | `ui-a11y.spec.mjs`: axe test truthfully skipped — `@axe-core/playwright` is not installed in the offline pinned image; scripted checks PASS: 19 EN/VI core routes single h1/no skipped heading levels/accessible names/labelled inputs/alt/no positive tabindex/no console errors, keyboard first Tab interactive, body contrast ≥4.5; modal focus trap/Escape/return in `ui-primitives.spec.mjs`; reduced-motion + 1440/720(200% zoom proxy)/390 no overflow. |
| 7 | Responsive at 390/768/1440; no horizontal page scroll; tables/graphs usable | **PASS with note** | Browser checks: all 40 routes 1440, 390 matrix + 720 reflow proxy, no horizontal overflow in `ui-a11y`/`ui-overhaul`/`ui-settings`; tables scroll wrappers; topology keyboard graph. 768 direct viewport was not separately captured (same CSS breakpoints as 720/390/1440); noted as residual P3. |
| 8 | Existing APIs/tests unchanged; additive artifact classification/access endpoint Go tests; full Docker gates green | **FAIL (pre-existing dirty worktree blocker)** | Web gate PASS: `npm test` **474/474 pass, 0 fail, 0 skipped**; `npm run build` **RC=0**. Browser final `ui-overhaul` + `evidence-access` **6 passed (16.3s)**; regression set **21 pass, 1 skip**. Go gate command failed: `go test ./... -count=1` fails only `pwnix/internal/sandbox` → `TestIAPDockerfileSyncPinsAndLabels` (`expected 244 files, has 241`) because pre-existing uncommitted `internal/sandbox/iaptools_test.go` (from dirty `internal/guardbypass` work) added `internal/envx` and `internal/guardbypass` to expected files without refreshing `internal/sandbox/iapbuild/context.tar.gz`. These dirty files were not staged by UI tasks; all other Go packages passed, including artifact/evidence packages. Operator must resolve/refresh the guardbypass context before full Go gate can be green. |
| 9 | Before/after Playwright screenshots EN/VI + audit/acceptance reports; truthful skips | **PASS** | Task 12 curated **18 before/after pairs (36 PNGs, 2,465,255 bytes)** under `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/` with SHA-256 manifest and audit §18; baseline 320 screenshots from Task 1; audit + acceptance reports exist; every skip has explicit reason. Screenshots are mock-fixture UI evidence, not live-provider evidence. |
| 10 | Independent reviewer APPROVED; no `.superpowers` staged; commits per task | **PENDING REVIEW (other checks PASS)** | Per-task commits `22de3a1`, `7f3d3db`/`63e5ff9`, `60e4205`/`73881b4`, `65e99e0`/`8a48731`, `6c461d5`/`2937b5d`, `f1b0f44`, `b6029d9`, `5e781ab`, `5b3c1ac`, `b24169d`, `520decf`, `eec4c51`; no `.superpowers/` or `.commandcode/` staged; `git status` shows only pre-existing unrelated dirty guardbypass/CLAUDE/guides files. Independent reviewer sign-off is **NOT OBTAINED**: the background reviewer subagent failed before reading files with `Authentication Fails, Your api key: ****90be is invalid (request_id: 2c5e587d-6c86-44fa-85c8-c3ea82f5c059)`; no APPROVED verdict is claimed. Operator must fix the reviewer model key and rerun the independent review before criterion 10 can pass. |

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
GO_GATE_RC=1
--- FAIL: TestIAPDockerfileSyncPinsAndLabels (0.15s) in pwnix/internal/sandbox
expected 244 embedded files, got 241 (pre-existing uncommitted guardbypass/iaptools_test.go change; context.tar.gz not refreshed)
```

## Remaining P2/P3 / handoff items (outside UI Task 13)

- Pre-existing dirty `guardbypass` worktree + IAP context refresh blocks full Go gate; not modified by UI commits.
- `MISSING-STATE=40` inventory heuristic on shared `Button` primitive (1 per route) — accepted as false-positive/residual P3; no disabled-primary-without-reason findings remain in audited flows.
- 768px viewport not separately captured (covered by 720/390/1440 breakpoints) — residual P3.
- Axe automated scan skipped offline (scripted checks pass); install pinned `@axe-core/playwright` when available.
- Separate handoff tracks still open: M10 truthful-skip evidence, full `ci-docker`/race evidence, OWASP Phase 2 live acceptance (not green; needs operator-provided real provider/sentinel/category proof). V5 crypto impact proof was verified complete/reconciled on 2026-12-27 (canonical `impactproof`/`cryptoproof`/`cryptotools`; additive `internal/cryptoimpact`; see `docs/superpowers/reports/2026-12-27-pwnix-v5-cryptoimpact-reconciliation.md`).
