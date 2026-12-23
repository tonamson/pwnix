# Pwnix — Post-M11 UI/UX Clean & Clear Overhaul Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers/subagent-driven-development (recommended) or superpowers/executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Audit every web page against the real backend/domain/store/engine/tool-manifest/harness contract, remove fake controls/fields/mocks/dead ends/duplicate or conflicting statuses/misleading labels/client-invented defaults, rebuild the UI around one primary operator problem per screen, preserve EN/VI parity and accessibility, and implement Authorized Target Evidence Capture so authenticated operators can read/reveal/copy/download/report authorized target proof while operator/system secrets remain masked.

**Architecture:** Keep Next.js 15 static export + next-intl + Tailwind v4 + the existing `web/components/ui` primitives. Add a small shared layer (`status.mjs`, `evidence.mjs`, `errors.mjs`, page/table/form/evidence components) and migrate pages in batches behind one navigation/IA model. Add one additive evidence classification/access API path in `internal/api/artifacts.go` + `internal/evidence` (no schema migration); all other changes are web UI/messages/tests/docs. Existing APIs, DTO fields, domain rules, engine behavior, tool manifests and tests stay intact.

**Tech Stack:** Next.js 15 App Router static export, React 19, next-intl 4, Tailwind CSS v4, Node 24 container (`web`), Playwright 1.66.1, Go 1.26 stdlib + chi + modernc SQLite (`gotool`), Docker Compose (`compose.yaml`). `@axe-core/playwright` is test-only and used only if it can be installed/pinned at execution; otherwise the scripted accessibility checks in Task 11 are the documented fallback.

**Spec:** `docs/superpowers/specs/2026-12-19-pwnix-ui-ux-clean-clear-overhaul-design.md`.

**Base:** planning HEAD `320047c` on `main`; execution starts from the post-M11 + OWASP phase-2 HEAD in a new isolated worktree `pwnix-wt-ui-overhaul` on branch `feat/ui-ux-overhaul`. The plan's page names are a snapshot; Task 1 reconciles them with the actual execution HEAD before any UI edit.

## Execution order (mandatory, updated 2026-12-19)

1. **Phase A — End-user UX optimization first, across ALL pages (no full visual redesign yet):** Task 1 (audit/contract gate + parameter inventory) → Task 2 (end-user UX contract, navigation IA, shared status/error helpers) → Task 4 (ATEC access model, backend) → Tasks 5, 6, 7, 8, 9 (every page batch: simplify default views for end users, move technical parameters under closed `Advanced`, sane defaults/presets, keep existing visual tokens) → Task 10 (fake-control removal, regressions). Phase A must pass EN/VI parity + full web tests/build before Phase B starts. The already-landed CVE Curator/Library simple UX is the pilot pattern; other pages follow it.
2. **Phase B — Full app-wide Tactical Telemetry redesign with design-taste + industrial-brutalist skills:** Task 3 (global tokens, app shell, 7-group navigation harness, shared primitives, restyle EVERY page, unify CVE `cveHarness.module.css` into the global system and remove per-screen overrides) → Task 11 (copy/a11y polish) → Task 12 (before/after screenshots for both Phase A UX and Phase B full redesign) → Task 13 (final audit). No page may remain on the old blue-slate rounded look; redesign is whole-app, never CVE-only.
3. **End-user parameter rule for every page task (Tasks 5–10):** default view shows only the essential controls for the primary task (typically <=3 required inputs); source lists, provider keys, model routing, budgets, intervals/backfill/recheck, caps, scope/policy tuning, retention, allowlists, raw JSON and internal IDs live under a closed `Advanced` disclosure with sane defaults/presets; empty optional selection means built-in defaults where supported; never remove features, always keep them reachable under `Advanced` with tests for default + advanced states.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **Docs-only planning phase:** this plan/spec commit changes only `docs/superpowers/specs/2026-12-19-pwnix-ui-ux-clean-clear-overhaul-design.md` and `docs/superpowers/plans/2026-12-19-pwnix-ui-ux-overhaul.md`. Do not modify source, messages, tests, compose, or generated output in the planning worktree.
- **Docker only:** all Go/Node/test/build commands run in `gotool`/`web` containers. Host Go/Node/npm is never used. `compose.yaml` is the only entry point.
- **Static export:** `output: 'export'`; no dynamic `[id]` routes; selection via query params; no server-only API calls at build time; no raw HTML (`dangerouslySetInnerHTML` forbidden); markdown via `SafeMarkdown`.
- **EN/VI parity:** every message key exists in both locales with independent copy and matching ICU placeholders; no raw enum values; dates/numbers localized.
- **No API/behavior break:** existing routes, DTOs, store/domain/engine methods, tool manifests and tests remain. The only backend additions are `secret_class`/`engagement_id` fields on artifact responses, `POST /api/v1/artifacts/{id}/access`, and the `purpose` query on the existing content endpoint; all additive and tested.
- **Evidence policy is normative:** target evidence must be readable/revealable/copyable/downloadable in detail/report; operator secrets never render; lab seeds masked unless captured as target proof. No blanket masking helper, component or test may be introduced. See spec §4.
- **No fake controls:** a disabled button needs a real reason; a control without a backend contract is removed or replaced by a truthful state; removal requires a requirement reference and regression test.
- **Never stage** `.superpowers/`, `.commandcode/`, screenshots outside the curated docs asset directory, or build outputs (`web/out`, `web/.next`, `web/tsconfig.tsbuildinfo`).
- **Build cleanup after every `npm run build`:** `docker compose run --rm gotool sh -c 'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'`; remove `web/out`/`web/.next` when they are not evidence; restore `web/package-lock.json` if `npm install --no-save` touched it.
- **Worktree/review discipline:** execution uses a separate worktree; per task: implementer → task reviewer (spec coverage, diff quality, tests/evidence, no fake success) → fix loop until APPROVED → commit. No push, no cherry-pick. Final independent review of the whole overhaul.
- **Task 1 reconciliation gate:** if a route/API/DTO/store symbol/browser runner differs from this plan, record it in the ledger and adapt the task at its boundary. Do not create upstream milestone pages here; if a required page is missing, stop and record the upstream gap.

**Standard verification commands (use these exact commands unless a task adds a focused command):**
- Web unit + build: `docker compose run --rm web sh -lc 'npm test && npm run build'`
- Build restore/cleanup: `docker compose run --rm gotool sh -c 'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'`
- Go full: `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`
- Browser (built static export + evidence mount): `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-<task> npx playwright test <spec-files>'`
- Cleanup after browser/build: `rm -rf web/out web/.next web/tsconfig.tsbuildinfo` (host removal of generated outputs only; never remove tracked files).

## File Structure

| File/area | Responsibility | Task |
|---|---|---|
| `web/scripts/ui-inventory.mjs` | Route/control/API inventory generator; emits JSON + Markdown ledger | 1 |
| `web/tests/ui-inventory.test.mjs` | Fails when a route/nav/settings tab/message namespace is unaudited | 1 |
| `web/tests/browser/ui-baseline.spec.mjs` | Baseline EN/VI dark/light screenshots at 1440/390 | 1 |
| `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md` | Audit report (baseline draft → final) | 1, 13 |
| `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/` | Curated before/after screenshots | 1, 12, 13 |
| `web/app/globals.css` | Refined tokens (flat surfaces, info/status support, motion) | 2 |
| `web/components/AppShell.tsx`, `Sidebar.tsx`, `Topbar.tsx` | 7-group nav, mobile drawer, no duplicate settings entries | 2 |
| `web/app/[locale]/settings/layout.tsx` | Grouped settings sub-nav (Connection/Capabilities/Security) | 2, 7 |
| `web/lib/status.mjs`, `status.d.mts` | Single status/severity/coverage/evidence label+tone+order source | 2 |
| `web/components/ui/PageHeader.tsx`, `SectionHeader.tsx` | Page/section hierarchy contract | 3 |
| `web/components/ui/DataTable.tsx`, `FilterBar.tsx`, `Pagination.tsx` | Semantic tables/filters/pagination with honest empty/error/loading | 3 |
| `web/components/ui/FormField.tsx`, `SecretField.tsx`, `InlineHelp.tsx` | Labels, units, help, errors, write-only secrets | 3 |
| `web/components/ui/StatusBadge.tsx`, `JsonViewer.tsx` | Status text+color, collapsible escaped JSON | 3 |
| `web/components/ui/ConfirmDialog.tsx`, `EmptyState.tsx`, `ErrorState.tsx` | Consequence/step-up confirm, truthful states | 3 |
| `web/lib/errors.mjs`, `errors.d.mts` | `ApiError` → title/body/retry/action mapping | 3 |
| `internal/evidence/classify.go`, `classify_test.go` | `SecretClass` + artifact/provenance classification | 4 |
| `internal/api/artifacts.go`, `artifacts_test.go` | `secret_class`/`engagement_id`, `POST /access`, content audit/deny | 4 |
| `internal/api/server.go` | Register artifact access route | 4 |
| `web/lib/evidence.mjs`, `evidence.d.mts` | `displayPolicy`, `maskEvidence`, `accessEventPayload` | 4 |
| `web/components/EvidenceValue.tsx`, `EvidencePanel.tsx` | Reveal/copy/download/conceal, provenance/hash/custody | 4 |
| `web/tests/evidence.test.mjs`, `web/tests/evidence-no-blanket-mask.test.mjs` | Policy matrix + repo guard | 4 |
| `web/tests/browser/evidence-access.spec.mjs` | Target proof readable; operator secret absent; lab seed masked | 4, 12 |
| `web/components/DashboardClient.tsx` | Action queue; remove vanity/duplicate quick actions | 5 _(partly done ahead 2026-12-20, commit `142ce42`: §8.1 action-queue rewrite, stat cards/quick actions removed; verify against this plan's criteria and restyle in Task 3)_ |
| `web/components/EngagementsClient.tsx`, `EngagementDetail.tsx`, `EngagementFormModal.tsx`, `ScopePolicyPanel.tsx` | Authorization-first list/detail, legacy jargon containment | 5 |
| `web/components/TopologyClient.tsx`, `VaultClient.tsx` | Target graph + credentials/loot evidence separation | 5 |
| `web/components/CampaignChat.tsx`, `CoveragePanel.tsx`, `LabReplayPanel.tsx`, `CampaignSkillsViewer.tsx` (V3 files; actual names verified Task 1) | Campaign concierge/cards/coverage/labs/triggers | 5 |
| `web/components/RunsClient.tsx`, `RunView.tsx` | Master-detail, tabs, single approval path, honest SSE/graph | 6 |
| `web/components/ApprovalList.tsx`, `ApprovalsClient.tsx` | One decision surface, risk/expiry/hash detail | 6 |
| `web/components/FindingsClient.tsx`, `ReportsClient.tsx`, `ReportProfilePanel.tsx`, `POCPackagePanel.tsx` | Findings/evidence proof, report review/export, evidence appendix | 6 |
| `web/components/GeneralClient.tsx`, `RateLimitsClient.tsx`, `ToolsClient.tsx`, `CloudLabClient.tsx`, `LabClient.tsx`, `CveResearchClient.tsx` | Settings tabs, server defaults, OAST separation | 7 |
| `web/components/AnonymityClient.tsx`, `PlatformSettingsClient.tsx`, `NotificationsClient.tsx`, `RetentionClient.tsx`, `AgentSkillsClient.tsx` | M11/M10/U8/U6/V3 settings pages (actual names verified Task 1) | 7 |
| `web/components/StatsClient.tsx`, `LogsClient.tsx`, `ProvidersClient.tsx`, `CveLibraryClient.tsx`, `CuratorClient.tsx` | Decision-focused stats/logs/providers/CVE pages | 8 |
| `web/components/AttackCoverageClient.tsx`, `PartnerClient.tsx`, `SessionsClient.tsx`, `CloudClient.tsx`, `ResearchClient.tsx`, `SystemClient.tsx` | M9/M11/U3/U5/U6 pages; late-milestone V4/V5 clients | 9 |
| `web/app/[locale]/**/page.tsx` | Route shells; all existing + new settings pages; no dynamic segments | 2–9 |
| `web/messages/en.json`, `vi.json` | Independent copy, glossary terms, page namespaces | 2–9, 11 |
| `web/lib/api.ts`, `types.ts`, `apiPaths.mjs/.d.mts` | Additive artifact access/classification and late-milestone paths only | 4, 9 |
| `web/tests/*.test.mjs` | Unit/source regression tests per batch | 2–11 |
| `web/tests/browser/ui-ux-*.spec.mjs` | Page-flow, responsive, EN/VI, a11y evidence | 5–12 |
| `docs/guides/ui-operations.md` | Operator runbook for the new UI/evidence model | 13 |
| `docs/guides/reporting-stats-logs.md` | Evidence/report proof/redaction boundary update | 13 |

## Task 1: Audit/contract gate, route inventory, baseline evidence

**Files:**
- Create: `web/scripts/ui-inventory.mjs`, `web/tests/ui-inventory.test.mjs`, `web/tests/browser/ui-baseline.spec.mjs`
- Create: `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md` (baseline draft)
- Create (untracked): `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/{inventory.json,inventory.md,screens-before/,commands.log}`

**Interfaces:**
- `buildInventory({webRoot, apiServerFile, apiClientFile}) -> {pages: PageEntry[], totals: Totals}`
- `PageEntry = {route, file, localeNamespaces, navGroups, settingsTabs, controls: ControlEntry[], apiCalls: string[], unknownControls: string[]}`
- `ControlEntry = {label, kind: 'button'|'link'|'form'|'filter'|'tab'|'toggle'|'graph', handler, apiPath, verdict}`
- `assertInventoryComplete(inventory, requiredRoutes) -> throws` when a route/nav/settings tab/message namespace is missing or a control has no verdict.
- CLI: `node scripts/ui-inventory.mjs --out .ui-evidence` prints counts and writes JSON/Markdown.

- [ ] **Step 1: Write the failing inventory test.** Derive required routes from the filesystem, then assert the post-M11 required set exists: `/`, `/engagements`, `/campaigns`, `/campaigns/new`, `/runs`, `/approvals`, `/findings`, `/reports`, `/vault`, `/policy`, `/topology`, `/stats`, `/logs`, `/providers`, `/cve-library`, `/curator`, `/playbooks`, `/sessions`, `/cloud`, `/research`, `/system`, `/attack-coverage`, `/partner`, and settings `general|rate-limits|tools|cloud|lab|cve-research|anonymity|platforms|retention|notifications|agent-skills`. Assert every route file has a page entry, every nav/settings href resolves, and every interactive element matches a known handler or is listed in `unknownControls`. The test fails because the script does not exist.

```js
// web/tests/ui-inventory.test.mjs
test('inventory covers every route and control verdict', async () => {
  const inv = await buildInventory({webRoot: new URL('..', import.meta.url).pathname});
  assert.deepEqual(inv.pages.map((p) => p.route).sort(), REQUIRED_ROUTES.sort());
  assert.deepEqual(inv.totals.unknownControls, 0);
  assert.equal(inv.totals.verdicts.UNVERIFIED, 0);
});
```
- [ ] **Step 2: Run the failing test:** `docker compose run --rm web sh -lc 'node --test --test-name-pattern="inventory" tests/*.test.mjs'`. Record the failure.
- [ ] **Step 3: Implement the inventory generator.** Regex/AST-lite scan of `web/app/[locale]/**/page.tsx`, `NAV_GROUPS` in `Sidebar.tsx`, `TABS`/sub-nav in `settings/layout.tsx`, `web/lib/api.ts` exports, `web/lib/apiPaths.mjs`, `internal/api/server.go` route registrations, and `web/messages/{en,vi}.json` top-level namespaces. Emit one row per page and one per control with `BACKED|BACKED-READONLY|MISLEADING|FAKE|DEAD-END|DUPLICATE|MISSING-STATE|EVIDENCE-MASKED|PLANNED-NOT-LANDED`; unresolved rows stay `UNVERIFIED` and fail `assertInventoryComplete`.
- [ ] **Step 4: Add baseline Playwright screenshots.** Reuse the static-export server pattern from `web/e2e/v2-pages.spec.ts` and `web/tests/browser/m6-ui.spec.mjs`. Fixtures cover every route with representative data: active engagement, draft campaign with brief/plan/coverage, running run with graph/events, pending/high-risk approval, findings with target evidence, report with proof, providers, CVE entry, partner flag/custody, attack coverage. Capture 1440×900 and 390×844, `en`/`vi`, `dark`/`light`; skip a page with a recorded reason rather than a blank shot. Command:
  `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-before npx playwright test tests/browser/ui-baseline.spec.mjs'`
- [ ] **Step 5: Run read-only live contract checks.** With the stack up (`docker compose up -d dind rtw rtd`), use the operator token from `/data/auth.token` to record `GET /api/v1/health`, settings GETs, `/tools`, `/reports`, `/attack-coverage`, `/partner` status codes/shapes; record exact commands and any skipped live check. Do not claim backend correctness from mocks.
- [ ] **Step 6: Write the baseline audit report + ledger.** Fill the per-page tables with code/API references, severity, verdicts and candidate removals from spec §13.4; include totals (routes, controls, backed, fake, misleading, evidence-masked), screenshot index and truthful skips. Update the ledger after every later fix.
- [ ] **Step 7: Build/test/cleanup.** `docker compose run --rm web sh -lc 'npm test && npm run build'`; restore tsconfig/next-env and remove `web/tsconfig.tsbuildinfo`; remove `web/out`/`web/.next` unless a screenshot command needs them.
- [ ] **Step 8: Commit:** `test(ui): add route inventory and contract audit gate`

## Task 2: End-user UX optimization contract, navigation IA and shared status helpers (Phase A — execute before any visual redesign)

**Files:**
- Modify: `web/components/AppShell.tsx`, `Sidebar.tsx`, `Topbar.tsx`, `web/app/[locale]/layout.tsx`, `web/app/[locale]/settings/layout.tsx`
- Create: `web/lib/status.mjs`, `web/lib/status.d.mts`, `web/lib/uxAdvanced.mjs`, `web/lib/uxAdvanced.d.mts`, `web/tests/nav-status.test.mjs`, `web/tests/ux-simplification.test.mjs`, `web/tests/browser/ui-shell.spec.mjs`
- Modify: `web/messages/{en,vi}.json`

**Phase A note:** keep the existing visual tokens/primitives in this task; only optimize navigation IA, end-user simplification helpers and tests. Global Tactical Telemetry tokens/shell/primitives restyle happens in Task 3 (Phase B) after Tasks 4–10 complete.

**Interfaces:**
- `NAV_GROUPS: NavGroup[]` exactly 7 groups (`overview|campaigns|operations|evidence|target|knowledge|settings`), max 5 items each; no duplicate href; Settings only `/settings/general` with `matchPrefix:'/settings'`.
- `SettingsSection[] = [{key:'connection',tabs:['general','rate-limits','notifications']},{key:'capabilities',tabs:['tools','cloud','lab','cve-research','platforms','agent-skills']},{key:'security',tabs:['anonymity','retention']}]`.
- `statusLabel(domain, value, t) -> {label, tone, order}` for `campaign|engagement|run|approval|coverage|evidence|severity`; unknown → `unknown` label + audit warning.
- `contrastRatio(fg,bg) -> number`; token pairs list in test.
- `AdvancedSection`/progressive-disclosure convention: `uxAdvanced.mjs` exports the closed-default disclosure copy/helpers and an `advancedDisclosureAudit` test helper; page tasks assert default view hides technical parameters and expanded Advanced restores full functionality.

- [ ] **Step 1: Failing tests.** `nav-status.test.mjs`: 7 groups, no duplicate href, every required route present, Settings one entry, settings tabs grouped exactly; `statusLabel` covers all DTO enum values and never returns a raw enum; `ux-simplification.test.mjs` asserts every page batch has a default-simple/advanced-disclosure assertion hook and no raw JSON/keys visible by default contract.
- [ ] **Step 2: Run failing:** `docker compose run --rm web sh -lc 'node --test --test-name-pattern="navigation|status|simplification" tests/*.test.mjs'`.
- [ ] **Step 3: Implement Phase A UX helpers/contract.** Add status helpers, `uxAdvanced` helpers and end-user copy conventions; do NOT change global visual tokens or rebuild the shell visuals in this task (deferred to Task 3 Phase B).
- [ ] **Step 4: Optimize navigation IA and settings grouping with existing styling.** Implement the 7 groups from spec §6.1, mobile accordion drawer, active group expansion, `aria-current`, no Lab/Cloud duplicate entries; settings shell becomes grouped sub-nav (desktop) / select+accordion (mobile) with all 11 tabs. Keep existing visual tokens/rounded look until Task 3.
- [ ] **Step 5: Add route shells for settings pages that exist upstream.** Task 1 decides which routes already landed; add only missing settings page shells (e.g. `settings/agent-skills`, `settings/anonymity`, `settings/platforms`, `settings/retention`, `settings/notifications`) if the owning milestone did not create them. Each shell renders its client; no fake content and no raw JSON/keys in default view.
- [ ] **Step 6: Browser check:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task2 npx playwright test tests/browser/ui-shell.spec.mjs'`. Assert keyboard drawer, focus return, EN/VI active state, 390/1440 no horizontal scroll.
- [ ] **Step 7: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove `web/out`/`web/.next` unless screenshots need them.
- [ ] **Step 8: Commit:** `feat(web): optimize navigation IA and add end-user status helpers`

## Task 3: Full app-wide Tactical Telemetry redesign — tokens, app shell/navigation harness, shared primitives, restyle every page (Phase B — execute after Phase A Tasks 4–10)

**Phase B gate:** do not start until Phase A (Tasks 1, 2, 4–10) is complete and passes EN/VI + web tests/build. This task redesigns the ENTIRE app with design-taste + industrial-brutalist skills; no page may be left on the old blue-slate rounded look and CVE-only styling is not acceptable.

**Files:**
- Modify: `web/app/globals.css`, `web/components/AppShell.tsx`, `Sidebar.tsx`, `Topbar.tsx`, `web/app/[locale]/layout.tsx`, `web/app/[locale]/settings/layout.tsx`
- Create: `web/components/ui/PageHeader.tsx`, `SectionHeader.tsx`, `DataTable.tsx`, `FilterBar.tsx`, `Pagination.tsx`, `FormField.tsx`, `SecretField.tsx`, `InlineHelp.tsx`, `StatusBadge.tsx`, `JsonViewer.tsx`
- Modify: `web/components/ui/index.ts`, `Card.tsx`, `EmptyState.tsx`, `ErrorState.tsx`, `ConfirmDialog.tsx`, `Input.tsx`, `Tabs.tsx`
- Create: `web/lib/errors.mjs`, `web/lib/errors.d.mts`, `web/tests/contrast.test.mjs`, `web/tests/ui-primitives.test.mjs`, `web/tests/browser/ui-primitives.spec.mjs`
- Modify every page/component to apply the global harness tokens/primitives and remove per-screen duplicate harness overrides (e.g., `web/components/cveHarness.module.css` folded into the global system)
- Modify `web/messages/{en,vi}.json`

**Interfaces:**
- `PageHeaderProps = {title, purpose, status?, primaryAction?, secondaryActions?, meta?, breadcrumb?}`
- `DataTableProps<T> = {caption, columns, rows, getRowId, loading, error, empty, onRetry, rowActions?, mobile:'cards'|'scroll'}`
- `FilterBarProps = {filters: FilterDef[], value, onChange, onClear, resultCount, clientOnly?: boolean}`
- `FormFieldProps = {id,label,required?,help?,unit?,error?,children}`; `SecretFieldProps = {state:'unset'|'set'|'replace'|'clear', masked, onReplace,onClear,lastUpdated?}`
- `errorPresentation(error: ApiError, t) -> {titleKey, bodyKey, detail?, retryable, action:'token'|'retry'|'conflict'|'none'}`
- `ConfirmDialogProps` extends current with `{consequences: string[], requireReason?: boolean, requireTypedWord?: string, hash?, risk?}`.
- Card shadow removed; `Card` uses border only; `StatusBadge` always renders text.

- [ ] **Step 1: Failing tests.** `contrast.test.mjs` asserts every used text/background token pair ≥4.5:1 (≥3:1 for large/focus) in dark canonical + Swiss print light; `ui-primitives.test.mjs` asserts error mapping for 400/401/403/404/409/429/5xx, status badge source uses `status.mjs`, `DataTable` renders caption/scope/aria-busy/empty/error, `SecretField` has no value prop, `ConfirmDialog` requires consequences and typed word when configured, `Card` has no `shadow-sm`/rounded/gradient/shadow. Browser spec asserts keyboard focus trap/return, table caption, form error linkage, reduced-motion. Add a source guard asserting no production page keeps old rounded/gradient/shadow/harness-override tokens after restyle.
- [ ] **Step 2: Run failing:** `docker compose run --rm web sh -lc 'node --test --test-name-pattern="contrast|primitive|error|table|confirm" tests/*.test.mjs'`.
- [ ] **Step 3: Rebuild tokens as Tactical Telemetry / Industrial CRT harness (design-taste + industrial-brutalist skills).** Dark canonical substrate `--bg #0A0A0A`/`#121212`, `--surface #111214`/`#141414`, `--surface-2 #1A1A1A`, `--border #2A2A2A`, `--text #EAEAEA`, `--muted #9A9A9A`, single hazard-red accent `--primary #E61919`/hover `#FF2A2A`, optional terminal green `#4AF626` only as one semantic readout; if light theme toggle retained use separate Swiss Industrial Print tokens (`#F4F4F0` paper/#111 ink/hazard red) never mixed per session. Set `--radius: 0`, remove shadows/gradients/glass, define monospace telemetry type scale (`JetBrains Mono`/`IBM Plex Mono` self-hosted with license or monospace fallback; heavy uppercase macro headings with tight tracking/clamp; body readable sans/mono), add subtle static CRT scanline/noise overlay with `prefers-reduced-motion`/contrast safe off switch, add reduced-motion base rule, add CSS test asserting no gradients/soft shadows/rounded harness primitives and AA contrast pairs. Keep legacy CSS variable names mapped so existing components flip to the new substrate.
- [ ] **Step 4: Rebuild shell/nav as a harness console.** Implement the 7 groups from spec §6.1 with a terminal command-rail sidebar (monospace uppercase section labels, ASCII/bracket group markers, 1px compartment grid, square active indicator/hazard-red rule), compact status/command strip Topbar (real token/theme/locale/health/menu only, no fake telemetry), mobile accordion drawer, active group expansion, `aria-current`, no Lab/Cloud duplicate entries. Settings shell becomes grouped sub-nav (desktop) / select+accordion (mobile) with all 11 tabs, same square harness styling.
- [ ] **Step 5: Implement primitives in the Tactical Telemetry harness language.** Reuse current primitives; do not add Radix/shadcn. All harness surfaces use sharp 90° corners (`--radius:0`), 1px/2px borders, deterministic `grid gap:1px` dividers, monospace uppercase telemetry labels/tabular numerals, ASCII bracket/chevron framing as structure, hazard-red single accent, optional terminal-green readout, zero gradients/shadows/glass. `DataTable` supports loading skeleton rows, error panel, empty state, mobile card mode, sticky header, and only real sort metadata. `JsonViewer` escapes text in `<pre>`, supports copy, never HTML. `ConfirmDialog` keeps current focus trap/Escape/return-focus behavior and adds consequences/reason/typed confirmation. `SecretField` never accepts a value, only masked state and replace/clear callbacks. Tests assert no rounded/gradient/shadow harness primitive and contrast AA.
- [ ] **Step 6: Wire one page as fixture and then restyle EVERY page.** Prove primitives on Settings General first, then apply global tokens/primitives across all page batches (Dashboard, Engagements, Campaigns, Topology, Vault, Runs/RunView, Approvals, Findings, Reports/PoC/timeline, all Settings tabs, Stats, Logs, Providers, CVE Library, Curator, Attack Coverage, Partner, Sessions/Cloud/Research/System, V4/V5 pages); fold `web/components/cveHarness.module.css` into the global system and delete per-screen harness token overrides. Preserve Phase A end-user simplification (default simple controls, closed Advanced) while changing visuals.
- [ ] **Step 7: Browser check:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task3 npx playwright test tests/browser/ui-primitives.spec.mjs'`; include EN/VI, 390/1440, and a smoke screenshot of every page proving no old-theme page remains.
- [ ] **Step 8: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove `web/out`/`web/.next` unless the browser check needs them.
- [ ] **Step 9: Commit:** `feat(web): redesign entire app with tactical telemetry harness`

## Task 4: Authorized Target Evidence Capture access model

**Files:**
- Create: `internal/evidence/classify.go`, `internal/evidence/classify_test.go`
- Modify: `internal/api/artifacts.go`, `internal/api/artifacts_test.go`, `internal/api/server.go`
- Create: `web/lib/evidence.mjs`, `web/lib/evidence.d.mts`, `web/components/EvidenceValue.tsx`, `web/components/EvidencePanel.tsx`
- Modify: `web/lib/api.ts`, `web/lib/types.ts`, `web/lib/apiPaths.mjs`, `web/lib/apiPaths.d.mts`, `web/messages/{en,vi}.json`, `web/components/ui/index.ts`
- Create: `web/tests/evidence.test.mjs`, `web/tests/evidence-no-blanket-mask.test.mjs`, `web/tests/browser/evidence-access.spec.mjs`
- Modify: `web/components/VaultClient.tsx`, `FindingsClient.tsx`, `ReportsClient.tsx` (minimum wiring to prove the component; full page work in Tasks 5/6)

**Interfaces:**
- Go:
  `type SecretClass string`; consts `SecretClassOperator="operator"`, `SecretClassTargetEvidence="target_evidence"`, `SecretClassLabSeed="lab_seed"`.
  `func ClassifyArtifact(a domain.Artifact) SecretClass`; `func ClassifyProvenance(provenance, runID string) SecretClass`; `func ValidAccessAction(string) bool`; `func ValidAccessSurface(string) bool`.
  `artifactResponse` gains `SecretClass string json:"secret_class"`, `EngagementID string json:"engagement_id"`.
  `POST /api/v1/artifacts/{id}/access` body `{"action":"copy","surface":"evidence|report|run"}`, strict JSON, 2 KiB cap, auth required, `204`, event `artifact_accessed`.
  `GET /api/v1/artifacts/{id}/content?purpose=reveal|download` audits the matching action before serving; operator/lab → 403.
- JS:
  `displayPolicy(secretClass, surface)` returns `{renderable,maskedByDefault,reveal,copy,download,badgeKey}` per spec §4.3.
  `maskEvidence(value)` returns fixed bullets + length, no value prefix.
  `accessEventPayload(artifactId, action:'copy', surface)` returns the exact API body; `contentPath(artifactId, purpose)` adds `?purpose=`.
  `EvidenceValue`/`EvidencePanel` props as spec §4.5.

- [ ] **Step 1: Failing Go tests.** `TestArtifactSecretClass` table: `poc:sqli:proof` → target; `partner:flag:key` → target; `lab_seed:admin` → lab; `provider:openai`/`settings:tor`/`notify:telegram` → operator; run-less `tool:custom` → target with `engagement_id==""` (unclassified marker). `TestArtifactAccessAudit` posts copy and asserts one `artifact_accessed` copy event with ids/hash/surface and no value; GET content `purpose=reveal|download` appends the matching action before bytes; 401/400/404/503. `TestArtifactContentOperatorDenied` asserts 403 for explicit operator and lab classes, and target content still serves, including the existing run-less test artifacts.

```go
// internal/evidence/classify_test.go
func TestArtifactSecretClass(t *testing.T) {
	cases := []struct{ name, provenance string; runID string; want SecretClass }{
		{"poc proof", "poc:sqli:proof", "run-1", TargetEvidence},
		{"partner flag", "partner:flag:key", "run-1", TargetEvidence},
		{"lab seed", "lab_seed:admin", "", LabSeed},
		{"provider key", "provider:openai", "", Operator},
		{"run-less unknown", "tool:custom", "", TargetEvidence},
	}
	for _, tc := range cases {
		got := ClassifyArtifact(domain.Artifact{Provenance: tc.provenance, RunID: tc.runID})
		if got != tc.want { t.Fatalf("%s: got %s want %s", tc.name, got, tc.want) }
	}
}
```
- [ ] **Step 2: Run failing Go tests:** `docker compose run --rm gotool go test ./internal/evidence ./internal/api -run 'TestArtifact(SecretClass|AccessAudit|ContentOperatorDenied)' -count=1`.
- [ ] **Step 3: Implement Go.** New leaf package with no engine/report imports; classification precedence explicit `secret_class=` provenance tag → operator/lab provenance → target provenance → remaining artifacts target evidence (run-less gets the unclassified marker). API adds fields/handler; GET content audits `purpose=reveal|download` before serving and denies explicit operator/lab classes; copy POST audits without content. Event payload never includes content. Update only the additive expected key set in `TestArtifactMetadataAndPlainTextContent`; no migration. Verify existing hash-chain and artifact tests still pass.
- [ ] **Step 4: Failing JS tests.** `evidence.test.mjs` asserts the full policy matrix (target list masked+reveal; target detail renderable+copy+download; operator never renderable; lab seed masked+no reveal). `evidence-no-blanket-mask.test.mjs` scans `web/components`/`web/lib` for blanket helpers (`alwaysMask`, `redactAll`, `maskAllSecrets`) and allows masking only in `evidence.mjs`; it fails on the existing `VaultClient` blanket mask.

```js
// web/tests/evidence.test.mjs
test('target evidence is readable in detail/report; operator is never renderable', () => {
  assert.deepEqual(displayPolicy('target_evidence', 'list'), {
    renderable: true, maskedByDefault: true, reveal: true, copy: true, download: true, badgeKey: 'evidenceTarget',
  });
  assert.equal(displayPolicy('target_evidence', 'detail').maskedByDefault, false);
  assert.equal(displayPolicy('target_evidence', 'report').download, true);
  assert.equal(displayPolicy('operator', 'detail').renderable, false);
  assert.equal(displayPolicy('lab_seed', 'detail').reveal, false);
});
```
- [ ] **Step 5: Run failing JS tests:** `docker compose run --rm web sh -lc 'node --test --test-name-pattern="evidence" tests/*.test.mjs'`.
- [ ] **Step 6: Implement JS/components.** `EvidenceValue` list mode shows class badge/hash/size/encoding + Reveal; reveal fetches content with `purpose=reveal` (server audits before bytes), Copy posts the copy audit then writes the clipboard, Download requests `purpose=download`, Conceal hides; detail/report mode renders by default; operator restricted; lab seed masked + explanation. `EvidencePanel` shows metadata/provenance/custody (only if returned) and links. Add API functions/types/paths. No value in localStorage/URL/console.
- [ ] **Step 7: Wire Vault loot + Findings evidence + Report evidence** to the component; credentials stay `SecretField`. Add EN/VI copy.
- [ ] **Step 8: Failing browser test.** Override artifact routes with sentinels: `RT-TARGET-PRIVATE-KEY-FIXTURE`, `RT-TARGET-FLAG-FIXTURE`, `RT-TARGET-DB-DUMP-FIXTURE`, `RT-OPERATOR-SECRET-FIXTURE`, `RT-LAB-SEED-FIXTURE`. Assert list masked; detail reveals exact target values; copy writes exact and posts the copy audit; download requests `purpose=download`; reveal requests `purpose=reveal`; hash/provenance visible; operator sentinel absent from DOM/network/console/localStorage; lab seed masked; access audit route called before clipboard/reveal. Run: `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task4 npx playwright test tests/browser/evidence-access.spec.mjs'`.
- [ ] **Step 9: Build/test/cleanup:** focused Go evidence/API tests, then Standard Go; Standard Web; Build restore/cleanup; remove generated outputs.
- [ ] **Step 10: Commit:** `feat(evidence): add scoped target evidence access and audit`

## Task 5: Page batch 1 — Dashboard, Engagements, Campaigns, Topology, Vault (Phase A — end-user UX optimization first; visual restyle deferred to Task 3)

**Files:**
- Modify: `web/components/DashboardClient.tsx`, `EngagementsClient.tsx`, `EngagementDetail.tsx`, `EngagementFormModal.tsx`, `ScopePolicyPanel.tsx`, `TopologyClient.tsx`, `VaultClient.tsx`
- Modify/create V3 campaign clients after Task 1 verifies names: `web/components/CampaignChat.tsx`, `CoveragePanel.tsx`, `LabReplayPanel.tsx`, `CampaignSkillsViewer.tsx`; `web/app/[locale]/campaigns/page.tsx`, `campaigns/new/page.tsx`
- Modify: `web/app/[locale]/{page,engagements,topology,vault}/page.tsx`, `web/messages/{en,vi}.json`
- Create: `web/tests/browser/ui-batch1.spec.mjs`, `web/tests/ui-batch1.test.mjs`

**Interfaces:**
- Dashboard default section order: `ActionQueue`, `ActiveCampaigns`, `DegradedBanner?`; no metric-card wall.
- Campaign tabs: `concierge|coverage|labs|triggers|plans`; confirm card exposes `proposalHash`, `targetSnapshotHash`, `scopeDelta`, `consequences`.
- Engagement detail tabs: `overview|scope-policy|supervisor|runs|evidence`; legacy authorization reference only in advanced create/edit.
- Vault separates `credentials` (SecretField, never readable) and `loot` (EvidenceValue, target evidence readable).
- Topology graph keyboard model: `tabIndex=0` nodes, arrows move, Enter opens inspector, Fit button; no drag-only.

- [ ] **Step 1: Failing browser tests.** Dashboard shows pending approval/blocked run and no duplicate quick action; campaign confirm shows proposal hash/target hash and has exactly one primary button; campaign new has no `contract_ref`/`authorized_by`; engagement legacy form puts them under advanced and explains; Vault loot reveal shows target sentinel while credential stays masked; topology node is keyboard-openable. Run against static export + fixtures.
- [ ] **Step 2: Run failing:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task5 npx playwright test tests/browser/ui-batch1.spec.mjs'`.
- [ ] **Step 3: Rebuild Dashboard** around the action queue; each row links to the exact filtered destination; partial errors are section-scoped; counts come from the same API/filter as the destination. Apply end-user parameter discipline (default view essential controls only; technical parameters/JSON/IDs under closed Advanced; tests default + advanced; keep existing visual tokens until Task 3).
- [ ] **Step 4: Rebuild Engagements/Campaigns.** Engagements list = authorization window/status/scope/campaign link; detail tabs as above. Campaigns = chat-first default, right-rail next decision, tabs for coverage/labs/triggers/plans; confirm/waiver actions show canonical hashes and consequences; no LLM-originated approve control; legacy engagement flow keeps required authorization fields with plain-language help.
- [ ] **Step 5: Rebuild Topology/Vault.** Flat toolbar + graph + inspector; empty/error/stale states; add/edit forms use FormField/ConfirmDialog. Vault separates credentials/loot, uses SecretField/EvidenceValue, shows ciphertext never, revoke/delete confirm with consequences.
- [ ] **Step 6: Verify EN/VI, 390/1440, keyboard, screenshots; update audit ledger.**
- [ ] **Step 7: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; full web tests; remove generated outputs.
- [ ] **Step 8: Commit:** `feat(web): overhaul dashboard, engagements, campaigns, topology and vault`

## Task 6: Page batch 2 — Runs/RunView, Approvals, Findings, Reports/PoC/timeline (Phase A — end-user UX optimization first; visual restyle deferred to Task 3)

**Files:**
- Modify: `web/components/RunsClient.tsx`, `RunView.tsx`, `ApprovalList.tsx`, `ApprovalsClient.tsx`, `FindingsClient.tsx`, `ReportsClient.tsx`, `ReportProfilePanel.tsx`, `POCPackagePanel.tsx`, `SupervisorChat.tsx`, `GraphView.tsx`, `SafeMarkdown.tsx` only if a rendering bug is proven
- Modify: `web/app/[locale]/{runs,approvals,findings,reports}/page.tsx`, `web/messages/{en,vi}.json`
- Create: `web/tests/browser/ui-batch2.spec.mjs`, `web/tests/ui-batch2.test.mjs`

**Interfaces:**
- RunView tabs: `overview|graph|activity|findings|approvals|report`; Approvals tab renders a summary + link `/approvals?engagement_id=<engagementId>`, no decision buttons.
- Run header controls: pause/resume/stop status-gated with reason; stop opens consequence confirm.
- Approval detail fields: argv, scope rule, egress/network, effective rate/estimate, image digest, approval hash, proposal JSON, expiry; decision reason rules.
- Report sections: `summary|findings|evidence|graph|export`; interim/final badge; report language independent; export/replay approval states.

- [ ] **Step 1: Failing tests.** Assert RunView has no approve/deny buttons and links to filtered approvals; stop disabled with reason when status not running; approval detail shows exact argv/scope/hash/rate/digest; report evidence target sentinel visible and operator sentinel absent; interim report badge; export disabled with pending approval reason; timeline filters map to event kinds; EN/VI.
- [ ] **Step 2: Run failing:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task6 npx playwright test tests/browser/ui-batch2.spec.mjs'`.
- [ ] **Step 3: Rebuild RunView** as master-detail with Overview answering status/goal/blocker/next action; Graph with legend/keyboard/inspector; Activity with SSE reconnect and kind filter; Findings with verification/evidence; Approvals summary-only; Report preview/stale/export. Apply end-user parameter discipline (default view essential controls only; technical parameters/JSON/IDs under closed Advanced; tests default + advanced; keep existing visual tokens until Task 3).
- [ ] **Step 4: Rebuild Approvals** as the single decision surface: pending default, risk/expiry sort, detail drawer, reason validation, step-up confirm, expired and approved+consumed read-only. Delete duplicate decision UI from RunView (link only). Reuse `ApprovalList` as read-only detail/summary where appropriate; no second mutation path.
- [ ] **Step 5: Rebuild Findings/Reports.** Findings: verification vs severity, confidence, evidence panel, chain link, cross-engagement isolation. Reports: one header selector, final/interim, sections, report language, export/replay approvals, evidence proof visible, redacted sharing copy explicit/labeled.
- [ ] **Step 6: Update ledger/tests/screenshots; EN/VI/390/1440/keyboard.**
- [ ] **Step 7: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove generated outputs.
- [ ] **Step 8: Commit:** `feat(web): overhaul runs, approvals, findings and reports`

## Task 7: Page batch 3 — Settings (all tabs incl. cloud/CVE/anonymity/platforms/retention/skills/OSINT/notifications) (Phase A — end-user UX optimization first; visual restyle deferred to Task 3)

**Files:**
- Modify: `web/app/[locale]/settings/layout.tsx` and `settings/{general,rate-limits,tools,cloud,lab,cve-research}/page.tsx`
- Create or modify (Task 1 verifies): `settings/{anonymity,platforms,retention,notifications,agent-skills}/page.tsx`
- Modify: `web/components/GeneralClient.tsx`, `RateLimitsClient.tsx`, `ToolsClient.tsx`, `CloudLabClient.tsx`, `LabClient.tsx`, `CveResearchClient.tsx`, `AnonymityClient.tsx`, `PlatformSettingsClient.tsx`, `NotificationsClient.tsx`, `RetentionClient.tsx`, `AgentSkillsClient.tsx` (actual upstream names verified Task 1)
- Modify: `web/messages/{en,vi}.json`
- Create: `web/tests/browser/ui-settings.spec.mjs`, `web/tests/settings-defaults.test.mjs`

**Interfaces:**
- Settings shell: grouped sub-nav from Task 2; one Save bar per page.
- `serverDisplayValue(value, unit, {unsetKey, zeroMeaningKey})` renders the exact server value or "Not set"; no client fallback numbers.
- Rate-limit form shows global defaults, per-rule overrides, effective L3 values, units and `0` meaning; no `?? 100/200/60/10/2`.
- Tools page: manifest table + separate "Callback (OAST)" section; no execute control.
- Secret fields: write-only `SecretField` for provider keys, cloud credentials, Telegram token/chat id, Tor bridge/control/SOCKS, platform credentials.
- Agent Skills: read-only content/hash/version, no edit.

- [ ] **Step 1: Failing tests.** Mock rate-limit GET with `0`/omitted fields; assert UI shows `0`/"Not set", never `100/200/60/10/2`. Assert OAST is outside the tool manifest table; all settings tabs present; provider/Telegram/Tor secrets never in DOM/network response after save; retention purge requires typed confirmation; platforms only `assigned_sandbox`; notifications test result honest; agent skills read-only. EN/VI.
- [ ] **Step 2: Run failing:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task7 npx playwright test tests/browser/ui-settings.spec.mjs'`.
- [ ] **Step 3: Rebuild General/Rate Limits** with server-truth values, units/help/effective values, dirty/save/reset, secret token guidance, no fake health settings. Across ALL settings tabs apply end-user parameter discipline: default shows only essential controls + plain-language status; technical knobs/routing/budgets/caps/allowlists/retention/raw JSON under closed Advanced with sane defaults; tests default + advanced; keep existing visual tokens until Task 3.
- [ ] **Step 4: Rebuild Tools/Cloud/Lab** with manifest-only tool cards, OAST callback section, account/credential forms, lab profile/service state; destructive revoke/delete confirms. Keep lab capabilities clearly lab-only.
- [ ] **Step 5: Rebuild CVE & OSINT/Platforms/Anonymity** with provider key write-only, source kinds/cache/quota/test, **CVE Curator one-click “Enable recommended CVE research” preset** (enabled=true, empty enabled_sources=all built-in defaults, interval 360m, backfill 30d, max_items 100, budget 200000; advanced disclosure; plain-language “no checkboxes = all built-in default sources”; optional GitHub/NVD keys marked optional), OSINT provider kinds (M8), platform assigned-target only, anonymity honest limits/test/rotate, no invisibility claims.
- [ ] **Step 6: Rebuild Retention/Notifications/Agent Skills** with purge preview/typed confirm, Telegram masked/test/redaction preview, read-only skills/hashes.
- [ ] **Step 7: Update ledger/tests/screenshots; EN/VI/390/1440/keyboard.**
- [ ] **Step 8: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove generated outputs.
- [ ] **Step 9: Commit:** `feat(web): overhaul settings information architecture and forms`

## Task 8: Page batch 4a — Stats, Logs, Providers, CVE Library, Curator (Phase A — end-user UX optimization first; keep CVE simple pilot UX, unify visual harness in Task 3)

**Files:**
- Modify: `web/components/StatsClient.tsx`, `LogsClient.tsx`, `ProvidersClient.tsx`, `CveLibraryClient.tsx`, `CuratorClient.tsx`
- Modify: `web/app/[locale]/{stats,logs,providers,cve-library,curator}/page.tsx`, `web/messages/{en,vi}.json`
- Create: `web/tests/browser/ui-knowledge.spec.mjs`, `web/tests/ui-knowledge.test.mjs`

**Interfaces:**
- Stats: one filter bar, one metric chart with unit, one breakdown table + totals, optional budget panel; estimated values flagged.
- Logs: audit chain tab (verify status, seq/kind/actor/hash, detail), system tab; filters map to query; export JSONL.
- Providers: table + form + test/probe; masked key write-only; role routing only where API supports.
- CVE Library: search/filter, detail (summary/affected/PoC/provenance/license/status), read-only code, no execute.
- Curator: status/controls/runs; settings read-only summary linking to CVE Research (single editor).

- [ ] **Step 1: Failing tests.** Stats has no duplicate overview cards; chart unit labeled; estimated badge. Logs verification failure not shown as "all clear"; export works. Providers never render key; test/probe result shown. CVE detail has no execute button; provenance/license. Curator settings are read-only with link. EN/VI.
- [ ] **Step 2: Run failing:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task8 npx playwright test tests/browser/ui-knowledge.spec.mjs'`.
- [ ] **Step 3: Rebuild pages** per spec §8.6; reuse DataTable/FilterBar/status/evidence. Remove duplicate entity tables/cards; keep all filters that map to APIs; label client-only filtering. Keep CVE Curator/Library simple pilot UX (default toggle/interval/Save/Scan now/status and simple search/filters; raw/advanced fields under closed Advanced) and apply the same end-user parameter discipline to Stats/Logs/Providers; keep existing CVE scoped visual CSS until Task 3 unifies the harness.
- [ ] **Step 4: Update ledger/tests/screenshots; EN/VI/390/1440.**
- [ ] **Step 5: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove generated outputs.
- [ ] **Step 6: Commit:** `feat(web): overhaul stats, logs, providers and CVE knowledge pages`

## Task 9: Page batch 4b — Attack Coverage, Partner, Sessions/Cloud/Research/System, V4/V5 pages (Phase A — end-user UX optimization first; visual restyle deferred to Task 3)

**Files:**
- Modify: `web/components/AttackCoverageClient.tsx`, `PartnerClient.tsx`, `SessionsClient.tsx`, `CloudClient.tsx`, `ResearchClient.tsx`, `SystemClient.tsx` (actual names verified Task 1)
- Modify: `web/app/[locale]/{attack-coverage,partner,sessions,cloud,research,system}/page.tsx`; add/fix V4/V5 route pages exactly as landed by those plans (Task 1 ledger)
- Modify: `web/lib/api.ts`, `types.ts`, `apiPaths.mjs/.d.mts` only for late-milestone paths missing from the client
- Modify: `web/messages/{en,vi}.json`
- Create: `web/tests/browser/ui-late-milestones.spec.mjs`, `web/tests/ui-late-milestones.test.mjs`

**Interfaces:**
- Attack Coverage: tactic/platform matrix, counts, status legend; `mapped` distinct from `executable`/covered; skip/excluded reason visible; Navigator export from API.
- Partner: operations/targets/captures/custody/safekeeping/scorecard/reports; evidence per §4; anonymity claims bounded.
- V4: app/device/REA inventory/analysis/evidence/skips; target evidence readable; no unproven installed/executed claim.
- V5: impact goal/wallet/asset/balance/transaction/signature proof; private keys/seeds readable per §4; dry-run/broadcast approval.

- [ ] **Step 1: Failing tests.** Coverage: `mapped` does not increment covered; skip reason renders; layer export calls real API. Partner: target flag/key/crypto proof sentinel readable in detail/report; operator/Tor/auth secret absent; custody only if API returns; no "invisible" claim. V4/V5: every landed route has a page entry and evidence test; capability skip honest; no execute control without approval.
- [ ] **Step 2: Run failing:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task9 npx playwright test tests/browser/ui-late-milestones.spec.mjs'`.
- [ ] **Step 3: Rebuild Attack Coverage** with a matrix/table + status legend + reason detail; map filters to API; export. Apply end-user parameter discipline across all batch pages: default view essential controls/status only; technical filters/parameters/raw JSON under closed Advanced with defaults; tests default + advanced; keep existing visual tokens until Task 3.
- [ ] **Step 4: Rebuild Partner** with operation status, authorization, captures (EvidencePanel), custody/safekeeping, scorecard, reports; separate restricted secrets.
- [ ] **Step 5: Rebuild Sessions/Cloud/Research/System** with status/actions/confirmations, no fabricated data, honest capability/skip states.
- [ ] **Step 6: Apply the same contract to every V4/V5 route** recorded in Task 1: one primary problem, evidence policy, state matrix, EN/VI, responsive, a11y. Do not edit V4/V5 domain/engine plans.
- [ ] **Step 7: Update ledger/tests/screenshots; EN/VI/390/1440.**
- [ ] **Step 8: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove generated outputs.
- [ ] **Step 9: Commit:** `feat(web): overhaul coverage, partner and late-milestone pages`

## Task 10: Fake-control removal, mock/dead-end cleanup, regression suite

**Files:**
- Modify: pages/components identified in the Task 1 ledger
- Create: `web/tests/ui-regressions.test.mjs`, `web/tests/browser/ui-regressions.spec.mjs`
- Modify: `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md` (removal list)
- Modify: `web/messages/{en,vi}.json` (remove dead keys)

**Interfaces:**
- Removal list row: `ID, page, control, current behavior, requirement source, decision (wire|remove|relocate), replacement path, test, reviewer`.
- Regression test naming: `regression: <page> <bug>`; every P0/P1 finding has at least one Node/browser test.
- Source guards: no `href="#"`; no disabled primary without reason; no hardcoded status arrays; no `?? <numeric default>` in settings forms; no `TODO|FIXME|coming soon|mock data` in production components; no blanket mask helper.

- [ ] **Step 1: Write failing regression tests** for every open P0/P1 ledger row (fake control, misleading default, duplicate status/decision, dead end, evidence masking, raw enum, unlabeled control). Include the candidate list from spec §13.4 after Task 1 confirms/clears each.

```js
// web/tests/ui-regressions.test.mjs
test('settings never invent rate-limit defaults the server did not return', () => {
  const src = readFileSync(new URL('../components/RateLimitsClient.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /\?\?\s*(100|200|60|10|2)\b/);
});
test('no fake href and no blanket evidence mask in production components', () => {
  for (const file of listProductionComponents()) {
    const src = readFileSync(file, 'utf8');
    assert.doesNotMatch(src, /href="#"/);
    assert.doesNotMatch(src, /alwaysMask|redactAll|maskAllSecrets/);
  }
});
```
- [ ] **Step 2: Run failing:** `docker compose run --rm web sh -lc 'node --test --test-name-pattern="regression" tests/*.test.mjs'`.
- [ ] **Step 3: Remove or wire each control.** For each removal: confirm requirement source, replace with truthful state/link, add test, update removal list. Never delete an API/DTO/test. For duplicate status/decision: pick one canonical surface and link the other. For client-invented defaults: render server value/"Not set". For sample/mock copy: remove or replace with real empty-state guidance.
- [ ] **Step 4: Sweep the codebase:** `grep -RIn "TODO\|FIXME\|coming soon\|placeholder data\|mock data\|href=\"#\"" web/components web/app`; every hit is resolved or documented as a non-production test fixture. Verify `dangerouslySetInnerHTML` absent, no dynamic `[id]` route, no raw enum in messages.
- [ ] **Step 5: Run browser regression suite:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task10 npx playwright test tests/browser/ui-regressions.spec.mjs'`; include EN/VI and 390/1440; update screenshots/ledger.
- [ ] **Step 6: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove generated outputs.
- [ ] **Step 7: Commit:** `fix(web): remove fake controls, dead ends and misleading defaults`

## Task 11: EN/VI copy, terminology, accessibility polish

**Files:**
- Modify: `web/messages/en.json`, `web/messages/vi.json`, `web/lib/status.mjs`, page components for label usage; `web/package.json` only if `@axe-core/playwright` is installed at a pinned version (record it)
- Create: `web/tests/i18n-content.test.mjs`, `web/tests/browser/ui-a11y.spec.mjs`
- Create: `docs/guides/ui-glossary.md` (or a glossary section in `ui-operations.md`)

**Interfaces:**
- `statusLabel`/`errorPresentation`/page copy use keys only; no raw enum/API string.
- i18n content test: key parity, placeholder parity, no empty strings, no untranslated enum values, glossary terms present, no concatenated fragments, VI diacritics non-empty.
- a11y spec: axe critical/serious = 0 on every audited route; keyboard primary flows; focus return; contrast; reduced motion; 200% zoom.

- [ ] **Step 1: Failing tests.** Assert status/enum labels exist in both locales for all DTO values; glossary terms used (Campaign/Chiến dịch, Evidence/Bằng chứng, etc.); no `unknown` leakage; axe baseline fails on existing issues when `@axe-core/playwright` is importable, otherwise the spec logs a truthful SKIP and runs the scripted keyboard/contrast/accessible-name baseline.

```js
// web/tests/i18n-content.test.mjs
test('every status value has EN and VI copy, never a raw enum', () => {
  for (const [domain, values] of Object.entries(STATUS_VALUES)) {
    for (const value of values) {
      const en = statusLabel(domain, value, enT);
      const vi = statusLabel(domain, value, viT);
      assert.ok(en.label && vi.label);
      assert.notEqual(en.label, value);
      assert.notEqual(vi.label, value);
    }
  }
});
```
- [ ] **Step 2: Run failing:** `docker compose run --rm web sh -lc 'node --test --test-name-pattern="i18n|glossary" tests/*.test.mjs'`.
- [ ] **Step 3: Rewrite copy** page by page: one-sentence purpose, plain-language labels, help text, errors, empty states, confirmations. Keep VI independent and natural; do not translate word-for-word. Ensure longer VI strings fit 390px.
- [ ] **Step 4: Fix a11y** findings: heading order, labels, focus, contrast, target size, table semantics, live regions, reduced motion, graph keyboard. If axe cannot be installed offline, record the exact failure and run the scripted keyboard/contrast checks; do not claim axe passed.
- [ ] **Step 5: Re-run axe/keyboard/contrast:** `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-task11 npx playwright test tests/browser/ui-a11y.spec.mjs'`; record results and any SKIP reason.
- [ ] **Step 6: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove generated outputs.
- [ ] **Step 7: Commit:** `feat(web): polish EN/VI copy, terminology and accessibility`

## Task 12: Playwright EN/VI before/after screenshots and acceptance evidence

**Files:**
- Create/modify: `web/tests/browser/ui-overhaul.spec.mjs` (final visual/flow suite), `web/tests/browser/evidence-access.spec.mjs` (final evidence matrix)
- Create: `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/*.png` (curated before/after)
- Modify: `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md`

**Interfaces:**
- Final screenshot matrix: every route (or every route group with a representative page plus all evidence surfaces), 1440×900 and 390×844, EN/VI, dark/light; baseline before from Task 1, Phase A end-user UX optimized state, and Phase B full Tactical Telemetry redesigned state (prove whole-app redesign, not CVE-only).
- Flow checks: dashboard → approval; campaign → confirm; run → stop confirm; report → evidence reveal/copy/download/export; settings save/rollback; vault credential vs loot; partner proof; V4/V5 proof; default end-user views keep technical params under closed Advanced while Advanced restores full controls.

- [ ] **Step 1: Add/extend final Playwright suite** with the matrix and flows; assert no console errors, no horizontal page scroll, no target evidence in localStorage, operator sentinel absent.
- [ ] **Step 2: Run before/after capture:**
  `docker compose run --rm -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" web sh -lc 'npm run build && PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-after npx playwright test tests/browser/ui-overhaul.spec.mjs tests/browser/evidence-access.spec.mjs'`
- [ ] **Step 3: Curate screenshots.** Copy max 24 before/after pairs into `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/`; optimize PNGs; name `<page>-<locale>-<viewport>-<theme>-<before|after>.png`; record SHA-256 in the audit report.
- [ ] **Step 4: Update the audit report** with the final screenshot index, flow results, evidence matrix and truthful skips.
- [ ] **Step 5: Build/test/cleanup:** run the Standard Web, Go and Build restore/cleanup commands; remove `web/out`/`.next`/tsbuildinfo; ensure only curated assets are staged.
- [ ] **Step 6: Commit:** `test(web): add EN/VI screenshots and browser acceptance evidence`

## Task 13: Final audit report, acceptance, runbook, full Docker gates

**Files:**
- Modify: `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-audit.md` (final)
- Create: `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-overhaul-acceptance.md`
- Create: `docs/guides/ui-operations.md`
- Modify: `docs/guides/reporting-stats-logs.md`
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` §14 status only (final milestone completion)
- Modify: `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/progress.md` (untracked ledger)

**Interfaces:**
- Final audit report sections: HEAD/commands, route/control totals, per-page verdicts, removal list with requirement references, evidence capture verification, EN/VI/a11y/responsive results, screenshot index/hashes, remaining P2/P3, truthful skips.
- Acceptance report: each criterion from spec §16 with PASS/FAIL/SKIP + command/output excerpt + commit.
- `ui-operations.md`: navigation, evidence reveal/copy/download, redacted sharing copy, report proof, token/theme/locale, troubleshooting error codes.

- [ ] **Step 1: Re-run the inventory gate** and diff against Task 1: every route/nav/settings tab/message namespace/control has a verdict; no `UNVERIFIED`; totals match. If a late route appeared, audit it before accepting. Also verify: (a) every page default view is end-user simple (essential controls only, technical parameters/JSON/keys under closed Advanced; tests cover default + advanced); (b) every page uses the global Tactical Telemetry harness tokens/primitives with no old blue-slate rounded page and no per-screen CVE-only harness override left behind.
- [ ] **Step 2: Run the full Docker gates:**
  `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`
  `docker compose run --rm web sh -lc 'npm test && npm run build'`
  `docker compose run --rm gotool sh -c 'git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts && rm -f web/tsconfig.tsbuildinfo'`
  Browser: `docker compose run --rm web sh -lc 'npx playwright test tests/browser/'` (or the exact Task 1-recorded runner); axe/keyboard suite included.
- [ ] **Step 3: Verify evidence acceptance** against a live stack where possible: target proof readable in detail/report, operator secret absent, lab seed masked, access audit events present. Record command/output or truthful skip.
- [ ] **Step 4: Write the final audit/acceptance reports and runbook.** No claim without command/test/screenshot; label any mock-only visual evidence.
- [ ] **Step 5: Independent final review.** Reviewer checks spec §16 criteria, diff scope (no API/test deletion), evidence policy, EN/VI/a11y, screenshots, git state (no `.superpowers` staged), and Docker gate outputs. Fix until APPROVED.
- [ ] **Step 6: Commit docs:** `docs(ui): publish clean UI audit, acceptance and operator runbook`
- [ ] **Step 7: Verify clean state:** `git status --short`, `git diff --check`, `git log --oneline -14`; no push/cherry-pick.

## Plan Self-Review Notes

1. **Spec coverage:** §4 evidence capture → Task 4 + evidence wiring in Tasks 5/6/9/12; §5.1.1 execution order + end-user parameter discipline → Phase A Tasks 2/5–10 then Phase B Task 3; §5 design direction → Task 2/3 (full app redesign in Task 3 only); §6 IA → Task 2; §7 inventory → Task 1; §8 page contracts → Tasks 5–9; §9 states/forms → Task 3/7; §10 tables/graph → Task 3/5/6; §11 a11y → Task 11/12; §12 EN/VI → Task 11; §13 audit → Task 1/10/13; §14 tests → every task; §15 rollout → header/Global Constraints; §16 acceptance → Task 13. Execution order is Phase A (end-user UX optimization across all pages first) then Phase B (complete app-wide Tactical Telemetry redesign via design-taste + industrial-brutalist skills), not CVE-only.
2. **Task count:** 13 tasks, within the 10–14 requirement; each has a single commit and a reviewable boundary.
3. **File ownership:** `web/components/ui/index.ts` is edited in Task 3 (Phase B) then only imported; `sidebar/layout` IA is set in Task 2 (Phase A, existing styling) and restyled in Task 3 (Phase B); `messages` are namespaced per page to reduce conflicts; `web/lib/api.ts`/`types.ts` edited in Task 4 (artifact access) then Task 9 (late paths); `status.mjs`/`evidence.mjs`/`uxAdvanced.mjs` have single owners. CVE `cveHarness.module.css` is folded into the global system in Task 3 and removed.
4. **Evidence policy:** no blanket masking survives Task 10's source guard; target evidence detail/report is exposed by default; operator secrets never render; lab seeds masked; access audit is server-side and fail-closed. Tests use distinct sentinels and assert absence in DOM/network/console/localStorage, not just presence.
5. **No feature deletion:** Task 10 removal list requires a requirement reference and replacement path; APIs/tests are never deleted; duplicate surfaces link to one canonical editor/decision path.
6. **Late milestones:** Task 1 verifies actual V3/V4/V5/M8/M9/M10/M11 routes and names; Tasks 5/7/9 adapt at the boundary; no upstream plan/domain/engine edits.
7. **Truthfulness:** mock fixtures are labeled; live claims require command output; axe/browser install failures are recorded as skips with fallback checks; screenshots are both before and after, EN/VI, dark/light, 1440/390.
8. **Static export:** no dynamic `[id]`, query-param selection, no build-time API calls, no raw HTML; build cleanup commands are repeated per task.
9. **Remaining risk:** V4/V5 route names are not yet in a landed spec at planning HEAD; Task 1 is the hard gate that prevents a silent gap. If V4/V5 land with an evidence source that is not an artifact/run, Task 4's `secret_class` contract must be extended in that milestone's plan, not faked in the UI.
10. **No unfinished sections in this plan:** each task has concrete files, interfaces, failing tests, implementation specifics, Docker commands, and a commit message; the only execution-time variable is the Task 1 reconciliation record, which is an explicit gate rather than an undefined decision.
