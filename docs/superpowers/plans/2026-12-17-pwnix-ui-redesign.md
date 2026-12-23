# Pwnix UI Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Redesign the entire web UI to a professional, responsive, accessible, dark/light, EN/VI design system covering all existing functionality and navigation required by the delivery addendum §4, with browser/container verification.

**Architecture:** Keep Next.js 15 static export + next-intl. Add Tailwind CSS v4 + CSS-variable design tokens and a small shadcn-style primitive library under `web/components/ui/`; replace inline-styled monoliths with composed pages under `web/app/[locale]/`, shared typed API client/SSE hook, safe markdown renderer, app shell (sidebar/topbar/mobile drawer/theme/locale/token). Add a minimal `GET /api/v1/logs/events` API for the Logs page. CVE Library/Curator/CVE Research pages are added by M2b/M4 plans (nav entries appear when those routes land).

**Tech Stack:** Next.js 15 App Router static export, React 19, next-intl 4, Tailwind CSS v4 (`tailwindcss` + `@tailwindcss/postcss`), Node 24 container (`docker compose run --rm web ...`).

**Spec:** Base spec §9 + `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md` §4.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- 100% Docker: all commands via `docker compose run --rm web npm test` / `npm run build` / `npm install ...` and `docker compose run --rm gotool go test ./...`; never host `node`/`npm`/`go`.
- EN/VI key parity (`web/tests/i18n.test.mjs` must pass); persisted token + locale + theme; no raw HTML from untrusted content (`dangerouslySetInnerHTML` forbidden); artifacts/report rendered safely; no raw secrets returned/rendered (providers key masked only).
- Keep static export (`output: 'export'`) working; after `next build` restore harness-modified `web/tsconfig.json`/`web/next-env.d.ts` if rewritten (`git checkout -- web/tsconfig.json web/next-env.d.ts`).
- Existing API contracts unchanged unless task explicitly adds `/api/v1/logs/events`; all API errors shown via typed `ApiError`; loading/empty/error states everywhere; keyboard/ARIA/contrast; responsive mobile/desktop.
- Commit per task; no push; never stage `.commandcode/taste/taste.md` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `web/app/globals.css`, `web/postcss.config.mjs`, `web/tailwind.config.*` (v4 CSS-first) | Design tokens (light/dark), base styles, animations |
| `web/components/ui/*` | Button, Card, Badge, Input, Select, Textarea, Tabs, Modal/Drawer, ConfirmDialog, Toast, Skeleton, EmptyState, ErrorState, StatCard, Table, ProgressBar |
| `web/components/AppShell.tsx`, `Sidebar.tsx`, `Topbar.tsx`, `ThemeToggle.tsx`, `TokenGate.tsx` | Responsive shell, navigation, locale/theme/token |
| `web/lib/api.ts`, `types.ts`, `sse.ts`, `token.ts`, `theme.ts`, `format.ts` | Typed API client, endpoints, SSE reconnect, persisted prefs, safe formatting |
| `web/components/SafeMarkdown.tsx` | Safe markdown renderer (no raw HTML) |
| `web/app/[locale]/page.tsx`, `dashboard` component | Dashboard |
| `web/app/[locale]/engagements/page.tsx`, `engagements/[id]/page.tsx` | Engagements list + detail tabs (scope/policy/supervisor/runs) |
| `web/app/[locale]/runs/page.tsx`, `runs/[id]/page.tsx` | Runs list + RunView |
| `web/app/[locale]/providers/page.tsx` | Providers |
| `web/app/[locale]/approvals/page.tsx` | Approvals inbox |
| `web/app/[locale]/reports/page.tsx` | Reports list/viewer |
| `web/app/[locale]/stats/page.tsx` | Token usage stats |
| `web/app/[locale]/logs/page.tsx` | Audit/event timeline |
| `web/app/[locale]/settings/page.tsx` (+ `layout.tsx`, `tools/page.tsx`, `rate-limits/page.tsx`, `general/page.tsx`) | Settings tabs |
| `internal/api/logs.go`, `internal/api/logs_test.go` | `GET /api/v1/logs/events` + verify chain status |
| `web/tests/i18n.test.mjs`, `web/tests/api.test.mjs`, `web/tests/safe-markdown.test.mjs` | Parity + helper tests |

---

### Task 1: Design system foundation (Tailwind v4, tokens, UI primitives, safe markdown)

**Files:** `web/package.json`, `web/postcss.config.mjs`, `web/app/globals.css`, `web/lib/theme.ts`, `web/lib/format.ts`, `web/components/SafeMarkdown.tsx`, `web/components/ui/*.tsx`, `web/tests/safe-markdown.test.mjs`, delete/replace inline styles progressively.

**Interfaces:**
- Design tokens CSS vars `--bg`, `--surface`, `--surface-2`, `--border`, `--text`, `--muted`, `--primary`, `--success`, `--warning`, `--danger`, `--radius`; `[data-theme=light|dark]` on `<html>`; Tailwind v4 `@import "tailwindcss";` + `@theme inline` mapping tokens.
- UI primitives accept `className`, forward refs where needed, use semantic HTML/ARIA: `Button({variant:'primary'|'secondary'|'ghost'|'danger', size:'sm'|'md', loading?})`, `Card`, `CardHeader/Title/Content`, `Badge({tone})`, `Input`, `Select`, `Textarea`, `Tabs`, `Modal`, `ConfirmDialog`, `ToastProvider/useToast`, `Skeleton`, `EmptyState`, `ErrorState`, `StatCard`, `Table`.
- `web/lib/theme.ts`: `getStoredTheme`, `setTheme('light'|'dark'|'system')`, `applyTheme`, default dark; persist localStorage key `rt_theme`, inline pre-hydration script in layout to avoid flash.
- `SafeMarkdown.tsx`: renders markdown to React nodes without raw HTML: supports headings `#..######`, fenced ``` code blocks, inline backticks, bullet/numbered lists, paragraphs, bold/italic, links only http(s) with `rel="noopener noreferrer" target="_blank"`; unknown/HTML tags rendered as text; never `dangerouslySetInnerHTML`.

- [ ] Add Tailwind devDeps in web container (`docker compose run --rm web npm install -D tailwindcss @tailwindcss/postcss postcss`), create config/globals, add `data-theme` script to layout, implement primitives + tests (`safe-markdown.test.mjs` asserts `<script>`/`<img onerror>`/`javascript:` are rendered as plain text/no dangerous elements, headings/lists/links render, code escapes).
- [ ] Verify: `docker compose run --rm web npm test` (i18n + new tests), `docker compose run --rm web npm run build`; restore harness-touched tsconfig/next-env.
- [ ] Commit: `feat(web): add design system foundation and safe markdown renderer`

### Task 2: App shell, navigation, theme/locale/token controls

**Files:** `web/components/AppShell.tsx`, `Sidebar.tsx`, `Topbar.tsx`, `ThemeToggle.tsx`, `TokenGate.tsx`, `web/app/[locale]/layout.tsx`, `web/components/AppNav.tsx` (replace/remove).

**Interfaces:**
- Shell layout: fixed sidebar desktop (`lg:`), mobile slide-over drawer with overlay/Escape close/focus trap-ish; main content max width; skip-to-content link; topbar with page title/breadcrumb, locale switch (preserves query/path), theme toggle, token button/modal; onboarding banner when token missing.
- Nav groups: Overview (Dashboard), Operations (Engagements, Runs, Approvals), Resources (Reports, Stats, Logs), Settings (Providers, Settings), with active state via `usePathname` (locale-safe) and accessible `aria-current="page"`; links use next/link (`@/i18n/navigation` Link) for locale routing. Nav includes all current pages; CVE Library/Curator entries deferred to M4 plan.
- Token store `web/lib/token.ts`: unchanged API but safe storage; `TokenGate/TokenModal` lets operator paste/save/clear token with feedback; never logs token.

- [ ] Rewrite layout/shell/components; remove inline dark-only body style; test build; manual HTTP check after build.
- [ ] Commit: `feat(web): add responsive app shell with navigation, theme, locale and token controls`

### Task 3: Typed API client, SSE reconnect, shared helpers

**Files:** `web/lib/api.ts`, `web/lib/types.ts`, `web/lib/sse.ts`, `web/lib/format.ts`, `web/tests/api.test.mjs`.

**Interfaces:**
- API functions in `web/lib/api.ts` for all existing endpoints: providers CRUD + test; engagements CRUD + activate/archive; scope rules; policy; supervisor threads/messages/events; runs create/list/get/pause/resume/stop; nodes/edges/graph/snapshots/case-items/report/events; approvals list/decide; rate limits settings CRUD + rules CRUD; tools list; artifacts get/content; stats usage; health; logs events (after Task 9 API). Each typed to `types.ts`; `apiFetch` keeps Bearer/cookie behavior, handles 204, `ApiError` with code/message, abort support via `RequestInit.signal`.
- SSE `subscribeSSE(url, handlers)` reconnect with exponential backoff + `Last-Event-ID`/`after_seq` cursor (fix Task 6 deferred minor): accepts `onEvent(data, id)`, `onOpen`, `onError`, `onReconnect`; stops on abort; event list parser robust to CRLF.
- `types.ts`: add missing types (Provider, ProviderProfile, Tool, RateLimitRule/Settings, UsageStats, Node, Edge, GraphSnapshot, CaseItem, ReportResponse, SupervisorMessage/Thread, Health, LogEvent) matching API response shapes; avoid `any` (use `unknown` + narrowing helpers).
- `format.ts`: date/time UTC/local display, token numbers, severity/status tone helpers, truncate; no unsafe HTML.

- [ ] Add `api.test.mjs` testing path builders/encodeURIComponent and SSE parser/reconnect cursor helper in Node; run `npm test`; build.
- [ ] Commit: `feat(web): complete typed API client and SSE reconnect support`

### Task 4: Dashboard page

**Files:** `web/app/[locale]/page.tsx`, `web/components/DashboardClient.tsx`, messages en/vi.

**Interfaces:** fetch health, engagements, runs per active engagement (or list endpoints), pending approvals, stats usage; summary StatCards (active engagements, running runs, pending approvals, total tokens recent); recent runs table with status badges + links; empty/loading/error states with retry; quick actions (new engagement, view approvals).

- [ ] Implement Dashboard; add i18n keys EN/VI both; run parity test/build.
- [ ] Commit: `feat(web): add dashboard overview page`

### Task 5: Engagements list + detail page (scope/policy/supervisor/runs)

**Files:** `web/components/EngagementsClient.tsx` (split/refactor), `web/app/[locale]/engagements/page.tsx`, `web/app/[locale]/engagements/[id]/page.tsx`, `web/components/EngagementDetail.tsx`, `web/components/ScopePolicyPanel.tsx`, `web/components/SupervisorChat.tsx` (restyle, keep behavior), messages.

**Interfaces:**
- List page: table/cards with status, client, authorization window, actions activate/archive/delete (ConfirmDialog), create/edit modal with validation; link to detail.
- Detail page tabs: Overview (metadata, authorization, quick status/usage), Scope & Policy (add/delete scope rules; validation `type`/value/ports; edit policy approval_mode/passive sources/allowed tools/budget/auto web/cve watch, save feedback), Supervisor (SupervisorChat redesigned with safe message rendering, structured cards plan/approval/run/report links, SSE reconnect, send/disable/optimistic state), Runs (list runs for engagement + start run with goal + model routing optional).
- Remove old monolithic duplicated UI; keep API behavior identical.

- [ ] Implement; run build/test.
- [ ] Commit: `feat(web): redesign engagements list and detail with scope/policy/supervisor/runs`

### Task 6: Runs list + RunView redesign (graph, nodes, timeline, cases, approvals, report)

**Files:** `web/components/RunsClient.tsx` restyle, `web/app/[locale]/runs/page.tsx`, `web/app/[locale]/runs/[id]/page.tsx` (ensure route exists), `web/components/RunView.tsx`, `GraphView.tsx`, `ApprovalList.tsx`, messages.

**Interfaces:**
- Runs list: filter by engagement/status, status badges, origin, timestamps, error preview, link.
- RunView: header with status, goal, pause/resume/stop (confirm for stop), origin, budget; live refresh; graph visualization improved (SVG/HTML nodes with status/type colors, edges dependency, legend, click node inspector drawer showing input/output JSON sanitized, attempts, timestamps; responsive horizontal scroll); timeline events with SSE reconnect/Last-Event-ID + filters; case items grouped by kind with trust/status badges (safe text); approvals inline using redesigned ApprovalList; report section with SafeMarkdown preview + graph snapshot download/link + token usage panel if available; loading/empty/error states.

- [ ] Implement; run build/test.
- [ ] Commit: `feat(web): redesign run view with graph inspector, timeline, cases and report`

### Task 7: Providers page redesign

**Files:** `web/components/ProvidersClient.tsx`, `web/app/[locale]/providers/page.tsx`, messages.

**Interfaces:** profile cards/table with protocol badge, base URL, default model, status, masked key, extra header names; create/edit modal with fields name/protocol/base_url/api_key/default_model/models/auth style/headers (api_key optional on edit, never displayed raw); delete ConfirmDialog; Test connection action showing spinner/result usage or error toast; empty/loading/error states; accessible labels.

- [ ] Implement; build/test.
- [ ] Commit: `feat(web): redesign providers management page`

### Task 8: Approvals inbox, Reports and Stats pages

**Files:** `web/components/ApprovalsClient.tsx` + `ApprovalList` restyle, `web/app/[locale]/approvals/page.tsx`, `web/app/[locale]/reports/page.tsx`, `web/components/ReportsClient.tsx`, `web/app/[locale]/stats/page.tsx`, `web/components/StatsClient.tsx`, messages.

**Interfaces:**
- Approvals: tabs pending/approved/denied/expired; detail drawer with description, risk, proposed action JSON `<pre>` safe, invocation hash truncate, requested/expires timestamps + live countdown; approve/deny with optional reason + confirm; refresh polling/SSE.
- Reports: choose engagement/run, fetch report (`GET /runs/{id}/report`) and snapshots; SafeMarkdown render; download markdown (client Blob) and snapshot JSON links; empty/error states.
- Stats: `/api/v1/stats/usage` table + simple SVG bar chart by agent_role/model with filter inputs (model/role/since/until) and totals.

- [ ] Implement; build/test.
- [ ] Commit: `feat(web): redesign approvals inbox with reports and stats pages`

### Task 9: Settings (General, Rate Limits, Tools), Logs API + page

**Files:** `web/app/[locale]/settings/layout.tsx`, `settings/page.tsx`, `settings/general/page.tsx`, `settings/rate-limits/page.tsx`, `settings/tools/page.tsx`, `web/components/RateLimitsClient.tsx` restyle, `web/components/ToolsClient.tsx`, `web/components/LogsClient.tsx`, `web/app/[locale]/logs/page.tsx`, `internal/api/logs.go`, `internal/api/logs_test.go`, `internal/api/server.go`, messages.

**Interfaces:**
- Backend: `GET /api/v1/logs/events?run_id=&after_seq=&limit=` returns `{data:[domain.Event], verify: {ok: bool}}` using store.ListEvents + VerifyEventChain (limit default 100 max 500), auth protected; tests 401/200/filter/limit/invalid query/verify.
- Settings layout tabs General (health status, API base, token set/clear guidance, links), Rate Limits (redesign existing settings + rules CRUD UI with delete confirm), Tools (fetch `/api/v1/tools`, cards showing name, description, risk badge, allowed roles, image/limits); Logs page: event timeline/table with filters (run id, seq), hash snippets, verify status badge, refresh/export JSON client-side (safe).

- [ ] Implement backend + tests + UI; run Go tests for api, web test/build.
- [ ] Commit: `feat(web): add settings pages, tools catalog and logs viewer with events API`

### Task 10: EN/VI messages, accessibility/responsive polish, browser verification

**Files:** `web/messages/en.json`, `web/messages/vi.json`, components touched, `web/tests/i18n.test.mjs` extended if needed, maybe `web/next.config.ts`.

**Interfaces:**
- Consolidate/complete all translations EN/VI for every rendered key; no raw status enum keys displayed untranslated (map statuses to messages); parity test passes.
- Accessibility: labels on inputs, aria-live for toasts, focus rings, dialog focus/escape/overlay close, buttons have accessible names, color contrast in both themes; responsive check at 360px/768px/1280px.
- Browser verification: build rtd image (`docker compose build rtd`), start stack (with lab overrides if needed), use Playwright/browser tool to login token, navigate Dashboard/Engagements/Runs/Providers/Approvals/Reports/Stats/Logs/Settings, toggle dark/light + EN/VI, open run detail, verify console has no errors and key pages render; capture screenshots (store under `.superpowers/` or report) and note results in task report. Also HTTP assertions fallback (`curl` HTML 200 for routes, API health).
- Verify `docker compose run --rm web npm test` + `npm run build` (restore tsconfig/next-env if modified) + `docker compose run --rm gotool go test ./... -count=1` green; commit final message `feat(web): polish i18n, accessibility and verify redesigned UI`.

## Completion Criteria

- All navigation routes listed in addendum §4 implemented except CVE pages explicitly deferred to M2b/M4 plans.
- Dark/light persisted, EN/VI parity green, token persisted, safe rendering (no raw HTML), typed API client, SSE reconnect, loading/empty/error states on all pages.
- Container static export build passes; Go tests green; Playwright/browser verification evidence captured.
