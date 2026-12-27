# UI operations runbook

This runbook covers day-to-day operation of the Pwnix web console after the Tactical Telemetry redesign: navigation, evidence handling, reports, operator preferences, error recovery and known limitations.

## Navigation

- **Simple vs Advanced** (`Topbar`): Simple is the default end-user view (core pages + plain labels); Advanced restores every navigation entry, settings section and technical control. Use the toggle in the top bar; the choice is stored in the browser.
- **Primary navigation** has seven groups with at most five items: Overview, Campaigns, Operations, Evidence, Target, Knowledge and Settings. Settings opens a single grouped shell:
  - **Connection**: General, Rate limits, Notifications
  - **Capabilities**: Tools, Cloud, Lab, CVE Research, Platforms, Skills, Crypto
  - **Security**: Anonymity, Retention
- On small screens the directory opens from the menu button (or `Ctrl/Cmd+K`) as a searchable accordion; the mobile settings select mirrors the grouped tabs.
- `?engagement_id=`, `?run_id=` / `?id=` and `?cve_id=` style query parameters preserve context when moving between pages. Deep links never carry secret values or approval hashes.

## Evidence handling

- **Target evidence** is readable on authorized detail/report surfaces and explicitly revealable from list views: click *Reveal* to fetch `GET /api/v1/artifacts/{id}/content?purpose=reveal`, then *Copy* (`POST /api/v1/artifacts/{id}/access` with `action=copy`, audited server-side before the clipboard write) or *Download* (`GET /api/v1/artifacts/{id}/content?purpose=download`). Reveal and download are audited by the content GET before bytes are served; the access POST is copy-only and returns no bytes. Conceal returns the value to masked state; raw bytes are not stored in browser storage or logs. V5 crypto raw evidence uses its separate `/api/v1/evidence/{id}/raw?purpose=ui_reveal` endpoint.
- **Operator secrets** (provider keys, cloud credentials, Telegram bot token, Tor control/bridges, platform credentials, API tokens) are write-only: enter them once in a form field, server returns only masked state, and the UI never renders the plaintext again. Operator-class evidence rows are restricted and fail closed.
- **Lab seeds** are masked and cannot be revealed/copied/downloaded; promoted lab seeds remain marked.
- **Classifications** come from the artifact API `secret_class` and are shown with explicit badges; classification failure is fail-closed to operator-restricted rendering. `GET /api/v1/artifacts/{id}/content` audits `purpose=reveal` or `purpose=download` and serves bytes only for authorized target evidence; `POST /api/v1/artifacts/{id}/access` is copy-only (`action=copy`) and returns 204 with no artifact bytes.
- **Exceptions/skips** are honest: empty lists say no items were returned; cached/snapshot missing states name the reason; capability skips show the server reason and never claim executable coverage.

## Reports and exports

- Run report headers show **Final** vs **Interim** derived from run status (completed/stopped/failed are final; other states are interim). Report language is independent of UI language (EN/VI selector).
- Report profile panel sections: Summary, Findings, Evidence, Graph, Export. Export actions require operator approval (`report_export`) and are disabled while a pending approval exists; stale badges indicate an outdated report.
- Exports include authorized target proof; a redacted sharing copy is an explicit option, never the default. Verify ZIPs and proof hashes before sharing.
- PoC packages are read-only/untrusted text previews; replay is a separate approval-gated action (`poc_replay`) and never runs from the preview page.

## Settings, tokens, theme and locale

- **Sign-in token** lives only in the browser session; use Sign out to clear it. Never paste secrets into run goals, evidence notes, search queries or URLs.
- **Theme**: dark canonical Tactical Telemetry or light Swiss Industrial Print; theme choice is local to the browser and applies before first paint. Reduced-motion users disable CRT effects automatically.
- **Locale**: EN/VI switch updates the route prefix and persists the locale cookie; report language remains an independent selector. Dates/numbers use locale formatting; empty/unknown enum values render localized `Unknown`, never raw snake_case values.
- **Rate limits / Cloud / CVE Research**: forms display exact server values or *Not set*; zero meanings are spelled out (for example `0 = unlimited`), and saving L3 defaults previews effective engagement caps. Use *Reset changes* to discard unsaved edits.
- **Retention**: preview dry run first; real cleanup requires typing `PURGE` in the confirmation modal.

## Error recovery

API errors map to consistent actions via `web/lib/errors.mjs`:

| Status | Meaning | Action |
|---|---|---|
| 400 | Invalid request | Fix highlighted fields; no retry. |
| 401 | Sign-in required | Refresh/re-enter operator token. |
| 403 | Not allowed | Operator surface or scope forbids the action. |
| 404 | Not found | Item removed/outside current view; go back to list. |
| 409 | Conflict / step-up required | Refresh, review approval/step-up state, then retry; never bypass. |
| 429 | Rate limited | Wait and retry; check configured limits. |
| 5xx | Server error | Retry; if persistent, check `rtd` logs/health. |
| network / 0 | Connection failed | Check server/network and retry. |

Common UI failures: missing/expired token → `ApiUnavailable`/403 panel; approval hash mismatch/consumed → re-open approval detail; log verification failure shows red `Log was changed or is broken` with error detail (never all-clear); empty report list means no generated reports for the selected engagement.

## Known limitations

- Tor routing changes the network origin seen by the target; it does not hide browser/tool fingerprints, target logs or operator mistakes and does not guarantee invisibility.
- Capability/coverage skips are intentionally honest; `mapped` never counts as covered or executable.
- Axe automated scan is skipped when `@axe-core/playwright` is not installed offline; scripted keyboard/label/contrast/reduced-motion checks run instead.
- Advanced mode restores technical parameters/raw JSON; default simple view keeps them under closed Advanced disclosures.
