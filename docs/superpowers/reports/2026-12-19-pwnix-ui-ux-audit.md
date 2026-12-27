# Pwnix UI/UX Overhaul — baseline audit (Task 1)

> Execution baseline: `main` @ `b404ae0` + Task 1 working tree (2026-12-27).
> Spec: `docs/superpowers/specs/2026-12-19-pwnix-ui-ux-clean-clear-overhaul-design.md`.
> Plan: `docs/superpowers/plans/2026-12-19-pwnix-ui-ux-overhaul.md`.
> Status: **baseline draft** (updated after every later task; final audit is Task 13).

## 1. Reconciliation with execution HEAD (Task 1 gate)

- 40 route pages exist under `web/app/[locale]/**/page.tsx`, including
  late-milestone pages `autonomous-apt`, `crypto`, `impact`, `implants`,
  `settings/crypto`, `settings/skills`. The plan's `settings/agent-skills`
  requirement is reconciled to the actual route **`/settings/skills`**
  (`settings/agent-skills` does not exist at HEAD).
- Sidebar currently has 4 nav groups (`groupOverview`, `groupOperations`,
  `groupResources`, `groupSettings`) and 25 hrefs, including duplicate
  Lab/Cloud entries under Settings; Task 2 replaces this with the 7-group IA.
- Settings layout currently has 12 ungrouped tabs (including General,
  Rate limits, Anonymity, CVE research, Tools, Platforms, Cloud, Lab, Skills,
  Crypto, Notifications, Retention); Task 2 groups them into
  Connection / Capabilities / Security.
- Shared status helper (`web/lib/status.mjs`), advanced-disclosure helper
  (`web/lib/uxAdvanced.mjs`), evidence policy (`web/lib/evidence.mjs`) and
  error presentation (`web/lib/errors.mjs`) do **not** exist yet; Tasks 2–4
  create them.
- Backend artifact access model (`internal/evidence/classify.go`,
  `POST /api/v1/artifacts/{id}/access`, `purpose` content query) does not
  exist yet; Task 4 adds it.
- Local provider for full live LLM acceptance was unavailable in this
  environment; live UI contract checks below are endpoint-level against the
  real stack + existing DB, not an LLM run.

## 2. Inventory totals (generated)

Command:

```bash
docker compose run --rm web node scripts/ui-inventory.mjs \
  --out .superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul
```

Result:

- routes: **40**
- interactive controls scanned: **1548**
- unknown controls: **0**
- nav hrefs: **25**; settings tabs: **12**
- top-level message namespaces: **52**; unaudited: **0**; missing in `vi`: **0**
- verdicts:
  - `BACKED=1398`
  - `BACKED-READONLY=110`
  - `MISSING-STATE=40` (disabled controls lacking title/aria-describedby reason)
  - `MISLEADING=0`, `FAKE=0`, `DEAD-END=0`, `DUPLICATE=0`,
    `EVIDENCE-MASKED=0`, `PLANNED-NOT-LANDED=0`, `UNVERIFIED=0`
- Unit gate: `docker compose run --rm web node --test tests/ui-inventory.test.mjs`
  → 3 pass / 0 fail (route coverage, negative assertions, determinism).
- Generated ledger: `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/inventory.{json,md}`
  (untracked; reproducible from the script).

## 3. Per-page baseline table (summary)

Full per-route control/API/namespace rows are in the generated
`inventory.md`/`inventory.json`. High-level route groups audited:

| Area | Routes | Baseline notes |
|---|---|---|
| Overview | `/` | 14 controls, dashboard namespace; Task 5 verifies action-queue rewrite |
| Campaigns / Runs | `/campaigns`, `/campaigns/new`, `/runs`, `/playbooks`, `/sessions`, `/cloud`, `/autonomous-apt`, `/implants` | list/detail/query-param flows; Task 2 nav IA + Task 6/9 UX |
| Engagements / Scope | `/engagements`, `/policy`, `/topology`, `/vault`, `/impact` | Task 5 auth-first list/detail and evidence separation |
| Evidence & Approvals | `/approvals`, `/findings`, `/reports`, `/crypto` | Task 4 evidence access model + Task 6 proof/report flows |
| Knowledge | `/cve-library`, `/curator`, `/research`, `/attack-coverage`, `/partner` | CVE simple UX pilot already landed; Task 8/9 preserve |
| Settings | `/settings`, `/settings/{general,rate-limits,tools,cloud,lab,cve-research,anonymity,platforms,retention,notifications,skills,crypto}` | 12 ungrouped tabs; Task 2/7 grouping + Advanced disclosures |
| Operations | `/stats`, `/logs`, `/providers`, `/system` | Task 8 decision-focused stats/logs/providers |

## 4. Baseline screenshots (EN/VI × dark/light × 1440/390)

Command (Pin playwright browser image, static export server pattern):

```bash
docker compose --profile e2e run --rm --no-deps \
  -v "$PWD/.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul:/evidence" \
  -v "$PWD/web/tests/browser/ui-baseline.spec.mjs:/src/web/tests/browser/ui-baseline.spec.mjs:ro" \
  -v "$PWD/web/scripts/ui-inventory.mjs:/src/web/scripts/ui-inventory.mjs:ro" \
  -e PWNIX_UI_SCREENSHOT_DIR=/evidence/screens-before \
  web-e2e npx playwright test tests/browser/ui-baseline.spec.mjs --reporter=list
```

- Result: **1 passed (3.5m)**; **320 screenshots**, **0 skipped** (40 routes ×
  2 locales × 2 themes × 2 viewports). Evidence untracked at
  `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-before/` with
  `baseline-manifest.json` (route/locale/theme/viewport/bytes per shot).
- The `web` node image lacks a Playwright browser binary; the pinned
  `web-e2e` image was used as the browser runner. Recorded for Task 12.

## 5. Live contract checks (real stack, existing data)

Started `dind` + `rtd` with the acceptance override
(`-f compose.yaml -f docker/owasp-acceptance.compose.yaml up -d --wait dind rtd`)
and queried the authenticated API using the 0600 token (token not printed):

| Endpoint | Status | Shape keys |
|---|---|---|
| `/api/v1/health` | 200 | `status` |
| `/api/v1/readyz` | 200 | `status` |
| `/api/v1/version` | 200 | `version,commit,date` |
| `/api/v1/settings/rate-limits` | 200 | defaults object |
| `/api/v1/settings/retention` | 200 | retention settings object |
| `/api/v1/settings/anonymity` | 200 | anonymity settings object |
| `/api/v1/settings/notifications` | 200 | `data` |
| `/api/v1/settings/cve-research` | 200 | settings object |
| `/api/v1/settings/cloud` | 200 | settings object |
| `/api/v1/settings/lab` | 200 | descriptors/runner availability |
| `/api/v1/settings/capabilities` | 200 | `data` |
| `/api/v1/settings/tool-profiles` | 200 | `data` |
| `/api/v1/settings/crypto` | 200 | crypto caps/defaults |
| `/api/v1/settings/rea` | 200 | capabilities/pins |
| `/api/v1/tools` | 200 | `data` |
| `/api/v1/reports` | 200 | `data,total,limit,offset` |
| `/api/v1/attack-coverage/techniques` | 200 | `data` |
| `/api/v1/attack-coverage/reports?run_id=missing` | 200 | `data` |

Stack containers were stopped/removed after the check; lab containers were not
started.

## 6. Baseline candidate issues for Tasks 2–10

- 40 disabled controls have no explicit reason (`MISSING-STATE`) — audit in
  page batches; replace with truthful state or documented reason.
- Navigation has 4 groups and duplicate Lab/Cloud entries; settings tabs are
  ungrouped (Task 2).
- No shared status/error/advanced/evidence helpers (Tasks 2–4).
- ATEC evidence access endpoint/classification absent (Task 4).
- Full visual system still uses legacy tokens/primitives (Task 3, Phase B gate
  after Phase A).
- Mock/dead-end controls and raw JSON/technical params default visibility will
  be re-audited in Tasks 5–10 and recorded here.

## 7. Commands / test evidence

- Inventory test: `docker compose run --rm web node --test tests/ui-inventory.test.mjs`
  → 3 pass.
- Web unit + build: run in Task 1 verification log (see final gate command).
- Baseline browser: `web-e2e` spec above → 1 passed, 320 shots, 0 skipped.
- Live contract: 18 endpoints -> all HTTP 200 with bounded JSON shapes.

## 8. Task 2 progress (navigation IA, settings grouping, shared helpers)

- `web/components/Sidebar.tsx`: `NAV_GROUPS` is now exactly 7 groups
  (`overview`, `campaigns`, `operations`, `evidence`, `target`, `knowledge`,
  `settings`), max 5 items each, 28 hrefs (no duplicates), Settings only
  `/settings/general` with `matchPrefix: '/settings'`; directory modal renders
  collapsible groups (`data-nav-group`) with active-group expansion, active
  `aria-current`, search across all pages, mobile drawer via existing Modal.
- `web/app/[locale]/settings/layout.tsx`: grouped settings sub-nav
  (Connection: general/rate-limits/notifications; Capabilities: tools/cloud/lab/
  cve-research/platforms/skills/crypto; Security: anonymity/retention) with
  desktop grouped links and mobile `<select>` navigation; `settings/skills` is
  the reconciled `agent-skills` route.
- `web/lib/status.mjs` / `.d.mts`: canonical `statusLabel(domain, value, t)`,
  `statusValues`, `sortByStatus`, `contrastRatio`; all DTO enum values for
  campaign/engagement/run/approval/coverage/evidence/severity defined; unknown
  values return Unknown/neutral/order 999 with `auditWarning` and never render
  the raw enum. `Common.status` labels added to EN and VI.
- `web/lib/uxAdvanced.mjs` / `.d.mts`: closed-default progressive disclosure
  contract (`ADVANCED_DISCLOSURE`, `advancedInitialOpen`,
  `advancedDisclosureAudit`, `advancedVisibility`, `PAGE_BATCHES`).
- Navigation/settings labels added to `Nav`/`Settings` in EN/VI.
- Unit tests: `tests/nav-status.test.mjs` (5 tests), `tests/ux-simplification.test.mjs`
  (4 tests), plus inventory/ui-mode suites → 22 pass.
- Browser `tests/browser/ui-shell.spec.mjs` via pinned `web-e2e`: **3 passed
  (4.9s)** covering 7-group directory + active expansion + aria-current,
  keyboard Escape focus return, EN/VI settings grouped desktop/mobile select,
  no horizontal overflow at 390/1440; screenshots untracked under
  `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task2/`.
- Web unit/build gate after Task 2: `docker compose run --rm web sh -lc 'npm test && npm run build'`
  → **RC=0** (418 tests: 415 pass, 0 fail, 3 skipped; static export build
  succeeds). Existing m7-lab/i18n-crypto source assertions updated for the
  single Settings entry / no duplicate Sidebar Lab+Cloud links.

## 9. Task 4 progress (Authorized Target Evidence Capture access model)

Backend:
- `internal/evidence/classify.go` (+ `classify_test.go`): `SecretClass`
  aliases/constants, `ClassifyArtifact`, `ClassifyProvenance` (explicit
  `secret_class=` tag precedence → operator provenance (`provider:`,
  `settings:`, `notify:`, `tor:`, `vault:operator`) → lab seed provenance
  (`lab_seed:`, `lab-seed:`, `labseed:`) → target provenance (`poc:`,
  `collection:`, `partner:flag:`, `partner:asset:`, `research:evidence:`,
  `finding:evidence:`, `report:evidence:`) → remaining/run-less artifacts are
  target evidence), `ValidAccessAction`, `ValidAccessSurface`.
- `internal/api/artifacts.go`: artifact responses gain additive
  `secret_class` and derived `engagement_id`; `POST /api/v1/artifacts/{id}/access`
  (`action=copy` only, strict JSON, 2 KiB cap, operator auth) appends
  `artifact_accessed` event (ids/hash/class/surface, never value) and returns
  204; `GET /api/v1/artifacts/{id}/content?purpose=reveal|download` audits the
  matching action before bytes, returns 503 on audit failure and 403 for
  explicit operator/lab-seed classes; target/run-less artifacts still serve.
- Go tests: `TestArtifactSecretClass`, `TestValidAccessActionAndSurface`,
  `TestArtifactAccessAudit` (401/400/404/copy/reveal/download/no-value/hash-chain),
  `TestArtifactContentOperatorDenied` (operator/lab 403 + target/runless serve),
  `TestArtifactAccessAuditUnavailable` (503 no bytes) and existing artifact
  tests updated only for additive response keys. `go test ./internal/evidence
  ./internal/api -count=1` → PASS after registering the new route in the U6 security
  matrix and operator-only raw-evidence surface matrix (see `/tmp/ui_task4_go2.log`).

Frontend:
- `web/lib/evidence.mjs` / `.d.mts`: `displayPolicy` matrix (target list
  masked+reveal; detail/report exposed+copy+download; operator never
  renderable; lab seed masked/no reveal/copy/download; unknown fails closed),
  `maskEvidence` (12 bullets + length, no value prefix), `accessEventPayload`,
  `contentPath`, `accessPath`, surface/hash helpers.
- `web/components/EvidenceValue.tsx`: list masked → Reveal (server-audited
  `purpose=reveal`) → inline value + Copy (POST audit before clipboard) +
  Download (`purpose=download`) + Conceal; detail/report exposed by default;
  operator restricted text; lab-seed masked explanation; metadata/provenance/
  hash/size/encoding/no-custody/unclassified states; no storage/URL/console/raw
  HTML.
- `EvidencePanel.tsx` keeps existing crypto evidence panel and adds exported
  `ArtifactEvidencePanel`; `api.ts`, `types.ts`, `apiPaths.mjs/.d.mts` add
  artifact content purpose/access/class fields; EN/VI `Evidence` messages and
  Vault `evidenceNotLinked` added.
- Minimum page wiring: Vault loot uses `EvidenceValue` (unlinked loot shows
  explicit not-linked state; credentials remain write-only `secret_masked`);
  Findings evidence table renders target evidence; Reports snapshot proof uses
  report surface. No blanket masking helper remains outside `evidence.mjs`.
- JS tests: `tests/evidence.test.mjs` (3), `evidence-no-blanket-mask.test.mjs`
  (3) → 6 pass; full web suite 424 tests: 421 pass / 0 fail / 3 skipped; build
  succeeds (`/tmp/ui_task4_web.log`).
- Browser `tests/browser/evidence-access.spec.mjs` via `web-e2e`: **1 passed
  (3.7s)** for EN/VI 1440/390: list masked, reveal exact target value, copy
  exact value after `POST /access` audit, download requests
  `purpose=download`, operator/lab-seed sentinels absent from DOM/storage,
  provenance/hash visible; screenshots untracked under
  `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task4/`.

## 10. Task 5 progress (Phase A batch 1 — Dashboard, Engagements, Campaigns, Topology, Vault)

- **Dashboard** (`DashboardClient.tsx`): removed stray degraded health banner
  from before the queue; section order is ActionQueue
  (`dashboard-queue-heading`) → active campaigns/running runs
  (`dashboard-running-heading`, `data-section="active-campaigns"`) → degraded
  health banner; no metric-card wall or duplicate quick actions. Pending
  approvals and failed/blocked runs link to exact filtered destinations.
- **Campaigns** (`CampaignChat.tsx`): five section tabs
  (`concierge|coverage|labs|triggers|plans`) with `role=tablist`, active
  `aria-selected`, and section focus/scroll; confirm cards expose canonical
  `proposalHash`, `targetSnapshotHash`, visible `scopeDelta` and consequences
  copy (`data-testid campaign-brief-confirm / campaign-plan-confirm /
  campaign-scope-confirm`); new campaign page remains chat-first with no
  `contract_ref`/`authorized_by`; labs/triggers/skills/evidence remain reachable
  in default view. Existing campaign-concierge E2E passes unchanged after
  making skills/evidence metadata visible.
- **Engagements** (`EngagementsClient.tsx`, `EngagementDetail.tsx`):
  list keeps authorization window/status and now links directly to the
  campaign concierge; detail tabs include required
  `overview|scope-policy|supervisor|runs|evidence` (plus existing
  platforms/campaign tabs); legacy authorization fields remain under the
  closed Advanced `<details>` with help text.
- **Topology** (`TopologyClient.tsx`): added keyboard-accessible graph
  (`topology-graph`) with focusable nodes (`tabIndex=0`), arrow-key node
  movement, Enter/Space opens the inspector, and a `Fit` button; no drag-only
  interaction.
- **Vault** (`VaultClient.tsx`, new `components/ui/SecretField.tsx`):
  credentials use write-only `SecretField` (no value prop, keeps server-masked
  `secret_masked` + `****` fallback); loot uses `EvidenceValue` target-evidence
  reveal/download; unlinked loot shows explicit "not linked" state.
- EN/VI copy added for campaign tabs/hashes/consequences, engagement evidence
  tab, topology graph/inspector/Fit, SecretField states, Vault not-linked.
- Tests: `web/tests/ui-batch1.test.mjs` (5 source contract checks);
  `web/tests/browser/ui-batch1.spec.mjs` via `web-e2e`: **1 passed (5.8s)**
  covering dashboard queue ordering, 5 campaign tabs + confirm hashes +
  one-button confirm, new campaign no legacy fields, Vault masked credential
  + revealed target flag, topology ArrowRight/Enter inspector + Fit, 390
  no-overflow; screenshots untracked under
  `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task5/`.
- Existing `e2e/campaign-concierge.spec.ts` re-run: **2 passed (2.1s)**;
  full web unit suite 429 tests (429 pass / 0 fail / 0 skipped) and static
  build RC=0.

## 11. Task 6 progress (Phase A batch 2 — Runs/RunView, Approvals, Findings, Reports/PoC)

- **RunView** (`RunView.tsx`): six section tabs (`overview|graph|activity|findings|approvals|report`) with `role=tablist`, `aria-selected`, section focus/scroll; Approvals tab now renders a read-only summary (`ApprovalList readOnly`) plus link to `/approvals?engagement_id=…` — no approve/deny mutations in RunView; header pause/resume/stop controls expose disabled precondition titles and stop still uses the consequence confirm dialog.
- **Approvals** (`ApprovalList.tsx`, `ApprovalsClient.tsx`): `ApprovalList` gained `readOnly` mode (no reason input/approve/deny buttons); Approvals page remains the single decision surface with risk/expiry sorting, reason input, confirm dialog, and detail showing argv, scope rules/matched ids, network mode, image digest, effective L3 caps/rate, approval/invocation hash, proposal JSON (closed raw details) and expiry/consumed state. Added `Approvals.readOnlyDecisionHint` EN/VI.
- **Findings** (`FindingsClient.tsx`): verified verification-policy badge, severity, confidence, evidence count/panel with `EvidenceValue` target-proof exposure, engagement filter isolation; source contract test covers evidence/chain/run context.
- **Reports/PoC** (`ReportsClient.tsx`, `ReportProfilePanel.tsx`, `POCPackagePanel.tsx`): run report header shows Final/Interim badge (`report-status-badge`) derived from terminal run status with localized hints; profile panel shows `summary|findings|evidence|graph|export` section strip, disables export buttons while an export approval is pending (with format reason title), keeps stale badge and explicit redacted-sharing-copy note; POC package/replay approval state test retained.
- EN/VI copy added for RunView tabs/disabled reasons/approvals summary link, report final/interim badges/hints, report sections, redacted sharing note, approval read-only hint.
- Tests: `web/tests/ui-batch2.test.mjs` 4 pass; full web suite 433 tests (433 pass / 0 fail / 0 skipped); static build RC=0. Browser `tests/browser/ui-batch2.spec.mjs` via `web-e2e`: **1 passed (4.3s)** — RunView 6 tabs, approvals link and zero approve/deny buttons, disabled stop reason, approvals detail argv/hash/digest/scope/expiry + confirm dialog, Findings target flag proof revealed without operator sentinel, Reports Final badge/sections, 390px no-overflow. Screenshots untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task6/`.

## 12. Task 7 progress (Phase A batch 3 — Settings: general, rate limits, tools, cloud/lab, CVE, platforms, anonymity, retention, notifications, skills)

- **Settings shell** (`settings/layout.tsx`): kept the Task 2 three-group sub-nav (`connection|capabilities|security`) and all 12 tabs (`general`, `rate-limits`, `anonymity`, `cve-research`, `tools`, `platforms`, `cloud`, `lab`, `skills` for the reconciled agent-skills route, `crypto`, `notifications`, `retention`); added `data-settings-tab` hooks and mobile 12-option select.
- **Server truth** (`lib/settingsDisplay.mjs/.d.mts`, `RateLimitsClient.tsx`): added `serverDisplayValue(value, unit, {unsetKey, zeroMeaningKey})` and `serverInputValue`; removed all client fallback defaults (`5/2/1/100/200/60/10/2`), render exact server values or “Not set”, `0` meaning for unlimited fields, units, a server-values summary, dirty/unsaved state, save/reset controls, and an engagement effective-L3 preview via `getEffectiveL3Rate`. Updated the legacy `m6-l3` test to assert no fallback defaults instead of requiring them.
- **General/Tools** (`GeneralClient.tsx`, `ToolsClient.tsx`): added read-only token/secrets guidance and removed any implied simulated settings; separated the read-only tool manifest (`tool-manifest`, no execute control) from the independent Callback (OAST) section (`callback-oast-section`).
- **Secrets** (`SecretField.tsx`, `CloudLabClient.tsx`, `NotificationsClient.tsx`, `CveResearchClient.tsx`, `AnonymityClient.tsx`): `SecretField` remains write-only with no plaintext value prop (added optional `hideLabel` for masked-only rows); used for Cloud credential masked rows, Telegram masked token/card and edit form state, CVE provider key state, and Tor bridge/control secret state; inputs stay `type="password"`/write-only and clear after save. Notifications adds a sanitized `[REDACTED]` preview and honest per-chat test results. CVE marks API keys optional.
- **CVE preset** (`CveResearchClient.tsx`): added one-click “Enable recommended CVE research” preset saving `enabled=true`, `enabled_sources=[]` (all built-in defaults), interval `360`, backfill `30`, max items `100`, budget `200000`, while keeping advanced disclosure and the existing unchecked-sources hint.
- **Platforms/Anonymity/Retention** (`M10AssignedTargetsPanel.tsx`, `AnonymityClient.tsx`, `RetentionClient.tsx`): M10 target mode is a disabled single-option `assigned_sandbox` control and sends `target_mode: 'assigned_sandbox'`; Anonymity adds honest Tor-limits copy, explicit bridge/control write-only presentation, ports/timeouts behind closed Advanced, real Tor test, and partner circuit rotation via `rotatePartnerAnonymity`; Retention requires typed `PURGE` in a confirmation modal showing a policy summary and preview guidance before the real cleanup POST.
- **Agent Skills** (`CampaignSkillsViewer.tsx` → `CampaignSkillsPanel.tsx`): verified read-only content/hash/version with expand/collapse only, no edit/import/delete surface or raw fetch.
- **Copy**: EN/VI parity for all new keys (RateLimits server values/units/effective preview, Tools manifest/OAST, CVE preset/optional key, SettingsGeneral token guidance, Retention typed confirm, Notifications redaction preview, M10 mode label, Anonymity honest limits/secrets/rotation).
- **Tests**: new `web/tests/settings-defaults.test.mjs` (8 tests) and `web/tests/browser/ui-settings.spec.mjs` (9 browser tests). Full web unit suite **442 tests, 442 pass, 0 fail, 0 skipped**; static build **RC=0**. Browser `ui-settings.spec.mjs` via `web-e2e`: **9 passed (8.7s)** covering 12 tabs EN/VI + 390px, rate-limit server truth/NaN-free summary/effective preview, OAST separation, typed retention confirm, assigned_sandbox-only platforms, read-only skills, Telegram token/redaction/honest test, Tor write-only/honest limits/test/rotate, CVE provider write-only + preset payload. Regression `ui-batch2.spec.mjs` + `e2e/notifications.spec.ts`: **3 passed (9.9s)**. Screenshots untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task7/`.
- Generated build outputs restored/removed (`web/tsconfig.json`, `web/next-env.d.ts`, `web/out`, `web/.next`, `web/tsconfig.tsbuildinfo`, `web/test-results`).

## 13. Task 8 progress (Phase A batch 4a — Stats, Logs, Providers, CVE Library, Curator)

- **Stats** (`StatsClient.tsx`): removed the duplicate overview stat-card wall and duplicate role breakdown table; kept one filter bar, one totals band, one unit-labelled chart (`stats-chart-unit`, `Total tokens`) and one breakdown table with a totals row (`stats-totals-row`), explicit estimated flag (`stats-estimated-badge`) and estimated hint. Removed the duplicate `getStatsOverview` fetch. Updated the legacy `m5-ui` test to assert the consolidated single-table contract instead of requiring the removed duplicate cards.
- **Logs** (`LogsClient.tsx`): audit/system tabs kept; chain verification badge has `logs-verify-status` and a failed verification renders a red `role="alert"` detail (`logs-verify-failed`) with the error, never an all-clear state; unknown verify remains `null` in export; audit JSONL export and page-scope hint unchanged; system tab filters/load/export kept.
- **Providers** (`ProvidersClient.tsx`): rebuilt the list as a real table (`providers-table`, per-row testid) with protocol/base URL/models/masked key/auth/status/updated/actions; masked key uses write-only `SecretField` and inputs remain `type="password"` (masked value only, never raw); probe/test result panels render under the table with capability report, warnings and honest usage/estimated labels; no unsupported role-routing editor (note points to campaign policy where the API supports it). Updated stale probe e2e/unit labels to the current EN/VI messages.
- **CVE Library** (`CveLibraryClient.tsx`): detail root tagged `cve-detail`; retained simple search/filter pilot UX, summary/affected/exploitation/PoC/writeup/references/detection/remediation sections, provenance and source/PoC license display, read-only sanitized PoC `<pre><code>` with `Not executed` state and no execute control.
- **Curator** (`CuratorClient.tsx`): settings summary card is now always visible (not advanced-only), tagged `curator-settings-readonly` with `Read-only summary` badge and a `curator-settings-link` to the single editor at `/settings/cve-research`; controls/status/runs/pending remain intact.
- **Copy**: EN/VI parity for new Stats (`chartUnit`, `estimatedFlag`, `estimatedHint`, `totalsRowLabel`), Providers (`listTitle`, `roleRoutingNote`, `actions`, `status`) and Curator (`readOnlySummary`) keys.
- **Tests**: new `web/tests/ui-knowledge.test.mjs` (6 tests) and `web/tests/browser/ui-knowledge.spec.mjs` (5 browser tests). Full web unit suite **448 tests, 448 pass, 0 fail, 0 skipped**; static build **RC=0**. Browser `ui-knowledge.spec.mjs` via `web-e2e`: **5 passed (4.9s)** — consolidated stats/filter/chart/totals/estimated, logs failed-chain alert + JSONL export + system tab, providers table masked key + probe/test results, CVE provenance/license/read-only code no execute, Curator read-only settings + link; EN/VI and 390/1440 checks. Regression `e2e/providers-probe.spec.ts`: **2 passed (0.99s)** after aligning stale labels. Screenshots untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task8/`.
- Generated build outputs restored/removed.

## 14. Task 9 progress (Phase A batch 4b — Attack Coverage, Partner and late-milestone routes)

- **Attack Coverage** (`AttackCoverageClient.tsx`, `lib/api.ts`): rebuilt around a status legend (`coverage-status-legend`) that explicitly separates `mapped` from `executable`/covered (“never increment executable or covered counts”), normalized technique payloads (accepting raw uppercase Go keys), tactic-filtered technique table with mechanism/reason columns, platform matrix table with sources/skips/techniques and visible skip/exclusion reasons (`coverage-skip-reasons`), and real authenticated Navigator downloads via new `downloadAttackCoveragePlatformNavigator` / `downloadAttackCoverageReportNavigator` helpers plus report listing and download buttons. Client-side filters are labelled as browser-only.
- **Partner** (`PartnerClient.tsx`, `lib/apiPaths`): added `EvidencePanel` for engagement evidence/captures (target evidence reveal stays explicit, operator evidence restricted), collections/custody card showing custody only when the API returns it (`custodyNotReturned` otherwise), captured target flags/keys with raw target proof visible, partner reports table, bounded Tor honesty copy (`anonymityLimits`), and write-only `SecretField` presentation for Tor control/bridges with password input. No invisibility claim; operator/Tor auth secrets in API extras are never rendered.
- **Late-milestone routes**: verified all landed routes have localized page entries and component contracts (`attack-coverage`, `partner`, `sessions`, `cloud`, `research`, `system`, `crypto`, `impact`, `autonomous-apt`, `implants`, `playbooks`, `policy`) with static EN/VI pages served in the browser check; V4/V5 crypto/impact proof pages retain approval-bound execution and readable target evidence contracts.
- **Tests**: new `web/tests/ui-late-milestones.test.mjs` (4 tests) and `web/tests/browser/ui-late-milestones.spec.mjs` (3 browser tests). Full web unit suite **452 tests, 449 pass, 0 fail, 3 skipped**; static build **RC=0**. Browser `ui-late-milestones.spec.mjs` via `web-e2e`: **3 passed (2.9s)** — coverage mapped legend + skip reason + Navigator/report export API requests EN/VI, Partner target flag/proof reveal + custody only when returned + operator/Tor secrets absent, all late routes HTTP 200 EN/VI. Screenshots untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task9/`.
- Generated build outputs restored/removed.

## 15. Task 10 progress (fake-control removal, dead-end cleanup, regression suite)

### Removal / wiring list

| ID | Page | Control | Current behavior (before) | Requirement source | Decision | Replacement path | Test | Reviewer |
|---|---|---|---|---|---|---|---|---|
| R-01 | `/runs` RunView | Approve / deny buttons in Approvals tab | Duplicate approval decision surface alongside `/approvals` | Task 6 / spec §8 | relocate | `ApprovalList readOnly` summary + `/approvals?engagement_id=…` link | `ui-batch2`, `regression: duplicate decisions/status surfaces link to one canonical surface` | operator |
| R-02 | `/settings/rate-limits` | Default/L3 number inputs | Client fallback values `100/200/60/10/2` when server omitted fields | Task 7 / Task 10 | wire | `serverDisplayValue` / `serverInputValue`, exact server value or “Not set”, zero meaning, effective L3 preview | `settings-defaults`, `ui-settings`, `regression: settings never invent numeric defaults` | operator |
| R-03 | `/settings/cloud`, `/settings/cve-research` | Cloud TTL/rate and curator/intel settings forms | Numeric `??` fallbacks for omitted server settings | Task 7 / Task 10 | wire | `serverInputValue` in `settingsToForm` / `curatorSettingsToForm` | `ui-regressions`, `settings-enduser` | operator |
| R-04 | `/stats` | Duplicate overview StatCard wall + role breakdown table | Same totals/roles repeated in separate cards/tables | Task 8 / Task 10 | remove | Single filter bar, totals band, unit-labelled chart, breakdown table with totals row + estimated flag; dead `Stats.overview*` / `roleBreakdown*` message keys removed | `ui-knowledge`, `ui-regressions` | operator |
| R-05 | `/settings/retention` | “Run cleanup now” | Immediate real purge POST with no typed confirmation | Task 7 / Task 10 | wire | Confirmation modal with policy summary, preview guidance, typed `PURGE` gate | `ui-settings`, `ui-regressions` | operator |
| R-06 | `/settings/tools` | Callback (OAST) section | OAST form sat adjacent to tool cards without a separate section boundary | Task 7 | relocate | Independent `callback-oast-section` outside read-only `tool-manifest`, no execute control | `ui-settings` | operator |
| R-07 | `/partner` | Evidence/captures/custody/anonymity | Raw tables; no evidence panel or bounded Tor copy; secret inputs plain text | Task 9 | wire | `EvidencePanel`, collections/custody only when API returns, target flags raw proof, reports table, `SecretField` write-only Tor fields, honest limits | `ui-late-milestones`, `partner.test` | operator |
| R-08 | `/attack-coverage` | Navigator export links | Raw auth-less `<a>` links to export endpoints | Task 9 | wire | Authenticated `downloadAttackCoveragePlatformNavigator` / `downloadAttackCoverageReportNavigator` helpers via API client | `ui-late-milestones`, `attack-coverage.test` | operator |

### Sweep and regression evidence

- Sweep over `web/components` and `web/app`: **0** hits for `TODO|FIXME|coming soon|placeholder data|mock data|href="#"`; **0** `dangerouslySetInnerHTML`; only dynamic route segment is `[locale]` (static export preserved); no blanket mask helpers (`alwaysMask|redactAll|maskAllSecrets`).
- Dead/key cleanup: removed obsolete `Stats.overview*` and `Stats.roleBreakdown*` keys from both EN/VI; message catalogs remain in full key parity.
- Tests: new `web/tests/ui-regressions.test.mjs` (7 `regression:` tests) and `web/tests/browser/ui-regressions.spec.mjs` (3 browser tests). Full web unit suite **459 tests, 456 pass, 0 fail, 3 skipped**; static build **RC=0**. Browser `ui-regressions.spec.mjs` via `web-e2e`: **3 passed (3.4s)** — settings no fake defaults/dead links/placeholder copy at 1440/390, RunView read-only approvals link + disabled stop reason, VI 390 retention typed confirmation + no overflow. Screenshots untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task10/`.
- Generated build outputs restored/removed.

## 16. Task 11 progress (EN/VI copy, terminology, glossary, accessibility)

- **Glossary** (`docs/guides/ui-glossary.md`): created shared EN/VI glossary for Campaign/Chiến dịch, Engagement/Dự án, Run/Lượt chạy, Approval/Phê duyệt, Finding/Phát hiện, Evidence/Bằng chứng, Lab seed, Operator secret, Scope, Target, Coverage, Report, Settings, Retention, Curator, Vault; includes copy rules (status keys only, no invisibility claims, no invented defaults, independent VI with diacritics, consequence-naming confirmations, scoped evidence language).
- **i18n content guard** (`web/tests/i18n-content.test.mjs`): full EN/VI key parity and placeholder parity, no empty strings or unbalanced braces, VI diacritics checks, every status/severity/coverage/evidence enum has EN/VI copy via `statusLabel` and never returns a raw enum, unknown status returns translated Unknown + audit warning, glossary terms match navigation vocabulary.
- **Accessibility where it mattered**: corrected Attack Coverage card headings from skipped `h3` to `h2` under the page `h1` (nested section headings remain `h3`) after the scripted heading-order check flagged `1->3`.
- **Browser a11y** (`web/tests/browser/ui-a11y.spec.mjs`): truthful axe SKIP logged because `@axe-core/playwright` is not installed in the offline pinned image (no PASS claimed); scripted baseline across 19 EN/VI core routes checks single visible `h1`, no skipped heading levels, accessible names on buttons/links/tabs, labelled inputs/selects/textareas, image `alt`, no positive tabindex, no console/page errors, keyboard first Tab lands on an interactive control, body contrast ratio >= 4.5; reduced-motion + 1440/720 (200% zoom proxy)/390 layouts stay within 1px horizontal overflow. Result via `web-e2e`: **2 passed, 1 skipped (axe truthful skip)**.
- **Tests**: full web unit suite **463 tests, 463 pass, 0 fail, 0 skipped**; static build **RC=0**; screenshot untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task11/vi-390-a11y.png`; build outputs restored/removed.

## 17. Task 3 progress (Phase B — full app-wide Tactical Telemetry redesign)

- **Tokens / global harness** (`app/globals.css`): replaced the old blue-slate palette with Tactical Telemetry dark canonical tokens (`--bg #0A0A0A`, `--surface #121212`, `--surface-2 #1A1A1A`, `--border #2A2A2A`, `--text #EAEAEA`, `--muted #9A9A9A`, hazard accent `--primary #FF4040` adjusted to pass AA on tinted surfaces, terminal green `#4AF626` semantic readout, `--radius: 0px`); separate Swiss Industrial Print light tokens (`#F4F4F0` paper, `#111111` ink, hazard `#C41010`). Removed all CSS gradients, soft shadows and rounded corners; dropped legacy shadow/rounded Tailwind classes across 90 production components. Added static CRT scanline overlay via SVG data URI with light/reduced-motion/prefers-contrast off switches, mono telemetry type scale, uppercase macro headings, and folded the old CVE harness into global `.pwnix-*` classes.
- **Primitives**: added `PageHeader`, `SectionHeader`, `DataTable` (caption, aria-busy, loading/error/empty, mobile contract, real `data-sort-key` metadata), `FilterBar` (client-only badge, result count, clear), `Pagination`, `FormField` (help/unit/error id linkage), `InlineHelp`, `StatusBadge` (uses `status.mjs`, always text), `JsonViewer` (escaped `<pre><code>` + copy), exported all plus existing `SecretField` from the UI barrel. `Card` is border-only; `Modal`/`ConfirmDialog`/`Tabs`/`Input`/`EmptyState`/`ErrorState` sharpened; `ConfirmDialog` now supports consequences, reason, typed word, hash and risk while preserving focus trap/Escape/return-focus. Wired `InlineHelp` into Settings General as the page fixture.
- **Errors** (`lib/errors.mjs/.d.mts`): added `errorPresentation(error, t)` and `classificationForStatus` mapping 400/401/403/404/409/429/5xx/network to title/body keys, retryable flag and action (`none|token|conflict|retry`) with EN/VI `Common.errors.*` copy.
- **CVE harness fold**: deleted `components/cveHarness.module.css`; added `lib/cveHarness.ts` class map and migrated the four CVE components to global harness classes; updated legacy CVE a11y/simple tests to the folded module and new token palette.
- **Tests**: new `contrast.test.mjs` (AA/3:1 token pairs dark+light, no gradients/soft shadows/old radius) and `ui-primitives.test.mjs` (error mapping, primitive contracts, source guard no old rounded/shadow/harness overrides). Full web unit suite **474 tests, 471 pass, 0 fail, 3 skipped**; named primitive/contrast run **93 pass**. Static build **RC=0**. Browser `tests/browser/ui-primitives.spec.mjs` via `web-e2e`: **3 passed (5.7s)** — dark/light computed tokens, square borders, mono uppercase headings, no shadows; modal focus trap + Escape return + form error linkage; table caption, reduced-motion CRT off, all 40 routes inherit dark harness and contain no old rounded/shadow classes, plus representative smoke screenshots EN/VI 1440/390. Regression browser set (`ui-settings`, `ui-knowledge`, `ui-regressions`, `ui-a11y`, notifications): **21 passed, 1 skipped (axe truthful skip)**.
- Screenshots untracked under `.superpowers/sdd/2026-12-19-pwnix-ui-ux-overhaul/screens-task3/`; generated build outputs restored/removed.

## 18. Task 12 progress (final EN/VI acceptance matrix, flows, curated screenshots)

- **Final browser suite** (`web/tests/browser/ui-overhaul.spec.mjs`): added EN/VI dark/light 1440×900 + 390×844 screenshot matrix for 6 representative route groups (dashboard, approvals, vault, reports, settings-general, cve-library) with no console errors and no horizontal overflow; flow checks: dashboard action queue → canonical `/approvals?engagement_id=…` surface, running run Stop → confirmation dialog with cancel issuing no stop POST, settings save persists server value and Reset rolls back unsaved edits, Vault credentials stay write-only (`input[type=password]`, masked `****`) with target proof explicit and operator secret absent from DOM/localStorage.
- **Evidence matrix** (`tests/browser/evidence-access.spec.mjs`): re-run alongside the final suite; 1 passed (3.3s) — list masks target flag/operator/lab seed; target reveal/copy/download audited; operator and lab seed never revealed; sentinel absent from DOM/localStorage; EN/VI 1440/390 screenshots captured.
- **Fixed missing copy found by the matrix**: added `Evidence.evidenceTarget` EN/VI (authorized proof badge used by `EvidenceValue`; previously missing-key console errors). Full web unit suite after fix: **474 tests, 474 pass, 0 fail, 0 skipped**; static build **RC=0**.
- **Final suite result**: `ui-overhaul.spec.mjs` + `evidence-access.spec.mjs` via `web-e2e` → **6 passed (16.3s)**. Screenshot matrix is mock-fixture UI evidence (not live-provider evidence) and is labelled as such; live OWASP acceptance remains separately truthfully blocked.
- **Curated before/after assets**: `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/` holds **18 before/after pairs (36 PNGs, 2,465,255 bytes)** selected from Task 1 baseline (`screens-before`) and Task 12 after (`screens-after`): 12 dark 1440 pairs across EN/VI for all six route groups, 4 light 1440 pairs, and 2 dark 390 pairs. Full file manifest/SHA-256: `manifest.json`.

| File | Bytes | SHA-256 |
|---|---:|---|
| `root-en-1440-dark-before.png` | 59690 | `95c5db58779679ce8b0699a448f314831843cdbdbea3eaad774d9bca86e4f8c3` |
| `root-en-1440-dark-after.png` | 61407 | `b3aa4743a7f679d3f9ba672b6e6d4af8ed63ec194c6cb372ef6172c8535080da` |
| `root-vi-1440-dark-before.png` | 64738 | `dbdeda54705d29738eb4a801556e52f3b528019fad90447f17a97c01be197a75` |
| `root-vi-1440-dark-after.png` | 69731 | `5deee81884d69459505a7b03f877267343cfb06dbb0185e4f6677d29336626cd` |
| `approvals-en-1440-dark-before.png` | 54008 | `7f42fd749244be3461c3570ed6fde0fbf80d6a4bebda2eb6871be463775f8d65` |
| `approvals-en-1440-dark-after.png` | 49142 | `52210302800790f45f55c40041fd4876a700090be6a9e7606ff38c2cf3d804bd` |
| `approvals-vi-1440-dark-before.png` | 58393 | `b443a863cfba3b00cc4f6174a767e8bc8afe0d6aea91f4b68bdf6f58a5bd8db0` |
| `approvals-vi-1440-dark-after.png` | 53488 | `e0871c239d0dcb3bb2d2f04152b0fb64ce518dcac9d4cd2999e4333bd7fd553a` |
| `vault-en-1440-dark-before.png` | 50033 | `e727a98771489d7226222ee1b9f67a6a14a03f4aed4bf9c4c4e8e89fc4166af9` |
| `vault-en-1440-dark-after.png` | 73218 | `4bdd0e37b36ba8628ceddb2e3ff5ecdce632c679656cf8a8e1095b958850fdb6` |
| `vault-vi-1440-dark-before.png` | 55714 | `6756f56c17d6e684ba8c0e0586091e37ae55efe57c753a718c5e4e3f3fc50319` |
| `vault-vi-1440-dark-after.png` | 88516 | `a55f91b015858c5b257d935c7b65877b941ca989cd165d971a5c6d86acba7682` |
| `reports-en-1440-dark-before.png` | 47507 | `90d6a5665b52dcb6aad41564aafa283bc8a05f378cc448e8d641f30364155199` |
| `reports-en-1440-dark-after.png` | 92332 | `2f87e7666cbb77d42e666e1252175ba2eafd3787c702fefaed1b05e4ad7ecbdf` |
| `reports-vi-1440-dark-before.png` | 49784 | `76caa54d6e54362ff80ec2190ed33b22a5c543e7a958248b310504159f8ed7fc` |
| `reports-vi-1440-dark-after.png` | 102526 | `7ea02a56d1301a50fa7b43c15bd699cb7bab3e0a7f4a113d5475ad0e9d46cef1` |
| `settings-general-en-1440-dark-before.png` | 77885 | `c9fa58d29db814234c5dce353c8ce9ed6381e41d62d0fceb829feaaea9eb3e7c` |
| `settings-general-en-1440-dark-after.png` | 93634 | `ae8b3d2c7bcef1694d000efe17402487b06ef5decc3528940dddb144831b604c` |
| `settings-general-vi-1440-dark-before.png` | 90520 | `353264f414253c0a499ef2ef096581b2d12d2e296f6143a1b6765979ebdf03ef` |
| `settings-general-vi-1440-dark-after.png` | 110462 | `2c568b7e27a3c49a44112c0f305cc11c192f15fb6ab1b87015fc88c380f1d6a2` |
| `cve-library-en-1440-dark-before.png` | 86718 | `37123f14eff9e0bf9048d407b4a224bee3eb67a7af28e907358c2b2d98772296` |
| `cve-library-en-1440-dark-after.png` | 88760 | `eb6a5d61f78e835fb2ca366ddc214a44a547c22c65a6226e783a241632649bc9` |
| `cve-library-vi-1440-dark-before.png` | 92314 | `5d522381416519473f8e786d5193f130871b7d46ff740268fa1827b97ff2592a` |
| `cve-library-vi-1440-dark-after.png` | 93880 | `6bf4efd6fd3053be649d8b1f686a2ae80c073451ede431b951439975c286ad29` |
| `root-en-1440-light-before.png` | 59495 | `9dd60b311d3f86339effe7424b915071c87d6c47681c247c5e5c0a0b61dbc678` |
| `root-en-1440-light-after.png` | 54389 | `09a643c8a572ff08d7e0fce6415e6f9ccd8afef2fe8857c169efb4e92494a3a4` |
| `vault-en-1440-light-before.png` | 50515 | `0d421b4a0db33d7316de5eb108496ca85622bbb73663f68a4759dbdf93ec2f99` |
| `vault-en-1440-light-after.png` | 65326 | `69c4289da15b43944b60daca3b0f5105269a09df9897391e0f5e2dd650804da2` |
| `settings-general-en-1440-light-before.png` | 78609 | `e825050ab684d4e5ce559e76d8d0197033fd58dc595a1968a33357bd562423b4` |
| `settings-general-en-1440-light-after.png` | 80971 | `0bb65bc40c24d2b56fe8825e73336d247f50a14c3998b149de356876c1ea75e0` |
| `cve-library-en-1440-light-before.png` | 86847 | `530469b5a9b7739bad403b3b892ac7d42ffe633df6125d13f2451c199174b721` |
| `cve-library-en-1440-light-after.png` | 77444 | `bd96b97cc0fa80d580bdf48ffa8b6e93107b9f8261db7ee22cced41254800f96` |
| `root-en-390-dark-before.png` | 36338 | `42caf491209f2ea742152b60de9f27b7fc5baed81ca6ef0f1bc986707b48948b` |
| `root-en-390-dark-after.png` | 40155 | `b758f4738445a85a0aed9c4b00b20032616ccf12e3b269f2a5a88dda2e56457b` |
| `vault-en-390-dark-before.png` | 29713 | `649507821343e120ae2e5f7e437dc79848ad9ad99d3ee4d466ff9b8dadfea813` |
| `vault-en-390-dark-after.png` | 41053 | `d1a27b714b20157a477c17d204bdace855e45c876a9a9700648b762c287820b5` |

Truthful skips: no live stack/provider run is claimed for these browser screenshots; axe remains truthfully skipped (not installed offline, Task 11); OWASP Phase 2 full live acceptance remains not green pending operator-provided live provider/sentinel/category proof.


## 19. Task 13 final gate summary (audit/acceptance/runbook)

- Inventory gate (current verified after follow-up remediation): `ui-inventory.mjs` → routes **38**, controls **1927**, unknownControls **0**, navHrefs **26**, settingsTabs **12**, namespaces **51**; verdicts BACKED 1780, BACKED-READONLY 109, all failure verdicts **0** (`MISSING-STATE=38` is the shared Button primitive heuristic, 1 per route).
- Final web gate (current verified): `docker compose run --rm web sh -lc 'npm test && npm run build'` → `npm test` **477 tests, 477 pass, 0 fail, 0 skipped** after `npm run build` produced `web/out` (a pre-build run skips the 3 build-export checks), `npm run build` → **RC=0** (83 static pages, 38 locale routes × 2 locales). Browser requested suite (`evidence-access`, `ui-overhaul`, `ui-settings`, `ui-late-milestones`, `v4-platform`, `ui-primitives`, `ui-a11y`) → **26 passed, 1 skipped (axe truthful skip)**; `ui-batch1` + `ui-batch2` + `ui-regressions` → **5 passed**. Curated 18 before/after pairs remain in `docs/superpowers/reports/assets/2026-12-19-ui-overhaul/` with SHA-256 manifest. Truthful skips remain: axe not installed offline, 768px not separately captured (covered by 720/390/1440), and live OWASP Phase 2 acceptance/stack re-verification not run.
- Full Go gate: `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → **RC=0** (`FULL_GO_FINAL2_RC=0`, recorded in the acceptance report after refreshing the committed IAP build context); the earlier IAP context-file-count failure is resolved.
- Docs published: `docs/superpowers/reports/2026-12-19-pwnix-ui-ux-overhaul-acceptance.md` (criteria table, commands, truthful skips/residuals), `docs/guides/ui-operations.md` (navigation, evidence, reports, tokens/theme/locale, error recovery, limitations), `docs/guides/reporting-stats-logs.md` (web console notes), roadmap §14 status, untracked `.superpowers/.../progress.md`.
- Independent final review: **BLOCKED** — background reviewer invocation failed with `Authentication Fails, Your api key: ****90be is invalid`; no APPROVED verdict claimed. All other Task 13 artifacts and gates are recorded truthfully; remaining handoff tracks (V5 `internal/cryptoimpact`, M10 truthful skips, full `ci-docker`/race, OWASP Phase 2 live acceptance) remain open.

## 20. Follow-up phantom menu/page remediation (2026-12-27)

Operator feedback reported phantom ("page ảo") entries in the web menu. A full
nav/route/API-contract re-audit found that the earlier control-count inventory
did not prove production wiring. The following phantom pages/flows were fixed:

- **Removed phantom routes and nav entries**: `/autonomous-apt` and
  `/implants` (and their clients/EN-VI namespaces `AutonomousAPT`/`Implants`)
  were removed. The production daemons never wire the M12
  campaign/vulnresearch/exploitgen/telemetry/exfil runtimes; the pages could
  only render empty lists, enqueued jobs that fail closed, had no creation
  flow, and linked reports with an unauthenticated raw anchor. The M12 API path
  builders and Go API/tests remain untouched. Inventory required routes are now
  38 (was 40), nav hrefs 26 (was 28), settings tabs 12, namespaces 51 (was 53).
- **Partner** (`/partner`): fixed the broken engagement dropdown (the page read
  the `{data: []}` engagements envelope as a bare array), added operator-token
  readiness, loading/error/empty states for engagements/bundle/settings, and
  removed the dead "Check Tor" control backed by an unwired health tester.
- **Settings → Anonymity**: added operator-token readiness and loading/error
  states; removed the dead Tor connectivity probe control (the server does not
  wire a Tor health tester); settings save and explicit circuit rotation remain.
- **Settings → Platforms**: removed capability-provider/capability/tool-profile
  probe/verify controls that always fail closed in production; the page is now a
  truthful read-only status view with license acknowledgement (plus working
  enable/disable when stored rows exist). Fixed the M10 assigned-target panel:
  token readiness, real engagement selector, request payload matches the strict
  Go DTO (no unknown `target_mode` field), valid k8s/endpoint fingerprint and
  namespace fields, real error messages, and removed the never-configured
  kubeconfig bootstrap control.
- **Engagement Platforms tab**: REA artifact analysis panel is now read-only
  truthful history (no server path registers/seeds a REA provider, so the
  enqueue form was removed); MITM sessions panel is read-only truthful history
  with an unavailable note (no production MITM runtime is wired, so start/stop
  controls were removed). IAP ledger/reset remains because its API contract is
  wired for provisioned fixtures.
- **Attack Coverage** (`/attack-coverage`): added operator-token readiness and
  hid the platform Navigator export when the ATT&CK snapshot is missing (`503
  attack_snapshot_missing`) instead of leaving a dead export button.
- **EN/VI**: added translated keys for the new truthful read-only/static states
  with catalog parity; removed the M12 nav/namespace keys. Source-guard coverage
  in `web/tests/ui-regressions.test.mjs` now blocks reintroduction of removed
  phantom routes and unwired controls.

Verification (current): `docker compose run --rm web sh -lc 'npm test && npm run build'`
→ tests 477 (477 pass, 0 fail, 0 skipped with built `web/out` present) and
static export build RC=0 (83 pages generated, 38 locale route pages × 2 locales).
Updated web tests assert the 38-route sitemap, removed phantom entries,
artifact-metadata evidence classification and read-only truthful states.
