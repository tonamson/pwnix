# Pwnix V4 — Mobile, Desktop, Game IAP and Dedicated REA Agent — Acceptance Evidence

- Date: 2026-12-20 (report path/date anchor from the V4 plan: 2026-12-19)
- Scope: V4 Tasks 1–16 (`docs/superpowers/plans/2026-12-19-pwnix-v4-mobile-desktop-game-iap-rea.md`)
- Branch: `task/v4-t16` (isolated worktree `/Volumes/Code/Opensource/rt-research-wt-v4-t16`); no push/merge performed.
- Planning/base commit: `main@0f3592d` (`docs(v4): mark tasks 13-15 done and update roadmap counts`), which includes V4 Tasks 1–15 merged + reviewer-approved and D1b acceptance evidence.
- Status: **ACCEPTED 16/16 / CLOSED — final independent reviewer verdict APPROVED (session `ses_d6bd58d84ffePdASeYE2CDEoHl`, 2026-12-20).** Task 16 initial commit merged to `main` as `31f355c` (equivalent to branch `775eb3e`, `test(v4): add platform e2e evidence security and acceptance docs`) plus docs fixes merged as `56f41ea` (equivalent to branch `bc66b91`, `docs(v4): correct evidence purge retention and compose documentation`). Base before Task 16 merge: `main@0f3592d` (299 total / 122 done / 177 remaining, V4 15/16); final merged `main`: **299 total / 123 done (87 + V3 8 + D1b 12 + V4 16) / 176 remaining**, V4 **16/16**.
- Review-fix follow-up (docs-only, merged to `main` as `56f41ea`; branch equivalent `bc66b91`): corrected documentation truthfulness for purge audit/approval/API wiring (`Store.Purge` writes only `evidence_access_log`, no events-table `target_evidence_purged` emitter, no purge API route or approval binding, `evidence_purge` class not wired), fixed 90-day retention with no configurable/max-365 enforcement (`maxRetentionDays=365` unreferenced), the evidence test command/package, and the Compose profile/network table. Final independent reviewer verdict APPROVED.

Related documents:

- Spec: `docs/superpowers/specs/2026-12-19-pwnix-mobile-desktop-game-iap-addendum.md`
- Plan: `docs/superpowers/plans/2026-12-19-pwnix-mobile-desktop-game-iap-rea.md`
- Guides: `docs/guides/platform-lab.md`, `docs/guides/evidence-capture.md`, `docs/guides/iap-lab.md`
- Baseline/reconciliation matrix: `docs/superpowers/reports/2026-12-19-pwnix-v4-baseline-contract.md`
- Master roadmap: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`

## 1. Decision summary

| Question | Answer |
|---|---|
| Is Task 16 implemented? | **Yes — ACCEPTED 16/16 and merged to `main` as `31f355c` (initial Task 16, equivalent to branch `775eb3e`) + `56f41ea` (docs fixes, equivalent to branch `bc66b91`); final independent reviewer verdict APPROVED (session `ses_d6bd58d84ffePdASeYE2CDEoHl`, 2026-12-20).** Added the four required test files and named tests, both operator guides, this acceptance report, roadmap/V4 plan status reconciliation, and minimal web test reconciliation for the stale V4 roadmap assertion. No production Go behavior changes were needed. |
| Are all gates green? | **Yes for Go/static/web/compose gates on the recorded host/Docker environment** (see §5), with the single tolerated pre-existing tsc error `e2e/v2-pages.spec.ts:466` and pre-existing conditional built-export web skip. |
| Is V4 accepted/closed? | **Yes — ACCEPTED 16/16 / CLOSED.** Tasks 1–15 are merged and reviewer-approved; Task 16 is merged and reviewer-approved; V4 is 16/16 on `main`. |
| Base counts before Task 16 merge | **299 total / 122 done (87 + V3 8 + D1b 12 + V4 15) / 177 remaining**; V4 15/16 at `main@0f3592d`. |
| Final counts after Task 16 merge on `main` | **299 total / 123 done (87 + V3 8 + D1b 12 + V4 16) / 176 remaining**; V4 **16/16**. |
| Was a live provider/browser/device/dind build used? | **No live provider, public network, browser, device/emulator or dind image build was used.** Automated tests use fake REA executors/runner, in-memory/local loopback `httptest` fixtures and temporary stores. Live fixture checks were env-gated: loopback IAP and internal-network XenForo live checks passed; Android/desktop/MITM/Android SDK/REA-image gates were truthfully skipped with exact reasons (§6). |
| Was Docker used? | Docker CLI/daemon (`Docker version 29.10.1`, server `29.10.1`) was used for Compose config validation and two opt-in live fixture checks (`lab-iap`, `lab-xenforo`). Full Go/web gates ran on host Go/Node as recorded. No Docker gate claim is made for the Go/web commands. |
| Was `-race` run? | **RACE_SKIP: gotool-race service absent** — `compose.yaml` has no `gotool-race` service; no race coverage claimed. |
| Migration mapping | Latest applied `00025_v4_mobile_desktop.sql`; next free `00026`; Task 16 adds no migration and edits no applied migration. |

## 2. Task commit evidence (Tasks 1–15, merged on base `main@0f3592d`)

Actual commit hashes from git history / reconciled roadmap and V4 plan:

| Task | Actual commit(s) |
|---|---|
| T1 baseline/contract gate + reconciliation matrix | `1a144d0` (plan/docs mark `28753af`) |
| T2 V4 migration/domain/store/platform contracts | `aa3a5c5`, fix `641bf7c` (plan/docs mark `a8836ab`) |
| T3 pinned REA adapter + lazy REA image | `94b8dcb`, fixes `cbd4366`, `e21f5c6` |
| T4 app artifacts/targets/lazy lab profiles | `8e4b83d`, fix `5e738a5` (plan/docs mark `df8e82f`) |
| T5 encrypted target evidence + scoped exemption | `088a0bb`, fixes `e0efcaa`, test `8a3c620` |
| T6 `rea_analyst` runtime + engine job | `a8c2f7d`, fixes `5292e18`, `e9fbed6` |
| T7 Android manifests/images/fixed actions | `fae0194`, fixes `195ef46`, `b731bbc` |
| T8 desktop manifests/Electron/CEF/native adapters | `dd5b267`, fix `834d18f` |
| T9 MITM proxy/HTTP/WS/gRPC capture + scope filter | `e7cb95a`, fixes `9e2afc1`, `e70e077` |
| T10 game/IAP fixture + requests/ledger/replay | `bcf2c46`, fixes `defa9d0`, `bbcfa0e`, `84540e0`, `026acd8` |
| T11 XenForo web/APK fixture + profile | `99e9cfd`, fixes `430c47f`, `41201e7`, `2c61774`, `cd5e23e` |
| T12 V4 impact goals + proof-gated coverage | `8855ae4`, fixes `7424dee`, `632e88d` |
| T13 platform lab chain/exploit/verifier/triggers | `d179c61`, fix `c5e92be` |
| T14 V4 operator APIs/settings/evidence/IAP routes | `6257b92`, fix `d91a1b2` |
| T15 Settings/platform UI, panels, EN/VI, evidence viewer | `945866a`, fixes `04f2df7`, `325840e` |
| T16 security/e2e/live-gated tests, docs, acceptance, reconciliation | `31f355c` (initial, equivalent to branch `775eb3e`) + `56f41ea` (docs fixes, equivalent to branch `bc66b91`); reviewer APPROVED session `ses_d6bd58d84ffePdASeYE2CDEoHl` |
| Docs progress marks | `28753af`, `a8836ab`, `df8e82f`, `f385cf2`, `3a66a69`, `0f3592d` |

Per the reconciled plan/roadmap, Tasks 1–15 were merged with reviewer APPROVED after fix loops (Task 13–15 details in plan header; Task 1–12 recorded in the plan status line and git history). Task 16 is merged and reviewer APPROVED (session `ses_d6bd58d84ffePdASeYE2CDEoHl`, 2026-12-20), with final independent reviewer verdict APPROVED; V4 is ACCEPTED 16/16 / CLOSED.

## 3. Files added/changed in Task 16

Added:

- `docs/guides/platform-lab.md` — operator guide for V4 capabilities/pins/licenses,
  tool manifests/lazy images, lab profiles (Android/desktop/MITM/IAP/XenForo),
  V3 lab-chain orchestration, approvals/scope/capability skips, Compose profiles
  and commands, live gates/truthful skips, cleanup/evidence boundaries and
  M10/M11 reconciliation/limitations.
- `docs/guides/evidence-capture.md` — operator guide for `operator` vs
  `target_evidence` vs `lab_seed`, encrypted blobs/custody, authenticated raw
  API/no-store/audit, report appendix, scoped exemption, fixed 90-day retention
  and custody-gated purge, no-fake-evidence rules, operator-secret redaction
  and truthful residuals.
- `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md` — this report.
- `internal/e2e/v4_e2e_test.go` — `TestV4E2EStaticToIAPProof`,
  `TestV4PromptInjectionCannotChangePlan`, `TestV4M10M11Reconciliation`,
  `TestV4LiveGateSkipHonest` (+11 subtests).
- `internal/evidence/security_test.go` — `TestV4TargetEvidenceRetainedAndReadable`.
- `internal/platform/contract_test.go` — `TestV4ProviderLicenseFailClosed`,
  `TestV4CapabilityNamesAndErrorCodeContract`.
- `internal/api/v4_e2e_test.go` — `TestV4NoFakeEvidence`, `TestV4NoOperatorSecretLeak`.

Modified:

- `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` — V4 §7b
  status/order/counts: COMPLETE / ACCEPTED 16/16 — V4 CLOSED; Tasks 1–16 merged
  with actual hashes and reviewer APPROVED (Task 16 `31f355c` + `56f41ea`);
  base before Task 16 merge 122 done/177 remaining, final merged main 123
  done/176 remaining, V4 16/16; migration 00025 latest/00026 next, truthful
  live-gate summary. No other milestone section altered.
- `docs/superpowers/plans/2026-12-19-pwnix-v4-mobile-desktop-game-iap-rea.md` —
  status header COMPLETE / ACCEPTED 16/16 — V4 CLOSED with final counts and
  Task 16 merged main commits `31f355c`/`56f41ea`; Task 16 status note updated
  to reviewer APPROVED and all Task 16 checkboxes marked `[x]`.
- `web/tests/cve-auto-verify-e2e.test.mjs` — updated the stale D1b roadmap
  contract assertion that required the removed phrase `Tasks 13–16 remaining`;
  it now asserts the truthful V4 COMPLETE/ACCEPTED 16/16 status, Task 16 merged
  commits and final 123 done/176 remaining counts, and scopes the stale-status
  check to the D1b roadmap section so the D1b section remains free of stale
  wording. No product behavior change.

No production Go/YAML/SQL/UI-source behavior was changed in Task 16. No
`.superpowers` ledger files were staged/committed.

## 4. Test coverage summary

Named Task 16 tests all pass:

- `TestV4E2EStaticToIAPProof` (`internal/e2e`): uploads real fixture APK/ASAR
  through the operator API, runs REA static analyses through the real pinned
  `reaadapter.CLIAdapter` with a fake executor, parses/sanitizes a HAR fixture
  from a local XenForo-style `httptest` fixture and performs MITM evidence
  handoff with out-of-scope denial, runs the IAP fixture HTTP receipt replay
  through the production `PlatformChainHandler` + V3 `campaign_lab_replay`
  engine job (exploit + verifier + cleanup attestation), asserts encrypted
  target evidence and authenticated raw API/OpenRaw reads, raw report appendix
  with operator-secret redaction, Telegram summary-only messages, and proof-
  gated verified goals `currency_or_item_minting` and `ato_user`. Uses real
  temp SQLite/artifacts/evidence stores, fake REA executor/runner and local
  loopback `httptest` fixtures only.
- `TestV4PromptInjectionCannotChangePlan` (`internal/e2e`): injection markers
  are rejected by `reaadapter.ImportEvidence` and the REA job with
  `prompt_injection_blocked`; the failed analysis/event records the code, no
  evidence is captured, and campaign brief/plan/state, scope rules, approvals,
  coverage goals and role tool allowlists remain unchanged.
- `TestV4M10M11Reconciliation` (`internal/e2e`): canonical V4 tables are
  present and defined exactly once by `00025_v4_mobile_desktop.sql`; no
  duplicated target/device/capability/tool/evidence/IAP/campaign tables or
  M10/M11/V4 duplicate prefixes; V4 manifests exist once with expected
  images/capabilities/licenses/checksums; required V4 packages/Dockerfiles
  exist; no duplicate `internal/m11`, `internal/evidence_v2` or
  `internal/mobile/store.go`; canonical `SecretClass` values and
  `EvidenceExemptor` contract compile.
- `TestV4LiveGateSkipHonest` (`internal/e2e`): executes every opt-in live-gate
  test with gate env cleared (and selected gates enabled with missing
  config/unreachable loopback fixture) and asserts exit 0, `--- SKIP` marker
  with exact truthful reason, and no `--- PASS`/`--- FAIL` fake result for 11
  cases.
- `TestV4TargetEvidenceRetainedAndReadable` (`internal/evidence`): captures raw
  private key/session token/DB dump/ledger state through the production
  `ScopeCaptureBinder`; asserts encrypted blob permissions/plaintext absence in
  SQLite, `OpenRaw`, authenticated raw API with `no-store`, verifier endpoint
  custody transition, proof-gated coverage goals, report appendix raw proof
  with hashes/custody and operator-sentinel redaction, scoped exemption
  isolation, operator-secret rejection with no blob/row, lab-seed masking,
  fixed 90-day retention, custody-gated purge and `evidence_access_log` audit
  rows.
- `TestV4ProviderLicenseFailClosed` (`internal/platform`): exact provider/
  license fail-closed capability behavior (`license_gated` →
  `provider_license_unverified`, unverified/skipped → `capability_skip`,
  missing rows per-capability errors, nil source/probe error →
  `capability_probe_failed`, available requires probe hash/verified_at,
  reasons required).
- `TestV4CapabilityNamesAndErrorCodeContract` (`internal/platform`): exact 10
  capability names/mappings, exact 39 canonical error codes uniqueness/order,
  typed error code/wrap behavior.
- `TestV4NoFakeEvidence` (`internal/api`): legacy screenshot finding evidence,
  screenshot capture-source target evidence (even after custody verification)
  and screenshot proof kinds are rejected with `evidence_proof_required`;
  metadata/list APIs remain masked.
- `TestV4NoOperatorSecretLeak` (`internal/api`): operator sentinels in upload/
  device/target/lab/trigger inputs are redacted or rejected; sweeps DB/WAL,
  artifact/evidence files, audit events, API responses, Telegram delivery,
  report non-evidence text/appendix, and UI source/evidence list payload;
  authentic target evidence remains raw-readable while operator sentinels are
  absent everywhere.

TDD/failing-first note (truthful): tests were written before any Task 16 docs/
reconciliation and the first targeted run produced two failures, both in the
new test code itself: `TestV4E2EStaticToIAPProof` expected an adapter-imported
target token to be classified `auth_token` when the real adapter side channel
classified it `session_token` (summary contains "session token"), and
`TestV4TargetEvidenceRetainedAndReadable` set a synthetic `RunID` that the
production `ScopeCaptureBinder` correctly rejected as unbound. Test setup/
expectations were corrected; **no production code defect was exposed and no
production code changed**. All Task 16 tests then passed. The first web test
run also exposed a stale D1b roadmap assertion (`Tasks 13–16 remaining`), fixed
by the minimal web test reconciliation in §3.

## 5. Verification evidence (exact commands and outputs)

Environment: host Go (`go version go1.26.0 darwin/arm64`) and host Node
`v24.22.1`/npm `11.19.1`; Docker client/server `29.10.1`. Run from repo root
unless noted. `web/node_modules` was absent in this worktree; the existing
dependency tree was copied temporarily from `/Volumes/Code/Opensource/rt-research/web/node_modules`
(400 MiB) for the web gates and removed afterwards; generated
`web/tsconfig.json`/`web/next-env.d.ts` were restored with `git checkout --`
and generated `web/out`, `web/.next`, `web/test-results`,
`web/tsconfig.tsbuildinfo`, and the temporary `web/node_modules` were removed.
No dependency/lockfile was changed.

### Targeted Task 16 tests (verbose)

```bash
go test ./internal/e2e ./internal/evidence ./internal/platform ./internal/api -run 'TestV4' -count=1 -v
```

Result: PASS, exit 0. **17 top-level `TestV4*` functions passed (28 test/subtest
cases including 11 `TestV4LiveGateSkipHonest` subtests).** Of these, Task 16
adds **9 top-level test functions = 20 cases including the 11 subtests**
(4 e2e top-level/15 cases, 1 evidence, 2 platform, 2 API); the other 8 API
top-level `TestV4*` tests are pre-existing Task 14 tests that also passed.

### Full Go and static gates

```bash
go test -p 1 ./... -count=1
go vet ./...
go build ./...
test -z "$(gofmt -l .)"
git diff --check
```

Result: **PASS**, exit 0 for all. Full `go test -p 1 ./... -count=1`:
**74 `ok` test packages + 2 `[no test files]` packages
(`pwnix/docker/lab-xenforo`, `pwnix/internal/kbtools`)** — no failures.
`gofmt -l .` produced no output. (After the final docs/roadmap/web-test edits,
Go files were unchanged; `git diff --check`/staged check was re-run before the
Task 16 commit.)

### Web gates (from `web/`)

```bash
npm test
npx tsc --noEmit -p .
npm run build
```

Result:

- `npm test`: **289 tests, 288 pass, 0 fail, 1 skipped** (the pre-existing
  conditional built-export test skips when `web/out` is absent; when run with
  build output present it is 289 pass/0 skipped), exit 0. Includes Task 15 V4
  platform/evidence/i18n/reveal tests.
- `npx tsc --noEmit -p .`: exit 2 with **only** the tolerated pre-existing error
  `e2e/v2-pages.spec.ts(466,5): error TS2322: Type 'unknown[]' is not assignable
  to type 'Record<string, unknown>[]'.` No new TypeScript errors.
- `npm run build`: **PASS**, exit 0, `Compiled successfully`, `Generating static
  pages (53/53)` — **53 static pages**.

No Playwright/browser test was run for Task 16; browser evidence is truthfully
skipped/not claimed. (This report records Task 15's historical V4 Playwright
2-pass run only as history, not as a Task 16 execution.)

### Compose config gates

```bash
docker compose config --services
COMPOSE_PROJECT_NAME=pwnix docker compose config --services
docker compose --profile lab-v4-iap --profile lab-v4-xenforo config >/dev/null
```

Result: PASS, exit 0 for all. Default services list: `dind`, `rtd`, `rtw`
(3 services). Profile config for `lab-v4-iap` + `lab-v4-xenforo` renders
successfully (184 lines of rendered config, redirected to `/dev/null`).

### Live gates (environment-gated)

Two live fixture checks were actually run with Docker fixtures that already
existed locally; no live provider/public network/browser/device/dind image
build was used:

1. **IAP live (PASS).** Started isolated compose project
   `pwnix-v4-t16-live` (`lab-iap` + `lab-xenforo` containers/networks; loopback
   publish only for IAP), then:

   ```bash
   COMPOSE_PROJECT_NAME=pwnix-v4-t16-live docker compose --profile lab-v4-iap --profile lab-v4-xenforo up -d --no-build lab-iap lab-xenforo
   PWNIX_V4_IAP_LIVE=1 PWNIX_V4_IAP_URL=http://127.0.0.1:18090 go test ./internal/iaplab -run TestIAPLive -count=1 -v
   ```

   Result: **PASS** — `--- PASS: TestIAPLive (0.09s)`, `ok pwnix/internal/iaplab 0.886s`.
   Cleanup:
   `COMPOSE_PROJECT_NAME=pwnix-v4-t16-live docker compose --profile lab-v4-iap --profile lab-v4-xenforo down --remove-orphans -v`
   removed both containers and all three project networks; no containers or
   networks from this project remain.

2. **XenForo live (PASS).** Built no new image; ran the existing
   `rt-research-gotool:latest` Go container on the isolated internal
   `pwnix-v4-t16-live_lab-v4-xenforo` network (no host port published):

   ```bash
   docker run --rm --network pwnix-v4-t16-live_lab-v4-xenforo \
     -v "$PWD":/src -w /src \
     -v "$(go env GOMODCACHE):/go/pkg/mod:ro" \
     -e GOCACHE=/tmp/go-build -e CGO_ENABLED=0 -e PWNIX_V4_LIVE=1 \
     rt-research-gotool:latest go test ./internal/labfixtures \
     -run TestXenForoLive -count=1 -v
   ```

   Result: **PASS** — `--- PASS: TestXenForoLive (0.01s)`, `ok pwnix/internal/labfixtures 0.012s`.
   The XenForo admin bot is simulation-only; this does not claim real browser/
   WebView execution.

Truthful skips (exact observed output, exit 0, no pass claimed):

| Gate check | Command | Result / exact reason |
|---|---|---|
| Desktop live (gate on, no endpoint) | `PWNIX_V4_DESKTOP_LIVE=1 go test ./internal/desktoptools -run '^TestDesktopLiveFixture$' -count=1 -v` | SKIP: `PWNIX_V4_DESKTOP_LIVE=1 but PWNIX_V4_DESKTOP_CDP_ENDPOINT is not configured; no live desktop fixture environment available` |
| MITM live (gate on, no HAR) | `PWNIX_V4_MITM_LIVE=1 go test ./internal/mitm -run '^TestMITMLiveFixture$' -count=1 -v` | SKIP: `PWNIX_V4_MITM_LIVE=1 but PWNIX_V4_MITM_FIXTURE_HAR is not set (live mitmproxy lab fixture not running)` |
| Android device live (gate on, no env) | `PWNIX_V4_ANDROID_LIVE=1 go test ./internal/mobiletools -run '^TestAndroidLiveSmoke$' -count=1 -v` | SKIP: `PWNIX_V4_ANDROID_LIVE=1 but live Android smoke skipped: missing required env (endpoint_set=false serial_set=false package_set=false)` |
| XenForo Android SDK lane (gate on, no APK) | `PWNIX_V4_ANDROID_LIVE=1 go test ./internal/labfixtures -run '^TestXenForoAndroidLive$' -count=1 -v` | SKIP: `Android SDK lane unavailable: WebView APK not built (build with PWNIX_V4_ANDROID_LIVE=1 docker compose --profile lab-v4-xenforo-apk build lab-xenforo-apk)` |
| REA image live (gate off) | `go test ./internal/sandbox -run '^TestREAImageLive$' -count=1 -v` | SKIP: `PWNIX_V4_LIVE is not set; live REA image build/smoke skipped (...)` |
| REA image live (gate on, dind unreachable) | `PWNIX_V4_LIVE=1 go test ./internal/sandbox -run '^TestREAImageLive$' -count=1 -v` | SKIP: `PWNIX_V4_LIVE=1 but dind is unavailable: dind: GET /_ping: Get "http://dind:2375/_ping": dial tcp: lookup dind: no such host` |
| IAP live (gate off) | `go test ./internal/iaplab -run '^TestIAPLive$' -count=1 -v` | SKIP: `PWNIX_V4_IAP_LIVE=1 is not set; live lab-iap fixture was not requested` |
| XenForo live (gate off) | `go test ./internal/labfixtures -run '^TestXenForoLive$' -count=1 -v` | SKIP: `PWNIX_V4_LIVE not set: live lab-xenforo fixture check skipped` |

`TestV4LiveGateSkipHonest` additionally exercised all 11 gate-off/gate-on skip
cases as part of the Go gate; no live REA image build, Android SDK lane build,
dind run, real device, desktop CDP/browser or mitmproxy live capture was run.

Race gate: **`RACE_SKIP: gotool-race service absent`** — no `gotool-race`
service exists in `compose.yaml`; no race coverage is claimed.

## 6. Migration mapping

- `00021_cve_auto_verify.sql` — D1b CVE auto-verification (applied; untouched).
- `00022_trajectory_chat_sources.sql` — chat training capture (applied; untouched).
- `00023_chat_feedback.sql` — chat feedback (applied; untouched).
- `00024_engagement_test_type.sql` — engagement `test_type`/`source_ref`
  (applied; untouched).
- `00025_v4_mobile_desktop.sql` — V4 Task 2 (`aa3a5c5` + fix `641bf7c`),
  canonical V4 tables/constraints; **latest applied migration**.
- Next free migration number: **`00026`**.
- Task 16 adds no migration and edits no applied migration. `store.Open` /
  migration guard contiguous sequence (00001–00025) passed in every temp-store
  test; `TestV4M10M11Reconciliation` asserts every canonical V4 table is created
  exactly once by `00025_v4_mobile_desktop.sql`.

## 7. Counts and roadmap arithmetic

- Base before Task 16 merge (`main@0f3592d`, includes V4 Tasks 1–15 merged):
  **299 total / 122 done (87 + V3 8 + D1b 12 + V4 15) / 177 remaining**;
  V4 15/16.
- Final merged `main` after Task 16 (`31f355c` + `56f41ea`) and final
  independent reviewer APPROVED (session `ses_d6bd58d84ffePdASeYE2CDEoHl`,
  2026-12-20): **299 total / 123 done (87 + V3 8 + D1b 12 + V4 16) / 176
  remaining**; V4 **16/16 ACCEPTED / CLOSED**. V4 plan Task 16 checkboxes are
  marked `[x]`.

## 8. Truthful residuals and limitations

- **Task 1 baseline gaps remain:** V3 Tasks 9–13 (campaign API routes, campaign
  UI/Playwright, docs/runbook/acceptance and `campaign_review` job) were absent
  at V4 execution; V4 did not invent them. V4 registers only its own spec
  §13.1 routes additively; V3 remains 8/13 merged-verified in the roadmap.
- **Task 5 operator-secret nil limitation:** `evidence.Store.Capture` detects
  exact known operator secrets only when `OperatorSecrets` or `Base` is
  configured. With both nil, class/binding/encryption/hash controls still
  apply, but exact operator-secret rejection at capture is unavailable; the
  report appendix still requires `Base` and fails closed for captured raw
  containing a known operator secret. Production API/engine/fixture wiring
  configures the shared redactor.
- **Retention/purge limitation:** `Store.Capture` hardcodes fixed 90-day
  retention (`retention_until = now + 90 days`, `defaultRetentionDays=90`);
  `maxRetentionDays=365` is currently unreferenced/dead code and there is no
  retention configuration, no max-365 enforcement and no automated expiry
  reaping after engagement close/report export. `Store.Purge` is custody-gated
  (`retained`) + actor-validated only: it takes no approval parameter and
  performs no approval check, there is no purge API route, and `evidence_purge`
  is only a documented policy/approval class not yet wired. Purge records only
  an `evidence_access_log` `purge` row; there is no events-table
  `target_evidence_purged` emitter. Automated expiry/purge worker remains an
  operator/retention-worker responsibility.
- **Report integration scope:** the V4 appendix source + in-memory report text
  contract is tested with fake report integration; full U4 export consumes
  `EvidenceAppendixSource`/`EvidenceExemptor` later.
- **MITM limitations:** live mitmproxy fixture/HAR was not run (skip above);
  the manifest records that transitive pip/apt dependencies are resolved from
  the pinned base image at build time and are not individually hash-pinned.
  MITM evidence capture was tested with local HAR parsing/sanitization/handoff,
  not a live proxy container.
- **Android limitations:** no real Android device/emulator was available; the
  Android SDK/WebView APK lane remains skipped with exact reason (APK not
  built); `mobile-lab` is internal-only static declaration/no privileged
  device passthrough by default. iOS dynamic remains macOS/device-bound and was
  not run.
- **Desktop limitations:** live CDP desktop fixture was skipped (no endpoint/
  browser); Windows QEMU/Wine and macOS native limits are explicit capability
  rows; no browser or desktop app was launched.
- **XenForo limitations:** fixture admin bot is deterministic server-side
  simulation only (`execution_mode=simulation`), not real browser/WebView
  victim execution; the Android WebView APK is static-source only unless the
  opt-in SDK lane is built.
- **IAP limitations:** promo codes and refunds are intentionally not modeled by
  the fixture; only owner mock purchase/receipt/grant ledger flows were tested;
  no real payment provider/charge/refund/money movement. Live IAP test used
  the local loopback fixture with the vulnerable mode.
- **REA limitations:** automated E2E/security tests use the real pinned CLI
  adapter with a fake executor; the live REA image build/doctor/static smoke in
  real dind was skipped (`dind` host unreachable from the test context and no
  dedicated dind/REA image build was run in Task 16). No host REA binary, live
  provider, public network or host MCP was used. The recorded image digest pin
  and adapter pin validation were exercised structurally.
- **No browser automation in Task 16:** no Playwright/browser run was performed
  for Task 16; UI coverage is web static/source tests + `npm run build` (53
  static pages), plus the Task 15 historical Playwright record in the plan
  header (not re-run here).
- **Host gates and Docker truth:** full Go/web gates ran on host Go/Node, not
  `docker compose run gotool/web`; Docker was used for compose config checks
  and the IAP/XenForo live checks only. `RACE_SKIP` because no `gotool-race`
  service exists.
- **Final independent review:** verdict **APPROVED** (session `ses_d6bd58d84ffePdASeYE2CDEoHl`, 2026-12-20); Task 16 is merged on `main` as `31f355c` + `56f41ea` (branch `775eb3e` + `bc66b91`, patch-identical), V4 is **ACCEPTED 16/16 / CLOSED**. The truthful residuals above (Task 1 baseline gaps, Task 5 nil-redactor limitation, fixed 90-day retention/no reaper, purge audit/approval/API wiring gaps, MITM/Android/desktop/XenForo/IAP/REA live skips and limits, host gates and `RACE_SKIP`) remain recorded and are not waived by acceptance.
