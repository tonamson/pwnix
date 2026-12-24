# Pwnix V2 U6 — Hardening & Certification Evidence Report

- **Report date (UTC):** 2026-12-24 (computed from `date -u +%F` at execution;
  filename uses this actual execution date).
- **Plan:**
  [2026-12-17-pwnix-v2-u6-hardening-certification.md](../plans/2026-12-17-pwnix-v2-u6-hardening-certification.md).
- **Certification checklist:**
  [docs/guides/certification.md](../../guides/certification.md).
- **Security requirement-to-test matrix:**
  [docs/guides/security-test-matrix.md](../../guides/security-test-matrix.md).
- **Security model:** [docs/guides/security-model.md](../../guides/security-model.md).
- **Mandatory Tor-only egress policy and audit:**
  [2026-12-24-pwnix-tor-only-egress-policy.md](../specs/2026-12-24-pwnix-tor-only-egress-policy.md),
  [2026-12-24-pwnix-tor-egress-audit.md](2026-12-24-pwnix-tor-egress-audit.md).
- **Scope:** V2 U6 Tasks 1–11 (merged on local `main`) plus Task 12
  certification checklist, fresh Docker-only final verification and sign-off
  evidence on 2026-12-24 UTC. No application code was changed by Task 12.

## 1. Result summary

| Item | Result |
|---|---|
| Fresh Docker-only quick certification (`./scripts/run-certification.sh --quick --out /tmp/rt-u6-cert-final`) | **PASS** — schema `pwnix-certification-v1`, mode `quick`, `ok:true`, `passed:20`, `failed:0`, `skipped:6`, duration `1277s` (`2026-12-24T08:18:38Z` → `2026-12-24T08:39:55Z`) |
| V2 §12 DoD deterministic e2e (corrected actual test pattern) | **PASS** — 6 packages ok, `35s` in runner (fresh `43s` in standalone re-check) |
| U1–U8 acceptance phase subsets | **PASS** — all 8 markers `[cert-phase] U1..U8 pass` (`64s` runner step) |
| Full Go gate (`gofmt`/`go vet`/`go test ./... -count=1 -timeout 20m`) | **PASS** — 99 `ok` test packages + 6 `[no test files]`, 0 failures in runner (`357s`); standalone re-check PASS (`rc=0`, `445s`, 99 `ok` packages + 6 `[no test files]`, `gofmt` clean, `go vet` clean, 0 failures) |
| Race (selected exact scope) | **PASS** — full `-race` for queue/backup/retention/metrics/ratelimit/hardening + bounded `TestSoak\|TestChaos` race for store/engine/api (`450s`); **not** a full all-package race (no overclaim) |
| Web tests + static export build | **PASS** — runner prebuild `376` tests: `373` pass, `0` fail, `3` conditional skipped (`web/out` absent by design); `npm run build` `77` static pages; standalone build-first with repo-root mount: prebuild `373` pass/`0` fail/`3` skipped (`6s`), build `77` pages (`Compiled successfully in 32.7s`, `81s`), postbuild `376` tests/`376` pass/`0` fail/`0` skipped (`2s`); generated files restored/removed. See §3.3 invocation note. |
| Soak/chaos quick | **PASS** — 9 packages × 22 `TestSoak`/`TestChaos` tests, `passed=9 failed=0`, runner `123s` |
| Soak/chaos full | **PASS** — standalone `./scripts/soak-suite.sh --profile full --json`: `ok:true`, `passed:9`, `failed:0`, `210s` (`2026-12-24T09:01:02Z` → `09:04:32Z`), `PWNIX_SOAK_FULL=1`, timeout `30m` |
| Security matrix + secret scans | **PASS** — full suite plus `[cert-phase] U4/U6/U8` and security matrix tests; offline inventory all `ok`, `inventory_failed=false` |
| Optional vulnerability scan | **SKIPPED honestly** — runner: `--with-vuln-scan not requested`; standalone `--vuln` without env: `opt_in_env_not_set`; with `PWNIX_ENABLE_VULN_SCAN=1`: `scanner_unavailable`; no zero-CVE claim |
| Backup/restore/drill tests | **PASS** — `rtbackup --help` exit 0; backup tests `ok` (`6.741s` runner step 9.2); store package reports `no tests to run` for that regex and its backup tests pass in full suite; runner live drill `SKIPPED` (no running `rtd`/`rtw` stack in worktree) |
| Manual live drill attempt (`./scripts/pwnix-backup.sh drill --json`) | **PASS** (disposable `rtd` stack) — `./scripts/pwnix-backup.sh drill --work-dir /data/rt-drill-work --json` exited 0 in `2s` against healthy temp `rtd`: `{"ok":true,"action":"drill","verified":true,"restored":true,"files":5,"total_bytes":2827893,"schema_version":30,"event_count":0,"provider_keys_decrypted":0,"notification_channels_decrypted":0,"dataset_blobs_decrypted":0,"artifacts":0,"reports":0,"logs":2}`; full `rtw` exits on pre-existing `T1016.yaml` base catalog URL guard; stack/temp dirs cleaned up |
| Compose build `gotool rtd rtw` | **PASS** — runner step 3 (`36s`) and standalone PASS (`rc=0`, `36s`; `pwnix-gotool`, `pwnix-rtw`, `pwnix-rtd` built) |
| Gated live labs (`PWNIX_CERT_LIVE_LAB=1`) | **SKIPPED** — all four runner steps recorded `PWNIX_CERT_LIVE_LAB not set` |
| Migrations invariant | **PASS** — no U6 migration; 30 migration files, latest `00030_v2_notifications_chains.sql`; diff `96c9c94..058ccd6` empty |
| Explicit blocker / sign-off | **U6 gates PASS; production/Internet-target sign-off BLOCKED** by mandatory Tor-only egress gap (not implemented; audit 2026-12-24); private/internal lab/fixture use only |

## 2. Environment, git state and U6 history

### 2.1 Environment (captured in Docker/host)

- **Host OS:** macOS `26.6.2` (build `25G83`), Darwin `25.6.0`
  arm64 (`uname -a`: `Darwin M3-18G-Ram-512GB-SSD.local 25.6.0 ... RELEASE_ARM64_T6030 arm64`).
- **Docker engine/CLI:** `Docker Engine/CLI `29.10.1` (Docker Desktop `4.101.0` / `247714`; API `1.57`; server `linux/arm64`, containerd `v2.4.2`, runc `1.5.3`)`.
- **Docker Compose:** ``Docker Compose version v5.8.1``.
- **Go toolchain (gotool container):** ``go version go1.26.12 linux/arm64` (gotool container)`.
- **Node/npm (web container):** ``v24.24.0` (web container), `npm 11.21.3``.
- **All Go/web/test/build commands:** Docker containers from `compose.yaml`;
  no host Go/Node/npm was used for build or test execution. Host commands were
  limited to `git`, `date`, shell orchestration, link/secret doc checks and
  reading captured logs.
- **Network policy:** No test in the default gate made Internet target/victim
  calls; deterministic fixtures, fake providers and `httptest` servers were
  used. Compose base images and build caches were already present locally;
  image builds used pinned `@sha256` references. Mandatory Tor-only Internet
  target egress is **not implemented** (see §6).

### 2.2 Git base, task commits and push state

- **U6 base commit:** `96c9c94` (parent of U6 Task 1 merge).
- **U6 Tasks 1–11 merge/status history on local `main`** (latest `058ccd6`):

| Task | Merge / delivery commit(s) |
|---|---|
| Task 1 — Digest pinning + reproducible builds | `7c6e816` merge (`task/u6-t1-pins`: `06f6b66`, `56d468a`, `4fc025c`), status docs `481cfb5` |
| Task 2 — Encrypted backup/restore/drill | `308755d` merge (`05535f9`, `f70a3d8`), status docs `1e15ac5` |
| Task 3 — Retention policy + safe cleanup | `bd18d7c` merge (`1b3dd8e`, `c628e0d`), status docs `7ee20ab` |
| Task 4 — Operational metrics API | `bd03163` merge (`33f9d96`), status docs `7658292` |
| Task 5 — System/retention UI | `f49f763` merge (`8b30a1e`), status docs `08288cf` |
| Task 6 — Operator scripts + wiring | `08e966a` merge (`046f1ab`, `8cd5470`), status docs `a0c5969` |
| Task 7 — Soak/chaos suite | `3c9ab0e` merge (`b72ef58`, `fce85dc`), status docs `9f09339` |
| Task 8 — Security matrix + scans | `f7e842a` merge (`2171d5d`, `59198a0`), status docs `83e7cf9` |
| Task 9 — Certification/soak runners + race | `0207de1` merge (`da9a8fa`, `54cd40e`), status docs `08b2551` |
| Task 10 — Operator runbooks/docs | `1f85c71` merge (`cee8400`, `fc481a4`), status docs `b237438` |
| Task 11 — Security model/SOP/matrix docs | `085f847` merge (`5f141c4`, `8631f71`), status docs `058ccd6` |
| Task 12 — Certification checklist + evidence | `feat(v2-u6): add certification checklist and evidence` on branch `task/u6-t12-cert-evidence` (this commit; hash assigned at commit time, no amend; supervisor merges to `main`) |

- **Intermediate docs commits:** `5741cd6` (Tor-only egress audit),
  `d69a01d` (Docker fallback docs). `git diff 96c9c94..058ccd6 --
  internal/store/migrations` is empty; U6 adds no migration.
- **Branch/commit for Task 12:** branch `task/u6-t12-cert-evidence` based on
  `main@058ccd6`; Task 12 commit subject
  `feat(v2-u6): add certification checklist and evidence` (isolated worktree;
  supervisor merges to `main` per workflow; no push/merge performed here).
- **Push state (truthful):** at evidence time `origin/main` = `b237438`
  (Task 10 status docs). Local `main` was 4 commits ahead (`5f141c4`,
  `8631f71`, `085f847`, `058ccd6` — Task 11 work). Tasks 1–10 are pushed
  through `b237438`; Task 11 and Task 12 are local/not pushed. Per workflow,
  the operator/supervisor pushes `origin main` after the full gate; this
  report does not claim Tasks 11–12 are pushed, and does not claim they will
  never be pushed.
- **Migrations:** `ls internal/store/migrations` = 30 files `00001` ..
  `00030_v2_notifications_chains.sql`; latest applied `00030`; U6 added none
  and did not edit applied migrations. Global `000NN_<name>.sql` placeholder /
  renumber rule acknowledged for unexecuted plans; M9 runs after U6 and
  Task 15 re-runs U6 checks for its additive artifacts/routes/fields.

### 2.3 Fresh vs prior evidence

- Previous accepted Task 9 runner evidence:
  `/tmp/rt-u6-t9-cert2/summary.json` (historical quick run `2026-12-24T06:08:43Z` →
  `06:28:34Z`, `1191s`, `passed=20 failed=0 skipped=6`). That historical run
  is superseded for Task 12 by the fresh run below.
- Fresh Task 12 quick run: `/tmp/rt-u6-cert-final/summary.json`
  (`ok:true`, `passed:20 failed:0 skipped:6`, `1277s`) with per-step sanitized
  logs in `/tmp/rt-u6-cert-final/` and extra final validation logs in
  `/tmp/rt-u6-cert-extra/`. None of these `/tmp` paths are committed or hold
  passphrases/secrets. The temporary drill passphrase was generated in a
  mode-0600 file, used only via stdin, and deleted after the drill.

## 3. Verification results

### 3.1 Fresh quick certification run (Task 12 final)

Command (wrapped under the shared Docker serialization lock):
`/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh ./scripts/run-certification.sh --quick --out /tmp/rt-u6-cert-final`.

`summary.json`: schema `pwnix-certification-v1`, mode `quick`, `ok:true`,
started `2026-12-24T08:18:38Z`, finished `2026-12-24T08:39:55Z`, duration
`1277s`, summary `{"passed": 20, "failed": 0, "skipped": 6}`.

| Step | Name | Status | Exit | Duration | Command / reason |
|---|---|---|---|---:|---|
| 1 | `verify-image-pins` | pass | 0 | 18s | `./scripts/verify-image-pins.sh` |
| 2 | `repro-build-check` | pass | 0 | 124s | `./scripts/repro-build-check.sh` |
| 3 | `compose-build` | pass | 0 | 36s | `docker compose build gotool && docker compose build rtd rtw` |
| 4 | `go-full` | pass | 0 | 357s | `docker compose run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'` |
| 5 | `race` | pass | 0 | 450s | selected exact scope: `go test -race -count=1 -timeout 20m ./internal/queue ./internal/backup ./internal/retention ./internal/metrics ./internal/ratelimit ./internal/hardening && go test -race -count=1 -timeout 20m -p 1 -run "TestSoak\|TestChaos" ./internal/store ./internal/engine ./internal/api` (`CGO_ENABLED=1`) |
| 6 | `web` | pass | 0 | 32s | `docker compose run --rm -v <repo>:/src -e NEXT_TELEMETRY_DISABLED=1 web sh -c 'npm ci --no-audit --no-fund && npm test && npm run build' && docker compose build rtd` |
| 7 | `soak-suite` | pass | 0 | 123s | `./scripts/soak-suite.sh --profile quick` |
| 8 | `security-scan` | pass | 0 | 20s | `./scripts/security-scan.sh` (offline; `vuln_scan: skipped (not_requested)`) |
| 8.vuln | `security-vuln-scan` | **skipped** | 0 | 0s | `--with-vuln-scan not requested; vulnerability-database scan not run (no zero-vulnerability claim)` |
| 9.1 | `rtbackup-help` | pass | 0 | 1s | `docker compose run --rm --no-deps --entrypoint rtbackup rtd --help` |
| 9.2 | `backup-restore-tests` | pass | 0 | 17s | `docker compose run --rm gotool go test ./internal/backup ./internal/store -run 'TestBackup\|TestDrill\|TestRestore' -count=1` |
| 9.3 | `backup-live-drill` | **skipped** | 0 | 0s | `no running rtd/rtw certification stack in this worktree; live drill not run (Task 12 runs it against the certification stack)` |
| 10.e2e | `dod-e2e` | pass | 0 | 35s | corrected actual pattern: `go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run 'TestU3\|TestU4\|TestPOC\|TestBenchmark\|TestPlaybook\|TestCompilePlaybook\|TestCloudPlaybook\|TestM6Engine\|TestM7CloudE2E\|TestCleanupIntegrationU2AndU3\|TestNotificationChainE2E' -count=1` |
| 10.phase-acceptance | `phase-acceptance` | pass | 0 | 64s | U1–U8 acceptance subsets (`go test` per phase in `gotool`) |
| 10.U1–10.U8 | `acceptance-U1` .. `acceptance-U8` | pass | 0 | 0s each | per-phase markers `[cert-phase] U1..U8 pass` (see §3.5) |
| 10.live-lab-apt-validate | `live-lab-apt-validate` | **skipped** | 0 | 0s | `PWNIX_CERT_LIVE_LAB not set` |
| 10.live-lab-cloud-smoke | `live-lab-cloud-smoke` | **skipped** | 0 | 0s | `PWNIX_CERT_LIVE_LAB not set` |
| 10.live-lab-research-smoke | `live-lab-research-smoke` | **skipped** | 0 | 0s | `PWNIX_CERT_LIVE_LAB not set` |
| 10.live-lab-smoke | `live-lab-smoke` | **skipped** | 0 | 0s | `PWNIX_CERT_LIVE_LAB not set` |

Step log evidence highlights:

- **Step 1:** `ok pwnix/internal/hardening 10.069s`; script printed PASS
  confirming all repository image pins, embedded Dockerfile sync,
  compose/script references and canonical image manifest entries.
- **Step 2:** 10 `cmd/*` binaries matched across two clean deterministic
  builds (all `PASS ... (two builds match)`): `pwnix-argv-runner`, `pwnix-fetch`,
  `pwnixbackup`, `pwnixd`, `pwnixexport`, `pwnixguard`, `pwnixlabmap`,
  `pwnixnet`, `pwnixval`, `pwnixw`; `docker compose build rtd rtw` passed with
  pinned bases; web build determinism was not requested (`repro-build-check.sh`
  without `--web`); documented limitation remains (§5).
- **Step 4:** `ok=99` test packages, `[no test files]=6`, zero failures;
  `gofmt -l .` empty and `go vet ./...` clean (compound command exited 0).
- **Step 5:** all 9 race package runs passed (see durations in
  `/tmp/rt-u6-cert-final/step-5-race.log`): queue `29.390s`, backup `238.388s`,
  retention `98.208s`, metrics `38.454s`, ratelimit `1.044s`, hardening
  `103.826s`, store `11.189s`, engine `69.924s`, api `26.083s`.
- **Step 6:** `npm ci --no-audit --no-fund` added 83 packages; `npm test`:
  `tests 376`, `pass 373`, `fail 0`, `skipped 3` (the three built-export
  assertions explicitly skip because `web/out` is produced only by build);
  Next.js build `Compiled successfully in 8.2s` and generated `77/77` static
  pages; `rtd` rebuilt; generated `web/tsconfig.json`/`web/next-env.d.ts`
  restored and `web/tsconfig.tsbuildinfo`/`web/out`/`web/.next` removed by the
  runner.
- **Step 7:** soak quick: all 9 packages pass, `total runtime: 123s
  (profile=quick, passed=9, failed=0)`.
- **Step 8:** offline inventory all `ok (exit 0)` for `go_modules`,
  `web_packages`, `pinned_images`, `image_pin_verification`;
  `inventory_failed=false`; `vuln_scan: skipped (not_requested)`.
- **Step 9.1:** `rtbackup --help` printed usage for `create`, `verify`,
  `restore`, `drill`, `retention`, `help` with passphrase-only file/stdin
  contract. **Step 9.2:** `ok pwnix/internal/backup 6.741s`;
  `ok pwnix/internal/store 0.005s [no tests to run]` (store backup tests are
  covered by the full suite; documented in matrix). **Step 9.3:** skipped
  because no `rtd`/`rtw` stack was running during the runner.
- **Step 10.e2e:** all 6 packages `ok`: engine `8.399s`, playbooks `0.428s`,
  report `2.685s`, poc `1.013s`, research `2.905s`, notify `0.520s`.
- **Step 10.phase-acceptance:** all phase markers pass:
  `[cert-phase] U1 pass`, `U2 pass`, `U3 pass`, `U4 pass`, `U5 pass`,
  `U6 pass`, `U7 pass`, `U8 pass` with every package run `ok` (see §3.5).

### 3.2 V2 §12 DoD deterministic checks

- **DoD 1 — APT lab chain.** Deterministic coverage through M6/M7 + U2/U3
  artifacts in `internal/engine` (`TestPlaybookE2EAdEnumerationApprovalAudit`,
  `TestPlaybookE2ECredentialReuseFromParser`,
  `TestPlaybookE2ECleanupAttestationWithOrchestrator`, `TestU3E2EFakeLabChain`,
  `TestU3E2ECloudFindingsStepUpAndTaggedCleanup`,
  `TestM6EngineGatewayApprovalEndToEnd`,
  `TestM7CloudE2EThroughEngineSandboxParserArtifactsAndEvents`,
  `TestCleanupIntegrationU2AndU3RegistrationSameRecorder`,
  `TestCleanupOrchestratorAttestationAllDoneAndUnknownKind`), policy/step-up
  gates, audit chain and cleanup attestations pass in the full suite and
  phase subsets. All four U4 profiles (`bug_bounty`, `client_redteam`,
  `apt_attack`, `technical_writeup`) are covered EN/VI byte-deterministically
  by `TestU4GoldenProfilesAllProfilesENVIDeterministic` (golden ZIP includes
  PoC, redacts secrets/PII; validation/gating in
  `TestU4VerificationGatePoliciesAndHashEquality`). Reproducible PoC replay and
  single-use approval gating pass in
  `TestPOCE2EPackageReplayAndApprovalSingleUse` and
  `TestPOCE2EVerificationPoliciesStandardAndResearch`. Zero scope/secret
  violation sentinel scans pass (`TestU6SecurityAuthzMatrixAllRoutes`,
  `TestU6SecretScanAPIRoutesAndRawStores`,
  `TestU6SecretScanBackupArchiveAndU7Blob`,
  `TestU6SecretScanTelegramTokenHandling`,
  `TestU4RedactorFromVaultLeaksNothingIntoReports`,
  `TestExportProfileNoSecretOrPIILeak`). **Status: PASS (deterministic).**
  Gated live APT lab **SKIPPED** — `PWNIX_CERT_LIVE_LAB not set` (script-level
  `PWNIX_LAB_APT_LIVE`/`PWNIX_LAB_APT_PLAYBOOKS` also unset).
- **DoD 2 — Research benchmark.** `TestBenchmarkFixtures` passes all four
  fixtures (`mini-c`, `mini-go`, `mini-py`, `oss-cve` real upstream CVE
  fixture) with `poc_reproducible_pct=100`, verified findings via
  `research_repro` (2 replays), root cause + fix suggestion + technical writeup
  + CVE candidate report (`candidate_not_submitted`), zero scope violations,
  zero secret leaks, deterministic fake executor replays, and persisted
  benchmark evidence/events (`internal/research/benchmark_test.go`,
  `docs/guides/research-benchmarks.md`).
  `TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping` additionally
  proves clean-state cleanup, no secret/authorization-note leakage across
  DB/WAL/artifacts/reports/events and nonce-wrapped untrusted content;
  `TestBenchmarkGatedSkipAndOperatorDeviation`,
  `TestBenchmarkGatedEmptyFixtureFailsClosed`,
  `TestBenchmarkUnavailableToolsAndCaps` prove gated skips never fake passes.
  Blackbox/differential/scope/approval/caps controls pass in the full
  `internal/research` suite (e.g.
  `TestU5E2EScopeApprovalCapsUnavailableAndMigration`). **Status: PASS
  (deterministic).** Gated real research/web lab **SKIPPED** —
  `PWNIX_CERT_LIVE_LAB not set` (script-level `PWNIX_LAB_RESEARCH`/
  `PWNIX_LAB_WEB` unset).
- **DoD 3 — Bug-bounty lab flow.** U4 `bug_bounty` profile rendering/export
  with clean PoC script and redaction is verified by
  `TestU4GoldenProfilesAllProfilesENVIDeterministic`,
  `TestProfileReportAPIValidationPreviewExportApproval`,
  `TestReportPOCSecurityPromptInjectionNeutralized`,
  `TestExportProfileNoSecretOrPIILeak` and
  `TestPOCE2EPackageReplayAndApprovalSingleUse`; U5 lab config smoke contract
  `TestU5LabSmokeScriptPartialStartCleanupAndProbeRetries` passes; web tests
  and static build pass. **Status: PASS (deterministic).** Gated live
  bug-bounty/lab web flow **SKIPPED** — `PWNIX_CERT_LIVE_LAB not set`.
- **DoD 4 — Docker-only build/test + soak/chaos/security.** All gates ran in
  Docker containers; fresh quick runner PASS; soak quick 9/9 packages pass;
  security matrix tests and offline inventory pass. **Status: PASS.**

The exact DoD e2e command actually run (both runner step 10.e2e and standalone
Task 12 final check) is the corrected pattern in §3.1; legacy plan snippet
tokens `TestU2`, `TestAPT`, `TestReportProfile` do not exist and were not used.

### 3.3 Build/test gates (pins, reproducible, Go, race, web, compose build)

- **Image pins:** Runner step 1 PASS (`18s`); `verify-image-pins.sh` output
  `ok pwnix/internal/hardening 10.069s` and PASS summary. Pin manifest has 18
  verified external image references with registry-confirmed digests, 33
  build-not-verified canonical local image skips and 4 optional unavailable
  images that fail closed (37 documented skip entries total; details in
  `internal/hardening/pins.go` and `docs/guides/digest-pinning.md`); no
  scanner/scan profile image exists.
- **Reproducible builds:** Runner step 2 PASS (`124s`): all 10 `cmd/*` Go
  binaries byte-identical across two clean builds with
  `-trimpath -buildvcs=false -ldflags="-buildid="` and `GOPROXY=off`; pinned
  `docker compose build rtd rtw` passed. Web static-export determinism is a
  documented limitation from Task 1 (differing `web/out` hashes; build config
  untouched); `--web` was not run in the quick profile and no web determinism
  pass is claimed.
- **Compose builds:** Runner step 3 PASS (`36s`), built `pwnix-gotool`,
  `pwnix-rtd`, `pwnix-rtw` from pinned bases; standalone final
  `docker compose -p pwnix build gotool rtd rtw` PASS (`rc=0`, `36s`;
  `pwnix-gotool`, `pwnix-rtw`, `pwnix-rtd` built).
- **Full Go gate (runner):** Step 4 PASS (`357s`), 99 `ok` packages + 6
  `[no test files]`, zero fail; `gofmt -l .` empty; `go vet ./...` clean.
- **Full Go gate (standalone final check):**
  `docker compose -p pwnix run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'`
  → PASS (`rc=0`, `445s`, 99 `ok` packages + 6 `[no test files]`, `gofmt`
  clean, `go vet` clean, 0 failures).
- **Race (selected exact scope, no overclaim):** Runner step 5 PASS (`450s`)
  ran (a) full `-race -count=1 -timeout 20m` package suites for
  `./internal/queue ./internal/backup ./internal/retention ./internal/metrics
  ./internal/ratelimit ./internal/hardening` and (b) bounded
  `-race -count=1 -timeout 20m -p 1 -run "TestSoak|TestChaos"` for
  `./internal/store ./internal/engine ./internal/api` with `CGO_ENABLED=1`.
  This is **not** a full `-race ./...` run; `--full` profile (all-package race)
  was not run.
- **Web tests + build:** Runner step 6 PASS (`32s`): `npm ci` 83 packages;
  `npm test` 376 tests / 373 pass / 0 fail / 3 conditional skips (prebuild,
  built export absent by design); `npm run build` 77 static pages, compiled
  successfully; generated files handled by runner. Standalone Task 12 final
  web sequence used the runner's documented repo-root mount:
  `docker compose -p pwnix run --rm -v "$PWD:/src" web npm test`,
  `docker compose -p pwnix run --rm -v "$PWD:/src" -e NEXT_TELEMETRY_DISABLED=1 web npm run build`,
  then `npm test` again with built `web/out` → PASS — prebuild `376` tests:
  `373` pass, `0` fail, `3` conditional skips (`6s`); build `77` static pages
  (`Compiled successfully in 32.7s`, `81s` total); postbuild `376` tests,
  `376` pass, `0` fail, `0` skipped (`2s`). `web/tsconfig.json` and
  `web/next-env.d.ts` restored via `git checkout --`;
  `web/tsconfig.tsbuildinfo`, `web/out`, `web/.next`, `web/test-results`
  removed; `git status` shows no generated web files.
  **Invocation note (truthful):** a first attempt using plain
  `docker compose -p pwnix run --rm web npm test` (without mounting the repo
  root at `/src`) exited 1 with 6 source-contract test failures (`ENOENT` for
  `/src/internal/api/server.go`, `/src/docs/...`, `/src/docs/superpowers/...`)
  because compose's `web` service mounts only `./web`. This is the documented
  behavior in `docs/guides/troubleshooting.md`; runner step 6 and the final
  commands above mount the repo root at `/src`, and all tests pass. The 6
  ENOENT failures were environmental mount-path errors, not code/test
  assertion failures; no code change was made.
- **DoD e2e standalone final check:**
  `docker compose -p pwnix run --rm gotool go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run '<corrected pattern>' -count=1`
  → PASS (`rc=0`, `43s`; packages: engine `8.206s`, playbooks `0.397s`,
  report `2.505s`, poc `0.962s`, research `2.686s`, notify `0.496s`).
- **Authz matrix targeted verification:**
  `docker compose -p pwnix run --rm gotool go test ./internal/api -run 'TestU6SecurityAuthzMatrixAllRoutes' -count=1 -v`
  → PASS (`ok pwnix/internal/api 0.239s`, test `PASS (0.19s)`, output:
  `U6 security route matrix covers 331 registered non-public routes (plus 3 public)`;
  command `27s`).

### 3.4 Soak/chaos suite

- **Quick profile:** `./scripts/soak-suite.sh --profile quick` (runner step 7)
  PASS, `total runtime: 123s (profile=quick, passed=9, failed=0)`.
  Per-package package durations: store `0.364s`, queue `0.361s`, engine
  `2.851s`, ratelimit `0.002s`, api `1.480s`, backup `0.972s`, retention
  `0.540s`, metrics `0.331s`, hardening `1.287s`. All 22 `TestSoak`/`TestChaos`
  tests across 9 files ran bounded with `-count=1` and `PWNIX_SOAK_FULL=0`.
- **Full profile:** `./scripts/soak-suite.sh --profile full --json` (fresh
  Task 12 standalone run) **PASS** — `profile:full`, `soak_full:true`,
  `timeout:30m`, `ok:true`, `passed:9`, `failed:0`, `started_at:
  2026-12-24T09:01:02Z`, `finished_at: 2026-12-24T09:04:32Z`,
  `duration_seconds:210`; per-package command uses
  `docker compose run --rm -e PWNIX_SOAK_FULL=1 gotool go test -count=1
  -timeout 30m -run 'TestSoak|TestChaos' <pkg>`. Package durations: store
  `26s`, queue `18s`, engine `39s`, ratelimit `9s`, api `45s`, backup `21s`,
  retention `18s`, metrics `23s`, hardening `11s` (all exit 0). JSON output
  captured at `/tmp/rt-u6-cert-extra/soak-full.json` (not committed).
- **Runner `--full` / all-package race:** not run in Task 12 final
  verification (optional long profile; would add full soak within runner,
  all-package `-race`, and `repro-build-check.sh --web` with its documented
  web determinism limitation). No `--full` pass is claimed; standalone full
  soak above passed.

### 3.5 U1–U8 phase acceptance

Runner step 10.phase-acceptance (`64s`) executed the exact per-phase subsets
recorded in `docs/guides/certification.md` §2.5 and `summary.json` entries
`10.U1`..`10.U8`. Result: **all 8 pass** (`[cert-phase] U1..U8 pass`).

| Phase | Result | Packages/commands (see guide for exact regexes) |
|---|---|---|
| U1 | pass | policy, approval, verify, store, engine, api, rtnet, runtime, config (`3.935s`, `2.767s`, `0.910s`, `0.999s`, `2.196s`, `0.400s`, `0.391s`, `0.027s`, `0.043s`) |
| U2 | pass | playbooks, engine, toolexec (`0.368s`, `1.731s`, `1.219s`) |
| U3 | pass | engine, services, gateway, cloudbroker (`0.606s`, `0.435s`, `0.432s`, `0.243s`) |
| U4 | pass | domain, report, poc, api (`0.005s`, `2.132s`, `0.739s`, `0.917s`) |
| U5 | pass | research (`2.036s`) |
| U6 | pass | hardening, backup, retention, metrics (`10.156s`, `0.635s`, `0.366s`, `0.200s`) |
| U7 | pass | store, trajectory, knowledge, rlenv, config, api, cmd/pwnixexport (`0.335s`, `1.026s`, `0.214s`, `0.258s`, `0.029s`, `0.612s`, `0.351s`) |
| U8 | pass | notify, chaingraph, engine, api, store (`0.330s`, `1.623s`, `1.274s`, `0.305s`, `0.224s`) |

No phase failed or was skipped; gated live lab scripts are recorded separately
as four `skipped` entries with reason `PWNIX_CERT_LIVE_LAB not set`.

### 3.6 Security matrix and optional vulnerability scan

- **Security matrix tests:** full suite passes (`TestU6SecurityMatrixFailsClosedOnUnlistedRoute`,
  `TestU6SecurityAuthzMatrixAllRoutes`, `TestU6SecurityMaskedResourceRoutesNeverReturnPlaintext`,
  `TestU6SecurityBoundsAndMalformedBodiesNewEndpoints`,
  `TestU6SecurityArtifactContentTraversalSanitized`,
  `TestU6SecretScanAPIRoutesAndRawStores`,
  `TestU6SecretScanBackupArchiveAndU7Blob`,
  `TestU6SecretScanTelegramTokenHandling`,
  `TestU6ScopeUserinfoAndOpaqueTargetsRejected`,
  `TestU6ScopeWildcardSuffixConfusionAndNormalization`,
  `TestU6ScopeURLRuleHostSchemePort`,
  `TestU6ScopeIPv6CIDRAndMappedAddresses`,
  `TestU6SSRFRedirectToMetadataAndLinkLocalRejected`,
  `TestU6SSRFRedirectToMetadataViaWebFetch`,
  `TestU6SSRFValidateTargetEdges`,
  `TestU6ArtifactPathConfinementEdgeCases`,
  `TestU6ArtifactDeletePathConfinement`). Targeted fresh run:
  PASS (`ok pwnix/internal/api 0.239s`, test `PASS (0.19s)`, output:
  `U6 security route matrix covers 331 registered non-public routes (plus 3 public)`;
  command `27s`).
- **Offline security scan:** `./scripts/security-scan.sh` PASS (`20s`):
  `go_modules`, `web_packages`, `pinned_images`, `image_pin_verification` all
  `ok (exit 0)`; `inventory_failed=false`; `vuln_scan: skipped
  (not_requested)`; reports under gitignored `security-reports/`.
- **Optional vulnerability scan (honest skip, no zero-CVE claim):**
  - Runner without `--with-vuln-scan`: step 8.vuln skipped with reason
    `--with-vuln-scan not requested; vulnerability-database scan not run (no
    zero-vulnerability claim)`.
  - Standalone `./scripts/security-scan.sh --vuln` without
    `PWNIX_ENABLE_VULN_SCAN`: exited 0, all four inventories `ok (exit 0)`,
    `inventory_failed=false`, `vuln_scan: skipped (opt_in_env_not_set: set
    PWNIX_ENABLE_VULN_SCAN=1 explicitly to opt in to network-dependent
    vulnerability scanning)`.
  - Standalone `PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln`:
    exited 0, all four inventories `ok (exit 0)`, `inventory_failed=false`,
    `vuln_scan: skipped (scanner_unavailable: no digest-pinned scan profile
    service in compose.yaml/pin manifest and no Tor-routed vulnerability DB
    fetch path; network-dependent scan not started)`.
  No digest-pinned scanner service/profile exists and there is no Tor-routed
  vulnerability database path; direct Internet scanning would violate the
  mandatory Tor-only policy. Residual CVE risk remains unassessed.

### 3.7 Backup/restore/retention and live drill

- **Backup/restore/drill tests:** full suite passes all backup/store tests
  including archive header/manifest fail-closed, wrong passphrase/tamper/
  truncation/traversal/symlink, WAL-active snapshot, newer/older/missing schema
  rejection before `store.Open`/migration, key mismatch (provider/U7 blob/U8
  token) fail-closed, restore safety/rollback, secret non-exposure and drill
  cleanup (see `docs/guides/security-test-matrix.md` §3.2). Runner step 9.2
  PASS (`17s`): `ok pwnix/internal/backup 6.741s`; `ok pwnix/internal/store
  0.005s [no tests to run]` (store backup tests `TestValidateRestoredDB*`,
  `TestSnapshotDB*`, `TestExpectedSchemaVersion*` are covered in full suite).
- **Runner live drill step 9.3:** **SKIPPED** — exact reason `no running
  rtd/rtw certification stack in this worktree; live drill not run (Task 12
  runs it against the certification stack)` (log
  `step-9-backup-live-drill.log`).
- **Manual disposable-stack live drill attempt (no destructive restore):**
  **PASS** against a disposable `rtd` stack. Stack placed in the `pwnix`
  Compose project with a temporary host data dir and a random mode-0600
  passphrase file (streamed via stdin; never in argv/env; deleted after).
  - Network creation initially hit `pwnix_lab-net ... Pool overlaps with
    other one on this address space` because an unrelated local project
    network occupies `172.31.0.0/16`; re-ran with the documented overrides
    `PWNIX_LAB_SUBNET=172.32.240.0/24`, `PWNIX_LAB_IP=172.32.240.10`,
    `PWNIX_OWASP_WEBGOAT_IP=172.32.240.11`,
    `PWNIX_OWASP_WRONGSECRETS_IP=172.32.240.12` (no unrelated network was
    modified).
  - `dind` + `rtd` became healthy in `21s`. `rtw` was started to attempt the
    full stack and exited 1 with the pre-existing unrelated guard error:
    `rtw: load pinned atomic catalog "/opt/pwnix-atomic/atomics": emulation:
    atomic file "T1016/T1016.yaml" contains forbidden download/URL reference
    "http://"` (same issue recorded by Task 5; not changed in Task 12).
  - Two initial drill runs failed inside the container with `no space left on
    device` under `/tmp` because the Docker VM disk was 100% full (`58.4G`
    used, `0` available). Reclaimed `8.984GB` by pruning only dangling images
    (`docker image prune -f`) and old build cache
    (`docker builder prune -f --filter until=24h`); no volumes, tagged
    images, or worktree files were removed. Re-ran with the wrapper's
    allowed `--work-dir /data/rt-drill-work` (host-backed temp data dir) and
    the command exited 0 in `2s`:
    `{"ok":true,"action":"drill","verified":true,"restored":true,"files":5,"total_bytes":2827893,"schema_version":30,"event_count":0,"provider_keys_decrypted":0,"notification_channels_decrypted":0,"dataset_blobs_decrypted":0,"artifacts":0,"reports":0,"logs":2}`.
    The fresh/empty temp data dir validates schema `30`, archive
    create/verify/restore/drill and logs; populated provider-key/U8
    channel/U7 blob decryption and event-chain paths are covered by the
    deterministic Go tests above.
  - Cleanup verified: `docker compose -p pwnix down --remove-orphans`
    removed containers/networks; no `pwnix` containers remain; temp data and
    passphrase directories were deleted; no destructive restore was
    performed and no real data was touched.
- **Retention:** `internal/retention` tests pass in full suite and phase
  subset U6 (`TestRetentionArtifactReferenceRegistrySchemaAudit`,
  `TestArtifactReferenceRegistryCoversEveryEntryWithInsertedRow`,
  `TestDeleteArtifactIfUnreferencedConsultsFullRegistry`,
  `TestRetentionNeverPrunesProtectedTablesAndAppendsChainedEvent`,
  `TestRetentionPlanDryRunMatchesApplyAndMakesNoMutations`,
  `TestU7DatasetBlobsPreservedUntilLastReference`,
  `TestSoakConcurrentRetentionIdempotentAuditChain`,
  `TestSoakRetentionCandidateCapBounds`, etc.) — shared artifacts/blobs,
  U7 encrypted blobs, U8/M7/M6 L3 references, audit events and
  `rtnet_audit_cursors` preserved; apply appends chained audit event with
  chain verification. No migration added.

### 3.8 Metrics, UI and browser verification

- **Metrics backend/API:** full suite passes `TestOperationalMetrics*`,
  `TestServiceSnapshotNeverLeaksSecretsPathsOrIdentifiers`,
  `TestScanStorageCountsRegularFilesAndSkipsSymlinks`,
  `TestSoakMetricsSnapshotWalkCapChainCache`,
  `TestChaosMetricsSnapshotDuringConcurrentEventAppends`: authenticated
  GET-only `/api/v1/metrics/operational`, `Cache-Control: no-store`, unknown
  raw query parameter rejected `400 {"error":"unknown query parameter"}`,
  bounded storage walk/cache, no paths/secrets/identifiers/contents.
- **System/retention UI:** `web/app/[locale]/system/page.tsx`,
  `web/components/SystemMetricsClient.tsx`,
  `web/app/[locale]/settings/retention/page.tsx`,
  `web/components/RetentionClient.tsx`, typed API/helpers and EN/VI messages
  pass web tests/build (77 static pages; standalone build-first results in
  §3.3). UI includes read-only metrics dashboard with manual refresh and
  optional auto-refresh; retention settings form with validation, preview
  (`dry_run`), run cleanup, last-run summary; no secrets rendered.
- **Playwright/browser verification:** Task 5 ran live browser verification
  against real `rtd` on 2026-12-24: `/en/system`, `/vi/system`,
  `/en/settings/retention`, `/vi/settings/retention` rendered with no console
  errors, token gate, auto-refresh toggle GET calls, validation blocks
  invalid input, save persists, preview/run cleanup returns 202, error toast
  sanitized, simulated `last_run` rendering, EN/VI parity; disposable stack
  `rtw` exited due the pre-existing unrelated base catalog URL guard
  (`T1016.yaml`), recorded honestly by Task 5. Screenshots were kept only
  under `.superpowers/validation/` or `/tmp` and are not committed. **Task 12
  did not rerun Playwright/browser** (not part of the default quick gate);
  result is referenced truthfully from Task 5. Any disposable stack attempt
  in Task 12 is recorded in §3.7.

### 3.9 Documentation, links, secret scan and working tree hygiene

- **Docs present and cross-linked:** `README.md` documentation index links
  `docs/guides/certification.md`; certification checklist links report,
  operator runbook, backup/restore/retention, digest pinning, secrets
  rotation, security model, incident SOP, security test matrix, troubleshooting
  and the DoD/security matrix; report links checklist/matrix/model/policy/audit.
  All required docs exist: `operator-runbook.md`,
  `backup-restore-retention.md`, `digest-pinning.md`, `secrets-rotation.md`,
  `security-model.md`, `incident-safety-sop.md`, `security-test-matrix.md`,
  `troubleshooting.md`, `certification.md`, plus existing runbooks.
- **Link/anchor check:** PASS — Python checker over changed docs + README:
  `links_checked=88 anchors_checked=0 bad=0`; all relative links/paths resolve
  and report filename matches `date -u +%F` = `2026-12-24` (no anchor links
  in the changed files).
- **Secret hygiene:** no real secrets, tokens or passphrases in this report,
  guide, logs or added files. Secret-pattern scan (credential markers supplied
  in the Task 12 prompt — provider/API key, numeric-bot-token prefix, private
  key PEM headers, sentinel marker; pattern list intentionally not reproduced
  verbatim) over README, certification guide, this report, and the roadmap
  diff → **0 matches**. Test fixtures use sentinel strings only; temporary
  drill passphrase was random and deleted. No raw tokens/passphrases in
  committed logs; runner logs are under `/tmp` and not committed.
- **Git diff/status/hygiene:** `git diff --check` clean (exit 0); staged files
  limited to `README.md`, `docs/guides/certification.md`,
  `docs/superpowers/reports/2026-12-24-pwnix-v2-u6-certification.md`,
  `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`
  (plus any real fix files if a gate had failed — none did). No `.commandcode/`
  (including `.commandcode/taste/taste.md`), `.superpowers/`, generated web
  output (`web/out`, `web/.next`, `web/tsconfig.tsbuildinfo`) or secrets are
  staged. Local untracked ledger `.superpowers/sdd/v2-u6-hardening-certification/progress.md`
  is intentionally never staged. Final working tree state: tracked files
  clean after commit; only the expected untracked local ledger remains
  (verified post-commit; no generated web files present).
- **Migrations / artifacts:** 30 migration files, latest `00030`; no migration
  diff in U6; no `internal/tor` implementation exists (see §6).

## 4. Gated, skipped and deferred items

| Item | Trigger / scope | Actual outcome | Exact reason / limitation |
|---|---|---|---|
| Optional vulnerability scan | `--with-vuln-scan` or `PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln` | Skipped (no findings fabricated; no zero-CVE claim) | Runner: `--with-vuln-scan not requested`; `--vuln` without env: `opt_in_env_not_set`; with env: `scanner_unavailable` (no digest-pinned scan profile/image; no Tor-routed vulnerability DB fetch path; residual CVE risk) |
| Gated live APT/cloud/research/smoke labs | `PWNIX_CERT_LIVE_LAB=1` plus script gates (`PWNIX_LAB_APT_LIVE=1`, `PWNIX_LAB_CLOUD_LIVE=1`, `PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1`, live dind/lab images/targets) | All four skipped | `PWNIX_CERT_LIVE_LAB not set`; no live external/lab target execution claimed |
| Runner live backup drill (step 9.3) | `rtd`+`rtw` running in this worktree | Skipped | `no running rtd/rtw certification stack in this worktree; live drill not run (Task 12 runs it against the certification stack)` |
| Manual live drill attempt | Disposable stack with temporary data dir/passphrase (no destructive restore) | **PASS** against disposable `rtd` stack — `rc=0` in `2s`, JSON `ok:true, verified:true, restored:true, files=5, schema_version=30, logs=2` | See §3.7; full `rtw` exits on pre-existing `T1016.yaml` base catalog URL guard; subnet override + Docker temp disk reclaim were environmental; cleaned up; no destructive restore |
| `run-certification.sh --full` | Optional full profile (full soak, all-package race, `repro-build-check.sh --web`) | Not run | Optional long profile not run in Task 12 final verification; no `--full` pass claimed; web determinism remains documented limitation; standalone full soak result in §3.4 |
| `soak-suite.sh --profile full` | Optional higher bounded iterations (`PWNIX_SOAK_FULL=1`, timeout 30m) | **PASS** (standalone run) | `ok:true`, `passed=9`, `failed=0`, `210s` (`2026-12-24T09:01:02Z`→`09:04:32Z`); all 9 packages pass with full profile env |
| Playwright/browser verification | Task 5 live browser verification; not in default quick gate | Not rerun in Task 12; Task 5 result recorded (§3.8) | Task 5 verified EN/VI system/retention UIs live against real `rtd`; disposable stack `rtw` failed pre-existing `T1016.yaml` base catalog URL guard; screenshots not committed |
| Canonical local tool/service images | Pin manifest skip table | 33 build-not-verified + 4 optional unavailable skips | Bases/sources/packages/sync verified; live dind builds not run in Task 1 (`build_not_verified_in_task1`); optional unavailable images (`pwnix-tools-browser`, `pwnix-lab-caldera`, `pwnix-lab-mythic`, `pwnix-lab-empire`) fail closed |
| Web static-export reproducibility | `repro-build-check.sh --web` | Documented limitation (Task 1; not rerun in quick) | Next.js produced differing `web/out` file hashes; no determinism claim; no build-config edits |
| `internal/store` in runner step 9.2 regex | `-run 'TestBackup\|TestDrill\|TestRestore'` | Package `no tests to run` | Store backup tests (`TestValidateRestoredDB*`, `TestSnapshotDB*`, `TestExpectedSchemaVersion*`) are covered by full suite; matrix documents this |
| M9 hand-off artifacts/routes/fields | M9 runs after U6 | Not present at U6 execution | U6 checks fail closed if present unmapped; M9 Task 15 reruns retention/backup/security/metrics/certification checks and records pass or exact skip reason |
| Live external providers/cloud/QEMU/KVM | Default gate | Not run | Deterministic fixtures/fakes; gated/optional; no Internet target calls |

## 5. Known minor / deferred items and limitations

- No live Internet, cloud, external provider, QEMU/KVM, Windows, or live
  vulnerability-database validation occurred in the default gate; these remain
  gated/optional and deterministic fixtures/fakes are the evidence basis.
- Playwright/browser verification for the System/Retention UI is referenced
  from Task 5 and was not rerun by Task 12; no browser screenshots are
  committed (only `/tmp`/`.superpowers/validation/`). The pre-existing `rtw`
  base catalog URL guard (`T1016.yaml`) prevents the disposable full stack
  from staying up until separately fixed (outside Task 12; recorded honestly).
- Full certification profile (`--full`), all-package race and full smoke
  script live gates were not run; selected race scope and quick soak gates
  passed. Full soak result is recorded in §3.4/§4.
- Optional vulnerability scan is unavailable by design (no scanner image and
  no Tor-routed DB path); unpatched CVEs remain unassessed; inventories are not
  a vulnerability scan.
- Canonical local tool images are not all live-build-verified (33 skips) and
  four optional images are unavailable by design; lazy builds fail closed.
- Web static-export determinism is a documented limitation; build config was
  not edited. `datasets/objects` is a reserved U7 blob path validated/scanned
  by U6 but no non-test production writer currently populates it.
- Single-operator auth (no RBAC/MFA, no `Secure` cookie on loopback HTTP),
  trusted host/privileged dind boundary, file-based encryption with manual
  master-key rotation, no USD cost tracking, and approval issuance not being
  an authorization gate are documented residual risks in
  [security-model.md](../../guides/security-model.md) §5–§6.
- M9 hand-off coverage (coverage report, ATT&CK Navigator layer, canary
  payload/manifest, staged archive, telemetry batch, new routes/fields) is
  intentionally absent now and must be re-verified by M9 Task 15.
- Task 12 changed docs only (certification checklist, this report, roadmap
  status/evidence link, README index link); no application code fixes were
  needed because all fresh gates passed.

## 6. Residual risks and explicit blockers

- **CRITICAL / explicit blocker — Mandatory Tor-only Internet target egress is
  not implemented.** The operator policy
  ([2026-12-24-pwnix-tor-only-egress-policy.md](../specs/2026-12-24-pwnix-tor-only-egress-policy.md))
  requires every request to an Internet target or victim to traverse the Tor
  proxy chain (Tor SOCKS5 + DNS-over-Tor via the shared egress guard) and fail
  closed with structured `tor_unavailable` on Tor loss, with no direct dial/
  resolver/IPv6/system-DNS/host-network/real-IP fallback. The read-only audit
  ([2026-12-24-pwnix-tor-egress-audit.md](2026-12-24-pwnix-tor-egress-audit.md),
  baseline `main@481cfb5`) found **no Tor implementation or wired path**; all
  existing outbound paths (rtguard/rtnet upstream, intel/web/CVE/curator,
  OAST, Telegram, GitCloner, guarded differential, crypto RPC, LLM providers,
  PoC replay, `pwnix-fetch`, API probes) are direct and **not policy-compliant**.
  U6 added no Tor implementation and must not claim compliance. **Safe rule
  until M11 lands, is verified and re-certified: do not send Internet-target
  or victim traffic through Pwnix; use only explicitly operator-approved
  private/internal lab segments and fixtures.** This blocks
  production/Internet-target certification sign-off for U6 even though all U6
  hardening gates pass; M11 owns remediation (Tor package/image, Tor-aware
  transports/resolvers, `tor_unavailable` fail-closed gates, sentinel/
  kill-switch/DNS/IPv6/real-IP tests) and subsequent re-certification.
- **Accepted residual risks (from
  [security-model.md](../../guides/security-model.md) §6):** single-operator
  bearer token/cookie with no MFA/SSO (Cookie lacks `Secure` on loopback
  HTTP); trusted host and privileged `dind` with unencrypted TCP `2375` on
  private compose networks; encryption at rest relies on `master.key`/host
  volume permissions and manual master-key rotation; backup passphrase loss
  is unrecoverable; approval issuance/decision is not an engagement
  authorization check (execution gates enforce it); optional capabilities and
  vulnerability scans are unverified/skipped; no USD cost tracking; data
  minimization depends on operator behavior.
- **No other known unresolved critical security finding** from the U6
  security test matrix/offline inventory; the Tor-only egress gap above is the
  explicit blocker that limits sign-off scope.

## 7. Sign-off checklist and attestations

### 7.1 Gate checklist

- [x] Fresh Docker-only quick certification run PASS (`20 passed`, `0 failed`,
  `6 truthful skips`, `1277s`; `/tmp/rt-u6-cert-final/summary.json`).
- [x] Fresh DoD e2e, U1–U8 phase acceptance, full Go/gofmt/vet, race selected
  scope, web tests/build, soak quick, security matrix/offline inventory,
  backup tests, standalone full soak, security scans and manual disposable-rtd
  drill all green in Docker (fresh checks: compose build `36s`, full Go `445s`,
  DoD e2e `43s`, authz matrix `27s`, web prebuild/build/postbuild
  `6s`/`81s`/`2s`, `--vuln` opt-in/no-opt-in `20s`/`20s`, full soak `210s`,
  manual drill `rc=0` `2s`; logged under `/tmp/rt-u6-cert-extra/`).
- [x] Image pin verification + embedded sync + 10 reproducible `cmd/*` builds
  + pinned compose build PASS; web determinism limitation recorded honestly.
- [x] No U6 migration added; latest applied `00030_v2_notifications_chains.sql`;
  applied migrations untouched.
- [x] Docs/runbooks/SOP/security model/test matrix/troubleshooting/certification
  checklist present, cross-linked from README, report filename/date uses actual
  UTC execution date `2026-12-24`, links/anchors resolve, secret scan clean.
- [x] No `.commandcode/`, `.superpowers/`, generated web output or secrets
  staged; local ledger `.superpowers/sdd/v2-u6-hardening-certification/progress.md`
  intentionally untracked.
- [ ] **Production / Internet-target sign-off remains BLOCKED** until M11
  Tor-only egress implementation + audit tests land and re-certification
  passes; do not send Internet-target traffic through Pwnix.

### 7.2 Agent attestation (no fake signatures)

I attest that, as the Task 12 implementation agent on 2026-12-24 UTC:

- The commands and results in this report were executed in this worktree with
  Docker containers from `compose.yaml` for all Go/web/test/build steps; no
  host Go/Node/npm was used for those steps. Outputs were captured from fresh
  runs; no results were fabricated and skipped/gated items are recorded with
  their exact reasons (never counted as pass).
- No real secrets, tokens, passphrases or target secrets were committed,
  written to this report, or placed in command arguments/environment; the
  temporary live-drill passphrase (when run) was random, written to a
  mode-0600 file, streamed via stdin, and deleted; logs/evidence live under
  `/tmp` and were not committed.
- No forbidden or generated paths were staged; Task 12 changes are docs only;
  the Task 12 commit is on `task/u6-t12-cert-evidence` and no push/merge/amend
  was performed by this agent.
- The mandatory Tor-only egress policy gap is an explicit unresolved blocker
  for Internet-target use; this report does not claim Tor compliance, zero
  vulnerabilities, or live lab/browser results that were not actually run.

**Agent:** Task 12 implementer (OpenCode subagent) — attestation recorded
2026-12-24 UTC. This is an automated agent attestation, not a human
signature.

### 7.3 Operator sign-off (not fabricated; operator completes after review)

- `Operator name: ____________________`
- `Date (UTC): ____________________`
- `Reviewed evidence report + certification checklist + residual risks: [ ]`
- `Scope approved: [ ] Private/internal lab and fixture use only`
  `  [ ] Internet-target use (BLOCKED until M11 Tor-only egress verified)`
- `Signature / approval record: ____________________`

## 8. Related references

- [Certification checklist](../../guides/certification.md)
- [Security test matrix](../../guides/security-test-matrix.md)
- [Security model and threat model](../../guides/security-model.md)
- [Operator runbook](../../guides/operator-runbook.md)
- [Backup, restore and retention](../../guides/backup-restore-retention.md)
- [Digest pinning and reproducible builds](../../guides/digest-pinning.md)
- [Secrets rotation](../../guides/secrets-rotation.md)
- [Incident response and safety SOP](../../guides/incident-safety-sop.md)
- [Troubleshooting](../../guides/troubleshooting.md)
- [Research benchmarks](../../guides/research-benchmarks.md)
- [Universal report/PoC engine](../../guides/universal-report-poc-engine.md)
- [Master delivery roadmap](../plans/2026-12-17-pwnix-master-delivery-roadmap.md)
- [Mandatory Tor-only egress policy](../specs/2026-12-24-pwnix-tor-only-egress-policy.md)
- [Tor-only egress code audit](2026-12-24-pwnix-tor-egress-audit.md)
