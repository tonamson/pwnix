# Pwnix V2 U6 Certification Checklist

Execution date (UTC): **2026-12-24** (`date -u +%F`).
Evidence report:
[2026-12-24-pwnix-v2-u6-certification.md](../superpowers/reports/2026-12-24-pwnix-v2-u6-certification.md).
Plan:
[2026-12-17-pwnix-v2-u6-hardening-certification.md](../superpowers/plans/2026-12-17-pwnix-v2-u6-hardening-certification.md).
V2 §12 definition of done:
[2026-12-17-pwnix-v2-apt-research-upgrade-design.md §12](../superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md).

Related guides:
[Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md),
[Digest pinning and reproducible builds](digest-pinning.md),
[Secrets rotation](secrets-rotation.md),
[Security model and threat model](security-model.md),
[Incident response and safety SOP](incident-safety-sop.md),
[Security test matrix](security-test-matrix.md) and
[Troubleshooting](troubleshooting.md).

## 0. Scope, honesty rules and sign-off status

- **Docker-only verification.** All Go, web, test, build and certification
  commands run through `compose.yaml` containers (`gotool`, `web`, `rtd`,
  `rtw`). No host Go/Node/npm is used. The certification output directory
  (`--out DIR`) is outside the repository and must not be committed; logs and
  `summary.json` contain sanitized commands/status only (no passphrases, tokens
  or target secrets). The evidence report records exact commands, durations,
  counts, skips and residual risks from the fresh run.
- **Shared Tor-only Internet target egress policy.**
  The operator-mandatory policy
  ([2026-12-24-pwnix-tor-only-egress-policy.md](../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md))
  requires every request to an Internet target or victim to use the Tor proxy
  chain (Tor SOCKS5 + DNS-over-Tor via the shared egress guard) and to fail
  closed with structured `tor_unavailable` when Tor is unavailable or
  unhealthy. Direct dialers/resolvers, system DNS, IPv6 bypasses, host
  networking and real-IP fallback are forbidden; only explicitly operator
  classified private/internal lab segments are exempt.
  **Truthful status:** the read-only code audit
  ([2026-12-24-pwnix-tor-egress-audit.md](../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md))
  records that Tor egress is **not implemented or wired** in production code
  and existing outbound paths are direct and **not policy-compliant**. No U6
  test or claim implements Tor. Default U6 tests use deterministic fixtures and
  make **no Internet target calls**. Until the M11 Tor implementation,
  fail-closed gates and independent verification land, **do not send
  Internet-target or victim traffic through Pwnix**; use only explicitly
  approved private/internal lab segments and fixtures.
- **Explicit blocker / sign-off scope.** U6 hardening gates and the
  deterministic V2 §12 DoD checks pass and the U6 plan is complete (12/12),
  but production/Internet-target certification is **blocked** by the
  unresolved Tor-only egress gap above. Sign-off is limited to private/internal
  lab and fixture operation until M11 remediation is implemented and audited.
  No other unresolved critical security finding is known from the U6 security
  matrix; optional vulnerability-database scanning is honestly skipped (see
  §3).
- **Gated/skipped entries are never counted as pass.** See §3 for exact
  reasons. U6 adds no database migration: latest applied migration is
  `00030_v2_notifications_chains.sql`; applied migrations were not modified.
  The global `000NN_<name>.sql` placeholder/renumber rule remains in force for
  unexecuted plans (M9 and later re-run the U6 checks and record pass or exact
  skip reason for their additive artifacts/routes/fields as documented in the
  plan hand-off).

## 1. How to run the certification gates

```bash
# Quick profile (required default gate; writes sanitized logs + summary.json
# outside the repository):
./scripts/run-certification.sh --quick --out /tmp/pwnix-cert-quick

# Optional long profile (full soak, all-package race, repro --web; truthful
# LIMITATION for web determinism):
./scripts/run-certification.sh --full --out /tmp/pwnix-cert-full

# Soak/chaos suite directly:
./scripts/soak-suite.sh --profile quick
./scripts/soak-suite.sh --profile full

# Offline security inventory and optional vuln scan:
./scripts/security-scan.sh
PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln

# Compose project name: wrappers pin pwnix by default; raw compose commands
# and non-pinning helper scripts should export COMPOSE_PROJECT_NAME=pwnix (or
# use -p pwnix) so they target the same stack/volumes.
export COMPOSE_PROJECT_NAME=pwnix

# Core gates:
./scripts/verify-image-pins.sh
./scripts/repro-build-check.sh
docker compose -p pwnix build gotool rtd rtw
docker compose -p pwnix run --rm gotool sh -c \
  'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'
./scripts/soak-suite.sh --profile quick
./scripts/security-scan.sh
# Mount the repo root at /src (as run-certification.sh does) so web
# source-contract tests can read ../../docs and ../../internal; the plain
# compose web service mounts only ./web (see Troubleshooting).
docker compose -p pwnix run --rm -v "$PWD:/src" web npm test
docker compose -p pwnix run --rm -v "$PWD:/src" -e NEXT_TELEMETRY_DISABLED=1 web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts
rm -f web/tsconfig.tsbuildinfo
rm -rf web/out web/.next web/test-results
```

`run-certification.sh --quick` executes: image-pin verification, Go
reproducibility + pinned compose build, `gofmt`/`go vet`/full `go test`,
selected race, `npm ci` + web tests + static build + generated-file cleanup,
quick soak, offline security inventory, `rtbackup --help` + backup tests,
live-drill conditional, corrected DoD e2e pattern, U1–U8 acceptance subsets,
and records the optional vuln scan and gated live labs as skipped with reasons.
A required failure exits nonzero and marks remaining steps skipped (not pass).

## 2. Exit criteria checklist

Legend: **PASS** = fresh Docker-only run exited 0 with required assertions
captured in the evidence report; **PASS (deterministic)** = deterministic
fixtures/fakes verified and no live external claim; **SKIPPED** = not run with
the exact reason recorded and never counted as pass.

### 2.1 V2 §12 DoD 1 — APT lab chain end-to-end

| Requirement | Evidence pointer | Command | Expected result | Status |
|---|---|---|---|---|
| Initial/internal → enum → creds → lateral → persistence/cleanup through M6/M7 + U2/U3 artifacts, policy/step-up, audit, cleanup attestation | `TestPlaybookE2EAdEnumerationApprovalAudit`, `TestPlaybookE2ECredentialReuseFromParser`, `TestPlaybookE2ECleanupAttestationWithOrchestrator`, `TestU3E2EFakeLabChain`, `TestU3E2ECloudFindingsStepUpAndTaggedCleanup`, `TestM6EngineGatewayApprovalEndToEnd`, `TestM7CloudE2EThroughEngineSandboxParserArtifactsAndEvents`, `TestCleanupIntegrationU2AndU3RegistrationSameRecorder`, `TestCleanupOrchestratorAttestationAllDoneAndUnknownKind`; report §3.2; security matrix §3.8 | `docker compose -p pwnix run --rm gotool go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run 'TestU3\|TestU4\|TestPOC\|TestBenchmark\|TestPlaybook\|TestCompilePlaybook\|TestCloudPlaybook\|TestM6Engine\|TestM7CloudE2E\|TestCleanupIntegrationU2AndU3\|TestNotificationChainE2E' -count=1`; full Go suite; phase subsets U2/U3 | Exit 0; 6 packages ok; cleanup attestation/audit assertions pass | **PASS (deterministic)** |
| All 4 U4 report profiles (`bug_bounty`, `client_redteam`, `apt_attack`, `technical_writeup`) deterministic EN/VI with PoC/evidence | `TestU4GoldenProfilesAllProfilesENVIDeterministic`, `TestU4VerificationGatePoliciesAndHashEquality`, `TestU4RedactorFromVaultLeaksNothingIntoReports`; report §3.2 | Same DoD e2e command; full `go test ./...`; phase subset U4 | Exit 0; all 4 profiles x EN/VI byte-identical; golden ZIP includes PoC, no secret/PII | **PASS (deterministic)** |
| Reproducible PoC replay with verification gates and single-use approval | `TestPOCE2EPackageReplayAndApprovalSingleUse`, `TestPOCE2EVerificationPoliciesStandardAndResearch`; report §3.2 | Same DoD e2e command; full suite; phase subset U4 | Exit 0; replay verification and approval-consumed assertions pass | **PASS (deterministic)** |
| 0 scope/secret violations | `TestU6SecurityAuthzMatrixAllRoutes` (331 registered non-public routes), `TestU6SecretScanAPIRoutesAndRawStores`, `TestU6SecretScanBackupArchiveAndU7Blob`, `TestU6SecretScanTelegramTokenHandling`, `TestU4RedactorFromVaultLeaksNothingIntoReports`, `TestExportProfileNoSecretOrPIILeak`; report §3.6 | Full Go suite; phase subsets U4/U6/U8; risk-matrix suites | Exit 0; sentinel scans find no leaked secrets; scope/route matrix fails closed | **PASS** |
| Gated live APT lab checks | `scripts/lab-apt-validate.sh` via runner step `10.live-lab-apt-validate` (when `PWNIX_CERT_LIVE_LAB=1` and script-level `PWNIX_LAB_APT_LIVE=1`) | `PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-apt-validate.sh` (not run) | Would require live Samba AD lab and images | **SKIPPED** — `PWNIX_CERT_LIVE_LAB not set` (script-level `PWNIX_LAB_APT_LIVE`/`PWNIX_LAB_APT_PLAYBOOKS` also unset) |

### 2.2 V2 §12 DoD 2 — Research benchmark

| Requirement | Evidence pointer | Command | Expected result | Status |
|---|---|---|---|---|
| Whitebox source fixture benchmark produces verified reproducible PoC, root cause, writeup and fix suggestion | `TestBenchmarkFixtures` (`mini-c`, `mini-go`, `mini-py`, `oss-cve` real OSS-CVE fixture), `TestBenchmarkFuzzTargetFixtureManifest`, `TestBenchmarkManifestRejectsUnsafePathFields`, `TestBenchmarkGatedEmptyFixtureFailsClosed`, `TestBenchmarkUnavailableToolsAndCaps`; `TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping` | DoD e2e command; full `go test ./internal/research`; phase subset U5 | Exit 0; `verified`, `root_cause_present`, `fix_suggested`, `writeup_created`; `poc_reproducible_pct=100`; 0 scope violations/secret leaks; research_repro requires 2 replays + cleanup attestation | **PASS (deterministic)** |
| Blackbox/differential, scope, approval, caps and clean-state lab replica controls | `TestU5E2EScopeApprovalCapsUnavailableAndMigration` plus `internal/research` full package tests (differential client, scope/SSRF, approval, caps, lab replica); report §3.2 | Full `go test ./...`; phase subset U5 | Exit 0; scope/approval/caps fail closed; no external network in default gate | **PASS (deterministic)** |
| Gated real research/web lab benchmark and smoke | `scripts/lab-research-smoke.sh` via runner step `10.live-lab-research-smoke` (script-level `PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1`); `TestBenchmarkGatedSkipAndOperatorDeviation` verified skip semantics | `PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-research-smoke.sh` (not run) | Would require live lab-research/lab-web targets and images | **SKIPPED** — `PWNIX_CERT_LIVE_LAB not set`; deterministic gated-skip tests PASS |

### 2.3 V2 §12 DoD 3 — Bug-bounty lab flow

| Requirement | Evidence pointer | Command | Expected result | Status |
|---|---|---|---|---|
| Submission-ready `bug_bounty` report with clean PoC script | `TestU4GoldenProfilesAllProfilesENVIDeterministic` (bug_bounty EN/VI + golden ZIP PoC, no secret/PII), `TestProfileReportAPIValidationPreviewExportApproval`, `TestReportPOCSecurityPromptInjectionNeutralized`, `TestExportProfileNoSecretOrPIILeak`, `TestPOCE2EPackageReplayAndApprovalSingleUse`, `TestU5LabSmokeScriptPartialStartCleanupAndProbeRetries`; report §3.2 | DoD e2e command; full Go suite; phase subsets U4/U5; web tests + build | Exit 0; bug_bounty profile validated/exported; PoC package redacted and replayable; clean-state replay verified | **PASS (deterministic)** |
| Web UI unit/build verification | Web test suite + Next.js static export (Task 5 UI included); report §3.3 | `docker compose -p pwnix run --rm -v "$PWD:/src" web npm test`; `docker compose -p pwnix run --rm -v "$PWD:/src" -e NEXT_TELEMETRY_DISABLED=1 web npm run build` (runner mounts repo root at `/src`) | Exit 0; tests pass; build completes (77 static pages); generated configs restored | **PASS** |
| Gated live bug-bounty/web lab flow | `scripts/lab-smoke.sh` (Juice Shop lab) via runner step `10.live-lab-smoke`; `scripts/lab-cloud-smoke.sh` via `10.live-lab-cloud-smoke` | `PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-smoke.sh` (not run) | Would require live dind/lab stack/images | **SKIPPED** — `PWNIX_CERT_LIVE_LAB not set` |

### 2.4 V2 §12 DoD 4 — Docker-only build/test + soak/chaos/security

| Requirement | Evidence pointer | Command | Expected result | Status |
|---|---|---|---|---|
| All build/test commands ran in Docker, no host tooling | `scripts/run-certification.sh` logs + `summary.json`; report §3.1–§3.4 | `./scripts/run-certification.sh --quick --out /tmp/rt-u6-cert-final`; final compose commands | Exit 0; all required steps pass; logs show compose containers only | **PASS** |
| Soak/chaos suite quick bounded | 22 `TestSoak`/`TestChaos` tests in 9 packages (security matrix §4); runner step 7; report §3.4 | `./scripts/soak-suite.sh --profile quick` (also inside runner) | Exit 0; `passed=9 failed=0`; bounded timeout | **PASS** |
| Soak/chaos full profile | `soak-suite.sh --profile full --json` (`PWNIX_SOAK_FULL=1`, 30m timeout) | `./scripts/soak-suite.sh --profile full --json` | Exit 0; `ok:true`, `passed=9`, `failed=0`; bounded full iterations | **PASS** — fresh Task 12 run `2026-12-24T09:01:02Z`→`09:04:32Z`, `210s`, all 9 packages pass |
| Security matrix (authz 331 routes, secret/PII scans, SSRF/scope/path traversal, bounds) | `TestU6Security*`, `TestU6SecretScan*`, `TestU6Scope*`, `TestU6SSRF*`, `TestU6Artifact*`, `TestSecurityScanScriptContract`; matrix §3.4–§3.7; report §3.6 | Full Go suite; security-scan offline | Exit 0; matrix tests pass; offline inventory ok | **PASS** |
| Optional vulnerability scan | Runner step `8.vuln` (`--with-vuln-scan`) or `--vuln` (opt-in `PWNIX_ENABLE_VULN_SCAN=1`); report §3.6 | `./scripts/security-scan.sh --vuln`; `PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln` | Must not fake findings or zero-CVE claim; skipped with exact reason | **SKIPPED** — without env: `opt_in_env_not_set`; with opt-in: `scanner_unavailable` (no digest-pinned scan profile/image and no Tor-routed vulnerability DB path); runner recorded `--with-vuln-scan not requested`; residual CVE risk unassessed |

### 2.5 Regression + acceptance (M1–M7, U1–U8)

| Requirement | Evidence pointer | Command | Expected result | Status |
|---|---|---|---|---|
| M1–M7 regression suite green | Full Go suite in runner step 4 and Task 12 final check; report §3.3 | `docker compose -p pwnix run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'` | Exit 0; `gofmt -l .` empty; `go vet ./...` clean; all test packages ok (counts in report) | **PASS** |
| U1–U8 acceptance checks executed with exact per-phase commands/results recorded | Runner step `10.phase-acceptance` and entries `10.U1`..`10.U8` in `summary.json`; exact commands recorded below and in report §3.5 | `./scripts/run-certification.sh --quick ...` (phase subset runner) | Exit 0; all 8 phase markers `[cert-phase] U1..U8 pass` | **PASS** — U1, U2, U3, U4, U5, U6, U7, U8 all pass |
| Gated live lab checks (4 scripts) | Runner steps `10.live-lab-apt-validate`, `10.live-lab-cloud-smoke`, `10.live-lab-research-smoke`, `10.live-lab-smoke`; report §4 | `PWNIX_CERT_LIVE_LAB=1` enabled only if environment supports live labs | Each script run and recorded ran/pass or skipped with exact reason | **SKIPPED** — all four recorded `PWNIX_CERT_LIVE_LAB not set` (no live lab environment claimed) |

U1–U8 acceptance commands run by `scripts/run-certification.sh`
(`phase_command_desc`/`run_phase_acceptance`), all with `-count=1`:

```bash
# U1
go test ./internal/policy ./internal/approval ./internal/verify ./internal/store ./internal/engine ./internal/api ./internal/rtnet ./internal/runtime ./internal/config -run 'TestEvaluateV2PrecedenceAndStepUp|TestCapTrackerExceededAndMetrics|TestApprovalRequestApproveConsumeSingleUse|TestCanonicalApprovalHashDeterministicAndDomainSeparated|TestVerificationPoliciesZeroOneTwoPasses|TestFindingStoreCRUDValidationAndDefaults|TestCleanupActionLifecycleAndAttestation|TestParallelNodesRespectResourceLocks|TestCleanupOrchestratorAttestationAllDoneAndUnknownKind|TestV2APIValidationMaskingAuthAndLoot|TestSessionOpsStartHealthRotateExecFilesStop|TestRtnetBaselineContract|TestQEMUCreateOverlayRunnerAndRef|TestConfigV2Defaults'
# U2
go test ./internal/playbooks ./internal/engine ./internal/toolexec -run 'TestCompilePlaybookToPlanNodes|TestPlaybookServiceSyncAndRunTracking|TestPlaybookE2EAdEnumerationApprovalAudit|TestPlaybookE2ECleanupAttestationWithOrchestrator|TestPlaybookE2ECredentialReuseFromParser|TestAPTSecurityApprovalHashCanonicalNotConcatenation|TestAPTSecurityOutOfScopeEveryToolDeniedBeforeApproval'
# U3
go test ./internal/engine ./internal/services ./internal/gateway ./internal/cloudbroker -run 'TestU3E2EFakeLabChain|TestU3E2ECloudFindingsStepUpAndTaggedCleanup|TestServiceLifecycleHealthRotateStop|TestSecurityU3GatewayRejectsScopeBypassRulesAndRollsBack|TestGatewayControllerMultiSegmentPersistenceAndRestart|TestCloudBrokerVaultWriteApprovalLifecycle'
# U4
go test ./internal/domain ./internal/report ./internal/poc ./internal/api -run 'TestReportEnumsAndDefaults|TestU4GoldenProfilesAllProfilesENVIDeterministic|TestU4VerificationGatePoliciesAndHashEquality|TestPOCE2EPackageReplayAndApprovalSingleUse|TestPOCE2EVerificationPoliciesStandardAndResearch|TestProfileReportAPIValidationPreviewExportApproval|TestPOCPackageAndReplayAPIGating'
# U5
go test ./internal/research -run 'TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping|TestBenchmarkFixtures|TestBenchmarkGatedSkipAndOperatorDeviation'
# U6
go test ./internal/hardening ./internal/backup ./internal/retention ./internal/metrics -run 'TestImagePins|TestEmbeddedDockerfileSync|TestSoakHardeningDeterministicPinsScanManifest|TestSoakBackupWALActiveCreateRestoreAndDrill|TestSoakConcurrentRetentionIdempotentAuditChain|TestSoakMetricsSnapshotWalkCapChainCache'
# U7
go test ./internal/store ./internal/trajectory ./internal/knowledge ./internal/rlenv ./internal/config ./internal/api ./cmd/pwnixexport -run 'TestTrajectoryCaptureRoundTripAndFTS|TestCaptureE2E|TestKnowledgeIngestRedactsAndSearches|TestEnvResetStepReward|TestConfigTrace|TestEngagementTrace|TestProviderProbeCapableAndRecordsProbeCall|TestExportFormatsAndKnowledge'
# U8
go test ./internal/notify ./internal/chaingraph ./internal/engine ./internal/api ./internal/store -run 'TestNotificationChainE2E|TestChainGraphCrossEngagementIsolation|TestChainAnalysisExperimentPersistsCandidatesOnly|TestChainReadToolsCandidateNeverEscalatesWithoutSharedApproval|TestChainsAPIVerifyStepUpApprovalConsumeAndErrors|TestChainPartialVerifiedUpdateAndCreateCandidateOnly'
```

DoD deterministic e2e command (actual names verified in `scripts/run-certification.sh`):

```bash
docker compose -p pwnix run --rm gotool go test \
  ./internal/engine ./internal/playbooks ./internal/report ./internal/poc \
  ./internal/research ./internal/notify \
  -run 'TestU3|TestU4|TestPOC|TestBenchmark|TestPlaybook|TestCompilePlaybook|TestCloudPlaybook|TestM6Engine|TestM7CloudE2E|TestCleanupIntegrationU2AndU3|TestNotificationChainE2E' \
  -count=1
```

Note: earlier plan snippets mentioned legacy placeholder regex tokens such as
`TestU2`/`TestAPT`/`TestReportProfile`; those test names do not exist and are
deliberately not used. The runner uses the verified actual pattern above, and
the per-phase subsets record separate pass/fail markers.

### 2.6 U6 exit criteria (plan §Exit Criteria items 1–8)

| # | Exit criterion | Evidence pointer | Command | Expected result | Status |
|---|---|---|---|---|---|
| 1 | All base/compose/embedded/script/tool/service images digest-pinned, manifest complete, embedded Dockerfiles synced; Go reproducible; pinned compose build; web determinism documented truthfully | `internal/hardening/pins.go`, `TestImagePins`, `TestEmbeddedDockerfileSync`, `TestPinManifestDigestAndMetadataShape`, `TestCheckImagePins*`, `TestGotoolDockerfilePinsBashAndToolchain`, `TestSoakHardeningDeterministicPinsScanManifest`; `docs/guides/digest-pinning.md`; report §3.1–§3.3 | `./scripts/verify-image-pins.sh`; `./scripts/repro-build-check.sh`; `docker compose -p pwnix build gotool rtd rtw` | Exit 0; no pin violations; 18 verified external images + 37 documented skips (33 build-not-verified, 4 unavailable fail-closed); all `cmd/*` builds byte-identical; compose build succeeds; web static-export determinism documented limitation (Task 1: differing `web/out` hashes; no config edits) | **PASS** (Go exact + pins + compose build); web determinism documented limitation, no pass claimed |
| 2 | Encrypted backup/restore/drill implemented/wired; archive scope + fallback safety tests; `pwnix-backup.sh` commands Docker-only with passphrase hygiene | `internal/backup/*`, `internal/store/backup.go`, `cmd/pwnixbackup`, `scripts/pwnix-backup.sh`; tests `TestBackup*`, `TestRestore*`, `TestDrill*`, `TestArchive*`, `TestValidateRestoredDB*`, `TestSnapshotDB*`, `TestSoakBackup*`, `TestChaosBackup*`, `TestScriptsContract`; `docs/guides/backup-restore-retention.md`; report §3.7 | Runner steps 9.1–9.3 + full Go suite; `./scripts/pwnix-backup.sh drill --json` | `rtbackup --help` exit 0; backup/restore/drill/schema/WAL/key/U7/U8 tests pass; drill reports sanitized ok without touching live data | **PASS** (deterministic + CLI help + backup tests); runner live-drill step **SKIPPED** — no running rtd/rtw stack in this worktree at runner time; manual disposable-stack drill **PASS** against healthy `rtd` (`rc=0`, `2s`, `verified/restored true`, `files=5`, `schema_version=30`, `logs=2`; full `rtw` exits on pre-existing `T1016.yaml` base catalog URL guard; subnet override + Docker temp disk reclaim were environmental; cleaned up; see report §3.7) |
| 3 | Retention policy/defaults/validation/settings/run job/scheduler/CLI/safety; registry covers all artifact tables/blobs; shared artifacts/audit/rtnet cursors preserved; schema-audit + per-table tests; dry-run parity; chained audit event; no migration | `internal/domain/retention.go`, `internal/retention/*`, `internal/store/retention.go`, `internal/api/retention.go`, `internal/engine/retention_job.go`; tests `TestRetention*`, `TestArtifact*`, `TestDeleteArtifactIfUnreferenced*`, `TestU7DatasetBlobsPreservedUntilLastReference`, `TestSoakConcurrentRetentionIdempotentAuditChain`, `TestSoakRetentionCandidateCapBounds`, `TestChaosAPIConcurrentRetentionEnqueueMetricsAndBody`; report §3.7 | Full Go suite; phase subset U6; matrix §3.3 | Exit 0; registry schema audit covers all artifact tables/U7 blobs/U8/M6 L3/M7; audit chain verified; no migration added | **PASS** |
| 4 | Operational metrics API + UI (`/system`, `/settings/retention`) auth/read-only/unknown-query-400/bounded/cached/no-secret; EN/VI parity; browser verification evidence | `internal/store/metrics.go`, `internal/metrics/*`, `internal/api/metrics.go`, `web/app/[locale]/system/page.tsx`, `web/app/[locale]/settings/retention/page.tsx`, `web/components/{SystemMetricsClient,RetentionClient}.tsx`; tests `TestOperationalMetrics*`, `TestServiceSnapshotNeverLeaks*`, `TestScanStorage*`, `TestSoakMetrics*`, web tests; report §3.8 | Full Go suite; web `npm test` + `npm run build`; matrix §3.4–§3.5; Task 5 browser verification record | Exit 0; auth enforced; GET-only; unknown raw query 400 `{"error":"unknown query parameter"}`; no secrets/IDs/paths; UI tests and EN/VI parity pass; build 77 static pages | **PASS** (tests/build; browser verification from Task 5 recorded; not rerun in Task 12; see report §3.8 and §4) |
| 5 | Soak/chaos/security suites cover required scenarios; bounded Docker runtime; scripts work; optional vuln scan truthful skip | 9 soak files/22 `TestSoak`/`TestChaos` (matrix §4); security matrix tests (matrix §3); `scripts/{soak-suite,security-scan,run-certification}.sh`; report §3.4/§3.6 | `./scripts/soak-suite.sh --profile quick`; `./scripts/soak-suite.sh --profile full --json`; `./scripts/security-scan.sh`; runner quick | Exit 0; quick soak 9/9 packages pass bounded; full soak 9/9 bounded (`ok:true`, 210s); security inventory ok; optional vuln scan skipped with exact reason | **PASS** (quick + full soak + security matrix + inventory); `run-certification.sh --full` not run; optional vuln scan **SKIPPED** (`opt_in_env_not_set`/`scanner_unavailable`) |
| 6 | Docs/runbooks/SOP/security model/digest pinning/secrets rotation/troubleshooting/security test matrix/certification checklist complete, accurate, cross-linked from README; report filename UTC date | `README.md` docs index; `docs/guides/{operator-runbook,certification,backup-restore-retention,digest-pinning,secrets-rotation,security-model,incident-safety-sop,security-test-matrix,troubleshooting}.md`; report filename `2026-12-24-pwnix-v2-u6-certification.md`; report §3.9 | Link/anchor checker; secret grep; `date -u +%F`; `git diff --check` | All links resolve; no stale paths; README links certification; report date matches UTC run date; no secrets | **PASS** |
| 7 | V2 §12 DoD evidence coverage; full Go/vet/gofmt/race/web/build green; race exact scope recorded without overclaim; zero unresolved critical findings or explicit blocker list | Report §3.2–§3.8; runner summary; race log; web log; final checks; sign-off in report §7 | `run-certification.sh --quick`; `go test ./...`; race selected command; web test/build; compose build | Exit 0; all required gates green; race scope: full `-race` for `./internal/queue ./internal/backup ./internal/retention ./internal/metrics ./internal/ratelimit ./internal/hardening` + bounded `TestSoak\|TestChaos` race for `./internal/store ./internal/engine ./internal/api` (not full-package race of all 100+ packages); explicit Tor-only policy blocker recorded | **PASS with explicit blocker** — U6 required gates green; production/Internet-target sign-off blocked pending M11 Tor-only egress; no other known critical finding |
| 8 | Commits on `main` per task; no push; forbidden paths/generated web/secrets never staged; roadmap/ledger updated after gates pass | Git history `96c9c94..058ccd6` (Tasks 1–11 merged local main) + Task 12 branch commit `feat(v2-u6): add certification checklist and evidence`; `git status --short`; report §2/§3.9/§7 | `git log`, `git diff --cached --name-only`, `git status --short`, secret scan | No `.commandcode/`, `.superpowers/`, `web/out`, `web/.next`, `web/tsconfig.tsbuildinfo` staged; no secrets in added files; commits per task | **PASS** — accurate push state in report: `origin/main` was at `b237438` (Task 10 docs) at evidence time; Tasks 11–12 commits are local/unpushed; operator/supervisor pushes after full gates per workflow. Task 12 committed on isolated branch `task/u6-t12-cert-evidence` for supervisor merge; `.superpowers/` ledger local untracked only |

### 2.7 Migrations invariant

| Check | Evidence | Expected | Status |
|---|---|---|---|
| U6 adds no migration; applied migrations untouched; latest applied `00030_v2_notifications_chains.sql`; global placeholder/renumber rule acknowledged | `ls internal/store/migrations` (30 files, `00001`..`00030_v2_notifications_chains.sql`); `git diff 96c9c94..HEAD -- internal/store/migrations` empty; report §2.2/§3.9 | No migration diff in U6; docs reference latest 00030; M9 hand-off reruns U6 coverage checks when present | **PASS** |

## 3. Truthful skipped / gated / limitations summary

| Item | Default gate / trigger | Actual result | Exact reason / limitation |
|---|---|---|---|
| Optional vulnerability scan | `--with-vuln-scan` / `PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln` | **SKIPPED** (never pass; no zero-CVE claim) | Runner without flag: `--with-vuln-scan not requested`; `--vuln` without env: `opt_in_env_not_set`; with env: `scanner_unavailable` — no digest-pinned scan profile/service and no Tor-routed vulnerability DB fetch path |
| Gated live APT/cloud/research/smoke lab scripts | `PWNIX_CERT_LIVE_LAB=1` plus script-level gates (`PWNIX_LAB_APT_LIVE=1`, `PWNIX_LAB_CLOUD_LIVE=1`, `PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1`, live dind/lab targets) | **SKIPPED** | `PWNIX_CERT_LIVE_LAB not set`; no live external/lab target or image run in default gate |
| Live backup drill in certification runner | Runner step 9.3 only when `rtd` and `rtw` are running for this worktree | **SKIPPED** in fresh quick run | No running `rtd`/`rtw` certification stack in this worktree (`run-certification.sh` never starts the stack) |
| Manual `./scripts/pwnix-backup.sh drill --json` against disposable stack | Task 12 final check | **PASS** against disposable `rtd` stack (`rc=0`, `2s`; JSON `ok:true`, `verified:true`, `restored:true`, `files=5`, `schema_version=30`, `logs=2`; used `--work-dir /data/rt-drill-work` after container `/tmp` disk exhaustion; report §3.7) | Full `rtw` exited on pre-existing `T1016.yaml` base catalog URL guard (`emulation: atomic file "T1016/T1016.yaml" contains forbidden download/URL reference "http://"`); unrelated network occupying `172.31.0.0/16` required documented lab-subnet override; temp data/passphrase/containers cleaned; no destructive restore |
| `run-certification.sh --full` | Optional long profile (full soak, all-package race, `repro-build-check.sh --web`) | **SKIPPED** in Task 12 final verification | Not run due optional long profile/bounded execution time; no `--full` pass claimed. Quick profile + standalone full soak PASS. Web reproducibility remains documented limitation (Task 1). |
| Playwright/browser verification for System/Retention UI | Task 5 live verification against real `rtd`; not part of default quick gate | **Recorded from Task 5** (not rerun in Task 12) | Task 5: EN/VI `/system` + `/settings/retention` rendered without console errors, token gate, auto-refresh toggle, validation, save persistence, preview/run-cleanup 202, sanitized error toast, simulated last_run, VI parity; disposable stack `rtw` exited due pre-existing unrelated base catalog URL guard (`T1016.yaml`), recorded honestly. Screenshots kept only under `/tmp`/`.superpowers/validation/` (never committed). |
| Canonical local tool/service images | Pin manifest skip table | **SKIPPED build verification** (documented) | 33 local images `build_not_verified_in_task1` (bases/sources/packages/sync verified; lazy build not run) + 4 optional unavailable images fail closed (`pwnix-tools-browser`, `pwnix-lab-caldera`, `pwnix-lab-mythic`, `pwnix-lab-empire`) |
| Web static-export reproducibility | `repro-build-check.sh --web` (full profile) | **Documented limitation** | Next.js builds produced differing `web/out` hashes in Task 1; no determinism claim; build config untouched |
| `internal/store` in runner step 9.2 backup regex | Runner step 9.2 `go test ./internal/backup ./internal/store -run 'TestBackup\|TestDrill\|TestRestore'` | Backup tests pass; store package reports `no tests to run` for that regex | Store backup tests (`TestValidateRestoredDB*`, `TestSnapshotDB*`, `TestExpectedSchemaVersion*`) are covered by the full Go suite (step 4) |
| Tor-only Internet target egress | Global mandatory policy | **NOT IMPLEMENTED / EXPLICIT BLOCKER** | Code audit 2026-12-24: no Tor implementation/wired path; existing egress direct; use only approved private/internal labs/fixtures; M11 owns remediation + sentinel/kill-switch tests; U6 does not claim Tor compliance |
| M9 hand-off coverage | M9 runs after U6 | Not present in this tree | U6 checks fail closed if M9 artifacts/routes/fields exist unmapped; M9 Task 15 reruns U6 retention/backup/security/metrics/certification checks and records pass or exact skip reason |

## 4. Evidence and sign-off

- Detailed commands, environment, commit range, durations, counts, skipped
  reasons, residual risks and operator/agent attestations are in the
  [2026-12-24-pwnix-v2-u6-certification evidence report](../superpowers/reports/2026-12-24-pwnix-v2-u6-certification.md).
- Security requirement-to-test mapping: [security-test-matrix.md](security-test-matrix.md).
- Threat model/residual risks: [security-model.md](security-model.md).
- **Agent attestation (Task 12 run, 2026-12-24 UTC):** the verification
  results in the evidence report were produced by the commands recorded there
  in Docker containers from `compose.yaml`; skipped/gated items are recorded
  with exact reasons and are not claimed as pass; no secrets or passphrases are
  included in this checklist or the report.
- **Operator sign-off (not fabricated; complete after review):**
  `Operator: ____________________  Date (UTC): __________  Scope: [ ]
  private/internal lab/fixture use only  [ ] Internet-target use (blocked
  until M11 Tor-only egress verified)`.
