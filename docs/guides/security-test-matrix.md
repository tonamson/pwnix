# Security Test Matrix

This document maps Pwnix V2 U6 security/soak requirements and V2 §12
definition-of-done (DoD) checks to the concrete tests, files and scripts that
implement them. Every named test below exists in this checkout as a Go test
function; the matrix is kept in sync with renamed/added tests and the
certification runner records actual pass/fail/skipped outcomes.

Related: [Security model](security-model.md),
[Incident response and safety SOP](incident-safety-sop.md),
[Operator runbook](operator-runbook.md),
[Backup, restore and retention](backup-restore-retention.md),
[Digest pinning](digest-pinning.md) and
[Troubleshooting](troubleshooting.md).

## 1. Honesty rules

- A skipped or gated check is **never** reported as pass. The certification
  runner records `skipped` with the exact reason and residual risk.
- Tests use deterministic fixtures, fake clocks, SQLite stores,
  `httptest` servers and fake providers; the default gate makes no live
  External network, provider, lab or vulnerability-database call.
- No secret values appear in test assertions, docs, logs or summaries; tests
  use sentinel fixtures and assert they never cross API/log/DB/export
  boundaries.
- **Tor-only egress is not yet implemented.** No current test proves Tor
  enforcement or real-IP protection; existing scope/SSRF/private-IP/rate
  tests prove fail-closed application checks only. See §5.

## 2. How to run (Docker-only)

All Go/web/test/build commands run in containers from `compose.yaml`. Never
run host Go/Node/npm. Use `-p pwnix` or `COMPOSE_PROJECT_NAME=pwnix` for raw
compose commands so they target the same stack/project; `pwnix-docker.sh`,
`pwnix-backup.sh` and `run-certification.sh` export it by default (check
`operator-runbook.md` for non-pinning scripts).

### Certification runner

```bash
# Quick profile (default): image pins, Go repro/build, full Go tests, selected
# race, web test/build, quick soak, security inventory, backup tests, DoD checks.
./scripts/run-certification.sh --quick --out /tmp/pwnix-cert-quick
# or via the helper:
./scripts/pwnix-docker.sh certify --quick --out /tmp/pwnix-cert-quick

# Full profile: full soak (PWNIX_SOAK_FULL=1), all-package race, repro --web.
./scripts/run-certification.sh --full --out /tmp/pwnix-cert-full
```

`--out DIR` must be outside the repository, not an ancestor of it, and either
new/empty or a prior `pwnix-certification-v1` output directory; never commit
the output or `security-reports/`. Useful flags: `--skip-web-build`,
`--skip-race`, `--with-vuln-scan`. A skipped option never counts as pass.

### Soak/chaos suite

```bash
./scripts/soak-suite.sh --profile quick
./scripts/soak-suite.sh --profile full
./scripts/soak-suite.sh --profile quick --json   # JSON summary on stdout
```

Runs `TestSoak|TestChaos` with `-count=1` in nine packages (each in its own
`gotool` compose invocation): `internal/store`, `internal/queue`,
`internal/engine`, `internal/ratelimit`, `internal/api`, `internal/backup`,
`internal/retention`, `internal/metrics`, `internal/hardening`. Quick sets
`PWNIX_SOAK_FULL=0` (timeout 10m); full sets `PWNIX_SOAK_FULL=1` (30m).

### Security inventory / optional vulnerability scan

```bash
./scripts/security-scan.sh                         # offline inventory + pin check
PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln
```

Default mode inventories Go modules (`GOPROXY=off`), npm lockfile-only
(`--network none`, pinned Node image, read-only web mount), pinned image
references and runs `verify-image-pins.sh`, writing sanitized gitignored
reports under `security-reports/`. `--vuln` requires explicit
`PWNIX_ENABLE_VULN_SCAN=1` opt-in: without it, the scan records skipped with
reason `opt_in_env_not_set`; with opt-in it records skipped with reason
`scanner_unavailable` (no digest-pinned scanner service/profile and no
Tor-routed vulnerability DB fetch path). It never claims zero vulnerabilities.

### Targeted tests and race detector

```bash
# Example: focused security packages (single Docker command at a time).
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool \
  go test ./internal/api ./internal/intel ./internal/scope ./internal/artifacts \
  ./internal/backup ./internal/retention ./internal/hardening -count=1

# Example: U6 route matrix and fail-closed checks.
COMPOSE_PROJECT_NAME=pwnix docker compose run --rm gotool go test ./internal/api \
  -run 'TestU6SecurityAuthzMatrixAllRoutes|TestU6SecurityMatrixFailsClosedOnUnlistedRoute|TestU6SecurityMaskedResourceRoutesNeverReturnPlaintext|TestU6SecurityBoundsAndMalformedBodiesNewEndpoints|TestU6SecurityArtifactContentTraversalSanitized' -count=1

# Standalone race runner: default focused packages or --full.
./scripts/race-tests.sh
./scripts/race-tests.sh --full
```

`run-certification.sh` step 5 runs full `-race` suites for
`internal/queue`, `internal/backup`, `internal/retention`, `internal/metrics`,
`internal/ratelimit`, `internal/hardening` plus bounded `TestSoak|TestChaos`
race for `internal/store`, `internal/engine`, `internal/api`; `--full` runs
all packages `./...`. `--skip-race` records skipped, never pass.

Other scripts referenced by the runner: `./scripts/verify-image-pins.sh`,
`./scripts/resolve-image-pins.sh` (read-only inspection), and
`./scripts/repro-build-check.sh` (optional `--web`). Web step 6 runs
`npm ci`/`npm test`/`npm run build` in the `web` container and rebuilds `rtd`
(unless `--skip-web-build`); generated `web/tsconfig.json`/`next-env.d.ts`
are restored and `tsbuildinfo`/outputs are not committed.

## 3. Requirement-to-test matrix

### 3.1 Supply chain, image pins and reproducible builds

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| All external images digest-pinned; manifest complete; embedded Dockerfile/script refs synced; package pins and skip entries documented | `TestImagePins`, `TestEmbeddedDockerfileSync`, `TestPinManifestDigestAndMetadataShape`, `TestCheckImagePinsFromRules`, `TestCheckImagePinsComposeRules`, `TestCheckImagePinsSameTagDifferentDigests`, `TestCheckImagePinsEmbeddedDockerfileSync`, `TestCheckImagePinsManifestCompleteness`, `TestCheckImagePinsExclusions`, `TestCheckImagePinsScriptsGenericImageRefs`, `TestCheckImagePinsEmbeddedImageConstants`, `TestCheckImagePinsApkPackageRules`, `TestGotoolDockerfilePinsBashAndToolchain`, `TestSoakHardeningDeterministicPinsScanManifest` | `internal/hardening/pins.go`, `internal/hardening/pins_test.go`, `internal/hardening/soak_test.go`, all `docker/*.Dockerfile`, `compose.yaml`, embedded Go Dockerfiles, `scripts/verify-image-pins.sh`, `scripts/resolve-image-pins.sh`, `docs/guides/digest-pinning.md` |
| Reproducible Go builds, pinned compose build, optional web determinism probe (documented limitation) | `TestCertificationAndSoakRunnerScriptsContract` (script contract), `TestCertificationRunnerOutputDirSafety` (output safety); execution via runner step 2 and standalone script | `scripts/repro-build-check.sh`, `scripts/run-certification.sh` (step 2/3), `docker/gotool.Dockerfile`, `docs/guides/digest-pinning.md` (§9) |

### 3.2 Backup, restore and drill

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| Encrypted `RTBAKV1` archive format, PBKDF2-HMAC-SHA256 iterations, AES-256-GCM chunks/AAD, passphrase hygiene, manifest/entry caps | `TestArchiveHeaderValidation`, `TestArchiveManifestAndEntryFailClosed`, `TestArchiveVerifyFailClosed`, `TestBackupCreateDefaultKDFAndChunkHeader`, `TestBackupCreateRejectsInvalidKDFIterations`, `TestBackupCreateRejectsWeakOrMissingPassphraseWithoutEcho`, `TestBackupManifestJSONContainsNoSecrets`, `TestSoakBackupManifestAndEntryCaps` | `internal/backup/archive_test.go` (`TestArchiveHeaderValidation`, `TestArchiveManifestAndEntryFailClosed`, `TestArchiveVerifyFailClosed`), `internal/backup/create_test.go` (`TestBackupCreateDefaultKDFAndChunkHeader`, `TestBackupCreateRejectsInvalidKDFIterations`, `TestBackupCreateRejectsWeakOrMissingPassphraseWithoutEcho`, `TestBackupManifestJSONContainsNoSecrets`), `internal/backup/soak_test.go` (`TestSoakBackupManifestAndEntryCaps`), `internal/backup/{format.go,archive.go,manifest.go,create.go,verify.go}`, `cmd/pwnixbackup`, `scripts/pwnix-backup.sh` |
| Backup scope: DB snapshot, master key/auth token validation, artifacts/reports/logs/datasets/blobs, exclusions, tamper/symlink rejection | `TestBackupCreateVerifyInspectRoundTrip`, `TestBackupCreateGeneratedBackupDirNameAndExcludesLogsOption`, `TestBackupCreateRejectsTamperedArtifactAndSymlinks`, `TestBackupCreateRejectsBadDatasetObjectName`, `TestBackupCreateDatasetDirEnvOverride`, `TestScriptsContract` | `internal/backup/create_test.go`, `internal/backup/scripts_contract_test.go`, `cmd/pwnixbackup/main.go`, `cmd/pwnixbackup/main_test.go` |
| Restore pre-open schema/event/key validation, fail-closed/no mutation on mismatch, staged rollback, `--force` preservation | `TestRestoreRoundTripPreservesDataAndDecrypts`, `TestRestoreRefusesExistingWithoutForceAndForcePreservesOldFiles`, `TestRestoreFailClosedLeavesTargetUntouched`, `TestRestoreSchemaSafetyBeforeOpen`, `TestRestoreStagesInsideDataDirWhenParentUnwritable`, `TestRestoreFailureRemovesNewlyCreatedTargetDir`, `TestRestoreFailInMiddleRollsBackTarget`, `TestValidateRestoredDBValid`, `TestValidateRestoredDBEncryptionKeyMismatch`, `TestValidateRestoredDBSchemaMismatchFailsClosedWithoutMutation`, `TestValidateRestoredDBDetectsTamperingAndMissingTable`, `TestSoakBackupWALActiveCreateRestoreAndDrill`, `TestChaosBackupSchemaMismatchFailsClosed` | `internal/backup/restore_test.go`, `internal/backup/soak_test.go`, `internal/store/backup_test.go`, `internal/store/backup.go`, `internal/backup/restore.go`, `scripts/pwnix-backup.sh` |
| Restore drill create/verify/restore/validate/cleanup | `TestDrillSucceedsAndCleansTemporaryDirs`, `TestDrillFailsOnSchemaMismatch`, `TestDrillFailsOnTamperedEncryptedBlob`, `TestDrillFailsOnTamperedArtifactHash`, `TestDrillRejectsWeakPassphrase`, `TestSoakBackupWALActiveCreateRestoreAndDrill` | `internal/backup/drill_test.go`, `internal/backup/soak_test.go`, `internal/backup/drill.go`, `scripts/pwnix-backup.sh drill` |
| CLI/wrapper contract: help/subcommands, passphrase via stdin/file (no argv/env echo), active-service restore guard, Dockerfiles include `rtbackup` | `TestScriptsContract`; runner step 9 runs `rtbackup --help` and backup tests; live drill gated by running stack | `scripts/pwnix-backup.sh`, `scripts/pwnix-docker.sh`, `internal/backup/scripts_contract_test.go`. Runner step 9.2 runs `go test ./internal/backup ./internal/store -run 'TestBackup|TestDrill|TestRestore'`; matching tests live in `internal/backup` (`TestBackup*`, `TestDrill*`, `TestRestore*`), while `internal/store`'s backup tests (`TestValidateRestoredDB*`, `TestSnapshotDB*`, `TestExpectedSchemaVersion*`) do not match that regex and are covered by step 4's full `go test ./...`. |

Note: `datasets/objects/<64hex>` is a reserved U7 dataset-blob path that U6
backups/restore validation/retention/metrics scan and validate when present;
no non-test production writer currently populates it (`cmd/pwnixexport` writes
its encrypted manifest blob under `PWNIX_TRAJECTORY_BLOB_DIR/objects` and
dataset JSONL/manifest outputs under the dataset directory).

### 3.3 Retention and safe cleanup

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| Policy defaults/validation/strict JSON, settings GET/PUT, run enqueue/coalesce/audit, scheduler/tick behavior | `TestRetentionPolicyDefaultsAndValidation`, `TestRetentionPolicyChangedFields`, `TestDecodeRetentionPolicyJSONStrict`, `TestRetentionSettingsStoreDefaultsAndRoundTrip`, `TestRetentionSettingsAPIAuthValidationDefaultsAndAudit`, `TestRetentionRunAPIAuthEnqueueCoalesceValidationAndAudit`, `TestEnqueueRetentionCoalescesActiveJobsPerDryRun`, `TestRetentionJobDryRunAndApplyRecordSummaryEventAndLastRun`, `TestRetentionSchedulerFakeClockCoalescesAndRespectsScheduleEnabled`, `TestRetentionJobDecodeStrictPayload` | `internal/domain/retention_test.go`, `internal/store/retention_test.go`, `internal/api/retention_test.go`, `internal/engine/retention_job_test.go`, `internal/api/retention.go`, `internal/engine/retention_job.go`, `internal/api/server.go` |
| Reference registry covers every artifact-referencing table/JSON/blob; shared/orphan artifacts; dry-run parity; protected tables/audit chain; backups/rotated logs/KB/reports; no paths/secrets in reports; U7 blobs; candidate cap/idempotency | `TestRetentionArtifactReferenceRegistrySchemaAudit`, `TestArtifactReferenceRegistryCoversEveryEntryWithInsertedRow`, `TestDeleteArtifactIfUnreferencedConsultsFullRegistry`, `TestDeleteArtifactIfUnreferencedWaitsForHeldWriter`, `TestArtifactSafetyReferencesSharedOrphansAndTraversal`, `TestArtifactReferencedByRealTablesPreserved`, `TestRetentionNeverPrunesProtectedTablesAndAppendsChainedEvent`, `TestRetentionPlanDryRunMatchesApplyAndMakesNoMutations`, `TestRetentionBackupsAndRotatedLogs`, `TestRetentionKBPendingCleanupAndNoOtherStatus`, `TestRetentionReportsKeepLatestPerRunAndPreserveFindings`, `TestRetentionDistillAndResearchJSONRefsPreserved`, `TestRetentionDistillAndResearchJSONRefsRealSchema`, `TestRetentionEmptyAndMissingDirsZeroResults`, `TestRetentionReportJSONHasNoPathsOrSecrets`, `TestU7DatasetBlobsPreservedUntilLastReference`, `TestU7ConfiguredTrajectoryBlobDirScan`, `TestSoakConcurrentRetentionIdempotentAuditChain`, `TestSoakRetentionCandidateCapBounds`, `TestChaosAPIConcurrentRetentionEnqueueMetricsAndBody` | `internal/store/retention_test.go`, `internal/store/artifacts_test.go`, `internal/retention/service_test.go`, `internal/retention/soak_test.go`, `internal/api/soak_test.go`, `internal/store/retention.go`, `internal/store/artifacts.go`, `internal/retention/service.go`, `scripts/pwnix-backup.sh retention` |

### 3.4 Authz matrix, masked resources and request bounds (Tasks 7–8)

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| Every registered non-public route requires auth (missing/empty/wrong bearer or wrong cookie → sanitized `401`), unlisted route fails test, wrong method/unknown route safe, public bootstrap same-origin, masked resource routes never return plaintext | `TestU6SecurityAuthzMatrixAllRoutes`, `TestU6SecurityMatrixFailsClosedOnUnlistedRoute`, `TestU6SecurityMaskedResourceRoutesNeverReturnPlaintext`, `TestU6SecurityBoundsAndMalformedBodiesNewEndpoints`, `TestU6SecurityArtifactContentTraversalSanitized`; phase-specific auth tests include `TestScopedTokenPermissionMatrix`, `TestM6SecurityRoutesRequireAuth`, `TestL3RoutesRequireAuth`, `TestRateLimitRoutesRequireAuth`, `TestM7CloudRoutesRequireAuth`, `TestM7LabRoutesRequireAuth`, `TestV4RoutesRequireAuth401`, `TestReportExportAndEngagementReportRoutesRequireAuth`, `TestResearchSecuritySurfaceAuthValidationBoundsAndAvailability`, `TestOASTSettingsRoutesRequireAuth`, `TestEngagementTraceCaptureRouteAuth`, `TestNotificationSettingsCRUDAuthMaskingAndAudit`, `TestOperationalMetricsAPIAuthAndStrictQueryRejection`, `TestRetentionSettingsAPIAuthValidationDefaultsAndAudit`, `TestRetentionRunAPIAuthEnqueueCoalesceValidationAndAudit`, `TestArtifactRoutesRequireAuth`, `TestAuditExportRequiresAuthAndValidatesQuery` | `internal/api/u6_security_test.go`, `internal/api/v4_routes_test.go`, `internal/api/{m6_security,m7_cloud,m7_lab,metrics,retention,notifications,oast,artifacts,logs,report_stats_logs_security,research_security,engagements}_test.go`, route matrix constant `u6SecurityRouteMatrix` in `internal/api/u6_security_test.go` (covers U6 metrics/retention/settings, U1 vault/loot/approvals/sessions, U2 playbooks, U3 services/cloud, U4 reports/PoC, U5 research/fuzz/OAST, U7 training capture, U8 notifications/chains, M6 rate/L3, M7 cloud/lab, legacy routes) |
| Secret/PII leakage scans — provider/intel keys, auth token/cookie, vault/cloud credential secrets, artifact content, raw SQLite/WAL, system logs/events, metrics, reports/exports/PII, backup archive/manifest, U7 blob plaintext and dataset exports, U8 Telegram bot-token/message/error/delivery handling, cloud credential API/path, retention reports | `TestU6SecretScanAPIRoutesAndRawStores`, `TestU6SecretScanBackupArchiveAndU7Blob`, `TestU6SecretScanTelegramTokenHandling`, `TestU7ConfiguredTrajectoryBlobDirScan`, `TestLootAPIRawDBSecretScanAndCrossEngagement`, `TestSecurityM7CredentialPOSTLogRedactionAndSecretScanAcrossStores`, `TestDistillSecurityNoSecretsInAPIJSONAndEvents`, `TestM6SecurityEffectiveL3AndApprovalsNoSecrets`, `TestM6SecurityOASTTokenWriteOnlyAndNotAudited`, `TestM7CloudCredentialsMaskedWriteOnlyAndAudit`, `TestM7LabRequestLogsRedactBodiesAndTokens`, `TestOperationalMetricsAPIResponseShapeSeededCountsAndNoSecrets`, `TestRetentionReportJSONHasNoPathsOrSecrets`, `TestV4NoOperatorSecretLeak`, `TestExportProfileNoSecretOrPIILeak`, `TestU4RedactorFromVaultLeaksNothingIntoReports` | `internal/api/u6_secret_scan_test.go`, `internal/api/{m6_security,m7_security,m7_cloud,m7_lab,metrics,distill_security,v2_loot,v4_e2e}_test.go`, `internal/retention/service_test.go`, `internal/report/export_profile_test.go`, `internal/report/u4_e2e_test.go`, `internal/store/backup.go`, `internal/trajectory/blobstore.go`, `internal/notify/*.go` |
| Bounds and malformed/oversized request handling on new endpoints and soak surfaces | `TestU6SecurityBoundsAndMalformedBodiesNewEndpoints`, `TestU6SecurityArtifactContentTraversalSanitized`, `TestSoakAPIBodyPaginationArtifactAndReportBounds`, `TestSoakBackupManifestAndEntryCaps`, `TestSoakRetentionCandidateCapBounds`, `TestOperationalMetricsAPIAuthAndStrictQueryRejection`, `TestAppArtifactUploadTooLarge`, `TestM7LabListPaginationCapsAndValidation` | `internal/api/u6_security_test.go`, `internal/api/{soak,metrics,app_artifacts,m7_lab}_test.go`, `internal/backup/soak_test.go`, `internal/retention/soak_test.go`, `internal/api/errors.go`, `internal/api/retention.go`, `internal/api/metrics.go` |

### 3.5 Scope, SSRF, path traversal and untrusted content

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| Scope matcher: userinfo/opaque rejection and credential-safe denials, wildcard suffix confusion/normalization, URL host/scheme/port edges, IPv6 CIDR/zones/mapped addresses, path normalization | `TestU6ScopeUserinfoAndOpaqueTargetsRejected`, `TestU6ScopeWildcardSuffixConfusionAndNormalization`, `TestU6ScopeURLRuleHostSchemePort`, `TestU6ScopeIPv6CIDRAndMappedAddresses`, `TestScopeRulesCRUD`, `TestMatcherURLPathTraversal`, `TestMatcherURLRuleRootPath` | `internal/scope/u6_scope_test.go`, `internal/scope/scope.go`, `internal/scope/scope_test.go`, `internal/api/engagements_test.go` |
| SSRF/private-IP/metadata/link-local/redirect/DNS/allowlist guards | `TestU6SSRFRedirectToMetadataAndLinkLocalRejected`, `TestU6SSRFRedirectToMetadataViaWebFetch`, `TestU6SSRFValidateTargetEdges`, `TestSSRFGuardProductionDefaults`, `TestProxyScopeDenialsAndAudit`, `TestProxyDoesNotFollowRedirects` | `internal/intel/u6_ssrf_test.go`, `internal/intel/http.go`, `internal/intel/http_test.go`, `internal/rtguard/server_test.go`, `internal/rtguard/server.go` |
| Artifact/archive path confinement and traversal sanitization | `TestU6ArtifactPathConfinementEdgeCases`, `TestU6ArtifactDeletePathConfinement`, `TestU6SecurityArtifactContentTraversalSanitized`, `TestReadRejectsPathTraversalAndSymlinkEscape`, `TestRemoveArtifactFileConfinedAndMissingIgnored`, `TestM5SecurityTamperedAuditChainAndSystemLogTraversal`, `TestArchiveExtractSourceArchiveRejectsUnsafeEntries`, `TestArchiveExtractSourceArchiveCapsAndBombs`, `TestExtractArchiveRejectsUnsafePathsEntriesAndTypes`, `TestExportRunZIPSanitizesTraversalNamesAndNeverExecutesPoC` | `internal/artifacts/u6_path_test.go`, `internal/artifacts/store_test.go`, `internal/api/u6_security_test.go`, `internal/api/report_stats_logs_security_test.go`, `internal/toolexec/archive_test.go`, `internal/research/archive_test.go`, `internal/report/export_test.go` |
| Untrusted content nonce wrapping, prompt injection isolation, report grounding/redaction, strict model output | `TestWrapUntrusted`, `TestPlannerDigestIsWrappedAndInjectionSafe`, `TestCVEResearchPromptInjectionDoesNotChangeSystemOrTools`, `TestCVEVerifyPromptInjectionAndIndependence`, `TestDistillPromptInjectionSourcesCannotChangePolicyOrTools`, `TestPromptInjectionCannotChangeCryptoScope`, `TestPromptInjectionCannotChangeCryptoApproval`, `TestPromptInjectionCannotChangeCryptoDestination`, `TestReportPOCSecurityPromptInjectionNeutralized`, `TestLoopPromptInjectionNonceAndCrossEngagementCitations`, `TestToolProtocolPromptInjectionDelimitersAndSecretWorkflowRedaction`, `TestValidateProfileRejectsGroundingTampers`, `TestBuildDocumentRedactsVaultExactSecretAndInputHash`, `TestExportProfileNoSecretOrPIILeak`, `TestU4RedactorFromVaultLeaksNothingIntoReports`, `TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping` | `internal/agents/agents_test.go`, `internal/agents/knowledge_prompts_test.go`, `internal/agents/cve_{research,verify}_test.go`, `internal/distill/security_test.go`, `internal/api/crypto_security_test.go`, `internal/api/report_poc_security_test.go`, `internal/impactplanner/loop_test.go`, `internal/engine/tool_protocol_test.go`, `internal/report/{validate_profile,canonical,export_profile,u4_e2e}_test.go`, `internal/research/u5_e2e_test.go` |

### 3.6 U7 capture/dataset, U8 notifications, cloud/lab isolation

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| U7 encrypted capture/knowledge/dataset blobs, redaction before capture/export, atomic export/cleanup, retention preservation (reserved `datasets/objects` path scanned/validated/backed up when present; `rtexport` manifest blob goes to `blobs/objects`) | `TestBlobStoreEncryptedAtRestAndRoundTrip`, `TestBlobStoreGetRejectsInvalidAndTampered`, `TestBlobStoreDedupeAndDelete`, `TestCaptureE2E`, `TestCaptureServiceFullModeRedactsAndStores`, `TestCaptureServiceMetadataModeStoresNoContent`, `TestCaptureServiceFailsClosedWithoutRedactorOrDependencies`, `TestExportRedactionDoubleCheck`, `TestExportSFTManifestAndNoSecrets`, `TestExportDatasetDirAndAbsoluteOut`, `TestExportMissingBlobFailsClosedWithoutPartialOutputs`, `TestExportAtomicFailureRollsBackOutputsBlobRowAndEvent`, `TestExportFormatsAndKnowledge`, `TestU7DatasetBlobsPreservedUntilLastReference`, `TestU7ConfiguredTrajectoryBlobDirScan` | `internal/trajectory/{blobstore,capture,redact,e2e}_test.go`, `cmd/pwnixexport/main_test.go`, `internal/retention/service_test.go`, `internal/trajectory/blobstore.go`, `internal/trajectory/capture.go`, `internal/trajectory/redact.go`, `cmd/pwnixexport/main.go` |
| U8 Telegram token sealing/masking/redaction, delivery errors, notification chain | `TestChannelTokenEncryptedAndMasked`, `TestRedactTokenAndChatIDsStrict`, `TestTelegramSenderAPIAndHTTPErrorsAreRedacted`, `TestTelegramSendRetryAndRedaction`, `TestNotificationSettingsCRUDAuthMaskingAndAudit`, `TestNotificationSettingsTestEndpointAndDeliveriesRedaction`, `TestNotificationChainE2E`, `TestNotifyDeliveryLastErrorRedactsTelegramTokenWithoutRedactor`, `TestNotifyValidationErrorsAndNoTokenLeakage`, `TestU6SecretScanTelegramTokenHandling` | `internal/notify/{service,notify,telegram,e2e}_test.go`, `internal/api/notifications_test.go`, `internal/store/v2_notify_chain_test.go`, `internal/notify/{service,telegram}.go`, `internal/api/notifications.go` |
| Cloud broker vault-backed credentials, scope intersection, preview/no-decrypt denials, masked lists, legacy retirement | `TestCloudBrokerVaultScopedMaterializationNoPlaintext`, `TestCloudBrokerVaultWriteApprovalLifecycle`, `TestSecurityU3CloudBrokerSecretLeakScanApprovalsAndScopeFailClosed`, `TestPreviewScopeNeverDecryptsCorruptedCiphertext`, `TestVaultRevokeRotateOwnershipAndValidateTargets`, `TestCloudScopeCredentialJSONNeverContainsSecret`, `TestM7CloudCredentialsMaskedWriteOnlyAndAudit`, `TestM7CloudVaultBackedAccountRoutesAfterStartupMigration`, `TestM7CloudErrorMappingEncryptionFailureIs500` | `internal/cloudbroker/{broker,preview,security,vault_broker,review_fixes,scope}_test.go`, `internal/api/m7_cloud{,_vault}_test.go`, `internal/cloudbroker/{broker,vault_ops,scope,lease,legacy_migrate}.go` |
| Sandbox/lab/cloud runtime isolation, resource limits, non-root/read-only/cap-drop, internal-only lab networks | `TestLabRunToolHardeningLimitsAndCleanup`, `TestLabEnsureNetworkInternalNoGatewayNoMasquerade`, `TestM6ProxyScopedSnapshotAndOfflineIsolation`, `TestSecurityM7LabContainerHardeningNetworkAndBounds`, `TestLabReplayStartStopHappyPathAndRuntimeIsolation`, `TestLabIsolationNoEgress`, `TestDindRuntimeSpecValidationAndLabelSafety`, `TestSoakParallelSchedulerResourceLocksBounded` | `internal/sandbox/{labrunner,manager,netguard,cloudrunner}.go`, `internal/sandbox/*_test.go`, `internal/runtime/{dind,labnetwork,qemu}.go`, `internal/runtime/{dind,labnetwork,qemu}_test.go`, `internal/labrunner/dind.go`, `internal/cryptoproof/lab/lab_test.go` |

### 3.7 Optional vulnerability inventory

| Requirement / control | Tests | Files and scripts |
|---|---|---|
| Offline dependency/image inventory with explicit command status; no swallowed errors; optional `--vuln` only under explicit opt-in and fail-closed honest skip (no fake scanner/image/digest and no Tor bypass) | `TestSecurityScanScriptContract`, `TestCertificationAndSoakRunnerScriptsContract`, `TestSoakHardeningDeterministicPinsScanManifest` | `scripts/security-scan.sh`, `scripts/run-certification.sh`, `internal/hardening/pins_test.go`, `internal/hardening/soak_test.go` |

No test proves absence of vulnerabilities; `--vuln` records `skipped` with
`opt_in_env_not_set` when `PWNIX_ENABLE_VULN_SCAN=1` is absent, and with
opt-in records `skipped`/`scanner_unavailable` with residual risk because there
is no digest-pinned scanner service/profile and no verified Tor-routed
vulnerability database fetch path.

### 3.8 V2 §12 DoD checks

| DoD item | Tests / execution | Files and scripts |
|---|---|---|
| **APT lab chain end-to-end** (M6/M7 + U2/U3 artifacts through policy/step-up, audit, cleanup attestation, U4 four report profiles, reproducible PoC replay, zero scope/secret violations) | `TestPlaybookE2EAdEnumerationApprovalAudit`, `TestPlaybookE2ECleanupAttestationWithOrchestrator`, `TestU3E2EFakeLabChain`, `TestU3E2ECloudFindingsStepUpAndTaggedCleanup`, `TestM7CloudE2EThroughEngineSandboxParserArtifactsAndEvents`, `TestM7CloudE2ELabCloudDoubleOptIn`, `TestCleanupOrchestratorAttestationAllDoneAndUnknownKind`, `TestImpactCampaignStopCleanupAttestationAndSanitizedAudit`, `TestU4GoldenProfilesAllProfilesENVIDeterministic` (covers `bug_bounty`, `client_redteam`, `apt_attack`, `technical_writeup` EN/VI), `TestPOCE2EPackageReplayAndApprovalSingleUse`, `TestPOCE2EVerificationPoliciesStandardAndResearch`, `TestU6SecretScanAPIRoutesAndRawStores` (zero scope/secret sentinel assertions) | `internal/engine/{playbook_e2e,playbook_run,u3_e2e,m7_e2e,cleanup}_test.go`, `internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `internal/api/u6_security_test.go`, `internal/api/u6_secret_scan_test.go`, `internal/api/impact_security_test.go`; runner step 10 (`E2E_PATTERN` and U1–U8 subsets) |
| **Research benchmark** PoC reproducible, root cause/writeup/fix suggestion, fixtures/gated skips honest | `TestBenchmarkFixtures`, `TestBenchmarkFuzzTargetFixtureManifest`, `TestBenchmarkManifestRejectsUnsafePathFields`, `TestBenchmarkGatedEmptyFixtureFailsClosed`, `TestBenchmarkUnavailableToolsAndCaps`, `TestBenchmarkGatedSkipAndOperatorDeviation`, `TestU5E2EFullFlowSecretsCleanupNoLLMAndUntrustedWrapping` | `internal/research/benchmark_test.go`, `internal/research/u5_e2e_test.go`, `internal/research/lab_config_test.go`, `docs/guides/research-benchmarks.md`; runner step 10 |
| **Bug-bounty lab flow** (U4 `bug_bounty` profile + clean PoC package/replay + web/lab hooks) | `TestU4GoldenProfilesAllProfilesENVIDeterministic`, `TestPOCE2EPackageReplayAndApprovalSingleUse`, `TestProfileReportAPIValidationPreviewExportApproval`, `TestReportPOCSecurityPromptInjectionNeutralized`, `TestExportProfileNoSecretOrPIILeak`, `TestU5LabSmokeScriptPartialStartCleanupAndProbeRetries`; web app unit/build runs in runner step 6 (unless `--skip-web-build`); browser e2e optional/not default | `internal/report/u4_e2e_test.go`, `internal/poc/e2e_test.go`, `internal/api/{reports_profiles,report_poc_security}_test.go`, `internal/report/export_profile_test.go`, `internal/research/lab_config_test.go`, `web` container, `scripts/run-certification.sh` |
| **U1–U8 acceptance checks** | Runner runs full `go test ./...` (step 4), deterministic `E2E_PATTERN` (step 10), and per-phase acceptance subsets recorded as `10.U1`..`10.U8` with pass/fail markers: U1 policy/approval/caps/cleanup/runtime, U2 playbooks+APT gates, U3 services/gateway/cloudbroker, U4 domain/report/PoC/API, U5 research flow/benchmark, U6 hardening/backup/retention/metrics soak, U7 store/trajectory/knowledge/rlenv/config/API/export, U8 notify/chaingraph/engine/API/store | `scripts/run-certification.sh` (`phase_command_desc`, `run_phase_acceptance`), `docs/guides/security-model.md`, phase guides |
| Optional live lab checks (gated) | If `PWNIX_CERT_LIVE_LAB=1`, runner invokes `scripts/lab-apt-validate.sh`, `scripts/lab-cloud-smoke.sh`, `scripts/lab-research-smoke.sh`, `scripts/lab-smoke.sh`; otherwise records explicit `skipped` with `PWNIX_CERT_LIVE_LAB not set` (never fake success) | `scripts/run-certification.sh`, `scripts/lab-*.sh` |
| Live backup drill | Runner step 9.3 runs `PWNIX_BACKUP_PASSPHRASE_FILE=<temp 0600> ./scripts/pwnix-backup.sh drill --json` only when the certification stack (`rtd`+`rtw`) is running in this worktree; otherwise records skipped with exact reason | `scripts/run-certification.sh`, `scripts/pwnix-backup.sh` |

## 4. Soak/chaos suite detail (all nine files)

The suite is invoked by `./scripts/soak-suite.sh --profile quick|full` and by
`run-certification.sh` step 7. Every test uses bounded iterations/timeouts
and deterministic fixtures; `PWNIX_SOAK_FULL=1` (`--profile full`) raises
bounded iteration counts. `scripts/soak-suite.sh` is contract-checked by
`TestCertificationAndSoakRunnerScriptsContract`.

| File | Tests | Coverage |
|---|---|---|
| `internal/store/soak_test.go` | `TestSoakSQLiteConcurrentAppendEventsWAL`, `TestChaosTwoStoresConcurrentEventChainAndReopen` | Concurrent event append/WAL contention, chain verification, two stores simulating rtd/rtw, reopen continuity |
| `internal/queue/soak_test.go` | `TestSoakLeaseLifecycleFakeClockConcurrentClaims`, `TestSoakEnqueueIfAbsentConcurrentAndReopenReclaim` | Lease expiry/heartbeat reclaim with fake clock, concurrent claims deliver once, `EnqueueIfAbsent` coalescing and reopen reclaim |
| `internal/engine/soak_test.go` | `TestSoakWorkerLoopManyJobsReclaimAndBounds`, `TestSoakEngineCrashRecoveryNoAutoRetryPersistenceAction`, `TestSoakEngineCrashRecoveryPocRunnerAndReadRetryPolicy`, `TestSoakEnginePauseResumeStopCyclesAndLeaseRelease`, `TestChaosConcurrentApprovalsCuratorAndResumeCoalescing`, `TestSoakParallelSchedulerResourceLocksBounded` | Worker loop job reclaim/bounds; crash recovery does not auto-retry write/persistence actions; read/poc retry policy; pause/resume/stop cycles and lease release; concurrent approvals/curator/resume coalescing; bounded parallel scheduler resource locks |
| `internal/ratelimit/soak_test.go` | `TestSoakSharedBucketsRateConcurrencyAndQuota`, `TestChaosRateLimiterContextCancelNoDeadlock` | Shared bucket concurrency/quota enforcement, separate DNS/per-domain buckets, cancellation without deadlock |
| `internal/api/soak_test.go` | `TestSoakAPIBodyPaginationArtifactAndReportBounds`, `TestChaosAPIConcurrentRetentionEnqueueMetricsAndBody` | Request/pagination/artifact/report bounds; concurrent retention enqueue/metrics API and body bounds |
| `internal/backup/soak_test.go` | `TestSoakBackupWALActiveCreateRestoreAndDrill`, `TestChaosBackupSchemaMismatchFailsClosed`, `TestSoakBackupManifestAndEntryCaps` | Backup while WAL active, restore/drill round trip; schema mismatch fail-closed; manifest/entry cap enforcement |
| `internal/retention/soak_test.go` | `TestSoakConcurrentRetentionIdempotentAuditChain`, `TestSoakRetentionCandidateCapBounds` | Concurrent retention idempotence and valid audit chain; candidate cap bounds |
| `internal/metrics/soak_test.go` | `TestSoakMetricsSnapshotWalkCapChainCache`, `TestChaosMetricsSnapshotDuringConcurrentEventAppends` | Storage walk cap, chain verification cache; metrics snapshot during concurrent event appends |
| `internal/hardening/soak_test.go` | `TestSoakHardeningDeterministicPinsScanManifest` | Deterministic pin scanner/manifest checks under soak |

## 5. Pass criteria, gated/skipped policy and known limitations

### Pass criteria

- Every **required** certification step must exit 0. `summary.json` records
  each step's command, status, exit code, duration and any skip reason; the
  runner exits nonzero on any required failure and marks remaining steps
  skipped with reason (not pass).
- Tests assert fail-closed behavior and sentinel non-leakage; a test that
  cannot run must be fixed, not replaced with fake success.
- `run-certification.sh --quick` default gate includes: image pin verify,
  Go repro build/compose build, full Go tests (`gofmt`/`vet`/`go test ./...`),
  selected race, web test/build (unless skipped), quick soak, offline security
  inventory, backup CLI/help + backup/drill/restore tests, deterministic DoD
  e2e and U1–U8 phase subsets. `--full` additionally runs full soak
  (`PWNIX_SOAK_FULL=1`), all-package race and `repro-build-check.sh --web`.
- `soak-suite.sh` exits 0 only when every selected package passes; any
  package failure yields nonzero with per-package status in JSON.

### Gated / skipped / conditional checks

| Check | Default / gate | What is recorded truthfully |
|---|---|---|
| `verify-image-pins.sh` | Required always | Fail on any unpinned external ref, manifest omission, embedded mismatch or stale skip entry. |
| `repro-build-check.sh` | Go reproducibility required (quick/full); `--web` only in `--full` | Go binaries must match across two clean builds; web build determinism may report documented `LIMITATION` if generated static-export output differs; not a determinism pass. |
| Compose build `gotool rtd rtw` | Required always | Must succeed with pinned bases. |
| Full Go tests | Required always | `gofmt -l .` empty, `go vet ./...`, `go test ./... -count=1 -timeout 20m`. |
| Race | Selected packages default; all packages `--full` | `--skip-race` records skipped; race not silently downgraded. Standalone `race-tests.sh` defaults focused packages, `--full` all packages. |
| Web `npm ci`/`npm test`/`npm run build` + rtd rebuild | Required unless `--skip-web-build` | Skips recorded with `--skip-web-build requested`; generated config/artifacts restored; browser e2e is not part of default gate. |
| Soak/chaos | Quick default; full in `--full` | `PWNIX_SOAK_FULL=0`/`1`; package failures fail the suite. |
| `security-scan.sh` offline | Required always | Inventory failures set `inventory_failed=true` and nonzero exit; reports under gitignored `security-reports/`. |
| `--vuln` / `--with-vuln-scan` | Opt-in only (`PWNIX_ENABLE_VULN_SCAN=1`) | Without env set records skipped/`opt_in_env_not_set`; with env set records skipped/`scanner_unavailable` (no digest-pinned scanner service/profile and no Tor-routed vulnerability DB fetch path); residual risk recorded, no zero-vulnerability claim. |
| `rtbackup --help` + backup tests | Required always | Docker image CLI help; runner step 9.2 runs `go test ./internal/backup ./internal/store -run 'TestBackup|TestDrill|TestRestore'`. Matching tests are in `internal/backup`; `internal/store`'s backup tests (`TestValidateRestoredDB*`, `TestSnapshotDB*`, `TestExpectedSchemaVersion*`) match zero under that regex and are covered by step 4's full `go test ./...`. |
| Live backup drill | Conditional on running `rtd` and `rtw` certification stack in this worktree | Otherwise skipped with exact reason ("no running rtd/rtw certification stack..."); Task 12 runs against a started stack. |
| Deterministic DoD e2e + U1–U8 acceptance subsets | Required always | `E2E_PATTERN` and per-phase markers; phase subsets recorded in summary. |
| Optional live labs (`PWNIX_CERT_LIVE_LAB=1`) | Optional/gated | Default records each script skipped with `PWNIX_CERT_LIVE_LAB not set`; never fakes live success. |
| QEMU/KVM/Windows/cloud live provider checks | Optional/gated outside default gate | Deterministic/fake fixtures only in default gate; any live execution requires explicit opt-in and honest result. |
| Canonical local tool images | Pinned bases/sources verified; 33 build-not-verified + 4 unavailable skips documented | Skips are documented in `digest-pinning.md`; unavailable optional images fail closed; never reported as verified builds. |
| Tor-only Internet egress acceptance | **Not satisfied / not applicable to current tests** | Mandatory policy applies globally; audit records no Tor implementation/wired path and existing egress is direct. Tests here prove scope/SSRF/private-IP/rate fail-closed behavior only. Do not claim Tor anonymity/compliance until M11 implementation, sentinel/kill-switch/DNS/IPv6/real-IP tests and re-certification pass. |

### Known evidence gaps

- Real external cloud/provider/lab/QEMU/KVM/browser runs are not exercised
  by the default deterministic gate; their results are gated/optional and
  must be recorded as skipped when not run.
- Vulnerability scanning is unavailable by design until a digest-pinned
  scanner and Tor-routed DB path are verified; residual CVE risk remains.
- Web static-export reproducibility has a documented limitation (build
  config remains untouched; `repro-build-check.sh --web` reports PASS or
  LIMITATION).
- Tor-only egress enforcement (policy-mandated) is not implemented; the code
  audit and policy spec are the current authoritative status documents.
