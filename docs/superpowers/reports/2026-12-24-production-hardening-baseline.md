# Production Hardening Baseline — Execution-Time Contract Gate and Coverage Inventory

- **Report date (UTC):** 2026-12-24 (computed at execution with `date -u +%F`; filename is
  `2026-12-24-production-hardening-baseline.md`).
- **Task:** Production Hardening Task 1 — execution-time contract gate, U6 coverage
  inventory and baseline report.
- **Plan:** `docs/superpowers/plans/2026-12-19-pwnix-production-hardening.md` Task 1.
- **Addendum:** `docs/superpowers/specs/2026-12-19-pwnix-production-hardening-addendum.md`.
- **Worktree/branch:** `/Volumes/Code/Opensource/rt-research-wt-ph-t1` on
  `task/ph-t1-baseline` (base `main@ce3994a`; no push/merge/amend; Task 1 adds only
  `internal/ops/doc.go`, `internal/ops/contract_test.go`, and this baseline report —
  no application code or schema change).
- **Network/target egress:** none. Task 1 ran no target, Internet, LLM, lab, or cloud
  request. Go test/verification ran in the pinned `gotool` image with `--network none`
  (serialized through the shared Docker lock). The mandatory Tor-only egress policy is
  not implemented on this tree; see Residuals and Tor-only policy note below and the
  Gap register hand-off to M11.

## 1. Planning HEAD

- **Plan planning HEAD:** `320047c` (`docs(v3): record tiered lazy mobile and desktop
  tooling strategy`), as recorded in the production hardening plan/addendum. It is an
  ancestor of the execution base, not the execution HEAD.
- **Actual execution base / main HEAD:** `ce3994a` (`docs(u6): mark task 12
  certification complete and finalize U6 counts`), which is also `origin/main` and
  `main` at execution. The worktree branch `task/ph-t1-baseline` starts at `ce3994a`.
- **U6 base before merge:** `96c9c94` (parent of U6 Task 1 merge).
- **U6 status:** **Tasks 1–12 COMPLETE / merged** (12/12); fresh Docker-only quick
  certification passed with 6 truthful skips; U6 evidence report is
  `docs/superpowers/reports/2026-12-24-pwnix-v2-u6-certification.md`; certification
  checklist is `docs/guides/certification.md`.
  - Task 1 digest pinning/repro builds: merge `7c6e816` (`06f6b66`, `56d468a`,
    `4fc025c`), status docs `481cfb5`.
  - Task 2 encrypted backup/restore/drill: merge `308755d` (`05535f9`, `f70a3d8`),
    status docs `1e15ac5`.
  - Task 3 retention: merge `bd18d7c` (`1b3dd8e`, `c628e0d`), status docs `7ee20ab`.
  - Task 4 metrics: merge `bd03163` (`33f9d96`), status docs `7658292`.
  - Task 5 System/retention UI: merge `f49f763` (`8b30a1e`), status docs `08288cf`.
  - Task 6 operator scripts/wiring: merge `08e966a` (`046f1ab`, `8cd5470`), status
    docs `a0c5969`.
  - Task 7 soak/chaos suite: merge `3c9ab0e` (`b72ef58`, `fce85dc`), status docs
    `9f09339`.
  - Task 8 security matrix/scans: merge `f7e842a` (`2171d5d`, `59198a0`), status docs
    `83e7cf9`.
  - Task 9 certification/soak runners/race: merge `0207de1` (`da9a8fa`, `54cd40e`),
    status docs `08b2551`.
  - Task 10 operator runbooks/docs: merge `1f85c71` (`cee8400`, `fc481a4`), status docs
    `b237438`.
  - Task 11 security model/SOP/matrix: merge `085f847` (`5f141c4`, `8631f71`), status
    docs `058ccd6`.
  - Task 12 certification checklist/evidence: `c14feef` (branch
    `task/u6-t12-cert-evidence`), merge `c514ba3`, finalize docs `ce3994a`.
  - Intermediate docs commits: `5741cd6` (Tor-only egress audit), `d69a01d` (Docker
    fallback persistent cache documentation).
- **U6 residual / sign-off:** U6 gates PASS but production/Internet-target sign-off is
  **BLOCKED** by the unimplemented mandatory Tor-only egress policy (audit
  `docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`, policy
  `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`). U6 sign-off is
  limited to private/internal lab and fixture use until M11 lands Tor wiring and a
  re-certification passes. No Tor implementation exists (`internal/tor` absent).
- **Earlier milestone contracts consumed by this plan:** V3 is COMPLETE/ACCEPTED 13/13
  (CLOSED 2026-12-21); V4 is COMPLETE/ACCEPTED 16/16 (CLOSED 2026-12-20); V5 is
  14/14 COMPLETE (Task 14 merged `f0ab7f0`; acceptance report
  `docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md`); U4 is COMPLETE/ACCEPTED
  11/11 (CLOSED 2026-12-21, merge `942ec1a`, migration `00028_v2_u4_reports.sql`); U7 is
  9/9; U8 is 9/9; U6 is 12/12. Production Hardening is not started before this Task 1.
- **Migration baseline at execution:** 30 contiguous migrations, latest
  `00030_v2_notifications_chains.sql`; no U6 migration; next free number is `00031`.
- **Docker/cache/toolchain used for Task 1:** `rt-research-wt-u6-t6-gotool:latest`
  (Go 1.26.12) as `docker run --rm --network none` with persistent
  `rt-research-go-mod` and `rt-research-go-build` volumes; all Docker invocations were
  serialized one at a time through
  `/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh`.
  No host Go/Node/npm was used for final verification. Host commands were read-only
  inventory (`git`, `ls`, `rg`, `python3` summary of compose JSON) and file edits.

## 2. U6 contracts

All names below are actual exports/commands at `main@ce3994a`, not plan placeholders.

### 2.1 `internal/hardening` (pinning, manifest, verification)

- Package: `pwnix/internal/hardening`, source `internal/hardening/pins.go`.
- Exported types:
  - `PinViolation{Path string; Line int; Ref string; Reason string}`
  - `ImagePin{Name, Tag, Digest, VerifiedAt, Source string}`
  - `EmbeddedConstant{Name, File, Kind, RepoDockerfile string; BaseDigests []string; Digest string}`
  - `CanonicalImage{ImageRef, Dockerfile, EmbeddedConst, BuildStatus, BuildSource, SkipReason, CapabilityTest, VerifiedAt string}`
  - `SkipEntry{Name, Reason, CapabilityTest string}`
  - `PackagePin{Image, Package, Version string}`
  - `PackageLimitation{Path, Reason string}`
  - `PinManifest{Images []ImagePin; Dockerfiles []string; Embedded []EmbeddedConstant; Canonical []CanonicalImage; Skips []SkipEntry; PackagePins []PackagePin; PackageLimitations []PackageLimitation}`
- Exported variable/functions:
  - `DefaultPinManifest = buildDefaultPinManifest()` (all digests registry-verified
    2026-12-23 per source comment; base digests include alpine 3.22, golang 1.26-alpine,
    node 24-alpine, docker 29-dind, debian bookworm-slim, node 24.22.1-bookworm-slim,
    python 3.12-slim-bookworm, playwright 1.66.1-noble, foundry v1.4.1, solana v1.18.26,
    bitcoin 28.0, localstack 4.0.3, gradle 8.9-jdk17, Juice Shop, WebGoat,
    WrongSecrets, OWASP Benchmark, DVWA).
  - `CheckImagePins(repoRoot string) ([]PinViolation, error)`
  - `ExtractEmbeddedString(repoRoot, relFile, constName string) (string, error)`
  - `PinManifestJSON() ([]byte, error)`
- Tests: `TestCheckImagePinsFromRules`, `TestCheckImagePinsComposeRules`,
  `TestCheckImagePinsSameTagDifferentDigests`, `TestCheckImagePinsEmbeddedDockerfileSync`,
  `TestCheckImagePinsManifestCompleteness`, `TestCheckImagePinsExclusions`,
  `TestImagePins`, `TestEmbeddedDockerfileSync`, `TestPinManifestDigestAndMetadataShape`,
  `TestCheckImagePinsScriptsGenericImageRefs`, `TestCheckImagePinsEmbeddedImageConstants`,
  `TestCheckImagePinsApkPackageRules`, `TestSecurityScanScriptContract`,
  `TestGotoolDockerfilePinsBashAndToolchain`, `TestCertificationAndSoakRunnerScriptsContract`,
  `TestCertificationRunnerOutputDirSafety`, `TestSoakHardeningDeterministicPinsScanManifest`.
- U6 evidence report records 18 verified external image refs, 33 build-not-verified
  canonical local skips and 4 optional unavailable skips (37 documented skip entries);
  no scanner/scan profile image exists. There is no `internal/hardening/verify.go` or
  `hardening.Verify` symbol; verification is `CheckImagePins` plus the script wrapper.

### 2.2 `internal/backup` and `cmd/pwnixbackup`

- Package `pwnix/internal/backup`:
  - `Options{DataDir, OutPath, BackupDir string; Passphrase []byte; KDFIterations int;
    IncludeLogs bool; Now func() time.Time}` and
    `Create(ctx, Options) (Manifest, error)`.
  - `VerifyOptions{}`; `Inspect(ctx, archivePath string, passphrase []byte) (Manifest, error)`;
    `Verify(ctx, archivePath string, passphrase []byte, VerifyOptions) error`.
  - `RestoreOptions{ArchivePath, DataDir string; Passphrase []byte; Force bool; Now func() time.Time}`;
    `RestoreSummary`; `Restore(ctx, RestoreOptions) (RestoreSummary, error)`;
    sentinel errors aliased from `store` (`ErrSchemaMismatch`, `ErrEncryptionKeyMismatch`,
    `ErrEventChainInvalid`, `ErrIntegrityCheckFailed`).
  - `DrillOptions{DataDir string; Passphrase []byte; WorkDir string; Now func() time.Time}`;
    `DrillSummary` (`Verified`, `Restored`, `Files`, `TotalBytes`, `SchemaVersion`,
    `EventCount`, `ProviderKeysDecrypted`, `NotificationChannelsDecrypted`,
    `DatasetBlobsDecrypted`, `Artifacts`, `Reports`, `Logs`);
    `Drill(ctx, DrillOptions) (DrillSummary, error)`.
  - Manifest/format exports: `ManifestSchemaVersion=1`, `ToolVersion="pwnix-rtbackup/1"`,
    size caps `MaxEntryBytes=2 GiB`, `MaxArchiveBytes=16 GiB`, `MaxManifestBytes=16 MiB`,
    `MaxArchiveEntries=200000`; `Entry`, `Manifest`; kind constants `database`,
    `master_key`, `auth_token`, `artifact`, `report`, `log`, `dataset`, `file`;
    format constants `DefaultKDFIterations=210000`, `MinKDFIterations=10000`,
    `MaxKDFIterations=10000000`, `DefaultChunkSize=1 MiB`, `MinChunkSize=1024`,
    `MaxChunkSize=16 MiB`; archive errors `ErrInvalidPassphrase`, `ErrInvalidArchive`,
    `ErrCorruptArchive`, `ErrArchiveExists`, `ErrInvalidPath`, `ErrManifestInvalid`,
    `ErrUnexpectedEntry`, `ErrDuplicateEntry`, `ErrSymlinkEntry`, `ErrEntryTooLarge`,
    `ErrHashMismatch`, `ErrSizeMismatch`, `ErrTargetExists` (AES-256-GCM chunked archive,
    PBKDF2-derived key, manifest with SHA-256/size/kind per entry).
- CLI `cmd/pwnixbackup/main.go` (binary `rtbackup`/`pwnixbackup`):
  - Global `--json`; subcommands `create`, `verify`, `restore`, `drill`, `retention`,
    `help`; `rtbackup --help` and `rtbackup help <subcommand>`.
  - Passphrase flags common: `--passphrase-file`, `--passphrase-stdin` (never argv/env
    value; `PWNIX_BACKUP_PASSPHRASE_FILE` supported via getenv).
  - `create`: `--data-dir`, `--out`, `--backup-dir`, `--force`, `--include-logs`
    (default true), `--kdf-iterations` (default 210000, min 10000).
  - `verify <archive>`: passphrase flags only.
  - `restore <archive>`: `--data-dir`, `--force` (preserves existing managed entries
    under `.restore-old-<UTC>/`), passphrase flags.
  - `drill`: `--data-dir`, `--work-dir`, passphrase flags.
  - `retention`: `--data-dir`, `--backup-dir`, `--log-dir`, `--dataset-dir`,
    `--trajectory-blob-dir`, `--dry-run` (default), `--apply`, `--json`.
  - Note: `export`, `list` and `token rotate` are script-level `scripts/pwnix-backup.sh`
    and `scripts/pwnix-docker.sh` behaviors, not Go CLI subcommands.

### 2.3 `internal/retention`

- `internal/domain/retention.go`:
  - `RetentionPolicy{ArtifactsOrphanDays int, BackupKeepCount int, BackupMaxAgeDays int,
    LogsMaxAgeDays int, KBPendingDays int, ReportDays int, ScheduleEnabled bool}`.
  - `DefaultRetentionPolicy()` = `{ArtifactsOrphanDays:30, BackupKeepCount:7,
    BackupMaxAgeDays:30, LogsMaxAgeDays:30, KBPendingDays:0, ReportDays:0,
    ScheduleEnabled:true}`; `MaxRetentionDays=3650`, `MaxRetentionKeepCount=100`;
    `Validate()`, `Equal()`, `ChangedFields()`, `DecodeRetentionPolicyJSON()`.
- `internal/retention`:
  - `policy.go`: events `EventRetentionCompleted="retention_completed"`,
    `EventRetentionSettingsUpdated="retention_settings_updated"`,
    `EventRetentionRunRequested="retention_run_requested"`; exported
    `ValidatePolicy(domain.RetentionPolicy) error`,
    `LoadPolicy(ctx,*store.Store) (domain.RetentionPolicy,error)`,
    `DecodeLastRun(raw string) *Report`.
  - `service.go`: `Report` JSON fields (`dry_run`, `artifacts_rows_deleted`,
    `artifact_files_deleted`, `artifact_bytes_deleted`, `orphan_files_deleted`,
    `orphan_bytes_deleted`, `dataset_blob_files_deleted`, `dataset_blob_bytes_deleted`,
    `backups_deleted`, `backups_kept`, `logs_deleted`, `kb_entries_deleted`,
    `report_items_deleted`, `skipped_referenced`, `errors`, `started_at`, `finished_at`);
    `Service{Store *store.Store, Artifacts *artifacts.Store, DataDir, LogDir, BackupDir,
    DatasetDir, TrajectoryBlobDir string, Now func() time.Time, MaxCandidates int}`;
    methods `Plan(ctx, policy) (Report,error)`, `Run(ctx, policy, dryRun) (Report,error)`,
    `AppendCompletedEvent(ctx, report) error`.
- Store settings/keys (`internal/store/retention.go`): `RetentionPolicySettingKey =
  "retention_policy"`, `RetentionLastRunSettingKey = "retention_last_run"`,
  `RetentionPolicyRecord`, `GetRetentionPolicy`, `PutRetentionPolicy`,
  `GetRetentionLastRun`, `PutRetentionLastRun`; `ArtifactReferenceColumn`,
  `ArtifactReferenceRegistry()` includes `target_evidence.artifact_id`,
  `target_evidence.source_ref`, `target_evidence.provenance_json`, `evidence_exemptions.artifact_id`,
  `evidence_custody_entries.artifact_id/artifact_sha256/metadata_json`, plus U7/U8/M6/M7
  columns; `ArtifactReferenced`, `ArtifactReferencedConn`,
  `ArtifactReferencedForEvidencePurge`, `DeleteUnreferencedArtifactRow` etc.
  Retention never prunes protected evidence/artifact/blob/notification/cloud-credential
  tables; apply appends a hash-chained completion event.
- Job/scheduler/wiring: `internal/engine` job kind `JobKindRetention = "retention"`;
  `RetentionJobPayload{DryRun bool}` strict JSON; `Engine.EnqueueRetention(ctx, dryRun)`
  coalesces active jobs with the same `dry_run`; `executeRetentionJob` loads policy,
  calls `Service.Run`, stores `retention_last_run`, and appends the completion event;
  `Engine.RunRetentionScheduler(ctx, interval, logger)` runs at
  `Config.RetentionTickInterval` (`PWNIX_RETENTION_TICK_SECONDS`, default 1h, 0 disables)
  and obeys `schedule_enabled`; `Engine.Retention *retention.Service` may be nil (jobs
  fail closed with `retention service is not configured`).
- API/UI: `GET/PUT /api/v1/settings/retention`, `POST /api/v1/retention/run`
  (`{"dry_run":bool}` -> 202 `job_id/status/dry_run`; audited
  `retention_run_requested`), `internal/api/retention.go`,
  `web/app/[locale]/settings/retention/page.tsx`,
  `web/components/RetentionClient.tsx`.
- CLI/script: `rtbackup retention --dry-run|--apply`; `./scripts/pwnix-backup.sh
  retention [--dry-run|--apply] [--json]`; `./scripts/pwnix-docker.sh backup`/`restore`.

### 2.4 `internal/metrics`

- `Service{Store *store.Store, DataDir, LogDir, BackupDir, ArtifactsDir, DatasetDir string,
  Now func() time.Time, VerifyCacheTTL time.Duration, MaxWalkEntries int}`;
  `DefaultVerifyCacheTTL = 15s`, `DefaultMaxWalkEntries = 100000`;
  `Service.Snapshot(ctx) (Snapshot, error)`.
- `Snapshot{GeneratedAt time.Time, Runs store.RunOperationalCounts,
  Jobs store.JobOperationalCounts, Workers WorkersMetrics, Approvals
  store.ApprovalOperationalCounts, Usage store.UsageOperationalCounts, KB
  store.KBOperationalCounts, Curator store.CuratorOperationalCounts, Reports
  store.ReportsOperationalCounts, Research store.ResearchOperationalCounts, Capture
  CaptureMetrics, Notifications store.NotificationsOperationalCounts, L3
  store.L3OperationalCounts, CloudLab store.CloudLabOperationalCounts, Events
  EventsMetrics, Security map[string]int64, Storage StorageMetrics}`.
- Detail types: `WorkersMetrics{ActiveLeaseOwners,ExpiredLeases}`,
  `DatasetBlobMetrics{Files,Bytes}`,
  `CaptureMetrics{LLMCalls,Trajectories,Steps,Knowledge,DatasetExports,DatasetBlobs}`,
  `EventsMetrics{Total,LastSeq,ChainOK,ChainError}`,
  `StorageMetrics{DBBytes,WALBytes,SHMBytes,LogsBytes,LogFiles,ArtifactsBytes,
  ArtifactsFiles,BackupsBytes,BackupsFiles,DatasetBlobsBytes,DatasetBlobsFiles,
  DataDirBytes,DiskTotalBytes,DiskFreeBytes,DiskSupported,Truncated}`.
- API/UI: authenticated GET-only `GET /api/v1/metrics/operational` (`Cache-Control:
  no-store`, unknown query rejected 400; `internal/api/metrics.go`); UI
  `web/app/[locale]/system/page.tsx` + `web/components/SystemMetricsClient.tsx`.
- Tests include `TestServiceSnapshotEmptyStoreZerosMapsAndChainOK`,
  `TestServiceSnapshotCachesChainVerificationWithFakeClock`,
  `TestServiceSnapshotTamperedChainSanitizedWithoutPayloadOrHashLeak`,
  `TestServiceSnapshotNeverLeaksSecretsPathsOrIdentifiers`,
  `TestScanStorageCountsRegularFilesAndSkipsSymlinks`,
  `TestSoakMetricsSnapshotWalkCapChainCache`,
  `TestChaosMetricsSnapshotDuringConcurrentEventAppends`.

### 2.5 U6 operator scripts (actual subcommands/flags)

- `scripts/pwnix-backup.sh`: `create [--out <container-path>] [--no-logs] [--json]`,
  `export <archive-name> [dest]`, `list`, `verify <archive-path-in-container> [--json]`,
  `restore <archive-path-in-container> [--force]`, `drill [--work-dir <path>] [--json]`,
  `retention [--dry-run|--apply] [--json]`, `help|-h|--help`. Non-interactive passphrase
  comes from `PWNIX_BACKUP_PASSPHRASE_FILE` (0600/0400 regular file), streamed via stdin;
  restore refuses while `rtd`/`rtw` are running; export writes host file mode 0600.
- `scripts/verify-image-pins.sh [--help]`: runs
  `docker compose run --rm gotool go test ./internal/hardening -run
  'TestImagePins|TestEmbeddedDockerfileSync' -count=1` (or `PWNIX_GOTOOL_IMAGE` docker-run
  fallback with cache volumes); prints PASS/FAIL summary; never edits files.
- `scripts/security-scan.sh [--vuln] [--help]`: offline inventory of Go modules
  (`GOPROXY=off go list -m -e all`), npm lockfile-only dependency tree (node pinned image,
  `--network none`), pinned-image reference inventory, `verify-image-pins.sh`; writes
  `security-reports/summary.json` (gitignored); inventory failure => nonzero +
  `inventory_failed=true`; optional `--vuln` requires `PWNIX_ENABLE_VULN_SCAN=1` and a
  digest-pinned scanner/Tor-routed DB path, otherwise truthful skipped reason
  (`opt_in_env_not_set` or `scanner_unavailable`, no zero-CVE claim).
- `scripts/run-certification.sh [--quick|--full] [--out DIR] [--skip-web-build]
  [--skip-race] [--with-vuln-scan] [--help]`: Docker-only certification steps 1–10
  (pins, repro builds, compose build, full Go gate, selected/all race, web
  test/build, soak, offline security scan, backup tests/live drill if stack running,
  V2 §12 DoD e2e/U1–U8 phase acceptance/live-lab gates); writes sanitized logs and
  `summary.json` (`pwnix-certification-v1`) outside repo; required failures nonzero;
  skipped gates explicit.
- `scripts/soak-suite.sh [--profile quick|full] [--json] [--help]`: runs bounded
  `TestSoak|TestChaos` in 9 packages (`store, queue, engine, ratelimit, api, backup,
  retention, metrics, hardening`), quick default timeout 10m / full `PWNIX_SOAK_FULL=1`
  timeout 30m; nonzero on any failure.
- `scripts/pwnix-docker.sh <command>`: `build [services]`, `up`, `deploy`,
  `fresh [--keep-data]`, `down`, `status`, `logs [services]`, `token`,
  `rotate-token [--yes]`, `metrics`, `test [go|web|all]`,
  `certify [args]`, `clean [--yes] [--keep-data] [--system]`,
  `backup [args]`, `restore <archive> [--force]`, `help|-h|--help`.
  `scripts/race-tests.sh` wraps the race profile; `scripts/repro-build-check.sh`
  verifies deterministic Go builds (optional `--web`); `scripts/resolve-image-pins.sh`
  is read-only pin inspection; U6 docs/runbooks are `docs/guides/operator-runbook.md`,
  `backup-restore-retention.md`, `digest-pinning.md`, `secrets-rotation.md`,
  `security-model.md`, `incident-safety-sop.md`, `security-test-matrix.md`,
  `certification.md`, `troubleshooting.md`.

### 2.6 U6 configuration fields and API/UI entry points

- `internal/config.Config` actual fields (in declaration order):
  `DataDir, DBPath, MasterKeyPath, AuthTokenPath, HTTPAddr, LogLevel, WorkerID,
  DockerHost, AssetsDir, CVEWatchTickInterval, CuratorTickInterval,
  RetentionTickInterval, KBPacksDir, AtomicCatalogDir, LogDir, LogMaxBytes, LogMaxFiles,
  AllowInsecureLabEndpoints, LabReconcileInterval, LabWineImage, LabQEMUImage,
  TraceCaptureMode, DatasetDir, TrajectoryBlobDir, TraceMaxBlobBytes, TraceSampleRate,
  MaxConcurrentNodes, SessionTTL, ServiceTTL, ServiceHealthInterval, ReconcileInterval,
  MinLabReplays, ReportTimeout, POCReplayTimeout, QEMUImageDir, QEMURunnerImage,
  QEMUDataVolume, TelegramBotToken, TelegramChatID, PublicBaseURL, TelegramAPIBase,
  LabSourceMaxBytes, CryptoLabEnabled, CryptoLabEVMImage, CryptoLabSolanaImage,
  CryptoLabBitcoinImage, CryptoLabFixtureImage, CryptoLabTimeout, CryptoDefaultNetwork,
  CryptoLiveEnabled, CryptoSolanaExpectedGenesis, ResearchMaxArchiveBytes,
  ResearchMaxExtractedBytes, ResearchMaxFiles, ResearchMaxFileBytes, ResearchMaxPathLen,
  ResearchMaxLineRunes, ResearchMaxCompressionRatio, ResearchRepoAllowlist,
  ResearchUploadTmpDir, ResearchEnableBuild, BuildImageC, BuildImageGO, BuildImagePY,
  ResearchBuildTimeout, ResearchSandboxNetwork, ResearchPatchPackDirs, ResearchEnableFuzz,
  ResearchFuzzBudgetSeconds, ResearchMaxCrashes, ResearchMaxFuzzInputBytes, FuzzImageGO,
  FuzzImageC, FuzzImagePY, FuzzImageJS, FuzzImageJAVA, ResearchMaxIterations,
  ResearchEnableOAST, InteractshImage, OASTDomain, OASTCallbackMode, OASTServerURL,
  OASTPollInterval, OASTTTL, ArgvGateEnabledRules`.
- Task 2 production fields are not yet present: no `DeploymentMode`, `SingleOperatorAck`,
  `TLSTerminated`, `ReadyPath`, `ShutdownTimeout`, `HTTPShutdownTimeout`, or
  `IntegrityTickSeconds` fields; no `ValidateProduction`/`CheckReadiness`. The string
  `PWNIX_DEPLOYMENT_MODE` is checked only inside
  `telegramAPIBaseTestOverrideAllowed()` (`internal/config/config.go:935`) to deny
  loopback `PWNIX_TELEGRAM_API_BASE` overrides when equal to `production`; it is not a
  full config mode validator. `PWNIX_LOG_DIR`, `PWNIX_LOG_MAX_MB`, `PWNIX_LOG_MAX_FILES`,
  `PWNIX_RETENTION_TICK_SECONDS`, `PWNIX_TRACE_CAPTURE`, `PWNIX_TRACE_MAX_BLOB_BYTES`,
  `PWNIX_TRACE_SAMPLE_RATE`, `PWNIX_DATASET_DIR`, `PWNIX_TRAJECTORY_BLOB_DIR`,
  `PWNIX_KB_PACKS_DIR`, `PWNIX_ATOMIC_DIR`, and `PWNIX_HTTP_ADDR` (all in
  `internal/config/config.go`, including legacy `RT_*` fallbacks via `envx` where
  configured) exist and are covered by config tests; the remaining config fields above
  have their own `PWNIX_*` env loaders in the same file.
- Existing health/UI: `GET /api/v1/health` returns `{"status":"ok"}` (liveness only,
  public); no `/api/v1/readyz`, `/api/v1/version`, `/api/v1/metrics/prometheus`.
  `compose.yaml` healthchecks currently use `/api/v1/health` for `rtd`; `rtw` has no HTTP
  server or heartbeat file; no `stop_grace_period` on `rtw`. Existing UI routes are
  `/system` and `/settings/retention` plus the other pages listed in §4.

## 3. Migration list

`ls internal/store/migrations` at execution (30 contiguous files; latest
`00030_v2_notifications_chains.sql`):

```
00001_init.sql
00002_m2.sql
00003_m3.sql
00004_m3_run_lease.sql
00005_m2b_intel.sql
00006_m4_kb.sql
00007_m6_l3.sql
00008_m7_cloud_phase3.sql
00009_v2_topology.sql
00010_v2_vault.sql
00011_v2_trajectory_knowledge.sql
00012_v2_sessions.sql
00013_v2_policy_approvals.sql
00014_v2_findings.sql
00015_v2_attack_cleanup.sql
00016_v2_resource_locks.sql
00017_v2_playbooks.sql
00018_cve_knowledge_distiller.sql
00019_global_assistant.sql
00020_v3_campaign_concierge.sql
00021_cve_auto_verify.sql
00022_trajectory_chat_sources.sql
00023_chat_feedback.sql
00024_engagement_test_type.sql
00025_v4_mobile_desktop.sql
00026_v5_crypto_impact.sql
00027_v2_cloud.sql
00028_v2_u4_reports.sql
00029_v2_u5_research.sql
00030_v2_notifications_chains.sql
```

- U6 added **no migration** (`git diff 96c9c94..ce3994a -- internal/store/migrations`
  empty) and edited no applied migration. V5 owns `00026`; U4 owns `00028`; U7 chat
  capture/feedback owns `00022`/`00023`; the production hardening plan's `000NN_*`
  placeholder remains a placeholder only if Task 6/13 proves a new migration unavoidable.
  Applied migrations are never edited; any new migration must be renumbered after a fresh
  `ls` (next free `00031`).
- Relevant existing schema for ATEC/U7/U6 (no new tables required for baseline):
  - `00014_v2_findings.sql`: canonical `evidence` (finding/case evidence metadata; not
    target evidence capture), `findings`, `pocs`, `poc_runs`.
  - `00022_trajectory_chat_sources.sql`: rebuilds `trajectories` with `source` CHECK
    `('run','supervisor','assistant')` and nullable `engagement_id` (assistant has NULL);
    `trajectory_steps`, `trajectory_rewards`, indexes.
  - `00023_chat_feedback.sql`: `chat_feedback(message_id PK, source
    CHECK('supervisor','assistant'), thread_id, rating CHECK(-1,1), reason, created_at,
    updated_at)` + index.
  - `00025_v4_mobile_desktop.sql`: `target_evidence` (secret_class CHECK
    `('target_evidence','lab_seed')`, 16-kind CHECK, custody CHECK, no raw bytes),
    `evidence_access_log` (action CHECK), `impact_proofs`, platform tables.
  - `00026_v5_crypto_impact.sql`: additive `target_evidence` V5 columns/indexes,
    `evidence_access_log` additive columns, `evidence_exemptions`, `evidence_custody_entries`,
    crypto proof/config/tables.
  - `00007_m6_l3.sql`: L3 rate/policy columns; `00008_m7_cloud_phase3.sql` and
    `00027_v2_cloud.sql`: sealed cloud credential columns and legacy `credentials`
    extension; `00029_v2_u5_research.sql`: `oast_sessions.token_encrypted`;
    `00030_v2_notifications_chains.sql`: `notification_channels.bot_token_encrypted`.
- Store migration guard: `internal/store/migrations_guard.go` validates contiguous
  `NNNNN_name.sql` sequence and required predecessors before goose Up; `store.Open`
  auto-migrates; Task 4 preflight must inspect schema/migrations read-only without
  `store.Open` migration side effects.

## 4. Actual interfaces

### 4.1 Configuration, build, API routes, compose, Dockerfiles

- **Config:** see §2.6. Existing exported config symbols include `Config`, `Load()`,
  `DefaultDataDir(home string)`, `ValidatePinnedImageRef(ref string)`,
  `ValidateOASTDomain(domainName string)`, plus constants `DefaultTraceMaxBlobBytes`,
  `DefaultLabSourceMaxBytes`, `MaxLabSourceMaxBytes`, `DefaultTelegramAPIBase`,
  `DefaultNotifyMinSeverity`, `DefaultNotifyOnJSON`, `DefaultNotifyHTTPTimeout`.
  `internal/buildinfo` is absent; `cmd/pwnixops` is absent; `internal/ops` contains only
  `doc.go` and `contract_test.go` after Task 1.
- **API router/anchor inventory** (`internal/api/server.go`, chi router under
  `/api/v1`): U6 security matrix test (`TestU6SecurityAuthzMatrixAllRoutes`) reports
  **331 registered non-public routes plus 3 public routes** at U6 head. Actual
  ops/readiness/metrics/evidence/report routes present:
  - Public/auth: `GET /api/v1/health` (public liveness), `POST /api/v1/auth/bootstrap`,
    `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`.
  - Stats/metrics: `GET /api/v1/stats/usage`, `GET /api/v1/stats/overview`,
    `GET /api/v1/metrics/operational`.
  - Retention/training settings: `GET /api/v1/settings/retention`,
    `PUT /api/v1/settings/retention`, `POST /api/v1/retention/run`,
    `GET /api/v1/settings/training-capture`,
    `PUT /api/v1/settings/training-capture`.
  - Evidence (actual, not plan placeholders): `GET /api/v1/engagements/{id}/evidence`,
    `GET /api/v1/campaigns/{id}/evidence`, `GET /api/v1/evidence/{id}`,
    `GET /api/v1/evidence/{id}/raw` (purpose query; scoped
    `evidence_raw:read` permission), `POST /api/v1/evidence/{id}/verify`
    (`evidence:verify`); canonical finding evidence metadata routes
    `GET /api/v1/findings/{id}/evidence`, `POST /api/v1/findings/{id}/evidence`
    (separate from `target_evidence`). No `GET /api/v1/evidence` list/create route,
    no `/content` alias (raw is `/raw`), no purge/exemption routes.
  - Reports/PoC: `POST /api/v1/reports`, `GET /api/v1/reports`,
    `GET /api/v1/reports/{id}`, `GET /api/v1/reports/{id}/export`;
    `GET /api/v1/engagements/{id}/report`,
    `GET /api/v1/engagements/{id}/report/export`;
    `GET /api/v1/runs/{id}/report`, `GET /api/v1/runs/{id}/report/model`,
    `POST /api/v1/runs/{id}/report/rebuild`, `GET /api/v1/runs/{id}/report/export`;
    `GET /api/v1/poc-runs`, `GET /api/v1/pocs`, `POST /api/v1/pocs/{id}/package`,
    `GET /api/v1/pocs/{id}/package`, `POST /api/v1/pocs/{id}/replays`.
  - Logs/artifacts: `GET /api/v1/logs/events`, `GET /api/v1/logs/audit/export`,
    `GET /api/v1/logs/system`, `GET /api/v1/logs/system/export`,
    `GET /api/v1/artifacts/{id}`, `GET /api/v1/artifacts/{id}/content`.
  - V3 campaigns/agents: `POST/GET /api/v1/campaigns`, `GET /api/v1/campaigns/{id}`,
    `GET /api/v1/campaigns/{id}/briefs`,
    `POST /api/v1/campaigns/{id}/briefs/{version}/confirm`,
    `GET /api/v1/campaigns/{id}/plans`,
    `POST /api/v1/campaigns/{id}/plans/{plan_id}/confirm`,
    `POST /api/v1/campaigns/{id}/scope-proposals/{proposal_id}/confirm`,
    `POST /api/v1/campaigns/{id}/report-waiver`,
    `GET /api/v1/campaigns/{id}/coverage`,
    `GET /api/v1/campaigns/{id}/iterations`,
    `GET /api/v1/campaigns/{id}/triggers`,
    `GET /api/v1/campaigns/{id}/events`,
    `POST/GET /api/v1/campaigns/{id}/app-targets`,
    `POST /api/v1/campaigns/{id}/devices`,
    `POST /api/v1/campaigns/{id}/app-authorizations`,
    `POST/GET /api/v1/campaigns/{id}/rea-analyses`,
    `GET/POST /api/v1/campaigns/{id}/labs`,
    `POST /api/v1/campaigns/{id}/labs/source`,
    `POST /api/v1/campaigns/{id}/labs/{lab_id}/promote`,
    `POST .../start|stop|replay`,
    `GET/POST /api/v1/campaigns/{id}/mitm-sessions`,
    `GET /api/v1/campaigns/{id}/evidence`,
    `GET /api/v1/campaigns/{id}/impact-proofs`;
    `GET /api/v1/agents/skills`.
  - V5 crypto/evidence settings: `GET /api/v1/crypto/capabilities`,
    `GET/PUT /api/v1/settings/crypto`, `GET/POST /api/v1/engagements/{id}/crypto-proofs`,
    `GET /api/v1/crypto-proofs/{proofID}` + subroutes,
    `GET/PUT /api/v1/engagements/{id}/crypto-config`,
    `GET/POST /api/v1/engagements/{id}/crypto-destinations`,
    `DELETE /api/v1/engagements/{id}/crypto-destinations/{destID}`,
    `GET /api/v1/crypto-proofs/{proofID}/findings|plans|transfers|status`,
    `POST /api/v1/crypto-proofs/{proofID}/preview|preview/sign|approvals|approve|execute|verify|waiver`.
  - Settings groups: `/api/v1/settings/rate-limits` (GET/PUT, `/effective-l3`,
    `/rules` CRUD), `/api/v1/settings/cloud`, `/api/v1/settings/lab`,
    `/api/v1/settings/cve-research` (`/curator`, `/providers`),
    `/api/v1/settings/training-capture`, `/api/v1/settings/oast`,
    `/api/v1/settings/notifications` (channels, test, deliveries),
    `/api/v1/settings/cve-knowledge-distiller`,
    `/api/v1/settings/cve-auto-verify`, `/api/v1/settings/rea`,
    `/api/v1/settings/capabilities`, `/api/v1/settings/tool-profiles`;
    `/api/v1/app-artifacts`, `/api/v1/rea-analyses/{id}`, `/api/v1/mitm-sessions/{id}/stop`,
    `/api/v1/iap/*`, `/api/v1/cve-auto-verify/*`, `/api/v1/cve-distill/*`,
    `/api/v1/curator/*`, `/api/v1/kb/*`, `/api/v1/approvals/*`,
    `/api/v1/credentials/{id}/revoke`, `/api/v1/loot/*`, `/api/v1/sessions/*`,
    `/api/v1/findings/*`, `/api/v1/chains/*`, `/api/v1/sources/*`,
    `/api/v1/research/*`, `/api/v1/fuzz-*`, `/api/v1/playbooks/*`,
    `/api/v1/assistant/*`, `/api/v1/supervisor/threads/*`.
  - Absent (production hardening deltas): `/api/v1/readyz`, `/api/v1/version`,
    `/api/v1/metrics/prometheus`, evidence list/create/purge/exemption endpoints,
    and any `internal/ops`/`cmd/pwnixops` handler.
- **Compose actual** (`docker compose -p pwnix config --services` output: `dind`, `rtd`,
  `rtw`; `config --profiles` output lists `crypto-lab, crypto-tools, dev, dind, e2e, lab,
  lab-apt, lab-cloud, lab-owasp10, lab-research, lab-v4-android, lab-v4-iap,
  lab-v4-xenforo, lab-v4-xenforo-apk, lab-web, qemu-windows, race`; all-profile config
  has **33 services** and **no `scan` profile or scanner service**):
  - default (no profile): `dind` (`docker:29-dind@sha256:2e5af...`), `rtd`
    (build `docker/pwnixd.Dockerfile`), `rtw` (build `docker/pwnixw.Dockerfile`).
  - `dev`: `gotool` (build `docker/gotool.Dockerfile`), `web`
    (`node:24-alpine@sha256:deb5d...`).
  - `race`: `gotool-race` (build `docker/gotool-race.Dockerfile`).
  - `dind`: `gotool-dind` (build `docker/gotool.Dockerfile`).
  - `e2e`: `web-e2e` (build `docker/web-e2e.Dockerfile`).
  - lab profiles: `lab` (`bkimminich/juice-shop@sha256:4ad659...`; profiles `lab`,
    `lab-owasp10`, `lab-web`), `lab-webgoat` (`webgoat/webgoat@sha256:95c23e...`;
    `lab-owasp10`,`lab-web`), `lab-wrongsecrets`
    (`jeroenwillemsen/wrongsecrets@sha256:5ab30e...`; `lab-owasp10`),
    `lab-web-owasp-benchmark` (`pwnix-lab-web-owasp-benchmark:local`, build
    `docker/lab-owasp-benchmark.Dockerfile`; `lab-web`), `lab-web-dvwa`
    (`pwnix-lab-web-dvwa:local`, build `docker/lab-web-dvwa.Dockerfile`; `lab-web`),
    `lab-research-c/go/py/fuzz` (`pwnix-lab-research-*:local`, build
    `docker/lab-research-fixtures.Dockerfile`; `lab-research`), `lab-cloud`
    (`alpine:3.22@sha256:49340b...`), `lab-cloud-localstack`
    (`localstack/localstack:4.0.3@sha256:17c2f...`; `lab-cloud`), `samba-ad`
    (build `docker/lab-samba-ad.Dockerfile`; `lab-apt`), `member`
    (build `docker/lab-apt-member.Dockerfile`; `lab-apt`), `qemu-windows`
    (build `docker/qemu-runner.Dockerfile`; `qemu-windows`), `mobile-lab`
    (`pwnix-mobile-lab:local`, build `docker/mobile-lab.Dockerfile`;
    `lab-v4-android`), `lab-iap` (`pwnix-lab-iap:local`, build
    `docker/lab-iap/Dockerfile`; `lab-v4-iap`), `lab-xenforo`
    (`pwnix-lab-xenforo:local`, build `docker/lab-xenforo/Dockerfile`;
    `lab-v4-xenforo`), `lab-xenforo-apk` (`pwnix-lab-xenforo-apk:local`, build
    `docker/lab-xenforo-apk/Dockerfile`; `lab-v4-xenforo-apk`), crypto-lab
    (`crypto-lab-evm` `ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629be...`,
    `crypto-lab-solana` `solanalabs/solana:v1.18.26@sha256:098806...`,
    `crypto-lab-bitcoin` `bitcoin/bitcoin:28.0@sha256:45002...`, `crypto-lab-fixture`
    `pwnix-crypto-lab-target:local` build `docker/crypto-lab-target.Dockerfile`),
    crypto-tools (`crypto-tools-evm/solana/bitcoin` build
    `docker/crypto-evm.Dockerfile`, `crypto-solana.Dockerfile`, `crypto-btc.Dockerfile`;
    profile `crypto-tools`).
  - All profile service images are digest-pinned or local build tags per
    `compose.yaml`; no scan profile/service exists, so Task 11 must use
    `scripts/security-scan.sh`/`verify-image-pins.sh` and honest skip if unavailable.
- **Dockerfiles actual:** 37 Dockerfiles found under `docker/` (including
  `docker/gotool.Dockerfile`, `docker/gotool-race.Dockerfile`, `docker/pwnixd.Dockerfile`,
  `docker/pwnixw.Dockerfile`, `docker/pwnixguard.Dockerfile`, `docker/pwnixnet.Dockerfile`,
  `docker/web-e2e.Dockerfile`, `docker/rea-tools.Dockerfile`, `docker/mobile-lab.Dockerfile`,
  `docker/desktop-tools.Dockerfile`, `docker/android-tools.Dockerfile`,
  `docker/apt-tools.Dockerfile`, `docker/lab-tools.Dockerfile`, `docker/cloud-*.Dockerfile`,
  `docker/oast.Dockerfile`, `docker/lab-*/Dockerfile`, etc.). Every `FROM` is pinned with
  `@sha256` and matches the hardening manifest/embedded sync tests. Unique base `FROM`
  refs found by `rg '^FROM ' docker ...`:
  `alpine:3.22@sha256:49340b...` (multiple stages),
  `golang:1.26-alpine@sha256:4d2cf5...`, `node:24-alpine@sha256:deb5d6...`,
  `node:24.22.1-bookworm-slim@sha256:be8204...`,
  `debian:bookworm-slim@sha256:8fc23199a669...`,
  `python:3.12-slim-bookworm@sha256:632b14...`,
  `mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ec...`,
  `gradle:8.9-jdk17@sha256:682c02...`,
  `ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629beb...`,
  `solanalabs/solana:v1.18.26@sha256:098806...`,
  `bitcoin/bitcoin:28.0@sha256:45002e...`,
  `webgoat/webgoat@sha256:95c23e...`, `vulnerables/web-dvwa@sha256:dae203...`,
  `owasp/benchmark@sha256:a05b46...`; compose adds pinned `docker:29-dind`,
  `bkimminich/juice-shop`, `jeroenwillemsen/wrongsecrets`,
  `localstack/localstack:4.0.3`. No Dockerfile has an unpinned `FROM` at base
  (Task 1 does not add/change Dockerfiles).

### 4.2 V3 report gate, trigger notifications and skills contracts (actual present)

- **Report-last / convergence gate:**
  - `internal/campaign/convergence.go`: `ConvergenceGap{Kind, ItemID, Reason}`,
    `ConvergenceAudit{Passed, AuditHash, Gaps, ...}`,
    `(*CoverageService).ConvergenceAudit(ctx, engagementID) (ConvergenceAudit, error)`
    deterministic, read-only, records inputs/hash.
  - `internal/engine/campaign_review.go`: `EventCampaignReview = "campaign_review"`,
    `CampaignReviewPayload{EngagementID, RunID}`, `Engine.EnqueueCampaignReview`,
    internal `enqueueCampaignReview` (active-dedupe via `EnqueueIfAbsent`),
    `enqueueTerminalCampaignReview`/`notifyCampaignReviewAfterTerminal` (terminal hook),
    `executeCampaignReview` (calls `CoverageService.ConvergenceAudit`, persists
    convergence state via `Store.ApplyCampaignReviewState`, emits event; never auto-enqueues
    report). Job kind `JobKindCampaignReview = "campaign_review"` in
    `internal/engine/jobs.go`.
  - `internal/engine/campaign_tools.go`: `ErrCampaignReportBlocked
    = errors.New("campaign_report_blocked")`, `eventCampaignReportAuthorized =
    "campaign_report_authorized"`, `requestCampaignReport` requires
    `state.State == domain.CampaignConverged && audit.Passed` or a valid audited waiver
    (`state.WaiverJSON` + waiver hash); emits `campaign_report_authorized` with
    run/engagement/audit hash/waiver/incomplete/gaps metadata then calls
    `Engine.EnqueueReport`. `internal/agents/supervisor.go` exposes
    `ToolRequestReport = "request_report"`; `request_report` args include `run_id`,
    `profile` (`bug_bounty|client_redteam|apt_attack|technical_writeup`), `language`
    (`en|vi`) and are validated before enqueue. `internal/agents/assistant.go` has
    `propose_request_report` (proposal only).
- **Trigger notifications:**
  - `internal/domain/campaign.go`: `CampaignTrigger{ID, EngagementID, Phase, Kind, RunID,
    NodeID, LabID, DedupeKey, PayloadRedactedJSON, CreatedAt, NotifiedAt, NotifyError}`
    with `Validate()`; `TriggerPhaseLab="lab"`, `TriggerPhaseLive="live"`;
    `TriggerKind` V3 (`victim_trigger`, `chain_milestone`, `lab_interaction`) and V4
    additive (`platform_lab_created`, `platform_lab_started`,
    `platform_lab_replay_passed`, `platform_lab_replay_failed`,
    `platform_lab_cleanup`, `impact_goal_verified`, `live_promotion_granted`,
    `live_promotion_denied`); `persistable` mapping stored in `payload_redacted_json`.
  - `internal/campaign/notify.go`: `Notifier` interface (`NotifyTrigger`), `Sender`
    interface, `NotifyService{Store, Redactor, Sender, Now, MaxAttempts}` with
    `NotifyTrigger`, `Enqueue` (dedupe), `DispatchPending(limit)`,
    `RenderTriggerMessage(trig, engagementName)`, `PersistableTriggerKind`; events
    `campaign_trigger_notified` / `campaign_trigger_notify_failed`; all payloads/error
    strings redacted, dedupe keys stable, failures recorded on trigger row.
    `internal/notify` owns Telegram sender/channel token sealing; no second notifier.
  - API/UI: `GET /api/v1/campaigns/{id}/triggers`,
    `GET /api/v1/campaigns/{id}/events`; `web/components/TriggerPanel.tsx`,
    `web/e2e/campaign-concierge.spec.ts` (mock-API browser evidence; real Telegram
    skipped in V3 report).
- **Embedded skills / roles:**
  - `internal/agents/agents.go` role constants include `RoleSupervisor`, `RolePlanner`,
    `RoleRecon`, `RoleAnalyst`, `RoleExploit`, `RoleVerifier`, `RoleLabReplay
    ("lab_replay")`, `RoleREAAnalyst ("rea_analyst")`, `RoleReporter`, `RoleCurator`,
    plus later roles (`distiller`, U5 research roles, `assistant`, `cve_researcher`,
    `cve_verifier`). Worker roles are `recon|analyst|exploit|verifier|lab_replay|
    rea_analyst` (`ValidWorkerRole`/`WorkerRoles`); specialist gates in
    `internal/engine/specialist_roles.go` (role context/REA unavailable fail-closed).
  - `internal/agents/skills.go`: `Skill{Role, Version, Hash, Content}`,
    `PromptSchemaVersion = "v3-campaign-concierge-1-" + allSkillsHash()[:12]`;
    `roleSkillNames` = 10 embedded role skills (`supervisor`, `planner`, `recon`,
    `analyst`, `exploit`, `verifier`, `lab_replay`, `rea_analyst`, `reporter`,
    `curator`); `sharedDoctrineOrder` = 5 shared doctrines
    (`shared/role-boundaries`, `shared/impact-escalation`, `shared/lab-opsec`,
    `shared/reverse-engineering`, `shared/evidence-capture`); embedded markdown files
    under `internal/agents/skills/` (plus `internal/agents/skills/shared/*.md`);
    `EmbeddedSkills() map[string]Skill` deep copy; `RoleSkill(role) (Skill, error)`
    allowlisted/trimmed/lowercased/fail-closed; `ComposeSystemPrompt(role, core,
    outputSchema) (string, Skill, error)` order core -> shared doctrines -> role skill
    -> output schema; no runtime file/DB/env override.
  - API/UI: `GET /api/v1/agents/skills` (`internal/api/campaign.go`, read-only,
    `skills`, `prompt_schema_version`); Settings page `web/app/[locale]/settings/skills/page.tsx`,
    `CampaignSkillsPanel.tsx`, `CampaignSkillsViewer.tsx`.

### 4.3 U4 report profiles, export and ATT&CK Navigator contracts (actual present)

- Domain profiles (`internal/domain/report.go`): `ReportProfile` values
  `bug_bounty`, `client_redteam`, `apt_attack`, `technical_writeup`,
  `DefaultReportProfile = ReportProfileBugBounty`; `ReportProfile.Valid()`.
  `EngagementProfile` values (`internal/domain/topology.go`) are separately
  `web`, `apt_internal`, `cloud`, `research` (used by `pwnixexport -profile`; do not
  confuse with report profiles).
- Report APIs (`internal/report`):
  - Types/options: `Deps{Store *store.Store, Artifacts *artifacts.Store, Verify
    *verify.Service, Redactor *vault.Redactor, Evidence *evidence.Service, Now
    func() time.Time}`; `Document`, `Model`, `BuildDocumentOptions`, `ProfileHeadings`,
    `ProfileSection`, `RenderedReport`, `ExportManifest`, `ExportFile`, `ExportEvidenceRef`,
    `ExportSkipped`, `ProfileExportOptions`, `ExportApprovalPayload`,
    `ExportApprovalRequest`; `ExportKind*`, `ExportSkip*`, `ExportProvenance*`.
  - Build/render/export/validate: `BuildDocument`, `BuildRunReport`,
    `BuildEngagementRollup`, `RenderProfile`, `RenderProfileMarkdown`,
    `ValidateProfileRendered`, `ExportProfileZIP`, `ExportRunZIP`,
    `ExportEngagementZIP`, `ValidateExportZip`, `ExportApprovalHash`,
    `ReportJSON`, `RenderHTML`, `RenderMarkdown`, `SectionHeadings`,
    `BuildAttackNavigatorLayer`, `RenderDocumentJSON`.
  - Export manifest: `ExportManifestSchemaVersion = 1` (run/engagement exports) and
    `exportProfileSchemaVersion = 2` for profile exports; `ExportManifest` fields
    `schema_version, generated_at, kind ("run_report"|"engagement_report"|"profile_report"),
    run_id, engagement_id, profile, input_hash, language, files, skipped, evidence`;
    `ExportEvidenceRef{capture_id, finding_id, artifact_id, role, class, kind, path,
    sha256, size_bytes, masked_preview, purpose}`. Profile export includes
    `report.md`, `report.html`, `report.json`, `graph.json`, `graph.mmd`,
    `attack-navigator.json`, `poc/` packages (main verified findings), optional
    `evidence/` bundle, `manifest.json`; caps include `MaxExportPackageFiles=500`,
    `MaxExportProfileZIPFiles=1000`, per-artifact 2 MiB, total PoC+evidence 32 MiB, ZIP
    64 MiB. `ProfileExportOptions{EngagementID, RunID, Profile, Language,
    IncludeEvidence, RedactPII, IncludePII, Now}`; `RedactPII` compatibility maps to
    default-on scrubbing, `IncludePII` opts out of PII scrubbing (secrets always
    scrubbed).
  - Existing ATEC export integration (already landed by V4/V5): `collectEvidenceBundle`
    in `internal/report/evidence_bundle.go` reads authorized captures through
    `evidence.Service.OpenRaw` under active `report`/`export` exemptions, rejects
    operator-class/known operator secrets, verifies hashes/sizes, writes raw target
    evidence to `evidence/` entries with manifest `ExportEvidenceRef` metadata for run,
    engagement and profile ZIPs when `Deps.Evidence` is configured; `validateTargetEvidenceEntry`
    in `export_validate.go` verifies hashes and operator-secret absence.
  - Navigator: `BuildAttackNavigatorLayer(doc *Document) ([]byte, error)` produces a
    deterministic ATT&CK Navigator layer from grounded `AttackMatrix`/`AttackSteps` only;
    fields include `version`, `name`, `versions{attack,navigator}`, `domain`,
    `description`, `techniques[{techniqueID,score,color,comment,enabled,metadata}]`,
    `gradient`, `sorting`, `hideDisabled`, `selectTechniques`; evidence IDs metadata
    only; unsupported techniques/gaps fail closed; `RenderDocumentJSON` renders document
    JSON deterministically.
  - API/UI: report routes listed §4.1; report pages/API client in
    `web/app/[locale]/reports/page.tsx`, `web/lib/api.ts`; report profile UI/Playwright
    evidence in V4/U4 reports (see acceptance reports). U4 report docs:
    `docs/guides/universal-report-poc-engine.md`; U4 acceptance report
    `docs/superpowers/reports/2026-12-22-pwnix-artex-priority2-tasks4-6.md` and
    `2026-12-20-pwnix-v5-baseline-gate.md` (U4 status accepted/closed per roadmap).

### 4.4 U7 capture, encrypted blobs, chat trajectories and rtexport contracts (actual)

- **Trajectory capture (`internal/trajectory/capture.go`):**
  - `CaptureService{Store *store.Store, Blobs *BlobStore, Redactor *vault.Redactor,
    Now func() time.Time, Mode func(ctx, engagementID) domain.TraceCaptureMode,
    AssistantMode func(ctx) domain.TraceCaptureMode}`; implements
    `gateway.Capturer` via `CaptureCall(ctx context.Context, rec gateway.CallCapture)
    error`. `resolveTarget` supports `domain.TrajectorySourceRun` (existing run path),
    `TrajectorySourceSupervisor` (run-less chat uses engagement mode/thread_id), and
    `TrajectorySourceAssistant` (no engagement; uses `assistant_trace_capture_mode`
    setting when `AssistantMode` nil). No evidence `Exemptor` field exists yet.
  - Sanitization: `internal/trajectory/redact.go`
    `SanitizeForCapture(redactor *vault.Redactor, data []byte) ([]byte, error)`
    (fail-closed `ErrRedactorRequired` on nil redactor; vault redactor + extra
    cookie/auth/PII patterns; 2 MiB cap with `\n[TRUNCATED]`; no input mutation).
    There is no `sanitize.go` or exemptor parameter currently.
  - Domain (`internal/domain/trajectory.go`): `TrajectorySource` values `run`,
    `supervisor`, `assistant`; `Trajectory` fields include `Source`, `EngagementID`,
    `RunID`, `ThreadID`, `Profile`, `Environment`, `TeacherModel`, `PromptVersion`,
    `HarnessVersion`, `Status`, `Outcome`, `RewardJSON`, timestamps; validation:
    assistant trajectories must have empty `engagement_id` (stored NULL), chat sources
    require `thread_id`, run source default `Effective()`; `RewardSource` values
    `verifier, poc_replay, cleanup, grounding, scope, approval, route, operator`.
  - Migrations `00022_trajectory_chat_sources.sql` (rebuilt `trajectories` with source
    CHECK and nullable `engagement_id`, indexes, child table preservation) and
    `00023_chat_feedback.sql` (`chat_feedback` with source CHECK `supervisor|assistant`,
    rating `-1|1`). `internal/store/chat_feedback.go`: `ChatFeedback{MessageID, Source,
    ThreadID, Rating, Reason, CreatedAt, UpdatedAt}`, `SetChatFeedback`,
    `DeleteChatFeedback`, `GetChatFeedback`, `ChatFeedbackRatings`,
    `SyncChatRewards`, `SyncEngagementChatRewards`, `SyncAllChatRewards`; derived
    rewards use `chat:` IDs from thumbs ratings, action confirmations/rejections,
    campaign approvals/rejections/superseded; feedback API routes
    `PUT/DELETE /api/v1/supervisor/threads/{id}/messages/{messageId}/feedback` and
    `PUT/DELETE /api/v1/assistant/threads/{id}/messages/{messageId}/feedback`;
    `internal/api/chat_feedback.go`; `chat_feedback` rows never store raw prompts;
    feedback rating is returned on message views (`feedback_rating`).
- **Encrypted blob store (`internal/trajectory/blobstore.go`):** `BlobStore{Dir string,
  Sealer *secrets.Sealer, MaxBytes int64}`; `Put(ctx,data,mediaType) (BlobRef,error)`,
  `Get(ctx,id) ([]byte,error)`, `Delete(id) error`; `BlobRef{ID,SHA256,MediaType,Size,
  Truncated}`; default 2 MiB, on-disk `RTENC1` header + nonce + AES-256-GCM ciphertext
  under `<BlobDir>/objects/<sha256>` (0600 files/0700 dirs), content-addressed and
  deduping, verifies plaintext SHA-256 on open; caps/truncation marker.
- **rtexport (`cmd/pwnixexport/main.go`):** flags actual:
  `-out`, `-format` (`sft|dpo|rl|raw`), `-since`, `-until`, `-engagement`,
  `-profile` (`web|apt_internal|cloud|research`), `-source` (comma list
  `run,supervisor,assistant`, default all via `allTrajectorySources`), `-min-reward`,
  `-split` (`train|val|test|all`), `-schema-version` (`v1`); no
  `-include-target-evidence` flag yet. `parseSources` validates canonical order;
  `trajectoryMatches` applies `Effective()` source filter (assistant rows have empty
  engagement); `exportOptions`/`exportFilters` persist source filters; manifests written
  encrypted via blob store and `dataset_exports.manifest_artifact_id`; allowed source
  enum; feedback/chat rewards included in RL/raw reward metrics; dataset export emits
  `dataset_exported` event; sources and tests in `cmd/pwnixexport/*_test.go`.
- **Knowledge/dataset/retention hooks:** `internal/knowledge.Service` (`Ingest`,
  `Search`, `SearchByKind`, `Get`, `ListByKind`, `Delete`, `UpdateTrust*`), FTS5
  `knowledge_items_fts`; blob caps and redaction at ingest; no evidence `Exemptor`
  parameter/field yet. `internal/store/retention.go` artifact-reference registry covers
  all `llm_calls.*_artifact_id`, `trajectory_steps.*_artifact_id`,
  `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`,
  `oast_sessions.token_encrypted` neighbor tables, evidence/evidence-exemption/custody
  tables, and U8/M6/M7 tables. U7 docs `docs/guides/training-data-pipeline.md`; U6
  retention/backup tests include U7 blob preservation (`TestU7DatasetBlobsPreservedUntilLastReference`,
  `TestU7ConfiguredTrajectoryBlobDirScan`, backup drill `DatasetBlobsDecrypted`).

### 4.5 V4 / V5 presence and actual contracts (relevant to hardening)

- **Present, not absent/planned:** V4 and V5 landed before U6. Migration `00025` (V4)
  and `00026` (V5) are applied. V4 acceptance evidence:
  `docs/superpowers/reports/2026-12-19-pwnix-v4-acceptance.md`; V4 baseline contract:
  `2026-12-19-pwnix-v4-baseline-contract.md`; guides `docs/guides/evidence-capture.md`,
  `platform-lab.md`, `iap-lab.md`. V5 evidence:
  `2026-12-20-pwnix-v5-baseline-gate.md`, `2026-12-20-pwnix-v5-task2-schema-mapping.md`,
  `2026-12-22-pwnix-v5-acceptance.md`; guide `docs/guides/crypto-impact-proof.md`.
- **Evidence/ATEC contracts already implemented** (detail in §5):
  `internal/evidence` (`Store`, `Service`, `Registry`, `Exemptor`, `ScopedExemptor`,
  `AppendixSource`, `Reader`, `Manifest`, `Traffic*`, custody/retention/rollback),
  `internal/domain` (`SecretClass`, `EvidenceKind` 16 V4 + 6 V5 canonical additions,
  `TargetEvidence`, `EvidenceCapture`, `EvidenceExemption`, `EvidenceCustodyEntry`,
  `EvidenceAccessLog`/`EvidenceAccessAction`), `internal/store/evidence.go`, API
  `internal/api/evidence.go` and `internal/api/server.go` evidence routes, UI
  `web/components/EvidenceViewer.tsx` / `EvidencePanel.tsx`, report bundle
  `internal/report/evidence_bundle.go`, and migration `00025`/`00026`.
- **V4 platform surfaces:** `internal/platform` (provider/contract/error codes),
  `internal/mobiletools`, `internal/desktoptools`, `internal/reaadapter`,
  `internal/platformapp`, `internal/iaplab`, `internal/mitm`,
  `internal/campaign/impact_v4.go`, `internal/campaign/platform_lab.go`,
  `internal/api/platform_labs.go`, `internal/api/campaign_lab_v3.go`,
  `internal/store/v4_platform.go`; V4 9 impact goals/`impact_proofs`; V4 evidence
  capture/purge/exemption is the base of V5.
- **V5 crypto impact surfaces:** `internal/impactproof` (`Service`, `Executor`,
  `TransferService`/approval integration, `KeyProvider`, `ChainAdapter`, milestone
  triggers), `internal/impactverify` (`claim.go`, `crosscheck.go`, `dedupe.go`),
  `internal/cryptoproof` (`Factory`/adapters EVM/Solana/Bitcoin, scanner, keystore,
  artifacts), `internal/cryptotools`, `internal/domain/cryptoproof.go`/`evidence.go`,
  crypto proof/config/destination APIs, `internal/evidence/service.go` V5 service
  (`Capture`, `OpenRaw`, `PromoteLabSeed`, `GrantExemption`, `RevokeExemption`,
  `Purge`, `Reader`, `BuildManifest`, actor restriction operator/verifier/report,
  events `crypto_evidence_*`/`crypto_custody_updated`/`operator_secret_in_target`),
  `internal/api/evidence.go` V5 raw handling, `internal/api/cryptoproof.go` V5
  crypto settings/proof handlers (with related cloud handlers in
  `internal/api/m7_cloud.go`/`internal/api/cloud.go`), report/chaingraph evidence
  manifest integration, M11 reuse adapter
  `impactproof.PartnerFlagSource`/`PartnerFlagRef`/`CreateFromPartnerFlag` (V5 Task 14,
  merged `f0ab7f0`). No `partner_asset_transfers` table exists; canonical evidence
  table remains `target_evidence`.

### 4.6 M6 / M7 / L3 / cloud actual hooks

- **M6 tool/L3 hooks:** `internal/domain` + migration `00007_m6_l3.sql` define
  `rate_limit_settings.default_l3_*` and `engagement_policies` L3 columns;
  `internal/l3policy.RateCaps` with `Defaults()`, `ValidateGlobalCaps`, `ValidateOverrideCaps`,
  `EffectiveL3Rate(global, override) (RateCaps, error)`; API
  `GET /api/v1/settings/rate-limits/effective-l3` and `GET/PUT
  /api/v1/settings/rate-limits`; gateway/network enforcement in `internal/rtnet` /
  `internal/gateway`/engine (existing U1–U3 hooks); M6 lab services live in
  `internal/labservice` (`Manager`, descriptors/allowlists/reconcile/recovery),
  `internal/labrunner` (`dind.go`, `qemu_adapter.go`, `wine.go`, `runner.go`),
  `internal/sandbox` embedded Dockerfiles, `internal/labfixtures`, `internal/iaplab`,
  `internal/mitm`, `internal/desktoptools`, `internal/mobiletools`, `internal/reaadapter`.
  Compose `dind`/`lab-*` profiles and images above are the actual lab entry points; no
  production hardening task adds lab target modes.
- **M7 cloud hooks:** `internal/cloud` (`Runtime`, `CleanupExecutor`, `FindingsHook`,
  `ProviderClient`, caps), `internal/cloudbroker` (`Broker`, `Lease`, `MaterializeInput`,
  `Materialize`, `Revoke`, `Rotate`, `RotateWithSecret`,
  `MigrateLegacyCloudCredentials`, `storeBackend`, vault backend), `internal/api/cloud.go`
  and cloud settings/account/credential routes, `internal/store/cloud.go` and
  `internal/store/m7.go`, broker persistence in `internal/cloudbroker/store_backend.go`;
  sealed columns: `cloud_credentials.secret_encrypted` (00008),
  `credentials.secret_encrypted` (legacy 00010, extended 00027), vault
  `vault_credentials.secret_encrypted`/`credentials.secret_encrypted` and
  `loot_items.secret_encrypted` (00010), `provider_profiles.api_key_encrypted` and
  `extra_headers_encrypted` (00001), `intel_providers.api_key_encrypted` (00005),
  `oast_sessions.token_encrypted` (00029), `notification_channels.bot_token_encrypted`
  (00030), `target_evidence` sealed artifact storage (no DB column), and U7 blob store
  (`RTENC1` files) plus knowledge/dataset blobs; `vault.Redactor` seeds redactor from
  vault credentials and provider keys. Compose cloud profiles: `lab-cloud`
  (`lab-cloud`, `lab-cloud-localstack`); M7 cloud tools images in `docker/cloud-*.Dockerfile`.
  Task 7 rekey registry must enumerate all of these plus any future M11/Tor sealed fields
  (none present yet), and must fail closed on an unregistered sealed column/blob.

## 5. ATEC baseline

- **`internal/evidence` exists** (V4/V5), not a greenfield plan package. Files:
  `access.go`, `appendix.go`, `binder.go`, `custody.go`, `exempt.go`, `manifest.go`,
  `reader.go`, `registry.go`, `retention.go`, `rollback.go`, `service.go`, `store.go`,
  `traffic.go`, plus `testdata/` and 13 `_test.go` files with ~77 `Test*` functions.
  `internal/domain/v4_evidence.go` and `internal/domain/evidence.go` define the
  domain classes/capture/exemption/custody types; `internal/store/evidence.go` provides
  persistence; migrations `00025`/`00026` define `target_evidence`,
  `evidence_access_log`, `evidence_exemptions`, `evidence_custody_entries`; API handlers
  are in `internal/api/evidence.go`; UI in `web/components/EvidenceViewer.tsx` and
  `EvidencePanel.tsx`; report ZIP integration in `internal/report/evidence_bundle.go`.
- **`SecretClass` classification is not absent:** `domain.SecretClass` exists with
  `SecretClassOperator="operator"`, `SecretClassTargetEvidence="target_evidence"`,
  `SecretClassLabSeed="lab_seed"` (`Valid()`); `SecretClassOperator` is rejected by
  domain validation, `Store.Capture`, `Service.Capture`, registry and DB CHECK/class
  rules; lab seeds require masked access/no exemptions and can only be promoted with
  provenance. However there is no `internal/evidence/class.go` and no
  `ClassifyArtifact`/`ClassifyProvenance` helper (the UI/UX-overhaul spec's planned
  helper is not present); classification is explicit at capture time. Unknown/empty
  class is rejected by `Service.Capture`/`Store.Capture` (not defaulted to operator);
  plan/addendum text saying "unknown defaults operator" requires adaptation if a
  classifier/defaulting path is added.
- **Actual APIs/types (summary; use these names in Tasks 6/13):**
  - `evidence.Store` fields `Records *store.Store`, `Sealer *secrets.Sealer`, `Dir string`,
    `MaxItemBytes`, `MaxCampaignBytes`, `Now`, `OperatorSecrets *vault.Redactor`,
    `Base *vault.Redactor`, `Binder CaptureBinder`, `Exempt Exemptor`.
    `Capture(ctx, Capture{EngagementID, RunID, NodeID, FindingID, ArtifactID,
    CaptureSource, ScopeRef, ApprovalID string, Class domain.SecretClass, Kind
    domain.EvidenceKind, Encoding string, Raw []byte}) (domain.TargetEvidence, error)`;
    requires `ScopeRef` + `ApprovalID` binding and invokes optional `Binder`
    (`ScopeCaptureBinder` validates active engagement, validated `app_artifacts` row,
    scope rule/campaign brief, approved unexpired `tool_invocation` approval class/tool/
    capture-source match for `rea_static`, `mitm_capture`, `platform_evidence_capture`,
    `lab-xenforo`, `iap_fixture`); writes encrypted blob under `<Dir>/blobs/` atomically,
    hashes plaintext/ciphertext, stores metadata/audit only, rejects known operator
    secrets; `OpenRaw(ctx,id,actor) (io.ReadCloser, domain.TargetEvidence,error)`
    verifies ciphertext/plaintext hashes, audits, refuses lab seed;
    `Purge(ctx,id,actor) error` is allowed only from `retained` custody (early purge
    returns `target_evidence_purge_refused`), clears storage/key refs and deletes blob;
    `TransitionCustody(ctx,id,actor,status)` linear chain
    `captured -> verified -> report_included -> retained -> purged`;
    `DeleteCapture(ctx,id)` rolls back uncommitted captured rows.
  - `evidence.Service` fields `Store, Artifacts, Sealer, Verify, Redactor, Registry,
    Now, NewID`, quota limits `MaxItemBytes` (default 8 MiB), `MaxRunBytes` (default
    256 MiB), `MaxRunCaptures` (default 200). `CaptureRequest{EngagementID, RunID, NodeID,
    FindingID, LabID, OperationID string, Class domain.SecretClass, Kind
    domain.EvidenceKind, Format, Chain, Address, Source, SourceRef string, Data []byte,
    ProvenanceJSON json.RawMessage, RequestExemptionScopes []string, RetentionDays int,
    CapturedBy, KeyFingerprint string}` (no `Purpose`, `AuthorizationRef`,
    `AsTargetProof`, `ValueEncoding` fields; no `ScopeRef`/`ApprovalID` in this request;
    `Service.Capture` currently validates engagement existence/finding ownership,
    explicit class/kind, quota, operator-secret metadata/data scans, then seals via
    `Artifacts` with media type `application/vnd.pwnix.evidence+sealed`, persists
    `domain.EvidenceCapture`, exemptions, custody/access/audit events and registry
    entry). `OpenRaw(ctx,captureID,actor,purpose)` requires scoped active exemption +
    hash/artifact match, decrypts via `Sealer`, audits allowed/denied; `Purge(ctx,
    captureID, actor, reason)` refuses while referenced by open finding or active
    `crypto_wallet_findings`, deletes/detaches artifact via reference-safe helper,
    revokes exemptions, keeps metadata/hashes/custody/audit, emits
    `crypto_evidence_purged`, idempotent/retryable; `PromoteLabSeed`,
    `GrantExemption`, `RevokeExemption`, `Reader()`, `BuildManifest`; defaults
    `DefaultRetentionDays=90`, `MaxRetentionDays=365`, `ComputeRetentionUntil(now,days,
    operatorApproved)`; `Service.Capture` calls with `operatorApproved=false` so
    `RetentionDays>90` is rejected, and there is no automated expiry reaper yet.
  - `evidence.Exemptor` interface: `AddScoped(engagementID,evidenceID string, raw []byte)
    error`, `Remove(evidenceID string)`, `RedactExcept(engagementID, text string) string`,
    `Has(engagementID,evidenceID string) bool`; `ScopedExemptor` concrete
    (`NewExemptor`, `NewScopedExemptor`) with fail-closed base redactor behavior and
    concurrency safety. `evidence.Registry` (`NewRegistry(st, redactor)` plus optional
    `Store/Artifacts/Sealer/Redactor/BaseRedactor/Now/Loader` runtime fields) keys by
    exact engagement + capture/purpose scope; `Add`, `AddForEngagement`,
    `AddForEngagementWithScopes`, `AddMasked`, `Remove`, `Retire`, `Has`,
    `LoadExemptions`, `RedactExcept` (compat fail-closed/RedactAll), `RedactExceptFor`,
    `RedactExceptForRedactor`; never restores operator/lab-seed values; removed/foreign
    values stay forbidden.
  - `evidence.AppendixSource{Reader *Store, Exempt Exemptor, Base *vault.Redactor}` with
    `Build(ctx, engagementID, ids) (string,error)` renders raw proof with hashes/custody
    and operator redaction; `Manifest`/`ManifestCapture` + `BuildManifest` /
    `Service.BuildManifest` deterministic counts/hash manifest; `Reader`/`Verification`
    (`Read`, `Verify`); `TrafficPayload`/`TrafficBindingRequest`/`TrafficEvidenceRef`/
    `TrafficEvidence` + `Service.CaptureFindingTraffic`/`ParseTrafficEvidenceMetadata`/
    `TrafficRoleForCapture`; constants `SealedEvidenceMediaType`, `TrafficMetadataKey`,
    event names `crypto_evidence_captured|revealed|purged|promoted`,
    `operator_secret_in_target`, `crypto_custody_updated`; sentinel errors
    `ErrOperatorClassNotCapturable`, `ErrEvidenceScopeRequired`, `ErrEvidenceHashMismatch`,
    `ErrEvidencePurged`, `ErrOperatorSecretInTarget`, `ErrLabSeedNotPromoted`,
    `ErrEvidenceVerificationFailed`, `ErrRetentionOverrideNotApproved`,
    `ErrTrafficRollbackFailed`.
  - API/UI actual: see §4.1; permissions `evidence_raw:read`, `evidence:verify`,
    scoped `evidence:read` list access; raw responses `Cache-Control: no-store`, raw
    audit rows/events; UI masked-by-default explicit reveal, no raw persistence in
    storage/URL/analytics; existing tests cover operator sentinel absence, target
    proof readable, encryption at rest, hash mismatch/tamper, exemptions, lab-seed
    masking/promotion, custody/purge rollback, traffic binding, report ZIP and
    Telegram summaries.
- **What is missing / must be adapted for production hardening ATEC (Task 6):**
  - Plan Task 6 expected new files `internal/evidence/class.go`, `capture.go`,
    `vault.go`, `retention.go`, `service.go`, `internal/store/evidence.go`,
    `internal/domain/evidence_class.go`; actual equivalents are split differently and
    `service.go`/`store.go`/`exempt.go`/`registry.go`/`retention.go`/`custody.go`/
    `traffic.go` already exist. Task 6 must extend the existing package additively and
    preserve all V4/V5 tests/contracts; no duplicate `SecretClass`, `EvidenceKind`,
    `target_evidence`/`evidence_access_log`/`evidence_exemptions` tables or registry.
  - Actual `Service.CaptureRequest` lacks plan fields `Purpose`, `AuthorizationRef`,
    `AsTargetProof`, `SecretClass` (field is `Class` of type `domain.SecretClass`),
    `ValueEncoding`; actual `Store.Capture` lacks plan `Purpose`/`AsTargetProof` but
    has `ScopeRef`/`ApprovalID`/`CaptureSource`/`ArtifactID` binding. Additive
    provenance/binding fields or validation (likely in `provenance_json` and/or
    service layer) and fail-closed authorization binding for the Service capture path
    are needed if the plan's authorization_ref/purpose requirements are enforced; do
    not add a second approval/scope system. `Service.Capture` currently has no
    `ScopeRef`/`ApprovalID` binding enforcement, whereas V4 `Store.Capture` does.
  - Missing explicit `legal_hold` field/behavior, explicit `authorization_ref`/`purpose`/
    `source_class` provenance schema, retention enforcement on purge, purge approval
    gate/API, and automated retention expiry/reaping; existing `Purge` blocks on active
    finding/crypto wallet references but does not check `retention_until` or legal hold,
    and no purge route/approval wiring exists (`evidence_purge` class is documented only).
    Task 6/13 must reconcile these with existing V4 `Store.Purge` custody gate and V5
    `Service.Purge` behavior without duplicating custody or breaking tests.
  - Missing U7/trajectory and knowledge exemptor wiring: `trajectory.CaptureService` has
    no `Exemptor`/evidence field and `SanitizeForCapture(redactor,data)` takes only a
    redactor; `internal/knowledge.Service` has no exemptor field/parameter;
    `internal/knowledge/service.go` redacts only with `vault.Redactor`. Task 6 must add
    additive wiring (keeping nil/invalid behavior fail-closed) and tests for target
    proof survival in encrypted blobs/FTS with operator secrets absent.
  - Missing `pwnixexport -include-target-evidence`: no evidence service/registry loaded,
    no target-evidence option, no `target_evidence_rows`/`operator_secret_redactions`
    manifest fields; default exports only include trajectory/KB content governed by
    base redactor. Task 6 adds flag/flow additively and must preserve default
    reference-only/no-operator-secret behavior.
  - Report/export: `report.Deps.Evidence` + ZIP `evidence/` bundle and manifest refs
    already exist (run/engagement/profile exports), but report Markdown/HTML/appendix
    bodies do not invoke `evidence.AppendixSource` (no `AppendixSource` usage outside
    the evidence package); U4 `ProfileExportOptions` has `IncludeEvidence` and
    `collectEvidenceBundle` requires explicit active report/export exemption. Task 6
    should wire raw proof into the report appendix/exploitation/findings where required
    and preserve existing evidence/ ZIP + secret scan; do not create a second exporter.
  - API/UI parity gap vs plan Task 6: actual evidence API has `GET
    /api/v1/evidence/{id}`, `GET /api/v1/evidence/{id}/raw` (not `/content`), `POST
    /api/v1/evidence/{id}/verify`, list under engagements/campaigns; no
    `GET /api/v1/evidence?engagement_id=&finding_id=&limit=`, no `POST /api/v1/evidence`
    capture route, no purge/exemption routes; UI has `EvidenceViewer`/`EvidencePanel`
    but no `web/app/[locale]/evidence/page.tsx` standalone page or plan's
    `web/lib/evidence.mjs` classifier. Task 6 must adapt route/UI names or add additive
    routes while preserving scoped tokens/permissions/audit masks.
  - `docs/guides/evidence-capture.md` is the V4-era guide and some limitations in it
    are stale relative to V5 code (e.g. V5 `Service.Purge` exists with richer
    revocation/idempotent event handling; V5 `registry`/`manifest`/`retention` helpers
    exist; it still correctly documents the core V4 custody/purge/90-day policy).
    Actual code is authoritative for Task 6; update docs only with evidence.
  - Existing constraints to preserve (do not weaken): operator class/secrets never
    captured/readable/restored; exact operator-secret scans at capture and export;
    lab-seed masking/promotion provenance; encrypted artifact-only storage with 0600/0700
    modes and symlink/path confinement; hash-chain custody and audit with IDs/hashes
    only; fail-closed scope/approval/exemption binding; reference-safe purge (no shared
    artifact deletion); deterministic manifest/no raw content; Telegram summary-only;
    scoped token default-deny and raw permission; no raw evidence in logs/events/LLM
    prompts without explicit scoped exemption; no new migration duplicate evidence
    tables.

## 6. Evidence classification baseline

- **Existing distinctions:** three explicit `domain.SecretClass` values:
  - `operator` (`SecretClassOperator`): provider/LLM API keys, vault/sealing keys,
    Telegram bot token/chat credentials, bridge/Tor/SOCKS credentials (Tor policy itself
    not implemented), harness auth token/master key/backup passphrase, cloud credentials,
    system secrets, unrelated third-party secrets. Always redacted; never valid target
    evidence; DB domain/Store/Service/registry/export checks reject or redact; base
    `vault.Redactor` is seeded with vault/provider/Telegram/cloud secrets.
  - `target_evidence` (`SecretClassTargetEvidence`): authorized target proof
    (private key, seed/mnemonic, keystore, WIF, Solana keypair, flag, DB/source/env
    dump, session/auth token, private message, wallet balance, tx proof, other) —
    encrypted raw retention in sealed artifact with provenance/hash/custody/audit/
    retention; raw readable only through authenticated raw API under scoped active
    exemption for operator/verifier/report export purposes; included in ZIP `evidence/`
    under active report/export exemption; report appendix builder exists for raw proof
    but is not yet wired into report builders; Telegram gets only summary/IDs/hashes.
  - `lab_seed` (`SecretClassLabSeed`): owner-provided lab credentials/fixture seeds;
    captured masked (`access_policy=masked`, `Exempt=false`, `raw_readable=false`, no
    exemptions), never raw-readable until `Service.PromoteLabSeed` with lab provenance
    and audit; promotion keeps `origin_class=lab_seed` and class `target_evidence`.
  - V4 16-kind vocabulary plus V5 additive canonical kinds
    (`mnemonic`, `wif`, `solana_keypair`, `credential`, `message`, `wallet_balance`)
    mapped to V4 `target_evidence.kind` storage + `v5_kind`; closed format/encoding
    validation; screenshot/legacy finding evidence is not valid target proof.
- **Redaction/sealing primitives:** `internal/secrets.Sealer` AES-256-GCM
  (`LoadOrCreate`, `New`, `Seal`, `Open`, `KeyVersion`; 32-byte master key);
  `internal/vault.Redactor` (`NewRedactor`, `BuildRedactor`, `RedactString`,
  `RedactJSON`, `ContainsExactSecret`); `internal/evidence.Exemptor`/`ScopedExemptor`
  and `Registry` scoped exemption/restoration; `internal/evidence.AppendixSource`;
  `internal/trajectory.SanitizeForCapture` capture redaction (+ extra cookie/auth/PII
  patterns); `internal/mitm.SanitizeForReport(capture, base, evidence.Exemptor)`
  (accepts EvidenceExemptor already); `internal/poc.Sanitize`; `internal/campaign`
  service redaction + coverage redaction; `internal/report` `scrubExportOutput`/
  `ValidateExportZip` (default PII scrub + secret/operator checks; target evidence
  preserved only from authorized bundle); `internal/notify` redacted trigger messages
  and channel token sealing; `internal/store` redaction helpers for rows/events.
- **Report/export/dataset paths present:** U4 `report.Deps.Evidence` + profile/run/
  engagement ZIP `evidence/` folder and `manifest.evidence` (`ExportEvidenceRef`;
  `collectEvidenceBundle`); `evidence.AppendixSource` package; report API export routes;
  `cmd/pwnixexport` dataset formats (`sft/dpo/rl/raw`) with encrypted manifest blob and
  `dataset_exports` rows (base redactor only, no target-evidence include flag yet);
  U7 `trajectory.BlobStore` RTENC1 encrypted blobs; `knowledge_items_fts` FTS; U6
  retention reference registry protects evidence/artifact/U7/M6/M7/U8 references and
  `target_evidence`/`evidence_exemptions`/`evidence_custody_entries` are classified in
  the registry; backup archive includes artifacts/U7 blobs and vault/provider/channel
  ciphertext (drill validates key/decrypt sampling).
- **Gap list for classification baseline:** no `evidence.ClassifyArtifact`/provenance
  classifier helper/`web/lib/evidence.mjs`; no standalone evidence page; no evidence API
  list/create/purge/exemption routes; `Service.Capture` lacks V4 `ScopeRef/ApprovalID`
  binding and explicit authorization_ref/purpose/source_class fields; no `legal_hold`
  or purge approval gate; retention fixed default 90/max 365 with no expiry reaper;
  no trajectory/knowledge exemptor wiring; no pwnixexport target-evidence flag/manifest
  counts; report text/appendix not wired to `AppendixSource`; `operator`/unknown class
  defaulting semantics differ from addendum text (unknown rejected fail closed);
  Tor-only classification/egress policy absent (M11); V4/V5 docs stale in places.

## 7. Gap register

Mapping baseline gaps to Production Hardening Tasks 2–14 (all Tasks 2–14 remain
unimplemented at Task 1; use actual names in §2–§6, not plan placeholders):

| Task | Missing/needed at baseline | Existing hooks to reuse / adaptation |
|---|---|---|
| **2** Production config/bootstrap/health/readiness/version | No `internal/config/production.go`, `DeploymentMode`, `ProductionSettings`, `ValidateProduction`; no `PWNIX_DEPLOYMENT_MODE` config field (only Telegram override check), no `PWNIX_SINGLE_OPERATOR_ACK`/`PWNIX_TLS_TERMINATED`/`PWNIX_READY_PATH`/`PWNIX_SHUTDOWN_TIMEOUT`/`PWNIX_HTTP_SHUTDOWN_TIMEOUT`; no `internal/api/readyz`/`version`/`internal/buildinfo`; no `cmd/pwnixops`, `scripts/pwnix-bootstrap.sh`, `scripts/ops-config-check.sh`; `rtw` has no heartbeat file; compose healthcheck is `/api/v1/health` only; no `PWNIX_HTTP_ADDR` loopback enforcement in production mode. Add validators/fields additively; keep `local` behavior and existing config tests; check `PWNIX_ENV=production`/`PWNIX_DEPLOYMENT_MODE=production` consistency; no new migration. | `internal/config.Config`/`Load`, `PWNIX_*` envs, `internal/api/server.go` health handler, compose `rtd`/`rtw`/`dind`, existing `scripts/pwnix-docker.sh`, `internal/buildinfo` absent must be created; Task 1 contract test resolves the baseline report by default when `PWNIX_BASELINE_REPORT` is unset. |
| **3** Graceful shutdown / queue lease drain | `queue.Queue` has `Enqueue`, `Claim`, `Heartbeat`, `Complete`, `Fail`, `ReclaimExpired`, `ErrLeaseLost`; no `Release`; `engine.WorkerLoop` has `Engine/Logger/PollInterval/ReclaimInterval/LeaseTTL`, no `ShutdownTimeout`; `WorkerLoop.Run` on ctx cancel leaves in-flight lease untouched; `rtw` no drain hooks/logs; compose no `stop_grace_period`; `rtd` shutdown timeout absent. Add owner-checked `Release`/drain preserving attempts/payload and bounded cancellation; wire `rtd`/`rtw` signal handling, SSE cancel, compose grace; tests actual names. | `internal/queue/queue.go`/`sqlite.go`, `internal/engine/loop.go`/`engine.go`, `cmd/pwnixw`, `cmd/pwnixd`, `compose.yaml`. |
| **4** Upgrade preflight/migration plan/restore rollback | No `internal/ops/preflight.go`/`migration.go`/`cmd/pwnixops`; `store.Open` auto-migrates; migration guard only sequence/predecessor; no read-only schema inspect helper, no `scripts/pwnix-upgrade.sh`/`pwnix-rollback.sh`, no `docs/guides/upgrade-rollback.md`. Build read-only raw SQLite/goose inspect (avoid `store.Open`), check config/perms/integrity/version/pending/active jobs/backup age/disk/pins/no lab markers; restore via U6 `backup.Restore`/`Verify`; no down migrations. | `internal/store/migrations_guard.go`, goose version APIs, `internal/backup`, `cmd/pwnixbackup`, `scripts/pwnix-backup.sh`. |
| **5** Backup/restore/DR drill automation | U6 `backup.Create/Inspect/Verify/Restore/Drill` + CLI/script exist, but no `internal/ops/drill.go`, `cmd/pwnixops`, `scripts/ops-backup-drill.sh`/`ops-dr.sh`, `docs/guides/disaster-recovery.md`; no WAL-under-write/artifact/vault/U7 blobs/ATEC evidence decrypt/dataset manifest/retention proof orchestration; no disposable DR project workflow. Reuse archive format/CLI exactly; call `Create/Inspect/Verify/Restore` (not new format); include evidence ciphertext/decrypt and retention dry-run; no passphrase argv/env value. | `internal/backup` names/sentinels, `internal/evidence.Service.OpenRaw/Purge`, U6 `pwnix-backup.sh`/`pwnix-docker.sh`, `internal/metrics`/`retention` for checks; actual `Store` `Get` methods. |
| **6** ATEC classification/custody/exemption/report/dataset/UI | V4/V5 already provide `internal/evidence` Store/Service/Registry/Exemptor/AppendixSource/Manifest/Reader/Traffic, domain classes/kinds, `target_evidence`/access/custody/exemption tables, API raw/verify/list, EvidenceViewer, report ZIP evidence bundle, retention 90/365 helpers, purge tests. Missing/adapt: no `class.go`/classifier; Service capture lacks ScopeRef/ApprovalID/authorization_ref/purpose/source_class/legal_hold fields/checks; no proper purge approval/retention-gated purge/expiry; no evidence list/create/purge/exemption routes or `/content` alias; no standalone evidence page/`evidence.mjs`; no trajectory/knowledge exemptor wiring; no `pwnixexport -include-target-evidence`/manifest counts; report text/appendix not using `AppendixSource`; docs stale. Adapt by extending existing package/domain/API/UI/tests; never duplicate tables/types/registry; keep V4/V5 security tests and 90-day/custody laws; add migration only if proven unavoidable (next free `00031`, renumber after fresh `ls`). | `internal/evidence/*`, `internal/domain/v4_evidence.go`/`evidence.go`, `internal/store/evidence.go`, `internal/api/evidence.go`/`auth.go`, `internal/report/evidence_bundle.go`/`export.go`/`export_profile.go`, `internal/mitm/capture.go`, `web/components/EvidenceViewer.tsx`/`EvidencePanel.tsx`, `cmd/pwnixexport`. |
| **7** Master-key/token/passphrase rekey | No `internal/ops/rekey.go`/`sealed_registry.go`, `cmd/pwnixops rekey`, `scripts/rt-rotate-keys.sh`; existing sealed columns/blobs listed in §4.6 (provider/intel/vault/cloud/oast/notify/evidence/trajectory/dataset/knowledge); no sealed-column schema audit or atomic old->new re-encryption/rollback; token rotation exists `pwnix-docker.sh rotate-token`/U6 script; backup passphrase rotation not scripted. Enumerate all sealed columns/blobs via registry + schema scan fail-closed; use `secrets.LoadOrCreate`/`Sealer`/`artifacts.Store`/`vault`/`evidence.Service`; stop services, fresh backup first, atomic temp/rename, verify decrypt, rollback on failure; M11/Tor fields not present yet but must be added when M11 lands. | `internal/secrets`, `internal/vault`, `internal/evidence`, `internal/trajectory.BlobStore`, `internal/notify`, `internal/cloudbroker`, `internal/store/migrations` sealed columns, `scripts/pwnix-docker.sh rotate-token`. |
| **8** Prometheus/alerts/SLO/logs/budgets | Existing `internal/metrics.Service.Snapshot` + `GET /api/v1/metrics/operational`; missing `internal/metrics/prometheus.go`, `internal/api/metrics.go` Prometheus route `GET /api/v1/metrics/prometheus`, `ops/prometheus/production.rules.yml`, `ops/slo/production.json`, `ops/budgets/production.json`, `internal/ops/slo.go`/`alerts.go`/`logs.go`, `cmd/pwnixops slo/alerts/logs`, `scripts/ops-check-alerts.sh`, `docs/guides/observability.md`. Use same Snapshot source; no secrets/paths/IDs; SLO insufficient data never pass; log rotation settings already `LogDir/LogMaxBytes/LogMaxFiles` + `internal/api/system_logs.go`; rule names checked against exposition. | `internal/metrics`, `internal/api/metrics.go`, `internal/api/system_logs.go`, `internal/config`, `compose`/scripts, `internal/ops` package. |
| **9** Capacity/load/perf benchmarks | No `internal/ops/capacity.go`, `cmd/pwnixops capacity`, `ops/budgets/production.json`, `scripts/ops-capacity-bench.sh`, capacity section in production-readiness guide. Provide bounded quick/full workloads over existing stores/backup/retention/metrics/evidence, temp fixture data only, actual elapsed/samples, skip reasons; no fake numbers. | `internal/ops` (new), `internal/store`/`queue`/`artifacts`/`backup`/`retention`/`metrics`/`evidence`, `cmd/pwnixops`. |
| **10** Chaos/restart/dind outage drills | No `internal/ops/chaos.go`, `scripts/ops-chaos.sh`, production-readiness drill section; no disposable-project kill-worker/restart-dind/disk-full/sqlite-lock/backup-under-write orchestration; U6 soak/chaos tests only in-process deterministic store tests. Use disposable `COMPOSE_PROJECT_NAME`, bounded timeouts/cleanup, recovery evidence required; no `docker system prune`; follow U6 `pwnix-docker.sh`/compose services; existing `scripts/soak-suite.sh`. | `internal/ops` (new), compose `dind/rtd/rtw`, `internal/engine/loop.go`, `internal/queue`, `internal/backup`, U6 soak scripts, `scripts/pwnix-docker.sh`. |
| **11** Dependency/vuln/SBOM/release policy | No `internal/ops/release.go`/`sbom.go`, `cmd/pwnixops release-check`, `ops/release-policy.json`, `scripts/ops-release-check.sh`, `scripts/ops-sbom.sh`, `docs/guides/release-checklist.md`; Dockerfiles lack buildinfo ldflags (no `internal/buildinfo`); U6 pin manifest/scripts exist (`internal/hardening`, `verify-image-pins.sh`, `security-scan.sh`), no scan service/profile and optional vuln scan truthfully skipped (`scanner_unavailable`/`opt_in_env_not_set`). SBOM must reuse `DefaultPinManifest`/Dockerfiles/npm/Go module data, deterministic, no secrets; release gate checks allowlist expiry/owner, pins, migrations/backup/readiness/SLO, honest missing-scan limitation. | `internal/hardening`, `scripts/verify-image-pins.sh`, `scripts/security-scan.sh`, `compose.yaml`/Dockerfiles, `go.mod`/`web/package-lock.json`, `internal/ops`/`cmd/pwnixops`. |
| **12** Incident/disclosure/single-operator/offline | No `docs/guides/security-disclosure.md`, `deployment-boundaries.md`, `offline-airgap.md`, `compose.offline.yaml`, `scripts/offline-bundle.sh`/`offline-install.sh`, `internal/ops/offline.go`, `ops/tabletop/`; existing single-operator auth/token/cookie and `docs/guides/security-model.md`, `incident-safety-sop.md`, `operator-runbook.md`, `secrets-rotation.md`; no Tor policy implementation. Add bundle manifest checksums/images/digests/version, exclude secrets/master key, offline compose overrides pinned local images, install verification; document single-operator boundary/no RBAC/MFA and offline limits truthfully, link U6 docs rather than duplicate; preserve Tor fail-closed residual/M11 hand-off. | U6 pin manifest/scripts, `compose.yaml`, `scripts/pwnix-docker.sh`, docs guides, `internal/config`, `internal/evidence` (no secrets in bundle), `internal/ops`/`cmd/pwnixops`. |
| **13** Integrity/audit chain/retention/evidence purge verification | No `internal/ops/integrity.go`/`retention_verify.go`, `cmd/pwnixops verify-integrity/verify-retention/purge-evidence`, `internal/engine/integrity_job.go`, `scripts/ops-integrity.sh`, `PWNIX_INTEGRITY_TICK_SECONDS`; existing event hash-chain (`store.VerifyEventChain`/metrics chain check), U6 retention `Plan/Run`/`ArtifactReferenceRegistry`, V5 `evidence.Service.Purge`/custody/audit, artifact/blob stores, migrations; no scheduled `integrity_check` job, no purge CLI, no retention-reference verification including evidence citations, no legal-hold/approval/retention-gated purge verification. Add read-only bounded checks (PRAGMA integrity_check/foreign_key_check/schema version/event chain/artifact/blob hashes/ATEC decrypt/dataset manifests/retention dry-run), sanitized reports, job coalescing/no deletion, reuse existing tables (job kind `integrity_check`, no new table), honor evidence purge constraints and V5 tests. | `internal/store` (`ArtifactReferenceRegistry`, events, `Get*` queries), `internal/evidence`, `internal/backup`, `internal/artifacts`, `internal/trajectory.BlobStore`, `internal/retention`, `internal/engine/jobs.go`, `cmd/pwnixops`. |
| **14** Runbooks/final acceptance/roadmap | No `docs/guides/production-readiness.md`, `scripts/run-production-readiness.sh`, `docs/superpowers/reports/<date>-production-hardening.md`; U6 docs exist and must be extended with links; final gate must run full Go/web/readiness/ATEC/evidence/capacity/chaos/release/integrity checks in Docker, record truthful skips/limitations, rollback command, residual Tor blocker, and use computed UTC report date. Task 1 contract test defaults to `docs/superpowers/reports/*-production-hardening-baseline.md` when `PWNIX_BASELINE_REPORT` is unset (env still overrides). | All prior tasks, U6 runbooks/scripts/report, `docs/guides/production-readiness.md` new, roadmap only after gates pass. |

### 7.1 M8–M11 hand-offs

- **M8 (Recon MVP, after production hardening):** Task 1 re-verifies actual HEAD;
  production config/preflight must not assume lab profiles are enabled; M8 tool/image
  pins must extend the single hardening manifest; offline/release/SBOM policy applies
  to M8 lazy images; no duplicate pin list or compose service under a second source.
- **M9 (coverage report/ATT&CK Navigator/canary/staged archive/telemetry):** Must add
  new routes/fields to U6 security matrix and re-run U6/security/retention/backup checks;
  U4 `BuildAttackNavigatorLayer`/`ReportJSON`/export profile contracts are available for
  consumption; evidence/ATEC APIs and custody/audit must be reused; any new
  artifact-reference columns must be added to `store.ArtifactReferenceRegistry` and
  Task 13 integrity/retention verification; production acceptance must be re-run after
  M9 (Task 14 report records post-M9 re-verification or explicit skip).
- **M10 (mobile/desktop assigned targets):** Consumes V4 contracts (`target_evidence`,
  `EvidenceViewer`, `platform_targets`/`mobile_devices`/`mobile_app_authorizations`/
  `capability_registry`/`tool_profiles`), not a second lab/target/evidence store;
  production hardening Task 6 changes need M10 compatibility tests; offline/release
  manifests include M10 pins; no lab target mode added by production hardening.
- **M11 (Tor-only egress/partner flags):** Mandatory global Tor-only policy is not
  implemented by production hardening; M11 owns Tor package/image/transports/resolver,
  `tor_unavailable` fail-closed gates, tests/audit, and re-certification. M11
  `FlagExemptor` must adapt to `evidence.Exemptor`/`evidence.Registry`/
  `SecretClassTargetEvidence` (existing V4/V5 evidence package; no duplicate raw
  store/registry/table/type); M11 partner flags add `evidence_capture_id` metadata only;
  Task 7 rekey registry must include any M11-sealed columns/blobs when present (currently
  absent) and fail closed if unregistered. Production/Internet-target sign-off remains
  blocked until M11 lands and re-certification passes; continue lab/fixture-only scope
  until then.

## 8. Deviations

Explicit plan wording vs actual tree adaptations (all recorded; Task 1 adds no code
beyond `internal/ops/doc.go` and `internal/ops/contract_test.go`):

1. **Execution HEAD vs planning HEAD:** plan/addendum cite planning HEAD `320047c`;
   execution base is `main@ce3994a` (U6 12/12 merged, V3/V4/V5/U4/U7/U8 landed). All
   contract names below are verified at `ce3994a`; none of the plan placeholders were
   assumed. `internal/ops` did not exist; Task 1 created only `internal/ops/doc.go` and
   `internal/ops/contract_test.go` (the contract gate test). `cmd/pwnixops` does not
   exist yet.
2. **ATEC plan Task 6 file/package split vs existing V4/V5 implementation:**
   `internal/evidence` already exists with `Store`, `Service`, `Registry`, `Exemptor`,
   `ScopedExemptor`, `AppendixSource`, `Reader`, `Manifest`, `Traffic*`, `retention.go`,
   `custody.go`, `rollback.go`; `internal/domain` already defines `SecretClass` and
   `EvidenceKind`; `internal/store/evidence.go` and migrations `00025`/`00026` exist.
   There is no `internal/evidence/class.go`, `capture.go`, `vault.go`, or
   `internal/domain/evidence_class.go`; do not create duplicate types/tables/packages.
   Extend actual files additively (actual `CaptureRequest` uses `Class domain.SecretClass`,
   `Kind domain.EvidenceKind`, `Format`, `ProvenanceJSON`, `RequestExemptionScopes`,
   `RetentionDays`, `CapturedBy`, `KeyFingerprint`; actual `Store.Capture` has `ScopeRef`,
   `ApprovalID`, `ArtifactID`, `CaptureSource`, `Class`, `Kind`, `Encoding`, `Raw`).
3. **Secret class defaulting:** plan/addendum prose says unknown values default to
   `operator`; actual `domain.SecretClass.Valid()`/`Service.Capture`/`Store.Capture`
   reject empty/invalid classes (and explicitly reject `operator` as capture). Preserve
   fail-closed rejection unless a new classifier path is deliberately added in Task 6;
   no blanket anti-capture rule was added.
4. **ATEC API/UI names:** plan Task 6 says `GET /api/v1/evidence?engagement_id=...`,
   `GET /api/v1/evidence/{id}/content`, and a `web/app/[locale]/evidence/page.tsx`; actual
   routes are `GET /api/v1/evidence/{id}`, `GET /api/v1/evidence/{id}/raw` (purpose
   query), `POST /api/v1/evidence/{id}/verify`, with lists at
   `/api/v1/engagements/{id}/evidence` and `/api/v1/campaigns/{id}/evidence`; existing UI
   components are `EvidenceViewer.tsx`/`EvidencePanel.tsx` (no standalone evidence page).
   No evidence list/create/purge/exemption routes exist. Task 6 must add/alias
   additively and preserve scoped permissions/audit/no-store headers.
5. **ATEC purge/retention semantics:** plan Task 6/13 says purge after retention/legal
   hold/approval; actual V4 `Store.Purge` is custody-gated (`retained` -> `purged`) with
   actor validation, while V5 `Service.Purge(ctx,captureID,actor,reason)` blocks active
   finding/crypto-wallet references, revokes exemptions, deletes/detaches artifacts
   reference-safely, appends custody/access/audit/event, is idempotent/retryable, and has
   no legal-hold/retention-time or approval parameter; `Service.Capture` enforces fixed
   default 90-day retention/max 365 with operator approval unavailable (`operatorApproved=
   false`), and no expiry reaper exists. Task 6/13 must add legal-hold/approval/retention
   checks additively without weakening V4/V5 purge tests or custody chain; `Service.Capture`
   currently lacks V4 `Store.Capture`'s `ScopeRef`/`ApprovalID`/binder enforcement.
6. **U7 trajectory/knowledge integration:** plan Task 6 says modify
   `internal/trajectory/capture.go`/`sanitize` to accept an exemptor; actual sanitizer is
   `internal/trajectory/redact.go` `SanitizeForCapture(redactor *vault.Redactor, data []byte)`
   with no exemptor parameter, and `CaptureService`/`knowledge.Service` have no exemptor
   field. Add additive exemptor hooks (nil fail-closed) and tests preserving chat-source
   (`run|supervisor|assistant`, assistant NULL engagement) redaction and migrations
   `00022`/`00023`; no duplicate sanitizer.
7. **pwnixexport flags:** actual flags are single-dash `-out`, `-format`, `-since`,
   `-until`, `-engagement`, `-profile` (`web|apt_internal|cloud|research` engagement
   profile), `-source` (`run|supervisor|assistant`), `-min-reward`, `-split`,
   `-schema-version`; plan's `-include-target-evidence` is absent, as are target-evidence
   manifest counts and evidence-service loading. Task 6/13 must add the flag additively
   (GNU/flag package conventions) and preserve default no-raw-target-evidence behavior.
8. **Report integration already partially landed:** `report.Deps.Evidence` and
   `collectEvidenceBundle` already package authorized target evidence into ZIP
   `evidence/` for run/engagement/profile exports with `ExportEvidenceRef` manifest and
   `validateTargetEvidenceEntry`; plan Task 6 should extend this existing path rather
   than add a second exporter. Actual report Markdown/appendix does not call
   `evidence.AppendixSource` yet; profile export manifest schema is 2 (`profile_report`)
   while run/engagement manifest schema is 1; `ProfileExportOptions` has `IncludeEvidence`
   and `RedactPII`/`IncludePII` semantics as documented in §4.3.
9. **U6 hardening/backup/retention/metrics names:** actual exported APIs are in §2; no
   `internal/hardening/verify.go`; `backup.Verify` takes `VerifyOptions{}` while
   `Inspect` returns `Manifest`; Go CLI `rtbackup` has no `export`/`list` subcommands
   (those are script commands); retention `Service` fields/`Report`/events and
   `PWNIX_RETENTION_TICK_SECONDS` are actual; metrics only has `/api/v1/metrics/operational`
   (no Prometheus route yet). Task 5/7/8/13 must use these actual names.
10. **Config production hooks:** `PWNIX_DEPLOYMENT_MODE` already appears only as a
    Telegram loopback override guard in `internal/config/config.go`; no `DeploymentMode`
    config field/validator exists. Task 2 must add fields/validation additively without
    breaking existing Telegram/config tests; production compose healthchecks use
    `/api/v1/health`, and `rtw` has no heartbeat file yet. The Task 1 contract test
    adapts the plan snippet's fatal-empty-env behavior: a non-empty
    `PWNIX_BASELINE_REPORT` overrides, while an unset env resolves the deterministic
    latest `docs/superpowers/reports/*-production-hardening-baseline.md` from the
    module root (fatal if none or if an explicit override path is missing), keeping
    normal `go test ./...` green.
11. **V3/U4 contracts actual locations:** report gate is in
    `internal/engine/campaign_review.go` + `campaign_tools.go` (`request_report`,
    `campaign_report_authorized`, `ToolRequestReport` in `agents/supervisor.go`), not a
    separate package; triggers are `domain.CampaignTrigger` + `internal/campaign/notify.go`
    (`NotifyService`, `Notifier`, `RenderTriggerMessage`), not `internal/campaign/trigger`;
    skills are `internal/agents/skills.go` + embedded markdown, not a new loader; U4
    Navigator is `internal/report/navigator.go` `BuildAttackNavigatorLayer`, not a
    separate package. Task 6/14 docs must reference actual symbols/files.
12. **Compose/U6 scripts:** `docker compose -p pwnix config --services` default returns
    `dind rtd rtw`; all-profile config has 33 services and 17 profiles, no `scan`
    service/profile; default `gotool` is under `dev` profile (use `--profile dev` or
    `docker run` fallback), `gotool-race` under `race`, `dind` profile has
    `gotool-dind`. U6 added `web-e2e` under `e2e`; `rtw` compose section has no
    `stop_grace_period`/`readyz` healthcheck yet. Context: plan says `scripts/pwnix-bootstrap.sh`
    while addendum mentions `scripts/rt-bootstrap.sh`; neither exists yet — Task 2 should
    use the plan filename unless adapted and record it.
13. **Tor-only policy:** plan global constraints require Tor-only Internet target egress;
    actual tree has no `internal/tor`, no Tor SOCKS/DNS guard, and U6 report explicitly
    blocks production/Internet-target sign-off. Production hardening tasks do not
    implement Tor (M11 owns it); Task 1 performed no egress and claims no Tor compliance.
    Residual risk/audit path recorded in §9.

## 9. Verification and residual risks (Task 1 evidence)

- **Report date:** `date -u +%F` returned `2026-12-24`; filename and header use this
  computed execution date.
- **TDD contract gate:** `internal/ops/contract_test.go` reads a non-empty
  `PWNIX_BASELINE_REPORT` override, or when unset resolves the deterministic sorted
  latest `docs/superpowers/reports/*-production-hardening-baseline.md` from the module
  root (fatal if none or if an explicit override path is missing); repo-relative paths
  resolve against the module root (Go runs package tests with cwd at the package
  directory). It reads the report file and asserts required sections as both text and
  markdown headings: `Planning HEAD`, `U6 contracts`, `Actual interfaces`, `Migration
  list`, `ATEC baseline`, `Evidence classification`, `Gap register`, `Deviations`.
  Path-resolution subtests cover unset-env default, env override, and explicit
  nonexistent env failure; no-env `go test ./internal/ops -count=1 -v` passed all
  cases.
  - **Fail-first (report temporarily moved aside), serialized Docker lock:**
    `docker run --rm --network none -v <worktree>:/src -w /src -v
    rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build -e
    PWNIX_BASELINE_REPORT=docs/superpowers/reports/2026-12-24-production-hardening-baseline.md
    rt-research-wt-u6-t6-gotool:latest go test ./internal/ops -run
    TestBaselineReportCoversContracts -count=1` -> rc `1`, FAIL:
    `read baseline report "/src/docs/superpowers/reports/2026-12-24-production-hardening-baseline.md":
    ... no such file or directory`.
  - **After report present, serialized Docker lock:** same `go test ./internal/ops -run
    TestBaselineReportCoversContracts -count=1` -> `ok pwnix/internal/ops 0.043s`;
    targeted route matrix `go test -v ./internal/api -run
    TestU6SecurityAuthzMatrixAllRoutes -count=1` -> PASS, log confirmed `331 registered
    non-public routes (plus 3 public)`.
  - **Full Go gate, one serialized Docker run (`--network none`, gotool image
    `rt-research-wt-u6-t6-gotool:latest`, persistent Go module/build cache volumes,
    `PWNIX_BASELINE_REPORT` set):** `go build ./... && go vet ./... && test -z
    "$(gofmt -l .)" && go test -p 1 ./... -count=1 -timeout 30m` -> rc `0`; output
    `FORMAT_VET_BUILD_OK`, `100` `ok` test packages, `6` `[no test files]` packages,
    `0` failures. No host Go/Node final was used.
- **Actual Docker inspection commands used:** `ls internal/store/migrations`;
  `rg` exports/flags/routes/config; `docker compose -p pwnix config --services` ->
  `dind rtd rtw`; `config --profiles` -> 17 profiles; `docker compose -p pwnix
  --profile '*' config --services | sort` -> 33 services, no scan service/profile;
  `git diff --stat 96c9c94..ce3994a -- internal/store/migrations` empty; `git
  diff --check` no output. No host Go/Node final was used.
- **Residual / Tor-only policy and audit note:** Mandatory global policy
  `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md` (operator decision
  2026-12-24) requires all Internet/victim target egress through Tor SOCKS5 + DNS-over-Tor
  and fail-closed `tor_unavailable`; current code has no Tor implementation and the
  read-only audit `docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md` found
  all existing outbound paths direct/not policy-compliant. This baseline records the
  gap honestly: production hardening Tasks 2–14 must not claim Tor compliance or perform
  Internet-target validation; M11 owns Tor wiring and re-certification; safe scope until
  then is private/internal lab and fixture only. No target or Internet egress occurred
  during Task 1.
- **Deferred/no-code scope:** Task 1 changes only `internal/ops/doc.go`,
  `internal/ops/contract_test.go`, and this baseline report. Tasks 2–14 remain
  unimplemented; no migration was added/edited; no `.superpowers/`, generated web
  output, secrets, or target evidence were staged.
