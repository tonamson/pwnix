# RT Research V2 U6 — Hardening & Certification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Certify RT Research V2 for production operation by pinning every container image by digest with verified reproducible Go builds, adding encrypted backup/restore/drill and safe retention, delivering a bounded soak/chaos/security suite, exposing an authenticated read-only operational metrics dashboard, and writing the operator runbooks, safety SOP, threat model, secrets-rotation and incident-response documentation with truthful certification evidence.

**Architecture:** Extend the existing M1–M5 control plane with focused hardening packages: `internal/hardening` (image-pin scanner), `internal/backup` + `cmd/rtbackup` (chunk-encrypted backup archive, restore drill, retention CLI), `internal/retention` (safe cleanup service + job/API), `internal/metrics` + store metrics queries (operational/system health snapshot), new `rtbackup` binary baked into `rtd`/`rtw` images, new compose profile `scan` for opt-in vulnerability scanning, soak/chaos/security tests in existing packages using real SQLite/queue/ratelimit and fake external services, and operator/security docs under `docs/guides/` plus root `README.md`. No new database migration is required: retention settings/last-run use the existing generic `settings` table, and metrics are read-only queries over existing tables/filesystems.

**Tech Stack:** Go 1.26 stdlib (`crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/pbkdf2` if available else local PBKDF2-HMAC-SHA256, `archive/tar`, `compress/gzip`, `database/sql` + `modernc.org/sqlite`), existing Docker/dind/rtguard, chi API, Next.js static export UI, EN/VI messages, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md` §8 (safety/governance), §9 (labs/eval), §10 U6, §11 risks, §12 DoD; `docs/superpowers/plans/2026-12-17-rt-research-master-delivery-roadmap.md` §7 U6 + §8 production hardening.

## Global Constraints

- **100% Docker:** every Go/web/test/build command runs via `docker compose run --rm gotool ...`, `docker compose run --rm web ...`, or `docker compose build ...` from `compose.yaml`; never host `go`, `node`, `npm`, or `npx`. Docker CLI/compose is the only host orchestration tool. Compose project name is pinned by scripts (`COMPOSE_PROJECT_NAME=rt-research`).
- **Commits:** commit completed work task-by-task, never push. Commit messages follow `feat(v2-u6): ...` (fix rounds may use `fix(v2-u6): ...`). Never stage `.commandcode/` or `.superpowers/` (update the local SDD ledger under `.superpowers/sdd/...` only, never commit it).
- **Migrations:** latest applied migration is `00006_m4_kb.sql`. U6 must not add a migration: use generic `settings` (`GetSetting`/`PutSetting`), existing tables, and read-only queries. If a task proves a migration is unavoidable, use the next sequential number after every migration actually applied on the execution branch (currently `00007_...`) and write a renumber note because planned U1/U7/U8 migrations (`00005`–`00013`) overlap current `00005_m2b_intel.sql`/`00006_m4_kb.sql` and must be renumbered by the executing milestone before apply. Never edit migrations `00001`–`00006` or renumber already-applied files.
- **Truthful verification:** never invent or guess image digests, test results, vulnerability findings, backup/restore outcomes, or "green" claims. Resolve digests from the registry with Docker, verify every Dockerfile build succeeds, run every command you report, and record skipped/gated checks explicitly as skipped with reason.
- **Secrets:** provider/intel/vault keys, auth tokens, passphrases, and target secrets never appear in logs, events, artifacts, reports, metrics responses, tests fixtures (use sentinel strings), errors, or commit messages. Backup archives are encrypted AES-256-GCM with an operator passphrase and fail closed on missing/weak passphrases; never store the passphrase in args, env dumps, or the archive. No secret redaction may be bypassed for "convenience".
- **Safe cleanup:** retention and backup/restore must preserve shared content-addressed artifacts (multiple metadata rows sharing a SHA), never follow symlinks outside managed dirs, never prune audit `events` (`events` hash-chain is immutable), and fail closed on archive traversal/hash mismatch/partial restore.
- **UI:** all new text has EN/VI parity; follow existing design system/components and read-only/token-gated patterns; after any web build restore `web/tsconfig.json` and `web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`, and never commit generated `web/out`/`web/.next`.
- **Existing behavior:** keep M1–M5/UI tests green; additive API fields only unless a task explicitly adds a new route/settings endpoint; no placeholders; bounded responses/inputs/timeouts.
- **Environment drift:** U6 executes after U1–U5 (and M6/M7 when available). Tests/scripts must scan/handle files and V2 reference tables that exist at execution time, and documentation must state what was actually present/verified at certification time.

## Assumptions & Scope Boundaries

- Single-operator local model (Bearer token / `rt_auth` cookie) remains unchanged; "read-only auth" for metrics means normal operator authentication with GET-only endpoints, no anonymous metrics.
- Backups contain the live data directory's managed contents (`rt.db` consistent snapshot, `master.key`, `auth.token`, `artifacts/`, `logs/`, and any other regular files under the data dir except excluded `backups/`, WAL/SHM, temp/staging dirs). The archive is always encrypted; the operator supplies a passphrase via file or stdin. Losing the passphrase makes the backup unrecoverable (documented).
- Cost estimation is not currently stored by providers/usage (`price_table_json` is unused); metrics report tokens/requests and explicitly document that USD cost is not tracked rather than fabricating a cost figure.
- QEMU/live external lab validation, real cloud/provider network calls, and vulnerability-database scans are out of the default certification gate; optional/gated checks are clearly marked and recorded truthfully.
- Backup/restore CLI requires the stack stopped for restore; scripts enforce/make this visible; the CLI refuses unsafe in-place overwrites without `--force` and preserves the previous managed files under `.restore-old-<timestamp>/`.

## File Structure

| File | Responsibility |
|---|---|
| `docker/*.Dockerfile`, `compose.yaml`, `internal/sandbox/{manager.go,inteltools.go}`, `scripts/lab-smoke.sh` | Digest-pinned base/dev/dind/lab/scan images, embedded sandbox Dockerfiles synced, deterministic Go build flags |
| `internal/hardening/{pins.go,pins_test.go}` | Scan repo Dockerfiles/compose/embedded Dockerfiles for unpinned refs and digest mismatches |
| `internal/backup/{format.go,manifest.go,archive.go,create.go,verify.go,restore.go,drill.go,*_test.go}` | Encrypted `.rtbak` archive format, manifest/hash validation, DB snapshot, restore staging/swap, drill |
| `cmd/rtbackup/main.go` (+test) | `create`, `verify`, `restore`, `drill`, `retention`, `help` CLI with passphrase-file/stdin handling |
| `internal/domain/retention.go`, `internal/retention/{policy.go,service.go,*_test.go}`, `internal/store/retention.go` | Retention policy defaults/validation, safe artifact/backup/log/KB/report pruning, preview/apply report |
| `internal/api/retention.go` (+test), `internal/engine/retention_job.go` (+test), `internal/config/config.go`, `cmd/rtw/main.go` | Retention settings GET/PUT, run enqueue, `retention` queue job, periodic scheduler env |
| `internal/store/metrics.go` (+test), `internal/metrics/{service.go,fs.go,disk_linux.go,disk_other.go,*_test.go}`, `internal/api/metrics.go` (+test) | Operational health snapshot: runs/jobs/workers/approvals/usage/KB/curator/reports/events/storage/security counters |
| `internal/api/server.go`, `cmd/rtd/main.go` | Wire new routes and metrics/retention enqueuer dependencies |
| `web/app/[locale]/system/page.tsx`, `web/app/[locale]/settings/retention/page.tsx`, `web/components/{SystemMetricsClient,RetentionClient}.tsx`, `web/components/Sidebar.tsx`, `web/app/[locale]/settings/layout.tsx`, `web/lib/{api.ts,apiPaths.mjs,apiPaths.d.mts,types.ts,metrics.mjs,metrics.d.mts}`, `web/messages/{en,vi}.json`, `web/tests/*` | System health dashboard + retention settings UI, EN/VI, typed API, tests |
| `scripts/{verify-image-pins.sh,repro-build-check.sh,resolve-image-pins.sh,rt-backup.sh,soak-suite.sh,security-scan.sh,run-certification.sh}`, `scripts/rt-docker.sh` | Docker-only verification/operations/certification scripts |
| `internal/{store,queue,engine,ratelimit,api,intel,scope,backup}/u6_*_test.go` / `soak_*_test.go` | Soak/chaos/security matrix tests |
| `README.md`, `docs/guides/{operator-runbook.md,backup-restore-retention.md,digest-pinning.md,secrets-rotation.md,security-model.md,incident-safety-sop.md,security-test-matrix.md,certification.md}`, `docs/superpowers/reports/2026-12-17-rt-research-v2-u6-certification.md` | Operator/SOP/security docs, checklist, evidence |

---

### Task 1: Digest pinning audit + reproducible build verification

**Files:**
- Modify: `docker/gotool.Dockerfile`, `docker/rtd.Dockerfile`, `docker/rtw.Dockerfile`, `docker/rtguard.Dockerfile`, `compose.yaml`, `internal/sandbox/manager.go`, `scripts/lab-smoke.sh`; check `internal/sandbox/inteltools.go`, and any `docker/*.Dockerfile` or embedded Dockerfiles under `internal/runtime/`/`internal/sandbox/` present at execution.
- Create: `internal/hardening/pins.go`, `internal/hardening/pins_test.go`, `scripts/verify-image-pins.sh`, `scripts/resolve-image-pins.sh`, `scripts/repro-build-check.sh`; optionally modify `web/next.config.ts` for deterministic build ID if verification shows nondeterminism.
- Update affected tests in `internal/sandbox/manager_test.go` that assert exact `FROM alpine:3.22` raw strings.

**Interfaces:**
- `hardening.CheckImagePins(repoRoot string) ([]PinViolation, error)` with `PinViolation{Path,Line,Ref,Reason}`.
  - Rules: every `FROM` in `docker/*.Dockerfile` and embedded `FROM` lines in non-test Go raw strings under `internal/sandbox/` and `internal/runtime/` must be `FROM <ref>@sha256:<64hex> [AS <stage>]` or `FROM scratch`; stage aliases are allowed only if a prior stage `AS <name>` exists. Compose `image:` values must contain `@sha256:<64hex>`; services using `build:` are exempt (but their Dockerfile base images are checked). Local build tags are not treated as external pins. Any bare known base refs (`alpine:3.22`, `golang:1.26-alpine`, `node:24-alpine`, `docker:29-dind`, etc.) in non-test production files/scripts are violations. All occurrences of the same repository/tag (e.g., `alpine:3.22`) must use the same resolved digest; embedded sandbox constants must match Dockerfile pins. Exclude `.git`, `web/node_modules`, `web/.next`, `web/out`, docs, `_test.go` fixtures, `.superpowers`, `.commandcode`.
- `scripts/resolve-image-pins.sh`: read-only helper that lists image refs found in repo and prints resolved `repo@sha256:` via `docker buildx imagetools inspect` or `docker pull` + `docker image inspect` RepoDigests; never edits files.
- `scripts/verify-image-pins.sh`: runs `docker compose run --rm gotool go test ./internal/hardening -run TestImagePins -count=1` (and prints a readable summary).
- `scripts/repro-build-check.sh`: Docker-only. Runs two clean Go builds per `cmd/*` with `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid="` inside `gotool` (or a temporary container build context without `.git`), compares SHA-256 (must match), and runs `docker compose build rtd rtw` with pinned refs. Optional `--web` builds `web` twice in the web container (with trap restoring `web/tsconfig.json`/`web/next-env.d.ts` and removing `web/tsconfig.tsbuildinfo`) and compares `web/out` file hashes; try deterministic `generateBuildId` if needed, but only claim determinism after empirically verifying two builds match; if Next output differs, print differing files and report as documented limitation rather than faking a pass.

**Step 1: Write failing tests** (`internal/hardening/pins_test.go`):
- Fixture root with unpinned `FROM alpine:3.22` → violation; `FROM alpine:3.22@sha256:...` OK; `FROM scratch` OK; stage alias `FROM builder AS final` OK; missing stage alias violation.
- Compose fixture with `image: node:24-alpine` violation, `image: node:24-alpine@sha256:...` OK, built service `build:` with no image OK.
- Same tag different digests across files → violation; embedded Go Dockerfile constant syncing with file → OK/mismatch violation.
- `TestImagePins` called against repository root asserts zero violations (this fails until all pins are updated). No fake digests in tests: fixtures may use clearly invalid-looking deterministic fake digests only for unit tests; repository pins must be real registry-resolved digests.
- Sandbox tests updated for pinned `alpine:3.22@sha256:...` refs.

**Step 2: Implement/resolve pins:**
- Resolve real multi-arch manifest digests with Docker for every external image: `alpine:3.22` (verify/reuse the existing verified digest only after registry confirmation), `golang:1.26-alpine`, `node:24-alpine`, `docker:29-dind`, Juice Shop already pinned (verify unchanged if desired), plus any images added by U1/M2b/M6/M7 present at execution (e.g., `rtnet`, qemu/lab images, pinned tool images). Pin `compose.yaml` `web` and `dind` images, all Dockerfiles `FROM` lines, embedded `guardDockerfile`/`sandboxDockerfile` and `baseImageRef` in `internal/sandbox/manager.go`, and `scripts/lab-smoke.sh` `docker run ...` base image. Ensure `rt-intel-tools` remains pinned and its embedded constant stays synced. Update Dockerfiles to `-trimpath -buildvcs=false -ldflags="-buildid="` for deterministic Go binaries.
- Do not fabricate a digest: if registry access is unavailable, stop and report the blocker; never commit a guessed digest. Record resolved digests/dates in the Task 10 `docs/guides/digest-pinning.md` (or a temporary note in commit body until then).
- Keep local builds feasible: document that pinned images are pulled once and reused from local Docker cache; `rtbackup`/other local-built images remain built from source with no external image tag dependency. `scripts/repro-build-check.sh` verifies build success and reproducibility.
- Update `internal/sandbox/manager.go` tests and any integration/smoke script references.

**Step 3: Docker verify:**
```bash
./scripts/verify-image-pins.sh
./scripts/resolve-image-pins.sh            # inspection only; compare output to committed pins
./scripts/repro-build-check.sh
./scripts/repro-build-check.sh --web       # run and record actual determinism result
docker compose build gotool rtd rtw
docker compose run --rm gotool go test ./internal/sandbox ./internal/hardening -count=1
```

**Step 4: Full Go suite/vet/gofmt in Docker (`go test ./...`, `go vet ./...`, empty `gofmt -l .`); if web build run, restore web files and check `git status`.**

**Step 5: Commit:**
```bash
git add docker compose.yaml internal/sandbox internal/hardening scripts/verify-image-pins.sh scripts/resolve-image-pins.sh scripts/repro-build-check.sh web/next.config.ts
git commit -m "feat(v2-u6): pin container images and add build verification"
```

---

### Task 2: Encrypted backup/restore CLI + restore drill

**Files:**
- Create: `internal/backup/{format.go,manifest.go,archive.go,create.go,verify.go,restore.go,drill.go,create_test.go,archive_test.go,restore_test.go,drill_test.go}`, `cmd/rtbackup/main.go`, `cmd/rtbackup/main_test.go`.
- Modify: `docker/rtd.Dockerfile`, `docker/rtw.Dockerfile` (build and copy `/out/rtbackup` to `/usr/local/bin/rtbackup`; keep non-root user 65532 and pinned base/keypath; run as same user).
- Maybe add store helper `internal/store/backup.go` if snapshot/integrity helper is cleaner there (or keep private in `internal/backup`).

**Interfaces:**
- `backup.Options{DataDir, OutPath, BackupDir, Passphrase []byte, KDFIterations int, IncludeLogs bool, Now func() time.Time}`; `backup.Create(ctx, opts) (Manifest, error)`.
- `backup.Inspect(ctx, archivePath, passphrase) (Manifest, error)` / `backup.Verify(ctx, archivePath, passphrase, VerifyOptions) error`.
- `backup.Restore(ctx, RestoreOptions{ArchivePath, DataDir, Passphrase, Force bool, Now func() time.Time}) (RestoreSummary, error)`.
- `backup.Drill(ctx, DrillOptions{DataDir, Passphrase, WorkDir, Now}) (DrillSummary, error)`.
- Archive format: file starts with versioned magic/header (e.g., `RTBAKV1`), random salt, KDF iteration count (validate reasonable min/max), random base nonce, chunk size (default 1 MiB); payload is gzip(tar) encrypted with AES-256-GCM per chunk, each chunk length-prefixed with AAD covering header + chunk index + final-chunk flag so reordering/truncation/tamper fails closed. Key derived with PBKDF2-HMAC-SHA256 (std `crypto/pbkdf2` if available in Go 1.26, otherwise local stdlib-only implementation; default 210,000 iterations; tests may use a validated test option ≥10,000). Output file created 0600 in 0700 dir; refuse overwrite unless `--force`; passphrase sources: `--passphrase-file` (must be regular file mode 0600/0400, reject group/other readable), `RT_BACKUP_PASSPHRASE_FILE`, or `--passphrase-stdin`; never accept passphrase as an arg value; minimum length ≥12; reject empty/missing; errors never echo passphrase.
- Managed archive contents: `manifest.json` (schema_version, created_at, tool_version, entries `{path,size,sha256,kind}`, total_bytes; no secret values), `rt.db` (consistent SQLite snapshot created via `VACUUM INTO` into a 0600 temp file, `PRAGMA integrity_check` verified, temp removed), `master.key`, `auth.token`, `artifacts/<files>` (validate content hash for 64-hex-named files against filename/SHA and fail on mismatch), `logs/<rtd|rtw>.jsonl*` if IncludeLogs (default true), and any other regular data-dir files except excluded `rt.db-wal`, `rt.db-shm`, `backups/`, `.restore-*`, temp/staging files; reject or skip symlinks/non-regular files fail-closed (reject in managed roots; document). Never include `backups/` recursively.
- Restore: stream decrypt/untar into a staging directory sibling to `DataDir` with 0700 dirs/0600 files; require manifest first, validate every path (relative, cleaned, no `..`, no absolute/backslash/NUL, duplicate/unknown entries rejected, symlink/hardlink/device entries rejected), verify hashes/sizes and total size cap, verify restored DB `PRAGMA integrity_check` and event chain via `store.Open`/`VerifyEventChain` (same-version schema), verify master key length/perms and auth token nonempty; only then swap: if managed entries exist and `!Force` fail without touching target; with `Force` move existing managed entries to `<DataDir>/.restore-old-<UTC-timestamp>/` (preserve `backups/` and other unmanaged dirs), move staged items into place, rollback on error; never delete old files; print summary counts (no secrets). Refuse if staging/verification fails.
- Drill: create a fresh backup into a 0700 temp work dir (default under container `/tmp` or specified), verify it, restore into another temp dir, open restored store, verify event chain, compare manifest file count/bytes and verify key/token/artifacts present, remove temp dirs, return summary; never touch live data dir other than reading/snapshotting. `--json` output is sanitized.
- CLI `rtbackup` subcommands: `create`, `verify <archive>`, `restore <archive>`, `drill`, `retention` (wired in Task 3), `help`; flags as above; exit codes 0 ok, 1 operation failure, 2 usage; errors sanitized; no secret in stdout/stderr. Tests inject passphrase via generated temp file; avoid stdin tests flakiness or use pipe.

**Step 1: Write failing tests:**
- Archive round-trip with fixture data dir containing SQLite DB (active engagement, run, provider profile with AES-GCM sealed API key sentinel, events chain, KB/report rows), master.key, auth.token, shared artifact content referenced by two artifact rows, logs; create → verify → list manifest entries; raw `.rtbak` bytes must not contain sentinel plaintext secrets or `master.key`/`auth.token` content.
- Backup while SQLite WAL has uncheckpointed committed rows: snapshot contains the row; snapshot integrity check ok.
- Wrong passphrase, truncated archive, flipped ciphertext byte, tampered header, modified manifest entry hash, extra archive entry, duplicate entry, `../` path, absolute path, symlink entry, oversized entry → all fail closed without writing target.
- Restore into empty dir and over existing dir with `--force`: preserves `backups/`, moves old managed files to `.restore-old-*`, restores DB/master key/token/artifacts/logs byte-identical; restored DB opens, event chain verifies, sealed provider key decrypts with restored master key; file/dir modes 0600/0700; fail-in-middle restore leaves original target untouched.
- `Drill` succeeds on valid fixture and fails on tampered archive; permissions of created archive; CLI helper tests for passphrase file permission rejection, min length, missing file, no passphrase in errors; `--help` exits 0.

**Step 2: Implement** format/HEADER, streaming chunk GCM writer/reader, manifest/hash validation, DB snapshot, create/verify/restore/drill, CLI, and Dockerfile build/copy. Use `VACUUM INTO` bound parameter if supported; otherwise safely quote a validated temp path (never user input). Bound memory to chunk size; check context cancellation; clean up temp staging/dirs on error. No new external Go dependencies.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/backup ./cmd/rtbackup -count=1
docker compose build rtd rtw
docker compose run --rm --no-deps --entrypoint rtbackup rtd --help
docker compose run --rm --no-deps --entrypoint rtbackup rtd drill --help
```

**Step 4: Full Go suite/vet/gofmt in Docker; verify Dockerfiles still pinned (`verify-image-pins.sh`).**

**Step 5: Commit:**
```bash
git add internal/backup cmd/rtbackup docker/rtd.Dockerfile docker/rtw.Dockerfile
git commit -m "feat(v2-u6): add encrypted backup, restore and drill"
```

---

### Task 3: Retention policy service + settings/run API + worker job

**Files:**
- Create: `internal/domain/retention.go`, `internal/retention/{policy.go,service.go,service_test.go}`, `internal/store/retention.go`, `internal/api/retention.go`, `internal/api/retention_test.go`, `internal/engine/retention_job.go`, `internal/engine/retention_job_test.go`.
- Modify: `internal/config/config.go` (+tests), `cmd/rtw/main.go`, `internal/api/server.go`, `cmd/rtd/main.go` (wire enqueuer), `internal/engine/jobs.go` (job kind + enqueue), `internal/store/artifacts.go` (extend/reference check if needed), `cmd/rtbackup/main.go` (+ retention subcommand), `internal/store/retention.go`, `docs/guides/...` later.
- Possibly add targeted helper queries in `internal/store/kb.go`/`cases.go`/`reports.go` without migration.

**Interfaces:**
- `domain.RetentionPolicy` JSON fields with defaults: `artifacts_orphan_days`=30 (0 disables), `backup_keep_count`=7 (0 disables count-based prune), `backup_max_age_days`=30 (0 disables age-based prune), `logs_max_age_days`=30 (0 disables rotated-log age prune), `kb_pending_days`=0 (disabled), `report_days`=0 (disabled), `schedule_enabled`=true; response adds `updated_at`, `updated_by`, `last_run` summary (optional). Strict validation: non-negative integers, upper bounds (e.g., days ≤3650, keep_count ≤100), reject unknown fields; settings stored under generic `settings` keys `retention_policy` and `retention_last_run`.
- `retention.Service{Store *store.Store; Artifacts *artifacts.Store; DataDir, LogDir, BackupDir string; Now func() time.Time; MaxCandidates int}`; `Plan(ctx, policy) (Report, error)` (dry-run, no mutations), `Run(ctx, policy, dryRun bool) (Report, error)`; `Report` has counters for artifacts rows/files/bytes, orphan files/bytes, backups deleted/kept, logs deleted, KB entries deleted, report items deleted, skipped-referenced count, errors count, dry_run, started/finished timestamps (no absolute paths/secrets).
- Safety rules:
  - Artifacts: select metadata rows older than cutoff; delete only via reference-checked path (extend `DeleteArtifactIfUnreferenced`/reference tx to cover every artifact-referencing table present at execution, including M1–M5 and any U1–U5 tables: KB child rows, tool invocations, case_items JSON refs, graph_snapshots, reports/report_exports if present, evidence/findings/pocs/vault/loot/sessions/cleanup/source/research/fuzz artifacts — audit schema and add tests per existing ref table). Remove physical file only when zero artifact rows remain with that SHA and path resolves inside artifact dir; scan orphan files whose 64-hex name has no metadata row and mtime older than cutoff; never delete shared files; ignore/skip symlinks and non-regular/temp files. `Plan` must compute same counts without deleting.
  - Backups: only regular files directly in `BackupDir` matching strict `rt-backup-*.rtbak` naming pattern; keep newest N by mtime and drop files older than age cutoff (if enabled); never follow symlinks; never touch other files.
  - Logs: only rotated backups matching existing allowlist `(rtd|rtw).jsonl.[1-9][0-9]*` in `LogDir` older than cutoff; never active `rtd.jsonl`/`rtw.jsonl`; existing size rotation remains.
  - KB: only when `kb_pending_days>0`: delete `kb_cves` rows with status `pending` older than cutoff via `DeleteKBEntry` semantics (cascade children; clean unreferenced artifacts); never delete ready/needs_review/stale.
  - Reports: only when `report_days>0`: delete old report-kind case items (using `report.IsReportCaseItem`) older than cutoff except the latest report per run; never delete non-report case items/findings/evidence; clean unreferenced artifacts. Default 0 keeps all reports.
  - Audit `events`, runs, checkpoints, active artifacts and credentials are never pruned by U6 retention; document this invariant.
- API (all behind auth middleware):
  - `GET /api/v1/settings/retention` → `{policy fields, last_run?}` (defaults if absent; 200).
  - `PUT /api/v1/settings/retention` strict JSON partial or full (decide and document; prefer full policy body matching GET minus updated/last_run, reject unknown/read-only fields) → 200 updated policy; audit event `retention_settings_updated` with changed field names/no secrets; 400 invalid.
  - `POST /api/v1/retention/run` optional body `{"dry_run":bool}` strict (empty body = false) → 202 `{job_id,status:"queued",dry_run}`; coalesce active queued/leased `retention` jobs with same dry_run via `EnqueueIfAbsent`; 503 if retention enqueuer not configured; audit `retention_run_requested`; 400 invalid.
- Engine job kind `retention` payload `{"dry_run":bool}`; handler loads policy from settings (defaults), runs service, stores `retention_last_run` JSON, appends `retention_completed` event with report counters + dry_run (no paths/secrets), fails clear error if service not configured. `Engine.EnqueueRetention(ctx, dryRun)`; periodic scheduler `RunRetentionScheduler(ctx, interval, logger)` in rtw when `RT_RETENTION_TICK_SECONDS` (default 3600, 0 disables) and policy `schedule_enabled` true; coalesces active jobs.
- CLI: `rtbackup retention --data-dir /data [--dry-run|--apply] [--backup-dir /data/backups] [--log-dir /data/logs] [--json]`; default dry-run? Choose default plan/dry-run unless `--apply`; opens store (same-version migrations), runs service, prints summary; no secrets/paths.

**Step 1: Write failing tests:**
- Policy defaults/validation/unknown fields/ranges; settings API 401/400/200/audit no secrets; run API enqueues 202/coalesces/400/503/audit; job handler runs dry-run and apply, records event/last_run; scheduler with fake clock enqueues once and respects schedule_enabled/paused? (no pause field; respect schedule_enabled).
- Artifact safety: old unreferenced row+file deleted; old row referenced by KB/tool/case/graph/any present V2 table preserved; two rows share SHA where one old unreferenced deleted keeps physical file until last row; orphan old file deleted/new kept/symlink skipped/path traversal fake path rejected; dry-run makes zero changes and matches apply.
- Backups keep newest N/delete old matching only; logs only rotated old; KB only pending old; reports old non-latest only; audit events/runs untouched; report counters; no secret/path in event/report; empty/missing dirs zero results.
- CLI retention integration test via package or binary invocation with temp data dir.

**Step 2: Implement** store settings helpers/defaults, reference-check extension, retention service with shared plan/apply code path, job/engine/scheduler/config, API routes/wiring, CLI subcommand. Do not add a migration.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/domain ./internal/retention ./internal/store ./internal/engine ./internal/api ./internal/config ./cmd/rtbackup -count=1
docker compose build rtd rtw
```

**Step 4: Full Go suite/vet/gofmt in Docker.**

**Step 5: Commit:**
```bash
git add internal/domain/retention.go internal/retention internal/store/retention.go internal/store/artifacts.go internal/api/retention.go internal/api/retention_test.go internal/api/server.go internal/engine/retention_job.go internal/engine/retention_job_test.go internal/engine/jobs.go internal/config/config.go internal/config/config_test.go cmd/rtw/main.go cmd/rtd/main.go cmd/rtbackup
git commit -m "feat(v2-u6): add backup retention policy and safe cleanup"
```

---

### Task 4: Operational metrics backend + read-only API

**Files:**
- Create: `internal/store/metrics.go`, `internal/store/metrics_test.go`, `internal/metrics/{service.go,fs.go,disk_linux.go,disk_other.go,service_test.go,fs_test.go}`, `internal/api/metrics.go`, `internal/api/metrics_test.go`.
- Modify: `internal/api/server.go`, `cmd/rtd/main.go`, maybe `internal/store/usage.go` additive helper if needed.

**Interfaces:**
- `store.OperationalCounts(ctx, now) (OperationalCounts, error)` querying:
  - runs total/by_status/active (queued/running/paused/stopping) and created since 24h;
  - jobs total/by status (`queued|leased|done|failed`), queued/leased counts, oldest_queued_at, expired_leases (`status='leased' AND lease_expires_at <= now`), active_lease_owners count (distinct owners with unexpired lease; count only, no IDs);
  - approvals total/by_status, pending, expired-pending (`status='pending' AND expires_at != '' AND expires_at <= now`), expiring_soon (pending with expires_at in `(now, now+5m]`);
  - usage tokens/requests for today (UTC day start), last 7 days, all-time via existing `UsageTotal`/filter (input/output/cache/reasoning/total/requests/estimated); no cost field (documented: no price/cost ledger);
  - KB stats via existing `GetKBStats`; curator settings paused/enabled + latest curation run status/last_run_at;
  - reports counters from audit events: `report_created`, `report_rebuilt`, `report_exported`/`engagement_report_exported` counts;
  - events total, last_seq, and security event-kind counters (define one map in code using existing/planned kinds: `tool_denials` = supervisor_tool_denied + tool_denied + policy_denied + scope_denied + approval_denied; `rate_limited` = rate_limit + rate_limited + rate_limited; `cap_reached` = cap_reached + budget_exceeded; `network_denied` = network_flow_denied + network_denied; `cleanup_failed` = cleanup_failed + cleanup_escalated; unknown kinds count 0; document mapping).
- `metrics.Service{Store *store.Store; DataDir, LogDir, BackupDir, ArtifactsDir string; Now func() time.Time; VerifyCacheTTL time.Duration; MaxWalkEntries int}`; `Snapshot(ctx) (Snapshot, error)`:
  - JSON top-level `generated_at`, `runs`, `jobs`, `workers` (`{active_lease_owners, expired_leases}`), `approvals`, `usage`, `kb`, `curator`, `reports`, `events` (`{total,last_seq,chain_ok,chain_error?}`, `security` counters), `storage` (`db_bytes`, `wal_bytes`, `shm_bytes`, `logs_bytes`, `log_files`, `artifacts_bytes`, `artifacts_files`, `backups_bytes`, `backups_files`, `data_dir_bytes`, `disk_total_bytes`, `disk_free_bytes`, `disk_supported`).
  - Chain verification uses `Store.VerifyEventChain`, cached for `VerifyCacheTTL` (default 15s) under mutex with fake-clock tests; on failure `chain_ok:false` and sanitized `chain_error` (e.g., `"event chain verification failed"`), never raw hashes/DB errors/secrets. Empty DB returns zeros/empty maps, chain_ok true.
  - Filesystem walk: no symlink following, regular files only, context checks, max entries cap with `storage.truncated` flag if exceeded; missing dirs = 0; DB/WAL/SHM from `DataDir/rt.db*`; logs counts allowlisted jsonl files in `LogDir`; artifacts counts regular files in artifacts dir; backups counts `rt-backup-*.rtbak`; disk via `syscall.Statfs` on linux (`disk_linux.go`), non-linux returns `disk_supported:false`.
  - No absolute paths, worker IDs, event payloads, log contents, artifact contents, provider keys, tokens, or secrets in output.
- API: `GET /api/v1/metrics/operational` behind auth middleware; returns Snapshot JSON with `Cache-Control: no-store`; read-only; 500 sanitized generic error on failure; no query params required/accepted (ignore unknown or reject 400? choose ignore unknown for forward compatibility or strictly reject; document; prefer reject unknown? existing endpoints ignore; keep simple ignore and test bounded).

**Step 1: Write failing tests:**
- Store counts with seeded data: multiple runs/jobs/leases (expired + active)/approvals (pending/expiring/expired/approved/denied)/usage across days/roles/KB/curator runs/events (including security kinds); verify exact values and empty-DB zeros.
- Metrics service with temp data dir: file sizes/counts for DB/WAL/logs/artifacts/backups/missing dirs, symlink skipped, max-walk cap/truncated, cached chain verify with fake clock, tampered event chain → `chain_ok:false` sanitized error (seed sentinel error? ensure no payload/hash leak), no sentinel secrets from env/provider keys/log lines/artifact content/event payload; disk fields present.
- API tests (httptest): missing/wrong token 401 no secret; valid token 200 JSON shape, `Cache-Control: no-store`, seeded counts, no sentinel secret/absolute path/worker id; error path returns generic 500 no internal error; existing routes unaffected.

**Step 2: Implement** store queries (single/bounded SQL where possible, parameterized, no full-table scans of large text columns), metrics service/fs/disk build tags, API handler + route + rtd wiring. Do not add migration.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/store ./internal/metrics ./internal/api -count=1
```

**Step 4: Full Go suite/vet/gofmt in Docker.**

**Step 5: Commit:**
```bash
git add internal/store/metrics.go internal/store/metrics_test.go internal/metrics internal/api/metrics.go internal/api/metrics_test.go internal/api/server.go cmd/rtd/main.go
git commit -m "feat(v2-u6): add operational health metrics API"
```

---

### Task 5: Web UI — system health dashboard + retention settings + typed API (EN/VI)

**Files:**
- Create: `web/app/[locale]/system/page.tsx`, `web/app/[locale]/settings/retention/page.tsx`, `web/components/SystemMetricsClient.tsx`, `web/components/RetentionClient.tsx`, `web/lib/metrics.mjs`, `web/lib/metrics.d.mts`, `web/tests/u6-system.test.mjs`, `web/tests/u6-retention.test.mjs`.
- Modify: `web/components/Sidebar.tsx` (add `system` nav item/icon), `web/app/[locale]/settings/layout.tsx` (add Retention tab), `web/lib/apiPaths.mjs`, `web/lib/apiPaths.d.mts`, `web/lib/api.ts`, `web/lib/types.ts`, `web/messages/en.json`, `web/messages/vi.json`.
- Follow existing app patterns (`useToken`/token gating, `Card`, `StatCard`, `Badge`, `Table`, `Button`, `Skeleton`, `ErrorState`, EN/VI headings hierarchy, abortable fetches/stale guards).

**Interfaces:**
- API paths/types/functions:
  - `apiPaths.metricsOperational()` = `/api/v1/metrics/operational`; `getMetricsOperational({signal})`; `OperationalMetrics` TypeScript type mirroring API (runs/jobs/workers/approvals/usage/kb/curator/reports/events/security/storage).
  - `apiPaths.retentionSettings()` = `/api/v1/settings/retention`; `retentionRun()` = `/api/v1/retention/run`; `getRetentionSettings`, `updateRetentionSettings(input)`, `runRetention({dry_run})`; types `RetentionPolicy`, `RetentionLastRun`, `RetentionRunResponse`.
  - `web/lib/metrics.mjs`: pure helpers `formatBytes(n, locale)` (binary or decimal, deterministic tests), `formatPercent(used,total)`, `formatCount(n, locale)`; `.d.mts` declarations.
- `SystemMetricsClient`: read-only dashboard with manual refresh and optional auto-refresh (default off or 10s toggle, cleanup/abort, no overlapping requests), sections/cards: Runs & Jobs (counts, queue depth/oldest queued, expired leases/active lease owners), Approvals (pending/expired/expiring soon), Tokens (today/7d/all-time tokens/requests; explicit note cost USD not tracked), KB & Curator (totals/statuses/last run/paused), Reports (created/export counters), Events & Audit (total/last seq/chain OK badge), Storage (DB/WAL/logs/artifacts/backups/data dir bytes, disk free/total/used % when supported, truncated warning), Security counters (denials/rate limited/cap reached/network denied/cleanup failed). Loading/error/empty states; no mutating controls; no raw HTML; EN/VI.
- `RetentionClient`: form for `artifacts_orphan_days`, `backup_keep_count`, `backup_max_age_days`, `logs_max_age_days`, `kb_pending_days`, `report_days`, `schedule_enabled`; validation hints matching backend ranges; load GET, save PUT with success/error toast, "Preview/dry run" and "Run cleanup" POST buttons (labelled clearly; dry run queue), show last run summary from GET (refresh), disabled/loading states, no secret fields. Explain 0 disables, defaults, audit immutable.
- Sidebar nav grouping: add System under resources or operations with EN/VI labels; route `/system`; settings tab `/settings/retention`.

**Step 1: Write failing web tests (`node --test` via `web` container):**
- `apiPaths` builders, EN/VI message key parity for new namespaces/sections (reuse i18n test conventions), pure metrics helpers (bytes/percent/count edge cases, zero/unknown), source/behavior assertions for SystemMetricsClient/RetentionClient (token gating use, read-only dashboard has no PUT/POST except retention save/run, abort cleanup, auto-refresh cleanup, EN/VI keys used, no hardcoded untranslated UI strings, accessible headings).
- Existing `web/tests/*` remain green.

**Step 2: Implement** components/routes/paths/types/messages/helpers per existing UI design system and patterns. Ensure client-only `'use client'` where needed; static export route builds.

**Step 3: Docker verify:**
```bash
docker compose run --rm web npm test
docker compose run --rm web npm run build
# restore generated/tracked files per repo convention:
git checkout -- web/tsconfig.json web/next-env.d.ts 2>/dev/null || true
rm -f web/tsconfig.tsbuildinfo
docker compose run --rm gotool go test ./internal/api -count=1   # embedded webdist build compatibility
```
Record exact build/test output; never leave modified generated files staged.

**Step 4: Full Go suite/vet/gofmt and `docker compose build rtd` in Docker; verify `git status` clean of forbidden/generated files.**

**Step 5: Commit:**
```bash
git add web/app/[locale]/system web/app/[locale]/settings/retention web/app/[locale]/settings/layout.tsx web/components/SystemMetricsClient.tsx web/components/RetentionClient.tsx web/components/Sidebar.tsx web/lib/api.ts web/lib/apiPaths.mjs web/lib/apiPaths.d.mts web/lib/types.ts web/lib/metrics.mjs web/lib/metrics.d.mts web/messages/en.json web/messages/vi.json web/tests/u6-system.test.mjs web/tests/u6-retention.test.mjs
git commit -m "feat(v2-u6): add system metrics dashboard and retention settings UI"
```

---

### Task 6: Operator scripts + Docker wiring (backup/restore/drill/retention/token rotation)

**Files:**
- Create: `scripts/rt-backup.sh`.
- Modify: `scripts/rt-docker.sh` (add `rotate-token`, optional `metrics`/`certify` helper if useful, keep existing commands behavior), `compose.yaml` (if needed for `rtbackup` use no new default services; keep profiles; ensure pinned `scan` service added later in Task 8 not here).
- Modify: `docker/rtd.Dockerfile`/`rtw.Dockerfile` only if needed (already have `rtbackup`; ensure non-root can write `/data/backups` created under `/data`; `rtbackup` creates dirs 0700).

**Interfaces:**
- `scripts/rt-backup.sh <command> [args]` (Docker-only, `set -euo pipefail`, `COMPOSE_PROJECT_NAME` pinned, no secret in argv/logs):
  - `create [--out <container-path>] [--no-logs]`: prompt passphrase twice if interactive (read -s) or read from `RT_BACKUP_PASSPHRASE_FILE` (host file; validate exists, not empty, permissions 0600/0400; pipe bytes via stdin to `--passphrase-stdin`, never pass in args/env to container); runs `docker compose run --rm --no-deps -T --entrypoint rtbackup rtd create --data-dir /data --out /data/backups/rt-backup-<UTC>.rtbak [--include-logs=false] --passphrase-stdin` (or `docker compose exec -T rtd` if running; both mount `rt-data`), prints archive path inside volume and safe summary; output default `/data/backups/...`; `--json` forwarded for parseable summary.
  - `export <archive-name> [dest]`: safely copy archive from `/data/backups` to host path (use `docker compose cp`/run container with volume; validate archive name pattern, reject traversal); destination mode 0600; no secrets.
  - `list`: list `rt-backup-*.rtbak` in `/data/backups` with sizes (no contents).
  - `verify <archive-path-in-container>`: passphrase via stdin/file; run `rtbackup verify --passphrase-stdin`.
  - `restore <archive-path-in-container> [--force]`: require `rtd`/`rtw` stopped (detect running services; fail with clear instructions unless `RT_BACKUP_ALLOW_RESTORE_RUNNING=1`? Never allow live restore by default; simply fail if running; instruct `docker compose stop rtd rtw` then rerun; after restore instruct `docker compose up -d --wait dind rtd rtw`); run `docker compose run --rm --no-deps -T --entrypoint rtbackup rtd restore ... --passphrase-stdin`; pass `--force` only with explicit flag/confirmation.
  - `drill [--work-dir]`: run `rtbackup drill --data-dir /data --work-dir /tmp/rt-drill-... --passphrase-stdin` using temp passphrase if interactive/prompted; print JSON summary; no secrets.
  - `retention [--dry-run|--apply]`: run `rtbackup retention --data-dir /data ...` (dry-run default) via run/exec; supports `--json`.
  - `help|-h|--help`: usage, examples, security notes (passphrase never in args/env; backups encrypted; restore requires stopped services; store copies off-host).
- `scripts/rt-docker.sh rotate-token`: require rtd running? Procedure: stop rtd (and rtw not needed but safe), remove `/data/auth.token` as service user via `docker compose run --rm --no-deps --entrypoint rm rtd -f /data/auth.token` (verify path; or use `sh -c`), start rtd with `up -d --wait rtd`, print new token only via explicit `token` output; all existing cookies/sessions invalid; audit/notify operator; no token written to logs; requires confirmation flag `--yes` or interactive confirm. Keep `token` command unchanged. Add help text.
- Runbackup binary in image available via `rtbackup --help`; script works on both macOS/Linux Docker (avoid host GNU-only flags where possible; POSIX/bash compatible; check `bash -n`).

**Step 1: Write/verify tests:**
- No Go test for scripts required, but add bash syntax check and runtime help checks:
```bash
docker compose run --rm gotool sh -c 'bash -n /src/scripts/rt-backup.sh /src/scripts/rt-docker.sh 2>/dev/null || true'
# if bash not in gotool, run on host bash -n only for syntax (no go/node/npm):
bash -n scripts/rt-backup.sh scripts/rt-docker.sh
./scripts/rt-backup.sh help
./scripts/rt-docker.sh help
```
- Run a Docker-only functional drill against a temporary compose project/volume? At minimum verify `rtbackup --help` in image and a packaged Go integration test for CLI/backup exists (Task 2); in certification run `./scripts/rt-backup.sh drill` with a passphrase file on a disposable/temp data volume or documented live stack test. Implementer must actually test a `create`/`verify`/`drill` round trip in Docker with a temp data dir (can use `docker compose run --rm --no-deps --entrypoint rtbackup rtd create --data-dir /tmp/...` after seeding fixture? If no fixture, at least `--help` and use Task 2 Go drill tests; do not claim script create/restore tested unless run). Add clear error if missing passphrase/tools; no secret echo.

**Step 2: Implement scripts** using existing compose conventions and path quoting; ensure `scripts/rt-backup.sh` never places passphrase in command args/env; pipe on stdin. Use `docker compose run --rm --no-deps -T` with rtd image and inherited `rt-data` volume; avoid `docker run` unpinned images. For export, use `docker compose cp` with running rtd or temporary `rtbackup`? Use rtd container (running) cp; if stopped, print instructions to start or use volume helper via `docker compose run`? Keep simple and test.

**Step 3: Docker verify:**
```bash
bash -n scripts/rt-backup.sh scripts/rt-docker.sh
./scripts/rt-backup.sh help
./scripts/rt-docker.sh help
docker compose build rtd rtw
docker compose run --rm --no-deps --entrypoint rtbackup rtd --help
./scripts/verify-image-pins.sh
```
If feasible, run `./scripts/rt-backup.sh drill` against a disposable temp volume/project and record result; no destructive run against existing data.

**Step 4: Full Go suite/vet/gofmt in Docker (no regressions); verify token rotation script syntax/permissions; no secrets in scripts/repo.**

**Step 5: Commit:**
```bash
git add scripts/rt-backup.sh scripts/rt-docker.sh
git commit -m "feat(v2-u6): add backup, restore and token rotation scripts"
```

---

### Task 7: Soak/chaos deterministic test suite

**Files:**
- Create: `internal/store/soak_test.go`, `internal/queue/soak_test.go`, `internal/engine/soak_test.go`, `internal/ratelimit/soak_test.go`, `internal/api/soak_test.go` (or `u6_soak_test.go`), `internal/backup/soak_test.go` (optional large/concurrent backup), `internal/retention/soak_test.go` (idempotent repeated runs).
- Reuse existing package test harnesses/fake LLM servers in `internal/engine/e2e_test.go`/test helpers; don't duplicate production code. Add `RT_SOAK_ITER` env scaling (default bounded small iteration count; `RT_SOAK_FULL=1` larger bounded loops, still timeout-guarded).

**Interfaces:**
- Tests named `TestSoak...`/`TestChaos...` (run by default quickly, bounded ≤ ~5s each unless `RT_SOAK_FULL=1`):
  - **Long worker/queue/lease reclaim:** `internal/queue` lease expiry with fake clock → reclaim → re-claim by another worker; heartbeat loses lease; concurrent claims deliver each job once; `internal/engine` WorkerLoop processes many jobs, simulated worker death/lease expiry reclaims and completes; job failure/cancel leaves durable state.
  - **SQLite busy/WAL:** `internal/store` concurrent `AppendEvent` goroutines + `EnqueueIfAbsent` + reads/writes; busy_timeout handles contention, event chain verifies, no lost events, WAL checkpoint/reopen; two Store instances on same DB (simulated rtd/rtw processes) concurrent event appends remain a valid single chain.
  - **Crash/restart recovery:** engine run/node checkpoint state survives closing/reopening store and creating a new Engine/WorkerLoop; interrupted running nodes/invocations are recovered safely (no duplicate writes, no auto-retry of write/persistence actions if implemented); queue job reclaim after reopening DB; backup CLI on WAL-active DB retains committed rows (in `internal/backup`).
  - **Pause/resume/kill:** engine run pause/resume/stop during fake LLM stream/scheduler (existing tests extended in soak loop); repeated pause/resume idempotent; stop requested cancels in-flight and persists stopped status/checkpoint; run lease released; no goroutine/job leak beyond context cancel.
  - **Concurrent approvals/scheduler/curator:** concurrent approval decisions on same approval → exactly one wins (`ErrConflict` others); concurrent resume/enqueue coalescing; scheduler parallel nodes with resource locks bounded; concurrent curator job enqueues coalesce via `EnqueueIfAbsent` and engine job handler respects paid/disabled state; concurrent retention runs idempotent (dry/apply repeated, no double-delete errors).
  - **Rate-limiter/shared buckets:** concurrent goroutines across hosts/runs sharing same rule bucket never exceed rate/concurrency; refill fairness/fake clock; per-run-domain quota isolation; DNS bucket separate; no deadlock on context cancellation.
  - **Resource exhaustion/bounds:** API large request bodies rejected/bounded (JSON decode limits), pagination max caps, artifact write/read caps, report export caps, retention candidate cap, metrics walk entry cap/truncation, backup manifest/entry caps, queue payload/backoff; no unbounded goroutine/memory growth in loop (bounded smoke with modest loops).
- Deterministic clocks/fake clocks/httptest; no external network; no real sleeps longer than ~tens of ms except timeout guards; `t.Parallel` only where isolated temp dirs.

**Step 1: Write failing/regression tests** (some may expose real concurrency bugs; fix production bugs narrowly with tests, don't weaken assertions). Ensure they pass reliably multiple runs (`go test -count=3` targeted) and under `-race` once Task 9 enables race toolchain (or `CGO_ENABLED=1` if gcc already in gotool; otherwise documented in Task 9).

**Step 2: Implement** tests/helpers/fake clocks; add narrow production fixes only if a real bug is found (with regression test); never add flaky sleeps or skip under race.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/store ./internal/queue ./internal/engine ./internal/ratelimit ./internal/api ./internal/backup ./internal/retention -run 'TestSoak|TestChaos' -count=1 -timeout 10m
docker compose run --rm gotool go test ./internal/store ./internal/queue ./internal/engine ./internal/ratelimit ./internal/api ./internal/backup ./internal/retention -run 'TestSoak|TestChaos' -count=2 -timeout 10m
```

**Step 4: Full Go suite/vet/gofmt in Docker; check total test duration bounded.**

**Step 5: Commit:**
```bash
git add internal/store/soak_test.go internal/queue/soak_test.go internal/engine/soak_test.go internal/ratelimit/soak_test.go internal/api/soak_test.go internal/backup internal/retention
git commit -m "feat(v2-u6): add soak and chaos test suite"
```

---

### Task 8: Security test matrix + secret/leak scans + optional gated vulnerability inventory

**Files:**
- Create: `internal/api/u6_security_test.go`, `internal/intel/u6_ssrf_test.go` (only missing cases; existing tests remain), `internal/scope/u6_scope_test.go` (only missing cases), `internal/artifacts/u6_path_test.go` or extend `internal/backup` tests, `scripts/security-scan.sh`, `internal/api/u6_secret_scan_test.go` (or in `u6_security_test.go`), `compose.yaml` optional `scan` profile service with pinned scanner image digest (resolved/verified in Task 1 style; service not started by default and not attached to control/dind-net), `.gitignore` add `/security-reports/`.
- Modify `internal/hardening/pins_test.go` / `pins.go` if needed to include scan service pin.

**Interfaces:**
- Security matrix tests (explicit test names referenced in `docs/guides/security-test-matrix.md` Task 11):
  - **Authz negative:** every new route and existing sensitive route requires valid token: metrics GET, retention settings GET/PUT, retention run POST, report/export/logs/stats/approvals/artifacts/curator/etc.; 401 with missing/empty/wrong bearer and wrong cookie; response envelope sanitized; no token/secret echoed. Wrong method/unknown route 404/405 not leaking internals. Check no anonymous `/metrics` or health secret leak.
  - **Secret leakage scans:** seed sentinel provider key, intel key, auth token, vault/credential secret (if vault exists), artifact content secret, system log sentinel, event payload secret (via seeded event payload containing sentinel is not returned by metrics; note events are data, but no API should echo raw payload unexpectedly). Scan responses of metrics/settings/retention/stats/overview/logs/reports/artifacts metadata; scan created backup raw bytes + archive list/manifest; scan system logs/DB raw file? (DB encrypted provider fields; raw DB contains artifact content? don't seed raw artifact content in DB; ensure no plaintext sentinel of provider/intel keys/tokens in DB raw bytes and no secrets in logs/events). Verify test without printing secrets in failure messages (use `require.NotContains` with sentinel id messages? Existing tests use sentinel constants; okay tests only).
  - **Scope/SSRF/path traversal:** extend/add tests for scope matcher edge cases (URL host/scheme/port, wildcard suffix confusion, CIDR/IPv6, userinfo, case/trailing dot), intel/web_fetch SSRF matrix (redirect to metadata/private/link-local, DNS resolving private, allowlist suffix bypass, non-HTTPS, oversized response, userinfo), path traversal matrix (system logs/export, artifacts content path, backup archive traversal/symlink/absolute paths, retention backup filename patterns, report export filenames). Reuse existing tests and only add missing gaps; assert fail-closed and no secret leakage.
  - **Bounds/resource safety:** covered partly Task 7; add API-specific invalid JSON/oversized body/unknown fields for new endpoints, retention ranges, metrics no query leak.
- `scripts/security-scan.sh`:
  - Default offline mode: produces dependency inventory (`docker compose run --rm gotool sh -c 'go list -m all'`; `docker compose run --rm web sh -c 'npm ls --all --json || true'`), pinned image inventory (parse refs + digests), and runs `verify-image-pins.sh`; output to stdout and/or `security-reports/` (gitignored, never committed); exit nonzero on inventory command failures.
  - `--vuln` gated by `RT_ENABLE_VULN_SCAN=1` (explicit opt-in, requires network for vulnerability DB): starts/builds pinned scanner service from compose profile `scan` (e.g., `docker compose --profile scan run --rm scanner fs --exit-code 0 --severity HIGH,CRITICAL ...` using a pinned Trivy/OSV image resolved/verified in Task 1; mounts repo read-only; network allowed only for DB fetch; scan Go/npm lockfiles and Dockerfiles; output JSON/text to `security-reports/`); do not claim zero vulnerabilities if scan skipped; record result/caveats; no secrets mounted; scanner image itself pinned by digest. If registry/network unavailable during execution, document skipped and residual risk.
- `.gitignore`: add `/security-reports/`.

**Step 1: Write failing tests** for new authz/leak/scope/SSRF/path cases where gaps exist; run existing security tests to inventory coverage:
```bash
docker compose run --rm gotool go test ./internal/api ./internal/intel ./internal/scope ./internal/kb ./internal/artifacts ./internal/backup ./internal/retention ./internal/hardening -count=1
```
- Implement tests to assert fail-closed behavior and sanitized errors; avoid tests that rely on real external network/DNS (use injectable lookup/transport/fixtures).

**Step 2: Implement** missing test cases, any narrow security fixes found (with tests), `scripts/security-scan.sh`, optional pinned `scan` compose profile service (resolve real digest and verify `docker compose --profile scan config` / image pull/build as feasible; never fake digest). Ensure `compose.yaml` default `up` unaffected.

**Step 3: Docker verify:**
```bash
./scripts/security-scan.sh
./scripts/verify-image-pins.sh
docker compose run --rm gotool go test ./internal/api ./internal/intel ./internal/scope ./internal/kb ./internal/artifacts ./internal/backup ./internal/retention ./internal/hardening -count=1
# optional gated (only if RT_ENABLE_VULN_SCAN=1 and network/scan image available):
RT_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln
```

**Step 4: Full Go suite/vet/gofmt in Docker.**

**Step 5: Commit:**
```bash
git add internal/api/u6_security_test.go internal/api/u6_secret_scan_test.go internal/intel/u6_ssrf_test.go internal/scope/u6_scope_test.go internal/artifacts/u6_path_test.go internal/backup internal/retention scripts/security-scan.sh compose.yaml .gitignore internal/hardening
git commit -m "feat(v2-u6): add security test matrix and secret leak scans"
```

---

### Task 9: Certification runner, soak runner, race support

**Files:**
- Create: `scripts/run-certification.sh`, `scripts/soak-suite.sh`.
- Modify: `docker/gotool.Dockerfile` (add `gcc musl-dev` or equivalent for Go race detector; keep digest-pinned base; document dev-only toolchain growth; keep `CGO_ENABLED=0` default env for normal builds), `scripts/rt-docker.sh` (optional `certify` command invoking certification script with args; keep existing commands).
- Maybe `scripts/README` not needed; docs in Task 10.

**Interfaces:**
- `scripts/soak-suite.sh [--profile quick|full] [--json]`:
  - Docker-only; runs selected soak tests with `-count=1 -timeout` (`quick` default bounded iterations, `full` sets `RT_SOAK_FULL=1` and higher iterator/timeout); includes `internal/store`, `internal/queue`, `internal/engine`, `internal/ratelimit`, `internal/api`, `internal/backup`, `internal/retention`, `internal/metrics`, `internal/hardening` where tests match `TestSoak|TestChaos`; prints per-package status and total runtime; exits nonzero on failure; no host go.
- `scripts/run-certification.sh [--quick|--full] [--out DIR] [--skip-web-build] [--skip-race] [--with-vuln-scan]`:
  - Docker-only; default output dir `.superpowers/validation/...` or `/tmp/rt-cert-*` (never committed; use timestamped dir under `${RT_CERT_OUT:-/tmp/rt-cert-$$}` or `.superpowers/validation/...` gitignored); tee logs.
  - Steps (fail fast, print PASS/FAIL summary; each step recorded):
    1. `./scripts/verify-image-pins.sh`
    2. `./scripts/repro-build-check.sh` (and `--web` if `--full`; quick still runs Go repro)
    3. `docker compose build rtd rtw` (also `gotool` after Dockerfile change)
    4. `docker compose run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 15m'`
    5. Race (default selected bounded packages, `--full` all): `docker compose run --rm -e CGO_ENABLED=1 gotool go test -race -count=1 -timeout 20m ${RACE_PACKAGES:-./internal/store ./internal/queue ./internal/engine ./internal/api ./internal/backup ./internal/retention ./internal/metrics ./internal/ratelimit ./internal/hardening}`; if full/selected fails due environment, report exact failure and do not claim pass; document feasibility in evidence.
    6. Web: `docker compose run --rm web npm test` and `npm run build` (unless `--skip-web-build`), with trap restoring `web/tsconfig.json`, `web/next-env.d.ts`, removing `web/tsconfig.tsbuildinfo`; run `docker compose build rtd` after successful web build if static embed needs verification (image build step already runs npm build; optionally separate).
    7. `./scripts/soak-suite.sh --profile quick` (or full).
    8. `./scripts/security-scan.sh`; `--with-vuln-scan` additionally sets `RT_ENABLE_VULN_SCAN=1` and runs `--vuln`; if not requested or unavailable, record `skipped` explicitly.
    9. `docker compose run --rm --no-deps --entrypoint rtbackup rtd --help`; backup restore drill verification via `docker compose run --rm gotool go test ./internal/backup -run 'TestBackup|TestDrill' -count=1` and optionally live `./scripts/rt-backup.sh drill` if stack/data available (record skipped with reason if no stack).
  - Write machine-readable summary JSON (step name, status, duration, command) in output dir; exit nonzero if any required step fails; never writes secrets; no push/commit.
- `scripts/rt-docker.sh certify [args]`: dispatch to `run-certification.sh`.

**Step 1: Verify toolchain/test feasibility first:** after updating gotool Dockerfile (pinned base), build gotool and run a small `CGO_ENABLED=1 go test -race ./internal/ratelimit -count=1` in Docker; if race fails due missing toolchain/CGO/sqlite, diagnose/fix or restrict/documented selected packages based on actual verification. Do not claim race works without running it. Add shell syntax checks (`bash -n`).

**Step 2: Implement scripts**, gotool Dockerfile race toolchain, rt-docker certify command. Ensure scripts are executable (`chmod +x`), safe quoting, set -euo pipefail, trap cleanup, no host go/node/npm, no secret output, timeout bounds.

**Step 3: Docker verify:**
```bash
docker compose build gotool rtd rtw
docker compose run --rm -e CGO_ENABLED=1 gotool go test -race ./internal/ratelimit -count=1
bash -n scripts/soak-suite.sh scripts/run-certification.sh scripts/rt-docker.sh
./scripts/soak-suite.sh --profile quick
./scripts/run-certification.sh --quick
```
Run full `./scripts/run-certification.sh --quick` and capture actual output for Task 12 evidence; if any step fails, fix before commit or document blocker honestly.

**Step 4: Full Go suite/vet/gofmt and web tests/build in Docker after changes; restore web files.**

**Step 5: Commit:**
```bash
git add scripts/run-certification.sh scripts/soak-suite.sh scripts/rt-docker.sh docker/gotool.Dockerfile internal/hardening
git commit -m "feat(v2-u6): add certification and soak runners"
```

---

### Task 10: Operator docs/runbooks (README, deploy, backup/restore, digest pinning, secrets rotation, troubleshooting)

**Files:**
- Create: `README.md`, `docs/guides/operator-runbook.md`, `docs/guides/backup-restore-retention.md`, `docs/guides/digest-pinning.md`, `docs/guides/secrets-rotation.md`, `docs/guides/troubleshooting.md` (or fold troubleshooting into runbook; keep separate guide for quick reference).
- Modify: `docs/guides/reporting-stats-logs.md`, `docs/guides/cve-research.md`, `docs/guides/cve-curator-kb.md` cross-links only where helpful.

**Interfaces / content requirements (commands must match actual scripts/interfaces; verify every command before documenting):**
- `README.md`: what RT Research is (authorized red-team/bug-bounty harness, V2 APT/research capabilities), safety/authorization warning, quick start with Docker (`./scripts/rt-docker.sh deploy`, token `/data/auth.token` via `./scripts/rt-docker.sh token`, UI URL, dev/lab profiles, `./scripts/rt-docker.sh test`, `./scripts/run-certification.sh`), data dir `/data`, image pinning note, docs index (existing + new guides), license/usage caveat.
- `operator-runbook.md`: prerequisites (Docker/Compose, resources, ports 127.0.0.1:8787, lab 3000), compose services/profiles (dev/lab/scan, dind privileged boundary, volumes), deploy/up/down/status/logs/rebuild, token management (`/data/auth.token`, `token` command, `rotate-token`, login/cookies, never share token), healthcheck (`/api/v1/health`, system metrics page), upgrading (backup first, re-resolve/verify pinned images, `docker compose build`, `up -d --wait`, migration note automatic goose, verify health/metrics/chain/logs), rollback (stop, restore backup with stack stopped, start; retain old `.restore-old-*`; image/digest rollback note), backup/restore/retention quick reference linking guide, observability (System page `/system`, `/api/v1/metrics/operational`, logs `rtd.jsonl`/`rtw.jsonl`, audit chain verify/export), resource cleanup (`rt-docker.sh clean` warnings), troubleshooting link.
- `backup-restore-retention.md`: what is backed up/not (managed list, excluded WAL/SHM/backups), encryption format/passphrase management (file mode 0600/stdin, min length, no recovery if lost), `scripts/rt-backup.sh` commands (`create`, `list`, `export`, `verify`, `restore`, `drill`, `retention`), manual `rtbackup` CLI examples, restore procedure with services stopped + `--force` behavior + `.restore-old-*` cleanup after verification, drill cadence, retention policy fields/defaults/ranges/zero-disables, safe cleanup invariants (shared artifacts/audit immutable), scheduling env `RT_RETENTION_TICK_SECONDS`, API settings/UI, off-host backup storage guidance.
- `digest-pinning.md`: current pin table (actual verified image:tag@digest and resolution date/platform; update in this task from Task 1 output; include Juice Shop, alpine, golang, node, dind, any U1/tool images, optional scan image), why digests, how to resolve (`scripts/resolve-image-pins.sh`, `docker buildx imagetools inspect`, `docker pull`+inspect RepoDigests), how to update pins (verify builds, run `verify-image-pins.sh` and `repro-build-check.sh`, commit), embedded sandbox Dockerfiles sync, local/offline build behavior (pre-pull pinned images; cached layers), reproducible build scope/results (Go binaries exact flags; web deterministic only if verified), pinned tool binary checksum model (M2b intel-tools), optional vuln scan.
- `secrets-rotation.md`: inventory of secrets (auth token, provider/intel API keys DB-encrypted, vault credentials U1 if present, backup passphrase, master.key, guard admin token ephemeral, webhooks/Telegram U8 if present), rotation procedures: auth token via script/UI login, provider/intel keys via API/UI (and restart/cache note), vault credentials revoke/add, backup passphrase rotation (create new encrypted backup with new passphrase, verify, restore test, delete old per retention), master key facts (32-byte file 0600; encrypts DB secrets; automated bulk rekey not provided in U6 — documented safe procedure: stop stack, backup with old key, create new data dir/key and re-enter provider/intel credentials, verify, retire old backup per retention; never swap master.key alone or secrets become undecryptable), emergency rotation after leak, no secrets in logs/commands, file permissions.
- `troubleshooting.md`: dind not ready/port conflict/healthcheck failing, lab subnet override (`RT_LAB_SUBNET`/`RT_LAB_IP`), 401/token/cookie, SQLite busy/WAL recovery, disk space/artifacts/logs/backups growth retention, backup/restore errors (wrong passphrase/tamper/non-empty target/running services), metrics chain_ok false actions (preserve audit, restore backup, incident SOP), image pull/offline pinned builds, web build/static embed issues/tsconfig restore, Docker resource cleanup, where logs are, how to verify image pins/scan.

**Step 1: Draft docs** from actual implemented behavior; verify every referenced script/flag/route against code/tests (grep/read); use dummy placeholder values only in examples; no fake command outputs. Check no secrets/credentials real.

**Step 2: Review commands** by running read-only help/verify commands in Docker where feasible (`./scripts/rt-docker.sh help`, `./scripts/rt-backup.sh help`, `./scripts/verify-image-pins.sh`, `go test` not needed); markdown links/paths exist (shell check).

**Step 3: Commit:**
```bash
git add README.md docs/guides/operator-runbook.md docs/guides/backup-restore-retention.md docs/guides/digest-pinning.md docs/guides/secrets-rotation.md docs/guides/troubleshooting.md docs/guides/reporting-stats-logs.md docs/guides/cve-research.md docs/guides/cve-curator-kb.md
git commit -m "feat(v2-u6): add operator runbooks and hardening documentation"
```

---

### Task 11: Security model/threat model + incident/safety SOP + security test matrix docs

**Files:**
- Create: `docs/guides/security-model.md`, `docs/guides/incident-safety-sop.md`, `docs/guides/security-test-matrix.md`.
- Modify: cross-links in `docs/guides/operator-runbook.md`/`README.md` (if not added in Task 10).

**Interfaces / content requirements:**
- `security-model.md`: protected assets (target data/credentials, API keys, auth token, master key, audit chain, engagement scope/authorization, host/dind isolation), actors/assumptions (authorized single operator, trusted host/Docker daemon, untrusted targets/web/KB/source/tool output/LLM output), trust boundaries and data flow (browser↔rtd HTTP/token cookie; rtd↔SQLite/data volume; rtd/rtw↔dind TCP 2375 on private compose network; rtw↔targets via rtguard/rtnet fail-closed scope/rate; untrusted content nonce wrap/grounding; reports/exports/backups), controls mapped to code/tests (auth middleware constant-time, AES-256-GCM sealer, file perms, scope/policy/approval/step-up/caps, sandbox resource limits/non-root/read-only-ish, egress proxy SSRF/DNS/rate, audit hash chain, report grounding/redaction, encrypted backup, retention safety, metrics no-secret), threat table (spoofing/tampering/repudiation/info disclosure/DoS/elevation, prompt injection, SSRF/scope bypass, secret exfil via logs/reports/metrics/backup, malicious archive/path traversal, supply-chain/image drift, resource exhaustion), residual risks/limitations (single-operator token no RBAC/MFA, dind privileged-isolation boundary, host trust, encryption at rest relies on volume/master key perms, master key rotation manual, no cost tracking, optional vuln scan, QEMU/KVM optional).
- `incident-safety-sop.md`: pre-engagement authorization verification (active engagement, valid window, scope rules, contract/authorizer, environment lab/production, approvals/step-up, tool allowlist), runtime safety checks (kill switch/panic stop steps exactly: pause/stop run via UI/API with audit, curator pause/stop, stop rtw/rtd/dind compose services if needed, verify no leftover containers/networks in dind, cleanup attestation/checklist, preserve evidence/audit export), incident categories & procedures (scope violation / accidental out-of-scope traffic, suspected target disruption, secret exposure/leak in logs/artifacts/reports/backup, lost/stolen token or master key, corrupted DB/chain verification failure, backup/restore failure, runaway resource usage), immediate containment + evidence preservation + rotation/restore + notification/escalation + post-incident review, data handling/retention/cleanup, emergency contacts/template, prohibited actions (never delete audit events, never edit DB chain, never run untrusted code on host). Commands must match real scripts/APIs; include backup before destructive recovery and verify steps.
- `security-test-matrix.md`: table mapping each security/soak requirement from U6 scope to concrete test names/files and scripts: image pins/repro; backup archive encryption/tamper/traversal/restore/drill; retention shared-artifact safety/idempotency; soak lease reclaim/SQLite WAL busy/crash restart/pause-resume-kill/concurrent approvals-scheduler-curator/rate limiter/shared buckets/resource bounds; secrecy scans (env/provider/intel/token/artifact/log/event/metrics/backup); authz negative routes; scope/SSRF/path traversal; optional vulnerability inventory; how to run (`scripts/run-certification.sh`, `soak-suite.sh`, `security-scan.sh`, targeted `docker compose run --rm gotool go test ...`), pass criteria, gated/skipped checks policy (record honestly). Verify test names exist with grep before finalizing.

**Step 1: Draft docs** cross-referencing actual test names from Tasks 7–8 and actual commands/routes; verify with grep that referenced test funcs/files exist.

**Step 2: Check links/paths and no secrets; run read-only commands referenced.**

**Step 3: Commit:**
```bash
git add docs/guides/security-model.md docs/guides/incident-safety-sop.md docs/guides/security-test-matrix.md docs/guides/operator-runbook.md README.md
git commit -m "feat(v2-u6): add security model, incident SOP and test matrix"
```

---

### Task 12: Certification checklist, evidence report, final verification & sign-off

**Files:**
- Create: `docs/guides/certification.md`, `docs/superpowers/reports/2026-12-17-rt-research-v2-u6-certification.md`.
- Modify: `docs/superpowers/plans/2026-12-17-rt-research-master-delivery-roadmap.md` (mark U6 status/evidence link only after actual completion; keep history), local untracked ledger `.superpowers/sdd/2026-12-17-rt-research-v2-u6-hardening-certification/progress.md` (never staged).

**Interfaces / content requirements:**
- `certification.md`: exit criteria checklist with evidence pointer/command/expected result/status:
  - all repo base/tool/compose images digest-pinned and `verify-image-pins.sh` green; embedded Dockerfile sync; reproducible build check result (Go exact; web result documented truthfully);
  - `docker compose build rtd rtw gotool` succeeds;
  - full Go suite `go test ./... -count=1` green, `go vet ./...`, gofmt clean;
  - race suite result (selected packages and/or full; exact command/scope/result, no overclaim);
  - web `npm test` + `npm run build` green with restored generated files;
  - backup/restore/drill tests + retention safety tests green; encrypted archive/tamper/traversal/wrong-passphrase/environment failure behavior verified;
  - soak/chaos suite quick (and full if run) green bounded; security matrix tests green; optional vuln scan status recorded (ran/pass, ran/findings with severity, or skipped with reason);
  - metrics API/UI auth/read-only/no-secret tests green;
  - docs/runbooks/SOP/security model/test matrix present and cross-linked;
  - zero known unresolved critical security findings (or explicit blocker/fix list; sign-off blocked until resolved);
  - migrations invariant honored (none added by U6; renumber note acknowledged);
  - commits on `main` per task, no push, forbidden paths not staged.
- Evidence report: actual date/environment (OS/Docker/Go/Node versions from containers), git base/commit range for U6, commands run with pass/fail/duration summaries and key counts (not fabricated outputs; capture from Task 9 run + final run), skipped/gated items with reasons, known minor/deferred items (honest), residual risks accepted, sign-off checklist with operator/agent attestation (no fake signatures), reference to certification guide. If any required gate fails: do not mark U6 complete; open fix loop/tasks until green or record blocked status honestly.

**Step 1: Final verification run in Docker (no host tooling):**
```bash
./scripts/run-certification.sh --quick --out /tmp/rt-u6-cert-final
# Optional full where feasible and requested (record actual outcome):
./scripts/run-certification.sh --full --out /tmp/rt-u6-cert-full
./scripts/soak-suite.sh --profile full
# Final full Go suite/vet/gofmt + web test/build + docker builds:
docker compose run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 15m'
docker compose run --rm web npm test
docker compose run --rm web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts 2>/dev/null || true
rm -f web/tsconfig.tsbuildinfo
docker compose build gotool rtd rtw
```
Also run `git status --short` and verify `.commandcode/`/`.superpowers/` not staged, no generated web files staged, no secrets in diff (scan added files for sentinel/keys patterns).

**Step 2: Write certification guide + evidence report** using actual outputs from Step 1 and previous tasks; include any skipped checks and limitations; no invented green results; if a gate fails, file/perform fix and re-run (commit `fix(v2-u6): ...` if needed).

**Step 3: Update roadmap status** (`U6` done + evidence link) and local ledger (untracked) only after all gates pass.

**Step 4: Commit:**
```bash
git add docs/guides/certification.md docs/superpowers/reports/2026-12-17-rt-research-v2-u6-certification.md docs/superpowers/plans/2026-12-17-rt-research-master-delivery-roadmap.md
git commit -m "feat(v2-u6): add certification checklist and evidence"
```

---

## Parallelizable Workstreams

- **A — Build/pinning:** Task 1 first (blocks Task 9 race/runner image checks and Task 8 optional scan pin; refresh pins if U2/U3/M6/M7 images land later before certification).
- **B — Backup/retention:** Task 2 → Task 3 (Task 3 depends on Task 2 only for shared `rtbackup` CLI file, not archive internals); Task 2 can run parallel with Task 4.
- **C — Metrics/UI:** Task 4 → Task 5 (UI depends on Task 4 API contract); Task 5 can run parallel with Task 6 after Task 4 interface is frozen.
- **D — Scripts:** Task 6 needs Task 2/3 CLI flags and Task 1 pins; can run parallel with Task 5.
- **E — Tests:** Task 7 (soak/chaos) can start after Tasks 2–4 core interfaces exist; Task 8 (security matrix) can run alongside Task 7 after Tasks 3–5 routes exist. Task 9 runner depends on Tasks 1–8 (scripts/CLI/tests).
- **F — Docs:** Task 10 depends on actual CLI/scripts/routes from Tasks 1–6; Task 11 depends on tests from Tasks 7–8 and metrics API from Task 4; both can run in parallel after interfaces are frozen but before Task 12 evidence.
- **Serial final:** Task 12 after all others pass.

## Risks / Dependencies

- **U1–U5 / M6 / M7 integration:** U1 adds runtime/session/QEMU/rtnet Dockerfiles and vault/credential/loot/cleanup artifact references; U2/U3/M6/M7 add pinned tool images/manifests; U4/U5 add report/research tables/artifacts. If U6 executes before some of these, Task 1's scanner and Task 3's reference checks must be extended/verified when they land; Task 12 certification must record which phases/milestones were present and verified. Migration prefix conflict: current applied `00005_m2b_intel.sql`/`00006_m4_kb.sql` overlap planned U1 `00005`–`00011`; U6 adds no migration; executing U1 must renumber before apply.
- **Digest resolution requires registry access:** if Docker Hub/registry is unreachable, do not fake digests; report blocker. Local builds after pinning still require images pulled/cached once; document offline behavior honestly.
- **Reproducible web build:** Next.js static export may include nondeterminism; only claim deterministic web output if two-build hashes match after actual run; otherwise document differing files and keep Go binary reproducibility as the strict gate.
- **Race detector toolchain:** requires gcc/musl-dev in gotool; verify `-race` in Docker before claiming; if full `./...` is infeasible/timeouts, run/record selected core packages and state scope/limitations.
- **Backup passphrase/recovery and disk usage:** lost passphrase = unrecoverable; large data dirs need temporary snapshot disk space; restore requires stopped services and fail-closed staging; master key rotation is manual/offline (documented) rather than automated re-encryption in U6. Backups are self-contained encrypted archives; protect passphrase and copies.
- **Retention data-loss safety:** new U1–U5 artifact reference tables can be missed; Task 3 must audit schema and extend reference checks with tests. Default aggressive pruning is limited to unreferenced artifacts/old rotated logs/old backups; KB/reports pruning defaults disabled; audit events/runs are never pruned. Dry-run and idempotence tested.
- **Metrics cost/leak/bounds:** no cost ledger, so no USD cost estimate; metrics/cache/walk bounded; no paths/worker IDs/content/secrets returned; full event-chain verification cached with configurable TTL to bound polling load.
- **Optional vulnerability scan:** network/DB dependent; gated, recorded as skipped when unavailable; no false "zero vulns" claim. Scan image must be verified/pinned like all images.
- **Web build side effects:** always restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`; never stage generated `web/out`/`.next`; EN/VI parity tests guard messages.
- **Forbidden staging:** never stage `.commandcode/` or `.superpowers/`; scripts/output evidence go to `/tmp` or ignored paths; no push.

## Exit Criteria (U6 Definition of Done)

1. Every base/compose/embedded sandbox/tool image ref present in the repo is digest-pinned with real registry-verified `@sha256` digests, `scripts/verify-image-pins.sh` passes, embedded Dockerfiles stay synced, and `scripts/repro-build-check.sh` records verified Go binary reproducibility plus pinned `docker compose build` success (web determinism result recorded truthfully).
2. Encrypted backup/restore/drill is implemented in `internal/backup`/`cmd/rtbackup` and wired into images; tests cover round-trip, wrong passphrase, tamper/truncation, archive traversal/symlink/path validation, WAL-active snapshot, restore safety/preservation/rollback, secret non-exposure, and drill; `scripts/rt-backup.sh` supports create/export/list/verify/restore/drill/retention with Docker-only execution and passphrase hygiene.
3. Retention policy defaults/validation, settings GET/PUT, run enqueue/job/scheduler, CLI, and safety tests are complete; shared artifacts/referenced artifacts/audit events are preserved; dry-run matches apply; no migration added.
4. Operational metrics API (`GET /api/v1/metrics/operational`) and UI (`/system`) expose runs/jobs/workers/approvals/tokens/KB-curator/reports/event-chain/storage/security counters, are auth-protected/read-only, bounded, cached, tested, and leak no secrets/paths/contents.
5. Soak/chaos/security suites cover all required scenarios (long worker/queue/lease reclaim, SQLite busy/WAL, crash/restart, pause/resume/kill, concurrency approvals/scheduler/curator, shared rate limit buckets, resource bounds, key/secret leakage scans, scope/SSRF/path traversal, authz negatives) and pass reliably in Docker with bounded runtime; scripts `soak-suite.sh`, `security-scan.sh`, `run-certification.sh` work and optional vuln scan is gated with truthful recording.
6. Docs/runbooks/SOP/security model/digest pinning/secrets rotation/troubleshooting/security test matrix/certification checklist are complete, accurate, cross-linked from README, and use only real interfaces/commands.
7. Certification evidence report contains actual command results, commit range, skipped/gated items, known limitations; full `go test ./...`, `go vet`, gofmt, race (selected/full recorded), `npm test`, `npm run build` (with restored files), `docker compose build`, and certification quiet/full runs are green in Docker; zero unresolved known critical security findings (or explicit blocker preventing sign-off).
8. All work committed task-by-task on `main` with `feat(v2-u6): ...` commits, not pushed; forbidden paths never staged; master roadmap/local ledger updated only after gates pass.
