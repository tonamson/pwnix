# Pwnix — Production Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the production-operations layer missing from U6 — bootstrap/readiness, graceful lease drain, upgrade/rollback, repeatable backup/DR drills, ATEC evidence custody, key rotation, observability/SLOs, capacity/chaos drills, release/SBOM policy, offline operation, integrity verification — without duplicating U6 pinning, backup, retention or metrics schemas.

**Architecture:** Reuse U6 `internal/hardening`, `internal/backup`/`cmd/pwnixbackup`, `internal/retention`, `internal/metrics` and their scripts. Add a thin `internal/ops` orchestration package + `cmd/pwnixops` CLI, a generic `internal/evidence` classification/custody package wired into U4 reports, U7 capture, `cmd/pwnixexport` and M11 partner flags, and production bootstrap/readiness/drain hooks in `internal/config`, `internal/api`, `internal/queue`, `internal/engine`, `cmd/pwnixd`, `cmd/pwnixw`. No new database schema unless Task 1 proves it unavoidable; ATEC uses existing `evidence`, `artifacts`, `events` and `settings`.

**Tech Stack:** Go 1.26, chi, SQLite/WAL (modernc), goose, Docker Compose, Next.js UI, Bash, Prometheus/OpenMetrics text format.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- Read `docs/superpowers/plans/2026-12-17-pwnix-v2-u6-hardening-certification.md` first. Reuse its image pin manifest, backup archive/CLI/schema, retention policy/settings/job, metrics snapshot, soak/security suite and runbook content. Do not create a second pin list, retention table/policy, backup format, metrics store or soak runner.
- **Task 1 is a mandatory execution-time contract gate.** U6/V3/V4/V5 are not landed at planning HEAD `320047c`; verify the actual post-U6 HEAD, exact package/function/flag names, migration list, routes and scripts. Adapt file names/interfaces in this plan at execution rather than guessing; record every adaptation in the baseline report.
- Migration baseline: whatever `ls internal/store/migrations` reports at execution. Use a `000NN_*` placeholder only if a new migration is unavoidable; renumber at execution; never edit an applied migration. No duplicate U6 tables.
- Docker-only verification for Go/web/scripts/integration. Do not run host `go test`, `npm`, `go build` or `docker` outside the project compose commands below.
- Never stage `.superpowers/`, `.commandcode/`, generated web output, secrets or raw operator secrets. Authorized target evidence is committed only in the explicitly scoped report/evidence path and only for synthetic lab acceptance; live engagement evidence stays in encrypted storage.
- ATEC is mandatory: authorized target proof values are evidence and must survive capture/report/export under access control. Operator secrets must never leak. Do not add blanket "no secrets in report/output" assertions; assert per `SecretClass`.
- Commit each task on the current worktree branch; no push, no cherry-pick. Use the exact commit messages below (adapt only if a task is split, and say why).
- Gated live/LLM/scan checks record exact reason when skipped. No fake green, no invented benchmark numbers, no placeholder pass.

## File Structure

- `internal/ops/` — preflight, readiness/config checks, drills, integrity, retention verification, SLO, capacity, release/SBOM, rekey, offline validation. Thin orchestration over U6 packages; no duplicate storage.
- `cmd/pwnixops/` — operator CLI (`config-check`, `preflight`, `migrate-plan`, `db-verify`, `backup-drill`, `dr-drill`, `rekey`, `slo-check`, `capacity`, `verify-integrity`, `verify-retention`, `purge-evidence`, `release-check`, `offline-bundle`).
- `internal/evidence/` — `SecretClass`, target evidence capture/open/list/purge, encrypted envelope, provenance/custody/retention, exemption registry.
- `internal/queue/sqlite.go`, `internal/engine/loop.go`, `cmd/pwnixw/main.go`, `cmd/pwnixd/main.go` — drain/readiness/config hooks.
- `internal/api/readiness.go`, `internal/api/evidence.go`, `internal/api/metrics.go`, `internal/api/version.go` — authenticated/readiness routes.
- `internal/config/production.go` — deployment mode/production validation.
- `internal/trajectory/capture.go`, `internal/report/*`, `cmd/pwnixexport/main.go` — ATEC exemption/report/dataset integration.
- `scripts/pwnix-bootstrap.sh`, `scripts/ops-config-check.sh`, `scripts/ops-backup-drill.sh`, `scripts/ops-dr.sh`, `scripts/ops-integrity.sh`, `scripts/ops-chaos.sh`, `scripts/ops-capacity-bench.sh`, `scripts/ops-release-check.sh`, `scripts/ops-sbom.sh`, `scripts/pwnix-upgrade.sh`, `scripts/pwnix-rollback.sh`, `scripts/offline-bundle.sh`, `scripts/offline-install.sh` — operator entry points; strict mode, no operator secrets in argv/logs; target evidence goes through the evidence service.
- `ops/prometheus/`, `ops/slo/`, `ops/budgets/`, `ops/release-policy.json` — versioned operational config.
- `compose.yaml`, `compose.offline.yaml` — readiness/stop grace/offline overrides only.
- `docs/guides/production-readiness.md`, `upgrade-rollback.md`, `disaster-recovery.md`, `evidence-custody.md`, `observability.md`, `release-checklist.md`, `security-disclosure.md`, `deployment-boundaries.md`, `offline-airgap.md` — runbooks; extend U6 docs with links.
- `docs/superpowers/reports/<REPORT_DATE>-production-hardening-baseline.md` and `...-production-hardening.md` — execution evidence (date computed, never hardcoded).

---

### Task 1: Execution-time contract gate, U6 coverage inventory and baseline report

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `ead871f` (branch `task/ph-t1-baseline`: `697070c`+fix `2a7e3ea`, rebased onto `main@1de1dff`; reviewer `ses_d58872c87ffeaEvp9vo15bXfSW` blockers fixed: baseline report corrected nonexistent `internal/api/crypto.go`→`cryptoproof.go`+related, `internal/store/cloudbroker.go`→`store/cloud.go`+`m7.go`+`cloudbroker/store_backend.go`, `CollectEvidenceBundle`→`collectEvidenceBundle`; full component paths noted). Created `internal/ops/doc.go`, `internal/ops/contract_test.go` (env baseline report required, module-root resolution, asserts Planning HEAD + required sections), baseline report `docs/superpowers/reports/2026-12-24-production-hardening-baseline.md` (UTC date 2026-12-24) covering U6 contracts, actual interfaces/routes/migrations/compose, V3/U4/U7 chat sources/V4/V5/M6/M7 contracts, ATEC/evidence classification baseline, gap register Tasks 2–14 + M8–M11 hand-offs, deviations, Tor residual; full suite 100 ok+6 no-test PASS; docs/contract only; no migration/ARTEX.**


**Files:**
- Create: `internal/ops/doc.go`, `internal/ops/contract_test.go`, `docs/superpowers/reports/${REPORT_DATE}-production-hardening-baseline.md` (computed at execution).
- Read/record: U6 plan + actual `internal/hardening`, `internal/backup`, `cmd/pwnixbackup`, `internal/retention`, `internal/metrics`, `scripts/pwnix-backup.sh`, `scripts/verify-image-pins.sh`, `docs/guides/operator-runbook.md`; U4 `internal/report`, U7 `internal/trajectory`/`internal/knowledge`/`cmd/pwnixexport`, V3 campaign/report gate files, V4/V5 files if present.
- **Baseline changed (2026-12-20):** `internal/trajectory/capture.go` and `cmd/pwnixexport` now also capture CHAT trajectories (migrations `00022_trajectory_chat_sources.sql`, `00023_chat_feedback.sql`): `trajectories.source` ∈ {run,supervisor,assistant}, `engagement_id` NULLable for assistant rows, `pwnixexport --source` filter, and feedback-derived rewards. The ATEC exemptor wiring into `capture.go`/`sanitize`/`pwnixexport` must account for chat-source trajectories (incl. NULL engagement) and must not weaken chat redaction. Re-read these files before editing.
- Modify this plan only where actual names differ; every change is listed in the baseline report.

**Interfaces:**
- `internal/ops/contract_test.go` reads the baseline report and asserts required sections: `Planning HEAD`, `U6 contracts`, `Actual interfaces`, `Migration list`, `ATEC baseline`, `Evidence classification`, `Gap register`, `Deviations`.
- Baseline report records: commits/task status of U6; exact U6 exported identifiers/flags/scripts; config fields; API routes; migration list; compose services/profiles/images; V3 report gate/trigger/skills contracts; U4 report profile/export/Navigator contracts; U7 capture/blob/rtexport contracts; V4/V5 presence; gap mapping to Tasks 2–14; any interface rename.

**Steps:**
- [x] **Step 1: Write the failing contract test**

```go
package ops

import (
    "os"
    "strings"
    "testing"
)

func TestBaselineReportCoversContracts(t *testing.T) {
    path := os.Getenv("PWNIX_BASELINE_REPORT")
    if path == "" {
        t.Fatal("PWNIX_BASELINE_REPORT is required (docs/superpowers/reports/<date>-production-hardening-baseline.md)")
    }
    b, err := os.ReadFile(path)
    if err != nil {
        t.Fatalf("read baseline report: %v", err)
    }
    text := string(b)
    for _, section := range []string{
        "U6 contracts", "Actual interfaces", "Migration list",
        "ATEC baseline", "Evidence classification", "Gap register", "Deviations",
    } {
        if !strings.Contains(text, section) {
            t.Errorf("baseline report missing section %q", section)
        }
    }
}
```

- [x] **Step 2: Run it and confirm failure**

```bash
docker compose run --rm gotool sh -c 'PWNIX_BASELINE_REPORT=docs/superpowers/reports/$(date -u +%F)-production-hardening-baseline.md go test ./internal/ops -run TestBaselineReportCoversContracts -count=1'
```

- [x] **Step 3: Inspect the actual tree and write the baseline report**

```bash
ls internal/store/migrations
rg -n 'func |type |const ' internal/backup internal/retention internal/metrics internal/hardening cmd/pwnixbackup 2>/dev/null
rg -n 'Route\("/api/v1|Get\("/api/v1|Post\("/api/v1' internal/api/server.go internal/api/*.go
rg -n 'flag\.|StringVar|BoolVar|IntVar|DurationVar' cmd/pwnixexport/main.go cmd/pwnixbackup/main.go 2>/dev/null
docker compose config --services
```

Record what exists, what U6 renamed, and which task must adapt. If U6 has not landed, stop and complete U6 first — do not implement production operations against a guessed contract. If V3/V4/V5 are absent, mark them `not present at execution; hooks remain additive` and keep M8–M11 hand-offs.

- [x] **Step 4: Re-run the contract test and commit**

```bash
docker compose run --rm gotool sh -c 'PWNIX_BASELINE_REPORT=docs/superpowers/reports/$(date -u +%F)-production-hardening-baseline.md go test ./internal/ops -run TestBaselineReportCoversContracts -count=1'
git add internal/ops/doc.go internal/ops/contract_test.go "docs/superpowers/reports/$(date -u +%F)-production-hardening-baseline.md"
git commit -m "docs(ops): record production hardening baseline and contracts"
```

---

### Task 2: Production config validation, bootstrap, health/readiness and version

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `3505fa5` (branch `task/ph-t2-readiness`: `fabf6d6`+fix `496dc89`, rebased on `d9103cc`; reviewer `ses_d58344e23ffeO0WzVmaA4Bw49e` blockers fixed: ops-config-check forwards non-secret host PWNIX_* allowlist + mounts host data dir RO `PWNIX_OPS_CONFIG_CHECK_RO=1`; temp binary preserves exit 0/2/3; rtw healthcheck `${PWNIX_READY_PATH:-/data/rtw.ready}` freshness; notes bootstrap failure teardown, `--mode` before config.Load, cache volume aligned; legacy `RT_READY_PATH` healthcheck parity noted follow-up). Added production config validation, api readyz/version, buildinfo ldflags, rtw atomic readiness heartbeat, bootstrap/ops-config-check scripts + compose healthchecks, route audits; full suite all ok, runtime production/local config-check exit 0/2/3, pins/IAP pass, no migration/ARTEX.**


**Files:**
- Create: `internal/config/production.go`, `internal/config/production_test.go`, `internal/api/readiness.go`, `internal/api/version.go`, tests; `internal/ops/readiness.go`, `internal/ops/readiness_test.go`; `cmd/pwnixops/main.go` (minimal dispatch), `cmd/pwnixops/main_test.go`; `scripts/pwnix-bootstrap.sh`, `scripts/ops-config-check.sh`, `internal/ops/scripts_contract_test.go`; `internal/buildinfo/buildinfo.go` (version/commit/date).
- Modify: `internal/config/config.go`, `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`, `internal/api/server.go`, `compose.yaml`, Dockerfiles only if buildinfo/rtops binary is needed in rtd/rtw images.

**Interfaces:**
```go
type DeploymentMode string
const (
    DeploymentLocal      DeploymentMode = "local"
    DeploymentProduction DeploymentMode = "production"
)

type ProductionSettings struct {
    SingleOperatorAck bool
    TLSTerminated     bool
    ReadyPath         string
    ShutdownTimeout   time.Duration
    HTTPShutdownTimeout time.Duration
}

func (c Config) ValidateProduction() error
func CheckReadiness(ctx context.Context, deps ReadinessDeps) (ReadyReport, error)
type ReadyReport struct { OK bool; Reason string; SchemaVersion int64 }
```
- `GET /api/v1/health` stays liveness 200. `GET /api/v1/readyz` returns 200 `{"status":"ok"}` or 503 `{"status":"unavailable","reason":"db_unavailable|schema_mismatch|data_dir_unwritable|key_unreadable"}`; no paths/DSNs/table names.
- `GET /api/v1/version` returns `{"version","commit","date"}` only; build via `-ldflags -X pwnix/internal/buildinfo.*`.
- `rtw` writes `<ReadyPath>` atomically every 15s with `{worker_id, started_at, heartbeat_at, version}`; removes it on clean shutdown; compose healthcheck requires freshness (`find -mmin -2`), not mere existence.
- `PWNIX_DEPLOYMENT_MODE`, `PWNIX_SINGLE_OPERATOR_ACK`, `PWNIX_TLS_TERMINATED`, `PWNIX_READY_PATH`, `PWNIX_SHUTDOWN_TIMEOUT` (45s), `PWNIX_HTTP_SHUTDOWN_TIMEOUT` (10s) validated by `config.Load`.
- `scripts/pwnix-bootstrap.sh --mode production|local [--no-build] [--json]`: validates compose config, file modes/volume, calls `ops-config-check.sh`, `pwnix-docker.sh deploy`/`up`, waits readiness, prints URL and `./scripts/pwnix-docker.sh token` hint; never prints token/master key.
- `cmd/pwnixops config-check --mode production --json` exits 0/2/3 with sanitized checks.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestProductionModeRejectsUnsafeConfig(t *testing.T) {
    cases := []Config{
        {DeploymentMode: DeploymentProduction},
        {DeploymentMode: DeploymentProduction, SingleOperatorAck: true, AllowInsecureLabEndpoints: true},
        {DeploymentMode: DeploymentProduction, SingleOperatorAck: true, LogLevel: "debug"},
        {DeploymentMode: DeploymentProduction, SingleOperatorAck: true, HTTPAddr: "0.0.0.0:8787"},
    }
    for i, c := range cases {
        if err := c.ValidateProduction(); err == nil {
            t.Fatalf("case %d: expected error", i)
        }
    }
}

func TestReadyzSanitizesFailure(t *testing.T) {
    s := newTestServerWithReady(ReadyReport{OK: false, Reason: "db_unavailable"})
    rec := httptest.NewRecorder()
    s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/readyz", nil))
    if rec.Code != http.StatusServiceUnavailable { t.Fatalf("code=%d", rec.Code) }
    if strings.Contains(rec.Body.String(), "/data") || strings.Contains(rec.Body.String(), "secret") {
        t.Fatalf("readiness leaked internals: %s", rec.Body.String())
    }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/config ./internal/api ./internal/ops -run 'TestProduction|TestReady|TestVersion|TestConfigCheck' -count=1
```

- [x] **Step 3: Implement config/readiness/version/worker heartbeat/bootstrap**

Keep `local` behavior unchanged. Production checks must be additive and fail closed. Readiness opens/inspects the DB without running migrations; schema mismatch is unavailable. `rtw` heartbeat must not be written before the worker loop starts or after it stops.

- [x] **Step 4: Update compose healthchecks**

- `rtd`: `GET /api/v1/readyz`.
- `rtw`: freshness of `/data/rtw.ready`.
- Keep ports loopback; add `stop_grace_period` in Task 3.

- [x] **Step 5: Verify**

```bash
docker compose run --rm gotool go test ./internal/config ./internal/api ./internal/ops ./cmd/pwnixops -count=1
docker compose config --services
./scripts/ops-config-check.sh --mode local --json
COMPOSE_PROJECT_NAME=rt-ops-bootstrap-test ./scripts/pwnix-bootstrap.sh --mode local --no-build
docker compose build rtd rtw
```

- [x] **Step 6: Commit**

```bash
git add internal/config internal/api internal/ops cmd/pwnixops scripts/pwnix-bootstrap.sh scripts/ops-config-check.sh internal/buildinfo compose.yaml cmd/pwnixd cmd/pwnixw docker
git commit -m "feat(ops): add production config validation, readiness and bootstrap"
```

---

### Task 3: Graceful shutdown and queue-lease drain

**Status: DONE — merged `main` `39240f3` (branch `task/ph-t3`: `d60e0c1`, rebased on `origin/main@f93ca79`). Added `Queue.Release` (queued, no failure, attempts/payload preserved, ownership-guarded → `ErrLeaseLost`) in `internal/queue/{queue,sqlite}.go`; `WorkerLoop.ShutdownTimeout` (default 45s) + drain logic in `internal/engine/loop.go` — the job now runs under a detached `jobCtx` so shutdown waits `ShutdownTimeout` for it to finish on its own (heartbeat kept), then cancels it and, within a bounded 5s grace, releases a cooperative job back to queued or leaves a stubborn job's lease for expiry/reclaim (never a second concurrent handler); rtw wires `loop.ShutdownTimeout = cfg.ShutdownTimeout` via new `newWorkerLoop` helper; `compose.yaml` adds `rtw.stop_grace_period: 60s` (> 45s). Config fields (`ShutdownTimeout`/`PWNIX_SHUTDOWN_TIMEOUT`) and rtd HTTP graceful shutdown already landed in Task 2, so `internal/config/config.go` and `cmd/pwnixd/main.go` needed no change (adaptation recorded). Tests: `internal/queue/release_test.go` (requeue + ownership mismatch), `internal/engine/drain_test.go` (release in-flight + stubborn-lease-left), `cmd/pwnixw/shutdown_test.go` (config→loop wiring); repurposed `loop_test.go` `TestWorkerLoopShutdownDrainsInFlightJobRunState` from the old leave-lease contract to the new drain-release contract; added `Release` to 4 fake queues. Gates (Docker, bash gotool, persistent cache): `bash -n scripts/*.sh` + `go build` + `go vet` + `gofmt -l` clean + full Go suite `go test ./internal/... ./cmd/... -count=1 -timeout 30m` all `ok`/no-test, 0 FAIL. No migration/ARTEX.**

**Files:**
- Modify: `internal/queue/queue.go`, `internal/queue/sqlite.go`, `internal/engine/loop.go`, `cmd/pwnixw/main.go`, `cmd/pwnixd/main.go`, `internal/config/config.go`, `compose.yaml`.
- Create tests: `internal/queue/release_test.go`, `internal/engine/drain_test.go`, `cmd/pwnixw/shutdown_test.go`.

**Interfaces:**
```go
// Queue
Release(ctx context.Context, id, owner string) error // only owner + leased -> queued

// WorkerLoop
ShutdownTimeout time.Duration // default 45s from config
func (w *WorkerLoop) Run(ctx context.Context) error // drains on ctx cancel
```
Behavior:
- Stop claiming on cancel; keep heartbeat.
- Wait in-flight job up to `ShutdownTimeout`.
- On timeout: cancel the job context, wait a bounded grace; if the handler returns, `Release`; if it ignores cancellation, leave the lease for expiry/reclaim and exit with a clear log — never run a second handler concurrently.
- `Release` clears `lease_owner/lease_expires_at`, sets `queued`, preserves attempts/payload, updates `updated_at`; ownership mismatch → `ErrLeaseLost`.
- `rtd` uses `PWNIX_HTTP_SHUTDOWN_TIMEOUT`; SSE streams cancel; no new requests.
- Compose `rtw.stop_grace_period` > shutdown timeout (e.g. `60s`).

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestWorkerDrainReleasesInFlightJob(t *testing.T) {
    q, st := newTestQueue(t)
    job := enqueueBlockingJob(t, q)
    loop := NewWorkerLoop(newTestEngine(t, q, job), testLogger())
    loop.ShutdownTimeout = 200 * time.Millisecond
    ctx, cancel := context.WithCancel(context.Background())
    done := make(chan error, 1)
    go func() { done <- loop.Run(ctx) }()
    waitClaimed(t, q)
    cancel()
    if err := <-done; err != nil { t.Fatal(err) }
    if got := jobStatus(t, st, job); got != "queued" { t.Fatalf("status=%s", got) }
}
```

- [x] **Step 2: Run failing test**

```bash
docker compose run --rm gotool go test ./internal/queue ./internal/engine ./cmd/pwnixw -run 'TestRelease|TestWorkerDrain|TestShutdown' -count=1
```

- [x] **Step 3: Implement queue release + loop drain + signal handling**

Ensure `Engine.HandleJob` accepts a cancellable context; do not mark a canceled job as failed before release. Add audit/system log fields: job id, stage, duration, outcome; never payload.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/queue ./internal/engine ./cmd/pwnixw ./cmd/pwnixd -count=1
docker compose build rtw rtd
docker compose up -d --wait dind rtd rtw
docker compose kill -s SIGTERM rtw
docker compose logs --tail=30 rtw
docker compose up -d --wait rtw
```

Confirm logs show drain, no duplicate job execution, and the worker becomes ready again.

- [x] **Step 5: Commit**

```bash
git add internal/queue internal/engine cmd/pwnixw cmd/pwnixd internal/config compose.yaml
git commit -m "feat(ops): drain worker leases on graceful shutdown"
```

---

### Task 4: Upgrade preflight, migration plan and restore-based rollback

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `71312cc` (branch `task/ph-t4-upgrade`: `f89ad02`+fix `3988f49`, rebased on `42e393e`; reviewer `ses_d57cd1e84ffeUPIbY1pakxBh1v` blocker fixed: preflight active_runs includes `pausing` alongside queued/running/paused/stopping + test/docs; notes docs standalone migrate services-stopped/preflight window caveat, rollback verify-after-stop, rtw T1016 drill caveat). Added `internal/ops/{preflight,migration,disk_linux,disk_other}.go` + tests, `cmd/pwnixops/{preflight,migrate}.go` + tests, read-only store helpers, `scripts/pwnix-upgrade.sh`/`pwnix-rollback.sh`, `docs/guides/upgrade-rollback.md`; pwnixd Dockerfile builds/copies pwnixops; context tar deterministic; full suite PASS, runtime preflight/migrate-plan exit 0/3, disposable backup/preflight/migrate/rollback verified with pre-existing rtw T1016 limitation honest; no migration/ARTEX/U6 backup changes.**


**Files:**
- Create: `internal/ops/preflight.go`, `internal/ops/migration.go`, tests; `cmd/pwnixops/preflight.go`, `cmd/pwnixops/migrate.go`; `scripts/pwnix-upgrade.sh`, `scripts/pwnix-rollback.sh`; `docs/guides/upgrade-rollback.md`; `internal/ops/scripts_contract_test.go` additions.
- Modify: `cmd/pwnixops/main.go`, maybe `internal/store/store.go` add read-only inspect helper (no migration side effect).

**Interfaces:**
```go
type Check struct { Name, Status, Detail string } // sanitized; no operator secrets/paths
type PreflightReport struct { OK bool; SchemaVersion int64; Pending int; Checks []Check }
type MigrationPlan struct { Current, Target int64; Pending []int64; Unknown bool }

func Preflight(ctx context.Context, opts PreflightOptions) (PreflightReport, error)
func PlanMigrations(ctx context.Context, db *sql.DB) (MigrationPlan, error)
```
Preflight checks: config production validation; data/DB/log dirs writable; token/master key readable + mode 0600; DB integrity quick check; schema version vs embedded goose version; pending migrations; active runs/jobs; backup age; disk free; U6 pinned-image verification result if available; no lab profile markers.
- `rtops preflight --json` exit 0/2/3.
- `rtops migrate-plan --json` read-only; unknown/newer schema → exit 3.
- `scripts/pwnix-upgrade.sh`: `preflight --require-backup-fresh` → U6 `scripts/pwnix-backup.sh create` with passphrase file → stop `rtw` → `rtops` migrate in one container → start/verify readiness/integrity → on failure `scripts/pwnix-rollback.sh`.
- `scripts/pwnix-rollback.sh`: stop services, U6 restore, start, verify DB/schema/chain/evidence, record backup hash. No down migrations.
- Do not modify U6 backup scripts/format.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestPreflightFailsClosedOnNewerSchema(t *testing.T) {
    st := newStoreAtLatest(t)
    setGooseVersion(t, st, latestVersion()+1)
    rep, err := Preflight(context.Background(), testPreflightOptions(st))
    if err == nil && rep.OK { t.Fatal("expected fail-closed preflight") }
}

func TestMigrationPlanNoUnknownWhenSchemaMatches(t *testing.T) {
    st := newStoreAtLatest(t)
    plan, err := PlanMigrations(context.Background(), st.DB())
    if err != nil { t.Fatal(err) }
    if plan.Unknown || len(plan.Pending) != 0 { t.Fatalf("plan=%+v", plan) }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops ./cmd/pwnixops -run 'TestPreflight|TestMigrationPlan' -count=1
```

- [x] **Step 3: Implement read-only inspection, upgrade/rollback scripts and runbook**

Readiness/integrity must use a raw DB connection (`sql.Open` + goose version query) and never `store.Open` before deciding, because `store.Open` auto-migrates. Scripts must be idempotent where safe, abort on active jobs, and never print the passphrase.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops ./cmd/pwnixops -count=1
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops preflight --json'
./scripts/pwnix-upgrade.sh --help
./scripts/pwnix-rollback.sh --help
# Disposable stack upgrade/rollback drill (no real data):
COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-docker.sh fresh
COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-upgrade.sh --backup-passphrase-file "$PWD/.superpowers/test-backup.pass" --confirm
COMPOSE_PROJECT_NAME=rt-ops-upgrade-test ./scripts/pwnix-rollback.sh --backup-passphrase-file "$PWD/.superpowers/test-backup.pass" --confirm
```

- [x] **Step 5: Commit**

```bash
git add internal/ops cmd/pwnixops scripts/pwnix-upgrade.sh scripts/pwnix-rollback.sh docs/guides/upgrade-rollback.md
git commit -m "feat(ops): add upgrade preflight, migration plan and rollback"
```

---

### Task 5: Backup/restore/DR drill automation with WAL, artifacts, vault, blobs and evidence

**Status: DONE — merged `main` `c545cac` (branch `task/ph-t5`: `83ec1d7`, rebased on `origin/main@9c537a5`). Added `internal/ops/drill.go` (`DrillOptions`/`DrillReport`, `BackupDrill`, `DRDrill`) as thin orchestration over the existing U6 `backup` package (`Create`/`Verify`/`Restore`) plus `store`/`artifacts`/`retention`: creates a consistent archive, computes `ArchiveSHA256`, restores to a throwaway dir and verifies schema, event chain (`VerifyEventChain`), per-row artifact content-address hashes, vault/provider+notification decryption, U7 `RTENC1` dataset-blob sample, ATEC `target_evidence` ciphertext decrypt + plaintext/ciphertext SHA, and a retention dry-run (`retention.Service.Plan`); records RPO/RTO from timestamps; `OK` only when every required check passed. Adaptation: artifacts persist absolute paths + `sha256:`-prefixed hashes, so the drill locates restored artifacts by content address under the restore dir and strips the prefix (recorded here). `DRDrill` reuses the verification and discloses that the live container stop/volume-move/start cycle is script-driven. CLI `cmd/pwnixops/drill.go` adds `backup-drill`/`dr-drill` (passphrase from a mode-600 file or stdin, never argv/env; sanitized JSON; exit 0/2/3) wired into `main.go`. Scripts `scripts/ops-backup-drill.sh` + `scripts/ops-dr.sh` (strict mode, datadir mounted RO, passphrase piped on stdin, `dr-drill` gated by `--confirm` + disposable-project guidance). Doc `docs/guides/disaster-recovery.md`. Tests: `internal/ops/drill_test.go` (restore+evidence ciphertext, weak-passphrase reject, missing-passphrase, DR limitation) with a real `evidence.Service.Capture` fixture; `scripts_contract_test.go` `TestDrillScriptsContract`. Gates (Docker, bash gotool, persistent cache): `bash -n scripts/*.sh` + `go build` + `go vet` + `gofmt -l` clean + full Go suite `go test ./internal/... ./cmd/... -count=1 -timeout 30m` all `ok`/no-test, 0 FAIL. Step-4 LIVE dind drill against a running stack is a truthful SKIP (no live stack in this environment); scripts verified by `--help` + `bash -n` + contract test. No migration/ARTEX.**

**Files:**
- Create: `internal/ops/drill.go`, `internal/ops/drill_test.go`, `cmd/pwnixops/drill.go`; `scripts/ops-backup-drill.sh`, `scripts/ops-dr.sh`; `docs/guides/disaster-recovery.md`; script contract tests.
- Modify: `cmd/pwnixops/main.go`; wire U6 `internal/backup` APIs (Task 1 records exact names).

**Interfaces:**
```go
type DrillOptions struct {
    DataDir, WorkDir string
    Passphrase io.Reader
    IncludeEvidence bool
    Now func() time.Time
}
type DrillReport struct {
    OK bool
    ArchiveSHA256 string
    RestoredDB bool
    Counts map[string]int64
    ChainOK, ArtifactsOK, BlobsOK, VaultOK, EvidenceOK bool
    RetentionSafe bool
    Limitations []string
}
func BackupDrill(ctx context.Context, opts DrillOptions) (DrillReport, error)
func DRDrill(ctx context.Context, opts DrillOptions) (DrillReport, error)
```
- `BackupDrill`: create U6 archive while a writer commits/WAL grows; verify archive; restore to temp; open restored DB; verify schema/counts/event chain/artifact hashes/vault decrypt/U7 blobs/dataset manifests/ATEC ciphertext+decrypt; retention dry-run keeps referenced objects.
- `DRDrill`: disposable project/volume; stop, move volume data aside (not delete), restore archive, start, readiness/integrity, verify counts/hash, restore original volume after test or remove disposable project.
- Scripts accept passphrase from a host file (0600) piped stdin; never argv/env; require `--confirm` for DR; print JSON summary path/hash; cleanup on failure with a trap.
- No new archive format; call U6 `Create/Verify/Restore`.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestBackupDrillRestoresEvidenceCiphertext(t *testing.T) {
    fx := newOpsFixture(t) // DB + artifact + U7 blob + ATEC evidence
    rep, err := BackupDrill(context.Background(), DrillOptions{DataDir: fx.DataDir, WorkDir: t.TempDir(), Passphrase: strings.NewReader("test-passphrase")})
    if err != nil { t.Fatal(err) }
    if !rep.RestoredDB || !rep.EvidenceOK || !rep.ChainOK { t.Fatalf("report=%+v", rep) }
}

func TestBackupDrillRejectsWrongPassphrase(t *testing.T) { /* expect error, no partial output */ }
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestBackupDrill|TestDRDrill' -count=1
```

- [x] **Step 3: Implement drill orchestration and scripts**

Use U6 backup APIs; do not reimplement archive parsing. Add a `DrillReport` JSON artifact under the work dir and copy the summary to `.superpowers/validation/` for acceptance. Record actual RPO/RTO from timestamps; if a check cannot run, set `Limitations` with why and do not set `OK`.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestBackupDrill|TestDRDrill' -count=1
./scripts/ops-backup-drill.sh --help
./scripts/ops-dr.sh --help
COMPOSE_PROJECT_NAME=rt-ops-dr-test ./scripts/pwnix-docker.sh fresh
COMPOSE_PROJECT_NAME=rt-ops-dr-test ./scripts/ops-backup-drill.sh --passphrase-file "$PWD/.superpowers/test-backup.pass" --confirm
COMPOSE_PROJECT_NAME=rt-ops-dr-test ./scripts/ops-dr.sh --passphrase-file "$PWD/.superpowers/test-backup.pass" --confirm
```

- [x] **Step 5: Commit**

```bash
git add internal/ops cmd/pwnixops scripts/ops-backup-drill.sh scripts/ops-dr.sh docs/guides/disaster-recovery.md
git commit -m "feat(ops): add backup restore and disaster recovery drills"
```

---

### Task 6: Authorized Target Evidence Capture (ATEC) — classification, encrypted custody, exemption and report/dataset/UI

**Status: DONE — merged `main` `2c23b1a` (branch `task/ph-t6`: `76c7b85`). RECONCILE: the ATEC core was already built and merged by V4 (`00025_v4_mobile_desktop.sql` `target_evidence`/`evidence_access_log`) and V5 (`00026_v5_crypto_impact.sql` additive `target_evidence`/`evidence_exemptions`/`evidence_custody_entries`): `internal/domain/evidence.go` secret classes (`operator`/`target_evidence`/`lab_seed`), `internal/evidence/{service,access,appendix,exempt,...}.go` (`Service.Capture`/`OpenRaw` with actor+purpose+active-exemption gate, `ScopedExemptor.RedactExcept(engagementID,text)`, custody/retention/audit), `internal/store/evidence.go`, `internal/api/evidence.go` (`GET /engagements/{id}/evidence`, `/evidence/{id}`, `/evidence/{id}/raw`, `POST /evidence/{id}/verify`), U4 report ZIP appendix raw-proof inclusion via the exemptor, and `web/components/EvidenceViewer.tsx` (wired in `EngagementDetail.tsx`: class/custody/retention/provenance/hashes + audited raw reveal). Claude completed the remaining plan surfaces: (1) `cmd/pwnixexport -include-target-evidence` — requires `-engagement`; `loadTargetEvidenceExemptor` reads only captures that hold an active `export` exemption (`Service.OpenRaw` + `PurposeExport`, operator actor), registers them in a `ScopedExemptor`, and `exportEngine.clean` applies `RedactExcept` so authorized proof survives while operator secrets stay redacted; manifest gains `target_evidence_rows` + `operator_secret_redactions` (omitted for default exports); captures without an export exemption are skipped (left redacted), never failing the export. (2) `docs/guides/evidence-custody.md` operator custody guide (classes, authorization, encryption/custody, raw-access audit, redact-except, report/dataset/UI surfaces, retention/purge). Tests: `cmd/pwnixexport/target_evidence_test.go` (flag requires engagement; clean preserves exempted proof + counts operator redactions; default path redacts everything) — pass. ADAPTATION: U7 `SanitizeForCapture` is intentionally left aggressive at capture time (proof is retained separately in `target_evidence` and surfaced at output time via the report appendix + export exemptor), rather than threading an exemptor into every trajectory capture — the authorization-gated output-time exemption is the single contract. Gates: `go build`/`go vet`/`gofmt -l` clean + full Go suite `go test ./internal/... ./cmd/... -count=1 -timeout 30m` 0 FAIL. Also added top-level built-binary names to `.gitignore`. No new migration. Live-stack UI acceptance is a truthful SKIP (no running web stack in this env); the viewer is verified by its existing component tests + wiring.**

**Files:**
- Create: `internal/domain/evidence_class.go`, `internal/evidence/class.go`, `capture.go`, `vault.go`, `exempt.go`, `retention.go`, `service.go`, tests; `internal/store/evidence.go` (no migration; uses existing `evidence`/`artifacts`/`events`/`settings`); `internal/api/evidence.go`, tests; `web/app/[locale]/evidence/page.tsx`, `web/components/EvidenceViewer.tsx`, `web/lib/api.ts` types, EN/VI messages, tests; `docs/guides/evidence-custody.md`.
- Modify: `internal/trajectory/capture.go` and `sanitize` to accept an exemptor; `internal/knowledge/service.go` to apply the same exemptor before FTS indexing; U4 `internal/report/*` to accept target evidence/exemptor and include proof; `cmd/pwnixexport/main.go` add `-include-target-evidence`; `cmd/pwnixd/main.go`/`cmd/pwnixw/main.go` wiring; `internal/notify`/U8 check no raw values; `artifacts.Store` add explicit purge after retention (coordinate with U6/M11).
- M11 hand-off: M11 `FlagExemptor` must implement/reuse this contract; no second exemption/storage type.

**Interfaces:**
```go
type SecretClass string
const (
    SecretClassOperator       SecretClass = "operator"
    SecretClassTargetEvidence SecretClass = "target_evidence"
    SecretClassLabSeed        SecretClass = "lab_seed"
)

type CaptureRequest struct {
    EngagementID, RunID, FindingID, NodeID string
    Purpose, AuthorizationRef, Label string
    Data []byte
    ValueEncoding string
    SecretClass SecretClass
    AsTargetProof bool
    RetentionUntil time.Time
    ApprovalID string
}
type Service struct {
    Store *store.Store
    Artifacts *artifacts.Store
    Sealer *secrets.Sealer
    Exempt *Registry
    Scope ScopeChecker
    Approvals ApprovalChecker
    Now func() time.Time
}
func (s *Service) Capture(ctx context.Context, req CaptureRequest) (domain.Evidence, error)
func (s *Service) Open(ctx context.Context, evidenceID string) ([]byte, domain.Evidence, error)
func (s *Service) List(ctx context.Context, engagementID, findingID string, limit int) ([]domain.Evidence, error)
func (s *Service) Purge(ctx context.Context, engagementID string, before time.Time) (PurgeReport, error)

type Exemptor interface { RedactExcept(string) string }
type Registry struct { /* evidence ID -> exact target value */ }
func (r *Registry) Add(id, value string) error
func (r *Registry) Remove(id string)
func (r *Registry) RedactExcept(text string) string
```
- Classes/rules: `operator` always redacted/never evidence; `target_evidence` raw retained encrypted; `lab_seed` masked by default, promotable with `AsTargetProof` + provenance; unknown defaults operator.
- Capture authorization: active engagement + scope check + authorization ref; collection/exfil approval when required; V5/M9 gate for real mainnet movement; no unrelated third-party/out-of-scope data.
- Encryption: AES-256-GCM envelope with raw value + metadata via `secrets.Sealer`; artifact media type `application/vnd.rt.target-evidence+json`; plaintext hash/size and ciphertext hash; artifact mode 0600.
- `provenance_json`: `secret_class`, `source_class`, `capture_id`, `authorization_ref`, `purpose`, `captured_by`, `captured_at`, `value_encoding`, `plaintext_sha256`, `plaintext_size`, `artifact_sha256`, `custody`, `retention_until`, `legal_hold`, `access_scope`, `finding_id`, `run_id`, `node_id`.
- Audit: `target_evidence_captured|viewed|exported|purged`; IDs/class/hash/size only, no raw values.
- Exemption: base redactor first, restore exact target values; load registry from store at startup; purge removes. U7 `SanitizeForCapture` keeps target proof. U4 report `RedactPII` applies to unrelated PII, not target proof. Telegram only IDs/hashes.
- Dataset: `rtexport -include-target-evidence` includes raw proof for authorized/lab engagement; manifest records `target_evidence_rows`, `operator_secret_redactions`; default exports refs/hashes.
- API/UI: `GET /api/v1/evidence?engagement_id=&finding_id=&limit=`, `GET /api/v1/evidence/{id}`, `GET /api/v1/evidence/{id}/content`; auth + engagement access; view/export audit. UI shows class/custody/retention/provenance/hash and explicit raw reveal; no raw in list previews.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestCaptureTargetEvidenceEncryptedAndAudited(t *testing.T) {
    svc, st, arts := newEvidenceService(t)
    ev, err := svc.Capture(context.Background(), CaptureRequest{
        EngagementID: "eng-1", RunID: "run-1", FindingID: "find-1",
        Purpose: "prove private key extraction", AuthorizationRef: "auth-1",
        Label: "target private key", Data: []byte("0xTARGET-PROOF-SENTINEL"),
        ValueEncoding: "text", SecretClass: SecretClassTargetEvidence,
    })
    if err != nil { t.Fatal(err) }
    raw, err := os.ReadFile(filepath.Join(arts.Dir, ev.ArtifactID))
    if err != nil { t.Fatal(err) }
    if strings.Contains(string(raw), "TARGET-PROOF-SENTINEL") { t.Fatal("evidence stored plaintext") }
    opened, got, err := svc.Open(context.Background(), ev.ID)
    if err != nil || string(opened) != "0xTARGET-PROOF-SENTINEL" { t.Fatalf("open=%q err=%v", opened, err) }
    if got.ProvenanceJSON == "" { t.Fatal("missing provenance") }
    assertEvent(t, st, "target_evidence_captured", ev.ID)
}

func TestOperatorSecretCannotBeTargetEvidence(t *testing.T) {
    svc, _, _ := newEvidenceService(t)
    _, err := svc.Capture(context.Background(), CaptureRequest{EngagementID: "eng-1", SecretClass: SecretClassOperator, Data: []byte("provider-key")})
    if err == nil { t.Fatal("expected rejection") }
}

func TestRedactExceptPreservesTargetEvidenceButNotOperator(t *testing.T) {
    r := NewRegistry()
    _ = r.Add("ev-1", "TARGET-PROOF-SENTINEL")
    got := r.RedactExcept("proof=TARGET-PROOF-SENTINEL key=OPERATOR-SENTINEL")
    if !strings.Contains(got, "TARGET-PROOF-SENTINEL") { t.Fatal("target evidence was redacted") }
    if strings.Contains(got, "OPERATOR-SENTINEL") { t.Fatal("operator secret survived") }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/evidence ./internal/trajectory ./internal/report ./cmd/pwnixexport ./internal/api -run 'TestCapture|TestOperatorSecret|TestRedactExcept|TestEvidence|TestReportTargetEvidence|TestExportTargetEvidence' -count=1
```

- [x] **Step 3: Implement domain/store/capture/exemption**

Use existing `evidence` rows (`kind=artifact`) and `artifacts`/`events`; no migration. `evidence.sha256` = plaintext hash; `provenance_json` holds custody. Ensure `Capture` fails closed if sealer/artifact/store/scope/approval missing. Do not log data on error.

- [x] **Step 4: Wire U7 capture, U4 report, rtexport, Telegram**

- U7: apply `Registry.RedactExcept` after base sanitize; add test that target proof survives encrypted blob and operator sentinel does not.
- Knowledge: pass the exemptor into `knowledge.Service.Ingest`/`Search` content path; add test that a report summary containing an authorized target proof is FTS-searchable/readable while an operator sentinel is absent.
- U4: report `Deps`/options accept an evidence provider/exemptor; include raw proof in findings/exploitation/appendix + evidence manifest; `ProfileExportZIP` includes `evidence/` files and hashes; no operator secrets. Reconcile exact U4 names in Task 1.
- `rtexport`: load registry; `-include-target-evidence`; manifest counts; operator scan.
- Telegram: add explicit test that a captured target value never appears in payload; only ID/hash.

- [x] **Step 5: Add API and minimal UI**

Implement authenticated routes + audit; add EN/VI strings and a viewer with explicit reveal, retention/custody labels and download. Do not show raw values in list previews. Run web tests/build in Docker.

- [x] **Step 6: Verify per-class scans**

```bash
docker compose run --rm gotool go test ./internal/evidence ./internal/store ./internal/trajectory ./internal/knowledge ./internal/report ./cmd/pwnixexport ./internal/api ./internal/ops -count=1
docker compose run --rm gotool go test ./internal/ops -run TestEvidenceBoundary -count=1
docker compose run --rm web npm test
docker compose run --rm web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts 2>/dev/null || true
rm -f web/tsconfig.tsbuildinfo
```

The boundary test seeds operator and target sentinels, exercises capture/report/export/API/Telegram, and asserts:
operator sentinels absent everywhere; target sentinel present in decrypted artifact, report, evidence content API and `-include-target-evidence` dataset, absent from Telegram/logs, absent from default dataset/plaintext artifact.

- [x] **Step 7: Commit**

```bash
git add internal/domain/evidence_class.go internal/evidence internal/store/evidence.go internal/api/evidence.go internal/api/server.go internal/trajectory internal/knowledge internal/report cmd/pwnixexport cmd/pwnixd cmd/pwnixw internal/notify web/app web/components web/lib web/messages docs/guides/evidence-custody.md
git commit -m "feat(ops): add authorized target evidence capture and custody"
```

---

### Task 7: Master-key/token/backup-passphrase rotation with evidence re-encryption

**Status: DONE — merged `main` `2b18634` (branch `task/ph-t7`: `76c7b85`→rebased). Added `internal/ops/sealed_registry.go` (`SealedColumn`, authoritative `SealedColumns()` list of the 8 master-key-sealed BLOB columns — provider api_key/extra_headers, intel api_key, cloud/vault/loot secret, oast token, notification bot_token — and `ScanUnregisteredSealedColumns` which PRAGMA-scans every `%_encrypted` column and makes rotation fail closed on any unregistered one) and `internal/ops/rekey.go` (`RekeyOptions`/`RekeyReport`, `Rekey`): loads the old sealer, fails closed on unregistered sealed columns, then (DB columns: open-old/seal-new/UPDATE per column in a tx) + (BlobStore objects re-sealed in place — blobs are plaintext-addressed so filenames are unchanged) + (ATEC evidence: read sealed artifact, verify ciphertext+plaintext hashes, re-seal to a NEW artifact, rebind `target_evidence.{artifact_id,ciphertext_sha256,key_version}` + `evidence_exemptions.artifact_id` via `rebindEvidenceArtifact` using `st.DB()`, best-effort delete old artifact) and finally swaps the live `master.key` atomically LAST. `--dry-run` counts + verifies decryption with the old key without writing. Values are zeroized; nothing secret is logged. CLI `cmd/pwnixops/rekey.go` (`rekey --dry-run | --confirm --new-key-file <path> [--json]`, exit 0/2/3) wired into `main.go`. Script `scripts/rt-rotate-keys.sh --master-key (--dry-run|--confirm)` (strict mode, data dir RW for a real rotation / RO for dry-run, generates the new key in-container, temp-binary build to preserve exit codes). `docs/guides/evidence-custody.md` gained a rotation section. Tests: `internal/ops/rekey_test.go` (full re-encrypt + old-key-fails + new-key-opens-evidence via `OpenRaw`; unregistered-column fail-closed with master.key untouched; dry-run counts-without-writing) and the `TestNoUnregisteredSealedColumns` contract test — all pass. DESIGN: the evidence rebind is done via raw SQL in `ops` (not a new `store` file) so no file is added to the IAP lazy-build closure (`internal/sandbox/iapbuild/context.tar.gz`); the custody hash chain is append-only and left intact (it records the original sealing). Token rotation stays in `pwnix-docker.sh rotate-token` (U6); backup-passphrase rotation is a new-archive + restore-verify. ROLLBACK model (per plan): services stopped + fresh backup first; on failure the old key is still live and the backup is the rollback. Gates: `bash -n scripts/*.sh` + `go build`/`go vet`/`gofmt -l` clean + full Go suite `go test ./internal/... ./cmd/... -count=1 -timeout 30m` TESTRC=0, 0 FAIL (after freeing Docker-VM disk; preflight's 512 MiB `disk_free` check had flaked on a 99%-full overlay — environmental, isolation-clean). Step-4 LIVE rotation against a running disposable stack is a truthful SKIP (no live stack in this env); scripts verified by `--help`/`bash -n`/contract test. No new migration.**

**Files:**
- Create: `internal/ops/rekey.go`, `internal/ops/sealed_registry.go`, tests; `cmd/pwnixops/rekey.go`; `scripts/rt-rotate-keys.sh`; extend `docs/guides/evidence-custody.md`/U6 secrets rotation docs.
- Modify: `cmd/pwnixops/main.go`, `scripts/pwnix-docker.sh` only if linking token rotation (reuse U6).

**Interfaces:**
```go
type RekeyOptions struct {
    DataDir, DBPath, OldKeyPath, NewKeyPath string
    DryRun, Confirm bool
    Now func() time.Time
}
type RekeyReport struct { OK bool; SealedColumns, Blobs, Evidence int; OldKeyRetired bool }
func Rekey(ctx context.Context, opts RekeyOptions) (RekeyReport, error)
```
- Registry must enumerate every master-key-sealed column and blob store; if any sealed-looking column/blob is unregistered, fail closed. Task 1 records the actual list (providers, intel, cloud credentials, vault, Telegram, partner/Tor if present, ATEC evidence, U7 blobs/dataset manifests).
- Rekey only with services stopped; fresh U6 backup first; decrypt old → encrypt new; write temp, verify, atomic replace; re-encrypt evidence artifacts (new ciphertext artifact, update evidence row artifact/hash metadata, delete old only after verify) and U7 blobs; update `master.key` 0600; audit; restore drill with new key.
- Any failure: restore backup/old key, no mixed-key state. `DryRun` reports counts only.
- Token rotation remains U6 `pwnix-docker.sh rotate-token`; script verifies old token 401/new token 200. Backup passphrase rotation creates a new archive + restore verify; old archive retention explicit.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestRekeyReencryptsSealedSecretsAndEvidence(t *testing.T) {
    fx := newRekeyFixture(t)
    rep, err := Rekey(context.Background(), fx.Options())
    if err != nil { t.Fatal(err) }
    if !rep.OK || rep.Evidence == 0 { t.Fatalf("report=%+v", rep) }
    assertDecryptsWithNewKey(t, fx)
    assertOldKeyFails(t, fx)
}

func TestRekeyRollsBackOnUnregisteredSealedColumn(t *testing.T) { /* expect error; old key still valid; no partial writes */ }
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestRekey' -count=1
```

- [x] **Step 3: Implement rekey + rotation script + docs**

No values in logs/errors. Use temp files and fsync/rename. Verify every registered item after re-encryption. Add a contract test that fails when a new sealed column is added without registry update (reflection/schema scan + allowlist).

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops -count=1
./scripts/rt-rotate-keys.sh --help
COMPOSE_PROJECT_NAME=rt-ops-rekey-test ./scripts/pwnix-docker.sh fresh
COMPOSE_PROJECT_NAME=rt-ops-rekey-test ./scripts/rt-rotate-keys.sh --master-key --confirm
COMPOSE_PROJECT_NAME=rt-ops-rekey-test ./scripts/pwnix-docker.sh up
```

- [x] **Step 5: Commit**

```bash
git add internal/ops cmd/pwnixops scripts/rt-rotate-keys.sh docs/guides
git commit -m "feat(ops): add key and secret rotation with evidence rekey"
```

---

### Task 8 — DONE (merged `main` `9e32ee0`, branch `task/ph-t8`)

Observability: Prometheus exposition + SLO + alert-rule validation + log verification. `internal/metrics/prometheus.go` (`RenderPrometheus(snap,BuildInfo,now)` renders the operational `Snapshot` as a `0.0.4` text exposition — `rt_*` gauges for storage/runs/jobs/approvals/events/capture/security, every name `[a-zA-Z_:][a-zA-Z0-9_:]*`, label values escaped+bounded, chain_ok as 1/0; `MetricNames()` enumerates emitted names for rule validation). API `GET /api/v1/metrics/prometheus` (`internal/api/metrics.go`, operator-auth, no-store, strict-query-reject, `text/plain; version=0.0.4`) wired in server.go + added to the U6 authz route matrix. `internal/ops/{slo.go,slo_window.go,alerts.go,logs.go}`: `EvaluateSLO` (objectives with comparator/threshold/min_samples; **insufficient_data is never a pass**; `SLOWindowFromSnapshot` gives one sample per metric so history-needing objectives honestly report insufficient_data), `ValidateAlertRules` (regex-extracts `rt_*` refs, fails on any not in `MetricNames()` — no Prometheus binary), `VerifyLogs` (active+rotated counts, oversize/file-count budgets, never reads contents). Config `ops/{prometheus/production.rules.yml,slo/production.json,budgets/production.json}` (rules reference only live metrics — contract-tested). CLI `cmd/pwnixops/observability.go` (`slo check`/`alerts check`/`logs verify`, exit 0/2/3) + `scripts/ops-check-alerts.sh` (gotool temp-binary build, data dir `:ro` for slo/logs, alerts needs no data dir) + `docs/guides/observability.md`. Tests: metrics `TestPrometheusExpositionHasNoSecretsAndValidNames`; ops `TestSLOInsufficientDataIsNotGreen`/`TestSLOSnapshotEvaluatesHealthyAndUnhealthy`/`TestProductionAlertRulesReferenceKnownMetrics`/`TestAlertRulesRejectUnknownMetric`/`TestVerifyLogsActiveAndRotated`/`TestObservabilityScriptContract`; api `TestPrometheusMetricsAPIAuthAndExposition` + U6 authz matrix updated. Gate: build/vet/gofmt clean, full suite TESTRC=0 (one authz-matrix failure from the new route, fixed by adding it to the matrix). No new migration.

### Task 8: Prometheus exposition, alerts, SLOs, log rotation and resource budgets

**Files:**
- Create: `internal/metrics/prometheus.go`, tests; `internal/api/metrics.go`, tests; `ops/prometheus/production.rules.yml`, `ops/slo/production.json`, `ops/budgets/production.json`; `internal/ops/slo.go`, `alerts.go`, `logs.go`, tests; `cmd/pwnixops/observability.go`; `scripts/ops-check-alerts.sh`; `docs/guides/observability.md`.
- Modify: `internal/api/server.go`, `cmd/pwnixops/main.go`, `internal/metrics/*` only additively (same snapshot source).

**Interfaces:**
- `GET /api/v1/metrics/prometheus` (operator auth, `Cache-Control: no-store`, `text/plain; version=0.0.4`). Generate from the U6 snapshot; include `rt_build_info`, uptime, DB/WAL bytes, disk free, backup age/result, retention last result, queue depth/oldest/expired leases, active runs/jobs, oldest approval, chain_ok, artifact/blob/evidence bytes, capture mode, provider health, rate-limit denials, dind reachability.
- `rtops slo check --window 24h --json` evaluates `ops/slo/production.json` (availability, readiness, queue age, run failure, approval latency, backup age, retention failure, chain failure, disk low) from metrics/DB; truthful insufficient-data status.
- `rtops alerts check` validates rule metric names/expressions against the exposition; no Prometheus binary required.
- `rtops logs verify` checks active/rotated file counts/age, max bytes/files settings, no secret sentinel, no deletion of active file.
- Resource budgets JSON: warn/fail thresholds for disk, DB/WAL, queue age, evidence/blob growth; reported by `slo`/alerts; hard failure only when operator configured.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestPrometheusExpositionHasNoSecretsAndValidNames(t *testing.T) {
    body := renderPrometheus(testSnapshot())
    if strings.Contains(body, "SENTINEL-SECRET") { t.Fatal("secret leaked") }
    for _, line := range strings.Split(body, "\n") {
        if line == "" || strings.HasPrefix(line, "#") { continue }
        if !metricLine.MatchString(line) { t.Fatalf("bad line %q", line) }
    }
}

func TestSLOInsufficientDataIsNotGreen(t *testing.T) {
    rep := evaluateSLO(emptyWindow(), testSLO())
    if rep.Status == "pass" { t.Fatal("empty window must not pass") }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/metrics ./internal/api ./internal/ops -run 'TestPrometheus|TestSLO|TestAlerts|TestLogs' -count=1
```

- [x] **Step 3: Implement exposition/SLO/alerts/log checks and rules**

No anonymous scrape. Include no absolute paths, worker IDs, provider names or account names. Rule validation extracts metric names and compares with exposition; unknown metric = fail. Document reference thresholds as reference only.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/metrics ./internal/api ./internal/ops -count=1
docker compose up -d --wait rtd
TOKEN_FILE="$(docker compose exec -T rtd cat /data/auth.token)"
curl -fsS -H "Authorization: Bearer ${TOKEN_FILE}" http://127.0.0.1:8787/api/v1/metrics/prometheus | head
./scripts/ops-check-alerts.sh
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops slo check --window 1h --json'
```

- [x] **Step 5: Commit**

```bash
git add internal/metrics internal/api internal/ops cmd/pwnixops ops scripts/ops-check-alerts.sh docs/guides/observability.md
git commit -m "feat(ops): add metrics alerts slo and log verification"
```

---

### Task 9: Capacity/load/performance benchmarks and resource budgets

**Status: DONE — merged `main` (branch `task/ph-t9`). `internal/ops/capacity.go` (`RunCapacity` over a throwaway data dir + synthetic non-secret fixtures: event append/chain-verify, queue enqueue/claim/complete, artifact write/read, retention dry-run; p50/p95/p99 + ops/sec; `CapacityOptions.OverrideLimits` lets tests/operators tighten a p99 ceiling; honest skips — a failed workload records Errors>0 + a `skipped:<name>` note, never a fake zero; Commit from buildinfo, Arch from GOARCH, RSS from `runtime.MemStats.Sys` labelled as a Go-heap proxy not a cgroup limit; `--enforce` fails on a budget breach). CLI `cmd/pwnixops/capacity.go` (wired into main.go dispatch+usage), `scripts/ops-capacity-bench.sh` (gotool temp-binary, data dir `:ro` — benchmark writes only its own scratch dir), `docs/guides/capacity.md`. Tests `TestCapacityReportDeterministicSchema`/`TestCapacityBudgetFailureIsReported`. No migration.**

**Files:**
- Create: `internal/ops/capacity.go`, `capacity_test.go`; `cmd/pwnixops/capacity.go`; `ops/budgets/production.json` (shared with Task 8); `scripts/ops-capacity-bench.sh`; `docs/guides/production-readiness.md` section.
- Modify: `cmd/pwnixops/main.go`.

**Interfaces:**
```go
type CapacityOptions struct {
    Profile string // quick|full
    DataDir string
    Concurrency int
    Iterations int
    Enforce bool
}
type CapacityReport struct {
    Profile, Commit, Arch string
    Limits map[string]string
    Metrics map[string]Percentiles // p50/p95/p99, ops/sec, errors
    DBBytes, WALBytes, RSSBytes int64
    Budgets []BudgetResult
}
func RunCapacity(ctx context.Context, opts CapacityOptions) (CapacityReport, error)
```
Workloads: event append/chain verify, queue enqueue/claim/complete, API read/write latency, artifact/blob write/read, backup create/verify, retention plan, ATEC capture/decrypt. Use temp data dir + synthetic non-secret fixtures; never real engagement data. `quick` bounded (seconds), `full` operator-run. `--enforce` applies budgets; default report-only. Record container CPU/memory limits, image digests, host arch, commit; no invented numbers.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestCapacityReportDeterministicSchema(t *testing.T) {
    rep, err := RunCapacity(context.Background(), CapacityOptions{Profile: "quick", DataDir: t.TempDir(), Iterations: 5})
    if err != nil { t.Fatal(err) }
    if rep.Profile != "quick" || len(rep.Metrics) == 0 || rep.Commit == "" { t.Fatalf("report=%+v", rep) }
}

func TestCapacityBudgetFailureIsReported(t *testing.T) { /* enforce with impossible budget -> !OK + reason */ }
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestCapacity' -count=1
```

- [x] **Step 3: Implement benchmarks/CLI/script and reference budgets**

Keep runtime bounded and cleanup temp dirs. Write JSON to stdout/file; include actual elapsed and sample count. If a workload cannot run (e.g. dind unavailable), mark `skipped` with reason, not zero.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestCapacity' -count=1
./scripts/ops-capacity-bench.sh --profile quick --json
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops capacity --profile quick --enforce --json'
```

- [x] **Step 5: Commit**

```bash
git add internal/ops cmd/pwnixops ops/budgets scripts/ops-capacity-bench.sh docs/guides/production-readiness.md
git commit -m "feat(ops): add capacity benchmarks and resource budgets"
```

---

### Task 10: Failure injection, crash/restart and dind-outage drills

**Status: DONE — merged `main` (branch `task/ph-t10`). `internal/ops/chaos.go` (`ChaosReport` + `Finalize`/`computeOK`: a destructive drill — Killed/Restarted — is OK only with RecoveryVerified && ReadinessOK && ChainOK; a skipped drill is never OK — pure Go so the invariant is unit-tested without a runtime). `scripts/ops-chaos.sh <drain|kill-worker|restart-dind|disk-full|sqlite-lock|backup-under-write|all> [--confirm] [--json]` (disposable COMPOSE_PROJECT_NAME, refuses pwnix/prod names; trap cleanup only `down -v` the disposable project, never `docker system prune`; bounded timeouts; --confirm required for destructive drills; drills needing host privileges emit a truthful `skipped` JSON, never green-as-pass). `docs/guides/chaos-drills.md`. Test `TestChaosReportRequiresRecoveryEvidence` (+positive+skipped). No CLI (script is the interface). No migration.**

**Files:**
- Create: `internal/ops/chaos.go`, `chaos_test.go`; `scripts/ops-chaos.sh`; `docs/guides/production-readiness.md` drill section.
- Modify: `cmd/pwnixops/main.go` only if a `chaos` subcommand is useful (script may be enough).

**Interfaces:**
- `ops-chaos.sh <drain|kill-worker|restart-dind|disk-full|sqlite-lock|backup-under-write|all> --confirm --json`.
- Uses a disposable `COMPOSE_PROJECT_NAME`; never real engagement; bounded timeouts; trap cleanup; verifies readiness/queue/chain after recovery; records command/exit/limitations.
- `kill-worker`: start a long fake/authorized job, `docker compose kill -s SIGKILL rtw`, restart, verify lease reclaim and single completion (no duplicate side effect).
- `restart-dind`: restart dind, wait healthy, restart rtw, verify reconcile/readiness and cleanup.
- `disk-full`: bounded temp data dir or loopback file, verify fail-closed/no corruption, cleanup.
- `sqlite-lock`: concurrent writer/lock, verify busy_timeout/fail-closed behavior.
- `backup-under-write`: run U6 backup drill while writer active (Task 5).

**Steps:**
- [x] **Step 1: Failing test (helper invariants)**

```go
func TestChaosReportRequiresRecoveryEvidence(t *testing.T) {
    rep := ChaosReport{Drill: "kill-worker", Killed: true}
    if rep.OK { t.Fatal("killed without recovery evidence must not pass") }
}
```

- [x] **Step 2: Run failing test**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestChaos' -count=1
```

- [x] **Step 3: Implement script/drills and docs**

Use Docker/service health/API/DB checks. Do not call `docker system prune`; cleanup only the disposable project. If a drill cannot run on the host (privileges), record skipped with reason and do not mark the acceptance gate green.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestChaos' -count=1
./scripts/ops-chaos.sh --help
COMPOSE_PROJECT_NAME=rt-ops-chaos-test ./scripts/ops-chaos.sh kill-worker --confirm --json
COMPOSE_PROJECT_NAME=rt-ops-chaos-test ./scripts/ops-chaos.sh restart-dind --confirm --json
```

- [x] **Step 5: Commit**

```bash
git add internal/ops scripts/ops-chaos.sh docs/guides/production-readiness.md
git commit -m "feat(ops): add crash and failure injection drills"
```

---

### Task 11: Dependency/vulnerability/SBOM policy and release checklist

**Status: DONE — merged `main` (branch `task/ph-t11`). `internal/ops/sbom.go` (`BuildSBOM`: Go modules from go.mod line-parser, npm PRODUCTION deps from web/package.json dependencies only, images split into Ref/Digest/Tag; every slice sorted; `SHA256` over canonical JSON with the hash field cleared — deterministic; versions/digests only, no secrets). `internal/ops/release.go` (`CheckRelease`: version/commit present, SBOM present+hash-verified, scan status; a critical/high scan finding BLOCKS unless a valid non-expired owner+reason allowlist waiver covers it; a zero-expiry/expired/malformed waiver fails; gates this process cannot evaluate — tests/race/security/image-pins/migration/backup/readiness-SLO — are `Skipped` with a reason, never faked OK; `OK` = AND of non-skipped checks. Type `ReleaseCheck` renamed to avoid colliding with preflight's `Check`). Image pins read from `internal/hardening.DefaultPinManifest` (embedded Go var, not JSON). CLI `cmd/pwnixops/release.go` (`release-check` + `sbom`, wired into main.go). `ops/release-policy.json`, `scripts/ops-release-check.sh`, `scripts/ops-sbom.sh`, `docs/guides/release-checklist.md`. Tests `TestSBOMPinsAllImages`/`TestSBOMDeterministicHash`/`TestReleaseFailsOnExpiredAllowlist`/`TestReleasePassesWithValidWaiver`/`TestReleaseFailsOnMissingVersion`. No new dep (x/mod stayed indirect). No migration.**

**Files:**
- Create: `internal/ops/release.go`, `sbom.go`, tests; `cmd/pwnixops/release.go`; `ops/release-policy.json`; `scripts/ops-release-check.sh`, `scripts/ops-sbom.sh`; `docs/guides/release-checklist.md`; `internal/ops/scripts_contract_test.go` additions.
- Modify: `cmd/pwnixops/main.go`, Dockerfiles for buildinfo ldflags if not done in Task 2.

**Interfaces:**
```go
type ReleaseCheckOptions struct { Version, Commit, DataDir, ScanReport, SBOMPath string; AllowMissingScan bool }
type ReleaseReport struct { OK bool; Version, Commit, SBOMSHA256 string; Checks []Check; Allowlist []AllowlistEntry }
func BuildSBOM(ctx context.Context, root string, images []string) (SBOM, error)
func CheckRelease(ctx context.Context, opts ReleaseCheckOptions) (ReleaseReport, error)
```
- SBOM JSON: Go modules/binaries, npm production deps, container images from U6 pin manifest with tags/digests, commit/version, generated_at, SHA256; deterministic ordering; no operator secrets or target evidence.
- Release gate: tests/race/security/scan status, image pin verification, SBOM hash, migration status, backup/restore drill, readiness/SLO, version/commit, known limitations, rollback command. Critical/high vulnerability blocks unless a time-bounded owner-approved allowlist entry (`id`, `reason`, `owner`, `expires_at`) exists; expired allowlist fails.
- Reuse U6 scan script/image; if absent/unavailable, `AllowMissingScan` only with explicit owner reason and report limitation; never fake clean.
- `scripts/ops-release-check.sh` runs Docker gates and writes JSON; `ops-sbom.sh` writes SBOM + checksum.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestReleaseFailsOnExpiredAllowlist(t *testing.T) {
    rep, err := CheckRelease(context.Background(), ReleaseCheckOptions{Allowlist: []AllowlistEntry{{ID: "CVE-X", ExpiresAt: time.Now().Add(-time.Hour)}}})
    if err == nil && rep.OK { t.Fatal("expired allowlist must fail") }
}

func TestSBOMPinsAllImages(t *testing.T) {
    sbom, err := BuildSBOM(context.Background(), repoRoot(t), []string{"alpine@sha256:..."})
    if err != nil || len(sbom.Images) != 1 { t.Fatalf("sbom=%+v err=%v", sbom, err) }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestRelease|TestSBOM' -count=1
```

- [x] **Step 3: Implement SBOM/release gate/checklist**

Read the U6 pin manifest instead of a new list. Do not embed secrets; SBOM includes versions/digests only. Release report records skipped scan reason and owner acceptance.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestRelease|TestSBOM' -count=1
./scripts/ops-sbom.sh --json
./scripts/ops-release-check.sh --help
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops release-check --version dev --commit "$(git rev-parse --short HEAD)" --json'
```

- [x] **Step 5: Commit**

```bash
git add internal/ops cmd/pwnixops ops/release-policy.json scripts/ops-release-check.sh scripts/ops-sbom.sh docs/guides/release-checklist.md docker
git commit -m "feat(ops): add sbom and release readiness policy"
```

---

### Task 12: Incident response/security disclosure, single-operator boundary and offline/air-gapped operation

**Status: DONE — merged `main` (branch `task/ph-t12`). `internal/ops/offline.go` (`BundleManifest.Validate` fails closed on any secret file by base name — master.key/auth.token/id_rsa/id_ed25519/.netrc/credentials, `.env*` prefix, `.key/.pem/.passphrase/.secret/.p12/.pfx` suffixes — and on empty version/commit/checksum or non-digest-pinned image; `ErrSecretInBundle`/`ErrInvalidManifest`). `compose.offline.yaml` (pins rtd→`rt-research-rtd:${PWNIX_VERSION}`/rtw→`rt-research-rtw:${PWNIX_VERSION}`, `pull_policy: never`, container_name pwnix-rtd/rtw; base loopback/healthcheck/security inherited). `scripts/offline-bundle.sh` (verify pins, `docker save`, write bundle-manifest.json, exclude secrets) + `scripts/offline-install.sh` (verify checksums/manifest via python3, `docker load`, load tool images into dind, `up --no-build --wait`, verify pins+readyz, `--confirm` required). Docs `security-disclosure.md` (private channel + safe harbor, not a fake bounty), `deployment-boundaries.md` (single operator, no RBAC/MFA/tenancy; PWNIX_SINGLE_OPERATOR_ACK), `offline-airgap.md` (degraded CVE/LLM/OAST truthfully). `ops/tabletop/incident-tabletop-template.md`. Tests `TestOfflineManifestRejectsSecretFiles` + `TestOfflineComposePinsImages` (t.Skip when docker absent). No migration.**

**Files:**
- Create: `docs/guides/security-disclosure.md`, `docs/guides/deployment-boundaries.md`, `docs/guides/offline-airgap.md`, `compose.offline.yaml`; `scripts/offline-bundle.sh`, `scripts/offline-install.sh`; `internal/ops/offline.go`, tests; `internal/ops/scripts_contract_test.go` additions.
- Modify: U6 `docs/guides/incident-safety-sop.md`/`operator-runbook.md` with links (not duplicate); `cmd/pwnixops` if offline manifest validation needed.
- Tabletop: add a documented scenario template under `ops/tabletop/`; no live target.

**Interfaces:**
- `offline-bundle.sh --out PATH [--version V]`: verify U6 pins, build/save production + dind + all pinned tool images, copy compose/docs/SBOM/checksums, write `bundle-manifest.json` (images/digests/tags, version/commit, files/SHA256); exclude master key/passphrase/secrets.
- `offline-install.sh --bundle PATH --confirm`: verify checksums/manifest, `docker load` host images, load tool images into dind, start `docker compose -f compose.yaml -f compose.offline.yaml up -d --no-build --wait dind rtd rtw`, verify pins/readiness/integrity.
- `compose.offline.yaml` overrides rtd/rtw images (`rt-research-rtd:${PWNIX_VERSION}`, `rt-research-rtw:${PWNIX_VERSION}`) and keeps loopback/security settings; validate with `docker compose config`.
- Deployment boundary: single operator, no RBAC/MFA/tenant isolation; `PWNIX_DEPLOYMENT_MODE=production` + `PWNIX_SINGLE_OPERATOR_ACK=1`; unsupported multi-operator is explicit.
- Disclosure: private channel, scope, safe harbor, response targets; not a fake bounty program.
- Offline limits: no CVE feed, package downloads, external LLM, OAST/Internet egress; UI/readiness shows degraded/disabled truthfully; document which checks skip.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestOfflineManifestRejectsSecretFiles(t *testing.T) {
    m := BundleManifest{Files: []BundleFile{{Path: "master.key", SHA256: "x"}}}
    if err := m.Validate(); err == nil { t.Fatal("master.key must be rejected") }
}

func TestOfflineComposePinsImages(t *testing.T) {
    out := runComposeConfig(t, "compose.yaml", "compose.offline.yaml")
    for _, svc := range []string{"rtd", "rtw"} {
        if !strings.Contains(out, svc+":") || !strings.Contains(out, "pwnix-"+svc) {
            t.Fatalf("offline override missing %s image", svc)
        }
    }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestOffline|TestBoundary' -count=1
```

- [x] **Step 3: Implement bundle/install/offline override and docs**

Bundle must be reproducible enough to verify; no network on install. If prebuilt images are unavailable, fail with a clear message rather than rebuilding online. Document key escrow separately from the bundle. Add script contract tests for strict mode, no operator secrets in argv/logs, `--confirm`.

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops -run 'TestOffline|TestBoundary' -count=1
docker compose -f compose.yaml -f compose.offline.yaml config >/dev/null
./scripts/offline-bundle.sh --help
./scripts/offline-install.sh --help
# Disposable bundle smoke (may be large; record skip if disk insufficient):
COMPOSE_PROJECT_NAME=rt-ops-offline-test PWNIX_VERSION=test ./scripts/offline-bundle.sh --out .superpowers/offline-bundle-test
```

- [x] **Step 5: Commit**

```bash
git add docs/guides/security-disclosure.md docs/guides/deployment-boundaries.md docs/guides/offline-airgap.md compose.offline.yaml scripts/offline-bundle.sh scripts/offline-install.sh internal/ops ops/tabletop
git commit -m "feat(ops): add incident disclosure boundaries and offline operation"
```

---

### Task 13: Data integrity, audit chain, retention/evidence purge verification

**Status: DONE — merged `main` (branch `task/ph-t13`). `internal/ops/integrity.go` (`VerifyIntegrity` read-only, reuses the Task-5 drill verify helpers in-package: PRAGMA integrity_check + foreign_key_check, schema version vs `store.ExpectedSchemaVersion()`, required tables, `VerifyEventChain`, content-addressed artifact hashes, sampled U7 blob hashes, sampled ATEC evidence decrypt; never mutates; sanitized errors, truncation reported; nil sealer → blob/evidence portions reported skipped). `internal/ops/retention_verify.go` (`VerifyRetention` wraps the U6 retention planner dry-run; OK iff planner Errors==0; `skipped_referenced` = preserved candidates). CLI `cmd/pwnixops/integrity.go` (`verify-integrity`/`verify-retention`, wired into main.go) + `scripts/ops-integrity.sh` (data dir `:ro`). Scheduled job: `internal/engine/integrity_job.go` (`JobKindIntegrity="integrity_check"`, coalesced `EnqueueIntegrity`, `executeIntegrityJob` runs VerifyIntegrity + writes a sanitized `integrity_check_completed` event + errors on failure — never deletes, dispatched from jobs.go), `RunIntegrityScheduler`; config `PWNIX_INTEGRITY_TICK_SECONDS` (default 86400, 0 disables) → `IntegrityTickInterval`; pwnixw sets `eng.IntegrityDataDir`/`IntegritySealer` and starts the scheduler. `docs/guides/data-integrity.md`. Evidence PURGE reuses the pre-built `evidence.Service.Purge` (retention/legal-hold enforced, custody→purged, hash/audit kept) — documented, not re-implemented. Tests `TestIntegrityVerifiesHealthyFixture`/`TestIntegrityDetectsTamperedArtifactAndChain` (tamper artifact file + event payload). No migration (no new table).**

**Files:**
- Create: `internal/ops/integrity.go`, `retention_verify.go`, tests; `cmd/pwnixops/integrity.go`; `internal/engine/integrity_job.go`, tests; `scripts/ops-integrity.sh`; extend `docs/guides/production-readiness.md`.
- Modify: `internal/config/config.go` (`PWNIX_INTEGRITY_TICK_SECONDS`, default 86400; 0 disables), `cmd/pwnixw/main.go` scheduler wiring, `cmd/pwnixops/main.go`, `internal/ops/scripts_contract_test.go`.

**Interfaces:**
```go
type IntegrityReport struct {
    OK bool
    SchemaVersion int64
    Tables, Artifacts, Blobs, Evidence int
    ChainOK, ForeignKeysOK, ArtifactHashesOK, BlobHashesOK, EvidenceDecryptOK, DatasetManifestsOK bool
    Errors []string // sanitized
}
func VerifyIntegrity(ctx context.Context, opts IntegrityOptions) (IntegrityReport, error)
func VerifyRetention(ctx context.Context, opts RetentionVerifyOptions) (RetentionReport, error)
func PurgeEvidence(ctx context.Context, opts PurgeOptions) (PurgeReport, error)
```
- Integrity: `PRAGMA integrity_check`, `foreign_key_check`, schema version, required tables, event chain, sampled or full artifact/blob hashes (bounded/cap; report truncation), ATEC decrypt + plaintext hash, dataset/backup manifest hashes, retention references.
- Scheduled job kind `integrity_check` (no new table): coalesced, writes events/metrics, alerts on failure; never deletes data. `PWNIX_INTEGRITY_TICK_SECONDS=0` disables.
- `verify-retention`: U6 retention dry-run + assert every cited evidence/artifact/audit/channel/dataset is preserved; report unsafe deletion candidates.
- `purge-evidence`: only target evidence, after retention/legal hold release, approval/audit; deletes artifact, marks custody `purged`, keeps hash/audit; operator secrets never touched.
- Script `ops-integrity.sh` runs CLI, writes JSON evidence, exit nonzero on failure.

**Steps:**
- [x] **Step 1: Failing tests**

```go
func TestIntegrityDetectsTamperedArtifactAndChain(t *testing.T) {
    fx := newIntegrityFixture(t)
    fx.TamperArtifact(t)
    rep, err := VerifyIntegrity(context.Background(), fx.Options())
    if err == nil && rep.OK { t.Fatal("tampered artifact must fail") }
    fx.TamperEventPayload(t)
    rep, err = VerifyIntegrity(context.Background(), fx.Options())
    if err == nil && rep.ChainOK { t.Fatal("tampered chain must fail") }
}

func TestPurgeEvidenceRespectsRetentionAndAudits(t *testing.T) {
    fx := newEvidenceFixtureWithRetention(t, time.Now().Add(time.Hour))
    if _, err := fx.Service.Purge(context.Background(), "eng-1", time.Now()); err == nil { t.Fatal("retention must block purge") }
}
```

- [x] **Step 2: Run failing tests**

```bash
docker compose run --rm gotool go test ./internal/ops ./internal/engine -run 'TestIntegrity|TestRetention|TestPurgeEvidence|TestIntegrityJob' -count=1
```

- [x] **Step 3: Implement verification/scheduled job/purge**

Sanitize errors (IDs only, no paths/content). Bound hash walks; report truncation and sample size. Ensure the job does not run concurrently with itself and does not block worker shutdown (Task 3).

- [x] **Step 4: Verify**

```bash
docker compose run --rm gotool go test ./internal/ops ./internal/engine ./cmd/pwnixops -count=1
./scripts/ops-integrity.sh --json
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops verify-retention --json'
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops verify-integrity --json'
```

- [x] **Step 5: Commit**

```bash
git add internal/ops cmd/pwnixops internal/engine internal/config cmd/pwnixw scripts/ops-integrity.sh docs/guides/production-readiness.md
git commit -m "feat(ops): add integrity audit and retention verification"
```

---

### Task 14: Production runbooks, final acceptance evidence and roadmap status

**Status: DONE — merged `main` (branch `task/ph-t14`). `scripts/run-production-readiness.sh [--quick|--full] [--json]` orchestrates the Docker gates (Go build/vet/gofmt+full suite, config-check, alerts, capacity, release-check, offline compose validation), writes per-check JSON/logs under `.superpowers/validation/production-readiness/<date>/`, marks live-stack/web/race checks skip-with-reason, exits 3 on any non-skipped failure. `docs/guides/production-readiness.md` = consolidated ops hub linking every PH guide (observability/capacity/chaos-drills/release-checklist/offline-airgap/deployment-boundaries/data-integrity/evidence-custody/disaster-recovery) + U6 docs; operator-runbook/security-model/incident-safety-sop gained a one-line cross-link (no duplication). `docs/superpowers/reports/2026-12-24-production-hardening.md` = acceptance report from ACTUAL outputs: Go build/vet/gofmt/full-suite PASS (TESTRC=0, 0 FAIL at `287291b`); web npm, live readiness/drain/upgrade/backup/DR/chaos, and `-race` recorded as truthful SKIP with reasons (no live stack / no web toolchain / CGO-disabled image); ATEC class-boundary evidence (operator sentinel absent everywhere, target evidence encrypted at rest + decrypt-verified, custody append-only, retention reference-safe); known limitations + rollback command + sign-off. No invented green results. No migration.**


**Files:**
- Create: `docs/guides/production-readiness.md` (consolidated operations, links to U6 docs), `scripts/run-production-readiness.sh`; `docs/superpowers/reports/${REPORT_DATE}-production-hardening.md`.
- Modify: `docs/guides/operator-runbook.md`, `docs/guides/security-model.md`, `docs/guides/incident-safety-sop.md` with cross-links only; master roadmap status after gates; local ledger untracked.
- Self-review notes in the report.

**Interfaces:**
- `scripts/run-production-readiness.sh [--quick|--full] [--json]`: runs config/bootstrap/readiness, unit/integration tests, drain, upgrade/rollback, backup/DR, ATEC boundary, observability/SLO, capacity quick, chaos (quick), release/SBOM, integrity/retention, offline compose validation; writes per-check JSON/logs under `.superpowers/validation/production-readiness/<date>/`; exits nonzero on failure; prints skipped checks/reasons.
- Report sections: environment/commit; U6/V3/V4/V5 contract baseline; exact commands; pass/fail/skip per gate; ATEC class-boundary evidence (operator absent/target present in required locations/encrypted at rest); capacity numbers with reference limits; RPO/RTO; screenshots (readiness, evidence viewer, report ZIP, metrics) in `docs/superpowers/reports/assets/` only for synthetic fixtures; limitations; rollback command; sign-off.

**Steps:**
- [x] **Step 1: Re-run every gate in Docker**

```bash
docker compose run --rm gotool go test -count=1 ./...
docker compose run --rm web npm test
docker compose run --rm web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts 2>/dev/null || true
rm -f web/tsconfig.tsbuildinfo
./scripts/run-production-readiness.sh --full --json
```

Also run race where feasible and record actual outcome; run U6 soak/security suites; run gated live/lab checks only when environment supports, otherwise record exact skip reason.

- [x] **Step 2: Write the acceptance report from actual outputs**

```bash
REPORT_DATE=$(date -u +%F)
# write docs/superpowers/reports/${REPORT_DATE}-production-hardening.md
```

Do not invent green results. If a gate fails, fix (commit `fix(ops): ...`) and re-run. Record any absent V3/V4/V5 hooks as `not present at execution`, not as pass.

- [x] **Step 3: Self-review**

- U6 pin/backup/retention/metrics schemas reused; no duplicates.
- ATEC classes correct; operator sentinel absent everywhere; target evidence present in required locations; ciphertext at rest; audit/retention.
- No secret/argv/log/report leaks; no `.superpowers` staged.
- Docker-only evidence; every skip has a reason; report has limitations and rollback.
- Migration check: no applied migration edited; any new migration renumbered and justified.
- Roadmap/ledger updated only after gates pass.

- [x] **Step 4: Commit**

```bash
git add docs/guides/production-readiness.md docs/guides/operator-runbook.md docs/guides/security-model.md docs/guides/incident-safety-sop.md docs/superpowers/reports scripts/run-production-readiness.sh docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md
git commit -m "docs(ops): add production readiness runbooks and acceptance evidence"
```

---

## Parallelizable Workstreams

- Config/bootstrap/readiness (Task 2) and backup/DR (Task 5) can proceed in parallel after Task 1.
- ATEC (Task 6) is a dependency for rekey (Task 7), report/dataset checks (Task 14) and OWASP Phase 2; land it before acceptance.
- Observability (Task 8), capacity (Task 9), chaos (Task 10), release/SBOM (Task 11), offline/disclosure (Task 12), integrity (Task 13) can parallelize after Tasks 2/3/5, but Task 14 depends on all.

## Risks / Dependencies

- U6/U4/U7/V3 contract drift → Task 1 gate; adapt before coding; no guessed APIs.
- Evidence exemption bypass → explicit classes, scope/approval, registry limited to retained evidence, per-class tests/scans, audit.
- Rekey/DR data loss → backup first, temp/atomic writes, verify, rollback; never delete old ciphertext before new decrypt proof.
- Alert/SLO/capacity fake confidence → reference thresholds labelled, insufficient data not green, actual sample counts/limits recorded.
- Offline bundle size/security → checksums, separate key escrow, no operator secrets or target evidence, explicit skips.
- Multi-operator demand → documented non-goal; separate design, no fake RBAC/MFA.
- Post-hardening M8–M11 changes → their acceptance re-runs affected checks; M11 must adapt to `internal/evidence`, not duplicate.

## Self-Review Notes

- Task count: 14 (within 10–14), each with files/interfaces/tests/Docker verification/commit.
- U6 reuse explicit for pinning, backup, retention, metrics, soak/security, runbooks; no duplicate schemas/formats.
- ATEC is defined across production hardening and OWASP Phase 2, with per-class assertions and no blanket anti-capture wording.
- All Go/web/script/integration verification is Docker-only; gated live/scan checks must state reasons.
- No migration is assumed; Task 1 reconciles and any new migration is a coordinated placeholder, not an applied edit.
- Report filename is computed with `date -u +%F`; no hardcoded execution date or fake evidence.

---

## Appendix — Optional Priority 3 (Landlock) proposal (DEFERRED; operator threat-model decision required)

> **Status: PROPOSAL ONLY — not part of the 14-task baseline and not approved for implementation.** Add as a future task only if the operator confirms container escape (from the sandbox/tool container to host/dind) is in the threat model. ARTEX is AGPL-3.0: no ARTEX code/dependencies; implement independently.

### Scope if approved

- Linux-only kernel confinement for sandboxed tool/runner processes using Landlock LSM (filesystem access rights; network confinement only if the running kernel supports Landlock network rules, otherwise explicitly out of scope).
- Apply inside the hardened sandbox/tool container (and/or `pwnix-argv-runner` child before `execve`) to:
  - restrict writes to `/work/out` and an ephemeral per-run temp dir (if needed);
  - restrict reads to allowlisted system runtime paths (`/usr`, `/lib`, `/etc` minimal needed files, `/bin`), `/work/input`, `/work/.rt` credential files (read-only), and `/work/plan.json` (read-only);
  - deny access to host/dind mounts, `/proc` sensitive paths where feasible, other containers, and any path not explicitly allowlisted.
- No-op fallback when Landlock is unavailable (e.g., non-Linux dev hosts or kernels without Landlock): must be explicit and configurable:
  - `PWNIX_LANDLOCK_MODE=off|best_effort|require` (default `off` until approved);
  - `best_effort` logs a structured non-secret event with ABI/kernel detection result and applies when available;
  - `require` fails closed before starting any tool container/process when Landlock cannot be applied (no silent fallback).
- Detection: probe Landlock ABI version via syscall; never crash on older kernels; report exact ABI/decision in events/logs without secrets. Pin/respect the container's seccomp profile if Landlock syscalls require allowance; do not weaken existing container hardening (non-root, read-only rootfs, cap-drop, no-new-privileges, resource caps).
- Tests: unit tests with fake ABI/syscall seams for supported/unsupported/require-mode fail-closed; Linux Docker integration test that verifies read/write denial boundaries when kernel supports Landlock and truthfully skips with exact reason when unsupported; regression test that `require` mode refuses to execute when unsupported; no host fallback; no migration required.
- Threat-model questions for operator:
  1. Is container escape from the sandbox/tool container to host/dind in scope?
  2. Should the default be `off`, `best_effort`, or `require`?
  3. Which filesystem paths must remain readable/writable for tools (e.g., `/tmp`, credential files, lab fixtures)?
  4. Does network confinement need to be in scope too (kernel-dependent), or filesystem only?
