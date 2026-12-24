# Pwnix V2 U6 — Hardening & Certification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Certify Pwnix V2 for production operation by pinning every container image by digest with verified reproducible Go builds, adding encrypted backup/restore/drill with fail-closed restore schema validation and safe retention across every prior phase artifact, delivering a bounded soak/chaos/security suite, exposing an authenticated read-only operational metrics dashboard, writing the operator runbooks, safety SOP, threat model, secrets-rotation and incident-response documentation, and producing truthful V2 §12 DoD certification evidence using an execution-date report filename.

**Architecture:** Extend the existing M1–M7 and V2 U1–U5/U7/U8 control plane with focused hardening packages: `internal/hardening` (image-pin scanner + pin manifest), `internal/backup` + `internal/store/backup.go` + `cmd/pwnixbackup` (chunk-encrypted backup archive, restore schema/event/key validation, restore drill, retention CLI), `internal/retention` (safe cleanup service + job/API covering every artifact-referencing table present after roadmap order), `internal/metrics` + store metrics queries (operational/system health snapshot across all phases), new `rtbackup` binary baked into `rtd`/`rtw` images, new compose profile `scan` for opt-in vulnerability scanning, soak/chaos/security tests in existing packages using real SQLite/queue/ratelimit and fake external services, and operator/security docs under `docs/guides/` plus root `README.md`. No new database migration is added by U6: retention settings/last-run use the existing generic `settings` table, and metrics are read-only queries over existing tables/filesystems.

**Tech Stack:** Go 1.26 stdlib (`crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/pbkdf2` if available else local PBKDF2-HMAC-SHA256, `archive/tar`, `compress/gzip`, `database/sql` + `modernc.org/sqlite`), existing Docker/dind/rtguard/rtnet/cloudbroker/labservice/vault/verify/report/poc/research/notify, chi API, Next.js static export UI, EN/VI messages, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md` §8 (safety/governance), §9 (labs/eval), §10 U6, §11 risks, §12 DoD; `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` §7 U6 + §8 production hardening.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** every Go/web/test/build command runs via `docker compose run --rm gotool ...`, `docker compose run --rm web ...`, or `docker compose build ...` from `compose.yaml`; never host `go`, `node`, `npm`, `npx`, or `bash -n` (shell syntax checks run inside the `gotool` container with a pinned `bash` package). Docker CLI/compose is the only host orchestration tool; repo shell scripts invoked as `./scripts/...` are Docker wrappers. If compose network creation is unavailable, the permitted fallback is a locked `docker run --rm --network none -v <worktree>:/src -v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build -w /src -e CGO_ENABLED=0 rt-research-gotool:latest sh -c '...'` — reuse the persistent build-cache volume `rt-research-go-build` at `/root/.cache/go-build` and never override `GOCACHE=/tmp/go-build`.
- **Commits:** commit completed work task-by-task on `main`, never push. Commit messages follow `feat(v2-u6): ...` (fix rounds may use `fix(v2-u6): ...`). Never stage `.commandcode/` (including `.commandcode/taste/taste.md`), `.superpowers/`, generated web output, or secrets. Update the local SDD ledger under `.superpowers/sdd/v2-u6-hardening-certification/progress.md` only, never commit it.
- **Migration numbering (global rule):** applied migrations at the current baseline are `00001`–`00012_v2_sessions.sql` (always verify with `ls internal/store/migrations` at execution); never modify applied migrations. All unexecuted plans use `000NN_<name>.sql` placeholders (no hardcoded future numbers). Roadmap execution order for numbering is M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6; at execution time run `ls internal/store/migrations`, allocate the next free sequential numbers after ALL applied migrations, renumber all unexecuted phase migrations together if needed, and record the final mapping in the SDD ledger and master roadmap progress notes. U6 adds no migration (retention uses generic `settings` `GetSetting`/`PutSetting`, metrics are read-only queries). If a task proves a migration unavoidable, create only `000NN_<name>.sql` using that same placeholder rule and renumber note.
- **Truthful verification:** never invent or guess image digests, package versions, test results, vulnerability findings, backup/restore outcomes, or "green" claims. Resolve digests from the registry with Docker, verify every Dockerfile build succeeds, run every command you report, and record skipped/gated checks explicitly as skipped with reason.
- **Secrets:** provider/intel/vault keys, auth tokens, passphrases, target secrets, U7 dataset plaintext, and U8 Telegram bot tokens never appear in logs, events, artifacts, reports, metrics responses, dataset exports, notification deliveries, tests fixtures (use sentinel strings), errors, or commit messages. U7 blobs are encrypted at rest via `secrets.Sealer`; U8 `notification_channels.bot_token_encrypted` is AES-256-GCM sealed with `master.key`; backup archives are encrypted AES-256-GCM with an operator passphrase and fail closed on missing/weak passphrases; never store the passphrase in args, env dumps, or the archive. No secret redaction may be bypassed for "convenience".
- **Safe cleanup:** retention and backup/restore must preserve shared content-addressed artifacts referenced by ANY artifact-referencing table across M1–M7, V2 U1–U5, U7 (including encrypted dataset blobs under `DataDir/datasets/objects/*`), and U8 (chains/tokens); never follow symlinks outside managed dirs; never prune audit `events` or `rtnet_audit_cursors`; every retention apply appends a normal chained audit event and leaves `VerifyEventChain` passing; fail closed on archive traversal/hash mismatch/partial restore/schema mismatch.
- **Restore safety:** validate archive integrity, paths, hashes, sizes, restored SQLite `goose_db_version`/schema version compatibility with the executing binary, event hash chain, and key-material decryption (provider keys, U7 blobs, U8 tokens) BEFORE calling `store.Open` or any migration; fail closed on older/newer schema mismatch and never silently migrate a restored DB.
- **UI:** all new text has EN/VI parity; follow existing design system/components and read-only/token-gated patterns; static export constraints apply (no dynamic `[id]` routes, no query-param-dependent rendering; data fetched client-side from token-gated APIs). Browser verification follows existing UI-redesign convention using the Playwright/browser tool against a built stack with screenshots stored only under `.superpowers/validation/` or `/tmp` (never committed). After any `web npm run build` restore `web/tsconfig.json` and `web/next-env.d.ts` via `git checkout --`, remove `web/tsconfig.tsbuildinfo`, and never commit generated `web/out`/`web/.next`.
- **Existing behavior:** keep M1–M7 and V2 U1–U5/U7/U8 tests green; additive API fields only unless a task explicitly adds a new route/settings endpoint; no placeholders; bounded responses/inputs/timeouts; never break existing tests.
- **Environment drift:** U6 executes LAST in roadmap order (M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6). Tests/scripts enumerate and handle every file, Dockerfile, embedded sandbox constant, image ref, artifact-referencing table, encrypted blob store, route, and V2 reference table present at execution; documentation and certification record what was actually present and verified.
- **M9 hand-off (M9 executes after U6):** M9 adds artifact kinds (coverage report, ATT&CK Navigator layer, canary payload + manifest, staged archive, telemetry batch), API routes (`/api/v1/attack-coverage/*`, `/api/v1/collection/*`, `/api/v1/exfil/*`), the additive `impact_confirmation` approval kind, and the additive `assigned_targets_json` engagement-policy field (no new table). U6's retention reference registry/schema-audit, backup/restore/drill, security route and secret scans, operational metrics required-table checks, and certification checklist must treat these as required coverage when they exist; because M9 runs after U6, U6 leaves those checks fail-closed and M9 Task 15 re-runs them and records pass or exact skip reason in its acceptance report.
- **Task quality:** every task has an explicit failing-test command in Step 1, Docker-only verification commands in Step 3/4, and a `feat(v2-u6): ...` commit message in Step 5. No unresolved design-debate markers or swallowed-error shell constructs anywhere in this plan.

## Assumptions & Scope Boundaries

- Single-operator local model (Bearer token / `rt_auth` cookie) remains unchanged; "read-only auth" for metrics means normal operator authentication with GET-only endpoints, no anonymous metrics.
- Backups contain the live data directory's managed contents: `rt.db` consistent snapshot (includes provider/intel/vault/report/PoC/research/KB/events/U7 metadata/U8 encrypted notification-channel tokens and `bot_token_encrypted`), `master.key`, `auth.token`, `artifacts/` (includes report exports/PoC packages/KB/research artifacts), `reports/` (any generated report files under the managed data dir), `logs/`, U7 encrypted dataset blobs under `datasets/objects/*` (`PWNIX_DATASET_DIR` default `DataDir/datasets`), and any other regular files under the data dir except excluded `backups/`, WAL/SHM, temp/staging dirs. The archive is always encrypted; the operator supplies a passphrase via file or stdin. Losing the passphrase makes the backup unrecoverable (documented).
- Restore/verify/drill validate restored schema version against the current binary's embedded migration version and validate event chain and sealed key decryptability read-only before any `store.Open`/migration; older/newer/mismatched backups fail closed without mutating target dirs.
- Cost estimation is not currently stored by providers/usage (`price_table_json` is unused); metrics report tokens/requests and explicitly document that USD cost is not tracked rather than fabricating a cost figure.
- QEMU/live external lab validation, real cloud/provider network calls, live Windows/KVM checks, and vulnerability-database scans are out of the default certification gate; optional/gated checks are clearly marked and recorded truthfully as `skipped` with reason. V2 §12 DoD is verified deterministically (fake-dind/fixtures) in the default gate plus optional gated live lab runs recorded with actual outcomes.
- Backup/restore CLI requires the stack stopped for restore; scripts enforce this (fail if `rtd`/`rtw` are running) and the CLI refuses unsafe in-place overwrites without `--force` and preserves previous managed files under `.restore-old-<timestamp>/`.

## File Structure

| File | Responsibility |
|---|---|
| `docker/*.Dockerfile` (all present at execution: `gotool`, `intel-tools`, `rtd`, `rtw`, `rtguard`, `rtnet`, M6 `apt-tools`/`web2-tools`/`browser-tools`(optional)/`oast`/`data-pack`, M7 `cloud-tools`/`lab-tools`/`lab-wine-runner`, U2/U3 tool/service/cloud images), `compose.yaml`, `internal/sandbox/*.go` embedded Dockerfile/base-image constants (currently `manager.go`/`inteltools.go`; present at execution: `apttools.go`, `web2tools.go`, `oastimage.go`, `datapack.go`, `toolimages.go`, `cloudtools.go`, `labtools.go`, `phasetools.go`, etc.), `internal/runtime/*.go` embedded constants, `scripts/lab-smoke.sh` | Digest-pinned base/dev/dind/lab/cloud/tool/scan images, embedded sandbox Dockerfiles synced, pinned apk package versions (including `bash`, `gcc`, `musl-dev`), deterministic Go build flags |
| `internal/hardening/{pins.go,pins_test.go}` | Pin manifest (verified digests, embedded-constant registry, documented skip entries) + scanner failing on unpinned/unregistered Dockerfiles, compose images, embedded constants, and tool images lacking verified pin or skip entry |
| `internal/backup/{format.go,manifest.go,archive.go,create.go,verify.go,restore.go,drill.go,*_test.go}`, `internal/store/backup.go` (+test) | Encrypted `.rtbak` archive format, manifest/hash validation, DB snapshot, read-only restore schema/event/key validation, restore staging/swap, drill |
| `cmd/pwnixbackup/main.go` (+test) | `create`, `verify`, `restore`, `drill`, `retention`, `help` CLI with passphrase-file/stdin handling and sanitized `--json` output |
| `internal/domain/retention.go`, `internal/retention/{policy.go,service.go,*_test.go}`, `internal/store/retention.go` | Retention policy defaults/validation, reference registry covering all artifact-referencing tables + U7 dataset blobs, safe artifact/backup/log/KB/report pruning, preview/apply report, chained audit event per apply |
| `internal/api/retention.go` (+test), `internal/engine/retention_job.go` (+test), `internal/config/config.go`, `cmd/pwnixw/main.go` | Retention settings GET/PUT, run enqueue, `retention` queue job, periodic scheduler env |
| `internal/store/metrics.go` (+test), `internal/metrics/{service.go,fs.go,disk_linux.go,disk_other.go,*_test.go}`, `internal/api/metrics.go` (+test) | Operational health snapshot: runs/jobs/workers/approvals/usage/KB/curator/events/storage/security + U4 reports/PoC, U5 research/fuzz/OAST/benchmark, U7 capture/dataset/knowledge, U8 notifications/chains, M6 L3, M7 cloud/lab counters |
| `internal/api/server.go`, `cmd/pwnixd/main.go` | Wire new routes and metrics/retention enqueuer dependencies |
| `web/app/[locale]/system/page.tsx`, `web/app/[locale]/settings/retention/page.tsx`, `web/components/{SystemMetricsClient,RetentionClient}.tsx`, `web/components/Sidebar.tsx`, `web/app/[locale]/settings/layout.tsx`, `web/lib/{api.ts,apiPaths.mjs,apiPaths.d.mts,types.ts,metrics.mjs,metrics.d.mts}`, `web/messages/{en,vi}.json`, `web/tests/*` | System health dashboard + retention settings UI, EN/VI, typed API, node tests, Playwright/browser verification evidence |
| `scripts/{verify-image-pins.sh,repro-build-check.sh,resolve-image-pins.sh,pwnix-backup.sh,soak-suite.sh,security-scan.sh,run-certification.sh}`, `scripts/pwnix-docker.sh`, `internal/backup/scripts_contract_test.go` | Docker-only verification/operations/certification scripts + script contract tests |
| `internal/{store,queue,engine,ratelimit,api,intel,scope,backup,retention,metrics,hardening}/u6_*_test.go` / `soak_*_test.go` | Soak/chaos/security matrix tests |
| `README.md`, `docs/guides/{operator-runbook.md,backup-restore-retention.md,digest-pinning.md,secrets-rotation.md,security-model.md,incident-safety-sop.md,security-test-matrix.md,troubleshooting.md,certification.md}`, `docs/superpowers/reports/<execution-date>-pwnix-v2-u6-certification.md` | Operator/SOP/security docs, checklist, evidence (report filename uses execution UTC date via `date -u +%F`, never a hardcoded plan date) |

---

### Task 1: Digest pinning audit + reproducible build verification

**Status: DONE & reviewer rounds complete + supervisor verified — merged `main` `7c6e816` (branch `task/u6-t1-pins`: `06f6b66`+`56d468a`+`4fc025c`, rebased on `96c9c94`; reviewer `ses_d5c0ce66bffePBz9zE99vO0RWS` rounds 1–2 blockers fixed: generic script/Go image ref discovery no allowlist/flag-aware incl busybox/--health-start-period, DesktopToolsBrowserImageRef embedded manifest sync, apk shell-expansion + honest actual-token limitations, capability test TestU5LabComposeScriptsAndPinnedDockerfileContract exists validated). `internal/hardening` pin manifest/scanner + tests, all Dockerfiles/compose/embedded/scripts digest-pinned (18 external refs verified/23 resolved/37 honest skip entries), deterministic Go build flags, verify/resolve/repro-build scripts (9 cmd binaries reproducible; web Next.js determinism documented limitation), pinned bash/package versions; targeted/packages/full Docker gates pass; supervisor targeted `internal/hardening` PASS (`7.820s`); no migration/ARTEX/context changes.**


**Files:**
- Modify: `docker/gotool.Dockerfile`, `docker/pwnixd.Dockerfile`, `docker/pwnixw.Dockerfile`, `docker/pwnixguard.Dockerfile`, `docker/pwnixnet.Dockerfile`, `docker/intel-tools.Dockerfile`, and EVERY `docker/*.Dockerfile` present at execution (M2b `intel-tools`; M6 `apt-tools`, `web2-tools`, optional `browser-tools`, `oast`, `data-pack`; M7 `cloud-tools`, `lab-tools`, `lab-wine-runner`; U1/U2/U3 runtime/QEMU/tool/service/cloud/scoutsuite/phase3 images present), `compose.yaml`, `scripts/lab-smoke.sh`.
- Modify every embedded Dockerfile/base-image constant across `internal/sandbox/*.go` present at execution: `manager.go` (`guardDockerfile`, `sandboxDockerfile`, base image refs, `rtnet` embedded asset), `inteltools.go` (`intelToolsDockerfile`, `intelToolsBaseImageRef`), and when present `apttools.go`, `web2tools.go`, `oastimage.go`, `datapack.go`, `toolimages.go`, `cloudtools.go`, `labtools.go`, `phasetools.go`, plus any embedded Dockerfile/base constant under `internal/runtime/*.go` (`qemu`, etc.). Add `bash=<verified-version>` (determine exact package version from the pinned base at execution; never guess) to `docker/gotool.Dockerfile` for in-container shell syntax checks; pin all apk packages added to Dockerfiles to exact verified versions or document the limitation in the pin manifest.
- Create: `internal/hardening/pins.go` (pin manifest data: expected external images → verified digests, embedded Dockerfile constant registry, canonical local tool image list with verified build/skip entries), `internal/hardening/pins_test.go`, `scripts/verify-image-pins.sh`, `scripts/resolve-image-pins.sh`, `scripts/repro-build-check.sh`.
- Update affected tests in `internal/sandbox/manager_test.go` and `internal/sandbox/*_test.go` that assert exact `FROM alpine:3.22` raw strings or embedded Dockerfile equality.
- Do not modify or stage `web` build config files in this task.

**Interfaces:**
- Canonical local tool/service image names (decisions §7, scanner verifies manifests reference only canonical names): `pwnix-intel-tools:local`, `pwnix-tools-apt:local`, `pwnix-tools-web2:local`, `pwnix-tools-browser:local` (optional/skip documented), `pwnix-oast:local`, `pwnix-data:local`, `pwnix-cloud-tools:local`, `pwnix-cloud-scoutsuite:local` (GPL-2.0, optional/skip documented), `pwnix-lab-tools:local`, `pwnix-lab-wine:local`, `pwnix-lab-sliver:local`, `pwnix-lab-caldera:local`, `pwnix-lab-mythic:local`, `pwnix-lab-empire:local`, `pwnix-lab-pivot:local`, `rtnet:local`, plus `guard`/`sandbox` embedded images and any U1/U2/U3 image refs present at execution. Each canonical image is either backed by a Dockerfile with digest-pinned `FROM` and verified pinned packages (plus build-verified in dind or documented skip when build cannot be verified), or listed in the pin manifest skip table with concrete reason and capability test; never fake success.
- `hardening.CheckImagePins(repoRoot string) ([]PinViolation, error)` with `PinViolation{Path,Line,Ref,Reason}`.
  - Rules: every `FROM` in every `docker/*.Dockerfile` and every embedded `FROM` line in non-test Go raw strings under `internal/sandbox/` and `internal/runtime/` must be `FROM <ref>@sha256:<64hex> [AS <stage>]` or `FROM scratch`; stage aliases are allowed only if a prior stage `AS <name>` exists; embedded Dockerfile constants must be registered in the pin manifest and match their repo Dockerfile/base digest.
  - Compose `image:` values must contain `@sha256:<64hex>`; services using `build:` are exempt from the `image:` rule (their Dockerfile `FROM` bases are checked); local build tags are not treated as external pins. Any bare known base refs (`alpine:3.22`, `golang:1.26-alpine`, `node:24-alpine`, `docker:29-dind`, LocalStack/scan/tool bases, etc.) in non-test production files/scripts are violations. All occurrences of the same repository/tag must use the same verified digest.
  - **Pin manifest completeness:** scanner discovers all Dockerfiles (`docker/*.Dockerfile`), all compose external image refs, all embedded Dockerfile/base-image constants in non-test `internal/sandbox/*.go`/`internal/runtime/*.go`, all `scripts/*.sh` `docker run`/`image` refs (e.g. `scripts/lab-smoke.sh`), and all canonical tool/service image names referenced by catalog manifests; it FAILS if any discovered item is absent from the pin manifest, lacks a verified `@sha256` pin, or is neither verified nor listed in the documented skip table with reason. `TestImagePins` also asserts no manifest entry exists for a nonexistent image/path.
  - Exclude `.git`, `web/node_modules`, `web/.next`, `web/out`, docs, `_test.go` fixtures, `.superpowers`, `.commandcode`.
- `scripts/resolve-image-pins.sh`: read-only helper that lists every image ref found in repo (Dockerfiles, compose, embedded Go constants, scripts) and prints resolved `repo@sha256:` via `docker buildx imagetools inspect` or `docker pull` + `docker image inspect` RepoDigests; prints skip candidates; never edits files.
- `scripts/verify-image-pins.sh`: runs `docker compose run --rm gotool go test ./internal/hardening -run 'TestImagePins|TestEmbeddedDockerfileSync' -count=1` and prints a readable summary.
- `scripts/repro-build-check.sh`: Docker-only. Runs two clean Go builds per `cmd/*` with `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid="` inside `gotool` (or a temporary container build context without `.git`), compares SHA-256 (must match), and runs `docker compose build rtd rtw` with pinned refs. Optional `--web` builds `web` twice in the web container with a trap restoring `web/tsconfig.json`/`web/next-env.d.ts` and removing `web/tsconfig.tsbuildinfo`, and compares `web/out` file hashes; only claim determinism after empirically verifying two builds match; if Next output differs, print differing files and report as documented limitation (do not edit web build config to chase determinism).

**Step 1: Write failing tests** (`internal/hardening/pins_test.go`):
- Fixture root with unpinned `FROM alpine:3.22` → violation; `FROM alpine:3.22@sha256:<64hex>` OK; `FROM scratch` OK; stage alias `FROM builder AS final` with prior `FROM ... AS builder` OK; dangling stage alias violation.
- Compose fixture with `image: node:24-alpine` violation, `image: node:24-alpine@sha256:<64hex>` OK, built service `build:` with no image OK.
- Same tag different digests across files → violation; embedded Go Dockerfile constant syncing with repo Dockerfile → OK/mismatch violation; embedded constant or repo Dockerfile absent from pin manifest → violation; manifest skip entry without reason → violation; canonical tool image absent from verified+skip manifest → violation.
- `TestImagePins` called against repository root asserts zero violations (this fails until all pins/manifest are updated); no fake digests for repository pins (fixtures use invalid-looking deterministic fake digests only for unit tests).
- Sandbox tests updated for pinned `alpine:3.22@sha256:...` refs and embedded-sync assertions.
- Command: `docker compose run --rm gotool go test ./internal/hardening ./internal/sandbox -run 'TestImagePins|TestEmbeddedDockerfileSync' -count=1` → FAIL.

**Step 2: Implement/resolve pins:**
- Resolve real multi-arch manifest digests with Docker for every external image: `alpine:3.22` (reuse existing verified digest only after registry confirmation; decisions §2 records M6 rtnet base `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`, re-verify against registry), `golang:1.26-alpine`, `node:24-alpine`, `docker:29-dind`, Juice Shop (verify unchanged), every tool/service/cloud/scan image base present at execution (M2b/M6/M7/U1/U2/U3), plus `bash`/`gcc`/`musl-dev` apk versions resolved from the pinned base image.
- Pin `compose.yaml` `web`/`dind` and any added profile images, all Dockerfile `FROM` lines and embedded Dockerfiles (`guardDockerfile`, `sandboxDockerfile`, `intelToolsDockerfile`, and all embedded constants in `internal/sandbox/*.go` / `internal/runtime/*.go`), `scripts/lab-smoke.sh` base image, and every `ToolImageSpec`/base digest constant. Update Dockerfiles to `-trimpath -buildvcs=false -ldflags="-buildid="` for deterministic Go binaries.
- For each canonical tool/service image: verify base digest + package/checksum pins and build in dind when available; if build/pin cannot be verified, register an explicit skip entry with reason in `internal/hardening/pins.go` (no manifest references to absent images) and record it in `docs/guides/digest-pinning.md` in Task 10. Never commit guessed digests/checksums.
- Record exact verified digests vs skipped entries with dates/sources in a temporary note in the commit body until Task 10 finalizes `docs/guides/digest-pinning.md`.
- Keep local builds feasible: document pinned images pulled once and reused from local Docker cache; local-built images remain built from source. Update `internal/sandbox` tests and smoke script references.

**Step 3: Docker verify:**
```bash
./scripts/verify-image-pins.sh
./scripts/resolve-image-pins.sh            # inspection only; compare output to committed pins
./scripts/repro-build-check.sh
./scripts/repro-build-check.sh --web       # run and record actual determinism result; restores web files
docker compose build gotool rtd rtw
docker compose run --rm gotool go test ./internal/sandbox ./internal/hardening -count=1
```

**Step 4: Full Go suite/vet/gofmt/script syntax in Docker (`go test ./...`, `go vet ./...`, empty `gofmt -l .`, `docker compose run --rm gotool bash -n scripts/*.sh`); if web build ran, verify `web/tsconfig.json`/`web/next-env.d.ts` restored and `web/tsconfig.tsbuildinfo` absent; check `git status` has no generated/forbidden files.**

**Step 5: Commit:**
```bash
git add docker compose.yaml internal/sandbox internal/runtime internal/hardening scripts/verify-image-pins.sh scripts/resolve-image-pins.sh scripts/repro-build-check.sh scripts/lab-smoke.sh
git commit -m "feat(v2-u6): pin container images and add build verification"
```

---

### Task 2: Encrypted backup/restore CLI + restore schema safety + drill

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `308755d` (branch `task/u6-t2-backup`: `05535f9`+fix `f70a3d8`, rebased on `5741cd6`; reviewer `ses_d5b893644ffeZobZi0S4mRsvQu` blocker fixed: restore staging inside DataDir same filesystem `.restore-staging-*` fallback with Force `.restore-old-*` exclusion/target cleanup, container UID65532 `/data` restore+drill smoke pass; notes kdf exit2/no arg echo/dataset sample semantics/WAL doc). `internal/backup` RTBAKV1 chunked PBKDF2-HMAC-SHA256/AES-256-GCM archive + manifest/create/verify/inspect/staged restore/read-only schema/event/key validation/atomic swap rollback/drill, `store.SnapshotDB` VACUUM INTO + ValidateRestoredDB, `rtbackup` CLI passphrase file/stdin/JSON/help/reserved retention, Dockerfiles copy non-root 65532 + context tar deterministic; targeted/packages/image-pin/IAP/full suite gates pass; no migration/ARTEX changes.**


**Files:**
- Create: `internal/backup/{format.go,manifest.go,archive.go,create.go,verify.go,restore.go,drill.go,create_test.go,archive_test.go,restore_test.go,drill_test.go}`, `internal/store/backup.go` (concrete helpers: `SnapshotDB(ctx, destPath) error` using `VACUUM INTO` + integrity check; `ExpectedSchemaVersion() int64` from embedded migrations list; `ValidateRestoredDB(ctx, dbPath, masterKey []byte) (RestoreValidation, error)` opening SQLite read-only `mode=ro` with no migrations and validating `PRAGMA integrity_check`, `goose_db_version` max version equal to expected, required core tables, event hash chain, and decryption of sealed secrets via restored master key), `internal/store/backup_test.go`, `cmd/pwnixbackup/main.go`, `cmd/pwnixbackup/main_test.go`.
- Modify: `docker/pwnixd.Dockerfile`, `docker/pwnixw.Dockerfile` (build and copy `/out/rtbackup` to `/usr/local/bin/rtbackup`; keep non-root user 65532 and pinned base/keypath; run as same user).

**Interfaces:**
- `backup.Options{DataDir, OutPath, BackupDir, Passphrase []byte, KDFIterations int, IncludeLogs bool, Now func() time.Time}`; `backup.Create(ctx, opts) (Manifest, error)`.
- `backup.Inspect(ctx, archivePath, passphrase) (Manifest, error)` / `backup.Verify(ctx, archivePath, passphrase, VerifyOptions) error`.
- `backup.Restore(ctx, RestoreOptions{ArchivePath, DataDir, Passphrase, Force bool, Now func() time.Time}) (RestoreSummary, error)`.
- `backup.Drill(ctx, DrillOptions{DataDir, Passphrase, WorkDir, Now}) (DrillSummary, error)`.
- Archive format: file starts with versioned magic/header (`RTBAKV1`), random salt, KDF iteration count (validate reasonable min/max), random base nonce, chunk size (default 1 MiB); payload is gzip(tar) encrypted with AES-256-GCM per chunk, each chunk length-prefixed with AAD covering header + chunk index + final-chunk flag so reordering/truncation/tamper fails closed. Key derived with PBKDF2-HMAC-SHA256 (std `crypto/pbkdf2` if available in Go 1.26, otherwise local stdlib-only implementation; default 210,000 iterations; tests may use a validated test option ≥10,000). Output file created 0600 in 0700 dir; refuse overwrite unless `--force`; passphrase sources: `--passphrase-file` (must be regular file mode 0600/0400, reject group/other readable), `PWNIX_BACKUP_PASSPHRASE_FILE`, or `--passphrase-stdin`; never accept passphrase as an arg value; minimum length ≥12; reject empty/missing; errors never echo passphrase.
- Managed archive contents: `manifest.json` (schema_version, created_at, tool_version, entries `{path,size,sha256,kind}`, total_bytes; no secret values), `rt.db` (consistent SQLite snapshot via `store.SnapshotDB` into a 0600 temp file, `PRAGMA integrity_check` verified, temp removed; snapshot includes all tables including U4 `report_runs`/`report_exports`/`poc_packages`, U5 research tables, U7 trajectory/knowledge/export metadata, U8 encrypted notification channels/deliveries/chains, M6 L3 settings/cursors, M7 cloud/lab tables), `master.key`, `auth.token`, `artifacts/<files>` (U4 report/PoC packages, KB, research, evidence; validate content hash for 64-hex-named files against filename/SHA and fail on mismatch), `reports/<files>` (any report files managed under data dir; preserve byte-identical), `logs/<rtd|rtw>.jsonl*` if IncludeLogs (default true), `datasets/objects/<64hex>` (U7 encrypted dataset blobs from `DataDir/datasets/objects` or `PWNIX_DATASET_DIR`; preserve ciphertext bytes, validate filename hex, record size/sha256 of ciphertext), and any other regular data-dir files except excluded `rt.db-wal`, `rt.db-shm`, `backups/`, `.restore-*`, temp/staging files; reject symlinks/non-regular files fail-closed in managed roots. Never include `backups/` recursively.
- Restore: stream decrypt/untar into a staging directory sibling to `DataDir` with 0700 dirs/0600 files; require manifest first, validate every path (relative, cleaned, no `..`, no absolute/backslash/NUL, duplicate/unknown entries rejected, symlink/hardlink/device entries rejected), verify hashes/sizes and total size cap. Then BEFORE any `store.Open`/migration run read-only validation via `store.ValidateRestoredDB(ctx, stagedDB, stagedMasterKey)`:
  - `PRAGMA integrity_check` returns `ok`;
  - restored SQLite contains `goose_db_version` whose max `version_id` equals `store.ExpectedSchemaVersion()` (compatibility with current binary); reject both older and newer schema versions fail-closed with sentinel `ErrSchemaMismatch`, never run goose migrations against the restored DB;
  - required core tables exist and event hash chain verifies read-only (shared pure verifier usable without migrations);
  - `master.key` is 32 bytes with safe perms and `auth.token` nonempty;
  - sealed data decrypts with restored master key: provider profile API key sentinel, one U8 `notification_channels.bot_token_encrypted` (if channels exist), and a U7 dataset blob sample (if dataset blobs exist) using `secrets.Sealer` rebuilt from restored master key; decryption failure returns `ErrEncryptionKeyMismatch` and aborts.
  Only after ALL checks pass swap: if managed entries exist and `!Force` fail without touching target; with `Force` move existing managed entries to `<DataDir>/.restore-old-<UTC-timestamp>/` (preserve `backups/` and other unmanaged dirs), move staged items into place, rollback on error; never delete old files; print summary counts (no secrets). Refuse if staging/validation fails; target files untouched.
- Drill: create a fresh backup into a 0700 temp work dir, verify it, restore into another temp dir, run read-only DB/event/key validation plus open restored store, decrypt U7 dataset blob sample and U8 channel token, compare manifest file count/bytes and verify key/token/artifacts/reports/logs/dataset blobs present, remove temp dirs, return summary; never touch live data dir other than reading/snapshotting.
- CLI `rtbackup` subcommands: `create`, `verify <archive>`, `restore <archive>`, `drill`, `retention` (wired in Task 3), `help`; top-level `--json` emits sanitized JSON summary for all subcommands; flags as above; exit codes 0 ok, 1 operation failure, 2 usage; errors sanitized; no secret in stdout/stderr. Tests inject passphrase via generated temp file; stdin tests use a pipe.

**Step 1: Write failing tests** (command: `docker compose run --rm gotool go test ./internal/backup ./internal/store ./cmd/pwnixbackup -count=1` → FAIL):
- Archive round-trip with fixture data dir containing SQLite DB (active engagement, run, provider profile with AES-GCM sealed API key sentinel, events chain, KB/report rows, U4 report rows, U7 dataset blob + metadata, U8 notification channel with sealed token sentinel), master.key, auth.token, shared artifact content referenced by two artifact rows, report files, logs; create → verify → manifest entries; raw `.rtbak` bytes must not contain sentinel plaintext secrets, `master.key`/`auth.token` content, U7 blob plaintext, or U8 bot token plaintext.
- Backup while SQLite WAL has uncheckpointed committed rows: snapshot contains the row; snapshot integrity check ok.
- Restore round-trip preserves and decrypts U7 encrypted dataset blobs + U8 encrypted notification channel tokens; `reports/` preserved byte-identical; restored DB opens, `VerifyEventChain` passes, sealed provider key decrypts with restored master key; modes 0600/0700.
- Wrong passphrase, truncated archive, flipped ciphertext byte, tampered header, modified manifest entry hash, extra archive entry, duplicate entry, `../` path, absolute path, symlink entry, oversized entry → all fail closed without writing target.
- Restore safety: newer schema backup (bump `goose_db_version` version_id) rejected before any `store.Open`/migration with `ErrSchemaMismatch` and staged/restored files unchanged (verify no schema mutation bytes); older schema backup rejected fail-closed (never migrated to current schema); missing/corrupt `goose_db_version` rejected; corrupted/incomplete archive rejected; mismatched master key (sealed provider key/U8 token/U7 blob cannot decrypt) rejected fail-closed.
- Restore into empty dir and over existing dir with `--force`: preserves `backups/`, moves old managed files to `.restore-old-*`, restores byte-identical; fail-in-middle restore leaves original target untouched; file/dir modes 0600/0700.
- `Drill` succeeds on valid fixture (including U7 blob/U8 token decrypt) and fails on tampered archive/schema mismatch; permissions of created archive; CLI helper tests for passphrase file permission rejection, min length, missing file, no passphrase in errors; `--help` exits 0; `--json` sanitized.

**Step 2: Implement** format/HEADER, streaming chunk GCM writer/reader, manifest/hash validation, `internal/store/backup.go` snapshot + read-only schema/event/key validation, create/verify/restore/drill, CLI, and Dockerfile build/copy. Use `VACUUM INTO` bound parameter if supported; otherwise safely quote a validated temp path (never user input). Bound memory to chunk size; check context cancellation; clean up temp staging/dirs on error. No new external Go dependencies.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/backup ./internal/store ./cmd/pwnixbackup -count=1
docker compose build rtd rtw
docker compose run --rm --no-deps --entrypoint rtbackup rtd --help
docker compose run --rm --no-deps --entrypoint rtbackup rtd drill --help
```

**Step 4: Full Go suite/vet/gofmt in Docker; verify Dockerfiles still pinned (`./scripts/verify-image-pins.sh`).**

**Step 5: Commit:**
```bash
git add internal/backup internal/store/backup.go internal/store/backup_test.go cmd/pwnixbackup docker/pwnixd.Dockerfile docker/pwnixw.Dockerfile
git commit -m "feat(v2-u6): add encrypted backup, restore and drill"
```

---

### Task 3: Retention policy service + settings/run API + worker job

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `bd18d7c` (branch `task/u6-t3-retention`: `1b3dd8e`+fix `c628e0d`, rebased on `1e15ac5`; reviewer `ses_d5b2a8de9ffewr6R8NnZkl9yTr` blockers fixed: full artifact JSON registry coverage incl distill/attack ideas/research runs/high-risk columns + KnownNonArtifactJSON all *_json classification schema audit + real-schema FK tests, strict POST retention/run rejects null/non-bool/unknown/trailing; notes trailing policy fail-closed, TrajectoryBlobDir scan/wiring, compose env passthrough, empty-capture purge guard, REA own checkpoint rollback). Retention policy/settings GET/PUT + run API operator-only route/research audit, engine job/coalescing/scheduler/rtbackup retention CLI, schema-audited reference-checked artifact/U7/U8/M7/audit safe cleanup Plan=apply/dry-run/event chain, V5 evidence purge purge-aware path preserved, context tar 219 deterministic; targeted/packages/IAP/image-pin/build/full suite gates pass; no migration/ARTEX changes.**


**Files:**
- Create: `internal/domain/retention.go`, `internal/retention/{policy.go,service.go,service_test.go}`, `internal/store/retention.go` (includes artifact-reference registry and safe reference-checked deletion helpers; no migration), `internal/api/retention.go`, `internal/api/retention_test.go`, `internal/engine/retention_job.go`, `internal/engine/retention_job_test.go`.
- Modify: `internal/config/config.go` (+tests), `cmd/pwnixw/main.go`, `internal/api/server.go`, `cmd/pwnixd/main.go` (wire enqueuer), `internal/engine/jobs.go` (job kind + enqueue), `internal/store/artifacts.go` (add reference-checked delete helper that consults the retention reference registry), `cmd/pwnixbackup/main.go` (+ retention subcommand).

**Interfaces:**
- `domain.RetentionPolicy` JSON fields with defaults: `artifacts_orphan_days`=30 (0 disables), `backup_keep_count`=7 (0 disables count-based prune), `backup_max_age_days`=30 (0 disables age-based prune), `logs_max_age_days`=30 (0 disables rotated-log age prune), `kb_pending_days`=0 (disabled), `report_days`=0 (disabled), `schedule_enabled`=true; response adds `updated_at`, `updated_by`, `last_run` (JSON `null` before first run, else sanitized summary). Strict validation: non-negative integers, upper bounds (e.g., days ≤3650, keep_count ≤100), reject unknown fields; settings stored under generic `settings` keys `retention_policy` and `retention_last_run`.
- `retention.Service{Store *store.Store; Artifacts *artifacts.Store; DataDir, LogDir, BackupDir, DatasetDir string; Now func() time.Time; MaxCandidates int}`; `Plan(ctx, policy) (Report, error)` (dry-run, no mutations), `Run(ctx, policy, dryRun bool) (Report, error)`; `Report` has counters for artifacts rows/files/bytes, orphan files/bytes, U7 dataset blob files/bytes, backups deleted/kept, logs deleted, KB entries deleted, report items deleted, skipped-referenced count, errors count, dry_run, started/finished timestamps (no absolute paths/secrets).
- Safety rules:
  - **Artifact reference registry (`internal/store/retention.go`):** before deleting ANY artifact metadata row or physical file, check references across every artifact-referencing table present at execution (enumerate schema and maintain an explicit registry; a schema-audit test fails if any table/column holding an artifact ID/hash/ref is not covered):
    - M1–M5: KB tables (`kb_*` including `kb_patches.diff_artifact_id`), `tool_invocations`, `case_items` JSON refs, `graph_snapshots`, existing report/export/evidence/findings/pocs/poc_runs/loot/vault/sessions/cleanup/source artifacts.
    - U1: findings/evidence/pocs/poc_runs, vault/credential metadata, loot, sessions/session actions/cleanup/attack/persistence/topology artifacts, experiments/case_links.
    - U2/U3: playbook/tool invocation artifacts, session/service/C2/pivot/cloud cleanup artifacts, persistence/ATT&CK evidence artifacts.
    - U4: `report_runs.artifact_id`, `report_exports.artifact_id`, `poc_packages.package_artifact_id`, `poc_runs` transcripts.
    - U5: `source_files.artifact_id`, `source_assets` manifest/build artifacts, `source_findings` evidence artifacts, `fuzz_campaigns.harness_artifact_id`/`corpus_artifact_id`/coverage artifacts, `fuzz_crashes.input_artifact_id`/`minimized_input_artifact_id`, OAST/experiment/replica/benchmark evidence artifacts, `kb_patches.diff_artifact_id`.
    - U7: all `llm_calls.*_artifact_id` columns present, `trajectory_steps.*_artifact_id` columns present, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id` (and data/export artifact columns as defined), plus encrypted dataset blobs in `DataDir/datasets/objects/*` keyed by SHA/id referenced from any of these U7 rows.
    - U8: `finding_chains`/`finding_chain_steps.evidence_ref_json` artifact refs, notification deliveries metadata; never prune `notification_channels`, `bot_token_encrypted`, `notification_deliveries`, `finding_chains`, or `finding_chain_steps`.
    - M6: settings/rate-policy tables, `rtnet_audit_cursors` (never prune), L3 audit/event references; never prune audit events or cursor rows.
    - M7: `lab_service_actions.output_artifact_id`, `lab_services` metadata/cleanup artifacts, cloud/lab tool evidence; never prune `cloud_accounts`, `cloud_credentials`, active `lab_services`, or settings rows.
    - Deletion rule: remove physical file only when zero artifact metadata rows and zero U7 blob references remain for that SHA/path and the path resolves inside the managed dir; never delete shared files; missing-FK/dangling reference is treated as referenced (preserve fail-safe); scan orphan 64-hex files whose metadata row is absent (or U7 blob unreferenced) and mtime older than cutoff; ignore/skip symlinks and non-regular/temp files. `Plan` computes identical counts without deleting.
  - Backups: only regular files directly in `BackupDir` matching strict `rt-backup-*.rtbak` naming pattern; keep newest N by mtime and drop files older than age cutoff (if enabled); never follow symlinks; never touch other files.
  - Logs: only rotated backups matching existing allowlist `(rtd|rtw).jsonl.[1-9][0-9]*` in `LogDir` older than cutoff; never active `rtd.jsonl`/`rtw.jsonl`; existing size rotation remains.
  - KB: only when `kb_pending_days>0`: delete `kb_cves` rows with status `pending` older than cutoff via `DeleteKBEntry` semantics (cascade children; clean unreferenced artifacts); never delete ready/needs_review/stale/reviewed.
  - Reports: only when `report_days>0`: delete old report-kind case items (using `report.IsReportCaseItem`) and old `report_runs`/`report_exports` rows older than cutoff except the latest report per run; never delete non-report case items/findings/evidence or `poc_packages`; clean only unreferenced artifacts. Default 0 keeps all reports.
  - Audit `events`, `rtnet_audit_cursors`, runs, checkpoints, active artifacts, credentials, notification channels/tokens, and chains are never pruned by U6 retention; document these invariants. Every apply run appends a chained `retention_completed` audit event via `store.AppendEvent` (never direct DB edits) and must leave `VerifyEventChain` passing; dry-run appends no mutations.
- API (all behind auth middleware):
  - `GET /api/v1/settings/retention` → `{policy fields, last_run}` (defaults if absent; 200).
  - `PUT /api/v1/settings/retention` accepts strict full policy body matching GET minus read-only `updated_at`/`updated_by`/`last_run`, rejects unknown/read-only fields and partial bodies with 400 → 200 updated policy; audit event `retention_settings_updated` with changed field names/no secrets.
  - `POST /api/v1/retention/run` optional body `{"dry_run":bool}` strict (empty body = false) → 202 `{job_id,status:"queued",dry_run}`; coalesce active queued/leased `retention` jobs with same dry_run via `EnqueueIfAbsent`; 503 if retention enqueuer not configured; audit `retention_run_requested`; 400 invalid.
- Engine job kind `retention` payload `{"dry_run":bool}`; handler loads policy from settings (defaults), runs service, stores `retention_last_run` JSON, appends `retention_completed` event with report counters + dry_run (no paths/secrets), fails clear error if service not configured. `Engine.EnqueueRetention(ctx, dryRun)`; periodic scheduler `RunRetentionScheduler(ctx, interval, logger)` in rtw when `PWNIX_RETENTION_TICK_SECONDS` (default 3600, 0 disables) and policy `schedule_enabled` true; coalesces active jobs.
- CLI: `rtbackup retention --data-dir /data [--dry-run|--apply] [--backup-dir /data/backups] [--log-dir /data/logs] [--dataset-dir /data/datasets] [--json]`; defaults to dry-run/plan when `--apply` is absent; opens store (same-version migrations), runs service, prints summary; no secrets/paths.

**Step 1: Write failing tests** (command: `docker compose run --rm gotool go test ./internal/domain ./internal/retention ./internal/store ./internal/engine ./internal/api ./internal/config ./cmd/pwnixbackup -count=1` → FAIL):
- Policy defaults/validation/unknown fields/ranges; settings API 401/400/200/audit no secrets; run API enqueues 202/coalesces/400/503/audit; job handler runs dry-run and apply, records event/last_run; scheduler with fake clock enqueues once and respects `schedule_enabled`; CLI retention integration test with temp data dir.
- Artifact safety: old unreferenced row+file deleted; old row referenced by each artifact-referencing table (loop over every table in the registry with a real inserted reference row) preserved; schema-audit test discovers artifact-ref columns/tables and fails if not covered; two rows share SHA where one old unreferenced deleted keeps physical file until last row; dangling/missing-FK reference preserves file; U7 encrypted blob referenced by `llm_calls`/`trajectory_steps`/`knowledge_items`/`dataset_exports` preserved, old unreferenced orphan blob deleted, shared blob preserved until last ref; U8 channel tokens/deliveries/chains preserved; `rtnet_audit_cursors` and audit events preserved; M7 cloud credentials/active lab services preserved; orphan old file deleted/new kept/symlink skipped/path traversal fake path rejected; dry-run makes zero changes and matches apply; `VerifyEventChain` passes after apply and existing store/API tests remain green.
- Backups keep newest N/delete old matching only; logs only rotated old; KB only pending old; reports old non-latest only; audit events/runs untouched; report counters; no secret/path in event/report; empty/missing dirs zero results.

**Step 2: Implement** store settings helpers/defaults, complete reference registry + safe delete helpers, retention service with shared plan/apply code path, job/engine/scheduler/config, API routes/wiring, CLI subcommand, chained audit event. Do not add a migration.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/domain ./internal/retention ./internal/store ./internal/engine ./internal/api ./internal/config ./cmd/pwnixbackup -count=1
docker compose build rtd rtw
```

**Step 4: Full Go suite/vet/gofmt in Docker; verify audit chain tests and existing M1–M5 tests green.**

**Step 5: Commit:**
```bash
git add internal/domain/retention.go internal/retention internal/store/retention.go internal/store/artifacts.go internal/api/retention.go internal/api/retention_test.go internal/api/server.go internal/engine/retention_job.go internal/engine/retention_job_test.go internal/engine/jobs.go internal/config/config.go internal/config/config_test.go cmd/pwnixw/main.go cmd/pwnixd/main.go cmd/pwnixbackup
git commit -m "feat(v2-u6): add backup retention policy and safe cleanup"
```

---

### Task 4: Operational metrics backend + read-only API

**Status: DONE & reviewer APPROVED (1 round) — merged `main` `bd03163` (branch `task/u6-t4-metrics`, commit `d33a9e2`→rebased `33f9d96` on `d69a01d`; reviewer `ses_d5ac81613ffemaRe2ph9UmORzw` approved). `store.OperationalCounts` schema-verified phase tables + sanitized `ErrMetricsSchemaMissing`, exact counters across M1–M7/U1–U8 (runs/jobs/leases/approvals/usage no cost/KB/curator/events-security/U4/U5/U7/U8/L3/cloud-lab no identifiers/secrets); `metrics.Service` full snapshot with 15s mutex-cached `VerifyEventChain` + sanitized chain error, bounded metadata-only fs walk (symlink skip/max-walk truncated/missing dirs), Linux Statfs + non-Linux fallback, no absolute paths/IDs/payloads/contents/secrets; auth read-only `GET /api/v1/metrics/operational` `Cache-Control: no-store`, strict non-empty raw query → 400 `{"error":"unknown query parameter"}`, sanitized 500/503, operator-only route classification, pwnixd wiring; tests exhaustive secret/sentinel/cache/fs/API; context tar 220 deterministic; focused build/vet/gofmt/store/metrics/api/hardening/sandbox/IAP/operatorsurface matrix pass; full suite had only IAP drift pre-refresh fixed and rerun; no migration/ARTEX changes.**


**Files:**
- Create: `internal/store/metrics.go`, `internal/store/metrics_test.go`, `internal/metrics/{service.go,fs.go,disk_linux.go,disk_other.go,service_test.go,fs_test.go}`, `internal/api/metrics.go`, `internal/api/metrics_test.go`.
- Modify: `internal/api/server.go`, `cmd/pwnixd/main.go`.

**Interfaces:**
- `store.OperationalCounts(ctx, now) (OperationalCounts, error)` queries all roadmap tables (M1–M7 + U1–U5/U7/U8); at start it verifies required phase tables exist via `sqlite_master` and returns sanitized `ErrMetricsSchemaMissing` (no fabricated zeros) if a required table is absent. Counters:
  - runs total/by_status/active (queued/running/paused/stopping) and created since 24h;
  - jobs total/by status (`queued|leased|done|failed`), queued/leased counts, oldest_queued_at, expired_leases (`status='leased' AND lease_expires_at <= now`), active_lease_owners count (distinct owners with unexpired lease; count only, no IDs);
  - approvals total/by_status, pending, expired-pending (`status='pending' AND expires_at != '' AND expires_at <= now`), expiring_soon (pending with expires_at in `(now, now+5m]`);
  - usage tokens/requests for today (UTC day start), last 7 days, all-time via existing `UsageTotal`/filter (input/output/cache/reasoning/total/requests/estimated); no cost field (documented: no price/cost ledger);
  - KB stats via existing `GetKBStats`; `kb_patches` count; curator settings paused/enabled + latest curation run status/last_run_at;
  - events total, last_seq, and security event-kind counters (define one map in code using existing/planned kinds: `tool_denials` = supervisor_tool_denied + tool_denied + policy_denied + scope_denied + approval_denied; `rate_limited` = rate_limit + rate_limited; `cap_reached` = cap_reached + budget_exceeded; `network_denied` = network_flow_denied + network_denied + l3_*_denied; `cleanup_failed` = cleanup_failed + cleanup_escalated; report/research/capture/notification/L3/cloud/lab event-kind counters added per phase present; unknown kinds count 0; document mapping);
  - U4 reports: `report_runs` count by status/profile, `report_exports` count + total/summed `size_bytes` by format, `poc_packages` count by status;
  - U5 research: source assets by status, source findings by status, fuzz campaigns by status, fuzz crashes by status, OAST sessions/interactions counts, experiments/benchmark runs + benchmark metrics (if benchmark table/events exist), `kb_patches` count;
  - U7 capture: `llm_calls` count/tokens by kind (no prompts/content), trajectories count, `trajectory_steps` count, `knowledge_items` count by kind/trust, `dataset_exports` count/bytes, dataset blob store bytes/files (walk `DataDir/datasets/objects`);
  - U8 notifications: `notification_channels` enabled count (no token), `notification_deliveries` by status, `finding_chains` by status/severity;
  - M6 L3: `rtnet_audit_cursors` count + max `last_seq` (counters only, no engagement IDs), L3 gateway event counters;
  - M7 cloud/lab: cloud accounts count, cloud credentials count by status (no secret), lab services active/cleaned counts, lab service actions count/status (no IDs/names/endpoints).
- `metrics.Service{Store *store.Store; DataDir, LogDir, BackupDir, ArtifactsDir, DatasetDir string; Now func() time.Time; VerifyCacheTTL time.Duration; MaxWalkEntries int}`; `Snapshot(ctx) (Snapshot, error)`:
  - JSON top-level `generated_at`, `runs`, `jobs`, `workers` (`{active_lease_owners, expired_leases}`), `approvals`, `usage`, `kb`, `curator`, `reports` (runs/exports/poc), `research` (sources/findings/fuzz/crashes/oast/benchmark/kb_patches), `capture` (llm_calls/trajectories/steps/knowledge/dataset_exports/dataset_blobs), `notifications` (channels/deliveries/chains), `l3` (cursors/L3 counters), `cloud_lab` (accounts/credentials/lab services/actions), `events` (`{total,last_seq,chain_ok,chain_error}`, `security` counters), `storage` (`db_bytes`, `wal_bytes`, `shm_bytes`, `logs_bytes`, `log_files`, `artifacts_bytes`, `artifacts_files`, `backups_bytes`, `backups_files`, `dataset_blobs_bytes`, `dataset_blobs_files`, `data_dir_bytes`, `disk_total_bytes`, `disk_free_bytes`, `disk_supported`).
  - Chain verification uses `Store.VerifyEventChain`, cached for `VerifyCacheTTL` (default 15s) under mutex with fake-clock tests; on failure `chain_ok:false` and sanitized `chain_error` (`"event chain verification failed"`), never raw hashes/DB errors/secrets. Empty DB returns zeros/empty maps, chain_ok true.
  - Filesystem walk: no symlink following, regular files only, context checks, max entries cap with `storage.truncated` flag if exceeded; missing dirs = 0; DB/WAL/SHM from `DataDir/rt.db*`; logs counts allowlisted jsonl files in `LogDir`; artifacts counts regular files in artifacts dir; backups counts `rt-backup-*.rtbak`; dataset blobs counts regular 64-hex files in `DatasetDir/objects`; disk via `syscall.Statfs` on linux (`disk_linux.go`), non-linux returns `disk_supported:false`.
  - No absolute paths, worker IDs, event payloads, log contents, artifact contents, provider keys, Telegram tokens, cloud account names/endpoints, or secrets in output.
- API: `GET /api/v1/metrics/operational` behind auth middleware; returns Snapshot JSON with `Cache-Control: no-store`; read-only; 500 sanitized generic error on failure; **unknown query parameters are rejected with 400 sanitized `{"error":"unknown query parameter"}`** (strict: any non-empty raw query string is rejected; no params returns 200), tested with raw query parameters `foo=bar`, `limit=1`, and duplicate parameters.

**Step 1: Write failing tests** (command: `docker compose run --rm gotool go test ./internal/store ./internal/metrics ./internal/api -count=1` → FAIL):
- Store counts with seeded data across all phases: runs/jobs/leases/approvals/usage/KB/curator/events including U4 report_runs/report_exports/poc_packages, U5 research/fuzz/crash/OAST/benchmark/kb_patches, U7 llm_calls/trajectories/steps/knowledge_items/dataset_exports, U8 channels/deliveries/chains, M6 rtnet_audit_cursors, M7 cloud accounts/credentials/lab services/actions; verify exact values, empty-DB zeros, and missing phase table returns sanitized schema error.
- Metrics service with temp data dir: file sizes/counts for DB/WAL/logs/artifacts/backups/dataset blobs/missing dirs, symlink skipped, max-walk cap/truncated, cached chain verify with fake clock, tampered event chain → `chain_ok:false` sanitized error (seed sentinel error ensure no payload/hash leak), no sentinel secrets from env/provider keys/Telegram token/log lines/artifact content/event payload/cloud credential, disk fields present.
- API tests (httptest): missing/wrong token 401 no secret; valid token 200 JSON shape, `Cache-Control: no-store`, seeded counts, no sentinel secret/absolute path/worker id/cloud account name; unknown query params (raw query `foo=bar` or `limit=1`, and duplicate params) return 400 sanitized; schema-missing error path returns generic 500 no internal error; existing routes unaffected.

**Step 2: Implement** store queries (single/bounded SQL where possible, parameterized, no full-table scans of large text columns), metrics service/fs/disk build tags, API handler + route + rtd wiring. Do not add migration.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/store ./internal/metrics ./internal/api -count=1
```

**Step 4: Full Go suite/vet/gofmt in Docker.**

**Step 5: Commit:**
```bash
git add internal/store/metrics.go internal/store/metrics_test.go internal/metrics internal/api/metrics.go internal/api/metrics_test.go internal/api/server.go cmd/pwnixd/main.go
git commit -m "feat(v2-u6): add operational health metrics API"
```

---

### Task 5: Web UI — system health dashboard + retention settings + typed API (EN/VI)

**Status: DONE & reviewer APPROVED (1 round) — merged `main` `f49f763` (branch `task/u6-t5-ui`, commit `8b30a1e` on `7658292`; reviewer `ses_d5aad6f49ffevfvWAOA2qMn8yB` approved). Static `/[locale]/system` read-only metrics dashboard (all required sections, manual refresh + optional 10s auto-refresh cleanup/abort/stale guard, no mutating controls, null/empty handling, EN/VI parity) + `/[locale]/settings/retention` form (7 fields backend ranges/hints, GET/PUT strict full policy toasts, Preview dry_run true / Run cleanup false, last_run summary, no secrets), typed `metricsOperational`/retention API paths/clients/types, pure format helpers `metrics.mjs`+d.mts, Sidebar System nav + Settings Retention tab, EN/VI messages parity, tests 16 new + full web suite 376 pass 0 fail (0 skipped with web/out), `npm run build` 77 static pages incl 4 new locales, locked Go API/build/vet/gofmt/hardening sync, `docker compose build rtd` + rtw pass. Playwright browser verification live against real rtd: /en+/vi system/retention render no console errors, token gate, auto-refresh toggle 1/0 GET, validation blocks invalid, save persists, dry-run/run cleanup 202, error toast sanitized, simulated last_run rendering, VI parity; disposable stack `rtw` exits due pre-existing unrelated base catalog URL guard (`T1016.yaml`), recorded honestly. No migration (latest `00030`)/ARTEX/Go edits.**


**Files:**
- Create: `web/app/[locale]/system/page.tsx`, `web/app/[locale]/settings/retention/page.tsx`, `web/components/SystemMetricsClient.tsx`, `web/components/RetentionClient.tsx`, `web/lib/metrics.mjs`, `web/lib/metrics.d.mts`, `web/tests/u6-system.test.mjs`, `web/tests/u6-retention.test.mjs`.
- Modify: `web/components/Sidebar.tsx` (add `system` nav item/icon), `web/app/[locale]/settings/layout.tsx` (add Retention tab), `web/lib/apiPaths.mjs`, `web/lib/apiPaths.d.mts`, `web/lib/api.ts`, `web/lib/types.ts`, `web/messages/en.json`, `web/messages/vi.json`.
- Follow existing app patterns (`useToken`/token gating, `Card`, `StatCard`, `Badge`, `Table`, `Button`, `Skeleton`, `ErrorState`, EN/VI headings hierarchy, abortable fetches/stale guards). Routes are static `/[locale]/system` and `/[locale]/settings/retention` (no dynamic `[id]` segments, no query-param-driven rendering; all data fetched client-side from token-gated APIs).

**Interfaces:**
- API paths/types/functions:
  - `apiPaths.metricsOperational()` = `/api/v1/metrics/operational`; `getMetricsOperational({signal})`; `OperationalMetrics` TypeScript type mirroring API (runs/jobs/workers/approvals/usage/kb/curator/reports/research/capture/notifications/l3/cloud_lab/events/security/storage).
  - `apiPaths.retentionSettings()` = `/api/v1/settings/retention`; `retentionRun()` = `/api/v1/retention/run`; `getRetentionSettings`, `updateRetentionSettings(input)`, `runRetention({dry_run})`; types `RetentionPolicy`, `RetentionLastRun`, `RetentionRunResponse`.
  - `web/lib/metrics.mjs`: pure helpers `formatBytes(n, locale)` (binary or decimal, deterministic tests), `formatPercent(used,total)`, `formatCount(n, locale)`; `.d.mts` declarations.
- `SystemMetricsClient`: read-only dashboard with manual refresh and optional auto-refresh (default off, 10s toggle, cleanup/abort, no overlapping requests), sections/cards: Runs & Jobs; Approvals; Tokens (today/7d/all-time tokens/requests; explicit note cost USD not tracked); KB & Curator; Reports (report_runs/export counts/sizes, PoC packages); Research (sources, findings, fuzz campaigns/crashes, OAST, benchmark); Capture & Datasets (llm_calls/trajectories/knowledge_items/dataset_exports/blob bytes/files); Notifications & Chains (enabled channels, deliveries by status, chains by status/severity); L3 & Cloud/Lab (audit cursor max seq/counters, cloud accounts/credentials, lab services/actions); Events & Audit (total/last seq/chain OK badge); Storage (DB/WAL/logs/artifacts/backups/dataset blobs/data dir bytes, disk free/total/used % when supported, truncated warning); Security counters (denials/rate limited/cap reached/network denied/cleanup failed). Loading/error/empty states; no mutating controls; no raw HTML; EN/VI labels for every section.
- `RetentionClient`: form for `artifacts_orphan_days`, `backup_keep_count`, `backup_max_age_days`, `logs_max_age_days`, `kb_pending_days`, `report_days`, `schedule_enabled`; validation hints matching backend ranges; load GET, save PUT with success/error toast, "Preview/dry run" and "Run cleanup" POST buttons (labelled clearly; dry run queued), show last run summary from GET (refresh), disabled/loading states, no secret fields. Explain 0 disables, defaults, audit immutable.
- Sidebar nav grouping: add System under resources or operations with EN/VI labels; route `/system`; settings tab `/settings/retention`.

**Step 1: Write failing web tests** (command: `docker compose run --rm web npm test` → FAIL):
- `apiPaths` builders, EN/VI message key parity for new namespaces/sections (reuse i18n test conventions), pure metrics helpers (bytes/percent/count edge cases, zero/unknown), source/behavior assertions for SystemMetricsClient/RetentionClient (token gating use, read-only dashboard has no PUT/POST except retention save/run, abort cleanup, auto-refresh cleanup, EN/VI keys used, no hardcoded untranslated UI strings, accessible headings, renders all new metric sections; no dynamic route/query-param rendering).
- Existing `web/tests/*` remain green.

**Step 2: Implement** components/routes/paths/types/messages/helpers per existing UI design system and patterns. Ensure client-only `'use client'` where needed; static export route builds.

**Step 3: Docker verify:**
```bash
docker compose run --rm web npm test
docker compose run --rm web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts
rm -f web/tsconfig.tsbuildinfo
docker compose run --rm gotool go test ./internal/api -count=1   # embedded webdist build compatibility
docker compose build rtd
```
- **Playwright/browser verification (existing UI-redesign convention):** start a disposable stack `COMPOSE_PROJECT_NAME=rt-u6-ui docker compose up -d --wait dind rtd rtw`, read the token from the disposable container without logging it (`COMPOSE_PROJECT_NAME=rt-u6-ui docker compose exec -T rtd cat /data/auth.token` used only in the browser login step), use the Playwright/browser tool to open `http://127.0.0.1:8787/en/system`, `/vi/system`, `/en/settings/retention`, `/vi/settings/retention`: verify token gate, no console errors, EN/VI labels render with parity, metrics dashboard has no mutating controls, retention settings load/save/preview controls work against the API with validation, and token-gated API calls return data. Save screenshots only under `.superpowers/validation/u6-ui-<timestamp>/` (never staged); tear down with `COMPOSE_PROJECT_NAME=rt-u6-ui docker compose down -v`; record actual results/no-console-errors in the task report.
- Record exact build/test output; never leave modified generated files staged.

**Step 4: Full Go suite/vet/gofmt and `docker compose build rtd` in Docker; verify `git status` clean of forbidden/generated files.**

**Step 5: Commit:**
```bash
git add web/app/[locale]/system web/app/[locale]/settings/retention web/app/[locale]/settings/layout.tsx web/components/SystemMetricsClient.tsx web/components/RetentionClient.tsx web/components/Sidebar.tsx web/lib/api.ts web/lib/apiPaths.mjs web/lib/apiPaths.d.mts web/lib/types.ts web/lib/metrics.mjs web/lib/metrics.d.mts web/messages/en.json web/messages/vi.json web/tests/u6-system.test.mjs web/tests/u6-retention.test.mjs
git commit -m "feat(v2-u6): add system metrics dashboard and retention settings UI"
```

---

### Task 6: Operator scripts + Docker wiring (backup/restore/drill/retention/token rotation)

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `08e966a` (branch `task/u6-t6-scripts`: `046f1ab`+fix `8cd5470` on `08288cf`; reviewer `ses_d5a8639d3ffeY8AZuO6lKd3zr5` blockers fixed: restore/rotate-token active-state guards include running+paused+restarting fail-closed and ignore exited/created (rotate unpauses+stops active rtd/rtw), `create --json` prints captured sanitized JSON error before exit status, `metrics` dispatch passes args + validates before Docker exit 2; notes unset inherited passphrase env before docker, curl -q). `scripts/pwnix-backup.sh` Docker-only create/export/list/verify/restore/drill/retention/help with stdin-only passphrase/file validation (regular nonempty 0600/0400 symlink reject), strict archive regex+path traversal guards, umask 077 atomic export chmod600, restore stopped-service instructions+force flag, cleanup traps; `scripts/pwnix-docker.sh` rotate-token (confirm, stop active rtd/rtw, service-user rm token, up --wait rtd, no token printed, token command unchanged)+metrics helper (token via stdin curl config, -q); TestScriptsContract 23 subtests incl fake-docker harness; disposable runtime verified create/list/export/verify/drill/retention/restore/rotate-token/metrics + paused/restarting guards; compose build rtd/rtw, bash -n, full compose Go suite/build/vet/gofmt, image pins pass; no migration/ARTEX/compose/Dockerfile changes.**


**Files:**
- Create: `scripts/pwnix-backup.sh`, `internal/backup/scripts_contract_test.go` (reads `scripts/pwnix-backup.sh`/`scripts/pwnix-docker.sh` and asserts strict mode, passphrase stdin only, no passphrase in argv/env, archive-name validation, listed subcommands/help text).
- Modify: `scripts/pwnix-docker.sh` (add `rotate-token`, `metrics` helper, `certify` dispatcher added in Task 9; keep existing commands behavior), `compose.yaml` only if needed for `rtbackup` wiring (keep profiles; no new default services; `scan` service added in Task 8), `docker/pwnixd.Dockerfile`/`rtw.Dockerfile` only if needed (already have `rtbackup`; ensure non-root can write `/data/backups` created under `/data`; `rtbackup` creates dirs 0700).

**Interfaces:**
- `scripts/pwnix-backup.sh <command> [args]` (Docker-only, `set -euo pipefail`, `COMPOSE_PROJECT_NAME=pwnix` pinned, no secret in argv/logs):
  - `create [--out <container-path>] [--no-logs] [--json]`: prompt passphrase twice if interactive (`read -s`) or read from `PWNIX_BACKUP_PASSPHRASE_FILE` (host file; validate exists, not empty, permissions 0600/0400; pipe bytes via stdin to `--passphrase-stdin`, never pass in args/env to container); runs `docker compose run --rm --no-deps -T --entrypoint rtbackup rtd create --data-dir /data --out /data/backups/rt-backup-<UTC>.rtbak [--include-logs=false] --passphrase-stdin [--json]`; prints archive path inside volume and safe summary; default `/data/backups/...`.
  - `export <archive-name> [dest]`: validate archive name pattern `^rt-backup-[0-9TZ-]+\.rtbak$`, reject traversal; stream out with `docker compose run --rm --no-deps -T --entrypoint cat rtd "/data/backups/<validated>"` into `$dest` under `umask 077` then `chmod 600 "$dest"`; never prints contents/secrets.
  - `list`: list `rt-backup-*.rtbak` in `/data/backups` with sizes (no contents).
  - `verify <archive-path-in-container> [--json]`: passphrase via stdin/file; run `rtbackup verify --passphrase-stdin`.
  - `restore <archive-path-in-container> [--force]`: fail with clear instructions if `rtd`/`rtw` services are running (no override env); instruct `docker compose stop rtd rtw` then rerun; run `docker compose run --rm --no-deps -T --entrypoint rtbackup rtd restore ... --passphrase-stdin`; pass `--force` only with explicit flag/confirmation; instruct `docker compose up -d --wait dind rtd rtw` after.
  - `drill [--work-dir] [--json]`: run `rtbackup drill --data-dir /data --work-dir /tmp/rt-drill-... --passphrase-stdin`; print sanitized JSON summary; no secrets.
  - `retention [--dry-run|--apply] [--json]`: run `rtbackup retention --data-dir /data ...` (dry-run default) via run/exec; supports `--json`.
  - `help|-h|--help`: usage, examples, security notes (passphrase never in args/env; backups encrypted; restore requires stopped services; store copies off-host).
- `scripts/pwnix-docker.sh rotate-token [--yes]`: require confirmation (`--yes` or interactive confirm); stop `rtd` (and `rtw` safely), remove `/data/auth.token` as service user via `docker compose run --rm --no-deps --entrypoint rm rtd -f /data/auth.token`, start `rtd` with `up -d --wait rtd`, print new token only via explicit `token` command; all existing cookies/sessions invalid; no token written to logs; keep `token` command unchanged; update help text.
- `rtbackup` binary available via `--help`; scripts work on macOS/Linux Docker (POSIX/bash compatible; syntax-checked in gotool container with pinned bash).

**Step 1: Write failing tests** (command: `docker compose run --rm gotool go test ./internal/backup -run TestScriptsContract -count=1` → FAIL; plus script help/syntax checks fail until scripts exist):
- `TestScriptsContract` asserts `scripts/pwnix-backup.sh`/`scripts/pwnix-docker.sh` exist, use `set -euo pipefail`, never interpolate passphrase into argv/env, reject non-matching archive names, expose all subcommands/help entries, and contain no error-swallowing shell constructs.
- Syntax: `docker compose run --rm gotool bash -n scripts/pwnix-backup.sh scripts/pwnix-docker.sh`.
- Runtime: `./scripts/pwnix-backup.sh help`, `./scripts/pwnix-docker.sh help`, `docker compose run --rm --no-deps --entrypoint rtbackup rtd --help`.

**Step 2: Implement scripts** using existing compose conventions and path quoting; `scripts/pwnix-backup.sh` never places passphrase in command args/env (stdin only); use `docker compose run --rm --no-deps -T` with rtd image and inherited `pwnix-data` volume; never `docker run` unpinned images; export via bounded `--entrypoint cat` stream to host file with 0600 permissions; add clear errors if missing passphrase/tools; no secret echo.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool bash -n scripts/pwnix-backup.sh scripts/pwnix-docker.sh
docker compose run --rm gotool go test ./internal/backup -run TestScriptsContract -count=1
./scripts/pwnix-backup.sh help
./scripts/pwnix-docker.sh help
docker compose build rtd rtw
docker compose run --rm --no-deps --entrypoint rtbackup rtd --help
./scripts/verify-image-pins.sh
```
Task 12 certification runs the live `./scripts/pwnix-backup.sh drill` against the certification stack with a temp 0600 passphrase file (record actual result; if stack cannot be started, record skipped with exact reason).

**Step 4: Full Go suite/vet/gofmt in Docker (no regressions); verify token rotation script help/contract; no secrets in scripts/repo.**

**Step 5: Commit:**
```bash
git add scripts/pwnix-backup.sh scripts/pwnix-docker.sh internal/backup/scripts_contract_test.go compose.yaml
git commit -m "feat(v2-u6): add backup, restore and token rotation scripts"
```

---

### Task 7: Soak/chaos deterministic test suite

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `3c9ab0e` (branch `task/u6-t7-soak`: `b72ef58`+fix `fce85dc` on `a0c5969`; reviewer `ses_d5a1682a7ffet2jK2iaM761HxR` blocker fixed: `poc_runner` manifest `approval_class`/`action_classes: exploit` + worker fail-closed for legacy high/critical execution-capable manifests without metadata, blocking running/interrupted/approved stale `poc_runner`/pacu write invocations with persisted `interrupted_not_retried` result/event and zero tool replay; `http_fetch` read retry preserved; direct classifier assertions). 9 soak test files (21+ `TestSoak`/`TestChaos` covering lease/queue reclaim, SQLite WAL/busy/two-store chain, crash/restart checkpoint + no auto-retry write/persistence actions, pause/resume/stop no leaks, concurrent approvals/curator/retention coalescing, resource-lock bounds, rate-limit shared buckets/quota/DNS/cancel, API body/pagination/artifact/report/retention/metrics/backup caps, WAL backup+restore/drill schema fail-closed, hardening scans) + narrow `internal/engine/worker.go` recovery guard; bounded `PWNIX_SOAK_ITER`/`PWNIX_SOAK_FULL` parsing; soak `-count=1`/`-count=2`/full-profile + full Go suite pass; context tar unchanged (engine/toolcatalog not embedded IAP roots); no migration (latest `00030`)/ARTEX/UI.**


**Files:**
- Create: `internal/store/soak_test.go`, `internal/queue/soak_test.go`, `internal/engine/soak_test.go`, `internal/ratelimit/soak_test.go`, `internal/api/soak_test.go` (or `u6_soak_test.go`), `internal/backup/soak_test.go`, `internal/retention/soak_test.go`, `internal/metrics/soak_test.go`, `internal/hardening/soak_test.go`.
- Reuse existing package test harnesses/fake LLM servers in `internal/engine/e2e_test.go`/test helpers; don't duplicate production code. Add `PWNIX_SOAK_ITER` env scaling (default bounded small iteration count; `PWNIX_SOAK_FULL=1` larger bounded loops, still timeout-guarded).

**Interfaces:**
- Tests named `TestSoak...`/`TestChaos...` (run by default quickly, bounded ≤ ~5s each unless `PWNIX_SOAK_FULL=1`):
  - **Long worker/queue/lease reclaim:** `internal/queue` lease expiry with fake clock → reclaim → re-claim by another worker; heartbeat loses lease; concurrent claims deliver each job once; `internal/engine` WorkerLoop processes many jobs, simulated worker death/lease expiry reclaims and completes; job failure/cancel leaves durable state.
  - **SQLite busy/WAL:** `internal/store` concurrent `AppendEvent` goroutines + `EnqueueIfAbsent` + reads/writes; busy_timeout handles contention, event chain verifies, no lost events, WAL checkpoint/reopen; two Store instances on same DB (simulated rtd/rtw processes) concurrent event appends remain a valid single chain.
  - **Crash/restart recovery:** engine run/node checkpoint state survives closing/reopening store and creating a new Engine/WorkerLoop; interrupted running nodes/invocations are recovered safely (no duplicate writes, no auto-retry of write/persistence actions); queue job reclaim after reopening DB; backup CLI on WAL-active DB retains committed rows; restore/drill on schema-mismatch fails closed (in `internal/backup`).
  - **Pause/resume/kill:** engine run pause/resume/stop during fake LLM stream/scheduler (existing tests extended in soak loop); repeated pause/resume idempotent; stop requested cancels in-flight and persists stopped status/checkpoint; run lease released; no goroutine/job leak beyond context cancel.
  - **Concurrent approvals/scheduler/curator:** concurrent approval decisions on same approval → exactly one wins (`ErrConflict` others); concurrent resume/enqueue coalescing; scheduler parallel nodes with resource locks bounded; concurrent curator job enqueues coalesce via `EnqueueIfAbsent` and engine job handler respects paid/disabled state; concurrent retention runs idempotent (dry/apply repeated, no double-delete errors, audit chain valid).
  - **Rate-limiter/shared buckets:** concurrent goroutines across hosts/runs sharing same rule bucket never exceed rate/concurrency; refill fairness/fake clock; per-run-domain quota isolation; DNS bucket separate; no deadlock on context cancellation.
  - **Resource exhaustion/bounds:** API large request bodies rejected/bounded (JSON decode limits), pagination max caps, artifact write/read caps, report export caps, retention candidate cap, metrics walk entry cap/truncation and unknown-query 400, backup manifest/entry caps, queue payload/backoff; no unbounded goroutine/memory growth in loop (bounded smoke with modest loops).
- Deterministic clocks/fake clocks/httptest; no external network; no real sleeps longer than ~tens of ms except timeout guards; `t.Parallel` only where isolated temp dirs.

**Step 1: Write failing/regression tests** (command: `docker compose run --rm gotool go test ./internal/store ./internal/queue ./internal/engine ./internal/ratelimit ./internal/api ./internal/backup ./internal/retention ./internal/metrics ./internal/hardening -run 'TestSoak|TestChaos' -count=1 -timeout 10m` → FAIL until written). Some may expose real concurrency bugs; fix production bugs narrowly with tests, don't weaken assertions. Ensure they pass reliably multiple runs (`go test -count=3` targeted); race execution is owned by Task 9 after the race toolchain is enabled in gotool.

**Step 2: Implement** tests/helpers/fake clocks; add narrow production fixes only if a real bug is found (with regression test); never add flaky sleeps or skip under race.

**Step 3: Docker verify:**
```bash
docker compose run --rm gotool go test ./internal/store ./internal/queue ./internal/engine ./internal/ratelimit ./internal/api ./internal/backup ./internal/retention ./internal/metrics ./internal/hardening -run 'TestSoak|TestChaos' -count=1 -timeout 10m
docker compose run --rm gotool go test ./internal/store ./internal/queue ./internal/engine ./internal/ratelimit ./internal/api ./internal/backup ./internal/retention ./internal/metrics ./internal/hardening -run 'TestSoak|TestChaos' -count=2 -timeout 10m
```

**Step 4: Full Go suite/vet/gofmt in Docker; check total test duration bounded.**

**Step 5: Commit:**
```bash
git add internal/store/soak_test.go internal/queue/soak_test.go internal/engine/soak_test.go internal/ratelimit/soak_test.go internal/api/soak_test.go internal/backup/soak_test.go internal/retention/soak_test.go internal/metrics/soak_test.go internal/hardening/soak_test.go internal/store internal/queue internal/engine internal/ratelimit internal/api internal/backup internal/retention internal/metrics
git commit -m "feat(v2-u6): add soak and chaos test suite"
```

---

### Task 8: Security test matrix + secret/leak scans + optional gated vulnerability inventory

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `f7e842a` (branch `task/u6-t8-security`: `2171d5d`+fix `59198a0` on `9f09339`; reviewer `ses_d59b3062fffel0WltfEikQTXYD` blocker fixed: `web/package-lock.json` moved `@swc/helpers@0.5.15` beneath `next` so offline `npm ls --all --json --package-lock-only` exits 0 without node_modules; `scripts/security-scan.sh` web inventory uses pinned node digest `--network none` read-only mount, records `inventory_method`, sanitizes repo paths). Authz matrix 331 registered non-public routes fail-closed on unlisted/stale + missing/empty/wrong bearer/cookie 401 sanitized + masked vault/credentials/cloud/notifications/OAST resources; secret/PII sentinel scans API/raw DB/WAL/logs/events/backup archive/U7 blob/Telegram/cloud/report exports; SSRF/scope/path traversal/bounds gap tests with injectable fakes; narrow fixes `internal/scope/scope.go` userinfo/opaque fail-closed+sanitized errors and `internal/api/artifacts.go` generic content error; `TestSecurityScanScriptContract`; `--vuln` honest skipped `scanner_unavailable` (no fake pin/zero-vuln, no Tor bypass) with residual risk; context tar 220 deterministic; focused security packages + web tests/build + full Go suite pass; no migration (latest `00030`)/ARTEX.**


**Files:**
- Create: `internal/api/u6_security_test.go`, `internal/api/u6_secret_scan_test.go`, `internal/intel/u6_ssrf_test.go` (only missing cases; existing tests remain), `internal/scope/u6_scope_test.go` (only missing cases), `internal/artifacts/u6_path_test.go`, `scripts/security-scan.sh`, `compose.yaml` optional `scan` profile service with pinned scanner image digest (resolved/verified in Task 1 manifest; service not started by default and not attached to control/dind-net), `.gitignore` add `/security-reports/`.
- Modify: `internal/hardening/pins_test.go` / `pins.go` to include scan service pin and any new routes/artifact references discovered.

**Interfaces:**
- Security matrix tests (explicit test names referenced in `docs/guides/security-test-matrix.md` Task 11):
  - **Authz negative (all routes):** enumerate every registered non-public route from `internal/api` router and assert the matrix covers each one (test fails on unlisted route). Cover U6 metrics GET, retention settings GET/PUT, retention run POST; U1 vault/loot/sessions/approvals/topology/policy routes; U2 playbooks/session routes; U3 C2/pivot/cloud/service routes; U4 profile reports/export/PoC package/replay/approval routes (`/api/v1/reports/...`, PoC replay approvals); U5 research/fuzz/OAST/benchmark routes (`/api/v1/research/...`, `/api/v1/settings/oast`); U7 dataset/export/RL-env routes/secrets (all U7 API routes present); U8 Telegram/notification/chain routes (`/api/v1/settings/notifications`, `/test`, `/deliveries`, `/api/v1/runs/{id}/chains`, `/api/v1/findings/{id}/chains`) and token handling; M6 rate-limits/L3 policy routes; M7 cloud settings/accounts/credentials/lab settings/services/actions routes; existing sensitive report/export/logs/stats/approvals/artifacts/curator routes. For every route assert 401 with missing/empty/wrong bearer and wrong cookie; response envelope sanitized; no token/secret echoed; wrong method/unknown route 404/405 not leaking internals; no anonymous `/metrics` or health secret leak; masked resource routes (vault/credentials/cloud credentials/notification channels/OAST token) never return plaintext.
  - **Secret/PII leakage scans:** seed sentinel provider key, intel key, auth token, vault/credential secret, cloud credential secret, U8 Telegram bot token sentinel, U7 capture/dataset plaintext secret, PII sentinel (email/phone), artifact content secret, system log sentinel, event payload secret. Scan responses of ALL route groups above (metrics/settings/retention/stats/overview/logs/reports/PoC/research/fuzz/OAST/notifications/chains/cloud/lab/vault/loot); scan created backup raw bytes + archive list/manifest; scan U7 encrypted dataset blob raw files (no plaintext sentinel) and dataset export outputs; scan U8 Telegram request/error/delivery/message payloads (token never appears; `bot<digits>:<token>` patterns redacted); scan M6/M7 cloud credential API responses/logs/events; scan system logs/DB raw bytes (sealed secrets encrypted, no plaintext provider/intel tokens/U8 token/U7 blob plaintext); scan report exports for redaction/PII; verify failures don't echo secrets.
  - **Scope/SSRF/path traversal:** extend/add tests for scope matcher edge cases (URL host/scheme/port, wildcard suffix confusion, CIDR/IPv6, userinfo, case/trailing dot), intel/web_fetch SSRF matrix (redirect to metadata/private/link-local, DNS resolving private, allowlist suffix bypass, non-HTTPS, oversized response, userinfo), path traversal matrix (system logs/export, artifacts content path, backup archive traversal/symlink/absolute paths, retention backup filename patterns, report export filenames, U7 dataset blob path/id validation, U8 chain/evidence refs). Reuse existing tests and only add missing gaps; assert fail-closed and no secret leakage.
  - **Bounds/resource safety:** API-specific invalid JSON/oversized body/unknown fields for new endpoints, retention ranges, metrics unknown query 400, U8 token validation, cloud/lab settings bounds.
- `scripts/security-scan.sh`:
  - Default offline mode: produces dependency inventory (`docker compose run --rm gotool sh -c 'go list -m all'`; `docker compose run --rm web sh -c 'npm ls --all --json'`), pinned image inventory (parse refs + digests), and runs `verify-image-pins.sh`; output to stdout and sanitized reports under `security-reports/` (gitignored, never committed). Each inventory command's output is captured to a file and its exit status recorded explicitly (`ok`/`failed`); any command failure sets the script's final exit to nonzero with a clear `inventory_failed` entry in the summary (never swallow command failures); remaining inventory commands still run for completeness before exiting nonzero.
  - `--vuln` gated by `PWNIX_ENABLE_VULN_SCAN=1` (explicit opt-in, requires network for vulnerability DB): starts/builds pinned scanner service from compose profile `scan` (e.g., `docker compose --profile scan run --rm scanner fs --exit-code 0 --severity HIGH,CRITICAL ...` using pinned Trivy/OSV image resolved/verified in Task 1; mounts repo read-only; network allowed only for DB fetch; scans Go/npm lockfiles and Dockerfiles; output JSON/text to `security-reports/`). If not requested, env not set, registry/network unavailable, or scan image unavailable: record `skipped` with exact reason and residual risk in summary JSON and docs; never claim zero vulnerabilities when skipped; if run, record findings counts/severities. Scanner image pinned by digest.
- `.gitignore`: add `/security-reports/`.

**Step 1: Write failing tests** for new authz/leak/scope/SSRF/path cases where gaps exist; run existing security tests to inventory coverage:
```bash
docker compose run --rm gotool go test ./internal/api ./internal/intel ./internal/scope ./internal/kb ./internal/artifacts ./internal/backup ./internal/retention ./internal/hardening -count=1
./scripts/security-scan.sh
```
- Implement tests to assert fail-closed behavior and sanitized errors; avoid tests that rely on real external network/DNS (use injectable lookup/transport/fixtures).

**Step 2: Implement** missing test cases, any narrow security fixes found (with tests), `scripts/security-scan.sh`, optional pinned `scan` compose profile service (resolve real digest, register in pin manifest, verify `docker compose --profile scan config` and image pull/build as feasible; never fake digest). Ensure `compose.yaml` default `up` unaffected.

**Step 3: Docker verify:**
```bash
./scripts/security-scan.sh
./scripts/verify-image-pins.sh
docker compose run --rm gotool go test ./internal/api ./internal/intel ./internal/scope ./internal/kb ./internal/artifacts ./internal/backup ./internal/retention ./internal/hardening -count=1
# optional gated (only if PWNIX_ENABLE_VULN_SCAN=1 and network/scan image available):
PWNIX_ENABLE_VULN_SCAN=1 ./scripts/security-scan.sh --vuln
```

**Step 4: Full Go suite/vet/gofmt in Docker.**

**Step 5: Commit:**
```bash
git add internal/api/u6_security_test.go internal/api/u6_secret_scan_test.go internal/intel/u6_ssrf_test.go internal/scope/u6_scope_test.go internal/artifacts/u6_path_test.go internal/backup internal/retention scripts/security-scan.sh compose.yaml .gitignore internal/hardening
git commit -m "feat(v2-u6): add security test matrix and secret leak scans"
```

---

### Task 9: Certification runner, soak runner, race support

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `0207de1` (branch `task/u6-t9-cert`: `da9a8fa`+fix `54cd40e` on `83e7cf9`; reviewer `ses_d593f9406ffe5DebIWS4sxaeae` blocker fixed: `--out` canonicalized via `pwd -P`, rejects traversal/root/ancestor/inside worktree/`$HOME`/non-dir/symlink; only fresh/empty or prior valid `pwnix-certification-v1` dirs accepted without chmod/rm of unrelated dirs; fresh created umask 077 0700; failure summary schema marked; fake-docker runtime safety tests). `scripts/soak-suite.sh` quick/full JSON per-package status; `scripts/run-certification.sh --quick` exit0 20 passed/0 failed/6 truthful skipped (1191s) covering verify pins/repro/build/full Go/race selected (full queue/backup/retention/metrics/ratelimit/hardening + bounded soak race store/engine/api; `--full` all)/web npm ci+test+build cleanup/soak/security-scan/rtbackup+backup tests/DoD e2e actual names/phase summaries/live lab skip; `--with-vuln-scan` honest skip; `pwnix-docker.sh certify`; gotool Dockerfile pinned `gcc=15.2.0-r9` + `musl-dev=1.2.6-r7` keeping digest base + CGO_ENABLED=0 + hardening pin manifest/tests; test-only race timing fix in engine soak/fixes tests assertions unchanged; no migration (latest `00030`)/ARTEX; context tar unchanged.**


**Files:**
- Create: `scripts/run-certification.sh`, `scripts/soak-suite.sh`.
- Modify: `docker/gotool.Dockerfile` (add `gcc` and `musl-dev` for Go race detector; pin exact package versions verified from the pinned base at execution; `bash` pinned in Task 1; keep digest-pinned base; document dev-only toolchain growth; keep `CGO_ENABLED=0` default env for normal builds), `scripts/pwnix-docker.sh` (add `certify` command dispatching `run-certification.sh` with args; keep existing commands).

**Interfaces:**
- `scripts/soak-suite.sh [--profile quick|full] [--json]`:
  - Docker-only; runs selected soak tests with `-count=1 -timeout` (`quick` default bounded iterations, `full` sets `PWNIX_SOAK_FULL=1` and higher iterator/timeout); includes `internal/store`, `internal/queue`, `internal/engine`, `internal/ratelimit`, `internal/api`, `internal/backup`, `internal/retention`, `internal/metrics`, `internal/hardening` where tests match `TestSoak|TestChaos`; prints per-package status and total runtime; exits nonzero on failure; no host go.
- `scripts/run-certification.sh [--quick|--full] [--out DIR] [--skip-web-build] [--skip-race] [--with-vuln-scan]`:
  - Docker-only; default output dir `/tmp/rt-cert-*` (timestamped `${PWNIX_CERT_OUT:-/tmp/rt-cert-$$}`; never committed); tee logs; machine-readable summary JSON `{step,status,exit_code,duration,command}` including explicit `skipped` entries with reasons.
  - Steps (fail fast for required steps, print PASS/FAIL/SKIP summary; each step recorded):
    1. `./scripts/verify-image-pins.sh`
    2. `./scripts/repro-build-check.sh` (and `--web` if `--full`; quick still runs Go repro)
    3. `docker compose build rtd rtw` (also `gotool` after Dockerfile change)
    4. `docker compose run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'` (covers M1–M7 regression + U1–U8 package acceptance tests)
    5. Race: selected bounded packages by default (`./internal/store ./internal/queue ./internal/engine ./internal/api ./internal/backup ./internal/retention ./internal/metrics ./internal/ratelimit ./internal/hardening`), `--full` runs all packages; command `docker compose run --rm -e CGO_ENABLED=1 gotool go test -race -count=1 -timeout 20m ${RACE_PACKAGES}`; if race fails due toolchain/environment, fix toolchain/test or report exact failure and mark gate failed (never claim pass or silently downgrade).
    6. Web: `docker compose run --rm web npm test` and `npm run build` (unless `--skip-web-build`), with trap restoring `web/tsconfig.json`, `web/next-env.d.ts`, removing `web/tsconfig.tsbuildinfo`; run `docker compose build rtd` after successful web build; if skipped record `skipped`.
    7. `./scripts/soak-suite.sh --profile quick` (or full).
    8. `./scripts/security-scan.sh`; `--with-vuln-scan` additionally sets `PWNIX_ENABLE_VULN_SCAN=1` and runs `--vuln`; if not requested or unavailable, record `skipped` explicitly with reason.
    9. `docker compose run --rm --no-deps --entrypoint rtbackup rtd --help`; backup restore/drill verification via `docker compose run --rm gotool go test ./internal/backup ./internal/store -run 'TestBackup|TestDrill|TestRestore' -count=1`; live `./scripts/pwnix-backup.sh drill` runs when a stack is available (Task 12 runs it against the certification stack; record `skipped` with reason if no stack).
    10. **V2 §12 DoD deterministic checks (default gate):**
       - APT lab chain end-to-end (M6/M7 + U2/U3 artifacts through policy/step-up, audit, cleanup attestation, U4 4 report profiles `bug_bounty`/`client_redteam`/`apt_attack`/`technical_writeup`, reproducible U4 PoC replay, zero scope/secret violations): run the deterministic U2/U3/U4/M6/M7 e2e tests via `docker compose run --rm gotool go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run 'TestU2|TestU3|TestU4|TestAPT|TestReportProfile|TestPOC|TestBenchmark' -count=1` (exact test names verified against implemented tests in Task 12 checklist; missing names are fixed before certification, not skipped silently).
       - Research benchmark PoC verified reproducible + root cause + writeup + fix suggestion (U5): included above (`internal/research` benchmark tests).
       - Bug-bounty lab flow (U4 `bug_bounty` profile + clean PoC script + web lab test hooks): included above.
       - U1–U8 acceptance checks: run each plan's acceptance command subset (recorded per phase in summary); full `go test ./...` covers all package tests.
       - Optional gated live lab checks (`PWNIX_CERT_LIVE_LAB=1`): `scripts/lab-apt-validate.sh`, `scripts/lab-cloud-smoke.sh`, `scripts/lab-research-smoke.sh`, `scripts/lab-smoke.sh` when env permits; default records `skipped` with reason `PWNIX_CERT_LIVE_LAB not set` (never fake success).
  - Exit nonzero if any required step fails; skips are explicitly recorded with reason and never count as pass for required gates; never writes secrets; no push/commit.
- `scripts/pwnix-docker.sh certify [args]`: dispatch to `run-certification.sh`.

**Step 1: Verify toolchain/test feasibility first** (failing check before implementation: `docker compose run --rm -e CGO_ENABLED=1 gotool go test -race ./internal/ratelimit -count=1` fails until gcc/musl-dev added): after updating gotool Dockerfile (pinned base + pinned packages), build gotool and run `CGO_ENABLED=1 go test -race ./internal/ratelimit -count=1` in Docker; if race fails due missing toolchain/CGO/sqlite, diagnose/fix or set the verified selected package list; do not claim race works without running it. Add script syntax checks via `docker compose run --rm gotool bash -n scripts/soak-suite.sh scripts/run-certification.sh scripts/pwnix-docker.sh` (failures propagate).

**Step 2: Implement scripts**, gotool Dockerfile race toolchain with pinned packages, rt-docker certify command. Ensure scripts are executable (`chmod +x`), safe quoting, `set -euo pipefail`, trap cleanup, no host go/node/npm, no secret output, timeout bounds.

**Step 3: Docker verify:**
```bash
docker compose build gotool rtd rtw
docker compose run --rm -e CGO_ENABLED=1 gotool go test -race ./internal/ratelimit -count=1
docker compose run --rm gotool bash -n scripts/soak-suite.sh scripts/run-certification.sh scripts/pwnix-docker.sh
./scripts/soak-suite.sh --profile quick
./scripts/run-certification.sh --quick
```
Run full `./scripts/run-certification.sh --quick` and capture actual output for Task 12 evidence; if any step fails, fix before commit or document blocker honestly (commit is blocked until required steps pass).

**Step 4: Full Go suite/vet/gofmt and web tests/build in Docker after changes; restore `web/tsconfig.json`/`web/next-env.d.ts` and remove `web/tsconfig.tsbuildinfo`.**

**Step 5: Commit:**
```bash
git add scripts/run-certification.sh scripts/soak-suite.sh scripts/pwnix-docker.sh docker/gotool.Dockerfile internal/hardening
git commit -m "feat(v2-u6): add certification and soak runners"
```

---

### Task 10: Operator docs/runbooks (README, deploy, backup/restore, digest pinning, secrets rotation, troubleshooting)

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `1f85c71` (branch `task/u6-t10-docs`: `cee8400`+fix `fc481a4` on `08b2551`; reviewer `ses_d591dfa62ffe2fTg4xQzTpZFAQ` blockers fixed: cloud credentials truthful vault-backed path (`NewVaultBroker`/`MigrateLegacyCloudCredentials`, vault `credentials.secret_encrypted`/`cloud_account_scopes`/`secret_uses`, legacy retired, delete account no cascade history), compose `-p pwnix`/export project guidance + accurate script pinning qualification, auth token only `rtd` owns generation/validation; notes restore plain/JSON fields, lab nets non-internal wording, digest pin phrasing/`PackagePins` manifest match, prune/dev network wording, removed dangling incident ref, separated `RotateCredential` vs `rotateSessionToken`). Created `README.md`, `docs/guides/{operator-runbook,backup-restore-retention,digest-pinning,secrets-rotation,troubleshooting}.md`, cross-links 3 existing guides only; Tor-only policy + audit gap documented truthfully; doc link/anchor checker 122 links BAD 0, scripts paths exist, pin table 18/18 images+37 skips accurate, `verify-image-pins.sh` PASS, no secrets/fake outputs, docs-only.**


**Files:**
- Create: `README.md`, `docs/guides/operator-runbook.md`, `docs/guides/backup-restore-retention.md`, `docs/guides/digest-pinning.md`, `docs/guides/secrets-rotation.md`, `docs/guides/troubleshooting.md` (separate quick-reference guide).
- Modify: `docs/guides/reporting-stats-logs.md`, `docs/guides/cve-research.md`, `docs/guides/cve-curator-kb.md` cross-links only where helpful.

**Interfaces / content requirements (commands must match actual scripts/interfaces; verify every command before documenting):**
- `README.md`: what Pwnix is (authorized red-team/bug-bounty harness, V2 APT/research capabilities), safety/authorization warning, quick start with Docker (`./scripts/pwnix-docker.sh deploy`, token `/data/auth.token` via `./scripts/pwnix-docker.sh token`, UI URL, dev/lab profiles, `./scripts/pwnix-docker.sh test`, `./scripts/run-certification.sh`), data dir `/data`, image pinning note, docs index (existing + new guides), license/usage caveat.
- `operator-runbook.md`: prerequisites (Docker/Compose, resources, ports 127.0.0.1:8787, lab 3000), compose services/profiles (dev/lab/scan, dind privileged boundary, volumes), deploy/up/down/status/logs/rebuild, token management (`/data/auth.token`, `token` command, `rotate-token`, login/cookies, never share token), healthcheck (`/api/v1/health`, system metrics page), upgrading (backup first, re-resolve/verify pinned images, `docker compose build`, `up -d --wait`, migration note automatic goose, verify health/metrics/chain/logs), rollback (stop, restore backup with stack stopped, start; retain old `.restore-old-*`; image/digest rollback note), backup/restore/retention quick reference linking guide, observability (System page `/system`, `/api/v1/metrics/operational`, logs `rtd.jsonl`/`rtw.jsonl`, audit chain verify/export), resource cleanup (`pwnix-docker.sh clean` warnings), troubleshooting link.
- `backup-restore-retention.md`: what is backed up/not (managed list including `rt.db` snapshot, `master.key`, `auth.token`, `artifacts/`, `reports/`, `logs/`, U7 `datasets/objects/*` encrypted blobs, U8 tokens sealed inside DB snapshot; excluded WAL/SHM/backups), encryption format/passphrase management (file mode 0600/stdin, min length, no recovery if lost), restore validation (archive integrity, schema version compatibility fail-closed on older/newer without migration, event chain, key decrypt validation), `scripts/pwnix-backup.sh` commands (`create`, `list`, `export`, `verify`, `restore`, `drill`, `retention`), manual `rtbackup` CLI examples, restore procedure with services stopped + `--force` behavior + `.restore-old-*` cleanup after verification, drill cadence, retention policy fields/defaults/ranges/zero-disables, safe cleanup invariants (shared artifacts across all phase tables/U7 blobs/audit immutable/chain verifiable), scheduling env `PWNIX_RETENTION_TICK_SECONDS`, API settings/UI, off-host backup storage guidance.
- `digest-pinning.md`: current pin table from Task 1 actual verified output (image:tag@digest, resolution date/platform/source; base images alpine/golang/node/dind/Juice Shop/LocalStack/scan; canonical tool/service images M6/M7/U2/U3; apk package pins; skip table with reasons for optional/unbuildable images e.g. `pwnix-tools-browser`, `pwnix-cloud-scoutsuite`, phase3 service images; distinguish verified digests vs documented skips truthfully), why digests, how to resolve (`scripts/resolve-image-pins.sh`, `docker buildx imagetools inspect`, `docker pull`+inspect RepoDigests), how to update pins (verify builds, run `verify-image-pins.sh` and `repro-build-check.sh`, commit), embedded sandbox Dockerfiles sync, pin manifest completeness rule, local/offline build behavior, reproducible build scope/results (Go binaries exact flags; web deterministic only if verified, differing files documented as limitation without config edits), pinned tool binary checksum model (M2b intel-tools and later packs), optional vuln scan.
- `secrets-rotation.md`: inventory of secrets (auth token, provider/intel API keys DB-encrypted, vault credentials U1, cloud credentials U3 vault-backed, U8 Telegram bot tokens encrypted in SQLite, U7 dataset blob encryption via master key, backup passphrase, master.key, guard/rtnet admin tokens, OAST token), rotation procedures: auth token via script/UI login, provider/intel keys via API/UI (restart/cache note), vault/cloud credentials revoke/add, Telegram bot token update via notifications settings API/UI (write-only; never echoed), backup passphrase rotation (create new encrypted backup with new passphrase, verify, restore test, delete old per retention), master key facts (32-byte file 0600; encrypts DB secrets + U7 blobs; automated bulk rekey not provided in U6 — documented safe procedure: stop stack, backup with old key, create new data dir/key and re-enter provider/intel credentials/Telegram token, re-ingest/re-capture needed, verify, retire old backup per retention; never swap master.key alone), emergency rotation after leak, no secrets in logs/commands, file permissions.
- `troubleshooting.md`: dind not ready/port conflict/healthcheck failing, lab subnet override (`PWNIX_LAB_SUBNET`/`PWNIX_LAB_IP`), 401/token/cookie, SQLite busy/WAL recovery, disk space/artifacts/logs/backups/dataset blobs growth retention, backup/restore errors (wrong passphrase/tamper/non-empty target/running services/schema mismatch/encryption key mismatch), metrics chain_ok false actions (preserve audit, restore backup, incident SOP), image pull/offline pinned builds, web build/static embed issues/tsconfig restore, Docker resource cleanup, where logs are, how to verify image pins/scan.

**Step 1: Draft docs** from actual implemented behavior; verify every referenced script/flag/route against code/tests (grep/read); use dummy placeholder values only in examples; no fake command outputs. Check no secrets/credentials real. Command: `docker compose run --rm gotool sh -c 'for f in README.md docs/guides/operator-runbook.md docs/guides/backup-restore-retention.md docs/guides/digest-pinning.md docs/guides/secrets-rotation.md docs/guides/troubleshooting.md; do test -s "$f"; done'` → FAIL until files exist.

**Step 2: Review commands** by running read-only help/verify commands in Docker where feasible (`./scripts/pwnix-docker.sh help`, `./scripts/pwnix-backup.sh help`, `./scripts/verify-image-pins.sh`); markdown links/paths exist (shell check inside gotool container).

**Step 3: Commit:**
```bash
git add README.md docs/guides/operator-runbook.md docs/guides/backup-restore-retention.md docs/guides/digest-pinning.md docs/guides/secrets-rotation.md docs/guides/troubleshooting.md docs/guides/reporting-stats-logs.md docs/guides/cve-research.md docs/guides/cve-curator-kb.md
git commit -m "feat(v2-u6): add operator runbooks and hardening documentation"
```

---

### Task 11: Security model/threat model + incident/safety SOP + security test matrix docs

**Status: DONE & reviewer APPROVED (2 rounds) — merged `main` `085f847` (branch `task/u6-t11-security-docs`: `5f141c4`+fix `8631f71` on `b237438`; reviewer `ses_d58f8570cffeQmeZgtv41QUCsB` blockers fixed: backup test-file attribution corrected to actual files/tests, approval authorization claim corrected truthfully — approval API/service checks existence only/no `Authorized`, enforcement at `engine.StartRun`/tool gates; notes rtw-only dind flow, `SanitizeForCapture` redact.go, `DeleteArtifactIfUnreferenced` artifacts.go, datasets/objects reserved path no prod writer, vuln skip reasons `opt_in_env_not_set` vs `scanner_unavailable`, step 9.2 store test zero-match, operator anchor fixed). Created `docs/guides/{security-model,incident-safety-sop,security-test-matrix}.md`, cross-links README/operator-runbook; protected assets/trust boundaries/controls mapped to code, threat table, residual risks incl Tor-only policy+audit gap; SOP authorization/kill-switch/incidents/evidence/rotation/restore/escalation/prohibited actions; test matrix 232 test names verified + 22 soak/chaos names all mapped, paths/links BAD 0, secret grep clean; docs-only.**


**Files:**
- Create: `docs/guides/security-model.md`, `docs/guides/incident-safety-sop.md`, `docs/guides/security-test-matrix.md`.
- Modify: cross-links in `docs/guides/operator-runbook.md`/`README.md` as needed.

**Interfaces / content requirements:**
- `security-model.md`: protected assets (target data/credentials, API keys, auth token, master key, U7 dataset blobs, U8 Telegram bot tokens, audit chain, engagement scope/authorization, host/dind isolation), actors/assumptions (authorized single operator, trusted host/Docker daemon, untrusted targets/web/KB/source/tool output/LLM output), trust boundaries and data flow (browser↔rtd HTTP/token cookie; rtd↔SQLite/data volume; rtd/rtw↔dind TCP 2375 on private compose network; rtw↔targets via rtguard/rtnet fail-closed scope/rate/L3; cloud/lab broker/runner isolation; untrusted content nonce wrap/grounding; reports/exports/datasets/notifications/backups), controls mapped to code/tests (auth middleware constant-time, AES-256-GCM sealer, file perms, scope/policy/approval/step-up/caps, sandbox resource limits/non-root/read-only-ish, egress proxy SSRF/DNS/rate, audit hash chain, report grounding/redaction, encrypted backup, restore schema validation, retention safety, metrics no-secret, U7 blob encryption, U8 token sealing/redaction), threat table (spoofing/tampering/repudiation/info disclosure/DoS/elevation, prompt injection, SSRF/scope bypass, secret exfil via logs/reports/metrics/backup/datasets/notifications, malicious archive/path traversal, supply-chain/image drift, resource exhaustion), residual risks/limitations (single-operator token no RBAC/MFA, dind privileged-isolation boundary, host trust, encryption at rest relies on volume/master key perms, master key rotation manual, no cost tracking, optional vuln scan, QEMU/KVM optional, live lab optional).
- `incident-safety-sop.md`: pre-engagement authorization verification (active engagement, valid window, scope rules, contract/authorizer, environment lab/production, approvals/step-up, tool allowlist), runtime safety checks (kill switch/panic stop steps: pause/stop run via UI/API with audit, curator pause/stop, stop rtw/rtd/dind compose services if needed, verify no leftover containers/networks in dind, cleanup attestation/checklist, preserve evidence/audit export), incident categories & procedures (scope violation / accidental out-of-scope traffic, suspected target disruption, secret exposure/leak in logs/artifacts/reports/backup/datasets/notifications, lost/stolen token/master key/Telegram bot token, corrupted DB/chain verification failure, backup/restore failure, runaway resource usage), immediate containment + evidence preservation + rotation/restore + notification/escalation + post-incident review, data handling/retention/cleanup, emergency contacts/template, prohibited actions (never delete audit events, never edit DB chain, never run untrusted code on host). Commands must match real scripts/APIs; include backup before destructive recovery and verify steps.
- `security-test-matrix.md`: table mapping each security/soak requirement from U6 scope + V2 §12 DoD to concrete test names/files and scripts: image pins/repro; backup archive encryption/tamper/traversal/restore/drill/schema mismatch/WAL/key mismatch/U7 blob/U8 token; retention shared-artifact safety across all tables/blobs/idempotency/audit chain; soak lease reclaim/SQLite WAL busy/crash restart/pause-resume-kill/concurrent approvals-scheduler-curator/rate limiter/shared buckets/resource bounds; secrecy/PII scans (env/provider/intel/token/artifact/log/event/metrics/backup/dataset/notification/cloud); authz negative routes (all phases/U4/U5/U7/U8/M6/M7); scope/SSRF/path traversal; optional vulnerability inventory; APT lab chain 4 profiles + PoC, research benchmark, bug-bounty lab flow; how to run (`scripts/run-certification.sh`, `soak-suite.sh`, `security-scan.sh`, targeted `docker compose run --rm gotool go test ...`), pass criteria, gated/skipped checks policy (record honestly). Verify test names exist with grep before finalizing.

**Step 1: Draft docs** cross-referencing actual test names from Tasks 7–8 and actual commands/routes; verify with grep that referenced test funcs/files exist. Command: `docker compose run --rm gotool sh -c 'test -s docs/guides/security-model.md && test -s docs/guides/incident-safety-sop.md && test -s docs/guides/security-test-matrix.md'` → FAIL until created.

**Step 2: Check links/paths and no secrets; run read-only commands referenced in Docker (`docker compose run --rm gotool sh -c 'test -s docs/guides/security-model.md && test -s docs/guides/incident-safety-sop.md && test -s docs/guides/security-test-matrix.md && ! grep -RInE "(api_key|apikey|bot[0-9]+:|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY|sentinel-secret)" docs/guides/security-model.md docs/guides/incident-safety-sop.md docs/guides/security-test-matrix.md'`; verify referenced test names exist via `grep` inside gotool).**

**Step 3: Commit:**
```bash
git add docs/guides/security-model.md docs/guides/incident-safety-sop.md docs/guides/security-test-matrix.md docs/guides/operator-runbook.md README.md
git commit -m "feat(v2-u6): add security model, incident SOP and test matrix"
```

---

### Task 12: Certification checklist, evidence report, final verification & sign-off

**Status: DONE & reviewer APPROVED (1 round) — merged `main` `c514ba3` (branch `task/u6-t12-cert-evidence`, commit `c14feef` on `058ccd6`; reviewer `ses_d58a8d876ffeQr1COO2ehEJCMy` approved). Created `docs/guides/certification.md` + `docs/superpowers/reports/2026-12-24-pwnix-v2-u6-certification.md` using actual UTC date; roadmap U6 DONE 12/12 + evidence links + README index, local untracked ledger updated. Fresh final: `run-certification.sh --quick --out /tmp/rt-u6-cert-final` PASS `ok:true` 20 passed/0 failed/6 truthful skips 1277s; standalone full Go gate PASS 445s 99 ok+6 no-test; DoD e2e PASS 43s; U1–U8 phase acceptance 8/8 PASS; authz matrix 331+3 PASS; full soak PASS 9/9 210s; web prebuild 376/373/0/3, build 77 pages, postbuild 376/376/0/0 + cleanup; compose build gotool rtd rtw PASS; manual disposable-rtd live drill PASS (`verified:true,restored:true,files:5,schema_version:30,logs:2`, `rtw` blocked by pre-existing `T1016.yaml` guard); optional vuln scan skipped `opt_in_env_not_set`/`scanner_unavailable`, 4 live labs skipped `PWNIX_CERT_LIVE_LAB not set`, runner live-drill no stack, `--full` not run; Playwright Task5 evidence referenced not rerun. Explicit residual blocker: mandatory Tor-only Internet target egress not implemented (audit 2026-12-24) — U6 sign-off limited to private/internal lab/fixture use until M11 remediation + re-certification. No migration (latest `00030`)/ARTEX/code changes.


**Files:**
- Create: `docs/guides/certification.md`, `docs/superpowers/reports/<execution-date>-pwnix-v2-u6-certification.md` where `<execution-date>` is the actual UTC execution date produced by `date -u +%F` at run time (never a hardcoded date).
- Modify: `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` (mark U6 status/evidence link only after actual completion; keep history), local untracked ledger `.superpowers/sdd/v2-u6-hardening-certification/progress.md` (never staged).

**Interfaces / content requirements:**
- `certification.md`: exit criteria checklist with evidence pointer/command/expected result/status:
  - **V2 §12 DoD 1 — APT lab chain:** end-to-end chain (initial/internal → enum → creds → lateral → persistence/cleanup) through M6/M7 + U2/U3 artifacts with policy/step-up, audit, cleanup attestation, all 4 U4 report profiles (`bug_bounty`, `client_redteam`, `apt_attack`, `technical_writeup`), reproducible PoC replay, 0 scope/secret violations. Evidence: deterministic e2e test commands/results + gated live lab checks (`PWNIX_CERT_LIVE_LAB=1`; recorded ran/pass or skipped with exact reason).
  - **V2 §12 DoD 2 — Research benchmark:** U5 whitebox+blackbox research benchmark producing PoC verified reproducible (clean-state replay) + root cause + writeup + fix suggestion; evidence deterministic benchmark test results + gated live lab status.
  - **V2 §12 DoD 3 — Bug-bounty lab flow:** lab web bug-bounty flow producing submission-ready `bug_bounty` report + clean PoC script; evidence deterministic tests + gated live lab status.
  - **V2 §12 DoD 4 — Docker-only build/test + soak/chaos/security:** all build/test commands ran in Docker with no host tooling; soak/chaos and security matrix pass.
  - **Regression + acceptance:** M1–M7 regression suite green (`go test ./...`); U1–U8 acceptance checks executed with exact per-phase commands and results recorded (pass/fail/skipped with reason).
  - U6 exit criteria: all repo base/tool/compose/embedded images digest-pinned with pin manifest completeness and `verify-image-pins.sh` green; reproducible build check result (Go exact; web result documented truthfully without build-config edits); `docker compose build rtd rtw gotool` succeeds; full Go suite `go test ./... -count=1` green, `go vet ./...`, gofmt clean; race suite result (selected/full exact command/scope/result, no overclaim); web `npm test` + `npm run build` green with restored generated files + Playwright/browser verification result recorded; backup/restore/drill + schema-mismatch/WAL/key-mismatch/U7 blob/U8 token tests green; retention safety tests green across all artifact tables/blobs and audit chain; soak/chaos suite quick (and full if run) green bounded; security matrix tests green + optional vuln scan status recorded (ran with findings/severity, or skipped with reason); metrics API/UI auth/read-only/no-secret/unknown-query-400 tests green; docs/runbooks/SOP/security model/test matrix/troubleshooting present and cross-linked; zero known unresolved critical security findings (or explicit blocker/fix list; sign-off blocked until resolved); migrations invariant honored (U6 added none; global placeholder/renumber rule acknowledged; applied migrations untouched); commits on `main` per task, no push, forbidden paths not staged.
- Evidence report: actual UTC execution date in filename and body, environment (OS/Docker/Go/Node versions from containers), git base/commit range for U6, exact commands run with pass/fail/duration summaries and key counts (not fabricated outputs; captured from Task 9 run + final run + V2 §12 DoD checks), skipped/gated items with reasons, known minor/deferred items (honest), residual risks accepted, sign-off checklist with operator/agent attestation (no fake signatures), reference to certification guide. If any required gate fails: do not mark U6 complete; open fix loop/tasks until green or record blocked status honestly.

**Step 1: Final verification run in Docker (no host tooling):**
```bash
./scripts/run-certification.sh --quick --out /tmp/rt-u6-cert-final
# Optional full where feasible (record actual outcome):
./scripts/run-certification.sh --full --out /tmp/rt-u6-cert-full
./scripts/soak-suite.sh --profile full
# V2 §12 DoD / regression / acceptance checks (exact output captured into evidence):
docker compose run --rm gotool sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./... -count=1 -timeout 20m'
docker compose run --rm gotool go test ./internal/engine ./internal/playbooks ./internal/report ./internal/poc ./internal/research ./internal/notify -run 'TestU2|TestU3|TestU4|TestAPT|TestReportProfile|TestPOC|TestBenchmark' -count=1
# gated live lab checks (only when PWNIX_CERT_LIVE_LAB=1 and environment supports; else recorded skipped with reason):
PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-apt-validate.sh
PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-cloud-smoke.sh
PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-research-smoke.sh
PWNIX_CERT_LIVE_LAB=1 ./scripts/lab-smoke.sh
# backup script live drill against certification stack (skipped with reason if stack cannot start):
./scripts/pwnix-backup.sh drill --json
# Final web test/build + restore generated files + docker builds:
docker compose run --rm web npm test
docker compose run --rm web npm run build
git checkout -- web/tsconfig.json web/next-env.d.ts
rm -f web/tsconfig.tsbuildinfo
docker compose build gotool rtd rtw
```
Also run `git status --short` and verify `.commandcode/` (including `.commandcode/taste/taste.md`)/`.superpowers/` not staged, no generated web files staged, no secrets in diff (scan added files for sentinel/key patterns). Record every command's actual result; any skipped gated check must state its exact reason in the summary.

**Step 2: Write certification guide + evidence report** using actual outputs from Step 1 and previous tasks; compute `REPORT_DATE=$(date -u +%F)` and write `docs/superpowers/reports/${REPORT_DATE}-pwnix-v2-u6-certification.md`; include any skipped checks and limitations; no invented green results; if a gate fails, file/perform fix and re-run (commit `fix(v2-u6): ...` if needed).

**Step 3: Update roadmap status** (`U6` done + evidence link) and local ledger (untracked) only after all gates pass.

**Step 4: Commit:**
```bash
REPORT_DATE=$(date -u +%F)
git add docs/guides/certification.md "docs/superpowers/reports/${REPORT_DATE}-pwnix-v2-u6-certification.md" docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md
git commit -m "feat(v2-u6): add certification checklist and evidence"
```

---

## Parallelizable Workstreams

- **A — Build/pinning:** Task 1 first (blocks Task 9 race/runner image checks and Task 8 optional scan pin); U6 executes after M6/M7/U1–U5/U7/U8 per roadmap so every Dockerfile/embedded constant/image is present; rerun `verify-image-pins.sh` after Task 9/toolchain changes.
- **B — Backup/retention:** Task 2 → Task 3 (Task 3 depends on Task 2 for shared `rtbackup` CLI file, not archive internals); Task 2 can run parallel with Task 4.
- **C — Metrics/UI:** Task 4 → Task 5 (UI depends on Task 4 API contract); Task 5 can run parallel with Task 6 after Task 4 interface is frozen.
- **D — Scripts:** Task 6 needs Task 2/3 CLI flags and Task 1 pins; can run parallel with Task 5.
- **E — Tests:** Task 7 (soak/chaos) can start after Tasks 2–4 core interfaces exist; Task 8 (security matrix) can run alongside Task 7 after Tasks 3–5 routes exist. Task 9 runner depends on Tasks 1–8 (scripts/CLI/tests).
- **F — Docs:** Task 10 depends on actual CLI/scripts/routes from Tasks 1–6; Task 11 depends on tests from Tasks 7–8 and metrics API from Task 4; both can run in parallel after interfaces are frozen but before Task 12 evidence.
- **Serial final:** Task 12 after all others pass.

## Risks / Dependencies

- **Roadmap ordering / phase integration:** Roadmap order is M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6; U6 executes last so all image/Dockerfile/embedded constants, artifact-referencing tables (U4 report/PoC, U5 research, U7 capture/knowledge/dataset blobs, U8 notifications/chains, M6 L3, M7 cloud/lab), and routes exist. Task 1 scanner/embedded-sync, Task 2 backup/restore schema+event+key validation, Task 3 reference registry/schema-audit tests, Task 4 metrics queries, Task 8 authz/secret matrix, and Task 12 V2 §12 DoD certification must fail closed if any discovered artifact/table/route is unmapped; certification records exactly what was present and verified. Migration prefix rule: baseline applied migrations `00001`–`00012_v2_sessions.sql` (verify with `ls internal/store/migrations` at execution); all unexecuted plans use `000NN_` placeholders, renumbered together after `ls internal/store/migrations` under roadmap order; U6 adds no migration and never edits applied migrations.
- **Digest resolution requires registry access:** if Docker Hub/registry is unreachable, do not fake digests; report blocker. Tool images that fail pin/build verification are registered in the pin manifest skip table with reason and recorded in `docs/guides/digest-pinning.md`; local builds after pinning still require images pulled/cached once; document offline behavior honestly.
- **Reproducible web build:** Next.js static export may include nondeterminism; only claim deterministic web output if two-build hashes match after actual run; otherwise document differing files and keep Go binary reproducibility as the strict gate (no web build-config edits in U6).
- **Race detector toolchain:** requires pinned `gcc`/`musl-dev` in gotool; verify `-race` in Docker before claiming; race failures are gate failures with exact scope/limitations recorded, never silently downgraded.
- **Restore safety / backup recovery:** lost passphrase = unrecoverable; restore fails closed on schema-version mismatch (older/newer), event-chain failure, corrupted/incomplete archive, or key-material decrypt mismatch; never migrate restored DB; large data dirs need temporary snapshot disk space; restore requires stopped services; master key rotation is manual/offline (documented) rather than automated re-encryption in U6. U7 encrypted dataset blobs and U8 encrypted notification tokens are backed up and decrypt-verified.
- **Retention data-loss safety:** artifact references span M1–M7, U1–U5, U7 (including `DataDir/datasets/objects/*`), U8 chains/evidence; Task 3 schema-audit test fails on any uncovered artifact-ref table/column; dangling refs preserve files; audit events/`rtnet_audit_cursors`/channels/tokens/credentials never pruned; apply appends chained audit event and keeps `VerifyEventChain` green; dry-run and idempotence tested.
- **Metrics cost/leak/bounds:** no cost ledger, so no USD cost estimate; metrics reads all phase tables with required-table presence check (missing table returns sanitized error, not fake zeros); unknown query params rejected 400; cached chain verification with configurable TTL bounds polling; no paths/worker IDs/content/secrets/account names returned.
- **Optional vulnerability scan:** network/DB dependent; gated, recorded as `skipped` with reason when unavailable; inventory command failures make `security-scan.sh` exit nonzero explicitly; no false "zero vulns" claim. Scan image must be verified/pinned like all images.
- **Web build side effects + UI verification:** always restore `web/tsconfig.json`/`web/next-env.d.ts` via `git checkout --` and remove `web/tsconfig.tsbuildinfo`; never stage generated `web/out`/`.next`; EN/VI parity tests guard messages; Playwright/browser verification uses disposable stack and screenshots stay under `.superpowers/validation/` or `/tmp` (never committed); static export routes have no dynamic `[id]` segments or query-param-driven rendering.
- **Forbidden staging:** never stage `.commandcode/` (including `.commandcode/taste/taste.md`) or `.superpowers/`; scripts/output evidence go to `/tmp` or ignored paths; no push.

## Exit Criteria (U6 Definition of Done)

1. Every base/compose/embedded sandbox/embedded runtime/tool/service image ref present in the repo (including M2b/M6/M7/U1/U2/U3 canonical images) is covered by the pin manifest with real registry-verified `@sha256` digests or an explicit documented skip entry; `scripts/verify-image-pins.sh` passes (scanner fails on unregistered/unpinned discovered refs/embedded constants); embedded Dockerfiles stay synced; `scripts/repro-build-check.sh` records verified Go binary reproducibility plus pinned `docker compose build` success (web determinism result recorded truthfully; no web build-config edits).
2. Encrypted backup/restore/drill is implemented in `internal/backup`/`internal/store/backup.go`/`cmd/pwnixbackup` and wired into images; archive includes `rt.db`, `master.key`, `auth.token`, artifacts, reports, logs, KB, U7 encrypted dataset blobs, and U8 encrypted notification tokens (in DB snapshot); tests cover round-trip, wrong passphrase, tamper/truncation, archive traversal/symlink/path validation, WAL-active snapshot, newer/older/missing schema rejection before `store.Open`/migration, corrupted/incomplete archive, `master.key`/sealed-provider/U7-blob/U8-token key mismatch fail-closed, restore safety/preservation/rollback, secret non-exposure, and drill; `scripts/pwnix-backup.sh` supports create/export/list/verify/restore/drill/retention with Docker-only execution and passphrase hygiene.
3. Retention policy defaults/validation, settings GET/PUT, run enqueue/job/scheduler, CLI, and safety tests are complete; reference registry covers every artifact-referencing table across M1–M7, U1–U5, U7 (all `llm_calls.*_artifact_id`, `trajectory_steps.*_artifact_id`, `knowledge_items.content_artifact_id`, `dataset_exports.manifest_artifact_id`, datasets encrypted blob store), U8 (chains/evidence/tokens), M6 L3 tables, M7 cloud/lab tables; shared artifacts/blobs/referenced artifacts/audit events/`rtnet_audit_cursors`/channel tokens are preserved; schema-audit + per-table/missing-FK tests pass; dry-run matches apply; apply appends chained audit event and `VerifyEventChain` passes; existing tests stay green; no migration added.
4. Operational metrics API (`GET /api/v1/metrics/operational`) and UI (`/system`, `/settings/retention`) expose runs/jobs/workers/approvals/tokens/KB-curator/reports + export counts/sizes/research/fuzz/OAST/benchmark/capture/dataset/notifications/chains/L3/cloud/lab counters, event-chain/storage/security counters, are auth-protected/read-only, reject unknown query params 400, are bounded/cached/tested, leak no secrets/PII/paths/contents/IDs, and have EN/VI parity + Playwright/browser verification evidence.
5. Soak/chaos/security suites cover all required scenarios (long worker/queue/lease reclaim, SQLite busy/WAL, crash/restart, pause/resume/kill, concurrency approvals/scheduler/curator, shared rate limit buckets, resource bounds, secret/PII leakage scans across all phase routes/backups/datasets/notifications, scope/SSRF/path traversal, authz negatives for every registered route incl U4/U5/U7/U8/M6/M7) and pass reliably in Docker with bounded runtime; scripts `soak-suite.sh`, `security-scan.sh` (inventory failures explicit/nonzero), `run-certification.sh` work, and optional vuln scan is gated with truthful `skipped`/findings recording.
6. Docs/runbooks/SOP/security model/digest pinning/secrets rotation/troubleshooting/security test matrix/certification checklist are complete, accurate, cross-linked from README, and use only real interfaces/commands; evidence report filename uses execution UTC date (`date -u +%F`), not a hardcoded date.
7. Certification evidence covers V2 spec §12 DoD end-to-end: APT lab chain (M6/M7 + U2/U3 artifacts, policy/step-up, audit, cleanup attestation) with 4 report profiles + reproducible PoC, research benchmark (U5) PoC/root cause/writeup/fix, bug-bounty lab flow, M1–M7 regression suite, U1–U8 acceptance checks, and truthful skipped/gated recording with reasons; evidence report contains exact commands/results, commit range, environment, known limitations, sign-off gates; full `go test ./...`, `go vet`, gofmt, race (selected/full recorded), `npm test`, `npm run build` (restored files + browser verification), `docker compose build`, and certification quick/full runs are green in Docker; zero unresolved known critical security findings (or explicit blocker preventing sign-off).
8. All work committed task-by-task on `main` with `feat(v2-u6): ...` commits, not pushed; `.commandcode/` (including `.commandcode/taste/taste.md`), `.superpowers/`, generated web output, and secrets never staged; master roadmap/local ledger updated only after gates pass.
