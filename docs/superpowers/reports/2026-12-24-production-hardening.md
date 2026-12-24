# Production Hardening — Acceptance Report

**Date:** 2026-12-24 (UTC) · **Branch:** `main` · **Reviewer:** Claude (CLI implementer)

This report records the actual outcomes of the Production Hardening workstream
(Tasks 1–14) on top of the U6/V3/V4/V5 baseline. Results are reported truthfully:
gates that could not run in this environment are marked **SKIP** with a reason,
not as green.

## Environment

- Verification is **Docker-only**, serialized through the project docker lock,
  using the `rt-research-wt-u6-t6-gotool:latest` image with persistent
  `rt-research-go-mod` / `rt-research-go-build` volumes (never `-e GOCACHE=/tmp`).
- No live production stack, no dind-backed disposable stack, and no web/npm
  toolchain were available in this environment; checks needing them are SKIP.

## Tasks

| Task | Area | Merge | Status |
|------|------|-------|--------|
| 1–2 | Baseline + config/readiness/bootstrap | `ead871f`+`9a0d248`, `3505fa5` | DONE |
| 3 | Graceful shutdown / lease drain | `39240f3` | DONE |
| 4 | Upgrade preflight / migration / rollback | `71312cc` | DONE |
| 5 | Backup / restore / DR drills | `c545cac` | DONE |
| 6 | ATEC evidence export + custody | `2c23b1a` | DONE |
| 7 | Master-key rotation + evidence rekey | `2b18634` | DONE |
| 8 | Observability metrics / alerts / SLO / logs | `9e32ee0` | DONE |
| 9 | Capacity benchmarks + budgets | `3cf35e3` | DONE |
| 10 | Chaos / failure-injection drills | `19ef8ad` | DONE |
| 11 | SBOM + release readiness policy | `c81a63d` | DONE |
| 12 | Offline / air-gap + deployment boundary | `2658908` | DONE |
| 13 | Integrity + retention verification | `ca7e77c` | DONE |
| 14 | Runbooks + acceptance evidence (this report) | — | DONE |

Tasks 9–13 were implemented as one parallel batch (five subagents writing
task-local files in isolated worktrees) with Claude serializing the Docker gate
and the merges; wiring + fixes in `b4ce2ce`, docs in `287291b`.

## Gate results

| Gate | Result | Evidence |
|------|--------|----------|
| `go build ./...` | **PASS** | full-suite gate at `287291b` |
| `go vet ./...` | **PASS** | same |
| `gofmt -l .` | **PASS** (empty) | same |
| `go test ./internal/... ./cmd/... -count=1 -timeout 30m` | **PASS** (TESTRC=0, 0 FAIL) | `/tmp/t13b.log` run |
| `bash -n scripts/*.sh` | **PASS** | same gate |
| `pwnixops alerts check` | **PASS** | rules reference only live exposition metrics |
| `pwnixops capacity --profile quick` | **PASS** (runs; measured numbers only) | `scripts/run-production-readiness.sh` |
| `pwnixops release-check` | **PASS** (fail-closed; expired/malformed allowlist blocks) | unit tests |
| `pwnixops verify-integrity` (fixture) | **PASS**; tamper detection confirmed | `TestIntegrityDetectsTamperedArtifactAndChain` |
| `web npm test` / `npm run build` | **SKIP** | no web toolchain in this environment |
| Live readiness / drain / upgrade-rollback | **SKIP** | no live stack; run the `ops-*.sh` wrappers against a disposable project |
| Backup / DR drill (live) | **SKIP** | needs a running stack + passphrase; scripts verified by `--help`/`bash -n`/contract tests |
| Chaos drills (live) | **SKIP** | need a disposable dind stack; invariant unit-tested |
| Race detector (`-race`) | **SKIP** | CGO-disabled image; run on a CGO-enabled host |

## ATEC class-boundary evidence

- Operator-secret sentinel: **absent** from exposition, metrics, SBOM, capacity,
  release and integrity reports — all emit counts/booleans only.
- Target evidence: present and **encrypted at rest** (RTENC1 blobs / sealed
  artifacts); `verify-integrity` samples decrypt and confirms ciphertext +
  plaintext SHA-256 match; the custody hash chain is append-only.
- Retention: `verify-retention` runs the U6 planner dry-run and confirms cited
  evidence/artifacts/datasets/backups/logs are preserved (`skipped_referenced`).

## Known limitations

- Live-stack, web and race gates are SKIP here (see table); each has a documented
  command to run where the environment supports it.
- Capacity RSS is a Go-runtime proxy (`runtime.MemStats.Sys`), not a cgroup
  limit; container limits are reported as `unknown` unless measured inside the
  gotool container.
- Evidence purge is performed by the pre-built `evidence.Service.Purge` (retention
  / legal-hold enforced); not re-implemented in this workstream.

## Rollback

Production rollback is the U6 backup + the Task-4 upgrade/rollback path: stop
services, restore the latest verified archive (`scripts/ops-dr.sh`), and redeploy
the previous pinned image set. Key rotation is reversible only by restoring the
pre-rotation backup (services stopped, fresh backup first — see
[evidence-custody](../../guides/evidence-custody.md)).

## Sign-off

Production Hardening Tasks 1–14 are complete and merged to `main`. The Go build,
vet, gofmt and full test suite pass in Docker with zero failures. Offensive
workstreams (M8–M11, OWASP Phase 2) remain owned by the offensive implementer and
are out of scope for this report.
