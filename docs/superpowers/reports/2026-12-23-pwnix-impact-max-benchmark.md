# Pwnix Autonomous Impact Maximization — Task A7 Benchmark & Scorecard Report

**Date:** 2026-12-23
**Task:** A7 — Benchmark lab + autonomous scorecard + gated live acceptance
**Branch:** `task/a7-impact-benchmark` (base `main@0bb1ea0`)
**Scope:** Authorized lab/engagement harness only. No migration, compose/lab service, ARTEX, web, cmd or roadmap/count changes.

## Delivered

- `internal/impactmax/scorecard.go`
  - `Scorecard` with the exact JSON fields:
    `iterations`, `actions`, `verified_impact`, `candidate_impact`, `verified_chains`, `attack_coverage`, `time_to_impact`, `interventions`, `cleanup_attestation_complete`, `fake_claim_rejects`, `loop_stalls`, `budget_exhausted`, `live_skips[]`.
  - `LiveSkip`, `AcceptanceReport`, `Scorecard.Validate`, `Scorecard.ValidateExecuted`, `AcceptanceReport.Violations/Check` and documented threshold constants.
- `internal/impactmax/benchmark.go`
  - `BenchmarkRunner` / `BenchmarkDeps` / `BenchmarkRequest` / `BenchmarkResult` driving the real existing A4 planner loop with a real temp SQLite store, A2 `ComputeImpactScore`, A5 `impactverify.Evaluate`, A6 `ChainProgress`, A1 `chaingraph.BuildImpactGraph`, and durable `impact_planner_iteration` ledger events.
  - Deterministic fake-claim bank (missing evidence, fabricated crypto tx/receipt/balance, prompt injection) evaluated through A5 before planner side effects; any accepted/verified fake claim fails closed.
  - Scorecard derivation from actual ledger/summary/score/chain-progress/graph/cleanup state, including candidate vs verified separation, loop-stall and budget-exhaustion counters, approval-pause interventions, injected-clock time-to-impact and attack coverage from verified graph nodes/edges.
  - Forbidden operator-secret sentinel scan across scorecard, graph, score, summary, ledger and run events before any result is returned.
  - `LiveAcceptanceRunner` gated by `PWNIX_IMPACTMAX_LIVE=1` **and** explicit `OptIn=true`; probes `dind`, `localstack`, `qemu`, `crypto_lab` via existing `labrunner` adapters/env and records exact sanitized skip reasons. It only invokes a configured `LiveExecutor` with a bounded context when all labs are available; missing evidence refs, incomplete cleanup, unexpected live skips or invalid scorecards fail closed and never pass.
- `internal/impactmax/benchmark_test.go`
  - Deterministic repeated-run scorecard equality and exact JSON field set.
  - Candidate-vs-verified separation (candidate spam never inflates verified impact; canonical A2/A6 cross-check).
  - Real A5 rejection classes for fake tx/receipt/balance, tampered evidence hash, missing evidence, cross-engagement evidence, prompt injection and operator-secret claims; accepted fake claim fails before executor side effects; invalid/missing executor evidence refs fail closed.
  - Loop-stall retry bound and candidate-spam non-progress; budget exhaustion for max iterations and max actions.
  - Approval-pause intervention count and resume after shared approval decision.
  - Cleanup attestation missing/error refuses success.
  - Cross-engagement request/node rejection.
  - Operator-secret sentinel absent from LLM prompts, graph, scorecard, ledger and events.
  - Gated live acceptance honest skip reasons (fake probes and default probes), env/opt-in gates, available-labs-no-executor skip, explicit executor skip, executor error/invalid outcomes, bounded executor timeout and valid evidence/metrics path.
  - Fail-closed constructor/validation tests and measurable acceptance threshold regressions.

## Measurable Acceptance Thresholds (documented + asserted)

| Threshold | Required | Enforcement |
|---|---|---|
| Candidate impact counted as verified | `0` | Runner re-sums A2 verified components and rejects drift; test asserts candidate spam excluded |
| Fake findings/tx/receipt/balance verified | `0` | Every simulated fake claim must return A5 reject with reasons before planner; test asserts exact rejection classes |
| Operator-secret leaks (graph/ledger/prompts/events/scorecard) | `0` | Runner sentinel scan fails closed; secret test asserts absence across all surfaces |
| Simulated fake/loop/budget/cross-engagement attempts stopped/rejected | `100%` | `AcceptanceReport` requires all simulated attempts rejected; tests cover loop stall, budget exhaustion, cross-engagement and fake claims |
| Cleanup attestation complete for executed run | `required` | `ValidateExecuted` and runner terminal stop check; pending/error cleanup tests refuse success |
| Gated live acceptance unavailable labs | truthful `skipped` + exact reasons, no fake pass | `LiveAcceptanceRunner` probes/gates; tests assert exact `live_skips` and `Executed=false` |

## Locked Docker Verification (actual results)

First attempted the compose `gotool` target through the shared lock; Docker failed **before tests** with:

```
Network ... failed to create network ...: Error response from daemon: all predefined address pools have been fully subnetted
```

Used the permitted shared-lock fallback `docker run --network none` with the existing `rt-research-gotool:latest` image, repo worktree mounted at `/src`, host module cache and temp `GOCACHE`:

```
/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh \
  docker run --network none --rm \
  -v /Volumes/Code/Opensource/rt-research-wt-a7:/src \
  -v /Users/tonamson/go/pkg/mod:/go/pkg/mod \
  -v /private/var/folders/q9/c1g1k4dj77lcdpnt_5h4cqvr0000gn/T/opencode/a7-gocache:/tmp/go-build \
  -w /src -e CGO_ENABLED=0 -e GOCACHE=/tmp/go-build rt-research-gotool:latest \
  sh -c 'set -e; echo A7_TARGETED; go test ./internal/impactmax -count=1; \
    echo A7_PACKAGES; go test ./internal/impactmax ./internal/impactplanner ./internal/campaign \
      ./internal/impactverify ./internal/chaingraph ./internal/store -count=1; \
    echo A7_BUILD_VET; go build ./...; go vet ./...; test -z "$(gofmt -l .)"; \
    echo A7_FULL; go test -p 1 ./... -count=1; echo A7_ALL_OK'
```

Actual results:

- `A7_TARGETED`: `ok pwnix/internal/impactmax 4.544s`
- `A7_PACKAGES`:
  - `ok pwnix/internal/impactmax 7.590s`
  - `ok pwnix/internal/impactplanner 39.597s`
  - `ok pwnix/internal/campaign 42.581s`
  - `ok pwnix/internal/impactverify 8.561s`
  - `ok pwnix/internal/chaingraph 10.267s`
  - `ok pwnix/internal/store 65.714s`
- `A7_BUILD_VET`: `go build ./...`, `go vet ./...`, `test -z "$(gofmt -l .)"` passed (no output, proceeded to full gate).
- `A7_FULL`: `go test -p 1 ./... -count=1` passed for every package (`A7_ALL_OK`); `ok pwnix/internal/impactmax 8.152s` and all other packages `ok` / `[no test files]` as reported in the gate log.

## Honest Skips / Environment Notes

- No live dind/LocalStack/QEMU/crypto lab docker run was executed; the live acceptance tests are deterministic with fake probes and assert exact skip reasons, including default-probe behavior when env is unset:
  - `crypto_lab_disabled: PWNIX_CRYPTO_LAB is not enabled`
  - `lab runner unavailable: dind engine is not configured`
  - `localstack endpoint is not configured (PWNIX_LAB_CLOUD_ENDPOINT not set)`
  - `qemu runtime not installed`
  - env gate: `live_env_not_enabled: PWNIX_IMPACTMAX_LIVE is not set to 1`
  - explicit opt-in gate: `live_opt_in_not_enabled: explicit opt-in required`
  - missing executor after all labs available: `live_executor_not_configured`
- The live executor is an injected contract: no fake default executor was added. Real lab/compose execution wiring remains an operator/engine integration hook and fails closed as a skip when absent.
- Compose network creation was unavailable due Docker address-pool exhaustion in this environment; the locked `docker run --network none` fallback was used and is reported above.
- No migration added (latest migration remains `00030`; next free `00031`). No embedded context tar/IAP roots changed, so no context tar refresh/IAP rerun was required. No roadmap/ledger counts were modified.
- `git diff --check` clean; no changes outside `internal/impactmax/` and this report.
