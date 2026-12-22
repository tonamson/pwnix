# ARTEX Parity Priority 2 — Tasks 4–6 Implementation Report

> **Status: Implemented on branch `feat/artex-bash-gate-runner` pending independent
> review and merge (NOT merged).** Base: `main@2066cd9` (Tasks 1–3 merged).
> Roadmap counts and the shared progress ledger are intentionally untouched until
> reviewer approval and merge.

## Scope

Tasks 4–6 of the approved plan
`docs/superpowers/plans/2026-12-22-pwnix-bash-argv-gate.md`:

- Task 4: `cmd/pwnix-argv-runner` + `internal/argvrunner` no-shell structured
  runner; sandbox image build context/asset integration (`pwnix-argv-runner`,
  `openssl` CLI, `/work/out`) with existing hardening unchanged.
- Task 5: disabled-by-default `gated_bash` manifest, strict catalog validation,
  generic `BuildArgs` gate refusal, policy-aware worker tool exposure, executor
  policy-manifest validation fix, real-manifest approval/staging tests.
- Task 6: Gate/parser bypass corpus + fuzz tests, runner fuzz/concurrency/limits/
  cancel/FIFO tests, real-store fake-sandbox executor integration, env-gated real
  dind sandbox integration test, user guide, plan status/report notes.

No ARTEX code, dependencies, schemas, or tests were copied. No migration was
added or edited. Embedded IAP build context roots were unchanged.

## Commits

- `3fc8783` — `feat(argvgate): add no-shell structured runner and sandbox image integration`
- `9ba79e8` — `feat(argvgate): add disabled-by-default gated_bash manifest and routing`
- `210c3e1` — `feat(argvgate): add bypass corpus runtime gates docs and acceptance`
- Review follow-up fixes (blockers 1–3 + cheap notes): current branch HEAD commit (see `git log -1`); no amend, no push/merge.

## Files

- Added: `cmd/pwnix-argv-runner/main.go`
- Added: `internal/argvrunner/{runner.go,runner_linux.go,runner_other.go,runner_test.go,fuzz_test.go,gate_compat_test.go,concurrency_test.go,limits_test.go,cancel_test.go,redirect_linux_test.go}`
- Added: `internal/toolcatalog/manifests/gated_bash.json`
- Added: `internal/toolcatalog/gated_bash_test.go`
- Added: `internal/argvgate/{gated_bash_manifest_test.go,security_test.go,fuzz_test.go}`
- Added: `internal/engine/gated_bash_exposure_test.go`
- Added: `internal/toolexec/gated_bash_integration_test.go`
- Added: `internal/sandbox/gated_bash_docker_test.go`
- Added: `docs/guides/gated-bash-tool.md`
- Modified: `internal/sandbox/manager.go` (sandbox image context + Dockerfile +
  `pwnix-argv-runner`/`openssl`/`/work/out`), `internal/sandbox/{manager_test.go,desktoptools_test.go,iaptools_test.go,mitmtools_test.go,mobiletools_test.go,netguard_test.go,reatools_test.go}` (runner asset in fake build contexts)
- Modified: `docker/pwnixw.Dockerfile` (build/copy `pwnix-argv-runner` asset)
- Modified: `internal/toolcatalog/{validate.go,args.go}` (strict gated_bash
  manifest validation; generic BuildArgs refusal)
- Modified: `internal/toolexec/{executor.go,gated_bash_test.go}` (validate
  original manifest for action policy; real manifest tests)
- Modified: `internal/engine/{playbook_node.go,worker.go}` (hide gated_bash from
  worker tool specs unless policy explicitly lists it)
- Modified: `cmd/pwnixw/main.go` (exclude disabled gated_bash from distiller
  probe list)
- Modified: `internal/argvgate/plan_test.go` (risk high manifest, plan image hash
  binding, credential placeholder test under strict manifest validation)

## Gates and evidence

All Go commands ran in Docker under the shared lock
`/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh`
one Docker command at a time. Because compose network creation was blocked by
exhausted address pools, the gotool gates used the locked
`docker run --rm --network none ... rt-research-gotool:latest` fallback with
`CGO_ENABLED=0`, `GOFLAGS=-mod=readonly`, `GOPROXY=off`.

- `gofmt -l .`: clean.
- `go build ./...`: ok.
- `go vet ./...`: ok.
- Targeted:
  `go test ./internal/argvgate ./internal/argvrunner ./internal/toolcatalog ./internal/toolexec ./internal/sandbox ./internal/policy ./internal/scope -count=1`
  → ok (`argvgate`, `argvrunner`, `toolcatalog`, `toolexec`, `sandbox`, `policy`, `scope`).
- Extra affected packages:
  `go test ./internal/api ./internal/e2e ./internal/impactproof ./internal/playbooks ./internal/attack ./internal/agents ./internal/services ./cmd/... -count=1`
  → ok (`api`, `e2e`, `impactproof`, `playbooks`, `attack`, `agents`, `services`, `cmd/pwnix-fetch`, `cmd/pwnixd`, `cmd/pwnixexport`, `cmd/pwnixguard`, `cmd/pwnixlabmap`, `cmd/pwnixnet`, `cmd/pwnixval`, `cmd/pwnixw`; `cmd/pwnix-argv-runner` no test files).
- Env-gated real dind integration check:
  `go test -v ./internal/sandbox -run '^TestGatedBashSandboxImageDockerIntegration$' -count=1`
  → SKIP exact reason: `set PWNIX_ARGV_GATE_DOCKER=1 (with PWNIX_DIND_HOST, PWNIX_ASSETS_DIR containing pwnixguard/pwnix-fetch/pwnix-argv-runner) to run real dind sandbox image integration`.
- Fuzz (`-fuzztime=5s`, all PASS):
  - `FuzzParseStrict`: 95,205 execs (93+115 interesting corpus entries added to fuzz cache; no failures).
  - `FuzzParseStrictSecurity`: 75,970 execs (no failures).
  - `FuzzGateFailClosed`: 81,475 execs (no failures).
  - `FuzzParseAndValidatePlan` (`internal/argvrunner`): 122,183 execs (no failures).
- Full `go test -p 1 ./... -count=1`: PASS (exit 0; 90 `ok` packages, 4 packages with
  `[no test files]` (`cmd/pwnix-argv-runner`, `docker/crypto-lab-target`,
  `docker/lab-xenforo`, `internal/kbtools`), 0 failures; run once, no flake rerun).
- Race (`CGO_ENABLED=1` gotool-race image, locked `docker run --rm --network none`):
  - `go test -race -count=1 ./internal/argvgate` → ok (1.555s)
  - `go test -race -count=1 -run 'TestGatedBash' ./internal/toolexec` → ok (142.835s)
  - `go test -race -count=1 ./internal/argvrunner` → ok (25.406s)
  - No `WARNING: DATA RACE` in any race log.
- `git diff --check`: clean. `git status`: clean after commits.
- IAP embedded context: unchanged (no embedded roots modified); sandbox IAP
  sync/buildable tests passed as part of the sandbox package in targeted/full gates.
- Review follow-up gate rerun:
  - `gofmt -l .`: clean; `go build ./...`: ok; `go vet ./...`: ok.
  - Targeted: `go test ./internal/argvgate ./internal/argvrunner ./internal/toolcatalog ./internal/toolexec ./internal/sandbox ./internal/policy ./internal/scope -count=1` → all ok.
  - Extra affected: `internal/api`, `internal/e2e`, `internal/impactproof`, `internal/playbooks`, `internal/attack`, `internal/agents`, `internal/services`, `internal/engine`, `cmd/...` → all ok.
  - Env-gated dind test still skips with exact reason above.
  - Fuzz (`-fuzztime=5s`, all PASS): `FuzzParseStrict` 32,095 execs; `FuzzParseStrictSecurity` 54,338; `FuzzGateFailClosed` 50,960; `FuzzParseAndValidatePlan` 215,742.
  - Full `go test -p 1 ./... -count=1`: PASS (exit 0; 90 `ok` packages, 4 `[no test files]`, 0 failures; run once).
  - Focused race (`CGO_ENABLED=1` gotool-race image, locked docker run): argvgate ok 1.788s; gated toolexec ok 159.159s; argvrunner ok 25.671s; no `WARNING: DATA RACE`.
  - `git diff --check`: clean; worktree clean after follow-up commit.

### Compose/network fallback

The first locked `docker compose --profile dev run --rm gotool` attempt failed
before running tests with Docker daemon error
`all predefined address pools have been fully subnetted` (shared host network
pool exhaustion across worktrees). Per operator instructions, all remaining
Go/test/fuzz gates were run via the locked
`docker run --rm --network none ... rt-research-gotool:latest` fallback, one
Docker command at a time under the shared lock.

### Truthful skips

- `TestGatedBashSandboxImageDockerIntegration` is env-gated by
  `PWNIX_ARGV_GATE_DOCKER=1` (+ `PWNIX_DIND_HOST`, `PWNIX_ASSETS_DIR`); in the
  gotool gate it skipped with the exact reason (env gate not set). Live dind
  image build/run could not be exercised because compose network creation is
  blocked by the exhausted address pool and the gotool environment has no dind.
- Runner unit tests, canonical-plan compatibility test, sandbox image
  build-context tests, and all targeted/full tests ran in the gotool container.

## Review follow-up (blockers + cheap notes)

- Blocker 1 fixed: `argvgate.Gate`, canonical plan validation, and the runner
  reject mixed proxy+gateway sequences (and inconsistent effective network
  modes); the runner additionally fails closed when a proxy segment has no
  validated proxy environment. Regression tests cover the exact
  `curl ...; openssl s_client ...` repro with L3 gateway/scope, valid
  single-mode sequences, and runner defense-in-depth. Docs corrected.
- Blocker 2 fixed: `sandbox.ToolRunSpec.OptionalCollectFiles` allows
  gated_bash redirect outputs to be collected only when present (missing 404
  skipped; other errors fail closed). Mandatory `CollectFiles` remains
  fail-closed for manifest tools. Executor registers gated_bash redirects as
  optional; tests cover short-circuit absent allowed and present collected
  (sandbox manager + executor integration).
- Blocker 3 fixed: gated_bash manifest accepts optional paired
  `input_artifact_id` + safe `input_name`; executor validates run/engagement
  ownership, ≤ 1 MiB size, stored hash/size, stages read-only at
  `/work/input/<name>`, and binds artifact ID/name/sha256/size into the
  canonical plan and approval hash. Gate/rule require x509 `-in` to match the
  staged path exactly; runner re-validates the binding/path reference. Tests
  cover real store/artifacts/executor staging, ownership/engagement/size
  failures, approval mutation binding, mismatch/missing staging rejection, and
  no artifact bytes in plan/approval/events.
- Cheap notes fixed: docs example `curl -s -S -I`; removed `max_output_bytes`
  from the input contract; secret-like unknown-command errors omit echoed
  command names; `/api/v1/tools` annotates gated_bash with
  `requires_policy_allow: true` and assistant `list_tools` reports it
  `enabled: false, requires_policy_allow: true`; sandbox container timeout adds
  a 2s margin over plan timeout so runner timeout is deterministic; runner
  defense-in-depth allowlist defaults to `curl`/`openssl`; report wording
  updated.

## Residuals / notes

- Runner output cap is a fixed 262144-byte defense-in-depth limit (includes
  stdout/stderr/regular redirect files; `/dev/null` discard does not count); the
  sandbox independently enforces manifest `max_output_bytes`.
- Mixed proxy+gateway sequences are rejected by Gate/plan/runner; use separate
  commands per network mode.
- v1 has no pipeline pairs registered and no credential support.
- `openssl x509` requires a run-owned staged input artifact (`input_artifact_id`
  + `input_name`, ≤ 1 MiB) whose staged `/work/input/<name>` matches `-in`;
  there is no implicit `/work/input` or `/work/data` staging.
- Existing dind deployments with a cached `pwnix-sandbox-web:local` image must
  remove/rebuild it once to pick up `pwnix-argv-runner` and `openssl`.
- Independent code/security review (Task 6 Step 4) and merge/roadmap/ledger
  updates (Task 6 Step 5) remain pending.
