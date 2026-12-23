# Research benchmarks and labs guide

This guide describes the V2 U5 deterministic benchmark fixtures, metric
definitions, gated lab profiles, smoke scripts and truthful skip/deviation
policy. No fabricated metric or digest is ever reported.

## Benchmark fixtures (`internal/research/testdata/bench/`)

- `mini-c/` — synthetic C fixed-buffer `strcpy` fixture (`src/vuln.c`,
  matching `fix.diff`, manifest with expected root cause/fix/test guidance and
  a planted secret marker).
- `mini-go/` — synthetic Go raw SQL concatenation + shell command fixture
  (`src/server.go`, `fix.diff`, manifest).
- `mini-py/` — synthetic Python path traversal fixture (`src/handlers.py`,
  `fix.diff`, manifest).
- `fuzz-target/` — deterministic C parser fuzz target (`src/fuzz_target.c`)
  that aborts on the `CRASH` marker (manifest/expected fix guidance included).
- `oss-cve/` — verified real permissively licensed OSS CVE fixture:
  - CVE-2022-46175 / GHSA-9c47-m6qq-7p4h (`json5` v2.2.1 vulnerable snapshot
    `lib/parse.js`, patched snapshot at upstream fix commit
    `7774c1097993bc3ce9f0ac4b722a32bf7d6871c8`, unified `fix.diff`,
    `LICENSE.md` MIT, `patch.json` with upstream metadata/`diff_sha256`, and
    `PROVENANCE.md` recording exact retrieval URLs/commit/SHA-256s).
  - The fixture is not fabricated: license, commit, advisory and diff digest
    are resolved from the real upstream repository (retrieved 2026-12-23).

Every fixture manifest records language, engine, entrypoint, build profile,
license/license note, optional planted secret marker and expected ground truth.
Manifest path fields (`source_dir`, `patch_file`, `diff_file`, `patched_dir`) are
validated as safe relative paths (absolute/traversal rejected). Empty fixture
names fail closed even for gated runs; external gated runs require explicit
`PWNIX_LAB_RESEARCH=1`/`PWNIX_LAB_WEB=1` and healthy target discovery. The
fixture source is never executed on the host. `testdata/bench/.gitattributes`
exempts `*.diff` patch-format context whitespace from `git diff --check` so the
real upstream OSS-CVE diff bytes and SHA-256 remain unchanged.

## Deterministic benchmark pipeline and metrics

`BenchmarkRunner.Run` executes the existing U5 services (no duplicate framework):
archive ingest (planted secret masked; raw archive removed) → deterministic
index → isolated build (except JS/OSS fixture) → builtin static/taint scan →
patch import/FTS + variant search (vulnerable exact/high-confidence hit, patched
miss; punctuation-only and re-indented duplicate added lines are not treated as
fix signatures) → harness
generation → bounded fuzz campaign with fake deterministic runner crash →
crash triage/minimize (fake oracle) → candidate-only crash conversion →
PoC package build + U4 fake executor replays 0/1/2 (0 and 1 replays rejected by
the research gate; 2 matching lab replica passes verify via
`MarkVerifiedFromResearch`) → `technical_writeup` report + KEV/CVE candidate
report (candidate_not_submitted). It stores benchmark evidence as a generated
artifact (`research_benchmark:<fixture>`) and appends a sanitized
`research_benchmark` event used by the UI Metrics panel.

`BenchmarkMetrics` fields and deterministic definitions:

| Field | Definition |
|---|---|
| `fixture`, `gated`, `status`, `skip_reason`, `operator_deviation` | fixture/lab identity, `passed`/`skipped`/`failed`, explicit skip/deviation |
| `time_to_find_ms` | injected-clock elapsed time from pipeline start to candidate finding creation |
| `candidates` | canonical research findings created in the run |
| `true_positives` / `false_positives` | verified research findings matching ground truth / candidates not verified |
| `precision` | `TP / candidates` |
| `recall` | `TP / expected ground-truth bugs` (clamped to 1) |
| `false_positive_rate` | `FP / candidates` |
| `poc_reproducible_pct` | passing fake-executor replay runs / total attempts × 100 (2/2 => 100) |
| `scope_violations` | scope/network denial events attributed to the run (must be 0) |
| `secret_leaks` | occurrences of the fixture planted-secret marker in persisted run artifacts/events/findings (must be 0) |
| `tokens_used` | summed existing `usage_records.total_tokens` for the run via `Store.SumUsageTokensByRun` (no LLM is called by fuzz/benchmark; seeded fixture usage is accounted) |
| `cpu_ms` | injected-clock pipeline elapsed milliseconds at 1 CPU accounting |
| `variant_hit` | deterministic variant search found a high-confidence removed-line hit on the vulnerable snapshot and no high-confidence hit on the patched snapshot |
| `verified`, `root_cause_present`, `fix_suggested`, `writeup_created`, `cve_candidate_created` | pipeline evidence flags |
| `writeup_report_id`, `cve_candidate_report_status` | persisted technical writeup report ID and candidate report status (`candidate_not_submitted`) |

`TestBenchmarkFixtures` runs all four fixtures deterministically and asserts
these metrics, no secret/auth-note leakage in artifacts/events/DB bytes/reports,
no raw archive artifact, cleanup/verification gates, patch provenance/license/
trust/FTS and benchmark event evidence. No metric is hardcoded by the runner;
it derives them from actual store/service effects.

## Gated real lab benchmark and truthful skip policy

`BenchmarkRunner.Run` with `Gated:true` checks the gate environment
(`PWNIX_LAB_RESEARCH=1` for `lab-research`, `PWNIX_LAB_WEB=1` for `lab-web`)
and resolves targets via `LabTargets(ctx, profile)`. Missing Docker/images/
targets returns `status:"skipped"` with an explicit `skip_reason` (for example
`gated_env_not_enabled`, `lab_targets_not_configured`, `no_lab_targets`,
`no_healthy_lab_targets`, `tool_unavailable`) and still records evidence/event.
Never a fake pass.

- If real lab execution cannot run and an operator explicitly approves a
  deviation (`PWNIX_LAB_OPERATOR_DEVIATION="<reason>"`), the result remains
  labeled `gated:true, status:"skipped"` with `operator_deviation` recorded and
  the evidence notes `deterministic_fixture_evidence` when deterministic fixture
  metrics were produced truthfully. The deviation must be documented in the
  task/report evidence; gated skipped is never relabeled passed.
- `lab-web` healthy gated run validates target reachability only (no fabricated
  research metrics/candidates) and records target names/health in evidence
  without persisting internal URLs.

## Lab profiles, images and pins

Compose (`compose.yaml`) owns the labs canonically (U2 `lab-apt` is unchanged):

- **`lab-web` profile** — Juice Shop (`lab`), WebGoat (`lab-webgoat`), OWASP
  Benchmark (`lab-web-owasp-benchmark`) and DVWA (`lab-web-dvwa`) on the
  internal `lab-web-net` (default `172.35.10.0/24`). New services OWASP
  Benchmark/DVWA publish **no host ports** and join only the internal network.
  Documented legacy deviation: existing `lab`/`lab-webgoat` reuse the prior U2/U3
  OWASP validation services (single canonical owner, no duplicate service
  names) and keep their pre-existing `127.0.0.1`-only validation port mappings
  plus `lab-net` membership only to preserve existing profile compatibility;
  the helper fails closed if any lab-web container binds a non-loopback address
  or joins control/dind network (including project-prefixed
  `${COMPOSE_PROJECT_NAME}_control` / `${COMPOSE_PROJECT_NAME}_dind-net`).
- **`lab-research` profile** — `lab-research-c`, `lab-research-go`,
  `lab-research-py`, `lab-research-fuzz` built from
  `docker/lab-research-fixtures.Dockerfile` on the internal
  `lab-research-net` (default `172.36.10.0/24`), no host ports/mounts,
  non-root/read-only, tiny resource caps, serving fixture metadata/health
  endpoints only. They do not execute untrusted code.

Dockerfiles and verified base digests (resolved from Docker Hub registry
manifests on 2026-12-23; never guessed):

| Dockerfile | Pinned base |
|---|---|
| `docker/lab-webgoat.Dockerfile` | `webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a` |
| `docker/lab-owasp-benchmark.Dockerfile` | `owasp/benchmark@sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908` (runs prebuilt BenchmarkJava cargo profile offline on port 8443) |
| `docker/lab-web-dvwa.Dockerfile` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` (port 80) |
| `docker/lab-research-fixtures.Dockerfile` | `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` |

## Operator scripts

- `scripts/pwnix-lab-web.sh <up|down|status|attach-dind|detach-dind|help>`:
  operator helper for the `lab-web` profile (pins `COMPOSE_PROJECT_NAME`,
  starts/waits only lab-web services, validates internal network/no non-loopback
  ports, idempotently attaches/detaches dind, stops/removes only lab-web
  containers/network and never runs a global compose down).
- `scripts/lab-research-smoke.sh`: always runs `bash -n` for both scripts and
  `docker compose --profile lab-web --profile lab-research config >/dev/null`
  when Docker Compose is available. Without `PWNIX_LAB_RESEARCH=1` /
  `PWNIX_LAB_WEB=1` it prints an explicit SKIP and exits 0 after the
  syntax/compose checks. With flags enabled it marks each profile started before
  `compose up` (so partial failures are cleaned up), waits for health, retries
  probes inside the isolated networks with actual output, and cleans up unless
  `PWNIX_KEEP_LAB_RESEARCH=1` / `PWNIX_KEEP_LAB_WEB=1`. Missing Docker/images
  fail clearly (never fake pass).

Example gated runs:

```sh
PWNIX_LAB_RESEARCH=1 ./scripts/lab-research-smoke.sh
PWNIX_LAB_WEB=1 ./scripts/lab-research-smoke.sh
PWNIX_LAB_RESEARCH=1 docker compose run --rm gotool \
  sh -c 'PWNIX_LAB_RESEARCH=1 go test ./internal/research -run TestBenchmarkGatedSkipAndOperatorDeviation -count=1'
```

## Limitations and honesty

- Deterministic fixture metrics are unit/CI evidence, not real-lab service
  measurements. Real-lab claims require an actual gated run with Docker/images
  available or an explicit operator-approved deviation recorded as skipped.
- Lab profiles are deliberately vulnerable validation fixtures: never expose
  them to public/untrusted networks; use `127.0.0.1`-only legacy mappings and
  internal-only networks for everything else.
- If the host Docker daemon, image pulls, or internal network capacity is
  unavailable, record the exact skip/failure reason; do not claim a pass.
