# Capacity & Performance Benchmarks

The `capacity` benchmark measures latency, throughput and resource footprint for
the core store-backed workloads, and compares them against reference budgets. It
runs against a throwaway scratch data directory seeded with synthetic non-secret
fixtures — it never reads real engagement data.

## Running

Via the wrapper (Docker-only), which runs the CLI inside the gotool container
with the live data directory bind-mounted **read-only**:

```bash
scripts/ops-capacity-bench.sh --profile quick --json
```

Or the CLI directly inside the container:

```bash
docker compose run --rm gotool sh -c 'go run ./cmd/pwnixops capacity --profile quick --enforce --json'
```

Flags: `--profile quick|full`, `--concurrency N`, `--iterations N`, `--enforce`,
`--json`.

- **quick** — small iteration count, finishes in seconds (CI / smoke).
- **full** — larger iteration count, operator-run baseline.
- **--enforce** — exit `3` if any workload's p99 exceeds its reference budget.
  Without it, budgets are still computed and reported, but the exit code is `0`.

## Workloads

| Metric key           | What it measures                              |
|----------------------|-----------------------------------------------|
| `event_append`       | Hash-chained event append                     |
| `event_chain_verify` | Full event-chain verification (one pass)      |
| `queue_cycle`        | Queue enqueue → claim → complete cycle        |
| `artifact_rw`        | Content-addressed artifact write + read       |
| `retention_plan`     | Retention dry-run plan (one pass)             |

## Reading the report

- **p50 / p95 / p99** — per-operation latency in **milliseconds**. p50 is the
  median; p99 is the tail (1 in 100 ops is slower). Budgets compare the **p99**.
- **ops_per_sec** — successful operations per wall-clock second for that workload.
- **errors** — operations that failed. A workload that cannot run is reported
  with `errors > 0` and a `skipped:<workload>` note in `limits`; it is **never**
  reported as a fast green zero.
- **db_bytes / wal_bytes** — on-disk size of the scratch `rt.db` and its WAL.
- **rss_bytes** — `runtime.MemStats.Sys` (in-process Go heap+runtime). This is a
  proxy, **not** a cgroup/container memory limit — see the `rss_source` note in
  `limits`.
- **budgets** — one entry per workload: `observed_ms` (p99) vs `limit_ms`, with
  `ok=false` and a `reason` when the p99 exceeds the budget or the workload had
  errors.

## Reference budgets

Default p99 ceilings (milliseconds), generous single-box developer values — not
a production SLO. Tighten per environment in code via `CapacityOptions.OverrideLimits`:

| Workload             | p99 budget (ms) |
|----------------------|-----------------|
| `event_append`       | 50              |
| `event_chain_verify` | 500             |
| `queue_cycle`        | 50              |
| `artifact_rw`        | 100             |
| `retention_plan`     | 2000            |

A `skipped` workload (errors > 0) fails its budget with the error reason, so a
run that could not exercise a workload never passes enforcement by default.
