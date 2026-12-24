# Observability: metrics, alerts, SLOs and logs

Pwnix exposes operational health through a read-only, authenticated API and a
small set of operator CLI checks. Everything here is **defensive**: aggregate
counters, byte totals and booleans only. No secrets, absolute paths, row/worker
IDs, event payloads, provider keys or raw database errors are ever emitted.

## Metrics endpoints

Both routes require the operator bearer token and send `Cache-Control:
no-store`. Any non-empty query string is rejected with a sanitized 400.

| Route | Format | Use |
|-------|--------|-----|
| `GET /api/v1/metrics/operational` | JSON `Snapshot` | dashboards, ad-hoc inspection |
| `GET /api/v1/metrics/prometheus` | Prometheus text exposition `0.0.4` | Prometheus scrape target |

The exposition is rendered from the same `Snapshot` by
`internal/metrics.RenderPrometheus`. Every metric name matches
`[a-zA-Z_:][a-zA-Z0-9_:]*`; every label value is escaped and length-bounded.
Representative metrics:

- `rt_build_info{version,commit,go_version}` — constant 1
- `rt_db_bytes`, `rt_wal_bytes`, `rt_data_dir_bytes`, `rt_disk_free_bytes`
- `rt_runs_total`, `rt_runs_active`, `rt_runs_by_status{status}`
- `rt_jobs_queued`, `rt_jobs_expired_leases`, `rt_jobs_oldest_queued_age_seconds`
- `rt_approvals_pending`, `rt_approvals_expired_pending`
- `rt_events_total`, `rt_event_chain_ok` (1 verified / 0 broken)
- `rt_security_events{kind}`

Scrape config (Prometheus):

```yaml
scrape_configs:
  - job_name: pwnix
    metrics_path: /api/v1/metrics/prometheus
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/pwnix.token
    static_configs:
      - targets: ["127.0.0.1:8787"]
```

## Alert rules

Reference rules live in [`ops/prometheus/production.rules.yml`](../../ops/prometheus/production.rules.yml).
Thresholds are reference defaults — tune per deployment. Validate that every
`rt_*` metric a rule references actually exists in the live exposition, with no
Prometheus binary required:

```bash
scripts/ops-check-alerts.sh --check alerts --json
# or directly:
pwnixops alerts check --rules ops/prometheus/production.rules.yml --json
```

Exit `0` ok, `2` usage/config, `3` an unknown metric is referenced. This runs
in CI to catch rules that drift away from the exposition.

## SLOs and error budgets

Objectives live in [`ops/slo/production.json`](../../ops/slo/production.json);
byte/latency budgets in [`ops/budgets/production.json`](../../ops/budgets/production.json).
Evaluate the objectives against a point-in-time snapshot:

```bash
scripts/ops-check-alerts.sh --check slo --json
# or:
pwnixops slo check --slo ops/slo/production.json --json
```

An objective needs at least `min_samples` observations in the window or it
reports **`insufficient_data`** — never a false `pass`. Because a single
snapshot provides one sample per metric, objectives that require historical
sampling report `insufficient_data` honestly rather than greenwashing. The
overall status is `fail` if any objective fails, else `insufficient_data` if
any lacks data, else `pass`. Exit `0` pass, `2` usage/config, `3`
fail/insufficient data.

## Log verification

```bash
scripts/ops-check-alerts.sh --check logs --json
# or:
pwnixops logs verify --max-bytes 104857600 --max-files 10 --json
```

Checks that the active log is present, counts rotated siblings, flags any file
over `--max-bytes` and a file count over `--max-files`. It never reads log
contents and never deletes the active file. Exit `0` ok, `2` usage/config, `3`
verify failure.

## Guarantees

- All routes and checks are read-only; none mutate the live data directory
  (`slo`/`logs` bind-mount it read-only in the wrapper script).
- No secret, path or ID leaves the process; label values are escaped.
- `event_chain_ok` reflects live hash-chain verification; a broken chain fails
  both the SLO and the `PwnixEventChainBroken` alert.
