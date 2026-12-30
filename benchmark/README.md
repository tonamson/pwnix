# Pwnix benchmark (ground-truth self-scoring)

Benchmark the harness against labs with a **known bug catalogue** (ground-truth),
so progress is measurable across engine upgrades: *found X/Y bugs, Z/Total points*.

## Layout
- `labs/<lab>.json` — one ground-truth catalogue per lab (JSON; `.yaml` also read
  when PyYAML is installed). Each `bugs[]` entry: `id, title, owasp, cwe, severity,
  points?, match{owasp, asset_contains?, keywords?, cwe?}`.
- Points default from severity: critical 10 / high 7 / medium 4 / low 2 / info 1
  (per-bug `points` overrides).

## Score a run
```bash
# 1) export a harness run as a report document JSON (rtd export format=json) -> report.json
# 2) score it against a lab catalogue:
scripts/pwnix-bench-score.py --report report.json --truth benchmark/labs/dvwa.json
scripts/pwnix-bench-score.py --show-history          # progress across runs
```
A bug counts as **found** when ≥1 **verified** finding satisfies every constraint in
its `match` block. Use `--status any` to include unverified findings.

Offline + read-only: never starts the stack or touches rtd/rtw.

## Labs
Starter set with clear ground-truth: **DVWA, WebGoat, Juice Shop**.
Planned expansion: PortSwigger Web Security Academy, OWASP crAPI/VAmPI (API),
DVGA (GraphQL), VulnHub machines (chain→RCE). Juice Shop's authoritative list is
live `/api/Challenges` (118 in v20.5.0) — current catalogue is a curated subset.
