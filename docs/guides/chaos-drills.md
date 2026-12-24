# Chaos / Failure-Injection Drills

Operator guide for `scripts/ops-chaos.sh`. These drills deliberately break a
running stack — kill the worker, bounce dind, starve resources — and prove the
system **recovers**: readiness goes green again, the work queue stays
consistent, and the event chain still verifies with no corruption.

> **Run against a disposable stack only.** Every drill uses the disposable
> compose project named by `COMPOSE_PROJECT_NAME` (default `rt-ops-chaos`). The
> script refuses to run if that name looks like production (`pwnix`,
> `rt-research`, `prod`, `production`). Never point it at a real engagement.

## Usage

```bash
COMPOSE_PROJECT_NAME=rt-ops-chaos-test ./scripts/ops-chaos.sh kill-worker --confirm --json
COMPOSE_PROJECT_NAME=rt-ops-chaos-test ./scripts/ops-chaos.sh all --confirm --json
./scripts/ops-chaos.sh --help
```

Make it executable once: `chmod +x scripts/ops-chaos.sh`.

- `--confirm` is **required** for every destructive drill (all but `drain`) and
  for `all`. Without it the script exits 2 before touching docker.
- `--json` prints one sanitized report per drill — booleans, exit codes and a
  short reason only. No secrets, tokens, keys or engagement data are ever
  printed.
- Timeouts are bounded: `PWNIX_CHAOS_TIMEOUT` (per-drill, default 120s) and
  `PWNIX_CHAOS_READY_TIMEOUT` (readiness wait, default 60s).

Exit codes: `0` all run drills OK, `2` usage / missing `--confirm`, `3` a drill
failed or its recovery could not be verified (a **skip** also returns non-green).

## Recovery invariant

The Go helper `ops.ChaosReport` encodes the pass/fail rule so a drill cannot be
read as green unless recovery is proven (`internal/ops/chaos.go`,
`TestChaosReportRequiresRecoveryEvidence`):

- A **skipped** drill is **never OK**.
- A **destructive** drill (it killed and/or restarted a component) is OK **only**
  when `RecoveryVerified && ReadinessOK && ChainOK`.
- A non-destructive drill still has to show readiness, queue and chain health.

A report with `Killed: true` and no recovery evidence is `OK == false`.

## Drills

| Drill | What it injects | What it proves | How recovery is verified |
|-------|-----------------|----------------|--------------------------|
| `drain` | Graceful stop of `rtw`, then restart | Clean drain + restart, no `--confirm` needed | Readiness green, queue consistent, event chain verifies |
| `kill-worker` | `docker compose kill -s SIGKILL rtw` mid-job, then restart | Lease reclaim, **single** completion (no duplicate side effect) | Worker restarts, readiness green, event chain verifies |
| `restart-dind` | Restart `dind`, wait healthy, restart `rtw` | Reconcile after the Docker-in-Docker engine bounces | dind healthy, readiness green, event chain verifies |
| `disk-full` | Bounded data dir / loopback fills up | Fail-closed, no corruption | *Skipped on an unprivileged host — see below* |
| `sqlite-lock` | Concurrent writer holds the DB lock | `busy_timeout` / fail-closed behavior | *Skipped on an unprivileged host — see below* |
| `backup-under-write` | U6 backup drill (Task 5) with a writer active | Backup is consistent while the DB is being written | Delegates to `scripts/ops-backup-drill.sh` |

## Drills that may be `skipped` on a dev host

A skip is **truthful, not green**: it prints a `skipped` JSON report with a
reason and returns exit 3, so it never masquerades as a pass.

- **`disk-full`** needs host privileges (a loopback mount or a tmpfs size limit)
  that an ordinary unprivileged dev host does not grant. Run it on a dedicated
  CI/VM where you can cap the disposable data volume.
- **`sqlite-lock`** needs a second writer bound to the disposable DB volume; it
  is host-dependent and skipped by default rather than report a false green.
- **`backup-under-write`** sequences `scripts/ops-backup-drill.sh`, which owns
  its own passphrase handling (a strict-permission file on stdin). The chaos
  script does not sequence the passphrase, so it prints the exact follow-up
  command to run instead of a green result.

## Cleanup guarantees

- A `trap` on `EXIT INT TERM` tears down **only** the disposable project:
  `docker compose -p "$COMPOSE_PROJECT_NAME" down -v --remove-orphans`.
- The script **never** runs `docker system prune` and **never** touches
  containers, volumes or images outside the disposable project.
- Because the project is disposable, cleanup removes its volumes; there is no
  live engagement data to lose.
