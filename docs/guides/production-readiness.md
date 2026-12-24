# Production readiness

The consolidated operations hub for running Pwnix in production. It links the
per-area guides added across Production Hardening and the U6 baseline docs. Every
check here is defensive and read-only unless it explicitly says otherwise; none
delete live data without `--confirm`.

## One-shot runner

```bash
scripts/run-production-readiness.sh --quick --json   # or --full
```

Runs, in Docker: Go build/vet/gofmt + full test suite, config-check,
observability alert-rule validation, capacity benchmark, release gate, and
offline compose validation. Live-stack checks are reported `skip` with a reason
unless a disposable stack is running. Per-check JSON/logs land under
`.superpowers/validation/production-readiness/<date>/`. Exit `3` if any
non-skipped check fails.

## Areas

| Area | Guide | Command |
|------|-------|---------|
| Bootstrap & config | [operator-runbook](operator-runbook.md) | `pwnixops config-check`, `pwnixops preflight` |
| Graceful drain / upgrade | [operator-runbook](operator-runbook.md) | `pwnixops migrate-plan`, `pwnixops migrate --confirm` |
| Backup & disaster recovery | [disaster-recovery](disaster-recovery.md) | `scripts/ops-backup-drill.sh`, `scripts/ops-dr.sh` |
| ATEC evidence custody | [evidence-custody](evidence-custody.md) | `cmd/pwnixexport -include-target-evidence` |
| Key rotation | [evidence-custody](evidence-custody.md#master-key-rotation-rekey) | `scripts/rt-rotate-keys.sh` |
| Observability & SLOs | [observability](observability.md) | `scripts/ops-check-alerts.sh`, `pwnixops slo/alerts/logs` |
| Capacity & budgets | [capacity](capacity.md) | `scripts/ops-capacity-bench.sh`, `pwnixops capacity` |
| Chaos / failure drills | [chaos-drills](chaos-drills.md) | `scripts/ops-chaos.sh` |
| SBOM & release gate | [release-checklist](release-checklist.md) | `scripts/ops-release-check.sh`, `pwnixops sbom` |
| Offline / air-gapped | [offline-airgap](offline-airgap.md) | `scripts/offline-bundle.sh`, `scripts/offline-install.sh` |
| Deployment boundaries | [deployment-boundaries](deployment-boundaries.md) | single-operator; `PWNIX_SINGLE_OPERATOR_ACK=1` |
| Data integrity & retention | [data-integrity](data-integrity.md) | `scripts/ops-integrity.sh`, `pwnixops verify-integrity/verify-retention` |
| Security model | [security-model](security-model.md) | — |
| Incident response | [incident-safety-sop](incident-safety-sop.md), [security-disclosure](security-disclosure.md) | — |

## RPO / RTO

Backup/restore and DR drills ([disaster-recovery](disaster-recovery.md)) report
RPO (time to a consistent archive) and RTO (restore + verify) from actual runs;
there are no invented figures. Run `scripts/ops-dr.sh` against a disposable
project to measure for your hardware.

## Guarantees

- All verification is Docker-only and read-only unless `--confirm` is passed.
- No command prints secrets, absolute paths or raw evidence; reports carry
  counts and booleans.
- Every check that cannot run in the current environment is reported `skip` with
  a reason — never a fake pass.
- The event hash chain, ATEC class boundary (operator secret absent / target
  evidence present and encrypted at rest), and retention reference-safety are
  verified by `pwnixops verify-integrity` / `verify-retention`.
