# Incident Response Tabletop — Scenario Template

A tabletop exercise is a **discussion-based**, no-live-target walkthrough of an
incident. Nothing in this template touches production data, lab targets, or any
real system — participants reason through the scenario and record decisions.
Copy this file per exercise (e.g. `2026-12-24-key-leak.md`) and fill it in.

> This is a drill. Do **not** run commands against a live stack as part of the
> exercise. If the discussion reveals a real problem, open a separate real
> incident afterwards.

---

## 1. Exercise metadata

| Field | Value |
|-------|-------|
| Scenario name | _e.g. Suspected master-key compromise_ |
| Date / duration | |
| Facilitator | |
| Participants | |
| Pwnix version / commit | |
| Deployment | single-operator (per [deployment-boundaries](../../docs/guides/deployment-boundaries.md)) |

## 2. Scenario (injected by facilitator)

Describe the starting situation in 3–6 sentences. Keep it hypothetical and
specific. Examples to adapt:

- The `master.key` may have been copied to an untrusted machine.
- The operator auth token appeared in a shared log or screenshot.
- Evidence/artifact integrity check failed after a host migration.
- An offline bundle failed checksum verification on the air-gapped host.
- The host running the stack was lost / seized / corrupted.

**Injects (reveal over time):** list follow-up facts the facilitator drip-feeds
to test the response (e.g. "backup is 20 hours old", "readyz now failing").

## 3. Detection & triage

- How would this be noticed? (alert, log line, failed check, external report)
- Severity and blast radius under the single-operator model.
- First actions in the first 15 minutes.

Reference: [incident-safety-sop](../../docs/guides/incident-safety-sop.md),
[operator-runbook](../../docs/guides/operator-runbook.md).

## 4. Containment & eradication (discuss, do not execute)

Walk through the relevant runbook steps **verbally**. Note which procedure
applies and what it would do:

- Key/secret rotation — `scripts/rt-rotate-keys.sh` (evidence rekey).
- Token rotation — `scripts/pwnix-docker.sh rotate-token`.
- Rollback — `scripts/pwnix-rollback.sh` to a verified backup.
- Backup freshness / verification — `scripts/ops-backup-drill.sh`.
- Offline rebuild/install if the host must be rebuilt air-gapped —
  `scripts/offline-install.sh`.

## 5. Recovery & verification

- How is "recovered" confirmed? (`/api/v1/readyz`, config check, backup drill,
  evidence integrity).
- What data loss window is acceptable? Does it match backup cadence?

## 6. Disclosure decision

- Is this a vulnerability in Pwnix (→ [security-disclosure](../../docs/guides/security-disclosure.md))
  or an operational incident only?
- Who, if anyone, must be notified, and on what timeline?

## 7. Findings & action items

| # | Finding / gap | Action | Owner | Due |
|---|---------------|--------|-------|-----|
| 1 | | | | |
| 2 | | | | |

## 8. Timing (optional)

Record elapsed "exercise time" to detect/contain/recover so you can compare
across drills and spot where the runbook slows you down.
