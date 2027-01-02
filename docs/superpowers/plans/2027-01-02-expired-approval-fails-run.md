# Plan: an approval that lapses while the run is paused kills the whole run

2027-01-02 10:07:56 UTC, run `08811264-aa7d-43e7-88d6-5e495c354a8c` (Juice Shop lab).

## Symptom
After the stall watchdog was fixed and the run resumed, it went terminal:

```
10:07:56 node_failed  {"error":"engine: approved tool \"http_request\" denied on resume:
                        approval \"22b4ca72-fcd1-4683-8f2b-2fe5027512f6\" expired",
                        "node_id":"484a6f23-…"}
10:07:56 run_failed   {"error":"… approval \"22b4ca72-…\" expired"}
```

One node (`exploit-business-logic`) killed the run; the other four approved
nodes were left unconsumed and the other 10 nodes pending.

## Root cause
- `internal/engine/worker.go` (the `ApprovalApproved` resume branch, added with
  the waiting-approval-stuck fix) treats **every** denied-on-resume outcome as a
  hard node failure so a mismatched approval cannot oscillate run↔paused.
- An approval carries a 15-minute TTL (`approval.DefaultActionApprovalTTL`). A
  long operator pause (or a watchdog pause) lets it lapse while the node still
  sits in `waiting_approval`. `validateAndConsumeExternalApproval` then returns
  the denial text `approval "<id>" expired` (worker.go:2692/2704), which hit the
  fail-the-node branch.
- The dedicated `domain.ApprovalExpired` branch just below already does the
  right thing (denied outcome + `approval_expired` + "request a fresh approval"
  hint → worker re-asks). The expiry was simply detected inside the validation
  instead of via the stored status.

## Fix (`internal/engine/worker.go`)
In the `ApprovalApproved` branch: if the denial text is an expiry, do not fail.
Normalise the outcome to `ErrorCode=approval_expired`, hint
"request a fresh approval", and fall through the normal path (append the denied
tool result, clear `awaiting_approval`, let the worker LLM re-request). Any
other denial (value/hash mismatch, already consumed) still fails the node.

## Test (RED → GREEN)
`internal/engine/waiting_approval_stuck_test.go::TestResumeExpiredApprovalReasksInsteadOfFailing`
— node `waiting_approval`, approval `approved` with `ExpiresAt` one hour in the
past → `executeWorkerNode` returns nil, node is not `failed`, approval stays
unconsumed.
RED: `engine: approved tool "http_fetch" denied on resume: approval "appr-expired" expired`.

## Build
Go only: `docker compose build rtw && docker compose up -d --no-build rtw`.

## Retest
New run on the same project (`POST /engagements/{id}/runs`), approve each prompt
as the operator; a lapsed approval now produces a fresh approval prompt instead
of a failed run.

## Follow-up (not done)
The 15-minute single-action TTL is short for an operator loop that answers
approvals by hand. Consider a lab-engagement TTL override once the loop is
stable.
