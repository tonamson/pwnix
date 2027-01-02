# Plan: run wedged after the no-progress watchdog pauses it (approved approvals never consumed, resume is a no-op)

Status: **observed, not fixed yet** (evidence captured 2027-01-02 09:07–09:18 UTC,
run `fde57a58-e8c7-4cde-a459-7fbc2d67f8ce`, engagement `3d57b16e-…`, since deleted).

## Symptom
Run paused and never moved again although the operator had approved everything
and `POST /api/v1/runs/{id}/resume` returned `200 status=queued`:

```
09:07:13.052  approval_decided   1a735a05 (node 1a473f02 XSS)
09:07:13.054  run_resume_requested (operator)
09:07:13.504  node_started d65cfe9b (SQLi)
09:07:13.529  node_started 1a473f02 (XSS)
09:07:13.643  tool_result http_request → tool_error
              "start tool container …: dind: …"          (stale sandbox image)
09:07:13.905  run_paused reason=no_progress_watchdog     ← 0.26 s later
… 10 minutes of polling …
              run=paused  done=4 ready=2 waiting_approval=3 pending_approvals=0
09:18:30.629  job claimed resume 136bcdc9
09:18:30.667  job completed (38 ms) — no event, no node moved, run still paused
```

Three approvals were `status=approved` with `consumed_at = ''` and their nodes
stayed `waiting_approval` (`d5138fc7`→`edda8c45`, `dd3ea43e`→`d85be43e`,
`2bec2168`→`d990d4b5`), plus two nodes stayed `ready`.

## Repro
1. Lab engagement, plan with ≥6 exploit nodes, auto-approval off.
2. Approve nodes as they ask; while two nodes run, a third requests approval
   and the run pauses (`approval_required`).
3. Approve the new approval → resume → the resumed node's first tool call fails
   at the harness layer (no findings are written by the failing nodes).
4. `checkStallBoundary` (`internal/engine/engine.go:1268`) counts
   `InvocationFailed`-after-last-finding invocations and, at the threshold,
   `markPaused(ctx, run, "no_progress_watchdog")` — even though three nodes are
   sitting on approved, unconsumed approvals and two are `ready`.
5. After that, neither an approval decision nor `ResumeRun` moves the run.

## Suspected root causes (to confirm in step 1)
- **Watchdog ignores pending work**: `checkStallBoundary` only looks at tool
  invocations vs findings; a run whose nodes are all blocked on the harness
  (tool_error, no finding) is "no progress", but pausing it strands nodes that
  have an approved approval waiting to be consumed. It should not pause while
  any `waiting_approval` node has a non-pending approval or any node is `ready`.
- **Resume no-op**: `executeRun` (`internal/engine/scheduler.go:231`) returned in
  38 ms with no event. Candidate early exits: `acquireActiveRun`/`ClaimRunLease`
  (`ErrRunBusy` is swallowed by the job wrapper), or the paused-branch
  `noOp` loop at `scheduler.go:340-351` matching an approval that reads
  `pending` from a stale read. Needs a structured log line at each early return.

## Test to write first
`internal/engine/watchdog_approved_nodes_test.go`
- seed a run with a `waiting_approval` node whose approval is `approved`, one
  `ready` node, and threshold-many failed invocations → assert
  `checkStallBoundary` does **not** pause;
- seed the same without any approved/pending approval work → assert it does pause;
- seed the wedged shape and call `ResumeRun` + the resume job → assert the
  approved approval is consumed and the node reaches a terminal state.

## Build + retest
Go only (`docker compose build rtw`). Retest: fresh lab engagement, approve
approvals one at a time, verify the run never parks with
`pending_approvals=0` while nodes are `waiting_approval`/`ready`.
