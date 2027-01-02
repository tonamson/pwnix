# Plan: stall watchdog pauses a live lab run at 68 tool calls and cannot be resumed past it

2027-01-02 09:46 UTC, run `08811264-aa7d-43e7-88d6-5e495c354a8c` (Juice Shop lab,
engagement `3c06096d-58bc-4c49-8fe0-4467636785af`).

## Symptom
Run wedged at `step 5/19`:

```
run = paused, pending_approvals = 0
nodes: done 5 · ready 2 · waiting_approval 4 · pending 5
approvals: 17 approved, 4 of them `consumed_at = 0001-01-01` (never consumed)
```

Events (GET /api/v1/runs/{id}/events SSE):

```
09:46:32 approval_decided      f6c9c48a (node ec45813a exploit-info-disclosure)
09:46:32 run_resume_requested
09:46:32 node_started          9f494262 analyst-impact-chain-map
09:46:32 node_started          ec45813a exploit-info-disclosure
09:46:32 tool_call             http_request (approval f6c9c48a)
09:46:32 tool_result           status=done
09:46:32 run_paused            {"reason":"no_progress_watchdog"}   ← same second
```

From then on nothing moves: the operator has nothing to approve (0 pending), the
UI shows `paused`, and the four approved-but-unconsumed nodes stay
`waiting_approval` forever.

## Root cause
`internal/engine/engine.go::checkStallBoundary` (the no-progress watchdog):

1. **Wrong threshold.** The lab threshold (`stallNoProgressToolCallsLab = 400`)
   only applied when the engagement policy had `AutoApproveHTTPFetch`:

   ```go
   if pol, perr := e.loadPolicy(ctx, run.EngagementID); perr == nil && pol.AutoApproveHTTPFetch {
       threshold = stallNoProgressToolCallsLab   // 400
   }
   ```

   A declared `environment=lab` engagement with **manual** approvals fell back to
   `stallNoProgressToolCalls = 50`. The run had made 68 tool calls with zero
   findings yet (still in recon/exploit-1) → watchdog fires.

2. **The window never resets on resume.** `since` was derived only from finding
   timestamps (`CreatedAt`/`UpdatedAt`). With no findings in the run, `since` is
   the zero time, so *every* invocation since run start counts. After the
   operator resumes, the very next tool call re-crosses 50 → pause again → the
   run can never move past the pause (observed twice: run `fde57a58` at 09:07
   and run `08811264` at 09:46).

## Fix (`internal/engine/engine.go::checkStallBoundary`)
- Lab threshold applies when `engagement.Environment.Effective() == lab` **or**
  the policy auto-approves http fetch. Production stays at 50.
- `since` is raised to the newest `run_resume_requested` event of the run, so an
  operator/approval resume opens a fresh window. Calls after the resume still
  count against the threshold — the bound is kept, it is not removed.

## Test (RED → GREEN)
`internal/engine/watchdog_lab_resume_test.go`
- `TestStallWatchdogLabEngagementUsesLabThreshold` — lab engagement, manual
  approvals, 60 done invocations, no findings → no pause; 402 → `errPaused`.
  RED: `engine: run paused: no_progress_watchdog`.
- `TestStallWatchdogWindowResetsOnResume` — 55 invocations → paused; append
  `run_resume_requested` → no pause; 55 more after the resume → paused again.
  RED: same error on the "resume must reset" assertion.

## Build
Go only: `docker compose build rtw && docker compose up -d --no-build rtw`.

## Retest
State machine untouched → **resume the existing run** (no project clear):
`POST /api/v1/runs/08811264-…/resume`, then confirm the four approved nodes get
consumed and the run advances past 68 tool calls without pausing.
