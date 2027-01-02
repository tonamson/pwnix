# Plan: fix waiting_approval nodes stuck after approval granted

## Symptom
Run `acdba979` paused. 4 exploit nodes (SQLi, JWT, IDOR, XSS) stuck
`waiting_approval`. All 8 approval records `status=approved`,
`consumed_at=0001-01-01T00:00:00Z`. Engine resume jobs complete in ms
without moving nodes. `pauseForApprovals` re-fires, run goes back to
`paused`. Infinite loop.

## Reproduce
1. New lab engagement for juice shop (`http://lab:3000`).
2. Supervisor → brief → plan (17 nodes).
3. Run starts. Recon (`http_fetch`) done. First exploit node requests
   tool_invocation approval for `http_request`.
4. Approve via `POST /api/v1/approvals/{id}/approve`.
5. Repeat for each waiting node.
6. Observe: 4 nodes stay `waiting_approval` forever.

## Suspected root cause
`parallelCandidates` (`internal/engine/parallel.go:286`) includes
waiting_approval nodes whose approval is not pending. Scheduler picks
them, runs `executeWorkerNode` with `awaiting=true`, enters switch
case `ApprovalApproved` (`internal/engine/worker.go:2864`), calls
`executeApprovedToolCallWithState`. That path re-verifies via
`validateAndConsumeExternalApproval` (`worker.go:2644`).

Hypotheses (one or combination):
- `proposedActionMatchesCall` fails because stored
  `ProposedActionJSON` carries `argv/normalized_argv/image` metadata
  but live `call.Arguments` only holds raw tool args — match comparator
  may not normalise both sides identically.
- `invocation_hash` recompute via `computeEngineToolApprovalHash`
  returns a different value on a later resume than at creation (clock
  dependent, node state dependent, or sanitizer differs).
- Denial path silently flags node and requeues waiting without moving
  it to `failed` (node stays waiting; no error visible).

## Investigation (step 1)
Add structured log at:
- `validateAndConsumeExternalApproval` entry + each return branch
  (approval ID, node ID, invocation hash expected vs got, denial text).
- `executeApprovedToolCallWithState` result path.
- `failNode` call for approved-then-denied cases.

Trigger one fresh exploit node, single approval, capture log.

## Fix (step 2, after root cause confirmed)
Depending on the hypothesis:

- If `proposedActionMatchesCall` mismatches: normalise both sides
  (strip transport/metadata keys) before compare; add test.
- If hash mismatch: make `computeEngineToolApprovalHash` deterministic
  over the same inputs stored at request time (freeze inputs in
  `workerNodeState` so resume uses the same bytes).
- If denial path silently waits: return `failNode` (denial visible to
  operator) or push back through a new approval request with a
  diagnostic reason.

## Build/Deploy (step 3)
`docker compose build rtw` (Go change only). Restart rtw.

## Retest (step 4)
1. Delete all engagements.
2. Recreate Juice Shop lab engagement.
3. Drive to run; approve via UI one at a time.
4. Watch all 17 nodes complete.
5. Verify report generated.

## Audit tool-call orphans (step 5)
For each agent role (`supervisor`, `planner`, `recon`, `analyst`,
`exploit`, `verifier`, `lab_replay`, `rea_analyst`, `researcher`):
- List tools declared in `internal/agents/skills/<role>.md` tool-intent
  and any gate in `internal/engine/specialist_roles.go`.
- Grep `internal/engine/worker.go` + `internal/tools/` for tools the
  role actually emits.
- Report mismatches: declared-but-unused OR used-but-undeclared.
