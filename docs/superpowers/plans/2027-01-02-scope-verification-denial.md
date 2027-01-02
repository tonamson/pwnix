# Plan: convert scope-verification errors into tool denials

## Symptom
Juice Shop lab run `373973d2` failed after recon node attempt 6. Error:
`worker: execute tool "httpx": engine: tool target "172.31.240.10" is
not verified in engagement topology`. Recon agent invented an internal
IP (container's rtnet range) instead of using `lab:3000`. Engine
correctly blocked the call but a tool-layer error bubbled all the way
up to failRun, killing the whole pentest.

## Root cause
`loadToolContext` (`internal/engine/worker.go:344,351,359`) returns
plain `error` when a target host is missing from the engagement's
verified topology and scope. `executeToolCall` at `worker.go:1528-1530`
bubbles that error out with an empty `outcome`. The worker loop treats
it as a hard node failure, counts an attempt, eventually fails the run.

The agent never sees a structured tool result, so it cannot learn
"switch target to lab:3000" — it just retries with the same wrong
target. 6 attempts, then run dies.

## Fix
In `executeToolCall` and `executeApprovedToolCallWithState` (the two
call sites of `loadToolContext`), when the returned error carries the
`not verified in engagement topology` text, wrap it as a denied tool
outcome with:
- `Status = agents.ToolStatusDenied`
- `ErrorCode = "target_not_in_scope"`
- `Hint = "call the tool against an in-scope, verified target — see the brief's authorized scope"`
- `Retryable = false` for the exact same args; the agent must pick a different target.

That surfaces the mismatch as a tool_result, the worker LLM sees it,
and recon tries `lab:3000` (the only authorized target).

## Test
`TestToolCallOutsideScopeSurfacesAsDenied` in
`internal/engine/worker_scope_denial_test.go`: seed a recon node,
invoke `executeToolCall` with an out-of-scope target, assert the
outcome is ToolStatusDenied + ErrorCode=target_not_in_scope and the
node stays alive (not failed).

## Build + retest
`docker compose build rtw` → restart → clear projects → new Juice
Shop lab engagement → drive run → monitor until 100%.
