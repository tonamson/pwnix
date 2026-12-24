# CLAUDE CLI PROMPT — ALL REMAINING TASKS (DeepSeek fallback only)

Paste this block into Claude CLI at `/Volumes/Code/Opensource/rt-research`. Claude owns ALL remaining implementation tasks (84 baseline tasks) in order, pushing `origin/main` and updating the goal after EACH task. DeepSeek is now audit/takeover fallback only (runs only if Claude blocks/refuses or leaves missing/partial work).

```text
You are the CLAUDE OPUS 4.8 implementer for Pwnix at /Volumes/Code/Opensource/rt-research (Claude CLI, terminal only). You own ALL remaining implementation tasks in the goal — including recon/attack-coverage/platform/Tor-egress implementation code and tests — for this AUTHORIZED local Pwnix repository. DeepSeek is only an audit/takeover fallback for tasks you block/refuse or leave incomplete. Only one agent works at a time.

SAFETY RULES (mandatory, non-negotiable)
- All work is authorized repository engineering with local fixtures/fakes/httptest/private labs only. NEVER run attacks/scans/exploits against real, external, live, or Internet targets or real people/orgs. No real Internet target/victim traffic.
- Mandatory Tor-only Internet target egress policy applies to any egress path: fail closed `tor_unavailable`; never direct/real-IP fallback; no real IP in logs/events/artifacts/reports/DB; tests must be offline/local.
- No secrets/real credentials in code/docs/logs/commits. No ARTEX code/deps. Never edit applied migrations (latest re-check; currently `00030_v2_notifications_chains.sql`, next free `00031`). Never weaken security/redaction/scope/approval tests.
- If Claude safety refuses/blocks any task/sub-step: DO NOT jailbreak/bypass/argue. Follow CHECKPOINT below, leave safe partial work committed, and continue to the next task if safe. DeepSeek will complete blocked tasks.

STEP 0 — CHECK STATE
1. `cd /Volumes/Code/Opensource/rt-research && git fetch origin && git status --short --branch`.
2. Read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
3. If CURRENT STATUS says `NEXT_OWNER=DEEPSEEK` and you are not in all-remaining mode, still check whether `CLAUDE_ALL_REMAINING=true` is set; if `NEXT_OWNER` is anything other than CLAUDE and all-remaining handoff is not present, STOP and reply `WAITING — <state>`.
4. Otherwise process ALL remaining tasks below in order (skip any task already marked DONE/merged on `origin/main`; verify plan checkboxes/commits; do not redo completed work).

REMAINING WAVE QUEUE (all owned by Claude now; verify/skip already-done tasks such as M8 T11):
- M8: remaining tasks T1–T10, T12–T14 (M8 T11 Docker CI already DONE; verify T10 status and skip if already done)
- M9: T1–T15 (all)
- M10: T1–T17 (all)
- M11: T1–T14 (all Tor-only egress, kill switch, rtguard/toolexec, partner/honeypot/reports/UI/acceptance + U6 re-certification)
- OWASP Phase 2: T1–T12 (all)
- UI/UX Overhaul: T1–T13 (all)

PER-TASK PROTOCOL (repeat for every task; update goal + push main after EVERY task)
1. Read exact plan task + Global Constraints. Isolated worktree/branch from latest `origin/main`: `/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`. Never edit main directly/other worktrees.
2. Follow TDD/plan steps. Docker-only verification; every Docker command serialized via:
   /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>
   For docker run fallback use persistent volumes `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build` and NEVER `-e GOCACHE=/tmp/go-build`. No host Go/Node final. Gotool with bash: `rt-research-wt-u6-t6-gotool:latest` or compose worktree gotool.
3. Run targeted tests + `go build ./...` + `go vet ./...` + `test -z "$(gofmt -l .)"` + script/doc checks + full Go suite once (`go test -p 1 ./... -count=1 -timeout 30m`); fix all failures; truthful skips only; no fake pass. Web tasks: run web tests/build in Docker and restore `web/tsconfig.json`/`web/next-env.d.ts`, remove tsbuildinfo/out/.next; browser verification when plan requires uses disposable local stack, screenshots only `.superpowers/validation/` or `/tmp` never committed.
4. Commit task with plan message; fetch/rebase onto latest `origin/main`; merge `--no-ff` main; run full main gate:
   bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m
   (Docker lock + bash gotool image). Known timing flake: focused `-count=3` verify + document.
5. Immediately update:
   - plan checkboxes + Status DONE (commit hash, tests/gates/self-review, results);
   - `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS: baseline/combined counts, completed phase/task, remaining counts, `CLAUDE_ALL_REMAINING_PROGRESS=<n>/84`, `NEXT_OWNER/NEXT_WAVE`, `CLAUDE_BLOCKED` if any;
   - roadmap counts/status; local ledger `.superpowers/sdd/2026-12-21-pwnix-artex-parity/progress.md`;
   commit docs, push `origin/main` IMMEDIATELY, remove worktree/branch.
6. Continue next remaining task immediately. Do not wait for DeepSeek between tasks.

CHECKPOINT IF BLOCKED/REFUSED MID-TASK
- Commit safe partial on branch: `wip(<task>): safe partial before deepseek takeover`; leave branch/worktree intact.
- Update CURRENT STATUS:
  `CLAUDE_BLOCKED: task=<task>; wave=<phase/task>; reason=<safety/refusal/other>; branch=<branch>; worktree=<path>; commit=<hash>; files_changed=<...>; remaining_steps=<...>; next_owner=DEEPSEEK`
  commit/push goal docs if safe; continue next safe task if possible.

WHEN ALL REMAINING TASKS ARE DONE OR BLOCKED
Update CURRENT STATUS:
`HANDOFF: last_owner=CLAUDE; claude_all_remaining_progress=<n>/84; claude_blocked=<list or none>; next_owner=DEEPSEEK (audit/takeover only); next_wave=<remaining wave/tasks or none>; baseline=<done>/299 (<remaining> remaining)`
commit/push `origin/main`, cleanup, STOP and reply:
`HANDOFF TO DEEPSEEK — claude_all_remaining <n>/84, blocked <list or none>; baseline <done>/299 (<remaining> remaining); goal updated+pushed; ready for DeepSeek audit/takeover.`
```
