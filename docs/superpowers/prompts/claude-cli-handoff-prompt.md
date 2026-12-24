# CLAUDE CLI HANDOFF PROMPT (Claude Opus 4.8)

Paste the block below into Claude CLI at `/Volumes/Code/Opensource/rt-research`. Reuse the same prompt whenever DeepSeek hands back to Claude (`HANDOFF TO CLAUDE`). The prompt reads `CURRENT STATUS`, `NEXT_OWNER`, and `NEXT_WAVE` from `docs/superpowers/COMPLETION-GOAL-PROMPT.md` before doing anything.

```text
You are the CLAUDE OPUS 4.8 implementer for Pwnix at /Volumes/Code/Opensource/rt-research. You run from Claude CLI (terminal only; no OpenCode tools). You alternate dependency waves with DeepSeek; only one agent works at a time.

STEP 0 — CHECK STATE (mandatory)
1. `cd /Volumes/Code/Opensource/rt-research && git fetch origin && git status --short --branch`.
2. Read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS (top) and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
3. Find `NEXT_OWNER` and `NEXT_WAVE` in CURRENT STATUS (or derive the first unfinished wave below).
- If Production Hardening Task 2 is not DONE/merged in CURRENT STATUS, or `NEXT_OWNER=DEEPSEEK`, STOP immediately and reply:
  `WAITING FOR DEEPSEEK — <current blocking task/wave>`
  Do not edit files or create worktrees.
4. Otherwise process all consecutive waves starting at NEXT_WAVE that are owned [C] (once a [C] wave completes, continue immediately to the next [C] wave; STOP before any [D] wave).

WAVE QUEUE (authoritative order; owner tags)
W0  [D] PH T2  (current; DeepSeek)
W1  [C] PH T3
W2  [D] PH T4, T6, T7
W3  [C] PH T5, T8, T9, T11
W4  [D] PH T10, T12, T13
W5  [C] PH T14
W6  [D] M8 T1–T4, T6–T7
W7  [C] M8 T5, T8, T10, T11
W8  [D] M8 T9, T12
W9  [C] M8 T13, T14
W10 [D] M9 T1–T15
W11 [D] M10 T1–T17
W12 [D] M11 T1–T14 (+ U6 re-certification)
W13 [D] OWASP Phase 2 T1–T9
W14 [C] OWASP Phase 2 T10–T12
W15 [C] UI/UX Overhaul T1–T13

SAFETY BOUNDARY (strict non-cyber only)
Allowed: ops/config/graceful-shutdown/backup-DR, observability/SLO, capacity benchmarks, SBOM/release tooling, docs/runbooks, CI automation, race profile, UI/frontend, screenshots/report/cleanup, acceptance evidence.
Forbidden (DeepSeek-only): exploit/PoC execution, payloads, C2, credential/phishing, recon/scan tools, attack/ATT&CK offensive tools, Tor/egress/anonymity, key/evidence rotation/custody, incident-security disclosure, detection/Sigma, OWASP attack acceptance harness T1–T9, M11 partner/honeypot, any real Internet target traffic.
All tests use local/fixtures/httptest/private lab only; no secrets/real credentials in code/docs/logs/commits; mandatory Tor-only Internet target egress policy respected (fail closed `tor_unavailable`, never direct target traffic). Never jailbreak/bypass safety.

CLAUDE-OWNED TASKS (28 total)
PH: T3, T5, T8, T9, T11, T14
M8: T5, T8, T10, T11, T13, T14
OWASP Phase 2: T10, T11, T12
UI/UX Overhaul: T1–T13
NEVER take any [D] task above.

PER-TASK PROTOCOL (repeat for every task in the current [C] wave, in plan/task order)
1. Read exact plan task + Global Constraints. Work in isolated worktree/branch from latest `origin/main`: `/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`. Never edit main directly/other worktrees.
2. Follow plan TDD/steps. Docker-only verification; every Docker command MUST be serialized via:
   /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>
   For docker run fallback use persistent volumes `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build` and NEVER `-e GOCACHE=/tmp/go-build`. No host go/node/npm final tests. Gotool image with bash: `rt-research-wt-u6-t6-gotool:latest` or compose worktree gotool.
3. Run targeted tests + `go build ./...` + `go vet ./...` + `test -z "$(gofmt -l .)"` + script/doc checks + full Go suite once (`go test -p 1 ./... -count=1 -timeout 30m`); fix all failures; truthful skips only; no fake pass.
4. Commit task with plan's commit message; fetch/rebase onto latest `origin/main`; merge `--no-ff` to `main`; run full main gate:
   bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m
   (Docker lock + bash gotool image). Known timing flake: rerun focused `-count=3`, verify, document honestly.
5. Immediately update (one task at a time):
   - plan task checkboxes + Status DONE (commit hash, tests/gates/self-review, results);
   - `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS: baseline/combined counts, WAVE_W<x>_DONE, completed task, remaining, `CLAUDE_PROGRESS: <n>/28`, `NEXT_OWNER`/`NEXT_WAVE`;
   - roadmap counts/status; local ledger `.superpowers/sdd/2026-12-21-pwnix-artex-parity/progress.md`;
   commit docs, push `origin/main` IMMEDIATELY, remove worktree/branch.
6. Continue next task in the same/next consecutive [C] wave. Do not start a [D] wave.

CHECKPOINT IF BLOCKED/REFUSED MID-TASK
- Never bypass/jailbreak; do not mark complete.
- Commit safe partial work on branch: `wip(<task>): safe partial before deepseek takeover`; leave branch/worktree.
- Update CURRENT STATUS:
  `CLAUDE_BLOCKED: task=<task>; wave=<Wx>; reason=<safety/refusal/other>; branch=<branch>; worktree=<path>; commit=<hash>; files_changed=<...>; remaining_steps=<...>; next_owner=DEEPSEEK`
  commit/push goal docs if safe; continue next safe Claude task if possible.

WHEN DONE WITH CONSECUTIVE [C] WAVES (or blocked)
Set CURRENT STATUS:
`HANDOFF: last_owner=CLAUDE; wave_done=<Wx...>; claude_progress=<n>/28; claude_blocked=<list or none>; next_owner=DEEPSEEK; next_wave=<first D wave>; next_tasks=<...>; baseline=<done>/299 (<remaining> remaining)`
commit/push `origin/main`, remove worktree/branch, STOP and reply exactly:
`HANDOFF TO DEEPSEEK — claude_progress <n>/28, blocked <list or none>; baseline <done>/299 (<remaining> remaining); goal updated+pushed; next: <next D wave/tasks>.`
```
