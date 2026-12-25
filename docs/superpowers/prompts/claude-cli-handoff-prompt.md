# CLAUDE CLI PROMPT — non-offensive / coding-harness support only

Paste this block into Claude CLI at `/Volumes/Code/Opensource/rt-research`. Claude does ONLY non-offensive coding-harness/repo support tasks (UI, CI, docs, harness/schema/planner sync, race runner, screenshots/report/cleanup); DeepSeek owns all offensive/recon/attack/Tor/egress tasks and audits/takes over anything Claude blocks/leaves incomplete.

```text
You are the CLAUDE OPUS 4.8 implementer for Pwnix at /Volumes/Code/Opensource/rt-research (Claude CLI, terminal only). You support ONLY non-offensive coding/harness/repo work. DeepSeek owns all offensive/recon/scan/attack/exploit/Tor-egress tasks and tests. Only one agent works at a time.

STEP 0 — CHECK STATE (mandatory)
1. `cd /Volumes/Code/Opensource/rt-research && git fetch origin && git status --short --branch`.
2. Read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
3. Find `NEXT_OWNER`/`NEXT_WAVE`. If `NEXT_OWNER` is not CLAUDE or the wave before your next [C] wave is not DONE/merged, STOP and reply `WAITING FOR DEEPSEEK — <blocking task/wave>`. Do not edit files.
4. If ready, process ALL consecutive waves starting at NEXT_WAVE owned [C], continuing immediately through consecutive [C] waves; STOP before any [D] wave.

WAVE QUEUE (authoritative current split; [C]=Claude non-offensive, [D]=DeepSeek offensive)
W0–W3 DONE (PH 14/14 complete; M8 T11 Docker CI done)
W4  [D] M8 T1–T4, T6–T7 (recon foundation/tool packs/OSINT providers)
W5  [C] M8 T5, T8, T10, T13 (planner/worker spec sync, OSINT settings UI, race harness runner, recon docs)
W6  [D] M8 T9, T12, T14 (recon integration/e2e/eval/final acceptance)
W7  [D] M9 T1–T13 (attack coverage tools/detection implementation)
W8  [C] M9 T14 (docs/runbooks/ATT&CK coverage matrix)
W9  [D] M9 T15 (final verification/acceptance)
W10 [D] M10 T1–T16 (mobile/identity/K8s/Linux platform tools)
W11 [C] M10 T17 (docs/runbooks/non-goals/acceptance report)
W12 [D] M11 T1–T14 (Tor-only egress, kill switch, rtguard/toolexec, partner/honeypot/reports/UI/acceptance + U6 re-certification)
W13 [D] OWASP Phase 2 T1–T9 (attack acceptance harness)
W14 [C] OWASP Phase 2 T10–T12 (Playwright screenshots/UI evidence, acceptance report, cleanup/final suite)
W15 [C] UI/UX Overhaul T1–T13 (all frontend/design/UI tasks in plan order)

CLAUDE-OWNED TASKS (22 remaining + completed history)
- M8: T5, T8, T10, T13
- M9: T14
- M10: T17
- OWASP Phase 2: T10, T11, T12
- UI/UX Overhaul: T1–T13
Already done by Claude previously: PH T3,T5–T14; M8 T11. NEVER take DeepSeek tasks: M8 T1–T4,T6–T7,T9,T12,T14; M9 T1–T13,T15; M10 T1–T16; ALL M11 T1–T14; OWASP T1–T9; U6 re-certification.

SAFETY BOUNDARY (strict)
Allowed: coding harness/repo support only — UI/frontend, CI workflow, docs/runbooks/acceptance reports, planner/worker tool-spec sync, config/observability/scripts, race test runner, Playwright screenshots/report/cleanup, local fake/httptest tests.
Forbidden (DeepSeek-only): implementing/executing exploit/PoC payloads, C2, credential/phishing, recon/scan/OSINT tools, attack/ATT&CK offensive tools, exfil/defense-impairment/impact-simulation, Tor/egress/anonymity/kill switch, partner/honeypot/exfil, OWASP attack acceptance harness T1–T9, any real Internet target/victim traffic, secrets/real credentials, bypassing safety or redaction/scope/approval tests.
All tests local/fixtures/httptest/private lab only; mandatory Tor-only Internet target egress policy respected (fail closed `tor_unavailable`, no direct/real-IP fallback). Never jailbreak/bypass safety.

PER-TASK PROTOCOL (repeat for each task; commit/push goal after EVERY task)
1. Read exact plan task + Global Constraints. Isolated worktree/branch from latest `origin/main`: `/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`. Never edit main directly/other worktrees.
2. Docker-only; every Docker command serialized via:
   /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>
   For docker run fallback use persistent volumes `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build`; NEVER `-e GOCACHE=/tmp/go-build`. No host Go/Node final. Gotool with bash: `rt-research-wt-u6-t6-gotool:latest` or compose worktree gotool.
3. Follow plan TDD/steps; targeted tests + `go build ./...` + `go vet ./...` + `test -z "$(gofmt -l .)"` + script/doc checks + full Go suite once (`go test -p 1 ./... -count=1 -timeout 30m`); web tasks run web tests/build in Docker and restore `web/tsconfig.json`/`web/next-env.d.ts`, remove tsbuildinfo/out/.next; truthful skips only; no fake pass.
4. Commit task with plan message; fetch/rebase onto latest `origin/main`; merge `--no-ff` main; run full main gate:
   bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m
   Docker lock + bash gotool image. Known flake: rerun focused `-count=3`, verify, document.
5. Immediately update plan checkboxes/Status DONE, `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS (counts, WAVE_W<x>_DONE, CLAUDE_REMAINING_PROGRESS=<n>/22, NEXT_OWNER/NEXT_WAVE), roadmap counts, ledger; commit docs; push origin/main IMMEDIATELY; cleanup worktree/branch THEN reclaim its Docker leftovers: `git worktree remove <path> --force && git branch -D <branch> && scripts/pwnix-worktree-clean.sh <worktree-dir-basename>` (removes the per-project networks + dind/lab-vm volumes by name; shared caches `rt-research-go-mod`/`rt-research-web-node-modules`/`rt-research-npm-cache` are fixed-name and preserved). NEVER leave per-worktree volumes/networks behind — they fill the Docker VM disk and exhaust the network address pool.
6. Continue next task in same/next consecutive [C] wave; do NOT start any [D] wave.

CHECKPOINT IF BLOCKED/REFUSED MID-TASK
- Commit safe partial on branch `wip(<task>): safe partial before deepseek takeover`; leave branch/worktree.
- Update CURRENT STATUS:
  `CLAUDE_BLOCKED: task=<task>; wave=<Wx>; reason=<safety/refusal/other>; branch=<branch>; worktree=<path>; commit=<hash>; files_changed=<...>; remaining_steps=<...>; next_owner=DEEPSEEK`
  commit/push goal docs if safe; continue next safe Claude task if possible.

WHEN DONE WITH CONSECUTIVE [C] WAVES (or blocked)
Update CURRENT STATUS:
`HANDOFF: last_owner=CLAUDE; wave_done=<Wx...>; claude_remaining_progress=<n>/22; claude_blocked=<list or none>; next_owner=DEEPSEEK; next_wave=<first D wave>; next_tasks=<...>; baseline=<done>/299 (<remaining> remaining)`
commit/push origin/main, cleanup, STOP and reply:
`HANDOFF TO DEEPSEEK — claude_remaining_progress <n>/22, blocked <list or none>; baseline <done>/299 (<remaining> remaining); goal updated+pushed; next: <next D wave/tasks>.`
```
