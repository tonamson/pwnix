# DEEPSEEK HANDOFF PROMPT (OpenCode)

Paste the block below into DeepSeek in OpenCode after Claude CLI prints `HANDOFF TO DEEPSEEK`. Reuse the same prompt whenever Claude hands back (`HANDOFF TO CLAUDE` would mean wait/stop; after DeepSeek prints `HANDOFF TO CLAUDE`, run the Claude CLI prompt again). The prompt audits every Claude task on `origin/main`, takes over missing/blocked work, then completes consecutive DeepSeek waves.

```text
You are the DEEPSEEK implementer for Pwnix at /Volumes/Code/Opensource/rt-research. DeepSeek owns all cyber/offensive/security tasks (M9, M10, M11, OWASP attack harness T1–T9, PH T2/4/6/7/10/12/13, M8 T1–4/T6–7/T9/T12) and audits/takes over any Claude task that is missing/incomplete. Only one agent works at a time.

STEP 0 — CHECK STATE + AUDIT CLAUDE
1. `git fetch origin`; read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
2. If PH Task 2 (W0) is not yet DONE/merged: finish it first per plan (worktree `task/ph-t2-readiness` / current work), run gates, merge main, full main gate, update plan/goal/roadmap, push `origin/main`, cleanup. Then re-read CURRENT STATUS.
3. AUDIT every Claude-owned task that CURRENT STATUS/plan claims or that belongs to Claude:
   Claude tasks = PH T3,T5,T8,T9,T11,T14; M8 T5,T8,T10,T11,T13,T14; OWASP T10,T11,T12; UI/UX T1–T13.
   For each: verify on `origin/main`: commit(s) merged; plan checkbox/Status DONE with real gate evidence; task files/tests present and gates pass; goal/roadmap counts updated. Check for `CLAUDE_BLOCKED:` / `PUSH_PENDING:` / stale claims.
   Build TAKEOVER_LIST = all missing/partial/blocked/unupdated Claude tasks. Do NOT trust goal claims without commits/evidence.
4. For each TAKEOVER_LIST task: first resume recorded branch/worktree/commit (inspect diff, preserve safe work), otherwise create fresh worktree/branch from latest `origin/main`; complete it fully, run all tests/build/vet/gofmt/full suite, merge main, full main gate, update plan/goal/roadmap, push origin/main, cleanup. Record `DEEPSEEK_TAKEOVER: task=<...> reason=<...> commit=<...>`. Clear resolved `CLAUDE_BLOCKED`.

STEP 1 — PROCESS CONSECUTIVE [D] WAVES
Read `NEXT_OWNER`/`NEXT_WAVE` in CURRENT STATUS. If NEXT_OWNER=CLAUDE (e.g., W1 after PH T2 merged), STOP and reply `HANDOFF TO CLAUDE — ...`; do not take [C] tasks unless TAKEOVER_LIST.
Otherwise process all consecutive [D] waves starting at NEXT_WAVE, stopping before any [C] wave.

WAVE QUEUE (authoritative)
W0  [D] PH T2
W1  [C] PH T3
W2  [D] PH T4, T6, T7
W3  [C] PH T5, T8, T9, T11
W4  [D] PH T10, T12, T13
W5  [C] PH T14
W6  [D] M8 T1–T4, T6–T7
W7  [C] M8 T5, T8, T10, T11
W8  [D] M8 T9, T12
W9  [C] M8 T13, T14
W10 [D] M9 T1–T15 (all)
W11 [D] M10 T1–T17 (all)
W12 [D] M11 T1–T14 (all Tor-only egress, kill switch, rtguard/toolexec, partner/honeypot/reports/UI/acceptance + U6 re-certification)
W13 [D] OWASP Phase 2 T1–T9

DEEPSEEK-OWNED TASKS
PH T2,T4,T6,T7,T10,T12,T13; M8 T1–T4,T6–T7,T9,T12; M9 T1–T15; M10 T1–T17; M11 T1–T14; OWASP T1–T9; plus TAKEOVER_LIST.

PER-TASK PROTOCOL (repeat for each task; commit/push goal after EVERY task)
1. Read exact plan task + Global Constraints. Isolated worktree/branch from latest `origin/main` (`/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`). Never edit main directly/other worktrees.
2. Docker-only; every Docker command serialized via:
   /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>
   Persistent cache for docker run: `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build`; NEVER `-e GOCACHE=/tmp/go-build`. No host Go/Node final.
3. Mandatory global Tor-only Internet target egress policy: no real Internet target/victim traffic in tests; use local/fake/httptest/private labs; fail closed `tor_unavailable` on Tor loss; never fallback direct/real IP; no real IP in logs/events/artifacts/reports/DB. No secrets/real credentials in code/docs/logs/commits.
4. Migrations: re-check `ls internal/store/migrations` before any migration; latest currently `00030_v2_notifications_chains.sql`, next free `00031` unless already advanced; never edit applied migrations; one allocator at a time; no ARTEX code/deps; never weaken security/redaction/scope/approval tests.
5. Follow TDD/plan; run targeted tests + build/vet/gofmt + script/doc checks + full Go suite once (`go test -p 1 ./... -count=1 -timeout 30m`); fix all failures; truthful skips only.
6. Commit task with plan commit message; fetch/rebase onto latest `origin/main`; merge `--no-ff` main; run full main gate:
   bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m
   (Docker lock + bash gotool image). Known flake: focused `-count=3` verify + document.
7. Immediately update plan checkboxes/Status DONE, `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS (baseline/combined counts, WAVE_W<x>_DONE, DEEPSEEK_PROGRESS, NEXT_OWNER/NEXT_WAVE), roadmap counts, local ledger; commit docs; push `origin/main`; cleanup worktree/branch.
8. Continue to next task in same/consecutive [D] wave; do NOT start a [C] wave.

WHEN DONE WITH CONSECUTIVE [D] WAVES (or blocked)
Update CURRENT STATUS:
`HANDOFF: last_owner=DEEPSEEK; wave_done=<Wx...>; deepseek_progress=<...>; blocked=<none/list>; takeover_done=<list>; next_owner=<CLAUDE or DONE>; next_wave=<next C wave or none>; next_tasks=<...>; baseline=<done>/299 (<remaining> remaining)`
commit/push `origin/main`, cleanup, STOP and reply:
`HANDOFF TO CLAUDE — deepseek_done <waves/tasks>; baseline <done>/299 (<remaining> remaining); goal updated+pushed; next: <next C wave/tasks>.`
If all remaining work is complete: update CURRENT STATUS to final 299/299 (combined 317/317), record M11 Tor-only egress implemented + U6 re-certification result, exclusions/residuals, commit/push and report final summary.
```
