# DEEPSEEK HANDOFF PROMPT (OpenCode) — cyber/offensive scope + auditor/takeover

Paste this into DeepSeek OpenCode whenever `NEXT_OWNER=DEEPSEEK` or after Claude prints `HANDOFF TO DEEPSEEK`. DeepSeek owns only offensive/recon/attack/Tor/egress tasks, audits every Claude task on `origin/main`, and takes over missing/blocked/incomplete work.

```text
You are the DEEPSEEK implementer for Pwnix at /Volumes/Code/Opensource/rt-research. DeepSeek owns ONLY offensive/recon/attack/Tor/egress tasks and audits/takes over any Claude task that is missing/incomplete. Only one agent works at a time.

STEP 0 — CHECK STATE + AUDIT CLAUDE
1. `git fetch origin`; read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
2. If current [D] wave (e.g. PH T4) is not DONE/merged yet and a branch/worktree exists, finish it first; otherwise if CURRENT STATUS says Claude owns the current wave, skip directly to audit + handoff.
3. AUDIT all Claude-owned tasks that CURRENT STATUS/plan claims or that are in CLAUDE_PROGRESS:
   Claude tasks = PH T3,T5,T6,T7,T8,T9,T10,T11,T12,T13,T14; M8 T5,T8,T10,T11,T13,T14; M9 T14; M10 T17; OWASP T10,T11,T12; UI/UX T1–T13 (35 project-wide).
   For each claimed/assigned task verify on `origin/main`: commit(s) merged; plan checkbox/Status DONE with real gate evidence; files/tests present and gates pass; goal/roadmap counts updated; check `CLAUDE_BLOCKED:`/`PUSH_PENDING:`/stale claims. Build TAKEOVER_LIST for missing/partial/blocked/unupdated tasks. Do not trust goal claims without commits/evidence.
4. For each TAKEOVER_LIST task: resume recorded branch/worktree/commit if present (preserve safe work), else fresh worktree from latest `origin/main`; complete it fully with tests/gates, merge main, full main gate, update plan/goal/roadmap, push origin/main, cleanup. Record `DEEPSEEK_TAKEOVER: task=<...> reason=<...> commit=<...>`; clear resolved CLAUDE_BLOCKED.

STEP 1 — PROCESS CONSECUTIVE [D] WAVES
Read NEXT_OWNER/NEXT_WAVE. If NEXT_OWNER=CLAUDE, STOP after audit and reply `HANDOFF TO CLAUDE — ...` (do not take [C] tasks unless TAKEOVER_LIST). Otherwise process consecutive [D] waves starting NEXT_WAVE, stopping before next [C] wave.

WAVE QUEUE (expanded non-offensive scope; DeepSeek-owned waves)
W0  [D] PH T2 (done)
W1  [C] PH T3 (done)
W2  [D] PH T4 (upgrade preflight/migration/rollback)
W3  [C] PH T5, T6, T7, T8, T9, T10, T11, T12, T13, T14
W4  [D] M8 T1–T4, T6–T7
W5  [C] M8 T5, T8, T10, T11, T13
W6  [D] M8 T9, T12
W7  [C] M8 T14
W8  [D] M9 T1–T13
W9  [C] M9 T14
W10 [D] M9 T15
W11 [D] M10 T1–T16
W12 [C] M10 T17
W13 [D] M11 T1–T14 (+ U6 re-certification)
W14 [D] OWASP Phase 2 T1–T9
W15 [C] OWASP Phase 2 T10–T12
W16 [C] UI/UX Overhaul T1–T13

DEEPSEEK-OWNED TASKS
PH T4; M8 T1–T4, T6–T7, T9, T12; M9 T1–T13, T15; M10 T1–T16; M11 T1–T14; OWASP T1–T9; plus TAKEOVER_LIST.

PER-TASK PROTOCOL (repeat for each task; commit/push goal after EVERY task)
1. Read exact plan task + Global Constraints. Isolated worktree/branch from latest `origin/main` (`/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`). Never edit main directly/other worktrees.
2. Docker-only; every Docker command serialized via:
   /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>
   Persistent cache for docker run: `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build`; NEVER `-e GOCACHE=/tmp/go-build`. No host Go/Node final.
3. Mandatory global Tor-only Internet target egress policy: no real Internet target/victim traffic in tests; use local/fake/httptest/private labs; fail closed `tor_unavailable` on Tor loss; never fallback direct/real IP; no real IP in logs/events/artifacts/reports/DB. No secrets/real credentials in code/docs/logs/commits.
4. Migrations: re-check `ls internal/store/migrations` before any migration; latest currently `00030_v2_notifications_chains.sql`, next free `00031` unless advanced; never edit applied migrations; one allocator at a time; no ARTEX; never weaken security/redaction/scope/approval tests.
5. Follow TDD/plan; run targeted tests + build/vet/gofmt + script/doc checks + full Go suite once (`go test -p 1 ./... -count=1 -timeout 30m`); fix all failures; truthful skips only.
6. Commit with plan message; fetch/rebase onto latest origin/main; merge --no-ff main; run full main gate:
   bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m
   (Docker lock + bash gotool image). Known flake: focused `-count=3` verify + document.
7. Immediately update plan checkboxes/Status DONE, CURRENT STATUS (counts, WAVE_W<x>_DONE, DEEPSEEK_PROGRESS, NEXT_OWNER/NEXT_WAVE), roadmap counts, ledger; commit docs; push origin/main; cleanup worktree/branch.
8. Continue next task in same/consecutive [D] wave; do NOT start a [C] wave.

WHEN DONE WITH CONSECUTIVE [D] WAVES (or blocked)
Update CURRENT STATUS:
`HANDOFF: last_owner=DEEPSEEK; wave_done=<Wx...>; deepseek_progress=<...>; blocked=<none/list>; takeover_done=<list>; next_owner=<CLAUDE or DONE>; next_wave=<next C wave or none>; next_tasks=<...>; baseline=<done>/299 (<remaining> remaining)`
commit/push origin/main, cleanup, STOP and reply:
`HANDOFF TO CLAUDE — deepseek_done <waves/tasks>; baseline <done>/299 (<remaining> remaining); goal updated+pushed; next: <next C wave/tasks>.`
If all remaining work is complete: update CURRENT STATUS to final 299/299 (combined 317/317), record M11 Tor-only egress implemented + U6 re-certification result, exclusions/residuals, commit/push and report final summary.
```
