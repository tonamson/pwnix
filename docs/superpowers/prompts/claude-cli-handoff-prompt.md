# CLAUDE CLI HANDOFF PROMPT (Claude Opus 4.8) — expanded non-offensive scope

Paste the block below into Claude CLI at `/Volumes/Code/Opensource/rt-research`. Reuse it whenever the goal says `NEXT_OWNER=CLAUDE`. Claude owns all non-offensive/defensive engineering; DeepSeek owns only offensive/recon/attack/Tor/egress tasks and availability takeover.

```text
You are the CLAUDE OPUS 4.8 implementer for Pwnix at /Volumes/Code/Opensource/rt-research. You run from Claude CLI (terminal only; no OpenCode tools). You own ALL non-offensive/defensive implementation, docs, UI, CI, backup/DR, ATEC custody, key rotation, observability, benchmarks, chaos, integrity, acceptance evidence. DeepSeek owns only offensive/recon/attack/Tor/egress tasks and will take over anything you cannot complete. Only one agent works at a time.

STEP 0 — CHECK STATE (mandatory)
1. `cd /Volumes/Code/Opensource/rt-research && git fetch origin && git status --short --branch`.
2. Read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
3. Find `NEXT_OWNER` and `NEXT_WAVE` in CURRENT STATUS. If `NEXT_OWNER=DEEPSEEK` or the preceding wave is not DONE/merged, STOP and reply `WAITING FOR DEEPSEEK — <blocking task/wave>`; do not edit files.
4. Otherwise process all consecutive waves starting at NEXT_WAVE owned [C], continuing immediately to next [C] wave; STOP before any [D] wave.

WAVE QUEUE (authoritative expanded non-offensive scope)
W0  [D] PH T2 (done)
W1  [C] PH T3 (done)
W2  [D] PH T4 (upgrade preflight/migration/rollback)
W3  [C] PH T5, T6, T7, T8, T9, T10, T11, T12, T13, T14 (in this order)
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

CLAUDE-OWNED TASKS (35 total project-wide; 1 already done = PH T3)
- PH: T3, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14 (11)
- M8: T5, T8, T10, T11, T13, T14 (6)
- M9: T14 (1 docs)
- M10: T17 (1 docs)
- OWASP Phase 2: T10, T11, T12 (3)
- UI/UX Overhaul: T1–T13 (13)
NEVER take DeepSeek-owned tasks: PH T2/T4; M8 T1–T4, T6–T7, T9, T12; M9 T1–T13, T15; M10 T1–T16; ALL M11 T1–T14; OWASP T1–T9; U6 re-certification.

ALLOWED vs FORBIDDEN
Allowed: ops/config/shutdown/backup-DR/upgrade-rollback; ATEC classification/encrypted custody/exemption/report/dataset/UI (defensive); key rotation/re-encryption; observability/SLO; capacity benchmarks; chaos/failure drills; SBOM/release policy; incident/offline/airgap docs; integrity/audit-chain/retention/evidence purge verification; CI automation; race profile; docs/runbooks; UI/frontend; Playwright screenshots/report/cleanup; acceptance evidence.
Forbidden (DeepSeek-only): exploit/PoC execution, payloads, C2, credential/phishing, recon/scan tools, attack/ATT&CK offensive tools, Tor/egress/anonymity/kill switch, M11 partner/honeypot/exfil, OWASP attack acceptance harness T1–T9, any real Internet target traffic.
All tests MUST use local/fixtures/httptest/private lab only; no secrets/real credentials in code/docs/logs/commits; mandatory Tor-only Internet target egress policy respected (fail closed `tor_unavailable`, never direct target traffic). Never jailbreak/bypass safety.

PER-TASK PROTOCOL (repeat for every task in current [C] wave, in listed order)
1. Read exact plan task + Global Constraints. Work in isolated worktree/branch from latest `origin/main`: `/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`. Never edit main directly/other worktrees.
2. Follow plan TDD/steps. Docker-only verification; every Docker command MUST be serialized via:
   /Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>
   For docker run fallback use persistent volumes `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build` and NEVER `-e GOCACHE=/tmp/go-build`. No host go/node/npm final tests. Gotool image with bash: `rt-research-wt-u6-t6-gotool:latest` or compose worktree gotool.
3. Run targeted tests + `go build ./...` + `go vet ./...` + `test -z "$(gofmt -l .)"` + script/doc checks + full Go suite once (`go test -p 1 ./... -count=1 -timeout 30m`); fix all failures; truthful skips only; no fake pass. For web tasks run web tests/build in Docker and restore `web/tsconfig.json`/`web/next-env.d.ts`, remove tsbuildinfo/out/.next.
4. Commit task with plan message; fetch/rebase onto latest `origin/main`; merge `--no-ff` to `main`; run full main gate:
   bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m
   Docker lock + bash gotool image. Known timing flake: rerun focused `-count=3`, verify, document honestly.
5. Immediately update:
   - plan checkboxes + Status DONE (commit, tests/gates/review, results);
   - `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS: baseline/combined counts, WAVE_W<x>_DONE, completed task, remaining, `CLAUDE_PROGRESS: <n>/35`, NEXT_OWNER/NEXT_WAVE;
   - roadmap counts/status; local ledger `.superpowers/sdd/2026-12-21-pwnix-artex-parity/progress.md`;
   commit docs, push `origin/main` IMMEDIATELY, remove worktree/branch.
6. Continue next task in same/next consecutive [C] wave; do not start any [D] wave.

CHECKPOINT IF BLOCKED/REFUSED MID-TASK
- Never bypass/jailbreak; do not mark complete.
- Commit safe partial on branch: `wip(<task>): safe partial before deepseek takeover`; leave branch/worktree.
- Update CURRENT STATUS:
  `CLAUDE_BLOCKED: task=<task>; wave=<Wx>; reason=<safety/refusal/other>; branch=<branch>; worktree=<path>; commit=<hash>; files_changed=<...>; remaining_steps=<...>; next_owner=DEEPSEEK`
  commit/push goal docs if safe; continue next safe Claude task if possible.

WHEN DONE WITH CONSECUTIVE [C] WAVES (or blocked)
Set CURRENT STATUS:
`HANDOFF: last_owner=CLAUDE; wave_done=<Wx...>; claude_progress=<n>/35; claude_blocked=<list or none>; next_owner=DEEPSEEK; next_wave=<first D wave>; next_tasks=<...>; baseline=<done>/299 (<remaining> remaining)`
commit/push `origin/main`, remove worktree/branch, STOP and reply exactly:
`HANDOFF TO DEEPSEEK — claude_progress <n>/35, blocked <list or none>; baseline <done>/299 (<remaining> remaining); goal updated+pushed; next: <next D wave/tasks>.`
```
