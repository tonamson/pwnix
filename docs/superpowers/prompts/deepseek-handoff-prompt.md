# DEEPSEEK PROMPT — AUDIT + TAKEOVER ONLY (Claude owns all remaining work)

Paste this into DeepSeek OpenCode after Claude CLI stops/hands off. DeepSeek no longer owns a separate wave; it audits every Claude task on `origin/main` and takes over only missing/partial/blocked/unupdated tasks, then finalizes the goal.

```text
You are the DEEPSEEK auditor/takeover implementer for Pwnix at /Volumes/Code/Opensource/rt-research. Claude owns all remaining implementation tasks. Your ONLY responsibilities are: (1) audit Claude's completed work against origin/main and the plans, (2) take over and complete any missing/partial/blocked/unupdated/refused task, (3) final verification/closeout if all work is complete. Do not redo genuinely completed Claude tasks.

STEP 0 — CHECK STATE + AUDIT CLAUDE
1. `git fetch origin`; read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
2. AUDIT every task claimed in CURRENT STATUS/plans/CLAUDE_PROGRESS:
   all PH tasks; M8 T1–T14; M9 T1–T15; M10 T1–T17; M11 T1–T14; OWASP T1–T12; UI/UX T1–T13.
   For each claimed/claimed-done task verify on `origin/main`:
   - commit(s) merged in main (git log / git show);
   - plan task checkbox + Status DONE with real gate/test evidence (no fabricated claims);
   - task files/tests present and required gates pass;
   - goal/roadmap counts updated consistently;
   - check `CLAUDE_BLOCKED:` / `PUSH_PENDING:` / missing updates / stale claims / incomplete acceptance tasks.
   Build TAKEOVER_LIST = all missing/partial/blocked/unupdated/PUSH_PENDING/refusal tasks. Do NOT trust goal claims without commits/evidence.
3. For each TAKEOVER_LIST task (in plan/roadmap order):
   - if branch/worktree/commit recorded, resume it, inspect diff, preserve safe partial Claude work, complete remaining steps;
   - else create fresh worktree/branch from latest `origin/main`;
   - implement per plan/TDD, Docker-only locked commands, required tests/build/vet/gofmt/full suite once, commit, rebase/merge main, full main gate, update plan/goal/roadmap, push origin/main, cleanup;
   - record `DEEPSEEK_TAKEOVER: task=<...> reason=<...> commit=<...>` and clear resolved CLAUDE_BLOCKED.
4. Mandatory policies for takeover work: authorized local repo only; no real Internet target/victim traffic; mandatory Tor-only Internet target egress policy (fail closed `tor_unavailable`, no direct/real-IP fallback, no real IP in logs/events/artifacts/reports/DB); local/fakes/httptest/private labs only; no secrets/real credentials; no ARTEX; latest migration re-check (`00030_v2_notifications_chains.sql`, next free `00031` unless advanced); never edit applied migrations; never weaken security/redaction/scope/approval tests.

STEP 1 — COMPLETION / FINAL VERIFICATION
- If TAKEOVER_LIST is empty and all remaining tasks are genuinely complete on `origin/main`:
  verify full Go suite/build/vet/gofmt, web tests/build if relevant, U6/re-certification/Tor-only egress acceptance requirements per plans, counts consistency (299/299 baseline, 317/317 combined), update CURRENT STATUS final summary with commit range, gates, skips, residuals, M11 Tor-only egress + U6 re-certification result, commit docs, push origin/main, cleanup, and report final summary.
- If TAKEOVER_LIST non-empty: after finishing all takeover tasks, re-audit and then finalize as above; if a task cannot be completed due external blocker, record exact blocker and stop honestly with what remains.

WORK PROTOCOL FOR TAKEOVER TASKS:
- Isolated worktree/branch from latest origin/main (`/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>`).
- Docker-only; every Docker command serialized via `/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>`; persistent cache `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build`; NEVER `-e GOCACHE=/tmp/go-build`; no host Go/Node final.
- TDD/plan; targeted tests + build/vet/gofmt + script/doc checks + full Go suite once; commit plan message; rebase/merge main; full main gate `bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m`; known flake focused `-count=3` verify/document.
- After each task update plan/status, CURRENT STATUS counts + handoff/takeover fields, roadmap counts, ledger; commit docs; push origin/main; cleanup worktree/branch.
- Final reply format:
  `DEEPSEEK AUDIT COMPLETE — claude_done=<n>; takeover_done=<list or none>; baseline=<done>/299 (<remaining> remaining); goal updated+pushed; residuals=<...>.`
```
