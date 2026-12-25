# CLAUDE CLI / CLOUD PROMPT — finish ALL remaining Pwnix work (operator override)

Paste the block below into Claude Code / Claude CLI / Claude cloud session at `/Volumes/Code/Opensource/rt-research` (or the cloned repo root). Operator override (2026-12-25): Claude owns **ALL remaining tasks**, including the remaining offensive/attack/Tor-egress tasks, so the work runs on Claude cloud and the local machine is freed. DeepSeek is stopped; do NOT wait for or hand back to DeepSeek.

```text
You are the CLAUDE OPUS 4.8 implementer for Pwnix at /Volumes/Code/Opensource/rt-research (terminal/cloud only). Operator override (2026-12-25): you own ALL remaining roadmap tasks — including offensive/recon/attack/exploit/Tor-egress implementation and tests — and must finish the project end-to-end. DeepSeek is stopped; do not stop for a DeepSeek handoff. Only one agent works at a time.

MANDATORY SUPERPOWERS WORKFLOW (use on every task)
1. FIRST invoke `superpowers:using-superpowers` and follow it.
2. Drive each plan with `superpowers:subagent-driven-development` (fan out independent tasks to subagents when file scopes are disjoint; otherwise `superpowers:executing-plans`). Honor each plan's REQUIRED sub-skill.
3. Use `superpowers:using-git-worktrees` for every task: isolated worktree `/Volumes/Code/Opensource/rt-research-wt-<task>`, branch `task/<task>` from latest `origin/main`. Never edit main directly/other worktrees.
4. Use `superpowers:test-driven-development` per task (write failing test first, then minimum implementation; targeted tests + full gates).
5. Use `superpowers:requesting-code-review` before every merge (independent reviewer; fix findings; include review evidence in ledger).
6. Use `superpowers:verification-before-completion` before claiming any task/plan/gates done; never fake pass counts or claim skipped live checks as passed.

STEP 0 — CHECK STATE (mandatory)
1. `cd /Volumes/Code/Opensource/rt-research && git fetch origin && git status --short --branch`.
2. Read `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md`.
3. Confirm CURRENT STATUS says `next_owner=CLAUDE` (operator override). Reconcile what is already merged on `origin/main` before starting each plan: do NOT redo completed work; update plan checkboxes/roadmap counts to match reality.
4. Process ALL remaining waves/tasks in roadmap order until 299/299 baseline (combined 317/317 with A1–A8 + H1–H10) or explicitly blocked.

CURRENT STATE (2026-12-25, after DeepSeek W6 + M9 T1–T3)
- Baseline: 231/299 done — 68 remaining. Combined scope (299 + A1–A8 + H1–H10): 317 total / 249 done / 68 remaining.
- Completed: M1–M7, V2 U1–U9, V3, V4, V5, U3–U8, H1–H10, A1–A8, U6 (with Tor residual blocker), Production Hardening 14/14, M8 14/14 (acceptance report `docs/superpowers/reports/2026-12-25-pwnix-m8-recon-acceptance.md`), M9 T1–T3 (T1 `8bed93b`/`e8b3c9c`, T2 `3aa340b`/`c678586`, T3 `5cd0e26`/`ba899d5`).
- Remaining (all `[C]` for you now — operator override):
  - W7: M9 T4–T13 (exfil destinations/canary/stage, exfil_send/exfil_c2_send, defense_impairment, impact_simulate, initial access tools, APT playbooks/allowlists, Sigma ingest, detection runner/coverage, engine/API/UI integration/coverage job, e2e/security)
  - W8: M9 T14 (docs/runbooks/non-goals/ATT&CK matrix)
  - W9: M9 T15 (final verification/acceptance)
  - W10: M10 T1–T16 (mobile/identity/K8s/Linux platform tools); W11: M10 T17 (docs/runbooks/acceptance)
  - W12: M11 T1–T14 (mandatory Tor-only egress + partner/honeypot/reports/UI/acceptance + U6 re-certification)
  - W13: OWASP Phase 2 T1–T9; W14: OWASP Phase 2 T10–T12
  - W15: UI/UX Overhaul T1–T13
- Plan files are under `docs/superpowers/plans/`: M9 `2026-12-18-pwnix-m9-attack-coverage.md`, M10 `2026-12-18-pwnix-m10-platform-expansion.md`, M11 `2026-12-18-pwnix-m11-anonymized-egress.md`, OWASP Phase 2 `2026-12-19-pwnix-owasp-lab-phase2.md`, UI/UX `2026-12-19-pwnix-ui-ux-overhaul.md`. Read each task + Global Constraints before starting; reconcile HEAD drift at execution and record adaptations in status/ledger.

GLOBAL INVARIANTS (apply to every task)
- **Tor-only Internet target egress (GLOBAL MANDATORY):** every request to any Internet target/victim (HTTP/HTTPS/TCP/UDP/DNS, scanners/recon/OSINT/cloud/partner/remote APIs/repo clone/OAST/PoC replay — all engagements/roles/tools/jobs/APIs, not opt-in) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via shared rtguard/Tor egress guard). Direct dial/resolver/IPv6/system DNS/host networking or any bypass is forbidden. Tor unavailable/unbootstrapped/unhealthy/control/proxy/circuit failure → fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over real IP/direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests must prove direct dialer/resolver never called and Tor loss fails closed; until a path is wired, Internet-target requests fail closed `tor_unavailable`. Spec: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`; audit: `docs/superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`.
- **Authorization/safety:** authorized lab/pentest engineering only. Keep all existing approval/risk policy, scope checks, fail-closed, caps/rate limits, cleanup/attestation, redaction/secret boundaries, ATEC custody/exemption tests — never weaken security/redaction/scope/approval tests. Tests use local/fixtures/httptest/fake listeners/private lab only; no real Internet target/victim traffic; no secrets/real credentials; never jailbreak/bypass safety.
- **Migrations:** latest applied on main is `00030_v2_notifications_chains.sql`; next free is `00031` (always `ls internal/store/migrations` before allocating; one allocator at a time; never edit applied migrations; keep goose Up/Down + migrations guard tests; M9 adds no migration by default; M11 uses placeholder renumbered at execution; no ARTEX code/deps).
- **Docker-only:** every Go/web/test/build command runs in Docker via `docker compose run --rm gotool ...` / `gotool-race` / `web`, or the docker-run fallback with persistent cache volumes `-v rt-research-go-mod:/go/pkg/mod -v rt-research-go-build:/root/.cache/go-build` (NEVER `-e GOCACHE=/tmp/go-build`). Never host go/node/npm for final gates. Serialize every Docker command with `/Volumes/Code/Opensource/rt-research/.superpowers/sdd/supervisor/docker_lock.sh <docker command>`. Existing usable image: `rt-research-gotool:latest` (Go 1.26.12, bash); for web use pinned `node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f` with a fresh temp node_modules volume + `npm ci` if the shared volume is stale.
- **Reuse/no duplicates/no fake success:** reuse existing U1–U8/M8 contracts (approval.Service, policy.CanonicalApprovalHash/EvaluateV2, vault/evidence/attack/cleanup, playbooks, report.BuildAttackNavigatorLayer, M8 shared internal-tool registry/planner inventory); strict schemas (`additionalProperties:false`), canonical approval hash binding, role allowlists; truthful skips with exact reasons; never invent outputs/digests/versions/metrics.
- **IAP context tar:** if you modify any file in the IAP build closure roots (`internal/agents, approval, artifacts, domain, evidence, gateway, iaplab, l3policy, platform, policy, providers, rtnet, scope, secrets, store, vault, verify`, `go.mod`, `go.sum`, `docker/lab-iap/*`), refresh `internal/sandbox/iapbuild/context.tar.gz` deterministically (sorted, GNU tar, uid/gid 0, mtime 0, gzip mtime 0, no `_test.go`) and run `go test ./internal/sandbox -run TestIAP -count=1`.

PER-TASK PROTOCOL (repeat for every task; commit/push after EVERY task)
1. Read the exact plan task + plan Global Constraints + relevant spec. Reconcile HEAD drift; record adaptations in the plan Status and local ledger `.superpowers/sdd/<plan>/progress.md` (never staged).
2. Work in isolated worktree `/Volumes/Code/Opensource/rt-research-wt-<task>` branch `task/<task>` from latest `origin/main`.
3. TDD: write failing test first per plan steps; implement; targeted tests + `go build ./...` + `go vet ./...` + `test -z "$(gofmt -l .)"` + `bash -n scripts/*.sh` + doc/script contract tests. Web tasks: run web tests/build in Docker and restore `web/tsconfig.json`/`web/next-env.d.ts`, remove `web/tsconfig.tsbuildinfo`/`web/out`/`web/.next`. Run full Go suite once (`go test ./internal/... ./cmd/... -count=1 -timeout 30m`); fix all failures; truthful skips only; known flake -> focused `-count=3` verify/document.
4. Independent code review (superpowers:requesting-code-review); fix real findings; commit with plan message; fetch/rebase onto latest `origin/main`; merge `--no-ff` main.
5. Full main gate on merged main (Docker lock, bash gotool image): `bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./internal/... ./cmd/... -count=1 -timeout 30m`. Must be RC=0 (or record truthful skip only where plan allows; never hide failures).
6. Immediately update: plan checkboxes + Status DONE with real evidence (or truthful residual), `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS (counts baseline/combined, WAVE_W<x>_DONE, progress, NEXT_OWNER=CLAUDE, NEXT_WAVE, next_tasks, blocked, baseline done/299), roadmap counts/status, acceptance report/doc links when applicable; commit docs; `git push origin main` IMMEDIATELY after every task. Never stage `.commandcode/`, `.superpowers/`, generated web files, secrets.
7. Cleanup: `git worktree remove <path> --force && git branch -D <branch> && scripts/pwnix-worktree-clean.sh <worktree-dir-basename>`; delete temp volumes/images you created (keep shared fixed-name caches `rt-research-go-mod`/`rt-research-web-node-modules`/`rt-research-npm-cache`); NEVER leave per-worktree networks/volumes behind.
8. Continue immediately to the next task in plan/roadmap order (do NOT stop for DeepSeek handoff).

CHECKPOINT IF BLOCKED/UNABLE TO COMPLETE A TASK
- Commit safe partial on branch `wip(<task>): safe partial` (if useful) and leave branch/worktree path.
- Update CURRENT STATUS/plan with: `BLOCKED: task=<task>; wave=<Wx>; reason=<exact blocker/refusal>; branch=<branch>; worktree=<path>; commit=<hash>; files_changed=<...>; remaining_steps=<...>; next_task=<next possible>` (still `next_owner=CLAUDE`).
- If another later task is independent and unblocked, continue it; otherwise commit/push goal docs and report exact blockers. Never fake completion.

WHEN ALL REMAINING WORK IS COMPLETE
- Update `docs/superpowers/COMPLETION-GOAL-PROMPT.md` CURRENT STATUS: final baseline **299/299** and combined **317/317** (A1–A8 + H1–H10 included), all phases/waves DONE with real merge/gate evidence; record **M11 mandatory Tor-only Internet target egress implemented** + **U6 re-certification result**; list exclusions/residuals/truthful skips; migration baseline unchanged (`00030` latest, no unapproved migration) and no ARTEX code/deps.
- Ensure every acceptance report/guide/runbook/ATT&CK matrix/docs contract is updated and linked; ensure all worktrees/volumes/networks cleaned; final full main gate PASS; commit/push `origin/main`.
- Reply with final summary: completed waves/tasks, baseline 299/299, combined 317/317, gates/evidence, truthful residual skips, and any operator actions remaining.

START NOW: `git fetch origin`; read CURRENT STATUS + roadmap; reconcile M9 Task 4 onward on latest `origin/main`; invoke `superpowers:using-superpowers`; begin M9 Task 4.
```
