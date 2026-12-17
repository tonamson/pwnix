# RT Research - Handoff Report: M2/M3 In Progress to Production

Date: 2026-12-17
Repo: `/Volumes/Code/Opensource/rt-research`
Git HEAD: `0b7a16d` (M1 foundation, merged to main)
Working tree: **M2 + M3 changes are uncommitted** (all files are in the working tree; no commits created for M2/M3).

## 1. Standing goal and user requirements

Original goal: complete the whole project to production:

1. Finish planning/spec and complete the repository code.
2. Set up an open-source OWASP Top 10 lab (Juice Shop) in its own Docker, then test a real LLM-driven engagement end-to-end and verify findings honestly.
3. Professionally redesign the entire UI.
4. User later asked to handle all remaining production pieces (M2b CVE Research, M4, M5, M6, M7, UI redesign) using **superpowers** planning/execution standards.

## 2. Status overview

| Milestone | State | Evidence / location |
|---|---|---|
| M1 foundation (13 tasks) | Complete, reviewed, committed and merged to `main` at `0b7a16d` | `docs/superpowers/plans/2026-12-16-rt-research-m1-foundation.md` |
| M2 scope/sandbox/tools (9 tasks) | **All 9 tasks complete, reviewed clean**, in working tree (uncommitted) | `docs/superpowers/plans/2026-12-17-rt-research-m2-scope-sandbox-tools.md`; ledger `.superpowers/sdd/2026-12-17-rt-research-m2-scope-sandbox-tools/progress.md` |
| M3 engine/UI (8 tasks) | **Tasks 1-6 complete, reviewed clean/approved**, in working tree (uncommitted). Task 7 brief extracted, **not started**. Task 8 not started. | `docs/superpowers/plans/2026-12-17-rt-research-m3-engine-ui.md`; ledger `.superpowers/sdd/2026-12-17-rt-research-m3-engine-ui/progress.md` |
| UI redesign plan | Not written yet | Acceptance criteria in `docs/superpowers/specs/2026-12-17-rt-research-m2-m3-delivery-addendum.md` section 4 and base spec section 9 |
| M2b CVE Research + M4-M7 | Not planned in detail yet (only roadmap in addendum section 1) | Base spec `docs/superpowers/specs/2026-12-16-rt-research-design.md` sections 6.6/6.7/13 |

Binding design decisions for M2/M3: `docs/superpowers/specs/2026-12-17-rt-research-m2-m3-delivery-addendum.md`.

## 3. Immediate next work (M3 Task 7 then Task 8)

### M3 Task 7 - rtw worker loop + dind provisioning + fake-LLM end-to-end integration

- Brief (already extracted): `.superpowers/sdd/2026-12-17-rt-research-m3-engine-ui/task-7-brief.md`
- Plan section: `docs/superpowers/plans/2026-12-17-rt-research-m3-engine-ui.md` Task 7.
- Current `cmd/rtw/main.go` already does M2 provisioning:
  - loads config/logging/store/master.key;
  - creates `dind.Client` (`dind.New(cfg.DockerHost, nil)`);
  - `sandbox.NewManager(engine, cfg.AssetsDir)`, `EnsureImages`, random guard admin token, `EnsureGuard`, `rtguard.NewAdminClient` + `Health`.
  - It currently holds a package-level `runtime *workerRuntime` and only waits for signals; no worker loop yet.
- What Task 7 must add:
  - Wire production engine dependencies in `rtw`: `queue.NewSQLite(st.DB())`, `gateway.New(providers.NewRegistry(), st)`, `agents.NewSet(gatewayClient)`, `engine.StoreRouter{Store: st, Sealer: sealer}` (keep the sealer returned by `secrets.LoadOrCreate` - currently discarded), `artifacts.Store{Records: st, Dir: filepath.Join(cfg.DataDir, "artifacts")}`, `toolexec.Executor{Store, Artifacts, Sandbox: manager, Guard: adminClient, ProxySecret: stable per-process map/secret func}`, then `engine.New(engine.Config{Store, Queue, Agents, Tools, Router, WorkerID: cfg.WorkerID})`.
  - Add `internal/engine/worker.go`: claim loop using `queue.Claim(ctx, owner, 30s)`, periodic `ReclaimExpired`, `HandleJob(ctx, *job)`, `Complete` on success, `Fail` on error; on ctx cancellation during a job do not Complete/Fail (leave lease for reclaim); graceful SIGINT/SIGTERM; JSON logs.
    - Note: `Engine.HandleJob` already starts a job heartbeat goroutine (5s/30s defaults); heartbeat errors cancel job context and return error.
  - Add `internal/engine/e2e_test.go`: real SQLite store + real SQLite queue + real `gateway.Client` + real `agents.Set` + real `engine` + fake tool runner + fake Router; fake LLM is an `httptest` OpenAI Chat SSE server (planner response JSON -> worker tool call -> worker final AgentReport JSON -> reporter markdown); assert run completion, usage_records persisted, events hash chain valid, graph snapshot/report case item created.
  - Verify `docker compose build rtw` and full tests.

### M3 Task 8 - OWASP lab + real local LLM validation

- Brief: extract with `scripts/task-brief docs/superpowers/plans/2026-12-17-rt-research-m3-engine-ui.md 8`.
- Lab already exists in working tree:
  - `compose.yaml` (NOTE: see discrepancy below about `docker-compose.yaml`), service `lab` under profile `lab` (OWASP Juice Shop digest-pinned, `127.0.0.1:3000:3000`, static IP on `lab-net`), `dind` attached to `lab-net`.
  - Scripts `scripts/rt-lab.sh` (up/down/status) and `scripts/lab-smoke.sh` (provisioning + lab + inner network connectivity).
  - Live M2 smoke passed with subnet overrides because host already has `viags-new-demo_internal` on `172.31.0.0/16`: use
    `RT_LAB_SUBNET=172.32.42.0/24 RT_LAB_IP=172.32.42.10` for stack/lab commands on this machine.
- Validation contract (read addendum section 3): configure local OpenAI-compatible provider profile, active engagement + scope `172.32.42.10` port 3000, risk_based policy, temporary high rate rule, post Supervisor chat goal `http://172.32.42.10:3000`, auto-approve pending approvals via API polling, wait for completion, independently reproduce findings, write honest report `docs/superpowers/reports/2026-12-17-llm-validation-report.md`.
- User's local LLM provider: base URL `http://localhost:20128/v1` from host or `http://host.docker.internal:20128/v1` from containers; model id `cmd/deepseek/deepseek-v4.1-flash`; API key was supplied by user in chat and **must not be committed/logged** - ask the user for it or use an env var/ignored local file.
- Planned tooling: `cmd/rtval/main.go` (Go CLI run via `docker compose run --rm gotool go run ./cmd/rtval`) + `scripts/llm-validation.sh`; never print the key.

## 4. Critical working-tree notices

- **Compose filename discrepancy:** `git status` currently shows `D compose.yaml` and untracked `docker-compose.yaml`. All plans/scripts/tests refer to `compose.yaml` and `docker compose` in this repo. Investigate why it was renamed and resolve (prefer restoring `compose.yaml` and deleting `docker-compose.yaml`, or update every reference consistently) before continuing; current Docker commands may still work via `docker-compose.yaml` auto-discovery but required file names in plans/specs are `compose.yaml`.
- No M2/M3 commits were made (system git policy was "only commit when explicitly requested"). If the user asks to commit, commit the working tree on a branch (current `main` is at `0b7a16d`).
- `.commandcode/taste/taste.md` is modified by the harness; do not edit/revert it.
- `.superpowers/` is gitignored scratch and contains all SDD ledgers, task briefs, reports, review diffs. Do not delete; preserve for audit/continuation.
- Scripts `scripts/rt-docker.sh`, `scripts/rt-lab.sh`, `scripts/lab-smoke.sh` exist; `scripts/rt-docker.sh` can build/deploy/clean (and was not committed).
- Never commit secrets; never write provider/API keys into docs/logs/events.

## 5. How to continue with superpowers workflow

- Skill templates/scripts: `/Users/tonamson/.agents/skills/subagent-driven-development/` (`scripts/task-brief`, `scripts/sdd-workspace`, `scripts/review-package`, `implementer-prompt.md`, `task-reviewer-prompt.md`, `re-review-prompt.md`) and `/Users/tonamson/.agents/skills/requesting-code-review/code-reviewer.md`. Also `/Users/tonamson/.agents/skills/writing-plans/` for new plans.
- Because M2/M3 are uncommitted, `review-package` (git commit range) is not directly usable; previous tasks generated review diffs manually with `git diff --no-index /dev/null <untracked file>` + `git diff HEAD -- <tracked file>` into `.superpowers/sdd/<plan>/review-task-N.diff`. Continue that pattern, or ask user to commit milestone first.
- Environment: Docker Desktop running. Existing other-project containers (`nd-*`) are on the host; don't interfere. Compose project name for this repo is `rt-research` (scripts pin `COMPOSE_PROJECT_NAME`).
- Docker-only constraint: never run host go/node/npm. Commands:
  - Go tests: `docker compose run --rm gotool go test ./... -count=1` (last full run green through Task 6; re-run before/after changes).
  - Go vet/format: `docker compose run --rm gotool go vet ./...`; `docker compose run --rm gotool gofmt -l .`
  - Web: `docker compose run --rm web npm test` (EN/VI parity), `docker compose run --rm web npm run build` (static export; next may rewrite `web/tsconfig.json` and `web/next-env.d.ts` - restore with `git checkout -- web/tsconfig.json web/next-env.d.ts` after build).
  - Live: `docker compose build rtd rtw`; with overrides `RT_LAB_SUBNET=172.32.42.0/24 RT_LAB_IP=172.32.42.10 docker compose up -d --wait dind rtd rtw`; lab profile scripts.

## 6. Key implemented components (M2 + M3 Tasks 1-6)

M2 (`internal/`):
- `domain`: engagements, scope rules, policies, approvals, rate limits, tool invocations, artifacts.
- `store`: migration `00002_m2.sql` + CRUD for all M2 entities; `ErrConflict`.
- `scope`: URL/IP/CIDR/wildcard/domain/port/exclude matcher; URL path normalization/traversal fix; fail-closed.
- `policy`: risk_based/strict evaluation matrix.
- `ratelimit`: shared token buckets, rule precedence, concurrency, per-run quota, DNS bucket, atomic Update.
- `toolcatalog`: embedded manifests `http_fetch`, `poc_runner` (strict JSON Schema via jsonschema/v5, fixed argv builders); `cmd/rt-fetch`.
- `dind`: raw Docker Engine REST client (no host socket); `sandbox`: image builds in dind, guard provisioning, hardened ephemeral tool containers (anonymous writable `/work` volume with read-only rootfs, log caps), engagement internal network + proxy URL, admin bind IP isolation.
- `rtguard` + `cmd/rtguard`: HTTP/CONNECT proxy, scope/IP guard, rate limiter, audit ring, admin API; `AdminClient`.
- `artifacts` (content-addressed untrusted artifact store + snippet sanitizer), `toolexec` (scope/policy/approval hash + expiry + atomic single-use claim + sandbox execution + parsing/artifact persistence).
- `api` M2 routes (engagements, scope, policy, rate limits, approvals sweep/decide, tools, artifacts), UI functional pages Engagements/RateLimits/Approvals; `rtd` wiring.
- `compose.yaml` lab service + scripts as above.
- `docker/rtw.Dockerfile` builds/copies `rtw`, `rtguard`, `rt-fetch` assets; `docker/rtguard.Dockerfile`.

M3 Tasks 1-6:
- Migration `00003_m3.sql` (+ `00004_m3_run_lease.sql`) and store for runs, nodes, edges, events hash chain, supervisor threads/messages, agent threads/messages, case items, checkpoints, graph snapshots, usage-run sum, run leases.
- `gateway`: provider call loop with retry/Retry-After cap/backoff+jitter, tool-call/text aggregation, usage estimation incl tool content, SQLite `usage_records` persistence (incl cancellation/partial stream), `RetryAfter` added to `providers.HTTPError`.
- `agents`: `Set` with `CallContext` (profile/creds/model per call), strict JSON parsing, nonce-wrapped untrusted content (`WrapUntrusted`), Planner, Worker tool loop (approval pending, denied, OnMessage incremental callback), Reporter, Supervisor with internal orchestration tools.
- `engine`: durable run lifecycle, DAG scheduler (edge `FromNode` prerequisite -> `ToNode` dependent), plan materialization, serial node execution, kill-switch cancellation watcher, pause/resume/stop, budget checks with `budget_exceeded`, approval pause/resume with stored agent messages, run lease ownership + heartbeat, transactional store helpers, supervisor turn handling (engagement-scoped internal tools), `StoreRouter` profile routing/decryption, job dispatch.
- `api` M3: supervisor thread/message routes + SSE, runs create/list/get/control, nodes/edges/graph/snapshots/case-items/report, run events SSE (Last-Event-ID/after_seq), approvals decision triggers best-effort resume; `cmd/rtd` lightweight engine wiring for API control; graceful SSE shutdown.
- Web M3 functional UI: `web/lib/{types,sse,api,token}.ts`, `SupervisorChat`, `GraphView`, `RunView`, `ApprovalList`, `RunsClient`, `/runs` page, integrated into Engagements detail; EN/VI parity and static export build green.

## 7. Known deferred minors / follow-ups (from ledgers)

Read full lists in:
- `.superpowers/sdd/2026-12-17-rt-research-m2-scope-sandbox-tools/progress.md`
- `.superpowers/sdd/2026-12-17-rt-research-m3-engine-ui/progress.md`

Highlights:
- M2: base image digest pinning deferred to M2 hardening; M2 `README`/operator docs deferred; retry orchestration mostly done in M3 gateway; M2b CVE Research not implemented; M4-M7 not implemented.
- M3 Task 6 UI: SSE no reconnect/Last-Event-ID; approval UI lacks full spec fields/countdown; auto thread creation race; some untranslated raw statuses; language switch drops query; graph marker collision; etc. (UI redesign is expected to address most).
- M3 Task 5 API: conflict errors may echo internal text; SSE default replays from seq 0; supervisor messages earliest-200 limit; operator message enqueue ordering; etc.
- M3 Task 4: checkpoint state stored normalized tables not full scheduler JSON; planner replan not implemented; supervisor context wrapping; event gaps; etc.
- M3 Task 2/3: minor gateway/agents hardening notes.
- Task 9 M2: no rtw healthcheck; `RT_LAB_SUBNET`/`IP` validation; dead package runtime var; etc.
- There is a `docker-compose.yaml`/`compose.yaml` rename discrepancy (section 4) that must be resolved first.

## 8. After M3 Task 7/8 - remaining production roadmap

Write detailed plans first via superpowers `writing-plans` (plan docs belong in `docs/superpowers/plans/`, specs/addenda in `docs/superpowers/specs/`):

1. **Professional UI redesign**: complete navigation (Dashboard, Engagements + Supervisor chat, Runs/Graph, Providers, Approvals, Reports, Stats, Logs, Settings general/rate-limits/tools/CVE research, CVE Library/Curator when M4 lands), design system (Tailwind/shadcn-style), responsive/accessible, dark/light, loading/empty/error states, typed API client, EN/VI parity, safe rendering, browser verification. Acceptance criteria in addendum section 4 and spec section 9.
2. **M2b CVE Research pack** (spec 6.6): intel service in `rtw`, research settings/intel providers/cache schema+API+UI, `web_search`/`web_fetch` wrappers with SSRF guard/allowlist/query sanitizer, `tech_to_cve`/`cve_search`/`cve_fresh`/`cve_enrich`/`advisory_search`, CLI intel tool images if included, rates/quotas/cache/stale.
3. **M4 CVE Curator + KB** (spec 6.7): `kb_*` schema/FTS5, artifact storage, curator pipeline + scheduler/manual jobs + pause/resume/budget, `kb_*` local tools, CVE Library/Curator UI, tests/fixtures/security.
4. **M5 Reports/PoC + Stats/Logs/Audit + hardening** (spec 8/10/12): report generator with all mandatory sections (found/exploited/persistence-evasion + clean graph snapshot), per-run/engagement rollup + export ZIP, token stats UI/API, logs/audit hash-chain viewer/export, EN/VI parity/hardening/Playwright/e2e/security tests.
5. **M6**: APT/Internal pack (nmap, NetExec, Impacket, BloodHound.py, Certipy, Kerbrute, evil-winrm) + Web phase 2/data pack + L3 scope gateway mode with packet rate cap.
6. **M7**: Cloud pack (Prowler, ScoutSuite, Pacu, Stratus Red Team, cloud_enum) + Phase 3 C2/emulation/pivoting/Windows-native.
7. **Production hardening**: pin all base images by digest, README/operator docs (auth token retrieval from `/data/auth.token`, compose flows), backup/retention/retention settings, concurrency/soak tests, security review, Docker deploy scripts, secret handling checks, CI-like deterministic container tests.

## 9. Verification commands / last known status

Last known verification before handoff (Task 6 report; Task 7 only brief extracted, no code changes after):
- `docker compose run --rm gotool go test ./... -count=1` -> green (all packages).
- `docker compose run --rm web npm test` -> EN/VI parity 1/1 pass.
- `docker compose run --rm web npm run build` -> static export success including `en/runs.html`, `vi/runs.html`.
- Live M2 provisioning smoke passed earlier with `RT_LAB_SUBNET=172.32.42.0/24 RT_LAB_IP=172.32.42.10` (rtw provisioning logs, rtguard running, images built in dind, lab reachable on host `127.0.0.1:3000`, inner `rt-egress` container reached lab).

Re-run tests before relying on the worktree; no commits were made for M2/M3. Current `git status` also shows the `compose.yaml` -> `docker-compose.yaml` discrepancy noted in section 4.
