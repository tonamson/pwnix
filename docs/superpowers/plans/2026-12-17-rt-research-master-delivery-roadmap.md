# RT Research — Master Delivery Roadmap (remaining work, start → finish)

Ngày: 2026-12-17
Vai trò: Bản đồ điều phối toàn bộ công việc còn lại. Mỗi milestone/phase có implementation plan chi tiết riêng (writing-plans) trước khi thực thi bằng subagent-driven-development (implementer subagent + task reviewer + fix loop; commit từng task, không push).

## Trạng thái hiện tại

- **Đã xong & commit trên `main`:**
  - M1 foundation (`0b7a16d`)
  - M2 (scope/policy/sandbox dind/rtguard/rate limits/tool core/lab Juice Shop/API/UI cơ bản) + M3 Tasks 1–6 (`c0b91af`)
  - M3 Task 7 worker loop + fake-LLM e2e (`80aeea0`)
  - M3 Task 8 tooling `cmd/rtval` + scripts (`8ad085d`, fix `f26f63d`, provider DB reuse, deadlock/retry fixes) + reasoning-model token budgets (`639a973`, `b6e385e`)
  - UI redesign Task 1 design system foundation (`6e1edd5`)
  - Docs/spec/plans: V2 spec (`1185d92`, `3bc5162`, `e525e09`, `78ab4da` + U7/U8 phases), V2 U1 plan (`c536a14`), V2 U7 plan (`1cdce19`/`eaea128`), UI redesign plan (`6597722`), V2 U8 plan (`b91a2bb`), training addendum (`1cdce19`/`eaea128`), Telegram/chaining addendum (`78ab4da`).
- M3 Task 8 live validation report hoàn tất (`docs/superpowers/reports/2026-12-17-llm-validation-report.md`, commit `710d83a`); UI redesign hoàn tất (`6e1edd5..6ec4a15`); M2b CVE Research hoàn tất 8/8 task (commits `234498d..82543ed`).
- M4 CVE Curator + Knowledge Base hoàn tất 7/7 task (commits `3689bbe..9a5ccb6`, review clean).
- M5 Writeup/PoC Report + Stats/Logs/Audit + hardening hoàn tất 7/7 task (commits `4d7111b..3412372`, review clean).
- **Đang làm:** thực thi M6 (Task 1, 2, 4 landed; Task 4 fix `7563265`; review loop); toàn bộ plan M6/M7/V2 U1–U8 đã viết và qua review/fix; M8 Recon Pack & Harness Closeout đã có spec/plan và review. Order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8`. M8 là milestone cuối cùng.

## Nguyên tắc chung (mọi milestone)

- 100% Docker (`docker compose run --rm gotool ...` / `web ...`), không host go/node/npm.
- Mỗi task: brief → implementer subagent → review diff/package → fix loop tới khi spec ✅ + quality Approved → ledger + commit (không push); giữ toàn bộ test cũ xanh.
- Secrets không vào log/event/artifact/report/dataset/commit; provider/intel/Telegram keys lưu mã hoá DB.
- Không placeholders; fail-closed; untrusted content luôn nonce-wrap; durable state SQLite/queue lease.
- Repo tests: `docker compose run --rm gotool go test ./... -count=1`, `docker compose run --rm web npm test`, `docker compose run --rm web npm run build` (restore `web/tsconfig.json`, `web/next-env.d.ts` sau build).

## Thứ tự thực thi (đã chốt với operator)

### 0. M3 Task 8 — Live validation OWASP lab + LLM thật
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-m3-engine-ui.md` Task 8.
- Trạng thái: tooling DONE; run 1 fail do reasoning budget; run 2 fail do worker report truncation → fixed budgets; run 3 đang chạy.
- Việc tiếp: khi run 3 xong → kiểm tra summary/report, tự reproduce findings bằng curl/PoC, viết `docs/superpowers/reports/2026-12-17-llm-validation-report.md` (trung thực: findings, false positives/misses, scope/approval/rate behavior, caveats), commit.
- Exit: validation report hoàn chỉnh + bằng chứng; harness bug nếu có được fix và test.

### 1. UI Redesign — COMPLETE (2026-12-18)
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-ui-redesign.md` (10 task). Đã hoàn tất, final review clean; commits `6e1edd5..6ec4a15` (gồm fix wave `9f1ef5b`, `6ec4a15`).
- Phạm vi: design system Tailwind v4 + tokens + UI primitives; app shell responsive + nav đầy đủ; theme light/dark persisted; locale EN/VI parity; token persisted/modal; typed API client; SSE reconnect; Dashboard; Engagements list/detail (scope/policy/supervisor/runs); Runs list/RunView graph/node inspector/timeline/cases/approvals/report; Providers; Approvals inbox; Reports; Stats; Logs (+ API `GET /api/v1/logs/events`); Settings (General/Rate Limits/Tools); safe markdown; browser verification (Playwright/HTTP assertions) + build tests.
- Task 1 DONE (`6e1edd5`) — review đang chạy. Task 2 design system adoption/app shell → Task 10.
- Exit: tất cả route theo addendum §4 (trừ CVE Library/Curator/CVE Research để M2b/M4 bổ sung), no raw HTML, EN/VI parity, static export build green, Go tests green, browser verification evidence.

### 2. M2b — CVE Research pack — COMPLETE (2026-12-18)
- Spec: base spec §6.6; tool inventory §8.
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-m2b-cve-research.md` (8/8 task DONE, review clean; commits `234498d..82543ed`; ledger `.superpowers/sdd/2026-12-17-rt-research-m2b-cve-research/progress.md`).
- Kết quả: `internal/intel` safe HTTP/SSRF + 8 source adapters + cached/quota/stale service + matching + query sanitizer + web_search/web_fetch + `internal/inteltools` 7 internal tools + policy/approval + `cve_watch` job/scheduler + Settings API/UI EN/VI + pinned `rt-intel-tools:local` (osv-scanner/trivy/vulnx; `cve_bin_scan` skipped documented) + research egress profile + e2e/security tests + `docs/guides/cve-research.md`.
- Lưu ý migration: M2b dùng `00005_m2b_intel.sql`; M4/M5 tiếp tục số kế tiếp; khi thực thi V2 U1/U7/U8 phải renumber migration prefix cho khớp thứ tự đã apply.
- Scope dự kiến: intel service trong `rtw` (NVD 2.0, CVE.org/CVE List, OSV.dev, GHSA, CISA KEV, FIRST EPSS, Exploit-DB, optional Vulners); SSRF guard + TLS verify + timeout + size cap + redirect allowlist + strict JSON; SQLite `intel_cache` `(source, cache_key)` TTL + batch EPSS + Retry-After/backoff + stale flag; quota riêng không trừ bucket target; settings/API/UI Settings→CVE Research (providers keys mã hoá, source toggles, cache TTL, quota, fresh_since_days, auto_web_research, watch_interval_hours, research allowlist, test connection); tool wrappers `tech_to_cve`, `cve_search`, `cve_fresh`, `cve_enrich`, `advisory_search`, `web_search` (query sanitizer strip hostname/IP/email/token + approval/auto theo policy + audit), `web_fetch` (research allowlist + SSRF + readability extract + artifact untrusted + citation); CLI intel tools manifests/images (vulnx, cve-bin-scanner, trivy, osv-scanner) khi image pinned; CVE watch job + case item/notification; tests fixture/cache/quota/allowlist/query sanitizer/secret redaction; EN/VI UI.
- Exit: mọi tool intel/web chạy trong lab fixtures + test; keys không lộ; API/UI cấu hình; docs cập nhật.

### 3. M4 — CVE Curator + Knowledge Base — COMPLETE (2026-12-18)
- Spec: base spec §6.7.
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-m4-cve-curator-kb.md` (7/7 task DONE, review clean; commits `3689bbe..9a5ccb6`; migration `00006_m4_kb.sql`; ledger `.superpowers/sdd/2026-12-17-rt-research-m4-cve-curator-kb/progress.md`).
- Scope dự kiến: schema `kb_*` + FTS5 + artifacts + FTS rebuild test; curator pipeline discover (cursor/window/backfill) → enrich (CVSS/CPE/EPSS/KEV) → writeup/PoC discovery (PoC-in-GitHub, trickest/cve, Exploit-DB, GHSA refs, GitHub API token) → fetch allowlist/SSRF/size → LLM extract strict schema (retry N → needs_review) → normalize/dedupe/index (kb_cves/products/sources/writeups/pocs/fts) → publish event; scheduler `cve_curate` job + interval + manual "Update now" + pause/resume/kill + max items/run + token budget; `kb_search`, `kb_get`, `kb_poc_get`, `kb_tech_lookup`, `kb_recent`, `kb_related` local low-auto tools; KB-first prompts; CVE Library + Curator dashboard UI; tests fixtures/pending recheck/dedupe/FTS/ranking/no-exec/secret/license; EN/VI parity.
- Exit: curator e2e fixtures + KB tools tests; CVE Library/Curator UI; KB-first agent integration; settings.

### 4. M5 — Writeup/PoC Report + Stats/Logs/Audit + hardening — COMPLETE (2026-12-18)
- Spec: base spec §8, §10, §12.
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-m5-reports-stats-logs-hardening.md` (7/7 task DONE, review clean; commits `4d7111b..3412372`; no migration added; ledger `.superpowers/sdd/2026-12-17-rt-research-m5-reports-stats-logs-hardening/progress.md`).
- Scope dự kiến: Reporter report generator đủ 9 section bắt buộc (found/exploited/persistence-evasion + graph snapshot Mermaid/JSON, PoC explanation, citations) EN/VI độc lập ngôn ngữ UI; per-run + per-engagement rollup; export ZIP (`report.md + graph.json + graph.mmd + poc/ + evidence/`); PoC artifact/templates; verification gating (verified main / unverified appendix); token stats API/UI breakdown model/profile/agent/run/day + budget; log viewer/audit hash-chain viewer/export JSONL + system logs file/rotation `/data/logs/`; EN/VI parity; security tests (key leak, scope mismatch, approval hash mismatch, prompt injection fixtures, container assertions); full suite + docs.
- Exit: report tests đủ sections/chỉ actions có trong event log/no fabrications; rollup/export ZIP; stats/logs UI/API; security/e2e tests pass; docs.

### 5. M6 — APT/Internal pack + L3 gateway + Web phase 2/data
- Spec: base spec §7 tool packs; inventory §2/§4; research docs `redteam-tool-inventory.md`, `tool-library-approval-matrix.md`.
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-m6-apt-web-phase2.md` (13 task, đã viết). Lưu ý V2 U1/U2/U3 mở rộng sâu phần APT/L3/session/C2; M6 đảm bảo baseline tool manifests/parsers/images + approval matrix + lab tests.
- Scope dự kiến: tool manifests/action allowlist/parsers: nmap (ports/service detection/curated NSE), NetExec, Impacket (action allowlist), BloodHound.py, Certipy, Kerbrute, evil-winrm (+ L3 gateway mode + packet rate cap nếu chưa có từ V2 U1); Web phase 2/data: naabu, dalfox, interactsh, gobuster/feroxbuster, gowitness, WhatWeb, nikto, amass, proxify, gitleaks, trufflehog; curated wordlists/data (SecLists/PayloadsAllTheThings) pinned; approval docs/test; lab smoke for internal web target.
- Exit: tool manifests pinned + unit/integration tests (fake dind + labs); approval/risk policy đúng; docs license notes; scope/rate enforcement.

### 6. M7 — Cloud pack + Phase 3 (C2/emulation/pivoting/Windows-native)
- Spec: base spec §7; inventory §5/§6.
- Plan: `docs/superpowers/plans/2026-12-17-rt-research-m7-cloud-phase3.md` (12 task, đã viết).
- Scope dự kiến: cloud tool calls Prowler/ScoutSuite/Pacu/Stratus Red Team/cloud_enum với credential broker/scope (theo V2 spec nếu U1-U3 đã có vault/runtime); Phase 3 C2/emulation/pivoting/Windows-native tools (Metasploit, Sliver, Caldera, Atomic Red Team, Rubeus, Mimikatz, Responder, chisel, ligolo-ng, hashcat, Mythic, Empire) — chỉ bật lab cô lập/approval đặc biệt, service riêng; Windows runner/Wine profile; tests + docs; điều phối với V2 U2/U3 (nếu V2 đã triển khai session/QEMU thì M7 dùng lại).
- Exit: cloud pack tests với fake/allowlisted provider; Phase 3 manifests/service lifecycle tests (lab-skipped nếu thiếu image); docs/runbooks.

### 7. V2 — Deep Red-team / Zero-day / Universal Report / APT Upgrade
- Spec: `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md` + addenda (`training-knowledge`, `telegram-notifications-chaining`).
- **U1 APT Foundation** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u1-apt-foundation.md` (15 task): topology/assets, vault+redaction, sessions store, dind exec, runtime interface + dind session, QEMU provider, policy v2/caps/step-up, rtnet L3 gateway/L2, findings/evidence/PoC/verify, ATT&CK/persistence/cleanup/experiments, resource locks/parallel scheduler, cleanup orchestrator/node types, per-node approval/caps, session jobs + V2 API, lab-apt hybrid/config wiring.
- **U2 APT pack & playbooks** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u2-apt-pack-playbooks.md` (14 task, đã viết).
- **U3 C2/emulation/pivot/cloud** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u3-c2-emulation-pivot-cloud.md` (13 task, đã viết).
- **U4 Universal report/PoC engine** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u4-universal-report-poc-engine.md` (11 task, đã viết).
- **U5 Zero-day research** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u5-zero-day-research.md` (13 task, đã viết).
- **U6 Hardening/certification** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u6-hardening-certification.md` (12 task, đã viết).
- **U7 Trajectory Capture, Knowledge Lake & Teacher–Student Dataset** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u7-trajectory-knowledge-distillation.md` (9 task; teacher DeepSeek V4.1 Flash 1214 DB profile; capture all LLM calls/reasoning visible; knowledge lake FTS; rewards; rtexport SFT/DPO/RL/raw; rlenv; provider format probe; wiring/e2e/docs).
- **U8 Telegram Notifications & Gadget-Chain Composition** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u8-telegram-notifications-gadget-chains.md` (8 task; Telegram bot DB-encrypted token/chat IDs/severity filter; async notify job/dedupe/retry/redaction; AI gadget-chain prompts/schema; chain verification end-to-end + severity evidence gate; APIs/UI; e2e fake Telegram + docs).
- Order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8`; U8 after U4; mọi phase dùng plan riêng khi tới lượt, cập nhật master roadmap này.

### 8. Production hardening / vận hành
- Pin digest mọi base/tool image; README/operator docs (token `/data/auth.token`, compose flows, backup/restore/retention); CI-like deterministic container tests; soak/security review; Docker deploy scripts; secret handling checks.

### 9. M8 — Recon MVP Pack & Harness Closeout (runs LAST, after U6 + production hardening)
- Spec: `docs/superpowers/specs/2026-12-18-rt-research-recon-readiness-addendum.md`.
- Plan: `docs/superpowers/plans/2026-12-18-rt-research-m8-recon-readiness.md` (14 task; grounded at planning HEAD `58dbb39` / M6 Task 4 landed `31789a0`; subsequent M6 Task 4 fix `7563265`; Task 1 re-verifies final post-U6 HEAD; migration baseline `00001`–`00007_m6_l3.sql`).
- Execution order: LAST — `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8`.
- Scope: Web MVP recon pack manifests/builders/parsers/fixtures/tests for `subfinder`, `dnsx`, `httpx`, `katana`, `gau`, `ffuf`, `nuclei` (+ pinned curated templates), `sqlmap` (detection-only fixed flags); recon extensions `dns_axfr`, takeover via nuclei, controlled OSINT providers through existing `internal/intel` (encrypted keys, no migration) + `osint_lookup` internal tool, offline `pcap_analyze`; lazy pinned images `rt-tools-web:local`, `rt-tools-web-gpl:local`, `rt-tools-pcap:local` (optional documented skip); policy v2/legacy enforcement, scope/approval/rate/gateway segment/multi-target integration; Planner/worker tool-spec sync across all post-U6 roles and registered internal tools; race-enabled `gotool-race` profile + Docker-only CI workflow/script; recon evaluation harness extending U5 `BenchmarkRunner`/`lab-web` + truthful dated acceptance report; docs/runbooks/non-goals; `cve_bin_scan` documented skip with no manifest.
- Status: NOT STARTED. M8 spec/plan committed; Task 13 only adds docs/runbook cross-links; Task 14 updates M8 status/evidence after all gates pass (no fake success, truthful skips).

## Cập nhật tiến độ

Mỗi khi xong 1 task/milestone: cập nhật ledger tương ứng trong `.superpowers/sdd/<plan-basename>/progress.md` và mục tương ứng ở đây (nếu cần). Không xoá lịch sử; mọi commit trên `main`, không push.
