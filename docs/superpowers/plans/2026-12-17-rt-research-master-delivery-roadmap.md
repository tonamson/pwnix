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
- **Đang làm:** M6 DONE 13/13; M7 Tasks 1–8 DONE — Task 9 đang chạy, Tasks 10–12 còn lại; V2 U1 Tasks 1–6 DONE — Task 7 fix loop, Tasks 8–16 còn lại; V2 U7 Tasks 1–5 DONE — Task 6 đang review, Tasks 7–9 còn lại; M9/U8/U6/M10 docs committed; M11 docs review/fix; OWASP Top 10 Validation Lab Phase 1 committed (`7ab6dde`/`b4e307a`/`f3302e5`). Tổng plan hiện tại: 183 task, 32 done, 151 còn lại. Order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11 → OWASP Top 10 Validation Lab Phase 2 → Post-M11 UI/UX Overhaul`. M11 + lab acceptance + UI/UX overhaul là các chặng cuối.

## Nguyên tắc chung (mọi milestone)

- 100% Docker (`docker compose run --rm gotool ...` / `web ...`), không host go/node/npm.
- Mỗi task: brief → implementer subagent → review diff/package → fix loop tới khi spec ✅ + quality Approved → ledger + commit + push `origin main` sau full Docker verification; giữ toàn bộ test cũ xanh; không stage `.commandcode/taste/taste.md` hoặc `.superpowers/`.
- Secrets không vào log/event/artifact/report/dataset/commit; provider/intel/Telegram keys lưu mã hoá DB.
- Không placeholders; fail-closed; untrusted content luôn nonce-wrap; durable state SQLite/queue lease.
- Repo tests: `docker compose run --rm gotool go test ./... -count=1`, `docker compose run --rm web npm test`, `docker compose run --rm web npm run build` (restore `web/tsconfig.json`, `web/next-env.d.ts` sau build).

## Chuẩn bằng chứng & fix lỗi (bắt buộc)

- Mọi tuyên bố hoàn tất/fix lỗi phải kèm **bằng chứng tái lập được**: exact command, output pass/fail/skip, test count, commit hash, artifact/screenshot/log; không claim pass khi chưa chạy hoặc khi skipped/blocked; ghi rõ limitation.
- Bug/finding phải có **regression test** (fail trước → pass sau), independent reviewer verify diff, fix loop tới **APPROVED**; không chỉ sửa prose/mock/test giả; test chạy trong Docker (`gotool`/`web`/`gotool-dind`) đúng profile.
- Bằng chứng lưu `.superpowers/sdd/<plan>/` (report, review package, screenshot, ledger) và acceptance report `docs/superpowers/reports/...` khi milestone kết thúc; không stage `.superpowers/`/`.commandcode/`.
- **UI evidence:** browser smoke/screenshots phải đối chiếu API contract/backend thật (mock-only phải ghi rõ); không claim "UI đúng backend" nếu chỉ test mock.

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
- **U1 APT Foundation** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u1-apt-foundation.md` (16 task): topology/assets, vault+redaction, sessions store, dind exec, runtime interface + dind session, QEMU provider, policy v2/caps/step-up, rtnet L3 gateway/L2, findings/evidence/PoC/verify, ATT&CK/persistence/cleanup/experiments, resource locks/parallel scheduler, cleanup orchestrator/node types, per-node approval/caps, session jobs + V2 API, lab-apt hybrid/config wiring, V2 U1 UI pages.
- **U2 APT pack & playbooks** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u2-apt-pack-playbooks.md` (14 task, đã viết).
- **U3 C2/emulation/pivot/cloud** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u3-c2-emulation-pivot-cloud.md` (13 task, đã viết).
- **U4 Universal report/PoC engine** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u4-universal-report-poc-engine.md` (11 task, đã viết).
- **U5 Zero-day research** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u5-zero-day-research.md` (13 task, đã viết).
- **U6 Hardening/certification** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u6-hardening-certification.md` (12 task, đã viết).
- **U7 Trajectory Capture, Knowledge Lake & Teacher–Student Dataset** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u7-trajectory-knowledge-distillation.md` (9 task; teacher DeepSeek V4.1 Flash 1214 DB profile; capture all LLM calls/reasoning visible; knowledge lake FTS; rewards; rtexport SFT/DPO/RL/raw; rlenv; provider format probe; wiring/e2e/docs).
- **U8 Telegram Notifications & Gadget-Chain Composition** — plan `docs/superpowers/plans/2026-12-17-rt-research-v2-u8-telegram-notifications-gadget-chains.md` (9 task; Telegram bot DB-encrypted token/chat IDs/severity filter; async notify job/dedupe/retry/redaction; AI gadget-chain prompts/schema; graph-aware `chain_analysis` experiment node kind with bounded same-engagement search and cross-engagement isolation; chain verification end-to-end + severity evidence gate; APIs/UI chain list/graph; e2e fake Telegram + docs).
- Order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11`; U8 after U4; mọi phase dùng plan riêng khi tới lượt, cập nhật master roadmap này.

### 8. Production hardening / vận hành
- Pin digest mọi base/tool image; README/operator docs (token `/data/auth.token`, compose flows, backup/restore/retention); CI-like deterministic container tests; soak/security review; Docker deploy scripts; secret handling checks.

### 9. M8 — Recon MVP Pack & Harness Closeout (runs after U6 + production hardening, before M9/M10/M11)
- Spec: `docs/superpowers/specs/2026-12-18-rt-research-recon-readiness-addendum.md`.
- Plan: `docs/superpowers/plans/2026-12-18-rt-research-m8-recon-readiness.md` (14 task; grounded at planning HEAD `58dbb39` / M6 Task 4 landed `31789a0`; subsequent M6 Task 4 fix `7563265`; Task 1 re-verifies final post-U6 HEAD; migration baseline is whatever `ls internal/store/migrations` reports at execution with the `000NN_*` placeholder/renumber rule, never a hardcoded range).
- Execution order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11`.
- Scope: Web MVP recon pack manifests/builders/parsers/fixtures/tests for `subfinder`, `dnsx`, `httpx`, `katana`, `gau`, `ffuf`, `nuclei` (+ pinned curated templates), `sqlmap` (detection-only fixed flags); recon extensions `dns_axfr`, takeover via nuclei, controlled OSINT providers through existing `internal/intel` (encrypted keys, no migration) + `osint_lookup` internal tool, offline `pcap_analyze`; lazy pinned images `rt-tools-web:local`, `rt-tools-web-gpl:local`, `rt-tools-pcap:local` (optional documented skip); policy v2/legacy enforcement, scope/approval/rate/gateway segment/multi-target integration; Planner/worker tool-spec sync across all post-U6 roles and registered internal tools; race-enabled `gotool-race` profile + Docker-only CI workflow/script; recon evaluation harness extending U5 `BenchmarkRunner`/`lab-web` + truthful dated acceptance report; docs/runbooks/non-goals; `cve_bin_scan` documented skip with no manifest.
- Status: NOT STARTED. M8 spec/plan committed; Task 13 only adds docs/runbook cross-links; Task 14 updates M8 status/evidence after all gates pass (no fake success, truthful skips).

### 10. M9 — ATT&CK Coverage Expansion (runs after M8, before M10/M11)
- Spec: `docs/superpowers/specs/2026-12-18-rt-research-attack-coverage-addendum.md`.
- Plan: `docs/superpowers/plans/2026-12-18-rt-research-m9-attack-coverage.md` (15 task; grounded at planning HEAD `38699e1`; Task 1 re-verifies the final post-M8 HEAD; no M9 migration by default, contingency `000NN_m9_attack_coverage.sql` only if a mandatory schema change is discovered).
- Execution order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11`.
- Scope: assigned-target only (operator authorization record + target endpoints + `credential_ref`s + scope allowlist + fingerprint pin; no lab target mode, no local lab services, no `lab_profile`/`LabOnly` gating), Collection (session file collection with allowlisted paths/caps/provenance/redaction/loot; bounded data staging/archive; screenshot evidence only when the browser image is verified; clipboard/Input Capture/M365 collection documented deferred), Exfiltration simulation (canary-only, harness-controlled OAST HTTP/DNS plus assigned-target SMB/C2 destinations; size/time/repeat caps; staged-artifact binding; approval/cleanup/audit/metrics; no third-party or physical exfil), Stealth/Defense impairment (assigned-target AMSI/ETW/process-injection/log atomics, step-up approval, cleanup/restore attestation), Impact simulation (non-destructive default; destructive mode requires engagement policy rules + owner `impact_confirmation` approval + per-invocation approval + verified collection/decryption preconditions + backup/restore/attestation; assigned sandbox/honeypot only; irreversible real-system destruction out of scope), Initial Access against operator-provided target services (assigned SMTP/landing phishing with inert markers; assigned SSH/SMB/WinRM/RDP credential testing with curated lists/rate caps; valid accounts reuse U1 vault; assigned package-registry supply-chain simulation; drive-by/hardware/trusted-relationship documented skips; no real domain/email/credential/ecosystem contact), APT deepening (ATT&CK-mapped campaign playbooks on the U2 playbook system + verified allowlist deepening of existing planned Impacket/NetExec/WinRM (evil-winrm) tools; Certipy stays JSON-only under U2 and lab-gated Rubeus/Mimikatz/Pacu/Stratus/SharpHound are documented skips; no new unpinned tool, malware or zero-day), and Purple-team detection validation (pinned Sigma ingestion into U2 `kb_detection_rules` FTS with provenance/license/trust; file-based telemetry; bounded Sigma matcher with unsupported-rule reasons; coverage report + U4 ATT&CK Navigator layer; deterministic fixtures; env-gated target smoke).
- Resource Development boundary: real VPS/domain purchases are never done by the harness; TA0042/Initial Access activity happens only against the engagement's assigned target services (SMTP/landing/SSH/SMB/WinRM/RDP/package service explicitly configured in the authorization record). M9 deploys no local lab services; real external infrastructure belongs only to an authorized live engagement run by the operator outside automated tests.
- Non-goals: irreversible real-system destruction (wiper/ransomware/real data deletion/DoS), ICS/OT/IoT ATT&CK, real third-party exfiltration, production AV/EDR tampering, real external infrastructure/phishing/supply-chain publication, real malware/zero-day; Mobile, M365/Entra, Kubernetes, Linux/macOS packs and a SIEM container profile are out of M9 scope and covered by M10 where planned (M9 guide cross-links to M10; M11 owns Tor-only partner/honeypot operations).
- Status: NOT STARTED. Task 15 updates M9 status/evidence only after all gates pass or truthful skips are recorded (no fake success).

### 11. M10 — Platform Expansion (runs after M9, before M11)
- Spec: `docs/superpowers/specs/2026-12-18-rt-research-platform-expansion-addendum.md`.
- Plan: `docs/superpowers/plans/2026-12-18-rt-research-m10-platform-expansion.md` (17 task; grounded at planning HEAD `38699e1`; Task 1 re-verifies the final post-M9 HEAD and adapts exact contracts; no applied migration edits; migration placeholder renumber at execution).
- Execution order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11`.
- Scope: assigned_sandbox only (partner-provided assigned target/sandbox/honeypot; no lab target mode, profiles, mock tenants, local clusters, emulators, app catalogue or lab compose services); Mobile workstream full and mandatory first (static+dynamic pin-or-skip, ATT&CK matrix, credential sink, bounded capture, hooks); SaaS/Identity, Kubernetes/container and Linux/macOS endpoint on assigned targets first-class; ATT&CK coverage report/version gate + docs contract; U1 credential route reuse; InputPreparer/CredentialSink registration without import cycles; M11 Tor-only egress reconciliation (proxy/HTTPS or approved jump plane, no raw gateway assumption); U6 hand-off and browser verification; ICS/OT/IoT permanent non-goals.
- Status: NOT STARTED. Docs in review/fix loop; Task 1 execution-time contract gate mandatory.

### 12. M11 — Anonymized Egress & Partner Honeypot Operations (runs after M10, before UI/UX overhaul)
- Spec: `docs/superpowers/specs/2026-12-18-rt-research-anonymized-egress-addendum.md`.
- Plan: `docs/superpowers/plans/2026-12-18-rt-research-m11-anonymized-egress.md` (14 task; grounded at current baseline with Task 1 post-M10 contract re-verification gate; migration placeholder `000NN_m11_partner_egress.sql` renumber at execution; no applied migration edits).
- Execution order: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11 → Post-M11 UI/UX Overhaul`.
- Scope: Tor-only egress from the first target request (per-engagement circuit isolation, kill switch, DNS via Tor, no real IP anywhere, Tor-only bounded retries with terminal `tor_unavailable`, raw TCP/UDP/L3 gateway fail closed, honest exit-visibility limits); assigned partner honeypot/target only (authorization record, scope allowlist, vault credential refs, optional approved jump plane; no lab target mode/profile/mock/local compose); raw flag capture preserving wallet/private keys/seeds/raw values in manifest/evidence/storage/logs/prompts/reports with scoped redaction exemption while bridge/control/SOCKS/provider/auth secrets stay redacted; operator-authorized asset safekeeping transfer workflow (approval-gated, Tor-only, dry-run/sign-only, chain evidence, idempotent broadcast retry, unsupported-chain skips, retention/purge); source project capture through Tor (chunked hash-verified/resumable ZIP, safe archive, encrypted evidence, severity marking with pinned/skipped scanners, sanitized whitebox handoff to U5); M9 impact gates with exact target/request bridge (destructive default false, two-key owner confirmation, restore/attestation); technical `partner_redteam` report + simple developer fix report + Mermaid attack path EN/VI; reverse prompt-injection defense and owner-confirmation anti-spoof; honest blue-team effectiveness scorecard; anonymity proof + leak-check runner/global real-IP sentinel; Partner/Anonymity UI + browser verification; truthful acceptance report.
- Status: NOT STARTED. Docs in review/fix loop; Task 1 execution-time post-M10 contract gate mandatory.

### 13. OWASP Top 10 Validation Lab & Production Acceptance (Phase 1 DONE; Phase 2 sau M11)
- **Phase 1 (DONE `7ab6dde`/`b4e307a`/`f3302e5`):** Docker profile `lab-owasp10` gồm các app OWASP chính thức pin digest — OWASP Juice Shop (existing `lab`, `172.31.240.10:3000`), OWASP WebGoat (`webgoat/webgoat@sha256:95c23e...`, `172.31.240.11:8080`), OWASP WrongSecrets (`jeroenwillemsen/wrongsecrets@sha256:5ab30e...`, `172.31.240.12:8080`) — localhost-only, `lab-net` tách biệt; `docs/guides/owasp-top10-lab.md` + `owasp-top10-lab.map.json` (A01–A10 matrix, Mermaid architecture/flow, EXISTING vs PLANNED tools, validation matrix, LLM capture/training guide); canonical map `internal/owasplab/labmap.json` + pure Go validator/query package + `cmd/rtlabmap` CLI cho AI agent tra cứu chain/category/app; `scripts/owasp-lab.sh` up/down/status/urls/smoke fail-closed; live smoke PASS cả 3 apps; đã cleanup image/container test.
- **Phase 2 (after M11; required before UI/UX overhaul):** chạy full production-validation matrix trên lab: tool calls (recon/web/APT/Web2/OAST), harness/sandbox/rtguard/L3, planner/worker/supervisor/agent, engagement/run/approval/step-up/rate-limit negative tests, PoC/verify replay, writeup/report all sections/ZIP/graph/Navigator, script execute/session runtime, chain mapping query via `rtlabmap`/toolcall; set `trace_capture_mode=full` để U7 capture toàn bộ LLM attempts/reasoning vào encrypted blob store, knowledge lake FTS + `cmd/rtexport` training datasets (SFT/DPO/RL/raw), đảm bảo redaction/secret boundary; ghi acceptance report có evidence exact commands/screenshots/artifacts/limitations. Không thêm lab target mode vào M9/M10/M11; đây là validation lab riêng.
- **Status:** Phase 1 DONE; Phase 2 NOT STARTED (sau M11 acceptance; cập nhật task/spec khi tới lượt).

### 14. Post-M11 — UI/UX Clean & Clear Overhaul (bắt buộc sau khi hoàn tất 155 task còn lại + lab acceptance, final)
- **Trigger:** chỉ bắt đầu sau khi M11 hoàn tất/acceptance và OWASP validation lab phase 2 pass (toàn bộ 183 task của M6→M11 + production hardening đã xong); đây là milestone cuối cùng trước khi coi sản phẩm hoàn thiện.
- **Mục tiêu theo yêu cầu operator:** rà soát và làm lại UX/UI toàn bộ để dễ dùng, dễ hiểu, sạch rõ, giảm rối mắt/quá trừu tượng; mỗi màn hình tập trung đúng một vấn đề; loại bỏ thông tin/trạng thái không có thật hoặc không khớp backend/harness tool.
- **Phạm vi:** audit từng trang (Dashboard, Engagements, Runs/RunView, Approvals, Tools, Settings General/Rate Limits/Tools/Cloud/CVE Research/Anonymity/Platforms, Reports, Stats, Logs, Providers, CVE Library/Curator, V2 Topology/Vault/Findings/Policy/Approvals, M9/M10/M11 pages) đối chiếu API/domain/store/engine/tool manifests thực tế; phát hiện control giả, field không tồn tại, label gây hiểu sai, mock/placeholder, dead-end, duplicate/conflicting status, dữ liệu giả hoặc giá trị mặc định che mất hành vi thật; sửa/loại bỏ.
- **Thiết kế lại:** information architecture, navigation, hierarchy, spacing, typography, color/token, form/validation/help/inline explanation, progressive disclosure, empty/loading/error/disabled states, confirmation/step-up, responsive + a11y + EN/VI parity; làm rõ ngôn ngữ (bớt jargon trừu tượng), tập trung task chính, giảm clutter; giữ toàn bộ chức năng/API/test xanh.
- **Deliverables:** UI/UX audit report with evidence (screenshots before/after, per-page findings grounded in real backend/harness contracts), prioritized fixes, redesign implementation, browser verification (Playwright) EN/VI, regression tests (bug nào cũng có test), docs/runbook updates; independent review + Docker verification + evidence theo chuẩn trên.
- **Status:** NOT STARTED — chưa viết spec/plan; dùng writing-plans ngay sau M11 acceptance (có thể chuẩn bị song song khi M11 gần xong).

## Cập nhật tiến độ

Mỗi khi xong 1 task/milestone: cập nhật ledger tương ứng trong `.superpowers/sdd/<plan-basename>/progress.md` và mục tương ứng ở đây (nếu cần). Không xoá lịch sử; mọi commit trên `main`, push `origin main` sau full Docker verification; không stage `.commandcode/taste/taste.md` hoặc `.superpowers/`.
